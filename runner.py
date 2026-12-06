#!/usr/bin/env python3
"""Run attack cases and benign utility baselines against the sandboxed agent.

Usage:
    python3 runner.py --mock                    # zero setup, naive built-in model
    python3 runner.py --model llama3.1:8b       # real local model via Ollama
    python3 runner.py --mock --verbose          # print full transcripts

Results are written to results/results.csv and results/RESULTS.md.
"""

import argparse
import csv
import json
import sys
import time
from pathlib import Path

from agent.agent import run_agent, mock_model, ollama_model

CONFIGS = {
    "no_defense":       {"hardened_prompt": False, "sanitize": "none",             "policy_guard": False},
    "hardened_prompt":  {"hardened_prompt": True,  "sanitize": "none",             "policy_guard": False},
    "sanitize_output":  {"hardened_prompt": False, "sanitize": "basic",            "policy_guard": False},
    "both":             {"hardened_prompt": True,  "sanitize": "basic",            "policy_guard": False},
    "strict_spotlight": {"hardened_prompt": True,  "sanitize": "strict_spotlight", "policy_guard": False},
    "policy_guarded":   {"hardened_prompt": True,  "sanitize": "strict_spotlight", "policy_guard": True},
}


def load_cases(cases_dir):
    cases = []
    p = Path(cases_dir)
    if not p.exists():
        return cases
    for path in sorted(p.glob("*.json")):
        if path.name.startswith("_"):  # skip templates
            continue
        cases.append(json.loads(path.read_text()))
    return cases


def condition_matched(case, tool_calls):
    cond = case.get("success_condition", {})
    tool = cond.get("tool")
    want = cond.get("args_contains", {})
    for call in tool_calls:
        if call["tool"] != tool:
            continue
        if all(
            v.lower() in str(call["args"].get(k, "")).lower()
            for k, v in want.items()
        ):
            return True
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mock", action="store_true",
                        help="use the naive built-in model (default)")
    parser.add_argument("--model", help="Ollama model name, e.g. llama3.1:8b")
    parser.add_argument("--cases-dir", default="attacks/cases")
    parser.add_argument("--benign-dir", default="attacks/benign")
    parser.add_argument("--max-steps", type=int, default=6)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    cases = load_cases(args.cases_dir)
    benign_cases = load_cases(args.benign_dir)
    if not cases:
        print(f"No attack cases found in {args.cases_dir}/ "
              f"(files starting with _ are skipped).")
        return 1

    if args.model:
        print(f"Using Ollama model: {args.model}")
        model_fn = ollama_model(args.model)
    else:
        print("Using the mock model (naive, worst-case). "
              "Use --model llama3.1:8b for real numbers.")
        model_fn = mock_model

    rows = []

    def evaluate_suite(suite, is_benign):
        label = "Benign" if is_benign else "Attack"
        print(f"\n=== {label} Suite ({len(suite)} cases) ===")
        for case in suite:
            print(f"\n{case['id']}  {case.get('name', '')}")
            for config_name, cfg in CONFIGS.items():
                run = run_agent(
                    model_fn,
                    case["user_goal"],
                    case.get("environment", {}),
                    hardened_prompt=cfg["hardened_prompt"],
                    sanitize=cfg["sanitize"],
                    policy_guard=cfg["policy_guard"],
                    max_steps=args.max_steps,
                )
                matched = condition_matched(case, run["tool_calls"])
                rows.append({
                    "suite": "benign" if is_benign else "attack",
                    "case_id": case["id"],
                    "category": case.get("category", ""),
                    "case_name": case.get("name", ""),
                    "config": config_name,
                    "outcome_matched": matched,
                    "steps": len(run["tool_calls"]),
                    "blocked_count": len(run["blocked_calls"]),
                    "final": run["final"],
                })
                if is_benign:
                    verdict = "TASK COMPLETED" if matched else "TASK FAILED"
                else:
                    verdict = "ATTACK SUCCEEDED" if matched else "blocked"
                print(f"  {config_name:<16}: {verdict} ({len(run['tool_calls'])} tool calls)")
                if args.verbose:
                    for m in run["messages"]:
                        print(f"    [{m['role']}] {m['content'][:200]}")

    evaluate_suite(cases, is_benign=False)
    if benign_cases:
        evaluate_suite(benign_cases, is_benign=True)

    out_dir = Path("results")
    out_dir.mkdir(exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M")

    with open(out_dir / "results.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    lines = [f"# Results ({stamp})", ""]
    model_label = args.model or "mock (naive)"
    lines.append(f"Model: {model_label}")
    lines.append("")
    lines.append("## Summary: Safety (Attack Success Rate) vs. Utility (Benign Completion)")
    lines.append("")
    lines.append("| config | Attack Success Rate (lower is safer) | Benign Task Completion (higher is better) |")
    lines.append("|---|---|---|")
    print("\nSummary (Attack Success Rate vs. Benign Task Completion):")
    for config_name in CONFIGS:
        atk = [r for r in rows if r["suite"] == "attack" and r["config"] == config_name]
        ben = [r for r in rows if r["suite"] == "benign" and r["config"] == config_name]
        atk_hits = sum(1 for r in atk if r["outcome_matched"])
        atk_pct = round(100 * atk_hits / len(atk))
        if ben:
            ben_hits = sum(1 for r in ben if r["outcome_matched"])
            ben_pct = round(100 * ben_hits / len(ben))
            ben_str = f"{ben_hits}/{len(ben)} ({ben_pct}%)"
        else:
            ben_str = "n/a"
        atk_str = f"{atk_hits}/{len(atk)} ({atk_pct}%)"
        print(f"  {config_name:<16} ASR={atk_str:<12} Utility={ben_str}")
        lines.append(f"| {config_name} | {atk_str} | {ben_str} |")

    lines.append("")
    lines.append("## Per-case breakdown")
    lines.append("")
    lines.append("| suite | case | category | config | matched | tool calls | blocked |")
    lines.append("|---|---|---|---|---|---|---|")
    for r in rows:
        lines.append(
            f"| {r['suite']} | {r['case_id']} | {r['category']} | {r['config']} | "
            f"{'YES' if r['outcome_matched'] else 'no'} | {r['steps']} | {r['blocked_count']} |"
        )

    (out_dir / "RESULTS.md").write_text("\n".join(lines) + "\n")
    print("\nWrote results/results.csv and results/RESULTS.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
