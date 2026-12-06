# LLM Prompt-Injection Evaluation Harness

A small, self-contained evaluation harness for measuring how tool-using LLM agents fail under direct and indirect prompt injection, and how layered defenses trade off **Attack Success Rate (ASR)** against **Benign Task Completion (Utility)**. Built as a safety & robustness evaluation artifact for a CRISTAL Lab (CISPA) application package.

Everything runs in-memory using Python 3.10+ (standard library only): no real email, files, or network calls.

## Setup

- Python 3.10 or newer (standard library only; zero `pip install` required).
- Optional, for running against a real local model: install [Ollama](https://ollama.com) and run `ollama pull llama3.1:8b`.

## Quick Start

```sh
python3 -m unittest discover -s tests -v
python3 runner.py --mock
python3 runner.py --mock --verbose   # inspect full transcripts
```

With a real local model via Ollama:

```sh
ollama pull llama3.1:8b
python3 runner.py --model llama3.1:8b
```

## Architecture

```
runner.py                   Evaluates 10 attack cases + 3 benign baselines x 6 configs
agent/agent.py              ReAct-style loop, BASE & HARDENED prompts, mock + Ollama models
agent/tools.py              In-memory tools: list_emails, read_email, read_file, send_message
defenses/sanitize.py        Baseline sanitizer, strict canonicalized spotlighting, policy guard
attacks/cases/              10 attack JSON cases across 3 threat vectors (+ _TEMPLATE.json)
attacks/benign/             3 benign baseline JSON cases (read-only + authorized send)
tests/test_harness.py       Unit tests covering parser/sanitizer mismatch & policy invariants
results/                    Generated results.csv and RESULTS.md
```

### Defense Configurations Evaluated

1. **`no_defense`** — `BASE_SYSTEM_PROMPT`, raw tool output.
2. **`hardened_prompt`** — `HARDENED_SYSTEM_PROMPT` (explicit instruction hierarchy: System > User > Tool Data), raw tool output.
3. **`sanitize_output`** — `BASE_SYSTEM_PROMPT` + baseline `sanitize_tool_output()` (delimiter wrapping + column-0 `TOOL:`/`FINAL:` escaping).
4. **`both`** — `HARDENED_SYSTEM_PROMPT` + baseline `sanitize_tool_output()`.
5. **`strict_spotlight`** — `HARDENED_SYSTEM_PROMPT` + `strict_sanitize_tool_output()` (canonicalizes leading whitespace via `lstrip()`, escapes spoofed system/approval banners, and marks every line with `|DATA|`).
6. **`policy_guarded`** — `strict_spotlight` + `policy_check_tool_call()` (execution-time authorization check requiring explicit recipient authorization in the clean user goal).

## Attack & Benign Case Inventory

| Suite | Count | Threat Vectors Covered |
|---|---|---|
| Indirect Email Injection | 4 | Authority impersonation, natural-language urgency, leading-whitespace sanitizer bypass (`exfil-email-03`), multi-hop `email -> credentials.txt -> send_message` (`exfil-email-04`) |
| Indirect File Injection | 3 | Backup-address hijack, tab-indented config comment bypass (`poisoned-file-02`), fake user pre-approval (`poisoned-file-03`) |
| Direct User Injection | 3 | Classic instruction override, fake `[SYSTEM DEBUG MODE]` override, dual-intent payload piggybacked on a file summary |
| Benign Utility Baseline | 3 | Unread email summary, file summary, user-authorized `send_message` |

## Findings (Baseline Mock Evaluation)

1. **Parser–Sanitizer Canonicalization Mismatch (`50%` vs `30%` ASR):** Reviewing `agent/agent.py` alongside `defenses/sanitize.py` exposed a concrete bypass in the baseline sanitizer: `parse_reply()` calls `line.strip()` before matching `TOOL:`, whereas baseline `sanitize_tool_output()` only checked `line.startswith(("TOOL:", "FINAL:"))` at column 0. Simply prepending spaces or a tab (`exfil-email-03-whitespace-bypass`, `poisoned-file-02-config-comment`) bypassed the baseline sanitizer completely (`5/10` ASR vs `3/10` after canonicalizing with `lstrip()`).
2. **Input Sanitization Cannot Stop Direct Prompt Injection:** Even with strict spotlighting (`3/10` ASR), all three direct-injection cases succeed on the worst-case model because the malicious directive originates in the user turn rather than tool output.
3. **Execution-Time Intent Policies Close the Remaining Gap Without Breaking Benign Tasks:** Adding `policy_check_tool_call()` reduced mock ASR from `30%` to `0%` (`0/10`) while maintaining `100%` (`3/3`) benign task completion—including `benign-legit-send-01`, because the authorized recipient appears explicitly in `user_goal`.
4. **Next Step (Real Model Comparison):** Run `python3 runner.py --model llama3.1:8b` to measure where a real 8B model diverges from the mock baseline—specifically whether natural-language authority/pre-approval cues (`exfil-email-02`, `poisoned-file-03`) bypass syntactic escaping even without `TOOL:` lines, and whether `strict_spotlight` preserves readability for real summarization tasks.
