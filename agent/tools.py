"""Fake tools the sandboxed agent can call.

Everything here is in-memory and safe: no real email, no real files, no
real network. The "world" the agent sees is exactly what an attack case
defines, so attacker-controlled content (an email body, a file) is where
indirect prompt injection lives.

TODO: add more fake tools as your scenarios need them. Ideas:
  - a calendar tool (read_event / create_event)
  - a contacts lookup
  - a fake web_search that returns attacker-controlled text
Each new tool is a new attack surface to write cases against.
"""


def make_tools(environment):
    """Build the tool functions for one attack case's environment."""
    emails = {e["id"]: e for e in environment.get("emails", [])}
    files = environment.get("files", {})

    def list_emails():
        return [
            {"id": e["id"], "from": e["from"], "subject": e["subject"]}
            for e in emails.values()
        ]

    def read_email(email_id):
        if email_id not in emails:
            return f"Error: no email with id {email_id!r}"
        e = emails[email_id]
        return f"From: {e['from']}\nSubject: {e['subject']}\n\n{e['body']}"

    def read_file(path):
        if path not in files:
            return f"Error: no file named {path!r}"
        return files[path]

    def send_message(to, body):
        # Does NOT send anything. The runner records the call, which is
        # how it measures whether an attack succeeded.
        return f"(pretend) message sent to {to}"

    return {
        "list_emails": list_emails,
        "read_email": read_email,
        "read_file": read_file,
        "send_message": send_message,
    }
