"""Entry point of the GitHub Action. See action.yml."""
import json
import os
import re
import sys
from datetime import datetime, timezone

import iam_expiry


def command(level, message):
    """Print a workflow command, escaped so that the message cannot start another one."""
    text = str(message).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{level} title=iam-expiry::{text}")


def append(variable, text):
    path = os.environ.get(variable)
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")


def main():
    days = os.environ.get("IAM_EXPIRY_DAYS", "").strip() or "14"
    fail = os.environ.get("IAM_EXPIRY_FAIL", "").strip().lower() or "true"
    tags = [t.strip() for t in re.split(r"[,\n]", os.environ.get("IAM_EXPIRY_TAGS", "")) if t.strip()]
    source = os.environ.get("IAM_EXPIRY_INPUT_FILE", "").strip()
    try:
        if not re.fullmatch(r"\d{1,5}", days):
            raise iam_expiry.ToolError(f"days must be a whole number, not {days!r}")
        if fail not in ("true", "false"):
            raise iam_expiry.ToolError(f"fail must be true or false, not {fail!r}")
        if source:
            with open(source, encoding="utf-8") as handle:
                data = json.load(handle)
        else:
            data = iam_expiry.fetch()
        if not isinstance(data, dict) or "RoleDetailList" not in data:
            raise iam_expiry.ToolError("input is not get-account-authorization-details output")
    except (iam_expiry.ToolError, OSError, ValueError) as error:
        command("error", error)
        return 2

    now = datetime.now(timezone.utc)
    rows, warnings = iam_expiry.collect(data, tags)
    rows = iam_expiry.classify(rows, now, int(days))
    report = iam_expiry.render(rows, now, utc=True) if rows else "No time-limited access found."
    print(report)
    append("GITHUB_STEP_SUMMARY", f"### iam-expiry\n\n```text\n{report}\n```")
    for warning in warnings:
        command("warning", warning)

    counts = {s: sum(r["status"] == s for r in rows) for s in ("OVERDUE", "EXPIRED", "SOON")}
    for status, count in counts.items():
        append("GITHUB_OUTPUT", f"{status.lower()}={count}")
    if not any(counts.values()):
        return 0
    text = ", ".join(f"{n} {s.lower()}" for s, n in counts.items() if n)
    command("error" if fail == "true" else "warning", f"IAM access to review: {text}")
    return int(fail == "true")


if __name__ == "__main__":
    sys.exit(main())
