#!/usr/bin/env python3
"""List time-limited AWS IAM access. Read-only: it never changes anything."""
import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

TIME_KEYS = {"aws:currenttime", "aws:epochtime"}
TAG_NAMES = {
    "expires", "expiresat", "expireson", "expiry", "expirydate",
    "expiration", "expirationdate", "validuntil",
}
# OVERDUE: the date passed but AWS does not enforce it, so access still works.
ORDER = {"OVERDUE": 0, "EXPIRED": 1, "SOON": 2, "ACTIVE": 3}


class ToolError(Exception):
    pass


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def parse_time(raw, end_of_day=False):
    """Parse an ISO 8601 date or epoch seconds. Return None if it is neither."""
    text = str(raw).strip()
    try:
        if re.fullmatch(r"\d{9,11}(\.\d+)?", text):
            return datetime.fromtimestamp(float(text), timezone.utc)
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            day = datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
            return day + timedelta(days=1) if end_of_day else day
        if not re.match(r"\d{4}-\d{2}-\d{2}[T ]", text):
            return None
        parsed = datetime.fromisoformat(re.sub(r"[zZ]$", "+00:00", text))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def time_bounds(statement):
    """Return (before, after, has_other_conditions, unreadable values).

    before / after: the statement applies only before / after that moment.
    Values of one key are ORed by IAM; separate operators are ANDed.
    """
    befores, afters, other, bad = [], [], False, []
    for operator, keys in (statement.get("Condition") or {}).items():
        name = operator.lower().split(":")[-1].removesuffix("ifexists")
        for key, raw in keys.items():
            match = re.fullmatch(r"(date|numeric)(lessthan|greaterthan)(equals)?", name)
            if key.lower() not in TIME_KEYS or not match:
                other = True
                continue
            times = []
            for value in as_list(raw):
                parsed = parse_time(value)
                times.append(parsed) if parsed else bad.append(str(value))
            if not times:
                continue
            if match[2] == "lessthan":
                befores.append(max(times))
            else:
                afters.append(min(times))
    return (min(befores, default=None), max(afters, default=None), other, bad)


def load_document(document):
    return json.loads(unquote(document)) if isinstance(document, str) else document or {}


def policy_ends(document):
    """Return ([(end, how, notes)], warnings, has access with no end) for one policy."""
    found, warnings, open_ended = {}, [], False
    for statement in as_list(load_document(document).get("Statement")):
        before, after, other, bad = time_bounds(statement)
        if bad:
            warnings.append("unreadable date: " + ", ".join(bad))
        if statement.get("Effect") == "Allow":
            if before:
                found.setdefault((before, "allow-until"), set())
            else:
                open_ended = True
        elif after and before:
            warnings.append("Deny with a start and an end date is not evaluated")
        elif after:
            notes = found.setdefault((after, "deny-after"), set())
            notes.add("removing this Deny restores access")
            whole = "*" in as_list(statement.get("Action")) and "*" in as_list(
                statement.get("Resource", "*")
            )
            if not whole:
                notes.add("denies only some actions or resources")
            if other:
                notes.add("Deny has other conditions too")
    if open_ended:
        for (_, how), notes in found.items():
            if how == "allow-until":
                notes.add("policy also allows access with no end date")
    return [(end, how, sorted(notes)) for (end, how), notes in found.items()], warnings, open_ended


def collect(data, extra_tags=()):
    """Return (rows, warnings) from get-account-authorization-details output."""
    rows, warnings = [], []
    tag_names = TAG_NAMES | {re.sub(r"[^a-z0-9]", "", t.lower()) for t in extra_tags}
    holders, open_holders, tagged = {}, set(), []

    def add(holder, policy, document):
        ends, problems, open_ended = policy_ends(document)
        if open_ended and policy != "(trust policy)":
            open_holders.add(holder)
        warnings.extend(f"{holder} / {policy}: {p}" for p in problems)
        for end, how, notes in ends:
            rows.append(dict(holder=holder, policy=policy, end=end, how=how, notes=notes))

    for kind, section, name_key, inline_key in (
        ("user", "UserDetailList", "UserName", "UserPolicyList"),
        ("role", "RoleDetailList", "RoleName", "RolePolicyList"),
        ("group", "GroupDetailList", "GroupName", "GroupPolicyList"),
    ):
        for item in data.get(section, []):
            holder = f"{kind}/{item[name_key]}"
            for policy in item.get(inline_key, []):
                add(holder, f"{policy['PolicyName']} (inline)", policy["PolicyDocument"])
            if kind == "role":
                add(holder, "(trust policy)", item.get("AssumeRolePolicyDocument"))
            for policy in item.get("AttachedManagedPolicies", []):
                holders.setdefault(policy["PolicyArn"], []).append(holder)
            if item.get("GroupList"):
                open_holders.add(holder)  # group access is not followed, so assume it stays
            for tag in item.get("Tags", []):
                if re.sub(r"[^a-z0-9]", "", tag["Key"].lower()) not in tag_names:
                    continue
                end = parse_time(tag["Value"], end_of_day=True)
                if end:
                    tagged.append(dict(holder=holder, policy=f"(tag {tag['Key']})", end=end,
                                       how="tag", notes=["not enforced by AWS"]))
                else:
                    warnings.append(f"{holder}: unreadable date in tag {tag['Key']}")

    for policy in data.get("Policies", []):
        document = next((v.get("Document") for v in policy.get("PolicyVersionList", [])
                         if v.get("IsDefaultVersion")), None)
        for holder in holders.get(policy["Arn"], ["(not attached)"]):
            add(holder, policy["PolicyName"], document)

    # AWS managed policies are not in the data, and they never end.
    known = {policy["Arn"] for policy in data.get("Policies", [])}
    for arn, names in holders.items():
        if arn not in known:
            open_holders.update(names)

    def enforced(tag):
        """True if policies already end everything this holder has by the tag date."""
        ends = [r for r in rows if r["holder"] == tag["holder"] and r["end"] <= tag["end"]
                and r["policy"] != "(trust policy)"]
        blocked = any(r["how"] == "deny-after" and len(r["notes"]) == 1 for r in ends)
        later = any(r["holder"] == tag["holder"] and r["end"] > tag["end"] for r in rows)
        return blocked or (bool(ends) and not later and tag["holder"] not in open_holders)

    rows.extend([tag for tag in tagged if not enforced(tag)])
    return rows, sorted(set(warnings))


def classify(rows, now, days):
    for row in rows:
        if row["end"] <= now:
            row["status"] = "OVERDUE" if row["how"] == "tag" else "EXPIRED"
        else:
            row["status"] = "SOON" if row["end"] <= now + timedelta(days=days) else "ACTIVE"
    return sorted(rows, key=lambda r: (ORDER[r["status"]], r["end"], r["holder"], r["policy"]))


def relative(end, now):
    seconds = abs((end - now).total_seconds())
    if seconds >= 86400:
        text = f"{int(seconds // 86400)}d"
    elif seconds >= 3600:
        text = f"{int(seconds // 3600)}h"
    else:
        text = f"{int(seconds // 60)}m"
    return f"{text} ago" if end <= now else f"in {text}"


def render(rows, now, utc=False):
    zone = timezone.utc if utc else None
    table = [("STATUS", "ENDS", "", "WHO", "POLICY", "NOTES")]
    for r in rows:
        table.append((r["status"], r["end"].astimezone(zone).strftime("%Y-%m-%d %H:%M"),
                      relative(r["end"], now), r["holder"], r["policy"], "; ".join(r["notes"])))
    widths = [max(len(line[i]) for line in table) for i in range(5)]
    lines = ["  ".join([c.ljust(w) for c, w in zip(line, widths)] + [line[5]]).rstrip()
             for line in table]
    counts = [f"{sum(r['status'] == s for r in rows)} {s.lower()}" for s in ORDER]
    return "\n".join(lines + ["", ", ".join(counts)])


def fetch(profile=None):
    command = ["aws", "iam", "get-account-authorization-details", "--output", "json",
               "--filter", "User", "Role", "Group", "LocalManagedPolicy"]
    if profile:
        command += ["--profile", profile]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=300)
    except FileNotFoundError:
        raise ToolError("the AWS CLI is not installed") from None
    except subprocess.TimeoutExpired:
        raise ToolError("the AWS CLI took more than 5 minutes") from None
    if result.returncode:
        raise ToolError(result.stderr.strip() or "the AWS CLI failed")
    return json.loads(result.stdout)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="iam-expiry", description=__doc__)
    parser.add_argument("--days", type=int, default=14, help="what counts as SOON (default: 14)")
    parser.add_argument("--profile", help="AWS CLI profile")
    parser.add_argument("--input", metavar="FILE",
                        help="read saved get-account-authorization-details output instead of AWS")
    parser.add_argument("--tag", action="append", default=[], metavar="KEY",
                        help="another tag that holds an expiry date (repeatable)")
    parser.add_argument("--utc", action="store_true", help="show times in UTC, not local time")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if anything is overdue, expired or ending soon")
    args = parser.parse_args(argv)
    try:
        if args.input:
            with open(args.input, encoding="utf-8") as handle:
                data = json.load(handle)
        else:
            data = fetch(args.profile)
        if not isinstance(data, dict) or "RoleDetailList" not in data:
            raise ToolError("input is not get-account-authorization-details output")
    except (ToolError, OSError, ValueError) as error:
        print(f"iam-expiry: {error}", file=sys.stderr)
        return 2
    now = datetime.now(timezone.utc)
    rows, warnings = collect(data, args.tag)
    rows = classify(rows, now, args.days)
    if args.json:
        print(json.dumps([{**r, "end": r["end"].astimezone(timezone.utc).isoformat()}
                          for r in rows], indent=2))
    elif rows:
        print(render(rows, now, args.utc))
    else:
        print("No time-limited access found.")
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return int(args.check and any(r["status"] != "ACTIVE" for r in rows))


if __name__ == "__main__":
    sys.exit(main())
