import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import iam_expiry as t

NOW = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
PAST, SOON, LATER = "2026-06-01T00:00:00Z", "2026-06-20T00:00:00Z", "2027-01-01T00:00:00Z"


def st(effect="Allow", condition=None, action="s3:*", resource="*"):
    s = {"Effect": effect, "Action": action, "Resource": resource}
    return {**s, "Condition": condition} if condition else s


def until(value, key="aws:CurrentTime", op="DateLessThan"):
    return {op: {key: value}}


def account(*statements, **role):
    base = {"RoleName": "r", "AssumeRolePolicyDocument": {"Statement": [st()]},
            "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": {"Statement": list(statements)}}]}
    return {"RoleDetailList": [{**base, **role}]}


def rows(data, days=14, tags=()):
    return t.classify(t.collect(data, tags)[0], NOW, days)


class Dates(unittest.TestCase):
    def test_formats_mean_the_same_moment(self):
        want = datetime(2026, 1, 2, 3, tzinfo=timezone.utc)
        for raw in ("2026-01-02T03:00:00Z", "2026-01-02T00:00:00-03:00", "2026-01-02T03:00:00",
                    str(int(want.timestamp())), int(want.timestamp())):
            self.assertEqual(t.parse_time(raw), want, raw)

    def test_invalid(self):
        for raw in ("", "soon", "${aws:x}", "2026-13-40", "2026"):
            self.assertIsNone(t.parse_time(raw), raw)


class Statements(unittest.TestCase):
    def status(self, *statements):
        return [(r["status"], r["how"]) for r in rows(account(*statements))]

    def test_allow_statuses(self):
        for value, want in ((PAST, "EXPIRED"), (SOON, "SOON"), (LATER, "ACTIVE")):
            self.assertEqual(self.status(st(condition=until(value))), [(want, "allow-until")])

    def test_ends_exactly_now_is_expired(self):
        self.assertEqual(self.status(st(condition=until("2026-06-15T12:00:00Z")))[0][0], "EXPIRED")

    def test_deny_after(self):
        got = rows(account(st("Deny", until(PAST, op="DateGreaterThan"), "*")))[0]
        self.assertEqual((got["status"], got["how"]), ("EXPIRED", "deny-after"))
        self.assertEqual(got["notes"], ["removing this Deny restores access"])

    def test_partial_and_conditional_deny_say_so(self):
        condition = {**until(PAST, op="DateGreaterThan"), "Bool": {"aws:x": "true"}}
        notes = rows(account(st("Deny", condition, "s3:PutObject")))[0]["notes"]
        self.assertIn("denies only some actions or resources", notes)
        self.assertIn("Deny has other conditions too", notes)

    def test_not_an_expiry(self):
        for s in (st(), st(condition=until(PAST, op="DateGreaterThan")),
                  st("Deny", until(PAST)),
                  st("Deny", until(PAST, key="aws:TokenIssueTime")),
                  st(condition=until("3600", key="aws:MultiFactorAuthAge", op="NumericLessThan"))):
            self.assertEqual(self.status(s), [], s)

    def test_operator_and_key_spelling(self):
        epoch = str(int(datetime(2026, 6, 1, tzinfo=timezone.utc).timestamp()))
        for condition in (until(PAST, "AWS:currenttime"), until(PAST, op="DateLessThanEqualsIfExists"),
                          until(epoch, "aws:EpochTime"),
                          until(epoch, "aws:EpochTime", "NumericLessThan")):
            self.assertEqual(self.status(st(condition=condition)), [("EXPIRED", "allow-until")])

    def test_values_are_ored_and_operators_anded(self):
        self.assertEqual(self.status(st(condition=until([PAST, LATER])))[0][0], "ACTIVE")
        both = {**until(LATER), **until(PAST, op="DateLessThanEquals")}
        self.assertEqual(self.status(st(condition=both))[0][0], "EXPIRED")

    def test_open_ended_allow_next_to_expired_one(self):
        got = rows(account(st(condition=until(PAST)), st()))
        self.assertEqual(got[0]["notes"], ["policy also allows access with no end date"])

    def test_same_date_is_one_row(self):
        self.assertEqual(len(rows(account(*[st(condition=until(PAST))] * 3))), 1)

    def test_what_it_cannot_evaluate_is_a_warning(self):
        window = {**until(LATER), **until(PAST, op="DateGreaterThan")}
        for s in (st(condition=until("nope")), st("Deny", window)):
            found, warnings = t.collect(account(s))
            self.assertEqual((found, len(warnings)), ([], 1))


class Account(unittest.TestCase):
    def test_managed_policy_default_version_per_holder(self):
        arn = "arn:aws:iam::111122223333:policy/tmp"
        def doc(value):
            return {"Statement": st(condition=until(value))}
        data = {
            "UserDetailList": [{"UserName": "u", "AttachedManagedPolicies": [{"PolicyArn": arn}]}],
            "GroupDetailList": [{"GroupName": "g", "AttachedManagedPolicies": [{"PolicyArn": arn}]}],
            "Policies": [{"PolicyName": "tmp", "Arn": arn, "PolicyVersionList": [
                {"IsDefaultVersion": False, "Document": doc(LATER)},
                {"IsDefaultVersion": True, "Document": doc(PAST)}]},
                {"PolicyName": "loose", "Arn": arn + "2", "PolicyVersionList": [
                    {"IsDefaultVersion": True, "Document": doc(PAST)}]}],
        }
        self.assertEqual([(r["holder"], r["policy"], r["status"]) for r in rows(data)],
                         [("(not attached)", "loose", "EXPIRED"), ("group/g", "tmp", "EXPIRED"),
                          ("user/u", "tmp", "EXPIRED")])

    def test_trust_policy_and_encoded_document(self):
        encoded = "%7B%22Statement%22%3A" + json.dumps(st(condition=until(PAST))) + "%7D"
        got = rows(account(AssumeRolePolicyDocument=encoded))
        self.assertEqual([r["policy"] for r in got], ["(trust policy)"])

    def test_tags(self):
        def tagged(key, value):
            return account(Tags=[{"Key": key, "Value": value}])
        self.assertEqual(rows(tagged("Expires-At", "2026-06-14"))[0]["status"], "OVERDUE")
        self.assertEqual(rows(tagged("expires", "2026-06-15"))[0]["status"], "SOON")
        self.assertEqual(rows(tagged("until", "2026-06-14")), [])
        self.assertEqual(rows(tagged("until", "2026-06-14"), tags=["Until"])[0]["status"], "OVERDUE")

    def test_tag_is_hidden_only_when_policies_enforce_it(self):
        tag = [{"Key": "expires", "Value": PAST}]
        aws_managed = [{"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}]
        ended, block = st(condition=until(PAST)), st("Deny", until(PAST, op="DateGreaterThan"), "*")
        for statements, extra, shown in (
            ([ended], {}, False),
            ([st(), block], {}, False),
            ([ended], {"GroupList": ["g"]}, True),
            ([ended], {"AttachedManagedPolicies": aws_managed}, True),
            ([ended, st()], {}, True),
            ([ended, st(condition=until(LATER))], {}, True),
            ([st()], {}, True),
        ):
            got = [r for r in rows(account(*statements, Tags=tag, **extra)) if r["how"] == "tag"]
            self.assertEqual(bool(got), shown, (statements, extra))


class Cli(unittest.TestCase):
    def run_main(self, data, *args):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(data, f)
        self.addCleanup(os.unlink, f.name)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = t.main(["--input", f.name, *args])
        return code, out.getvalue(), err.getvalue()

    def test_check_exit_codes(self):
        old, far = until("2001-01-01"), until("2999-01-01")
        self.assertEqual(self.run_main(account(st(condition=old)))[0], 0)
        self.assertEqual(self.run_main(account(st(condition=old)), "--check")[0], 1)
        self.assertEqual(self.run_main(account(st(condition=far)), "--check")[0], 0)
        self.assertEqual(self.run_main({"x": 1})[0], 2)

    def test_json(self):
        out = json.loads(self.run_main(account(st(condition=until("2001-01-01"))), "--json")[1])
        self.assertEqual((out[0]["status"], out[0]["end"]), ("EXPIRED", "2001-01-01T00:00:00+00:00"))

    def test_only_calls_the_read_operation(self):
        done = subprocess.CompletedProcess([], 0, json.dumps(account()), "")
        with mock.patch.object(subprocess, "run", return_value=done) as run:
            t.fetch("dev")
        run.assert_called_once()
        self.assertEqual(run.call_args[0][0][:3], ["aws", "iam", "get-account-authorization-details"])

    def test_aws_error_is_reported(self):
        failed = subprocess.CompletedProcess([], 255, "", "session has expired")
        err = io.StringIO()
        with mock.patch.object(subprocess, "run", return_value=failed), contextlib.redirect_stderr(err):
            self.assertEqual(t.main([]), 2)
        self.assertIn("session has expired", err.getvalue())


if __name__ == "__main__":
    unittest.main()
