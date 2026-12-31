import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import github_action  # noqa: E402

SAMPLE = str(ROOT / "tests" / "sample.json")


class GithubActionTest(unittest.TestCase):
    def run_action(self, **inputs):
        with tempfile.TemporaryDirectory() as folder:
            summary, output = Path(folder, "summary"), Path(folder, "output")
            env = {f"IAM_EXPIRY_{k.upper()}": v for k, v in inputs.items()}
            env |= {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(output)}
            log = io.StringIO()
            with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(log):
                code = github_action.main()
            read = lambda path: path.read_text() if path.exists() else ""  # noqa: E731
            return code, log.getvalue(), read(output).splitlines(), read(summary)

    def test_fails_and_reports(self):
        code, log, output, summary = self.run_action(input_file=SAMPLE)
        self.assertEqual(code, 1)
        self.assertEqual(output, ["overdue=1", "expired=1", "soon=0"])
        self.assertIn("::error title=iam-expiry::IAM access to review: 1 overdue, 1 expired", log)
        self.assertIn("user/contractor-ana", summary)

    def test_fail_false_only_warns(self):
        code, log, _, _ = self.run_action(input_file=SAMPLE, fail="false")
        self.assertEqual(code, 0)
        self.assertIn("::warning", log)
        self.assertNotIn("::error", log)

    def test_extra_tags(self):
        for tags in ("review-by, other", "other\nreview-by\n"):
            _, _, output, _ = self.run_action(input_file=SAMPLE, tags=tags)
            self.assertEqual(output[0], "overdue=2")

    def test_nothing_to_report(self):
        empty = {"UserDetailList": [], "RoleDetailList": []}
        with mock.patch("iam_expiry.fetch", return_value=empty):
            code, log, output, _ = self.run_action()
        self.assertEqual(code, 0)
        self.assertEqual(output, ["overdue=0", "expired=0", "soon=0"])
        self.assertIn("No time-limited access found.", log)

    def test_bad_inputs(self):
        for inputs in ({"days": "soon"}, {"days": "-1"}, {"fail": "yes"}, {"input_file": "/missing"}):
            code, log, output, _ = self.run_action(**{"input_file": SAMPLE, **inputs})
            self.assertEqual(code, 2, inputs)
            self.assertTrue(log.startswith("::error"))
            self.assertEqual(output, [])

    def test_aws_error_cannot_inject_commands(self):
        error = github_action.iam_expiry.ToolError("denied\n::set-output name=x::y")
        with mock.patch("iam_expiry.fetch", side_effect=error):
            code, log, _, _ = self.run_action()
        self.assertEqual(code, 2)
        self.assertEqual(len(log.splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
