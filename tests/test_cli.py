import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from policydiff.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestCLI(unittest.TestCase):
    def test_diff_markdown_json_html_and_ci_gate_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(
                [
                    "diff",
                    str(EXAMPLES / "rbac_before.json"),
                    str(EXAMPLES / "rbac_after.json"),
                    "--invariants",
                    str(EXAMPLES / "rbac_invariants.json"),
                    "--format",
                    "json",
                    "--fail-on",
                    "critical",
                ]
            )
        self.assertEqual(rc, 2, "must exit 2 when CRITICAL escalation or invariant failure occurs")
        parsed = json.loads(buf.getvalue())
        self.assertFalse(parsed["diff"]["equivalent"])
        self.assertFalse(parsed["invariants"]["all_passed"])

        # Markdown PR comment format
        md_buf = io.StringIO()
        with redirect_stdout(md_buf):
            rc_md = main(
                [
                    "diff",
                    str(EXAMPLES / "rbac_before.json"),
                    str(EXAMPLES / "rbac_after.json"),
                    "--format",
                    "markdown",
                ]
            )
        self.assertEqual(rc_md, 0)
        self.assertIn("## PolicyDiff Semantic Review", md_buf.getvalue())
        self.assertIn("CRITICAL", md_buf.getvalue())

        # HTML export to file
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "blast.html"
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc_html = main(
                    [
                        "diff",
                        str(EXAMPLES / "rbac_before.json"),
                        str(EXAMPLES / "rbac_after.json"),
                        "--invariants",
                        str(EXAMPLES / "rbac_invariants.json"),
                        "--format",
                        "html",
                        "--out",
                        str(html_path),
                    ]
                )
            self.assertEqual(rc_html, 2)
            content = html_path.read_text(encoding="utf-8")
            self.assertIn("Behavioral Blast Radius", content)
            self.assertIn("no_intern_prod_billing_delete", content)

    def test_audit_and_eval_and_demo(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(
                [
                    "eval",
                    str(EXAMPLES / "rbac_after.json"),
                    "--req",
                    '{"role":"intern","env":"prod","method":"DELETE","path":"/billing/invoices","mfa":false}',
                ]
            )
        self.assertEqual(rc, 0)
        res = json.loads(buf.getvalue())
        self.assertEqual(res["effect"], "ALLOW")
        self.assertEqual(res["deciding_rule"], "allow_support_and_intern_billing")

        demo_buf = io.StringIO()
        with redirect_stdout(demo_buf):
            rc_demo = main(["demo"])
        self.assertEqual(rc_demo, 0)
        self.assertIn("DEMO 1", demo_buf.getvalue())
        self.assertIn("DEMO 2", demo_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
