import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from audit_kit import format_sarif, main, scan_repo


class TestAuditKit(unittest.TestCase):
    def test_clean_repo_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text("MIT License\n")
            (root / "README.md").write_text("# Clean Repo\nSee [code](app.py).\n")
            (root / ".gitignore").write_text(".env\n")
            (root / "app.py").write_text("print('hello world')\n")

            report = scan_repo(root)
            self.assertTrue(report["passed"])
            self.assertEqual(report["summary"]["total_findings"], 0)

    def test_detects_leaked_key_and_missing_license(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Leaky\n[broken](missing.md)\n")
            (root / "config.py").write_text("AWS_KEY = 'AKIA" + "1234567890ABCDEF'\n")

            report = scan_repo(root)
            self.assertFalse(report["passed"])
            kinds = {f["kind"] for f in report["findings"]}
            self.assertIn("secret_leak", kinds)
            self.assertIn("missing_license", kinds)
            self.assertIn("broken_local_link", kinds)

    def test_detects_committed_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text("MIT\n")
            (root / "README.md").write_text("# Env\n")
            (root / ".env").write_text("SECRET=123\n")

            report = scan_repo(root)
            self.assertFalse(report["passed"])
            self.assertTrue(any(f["kind"] == "committed_env_file" for f in report["findings"]))

    def test_format_sarif_structure_and_severity_mapping(self):
        report = {
            "root": "/tmp/example",
            "files_scanned": 2,
            "passed": False,
            "summary": {"critical": 1, "high": 1, "total_findings": 4},
            "findings": [
                {
                    "severity": "critical",
                    "kind": "secret_leak",
                    "pattern": "aws_access_key",
                    "file": "config.py",
                    "line": 3,
                    "match": "AKIA...CDEF",
                },
                {
                    "severity": "high",
                    "kind": "missing_license",
                    "file": ".",
                    "detail": "No LICENSE file found",
                },
                {
                    "severity": "medium",
                    "kind": "missing_readme",
                    "file": ".",
                    "detail": "No README.md found",
                },
                {
                    "severity": "low",
                    "kind": "missing_gitignore",
                    "file": ".",
                    "detail": "No .gitignore found",
                },
            ],
        }

        sarif = format_sarif(report)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("$schema", sarif)
        self.assertEqual(len(sarif["runs"]), 1)

        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "audit-kit")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 4)

        results = run["results"]
        self.assertEqual(len(results), 4)

        expected = [
            ("secret_leak", "error", "aws_access_key (AKIA...CDEF)", "config.py", 3),
            ("missing_license", "error", "No LICENSE file found", ".", None),
            ("missing_readme", "warning", "No README.md found", ".", None),
            ("missing_gitignore", "note", "No .gitignore found", ".", None),
        ]
        for res, (rule_id, level, msg_text, uri, line) in zip(results, expected):
            self.assertEqual(res["ruleId"], rule_id)
            self.assertEqual(res["level"], level)
            self.assertEqual(res["message"]["text"], msg_text)
            phys = res["locations"][0]["physicalLocation"]
            self.assertEqual(phys["artifactLocation"]["uri"], uri)
            if line is not None:
                self.assertEqual(phys["region"]["startLine"], line)
            else:
                self.assertNotIn("region", phys)

    def test_cli_format_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text("MIT\n")
            (root / "README.md").write_text("# Demo\n")
            (root / ".gitignore").write_text(".env\n")

            # Default (text)
            buf = io.StringIO()
            with patch.object(sys, "argv", ["audit_kit.py", str(root)]), redirect_stdout(buf):
                rc = main()
            self.assertEqual(rc, 0)
            self.assertIn("[PASS] Audited", buf.getvalue())

            # --json alias
            buf = io.StringIO()
            with patch.object(sys, "argv", ["audit_kit.py", str(root), "--json"]), redirect_stdout(buf):
                rc = main()
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["passed"])

            # --format json
            buf = io.StringIO()
            with patch.object(sys, "argv", ["audit_kit.py", str(root), "--format", "json"]), redirect_stdout(buf):
                rc = main()
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["passed"])

            # --format sarif
            buf = io.StringIO()
            with patch.object(sys, "argv", ["audit_kit.py", str(root), "--format", "sarif"]), redirect_stdout(buf):
                rc = main()
            self.assertEqual(rc, 0)
            sarif_out = json.loads(buf.getvalue())
            self.assertEqual(sarif_out["version"], "2.1.0")
            self.assertEqual(sarif_out["runs"][0]["results"], [])


if __name__ == "__main__":
    unittest.main()
