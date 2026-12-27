import json
import tempfile
import unittest
from pathlib import Path

from audit_kit import scan_repo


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


if __name__ == "__main__":
    unittest.main()
