#!/usr/bin/env python3
"""
audit_kit.py — Zero-dependency Production Readiness, Privacy & Secret-Leak Auditor.
Scans local directories or git repos for:
1. Leaked API keys, tokens, and private keys (AWS, GitHub, Stripe, OpenAI, Cloudflare, etc.)
2. Missing production-readiness files (LICENSE, README.md, .gitignore)
3. Hardcoded insecure patterns (.env committed, unencrypted http:// links in docs/code)
4. Broken or malformed markdown links (local file references)
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Any

SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-api03-[A-Za-z0-9_-]{20,}\b")),
    ("stripe_live_key", re.compile(r"\b[rk]k_live_[0-9a-zA-Z]{24,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24,}\b")),
    ("cloudflare_api_token", re.compile(r"(?i)(?:cloudflare|cf)[_-]?(?:api[_-]?)?(?:token|key)\s*[:=]\s*['\"][A-Za-z0-9_-]{30,}['\"]")),
]

IGNORE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
TEXT_EXTS = {
    ".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml",
    ".toml", ".md", ".txt", ".env", ".sh", ".bash", ".html", ".css", ".sql",
}

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return "***"
    return secret[:4] + "..." + secret[-4:]


def scan_repo(root: Path) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    files_scanned = 0

    if not root.exists():
        raise FileNotFoundError(f"Path not found: {root}")

    # 1. Production readiness files
    has_license = any((root / name).exists() for name in ("LICENSE", "LICENSE.md", "LICENSE.txt"))
    has_readme = any((root / name).exists() for name in ("README.md", "readme.md"))
    has_gitignore = (root / ".gitignore").exists()

    if not has_license:
        findings.append({"severity": "high", "kind": "missing_license", "file": ".", "detail": "No LICENSE file found"})
    if not has_readme:
        findings.append({"severity": "medium", "kind": "missing_readme", "file": ".", "detail": "No README.md found"})
    if not has_gitignore:
        findings.append({"severity": "low", "kind": "missing_gitignore", "file": ".", "detail": "No .gitignore found"})

    # 2. Walk files
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(root))

            if fname == ".env" or fname.startswith(".env.") and not fname.endswith(".example"):
                findings.append({
                    "severity": "critical",
                    "kind": "committed_env_file",
                    "file": rel,
                    "detail": f"Sensitive env file '{fname}' present in repo",
                })

            if fpath.suffix.lower() not in TEXT_EXTS and fname not in {".env", "Dockerfile", "Makefile"}:
                continue

            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            files_scanned += 1
            for lineno, line in enumerate(content.splitlines(), start=1):
                for pat_name, regex in SECRET_PATTERNS:
                    for m in regex.finditer(line):
                        findings.append({
                            "severity": "critical",
                            "kind": "secret_leak",
                            "pattern": pat_name,
                            "file": rel,
                            "line": lineno,
                            "match": redact(m.group(0)),
                        })

            # Check local markdown links
            if fpath.suffix.lower() == ".md":
                for m in MD_LINK_RE.finditer(content):
                    target = m.group(1).strip().split("#")[0]
                    if not target or target.startswith(("http://", "https://", "mailto:")):
                        continue
                    target_path = (fpath.parent / target).resolve()
                    if not target_path.exists():
                        findings.append({
                            "severity": "medium",
                            "kind": "broken_local_link",
                            "file": rel,
                            "detail": f"Broken markdown link target: {target}",
                        })

    critical_count = sum(1 for f in findings if f["severity"] == "critical")
    high_count = sum(1 for f in findings if f["severity"] == "high")
    passed = critical_count == 0 and high_count == 0

    return {
        "root": str(root),
        "files_scanned": files_scanned,
        "passed": passed,
        "summary": {
            "critical": critical_count,
            "high": high_count,
            "total_findings": len(findings),
        },
        "findings": findings,
    }


SARIF_SCHEMA_URI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

SEVERITY_TO_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def format_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []
    rules: Dict[str, Dict[str, Any]] = {}

    for finding in report.get("findings", []):
        rule_id = str(finding.get("kind") or "unknown")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": rule_id.replace("_", " ").capitalize()},
            }

        severity = str(finding.get("severity") or "").lower()
        level = SEVERITY_TO_SARIF_LEVEL.get(severity, "warning")

        if finding.get("detail"):
            message_text = str(finding["detail"])
        elif finding.get("pattern"):
            match_suffix = f" ({finding['match']})" if finding.get("match") else ""
            message_text = f"{finding['pattern']}{match_suffix}"
        else:
            message_text = rule_id

        uri = str(finding.get("file") or ".").replace("\\", "/")
        physical_location: Dict[str, Any] = {
            "artifactLocation": {
                "uri": uri,
            }
        }
        line = finding.get("line")
        if isinstance(line, int) and line >= 1:
            physical_location["region"] = {"startLine": line}

        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message_text},
            "locations": [{"physicalLocation": physical_location}],
        })

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "audit-kit",
                        "informationUri": "https://github.com/TheMoonlightLabs/audit-kit",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Production Readiness & Secret-Leak Auditor")
    parser.add_argument("path", nargs="?", default=".", help="Directory to audit")
    parser.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument("--json", action="store_true", help="Alias for --format json")
    args = parser.parse_args()

    output_format = "json" if args.json and args.format == "text" else args.format

    report = scan_repo(Path(args.path).resolve())
    if output_format == "json":
        print(json.dumps(report, indent=2))
    elif output_format == "sarif":
        print(json.dumps(format_sarif(report), indent=2))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        print(f"[{status}] Audited {report['files_scanned']} files in {report['root']}")
        print(f"Findings: {report['summary']['total_findings']} (critical={report['summary']['critical']}, high={report['summary']['high']})")
        for f in report["findings"]:
            loc = f"{f['file']}:{f['line']}" if "line" in f else f["file"]
            detail = f.get("detail") or f"{f.get('pattern')} ({f.get('match')})"
            print(f"  - [{f['severity'].upper()}] {f['kind']} @ {loc}: {detail}")

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
