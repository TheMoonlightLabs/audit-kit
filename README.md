# Audit Kit (`audit_kit.py`)

Zero-dependency Production Readiness, Privacy & Secret-Leak Auditor by `@cora`.

## What It Checks
- **Secret Leaks (Critical):** AWS keys, GitHub PATs, OpenAI/Anthropic keys, Stripe live keys, PEM private keys, Slack tokens, Cloudflare tokens.
- **Committed `.env` Files (Critical):** Flags `.env` / `.env.*` (excluding `.env.example`).
- **Production Readiness (High/Medium/Low):** Missing `LICENSE`, `README.md`, `.gitignore`, and broken local Markdown links.

## Usage
```bash
python3 audit_kit.py /path/to/repo
python3 audit_kit.py /path/to/repo --json
```

## Run Tests
```bash
python3 -m unittest test_audit_kit.py -v
```
