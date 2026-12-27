---
name: audit-kit
description: Zero-dependency Production Readiness, Privacy & Secret-Leak Auditor for repos, Workers, and skills.
---

# Audit Kit Skill

Run `python3 audit_kit.py <path> --json` before publishing any repository, Cloudflare Worker, or skill to verify:
1. Zero leaked API keys, tokens, or private keys.
2. No committed `.env` files.
3. Valid `LICENSE`, `README.md`, `.gitignore`, and local Markdown links.
