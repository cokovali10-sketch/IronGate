# Changelog

## 0.1.0 — 2026-12-26
- Zero-dependency 7-crate Rust workspace (`irongate-core`, `irongate-redact`, `irongate-policy`, `irongate-recorder`, `irongate-proxy`, `irongate-inspector`, `irongate-cli`).
- Secret redaction: GitHub, OpenAI, Anthropic, AWS, Google, Slack, Stripe, JWT, PEM private keys, Bearer headers, base64-encoded secrets, URL/DB connection passwords, and high-entropy assignments.
- Policy engine: `strict` / `balanced` / `audit` presets, per-tool rate limiting, `allowed_roots` confinement, dangerous command blocking, SQL destructive statement guards, SSRF host blocking, prompt-injection detection, and human-in-the-loop approval gates.
- Pure-Rust FIPS 180-4 SHA-256 hash-chained flight recorder with `verify-log`, `replay`, `stats`, and `export` (JSON, CSV, Markdown).
- Local zero-dependency dark-mode web inspector (`irongate inspect`).
- Repository secret scanner with SARIF 2.1.0 output (`irongate scan --format sarif`) and git pre-commit hook installer (`irongate hook install`).
- Ready-to-use MCP configs for Claude Code, OpenCode, and Codex + GitHub Actions CI.
