# Security Model

## Protections
- **Secret Redaction**: Inbound and outbound MCP messages are scanned before forwarding or logging. Raw secrets are never written to `flight.jsonl` or `irongate scan` output.
- **Path & Workspace Confinement**: Blocks `../` / `..\` traversal, sensitive files (`.ssh/`, `id_rsa`, `.env`, `/etc/shadow`), and escapes outside configured `allowed_roots`.
- **Command & SQL Guards**: Blocks destructive shell commands (`rm -rf /`, `git push --force`, `curl | sh`) and destructive SQL (`DROP TABLE`, `TRUNCATE TABLE`, unbounded `DELETE FROM`).
- **SSRF Protection**: Blocks cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`) by default.
- **Rate Limiting**: Per-tool sliding 60-second window limits prevent runaway agent loops.
- **Tamper-Evident Logging**: SHA-256 hash chaining detects edits, deletions, or reordering in flight logs.

## Limitations
- Heuristic checks (e.g., prompt-injection markers, Shannon entropy) reduce risk but cannot guarantee prevention of novel obfuscated attacks.
- `irongate-inspector` binds strictly to `127.0.0.1` and is intended for local inspection only.
