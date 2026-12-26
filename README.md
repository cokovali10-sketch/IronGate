# IronGate

**Zero-dependency Rust MCP Firewall, Secret Scanner, SARIF Exporter & SHA-256 Flight Recorder for AI Coding Agents.**

IronGate sits transparently between any MCP-compatible AI agent (Claude Code, Cursor, Codex, OpenCode, Gemini CLI) and its MCP servers — redacting secrets before they hit LLM context windows, blocking dangerous tool calls, enforcing per-tool rate limits and approval gates, and recording a tamper-evident SHA-256 hash-chained audit log.

## Try it in 10 seconds

```bash
cargo build --release --bin irongate
irongate demo demo.jsonl
irongate stats demo.jsonl
irongate verify-log demo.jsonl
irongate export demo.jsonl --format md
irongate inspect demo.jsonl --port 8787
```

## Workspace Crates (0 External Dependencies)

| Crate | Responsibility |
|---|---|
| `irongate-core` | Decision model, severity, JSON-RPC 2.0 extraction/error framing |
| `irongate-redact` | Secret scanner & redactor (GitHub, OpenAI, Anthropic, AWS, Google, Slack, Stripe, JWT, PEM, Bearer, base64, DB URL passwords, high-entropy assignments) |
| `irongate-policy` | TOML policy engine, `strict`/`balanced`/`audit` presets, rate limiting, SQL/SSRF/path/prompt-injection guards, approval gates |
| `irongate-recorder` | Pure-Rust FIPS 180-4 SHA-256 hash-chained audit recorder, verifier, replay, stats, JSON/CSV/Markdown exports |
| `irongate-proxy` | Transparent stdio MCP proxy pipeline (`enforce` & `audit` modes, interactive TTY approval) |
| `irongate-inspector` | Zero-dependency local loopback HTTP API & dark-mode flight-log dashboard |
| `irongate-cli` | Single `irongate` binary (`~460 KB` release) |

## CLI Reference

```bash
# Initialize policy (balanced, strict, or audit)
irongate init --preset strict

# Evaluate a single tool call
irongate check bash '{"cmd":"rm -rf /"}'
irongate check sql '{"q":"DELETE FROM users"}'

# Scan a repository for leaked secrets (text or GitHub SARIF 2.1.0)
irongate scan .
irongate scan . --format sarif > results.sarif

# Install git pre-commit secret scanner hook
irongate hook install

# Wrap any stdio MCP server transparently (optional --interactive TTY approvals)
irongate proxy --policy irongate.toml --log flight.jsonl --interactive -- fulcrum mcp

# Wrap any HTTP JSON-RPC MCP server
irongate proxy-http --upstream http://127.0.0.1:8080/mcp --listen 127.0.0.1:9090 --policy irongate.toml --log flight.jsonl

# Inspect, verify, and export audit logs
irongate verify-log flight.jsonl
irongate replay flight.jsonl --action block
irongate stats flight.jsonl
irongate export flight.jsonl --format md
irongate inspect flight.jsonl --port 8787
```

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Security Model](docs/SECURITY.md)
- [Changelog](CHANGELOG.md)
- MCP configs: `integrations/claude_code/`, `integrations/opencode/`, `integrations/codex/`

## License
MIT
