# IronGate

**Zero-dependency Rust MCP Firewall & Flight Recorder for AI Coding Agents.**

IronGate sits transparently between any MCP-compatible AI agent (Claude Code, Cursor, Codex, OpenCode, Gemini CLI) and its MCP servers — redacting secrets before they hit LLM context windows, blocking dangerous tool calls, and recording a tamper-evident SHA-256 hash-chained audit log.

## Architecture

```text
AI Agent (Cursor / Claude Code / Codex / OpenCode)
   │  stdio JSON-RPC 2.0
   ▼
irongate proxy
   ├── irongate-redact   (API keys, tokens, JWTs, PEM private keys)
   ├── irongate-policy   (deny/allow tools, shell/SQL guards, SSRF, path traversal)
   └── irongate-recorder (append-only SHA-256 hash-chained JSONL flight log)
   │
   ▼
Downstream MCP Server
```

### Workspace Crates

| Crate | Responsibility |
|---|---|
| `irongate-core` | Decision model, severity, JSON-RPC 2.0 extraction/error framing |
| `irongate-redact` | Secret scanner & redactor (GitHub, OpenAI, Anthropic, AWS, Google, Slack, Stripe, JWT, PEM) |
| `irongate-policy` | Declarative TOML policy engine (tool lists, commands, SSRF hosts, traversal) |
| `irongate-recorder` | Pure-Rust FIPS 180-4 SHA-256 hash-chained audit recorder & tamper verifier |
| `irongate-proxy` | Transparent stdio MCP proxy pipeline (`enforce` & `audit` modes) |
| `irongate-inspector` | Zero-dependency local loopback HTTP API & dark-mode flight-log dashboard |
| `irongate-cli` | Single `irongate` binary |

## Quick Start

```bash
cargo build --release
cargo test --workspace

# Create default policy
irongate init

# Test a tool call against policy
irongate check bash '{"cmd":"rm -rf /"}'

# Redact secrets
irongate redact "token=ghp_1234567890abcdefghijklmnop"

# Scan a repository for leaked secrets (text or GitHub SARIF 2.1.0)
irongate scan .
irongate scan . --format sarif > results.sarif

# Wrap any MCP server transparently
irongate proxy --policy irongate.toml --log flight.jsonl -- fulcrum mcp

# Verify audit log integrity
irongate verify-log flight.jsonl

# Replay & filter recorded events
irongate replay flight.jsonl --action block
irongate stats flight.jsonl

# Launch local dark-mode web inspector (http://127.0.0.1:8787)
irongate inspect flight.jsonl --port 8787
```

## Roadmap

- [x] Zero-dependency Rust workspace core (7 crates)
- [x] Secret redaction (incl. Bearer & base64-encoded secrets)
- [x] Policy engine (`allowed_roots`, commands, SSRF, traversal, prompt-injection)
- [x] SHA-256 flight recorder, replay, stats, and tamper verifier
- [x] Zero-dependency local web inspector (`irongate inspect`)
- [x] Repository secret scanner with SARIF 2.1.0 output (`irongate scan`)
- [x] Approval gates (`require_approval_tools`) & GitHub Actions CI
- [ ] HTTP/SSE MCP transport proxy
- [ ] WASM policy plugins
- [ ] VS Code / Cursor extension
