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

# Wrap any MCP server transparently
irongate proxy --policy irongate.toml --log flight.jsonl -- fulcrum mcp

# Verify audit log integrity
irongate verify-log flight.jsonl
```

## Roadmap

- [x] Zero-dependency Rust workspace core (6 crates)
- [x] Secret redaction, policy engine, SHA-256 flight recorder, stdio MCP proxy
- [ ] Session replay & diff viewer CLI
- [ ] HTTP/SSE MCP transport proxy
- [ ] Live web/desktop inspector UI (React + TypeScript / Tauri)
- [ ] Interactive human-in-the-loop approval gates
- [ ] WASM policy plugins
- [ ] VS Code / Cursor extension
