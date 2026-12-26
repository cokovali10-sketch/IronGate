# IronGate Architecture

IronGate is organized as a zero-dependency Rust workspace with strict separation of concerns:

```text
irongate-cli
 ├── irongate-proxy      (transparent stdio MCP proxy & approval pipeline)
 │    ├── irongate-redact   (secret detection & redaction engine)
 │    ├── irongate-policy   (TOML rules, presets, rate limiting, SQL/SSRF/path guards)
 │    └── irongate-recorder (SHA-256 hash-chained JSONL log, replay, stats, exports)
 ├── irongate-inspector  (local loopback HTTP API & dark-mode SPA)
 └── irongate-core       (shared types, Decision, JSON-RPC 2.0 framing)
```

## Design Principles
- **Zero third-party dependencies**: Minimizes supply-chain risk and enables sub-second incremental builds.
- **Protocol purity**: In `irongate proxy` mode, `stdout` carries strictly JSON-RPC 2.0 messages; diagnostics and interactive approval prompts use `stderr` and `CONIN$`/`/dev/tty`.
- **Fail-closed defaults**: Unapproved `require_approval_tools` are blocked unless explicitly approved.
- **Tamper-evident auditing**: Every recorded event chains its SHA-256 digest onto the previous event starting from a 64-zero genesis hash.
