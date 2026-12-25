//! Core types, decision model, and lightweight JSON helpers for IronGate.

use std::time::{SystemTime, UNIX_EPOCH};

/// Operating mode of the IronGate firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallMode {
    /// Block denied tool calls and return JSON-RPC error responses.
    Enforce,
    /// Log policy violations without blocking execution.
    Audit,
}

impl FirewallMode {
    pub fn as_str(self) -> &'static str {
        match self {
            FirewallMode::Enforce => "enforce",
            FirewallMode::Audit => "audit",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "enforce" => Some(FirewallMode::Enforce),
            "audit" => Some(FirewallMode::Audit),
            _ => None,
        }
    }
}

/// Risk severity for policy violations and secret detections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// Result of evaluating a tool call or message against firewall policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Redact {
        findings_count: usize,
    },
    Block {
        rule_id: String,
        severity: Severity,
        reason: String,
    },
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Redact { .. } => "redact",
            Decision::Block { .. } => "block",
        }
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self, Decision::Block { .. })
    }
}

/// Parsed MCP `tools/call` request extracted from a JSON-RPC 2.0 frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallRequest {
    pub id: String,
    pub tool_name: String,
    pub raw_arguments: String,
}

/// Single tamper-evident audit event persisted by the flight recorder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp_ms: u128,
    pub direction: String,
    pub method: String,
    pub tool_name: String,
    pub action: String,
    pub rule_id: String,
    pub reason: String,
    pub secrets_redacted: usize,
    pub payload_preview: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Current UNIX timestamp in milliseconds.
pub fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Escape a string for safe JSON output (RFC 8259).
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Extract a string value for a JSON key (lightweight, non-allocating scan).
/// Handles escaped quotes and skips whitespace around `:`.
pub fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let mut search_from = 0;
    while let Some(rel) = json[search_from..].find(&needle) {
        let key_end = search_from + rel + needle.len();
        let rest = json[key_end..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val_rest = after_colon.trim_start();
            if let Some(inner) = val_rest.strip_prefix('"') {
                return Some(parse_json_string_body(inner));
            }
        }
        search_from = key_end;
    }
    None
}

/// Extract a raw JSON `id` token (string or integer) for JSON-RPC error replies.
pub fn extract_json_id(json: &str) -> String {
    let needle = "\"id\"";
    if let Some(pos) = json.find(needle) {
        let rest = json[pos + needle.len()..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val = after_colon.trim_start();
            if let Some(inner) = val.strip_prefix('"') {
                let s = parse_json_string_body(inner);
                return format!("\"{}\"", json_escape(&s));
            }
            let num: String = val
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '-')
                .collect();
            if !num.is_empty() {
                return num;
            }
        }
    }
    "null".to_string()
}

/// Extract a raw JSON object slice for `"arguments": { ... }` if present.
pub fn extract_json_object(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let pos = json.find(&needle)?;
    let rest = json[pos + needle.len()..].trim_start();
    let after_colon = rest.strip_prefix(':')?.trim_start();
    if !after_colon.starts_with('{') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in after_colon.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(after_colon[..=idx].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

/// Parse an MCP `tools/call` JSON-RPC message if applicable.
pub fn parse_tool_call(json: &str) -> Option<ToolCallRequest> {
    let method = extract_json_string(json, "method")?;
    if method != "tools/call" {
        return None;
    }
    let params = extract_json_object(json, "params")?;
    let tool_name = extract_json_string(&params, "name")?;
    let raw_arguments = extract_json_object(&params, "arguments").unwrap_or_else(|| "{}".to_string());
    let id = extract_json_id(json);
    Some(ToolCallRequest {
        id,
        tool_name,
        raw_arguments,
    })
}

/// Build a JSON-RPC 2.0 error response frame.
pub fn jsonrpc_error(id_raw: &str, code: i32, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{},\"message\":\"{}\"}}}}",
        id_raw,
        code,
        json_escape(message)
    )
}

fn parse_json_string_body(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('/') => out.push('/'),
                Some(other) => out.push(other),
                None => break,
            },
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mcp_tool_call() {
        let msg = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"run_shell","arguments":{"cmd":"ls -la"}}}"#;
        let call = parse_tool_call(msg).expect("should parse tool call");
        assert_eq!(call.id, "7");
        assert_eq!(call.tool_name, "run_shell");
        assert!(call.raw_arguments.contains("ls -la"));
    }

    #[test]
    fn ignores_non_tool_call_methods() {
        let msg = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        assert!(parse_tool_call(msg).is_none());
    }

    #[test]
    fn escapes_json_strings_safely() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
