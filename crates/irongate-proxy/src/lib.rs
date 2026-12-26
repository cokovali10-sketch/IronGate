//! Transparent MCP stdio and HTTP firewall proxy pipeline.

pub mod http_proxy;

use irongate_core::{
    extract_json_id, extract_json_string, jsonrpc_error, parse_tool_call, Decision, FirewallMode,
    ToolCallRequest,
};
use irongate_policy::PolicyEngine;
use irongate_recorder::FlightRecorder;
use irongate_redact::SecretRedactor;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

/// Callback invoked when a tool call matches `require_approval_tools`.
pub type ApprovalCallback = Arc<dyn Fn(&ToolCallRequest) -> bool + Send + Sync>;

/// Outcome of inspecting a single client -> server MCP JSON-RPC frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyAction {
    /// Forward the (possibly secret-redacted) message to the downstream MCP server.
    Forward { message: String, secrets_redacted: usize },
    /// Block the message and reply directly to the client with a JSON-RPC error.
    Reject { error_response: String, rule_id: String, reason: String },
}

/// Core IronGate inspection engine coordinating redaction, policy checks, and recording.
pub struct FirewallPipeline {
    pub policy: PolicyEngine,
    pub redactor: SecretRedactor,
    pub recorder: Option<Arc<Mutex<FlightRecorder>>>,
    pub approval_handler: Option<ApprovalCallback>,
}

impl FirewallPipeline {
    pub fn new(policy: PolicyEngine, recorder: Option<Arc<Mutex<FlightRecorder>>>) -> Self {
        Self {
            policy,
            redactor: SecretRedactor::new(),
            recorder,
            approval_handler: None,
        }
    }

    pub fn with_approval_handler(mut self, handler: ApprovalCallback) -> Self {
        self.approval_handler = Some(handler);
        self
    }

    /// Inspect an outbound MCP client -> server JSON-RPC line.
    pub fn inspect_client_message(&self, line: &str) -> ProxyAction {
        let method = extract_json_string(line, "method").unwrap_or_else(|| "unknown".to_string());

        let (sanitized, secrets_count) = if self.policy.config.redact_secrets {
            let res = self.redactor.redact(line);
            (res.sanitized, res.findings.len())
        } else {
            (line.to_string(), 0)
        };

        if let Some(call) = parse_tool_call(&sanitized) {
            let decision = self.policy.evaluate(&call);
            if let Decision::Block { rule_id, reason, .. } = decision {
                let action_str = match self.policy.config.mode {
                    FirewallMode::Enforce => "block",
                    FirewallMode::Audit => "audit_block",
                };
                self.log_event(
                    "client->server",
                    &method,
                    &call.tool_name,
                    action_str,
                    &rule_id,
                    &reason,
                    secrets_count,
                    &sanitized,
                );
                if self.policy.config.mode == FirewallMode::Enforce {
                    let msg = format!("Blocked by IronGate [{}]: {}", rule_id, reason);
                    return ProxyAction::Reject {
                        error_response: jsonrpc_error(&call.id, -32001, &msg),
                        rule_id,
                        reason,
                    };
                }
                return ProxyAction::Forward {
                    message: sanitized,
                    secrets_redacted: secrets_count,
                };
            }

            if self.policy.requires_approval(&call.tool_name) {
                let approved = self
                    .approval_handler
                    .as_ref()
                    .map(|cb| cb(&call))
                    .unwrap_or(false);
                if !approved {
                    let rule_id = "IG-APPROVAL-DENIED".to_string();
                    let reason = format!("Tool '{}' requires human approval", call.tool_name);
                    self.log_event(
                        "client->server",
                        &method,
                        &call.tool_name,
                        "block",
                        &rule_id,
                        &reason,
                        secrets_count,
                        &sanitized,
                    );
                    if self.policy.config.mode == FirewallMode::Enforce {
                        let msg = format!("Blocked by IronGate [{}]: {}", rule_id, reason);
                        return ProxyAction::Reject {
                            error_response: jsonrpc_error(&call.id, -32002, &msg),
                            rule_id,
                            reason,
                        };
                    }
                }
            }

            let action_str = if secrets_count > 0 { "redact" } else { "allow" };
            self.log_event(
                "client->server",
                &method,
                &call.tool_name,
                action_str,
                "OK",
                "",
                secrets_count,
                &sanitized,
            );
            return ProxyAction::Forward {
                message: sanitized,
                secrets_redacted: secrets_count,
            };
        }

        // Non-tool-call frames (initialize, tools/list, etc.) are still redacted and logged.
        let id_raw = extract_json_id(&sanitized);
        let _ = id_raw;
        self.log_event(
            "client->server",
            &method,
            "",
            if secrets_count > 0 { "redact" } else { "allow" },
            "OK",
            "",
            secrets_count,
            &sanitized,
        );
        ProxyAction::Forward {
            message: sanitized,
            secrets_redacted: secrets_count,
        }
    }

    /// Inspect a server -> client MCP JSON-RPC line (redacts secrets before entering LLM context).
    pub fn inspect_server_message(&self, line: &str) -> (String, usize) {
        let (sanitized, secrets_count) = if self.policy.config.redact_secrets {
            let res = self.redactor.redact(line);
            (res.sanitized, res.findings.len())
        } else {
            (line.to_string(), 0)
        };
        if secrets_count > 0 {
            self.log_event(
                "server->client",
                "response",
                "",
                "redact",
                "IG-SECRET-OUT",
                "Redacted secret(s) from server output",
                secrets_count,
                &sanitized,
            );
        }
        (sanitized, secrets_count)
    }

    #[allow(clippy::too_many_arguments)]
    fn log_event(
        &self,
        direction: &str,
        method: &str,
        tool_name: &str,
        action: &str,
        rule_id: &str,
        reason: &str,
        secrets_redacted: usize,
        preview: &str,
    ) {
        if let Some(ref rec) = self.recorder {
            if let Ok(mut guard) = rec.lock() {
                let _ = guard.record(
                    direction,
                    method,
                    tool_name,
                    action,
                    rule_id,
                    reason,
                    secrets_redacted,
                    preview,
                );
            }
        }
    }
}

/// Run a transparent stdio MCP proxy wrapping `cmd` + `args`.
pub fn run_stdio_proxy(
    pipeline: Arc<FirewallPipeline>,
    cmd: &str,
    args: &[String],
) -> Result<i32, String> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn MCP server '{}': {}", cmd, e))?;

    let mut child_stdin = child.stdin.take().ok_or("failed to open child stdin")?;
    let child_stdout = child.stdout.take().ok_or("failed to open child stdout")?;

    let out_pipeline = Arc::clone(&pipeline);
    let stdout_handle = thread::spawn(move || {
        let stdout = std::io::stdout();
        let mut out_lock = stdout.lock();
        let reader = BufReader::new(child_stdout);
        for line_res in reader.lines() {
            let Ok(line) = line_res else { break };
            let (sanitized, _) = out_pipeline.inspect_server_message(&line);
            let _ = writeln!(out_lock, "{}", sanitized);
            let _ = out_lock.flush();
        }
    });

    let stdin = std::io::stdin();
    let reader = BufReader::new(stdin.lock());
    for line_res in reader.lines() {
        let Ok(line) = line_res else { break };
        if line.trim().is_empty() {
            continue;
        }
        match pipeline.inspect_client_message(&line) {
            ProxyAction::Forward { message, .. } => {
                if writeln!(child_stdin, "{}", message).is_err() {
                    break;
                }
                let _ = child_stdin.flush();
            }
            ProxyAction::Reject { error_response, .. } => {
                let stdout = std::io::stdout();
                let mut out_lock = stdout.lock();
                let _ = writeln!(out_lock, "{}", error_response);
                let _ = out_lock.flush();
            }
        }
    }

    drop(child_stdin);
    let _ = stdout_handle.join();
    let status = child
        .wait()
        .map_err(|e| format!("failed waiting on child MCP server: {}", e))?;
    Ok(status.code().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use irongate_policy::PolicyConfig;

    #[test]
    fn blocks_dangerous_tool_call_in_enforce_mode() {
        let pipe = FirewallPipeline::new(PolicyEngine::new(PolicyConfig::default()), None);
        let msg = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"shell","arguments":{"cmd":"rm -rf /"}}}"#;
        match pipe.inspect_client_message(msg) {
            ProxyAction::Reject { error_response, rule_id, .. } => {
                assert_eq!(rule_id, "IG-CMD-001");
                assert!(error_response.contains("\"id\":9"));
                assert!(error_response.contains("-32001"));
            }
            _ => panic!("expected reject"),
        }
    }

    #[test]
    fn redacts_secret_in_server_output() {
        let pipe = FirewallPipeline::new(PolicyEngine::new(PolicyConfig::default()), None);
        let (clean, count) = pipe.inspect_server_message("token=ghp_1234567890abcdefghijklmnop");
        assert_eq!(count, 1);
        assert!(clean.contains("[REDACTED:GITHUB_TOKEN]"));
        assert!(!clean.contains("1234567890abcdefghijklmnop"));
    }

    #[test]
    fn allows_in_audit_mode_even_when_rule_matches() {
        let cfg = PolicyConfig {
            mode: FirewallMode::Audit,
            ..PolicyConfig::default()
        };
        let pipe = FirewallPipeline::new(PolicyEngine::new(cfg), None);
        let msg = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell","arguments":{"cmd":"DROP TABLE users"}}}"#;
        assert!(matches!(
            pipe.inspect_client_message(msg),
            ProxyAction::Forward { .. }
        ));
    }
}
