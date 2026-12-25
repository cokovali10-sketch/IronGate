use irongate_core::now_unix_ms;
use irongate_policy::{PolicyConfig, PolicyEngine};
use irongate_proxy::{FirewallPipeline, ProxyAction};
use irongate_recorder::{compute_stats, load_events, verify_chain, FlightRecorder};
use std::sync::{Arc, Mutex};

#[test]
fn end_to_end_pipeline_records_redacts_blocks_and_approves() {
    let dir = std::env::temp_dir().join(format!("irongate_e2e_{}", now_unix_ms()));
    let log_path = dir.join("flight.jsonl");
    let rec = Arc::new(Mutex::new(FlightRecorder::open(&log_path).unwrap()));

    let cfg = PolicyConfig {
        require_approval_tools: vec!["deploy_prod".to_string()],
        ..PolicyConfig::default()
    };
    let pipe = FirewallPipeline::new(PolicyEngine::new(cfg), Some(rec))
        .with_approval_handler(Arc::new(|call| call.raw_arguments.contains("\"approved\":true")));

    // 1. Secret is redacted and allowed.
    let s_msg = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"note","arguments":{"t":"ghp_1234567890abcdefghijklmnop"}}}"#;
    match pipe.inspect_client_message(s_msg) {
        ProxyAction::Forward { message, secrets_redacted } => {
            assert_eq!(secrets_redacted, 1);
            assert!(message.contains("[REDACTED:GITHUB_TOKEN]"));
        }
        _ => panic!("expected forward with redaction"),
    }

    // 2. Dangerous command is blocked.
    let b_msg = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"bash","arguments":{"cmd":"rm -rf /"}}}"#;
    assert!(matches!(pipe.inspect_client_message(b_msg), ProxyAction::Reject { .. }));

    // 3. Approval-gated tool denied by default, allowed when approved.
    let d_msg = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deploy_prod","arguments":{"env":"prod"}}}"#;
    assert!(matches!(pipe.inspect_client_message(d_msg), ProxyAction::Reject { rule_id, .. } if rule_id == "IG-APPROVAL-DENIED"));

    let a_msg = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"deploy_prod","arguments":{"env":"prod","approved":true}}}"#;
    assert!(matches!(pipe.inspect_client_message(a_msg), ProxyAction::Forward { .. }));

    // 4. Verify SHA-256 flight-recorder chain and stats.
    let check = verify_chain(&log_path).unwrap();
    assert!(check.valid);
    assert_eq!(check.total_events, 4);

    let stats = compute_stats(&load_events(&log_path, None, None).unwrap());
    assert_eq!(stats.blocked, 2);
    assert_eq!(stats.redacted_events, 1);
    assert_eq!(stats.allowed, 1);
    assert_eq!(stats.total_secrets_redacted, 1);

    let _ = std::fs::remove_dir_all(&dir);
}
