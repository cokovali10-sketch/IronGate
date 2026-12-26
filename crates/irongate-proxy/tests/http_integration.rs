use irongate_policy::{PolicyConfig, PolicyEngine};
use irongate_proxy::http_proxy::run_http_proxy;
use irongate_proxy::FirewallPipeline;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn post_json(addr: &str, body: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).expect("connect proxy");
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        addr,
        body.len(),
        body
    );
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head.lines().next().unwrap_or("").to_string();
    (status, resp_body.to_string())
}

#[test]
fn http_proxy_blocks_dangerous_and_redacts_secrets_roundtrip() {
    // 1. Mock upstream MCP server returning a secret.
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap().to_string();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = upstream.accept() {
            let mut r = BufReader::new(stream.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut buf = vec![0u8; len];
            let _ = r.read_exact(&mut buf);
            let resp_body = r#"{"jsonrpc":"2.0","id":1,"result":{"text":"leaked=ghp_1234567890abcdefghijklmnop"}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    // 2. Pick a free port for IronGate HTTP proxy.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let pipe = Arc::new(FirewallPipeline::new(PolicyEngine::new(PolicyConfig::default()), None));
    let pa = proxy_addr.clone();
    let ua = format!("http://{}/mcp", upstream_addr);
    thread::spawn(move || {
        let _ = run_http_proxy(pipe, &pa, &ua);
    });
    thread::sleep(Duration::from_millis(80));

    // 3. Dangerous command must be blocked with 403 Forbidden.
    let (st_block, body_block) = post_json(
        &proxy_addr,
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"bash","arguments":{"cmd":"rm -rf /"}}}"#,
    );
    assert!(st_block.contains("403"), "expected 403, got {}", st_block);
    assert!(body_block.contains("IG-CMD-001"));

    // 4. Safe call reaches upstream, and leaked secret in upstream response is redacted!
    let (st_ok, body_ok) = post_json(
        &proxy_addr,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/main.rs"}}}"#,
    );
    assert!(st_ok.contains("200"), "expected 200, got {}", st_ok);
    assert!(body_ok.contains("[REDACTED:GITHUB_TOKEN]"));
    assert!(!body_ok.contains("1234567890abcdefghijklmnop"));
}
