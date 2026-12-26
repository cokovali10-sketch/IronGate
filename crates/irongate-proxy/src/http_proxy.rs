//! Zero-dependency HTTP MCP proxy (JSON-RPC 2.0 over HTTP/1.1 POST).

use crate::{FirewallPipeline, ProxyAction};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

/// Parse an `http://host:port/path` URL into `(host_port, path)`.
pub fn parse_http_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// upstreams are supported in zero-dep mode: '{}'", url))?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host_port.is_empty() {
        return Err(format!("missing host in upstream URL '{}'", url));
    }
    let hp = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{}:80", host_port)
    };
    Ok((hp, path.to_string()))
}

/// Start a local HTTP MCP firewall listening on `listen_addr` and forwarding to `upstream_url`.
pub fn run_http_proxy(
    pipeline: Arc<FirewallPipeline>,
    listen_addr: &str,
    upstream_url: &str,
) -> Result<(), String> {
    let (upstream_hp, upstream_path) = parse_http_url(upstream_url)?;
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind HTTP proxy on {}: {}", listen_addr, e))?;
    eprintln!(
        "IronGate HTTP MCP proxy listening on http://{} -> {}",
        listen_addr, upstream_url
    );

    for stream_res in listener.incoming() {
        let Ok(stream) = stream_res else { continue };
        let pipe = Arc::clone(&pipeline);
        let hp = upstream_hp.clone();
        let path = upstream_path.clone();
        std::thread::spawn(move || {
            let _ = handle_http_client(stream, &pipe, &hp, &path);
        });
    }
    Ok(())
}

fn handle_http_client(
    mut client: TcpStream,
    pipeline: &FirewallPipeline,
    upstream_hp: &str,
    upstream_path: &str,
) -> std::io::Result<()> {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_http_json(&mut client, "400 Bad Request", "{\"error\":\"bad request\"}");
    }
    let method = parts[0];
    let req_path = parts[1];

    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }

    if method == "GET" && req_path == "/healthz" {
        return write_http_json(&mut client, "200 OK", "{\"status\":\"ok\",\"proxy\":\"irongate\"}");
    }

    if method != "POST" {
        return write_http_json(
            &mut client,
            "405 Method Not Allowed",
            "{\"error\":\"only POST JSON-RPC and GET /healthz are supported\"}",
        );
    }

    if content_length > pipeline.policy.config.max_payload_bytes {
        return write_http_json(
            &mut client,
            "413 Payload Too Large",
            "{\"error\":\"payload exceeds max_payload_bytes\"}",
        );
    }

    let mut body_buf = vec![0u8; content_length];
    reader.read_exact(&mut body_buf)?;
    let body = String::from_utf8_lossy(&body_buf).to_string();

    match pipeline.inspect_client_message(&body) {
        ProxyAction::Reject { error_response, .. } => {
            write_http_json(&mut client, "403 Forbidden", &error_response)
        }
        ProxyAction::Forward { message, .. } => {
            match forward_to_upstream(upstream_hp, upstream_path, &message) {
                Ok((status, resp_body)) => {
                    let (sanitized, _) = pipeline.inspect_server_message(&resp_body);
                    write_http_json(&mut client, &status, &sanitized)
                }
                Err(e) => write_http_json(
                    &mut client,
                    "502 Bad Gateway",
                    &format!("{{\"error\":\"upstream error: {}\"}}", irongate_core::json_escape(&e)),
                ),
            }
        }
    }
}

fn forward_to_upstream(host_port: &str, path: &str, body: &str) -> Result<(String, String), String> {
    let mut upstream = TcpStream::connect(host_port)
        .map_err(|e| format!("connect {} failed: {}", host_port, e))?;
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        host_port,
        body.len(),
        body
    );
    upstream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {}", e))?;
    upstream.flush().map_err(|e| format!("flush failed: {}", e))?;

    let mut raw = String::new();
    upstream
        .read_to_string(&mut raw)
        .map_err(|e| format!("read failed: {}", e))?;
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_once(' ').map(|(_, s)| s.to_string()))
        .unwrap_or_else(|| "200 OK".to_string());
    Ok((status, resp_body.to_string()))
}

fn write_http_json(stream: &mut TcpStream, status: &str, body: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_upstream_urls() {
        let (hp, p) = parse_http_url("http://127.0.0.1:8080/mcp").unwrap();
        assert_eq!(hp, "127.0.0.1:8080");
        assert_eq!(p, "/mcp");

        let (hp2, p2) = parse_http_url("http://localhost").unwrap();
        assert_eq!(hp2, "localhost:80");
        assert_eq!(p2, "/");

        assert!(parse_http_url("https://example.com/mcp").is_err());
    }
}
