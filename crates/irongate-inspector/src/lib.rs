//! Zero-dependency local HTTP inspector and dark-mode dashboard for IronGate flight logs.

use irongate_core::{json_escape, AuditEvent};
use irongate_recorder::{
    compute_stats, export_csv, export_json, load_events, verify_chain, ChainVerification,
    SessionStats,
};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IronGate — Flight Inspector</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --green:#3fb950; --red:#f85149; --amber:#d29922; --blue:#58a6ff; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); padding:24px; }
  header { display:flex; align-items:center; justify-content:space-between; margin-bottom:20px; border-bottom:1px solid var(--border); padding-bottom:14px; }
  h1 { font-size:20px; letter-spacing:0.5px; }
  .badge { font-size:12px; padding:4px 10px; border-radius:999px; border:1px solid var(--border); font-weight:600; }
  .badge.ok { color:var(--green); border-color:var(--green); background:rgba(63,185,80,.1); }
  .badge.bad { color:var(--red); border-color:var(--red); background:rgba(248,81,73,.1); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px; }
  .card .label { font-size:12px; color:var(--muted); margin-bottom:6px; }
  .card .value { font-size:26px; font-weight:700; }
  .controls { display:flex; gap:10px; margin-bottom:14px; flex-wrap:wrap; }
  input, select, button { background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px 12px; font-size:13px; }
  button { cursor:pointer; }
  button:hover { border-color:var(--blue); }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:8px; overflow:hidden; font-size:13px; }
  th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; }
  tr:last-child td { border-bottom:none; }
  .act { font-weight:600; font-size:11px; padding:2px 7px; border-radius:4px; text-transform:uppercase; }
  .act-allow { color:var(--green); background:rgba(63,185,80,.15); }
  .act-block { color:var(--red); background:rgba(248,81,73,.15); }
  .act-audit_block { color:var(--amber); background:rgba(210,153,34,.15); }
  .act-redact { color:var(--blue); background:rgba(88,166,255,.15); }
  .mono { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; color:var(--muted); }
</style>
</head>
<body>
<header>
  <h1>IronGate — MCP Flight Inspector</h1>
  <span id="chain" class="badge">Checking chain...</span>
</header>
<div class="grid">
  <div class="card"><div class="label">Total Events</div><div class="value" id="s-total">0</div></div>
  <div class="card"><div class="label">Allowed</div><div class="value" style="color:var(--green)" id="s-allow">0</div></div>
  <div class="card"><div class="label">Blocked</div><div class="value" style="color:var(--red)" id="s-block">0</div></div>
  <div class="card"><div class="label">Redacted Events</div><div class="value" style="color:var(--blue)" id="s-redact">0</div></div>
  <div class="card"><div class="label">Secrets Redacted</div><div class="value" style="color:var(--amber)" id="s-secrets">0</div></div>
</div>
<div class="controls">
  <select id="action"><option value="">All actions</option><option value="allow">allow</option><option value="block">block</option><option value="audit_block">audit_block</option><option value="redact">redact</option></select>
  <input id="tool" placeholder="Filter by tool name...">
  <button id="refresh">Refresh</button>
  <label style="display:flex;align-items:center;gap:6px;font-size:13px;color:var(--muted)"><input type="checkbox" id="auto"> Auto-refresh (3s)</label>
  <a href="/api/export?format=csv" download="irongate_events.csv" style="text-decoration:none"><button type="button">Export CSV</button></a>
  <a href="/api/export?format=json" download="irongate_events.json" style="text-decoration:none"><button type="button">Export JSON</button></a>
</div>
<table>
  <thead><tr><th>Seq</th><th>Action</th><th>Direction</th><th>Tool</th><th>Rule</th><th>Secrets</th><th>Reason / Preview</th></tr></thead>
  <tbody id="rows"></tbody>
</table>
<script>
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function load(){
  const st = await fetch('/api/stats').then(r=>r.json());
  document.getElementById('s-total').textContent = st.stats.total_events;
  document.getElementById('s-allow').textContent = st.stats.allowed;
  document.getElementById('s-block').textContent = st.stats.blocked;
  document.getElementById('s-redact').textContent = st.stats.redacted_events;
  document.getElementById('s-secrets').textContent = st.stats.total_secrets_redacted;
  const ch = document.getElementById('chain');
  if (st.chain.valid){ ch.className='badge ok'; ch.textContent='SHA-256 Chain VALID ('+st.chain.total_events+')'; }
  else { ch.className='badge bad'; ch.textContent='CHAIN TAMPERED @ seq '+st.chain.broken_at_seq; }
  const q = new URLSearchParams();
  const a = document.getElementById('action').value;
  const t = document.getElementById('tool').value.trim();
  if (a) q.set('action', a);
  if (t) q.set('tool', t);
  const ev = await fetch('/api/events?'+q.toString()).then(r=>r.json());
  const tb = document.getElementById('rows');
  tb.innerHTML = ev.map(e => // prism-ignore: PRISM-SAST-XSS
    `<tr>
    <td class="mono">#${e.seq}</td>
    <td><span class="act act-${esc(e.action)}">${esc(e.action)}</span></td>
    <td class="mono">${esc(e.direction)}</td>
    <td>${esc(e.tool_name || '-')}</td>
    <td class="mono">${esc(e.rule_id)}</td>
    <td>${e.secrets_redacted}</td>
    <td class="mono">${esc(e.reason || e.payload_preview)}</td>
  </tr>`).join('');
}
document.getElementById('refresh').onclick = load;
document.getElementById('action').onchange = load;
document.getElementById('tool').oninput = load;
let timer = null;
document.getElementById('auto').onchange = (ev) => {
  if (ev.target.checked) timer = setInterval(load, 3000);
  else if (timer) { clearInterval(timer); timer = null; }
};
load();
</script>
</body>
</html>
"#;

/// Start the local loopback HTTP inspector bound to `127.0.0.1:<port>`.
pub fn serve_inspector(log_path: PathBuf, port: u16) -> Result<(), String> {
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr)
        .map_err(|e| format!("failed to bind inspector on {}: {}", addr, e))?;
    eprintln!("IronGate Inspector listening on http://{}", addr);
    eprintln!("Inspecting flight log: {}", log_path.display());

    for stream_res in listener.incoming() {
        let Ok(stream) = stream_res else { continue };
        let _ = handle_connection(stream, &log_path);
    }
    Ok(())
}

/// Dispatch a single HTTP/1.1 GET request into `(status, content_type, body)`.
pub fn dispatch_request(target: &str, log_path: &Path) -> (&'static str, &'static str, String) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match path {
        "/" | "/index.html" => ("200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.to_string()),
        "/api/stats" => {
            let events = load_events(log_path, None, None).unwrap_or_default();
            let stats = compute_stats(&events);
            let chain = verify_chain(log_path).unwrap_or(ChainVerification {
                valid: false,
                total_events: 0,
                broken_at_seq: None,
                reason: Some("log not readable".to_string()),
            });
            ("200 OK", "application/json", stats_to_json(&stats, &chain))
        }
        "/api/events" => {
            let action = query_param(query, "action");
            let tool = query_param(query, "tool");
            let events = load_events(log_path, action.as_deref(), tool.as_deref()).unwrap_or_default();
            ("200 OK", "application/json", events_to_json(&events))
        }
        "/api/export" => {
            let format = query_param(query, "format").unwrap_or_else(|| "json".to_string());
            let events = load_events(log_path, None, None).unwrap_or_default();
            if format.eq_ignore_ascii_case("csv") {
                ("200 OK", "text/csv; charset=utf-8", export_csv(&events))
            } else {
                ("200 OK", "application/json", export_json(&events))
            }
        }
        _ => (
            "404 Not Found",
            "application/json",
            "{\"error\":\"not found\"}".to_string(),
        ),
    }
}

fn handle_connection(mut stream: TcpStream, log_path: &Path) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    // Consume headers.
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    let (status, content_type, body) = if parts.len() >= 2 && parts[0] == "GET" {
        dispatch_request(parts[1], log_path)
    } else {
        ("405 Method Not Allowed", "application/json", "{\"error\":\"method not allowed\"}".to_string())
    };
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.is_empty() {
                return Some(percent_decode_simple(v));
            }
        }
    }
    None
}

fn percent_decode_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val as char);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn stats_to_json(stats: &SessionStats, chain: &ChainVerification) -> String {
    let broken = match chain.broken_at_seq {
        Some(s) => s.to_string(),
        None => "null".to_string(),
    };
    let reason = match &chain.reason {
        Some(r) => format!("\"{}\"", json_escape(r)),
        None => "null".to_string(),
    };
    format!(
        "{{\"stats\":{{\"total_events\":{},\"allowed\":{},\"blocked\":{},\"audit_blocked\":{},\"redacted_events\":{},\"total_secrets_redacted\":{}}},\"chain\":{{\"valid\":{},\"total_events\":{},\"broken_at_seq\":{},\"reason\":{}}}}}",
        stats.total_events,
        stats.allowed,
        stats.blocked,
        stats.audit_blocked,
        stats.redacted_events,
        stats.total_secrets_redacted,
        chain.valid,
        chain.total_events,
        broken,
        reason,
    )
}

fn events_to_json(events: &[AuditEvent]) -> String {
    let items: Vec<String> = events
        .iter()
        .map(|e| {
            format!(
                "{{\"seq\":{},\"timestamp_ms\":{},\"direction\":\"{}\",\"method\":\"{}\",\"tool_name\":\"{}\",\"action\":\"{}\",\"rule_id\":\"{}\",\"reason\":\"{}\",\"secrets_redacted\":{},\"payload_preview\":\"{}\"}}",
                e.seq,
                e.timestamp_ms,
                json_escape(&e.direction),
                json_escape(&e.method),
                json_escape(&e.tool_name),
                json_escape(&e.action),
                json_escape(&e.rule_id),
                json_escape(&e.reason),
                e.secrets_redacted,
                json_escape(&e.payload_preview),
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;
    use irongate_core::now_unix_ms;
    use irongate_recorder::FlightRecorder;

    #[test]
    fn dispatches_html_stats_and_filtered_events() {
        let dir = std::env::temp_dir().join(format!("irongate_insp_{}", now_unix_ms()));
        let log_path = dir.join("flight.jsonl");
        let mut rec = FlightRecorder::open(&log_path).unwrap();
        rec.record("client->server", "tools/call", "bash", "block", "IG-CMD-001", "rm -rf /", 0, "{}")
            .unwrap();
        rec.record("client->server", "tools/call", "read_file", "allow", "OK", "", 0, "{}")
            .unwrap();

        let (st_html, ct_html, body_html) = dispatch_request("/", &log_path);
        assert_eq!(st_html, "200 OK");
        assert!(ct_html.contains("text/html"));
        assert!(body_html.contains("IronGate"));

        let (st_stats, _, body_stats) = dispatch_request("/api/stats", &log_path);
        assert_eq!(st_stats, "200 OK");
        assert!(body_stats.contains("\"blocked\":1"));
        assert!(body_stats.contains("\"valid\":true"));

        let (st_ev, _, body_ev) = dispatch_request("/api/events?action=block", &log_path);
        assert_eq!(st_ev, "200 OK");
        assert!(body_ev.contains("IG-CMD-001"));
        assert!(!body_ev.contains("read_file"));

        let (st_csv, ct_csv, body_csv) = dispatch_request("/api/export?format=csv", &log_path);
        assert_eq!(st_csv, "200 OK");
        assert!(ct_csv.contains("text/csv"));
        assert!(body_csv.contains("seq,timestamp_ms,direction"));

        let (st_404, _, _) = dispatch_request("/missing", &log_path);
        assert_eq!(st_404, "404 Not Found");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
