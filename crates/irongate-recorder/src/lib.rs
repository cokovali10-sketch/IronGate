//! Tamper-evident hash-chained JSONL flight recorder with pure-Rust SHA-256.

use irongate_core::{extract_json_string, json_escape, now_unix_ms, AuditEvent};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Result of verifying a flight-recorder JSONL file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerification {
    pub valid: bool,
    pub total_events: usize,
    pub broken_at_seq: Option<u64>,
    pub reason: Option<String>,
}

/// Append-only, hash-chained audit recorder.
pub struct FlightRecorder {
    path: PathBuf,
    seq: u64,
    prev_hash: String,
}

impl FlightRecorder {
    /// Open (or create) a flight-recorder JSONL file, resuming chain state if present.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create log dir {}: {}", parent.display(), e))?;
            }
        }
        let mut seq = 0u64;
        let mut prev_hash = GENESIS_HASH.to_string();

        if path.exists() {
            let file = fs::File::open(&path)
                .map_err(|e| format!("failed to open log {}: {}", path.display(), e))?;
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    continue;
                }
                seq += 1;
                if let Some(h) = extract_json_string(&line, "hash") {
                    prev_hash = h;
                }
            }
        }

        Ok(Self {
            path,
            seq,
            prev_hash,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Record a new event, chaining its SHA-256 hash onto the previous event.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        direction: &str,
        method: &str,
        tool_name: &str,
        action: &str,
        rule_id: &str,
        reason: &str,
        secrets_redacted: usize,
        payload_preview: &str,
    ) -> Result<AuditEvent, String> {
        self.seq += 1;
        let ts = now_unix_ms();
        let preview: String = payload_preview.chars().take(240).collect();

        let canonical = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.seq,
            ts,
            direction,
            method,
            tool_name,
            action,
            rule_id,
            reason,
            secrets_redacted,
            preview,
            self.prev_hash
        );
        let hash = sha256_hex(canonical.as_bytes());
        let event = AuditEvent {
            seq: self.seq,
            timestamp_ms: ts,
            direction: direction.to_string(),
            method: method.to_string(),
            tool_name: tool_name.to_string(),
            action: action.to_string(),
            rule_id: rule_id.to_string(),
            reason: reason.to_string(),
            secrets_redacted,
            payload_preview: preview,
            prev_hash: self.prev_hash.clone(),
            hash: hash.clone(),
        };

        let line = format!(
            "{{\"seq\":{},\"timestamp_ms\":{},\"direction\":\"{}\",\"method\":\"{}\",\"tool_name\":\"{}\",\"action\":\"{}\",\"rule_id\":\"{}\",\"reason\":\"{}\",\"secrets_redacted\":{},\"payload_preview\":\"{}\",\"prev_hash\":\"{}\",\"hash\":\"{}\"}}\n",
            event.seq,
            event.timestamp_ms,
            json_escape(&event.direction),
            json_escape(&event.method),
            json_escape(&event.tool_name),
            json_escape(&event.action),
            json_escape(&event.rule_id),
            json_escape(&event.reason),
            event.secrets_redacted,
            json_escape(&event.payload_preview),
            event.prev_hash,
            event.hash,
        );

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("failed to write log {}: {}", self.path.display(), e))?;
        file.write_all(line.as_bytes())
            .map_err(|e| format!("failed to append event: {}", e))?;

        self.prev_hash = hash;
        Ok(event)
    }
}

/// Verify the integrity of an entire flight-recorder JSONL hash chain.
pub fn verify_chain(path: &Path) -> Result<ChainVerification, String> {
    let file = fs::File::open(path)
        .map_err(|e| format!("failed to open log {}: {}", path.display(), e))?;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut count = 0usize;

    for (idx, line_res) in BufReader::new(file).lines().enumerate() {
        let line = line_res.map_err(|e| format!("read error at line {}: {}", idx + 1, e))?;
        if line.trim().is_empty() {
            continue;
        }
        count += 1;
        let seq = count as u64;

        let prev_hash = extract_json_string(&line, "prev_hash").unwrap_or_default();
        if prev_hash != expected_prev {
            return Ok(ChainVerification {
                valid: false,
                total_events: count,
                broken_at_seq: Some(seq),
                reason: Some("prev_hash mismatch (chain broken or reordered)".to_string()),
            });
        }

        let ts = extract_u128_field(&line, "timestamp_ms").unwrap_or(0);
        let direction = extract_json_string(&line, "direction").unwrap_or_default();
        let method = extract_json_string(&line, "method").unwrap_or_default();
        let tool_name = extract_json_string(&line, "tool_name").unwrap_or_default();
        let action = extract_json_string(&line, "action").unwrap_or_default();
        let rule_id = extract_json_string(&line, "rule_id").unwrap_or_default();
        let reason = extract_json_string(&line, "reason").unwrap_or_default();
        let secrets_redacted = extract_u128_field(&line, "secrets_redacted").unwrap_or(0) as usize;
        let preview = extract_json_string(&line, "payload_preview").unwrap_or_default();
        let stored_hash = extract_json_string(&line, "hash").unwrap_or_default();

        let canonical = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            seq, ts, direction, method, tool_name, action, rule_id, reason, secrets_redacted, preview, prev_hash
        );
        let computed = sha256_hex(canonical.as_bytes());
        if computed != stored_hash {
            return Ok(ChainVerification {
                valid: false,
                total_events: count,
                broken_at_seq: Some(seq),
                reason: Some("hash mismatch (event content tampered)".to_string()),
            });
        }
        expected_prev = stored_hash;
    }

    Ok(ChainVerification {
        valid: true,
        total_events: count,
        broken_at_seq: None,
        reason: None,
    })
}

/// Aggregated statistics for a flight-recorder session log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub total_events: usize,
    pub allowed: usize,
    pub blocked: usize,
    pub audit_blocked: usize,
    pub redacted_events: usize,
    pub total_secrets_redacted: usize,
}

/// Load recorded events from a JSONL flight log with optional action/tool filters.
pub fn load_events(
    path: &Path,
    action_filter: Option<&str>,
    tool_filter: Option<&str>,
) -> Result<Vec<AuditEvent>, String> {
    let file = fs::File::open(path)
        .map_err(|e| format!("failed to open log {}: {}", path.display(), e))?;
    let mut events = Vec::new();
    for (idx, line_res) in BufReader::new(file).lines().enumerate() {
        let line = line_res.map_err(|e| format!("read error at line {}: {}", idx + 1, e))?;
        if line.trim().is_empty() {
            continue;
        }
        let seq = extract_u128_field(&line, "seq").unwrap_or((idx + 1) as u128) as u64;
        let timestamp_ms = extract_u128_field(&line, "timestamp_ms").unwrap_or(0);
        let direction = extract_json_string(&line, "direction").unwrap_or_default();
        let method = extract_json_string(&line, "method").unwrap_or_default();
        let tool_name = extract_json_string(&line, "tool_name").unwrap_or_default();
        let action = extract_json_string(&line, "action").unwrap_or_default();
        let rule_id = extract_json_string(&line, "rule_id").unwrap_or_default();
        let reason = extract_json_string(&line, "reason").unwrap_or_default();
        let secrets_redacted = extract_u128_field(&line, "secrets_redacted").unwrap_or(0) as usize;
        let payload_preview = extract_json_string(&line, "payload_preview").unwrap_or_default();
        let prev_hash = extract_json_string(&line, "prev_hash").unwrap_or_default();
        let hash = extract_json_string(&line, "hash").unwrap_or_default();

        if let Some(af) = action_filter {
            if !action.eq_ignore_ascii_case(af) {
                continue;
            }
        }
        if let Some(tf) = tool_filter {
            if !tool_name.to_ascii_lowercase().contains(&tf.to_ascii_lowercase()) {
                continue;
            }
        }

        events.push(AuditEvent {
            seq,
            timestamp_ms,
            direction,
            method,
            tool_name,
            action,
            rule_id,
            reason,
            secrets_redacted,
            payload_preview,
            prev_hash,
            hash,
        });
    }
    Ok(events)
}

/// Compute aggregate counts across a slice of recorded events.
pub fn compute_stats(events: &[AuditEvent]) -> SessionStats {
    let mut stats = SessionStats {
        total_events: events.len(),
        ..SessionStats::default()
    };
    for e in events {
        match e.action.as_str() {
            "allow" => stats.allowed += 1,
            "block" => stats.blocked += 1,
            "audit_block" => stats.audit_blocked += 1,
            "redact" => stats.redacted_events += 1,
            _ => {}
        }
        stats.total_secrets_redacted += e.secrets_redacted;
    }
    stats
}

/// Export recorded events as a RFC 4180 CSV string.
pub fn export_csv(events: &[AuditEvent]) -> String {
    let mut out = String::from("seq,timestamp_ms,direction,method,tool_name,action,rule_id,secrets_redacted,reason\n");
    for e in events {
        let reason = e.reason.replace('"', "\"\"");
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},\"{}\"\n",
            e.seq, e.timestamp_ms, e.direction, e.method, e.tool_name, e.action, e.rule_id, e.secrets_redacted, reason
        ));
    }
    out
}

/// Export recorded events as a JSON array string.
pub fn export_json(events: &[AuditEvent]) -> String {
    let items: Vec<String> = events
        .iter()
        .map(|e| {
            format!(
                "{{\"seq\":{},\"timestamp_ms\":{},\"direction\":\"{}\",\"method\":\"{}\",\"tool_name\":\"{}\",\"action\":\"{}\",\"rule_id\":\"{}\",\"reason\":\"{}\",\"secrets_redacted\":{},\"prev_hash\":\"{}\",\"hash\":\"{}\"}}",
                e.seq,
                e.timestamp_ms,
                json_escape(&e.direction),
                json_escape(&e.method),
                json_escape(&e.tool_name),
                json_escape(&e.action),
                json_escape(&e.rule_id),
                json_escape(&e.reason),
                e.secrets_redacted,
                e.prev_hash,
                e.hash,
            )
        })
        .collect();
    format!("[\n  {}\n]\n", items.join(",\n  "))
}

/// Render a Markdown security audit summary suitable for PRs or reports.
pub fn render_markdown_report(stats: &SessionStats, chain: &ChainVerification, events: &[AuditEvent]) -> String {
    let status = if chain.valid {
        format!("VALID ({} events verified)", chain.total_events)
    } else {
        format!("TAMPERED at seq {:?}", chain.broken_at_seq)
    };
    let mut out = format!(
        "# IronGate Security Audit Report\n\n\
        - **Chain Integrity:** {}\n\
        - **Total Events:** {}\n\
        - **Allowed:** {}\n\
        - **Blocked:** {}\n\
        - **Audit-Blocked:** {}\n\
        - **Redacted Events:** {}\n\
        - **Secrets Redacted:** {}\n\n\
        ## Events\n\n\
        | Seq | Action | Tool | Rule | Secrets | Reason |\n\
        |---|---|---|---|---|---|\n",
        status,
        stats.total_events,
        stats.allowed,
        stats.blocked,
        stats.audit_blocked,
        stats.redacted_events,
        stats.total_secrets_redacted,
    );
    for e in events {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            e.seq,
            e.action,
            if e.tool_name.is_empty() { "-" } else { &e.tool_name },
            e.rule_id,
            e.secrets_redacted,
            e.reason.replace('|', "\\|"),
        ));
    }
    out
}

fn extract_u128_field(json: &str, key: &str) -> Option<u128> {
    let needle = format!("\"{}\":", key);
    let pos = json.find(&needle)?;
    let num: String = json[pos + needle.len()..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    num.parse().ok()
}

/// Pure-Rust FIPS 180-4 SHA-256 returning lowercase 64-char hex.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{:08x}", word));
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn recorder_chains_and_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("irongate_rec_{}", now_unix_ms()));
        let log_path = dir.join("flight.jsonl");

        let mut rec = FlightRecorder::open(&log_path).expect("open recorder");
        rec.record("client->server", "tools/call", "read_file", "allow", "OK", "", 0, "{}")
            .unwrap();
        rec.record("client->server", "tools/call", "bash", "block", "IG-CMD-001", "rm -rf /", 0, "{}")
            .unwrap();

        let ok = verify_chain(&log_path).expect("verify ok");
        assert!(ok.valid);
        assert_eq!(ok.total_events, 2);

        // Tamper with the log file.
        let data = fs::read_to_string(&log_path).unwrap().replace("allow", "tampr");
        fs::write(&log_path, data).unwrap();
        let bad = verify_chain(&log_path).expect("verify tampered");
        assert!(!bad.valid);
        assert_eq!(bad.broken_at_seq, Some(1));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_filters_and_computes_stats() {
        let dir = std::env::temp_dir().join(format!("irongate_stats_{}", now_unix_ms()));
        let log_path = dir.join("flight.jsonl");

        let mut rec = FlightRecorder::open(&log_path).expect("open recorder");
        rec.record("client->server", "tools/call", "read_file", "allow", "OK", "", 0, "{}")
            .unwrap();
        rec.record("client->server", "tools/call", "bash", "block", "IG-CMD-001", "rm -rf /", 1, "{}")
            .unwrap();
        rec.record("server->client", "response", "", "redact", "IG-SECRET-OUT", "secret", 2, "{}")
            .unwrap();

        let all = load_events(&log_path, None, None).unwrap();
        let stats = compute_stats(&all);
        assert_eq!(stats.total_events, 3);
        assert_eq!(stats.allowed, 1);
        assert_eq!(stats.blocked, 1);
        assert_eq!(stats.redacted_events, 1);
        assert_eq!(stats.total_secrets_redacted, 3);

        let blocked_only = load_events(&log_path, Some("block"), Some("bash")).unwrap();
        assert_eq!(blocked_only.len(), 1);
        assert_eq!(blocked_only[0].rule_id, "IG-CMD-001");

        let _ = fs::remove_dir_all(&dir);
    }
}
