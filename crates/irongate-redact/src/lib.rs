//! Secret detection and redaction engine for IronGate.
//!
//! Scans inbound and outbound MCP payloads for high-confidence credentials
//! and replaces them with deterministic redaction placeholders before they
//! reach an LLM context window or audit log.

/// Categories of secrets detected by [`SecretRedactor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    GitHubToken,
    OpenAiKey,
    AnthropicKey,
    AwsAccessKey,
    GoogleApiKey,
    SlackToken,
    StripeKey,
    PrivateKeyBlock,
    JwtToken,
    BearerToken,
    EncodedSecret,
    ConnectionPassword,
    HighEntropyAssignment,
}

impl SecretKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SecretKind::GitHubToken => "GITHUB_TOKEN",
            SecretKind::OpenAiKey => "OPENAI_KEY",
            SecretKind::AnthropicKey => "ANTHROPIC_KEY",
            SecretKind::AwsAccessKey => "AWS_ACCESS_KEY",
            SecretKind::GoogleApiKey => "GOOGLE_API_KEY",
            SecretKind::SlackToken => "SLACK_TOKEN",
            SecretKind::StripeKey => "STRIPE_KEY",
            SecretKind::PrivateKeyBlock => "PRIVATE_KEY",
            SecretKind::JwtToken => "JWT_TOKEN",
            SecretKind::BearerToken => "BEARER_TOKEN",
            SecretKind::EncodedSecret => "ENCODED_SECRET",
            SecretKind::ConnectionPassword => "CONNECTION_PASSWORD",
            SecretKind::HighEntropyAssignment => "HIGH_ENTROPY_SECRET",
        }
    }
}

/// A single redacted secret finding (never stores the raw secret value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: SecretKind,
    pub start: usize,
    pub end: usize,
    pub preview: String,
}

/// Result of running [`SecretRedactor::redact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionResult {
    pub sanitized: String,
    pub findings: Vec<Finding>,
}

/// Prefix-based, zero-dependency secret scanner and redactor.
#[derive(Debug, Default)]
pub struct SecretRedactor;

impl SecretRedactor {
    pub fn new() -> Self {
        Self
    }

    /// Detect and redact all known secret formats in `input`.
    pub fn redact(&self, input: &str) -> RedactionResult {
        let mut current = input.to_string();
        let mut findings = Vec::new();

        // 1. Redact PEM private key blocks first.
        while let Some(start) = current.find("-----BEGIN ") {
            if let Some(hdr_end) = current[start..].find("PRIVATE KEY-----") {
                let end_marker = "PRIVATE KEY-----";
                let after_hdr = start + hdr_end + end_marker.len();
                let block_end = current[after_hdr..]
                    .find("-----END ")
                    .and_then(|rel| {
                        let e_start = after_hdr + rel;
                        current[e_start..].find("-----").map(|_| {
                            current[e_start..]
                                .find(end_marker)
                                .map(|m| e_start + m + end_marker.len())
                                .unwrap_or(current.len())
                        })
                    })
                    .unwrap_or(current.len());
                findings.push(Finding {
                    kind: SecretKind::PrivateKeyBlock,
                    start,
                    end: block_end,
                    preview: "-----BEGIN *** PRIVATE KEY-----".to_string(),
                });
                current.replace_range(start..block_end, "[REDACTED:PRIVATE_KEY]");
            } else {
                break;
            }
        }

        // 2. Prefix-matched API keys and tokens.
        let rules: &[(&str, SecretKind, usize)] = &[
            ("github_pat_", SecretKind::GitHubToken, 30),
            ("ghp_", SecretKind::GitHubToken, 20),
            ("gho_", SecretKind::GitHubToken, 20),
            ("ghu_", SecretKind::GitHubToken, 20),
            ("ghs_", SecretKind::GitHubToken, 20),
            ("ghr_", SecretKind::GitHubToken, 20),
            ("sk-ant-", SecretKind::AnthropicKey, 20),
            ("sk_live_", SecretKind::StripeKey, 20),
            ("rk_live_", SecretKind::StripeKey, 20),
            ("sk-", SecretKind::OpenAiKey, 20),
            ("AKIA", SecretKind::AwsAccessKey, 20),
            ("AIza", SecretKind::GoogleApiKey, 35),
            ("xoxb-", SecretKind::SlackToken, 20),
            ("xoxp-", SecretKind::SlackToken, 20),
        ];

        for &(prefix, kind, min_len) in rules {
            current = redact_prefix(&current, prefix, kind, min_len, &mut findings);
        }

        // 3. JWT tokens (eyJ... . eyJ... . ...).
        current = redact_prefix(&current, "eyJ", SecretKind::JwtToken, 40, &mut findings);

        // 4. Authorization: Bearer <token> values.
        current = redact_bearer_tokens(&current, &mut findings);

        // 5. Base64-encoded known secret prefixes (exfiltration evasion check).
        current = redact_base64_secrets(&current, &mut findings);

        // 6. URL / database connection string passwords (scheme://user:pass@host).
        current = redact_url_passwords(&current, &mut findings);

        // 7. High-entropy secret/token/password assignments.
        current = redact_high_entropy_assignments(&current, &mut findings);

        RedactionResult {
            sanitized: current,
            findings,
        }
    }
}

fn redact_url_passwords(input: &str, findings: &mut Vec<Finding>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    while let Some(rel) = input[idx..].find("://") {
        let scheme_end = idx + rel + 3;
        out.push_str(&input[idx..scheme_end]);
        idx = scheme_end;
        let rest = &input[idx..];
        let boundary = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ',' | ';' | ')'))
            .unwrap_or(rest.len());
        let auth_part = &rest[..boundary];
        if let Some(at_pos) = auth_part.rfind('@') {
            let userinfo = &auth_part[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                let pass = &userinfo[colon_pos + 1..];
                if !pass.is_empty() && !pass.starts_with("[REDACTED:") {
                    out.push_str(&userinfo[..colon_pos + 1]);
                    out.push_str("[REDACTED:CONNECTION_PASSWORD]");
                    out.push_str(&auth_part[at_pos..]);
                    findings.push(Finding {
                        kind: SecretKind::ConnectionPassword,
                        start: idx + colon_pos + 1,
                        end: idx + at_pos,
                        preview: "://user:***@".to_string(),
                    });
                    idx += boundary;
                    continue;
                }
            }
        }
        out.push_str(auth_part);
        idx += boundary;
    }
    out.push_str(&input[idx..]);
    out
}

fn redact_high_entropy_assignments(input: &str, findings: &mut Vec<Finding>) -> String {
    const KEYS: &[&str] = &["api_key", "apikey", "secret", "password", "passwd", "access_token", "auth_token"];
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    while idx < input.len() {
        let mut next_match: Option<(usize, usize)> = None;
        for key in KEYS {
            if let Some(rel) = lower[idx..].find(key) {
                let pos = idx + rel;
                let end = pos + key.len();
                if next_match.is_none_or(|(best, _)| pos < best) {
                    next_match = Some((pos, end));
                }
            }
        }
        let Some((_pos, key_end)) = next_match else {
            out.push_str(&input[idx..]);
            break;
        };
        out.push_str(&input[idx..key_end]);
        let after_key = &input[key_end..];
        let trimmed = after_key.trim_start_matches([' ', '\t', '"', '\'']);
        let sep_len = after_key.len() - trimmed.len();
        if let Some(after_sep) = trimmed.strip_prefix('=').or_else(|| trimmed.strip_prefix(':')) {
            let val_ws = after_sep.trim_start_matches([' ', '\t', '"', '\'']);
            let ws_len = after_sep.len() - val_ws.len();
            let val_len = val_ws
                .chars()
                .take_while(|&c| is_token_char(c) || c == '+' || c == '/' || c == '=')
                .map(char::len_utf8)
                .sum::<usize>();
            let val = &val_ws[..val_len];
            if val.len() >= 20 && !val.starts_with("[REDACTED:") && shannon_entropy(val) >= 3.8 {
                out.push_str(&after_key[..sep_len + 1 + ws_len]);
                out.push_str("[REDACTED:HIGH_ENTROPY_SECRET]");
                findings.push(Finding {
                    kind: SecretKind::HighEntropyAssignment,
                    start: key_end + sep_len + 1 + ws_len,
                    end: key_end + sep_len + 1 + ws_len + val_len,
                    preview: format!("{}***", &val[..val.len().min(3)]),
                });
                idx = key_end + sep_len + 1 + ws_len + val_len;
                continue;
            }
        }
        idx = key_end;
    }
    out
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn redact_bearer_tokens(input: &str, findings: &mut Vec<Finding>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    let marker = "Bearer ";
    while let Some(rel) = input[idx..].find(marker) {
        let start = idx + rel;
        let tok_start = start + marker.len();
        let tok_len = input[tok_start..]
            .chars()
            .take_while(|&c| is_token_char(c))
            .map(char::len_utf8)
            .sum::<usize>();
        let tok = &input[tok_start..tok_start + tok_len];
        if tok.len() >= 16 && !tok.starts_with("[REDACTED:") {
            out.push_str(&input[idx..tok_start]);
            out.push_str("[REDACTED:BEARER_TOKEN]");
            findings.push(Finding {
                kind: SecretKind::BearerToken,
                start: tok_start,
                end: tok_start + tok_len,
                preview: "Bearer ***".to_string(),
            });
            idx = tok_start + tok_len;
        } else {
            out.push_str(&input[idx..tok_start]);
            idx = tok_start;
        }
    }
    out.push_str(&input[idx..]);
    out
}

fn redact_base64_secrets(input: &str, findings: &mut Vec<Finding>) -> String {
    let secret_prefixes = ["ghp_", "gho_", "sk-", "sk-ant-", "AKIA", "AIza", "xoxb-", "-----BEGIN "];
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    let bytes = input.as_bytes();
    while idx < bytes.len() {
        let c = bytes[idx];
        if c.is_ascii_alphanumeric() || c == b'+' || c == b'/' {
            let start = idx;
            while idx < bytes.len()
                && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'+' || bytes[idx] == b'/')
            {
                idx += 1;
            }
            // Consume at most two trailing '=' padding characters.
            let mut pad = 0;
            while idx < bytes.len() && bytes[idx] == b'=' && pad < 2 {
                idx += 1;
                pad += 1;
            }
            let cand = &input[start..idx];
            if cand.len() >= 24 && cand.len().is_multiple_of(4) {
                if let Some(decoded) = decode_base64_ascii(cand) {
                    if secret_prefixes.iter().any(|p| decoded.starts_with(p)) {
                        out.push_str("[REDACTED:ENCODED_SECRET]");
                        findings.push(Finding {
                            kind: SecretKind::EncodedSecret,
                            start,
                            end: idx,
                            preview: "base64(***)".to_string(),
                        });
                        continue;
                    }
                }
            }
            out.push_str(cand);
        } else {
            let ch = input[idx..].chars().next().unwrap();
            out.push(ch);
            idx += ch.len_utf8();
        }
    }
    out
}

fn decode_base64_ascii(s: &str) -> Option<String> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() * 3 / 4);
    for chunk in b.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let bb = val(chunk[1])?;
        out.push((a << 2) | (bb >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((bb << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    String::from_utf8(out).ok()
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn redact_prefix(
    input: &str,
    prefix: &str,
    kind: SecretKind,
    min_len: usize,
    findings: &mut Vec<Finding>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;

    while let Some(rel) = input[idx..].find(prefix) {
        let start = idx + rel;
        let prev_is_token = start > 0
            && input[..start]
                .chars()
                .next_back()
                .map(|c| c.is_ascii_alphanumeric() || c == '_')
                .unwrap_or(false);

        if prev_is_token {
            out.push_str(&input[idx..start + prefix.len()]);
            idx = start + prefix.len();
            continue;
        }

        let token_len = input[start..]
            .chars()
            .take_while(|&c| is_token_char(c))
            .map(char::len_utf8)
            .sum::<usize>();
        let token = &input[start..start + token_len];

        let matches_kind = match kind {
            SecretKind::JwtToken => token.matches('.').count() == 2 && token.len() >= min_len,
            SecretKind::AwsAccessKey => {
                token.len() == 20 && token[4..].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            }
            _ => token.len() >= min_len,
        };

        if matches_kind {
            out.push_str(&input[idx..start]);
            let placeholder = format!("[REDACTED:{}]", kind.as_str());
            let tail = &token[token.len().saturating_sub(4)..];
            findings.push(Finding {
                kind,
                start,
                end: start + token_len,
                preview: format!("{}***{}", prefix, tail),
            });
            out.push_str(&placeholder);
            idx = start + token_len;
        } else {
            out.push_str(&input[idx..start + prefix.len()]);
            idx = start + prefix.len();
        }
    }

    out.push_str(&input[idx..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_github_and_openai_tokens() {
        let r = SecretRedactor::new();
        let sample = "GITHUB=ghp_1234567890abcdefghijklmnop OPENAI=sk-abcdefghijklmnopqrstuvwxyz123456";
        let res = r.redact(sample);
        assert_eq!(res.findings.len(), 2);
        assert!(!res.sanitized.contains("1234567890abcdefghijklmnop"));
        assert!(!res.sanitized.contains("abcdefghijklmnopqrstuvwxyz123456"));
        assert!(res.sanitized.contains("[REDACTED:GITHUB_TOKEN]"));
        assert!(res.sanitized.contains("[REDACTED:OPENAI_KEY]"));
    }

    #[test]
    fn redacts_aws_key_and_private_key_block() {
        let r = SecretRedactor::new();
        let sample = "aws=AKIAIOSFODNN7EXAMPLE key=-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----";
        let res = r.redact(sample);
        assert_eq!(res.findings.len(), 2);
        assert!(res.sanitized.contains("[REDACTED:AWS_ACCESS_KEY]"));
        assert!(res.sanitized.contains("[REDACTED:PRIVATE_KEY]"));
    }

    #[test]
    fn leaves_normal_text_untouched() {
        let r = SecretRedactor::new();
        let sample = "Hello, world! Asking for task-123 and sk-short.";
        let res = r.redact(sample);
        assert!(res.findings.is_empty());
        assert_eq!(res.sanitized, sample);
    }

    #[test]
    fn redacts_bearer_and_base64_encoded_secrets() {
        let r = SecretRedactor::new();
        // base64("ghp_1234567890abcdef123456") = "Z2hwXzEyMzQ1Njc4OTBhYmNkZWYxMjM0NTY="
        let sample = "Authorization: Bearer mySuperSecretToken987654 encoded=Z2hwXzEyMzQ1Njc4OTBhYmNkZWYxMjM0NTY=";
        let res = r.redact(sample);
        assert_eq!(res.findings.len(), 2);
        assert!(res.sanitized.contains("[REDACTED:BEARER_TOKEN]"));
        assert!(res.sanitized.contains("[REDACTED:ENCODED_SECRET]"));
    }

    #[test]
    fn redacts_db_url_password_and_high_entropy_assignment() {
        let r = SecretRedactor::new();
        let sample = "DATABASE_URL=postgres://admin:S3cr3tPass!@db.internal:5432/prod api_key=\"a9F2kL8mQ4xZ7wP1rT6vY3nB\"";
        let res = r.redact(sample);
        assert_eq!(res.findings.len(), 2);
        assert!(res.sanitized.contains("postgres://admin:[REDACTED:CONNECTION_PASSWORD]@db.internal:5432/prod"));
        assert!(res.sanitized.contains("[REDACTED:HIGH_ENTROPY_SECRET]"));
    }

    #[test]
    fn does_not_false_positive_on_google_fonts_url() {
        let r = SecretRedactor::new();
        let font_url = "https://fonts.googleapis.com/css2?family=Inter:wght@400;600&display=swap";
        let res = r.redact(font_url);
        assert!(res.findings.is_empty(), "expected no findings, got {:?}", res.findings);
        assert_eq!(res.sanitized, font_url);
    }
}
