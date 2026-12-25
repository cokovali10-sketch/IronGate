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

        RedactionResult {
            sanitized: current,
            findings,
        }
    }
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
}
