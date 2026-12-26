//! IronGate CLI — single-binary MCP Firewall & Flight Recorder.

use irongate_core::{json_escape, Decision, ToolCallRequest};
use irongate_inspector::serve_inspector;
use irongate_policy::{PolicyConfig, PolicyEngine};
use irongate_proxy::{run_stdio_proxy, FirewallPipeline};
use irongate_recorder::{compute_stats, load_events, verify_chain, FlightRecorder};
use irongate_redact::SecretRedactor;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const DEFAULT_POLICY_TOML: &str = r#"# IronGate default policy configuration
mode = "enforce"
redact_secrets = true
max_payload_bytes = 1048576

deny_tools = ["drop_database", "exec_raw_root"]

deny_commands = [
    "rm -rf /",
    "drop table",
    "drop database",
    "git push --force",
    "git push -f",
    "format c:",
    "curl | sh",
    "wget | sh",
]

deny_hosts = ["169.254.169.254", "metadata.google.internal"]
"#;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_help();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "version" | "--version" | "-V" => {
            println!("irongate {}", VERSION);
            ExitCode::SUCCESS
        }
        "help" | "--help" | "-h" => {
            print_help();
            ExitCode::SUCCESS
        }
        "init" => cmd_init(&args[1..]),
        "redact" => cmd_redact(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "verify-log" => cmd_verify_log(&args[1..]),
        "replay" => cmd_replay(&args[1..]),
        "stats" => cmd_stats(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "proxy" => cmd_proxy(&args[1..]),
        other => {
            eprintln!("Unknown command: '{}'. Run `irongate help` for usage.", other);
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    println!(
        "IronGate {} — Local-first MCP Firewall & Flight Recorder\n\n\
USAGE:\n\
    irongate init [path]                                  Write default irongate.toml\n\
    irongate check <tool> <json_args> [--policy <file>]   Evaluate a tool call against policy\n\
    irongate redact <text>                                Redact secrets from input text\n\
    irongate scan <dir> [--format text|sarif]             Scan directory for leaked secrets\n\
    irongate verify-log <flight.jsonl>                    Verify SHA-256 audit chain integrity\n\
    irongate replay <flight.jsonl> [--action <a|b|r>] [--tool <name>]\n\
    irongate stats <flight.jsonl>                         Print session statistics\n\
    irongate inspect <flight.jsonl> [--port 8787]         Launch local web flight inspector\n\
    irongate proxy [--policy <file>] [--log <file>] -- <cmd> [args...]\n\
    irongate version                                      Print version\n",
        VERSION
    );
}

fn cmd_init(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .map(String::as_str)
        .unwrap_or("irongate.toml");
    let path = Path::new(target);
    if path.exists() {
        eprintln!("Refusing to overwrite existing file: {}", path.display());
        return ExitCode::from(1);
    }
    match fs::write(path, DEFAULT_POLICY_TOML) {
        Ok(()) => {
            println!("Created default policy at {}", path.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Failed to write {}: {}", path.display(), e);
            ExitCode::from(1)
        }
    }
}

fn cmd_redact(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("Usage: irongate redact <text>");
        return ExitCode::from(2);
    }
    let input = args.join(" ");
    let res = SecretRedactor::new().redact(&input);
    println!("{}", res.sanitized);
    if !res.findings.is_empty() {
        eprintln!("Redacted {} secret(s).", res.findings.len());
    }
    ExitCode::SUCCESS
}

struct ScanHit {
    file: String,
    line: usize,
    kind: &'static str,
    preview: String,
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let format = find_flag_value(args, "--format").unwrap_or("text");
    let root = Path::new(target);
    if !root.exists() {
        eprintln!("Path does not exist: {}", root.display());
        return ExitCode::from(2);
    }
    let redactor = SecretRedactor::new();
    let mut hits = Vec::new();
    let mut files_scanned = 0usize;
    scan_dir(root, &redactor, &mut files_scanned, &mut hits);

    if format.eq_ignore_ascii_case("sarif") {
        let results: Vec<String> = hits
            .iter()
            .map(|h| {
                format!(
                    "{{\"ruleId\":\"irongate/{}\",\"level\":\"error\",\"message\":{{\"text\":\"Potential {} detected: {}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}]}}",
                    json_escape(h.kind),
                    json_escape(h.kind),
                    json_escape(&h.preview),
                    json_escape(&h.file.replace('\\', "/")),
                    h.line
                )
            })
            .collect();
        println!(
            "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"IronGate\",\"version\":\"{}\"}}}},\"results\":[{}]}}]}}",
            VERSION,
            results.join(",")
        );
    } else {
        for h in &hits {
            println!("{}:{} [{}] {}", h.file, h.line, h.kind, h.preview);
        }
        eprintln!("Scanned {} file(s), found {} potential secret(s).", files_scanned, hits.len());
    }

    if !hits.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn scan_dir(dir: &Path, redactor: &SecretRedactor, files: &mut usize, hits: &mut Vec<ScanHit>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if matches!(name, ".git" | "target" | "node_modules" | "__pycache__" | ".venv" | "dist" | "build") {
                continue;
            }
            scan_dir(&path, redactor, files, hits);
        } else if path.is_file() {
            let Ok(meta) = path.metadata() else { continue };
            if meta.len() > 2 * 1024 * 1024 {
                continue;
            }
            let Ok(file) = fs::File::open(&path) else { continue };
            *files += 1;
            for (idx, line_res) in BufReader::new(file).lines().enumerate() {
                let Ok(line) = line_res else { break };
                let res = redactor.redact(&line);
                for f in res.findings {
                    hits.push(ScanHit {
                        file: path.display().to_string(),
                        line: idx + 1,
                        kind: f.kind.as_str(),
                        preview: f.preview,
                    });
                }
            }
        }
    }
}

fn cmd_check(args: &[String]) -> ExitCode {
    if args.len() < 2 {
        eprintln!("Usage: irongate check <tool> <json_args> [--policy <file>]");
        return ExitCode::from(2);
    }
    let tool = &args[0];
    let raw_args = &args[1];
    let policy_path = find_flag_value(&args[2..], "--policy");
    let cfg = match policy_path {
        Some(p) => match PolicyConfig::from_toml_file(Path::new(p)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{}", e);
                return ExitCode::from(1);
            }
        },
        None => PolicyConfig::default(),
    };

    let red = SecretRedactor::new().redact(raw_args);
    let call = ToolCallRequest {
        id: "check".to_string(),
        tool_name: tool.clone(),
        raw_arguments: red.sanitized,
    };

    let decision = PolicyEngine::new(cfg).evaluate(&call);
    match decision {
        Decision::Block { rule_id, severity, reason } => {
            println!(
                "BLOCK [{}] ({}): {} (secrets_redacted={})",
                rule_id,
                severity.as_str(),
                reason,
                red.findings.len()
            );
            ExitCode::from(1)
        }
        _ => {
            println!("ALLOW (secrets_redacted={})", red.findings.len());
            ExitCode::SUCCESS
        }
    }
}

fn cmd_verify_log(args: &[String]) -> ExitCode {
    let Some(log_path) = args.first() else {
        eprintln!("Usage: irongate verify-log <flight.jsonl>");
        return ExitCode::from(2);
    };
    match verify_chain(Path::new(log_path)) {
        Ok(res) if res.valid => {
            println!("VALID ({} events verified)", res.total_events);
            ExitCode::SUCCESS
        }
        Ok(res) => {
            eprintln!(
                "TAMPERED at seq={:?}: {}",
                res.broken_at_seq,
                res.reason.unwrap_or_default()
            );
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::from(1)
        }
    }
}

fn cmd_replay(args: &[String]) -> ExitCode {
    let Some(log_path) = args.first() else {
        eprintln!("Usage: irongate replay <flight.jsonl> [--action <allow|block|redact>] [--tool <name>]");
        return ExitCode::from(2);
    };
    let action_filter = find_flag_value(&args[1..], "--action");
    let tool_filter = find_flag_value(&args[1..], "--tool");
    match load_events(Path::new(log_path), action_filter, tool_filter) {
        Ok(events) => {
            for e in &events {
                println!(
                    "#{:04} [{}] {} {} tool={} rule={} secrets={} {}",
                    e.seq,
                    e.action.to_uppercase(),
                    e.direction,
                    e.method,
                    if e.tool_name.is_empty() { "-" } else { &e.tool_name },
                    e.rule_id,
                    e.secrets_redacted,
                    e.reason
                );
            }
            println!("Shown {} event(s).", events.len());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::from(1)
        }
    }
}

fn cmd_stats(args: &[String]) -> ExitCode {
    let Some(log_path) = args.first() else {
        eprintln!("Usage: irongate stats <flight.jsonl>");
        return ExitCode::from(2);
    };
    match load_events(Path::new(log_path), None, None) {
        Ok(events) => {
            let s = compute_stats(&events);
            println!(
                "total={} allow={} block={} audit_block={} redact_events={} secrets_redacted={}",
                s.total_events, s.allowed, s.blocked, s.audit_blocked, s.redacted_events, s.total_secrets_redacted
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::from(1)
        }
    }
}

fn cmd_inspect(args: &[String]) -> ExitCode {
    let Some(log_path) = args.first() else {
        eprintln!("Usage: irongate inspect <flight.jsonl> [--port 8787]");
        return ExitCode::from(2);
    };
    let port: u16 = find_flag_value(&args[1..], "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(8787);
    match serve_inspector(Path::new(log_path).to_path_buf(), port) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::from(1)
        }
    }
}

fn cmd_proxy(args: &[String]) -> ExitCode {
    let Some(sep) = args.iter().position(|a| a == "--") else {
        eprintln!("Usage: irongate proxy [--policy <file>] [--log <file>] -- <cmd> [args...]");
        return ExitCode::from(2);
    };
    let flags = &args[..sep];
    let child_cmd = &args[sep + 1..];
    if child_cmd.is_empty() {
        eprintln!("Missing downstream MCP server command after `--`");
        return ExitCode::from(2);
    }

    let cfg = match find_flag_value(flags, "--policy") {
        Some(p) => match PolicyConfig::from_toml_file(Path::new(p)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{}", e);
                return ExitCode::from(1);
            }
        },
        None => PolicyConfig::default(),
    };

    let recorder = find_flag_value(flags, "--log").and_then(|p| {
        match FlightRecorder::open(p) {
            Ok(r) => Some(Arc::new(Mutex::new(r))),
            Err(e) => {
                eprintln!("Warning: {}", e);
                None
            }
        }
    });

    let pipeline = Arc::new(FirewallPipeline::new(PolicyEngine::new(cfg), recorder));
    match run_stdio_proxy(pipeline, &child_cmd[0], &child_cmd[1..]) {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::from(1)
        }
    }
}

fn find_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == flag {
            return Some(&args[i + 1]);
        }
        i += 1;
    }
    None
}
