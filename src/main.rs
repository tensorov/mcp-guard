use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use mcp_guard::{Decision, Policy, ToolCall, denied_response, parse_tool_call};
use serde_json::{Value, json};

const USAGE: &str = "\
mcp-guard — policy and audit log for MCP stdio servers

USAGE:
    mcp-guard --policy <path> [--log <path>] -- <command> [args...]

OPTIONS:
    --policy <path>   JSON policy file (required)
    --log <path>      append JSONL audit records to this file
    -h, --help        show this help
    -V, --version     show version

Everything before `--` is parsed by mcp-guard; everything after `--` is the
MCP server command. Only `tools/call` requests are checked; all other JSON-RPC
messages pass through unchanged.
";

struct Config {
    policy: PathBuf,
    log: Option<PathBuf>,
    command: Vec<String>,
}

enum Cli {
    Run(Config),
    Help,
    Version,
}

fn parse_args(args: Vec<String>) -> Result<Cli, String> {
    let mut policy = None;
    let mut log = None;
    let mut command = Vec::new();
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "-h" | "--help" => return Ok(Cli::Help),
            "-V" | "--version" => return Ok(Cli::Version),
            "--policy" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "--policy requires a path".to_string())?;
                policy = Some(PathBuf::from(value));
            }
            "--log" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "--log requires a path".to_string())?;
                log = Some(PathBuf::from(value));
            }
            "--" => {
                command = args[index + 1..].to_vec();
                break;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown option {other:?}; use `--` before the server command"
                ));
            }
            _ => {
                command = args[index..].to_vec();
                break;
            }
        }
        index += 1;
    }

    let policy = policy.ok_or_else(|| "--policy is required".to_string())?;
    if command.is_empty() {
        return Err("missing MCP server command; use `-- <command> [args...]`".to_string());
    }

    Ok(Cli::Run(Config {
        policy,
        log,
        command,
    }))
}

#[derive(Clone)]
struct Logger {
    file: Arc<Mutex<Option<File>>>,
}

impl Logger {
    fn open(path: Option<PathBuf>) -> Result<Self, String> {
        let file = match path {
            Some(path) => {
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .map_err(|err| format!("cannot open log {}: {err}", path.display()))?;
                Some(file)
            }
            None => None,
        };
        Ok(Self {
            file: Arc::new(Mutex::new(file)),
        })
    }

    fn log_call(&self, call: &ToolCall, decision: &Decision) {
        let entry = json!({
            "ts": unix_seconds(),
            "event": "tools/call",
            "id": call.id,
            "tool": call.tool,
            "allowed": decision.allowed,
            "reason": decision.reason,
        });
        let line = match serde_json::to_string(&entry) {
            Ok(line) => line,
            Err(_) => return,
        };
        let mut guard = match self.file.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        match guard.as_mut() {
            Some(file) => {
                let _ = writeln!(file, "{line}");
                let _ = file.flush();
            }
            None => eprintln!("{line}"),
        }
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn write_line(out: &Arc<Mutex<io::Stdout>>, line: &str) -> bool {
    let mut guard = match out.lock() {
        Ok(guard) => guard,
        Err(_) => return false,
    };
    writeln!(guard, "{line}").is_ok() && guard.flush().is_ok()
}

fn write_json_line(out: &Arc<Mutex<io::Stdout>>, value: &Value) -> bool {
    match serde_json::to_string(value) {
        Ok(line) => write_line(out, &line),
        Err(_) => false,
    }
}

fn run_client(
    mut child_stdin: ChildStdin,
    policy: Policy,
    logger: Logger,
    out: Arc<Mutex<io::Stdout>>,
) {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) => {
                eprintln!("mcp-guard: cannot read stdin: {err}");
                break;
            }
        }

        let trimmed = line.trim_end_matches(['\n', '\r']);
        if let Some(call) = parse_tool_call(trimmed) {
            let decision = policy.decide(&call.tool);
            logger.log_call(&call, &decision);
            if !decision.allowed {
                let response = denied_response(&call.id, &call.tool, &decision.reason);
                if !write_json_line(&out, &response) {
                    break;
                }
                continue;
            }
        }

        if writeln!(child_stdin, "{trimmed}").is_err() || child_stdin.flush().is_err() {
            break;
        }
    }
}

fn run_server(child_stdout: ChildStdout, out: Arc<Mutex<io::Stdout>>) {
    let reader = BufReader::new(child_stdout);
    for line in reader.lines() {
        match line {
            Ok(line) => {
                if !write_line(&out, &line) {
                    break;
                }
            }
            Err(err) => {
                eprintln!("mcp-guard: cannot read server stdout: {err}");
                break;
            }
        }
    }
}

fn run() -> Result<i32, String> {
    let cli = parse_args(env::args().skip(1).collect())?;
    let config = match cli {
        Cli::Help => {
            print!("{USAGE}");
            return Ok(0);
        }
        Cli::Version => {
            println!("mcp-guard {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        Cli::Run(config) => config,
    };

    let policy = Policy::from_path(&config.policy)?;
    let logger = Logger::open(config.log)?;

    let mut child = Command::new(&config.command[0])
        .args(&config.command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|err| format!("cannot start server {:?}: {err}", config.command[0]))?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "server stdin is unavailable".to_string())?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| "server stdout is unavailable".to_string())?;

    let out = Arc::new(Mutex::new(io::stdout()));
    let client_out = Arc::clone(&out);
    let client_thread = thread::spawn(move || {
        run_client(child_stdin, policy, logger, client_out);
    });

    let server_thread = thread::spawn(move || {
        run_server(child_stdout, out);
    });

    if client_thread.join().is_err() {
        eprintln!("mcp-guard: client thread panicked");
    }
    if server_thread.join().is_err() {
        eprintln!("mcp-guard: server thread panicked");
    }

    let status = child
        .wait()
        .map_err(|err| format!("cannot wait for server: {err}"))?;
    Ok(status.code().unwrap_or(1))
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("mcp-guard: {err}");
            std::process::exit(1);
        }
    }
}
