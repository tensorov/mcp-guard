use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

fn temp_path(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("mcp-guard-{name}-{}-{nanos}", std::process::id()))
}

#[test]
fn proxy_allows_reads_denies_writes_and_writes_audit_log() {
    let policy_path = temp_path("policy.json");
    let log_path = temp_path("audit.jsonl");
    fs::write(
        &policy_path,
        r#"{"default":"deny","allow":["read_*"],"deny":["delete_*"]}"#,
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-guard"))
        .arg("--policy")
        .arg(&policy_path)
        .arg("--log")
        .arg(&log_path)
        .arg("--")
        .arg(env!("CARGO_BIN_EXE_mcp-mock-server"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-guard");

    let messages = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_note","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_file","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_file","arguments":{}}}),
    ];
    {
        let mut stdin = child.stdin.take().unwrap();
        for message in &messages {
            writeln!(stdin, "{message}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "guard failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("valid JSON-RPC line"))
        .collect();
    assert_eq!(lines.len(), 4, "stdout was:\n{stdout}");
    let by_id = |id: i64| {
        lines
            .iter()
            .find(|line| line["id"] == json!(id))
            .unwrap_or_else(|| panic!("missing response id {id} in:\n{stdout}"))
    };
    assert_eq!(
        by_id(1)["result"]["serverInfo"]["name"],
        json!("mcp-mock-server")
    );
    assert_eq!(
        by_id(2)["result"]["content"][0]["text"],
        json!("hello from mcp-mock-server")
    );
    assert_eq!(by_id(3)["error"]["code"], json!(-32001));
    assert_eq!(by_id(3)["error"]["data"]["tool"], json!("delete_file"));
    assert_eq!(by_id(4)["error"]["code"], json!(-32001));
    assert_eq!(by_id(4)["error"]["data"]["tool"], json!("write_file"));
    assert!(!stdout.contains("executed: delete_file"));
    assert!(!stdout.contains("executed: write_file"));

    let audit = fs::read_to_string(&log_path).unwrap();
    let records: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).expect("valid audit JSONL"))
        .collect();
    assert_eq!(records.len(), 3, "audit was:\n{audit}");
    assert_eq!(records[0]["tool"], json!("read_note"));
    assert_eq!(records[0]["allowed"], json!(true));
    assert_eq!(records[1]["tool"], json!("delete_file"));
    assert_eq!(records[1]["allowed"], json!(false));
    assert_eq!(records[2]["tool"], json!("write_file"));
    assert_eq!(records[2]["allowed"], json!(false));
    assert!(
        records
            .iter()
            .all(|record| record["event"] == json!("tools/call"))
    );

    let _ = fs::remove_file(policy_path);
    let _ = fs::remove_file(log_path);
}
