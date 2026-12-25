//! Policy and JSON-RPC helpers for `mcp-guard`.
//!
//! `mcp-guard` is a transparent stdio proxy for MCP servers. It only
//! interprets client -> server `tools/call` requests; every other message
//! is forwarded unchanged.

use std::fs;
use std::path::Path;

use serde_json::{Value, json};

/// Result of checking one tool name against a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub reason: String,
}

/// Tool allow/deny policy.
///
/// Patterns are exact tool names, a bare `*`, or a prefix ending in `*`
/// (for example `read_*`). Deny rules win over allow rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    default_allow: bool,
    allow: Vec<String>,
    deny: Vec<String>,
}

impl Policy {
    pub fn from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|err| format!("cannot read policy {}: {err}", path.display()))?;
        Self::from_json(&raw)
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let value: Value =
            serde_json::from_str(raw).map_err(|err| format!("policy is not valid JSON: {err}"))?;
        let object = value
            .as_object()
            .ok_or_else(|| "policy must be a JSON object".to_string())?;

        let default = object
            .get("default")
            .and_then(Value::as_str)
            .unwrap_or("deny");
        let default_allow = match default {
            "allow" => true,
            "deny" => false,
            other => {
                return Err(format!(
                    "policy.default must be \"allow\" or \"deny\", got {other:?}"
                ));
            }
        };

        let allow = string_list(object.get("allow"), "allow")?;
        let deny = string_list(object.get("deny"), "deny")?;

        Ok(Self {
            default_allow,
            allow,
            deny,
        })
    }

    pub fn decide(&self, tool: &str) -> Decision {
        if let Some(pattern) = self.deny.iter().find(|pattern| matches(pattern, tool)) {
            return Decision {
                allowed: false,
                reason: format!("denied by deny rule {pattern:?}"),
            };
        }
        if let Some(pattern) = self.allow.iter().find(|pattern| matches(pattern, tool)) {
            return Decision {
                allowed: true,
                reason: format!("matched allow rule {pattern:?}"),
            };
        }
        if self.default_allow {
            Decision {
                allowed: true,
                reason: "default allow".to_string(),
            }
        } else {
            Decision {
                allowed: false,
                reason: "not in allow list".to_string(),
            }
        }
    }
}

fn string_list(value: Option<&Value>, field: &str) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(format!("policy.{field} must be an array of strings"));
    };
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("policy.{field} must contain only strings"))
        })
        .collect()
}

fn matches(pattern: &str, tool: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        tool.starts_with(prefix)
    } else {
        pattern == tool
    }
}

/// A client -> server `tools/call` request, extracted from one JSON-RPC line.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    pub id: Value,
    pub tool: String,
}

/// Returns `Some` only for JSON-RPC `tools/call` requests with a string
/// `params.name`. Everything else is passed through untouched.
pub fn parse_tool_call(line: &str) -> Option<ToolCall> {
    let value: Value = serde_json::from_str(line).ok()?;
    if value.get("method")?.as_str()? != "tools/call" {
        return None;
    }
    let tool = value.get("params")?.get("name")?.as_str()?.to_string();
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    Some(ToolCall { id, tool })
}

/// Build the JSON-RPC error returned to the client when a tool is denied.
pub fn denied_response(id: &Value, tool: &str, reason: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32001,
            "message": "tool call denied by mcp-guard policy",
            "data": {
                "tool": tool,
                "reason": reason
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_rule_beats_allow_rule() {
        let policy = Policy::from_json(
            r#"{"default":"deny","allow":["read_*","*"],"deny":["read_secret"]}"#,
        )
        .unwrap();
        let decision = policy.decide("read_secret");
        assert!(!decision.allowed);
        assert!(decision.reason.contains("deny rule"));
    }

    #[test]
    fn allow_prefix_matches() {
        let policy = Policy::from_json(r#"{"default":"deny","allow":["read_*"]}"#).unwrap();
        assert!(policy.decide("read_file").allowed);
        assert!(!policy.decide("write_file").allowed);
        assert!(policy.decide("write_file").reason.contains("allow list"));
    }

    #[test]
    fn default_allow_only_applies_to_unlisted_tools() {
        let policy = Policy::from_json(r#"{"default":"allow","deny":["shell_exec"]}"#).unwrap();
        assert!(policy.decide("read_file").allowed);
        assert!(!policy.decide("shell_exec").allowed);
    }

    #[test]
    fn invalid_policy_is_rejected() {
        assert!(Policy::from_json("[]").is_err());
        assert!(Policy::from_json(r#"{"default":"maybe"}"#).is_err());
        assert!(Policy::from_json(r#"{"allow":"read_file"}"#).is_err());
    }

    #[test]
    fn only_tools_call_is_intercepted() {
        assert!(parse_tool_call(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#).is_none());
        assert!(
            parse_tool_call(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)
                .is_none()
        );
        let call = parse_tool_call(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_note"}}"#,
        )
        .unwrap();
        assert_eq!(call.tool, "read_note");
        assert_eq!(call.id, json!(3));
    }

    #[test]
    fn malformed_line_is_not_a_tool_call() {
        assert!(parse_tool_call("not json").is_none());
        assert!(parse_tool_call(r#"{"method":"tools/call"}"#).is_none());
        assert!(
            parse_tool_call(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":42}}"#)
                .is_none()
        );
    }

    #[test]
    fn denied_response_contains_tool_and_reason() {
        let response = denied_response(&json!(7), "delete_file", "not in allow list");
        assert_eq!(response["id"], json!(7));
        assert_eq!(response["error"]["code"], json!(-32001));
        assert_eq!(response["error"]["data"]["tool"], json!("delete_file"));
    }
}
