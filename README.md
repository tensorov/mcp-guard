# mcp-guard

[![CI](https://github.com/tensorov/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/tensorov/mcp-guard/actions/workflows/ci.yml)

A small transparent proxy for MCP stdio servers that checks every `tools/call`
against an allow/deny policy and writes a JSONL audit trail.

It sits between an MCP client and an MCP server:

```
MCP client  <-->  mcp-guard  <-->  MCP server (child process)
```

`mcp-guard` only interprets client → server `tools/call` requests. Everything
else (`initialize`, `tools/list`, notifications, server responses) is forwarded
unchanged, so it works with any newline-delimited JSON-RPC stdio server.

## What it does

- **Allow/deny policy** for tool names: exact names, `*`, or prefix patterns
  such as `read_*`. Deny rules win over allow rules.
- **Default deny**: a tool that matches no allow rule is rejected unless
  `"default": "allow"` is set.
- **Local denial**: a denied call gets a JSON-RPC error (`-32001`) directly
  from the guard and is never sent to the MCP server.
- **JSONL audit log**: one append-only record per checked `tools/call` with
  timestamp, JSON-RPC id, tool name, decision, and reason.
- **Single binary**, no runtime dependencies (Rust + `serde_json`).

## Quick start

Build and run the bundled mock server through the guard:

```bash
cargo build --release

printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_note","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_file","arguments":{}}}' \
| ./target/release/mcp-guard \
    --policy policy.example.json \
    --log audit.jsonl \
    -- ./target/release/mcp-mock-server
```

Example output (responses can arrive in any order; match them by `id`):

```json
{"id":3,"jsonrpc":"2.0","error":{"code":-32001,"message":"tool call denied by mcp-guard policy","data":{"tool":"delete_file","reason":"denied by deny rule \"delete_*\""}}}
{"id":1,"jsonrpc":"2.0","result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"mcp-mock-server","version":"0.1.0"}}}
{"id":2,"jsonrpc":"2.0","result":{"content":[{"type":"text","text":"hello from mcp-mock-server"}],"isError":false}}
```

`audit.jsonl`:

```json
{"ts":1798239163,"event":"tools/call","id":2,"tool":"read_note","allowed":true,"reason":"matched allow rule \"read_*\""}
{"ts":1798239163,"event":"tools/call","id":3,"tool":"delete_file","allowed":false,"reason":"denied by deny rule \"delete_*\""}
```

Use it with a real MCP server by putting the server command after `--`:

```bash
mcp-guard --policy policy.json --log audit.jsonl -- \
  npx -y @modelcontextprotocol/server-filesystem /srv/data
```

If `--log` is omitted, audit records are written to stderr instead.

## Policy format

```json
{
  "default": "deny",
  "allow": ["read_*", "list_*", "search"],
  "deny": ["delete_*", "shell_*"]
}
```

| Field | Meaning |
| --- | --- |
| `default` | `"deny"` (default) or `"allow"` for tools that match no rule |
| `allow` | Patterns that permit a tool |
| `deny` | Patterns that reject a tool; checked before `allow` |

Patterns are matched against `params.name` of `tools/call`:

- `read_file` — exact match
- `read_*` — any tool whose name starts with `read_`
- `*` — every tool

The policy is validated at startup: malformed JSON, a non-object root, a bad
`default`, or a non-array/non-string rule list makes `mcp-guard` exit with an
error before starting the server.

## CLI

```
mcp-guard --policy <path> [--log <path>] -- <command> [args...]

  --policy <path>   JSON policy file (required)
  --log <path>      append JSONL audit records to this file
  -h, --help        show help
  -V, --version     show version
```

The guard exits with the child server's exit code when the server stops.

## Scope and limitations

`mcp-guard` is a policy gate and audit logger for tool calls, not a sandbox.

- It does not restrict what the MCP server process itself can do with the
  filesystem, network, or environment. Run the server with OS-level
  restrictions if you need isolation.
- It checks `tools/call` by tool name only. It does not validate argument
  schemas or inspect tool results.
- It expects newline-delimited JSON-RPC (the MCP stdio transport). Batch
  JSON-RPC arrays are passed through without inspection.
- It does not protect against a malicious server; the server is trusted to
  speak MCP.

## Tests

```bash
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The integration test starts the real `mcp-guard` binary with the mock server,
sends `initialize`, an allowed `tools/call`, and two denied calls, then checks
both the JSON-RPC responses and the audit log. `mcp-mock-server` exists only
for that test and the demo above.

## License

MIT
