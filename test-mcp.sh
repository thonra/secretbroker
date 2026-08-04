#!/bin/bash
# Drives the MCP server over stdio (JSON-RPC) end-to-end against a live daemon.
set -euo pipefail
cd "$(dirname "$0")"

export SECRETBROKER_HOME="/tmp/sbmcp-$$"
export SECRETBROKER_SOCK="/tmp/sbmcp-$$.sock"
export SECRETBROKER_DEV_FILEKEY=1
export SECRETBROKER_DEV_APPROVE=1   # no menu-bar app here → daemon-side fallback auto-approves
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
BIN="${BIN:-.build/debug}"
LOG="/tmp/sbmcp-$$.log"
REQ="/tmp/sbmcp-req-$$.jsonl"
rm -rf "$SECRETBROKER_HOME"; mkdir -p "$SECRETBROKER_HOME"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }

"$BIN/secretbrokerd" >"$LOG" 2>&1 & DPID=$!
cleanup() {
    kill "$DPID" 2>/dev/null || true
    rm -f "$LOG" "$REQ"
    rm -rf "$SECRETBROKER_HOME"
}
trap cleanup EXIT
up=0; for _ in $(seq 1 40); do "$BIN/secretbroker" status >/dev/null 2>&1 && { up=1; break; }; pause 0.2; done
[ "$up" = 1 ] || { echo "!! daemon down"; cat "$LOG"; kill "$DPID" 2>/dev/null; exit 1; }
printf 'mcp-secret-999\n' | "$BIN/secretbroker" add --name tok --type token --scope example.com >/dev/null
echo "daemon up + credential added"

cat > "$REQ" <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sb_list_scopes","arguments":{}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sb_exec","arguments":{"scope":"example.com","command":["printenv","SECRETBROKER_TOKEN"],"client_label":"mcp-test"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"kb_list_scopes","arguments":{}}}
EOF

echo; echo "### MCP responses ###"
OUT=$("$BIN/secretbroker-mcp" < "$REQ" 2>/dev/null)
echo "$OUT"

echo; echo "### checks ###"
echo "$OUT" | grep -q '"serverInfo".*"secretbroker"'
echo "PASS: initialize"
echo "$OUT" | grep -q 'sb_exec'
echo "PASS: tools/list has sb_exec"
echo "$OUT" | grep -q 'example.com'
echo "PASS: sb_list_scopes"
echo "$OUT" | grep -q '\\[REDACTED\\]'
! echo "$OUT" | grep -q 'mcp-secret-999'
echo "PASS: sb_exec redacts the injected token from captured output"
printf '%s\n' "$OUT" | python3 -c 'import json,sys; rows=[json.loads(line) for line in sys.stdin if line.strip()]; assert any(row.get("id") == 5 and "result" in row for row in rows)'
echo "PASS: legacy kb_list_scopes alias remains callable"

echo; echo "DONE"
