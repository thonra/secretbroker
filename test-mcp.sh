#!/bin/bash
# Drives the MCP server over stdio (JSON-RPC) end-to-end against a live daemon.
set -euo pipefail
cd "$(dirname "$0")"

export KEYBROKER_HOME="/tmp/kbmcp-$$"
export KEYBROKER_SOCK="/tmp/kbmcp-$$.sock"
export KEYBROKER_DEV_FILEKEY=1
export KEYBROKER_DEV_APPROVE=1   # no menu-bar app here → daemon-side fallback auto-approves
export KEYBROKER_DEV_ALLOW_UNSIGNED=1
BIN="${BIN:-.build/debug}"
LOG="/tmp/kbmcp-$$.log"
REQ="/tmp/kbmcp-req-$$.jsonl"
rm -rf "$KEYBROKER_HOME"; mkdir -p "$KEYBROKER_HOME"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }

"$BIN/keybrokerd" >"$LOG" 2>&1 & DPID=$!
cleanup() {
    kill "$DPID" 2>/dev/null || true
    rm -f "$LOG" "$REQ"
    rm -rf "$KEYBROKER_HOME"
}
trap cleanup EXIT
up=0; for _ in $(seq 1 40); do "$BIN/keybroker" status >/dev/null 2>&1 && { up=1; break; }; pause 0.2; done
[ "$up" = 1 ] || { echo "!! daemon down"; cat "$LOG"; kill "$DPID" 2>/dev/null; exit 1; }
printf 'mcp-secret-999\n' | "$BIN/keybroker" add --name tok --type token --scope example.com >/dev/null
echo "daemon up + credential added"

cat > "$REQ" <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kb_list_scopes","arguments":{}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kb_exec","arguments":{"scope":"example.com","command":["printenv","KEYBROKER_TOKEN"],"client_label":"mcp-test"}}}
EOF

echo; echo "### MCP responses ###"
OUT=$("$BIN/keybroker-mcp" < "$REQ" 2>/dev/null)
echo "$OUT"

echo; echo "### checks ###"
echo "$OUT" | grep -q '"serverInfo".*"keybroker"'
echo "PASS: initialize"
echo "$OUT" | grep -q 'kb_exec'
echo "PASS: tools/list has kb_exec"
echo "$OUT" | grep -q 'example.com'
echo "PASS: kb_list_scopes"
echo "$OUT" | grep -q '\\[REDACTED\\]'
! echo "$OUT" | grep -q 'mcp-secret-999'
echo "PASS: kb_exec redacts the injected token from captured output"

echo; echo "DONE"
