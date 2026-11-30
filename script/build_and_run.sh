#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-run}"
APP_NAME="SecretBrokerDev"
BUNDLE_ID="com.secretbroker.dev"
MIN_SYSTEM_VERSION="13.0"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="$ROOT_DIR/.build/codex-run"
SUPPORT_DIR="$RUNTIME_DIR/support"
SOCKET_PATH="$RUNTIME_DIR/sb.sock"
DIST_DIR="$ROOT_DIR/dist"
APP_BUNDLE="$DIST_DIR/$APP_NAME.app"
APP_CONTENTS="$APP_BUNDLE/Contents"
APP_MACOS="$APP_CONTENTS/MacOS"
APP_BINARY="$APP_MACOS/$APP_NAME"
INFO_PLIST="$APP_CONTENTS/Info.plist"
DAEMON_PID_FILE="$RUNTIME_DIR/daemon.pid"
DAEMON_LOG="$RUNTIME_DIR/daemon.log"
LOGIN_DOMAIN="gui/$(id -u)"

stop_previous() {
  pkill -x "$APP_NAME" >/dev/null 2>&1 || true
  # Remove the short-lived launchd job used by older development scripts.
  launchctl bootout "$LOGIN_DOMAIN/com.secretbroker.dev.daemon" >/dev/null 2>&1 || true
  if [[ -f "$DAEMON_PID_FILE" ]]; then
    local daemon_pid
    daemon_pid="$(<"$DAEMON_PID_FILE")"
    if [[ "$daemon_pid" =~ ^[0-9]+$ ]]; then
      local command
      command="$(ps -p "$daemon_pid" -o command= 2>/dev/null || true)"
      if [[ "$command" == "$RUNTIME_DIR/bin/secretbrokerd" ]]; then
        for _ in {1..20}; do
          kill -0 "$daemon_pid" >/dev/null 2>&1 || break
          sleep 0.1
        done
        if kill -0 "$daemon_pid" >/dev/null 2>&1; then
          kill "$daemon_pid" >/dev/null 2>&1 || true
        fi
      fi
    fi
    rm -f "$DAEMON_PID_FILE"
  fi
  while IFS= read -r daemon_pid; do
    [[ "$daemon_pid" =~ ^[0-9]+$ ]] || continue
    local command
    command="$(ps -p "$daemon_pid" -o command= 2>/dev/null || true)"
    if [[ "$command" == "$RUNTIME_DIR/bin/secretbrokerd" ]]; then
      kill "$daemon_pid" >/dev/null 2>&1 || true
    fi
  done < <(pgrep -f 'secretbrokerd' 2>/dev/null || true)
  rm -f "$SOCKET_PATH"
}

build_and_stage() {
  local dev_approve="${1:-1}"
  cd "$ROOT_DIR"
  swift build
  local build_dir
  build_dir="$(swift build --show-bin-path)"

  mkdir -p "$APP_MACOS" "$RUNTIME_DIR/bin" "$SUPPORT_DIR"
  chmod 700 "$RUNTIME_DIR" "$SUPPORT_DIR"
  cp "$build_dir/SecretBrokerApp" "$APP_BINARY"
  cp "$build_dir/secretbrokerd" "$RUNTIME_DIR/bin/secretbrokerd"
  cp "$build_dir/secretbroker" "$RUNTIME_DIR/bin/secretbroker"
  chmod +x "$APP_BINARY" "$RUNTIME_DIR/bin/secretbrokerd" "$RUNTIME_DIR/bin/secretbroker"

  cat >"$INFO_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>$APP_NAME</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleName</key><string>$APP_NAME</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>$MIN_SYSTEM_VERSION</string>
  <key>LSUIElement</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
  <key>LSEnvironment</key>
  <dict>
    <key>SECRETBROKER_HOME</key><string>$SUPPORT_DIR</string>
    <key>SECRETBROKER_SOCK</key><string>$SOCKET_PATH</string>
    <key>SECRETBROKER_CLI</key><string>$RUNTIME_DIR/bin/secretbroker</string>
    <key>SECRETBROKER_DAEMON</key><string>$RUNTIME_DIR/bin/secretbrokerd</string>
    <key>SECRETBROKER_DEV_APPROVE</key><string>$dev_approve</string>
    <key>SECRETBROKER_DEV_FILEKEY</key><string>1</string>
    <key>SECRETBROKER_DEV_ALLOW_UNSIGNED</key><string>1</string>
  </dict>
</dict>
</plist>
PLIST
}

open_app() {
  /usr/bin/open -n "$APP_BUNDLE"
}

if [[ "$MODE" == "--stage" || "$MODE" == "stage" ]]; then
  build_and_stage 0
  printf '%s\n' "$APP_BUNDLE"
  exit 0
fi

stop_previous
build_and_stage

case "$MODE" in
  run)
    open_app
    ;;
  --debug|debug)
    env SECRETBROKER_HOME="$SUPPORT_DIR" SECRETBROKER_SOCK="$SOCKET_PATH" \
      SECRETBROKER_CLI="$RUNTIME_DIR/bin/secretbroker" \
      SECRETBROKER_DAEMON="$RUNTIME_DIR/bin/secretbrokerd" \
      SECRETBROKER_DEV_APPROVE=1 SECRETBROKER_DEV_FILEKEY=1 \
      SECRETBROKER_DEV_ALLOW_UNSIGNED=1 lldb -- "$APP_BINARY"
    ;;
  --logs|logs)
    open_app
    /usr/bin/log stream --info --style compact --predicate "process == \"$APP_NAME\""
    ;;
  --telemetry|telemetry)
    open_app
    /usr/bin/log stream --info --style compact --predicate "subsystem == \"$BUNDLE_ID\""
    ;;
  --verify|verify)
    open_app
    daemon_pid=""
    for _ in {1..50}; do
      if pgrep -x "$APP_NAME" >/dev/null \
        && SECRETBROKER_HOME="$SUPPORT_DIR" SECRETBROKER_SOCK="$SOCKET_PATH" \
          "$RUNTIME_DIR/bin/secretbroker" status >/dev/null 2>&1; then
        while IFS= read -r candidate; do
          command="$(ps -p "$candidate" -o command= 2>/dev/null || true)"
          if [[ "$command" == "$RUNTIME_DIR/bin/secretbrokerd" ]]; then
            daemon_pid="$candidate"
            break
          fi
        done < <(pgrep -f 'secretbrokerd' 2>/dev/null || true)
        [[ "$daemon_pid" =~ ^[0-9]+$ ]] && break
      fi
      sleep 0.1
    done
    [[ "$daemon_pid" =~ ^[0-9]+$ ]] || {
      echo "SecretBroker app-owned daemon did not become healthy; see $DAEMON_LOG" >&2
      exit 1
    }
    echo "$daemon_pid" >"$DAEMON_PID_FILE"
    ;;
  *)
    echo "usage: $0 [run|--stage|--debug|--logs|--telemetry|--verify]" >&2
    exit 2
    ;;
esac
