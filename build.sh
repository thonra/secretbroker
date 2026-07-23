#!/bin/bash
# Direct swiftc build — bypasses the broken PackageDescription in this
# Command Line Tools install. Produces runnable binaries in .build-manual/.
#
# Also works around a corrupted CLT that ships a stale duplicate
# `module.modulemap` alongside `bridging.modulemap` (both define SwiftBridging),
# which otherwise breaks importing Foundation. We mask the stale file with a
# VFS overlay; on a healthy toolchain this is skipped.
set -eo pipefail
cd "$(dirname "$0")"

BUILD_MODE="${KEYBROKER_BUILD_MODE:-debug}"
if [[ "$BUILD_MODE" == "debug" ]]; then
    BUILD=.build-manual
    DEBUG_FLAGS=(-D DEBUG)
elif [[ "$BUILD_MODE" == "release" ]]; then
    BUILD=.build-manual-release
    DEBUG_FLAGS=()
else
    echo "KEYBROKER_BUILD_MODE must be debug or release" >&2
    exit 2
fi
mkdir -p "$BUILD"
ABS_BUILD="$PWD/$BUILD"
SDK="$(xcrun --show-sdk-path)"
MCACHE="$BUILD/mcache"
ARCH="$(uname -m)"

# --- toolchain workaround: mask stale duplicate SwiftBridging module map ---
VFS_FLAGS=()
SWIFT_INC="$(cd "$(dirname "$(xcrun -f swiftc)")/../include/swift" 2>/dev/null && pwd || true)"
echo ">> swift include dir: ${SWIFT_INC:-<none>}"
if [[ -n "$SWIFT_INC" && -f "$SWIFT_INC/module.modulemap" && -f "$SWIFT_INC/bridging.modulemap" ]]; then
    echo ">> detected duplicate SwiftBridging module maps; applying VFS overlay workaround"
    printf '// intentionally empty\n' > "$BUILD/empty.modulemap"
    cat > "$BUILD/overlay.yaml" <<EOF
{ "version": 0, "case-sensitive": false, "roots": [
  { "type": "file",
    "name": "$SWIFT_INC/module.modulemap",
    "external-contents": "$ABS_BUILD/empty.modulemap" } ] }
EOF
    VFS_FLAGS=(-vfsoverlay "$ABS_BUILD/overlay.yaml")
fi

COMMON=(-sdk "$SDK" -target "$ARCH-apple-macosx13.0" "${DEBUG_FLAGS[@]}"
        -module-cache-path "$MCACHE" "${VFS_FLAGS[@]}"
        -I Sources/CSQLite -I Sources/CCommonCrypto -I "$BUILD")
LINK=(-L "$BUILD" -Xlinker -rpath -Xlinker "$ABS_BUILD")

split_args() {  # populates FLAGS and SRCS from args split at "--"
    FLAGS=(); SRCS=(); local seen=0
    for a in "$@"; do
        if [[ "$a" == "--" ]]; then seen=1; continue; fi
        if [[ $seen -eq 0 ]]; then FLAGS+=("$a"); else SRCS+=("$a"); fi
    done
}

lib() {
    local module="$1"; shift; split_args "$@"
    echo ">> building lib $module"
    swiftc "${COMMON[@]}" "${LINK[@]}" \
        -module-name "$module" \
        -emit-module -emit-module-path "$BUILD/$module.swiftmodule" \
        -emit-library -o "$BUILD/lib$module.dylib" \
        -Xlinker -install_name -Xlinker "@rpath/lib$module.dylib" \
        "${FLAGS[@]}" "${SRCS[@]}"
}

exe() {
    local name="$1"; shift; split_args "$@"
    echo ">> building exe $name"
    swiftc "${COMMON[@]}" "${LINK[@]}" \
        -o "$BUILD/$name" \
        "${FLAGS[@]}" "${SRCS[@]}"
}

lib KeyBrokerCore -- Sources/KeyBrokerCore/*.swift

lib KeyBrokerChrome -lKeyBrokerCore -lsqlite3 -- Sources/KeyBrokerChrome/*.swift

lib KeyBrokerVault -lKeyBrokerCore \
    -framework Security -framework LocalAuthentication -- \
    Sources/KeyBrokerVault/*.swift

lib KeyBrokerTestSupport \
    -lKeyBrokerCore -lKeyBrokerChrome -lKeyBrokerVault -lsqlite3 \
    -framework Security -framework LocalAuthentication -- \
    Sources/KeyBrokerTestSupport/*.swift

exe keybrokerd -lKeyBrokerCore -lKeyBrokerChrome -lKeyBrokerVault -lsqlite3 \
    -framework Security -framework LocalAuthentication -- \
    Sources/keybrokerd/*.swift

exe keybroker -lKeyBrokerCore -- Sources/keybroker/*.swift

exe keybroker-mcp -lKeyBrokerCore -- Sources/keybroker-mcp/*.swift

exe KeyBrokerApp -lKeyBrokerCore \
    -framework AppKit -framework LocalAuthentication -- \
    Sources/KeyBrokerApp/*.swift

exe keybroker-check \
    -lKeyBrokerCore -lKeyBrokerChrome -lKeyBrokerVault -lKeyBrokerTestSupport -lsqlite3 \
    -framework Security -framework LocalAuthentication -- \
    Sources/keybroker-check/*.swift

echo ">> OK: binaries in $BUILD/"
