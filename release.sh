#!/bin/bash
# Build and verify the universal macOS release ZIP from SwiftPM products.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=scripts/sign-package.sh
source ./scripts/sign-package.sh

die() {
  echo "$*" >&2
  exit 1
}

hash_file() {
  shasum -a 256 <"$1" | awk '{print $1}'
}

make_zip() {
  ditto -c -k --sequesterRsrc --keepParent "$1" "$2"
}

check_layout() {
  local root="$1" file archs entries plist expected tool
  local app="$root/SecretBroker.app" helpers="$root/SecretBroker.app/Contents/Helpers"
  for entries in "$root" "$root/bin" "$app" "$app/Contents" "$app/Contents/MacOS" "$helpers"; do
    [[ -d "$entries" && ! -L "$entries" ]] || die "Expected directory: $entries"
  done
  [[ "$(LC_ALL=C ls -A "$root")" == $'SecretBroker.app\nbin' ]] || die "Unexpected release contents."
  [[ "$(LC_ALL=C ls -A "$root/bin")" == $'secretbroker\nsecretbroker-mcp\nsecretbrokerd' ]] ||
    die "Unexpected standalone tools."
  [[ "$(LC_ALL=C ls -A "$helpers")" == $'secretbroker\nsecretbroker-mcp\nsecretbrokerd' ]] ||
    die "Unexpected bundled tools."
  [[ "$(LC_ALL=C ls -A "$app/Contents/MacOS")" == "SecretBroker" ]] || die "Unexpected app executables."

  plist="$app/Contents/Info.plist"
  [[ -f "$plist" && ! -L "$plist" ]] || die "Missing app metadata."
  plutil -lint "$plist"
  for expected in "CFBundleIdentifier=com.secretbroker.app" "CFBundleExecutable=SecretBroker" \
    "CFBundlePackageType=APPL" "CFBundleShortVersionString=$version" "LSMinimumSystemVersion=13.0"; do
    [[ "$(plutil -extract "${expected%%=*}" raw -o - "$plist")" == "${expected#*=}" ]] ||
      die "Unexpected app metadata for ${expected%%=*}."
  done
  [[ "$(plutil -extract CFBundleVersion raw -o - "$plist")" =~ ^[1-9][0-9]*$ ]] ||
    die "Invalid app build number."

  for file in "$app/Contents/MacOS/SecretBroker" "$root"/bin/* "$helpers"/*; do
    [[ -f "$file" && -x "$file" && ! -L "$file" ]] || die "Invalid executable: $file"
    archs="$(lipo -archs "$file" | tr ' ' '\n' | LC_ALL=C sort)"
    [[ "$archs" == $'arm64\nx86_64' ]] || die "Expected arm64 and x86_64 in $file."
  done
  for tool in secretbroker secretbrokerd secretbroker-mcp; do
    cmp -s "$helpers/$tool" "$root/bin/$tool" || die "Bundled and standalone $tool do not match."
  done
}

prepare() {
  local archive="$1" arch_bin arch
  local root="$scratch/$package"
  local arm_bin intel_bin product swift_args
  mkdir -p "$root/bin" "$scratch/products"
  for arch in arm64 x86_64; do
    echo ">> building $arch release products"
    swift_args=(-c release --arch "$arch" --scratch-path ".build/release-$arch")
    /usr/bin/swift build "${swift_args[@]}"
    arch_bin="$(/usr/bin/swift build "${swift_args[@]}" --show-bin-path)"
    case "$arch" in
      arm64) arm_bin="$arch_bin" ;;
      x86_64) intel_bin="$arch_bin" ;;
    esac
  done
  for product in SecretBrokerApp secretbroker secretbrokerd secretbroker-mcp; do
    xcrun lipo -create "$arm_bin/$product" "$intel_bin/$product" -output "$scratch/products/$product"
  done
  ./package-app.sh - "$version" "$scratch/products" "$root/SecretBroker.app"
  mv "$scratch/products"/secretbroker* "$root/bin/"
  check_layout "$root"
  make_zip "$root" "$archive"
}

require_signing_credentials() {
  [[ "$signing_identity" == Developer\ ID\ Application:* ]] ||
    die "SECRETBROKER_SIGNING_IDENTITY must name a Developer ID Application identity."
  [[ -n "$notary_profile" ]] || die "SECRETBROKER_NOTARY_PROFILE is required."
}

sign_and_notarize() {
  local input="$1" output="$2" root="$scratch/signed/$package"
  local notary submission id status log="$scratch/$log_name" initial_hash
  local notary_options=(--keychain-profile "$notary_profile")
  if [[ -n "${SECRETBROKER_SIGNING_KEYCHAIN:-}" ]]; then
    notary_options+=(--keychain "$SECRETBROKER_SIGNING_KEYCHAIN")
  fi

  mkdir -p "$scratch/signed"
  ditto -x -k "$input" "$scratch/signed"
  check_layout "$root"
  sign_package "$signing_identity" "$root/SecretBroker.app" "$root/bin"
  make_zip "$root" "$scratch/$archive_name"
  initial_hash="$(hash_file "$scratch/$archive_name")"

  echo ">> submitting signed archive to Apple"
  submission="$scratch/submission.json"
  xcrun notarytool submit "$scratch/$archive_name" "${notary_options[@]}" --output-format json >"$submission"
  id="$(plutil -extract id raw -o - "$submission")"
  [[ "$id" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]] ||
    die "Apple did not return a usable notarization submission ID."
  echo ">> notarization submission $id"
  notary="$scratch/notary-result.json"
  xcrun notarytool wait "$id" "${notary_options[@]}" --timeout 20m --output-format json >"$notary"
  status="$(plutil -extract status raw -o - "$notary")"
  [[ "$status" == Accepted ]] || die "Apple returned '$status' for submission $id."
  xcrun notarytool log "$id" "${notary_options[@]}" "$log"
  [[ "$(plutil -extract status raw -o - "$log")" == Accepted &&
    "$(plutil -extract sha256 raw -o - "$log")" == "$initial_hash" ]] ||
    die "Apple's accepted log does not match the submitted archive."

  xcrun stapler staple "$root/SecretBroker.app"
  mkdir -p "$output"
  make_zip "$root" "$scratch/stapled.zip"
  mv -f "$scratch/stapled.zip" "$output/$archive_name"
  (cd "$output" && shasum -a 256 "$archive_name" >"$archive_name.sha256")
  mv -f "$log" "$output/$log_name"
}

verify_developer_id() {
  local file="$1" identifier="$2" team="$3" arch details
  local requirement="anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$team\" and identifier \"$identifier\""
  local options=(--verify --strict --all-architectures --verbose=2)
  if [[ "$identifier" == com.secretbroker.app ]]; then
    options+=(--deep)
  else
    # Apple publishes online tickets for standalone tools.
    options+=(--check-notarization)
    requirement="$requirement and notarized"
  fi
  codesign "${options[@]}" -R="$requirement" "$file"
  for arch in arm64 x86_64; do
    details="$(codesign --display --arch "$arch" --verbose=4 "$file" 2>&1)"
    grep -Eq 'flags=0x[[:xdigit:]]+\([^)]*runtime' <<<"$details" ||
      die "Missing hardened runtime for $file ($arch)."
    grep -Eq '^Timestamp=.+$' <<<"$details" || die "Missing secure timestamp for $file ($arch)."
  done
}

verify_release() {
  local output="$1" archive="$1/$archive_name" log="$1/$log_name" digest
  local root="$scratch/verified/$package" app="$scratch/verified/$package/SecretBroker.app"
  local team="${SECRETBROKER_RELEASE_TEAM_ID:-}"
  [[ "$team" =~ ^[A-Z0-9]{10}$ ]] || die "SECRETBROKER_RELEASE_TEAM_ID must be the Apple Team ID."
  digest="$(hash_file "$archive")"
  [[ "$(cat "$output/$archive_name.sha256")" == "$digest  $archive_name" ]] ||
    die "Release checksum mismatch."
  [[ "$(plutil -extract status raw -o - "$log")" == Accepted ]] ||
    die "The notarization log is missing an Accepted result."

  mkdir -p "$scratch/verified"
  ditto -x -k "$archive" "$scratch/verified"
  check_layout "$root"
  verify_developer_id "$app" com.secretbroker.app "$team"
  verify_developer_id "$root/bin/secretbrokerd" com.secretbroker.daemon "$team"
  verify_developer_id "$root/bin/secretbroker-mcp" com.secretbroker.mcp "$team"
  verify_developer_id "$root/bin/secretbroker" com.secretbroker.cli "$team"
  xcrun stapler validate "$app"
  if command -v syspolicy_check >/dev/null; then
    syspolicy_check distribution "$app"
  else
    spctl --assess --type execute --verbose=2 "$app"
  fi
}

mode="${1:-}"
case "$mode" in
  --dry-run|--prepare|--sign|--verify) shift ;;
  *) mode=release ;;
esac
version="${1:-}"
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  die "Usage: $0 [--dry-run|--prepare|--sign|--verify] <major.minor.patch> [input/output paths]"
shift

package="SecretBroker-$version"
archive_name="$package-macOS.zip"
log_name="$package-notarization.json"
signing_identity="${SECRETBROKER_SIGNING_IDENTITY:-${KEYBROKER_SIGNING_IDENTITY:-}}"
notary_profile="${SECRETBROKER_NOTARY_PROFILE:-${KEYBROKER_NOTARY_PROFILE:-}}"
umask 077
scratch="$(mktemp -d "${TMPDIR:-/tmp}/secretbroker-release.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT

case "$mode" in
  --dry-run)
    [[ "$#" -eq 0 ]] || die "--dry-run takes only a version."
    prepare "$scratch/ad-hoc.zip"
    mkdir "$scratch/reopened"
    ditto -x -k "$scratch/ad-hoc.zip" "$scratch/reopened"
    check_layout "$scratch/reopened/$package"
    codesign --verify --deep --strict --all-architectures "$scratch/reopened/$package/SecretBroker.app"
    for binary in "$scratch/reopened/$package"/bin/*; do
      codesign --verify --strict --all-architectures "$binary"
    done
    echo ">> ad-hoc universal archive passed the dry run."
    ;;
  --prepare)
    [[ "$#" -eq 1 ]] || die "--prepare requires an intermediate ZIP path."
    prepare "$1"
    ;;
  --sign)
    [[ "$#" -eq 2 ]] || die "--sign requires an intermediate ZIP and an output directory."
    require_signing_credentials
    sign_and_notarize "$1" "$2"
    ;;
  --verify)
    [[ "$#" -eq 1 ]] || die "--verify requires an output directory."
    verify_release "$1"
    ;;
  release)
    [[ "$#" -eq 0 ]] || die "Provide only a version."
    require_signing_credentials
    [[ "${SECRETBROKER_RELEASE_TEAM_ID:-}" =~ ^[A-Z0-9]{10}$ ]] ||
      die "SECRETBROKER_RELEASE_TEAM_ID must be the Apple Team ID."
    prepare "$scratch/intermediate.zip"
    sign_and_notarize "$scratch/intermediate.zip" "$scratch/distribution"
    verify_release "$scratch/distribution"
    mkdir -p dist
    mv -f "$scratch/distribution"/"$package"* dist/
    echo ">> verified distribution files are in dist/"
    ;;
esac
