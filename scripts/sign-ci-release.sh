#!/bin/bash
# Imported credentials are used only by the protected signing step.
set +x
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
  echo "$*" >&2
  exit 1
}

decode_secret() {
  local value="$1" output="$2" description="$3"
  # The fork uses base64 .p12/.p8 files. Never interpret an input as a URI or path.
  if [[ ! "$value" =~ ^[A-Za-z0-9+/=[:space:]]+$ ]] ||
    ! printf '%s' "$value" | /usr/bin/base64 -D >"$output" 2>/dev/null ||
    [[ ! -s "$output" ]]; then
    fail "$description"
  fi
}

[[ "$#" == 3 ]] || fail "Provide the release version, input ZIP, and output directory."
certificate_blob="${CSC_LINK:?Set the release-signing environment certificate.}"
certificate_password="${CSC_KEY_PASSWORD:?Set the release-signing environment certificate password.}"
api_key_blob="${APPLE_API_KEY_BASE64:?Set the release-signing environment Team API key.}"
api_key_id="${APPLE_API_KEY_ID:?Set the release-signing environment Team API Key ID.}"
api_issuer="${APPLE_API_ISSUER:?Set the release-signing environment Team API Issuer ID.}"
unset CSC_LINK CSC_KEY_PASSWORD APPLE_API_KEY_BASE64 APPLE_API_KEY_ID APPLE_API_ISSUER
[[ "$api_key_id" =~ ^[A-Za-z0-9]{10,}$ ]] || fail "APPLE_API_KEY_ID must be a Team API key ID."
[[ "$api_issuer" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]] ||
  fail "APPLE_API_ISSUER must be a Team API issuer UUID."
team="${SECRETBROKER_RELEASE_TEAM_ID:-}"
[[ "$team" =~ ^[A-Z0-9]{10}$ ]] || fail "Set RELEASE_APPLE_TEAM_ID to the Apple Team ID."

umask 077
key_dir="$(mktemp -d "${RUNNER_TEMP:?}/secretbroker-keys.XXXXXX")"
keychain="$key_dir/signing.keychain-db"
certificate="$key_dir/certificate.p12"
api_key="$key_dir/AuthKey.p8"
original_keychains=()
restore_keychains=false

cleanup() {
  local status="$?"
  trap - EXIT
  if [[ -e "$keychain" ]] && ! security delete-keychain "$keychain"; then
    echo "Could not delete the temporary signing keychain." >&2
    status=1
  fi
  if [[ "$restore_keychains" == true ]] &&
    ! security list-keychains -d user -s ${original_keychains[@]+"${original_keychains[@]}"}; then
    echo "Could not restore the runner's keychain search list." >&2
    status=1
  fi
  rm -rf "$key_dir" || status=1
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

decode_secret "$certificate_blob" "$certificate" "CSC_LINK must be the base64-encoded Developer ID Application .p12."
decode_secret "$api_key_blob" "$api_key" "APPLE_API_KEY_BASE64 must be the base64-encoded Team API .p8."
unset certificate_blob api_key_blob
grep -qx -- '-----BEGIN PRIVATE KEY-----' "$api_key" &&
  grep -qx -- '-----END PRIVATE KEY-----' "$api_key" ||
  fail "APPLE_API_KEY_BASE64 must contain a PEM-encoded Team API private key."

# codesign uses the search list to construct the chain even with --keychain.
original_list="$(security list-keychains -d user)"
while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  [[ "$line" =~ ^[[:space:]]*\"([^\"]+)\"[[:space:]]*$ ]] ||
    fail "Could not read the runner's keychain search list."
  original_keychains+=("${BASH_REMATCH[1]}")
done <<<"$original_list"
restore_keychains=true
keychain_password="$(uuidgen)"
printf '::add-mask::%s\n' "$keychain_password"
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 2400 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$certificate" -f pkcs12 -P "$certificate_password" -T /usr/bin/codesign -k "$keychain"
unset certificate_password
rm -f "$certificate"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$keychain_password" "$keychain" >/dev/null
unset keychain_password
security list-keychains -d user -s "$keychain" ${original_keychains[@]+"${original_keychains[@]}"}

# Use the bundled public Apple intermediate if the .p12 omitted it.
intermediate="scripts/certificates/DeveloperIDG2CA.cer"
fingerprint=f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a
if ! security find-certificate -a -Z -c 'Developer ID Certification Authority' "$keychain" 2>/dev/null |
  awk -v expected="$fingerprint" '
    $1 == "SHA-256" && $2 == "hash:" && tolower($3) == expected { found = 1 }
    END { exit !found }
  '; then
  printf '%s  %s\n' "$fingerprint" "$intermediate" | shasum -a 256 -c >/dev/null
  security verify-cert -q -c "$intermediate" -p basic -l -L -N
  security import "$intermediate" -t cert -f x509 -k "$keychain"
fi

# Require one valid Developer ID Application identity for the configured team.
identities="$(security find-identity -v -p codesigning "$keychain")"
identity="$(awk -F '"' -v suffix=" ($team)" '
  $2 ~ /^Developer ID Application: / && substr($2, length($2) - length(suffix) + 1) == suffix {
    print $2
  }
' <<<"$identities")"
if [[ -z "$identity" || "$identity" == *$'\n'* ]]; then
  echo "Import a .p12 containing exactly one usable Developer ID Application identity for the release team." >&2
  exit 1
fi

profile=secretbroker-ci
xcrun notarytool store-credentials "$profile" --keychain "$keychain" \
  --key "$api_key" --key-id "$api_key_id" --issuer "$api_issuer"
unset api_key_id api_issuer
rm -f "$api_key"

SECRETBROKER_SIGNING_IDENTITY="$identity" \
SECRETBROKER_SIGNING_KEYCHAIN="$keychain" \
SECRETBROKER_NOTARY_PROFILE="$profile" \
  ./release.sh --sign "$@"
