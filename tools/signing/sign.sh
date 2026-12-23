#!/usr/bin/env bash
# Code-signs agent binaries in place, when the build has credentials for it.
#
#   tools/signing/sign.sh FILE...
#
# Files are chosen by name: *-windows-*.exe get an Authenticode signature,
# *-darwin-* a Developer ID signature (and notarization). Anything else is
# left alone. `make agents` calls this for the Windows tray before it is
# embedded in the agent, then for the agents, so every hash computed later
# (SHA256SUMS, the server's signed update manifests, the install script's
# .sha256) describes the signed bytes.
#
# With no credentials for a platform its files stay unsigned and a notice
# says so; the build continues. Set MUSTRA_SIGN_REQUIRED=1 to make that an
# error instead, so a release cannot ship unsigned because a secret expired.
# A configured signer that fails, or a signature that does not verify,
# always fails the build.
#
# Windows (osslsigncode; native, or in a local container built from
# tools/signing/Dockerfile when it is not installed):
#   MUSTRA_WINDOWS_PFX_BASE64       the code-signing certificate and key, PKCS#12, base64
#   MUSTRA_WINDOWS_PFX_PASSWORD     its password
# or a key that never leaves a hardware or cloud HSM, through PKCS#11
# (needs osslsigncode and the OpenSSL PKCS#11 engine installed natively):
#   MUSTRA_WINDOWS_PKCS11_MODULE    path of the vendor's PKCS#11 library
#   MUSTRA_WINDOWS_PKCS11_KEY       pkcs11: URI of the key
#   MUSTRA_WINDOWS_PKCS11_PIN       the token PIN, if the URI does not carry one
#   MUSTRA_WINDOWS_CERTS            path of the PEM certificate chain for that key
# and for both:
#   MUSTRA_WINDOWS_TIMESTAMP_URL    RFC 3161 servers, space-separated, tried in
#                                   order (default: DigiCert, then Sectigo);
#                                   "none" only for tests
#   MUSTRA_WINDOWS_VERIFY_CAFILE    trust anchors for the check after signing
#                                   (default: the system's); tests only
#
# macOS (rcodesign, which runs on Linux; a pinned release is downloaded and
# checksum-verified when it is not on PATH):
#   MUSTRA_MACOS_P12_BASE64         Developer ID Application certificate and key, PKCS#12, base64
#   MUSTRA_MACOS_P12_PASSWORD       its password
#   MUSTRA_MACOS_NOTARY_ISSUER      App Store Connect API key: issuer ID
#   MUSTRA_MACOS_NOTARY_KEY_ID      ... key ID
#   MUSTRA_MACOS_NOTARY_KEY_BASE64  ... the AuthKey_<id>.p8 file, base64
#   MUSTRA_MACOS_TIMESTAMP_URL      default Apple's; "none" only for tests
# (the certificate file is opened with openssl, which must be installed)
# or, on a Mac, an identity already in the keychain, signed with codesign
# and notarized with notarytool (same notary variables):
#   MUSTRA_MACOS_IDENTITY           e.g. "Developer ID Application: Name (TEAMID)"
# or, for tests on a Mac with no identity at all:
#   MUSTRA_MACOS_ADHOC=1            ad-hoc signature with the hardened runtime
#
# Every macOS signature carries the identifier dev.mustra.agent, which the
# PPPC profile and the installer's re-signing rule match (deploy.go).
set -euo pipefail

readonly MAC_IDENTIFIER=dev.mustra.agent
readonly SIGNER_DESCRIPTION="mustra agent"
readonly SIGNER_URL="https://github.com/mustra-dev/mustra"
readonly RCODESIGN_VERSION=0.29.0
here="$(cd "$(dirname "$0")" && pwd)"

log() { echo "sign: $*" >&2; }
die() {
  if [ "${GITHUB_ACTIONS:-}" = true ]; then echo "::error title=Code signing::$*"; fi
  log "error: $*"
  exit 1
}
# skip leaves a platform's files unsigned, visibly.
skip() {
  local msg="$1"
  if [ "${MUSTRA_SIGN_REQUIRED:-}" = 1 ]; then
    die "$msg, and MUSTRA_SIGN_REQUIRED=1"
  fi
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    # A tag build is a release: shipping it unsigned deserves more than a note.
    case "${GITHUB_REF:-}" in
      refs/tags/*) echo "::warning title=Code signing::$msg" ;;
      *) echo "::notice title=Code signing::$msg" ;;
    esac
  fi
  log "$msg"
}

# A private scratch directory for decoded secrets, and one for the files
# being signed, removed on every exit. Created up front: the helpers below
# run inside $(...), where a directory made lazily would be forgotten.
secrets="" work=""
trap 'rm -rf "$secrets" "$work"' EXIT
secrets="$(umask 077 && mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/mustra-sign.XXXXXX")"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/mustra-sign-work.XXXXXX")"
secret_dir() { echo "$secrets"; }
# put_secret NAME VALUE writes VALUE to a 0600 file and prints its path.
# Passwords travel in files, never on a command line where ps shows them.
put_secret() {
  local f
  f="$(secret_dir)/$1"
  (umask 077 && printf '%s' "$2" >"$f")
  echo "$f"
}
put_base64() {
  local f
  f="$(secret_dir)/$1"
  (umask 077 && printf '%s' "$2" | base64 -d >"$f") || die "$1 is not valid base64"
  [ -s "$f" ] || die "$1 is empty"
  echo "$f"
}

# ---- Windows: Authenticode ------------------------------------------------

ossl_image=""
# ossl_prepare decides how osslsigncode runs: natively when it is installed
# (MUSTRA_SIGN_USE_CONTAINER=1 forces the container), otherwise in a local
# image built from tools/signing/Dockerfile. Called outside any `if`, so a
# failed image build stops the script rather than reading as a bad signature.
ossl_prepare() {
  if [ -z "${MUSTRA_SIGN_USE_CONTAINER:-}" ] && command -v osslsigncode >/dev/null 2>&1; then
    return
  fi
  command -v docker >/dev/null 2>&1 || die "osslsigncode is not installed and docker is not available to run it"
  # Tagged by the Dockerfile's content, so an edit rebuilds it.
  ossl_image="mustra-osslsigncode:$(sha256sum "$here/Dockerfile" | cut -c1-12)"
  if ! docker image inspect "$ossl_image" >/dev/null 2>&1; then
    log "building $ossl_image (osslsigncode is not installed here)"
    docker build -q -t "$ossl_image" "$here" >/dev/null || die "could not build the osslsigncode image"
  fi
}
# ossl runs osslsigncode, in the container with the working directory and
# the secrets directory mounted at the same paths when there is one.
ossl() {
  if [ -z "$ossl_image" ]; then
    osslsigncode "$@"
    return
  fi
  local mounts=(-v "$work:$work" -v "$secrets:$secrets:ro")
  if [ -n "${MUSTRA_WINDOWS_VERIFY_CAFILE:-}" ]; then
    mounts+=(-v "$MUSTRA_WINDOWS_VERIFY_CAFILE:$MUSTRA_WINDOWS_VERIFY_CAFILE:ro")
  fi
  docker run --rm --network host --user "$(id -u):$(id -g)" "${mounts[@]}" -w "$work" "$ossl_image" "$@"
}

sign_windows() {
  # Plain assignments, so a failure inside $(...) stops the script.
  local key_args=() pfx pass pin
  if [ -n "${MUSTRA_WINDOWS_PFX_BASE64:-}" ]; then
    pfx="$(put_base64 windows.pfx "$MUSTRA_WINDOWS_PFX_BASE64")"
    pass="$(put_secret windows.pass "${MUSTRA_WINDOWS_PFX_PASSWORD:-}")"
    key_args=(-pkcs12 "$pfx" -readpass "$pass")
  elif [ -n "${MUSTRA_WINDOWS_PKCS11_MODULE:-}" ]; then
    [ -n "${MUSTRA_WINDOWS_PKCS11_KEY:-}" ] || die "MUSTRA_WINDOWS_PKCS11_MODULE is set without MUSTRA_WINDOWS_PKCS11_KEY"
    [ -r "${MUSTRA_WINDOWS_CERTS:-}" ] || die "MUSTRA_WINDOWS_PKCS11_MODULE needs MUSTRA_WINDOWS_CERTS, a readable PEM chain"
    command -v osslsigncode >/dev/null 2>&1 || die "PKCS#11 signing needs osslsigncode installed on this machine"
    key_args=(-pkcs11module "$MUSTRA_WINDOWS_PKCS11_MODULE" -key "$MUSTRA_WINDOWS_PKCS11_KEY"
      -certs "$MUSTRA_WINDOWS_CERTS")
    if [ -n "${MUSTRA_WINDOWS_PKCS11_ENGINE:-}" ]; then
      key_args+=(-pkcs11engine "$MUSTRA_WINDOWS_PKCS11_ENGINE")
    fi
    if [ -n "${MUSTRA_WINDOWS_PKCS11_PIN:-}" ]; then
      pin="$(put_secret pkcs11.pin "$MUSTRA_WINDOWS_PKCS11_PIN")"
      key_args+=(-readpass "$pin")
    fi
  else
    skip "no Windows code-signing certificate configured (MUSTRA_WINDOWS_PFX_BASE64); left unsigned: ${*##*/}"
    return 0
  fi

  # PKCS#11 needs the native tool (checked above); a PFX can use either.
  if [ -n "${MUSTRA_WINDOWS_PFX_BASE64:-}" ]; then ossl_prepare; fi
  local tsa_list="${MUSTRA_WINDOWS_TIMESTAMP_URL:-http://timestamp.digicert.com http://timestamp.sectigo.com}"
  local verify_args=()
  if [ -n "${MUSTRA_WINDOWS_VERIFY_CAFILE:-}" ]; then
    verify_args=(-CAfile "$MUSTRA_WINDOWS_VERIFY_CAFILE")
  fi
  local f name tsa ok
  for f in "$@"; do
    name="$(basename "$f")"
    cp "$f" "$work/$name.unsigned"
    rm -f "$work/$name"
    if [ "$tsa_list" = none ]; then
      ossl sign "${key_args[@]}" -h sha256 -n "$SIGNER_DESCRIPTION" -i "$SIGNER_URL" \
        -in "$work/$name.unsigned" -out "$work/$name" >/dev/null || die "signing $name failed"
    else
      # A timestamp keeps the signature valid after the certificate
      # expires. Time-stamping servers have bad minutes, so try each one
      # a few times before giving up; never ship without one.
      ok=""
      for attempt in 1 2 3; do
        for tsa in $tsa_list; do
          if ossl sign "${key_args[@]}" -h sha256 -n "$SIGNER_DESCRIPTION" -i "$SIGNER_URL" -ts "$tsa" \
            -in "$work/$name.unsigned" -out "$work/$name" >/dev/null; then
            ok=1
            break 2
          fi
          rm -f "$work/$name"
          log "signing $name with time-stamp server $tsa failed (attempt $attempt)"
        done
        sleep $((attempt * 5))
      done
      [ -n "$ok" ] || die "signing $name failed with every time-stamp server"
    fi
    ossl verify "${verify_args[@]}" -in "$work/$name" >"$work/$name.verify" 2>&1 ||
      { cat "$work/$name.verify" >&2; die "the Authenticode signature on $name does not verify"; }
    # osslsigncode verify still succeeds when the timestamp does not verify
    # (it falls back to checking the certificate at the current time), and
    # the timestamp is what keeps the signature valid after the
    # certificate expires: check it separately.
    if [ "$tsa_list" != none ] && ! grep -q "^Timestamp Server Signature verification: ok" "$work/$name.verify"; then
      cat "$work/$name.verify" >&2
      die "the timestamp on $name does not verify"
    fi
    cp "$work/$name" "$f"
    if [ "$tsa_list" = none ]; then
      log "signed $name (Authenticode, no timestamp)"
    else
      log "signed $name (Authenticode, timestamped)"
    fi
  done
}

# ---- macOS: Developer ID ------------------------------------------------------

rcodesign_bin=""
find_rcodesign() {
  if command -v rcodesign >/dev/null 2>&1; then
    rcodesign_bin="$(command -v rcodesign)"
    return
  fi
  local asset sum
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) asset=x86_64-unknown-linux-musl sum=dbe85cedd8ee4217b64e9a0e4c2aef92ab8bcaaa41f20bde99781ff02e600002 ;;
    Linux/aarch64 | Linux/arm64) asset=aarch64-unknown-linux-musl sum=4af92c87ddf52f5f2d1258a3b4e56c7dcb8f1b2468df744976c5f139e031961f ;;
    Darwin/*) asset=macos-universal sum=d98372d5524226ccf9dc0eda03d4e4f5826182dabb2fc3f2bd303ed9113a748d ;;
    *) die "no rcodesign release for $(uname -s)/$(uname -m); install rcodesign" ;;
  esac
  local cache="${XDG_CACHE_HOME:-$HOME/.cache}/mustra-signing/rcodesign-$RCODESIGN_VERSION-$asset"
  if [ ! -x "$cache/rcodesign" ]; then
    local name="apple-codesign-$RCODESIGN_VERSION-$asset"
    local tmp
    tmp="$(mktemp -d)"
    log "downloading rcodesign $RCODESIGN_VERSION"
    curl -fsSL --retry 3 -o "$tmp/$name.tar.gz" \
      "https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign%2F$RCODESIGN_VERSION/$name.tar.gz" ||
      die "could not download rcodesign"
    echo "$sum  $tmp/$name.tar.gz" | sha256sum -c --quiet - 2>/dev/null ||
      echo "$sum  $tmp/$name.tar.gz" | shasum -a 256 -c --quiet - ||
      die "rcodesign download does not match its pinned checksum"
    tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
    mkdir -p "$cache"
    mv "$tmp/$name/rcodesign" "$cache/rcodesign"
    rm -rf "$tmp"
  fi
  rcodesign_bin="$cache/rcodesign"
}

notary_configured() {
  [ -n "${MUSTRA_MACOS_NOTARY_ISSUER:-}" ] && [ -n "${MUSTRA_MACOS_NOTARY_KEY_ID:-}" ] &&
    [ -n "${MUSTRA_MACOS_NOTARY_KEY_BASE64:-}" ]
}

# Notarization of a bare Mach-O executable: Apple records the ticket
# against the binary's code directory hash, and Gatekeeper looks it up
# online. A ticket cannot be stapled to a bare executable (only to an app
# bundle, disk image or installer package), so there is no staple step.
notarize() {
  local f="$1" p8
  p8="$(put_base64 "AuthKey_${MUSTRA_MACOS_NOTARY_KEY_ID}.p8" "$MUSTRA_MACOS_NOTARY_KEY_BASE64")"
  if [ "$(uname -s)" = Darwin ] && [ -n "${MUSTRA_MACOS_IDENTITY:-}" ]; then
    local zip
    zip="$(secret_dir)/$(basename "$f").zip"
    /usr/bin/ditto -c -k "$f" "$zip"
    xcrun notarytool submit "$zip" --key "$p8" --key-id "$MUSTRA_MACOS_NOTARY_KEY_ID" \
      --issuer "$MUSTRA_MACOS_NOTARY_ISSUER" --wait --timeout 30m >&2 || die "notarizing $(basename "$f") failed"
    rm -f "$zip"
    return
  fi
  local keyjson
  keyjson="$(secret_dir)/notary-key.json"
  if [ ! -s "$keyjson" ]; then
    (umask 077 && "$rcodesign_bin" encode-app-store-connect-api-key -o "$keyjson" \
      "$MUSTRA_MACOS_NOTARY_ISSUER" "$MUSTRA_MACOS_NOTARY_KEY_ID" "$p8" >/dev/null) ||
      die "could not read the App Store Connect API key"
  fi
  "$rcodesign_bin" notary-submit --api-key-file "$keyjson" --wait --max-wait-seconds 1800 "$f" >&2 ||
    die "notarizing $(basename "$f") failed"
}

sign_macos() {
  local mode
  if [ -n "${MUSTRA_MACOS_P12_BASE64:-}" ]; then
    mode=p12
  elif [ -n "${MUSTRA_MACOS_IDENTITY:-}" ]; then
    [ "$(uname -s)" = Darwin ] || die "MUSTRA_MACOS_IDENTITY needs a Mac; use MUSTRA_MACOS_P12_BASE64 elsewhere"
    mode=keychain
  elif [ "${MUSTRA_MACOS_ADHOC:-}" = 1 ]; then
    [ "$(uname -s)" = Darwin ] || die "MUSTRA_MACOS_ADHOC needs a Mac"
    mode=adhoc
  else
    skip "no Developer ID certificate configured (MUSTRA_MACOS_P12_BASE64); left with the linker's ad-hoc signature: ${*##*/}"
    return 0
  fi
  if [ "$mode" != adhoc ] && ! notary_configured; then
    skip "no App Store Connect API key configured (MUSTRA_MACOS_NOTARY_*); macOS builds will be signed but not notarized"
  fi

  local tsa="${MUSTRA_MACOS_TIMESTAMP_URL:-}"
  local f name p12 pass pem
  if [ "$mode" = p12 ]; then
    find_rcodesign
    p12="$(put_base64 macos.p12 "$MUSTRA_MACOS_P12_BASE64")"
    pass="$(put_secret macos.pass "${MUSTRA_MACOS_P12_PASSWORD:-}")"
    # rcodesign reads only the older PKCS#12 encryption that Keychain
    # Access exports; OpenSSL 3 writes AES. Handing it PEM accepts either.
    # Older files may use RC2, which OpenSSL 3 decrypts only with -legacy.
    pem="$(secret_dir)/macos.pem"
    (umask 077 && { openssl pkcs12 -in "$p12" -passin "file:$pass" -nodes -out "$pem" 2>/dev/null ||
      openssl pkcs12 -legacy -in "$p12" -passin "file:$pass" -nodes -out "$pem" 2>/dev/null; }) ||
      die "cannot open MUSTRA_MACOS_P12_BASE64 with MUSTRA_MACOS_P12_PASSWORD"
  fi
  for f in "$@"; do
    name="$(basename "$f")"
    case "$mode" in
      p12)
        local extra=()
        if [ -n "$tsa" ]; then extra+=(--timestamp-url "$tsa"); fi
        # --for-notarization checks the signature meets Apple's rules
        # (Developer ID, hardened runtime, timestamp) before uploading.
        if notary_configured; then extra+=(--for-notarization); fi
        "$rcodesign_bin" sign --pem-file "$pem" \
          --binary-identifier "$MAC_IDENTIFIER" --code-signature-flags runtime \
          "${extra[@]}" "$f" >/dev/null 2>"$work/$name.log" ||
          { cat "$work/$name.log" >&2; die "signing $name failed"; }
        "$rcodesign_bin" verify "$f" >/dev/null 2>"$work/$name.log" ||
          { cat "$work/$name.log" >&2; die "the signature on $name does not verify"; }
        ;;
      keychain | adhoc)
        local id=- ts=--timestamp=none
        if [ "$mode" = keychain ]; then id="$MUSTRA_MACOS_IDENTITY" ts=--timestamp; fi
        if [ -n "$tsa" ] && [ "$tsa" != none ] && [ "$mode" = keychain ]; then ts="--timestamp=$tsa"; fi
        /usr/bin/codesign --force --options runtime "$ts" --identifier "$MAC_IDENTIFIER" --sign "$id" "$f" ||
          die "signing $name failed"
        ;;
    esac
    if [ "$(uname -s)" = Darwin ]; then
      /usr/bin/codesign --verify --strict --verbose=2 "$f" || die "codesign does not accept the signature on $name"
    fi
    if [ "$mode" != adhoc ] && notary_configured; then
      notarize "$f"
      log "notarized $name"
    fi
    log "signed $name ($mode, identifier $MAC_IDENTIFIER, hardened runtime)"
  done
}

# ---- main -------------------------------------------------------------------

[ $# -gt 0 ] || die "usage: $0 FILE..."
windows=() darwin=()
for f in "$@"; do
  [ -f "$f" ] || die "$f does not exist"
  case "$(basename "$f")" in
    *-windows-*.exe) windows+=("$f") ;;
    *-darwin-*) darwin+=("$f") ;;
  esac
done
if [ ${#windows[@]} -gt 0 ]; then sign_windows "${windows[@]}"; fi
if [ ${#darwin[@]} -gt 0 ]; then sign_macos "${darwin[@]}"; fi
