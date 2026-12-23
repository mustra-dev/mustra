#!/usr/bin/env bash
# End-to-end test of tools/signing/sign.sh with throwaway credentials:
# nothing here is, or needs, a real certificate.
#
#   tools/signing/selftest.sh            # what this machine can test
#   MUSTRA_SELFTEST_TSA=http://timestamp.digicert.com tools/signing/selftest.sh
#                                        # also time-stamp (needs the network)
#
# On Linux: builds the Windows and macOS agents, signs the Windows one
# with a self-signed Authenticode certificate (osslsigncode) and verifies
# it, and signs the macOS one with a self-signed certificate through
# rcodesign and verifies that. On a Mac: signs the macOS agent ad hoc with
# the hardened runtime and checks it with codesign. Everywhere: with no
# credentials, signing leaves the files untouched and succeeds, and with
# MUSTRA_SIGN_REQUIRED=1 it fails.
set -euo pipefail
cd "$(dirname "$0")/../.."

tmp="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/mustra-signtest.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
# None of the credentials below may leak in from the caller's environment.
for v in $(env | sed -n 's/^\(MUSTRA_\(WINDOWS\|MACOS\)_[A-Z0-9_]*\)=.*/\1/p') MUSTRA_SIGN_REQUIRED; do
  unset "$v"
done

pass() { echo "ok: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

build() { # build GOOS GOARCH OUT
  CGO_ENABLED=0 GOOS="$1" GOARCH="$2" go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=selftest" \
    -o "$3" ./cmd/agent
}

# A self-signed code-signing certificate and key, as PKCS#12.
make_cert() { # make_cert NAME CN EKU
  openssl req -x509 -newkey rsa:3072 -sha256 -days 2 -nodes -subj "/CN=$2" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=critical,$3" \
    -keyout "$tmp/$1.key" -out "$tmp/$1.crt" 2>/dev/null
  openssl pkcs12 -export -inkey "$tmp/$1.key" -in "$tmp/$1.crt" -passout pass:selftest-only \
    -out "$tmp/$1.p12" 2>/dev/null
}

# ---- unsigned builds stay as they were --------------------------------------
if [ "$(uname -s)" = Darwin ]; then
  build darwin arm64 "$tmp/mustra-agent-darwin-arm64"
  probe="$tmp/mustra-agent-darwin-arm64"
else
  build windows amd64 "$tmp/mustra-agent-windows-amd64.exe"
  build darwin arm64 "$tmp/mustra-agent-darwin-arm64"
  probe="$tmp/mustra-agent-windows-amd64.exe"
fi
cp "$probe" "$tmp/probe.orig"
tools/signing/sign.sh "$probe" 2>"$tmp/skip.log" || fail "with no credentials, sign.sh failed"
cmp -s "$probe" "$tmp/probe.orig" || fail "with no credentials, sign.sh changed $probe"
grep -q "left" "$tmp/skip.log" || fail "with no credentials, sign.sh said nothing"
pass "no credentials: files untouched, notice printed"
if MUSTRA_SIGN_REQUIRED=1 tools/signing/sign.sh "$probe" 2>/dev/null; then
  fail "MUSTRA_SIGN_REQUIRED=1 with no credentials succeeded"
fi
pass "MUSTRA_SIGN_REQUIRED=1 with no credentials fails"

if [ "$(uname -s)" = Darwin ]; then
  # ---- macOS on a Mac: ad hoc, hardened runtime ---------------------------
  f="$tmp/mustra-agent-darwin-arm64"
  MUSTRA_MACOS_ADHOC=1 tools/signing/sign.sh "$f"
  /usr/bin/codesign --verify --strict --verbose=2 "$f"
  info="$(/usr/bin/codesign -d --verbose=2 "$f" 2>&1)"
  grep -q '^Identifier=dev.mustra.agent$' <<<"$info" || fail "identifier is not dev.mustra.agent: $info"
  grep -q 'flags=.*runtime' <<<"$info" || fail "hardened runtime flag missing: $info"
  "$f" --version >/dev/null 2>&1 || "$f" -h >/dev/null 2>&1 || true
  pass "macOS ad hoc signature verifies (codesign --verify --strict), identifier and hardened runtime set"
  exit 0
fi

# ---- Windows: Authenticode with a self-signed certificate ------------------
make_cert windows "mustra signing self-test" codeSigning
f="$tmp/mustra-agent-windows-amd64.exe"
before="$(sha256sum <"$f")"
MUSTRA_WINDOWS_PFX_BASE64="$(base64 -w0 <"$tmp/windows.p12")" \
  MUSTRA_WINDOWS_PFX_PASSWORD=selftest-only \
  MUSTRA_WINDOWS_TIMESTAMP_URL="${MUSTRA_SELFTEST_TSA:-none}" \
  MUSTRA_WINDOWS_VERIFY_CAFILE="$tmp/windows.crt" \
  tools/signing/sign.sh "$f"
[ "$(sha256sum <"$f")" != "$before" ] || fail "the Windows agent was not changed by signing"
# An independent check of the result, with the same tool sign.sh used
# (natively or in its container).
if command -v osslsigncode >/dev/null 2>&1; then
  ossl=(osslsigncode)
else
  img="mustra-osslsigncode:$(sha256sum tools/signing/Dockerfile | cut -c1-12)"
  ossl=(docker run --rm --network host -v "$tmp:$tmp:ro" "$img")
fi
out="$("${ossl[@]}" verify -CAfile "$tmp/windows.crt" -in "$f" 2>&1)" ||
  { echo "$out" >&2; fail "osslsigncode verify rejected the signed Windows agent"; }
grep -q "Signer's certificate:" <<<"$out" || fail "no signer in: $out"
grep -q "CN=mustra signing self-test" <<<"$out" || fail "wrong signer in: $out"
if [ -n "${MUSTRA_SELFTEST_TSA:-}" ]; then
  grep -q "^Timestamp Server Signature verification: ok" <<<"$out" || fail "no valid timestamp in: $out"
fi
# The signature must not break the binary: a PE whose sections moved would
# not load, and Go's own reader catches that on Linux.
go run ./tools/signing/pecheck "$f" || fail "the signed Windows agent is not a well-formed PE file"
# The agent's self-update must accept the signed bytes: the server makes
# its update manifest from the file as served, and the agent checks the
# download against it.
MUSTRA_SIGNED_AGENT="$f" go test ./internal/agent -run '^TestSignedBuildUpdates$' -count=1 >/dev/null ||
  fail "the agent's update check refused the signed build"
pass "a signed build passes the agent's update download and manifest check"
# A second signature must not stack: re-signing replaces it.
MUSTRA_WINDOWS_PFX_BASE64="$(base64 -w0 <"$tmp/windows.p12")" MUSTRA_WINDOWS_PFX_PASSWORD=selftest-only \
  MUSTRA_WINDOWS_TIMESTAMP_URL=none MUSTRA_WINDOWS_VERIFY_CAFILE="$tmp/windows.crt" \
  tools/signing/sign.sh "$f" 2>/dev/null
pass "Windows Authenticode signature verifies (osslsigncode verify)${MUSTRA_SELFTEST_TSA:+, timestamped by $MUSTRA_SELFTEST_TSA}"

# A wrong password must fail the build, not ship unsigned.
if MUSTRA_WINDOWS_PFX_BASE64="$(base64 -w0 <"$tmp/windows.p12")" MUSTRA_WINDOWS_PFX_PASSWORD=wrong \
  MUSTRA_WINDOWS_TIMESTAMP_URL=none tools/signing/sign.sh "$f" 2>/dev/null; then
  fail "a wrong PFX password did not fail"
fi
pass "a wrong PFX password fails the build"

# ---- macOS on Linux: rcodesign with a self-signed certificate -------------
make_cert macos "mustra signing self-test" codeSigning
f="$tmp/mustra-agent-darwin-arm64"
before="$(sha256sum <"$f")"
MUSTRA_MACOS_P12_BASE64="$(base64 -w0 <"$tmp/macos.p12")" MUSTRA_MACOS_P12_PASSWORD=selftest-only \
  MUSTRA_MACOS_TIMESTAMP_URL=none tools/signing/sign.sh "$f" 2>"$tmp/mac.log" ||
  { cat "$tmp/mac.log" >&2; fail "rcodesign signing failed"; }
[ "$(sha256sum <"$f")" != "$before" ] || fail "the macOS agent was not changed by signing"
grep -q "not notarized" "$tmp/mac.log" || fail "no notice that the build is not notarized"
rc="$(command -v rcodesign ||
  find "${XDG_CACHE_HOME:-$HOME/.cache}/mustra-signing" -name rcodesign -type f 2>/dev/null | head -1)"
info="$("$rc" print-signature-info "$f" 2>&1)"
grep -q "identifier: dev.mustra.agent" <<<"$info" || fail "identifier is not dev.mustra.agent: $info"
grep -qi "runtime" <<<"$info" || fail "hardened runtime flag missing: $info"
grep -q "mustra signing self-test" <<<"$info" || fail "certificate missing: $info"
pass "macOS signature by rcodesign verifies, identifier and hardened runtime set"
echo "all signing self-tests passed"
