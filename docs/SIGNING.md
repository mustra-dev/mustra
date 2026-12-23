# Signing the agent binaries

Releases can code-sign the Windows and macOS agents. Signing is off until the
certificates are configured. Until then a release builds as it always has and
shows a warning that the agents are unsigned.

Why it matters:

- **Windows.** Defender's attack surface reduction rule *Use advanced
  protection against ransomware* blocks executables that have little
  reputation. An unsigned agent updater is one of those, and the rule has
  blocked it on managed machines. An Authenticode signature from a publicly
  trusted certificate lets the binaries build reputation under the publisher's
  name instead of per file hash. SmartScreen uses that reputation too.
- **macOS.** Gatekeeper quarantines and refuses unsigned or ad-hoc-signed
  binaries when they arrive by browser download, AirDrop or mail. A binary
  signed with a Developer ID and notarized by Apple opens. (The installer
  downloads with `curl`, which sets no quarantine flag, so the scripted
  install works either way.)

Signing does not replace the agent's own update check. Every update is still
verified against a manifest signed by the deployment's ed25519 key
(`internal/updatesig`). Signing adds an identity that the operating system
itself can check.

## What gets signed, and when

`make agents` calls `tools/signing/sign.sh`:

1. the Windows tray helpers (`mustra-tray-windows-*.exe`), **before** each is
   embedded in its Windows agent, so the tray copy the agent installs is
   signed too;
2. the Windows agents (`mustra-agent-windows-*.exe`), with Authenticode and an
   RFC 3161 timestamp;
3. the macOS agents (`mustra-agent-darwin-*`), with a Developer ID
   Application certificate, the hardened runtime, a secure timestamp and the
   identifier `dev.mustra.agent`. They are then notarized.

All of this happens inside the build. It finishes before anything hashes the
binaries: `SHA256SUMS`, the build-provenance attestations, the server image,
the `.sha256` files the installers check, and the update manifests each
server signs all describe the signed bytes. Self-update keeps working because
of that ordering. If an operator ships pre-signed `.sig` manifests
(`MUSTRA_AGENT_SIGNING_PUBKEY`), they must create them from the code-signed
binaries.

After signing, the script checks each result with the signing tool: Windows
with `osslsigncode verify`, including the timestamp; macOS with `rcodesign
verify`, and on a Mac with `codesign --verify --strict`. A configured signer
that fails stops the build. After a release, two more jobs check the published
files with each operating system's own verifier: `Get-AuthenticodeSignature`
on the Windows runner, and `codesign --verify --strict` plus `spctl` on the
Mac runner.

These stay unsigned: the Linux and FreeBSD agents (those systems have no
equivalent check; the update manifest, `SHA256SUMS` and the attestations
cover them), the Python runtimes, and agents built by `docker compose build`
from `deploy/Dockerfile.server`. Keys never enter an image build.

On macOS, the installer and the agent's self-update give an ad-hoc build the
identifier `dev.mustra.agent` so the Full Disk Access profile keeps matching.
They now leave a Developer ID-signed build as it is, because re-signing it
would discard the Developer ID signature and the notarization. Agents older
than this change still re-sign ad hoc when they update themselves. The
profile matches by identifier, so access is unaffected; the binary only loses
its Developer ID signature until it is reinstalled.

## Secrets to create

Create these as **environment secrets** in a GitHub environment named
`release` (Settings → Environments → New environment). Under *Deployment
branches and tags*, allow only tags matching `v*`. The release job runs in
that environment. CI runs for branches and pull requests never see these
secrets, even if someone changes `ci.yml`.

| Secret | Contents |
| --- | --- |
| `MUSTRA_WINDOWS_PFX_BASE64` | The Windows code-signing certificate, its chain and its private key as a PKCS#12 (`.pfx`) file, base64-encoded |
| `MUSTRA_WINDOWS_PFX_PASSWORD` | The `.pfx` password |
| `MUSTRA_MACOS_P12_BASE64` | The *Developer ID Application* certificate and private key as a `.p12`, base64-encoded |
| `MUSTRA_MACOS_P12_PASSWORD` | The `.p12` password |
| `MUSTRA_MACOS_NOTARY_ISSUER` | App Store Connect API key: the Issuer ID (a UUID) |
| `MUSTRA_MACOS_NOTARY_KEY_ID` | App Store Connect API key: the Key ID (about ten characters) |
| `MUSTRA_MACOS_NOTARY_KEY_BASE64` | The `AuthKey_<KEY_ID>.p8` file, base64-encoded |

Set these as repository **variables** (Settings → Secrets and variables →
Actions → Variables):

| Variable | Value |
| --- | --- |
| `MUSTRA_SIGN_REQUIRED` | `1` once the secrets work. A release then fails rather than ship unsigned agents when a secret is missing or has expired. |
| `MUSTRA_WINDOWS_TIMESTAMP_URL` | Optional. RFC 3161 time-stamping servers, space-separated, tried in order. Defaults to DigiCert, then Sectigo. Use your certificate vendor's server if it asks you to. |

Each platform is independent: you can configure Windows alone, or macOS
alone. A macOS certificate without the notary secrets gives signed builds
that are not notarized. The release warns about that, and Gatekeeper still
rejects a quarantined copy.

Base64 without line breaks, and load straight into the environment with the
GitHub CLI:

```sh
base64 -w0 codesign.pfx | gh secret set MUSTRA_WINDOWS_PFX_BASE64 --env release   # macOS: base64 -i codesign.pfx
gh secret set MUSTRA_WINDOWS_PFX_PASSWORD --env release                             # prompts
```

## Getting the certificates

### Windows: an Authenticode code-signing certificate

Buy an OV ("organization validated") or EV code-signing certificate from a
public CA, such as DigiCert, Sectigo, GlobalSign or SSL.com. Since June 2023 the
CA/Browser Forum has required the private key of every publicly trusted
code-signing certificate to live in a hardware security module. So a CA will
usually not give you a `.pfx` to download. The choices are:

1. **The CA's cloud signing service with a PKCS#11 library**, for example
   DigiCert KeyLocker, or **your own cloud HSM** with a CA-issued certificate,
   for example Google Cloud KMS (`libkmsp11`) or AWS CloudHSM. `sign.sh`
   supports this directly:

   | Name | Kind | Value |
   | --- | --- | --- |
   | `MUSTRA_WINDOWS_PKCS11_MODULE` | variable | path of the vendor's PKCS#11 library on the runner |
   | `MUSTRA_WINDOWS_PKCS11_KEY` | variable | the key's `pkcs11:` URI |
   | `MUSTRA_WINDOWS_CERTS` | variable | path of the certificate chain (PEM) on the runner |
   | `MUSTRA_WINDOWS_PKCS11_PIN` | secret | the PIN or credential, if the URI does not carry it |
   | `MUSTRA_WINDOWS_PKCS11_ENGINE` | variable | optional: the OpenSSL PKCS#11 engine, when it is not in the default place |

   The runner needs `osslsigncode` and the OpenSSL PKCS#11 engine installed
   natively (Debian/Ubuntu: `apt install osslsigncode libengine-pkcs11-openssl`),
   plus the vendor's library and whatever login it needs. `release.yml`
   already passes these names through; leave the PFX secrets unset. This path
   was tested end to end with SoftHSM standing in for the HSM.
2. **A hardware token** (USB, or a YubiKey with a CA-issued certificate)
   attached to the runner. It works through the same PKCS#11 settings, using
   OpenSC's `opensc-pkcs11.so`.
3. **A `.pfx` file**, if you already have one: a certificate issued before
   the rule, or one from your organization's own CA. A certificate from your
   own CA is trusted only on machines that trust that CA. That is enough for
   your own fleet's policies, but it earns no public reputation.

Microsoft's own signing service (Trusted Signing) is cheaper and needs no
token. It signs through Microsoft's `signtool` plug-in or `jsign`, not
`osslsigncode`, so `sign.sh` does not support it yet (see ToDo.md).

If the CA gives you a `.pfx`, you can check it before you upload it:

```sh
openssl pkcs12 -in codesign.pfx -nokeys | openssl x509 -noout -subject -enddate -ext extendedKeyUsage
# "Code Signing" must appear under extendedKeyUsage
```

### macOS: Developer ID Application and a notary key

1. Join the Apple Developer Program as an organization. The certificate shows
   the team name, and only the *Account Holder* can create a Developer ID
   certificate.
2. Make a key and a certificate signing request. You do not need a Mac:

   ```sh
   openssl req -new -newkey rsa:2048 -nodes -keyout devid.key -out devid.csr \
     -subj "/CN=mustra Developer ID/O=<Your Organization>/C=<CC>"
   ```

3. In the developer portal, open Certificates, Identifiers & Profiles → **+** →
   *Developer ID Application*, choose the G2 Sub-CA, and upload `devid.csr`.
   Download `developerID_application.cer`.
4. Bundle the certificate and key, with a password:

   ```sh
   openssl x509 -inform DER -in developerID_application.cer -out devid.crt
   openssl pkcs12 -export -inkey devid.key -in devid.crt -out devid.p12
   base64 -w0 devid.p12 | gh secret set MUSTRA_MACOS_P12_BASE64 --env release
   gh secret set MUSTRA_MACOS_P12_PASSWORD --env release
   ```

   A `.p12` exported from Keychain Access works too.
5. Notarization key: in App Store Connect, open Users and Access →
   Integrations → App Store Connect API → *Team Keys*, and create a key with
   the *Developer* role. Note the Issuer ID and Key ID, and download
   `AuthKey_<KEY_ID>.p8`. Apple lets you download it only once.

   ```sh
   gh secret set MUSTRA_MACOS_NOTARY_ISSUER --env release
   gh secret set MUSTRA_MACOS_NOTARY_KEY_ID --env release
   base64 -w0 AuthKey_<KEY_ID>.p8 | gh secret set MUSTRA_MACOS_NOTARY_KEY_BASE64 --env release
   ```

Then delete the local copies of `devid.key`, `devid.p12`, the `.pfx` and the
`.p8`, or move them to offline storage.

The release signs on the Linux runner with
[rcodesign](https://github.com/indygreg/apple-platform-rs). `sign.sh`
downloads a pinned release and checks its SHA-256. A bare executable cannot
have its notarization ticket stapled to it: Gatekeeper looks the ticket up
online the first time it assesses the file. On a Mac you can sign with an
identity from the keychain instead: set `MUSTRA_MACOS_IDENTITY="Developer ID
Application: <Org> (<TEAMID>)"`, and notarization then runs through
`notarytool`.

## Trying it

Run the self-test. It needs no real certificate:

```sh
tools/signing/selftest.sh
MUSTRA_SELFTEST_TSA=http://timestamp.digicert.com tools/signing/selftest.sh   # include a real timestamp
```

On Linux it makes a throwaway self-signed certificate, builds the Windows and
macOS agents, and signs and verifies each one. Without `osslsigncode`
installed, it runs `osslsigncode` in a container built from
`tools/signing/Dockerfile`. On a Mac it signs ad hoc with the hardened
runtime and checks the result with `codesign`. It also checks that a build
with no credentials stays untouched, that `MUSTRA_SIGN_REQUIRED=1` turns that
into a failure, that a wrong password fails, and that the agent's update
check accepts the signed Windows build. CI runs it on every push.

To sign a local build with real credentials, export the same variables and
run `make agents`. To check a result yourself:

```sh
osslsigncode verify -in bin/agents/mustra-agent-windows-amd64.exe         # anywhere
Get-AuthenticodeSignature .\mustra-agent-windows-amd64.exe                # Windows
codesign --verify --strict --verbose=2 mustra-agent-darwin-arm64          # macOS
spctl --assess --type open --context context:primary-signature -v mustra-agent-darwin-arm64
```

## When a certificate is renewed or replaced

Upload the new file to the same secrets. Nothing on the endpoints changes.
Agents do not pin the Authenticode or Developer ID certificate. Existing
signatures stay valid after the old certificate expires, because each one is
timestamped. On Windows, reputation is tied to the certificate's subject, and
a new certificate may take some time to earn it again.
