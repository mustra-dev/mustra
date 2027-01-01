# To do

Open work, kept here so it can be picked up. Add to it when deferring something, and remove an item when it ships: [CHANGELOG.md](CHANGELOG.md) records what did.

## Security hardening

- [ ] Ship the Python runtime and the Windows tray through the signed Go update path; today only the agent binary updates that way and the others need the installer re-run.
- [ ] Run inventory-and-patching mode on a real Home Assistant host. The add-on has been tested with a stand-in Supervisor only.

## Recorded sessions

- [ ] Reach sessions older than the newest 200 under Access → Sessions: the page says how many there are, but its search looks only through those listed.

## Evidence collection

- [ ] Run memory and triage collection on real Windows and macOS endpoints; so far only Linux has been exercised live, and the Windows minidump path is cross-compiled only.

## Containers

- [ ] Run the per-user engine sockets on a real Mac with Docker Desktop, Colima and Podman machine; they are tested against sockets of our own only.
- [ ] Run the Windows named-pipe reader against Docker Engine and Docker Desktop on a real machine; it is tested against a pipe of its own only.

## Software bill of materials

- [ ] Match packages of the distributions left out so far, which are marked as not matched: Amazon Linux 2 (support ended 2026-06-30, and its advisories are spread over dozens of repositories) and CentOS Stream (publishes no advisories; nothing states fixed versions for its own builds). Packages of other vendors (Docker, Microsoft, …) are named but not matched.
- [ ] Run a live scan on real Windows and macOS endpoints (default roots, background priority, the network-drive check); only Linux was exercised end to end.
- [ ] Check on real Windows and macOS endpoints that the copies the operating system manages are recognised (TrustedInstaller's files, the sealed system volume).

## AI clients (MCP)

- [ ] Try signing in with the hosted clients themselves (Claude's and ChatGPT's connectors) and the Bedrock and Vertex AI connections, with a key and with the server's own identity, against the real services; so far only local stand-ins and an MCP client library were used.

## Custom sensors

- [ ] Managed, version-pinned third-party Python dependencies.
- [ ] Python/WQL/Batch autocomplete where useful and reliable.
- [ ] Evaluate remote WMI and event subscriptions separately from finite local inventory queries; they need distinct authorization and lifecycle semantics.

## Reveal

- [ ] Read PDFs that open without a password but are encrypted with RC4 or AES-128. RC4 is part of all the methods before AES-256, and CodeQL reports any use of it as a weak algorithm (`go/weak-cryptographic-algorithm`), also for reading. A reader with tests is in commit 97504a8; it needs that alert dismissed for the file.
- [ ] A quick search for text still reads every text file, because the index holds no text. Answering it in seconds on a large home directory would need a word index, which is the text again in another form: decide whether that is acceptable on an endpoint at all.
- [ ] Run a rescan of a large folder on a real Windows and macOS endpoint. The index's tests pass as SYSTEM on Windows Server (they need an administrator, so CI skips them there); its speed was only measured on Linux.
- [ ] Reveal scans run at normal priority, YARA scans at background priority. Lowering it for scheduled rules is one call (`lowerThreadPriority`), but a scan has 15 minutes and would be cut short more often on a busy endpoint: measure that first.
- [ ] Text in pictures (OCR). They are counted as not readable today.
- [ ] Access lists of a file restored from quarantine on macOS, which only its own C library reads; its extended attributes come back.
- [ ] Run quarantine, restore and delete on a real macOS and Windows desktop (`endpoint-ui-testing`): only Linux was run end to end.

## Deploy

- [ ] Check the Self Service category column on a real Windows and macOS desktop (`endpoint-ui-testing`): it was tested in the console's preview frame only, at desktop and narrow widths, in both themes.
- [ ] Decide whether catalog package names should be unique. Nothing prevents two packages with the same name, which is how four entries called ShareX happened; the causes of that are fixed, but the shape is still possible. Uniqueness is not obviously right — the same application from two vendors is a real case — so this is a decision, not a fix.
- [ ] Run a published package whose installer leaves a program running on a real Windows desktop: since agent 1.37.0 it should stay open. Only Linux was run.

## Sensor examples

- [ ] Expand standalone examples to typed schemas and closer built-in parity where useful. Current examples use text records and explicitly document omitted fields, agent state, and integrations; they are not exact collector copies.

## macOS

- [ ] Watch an integrity folder that is a link to another link in real time. The file watcher follows one link only on macOS, so a change there is found by the periodic hash check. Needs a Mac to test.
- [x] Sign the agent with a Developer ID certificate and notarize it. The release pipeline does this once the certificates exist (docs/SIGNING.md); until then the binary stays ad-hoc signed.
- [ ] Obtain the Developer ID Application certificate and App Store Connect API key, add them to the `release` environment, and set `MUSTRA_SIGN_REQUIRED=1` (docs/SIGNING.md).
- [ ] Sign the macOS Self Service app and menu bar helper. They are built on the Mac by the installer, not in the release, so the release cannot sign them; signing them needs a pre-built, signed app bundle in the release.
- [ ] Tighten the Full Disk Access profile's code requirement to the Developer ID team (`anchor apple generic and certificate leaf[subject.OU] = "<TEAMID>"`) once every Mac runs a signed agent. Today it matches the identifier only, which an ad-hoc signature can claim.

## Endpoint notifications

- [ ] A macOS equivalent. The gap there is smaller — the agent already reaches the console user's session through `osascript`, so notifications are native — but there is no menu-bar item. A real `NSStatusItem` needs Cocoa, so cgo, so a darwin-only build path separate from the `CGO_ENABLED=0` matrix the other five targets are cross-compiled from.
- [ ] Let the toast carry a deadline countdown that updates in place. Windows supports it, and a restart prompt that silently goes stale is the kind of thing people learn to ignore.
- [ ] An earlier, softer warning before a restart prompt, and a final countdown. The Notify page offered both and no endpoint acted on them, so they are gone from it; the API still takes `gentle_minutes` and `countdown_minutes`. A countdown that ends in a restart needs a decision first: today nothing restarts until the person chooses it.

## Fleet integrations

- [ ] Entra ID / Intune: verified against a simulated Microsoft Graph only; check against a real tenant (paging sizes, throttling 429 + Retry-After, Intune devices without an Entra device ID).
- [ ] Warranty lookup from vendor APIs (Dell TechDirect, Lenovo, HP) instead of a hand-entered warranty end; needs per-vendor API keys.
- [ ] Interactive Slack/Teams buttons that decide in the chat itself (needs a registered app and a signed callback endpoint); today's buttons open /approve.
- [ ] Verify the Rubrik Security Cloud provider against a live account (it follows Rubrik's documentation and passes against a stand-in server).

## Hardening

- [ ] Report the rules of Wazuh's CIS content that can never pass as written upstream (Debian "shadowed passwords" inverted, `ucredit … compare < 0` with a `(\d+)` capture, `ENCRYPT_METHOD` SHA512 *and* YESCRYPT). Corrections hold them here meanwhile.
- [ ] Run the Windows Update Enforce policy on a real Windows 11 and Windows 10 client; its commands were checked on Windows Server only.
- [ ] Bound `/var/log/mustra-agent.log` on macOS, Alpine and FreeBSD, where the service manager writes it and nothing rotates it. Renaming it does not help, since the writer keeps the file open: it has to be copied and emptied, and each of the three checked for writing at the file's end. Windows is done by the agent, and systemd's journal has its own limit.

## Remote desktop

- [ ] Shadowing from the browser. Guacamole's RDP cannot shadow; a built-in viewer would need the agent to capture and relay the screen, with the consent prompt in the Self Service window and the tray. The command-line route shipped first because Windows already has the consent prompt.
- [ ] Run the Windows and macOS halves of temporary accounts on real machines: they are cross-compiled and reviewed, but only the Linux half (`MUSTRA_LIVE_JIT=1`) and the Guacamole SSH path have run for real.
- [ ] Domain controllers: a temporary member of a scoped AD group, since a DC has no local accounts to create.
- [ ] Attended screen sharing in the agent (the signed-in user approves, input lock, clipboard, file transfer), so a session does not have to be an RDP login that signs the user out.
- [ ] macOS through Fleet: push the PPPC profile (Accessibility) and send `EnableRemoteDesktop` from Mustra's Fleet integration, so Screen Sharing needs no hands on the Mac. Apple doesn't let MDM grant Screen Recording to a third-party app silently.

## API reference


## Windows

- [ ] Check on a real domain-joined Windows endpoint that AppLocker rules from Group Policy are reported, that the Enforce firewall check follows a policy that overrides it, and that IPv6 neighbours are read; all three were only tested for what they ask Windows. Decide what an Enforce policy should do when Group Policy overrides it: today it keeps failing.
- [ ] Look at package script output and the directory sensor on a real Windows in a language other than English, and at group names on a Mac bound to Active Directory; they are tested against documented output only.
- [ ] List applications installed for one user only. The agent reads the machine's uninstall keys; a per-user installer writes to that person's own registry hive. Only the hives of people signed in are loaded, and loading another (`NTUSER.DAT`) can get in the way of a sign-in, so what was seen needs to be kept per account (by SID, dropped with its profile) or the applications would come and go with their owner. They also need a scope in the inventory: software detection and updates must not take one for an installation of the whole machine.
- [ ] Several people signed in at once (a Remote Desktop session host). Without somebody at the console the agent works in the one Remote Desktop session there is; with two people it starts no tray, and a step that runs as the signed-in user has to name one. A tray, messages and Self Service for each of them need the local page to know who asks, and an answer per person on the server.
- [ ] Try the tray, Self Service, a notification and a "run as the signed-in user" step over Remote Desktop on a real Windows, with nobody at the console. The choice of the session is tested, the Windows calls were only compiled.
- [x] Sign the Windows agent. The release pipeline signs the agent and tray with Authenticode once a certificate is configured (docs/SIGNING.md).
- [ ] Obtain a publicly trusted code-signing certificate (in an HSM-backed service with a PKCS#11 library, or as a `.pfx`), add it to the `release` environment, and set `MUSTRA_SIGN_REQUIRED=1` (docs/SIGNING.md).
- [ ] Support Microsoft Trusted Signing in `tools/signing/sign.sh` (through `jsign`'s `TRUSTEDSIGNING` store); osslsigncode cannot use it.

## Windows drivers, feature updates and Hotpatch

- [ ] Run the driver, feature-update and hotpatch paths on real Windows machines: a driver offered by Windows Update, a feature update (24H2 → 25H2) through to its restart and verification, and a hotpatch-enrolled Windows 11 Enterprise device. The first slice was built and tested only with recorded Windows Update output. Safeguard holds, setup's error codes and SetupDiag's results were built from Microsoft's documentation in the same way.
- [ ] Choose drivers per device or hardware ID, and roll a driver back (`pnputil`), rather than only by name pattern.
- [ ] Read hotpatch enrolment from a documented source if Microsoft publishes one; the agent reads the PolicyManager registry location of `Update/AllowRebootlessUpdates`, which is not documented as an interface.

## Patch health checks

- [ ] Run the service comparison on real Windows and macOS endpoints through a patch job and a restart. Reading and comparing the services was checked on Windows Server 2025 and macOS 27; a job was not.

## Remediation gallery

- [ ] Run each fix on real Windows and macOS endpoints and record the result. Those scripts were parse-checked (PowerShell) and linted (shellcheck) only. The Linux ones were run in containers on 2026-12-30: Debian 12 and 13, Ubuntu 24.04, Fedora 43 and Rocky 9 with systemd, a DHCP server (systemd-networkd and NetworkManager), queued print jobs, a held dpkg lock and a half-installed package. Setting the clock could not be tried there, nor could OpenRC.

## Triage queue

- [ ] Try "Get help" in the Self Service window on real Windows and macOS desktops, with a signed-in user and at the login screen. It was run on Linux only.

## Detection rules (YARA and Sigma)

- [ ] YARA `elf.telfhash`; refused by name at import today. Signatures in BER with indefinite lengths,
  which some old signing tools wrote, are not read either.
- [ ] YARA scans of process memory on macOS, which need a debugger entitlement. The Windows scan has
  only been compiled: run it on a real machine, also next to security software.
- [ ] Sigma rules on macOS logs. Windows analytic and debug channels cannot be subscribed to.
- [ ] Measure a YARA scan's background state on a real Mac: it uses the documented per-thread
  setpriority call, and has only been compiled.

## Anomalies

- [ ] Check the stability sensor on real machines: Windows (Application Error 1000, Service Control Manager 7031), macOS (.ips reports, `launchctl print`), and a Linux host with and without systemd-coredump. Its parsers were tested on text written from the documented formats, and its Linux restart counts on a real systemd.
- [ ] Use Telemetry's node_exporter series as a source where it is turned on (load, network, pressure stall), without making anomaly detection depend on it.

## SaaS Experience

- [ ] Publish the extension to the Chrome Web Store and Edge Add-ons, so it can be force-installed on Windows and macOS machines that are not domain-joined or MDM-managed.
- [ ] Consider changes of view inside a page for the score, once enough endpoints run extension 1.1.0 to judge typical values.
- [ ] Firefox and Safari.
- [ ] Run the extension and the native host on real Windows and macOS desktops with Chrome and Edge installed by policy; tested so far in headless Chromium on Linux with a stand-in agent listener.

## Apple MDM

The first slice (#96) is macOS with user-approved enrollment, a per-device identity from mustra's own CA, and nine commands. Left for later:

- [ ] iOS and iPadOS: their commands, supervision, Lost Mode, the unlock token (TokenUpdate's `UnlockToken`, not stored today) and ClearPasscode.
- [ ] Automated Device Enrollment through Apple Business Manager (the DEP API, its OAuth token, assigning profiles, `AwaitingConfiguration` and `DeviceConfigured`).
- [ ] More of declarative device management, which today does macOS update deadlines, standing update policies and update settings: other declarations (passcode, configuration profiles as declarations), the update settings left out (background security improvements, standard users, beta programs), and the user channel.
- [ ] Apps and books from Apple Business Manager (VPP): the content token, licences, `InstallApplication`.
- [ ] Android Enterprise and ChromeOS management.
- [ ] Network and mobile accounts in the macOS user channel: `UserAuthenticate` answers 410, because mustra has no directory to check their password against.
- [ ] Test against a real Mac and Apple's real APNs, identity renewal, the bootstrap token, macOS updates by command, by deadline and by policy, and the update settings (declarative management), the user channel and moving to a new MDM CA above all: it was all tested with a stand-in Mac (signed requests built from the same libraries) and a local HTTP/2 stand-in for APNs only.

## Network surveys (Discover)

- [ ] Profinet DCP on Windows and macOS. It needs a raw Ethernet socket (Npcap, BPF); those endpoints report Profinet as unsupported.
- [ ] Test against real hardware: no real PLC, BACnet controller, Profinet device or managed switch has been surveyed yet, only simulators (net-snmp, pymodbus, bacpypes3, cpppo, ippeveprinter); the Profinet frame parser is tested only against a frame built from the specification.
- [ ] Allow surveys in inventory-and-patching mode if operators ask for it; the mode refuses them now, like every command not on its list.

## OS provisioning

- [ ] Windows from an HTTP source: WinPE has no HTTP client, so the first slice installs only from an SMB share. Options: a WinPE with curl added, or staging `install.wim` through wimboot.
- [ ] Windows on arm64, and Linux images for arm64: the built-in templates and iPXE scripts assume x86-64.
- [ ] Report Windows progress from WinPE (it has no HTTP client); today Windows reports only `installed`, from the first sign-in.
- [ ] A built-in TFTP server, or serving the iPXE binaries, for networks without one. Documented as external for now.
- [ ] Secure Boot: document (or automate) signing iPXE with an enrolled key, or boot shim → GRUB over HTTP for Linux instead of iPXE.
- [ ] macOS reimage (no supported way to choose a one-time network boot; Apple silicon has none).
- [ ] BIOS endpoints: the agent cannot choose a one-time network boot there; a temporary boot-order change with automatic restore would be possible on some firmwares.
- [ ] Tested end to end only with Debian 12 in QEMU (BIOS, iPXE ROM): install, enrollment, and an approved reimage that fell back to manual network boot. Not yet tested: Ubuntu autoinstall end to end, any Windows install, UEFI (`efibootmgr --bootnext` on a real machine), `bcdedit` on a real Windows endpoint, real hardware, Secure Boot.

## Network quarantine

- [ ] Run quarantine on real Windows and macOS endpoints: apply (including whether connections already open are cut, which Windows leaves to WFP re-authorising existing flows), the reachability check and its roll-back, a restart while quarantined, and release putting the firewall back as it was. Both Linux paths were run in containers, nftables and iptables (`MUSTRA_LIVE_IPTABLES=1`, in `quarantine_live_linux_test.go`); the others were tested with their generated rules.
- [ ] FreeBSD: a pf anchor like macOS's. The agent answers that quarantine is unsupported there today.
- [ ] Check the Group Policy detection on a real domain-joined Windows endpoint. Reading the firewall's state was checked on Windows Server 2025 with no policy; a policy that overrides it was tested with documented values only.
- [ ] Windows blocks by address only: the addresses it keeps (the broker, resolvers, DHCP servers) stay reachable on every port, not only the broker's port or DNS, and link-local IPv6 (ICMPv6 neighbour discovery) stays open. Block rules override allow rules in Windows Firewall, so per-port exceptions need the block rules split by port as well as address.
- [x] Quarantine from a finding, a playbook step, and for several endpoints at once.

## Wake-on-LAN

- [ ] Check the readiness signal against real wired cards on Linux and Windows. macOS was checked on a real Mac; Windows only on a virtual machine, whose card answers unknown.
- [ ] Check the reported gateways and on-link IPv6 networks on real Windows and macOS machines; the Windows gateway lookup is compared with `arp -a` in the tests, IPv6 only on Linux.
- [ ] Tested live only on Linux with two agents on one host (packets captured on the wire); relaying from Windows and macOS agents and waking real sleeping hardware are not yet tested.
