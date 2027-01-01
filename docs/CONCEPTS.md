# Core concepts

What each part of mustra actually does, and why it does it that way. The
[README](../README.md) is the tour; this is the long version, worth the
time because everything in the console is built out of these ideas.

For how it is *assembled* — processes, transport, storage, and the
tradeoffs made along the way — see [ARCHITECTURE.md](ARCHITECTURE.md).

## Sensors — the cached answer

A **sensor** is one thing every agent measures about its own machine, on a
timer. The agent collects it, publishes a snapshot, and the server caches
the most recent one per (endpoint, sensor).

That means the console answers "how many machines are missing patches?"
instantly, from cache, without waking a single endpoint. The trade is that the
answer is *as fresh as the last collection* rather than live — which is
why the Sensors module shows you the age of the data next to the data.

There are thirteen sensors: processes, services, installed applications,
patches, disks, network interfaces, logged-in users, hardware, privileges,
network neighbours, certificates, performance and file integrity.

**Every sensor documents how it collects, per platform.** In **Sensors → Catalog**,
inspect the shipped Go collector source or clone an editable standalone example
into a disabled custom-sensor draft. Examples explain their differences from the
built-in and can be reviewed and tested before enabling. This matters more
than it sounds. "5 patches available" means something different depending on
where it came from:

| Platform | How the patches sensor actually reads it |
|---|---|
| Windows | The Windows Update Agent COM API directly (`Microsoft.Update.Session`), *not* the PSWindowsUpdate module — which isn't installed by default, so this works on a stock box |
| Linux | `apt list --upgradable` from the package index as it is (the agent does not run `apt-get update` for this), `dnf check-update`, `zypper` on openSUSE and SLES, `apk`, or `pacman -Qu` on Arch |
| macOS | `softwareupdate -l` |

Two sensor properties are worth knowing:

- **Interval** — how often it is collected. 15 minutes by default, adjustable
  at runtime per sensor without restarting the agent.
- **Time budget** — how long one collection may take before it is killed.
  30 seconds for most sensors; **10 minutes for patches**, because a cold
  Windows Update search routinely exceeds half a minute. (It shared the
  30-second budget until 2026-09-09 and was being killed on nearly every
  tick, so Windows machines showed no patch list at all.)

If you need a genuinely live answer rather than a cached one, that's
**Interact** — it asks every matching endpoint right now, once.

**Custom sensors** are the ones you write. The shipped thirteen answer the
questions everybody has; a custom sensor answers the ones only you have —
"which machines still have that vendor agent", "what is in this config
file". You give it a command per platform, an interval and a timeout:

```
Name:     Pending reboot
Linux:    if [ -f /var/run/reboot-required ]; then echo "reboot pending"; else echo none; fi
Windows:  $cbs = Test-Path 'HKLM:\...\RebootPending'; if ($cbs) { "reboot pending" } else { "none" }
Every:    300s     Timeout: 30s
```

Leave a platform blank to skip it. Each platform has an execution dropdown:
Shell on Linux/macOS, PowerShell or CMD/Batch on Windows, bundled Python 3 on
all platforms, compiled Go programs on all platforms, and local WQL queries on Windows.

Define output as text lines, JSON, JSON Lines, delimited rows, or a delimited
list. Shared field definitions and per-platform mappings turn every execution
type into the same records for groups, Interact, and saved-question reports.
Nested JSON paths, configurable separators, sample parsing, and endpoint tests
are available in the editor. Failed or stale results remain unknown for
targeting; historical results remain inspectable.

See [Custom sensors](CUSTOM-SENSORS.md) for runtime packaging, output
examples, WQL schema discovery, freshness, and same-record conditions.

> **On trust:** a custom sensor runs operator-written code on every endpoint
> with the agent's rights. That is the same boundary a package command
> already crosses deliberately, so it needs the same permission
> (`deploy.manage`) rather than a new one — inventing a separate permission
> would imply a distinction that does not exist. The interval has a 60-second
> floor and the timeout is capped and clamped to the interval, because a
> sensor running every five seconds across a fleet is a self-inflicted denial
> of service.

## Software catalog and deployment workflows

**Deploy → Software Catalog** adds immutable published releases, platform variants,
Install/Update/Uninstall workflows, requirements, reusable sensor checks,
dependencies, selective file downloads, and durable endpoint progress logs.
Configure rotation and retention under **Deploy → Settings**. See the
[Deploy guide](DEPLOY.md) for authoring, recovery, and migration behavior.
Versioned Run-only commands live under **Action Packages**; existing command
packages remain under **Legacy Packages**. See the [Action Packages guide](ACTION-PACKAGES.md).

## The Self Service window — and branding it

The window a person opens on their own machine is laid out in five sections:
**Catalog** (what they may install or request), **Updates** (the agent
update and recent update runs), **History** (finished work, filterable by
Install/Remove/Update), **Activity** (what is running now, plus any notice or
survey waiting on them) and **This Computer**. A pending notice or survey
opens the window on Activity once, and every other section carries a line
pointing at it, because a restart prompt nobody navigates to is not a prompt.

What Catalog offers is the software packages published to Self Service, and
publishing is a setting on the package. Open it under **Deploy → Software
Catalog** and, in its Catalog settings, tick **Offer in Self Service**, pick
the computer groups it is offered to (none means every machine), whether a
machine outside them may request it, and which published version Self
Service installs. A machine is offered a package only on a platform it can
install on, and never one whose install needs parameters. Catalog settings
also file the package under any number of **categories**, kept under **Deploy
→ Self Service → Categories** (a name, an optional icon from the console's
icon set, and an order). The window lists the categories something it offers
is in beside **All**, plus **Other** for packages filed nowhere; search runs
across all of them. The first upgrade creates six defaults and turns each
free-text category packages already carried into a category, once: a deleted
default is not recreated. An agent from before categories filters by the
first category's name only. **Deploy → Self Service** lists what is offered, each row linking to its package, beside the
requests waiting on you: approving one grants that machine that package
without moving it into a group. **Revoking** an approval ends that grant: the
request becomes *revoked*, not *denied*, and keeps who approved it and who
revoked it. It covers every approval that machine holds for the package, and
does not uninstall anything. The server decides what a machine may install
each time it asks, so agents of any version follow it. The catalog items of
releases before the package model were copied into packages once, on upgrade; nothing edits
them any more.

**Deploy → Self Service → Appearance** brands it: organization name, window
title, welcome text, logo, a help link (http, https or mailto only; anything
else would run in the agent's loopback origin), theme, five colours, font,
corner radius, background (waves, contours, dots, grid, an uploaded image or
plain) and its intensity, each section's name, order and visibility, the
section it opens on, the empty-activity message, whether the check-in button
and count badges show, and custom CSS. The editor frames the endpoint's own
page in preview mode, so what it shows is what endpoints render.

Branding reaches agents on the window's state request, and only when it has
changed: the agent sends the version it holds, and the server replies with
the full branding (images included) only when that version is stale.
Agents keep the last copy, so the window stays branded offline. An error
reply never clears it; only a real reply saying "default" does. Images are
shrunk in the browser before upload and capped server-side (logo 256 KB,
background 1 MB). Custom CSS is inserted as text into a `<style>`, so it
cannot carry script.

## Packages — software vs actions

Action Packages publish immutable versions containing shared inputs/files and
per-platform commands. Each endpoint receives only its selected variant and
shared files. Run results retain per-endpoint console output; versions can be
retired with a Used by view to update schedules and playbooks. Legacy packages
retain their older command and parameter syntax until explicitly converted.

A **package** is something mustra knows how to run on an endpoint. There are
two kinds, and the distinction is not cosmetic:

| | **Software package** | **Action package** |
|---|---|---|
| Purpose | Install, update or remove software | Run a command |
| Operations | Install / Update / Remove | Run (cancel stops an active run) |
| Verified by | Software detection and post-action validation | Exit code (default 0), a fresh sensor condition, or both |
| Applicability | installed / update eligible / install eligible / not applicable | Applies wherever it has a command for that OS |
| Named | "Install Visual Studio Code" | "Reboot Computer" |

Using a software package for an action produces nonsense: a reboot has
nothing to detect, and it deploys under the label *"Install Reboot
Computer"*. That is why the kinds are separate.

A software package with a **target version** is *update eligible* wherever
a different version is installed. That includes a newer one, which an update
may downgrade; the package's endpoint list says so before you deploy. Typed in
by hand, that version only moves
when someone edits it. **Follow latest release** names a GitHub project
(`cloudflare/cloudflared`) instead: the server reads its latest release
(not drafts or pre-releases) on save and every six hours, makes it the
target version, and notifies when it moves, so every endpoint still on the
old one shows Update. A distribution's own revision of that release
(`1.8.2-1`, `1.8.2+ds-3`) counts as the release.

Both kinds support:

- **Per-OS commands** — one package covers Linux, macOS and Windows, and is
  simply not applicable where it has no command.
- **Files** — payloads staged to the endpoint *before* the command runs. The
  command runs **in** the staging directory, so `msiexec /i setup.msi /qn`
  means the file you uploaded; `$MUSTRA_PACKAGE_DIR` holds the absolute path.
  Each file's SHA-256 is checked on the endpoint after download, and a
  staging failure stops the command rather than letting it run against a
  payload that never arrived.
- **Command timeout** — how long the command may run on the endpoint. The
  right answer differs enormously between flushing a DNS cache and
  installing an office suite, so it belongs on the package.
- **Expiry** — after this long, stop trying. Without it, a deployment aimed
  at a machine that is switched off fires at a wildly inappropriate time
  three weeks later.
- **Parameters** — typed inputs substituted into the command as `$(name)`,
  so "restart in N seconds" is *one* package instead of one package per N.

A parameter can be `text`, `numeric` (with min/max), `select` (a fixed list)
or `checkbox`, and can carry a regular expression the value must match.
Values are resolved *before any endpoint is targeted*, so a bad value stops
the deployment rather than reaching half the fleet as a half-substituted
command.

```
Command:  shutdown.exe /r /t $(delay) /c "$(reason)"
Deployed: shutdown.exe /r /t 60 /c "Restart scheduled by mustra"
```

> **On trust:** supplying a parameter is exactly as privileged as writing the
> command it lands in, so it needs the same permission (`deploy.manage`), and
> a package with parameters is deliberately **not** offerable through Self
> Service. The validation is there to stop a typo reaching a thousand
> endpoints — it is a correctness boundary, not a security one.

### The package library

**Add from library** on Software Packages offers ready-made definitions
for widely used applications. Each installs through the platform's own
package manager: winget on Windows (found even though it is not on the
SYSTEM account's path), Homebrew casks on macOS (run as the account that
owns Homebrew, which refuses root) and apt on Debian and Ubuntu. Endpoints
therefore always get the vendor's current signed release, and no binary
passes through mustra. Every entry checks that its package manager exists
(an endpoint without it is "not applicable", not failed), detects and
validates the application by a name pattern over the installed-apps
inventory, and counts "already installed" and "nothing newer" as success.

Adding an entry creates a catalog package with an unpublished draft whose
version is the date it was added. Nothing deploys until someone tests the
draft and publishes it, and it can be edited like any other package. The
library is maintained in mustra's source, through code review; a test
holds every entry to the publish rules.

## Software inventory and usage

**Deploy → Inventory & Usage** is the installed-apps sensor turned into
products. A product is one name across platforms and versions: a Windows
display name loses its trailing version, architecture and per-user markers
("Python 3.12.1 (64-bit)" is *Python*), a publisher loses its corporate
suffix, and a dpkg package loses its `:amd64` qualifier. Two rows only merge
when the cleaned names agree exactly; over-merging would count usage and
cost against the wrong thing. An endpoint retired by hand, or because nobody
heard from it for more than 30 days, takes no seat.

**Usage** is graded per endpoint from two sources, neither of which runs
anything new on the endpoint: the process starts the fleet already reports
(the Hunt timeline, rolled up per UTC day so a 30-day history survives the
48-hour retention of the raw events) and the endpoint's own record of a
last launch (Windows Prefetch, Spotlight's last-used date on macOS). The
grade counts *days with a launch* inside the window, not launches: *heavy*
is half the days or more, *moderate* more than one a week, *light* at least
once, *unused* none — and *unknown* when mustra cannot tell what would run:
a library, runtime, driver or data package (a *component*), or a product on
Windows/macOS with no known executable. Components are inventoried but
never called unused, and neither is a package whose name has never appeared
as a running process anywhere in the fleet. Add executables on a tracked
product when the built-in table does not know a product. Levels are graded
against the usage history that exists until it reaches the window, so they
settle over the first weeks rather than reading *light* for a month.

**Tracked products** carry a cost per seat per year, extra executables and
the catalog package that removes them. Cost × installed is the estimated
annual cost; cost × unused is the estimated waste. **Remove unused** hands
the endpoints where a product has sat unused for the window to that
package's remove command as an ordinary software deployment — applicability,
maintenance windows, the override permission and per-endpoint results all
apply — after a preview. Skipped are endpoints where the product was first seen
inside the window, and those that began to report process starts inside it or
have reported none for a week: mustra has not watched them long enough to call
anything unused. A last use that the operating system itself reports (Windows
Prefetch, Spotlight) is enough without that. An endpoint that reported no
process start in the window, such as one with the sensor off, has its products
*unknown*.

The rollup runs a minute after the server starts and every 15 minutes; the
Refresh button runs it now. The table exports as CSV.

## Software bill of materials

The installed-apps sensor sees what the operating system's package manager
or the vendor's installer registered. It does not see what those
applications carry inside them: the jars bundled in a Spring Boot service,
the `node_modules` of a web app, a virtualenv, the modules compiled into a
Go binary. Those components are where many critical flaws live (Log4Shell
was a jar inside other software), so the agent has a separate **SBOM**
sensor that walks the disk and reads them.

**What it reads.** Each ecosystem is identified by its own metadata, never
by guessing from a file name when better evidence exists:

| Ecosystem | Evidence |
| --- | --- |
| npm | `package.json` directly under `node_modules`; a `package-lock.json` (v1–v3), `yarn.lock` (classic and berry) or `pnpm-lock.yaml` only where nothing is installed beside it |
| PyPI | `*.dist-info/METADATA`, `*.egg-info/PKG-INFO` |
| Maven | `META-INF/maven/*/*/pom.properties` inside jar/war/ear, then `MANIFEST.MF`, then the file name; jars nested inside jars are opened in memory up to three levels deep |
| Go | the build information compiled into every Go binary (`debug/buildinfo`): main module, dependencies and the standard library version |
| NuGet | `*.deps.json` of .NET applications |
| RubyGems | `specifications/*.gemspec`, and `specifications/default/*.gemspec` for the gems that come with Ruby (agent 1.49.0) |
| Packagist (PHP) | `vendor/composer/installed.json` |
| crates.io (Rust) | the dependency list `cargo auditable` stores in a program (the `.dep-v0` section). Only crates from crates.io: the program itself, and crates from git or a private registry, may share a name with an unrelated crate there |
| Conda | `conda-meta/*.json` in an environment. Listed only, since OSV has no Conda ecosystem to match against |

Each component carries a package URL (purl), the path it was found at
(`outer.jar!/BOOT-INF/lib/inner.jar` for nested jars) and an *owner*: the
project, virtualenv, archive or binary it belongs to, so a finding points
at the application to update rather than at a file.

**Bounds.** The scan runs on a background-priority thread (nice 19 and the
idle I/O class on Linux, the background QoS band on macOS, background mode
on Windows), stops after 15 minutes, 3 million directory entries or 25,000
components, skips files over the size limits, never follows symlinks and
never descends into network or virtual filesystems (NFS, SMB, tmpfs,
overlay, procfs and the like). A report that would exceed 5 MB is trimmed.
Whatever stops a scan early is recorded and shown, so a partial inventory
never passes for a complete one.

**When.** Once a day per endpoint (the first run waits ten minutes after
the agent starts, and the last run's time survives restarts), and on
demand with **Rescan**, which goes through the same action gate as other
endpoint actions. The default roots are the whole disk on Linux (minus
caches, temporary and system-virtual paths), and the application, library
and user folders on macOS and Windows. A client configuration profile can
change the folders, the exclusions and the interval for a group; a folder on
a network or virtual filesystem is refused there. So can `--sbom-roots`,
`--sbom-exclude` and `--sbom-interval` on the agent, where an interval of 0
leaves only on-demand scans, and those win: see
[Client Management](#client-management--status-health-profiles) for the rule.

**Vulnerabilities.** Components are matched against OSV in the same scan as
OS packages and appear in the same Vulnerabilities table, labelled *SBOM*
with their ecosystem. Copies that the distribution installed (on Linux,
anything under `/usr` other than `/usr/local`, and `/lib`) are inventoried
but not matched: the distribution backports fixes without changing the
upstream version, so an upstream advisory against them would be a false
positive, and its own tracker already covers the OS package that put them
there. The same holds for what macOS and Windows manage themselves, where only
the system can write: on a Mac the sealed system volume (`/System`, `/usr`
other than `/usr/local`, `/bin`, `/sbin`) and `/Library/Apple` while System
Integrity Protection guards it; on Windows a file that belongs to
TrustedInstaller and that nobody else may write, since the folder alone says
nothing there. Windows and macOS endpoints, which have no OS package scan, get
findings from their components alone. A component finding cannot be
fixed by a patch deployment; the remediation is to update the application
that bundles it.

**Container images.** The same scan reads the images of running containers and
reports them apart from the endpoint's components. The agent asks the engine
for a container's filesystem as one tar stream (`GET /containers/{id}/export`):
that is read-only, and leaves layers and storage formats to the engine. It
takes the image's own `os-release`, the dpkg, apk or rpm database, and the
manifests in the table above, leaving out language packages a distribution
package owns. What is in an image is treated as hostile: links are not
followed, nothing is executed, time, bytes, entries and memory are bounded, and
only a program or archive too large for memory goes through a temporary file.
An image is read once per image ID, and a container whose software was not
changed is preferred. Users' own engines come after the host's, with smaller
limits.

The server looks the packages up by the image's distribution and release, as it
does those of endpoints, and shows them per image with who runs it and what
architecture it was built for (agent 1.15.0; Oracle Linux has advisories of its
own for arm64). They
never enter the endpoint's findings, counts or patch advice, because the fix is
a newer image. An image that was cut short, or whose distribution has no
vulnerability source, says so instead of reading as clean.
`--no-container-image-scan` turns the reading off. New findings go to the
integrations as those of endpoints do, once per image: an image is known by its
names and its ID, so a rebuild under the same tag repeats nothing. The component
search answers for images in a list of its own.

**Exports.** CycloneDX 1.5 and SPDX 2.3 JSON, for one endpoint, for one
container image, or for a group or the whole fleet, with OS packages included by default
(`os_packages=false` leaves them out). The CycloneDX document carries the
open findings as `vulnerabilities`, so a scanner that reads it gets mustra's
verdicts with it. A license name that is not on the SPDX License List, such as
plain "BSD", is written in the SPDX document as a `LicenseRef-` that the
document explains.

## Device replacement — one laptop's software onto the next

**Deploy → Device Replacement** takes an old endpoint and the one replacing it
and works out what to install. The old endpoint's installed-apps snapshot is
normalised into products the way Inventory & Usage does it, leaving out
components (libraries, runtimes, drivers, OS updates). A product the new
endpoint's inventory already has is *already present*. For one it lacks,
every enabled software package in the catalog is asked, with its own
detection, whether it recognises any of that product's rows on the old
endpoint; the first that does and would install on the new endpoint
(evaluateApplicability: platform, requirements, computer groups, detection)
is *will install*, preferring a published release, then by name. A package
that detects it there already makes it *already present*; one outside its
groups, outside the caller's content sets or without an install for that
system puts the product under *no matching package* with the reason, as does
a product nothing detects. A detection mustra can only answer on the
endpoint (a file or a script) cannot match from inventory.

Each package chosen goes to the ordinary software deployment with the new
endpoint as its only explicit target, never an empty list (which means the
fleet), so access, content sets, parameters, maintenance windows, audit and
per-device results are the deployment's own. The start request itself is
an endpoint action on the new endpoint: one approval covers the job, and on
approval the comparison is made again. Each package's result is read from
its run's action on the new endpoint: installed, failed, timed out, or no
response (the agent was offline, or the job expired or sat unaccepted for
three hours), with skipped (a legacy package outside its window) and not
started (the deployment refused it) beside them. The job finishes when
every package has one.

Endpoints are named by agent ID, hostname or hardware serial. A hostname or
serial matching more than one endpoint is refused rather than guessed; the
new endpoint must not be retired, the old one may be, and endpoints of
different operating systems need `allow_cross_os`. With a ticket number and
an enabled ServiceNow integration, the finished report becomes a work note
on the ticket through the integration's URL and credentials. The integration
raises incidents, but notes go to any task table: INC, RITM, REQ, SCTASK and
CHG numbers are looked up in theirs, a bare sys_id is an incident's.

A job can do more than install, each part only when asked for. As it starts,
after the installs are sent, it can copy the old endpoint's static group
memberships (never a rule group's), its owner and location attributes
(keeping any value the new endpoint has), and its approved Self Service
requests, as new approvals by whoever started the job. Joining a group
decides access, so each one passes the check that saving the group does. As
it ends, and only as *completed*, it can set the old endpoint's lifecycle
state or retire it; the rights of whoever started it are checked again then,
since hours may have passed. Something refused or failed makes the job
*partial*, which leaves the old endpoint alone. All of it needs management
rights on both endpoints.

## Patch lists, block lists, and what a patch run reports

macOS itself on Apple Silicon installs only through an MDM; everything else needs
only the agent. See [macOS updates](MACOS-UPDATES.md).

A **patch list** says what may be applied; a **block list** says what may
not. Both are rules rather than hand-picked patches — severity, operating
system, name patterns, and a minimum age in days since the fleet first saw
the patch pending — because a policy that has to be edited every Patch
Tuesday is not a policy. The resolution is small enough to state in full:

```
allowed = pending ∩ (union of patch lists covering the endpoint)
          − (union of block lists covering the endpoint)
```

with one deliberate asymmetry: an endpoint no patch list covers is
unrestricted, while block lists always subtract. A fleet with no lists
behaves exactly as it did before lists existed. Every patch deployment —
Deploy now, a schedule firing, a single-device apply — is narrowed this way
before it is sent, and the agent is told the names, not the rules. An agent
older than 0.44.0 cannot apply a subset, so a run the lists would narrow is
refused for it with the reason on the action rather than sent unfiltered.

A patch is **superseded** the moment any endpoint reports a newer version
of it pending. That is a display flag: on Linux the older version is still
what that endpoint's repository offers, so superseded patches are not
excluded from applying, only hidden by default.

A patch action reports its **status** plainly: *waiting*
(held until the endpoint's maintenance window opens, for up to a day),
*downloading*, *installing* (with *– retry N* when the agent waited out a
package manager lock), *pending restart* (installed but not in effect),
*verifying* (restarted for the updates and being watched), *succeeded*,
*skipped* (the lists permitted nothing), *failed*, *degraded* (installed,
but services that ran before no longer do), *timed out*, *expired* and
*cancelled*. Deployments group devices under those headings. "Awaiting
user acceptance" is not modelled: mustra does not prompt users before
installing patches.

A patch job checks that the endpoint **still works**, not only that the
updates are installed. Before it starts, the agent notes the services that
are running and meant to be, the ones already failed, and the running
kernel. Those are, on Linux, enabled systemd services; on Windows, automatic
services, less the delayed, trigger-started and per-user ones, which stop by
themselves; on macOS, launchd daemons that launchd keeps alive, and
installed ones that start at boot and are not periodic. Afterwards it checks those services again for between 30
seconds and two minutes. The watch lasts long enough that a service
restarting after its upgrade is not misread, and that one which
crash-loops into `failed`, or keeps restarting, is caught. A service that
ran before and does not now makes the job *degraded*, names the service,
and cancels the job's restart. Services already failed beforehand do not
count, and neither does a service of Windows or macOS itself that an update
removed. Endpoints with another service manager report that their services
were not checked. So does a Windows or macOS endpoint whose list of services
cannot be read: that is neither a failure nor a pass. On Linux, systemd not
answering after the updates fails the job.

A job that **restarts** its endpoint is watched by the server, not the
agent: an endpoint hung by a bad kernel cannot report anything. The
endpoint has to boot again and check in within 10 minutes of the restart
being due. It then has to stay up for 10 minutes after boot, long enough
for a kernel that oopses a few minutes in. The agent checks its services
against the pre-patch list once it is back, and again at the end of that
window. A job whose endpoint never comes back, goes quiet inside the
window, fails either check, or keeps heartbeating without sending its
final check fails. The failure names the kernel update the job installed
and the kernel the endpoint booted. A restart that never happened (still
up on the same boot) leaves the job *pending restart*.

A degraded or failed check raises a critical notification linked to the
endpoint. Endpoints in the same run still waiting for their maintenance
window are *cancelled* with the reason instead of receiving the same
updates. Nothing is rolled back automatically.

A device whose **check for pending updates fails** keeps its last list, so
the Patch page flags it as **Patch check failing**, with the error and since
when, rather than counting it as up to date. Agents from 0.58.0 report the
outcome of every check; for older agents only Rescan now records a failure.

### Windows drivers, feature updates and hotpatches

Windows Update's search returns driver updates alongside software, and on
some machines the next Windows version too. An agent that classifies them
reports a **driver** with its device class, manufacturer, provider, model
and driver date (its version comes from the title, the only place Windows
Update gives it), and a **feature update** with the product and version it
moves to. Neither is installed unless a patch list opts in, and this is the
one exception to "an endpoint no patch list covers is unrestricted":

```
driver  allowed only if a patch list covering the endpoint has drivers on
        and its other rules match
feature allowed only if a patch list covering the endpoint targets exactly
        its version, and no list covering the endpoint holds Windows below it
```

then block lists subtract as usual. A hold applies from a patch list or a
block list; a block list whose only rule is a hold blocks nothing else.
One feature update per run. A run that carries a driver or a feature
update always names what it installs, and the command carries the opt-ins
themselves, so the agent refuses a driver or feature update it was not
told to install, even when an older server or an old list names it. A
feature update job gets four hours instead of two; it ends needing a
restart, which the run's restart choice and the restart watch handle as
for any other update.

A **hotpatch** is a security update that takes effect without a restart.
The agent marks one by its title, unless Windows says it always restarts.
When every update a job installed was a hotpatch and Windows asks for no
restart, the job skips its restart, even under *always*. The **hotpatch**
sensor says whether each Windows endpoint is enrolled (the
`Update/AllowRebootlessUpdates` policy, or on Windows Server the hotpatch
targeting key) and whether it meets the prerequisites the agent can see:
edition, build 26100 or later, virtualization-based security running, and
CHPE off on Arm64. Licensing and the quarterly baseline cannot be seen on
the device, so an eligible, enrolled endpoint may still be offered the
ordinary update. Agents that predate the split report none of this, and
their updates behave exactly as before.

## Maintenance windows and deployment templates

A **maintenance window** says when the endpoints in a computer group may be
touched: which days, from what time, for how long, in which time zone. The
rule the dispatchers apply is small enough to state in full:

- a window restricts only the endpoints in its groups (a window with no
  groups covers every endpoint), and only while it is in effect: a
  recurring window from the start of its effective date on, a one-time
  window from when it is saved until it closes; an endpoint no enabled
  window in effect covers is unrestricted;
- an endpoint covered by several windows may be touched while *any* of
  them is open;
- a window applies to software deployments, patching, or both;
- a deleted group has no endpoints. A window left with none but deleted
  groups restricts nobody (it must not come to hold back the whole fleet),
  and the list of windows says so.

A queued software deployment outside its window stays queued, and the job's
detail says which window it is waiting for and when that next opens; the
job's expiry still applies, so a window that never opens in time produces
an expired job, not a silently dropped one. Patching is fire-and-forget, so
a patch run skips a covered endpoint with the reason on its action and the
next firing inside the window picks it up. Legacy command packages behave
like patching, and one chosen in Self Service outside the window is refused
with the reason, because there is no job to hold. A window that crosses midnight belongs to the day it started
on: "Friday 22:00 for four hours" is open at 01:00 Saturday whether or not
Saturday is ticked.

Overriding a window is its own permission, `deploy.override_windows`,
deliberately separate from `deploy.manage`: the person allowed to deploy is
not always the person allowed to deploy at two in the afternoon. The switch
only appears in the console for an account that holds it, and the server
refuses the flag from anyone else.

A **deployment template** is a saved deployment form: package, operation,
rollout plan, parameters, reboot, expiry and the override flag. Pick one
from the deployment form to fill it in, or save the form you just filled
as one; the default template pre-fills every new form. A template stores
the override flag but cannot launder the permission: it is honoured only
for a user who holds it at deploy time, and saving a template with the
flag set needs the permission too.

## Rings — rolling a change out in stages

A **rollout plan** is ordered rings. Each ring is a computer group or a percentage of the
target, with a **threshold** (a share, a count, or both, of the ring's endpoints that must
succeed) and a **soak** time. Patch deployments (Deploy now or a schedule), Enforce
promotions and software deployments all run through the same plans.

A rollout is a record of its own, kept in the database and advanced once a minute, so a
server restart or upgrade picks it up where it was:

1. A ring takes its endpoints **only from the deployment's own target**, resolved when the
   ring starts. A group ring is the group's members in it. A percentage ring is that share
   of the whole target, taken from what earlier rings left, at least one endpoint. Rings
   that add up to 100 % cover the whole target. The
   choice is a hash of plan and agent ID, so the same plan picks the same canaries every
   time it runs. A ring whose group has been deleted **halts** the rollout. It is not read
   as everyone, and it is not quietly skipped, which would start the next, broader ring
   without its canary. A ring that matches nothing in the target is skipped.
2. The ring is **complete** when every endpoint has a final result: for patching, no job
   open and no restart still being watched (or a day and three hours have passed, after
   which anything open counts as no response); for software, no endpoint still working,
   with the same limit; for Enforce, one pass since the ring was promoted.
3. It **passes** when the threshold holds. Success is succeeded, skipped or pending restart
   for a patch job, succeeded for software (already installed counts), and compliant or
   remediated on every setting for Enforce. Failure, timeout, unknown and no response all
   count against it. A ring where no endpoint reported anything never passes, whatever its
   threshold.
4. It then **soaks**, is checked again on the latest results (a patch can fail its restart
   check, a setting can drift back), and only then does the next ring start.

A ring that misses its threshold, or a patch run that trips the health-check hold (see
above), **halts** the rollout until somebody acts. **Resume** accepts the halted ring as it
stands and starts the next; it does not re-run the ring, unless the ring could not be
started, so that no endpoint was sent anything: that one is started again. **Abort** ends the rollout; for
patching it also cancels the current ring's jobs still waiting for a maintenance window.
Each ring of a patch rollout is its own deployment, with the usual derived status.

A **software rollout** (Deploy → Rollouts) is one deployment whose endpoints are fixed when
it starts: the ones it was authorized, and perhaps approved, for. Later rings can only
narrow that. Before each ring the server checks again that whoever started it is still an
active account (or a live API token) with `deploy.manage`, the package's content set and,
if maintenance windows are overridden, `deploy.override_windows`; if not, or if the package
was deleted or its version retired, the rollout halts. Endpoints out of that person's
reach, or that the package no longer applies to, are left out. Every ring runs the version
the rollout started with, and a package's **expiry** counts from when an endpoint's ring
starts. No endpoint is sent the deployment twice, even if the server stops mid-ring: a command whose
answer was lost that way counts as no response. A command package in a rollout waits for a
closed maintenance window instead of skipping the endpoint. Abort cancels the endpoints
that have not accepted their job; those already running finish.

A schedule with a plan, for patches or software, **never falls back to all at once**. A
firing while its last rollout is still running or halted, or after its plan was deleted, is
skipped with a notification, and the schedule keeps its cadence. That holds for a schedule
whose plan was taken off while its rollout was open, too. A plan a schedule uses cannot be deleted;
rollouts already started keep their own copy of the plan.

A schedule runs with the rights of its **author**, checked each time it fires: the person
who saved it last, so an edit neither lends nor gains rights. Editing a patch schedule also
needs reach over the endpoints it had and the ones it gets, so nobody takes over one wider
than their own. An edit of a patch schedule keeps the due time unless the cadence changed,
and leaves a pause, a health-check hold and a rollout already under way as they are. A
patch schedule whose author may no longer override maintenance windows
respects them again.

A patch schedule, a software schedule or a scheduled playbook can **wake its
offline targets first**. The firing then waits the chosen minutes, keeping
its due time, and reaches whoever is online by then. It wakes as the author,
who needs `endpoints.wake`. A software schedule that would be skipped for
its rollout, and any whose group was deleted, wakes nobody. An edit during
the wait is what runs, and one that changes the cadence cancels that firing.

An Enforce promotion is described under Enforce below.

## Deployments — what actually happened

A **deployment** is one identified event that targeted some set of machines.
Everything that touches endpoints creates one: a patch schedule firing, a
bulk push, a one-off apply to a single machine, a Self Service install. So
there is exactly one place that answers *what has mustra done, to what, on
whose say-so, and did it work.*

Status is **derived from the per-device results**, not stored:

| Status | Meaning |
|---|---|
| `running` | At least one device still has work open |
| `succeeded` | Every device reported success |
| `partial` | Some succeeded, some did not |
| `failed` | Reported failures, no successes |
| `timed out` | The agent stopped waiting — the work *may still be running* on the device |
| `no response` | No device ever reported, and enough time has passed that none will |
| `stalled` | Still open long after it should have finished |

`timed out` is deliberately its own status rather than a failure: a machine
that is still installing is a different problem from one that errored, and
collapsing them together hides which you have.

**A long job reports back when it finishes, not when it starts.** Applying
patches is acknowledged in milliseconds and finishes minutes or hours later,
so the agent publishes the real outcome when the work ends. Until then the
deployment stays open and is watchable live in **Patch → Deployments →
Active**, which refreshes itself every five seconds and stops the moment the
run reaches a terminal status.

## Confidence — what this fleet knows about a package

**Deploy → Software → Confidence** answers a narrow question: when this
package has been deployed *here*, how often did it work, on how many
machines, and what happened to their health afterwards.

Some tools compute a confidence score from install outcomes pooled
across every customer it has. mustra has no such corpus, and a number
derived from one fleet dressed up as one derived from thousands is not a
smaller version of that feature — it is a false one. So the score is local
only and says so.

Three things make it honest:

- **It refuses to answer when it cannot.** Under eight attempts a package
  reports *not enough history* and how much it has, rather than a number.
  Three successes out of three is not 100% confidence, it is no evidence,
  and a score shown without its sample size reads as knowledge.
- **The sample size is always on screen**, beside the score, not behind a
  hover.
- **Health change is one-directional.** A fall in the average health score
  across the endpoints in the day after a successful install costs the
  package points, capped at fifteen. A *rise* earns it nothing: machines
  get better for a hundred reasons that have nothing to do with what was
  installed on them, and crediting a package for one is how a score starts
  flattering itself.

Health is sampled every fifteen minutes and kept for 120 days, because the
performance sensor only keeps its latest snapshot — without a history there
is no "the day before" to compare against. The first useful score therefore
arrives a day or two after upgrading, not immediately.

Patching is scored as one number rather than one per KB, because mustra
records a patch run per endpoint, not per update.

## Real-time detection — what ran, not what is running

The processes sensor is a snapshot on a timer. Anything that runs and exits
between two collections never existed as far as the console is concerned —
and "runs and exits" describes most of what somebody who shouldn't be there
does: a `curl | sh`, a base64-decoded one-liner, a scheduled task that fires
and is gone. Threat Response → **Live Activity** is the half that sees those.

An indicator on a process name is matched **at exec**, so it raises its
finding while the thing is still running. A timed hunt structurally cannot
do that.

**How much it sees depends on the mechanism, so the batch says which one:**

| Platform | Mechanism | What an empty feed proves |
|---|---|---|
| Linux | The kernel's process-events connector over netlink — an exec event the moment a process image is replaced | Nothing ran. A process that lives two milliseconds is still seen |
| Windows, macOS | A fast diff of the process table every few seconds | Nothing ran *that lived longer than the interval*. ETW needs a session and a manifest; macOS's EndpointSecurity needs an entitlement Apple grants to a developer account, not to a binary |

The console says how many endpoints are on which, because the difference
decides whether a quiet feed means a quiet machine.

**Identical invocations collapse, twice.** A hypervisor runs
`systemctl status canary.service` several hundred times a minute. The agent
merges identical ones inside its five-second flush — as far as it can go
without delaying detection — and the server merges again into minute buckets
when the batch lands. Identical to the agent includes the program's path, its
folder and its parent, because rules are written against those: `sh -c id`
started by cron does not hide the one started by a web server. Measured on one of yours: 2,743 execs a minute became
1,293 rows after the first pass and a fraction of that after the second, and
the surviving rows say more, because "×587" is a fact where 587 identical
rows are noise.

The second merge costs nothing in detection latency — indicator matching
happens in memory when the batch arrives, before any of it — and it applies
only to rows that matched nothing. A start that matched an indicator is
evidence: it keeps its own row, its own timestamp and its own PID, and is
never folded into anybody's count.

Two counts appear as rows of their own rather than as silence:

- **Suppressed** — past 150 *distinct* commands in a five-second window the
  rest are counted, not sent. The cap bites on genuine variety, which is the
  thing worth capping, rather than on repetition, which collapsing already
  handled.
- **Too fast to identify** — the kernel reported an exec, but the process was
  gone before `/proc` could say what it was. Counted rather than invented: a
  guessed name is worse than a gap, and a box with hundreds of unidentifiable
  execs is itself the signal.

**A matched process is never killed automatically.** mustra can kill one, and
an operator can do it in a click from the finding — but doing it on a name
match with no human in the loop would mean a mistyped indicator takes out a
domain controller's LSASS at three in the morning, with the blast radius of a
false positive set by whoever typed the indicator rather than by anyone
watching.

Retention is split by what a row is worth: a start that **matched an
indicator** is evidence and is kept a month, the rest are a timeline and are
kept 48 hours. Deleting evidence on the same schedule as noise is how an
investigation starting a week later finds nothing. File events are kept a
fortnight.

## File integrity — two halves, on purpose

The hash baseline answers **"has this changed since last time"**. It walks a
curated watched set — authentication, authorization, scheduled execution,
service definitions — hashes it, and the server diffs consecutive snapshots.
Detection happens server-side deliberately: an attacker who can rewrite
`/etc/sudoers` can rewrite a baseline sitting beside it. It also cannot miss
a change made while the agent was down, which is exactly when interesting
changes happen.

Real-time events answer **"it changed just now"**. The agent watches the same
set with inotify / ReadDirectoryChangesW / kqueue and reports within seconds.
Both run; neither replaces the other.

What the real-time half buys, in order of how much it matters:

1. **The hash sweep stops waiting.** An event triggers an immediate
   re-collection, so the diff, its notification and its IOC matching all land
   seconds after the write instead of at the next fifteen-minute interval.
   Everything downstream came along for free.
2. **A dropper is caught while it's still there.** File-path indicators are
   matched against the event as it arrives. A hunt runs on a timer, so a file
   that lands and is deleted between two sweeps is invisible to it.
3. **You get the actual time.** A sweep can only say "sometime in the last
   fifteen minutes".

Three bounds keep an event feed from being worse than none:

- **The watch set is the integrity set, not the filesystem.** Watching `/`
  produces a firehose of build artefacts and log rotation in which the one
  interesting write is invisible. Watch descriptors are capped at 512,
  because the kernel's per-user limit is shared with everything else on the
  box. A folder that appears in the watch set is watched at once, and what is
  in it by then is reported.
- **Events are coalesced per path per flush** (5s). Writing a file produces
  several events; reporting the change four times teaches the reader to skim.
  A write is never lost in this: one followed by a chmod is reported as the
  write, and one followed by the file's removal as both.
- **Past 200 paths in a window the rest are counted, not sent** — and the
  count is published and shown as its own row. A package install touches
  hundreds of files under `/etc` in a second, and the honest report of that is
  "412 more, suppressed". Dropping them silently would make the console claim
  a quiet minute.

**What this does not tell you is who did it.** An event carries the path, the
operation and the time. Naming the process that wrote the file needs kernel
plumbing mustra doesn't have — ETW on Windows, eBPF or the audit subsystem on
Linux, EndpointSecurity on macOS — and a plausible guess would be worse than
the honest gap.

## Integrity Monitor — watchlists, monitors, labels

The mechanism is the two halves described in
[File integrity](#file-integrity--two-halves-on-purpose): hashing on
the endpoint, diffing on the server, and real-time events. The management
objects around it say what to watch where and which changes are ordinary.

A **watchlist** is a named set of paths (files or directories) and, on
Windows, registry keys, in addition to the built-in set every endpoint
watches. Templates aligned to PCI-DSS, CIS Controls, HIPAA, SOX, NERC-CIP
and Microsoft Exchange are starting points, not certifications. One list
can carry Linux, macOS and Windows paths together; an agent skips a path
its OS does not have. A watched directory that is itself a link is
read through it (from agent 1.36.0; before that only the link was watched),
except into `/proc`, `/sys` or `/dev`. Links inside a directory are not
followed: follow-symlinks, per list, hashes the file one points at while still
recording the target it names.

A **monitor** applies a watchlist to computer groups. The union of an
endpoint's monitors is its watch set: pushed to the agent as a `watch`
command, persisted there, and re-applied every five minutes so an endpoint
that joins a group or restarts converges. Registry keys ride along as
pseudo-files — one entry per key whose hash covers its values and subkey
names — so a changed key is reported the way a changed file is. The
Coverage table shows which endpoints run the set their monitors say and
which need the 0.49.0 agent.

An endpoint hashes at most 3,000 files in watched folders; a file watched by
its own name is always hashed. A list that ends early says where (agent
1.33.0), and the server then compares only what both lists cover: a file
beyond the end is neither removed nor added. The Changes tab names the
endpoints that leave files out.

**Labels** are rules evaluated as a change or event is recorded: path
prefix, suffix or substring; kind; computer group; weekday and time window
in a timezone (a window that crosses midnight belongs to the day it
started); or "during an open maintenance window" — the change-window
rule. Every matching label tags the change; a label marked *expected*
classifies it as change that needs no investigation, the way a deployment
mustra ran already does. What a rule cannot see is *who* made the change:
no agent attributes a file write to a process or user, so those criteria
are accepted but never match.

One label is seeded on first run: Windows rewrites a built-in scheduled
task's definition file every time the task runs, which on a quiet domain
controller is around a thousand modified files a week that nobody
configured, so modifications under the Microsoft task tree are marked
expected and the seed is applied to change already recorded. A task added
outside that tree, or added rather than rewritten, stays unexpected.

The Changes tab carries the investigation metrics: unexpected against
expected change over seven days, changes awaiting investigation, mean time
to investigate (each unexpected change has an *acknowledge* action),
unexpected change by endpoint, and monitor coverage.

## Access — management rights, action groups, content sets, approvals

A permission says what somebody may do. These say what they may do it
*to*, what they may do it *with*, and when somebody else has to agree
first. All four default to "everything", so a console that never
configures them behaves exactly as it did before.

**Management rights** are the computer groups a role may act on. A user's
scope is the union of their roles' groups; a role with no groups means the
whole fleet, so one unscoped role keeps a user unscoped. An operation that
names an endpoint outside the scope is refused and the endpoints are
named. A fleet-wide operation that names no endpoints — "patch every
Debian box" — is narrowed instead, and says how many it dropped. Content
that others use (a package, an end-user message, a deployment plan) names
no endpoints, but a change to it runs on theirs, so it is checked against
the endpoints that schedules, unattended playbooks, rollouts and Self
Service already take it to.

**Action groups** are a ceiling on a module rather than on a person:
which endpoints Deploy, Patches, Playbooks, Direct Connect, Enforce or
Reveal may act on at all. An administrator is subject to it too. That is
the point: it is how a domain controller stays out of a module's reach
regardless of who is signed in, and of whether anybody is: scheduled
Enforce passes, automatic patching from threat briefings, Self Service
installs and the steps of a playbook keep to it too.

**Content sets** are named collections of packages, dashboards and saved
queries, attached to roles. A role holding no content set may use
everything; one holding a set may deploy only the packages, open only
the dashboards and see only the saved queries its sets name. A set can
also list sensors. Those are restricted only once one of a role's sets
lists sensors, so a set made for packages does not cut a role off from
inventory; from then on the role may get, filter on, build groups from, live-query
and view on an endpoint's page only the sensors its sets name (custom
sensors included), and a question or group rule touching another is
refused with the sensor's name. The endpoint's identity fields (hostname,
OS, IP, site and the like) belong to no sensor and stay readable.
Dashboards draw on mustra's own tables, not on sensors, and are not
affected, except a panel that asks a saved query: a role can preview or add
only one it could ask in Interact.

**Approvals** park an operation until somebody else decides it. A policy
matches on module, on the computer groups the operation touches, and on
how many endpoints it targets, so "anything that reaches a domain
controller" and "any patch run over fifty machines" are both expressible.
Approving replays the request verbatim under the identity of whoever asked
for it, so targeting, applicability, maintenance windows and the audit
trail are the same code paths and all name the requester rather than the
approver. You cannot approve your own request; two approvers cannot both
run one; a request nobody decides in eight hours expires, because an
approval of yesterday's fleet is not an approval of today's. Only Deploy,
Patches, Playbooks, Evidence, Discover and Apple MDM (`mdm`) can be gated —
those are the operations mustra can park and resume exactly as asked, and gating one it could not replay would
be a way to lose work quietly. A playbook run is one operation: the
Playbooks policies decide about it, and those for Deploy and Patches do not
look at its package and patch steps.

**Server-wide permissions.** Some settings reach past any one endpoint:
which internal hosts the server may contact (`network.allowlists`), where
agents download from and connect to (`agents.trust`), who can sign in
(`identity.manage`), the outside systems mustra holds credentials for
(`integrations.manage`), and restoring a backup made elsewhere
(`backups.restore`). Each is its own permission, needed on top of
`settings.manage`, so a role or API token can be given exactly one. They
are as strong as they sound: whoever controls sign-in can sign in as
anyone a provider vouches for, and a restore replaces every account.
Administrators hold them all. Four things stay with an administrator's own
session, because a permission for them would be administrator by another
name: making someone an administrator or granting the admin role, editing
an administrator's account, the break-glass account, and approval-exempt
tokens.

**API tokens** act with exactly the permissions they were given, bounded
on every use by their creator's current permissions, and never count as
an administrator. A token holding `tokens.manage` may create and change
tokens, never wider than itself and only those it made; each such token
records its parent and works only while every token up that chain is live
and only with permissions the whole chain still holds, so revoking a
leaked token takes everything it made with it. A token marked **MCP only**
works on `/api/mcp` and nowhere else, for an AI client (see
[AI clients over MCP](#ai-clients-over-mcp)).

## Signing in — sessions and two-step sign-in

People sign in through an identity provider (OIDC) or with a local account.
The break-glass account is a local account that always works, even when the
identity provider is down.

A session lasts at most 12 hours and ends after an hour with no request,
the limits NIST SP 800-63B sets for AAL2 (`MUSTRA_SESSION_MAX_AGE` and
`MUSTRA_SESSION_IDLE_TIMEOUT` change them). An open console polls, so the
idle limit mostly ends sessions whose tab was closed; the per-person "Sign
Out After User Inactivity" preference covers an open, unattended tab.

**Two-step sign-in** applies to local accounts. After the password, sign-in
asks for a six-digit code from an authenticator app (TOTP, RFC 6238), or one
of ten single-use recovery codes. A code is accepted once: the newest step
used is recorded, so a code seen over someone's shoulder cannot be replayed.
Five wrong codes end the attempt and the password has to be entered again,
which also counts against the sign-in rate limit. The secret is encrypted
with the credential encryption key, bound to its account, so the feature
needs `MUSTRA_CREDENTIAL_ENCRYPTION_KEY`.

Anyone with a local account sets it up under **Preferences → Two-step
sign-in**, where they can also make new recovery codes or turn it off (both
need a current code). Under **Administration → Break-glass account** an
administrator, or someone with `identity.manage`, can require it for every
local account; an account without it then sets it up at its next sign-in,
before it has a session. Turning it off is refused while it is required.
An administrator with `users.manage` can reset someone's authenticator from
the Users list after confirming who is asking; that also signs them out.

SSO accounts are left to the identity provider's own MFA, and API tokens
are not people: neither sees the section.

## Jump Gate — just-in-time access to an endpoint

Direct Connect already required a permission, already wrote every command
to the log *before* sending it, and already honoured management rights and
the shell action group. Jump Gate adds the other half of privileged
access: a reason, somebody else agreeing, a clock, and a way for a person
who may *not* open sessions to read what happened in them.

A **jump policy** says what reaching an endpoint costs — whether a reason
is required, whether an approval is, and how long a window may be. The
highest-priority enabled policy covering the endpoint wins, and an
endpoint no policy covers costs nothing extra.

A **grant** is one person's time-boxed permission to reach one endpoint.
Asking records the reason, raises a console notification and posts to
Discord or Slack when a webhook is configured. Approving starts the clock
at the moment of the decision rather than of the request: a window that
began while nobody was looking is not just-in-time. A request nobody
answers in seven days expires. An approver may
shorten a window but never extend it past its policy, cannot approve their
own request, and can revoke one — which closes any session using it
immediately rather than waiting for a clock it has just been taken off. A
session refuses its next command the moment its window passes, decided by
the clock rather than by the sweeper that happens to run once a minute.

**Access → Sessions** is the auditor view: every recorded session with
what was run in it, why it existed, and who agreed. Reading a transcript
takes `sessions.audit` *or* `deploy.manage` — the person who reviews what
was run on an endpoint should not need the ability to run things on it —
and opening one is itself audited.

There are no new ports and no agent change: the gate sits entirely in
front of the session object that already existed.

Remote desktop (RDP, VNC, SSH through a provider) and **shadowing** a
Windows session go through the same gate. Shadowing is for the case RDP
gets wrong: Remote Desktop signs the user out, while a shadow attaches to
their own session and Windows asks them to allow it first. Mustra finds the
session, applies the checks, records the connection and hands the operator
the Remote Desktop client command; see
[REMOTE-ACCESS.md](REMOTE-ACCESS.md).

## Assets — attributes and what happens when an endpoint goes quiet

An endpoint that stops answering is **retired**, not deleted. The row and
everything recorded about it stay, `managed` becomes false, and Last Seen
says when it was last true. What a decommissioned machine was running is
exactly the question somebody asks months later, and deleting it threw away
the only record. An endpoint that registers or heartbeats again is restored
automatically, with its history. That is also why one that is online cannot be
retired by hand: its next heartbeat would undo it. A computer group can target the retired
with `managed equals false`. A separate purge, off by default, is the only
thing that removes inventory, and it counts from when something was
retired rather than from when it went quiet. The certificates of an endpoint
retired by hand, or quiet for more than 30 days, are no longer listed,
announced as expiring or renewed; they come back with the endpoint. The same
goes for its vulnerabilities, its risk and health scores and its compliance and
Enforce results, and a deployment
to everybody or to a group leaves it out. Name it in a deployment of a
published version to have the job wait for its return.

Removing or purging an endpoint changes nothing on the machine. One that was
quarantined stays isolated, and its quarantine is there to release when the
agent registers again.

**Attributes** are what an operator knows that no sensor reports: owner,
cost centre, location, whether a machine may be rebooted during the day.
Each is text, a number, a date, a boolean or a select list, and each
becomes two things at once — a targeting key (`attr.owner` in a
computer-group rule) and an export column (`attr_owner`), so a report or
dashboard panel can be grouped by one. Values are checked against their
kind, so a number stays a number. An attribute's name cannot change once
created: every group targeting it would break silently. Define them under
Client Management → Assets; set them per machine on the endpoint's
Attributes tab.

## Reveal rule sets and pattern groups

A **rule set** is a compliance regime as an operator works in it: a few
rules aimed at a few computer groups, enabled or disabled as one thing.
Saving one writes its targeting and its enabled state onto the rules it
names, so the Rules tab never disagrees with it and there is still one
answer to where a rule runs. Deleting a set disables the rules it turned
on, because a scan nobody remembers asking for is worse than no scan.

**Pattern groups** require two to five of a rule's patterns to match near
each other in the same file before it reports anything. A sixteen-digit
number is a coincidence; a sixteen-digit number a hundred characters from
an expiry date is a card. Distance is counted in characters, from the end of
the first match to the start of the last, so order does not matter, and only
matches their validator confirmed count. A rule with no groups reports every
pattern on its own. An agent before 1.11.0 would ignore groups and report too
much, so it is not sent the rule and its scan reads *not supported*. **Pattern
pairs**, which groups replaced, still work in rules that have them: they count
unconfirmed matches too, and any agent understands them.

mustra does not build an on-endpoint file index. Each scan walks the files
it is pointed at, which is slower on a rescan than an indexed model
and costs nothing on every endpoint in between.

## Dashboards and custom alerts

**Dashboards** are panels over the same sources Reports and Connect read:
a saved query, or a module's export (endpoints, missing patches,
compliance results, Enforce standing, vulnerabilities, deployments,
playbook runs). A panel is drawn as a number, a donut, bars, a stacked
bar with a second grouping, an area over time, a table, or text with
console links, and carries a filter, an optional computer-group
restriction, and a highlight threshold (conditional formatting). The
editor previews any panel before it is saved; every chart has a rows view
one click away. A dashboard is shared unless kept private; anyone can
clone one, and its author or an administrator edits it.

Every panel is sampled every 15 minutes into `panel_samples`; area panels
and the 24 hour / 7 / 30 / 90 day timeframes are drawn from those samples
rather than recomputed. Two starter dashboards, *Fleet overview* and
*Security posture*, are seeded on a fresh install and are ordinary
dashboards afterwards.

**Home** opens with one dashboard at full size and a *Dashboard List* of
up to five micro-chart cards; clicking a card swaps it into the full slot.
The row above filters by computer group and timeframe or shows only
highlighted panels. Which dashboards Home shows is a per-user preference
set from any dashboard's *Show on Home* and *Add to Home list*.

**Custom alerts** (Dashboards → Alerts) are thresholds on a panel: its
count, or one slice's count or share, with a severity. While one holds it
is a Guide notification linking to the dashboard; when it stops holding it
clears itself, like every other Guide item. Alerts are evaluated with the
Guide every two minutes and on demand. Because they write into everyone's
tray, managing them takes `settings.manage`.

## Reports — a page for somebody who isn't here

Everything in mustra is already exportable, which is not the same thing. An
export is a stream of rows for a machine; a report is a page for a person —
sections with titles, counts rolled up, and the date it was true on it.

A **section** picks a source, optionally filters it, and is either a table or
a roll-up:

```
Fleet by platform            endpoints    count by: platform
Endpoints missing patches    patches      count by: hostname
Compliance failures          compliance   where state contains "fail", 20 rows
Settings mustra gave up on   enforce      where state contains "failing"
```

`count by` is most of what makes a report a report: "24 Debian, 12 Windows"
instead of thirty-six rows. A blank value gets its own `(not set)` bucket
rather than being folded away — "how many endpoints have no site" is a real
question and usually an unwelcome answer. Filters are deliberately small: one
column, one substring, `!` to exclude. Anything more expressive belongs in a
saved query, which is a real query language and already exists — and
`question` is one of the sources.

Sources are Connect's, reused whole, with the incremental cursor deliberately
blank: an export sends what's new since last time, and a report doing that
would describe the week as empty because nothing changed since Tuesday.
Nothing wakes an endpoint to build a report — the patches section reads the
cached sensor, like everything else.

**Renderings are kept, not regenerated.** The point of a monthly report is
being able to say what the fleet looked like on the first; re-running today's
query against today's data answers a different question. The last 30 of each
are retained and older ones pruned — a shelf, not an archive.

Connect has one destination that is not a file of rows: **ServiceNow CMDB**
turns managed endpoints into configuration items through ServiceNow's
Identification and Reconciliation API, on the enabled ServiceNow
integration's instance and account. mustra sends what it knows, with the
agent ID as the item's native key, and ServiceNow's own rules decide which
item that is and whose value wins; nothing is written to CMDB tables
directly and nothing is deleted. Endpoints that share a name are held back
unless exactly one of them is online, because ServiceNow falls back to the
name and would merge them. ServiceNow answers success for items it refused,
so the answer is read item by item and a refusal makes the run fail with the
reason.

Delivery reuses Connect's destinations, with one difference that matters: a
**file** destination gets the full standalone HTML document (styles inlined,
so it stays readable when it's forwarded on), an **email** gets that document
and the digest as its plain-text part, while a **webhook** gets the text
digest. Write files to `/var/lib/mustra/output/` — that path is a volume
that survives a redeploy, and anywhere else lives inside the server container
and is lost the next time it's rebuilt. A Discord channel is not a place to paste eight hundred lines of
HTML, and the digest — section names, row counts, the top few buckets of each
roll-up — is what somebody reads on a phone anyway.

A section that can't be built says so *in the document* rather than being
dropped, because a report that looks complete and isn't is the one thing a
report must never be.

## Playbooks — several things in order

Everything else in mustra is one action against many endpoints. A playbook is
several actions against each endpoint, in order, deciding at each step whether
the next one still makes sense:

```
1. Notify        "Updates are being installed"        always,  carry on if it fails
2. Patch         apply pending patches                always,  stop here if it fails
3. Check         is a reboot pending?                 if 2 succeeded
4. Package       Reboot                               if 3 succeeded (i.e. one is pending)
5. Wait          30s, then until it checks in again   if 4 succeeded
6. Check         verify the reboot cleared            if 5 succeeded
```

Nothing new reaches the endpoint — every step is something mustra could
already do. What a playbook adds is the patience to wait for a patch to
*actually finish* before deciding whether to reboot. `apply_patches`
acknowledges in milliseconds and reports what really happened minutes or
hours later, so "patch then verify" by hand means a person watching a page;
here the server does the waiting.

**One run at a time.** A schedule and a person can both start the same
playbook, and two passes at once would mean the same endpoint getting the
same reboot step twice, concurrently — so the second is refused. Two
*different* playbooks running together is fine, and usually the point.

**Each endpoint walks the steps on its own.** A run is not a fleet-wide state
machine: machine seven can be waiting to come back from a reboot while
machine three has already finished. Otherwise the slowest endpoint sets the
pace and one bad endpoint stops the other thirty-eight. Five endpoints walk
at a time — deliberately low, because a step can be "reboot", and rebooting
the fleet in parallel is not orchestration, it's an outage.

Seven step kinds: **patch** (apply and wait for the real outcome),
**package** (any software or action package, with parameters), **check** (a
gate, using the same rule dialect Comply and Enforce use), **wait**,
**enforce** (run one Enforce policy against this endpoint), **notify**, and
**approval** (stop until a second person says yes).

Three details that decide whether it behaves sensibly at 3am:

- **"Wait until it checks in again" looks for the restart itself**: a new
  boot time, or the endpoint going offline and coming back. A restart is
  asked for with a delay, and until then the endpoint checks in as always, so
  a fresh heartbeat alone would send the playbook on to verify the old state
  and call it done. An endpoint that keeps checking in for three minutes
  without restarting is taken to have had no restart to do, and the step
  says that no restart was seen.
- **A check that can't be evaluated fails the gate**, rather than passing it.
  A gate that opens because nobody could read it is worse than one that stays
  shut — the same reason `unknown` exists in Comply.
- **A package with no command for an endpoint's platform makes that step
  skipped, not failed**, so a mixed-platform playbook doesn't halt on its
  first step. So does an endpoint outside the package's computer groups,
  whether the package is a plain command or a published version.
- **A patch step is a patch job like any other.** The patch and block lists
  covering the endpoint choose what it installs, and when they permit nothing
  the step is skipped. Outside the endpoint's maintenance window the job waits
  for it; when the step's timeout ends first the step fails and the job goes
  on by itself. An endpoint that already has a patch job open fails the step.
- **A package step waits for the maintenance window too.** When the step's
  timeout ends first the step fails. A package that is a plain command is then
  not run; the deployment of a published one goes on by itself.
- **A step set to "carry on anyway" doesn't fail the endpoint.** It's a red
  cell in the grid, because the step really did fail — but the author has
  declared it survivable, and a run status that ignores that declaration
  makes the setting meaningless. It matters most for gates: "is a reboot
  pending?" is *supposed* to fail on most machines, and counting it would
  paint every run red forever.

Skipped steps are recorded with the reason, never left absent: "why did
nobody get the reboot" is answered by a row saying the check before it
failed, and not at all by a gap in the table. A run shows as a live grid of
endpoints × steps while it's going, and appears in Deployments alongside
patch and software jobs, because it is one.

The editor also draws the steps as a **flow**, with the conditions on the
edges. It is a picture of the form above it, not a second place to author
them — a drag-and-drop canvas would be a second editor for the same nine
fields, and the thing a list of steps actually hides is the branching, which
is what the picture shows.

#### An approval step

A playbook can stop and wait for somebody else. **One decision per step, not
per endpoint** — asking forty people to approve the same change forty times
is not a gate, it's a denial of service. Every endpoint that reaches the step
joins the same pending decision, and one that reaches it after the decision
follows it. A playbook with two approval steps asks for two decisions.

The parked run lives in the database, not in a goroutine. An approval that
arrives tomorrow, or after a restart, resumes each endpoint from exactly the
step it stopped at — using the steps the run **froze when it started**, not
whatever the playbook says now, because what was approved is what should run.
A rejected or expired gate stops those endpoints and records every remaining
step as skipped with the reason.

Any other step that a server restart cuts short is recorded as **interrupted**
and the run is closed: the step may have done its work, and a restart or an
install must not happen twice.

Deciding needs **`approvals.decide`**, never `deploy.manage`, and the person
who started the run cannot approve it. An approval whose only requirement is
being allowed to do the thing yourself is not an approval.

#### What starts a playbook

A schedule, a person, a **Guide event**, an **outside system posting to a
URL**, or a **detection finding** on an endpoint. Playbooks → Triggers.

An event trigger matches on source, severity and a substring of the title;
every field left empty means *any*, so a trigger with nothing set fires on
everything — which the page says out loud rather than letting you arrive at
it by leaving boxes blank.

Two guards are not optional, because a trigger is the fleet being acted on by
something that is not a person:

- **A Guide item raised by Playbooks never fires a trigger.** A playbook that
  raises a notification that starts a playbook is a loop that runs until
  somebody notices, and the fleet is what it runs on in the meantime.
- **Every trigger has a cooldown**, floored at 60 seconds. A vulnerability
  feed refresh raises hundreds of Guide items in the same second; without a
  cooldown that is hundreds of attempts to launch the same playbook. It is
  claimed with a single conditional `UPDATE`, so two events in the same
  millisecond cannot both pass a read-then-write check.

A webhook trigger's token is the entire credential: generated server-side,
shown once at creation, never returned again. Every answer that is not "it
fired" is byte-for-byte identical — `200 {"accepted": false}` — so a token
that does not exist cannot be told apart from a real one inside its cooldown.
A guesser who can tell those apart has just been told the token is right.

A **finding trigger** answers a new signal, indicator, YARA or Sigma finding
by running the playbook on the endpoint the finding names. It is the only
unattended way to run a quarantine step, so its limits are not optional:

- It is saved off unless told otherwise, and acts only on the finding's
  endpoint, and only if the playbook targets that endpoint anyway.
- One finding is acted on once, and the cooldown is per playbook and endpoint.
  What happened before the trigger was last saved starts nothing.
- It may act on so many endpoints an hour (5 by default, never over 100). One
  more turns it **off** until a person turns it on again, with a Guide item: a
  rule that suddenly matches everywhere is more likely wrong than right.
- It runs with the rights both authors (of the trigger and of the playbook)
  hold at that moment. Approval policies park it as the trigger author's own
  request, and neither author may decide an approval step inside the run.

#### The remediation gallery

Playbooks → Remediations is a set of fixes for problems every fleet has:
free disk space, reset the Windows Update components, repair the WMI
repository, flush DNS, restart a named service, clear the print spooler,
renew the DHCP lease, rebuild the search index, recover an interrupted
dpkg, fix time synchronisation. They are maintained in mustra's source,
one directory each under `internal/server/remediations`, and reviewed like
any other code that runs as administrator on endpoints. Each says, per
platform, exactly what it changes and how risky that is, and shows the
script it runs. Deleting is limited to temp files and caches; anything
more drastic is renamed rather than removed (the Windows Update store),
refused (a disabled spooler or service, the agent's own service) or left
to a person (resetting WMI, breaking a dpkg lock).

**A fix is not a second way of running things.** Importing one creates an
ordinary action package with a published version and a one-step playbook
that runs it, so approvals, management rights, content sets, the audit
trail and the per-endpoint outcome are the same as for a package and
playbook somebody wrote. **Run** makes or refreshes just the package and
opens the deploy window on it, where targets and inputs are chosen; the
package is marked to need named endpoints or groups, so one click cannot
mean the whole fleet. Both need `deploy.manage`, as any operator-chosen
code on endpoints does. A required input (the service to restart) has to
be given at import, because a playbook runs without asking.

Importing is idempotent. The server remembers which gallery version each
fix was imported at and what it became; importing again creates only what
was deleted since, and when a release ships a newer version the card
offers **Update**, which publishes it to the existing package. The
playbook follows the package's latest version, so it runs the update from
then on, while schedules pinned to the old version keep it.

## Enforce — holding a setting in place

Comply tells you the firewall is off. Enforce turns it back on, on a timer,
with nobody watching — which makes it the sharpest thing in here, and most of
its design is about that.

A **policy** targets a computer group and a platform, and contains
**settings**. A setting is two halves:

```
Name:      Host firewall is active
Rules:     c:systemctl is-active ufw -> r:^active
Fix (Linux):   systemctl enable --now ufw
Fix (Windows): Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
```

The rules are the same dialect Comply uses, deliberately: that engine already
reads files, commands, processes and the Windows registry, and a second way
to say "the firewall is on" would be two dialects to learn and two to get
wrong. Leave a platform's fix blank and the setting reports drift there
rather than pretending it was handled.

Four rules make this safe enough to leave running:

- **Report mode is the default.** A new policy checks and records and changes
  nothing until somebody deliberately switches it to enforce. There is also a
  **Dry run** button, which forces one pass into report mode whatever the
  policy says — the way to find out what an enforcing policy *would* do.
- **The endpoint re-checks after fixing.** A remediation exiting zero says
  the command ran, not that the setting took: `systemctl enable ufw` succeeds
  on a machine where ufw isn't installed. Only the second check decides
  whether the state is `remediated` or `failed`. A console that is green
  while the fleet is wrong is worse than one that is visibly red, because
  nobody goes looking.
- **It gives up.** A fix that fails three times in a row on one endpoint
  stops being sent there, and the state becomes `given up`. Without that, a
  broken command runs every thirty minutes on every affected machine forever
  — an engine that generates load in exact proportion to how wrong it is.
  Editing the policy's settings clears the counters, as does **Reset
  history**, so fixing the command is enough to make it try again.
- **Every remediation is audited.** `enforce.remediate`, with the policy, the
  setting, the endpoint and the outcome. This is the answer to "what touched
  my server at 3am", and it's the reason enforcement is tolerable at all.

States are `compliant`, `drifted`, `remediated`, `failed`, `given up` and
`unknown` — because "it was wrong and I fixed it" and "it was wrong and I
couldn't" are the two answers anybody actually wants, and both are invisible
in a boolean. `unknown` is never remediated: acting on an answer you don't
have is how enforcement breaks machines. A file, folder or registry key the agent
may not read is `unknown` too, not absent.

Deleting a computer group does **not** widen a policy to the whole fleet.
Anything targeted at it is disabled in the same transaction and marked as
having lost its targeting, so it targets *nothing* until somebody chooses
again — and the console says so rather than showing it as "Every endpoint".
Silently going from "the twelve servers" to "all thirty-nine" because
somebody tidied up a group is exactly the surprise this must never spring.
(It sprang it once: the schema said this was handled and the code didn't
implement it. A deleted group widened a policy from 1 endpoint to 37 in
testing, which is how it was found.)

#### From a hardening check

A benchmark check already says what must be true, in the dialect Enforce runs,
so Comply can turn one into a setting (**create Enforce setting** on a check,
or on several at once). The setting's test is the check's rules, copied
verbatim with its condition, named after the check, and it keeps the benchmark
and check ID. Rewriting the rules would make the setting and the check
disagree about the same machine. The translation adds a warning, not a
rewrite. It names each rule the endpoint engine cannot read on that platform:
a registry rule outside Windows, a matcher it does not speak, a regular
expression Go cannot compile. Those rules are kept, because dropping one would
check less than the benchmark does and pass where it fails. Where they decide,
the setting reports `unknown` and never compliant. Such a setting also takes
no fix, because the re-check that decides `remediated` cannot read them.

The fix is the operator's. A benchmark's remediation is prose for a person,
and turning it into a command that runs as root on every targeted machine is
not something to guess at. It is offered only as `#` comment lines, and a fix
made only of comments counts as no fix: it is not sent, so it can neither run
nor burn an attempt. The settings land in report mode: in a new policy, or in
an existing custom policy that is still in report mode. Asking again for a
check that already has a setting links to that setting rather than copying
it. The exception is adding the check to a different chosen policy, which is
how to hold it in a second scope on purpose. Creating these takes
`deploy.manage`, the same as writing a setting by hand. The same translation
is behind `POST /api/enforce/from-checks`, for anything scripted.

#### Promoting a policy ring by ring

Switching report to enforce for a whole target in one save is the single most
consequential click in the module, so a report-mode policy can instead be **promoted in
rings** through a rollout plan (see Rings above). While the promotion is open the policy
stays in report mode, and each pass, scheduled, run by hand or from a playbook step,
enforces only on the endpoints of the rings promoted so far. A ring passes on the results
recorded since it was promoted. When the last one passes, the policy switches to enforce
for everything it targets, including any endpoint no ring took. A halted promotion keeps
its promoted rings enforcing and adds none. An aborted one, or a policy deleted mid-way,
puts every endpoint back to report. A policy switched to enforce by hand, disabled or
orphaned by a deleted group ends or halts the promotion with that reason.

#### Typed policies, posture, and recovery keys

Several policy types come with their own editor — **Windows Firewall**,
**BitLocker**, **Microsoft Defender**, **AppLocker**, **Linux Firewall**,
**Windows accounts and audit**, **Windows Update** and **Browser extensions** —
because the settings that matter are the same on every machine of a kind and nobody should have to type `Get-NetFirewallProfile` into a
rule box. Each form
compiles into ordinary settings (the editor shows them, read-only), so the
engine above is the only engine: report mode, dry run, the give-up counter
and the audit trail apply unchanged. A BitLocker policy treats *encrypting*
as protected and keeps a separate report-only setting drifted until the
volume is fully encrypted, so a machine that is busy is neither a failure
that burns attempts nor a success claimed early.

A **Linux Firewall** policy holds the host firewall active and enabled at
boot, a default inbound policy — *drop* (discard silently) or *deny*
(refuse with a TCP reset or ICMP error; ufw calls these "deny" and
"reject") — and the inbound services to allow, each a protocol, a port or
range and optionally a source address or CIDR. One policy covers a mixed
fleet: every check and fix carries code for firewalld, ufw and plain
nftables, and the endpoint uses whichever firewall is running (or, if none
is, whichever is installed: firewalld, then ufw, then nftables) unless the
policy names one. A host with none of them, or one whose configuration
can't be read, reports `unknown` — those checks are `u:` rules, a command
that can say it doesn't know — so it is never remediated. Agents older than
`u:` see the whole policy as unknown, the same safe answer.

It is careful about the way back in. SSH stays allowed unless the policy
turns that off (the editor warns when it is). Replies to connections the
endpoint opened are always allowed, so the agent's outbound connection to
the server — and an SSH session already open — survive, and outbound
traffic is never touched. Before a fix can bring a firewall up or tighten
its default it adds SSH, and activation puts every allowed service in place
first. On firewalld it holds the default zone, or every zone in use if you
choose that; the zones Docker, libvirt and Podman use for their own networks
are left alone. On firewalld and ufw the policy adds what it lists and removes
nothing, unless you choose to allow only what it lists: then it first adds
that and next removes every other inbound allowance, and names them in report
mode. Rules that refuse something, routed traffic and DHCPv6 stay; changing firewalld's zone target takes a `--reload`,
which keeps established connections. On nftables it owns one table,
`inet mustra`, written to `/etc/nftables.d/mustra.nft`, checked with
`nft -c` before it replaces the old one, loaded atomically and included from
the nftables service's main file; the service is enabled for boot but not
restarted, because restarting it would flush every other table on the host.
Choose nftables only where nothing else manages the firewall: its table
drops whatever it doesn't allow, whatever another table says.

A **Windows accounts and audit** policy holds password and lockout rules for
local accounts and the advanced audit subcategories, on machines no Group
Policy reaches. It reads what `secedit` and `auditpol` export, which is the
same in every display language, and passes a value stricter than the one
asked for. A number left blank is not checked. A fix writes only the values
that failed. On a domain member the domain's Group Policy still wins; a
domain controller reads `unknown` and is never changed, because there these
are the domain's own rules.

A **Windows Update** policy is for machines where Windows installs updates by
itself, next to mustra's patch jobs: a patch list's Windows hold and driver
choice bind only mustra's own runs. It holds Windows Update at a Windows
version (`TargetReleaseVersion`), which also takes older machines up to that
version, and leaves drivers out (`ExcludeWUDriversInQualityUpdate`). Windows
10 is held at 22H2, its last release, when the version is a later one.
Windows Home follows neither setting and Windows Server has no feature updates
to hold, so they read `unknown`. Group Policy or an MDM that sets the same
values puts its own back. Deleting the policy leaves the values; *must not be
held* and *include* remove them.

A **Browser extensions** policy, one for Windows and one for Linux, adds
extensions to the browsers' `ExtensionInstallForcelist`, which installs them
for everyone and keeps users from removing them. It leaves other entries
alone. On Linux browsers do not join lists from two files, so where another
file already sets the list the endpoint reads `unknown` and is not changed.
Deleting the policy, or taking an extension out of it, does not uninstall
anything. macOS browsers accept the list only from an MDM profile, so there
is no policy type for it.

An **Ansible playbook** policy holds a Linux endpoint to a playbook you
paste in, with optional extra variables. It is the one typed policy that
does not compile into rules and commands, because a playbook already is the
check and the fix: the endpoint writes it to a private temporary directory
and runs `ansible-playbook -c local -i localhost, --check` against itself
each pass. Nothing would change is `compliant`; tasks that would change are
`drifted`, and the result lists them (with their diffs, if the policy asks
for diffs — those can show file contents to everyone who reads results).
Only in enforce mode is the playbook run for real, followed by another
check, so the give-up counter and the audit trail work as for any other
fix. A task that fails in check mode, a playbook that does not parse, a play
that matches nothing, a non-Linux endpoint or one without `ansible-playbook`
installed is `unknown`, and is never run. Results are read from a JSON
callback the agent ships, not scraped from text. The server refuses a
playbook that is not YAML, has plays for hosts other than `localhost` or
`all`, or imports other playbooks. Collections it uses must already be on
the endpoint. Saving one needs `deploy.manage`, as for every policy. Agents
older than the release that added it report such a policy `unknown`.

Roles, templates and other files can go with the playbook: one archive per
policy (.zip or .tar.gz, at most 4 MiB, no links), stored on the server by
its checksum. An endpoint downloads it with a short-lived token, checks the
checksum, keeps a copy for later passes, and unpacks it next to the playbook
for each run. For values encrypted with **Ansible Vault**, whether whole
files or single variables, a policy names a stored credential of the type
*Ansible Vault password*. No other type is accepted, so a policy cannot be
used to send another stored secret to an endpoint. The password is sent with
each run to the endpoints the policy targets, lies in the run's private
directory while it lasts, and is removed from what the endpoint reports.
Values a task decrypts are not: mark such tasks `no_log: true`. Agents before
1.12.0 are not sent a policy that has either, and show as `unknown`.

Each result also carries its tasks as rows (would change, changed, failed),
at most 200 per endpoint. The Standing tab counts them across the endpoints
shown, so that one wrong task on forty endpoints reads as one problem, and
narrows the list to the endpoints of a task.

The **security posture** sensor reports firewall, disk encryption,
antimalware and application control on every platform — LUKS and FileVault
included — whether or not a policy holds them. It feeds **Enforce →
Coverage** (fleet percentages, per endpoint), the `security_posture.*` fields
for computer groups, and a tab on each endpoint.

On Windows the same sensor carries **BitLocker recovery passwords**. The
server encrypts them with the credential encryption key and strips them
before the snapshot is stored, so the sensor cache never holds one. Reading
a password needs `enforce.recovery_keys`, a permission of its own, and every
read is an audit event (`bitlocker.key_view`) naming who, which machine and
which key. With no credential encryption key configured the passwords are
discarded, loudly. There is no self-service recovery portal: a user who is
locked out asks an operator, which is the trade this fleet wants.

## Client Management — status, health, profiles

The fleet's own agents are a managed thing, not a script somebody runs.
**Client Status** is every client's registration and connectivity — agent
id, addresses, version, when it registered, when it last spoke, the profile
that governs it and the settings it is actually running — exportable as CSV
or JSON, with actions on a selection. **Client Health** is the agent's own
operation as named checks: offline, behind the served version, facts stale,
a core sensor missing or stale, patch scan stale; plus settings drift, all
filterable by computer group.

A **client configuration profile** pushes settings to the agents in a
group: sensor interval, log level, and a random delay that spreads a
thousand agents sharing one interval across it rather than into the same
second. Where profiles overlap the highest priority wins. A profile is a
standing state, not a one-off push: it is re-applied every five minutes,
and every facts message carries the settings the agent runs with, so drift
is measured rather than assumed. Each profile names an **upgrade ring**;
Client Health upgrades the fleet ring by ring, and ring 0 is the deferral
ring a roll never reaches unless you say so.

A profile can also turn **container update checks** off, and set the
**software component scan's** folders, exclusions and interval. These decide
what the agent contacts and reads, so here the host's administrator has the
last word, where the sensor interval, log level and delay of a profile
replace the agent's flags:

- A flag on the host wins: `--no-container-update-checks`, `--sbom-roots` and
  `--sbom-interval` (or their environment variables). The server cannot turn
  on what was turned off there, and Client Status says what the host set.
- Exclusions add up. A folder the host leaves out with `--sbom-exclude` stays
  out even when a profile names it as a folder to scan.
- A blank field leaves the endpoint as it is, including what an earlier
  profile set. **on**, and `default` as the only path, undo an earlier
  profile.

The server and the agent both check these settings. An agent too old to know
them keeps its own and is shown as needing a newer one.

## Exploitability, levels, and remediation

Findings come from the packages each Linux endpoint reports: Debian,
Ubuntu, Alpine, Red Hat Enterprise Linux, Rocky, AlmaLinux, SUSE, openSUSE,
Amazon Linux 2023, Oracle Linux, Fedora and Wolfi. Their distributions file security advisories by **source
package** (`openssl`, not `libssl3t64`; `glibc`, not `libc6`), so the scan
looks each package up by the source package and version it was built from,
and records the finding against every installed package built from it,
under the name its package manager uses, which is what a remediation then
patches. A host's count is of vulnerabilities, not of packages: one
openssl advisory is one finding however many openssl packages are
installed. Alpine and Ubuntu advisories are looked up for the host's own
release (`Alpine:v3.22`, `Ubuntu:25.10`), taken from its version, so an
advisory fixed in that release does not count because another release is
still affected. An Ubuntu endpoint's findings are graded by **Ubuntu's
own priority** for each advisory rather than by CVSS: CVSS rates a flaw in
the abstract, Ubuntu's priority how it bears on Ubuntu as shipped. A
*negligible* one is set aside as not actionable, as Debian's tracker
verdicts set findings aside on Debian endpoints; an advisory without a
priority keeps its CVSS grade. Packages built from the kernel's source that are not a
kernel (headers, `linux-libc-dev`, `bpftool`) are not matched against the
kernel's advisories, which concern the running kernel; the kernel image
itself is. Debian and Ubuntu build the signed one from a source of its own
(`linux-signed-amd64`), so it is looked up as what was signed, and Debian's
under the endpoint's release: all releases together have some 19,000 for any
kernel. Of several installed kernels the running one counts, and the newest
when that one is not among them.

The rpm distributions differ in how they file: Red Hat and AlmaLinux by the
installed package, SUSE by its source, Rocky by either, Amazon and Oracle only in
their own repositories, and Fedora, EPEL included, in its update system. Versions are compared as rpm does, epoch first (agents before
1.13.0 do not report it, so their packages are not matched), and only within a
package's own module stream: nodejs 18 does not need the fix for nodejs 20. Red
Hat's main advisories also match a package that extended support has fixed
under a lower version; those findings are set aside, naming the advisory.
Of several installed kernels the running one counts, and Oracle's own kernel is
only compared with fixes for the same upstream version, since several lines of it
are maintained side by side. SUSE's advisories carry no
severity here, so the worst of the CVEs they fix gives it. A package another
vendor built is not matched, because the distribution's advisories are not about
it; the endpoint or image names it. Packages from EPEL are matched with Fedora's
advisories for EPEL.

**Not matched is not clean.** Each release in use is first asked about packages
so old that every covered release has advisories for them. If there are none,
the release is not covered, and its endpoints and images say so with the
reason, instead of reading as free of vulnerabilities. CentOS Stream is one of
them: it publishes no advisories, and Red Hat's fixed versions say nothing
reliable about Stream's builds. The same goes for advisories that could not be
fetched. What was fetched last is kept, across restarts too, and when it is more
than a week old the endpoints that need it say so.

**OS end of life.** A release its vendor no longer supports shows as
hundreds of findings that will never be fixed for it (Ubuntu marks them
"ignored: end of life"): a patching backlog in appearance, an OS upgrade in
fact. Support dates for Ubuntu, Debian, Alpine, Rocky, AlmaLinux,
Amazon Linux, openSUSE Leap, Fedora and macOS come from
endoflife.date, refreshed daily and kept across restarts; the end is the
end of security support, so a Debian release past its regular support but
covered by Debian LTS is not flagged. Risk → Levels shows each endpoint's
release, and one past its end carries **OS end of life** with the date and
what it means; the Guide raises those endpoints, and those whose support
ends within 90 days. The **Upgrade OS release** action
([docs/examples/actions](examples/actions)) moves an Ubuntu, Debian or
Alpine endpoint to its next release.

A vulnerability list is a backlog; the useful question is which of them
somebody is actually using. Two public feeds answer it: **CISA's Known
Exploited Vulnerabilities** catalogue, downloaded every six hours, and
**EPSS**, FIRST's per-CVE probability of exploitation in the next thirty
days, downloaded daily (FIRST publishes it once a day). Every
finding is joined to them through the CVE aliases OSV publishes, so the
Vulnerabilities table carries a KEV badge (with ransomware use where CISA
records it) and an EPSS figure, and **Exploitability** lists just the
findings that are in KEV or score one percent or more — with CISA's name for
the flaw, the due date, the affected endpoints and the fix. A KEV entry on
the fleet is a Guide item, critical when it is used in ransomware.

**Levels** states one vulnerability level per endpoint the way Comply
defines it, freshness included: the worst actionable severity from a scan
under thirty days old; *no vulnerabilities* for a clean fresh scan; *not
scored* when findings have no severity; *not scanned* for anything older,
never scanned, or on a platform or release no source covers, with the
reason. A level from a stale scan is a guess
wearing a label, so it is not stated.

**Remediation** groups findings by the package that fixes them: the
published fixed versions, which endpoints already have a pending patch for
that package, the catalog package of the same name, and a button that
deploys pending patches to exactly those endpoints — through the same path
as every other patch deployment, so patch lists and maintenance windows
apply.

## The recorder and Signals — what it did, and rules over it

Process and file events say what ran and what changed. The **recorder**
adds what it did: **network connections** (every platform, a diff of the
connection table every five seconds), **logons** (the journal on Linux, or
the text log where there is none, the Security log on Windows, `last` on
macOS), **registry changes** to the persistence keys on Windows, and **DNS resolutions** from the Windows client
cache — with Sysmon's events taken as well wherever Sysmon is installed. On
Windows the Security and Sysmon logs are followed by event log
subscription, so each event arrives as it is written, and the DNS cache is
read in-process every fifteen seconds; nothing starts a process. A lookup
is one event, its answer listing the CNAMEs it passed through and its
addresses. The
same three bounds apply as to the other feeds: identical events collapse
inside a flush, a batch is capped, and what was dropped is counted and
shown. Each batch names the mechanism per kind, and the console repeats it,
because "no DNS events" from a Linux box means the agent cannot see them,
not that there were none.

Windows event logs, Linux auditd and the Linux system log hold more, but far too much to collect,
some of it private. When an enabled Sigma rule is about one of them, the
rule itself goes to the endpoints of that system: each opens only the logs
the rules name, for the event IDs they can match, evaluates the rules there
and sends the events that match one. The server evaluates them once more,
since it knows which rules are enabled now and keeps the counts, which can
span endpoints. Endpoints report which rule set they run and the logs they
could not open.

A **signal** is a rule over those events:

```
process.name contains 'powershell' AND process.command_line contains '-enc'
registry.key contains '\CurrentVersion\Run' AND registry.op != 'delete'
network.direction equals 'connect' AND network.remote_port in [4444, 1337]
logon.outcome equals 'failure' AND logon.reason contains 'no such user'
```

AND, OR, NOT and parentheses; contains, starts with, ends with, equals,
matches (a regular expression), in, and numeric comparisons; strings compare
without case. A rule is checked when saved — a property that does not exist
is refused rather than matching nothing forever — and can be tested against
the last thousand events of each kind before it is enabled. It is then
evaluated on every event as it arrives, from all six objects, on the same
path the indicator match uses. A **finding** is one signal on one endpoint
with a count, and the first hit raises a Guide notification. Nothing fires
that nobody wrote: the thirteen examples are offered, not seeded.

## Live response — one endpoint, mid-incident

Everything above is fleet-shaped: ask thirty-nine machines a question, deploy
to a hundred. Live response is the opposite shape — one machine, right now,
because something on it is wrong.

Open an endpoint and the **Processes** tab is a tree rather than a list. That
is the whole point: a row saying `powershell.exe` tells you nothing, while

```
winword.exe
  └─ cmd.exe
       └─ powershell.exe  -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA…
```

tells you exactly what happened and to whom. The agent reports each process's
parent PID and (truncated) command line for this reason. Filter it and the
matches keep their ancestors, so you never see a hit without its lineage.

The tab opens on the cached snapshot like every other sensor view, and
**Refresh live** asks that one endpoint right now. During an incident the
difference is the whole point: a process that started four minutes ago isn't
in the cache yet, and it's exactly the one you came to find. (It uses the
same fixed query kind Interact does — nothing arbitrary runs on the
endpoint.)

**Kill** ends a process. Two things about it are deliberate:

- **The PID-reuse guard.** A PID is only meaningful at the instant it was
  observed. Between the collection that showed something suspicious and the
  click, that number may have been recycled onto something unrelated —
  possibly something holding the machine up. So the console sends the *name*
  it saw alongside the PID, and the agent refuses if they no longer agree:
  `pid 4812 is now "sqlservr.exe", not "powershell.exe" — the pid was reused,
  so nothing was killed`. The agent also refuses PID 1 and itself.
- **It is a deployment.** A kill records a run and an action exactly like a
  patch job, and is written to the audit log *before* it is sent — "who
  stopped that, and when" is precisely the question asked afterwards, and
  answering it from a different place with a different shape is how one audit
  trail becomes several partial ones. It needs `deploy.manage`; without it
  the tab is read-only.

Right after a kill the agent republishes the processes sensor, so the tab
redraws showing the process actually gone rather than the stale snapshot it
was just in.

What this is *not* is real-time detection. Nothing on the endpoint watches
the kernel, so mustra still learns about a process at the next collection,
not the moment it starts.

### Evidence, and its chain of custody

Killing the process destroys what it had in memory, so **Respond → Collect
evidence** comes first: files, a directory, the process's memory, or a fixed
triage bundle per OS. Five decisions shape it:

- **It needs its own permission.** `threats.collect`, not `deploy.manage`:
  evidence is the endpoint's contents, secrets included, and being allowed to
  deploy to a machine is not being allowed to take its memory home. Requests
  go through the same gate as every endpoint action, under their own
  **evidence** module, so an action group can fence it and an approval policy
  can make it wait for a second person.
- **The bytes are hashed twice.** The agent stages the artifact in its data
  directory, hashes it, and uploads it in chunks over the bus
  (`beacon.evidence.<agent id>`, request/reply, enrolled agents only, with a
  per-collection token from the command). The server answers each chunk with
  the offset it holds, which is what makes a dropped upload resumable, and
  hashes the whole file again at the end. A mismatch fails the item and keeps
  nothing.
- **The record outlives the file.** Who asked, why, what arrived with which
  hash, and every download with its source address are kept per item. Expiry
  and deletion remove the bytes and leave that record; a download the audit
  log cannot record is refused.
- **A search stays where it was sent.** `**` in a path searches folders
  recursively. Below the part the operator wrote out no link is followed, and
  network and virtual filesystems are left out, so a link planted in a
  searched folder can neither widen the collection nor trap it in a loop. The
  file cap, a million entries and ten minutes bound it, and the manifest says
  what was left out.
- **Memory is read, not stopped.** Linux reads `/proc/<pid>/maps` and
  `/proc/<pid>/mem` into an ELF core with an `NT_FILE` note, skipping
  read-only file mappings that are on disk anyway; Windows calls
  `MiniDumpWriteDump`. Both check the PID still names the process the
  operator saw, as Kill does, and that it did not exit mid-read. macOS is not
  supported: there is no way to read another process's memory there without a
  debugger entitlement.

## Agents — and updating them

Agents are **not auto-updated**, deliberately. A fleet that silently replaces
its own agent binary is a fleet that can silently break, all at once, with no
one having decided anything. So an update is offered rather than applied.

An update restarts the agent, which ends whatever it is running. So an endpoint
refuses one while it installs patches or software, and says so: send it again
when that is done.

**Self Service** on the endpoint says when the agent is behind and offers a
one-click update. The command comes from the server, never from the local
window — the same rule that keeps a package name server-resolved.

The updater has to outlive the service it replaces (a service cannot
overwrite its own running binary), so it is deliberately detached, and
differently on each platform:

| Platform | Why the obvious thing fails |
|---|---|
| Linux (systemd) | systemd kills a unit's whole control group on stop, so a plain background child dies the instant the installer stops the agent. `systemd-run` puts the updater in its own transient unit. |
| Linux (OpenRC) | The agent runs under `supervise-daemon` (Alpine and the like). The installer stops and starts it with `rc-service`; the updater survives that in a session of its own (`setsid`). |
| FreeBSD | The agent runs under `daemon(8)` from an rc.d script, which starts it again five seconds after it exits. The updater asks the running agent to exit and leaves the restart to `daemon(8)`, as under OpenRC. |
| Windows | A service's children can be terminated with the service, so `Start-Process` creates a genuinely independent process. |
| Other | `setsid` — a new session is not in this process's group and survives it. |

It reuses the install script rather than inventing an update path, because
the installer already solves stopping, replacing and restarting *while
preserving the identity database*. Lose that and the endpoint comes back as a
brand-new machine with no history.

To update many at once, run the install one-liner over SSH — the same command
that installs is the one that updates.

### When an update takes the agent down

The updater rolls back a build that does not start within three minutes,
but only while the updater survives. For the rest (a reboot in the middle
of the swap, an updater antivirus kills, a build that crash-loops later),
each agent keeps a **last-known-good** copy of itself beside its binary
(`mustra-agent.lkg`, `mustra-agent.lkg.exe`), taken once a build has run
for ten minutes, and registers a recovery job with the OS: a systemd
timer (`mustra-agent-recover.timer`), a cron entry where there is no
systemd (`/etc/periodic/15min/mustra-agent-recover` on Alpine, which needs
`crond` running; the installer says so when it is not), a launchd job (`com.mustra.agent.recover`) or a scheduled task
(`\mustra\agent recovery`, as SYSTEM). Every ten minutes (fifteen on Alpine) it runs the
known-good copy, which looks at the heartbeat the agent writes each minute.
If the heartbeat is more than fifteen minutes old, and still is ninety
seconds later, it restarts the service, and if the installed build is not
the known-good one, it puts that back first (keeping the failed binary as
`mustra-agent.failed`). The agent logs what happened at its next start;
the job's own log is `recover.log` in the data directory.

It never restarts a service that has been **disabled**: that is how to keep
an agent down on purpose (`systemctl disable --now mustra-agent`, setting
the Windows service to Disabled, `launchctl disable system/com.mustra.agent`).
Stopping it without disabling it brings it back within about 25 minutes.
Uninstalling removes the job; an agent uninstalled with an older
uninstaller leaves a job that finds nothing to run.

On Windows endpoints under Defender's "advanced protection against
ransomware" ASR rule, add `C:\Program Files\mustra-agent\mustra-agent.lkg.exe`
to the same ASR exclusion as the updater, or the rule may block the copy.

## Notifications — two audiences

mustra tells two different people things, and they are not the same feature.

**Console notifications** (the bell, top right) are for the operator. A
deployment that half-failed at 3am is already in the audit log, but an audit
log answers questions somebody thought to ask — nobody reads one hoping to be
surprised. Failures go looking for you. Successes are deliberately silent: a
tray that fills with things that went fine is a tray people stop opening.

**End-user notifications** are for the person at the endpoint, and come in
two kinds:

| | **Notice** | **Restart** |
|---|---|---|
| Purpose | Tells them something | Asks them to reboot |
| Buttons | Acknowledge | Restart now, plus postponements |
| Extras | Deadline | Deadline |

Postponement options are a **fixed list**, not a free-text box — "remind me
later" with no bound is how a machine goes unpatched for a month. A postponed
message is shown again when its time is up. Nothing restarts by itself: the
restart happens when the person chooses it. A message that is not answered by
its deadline, or that a newer one replaces, ends as **expired**.

They are delivered two ways, and the two are not redundant. The **Self
Service window is reliable**: it is already a local web UI the agent serves,
so it works identically everywhere and the message survives until answered. A
**native toast is best effort** — a service cannot reliably draw in a user's
session, which is what session 0 isolation exists to prevent — so it is fired
and forgotten. A toast that fails to appear never loses the message.

Sending one creates a **deployment**, like pushing a patch, and the action
stays open until the person answers. "Who did we tell and what did they say"
is the same question as "who did we patch and did it work", and it deserves
one answer in one place.

## Engage — asking, rather than telling

A notification tells somebody something. **Engage** asks them something:
ratings of 1–5, a choice from a list, or free text, rendered in the same
Self Service window, with the same toast as a nudge.

The delivery problem is identical, so the machinery is shared. The *answer*
model is not: a notice is answered from a closed vocabulary the agent acts
on, and a survey is answered in the person's own terms.

**The sentiment score is arithmetic you can check.** Ratings map 1–5 onto
0–100. A choice counts only where you have marked which options are the
good ones — deciding on your behalf that "Other" means unhappy would be an
opinion, not a measurement. **Free text is never scored**, because a mood
inferred from prose by counting words is a guess wearing a number's
clothes, and a number nobody can check is the thing a score is meant to
replace. The per-question breakdown is on the page beside the score, so the
single number never has to be taken on faith.

Four things it refuses to do:

- **Score fewer than five answers.** Same rule as Confidence. Too few
  replies is not a low score, it is no score.
- **Hide a thin response rate.** Below 30% the reason says so in words. The
  people who answer an unprompted survey are rarely the indifferent ones,
  and a number carrying no denominator invites being read as the fleet's
  mood when it is five people's.
- **Treat a decline as unhappiness.** "No thanks" is a real button and a
  stored answer. It is counted and never scored — it is the only thing
  separating a question nobody wanted from one nobody was asked, and
  scoring it would invent an opinion somebody deliberately withheld.
- **Flatter either half of the rate.** Only an endpoint that actually
  *accepted* the survey, or answered it after all, joins the denominator —
  answers ÷ answers is always 100%. And the numerator counts machines, not replies: one endpoint asked
  once and answering twice is one reply's worth of coverage, not two. An
  anonymous survey records no endpoint at all, so it cannot compute that
  rate; it reports replies per machine asked and says that is what it is.

**Anonymity is enforced at the endpoint.** When a survey is marked
anonymous, the agent drops the user name and the machine identity before
anything leaves that machine, so the promise made on the screen the person
read is the one kept — the server has nothing to forget to ignore. The
console also rounds an anonymous response's timestamp to the day, because
on a small fleet a precise time is an identity.

Offline endpoints are skipped rather than queued, as with a notice: a
question that surfaces whenever the laptop next wakes asks about something
the person has stopped thinking about.

## Guide — what needs you

A bell in the top bar, and a page behind it. Everything the console wants
an operator to know lands here rather than on the page that produced it:
a job outstanding on an endpoint that stopped answering, a service
certificate about to expire, agents behind the served version, an endpoint
offline for a day, a Mac without Full Disk Access, files with confirmed
sensitive data, a critical Impact finding, a failing directory sync,
endpoints with critical vulnerabilities. Two kinds:
**guidance** links to the fix; an **observation** is something to look at.

The tray is honest by construction. Evaluators run every two minutes and
write one item per condition, keyed so a condition that persists is one
item that refreshes; whatever an evaluator no longer sees is resolved, so
the list empties itself when the world improves rather than accumulating
history nobody clears. A dismissed item stays dismissed while its condition
persists and comes back if the condition goes away and returns — you
dismissed the old occurrence, not the next one.

## Triage — a ticket, its endpoint, and the fix

The Guide says what is wrong with the fleet; a support ticket says what is
wrong for somebody. **Triage** is the queue where the second kind is worked,
each item next to the endpoint it is about. Items come from a **source**:
ServiceNow (a business rule or flow calls `POST /api/triage/items` with an API
token holding `alerts.triage`; nothing polls ServiceNow), an alert an operator
sends over from the Guide, "Get help" in the Self Service window, a script,
or a person. Sources are a table, so
another part of mustra can file into the queue under its own name. The same
source and external reference is one item: a ticket sent twice updates it.

An item names its endpoint by agent ID, hostname or serial number. It is
attached only when those agree on exactly one endpoint; two machines with one
hostname, or a hostname and a serial that disagree, leave it **unattached**
with the candidates listed, because acting on the wrong endpoint is worse
than asking. Its page reads the endpoint's state from what mustra already
holds (Performance, patches, vulnerabilities, Comply, Enforce, Guide alerts,
file changes, deployments and actions), collecting nothing new.

**Fix one, then many.** A fix runs an existing package or playbook, chosen
patches or an Enforce policy on the item's endpoint through the ordinary
Deploy, Playbooks, Patch or Enforce route, so the
route's permission, management rights, action group and approval policies
all apply, and the target is the endpoint alone (`POST /api/playbooks/{id}/run`
accepts `agent_ids` for this; they narrow the playbook's own targeting and never
widen it, so a playbook runs only on an endpoint it already targets). Once the fix has succeeded there, the
operator may ask for it on the endpoints a computer group or saved query
matches. That always becomes an approval request, policy or not: the
requester cannot approve it, it expires in eight hours, and approving replays
the route as the requester. The endpoints are resolved once and named in the
request, so a group deleted or edited while it waits cannot widen it, and a
group already deleted is refused rather than read as "everyone".

Resolving an item from ServiceNow writes a work note on its ticket through
the ServiceNow integration's URL and credentials, and the item records
whether it arrived (with a retry). The ticket's state is left to ServiceNow.

## Anomalies — each endpoint against its own normal

A threshold says "CPU over 90% is bad", which is wrong for a build server
and too late for a file server that idles at 5%. **Anomalies**
(Performance → Anomalies) instead compare each endpoint with its own last
two weeks, and say when it has moved well outside them.

**What is judged.** Eight numbers. Six come from what every agent reports:
CPU, memory and system-disk use
from the performance sensor (every minute), how many processes the
processes sensor listed, failed services from the services sensor (systemd
units in `failed` on Linux, automatic-start services that are stopped on
Windows; macOS's `launchctl list` does not say, so it stays at zero), and
how many times the endpoint booted in the last 24 hours, from the boot time
in its facts. Two come from the stability sensor, which agents have from
1.10.0: how many programs crashed, and how many services their service
manager restarted, in the last 24 hours. Those are sampled only when the
endpoint could count them and has done so for the full 24 hours. A container,
whose crashes the kernel reports to its host, or an agent that has only just
been installed has no sample rather than a zero, since a baseline of false zeros
would make the first real count an anomaly. A metric whose sensor a role's content sets do not grant is
not shown to that role, and management rights bound which endpoints a
person sees.

**The baseline.** Every five minutes the server samples those values; each
hour becomes the median of its samples, and an endpoint's baseline for a
metric is the median of its hourly medians over 14 days, with the median
absolute deviation (MAD) as its spread. Medians rather than averages,
because a mean is dragged by the very outliers this looks for: one bad
night would widen the band enough to hide the next. The normal band is the
median ± 4 robust standard deviations (1.4826 × MAD), never narrower than a
floor per metric (15 points of CPU, 10 of memory, 5 of disk, 25 processes
or a quarter of the usual count, 2 failed services, 2 restarts, 4 crashes or
service restarts or half the usual count), so a
machine that sits at exactly 3% CPU is not "infinitely" anomalous at 5%.
An endpoint with fewer than 48 hourly medians is **learning**: it is never
anomalous, and the page says how many are.

**Parts of the day.** A server that backs up at night and a workstation busy
at noon are both normal, and one band wide enough for all of it hides a night
that looks like a working day. So each metric also has a band for the night
(00:00 to 06:00), morning, afternoon and evening, once that part has 48 hourly
medians of its own: about eight days. The clock is the endpoint's, from the
time zone it reports, because its load follows its users and its own
scheduled jobs; one that reports none is taken to be on UTC. A part is used
only when its own history fits its band, all but one hour. A job that
runs one night a week does not fit, so that endpoint's nights stay with the
whole-day band, and an upgrade does not open anomalies for what was always
there. Once used, a part stays used. An endpoint that moves to another zone
starts over. The parts are recomputed every six hours.

**When one opens and closes.** The value judged is the median of the last
hour's samples, so one spike is not a value. An anomaly opens when that
stays outside the band, the same way, for **two hours** (a gap of more than
two hours in the samples breaks the run, so a laptop asleep overnight was
not out of band all night); it closes once the value has been back inside
a narrower band (± 3) for an hour. The two bands are what stops a value
hovering at the edge from opening and closing all afternoon. One that stops
arriving for a day closes as *stopped reporting*: offline is the Guide's
business. A lasting change becomes the new normal once it fills about half
the window, about a week; acknowledge it in the meantime. CPU, memory and
processes are judged both ways (a service that died stops using CPU);
disk, failed services, restarts and crashes only when they rise.

**Severity** comes from how far out the value went, in robust standard
deviations, and how long it has lasted: low from 4, medium from 6, high
from 10, critical from 20, one level higher after a day. Its score (the
deviation, capped at 50, times one plus a day's worth of duration, up to
three days) orders anomalies.

**Across the fleet.** The same metric moving the same way on several
endpoints is one row, ranked by severity times endpoints affected (the
members' scores summed). When an anomaly opens, the server notes the newest
deployment, patch run or action that succeeded on the endpoint, or the
agent moving to a new version, in the day before it began; when at least
two and at least half of a row's endpoints share one, the row names it —
which is how "everything that took Contoso Sync 4.1 is now burning CPU"
reads at a glance. Each group has a stable address (`/anomalies?group=cpu-high`)
and each anomaly its own (`/anomalies?id=anom-…`), so they can be linked. An
endpoint's page lists its open ones, with the same access rules.

**When a pattern opens.** A row with two or more endpoints whose anomalies
nobody has acknowledged or suppressed is a fleet pattern. Opening one raises a
notification with the source `Anomalies`, which event-triggered playbooks and
integrations receive like any other, and a Guide item that lasts as long as
the pattern. It is announced once: it closes after an hour below two
endpoints, or as soon as everything left in it is acknowledged or suppressed.
A playbook started this way runs on its own targets, not on the pattern's
endpoints, and on nothing if its group was deleted.

**Tuning.** Each metric's band width (2 to 12 deviations, default 4) and the
time outside it before an anomaly opens (30 minutes to 12 hours, default two)
can be changed under Settings, for the whole fleet. The inner band and the
floors scale with the width. Severity does not: it is still measured in
deviations.

**Acting on one.** An anomaly links to its endpoint page, to Investigate
(the endpoint tab where the metric shows: processes, disks, services or
activity), and hands its endpoints to Deploy (a package or action) or
Patch with them already chosen, the way Interact does; the dispatch,
approvals and maintenance windows stay where they are. Playbooks run on
their own targets. **Acknowledge** (with a note) keeps an anomaly listed but
takes it out of its group's rank; **suppress** hides one metric's anomalies
on a computer group, for a day, a week, a month or until lifted, while
detection carries on underneath. Both hide evidence from everybody, so they
take `alerts.triage` (or `settings.manage`), are limited to endpoints the
person manages (a suppression on every endpoint needs management of the
whole fleet), and are audited. A suppression whose group is deleted covers
nothing rather than everything.

**Storage** stays the size of an inventory, not a metrics store:
five-minute samples are kept for a day, hourly medians for fifteen days,
one baseline per endpoint and metric, boot times for 30 days, and closed
anomalies for 90 days. Raw history is never kept past the day.

## Reveal — sensitive data where it lives

Which endpoints hold card numbers, Social Security numbers, private keys,
cloud credentials — and in which files? A **rule** names patterns, roots
per operating system, the endpoints to cover and how often. The agent
walks the files on the endpoint, runs the patterns there, and confirms
matches with **validators**: the Luhn check for payment cards (and, for a
bare run of digits, a word like *card* or *visa* nearby), the Social
Security Administration's structural rules for SSNs, mod-97 for IBANs. A
version string with sixteen digits is not a finding.

What comes back is the path, the size, the modification time, the file's
SHA-256 and a masked snippet — `card: **** **** **** 1111` — so an operator can recognise a
file without the number leaving the machine. The file's contents never do.
Office documents are read through their XML, PDFs through a small extractor
of mustra's own, bounded in time, memory and decompression because a PDF is
whatever a stranger sent; binaries are skipped and counted. A document whose
text cannot be read, such as a PDF that needs a password, has older
encryption than AES-256 or is only pictures, is
counted as not readable and never as clean. Scans are budgeted (200,000 files, fifteen minutes, 5,000
matches) and yield between files, and the default file set is documents,
data and configuration rather than source code, which assigns variables
called `password` all day long.

Ten built-in patterns, custom expressions in RE2 syntax (no lookahead, so
nothing an operator writes can run in exponential time on an endpoint),
four templates to start from — PCI, HIPAA/PII, GDPR, Secrets — a Results
view with CSV export, a Scans view per endpoint, and a **Quick Search**
that sends one string or expression, or the SHA-256 of a file, to chosen
endpoints now.

Nearly all the time of a scan goes into matching expressions, so the agent
keeps an **index**: for each file, its state, its hash and what each rule came
to. A rescan walks everything, and reads only files whose size, modification
time, change time or inode differ (on Windows also the volume's change journal
number). The kernel sets the change time and offers no call to set it back, so
a changed file with its old date is still read; only an administrator can hide
one, and a **full scan** ignores the index. File systems that do not vouch for
their times, such as FUSE, NFS, SMB, FAT and tmpfs, are always read. An edited rule,
or a new version of a text reader, makes unknown only what depends on it. The
index is separate from the agent's outbox database, holds salted hashes instead
of file names and no text beyond the masked snippets a report has, is bounded
at 200,000 files, and is discarded and rebuilt if its checksum does not match.

A finding is something to act on. An operator can **label** the file, which
lasts while its content stays the same; **notify** the signed-in user; move it
to a **quarantine** folder on its endpoint that only administrators can read,
and restore it; or **delete** it. These run as root in folders their users
control, so the endpoint does not trust the path: it opens the file without
following links, requires a regular file with one name and exactly the content
that was found, and removes it in a way that cannot hit another file swapped
into its place in between. Anything unexpected leaves the file alone and is
reported as a failure. They pass the same gate as every endpoint action
(management rights, the Reveal action group), are audited before
they are sent, and are done only when the endpoint reports it.

## Impact — who can reach what

If this account, group or endpoint were compromised, what else could an
attacker reach? Impact answers it from two things mustra already collects.
The **directory** (Administration → Directory) is Active Directory read over
LDAP: users, groups, computers and nested memberships, on a schedule, with a
read-only bind account. Each endpoint's **local administrators** sensor says
who can administer it — the members of `Administrators` on Windows with
their SIDs, uid 0 and the sudo groups and sudoers grants on Linux, the
admin group on macOS — and the **logged-in users** sensor says who is signed
in. A session exposes that account's credential; the account's groups grant
administration of other endpoints; those endpoints have sessions of their
own. Impact walks that graph.

Users and groups are rated by what they can administer, nested groups
resolved, weighted by criticality — a domain controller in reach is
critical at any share of the fleet. Endpoints are rated by what a compromise
there reaches (outbound) and from how many endpoints it can be reached
(inbound), with hop counts. **Findings** name the shapes worth fixing: a
privileged account signed in outside the domain controllers, an account or
group that administers a large share of the fleet, a disabled account that
still holds grants, a local administrator name repeated across endpoints, a
critical endpoint reachable from much of the fleet. Every object opens to
its direct and inherited control, its sessions and its reach, and **Paths**
finds the shortest route from one object to another, one step at a time —
which is what an attacker would actually do.

Two honest limits. Sessions are the last collection, not a history, so an
account that signed out an hour ago is not on the map. And control is
"administrator of the machine": delegated rights in the directory itself
(GPO links, OU permissions) are not modelled.

## Groups — targeting

A **computer group** is a reusable slice of the fleet, matched *live* against
60+ inventory and sensor fields rather than being a static list. "All Windows
Servers missing more than five patches" stays correct as machines come and go.
Groups scope who may see a Self Service package and who a deployment targets.

Active Directory is a targeting source too, from the Directory sensor:
`directory.ou` (the computer object's container; `ends_with` matches an OU
and everything below it), `directory.computer_groups`, `directory.domain`,
`directory.site`, and the signed-in users' `directory.users`,
`directory.user_groups` and `directory.user_departments`. List-valued fields
match on their items: `equals Finance` is "any of them", `not_equals Finance`
is "none of them".

## Certificate renewal

Cert Manager discovers certificates (files, the Windows store, the macOS
System keychain, what local TLS ports serve) and renews the ones it manages.
A managed certificate names a file on an endpoint (key and certificate in one
file, as Pi-hole keeps them, or apart), its names, the CA, how many days before
expiry to renew, whether each renewal waits for approval, a reload command and
a port to check. When one is due, the agent generates the key — it never
leaves the endpoint — and returns a CSR; the CA signs it (Mustra's private CA,
Let's Encrypt via Cloudflare DNS-01, Cloudflare Origin CA, or your Active
Directory enterprise CA); the agent backs up the old files, writes the new ones
with their owner and mode, reloads, checks the port presents the new
certificate, and restores everything if any step fails. A certificate has one
renewal at a time: a second one, by hand or from a schedule, is refused while
it runs. A server that stopped meanwhile does not leave the certificate locked:
it can be renewed again once the server is back. A path that is a link
stays one, and the file behind it is changed (when root or that file's owner
made the link; any other is replaced). With **Tailscale** the
endpoint instead fetches a publicly trusted certificate for its own tailnet
name (`tailscale cert`), and nothing is signed by Mustra. See also
[Integrations](INTEGRATIONS.md).

**Active Directory Certificate Services.** Mustra does not talk to the CA
itself: a Windows endpoint in the domain, normally the CA server, submits each
CSR with `certreq -submit -config "<host>\<CA name>" -attrib
CertificateTemplate:<template>` and returns the certificate and the CA's own
certificate. Set it up under Certificates → Certificate authorities (the
submitting endpoint, the CA as `host\CA name`, the template; WebServer by
default). The template must take the subject from the request (WebServer
does) and grant **Enroll** to the submitting endpoint's computer account
(e.g. `CA01$`). A template that requires CA manager approval leaves the request
pending: the renewal fails with its request ID; approve it in `certsrv.msc`
and press Renew now. Domain-joined Windows machines trust an enterprise CA
automatically; anything else needs its root installed, as with the private
CA.

**Trusted roots.** Certificates → Trusted roots pushes Mustra's private CA
root and the AD CS root into every endpoint's system trust store
(`update-ca-certificates`, `update-ca-trust` or `trust` on Linux, the
machine's Trusted Root store on Windows), and keeps reaching endpoints enrolled
later; "remove" takes it back out. macOS trusts a new root only from a
configuration profile or a person, so Macs receive a `com.apple.security.root`
profile through Fleet MDM. Home Assistant OS manages its own store and is
reported as unsupported.

## Discover — the network, remembered

Discover is built from endpoints' own ARP and neighbour tables: no scan, no
packets. Every five minutes the server records each device by MAC
(`network_devices`): first and last sighting, which endpoints see it, its
vendor (the embedded IEEE registry) and its name by reverse DNS against the
servers set on the page (the router that hands out DHCP leases knows the
names). An operator can label or ignore a device. The first pass is a silent
baseline; afterwards a device never seen before raises a notification,
except managed endpoints and randomized (private) MACs, which phones rotate.
Container- and VM-internal networks behind a host (Docker, CNI, Podman,
libvirt, LXC, Home Assistant's `hassio`) are not the network and are skipped.
A device only a network survey found follows the same rules (see below).

### Network surveys — asking devices what they are

A neighbour table says a device exists, not what it is. A **network survey**
is the opt-in, active half: an operator with **deploy.manage** names one or
more endpoints, the subnets they sit on and the protocols to use, and each
endpoint identifies what answers. None exists until someone creates one, and
a survey is saved disabled; a disabled survey sends nothing, on schedule or on
request. Saving and running one pass the same endpoint-action gate as a
deployment (management rights, the deploy action group, approval policies).
A survey names its endpoints explicitly, never a group, so a deleted group
cannot turn it into a fleet-wide sweep. Unattended runs act with the rights
of the survey's creator and stop if that account is gone.

Every probe asks a device to identify itself and nothing else:

| Protocol | What is sent | Why it is safe |
|---|---|---|
| SNMP v2c/v3 | GET of the system group, then GETNEXT walks of `ifTable` (64 rows), Printer-MIB supplies (32) and a few ENTITY-MIB columns | GET and GETNEXT read; no SET is ever built. Retries are off. |
| IPP | `Get-Printer-Attributes` over HTTP to port 631 | The query a print dialog sends. No job, no cancel, no setting; no redirects or proxies. |
| Modbus TCP | function 43/14 (Read Device Identification), unit 255 then 0 | The one function that cannot reach coils, registers or files. No other function code is built. |
| BACnet/IP | unconfirmed `Who-Is`, unicast and to the attached subnet's broadcast; then `ReadProperty` of the name, vendor, model and firmware of each device that answered | `Who-Is` only makes a device announce itself. The four properties are read from its device object, one at a time, and never written; no other confirmed service is built. No destination network, so routers do not forward it; an `I-Am` that came through a router is ignored. |
| EtherNet/IP | encapsulation `ListIdentity`, UDP 44818, then TCP | Answered before any session exists; carries no CIP request. |
| Profinet | DCP `Identify All`, one multicast frame per attached network | What engineering tools send to list stations; DCP `Set` is never built. Linux only (raw socket); other endpoints report it unsupported. |

**Bounds.** Each subnet is IPv4, at most a /22, and must lie inside a network
the endpoint is directly attached to unless the operator ticks *allow
off-link subnets*; the server checks this against the endpoint's last
network report when the survey is saved, and the endpoint checks it again
against its own interfaces and refuses the rest. A run probes at most 4096
addresses and never the network, broadcast or the endpoint's own addresses.
Every packet and connection attempt goes through one limiter (1–200 per
second, default 20, no bursts), at most 1–32 hosts at once, each probe waits
200 ms–10 s, and the whole run stops at its budget (10 s–1 h, default 15 min).
Answers from outside the subnets are dropped on the endpoint and again on the
server. An endpoint runs one survey at a time.

**Credentials.** SNMP communities and v3 passphrases are sealed with the
credential vault (`MUSTRA_CREDENTIAL_ENCRYPTION_KEY`), bound to their survey,
and never returned by the API, which says only whether each is set. They
reach the endpoint inside the run's command (request/reply, not stored in any
stream), are held in memory for the run and are never logged or written to
disk. Without an encryption key, SNMP cannot be configured.

**Results.** The report travels on the durable outbox like every outcome.
Each run records its status: *finished*, *timed out* (its budget ended it,
or no report arrived within budget plus five minutes; what it found is
kept), *cancelled*, *failed*, *refused* (no subnet was in scope), *no
response* (the endpoint did not take the command; offline endpoints are not
sent it), or *agent too old*. Devices are remembered by MAC, or by address
until a MAC is learned (the endpoint reads its ARP table after probing),
and merged into Discover's list by MAC, then by address. A device only a
survey found is listed as *surveyed*. It can be labelled and ignored like any
other, and is then kept past the 30 days after which an unanswered device is
dropped. When a neighbour table later lists it, its label and ignore flag go
with it. A new one raises the same alert, except on the first look at a
network: until an earlier run of the survey has covered a device's subnet, the
device is recorded as part of the baseline. A run that was cut short covers
only the addresses it reached (agent 1.48.0 and later; older agents do not say
how far they came), and what it did not get to ask about a known device stays
as it was. More than five new devices in one
report are one alert. Discover shows vendor, model, firmware,
serial, supplies, interfaces and which endpoint surveyed it, and classifies
each device (printer, switch, router, firewall, access point, PLC, HMI,
drive, I/O device, building controller, UPS, NAS, camera, host) on the
server, so the rules can improve without an agent update.

Endpoints in inventory-and-patching mode refuse surveys like any command not
on their list.

## Containers — what's behind, and nothing changed for you

The Containers sensor reads the Docker and Podman APIs over their local
sockets (on Windows, Docker's named pipe), with GET requests only. On Linux and
macOS that includes the engines users run for themselves. Such a socket is under that
user's control, so the agent connects only to a real socket the user owns,
bounds what it reads, and labels the containers with the user's name. It takes each container's name, image, state
and Compose labels. It never reads environment variables, commands or mounts,
because that is where containers keep their secrets.

For each image in use, the endpoint then asks the image's registry two
questions, anonymously, about every six hours:

- **Has this tag moved?** The running image's digest against the tag's current
  one. For `latest` that is the whole question.
- **Is there a newer version?** Asked only of tags that read as versions, and
  only against tags of the same shape: `16.4-alpine` compares with
  `16.5-alpine`, not `17` or `16.5`. A newer major version is shown separately
  from the newest in the current one, since a major upgrade is often a
  migration.

Each container ends up **Update available**, **Up to date**, **Could not check**
(the registry refused or did not answer, or the image is private) or **Not
checked** (built locally, pinned by digest, or checks turned off). Only a check
that succeeded says up to date.

The endpoint asks rather than the server because it can already reach the
registries its images came from. It is the one built-in sensor that contacts a
third party; a client profile or `--no-container-update-checks` stops that and
keeps the inventory.

Private registries are the exception. For one an operator stored a login for,
the server asks, and its answer replaces the endpoint's. On the endpoints the
login would be readable by whoever takes over any one of them. It is sealed in
the credential vault for that registry's host, and for the host it signs in at
when the operator named another, and sent only there, over https: not to a host
a redirect names, nor to a sign-in service nobody named. When a registry asks
for one, the console says which, and the operator decides.

An endpoint's page has the same list for that endpoint. It tells an endpoint
with no containers from one that does not report them.

mustra does not pull images or recreate containers here. Unattended image
updates are how a working service breaks overnight, so this answers what is
outstanding and leaves the decision with whoever reads it. To act on the list,
read `GET /api/containers?update=update_available`, or point an AI agent at the
MCP endpoint, `/api/mcp` (see [AI clients over MCP](#ai-clients-over-mcp)).
Its `list_containers`, `list_container_changes` and `list_pending_updates`
tools read; none of them changes anything. What the tools return is reported by
endpoints or written by third parties: an agent should treat it as data, not
instructions.

What changed comes from the GitHub releases of the repository an image names in
its `org.opencontainers.image.source` label: from the running version (the tag,
or the image's version label on a floating tag) to the newer tag. The server
reads them only when the MCP tool asks, at most hourly per repository, because
GitHub allows an unauthenticated caller 60 requests an hour. Images without
the label, or with a source elsewhere, have no notes.

## Backup status

On a Proxmox VE node the Backups sensor reads, with `pvesh` as root, each
guest's newest backup on every backup storage, how many are kept, whether it
was verified, and whether an enabled vzdump job includes it. The server joins
guests to the Mustra endpoints inside them (MAC, then name) and rates each:
**ok**, **overdue** (newest backup older than the threshold, 36 hours by
default), **never** backed up, or **not covered** by any job (old manual
backups are not protection). Overdue and never notify once per episode and
again on recovery. A pool-based job covers the pool's current members, read
from `/etc/pve/user.cfg` (agent 0.58.0 and later; older agents show those
guests as not covered).

**Backup systems** are read directly as well (Backup Status → Connect a
backup system; `settings.manage`), every 15 minutes: **Proxmox Backup
Server** with a read-only API token (DatastoreAudit on `/datastore`; every
namespace the token may see is read), and
**Rubrik Security Cloud** with a read-only service account. They add what
no Proxmox job made — a host backed up with the PBS client, a server Rubrik
protects — with verification and each datastore's usage, rated like guests
(plus **verification failed**, and Rubrik's own out-of-compliance verdict as
overdue) and alerting the same way. A PBS group for a guest the Proxmox
nodes already list is marked and alerts from the guest's row only. A source
is reached like a webhook: an internal address only when its host is on the
internal destinations allowlist; a PBS server's self-signed certificate is
pinned by its SHA-256 fingerprint. For PBS the page also lists the server's
maintenance jobs (verify, prune, garbage collection, sync): how each last
ended, when, and when it runs next, with what garbage collection freed. A
job run that fails notifies once. A token whose rights do not cover one
kind of job just leaves it out. The secret is sealed, never returned,
and changing the URL, token or fingerprint needs it entered again. The
Rubrik provider follows Rubrik's API documentation and is tested against a
stand-in server, not yet a live account.

## Threat briefings

Reporting → Threat Briefings has a dashboard per vulnerability being
exploited now. Every CISA KEV entry (the catalog of vulnerabilities CISA
has seen exploited in the wild) added in the last 30 days has one, and so
does any older entry found in the fleet; briefings written by hand group
CVEs under one name (PHP2Shell, say) with an overview, mitigation,
references, a detection rule and hunting questions, and take over the KEV
briefings for their CVEs.

The CISA catalog is downloaded every six hours and the vulnerability scan
that finds **vulnerable** endpoints runs every six hours; the page itself is
computed when it is opened. Users with `patches.manage` have a **Refresh
now** button that downloads the feeds and runs the scan straight away, for
the morning a new zero-day is added.

A briefing counts endpoints two ways, kept apart. **Vulnerable**: the
vulnerability scan matched an installed package's version against the
advisory. **Product present**: the product is installed, or the endpoint
runs the operating system, but nothing checked its version against this
CVE. A Linux package on an endpoint whose vulnerability scan ran in the
last week has been checked against the distribution's own security data,
so it counts as cleared, not present; older catalog entries appear only
when the scan confirms them (an installed OpenSSL does not bring back
Heartbleed). KEV names a vendor and product, not a package, so a catalog of
detection rules (internal/server/threats_rules.go) says what each product
looks like on an endpoint: whole-name patterns, not substrings, so "Plex"
is not libmplex and BIND's name server is not its client tools. A product
without a rule is **not checked**, and a network appliance or hosted
service is said to be outside what an endpoint agent sees; neither counts
as zero.

Each dashboard has the CVEs with CISA's required action and due date,
EPSS, references from the catalog, the affected endpoints with their
versions (and the fixed version when the scan knows it), installed
versions by operating system, a 30-day trend, and Interact questions
built from the detection rule.

Users with `patches.manage` can remediate from the briefing: **Patch N
vulnerable endpoints**, and separately **Patch N endpoints with the
product** for the ones whose version was not checked. Both are Patch's
Deploy now with the online affected endpoints named (offline ones are left
to a patch schedule), with the same restart choice, maintenance windows,
patch lists, approval policies, management rights and audit entry. The
dialog offers **Only the affected packages** (the default) or **Everything
pending**. Only the affected packages installs, on each endpoint, just the
pending updates for the packages the vulnerability scan found vulnerable
there, matched by package name (apt/dpkg, dnf/rpm, ignoring architecture
suffixes), and the dialog previews which updates those are. It uses
apply_patches' selective form, which agents have honoured since 0.44.0;
older agents are refused rather than patching everything, and an endpoint
with no pending update for the package is skipped with the reason. Windows
Update and macOS updates do not name applications, so endpoints matched on
their operating system alone can only be patched in full.

Users with `deploy.manage` also see a button for each Software catalog
package whose own detection rule matches the affected product: **Update**
(or **Install**) **<package> on N** deploys it to those online endpoints,
for software the operating system's updater does not manage, such as a
browser installed from its vendor.

A briefing reflects a fix within minutes. When a patch or software run
finishes on an endpoint, the server asks that endpoint for its installed
software and runs the vulnerability scan about 90 seconds later, once for
the whole run, instead of waiting for the six-hourly scan.

**Automatic remediation** (off by default; `patches.manage` turns it on
from the briefings list) patches, every hour, the endpoints a briefing
confirms as vulnerable: only the vulnerable packages, within maintenance
windows and patch lists, optionally a set number of days after the
endpoint is first found vulnerable, and with or without a restart when the
updates need one. Each exposure gets at most three attempts a day apart,
and the third notifies that it is the last. An endpoint uses up no attempt
while it has another patch job open, while its maintenance window does not
open within a day, or while the patch lists hold the update back. Runs appear under Patch →
Deployments, started by "auto-remediation". As with patch schedules,
approval policies do not hold these runs: turning the rule on is the
decision. **Past-due alerts** (on by
default) notify once per endpoint and briefing still vulnerable after
CISA's due date.

Anyone signed in can read briefings, over
the endpoints they may see; `alerts.triage` writes them. A briefing found
in the fleet (a confirmed match, or an installed product; an operating
system alone does not) notifies once, and again after it clears.

## Hardening scores

Comply → Hardening Scores matches each endpoint to the benchmark written for
its OS family and version among the imported CIS policies (the nearest
version when there is no exact one, marked ≈) and scans it on demand or
daily. The score is the severity-weighted share of evaluated checks that pass
(critical 4, high 3, medium 2, low 1); checks that could not be evaluated are
left out rather than counted either way. A score is kept per day for the
trend, and results export as CSV per endpoint or for the fleet.

**Exceptions** (Comply → Exceptions) take a check out of the score for every
endpoint or one group, with a reason and an optional expiry. They are for
checks a site has decided not to apply — a reinstall for separate
partitions, a default-deny firewall on a hypervisor, audit rules inside a
container. The
check still runs and keeps its real result, shown as `excepted`. Exceptions
match by title, so one covers every benchmark with the check unless it is
limited to one; a deleted group's exceptions apply to nobody.

**Corrections** (Comply → Corrections) are for a check whose published rule
is wrong, and so answers the same whatever the endpoint looks like. A
correction replaces the condition and rules of one check in one benchmark,
with a reason. Scans run the corrected rules, and Enforce settings made from
the check afterwards copy them; settings made earlier keep theirs. The
benchmark stays stored as imported, and the correction keeps the rules it
replaced: when a newer import changes the check, the correction is
*outdated*, is no longer applied, and says so until it is saved again or
removed. Only rules the endpoint engine can read are accepted. A rule can
run a command, so correcting one needs `deploy.manage`. Results change at
the next scan.

**The rule dialect** is Wazuh's SCA dialect, with its semantics: a matcher
holds on one line of a file or command output, and `&&` joins terms that
must all hold on that same line (`r:0 root 0 root && r:644|640`). `!r:x`
holds on a line that does not match, so `not f:/etc/passwd -> !r:^\w+:x:`
reads "every line matches". `d:<dir> -> r:<name> -> <matcher>` looks in the
files under the directory whose names match (three levels, at most 2,000
files); `d:<dir>/*` is the directory. When a limit kept part of the
tree from being searched and nothing was found, the rule is unknown. Windows registry values are compared
whole. Anything the engine does not understand is `unknown`, never a pass.
A check can be held in place, not only reported: Comply makes an Enforce
setting from it with the same rules (see [Enforce](#from-a-hardening-check)).

## Compliance by control — NIST and other frameworks

**Comply → Controls** turns the benchmark results around: for a framework,
which controls have evidence from the endpoints, and where it fails. The
mapping is the benchmark's own. Current CIS content from Wazuh lists, for
every check, the controls it supports in NIST SP 800-53 Rev. 5, NIST SP
800-171, CMMC 2.0, FedRAMP, HIPAA, ISO/IEC 27001:2022, GDPR, NIS2, PCI DSS
and SOC 2; mustra reads that block when a policy is imported and adds
nothing of its own, so a control no check maps to is absent rather than
reported as met. A policy imported before this was read carries no
mappings; importing the same file again adds them.

A control **fails** when any of its checks fails on any endpoint, is
**can't tell** when none fails but one could not be evaluated, **passes**
when every result passed, and is **not scanned** when its checks have not
run yet. Exceptions count for neither side. Controls are grouped by family
(AC, AU, CM… for 800-53; 3.1, 3.3… for 800-171) in catalogue order, and
each one opens to its checks and the endpoints they fail on. The CSV export
has one row per control and check, for an assessor's evidence file.

The built-in Linux baseline is mapped too: seven of its ten checks take
the mapping Wazuh gives the same CIS check; automatic security updates
(SI-2, 3.14.1) and legacy NIS entries (AC-2, IA-2; 3.5.1, 3.5.2) are
mustra's own reading. This is evidence for an assessment, not an
assessment: most controls also need policy, process and people that no
endpoint scan can show.

## Lifecycle

The Hardware sensor reports each machine's manufacturer, model, serial
number, firmware date and chassis (laptop, desktop, server, mini PC,
single-board, virtual; containers report none). Agents → Lifecycle joins
that with six asset attributes — purchase date, warranty end, owner,
lifecycle state, location, cost — created in one click, for each machine's
age (from the purchase date, else the firmware date, marked ≈) and warranty
days left. A warranty ending within 30 days notifies once per end date.

## Approving from chat and the API reference

A request waiting on a decision — a Jump Gate access request, a parked
approval, a playbook gate, a certificate renewal — reaches Slack, Teams and
Discord integrations with Approve / Deny buttons and webhooks with an
`actions` array, whatever the channel's severity threshold. The buttons are
links to `/approve`, which shows the request signed in and decides it through
its usual API: same permissions, same rule that nobody approves their own
request. Opening the link decides nothing.

`/api-docs` lists every API route with the permission it needs, generated
from the running server's route table; `/api/openapi.json` is the same as
an OpenAPI 3.2.1 document, and `/api/openapi.yaml` is that document in
YAML (1.2, with any string a YAML 1.1 reader would mistype quoted, so
older parsers read the same values). Both need a signed-in user or an API
token. Every route also declares what it reads and returns (the
request body, query parameters, response, success and error statuses),
reflected from the Go types the handlers use and checked against the
handlers' source by a test, so the spec can type a generated client and
the page's request builder fills in a route's query parameters and body
fields. Types and fields are described by their Go doc comments, and a
route that takes a JSON body has an example body, which the builder
starts from; one that replaces a server-wide setting has none, since an
example sent as written would overwrite it.

## AI clients over MCP

`/api/mcp` is an MCP server over Streamable HTTP, answering JSON with no event
stream and no session, and authenticated like the rest of the API. GitHub
Copilot, Claude, ChatGPT and other MCP clients connect to it with an API
token; Administration → API Tokens shows the endpoint and a configuration for
each.

It speaks two generations of the protocol at that one address. Clients of
revisions 2025-03-26 to 2025-11-25 open with `initialize`. Those of 2026-07-28
have no handshake: each request names its protocol version and method in the
`MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers as well as in the
body, and one whose headers and body disagree is refused, so a proxy that
filters by header cannot be shown something else than what runs.
`server/discover` answers what the server supports. The list of tools may be
kept for five minutes and never shared between callers, since it depends on
the token's permissions; a tool that is no longer allowed is refused whatever a
client remembers.

**The tools come from one registry**, each with its argument schema, the
permission it needs and its annotations. A client is offered only the tools
its token's permissions allow. The read tools need `fleet.read`, and each
answers through the console's own route for the same thing, called in-process
as the caller, so the route's permission check and content-set filters apply
unchanged: a token whose roles do not grant a sensor cannot read it this way
either. They cover endpoints and their facts, cached sensor answers, computer
groups, vulnerabilities, hardening scores and failing compliance checks, Enforce
drift, pending updates, recent deployments with each device's own result
(failed, timed out and no response stay distinct), notifications, the Guide
queue, playbooks, catalog packages and containers. Lists stop at a limit (200
by default, at most 1,000) and say when they did.

**Action tools never act.** `request_playbook_run`, `request_package_deployment`
and `request_patch_deployment` need the permission the action itself needs
(`deploy.manage` or `patches.manage`) and are marked destructive. Each checks
the request as its route would — management rights, the module's action group,
the package's content set, the playbook's targeting — and then files an
[approval](#access--management-rights-action-groups-content-sets-approvals)
request with the operation stored verbatim, whatever the approval policies say
and even for an approval-exempt token. It answers with the request's ID and a
link to `/approve`. A package or patch request must name its endpoints (agent
IDs, hostnames or a computer group resolved to its members when asked), so
none reaches the whole fleet; a playbook request runs on the playbook's own
targets or narrows them, and one whose group was deleted is refused. Asking
again for the same thing while it is pending returns the first request.

The request records the token and the person behind it. Nobody approves their
own request, through the console or through any token they made. Approving
replays it as the token that asked, with that token's permissions at that
moment and only while it is live; a revoked or expired token, or one whose
creator lost the permission, runs nothing.

**MCP-only tokens** are refused everywhere except `/api/mcp`. Their
permissions still decide which tools appear, so a read-only client gets
`fleet.read` alone, and one that may ask for changes gets `deploy.manage` or
`patches.manage` too without being able to call the deploy routes itself.

**Signing in from a client (OAuth 2.1).** For clients that cannot be given a
token, mustra is its own authorization server, as the MCP authorization
specification describes; off until an administrator turns it on. A person signs
in with whatever sign-in the console has, and a page names the client, who
publishes it and where the answer goes. It asks every time, defaults to read
only, and cannot be framed; a decision counts only with the ticket that page
was given. PKCE (S256) is required, redirect addresses match exactly (but for a
loopback port), codes work once and for two minutes, and using a code or a
rotated refresh token a second time ends the grant. Codes and tokens are stored
as hashes. An access token lasts an hour, is good for `/api/mcp` at the
configured public URL only, and carries `fleet.read`, or with **ask for
changes** also `deploy.manage` and `patches.manage`, as far as the person holds
them when it is used. In approvals and the audit log it acts as `mcp:` and the
person's username, since a client chooses its own name.

A client is known by a metadata document at its own https address, or by
registering itself. The document is fetched for signed-in people only, through
the outbound guard, without redirects and within 5 seconds and 16 KB.
Registration is limited per address and in total, and a client nobody let in is
removed after a day. Only https and loopback redirect addresses are accepted.

Values that endpoints report (hostnames, labels, sensor output, alert text)
and release notes from third parties reach the model as data; the server's
instructions tell it so, and tell it that a request is waiting for approval,
not done.

## The console assistant — bring your own model

**Assistant** (in Tools) is a chat that answers from the fleet. It sends the
conversation to a model an administrator connected under Administration → AI,
offers it the [MCP tool registry](#ai-clients-over-mcp) as tools in that
provider's function-calling format, runs the tools the model calls, and loops
until the model answers. It stops after eight model turns (the last one is
offered no tools, so it has to answer) or three minutes. Tool results reach the
model cut to 24 KB each.

**Connections** are Anthropic (Messages API), OpenAI (Chat Completions), Azure
OpenAI, Google Gemini, Amazon Bedrock (Converse), Google Vertex AI (Gemini,
Claude and, in OpenAI's format, the other publishers' models), or any OpenAI-compatible server (Ollama, LM Studio,
vLLM, OpenRouter), each with a model ID, a base URL where the provider needs
one, an optional answer length, and an API key sealed with the credential
vault. The key is never returned; the API says only whether one is set, and
changing a connection's provider or base URL needs the key typed again, so a
stored key cannot be redirected to another host. Requests go through the same
outbound guard as webhooks: an internal address only for an allowlisted host,
plain HTTP only to one. **Test connection** sends a one-word prompt.

Bedrock and Vertex AI have a region instead of a base URL, and mustra derives
the provider's own host from it; an answer that redirects is not followed. A
Bedrock access key signs each request (AWS Signature Version 4). A Vertex AI
service-account key signs a statement that Google exchanges for an access token
of an hour, kept in memory; of a pasted key file only the account, its key and
its project are stored, and one whose token address is not Google's is refused.
Either can instead use the server's own identity in that cloud
(`internal/server/ai_identity.go`): variables, web identity, the container's or
the EC2 instance's role for AWS, the metadata server or workload identity
federation for Google. The metadata addresses come from the server's
environment only; a connection says no more than that it wants this.

**Off until configured.** The assistant needs an administrator's switch and a
connection, and using it needs `ai.use`. It runs every tool as the signed-in
user, so it reads only what they could read in the console and is offered only
the tools their permissions allow; its action tools file approval requests
exactly as over MCP, attributed to the user. Each tool call is audited
(`ai.tool_call`, with the connection, model and arguments) before it runs, and
does not run if the audit row cannot be written. The page renders the model's
Markdown with every character escaped first, so no HTML from a model reaches
the page, and lists each tool call with its arguments.

**Privacy.** What the tools return is endpoint data, and it goes to the
provider of the connection in use. Settings says so, and **Only self-hosted
connections** restricts the assistant to OpenAI-compatible connections, which
an operator runs.

**Streaming.** The page asks for the answer as server-sent events (`stream` in
`POST /api/ai/chat`): text as it is written and each tool call as it starts and
ends, then the whole answer. A client that does not ask gets the whole answer
as JSON. A provider or proxy that refuses to stream, or answers with something
else, is asked for the whole turn instead. The same limits hold either way, and
closing the page cancels the provider call.

**Kept conversations.** A turn sent with `keep` is stored for its user under
`/api/ai/conversations`: the question, the answer and the tool calls with their
arguments, not what the tools read. Only the owner can list, open, rename or
delete one; anybody else, an administrator included, gets a 404. Answers repeat
what the asker could read at the time, so a conversation remembers the
permissions its tools needed and opens only while its owner holds them all.
Losing one locks it instead of deleting it. They are pruned hourly by days since
the last answer (Administration → AI, 30 by default, 0 keeps none and deletes
all), and bounded to 50 a user, each to 200 messages and 256 KB. They go with
the account. API tokens keep none.

## Microsoft Entra ID and Intune

With an app registration (Settings → Integrations), the server reads Entra
ID's devices and Intune's managed devices from Microsoft Graph every hour,
merges them by Entra device ID and matches them to endpoints (the Entra
device ID the endpoint reports, then its hostname). Each endpoint shows its
join type, compliance, Intune check-in and primary user, with Intune Sync and
Restart, which are endpoint actions under the usual gate and audit. Without
Intune the Entra half still works. When a read of Intune fails, endpoints keep
what the last good one said, and Settings → Integrations shows the error.


## Apple MDM — mustra as the Macs' own MDM

Fleet and Intune are MDMs mustra talks to. Apple MDM makes mustra one: a
Mac enrolls in it directly and takes commands from it, with or without the
mustra agent beside it. It is off until an administrator gives it the three
things Apple's protocol needs: an **APNs push certificate** (the only way to
wake a Mac; Apple issues it for a request an MDM vendor signs, which mustra
cannot do itself), an **MDM CA** that mustra keeps in the credential vault,
and an https public URL.

**Enrollment** is user-approved: somebody opens an enrollment link on the
Mac and approves the profile. A link enrolls a set number of Macs within a
set time, so a stranger's Mac cannot join. Each Mac gets its own identity
certificate from the MDM CA and **signs every message** with it; the server
checks the signature, that it issued the certificate and has not revoked it,
and that the certificate belongs to the Mac the message names. Signatures
rather than TLS client certificates are what let the server sit behind a
proxy that ends TLS. A Mac running the mustra agent is linked to its endpoint
by serial number, which is how management rights and computer groups reach
it.

**Commands** are a queue per Mac. Asking queues the command and asks Apple
to wake the Mac; the Mac fetches commands one at a time and reports each as
done, failed, malformed or "not now". Not now is offered again on the Mac's
next session; a command delivered without any answer is offered again at
most three times, then fails, so a Mac that restarts before acknowledging a
restart is not restarted forever; one nobody fetched in 30 days expires.
Locking and erasing a Mac always wait for a **second person's approval**,
whatever approval policies say, and an API token cannot ask for them; the
approved request runs as its requester, through the same checks, like any
other approval. Their PIN is made by the server when the command is queued
and read only by someone allowed to read recovery keys. What the Mac reports
(device and security information, its apps and profiles) is kept on its
record and shown on its page.

The four queries, the two profile commands and the questions about macOS
updates can also go to **several Macs** at once, chosen or by computer
group, 200 at most. That is an allow-list: installing an update, restart,
lock, erase and any command added later stay one Mac at a time. A deleted
group, or one without an enrolled Mac, is refused rather than read as every
Mac, and each Mac is checked, audited and answered for on its own.

**Identities are renewed** before they expire. From 60 days out the server
sends the Mac its enrollment profile again with a new certificate, whose key
is made when the Mac fetches the command and is not kept. The old identity
stays good until the Mac has used the new one, and for a day after, so a
renewal that fails or is never fetched changes nothing. The Guide lists the
Macs whose identity is within 30 days of expiring.

**Replacing the MDM CA** uses the same renewal. The new CA issues every
identity from then on while the old one stays trusted, and the renewal loop
moves the Macs over. The old CA goes only when somebody retires it naming
how many Macs that cuts off; if the number is no longer right, nothing
happens.

**The bootstrap token** lets a Mac authorise what would otherwise need the
password of a user who owns the disk. The Mac makes it and hands it over;
mustra seals it in the vault under that Mac's identifier and returns it only
to the Mac whose identity signed the request. No console answer, log line or
audit entry holds it.

**macOS updates** go to one Mac at a time, only for an update that Mac has
listed, with the install action chosen by whoever sends it. The Mac's
acknowledgement means it accepted the command; the update counts as installed
once the Mac reports the new version. Apple's update commands work on macOS
11 to 26 and were removed in 27, where the server refuses them and says why.

**The user channel** is a second connection a Mac opens for the local user
who enrolled it. Its users, commands and reported profiles are kept apart
from the Mac's: it takes profile commands only, a command for a user the Mac
has not named is refused rather than sent to the Mac, and what a user has
installed never counts as installed on the Mac. Accounts from a directory are
declined, since mustra has none to check their password against.

**The profile library** remembers who changed a profile and which settings
changed, by name and never by value. It works out which version a Mac has
from the profile identifiers the Mac reports, and, where two versions share
one, from the last install the Mac acknowledged.


## Telemetry — endpoint metrics in Prometheus

Administration → Telemetry turns every agent into a host metrics exporter.
Agents collect CPU, memory, load, filesystems, disks, network interfaces,
boot time, temperatures and open file handles under node_exporter's metric
and label names (`node_cpu_seconds_total{cpu,mode}`,
`node_filesystem_avail_bytes{device,fstype,mountpoint}`, …), so dashboards
and alert rules written for node_exporter work unchanged. On Linux that
includes pressure stall time, OOM kills, network and socket counters, NTP
sync, conntrack, ZFS, CPU frequency, OS release, thermal zones, link state
and every systemd unit's state, and a **health** collector with the names of
the usual textfile scripts: services still running a deleted binary
(`node_service_stale_exe{service}`), packages dpkg left half-installed
(`node_dpkg_broken_packages`), pending and held apt upgrades by origin
(`apt_upgrades_pending{origin,arch}`) and `node_reboot_required`. Health
and systemd shell out, so they refresh in the background (every five
minutes and every minute) and each batch carries the latest. On Linux the values
come from `/proc` and `/sys` the way node_exporter reads them, with its
default filesystem and device exclusions; on Windows and macOS the same
names are filled from the operating system's counters, and Linux-only
families (temperatures, file handles) are absent.

Agents publish each batch on the connection they already hold
(`beacon.telemetry.<agent>.metrics`), never to Prometheus directly, so an
endpoint needs no inbound port and no route to the monitoring network.
Batches are not buffered on the agent: metrics are current or they are
nothing, and a laptop that was offline does not replay an hour of samples.
The server labels each series with `job` (default `mustra`), `instance` and
`instance_name` (the endpoint's hostname), `site`, and any extra labels (an
extra `site` replaces the endpoint's); an agent cannot set those itself. It then delivers them in either or both ways:

- **remote_write** pushes every batch as it arrives to Prometheus (started
  with `--web.enable-remote-write-receiver`), Mimir, VictoriaMetrics or
  Grafana Cloud, with basic or bearer auth. Like a webhook, a receiver on
  an internal address must be on the internal destinations allowlist, and
  only an allowlisted host may use plain http. While the receiver is down,
  batches wait in memory (the newest 2,000) and are retried with backoff; a
  batch the receiver rejects as malformed is dropped and counted.
- **scrape** serves each endpoint's latest batch at `/metrics/endpoints`,
  behind the Prometheus integration's token, with the agents' timestamps
  (the scrape job needs `honor_labels: true` to keep each endpoint's `job`
  and `instance`).

Labels can also be set per computer group, over the extra labels:
`device_class=laptop` on a Laptops group, say, so alert rules can leave
laptops out with `{device_class!="laptop"}` while their metrics still
reach dashboards. Each endpoint in scope also gets an `up` series, 1 while
it heartbeats and 0 once it has gone quiet: pushed metrics have no scrape
of their own, so this is what keeps an `up == 0` alert meaningful. A retired
endpoint has none. And
`mustra_metrics_last_received_timestamp_seconds` says when its latest batch
arrived, so an endpoint that heartbeats but has stopped sending metrics is
visible: `time() - mustra_metrics_last_received_timestamp_seconds > 120`.
With **Label Proxmox guests** on, an endpoint that is a Proxmox VE guest also
carries `vmid`, `node` and `guest_type` (`lxc` or `qemu`), from the guest
lists its node's agent reports and matched the way backup status matches
them (MAC address, then name).

Collection can be limited to computer groups and to some collectors, and the
interval (default 15 s) applies to every collecting endpoint. Agents ask for
their configuration every five minutes, so a change reaches the fleet within
that. If node_exporter also runs on an endpoint, both report the same series
names under different `job` labels; rules that do not filter on `job` see
the host twice.

The systemd collector, like node_exporter's, sends `node_systemd_unit_state`
in each of five states for every unit, usually the largest family on a Linux
host. Sending it **for failed units only** keeps the `failed` series alone: one per
unit, and `node_systemd_unit_state{state="failed"} == 1` still finds them, but
rules that read the other states stop matching.

## SaaS experience — how web apps perform where people use them

SaaS Experience answers "is this app slow, or is it slow here": how the web
apps in an administrator's **app library** load and fail in the browsers of
the people using them. It is off until turned on under SaaS Experience →
Setup.

**What measures.** A Manifest V3 browser extension for Chrome, Edge and
Chromium (`extension/saas-monitor`), force-installed by policy. On the pages
of library apps only, it reads each top-level page load's Navigation Timing
(time to first byte, DOMContentLoaded, load), times changes of view inside the
page (below), counts uncaught script errors,
and counts main-frame and XHR/fetch responses by status class with the
observe-only webRequest API. It aggregates in the browser per app, browser
and five-minute window into timing histograms over fixed buckets and
counters. Only the app's ID and the library domain that matched leave the
browser: never a path, query, title, content or form data. Sites outside the
library are not measured, and incognito windows never are (the extension is
`not_allowed` there).

**How it travels.** Over Chrome native messaging to the agent binary, which
the browser starts as the signed-in user and which recognises the
`chrome-extension://` argument as host mode. The host checks the framing
(4-byte length, size cap), decodes strictly (any field outside the protocol
refuses the message) and validates it against the library, then posts it to
the running agent's loopback Self Service listener with that listener's
per-launch token. The agent checks it again, merges it with what is pending,
and every five minutes publishes the batch as the `saas_experience` sensor on
its durable outbox (`beacon.agent.<id>.sensor.saas_experience`, an existing
subject and permission). The server checks each aggregate against the current
library and retention, and adds the batch to `saas_samples` exactly once by
its batch ID, so a redelivery after a lost ack does not double-count. The
same transaction adds it to its hour in `saas_hourly`, so a report that
arrives days late is in both. Scores over longer periods read whole hours
from there and the ends of the period from the five-minute rows; histograms
and counters add up, so the result is the same. After an upgrade from a
version without hourly sums, a background loop fills them in newest hour
first, and until it is done the older hours are read from the five-minute
rows.

**Which endpoints.** All of them, or those in chosen computer groups. The
server decides, so agents need no change: an endpoint outside the groups gets
the same `saas_config` answer as when monitoring is off, and a report from it
is dropped. A deleted group stays in the setting as a group without members,
shown in Setup, so losing it can only narrow monitoring. When the setting or
the membership cannot be read, agents are told off and reports wait for a
retry.

**The agent's part.** Every five minutes the agent asks the server
(`saas_config` on its Self Service request subject) whether monitoring is on,
for the library, and for the extension ID. While on, it registers the native
messaging host for Chrome, Edge and Chromium (HKLM registry keys on Windows,
`NativeMessagingHosts` manifests on macOS and Linux) admitting only that one
extension, and writes the listener's address beside its binary for host mode.
When off, or when a server too old to answer says nothing, it removes them and
discards what was pending. FreeBSD has no host.

**Distribution.** The operator packs the extension with a key of their own
(`cmd/saas-extension-pack`); the key decides the extension ID and never
leaves their machine. The server takes the uploaded `.crx` only after
checking its signatures, and serves it with an update manifest at
`/saas-extension/update.xml` (unauthenticated: a browser installing a policy
has no session). Setup shows `ExtensionInstallForcelist` policies for
Windows, Linux and macOS with the real ID and URL, and a **Browser
extensions** Enforce policy can install it on Windows and Linux. Chrome and Edge honour a
force-install from outside their stores only on domain-joined or
MDM-managed Windows, on macOS only from an MDM profile, and anywhere on
Linux. Store publishing is not done.

**The score.** From the period's summed histograms and counters, never an
average of other scores:

    score = 100 × (0.30·ramp(p75 TTFB,  800 ms, 1800 ms)
                 + 0.30·ramp(p75 load, 3000 ms, 8000 ms)
                 + 0.30·ramp(error rate, 1 %, 10 %)
                 + 0.10·ramp(JS errors per page load, 1, 5))

where `ramp(v, good, poor)` is 1 at or below good, 0 at or above poor, and
linear between. The error rate is main-frame 5xx and failed loads plus
XHR/fetch 5xx and failures, over page loads plus requests; 4xx is shown but
not scored. Percentiles interpolate inside a histogram bucket, and every
default threshold is a bucket bound, so good-or-not is exact. Under five page loads
there is no score. 85 and above is good, 60 to 84 fair, below 60 poor. The
fleet score is every page load in the fleet together, by these thresholds, so a machine with two
loads weighs as much as its two loads.

These thresholds and weights are the defaults; each app can have its own
(App Library), used for its score everywhere: overview, endpoints, trend and
alerts. Scores are computed from the stored sums when read, so a change
applies to past periods as well.

**When a score falls.** Every five minutes each app's last hour is compared
with its own score over the week before, across the fleet and per site. A fall
of 20 points (configurable) opens an alert, which clears when half of it is
won back, so a score at the edge does not flap. The hour needs 30 page loads
(configurable) from at least two endpoints, and the week three times as many;
with less, nothing is judged and an open alert waits, for up to a day. While
the fleet's score is down its sites raise no alerts of their own. An alert
open for a week closes quietly: the lower score is the usual one by then.
Both sides of the comparison use the app's thresholds of the moment, and for
an hour after they change no new alert opens for it, so an edit alone raises
none. An open alert is restated in the new thresholds from what was measured
when it opened, or closed quietly if by them there was no fall.

**Retention and permissions.** Five-minute rows and hourly sums are kept 30
days by default (1-365). Scores, trends and drill-downs need fleet.read; the library, the
switch and the package need settings.manage, and each change is audited.
Deleting an app deletes what was measured of it.

**Changes of view.** A single-page app loads once and then swaps its content.
The extension (1.1.0, with agent 1.15.0) times each such change from the click
or key press that led to a new history entry, or from the browser's back
button, to the last element the page added for it: when none has been added for
a second and no request begun since is open. Left out are changes that add
nothing, that another one follows first, whose tab is not visible, or that do
not come to rest in 20 seconds, so an app that streams all the time has none.
Neither the address nor the content is read. The 75th percentile is shown per
app, endpoint and period; it is not in the score, since only some endpoints
report it and its end is an estimate. The server announces that it takes the
two fields in the configuration it gives agents; an older agent does not pass
that on, and the extension then sends none.

**Limits.** Requests count toward the app whose page made them. Only Chromium
browsers. The host needs the Self Service listener.

## OS provisioning — network boot and reimaging

**Provisioning** installs an operating system on a machine that boots from
the network, and reinstalls an existing endpoint, with the new system's
mustra agent enrolled at its first boot. It is off until an administrator
turns it on (Provisioning → Settings).

**Images** are installers: Ubuntu (autoinstall), Debian (preseed) and
Windows (WinPE started with wimboot, then Setup from a share). Each boot file
is a URL the machine downloads itself, or a file uploaded to mustra and kept
with package payloads. mustra bundles no installation media. Each image has an
answer template; the built-in one for its family is used unless the image
carries its own.

**Machines** are MAC addresses. A machine has an image, answer variables
(hostname, locale, keyboard, timezone, disk, administrator user, SSH key,
Windows edition and product key), an optional administrator password (kept
sealed in the credential vault), and a one-shot **install next boot** flag
that lapses on its own after a day by default.

How a boot goes:

1. Your DHCP server hands the machine iPXE, and iPXE asks
   `GET /boot/ipxe?mac=…`. mustra runs no DHCP or TFTP server; the
   deployment guide shows the DHCP options and a proxy-DHCP example.
2. A MAC mustra does not know, or knows but has not armed, gets a script with
   no menu that returns to the firmware's next boot device: its own disk.
   Nothing ever installs on a machine nobody armed.
3. An armed machine gets its image's installer, with a fresh random **answer
   token** in the answer file's URL. Asking for the script again replaces the
   token.
4. The installer fetches its answer file once. That uses the token up and
   clears **install next boot**, so the machine boots its disk afterwards.
   The token also expires (an hour by default) if nobody fetches it. The
   answer file carries a new single-use enrollment token (six hours by
   default) and the command that enrolls the agent at first boot.
5. The installer reports `installing`, `installed` or `failed` with a second
   token from the answer file, and **Installs** shows the agent once it
   enrolls with the answer file's token.

**Who can reach what.** Firmware has nothing to authenticate with, so the boot
endpoints are unauthenticated, and serve without a token only what is not
secret: boot scripts and uploaded boot files. Do not upload anything secret as
a boot file. Answer files, with their enrollment tokens and passwords, and the
Windows install script with the share's credentials, need the answer token,
and the token appears only in an armed machine's boot script. The MAC address
is not a secret, so somebody on the provisioning network who knows an armed
machine's MAC can take its answer file first; the real install then fails
visibly, and the answer fetch's address is recorded. Limit the boot endpoints
to the provisioning networks (**Allowed networks**), and set
`MUSTRA_BOOT_HTTP_ADDR` to serve them on a listener of their own, which the
console's listener then does not answer. They are rate limited per address.
iPXE usually fetches over plain HTTP, so on that network an answer file can be
read in transit.

**Reimaging** an endpoint (Provisioning → Reimage, or
`POST /api/agents/{id}/reimage`) names one endpoint and one of the network
interfaces it reports. The request must repeat the endpoint's hostname, and it
always waits for a second person's approval, under a built-in policy that
cannot be turned off. An API token cannot request it, approval-exempt or not. Once approved, mustra
arms that interface's MAC, audits the reimage, and asks the agent to boot from
the network once and restart in a minute: `efibootmgr --bootnext` on Linux,
the firmware boot sequence through `bcdedit` on Windows, both on UEFI only.
The boot order is not changed. On BIOS, macOS, a firmware with no network
entry, an agent too old to know the command or one in no-remote-code mode, the
answer says the next boot could not be set; the machine stays armed and
somebody chooses network boot at the console (usually F12). A MAC that a
managed endpoint reports cannot be armed from **Machines**: that would be a
reimage without its confirmation and approval.

**Secure Boot.** iPXE is not signed for Secure Boot in its usual builds, so
machines installed this way need Secure Boot off, or an iPXE you have signed
and enrolled yourself.
