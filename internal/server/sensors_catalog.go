package server

import (
	"embed"
	"encoding/json"
	"github.com/mustra-dev/mustra/internal/store"
	"net/http"
	"path"

	"github.com/mustra-dev/mustra"

	"github.com/mustra-dev/mustra/internal/proto"
)

// What each sensor is, and how it gets its answer.
//
// A sensor is otherwise the most opaque thing in the product: a name in a
// list, a number that may or may not be current, and no way to find out
// where it came from short of reading the agent source. That matters more
// than it sounds, because the right reaction to "patches: 5" depends
// entirely on whether that number was read from the Windows Update COM API
// two minutes ago or from a cached apt index last Tuesday.
//
// So each entry says what the sensor answers, exactly how it is collected
// per platform, what it costs the endpoint, and where it can be wrong. The
// per-OS mechanism is the part people actually ask for: "how is it pulling
// it" is the first question anyone evaluating a fleet tool asks.
//
// This is deliberately a hand-written catalog rather than generated from
// the agent. The mechanism strings are the honest, human answer -- "reads
// the ARP/NDP table, puts zero packets on the wire" -- which no amount of
// reflection over collector functions would produce.

type sensorMechanism struct {
	OS  string `json:"os"`
	How string `json:"how"`
}

//go:embed sensor_templates/*.json
var sensorTemplates embed.FS

// sensorTemplate is a built-in sensor's editable example: a custom sensor
// nobody has saved yet, so it has none of the ID, creator and times the
// server gives a saved one.
type sensorTemplate struct {
	Parameters      []proto.DeployParameter         `json:"parameters,omitempty"`
	Platforms       map[string]proto.SensorPlatform `json:"platforms"`
	Fields          []proto.SensorField             `json:"fields"`
	MaxAgeSeconds   int                             `json:"max_age_seconds"`
	Name            string                          `json:"name"`
	Description     string                          `json:"description"`
	Commands        map[string]string               `json:"commands"`
	IntervalSeconds int                             `json:"interval_seconds"`
	TimeoutSeconds  int                             `json:"timeout_seconds"`
	Enabled         bool                            `json:"enabled"`
	// Notes says what the example does not do that the built-in does.
	Notes string `json:"notes"`
}

type sensorDoc struct {
	Template  *sensorTemplate   `json:"template,omitempty"`
	Sources   []string          `json:"sources"`
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Summary   string            `json:"summary"`
	Answers   string            `json:"answers"`
	Returns   string            `json:"returns"`
	Mechanism []sensorMechanism `json:"mechanism"`
	Interval  string            `json:"interval"`
	Timeout   string            `json:"timeout"`
	Cost      string            `json:"cost"`
	Caveat    string            `json:"caveat,omitempty"`
	// OnDemand sensors answer a specific request and are never collected
	// as inventory, so their absence from coverage is not a gap.
	OnDemand bool `json:"on_demand,omitempty"`
}

func sensorCatalog() []sensorDoc {
	docs := []sensorDoc{
		{Kind: string(proto.SensorActionLogs), Name: "Action run logs", Summary: "Console output and progress from one endpoint action run.", Answers: "What did this particular action write to stdout or stderr, and where did it stop?", Returns: "job_id, run_id, agent_id, timestamp, stage, message, exit_code", Mechanism: []sensorMechanism{{OS: "all", How: "Reads the agent’s retained deployment JSON logs and compressed segments, filtered to an explicit endpoint run ID. No command is executed."}}, OnDemand: true, Interval: "On demand from Deployment progress → View endpoint log sensor; never collected as inventory", Timeout: "15 seconds", Cost: "Bounded local archive read; returns up to 500 events and 256 KB.", Caveat: "Requires an online, upgraded agent and deploy.manage. Retention and command output limits apply; missing history cannot be recovered. Built-in collection runs in agent context. Server-side logs remain available while the endpoint is offline."},
		{
			Kind:    string(proto.SensorProcesses),
			Name:    "Processes",
			Summary: "Every process running right now, with CPU and memory.",
			Answers: "What is running on this machine, and what is using it up. The first thing anyone looks at when a box is behaving badly.",
			Returns: "pid, name, username, cpu_percent, mem_percent, mem_rss_mb",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "gopsutil, which reads the kernel's own process table directly — /proc on Linux, sysctl on macOS, the Windows process APIs. No shelling out, so no shell, no PATH, and nothing to quote wrong."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "30 seconds",
			Cost:     "Cheap. A table read, no child processes.",
			Caveat:   "A snapshot, not a history: a process that started and exited between two collections is invisible here.",
		},
		{
			Kind:    string(proto.SensorServices),
			Name:    "Services",
			Summary: "OS services and whether they are running.",
			Answers: "Is the thing that is supposed to be running actually running — and is it set to come back after a reboot.",
			Returns: "name, display_name, status, start_type",
			Mechanism: []sensorMechanism{
				{OS: "linux", How: "systemctl list-units --type=service --all, which reports each installed unit's state; rc-status -a on OpenRC (Alpine). Whether a service is enabled at boot is not read. Elsewhere, in most containers and on runit, s6 or dinit, the sensor is not supported and says so when asked (agent 1.47.0; before, every collection failed)."},
				{OS: "darwin", How: "launchctl list, which enumerates loaded launchd jobs along with their last exit status. Before agent 1.25.0 a label with a space was cut at the space."},
				{OS: "freebsd", How: "service -e for the rc.d services enabled in rc.conf, then each script's onestatus for whether it is running."},
				{OS: "windows", How: "EnumServicesStatusEx on the Service Control Manager, in the agent's own process (no PowerShell), with each service's start type from its Services registry key; the same state and start-type values Get-Service reports."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "30 seconds",
			Cost:     "One short-lived child process per collection.",
			Caveat:   "start_type is left empty rather than guessed where the platform's service manager does not expose it comparably.",
		},
		{
			Kind:    string(proto.SensorInstalledApps),
			Name:    "Installed applications",
			Summary: "What software is installed, and at what version.",
			Answers: "Who has this application, and who is on an old version of it. Also the backbone of the software catalog — package detection matches against this rather than running a separate check per package per device.",
			Returns: "name, version, publisher, executable, install date, last used (where the platform records one)",
			Mechanism: []sensorMechanism{
				{OS: "linux", How: "dpkg-query -W on Debian/Ubuntu (install date from the package's dpkg file-list mtime), rpm -qa on RHEL-family and SUSE (INSTALLTIME; from agent 1.13.0 also the epoch, source package, vendor and module stream, which matching vulnerabilities needs), the apk database on Alpine, and pacman's local database on Arch (%INSTALLDATE%). From agent 1.17.0 a package tool that has no packages, such as dpkg on Fedora, is passed over. From agent 1.29.0 a Debian package that was removed but not purged is left out"},
				{OS: "darwin", How: "reads each app bundle in /Applications and, from agent 1.25.0, its subfolders (three levels, at most 300 folders; before, only Utilities), without looking inside a bundle: its Info.plist (version, CFBundleExecutable; before agent 1.24.0 with plutil, which gave neither when the file holds a date or binary data; from agent 1.25.0 also for iPhone and iPad apps, whose Info.plist is in the app they wrap), the bundle's mtime as install date, and Spotlight's kMDItemLastUsedDate via mdls as last used"},
				{OS: "freebsd", How: "pkg query for each package's name, version and install time."},
				{OS: "windows", How: "reads the Uninstall registry keys (both 32- and 64-bit hives) in the agent's own process (no PowerShell) — the same source Add/Remove Programs uses — taking the executable from DisplayIcon and InstallDate, and last used from that executable's Prefetch file (when prefetch is enabled)"},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "30 seconds",
			Cost:     "Moderate. Enumerating packages on a large machine is the slowest of the cheap sensors.",
			Caveat:   "Only what the platform's own package/registry inventory knows about. Software dropped on disk without an installer will not appear.",
		},
		{
			Kind:    string(proto.SensorPatches),
			Name:    "Available patches",
			Summary: "OS updates that are available but not yet installed.",
			Answers: "How far behind is this machine, and is anything security-relevant outstanding. Drives the Patches module and the compliance view.",
			Returns: "name, current_version, new_version, severity, restart_required, category (Windows: driver | feature), driver (class, manufacturer, provider, model, date), target_product, target_version, hotpatch",
			Mechanism: []sensorMechanism{
				{OS: "linux", How: "apt list --upgradable on Debian/Ubuntu, leaving out held packages and updates Ubuntu is still phasing in, and read from the package index as it is: the agent runs apt-get update only when a patch list names repositories and before it installs patches, so an endpoint whose own apt timer is off shows what was known at the last refresh; dnf/yum check-update on RHEL-family; zypper list-updates on openSUSE Leap and SLES, and a simulated zypper dist-upgrade on Tumbleweed, both of which refresh the repositories; apk version on Alpine, after an apk update every four hours (from agent 1.46.0; before, it compared with whatever index was there, and showed nothing without one); pacman -Qu on Arch, against the sync databases as they are (the agent never runs pacman -Sy alone, which Arch warns sets up a partial upgrade). A patch list can scope this to specific repos instead of whatever the host has configured. On an LXC set up by the Proxmox VE community scripts, the app the script installed is also listed, as community-script:<app>: its installed version (/root/.<app>) against the latest GitHub release, or the version the script pins, read from the script its update command names. Applying it runs that update command unattended (PHS_SILENT=1) after the OS updates; it fetches and runs the script from GitHub, so inventory-and-patching mode refuses it."},
				{OS: "darwin", How: "softwareupdate -l, Apple's own update listing tool, which queries the Software Update catalogue the machine is pointed at."},
				{OS: "freebsd", How: "pkg version -vRl '<': packages with a newer version in the remote catalogue, which pkg refreshes when it is out of date, less the packages locked with pkg lock. Base system updates are read where the base system is packages too (FreeBSD 15 with pkgbase); those of freebsd-update are not. On TrueNAS CORE the check fails and says why: its updates are whole images from its own updater. On OPNsense packages are listed, and applying them is refused in favour of its firmware updater."},
				{OS: "windows", How: "the Windows Update Agent COM API directly — Microsoft.Update.Session, CreateUpdateSearcher, searching IsInstalled=0 and IsHidden=0, which returns software and driver updates alike. Deliberately not the PSWindowsUpdate module, which is not installed by default, so this works on a stock Windows box with no prerequisites. Each update is classified: a driver (IUpdate.Type 2, or the Drivers classification) is reported as category driver with its device class, manufacturer, provider, model and driver date from IWindowsDriverUpdate, and its version from the title; a feature update (the Upgrades classification, or a \"Feature update to Windows\" title) as category feature with the target product and version read from its title; a security update titled as a hotpatch, that Windows does not say always restarts, is marked hotpatch. Severity is security when Microsoft gave the update a severity rating or classified it under Security Updates; an agent before 1.49.0 looks at the rating alone, which some security updates do not have."},
			},
			Interval: "the agent's sensor interval (15 minutes by default), plus an immediate republish after patches are applied",
			Timeout:  "10 minutes — its own budget, not the 30 seconds every other sensor gets",
			Cost:     "The most expensive sensor by a wide margin. It talks to Microsoft Update or your WSUS, or refreshes the repositories of dnf, zypper or apk.",
			Caveat:   "A cold Windows Update search regularly exceeds thirty seconds, which is why this sensor has a ten-minute budget of its own. It shared the common 30-second budget until 2026-09-09 and was being killed on nearly every tick, so the console showed no patch list for Windows machines at all.",
		},
		{
			Kind:    string(proto.SensorPatchStatus),
			Name:    "Patch check status",
			Summary: "Whether the last check for pending updates worked, and if not, why and since when.",
			Answers: "Is this device's patch list current, or is it the last list from before its checks started failing.",
			Returns: "ok, error, timed_out, checked_at, failing_since; holds (Windows: the versions Microsoft holds the device back from, with their safeguard IDs and reason)",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "Published by the agent after every Available patches check (the sensor tick, the republish after a patch job, Rescan now) with that check's outcome; it runs nothing of its own. The server fills in failing_since from the previous status."},
				{OS: "windows", How: "Holds: GStatus under HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Appraiser\\GWX says whether a safeguard hold is in effect, and TargetVersionUpgradeExperienceIndicators next to it which versions, IDs and reason. Windows refreshes them itself, so a lifted hold can stay for a while."},
			},
			Interval: "with every Available patches check",
			Timeout:  "none of its own; a check that hits the Available patches budget is reported as timed out",
			Cost:     "None beyond the patches check it reports on.",
			Caveat:   "Agents from 0.58.0 publish it. For older agents only Rescan now records a failure, from the server's side.",
		},
		{
			Kind:    string(proto.SensorDisks),
			Name:    "Disks",
			Summary: "Mounted filesystems and how full they are.",
			Answers: "What is about to run out of space. The single most common preventable outage.",
			Returns: "mountpoint, fstype, total, used, free, used_percent",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "gopsutil partition and usage calls, which use the platform's native statfs/GetDiskFreeSpaceEx rather than parsing df output."},
				{OS: "linux", How: "Home Assistant OS add-on: the Supervisor's /host/info disk_total/disk_used: the add-on container mounts none of the host's filesystems, so the data partition is reported as one disk."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "30 seconds",
			Cost:     "Cheap.",
		},
		{
			Kind:    string(proto.SensorNetwork),
			Name:    "Network interfaces",
			Summary: "Interfaces, addresses and MACs on this machine.",
			Answers: "Where is this machine on the network, and what is it called there. Also how a device is matched to an inventory record when its name or IP has changed.",
			Returns: "name, mac, addresses, mtu, up; on wired cards wake_on_lan (yes, no or unknown: whether the card is set to wake the machine on a magic packet), and wake_relay_ipv6 where the agent can wake others over IPv6; gateways: the address of each default gateway on the interface, and its MAC address where known; on_link: the IPv6 network of an address that came without one (a DHCPv6 lease is a /128)",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "gopsutil interface enumeration over the OS network stack."},
				{OS: "linux", How: "Wake-on-LAN: the ETHTOOL_GWOL ioctl, the flags ethtool prints. Unknown without root or where the driver does not answer, as in most virtual machines."},
				{OS: "windows", How: "Wake-on-LAN: Get-NetAdapterPowerManagement and the device's permission to wake the computer (MSPower_DeviceWakeEnable), asked at most once an hour. Unknown when Windows leaves the settings undefined."},
				{OS: "darwin", How: "Wake-on-LAN: pmset's womp setting on mains power, which covers the whole Mac, for the wired ports networksetup lists. Asked at most once an hour."},
				{OS: "linux", How: "Gateways: the default routes of the main table in /proc/net/route and /proc/net/ipv6_route, one per interface when a route is spread over several."},
				{OS: "windows", How: "Gateways: GetAdaptersAddresses. An IPv6 gateway's MAC address is asked of the neighbour table (GetIpNetEntry2), because arp lists IPv4 only."},
				{OS: "darwin", How: "Gateways: the default routes in netstat -rn."},
				{OS: "all", How: "On-link IPv6 networks: the routes that go to no router, from /proc/net/ipv6_route, netstat -rn or GetIpForwardTable2. Read only when an address came without its network."},
				{OS: "all", How: "A gateway's MAC address is what the neighbour table (ip neigh, arp, ndp) already holds. Nothing is sent to find it, so it can be missing."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "30 seconds",
			Cost:     "Cheap.",
		},
		{
			Kind:    string(proto.SensorUsers),
			Name:    "Logged-in users",
			Summary: "Who is signed in, from where, and since when.",
			Answers: "Is anyone actually using this machine — which is the question you want answered before rebooting it.",
			Returns: "user, terminal, host, started; on Windows also session_id and state (Active or Disc), which shadowing a session needs",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "gopsutil's logged-in user list (utmp on Unix); quser on Windows, which also gives each session's id and state (names with non-ASCII characters need agent 1.24.0). Where Windows has no quser, agent 1.25.0 asks the Remote Desktop Services API for the same. Where Linux keeps no utmp, agent 1.38.0 asks systemd-logind (loginctl)."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "30 seconds",
			Cost:     "Cheap.",
		},
		{
			Kind:    string(proto.SensorDirectory),
			Name:    "Directory",
			Summary: "Domain membership (Active Directory, Entra ID) and the signed-in users' accounts and groups.",
			Answers: "Is this machine in the domain, where (OU, site, domain controller), and who is signed in: their groups, whether the account is enabled or locked, how old the password is, when they last logged on.",
			Returns: "joined, kind (ad, entra, hybrid, workgroup), domain, site, dc, computer_dn, computer_ou, entra_tenant, users[] (name, upn, display_name, email, title, department, manager, groups, enabled, locked, password_last_set, last_logon)",
			Mechanism: []sensorMechanism{
				{OS: "windows", How: "Win32_ComputerSystem for domain membership and dsregcmd /status for Entra ID; then an LDAP search of Active Directory as the computer account (any domain member may read it, so no credentials are configured) for the computer's DN and each signed-in user's attributes and direct group memberships. The domain controller is the one nltest names. Locked is msDS-User-Account-Control-Computed, so an expired lockout does not count (agents before 1.24.0 read lockoutTime, which stays set until the next sign-in). Signed-in users come from quser. A local account is described from Get-LocalUser and its local groups."},
				{OS: "linux", How: "realm list for the joined domain (realmd/SSSD); each signed-in user's groups from id -Gn and name from getent passwd. Account policy (lockout, password age) stays in the directory and is not read."},
				{OS: "darwin", How: "dsconfigad -show for an Active Directory binding; each signed-in user (and the console user) from id and dscl. Agents before 1.24.0 split group names at their spaces."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "60 seconds",
			Cost:     "One PowerShell start and a few LDAP lookups on Windows; a handful of commands elsewhere.",
		},
		{
			Kind:    string(proto.SensorBackups),
			Name:    "Backups",
			Summary: "On a Proxmox VE node: every guest's latest backup, how many are kept, where, and whether a backup job covers it.",
			Answers: "When was this virtual machine or container last backed up, is that backup verified, and is it in a backup job at all — joined to the Mustra endpoint running inside the guest.",
			Returns: "vmid, name, type, status, node, macs, covered, jobs, last_backup, last_storage, last_size_bytes, last_verified, backups, storages, last_job_status, last_job_end",
			Mechanism: []sensorMechanism{
				{OS: "linux", How: "Only where /usr/bin/pvesh exists (a Proxmox VE node), as root: the node's qemu and lxc guests and their network cards, the backup storages' contents (Proxmox Backup Server, directories, NFS…), the node's last vzdump task, and the vzdump jobs in /etc/pve/jobs.cfg. Shared storages list the whole cluster's backups; each node reports only its own guests. A storage that is out of reach counts with what it last held."},
				{OS: "windows", How: "Not collected (reports nothing)."},
				{OS: "darwin", How: "Not collected (reports nothing)."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "3 minutes",
			Cost:     "A few pvesh calls per guest on Proxmox nodes; nothing elsewhere.",
			Caveat:   "Backups made outside Proxmox VE (inside the guest, or another tool) are not seen.",
		},
		{
			Kind:    string(proto.SensorContainers),
			Name:    "Containers",
			Summary: "What the Docker and Podman engines on a host run, users' own engines included, and which images have an update.",
			Answers: "Which containers are behind, on which hosts, and what would they move to. It reports and never pulls or recreates anything.",
			Returns: "id, name, image, image_digest, image_digests, engine, engine_user, state, status, compose_project, compose_service, compose_file, source, image_version, update, update_detail, latest_digest, newer_tag, newer_tag_in_major, checked_at",
			Mechanism: []sensorMechanism{
				{OS: "linux", How: "GET requests to the engine's API on /var/run/docker.sock and /run/podman/podman.sock, and on /run/user/<uid>/docker.sock and /run/user/<uid>/podman/podman.sock of each signed-in user: the container list and each image's digests and its source and version labels. For each image in use, a HEAD request to its registry for the tag's current digest and, for a version tag such as 16.4, the repository's tag list. Environment variables, commands and mounts are never read. A user's socket is used only if it is a real socket that user owns; what it answers is that user's claim, limited in size and time and labelled with the user's name."},
				{OS: "darwin", How: "The same on /var/run/docker.sock and on each user's own engines: Docker Desktop (~/.docker/run/docker.sock), Colima (~/.colima/<profile>/docker.sock and ~/.config/colima/<profile>/docker.sock) and Podman machine (podman/*-api.sock in the user's temporary folder). A user's socket is used only if that user owns it, every folder on the way is not a link, and the process answering runs as that user; its containers carry the user's name. When the default socket leads to a user's engine, it is treated as that user's."},
				{OS: "windows", How: "The same requests on Docker's named pipe, \\\\.\\pipe\\docker_engine (Docker Engine and Docker Desktop). When the pipe was not made by the system or an administrator, the containers are labelled with the account that made it."},
			},
			Interval: "the agent's sensor interval (15 minutes by default); each registry is asked about an image every 6 to 7 hours",
			Timeout:  "2.5 minutes; images the time did not reach are checked on the next run",
			Cost:     "A few local API calls, plus one or two HTTPS requests per image when its check is due. This is the only built-in sensor that contacts a third party: the registries the host's images came from. Turn it off in a client profile, or run the agent with --no-container-update-checks, which a profile cannot undo.",
			Caveat:   "An endpoint's registry checks are anonymous. For a private registry, store its login under Containers: the server then checks those images itself, and the login never goes to an endpoint. Private images without one report check_failed rather than up to date. Plain-http registries and registries with a private certificate authority fail the same way. A user's own engine is read only while its socket exists, which usually means while the user is signed in; on macOS that takes agent 1.12.0. A locally built image named like a public one is compared with the public one. Version tags are compared only with tags of the same shape.",
		},
		{
			Kind:    string(proto.SensorSBOM),
			Name:    "Software bill of materials",
			Summary: "The libraries inside installed software: npm, Python, Java, Go, .NET, Ruby, PHP, Rust and Conda components found on disk, and what is installed in the images of running containers.",
			Answers: "Which endpoints carry a given library at a given version, wherever it is bundled: the log4j-core inside a vendor's fat jar, the node_modules an Electron app ships, the Go modules compiled into a binary. Feeds the vulnerability scan and the CycloneDX and SPDX exports.",
			Returns: "ecosystem, name, version, purl, path, owner, kind, license, managed; per scan: scanned_at, duration_ms, files_examined, truncated, truncated_reason, errors, roots; per container image: id, engine, engine_user, names, containers, os_id, os_version, packages, components, incomplete, changed",
			Mechanism: []sensorMechanism{
				{OS: "linux", How: "Walks / (less /proc, /sys, /dev, /run, /tmp, caches, logs, /mnt, /media, snaps and container engines' storage) and every mount that is not network or virtual (read from /proc/self/mountinfo). Reads node_modules/*/package.json, or package-lock.json, yarn.lock and pnpm-lock.yaml where there is no node_modules, *.dist-info/METADATA and *.egg-info, META-INF/maven/**/pom.properties and MANIFEST.MF inside .jar/.war/.ear (and archives inside them, three levels deep), Go build info from executables (debug/buildinfo), the dependency list cargo auditable stores in Rust executables (the .dep-v0 section), *.deps.json, specifications/*.gemspec (and, from agent 1.49.0, specifications/default/*.gemspec, the gems that come with Ruby), vendor/composer/installed.json and conda-meta/*.json. Runs on one thread at nice 19 and the idle I/O class. Nothing found is executed. On every platform, for each image a running container uses (agent 1.12.0): one read of a container's filesystem from the engine's API (/containers/<id>/export) as a stream, for its os-release, its dpkg, apk and rpm databases and the same language manifests; only a program or archive too large for memory goes through a temporary file, deleted at once. An image is read once per image ID."},
				{OS: "darwin", How: "The same parsers over /Applications, /Library, /usr/local, /opt and /Users (less caches, mail, photo and media libraries), skipping network and virtual mounts from getfsstat. The scanning thread runs in the Darwin background band, which throttles its disk I/O."},
				{OS: "windows", How: "The same parsers over Program Files, Program Files (x86), ProgramData and the system drive's Users folder (less temp, browser cache and Store app data), refusing roots on network drives. Go and Rust binaries are .exe files. The scanning thread runs in background processing mode, which lowers its I/O and memory priority."},
			},
			Interval: "once a day, or as a client profile or --sbom-interval says; 10 minutes or more after the agent starts, and when an operator asks for a rescan",
			Timeout:  "15 minutes; a scan that reaches it reports what it found, marked truncated",
			Cost:     "Disk reads across the searched roots, bounded by 3 million directory entries, 25,000 components, 4 MB per manifest, 64 MB per archive inside an archive and 512 MB per binary, at background priority. The report is published once per scan.",
			Caveat:   "Finds what ecosystems leave on disk, not what is loaded in memory: a library shaded without its pom.properties is named from its manifest or file name, or not at all, and a statically linked C library is invisible. Components under /usr (outside /usr/local) on Linux are the distribution's and are left out of vulnerability matching, which covers them through the OS package. Conda packages are listed but not matched: OSV has no such ecosystem. Rust programs are read only when built with cargo auditable, and only their crates from crates.io are listed. Roots, exclusions and the interval come from a client profile or from --sbom-roots, --sbom-exclude and --sbom-interval; a flag wins over the profile, and exclusions add up. Software Apple ships on the sealed system volume, and on Windows files that only TrustedInstaller can write, are the operating system's and left out of matching too (agent 1.12.0). Images are matched for the distributions the vulnerability scan covers and the language ecosystems; others are listed and marked as not matched. An image that could not be read to its end says so. Turn image reading off with --no-container-image-scan.",
		},
		{
			Kind:    string(proto.SensorLocalAdmins),
			Name:    "Local administrators",
			Summary: "Every principal that can administer the endpoint.",
			Answers: "Who could take this machine over — the endpoint half of Impact. Paired with the directory, it becomes who can reach what from here.",
			Returns: "name, domain, sid, kind, source, via",
			Mechanism: []sensorMechanism{
				{OS: "windows", How: "NetLocalGroupGetMembers on BUILTIN\\Administrators (found by its SID, since the name is localised), in the agent's own process: each member's SID, whether it is a user or a group, and whether it is builtin, local or from the domain. On a domain controller the same call returns the domain's Administrators group."},
				{OS: "linux", How: "uid 0 accounts in /etc/passwd; members of the sudo, wheel and admin groups (including by primary group); user and %group grants in /etc/sudoers and the files of /etc/sudoers.d that sudo reads, with User_Alias names replaced by their members. SUSE's rule for ALL, which asks for root's password (Defaults targetpw), is left out from agent 1.46.0. The command list after a grant is not interpreted."},
				{OS: "darwin", How: "dscl's GroupMembership and NestedGroups of /Groups/admin, plus root. A nested group is listed by name (agent 1.24.0), or by its GUID when the directory does not answer."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "45 seconds on Windows, 20 on macOS, immediate on Linux (file reads)",
			Cost:     "Cheap. One API call on Windows.",
		},
		{
			Kind:    string(proto.SensorSecurityPosture),
			Name:    "Security posture",
			Summary: "The endpoint's own protective controls: firewall, disk encryption, antimalware, application control, and whether RDS shadowing can work.",
			Answers: "Is this machine protected — and across the fleet, what share is. The coverage numbers on Enforce, the fields behind \"encrypted laptops\" groups, and the source of BitLocker recovery-key escrow.",
			Returns: "firewall_engine, firewall_enabled, firewall_profiles, encryption_engine, os_volume_encrypted, volumes, antivirus_engine, antivirus_enabled, antivirus_realtime, antivirus_signature_age_hours, antivirus_tamper_protected, antivirus_cloud_level, app_control_engine, app_control_mode, app_control_collections, remote_shadow (Windows: mode, source, firewall_rule, service, ready, reason)",
			Mechanism: []sensorMechanism{
				{OS: "windows", How: "One PowerShell pass over the same APIs the typed Enforce policies check: Get-NetFirewallProfile -PolicyStore ActiveStore (what applies once Group Policy is merged in; agents before 1.24.0 read the machine's own settings), Get-BitLockerVolume (with the recovery passwords, which the server encrypts and strips before the snapshot is stored), Get-MpComputerStatus and Get-MpPreference, and Get-AppLockerPolicy -Effective (the machine's own rules together with those from Group Policy; agents before 1.27.0 read the local policy only; a collection that is not configured and has no rules does not count towards the mode). Remote shadowing reads the Shadow value from the Terminal Services policy key (or the RDP-Tcp default), whether the Remote Desktop rule for RdpSa.exe is enabled, and whether TermService runs; the Jump menu uses it to say shadowing is off before anyone tries. Each probe is isolated, so a missing module blanks only its own section."},
				{OS: "linux", How: "ufw status, firewall-cmd --state, an nftables chain that filters incoming traffic (it drops by default or has a rule), or iptables rules — whichever is in use, else the first of ufw, firewalld, nftables and iptables that is installed. Beside a ufw or firewalld that is switched off, nftables and iptables count only when they refuse what no rule allows (from agent 1.46.0; before, the first one installed decided); LUKS from the lsblk device tree; the OS volume counts as encrypted when any device under the one findmnt names for / is encrypted, so LVM or btrfs subvolumes over LUKS count. No antimalware or application-control model: reported as none, not off."},
				{OS: "darwin", How: "socketfilterfw --getglobalstate and fdesetup status. XProtect is reported as always-on antimalware; there is no AppLocker equivalent."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "90 seconds on Windows (four modules), 20 seconds elsewhere",
			Cost:     "Moderate on Windows: one PowerShell start that loads four modules. Cheap elsewhere.",
			Caveat:   "BitLocker recovery passwords travel inside the snapshot over the agent's TLS channel and are stored only in the encrypted escrow table; if the server has no credential encryption key configured, they are discarded with a warning rather than stored in the clear.",
		},
		{
			Kind:    string(proto.SensorHotpatch),
			Name:    "Hotpatch",
			Summary: "Whether a Windows endpoint can receive hotpatches, security updates that need no restart, and whether it is enrolled.",
			Answers: "Which Windows machines will take this month's security update without a restart, which could if something were fixed (VBS, edition, build, CHPE on Arm64), and which are enrolled. The Patches page's Hotpatch column and filter read it.",
			Returns: "edition, product_name, build, display_version, arch, server, vbs (off | enabled | running | unknown), chpe_disabled (Arm64), enrolled, eligible, reasons, errors",
			Mechanism: []sensorMechanism{
				{OS: "windows", How: "One PowerShell pass: EditionID, CurrentBuildNumber, UBR, DisplayVersion and InstallationType from HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion; VirtualizationBasedSecurityStatus from Win32_DeviceGuard (root\\Microsoft\\Windows\\DeviceGuard); HotPatchRestrictions under Session Manager\\Memory Management (CHPE off on Arm64); enrolment from the AllowRebootlessUpdates value under HKLM\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\Update, which a Windows quality update policy with hotpatch allowed sets, or on Windows Server the Hotpatch.amd64/arm64 key under ...\\CurrentVersion\\Update\\TargetingInfo\\DynamicInstalled. Eligible applies Microsoft's published prerequisites to those readings: Windows 11 Enterprise or Education (or Enterprise multi-session), version 24H2 (build 26100) or later; Windows Server 2025, or 2022 Datacenter: Azure Edition; VBS running; x64 or Arm64 with CHPE off."},
				{OS: "linux", How: "Not collected: hotpatching as described here is a Windows Update mechanism, so the agent starts no loop for it."},
				{OS: "darwin", How: "Not collected: hotpatching as described here is a Windows Update mechanism, so the agent starts no loop for it."},
			},
			Interval: "the agent's sensor interval (15 minutes by default), Windows only",
			Timeout:  "1 minute",
			Cost:     "Cheap: one PowerShell start, three registry reads and one WMI query.",
			Caveat:   "The licence (Windows 11 Enterprise E3/E5, Education A3/A5, Microsoft 365 Business Premium and the like) and whether the device is on the current quarterly baseline cannot be seen on the device, so an eligible, enrolled endpoint can still be offered the ordinary update that needs a restart. Microsoft documents the AllowRebootlessUpdates policy by name, not the registry location the agent reads it from, so enrolment through some other route may read as not enrolled. Windows Server hotpatching also needs Azure or Azure Arc, which the agent does not check.",
		},
		{
			Kind:    string(proto.SensorStability),
			Name:    "Stability",
			Summary: "How many programs crashed and how many services were restarted by the service manager in the last 24 hours.",
			Answers: "Which machines have a program that keeps crashing or a service that keeps falling over, before somebody reports it. Anomalies compares each endpoint with its own normal; the counts can also be used in groups.",
			Returns: "crashes and service_restarts, each with the hours it covers, its source and the ten names with the most; or, instead of a count, why it is not available. crashes_capped and restarts_capped mark a count that is a lower bound",
			Mechanism: []sensorMechanism{
				{OS: "linux", How: "Crashes: what systemd-coredump logged to the journal, read with journalctl. On a host without it, the kernel's own log lines about programs it killed (segfault, general protection, invalid opcode), which miss programs that abort, and which the kernel drops when there are many. Not available in a container, whose crashes the kernel reports to the host, without root, or without a systemd journal."},
				{OS: "linux", How: "Service restarts: the rise of systemd's NRestarts since the last look, for every service. It counts restarts made by a unit's Restart= setting, not a person's systemctl restart. Not available without systemd, or on versions before 235."},
				{OS: "windows", How: "Crashes: Application Error event 1000 in the Application log. Hangs and Windows Error Reporting's other reports are not counted."},
				{OS: "windows", How: "Service restarts: Service Control Manager event 7031 in the System log, where the recovery action was to restart the service. A service that is not set to restart logs another event and is not counted."},
				{OS: "darwin", How: "Crashes: the crash reports in /Library/Logs/DiagnosticReports and in each user's own, by the first line of each file only. macOS keeps a limited number for each program, so a program that crashes all day can be counted low."},
				{OS: "darwin", How: "Service restarts: how often launchd has run each daemon in /Library/LaunchDaemons that it is told to keep alive (runs in launchctl print), at most 64. Apple's own daemons are not covered, and Apple does not promise the format of that output."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "30 seconds",
			Cost:     "Cheap: it reads what was logged since the last time, at most 5,000 events, and asks the service manager once (on macOS once per daemon).",
			Caveat:   "Program and service names and counts only: never a dump, an argument or a path. Restarts from before the agent first looked have no time, so that count starts then and covers 24 hours a day later. An endpoint is only judged for anomalies on counts that cover the full 24 hours. Agents before 1.10.0 do not report this.",
		},
		{
			Kind:    string(proto.SensorHardware),
			Name:    "Hardware",
			Summary: "CPU, memory and machine model.",
			Answers: "What is this machine, physically. Drives package requirements — a package needing 4 GB of RAM is reported Not Applicable on a 2 GB box rather than failing halfway through installing.",
			Returns: "cpu model, cores, total memory, vendor/model",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "gopsutil host and cpu information."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "30 seconds",
			Cost:     "Cheap, and near-static — it rarely changes between collections.",
		},
		{
			Kind:    string(proto.SensorPrivileges),
			Name:    "Privileges and platform protections",
			Summary: "What the agent can do here, and which OS protections are on.",
			Answers: "Whether an action will actually succeed on this endpoint before you deploy it, and whether the machine's own defences are enabled.",
			Returns: "elevated, protections and their state",
			Mechanism: []sensorMechanism{
				{OS: "linux", How: "reads /proc/self status and capabilities to determine effective privilege."},
				{OS: "darwin", How: "csrutil status for System Integrity Protection, and profiles status for MDM enrolment."},
				{OS: "windows", How: "inspects the process token's privileges. A LocalSystem token holds SeDebugPrivilege, SeBackupPrivilege and the rest, but they arrive disabled — the agent enables them at startup, because until AdjustTokenPrivileges is called the kernel behaves as though it lacks them."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "30 seconds",
			Cost:     "Cheap.",
		},
		{
			Kind:    string(proto.SensorNeighbors),
			Name:    "Network neighbours",
			Summary: "Hosts this machine has recently talked to, from its ARP/NDP table.",
			Answers: "What is on my network that mustra does not manage. Across a fleet the union of these tables covers a network surprisingly completely, because anything that talks to anything shows up in somebody's table.",
			Returns: "ip, mac, interface",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "reads the kernel's existing ARP/NDP neighbour table. This puts ZERO packets on the wire — no sweep, no SYNs, nothing an IDS will flag. IPv6 neighbours are read by agents from 1.27.0, at most 1000 of them, link-local ones last; Hunt matches them, Discover lists IPv4 only."},
				{OS: "linux", How: "ip neigh, else arp or /proc/net/arp, which hold IPv4 only."},
				{OS: "windows", How: "arp -a for IPv4 and GetIpNetTable2 for IPv6."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "30 seconds",
			Cost:     "Effectively free, and invisible to network monitoring.",
			Caveat:   "Only shows hosts this machine has recently communicated with. A device nobody talks to is invisible — which is the trade for not scanning.",
		},
		{
			Kind:    string(proto.SensorCertificates),
			Name:    "Certificates",
			Summary: "X.509 certificates on disk, in the OS certificate store, and served by local TLS services, and when they expire.",
			Answers: "What is going to expire, and which machine and path it lives on. Certificates fail on a date, silently, and almost always on the host nobody remembers owning.",
			Returns: "path, subject, issuer, not_after, days remaining",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "walks only the paths that conventionally hold certificates (including Proxmox's /etc/pve and /etc/proxmox-backup), with depth and count bounds — 'search the filesystem for certificates' on a fileserver is a good way to turn a sensor into an outage. Parses the certificates, which are public by definition; private keys are never read. Then connects to local listening ports that conventionally serve TLS (443, 8443, 8006, 8007, 636, 5986 and a few more), at most 20, and records the certificate each presents as tls://address:port."},
				{OS: "windows", How: "also reads the LocalMachine Personal, Web Hosting and Remote Desktop certificate stores with CertOpenStore/CertEnumCertificatesInStore in the agent's own process, read-only (paths shown as Cert:\\LocalMachine\\…); the Root and intermediate stores are trust stores and are skipped."},
				{OS: "darwin", How: "also reads the System keychain with `security find-certificate`; the bundled system roots are not read."},
				{OS: "freebsd", How: "walks /etc/ssl, /usr/local/etc, /var/etc (OPNsense and pfSense), /var/db/acme and /etc/certificates (TrueNAS CORE). Agents before 1.45.0 looked only in Linux's folders."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "3 minutes; a check that needs longer sends nothing, rather than a list with certificates missing",
			Cost:     "Bounded filesystem walk over a small set of known directories.",
			Caveat:   "A certificate stored somewhere unconventional will not be found. The bound is deliberate.",
		},
		{
			Kind:    string(proto.SensorPerformance),
			Name:    "Performance",
			Summary: "A counted summary of CPU, memory and load, sampled on the endpoint.",
			Answers: "Is this machine healthy, and how often has it been unhealthy lately.",
			Returns: "sample count, averages, and counts of samples over threshold",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "gopsutil samples into an in-memory ring buffer on the endpoint; only a summary is sent. Shipping a raw sample every 15 seconds would put roughly 5,700 rows per endpoint per day into Postgres to answer a question nobody asks in that form."},
			},
			Interval: "its own reporting interval, independent of the other sensors",
			Timeout:  "30 seconds",
			Cost:     "Continuous light sampling on the endpoint; one small message per report.",
			Caveat:   "The ring buffer is in memory, so it resets when the agent restarts. An agent that just restarted genuinely has no history to report.",
		},
		{
			Kind:    string(proto.SensorIntegrity),
			Name:    "File integrity",
			Summary: "Hashes of a watched set of files, so changes can be diffed.",
			Answers: "Has anything changed in the places that matter since last time.",
			Returns: "path, hash, size, modified time",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "hashes a bounded watched set and reports the current state. The server diffs consecutive snapshots — change detection belongs there, not on the endpoint. This is periodic baselining rather than real-time event monitoring (inotify / ReadDirectoryChangesW), which needs no kernel interface, no watch descriptors, and cannot miss a change that happened while the agent was down — exactly when interesting changes happen."},
			},
			Interval: "the agent's sensor interval (15 minutes by default)",
			Timeout:  "5 minutes; a check that needs longer sends nothing, rather than a list with files missing",
			Cost:     "Hashing cost scales with the watched set, which is why it is bounded.",
			Caveat:   "Periodic, so it reports that something changed between two collections, not the moment it changed or how many times. An endpoint hashes at most 3,000 files in watched folders; from agent 1.33.0 it says where its list ends, and Integrity Monitor shows which endpoints leave files out. A watched folder that is itself a link is read through it from agent 1.36.0; older agents watch only the link. On FreeBSD, master.passwd, rc.conf and rc.d scripts, crontabs, sudoers and package sources are watched from agent 1.44.0.",
		},
		{
			Kind:    string(proto.SensorSaaS),
			Name:    "SaaS experience",
			Summary: "How the web apps in the SaaS library perform in this endpoint's Chrome or Edge: page timings, HTTP errors and script errors, per app per five minutes.",
			Answers: "Is Salesforce slow for everyone or only on these laptops; which app's pages fail most; did the experience change after a network or proxy change. Feeds the SaaS Experience page's scores.",
			Returns: "app, browser, window_start, navigations, ttfb_p75_ms, load_p75_ms, errors, js_errors (the cached last batch; the full histograms go to SaaS Experience)",
			Mechanism: []sensorMechanism{
				{OS: "all", How: "Not collected by the agent. A Manifest V3 browser extension (extension/saas-monitor), force-installed by policy, reads the Navigation Timing entry of each top-level page load on an allow-listed app's domain (TTFB, DOMContentLoaded, load), times changes of view inside the page from the click to the last element added, counts uncaught errors and unhandled rejections on those pages, and counts main-frame and XHR/fetch responses by status class with the webRequest API, without blocking or reading bodies. It aggregates per app per five minutes in the browser and hands the aggregates to the agent through Chrome native messaging: the browser starts this agent binary as the signed-in user, which passes them to the running agent over its loopback Self Service listener. The agent publishes them on its durable outbox."},
				{OS: "windows", How: "The native messaging host is registered under HKLM\\SOFTWARE\\Google\\Chrome, Microsoft\\Edge and Chromium\\NativeMessagingHosts, with its manifest beside the agent binary."},
				{OS: "darwin", How: "The host manifest is written to /Library/Google/Chrome, /Library/Microsoft/Edge and /Library/Application Support/Chromium NativeMessagingHosts."},
				{OS: "linux", How: "The host manifest is written to /etc/opt/chrome, /etc/chromium and /etc/opt/edge native-messaging-hosts."},
				{OS: "freebsd", How: "Not supported: the agent registers no native messaging host there, so nothing is reported."},
			},
			Interval: "every five minutes while the browser runs and an allow-listed app is used; nothing is sent otherwise",
			Timeout:  "10 seconds per hand-off from the browser to the agent",
			Cost:     "Negligible on the endpoint: a timing read per page load and a counter per request in the browser, one short-lived host process every five minutes. Off by default; turned on under SaaS Experience → Setup.",
			Caveat:   "Only Chrome, Edge and Chromium with the extension installed, and only apps whose domains are in the library: everything else, and every incognito window, is ignored. Only the app's ID and the library domain that matched leave the browser, never a URL path, query, page title, content or form data. Changes of view inside a single-page app need extension 1.1.0 and agent 1.15.0; one that does not come to rest within 20 seconds is not timed. Force-installing an extension not from a store is honoured on Windows only for domain-joined or MDM-managed machines, and on macOS only from an MDM profile; Linux has no such restriction. Needs the Self Service listener (--self-service-addr), which the host reaches the agent through.",
		},
	}
	for i := range docs {
		docs[i].Sources = sensorSourceFiles(docs[i].Kind)
		data, err := sensorTemplates.ReadFile("sensor_templates/" + docs[i].Kind + ".json")
		if err != nil {
			continue
		}
		var template sensorTemplate
		if json.Unmarshal(data, &template) != nil {
			continue
		}
		template.Name = docs[i].Name + " (custom)"
		template.Description = "Based on built-in " + docs[i].Name + ". " + template.Notes
		docs[i].Template = &template
	}
	return docs
}

func sensorSourceFiles(kind string) []string {
	switch proto.SensorKind(kind) {
	case proto.SensorActionLogs:
		return []string{"action_logs.go"}
	case proto.SensorProcesses, proto.SensorServices, proto.SensorInstalledApps:
		return []string{"sensors.go"}
	case proto.SensorNetwork:
		return []string{"inventory.go", "gateways.go", "gateways_windows.go"}
	case proto.SensorDisks, proto.SensorUsers, proto.SensorHardware:
		return []string{"inventory.go"}
	case proto.SensorPatches, proto.SensorPatchStatus:
		return []string{"patches.go", "winupdate.go", "patchlist.go", "freebsd.go", "communityscripts.go"}
	case proto.SensorHotpatch:
		return []string{"hotpatch.go", "hotpatch_windows.go"}
	case proto.SensorStability:
		return []string{"stability.go", "stability_linux.go", "stability_windows.go", "stability_darwin.go", "stability_unix.go"}
	case proto.SensorPrivileges:
		return []string{"privileges_linux.go", "privileges_darwin.go", "privileges_windows.go"}
	case proto.SensorNeighbors:
		return []string{"neighbors.go"}
	case proto.SensorCertificates:
		return []string{"certificates.go", "certificates_sources.go"}
	case proto.SensorPerformance:
		return []string{"performance.go"}
	case proto.SensorIntegrity:
		return []string{"integrity.go", "integrity_unix.go", "integrity_windows.go"}
	case proto.SensorLocalAdmins:
		return []string{"localadmins_windows.go", "localadmins_unix.go", "localadmins_darwin.go"}
	case proto.SensorDirectory:
		return []string{"directory.go"}
	case proto.SensorBackups:
		return []string{"backups.go"}
	case proto.SensorContainers:
		return []string{"containers.go", "containers_engines_linux.go", "containers_engines_windows.go", "../imageregistry/registry.go"}
	case proto.SensorSBOM:
		return []string{"sbom.go", "sbom_parsers.go", "sbom_linux.go", "sbom_darwin.go", "sbom_windows.go"}
	case proto.SensorSaaS:
		return []string{"saas.go", "saas_host.go"}
	case proto.SensorSecurityPosture:
		return []string{"posture.go", "posture_windows.go", "posture_linux.go", "posture_darwin.go"}
	}
	return nil
}

// sensorSourceFile is an entry of what GET
// /api/sensors/builtin/{kind}/source answers.
type sensorSourceFile struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

// sensorSourceResponse is what GET /api/sensors/builtin/{kind}/source
// answers.
type sensorSourceResponse struct {
	Sources []sensorSourceFile `json:"sources"`
}

func (s *Server) handleSensorSource(w http.ResponseWriter, r *http.Request) {
	files := sensorSourceFiles(r.PathValue("kind"))
	if len(files) == 0 {
		http.NotFound(w, r)
		return
	}
	sources := []sensorSourceFile{}
	for _, name := range append(files, "sensor_loop.go") {
		name = path.Join("internal/agent", name)
		data, err := mustra.SensorSources.ReadFile(name)
		if err != nil {
			http.Error(w, "collector source unavailable", 500)
			return
		}
		sources = append(sources, sensorSourceFile{Name: name, Code: string(data)})
	}
	writeJSONResponse(w, sensorSourceResponse{Sources: sources})
}

// listSensorsResponse is what GET /api/sensors answers.
type listSensorsResponse struct {
	AgentCount     int                       `json:"agent_count"`
	AgentCountByOS map[string]int            `json:"agent_count_by_os"`
	Coverage       []store.SensorCoverageRow `json:"coverage"`
	Sensors        []sensorDoc               `json:"sensors"`
}

// handleListSensors returns the catalog alongside live fleet coverage, so
// the page answers both "what does this sensor do" and "is it actually
// working right now" -- a sensor whose description is perfect and whose
// last collection was nine days ago is still broken.
func (s *Server) handleListSensors(w http.ResponseWriter, r *http.Request) {
	docs := sensorCatalog()
	coverage, err := s.store.SensorCoverage(r.Context())
	if err != nil {
		s.logger.Warn("sensor coverage lookup failed", "error", err)
		coverage = nil
	}
	agents, aerr := s.store.ListAgents(r.Context(), s.staleAfter())
	total := 0
	if aerr == nil {
		total = len(agents)
	}
	byOS, _ := s.store.AgentCountsByOS(r.Context())
	writeJSONResponse(w, listSensorsResponse{
		Sensors: docs, Coverage: coverage, AgentCount: total, AgentCountByOS: byOS,
	})
}
