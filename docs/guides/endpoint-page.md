# One endpoint, in depth
<!-- group: Manage endpoints; order: 14; pages: /endpoint -->

Every endpoint has a page with everything mustra knows about it, and the actions you can take on just that machine.

## Open it

- Type its hostname, IP address or serial into the search box at the top and select it, or
- select its name anywhere it appears: Home, Client Status, query results, findings.

## What is on it

- **Overview:** operating system, hardware, domain and agent version, when it last reported, and whether it **Runs code from the server** ("No: inventory and patching only" for an endpoint enrolled in inventory-and-patching mode). Where they are connected, it also shows the endpoint's standing in Comply (hardening), Proxmox backups, Entra ID and Intune, and Apple MDM: when the Mac is enrolled in mustra's own MDM, its last check-in, the macOS version MDM reports, and how many commands are waiting, with a link to its commands.
- **Tabs**, one per kind of data: Hardware, Privileges, Disks, Network, Logged-in Users, Administrators, Directory, Security posture, Installed Applications, Processes, Services, Stability, Containers, Patches, Risk & Compliance and more. Each shows the endpoint's last report and how old it is.
- **Stability** counts the last 24 hours' program crashes and automatic service restarts, with the names that did it most, and how each is counted on this system. "Not available" is not zero: the row says why it cannot be counted. It needs agent 1.10.0.
- **Components** lists the libraries found inside installed software (its software bill of materials), with their findings and exports in CycloneDX and SPDX. See [Components inside software](vulnerabilities.md#components-inside-software).
- **Activity:** every patch job, software install and agent deployment run against this endpoint, whoever started it, with its status. A patch job marked **degraded** installed its updates but left a service stopped that was running before; the summary names it. The tab lists the newest 100 and says how many more there are.
- **Containers:** this endpoint's Docker and Podman containers, users' own included, and which have an update, or a note that it does not report any. What is inside their images is on the Containers page. See [Containers](containers.md).
- **Anomalies:** what is far outside this endpoint's own normal range now. Select one for its chart and what changed before it began. See [Guide, notifications and performance](guide-and-health.md).
- **Refresh live** on the Processes tab asks the endpoint for its current processes, if it is online. It works before the endpoint has reported its processes for the first time too.
- **Attributes:** your own fields for this endpoint, such as owner, cost centre or warranty date. Change them and choose **Save attributes**; only the fields you changed are saved. Define new attribute fields under **Client Management → Assets**.

## Act on this endpoint

The buttons at the top depend on your permissions and on how the endpoint was enrolled. On an endpoint outside your [management rights](access.md) there are none, and a line says so:

- **Wake** appears while the endpoint is offline: online endpoints on its network send it a Wake-on-LAN packet. The page then shows the last wake and its outcome. See [Wake-on-LAN](wake-on-lan.md).
- **Jump** (**Deploy software and run actions**, `deploy.manage`) lists every way in: remote desktop (RDP, VNC or SSH by operating system, when remote access is set up), **Shadow session (view)** and **Shadow session (control)** on Windows, which join the signed-in user's own session after Windows asks them, and **PowerShell** or **Shell**, a recorded shell session through the agent. See [Direct Connect and remote desktop](remote-access.md).
- **Deploy** offers **Apply patches…** (**Manage patches**, `patches.manage`) to install this endpoint's pending updates, and **Action package…** or **Software package…** (`deploy.manage`), which hand this endpoint to the Deploy page to set up the run.
- **Processes → Kill** (`deploy.manage`) stops a process. mustra checks the process name again before killing it, so a reused process ID is never hit by mistake.
- **Intune sync** and **Restart via Intune** appear in the Overview when Intune manages the endpoint.
- **Respond → Quarantine…** (**Quarantine endpoints**, `threats.quarantine`) cuts the endpoint off the network, except for mustra, DHCP, DNS and the exceptions you give, while you investigate. A banner shows its state and **Release…** ends it. See [Threat response](hunt.md).
- **Revoke credential** (`deploy.manage`) disconnects the agent and stops it reconnecting, for a machine that is lost or compromised. It must be reinstalled with a new enrollment token to come back.
- **Remove from inventory** deletes the endpoint and its history from the console. Transcripts of its Direct Connect sessions and recordings of its remote desktop sessions are kept. If the agent is still installed it reappears at its next report; revoke its credential or uninstall it first.

An endpoint in inventory-and-patching mode refuses code from the server: shells, deployments of packages and custom sensors do not run there, but patches from its own package repositories do.

## Check it worked

Every action you take here is written to the audit log with your name, the endpoint and the reason you gave. The **Activity** tab shows how each job ended.
