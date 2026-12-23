# Threat response
<!-- group: Secure; order: 45; pages: /hunt -->

Look for signs of an attack: known-bad files, processes and addresses (indicators), suspicious behaviour (signals), and a live feed of what endpoints are doing.

## Before you start

- Reading findings and activity needs **See the fleet**. Creating indicators and signals, and acknowledging findings, needs **Manage settings** (`settings.manage`).
- Quarantining and releasing an endpoint needs **Quarantine endpoints** (`threats.quarantine`). Administrators have it; give it to other roles under **Administration → Roles**.

## Add an indicator

An indicator is one thing known to be bad: a file hash, a file name, a process name, an IP address or a domain.

1. Open **Threat Response → Indicators**, then **New indicator**.
2. Choose its kind, paste the value, give it a name, a severity and where it came from (for example an incident number).
3. Choose **Save indicator**.
4. Choose **Hunt now** to check every endpoint. Process names are also matched the moment a process starts.

Matches appear under **Findings**. mustra never kills a matching process by itself; that is your decision, from the endpoint's page.

## Write a signal

A signal is a rule over what endpoints do, for example:

```
process.name contains 'powershell' AND process.command_line contains '-enc'
```

1. **Signals → New signal**, write the rule, set a severity.
2. Choose **Test against recent events** to see what it would have caught.
3. Choose **Save signal**. Matches appear under **Signal findings**.

## Watch live activity

**Live Activity** shows what ran and what connected, across the fleet, as it happens. Switch between **Processes**, **Network**, **DNS**, **Registry** and **Logons**.

How much is seen depends on the platform, and the page says which mechanism each endpoint uses: on Linux every process start is seen; on Windows and macOS, processes that live longer than a few seconds. A quiet feed from a Linux endpoint means nothing ran.

## Respond

From a finding, open the endpoint and:

- **Kill** the process (mustra checks the process name again first).
- Open **Direct Connect** to investigate. See [Direct Connect and remote desktop](remote-access.md).
- **Quarantine** it, to cut it off the network while you still manage it. See below.
- Revoke the endpoint's credential to cut it off from mustra entirely.

## Quarantine an endpoint

Quarantine cuts an endpoint off the network in both directions, connections already open included, while it stays connected to mustra. You can go on investigating it with Direct Connect, sensors and live queries.

It keeps:

- its connection to mustra's broker (every address the broker's name resolves to);
- DHCP, so it keeps its address, and DNS to the resolvers it was using;
- loopback traffic on the machine itself;
- any exceptions you give, for example your incident team's jump host.

1. Open the endpoint's page and choose **Quarantine…**.
2. Write a reason, for example an incident number. It is recorded in the audit log with your name.
3. Optionally list exceptions, one per line: an address or network, then optionally a port and `/tcp` or `/udp`. For example `198.51.100.20 3389/tcp` or `203.0.113.0/24`.
4. Choose **Quarantine**. The page shows **Quarantine in progress**, then **Quarantined** with the addresses it kept.

Before reporting success, the endpoint checks that it can still reach mustra. If it cannot within about 30 seconds, it removes its rules again and the page shows **Quarantine failed: not isolated**. A notification is raised as well, because a quarantine that did not take leaves a machine everyone believes is contained.

To end it, choose **Release…** on the endpoint's page, give a reason and choose **Release**. After a failed quarantine the button reads **Clean up rules…** and removes anything left behind.

**Threat Response → Quarantine** lists every endpoint that is quarantined, changing, or whose last change failed. Each row that can be released has **Release…**.

### Quarantine from a finding

Each row under **Findings** and **Signal findings** has **Quarantine…** when you have the permission. The reason starts out as what was found and where, so you only need to add your incident number. When the endpoint is already quarantined or changing, the row shows that instead.

### Quarantine several endpoints

1. Open **Client Management → Client status** and tick the endpoints.
2. Choose **Quarantine…** (or **Release quarantine…**).
3. Write one reason for all of them, and any exceptions, then confirm.

The dialog then lists each endpoint with **started** or **not started** and why, for example an agent that is too old or not running as root. Each one reports its outcome on its own, as when you quarantine one endpoint. At most 200 endpoints at a time. Every endpoint must be inside your management rights, and approval policies for live response apply as they do for one.

The API route is `POST /api/quarantine/bulk`.

To isolate endpoints as one step of a runbook, add a **Quarantine or release** step to a playbook (see the Playbooks guide).

### What the endpoint does

| Platform | Mechanism |
|---|---|
| Linux | An nftables table, `inet mustra_quarantine`. Where `nft` is missing, dedicated iptables and ip6tables chains (`MUSTRA-QUARANTINE-*`) |
| Windows | Windows Defender Firewall rules in the group **Mustra Quarantine**, and every profile switched on with inbound and outbound blocked by default. The previous profile settings are saved and put back on release |
| macOS | A pf anchor, `com.apple/000.com.mustra.quarantine`. pf is enabled with a reference that release gives back, so pf ends up as it was |
| FreeBSD, Home Assistant | Not supported: the page says so and nothing changes |

Release removes only mustra's own rules. The endpoint's other firewall rules are never touched.

The quarantine survives a restart: the agent applies it again when it starts. Every minute it also re-resolves the broker's addresses and checks its rules are still there; if someone removed them, it puts them back and the page says so.

### Limits

- **Agent version.** An agent too old to quarantine answers that it does not know the command; the page shows **Quarantine unsupported** and asks you to update the agent. Nothing is changed on it.
- **Root.** On Linux and macOS the agent must run as root to change the firewall. One that does not refuses straight away, and the endpoint is shown as not quarantined.
- **While quarantined** the endpoint cannot download agent updates, software packages or patches, unless their source is an exception.
- **DNS** stays open to the resolvers the endpoint was using. On a machine whose resolver is a local stub (systemd-resolved, for example) mustra allows the stub's upstream servers too.
- **macOS** needs the stock `/etc/pf.conf`, which evaluates `com.apple` anchors. If pf.conf was replaced and no longer does, quarantine fails without changing anything. Applying it clears pf's table of open connections, so other connections pf was tracking start again.
- **Windows** with Group Policy firewall settings: if the policy stops local rules from applying (`AllowLocalFirewallRules` off), the quarantine rules have no effect. The check that mustra is still reachable passes in that case, so check such endpoints by hand.
