# Connect: exports
<!-- group: Run mustra; order: 66; pages: /connect -->

Send mustra's answers to another system on a schedule: your full inventory to a CMDB, vulnerability findings to a SIEM, deployment results to a log platform.

## Before you start

- You need **Manage settings** (`settings.manage`).
- A destination inside your network (a webhook, a syslog server) must be on the internal destinations allowlist: **Administration → Network Allowlists**.

## Create an export

1. Open **Connect** and fill in **New export**.
2. **Name** it after where it goes.
3. Choose the **Source**:
   - **Endpoints — full inventory**: every endpoint, each run.
   - **Deployments — incremental** and **Query history — incremental**: only what is new since the last run. A deployment exported while it was still running is sent once more, with the same ID, when it has ended.
   - **Vulnerability findings**.
   - **A saved query's answer**: pick the **Saved query**.
4. Choose the **Format**: **JSON**, **NDJSON** (one object per line, for Loki or Vector), **CSV**, **CEF** (ArcSight and most SIEMs) or **Syslog RFC 5424**.
5. Choose the **Destination**: **HTTP webhook** (plain, Discord or Slack style), **File on the server**, or **Syslog socket**, and enter the **Target** (a URL, a file name or a host and port). To Discord or Slack a run is at most five messages; one with more rows says how much was left out, so use another destination for large exports.
   A file target that is a directory gets a new file for each run that has rows. In a file you name, an incremental source adds its new rows to those already there, and every other source replaces the file, with an empty one when there is nothing left to list. mustra never shortens or deletes these files: move or empty the file when you have collected it, and the next run starts it again.
6. Set **Run every (minutes)** and choose **Save export**.

## Keep the ServiceNow CMDB up to date

Every managed endpoint becomes, or updates, a configuration item in ServiceNow.

1. In ServiceNow, add **Mustra** as a choice of the **Discovery source** (`discovery_source`) field on the Configuration Item table. Give the integration's account the `itil` role.
2. In mustra, set up the ServiceNow integration under **Administration → Integrations**, if you have not. Exactly one may be enabled.
3. In **Connect**, create an export with the destination **ServiceNow CMDB**. Leave the data source blank for **Mustra**, or enter the name you added.
4. Set **Run every (minutes)**, for example 1440 for once a day, and choose **Save export**.
5. Choose **run now**. The row shows how many items ServiceNow accepted.

What is sent: name, serial number, operating system and version, memory, processor cores, whether it is virtual, and the IPv4 address when there is only one. Windows servers and Linux servers get their own classes; everything else is a computer.

ServiceNow's own identification and reconciliation rules decide which existing item an endpoint is and whose values win. mustra never deletes an item, and never changes one to a more general or unrelated class. Retired endpoints and containers are not sent. If two endpoints have the same name and it is not clear which is current, neither is sent and the export says so.

## Check it worked

Choose **run now** on the export. Its row shows when it last ran and whether it succeeded; a failure says why (for example a refused connection or a destination not on the allowlist).
