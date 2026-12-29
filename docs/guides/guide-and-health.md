# Guide, notifications and performance
<!-- group: See your fleet; order: 21; pages: /guide, /health, /anomalies -->

Guide is the list of things that need attention across the fleet. Performance shows how healthy each endpoint is and how much risk it carries.

## Guide

The triangle in the top bar opens Guide; the number on it is how many items are open. **Guide** in the rail shows them all.

Items come from every module: a certificate about to expire, an enrolled Mac whose MDM identity is about to expire, an agent behind the current version, a known-exploited vulnerability on an endpoint, a backup overdue, an endpoint whose system disk is nearly full, a dashboard alert, an endpoint whose operating system is out of support, the same anomaly on several endpoints, a SaaS app whose score fell. Each item says what is wrong and links to where you fix it (**Open →**). When the remediation gallery has a fix for it, such as **Free disk space**, a **Fix** link opens the gallery on that fix with the endpoint chosen; it needs **Deploy software and run actions**, and nothing runs until you choose **Run…** and deploy it.

- Items **resolve themselves** when the condition clears. Items refresh every two minutes; **Re-evaluate now** refreshes them immediately.
- **dismiss** hides an item for everyone (it needs **Triage alerts** or **Manage settings**). **bring back** reverses it.
- Filter by kind (guidance or observation), source, and open or all items from the last 30 days.

## Your notifications

The bell is for you personally: approvals waiting for you, access you were granted, reports you asked for. Selecting a notification marks it read.

## Performance

- **Endpoint Health** rates each endpoint from its recent CPU, memory and disk use, and how well its agent is keeping up. Use it to find machines that need attention before their users complain.
- **Risk Score** combines each endpoint's vulnerabilities, compliance failures and exposure, weighted by its **criticality**. Set criticality here (for example *critical* for a domain controller); setting it needs **Manage patches**.
- **Anomalies** lists endpoints that moved well outside their own normal: CPU, memory or system disk use, running processes, failed services, restarts, and (from agent 1.10.0) program crashes and service restarts. Each endpoint is compared only with its own last two weeks, so a busy build server is not flagged for being busy. A new endpoint learns for two days first. After about eight days, the night, morning, afternoon and evening of the endpoint's own day are each compared with their own normal, where they are regular enough; the chart shows the bands.
  - An endpoint that cannot count crashes or service restarts, such as a container, is not judged on them. Its **Stability** tab says why.
  - The ranked list puts the same problem on many endpoints first, and says when most of them had the same deployment or update shortly before. Open a row for its endpoints, and an endpoint for a chart of its value against its normal band.
  - From a group, **Run a package or action…** and **Apply patches** open Deploy or Patch with those endpoints already chosen; **Investigate** opens the endpoint page where the metric shows (processes, disks, services, stability). A system disk, failed services or service restarts above normal also link to the gallery's fix for it, with those endpoints chosen.
  - **Acknowledge** marks anomalies as looked at, with a note; they stay listed but no longer count toward the rank. **Suppress on a group…** hides one metric's anomalies on a computer group for a while. Both need **Triage alerts** and are in the audit log.
  - **Send to triage** on an endpoint's anomaly opens an item about that endpoint in the [triage queue](triage.md). Sending it again opens the same item.
  - When the same anomaly is open on two or more endpoints, it becomes a Guide item and is sent to your integrations, once. To start a playbook on it, create an event trigger with the source `Anomalies` (see [Playbooks](playbooks.md)). It can be announced again after it has been gone for an hour, or at once if everyone in it was acknowledged or suppressed.
  - **Settings** changes how each metric is judged: the **band width** (2 to 12 deviations either side of normal, 4 by default) and how long a value must stay **outside** it (half an hour to 12 hours, 2 by default). Raise either for a metric that is too noisy. Changing them needs **Manage settings**.
