# Threat briefings
<!-- group: Secure; order: 41; pages: /threats -->

A page per vulnerability attackers are exploiting right now: which endpoints have it, which versions are affected, and how to hunt for signs it was used.

## Before you start

- Reading briefings needs **See the fleet**. Writing, editing, archiving and deleting briefings need **Triage alerts** (`alerts.triage`). Changing the automatic remediation settings and patching from here need **Manage patches** (`patches.manage`), and the settings need it over every endpoint. Deploying a Software catalog package from a briefing needs **Deploy software and run actions** (`deploy.manage`).

## What is here

mustra downloads CISA's **Known Exploited Vulnerabilities** catalogue several times a day. Every entry from the last 30 days, and any older one found in your fleet, gets a briefing card with:

- **Vulnerable**: endpoints where the vulnerability scan matched an installed version.
- **Product present**: endpoints that have the product installed, whatever the version. Check these by hand when the scan does not cover their platform (for example Windows software).
- **EPSS**, the date CISA added it and CISA's due date for fixing it.

Use the filters at the top: **All**, **In this fleet**, **Vulnerable**, **Written briefings**, **Ransomware**, or search by name, CVE or vendor. The tiles above them (**Briefings**, **Found in this fleet**, **Vulnerable endpoints (sum)**, **Ransomware-linked**) also filter the cards when you choose one.

## Act on a briefing

1. Choose a card to open it. **Affected endpoints** lists the machines.
2. Choose what to send to the online endpoints:
   - **Patch N vulnerable endpoints** installs their pending updates.
   - **Patch N endpoints with the product** does the same where the product is installed but its version was not checked against the advisory, so it is a guess.
   - **Install** or **Update** *package* **on N** deploys a Software catalog package that covers the product, for software the operating system's updater does not manage.

   Approvals, maintenance windows and patch lists apply as they do on the Patch page. Offline endpoints are not included; a patch schedule catches them when they are back.
3. **Hunting** lists what to look for if you suspect the flaw was used before you patched. Turn those into indicators under [Threat response](hunt.md). If an endpoint shows signs it was used, [quarantine it](hunt.md) while you investigate.

## Write your own briefing

For a threat that is not in CISA's list, or to add your organisation's own guidance:

1. Choose **Write a briefing** (or **Write a briefing from this** on an existing card to start from it).
2. Fill in the summary, affected products, mitigation, references and hunting notes.
3. Choose **Save**. It appears under **Written briefings**, where **Edit**, **Archive** (and **Restore**) and **Delete** are on its page.

A written briefing stands in for the one mustra shows for the same CVE, and that one comes back when you archive or delete yours. Either way an endpoint keeps the day it was found vulnerable, so the wait before automatic patching does not start again, and what was already notified is not notified again.

## Automatic remediation and alerts

The line at the top of the page says whether **Automatic remediation** and **Past-due alerts** are on. To change them, choose **Change**:

1. Tick **Patch vulnerable endpoints automatically**. It installs the pending updates for the vulnerable packages only, on endpoints the scan confirms as vulnerable (never "product present"), within maintenance windows and patch lists, with at most three attempts a day apart. Days on which nothing could be installed, because the maintenance window does not open or a patch list holds the update back, are not attempts.
2. Under **Wait**, choose how many days after an endpoint is found vulnerable to patch, or patch at the next hourly check.
3. Under **Afterwards**, choose **Don't restart** or **Restart if the updates need it** (with a 15-minute warning).
4. Tick **Alert for endpoints still vulnerable after CISA's due date** for one notification per endpoint and briefing.
5. Choose **Save**.

These runs appear under **Patch → Deployments**, started by "auto-remediation", and are not held for approval: turning this on is the decision.
