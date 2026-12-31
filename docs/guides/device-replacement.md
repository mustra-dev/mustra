# Replace a device
<!-- group: Deploy and patch; order: 33; pages: /device-replacement -->

Give someone a new laptop with the software their old one had: mustra compares the two, installs what is missing from your Software Catalog on the new one, and reports what it installed and what it could not.

## Before you start

- You need **Deploy software and run actions** (`deploy.manage`), and both endpoints within your management rights.
- Both endpoints need the agent, and the old one must have reported its installed software (any endpoint does within minutes of the agent starting). The old one can be offline or retired.
- The software you want moved needs a package in **Deploy → Software Catalog** whose detection recognises it, with a published version. See [Deploy software](deploy-software.md).

## Compare and install

1. Open **Deploy → Device Replacement**.
2. Under **Old endpoint** and **New endpoint**, pick each from the list or type its hostname.
3. Optionally enter the **Ticket** the replacement answers, such as `RITM0012345`.
4. Choose **Compare**. mustra lists:
   - **Will install:** catalog packages that detect software on the old endpoint that the new one lacks.
   - **No matching package:** software no package covers, or whose package cannot be used here (outside its computer groups, not in your content sets, no install for that system). Install these by hand.
   - **Already on the new endpoint.**
   Libraries, runtimes, drivers and system updates are left out: they come with the system or with the applications that need them.
5. Untick anything you do not want.
6. Optionally tick what else to carry over and what to do with the old endpoint. See the next two sections. Everything is off unless you tick it.
7. Choose **Install N packages on** the new endpoint.

Endpoints running different systems (Windows to macOS) are refused unless you tick **Allow a different operating system**.

Between operating systems, software that no package detects is matched by name and vendor: *Mozilla Firefox (x64 en-US)* on Windows finds a Mac package called *Firefox* from Mozilla. Such a match says so in the list; check it before you install. A package needs its **Vendor** filled in to be matched this way, unless its name is one mustra knows.

## Carry over more than software

Under **Also carry over**, tick any of:

- **Manual computer groups:** the new endpoint joins the groups with a member list that the old one is in. Groups with rules are never changed: their rules decide. A group you may not change yourself is refused and says so.
- **Owner and location:** copies these two [attributes](computer-groups.md). A value the new endpoint already has is kept.
- **Approved Self Service requests:** the person can install on the new endpoint what was approved for the old one, without asking again. Requests that were denied, revoked or are still waiting are not copied. The new approval is recorded as yours, with the name of whoever approved the original.

They are copied when the job starts, after the installs are sent, and each result is in the job's report and the audit log. You need the old endpoint within your management rights as well. Groups and attributes also need **Manage computer groups** (`groups.manage`), and are shown only if you have it.

## Retire the old endpoint

Under **When everything succeeded**, choose a **lifecycle state** for the old endpoint (such as *spare*), tick **Retire**, or both. This happens only if the job ends as **Completed**: every package installed, and nothing you asked to carry over refused or failed. Otherwise the old endpoint is left as it is, and the report says so. A job with nothing to install completes at once.

An endpoint that is still online then is retired later: once it has been offline for 24 hours, so a laptop asleep overnight does not count. Until then the report says **Waiting for it to go offline**. Turn the old machine off or remove its agent. If it is still in use after 30 days, it stays managed and the report says so.

Your permissions and management rights are checked again when it is retired.

## Follow it

The **Replacements** table lists every job. Open one to see each package as **Installed**, **Failed**, **Timed out** or **No response** (the endpoint never took the job), with the detail from the endpoint. Each install is also an ordinary deployment under **Deploy → Deployments**. An install outside the endpoint's maintenance window waits for it. If an approval policy covers deployments to the new endpoint, the whole replacement waits for one approval under **Access → Approvals**.

A job finishes when every package has a result; one still installing after three hours counts as timed out, and one the endpoint never picked up as no response. The three hours start when the endpoint's maintenance window opens, if it has one.

## Report to ServiceNow

When a ServiceNow integration is enabled under **Administration → Integrations** and the job names a ServiceNow ticket, the final report is added to the ticket's **work notes**: what was installed, what failed and why, what else was carried over, and what had no package. Numbers starting INC, RITM, REQ, SCTASK or CHG are looked up in their table; a 32-character sys_id is taken to be an incident's. The integration's account needs to read and update those records. Other ticket references are kept on the job but not posted anywhere.

## Start one from ServiceNow

A ServiceNow flow (or any script) can start a replacement with an API token holding `deploy.manage` (**Administration → API tokens**). Name each endpoint by exactly one of its agent ID, hostname or hardware serial number:

```
curl -X POST https://mustra.example.com/api/device-replacements \
  -H "Authorization: Bearer $MUSTRA_TOKEN" -H "Content-Type: application/json" \
  -d '{"old_serial": "PF2RX8KD", "new_hostname": "FIN-LT-0142", "ticket": "RITM0012345"}'
```

Add `carry_groups`, `carry_attributes`, `carry_requests` or `retire_old` (each `true`), or `old_lifecycle_state` with the state's name, for the options above.

A hostname or serial that matches more than one endpoint is refused with the matches listed; send the agent ID instead. `POST /api/device-replacements/preview` returns the comparison without installing anything. A token cannot wait for an approval: where a policy covers the new endpoint, the request is refused unless the token is approval-exempt.
