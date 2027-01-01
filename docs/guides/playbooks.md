# Playbooks
<!-- group: Deploy and patch; order: 36; pages: /playbooks -->

A playbook runs several steps in order on a group of endpoints: tell people, patch, run a restart action, then check a service is back. Run it on demand, on a schedule, or when something happens.

## Before you start

- You need **Deploy software and run actions** (`deploy.manage`).
- Create the computer group the playbook will target. See [Computer groups](computer-groups.md).

## Create a playbook

1. Open **Playbooks**. Under **New playbook**, enter a name and description, the operating system and the target computer group.
2. Choose **Add step** for each step, and pick its kind:
   - **Apply patches**: install pending updates. Patch lists, block lists and maintenance windows apply, as in every patch run.
   - **Run a package**: install, update or remove a software package, or run an action package (for example one that restarts a service or the computer). It waits for the endpoint's maintenance window.
   - **Run an Enforce policy**: apply a setting and check it held.
   - **Check (gate)**: continue only on endpoints where a condition is true, for example a service is running.
   - **Notify the person**: show the signed-in user a message.
   - **Wait**: pause for a set time, and with **Then wait until it checks in again**, until the endpoint has restarted or been offline and is back. If it shows no restart within three minutes, the playbook goes on and the step says so.
   - **Wait for approval**: pause until someone approves.
   - **Quarantine or release**: cut each endpoint off the network (or release it), then wait until it reports the outcome. An endpoint already in that state counts as done. See the note below.
3. For each step, choose what happens if it fails on an endpoint: stop that endpoint's run, or carry on.
4. Use **↑** and **↓** to reorder steps.
5. Set the schedule (**Daily** or **Weekly**, with a time and its **Time zone**, whose clock changes it follows), or leave the playbook disabled to run it only by hand. **Wake offline endpoints first** wakes sleeping targets with [Wake-on-LAN](wake-on-lan.md) and starts the run that many minutes later.
6. Choose **Save playbook**.

**Load the patch-and-reboot example** fills in a typical playbook to start from.

A playbook with a **Quarantine or release** step runs when a person starts it, or when a [finding trigger](#run-a-playbook-on-the-endpoint-a-finding-is-about) does, on the one endpoint the finding is about. It cannot have a schedule, a Guide trigger or a webhook, because those run it on every endpoint it targets. Saving it and running it both need **Quarantine endpoints** (`threats.quarantine`). The reason you give is recorded in the audit log for each endpoint, after the step's name.

## Start from the remediation gallery

**Playbooks → Remediations** lists ready-made fixes for common problems: free disk space, reset the Windows Update components, repair WMI, flush DNS, restart a service, clear the print spooler, renew the DHCP lease, rebuild the search index, recover an interrupted dpkg and fix time synchronisation. Search them, or filter by platform and category. **What it changes, and the scripts** shows, for each platform, exactly what the fix does, how risky it is, and the script it runs.

- **Import** creates an action package and a one-step playbook that runs it. Choose the computer group it targets and any inputs it needs (for example the service to restart). Nothing runs until somebody runs the playbook, and you can edit both like your own.
- **Run…** opens the deploy window on that package, so you choose the endpoints or groups, the inputs, and whether to run now or on a schedule.

Approval policies, management rights and the audit trail apply to both. When a newer version of a fix ships with mustra, its card offers **Update**, which publishes the new version to the package; the imported playbook runs it from then on. If somebody published their own version of the package in the meantime, the card says so, and **Update** and **Run…** ask before the gallery's version replaces it. Theirs stays in the package's versions. If the new version needs an input the imported playbook has no value for, **Update** asks for it.

To fix one endpoint, open its page and choose **Deploy → Remediation…**. The gallery opens on fixes for its platform, and **Run…** has the endpoint selected. Guide items and anomalies link here in the same way, with the suggested fix outlined.

## Run it now

Choose **Run now** on the playbook. **Runs** shows each run; **Open** one to see every endpoint's progress through the steps.

## Start it automatically

**Playbooks → Triggers → Create trigger** starts a playbook when:

- **A Guide item is raised** (for example "critical vulnerability on this endpoint"), or
- **Something posts to a URL**: another system calls the trigger's webhook URL. The URL contains its own secret; treat it like a password, or
- **A detection finding on an endpoint**: a signal, indicator, YARA rule or Sigma rule matched. The playbook runs on that endpoint only (below).

A schedule or a trigger runs as the people who set it up: whoever last saved the playbook and, for a trigger, whoever saved the trigger. Each run reaches only the endpoints within all of their management rights and the playbooks action group, as they stand when it starts. If one of them has been deleted or deactivated, the run does not start, the audit log records why, and you get a notification. The same goes when a package it installs is outside the content sets of one of them. Saving a schedule or a trigger is refused when the playbook targets endpoints outside your management rights.

### Run a playbook on the endpoint a finding is about

This can isolate machines with nobody watching, so it starts off and has limits you cannot remove.

1. Under **Triggers**, choose the playbook and **A detection finding on an endpoint**.
2. Tick the kinds of findings that start it. Narrow them by severity and by part of the rule's or indicator's name.
3. Set the cooldown (per endpoint, one hour to begin with) and the most endpoints it may act on in an hour (5 to begin with, at most 100).
4. Tick **Turn it on now**, or leave it off and choose **Turn on** in the list later.

What it does and does not do:

- It runs on the endpoint the finding names, and only if the playbook's own targets include that endpoint. A deleted target group means none do.
- Each finding counts once. Another finding on the same endpoint within the cooldown starts nothing. Findings from before the trigger was last saved start nothing, even if they arrive later.
- When a finding arrives on one endpoint more than the hourly limit, the trigger **turns itself off** and a Guide item says so. Check whether the rule is right, then choose **Turn on**.
- It runs as whoever saved the trigger last and whoever saved the playbook last. Both must still be active, with **Deploy software and run actions**, management rights over the endpoint and, for a quarantine step, **Quarantine endpoints**. Otherwise it does not run, and the audit log says why.
- An approval policy for **Playbooks** holds the run under **Access → Approvals**. Neither the person who saved the trigger there, nor either of the two for an approval step inside the playbook, can approve it.

Each start, refusal, cooldown and stop is in the audit log.

## Approvals

A step that needs approval waits under **Waiting for approval**. Someone with **Decide approvals** chooses **Approve** or **Reject**. The person who started the run cannot approve their own.

One decision covers every endpoint at that step, also those that reach it later. A playbook with two approval steps asks twice.

To hold a whole run before it starts, add an [approval policy](access.md#require-a-second-person-approval-policies) for **Playbooks**. Policies for Deploy and Patches do not cover the package and patch steps inside a playbook. A run started by a schedule, a webhook or a Guide item is not held by a policy: use an approval step there.

## If something goes wrong

- **A run is stuck:** it may be waiting for a maintenance window or an approval. Open the run to see which step each endpoint is on.
- **A step says timed out:** the endpoint had not finished the package within the step's timeout. Without one, the playbook waits 90 minutes, or longer when the package's own steps may take longer. For a package that is a plain command it waits 20 minutes, or as long as the package's command timeout allows. The deployment goes on by itself; follow it under **Deploy → Deployments**.
- **A step says interrupted:** the server restarted while the playbook ran. The endpoint may have finished that step, but the steps after it were not started. Check the endpoint, then run the playbook again. Runs waiting for an approval are not affected.
- **The target group was deleted:** the playbook stops rather than running everywhere. Choose another group and save.
