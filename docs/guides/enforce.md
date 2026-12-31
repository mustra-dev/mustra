# Enforce settings
<!-- group: Secure; order: 43; pages: /enforce -->

Hold a setting in place: check it on a timer, and put it back when it drifts. For example, keep the firewall on, keep BitLocker on, keep a risky service disabled.

## Before you start

- You need **Deploy software and run actions** (`deploy.manage`), because a fix runs a command on endpoints with full rights.
- Reading escrowed BitLocker recovery keys needs **Read BitLocker recovery keys** (`enforce.recovery_keys`), and every read is audited.

## How it keeps you safe

- **New policies only report.** They check and record and change nothing until you switch them to enforce.
- **Dry run** shows what an enforcing policy would do, without doing it.
- **A change holds at once.** If you switch a policy to report, disable it, choose other endpoints or delete it while a run is under way, the endpoints the run has not reached yet get no fix.
- **It re-checks after fixing.** A fix only counts as *remediated* if the second check passes.
- **It gives up.** After three failed fixes in a row on one endpoint, it stops trying there and shows *given up*. Editing the policy or choosing **Reset history** lets it try again.
- **Every fix is in the audit log.**

## Create a policy

1. Open **Enforce → Policies**, then **New policy**.
2. Choose the platform and the computer group it applies to.
3. Choose **Add a setting**. Either pick a ready-made kind (**Windows Firewall**, **BitLocker**, **Microsoft Defender**, **AppLocker**, **Windows accounts and audit**, **Windows Update** or **Browser extensions** for Windows, **Linux Firewall**, **Browser extensions** or **Ansible playbook** for Linux) and its options, or write your own:
   - **Rules** that decide whether the setting holds, in the same format Comply uses. For example `c:systemctl is-active ufw -> r:^active` runs a command and matches its output.
   - A **Fix** command per platform. Leave it empty to only report drift.
   - Or start from a benchmark check in Comply (**Findings → create Enforce setting**). Its rules become the setting's test and you write the fix. See [Compliance](compliance.md#fix-failures-automatically).

   The **Windows Firewall** setting checks what is in effect, Group Policy included, and its fix changes the endpoint's own setting. Where Group Policy says otherwise, the setting keeps failing: change it in Group Policy. A policy saved before 1.36.0 checks the endpoint's own setting until you save it again.
4. Leave the mode on **Report — check and record only** and choose **Save policy**.
5. Choose **Run now** and read **Standing, per endpoint**: which endpoints are *compliant* and which have *drifted*.
6. When the results look right, edit the policy, set the mode to **Enforce — fix what has drifted**, and save. It runs every 30 minutes by default.

## Quarantine an endpoint that keeps failing

A policy in enforce mode can cut an endpoint off the network when its fix keeps failing there, for example when the firewall cannot be kept on. It is off until you turn it on.

1. Edit the policy and set it to **Enforce — fix what has drifted**.
2. Under **If it keeps failing**, tick **Quarantine the endpoint**. This needs **Quarantine endpoints** (`threats.quarantine`), and so does every later save of the policy while it is on.
3. Choose after how many failed fixes in a row (1 to 3; the policy gives up after three) and how many endpoints an hour at most.
4. Choose **Save policy**.

- **What counts:** only a fix that ran and whose re-check failed. *Unknown*, a dry run and report mode never quarantine, nor does a re-check that could not be read.
- **It acts as you**, the last person who saved it. If you lose the permission, or the endpoint leaves your management rights, it stops. Approval policies do not cover quarantine, so it waits for nobody.
- **It stops itself** at the hourly limit and raises a Guide item: a policy that fails everywhere is more likely wrong than right. Tick **Quarantine the endpoint** and save again to turn it back on.
- **Release is up to you**, from the endpoint's page. It is not quarantined again for the same policy until its settings have held once and then failed anew.
- **Endpoints need agent 1.10.0**, which refuses to isolate the machine that runs the NATS broker. The policy leaves older ones alone.

## Promote ring by ring

Instead of switching the whole policy to enforce at once, choose **Promote in rings** on a report-mode policy under **Standing** and pick a rollout plan (create plans under **Enforce → Rollouts**).

- The policy stays in report mode. Each pass enforces only on the endpoints of the rings promoted so far.
- A ring passes when enough of its endpoints came back *compliant* or *remediated* since it was promoted. *Unknown*, *drifted*, *failed* and endpoints that did not answer all count against it. After its soak it is checked again and the next ring is promoted.
- When the last ring passes, the policy switches to enforce for everything it targets.
- A ring that misses its threshold **halts** the promotion: its endpoints keep enforcing, no new ring is added. **Resume** accepts the ring and moves on; **Abort** puts every endpoint back to report.

## Hold Linux endpoints to an Ansible playbook

1. Install `ansible-core` on the endpoints, along with any collections the playbook uses.
2. In **Enforce → Policies**, set **Policy type** to **Ansible playbook**.
3. Paste the playbook. Each play must be for `hosts: localhost` (or `all`): the endpoint runs it against itself.
4. Optionally add **Extra variables** as YAML, for example `motd: Managed by mustra`.
5. If the playbook uses roles, templates or other files, put them in one .zip or .tar.gz with folders such as `roles/` and `templates/`, and choose it under **Roles, templates and files**. At most 4 MiB. Needs agent 1.12.0.
6. If it uses values encrypted with Ansible Vault, first add the password under **Agents → Credential Vault** with the type **Ansible Vault password**, then choose it under **Ansible Vault password**. While a policy uses the password, it cannot be deleted. Needs agent 1.12.0.
7. Tick **record what each task would change** to see diffs in the results. Diffs can show file contents to everyone who can read Enforce results, so mark tasks that handle secrets `no_log: true`.
8. Save in report mode and choose **Run now**. Each endpoint runs `ansible-playbook --check`: **drifted** lists the tasks that would change (choose **what would change**), **compliant** means none would.
9. Under **Standing**, **Ansible tasks** counts the endpoints each task concerns. **Endpoints** shows only those.
10. Switch to enforce mode when the results look right. A drifted endpoint then runs the playbook and checks again.

A task that fails in check mode makes the result **unknown**, and an unknown endpoint is never changed. A task that needs an earlier task's change (a service from a package the play installs, say) fails in check mode; guard it with `when: not ansible_check_mode`.

## Set password, lockout and audit rules without a domain

1. Choose **Windows accounts and audit** as the policy type.
2. Fill in the values you want. Leave a number blank to leave it out. A stricter value already on the endpoint passes.
3. For each audit event, choose success, failure or both, or leave it at **not checked**.

The rules cover local accounts. On a domain member the domain's Group Policy wins, and domain controllers report *unknown* and are never changed.

## Install browser extensions

1. Choose **Browser extensions (Windows)** or **Browser extensions (Linux)**.
2. Tick the browsers.
3. Choose **Add an extension** and enter its 32-letter ID. Leave the update address blank for the Chrome Web Store.

Everyone on the endpoint gets the extension and cannot remove it. On Windows, an extension from outside the browsers' stores installs only on machines joined to a domain or managed by an MDM. Taking an extension out of the policy does not uninstall it.

## Read the results

**Standing, per endpoint** shows each endpoint's state for each setting:

| State | Meaning |
| --- | --- |
| compliant | The setting holds |
| drifted | It does not, and the policy is in report mode (or has no fix) |
| remediated | It did not, the fix ran, and the re-check passed |
| failed | The fix ran but the re-check still failed |
| given up | Three fixes failed in a row; it has stopped trying on this endpoint |
| unknown | The endpoint could not evaluate the rule (for a playbook: Ansible is missing, the playbook failed in check mode, or the endpoint is not Linux) |

An endpoint that leaves the policy's computer group, or no longer matches its platform, drops out of the results at the next run. An offline endpoint keeps its last result.

Choose **output** to see what the check and fix commands printed.

**Coverage** shows the security posture of every endpoint: firewall, disk encryption, antivirus, application control and whether a recovery key is escrowed.
