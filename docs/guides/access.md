# Access control
<!-- group: Start here; order: 4; pages: /access -->

Go beyond roles: limit what part of the fleet a role may act on, keep sensitive endpoints out of a module's reach, require a second person's approval, and grant time-boxed access to an endpoint.

## Before you start

- Most of this page needs **Manage settings** (`settings.manage`). Deciding approvals needs **Decide approvals**; granting endpoint access needs **Approve endpoint access**.
- Everything here defaults to "no limit", so nothing changes until you configure it.

## Limit a role to part of the fleet (management rights)

A role can be limited to computer groups: its holders may act only on endpoints in those groups.

1. Edit the role under **Administration → Roles** and choose its computer groups.
2. An operation on an endpoint outside the scope is refused and names the endpoint. A fleet-wide operation is narrowed to the scope and says how many it left out.

**Your scope** on this page shows what the signed-in person may act on.

Someone whose management rights are limited can still create and change computer groups if their role has **Manage computer groups**, but only groups whose endpoints are all within their rights, before and after the change. A dynamic group is checked against what its rules match when it is saved. They cannot change or delete a group that a role, an action group, an approval policy, a jump policy or a maintenance window uses: those groups decide access, so only someone whose rights cover the whole fleet changes them.

The same goes for what other people's work uses. A role limited to some computer groups can write packages, messages, plans and surveys, but it cannot change one that already reaches an endpoint outside its groups. The refusal says what reaches those endpoints and names them:

- **Packages:** publishing a version is refused when a schedule, an unattended playbook or Self Service follows the latest version there. Retiring is refused when one of them, or an open rollout, uses that version. Settings are refused when any of them uses the package, and so are the files of a package without versions. Saving a draft, and publishing a version nobody outside follows, still work. Offering a package in Self Service needs rights over everybody it is offered to.
- **End-user messages** that a schedule, a playbook or a rollout shows there, and **deployment plans** that a schedule there rolls out through.
- **Surveys** sent to an endpoint there, **credential connections** that push to one, and deleting an **attribute** that has a value on one.
- **Installing the agent over SSH** on a host that is already an endpoint outside the groups.
- The **branding and help** of Self Service, which are the same on every endpoint, need a role that covers the whole fleet.

Anybody whose rights cover those endpoints can make the change. To do it differently on your own endpoints, create a package, message or plan of your own.

## Keep endpoints out of a module's reach (action groups)

An action group is a ceiling on a module, for everybody including administrators. For example: Deploy may never act on domain controllers.

1. **Access → Action Groups**, under **Set a module's ceiling**, choose the module (Deploy, Patch, Playbooks, Direct Connect, Enforce, Reveal, Apple MDM, Provisioning, Evidence, Discover) and the computer groups it may act on.
2. Choose **Save action group**. **Remove cap** lifts it.

It also holds where nobody presses a button. A scheduled Enforce pass leaves the other endpoints alone, checks included; Self Service refuses to install on them when Deploy is capped; and a playbook step that installs, patches, enforces or quarantines is skipped on an endpoint its own module may not act on.

Discover is the endpoints that run [network surveys](discover-and-backups.md). Until it has an action group of its own, the one for Deploy covers it. Approval policies work the same way: once an enabled policy names Discover, only Discover's policies decide about surveys. To let surveys run where deployments may not, cap Discover with a group that holds those endpoints.

## Limit what a role may use (content sets)

A content set names packages, dashboards, saved questions and sensors. A role holding a content set may use only what is in it.

1. **Access → Content Sets → New content set**, pick its contents, **Save content set**.
2. Attach it to roles under **Administration → Roles**.

A playbook that installs a package needs the package too: to save it, to run it, and for whoever its schedule or trigger runs as.

A report or a Connect export needs its saved question, and the sensors that question reads, when somebody adds the question or sends the report or export somewhere else. A question already in one keeps working.

## Require a second person (approval policies)

1. **Access → Approval Policies → New approval policy**.
2. Choose which operations need approval (for example deployments to servers), and save. The modules a policy can cover are Deploy, Patches, Playbooks, Evidence, Discover and Apple MDM (**mdm**). Direct Connect, quarantine, Enforce and Reveal cannot be held: give the permission for them only to the people who should act alone, and use an action group to keep endpoints out of reach.
3. A matching operation waits under **Access → Approvals** until someone with **Decide approvals** chooses **Approve** or **Deny**. Nobody can approve their own.

An approved operation runs once, right away. If the server restarts at that moment, the request turns to **failed** and says whether nothing was done or it may have run in part, and a notification tells you. It is never run again by itself: check, and ask for it again.

A policy for Deploy or Patches does not cover the package and patch steps of a playbook. A playbook run is held by a policy for **Playbooks** only, so if those operations need a second person, add a Playbooks policy for the same computer groups. That policy holds the runs somebody starts and those a detection finding starts. Runs started by a schedule, a webhook or a Guide item wait for no policy: give such a playbook an approval step of its own.

## Time-boxed access to an endpoint (Jump Gate)

Jump Gate lets someone open a remote session on an endpoint for a limited time, with a reason and, if you choose, an approval.

1. **Access → Jump Gate → Jump policies → New jump policy**: the endpoints it covers, whether a reason and approval are required, and the longest time allowed.
2. People request access from the endpoint; requests appear under **Access requests**. One nobody answers within seven days expires.
3. **Sessions** lists the newest 200 recorded sessions, and says when there are more; choose **Transcript** to read what was done, or **Revoke** to end access early.
