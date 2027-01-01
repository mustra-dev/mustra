# Patch endpoints
<!-- group: Deploy and patch; order: 34; pages: /patches -->

See which operating system and application updates each endpoint is missing, and install them now or on a schedule, with control over what is allowed.

## Before you start

- You need **Manage patches** (`patches.manage`).
- Each endpoint reports its missing updates through its own update system: Windows Update on Windows, `softwareupdate` on macOS, and the package manager on Linux (apt, dnf, zypper, apk or pacman). openSUSE Tumbleweed and Arch are updated as a whole: a job for only some of their updates is refused, and says so. A Windows search can take several minutes the first time.

## See what is missing

1. Open **Patch**. **Endpoint patch readiness** summarises how many endpoints are up to date.
2. **Missing patches** lists each update and how many endpoints need it, with its severity where the vendor gives one.
3. **Devices** lists endpoints and how many updates each is missing.
4. To refresh a list now rather than wait for the next collection, choose **Rescan now**.

## Patch now

1. In **Missing patches** or **Devices**, tick what you want (**Select all shown** for everything filtered).
2. Choose **Apply patches to selected**.
3. Choose whether endpoints may restart, and confirm.
4. Follow progress under **Recent activity**.

## Apps installed by the Proxmox community scripts

An LXC set up with the [Proxmox VE community scripts](https://community-scripts.org) runs an app (Seerr, BentoPDF, BookStack, …) installed from its GitHub releases, outside the package manager. mustra lists that app beside the container's OS updates when it is behind, as `community-script:<app>`, for example `community-script:bentopdf 1.1.5 → 2.8.11`.

- **When it is checked:** the agent asks GitHub every 6 hours. **Rescan now** asks again straight away, unless it already asked in the last 15 minutes.
- **What counts as newer:** the app's latest GitHub release, or the version the script pins when its maintainers test each release first (Immich, for one). Apps whose script uses another source, or none, are not listed: the package manager or Docker updates those.
- **Applying it** runs the container's own `update` command, unattended, after its OS updates. That is what you would type yourself. It downloads the app's script from GitHub and runs it as root, and some apps take minutes.
- **It refuses on its own when it should:** a script that needs more CPU or memory than the container has stops without changing anything, and the patch run says why. Give the container what it asks for and run it again.
- **Hold apps back** with a block list entry for `community-script:*` (or one app, `community-script:immich`). A patch run of "everything" includes them otherwise, and an app's major version can change things that need you to check afterwards.
- **Inventory-and-patching mode** lists the apps but never runs their scripts.

## Patch on a schedule

1. **Patch → Deploy & Schedule**, under **Scheduled & recurring deployments**, choose **New schedule**.
2. Pick the target (all endpoints, an operating system, a site, or endpoints you tick), the days and time, and under **After patching** whether endpoints may restart and how long people are warned. A schedule does not restart anything unless you say so.
3. Choose **Create schedule**. Schedules respect maintenance windows unless you tick **Override maintenance windows** (needs `deploy.override_windows`).

A daily or weekly schedule fires once at its time on each day it covers; a one-off schedule fires once and then disables itself. If none of its endpoints was online then, you are notified, because it does not try again.

The time is in the schedule's **Time zone**, which starts as your browser's, and stays the same when its clocks change to or from summer time. On the day they skip that time the run starts as much later; a time that comes twice gives one run. A schedule from before server 1.55.0 is in UTC and runs as it did: **edit** it to choose another zone. A run that came due while the server was down starts when the server is back, once.

A schedule whose author was deleted or deactivated is paused, and you are notified: save it again under an active account and turn it on.

To patch machines that are asleep at night, set **Wake offline endpoints first**: the schedule wakes its offline targets with [Wake-on-LAN](wake-on-lan.md), waits the chosen minutes, then patches what is online.

A common setup is a few pilot endpoints on Tuesday night and everyone else on Thursday night, so a bad update shows up on a few machines first.

### Change a schedule

Choose **edit** in its row, change what you need and choose **Save schedule**.

- **You become its author.** A schedule runs with its author's rights, so you need to reach both the endpoints it had and the ones you give it.
- **The next run** stays where it was unless you change the days or time. A paused schedule stays paused, and one held after a failed health check stays held until you release the run.
- **A rollout already under way** keeps the rings, endpoints and restart choice it started with, even if you take the plan off the schedule. The schedule skips its runs until that rollout ends.
- **A one-time schedule that has run** needs a new time in the future; saving it then arms it again.

## Roll out in rings

A **rollout plan** does the pilot-then-everyone pattern inside one deployment and stops it for you when the pilot goes badly.

1. **Patch → Rollouts**, under **Rollout plans**, create a plan (needs `deploy.manage`). Each ring is a computer group or a percentage of the target, with a **Must succeed (%)** threshold and a **Soak** time. End with a 100% ring, or endpoints in no ring are left alone.
2. Under **Deploy & Schedule**, choose the plan in **Rollout plan** when you deploy now or create a schedule.
3. Follow it under **Patch → Rollouts**. Each ring is its own deployment. A ring passes once its results are in and enough succeeded (an endpoint that did not answer counts as not succeeded); it then soaks, is checked again, and the next ring starts.
4. A ring that misses its threshold, or a patch that fails its health check, **halts** the rollout. **Resume** accepts that ring and starts the next, or tries again a ring that could not be started; **Abort** ends the rollout and cancels the current ring's endpoints still waiting for their window.

A schedule whose last rollout is still running or halted skips its next firing, and so does one whose plan was deleted; neither ever falls back to patching everything at once. You are notified of each. If a rollout cannot be started at all, the schedule tries again every minute, and you are notified once.

## Allow, hold back and pin updates

**Patch Lists** control what a patch run may install:

- A **patch list** names the updates allowed; a **block list** names updates that must never be installed (for example a driver that broke laptops).
- **Assignments** apply lists to computer groups.
- **Repository lists** (Linux) choose which package repositories updates may come from. From agent 1.49.0 an endpoint that cannot learn from the server which list applies keeps to the last answer it had, and installs nothing if it has none.

Choose **Save list**, then **Assign** it. **Export JSON** and **Import JSON** move lists between servers.

## Windows drivers, feature updates and hotpatches

Windows Update offers more than security and quality updates. mustra shows them apart, and installs the risky ones only when you say so.

- **Drivers** appear in **Missing patches** marked **driver**, with the device class, manufacturer, model and driver date. No patch run installs one until a patch list covering the endpoint has **Include Windows driver updates** ticked. That list's other rules apply to drivers too, so a name pattern such as `Intel*` limits it to Intel drivers.
- **Feature updates** (a new Windows version, such as 24H2 to 25H2) are marked **feature update → 25H2**. One is installed only when a patch list covering the endpoint sets **Feature update target version** to exactly that version. It can take hours, ends in a restart, and reports through the run like any other job.
- When Microsoft itself holds a device back from a version because of a known problem (a safeguard hold), Windows does not offer it that version. The device then shows **held from 25H2**, with Microsoft's ID for the problem in the tooltip; look it up on the Windows release health page. There is nothing to install until Microsoft lifts the hold or the cause on the device is gone.
- When an upgrade fails, the job says why in words next to Windows' own error code, such as an application that blocks it or a full disk. After the restart the agent checks which version Windows runs: one that was rolled back is a failure, and the result carries Windows' own diagnosis (SetupDiag) when there is one. All of this needs agent 1.13.0.
- **Hold Windows at version** on any list (a block list with only a hold blocks nothing else) stops every feature update past that version, even one another list targets.
- **Hotpatches** are security updates that take effect without a restart; they are marked **hotpatch**. When every update a run installed was a hotpatch, the run does not restart the endpoint, even with **always restart** chosen.
- The **Hotpatch** column in **Devices** shows whether each Windows endpoint is enrolled, eligible but not enrolled, or not eligible. Hover for the reason. Use the **Hotpatch** filter above the table to list them. Enrolment itself is done in Microsoft Intune (a Windows quality update policy with hotpatch allowed).

Endpoints need the current agent for any of this. Older agents list drivers and feature updates as ordinary patches, as they always have.

## Read the results

Each patch run reports per endpoint which updates installed, which failed, and whether a restart is pending. An endpoint that was offline when the run started reports **no response**, which is different from **failed**. If the server is restarted while it is still sending a run, the endpoints it had not reached also read **no response**, with that as the reason; patch them again.

A patch run also checks that the endpoint still works afterwards, not only that the updates are there:

- **degraded**: a service that was running before the run is not running after it (for example an app whose new version needs a newer library). This compares enabled systemd services on Linux, automatic services on Windows (not delayed, trigger-started or per-user ones) and launchd daemons meant to stay running on macOS. Windows and macOS need an agent newer than 1.8.0. If the services could not be read there, the job's detail says they were not checked. The job names the service and does not restart the endpoint.
  An application you check with a probe (below) counts in the same way.
- **verifying**: the job restarted the endpoint and is waiting for it. The endpoint must check in again within 10 minutes and stay up for 10 minutes. If it does not, the job fails, names the kernel it installed and the kernel it booted, and raises a critical notification. Endpoints in the same run still waiting for their maintenance window are held back rather than given the same updates, and the schedule the run came from skips its firings (a one-time schedule is switched off; give it a new time and enable it). When you have looked and accept the updates, open the run under **Deployments** and choose **Release**: the held endpoints wait for their windows again and the schedule fires at its next time. A schedule that rolls out in rings is stopped by its halted rollout instead; use **Resume** or **Abort** there.

On Windows, a job that names an update Windows Update has since replaced with a newer one (Defender's security intelligence updates change several times a day) fails and shows both titles, rather than installing the newer one your patch lists may not yet allow. The next patch run sees the newer title and installs it if the lists permit.

On Debian and Ubuntu, a configuration file somebody edited is kept when the package brings a new version of it. The new one is put beside it, ending in `.dpkg-dist`.

Ubuntu gives many updates to a growing share of machines over some days (phased updates). mustra lists and installs such an update on an endpoint once Ubuntu's own `apt upgrade` would, so two endpoints can show different updates for a while. Security updates are not phased.

### Check that an app still answers

A service can stay active while the app behind it is broken. **Patch → Application Probes** lets you name what to check:

1. Give the probe a name and choose **Web address** or **TCP port**.
2. Enter the address as the endpoint itself reaches it, such as `http://localhost:8080/health` or `localhost:5432`.
3. For a web address, optionally set the status you expect (any 2xx otherwise) and a text the page must contain.
4. Choose the groups or endpoints it is for, then **Save probe**. A deleted group covers no endpoint.

The endpoint runs its probes before a patch job, after it, and again after the restart. An app that is still starting gets 90 seconds.

- **Worked before, fails after:** the job is **degraded** and names the probe. The endpoint is not restarted and the rest of the run is held.
- **Failed before as well:** reported, but not held against the updates.
- **Not checked:** the agent is older than 1.10.0, nothing was installed, or the job ran out of time. This is never shown as passed.

**Only the endpoint itself, unless you say otherwise.** The agent runs with full rights inside your network, so a probe reaches only the endpoint's own addresses, whatever name the address uses. **May connect to another machine** lifts that for one probe. Use it with care: a fault on the other machine then stops this endpoint's patching. A container's own address counts as another machine; use the port it publishes. Link-local addresses, where cloud providers serve credentials, are never reached.

**Other limits:** addresses cannot hold a user name or password. A redirect to another host is not followed. Each try takes at most 10 seconds and reads at most 1 MiB, nothing of the page is sent to the server, and an endpoint runs at most 10 probes. A certificate is checked only for probes that may connect to another machine, because an app's certificate rarely names `localhost`.

## If something goes wrong

- **A Windows endpoint shows no patches at all:** the first Windows Update search can take up to ten minutes; check again later. If it stays empty, look under **Client Health**.
- **Debian or Ubuntu shows no updates, or old ones:** the check reads the package index that is on the endpoint and does not refresh it. Ubuntu's daily apt timer does; a minimal Debian often has it switched off. Turn it on with `APT::Periodic::Update-Package-Lists "1";` in a file under `/etc/apt/apt.conf.d`. A patch job refreshes the index before it installs.
- **Linux shows updates that will not install:** the repository may require a newer package manager key; run `apt-get update` on the endpoint through Direct Connect to see the error.
