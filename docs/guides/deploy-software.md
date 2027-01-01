# Deploy software
<!-- group: Deploy and patch; order: 30; pages: /software -->

Package an application once for Windows, macOS and Linux, then install, update or remove it on any endpoints, now or on a schedule, and see exactly what happened on each one.

## Before you start

- You need **Deploy software and run actions** (`deploy.manage`).
- Know how the application installs silently on each system: an MSI or EXE switch, a `.pkg`, a Homebrew formula, an apt or dnf package.

## The quickest way: add from the library

The library has ready-made packages for common applications (browsers, 7-Zip, VLC, Zoom and others) that install through winget on Windows, Homebrew on macOS and apt on Linux.

1. Open **Deploy → Software Catalog** and choose **Add from library**.
2. Find the application and choose it. It is added as a **draft**.
3. Open the draft, check its commands, and choose **Publish**. A package cannot be deployed until a version is published.
4. Deploy it as described below.

## Create a package yourself

1. **Deploy → Software Catalog → Create Software Package**.
2. Under **Package details**, enter the **Application name** and **Version number**.
3. Under **Platforms**, select each system the package supports: **Windows**, **macOS**, **Linux**. Select more than one and each endpoint gets the commands for its own system.
4. For each platform:
   - **Requirements:** limit it by architecture, Linux distribution or OS version if you need to.
   - **Detection:** choose **Add check** and describe how to tell it is installed, for example **Installed application** named `jq`, or **File exists** at a path. mustra uses this to know which endpoints need the package, and to confirm an install worked.
   - **Install**, **Update +** and **Uninstall +**: for each action, add **Action steps**. Each step has a **Language** (shell, PowerShell, Python, Go), a **Timeout (seconds)** and a **Script**. Choose **Run as** administrator/system, or the logged-in user.
5. Need an installer file? Under **Package files**, choose a file and **Upload**, pick one already uploaded under **Add from uploaded library**, or give an **HTTPS URL** (imported into the server, or downloaded by the endpoint directly when you give its SHA-256). The script finds it in the folder named by `MUSTRA_PACKAGE_DIR`.
6. Need a value that changes per deployment, such as a licence key? Add it under **Shared parameters**; scripts read it from `MUSTRA_PARAM_<name>`.
7. Under **Catalog settings**, choose whether to **Offer in Self Service** and, if so, which **Self Service categories** it is listed under (none ticked lists it under Other; **Manage categories** edits the list).
8. Choose **Save**. The package is a draft.

**Example Linux install step (shell):**

```
apt-get update -qq
apt-get install -y jq
```

**Example Windows install step (PowerShell), with an uploaded MSI:**

```
Start-Process msiexec.exe -Wait -ArgumentList '/i', "$env:MUSTRA_PACKAGE_DIR\app.msi", '/qn', '/norestart'
```

## Test, then publish

1. Open the draft and choose **Test draft on endpoint**. Pick one endpoint you can afford to experiment on.
2. Read the result: each step's output and exit code, and whether detection now says installed.
3. When it works, choose **Publish**. The published version is frozen: changing it later means publishing a new version, and older versions stay available until you retire them.

## Deploy

1. In **Software Catalog**, tick one or more packages and choose **Deploy**, or choose **Deploy** on a package's row. You can also start from an endpoint's page (**Deploy → Software package…**) or from an Interact answer, and those endpoints arrive already selected.
2. Under **Package**, pick the **Version** and the **Operation**: **Install**, **Update** or **Uninstall**.
3. Under **Targets**, tick endpoints on the **Computers** tab, computer groups on the **Groups** tab, or both. Endpoints whose system the package does not cover are greyed out.
4. Fill in **Inputs** if the package asks for any. When several packages are deployed together, each uses its default inputs.
5. Under **Options**: **Allow a required reboot**; **Give up on offline computers after** a set time; a **Rollout plan** to go out ring by ring instead of **All at once**; and, with **Override maintenance windows** (`deploy.override_windows`), **Ignore maintenance windows**. Otherwise deployments wait for each endpoint's maintenance window.
6. Under **Notify**, choose an end-user message to **Tell the person at the computer**, and whether to **Notify me when it finishes** (a bell notification with how many succeeded and failed).
7. Under **When**, choose **Now**, or **Once**, **Daily** or **Weekly** to make it a schedule (times are in your time zone; give it a **Schedule name**).
8. Choose **Preview** to see how many computers would run it and which are skipped and why, then **Deploy now** or **Create schedule**.

## See what happened

**Deploy → Deployments** lists every deployment. Open one to see each endpoint's result:

| Result | Meaning |
| --- | --- |
| **succeeded** | The steps ran and detection confirmed the outcome |
| **failed** | A step failed or detection did not confirm it; open the endpoint's log for the output |
| **timed out** | A step ran longer than its timeout and was stopped |
| **no response** | The agent was not connected, so nothing ran |
| **expired** | The job was still waiting when it expired: usually the endpoint was offline, or a download, a signed-in user or a restart did not come in time. A job that has started its first step runs on |
| **waiting for window** | The endpoint's maintenance window has not opened yet |

**Package Confidence** shows how often each package succeeds across your fleet, and how endpoints' health changed in the day after. A package with little history says **not enough history** rather than a score.

## Go out ring by ring

Choose a **Rollout plan** when you deploy to send a package to a few computers first and stop if it goes badly. Create plans under **Deploy → Rollouts** (they are the same plans Patch and Enforce use): each ring is a computer group or a percentage of the targets, with a **Must succeed (%)** threshold and a **Soak** time. End with a 100% ring, or computers in no ring are left alone.

1. The first ring starts at once. When its results are in and enough succeeded (a computer that did not answer counts as not succeeded), it soaks, is checked again, and the next ring starts.
2. Follow it under **Deploy → Rollouts**. A server restart or upgrade does not lose it.
3. A ring that misses its threshold **halts** the rollout and notifies you. **Resume** accepts that ring as it stands and starts the next, or tries again a ring that could not be started; **Abort** ends the rollout and cancels computers that have not accepted their job yet.

A rollout also halts if a ring's computer group is deleted, if the package is deleted or its version retired, or if the account that started it is disabled or loses the permission to deploy.

## Repeat it on a schedule

Choose **Once**, **Daily** or **Weekly** under **When** in the deploy dialog, or fill in **Deploy → Schedules → New schedule**, for example "update Chrome on all laptops every Tuesday night". A schedule goes through the same checks as deploying by hand each time it runs; endpoints that are offline when it fires are skipped, and groups are re-read every run. To include machines that are asleep, set **Wake offline endpoints first**: see [Wake-on-LAN](wake-on-lan.md).

Choose a **Rollout plan** to send each run out ring by ring, as above. A run that comes due while the last rollout is still running or halted, or after the plan was deleted, is skipped and you are notified; it never goes to everything at once instead. Resume or abort the halted rollout, or choose another plan, and the next run goes ahead.

The deploy dialog uses your browser's time zone; **New schedule** lets you choose another under **Time zone**. The time stays the same when that zone's clocks change to or from summer time. On the day they skip it the run starts as much later; a time that comes twice gives one run. A schedule from before server 1.55.0 is in UTC and runs as it did until you edit it and choose another zone. A run that came due while the server was down starts when the server is back, once.

A **Once** schedule that reaches no endpoint raises a notification, since it does not try again by itself: give it a new time.

A schedule runs with the rights of whoever saved it last.

## Maintenance windows and templates

- **Maintenance Windows** (**Create Window**) say when endpoints in a group may be changed, for example weeknights 22:00–05:00 for servers. Deployments wait for the window. If every group of a window is deleted it restricts nothing, and the list says **Restricts nothing**: edit it and choose other groups, or delete it.
- **Templates** save deployment options you use often (timing, restart behaviour, retries) so each deployment starts from them.

## Action packages

An **action package** runs a command or script and reports whether it worked, with no install state: clear a cache, restart a service, collect a log. Create one under **Deploy → Action Packages** (**New Action Package**) the same way as a software package, without detection. Every run executes the command again. Success can be judged by exit code, by a sensor check afterwards, or both; `docs/ACTION-PACKAGES.md` in the source repository covers every option.

## If something goes wrong

- **"Not published" where the Deploy button should be:** the package has no published version yet. Open it, review the draft, choose **Publish**.
- **No endpoint is eligible:** none of the targets runs a platform the package defines, or detection already says they have it. Check **Install Eligible**.
- **It installed but shows Failed:** detection does not match what the installer actually did. Fix the check (for example the exact application name in **Installed Software**) and publish a new version.
