# Changelog

What has actually shipped, newest first. The console renders this file on
Administration → About, so the running build always shows its own history
rather than a page that can drift from it.

## 1.61.0 — 2027-01-01

Server 1.61.0 and agents 1.51.0. Update the server first; older agents keep working. No manual step.

What behaves differently afterwards:
- **A playbook run that reaches no online endpoint is refused,** also through the API (400), and an approval step can no longer be
  approved after its time has run out.
- **More than five new devices found at once raise one Discover alert** that sums them up, for example at a new site.
- **The server stops with an error when the message broker has lost its data,** for the service manager or container runtime
  to start it again. All endpoints went offline without a word until somebody restarted it.
- **Windows: new key and secret files are readable by SYSTEM and administrators only** (agent 1.51.0). Give the account of a
  service that reads one access to it once; later renewals keep that.
- Lists that are asked for more rows than they can give return their maximum, where they fell back to the small default.
  `matched=false` and `matched=0` on file, process and recorder events no longer switch the filter on, and the deployment
  log refuses a `before` time it cannot read (400).

### Fixed
Under load, restarts and outages:
- **Results from agents are kept while the database is unavailable.** They were dropped after about ten seconds, and the
  action stayed "started".
- **If the server restarts while it sends a patch run, the endpoints it had not reached are listed** as "no response" with the
  reason. They are not patched by themselves afterwards: patch them again.
- A software deployment no longer shows as running after its job has ended.
- A playbook run that was approved or rejected goes on after a short database error. It stayed "awaiting approval" until the
  server restarted.
- A failed vulnerability scan is repeated after 15 minutes instead of 6 hours.
- Deployments and patch jobs are found faster on servers with a long history.

Patching, playbooks and approvals:
- **Automatic patching no longer uses up its attempts when nothing can be installed,** because of a maintenance window, a missing
  patch list or another job.
- Approval requests name the version of the package.
- An approved triage fix that had nothing to send shows as skipped, with the reason.
- Writing, archiving or deleting a threat briefing no longer restarts the wait of automatic patching or repeats its
  notifications. The guide names the permission for writing one, `alerts.triage`.

Compliance, Enforce, file integrity and Discover:
- **Results that hold a NUL character are stored,** as the output of some Windows tools does. One such check lost the whole
  compliance scan, and a failing Enforce fix with such output ran again at every pass. It now stops after three failures.
- Drift is matched across versions of a benchmark that renumber their checks.
- A "none" check says what it found (agent 1.51.0).
- The controls and results reports fail with an error when a benchmark cannot be read, instead of leaving it out.
- **File integrity reports a write to a file that a program held open,** and a watched path such as `C:/inetpub` no longer
  reports every file as added.
- Discover keeps the name of a device that has gone.

Windows:
- **Install commands work on Server 2016,** which did not offer TLS 1.2 by itself.
- An install that failed can be removed.

Console and exports:
- The Reports page says when and why a report could not be sent.
- Dashboards offer every column, also one that only later endpoints have.
- Limits on names, labels and reasons count characters, so text in non-Latin scripts is no longer refused early.
- Negative numbers in CSV exports stay numbers, and CEF exports no longer put a backslash before a pipe in a value.

## 1.60.0 — 2027-01-01

Server 1.60.0 and agents 1.50.0. Update the server first; older agents keep working. No manual step.

What behaves differently afterwards:
- **Saving a question with a field that does not exist is refused,** also through the API, and the answer names the field. It
  was saved and matched nothing. A field that a question already has stays allowed, so the question can still be changed.
- **Running an install command again keeps the flags you added to the agent's service.**
- **Only the newest backup of a replaced certificate or credential is kept** (agent 1.50.0). Older `.mustra-bak-…` copies
  beside the file, which hold the old private key, are deleted after the next successful change.
- **Uninstalling the agent keeps files in Reveal's quarantine.** The folder `reveal-quarantine` stays behind.

### Security
- **A role limited to computer groups can no longer change what runs outside them.** It could publish, edit or retire a
  package that somebody else's schedule, playbook, rollout or Self Service runs on other endpoints, and so run its own
  commands there. The same goes for end-user messages, rollout plans, surveys, credential connections, attributes and
  automatic threat patching, and for installing the agent over SSH on a host that is somebody else's endpoint. The refusal
  names the endpoints. Drafts, and packages that nobody outside the groups uses, work as before.
- **Self Service branding and help need a role that covers the whole fleet.**
- **Uninstalling the agent removes the temporary administrators of open remote sessions** (agent 1.50.0). They stayed, with
  `sudo` without a password on Linux.
- **Windows: a renewed certificate, key or secret keeps its access list** (agent 1.50.0). It took the folder's, which can let
  every user read it. Check the keys that were renewed before this update.
- A private backup key that was set in place of the public one is no longer shown in the console and the log.

### Added
- **Deploying an update warns when an endpoint has a newer version than the target,** in the list of endpoints and in the
  confirmation. The applicability API has `newer_than_target`.
- Encrypted configuration in backups accepts the longer `age1pq1…` keys that newer versions of `age-keygen` make.
- `GET /api/access/me` lists the endpoints a limited role may act on, as `agent_ids`.

### Fixed
Installing and uninstalling:
- **Install commands work as root without `sudo` and behind a proxy,** and say so when `curl` is missing. Installing over SSH
  also works without `bash` or `curl`.
- **Windows: a failed update starts the old agent again,** and uninstalling from Apps works without an elevated shell.
- macOS: the installer waits for the agent before it says that it failed, and uninstalling removes the log.
- **Home Assistant: a new install command enrolls a revoked endpoint again** (add-on 1.2.2).
- Setting up a server explains certificate errors, refuses a URL given as the public hostname, and no longer damages an
  `.env` without a newline at the end.

Console:
- **Pressing Save twice no longer creates a second report, Reveal rule or rule set,** and a slow save no longer overwrites
  another one that was opened in the meantime. The same goes for provisioning images and machines.
- **The endpoint page offers only what your role may do,** and says why the rest is missing. On an endpoint outside your
  management rights it offers no actions.
- **The endpoint list no longer misses a change that arrives while the page is loading.**
- Editing an archived threat briefing no longer puts it back among the active ones.
- Opening another threat briefing, or starting a new Reveal quick search, no longer shows the late answer of the one before.
- Editing a network survey keeps its retired endpoints, and saving a Self Service category keeps what you typed in others.
- Settings that are refused store nothing, where the API stored the parts before the mistake.
- A patch job whose maintenance window is open while its endpoint is offline says so. It expired with "Maintenance window did
  not open".
- The suggested name of a schedule in the Deploy window follows the operation, cloning a built-in sensor opens the editor,
  and provisioning says that it is turned off to people who cannot change its settings.

These need agent 1.50.0:
- **A certificate or secret whose reload command leaves a program running no longer hangs.** It held up every later
  certificate, secret and temporary-account job on that endpoint until the agent restarted. Updates by community scripts and
  Homebrew installs had the same wait.
- **Sensors, custom sensors and the software scan count the time a Linux or macOS machine sleeps.** A daily sensor on a laptop
  that is open eight hours a day ran every third day.
- **Windows restarts the agent's service when it ends with an error.** It counted as stopped on purpose.
- **The agent's own log stays bounded** on Windows while the agent runs, and on macOS, Alpine and FreeBSD.
- Uninstalling removes the agent's browser registration.

## 1.59.0 — 2027-01-01

Server 1.59.0 and agents 1.49.0. Update the server first; older agents keep working. No manual step.

What behaves differently afterwards:
- **Endpoints with apt or dnf install nothing while it is not known which patch list applies to them** (agent 1.49.0). When
  the server cannot read the list or does not answer, the agent uses the last one it got. Without one the job fails with
  that reason; before, it installed from the endpoint's own sources.
- **In a question, "computer group is not X" finds endpoints that are in no group at all.** So do "does not contain" and
  "is none of". Saved questions, and the triage fixes that use one, can match more endpoints than before.
- **SCIM: creating a user as inactive is refused with a 409 when that account is active.** The answer was a 200, and the
  account stayed active.
- **A Windows update that Microsoft classifies as a security update counts as security, also without a severity rating**
  (agent 1.49.0). Patch lists and rules for security updates only now include it, a block list for them blocks it, and
  rules for updates without a severity no longer match it.
- **The component search and the SBOM exports of the fleet or a group leave out retired endpoints.**

### Security
- **What is open ends with the access it was opened with.** The live endpoint list, a live question, the assistant's answer
  and a remote desktop went on after their user had signed out, or the session had expired or the API token was revoked. A
  remote desktop also went on without the permission or the computer group it needs. They are checked every 15 seconds now.
  An open remote desktop therefore also ends when the sign-in reaches its maximum length.
- **A live question's answers need the content set of its sensor.** The random ID of somebody else's question was enough to
  read them while it ran.

### Fixed
- **Backup and restore work on the published server image.** It had no `pg_dump` and `psql`, so every backup under
  Administration → Backup failed there. Images built from a checkout have them. If you run a published image, update, take a
  backup and check that it is listed.
- **Deploy patches keeps its target.** When the chosen endpoint, site or system left the list while the page was open, the
  target became every online endpoint without a word. The choice stays now, and the confirmation names it.
- **Deploy and Delete on the packages pages act only on the selected packages that are shown,** not on ones that a search or
  a filter hides.
- **The Deploy window starts each deployment once.** When one of several packages fails, pressing again sends only the rest.
  "Run now", saving a schedule or a new Enforce policy, "Remove unused" and the deploy buttons of a CVE also act once per
  click.
- **Opening another Enforce policy while a typed one is still being prepared** no longer gives it the other policy's checks
  and fixes.
- **Ticked devices on the Patch page stay ticked** when the page reloads itself during a patch job.
- **A late answer no longer replaces what was opened last:** built-in packages, playbooks and their runs, the preview of
  macOS updates, the audit log and file events.
- **SPDX exports are valid when a package names a license that is not on the SPDX list,** such as plain "BSD".
- Enrollment token times use the server's time zone, like other times.
- **A certificate kept in `/etc/ssl/certs` and presented by a service gets expiry alerts** also when it is marked as an
  authority. Public roots still get none.
- **An SBOM export says when an endpoint's scan stopped early or never ran.**
- **MCP and the assistant say when a policy or an endpoint does not exist,** instead of finding no drift or no containers.
  `list_enforce_drift` also takes a policy's name.
- MCP and the assistant find the endpoints of a deployment by "no response" and "no_response" alike.

These need agent 1.49.0:
- **macOS: a job for selected updates fails with the reason when the list of updates cannot be read.** It was reported as
  done. All updates with the same title are installed, and one that is no longer offered is named.
- **Alpine and FreeBSD: a selected package that was removed no longer stops the other updates.** It is left out and named.
- **Linux and FreeBSD: a kernel that was held back, by a pin for example, is reported as not installed,** not as waiting for
  a restart.
- **openSUSE and SLES: an endpoint that cannot reach its repositories and lists no updates shows a failed check,** not "up to
  date".
- **FreeBSD 15 with a packaged base system: a new kernel asks for a restart.**
- **The gems that come with Ruby are in the software inventory.** Container images are read again once for it.

## 1.58.0 — 2027-01-01

Server 1.58.0 and agents 1.48.0. Update the server first; older agents keep working. One column is added to an
existing table at the first start; no manual step.

What behaves differently afterwards:
- **Expiry alerts cover a self-signed certificate that a service presents,** also when it is marked as an authority, as
  openssl does. There can be a first round of alerts for certificates that are about to expire or already have.
- **The API refuses to apply patches to an endpoint, or to update agents, when it cannot read the request.** A mistyped
  ring updated every ring, and a mistyped restart warning became one minute. A request without a body works as before.

- **Import your Wazuh SCA policies again.** Rules that wrap over several lines, or that are written at the same indent as
  `rules:`, were dropped, and comments became part of a value. Policies already imported keep the rules they have. After a
  new import a check that passed by mistake can fail, and where Enforce remediates it, Enforce will act on it.

### Security
- **An open remote desktop (Guacamole) ends when its user's account is deactivated or deleted,** within about 20 seconds. It
  went on until they closed it or its time ran out. Desktops that are open during the update are not covered.

### Fixed
- **A nightly backup that was written while the server's clock was ahead** no longer stops the later ones until that date.
- **A guest taken out of its backup job is no longer announced as "Backup recovered".**
- Backup status matches a guest to its endpoint when one side has the full host name and the other the short one.

- **The lists of recorded sessions say how many there are** when they show only the newest 200. In the API a shell session
  that is still open comes first.
- **A triage fix that needed an approval finds its run** also when the deployment gave a long answer.
- **Anomalies close again on fleets with more than 5,000 open ones.**
- **Several SCIM group lists at the same time no longer block each other** and everything else that needs the database.
- An open remote desktop ends when its endpoint is removed from the inventory.

These need agent 1.48.0:
- **A network survey that runs out of time keeps the device it was reading,** and the next run does not report devices as new
  that this one never reached.
- **A software inventory scan noted while the endpoint's clock was ahead** no longer stops the scheduled scans until that date.
- **Red Hat, Rocky, Fedora, Amazon Linux and Homebrew on a Mac: the public roots in `cert.pem`** are no longer listed as
  certificates of the endpoint.
- Linux without a known package manager no longer logs an error each time installed apps and pending updates are checked.

## 1.57.0 — 2027-01-01

Server 1.57.0 and agents 1.47.0. Update the server first; older agents keep working. One column is added to an
existing table at the first start; no manual step.

What behaves differently afterwards:
- **Group rules and saved queries compare reported numbers as numbers:** 95.0 equals 95. "In", "not in" and the text
  operators now work on counts, the number of CPUs and memory; a rule made through the API with one of them matched nothing
  and can match endpoints now. Version numbers are text as before: 1.1 is not 1.10.
- **Decided approval and access requests are deleted with the run history,** after 400 days unless you set another number
  under Administration → Record Retention. Recorded sessions and their transcripts are never deleted.
- **An endpoint access request that nobody answers within seven days expires.**
- **The API refuses a software schedule with an unknown operation or frequency.** An `uninstall` was saved as a daily
  install; the operation is called `remove`.
- **Evidence that could not be collected is announced as that,** with the source "Evidence". It came as "Patch run failed",
  which could also start playbooks that wait for failed patch runs. If a playbook of yours relied on that, give it the new
  source.
- **Linux without systemd or OpenRC (most containers, runit, s6, dinit): services are "not supported here".** Every
  collection failed there. Needs agent 1.47.0.

### Security
- **Work that runs later stops when the person it runs as loses the permission for it:** patch schedules and rollouts,
  scheduled deployments, unattended playbooks, Reveal rules and network surveys. It went on as long as the account was
  active, and without any role left it was not limited to computer groups either. The reason is shown; somebody with the
  permission can save it again and take it over. **Check after the update that your schedules still run** if the people who
  made them have changed roles.
- **An approval given through an API token runs the operation with the rights of whoever asked for it,** and not with those
  of the token.
- Running a schedule by hand that overrides maintenance windows needs the permission to override them.

### Fixed
- **An approved operation that a restart of the server cut off is marked as failed,** and a notification says whether nothing
  was done or it may have run in part. It stayed "approved" for ever. It is never run again by itself.
- **The lists of approvals and access requests say when they are shortened,** and show up to 1,000 waiting requests. They
  stopped at 200 without a word.
- **An export to a file with a fixed name empties the file when nothing is left to list.** It went on showing what was gone.
- **A ring of a patch rollout is no longer started twice** when the server could not save that it had started.
- **Apple MDM: a command that the server can no longer decrypt fails with the reason,** and the ones behind it go out. It
  held them up.
- **An Apple MDM enrollment link is used up only by the profile it hands out.** A link preview in a chat, or an error on the
  server, could spend it.
- **Discover no longer shows a "last seen" in the future** when the endpoint that found the device has a clock that is ahead.
- **Network surveys no longer take a host named "backups" for a UPS,** "jonas-pc" for a NAS or "casa" for a firewall.
- The sensor catalog and the guides say how the update check on Debian and Ubuntu works: it reads the package index as it
  is and does not refresh it. They also say how to have it refreshed.

These need agent 1.47.0:
- **Results from an endpoint whose clock is wrong are dated correctly.** A custom sensor that just ran was shown as stale.
- **The result of a Self Service install is no longer lost** when the connection drops during the install.

## 1.56.0 — 2027-01-01

Server 1.56.0 and agents 1.46.0. Update the server first; older agents keep working. Three columns are added to existing
tables at the first start; no manual step.

What behaves differently afterwards:
- **Run history is deleted after 400 days:** questions asked, deployment, patch and playbook runs, MDM commands and network
  surveys. It was kept for ever. The first clean-up comes an hour after the update. If you need older runs, set another
  number under Administration → Record Retention before that; 0 keeps everything. The audit log is
  not touched: it can have a limit of its own now, which is off.
- **Dashboard panels and reports on a saved question count endpoints,** and keep to the computer groups of the person they
  run for. They counted different answers. Numbers in such donuts, bars and stacked charts change, and alerts on them can
  fire differently.
- **Linux: the firewall in use is reported,** not the first one installed. A ufw or firewalld that is switched off hid the
  nftables or iptables rules beside it. Compliance results and groups that ask about the firewall can change. Needs agent
  1.46.0.
- **openSUSE and SLES: sudo's default rule no longer makes everybody an administrator.** It asks for the password of root.
  The list of local administrators gets shorter, and groups and compliance results that use it can change. Needs agent
  1.46.0.
- **Alpine: the agent refreshes the package index every four hours,** so updates are found without somebody running
  `apk update`. If that fails and nothing is found, the reason is shown. Needs agent 1.46.0.

### Security
- **A new account no longer gets what a deleted account with the same username owned:** schedules, private dashboards, saved
  questions and pending approval requests. They move to `name (deleted)`, and the audit log says so. Accounts that took over
  a username before this update keep what they have; check those.

### Added
- **Scheduled reports and YARA scans have a time zone,** as the other schedules do since 1.55.0. Existing ones stay in UTC
  until you edit them. A report carries the date of its own zone.

### Fixed
- **An incremental export to a file with a fixed name adds to the file.** Each run replaced what the runs before had written.
  Two exports in the same second no longer overwrite each other either.
- **Renaming the break-glass account keeps its schedules, second factor and API tokens.**
- **An approval request that has expired can no longer be approved.**
- **Copies of the database left behind by an interrupted backup or restore are removed** after a day.
- A report filter such as `! fail`, with a space, works.
- A report or playbook with the schedule `once` is refused with the reason; it never ran.
- **Questions with several conditions on one software component find their matches again.**
- **An endpoint with a slow clock is no longer shown as offline.**
- **The restart check after patching no longer misjudges an endpoint whose clock is wrong.**
- **Discover keeps the names of devices when the DNS server fails,** and asks again an hour later.
- A custom sensor that stopped is no longer shown as current for hours because the endpoint's clock was ahead.

These need agent 1.46.0:
- **Windows: the tray, Self Service and steps that run as the signed-in user work over Remote Desktop,** when nobody is at
  the console and one person is connected.
- **Temporary administrator accounts work on an endpoint whose clock is wrong,** and end when they should.
- **Messages and surveys keep their deadline there too.**
- **An update lock dated in the future no longer blocks agent updates.**
- openSUSE and SLES: the system's public root certificates count as the trust store.
- macOS: Setup Assistant's own account is no longer listed as a signed-in user.
- Windows: errors of the security posture check show accented and non-Latin letters.

## 1.55.0 — 2027-01-01

Server 1.55.0 and agents 1.45.0. Update the server first; older agents keep working. Three columns are added to existing
tables at the first start; no manual step.

What behaves differently afterwards:
- **Patch, software and playbook schedules have a time zone.** A daily or weekly run keeps its time when the clocks change;
  it came an hour earlier or later. New schedules start in your browser's zone. Existing ones stay in UTC and run as before
  until you edit them and choose another. An API request with a `time_of_day` and no `timezone` means UTC. A server before
  1.55.0 reads every time as UTC, so check these schedules if you ever go back to one.
- **Retiring an endpoint that is online is refused, with the reason.** Its next heartbeat used to undo it without a word.
  Turn it off or uninstall the agent first.
- **Compliance and Enforce results leave out retired endpoints,** also in reports and exports: those retired by hand and
  those without contact for more than 30 days. The report of the endpoint itself keeps them.
- **An export to Discord or Slack sends up to five messages,** and says how many lines were left out. It cut everything
  after the first message.

### Security
- **Transcripts and recordings of remote sessions are kept when an endpoint is removed or purged.** Somebody with the
  permission to remove an endpoint could remove the record of what they did on it.
- **An action is in the audit log also when its caller has hung up** before the entry was written.

### Fixed
- **Somebody renamed by the identity provider (SCIM) keeps what is theirs:** schedules, dashboards, saved questions,
  triggers, rollouts and triage assignments.
- **A certificate uploaded for several endpoints is on record for each of them,** and revoking it covers them all.
- **Alerts lost because a delivery queue is full are written to the server log.**
- **Retiring an old version of a package no longer changes which version is current.**
- **A package's update is no longer offered for ever where Windows writes the same version with more zeros,** as 7.4.6.0 for
  7.4.6.
- The uninstall hint names `sudo` only on systems that have it; Alpine and FreeBSD come without.

These need agent 1.45.0:
- **Certificates on FreeBSD and OPNsense are found where those systems keep them:** `/usr/local/etc`, `/var/etc`,
  `/var/db/acme` and `/etc/certificates`.
- **The public roots in `/etc/ssl/cert.pem` on Alpine and BSD count as trust store,** not as certificates of the endpoint.
- **A changed clock is no longer taken for a restart.** A deployment, a patch job or a restart prompt that waits for one went
  on without it, or kept waiting when the restart corrected the clock.
- **Deployments no longer expire on arrival at an endpoint whose clock is ahead.**
- **On a Windows in another language, SYSTEM and similar accounts** among the local administrators are no longer listed as
  domain accounts.

## 1.54.0 — 2027-01-01

Server 1.54.0 and agents 1.44.0. Update the server first; older agents keep working. No manual step.

What behaves differently afterwards:
- **A deployment to everybody or to a group leaves out endpoints that were retired,** by hand or after more than 30 days
  without contact. It waited for them for ever. Name one in a deployment of a published version and its job waits for its
  return. Scheduled software actions and rollouts skip them too.
- **Vulnerabilities, Risk and Health leave those endpoints out as well,** and they raise no new-vulnerability alerts. Their
  own page keeps what they last reported, and what was found meanwhile is announced when they come back.
- **Certificates lists show the first 200 rows,** with a search box that looks through all of them.
- **Renewing a certificate, or uploading one, while a renewal of it runs answers 409.**
- **A maintenance window repeated every few weeks keeps to that interval without a start date,** counted from the day it was
  created. It opened every week, so patches and deployments that wait for such a window now run less often. The console
  always sets a date; only windows made through the API can be without one.
- **File integrity on FreeBSD also watches** `master.passwd`, `rc.conf`, rc.d scripts, crontabs, sudoers and package sources.
  Needs agent 1.44.0. Update the server before the agents, or the first check reports these files as new.
- **`deploy/init.sh --start` gives agents their own version number,** not the server's. A stack that already hands out agents
  numbered like the server keeps doing so, and the script says it.

### Fixed
- **Syslog forwarding no longer loses events while the collector restarts,** and a slow collector no longer holds up the
  console. Up to 10,000 events wait, in order and with the time they happened; those dropped beyond that are counted in the
  server's log.
- **Large lists of the whole fleet are sent compressed.**
- **Large fleets: Certificates opens in under a second,** and expiry alerts take far fewer queries. With 3,000 endpoints
  the page took 7 seconds.
- **A managed certificate has one renewal at a time.** Two could run at once and install two certificates. A server restart
  does not leave it locked.
- **An endpoint removed while in network quarantine keeps its quarantine,** and can be released when its agent registers
  again.
- **The MCP hardening tool and the Comply scores are much faster on a large fleet,** and the tool no longer lists checks under
  an exception as failing.
- **A survey that an endpoint did not confirm in time ends as "no response",** not as failed, and a late answer counts the
  endpoint as asked.
- **The first expiry check of a large fleet no longer overruns the queue of an integration,** which dropped events.
- Waking a group that still names a removed endpoint works with a remembered SecureOn password.
- A removed endpoint leaves other open consoles at once.
- The guides and the Patch page say that schedules are kept in UTC, and that a run missed while the server was down starts
  once it is back.

These need agent 1.44.0:
- **The agent's recovery job works on Alpine.** The installer says so when no cron service runs it.
- **Triage bundles from FreeBSD, OPNsense and TrueNAS CORE hold that system's own files and connections,** and those from
  Alpine include connections, mounts and services.
- **FreeBSD endpoints report the name of their time zone,** so windows in their local time follow clock changes.
- **An agent running as root on RHEL 7 and 8 is no longer reported as having reduced rights.**

## 1.53.0 — 2027-01-01

Server 1.53.0 and agents 1.43.0. Update the server first; older agents keep working. Three columns are added to existing
tables at the first start; no manual step.

What behaves differently afterwards:
- **Uninstalling the agent lifts a network quarantine.** Left behind, its firewall rules kept the machine cut off with
  nothing to release it. If they cannot be removed, the uninstaller stops and says so. Needs agent 1.43.0.
- **After the update signing key was replaced, an install command with a new token brings an endpoint the new key.** It had
  to be uninstalled first. Needs agent 1.43.0.
- **An install command that names no site keeps the endpoint's site.** It used to move it to the default one, and out of
  the groups and schedules that target its site.
- **A rollout's end-user notice is shown as each ring starts,** not to everyone at the beginning.
- **"Has a value" and "has no value" ask about the field you name,** not about its whole sensor: `directory.domain
  not_exists` finds endpoints in no domain. Saved computer groups keep their members: their rules are rewritten once, as a
  comparison of the sensor's count. Add the rule again to use the new meaning. Saved questions use it at once.
- **A playbook message that gets no answer is recorded as "no response",** not as failed. It still stops the playbook
  unless the step says to carry on.
- **Home refreshes less often on a large fleet:** every 7 seconds at 3,000 endpoints, never slower than every 10.
- **Home Assistant: an ordinary install command is refused while the add-on is set to inventory and patching only.** Use
  one created for that mode.

### Added
- `deploy/nats/gen-certs.sh --add <address>` adds an address to the broker's certificate and keeps those it has.
- `GET /api/compliance/results` takes `state` and `limit`. Without them it lists everything, as before.

### Fixed
- **Large fleets: Threats, Deployments, Comply, Patch and Home open or update much faster.** With 3,000 endpoints, Threats
  took 11 seconds and takes less than one.
- **A halted or waiting deployment stays under Active,** however many started after it.
- **Lists that are cut say so:** Deployments, Anomalies, Hunt, Integrity and Enforce.
- **A group preview always matches the rules on the page,** and filters in software inventory, components and controls no
  longer show a late answer to an earlier choice.
- **Computer Groups names the endpoints whose data could not be read,** as rules on that data leave them out.
- **Changing a saved question restarts the history of the dashboard panels that use it.**
- **A compliance policy file over 8 MB is refused** instead of being cut off.
- Anomalies counts only open ones as acknowledged or suppressed, and a dashboard alert no longer rounds its number onto the
  threshold.
- **Percentage rings keep their share when a rollout's target shrinks,** as it does when patched endpoints leave it.
- **Cancelling a deployment whose start was not confirmed asks the endpoint.** It was marked cancelled, although it may run.
- **Certificate and app credential renewals that found the endpoint offline run soon after it is back,** not up to twelve
  hours later.
- **Every app credential that a renewal replaced is removed at the provider,** also when two renewals fall within one grace
  period.
- **Agents install again on RHEL and Rocky 8 and Ubuntu 20.04,** whose curl is older.
- **Updating the Home Assistant add-on keeps its options,** and an add-on set to inventory and patching only can be updated.
- **The Windows uninstaller accepts a password with accented letters.** Run an install command to get the new uninstaller.
- Late results of a deleted draft's test are dropped.
- The server guide and deploy/README describe HTTPS, the agents' address and the broker's certificates correctly.

## 1.52.0 — 2027-01-01

Server 1.52.0 and agents 1.42.0. Update the server first; older agents keep working. No new tables or columns.

What behaves differently afterwards:
- **Self Service installs of published packages wait for the endpoint's maintenance window.** They started at once before.
  Agents before 1.42.0 show the "queued" message as an error.
- **Changing what a dashboard panel counts starts its history again** and deletes the old samples. With a computer group
  filter, an area panel shows the present value only, instead of the whole fleet's history.
- **Integrity Monitor reports files over 32 MB that were changed in place,** by their modification time. One that is
  written all the time, such as a database, is reported often.
- **When endpoint data cannot be read, computer groups answer an error** instead of looking empty.
- **Updating an Enforce policy through the API without `os` keeps its platform.** It used to widen it to every platform;
  send an empty value for that.

### Security
- **Passwords on command lines are hidden before they are stored.** The process history and the process list of every
  endpoint kept them, for all who may open it. They are replaced in URLs, after common options and variables, and after
  the short options of `mysql`, `curl`, `sshpass`, `openssl` and FreeRDP. The server does this for older agents too. An
  unusual option is not recognised. Older entries keep theirs until they expire, after 30 days at most.
- **Deployment logs hide a secret also** inside JSON, when another secret begins with it, and when it spans several lines.
  Needs agent 1.42.0.

### Fixed
- **Triage no longer lists compliance checks under an exception as failing.**
- **A scheduled network survey catches up with endpoints that were offline** once they are back, and no longer calls a
  device that answered twice outside its subnets.
- **Risk counts a vulnerable package once per endpoint.**
- **A YARA scan whose start was not confirmed stays open and can be cancelled.** It was marked failed, although it may run.
- **An interrupted app credential renewal is recorded and tried again,** and a second one at the same time is refused. A
  new credential is kept for download when pushing it to the endpoint fails.
- **App credentials: an Authentik key pair still in use is not deleted,** and applications beyond the provider's first page
  are found.
- **Cancelling a deployment that the endpoint no longer knows ends it.**
- **Deleting a draft package ends its running tests,** and a refused removal names the software that needs the package.
- When the connection to the message broker is lost, the console says so in words.

These need agent 1.42.0:
- **Collected evidence is kept for up to 7 days** while the server does not take it. It was dropped after 60 attempts.
- **Deployment checks compare versions and numbers by value,** so 1.10 is newer than 1.9. A SHA-256 may be in capitals.
- **A sensor snapshot that waited to be sent no longer replaces a newer one.**
- **After a certificate renewal, the agent looks for the new certificate under the names it is for.**

## 1.51.0 — 2026-12-31

Server 1.51.0 and agents 1.41.0. Update the server first; older agents keep working. No new tables or columns.

What behaves differently afterwards:
- **Sign-ins and failed sign-ins are in the audit log,** and go to syslog and integrations with it. After 20 failures in
  ten minutes, the rest share one entry.
- **Updating a record that does not exist answers 404.** It used to create it, so an old page could bring back what
  somebody had deleted. Create with POST; it still takes an ID of your choice.
- **An indicator with a new value or kind drops the findings of the old one.**
- **The break-glass account cannot take the name of somebody's account.** It took over that account before.
- **nftables counts as a firewall only when it filters incoming traffic,** so some Linux endpoints will show their
  firewall as off. Needs agent 1.41.0.
- **Watching one file reports only that file,** not its whole folder. Needs agent 1.41.0.

### Changed
- **The audit log names the group, role, token or AI connection that was changed,** and records changes of the agent
  timeouts and the update repository. Removing one that does not exist answers 404.
- **Names in use, passwords over 72 bytes and unreadable backup requests are refused with the reason.** A role without
  permissions can be created, and spaces around a new username are dropped.
- Switching an identity provider without saying on or off is refused. It used to switch it off.

### Fixed
- **Evidence is accepted from an endpoint that answered late or was away,** instead of being thrown away.
- **Old backups are not deleted when the backup settings cannot be read,** and a package that is uploaded or deleted
  during a backup no longer makes it fail.
- **Go sensors and scripts are built again after a restore** from a backup without package files.
- **Compliance shows an error when its exceptions cannot be read,** instead of counting them as failures.
- **The SBOM summary leaves out retired endpoints.**
- **Reveal and SBOM scans, network surveys, network boot for a reinstall and action logs reach an agent that is just
  reconnecting.**
- Cancelling a YARA scan says why the endpoint did not answer, and acknowledging a signal finding that does not exist
  answers 404.

These need agent 1.41.0:
- **Patch jobs do not call held or phased updates installed,** and end when the final check hangs. A finished job clears
  an old "last check failed".
- **A container engine that fails keeps its containers in the list, and Proxmox backup storage out of reach its backups.**
- **Linux services that are not installed are no longer listed as stopped.**
- **Packages locked on FreeBSD are left alone, and a busy `pkg` or `rpm` is waited for.**
- Shortened text no longer ends in half a character.

## 1.50.0 — 2026-12-31

Server 1.50.0 and agents 1.40.0. Update the server first; older agents keep working. No new tables or columns.

What behaves differently afterwards:
- **Discover can show devices it did not show before,** and raise alerts for them. It took a device for an endpoint when
  the endpoint had once used that address.
- **Versions of components are compared as their makers do:** 1.0 is 1.0.0, Final and RELEASE are not pre-releases, and
  1.1.1w is later than 1.1.1. The list of vulnerable components can change.
- **Only work that can change files marks a file change as expected.** Notices, surveys, evidence, quarantine, stopped
  processes and jobs that still wait no longer do.
- Deleting an Ansible Vault password that an Enforce policy uses is refused, with the names of the policies.

### Security
- **A local user can no longer hang or exhaust the agent through a file it reads** for a compliance check, Enforce or
  integrity monitoring, such as a pipe or an endless or huge file. A file over 32 MB, or a link the agent refuses, is
  unknown to these checks. Needs agent 1.40.0, so update the agents.

### Fixed
- **Notices, surveys, certificates, app credentials, temporary accounts, wake requests and settings reach an agent that is
  just reconnecting.**
- **A scheduled network survey runs once an endpoint is back** when all of its endpoints were offline.
- **Updating indicators, watchlists, integrity monitors, labels, custom sensors and evidence settings keeps the fields the
  request leaves out.**
- **Evidence is not deleted early when its retention cannot be read,** and an empty storage field is no longer saved as 0.
- **Endpoints keep their custom sensors when the server cannot read them for a moment,** results are kept in the order
  they arrived, and a NUL character in the output no longer loses the report.
- **Acknowledging an indicator or integrity finding is in the audit log,** and a deleted custom sensor is listed by name.
  Acknowledging an indicator finding that does not exist answers 404.
- **Turning "follow links" on or off no longer reports links as changed.**
- **A failed upload of a provisioning boot file leaves no file.**
- **An import whose source went silent says so** every time, instead of "context canceled" now and then.

These need agent 1.40.0:
- **An SBOM scan cut short by a restart runs again.**
- **The download of a Go sensor no longer counts towards its timeout.**
- **A late change of a watchlist no longer reports every file as added.**
- **Removing an app from the SaaS library no longer discards the numbers of the others.**

## 1.49.0 — 2026-12-31

Server 1.49.0 and agents 1.39.0. Update the server first; older agents keep working. No new tables or columns.

What behaves differently afterwards:
- **Updating through the API keeps what the request leaves out,** on almost every route. Before, many updates cleared or
  switched off what was missing. Send an empty value or `null` to clear a field. Among others, an Enforce policy updated
  without `mode` keeps enforcing, and an update of a schedule that keeps its maintenance window override or wake needs
  the permission for it.
- **An endpoint refuses an agent update while it installs patches or software.** Send it again when that is done. Needs
  agent 1.39.0.
- **A file, folder or registry key the agent may not read is unknown to compliance checks and Enforce,** not absent, so
  a score can change. Needs agent 1.39.0.
- The first start removes references to Reveal rules, YARA rules, notifications and packages that no longer exist.

### Security
- **A user can no longer become root through a deployment that runs as the logged-in user.** The agent gives that user
  the deployment's folder, and a file placed there could make it hand over a file of root's as well. Mainly macOS and
  FreeBSD; Linux refuses the simplest way by default. Needs agent 1.39.0, so update the agents.
- **The database password is no longer on the command line of `pg_dump` and `psql`.** While a backup or restore ran, every
  account on the server's host could read it. If other people have accounts there, or command lines are recorded, change
  the password after the update.
- **On macOS, the agent uses its download cache only when the folder is its own.** Any account could prepare it, and so
  choose where the agent deleted and wrote files. Needs agent 1.39.0.
- **A stored secret stays with the server it was saved for.** Changing the address of remote_write, Fleet, a Splunk, Loki
  or ServiceNow integration, a Connect export with headers or a credential provider to another host asks for the secret
  again, also through the API. So does an identity provider when its issuer changes.
- **The audit log records only the host of a webhook or remote_write address.** The rest is often a credential, and
  earlier entries still have it: if people may read the log who should not know it, replace those addresses.
- **A sudo command with control characters is in the sign-in record, and a link into `/proc` no longer stops integrity
  monitoring.** Linux; needs agent 1.39.0.

### Changed
- **Many more changes are in the audit log:** deleted packages, credentials, schedules, policies, plans, templates and
  integrations, saved packages and plans, schedules and exports run by hand, patches applied to one endpoint, and
  acknowledged findings.
- **Approval policies can cover Apple MDM.** The guides and the console no longer say that quarantine, Enforce or Reveal
  can wait for approval; they never could.
- **The import of a package from a URL goes on when the page is closed,** has no 30-minute limit any more, and stops
  when the source sends nothing for two minutes. It says why it failed.

### Fixed
- **A command sent while an agent reconnects reaches it.** When there is no answer, the console says whether nothing was
  started or the endpoint may have received the command.
- **The Self Service version of a package can be unpinned again.**
- **A Reveal rule set that names a deleted rule can be saved.** Deleting a rule, notification or package now also removes
  what refers to it.
- **An Ansible Vault password can be added on the Endpoints page.**
- **Saving one form of the settings no longer discards what is typed in the others,** and a new SCIM token stays on the
  page to be copied.
- **Sync now of the directory stops when the settings are refused,** and Integrations shows whether the directory is on.
- **A CSV row with a line break in it is one message over UDP syslog.**
- **A compliance scan cut short by a restart of the agent no longer removes the other results.**
- **The assistant keeps the numbers of a numbered list.**

These need agent 1.39.0:
- **An agent update over a slow link no longer shows "did not respond".**
- **An Enforce fix or custom sensor cut off by a restart of the agent no longer counts as failed.**
- **A command that had to wait longer than the server waits for its answer is not run late.**
- **Go sensors, Go scripts and installers run on Linux where `/tmp` is mounted `noexec`.**

## 1.48.0 — 2026-12-31

Server 1.48.0 and agents 1.38.0. Update the server first; older agents keep working. No new tables or columns.

What behaves differently afterwards:
- Messages and surveys that nobody answers before their deadline, or that a newer one replaces, end as **expired**. They
  count as not successful in the totals, and raise no alert. Needs agent 1.38.0.
- A message whose deadline has passed is refused, also as a step of a playbook, which then fails.
- Endpoints retired by hand, or offline for more than 30 days, no longer count in the Prometheus metrics, the pending
  patches and their export, and the backup status of Proxmox guests.
- Updating a message or a survey through the API keeps what the request leaves out, the deadline too. Send `null` to
  clear the deadline.
- An approval policy or action group with a computer group that does not exist, and a Connect export without a saved
  query that exists, are refused.

### Security
- **Reports and Connect exports keep to content sets.** Somebody who may manage settings, but whose role is limited to
  certain saved questions and sensors, could have the answer of any saved question sent out. Adding a question, or sending
  a report or export somewhere else, now needs the right to it. Those already in one stay, so review them once.

### Changed
- **A Reveal rule whose author's account is gone can be taken over:** save it, and it scans within your management rights
  from then on.
- **Saving and deleting a Connect export, and deleting a Hunt indicator, are in the audit log.**
- **Connect offers every source for an export,** also missing patches, compliance, Enforce results and playbook runs.
- **Deployment downloads go on where they broke,** also after a restart of the agent, and no longer stop after 30
  minutes. A package's own download limit still applies. Needs agent 1.38.0.
- **Surveys are announced on Windows** while the tray helper runs. Needs agent 1.38.0.
- **The Notify page no longer offers a final countdown and a gentle warning.** Neither ever did anything. The API still
  accepts both fields.

### Fixed
- **A deployment that is at work past its expiry can download the files of its later steps.**
- **The server waits up to 30 seconds for a slow message broker when it starts,** instead of ending after five.
- **A Go sensor whose compilation takes too long says so,** instead of "exit status 1".
- **The server waits while an endpoint downloads the files of a command package.**
- **A maintenance window that starts in the hour skipped by daylight saving no longer opens an hour early.**
- **First-run setup can be tried again after a database error,** and says so when a password is longer than 72 bytes.
- **Dialogs, Reveal rules and edit forms work by keyboard,** and fields without a name have one for screen readers.
- **A SCIM group without an external ID is no longer shown as "local".**
- **A deleted endpoint in a static group no longer keeps people with limited management rights from changing the group.**
- **The Access page shows deleted computer groups as deleted,** and says which playbook runs a policy holds.
- **A playbook's flow diagram follows changes to its steps,** and Client Health fits a phone screen.

These need agent 1.38.0:
- **Deployments as the signed-in user, the list of users and notifications work on Linux distributions without utmp.**
- **Postponed messages are announced again on Linux and macOS.**
- **"Remind me" buttons say 1h 30m for 90 minutes,** not 2h.

## 1.47.0 — 2026-12-31

Server 1.47.0 and agents 1.37.0. Update the server first; older agents keep working. No new tables or columns.

What behaves differently afterwards:
- **Backups to keep** counts nightly and manual backups separately: 7 keeps up to 7 of each, so the folder can take twice
  the space.
- An assistant that names several endpoints or groups at once gets their IDs back and has to choose.
- Updating a computer group through the API keeps what the request leaves out. Send an empty value to clear it.
- **Patch jobs that restart if needed now restart Proxmox and minimal Debian endpoints after a kernel update.** They
  reported before that no restart was needed.
- A program that a deployment script leaves running stays, also for one-off scripts. A timeout or a cancel still ends it.
- Certificates of endpoints retired by hand, or quiet for more than 30 days, are no longer listed, announced as expiring
  or renewed. They come back with the endpoint.

### Security
- **A local user can no longer turn the backup of a certificate or credential against the endpoint.** Whoever could write
  to the folder of such a file could plant a link there and have the agent, which runs as root, overwrite any file. Linux,
  macOS and FreeBSD; needs agent 1.37.0. Update the agents, and keep these files in folders that belong to root.

### Changed
- **The check for updates after a restart is repeated for up to ten minutes** when the network or Windows Update is not
  ready yet. Needs agent 1.37.0.
- **Of what an Enforce fix prints, the beginning and the end are sent.** A fix that printed a lot lost the results of the
  whole policy run. Needs agent 1.37.0.
- **Controls in Notify, Engage, Playbooks and Hunt show only to people who may use them.**
- **Deleting a group says what was turned off with it,** and shows why a deletion was refused.
- **A one-time software schedule that reaches no endpoint sends a notification.**

### Fixed
- **A group that SCIM creates under an existing name gets its members and external ID.** Members that cannot be stored are
  now an error instead of being dropped.
- **"Install now" for macOS updates through Fleet is no longer marked as failed after a minute,** an older run no longer
  removes a newer declaration, and a timeout sends a notification.
- **Manual backups no longer push out the nightly ones.**
- **The Entra settings are stored whole or not at all,** and a refused save keeps what was typed.
- **The group editor keeps members it cannot list,** and refuses a rule without a value.
- **Renaming a computer group through the API no longer empties it.**
- **Copy buttons work when the console is opened without HTTPS.**
- **Forms that should be hidden stay hidden, and lists keep the choice when they are redrawn.**
- **A refused question to the assistant no longer blocks the conversation.**

These need agent 1.37.0:
- **A first certificate or credential that fails to install is removed again,** and the message no longer says that a
  previous one was restored.
- **A certificate or credential path that is a link stays a link,** and the file behind it is changed. A credential put
  back after a failed reload keeps its owner and mode.
- **Writing a credential to an empty `KEY=` line no longer overwrites the next line.**
- **A deployment whose download does not fit on the disk fails at once and says why,** instead of downloading again until
  it expires. Partial downloads left by a restart of the agent are removed.
- **A package script that leaves its program running no longer fails with "WaitDelay expired".**
- **An installer that asks for a restart no longer causes two** when "validate after a restart" is set.
- **Updates with long names or versions are no longer missing** on Amazon Linux 2 and CentOS 7.
- **The agent forgets deployments that finished more than 90 days ago.**

## 1.46.0 — 2026-12-31

Server 1.46.0 and agents 1.36.0. Update the server first; older agents keep working. No new tables or columns.

What behaves differently afterwards:
- Self Service refuses a package that only has commands outside the endpoint's maintenance window, and says when to try
  again. A package with a published version is queued, as before.
- An integrity watchlist that names a folder which is itself a link now covers the files behind it. The first list after
  the agent update is the baseline for them.
- Updating a dashboard or a report through the API keeps what the request leaves out. Send an empty value to clear it.
- Metrics of retired endpoints are no longer exported.

### Security
- **Wrong two-step codes given while signed in are limited.** Somebody with a stolen session of a local account could try
  codes until one fits, and turn two-step sign-in off or replace the recovery codes. After five wrong codes the account
  has to wait for these two; signing in counts separately.
- **Dashboard panels keep to content sets.** Somebody whose role is limited by content sets could read other saved
  questions and sensors through a panel. Panels that a dashboard already has stay.

### Added
- **Notifications when a patch schedule cannot start its rollout,** is paused because its author is gone, or was to run
  once and reached no endpoint.
- **`GET /api/risk?view=overview`** answers with the counts and the packages with the most findings only. Home uses it and
  loads less.

### Changed
- **Resume on a rollout tries a ring that could not start again,** instead of counting it as done.
- **Installs of command packages through Self Service are in the audit log.**

### Fixed
- **Intune data stays when a read of Intune fails.** It was gone until the next sync.
- **Remote sessions end after the remote provider is changed from Guacamole.**
- **macOS updates through Fleet are not installed when the patch lists cannot be read.**
- **An email reaches the other recipients when the mail server refuses one address.**
- **Integrity monitoring and the file watcher watch the files of a named folder that is itself a link.** Needs agent
  1.36.0.
- **A Debian release that is not affected by a vulnerability is no longer shown as "fixed in 0".**
- **A managed certificate in the Windows store is announced once when it nears its end,** and an older copy beside it no
  longer replaces the issued one.
- **A certificate that is served from `/etc/ssl/certs` is counted.**
- **An uploaded file with several certificates finds the one its key belongs to,** and an old-style encrypted key is named
  as password protected.
- **The guides say which approval policy covers the steps of a playbook:** only one for Playbooks.

## 1.45.0 — 2026-12-31

Server 1.45.0 and agents 1.35.0. Update the server first; older agents keep working. One new column, added by itself:
`playbook_runs.requester_id`.

What behaves differently afterwards:
- Action groups also bind playbook steps, scheduled Enforce passes, Self Service and automatic threat patching. If you
  use them, endpoints outside a module's group are now skipped or refused there.
- A scheduled playbook does not start when the person it runs as may not use one of its packages. You get a notification.
- Red Hat, CentOS, Oracle Linux, Amazon Linux and SUSE endpoints are matched to their benchmark, also by **Scan now** and
  the daily scan. Compliance scores change.
- Import SCA policies again, under the same name, when they use `variables:`, repeat a check ID, or write texts below
  their key.
- A Reveal exclusion covers whole folder names: `/srv/backup` no longer covers `/srv/backup-1`.
- After the agent update, Reveal reads every text file once more.

### Security
- **Nobody approves their own playbook run with an API token.** Starting a run as yourself and approving it with your
  token, or the other way round, passed for two people. Runs started before the update are still compared by name.
- **A playbook needs the packages it installs.** Somebody whose role is limited to certain packages could install others
  through a playbook. Moving schedules and playbooks to another package version now asks for the package and for
  management rights over the endpoints too.
- **Action groups bind work that nobody starts by hand:** the install, patch, enforce and quarantine steps of a playbook,
  scheduled Enforce passes, Self Service installs, and automatic patching from threat briefings.

### Added
- **A notification when a scheduled or triggered playbook cannot start.**
- **Maintenance Windows shows when a window's computer groups were deleted,** and says when the window therefore
  restricts nothing.
- **A compliance rule can list several paths,** separated by commas, and holds when one of them does. Enforce reads them
  too. Needs agent 1.35.0.
- **Benchmarks for CentOS, Oracle Linux, Amazon Linux and SUSE are recognised,** and so are published file names such as
  `cis_ubuntu22-04`. CentOS uses the Red Hat benchmark when it has none of its own.

### Changed
- **A playbook skips a published package on endpoints outside the package's computer groups,** as it did for command
  packages. It failed there.
- **Evidence collection keeps 256 MB of the disk free** and stops before it fills it. Needs agent 1.35.0.
- **An alert may be sent twice** when the server crashes just after delivering it.

### Fixed
- **A patch schedule does not run twice when the server restarts while sending it.** Endpoints it had not reached yet
  miss that run.
- **An Intune sync or restart no longer goes to another computer with the same name.** It is refused when several Intune
  devices could be the endpoint.
- **An approved request runs exactly as it was asked.** Approved Intune actions failed, and an approved agent downgrade
  ran as an ordinary update. Whoever approves now sees the action and its options.
- **People limited to some endpoints can save and run schedules for those.** An edit that leaves the groups out is no
  longer refused as one for the whole fleet.
- **A device replacement waits for the maintenance window** instead of reporting no response after three hours.
- **The fixed version of a vulnerability is the one for the endpoint's own release.** It could be another release's.
  Advisories stored earlier are read again, up to 2000 with each scan.
- **Alerts that wait for an integration survive a crash of the server.**
- **SCA policies with `variables:` work.** Their checks always failed, and the ones that begin with "not" always passed.
- **Red Hat endpoints find their benchmark.**
- **Texts below their key in an SCA policy are read,** instead of only `>`.
- **An SCA policy that repeats a check ID keeps its results.**
- **The notice that a compliance scan finished leaves out excepted checks.**
- **Reveal, YARA, SBOM, certificate scans and evidence collection look into a folder you name that is itself a link.**
  Needs agent 1.35.0.
- **A Reveal exclusion no longer covers folders whose names only begin the same.** Needs agent 1.35.0.
- **Reveal finds text in UTF-16 files,** which are common on Windows. Needs agent 1.35.0.
- **Long names in the Groups table wrap.**

## 1.44.0 — 2026-12-31

Server 1.44.0 and agents 1.34.0. Update the server first; older agents keep working. No new tables or columns.

What behaves differently afterwards:
- Playbooks no longer patch or run a command package outside an endpoint's maintenance window. A step waits for the
  window and fails when its timeout ends first: give such a step a longer timeout, or run the playbook in the window.
- A script that updates a playbook and leaves out `group_id` or `os` keeps the playbook's targets.
- The server ends with an error when the message broker closes its connection for good. The compose file starts it again;
  a server that you run by hand needs something that does.

### Security
- **Playbook steps follow maintenance windows, patch lists and block lists.** A patch step ignored all three and a step
  with a plain command package the windows, so somebody who may run playbooks could do what otherwise takes the right to
  override windows. A patch step is skipped when the lists block everything, and fails while another patch job is open on
  the endpoint. Update the server.

### Added
- **A warning when two machines use one agent identity,** for example after a disk was copied with the agent on it.

### Changed
- **Updating a playbook through the API without `group_id` or `os` keeps its targets.** It widened the playbook to every
  endpoint. Send `"group_id": ""` to mean every endpoint.
- **Names of new computer groups have at most 100 characters.** Longer existing names keep working and no longer stretch
  Home and Dashboards.
- **Discover, computer groups, the software inventory and starting large deployments and patch runs are much faster on
  large fleets.** Within one run, who is in a group can be up to 30 seconds old.
- **An acknowledged indicator finding opens and alerts again** when the process starts again, the file is created or
  written again, or something comes back after it was gone for a day.
- **The server stops with an error when its connection to the message broker is closed for good,** so that Docker starts
  it again. It ran on without hearing from any endpoint. A server that you run by hand needs something to restart it.

### Fixed
- **Alerts that wait for an integration are kept when the server is stopped,** and delivered after the next start.
- **An alert that cannot be listed in the console still reaches integrations and playbooks.**
- **YARA findings are not lost when the database fails while they are saved.**
- **An agent whose broker connection is closed for good starts again by itself** and carries on with evidence uploads.
  Needs agent 1.34.0.
- **Evidence with a very long list of files or memory regions arrives.** The upload failed after an hour of tries. Needs
  agent 1.34.0.
- **Evidence that the server already stored is not sent again.**
- **`cd $HOME`, `cd /opt/app*` and `cd My\ Files` work in Direct Connect.** Needs agent 1.34.0.
- **Long evidence file names that are not in English no longer end in a broken character.** Needs agent 1.34.0 for the
  part on the endpoint.
- **A software schedule whose target lists hold only blank IDs is refused.** It was saved for every endpoint.
- **A playbook that a schedule, event or webhook starts cannot be given a quarantine step in the console,** as the API
  already refused.
- **A playbook's package step waits as long as the package's command may run,** instead of failing after 20 minutes.
- **No warranty warnings for retired endpoints.**
- **The AI assistant says so when its provider gives no answer or withholds one,** and a kept conversation with a blank
  answer can be continued.
- **The API answers 400 for an unreadable time in the audit log's `since`,** and AI clients (MCP) get a refusal for a NUL
  character in an argument. Both were a server error.

## 1.43.0 — 2026-12-31

Server 1.43.0 and agents 1.33.0. Update the server first; older agents keep working. The table `agent_watch_baseline`
gets one column, which the server adds when it starts.

What behaves differently afterwards:
- A finding that you acknowledged alerts again when it fires again.
- A webhook whose address answers with a 301 or 302 redirect shows as failed. Enter the address it leads to.
- Software seats can go down, as retired endpoints no longer take one.
- The first integrity list of an endpoint that had a full one is a new baseline: changes made between the two lists are
  not reported.

### Security
- **A request with a very long endpoint ID cannot cut the server off from its endpoints.** Any signed-in account could
  send one to `POST /api/query`; the message broker then closed the server's connection until the server was restarted.
  Update the server.

### Changed
- **An acknowledged signal, Sigma or YARA finding that fires again alerts again.** It opened again, but nobody was told.
- **Integrity Monitor names the endpoints that watch more than the 3,000 files they hash,** and says where the list ends.
  Files past the end are no longer reported as removed or added. Needs agent 1.33.0; for older agents it only shows that
  the list is full.
- **Large fleets are much faster and need far less memory.** With 5,000 endpoints, computer groups answer in 3 seconds
  instead of 16 to 19, the Risk page in 3 instead of 18, and security scores in 2 instead of 12. Interact, software,
  exploitability and remediation gain as much. Storing vulnerability scan results is about four times faster.
- **Software seats no longer count retired endpoints:** at once when retired by hand, after 30 days when an endpoint was
  retired because it went quiet.
- **MCP: `limit` of `list_pending_updates` is for the whole answer,** not for each endpoint, and at most 50 endpoints are
  listed unless it is higher. `endpoints_total` and `truncated` say what is left out.

### Added
- **Questions can ask about `computer_group`.**
- **`GET /api/risk` takes `agent_id`, `vuln_id` and `view=grouped`,** which gives one entry per vulnerability.
- **SCIM: `/Schemas/{id}` and `/ResourceTypes/{id}` answer,** both lists have the standard format, and the membership
  filter of Entra ID is accepted.

### Fixed
- **Alert emails are tried again when the mail server asks to come back later,** as with greylisting. Deliveries that can
  be tried again now are for about eight minutes.
- **A webhook that answers with a 301 or 302 redirect shows as failed.** The event was dropped and counted as delivered.
- **An event that matches several indicators gives a finding and an alert for each.** Only the first one counted.
- **YARA scans on change keep the waiting files over a server restart,** and take up to 2,000 per endpoint instead of the
  first 200. The scan says how many were left out.
- **Cancelling a YARA scan that the endpoint no longer has ends it at once.** It showed as running for up to six hours.
- **Linux endpoints without journald read `auth.log` or `secure` when it appears after the agent started,** for sign-in
  events and Sigma rules. Needs agent 1.33.0.
- **Discover knows a managed laptop by its network cards** after it left the network, and no longer lists it as unmanaged.
- **Remote sessions connect to the network card that has the router,** not to a virtual adapter.
- **Links in a dashboard panel keep the computer group** that the panel was filtered by.
- **The API answers 400 for numbers and dates out of range,** and 404 when retiring, restoring or describing an endpoint
  that does not exist. Both were 500 or a false success.

## 1.42.0 — 2026-12-31

Server 1.42.0 and agents 1.32.0. Update the server first; older agents keep working. No new tables or columns.

What behaves differently afterwards:
- Endpoints with a Debian or Ubuntu kernel show many more vulnerabilities, often around a thousand, and their risk scores
  rise. The first scan takes a few minutes longer.
- The file and process feeds have more rows: a file that was written and removed gives two events, and the same command
  from different parents one row for each.
- Single sign-on makes one more request to the provider when the ID token leaves something out.

### Security
- **One event cannot make the server drop the others of its batch.** An event with a NUL character, or a matched value too
  long for the database's index, made it refuse the whole batch, with every detection in it. Probably any local user of an
  endpoint could cause that through the system journal, and so hide other events. Update the server.
- **Deactivating a user through SCIM ends their sessions for good.** After a `PUT` they worked again once the user was
  reactivated.

### Fixed
- **A file that is written and then made executable, renamed or removed right away is reported as written.** Only the last
  step was sent, so Sigma file rules and YARA scans on change missed it. Needs agent 1.32.0.
- **The same command from another parent, folder or program path is reported on its own.** It was counted with the first
  one, and Sigma rules on `ParentImage`, `Image` or `CurrentDirectory` missed it. Needs agent 1.32.0.
- **YARA scans of changed files cover names with special characters,** such as `job[1]`. One such as `x**y` stopped the
  scan of the others that had changed with it. Needs agent 1.32.0.
- **Events gathered just before an agent stops, restarts or updates are sent.** They were lost. Needs agent 1.32.0.
- **A new folder in the integrity watch set is watched at once,** and files already in it are reported. It took up to ten
  minutes. Needs agent 1.32.0.
- **Debian and Ubuntu kernels are matched against advisories.** They had no findings at all. Only the kernel that runs
  counts. The first scan lists what it finds without announcing it.
- **A Direct Connect transcript says when a command's output was cut** at 256 KB.
- **Sorting and filters of a table use the right column** after columns were moved or hidden.
- **Thousands of selected endpoints can be handed to another page** from Interact and Anomalies. The address became too
  long for the server. If the selection is lost on the way, nothing is selected.
- **The list of backups opens faster.** Every archive was unpacked each time.
- **An uploaded backup over the size limit is reported as too large,** not as damaged.
- **Macs enrolled after a backup was made keep their enrollment when it is restored.** They removed it, with every profile.
  Enroll them again with a new link to manage them.
- **Single sign-on asks the provider for names, addresses and groups that the ID token leaves out,** and a missing address
  does not erase the stored one. A provider that does not answer fails after 15 seconds instead of hanging. The set-up
  steps for Entra ID say that sign-in has to be allowed by group.
- **SCIM:** creating a user who exists but is inactive reactivates the account, the external ID of a group can be changed,
  `count=0` returns only the total, and a display name is built from the given and family name.
- **A very long section of a report is cut at a whole row and says so.** The sections after it were lost.
- **The links of a dashboard panel list the endpoints that the panel counted.**
- **A criticality that could not be saved says so** on the Risk Score page.

## 1.41.0 — 2026-12-30

Server 1.41.0 and agents 1.31.0. Update the server first; older agents keep working. No new tables or columns.

What behaves differently afterwards:
- Playbooks skip endpoints outside the computer groups of a command package.
- Compliance checks can change to unknown where a program is missing or a folder is too large to search.
- After a restore everybody signs in again, and rollouts, queued deployments and overdue one-time schedules wait for somebody to start them again.
- Compliance benchmarks imported before have to be imported again to correct their checks.

### Security
- **Restoring a backup signs everybody out.** Sessions that had been ended since the backup was taken worked again after
  the restore, for whoever still had the cookie. API tokens and recovery codes are as they were in the backup: revoke
  again what you have revoked since.

### Fixed
- **A playbook's "wait until it checks in again" waits for the restart.** It ended at the first heartbeat, before the
  endpoint went down. An endpoint that shows no restart within three minutes goes on, and the step says so.
- **A playbook no longer counts an endpoint as succeeded** when its package step timed out, expired, was cancelled or was
  not supported there, or when none of the settings of an Enforce step could be evaluated.
- **A published package's playbook step has a time limit:** the step's own, or 90 minutes, or longer when the package's
  steps may take longer. One waiting job could block the playbook for good.
- **Command packages keep to their own computer groups in a playbook.** Endpoints outside them are skipped, and a deleted
  group means no endpoint.
- **Imported benchmarks read escaped quotes and backslashes correctly.** Some checks always failed or wrongly passed.
  Import the benchmarks that you use again.
- **A compliance check does not pass because a program is missing.** The shell's "not found" counted as the program's
  output. The check is now unknown. Needs agent 1.31.0.
- **A compliance rule about files in a folder is unknown when the folder is too large to search completely.** A rule that
  a file must not exist passed there. Needs agent 1.31.0.
- **Enforce no longer runs the Linux fix on FreeBSD.** Drift is reported there. Needs agent 1.31.0.
- **Software that is detected by file hash, file version or registry value can be installed** where it does not exist yet.
  Needs agent 1.31.0.
- **Version checks work for Debian and Ubuntu packages with an epoch,** such as OpenSSH and Docker, and an app without a
  version does not break the checks on others. Needs agent 1.31.0 for checks on the endpoint.
- **A deployment that has begun does not expire halfway.** Needs agent 1.31.0.
- **Alpine endpoints restart** after deployments and patching and from Self Service. Needs agent 1.31.0.
- **A small clock correction is not taken for the restart that a deployment waits for.** Needs agent 1.31.0.
- **Numeric package parameters refuse `NaN` and infinity,** and a value that contains `$(name)` stays as it was typed.
- **A restored server does not repeat work that was done since the backup.** One-time schedules ran again, and commands to
  Macs, queued deployments, armed installs and rollouts went on from where the backup had them. That work is now stopped,
  and a notification says what to start again.
- **A backup or restore that fails says why,** for example that the disk is full, and that nothing was changed. The API
  answers 503 or 507 instead of 500.
- **Windows installs can enroll at the first sign-in.** The command was longer than Windows Setup accepts. A computer name
  of digits only, which Windows refuses, is now refused when the install is armed.
- **Debian installs from an https mirror use https.**
- **An empty file can be collected as evidence,** and a stored file whose size has changed is recorded as an integrity
  failure when it is downloaded.
- **Triage bundles keep the newest part of a large journal** and say what was cut. Needs agent 1.31.0.
- **Files under `/proc` are collected with their contents.** They arrived empty. Needs agent 1.31.0.

## 1.40.0 — 2026-12-30

Server 1.40.0 and agents 1.30.0. Update the server first; older agents keep working. The `jump_grants` table gets two
columns at the first start.

What behaves differently afterwards:
- Patch jobs on Fedora and RHEL that restart "if required" do restart after a kernel update.
- Self Service hides command packages that have parameters or files.
- A revoked endpoint that is reinstalled with a token appears as a new endpoint, next to the old one.
- An API update of an integration that does not exist answers 404.

### Security
- **Jump Gate: nobody approves their own request through an API token.** Somebody who may both ask for and approve access
  could approve their own request with a token of theirs, or their token's request themselves. An approval for one token
  could also be used by another of the same name, and a session whose reason held a character the database cannot store
  had no time limit. Update the server; requests from before the update keep working by name.

### Added
- **Patching on openSUSE and SUSE Linux Enterprise.** Their updates are listed and installed through zypper, all or only
  those a patch job selects. Tumbleweed is upgraded as a whole, as Arch is. On read-only systems such as MicroOS updates are
  listed but not installed. Needs agent 1.30.0.
- **Sigma correlations of correlations.** A rule can wait for another count, such as many failed sign-ins and then a
  successful one. Rules on event logs that do so need agent 1.30.0; an older agent says that it does not support them.

### Fixed
- **Reveal quarantines, deletes and restores files of up to 2 GB.** A search by hash finds files that large, but over 8 MB
  the endpoint said that the content had changed. A quarantine that would fill the endpoint's disk is refused, and the file
  stays where it is. Needs agent 1.30.0; the console says so for an older one.
- **Network quarantine on Linux endpoints without `nft` holds.** When the allowed addresses changed and the new iptables
  rules could not be applied, the endpoint was no longer isolated. Rules that another firewall put in front, and missing
  IPv6 rules, are now noticed and corrected too. Endpoints with `nft` were not affected. Needs agent 1.30.0.
- **A Mac comes back online when its old agent hangs while exiting.** The hung process kept the agent's database locked, so
  no agent could start until the Mac was restarted, and an update was rolled back. The agent now continues on a checked
  copy of the database (#218). Needs agent 1.30.0.
- **Patch jobs work on Fedora 41 and later.** dnf 5 refused an option, so every job failed at the download. Needs agent
  1.30.0.
- **Patch jobs on Debian and Ubuntu keep a configuration file that you edited.** The job failed there and left the package
  half installed. The package's new version of the file is saved beside yours as `.dpkg-dist`. Needs agent 1.30.0.
- **Updates that Ubuntu is still phasing in are left alone** until they reach the endpoint, as held packages are. They made
  jobs fail on 24.04 and were installed early on 22.04. Needs agent 1.30.0.
- **Fedora and RHEL say that a restart is needed after a kernel update,** also without `yum-utils`. Jobs set to restart if
  required did not restart there, and now do. Needs agent 1.30.0.
- **Patch jobs on Linux no longer end the session of whoever is signed in.** Display managers, consoles and VNC servers are
  reported as running old code instead of being restarted. Needs agent 1.30.0.
- **Arch: packages held back by `IgnorePkg` are not listed as pending** on a system in a language other than English. Needs
  agent 1.30.0.
- **A program left running does not hold up a Linux or FreeBSD patch job,** nor make a custom sensor that succeeded fail.
  Needs agent 1.30.0.
- **File integrity and certificate checks that run out of time are not sent as complete.** Files were recorded as removed
  and then as added again. Both checks also get more time. Needs agent 1.30.0.
- **An answer counts only for the notification or survey it was given to.** A click could answer a newer one that had
  arrived meanwhile, such as a restart prompt that nobody had seen. Needs agent 1.30.0.
- **A network mount that hangs no longer stops the Linux agent after about two days.** Needs agent 1.30.0.
- **The agent's buffer keeps to its limits while the endpoint is offline.** Needs agent 1.30.0.
- **Buffered results are kept while the message broker takes none,** for example because its disk is full. Agents dropped one
  after another. Needs agent 1.30.0.
- **A compliance check whose command runs out of time is unknown.** What it had written so far was judged as its answer, so
  an Enforce policy could remediate what was in order. Needs agent 1.30.0.
- **A folder that you take out of the integrity watch set is let go at once.** It was reported on until the agent
  restarted. Needs agent 1.30.0.
- **Directory sync reads groups with more than 1,500 members.** Active Directory sends those in parts, and they were
  synced with no members at all, which hid them from Impact.
- **A certificate is not renewed again as soon as it is issued.** With "renew before expiry" as long as the certificate's
  life, it was renewed and its service reloaded every hour. It is now renewed once a third of its life has passed, at the
  earliest.
- **An API update that leaves out `enabled` changes nothing about it.** It switched integrations and custom sensors off, and
  paused update probes and backup sources on. An integration also keeps its events and minimum severity, and an update of
  one that does not exist answers 404 instead of creating it.
- **Self Service no longer offers command packages with parameters or files.** They ran with the parameters unfilled or
  without the files. Publish a version of the package to offer it; the Self Service page says so.
- **Waiting and approved Self Service requests always stay in the list.** They dropped out behind 200 newer ones, and could
  no longer be decided or revoked.
- **A Self Service request notifies the console** and the chat and email integrations that follow notices. Nobody was told
  before. An endpoint can no longer ask for a package that is disabled or not offered to it.
- **Long Discord messages keep their links.** The end was cut off, and with it Approve and Deny.
- **Maintenance windows that open less than once a year show their next opening.**
- **Software costs in different currencies are not added together.** They were shown as US dollars. The CSV export has a new
  last column for the currency, and the API lists the totals per currency in `costs`.
- **SBOM exports attach a vulnerability to the right package** when two ecosystems have one of the same name and version. An
  export that cannot read the findings fails instead of listing none.
- **The console says when part of a page did not load,** with a button to reload it. Lists stayed on "loading…" or looked
  empty when the server reported an error or could not be reached.
- **The pages say when a downloaded exploit feed could not be stored.** The old one was shown as current.
- **Two fixes of the remediation gallery work where they did not.** "Recover an interrupted dpkg" always gave up on Debian
  and Ubuntu endpoints without `fuser`, because it took a process of unattended-upgrades that only waits for the shutdown
  for a running installation. "Fix time synchronisation" reported success in a container, where no time service runs, and
  could not start chrony on Alpine. If you have added them, the gallery offers their version 2.
- **Reinstalling with an enrollment token brings back an endpoint whose credential was revoked or damaged.** The agent
  ignored the new token and stayed away. It returns as a new endpoint. Needs agent 1.30.0.
- **The install command says why the server refused it,** such as an expired or used-up token, instead of only error 401.
- **The installer warns when the agent runs but has not connected,** and shows its last log lines.
- **The Linux installer works with `wget` when `curl` is missing.** With neither, it stops before it changes anything.
- **A failed download of the server's CA no longer leaves an endpoint with its agent stopped.**
- **Installing the agent on Windows over SSH works.** The command was longer than Windows accepts, so it never started.
- **A new server starts on Docker versions before 29.** They refused the network settings; `init.sh` now records two free
  subnets for them.
- **`init.sh` shows the address that agents really use,** keeps the CA when that address changes, and issues a missing
  server certificate again. The guides' steps for changing the address and for upgrading Postgres are corrected.

## 1.39.0 — 2026-12-30

Server 1.39.0 and agents 1.29.0. Update the server first; older agents keep working. No new tables or columns.

### Fixed
- **Killing a process and quarantining an endpoint work at once,** even while a package command is running there. The
  console said that the endpoint did not respond, and the action still happened later. A package command sent during a
  managed deployment is refused right away instead of running late. Needs agent 1.29.0.
- **Agent results keep arriving after the message broker refuses some of them.** Refused messages piled up until later
  results were lost. Needs agent 1.29.0.
- **A command's answer that is too large for the broker is shortened** instead of showing as "no response". Needs agent
  1.29.0.
- **A slow live question, such as a search for patches, no longer holds up the others** to the same endpoint. Needs agent
  1.29.0.
- **Debian and Ubuntu packages that were removed but not purged are not listed as installed.** They also counted in
  software detection and vulnerabilities. Needs agent 1.29.0.
- **An agent update whose updater never started is not taken for one that did,** and one that failed while it was prepared
  can be tried again at once. Needs agent 1.29.0.
- **Collected evidence is kept when the agent restarts during its upload,** and a managed deployment continues after a
  restart that emptied the temporary directory. Needs agent 1.29.0.
- **YARA scans of a folder in `/dev` or `/run` that you name, such as `/dev/shm`, include its subfolders.** Needs agent
  1.29.0.
- **Recorded network events name the right process** when a process ID has been used again, and process starts missed under
  heavy load on Linux are reported as a gap. Needs agent 1.29.0.
- **No false new vulnerabilities after a server restart.** The first scan did not wait for Debian's security tracker, so
  findings that Debian had fixed or dismissed were open again, and could be announced. When the tracker cannot be reached,
  its earlier verdicts are kept and the download is tried every hour.
- **Findings in software libraries stay when a scan cannot read the list of libraries.** They disappeared until the next
  scan.
- **Backups and restores finish when you close the page** or a proxy stops waiting. A second restore is refused while one
  is running (409).
- **An email that was sent is not reported as failed** when the mail server hangs up right after taking it. Long lists of
  recipients are folded, as mail servers require.
- **A refused save of the agent settings stores nothing.** Some of its fields took effect at the next restart.
- **"Delete retired endpoints after" takes at most 36,500 days.** A very large number deleted them almost at once.
- **AI clients are told what is unknown.** `list_vulnerabilities` names endpoints whose packages were not looked up,
  `list_pending_updates` counts those that never checked and refuses an unknown endpoint, and `list_packages` shows the
  platforms and parameters of published versions and marks disabled packages.

## 1.38.0 — 2026-12-30

Server 1.38.0 and agents 1.28.0. Update the server first; older agents keep working. No new tables or columns. Most of
this release is about scripts that use the API: a field you leave out of an update now keeps its value. If you change
things through the API, check the first two items.

### Fixed
- **An update through the API no longer lifts a limit it does not mention.** Only somebody who may edit the object could
  do this, and the console always sent every field. Check these if a script of yours saves them:
  - A module's **action group** saved without `enabled` was switched off, so the module could act on the whole fleet.
  - A **jump policy** saved without them lost its approval and its reason, and its time limit went back to 30 minutes.
  - An **API token** limited to AI clients (`mcp_only`) could use the whole API after a rename.
  - A **role** saved without `computer_group_ids` reached the whole fleet, and without `content_set_ids` all content.
  - A private **dashboard** saved without `shared` was shown to everybody.
- **An update that does not mention its targets keeps them.** Leaving out `group_ids` meant every endpoint for maintenance
  windows, client profiles, patch lists, jump policies, Reveal rules and rule sets, and schedules; leaving out `group_id`
  did for Enforce policies. Send an empty value to choose every endpoint. An Enforce policy whose group was deleted asks
  for one.
- **An update without `enabled` leaves the switch as it is.** It switched off, or back on, action groups, AI settings,
  certificate renewals, client profiles, exports, Enforce policies, integrity monitors and labels, jump policies,
  maintenance windows, patch lists, playbooks and their triggers, reports, Reveal rules and rule sets, SaaS monitoring,
  schedules, signals, threat remediation and YARA schedules.
- **What is new and covers the whole fleet starts switched off** when the API call does not say otherwise: Reveal rules,
  rule sets and schedules without targets. So does a new playbook trigger.
- **Integrations hear when a deployment of commands has finished.** Only published versions and patch runs sent
  "Deployment finished". Runs that ended before this update are not announced.
- **"Deployment finished" counts each endpoint once.** One endpoint read as "2 of 2 succeeded" for a published version.
- **A playbook respects what a package needs.** Its architecture, memory and free disk space were ignored for packages made
  of commands. An endpoint that does not fit now skips the step, with the reason.
- **No file integrity change is merged into the next one when the server restarts.** With many snapshots waiting, one could
  be read ahead of an older one, and two changes to a file were recorded as one.
- **Proxmox Backup Server: backups in namespaces are read.** Only the root namespace was. Old copies in a namespace can now
  raise overdue alerts: remove the ones you no longer need.
- **A backup job that ends with warnings is not shown as failed.**
- **An AI client is told when a container's release notes are cut** at 20 releases, or when the running version is older
  than the releases that were read.
- **A webhook that fails does not put its address in the log.** Errors of exports, integrations, jump webhooks and package
  imports held the whole URL, which can contain a token. They now name the host only. If your server log is kept or sent
  elsewhere and shows such an error, replace that webhook's token.
- **One slow or background command no longer blocks Direct Connect** on that endpoint until the agent restarts, and a bare
  `cd` goes to the right home directory. Needs agent 1.28.0.
- **Command output is held to its limit while it is read** in Direct Connect, Ansible and triage. A command that printed
  without end could fill the agent's memory. Needs agent 1.28.0.
- **Direct Connect transcripts are complete.** Output with NUL bytes and answers that arrive after the page is closed are
  kept, a command without an answer does not read as a success, and the API opens sessions older than the newest 500.
- **Direct Connect runs one command at a time**, and never shows one endpoint's answer or typed command in the session of
  another.
- **An export started with "Run now" is recorded even if you close the page.** Exports that were just paused, edited or
  deleted are not sent from an old list, and a second run at the same time is refused (409).
- **A token that cannot be checked is not called invalid.** While the database restarts the API answers 503, so AI clients
  keep their sign-in.
- **SCIM: new names, addresses and external IDs sent by PATCH are applied.** Blank names are refused, and a failed lookup
  no longer removes members from a group.
- **A deleted last SSO provider stays deleted after a restart.** One deleted before this update can return once: delete it
  again.
- **A mistyped password or an expired code still leads to the page you were opening.**
- **The roles list reports an error** when it cannot read the content limits, instead of showing none.

## 1.37.0 — 2026-12-30

Server 1.37.0; agents stay on 1.27.0. No new tables or columns.

### Fixed
- **A scheduled package made of commands tells the people it should.** The notice to the person at the computer and "Notify
  me when it finishes" were ignored for such a schedule; only published versions honoured them. A run whose end was missed
  because the server was stopped is now reported when it starts again.
- **A package's expiry holds for commands too.** An endpoint whose turn comes after the package's expiry time, in a long or
  ring-by-ring deployment, is marked expired instead of running the command late.
- **The minimum free disk space of a command package is checked.** The API took `min_disk_gb` and nothing used it. An
  endpoint with less on its system disk is now skipped with the reason, so check the packages you gave a value.
- **An agent that restarts no longer ends a command it was not sent yet.** In a long deployment of commands, an endpoint still
  waiting for its turn was marked interrupted, and the command ran on it afterwards all the same.
- **A deployment that could not start leaves no empty run behind.**
- **Discovered software says when the list is cut.** It stopped at 10,000 applications and gave that as the total.
- **A device replacement's ticket note is posted after a restart.** It stayed "pending" for ever when the server stopped at
  the wrong moment.
- **Running a fix from a triage item keeps what others changed meanwhile.** A fix can take minutes; when it ended, the
  item's assignee, title, description and endpoint went back to what they were at the start.
- **The triage queue lists every open item.** It took the 500 latest changed, so resolved items could push open ones out. It
  now lists open items first and says when there are more. The API answers `total`.
- **Text you have not saved stays.** Adding a note to a triage item, or taking it, cleared the resolution you were
  writing; backing up now cleared changes to the nightly schedule; choosing a log level cleared the forwarding form.
- **A triage fix that is refused says why.** The reason vanished as soon as it appeared.
- **The assistant says when its answer was cut** at the connection's token limit. It looked complete, and a tool call cut in
  the middle ran without its arguments.
- **The assistant still shows the approval it asked for when the model provider then fails.** Only the error was shown, so
  asking again filed the request twice.
- **Metrics queued while a remote_write receiver was away arrive.** They were sent as one request, which receivers refuse
  as too large, and all of them were lost.
- **The Telemetry page lists the endpoints that report now,** without deleted ones and those silent for five minutes.
- **A Proxmox guest moved off a node that is down is listed once.** The old node's last report stayed next to the new one and
  raised an overdue backup alert.

## 1.36.0 — 2026-12-30

Server 1.36.0 and agents 1.27.0. Hunting for IPv6 neighbours and AppLocker rules from Group Policy need the new agent;
everything else is in the server. No new tables or columns. Two things to do after the update: save an Enforce policy with a
**Windows Firewall** setting again to give it the new check, and enable any disabled command package you use on purpose.

### Fixed
- **Hunting for an IPv6 address also finds the neighbours of an endpoint** (agent 1.27.0). Only the IPv4 neighbour table was
  read, so such an indicator could never match there. Group rules on the neighbour count now count both. **Discover** keeps
  to IPv4, so it does not report known devices as new.
- **AppLocker rules that come from Group Policy are reported** (agent 1.27.0). The sensor read the endpoint's own rules only,
  so one protected by the domain looked unprotected.
- **The Windows Firewall setting in Enforce checks what is in effect.** It read the endpoint's own setting and passed while
  Group Policy had the firewall off, and disagreed with the security posture. Mustra changes the endpoint's own setting
  only, so one that Group Policy overrides keeps failing.
- **A disabled package is not deployed.** One made of commands, such as a package adopted from inventory and still to be
  read, could be deployed, scheduled and used in a playbook all the same. If you use such a package on purpose, enable it.
  One created through the API without `enabled` was stored as disabled; it is now enabled, and an update without it leaves
  the package as it is.
- **A command is not run without the files its package needs.** When they could not be offered, because no console URL is
  set, the command ran anyway. In a long deployment the download links could expire before the last endpoints had their
  turn; each endpoint now gets its own.
- **A deployment of commands shows the endpoints it did not get to.** After a server restart in the middle, it read as
  succeeded because the endpoints that had their turn did. A schedule no longer counts endpoints the package has no
  command for.
- **"is in" and "is not in" match a last value that ends in a parenthesis,** such as `7-Zip 24.08 (x64)`. The parenthesis was
  dropped, so "is in" missed those endpoints and "is not in" matched them. Check the groups that use one.
- **A question can ask for an attribute.** `get attr.owner` said that no endpoint had answered.
- **A computer group with a list of endpoints counts only those that still exist,** as its member list does.
- **Attribute values are stored without the spaces around them,** which kept rules from matching.
- **Signals, YARA scans and Apple MDM say when a list is cut.** A signal test counts every hit and lists the newest 200; it
  stopped counting there, and one kind of event could push out the others. Enrollment links that still work are
  listed first, so they can be revoked. The API answers `total`.
- **A late report from an earlier Reveal scan no longer ends the newer scan** of the same rule on that endpoint.
- **Dashboard alerts name their panel** instead of its ID, and the editor keeps highlight labels and percentages, and
  several groups on one panel, that were set through the API.
- **Benchmarks are recognised by their official titles,** such as "CIS Debian Linux 12", "CIS Ubuntu Linux 24.04 LTS" and
  "CIS Red Hat Enterprise Linux 9".

## 1.35.0 — 2026-12-30

Server 1.35.0; agents stay on 1.26.0. No new tables or columns. The server removes the leftover results of deleted compliance policies when it starts.

### Fixed
- **A Debian advisory with several CVEs stays open while one of them is.** When Debian had fixed or dismissed the first CVE,
  the whole advisory was set aside in Risk, although another of its CVEs still affected the endpoint. The next scan
  corrects the findings.
- **A change to an Enforce policy also holds for a run under way.** Switched to report, disabled, moved to another group or
  deleted, the policy still sent its fixes to the endpoints the run had not reached yet. A run that ended after an edit
  also brought back the results of the settings that were replaced, and they never went away.
- **Comply counts only what is still checked.** Deleting a policy left its results and scores in every total. After an
  upgrade of the operating system, or the import of a newer benchmark, the failures of the old benchmark stayed as well;
  the next scan now replaces them.
- **File integrity records every change to a file.** When its contents changed together with its permissions or owner, only
  the contents were recorded, so a replaced program that also became setuid did not show. A file that grew past the size
  limit for hashing, or came back under it, was not reported at all.
- **An IP address indicator that can never match is refused.** A range, an address with a port or a partial address was
  saved and every hunt came back clean. The same IPv6 address written in another way now matches.
- **Reveal: large result lists say that they are cut.** The first 2000 findings were shown as if they were all, the endpoint
  filter searched only those, and **Rules** counted confirmed files from them. The API answers `total` and `by_rule`, and
  takes `host`.
- **Dashboards: a dashboard that could not be loaded cannot be saved over another.** The form kept the dashboard opened
  before, and **Save** wrote it over the one just chosen. The view also no longer changes back to the range or dashboard
  chosen before the last one.
- **Dashboard alerts on a share work with stacked charts.** They compared the number of endpoints with the percentage.
- **A one-time patch schedule that was skipped because its run is held is switched off.** It stayed on with no next run.
  Give it a new time and enable it.
- **The commands of an Apple device say when only the newest 200 are listed.**
- **The console says what happened to a change.** Refused, **Refresh feeds**, **Evaluate now** and acknowledging a detection
  looked as if they had worked, and patching from a vulnerability showed an error of the page itself. "Saved" was wiped at
  once for indicators, signals and Enforce policies. Deleting the signal that is open in the form now closes it.
- **Risk sorts severity by weight,** not by the alphabet.

## 1.34.0 — 2026-12-30

Server 1.34.0; agents stay on 1.26.0. The database does not change.

### Fixed
- **The console says why a change was refused.** For a role limited to computer groups, deleting a patch schedule, a patch
  list, a Reveal rule, a compliance policy or an application credential looked done while the server had refused it, and the
  form that was open was closed or emptied. Pushing client profiles or an integrity watch, updating several agents and the
  Deploy preview gave no reason either.
- **A request that waits for approval is shown as waiting.** With an approval policy, updating agents said "undefined of
  undefined started", Deploy now "failed: Cannot read properties of undefined", and a device whose patches were only waiting
  was shown as patching. Notifications, surveys, Enforce and Reveal runs, software deployments, sensor tests, catalog
  requests and ending a process now say it too.
- **Patches → Recent Activity lists the past runs again.** Every row was empty apart from "ad-hoc".
- **Deploy now names the reasons when no endpoint could start,** instead of an error of the page itself.
- **The Deploy preview counts what will run.** For a role limited to computer groups it counted the whole fleet, while the
  deployment skipped the endpoints outside the role. It now says how many are skipped.
- **An import of patch lists that is refused saves nothing.** The lists before the faulty one were saved. The corrected file
  can be chosen again without reloading the page.
- **The name of a rollout plan is kept while its rings are edited.** Adding, moving or removing a ring emptied it.
- **Interact: when one live question could not be sent, the answers to the others are kept apart.** They were taken for
  answers of the wrong sensor, such as services shown as an endpoint without processes.
- **A Mac is not told that it is unenrolled while the database is away.** mustra answered its check-in with 401, which macOS
  takes as the end of the enrollment; it now asks the Mac to try again.
- **Apple MDM page:** another Mac's lock message and command answer no longer stay in view when you open a Mac, and requests
  sent one after another all go to the Mac they were started for. A refused push or signing certificate stays in the form.
- **A provisioning install whose installer died is shown as "stopped reporting"** 24 hours after its boot script was served,
  and is counted with the failed ones. It stayed "installing" for good. The API has the new state `stalled` for it.
- **Discover: unsaved DNS servers and the "alert on new devices" choice stay** when the list is filtered or refreshed; just
  after saving, the old values came back. A survey no longer says "never" run when other surveys ran often since.
- **Playbooks: the example says which message and package to choose** before it can be saved. The error was "no such message".

## 1.33.0 — 2026-12-30

Security release: server 1.33.0 and agents 1.26.0. **Update the server soon if you limit roles to computer groups.** Without
such roles the first item does not concern you. The database does not change, and an older agent keeps working.

### Security
- **A role limited to computer groups can no longer act on endpoints outside them** (GHSA-c844-h677-6qwq). The limit is now
  also checked against what a schedule, playbook, rollout, Enforce policy, certificate or other record applies to already,
  not only against what a request sets, and before a recovery key, MDM PIN or pushed app credential is shown. A request
  that names a field twice, or has text after its JSON, is refused with 400: before, the check could read it differently
  from the operation, which allowed an Enforce policy for the whole fleet.
- **Secret package parameters are redacted in Windows Installer logs too** (GHSA-7r3q-2pw5-67xr, agent 1.26.0). These logs
  are UTF-16, in which the secret was not recognised. Logs collected before keep what they hold: change a secret that was
  passed to a Windows Installer package whose log was collected.

### Changed
- Starting an Enforce rollout obeys the Enforce action group, as saving a policy does.
- People with a limited role get "this already applies to … endpoint(s) outside your management rights" where a change went
  through before. Records that apply only to deleted endpoints can still be changed.

### Fixed
- **Windows Installer logs are readable.** They had an unprintable character after every letter (agent 1.26.0).

## 1.32.0 — 2026-12-30

Server 1.32.0; agents stay on 1.25.0. The database does not change.

### Fixed
- **Commands that print binary output are recorded as finished.** One NUL byte in the output, as in `/proc/1/cmdline`, left
  a playbook step or action running and counted the endpoint as failed. A certificate renewal was not recorded and was
  done again.
- **"Run & send" on a report updates "Last run" and the error shown.** The report also stays on record when the page is
  closed while it is sent, or when a mail or webhook server answers in another encoding.
- **Two boot files uploaded to an image at the same time are both kept,** and an upload no longer undoes an edit made
  meanwhile, brings back a deleted image or clears the URLs typed for the other files.
- **A reimage no longer guesses between endpoints with the same hostname.** The first one was taken. The list now shows
  their IDs, and the hostname alone chooses none.
- **Running a playbook that needs approval says so.** The page reported that it could not load the run.
- **Playbook approvals still waiting are always listed.** Behind 200 newer ones they disappeared and were not counted.
- **Revoking a Cloudflare origin certificate finds it in zones with more than 20.**
- **"Stop managing" on a certificate says when it was refused,** and is written to the audit log.
- **More lists say when they stop at a limit:** query history (200), provisioning installs (200), playbook runs (now 100, was
  25) and report renderings (now 200, was 30, so a daily report no longer hides the others). The API returns the totals.
- **Provisioning shows a machine as no longer armed once it has booted,** without reloading the page.
- **Saving a playbook, report or provisioning machine is confirmed,** and playbooks and reports that cannot be loaded say so
  instead of "Nothing yet".
- **The playbook flow picture is cleared with its steps.** It kept showing the playbook edited before.
- **The Windows "users" sensor template works without `quser`.** Create the sensor from the template again to get the change.

## 1.31.0 — 2026-12-30

Server 1.31.0 and agents 1.25.0. Update the server first, then agents when it suits you; the items that need agent 1.25.0
say so. An older agent keeps working. The database does not change. Macs list more apps after the agent update, so new
vulnerabilities can appear for them.

### Fixed
- **iPhone and iPad apps on Apple silicon Macs are listed with their version** (agent 1.25.0).
- **Mac apps in any subfolder of Applications are listed,** three folders deep; only Utilities was read. Safari, which is a
  link on macOS 13 and later, is listed too (agent 1.25.0).
- **macOS services with a space in their name show the whole name** (agent 1.25.0).
- **Windows without the `quser` command reports who is signed in.** It looked as if nobody was (agent 1.25.0).
- **A software package that matches several installed apps shows the same version every time.** An app of exactly that name
  counts first, otherwise the newest version, and "installed" or "update available" follows from it.
- **"Remove (N installed)" also counts endpoints with an update available,** which Remove always covered, and the list below
  no longer says "already there" of endpoints that do not have the package.
- **Days are no longer shown a day early or late.** "Last used", the dates from CISA and the last day of a compliance
  exception were moved by the reader's time zone.
- **Lists that stop at a limit say so:** an endpoint's Activity (100), compliance results (500), evidence (500), patch
  history (50) and agent version changes (100). `GET /api/agents/{id}/actions` also returns `total`.
- **Column filters over such a list, on Integrity and Hunt among others, say that they search only the rows listed.**
- **Sorting by time works in more tables,** such as Hunt findings and patch history. They were sorted by the text, so "2d
  ago" came before "5h ago".

## 1.30.0 — 2026-12-30

Server 1.30.0 and agents 1.24.0. Update the server first, then agents when it suits you; an older agent keeps working.
The database does not change.

### Fixed
- **Integrity finds unexpected changes behind newer expected ones.** The page looked only at the newest 500 changes, so
  after a large deployment it could say that every change was expected. Its filters now search the whole history, and it
  says when more than 500 changes match. `GET /api/integrity` takes `unexpected`, `open` and `q`.
- **Hunt counts all findings.** Outstanding findings, endpoints affected and total sightings stopped at the 500 listed.
  The indicator, signal and rule findings say when there are more than the list shows.
- **An identity provider that sends a name or external ID already in use over SCIM gets a clear conflict (409),** not an
  internal error.
- **The Attributes tab saves only what you changed.** It sent every field, so it undid somebody else's edit made in the
  meantime, and cleared a value that is no longer one of the field's options. A refused save now changes nothing.
- **A refused delete is reported and the entry comes back.** Schedules, maintenance windows, deployment templates, package
  files, messages, playbook triggers, dashboard alerts, integrity labels and exports said "deleted" either way.
- **Deleting a schedule or a message no longer clears the form of another one you are editing,** and saving a schedule,
  template or message shows that it was saved.
- **A deployment template keeps its package and plan when you edit it.** Opened before the catalog had loaded, or with a
  deleted package, it was saved for any package.
- **Deploying a package uses the parameters you typed.** With the same package chosen on Schedules, the deployment got the
  values of that form.
- **Switching tabs on an endpoint's page shows the tab you chose.** A slow tab opened before could replace it.
- **Processes offers Refresh live for an endpoint that never reported any,** and says when a live request broke off.
- **Suppressing anomalies needs the list of computer groups.** After it failed to load once, "Every endpoint" was the only
  choice until the page was reloaded.
- **SaaS Experience stops showing browser policies after the extension is removed.**
- **Endpoint links work** in Inventory & Usage on Deploy, and on pages of Client Management, Enforce and Administration.
  They opened "not found".

### Fixed on endpoints (needs agent 1.24.0)
- **Output of Windows commands is readable in every language.** Umlauts, accents and other non-ASCII characters in the
  output of package scripts, commands, the live shell, compliance checks and certificate reload commands arrived as
  "�" on Windows that is not English. The same goes for the names of signed-in users. PowerShell and batch scripts of
  packages now run with UTF-8 output; what a program still prints in the system's code page is converted.
- **Groups on a Mac keep the spaces in their names.** "domain users" was listed as the two groups "domain" and "users".
- **Apps on a Mac no longer miss their version.** An app whose Info.plist holds a date or binary data was listed without
  one, so its vulnerabilities were not matched.
- **Groups inside a Mac's admin group are listed by name,** not by GUID.
- **Directory names with a comma are complete.** A manager or group called "Doe, John" in Active Directory was shown as
  `Doe\`.
- **An account whose lockout has expired is no longer shown as locked.** It stayed so until the next sign-in.
- **The domain controller is found on Windows in every language,** and the Entra tenant is no longer filled with the next
  line of output, or with the tenant of a user's work account on a device that is only registered.
- **The firewall state on Windows includes Group Policy.** A firewall turned on or off by policy was reported with the
  machine's own setting, so an endpoint can change state after the agent update. Enforce policies still check the
  machine's own setting.
- **AppLocker says "enforce" when only some rule collections are configured,** not "mixed", and "none" when there is no
  policy at all.

## 1.29.0 — 2026-12-30

Server 1.29.0 and agents 1.23.0. Update the server first, then agents when it suits you; the item that needs agent 1.23.0
says so. An older agent keeps working. The database does not change.

### Fixed
- **Adding an identity provider no longer replaces one with the same ID.** The new one is refused, and the page says so. A
  script that changes a provider by sending it to `POST /api/admin/oidc-providers` again has to use
  `PUT /api/admin/oidc-providers/{id}`.
- **The list of API tokens says which ones no longer work.** A token created by a token that was revoked, deleted or has
  expired, or by an account that was deactivated or deleted, was shown as active. Revoking or deleting a token that does
  not exist answers 404.
- **A machine that was reimaged can be installed again.** Once its endpoint is deleted, **Install next boot** is offered
  as for any other machine. While a managed endpoint reports the MAC address, reimaging stays the only way.
- **A finding for a file says what happened to it.** A deleted file was reported as "was written to".
- **A Mac that is still encrypting is no longer shown as encrypted.** FileVault read 100% while the encryption was
  running. Needs agent 1.23.0.
- **A custom sensor with inputs says "unsupported" on agents that are too old for it,** not "never reported". Running it
  on a test endpoint uses the default values of its inputs, as collection does; the script used to run without them.
- **Mistyped sensor inputs are pointed out.** With invalid JSON in **Reusable sensor inputs**, Save and Cancel did
  nothing.
- **Forms on Access, Integrity and Hunt keep what you were editing** when another entry in the list is deleted. The module,
  watchlist or groups could jump back unnoticed, and an indicator being edited was closed.
- **Buttons that change something say why it was refused.** On Settings, Access, Integrity, Hunt, Interact and the
  endpoint list, a refused change such as deleting a user looked as if it had worked.
- **The counts at the top of Access cover everything.** They followed the filter of the list below, so
  "Waiting on a decision" showed 0 while you looked at approved requests.
- **Vulnerabilities count endpoints, not packages.** One endpoint with three affected packages was shown as three devices,
  also in the question before patches are deployed.
- **The audit log says when it shows only the newest 300 events,** and an error while loading it is shown as one.

## 1.28.0 — 2026-12-30

Server 1.28.0 and agents 1.22.0. Update the server first, then agents when it suits you; each item says what needs agent
1.22.0. An older agent keeps working. The database does not change.

### Fixed
- **Survey results count every answer, once.** The score read only the newest 2,000 answers, and an answer whose report
  arrived twice was counted twice. The list of single answers still shows the newest 2,000.
- **Sending a triage item again keeps what somebody edited.** A title or description changed in mustra was overwritten by
  the next update from ServiceNow or the API.
- **The compliance trend follows an exception that expires.** The day's score kept leaving the check out until the next
  scan. Scores are now worked out again within an hour.
- **Guests of several Proxmox clusters are told apart.** Two clusters with a node of the same name and a guest of the same
  number shared one alert, so an overdue backup was reported and at once reported as recovered, at every check. A backup
  on Proxmox Backup Server could be shown under the other cluster's guest; when the newest backup does not tell which
  guest it is, both are named.
- **Editing an identity provider that is switched off no longer switches it on.** Its place in the order is kept too, and
  the page confirms that it was saved.
- **Process and recorder events can be searched for Windows paths and registry keys.** A search with a backslash found
  nothing, and `_` and `%` matched anything.
- **Queries that filter a custom sensor's values can be saved.** `custom sensor name contains web` could be asked but not
  saved.
- **The audit log in CEF format puts the details in a field of their own,** `msg`. They ran into the outcome, and a value
  with an equals sign started another field. A rule in your log system that reads the details from `outcome` needs a
  change.
- **The audit log records who deleted a signal, and who saved or deleted a saved query.**
- **Windows time zones with parentheses can be used for provisioning,** such as Central Standard Time (Mexico).
- **A refused sudo is recorded as a failed logon.** Wrong passwords, users who may not use sudo and commands that are not
  allowed were recorded as successful ones. Needs agent 1.22.0.
- **Signing out of a Mac is no longer recorded as another logon.** Needs agent 1.22.0.
- **Updates with accented titles install on Windows in other languages.** A title such as "Sicherheitsupdate für …"
  reached mustra garbled, so the update was not found when it was to be installed. Names of domain groups and
  organizational units were garbled too. Needs agent 1.22.0.
- **Domain groups with spaces in their names are read whole on Linux.** "domain users" was listed as two groups. Needs
  agent 1.22.0.

### Security
- **The script checking service uses a corrected version of minimatch,** a library its analyzers bring along.

## 1.27.0 — 2026-12-29

Server 1.27.0 and agents 1.21.0. Update the server first, then agents when it suits you; each item says what needs agent
1.21.0. An older agent keeps working. The database does not change.

### Fixed
- **Maintenance windows hold when somebody closes a page.** Closing one at the wrong moment let every deployment and
  patch job through for up to 30 seconds, also on endpoints whose window was closed.
- **A short database error no longer ends a patch schedule.** It was paused as if its author had left, and a one-time
  schedule could be used up without running. It now runs a minute later. Rollouts no longer halt for the same reason,
  and an endpoint that was replaced or reimaged is still retired.
- **A patch job that waited for a maintenance window gets its full time.** The wait was counted as time it had been
  running, so the deployment read "stalled" at once, and the job could be closed as "No result" minutes after it began.
- **Closing the page no longer loses what an endpoint did.** A quarantine could read "did not respond", a killed process
  stayed open until it timed out, and a wake was not recorded and did not try its remaining relays.
- **ServiceNow gets the resolution of a triage item when the page is closed early.**
- **Metrics for Prometheus survive a short database error.** Everything waiting to be sent was dropped, or counted as
  sent. After a restart of the server, metrics of endpoints outside the chosen groups could be sent. Endpoints that asked
  for their settings at that moment also stopped collecting for a while.
- **A patch job that waited for a maintenance window keeps its restart choice** when the database fails for a moment. It
  was sent without one.
- **Rescan now on Patches keeps the results when you close the page.**
- **Survey options can contain a comma.** Editing a survey that had one split it in two. In the form, such an option is
  written in double quotes.
- **A Mac whose firewall blocks all incoming connections counts as having its firewall on.** It was shown as off, also to
  compliance rules and computer groups. Needs agent 1.21.0.
- **Self Service shows a versioned package as installed when it is.** It looked for an app with the name of the package,
  not for what the package itself checks.
- **A survey whose deadline has passed can no longer be sent.** People were told to open Self Service, where nothing was
  waiting.
- **Closing the Self Service window during an installation no longer stops it half way.** Needs agent 1.21.0.
- **Self Service records who asked.** Installations, requests and survey answers were recorded as root or SYSTEM instead
  of the person signed in. Anonymous surveys stay anonymous. Needs agent 1.21.0.
- **Homebrew commands with a full path, or several in one line, work on Macs.** `brew update && brew upgrade jq` ran only
  its first part as the owner of Homebrew, and `/opt/homebrew/bin/brew install jq` did not run at all. Only brew itself
  now runs as that owner; the rest of the command keeps the agent's rights. Needs agent 1.21.0.

## 1.26.0 — 2026-12-29

Server 1.26.0 and agents 1.20.0. Update the server first, then agents when it suits you; each item says what needs agent
1.20.0. An older agent keeps working. The database does not change.

### Changed
- **The macOS menu bar icon is now part of the Mustra Self Service app.** Opening Self Service brings the icon back if
  it was quit; before, it returned only at the next login. The agent stays a separate background service. Run the
  install command again on a Mac to get this: an agent update does not change the app.

### Fixed
- **A message or survey on an endpoint survives a restart of its agent.** An agent update or a reboot made it vanish
  unanswered, and the console said "Interrupted". It is now shown until it is answered or its deadline passes, and a
  postponement still holds. A restart prompt counts as answered once the endpoint has restarted. Needs agent 1.20.0.
- **Updates on RHEL, Rocky Linux, AlmaLinux and other systems with dnf 4 are listed correctly.** Packages that another
  one replaces, and the progress of a repository download, were listed as updates that could never be installed. Needs
  agent 1.20.0.
- **A certificate renewal cannot get stuck.** When the server restarted during one, or somebody closed the page, the
  certificate stayed "renewing" and was never renewed by itself again. Closing the page no longer stops a renewal, an
  upload or a revocation, and one that a server restart cut off is tried again.
- **Changing a certificate from "ask for approval" to automatic renews one that is already waiting.** It went on waiting,
  and one that was no longer due did too.
- **Certificates of endpoints that are off count down.** Their days left stayed as they were at the last scan, so an
  expired certificate could read as fine.
- **The nightly backup is caught up.** When the server was off during the chosen hour, that night's backup was left out
  without a word. A backup taken by hand earlier that day also replaced it, even without the package files or evidence
  the nightly one includes. A failed one is now tried again every hour, with one notification.
- **Apple MDM: a command whose answer was lost is sent again.** The Mac was not woken for it, and a withdrawn update
  deadline could stay in force there. A restart, shutdown or erase is not repeated.
- **Apple MDM: a database error no longer unlinks every Mac from its endpoint**, which also withdrew the update deadlines
  that policies had set.
- **Discover shows a device's current address.** The table of an endpoint that is off for weeks could win over a new one,
  and a device that once had an address a managed endpoint has now was counted as managed.
- **What changed in a container's update includes every release of a short tag.** From 1.26 to 1.27, the notes of 1.27.1
  and later were missing for AI clients.
- **Discover lists devices whose address ends in .255.** On a network larger than /24 that is an ordinary address. Needs
  agent 1.20.0.
- **An unfinished backup no longer stays on the disk.** When the server stopped while writing one, the part it had written
  took up space for good, without being listed.

## 1.25.0 — 2026-12-29

Server 1.25.0 and agents 1.19.0. Update the server first, then agents when it suits you; each item says what needs agent
1.19.0. An older agent keeps working. `nats.conf` does not change. The database changes itself when the server starts;
going back to 1.24.0 afterwards needs the backup from before the update, because its vulnerability scan cannot write to
the changed table.

### Security
- **Text of a notification can no longer run commands on macOS and Linux.** The agent put the title and message of an
  end-user notification into a root shell's script, where `$(...)` and backticks run. Reveal's *Notify* fills in the
  path of the file it found, so somebody with an ordinary account on an endpoint could choose a file name that runs as
  root once an operator sends the notification. Agent 1.19.0 fixes it, and an updated server already takes such text
  apart for older agents. Update the server first, then the agents.
- **What an identity provider takes away over SCIM is taken away.** Removals and deactivations written in another
  accepted form, such as Entra ID's `Remove` and `"False"`, a list of members to replace, or an operation without a path,
  were ignored and answered with success, so people kept their access. What mustra cannot read is now refused, so the
  identity provider reports it. Run a full sync there once after the update.
- **Importing a benchmark needs *Deploy software and run actions***, and management rights over the whole
  fleet. Its rules can run commands as root or SYSTEM, and *Manage patches* was enough before. Give the
  permission to anyone who imports benchmarks and is not an administrator.
- A model provider, backup server or download address that redirects to another host no longer passes the
  connection's key on to that host, whichever header carries it.
- Cancelling a waiting MDM command needs management rights over that Mac, like sending one.
- **Approval policies and action groups of the *mdm* module hold for Macs without a mustra agent.** Such Macs were not
  counted, so a policy that asks for approval from a number of devices on, even one, was skipped for them, and a
  command to several Macs could include one while an action group limits the module. Locking and erasing always
  needed approval and were not affected.
- **Text from endpoints cannot act in chat messages.** A crafted hostname could notify a whole channel or show a link
  under another name in Slack, Discord and Teams.
- **The Reveal overview counts only endpoints you manage.** It showed people with management rights over some computer
  groups the counts of all endpoints, and the hostnames of up to twelve with confirmed findings.
- **A role no longer loses its limits by accident.** Editing a role whose computer group had been deleted dropped that
  group, and a role without groups covers the whole fleet. Deleting a content set also took it away from its roles, and
  a role without a set may use all content; a set that a role is limited to can no longer be deleted. A role that names
  an unknown content set is refused instead of being created without a limit. If you ever deleted a content set or a
  computer group that a role was limited to, check that role in Administration.
- Someone who is limited to content sets can no longer change or delete a set that limits roles, their own included.
- The compliance and hardware lifecycle CSV files no longer let a hostname or chassis type start a spreadsheet formula.

### Fixed
- **Two vulnerable versions of one library on an endpoint are both recorded.** Only one was, so the other version looked
  clean on its page in the software bill of materials. The Risk page, reports, alerts and AI clients still count one
  finding, and name both versions. The second version appears after the next vulnerability scan.
- **A dashboard alert or highlight on a small slice works.** A chart draws its largest slices and folds the rest into
  "Other", and a label in there counted as 0, so an alert on it never fired.
- **A dashboard alert is announced once, also when an evaluation fails in between.** After a failed one it was announced
  again, or never reported as cleared.
- **Forwarding the audit log to syslog recovers by itself.** When the collector was away for longer than one attempt, or
  did not answer while the server started, nothing was sent until somebody saved the settings again. The server now
  tries again as events arrive, at most every 30 seconds. Events from while it was away are not sent later; they stay
  in the audit log.
- **An integrity label with weekdays and a time window past midnight covers the right night.** Friday 22:00 to 06:00
  missed Saturday 02:00 and matched Friday 02:00 instead.
- **Schedules and windows in Irish time that do not observe daylight saving time run at the right hour.** They ran an
  hour early.
- **Old notifications are removed after 90 days**, and patches no endpoint has reported for 400 days are forgotten.
  Neither was ever cleaned up.
- **Reveal forgets an endpoint you delete.** Its findings, with their snippets, stayed in the lists and the totals.
- **Tables sort versions, addresses and mixed columns correctly.** 1.21.0 came before 1.9.0, and a column with numbers
  and "—" was in no order at all. Empty cells now come last in both directions.
- **Report sections and dashboard tables without chosen columns show what they are about.** Compliance had no check name
  and no state, Enforce had no setting, patches had no severity, and endpoints with custom attributes could lack their
  name.
- **"Mark all read" is there whenever the bell shows a number.** It was missing when the unread notifications were older
  than the newest 50, so the number could not be cleared.
- **Alerts of backup systems are not cleared and raised again** when the server could not read its list of them.
- **An incident's context counts vulnerabilities as the Risk page does**, without those the distribution ruled out.
- **Scheduled exports send how a deployment or playbook run ended.** A run was sent once, when it started, so one that
  took longer than that stayed "running" at the destination. It is now sent a second time, with the same ID, once it has
  ended or stalled, for up to 30 days. Runs that were exported as "running" before this update are not corrected.
- **Searching software components finds all of them.** On a large fleet the search looked at a part of the components
  only, so a version range or **With findings** could answer that nothing matches.
- **Vulnerable components come first in the whole result**, not only among the rows that happened to be read.
- **An endpoint that comes back online no longer shows old data as current.** A snapshot it had kept from while it was
  offline could arrive after the new one and replace it, for example its pending updates. Needs agent 1.19.0.
- **Results of a job arrive also when another report cannot be delivered.** One report the message broker refused kept
  every later result on the endpoint, so jobs stayed open. Needs agent 1.19.0.
- **Results of Reveal and YARA scans, network surveys and web app measurements made offline are all delivered.** Only
  the last of each kind was kept, and none for longer than 40 hours. Needs agent 1.19.0.
- **Linux in other languages reports the right pending updates.** On a system in French, for example, the first line of
  `apt` or `dnf` was listed as an update called "En" or "Dernière". Nothing can install that, so patch jobs failed.
  Needs agent 1.19.0.
- **Linux on LVM or btrfs subvolumes over LUKS counts as encrypted.** Such a system disk could be reported as not
  encrypted. Needs agent 1.19.0.
- **Local administrators on Linux and FreeBSD follow sudoers as sudo reads it.** An alias was listed instead of the
  people in it, a group name with a space was cut off, and files in `sudoers.d` that sudo skips were counted. Needs
  agent 1.19.0.
- **SCIM provisions more than one user or group without an `externalId`.** The second one failed with an error.
- **SCIM lookups answer what was asked.** A lookup by `externalId`, or with the attribute in other letter case, was
  answered with every user or group, so an identity provider could take the first one for the account it asked for. A
  filter mustra does not support is now refused. Groups made in the console are no longer in the count.
- **SCIM does not create a second account when a user name comes in other letter case.**
- **AI clients are told when older deployments or notifications exist.** `list_deployments` and `list_notifications`
  hold the newest 200 and 50, and said that this was all.

## 1.24.0 — 2026-12-29

Server 1.24.0 and agents 1.18.0. Update the server first, then agents when it suits you: only signed-in users on
Windows in other languages need agent 1.18.0. `nats.conf` and the database do not change.

### Fixed
- **Editing something whose computer group was deleted no longer makes it cover every endpoint.** The form did not show
  the deleted group and saved the rest, and no group means every endpoint. This affected Enforce policies, playbooks,
  patch lists, client profiles, software packages, Reveal rules and rule sets, integrity labels, approval policies and
  the endpoints that send telemetry. The deleted group now stays listed until you unselect it, and an Enforce policy or
  a playbook asks you to choose its targets first.
- **Maintenance windows, client profiles, patch lists and application probes whose group was deleted can be edited and
  switched off again.** Saving them was refused, and the button in the list did nothing without saying why.
- **What you create disabled stays disabled.** New client profiles, patch lists, maintenance windows, integrity
  monitors, integrity labels and hunting signals were always enabled, so a profile was sent to its endpoints at once.
- **A one-time schedule that was paused past its time no longer runs the moment it is switched on again.** This applies
  to patch schedules, software schedules and YARA schedules. It now asks for a new time.
- **Editing the agent update package keeps its version check.** Without it the update was offered to every endpoint for
  ever, also to those already up to date. The package editor also keeps the icon and the choice to follow the latest
  revision, and "require explicit targets" no longer carries over to the next new package.
- **A dashboard's group filter narrows panels that have a group of their own.** It added the endpoints of the chosen
  groups instead.
- **Survey questions can be replaced.** Removing a question and adding another was refused with "two questions share the
  id", or showed the new question the answers given to the old one.
- **The deadline of a message or survey no longer moves when you edit it.** Each save shifted it by the time difference
  between the browser and the server.
- **The action group form shows a module's current ceiling.** It started empty, so saving it to add one computer group
  removed the others.
- **Changing automatic remediation keeps a restart warning and a delay set through the API.** The form put the warning
  back to 15 minutes and a delay it does not offer back to none.
- **Notes on a tracked product are kept** when you edit its price or its package.
- **Running a compliance policy on the fleet says that it started.** The button stayed on "running…".
- **Windows in other languages reports who is signed in.** Only the English version of `quser` was understood, so
  nobody was ever signed in anywhere else. Needs agent 1.18.0.

## 1.23.0 — 2026-12-29

Server only: agents stay on 1.17.0. `nats.conf` and the database do not change.

### Fixed
- **A Mac that enrolls in Apple MDM again no longer gets the commands of its earlier enrollment.** One that was sent an
  erase, a restart or a profile and never confirmed it was sent the same again after it enrolled anew. Those commands
  are now cancelled.
- **Patching by CVE leaves out endpoints that are not affected.** It also went to endpoints whose distribution says the
  installed package is fixed or not vulnerable, which the Risk page does not count.
- **Severities and fixed versions stay up to date.** What was known of a vulnerability when it was first found was kept
  for ever, so one published without a rating or a fix stayed that way. A scan now reads a record again when OSV has
  changed it, at most 2,000 in one scan.
- **A device replacement no longer runs for ever** when the server restarts, or the page is closed, while it sends the
  installs. Closing the page does not stop it any more, and an install the server could not finish sending is shown as
  failed after ten minutes.
- **YARA scans that never report are marked failed** after six hours, for example because the agent restarted. They
  stayed "running" or "queued" for ever.
- **The report of a network survey counts when the endpoint answered late.** A run marked "no response" after eight
  seconds stayed that way, and the devices it found were dropped.
- **People with management rights over some computer groups see all their results** in Reveal's findings and file
  actions and in the evidence list. Newer results of other endpoints could push theirs out, up to an empty list.
- **Links to an older deployment open it**, and an endpoint's page lists its unfinished deployments, also when more than
  1,000 newer ones exist. `GET /api/deploy/jobs` takes `agent_id` and `id` for this.

## 1.22.0 — 2026-12-29

Server 1.22.0 and agents 1.17.0. Update the server first, then agents when it suits you; each item says what
needs agent 1.17.0. An older agent keeps working.
`nats.conf` and the database do not change.

### Fixed
- **Deploy now with no endpoint ticked deploys to nobody.** In a package's panel under **Software**, it went to every
  endpoint that could take the package. That also happened when you came from an Interact result and none of the chosen
  endpoints needed it. The panel now asks you to tick some.
- **Rollouts reach every endpoint of their target.** Rings by percentage were each rounded down, so with rings of 33, 33
  and 34 % one endpoint of ten was never deployed to, and the rollout still said completed.
- **Software deployments waiting for their turn are no longer closed early.** One that was held for a later ring, queued
  for an endpoint that was off, or waiting for a user or a restart was marked **interrupted** when the agent restarted,
  or **timed out** after a day. It still ran later, but its rollout had already halted or moved on without it.
- **Deployments go out in the order you asked for them.** An endpoint that came back online got the newest first, so an
  install followed by a removal could end with the software installed. With more than 1,000 deployments open, the oldest
  were never sent, cancelled or expired.
- **One endpoint no longer stops a scheduled deployment for all.** When an endpoint cannot take it, for example because
  another package there needs the one being removed, the schedule leaves it out, and a notification and the audit log say
  which and why.
- **How a deployment ended is recorded even when its log cannot be written**, for example because the server's disk is
  full. Such deployments stayed "accepted" for ever. The server's own log says when it happens.
- **Deployments to an endpoint you removed are closed** as cancelled. They stayed open for ever, and the run never
  finished.
- **A deployment that waits says so once** (agent 1.17.0). Waiting for a user, a restart or a download was logged every
  three seconds, which filled the deployment's log and pushed out the installer's own output. It is now repeated only
  once an hour.
- **Software on Fedora, RHEL and Arch endpoints that have `dpkg` installed** is listed (agent 1.17.0). The agent asked
  `dpkg` first, took its empty answer, and reported no software at all.
- **Fedora, RHEL and Arch endpoints that have `apt` installed** list and install their updates (agent 1.17.0). The agent
  asked `apt`, which knew of none, so they looked fully patched.

## 1.21.0 — 2026-12-29

Server 1.21.0 and agents 1.16.0. Update the server first, then agents when it suits you; each item says what
needs agent 1.16.0. An older agent keeps working.
`nats.conf` does not change. The server updates its database itself on start. To go back to 1.20.0 afterwards, restore
the backup from before the update: 1.20.0 cannot record a playbook's approval step in the updated database.

### Added
- **Search for large files by their SHA-256**, up to 2 GB each, such as installers and disk images (agent 1.16.0). Choose
  **Largest file to compare** in **Reveal → Quick Search**.
- **Collect as evidence** beside every result of a quick search, for people who may collect evidence.

### Fixed
- **Alerts and approval requests to Slack arrive without a public URL.** Slack refused the whole message when no public
  URL was set, because its buttons had no full address. Slack, Teams and Discord messages now name the console page
  instead.
- **Exports of deployments, playbook runs and query history skip nothing.** When more than 500 deployments, 200 playbook
  runs or 1,000 queries had been added since the last run, the older ones were never sent, and nothing said so. Reports
  on these now cover up to 10,000 rows.
- **Alerts to integrations survive a short outage.** When Slack, a webhook, a mail server or another integration cannot be
  reached or is overloaded, mustra tries three more times over about three minutes. Until now the alert was lost.
- **An integration that hangs no longer holds up the others.** Each has its own queue.
- **Exports to syslog over UDP** send a message for each row. All rows went out as one packet, which collectors read as a
  single message, and an export over 64 KB failed every time.
- **An export switched to another source** starts that source from the beginning. It carried on from where the old source
  had got to, and left out what was older.
- **Failures of integrations, exports, reports and backup sources are always recorded.** An error answer cut in the
  middle of a letter such as ü or 日 could not be stored: the integration went on looking healthy, and a failing export
  ran again every minute instead of at its interval.
- **Evidence can be collected from files with brackets in their name**, such as `report[1].pdf` (agent 1.16.0). The name
  was read as a pattern, which matched nothing.
- **A server restart no longer leaves playbook runs "running" for ever.** The step that was cut short now says
  **interrupted**, the run is closed, and a notification says so. Runs waiting for an approval keep waiting.
- **A playbook with two approval steps asks twice.** The second was never asked about, and the run hung there.
- **An approval covers every endpoint in the run.** Endpoints that reached the approval step after it was approved were
  left behind, and the run hung. An approved run also no longer says "succeeded" when an endpoint failed before the
  approval.
- **An approval no longer runs a playbook twice at once.** If the playbook was started again while a run waited, approving
  that run is refused until the other one has finished.
- **Custom sensors keep everything after a very long line** (agent 1.16.0). A line over 4,000 characters, such as JSON on
  one line, was dropped with all that followed it, and nothing said so. It is now cut, and says so.
- **A slow connection no longer loses queued results** (agent 1.16.0). An agent with a long queue and a slow link could
  throw away a message it had tried only once, such as the result of a deployment.
- **An edited custom sensor runs again within minutes** (agent 1.16.0). It waited for its old interval, up to a day, and
  had no data until then.
- **Queries and groups match large numbers in sensor fields.** From a million on, "equals" never matched and "does not
  equal" always did.
- **Drill down in Interact works for every answer.** It failed for names with brackets or quotes, such as
  "7-Zip 24.08 (x64)", and for a field with a value filter.
- **Bulk actions leave filtered-out rows alone.** With a column filter set, "select all" on **Patches** and **Client
  Status** also ticked the endpoints the filter was hiding, and patched, updated or quarantined them.

## 1.20.0 — 2026-12-29

Server 1.20.0 and agents 1.15.0. Update the server first, then agents when it suits you; each item says what
needs agent 1.15.0. An older agent keeps working.
`nats.conf` does not change. The server updates its database itself on start.

### Added
- **Reveal rescans read only the files that changed** (agent 1.15.0). An endpoint notes what each rule found in each
  file, and a rescan with the same rule reads only new and changed files, with the same result as reading everything. On
  a test folder of 30,000 files a rescan took under a second instead of 50. **Reveal → Scans** shows how many files were
  read and how many came from the index. A file whose date was set back is still noticed; **full scan** beside a rule
  reads every file regardless. The index holds no file names and no text beyond the masked snippets the console shows,
  only administrators can read it, and it is deleted when no rule covers the endpoint any more.
- **Search for files by their SHA-256** in **Reveal → Quick Search** (agent 1.15.0), up to 100 hashes at once, in files
  up to 8 MB. Hashes known from earlier scans are not worked out again.
- **Sign-ins on Linux systems without journald**, such as Alpine, in Live Activity and for detection rules (agent
  1.15.0). They are read from `/var/log/auth.log`, `secure`, `syslog` or `messages`, whichever there is first.
- **The architecture of container images** (agent 1.15.0). Containers shows what each image was built for and which
  endpoints run it emulated, and arm64 images of Oracle Linux are matched with the arm64 advisories. After the update an
  agent reads each image once more.
- **Amazon Bedrock and Google Vertex AI without a stored key.** An AI connection can use the server's own identity: an
  EC2, ECS or EKS role, a Google Cloud service account, or workload identity federation.
- **More models on Google Vertex AI**: Llama, gpt-oss, Mistral and others from its Model Garden, written with their
  publisher, such as `meta/llama-4-maverick-17b-128e-instruct-maas`.
- **Sigma counts and correlations over the whole fleet.** With `mustra_fleet: true`, a rule counts the events of all
  endpoints together, for example 50 failed sign-ins from one address wherever they happen, or relates events on
  different endpoints. The finding lists the endpoints that took part.
- **SaaS Experience times changes of view in single-page apps**, from the click to the last content, per app and
  endpoint (agent 1.15.0). It is shown next to the load time and is not part of the score. The browser extension is now
  1.1.0: pack it with your key and upload it under SaaS Experience → Setup.
- **Update policies** in Apple MDM keep the supervised Macs of computer groups on the newest macOS Apple offers them,
  without anybody setting each deadline. Choose the groups, how many days people have, the time of day and weekdays, and
  whether newer major versions count. Macs that join later are included. A preview and each policy's page show what happens
  to every Mac and why. A deadline a person set is never touched, and pausing or deleting a policy, or deleting its group,
  withdraws the deadlines it set. Turning one on follows your approval policies. Needs only the server.

### Fixed
Only the first of these needs an agent update.
- **An agent on macOS that hangs while stopping** no longer keeps the next one from starting (agent 1.15.0). After an
  update, a process that macOS could not end held the agent's database, so neither the new build nor the previous one
  could open it, and the endpoint stayed offline until a restart. An agent that has not stopped in time now lets go of the
  database and logs what it was still doing. The update to 1.15.0 itself still stops the older agent the old way.
- **A scheduled report changed while others are being sent** is no longer sent as it was. Pausing, rescheduling or
  deleting it takes effect at once, and a failed delivery no longer puts back the schedule it had before.
- **A one-time software schedule or YARA scan that has run** no longer runs again at once when it is enabled with its old
  date. It asks for a time still to come, as patch schedules do.
- **Editing a software schedule** no longer switches it to the first package in the list when you visit another section
  in between, and changing its target keeps the parameter values you filled in.
- **Enforce no longer counts endpoints that left a policy.** Their last results stayed on the page, in reports and in
  dashboards for as long as the policy existed. They now go at the next run, or at once when the group is deleted. An endpoint
  that comes back keeps its count of failed fixes.
- **Enforce applies no fix when it cannot read how often earlier ones failed.** It only reports in that run; before, it
  could go past the limit of three failed fixes.
- **Remove unused leaves out endpoints mustra has not watched.** Software on an endpoint that reports no process starts,
  because the sensor is off, counted as unused, so removing unused software could remove what somebody uses. It now
  reads *unknown*. An endpoint must have reported starts since before the window began and within the last week.
- The notice about Apple MDM's push certificate says in its title what expires.
- **Imported benchmarks with similar names** no longer replace each other, such as two long names that differ only at the
  end, or names in a non-Latin script. Importing the same name again still updates it. A benchmark that was replaced has
  to be imported again.
- **Attributes in computer groups**: the rule editor offers the attributes you defined, and a group that already has a
  rule on one, or on a field or comparison the editor does not list, can be edited and saved again.
- **Rules on attributes made of digits**, such as an asset tag, work with contains, starts with, ends with, is in and
  regular expressions. They never matched before, so **check groups that use one**: they may gain endpoints.
- **CEF exports** keep an event on one line when a value, such as a compliance check's detail, has several.

## 1.19.0 — 2026-12-29

Server 1.19.0 and agents 1.14.0. Update the server first, then agents when it suits you; each item says what
needs agent 1.14.0. An older agent keeps working.
`nats.conf` does not change. The server updates its database itself on start.

### Added
- **Sigma rules on Windows event logs and Linux auditd** (agent 1.14.0). Rules with a logsource `service` such as
  `security`, `system`, `powershell`, `sysmon`, `windefend` or `auditd`, and the categories `ps_script`, `image_load`,
  `process_access`, `pipe_created` and others that come from PowerShell or Sysmon, are no longer refused. The endpoints
  read the logs these rules name and send only the events that match one; without such a rule no log is read. Threat
  Response → Rules shows how many endpoints follow them and which logs they do not have, and Live Activity has a list
  of the matches. A record of an audit event also has the fields of its SYSCALL, CWD and PROCTITLE records, so a rule on
  a command can say, and a finding shows, which account ran it. A user who cannot manage every endpoint cannot save
  such a rule.
- **Sigma rules on the Linux system log** (agent 1.14.0): the services `sshd`, `sudo`, `cron`, `auth`, `syslog`,
  `clamav` and `vsftpd`, from the systemd journal or the text logs where there is none. The address and account of SSH
  sign-ins, the parts of a `sudo` line and PAM's messages are fields of their own, so `count() by src_ip > 10` works.
  Keyword lists with `'|all'` work in every Sigma rule.
- **Sigma rules that count endpoints across the fleet**: `count(Computer) by IpAddress > 5`, or a `value_count`
  correlation on `Computer`, fires when that many different endpoints had a matching event, and lists them. It was
  refused before. Works with agents of any version for the events they already send.
- **Rows from nested JSON arrays in custom sensors.** The row path `hosts[].disks[]` gives a row for each disk of each
  host, and a field path such as `../name` takes a value from the level above. Works with every agent; a sensor used in
  a package's checks needs agent 1.14.0 for it.
- **Update deadlines** in Apple MDM, for supervised Macs on macOS 14 and later, and the only way on macOS 27. Choose a
  macOS version and a date on the Mac's clock; macOS reminds the person until then, and at the deadline restarts and
  installs it. The Mac's page shows whether the Mac accepted it and how it stands, and you can change it or take it
  back, under your approval policies. From macOS 14 on this is offered in place of the update command. It uses Apple's
  declarative device management, which mustra turns on when the first deadline is set.
- **Update deadlines for several Macs at once**: the Macs of a computer group, or ones you choose. A preview shows which
  would restart, each on its own clock, and which are left out and why. It is done once for the Macs in the preview;
  a Mac that joins the group later gets no deadline. Changing and withdrawing work the same way.
- **Deadlines are checked against the versions Apple offers.** The server fetches Apple's public list once a day while
  Apple MDM is on (allow `gdmf.apple.com`), suggests versions from it, refuses one Apple does not offer to that Mac
  unless you insist, and marks a deadline whose version Apple has dropped. Without the list, deadlines still work and
  are said to be unchecked.
- **macOS update settings** in Apple MDM, for supervised Macs on macOS 15 and later: hide new versions for up to 90 days,
  automatic downloads and installs, and how often macOS reminds of a deadline. For one Mac or several.
- **Vulnerabilities of Oracle Linux 8, 9 and 10, of Fedora, and of packages from EPEL** on Red Hat Enterprise Linux,
  Rocky Linux, AlmaLinux, CentOS and Oracle Linux, on endpoints (agent 1.13.0) and in container images. Oracle's
  advisories come from yum.oracle.com and Fedora's from bodhi.fedoraproject.org, asked at most once a day and only
  while something in the fleet needs them. The first time, Fedora's take several minutes; a scan follows by itself.
- **Packages of vendors that nothing covers are named** on the endpoint and the image, Docker's for example, instead
  of being left out silently. CentOS Stream's own packages stay unmatched: CentOS publishes no security advisories.
- **A finding links to its advisory** at the distribution, from its details under Vulnerabilities.
- **Fedora releases past their end of life** are marked under Levels, as for other distributions.

### Changed
- The advisories of Amazon Linux 2023 are kept across restarts, and an endpoint says when they could not be updated
  for a week.

### Fixed
- **SSH sign-ins on systems with OpenSSH 9.8 or later** (Debian 13, Fedora 41, current RHEL 9 and others) appear in Live
  Activity and reach detection rules again (agent 1.14.0). A process of another name reports them there, which the
  agent did not look for. User names with spaces are read in full too.

## 1.18.0 — 2026-12-29

Server 1.18.0 and agents 1.13.0. Update the server first, then agents when it suits you; each item says what
needs agent 1.13.0. An older agent keeps working.
`nats.conf` does not change. The server updates its database itself on start.

### Added
- **Vulnerabilities of Red Hat Enterprise Linux, Rocky Linux, AlmaLinux, SUSE, openSUSE, Amazon Linux 2023 and
  Wolfi/Chainguard packages**, on endpoints (agent 1.13.0, except Wolfi) and in container images. Each is matched
  against the distribution's own advisories for its release, so a fix backported to an older version counts as fixed.
  Fixes from Red Hat's extended support (EUS and the like) are set aside with the advisory that brought them. Packages
  from other vendors' repositories, EPEL included, are not matched. Amazon Linux 2, CentOS, Fedora and Oracle Linux
  are not covered. Amazon's advisories come from cdn.amazonlinux.com, asked only when something runs Amazon Linux 2023.
- **Alerts on new vulnerabilities in container images**, through the integrations that take *New vulnerabilities* and
  their minimum severity. Each is announced once per image, however many containers run it and also after a rebuild
  under the same tag. The first scan after the upgrade, and the first that can look up an endpoint or image, only
  take stock.
- **Export an image's components** as CycloneDX or SPDX, from its details under Containers → *Software in images*.
- **Components search inside container images.** Vulnerabilities → *Components* lists matches in images in a table of
  their own, distribution packages included, with the images, endpoints and containers that have them.
- **Linux memory dumps with thread registers** (agent 1.13.0). Tick *With thread registers* when collecting a
  process's memory to get a backtrace of every thread in a debugger. The process is stopped for a moment while
  they are read, and the dump says for how long. Off unless you choose it.
- **Reveal reads more PDFs** (agent 1.13.0): those encrypted with AES-256 that open without a password, as documents
  with copying or printing turned off are, and older ones with LZW compression. PDFs with older encryption count as
  not readable, as before.
- **AI clients that speak the 2026-07-28 revision of MCP**, the one without a handshake, can connect. Clients of
  the earlier revisions keep working at the same address.
- **Windows versions that Microsoft holds a device back from** (agent 1.13.0). Patches → *Devices* shows *held from
  25H2* with Microsoft's ID for the known problem, so a version that is not offered no longer looks forgotten.
- **Wake-on-LAN on IPv6 networks that hand out addresses by DHCPv6** (agent 1.13.0 on both endpoints). Such an
  address does not say which network it is on; the agent now reads that from the routing table.
- **Names for more makers in network surveys** (agent 1.13.0): about 100 each for BACnet and Profinet, and 20 for
  EtherNet/IP. The rest show their number.
- **Sigma rules that relate different events**: correlations of type `temporal` and `temporal_ordered` fire when
  several rules match on one endpoint within a time span, in any order or in the listed one, such as a web server
  that starts a shell and a connection to an unusual port. `aliases` relate fields that are named differently.
- **YARA rules can ask who signed a program** (agent 1.13.0): `pe.signatures` with issuer, subject, serial, thumbprint
  and time stamps, and whether the signature fits the file. Also the linker's mark (`pe.rich_signature`), delayed
  imports and `elf.import_md5`. Endpoints with an older agent scan with the other rules and say what was left out.
- **Bootstrap tokens** in Apple MDM. mustra keeps the token a Mac sends it, sealed in the credential vault, and gives
  it back only to that Mac, so the Mac can authorise a macOS update without somebody typing a password. The console
  shows whether one is held and since when, never the token. Macs enrolled before this start sending theirs after
  their identity is renewed (**Renew identity** does it now).
- **macOS updates** in Apple MDM, for Macs on macOS 11 to 26: see what a Mac offers, choose an update and what the Mac
  should do with it, and follow it until the Mac reports the new version. One Mac at a time. Apple removed these
  commands in macOS 27; the console says so on such a Mac.
- **Profiles for one user** in Apple MDM. The local user who enrolled the Mac is listed on its page and can be sent
  profiles of their own. Macs enrolled before this must be enrolled again for it; macOS does not let it be added.
- **Replacing the MDM CA** without enrolling every Mac again. The old CA stays trusted while the Macs move to the new
  one; Setup lists those still on it, and retiring it says how many it would cut off.

### Changed
- **A file restored from Reveal's quarantine gets back** its access list and extended attributes (agent 1.13.0), on
  Windows its owner, its access list and the mark of a downloaded file. Before, a restored file on Windows took
  its folder's permissions. The result says so when something could not be put back.
- **A failed Windows update says why** (agent 1.13.0): the job's result has Windows' error code and what it means,
  such as an application that blocks the upgrade, and for a version upgrade Windows' own diagnosis.
- **Linux memory dumps contain what a process changed of its libraries and code in memory** (agent 1.13.0), such as
  patched functions. These pages were listed, but left out.
- **The MAC address of an IPv6 router on Windows** is reported (agent 1.13.0), so relays behind the same router are
  recognised there too.
- **An endpoint whose distribution or release no source covers says so** instead of looking free of vulnerabilities:
  above the Vulnerabilities list, on the endpoint's own tab and in Levels, with the reason. That includes Debian,
  Ubuntu and Alpine releases without advisories. What is found on covered ones does not change.
- Rocky Linux, AlmaLinux, Amazon Linux and openSUSE Leap releases past their support are marked **OS end of life**,
  and an image of any release past its support no longer reads *None known*.

### Fixed
- **A Windows version upgrade that was rolled back** counted as installed when Windows stopped offering it, or as
  waiting for a restart when it offered it again (agent 1.13.0). The job now fails and says which version runs.
- A Mac's page showed "Bootstrap token escrowed" from a value that means something else. It now shows whether mustra
  holds the token, and separately whether the Mac lets it authorise updates.

## 1.17.0 — 2026-12-29

Server 1.17.0 and agents 1.12.0. Update the server first, then agents when it suits you; each item says what
needs agent 1.12.0. An older agent keeps working.
`nats.conf` does not change. The server updates its database itself on start.

### Added
- **Software inside container images** (agent 1.12.0). Containers → *Software in images* lists what is installed in
  the images of running containers and its known vulnerabilities, with the containers and endpoints that run each.
  Debian, Ubuntu and Alpine packages are looked up for the image's own release, and npm, Python, Java, Go, .NET,
  Ruby, PHP and Rust packages as everywhere else. Packages of Red Hat, SUSE and other distributions are listed but
  not matched yet, and the image says so, as does one that could not be read completely. None of it counts as the
  endpoint's own: the fix is a newer image. Images are read with the daily software scan, each once; turn it off on
  a host with `--no-container-image-scan`.
- **Registries that sign in at another host**, such as GitLab's. Name that host with the login; it is sent to those
  two only, over https. When a registry asks for a host you did not name, nothing is sent and the console says
  which one it was. Changing a host takes the password or token again. Works with any agent version.
- **Docker Desktop, Colima and Podman machine on Macs** (agent 1.12.0). Containers in a user's own engine are listed
  with the user's name, also without Docker Desktop's default socket.
- **Connect an AI client by signing in** (OAuth 2.1), for clients that cannot be given a token, such as custom
  connectors in Claude and ChatGPT. The person signs in to mustra as usual and chooses whether the client may
  only read or also ask for changes, which still wait for somebody else's approval. The client reaches the MCP
  endpoint only and never has more access than the person has at that moment. People disconnect their own
  clients under Preferences, administrators everybody's. Off until an administrator turns it on under
  Administration → API Tokens. It needs the console's public URL to be set. API tokens work as before.
- **Amazon Bedrock and Google Vertex AI for the assistant**, under Administration → AI. Bedrock takes an access
  key and a region; Vertex AI a service account's key file and a location, for Gemini and Claude models.
  Credentials are stored encrypted, never shown again, and used only with the provider's own address.
- **Enforce: Windows Update policy.** Hold Windows' own automatic updates at a Windows version and leave drivers
  out of them, so that they follow the same choices as your patch lists. Those bind only mustra's own runs.
- **Enforce: Linux Firewall in every firewalld zone.** *Every zone in use* holds each zone that has an interface
  or a source, not only the default one. The zones Docker, libvirt and Podman use for their own networks are left
  alone.
- **Enforce: Linux Firewall with nothing else open.** *Allow in only what this policy lists* also removes the
  inbound allowances the policy does not list, on firewalld and ufw. Report mode names them first.
- **Enforce: roles, templates and files with an Ansible playbook** (agent 1.12.0). Upload one archive with the
  policy, and endpoints no longer need the roles beforehand. An older agent is not sent such a policy.
- **Enforce: Ansible Vault** (agent 1.12.0). Store the vault password as a credential of its own type and choose it
  in the policy, for encrypted files and encrypted variables. It is removed from the endpoint after each run.
- **Enforce: drift per Ansible task** (agent 1.12.0). Results count how many endpoints each task would change, was
  changed on or failed on, and narrow the list to those endpoints.
- **Benchmark exceptions for one benchmark.** An exception covers every benchmark with a check of that title, as
  before, or only the one you choose.
- **Network surveys name BACnet devices.** After a device answers, the endpoint reads its name, vendor, model
  and firmware. Nothing else is read and nothing is written. Needs agent 1.12.0.

### Changed
- **Software that macOS and Windows manage themselves** is listed but no longer matched against upstream versions
  (agent 1.12.0), as with `/usr` on Linux: on a Mac the sealed system volume, on Windows files that only
  Windows' own installer service can write. Findings on those copies disappear after the next software scan.
- On a Mac whose default Docker socket leads to a user's Docker Desktop, the containers now carry that user's name,
  and that engine gets the smaller limits of a user's own (agent 1.12.0).
- **A message that arrives twice is counted once.** When the broker delivers events again, because the server
  restarted or an answer got lost, signals, Sigma rules, YARA scans and the event lists no longer count them a
  second time. A finding and the events it came from are now saved together or not at all.
- **Quarantine recognises the broker's own machine behind another address.** An endpoint that runs mustra's
  message broker, but reaches it through a public address or a proxy, now refuses to be quarantined too. Needs
  agent 1.12.0.

### Fixed
- **Compiled Go sensors on endpoints where the agent runs as a system service** (agent 1.12.0). On Linux and macOS
  such an agent found no folder for its downloads, and the sensor failed. It now uses the system's cache folder.

## 1.16.0 — 2026-12-29

Server 1.16.0 and agents 1.11.0. Update the server first, then agents when it suits you; each item says what
needs agent 1.11.0. An older agent scans with the YARA rules it knows, and the scan says which were left out.
`nats.conf` does not change. The server updates its database itself on start.

### Added
- **Reveal: patterns near each other.** A rule can ask that two to five of its patterns occur within so many
  characters of each other, in any order: a name next to a social security number, a card number next to an
  expiry date. Only confirmed matches count. Needs agent 1.11.0; an older agent is not sent such a rule and
  shows as *not supported* under Reveal → Scans. Pattern pairs saved before keep working as they did.
- **Reveal reads PDF files** (agent 1.11.0). A PDF that is encrypted, only holds pictures or could not be read
  to its end is counted as *not readable* under Scans, as are damaged and password-protected Office files. An
  older agent's scan says that PDFs were not read.
- **Do something about a file Reveal found:** label it, tell the signed-in user, move it to a quarantine folder
  on its endpoint that only administrators can read, put it back, or delete it. The endpoint first checks that
  the file is still the one that was found and does nothing otherwise, and the console shows what the endpoint
  did. Needs *Deploy software and run actions*; the Reveal action group and approval policies apply, and every
  action is in the audit log. Labels are kept while the file's content stays the same. Needs agent 1.11.0,
  except telling the user.
- **Container updates in private registries.** Store a login under Containers → Registry logins and the server
  checks that registry's images itself. The login is encrypted, goes only to that registry over https, and
  never to an endpoint. Works with any agent version. A registry on an internal address has to be on the network
  allowlist, and one that signs in through another host (GitLab's) is not supported yet.
- **Containers in users' own engines** (rootless Docker and Podman on Linux) **and Docker on Windows** are
  listed, a user's own marked with the user's name (agent 1.11.0).
- **YARA `for` loops, rules that use other rules, and `private` and `global` rules.** A rule is stored
  together with the rules it depends on. Needs agent 1.11.0.
- **The YARA modules `pe`, `elf`, `math` and `hash`**, with most of their fields and functions. A rule that
  uses a field mustra does not have (signatures, the rich header, delayed imports) is refused by name when
  you import it. Needs agent 1.11.0.
- **YARA scans of process memory** on Linux and Windows, under Threat Response → Rules. Results name the
  process, its PID and where the rule matched, never what is in memory. It needs *Collect forensic evidence*
  as well as *Manage settings*, named endpoints and a reason; approval policies for evidence apply. macOS is
  not supported. Needs agent 1.11.0.
- **Sigma rules that count events**: `| count()` with `by` and `timeframe`, and `event_count` and
  `value_count` correlations. Each endpoint is counted by itself, by the time of the event, and counts
  survive a server restart. `near` and temporal correlations are still refused.
- **Correct a benchmark check whose published rule is wrong**, instead of excepting it: choose *correct rule*
  under Comply → Findings, write the rules to run and why. The benchmark stays as imported, and a newer
  import that changes the check takes over again. Needs *Deploy software and run actions*. Results change at
  the next scan; agents do not need an update.
- **Enforce policy for Windows accounts and audit**: password length, age, history and complexity, account
  lockout, and which events Windows audits, for machines outside a domain. Domain controllers are never
  changed.
- **Enforce policies for browser extensions** on Windows (Chrome, Edge) and Linux (Chrome, Edge, Chromium).
  They add to the list already there, and can install the SaaS Experience extension for you.
- **ServiceNow CMDB** as a destination in Connect: managed endpoints become or update configuration items,
  on your schedule, through the ServiceNow integration you already have. ServiceNow's identification rules
  decide what matches, and nothing there is deleted. Off until you create the export.

### Changed
- Reveal's default file types now include PDF, so scheduled rules that use them read more files and can report
  findings they did not before.
- A custom pattern in a Reveal rule keeps its identity when the rule is saved. Before, every save made its
  findings look new.
- A Reveal snippet now masks every match in the text it shows, not only its own: the snippet of an email address
  next to a card number held most of that number (agent 1.11.0).
- **A YARA rule that takes too much work on a file is reported as not evaluated** in Recent scans, with the
  reason and an example. Before, a hex string with many jumps could give up and look like no match.
- In a YARA condition, `0 of them` now means none of them, as in YARA. Before, it was always true.

### Fixed
- **Run now** on an export in Connect says why it failed, instead of only that it did.
- The BitLocker policy's fix for endpoints without a TPM no longer clears other BitLocker policy values
  set on the same endpoint.
- A file event matched by a Sigma rule shows the rule's name, as process events do.

## 1.15.0 — 2026-12-29

Server 1.15.0 and agents 1.10.0. Each item below says what an older agent does, so update agents when it
suits you. `nats.conf` does not change. The server updates its database itself on start.

### Added
- **Get help in the Self Service window.** People write what is wrong and it becomes an item in the triage
  queue, attached to their endpoint. It sends what they wrote and their account name, and the form says so.
  A request written offline is sent later, once. The window shows whether it was received and how it is
  going. On by default; turn it off under Deploy → Self Service → Help requests. Needs agent 1.10.0; older
  agents do not show the form.
- **Application probes for patch jobs.** Name a web address or a port, for groups or single endpoints, under
  Patch → Application Probes. The endpoint checks it before and after a patch job, and again after the
  restart. An app that worked before and does not now marks the job degraded, stops its restart and holds
  the rest of the run. Needs agent 1.10.0; jobs on older agents say "not checked".
- **Install patches or run an Enforce policy straight from a triage item**, on its endpoint and then, with
  approval, on similar ones. The item lists exactly which endpoints and what will run on each. If the group
  changes after you looked, you are asked to look again.
- **Quarantine as the response to an Enforce policy** that keeps failing on an endpoint. Off until you turn
  it on, for policies in enforce mode only. It never acts on an unknown result, stops itself with a Guide
  item at its hourly limit, and leaves release to a person. Turning it on, and saving a policy that has it
  on, needs *Quarantine endpoints*; approval policies apply. Needs agent 1.10.0 on the endpoint.
- **Program crashes and service restarts** are counted on every endpoint, by name, for the last 24 hours
  (agent 1.10.0). See them on the endpoint page's **Stability** tab, use them in groups, and let Anomalies
  say when an endpoint has far more than its own normal. An endpoint that cannot count them, such as a
  container, says so and is never shown as zero.
- **The default gateway** of each network interface, IPv4 and IPv6, is on the endpoint page's Network tab,
  with the router's MAC address where the endpoint already knows it (agent 1.10.0).
- **Wake-on-LAN tells places apart** that use the same private addresses: it prefers a relay behind the
  same router as the sleeping endpoint, by the router's MAC address. Both endpoints need agent 1.10.0;
  otherwise relays are chosen as before.
- **`**` in YARA scan paths** searches folders to any depth, as in evidence paths: `/var/www/**/*.php`
  (agent 1.10.0).
- **The `xor`, `base64` and `base64wide` modifiers in YARA rules**, with key ranges and custom alphabets
  (agent 1.10.0 to scan with them).
- **Discover has its own access module.** Action groups and approval policies can now treat network surveys
  apart from deployments. Until you make a rule for Discover, your rules for Deploy keep covering surveys.
- **Replacing a Windows computer with a Mac, or back, finds more of its software.** What no package detects
  is matched by name and vendor, and marked so you can check it before installing.
- **The API reference describes deployment jobs, deployment previews, benchmark checks and the dashboard
  list field by field**, and groups the administration routes.

### Changed
- **An endpoint that runs the NATS broker refuses quarantine**, also by hand: isolating it would cut off
  every other endpoint. It recognises the broker by a loopback address or one of its own. Needs agent
  1.10.0.
- `POST /api/enforce/policies/{id}/run` accepts `agent_ids` to run on some of the policy's endpoints. A
  body that is not valid JSON, or an empty list, is now refused; before, it was ignored.
- A YARA scan of an endpoint whose agent is too old for some of its rules or paths runs the rest, and
  **Recent scans** says what was left out. Before, one rule the agent did not know made it refuse the scan.
- YARA scans on macOS run in the background state, with the lowest CPU priority and throttled disk use
  (agent 1.10.0).
- **Live queries send far less to the browser.** The console gets each endpoint's answer once instead of
  every answer again with each update; an installed-apps query over 5,000 endpoints sent about 1.4 GB. The
  Home table stops at about 20,000 rows and says so. API clients can ask for the same with `?changes=1`.

### Fixed
- In a YARA rule, `@a[1]` for a string that is both `ascii` and `wide` is now the first match in the file.
  It was the first `ascii` match, even when a `wide` one came before it.
- An answer that arrived just as a live query's page connected could stay missing until the next one came.

## 1.14.0 — 2026-12-29

Server 1.14.0; agents stay on 1.9.0, and no agent update is needed. The server updates its database
itself on start. To let ServiceNow tickets move their items, add four lines to your business rule (see
the Triage guide).

### Added
- **Scheduled YARA scans.** Run a scan once, daily or weekly on chosen endpoints, groups or every endpoint
  you manage, under Threat Response → Rules. It respects maintenance windows and skips an endpoint that is
  still running the last one. A deleted group is scanned nowhere.
- **Run a playbook on the endpoint a finding is about**, for example to quarantine a machine where a YARA
  rule matches. Off until you turn it on. It acts on that one endpoint, once per finding, with a cooldown
  per endpoint, and turns itself off with a Guide item when it reaches its hourly limit of endpoints.
  Approval policies and the permissions of the people who set it up apply each time.
- **Anomalies know the time of day.** With about eight days of history, an endpoint's night, morning,
  afternoon and evening are each judged against their own normal, on the endpoint's own clock. Until then,
  and for parts of the day that vary too much, the single band is used as before.
- **ServiceNow tickets move their triage items.** A ticket resolved, closed or cancelled in ServiceNow
  resolves its item, unless somebody has moved the item in mustra since. The item's timeline says so.
- **Evidence in backups**, as an option for a backup taken by hand and for the nightly one. Choosing it
  and downloading such a backup need *Collect forensic evidence*, and a download is written into each
  item's chain of custody. A restore checks each file against the hash recorded when it was collected.
- **Which application to update** for a vulnerable library inside other software: **Applications** on
  Risk → Remediation names the software that carries it, its version, and a newer one if the endpoint's
  pending updates or your catalog have it. Also `GET /api/risk/remediation/applications`.
- **Remember an endpoint's SecureOn password**, encrypted, so later wakes and schedules that wake
  endpoints first can use it.
- **Mac identities renew themselves.** A Mac enrolled in Apple MDM no longer has to be enrolled again
  every 13 months: from 60 days before its certificate expires, mustra sends it a new one. The old one
  keeps working until the Mac has used the new one, so a failed renewal leaves the Mac managed. The Macs
  page shows each expiry and has **Renew identity**; the Guide lists Macs within 30 days of expiring.
- **Send an Apple MDM command to several Macs**, chosen or by computer group, 200 at most: the queries,
  and installing or removing a profile. Restart, lock and erase stay one Mac at a time. Each Mac has its
  own result and audit entry.
- **See which Macs have a library profile**, which have an older version and which have not confirmed it,
  with a history of who changed the profile and which settings. Values are never shown. A profile can now
  be replaced by a new version instead of deleted and added again.

### Changed
- **The Self Service appearance preview shows your own categories**, with example apps that exist only in
  the preview.
- An approved profile install is refused if the profile changed after the approval was asked for. Ask again.
- **An edited playbook trigger acts as whoever edited it last**, like schedules do. Guide and webhook
  triggers kept acting as the person who first made them.

### Fixed
- **Restoring a backup that includes package files works in the standard Docker deployment.** The
  database was restored, then the package files failed with an error and the server did not restart.
- **Override maintenance windows applies to every software schedule.** One without a rollout plan, for a
  package with no published version, skipped endpoints outside their window.

## 1.13.0 — 2026-12-29

Server 1.13.0 and agents 1.9.0. The entries that say so need the new agent; agents on 1.8.0 keep
working with this server, and 1.9.0 agents with older servers. The server updates its database itself
on start.

**Before you upgrade:** the first software component scan after an agent's upgrade can bring new
vulnerability findings, because it reads more kinds of software. In evidence collection, `a**b` in a
path is now refused.

### Added
- **Turn container update checks off from a client profile**, under Deploy Agents → Profiles, instead
  of host by host. A host started with `--no-container-update-checks` stays off whatever a profile says.
- **Set what the software component scan searches from a client profile**: its folders, what it leaves
  out, and how often it runs (every hour to every 30 days, or only on request). `--sbom-roots` and
  `--sbom-interval` on a host win over the profile, and the host's `--sbom-exclude` applies beside it:
  a profile cannot scan a folder the host excludes. Both profile settings need agent 1.9.0.
- **More software components**: PHP Composer packages, `yarn.lock` and `pnpm-lock.yaml` where nothing is
  installed beside them, Rust programs built with `cargo auditable`, and Conda environments. All but
  Conda are checked for vulnerabilities; OSV has no Conda advisories. The first scan after the upgrade
  can bring new findings. Needs agent 1.9.0.
- **Search folders recursively when collecting evidence**: `/var/www/**/*.php`. Links are not followed,
  and the search stops at the file cap, a million files and folders, or ten minutes. Needs
  agent 1.9.0: the server refuses `**` for an older one, which would have read it as `*` and missed files.
- **See whether an endpoint can be woken.** The Network tab shows if each wired card is set to wake
  the machine on a magic packet: armed, not armed or unknown. Waking an endpoint that is not armed
  shows a warning and sends the packet all the same. Needs agent 1.9.0 on the endpoint.
- **Wake endpoints on IPv6-only networks**, through an online endpoint on the same network. Needs
  agent 1.9.0 on that endpoint.
- **Service checks after patching on Windows and macOS**, as on Linux with systemd. A job after which
  a service no longer runs is *degraded*, named, and does not restart the endpoint; services are
  checked again after a restart. Windows compares automatic services, except delayed, trigger-started
  and per-user ones; macOS compares launchd daemons meant to stay running. Services that cannot be
  read are reported as not checked. Needs agent 1.9.0.
- **The Guide warns when a system disk is nearly full** (under 5% and under 10 GB free), and links to
  the remediation gallery's fix with the endpoint chosen. Anomalies in disk use and failed services
  link to a fix in the same way.
- **Send an anomaly to the triage queue**, attached to its endpoint. A triage item also lists the
  anomalies open on its endpoint.
- **Collect evidence from up to 100 endpoints at once**: files, a directory or a triage bundle, from
  endpoints you choose or everyone in a group. Each keeps its own chain of custody. API clients use
  `POST /api/evidence/bulk`.
- **A reimaged endpoint can keep its place.** With **Keep its place** ticked, the new endpoint takes
  over the old one's groups, owner, location and approved requests, and the old one is retired. The
  API's `keep_place` is off unless asked for.
- **Preview a machine's answer file** before arming it, with passwords, keys and tokens hidden.

### Changed
- **`**` in an evidence path must stand for whole folders.** `a**b`, which worked as `a*b`, is refused.
  Applies with the new server.

### Fixed
- **A client profile's sensor interval no longer changes how often the component scan runs.** A short
  interval made it walk the disk every ten minutes, even on a host that had turned the scan off. Needs
  agent 1.9.0.
- **A client profile, or a new sensor interval, reaches an agent that is busy collecting.** The console
  said the endpoint did not respond, and busy sensors kept their old interval. Needs agent 1.9.0.
- **Aliased npm packages in a `package-lock.json` are listed under their real name**, so their
  vulnerabilities are found. Needs agent 1.9.0.
- **A Windows quarantine that Group Policy overrides is reported as failed**, with the reason, and
  changes nothing. This covers a policy that ignores local firewall rules or turns the firewall off on
  a network profile in use. A policy that arrives during a quarantine is reported too. Needs agent
  1.9.0.

## 1.12.0 — 2026-12-29

Server 1.12.0; agents stay on 1.8.0 and do not need an upgrade. The server updates its database
itself on start.

**Before you upgrade:** the server now keeps conversations with the assistant for 30 days, where it
kept none before. To keep none, set **Administration → AI → Keep conversations for (days)** to 0.

### Added
- **Limit SaaS monitoring to computer groups**, under SaaS Experience → Setup. Other endpoints are
  told monitoring is off, and nothing they send is kept. Without groups it covers every endpoint, as
  before. Deleting a chosen group stops measuring its endpoints and never widens monitoring; Setup
  shows that the group is gone.
- **Score thresholds and weights per app**, in the App Library. The defaults are unchanged. An app's
  own are used for all its scores, past periods included, and for score alerts; changing them raises
  no alert by itself. The fleet score keeps using the defaults.
- **The assistant keeps your conversations**, so you can come back to one, go on with it, rename it
  or delete it. Nobody else can open yours, not even an administrator. If you lose a permission an
  answer was read with, that conversation locks until you have it again. API tokens keep none.
- **The assistant's answers appear as they are written**, with each tool call as it happens. This
  works with Anthropic, OpenAI, Azure OpenAI, Gemini and OpenAI-compatible connections; one that
  cannot stream still shows its answer all at once. API clients can ask for it with `stream` in
  `POST /api/ai/chat`.
- **Play a remote session's recording in the console.** Access → Sessions → Remote desktop has a
  Play button beside the download, with pause and seeking. Playing one is audited like a download.
- **Ask questions about software components.** Interact has `sbom.name`, `sbom.version`,
  `sbom.ecosystem`, `sbom.license` and `sbom.count`, from the software inventory scan; they also
  work in reports, dashboards and exports that use a saved question, and for AI clients. They
  cannot be used in the rules of a computer group.
- **Software components as a source** for reports, dashboards and exports: every component
  version, its license, how many endpoints have it and its open vulnerabilities.
- **The deploy preview says how many drivers and Windows feature updates** a run would install
  (`drivers` and `feature_updates` in `POST /api/patches/deploy/preview`), and the endpoint
  page's Patches tab shows what kind of update each one is.
- Every group of routes in the API reference has a description.

### Changed
- **SaaS Experience loads long periods faster.** A 30-day overview adds up hourly sums instead of
  every five-minute row, with the same result.
- **A replaced endpoint that is still online is retired later**, once it has been offline for 24
  hours, instead of being retired at once and coming back at its next report. The replacement's
  report says that it is waiting. An endpoint still in use after 30 days stays managed.

### Fixed
- **Closing the assistant's page or starting a new conversation stops the answer** being written,
  and with it the provider's bill for it.
- **A very long answer no longer blocks the next question** in the same conversation.
- **The assistant's tools work with Gemini 3 models**, which refuse a tool call that comes back
  without its thought signature. Checked against Google's documentation, not yet the live API.

## 1.11.0 — 2026-12-29

Server 1.11.0; agents stay on 1.8.0 and do not need an upgrade. The server updates its database
itself on start.

**Before you upgrade:** a playbook trigger with a blank source starts on any alert, so it also
starts on the new ones below (`Anomalies`, `SaaS Experience`, and `Discover` for surveyed
devices). Give it a source if it should not.

### Added
- **Label and ignore devices only a network survey found** on Discover, like any other device.
  They stay listed for as long as they are labelled or ignored.
- **New-device alerts for those devices too**, under the same setting. The first time a survey
  looks at a network raises no alerts, and more than five new devices in one report raise one
  alert that sums them up. Devices already listed when you upgrade are not announced.
- **Fleet anomaly patterns are announced.** When the same anomaly is open on two or more
  endpoints, you get a Guide item, a notification to your integrations, and a start for playbook
  triggers whose source is `Anomalies`. Each pattern is announced once, when it opens. Patterns
  already open when you upgrade are not announced.
- **Performance → Anomalies → Settings** tunes how each metric is judged: how wide its normal
  band is and how long a value must stay outside it. The defaults are unchanged. Also
  `GET` and `PUT /api/anomalies/settings` (`settings.manage` to change).
- **Alerts when a SaaS app's score falls**, across the fleet or at one site: a Guide item and a
  notification when its last hour is 20 points below its week before, and another when it recovers.
  This is on wherever SaaS monitoring is on. Turn it off, or change the 20 points and the page
  loads needed, under SaaS Experience → Setup.
- **Device Replacement carries over more than software.** Tick what to copy from the old endpoint:
  its manual computer groups, its owner and location, and its approved Self Service requests. Each
  result is in the job's report and the audit log. Groups with rules are never changed, and a value
  the new endpoint already has is kept.
- **Retire the old endpoint, or set its lifecycle state, when a replacement completes.** Never when
  the job failed or was only partly done.
- **Wake before software schedules and playbooks.** Set **Wake offline endpoints first**, as on
  patch schedules: sleeping targets are woken, and the run starts that many minutes later. It needs
  the **Wake endpoints** permission.
- **AI clients and the assistant can ask the fleet a question.** The new `ask_question` tool reads
  up to eight fields across the endpoints in one table, like Interact. It can ask online endpoints
  live, up to 6 times a minute, and says how many answered.
- **Token counts under the assistant's answers**, when the provider reports them.
- **Deploy → Remediation…** on an endpoint's page opens the remediation gallery on fixes for that
  endpoint, and **Run…** has it selected.

### Fixed
- **A gallery update that needs a new input asks for it.** It used to publish the new version, and
  the imported playbook then failed at that step.
- **A gallery update no longer fails when you published a version with the same number.** It is
  published as, for example, `2-gallery`.
- **A patch schedule no longer wakes endpoints for a run it will skip** because its last rollout is
  still open or halted.

## 1.10.0 — 2026-12-29

Server 1.10.0; agents stay on 1.8.0 and do not need an upgrade. The server adds its new columns
to the database itself on start, and existing schedules behave as they did.

### Added
- **An endpoint's containers and open anomalies on its page.** The **Containers** tab lists its
  Docker and Podman containers with their update status, and says when the endpoint does not
  report containers. The **Anomalies** tab lists what is far outside its normal range, each
  linked to its own page.
- **Client Management → Full Disk Access.** One list of the Macs whose agent lacks Full Disk
  Access, with how to grant it on each, and of the Macs that have not reported it. Also
  `GET /api/clients/full-disk-access`, for `deploy.manage`.
- **Edit a patch schedule in place** with **edit** in its row under Patch → Deploy & Schedule,
  instead of deleting and recreating it. Also `PUT /api/patches/schedules/{id}`
  (`patches.manage`), which replaces the whole schedule.
  - Whoever saves the edit becomes the schedule's author, and it runs with their rights from
    then on. You need to reach both the endpoints it had and the ones you give it.
  - The next run moves only if the cadence changed. A paused schedule stays paused, and one held
    after a failed health check stays held.
  - A rollout that is already under way keeps its rings, endpoints and restart choice.
- **Restart choice and maintenance window override on patch schedules**, with and without rollout
  rings: don't restart, restart if the updates need it, or always restart, with a warning time.
  Overriding windows needs `deploy.override_windows`; if the author loses it, the schedule
  goes back to respecting windows. Existing schedules still do not restart and respect windows.
- **Rollout plans on software schedules.** Choose a plan under Deploy → Schedules or in the deploy
  window, and each run goes out ring by ring under Deploy → Rollouts. A run that comes due while
  the last rollout is still running or halted, or after the plan was deleted, is skipped with a
  notification and an audit entry. It never goes out to everything at once instead.
- **Revoke an approved Self Service request** with **revoke** under Self Service → Requests, or
  `POST /api/catalog/requests/{id}/revoke` (`deploy.manage`). The endpoint can no longer
  install the package from Self Service, unless one of the package's groups offers it. What is
  already installed stays. The request shows who approved it and who revoked it.
- **Stop a running network survey.** Surveys under Discover have a **Stop** button while they
  run; the endpoints report what they had found so far. Also
  `POST /api/discover/surveys/{id}/cancel`, for `deploy.manage`.
- **Notes on collected evidence.** An investigator can add notes to an item's chain of custody
  from its details. They cannot be edited or removed. Also `POST /api/evidence/{id}/notes`, for
  `threats.collect`.
- **Limits for AI clients.** Each API token may make 120 MCP tool calls and file 10 requests for
  approval a minute; past that the client is told how long to wait. The console assistant keeps
  to the same limits, and answers at most 10 questions a minute from each user.
- **The remediation gallery says when an update replaces your own version.** If somebody edited an
  imported package, the card names their version, and **Update** and **Run** ask first.

### Changed
- **The Patch page and the dashboards' patch panels load faster on large fleets**, most of all
  with several people looking at once. The server keeps the endpoints' reports ready instead of
  reading every one for each viewer. A saved question's panel can be up to three seconds old;
  patch data is never older than the request.
- **Less database work on large fleets.** Heartbeats are saved together once a second instead of
  one by one, and an endpoint's software report writes only what changed.
- `GET /api/containers` has a `reporting` count, and with `agent_id` it now answers 403 to a
  role whose content sets leave out the containers sensor, as the endpoint's page does.
- **Whoever saves a software schedule becomes its author**, as with patch schedules. The author
  used to stay whoever created it. The API ignores `created_by` in the request.
- Creating a patch schedule is now in the audit log.
- Devices that only a network survey found leave Discover once their survey has run again and
  they have not answered for 30 days. Those of a deleted survey leave after 30 days.
- Finished device replacement jobs and old OS install records are deleted after 400 days. Each
  machine's newest install is kept.

### Fixed
- **A threat briefing no longer counts software that was uninstalled.** An endpoint that had an
  affected application and removed it was still listed as exposed.
- A Mac without Full Disk Access shows **not granted** on its Privileges tab. The line was
  missing.
- Editing a software schedule in the console kept neither the endpoints and groups picked for it
  nor the options the form does not show, so saving one aimed at a few endpoints could aim it at
  every endpoint. It also moved the time of a one-time schedule by your UTC offset. **Check the
  targets of software schedules you have edited in the console.**
- **Remote desktop ended after three minutes where WebSockets are blocked.** Guacamole then falls
  back to plain HTTP, which was not counted as an open session. It is now.
- **File integrity could lose or repeat changes** when the database failed at the wrong moment.
  The changes, the watched folders and the snapshot they came from are now saved together.

## 1.9.0 — 2026-12-29

Server 1.9.0; agents stay on 1.8.0 and do not need an upgrade. The server adds its new columns to
the database itself on start. **Let staged software deployments finish first, or expect to
redeploy them:** one that is between rings when you upgrade cannot be continued, because the old
server kept it only in memory. Its remaining endpoints are cancelled, with the reason, a few
minutes after the new server starts.

### Security
- Dependencies are updated, including `semver` and `minimatch` in the script editor's
  language service, which had denial-of-service advisories (one medium, one low). The bundled
  Postgres stays on version 18; do not change its image to 19 by hand, which cannot read the
  existing data.

### Added
- **Release a patch run held back after a failed health check.** The run's page under Patch →
  Deployments says how many endpoints were held and has a **Release** button; they go back to
  waiting for their maintenance windows with the restart choice they had. It used to take a
  new deployment. Also `POST /api/patches/deployments/{id}/release`, for `patches.manage`.
  Runs held before the upgrade cannot be released.
- **Deploy → Rollouts.** Software deployments that use a rollout plan are listed with each
  ring's progress, and can be resumed or aborted there, as patch and Enforce rollouts already
  could; rollout plans can be edited there too. The API has
  `POST /api/software/rollouts/{id}/resume` and `/abort` (`deploy.manage`),
  `GET /api/rollouts?kind=software`, and a `rollout_id` in the answer to a deployment that has a
  `plan_id`.

### Changed
- **A failed health check now holds the patch schedule too.** The schedule the run came from
  skips its firings, instead of sending the same updates to more endpoints the next night,
  until the run is released. The schedule list shows it as held, and the notification names
  it. Schedules that roll out in rings already stopped with their halted rollout.
- **Software rollouts survive a server restart.** They now run on the same persistent ring
  rollouts as patching and Enforce: a restart or upgrade continues where it was, and never sends
  an endpoint the deployment twice. What is different from before:
  - A percentage ring takes the same endpoints each time a plan runs over the same targets,
    instead of drawing them at random.
  - A ring that misses its threshold **halts** the rollout and notifies you; the remaining
    endpoints wait for you to resume or abort instead of being cancelled at once.
  - The threshold is checked again when a ring's soak ends, and a ring in which no endpoint
    answered never passes. A ring waits at most 27 hours for its results; anything still open
    then counts as no response.
  - A ring whose computer group was deleted halts the rollout instead of being skipped.
  - Before each ring the server checks that whoever started the rollout may still deploy the
    package to those endpoints, and halts if not.
  - A package's expiry counts from when an endpoint's ring starts, not from when the rollout did.
  - Packages without a published version honour **Ignore maintenance windows** in a rollout, and
    otherwise wait for the window instead of skipping the endpoint. Their parameter values are
    stored encrypted until the rollout ends; without `MUSTRA_CREDENTIAL_ENCRYPTION_KEY` they are
    kept in memory only, and a restart halts such a rollout.
- **Sensor snapshots are stored in parallel.** The server wrote them one at a time, so after a
  fleet started together, or the server had been down, the console took minutes to catch up at a
  few thousand endpoints. It now writes for several endpoints at once, each endpoint's snapshots
  still in order. It uses at most half of the Postgres connection pool (8 of the default 16), so
  the console keeps the rest; `pool_max_conns` in `MUSTRA_POSTGRES_DSN` changes both, up to 16
  writers.

### Fixed
- **Two patch jobs could start on one endpoint.** Two people applying patches to the same
  endpoint at the same moment could both send them. Only one job opens now, and the other
  request is refused as already patching (409; it could answer 502). When the server cannot
  read or record patch jobs, it says so instead of patching anyway.
- **Integrity labels' "during an open maintenance window" matched at every hour** for any
  endpoint a window covered, so a label meant for planned work hid all of its changes. It now
  matches only while a covering window is open, whatever kind of work the window is for, and
  respects the window's platform. Changes such a label used to hide will start to show.
- **Saving a playbook during a database problem** reported "no such package", "no such
  message" or "no such computer group". It now reports the database error (500).
- **Connect exports could miss a deployment, question or playbook run** that began at the same
  instant as the last one sent, or just before it, but was saved after the export ran. The
  next run now sends it, once.
- **An older snapshot no longer replaces a newer one.** A snapshot the server had to try again, or
  had not finished when it was restarted, could be stored after the endpoint's next one: the
  console showed the older state, and file integrity reported changes that had not happened.
- A stopping server finishes the snapshots it is writing and hands the others back to the broker
  at once.
- A patch list naming the same update twice was left out of the record of when each patch was
  first seen.

## 1.8.0 — 2026-12-26

Server 1.8.0, agent 1.8.0. Upgrade the server first, then the agents. Network quarantine,
Wake-on-LAN relays, the software bill of materials, forensic evidence and YARA scans need agents
from this release; older agents keep working and are shown as not supporting them. The Go
security update is in both; the three mustra security fixes are in the server alone. The server
adds its new tables to the database itself on start.

### Added
- **Try a route from the API reference.** Every route that takes a JSON body or none now has
  a **Send request** button under its code example. It sends the request you built to this
  console as you, with your permissions and sign-in (no token needed), and shows the status,
  time and response. Routes that change something ask before they send. Upgrade the server
  to get it.
- **Install the console as an app.** mustra is now a Progressive Web App: Chrome, Edge and
  Safari offer to install it with its own window, icon and shortcuts (Interact, Guide,
  Dashboards, Patch). Its service worker caches only the versioned scripts and styles and an
  offline page; console pages and API answers are never stored on the device. Browsers offer
  installing over HTTPS only.
- **Report templates and Save and send now.** A new report can start from Weekly fleet health,
  Patch status, Security posture or Changes and deployments. **Save and send now** saves and
  delivers in one step, and **Send it to me** adds your own address to an emailed report.
- **Network quarantine.** An endpoint's page has **Respond → Quarantine…**: it cuts the endpoint off the
  network in both directions, connections already open included, while it keeps its connection
  to mustra, DHCP, DNS and any exceptions you list, so you can go on investigating it. A reason
  is required and goes in the audit log, as does every release. Before reporting success the
  endpoint checks it can still reach mustra and removes its rules again if it cannot within
  about 30 seconds; a quarantine that did not take is shown as failed and raises a
  notification. The quarantine is re-applied when the agent restarts, and put back if its rules
  are removed. **Threat Response → Quarantine** lists quarantined endpoints. It uses nftables
  (or iptables) on Linux, Windows Defender Firewall and a pf anchor on macOS, and removes only
  its own rules on release. New permission **Quarantine endpoints** (`threats.quarantine`),
  held by administrators. Upgrade the server and the agents: an older agent is shown as not
  supporting quarantine and is not changed. The server adds its table to the database itself
  on start.
- **Quarantine many endpoints, from a finding, or in a playbook.** **Client status** can
  quarantine or release the ticked endpoints with one reason (`POST /api/quarantine/bulk`, at
  most 200, each checked against your management rights and approval policies) and lists what
  each one answered. Findings and signal findings have **Quarantine…**, with the finding as the
  starting reason. Playbooks have a **Quarantine or release** step that waits for the outcome;
  such a playbook only runs when a person starts it (no schedule or trigger), and saving or
  running it needs `threats.quarantine`.
- **Code signing for the Windows and macOS agents, ready to turn on.** A release can now sign
  the Windows agents and tray helper with Authenticode (timestamped; a certificate file or a
  key held in a cloud or hardware HSM over PKCS#11), and sign the macOS agents with a Developer
  ID and the hardened runtime, then notarize them. Signing happens before checksums and update
  manifests are computed, so signed agents update themselves as before. Without certificates a
  release builds unsigned and says so. `docs/SIGNING.md` lists the secrets to create and how to
  obtain the certificates. Signed Windows binaries are less likely to be blocked by Defender's
  ransomware attack surface reduction rule. Signed and notarized Mac binaries pass Gatekeeper
  when downloaded through a browser.
- **Wake-on-LAN through relays.** Offline endpoints can be woken from their page (**Wake**) or
  several at once from **Client Status**. The server picks up to five online endpoints on the
  same IPv4 network as each sleeping one (preferring one that has seen its MAC on the wire, then
  the same site) and has them broadcast the magic packet; each endpoint's result says whether
  it woke, did not wake within the time allowed, or why no relay was available. Patch
  schedules can wake their offline targets first and patch a set number of minutes later. An
  opt-in setting lets the server send a directed broadcast itself when no relay exists. Needs
  the new **Wake endpoints** permission (`endpoints.wake`); every request is audited. Relays
  must run an agent with this release: update agents to relay. The machines being woken need
  Wake-on-LAN turned on in their firmware and network card (Help → Wake-on-LAN).
- **Software bill of materials.** Each agent now finds the libraries inside installed
  software, not only the OS packages: npm (`node_modules`, `package-lock.json`), Python
  (`dist-info`, `egg-info`), Java (`pom.properties` and manifests, including jars nested in
  fat jars), Go binaries (their compiled-in module list), .NET (`deps.json`) and Ruby gems.
  It scans once a day at background priority, within time, file and size limits, skips
  network and virtual filesystems, and can be asked to rescan from the console.
  - **Vulnerabilities → Components** searches the fleet for a library, optionally within a
    version range (`log4j-core`, `<2.17.1`) or a computer group, and shows every endpoint and
    path it was found at. Each endpoint has a **Components** tab.
  - Both export CycloneDX 1.5 and SPDX 2.3 JSON, for one endpoint, a group or the fleet.
  - Components are checked against OSV with the OS packages; their findings appear in the
    Vulnerabilities table labelled **SBOM**. Windows and macOS endpoints get findings for
    their components. Copies a Linux distribution installed are listed but not matched.
  - New agent flags `--sbom-roots`, `--sbom-exclude` and `--sbom-interval` (with
    `MUSTRA_SBOM_*` variables) set what is scanned and how often.
  - Upgrade the server and the agents: agents that predate this release send no components and
    answer a rescan with a request to upgrade them. Reading needs **See the fleet**; rescanning
    needs **Manage patches**.
- **Forensic evidence collection.** Threat Response can now pull evidence off an endpoint
  with a chain of custody: files or glob patterns, a whole directory as a zip, a process's
  memory (an ELF core on Linux, a full-memory minidump on Windows; not supported on macOS),
  or a triage bundle per OS (shell histories, auth and event logs, scheduled tasks, autoruns,
  accounts, connections, processes). Start it from an endpoint's **Respond → Collect
  evidence…**, a process row's **Memory** button, or **Memory…** in Live Activity, with a
  reason that opens the chain of custody. The endpoint hashes the artifact (SHA-256) and
  uploads it in resumable chunks; the server hashes it again and fails it on a mismatch.
  **Threat Response → Evidence** lists everything collected, with both hashes, the contents,
  what was left out and why, and every request and download. Downloads and deletions are
  audited every time. Size and file-count caps apply per collection; a retention period
  and a total quota apply to storage. A memory dump refuses a PID that now names another
  process.
- **New permission: Collect forensic evidence (`threats.collect`).** Requesting, reading,
  downloading and deleting evidence need it; administrators hold it. Requests go through the
  action gate under a new **evidence** module, which action groups can cap and approval
  policies can cover.
- **Upgrade notes.** Collection needs the server and agents from this release; an older agent
  reports that it does not know the command. Evidence is stored in a new `evidence` volume
  (`MUSTRA_EVIDENCE_DIR`, default `/var/lib/mustra/evidence`), which the updated
  `docker-compose.yml` adds; it is not part of server backups. Agents upload on a new subject,
  `beacon.evidence.<agent id>`; the broker permissions come from the server, and
  `deploy/nats/nats.conf` adds it to the server's publish denies.
- **YARA and Sigma detection rules.** Threat Response → Rules imports YARA and Sigma rules,
  pasted or from files (several rules per file), with live validation: a rule mustra cannot
  evaluate faithfully (a YARA module, `xor`, a Sigma aggregation, a logsource mustra does not
  collect) is refused with its line and column instead of being loaded. Rules can be enabled,
  disabled, tested against sample text, a sample file or a sample event (and Sigma rules
  against the last 1,000 stored events), and count their hits.
  - **YARA** uses mustra's own engine for a documented subset of the language, so it runs on
    every endpoint without extra libraries. Endpoints scan paths and globs on demand, at
    background priority, bounded by file size, file count and a time budget, and cancellable;
    a rule can also scan files as integrity monitoring sees them change. A hit reports the
    rule, the file's SHA-256 and the matched strings with offsets.
  - **Sigma** rules are matched against process starts, file, network, DNS and registry
    events as they arrive, through a documented field mapping shown on the page.
  - Hits become rule findings (Findings → Rule findings), notifications and `alert`
    integration events carrying the endpoint and what matched. Managing rules and starting
    scans needs `settings.manage`; scans go through the endpoint action gate and are audited.
  - **Upgrade:** the server for everything above; agents for YARA scans (an older agent answers
    that it does not know the command) and for the Sigma fields `ParentImage`,
    `ParentCommandLine` and `CurrentDirectory`, and process paths in `Image`, which process
    events now carry.

### Changed
- **Client Management and Patch have page headers.** Both pages now open with a title,
  icon, description and Guide link like the other modules, instead of starting at the
  quick links.
- **Guides match the current console.** Ten step-by-step guides were brought up to date:
  Users & access, Administration, AI clients, the endpoint page, Deploy, Threat briefings,
  Interact, Dashboards & reports, Vulnerabilities and Patching.
- **Dashboard panels look cleaner.** A number panel fills its card and is centred in it, in a
  larger figure with a smaller icon. A panel's **rows** toggle shows when you point at or
  focus the panel (always on touch screens).
- **The report form shows only what applies.** The time and weekday appear only with a
  schedule. The target field appears only with a destination, and its label says what to put
  in it: email addresses, a webhook URL, a directory or a syslog address. The webhook style
  appears only for webhooks.
- **macOS installs and updates keep a Developer ID signature.** The installer and the agent's
  self-update re-signed every macOS build ad hoc, to give it the identifier the Full Disk
  Access profile matches. A build signed with a Developer ID already has that identifier, and
  is now left as it is. Re-signing it would have discarded the signature and notarization.
  Upgrade the server for new installs and the agent for its own updates. Agents that predate
  this still re-sign their next update ad hoc, which leaves Full Disk Access working; the
  binary only loses its Developer ID signature until it is reinstalled.

### Fixed
- **Dashboard alerts reach Discord, Slack, Teams, email and webhooks.** An alert used to
  appear only in the Guide, whatever integrations were set up. Now an integration that
  takes **alert** events gets one message when an alert starts holding and one when it
  clears. Two evaluations at once, such as a save during the Guide's own pass, no longer
  announce the same change twice.
- **Role and token forms explain read-only correctly.** They said to tick nothing for
  read-only. A token with no permissions is refused, and a role with none sees no
  endpoints. Both now say to tick only **See the fleet**.

### Security
- **Built with Go 1.27.5**, which fixes six issues in Go's standard library: excessive CPU in
  `httputil.ReverseProxy` forwarding many trailers (GO-2026-7052) and in IDNA processing
  (GO-2026-7051), an HTTPS proxy's HTTP/2 connection pooled under the target's authority
  (GO-2026-7049), memory held by multipart headers (GO-2026-7039) and by unused JSON decoding
  errors (GO-2026-7038), and excessive allocations parsing media types (GO-2026-7037). mustra
  reached them through the console's form and file uploads, sign-in and the remote-access proxy.
  Server and agent.
- **One endpoint can no longer blank another's record or show it offline.** An agent may
  publish only on its own subjects, but it chooses the reply subject of what it publishes, and
  the broker sends its JetStream acknowledgement there. Aimed at another endpoint's facts or
  heartbeat subject, the acknowledgement was stored and recorded as that endpoint's report: its
  hostname, OS and addresses went blank and its last heartbeat went to year 1, so it showed
  offline, refused deployments and dropped out of dynamic groups until its next report. Repeated,
  this kept it that way. The same reached its sensor data, event batches, action results and
  telemetry. The server now refuses any report that does not name its endpoint, and a heartbeat
  without a time; every agent release names it. Upgrade the server; agents are unaffected.
  Reported by Adam Palmer (CWA Security).
- **Playbook schedules and triggers stay within their authors' management rights.** An
  operator limited to some computer groups was refused **Run now** on endpoints outside them,
  but could give the playbook a schedule or a webhook or Guide trigger, and it then ran on every
  endpoint it targeted, outside the playbooks action group too. A scheduled or triggered run now
  acts as whoever last saved the playbook and, for a trigger, whoever saved the trigger: it
  reaches only endpoints within all of their management rights and the playbooks action group,
  and does not start if one of them was deleted or deactivated. Saving a schedule on a playbook,
  saving a playbook that has triggers, and saving a trigger are refused when the playbook
  targets endpoints outside your management rights or the playbooks action group, as saving a
  deploy or patch schedule already was. Existing schedules and triggers can reach fewer
  endpoints after the upgrade; the audit log records each narrowed or refused run. Upgrade the
  server. Reported by Adam Palmer (CWA Security).
- **A role limited to some computer groups can no longer widen itself by editing a group.**
  Management rights are the members of a role's groups, and saving a group checked only
  **Manage computer groups**, so a user limited to one group who could manage groups could add
  any endpoint to it and then act on that endpoint as root. Users with limited management rights
  can now save only groups whose endpoints are all within their rights, before and after the
  change (a dynamic group is checked against what it matches when saved), and cannot change or
  delete a group that a role, action group, approval policy, jump policy or maintenance window
  uses. Administrators and roles without management rights are unaffected. Upgrade the server.
  Reported by Adam Palmer (CWA Security).
- **Dependency security update.** The script editor's Bash language engine now uses
  minimatch 11.0.9, which fixes two denial-of-service issues where a long wildcard pattern
  took quadratic time to compile (CVE-2026-140007, CVE-2026-140008). Upgrade the server to
  get it; agents are unaffected.

## 1.7.3 — 2026-11-30

Server 1.7.3, agent 1.7.2. The fix is in the server: upgrade the server. Agents need no update
and stay on 1.7.2.

### Fixed
- **A recurring patch schedule runs once per day or week, not every minute.** After a daily or
  weekly patch schedule fired, the server failed to record the run (`could not determine data
  type of parameter $3`), so the schedule stayed due and fired again every minute, sending a
  patch job to every endpoint it targets each time. On macOS this meant a new "macOS … is
  available" notification every minute. A one-off schedule kept firing the same way instead
  of disabling itself. Deploy schedules had the same fault. After upgrading, re-enable any
  schedule you paused because of this; it re-arms for its next time of day.

## 1.7.2 — 2026-11-28

Server 1.7.2, agent 1.7.2. The fix is in the agent: update the agents to get it. The server
has no changes beyond its version and works with 1.7.x agents.

### Fixed
- **A Windows patch job no longer reports a replaced Defender update as installed.** Defender's
  security intelligence update gets a new version, and title, several times a day, and Windows
  Update offers only the newest. When a job selected by patch lists (or by a vulnerability
  fix) named a version Windows Update had already replaced, the job found it gone and reported
  "Verified: all 1 update(s) are installed" while the newer version was still pending. It now
  fails with both titles and installs nothing in its place, since the patch lists approved the
  older title and may not yet admit the newer one (a minimum age, an exact name); the next
  patch run, which sees the newer title, installs it if the lists permit it. Endpoints no
  patch list restricts were not affected: their jobs install whatever is pending.

## 1.7.1 — 2026-11-28

Server 1.7.1, agent 1.7.1. Both fixes are in the agent: update the agents to get them. The
server has no changes beyond its version and works with 1.7.0 agents.

### Fixed
- **Windows patch jobs install again.** Since agent 1.7.0 every Windows patch job named the
  updates it installs, and Windows PowerShell 5.1 read that list wrongly, so the job matched
  none of them and installed nothing: it reported "no pending updates selected" and then
  failed with "1 of 1 update(s) still pending after the install". The job now reads the list
  the way both Windows PowerShell and PowerShell 7 agree on, a test runs it in Windows
  PowerShell on Windows CI, and when Windows Update no longer offers a selected update the
  output says so instead of "no pending updates selected".
- **Rescan now shows a community-script app update released since the last look.** The
  agent asks GitHub for an app's latest release every 6 hours, so a release could take that
  long to be offered. A rescan (Patches → Rescan now, or a live patches question in
  Interact) now asks again, unless it asked in the last 15 minutes; a lookup GitHub refused
  keeps its one-hour retry, so repeated rescans stay under GitHub's anonymous rate limit.

## 1.7.0 — 2026-11-27

Server 1.7.0, agent 1.7.0. Update the server first, then the agents. The Self Service category
column, Enforce's `u:` rules (Linux Firewall policies), Ansible playbook policies, Windows
driver, feature-update and Hotpatch handling, SaaS Experience measurements, network surveys,
setting the next boot for a reimage, and the Debian-family patching fix below need this agent
release; everything else is server only and works with current agents. No manual migration is
needed: the server adds its new tables and columns on start.

### Added
- **Pick rows in a query result.** Interact results have a checkbox on every row and a
  select-all box in the header that takes the rows the column filters leave shown.
  Shift-click picks a range. The action bar is always there once a result has rows: Drill
  down, Deploy action, Apply patches and the new Save as computer group (a static group of
  the endpoints behind the selection, for `groups.manage`) wait for a selection, and Export
  CSV exports only the selected rows when there are any. Rows a filter hides stay selected,
  and the bar says how many, since an action reaches them too. Filters, sorting and the
  Columns menu now work on every result, not only the first one run on the page.
- **The fleet over MCP, with changes that wait for approval.** The MCP endpoint at
  `/api/mcp` now answers about endpoints and their facts, cached sensor answers,
  vulnerabilities, hardening and compliance, Enforce drift, recent deployments and each
  device's outcome (failed, timed out and no response kept apart), notifications, the Guide
  queue, playbooks and catalog packages. Each tool answers through the console's own route,
  as the caller, so a token sees what that token could see in the console. Three new tools,
  `request_playbook_run`, `request_package_deployment` and `request_patch_deployment`, never
  act: each files an approval request attributed to the token, and somebody else approves it
  under Access → Approvals. A client is offered only the tools its token's permissions allow.
- **MCP-only API tokens.** A token marked MCP only works on `/api/mcp` and nowhere else, so
  an AI client can hold `deploy.manage` to ask for a deployment without being able to run one.
- **Connect an AI client.** Administration → API Tokens shows the MCP endpoint and a
  configuration to copy for VS Code and GitHub Copilot, Claude Code, Claude Desktop,
  ChatGPT and the OpenAI API, and other Streamable HTTP clients. A new Help guide covers it.
- **An assistant in the console, with your own model.** Administration → AI connects
  Anthropic, OpenAI, Azure OpenAI, Google Gemini or any OpenAI-compatible server (Ollama,
  LM Studio, vLLM, OpenRouter), with the API key encrypted by the credential vault and never
  shown again, and a Test connection button. The new Assistant page answers questions with
  the MCP tools, run as the signed-in user, and lists each tool call; what it asks to change
  waits for approval. It is off until an administrator adds a connection and turns it on,
  can be limited to self-hosted connections, and needs the new `ai.use` permission. Every
  tool call is audited. Endpoint data the tools read is sent to the chosen provider, which
  Settings and PRIVACY.md say.
- **Run a playbook on some of its endpoints.** `POST /api/playbooks/{id}/run` takes an
  optional `agent_ids` list that narrows the run to those of the playbook's targets.
- **Remediation gallery.** Playbooks → Remediations offers ten curated fixes for common
  endpoint problems: free disk space, reset the Windows Update components, repair the WMI
  repository (verify and salvage only), flush DNS, restart a named service, clear the print
  spooler, renew the DHCP lease, rebuild the search index, recover an interrupted dpkg, and
  fix time synchronisation. Each has Windows, Linux and macOS versions where they make sense,
  says what it changes on each platform and how risky it is, and shows its script. **Import**
  creates an ordinary action package and a one-step playbook (choose its target group and
  inputs); **Run…** opens the deploy window on the package to choose endpoints or groups.
  Approvals, management rights, the audit trail and outcome tracking are unchanged, and both
  need `deploy.manage`. Importing again creates only what was deleted; a newer gallery
  version in a later release is offered as **Update**. New API routes `GET /api/remediations`
  and `POST /api/remediations/{id}/import`. Server only: the fixes run on agents as action
  packages do today. The server adds a `remediation_imports` table on start.
- **Self Service categories.** **Deploy → Self Service → Categories** keeps the list of
  sections the Self Service window files its catalog under: a name, an optional icon and
  the order. A software package is filed under any number of them in its Catalog settings.
  The window shows a category column beside **All** (chips on a narrow window), with a count
  for each; packages filed nowhere appear under All and **Other**, and search still covers
  every category. Upgrading creates Browsers, Productivity, Communication, Developer tools,
  Utilities and Security once, plus a category for each free-text category packages already
  had, with those packages filed under it; a category you delete is not recreated.
  Server and agent: the window is part of the agent, so endpoints need this agent release to
  show the category column. An older agent keeps filtering by one category per package (the
  first in the list's order).
- **Enforce: a typed Linux Firewall policy.** A fifth policy type, next to Windows
  Firewall, BitLocker, Defender and AppLocker, holds a Linux host firewall: active now and
  enabled at boot, a default inbound policy (drop, or deny with a reset/ICMP error), and the
  inbound services to allow (TCP or UDP, a port or range, optionally from one source address
  or CIDR). It works on firewalld (default zone), ufw and plain nftables (a table of its own,
  `inet mustra`), detected on each endpoint or chosen in the policy. SSH stays allowed unless
  the policy turns that off, with a warning in the editor; replies to outbound connections,
  the agent's own among them, are always allowed, and outbound traffic is never touched. The
  form compiles to ordinary settings shown read-only, so report mode, dry run, the give-up
  counter and the audit trail apply unchanged. A host with none of the three firewalls, or
  one whose configuration cannot be read, reports `unknown` and is never changed.
- Compliance and Enforce rules gain a `u:` form: a command whose first line may answer
  `unknown: <reason>`, which makes the rule unknown instead of failed. **Needs agent
  upgrade:** older agents read `u:` rules — and so Linux Firewall policies — as unknown,
  and change nothing.
- **Create an Enforce setting from a hardening check.** Under Comply → Findings, a check (or one
  endpoint's failure) has **create Enforce setting**. Several checks, such as every failing check of one
  benchmark, can be added at once to a new policy or to an existing one in report mode. The setting's
  test is the check's own rules, copied unchanged and named after the check, and it keeps the benchmark
  and check ID. Rules the endpoint engine cannot read are named in the dialog, with the reason, and kept.
  Where they decide, the setting reports `unknown` and it takes no fix. You write the fix. The benchmark's
  remediation text is offered only as `#` comments, and nothing is generated from it. Making a setting
  from a check that already has one links to it rather than copying it. This needs `deploy.manage`, like
  any Enforce setting. New routes: `POST /api/enforce/from-checks/preview` and
  `POST /api/enforce/from-checks`. Server only.
- A link to `/enforce#<policy id>`, as Enforce notifications already give, opens that policy.
- **Deployment rings for patching and Enforce.** A patch Deploy now or patch schedule can go out
  through a rollout plan: ordered rings, each a computer group or a percentage of the target,
  with a success threshold and a soak time. Each ring is its own deployment. The next ring starts
  only after the last one has reported, met its threshold, soaked, and still meets it. Endpoints
  that never answered count as not succeeded, and a ring in which nobody answered never passes.
  A ring that misses its threshold, or a patch that fails its health check, halts the rollout
  until an operator resumes or aborts it under **Patch → Rollouts**. A report-mode Enforce policy
  can be **promoted in rings** the same way: each pass enforces only on the rings promoted so
  far, and the policy switches to enforce when the last ring passes. Rings only ever narrow the
  deployment's own target. Percentage rings pick the same endpoints each time a plan runs, and
  a ring whose computer group was deleted halts the rollout instead of widening it. Rollouts
  keep their state in the database, so soak times of days survive a server restart. Plans are
  now editable in the console, and the API validates their rings.
- A schedule with a rollout plan skips a firing, with a notification, while its last rollout is
  running or halted or when its plan is gone; it never falls back to patching everything at once.
  A plan used by a patch schedule cannot be deleted.
- **Device replacement.** Deploy → Device Replacement compares an old endpoint's installed
  software with its replacement's and matches what the new one lacks to Software Catalog
  packages by each package's own detection. The preview lists what will be installed (each
  package can be unticked), what is already there, and what has no matching package, with the
  reason. Installs run as ordinary software deployments to the new endpoint only, with the usual
  management rights, action groups, content sets, approval policies, maintenance windows and
  audit; the job page reports each package as installed, failed, timed out or no response.
  `POST /api/device-replacements` starts one with an API token holding `deploy.manage`, naming
  the endpoints by agent ID, hostname or hardware serial; a name that matches more than one
  endpoint is refused. Given a ServiceNow ticket number (INC, RITM, REQ, SCTASK, CHG) or an
  incident's sys_id, the final report is added to the ticket as a work note through the
  ServiceNow integration. Server only; no agent upgrade. The schema adds one table.
- **Enforce: Ansible playbooks as a Linux policy.** A new policy type holds Linux endpoints
  to a playbook you paste in, with optional extra variables. Each pass the endpoint runs
  `ansible-playbook -c local -i localhost, --check` against itself: nothing to change is
  compliant, tasks that would change are drifted and listed per endpoint under
  **what would change** (with diffs if the policy asks for them). In enforce mode a drifted
  endpoint runs the playbook and checks again; report mode, dry run, the give-up counter
  and the audit trail work as for every other policy. A playbook that does not parse or
  fails in check mode, or an endpoint without `ansible-playbook`, reads unknown and is never
  changed. The server refuses playbooks that are not YAML, target hosts other than
  `localhost` or `all`, or import other files. Writing one needs `deploy.manage`. The
  endpoint needs `ansible-core` installed and the new agent: older agents report the policy
  unknown. Server and agent.
- **Triage queue.** Support tickets and alerts, each tied to the endpoint it is about, worked
  in one place (**Tools → Triage**). Items arrive from ServiceNow through
  `POST /api/triage/items` (a business rule or flow calls it with an API token holding
  `alerts.triage`; the guide has the setup), from the Guide with **Send to triage**, or by
  hand; the same ticket sent twice updates one item. The endpoint is matched by agent ID,
  hostname or serial number, and only when those agree on exactly one: anything ambiguous
  waits, with the candidates listed, for an operator to choose. An item's page shows the
  endpoint's current state from data mustra already holds, runs an existing package or
  playbook (one that already targets it) on that endpoint alone through the ordinary Deploy
  and Playbooks checks, and,
  once the fix has worked, asks for it on a computer group or saved query's endpoints as an
  approval request that somebody else decides. Resolving an item from ServiceNow posts a
  work note to the ticket and records whether it arrived. Reading the queue needs
  `fleet.read`; working it needs `alerts.triage`. Server only; the schema is added on
  startup.
- A playbook run with `agent_ids` names, in its answer's `skipped`, each endpoint it left out
  and why: offline, retired, another operating system, or not among the playbook's targets.
  An endpoint not in inventory is refused.
- **Anomalies: each endpoint judged against its own normal** (Performance → Anomalies,
  `/anomalies`). The server learns a two-week baseline per endpoint for CPU, memory and
  system-disk use, running processes, failed services and restarts in 24 hours, from data
  agents already send, and opens an anomaly when a value stays well outside it for two
  hours; it closes an hour after the value settles back. A new endpoint is learning for its
  first 48 hours and is never anomalous meanwhile. The same metric moving the same way on
  several endpoints is one row, ranked by severity times the endpoints showing it, and
  names a deployment, patch run or agent update most of them went through in the day
  before. Each anomaly has its own address (`/anomalies?id=…`), a chart of the value
  against its band, links to the endpoint page and Investigate, and hand-offs to Deploy and
  Patch with the endpoints already chosen. Acknowledging and suppressing (per metric on a
  computer group) take **Triage alerts** and are audited; reading takes `fleet.read` and is
  bounded by management rights and content sets. Server only: no new agent is needed and
  nothing leaves the server. Storage is bounded: five-minute values for a day, hourly
  medians for fifteen days, closed anomalies for 90 days.
- **Windows driver updates, feature updates and hotpatches are told apart.** Windows
  Update's search has always returned driver updates, and sometimes the next Windows
  version, among ordinary updates; they were listed and installed like any patch. The
  agent now reports a driver with its device class, manufacturer, model, driver date and
  version, and a feature update with the version it moves to, and the Patches page marks
  both. **Neither is installed any more unless a patch list opts in**: a patch list's
  *Include Windows driver updates* admits the drivers its rules match, and its *Feature
  update target version* admits the upgrade to exactly that version. *Hold Windows at
  version*, on any list, blocks every feature update past it. A feature-update job gets
  four hours and restarts through the run's usual restart choice and watch.
- **Hotpatch.** A new Windows-only *Hotpatch* sensor reports whether an endpoint is
  enrolled for hotpatch updates and, if it is not eligible, why (edition, build,
  virtualization-based security, CHPE on Arm64). Pending hotpatches are marked, and a run
  whose installed updates were all hotpatches no longer restarts the endpoint, even with
  *always restart*. The Patches page has a Hotpatch column and filter, and groups can
  target `hotpatch.enrolled`, `hotpatch.eligible` and `hotpatch.vbs`. Endpoints need the
  new agent for drivers, feature updates and Hotpatch: older agents keep listing drivers and
  feature updates as ordinary patches and installing them as before, and an older server
  keeps sending runs that the new agent will not use to install a driver or a Windows
  upgrade. No database migration (the opt-ins live in each list's rules).
- **SaaS Experience: how web apps perform in people's browsers.** A new page scores each app
  in an app library (Microsoft 365, Teams, Google Workspace, Salesforce, Slack, Zoom, Jira and
  Confluence, GitHub, ServiceNow and Workday to start with, all editable) from 0 to 100 by time
  to first byte, load time, error rate and script errors, ranks them worst first, and drills
  into each app's trend and endpoints. The numbers come from a new Manifest V3 extension for
  Chrome, Edge and Chromium (`extension/saas-monitor`) that measures only the library's domains,
  never incognito windows, and sends only per-app five-minute aggregates: never a page's address,
  title or content. It reaches mustra through the agent, which now acts as the extension's native
  messaging host and publishes the aggregates as the new `saas_experience` sensor. Off until
  turned on under SaaS Experience → Setup, which also takes the extension package
  (`go run ./cmd/saas-extension-pack`, with a key you keep), serves it with an update manifest,
  and shows force-install policies for Windows, Linux and macOS. Data is kept 30 days by default.
  Needs the new server and the new agent on each endpoint to be measured; older agents are not
  affected and report nothing.
- **Apple MDM: mustra as your Macs' own MDM server** (#96, first slice: macOS). Off until an
  administrator sets it up under **Apple MDM → Setup**: upload an APNs MDM push certificate
  (mustra makes the certificate request; an MDM vendor has to sign it, see Help → Apple MDM),
  create the MDM CA, and turn it on. Macs enroll by opening an enrollment link (limited in uses
  and time) and approving the profile; each gets its own identity certificate and signs every
  message (`Mdm-Signature`), so the server can sit behind a TLS-terminating proxy. Commands:
  device information, security information, installed applications and profiles, install and
  remove a profile from a new profile library, restart, and lock or erase, which always wait for
  a second person's approval (erase also asks for the Mac's serial number, one Mac at a time,
  and the PIN is readable only with `enforce.recovery_keys`). Commands are queued per Mac and
  the Mac is woken through APNs; what it reports appears on its page and on the linked
  endpoint's page when it runs the mustra agent too. Every command, enrollment and PIN read is
  audited. Approval policies and action groups can name the new **mdm** module. The push
  certificate's expiry is announced like other expiring certificates. Server only: no agent
  update is needed, and Fleet and Intune keep working as before. The database gains the
  `mdm_*` tables on first start.
- **Network surveys in Discover.** An operator can now ask chosen endpoints to identify the devices
  on the subnets they sit on, with read-only probes: SNMP v2c/v3 (system group, interfaces,
  Printer-MIB toner levels), IPP printer attributes, Modbus TCP device identification (function
  43/14 only), BACnet Who-Is, EtherNet/IP List Identity and, from Linux endpoints, Profinet DCP
  Identify. Nothing is written to any device. Surveys are off until created and enabled, need
  `deploy.manage`, pass the deploy action group and approval policies, and are bounded per survey:
  subnets the endpoint is directly attached to (unless explicitly allowed), at most a /22 each,
  1–200 probes per second, 1–32 hosts at once, a per-probe timeout and a time budget. SNMP secrets
  are stored with the credential vault and never returned by the API. Discover gains a device type
  (printer, switch, PLC, building controller…) with a filter, model, firmware, serial, supplies and
  interfaces per device, and a per-run status list. Server and agent: endpoints need this agent to
  run surveys; an older agent's run is reported as "agent too old". The new tables are created on
  server start.
- **OS provisioning: network boot and reimaging** (Provisioning, off until an
  administrator turns it on). An image catalog of Ubuntu (autoinstall), Debian
  (preseed) and Windows (WinPE with wimboot, Setup from your share) installers,
  each with boot files by URL or upload and an answer template. Machines are MAC
  addresses with an image, variables and a one-shot **install next boot**; the
  server answers iPXE with a per-machine script, and any machine nobody armed is
  sent to its own disk. Answer files are rendered per machine, fetched once with an
  expiring per-install token, and carry a single-use enrollment token so the new
  system enrolls its agent at first boot. **Installs** shows each boot, the
  installer's reports and the enrollment. The boot endpoints can listen on their own
  address (`MUSTRA_BOOT_HTTP_ADDR`), be limited to source networks, and are rate
  limited. mustra runs no DHCP or TFTP server: the deployment guide shows how to
  chainload iPXE, with a proxy-DHCP example.
- **Reimage an endpoint** (`POST /api/agents/{id}/reimage`): one endpoint, its
  hostname typed to confirm, always waiting for a second person's approval (a
  `provisioning` approval policy, or a built-in one), audited. The agent sets the
  next boot to the network once (`efibootmgr` on Linux, `bcdedit` on Windows, UEFI
  only) and restarts; otherwise the answer says to pick network boot at the console.
  Setting the next boot needs the new agent; with an older one the machine is armed
  and the network boot is chosen by hand. The server needs the upgrade; the schema
  adds three tables on start.

### Changed
- An approval request records the person behind it and, when a token asked, the token. The
  requester cannot approve it through any of their tokens either, and approving a token's
  request replays it as that token, only while the token is live.
- An Enforce fix made only of blank and `#` comment lines is treated as no fix: it is not sent to
  the endpoint, and an enforcing policy needs a real command. Before, it ran as a no-op, failed the
  re-check, and counted towards giving up.
- `GET /api/compliance/results` counts checks per benchmark and check, and names the benchmark
  (`policy_id`) on each.

### Fixed
- A token made by another token, for a creator who is not an administrator, could act with
  permissions its parent token had lost. The parent's limit now holds.
- **Debian/Raspberry Pi patching handles library renames (agent).** When an update moves a
  library to a new package name (Raspberry Pi OS's `libcamera0.7` → `libcamera0.8`, or
  Debian's `t64` renames), the packages that use it were kept back and every patch run
  failed with "Packages need to be removed but remove is disabled". The agent now allows a
  removal only when a dry run shows each removed library replaced by a newer version of
  itself in the same install; any other removal is still refused. Needs the new agent.

## 1.6.2 — 2026-11-19

Server 1.6.2, agent 1.6.2. Update the server and agents: both carry the Go security fix,
and agents need 1.6.2 for the patch-run health checks below.

### Security
- Built with Go 1.27.4, which fixes GO-2026-6859 (a race in `net/http`'s
  `MaxBytesReader` could crash an HTTP/1 server). mustra reached it through the
  console's HTTP server and the agent's local Self Service server. Server and agent.
- `golang.org/x/crypto` is updated to v0.59.0, which addresses GO-2026-5932 in its
  deprecated `openpgp` package. mustra does not call that package; the update clears
  the advisory from scans.

### Fixed
- **A patch run no longer reports success when it broke the endpoint.** "Verified: all N
  update(s) are installed" only proved the packages were there. A patch job now notes the
  services that are running and enabled, the ones already failed, and the running kernel
  before it starts. It checks the services again afterwards, for up to two minutes, so a
  service still restarting is not misread and one that crash-loops into `failed` is caught.
  A service that ran before and does not now (an app update whose new binary needs a newer
  glibc, say) marks the job **degraded**, names the service, and cancels the job's restart.
  Services that were already failed do not count. Service checks run on Linux with systemd.
- **A patch job that restarts its endpoint is watched until the endpoint has stayed up.**
  The endpoint must check in again within 10 minutes of the restart and stay up for 10
  minutes after boot; meanwhile the job reads **verifying**. The server owns this check,
  because an endpoint hung by a bad kernel cannot report its own failure. An endpoint that
  never comes back, goes quiet inside the window, or keeps sending heartbeats without
  completing its own health check fails the job. The failure names the kernel update it
  installed and the kernel it booted. A failure raises a critical notification linked to
  the endpoint's activity. Endpoints in the same run still waiting for their maintenance
  window are held back (cancelled, with the reason) rather than given the same updates.
  Server and agent: an older agent's restart is judged on its check-ins alone, and an
  older server ignores the new reports.

## 1.6.1 — 2026-11-13

Server 1.6.1, agent 1.6.0. Server only; agents need no update.

### Fixed
- **The Software Catalog shows where a published package is already installed.** It
  used to count every endpoint on a supported platform as "install eligible", because
  only the agent ran the package's detection. When detection is an application check or
  the installed-apps sensor without parameters, the server now answers it from each
  endpoint's last app inventory, with the same matching the agent uses, so those
  endpoints show Installed (or Update eligible when the revision names a newer
  version). Other detections still show eligible and are decided on the endpoint.
  Deployments are unchanged: the agent still checks before it acts.

## 1.6.0 — 2026-11-12

Server 1.6.0, agent 1.6.0. Update agents to get the community-script app updates and the
Alpine pin explanation; the Vulnerabilities tiles need only the server.

### Added
- **Updates for apps installed by the Proxmox community scripts.** On an LXC set up with
  the community scripts, the app itself (Seerr, BentoPDF, BookStack, Immich, …) is listed
  beside the OS updates when it is behind its latest GitHub release, or behind the version
  the script pins after its maintainers test it. Applying it runs the container's own
  `update` command unattended, after the OS updates, and reports the script's own reason
  when it declines (an under-provisioned container, for one). An app is offered only when its
  script is in the repository the container updates from, so one installed from the
  development repository is not offered an update its `update` command cannot find. A script
  that moves an app a step at a time (Paperless-ngx to the last 2.x, then 3.x) is run again
  while each run moves the app forward, up to three runs. Patch lists and block lists
  apply as to any update: block `community-script:*` to hold every app back.
  Inventory-and-patching mode lists them but never runs the scripts. Needs agents on 1.6.0.
- **The tiles on the Vulnerabilities pages open what they count.** On Exploitability,
  pressing a tile narrows the table to the known-exploited vulnerabilities, the ones used
  in ransomware, or those on EPSS alone; "Endpoints carrying one" lists those endpoints
  with their CVEs and a link to each. On Levels a tile shows the endpoints at that level,
  and on Vulnerabilities a severity tile fills the search box. Press the tile again, or
  "Show all", to go back. Server only.
- **A patch job on Alpine says when a pinned package is why updates were left over.** A
  version pin in `/etc/apk/world` holds its package and every package built from the same
  source, and `apk upgrade` skips them without saying so. The job still fails, and now names
  the pinned line and what to change it to. Needs agents on 1.6.0.

## 1.5.0 — 2026-11-11

Server 1.5.0, agent 1.5.0. Update agents: they do much less at idle (two fixes below) and
download a third smaller. Upgraded servers read GitHub's API only when an MCP tool asks for
release notes. Backups carry the deployment's configuration only when you set an age key.

### Fixed
- **Release candidates follow each other.** An endpoint on one numbered release
  candidate (1.5.0-rc.2) is offered the next (1.5.0-rc.3); before, two pre-releases of the
  same version were never ranked, so only the final release could move it. Other
  pre-release names are still not ranked, so nothing is ever moved backwards.
- **The agent does less at idle, and downloads are a third smaller.** On Linux the
  network part of the recorder read the link behind every open file of every process
  every 5 seconds, to name the process behind each connection; it now reads the socket
  tables and looks a process up only for a connection it has not seen before. The logon
  watcher stopped allocating a fresh megabyte every 5 seconds. Together that is about a
  quarter of the idle CPU of 1.5.0-rc.2. Agent binaries drop their symbol table (17 MB to
  12 MB); stack traces keep their function names. Found by profiling an idle agent (#50).
- **The agent no longer works at idle.** Two watchers recorded an empty history window
  every 5 seconds, and each save re-read and decoded the whole day of history to prune it:
  3-15% of a core and about 2-3 MB a minute of writes on a host doing nothing. Quiet
  windows are now recorded once a minute, a deployment check asks for an up-to-date one
  when it needs it, and pruning reads only keys, stops at the first entry it keeps no
  more, and runs at most once a minute. Needs an agent update. Reported with a full
  analysis by @ali3nz (#44).
- **A restore is in the audit log again.** Restoring a backup terminates every database
  connection, so the restore's own audit row went to a dead connection and was lost, and
  the "restore requested" row was in the database the restore replaced. Audit writes now
  retry on a fresh connection, and the completed restore's row says when it was requested.
- **Two managed certificates with the same name on one host no longer collide in
  `/metrics`.** `mustra_managed_certificate_expiry_timestamp_seconds` now carries the
  certificate's `id`, so each is its own series; before, Prometheus rejected the duplicate
  on every scrape. Rules and dashboards that match on `name` and `host` keep working.

### Added
- **Backups can carry the deployment's configuration, encrypted.** Set
  `MUSTRA_BACKUP_CONFIG_RECIPIENT` in `deploy/.env` to an [age](https://age-encryption.org)
  public key and every backup includes `deploy/.env`, `version.env`, the NATS
  certificates and the Cloudflare Tunnel credentials, encrypted to it: what a restore
  needs and the database does not hold. The server never has the private key, so a
  stolen backup does not give them away. The snapshot is taken by the root one-shot
  service when the stack starts, which now mounts `deploy/` read-only.
- **Pending OS updates over MCP.** A third read-only tool, `list_pending_updates`, returns
  each endpoint's pending operating system and package updates, with whether its last
  check worked, so an agent sees containers and OS packages in one place. An endpoint
  whose check failed says so rather than appearing to have nothing pending.
- **Upgrade without opening the secrets file.** The release to pull is now in
  `deploy/version.env`, apart from the keys and credentials in `deploy/.env`; `init.sh`
  creates it, keeping a tag already pinned in `.env`. The README now describes
  upgrading with published images, not only building from source.
- **`compose.yaml` at the repository root.** It includes `deploy/docker-compose.yml`
  under the same project name, so `docker compose` works from the root and tools that
  look for a compose file there find mustra. It is the same stack, not a second one.
- **Network subnets from `.env`.** `MUSTRA_NETWORK_SUBNET` and `MUSTRA_TOOLS_SUBNET` set
  the compose networks' subnets on hosts that have used up Docker's default address
  pools, instead of a hand-written override. Unset, Docker chooses, as before.
- **Send systemd unit state for failed units only.** A telemetry option under
  Administration → Telemetry keeps `node_systemd_unit_state{state="failed"}` and drops the
  other four states, one series per unit instead of five. On a Linux host it is usually the
  largest family, so Prometheus stores far less. Off by default, which keeps
  node_exporter's output.

## 1.4.0 — 2026-11-07

Server 1.4.0, agent 1.4.0. Update agents for release notes on the Containers page,
Arch Linux updates, and the new FreeBSD agent. Upgraded servers read GitHub's API
when the MCP tool asks for a container's release notes.

### Added
- **See what changed before you update a container.** When an image names its GitHub
  repository (the `org.opencontainers.image.source` label most projects set), the
  Containers page links to its release notes. The MCP endpoint has a second read-only
  tool, `list_container_changes`, that returns the notes between the running version and
  the newer one, so an agent can read them before updating. Needs agents on 1.4.0 to
  report the label.
- **Compose file paths on the Containers page.** Each container's compose file is shown
  under its Compose project, rather than only on hover.
- **Pending updates on Arch Linux.** The agent reads pacman, so Arch and its
  derivatives report pending updates and installed packages instead of "no supported
  package manager". Arch supports only full upgrades, so a patch run there must include
  every pending update; one that leaves some out is refused and says which. Needs agents
  on 1.4.0.
- **FreeBSD agent, for OPNsense and TrueNAS CORE.** amd64 agent builds for FreeBSD,
  with an install command on **Client Management → Manual Install** and SSH push. It
  installs as an rc.d service under `daemon(8)`, and reports inventory, services,
  packages and pending package updates (`pkg`), which it can apply on plain FreeBSD.
  OPNsense and TrueNAS update from their own updaters: the agent lists OPNsense's
  packages but refuses to upgrade them, and on TrueNAS CORE the patch check says where
  updates come from. Custom sensors and containers are not supported on FreeBSD. Tested
  on FreeBSD 14.5 and OPNsense 26.7.

## 1.3.0 — 2026-11-06

Server 1.3.0, agent 1.3.0. Update agents to report containers: upgraded agents on
hosts with containers contact the registries their images came from (see below).
Removes `init.sh --insecure-http`. Install commands copied before the upgrade stop
working: create a new enrollment token.

### Added
- **See which containers have image updates.** The new **Containers** page lists the
  Docker and Podman containers on your Linux endpoints (and Macs with Docker's default
  socket) with which images have an update: the tag has moved, or a newer version tag
  exists, such as `16.5` or `17.1` for `postgres:16.4`. It reports only; nothing is
  pulled or restarted. Images that cannot be checked say why and never count as up to
  date. Also available from `GET /api/containers`, Interact and computer groups. Needs
  an agent upgrade. Upgraded agents on hosts with containers contact the registries
  their images came from, anonymously, about every six hours; start the agent with
  `--no-container-update-checks` to stop that.
- **Ask mustra from an AI agent.** The server now has a read-only MCP endpoint at
  `/api/mcp`, so an agent can ask which containers have updates outstanding and act
  with its own tools. Sign in with an API token that has **See the fleet**.
- **Know when a hunt or sensitive-data scan finishes.** Integrations can opt in to
  completed IOC hunts and sensitive-data scans, alongside the other actions. A hunt
  you start always announces; the one that runs every 15 minutes does only when it
  finds something. The terms of a quick search aren't included.
- **Inventory-and-patching mode from Network Scan & Push and the Home Assistant
  add-on.** Push has a tick box. The add-on takes a verified install command, and
  then runs only that installer, by hash.

### Fixed
- Code scanning findings: an audit line sent to syslog stays valid JSON if its detail
  can't be encoded, an out-of-range user or group ID is refused rather than wrapped
  when a deployment switches user, and a crafted query or page link can't hang or
  misdirect a console page.

### Changed
- **The add-on is checked before it's installed.** The installer now holds the add-on's
  files to a hash like everything else it downloads.

### Removed
- **`init.sh --insecure-http`.** Sign-ins and enrollment tokens would cross the network
  in the clear. Put HTTPS in front with `--public-hostname`, or use an SSH tunnel.
  Existing installs keep working, and the settings in `.env` are unchanged.

## 1.2.3 — 2026-11-05

Server 1.2.3, agent 1.2.3. Update agents to get the corrected macOS update message.
Install commands copied before the upgrade stop working: create a new enrollment
token.

### Fixed
- A Mac whose macOS update couldn't be downloaded is no longer told it's "ready to
  install". macOS can refuse the download without a password, and the patch job and
  the notification now say the update is available and that Software Update fetches it.

### Documentation
- The install guide says how much of a compliance benchmark reads `unknown` in
  inventory-and-patching mode: most of CIS macOS 26, and about a tenth of CIS Windows
  Server 2025.

## 1.2.2 — 2026-11-04

Security patch; server 1.2.2, agent 1.2.2. The fix is in the agent: update agents to
correct their compliance results. Update restricted agents by running the installer
on the machine. Install commands copied before the upgrade stop working: create a
new enrollment token.

### Security
- **A compliance check no longer passes on rules it didn't evaluate.** A check that
  mixed a rule the agent couldn't evaluate with others was judged on the others
  alone, so one that really failed could report `pass`. Endpoints in
  inventory-and-patching mode were the most affected, because they skip every
  command rule. Such a check now reads `unknown`, unless the other rules settle it.
  Some results will change after the update.

### Fixed
- Self Service on a restricted endpoint no longer offers installs or agent updates
  it would refuse. It says apps can't be installed there and to ask IT.

## 1.2.1 — 2026-11-04

Security patch; server 1.2.1, agent 1.2.1. Upgrade the server if any endpoint runs
in inventory-and-patching mode, and update those agents by running the installer
on the machine. Install commands copied before the upgrade stop working: create a
new enrollment token.

### Security
- **Jobs sent to a restricted endpoint no longer wait to run.** Inventory-and-patching
  mode refused them, but a managed deployment stayed open and ran as soon as
  somebody removed the mode, however old it was. Nothing ran while the mode was on.
  A refusal now ends the deployment, and the agent drops any it had stored.
- **A refused shell command no longer reads as a success.** The transcript and audit
  log recorded it with exit code 0 and no output. They now record the refusal, with
  exit code -1. This applies to any command an agent answers with an error.

### Fixed
- A deployment to a restricted endpoint shows as failed, with the reason, instead
  of running forever while the server retried it every 5 seconds.
- Self Service on a restricted endpoint says it can't install, instead of "Deployment
  queued", and no longer records a run.
- A restricted agent no longer logs a warning a minute about deployment settings.
- The macOS installer no longer says Full Disk Access is missing when it can't tell.
  It was checking its own access rather than the agent's.

## 1.2.0 — 2026-11-04

Server 1.2.0; agent 1.2.0. Inventory-and-patching mode needs the new agent, so
push it from **Deploy Agents**. Nothing changes for existing endpoints unless you
ask for it. Install commands copied before the upgrade stop working, and say so:
create a new enrollment token.

### Added
- **Inventory-and-patching mode.** Tick **Inventory and patching only** when
  creating an enrollment token, and those endpoints refuse code from the server:
  Direct Connect, deployments, custom sensors, Enforce, agent updates and anything
  added later. They still report inventory, vulnerabilities and compliance (a
  rule that would run a command reads `unknown`), and take the updates their
  package manager offers from the repositories configured on the machine. It is a file on the endpoint, so a compromised server
  can't turn it off and can't run code there. Update those agents by running the
  installer on the machine.
- **Install commands verify what they run.** A command from the console now checks
  the installer's hash before running it, and the installer checks everything it
  downloads against hashes it carries, including the CA agents trust. A tampered
  download stops the install before anything changes. A command stops working
  when the server changes, such as after an upgrade: create a new token. Commands
  for automation that stores them are still offered, and trust the connection.

## 1.1.1 — 2026-11-04

Server 1.1.1; agent 1.0.0, unchanged: there is nothing to push to endpoints.

### Added
- **More completed-action events.** Compliance scans, Enforce runs and manual
  backups can now be announced too. A compliance scan counts as failed only when
  an endpoint did not answer, and drift in report mode is not an Enforce failure.

### Fixed
- A deployment or patch run that ended without a result coming in (timed out,
  expired while held for a maintenance window, or finished through an MDM) was
  not announced to integrations taking completed actions. Finished runs are now
  checked every minute. Runs already finished when upgrading are not announced.
- An endpoint a patch run could not start on, because it was already patching or
  had no affected package, is now recorded on the run as failed with the reason.
  It used to be left out, so the run's counts did not add up.

## 1.1.0 — 2026-11-04

Server 1.1.0; agent 1.0.0, unchanged: there is nothing to push to endpoints.
Upgrading adds what it needs on startup, and sends no email until you set up an
SMTP account and an integration or report that uses it.

### Added
- **Email.** Administration → Email holds an SMTP account, with a test send.
  Certificates are always verified, a password only travels over TLS, and a
  server on an internal address needs the internal destinations allowlist.
- **Reports can be emailed.** The Email destination sends the full report,
  with the text digest as the plain-text part.
- **Email integrations.** Anything an integration can take can now go to
  email, including certificate and credential expiry, which the guide already
  promised.
- **New-vulnerability alerts.** Integrations can take a new **vulnerability**
  event. After each scan, findings not yet announced arrive as one digest per
  severity level, and the integration's minimum severity chooses between
  everything and only the big ones: `error` is critical findings and anything
  in CISA's KEV catalogue. Threat briefings' actively exploited findings are
  sent too. The first scan after upgrading only takes stock, so nothing is sent
  for findings you already have. Each finding is announced once per endpoint,
  and again only if it becomes more severe.
- **Customizable emails.** Every email's subject, text and HTML can be rewritten
  under Administration → Email, with variables, conditions, functions and shared
  macros, a preview, and a test send. A report or Email integration can have its
  own. HTML values are escaped. A template that fails when sending costs its
  wording, not the email: the default goes out, with a note saying why.
- **Completed-action events.** Integrations can opt in to hear when deployments,
  patch runs, playbooks, nightly backups, certificate renewals, vulnerability
  scans or reports finish, each chosen separately. Off by default. A minimum
  severity of `warning` keeps it to the ones that failed.
- The Vulnerabilities source of reports, dashboards and Connect exports has
  `kev`, `ransomware` and `epss` columns, and lists the worst first. A report's
  default table for it now shows host, vulnerability, package, severity, KEV
  and EPSS.

### Fixed
- The Vulnerabilities source of reports, dashboards and Connect exports
  included findings the distribution says need no action, so its counts were
  higher than the Vulnerabilities page's. They are now left out, as the source
  always claimed. A finding with no rating now reads `unknown` instead of blank.

## 1.0.0 — 2026-11-02

The first public release. Server 1.0.0; agent 1.0.0. Upgrading from
0.105.x: the schema migrates on startup (read permissions, below), and the
agent fixes need the 1.0.0 agent pushed from **Deploy Agents**.

### Changed
- **Seeing the fleet needs a role.** Until now every signed-in account
  could read everything (endpoints, process command lines, logons, the
  network map, the audit log) and ask endpoints questions, whether or not
  it held a role. Reading is now the **See the fleet** permission
  (`fleet.read`) and the audit log is **Read the audit log**
  (`audit.read`); the built-in **user** role holds both. An account with
  neither sees only its own preferences, two-step sign-in and Help, and a
  page telling it to ask for a role. **On upgrade nobody loses access:**
  every existing role and API token is given both permissions, and every
  account that had no role is given the built-in **user** role, once. New
  API tokens need `fleet.read` ticked to read anything.
- A page you may not open now says which permission it needs, inside the
  console, instead of a line of plain text.

### Security
- **Dependency security updates.** go-jose 4.1.6, used when signing in
  with OIDC, caps the RSA key size it accepts in an identity provider's
  key set, so a hostile or compromised provider can no longer stall the
  server with an oversized key (GHSA-mgcc-cww5-fp2q). The script editor's
  Bash language engine now uses zod 4.6.6 and minimatch 11.0.4, which fix
  memory exhaustion and pattern-amplification denial-of-service issues.
- **An approved request runs only with the authority its requester still
  has.** A request parked for approval used to run when approved even if,
  while it waited, the requester's account had been disabled or had lost
  the permission the action needs (for example `deploy.manage` for an
  agent update, a playbook run or a deployment). The approver needs only
  `approvals.decide`, so the action could run when nobody involved held
  the permission. It now fails with the reason recorded on the request.
  Server.
- **An agent cut off from the server is no longer rolled back.** The
  recovery job's heartbeat started only once the agent reached the server,
  so an agent that was running but could not reach NATS looked dead. In
  the first ten minutes after an update, a restart followed by an outage
  of 15 minutes or more, or by someone blocking its traffic, put back the
  previous build without any downgrade authorization. The agent now writes
  the heartbeat from start-up. A build that keeps crashing is still
  restored. Agent.
- **Home Assistant: the add-on installs only signed updates.** The agent
  add-on used to reinstall the agent from the server's `install.sh` every
  time it started, checking the binary only against a checksum from the
  same server. So whatever answered at the add-on's `server_url`, not the
  update signing key, decided what ran there. The agent now downloads an
  update and verifies it against the signed manifest, as on every other
  platform. The add-on installs that verified build when the agent
  restarts, and puts the previous one back if the new build fails within
  two minutes. `install.sh` runs only for a first install, or once after
  the add-on itself is installed, updated or rebuilt. **To get this,
  update the add-on** (version 1.1.0): run the console's install command
  again in the Home Assistant SSH add-on. Agent and add-on.
- Built with Go 1.27.3, which fixes GO-2026-6809 (certificate verification
  could accept compromised intermediate certificates). mustra reached it
  when verifying a directory (LDAP) server's certificate. Server and agent.

### Fixed
- **First run.** After creating the first administrator, sign-in says the
  account was created and fills in its name; a server with no identity
  provider shows the local sign-in form instead of a greyed-out SSO button;
  Home on a server with no endpoints says how to add the first one; and a
  stack built with `init.sh` reports its version instead of "dev".
- Deploying a package with no published version says to publish its draft,
  instead of "no endpoint is eligible".
- The package editor can again let endpoints outside a package's groups
  **request** it from Self Service.
- Readable red badges and buttons in both themes (Threat Briefings,
  Certificate Manager), and readable active filters in the dark theme.
- **winget on Windows Server.** Library packages and package commands that
  use winget failed to start as SYSTEM on Windows Server (exit
  `0xC0000135`): its framework libraries are now found from its own
  manifest. Needs agent 1.0.0 for package commands; library
  packages are fixed by the server.
- Compliance and Enforce `p:` rules match a Windows process with or
  without `.exe` (`p:lsass` finds `lsass.exe`). Needs agent
  1.0.0.
- Go custom sensors build again after the Go 1.27.3 update.
- A server built from source between releases (versions like
  `0.105.1-24-gc9cd30b`) offers its agents an update when it carries a
  newer build, and the agent accepts it, instead of both calling it
  current or a downgrade. The agent side needs agent 1.0.0.
- Home's Patch Status and Risk cards fill their row.
- Windows **Installed Apps** shows the agent's running version after a
  self-update, instead of the version first installed. Needs agent 1.0.0.
- Software sections show current data when you switch to them: a package,
  deployment or maintenance window added since the page opened appears
  without reloading.
- Vulnerabilities from Debian's advisories have a summary (the first
  sentence of the advisory) instead of an empty Summary column; existing
  ones fill in at the next scan.
- Client Management lists endpoints that need re-enrollment only when there
  are some.

### Added
- **Terms of Use and Privacy notice** ([TERMS.md](https://github.com/mustra-dev/mustra/blob/main/TERMS.md),
  [PRIVACY.md](https://github.com/mustra-dev/mustra/blob/main/PRIVACY.md)). First-run setup asks the person creating the
  first administrator to accept the Terms of Use, and the audit log records
  it; Administration → About links the license, terms and privacy notice.
- **Help.** Step-by-step guides for every part of the console, built into
  the server: the **?** at the foot of the left rail, or **Guide** in a
  page's header for the guide to that page.

## 0.105.1 — 2026-10-31

Server 0.105.1; agent 0.64.1. No schema change. The PowerShell exit-code
fix needs agent 0.64.1; the uninstaller change reaches endpoints with the
next install script served by this server.

### Fixed
- **PowerShell sensors and checks keep their exit code**. A
  PowerShell custom sensor or deploy check script ending in `exit N` was
  reported as exiting 1, so a check meaning "error" (2) read as "false" (1)
  and could choose an else branch. Found by the new Windows CI job, which
  runs the agent's tests on a real Windows runner.
- **Quiet Windows uninstall.** The uninstaller no longer prints a red
  PowerShell error when the tray helper is not running. New installs pick
  this up.

## 0.105.0 — 2026-10-31

Server 0.105.0; agent 0.64.0. The schema adds columns to `users` and two
tables (`user_recovery_codes`, `login_challenges`) on startup. Two changes
need agent 0.64.0: the Self Service window's stricter policy and recovery
after a failed update; everything else is the server. **Before upgrading:**
an agent that never enrolled (Settings → Agent identity shows how many) can
no longer connect and must be reinstalled with an enrollment token; sessions
now end after 12 hours, or 1 hour idle; and CIS policies must be imported
again for the new Controls report to map them.

### Added
- **Two-step sign-in for local accounts**. After the password,
  sign-in asks for a code from an authenticator app (TOTP) or a single-use
  recovery code. Set it up under Preferences; administrators can require it
  for every local account (Administration → Break-glass account), which
  makes each one set it up at its next sign-in, and can reset a lost
  authenticator from the Users list. A code is accepted once, five wrong
  codes send you back to the password, and every enrollment, reset and use
  of a recovery code is in the audit log. Needs the credential encryption
  key (`MUSTRA_CREDENTIAL_ENCRYPTION_KEY`). SSO accounts keep using their
  identity provider's MFA.
- **Compliance by control: NIST SP 800-53, 800-171 and more**.
  Comply → Controls shows, for a framework, which controls the benchmark
  results give evidence for and where they fail, grouped by family in
  catalogue order, each opening to its checks and the endpoints that fail
  them; Export CSV writes the same for an assessor. The mappings come from
  the benchmark itself (the `compliance:` block of CIS content), which now
  covers NIST SP 800-53 and 800-171, CMMC, FedRAMP, HIPAA, ISO 27001,
  GDPR, NIS2, PCI DSS and SOC 2; the built-in Linux baseline is mapped to
  both NIST catalogues. **Import your CIS policies again** to pick up
  their mappings: policies imported earlier carry none, and the page lists
  them. Server only.
- **Agents recover from an update that took them down**. Each
  agent keeps a last-known-good copy of itself once a build has run for ten
  minutes, and registers a recovery job with the OS (systemd timer, cron,
  launchd or a scheduled task). If the agent stops running for fifteen
  minutes, the job restarts it, and if the installed build is not the
  known-good one, restores that build first. A service an administrator
  disabled is left alone; uninstalling removes the job. **Agent release**:
  endpoints get it with the agent update, after which their first ten
  healthy minutes set it up. Windows endpoints under Defender's ransomware
  ASR rule need `mustra-agent.lkg.exe` in the same exclusion as the updater.
- **Package library**. Software Packages → **Add from library**
  lists 18 widely used applications (browsers, 7-Zip, VS Code, Git,
  PowerShell 7, KeePassXC, Wireshark, PuTTY, Slack, Zoom, Acrobat Reader,
  Python, Node.js LTS and more), each installed through the platform's own
  package manager (winget on Windows, Homebrew on macOS, apt on Debian and
  Ubuntu) so endpoints always get the vendor's current release. Adding one
  creates an unpublished draft with detection, validation and an
  applicability check already written: test it on one endpoint, then
  publish. Nothing from the library deploys by itself. Server only.

### Changed
- **Choose a package's platforms**. New software and action
  packages no longer start with a Windows platform already added. The
  Platforms section offers Windows, macOS and Linux as toggles: turn on
  one or more, and turning one off removes it (asking first if it already
  has commands). The tab strip for switching between variants appears
  only when there is more than one, and each variant offers "Add another
  … variant" for, say, a second Linux distribution. Server only.
- **Shorter sessions by default**. A console session now lasts at
  most 12 hours (was 7 days) and ends after 1 hour with no request (was 12
  hours), per NIST SP 800-63B AAL2. Everyone is asked to sign in again
  sooner; set `MUSTRA_SESSION_MAX_AGE` and `MUSTRA_SESSION_IDLE_TIMEOUT` to
  keep the old limits.
- **Content sets restrict sensors**. A role whose content sets list
  sensors may now query, filter on, build groups from, live-query and view
  only those sensors; anything else is refused naming the sensor. Sets that
  list no sensors leave sensors open as before, so existing roles are
  unaffected until someone lists sensors. Custom sensors can now be picked
  in a content set. Hostname, OS, IP and the other identity fields are
  always readable. Server only.
- **The console feels more physical**. Buttons press
  in the moment they are pressed; Save in the package editor and in
  Preferences turns into a spinner and then a drawn check where you
  clicked; ten reversible deletes (maintenance windows, deployment
  templates, schedules, package files, compliance exceptions, dashboard
  alerts, integrity labels, end-user messages, Connect exports, playbook
  triggers) happen at once with **Undo** (or Ctrl/Cmd+Z) for 8 seconds
  instead of asking "Are you sure?"; live numbers on Home and the module
  stat tiles roll to their new value and are marked once; "loading…" lines
  became skeleton rows that keep the table still; switching light/dark
  cross-fades; drawer scrims fade with their drawer; headings tighten by
  size and the "MUSTRA" label above page titles is gone. Everything keeps
  its content and drops its motion under reduced motion. Deletes that take
  data or access with them still ask first. Server only.

### Security
- **Self Service refuses inline styles**. The Self Service window
  and the console's preview of it no longer allow `style-src
  'unsafe-inline'`: the page's own style elements carry the response's
  nonce and style attributes are refused, so injected markup cannot
  restyle the window (for example to disguise a button). Branding and
  custom CSS work as before. The preview changes with the server; each
  endpoint's window changes when its agent is upgraded.
- **The legacy shared agent credential is retired**. With agent
  identity enforced (the auth callout configured, the default since 0.80),
  the server refuses the password all agents once shared, and refuses
  trading it for a credential, whatever Settings said; the switch that
  re-opened it is gone. Nothing changes for enrolled agents. An agent that
  never enrolled can no longer connect and has to be reinstalled with an
  enrollment token: Settings → Agent identity says how many there are. An
  install still on a pre-0.80 fleet must finish migrating on 0.104.x
  first (deploy/README.md). `MUSTRA_NATS_AGENT_PASSWORD` is now unused and
  can be removed from `.env`. `legacy_allowed` stays in `GET
  /api/agent-trust`, always false; asking `PUT` to set it true answers 409.

## Earlier releases

mustra was developed privately up to 0.105. This repository starts from
that release; its features are described in the README and
[docs/CONCEPTS.md](docs/CONCEPTS.md).
