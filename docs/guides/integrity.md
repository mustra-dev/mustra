# Integrity monitoring
<!-- group: Secure; order: 44; pages: /integrity -->

Know when important files, folders and Windows registry keys change, on which endpoint, and whether the change was expected.

## Before you start

- Reading changes needs **See the fleet**. Creating watchlists, monitors and labels needs **Manage settings** (`settings.manage`). Acknowledging changes needs **Triage alerts** (`alerts.triage`) or **Manage settings**.
- Every endpoint already watches a built-in set of system locations. Watchlists add your own. On FreeBSD, `master.passwd`, `rc.conf` and rc.d scripts, crontabs, sudoers and package sources belong to it from agent 1.44.0.

## Watch something new

1. Open **Integrity Monitor → Watchlists** and choose **New watchlist**, or **Use template** to start from a ready-made list (PCI-DSS, CIS Controls, HIPAA, SOX, NERC-CIP, Microsoft Exchange, persistence locations).
2. List the paths to watch, one per line: files or folders, on any operating system (`/etc/nginx`, `C:\inetpub\wwwroot\web.config`). On Windows, add registry keys too. An endpoint skips paths its system does not have.
3. Choose **Save watchlist**.
4. **Monitors → New monitor**: pick the watchlist and the computer groups it applies to, then **Save monitor**.
5. Choose **Push to endpoints now**, or wait up to five minutes. **Coverage** shows which endpoints are watching it. What an endpoint first finds there is its starting point and is not reported as added, also when it was offline at the time (agent 1.40.0).

## Read changes

- **Changes** lists every change with the endpoint, the path, what happened (created, modified, deleted, permissions changed) and when. It shows the newest 500 that match the boxes and the search above it, and says how many more there are; the search looks through the whole history. The filters under the column headings search only the changes listed.
- **Unexpected change by endpoint, last 7 days** shows where unexplained changes cluster.
- **Live events** streams changes as they arrive. For a watched file it shows that file only; an agent older than 1.41.0 shows every file in the same folder.

A file larger than 32 MB is not hashed. It is reported when its size changes, or when its modification time does.

An endpoint hashes at most 3,000 files in the folders it watches, the built-in ones first. If there are more, a note above the changes names the endpoint, how many files are left out and in which folder the list ends; changes to those files are not found. Watch fewer or smaller folders on it, or name the files that matter one by one, as those are always hashed. This needs agent 1.33.0. An older agent does not say that its list is cut short, so the note only says that it is full, and a file that a new one pushes off the end is still reported as removed.

## Mark ordinary changes as expected

Changes found within two hours of a deployment, patch job or other work mustra did on that endpoint are marked as expected by themselves. Notices, surveys, collected evidence, a process that was ended and isolating the endpoint do not count, and neither does a job that has not started.

Package updates and log rotation change files all the time. A **label** says which changes are normal, so they stop looking alarming.

1. **Labels → New label**: describe the change (paths, endpoints, the process or time window).
2. Choose **Test against recent changes** to see which past changes it would have matched.
3. Choose **Save label**. Matching changes are shown as expected.

## Acknowledge a change

After investigating an unexpected change, choose **acknowledge** on it. It stays in the history, marked with who acknowledged it, and is recorded in the audit log.
