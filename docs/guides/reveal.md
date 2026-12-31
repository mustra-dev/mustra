# Reveal sensitive data
<!-- group: Secure; order: 46; pages: /reveal -->

Find which endpoints hold card numbers, national ID numbers, private keys or cloud credentials, and in which files, without the data ever leaving the endpoint.

## Before you start

- Everything here needs **Deploy software and run actions** (`deploy.manage`).
- PDF files, patterns near each other, labels, quarantine and delete need agent 1.11.0. Searching by file hash, and rescans that read only what changed, need agent 1.15.0. An older agent says so under **Scans**, or reads every file as before. Quarantine, delete and restore of a file over 8 MB (up to 2 GB) need agent 1.30.0. Text saved as UTF-16, as Windows PowerShell and Notepad do, and a folder to search that is itself a link (`/etc` on a Mac, `/home` on FreeBSD) are searched from agent 1.35.0; before that such a folder came back with nothing in it.

## How it protects the data

The agent searches files on the endpoint and confirms matches there (a card number must pass the Luhn check, for example). Only the path, size, date, a fingerprint (SHA-256) and a masked snippet such as `**** **** **** 1111` come back. The file's contents never leave the machine.

## Find something once

1. Open **Reveal → Quick Search**.
2. Type the text to look for, choose the endpoints, the folders to search and the file types.
3. Choose **Search**. Results arrive as each endpoint finishes.

To find a file wherever it is, set **Look for** to **Files by SHA-256** and paste one or more hashes. Files of every type are compared, in the folders you name or the usual ones, up to 8 MB each. **Largest file to compare** raises that to 2 GB, which needs agent 1.16.0: large files come last, and a search that runs out of time says *truncated* under **Scans**. **Collect as evidence** beside a result takes a copy of the file with a chain of custody. Hashes the endpoint knows from earlier scans are not worked out again.

## Scan on a schedule

1. **Reveal → Rules**, then **New rule**.
2. Pick the patterns (card numbers, US Social Security numbers, IBANs, private keys, cloud keys, and others), or **Add custom pattern** with your own expression.
3. Set the folders to search per operating system, the endpoints or groups, and how often. To leave something out, give a folder name (`archive`, wherever it is) or a full path (`/srv/data`, that folder and all below it).
4. Choose **Save and scan now**, or **Save rule** to wait for the schedule.

A rule scans as the person who created it, within their management rights. If that account is deactivated or deleted, the rule is paused and says so. Somebody else can take it over: open it and save it, and it scans as them from then on.

**Rule sets** group rules for a purpose; templates for PCI, HIPAA/PII, GDPR and secrets are a starting point.

### Fewer false alarms: patterns near each other

A sixteen-digit number on its own is often nothing. Next to an expiry date it is a card.

1. In the rule, tick the patterns or add your own.
2. Under **Only when patterns are near each other**, choose **Add a group**, pick two or more of them, and set the distance in characters.
3. Save. A file is now reported only if all patterns of one group are that close, in any order.

## Read the results

- **Overview** shows confirmed findings by pattern and the endpoints with the most confirmed files.
- **Results** lists every file, up to the first 2000 that fit the filters, and says when there are more, with **Export CSV** for remediation tracking.
- **Scans** shows each scan's progress, and how many files were skipped (binaries, files over the size limit). **Not readable** counts documents whose text could not be read, or not all of it: PDFs that need a password, have older encryption than AES-256 or hold only pictures, and damaged or password-protected files. Nothing is known about those, so do not read them as clean.

Scans have limits (200,000 files, 15 minutes, 5,000 matches per endpoint) so they never overwhelm an endpoint.

### Rescans read only what changed

An endpoint notes what each rule found in each file. The next scan of the rule looks at every file's size, dates and number on disk, reads the ones that changed, and takes the rest from its notes. The result is the same as reading everything. **Scans** shows under **Scanned** how many files were read and how many came from the index.

- After you change what a rule looks for, its next scan reads everything once. Other rules are not affected.
- Files on network shares, USB sticks with FAT, memory disks (tmpfs), container layers and other file systems that do not keep reliable dates are read every time. So is a file that changed within the last minute, and on Windows every file on a drive without a change journal.
- Setting a file's date back does not hide a change: the system keeps a second date that users cannot set, and on Windows a journal number. Somebody with administrator rights on the endpoint can get around that, by changing the clock for example. If you have to rule that out, choose **full scan** beside the rule. It reads every file and ignores the notes.

The notes are in the agent's data folder, readable by administrators only. They hold no file names and no text: only hashes, counts and, for a file with findings, the same masked snippet the console shows. They take at most 24 MB. They are deleted when the agent is uninstalled, within about a day after no enabled rule covers the endpoint any more, and in any case after 45 days without a scan.

## Do something about a file

Open **Results** and choose **Handle…** beside the file.

- **Label** it, for example *accepted* or *test data*, with a note. The label stays while the file's content is the same and goes when it changes. Filter the list by label to see what is left to do.
- **Send notification** asks the signed-in user to deal with it. The message is yours to edit.
- **Move to quarantine** takes the file to a folder on the same endpoint that only administrators can read. If the copy would leave less than 256 MB free on that disk, nothing is done and the console says so.
- **Delete for good** removes it. It cannot be undone.

Before it moves or deletes anything, the endpoint checks that the path is still a normal file with the content that was found. If the file has changed, is a link, or has a second name (a hard link), nothing is done and the console says why. Scan again and look at the new result.

**Quarantine** lists the files in quarantine, and what became of every action. **Restore** puts a file back where it was, with its owner, permissions and date. From agent 1.13.0 on also with its access list and extended attributes, on Windows with its owner, its access list and the mark of a downloaded file; before that, a file on Windows takes the folder's permissions. What could not be put back is said in the result. Special rights (setuid, file capabilities) are never put back. It never overwrites a file that has the name now.

An action counts as done only when the endpoint has said so. **No answer** means the endpoint did not reply; if it did get the command, its report changes the state later.

The Reveal ceiling under **Access → Action Groups** applies to all of these except labels. Approval policies do not cover Reveal.
