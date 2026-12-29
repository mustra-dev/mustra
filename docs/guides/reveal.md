# Reveal sensitive data
<!-- group: Secure; order: 46; pages: /reveal -->

Find which endpoints hold card numbers, national ID numbers, private keys or cloud credentials, and in which files, without the data ever leaving the endpoint.

## Before you start

- Everything here needs **Deploy software and run actions** (`deploy.manage`).
- PDF files, patterns near each other, labels, quarantine and delete need agent 1.11.0. An older agent says so under **Scans**.

## How it protects the data

The agent searches files on the endpoint and confirms matches there (a card number must pass the Luhn check, for example). Only the path, size, date, a fingerprint (SHA-256) and a masked snippet such as `**** **** **** 1111` come back. The file's contents never leave the machine.

## Find something once

1. Open **Reveal → Quick Search**.
2. Type the text to look for, choose the endpoints, the folders to search and the file types.
3. Choose **Search**. Results arrive as each endpoint finishes.

## Scan on a schedule

1. **Reveal → Rules**, then **New rule**.
2. Pick the patterns (card numbers, US Social Security numbers, IBANs, private keys, cloud keys, and others), or **Add custom pattern** with your own expression.
3. Set the folders to search per operating system, the endpoints or groups, and how often.
4. Choose **Save and scan now**, or **Save rule** to wait for the schedule.

**Rule sets** group rules for a purpose; templates for PCI, HIPAA/PII, GDPR and secrets are a starting point.

### Fewer false alarms: patterns near each other

A sixteen-digit number on its own is often nothing. Next to an expiry date it is a card.

1. In the rule, tick the patterns or add your own.
2. Under **Only when patterns are near each other**, choose **Add a group**, pick two or more of them, and set the distance in characters.
3. Save. A file is now reported only if all patterns of one group are that close, in any order.

## Read the results

- **Overview** shows confirmed findings by pattern and the endpoints with the most confirmed files.
- **Results** lists every file, with **Export CSV** for remediation tracking.
- **Scans** shows each scan's progress, and how many files were skipped (binaries, files over the size limit). **Not readable** counts documents whose text could not be read, or not all of it: PDFs that need a password, have older encryption than AES-256 or hold only pictures, and damaged or password-protected files. Nothing is known about those, so do not read them as clean.

Scans have limits (200,000 files, 15 minutes, 5,000 matches per endpoint) so they never overwhelm an endpoint.

## Do something about a file

Open **Results** and choose **Handle…** beside the file.

- **Label** it, for example *accepted* or *test data*, with a note. The label stays while the file's content is the same and goes when it changes. Filter the list by label to see what is left to do.
- **Send notification** asks the signed-in user to deal with it. The message is yours to edit.
- **Move to quarantine** takes the file to a folder on the same endpoint that only administrators can read.
- **Delete for good** removes it. It cannot be undone.

Before it moves or deletes anything, the endpoint checks that the path is still a normal file with the content that was found. If the file has changed, is a link, or has a second name (a hard link), nothing is done and the console says why. Scan again and look at the new result.

**Quarantine** lists the files in quarantine, and what became of every action. **Restore** puts a file back where it was, with its owner, permissions and date. From agent 1.13.0 on also with its access list and extended attributes, on Windows with its owner, its access list and the mark of a downloaded file; before that, a file on Windows takes the folder's permissions. What could not be put back is said in the result. Special rights (setuid, file capabilities) are never put back. It never overwrites a file that has the name now.

An action counts as done only when the endpoint has said so. **No answer** means the endpoint did not reply; if it did get the command, its report changes the state later.

The Reveal ceiling under **Access → Action Groups** and approval policies for Reveal apply to all of these except labels.
