# Audit log and server backups
<!-- group: Run mustra; order: 62; pages: /logs, /backup -->

See who did what, forward it to your SIEM, and keep a backup of the server you can restore from.

## Before you start

- Reading the audit log needs **Read the audit log** (`audit.read`). Changing log settings and making backups needs **Manage settings**. Restoring a backup made elsewhere also needs **Restore outside backups**.

## The audit log

**Administration → Audit Log** lists every change and every action on an endpoint: who, what, which endpoint, and whether it succeeded. A deleted item is listed under the name it had. Tests are not listed. Filter by person, action, target or time.

Sign-ins are there as `auth.sign_in` and `auth.sign_in_failed`, with the address, the method and, for a refused one, the reason. A failed one names the account only if it exists, because people type passwords into the name field. The first 20 failures in ten minutes each have an entry; more of them share one, **more attempts**, with how many there were and the accounts and addresses. The server's own log has every one. API tokens are not sign-ins and are not listed.

To keep it outside mustra, under **Forward to syslog, Splunk, or a SIEM**, enter the destination and choose **Save**. Every new event is sent as it happens. While the destination is away, up to 10,000 events wait and are sent, in order, once it answers; they are not kept over a restart of mustra.

The log is kept forever. An administrator can set a limit under **Administration → Record Retention**; see [Old records](administration.md#old-records).

**Log level** sets how much the server writes to its own log, for troubleshooting.

## Back up the server

A backup is a full copy of the server's database: endpoints, packages, policies, accounts, settings and history. Two larger things are left out unless you tick them:

- **include package files**: the installers sent to endpoints. Custom sensors and deployment scripts written in Go are built again by themselves after a restore without them.
- **include evidence**: the files collected under **Threat Response → Evidence**. This also needs **Collect forensic evidence** (`threats.collect`), and so does downloading such a backup, which is written into each item's chain of custody. The page shows how much it adds to every backup kept. Evidence you delete, or that expires, stays in backups already taken.

1. Open **Backup** and choose **Back up now**. Add a note to say why. It finishes even if you close the page or a proxy in front of the console gives up waiting: reload **Backup** to see it in the list.
2. To back up every night, set the time under **Nightly backup** and choose **Save schedule**. If the server was off at that time, the backup is taken when it is back, and one that fails is tried again every hour. A backup you take by hand does not replace it. **keep** is how many nightly backups stay; as many of the ones taken by hand stay besides them, and older ones of each are deleted.
3. Download backups and keep a copy away from the server.

**Two things a backup does not carry by default**, both on the server's host: the encryption key `MUSTRA_CREDENTIAL_ENCRYPTION_KEY` in `deploy/.env` (restore with a different key and stored credentials cannot be read), and the NATS certificates in `deploy/nats/certs/` (without them, agents cannot connect). Either keep both with your backups, separately and securely, or have backups carry them encrypted:

### Include the configuration, encrypted

Backups can carry `deploy/.env`, `deploy/version.env`, the NATS certificates and the Cloudflare Tunnel credentials, encrypted with [age](https://age-encryption.org) to a key only you hold. The server never has the private key, so a stolen backup does not give these away.

1. On a machine other than the server, make a key: `age-keygen -o mustra-backup.key`. It prints the public key, `age1…` (a newer `age-keygen` prints a much longer one, `age1pq1…`). Keep `mustra-backup.key` somewhere safe and offline: without it, the configuration in your backups cannot be read.
2. On the server, add the public key to `deploy/.env`: `MUSTRA_BACKUP_CONFIG_RECIPIENT=age1…`. Several keys, separated by commas, each open it; they must all be of the same kind.
3. Restart the stack (`docker compose up -d`). The snapshot is taken each time it starts, so restart after changing any of those files.
4. **Backup** now says the configuration is included, with the key it is encrypted to. Every backup from then on carries `config.tar.age`.

To restore onto a new host: take `config.tar.age` out of the backup, run `age -d -i mustra-backup.key config.tar.age | tar -xz -C deploy/`, start the stack, then restore the backup on **Backup → Restore**. Agents keep calling the address they were installed with, so give the new host the old one's address or name. They reconnect by themselves, as the same endpoints.

## Restore

1. **Backup → Restore**: choose **restore** on a backup in the list, or upload a file and choose **Restore from this file**.
2. Confirm. A restore replaces everything, including accounts and API tokens, with the backup's contents. Everyone is signed out. Closing the page does not stop it, and a second restore is refused while one is running.

The backup also holds what was outstanding when it was taken, and much of that has been done since. So nothing is done twice, the restored server stops it at its first start and says so in a notification:

- One-time schedules whose time has passed are turned off. Overdue daily and weekly ones wait for their next time.
- Queued deployments and patch jobs waiting for a maintenance window are cancelled, and running rollouts are halted until somebody resumes them.
- Apple MDM commands no Mac has answered are cancelled, and machines armed for an install are disarmed.

Start again what is still needed.

A restore also signs everybody out. API tokens and recovery codes are as they were when the backup was taken: revoke again what you have revoked since.

Macs enrolled in Apple MDM after the backup was made are not in it. They keep their profiles, but mustra no longer lists them and cannot send them commands: enroll each again with a new link under **Apple MDM → Enrollment**. The server log names their identity when they call in.

If a backup or restore fails, the page says why. A restore that fails has changed nothing.

Package files in the backup replace the ones on the server. Evidence in it is checked against the hash recorded when it was collected and added to what the server holds; a damaged file is left out and named in the result. An uploaded archive can be up to 8 GB: copy a larger one into the server's backup folder, `backups` on the `output` volume, and restore it from the list.
