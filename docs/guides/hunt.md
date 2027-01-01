# Threat response
<!-- group: Secure; order: 45; pages: /hunt -->

Look for signs of an attack: known-bad files, processes and addresses (indicators), suspicious behaviour (signals), YARA and Sigma rules you import, and a live feed of what endpoints are doing.

## Before you start

- Reading findings and activity needs **See the fleet**. Creating indicators, signals and rules, scanning with YARA, and acknowledging findings, needs **Manage settings** (`settings.manage`). Scanning process memory needs **Collect forensic evidence** (`threats.collect`) as well.
- Quarantining and releasing an endpoint needs **Quarantine endpoints** (`threats.quarantine`). Administrators have it; give it to other roles under **Administration → Roles**.
- Collecting evidence, and reading, downloading or deleting what was collected, needs **Collect forensic evidence** (`threats.collect`). Changing where evidence is kept and for how long needs **Manage settings**.

## Add an indicator

An indicator is one thing known to be bad: a file hash, a file name, a process name, an IP address or an application name.

1. Open **Threat Response → Indicators**, then **New indicator**.
2. Choose its kind, paste the value, give it a name, a severity and where it came from (for example an incident number).
   An IP address is one address, without a port or a range. Endpoints report the neighbours they talked to; IPv6 ones need agent 1.27.0.
3. Choose **Save indicator**.
4. Choose **Hunt now** to check every endpoint. Process names are also matched the moment a process starts.

Matches appear under **Findings**. If you acknowledge one, it opens again, and you are told again, when the process starts again, the file is created or written again, or something comes back after it was gone for a day. What simply stays where it was does not open it. mustra never kills a matching process by itself; that is your decision, from the endpoint's page. The figures at the top count every finding; the list shows the first 500, open ones first, and says so when there are more. The filters under the column headings search only the findings listed.

## Write a signal

A signal is a rule over what endpoints do, for example:

```
process.name contains 'powershell' AND process.command_line contains '-enc'
```

1. **Signals → New signal**, write the rule, set a severity.
2. Choose **Test against recent events** to see what it would have caught.
3. Choose **Save signal**. Matches appear under **Signal findings**.

## Import YARA and Sigma rules

**Rules** holds detection rules written by others or by you: **YARA** rules, which look inside files and process memory on endpoints, and **Sigma** rules, which match the process, file, network, DNS and registry events mustra already collects. A hit is a finding under **Findings → Rule findings**, a notification, and an `alert` event to your integrations, with the rule, the endpoint and what matched. While a finding is open, further hits are only counted. If you acknowledge one and the rule matches there again, it opens again and you are told again; signals work the same way.

1. Open **Threat Response → Rules**.
2. Paste a YARA file or Sigma rules into **Import rules**, or choose **Load from files** (several files at once). A Sigma file can hold several rules, one per YAML document separated by `---`. A rule that depends on others (a YARA condition that names another rule, a Sigma correlation) must come in one text with them; they are stored with it.
3. Each rule is checked as you type. A rule mustra cannot evaluate faithfully is **refused**, with its line and column (choose the position to jump to it). Nothing is half-loaded: a rule that would load but never fire, or fire differently from the YARA or Sigma tools you know, is worse than one refused.
4. To import the valid rules from a file and leave out the refused ones, tick **Import the valid rules and skip refused ones**. Otherwise one refused rule stops the whole import.
5. Choose **Import**. Importing a rule whose name already exists updates it.

Each rule can be enabled or disabled, carries a severity (from the rule's own `severity` meta or Sigma `level`, else the one you choose) and tags, and counts its hits.

### Test before you rely on a rule

With a rule in the editor, use **Test** on the right. Nothing is saved or recorded.

- **YARA**: paste sample text, or choose a sample file (up to 4 MiB). The test shows which rules matched and the matched strings with their offsets, and any rule that could not be evaluated.
- **Sigma**: write one event as JSON, by Sigma field name (`{"Image": "/usr/bin/curl", "CommandLine": "curl -k https://…"}`). Tick **Also run over the last 1,000 stored events** to see what the rule would have caught already. A rule that counts events only counts the one you write; over the stored events it counts from zero, in the order they happened.

### Scan endpoints with YARA

1. Under **Scan endpoints with YARA**, list the paths to scan, one per line. Globs work in the last parts of a path (`/home/*/Downloads`, `C:\Users\*\AppData\Local\Temp`). `**` stands for any number of folders, as in evidence paths: `/var/www/**/*.php` is every PHP file below `/var/www`, and `/home/**/Downloads/**` is every file in or below any Downloads folder. Such a search does not follow links out of the folder it starts in. It needs agent 1.10.0. A folder you name without a wildcard may itself be a link, such as `/etc` on a Mac (agent 1.35.0).
2. Choose the endpoints (none means every online endpoint you manage) and the rules (none means every enabled YARA rule). Add exclusions if needed: a bare name (`node_modules`) skips it anywhere, a path skips that tree.
3. Choose **Start scan**. The request is audited before it is sent.

The endpoint scans at background priority (lowest CPU and disk priority on Linux, background mode on Windows, the background state on macOS from agent 1.10.0), one scan at a time with a short queue behind it, and pauses between files. Limits: files over 16 MiB are skipped (the API's `max_file_bytes` raises it per scan, up to 64 MiB), at most 20,000 files are visited, and a scan stops at its time budget (5 minutes unless you set one, at most 30). `/proc`, `/sys`, `/dev` and `/run` are never walked into. **Recent scans** shows each scan's progress and result; **Cancel** stops a running scan. A scan that has not reported after six hours, for example because the agent restarted, is marked failed. If an endpoint's agent is too old for some of the rules or paths, it scans with the rest, and the scan's row says what was left out and which agent version it needs.

A rule gets a fixed amount of work on each file. If that is not enough (a loop over a very large range, headers made to be slow), the rule is **not evaluated** there, and the scan's row lists the rule, the reason, how many files, and one of them. That is not the same as no match: look at those files another way, or make the rule narrower.

A file that matches is reported with the rule, the file's SHA-256 and size, and the matched strings with their offsets (the first few, each cut short). One finding is kept per rule per file version, so a rescan of the same file counts again rather than adding rows.

A rule with **Scan files when integrity monitoring sees them change** gets new and rewritten files within about half a minute, up to 200 at a time from one endpoint; the others follow in the next scans. If more than 2,000 are waiting, the rest are not scanned and the scan's row says how many. Files that the endpoint only counted in a burst (**suppressed** in the live events) are not scanned either. Files that were waiting when the server stopped are scanned when it is back.

### Scan process memory

Malware that never touches the disk, or is packed on it, can still be found in memory. On Linux and Windows, with agent 1.11.0:

1. Under **Scan endpoints with YARA**, set **Scan** to **Memory of running processes**.
2. Name the processes, with `*` and `?` if needed (`nginx`, `python*`), or leave it empty for every process.
3. Select the endpoints. They are named one by one, at most 100 at a time.
4. Give a **reason**. It goes into the audit log with your name, the rules and the endpoints, before anything is sent.
5. Choose **Start scan**. If an approval policy covers the **evidence** module, the request waits for approval.

Memory holds passwords and keys, and a rule is a question put to it. So this needs the permission to collect evidence as well as the one for rules, follows the action groups and approval policies for evidence, and cannot be scheduled. A finding names the rule, the process with its PID, program, account and start time, and the addresses and regions where strings matched. It never contains what is in memory; to get that, collect the process's memory as [evidence](#collect-evidence).

The scan only reads. Processes keep running, so it does not see one single moment. It reads at most 256 MiB of each process and 2 GiB in all, at background priority. Left out and counted: the agent itself, processes the system protects, processes that end meanwhile, and on Windows `lsass.exe`, because opening it sets off security software. Also not read: programs and libraries that are unchanged from their files (scan the files instead), and on Linux memory that is in swap. If a process was not read completely, the result says so.

In memory a rule's offsets are addresses. `filesize` has no value there, as in YARA, so a condition that needs it does not match. Rules that use the `pe` or `elf` module are listed as not evaluated. macOS is not supported: reading another process's memory needs a debugger entitlement the agent does not have.

A program that contains your rules' strings for its own reasons, such as another security product, will match.

### Scan on a schedule

1. Fill in **Scan endpoints with YARA** as above, then choose **Schedule it…**.
2. Give it a name, and choose **Daily**, **Weekly** or **Once**. The **Time zone** starts as your browser's. The time stays the same when that zone's clocks change to or from summer time. One from before server 1.56.0 is in UTC and runs as it did until you edit it and choose another zone.
3. Select endpoints, computer groups or both, or tick **Scan every endpoint you manage**. With none of these it cannot be saved.
4. Choose **Save schedule**. **Scheduled scans** shows the next run and what the last one did.

Each run uses the rules that are enabled at the time. It runs as whoever saved the schedule last, with the permission and management rights they have then; if they no longer have them, it does not run and you are notified. An endpoint is left out of a run when it is offline, still running the last scan from the same schedule, or outside its deployment maintenance window. A group that is deleted later is scanned nowhere, never everywhere.

### Scan files as they change

Tick **Scan files when integrity monitoring sees them change** on a YARA rule. Files that change inside an endpoint's integrity watch set (see [Integrity monitoring](integrity.md)) are then scanned with every such rule, batched every 30 seconds. Files outside the watch set are not seen; use a scheduled or manual scan for those.

### What YARA mustra supports

mustra runs its own YARA engine, so it works on every endpoint without extra libraries. It covers the part of the language that most published rules use:

- text strings with `nocase`, `wide`, `ascii`, `fullword` and `private`;
- text strings with `xor` (every key, or a range as in `xor(0x01-0x7f)`), `base64` and `base64wide` (with your own 64-character alphabet if the malware uses one), on endpoints with agent 1.10.0 or later. As in YARA, `xor` cannot be combined with `nocase` or `base64`, and `base64` not with `nocase` or `fullword`;
- hex strings with wildcards (`??`, `A?`), `~` negation, jumps (`[4]`, `[2-8]`, `[-]`) and alternatives;
- regular expressions (`/…/is`);
- conditions with `and`, `or`, `not`, arithmetic, comparisons, `#a`, `@a[i]`, `!a[i]`, `$a at n`, `$a in (a..b)`, `filesize`, `any/all/none/N of them` or of a set, and `uint8/16/32` (and `int`, and the `be` forms).

With agent 1.11.0 also:

- loops: `for any of ($a*) : ( … )` and `for all i in (1..#a) : ( … )`, also over lists and over a module's arrays, such as `for any s in pe.sections : ( s.name == ".upx" )`;
- other rules in a condition, by name or as `any of (Rule*)`. As in YARA, a `private` rule is not reported itself, and a rule matches only where every `global` rule in the same text matches too;
- the modules `math` and `hash`, `pe`, and `elf` with the exception below;
- `defined`, decimal numbers, and comparing text with `==`, `contains`, `startswith`, `endswith`, `iequals`, `matches` and their case-insensitive forms.

With agent 1.13.0 also:

- who signed a Windows program: `pe.signatures` with its issuer, subject, serial, thumbprint and time stamps, `pe.number_of_signatures` and `pe.is_signed`;
- how it was built: `pe.rich_signature`, and delayed imports (`pe.delayed_import_details`, `pe.imports(pe.IMPORT_DELAYED, …)`);
- `elf.import_md5`.

`pe.is_signed` and `verified` mean what they mean in YARA: the signature belongs to this file and was not changed. They do not say that Windows trusts the certificate, so check the issuer or thumbprint as well. Many of Windows' own files are signed in a separate catalog and have no signature of their own.

Refused, with the reason: other modules, `include`, `entrypoint` (use `pe.entry_point`), external variables, wide regular expressions, `#a in (…)` and percentages in `of`. In `elf`: `telfhash`. A rule that names one of these is refused at import, not evaluated as if the file had none.

An endpoint with an older agent scans with the rules it knows, and the scan says which were left out.

Regular expressions use Go's engine: backreferences and lookaround are refused, and `#a` for a regular expression can be lower than YARA's own count, because matches do not overlap.

### What Sigma mustra supports

A Sigma rule is matched against each event as it arrives. Supported:

- logsource categories `process_creation`, `file_event`, `file_change`, `file_delete`, `file_rename`, `network_connection`, `dns_query`, and `registry_event`, `registry_set`, `registry_add` and `registry_delete` (Windows); with or without a `product` (`windows`, `linux`, `macos`);
- Windows event logs, Linux `auditd` and the Linux system log, by `service` or by category, as described under [Sigma rules on event logs](#sigma-rules-on-event-logs);
- selections as maps, lists of maps and keyword lists (with `'|all'` when every keyword has to be there), with `*` and `?` wildcards;
- the modifiers `contains`, `startswith`, `endswith`, `all`, `re` (with `i`, `m`, `s`), `cased`, `base64`, `base64offset`, `wide`/`utf16…`, `windash`, `cidr`, `gt`, `gte`, `lt`, `lte` and `exists`;
- conditions with `and`, `or`, `not`, parentheses, `1 of selection*`, `all of selection*`, `N of …` and `… of them`;
- a number of events, and different events close together, as described next.

Matching ignores case unless the rule says `|cased`.

Refused, with the reason: `near` and the aggregations `sum`, `min`, `max` and `avg`, `action: global` collections, services and categories mustra does not read, and fields its events do not carry. **What Sigma rules can read**, at the bottom of **Rules**, lists every supported field and where it comes from, for example:

| Sigma field | mustra field |
| --- | --- |
| `Image` | process.exe |
| `CommandLine` | process.command_line |
| `ParentImage`, `ParentCommandLine` | the parent process (agents newer than 1.7.2) |
| `User` | process.user |
| `TargetFilename` | file.path |
| `DestinationIp`, `DestinationPort` | network.remote_ip, network.remote_port |
| `QueryName` | dns.query |
| `TargetObject`, `Details` | registry key and value data |

A Sigma rule sees only what mustra collects: on Windows and macOS, processes that live shorter than a few seconds can be missed (see [Watch live activity](#watch-live-activity)), and file rules fire only inside the integrity watch set.

### Sigma rules on event logs

A rule can also be about a Windows event log, Linux `auditd` or the Linux system log (agent 1.14.0). mustra does not collect these logs. The rule goes to the endpoints instead: each reads only the logs that enabled rules name, checks the events there, and sends the ones that match. Nothing else in the log leaves the endpoint.

```yaml
title: Service installed from a temporary folder
logsource:
  product: windows
  service: system
detection:
  selection:
    Provider_Name: Service Control Manager
    EventID: 7045
    ImagePath|contains: '\Temp\'
  condition: selection
level: high
```

- **Windows services**: `security`, `system`, `application`, `sysmon`, `powershell`, `powershell-classic`, `windefend`, `taskscheduler`, `applocker`, `bits-client`, `wmi`, `firewall-as` and others; **What Sigma rules can read** lists them all with the logs they stand for.
- **Categories**: `ps_script`, `ps_module`, `ps_classic_start`, and those that come from Sysmon, such as `image_load`, `driver_load`, `process_access`, `create_remote_thread`, `pipe_created` and `wmi_event`. These need Sysmon on the endpoint, set up to log the event.
- **Linux system log**: `sshd`, `sudo`, `cron`, `clamav`, `vsftpd`, `auth` (everything about signing in and rights) and `syslog` (all of it). It is read from the systemd journal. Where journald does not run, the text files under `/var/log` are read instead, which do not name the facility, so there `auth` goes by file or by program. `auth.log` or `secure` is read from the moment it appears, also when the agent started before it.
- **Linux audit log**: `auditd`. It writes an event as several records and a rule is about one of them, so name it with `type`, such as `EXECVE` for the arguments of a command. What the `SYSCALL`, `CWD` and `PROCTITLE` records of the same event say is there too, with the record's name in front: `SYSCALL.auid` is the account that signed in, `SYSCALL.exe` the program. Values auditd writes in hex are decoded. Whether there is anything to find depends on the audit rules of the endpoint.

Fields keep the names they have in the log, so a misspelt field is not refused; it just never matches. Every Windows event also has `EventID`, `Provider_Name`, `Channel`, `Computer` and `Level`, and `Data` for values without a name. Try a rule on an event of yours under **Test** first.

An entry of the Linux system log has `message` and, where known, `program`, `pid`, `hostname`, `facility`, `priority` and `unit`. Three kinds of message are taken apart as well:

| Message | Fields |
| --- | --- |
| SSH sign-ins that were accepted or failed, and unknown users | `user`, `src_ip`, `src_port`, `auth_method` |
| `sudo` | `user` who ran it, and `USER`, `COMMAND`, `PWD` and `TTY` as in the message |
| PAM (`pam_unix` and others) | `pam_message`, `pam_user`, `pam_rhost`, `pam_ruser`, `pam_tty`, `pam_service`, `pam_module` |

This one fires when an address fails to sign in ten times in five minutes on one endpoint:

```yaml
title: SSH password guessing
logsource:
  product: linux
  service: sshd
detection:
  selection:
    message|startswith: 'Failed '
  timeframe: 5m
  condition: selection | count() by src_ip >= 10
level: medium
```

Any local user can write to the system log under any program's name, for example with `logger -t sshd`. Treat a finding from it as a lead, not as proof.

A rule on `security` or Sysmon has to say which events it is about, with `EventID` values that every match needs. These logs are too busy to read whole, and a rule that does not is refused.

Below the list of rules, mustra shows how many endpoints follow the event-log rules, how many are offline or need a newer agent, and what could not be followed: a log an endpoint does not have, or `auditd` that is not installed. New rules reach the endpoints within seconds, others when they are next online.

Things to know:

- Windows only logs what its audit policy and settings ask for. `ps_script` needs PowerShell script block logging, and many `security` events are off by default.
- Script blocks and command lines can contain passwords. An event that matches is stored like other activity and can be read by everyone who can open Threat Response.
- An endpoint sends at most 200 matching events, and 2 MB, every five seconds. It counts what is over and says so under **Live Activity → Event logs**. Narrow a rule that matches that often.
- Events from before the rule arrived are not looked at, nor are those while the agent was not running.

### Sigma rules that count events

A rule can wait for a number of events instead of one. In the condition, with a `timeframe`:

```yaml
title: Many reconnaissance commands
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith: [/id, /whoami, /uname]
  timeframe: 5m
  condition: selection | count() by User > 5
level: medium
```

`count()` counts events, `count(DestinationIp)` counts different values of a field, and `by` keeps a separate count for each value of up to five fields. The newer form is a correlation of type `event_count` or `value_count`, in one text with the rules it names:

```yaml
title: Outbound connection
name: outbound
logsource:
  category: network_connection
detection:
  selection:
    Initiated: 'true'
  condition: selection
---
title: One program, many destinations
correlation:
  type: value_count
  rules: [outbound]
  group-by: [Image]
  timespan: 10m
  condition:
    field: DestinationIp
    gte: 50
level: high
```

The rules a correlation names are not imported as rules of their own, unless it says `generate: true`.

### Sigma rules that relate different events

A correlation of type `temporal` fires when several rules match on one endpoint within a time span, and `temporal_ordered` when they do so in the order they are listed:

```yaml
title: Shell started by a web server
name: webshell
logsource:
  category: process_creation
detection:
  selection:
    ParentImage|endswith: [/nginx, /php-fpm, /httpd]
    Image|endswith: [/sh, /bash]
  condition: selection
---
title: Connection to an unusual port
name: odd_port
logsource:
  category: network_connection
detection:
  selection:
    Initiated: 'true'
    DestinationPort: [4444, 1337, 9001]
  condition: selection
---
title: Web server shell that connects out
correlation:
  type: temporal
  rules: [webshell, odd_port]
  group-by: [User]
  timespan: 5m
level: high
```

The finding lists when each rule matched. With `temporal`, `condition: {gte: 2}` is enough when any two of a longer list should do.

Where the same thing has a different name in each rule's events, give it an alias and group by that:

```yaml
  group-by: [program]
  aliases:
    program:
      dropper: Image
      child: ParentImage
```

- An event without a value for a `group-by` field is left out: it cannot be told whose it is.
- `Image` is a full path in process events, but usually only a name in network and DNS events, so grouping by it across the two finds nothing. `User` works for both.
- Network connections, and processes on Windows and macOS, are read every few seconds, so their times are that exact. Use `temporal_ordered` for steps that are further apart than that.
- For `temporal_ordered` one event is never two steps in a row. For `temporal`, one event that matches two of the rules counts for both.

### Sigma rules built on other counts

A correlation can also name rules that count themselves. This one fires when a user fails five times and then succeeds:

```yaml
title: Failed sign-in
name: failed
logsource:
  product: linux
  service: sshd
detection:
  selection:
    message|startswith: 'Failed '
  condition: selection
---
title: Many failed sign-ins
name: many_failed
correlation:
  type: event_count
  rules: [failed]
  group-by: [src_ip]
  timespan: 5m
  condition: {gte: 5}
---
title: Successful sign-in
name: accepted
logsource:
  product: linux
  service: sshd
detection:
  selection:
    message|startswith: 'Accepted '
  condition: selection
---
title: Many failed sign-ins and then a successful one
correlation:
  type: temporal_ordered
  rules: [many_failed, accepted]
  group-by: [src_ip]
  timespan: 10m
level: high
```

- The inner count happens at the time of the event that completed it, and then starts again with new events.
- All that is known of it are the values it groups by, so the outer rule can only group by or count those, here `src_ip`.
- A rule that counts over all endpoints belongs to none of them, so a correlation of it needs `mustra_fleet: true` too.
- For event logs the endpoint needs agent 1.30.0. An older one says that it does not support the rule.

### Sigma rules that count endpoints

To find the same thing on many endpoints, count `Computer` (or `ComputerName`, `Hostname`):

```yaml
title: One address fails to log on to many computers
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  timeframe: 10m
  condition: selection | count(Computer) by IpAddress >= 5
level: high
```

This looks at the whole fleet and fires when that many different endpoints had such an event, here with the same `IpAddress`. It works for every logsource, also in a correlation of type `value_count` with `field: Computer`. The finding belongs to the endpoint that completed the number and lists the others.

### Sigma rules that count over the whole fleet

Many tries spread over many machines stay below any limit for one machine. To count the events of all endpoints together, add `mustra_fleet: true` to a rule that counts or to a correlation, next to `title`:

```yaml
title: One address fails to sign in 50 times anywhere
mustra_fleet: true
logsource:
  product: linux
  service: sshd
detection:
  selection:
    message|startswith: 'Failed '
  timeframe: 10m
  condition: selection | count() by src_ip >= 50
level: high
```

- With `value_count` or `count(field)` it counts different values over the fleet, such as accounts tried from one address.
- With `temporal` and `temporal_ordered` the rules can match on different endpoints: a sign-in on one, then the same account on another. Give a `group-by`; without one, unrelated events on two machines are enough.
- The finding belongs to the endpoint that completed the count and lists all that took part.
- Endpoints' clocks differ a little, so do not depend on an order of a few seconds.
- The key is mustra's own. Other Sigma tools ignore it. `by ComputerName` contradicts it and is refused.

### How events are counted

This applies to all rules that wait for more than one event.

- **Each endpoint is counted by itself**, unless endpoints are what you count or the rule says `mustra_fleet: true` (above). `by ComputerName` is accepted and changes nothing.
- Only "more than" and "at least" are supported (`>`, `>=`, `gt`, `gte`), up to 5,000 events in at most 7 days.
- Events count by when they happened, not when they arrived, so an endpoint that was offline is counted correctly when it reports. An event that arrives twice counts once.
- When a rule has what it waits for, the finding says how many, in what time and for which values, and the rule starts over with new events.
- Counts survive a server restart. If the server is killed, up to the last minute of counting is lost. Editing a rule's text, or disabling it, starts its count again.
- Memory is limited: 20,000 events for one rule and 400,000 for all. Beyond that the values that have been quiet longest are forgotten, and the server log says so. Make a very common selection narrower rather than counting it.

## Watch live activity

**Live Activity** shows what ran and what connected, across the fleet, as it happens. Switch between **Processes**, **Network**, **DNS**, **Registry**, **Logons** and **Event logs** (what [Sigma rules on event logs](#sigma-rules-on-event-logs) matched).

How much is seen depends on the platform, and the page says which mechanism each endpoint uses: on Linux every process start is seen; on Windows and macOS, processes that live longer than a few seconds. A quiet feed from a Linux endpoint means nothing ran.

Passwords on a command line are replaced with `[redacted]` before the line is stored: in URLs (`scheme://user:password@host`), after common options and variables such as `--password=`, `--token` or `PGPASSWORD=`, and after the short options of `mysql`, `sshpass` and `curl`. The rest of the line stays, so rules still match it. A program with an unusual way to take a password is not recognised.

## Respond

From a finding, open the endpoint and:

- **Collect evidence** before you change anything: see below.
- **Kill** the process (mustra checks the process name again first).
- Open **Direct Connect** to investigate. See [Direct Connect and remote desktop](remote-access.md).
- **Quarantine** it, to cut it off the network while you still manage it. See below.
- Revoke the endpoint's credential to cut it off from mustra entirely.

## Quarantine an endpoint

Quarantine cuts an endpoint off the network in both directions, connections already open included, while it stays connected to mustra. You can go on investigating it with Direct Connect, sensors and live queries.

It keeps:

- its connection to mustra's broker (every address the broker's name resolves to);
- DHCP, so it keeps its address, and DNS to the resolvers it was using;
- loopback traffic on the machine itself;
- any exceptions you give, for example your incident team's jump host.

1. Open the endpoint's page and choose **Respond → Quarantine…**.
2. Write a reason, for example an incident number. It is recorded in the audit log with your name.
3. Optionally list exceptions, one per line: an address or network, then optionally a port and `/tcp` or `/udp`. For example `198.51.100.20 3389/tcp` or `203.0.113.0/24`.
4. Choose **Quarantine**. The page shows **Quarantine in progress**, then **Quarantined** with the addresses it kept.

Before reporting success, the endpoint checks that it can still reach mustra. If it cannot within about 30 seconds, it removes its rules again and the page shows **Quarantine failed: not isolated**. A notification is raised as well, because a quarantine that did not take leaves a machine everyone believes is contained.

To end it, choose **Release…** on the endpoint's page, give a reason and choose **Release**. After a failed quarantine the button reads **Clean up rules…** and removes anything left behind.

**Threat Response → Quarantine** lists every endpoint that is quarantined, changing, or whose last change failed. Each row that can be released has **Release…**.

### Quarantine from a finding

Each row under **Findings** and **Signal findings** has **Quarantine…** when you have the permission. The reason starts out as what was found and where, so you only need to add your incident number. When the endpoint is already quarantined or changing, the row shows that instead.

### Quarantine several endpoints

1. Open **Client Management → Client status** and tick the endpoints.
2. Choose **Quarantine…** (or **Release quarantine…**).
3. Write one reason for all of them, and any exceptions, then confirm.

The dialog then lists each endpoint with **started** or **not started** and why, for example an agent that is too old or not running as root. Each one reports its outcome on its own, as when you quarantine one endpoint. At most 200 endpoints at a time. Every endpoint must be inside your management rights and the Direct Connect action group (**shell**), as for one. Approval policies do not cover quarantine.

The API route is `POST /api/quarantine/bulk`.

An Enforce policy can quarantine an endpoint it keeps failing to fix; see [Enforce](enforce.md#quarantine-an-endpoint-that-keeps-failing).

To isolate endpoints as one step of a runbook, add a **Quarantine or release** step to a playbook (see the Playbooks guide).

### What the endpoint does

| Platform | Mechanism |
|---|---|
| Linux | An nftables table, `inet mustra_quarantine`. Where `nft` is missing, dedicated iptables and ip6tables chains (`MUSTRA-QUARANTINE-*`) |
| Windows | Windows Defender Firewall rules in the group **Mustra Quarantine**, and every profile switched on with inbound and outbound blocked by default. The previous profile settings are saved and put back on release |
| macOS | A pf anchor, `com.apple/000.com.mustra.quarantine`. pf is enabled with a reference that release gives back, so pf ends up as it was |
| FreeBSD, Home Assistant | Not supported: the page says so and nothing changes |

Release removes only mustra's own rules. The endpoint's other firewall rules are never touched.

The quarantine survives a restart: the agent applies it again when it starts. Every minute it also re-resolves the broker's addresses and checks its rules are still there; if someone removed them, it puts them back and the page says so.

### Limits

- **Agent version.** An agent too old to quarantine answers that it does not know the command; the page shows **Quarantine unsupported** and asks you to update the agent. Nothing is changed on it.
- **The broker's own machine** refuses quarantine, because isolating it would cut off every other endpoint. The agent recognises it when a broker address is loopback or one of its own (agent 1.10.0). If your agents reach the broker through another address, such as a public one in front of it, it cannot tell: do not quarantine that machine.
- **Root.** On Linux and macOS the agent must run as root to change the firewall. One that does not refuses straight away, and the endpoint is shown as not quarantined.
- **While quarantined** the endpoint cannot download agent updates, software packages or patches, unless their source is an exception.
- **DNS** stays open to the resolvers the endpoint was using. On a machine whose resolver is a local stub (systemd-resolved, for example) mustra allows the stub's upstream servers too.
- **macOS** needs the stock `/etc/pf.conf`, which evaluates `com.apple` anchors. If pf.conf was replaced and no longer does, quarantine fails without changing anything. Applying it clears pf's table of open connections, so other connections pf was tracking start again.
- **Windows** with Group Policy firewall settings: if a policy makes the firewall ignore local rules (`AllowLocalPolicyMerge` off) or turns it off on a network profile in use, the quarantine's rules would block nothing. The endpoint then changes nothing and reports **Quarantine failed: not isolated** with the reason. If such a policy arrives during a quarantine, the page says it is no longer in force. If it covers only a profile not in use, or the policy could not be read, the endpoint is quarantined and the page says so. Isolate those endpoints through Group Policy or the network instead. This needs an agent newer than 1.8.0.

## Collect evidence

Pull files, a directory, a process's memory or a triage bundle off an endpoint, with a record of who took it, why, and everyone who has had it since.

1. Open the endpoint and choose **Respond → Collect evidence…**. To take a running process's memory, use **Memory** on its row in the **Processes** tab, or **Memory…** on a row of **Live Activity**.
2. Choose what to collect:
   - **Files**: one path per line. `*` and `?` match within one folder (`/tmp/.x/*`, `C:\Users\*\Downloads\*.exe`). `**` stands for any number of folders (`/var/www/**/*.php`, `C:\Users\**\*.lnk`); it needs a full path and an agent newer than 1.8.0, follows no links, and leaves out network and virtual filesystems unless the path starts in one. The search stops at the file cap, a million files and folders, or ten minutes, and the details say so. One named file comes back as it is; anything else comes back as a zip.
   - **A directory**: everything under one folder, as a zip. Symbolic links are listed, not followed. If the folder you name is itself a link, it is followed (agent 1.35.0).
   - **Process memory**: the PID and the process name. The endpoint refuses if that PID now belongs to a process with another name (the PID was reused), and fails the collection if the process exits while it is read. Linux returns an ELF core file, Windows a full-memory minidump. macOS is not supported.
   - **Triage bundle**: a fixed set per operating system, below.
3. Set the **size cap** and, for files and directories, how many files at most.
4. Write the **reason**, for example the incident number and what you are looking for. A reason is required: it is the first entry in the chain of custody.
5. Choose **Collect**. The request is written to the audit log before it is sent. If an approval policy covers the **evidence** module, the request waits for approval and runs, as you, once someone approves it.
6. Open **Threat Response → Evidence**. The item goes from **collecting** to **uploading** to **uploaded**, or to **failed** with the reason.
7. Choose **Details** to see both hashes, what is inside, what was left out and why, and the chain of custody. Choose **Download** to save it. Every download is recorded with who and from which address. If the audit log cannot record a download, the download is refused.
8. To record what you found or who you handed the item to, write it under **Add a note** in **Details** and choose **Add note**. The note joins the chain of custody with your name and the time. It cannot be edited or removed, and it can still be added after the file is deleted.

### From several endpoints at once

On **Threat Response → Evidence**, choose **Collect from several endpoints…**, then choose endpoints one by one or add everyone in a computer group. You can also select endpoints under **Client Management → Client status** and choose **Collect evidence…**.

Files, a directory or a triage bundle can be collected this way, from at most 100 endpoints at a time. Process memory cannot, because a PID belongs to one endpoint. Every endpoint must be inside your management rights, or nothing is collected. Each endpoint gets its own item with its own chain of custody, and the answer lists any that did not start, such as those that are offline. The size cap is per endpoint, so check the storage quota first.

### What the triage bundle contains

Every bundle starts with the process list. Logs bigger than 64 MB are cut to their last 64 MB, and the details say so for each one.

- **Linux**: accounts and groups, sudoers, SSH configuration and authorized keys, crontabs and cron folders, systemd units and timers, init scripts and autostart entries, `ld.so.preload`, shell histories and profiles, auth and system logs, `wtmp`/`btmp`/`lastlog`, package manager history, the journal for the chosen number of days, and the output of `systemctl`, `ss`, `last`, `lastb`, `lsmod`, `findmnt`, `nft` and `iptables-save`. Alpine's periodic jobs and OpenRC services are included from agent 1.44.0, and `netstat` and `mount` stand in for a missing `ss` and `findmnt`.
- **FreeBSD, OPNsense and TrueNAS CORE** (agent 1.44.0; older agents look for the Linux files and tools): accounts and groups, sudoers, `rc.conf` and rc.d scripts, loader and sysctl settings, SSH configuration and authorized keys, crontabs and periodic jobs, shell histories and profiles, auth and system logs, the login records, and the output of `service -e`, `sockstat`, `netstat -an`, `last`, `kldstat`, `mount`, `jls`, `pkg info`, `pfctl -s rules` and `ipfw list`.
- **Windows**: Security, System, Application, PowerShell, Task Scheduler, Sysmon, Defender, Remote Desktop session and WMI event logs for the chosen days (exported with `wevtutil`); Run, RunOnce, Winlogon, Image File Execution Options and Services registry keys; scheduled task files; startup folders; PowerShell histories; Prefetch; the hosts file and firewall log; and the output of `schtasks`, `sc`, `netstat -anob`, `ipconfig /displaydns`, `net user`, `net localgroup administrators` and `query user`.
- **macOS**: launch agents and daemons, cron and periodic jobs, sudoers, SSH configuration and authorized keys, shell histories and sessions, system and install logs, a filtered unified log for the chosen days, and the output of `launchctl list`, `lsof -i`, `last`, `kmutil showloaded` and `systemextensionsctl list`.

A tool an endpoint does not have is listed as left out; it does not fail the bundle.

### How evidence is kept

- The endpoint writes the artifact to its data directory, hashes it (SHA-256) and uploads it in chunks. If the connection drops or the agent restarts, the upload continues from where the server got to.
- The server hashes what it received. If that does not match the endpoint's hash, the item fails and nothing is kept.
- Nothing collected is ever run or opened by the server or the console. Downloads are sent as attachments.
- A zip carries `MUSTRA-MANIFEST.json`: every file with its original path, size, SHA-256 and modification time, and everything left out with the reason.
- Under **Storage** on the Evidence page, set how many days evidence is kept, the total storage quota and the largest single collection. When evidence expires or is deleted, the file is removed and the record and its chain of custody stay.
- Evidence is stored in the server's `evidence` volume (`MUSTRA_EVIDENCE_DIR`, default `/var/lib/mustra/evidence`). Server backups include it only when **include evidence** is ticked.

### Limits

- The endpoint needs an agent newer than 1.7.2, enrolled with its own credential (not the legacy shared one). An older agent answers that it does not know the command.
- A Linux memory dump is read while the process runs, so it is not a single instant. It covers the process's writable and anonymous memory, and pages of files that it changed in memory, such as patched code. Other read-only mappings of files (libraries, the program's code) are listed but not copied, because they are on disk.
- Tick **With thread registers** to get a backtrace of every thread from a Linux dump in a debugger (`gdb /path/to/program file.core`). The process is stopped while the registers and the stacks in use are read, usually for a few milliseconds and at most about two seconds, and the dump says for how long. A program that does not expect to be interrupted can misbehave, so leave it off for one that must not be disturbed. Needs agent 1.13.0; the dump of an older agent says that it has none.
- Reading another process's memory needs the agent to run as root and a ptrace policy that allows it.
- On Windows, protected processes (for example LSASS with RunAsPPL) cannot be opened, and Microsoft Defender's rule that blocks credential stealing from LSASS stops a dump of LSASS.
- The endpoint keeps 256 MB free on the disk of the agent's data (agent 1.35.0). A collection that would leave less fails and says so, and nothing of it is kept there.
- An endpoint that does not answer in time may have received the request all the same. The record stays open, and the evidence appears there if it did.
- A collection that makes no progress for 6 hours is marked failed as **no response**. An endpoint that was only offline and still holds the evidence sends it when it is back, and the record goes on.
- One collection runs at a time on each endpoint; others wait their turn.
