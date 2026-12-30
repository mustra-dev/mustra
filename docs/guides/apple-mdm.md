# Apple MDM
<!-- group: Manage endpoints; order: 17; pages: /mdm -->

Make mustra the MDM server for your Macs: enroll them with a link, see what they report, install and remove configuration profiles, update macOS, restart them, and, with a second person's approval, lock or erase one.

This is mustra's own MDM. Fleet and Intune keep working as before (**Administration → macOS MDM**, **Integrations**); a Mac enrolls in one MDM at a time, so choose one per Mac.

## Before you start

- Setting it up needs **Manage settings** (`settings.manage`) and **Manage integrations** (`integrations.manage`).
- Enrollment links, the profile library and commands need **Deploy software and run actions** (`deploy.manage`). Reading a lock or erase PIN needs **Read BitLocker recovery keys**, the same permission (`enforce.recovery_keys`). Approving a lock or erase needs **Decide approvals** (`approvals.decide`).
- The server needs the credential vault (`MUSTRA_CREDENTIAL_ENCRYPTION_KEY`): every private key here is stored sealed by it.
- The console's public URL must be **https** with a certificate the Macs trust (a public CA, or one your Macs already trust). Macs talk to `<public URL>/mdm/checkin` and `/mdm/connect`. A reverse proxy or tunnel in front of mustra is fine: Macs sign every message (the `Mdm-Signature` header), so the proxy may end TLS.
- An Apple ID that belongs to the organization, not a person, for the push certificate.

## 1. Get a push certificate

Apple only wakes a Mac for a server holding an **MDM push certificate**, and only issues one for a request signed by an **MDM vendor**. mustra is not an Apple MDM vendor and cannot sign one. You have three honest options:

- **Your own vendor certificate.** An Apple Developer Enterprise Program membership can request the *MDM CSR* certificate; use it to sign the request yourself.
- **A vendor signing service.** Some MDM vendors and community services sign requests for others. Check its terms, and that you are allowed to use it for your organization.
- **Ask your MDM or reseller** if you already have a relationship with one.

Then:

1. Open **Apple MDM → Setup** and choose **Make a certificate request**. mustra keeps the private key in its vault and shows the request.
2. Have the request signed by the vendor; you get back a signed request (often a `.plist` or `.b64` file).
3. Sign in at **identity.apple.com** (Apple Push Certificates Portal) with the organization's Apple ID, choose **Create a Certificate**, upload the signed request and download the `.pem`.
4. Back in **Setup**, paste the certificate into **Certificate (PEM) from Apple** and choose **Upload push certificate**. Leave the key empty: the one made with the request is used.

If you already have a push certificate and key (for example a `.p12` from Keychain Access), upload those instead.

**Renew it every year with the same Apple ID**, using **Renew** at identity.apple.com rather than **Create**: a renewed certificate keeps its topic. A new certificate has a new topic, and every Mac would have to enroll again; mustra refuses that swap while Macs are enrolled unless you ask for it. The certificate's expiry is shown in Setup, warned about from 30 days out, and announced like other expiring certificates (**Certificates → Alerts**).

## 2. Create the MDM CA and turn it on

1. Choose **Create the MDM CA**. It issues each Mac its own identity certificate and lives in the vault. To replace it later, see [Replace the MDM CA](#replace-the-mdm-ca).
2. Optionally sign the enrollment profile under **Profile signing**: paste a certificate the Macs already trust (the console's TLS certificate is a good choice) with its chain and key. Without one, the profile installs but shows as unverified.
3. Set the organization name Macs show, and choose **Turn on**. It turns on only when nothing is missing.

Turned off, the device endpoints answer as if they did not exist; enrolled Macs stay enrolled and pick up where they left off when it is on again.

## 3. Enroll a Mac

1. Under **Enrollment**, create a link: a label, how many Macs it may enroll and how long it works (a week by default, at most 30 days). The link is shown once.
2. On the Mac, open the link in Safari. It downloads the enrollment profile.
3. Open **System Settings → Privacy & Security → Profiles** (on older macOS, **System Settings → Profiles**), choose the downloaded profile and **Install**. This is user-approved enrollment: the person at the Mac agrees to it.

Each download counts as one use. A link that is used up, expired or revoked hands out nothing, so a Mac nobody sent a link to cannot enroll.

When the Mac finishes enrolling, mustra asks it for its device information, security state and installed profiles. A Mac that also runs the mustra agent is linked to that endpoint by serial number, and the endpoint's page shows it under **Apple MDM**.

## Send commands

Open **Apple MDM → Macs**, pick a Mac, choose a command and **Send**. mustra queues it and asks Apple to wake the Mac; the Mac fetches it when it can. Each command's state is shown as it changes:

- **Waiting for the Mac**: queued, not yet fetched. You can cancel it.
- **With the Mac**: delivered, no answer yet. If the Mac never answers it is offered again on its next check-in, at most three times, then marked failed.
- **Mac said not now**: the Mac deferred it (for example while it is locked); it is offered again on its next check-in.
- **Done**, **Failed** (with the Mac's error), **Refused as malformed**, **Cancelled**, or **Expired unanswered** after 30 days.

The list shows the newest 200 commands and says when there are more.

The commands:

- **Device information**, **Security information**, **Installed applications**, **Installed profiles**: what the Mac reports is shown on its page.
- **Install a profile** from the profile library, and **Remove a profile** by the library entry or by its identifier.
- **Restart**, optionally letting the person signed in postpone it.
- **Lock with a PIN** and **Erase** always wait for a second person's approval under **Access → Approvals**, whatever approval policies say, and an API token cannot ask for them. Erase works on one Mac at a time and asks you to type its serial number. mustra makes a six-digit PIN when the command is queued; choose **Show PIN** in the command history to read it (recorded in the audit log).

### Send to several Macs

**Send to several Macs**, on the same page, sends one command to the enrolled Macs of a computer group, or to Macs you choose.

1. Choose the command: one of the four queries, **Install a profile** or **Remove a profile**. A search for macOS updates, the list of available ones and their progress can be sent too. Sending an update as a command, restart, lock, erase and everything else go to one Mac at a time; the server refuses them here. The entries under **macOS updates** work differently: see [Deadlines for several Macs](#deadlines-for-several-macs).
2. Choose the group or the Macs: 200 at most.
3. Choose **Send**. The table shows a result for each Mac, and each has its own entry in the audit log.

A group that was deleted, or that has no enrolled Mac in it, is refused; it never means every Mac. If you may not act on one of the Macs, nothing is sent to any.

### Send a profile to one user

A Mac's page lists its **Users with their own profiles**. Choose the user under **Send to** to install, remove or list profiles for that user alone; everything else goes to the Mac.

- macOS opens this channel for the local user who enrolled the Mac. Nobody else on the Mac gets one.
- Network and mobile accounts are declined, because mustra has no directory to check their password against. The Mac itself stays managed.
- A user's commands wait until that user is signed in.
- A Mac enrolled with mustra 1.17.0 or earlier has no user channel, and macOS does not let one be added. Remove the enrollment profile on the Mac and enroll it again with a new link.

### Who may send

Approval policies and action groups can also name the **mdm** module, like any other module. A Mac not linked to a mustra endpoint is in no computer group, so only an account whose management rights cover the whole fleet can act on it.

## Update macOS

A Mac's page has a **macOS updates** section. What it offers depends on the macOS the Mac runs now:

| The Mac runs | macOS itself | Safari and other updates |
| --- | --- | --- |
| macOS 11 to 13 | A command | A command |
| macOS 14 to 26 | A deadline | A command |
| macOS 27 and later | A deadline | Install them on the Mac |

Either way it needs `deploy.manage` and follows your management rights and approval policies. A command goes to one Mac at a time; a deadline can be set for [several at once](#deadlines-for-several-macs), or by a [policy for a group](#keep-a-group-up-to-date).

**Why a deadline from macOS 14 on, when the commands work up to 26?** Apple deprecated the commands in macOS 26 and removed them in 27, so the deadline is the way that keeps working when the Mac is upgraded. It also gives the person a date to plan for, and the Mac reports its progress by itself. If a Mac on macOS 14 to 26 refuses it, the page offers the command again. The two are never in force together: while a deadline is set, mustra refuses to send a command for macOS itself.

### Set a deadline

This uses Apple's declarative device management. The Mac must be **supervised**, which enrolling with a link makes it; its page says so under **Supervised**.

1. Choose **Set a deadline…**.
2. Enter the **macOS version** in full, such as `27.1` or `27.1.2`. The versions Apple offers to this Mac, and those the Mac or its mustra agent has seen, are suggested. The Mac installs exactly that version, and only while Apple still offers it; see [Which versions Apple offers](#which-versions-apple-offers).
3. Enter the **deadline**, on the Mac's own clock: at least an hour and at most 90 days ahead. If the Mac has no mustra agent, mustra does not know its time zone, and the deadline must still be ahead everywhere in the world, about 15 hours.
4. Optionally add a web page that explains it, which macOS shows to the person, and a build number, which Apple means for testing.
5. Choose **Set deadline** and confirm.

**At the deadline the Mac closes every app and restarts, and unsaved work is lost.** Until then macOS reminds the person, who can install it at a better moment. A Mac that is off at the deadline installs it about an hour after it starts.

The first deadline turns declarative management on for that Mac. The page tells these apart:

- **Not used on this Mac yet**, or **Waiting for the Mac**: nothing is known to be wrong. The Mac answers when it is next awake and online.
- **This Mac takes no deadline**: it runs macOS 13 or earlier, is not supervised, or says it does not support it. The page gives the reason.
- **This Mac refused**: it answered with an error, which is shown. **Try again** asks once more.
- **On**: the page shows what is declared, whether the Mac accepted it, and what it says it is about to install.

Follow it under **Sent updates**. **Accepted by the Mac** means the Mac will enforce it, and **Installed** that the Mac reports that version or a newer one. **Failed** comes with the Mac's reason; the deadline stays in force until you withdraw it, so the Mac may still try again.

**Change the deadline…** replaces it. **Withdraw** takes it back, and needs no approval, because it only stops a restart. The Mac learns of either when it next checks in: until the page stops saying that it has not fetched the change, it may still go by the old deadline. mustra reminds it every 4 hours.

A deadline ends when the Mac leaves or enrolls again.

### Deadlines for several Macs

1. Open **Apple MDM → Macs**, and under **Send to several Macs** choose **Set a macOS update deadline**.
2. Enter the version and the deadline. It is one date and time, which each Mac reads on its own clock: Macs further east restart first.
3. Choose a computer group or the Macs, 200 at most, and **Preview**. Nothing is sent yet. The table shows for each Mac its time and time zone, the deadline it has now, and whether it would restart. A Mac is left out, with the reason, when it is not enrolled, is not supervised or too old, runs that version already, has another deadline, is not offered the version by Apple, or when the deadline is too close on its clock.
4. To change Macs that have another deadline, tick **Also change Macs that have another deadline** and preview again.
5. Untick the Macs you do not want, then choose **Set the deadline on … Macs**. The table then says what happened to each. Each Mac changed also has its own entry in the audit log, and one more entry lists the Macs left out.

**This is done once, for the Macs in the preview.** A Mac that joins the group later gets no deadline, and one that leaves the group keeps its own. To look after a group for good, make an [update policy](#keep-a-group-up-to-date).

An approval is for exactly the Macs that were ticked, also if the group changes or is deleted before somebody approves. The request names the first 20 and counts the rest. When it is approved each Mac is checked again: one that was given another deadline meanwhile keeps that one. If you may not act on one of the Macs, the whole request is refused.

**Withdraw update deadlines** works the same way and needs no approval. A deadline is withdrawn from every Mac you tick, whoever set it.

### Keep a group up to date

An update policy sets the deadlines by itself: for every new version, and for Macs that join the group later. It is for supervised Macs on macOS 14 and later that run the mustra agent, because only those are in a computer group.

1. Open **Apple MDM → Update Policies** and choose **New policy**.
2. Enter a name, the **days the person has** (1 to 60), and the **time** on each Mac's own clock.
3. Tick the computer groups. There is always at least one; a policy cannot mean every Mac.
4. Optionally limit the **weekdays** a deadline may fall on, add a web page that explains it, and allow **newer major versions**. Without that a Mac stays on the major version it runs.
5. Choose **Preview**. Nothing is saved yet. The table shows what the policy would do with each Mac now, and why it leaves some out.
6. Choose **Save and turn on**, or **Save paused**.

**At a deadline the Mac closes every app and restarts, and unsaved work is lost.** A policy goes on doing this for each new version, and nobody confirms each one.

**Which version.** The newest [Apple offers](#which-versions-apple-offers) to that model. mustra never guesses: a policy sets nothing while there is no list from the last 7 days, or for a Mac that has not said which model it is. Send that Mac **Device information**.

**Which deadline.** The first time of day, on an allowed weekday, that is at least the given number of days after the latest of these: the day Apple released the version, the time mustra first saw it on offer to that Mac under a policy, and the Mac's enrollment. When that is too close or past, because the policy was paused or another deadline was in the way, the person still gets 3 days, or the policy's days if those are fewer. If the Mac's time zone is not known, the days are counted on the clock furthest ahead in the world, so the person gets up to a day more.

**A newer version comes out before the deadline.** The Mac keeps the deadline it has, and gets the next one once it has installed that version. Otherwise frequent releases would put the update off for ever. Only when Apple drops the version does the newest take its place.

**What people decide comes first.** A policy never changes or withdraws a deadline somebody set. If you withdraw a policy's deadline from a Mac, no policy sets that version on it again; the next version it does.

**Several policies for one Mac.** The one made first decides, if it is on and may act on the Mac. The list is in that order, and the Macs of the other policy say which one decides.

**When a policy no longer applies, its deadlines go.** They are withdrawn, each with an entry in the audit log, when:

- the Mac leaves the group, or is no longer supervised;
- the policy is paused or deleted;
- one of its computer groups is deleted. That pauses the policy, also when it has other groups, until somebody chooses the groups again and turns it on;
- the person who saved it may no longer act on the Mac.

As with every withdrawal, a Mac may still install the update until it has fetched the change. After an edit, deadlines are worked out again if the days, the time, the weekdays, the web page or the choice of major versions changed.

**Whose rights.** Saving, previewing and deleting need `deploy.manage` and management rights over every endpoint in the groups, and all but deleting also the **mdm** action group. At each run the policy acts with the rights of whoever saved it last, as they are then, so a Mac that joins the group outside those rights is left out. If that person is gone, inactive or without `deploy.manage`, the policy stops, withdraws its deadlines and raises a notification; save it again to take it over. An API token can save a policy only paused.

**Approval.** Turning a policy on, and changing one that is on, waits for approval if an approval policy covers the **mdm** module. The approval policy's groups and number of devices are compared with the endpoints in the computer groups at that moment. The approval is for the policy, so the Macs and versions that follow need no other. Pausing and deleting need none.

The policies run every 15 minutes and after each change, and give at most 200 Macs a new deadline per run. **Macs** on a policy shows how each one stands. Every deadline is recorded in the audit log with the name of the policy, and is followed on the Mac's page like any other. While Apple MDM is off, policies set nothing.

### Which versions Apple offers

A Mac accepts a deadline for a version Apple does not offer, and then never installs it. So mustra checks the version against the list Apple publishes at `https://gdmf.apple.com/v2/pmv`.

- The server fetches the list once a day while Apple MDM is on, directly from Apple. The request says nothing about your Macs. Allow the server to reach `gdmf.apple.com` on port 443. Its certificate is issued by Apple's own root, which mustra brings along for this one address.
- The list is by model. A Mac says which model it is in its **Device information** up to macOS 26, and from macOS 15 on once update deadlines are on. Until then mustra can only tell whether Apple offers the version to any Mac, and says so.
- A version Apple does not offer to the Mac is refused. **Also when Apple does not offer this version** overrides that, for a test version for example.
- **Not offered by Apple** marks a deadline whose version Apple has since dropped, in the list of Macs and on the Mac's page. mustra does not withdraw it: choose a newer version or withdraw it yourself. An update policy replaces its own.
- When the list cannot be fetched, mustra uses the last one for 7 days. After that deadlines can still be set, and mustra says that the version was not checked.

### Update settings

For supervised Macs on macOS 15 and later you can set how macOS looks for updates by itself:

- **Hide new versions** for 1 to 90 days after their release: major versions, minor versions, and updates other than macOS.
- **Automatic downloads, macOS updates and security updates**: always on, always off, or left to the person. Automatic installation needs automatic downloads.
- **Reminders of a deadline**: all of them, or only those of the last hour and the restart countdown.

Choose **Set update settings…** on a Mac's page, or **Set update settings** under **Send to several Macs**; the preview, approvals and results are those of deadlines. New settings take the place of all the ones mustra set before, and a setting you leave empty stays with the Mac. **Remove update settings** gives them all back. They end when the Mac leaves or enrolls again, and a deadline and the settings do not change each other.

### Send an update as a command

1. Choose **Search for new updates**, and a few minutes later **Refresh the list**. The Mac searches in the background.
2. Choose **Install…** on an update, then what the Mac should do:
   - **Download only**.
   - **Download and tell the person**, who installs it when they like.
   - **Install later**: the person may postpone it. From macOS 12 you can limit how often, except for a major upgrade.
   - **Install now**, with a countdown before the restart.
   - **Install now and force the restart**: unsaved work is lost.
3. Confirm, and follow it under **Sent updates**. mustra asks the Mac how it stands every 4 hours for 7 days; **Refresh the list** asks now.

Here **Accepted by the Mac** means only that. An update counts as **Installed** when the Mac itself reports the new macOS version. Only an update the Mac has listed can be sent.

### The bootstrap token

A Mac with Apple silicon installs an update only when somebody types the password of a user who owns the disk, or when the Mac can fetch its **bootstrap token** from its MDM server. mustra keeps that token for each Mac, sealed in the credential vault. Only the Mac it belongs to gets it back; the console shows whether one is held and since when.

- macOS sends the token by itself, usually when a user with a password signs in after enrollment. To send it now, run `sudo profiles install -type bootstraptoken` on the Mac; `sudo profiles status -type bootstraptoken` shows whether it was sent.
- A Mac enrolled with mustra 1.17.0 or earlier does not know mustra keeps tokens. Choose **Renew identity** on its page; it learns it from the new enrollment profile.
- **Bootstrap token may authorise updates** on the Mac's page is the Mac's own setting. On a Mac with Apple silicon enrolled with a link, it may first have to be allowed in macOS Recovery: **Startup Security Utility → Reduced Security → Allow remote management of kernel extensions and automatic software updates**.
- Apple's documentation disagrees with itself on whether a Mac enrolled with a link, rather than through Apple Business Manager, may use the token. Try one Mac first. Without it, the Mac asks the person for their password.
- The token is forgotten when the Mac leaves, enrolls again, or is cut off by retiring its CA.

## The profile library

Under **Profile Library**, add `.mobileconfig` files, signed or unsigned. A profile with an MDM payload is refused: it would move the Mac to another server. Profiles can hold Wi-Fi passwords and certificates, so the library is visible only with `deploy.manage`.

Choose **Macs and history** on a profile to see:

- **Macs**: which have this version, which have an older one, which were sent it and have not confirmed, and how many never reported their profiles. It is what each Mac last reported: send **Installed profiles** to refresh it.
- **History**: who added or changed the profile, when, and the names of the settings that changed. Values are never shown, because a profile can hold passwords. Earlier versions of the file are not kept.

To change a profile, use **Upload a new version** there. It must have the same identifier. Macs keep the version they have until you install the profile on them again. An install that was waiting for approval when the profile changed has to be asked for again.

## Identity certificates

Each Mac proves who it is with a certificate that lasts about 13 months. Its expiry is on the **Macs** page. mustra renews it by itself from 60 days before, by sending the Mac its enrollment profile again with a new certificate and key, and tries again every 7 days if that fails.

- The Mac keeps using the old certificate until it has used the new one, so a renewal that fails leaves the Mac managed.
- **Renew identity** on a Mac's page renews it now.
- The Guide lists a Mac whose certificate expires within 30 days, or has expired. That usually means the Mac has been off for weeks, or that the renewal failed: its command history says why.
- A Mac whose certificate has expired can no longer talk to mustra. Remove the enrollment profile on the Mac and enroll it again with a new link.
- Keep the console's public URL and the push certificate's topic as they were when the Mac enrolled: macOS refuses a renewal that changes either.

## Replace the MDM CA

Replace it when its key may have leaked, or before it expires. It needs the same permissions as setting up.

1. Under **Setup**, choose **Replace the CA**. New enrollments and renewals use the new CA at once. The old one stays trusted, so no Mac is cut off.
2. Wait. mustra renews the Macs onto the new CA by itself as they check in, 25 every 15 minutes. Setup shows how many still use the old one, and which.
3. Choose **Retire the old CA**. The confirmation says how many Macs it cuts off. Those must have their enrollment profile removed and be enrolled again, and are shown as **Cut off: enroll again**.

Retiring cannot be undone. If the number of Macs changed while you were reading, nothing happens and you are asked again. Enrollment profiles downloaded before the change and not installed stop working too. A leaked key alone does not let anybody pose as a Mac, because mustra also checks that it issued each certificate itself.

## Not in this release

iPhone and iPad, Automated Device Enrollment (Apple Business Manager), declarative management of anything but macOS updates, and apps from Apple Business Manager are not supported yet.
