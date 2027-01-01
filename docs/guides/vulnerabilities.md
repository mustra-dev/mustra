# Vulnerabilities and risk
<!-- group: Secure; order: 40; pages: /risk -->

Find which endpoints have known vulnerabilities, which of those attackers are actually using, and fix them by package.

## Before you start

- Reading findings needs **See the fleet**. Scanning and deploying fixes needs **Manage patches** (`patches.manage`).
- The operating-system scan covers the packages of these distributions:

  | Distribution | Needs |
  | --- | --- |
  | Debian, Ubuntu, Alpine, Wolfi | Any agent |
  | Red Hat Enterprise Linux 7 and later, Rocky Linux, AlmaLinux, SUSE Linux Enterprise 12 and later, openSUSE, Amazon Linux 2023 | Agent 1.13.0 |
  | Oracle Linux 8, 9 and 10 (with the Unbreakable Enterprise Kernel), Fedora | Agent 1.13.0 |
  | Packages from EPEL on Red Hat Enterprise Linux, Rocky Linux, AlmaLinux, CentOS and Oracle Linux | Agent 1.13.0 |

  Not covered, and marked so on the endpoint:
  - **CentOS Stream's own packages.** CentOS publishes no security advisories. Red Hat's are about Red Hat's builds: Stream gets some fixes earlier and others later, under versions of its own, so comparing the two would report flaws that are fixed and miss ones that are not. Packages from EPEL are checked.
  - **Amazon Linux 2**, whose support has ended.
  - **Packages of other vendors**, such as Docker's or Microsoft's own repositories. They are counted and named.
- On every platform, including Windows and macOS, the libraries found inside installed software (see [Components inside software](#components-inside-software)) are checked too. Windows and macOS endpoints show as *not scanned* in **Levels**; use [Threat briefings](threats.md) and [Patch endpoints](patching.md) for their operating system.

## Run a scan

1. Open **Vulnerabilities**.
2. Choose **Scan now**. The server compares every reported package against public advisories (OSV, and Debian's, Ubuntu's, Amazon's, Oracle's and Fedora's own). It takes a minute or two. The first time a Fedora endpoint or a package from EPEL shows up, reading Fedora's advisories takes several minutes longer; until then the endpoint is marked as not matched, and a second scan starts by itself.
3. Scans also run automatically; the page shows when the last one finished.

## Read the results

- **Endpoints not fully checked** are named above the list, with the reason: no source covers the distribution, the release or a package's vendor, the advisories could not be fetched, or the agent is too old. No findings there does not mean no vulnerabilities.
- An endpoint whose only gap is another vendor's packages keeps its level in **Levels**, with those packages named beside it.
- **Vulnerabilities** lists each finding: the CVE, the package, the severity, how many endpoints have it, and two signals of real-world risk:
  - **KEV**: the U.S. CISA catalogue of vulnerabilities known to be exploited. A KEV badge means attackers use it now.
  - **EPSS**: the probability it is exploited in the next 30 days.
- **Devices** lists each endpoint with its counts by severity.
- **Exploitability** narrows the list to findings in KEV or with an EPSS of 1% or more. Start here.
- **Levels** gives each endpoint one vulnerability level from its latest scan, and flags operating systems past their vendor's end of security support.

The count tiles above each table are filters. On **Vulnerabilities**, a severity tile puts `severity:critical` (or the level you pressed) in the search box. On **Exploitability**, a tile narrows the table to the known-exploited vulnerabilities, those used in ransomware, or those flagged by EPSS alone; **Endpoints carrying one** lists those endpoints with their CVEs. On **Levels**, a tile shows only the endpoints at that level. Press the tile again, or **Show all**, to go back. Tiles with a count of zero do nothing.

**Refresh feeds** on **Exploitability** downloads the KEV catalogue and EPSS scores again now, instead of waiting for the next scheduled fetch.

Ubuntu findings are graded by Ubuntu's own priority, which reflects how the flaw affects Ubuntu as shipped; *negligible* ones are set aside. On Red Hat Enterprise Linux, findings that extended support (EUS and the like) has already fixed for that minor release are set aside too. SUSE's take the rating of the worst CVE they fix, and so do Fedora's that have none of their own. Choose a finding to open its advisory at the distribution. Of several installed kernels, only the running one counts.

**If you compare with `dnf updateinfo`:** on Fedora and for EPEL, mustra can list more. `dnf` only knows the latest update of each package, so a security update followed by an ordinary one is missing there. On Oracle Linux, advisories for a newer line of the Unbreakable Enterprise Kernel than the one installed are left out.

## Be told by email

Mustra can email you new findings as scans find them, and a regular report of all of them.

1. Under **Administration → Email**, enter your SMTP account and choose **Send test email**.
2. **For new findings:** under **Administration → Integrations**, choose **Add integration**, type **Email**, and tick **New vulnerabilities**. **Minimum severity** picks how much you get:

   | Minimum severity | You get |
   | --- | --- |
   | **error** | Critical findings, and anything in CISA's KEV catalogue |
   | **warning** | High and above |
   | **notice** | Medium and above, and anything not rated yet |
   | **info** | Everything |

   Each scan sends at most one digest per severity level, and each finding is announced once per endpoint, and again only if it becomes more severe. The first scan after upgrading takes stock of what is already there without sending anything, and so does the first one that can look up an endpoint. New findings in [container images](containers.md#find-vulnerable-software-inside-images) come in digests of their own, once per image. An actively exploited vulnerability that [Threat briefings](threats.md) finds in the fleet is sent as well, as critical. To change the wording, see [Customize your emails](administration.md#customize-your-emails).
3. **For a regular list:** under **Reports**, add a section with the **Vulnerabilities** source and set **Deliver to** to **Email**. To keep it to the worst, filter on `severity` containing `critical`, or `kev` containing `true`.

## Fix them

1. Open **Remediation**. Findings are grouped by the package that fixes them, with the fixed version and the endpoints affected. For a library inside other software, **Applications** names the software to update, its version, and a newer one if the endpoint or your catalog offers it.
2. Choose **Deploy fix to affected endpoints now**, or **Schedule…** to do it in the next maintenance window.
3. Patch lists, block lists and maintenance windows apply, exactly as for any patch deployment.
4. Scan again afterwards; fixed findings drop off.

## Components inside software

Applications bring their own libraries: a Java service ships its jars, a web app its `node_modules`, a Python tool its virtualenv, a PHP site its Composer packages, a Go program its compiled-in modules. Your package manager does not know about them, so OS patching never updates them. Each agent scans its disk once a day for them and keeps a software bill of materials (SBOM).

**Find which endpoints have a library**

1. Open **Vulnerabilities → Components**.
2. Type the name in **Component**, for example `log4j-core`.
3. Optionally narrow it: an **Ecosystem**, a **Version** range such as `<2.17.1` or `>=2.0 <2.17.1`, a computer group under **Endpoints**, or **With findings** for vulnerable ones only.
4. Choose **Search**. Choose a row to see every endpoint and path it was found at, and its open findings.

**In container images** below lists what the same search finds inside the images of running containers, with the endpoints and containers that run them. Here the images' distribution packages, such as `openssl`, are searched too. None of it is installed on the endpoint itself: choose the image to see what to do.

**See one endpoint's components:** open the endpoint and choose the **Components** tab. *Part of* tells you which application, archive or virtualenv to update.

**Scan again now** (needs **Manage patches**): choose **Rescan** on either page. Endpoints scan in the background at low priority and report within a few minutes; refresh the page afterwards. An agent older than this release answers that it cannot scan; upgrade it.

**Export an SBOM**

1. On the endpoint's **Components** tab, or on **Vulnerabilities → Components** for the selected group or the whole fleet, choose **Export CycloneDX** or **Export SPDX**.
2. The file includes the endpoint's OS packages as well. The CycloneDX file also carries the open findings. Retired endpoints are left out, and an endpoint whose scan stopped early or never ran carries a note that says so.

**Read component findings:** they appear in the **Vulnerabilities** table with an **SBOM** label and the ecosystem. Fix them by updating the application that bundles the library (its owner in *Part of*), not with **Deploy fix**: a patch deployment cannot replace a file inside another program. Scan again afterwards and they drop off.

**Limits to know**

- A scan stops after 15 minutes, 3 million files and folders or 25,000 components. The tab says so when it stopped early; narrow the roots on that endpoint if it happens every day.
- Network drives and virtual filesystems are never scanned. On Linux, temporary folders, caches and container storage are skipped. What is inside the images of running containers is under [Containers](containers.md#find-vulnerable-software-inside-images), not here: it is fixed by a newer image.
- Copies the Linux distribution installed under `/usr` are listed but not checked against advisories; the distribution's own tracker covers them through the OS package. With agent 1.12.0 the same goes for software macOS keeps on its sealed system volume, and for files on Windows that only Windows' own installer service can write.
- Rust programs are read only if they were built with `cargo auditable`. Conda packages are listed but not checked, because OSV has no Conda advisories.
- PHP, Rust and Conda components, `yarn.lock` and `pnpm-lock.yaml` need an agent newer than 1.8.0.

**Choose what is scanned, and how often**

1. Open **Deploy Agents → Profiles** and edit or create a profile for the endpoints.
2. Under **Component scan**, pick how often it runs, or **only on request**.
3. List the **folders** to search and the **folders or patterns** to leave out, one full path per line. One profile can hold Linux and Windows paths; each endpoint uses its own. `default` on its own goes back to the platform's folders.
4. Save. The next scan uses it; choose **Rescan** to see the result now.

On a single host, use the agent's `--sbom-roots`, `--sbom-exclude` and `--sbom-interval` (or `MUSTRA_SBOM_ROOTS`, `MUSTRA_SBOM_EXCLUDE`, `MUSTRA_SBOM_INTERVAL`). A folder list or interval set there wins over the profile, and exclusions from both apply.

## An endpoint's operating system is out of support

**Levels** marks it **OS end of life**. Its vulnerabilities will never be fixed by patches; it needs an upgrade to a supported release. The **Upgrade OS release** example action in the repository's `docs/examples/actions` moves Ubuntu, Debian and Alpine to their next release.

## Mark how important an endpoint is

Under **Performance → Risk Score**, set an endpoint's **criticality** (for example a domain controller as critical). It raises the endpoint's risk score so its findings sort higher. Setting it needs **Manage patches**.
