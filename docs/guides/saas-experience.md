# SaaS Experience
<!-- group: See your fleet; order: 28; pages: /saas -->

See how the web apps your people use every day perform in their browsers, scored per app, per endpoint and over time, from a browser extension that measures only the apps you list.

## Before you start

- Reading scores needs **See the fleet**; changing the app library, turning monitoring on and uploading the extension need **Manage settings**.
- Endpoints need an agent with SaaS monitoring, its Self Service listener on (the default), and Chrome, Edge or Chromium.
- Set the console's public URL (Administration → Settings → Agent identity): browsers download the extension from it.
- Force-installing an extension from outside the browser stores works on Windows machines joined to a domain or managed by an MDM, on Macs through an MDM profile, and on any Linux machine.

## Choose what is measured

1. Open **SaaS Experience → App Library**. A few common apps are there to start with.
2. Add, edit or delete apps. Each app is a name and its domains; a domain covers its subdomains, so `slack.com` includes `app.slack.com`. A domain can belong to one app.
3. Nothing outside the library is measured, and incognito windows never are. Only the app and the library domain that matched leave the browser, never a page's address, title or content.

## Pack and upload the extension

1. On a machine with the mustra source and Go, make a signing key once: `go run ./cmd/saas-extension-pack -genkey saas-monitor.pem`. Keep it safe: it decides the extension's ID, and every later version must be packed with it. Never upload it.
2. Pack the extension with the command shown under **SaaS Experience → Setup → Extension package**. It writes your console's update URL into it.
3. Upload the `.crx` file there. mustra checks its signatures and shows its ID and version.

## Install it in the browsers

1. Under **Setup → Force-install policy**, copy or download the policy for each platform: a `.reg` file for Chrome and Edge on Windows, a JSON policy file for Linux, and a configuration profile for your macOS MDM.
2. Deploy it the way you deploy other browser policies, for example with Group Policy, your MDM, or a mustra software package.
3. Where an `ExtensionInstallForcelist` policy already exists, add the entry to it instead of replacing it.

To let mustra do this on Windows and Linux, create an Enforce policy of the type **Browser extensions** and choose **Add the SaaS Experience extension**. See [Enforce settings](enforce.md#install-browser-extensions).

## Turn it on

1. Under **Setup → Monitoring**, tick **Measure the apps in the library** and save.
2. Within five minutes each agent registers the extension's native messaging host and hands the extension the library. Data appears once people use the apps; each browser sends every five minutes.
3. To measure only some endpoints, set **Which endpoints** to **Endpoints in chosen computer groups** and tick the groups. The other endpoints are told monitoring is off, and nothing they send is kept. What was measured of them before stays until it is too old.
4. If a chosen group is deleted, its endpoints stop being measured; monitoring never widens to the others. Setup shows the deleted group until you untick it.
5. To stop, untick **Measure the apps in the library**: agents remove the host registration and discard what was not yet sent.

## Read the scores

1. **Overview** ranks the apps, worst experience first, for the last 24 hours, 7 days or 30 days.
2. A score is 0 to 100: 30% time to first byte, 30% load time (both at the 75th percentile), 30% error rate (5xx responses and failed loads and requests) and 10% script errors per page load. 85 and above is good, 60 to 84 fair, below 60 poor. Fewer than 5 page loads gives no score. **View change p75** is how long a single-page app takes to show another view after a click. It needs extension 1.1.0 and agent 1.15.0, and is not in the score.
3. The fleet score covers every app's page loads together and always uses these thresholds, also when an app has its own.
4. Pick an app for its trend and its endpoints, worst first, to tell an app that is slow for everyone from one that is slow on some machines.

## Set an app's own thresholds

An app that is always slower than most can have its own idea of good.

1. Under **App Library**, edit the app. For each measure set what is good, what is poor, and its weight; the weights add up to 100, and 0 leaves a measure out.
2. Milliseconds go up to 20000. The browser counts timings in ranges, so thresholds on their edges (100, 200, 300, 500, 800, 1000, 1500, 1800, 2500, 3000, 4000, 6000, 8000, 12000, 20000) are exact, and others are estimates.
3. Scores are computed when you look, so past periods change too. **Use the defaults** puts the usual values back.
4. Alerts compare both periods by the new thresholds, and wait until an hour has been measured since the change.

## Get told when a score falls

While monitoring is on, each app's last hour is compared with its own week before, across the fleet and at each site (the site its endpoints were installed with).

1. A score 20 points lower raises a notification and a Guide item. It clears, with another notification, once half of the fall is won back.
2. When the whole fleet's score fell, you get one alert that names the sites that fell, not one per site.
3. The hour needs at least 30 page loads from two endpoints; below that nothing is judged.
4. Change the points and the page loads under **Setup → Monitoring**, or untick **Alert when an app's score falls**.

## Keep data for longer or shorter

Measurements are kept 30 days by default. Change **Keep measurements for** under **Setup** (1 to 365 days).
