# Dashboards and reports
<!-- group: See your fleet; order: 24; pages: /dashboards, /reports -->

Build dashboards to watch what matters to you, raise alerts when a number crosses a line, and send scheduled reports to people who never sign in.

## Before you start

- Reading and building your own dashboards needs **See the fleet**. Shared dashboards you did not create can be edited by their owner or someone with **Manage settings**. Custom alerts need **Manage settings**.
- Anyone who can see the fleet can read reports and their renderings. Creating, changing, previewing and sending reports needs **Manage settings** (`settings.manage`).

## Build a dashboard

1. Open **Dashboards** and choose **New dashboard**. Give it a name and description.
2. Choose **Add a panel** for each chart. A panel has:
   - a **source**: endpoints, vulnerabilities, patches, compliance results, software components, a saved question, and others;
   - what to **group by** (for example operating system), or a **filter** (for example severity equals critical);
   - a **chart**: number, bar, stacked bar, donut, area over time or table;
   - optionally, computer groups to limit it to.
   A saved question for one value, such as the operating system, answers with a row for each value and how many endpoints gave it. A donut, a bar or a report's **Count by** adds up those endpoints; a number counts the different values.
3. Choose **Preview** to check a panel, and **↑**/**↓** to order them.
4. Tick **shared** if everyone should see it, and choose **Save dashboard**.

An area panel draws the values recorded for the whole panel, so while the dashboard is filtered by a computer group it shows only the present one. Changing what a panel counts (its source, question, filter or computer groups) starts its history again; changing its title, chart or width does not.

Choose **Show on Home** to put a dashboard on your Home page, or **Add to Home list** to keep it one click away there. **Clone** copies a dashboard to change it.

Ready-made dashboards are included; open them from **All Dashboards** (or **All dashboards** on Home).

## Raise an alert from a number

1. **Dashboards → Alerts → New alert**.
2. Choose a panel and a threshold, for example "critical vulnerabilities greater than 0".
3. Choose **Save alert**. When the number crosses the line, an item appears in **Guide**. **Evaluate now** checks it immediately.
4. To be told outside the console, add a channel under [Administration → Integrations](administration.md) (Discord, Slack, Microsoft Teams, email, a webhook, and others) with **alert** among its events. Each alert sends one message when it starts holding and one when it clears, not one every evaluation. The integration's minimum severity applies: an alert's **critical** is sent as critical, **high** as error, **medium** as warning, **low** as notice.

## Send a report

A report is a page of tables and charts, rendered on a schedule or by hand, and kept in mustra or delivered by email, to a webhook (Discord, Slack or a plain POST), to syslog, or to a file on the server.

1. Open **Reports**. Under **New report**, give it a **Name** and a **Description** (the line under the title).
2. Under **Sections**, choose **Add a section** for each part: its **Data** source (or a **Saved query**), what to **Count by** (blank for a table), the **Columns**, a filter (**Only rows where this column… contains**, prefix `!` to exclude) and a **Row limit**. **Start from** fills in a whole report from a template (**Weekly fleet health**, **Patch status**, **Security posture**, **Changes and deployments**) that you can then change.
3. Choose the **Schedule**: **Only when run by hand**, **Daily** or **Weekly**. A schedule asks for the time (**At**) and its **Time zone**, which starts as your browser's, and weekly also for the **Weekday**. The time stays the same when that zone's clocks change to or from summer time, and the report is dated in that zone. One from before server 1.56.0 is in UTC and runs as it did until you edit it and choose another zone.
4. Choose **Deliver to**:
   - **Nowhere — read it here** keeps the rendering in mustra only.
   - **Email**: put addresses separated by commas in **Email addresses**; **Send it to me** adds your own when your account has one. Email must be set up under [Administration → Email](administration.md) first. **Customize this report's email** lets you override the subject, plain text and HTML for this report; leave them blank to use the wording from Administration → Email.
   - **A file on the server**: a directory ending in `/` for a timestamped file per run, or an exact path to overwrite. Use `/var/lib/mustra/output/`, which survives a redeploy.
   - **A webhook**: the **Webhook URL**, and a **Webhook style** of **Discord**, **Slack** or **Plain POST**. Webhooks get a text digest, not the full document.
   - **Syslog**: `udp://host:port` or `tcp://host:port`. The text digest is sent.
5. Leave **Enabled** ticked and choose **Save report**, or **Save and send now** to save it and deliver the first one straight away.
6. On the report's row, **Preview** renders it now without sending it; **Run & send** renders and delivers it now.

**Renderings** keeps every report that was produced, so you can see exactly what someone received. Choose **Open** on one to read it; **Download as HTML** saves a copy.
