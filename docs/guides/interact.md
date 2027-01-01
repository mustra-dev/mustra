# Ask questions of your fleet
<!-- group: See your fleet; order: 20; pages: /interact -->

Interact answers questions like "which machines have Chrome older than version 120" or "who is signed in on the finance laptops", across every endpoint, in seconds, and lets you act on the answer.

## Before you start

- Asking questions needs **See the fleet**. Acting on the answer needs the permission for that action: **Deploy software and run actions** (`deploy.manage`) to deploy, **Manage patches** (`patches.manage`) to patch, **Manage computer groups** (`groups.manage`) to save a group.

## How questions are answered

Most questions are answered from the **inventory** mustra already holds: what each endpoint last reported. That is instant and includes endpoints that are offline. Each answer shows how old the data behind it is.

When you need what is true right now, tick **Ask live (processes, services, apps, patches)** before you run the question. Online endpoints are asked for those sensors directly, waiting up to 20 seconds; other sensors, and endpoints that do not answer in time, come from the inventory. An endpoint's own page can also refresh its processes live.

## Ask a question

1. Open **Interact** (or use the **Query** box on Home, or the question icon in the search bar).
2. Type a question. It reads `get <fields> from all machines`, optionally followed by `with <field> <comparison> <value>`:
   - `get hostname and os from all machines`
   - `get installed_apps.name and installed_apps.version from all machines with installed_apps.name contains Chrome`
   - `get hostname from all machines with patches.count greater_than 5`
   - `get hostname and sbom.name[contains log4j-core] and sbom.version from all machines`
3. Choose **Run**.

The `sbom` fields (name, version, ecosystem, license and count) are the [software components](vulnerabilities.md#components-inside-software) each endpoint's inventory scan found: libraries and applications, not only installed packages. They work in questions, and in the reports, dashboards and exports that use a saved one, but not in the rules of a computer group. Put a condition in brackets, as above, to see only the components that match it.

With conditions on a sensor that reports many records (installed applications, say), tick **Conditions for each sensor must match the same record** so that the name and version in your conditions must belong to the same application. **Result view** chooses between a summary per endpoint and one row per record of a sensor.

Comparisons are `equals`, `not_equals`, `contains`, `starts_with`, `ends_with`, `greater_than`, `less_than`, `exists` and others; the builder lists them all. If you are not sure what to type, choose **Build query**. It is a form: pick the fields to **get**, then add **where** conditions, and it writes the question for you.

`exists` and `not_exists` ask about the one field you name: `directory.domain not_exists` finds endpoints that reported their directory and are in no domain. An endpoint that never reported the data matches neither.

`computer_group not_equals Web` finds every endpoint outside that group, those in no group at all included.

## Read the answer

- Ask for one field and identical answers collapse into a counted row, with the number of endpoints that gave it. Ask for several and you get a row per endpoint.
- **Merge a column** adds another field to the answer you already have; type it and choose **Add**.
- Sort, filter and choose columns from the table's own headings.
- **Export CSV** downloads the answer.

## Act on the answer

1. Pick rows: tick a row's box, shift-click another row to pick everything between, or choose **Select all shown** (or the box in the heading). The bar above the table says how many rows and endpoints are selected, and how many of them a column filter is hiding; hidden rows stay selected and are acted on too.
2. Choose what to do with them:
   - **Drill down into these endpoints** asks a follow-up question of just those endpoints.
   - **Deploy action…** runs a package or action on them. See [Deploy software](deploy-software.md).
   - **Apply patches…** patches them. See [Patch endpoints](patching.md).
   - **Save as computer group…** makes a static computer group of them, named as you choose.
   - **Clear selection** starts again.

The action runs on the endpoints behind the rows you selected, not on whatever matches the question later.

## Save a question

1. After running it, choose **Save this query**, and give it a name and description.
2. Find it under **Saved Queries**: **run** it again, **open in builder** to change it, or **delete** it.
3. A saved question can feed a dashboard panel or a report.

**Query History** keeps the questions you ran recently.

## If something goes wrong

- **A field returns nothing:** the sensor behind it may not run on that operating system, or has not reported yet. **Sensors → Fleet Coverage** shows which endpoints report each sensor and how fresh it is.
- **The count seems low:** offline endpoints answer from their last report; endpoints that have never reported a sensor cannot answer about it.
