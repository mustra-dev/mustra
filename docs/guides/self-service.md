# Self Service
<!-- group: Deploy and patch; order: 32; pages: /catalog -->

Let people install approved software on their own computer, without a ticket. Every endpoint with the agent has a **Mustra Self Service** app; it lists the packages you offer to that endpoint.

## Before you start

- Offering packages and deciding requests needs **Deploy software and run actions** (`deploy.manage`).
- The package must have a published version. See [Deploy software](deploy-software.md).

## Offer a package

1. Open the package in **Deploy → Software Catalog**.
2. Tick **Offer in Self Service**.
3. Choose who sees it with the package's computer groups: no groups means every endpoint.
4. Choose whether Self Service follows the latest published version, or stays on one version you pin.
5. Save. The package appears under **Self Service → Offered packages**, and on those endpoints within a minute.

## Categories

People find software faster when it is sorted. **Self Service → Categories** lists the sections the window shows beside **All**: Browsers, Productivity, Communication, Developer tools, Utilities and Security to start with.

1. Add a category with a name and, if you like, an icon. Rename it, change its icon, move it up or down, or delete it from its row.
2. File a package under categories in its **Catalog settings** under **Deploy → Software Catalog**: tick as many as fit.
3. A package in no category appears under **All** and **Other**. The window only shows categories that something offered to that computer is in.

Endpoints see changes the next time the window is opened. Agents from before categories show one category per package.

## Requests

Tick **Endpoints outside its groups may request it** on a package, and people on other endpoints see it in Self Service with a **Request** button instead of **Install**. Their requests appear under **Self Service → Requests**. Choose **approve** to install it on that computer, or **deny**.

Approved one by mistake? Choose **revoke** on it. That computer can no longer install the package from Self Service, unless one of the package's groups offers it there too. A copy already installed stays; uninstall it from **Deploy** if it has to go. The request keeps showing who approved it and who revoked it, and the person may ask again.

## What people see

- **Windows:** **Mustra Self Service** in the Start menu and on the Desktop.
- **macOS:** **Mustra Self Service** in Applications.

They choose a package and **Install**. The window shows progress and the result, and the installation appears in **Deploy → Deployments** like any other.

A [maintenance window](deploy-software.md#maintenance-windows-and-templates) for software deployments applies here too. Outside it, a package with a published version is queued and installs when the window opens. A package that only has commands is refused, and the window says when to try again.

## Get help

The window has a **Get help** form. What people write there becomes an item in your [triage queue](triage.md), attached to the computer it came from.

- **What is sent:** what they wrote, which computer it is, and the name of the account signed in. The form says so. Nothing else about the person is collected.
- **Offline:** the request waits on the computer and is sent when it reaches your server, once.
- **What they see:** the window lists the requests sent from that computer with their state: received, being worked on, waiting or resolved. It does not show what a request said, because somebody else may use the computer next.
- **Limits:** a subject of 120 characters and 4000 for the description; 5 requests an hour and 10 a day per computer. The server takes no more than 25 a day from one endpoint.
- **Turn it off** under **Self Service → Help requests**. The form goes the next time a window is opened, and a request still on its way is discarded.

It needs agent 1.10.0. Older agents do not show the form.

## Make it look like yours

**Self Service → Self Service appearance** sets the name, logo, colours, a help link and the order of sections people see. Choose **Save and publish** to send it to endpoints, or **Discard changes**. The preview shows your own categories with example apps in them; the examples exist only in the preview. **Download appearance** and **Upload appearance…** move a look between servers.
