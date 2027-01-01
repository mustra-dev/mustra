# Connect an AI client
<!-- group: Run mustra; order: 65; pages: /settings -->

GitHub Copilot, Claude, ChatGPT and other AI clients that speak MCP can read your fleet through mustra and ask for changes to it. A client never changes anything itself: what it asks for waits until a person approves it.

There are two ways to connect one: with a token you give it, or by signing in from the client. Use a token where the client accepts one; use signing in for those that do not, such as custom connectors in Claude and ChatGPT.

## Create a token for the client

You need **Manage settings** (`settings.manage`).

1. **Administration → API Tokens**, under **New token**.
2. Give it a **Name** after the client ("Copilot in VS Code — Sam") and an expiry in **Expires in (days)**.
3. Tick **See the fleet** (`fleet.read`). For a client that only reads, tick nothing else.
4. For a client that may also ask for changes, add **Deploy software and run actions** (`deploy.manage`, for playbooks and packages) or **Manage patches** (`patches.manage`), or both.
5. Tick **MCP only**. The token then works on the MCP endpoint and nowhere else, so a client holding `deploy.manage` can ask to deploy but cannot deploy.
6. Choose **Create token** and copy the token. It is shown **once**.

To change a token later, choose **edit** on its row: you can change its name and permissions and turn **MCP only** on or off. **revoke** stops it at once and keeps the audit trail of what it did.

Give each client and each person their own token, so one can be revoked without the others, and the audit log names who asked.

## Add mustra to the client

**Connect an AI client**, below API Tokens, shows this console's endpoint (`https://mustra.example.com/api/mcp`) and a configuration to copy for each client:

- **VS Code and GitHub Copilot:** a `.vscode/mcp.json` that asks for the token once and keeps it in VS Code's secret storage.
- **Claude Code:** a `claude mcp add --transport http` command that reads the token from `MUSTRA_TOKEN`.
- **Claude Desktop:** a `claude_desktop_config.json` entry using the `mcp-remote` bridge.
- **ChatGPT and the OpenAI API:** a remote MCP tool for the Responses API. OpenAI connects from its own servers, so the console must be reachable from the internet over HTTPS.
- **Other clients:** the endpoint and header, for anything that speaks MCP over Streamable HTTP.

Pick the client, then choose **Copy** beside the configuration. The endpoint has its own **Copy** button.

## Connect by signing in

An administrator turns this on once. It is off by default.

1. Check the console's public URL under **Administration → Settings → Agent identity**. Clients are sent there, and it has to be https.
2. **Administration → API Tokens → Connect an AI client**, tick **Let people connect a client by signing in**.

Then each person connects their own client:

1. In the client, add mustra's address, `https://mustra.example.com/api/mcp`, as a custom connector or remote MCP server. In Claude Code, run `claude mcp add --transport http mustra https://mustra.example.com/api/mcp`, then `/mcp` to sign in.
2. The client opens mustra in the browser. Sign in as usual, with your second step if you use one.
3. Read the page. It shows what the client calls itself, who publishes it, and where your browser goes next. **Only allow a client you started connecting yourself, just now.**
4. Choose what it may do: **Read only**, or **Read, and ask for changes**. Then choose **Allow access**.

A client connected this way:

- Reaches the MCP endpoint and nothing else.
- Never has more access than you have at that moment. If your account is disabled or a role is taken away, that counts from the client's next call.
- Signs in again after 30 days without use, and after 180 days at the latest.
- Appears under **Preferences → Connected AI clients**, where you can disconnect it. Administrators see and disconnect everybody's under **Connect an AI client**.

Turning the setting off stops all of them at once. Turned on again, those not disconnected in the meantime work again. The audit log has every client that registered, was let in, refused or disconnected, as `mcp_oauth.*`.

If it does not work:

- Clients on the web (Claude, ChatGPT) connect from their own servers, so the console must be reachable from the internet. A sign-in page in front of the console, such as an access proxy, has to let `/api/mcp`, `/.well-known/oauth-*`, `/oauth/token`, `/oauth/register` and `/oauth/revoke` through.
- Use the console's public URL in the client, not another name or address for the same server.
- "This client is not registered here": remove the connection in the client and add it again.
- Clients that return to a private address such as `myapp://` are not supported. Give those a token.

## What a client can read

What a token may see, the client may see, and no more: the tools answer through the same routes as the console, with the same permissions and content sets.

- **Endpoints:** `list_endpoints` (by name, IP, OS, site, group or online state), `get_endpoint` (facts, attributes, recent actions), `get_sensor` (any sensor's last cached answer), `list_groups`.
- **Questions across the fleet:** `ask_question` reads up to eight fields in one table, like Interact, from the last cached readings. With `live` it first asks the online endpoints for their processes, services, installed apps or patches, waits up to 20 seconds, and says how many answered.
- **What is outstanding:** `get_needs_attention` (the Guide queue), `list_vulnerabilities`, `get_hardening` (benchmark scores and failing checks), `list_enforce_drift`, `list_pending_updates`, `list_notifications`. `list_vulnerabilities` names the endpoints whose packages were not looked up, and `list_pending_updates` counts those that have never checked: both are unknown, not clean. `list_enforce_drift` takes a policy by its ID or name.
- **What was done:** `list_deployments` and `get_deployment`, with each device's own result, so failed, timed out and no response stay apart.
- **What can be run:** `list_playbooks`, `list_packages` (with the platforms and parameters of the published version, and whether the package is disabled).
- **Containers:** `list_containers` and `list_container_changes`.

Lists are limited (200 rows unless the client asks for fewer or more, up to 1,000) and say when they were cut short.

Each token may make 120 tool calls a minute, of which 6 may be live questions, and file 10 requests for approval a minute. Past that, the client is told how long to wait.

## What a client can ask for

- `request_playbook_run`: run a playbook, on the endpoints it targets or on some of them.
- `request_package_deployment`: install, update or remove a catalog package, or run an action package, on named endpoints.
- `request_patch_deployment`: install pending updates on named endpoints, optionally only some packages.

Each one checks the request as the action would (the token's permission, your management rights, the module's action group, the package's content set) and then files an approval request. The client gets its ID and a link to tell you about. It is not done until somebody else approves it under **Access → Approvals**, or from the link:

- The person who asked cannot approve it, through the console or any of their tokens. Approving needs **Decide approvals** (`approvals.decide`).
- A request from a client always waits for approval, even when its token is **Approval-exempt**.
- Approving runs it as the token that asked, with what that token may do then. A token revoked in the meantime runs nothing. The same goes for a client connected by signing in.
- Nobody deciding within eight hours expires it.
- A playbook, package or computer group can be named or given by ID. When several share the name, the client is told their IDs and nothing is filed.
- A package or patch request always names its endpoints; none targets the whole fleet. A playbook whose computer group was deleted cannot be requested.

## The assistant in the console

To ask questions inside mustra itself, with a model you connect, use the Assistant instead. It uses the same tools, runs them as the signed-in person, and its requests for changes wait for approval the same way. An administrator sets it up under **Administration → AI**; see [Ask the assistant](assistant.md).

## Keep in mind

Endpoint values (hostnames, process names, alert text) and release notes are written by endpoints and third parties. mustra tells the client to treat them as data, but read what a client asks you to approve before you approve it.
