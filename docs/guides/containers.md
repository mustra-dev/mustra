# Containers
<!-- group: See your fleet; order: 27; pages: /containers -->

See every Docker and Podman container across your endpoints, and which images have an update. mustra only reports: it does not pull images or restart containers.

## Before you start

- Reading needs **See the fleet**.
- Install the agent on each container host, and upgrade existing agents. Containers are read on Linux, on Windows (Docker, agent 1.11.0), and on Macs where Docker's default socket is turned on.
- Each host needs HTTPS access to the registries its images came from. For a private registry, the mustra server needs it instead.

## Find what needs updating

1. Open **Containers**. Containers with an update are listed first.
2. Turn on **Only containers with an update** to hide the rest.
3. Read the line under the status. **What changed** opens the project's release notes, when the image says where its project lives. A version tag shows what it could move to, such as the newest in its major version and the newest overall. Otherwise it says why the status is what it is.
   To see one endpoint's containers, open its **Containers** tab.
4. Update the container your usual way. The page catches up on the agent's next checks, up to about seven hours later.

## What each status means

| Status | Meaning |
| --- | --- |
| **Update available** | The tag now points to a different image, or a newer version tag exists. |
| **Up to date** | The registry confirmed the image is current, and no newer version tag exists. |
| **Could not check** | The registry refused or did not answer. Private images show this until you [store a login](#check-a-private-registry). |
| **Not checked** | There is nothing to compare: the image was built locally or is pinned by digest, the first check has not run, or checks are off. |

## Check a private registry

Endpoints ask registries without a login. Store one, and the mustra server checks that registry's images itself. The login never goes to an endpoint.

1. Create a user or token at the registry that can only read.
2. Open **Containers → Registry logins**. You need **Manage settings** and **Manage integrations**.
3. Enter the registry as your image names give it, such as `registry.example.com:5000`, `ghcr.io` or `docker.io`, with the user name and the password or token.
4. Choose **Save login**. The first check starts at once, and its result shows in the list.

If the check fails, the reason is beside the registry:

- **Internal address:** add the registry's host under **Administration → Network Allowlists**.
- **Certificate:** the server has to trust the registry's certificate. Registries without HTTPS are not checked.
- **Signs in at another host:** the login is only ever sent to the registry you entered it for (and, for `docker.io`, to Docker's own sign-in service). Registries that sign in elsewhere, such as GitLab's, are not supported yet.
- **Login refused:** save it again with the right one. After a refusal the server waits an hour before it tries again, so it does not lock the account.

The password is stored encrypted and cannot be read back. Deleting the login stops its use at once.

## Containers people run themselves

With agent 1.11.0, Linux hosts also list containers in users' own engines (rootless Docker and Podman), while that user's engine is running. The row names the user. Treat those rows as that user's word: they control the engine, so they can make it say anything.

## Use the data elsewhere

- **API:** `GET /api/containers?update=update_available` returns the same list, for a script to act on.
- **AI agents:** see below.
- **Computer groups and Interact:** use the fields such as `containers.update` and `containers.image`.

## Stop registry checks

**For a group of endpoints:** open **Deploy Agents → Profiles**, edit or create a profile for the group, set **Container update checks** to **off** and save. This needs an agent newer than 1.8.0; **Client Status** marks the ones that need an upgrade. **leave alone** changes nothing; **on** undoes an earlier **off**.

**On one host:** start the agent with `--no-container-update-checks`, or set `MUSTRA_NO_CONTAINER_UPDATE_CHECKS=1`, which a profile cannot undo.

Either way the inventory stays, no registry is contacted, and the containers show **Not checked** from the next report.

## Connect an AI agent

An AI agent can ask mustra which containers have updates outstanding, read their release notes, and see pending OS updates beside them, over mustra's MCP endpoint. See [Connect an AI client](ai-clients.md) to set one up.

The container tools only read. `list_containers` filters by update status, hostname or endpoint, and shows each container's compose file. `list_container_changes` returns the release notes between the running version and the newer one, for images that name their GitHub repository. `list_pending_updates` returns each endpoint's pending operating system and package updates. mustra does not pull images or recreate containers for the agent.
