# Wake-on-LAN
<!-- group: Manage endpoints; order: 15; pages: /endpoint, /agents -->

Wake endpoints that are asleep or shut down, so you can patch, deploy to or reach them without someone pressing the power button. mustra wakes a machine through other endpoints that are online on the same network: they send the "magic packet" for it, because the server is usually on a different network and cannot.

## Before you start

Wake-on-LAN is a feature of the machine, not of mustra. On each endpoint you want to wake:

1. In the **BIOS/UEFI firmware**, turn on the setting usually called *Wake on LAN*, *Power on by PCI-E* or *Remote wake up*. On many laptops and desktops it is off by default, and on some it works only when *Deep sleep* or *ErP* mode is off.
2. In the **operating system**, let the network card wake the machine:
   - **Windows:** Device Manager → the network adapter → **Power Management** → *Allow this device to wake the computer* and *Only allow a magic packet to wake the computer*; on the **Advanced** tab, *Wake on Magic Packet* = Enabled. Fast Startup can stop a shut-down machine from waking: turn it off if waking from shutdown fails.
   - **Linux:** `ethtool <interface>` should show `Wake-on: g`. Set it with `ethtool -s <interface> wol g`, and make it permanent through NetworkManager (`nmcli connection modify <name> 802-3-ethernet.wake-on-lan magic`) or systemd-networkd.
   - **macOS:** System Settings → Energy (or Battery) → *Wake for network access*. Macs wake from sleep, not from shutdown.
3. The machine must be on **mains power** and on a **wired** connection. Most Wi-Fi cards cannot be woken, and an unplugged laptop cannot be.
4. The endpoint must have reported its network inventory at least once while it was online: that is where mustra learns its MAC address and network.

## See which endpoints are ready

The **Network** tab of an endpoint's page has a **Wake-on-LAN** column for its wired cards:

- **Armed:** the card is set to wake the machine on a magic packet.
- **Not armed:** it is not. Turn it on in the operating system as above.
- **Unknown:** the operating system does not say. This is usual in virtual machines, and where the agent does not run as root.

The firmware setting cannot be read, so an armed card is not a promise. On Windows and macOS a change can take an hour to show. On a Mac the setting covers the whole machine. This needs an agent newer than 1.8.0; a dash means an older agent or a card that is not wired.

When you wake an endpoint whose card is not armed, the dialog warns you and sends the packet all the same. A schedule that wakes endpoints first works as before; its wake shows the same warning on the endpoint's page.

## Wake one endpoint

1. Open the endpoint's page. While it is offline, a **Wake** button is shown.
2. Choose **Wake**. The dialog shows whether it can be woken, which online endpoints will relay the packet, and on which network. If it cannot be woken, it says why.
3. Optionally change **Relays per endpoint** (default 2), **Count as not woken after** (default 10 minutes) and a **SecureOn password** if the network card is set to require one. Tick **Remember** to keep it, encrypted, for these endpoints: later wakes use it when the box is empty, and so do schedules that wake endpoints first. **Forget** removes it. Remembering needs `MUSTRA_CREDENTIAL_ENCRYPTION_KEY`.
4. Choose **Wake 1 endpoint**. The dialog follows the result until the endpoint checks in or the time runs out.

The endpoint's page then shows its last wake: who asked, when, and what happened. **Details** opens the full result.

## Wake several endpoints

1. Go to **Client Management → Client Status** and select the endpoints.
2. Choose **Wake**. Endpoints that are already online are listed and left alone.
3. Choose **Wake**. Each endpoint's outcome is shown separately.

The API also takes a computer group: `POST /api/wake` with `group_id` wakes the members you manage.

## Wake before a schedule runs

Set **Wake offline endpoints first** on:

- a patch schedule, under **Patch → Deploy & Schedule**;
- a software schedule, under **Deploy → Schedules** or in the deploy window with **Once**, **Daily** or **Weekly**;
- a playbook with a schedule.

When the schedule fires, mustra wakes its offline targets, waits the chosen number of minutes, then runs on every target that is online by then. Endpoints that could not be woken are skipped as usual. If none of the offline targets could be woken, it runs straight away rather than waiting for nothing. Starting a schedule or playbook by hand, or by a trigger, wakes nobody. The wake is done as the schedule's author, within their management rights, and needs their **Wake endpoints** permission.

## What the results mean

- **Can wake:** at least one online endpoint shares this endpoint's network.
- **Waiting:** the magic packet was sent; mustra is waiting for the endpoint to check in.
- **Woke:** the endpoint checked in after the packet was sent.
- **Didn't wake:** the packet was sent but the endpoint did not check in in time. Check its firmware, network card and power settings (see *Before you start*), and that it was asleep or shut down rather than unplugged.
- **No relay:** nothing could send the packet. The reason says which: no network inventory for the endpoint; no wired network with a MAC address; every online endpoint on an IPv6-only network has an agent too old to wake others there; no other endpoint has ever reported an address on its network; every endpoint on its network is offline; or the ones online are outside your management rights.
- **Send failed:** relays were found but none could send (for example an agent too old to relay; update it).

## How relays are chosen

A relay must be online and on exactly the same network as the sleeping endpoint (the same network address and prefix length). Container bridges, hypervisor networks, VPN tunnels and loopback are ignored, so two machines that both run Docker are not mistaken for neighbours. Among the candidates mustra prefers, in order:

1. an endpoint that has the sleeping machine's MAC in its own neighbour (ARP) table, which proves they share a network segment;
2. an endpoint behind the same router, because the same private network range at two offices is not the same network. Routers are compared by MAC address, since many networks have the same router address, and both endpoints need agent 1.10.0;
3. an endpoint at the same site;
4. an endpoint that is not known to be behind another router;
5. the endpoint heard from most recently.

An endpoint behind another router is asked last rather than left out, because the router may have been replaced while the machine slept. Routers that share one MAC address across many networks, such as VRRP pairs and hypervisor NAT, are not compared.

If the first relays cannot send, mustra asks the next ones. You can only use endpoints you manage as relays.

Each relay sends the packet three times to its network's broadcast address and to 255.255.255.255, on UDP ports 9 and 7, from its own interface on that network. A relay sends only magic packets, only to the networks it is on, and at most for 256 machines a minute.

A card with no IPv4 network is woken over IPv6: the relay sends the packet to every device on the link (`ff02::1`), out of its interface on the same IPv6 network. Only endpoints whose agent reports that it can do this are asked, which needs an agent newer than 1.8.0 on the relay. The sleeping endpoint can have an older one.

## Let the server send as a last resort

**Administration → Agent Behavior → Wake-on-LAN** has one setting: let the server send a directed broadcast itself when no endpoint on the network can relay. This works only if the server is on that network, or if the routers in between forward directed broadcasts to it, which most do not by default. It is off until you turn it on.

## Limits

- On IPv6-only networks, the server must know which network each endpoint is on. A DHCPv6 address comes without one (/128); agents from 1.13.0 read it from the routing table, older ones cannot be matched then. Neither can an endpoint with only a link-local address, or one whose router does not announce the network as on-link. The server fallback is IPv4 only.
- A machine on a network with no other managed endpoint cannot be woken unless the server fallback reaches it.
- Endpoints in inventory-and-patching mode can relay: sending a magic packet runs no code.
- Waking needs the **Wake endpoints** permission (`endpoints.wake`). Every wake request is recorded in the audit log before anything is sent. Changing the server setting needs **Manage settings**.

## Check it worked

The run's result in the dialog, or the endpoint page's **Last wake** line, shows **Woke** once the endpoint has checked in. The audit log lists `endpoint.wake` with the requester, the number of endpoints and the run ID.
