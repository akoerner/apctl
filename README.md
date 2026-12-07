# apctl

Android-style Wi-Fi hotspots for Linux. Run one or more hotspots on the same card that keeps your Wi-Fi connection, and decide per hotspot whether clients get no internet, the uplink, or your VPN (WireGuard, OpenVPN, Tailscale and others). Comes with a GTK 4 GUI, a tray icon and a CLI.

<p align="center">
  <img src="docs/screenshots/main.png" width="420" alt="Main window: two hotspots running, one expanded to show VPN routing, ad blocking, uplink, connected clients and the QR code and WPS buttons">
  <img src="docs/screenshots/main-dark.png" width="420" alt="The same window in dark mode">
</p>

Each hotspot gets a switch, a security rating and an expandable panel with its routing, ad blocking, network details and connected clients (with copy buttons and one-click address reservation). The tray menu offers the same switches, routing and QR codes without opening the window.

<table>
  <tr>
    <td align="center"><img src="docs/screenshots/stats.png" width="400" alt="Ad blocking statistics: totals, a stacked bar chart of allowed and blocked queries over 24 hours, and top blocked domains"><br><sub>Ad blocking statistics</sub></td>
    <td align="center"><img src="docs/screenshots/adblock.png" width="330" alt="Ad blocking settings: update interval, block lists with switches, allow lists"><br><sub>Block and allow lists</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/editor-network.png" width="400" alt="Profile editor: network name, security mode with a live strength badge, password, WPS"><br><img src="docs/screenshots/editor-radio.png" width="400" alt="Profile editor radio section: the Wi-Fi interface with a badge saying it can share its connection"><br><sub>Profile editor with live security rating and Wi-Fi sharing check</sub></td>
    <td align="center"><img src="docs/screenshots/qr.png" width="260" alt="QR code dialog with the network name and password and copy buttons"><br><sub>Join by QR code</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/usage.png" width="400" alt="Data usage window: download and upload per hour for each hotspot, with a bar per device"><br><sub>Data usage per hotspot and device</sub></td>
    <td align="center"><img src="docs/screenshots/device-menu.png" width="400" alt="Device menu: pause internet, route choice, speed limit, block"><br><sub>Per-device controls</sub><br><br><img src="docs/screenshots/preferences.png" width="330" alt="Preferences: start at login, and a notification switch per event"><br><sub>Preferences</sub></td>
  </tr>
</table>

## Features

- Hotspots run alongside the Wi-Fi client connection on cards that support it (most Intel cards), following the uplink's channel
- Per-hotspot routing: `local` (no internet), `uplink`, or `vpn`, with a kill switch when the VPN drops
- Works with WireGuard, OpenVPN, Tailscale, ZeroTier, Mullvad, NordVPN, Proton VPN, Cloudflare WARP, OpenConnect, IPsec and PPP VPNs
- Turn internet off for the host itself while hotspot clients keep theirs
- DHCP and DNS per hotspot: static IPs (reservations), device names as `<name>.<domain>` with your own domain, extra DNS records, resolvable from clients and the host
- Pi-hole style ad blocking with popular lists, allow/block lists, automatic updates, statistics, and optional blocking for the host
- QR codes, WPS push button and PIN, auto-off when idle
- Security rating per profile (none / weak / strong), JSON import and export
- Per device: pause internet, a different route, a speed cap, block; MAC allow and block lists
- Speed caps per hotspot, data usage per hotspot and device
- Desktop notifications for new devices, connects and disconnects, hotspot status and VPN changes
- Share the home network: hotspot devices find printers, TVs and consoles on your LAN, also when routed through the VPN
- Bridged mode: put hotspot devices directly on a wired network

## Requirements

- Ubuntu 24.04 or newer, Debian 13, or Fedora 40 or newer (GTK 4.10+, libadwaita 1.4+)
- systemd, NetworkManager optional, systemd-resolved optional
- A Wi-Fi card with AP support. To keep your Wi-Fi connection while hosting, `iw list` must show a combination like:

  ```
  valid interface combinations:
       * #{ managed } <= 1, #{ AP, P2P-client, P2P-GO } <= 1, ...
         total <= 3, #channels <= 1
  ```

  `#channels <= 1` means the hotspot always uses the uplink's channel. A second USB adapter can host instead (`--dedicated`).

  `apctl ifaces` (and the interface row in the GUI editor) checks this for you:

  ```
  Wi-Fi:
    wlp59s0    phy0   connected, ch 6       shares   hotspot and Wi-Fi connection together, on the uplink's channel 6
    wlx00e04c  phy1   not connected         AP only  can be an access point only instead of a Wi-Fi connection; use it as a dedicated adapter
  ```

  | Verdict | Meaning |
  |---|---|
  | shares | Hotspot and Wi-Fi connection run together |
  | not now | Supported, but the uplink's current channel is radar/no-IR, so no AP may start there; use `--on-conflict force-2g` or a dedicated adapter |
  | AP only | AP mode only instead of the connection; usable as a dedicated adapter |
  | no AP | Driver has no AP mode |

## Install

```sh
make setup                               # system packages + Rust via rustup if needed (uses sudo)
make build                               # as your user
sudo make install GROUP_RULE=1 AUTOSTART=1
```

Log out and back in afterwards so the new `apctl` group membership applies.

`make setup` installs:

| | Ubuntu / Debian | Fedora |
|---|---|---|
| Build | build-essential pkg-config libgtk-4-dev libadwaita-1-dev | gcc pkgconf-pkg-config gtk4-devel libadwaita-devel |
| Runtime | iw hostapd dnsmasq-base nftables iproute2 wireguard-tools conntrack polkitd curl | iw hostapd dnsmasq nftables iproute wireguard-tools conntrack-tools polkit curl |
| Rust | rustup stable if the system Rust is older than 1.92 | same |

`./setup.sh --dry-run` prints the commands without running them; `--no-rust` skips the toolchain.

Install options:

| Variable | Effect |
|---|---|
| `GROUP_RULE=1` | Members of group `apctl` manage hotspots without a password prompt; adds the invoking user |
| `AUTOSTART=1` | Starts the tray on login for all users (each user can still turn it off in *Preferences*) |
| `PREFIX=/usr/local` | Install prefix |

Other targets: `make test`, `make lint`, `sudo make uninstall` (`PURGE=1` also deletes profiles and state).

Without `GROUP_RULE`, every change asks for an admin password through polkit. Do not run the GUI as root; the tray then has no session to attach to.

## Quick start

```sh
apctl ifaces                                   # radios, AP support, VPN interfaces
apctl profile add home --ssid "My Hotspot"     # prompts for a password
apctl up home
apctl qr home                                  # scan with a phone
apctl route home vpn                           # local | uplink | vpn
apctl host-internet off                        # this machine offline, clients unaffected
apctl status
apctl down --all
```

GUI: run `apctl-gui` or open "Hotspot" from the menu. Closing the window keeps it in the tray. Right-click the tray icon to toggle profiles, ad blocking and routing.

To have the tray icon at login, switch on *Start at login* in *Preferences…* (menu, or Ctrl+,) or tick it in the tray menu. This writes `~/.config/autostart/apctl-gui.desktop`, which starts `apctl-gui --hidden` (tray only). It also overrides the system-wide entry from `AUTOSTART=1`, so users can turn that off for themselves.

## Profiles

Profiles live in `/etc/apctl/profiles/<name>.toml` (root only, they contain passwords). Edit them with `apctl profile set`, the GUI editor, or by hand followed by `sudo systemctl restart apctld`.

```sh
apctl profile add guest --ssid Guest --route uplink --isolate true --auto-off 30
apctl profile set guest --band 2.4 --channel 6 --country DE
apctl profile show guest
```

Main options (see `apctl profile add --help` for all):

| Option | Meaning |
|---|---|
| `--security` | `wpa2`, `wpa2-wpa3`, `wpa3`, `legacy` (WPA1/WPA2 + TKIP for picky devices), `open` |
| `--route` / `--vpn` | Client routing and the VPN interface used for `vpn` |
| `--band` / `--channel` / `--on-conflict` | Radio settings when not following an uplink, and what to do if the uplink's channel cannot host an AP |
| `--address` / `--dns` / `--domain` | Gateway subnet, upstream DNS, local domain (default `lan`) |
| `--force-dns` | Redirect clients' DNS to the hotspot resolver and block DNS over TLS |
| `--auto-off` | Minutes without clients before turning off |
| `--dedicated` | Use a whole separate adapter (`--iface auto` picks a spare one) |

Each profile is rated in the GUI, tray and `apctl list`:

| Rating | When |
|---|---|
| Strong (green) | WPA2 or WPA2/WPA3 with 12+ character password, or WPA3 |
| Weak (amber) | `legacy` mode, or WPA2 with a shorter password |
| None (red) | `open` |

### Import and export

```sh
apctl profile export -o profiles.json          # all, or name them
apctl profile import profiles.json [--replace]
```

In the GUI, use *Import profiles…* and *Export profiles…* in the main menu, or *Export…* on a hotspot's *Profile* row or in its editor to export just that one (from the editor, including unsaved changes). Exports contain passwords and are written with mode 0600. Conflicting subnets are reassigned on import.

## DNS and static IPs

Each hotspot runs its own DHCP and DNS server (dnsmasq) on the gateway address, under a local domain you choose per profile (`lan` by default, any label works, e.g. `home` or `poop`).

### Device names

Every client is reachable as `<hostname>.<domain>`, from other clients and from the host:

```sh
ping pixel.home
ssh macbook-air.home
```

- The name comes from the device's DHCP request. Devices that send none (many Android phones) are looked up over mDNS, and the GUI shows which source was used.
- Names follow the device: if a phone reconnects with a new address, its name points to the new one.
- `gateway.<domain>` always resolves to the hotspot itself.
- Reverse lookups (`10.77.0.20` to `pixel.home`) work too.

### Static IPs

Reserve an address so a device always gets the same IP, and optionally give it a name of your choice:

- **GUI**: press the pin button on a connected client to keep the address it has now, or add entries under *Reserved addresses* in the profile editor.
- **CLI**:

  ```sh
  apctl clients home                                     # connected devices with MAC, IP and name
  apctl lease pin home 3c:22:fb:10:aa:01 --name pixel    # keep its current address
  apctl lease add home a4:83:e7:2b:91:4c 10.77.0.5 --name nas
  apctl lease list home
  apctl lease rm home a4:83:e7:2b:91:4c
  ```

DHCP hands out addresses from `.10` upward, so `.2` to `.9` are free for reservations; any address in the hotspot's subnet works. Phones with a randomized ("private") MAC are matched by the name they send instead of the MAC, so keep that name for them (the pin button does). Changes only restart the DHCP/DNS server, not the hotspot; a connected device picks up a new address when it reconnects.

### Extra DNS names

Serve names for things that are not hotspot clients, such as a printer on your home network or a server behind the VPN:

```sh
apctl dns add home printer 192.168.1.9         # printer.home
apctl dns add home nas.office 10.8.0.20        # names with a dot are used as given
apctl dns list home
apctl dns rm home printer
```

In the GUI these are under *DNS names* in the profile editor.

### Upstream DNS and privacy

Other lookups go to the profile's upstream servers (`--dns`, default `1.1.1.1, 9.9.9.9`), sent through the same route as the clients' traffic: over the VPN for `vpn`, directly for `uplink`, nowhere for `local` (local names still work). With `--force-dns true` (the default), devices with hard-coded DNS such as `8.8.8.8` are redirected to the hotspot resolver and DNS over TLS is blocked, so names, ad blocking and the VPN route apply to them too.

```sh
apctl profile set home --domain home --dns 9.9.9.9,149.112.112.112 --force-dns true
```

### Names on the VPN

While a hotspot routes through the VPN, its clients resolve names the same way this computer does, so hosts that only exist on the VPN work from connected devices too. apctl reads the VPN interface's DNS settings from systemd-resolved, NetworkManager or the `wg-quick` config (`DNS = ...`) and follows changes:

- A VPN whose DNS answers everything (a full tunnel, `DNS =` in wg-quick, or `~.` in resolved) replaces the profile's upstream servers.
- A VPN that only serves some domains (split DNS) gets just those; everything else uses the profile's servers.
- The VPN's search domains are offered to devices over DHCP, so short names like `nas` work on clients that honor that option (Linux, macOS, iOS; Android and Windows ignore it, use the full name there).

`apctl status` and the GUI's route row show which VPN DNS is in use. Turn it off with `--vpn-dns false` or *Use the VPN's DNS* in the editor.

### From the host

With systemd-resolved (default on Ubuntu and Fedora), apctl registers each hotspot's domain on its interface, so the host resolves `*.<domain>` through the hotspot and everything else as before. Without systemd-resolved, host names work when *Block ads on this computer* is on, which routes the host's lookups through apctl.

### LAN discovery with this computer

Apps and games that find each other by UDP broadcast (Netplay, Syncthing, KDE Connect, Steam, and similar) work between hotspot devices out of the box. They also hear broadcasts *from* devices on this computer. The other direction needs a toggle: Linux sends this computer's broadcasts only out of the default-route interface (your Wi-Fi uplink), so devices on the hotspot never hear them.

```sh
apctl profile set onion --host-discovery true
```

Or *Include this computer in LAN discovery* in the profile editor. apctl then repeats this computer's UDP broadcasts on the hotspot with the original ports. The copies come from the gateway address, so devices see an ordinary peer on their subnet and reply to it. DHCP is never repeated.

Apps in Docker containers on a bridge network cannot take part: Docker drops traffic routed from other networks to container addresses (Docker 28 and later, by design), and broadcasts do not cross into the bridge. Run them with `network_mode: host`, one port per instance, and they behave like apps running directly on this computer. It is off by default, so a guest hotspot does not see your computer's LAN traffic. Firewalls on this computer (firewalld, ufw, iptables, nftables) are opened for hotspot devices automatically, see [Firewalls](#firewalls).

## Devices

Every connected device in the GUI has a menu (the ⋮ button), and the CLI has the same controls by MAC address:

```sh
apctl clients home
apctl device home 3c:22:fb:10:aa:01 pause --for 1h        # or --until 22:00, or no option: until resumed
apctl device home 3c:22:fb:10:aa:01 resume
apctl device home 3c:22:fb:10:aa:01 route uplink          # local | uplink | vpn | default (like the hotspot)
apctl device home 3c:22:fb:10:aa:01 limit --down 5M --up 1M
apctl device home 3c:22:fb:10:aa:01 block                 # disconnects it now
apctl device home 3c:22:fb:10:aa:01 forget                # off the blocked and allowed lists
```

- **Pause** cuts internet and access to other networks; the device stays connected and still gets DHCP and DNS, so it reconnects instantly when resumed. A timed pause ends on its own, also across restarts.
- **Route** overrides the hotspot's routing for one device, e.g. a TV that should bypass the VPN on a VPN hotspot. The VPN kill switch applies to devices routed through the VPN either way.
- **Block** puts the MAC on the hotspot's blocked list and disconnects it. Note that phones use a random MAC per network by default; it stays the same for a given network name, so blocking still works until the user resets it.

### Who can join

```sh
apctl device home 3c:22:fb:10:aa:01 allow
apctl profile set home --allow-only true      # only allowed devices may join
```

The editor's *Who can join* section has the same switch and both lists. Changes apply to running hotspots without a restart, except switching *only allowed devices* on or off. MAC filtering keeps out casual guests, not attackers: MACs are visible in the air and easy to copy. The password is the real protection.

### Speed limits

```sh
apctl profile set guest --limit-down 20M --limit-up 5M     # whole hotspot, 0 removes
apctl device guest 3c:22:fb:10:aa:01 limit --down 2M       # one device
```

Rates are in kbit/s, or with `k` or `M`. Limits drop traffic above the rate (a policer), which TCP adapts to; short bursts are allowed through. A device limit applies on top of the hotspot limit. Traffic between devices on the hotspot and to this computer is not limited.

### Data usage

```sh
apctl usage                    # last 24 hours, per hotspot and device
apctl usage home --range 30d   # 24h, 7d, 30d
apctl usage --reset
```

In the GUI: *Data usage…* in the menu or tray. Each device row also shows today's totals. Usage is counted from the radio's per-device byte counters, kept for 31 days in `/var/lib/apctl/usage.json`. Bridged hotspots are counted too.

### Notifications

The GUI shows desktop notifications while it runs (also from the tray). *Preferences…* in the menu turns them off or picks events:

| Event | Default |
|---|---|
| A device joins for the first time (with a Block button) | on |
| A device connects / disconnects | off |
| A blocked device tries to join (with an Allow button) | on |
| A hotspot starts | off |
| A hotspot stops or has a problem | on |
| The VPN goes down / comes back | on |
| Block lists failed to update | on |

A device that drops off and returns within a minute counts as staying connected. The tray has a quick *Notifications* switch. `apctl events` prints the same events in a terminal. Settings are per user in `~/.config/apctl/gui.json`.

## Share the home network

```sh
apctl profile set home --home-network true
```

Or *Share the home network* in the editor. Devices on the hotspot can then reach devices on the network this computer is connected to (printers, TVs, consoles, a NAS) and find them by name:

- The home network's subnets are reachable from the hotspot, also when the hotspot routes through the VPN (or is set to no internet). The traffic is masqueraded, so the home router needs no route back.
- mDNS (AirPrint, AirPlay, Chromecast, `*.local` names) and SSDP/UPnP (DLNA, smart TVs) are relayed: hotspot devices' queries go to the home network, answers and announcements come back. Hotspot devices' own announcements are not sent to the home network.
- Broadcasts from the home network (game and app discovery) are repeated on the hotspot.

Casting from a phone on the hotspot to a TV on the home network works when the TV answers the app directly; apps that need the TV to open a connection back to the phone do not, since home devices cannot reach the hotspot. For that, use bridged mode.

## Bridged mode

A bridged hotspot puts its devices directly on a wired network, as if they were plugged into its router: the router gives them addresses, and they see and are seen by everything there.

It needs an existing bridge with your wired interface in it. With NetworkManager:

```sh
nmcli con add type bridge ifname br0 con-name br0 stp no
nmcli con add type bridge-slave ifname enp3s0 master br0
nmcli con up br0        # your wired connection moves into the bridge
apctl profile set home --bridged true --bridge br0
```

The editor's *Bridged mode* section lists the bridges found and shows these commands for your wired interface. Wi-Fi uplinks cannot be bridged (Wi-Fi client mode only carries this computer's own address), so bridged mode needs Ethernet.

Bridged hotspots have no addresses, DHCP, DNS or firewall of their own, so these settings are greyed out in the editor and ignored: routing and VPN, DNS, domain and static IPs, ad blocking, host access, LAN discovery, home network sharing and speed limits. Per-device pause, route and limit also need routing and are not offered. MAC filtering, client isolation, data usage and notifications work. Client addresses are read from the bridge's neighbor table.

If `br_netfilter` is loaded (Docker loads it), bridged traffic passes the host's iptables FORWARD chain; apctl adds an accept rule for traffic within the bridge to its own table, but a firewall with a FORWARD DROP policy outside it may still need `iptables -I FORWARD -i br0 -o br0 -j ACCEPT`.

<p align="center"><img src="docs/screenshots/editor-bridged.png" width="420" alt="Profile editor with bridged mode on and the routing and local network settings greyed out"></p>

## VPNs

Any VPN that creates a network interface works for `--route vpn`: WireGuard, OpenVPN, Tailscale, ZeroTier, Mullvad, NordVPN (NordLynx), Proton VPN, Cloudflare WARP, NetBird, OpenConnect (Cisco AnyConnect, GlobalProtect), openfortivpn, vpnc, PPP based VPNs (L2TP, PPTP, SSTP) and IPsec with an `xfrm` or `vti` interface. `apctl ifaces` lists them with the program that runs them and what they carry:

```
VPN / tunnel:
  wg0            WireGuard                all traffic
  tun0           OpenVPN                  all traffic
  tailscale0     Tailscale                only 100.64.0.0/10
                 No exit node is selected, so only tailnet addresses go through Tailscale and everything else is blocked. ...
```

```sh
apctl profile set home --route vpn --vpn tun0        # or tailscale0, nordlynx, wg-mullvad, ppp0, ...
```

The editor's *VPN interface* menu lists the same, and the route row on the main window names the provider.

<p align="center"><img src="docs/screenshots/vpn.png" width="420" alt="Profile editor: Tailscale selected as the VPN interface, with a warning that no exit node is selected"></p>

How it works with each kind of VPN:

- **Full tunnel** (a default route, or OpenVPN's `redirect-gateway def1` halves, in any routing table): devices on a `vpn` hotspot send everything through it. If the VPN disconnects or loses its routes, they are cut off rather than falling back to the uplink.
- **Split tunnel** (only some networks, e.g. a company VPN): devices reach only those networks; everything else is blocked. `apctl status` and the GUI say so. For internet through the hotspot plus the company network, use `uplink` for the hotspot and route single devices with `apctl device ... route vpn`.
- **Tailscale** without an exit node is a split tunnel to the tailnet. Choose an exit node (`tailscale set --exit-node=<node>`) for internet through Tailscale. Devices reach tailnet machines as this computer, so no subnet routes need approving.
- **ZeroTier** carries the internet only on networks that push a default route and with `allowDefault=1`.
- **`uplink`** always bypasses VPNs, also those that take over this computer's own routing (OpenVPN, OpenConnect and PPP in the main table, Tailscale exit nodes, Mullvad and NordVPN rules). apctl keeps a copy of the main table without VPN routes for it, and its routing rules come before the ones common VPN clients add.

VPN apps with a kill switch firewall (Mullvad, NordVPN, Proton VPN) usually drop forwarded traffic; apctl adds accept rules for the hotspot interfaces to their nftables forward chains while hotspots run (see [Firewalls](#firewalls)). The app may rebuild its rules when it reconnects; apctl checks every minute and adds them again.

With *Internet for this computer* off, the VPN's own traffic stays allowed: WireGuard endpoints and fwmarks (`wg show`), Tailscale's bypass mark, ESP/GRE/IKE/L2TP for IPsec and PPP, and everything sent by a VPN program that runs as a systemd service (OpenVPN, OpenConnect, ZeroTier, WARP, Mullvad, NordVPN). A VPN started by hand in a terminal is not a service, so its traffic is blocked; `apctl status` warns about it.

## Ad blocking

```sh
apctl adblock on home
apctl adblock status
apctl adblock allow example.com
apctl adblock check ads.example.net
apctl adblock interval 24          # hours, 0 = manual
apctl adblock host on              # also block for this machine
apctl adblock stats
```

Configuration is in `/etc/apctl/adblock.toml`, downloaded lists and statistics in `/var/lib/apctl`.

## Firewalls

apctl manages its own nftables table (`inet apctl`) and adapts to other firewalls while hotspots run:

Devices must be able to reach this computer (DHCP, DNS, and apps they talk to directly, such as LAN games) and, for internet access, be forwarded:

- **firewalld** (Fedora default): hotspot interfaces go into the `trusted` zone at runtime and are removed when they stop. Nothing is changed permanently. If firewalld refuses, `apctl status` and the GUI show a warning.
- **ufw, Docker, plain iptables**: when the INPUT or FORWARD policy is DROP, accept rules for the hotspot interfaces tagged `apctl` are inserted into `INPUT` and `DOCKER-USER` or `FORWARD`, and removed afterwards.
- **Other nftables rulesets** (e.g. `/etc/nftables.conf`, VPN kill switches): an input chain with `policy drop` gets an `iifname "apctl*" accept comment "apctl"` rule, and a forward chain with `policy drop` gets that plus `oifname "apctl*" ct state established,related accept`, while hotspots run. A drop in another table wins over an accept in apctl's own, so they have to go there.

By default devices can reach services on this computer, as on a home router. For guest hotspots, turn that off:

```sh
apctl profile set guest --host-access false
```

(*Devices can reach this computer* in the editor.) Devices then get only DHCP, DNS and ping from this computer, plus internet as routed; everything else is refused. apctl enforces this in its own table, so it holds with any or no host firewall. *Include this computer in LAN discovery* needs access and is greyed out without it.

Other firewalls that drop forwarded traffic are reported as a warning in `apctl status` and the GUI.

## Troubleshooting

- **Logs**: `journalctl -u apctld -f` shows hostapd and dnsmasq output per hotspot.
- **Sleep and resume**: hotspots stop before the computer sleeps. After resume, hotspots on the card that carries your Wi-Fi connection wait until it has reconnected (up to a minute) before starting again, and they also pause whenever NetworkManager is in the middle of connecting.
- **Hotspot will not start**: `apctl ifaces` shows whether the radio can share its connection right now; `rfkill list` shows whether Wi-Fi is blocked.
- **Device cannot see the network**: if the uplink is on 2.4 GHz channel 12 or 13, some devices only scan 1 to 11. On 5 GHz, use `--on-conflict force-2g` for 2.4 GHz-only devices.
- **"Wrong password" on old devices**: try `--security legacy`, forget the network on the device, and check the log for `4-Way Handshake failed` (wrong key) or `EAPOL-Key timeout` (driver problem).
- **Clients connected but no internet**: check warnings in `apctl status`. With `--route vpn`, the VPN must be connected and carry a default route (`apctl ifaces` shows "all traffic"); for Tailscale, select an exit node.
- **Fedora with SELinux**: if hostapd or dnsmasq fail to start, check `sudo ausearch -m avc -ts recent`.

## Layout

| Path | Contents |
|---|---|
| `/usr/local/bin/apctld`, `apctl`, `apctl-gui` | Daemon, CLI, GUI |
| `/etc/systemd/system/apctld.service` | Daemon unit |
| `/etc/apctl/` | Profiles, ad blocking config |
| `/var/lib/apctl/` | Block lists, statistics |
| `/run/apctl/` | Generated hostapd/dnsmasq configs, leases, control sockets |
| `/usr/share/dbus-1/`, `/usr/share/polkit-1/`, `/etc/polkit-1/rules.d/50-apctl.rules` | D-Bus service and permissions |

Source layout: `crates/apctld` (root daemon on the system bus), `crates/apctl` (CLI), `crates/apctl-gui` (GTK GUI and tray), `crates/apctl-common` (shared types and D-Bus interface).
