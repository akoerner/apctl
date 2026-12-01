# apctl

Android-style Wi-Fi hotspots for Linux. Run one or more hotspots on the same card that keeps your Wi-Fi connection, and decide per hotspot whether clients get no internet, the uplink, or your WireGuard VPN. Comes with a GTK 4 GUI, a tray icon and a CLI.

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
</table>

## Features

- Hotspots run alongside the Wi-Fi client connection on cards that support it (most Intel cards), following the uplink's channel
- Per-hotspot routing: `local` (no internet), `uplink`, or `vpn`, with a kill switch when the VPN drops
- Turn internet off for the host itself while hotspot clients keep theirs
- DHCP and DNS per hotspot: static IPs (reservations), device names as `<name>.<domain>` with your own domain, extra DNS records, resolvable from clients and the host
- Pi-hole style ad blocking with popular lists, allow/block lists, automatic updates, statistics, and optional blocking for the host
- QR codes, WPS push button and PIN, auto-off when idle
- Security rating per profile (none / weak / strong), JSON import and export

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
| `AUTOSTART=1` | Starts the tray on login |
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

- **firewalld** (Fedora default): hotspot interfaces go into the `trusted` zone at runtime and are removed when they stop. Nothing is changed permanently.
- **Docker / ufw**: when the iptables FORWARD policy is DROP, accept rules tagged `apctl` are added to `DOCKER-USER` or `FORWARD` and removed afterwards.

Other firewalls that drop forwarded traffic are reported as a warning in `apctl status` and the GUI.

## Troubleshooting

- **Logs**: `journalctl -u apctld -f` shows hostapd and dnsmasq output per hotspot.
- **Sleep and resume**: hotspots stop before the computer sleeps. After resume, hotspots on the card that carries your Wi-Fi connection wait until it has reconnected (up to a minute) before starting again, and they also pause whenever NetworkManager is in the middle of connecting.
- **Hotspot will not start**: `apctl ifaces` shows whether the radio can share its connection right now; `rfkill list` shows whether Wi-Fi is blocked.
- **Device cannot see the network**: if the uplink is on 2.4 GHz channel 12 or 13, some devices only scan 1 to 11. On 5 GHz, use `--on-conflict force-2g` for 2.4 GHz-only devices.
- **"Wrong password" on old devices**: try `--security legacy`, forget the network on the device, and check the log for `4-Way Handshake failed` (wrong key) or `EAPOL-Key timeout` (driver problem).
- **Clients connected but no internet**: check warnings in `apctl status`. With `--route vpn`, the VPN interface must be up.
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
