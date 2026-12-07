#!/bin/sh
# Usage:
#   cargo build --release
#   sudo ./install.sh [--group-rule] [--autostart]
#   sudo ./install.sh --uninstall [--purge]
#
#   --group-rule  members of group "apctl" may manage hotspots without a password prompt
#   --autostart   start the tray icon on login for all users
set -eu

PREFIX=${PREFIX:-/usr/local}
BINDIR=$PREFIX/bin
HERE=$(cd "$(dirname "$0")" && pwd)
DATA=$HERE/data
TARGET=${TARGET:-$HERE/target/release}

UNIT=/etc/systemd/system/apctld.service
DBUS_CONF=/usr/share/dbus-1/system.d/org.apctl.Daemon.conf
DBUS_SVC=/usr/share/dbus-1/system-services/org.apctl.Daemon.service
POLKIT_ACTION=/usr/share/polkit-1/actions/org.apctl.policy
POLKIT_RULE=/etc/polkit-1/rules.d/50-apctl.rules
DESKTOP=$PREFIX/share/applications/org.apctl.Gui.desktop
# Named after the app ID so desktops match windows and notifications to it.
OLD_DESKTOP=$PREFIX/share/applications/apctl-gui.desktop
AUTOSTART=/etc/xdg/autostart/apctl-gui.desktop

uninstall=0 purge=0 group_rule=0 autostart=0
for a in "$@"; do
    case $a in
        --uninstall) uninstall=1 ;;
        --purge) purge=1 ;;
        --group-rule) group_rule=1 ;;
        --autostart) autostart=1 ;;
        *) echo "unknown option: $a" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo $0 $*)" >&2; exit 1; }

reload_dbus() {
    busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig >/dev/null 2>&1 \
        || systemctl reload dbus 2>/dev/null || true
}

if [ $uninstall -eq 1 ]; then
    systemctl disable --now apctld.service 2>/dev/null || true
    rm -f "$BINDIR/apctld" "$BINDIR/apctl" "$BINDIR/apctl-gui" "$UNIT" "$DBUS_CONF" "$DBUS_SVC" \
        "$POLKIT_ACTION" "$POLKIT_RULE" "$DESKTOP" "$OLD_DESKTOP" "$AUTOSTART"
    systemctl daemon-reload
    reload_dbus
    if [ $purge -eq 1 ]; then
        rm -rf /etc/apctl /var/lib/apctl
        groupdel apctl 2>/dev/null || true
    else
        echo "kept profiles in /etc/apctl (use --purge to remove)"
    fi
    echo "apctl removed"
    exit 0
fi

for b in apctld apctl apctl-gui; do
    [ -x "$TARGET/$b" ] || { echo "$TARGET/$b not found; run 'cargo build --release' first (as your user)" >&2; exit 1; }
done

missing=""
for p in iw hostapd dnsmasq nft ip curl; do
    command -v $p >/dev/null 2>&1 || missing="$missing $p"
done
[ -z "$missing" ] || echo "warning: missing runtime tools:$missing (run: make setup)"
command -v wg >/dev/null 2>&1 || echo "note: wireguard-tools (wg) is recommended for blocking host internet while keeping the VPN up"
command -v conntrack >/dev/null 2>&1 || echo "note: conntrack (conntrack-tools) is recommended so route changes reset open connections cleanly"
for svc in hostapd.service dnsmasq.service; do
    if systemctl is-active --quiet $svc 2>/dev/null; then
        echo "warning: $svc is running system-wide and may conflict; consider: systemctl disable --now $svc"
    fi
done

install -Dm755 "$TARGET/apctld" "$BINDIR/apctld"
install -Dm755 "$TARGET/apctl" "$BINDIR/apctl"
install -Dm755 "$TARGET/apctl-gui" "$BINDIR/apctl-gui"
sed "s|@BINDIR@|$BINDIR|g" "$DATA/apctld.service" > "$UNIT"
chmod 644 "$UNIT"
install -Dm644 "$DATA/org.apctl.Daemon.conf" "$DBUS_CONF"
install -Dm644 "$DATA/org.apctl.Daemon.service" "$DBUS_SVC"
install -Dm644 "$DATA/org.apctl.policy" "$POLKIT_ACTION"
install -Dm644 "$DATA/org.apctl.Gui.desktop" "$DESKTOP"
rm -f "$OLD_DESKTOP"
install -dm700 /etc/apctl/profiles

if [ $group_rule -eq 1 ]; then
    groupadd -f apctl
    install -Dm644 "$DATA/50-apctl.rules" "$POLKIT_RULE"
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        usermod -aG apctl "$SUDO_USER"
        echo "added $SUDO_USER to group apctl: hotspot changes no longer ask for a password"
    else
        echo "add your user to the group: usermod -aG apctl <user>"
    fi
fi
if [ $autostart -eq 1 ]; then
    install -Dm644 "$DATA/apctl-gui-autostart.desktop" "$AUTOSTART"
fi

systemctl daemon-reload
reload_dbus
systemctl enable apctld.service
# restart so an upgrade replaces the running daemon (this stops active hotspots)
systemctl restart apctld.service
echo "installed. Try: apctl ifaces"
