#!/bin/sh
# Installs everything needed to build and run apctl on Ubuntu 24.04+ / Debian 13+ and
# Fedora 40+: build tools, GTK 4 and libadwaita headers, the networking tools the daemon
# drives, and a Rust toolchain via rustup when the system one is too old.
#
# Usage: ./setup.sh [--dry-run] [--no-rust]
# Run it as your normal user; it uses sudo for system packages.
set -eu

MIN_RUST=1.92
MIN_GTK=4.10
MIN_ADW=1.4

dry=0 rust=1
for a in "$@"; do
    case $a in
        --dry-run) dry=1 ;;
        --no-rust) rust=0 ;;
        -h | --help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $a" >&2; exit 2 ;;
    esac
done

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
do_() {
    echo "+ $*"
    [ $dry -eq 1 ] || "$@"
}

if [ "$(id -u)" -eq 0 ]; then
    [ -z "${SUDO_USER:-}" ] || die "run as your user (without sudo) so Rust is installed for you; it calls sudo itself"
    SUDO=
else
    command -v sudo >/dev/null || die "sudo is required"
    SUDO=sudo
fi

[ -r /etc/os-release ] || die "cannot detect the distribution (/etc/os-release missing)"
# shellcheck disable=SC1091
. /etc/os-release
family=
for id in ${ID:-} ${ID_LIKE:-}; do
    case $id in
        ubuntu | debian) family=debian ;;
        fedora) family=fedora ;;
    esac
    [ -z "$family" ] || break
done
[ -n "$family" ] || die "unsupported distribution '${PRETTY_NAME:-$ID}': only Ubuntu/Debian and Fedora are supported"

say "Installing packages for ${PRETTY_NAME:-$ID}"
case $family in
    debian)
        polkit=polkitd
        apt-cache show polkitd >/dev/null 2>&1 || polkit=policykit-1
        # dnsmasq-base: the binary without a system-wide dnsmasq service that would take port 53.
        do_ $SUDO apt-get update
        do_ $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            build-essential pkg-config libgtk-4-dev libadwaita-1-dev curl ca-certificates \
            iw hostapd dnsmasq-base nftables iproute2 wireguard-tools conntrack $polkit
        ;;
    fedora)
        do_ $SUDO dnf install -y \
            gcc pkgconf-pkg-config gtk4-devel libadwaita-devel curl ca-certificates \
            iw hostapd dnsmasq nftables iproute wireguard-tools conntrack-tools polkit
        ;;
esac

if [ $dry -eq 0 ]; then
    pkg-config --atleast-version=$MIN_GTK gtk4 ||
        die "GTK $(pkg-config --modversion gtk4 2>/dev/null || echo '?') is too old; the GUI needs $MIN_GTK+ (Ubuntu 24.04 or Fedora 40 and newer)"
    pkg-config --atleast-version=$MIN_ADW libadwaita-1 ||
        die "libadwaita $(pkg-config --modversion libadwaita-1 2>/dev/null || echo '?') is too old; the GUI needs $MIN_ADW+"
fi

# hostapd and dnsmasq are started by apctld per hotspot, never as system services.
for svc in hostapd dnsmasq; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
        echo "note: the system $svc service is running; apctl does not need it and it can take the Wi-Fi interface or port 53 (sudo systemctl disable --now $svc)"
    fi
done

if [ $rust -eq 1 ]; then
    cargo_dir=${CARGO_HOME:-$HOME/.cargo}/bin
    rust_version() {
        for r in "$cargo_dir/rustc" "$(command -v rustc 2>/dev/null || true)"; do
            [ -n "$r" ] && [ -x "$r" ] && { "$r" --version | cut -d' ' -f2; return; }
        done
        return 0
    }
    new_enough() { [ -n "$1" ] && [ "$(printf '%s\n%s\n' "$MIN_RUST" "$1" | sort -V | head -n1)" = "$MIN_RUST" ]; }

    have=$(rust_version)
    if new_enough "$have"; then
        say "Rust $have is new enough"
    elif [ -x "$cargo_dir/rustup" ] || command -v rustup >/dev/null 2>&1; then
        say "Updating Rust via rustup (have ${have:-none}, need $MIN_RUST+)"
        rustup=$cargo_dir/rustup
        [ -x "$rustup" ] || rustup=$(command -v rustup)
        do_ "$rustup" toolchain install stable --profile minimal -c clippy
        do_ "$rustup" default stable
    else
        say "Installing Rust via rustup (have ${have:-none}, need $MIN_RUST+)"
        if [ $dry -eq 1 ]; then
            echo "+ curl https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy"
        else
            curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy
        fi
    fi
    [ $dry -eq 1 ] || new_enough "$(rust_version)" || die "Rust $MIN_RUST+ is still not available"
    case ":$PATH:" in
        *":$cargo_dir:"*) ;;
        *) [ -x "$cargo_dir/cargo" ] && echo "note: open a new shell (or: . \"${CARGO_HOME:-$HOME/.cargo}/env\") to get cargo on PATH; make finds it either way" ;;
    esac
fi

say "Done. Next:"
echo "  make build"
echo "  sudo make install GROUP_RULE=1 AUTOSTART=1"
