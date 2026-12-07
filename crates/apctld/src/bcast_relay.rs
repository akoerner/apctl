//! Repeats this computer's UDP broadcasts onto hotspots, so LAN discovery in apps and games
//! running here reaches the hotspot's devices. Linux sends a broadcast only out of the
//! default-route interface, so without this the hotspot never hears them.
//!
//! Outgoing broadcasts are captured with a packet socket (a BPF filter passes only outgoing
//! UDP to *.255) and re-sent as link-layer broadcasts on each hotspot interface, from the
//! hotspot's gateway address with the original ports. Sending at the link layer keeps the
//! copies out of local delivery, routing and the firewall.
//!
//! Containers' and VMs' broadcasts leave through the ports of their bridge and are not
//! repeated: they would advertise addresses that devices usually cannot reach (Docker drops
//! traffic routed to container addresses by design).
//!
//! With the home network shared, broadcasts arriving from it are repeated too, keeping
//! their sender: devices reach home machines through this computer.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ETH_P_IP: u16 = 0x0800;
/// Outgoing packets reach only packet sockets that listen to every protocol.
const ETH_P_ALL: u16 = 0x0003;
const PACKET_BROADCAST: u32 = 1;
const PACKET_OUTGOING: u32 = 4;
/// DHCP must never leak into a hotspot, where dnsmasq would answer the host's own client.
const NEVER_PORTS: [u16; 2] = [67, 68];

#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub ifindex: u32,
    pub gateway: Ipv4Addr,
    pub broadcast: Ipv4Addr,
    /// Repeat this computer's own broadcasts.
    pub own: bool,
    /// Repeat broadcasts from the home network.
    pub lan: bool,
}

#[derive(Debug, PartialEq)]
pub struct Broadcast<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
    pub payload: &'a [u8],
}

/// Parses an IPv4 packet (from its IP header on) into an unfragmented UDP datagram.
pub fn parse(pkt: &[u8]) -> Option<Broadcast<'_>> {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 17 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ihl < 20 || frag & 0x3fff != 0 || pkt.len() < ihl + 8 {
        return None;
    }
    let ip = |o: usize| Ipv4Addr::new(pkt[o], pkt[o + 1], pkt[o + 2], pkt[o + 3]);
    let udp = &pkt[ihl..];
    let len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if len < 8 || len > udp.len() {
        return None;
    }
    Some(Broadcast {
        src: ip(12),
        dst: ip(16),
        sport: u16::from_be_bytes([udp[0], udp[1]]),
        dport: u16::from_be_bytes([udp[2], udp[3]]),
        payload: &udp[8..len],
    })
}

/// Where a captured datagram goes on a hotspot: limited broadcast stays limited, a directed
/// broadcast of the interface it left becomes the hotspot's directed broadcast.
pub fn relay_dst(b: &Broadcast, out_bcasts: &[Ipv4Addr], t: &Target) -> Option<Ipv4Addr> {
    if b.src.is_unspecified() || NEVER_PORTS.contains(&b.sport) || NEVER_PORTS.contains(&b.dport) {
        return None;
    }
    if b.dst.is_broadcast() {
        Some(b.dst)
    } else if out_bcasts.contains(&b.dst) {
        Some(t.broadcast)
    } else {
        None
    }
}

fn checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = hdr.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An IPv4/UDP packet from the gateway; UDP checksum 0 means "none", which IPv4 allows.
pub fn build(b: &Broadcast, src: Ipv4Addr, dst: Ipv4Addr, id: u16) -> Vec<u8> {
    let total = 28 + b.payload.len();
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0, 0, 64, 17, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    let c = checksum(&p[..20]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(&b.sport.to_be_bytes());
    p.extend_from_slice(&b.dport.to_be_bytes());
    p.extend_from_slice(&((8 + b.payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(b.payload);
    p
}

/// Protocol 0 makes a send-only socket that never receives.
fn packet_socket(protocol: u16) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, i32::from(protocol.to_be())) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Classic BPF: outgoing or received-broadcast IPv4 UDP to an address ending in .255 (exact
/// checks in userspace).
fn attach_filter(fd: &OwnedFd) -> io::Result<()> {
    const SKF_AD_PROTOCOL: u32 = (-0x1000i32) as u32;
    const SKF_AD_PKTTYPE: u32 = (-0x1000i32 + 4) as u32;
    let ins = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let (ldh_abs, ldb_abs, jeq, ret) = (0x28, 0x30, 0x15, 0x06);
    let prog = [
        ins(ldh_abs, 0, 0, SKF_AD_PROTOCOL),
        ins(jeq, 0, 8, u32::from(ETH_P_IP)),
        ins(ldb_abs, 0, 0, SKF_AD_PKTTYPE),
        ins(jeq, 1, 0, PACKET_OUTGOING),
        ins(jeq, 0, 5, PACKET_BROADCAST),
        ins(ldb_abs, 0, 0, 9),
        ins(jeq, 0, 3, 17),
        ins(ldb_abs, 0, 0, 19),
        ins(jeq, 0, 1, 0xff),
        ins(ret, 0, 0, 0xffff),
        ins(ret, 0, 0, 0),
    ];
    let fprog = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr() as *mut _ };
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const fprog).cast(),
            std::mem::size_of::<libc::sock_fprog>() as u32,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
    unsafe {
        libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const tv).cast(), std::mem::size_of::<libc::timeval>() as u32);
    }
    Ok(())
}

fn link_broadcast_addr(ifindex: u32) -> libc::sockaddr_ll {
    let mut a: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    a.sll_family = libc::AF_PACKET as u16;
    a.sll_protocol = ETH_P_IP.to_be();
    a.sll_ifindex = ifindex as i32;
    a.sll_halen = 6;
    a.sll_addr[..6].copy_from_slice(&[0xff; 6]);
    a
}

#[derive(Default)]
struct Interfaces {
    /// Directed broadcast addresses by interface index.
    broadcasts: HashMap<u32, Vec<Ipv4Addr>>,
    /// Ports of a bridge: a container's broadcast leaves through each of them, and this
    /// computer's own never starts there.
    bridge_ports: HashSet<u32>,
}

fn interfaces() -> Interfaces {
    let mut ifs = Interfaces::default();
    for e in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
        let dir = e.path();
        let idx = std::fs::read_to_string(dir.join("ifindex")).ok().and_then(|s| s.trim().parse().ok());
        let Some(idx) = idx else { continue };
        if dir.join("brport").exists() {
            ifs.bridge_ports.insert(idx);
        }
    }
    let map = &mut ifs.broadcasts;
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return ifs;
    }
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        let (addr, mask) = (ifa.ifa_addr, ifa.ifa_netmask);
        if addr.is_null() || mask.is_null() || i32::from(unsafe { (*addr).sa_family }) != libc::AF_INET {
            continue;
        }
        let ip = u32::from_be(unsafe { (*addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr });
        let m = u32::from_be(unsafe { (*mask.cast::<libc::sockaddr_in>()).sin_addr.s_addr });
        let idx = unsafe { libc::if_nametoindex(ifa.ifa_name) };
        if idx != 0 && m != u32::MAX {
            map.entry(idx).or_default().push(Ipv4Addr::from(ip | !m));
        }
    }
    unsafe { libc::freeifaddrs(head) };
    ifs
}

#[derive(Clone, Default, PartialEq, Debug)]
struct Targets {
    aps: Vec<Target>,
    /// Interface of the home network, for hotspots with `lan`.
    lan_ifindex: Option<u32>,
}

#[derive(Clone, Default)]
pub struct Relay {
    targets: Arc<Mutex<Targets>>,
    started: Arc<Mutex<bool>>,
}

impl Relay {
    /// Sets the hotspots to repeat onto; the capture thread starts on first use.
    pub fn set_targets(&self, aps: Vec<Target>, lan_ifindex: Option<u32>) {
        let changed = {
            let mut cur = self.targets.lock().expect("relay targets");
            let new = Targets { aps, lan_ifindex };
            let changed = *cur != new;
            *cur = new;
            changed
        };
        if changed {
            log::debug!("broadcast relay targets: {:?}", self.targets.lock().expect("relay targets"));
        }
        if self.targets.lock().expect("relay targets").aps.is_empty() {
            return;
        }
        let mut started = self.started.lock().expect("relay state");
        if !*started {
            let targets = self.targets.clone();
            match std::thread::Builder::new().name("bcast-relay".into()).spawn(move || run(&targets)) {
                Ok(_) => *started = true,
                Err(e) => log::warn!("broadcast relay: {e}"),
            }
        }
    }
}

fn run(targets: &Mutex<Targets>) {
    let setup = packet_socket(ETH_P_ALL)
        .and_then(|c| attach_filter(&c).map(|()| c))
        .and_then(|c| packet_socket(0).map(|s| (c, s)));
    let (capture, send) = match setup {
        Ok(s) => s,
        Err(e) => return log::warn!("broadcast relay unavailable: {e}"),
    };
    log::info!("broadcast relay running");
    let mut buf = vec![0u8; 65536];
    let mut ifs = interfaces();
    let mut refreshed = Instant::now();
    let mut id: u16 = 1;
    loop {
        if refreshed.elapsed() > Duration::from_secs(10) {
            ifs = interfaces();
            refreshed = Instant::now();
        }
        let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
        let n = unsafe { libc::recvfrom(capture.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0, (&raw mut from).cast(), &mut len) };
        let via = from.sll_ifindex as u32;
        if n <= 0 || ifs.bridge_ports.contains(&via) {
            continue;
        }
        let t = targets.lock().expect("relay targets").clone();
        if t.aps.iter().any(|a| a.ifindex == via) {
            continue;
        }
        let from_lan = match u32::from(from.sll_pkttype) {
            PACKET_OUTGOING => false,
            PACKET_BROADCAST if t.lan_ifindex == Some(via) => true,
            _ => continue,
        };
        let Some(b) = parse(&buf[..n as usize]) else { continue };
        let via_bcasts = ifs.broadcasts.get(&via).map(Vec::as_slice).unwrap_or_default();
        for ap in t.aps.iter().filter(|a| if from_lan { a.lan } else { a.own }) {
            let Some(dst) = relay_dst(&b, via_bcasts, ap) else { continue };
            let src = if from_lan { b.src } else { ap.gateway };
            let t = ap;
            let pkt = build(&b, src, dst, id);
            id = id.wrapping_add(1);
            let to = link_broadcast_addr(t.ifindex);
            let r = unsafe {
                libc::sendto(send.as_raw_fd(), pkt.as_ptr().cast(), pkt.len(), 0, (&raw const to).cast(), std::mem::size_of::<libc::sockaddr_ll>() as u32)
            };
            if r < 0 {
                log::debug!("broadcast relay to ifindex {}: {}", t.ifindex, io::Error::last_os_error());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rules() {
        let b = Broadcast { src: Ipv4Addr::new(192, 168, 1, 50), dst: Ipv4Addr::BROADCAST, sport: 55435, dport: 55436, payload: b"beacon" };
        let t = Target { ifindex: 9, gateway: Ipv4Addr::new(10, 77, 0, 1), broadcast: Ipv4Addr::new(10, 77, 0, 255), own: true, lan: false };
        let up = [Ipv4Addr::new(192, 168, 1, 255)];
        assert_eq!(relay_dst(&b, &up, &t), Some(Ipv4Addr::BROADCAST));
        let directed = Broadcast { dst: up[0], ..b };
        assert_eq!(relay_dst(&directed, &up, &t), Some(t.broadcast));
        assert_eq!(relay_dst(&Broadcast { dst: Ipv4Addr::new(10, 1, 2, 255), ..b }, &up, &t), None);
        assert_eq!(relay_dst(&Broadcast { sport: 68, dport: 67, ..b }, &up, &t), None);
        assert_eq!(relay_dst(&Broadcast { src: Ipv4Addr::UNSPECIFIED, ..b }, &up, &t), None);

        let pkt = build(&b, t.gateway, t.broadcast, 7);
        assert_eq!(checksum(&pkt[..20]), 0, "valid IP header checksum");
        let back = parse(&pkt).unwrap();
        assert_eq!((back.src, back.dst, back.sport, back.dport, back.payload), (t.gateway, t.broadcast, 55435, 55436, &b"beacon"[..]));
        let mut frag = pkt.clone();
        frag[6] = 0x20;
        assert!(parse(&frag).is_none());
    }
}
