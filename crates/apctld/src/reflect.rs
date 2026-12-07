//! Home network discovery for routed hotspots: mDNS (224.0.0.251:5353) and SSDP
//! (239.255.255.250:1900) are reflected between the network this computer is on and the
//! hotspots that share it.
//!
//! Only what helps devices find home services crosses over:
//! - from the home network to hotspots: everything (announcements and answers), sent from
//!   the gateway; the records inside carry home addresses, which devices reach through NAT;
//! - from hotspots to the home network: queries only. Home machines could not reach a
//!   device's hotspot address, so advertising devices there would only add dead entries.
//!
//! Queries that expect a unicast answer (SSDP searches, legacy mDNS queries from a port
//! other than 5353) are sent from a short-lived socket whose answers are passed back to the
//! device that asked.

use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_PROXIES: usize = 32;
const PROXY_LIFETIME: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Side {
    pub ifindex: u32,
    pub addr: Ipv4Addr,
}

/// The home network interface and the hotspots reflecting to it.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Config {
    pub lan: Option<Side>,
    pub aps: Vec<Side>,
}

impl Config {
    fn active(&self) -> bool {
        self.lan.is_some() && !self.aps.is_empty()
    }
}

#[derive(Clone, Copy)]
struct Protocol {
    name: &'static str,
    group: Ipv4Addr,
    port: u16,
    ttl: u32,
    /// Whether a packet from a device may go to the home network.
    is_query: fn(&[u8]) -> bool,
    /// Whether a device's packet needs its answers passed back by unicast.
    wants_unicast_reply: fn(&[u8], u16) -> bool,
}

const MDNS: Protocol = Protocol {
    name: "mDNS",
    group: Ipv4Addr::new(224, 0, 0, 251),
    port: 5353,
    ttl: 255,
    is_query: |p| p.len() >= 12 && p[2] & 0x80 == 0,
    wants_unicast_reply: |_, sport| sport != 5353,
};

const SSDP: Protocol = Protocol {
    name: "SSDP",
    group: Ipv4Addr::new(239, 255, 255, 250),
    port: 1900,
    ttl: 2,
    is_query: |p| p.starts_with(b"M-SEARCH"),
    wants_unicast_reply: |_, _| true,
};

#[derive(Clone, Default)]
pub struct Reflector {
    cfg: Arc<Mutex<Config>>,
    started: Arc<Mutex<bool>>,
}

impl Reflector {
    pub fn set(&self, cfg: Config) {
        let active = cfg.active();
        {
            let mut cur = self.cfg.lock().expect("reflector config");
            if *cur != cfg {
                log::debug!("home network discovery: {cfg:?}");
            }
            *cur = cfg;
        }
        let mut started = self.started.lock().expect("reflector state");
        if active && !*started {
            *started = true;
            for proto in [MDNS, SSDP] {
                let cfg = self.cfg.clone();
                let r = std::thread::Builder::new().name(format!("reflect-{}", proto.port)).spawn(move || {
                    if let Err(e) = run(proto, &cfg) {
                        log::warn!("home network discovery ({}) unavailable: {e}", proto.name);
                    }
                });
                if let Err(e) = r {
                    log::warn!("home network discovery: {e}");
                }
            }
        }
    }
}

fn check(r: libc::c_int) -> io::Result<()> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn setopt<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, v: &T) -> io::Result<()> {
    check(unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, (v as *const T).cast(), std::mem::size_of::<T>() as u32) })
}

fn in_addr(a: Ipv4Addr) -> libc::in_addr {
    libc::in_addr { s_addr: u32::from(a).to_be() }
}

fn sockaddr(a: SocketAddrV4) -> libc::sockaddr_in {
    let mut s: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    s.sin_family = libc::AF_INET as u16;
    s.sin_port = a.port().to_be();
    s.sin_addr = in_addr(*a.ip());
    s
}

/// A socket on the protocol port next to whatever else uses it (avahi, minissdpd),
/// reporting the arrival interface of each packet.
fn group_socket(p: &Protocol) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    check(fd)?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    setopt(&fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
    setopt(&fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, &one)?;
    setopt(&fd, libc::IPPROTO_IP, libc::IP_PKTINFO, &one)?;
    let zero: libc::c_int = 0;
    setopt(&fd, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &zero)?;
    setopt(&fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &(p.ttl as libc::c_int))?;
    let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
    setopt(&fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv)?;
    let sa = sockaddr(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, p.port));
    check(unsafe { libc::bind(fd.as_raw_fd(), (&raw const sa).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32) })?;
    Ok(fd)
}

fn membership(fd: &OwnedFd, group: Ipv4Addr, ifindex: u32, join: bool) -> io::Result<()> {
    let m = libc::ip_mreqn { imr_multiaddr: in_addr(group), imr_address: in_addr(Ipv4Addr::UNSPECIFIED), imr_ifindex: ifindex as i32 };
    setopt(fd, libc::IPPROTO_IP, if join { libc::IP_ADD_MEMBERSHIP } else { libc::IP_DROP_MEMBERSHIP }, &m)
}

fn send_on(fd: &OwnedFd, side: Side, to: SocketAddrV4, data: &[u8]) -> io::Result<()> {
    let m = libc::ip_mreqn { imr_multiaddr: in_addr(Ipv4Addr::UNSPECIFIED), imr_address: in_addr(side.addr), imr_ifindex: side.ifindex as i32 };
    setopt(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &m)?;
    let sa = sockaddr(to);
    let r = unsafe {
        libc::sendto(fd.as_raw_fd(), data.as_ptr().cast(), data.len(), 0, (&raw const sa).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32)
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receives one datagram with its source and arrival interface.
fn recv(fd: &OwnedFd, buf: &mut [u8]) -> Option<(usize, SocketAddrV4, u32)> {
    let mut src: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let mut cbuf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw mut src).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as u32;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = cbuf.len();
    let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut msg, 0) };
    if n <= 0 {
        return None;
    }
    let mut ifindex = 0;
    let mut c = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !c.is_null() {
        let h = unsafe { &*c };
        if h.cmsg_level == libc::IPPROTO_IP && h.cmsg_type == libc::IP_PKTINFO {
            let info: libc::in_pktinfo = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(c).cast()) };
            ifindex = info.ipi_ifindex as u32;
        }
        c = unsafe { libc::CMSG_NXTHDR(&msg, c) };
    }
    let ip = Ipv4Addr::from(u32::from_be(src.sin_addr.s_addr));
    Some((n as usize, SocketAddrV4::new(ip, u16::from_be(src.sin_port)), ifindex))
}

fn local_addrs() -> HashSet<Ipv4Addr> {
    let mut set = HashSet::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return set;
    }
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if !ifa.ifa_addr.is_null() && i32::from(unsafe { (*ifa.ifa_addr).sa_family }) == libc::AF_INET {
            let a = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in>() };
            set.insert(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)));
        }
    }
    unsafe { libc::freeifaddrs(head) };
    set
}

/// Sends a device's query to the home network from a fresh socket and passes the unicast
/// answers back to the device for a few seconds.
fn proxy_query(p: Protocol, lan: Side, device: SocketAddrV4, data: Vec<u8>, open: Arc<AtomicUsize>) {
    if open.fetch_add(1, Ordering::SeqCst) >= MAX_PROXIES {
        open.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let _ = std::thread::Builder::new().name("reflect-proxy".into()).spawn(move || {
        let run = || -> io::Result<()> {
            let sock = UdpSocket::bind(SocketAddrV4::new(lan.addr, 0))?;
            let fd = unsafe { OwnedFd::from_raw_fd(libc::dup(sock.as_raw_fd())) };
            setopt(&fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &(p.ttl as libc::c_int))?;
            send_on(&fd, lan, SocketAddrV4::new(p.group, p.port), &data)?;
            let back = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
            let end = Instant::now() + PROXY_LIFETIME;
            let mut buf = [0u8; 9000];
            while let Some(left) = end.checked_duration_since(Instant::now()) {
                sock.set_read_timeout(Some(left.max(Duration::from_millis(10))))?;
                match sock.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        let _ = back.send_to(&buf[..n], device);
                    }
                    Err(_) => break,
                }
            }
            Ok(())
        };
        if let Err(e) = run() {
            log::debug!("{} query for {device}: {e}", p.name);
        }
        open.fetch_sub(1, Ordering::SeqCst);
    });
}

fn run(p: Protocol, cfg: &Mutex<Config>) -> io::Result<()> {
    let fd = group_socket(&p)?;
    log::info!("home network discovery: reflecting {}", p.name);
    let mut joined: HashSet<u32> = HashSet::new();
    let mut local = local_addrs();
    let mut refreshed = Instant::now();
    let open = Arc::new(AtomicUsize::new(0));
    let mut buf = vec![0u8; 9000];
    loop {
        let c = cfg.lock().expect("reflector config").clone();
        let want: HashSet<u32> = if c.active() { c.lan.iter().chain(&c.aps).map(|s| s.ifindex).collect() } else { HashSet::new() };
        for i in want.difference(&joined).copied().collect::<Vec<_>>() {
            match membership(&fd, p.group, i, true) {
                Ok(()) => {
                    joined.insert(i);
                }
                Err(e) => log::debug!("{}: joining on ifindex {i}: {e}", p.name),
            }
        }
        for i in joined.difference(&want).copied().collect::<Vec<_>>() {
            let _ = membership(&fd, p.group, i, false);
            joined.remove(&i);
        }
        if refreshed.elapsed() > Duration::from_secs(10) {
            local = local_addrs();
            refreshed = Instant::now();
        }
        let Some((n, src, ifindex)) = recv(&fd, &mut buf) else { continue };
        let (Some(lan), true) = (c.lan, c.active()) else { continue };
        if local.contains(src.ip()) {
            continue;
        }
        let data = &buf[..n];
        if ifindex == lan.ifindex {
            for ap in &c.aps {
                let _ = send_on(&fd, *ap, SocketAddrV4::new(p.group, p.port), data);
            }
        } else if c.aps.iter().any(|a| a.ifindex == ifindex) && (p.is_query)(data) {
            if (p.wants_unicast_reply)(data, src.port()) {
                proxy_query(p, lan, src, data.to_vec(), open.clone());
            } else {
                let _ = send_on(&fd, lan, SocketAddrV4::new(p.group, p.port), data);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify() {
        let mut q = vec![0u8; 12];
        assert!((MDNS.is_query)(&q));
        q[2] = 0x84;
        assert!(!(MDNS.is_query)(&q), "responses stay on the hotspot");
        assert!(!(MDNS.wants_unicast_reply)(&q, 5353));
        assert!((MDNS.wants_unicast_reply)(&q, 40000), "legacy queries get their answers passed back");
        assert!((SSDP.is_query)(b"M-SEARCH * HTTP/1.1\r\n"));
        assert!(!(SSDP.is_query)(b"NOTIFY * HTTP/1.1\r\n"));
    }
}
