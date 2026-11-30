use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::net::UdpSocket;

/// Turns a reported name ("Reggie's iPhone", "Pixel-7.local.") into a DNS label.
pub fn sanitize(name: &str) -> Option<String> {
    let first = name.trim().trim_end_matches('.').trim_end_matches(".local").split('.').next().unwrap_or("");
    let mut out = String::new();
    for c in first.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() && !matches!(c, '\'' | '’') {
            out.push('-');
        }
    }
    let out = out.trim_end_matches('-');
    let out = &out[..out.len().min(63)];
    let out = out.trim_end_matches('-');
    (!out.is_empty()).then(|| out.to_string())
}

fn read_name(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            return Some((labels.join("."), end.unwrap_or(pos + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let ptr = ((len & 0x3f) << 8) | *buf.get(pos + 1)? as usize;
            end.get_or_insert(pos + 2);
            pos = ptr;
            continue;
        }
        labels.push(String::from_utf8_lossy(buf.get(pos + 1..pos + 1 + len)?).into_owned());
        pos += 1 + len;
    }
    None
}

/// Parses the first PTR answer of a DNS response.
pub fn parse_ptr(buf: &[u8]) -> Option<String> {
    if buf.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = read_name(buf, pos)?.1 + 4;
    }
    for _ in 0..an {
        let (_, p) = read_name(buf, pos)?;
        let rtype = u16::from_be_bytes([*buf.get(p)?, *buf.get(p + 1)?]);
        let rdlen = u16::from_be_bytes([*buf.get(p + 8)?, *buf.get(p + 9)?]) as usize;
        if rtype == 12 {
            return read_name(buf, p + 10).map(|(n, _)| n);
        }
        pos = p + 10 + rdlen;
    }
    None
}

fn ptr_query(ip: Ipv4Addr) -> Vec<u8> {
    let o = ip.octets();
    let name = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    let mut q = vec![0x4d, 0x51, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, 12, 0, 1]);
    q
}

/// Asks the device itself over unicast mDNS (port 5353) for its host name.
pub async fn reverse_lookup(ip: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(&ptr_query(ip), (ip, 5353)).await.ok()?;
    let mut buf = [0u8; 1500];
    let res = tokio::time::timeout(Duration::from_millis(1500), async {
        loop {
            let (n, from) = sock.recv_from(&mut buf).await.ok()?;
            if from.ip() == std::net::IpAddr::V4(ip) {
                if let Some(name) = parse_ptr(&buf[..n]) {
                    return Some(name);
                }
            }
        }
    })
    .await
    .ok()
    .flatten()?;
    sanitize(&res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_names() {
        assert_eq!(sanitize("Reggie's iPhone").as_deref(), Some("reggies-iphone"));
        assert_eq!(sanitize("Pixel-7.local.").as_deref(), Some("pixel-7"));
        assert_eq!(sanitize("  --My  Laptop--  ").as_deref(), Some("my-laptop"));
        assert_eq!(sanitize("***"), None);
    }

    #[test]
    fn ptr_roundtrip() {
        let q = ptr_query("10.77.0.23".parse().unwrap());
        let mut r = q.clone();
        r[2] = 0x84;
        r[7] = 1;
        r.extend([0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 120]);
        let target = [&[14u8][..], b"Reggies-iPhone", &[5], b"local", &[0]].concat();
        r.extend((target.len() as u16).to_be_bytes());
        r.extend(target);
        assert_eq!(parse_ptr(&r).as_deref(), Some("Reggies-iPhone.local"));
        assert_eq!(sanitize(&parse_ptr(&r).unwrap()).as_deref(), Some("reggies-iphone"));
    }
}
