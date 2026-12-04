//! NetBIOS name lookup (RFC 1002 "node status" query over UDP 137).
//! Windows PCs, Samba servers, many NAS boxes and printers answer it.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

const NBSTAT: u16 = 0x0021;
const CLASS_IN: u16 = 0x0001;

/// Build a node status request for the wildcard name "*".
pub fn build_query(txid: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(50);
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&[0x00, 0x00]); // flags: query
    q.extend_from_slice(&[0x00, 0x01]); // 1 question
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // no answer/authority/additional
    // "*" padded with NULs to 16 bytes, "first-level" encoded: each byte as two
    // letters, 'A' + high nibble, 'A' + low nibble.
    let mut raw = [0u8; 16];
    raw[0] = b'*';
    q.push(32);
    for b in raw {
        q.push(b'A' + (b >> 4));
        q.push(b'A' + (b & 0x0f));
    }
    q.push(0);
    q.extend_from_slice(&NBSTAT.to_be_bytes());
    q.extend_from_slice(&CLASS_IN.to_be_bytes());
    q
}

/// Extract the machine name from a node status response: the first unique
/// (non-group) name with suffix 0x00 ("workstation").
pub fn parse_response(buf: &[u8], txid: u16) -> Option<String> {
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != txid {
        return None;
    }
    let mut i = 12;
    // Skip the echoed name: a compression pointer or a run of labels.
    if *buf.get(i)? & 0xC0 == 0xC0 {
        i += 2;
    } else {
        loop {
            let len = *buf.get(i)? as usize;
            i += 1;
            if len == 0 {
                break;
            }
            i += len;
        }
    }
    let rtype = u16::from_be_bytes([*buf.get(i)?, *buf.get(i + 1)?]);
    if rtype != NBSTAT {
        return None;
    }
    i += 2 + 2 + 4 + 2; // type, class, TTL, rdlength
    let count = *buf.get(i)? as usize;
    i += 1;
    (0..count).find_map(|n| {
        let e = buf.get(i + n * 18..i + n * 18 + 18)?;
        let suffix = e[15];
        let group = e[16] & 0x80 != 0;
        (suffix == 0x00 && !group)
            .then(|| String::from_utf8_lossy(&e[..15]).trim_end().to_string())
            .filter(|s| !s.is_empty())
    })
}

pub async fn lookup(ip: Ipv4Addr, wait: Duration) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let txid = (u32::from(ip) as u16) ^ 0x5a5a;
    sock.send_to(&build_query(txid), SocketAddr::from((ip, 137))).await.ok()?;
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let (n, from) = timeout(left, sock.recv_from(&mut buf)).await.ok()?.ok()?;
        if from.ip() == ip {
            return parse_response(&buf[..n], txid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_has_encoded_wildcard_name() {
        let q = build_query(0x1234);
        assert_eq!(q.len(), 50);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(q[12], 32);
        assert_eq!(&q[13..15], b"CK"); // '*' = 0x2A -> 'A'+2, 'A'+10
        assert_eq!(&q[15..45], [b'A'; 30].as_slice()); // NUL padding -> "AA"
        assert_eq!(&q[46..], &[0x00, 0x21, 0x00, 0x01]);
    }

    fn entry(name: &str, suffix: u8, group: bool) -> Vec<u8> {
        let mut e = format!("{name:<15}").into_bytes();
        e.push(suffix);
        e.extend_from_slice(&[if group { 0x84 } else { 0x04 }, 0x00]);
        e
    }

    fn response(txid: u16, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut r = build_query(txid); // reuse header + name
        r.truncate(46);
        r[2] = 0x84; // response flags
        r[5] = 0; // qdcount 0
        r[7] = 1; // ancount 1
        r.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0]);
        let data_len = 1 + entries.len() * 18 + 46;
        r.extend_from_slice(&(data_len as u16).to_be_bytes());
        r.push(entries.len() as u8);
        for e in entries {
            r.extend_from_slice(e);
        }
        r.extend_from_slice(&[0u8; 46]); // statistics block
        r
    }

    #[test]
    fn picks_unique_workstation_name() {
        let r = response(7, &[entry("WORKGROUP", 0x00, true), entry("DESKTOP-7F3K2", 0x00, false), entry("DESKTOP-7F3K2", 0x20, false)]);
        assert_eq!(parse_response(&r, 7).as_deref(), Some("DESKTOP-7F3K2"));
    }

    #[test]
    fn rejects_wrong_txid_and_garbage() {
        let r = response(7, &[entry("NAS", 0x00, false)]);
        assert_eq!(parse_response(&r, 8), None);
        assert_eq!(parse_response(&r[..20], 7), None);
        assert_eq!(parse_response(&[], 7), None);
    }
}
