//! Minimal DNS wire helpers for the TUN shim: question parsing, synthetic
//! NODATA / NXDOMAIN answers, DNS-over-TCP framing and a small cache.
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_AAAA: u16 = 28;
/// SVCB / HTTPS service bindings (they can carry address hints that skip the A lookup).
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Offset just past the question section.
    pub end: usize,
}

/// Parse the first question of a query packet.
pub fn parse_question(p: &[u8]) -> Option<Question> {
    if p.len() < 17 {
        return None;
    }
    let qd = u16::from_be_bytes([p[4], p[5]]);
    if qd < 1 {
        return None;
    }
    let mut i = 12;
    let mut name = String::new();
    loop {
        let l = *p.get(i)? as usize;
        i += 1;
        if l == 0 {
            break;
        }
        if l & 0xC0 != 0 || i + l > p.len() {
            return None; // compression pointers are not valid in a question we parse
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(&p[i..i + l]).to_ascii_lowercase());
        i += l;
    }
    if i + 4 > p.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([p[i], p[i + 1]]);
    let qclass = u16::from_be_bytes([p[i + 2], p[i + 3]]);
    Some(Question {
        name,
        qtype,
        qclass,
        end: i + 4,
    })
}

fn synth(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    let q = parse_question(query)?;
    let mut out = Vec::with_capacity(q.end);
    out.extend_from_slice(&query[0..2]); // id
    let rd = query[2] & 0x01;
    out.push(0x80 | rd); // QR=1, opcode 0, RD copied
    out.push(0x80 | (rcode & 0x0F)); // RA=1
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&query[12..q.end]);
    Some(out)
}

/// NOERROR with zero answers (what AAAA gets when IPv6 is not offered).
pub fn nodata(query: &[u8]) -> Option<Vec<u8>> {
    synth(query, 0)
}

/// NXDOMAIN (what blocked ad domains get).
pub fn nxdomain(query: &[u8]) -> Option<Vec<u8>> {
    synth(query, 3)
}

/// SERVFAIL (the upstream resolver could not be reached): the client retries at once
/// instead of waiting for its own timeout.
pub fn servfail(query: &[u8]) -> Option<Vec<u8>> {
    synth(query, 2)
}

/// One DNS-over-TCP exchange on an already connected stream.
pub async fn tcp_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    query: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(query.len() + 2);
    buf.extend_from_slice(&(query.len() as u16).to_be_bytes());
    buf.extend_from_slice(query);
    s.write_all(&buf).await?;
    let n = s.read_u16().await? as usize;
    if n < 12 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "short dns answer",
        ));
    }
    let mut ans = vec![0u8; n];
    s.read_exact(&mut ans).await?;
    Ok(ans)
}

type CacheMap = HashMap<(String, u16), (Instant, Vec<u8>)>;

/// Tiny TTL cache keyed by (name, type). Answers are stored with the original
/// id; the caller patches the id for each client.
#[derive(Default)]
pub struct Cache {
    map: Mutex<CacheMap>,
}

const CACHE_TTL: Duration = Duration::from_secs(30);
const CACHE_MAX: usize = 2048;

impl Cache {
    pub fn get(&self, name: &str, qtype: u16, id: [u8; 2]) -> Option<Vec<u8>> {
        let g = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let (at, ans) = g.get(&(name.to_string(), qtype))?;
        if at.elapsed() > CACHE_TTL {
            return None;
        }
        let mut a = ans.clone();
        a[0] = id[0];
        a[1] = id[1];
        Some(a)
    }

    pub fn put(&self, name: &str, qtype: u16, ans: &[u8]) {
        // only successful answers (RCODE 0) with at least one record are cached
        if ans.len() < 12 || ans[3] & 0x0F != 0 || (ans[6] == 0 && ans[7] == 0) {
            return;
        }
        let mut g = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() >= CACHE_MAX {
            g.retain(|_, (at, _)| at.elapsed() <= CACHE_TTL);
            if g.len() >= CACHE_MAX {
                g.clear();
            }
        }
        g.insert((name.to_string(), qtype), (Instant::now(), ans.to_vec()));
    }
}

/// Build a query packet (used by diagnostics and tests).
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        v.push(label.len() as u8);
        v.extend_from_slice(label.as_bytes());
    }
    v.push(0);
    v.extend_from_slice(&qtype.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes());
    v
}

/// Skip a (possibly compressed) domain name; returns the offset just past it.
fn skip_name(p: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *p.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xC0 == 0xC0 {
            p.get(i + 1)?;
            return Some(i + 2);
        }
        if l & 0xC0 != 0 {
            return None;
        }
        i += 1 + l;
    }
}

/// Read a (possibly compressed) domain name at `i`; returns it lower-cased with the offset
/// just past its first encoding. Compression loops are cut after 16 jumps.
fn read_name(p: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    loop {
        let l = *p.get(i)? as usize;
        if l == 0 {
            return Some((name, end.unwrap_or(i + 1)));
        }
        if l & 0xC0 == 0xC0 {
            let lo = *p.get(i + 1)? as usize;
            if end.is_none() {
                end = Some(i + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            i = ((l & 0x3F) << 8) | lo;
            continue;
        }
        if l & 0xC0 != 0 || i + 1 + l > p.len() || name.len() > 253 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(&p[i + 1..i + 1 + l]).to_ascii_lowercase());
        i += 1 + l;
    }
}

/// The CNAME targets in the answer section (the alias chain of the queried name), so a site
/// that hides behind `shop.example.com -> shop.arvancdn.ir` is still recognised.
pub fn answer_cnames(p: &[u8]) -> Vec<String> {
    let mut out = vec![];
    if p.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([p[4], p[5]]) as usize;
    let an = u16::from_be_bytes([p[6], p[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd.min(8) {
        let Some(n) = skip_name(p, i) else {
            return out;
        };
        i = n + 4;
    }
    for _ in 0..an.min(64) {
        let Some(n) = skip_name(p, i) else {
            return out;
        };
        if n + 10 > p.len() {
            return out;
        }
        let t = u16::from_be_bytes([p[n], p[n + 1]]);
        let rdlen = u16::from_be_bytes([p[n + 8], p[n + 9]]) as usize;
        let rd = n + 10;
        if rd + rdlen > p.len() {
            return out;
        }
        if t == TYPE_CNAME {
            if let Some((name, _)) = read_name(p, rd) {
                if !name.is_empty() {
                    out.push(name);
                }
            }
        }
        i = rd + rdlen;
    }
    out
}

/// The IPv4 addresses in the answer section of a DNS response.
pub fn answer_ipv4s(p: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = vec![];
    if p.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([p[4], p[5]]) as usize;
    let an = u16::from_be_bytes([p[6], p[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd.min(8) {
        let Some(n) = skip_name(p, i) else {
            return out;
        };
        i = n + 4;
    }
    for _ in 0..an.min(64) {
        let Some(n) = skip_name(p, i) else {
            return out;
        };
        if n + 10 > p.len() {
            return out;
        }
        let t = u16::from_be_bytes([p[n], p[n + 1]]);
        let rdlen = u16::from_be_bytes([p[n + 8], p[n + 9]]) as usize;
        let rd = n + 10;
        if rd + rdlen > p.len() {
            return out;
        }
        if t == TYPE_A && rdlen == 4 {
            out.push(Ipv4Addr::new(p[rd], p[rd + 1], p[rd + 2], p[rd + 3]));
        }
        i = rd + rdlen;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_answers_aaaa_with_nodata() {
        let q = build_query(0xBEEF, "WWW.Example.com", TYPE_AAAA);
        let p = parse_question(&q).unwrap();
        assert_eq!(p.name, "www.example.com");
        assert_eq!(p.qtype, TYPE_AAAA);
        let r = nodata(&q).unwrap();
        assert_eq!(&r[0..2], &[0xBE, 0xEF]);
        assert_eq!(r[2] & 0x80, 0x80, "QR");
        assert_eq!(r[3] & 0x0F, 0, "NOERROR");
        assert_eq!(&r[6..8], &[0, 0], "no answers");
        assert_eq!(parse_question(&r).unwrap().name, "www.example.com");
    }

    #[test]
    fn nxdomain_rcode() {
        let q = build_query(1, "ads.example", TYPE_A);
        assert_eq!(nxdomain(&q).unwrap()[3] & 0x0F, 3);
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(parse_question(&[1, 2, 3]).is_none());
        assert!(nodata(&[0u8; 20]).is_none());
    }

    #[tokio::test]
    async fn tcp_framing_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let q = build_query(7, "a.b", TYPE_A);
        let q2 = q.clone();
        tokio::spawn(async move {
            let n = b.read_u16().await.unwrap() as usize;
            let mut got = vec![0u8; n];
            b.read_exact(&mut got).await.unwrap();
            assert_eq!(got, q2);
            let ans = nodata(&got).unwrap();
            b.write_all(&(ans.len() as u16).to_be_bytes())
                .await
                .unwrap();
            b.write_all(&ans).await.unwrap();
        });
        let ans = tcp_exchange(&mut a, &q).await.unwrap();
        assert_eq!(&ans[0..2], &[0, 7]);
    }

    #[test]
    fn cache_patches_id_and_skips_empty() {
        let c = Cache::default();
        let mut ans = nodata(&build_query(1, "x.y", TYPE_A)).unwrap();
        c.put("x.y", TYPE_A, &ans);
        assert!(
            c.get("x.y", TYPE_A, [0, 9]).is_none(),
            "empty answers are not cached"
        );
        ans[7] = 1; // pretend one answer
        c.put("x.y", TYPE_A, &ans);
        let hit = c.get("x.y", TYPE_A, [0xAB, 0xCD]).unwrap();
        assert_eq!(&hit[0..2], &[0xAB, 0xCD]);
    }

    #[test]
    fn servfail_rcode_and_cname_extraction() {
        let q = build_query(3, "x.example", TYPE_A);
        assert_eq!(servfail(&q).unwrap()[3] & 0x0F, 2);
        // x.example CNAME cdn.shop.ir (the target is compressed against the question), then an A
        let mut r = build_query(4, "x.example", TYPE_A);
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 2;
        let target = [
            3u8, b'c', b'd', b'n', 4, b's', b'h', b'o', b'p', 2, b'i', b'r', 0,
        ];
        r.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, target.len() as u8]);
        r.extend_from_slice(&target);
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 5, 6, 7, 8]);
        assert_eq!(answer_cnames(&r), vec!["cdn.shop.ir".to_string()]);
        assert_eq!(answer_ipv4s(&r), vec![Ipv4Addr::new(5, 6, 7, 8)]);
        assert!(
            answer_cnames(&r[..30]).is_empty(),
            "truncated input is safe"
        );
        // a compression pointer that points at itself must not loop
        let mut evil = r.clone();
        let at = evil.len() - 16 - target.len();
        evil[at] = 0xC0;
        evil[at + 1] = at as u8;
        let _ = answer_cnames(&evil);
    }

    #[test]
    fn extracts_ipv4_answers_with_compression_pointers() {
        let mut r = build_query(9, "digikala.ir", TYPE_A);
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 2; // two answers
        for ip in [[5u8, 6, 7, 8], [9, 9, 9, 9]] {
            r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&ip);
        }
        assert_eq!(
            answer_ipv4s(&r),
            vec![Ipv4Addr::new(5, 6, 7, 8), Ipv4Addr::new(9, 9, 9, 9)]
        );
        assert!(answer_ipv4s(&r[..20]).is_empty(), "truncated input is safe");
        assert!(answer_ipv4s(&[1, 2]).is_empty());
    }
}
