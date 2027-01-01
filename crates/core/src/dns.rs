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

pub const CLASS_IN: u16 = 1;
/// Conservative UDP DNS response size limit (avoids fragmentation on IPv4/IPv6/TUN links).
pub const UDP_MAX_LEN: usize = 1200;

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
        let add = l + usize::from(!name.is_empty());
        if l & 0xC0 != 0 || i + l > p.len() || name.len() + add > 253 {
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

/// Returns `true` when `resp` is a DNS response (`QR=1`) matching `query`'s transaction ID.
pub fn reply_matches(query: &[u8], resp: &[u8]) -> bool {
    query.len() >= 12 && resp.len() >= 12 && resp[0..2] == query[0..2] && (resp[2] & 0x80) != 0
}

/// Minimum TTL across answer resource records in `resp` (clamped at 0..=i32::MAX per RFC 2181).
pub fn min_ttl(resp: &[u8]) -> Option<u32> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if an == 0 {
        return None;
    }
    let mut i = 12;
    for _ in 0..qd.min(8) {
        let n = skip_name(resp, i)?;
        if n + 4 > resp.len() {
            return None;
        }
        i = n + 4;
    }
    let mut min: Option<u32> = None;
    for _ in 0..an.min(64) {
        let n = skip_name(resp, i)?;
        if n + 10 > resp.len() {
            return None;
        }
        let raw_ttl = u32::from_be_bytes([resp[n + 4], resp[n + 5], resp[n + 6], resp[n + 7]]);
        // RFC 2181: treat TTLs with the high bit set as 0.
        let ttl = if raw_ttl & 0x8000_0000 != 0 {
            0
        } else {
            raw_ttl
        };
        let rdlen = u16::from_be_bytes([resp[n + 8], resp[n + 9]]) as usize;
        let rd = n + 10;
        if rd + rdlen > resp.len() {
            return None;
        }
        min = Some(min.map_or(ttl, |m| m.min(ttl)));
        i = rd + rdlen;
    }
    min
}

/// Shrink an oversized UDP DNS answer to a truncated stub (`TC=1`) while keeping the Question
/// section (`QDCOUNT=1, AN=NS=AR=0`) so `systemd-resolved`, `musl`, `c-ares`, and Go retry over TCP.
pub fn shrink_for_udp(resp: &[u8]) -> Vec<u8> {
    if resp.len() <= UDP_MAX_LEN {
        return resp.to_vec();
    }
    if let Some(q) = parse_question(resp) {
        if q.end <= UDP_MAX_LEN {
            let mut out = resp[..q.end].to_vec();
            out[2] |= 0x02; // TC
            out[4..6].copy_from_slice(&[0, 1]); // QDCOUNT=1
            out[6..12].fill(0); // AN=NS=AR=0
            return out;
        }
    }
    if resp.len() >= 12 {
        let mut out = resp[..12].to_vec();
        out[2] |= 0x02; // TC
        out[4..12].fill(0);
        out
    } else {
        resp.to_vec()
    }
}

/// One DNS-over-TCP exchange on an already connected stream.
pub async fn tcp_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    query: &[u8],
) -> std::io::Result<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "dns query too large",
        ));
    }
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

type CacheKey = (String, u16, u16);
type CacheEntry = (Instant, Instant, Vec<u8>); // (inserted_at, expires_at, packet)
type CacheMap = HashMap<CacheKey, CacheEntry>;

/// Small TTL cache keyed by `(lowercased name, qtype, qclass)`.
/// Answers are stored with the original id; the caller patches the id for each client.
#[derive(Default)]
pub struct Cache {
    map: Mutex<CacheMap>,
}

const CACHE_DEFAULT_TTL_SECS: u32 = 90;
const CACHE_MIN_TTL_SECS: u32 = 10;
const CACHE_MAX_TTL_SECS: u32 = 600;
const NEG_CACHE_TTL: Duration = Duration::from_secs(15);
const CACHE_MAX: usize = 4096;
/// How long past its TTL a positive answer may still be served while it is fetched again.
const STALE_MAX: Duration = Duration::from_secs(600);
/// TTL handed to clients with such an answer (RFC 8767 §4 recommends 30 s).
const STALE_TTL_SECS: u32 = 30;

impl Cache {
    pub fn get(&self, name: &str, qtype: u16, id: [u8; 2]) -> Option<Vec<u8>> {
        self.get_q(name, qtype, CLASS_IN, id)
    }

    pub fn get_q(&self, name: &str, qtype: u16, qclass: u16, id: [u8; 2]) -> Option<Vec<u8>> {
        self.lookup(name, qtype, qclass, id, Instant::now())
            .filter(|(_, stale)| !stale)
            .map(|(a, _)| a)
    }

    /// Like [`Cache::get_q`], but an expired positive answer is returned too (for at most ten
    /// minutes, with a short TTL) and flagged `true`: the caller serves it and refreshes it.
    pub fn get_stale_q(
        &self,
        name: &str,
        qtype: u16,
        qclass: u16,
        id: [u8; 2],
    ) -> Option<(Vec<u8>, bool)> {
        self.lookup(name, qtype, qclass, id, Instant::now())
    }

    fn lookup(
        &self,
        name: &str,
        qtype: u16,
        qclass: u16,
        id: [u8; 2],
        now: Instant,
    ) -> Option<(Vec<u8>, bool)> {
        let key = (name.to_ascii_lowercase(), qtype, qclass);
        let mut g = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let (_, expires, ans) = g.get(&key)?;
        let stale = now >= *expires;
        let positive = ans[3] & 0x0F == 0 && (ans[6], ans[7]) != (0, 0);
        // a "no such name" must not outlive its short TTL
        if stale && (!positive || now.duration_since(*expires) >= STALE_MAX) {
            g.remove(&key);
            return None;
        }
        let mut a = ans.clone();
        a[0] = id[0];
        a[1] = id[1];
        if stale {
            cap_ttls(&mut a, STALE_TTL_SECS);
        }
        Some((a, stale))
    }

    /// Forget one answer.
    pub fn remove_q(&self, name: &str, qtype: u16, qclass: u16) {
        let key = (name.to_ascii_lowercase(), qtype, qclass);
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    pub fn put(&self, name: &str, qtype: u16, ans: &[u8]) {
        self.put_q(name, qtype, CLASS_IN, ans);
    }

    pub fn put_q(&self, name: &str, qtype: u16, qclass: u16, ans: &[u8]) {
        self.put_q_with_limit(name, qtype, qclass, ans, CACHE_MAX);
    }

    fn put_q_with_limit(&self, name: &str, qtype: u16, qclass: u16, ans: &[u8], max: usize) {
        if ans.len() < 12 || (ans[2] & 0x02) != 0 {
            return; // skip short or truncated (TC=1) responses
        }
        let rcode = ans[3] & 0x0F;
        let ancount = u16::from_be_bytes([ans[6], ans[7]]);
        let ttl = if rcode == 0 && ancount > 0 {
            let secs = min_ttl(ans)
                .unwrap_or(CACHE_DEFAULT_TTL_SECS)
                .clamp(CACHE_MIN_TTL_SECS, CACHE_MAX_TTL_SECS);
            Duration::from_secs(secs as u64)
        } else if rcode == 3 || (rcode == 0 && ancount == 0) {
            // Short negative cache for NXDOMAIN and NODATA.
            NEG_CACHE_TTL
        } else {
            return; // never cache SERVFAIL, FORMERR, REFUSED, etc.
        };
        let key = (name.to_ascii_lowercase(), qtype, qclass);
        let now = Instant::now();
        let mut g = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() >= max && !g.contains_key(&key) {
            g.retain(|_, (_, exp, _)| now < *exp);
            if g.len() >= max {
                // Evict the oldest entries (up to 1/8 of capacity, at least 1) instead of clearing all.
                let evict_n = (max / 8).max(1).min(g.len());
                let mut order: Vec<(Instant, CacheKey)> =
                    g.iter().map(|(k, (ins, _, _))| (*ins, k.clone())).collect();
                order.sort_by_key(|(ins, _)| *ins);
                for (_, old_key) in order.into_iter().take(evict_n) {
                    g.remove(&old_key);
                }
            }
        }
        g.insert(key, (now, now + ttl, ans.to_vec()));
    }
}

/// Lower every record TTL of a response to at most `max`. Stops quietly at anything malformed.
fn cap_ttls(p: &mut [u8], max: u32) {
    if p.len() < 12 {
        return;
    }
    let count = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]) as usize;
    let (qd, records) = (count(4), count(6) + count(8) + count(10));
    let mut i = 12;
    for _ in 0..qd.min(8) {
        let Some(n) = skip_name(p, i) else { return };
        i = n + 4;
    }
    for _ in 0..records.min(256) {
        let Some(n) = skip_name(p, i) else { return };
        if n + 10 > p.len() {
            return;
        }
        // an OPT pseudo-record (41) keeps flags where others keep the TTL
        if u16::from_be_bytes([p[n], p[n + 1]]) != 41 {
            let ttl = u32::from_be_bytes([p[n + 4], p[n + 5], p[n + 6], p[n + 7]]);
            p[n + 4..n + 8].copy_from_slice(&ttl.min(max).to_be_bytes());
        }
        i = n + 10 + u16::from_be_bytes([p[n + 8], p[n + 9]]) as usize;
    }
}

/// Build a query packet, returning `None` if any label is outside `1..=63` bytes
/// or the total domain name exceeds 253 bytes.
pub fn try_build_query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut v = Vec::with_capacity(trimmed.len() + 18);
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        v.push(label.len() as u8);
        v.extend_from_slice(label.as_bytes());
    }
    v.push(0);
    v.extend_from_slice(&qtype.to_be_bytes());
    v.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(v)
}

/// Build a query packet (used by diagnostics and tests).
/// Returns a 12-byte header with `QDCOUNT=0` if `name` has invalid labels.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    try_build_query(id, name, qtype).unwrap_or_else(|| {
        let [b0, b1] = id.to_be_bytes();
        vec![b0, b1, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]
    })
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
        let add = l + usize::from(!name.is_empty());
        if l & 0xC0 != 0 || i + 1 + l > p.len() || name.len() + add > 253 {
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
    fn an_expired_positive_answer_is_served_stale_for_a_while_only() {
        let mut ans = build_query(1, "x.example", TYPE_A);
        ans[2] = 0x81;
        ans[3] = 0x80;
        ans[7] = 1;
        ans.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 1, 2, 3, 4]);
        let cache = Cache::default();
        cache.put("x.example", TYPE_A, &ans);
        cache.put("gone.example", TYPE_A, &nxdomain(&ans).unwrap());
        let now = Instant::now();
        let at = |name: &str, secs: u64| {
            let later = now + Duration::from_secs(secs);
            cache.lookup(name, TYPE_A, CLASS_IN, [9, 9], later)
        };
        let (fresh, stale) = at("x.example", 1).unwrap();
        assert!(!stale);
        assert_eq!(min_ttl(&fresh), Some(300));
        let (old, stale) = at("x.example", 301).unwrap();
        assert!(stale);
        assert_eq!(old[..2], [9, 9]);
        assert_eq!(min_ttl(&old), Some(STALE_TTL_SECS));
        assert_eq!(answer_ipv4s(&old), answer_ipv4s(&ans));
        // negative answers are never served stale, and nothing is served for ever
        assert!(at("gone.example", 16).is_none());
        assert!(at("x.example", 302 + STALE_MAX.as_secs()).is_none());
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
    fn cache_patches_id_caches_negative_and_skips_servfail() {
        let c = Cache::default();
        let sf = servfail(&build_query(1, "sf.y", TYPE_A)).unwrap();
        c.put("sf.y", TYPE_A, &sf);
        assert!(
            c.get("sf.y", TYPE_A, [0, 9]).is_none(),
            "SERVFAIL is not cached"
        );

        let nd = nodata(&build_query(1, "nd.y", TYPE_A)).unwrap();
        c.put("nd.y", TYPE_A, &nd);
        let nd_hit = c.get("ND.Y", TYPE_A, [0x12, 0x34]).unwrap();
        assert_eq!(
            &nd_hit[0..2],
            &[0x12, 0x34],
            "negative NODATA cached case-insensitively"
        );

        let nx = nxdomain(&build_query(1, "nx.y", TYPE_A)).unwrap();
        c.put("nx.y", TYPE_A, &nx);
        assert_eq!(c.get("nx.y", TYPE_A, [0, 5]).unwrap()[3] & 0x0F, 3);

        let mut ans = nodata(&build_query(1, "x.y", TYPE_A)).unwrap();
        ans[7] = 1; // pretend one answer
        c.put("x.y", TYPE_A, &ans);
        let hit = c.get("X.Y", TYPE_A, [0xAB, 0xCD]).unwrap();
        assert_eq!(&hit[0..2], &[0xAB, 0xCD]);
        assert!(
            c.get_q("x.y", TYPE_A, 3, [0, 1]).is_none(),
            "qclass isolates entries"
        );
    }

    #[test]
    fn cache_honors_clamped_ttl_and_evicts_oldest_not_all() {
        let c = Cache::default();
        let make_a = |name: &str, ttl: u32| {
            let mut r = build_query(1, name, TYPE_A);
            r[2] = 0x81;
            r[3] = 0x80;
            r[7] = 1;
            r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
            r.extend_from_slice(&ttl.to_be_bytes());
            r.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
            r
        };
        assert_eq!(min_ttl(&make_a("a.example", 300)), Some(300));
        assert_eq!(min_ttl(&make_a("a.example", 0)), Some(0));
        let mut two = make_a("a.example", 120);
        two[7] = 2;
        two.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 25, 0, 4, 5, 6, 7, 8]);
        assert_eq!(min_ttl(&two), Some(25));

        for i in 0..5 {
            let n = format!("h{i}.example");
            c.put_q_with_limit(&n, TYPE_A, CLASS_IN, &make_a(&n, 60), 4);
        }
        let present = (0..5)
            .filter(|i| c.get(&format!("h{i}.example"), TYPE_A, [0, 1]).is_some())
            .count();
        assert_eq!(
            present, 4,
            "evicts oldest entry instead of clearing everything"
        );
        assert!(c.get("h0.example", TYPE_A, [0, 1]).is_none());
        assert!(c.get("h4.example", TYPE_A, [0, 1]).is_some());

        // verify clamped TTL stays alive (>0s) even when upstream sent TTL=0
        c.put("zero.example", TYPE_A, &make_a("zero.example", 0));
        let (_, exp, _) = c
            .map
            .lock()
            .unwrap()
            .get(&("zero.example".to_string(), TYPE_A, CLASS_IN))
            .cloned()
            .unwrap();
        let rem = exp.saturating_duration_since(Instant::now());
        assert!(rem >= Duration::from_secs(8) && rem <= Duration::from_secs(10));
    }

    #[test]
    fn shrink_for_udp_keeps_question_section() {
        let q = build_query(0xCAFE, "large.example.com", TYPE_A);
        let q_end = q.len();
        let mut big = q.clone();
        big[2] = 0x81;
        big[3] = 0x80;
        big[6..8].copy_from_slice(&100u16.to_be_bytes());
        big.resize(1800, 0);
        let stub = shrink_for_udp(&big);
        assert_eq!(stub.len(), q_end);
        assert_eq!(&stub[0..2], &[0xCA, 0xFE]);
        assert_eq!(stub[2] & 0x02, 0x02, "TC set");
        assert_eq!(&stub[4..6], &[0, 1], "QDCOUNT=1");
        assert_eq!(&stub[6..12], &[0; 6], "AN=NS=AR=0");
        assert_eq!(parse_question(&stub).unwrap().name, "large.example.com");
        assert_eq!(shrink_for_udp(&q), q);
    }

    #[test]
    fn validates_labels_and_reply_matching() {
        let long_label = "a".repeat(64);
        assert!(try_build_query(1, &format!("{long_label}.com"), TYPE_A).is_none());
        assert!(try_build_query(1, "a..b.com", TYPE_A).is_none());
        let bad = build_query(0x1122, &format!("{long_label}.com"), TYPE_A);
        assert_eq!(bad.len(), 12);
        assert_eq!(&bad[4..6], &[0, 0]);

        let q = build_query(0x3344, "ok.example", TYPE_A);
        let r = nodata(&q).unwrap();
        assert!(reply_matches(&q, &r));
        assert!(!reply_matches(&q, &q), "QR must be 1");
        let other = nodata(&build_query(0x3345, "ok.example", TYPE_A)).unwrap();
        assert!(!reply_matches(&q, &other), "TXID must match");
    }

    #[tokio::test]
    async fn tcp_exchange_rejects_oversized_query() {
        let (mut a, _b) = tokio::io::duplex(64);
        let huge = vec![0u8; u16::MAX as usize + 1];
        assert!(tcp_exchange(&mut a, &huge).await.is_err());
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
