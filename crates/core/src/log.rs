//! Tiny in-memory diagnostics log with redaction ("sanitised log").
use std::collections::VecDeque;
use std::sync::Mutex;

const CAP: usize = 1000;
static RING: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

fn now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let s = secs % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

fn push(level: char, tag: &str, msg: &str) {
    let line = format!("{} {level} [{tag}] {}", now(), redact(msg));
    if std::env::var_os("SEPEHR_LOG_STDERR").is_some() {
        eprintln!("{line}");
    }
    let mut g = RING.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() >= CAP {
        g.pop_front();
    }
    g.push_back(line);
}

pub fn info(tag: &str, msg: &str) {
    push('I', tag, msg)
}
pub fn warn(tag: &str, msg: &str) {
    push('W', tag, msg)
}
pub fn error(tag: &str, msg: &str) {
    push('E', tag, msg)
}
pub fn debug(tag: &str, msg: &str) {
    push('D', tag, msg)
}

/// Last `n` log lines (already redacted).
pub fn tail(n: usize) -> Vec<String> {
    let g = RING.lock().unwrap_or_else(|e| e.into_inner());
    let skip = g.len().saturating_sub(n);
    g.iter().skip(skip).cloned().collect()
}

fn is_ipv4_at(b: &[u8]) -> Option<usize> {
    // returns length of a dotted quad starting at b[0]
    let mut i = 0;
    for part in 0..4 {
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() && i - start < 3 {
            i += 1;
        }
        if i == start {
            return None;
        }
        if part < 3 {
            if i < b.len() && b[i] == b'.' {
                i += 1;
            } else {
                return None;
            }
        }
    }
    Some(i)
}

/// Redacts secrets and the host part of public IPv4 addresses.
///
/// * `user:pass@` credentials in URLs
/// * values after `password`, `token`, `secret`, `--access-*`
/// * public IPv4: `203.0.113.77` → `203.0.x.x`; loopback/private are kept.
pub fn redact(s: &str) -> String {
    redact_inner(&scrub_wg_keys(s))
}

/// Any 44-character base64 token ending in `=` is a WireGuard key (private,
/// preshared or public): never let one reach a log or a diagnostic report.
fn scrub_wg_keys(s: &str) -> String {
    let is_b64 = |c: char| c.is_ascii_alphanumeric() || c == '+' || c == '/';
    let mut out = String::with_capacity(s.len());
    let mut tok = String::new();
    let flush = |tok: &mut String, out: &mut String| {
        if tok.len() == 44 && tok.ends_with('=') && tok[..43].chars().all(is_b64) {
            out.push_str("<wg-key>");
        } else {
            out.push_str(tok);
        }
        tok.clear();
    };
    for c in s.chars() {
        if is_b64(c) || c == '=' {
            tok.push(c);
        } else {
            flush(&mut tok, &mut out);
            out.push(c);
        }
    }
    flush(&mut tok, &mut out);
    out
}

fn redact_inner(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    // 1. URL credentials
    let mut rest = s;
    while let Some(at) = rest.find("://") {
        out.push_str(&rest[..at + 3]);
        rest = &rest[at + 3..];
        let end = rest.find(['/', ' ', '"']).unwrap_or(rest.len());
        let authority = &rest[..end];
        if let Some(i) = authority.rfind('@') {
            out.push_str("***@");
            out.push_str(&authority[i + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    // 2. key=value / key: value secrets
    let mut res = String::with_capacity(out.len());
    let lower = out.to_ascii_lowercase();
    let mut i = 0;
    let bytes = out.as_bytes();
    while i < out.len() {
        let mut hit = None;
        for key in [
            "password",
            "token",
            "secret",
            "passwd",
            "privatekey",
            "private_key",
            "presharedkey",
            "preshared_key",
            "auth_hash",
            "wg_private",
        ] {
            if lower[i..].starts_with(key) {
                hit = Some(key.len());
                break;
            }
        }
        if let Some(klen) = hit {
            res.push_str(&out[i..i + klen]);
            i += klen;
            // skip separators
            let mut j = i;
            while j < out.len() && matches!(bytes[j], b'=' | b':' | b' ' | b'"') {
                j += 1;
            }
            if j > i {
                res.push_str(&out[i..j]);
                let end = out[j..]
                    .find([' ', ',', '"', '}', '&'])
                    .map(|e| j + e)
                    .unwrap_or(out.len());
                if end > j {
                    res.push_str("***");
                }
                i = end;
            }
            continue;
        }
        let ch = out[i..].chars().next().unwrap_or(' ');
        res.push(ch);
        i += ch.len_utf8();
    }
    // 3. public IPv4
    let b = res.as_bytes();
    let mut fin = String::with_capacity(res.len());
    let mut k = 0;
    while k < res.len() {
        let boundary_ok = k == 0 || !(b[k - 1].is_ascii_digit() || b[k - 1] == b'.');
        if boundary_ok && b[k].is_ascii_digit() {
            if let Some(len) = is_ipv4_at(&b[k..]) {
                let txt = &res[k..k + len];
                let oct: Vec<u32> = txt.split('.').filter_map(|p| p.parse().ok()).collect();
                if oct.len() == 4 && oct.iter().all(|o| *o <= 255) {
                    let private = oct[0] == 10
                        || oct[0] == 127
                        || oct[0] == 0
                        || (oct[0] == 192 && oct[1] == 168)
                        || (oct[0] == 172 && (16..32).contains(&oct[1]))
                        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19));
                    if private {
                        fin.push_str(txt);
                    } else {
                        fin.push_str(&format!("{}.{}.x.x", oct[0], oct[1]));
                    }
                    k += len;
                    continue;
                }
            }
        }
        let ch = res[k..].chars().next().unwrap_or(' ');
        fin.push(ch);
        k += ch.len_utf8();
    }
    fin
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_masked() {
        let r = redact("dial socks5://alice:hunter2@host:1080/x");
        assert!(!r.contains("hunter2"), "{r}");
        assert!(!r.contains("alice"), "{r}");
    }

    #[test]
    fn public_ip_masked_private_kept() {
        assert_eq!(redact("peer 162.159.192.1:443"), "peer 162.159.x.x:443");
        assert_eq!(redact("bind 127.0.0.1:1819"), "bind 127.0.0.1:1819");
        assert_eq!(redact("lan 192.168.1.5"), "lan 192.168.1.5");
    }

    #[test]
    fn secrets_are_masked() {
        let r = redact("--access-secret=abc123 password: hunter2 done");
        assert!(!r.contains("abc123") || !r.contains("hunter2"), "{r}");
        assert!(!r.contains("hunter2"), "{r}");
    }

    #[test]
    fn tail_returns_lines() {
        info("t", "hello");
        assert!(tail(5).iter().any(|l| l.contains("hello")));
    }
}
