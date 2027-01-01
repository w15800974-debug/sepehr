//! Tiny in-memory diagnostics log with redaction ("sanitised log").
use std::collections::VecDeque;
use std::io::Write;
use std::net::Ipv6Addr;
use std::sync::Mutex;

const CAP: usize = 1000;
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
static RING: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static LOG_FILE: Mutex<Option<(std::fs::File, u64)>> = Mutex::new(None);
type LogSink = fn(&str, &str, &str);
static SINK: Mutex<Option<LogSink>> = Mutex::new(None);

/// Register an optional log forwarding sink (e.g. Android logcat).
pub fn set_sink(f: LogSink) {
    *SINK.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
}

fn open_append_private(path: &std::path::Path) -> Option<(std::fs::File, u64)> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    Some((f, len))
}

/// Open `paths::log_file()` with mode `0o600`, rotating at 5 MiB to `.1`.
pub fn open_log_file() {
    let path = crate::paths::log_file();
    if let Some(dir) = path.parent() {
        let _ = crate::paths::ensure_dir(dir);
    }
    if std::fs::metadata(&path)
        .map(|m| m.len() >= MAX_LOG_BYTES)
        .unwrap_or(false)
    {
        let _ = std::fs::rename(&path, path.with_extension("log.1"));
    }
    if let Some(fh) = open_append_private(&path) {
        *LOG_FILE.lock().unwrap_or_else(|e| e.into_inner()) = Some(fh);
    }
}

fn write_log_file(line: &str) {
    let mut g = LOG_FILE.lock().unwrap_or_else(|e| e.into_inner());
    let Some((ref mut f, ref mut len)) = *g else {
        return;
    };
    let bytes = line.as_bytes();
    let add = bytes.len() as u64 + 1;
    if *len + add >= MAX_LOG_BYTES {
        drop(g);
        open_log_file();
        let mut g2 = LOG_FILE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ref mut f2, ref mut len2)) = *g2 {
            if f2
                .write_all(bytes)
                .and_then(|()| f2.write_all(b"\n"))
                .is_ok()
            {
                *len2 += add;
            }
        }
        return;
    }
    if f.write_all(bytes).and_then(|()| f.write_all(b"\n")).is_ok() {
        *len += add;
    }
}

fn now() -> String {
    #[cfg(not(windows))]
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    #[cfg(unix)]
    {
        let t = secs as libc::time_t;
        let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
        // SAFETY: `t` and `tm` are valid pointers for `localtime_r`.
        let ok = unsafe { !libc::localtime_r(&t, tm.as_mut_ptr()).is_null() };
        if ok {
            let tm = unsafe { tm.assume_init() };
            return format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec);
        }
    }
    #[cfg(windows)]
    {
        let mut st = windows_sys::Win32::Foundation::SYSTEMTIME {
            wYear: 0,
            wMonth: 0,
            wDayOfWeek: 0,
            wDay: 0,
            wHour: 0,
            wMinute: 0,
            wSecond: 0,
            wMilliseconds: 0,
        };
        // SAFETY: valid writable SYSTEMTIME pointer.
        unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut st) };
        format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
    }
    #[cfg(not(windows))]
    {
        let s = secs % 86_400;
        format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
    }
}

fn push(level: char, tag: &str, msg: &str) {
    let safe_msg = redact(msg);
    let line = format!("{} {level} [{tag}] {safe_msg}", now());
    if std::env::var_os("SEPEHR_LOG_STDERR").is_some() {
        // never `eprintln!`: it panics (and release builds abort) once the reader has gone
        let _ = writeln!(std::io::stderr(), "{line}");
    }
    if let Some(sink) = *SINK.lock().unwrap_or_else(|e| e.into_inner()) {
        let mut lbuf = [0u8; 4];
        sink(level.encode_utf8(&mut lbuf), tag, &safe_msg);
    }
    write_log_file(&line);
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

/// Redacts secrets and the host part of public IPv4/IPv6 addresses.
///
/// * `user:pass@` credentials in URLs
/// * `Bearer <tok>` tokens
/// * values after `password`, `token`, `secret`, `authHash`, `secure_token_sig`, `2fa_code`, `cookie`, `ike_user`, `ike_pass`, etc.
/// * public IPv4: `203.0.113.77` → `203.0.x.x`; loopback/private are kept.
/// * public IPv6: masked to `<prefix>::xxxx`; loopback/ULA/link-local are kept.
static SECRETS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Register a password (the bridge server's) that no log line or report may carry.
pub fn add_secret(secret: &str) {
    if secret.len() < 3 {
        return;
    }
    let mut g = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
    if !g.iter().any(|s| s == secret) {
        g.push(secret.to_string());
    }
}

pub fn redact(s: &str) -> String {
    let mut s = s.to_string();
    for secret in SECRETS.lock().unwrap_or_else(|e| e.into_inner()).iter() {
        s = s.replace(secret.as_str(), "<secret>");
    }
    redact_inner(&scrub_wg_keys(&s))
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

fn redact_ipv6_tokens(s: &str) -> String {
    let is_v6_char = |c: char| c.is_ascii_hexdigit() || c == ':';
    let mut out = String::with_capacity(s.len());
    let mut tok = String::new();
    let flush = |tok: &mut String, out: &mut String| {
        if tok.matches(':').count() >= 2 {
            let trimmed = tok.trim_matches(':');
            let candidate = if tok.starts_with("::") || tok.ends_with("::") {
                tok.as_str()
            } else {
                trimmed
            };
            if let Ok(v6) = candidate.parse::<Ipv6Addr>() {
                let segs = v6.segments();
                let keep = v6.is_loopback()
                    || v6.is_unspecified()
                    || (segs[0] & 0xfe00) == 0xfc00
                    || (segs[0] & 0xffc0) == 0xfe80;
                if keep || v6.to_ipv4_mapped().is_some() {
                    out.push_str(tok);
                } else {
                    let lead = if tok.starts_with("::") {
                        "::"
                    } else if tok.starts_with(':') {
                        ":"
                    } else {
                        ""
                    };
                    let tail = if tok.ends_with(':') && !tok.ends_with("::") {
                        ":"
                    } else {
                        ""
                    };
                    if lead == "::" {
                        out.push_str(&format!("::xxxx{tail}"));
                    } else {
                        out.push_str(&format!("{lead}{:x}:{:x}::xxxx{tail}", segs[0], segs[1]));
                    }
                }
                tok.clear();
                return;
            }
        }
        out.push_str(tok);
        tok.clear();
    };
    for c in s.chars() {
        if is_v6_char(c) {
            tok.push(c);
        } else {
            flush(&mut tok, &mut out);
            out.push(c);
        }
    }
    flush(&mut tok, &mut out);
    out
}

/// Offset of the quote that ends a value, skipping `\"` escapes. An empty value ends at once.
fn closing_quote(b: &[u8], quote: u8) -> Option<usize> {
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            c if c == quote => return Some(i),
            _ => i += 1,
        }
    }
    None
}

fn redact_inner(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    // 1. URL credentials
    let mut rest = s;
    while let Some(at) = rest.find("://") {
        out.push_str(&rest[..at + 3]);
        rest = &rest[at + 3..];
        let end = rest
            .find(['/', ' ', '"', '?', '#', '\'', ')', ','])
            .unwrap_or(rest.len());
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
    // 2. Bearer tokens and key=value / key: value secrets
    let mut res = String::with_capacity(out.len());
    let lower = out.to_ascii_lowercase();
    let mut i = 0;
    let bytes = out.as_bytes();
    while i < out.len() {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if prev_ok && lower[i..].starts_with("bearer ") {
            res.push_str(&out[i..i + 7]);
            i += 7;
            while i < out.len() && bytes[i] == b' ' {
                res.push(' ');
                i += 1;
            }
            let end = out[i..]
                .find([' ', ',', '"', '\'', '}', '&', ';', ')', '\r', '\n'])
                .map(|e| i + e)
                .unwrap_or(out.len());
            if end > i {
                res.push_str("***");
                i = end;
            }
            continue;
        }
        let mut hit = None;
        for key in [
            "secure_token_sig",
            "secure_token",
            "password",
            "token",
            "secret",
            "passwd",
            "privatekey",
            "private_key",
            "presharedkey",
            "preshared_key",
            "auth_hash",
            "authhash",
            "wg_private",
            "2fa_code",
            "cookie",
            "ike_user",
            "ike_pass",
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
            while j < out.len() && matches!(bytes[j], b'=' | b':' | b' ' | b'"' | b'\'') {
                j += 1;
            }
            if j > i {
                res.push_str(&out[i..j]);
                // a quoted value runs to its closing quote, spaces and commas included
                let end = match bytes[j - 1] {
                    q @ (b'"' | b'\'') => closing_quote(&bytes[j..], q),
                    _ => out[j..].find([' ', ',', '"', '\'', '}', '&', ';', ')']),
                }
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
                let after_ok =
                    k + len == b.len() || !(b[k + len].is_ascii_digit() || b[k + len] == b'.');
                let txt = &res[k..k + len];
                let oct: Vec<u32> = txt.split('.').filter_map(|p| p.parse().ok()).collect();
                if after_ok && oct.len() == 4 && oct.iter().all(|o| *o <= 255) {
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
    // 4. public IPv6
    redact_ipv6_tokens(&fin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quoted_secret_with_spaces_is_hidden_whole() {
        let r = redact(r#"{"password":"correct \"horse\" battery, staple","n":1}"#);
        assert!(!r.contains("horse") && !r.contains("staple"), "{r}");
        assert!(r.contains(r#""n":1"#), "{r}");
    }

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
        assert!(!r.contains("abc123") && !r.contains("hunter2"), "{r}");
        let r2 = redact("Authorization: Bearer tok_xyz123 authHash=h1 secure_token_sig=s1 2fa_code=123456 cookie=c1 ike_user=u1 ike_pass=p1");
        for leak in ["tok_xyz123", "h1", "s1", "123456", "c1", "u1", "p1"] {
            assert!(!r2.contains(leak), "leaked {leak} in {r2}");
        }
        let r3 = redact("url (socks5://user:pass@host:1080?x=1) and https://u:p@h#frag");
        assert!(!r3.contains("pass") && !r3.contains("u:p"), "{r3}");
        let r4 = redact("v1.2.3.4.5 and 2001:db8:85a3::8a2e:370:7334 and fe80::1 and ::1");
        assert!(r4.contains("1.2.3.4.5"), "version must not be masked: {r4}");
        assert!(!r4.contains("7334"), "public IPv6 masked: {r4}");
        assert!(
            r4.contains("fe80::1") && r4.contains("::1"),
            "local IPv6 kept: {r4}"
        );
    }

    #[test]
    fn tail_returns_lines() {
        info("t", "hello");
        assert!(tail(5).iter().any(|l| l.contains("hello")));
    }
}
