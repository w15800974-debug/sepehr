//! Smart routes: Iran bypass + ad blocking with a fast index.
//!
//! * domains: `HashSet` of suffix rules, looked up label by label
//! * IPv4: sorted, merged `[start,end]` ranges + binary search
use std::collections::HashSet;
use std::net::Ipv4Addr;

const IRAN_DOMAINS: &str = include_str!("../../../assets/routing/iran_domains.txt");
const IRAN_CIDR: &str = include_str!("../../../assets/routing/iran_cidr.txt");
const ADS_DOMAINS: &str = include_str!("../../../assets/routing/ads_domains.txt");

#[derive(Debug, Default, Clone)]
pub struct DomainSet {
    set: HashSet<String>,
}

impl DomainSet {
    pub fn parse(text: &str) -> Self {
        let mut set = HashSet::new();
        for line in text.lines() {
            let l = line.split('#').next().unwrap_or("").trim();
            if l.is_empty() {
                continue;
            }
            // hosts-file format: "0.0.0.0 domain"
            let tok = l.split_whitespace().last().unwrap_or("");
            let d = tok
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .trim_end_matches('.');
            if d.is_empty() || d.contains('/') || d.contains(':') {
                continue;
            }
            set.insert(d.to_ascii_lowercase());
        }
        Self { set }
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Suffix match: `a.b.example.ir` hits a rule `example.ir` or `ir`.
    pub fn matches(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        let mut cur: &str = &h;
        loop {
            if self.set.contains(cur) {
                return true;
            }
            match cur.find('.') {
                Some(i) => cur = &cur[i + 1..],
                None => return false,
            }
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct CidrSet {
    ranges: Vec<(u32, u32)>,
}

impl CidrSet {
    pub fn parse(text: &str) -> Self {
        let mut raw: Vec<(u32, u32)> = Vec::new();
        for line in text.lines() {
            let l = line.split('#').next().unwrap_or("").trim();
            if l.is_empty() {
                continue;
            }
            let (ip, bits) = match l.split_once('/') {
                Some((a, b)) => (a, b.parse::<u32>().unwrap_or(32)),
                None => (l, 32),
            };
            let Ok(ip) = ip.parse::<Ipv4Addr>() else {
                continue;
            };
            if bits > 32 {
                continue;
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            let start = u32::from(ip) & mask;
            let end = start | !mask;
            raw.push((start, end));
        }
        raw.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(raw.len());
        for (s, e) in raw {
            match merged.last_mut() {
                Some(last) if s <= last.1.saturating_add(1) => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        Self { ranges: merged }
    }

    /// Everything in `self` that is not in `other` (v0.5.0: the tunnel's own resolver must
    /// never stay inside a bypass range such as `10.0.0.0/8`).
    pub fn subtract(&self, other: &CidrSet) -> CidrSet {
        let mut out: Vec<(u32, u32)> = Vec::new();
        for &(s, e) in &self.ranges {
            let mut start = s as u64;
            let end = e as u64;
            for &(os, oe) in &other.ranges {
                let (os, oe) = (os as u64, oe as u64);
                if oe < start || os > end {
                    continue;
                }
                if os > start {
                    out.push((start as u32, (os - 1) as u32));
                }
                start = oe + 1;
                if start > end {
                    break;
                }
            }
            if start <= end {
                out.push((start as u32, end as u32));
            }
        }
        CidrSet { ranges: out }
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        match self.ranges.binary_search_by(|&(s, _)| s.cmp(&v)) {
            Ok(_) => true,
            Err(0) => false,
            Err(i) => self.ranges[i - 1].1 >= v,
        }
    }

    /// Ranges back as CIDR strings (used by the helper for `ip rule` bypass).
    pub fn to_cidrs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for &(s, e) in &self.ranges {
            let mut start = s as u64;
            let end = e as u64;
            while start <= end {
                let mut size = if start == 0 {
                    1u64 << 32
                } else {
                    1u64 << start.trailing_zeros()
                };
                while start + size - 1 > end {
                    size >>= 1;
                }
                let bits = 32 - size.trailing_zeros();
                out.push(format!("{}/{}", Ipv4Addr::from(start as u32), bits));
                start += size;
            }
        }
        out
    }
}

/// What the bridge should do with a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Send through the tunnel chain.
    Proxy,
    /// Connect directly, bypassing the tunnel.
    Direct,
    /// Refuse (ads/trackers).
    Block,
}

#[derive(Debug, Default, Clone)]
pub struct RouteIndex {
    pub iran_domains: DomainSet,
    pub iran_cidr: CidrSet,
    pub ads: DomainSet,
    pub bypass_iran: bool,
    pub block_ads: bool,
    /// Extra user rules (`--route-direct`, `--route-block`).
    pub user_direct: DomainSet,
    pub user_block: DomainSet,
}

impl RouteIndex {
    /// Built-in lists, overridable by `~/.local/share/sepehr/routing/<name>.txt`.
    pub fn load(bypass_iran: bool, block_ads: bool) -> Self {
        let dir = crate::paths::data_dir().join("routing");
        let pick = |name: &str, builtin: &str| -> String {
            std::fs::read_to_string(dir.join(name)).unwrap_or_else(|_| builtin.to_string())
        };
        Self {
            iran_domains: DomainSet::parse(&pick("iran_domains.txt", IRAN_DOMAINS)),
            iran_cidr: CidrSet::parse(&pick("iran_cidr.txt", IRAN_CIDR)),
            ads: DomainSet::parse(&pick("ads_domains.txt", ADS_DOMAINS)),
            bypass_iran,
            block_ads,
            ..Default::default()
        }
    }

    pub fn builtin_iran_cidrs() -> Vec<String> {
        CidrSet::parse(IRAN_CIDR).to_cidrs()
    }

    pub fn judge_host(&self, host: &str) -> Verdict {
        if self.user_block.matches(host) || (self.block_ads && self.ads.matches(host)) {
            return Verdict::Block;
        }
        if self.user_direct.matches(host) || (self.bypass_iran && self.iran_domains.matches(host)) {
            return Verdict::Direct;
        }
        Verdict::Proxy
    }

    /// Smart detection on a DNS answer: which of the returned `ips` must be sent direct.
    ///
    /// * the queried name (or any CNAME target in the answer) is a direct name, i.e. in the
    ///   Iranian domain list or in `split_direct_domains`: **every** returned address is direct. This is
    ///   what catches an Iranian site behind a foreign CDN (Cloudflare, ...), whose address
    ///   is not in `iran_cidr`;
    /// * otherwise, with Iran bypass on, the addresses that fall inside `iran_cidr` are direct,
    ///   so an Iranian-hosted site on any domain is recognised by where it lives;
    /// * a blocked name never yields anything.
    ///
    /// Loopback / unspecified / multicast / broadcast addresses are never returned.
    pub fn direct_ips(&self, host: &str, aliases: &[String], ips: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
        let usable: Vec<Ipv4Addr> = ips
            .iter()
            .copied()
            .filter(|ip| {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
            })
            .collect();
        if usable.is_empty() || self.judge_host(host) == Verdict::Block {
            return vec![];
        }
        let direct_name = self.judge_host(host) == Verdict::Direct
            || aliases
                .iter()
                .any(|a| self.judge_host(a) == Verdict::Direct);
        if direct_name {
            return usable;
        }
        if self.bypass_iran {
            return usable
                .into_iter()
                .filter(|ip| self.iran_cidr.contains(*ip))
                .collect();
        }
        vec![]
    }

    /// Is a CNAME target of the answer blocked (a tracker hiding behind a first-party name)?
    pub fn blocked_alias(&self, aliases: &[String]) -> bool {
        aliases.iter().any(|a| self.judge_host(a) == Verdict::Block)
    }

    pub fn judge_ip(&self, ip: std::net::IpAddr) -> Verdict {
        if let std::net::IpAddr::V4(v4) = ip {
            if self.bypass_iran && self.iran_cidr.contains(v4) {
                return Verdict::Direct;
            }
        }
        Verdict::Proxy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_matching() {
        let d = DomainSet::parse("# c\nir\nexample.com\n0.0.0.0 tracker.net\n*.wild.org\n");
        assert!(d.matches("digikala.ir"));
        assert!(d.matches("a.b.example.com"));
        assert!(!d.matches("notexample.com"));
        assert!(d.matches("tracker.net"));
        assert!(d.matches("x.wild.org"));
        assert!(!d.matches("com"));
    }

    #[test]
    fn ranges_merge_and_search() {
        let c = CidrSet::parse("10.0.0.0/24\n10.0.1.0/24\n10.0.3.0/24\n192.168.0.0/16\n");
        assert_eq!(c.len(), 3, "adjacent /24s merge");
        assert!(c.contains("10.0.1.77".parse().unwrap()));
        assert!(!c.contains("10.0.2.1".parse().unwrap()));
        assert!(c.contains("10.0.3.255".parse().unwrap()));
        assert!(!c.contains("9.255.255.255".parse().unwrap()));
        assert!(c.contains("192.168.44.1".parse().unwrap()));
    }

    #[test]
    fn cidr_roundtrip() {
        let c = CidrSet::parse("10.0.0.0/24\n10.0.1.0/24\n");
        assert_eq!(c.to_cidrs(), vec!["10.0.0.0/23".to_string()]);
        let c2 = CidrSet::parse("1.2.3.4/32\n");
        assert_eq!(c2.to_cidrs(), vec!["1.2.3.4/32".to_string()]);
    }

    #[test]
    fn builtin_lists_load() {
        let r = RouteIndex::load(true, true);
        assert!(!r.iran_domains.is_empty());
        assert!(r.iran_cidr.len() > 100);
        assert!(!r.ads.is_empty());
        assert_eq!(r.judge_host("digikala.ir"), Verdict::Direct);
        assert_eq!(r.judge_host("example.org"), Verdict::Proxy);
    }

    #[test]
    fn toggles_off_means_proxy() {
        let r = RouteIndex::load(false, false);
        assert_eq!(r.judge_host("digikala.ir"), Verdict::Proxy);
    }

    #[test]
    fn subtract_carves_holes_out_of_ranges() {
        let a = CidrSet::parse("10.0.0.0/8\n192.168.0.0/16");
        let hole = CidrSet::parse("10.255.255.1/32\n10.255.255.0/24");
        let r = a.subtract(&hole);
        assert!(r.contains("10.0.0.1".parse().unwrap()));
        assert!(r.contains("10.255.254.255".parse().unwrap()));
        assert!(!r.contains("10.255.255.0".parse().unwrap()));
        assert!(!r.contains("10.255.255.1".parse().unwrap()));
        assert!(r.contains("192.168.5.5".parse().unwrap()));
        assert_eq!(a.subtract(&CidrSet::default()).to_cidrs(), a.to_cidrs());
        assert!(a.subtract(&CidrSet::parse("0.0.0.0/0")).is_empty());
        let edge = CidrSet::parse("10.0.0.0/8")
            .subtract(&CidrSet::parse("10.0.0.0/32\n10.255.255.255/32"));
        assert!(!edge.contains("10.0.0.0".parse().unwrap()));
        assert!(edge.contains("10.0.0.1".parse().unwrap()));
        assert!(!edge.contains("10.255.255.255".parse().unwrap()));
        assert!(edge.contains("10.255.255.254".parse().unwrap()));
    }

    fn full_index() -> RouteIndex {
        RouteIndex::load(true, true)
    }

    #[test]
    fn iran_database_is_comprehensive_and_clean() {
        // the built-in files, not the user's override
        let d = DomainSet::parse(IRAN_DOMAINS);
        let c = CidrSet::parse(IRAN_CIDR);
        assert!(d.len() > 250, "{} domains", d.len());
        assert!(c.len() > 1500, "{} ranges", c.len());
        for host in [
            "digikala.com",
            "cdn.digikala.com",
            "snapp.taxi",
            "app.snapp.cab",
            "tapsi.cab",
            "divar.cloud",
            "torob.com",
            "sheypoor.com",
            "zarinpal.com",
            "mydigipay.com",
            "asanpardakht.com",
            "arvancloud.com",
            "tehrantimes.com",
            "tasnimnews.com",
            "sharif.edu",
            "eitaa.com",
            "aparat.com",
            "bmi.ir",
            "www.sub.mellat.ir",
            "khamenei.ir",
            "x.ac.ir",
            "tebyan.net",
        ] {
            assert!(d.matches(host), "{host} must be an Iranian domain");
        }
        for host in [
            "google.com",
            "github.com",
            "example.org",
            "wikipedia.org",
            "notdigikala.com",
            "digikala.com.evil.example",
            "cloudflare.com",
        ] {
            assert!(!d.matches(host), "{host} must not be an Iranian domain");
        }
        // address ranges: Iranian blocks in, LAN / loopback / the virtual resolver / foreign out
        for ip in ["2.144.0.1", "2.176.5.5", "5.22.0.1"] {
            assert!(c.contains(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.1.1.1",
            "192.168.1.1",
            "127.0.0.1",
            "198.18.0.2",
            "100.64.0.1",
            "224.0.0.1",
            "1.1.1.1",
            "8.8.8.8",
            "104.16.1.1",
            "140.82.112.3",
        ] {
            assert!(!c.contains(ip.parse().unwrap()), "{ip} must not be Iranian");
        }
        // the CIDR export for the kernel set is made of valid, non-overlapping blocks
        let cidrs = c.to_cidrs();
        assert!(cidrs.len() >= c.len());
        assert_eq!(CidrSet::parse(&cidrs.join("\n")).to_cidrs(), cidrs);
    }

    #[test]
    fn dns_answer_inside_iran_cidr_is_direct_even_for_an_unknown_domain() {
        let r = full_index();
        let host = "some-new-shop.example.com";
        assert_eq!(r.judge_host(host), Verdict::Proxy, "not in the text list");
        let iran: Ipv4Addr = "5.22.0.1".parse().unwrap();
        let foreign: Ipv4Addr = "93.184.216.34".parse().unwrap();
        assert_eq!(r.direct_ips(host, &[], &[iran, foreign]), vec![iran]);
        assert!(r.direct_ips(host, &[], &[foreign]).is_empty());
        // Iran bypass off: the address alone decides nothing
        let off = RouteIndex::load(false, false);
        assert!(off.direct_ips(host, &[], &[iran]).is_empty());
    }

    #[test]
    fn iranian_site_behind_a_foreign_cdn_is_found_by_name() {
        let r = full_index();
        // Cloudflare addresses are not Iranian, but the name is
        let cf: Vec<Ipv4Addr> = vec!["104.21.5.6".parse().unwrap(), "172.67.8.9".parse().unwrap()];
        assert!(!r.iran_cidr.contains(cf[0]) && !r.iran_cidr.contains(cf[1]));
        assert_eq!(r.direct_ips("www.digikala.com", &[], &cf), cf);
        assert_eq!(r.direct_ips("torob.com", &[], &cf), cf);
        // the same addresses for a foreign name stay in the tunnel
        assert!(r.direct_ips("example.org", &[], &cf).is_empty());
        // an alias (CNAME) to an Iranian name counts too
        assert_eq!(
            r.direct_ips("shop.example.org", &["edge.arvancloud.com".into()], &cf),
            cf
        );
    }

    #[test]
    fn user_direct_domains_work_with_iran_bypass_off_and_blocked_names_win() {
        let mut r = RouteIndex::load(false, true);
        r.user_direct = DomainSet::parse("my-office.example.net\nads.tracker.test");
        r.user_block = DomainSet::parse("blocked.example.net");
        let ip: Ipv4Addr = "203.0.113.7".parse().unwrap();
        assert_eq!(
            r.direct_ips("vpn.my-office.example.net", &[], &[ip]),
            vec![ip]
        );
        assert!(
            r.direct_ips("digikala.com", &[], &[ip]).is_empty(),
            "Iran bypass is off"
        );
        assert!(r.direct_ips("blocked.example.net", &[], &[ip]).is_empty());
        assert!(r.blocked_alias(&["blocked.example.net".to_string()]));
        assert!(!r.blocked_alias(&["fine.example.net".to_string()]));
        // loopback / unspecified / multicast are never injected
        let junk: Vec<Ipv4Addr> = ["127.0.0.1", "0.0.0.0", "224.0.0.9", "255.255.255.255"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert!(r
            .direct_ips("vpn.my-office.example.net", &[], &junk)
            .is_empty());
    }
}
