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
}
