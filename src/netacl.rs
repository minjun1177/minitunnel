//! Address allow-lists.
//!
//! Used in three places: who may open a tunnel connection to the server at all,
//! where a named client is allowed to connect from, and who may reach one
//! public port. An empty list means "no restriction", so a rule only ever
//! narrows access and an unconfigured deployment behaves exactly as before.

use anyhow::{bail, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One allowed network: an address plus how many leading bits must match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    net: IpAddr,
    bits: u8,
}

/// A list of networks. Empty allows everything.
#[derive(Debug, Clone, Default)]
pub struct Acl {
    rules: Vec<Cidr>,
}

impl Acl {
    /// Parses a list of `ADDR` or `ADDR/BITS` entries. A bare address is an
    /// exact match (`/32` for IPv4, `/128` for IPv6).
    pub fn parse<I, S>(entries: I) -> Result<Acl>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut rules = Vec::new();
        for entry in entries {
            for part in entry.as_ref().split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                rules.push(parse_cidr(part)?);
            }
        }
        Ok(Acl { rules })
    }

    /// True when nothing was configured, so every address is welcome.
    pub fn is_open(&self) -> bool {
        self.rules.is_empty()
    }

    /// Is this address covered by one of the rules?
    pub fn allows(&self, ip: IpAddr) -> bool {
        if self.rules.is_empty() {
            return true;
        }
        // A dual-stack listener reports IPv4 peers as `::ffff:a.b.c.d`, and an
        // operator who wrote `10.0.0.0/8` means that host either way.
        let ip = normalize(ip);
        self.rules.iter().any(|r| covers(r, ip))
    }

    /// How the list reads in a log line.
    pub fn describe(&self) -> String {
        if self.rules.is_empty() {
            return "anyone".to_string();
        }
        self.rules
            .iter()
            .map(|r| format!("{}/{}", r.net, r.bits))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Unwraps an IPv4-mapped IPv6 address to the IPv4 address it stands for.
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn parse_cidr(s: &str) -> Result<Cidr> {
    let (addr, bits) = match s.split_once('/') {
        Some((a, b)) => {
            let bits: u8 = b
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("bad prefix length in {s:?}"))?;
            (a.trim(), Some(bits))
        }
        None => (s, None),
    };
    let net: IpAddr = addr
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .map_err(|_| anyhow::anyhow!("{addr:?} is not an IP address (expected 10.0.0.0/8, 1.2.3.4 or 2001:db8::/32)"))?;
    let net = normalize(net);
    let full = if net.is_ipv4() { 32 } else { 128 };
    let bits = bits.unwrap_or(full);
    if bits > full {
        bail!("prefix /{bits} is too long for {net} (max /{full})");
    }
    Ok(Cidr { net, bits })
}

fn covers(rule: &Cidr, ip: IpAddr) -> bool {
    match (rule.net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            masked_v4(net, rule.bits) == masked_v4(ip, rule.bits)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            masked_v6(net, rule.bits) == masked_v6(ip, rule.bits)
        }
        _ => false, // an IPv4 rule never covers an IPv6 peer, or the reverse
    }
}

fn masked_v4(ip: Ipv4Addr, bits: u8) -> u32 {
    let v = u32::from(ip);
    if bits == 0 {
        0
    } else {
        v & (!0u32 << (32 - bits))
    }
}

fn masked_v6(ip: Ipv6Addr, bits: u8) -> u128 {
    let v = u128::from(ip);
    if bits == 0 {
        0
    } else {
        v & (!0u128 << (128 - bits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn an_empty_list_allows_everyone() {
        let acl = Acl::parse(Vec::<String>::new()).unwrap();
        assert!(acl.is_open());
        assert!(acl.allows(ip("203.0.113.9")));
        assert!(acl.allows(ip("2001:db8::1")));
        assert_eq!(acl.describe(), "anyone");
    }

    #[test]
    fn matches_networks_and_bare_addresses() {
        let acl = Acl::parse(["10.0.0.0/8", "203.0.113.9"]).unwrap();
        assert!(acl.allows(ip("10.1.2.3")));
        assert!(acl.allows(ip("203.0.113.9")));
        assert!(!acl.allows(ip("203.0.113.10")));
        assert!(!acl.allows(ip("11.0.0.1")));
    }

    #[test]
    fn a_comma_separated_entry_is_several_rules() {
        let acl = Acl::parse(["10.0.0.0/8, 192.168.0.0/16"]).unwrap();
        assert!(acl.allows(ip("192.168.1.1")));
        assert!(acl.allows(ip("10.9.9.9")));
        assert!(!acl.allows(ip("172.16.0.1")));
    }

    #[test]
    fn handles_prefix_edges() {
        assert!(Acl::parse(["0.0.0.0/0"]).unwrap().allows(ip("8.8.8.8")));
        let exact = Acl::parse(["192.0.2.1/32"]).unwrap();
        assert!(exact.allows(ip("192.0.2.1")));
        assert!(!exact.allows(ip("192.0.2.2")));
        let pair = Acl::parse(["192.0.2.2/31"]).unwrap();
        assert!(pair.allows(ip("192.0.2.3")));
        assert!(!pair.allows(ip("192.0.2.4")));
    }

    #[test]
    fn v6_rules_and_mapped_peers() {
        let acl = Acl::parse(["2001:db8::/32"]).unwrap();
        assert!(acl.allows(ip("2001:db8:1234::1")));
        assert!(!acl.allows(ip("2001:db9::1")));

        // A dual-stack listener hands us ::ffff:10.0.0.7 for an IPv4 peer.
        let v4 = Acl::parse(["10.0.0.0/8"]).unwrap();
        assert!(v4.allows(ip("::ffff:10.0.0.7")));
        assert!(!v4.allows(ip("::ffff:11.0.0.7")));
    }

    #[test]
    fn families_do_not_cross() {
        let v4 = Acl::parse(["0.0.0.0/0"]).unwrap();
        assert!(!v4.allows(ip("2001:db8::1")));
        let v6 = Acl::parse(["::/0"]).unwrap();
        assert!(!v6.allows(ip("203.0.113.9")));
    }

    #[test]
    fn rejects_nonsense() {
        assert!(Acl::parse(["not-an-ip"]).is_err());
        assert!(Acl::parse(["10.0.0.0/33"]).is_err());
        assert!(Acl::parse(["2001:db8::/129"]).is_err());
        assert!(Acl::parse(["10.0.0.0/x"]).is_err());
    }
}
