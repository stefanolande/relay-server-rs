//! Allowed audio sources: a comma-separated list of IPs and/or CIDR ranges,
//! e.g. `203.0.113.7, 10.0.0.0/8, 2001:db8::/32`. An empty list allows every source.

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Net {
    addr: IpAddr,
    prefix: u8,
}

#[derive(Debug, Default)]
pub struct Allowlist {
    nets: Vec<Net>,
}

impl Allowlist {
    pub fn parse(spec: &str) -> Result<Allowlist, String> {
        let mut nets = Vec::new();
        for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (ip, prefix) = match item.split_once('/') {
                Some((ip, p)) => (ip, Some(p)),
                None => (item, None),
            };
            let addr: IpAddr = ip
                .parse()
                .map_err(|_| format!("invalid IP address {ip:?}"))?;
            let addr = addr.to_canonical();
            let max = if addr.is_ipv4() { 32 } else { 128 };
            let prefix = match prefix {
                None => max,
                Some(p) => match p.parse::<u8>() {
                    Ok(p) if p <= max => p,
                    _ => return Err(format!("invalid prefix length in {item:?}")),
                },
            };
            nets.push(Net { addr, prefix });
        }
        Ok(Allowlist { nets })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        // `::ffff:a.b.c.d` (seen on dual-stack sockets) is matched as the IPv4 address.
        let ip = ip.to_canonical();
        self.nets.is_empty() || self.nets.iter().any(|n| n.contains(ip))
    }
}

impl Net {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                masked(u32::from(net).into(), 32, self.prefix)
                    == masked(u32::from(ip).into(), 32, self.prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                masked(net.into(), 128, self.prefix) == masked(ip.into(), 128, self.prefix)
            }
            _ => false,
        }
    }
}

fn masked(v: u128, bits: u8, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        v >> (bits - prefix)
    }
}

impl std::fmt::Display for Allowlist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.nets.is_empty() {
            return f.write_str("any");
        }
        for (i, n) in self.nets.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{}/{}", n.addr, n.prefix)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn empty_allows_everything() {
        let a = Allowlist::parse("  ").unwrap();
        assert!(a.is_empty());
        assert!(a.allows(ip("1.2.3.4")) && a.allows(ip("::1")));
        assert_eq!(a.to_string(), "any");
    }

    #[test]
    fn single_ips_and_ranges() {
        let a = Allowlist::parse("203.0.113.7, 10.0.0.0/8,2001:db8::/32").unwrap();
        assert!(a.allows(ip("203.0.113.7")));
        assert!(!a.allows(ip("203.0.113.8")));
        assert!(a.allows(ip("10.255.1.2")));
        assert!(!a.allows(ip("11.0.0.1")));
        assert!(a.allows(ip("2001:db8:1::5")));
        assert!(!a.allows(ip("2001:db9::5")));
        assert_eq!(a.to_string(), "203.0.113.7/32,10.0.0.0/8,2001:db8::/32");
    }

    #[test]
    fn ipv4_mapped_ipv6_matches_ipv4_rules() {
        let a = Allowlist::parse("192.168.1.0/24").unwrap();
        assert!(a.allows(ip("::ffff:192.168.1.20")));
        assert!(!a.allows(ip("::ffff:192.168.2.20")));
        let b = Allowlist::parse("::ffff:192.168.1.20").unwrap();
        assert!(b.allows(ip("192.168.1.20")));
    }

    #[test]
    fn zero_prefix_matches_family() {
        let a = Allowlist::parse("0.0.0.0/0").unwrap();
        assert!(a.allows(ip("8.8.8.8")));
        assert!(!a.allows(ip("::1")));
    }

    #[test]
    fn rejects_bad_entries() {
        for bad in [
            "1.2.3",
            "1.2.3.4/33",
            "::1/129",
            "10.0.0.0/x",
            "host.example",
        ] {
            assert!(Allowlist::parse(bad).is_err(), "{bad}");
        }
    }
}
