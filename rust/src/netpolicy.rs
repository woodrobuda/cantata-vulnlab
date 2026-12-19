// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Deny-all network policy. Default allows only loopback; extras must be private lab ranges.
pub use crate::error::PolicyError;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

pub const LOOPBACK_NAMES: &[&str] = &["localhost"];
pub const DEFAULT_ALLOW: &[&str] = &["127.0.0.0/8", "::1/128"];

const PRIVATE_BLOCKS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "fc00::/7",
    "::1/128",
];

fn parse_net_strict(s: &str) -> Result<IpNet, PolicyError> {
    IpNet::from_str(s).map_err(|_| PolicyError::new(format!("invalid network {s:?}")))
}

/// Python `ipaddress.ip_network(..., strict=False)`: mask host bits.
pub fn parse_net_loose(s: &str) -> Option<IpNet> {
    if let Ok(net) = IpNet::from_str(s) {
        return Some(net.trunc());
    }
    // ipnet rejects host bits; parse addr/prefix and truncate.
    let (addr, prefix) = s.split_once('/')?;
    let ip = IpAddr::from_str(addr).ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            let net = ipnet::Ipv4Net::new(v4, prefix).ok()?;
            Some(IpNet::V4(net.trunc()))
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            let net = ipnet::Ipv6Net::new(v6, prefix).ok()?;
            Some(IpNet::V6(net.trunc()))
        }
    }
}

fn all_private(net: &IpNet) -> bool {
    PRIVATE_BLOCKS.iter().any(|b| {
        let block = IpNet::from_str(b).expect("static private block");
        net.addr().is_ipv4() == block.addr().is_ipv4() && block.contains(net)
    })
}

fn ip_in_net(addr: IpAddr, net: &IpNet) -> bool {
    addr.is_ipv4() == net.addr().is_ipv4() && net.contains(&addr)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPolicy {
    pub networks: Vec<IpNet>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            networks: DEFAULT_ALLOW
                .iter()
                .map(|n| parse_net_strict(n).expect("default allow"))
                .collect(),
        }
    }
}

impl NetworkPolicy {
    pub fn from_entries<I, S>(extra: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut nets: Vec<IpNet> = DEFAULT_ALLOW
            .iter()
            .map(|n| parse_net_strict(n).expect("default allow"))
            .collect();
        for e in extra {
            let raw = e.as_ref();
            let net = parse_net_loose(raw.trim()).ok_or_else(|| {
                PolicyError::new(format!(
                    "invalid allowlist entry (hostnames are not accepted): {raw:?}"
                ))
            })?;
            if !all_private(&net) {
                return Err(PolicyError::new(format!(
                    "allowlist entry {raw:?} covers non-lab (public) address space"
                )));
            }
            nets.push(net);
        }
        Ok(Self { networks: nets })
    }

    /// Raise PolicyError unless host is an allowed literal. No DNS is ever performed.
    pub fn check_host(&self, host: &str) -> Result<(), PolicyError> {
        let h = python_strip_brackets(host.trim());
        if LOOPBACK_NAMES.iter().any(|n| h.eq_ignore_ascii_case(n)) {
            return Ok(());
        }
        let mut addr = IpAddr::from_str(h).map_err(|_| {
            PolicyError::new(format!(
                "hostname {host:?} refused (only 'localhost' or literal allowlisted IPs; no DNS)"
            ))
        })?;
        if let IpAddr::V6(v6) = addr {
            if let Some(v4) = ipv4_mapped(&v6) {
                addr = IpAddr::V4(v4);
            }
        }
        if !self.networks.iter().any(|n| ip_in_net(addr, n)) {
            return Err(PolicyError::new(format!(
                "address {host:?} is not in the network allowlist"
            )));
        }
        Ok(())
    }

    pub fn allows(&self, host: &str) -> bool {
        self.check_host(host).is_ok()
    }
}

fn python_strip_brackets(s: &str) -> &str {
    s.trim_matches(|c| c == '[' || c == ']')
}

fn ipv4_mapped(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    v6.to_ipv4_mapped()
}

pub fn parse_ip_literal(s: &str) -> Option<IpAddr> {
    IpAddr::from_str(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_allows_loopback() {
        let p = NetworkPolicy::default();
        for h in [
            "localhost",
            "127.0.0.1",
            "127.9.9.9",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
        ] {
            assert!(p.allows(h), "{h}");
        }
    }

    #[test]
    fn default_blocks_non_localhost() {
        let p = NetworkPolicy::default();
        for h in [
            "8.8.8.8",
            "1.1.1.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.30.0.2",
            "example.com",
            "0.0.0.0",
            "169.254.169.254",
            "2001:4860:4860::8888",
            "localhost.evil.com",
            "::ffff:8.8.8.8",
            "",
        ] {
            assert!(!p.allows(h), "{h}");
        }
    }

    #[test]
    fn private_lab_range_and_public_rejected() {
        let p = NetworkPolicy::from_entries(["172.30.0.0/24"]).unwrap();
        assert!(p.allows("172.30.0.7"));
        assert!(!p.allows("172.30.1.7"));
        assert!(!p.allows("8.8.8.8"));
        for bad in [
            "0.0.0.0/0",
            "8.8.8.0/24",
            "10.0.0.0/7",
            "::/0",
            "example.com",
            "172.0.0.0/8",
        ] {
            assert!(NetworkPolicy::from_entries([bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn no_dns_for_hostnames() {
        assert!(!NetworkPolicy::default().allows("some-host.lab"));
    }
}
