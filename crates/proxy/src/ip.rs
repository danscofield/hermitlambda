//! Public-address classification (R-PRX-04).
//!
//! Port of `examples/screenshot-tenant/proxy/src/ip.ts`. The proxy must never connect to
//! these addresses, even when an allowlisted hostname resolves to them (DNS rebinding / SSRF
//! defense). Everything not listed is considered public.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Blocked IPv4 networks as `(network, prefix length)`.
const BLOCKED_V4: &[([u8; 4], u32)] = &[
    ([0, 0, 0, 0], 8),       // "this" network
    ([10, 0, 0, 0], 8),      // private
    ([100, 64, 0, 0], 10),   // carrier-grade NAT
    ([127, 0, 0, 0], 8),     // loopback
    ([169, 254, 0, 0], 16),  // link-local, includes instance metadata endpoints
    ([172, 16, 0, 0], 12),   // private
    ([192, 0, 0, 0], 24),    // IETF protocol assignments
    ([192, 0, 2, 0], 24),    // documentation
    ([192, 88, 99, 0], 24),  // 6to4 relay (deprecated)
    ([192, 168, 0, 0], 16),  // private
    ([198, 18, 0, 0], 15),   // benchmarking
    ([198, 51, 100, 0], 24), // documentation
    ([203, 0, 113, 0], 24),  // documentation
    ([224, 0, 0, 0], 4),     // multicast
    ([240, 0, 0, 0], 4),     // reserved, includes broadcast
];

/// Blocked IPv6 networks as `(first segment pair as hextets, prefix length)`.
const BLOCKED_V6: &[([u16; 8], u32)] = &[
    ([0, 0, 0, 0, 0, 0, 0, 0], 128),         // unspecified
    ([0, 0, 0, 0, 0, 0, 0, 1], 128),         // loopback
    ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),     // IPv4-mapped
    ([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96),  // NAT64
    ([0x100, 0, 0, 0, 0, 0, 0, 0], 64),      // discard-only
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23),     // IETF protocol assignments incl. Teredo
    ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32), // documentation
    ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16),     // 6to4
    ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),      // unique local
    ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),     // link-local
    ([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10),     // site-local (deprecated)
    ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),      // multicast
];

fn v4_in(addr: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    (u32::from(addr) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn v6_in(addr: Ipv6Addr, net: [u16; 8], prefix: u32) -> bool {
    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
    (u128::from(addr) & mask) == (u128::from(Ipv6Addr::from(net)) & mask)
}

/// True only for globally routable addresses. IPv4-mapped IPv6 addresses are refused.
#[must_use]
pub fn is_public_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => !BLOCKED_V4.iter().any(|&(n, p)| v4_in(a, n, p)),
        IpAddr::V6(a) => !BLOCKED_V6.iter().any(|&(n, p)| v6_in(a, n, p)),
    }
}

/// True only for syntactically valid, globally routable IP address strings.
#[must_use]
pub fn is_public_address(ip: &str) -> bool {
    ip.parse::<IpAddr>().is_ok_and(is_public_ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rejects_non_public_v4() {
        for s in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_public_address(s), "{s}");
        }
    }

    #[test]
    fn accepts_public_v4() {
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "198.20.0.1",
        ] {
            assert!(is_public_address(s), "{s}");
        }
    }

    #[test]
    fn rejects_non_public_v6() {
        for s in [
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "::ffff:808:808",
            "0:0:0:0:0:ffff:808:808",
            "64:ff9b::808:808",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!is_public_address(s), "{s}");
        }
    }

    #[test]
    fn accepts_public_v6() {
        for s in ["2606:4700:4700::1111", "2001:4860:4860::8888"] {
            assert!(is_public_address(s), "{s}");
        }
    }

    #[test]
    fn rejects_invalid_strings() {
        for s in [
            "",
            "example.com",
            "1.2.3",
            "256.1.1.1",
            "1.2.3.4/8",
            " 8.8.8.8",
        ] {
            assert!(!is_public_address(s), "{s:?}");
        }
    }

    proptest! {
        /// **Validates: Requirements R-PRX-04**
        #[test]
        fn mapped_v6_never_public(v4 in any::<u32>()) {
            let mapped = Ipv4Addr::from(v4).to_ipv6_mapped();
            prop_assert!(!is_public_ip(IpAddr::V6(mapped)));
        }

        /// **Validates: Requirements R-PRX-04**
        #[test]
        fn v4_rfc1918_never_public(b in any::<u8>(), c in any::<u8>(), d in any::<u8>()) {
            prop_assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, b, c, d))));
            prop_assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(192, 168, c, d))));
            prop_assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(172, 16 + (b % 16), c, d))));
        }
    }
}
