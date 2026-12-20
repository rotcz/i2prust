//! Network-address helpers shared by the transports, gathering in one place the quiet
//! conventions by which an address is normalised and judged fit or unfit for the public
//! network.

use std::net::SocketAddr;

/// Returns the canonical form of an address, unwrapping an IPv4-mapped IPv6 address
/// such as `::ffff:a.b.c.d` -- the shape a dual-stack listener bound to `[::]` reports
/// its IPv4 peers in -- into the plain IPv4 address that every check (loopback,
/// reserved ranges, ban lists) and every log line is meant to see.
pub fn canonical_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => ip,
        },
        _ => ip,
    }
}

/// Applies [`canonical_ip`] to the address within a socket address while leaving the
/// port untouched, so that a peer is known by the same canonical form wherever it
/// appears.
pub fn canonical_sockaddr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(addr.ip()), addr.port())
}

/// Decides whether an address falls in a range reserved for private or special-purpose
/// use, following the published IPv4 table verbatim (0/8, 10/8, 100.64/10, 127/8,
/// 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24, 192.88.99/24, 192.168/16, 198.18/15,
/// 198.51.100/24, 203.0.113/24, and 224/4 with everything above it), while IPv6 relies
/// on the standard special-purpose prefixes.
///
/// SSU2 consults it to skip path challenges for sources that can never be a public
/// endpoint, and NTCP2 consults it to refuse incoming connections whose origin belongs
/// to a reserved range.
pub fn is_reserved_range(addr: &SocketAddr) -> bool {
    // A dual-stack listener reports its IPv4 peers as `::ffff:a.b.c.d`, and without
    // this unmapping every IPv4 source would fall through the IPv6 arm and never meet
    // the IPv4 table, leaving the whole filter quietly inert for IPv4.
    let addr = canonical_sockaddr(*addr);
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            if ip.is_unspecified() {
                return false; // The unspecified address is excused before the table is ever consulted.
            }
            let v = u32::from(ip);
            const RANGES: &[(u32, u32)] = &[
                (0x0000_0000, 0x00FF_FFFF), // The `0.0.0.0/8` block is claimed by this-network addressing.
                (0x0A00_0000, 0x0AFF_FFFF), // The `10.0.0.0/8` block holds the classic private addresses.
                (0x6440_0000, 0x647F_FFFF), // The `100.64.0.0/10` block is set aside for shared address space.
                (0x7F00_0000, 0x7FFF_FFFF), // The `127.0.0.0/8` block never leaves the host, being loopback.
                (0xA9FE_0000, 0xA9FE_FFFF), // The `169.254.0.0/16` block covers link-local autoconfiguration.
                (0xAC10_0000, 0xAC1F_FFFF), // The `172.16.0.0/12` block is the second private range.
                (0xC000_0000, 0xC000_00FF), // The `192.0.0.0/24` block is reserved for protocol assignments.
                (0xC000_0200, 0xC000_02FF), // The `192.0.2.0/24` block is documentation's TEST-NET-1.
                (0xC058_6300, 0xC058_63FF), // The `192.88.99.0/24` block was once used for 6to4 relay anycast.
                (0xC0A8_0000, 0xC0A8_FFFF), // The `192.168.0.0/16` block is the familiar home private range.
                (0xC612_0000, 0xC613_FFFF), // The `198.18.0.0/15` block exists for benchmarking.
                (0xC633_6400, 0xC633_64FF), // The `198.51.100.0/24` block is documentation's TEST-NET-2.
                (0xCB00_7100, 0xCB00_71FF), // The `203.0.113.0/24` block is documentation's TEST-NET-3.
                (0xE000_0000, 0xFFFF_FFFF), // The `224.0.0.0/4` block and all above it are multicast, reserved, or broadcast.
            ];
            RANGES.iter().any(|(lo, hi)| v >= *lo && v <= *hi)
        }
        std::net::IpAddr::V6(ip) => {
            if ip.is_unspecified() {
                return false;
            }
            let seg = ip.segments();
            ip.is_loopback()
                || (seg[0] & 0xFFC0) == 0xFE80                  // The `fe80::/10` prefix marks link-local addresses.
                || (seg[0] & 0xFE00) == 0xFC00                  // The `fc00::/7` prefix holds unique local addresses.
                || ip.is_multicast()
                || (seg[0] == 0x2001 && seg[1] == 0x0DB8) // The `2001:db8::/32` prefix is kept for documentation.
        }
    }
}

#[cfg(test)]
mod tests;
