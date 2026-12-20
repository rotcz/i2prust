//! RouterInfo records, their wire layout, and the patient checks that earn a router's trust.
//!
//! A RouterInfo is the network database's complete account of a router: an
//! IdentityEx followed by an eight-byte timestamp in milliseconds since the epoch,
//! a one-byte count and the list of addresses, a one-byte count and the list of
//! peers (always zero in modern I2P, though the 32-byte RouterHashes remain part of
//! the format), a 16-bit length for the property block, and a signature covering
//! every canonical byte that precedes it. The diagram below keeps the field order
//! and sizes in view.
//!
//! ```text
//! [IdentityEx:387+ext]
//! [timestamp:8]          -- milliseconds since epoch
//! [numAddresses:1]       -- u8 count
//! [addresses...]
//! [numPeers:1]           -- u8 count (always 0 in modern I2P)
//! [peers...]             -- 32-byte RouterHashes (not used in modern I2P)
//! [propertiesSize:2]     -- u16 size of properties block
//! [properties...]        -- length-prefixed key=value; pairs
//! [signature:sigLen]     -- signed over canonical bytes (IdentityEx + timestamp + addresses + peers + properties)
//! ```
//!
//! An address carries the same measured arrangement, beginning with a one-byte cost
//! and an eight-byte date before a length-prefixed transport style string (for
//! example "NTCP2" or "SSU2"), a 16-bit count of the bytes that remain, and the
//! option pairs themselves.
//!
//! ```text
//! [cost:1]               -- u8 cost
//! [date:8]               -- milliseconds since epoch
//! [transportStyleLen:1]  -- u8 length of transport style string
//! [transportStyle:...]   -- e.g. "NTCP2", "SSU2"
//! [size:2]               -- u16 remaining bytes in this address (options)
//! [options...]           -- length-prefixed key=value; pairs
//! ```
//!
//! The same small grammar frames every property and every address option, with a
//! separator at each end so that the decoder can walk the bytes without guessing:
//!
//! ```text
//! [key_len:1][key_bytes]['='][value_len:1][value_bytes][';']
//! ```
//!
//! Common properties include `caps` for capabilities (for example "Lf" for a
//! floodfill or "B" for bandwidth), `router.version` for the published version (for
//! example "0.9.70"), `netId` for the network identifier (2 for I2P), and `family`
//! for the family identifier. Common address options include `host` for an IPv4 or
//! IPv6 address, `port` for a TCP or UDP port, `s` for the base64 static X25519
//! public key used by NTCP2, `i` for the base64 intro key used by SSU2, `v` for the
//! version (for example "4"), `caps` for address capabilities, and `mtu` for the
//! MTU size.

use crate::identity::{IdentityEx, STANDARD_IDENTITY_SIZE};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

/// Number of [`RouterInfo::verify_signature`] calls made in this process.
///
/// A RouterInfo is verified once at each trust boundary, so the incoming NTCP2
/// handshake and the DatabaseStore path must not check the same bytes twice. The
/// counter is a relaxed increment, negligible beside an Ed25519 verification, which
/// lets tests and the paired A and B profile prove that the handshake result is not
/// checked again on the way to the NetDB.
static SIGNATURE_VERIFICATIONS: AtomicU64 = AtomicU64::new(0);

/// The process-wide count of RouterInfo signature verifications made so far.
pub fn signature_verifications() -> u64 {
    SIGNATURE_VERIFICATIONS.load(Ordering::Relaxed)
}

/// Returns true only when `host` parses as an IP address that could plausibly be
/// reached from the public internet, excluding loopback, private, link-local,
/// unspecified, CGNAT, and reserved ranges. A non-IP hostname is not routable,
/// because it cannot be classified and publishing it would ask peers to dial a name
/// never validated. The function is public so the router can gate IPv6
/// announcements with the same rules.
pub fn is_globally_routable_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => is_routable_v4(v4),
        Ok(IpAddr::V6(v6)) => {
            // An IPv4-mapped IPv6 address is judged by its embedded IPv4 address.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_routable_v4(v4);
            }
            let seg = v6.segments();
            // Link-local addresses in fe80::/10 and unique-local addresses in fc00::/7 are
            // never dialable from the public internet.
            let link_local = (seg[0] & 0xffc0) == 0xfe80;
            let unique_local = (seg[0] & 0xfe00) == 0xfc00;
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || link_local
                || unique_local)
        }
        Err(_) => false,
    }
}

/// Two literals of the same family share a subnet when they agree on the `/24`
/// (IPv4) or `/56` (IPv6) prefix.
fn same_subnet(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets()[..3] == y.octets()[..3],
        (IpAddr::V6(x), IpAddr::V6(y)) => x.octets()[..7] == y.octets()[..7],
        _ => false,
    }
}

/// Checks whether an IPv4 literal belongs to the public unicast space.
fn is_routable_v4(v4: std::net::Ipv4Addr) -> bool {
    if v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() {
        return false;
    }
    let o = v4.octets();
    // The 0.0.0.0/8 "this network" range, 100.64.0.0/10 CGNAT, 192.0.0.0/24 IETF
    // protocol assignments, 198.18.0.0/15 benchmarking, 240.0.0.0/4 reserved space,
    // and 255.255.255.255 broadcast are never dialable; the three documentation
    // prefixes appear only in tests.
    let reserved = o[0] == 0
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
        || v4.is_broadcast()
        || v4.is_multicast()
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113);
    !reserved
}

/// Version published in the `router.version` RouterInfo property.
///
/// The network database convention is the API version line `0.9.x`, not a product
/// version, and `"0.9.70"` remains on that line so legacy Sybil analyzers accept
/// it. Parsers commonly concatenate the digits of the property, so a product-style
/// number such as `"2.4.0"` would read as 240, below the minimum allowed version of
/// 958, and mark the router obsolete, while `"2.60.0"` would reach 2600 only by
/// accident. Keep this value on the 0.9.x line and at least 0.9.58: peers that see
/// an older version and are not high-bandwidth terminate the session with NTCP2
/// termination reason 17 ("banned") immediately after SessionConfirmed.
pub const ROUTER_VERSION: &str = "0.9.70";

/// The fifteen-minute interval (`HIGH_CONGESTION_INTERVAL_MS`) during which an `E`
/// high-congestion RouterInfo remains fresh enough to be treated as congested.
pub const HIGH_CONGESTION_INTERVAL_MS: u64 = 15 * 60 * 1000;

/// Congestion state published in the router-level `caps` property: medium `'D'`
/// above `CONGESTION_LEVEL_MEDIUM` (70), high `'E'` above `CONGESTION_LEVEL_HIGH`
/// (90), and reject-all `'G'` when no tunnels are accepted at all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Congestion {
    #[default]
    Low,
    Medium,
    High,
    RejectAll,
}

/// A `RouterInfo` is the complete description of an I2P router as the published
/// specification defines it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RouterInfo {
    pub identity: IdentityEx,
    /// The timestamp of this record, in milliseconds since the Unix epoch.
    pub timestamp: u64,
    /// The addresses through which this router may be reached.
    pub addresses: Vec<Address>,
    /// The router-level properties, carried as `key=value;` pairs.
    pub properties: HashMap<String, String>,
    /// The cryptographic signature over the canonical bytes that precede it.
    pub signature: Vec<u8>,
    /// The raw canonical bytes, everything before the signature, exactly as they
    /// arrived on the wire when this RouterInfo was parsed through
    /// [`Self::deserialize`]. Signature verification uses these bytes rather than a
    /// re-serialized reconstruction, which can diverge for fields that do not
    /// round-trip perfectly, such as property ordering and other edge cases, and would
    /// then reject legitimate RouterInfos. Locally constructed RouterInfos, for example
    /// those made through [`Self::with_ntcp2`], always carry `None`.
    ///
    /// The bytes live in an `Arc<[u8]>` so that cloning a `RouterInfo`, as every
    /// `NetDb::get` does, is a reference-count bump instead of a fresh heap copy of
    /// about 1 KiB.
    #[serde(skip)]
    pub raw_canonical: Option<std::sync::Arc<[u8]>>,
}

/// One address entry in a RouterInfo.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Address {
    /// The address cost, where a smaller value is preferred.
    pub cost: u8,
    /// The address date, in milliseconds since the Unix epoch.
    pub date: u64,
    /// The transport style, such as "NTCP2" or "SSU2".
    pub transport: Transport,
    /// The address options, carried as `key=value;` pairs.
    pub options: HashMap<String, String>,
}

/// Reports a failed signature check at most once per minute.
///
/// Every RouterInfo path, whether DatabaseStore, a data-phase NTCP2 block, or an
/// SSU2 SessionConfirmed, reaches this check, and a peer can make each attempt fail
/// on purpose. The unthrottled `warn!` of earlier versions was therefore a
/// log-flood vector; suppressed failures remain visible at `debug`.
fn warn_signature_failure(sig_type: u16) {
    use std::sync::atomic::{AtomicU64, Ordering};
    const WARN_INTERVAL_MS: u64 = 60_000;
    static LAST_WARN_MS: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let last = LAST_WARN_MS.load(Ordering::Relaxed);
    let due = now.saturating_sub(last) >= WARN_INTERVAL_MS
        && LAST_WARN_MS
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok();
    if due {
        tracing::warn!(
            sig_type,
            "RouterInfo signature verification failed (further failures are logged at debug for a minute)"
        );
    } else {
        tracing::debug!(sig_type, "RouterInfo signature verification failed");
    }
}

/// The transport style named by an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    NTCP2,
    SSU2,
}

impl serde::Serialize for Transport {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for Transport {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "NTCP2" => Ok(Transport::NTCP2),
            "SSU2" => Ok(Transport::SSU2),
            _ => Err(serde::de::Error::custom(format!(
                "unknown transport: {}",
                s
            ))),
        }
    }
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Transport::NTCP2 => write!(f, "NTCP2"),
            Transport::SSU2 => write!(f, "SSU2"),
        }
    }
}

/// A bitmask of the four transport pairings, `NTCP2` or `SSU2` over IPv4 or IPv6.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransportMask(u8);

impl TransportMask {
    pub const NTCP2_V4: Self = Self(0x01);
    pub const NTCP2_V6: Self = Self(0x02);
    pub const SSU2_V4: Self = Self(0x04);
    pub const SSU2_V6: Self = Self(0x08);

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub const fn has_v4(self) -> bool {
        self.0 & (Self::NTCP2_V4.0 | Self::SSU2_V4.0) != 0
    }

    pub const fn has_v6(self) -> bool {
        self.0 & (Self::NTCP2_V6.0 | Self::SSU2_V6.0) != 0
    }
}

impl std::ops::BitOr for TransportMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for TransportMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl RouterInfo {
    /// Creates a new RouterInfo with an NTCP2 address as a convenience.
    ///
    /// `static_pub_b64` and `iv_b64` must use the I2P Base64 alphabet (see
    /// [`crate::i2p_base64`]). Under the NTCP2 specification the version option is
    /// `v=2`, while values above 2 are interpreted as post-quantum variants.
    ///
    /// When `host` is empty, a wildcard bind address such as `0.0.0.0` or `::`, or any
    /// other address that is not globally routable, such as loopback, a private RFC1918
    /// address, or a link-local address, the constructor creates an unpublished NTCP2
    /// address carrying only the `s` and `v` options, with no `host`, `port`, or `i`,
    /// as the NTCP2 specification requires for outbound-only routers. Publishing a bind
    /// address that is not the router's actual internet-facing IP would make real peers
    /// reject the handshake: the peer compares the published `host` with the TCP source
    /// address it observed and bans the connection on a mismatch (NTCP2 termination
    /// reason 17).
    pub fn with_ntcp2(
        identity: IdentityEx,
        host: String,
        port: u16,
        static_pub_b64: String,
        iv_b64: String,
        pq: bool,
    ) -> Self {
        // The boolean compatibility form treats `true` as ML-KEM-768 (`pq=4`).
        Self::with_ntcp2_version(
            identity,
            host,
            port,
            static_pub_b64,
            iv_b64,
            if pq { 4 } else { 0 },
        )
    }

    /// [`Self::with_ntcp2`] with an explicit hybrid variant `pq_version`, where 0 means
    /// classic and 3, 4, or 5 mean ML-KEM-512, ML-KEM-768, or ML-KEM-1024.
    pub fn with_ntcp2_version(
        identity: IdentityEx,
        host: String,
        port: u16,
        static_pub_b64: String,
        iv_b64: String,
        pq_version: u8,
    ) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let address = Self::make_ntcp2_address(host, port, &static_pub_b64, &iv_b64, pq_version);

        let mut properties = HashMap::new();
        properties.insert("caps".into(), "L".into());
        properties.insert("router.version".into(), ROUTER_VERSION.into());
        properties.insert("netId".into(), "2".into());

        RouterInfo {
            identity,
            timestamp: now,
            addresses: vec![address],
            properties,
            signature: Vec::new(),
            raw_canonical: None,
        }
    }

    /// Builds one NTCP2 address: published (cost 3) when `port > 0` and the host is
    /// globally routable, and unpublished (cost 14, with only `s` and `v`) otherwise. A
    /// `pq_version` of 0 adds nothing, while 3, 4, or 5 selects the ML-KEM-512,
    /// ML-KEM-768, or ML-KEM-1024 variant and adds the hybrid `pq` option to a
    /// published address. The hybrid convention keeps `v=2` and carries the variant in
    /// `pq`, and unpublished addresses never advertise it, because the specification
    /// observes that there is no need to publish a `pq` parameter when firewalled.
    fn make_ntcp2_address(
        host: String,
        port: u16,
        static_pub_b64: &str,
        iv_b64: &str,
        pq_version: u8,
    ) -> Address {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let published = port > 0 && is_globally_routable_host(&host);
        let mut options = HashMap::new();
        options.insert("s".into(), static_pub_b64.to_string());
        options.insert("v".into(), "2".into());
        if published {
            options.insert("host".into(), host);
            options.insert("port".into(), port.to_string());
            options.insert("i".into(), iv_b64.to_string());
            if (3..=5).contains(&pq_version) {
                // The hybrid variant is written as `pq=3`, `pq=4`, or `pq=5` for ML-KEM-512,
                // ML-KEM-768, or ML-KEM-1024.
                options.insert("pq".into(), pq_version.to_string());
            }
        }
        Address {
            // Three is the published-address cost and fourteen the unpublished-address cost.
            cost: if published { 3 } else { 14 },
            date: now,
            transport: Transport::NTCP2,
            options,
        }
    }

    /// Appends a second NTCP2 address, for example an IPv6 address beside the IPv4 one
    /// because the dual-stack listener answers both families. The address follows the
    /// same publication rules as [`Self::with_ntcp2`].
    pub fn add_ntcp2_address(
        &mut self,
        host: String,
        port: u16,
        static_pub_b64: &str,
        iv_b64: &str,
        pq: bool,
    ) {
        // In the compatibility form, `true` selects ML-KEM-768 and writes `pq=4`.
        self.add_ntcp2_address_version(
            host,
            port,
            static_pub_b64,
            iv_b64,
            if pq { 4 } else { 0 },
        );
    }

    /// [`Self::add_ntcp2_address`] with an explicit hybrid variant: 0 is classic, and
    /// 3, 4, or 5 select ML-KEM-512, ML-KEM-768, or ML-KEM-1024.
    pub fn add_ntcp2_address_version(
        &mut self,
        host: String,
        port: u16,
        static_pub_b64: &str,
        iv_b64: &str,
        pq_version: u8,
    ) {
        self.addresses.push(Self::make_ntcp2_address(
            host,
            port,
            static_pub_b64,
            iv_b64,
            pq_version,
        ));
    }

    /// Creates a new RouterInfo with an SSU2 address as a convenience.
    ///
    /// `static_pub_b64` (the `s` option, a 32-byte X25519 static key) and `intro_b64`
    /// (the `i` option, a 32-byte intro key) must use the I2P Base64 alphabet (see
    /// [`crate::i2p_base64`]). Under the SSU2 specification the address version is
    /// `v=2`; values above 2 arrive in a separate `pq` option and lie outside this
    /// implementation.
    ///
    /// A globally routable host with `port > 0` produces a published address at cost 8,
    /// carrying `host`, `port`, `i`, `s`, and `v` along with `caps`, for example "BC"
    /// for peer testing and introducer support. Any other host or port produces an
    /// unpublished address at cost 15, whose `caps` begins with the address-family flag
    /// `'4'` or `'6'`, omits `host` and `port`, and still carries `s`, `i`, and `v`,
    /// since the SSU2 wire convention publishes `s` and `i` for every SSU2 address.
    pub fn with_ssu2(
        identity: IdentityEx,
        host: String,
        port: u16,
        static_pub_b64: String,
        intro_b64: String,
        caps: String,
    ) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let address =
            Self::make_ssu2_address(&host, port, &static_pub_b64, &intro_b64, &caps, &[]);

        let mut properties = HashMap::new();
        properties.insert("caps".into(), "L".into());
        properties.insert("router.version".into(), ROUTER_VERSION.into());
        properties.insert("netId".into(), "2".into());

        RouterInfo {
            identity,
            timestamp: now,
            addresses: vec![address],
            properties,
            signature: Vec::new(),
            raw_canonical: None,
        }
    }

    /// Appends an SSU2 address to a multi-transport RouterInfo, such as one built by
    /// [`RouterInfo::with_ntcp2`], while keeping existing addresses. Any SSU2 address
    /// of the same family is replaced.
    pub fn add_ssu2_address(
        &mut self,
        host: String,
        port: u16,
        static_pub_b64: String,
        intro_b64: String,
        caps: String,
        introducers: &[([u8; 32], u32, u64)],
    ) {
        let is_v6 = matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_)));
        self.addresses
            .retain(|a| !(a.transport == Transport::SSU2 && a.is_v4() == !is_v6));
        self.addresses.push(Self::make_ssu2_address(
            &host,
            port,
            &static_pub_b64,
            &intro_b64,
            &caps,
            introducers,
        ));
    }

    /// Sets or clears the `mtu` option on the SSU2 address of one family; the option is
    /// written only when it is smaller than the 1500-byte default. This must run before
    /// the RouterInfo is signed.
    pub fn set_ssu2_address_mtu(&mut self, v4: bool, mtu: Option<u16>) {
        let Some(addr) = self
            .addresses
            .iter_mut()
            .find(|a| a.transport == Transport::SSU2 && a.is_v4() == v4)
        else {
            return;
        };
        match mtu {
            Some(m) if m > 0 && m < 1500 => {
                addr.options.insert("mtu".into(), m.to_string());
            }
            _ => {
                addr.options.remove("mtu");
            }
        }
    }

    /// Sets or clears the `pq` option for PQ hybrid variants on the SSU2 address of one
    /// family. Under the ssu2-hybrid specification the value is a comma-separated list
    /// of supported versions, with 3 for ML-KEM-512 and 4 for ML-KEM-768. The router
    /// publishes `4,3` when the address's path MTU can carry the 768-bit variant (at
    /// least 1318 bytes over IPv4 or 1338 bytes over IPv6) and `3` otherwise. Callers
    /// must enable it only on a published address.
    pub fn set_ssu2_address_pq(&mut self, v4: bool, on: bool) {
        let Some(addr) = self
            .addresses
            .iter_mut()
            .find(|a| a.transport == Transport::SSU2 && a.is_v4() == v4)
        else {
            return;
        };
        if on {
            let min = if v4 { 1318 } else { 1338 };
            let mtu = addr
                .get_option("mtu")
                .and_then(|m| m.parse::<u16>().ok())
                .map(|m| m as usize)
                .unwrap_or(1500);
            let value = if mtu >= min { "4,3" } else { "3" };
            addr.options.insert("pq".into(), value.into());
        } else {
            addr.options.remove("pq");
        }
    }

    fn make_ssu2_address(
        host: &str,
        port: u16,
        static_pub_b64: &str,
        intro_b64: &str,
        caps: &str,
        introducers: &[([u8; 32], u32, u64)],
    ) -> Address {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let published = port > 0 && is_globally_routable_host(host);
        let is_v6 = matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_)));

        let mut options = HashMap::new();
        if published {
            options.insert("host".into(), host.to_string());
            options.insert("port".into(), port.to_string());
            if !caps.is_empty() {
                options.insert("caps".into(), caps.to_string());
            }
        } else {
            // An unpublished address places the address-family flag `'4'` or `'6'` at the
            // front of `caps`, followed by any capability letters such as `'B'` for peer
            // testing.
            options.insert(
                "caps".into(),
                format!("{}{}", if is_v6 { "6" } else { "4" }, caps),
            );
        }
        options.insert("i".into(), intro_b64.to_string()); // The intro key is always published for SSU2.
        options.insert("s".into(), static_pub_b64.to_string());
        options.insert("v".into(), "2".into());

        // Up to three introducer slots describe how a firewalled router can be reached
        // through a relay: `ih{i}` carries the introducer's router hash in I2P Base64,
        // `itag{i}` carries the relay tag, and `iexp{i}` carries the expiration in seconds
        // since the Unix epoch.
        for (idx, (hash, tag, exp)) in introducers.iter().take(3).enumerate() {
            if *tag == 0 {
                continue;
            }
            options.insert(format!("ih{idx}"), crate::i2p_base64::encode(hash));
            options.insert(format!("itag{idx}"), tag.to_string());
            if *exp > 0 {
                options.insert(format!("iexp{idx}"), exp.to_string());
            }
        }

        Address {
            cost: if published { 8 } else { 15 }, // Cost 8 is the direct-address cost and cost 15 the unpublished-address cost.
            date: now,
            transport: Transport::SSU2,
            options,
        }
    }

    /// Returns the first SSU2 address usable over the requested address family.
    pub fn ssu2_address(&self, v4: bool) -> Option<&Address> {
        self.addresses
            .iter()
            .find(|a| a.transport == Transport::SSU2 && a.is_v4() == v4)
    }

    /// Returns the introducers advertised in the SSU2 address as tuples of introducer
    /// router hash, relay tag, and expiration seconds. Entries with a zero tag or hash,
    /// or an expiration that has already passed, are dropped.
    pub fn ssu2_introducers(&self) -> Vec<([u8; 32], u32, u64)> {
        let Some(addr) = self.ssu2_address(true) else {
            return Vec::new();
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut out = Vec::new();
        for i in 0..3 {
            let Some(h) = addr.get_option(&format!("ih{i}")) else {
                continue;
            };
            let Ok(raw) = crate::i2p_base64::decode(h) else {
                continue;
            };
            if raw.len() != 32 {
                continue;
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&raw);
            let tag: u32 = addr
                .get_option(&format!("itag{i}"))
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let exp: u64 = addr
                .get_option(&format!("iexp{i}"))
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if tag == 0 || hash == [0u8; 32] || exp <= now {
                continue;
            }
            out.push((hash, tag, exp));
        }
        out
    }

    /// Replaces the published `caps` property, for example to add the floodfill flag
    /// `'f'`, and must be called before signing.
    pub fn set_caps(&mut self, caps: &str) {
        if caps.is_empty() {
            self.properties.remove("caps");
        } else {
            self.properties
                .insert("caps".into(), caps.to_string());
        }
    }

    /// Adds one capability flag character to `caps` if it is not already present;
    /// repeated calls leave the value unchanged.
    pub fn add_cap(&mut self, cap: char) {
        let mut caps: Vec<char> = self
            .properties
            .get("caps")
            .map(|c| c.chars().collect())
            .unwrap_or_default();
        if !caps.contains(&cap) {
            caps.push(cap);
            caps.sort_unstable();
            self.properties.insert("caps".into(), caps.into_iter().collect());
        }
    }

    /// Assembles and stores the router-level `caps` string from the bandwidth class,
    /// floodfill flag, reachability, and congestion state.
    ///
    /// `bandwidth` names the published class: `'L'` at 128 KB/s or below, with `'K'`,
    /// `'M'`, and `'N'` folded into `'L'`; `'O'` from 128 to 256 KB/s; `'P'` from 256
    /// to 2048 KB/s; and `'X'` above 2048 KB/s. `reachable` publishes `R` for
    /// `Some(true)`, `U` for `Some(false)`, and neither for `None`. This must be called
    /// before signing.
    pub fn update_caps_property(
        &mut self,
        bandwidth: char,
        floodfill: bool,
        reachable: Option<bool>,
        congestion: Congestion,
    ) {
        let mut caps = String::new();
        caps.push(fold_bandwidth_class(bandwidth, floodfill));
        if floodfill {
            caps.push('f');
        }
        match reachable {
            Some(true) => caps.push('R'),
            Some(false) => caps.push('U'),
            None => {}
        }
        match congestion {
            Congestion::Medium => caps.push('D'),
            Congestion::High => caps.push('E'),
            Congestion::RejectAll => caps.push('G'),
            Congestion::Low => {}
        }
        self.properties.insert("caps".into(), caps);
    }

    /// Returns the `netId` property as a number, or `None` when it is absent or
    /// unparsable. A RouterInfo without `netId` is treated as unreachable, so the
    /// admission gates compare this value against the local network id instead of
    /// letting a missing property through.
    pub fn net_id(&self) -> Option<u16> {
        self.properties.get("netId")?.trim().parse().ok()
    }

    /// True when the router-level `caps` property carries the floodfill flag `'f'` or
    /// its uppercase form.
    pub fn is_floodfill(&self) -> bool {
        self.properties
            .get("caps")
            .map(|c| c.contains('f') || c.contains('F'))
            .unwrap_or(false)
    }

    /// True when at least one address uses a known transport, `NTCP2` or `SSU2`. The
    /// admission gates use this check and reject a RouterInfo with no valid address.
    pub fn has_valid_addresses(&self) -> bool {
        self.addresses
            .iter()
            .any(|a| matches!(a.transport, Transport::NTCP2 | Transport::SSU2))
    }

    /// Returns the published `caps` property, empty when absent. Its characters carry
    /// the bandwidth class from `K` through `X`, the floodfill flag `f`, the reachable
    /// flag `R`, and other capabilities.
    pub fn capabilities(&self) -> String {
        self.properties.get("caps").cloned().unwrap_or_default()
    }

    /// Parses the `router.version` property into a `(major, minor, patch)` tuple, or
    /// `None` when the property is absent or unparsable. Published versions are dotted
    /// strings such as `"0.9.58"`; arbitrarily long tails are accepted, a `-beta` style
    /// suffix is ignored, and missing components are filled with 0.
    pub fn version_tuple(&self) -> Option<(u64, u64, u64)> {
        let raw = self.properties.get("router.version")?;
        let mut parts = raw.split(['.', '-', '_']);
        let nums: Vec<u64> = parts
            .by_ref()
            .take(3)
            .map_while(|p| p.parse::<u64>().ok())
            .collect();
        if nums.is_empty() {
            return None;
        }
        Some((
            nums.first().copied().unwrap_or(0),
            nums.get(1).copied().unwrap_or(0),
            nums.get(2).copied().unwrap_or(0),
        ))
    }

    /// True when the router advertises a high-bandwidth class (`O`, `P`, or `X`), a
    /// fact used among other things for the minimum-version ban exemption: only older
    /// peers that are also not high-bandwidth are rejected.
    pub fn is_high_bandwidth(&self) -> bool {
        self.capabilities()
            .chars()
            .any(|c| c == 'O' || c == 'P' || c == 'X')
    }

    /// Reports congestion from the router-level `caps` flags: `G` (reject all) is
    /// always congested; `E` (high) is congested while the RouterInfo is fresh, within
    /// `HIGH_CONGESTION_INTERVAL_MS` of fifteen minutes; and `D` (medium) is congested
    /// only for high-bandwidth client tunnels.
    pub fn is_high_congestion(&self, high_bandwidth: bool) -> bool {
        let caps = self.capabilities();
        if caps.contains('G') {
            return true;
        }
        if caps.contains('E') {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            return now < self.timestamp.saturating_add(HIGH_CONGESTION_INTERVAL_MS);
        }
        caps.contains('D') && high_bandwidth
    }

    /// True when any address literal published by this router and any address literal
    /// published by the other fall in the same `/24` (IPv4) or `/56` (IPv6) subnet.
    ///
    /// An earlier version compared only the first parseable address of each router
    /// and returned `false` whenever those two happened to have different families,
    /// so a Sybil operator owning one `/24` could avoid the check by ordering its
    /// addresses differently for each router.
    pub fn is_same_subnet(&self, other: &RouterInfo) -> bool {
        let a: Vec<IpAddr> = self
            .addresses
            .iter()
            .filter_map(|x| x.host().and_then(|h| h.parse::<IpAddr>().ok()))
            .filter(|ip| !ip.is_unspecified())
            .collect();
        let b: Vec<IpAddr> = other
            .addresses
            .iter()
            .filter_map(|x| x.host().and_then(|h| h.parse::<IpAddr>().ok()))
            .filter(|ip| !ip.is_unspecified())
            .collect();
        a.iter().any(|x| b.iter().any(|y| same_subnet(*x, *y)))
    }

    /// True when the router-level `caps` property carries `'H'`. Hidden routers are
    /// never usable as tunnel hops or endpoints.
    pub fn is_hidden(&self) -> bool {
        self.properties
            .get("caps")
            .is_some_and(|c| c.contains('H'))
    }

    /// True when the router-level `caps` property carries `'U'`, meaning none of the
    /// router's addresses counts as a published direct transport.
    pub fn has_unreachable_cap(&self) -> bool {
        self.properties
            .get("caps")
            .is_some_and(|c| c.contains('U'))
    }

    /// Returns the transports declared by this router's addresses as a bitmask of the
    /// pairings of NTCP2 or SSU2 with IPv4 or IPv6.
    ///
    /// An entry requires a valid 32-byte static key `s`. A published NTCP2 address
    /// additionally requires the 16-byte IV `i`, while an unpublished NTCP2 address
    /// takes its family from the `caps` flags `'4'` and `'6'`, defaulting to IPv4 when
    /// neither is present.
    pub fn supported_transports(&self) -> TransportMask {
        let mut mask = TransportMask::default();
        for addr in &self.addresses {
            match addr.transport {
                Transport::NTCP2 => {
                    if addr.ssu2_static_key().is_none() {
                        continue;
                    }
                    let published_form = addr.host().is_some()
                        || addr.port().is_some()
                        || addr.get_option("i").is_some();
                    if published_form {
                        if addr.ntcp2_iv().is_none() || addr.published_endpoint().is_none() {
                            continue;
                        }
                        let (v4, v6) = addr.declared_families();
                        if v4 {
                            mask |= TransportMask::NTCP2_V4;
                        }
                        if v6 {
                            mask |= TransportMask::NTCP2_V6;
                        }
                    } else {
                        let caps = addr.get_option("caps").unwrap_or("");
                        let v4 = caps.contains('4');
                        let v6 = caps.contains('6');
                        if v4 {
                            mask |= TransportMask::NTCP2_V4;
                        }
                        if v6 {
                            mask |= TransportMask::NTCP2_V6;
                        }
                        if !v4 && !v6 {
                            mask |= TransportMask::NTCP2_V4;
                        }
                    }
                }
                Transport::SSU2 => {
                    if addr.ssu2_static_key().is_none() || addr.ssu2_intro_key().is_none() {
                        continue;
                    }
                    let (v4, v6) = addr.declared_families();
                    if v4 {
                        mask |= TransportMask::SSU2_V4;
                    }
                    if v6 {
                        mask |= TransportMask::SSU2_V6;
                    }
                }
            }
        }
        mask
    }

    /// Returns the directly dialable transports this router publishes, or an empty mask
    /// when the router is hidden or sets `'U'`. NTCP2 needs a globally routable `host`,
    /// `port > 0`, a 32-byte `s`, and a 16-byte `i`; SSU2 needs a globally routable
    /// `host`, `port > 0`, and 32-byte `s` and `i` keys.
    pub fn published_transports(&self) -> TransportMask {
        if self.is_hidden() || self.has_unreachable_cap() {
            return TransportMask::default();
        }
        let mut mask = TransportMask::default();
        for addr in &self.addresses {
            let Some((ip, _)) = addr.published_endpoint() else {
                continue;
            };
            match addr.transport {
                Transport::NTCP2 => {
                    if addr.ssu2_static_key().is_some() && addr.ntcp2_iv().is_some() {
                        mask |= match ip {
                            IpAddr::V4(_) => TransportMask::NTCP2_V4,
                            IpAddr::V6(_) => TransportMask::NTCP2_V6,
                        };
                    }
                }
                Transport::SSU2 => {
                    if addr.ssu2_static_key().is_some() && addr.ssu2_intro_key().is_some() {
                        mask |= match ip {
                            IpAddr::V4(_) => TransportMask::SSU2_V4,
                            IpAddr::V6(_) => TransportMask::SSU2_V6,
                        };
                    }
                }
            }
        }
        mask
    }

    /// Returns the transports over which this router can be reached at `now_secs`. The
    /// mask is empty when the router is hidden; otherwise it adds
    /// [`Self::published_transports`] to any unpublished SSU2 addresses that hold at
    /// least one valid unexpired introducer.
    pub fn reachable_transports_at(&self, now_secs: u64) -> TransportMask {
        if self.is_hidden() {
            return TransportMask::default();
        }
        let mut mask = self.published_transports();
        for addr in &self.addresses {
            if addr.transport != Transport::SSU2
                || addr.ssu2_static_key().is_none()
                || addr.ssu2_intro_key().is_none()
                || addr.published_endpoint().is_some()
                || !addr.has_live_introducer_at(now_secs)
            {
                continue;
            }
            let (v4, v6) = addr.declared_families();
            if v4 {
                mask |= TransportMask::SSU2_V4;
            }
            if v6 {
                mask |= TransportMask::SSU2_V6;
            }
        }
        mask
    }

    /// Reports directed reachability from the initiator to this router: the initiator
    /// must support at least one transport over which the target is reachable, and a
    /// hidden target is never reachable.
    pub fn is_reachable_from_at(&self, initiator: &RouterInfo, now_secs: u64) -> bool {
        !self.is_hidden()
            && initiator
                .supported_transports()
                .intersects(self.reachable_transports_at(now_secs))
    }

    /// True when neither router publishes a transport the other supports, the
    /// NAT-to-NAT case in which neither side can open a direct connection.
    pub fn is_nat2nat_only(&self, other: &RouterInfo) -> bool {
        !self
            .published_transports()
            .intersects(other.supported_transports())
            && !other
                .published_transports()
                .intersects(self.supported_transports())
    }

    /// True when this router publishes a directly dialable IPv4 transport.
    pub fn is_published_v4(&self) -> bool {
        self.published_transports().has_v4()
    }

    /// Returns the canonical bytes that the signature covers, everything before the
    /// signature.
    ///
    /// Under the I2P specification the canonical form is
    /// `IdentityEx + timestamp + numAddresses + addresses + numPeers + peers + propertiesSize + properties`.
    pub fn canonical_bytes_without_sig(&self) -> Vec<u8> {
        let mut out = Vec::new();

        // The canonical record opens with the complete IdentityEx.
        out.extend_from_slice(&self.identity.to_bytes());

        // The timestamp follows as eight big-endian bytes.
        out.extend_from_slice(&self.timestamp.to_be_bytes());

        // One byte then gives the number of addresses.
        out.push(self.addresses.len() as u8);

        // Each address writes its own fields in sequence.
        for addr in &self.addresses {
            addr.write_to(&mut out);
        }

        // One byte records the peer count, always zero in modern I2P.
        out.push(0u8);

        // The properties follow as a two-byte big-endian size and a run of length-prefixed
        // `key=value;` pairs.
        write_properties_block(&mut out, &self.properties);

        out
    }

    /// Serializes the complete RouterInfo as the canonical bytes followed by the
    /// signature, written `[canonical_bytes][signature]`. The signing key type
    /// determines the signature length.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = self.canonical_bytes_without_sig();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Returns the exact bytes this RouterInfo arrived as, for storage and forwarding.
    ///
    /// [`Self::serialize`] re-encodes the address-option and property maps in sorted
    /// key order, while some publishers emit those pairs in a different order.
    /// Re-encoding then produces bytes the signature no longer covers: the RouterInfo
    /// verifies while it sits in memory, because verification uses the received bytes,
    /// and turns invalid as soon as it is written to disk or handed to another router,
    /// which rejects it with `NetDb: RouterInfo signature verification failed`. The
    /// received buffer is therefore kept for exactly this reason, and a foreign
    /// RouterInfo is never re-serialized.
    ///
    /// The method returns the received canonical bytes followed by the signature when
    /// this RouterInfo came from [`Self::deserialize`], and [`Self::serialize`] when it
    /// was built locally, where re-encoding is precisely what gets signed.
    pub fn wire_bytes(&self) -> Vec<u8> {
        match &self.raw_canonical {
            Some(canon) => {
                let mut out = Vec::with_capacity(canon.len() + self.signature.len());
                out.extend_from_slice(canon);
                out.extend_from_slice(&self.signature);
                out
            }
            None => self.serialize(),
        }
    }

    /// Deserializes a RouterInfo from raw bytes.
    ///
    /// The signature is not verified here.
    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut i = 0usize;

        // The record begins with an IdentityEx.
        if data.len() < STANDARD_IDENTITY_SIZE {
            return Err("data too short for identity".into());
        }
        let identity = IdentityEx::from_bytes(&data[i..])
            .ok_or_else(|| "failed to parse IdentityEx".to_string())?;
        i += identity.full_len();

        // The timestamp follows in eight bytes.
        if i + 8 > data.len() {
            return Err("truncated timestamp".into());
        }
        let timestamp = u64::from_be_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]);
        i += 8;

        // One byte gives the number of addresses.
        if i >= data.len() {
            return Err("truncated address count".into());
        }
        let num_addresses = data[i] as usize;
        i += 1;

        // Each address is read in turn.
        let mut addresses = Vec::with_capacity(num_addresses);
        for _ in 0..num_addresses {
            // An unknown transport style yields `None`, so the address is consumed and skipped
            // rather than rejecting the entire RouterInfo.
            let (addr, consumed) = Address::read_from(&data[i..])
                .map_err(|e| format!("address parse error: {}", e))?;
            i += consumed;
            if let Some(addr) = addr {
                addresses.push(addr);
            }
        }

        // One byte gives the number of peers.
        if i >= data.len() {
            return Err("truncated peer count".into());
        }
        let num_peers = data[i] as usize;
        i += 1;

        // Each peer is a 32-byte RouterHash and is skipped.
        let peers_bytes = num_peers * 32;
        if i + peers_bytes > data.len() {
            return Err("truncated peers".into());
        }
        i += peers_bytes;

        // A two-byte size precedes the property bytes.
        if i + 2 > data.len() {
            return Err("truncated properties size".into());
        }
        let props_size = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        i += 2;

        if i + props_size > data.len() {
            return Err("truncated properties".into());
        }
        let (properties, _) = read_properties(&data[i..i + props_size])
            .map_err(|e| format!("properties parse error: {}", e))?;
        i += props_size;

        // Everything after the properties is the signature.
        let signature = data[i..].to_vec();
        let raw_canonical = Some(std::sync::Arc::from(&data[..i]));

        Ok(RouterInfo {
            identity,
            timestamp,
            addresses,
            properties,
            signature,
            raw_canonical,
        })
    }

    /// Verifies the signature on this RouterInfo.
    ///
    /// Under the I2P specification the signature is computed over the canonical bytes
    /// directly, not over a hash. Ed25519 hashes the message internally, while DSA uses
    /// SHA-1 and ECDSA or RSA use their curve-associated hash over the raw message
    /// bytes.
    ///
    /// When this RouterInfo came from [`Self::deserialize`], verification runs against
    /// the exact raw bytes received. Otherwise it falls back to re-serializing the
    /// canonical bytes, which is used for self-signed RouterInfos constructed locally,
    /// where the reconstruction is guaranteed to match what will be signed and sent.
    ///
    /// The check fails CLOSED: unsupported signature types such as RSA, GOST,
    /// Ed25519ph, or an unknown type return `false` with a warning instead of being
    /// accepted, because no verifier is created for RSA or GOST key types and such
    /// identities are rejected.
    pub fn verify_signature(&self) -> bool {
        SIGNATURE_VERIFICATIONS.fetch_add(1, Ordering::Relaxed);
        // The received bytes are borrowed so that the `Arc<[u8]>` sharing is not
        // lost to a clone.
        let fallback;
        let canon: &[u8] = match self.raw_canonical.as_deref() {
            Some(raw) => raw,
            None => {
                fallback = self.canonical_bytes_without_sig();
                &fallback
            }
        };
        // The full dispatch lives on `IdentityEx::verify`, shared with the LeaseSet1 path,
        // and fails closed for unsupported key types.
        let verified = self.identity.verify(canon, &self.signature);
        if !verified {
            warn_signature_failure(self.identity.signing_key_type());
        }
        verified
    }

    /// Verifies the signature and seals the result into a [`VerifiedRouterInfo`].
    ///
    /// The method consumes the value, because the only way to obtain a sealed
    /// RouterInfo is a successful check of this instance's signed bytes and
    /// signature, and the sealed value hands out shared access only. A caller that
    /// has already verified these exact bytes, such as the NTCP2 SessionConfirmed
    /// handshake, can pass the seal along instead of having the router check the
    /// same signature again.
    pub fn verify_seal(self) -> Option<VerifiedRouterInfo> {
        self.verify_signature()
            .then_some(VerifiedRouterInfo { ri: self })
    }
}

/// A [`RouterInfo`] whose signature was checked against the exact bytes it arrived
/// as: identity, and therefore the signature algorithm, canonical bytes, and
/// signature travel together and are checked as one instance.
///
/// Only [`RouterInfo::verify_seal`] constructs this value, consuming the
/// `RouterInfo`, and [`Self::get`] is read-only, so the verified content cannot be
/// mutated while the seal is alive. [`Clone`] copies only an already checked value,
/// which the NetDB store and the floodfill table both need, while a plain
/// `RouterInfo` loaded from disk or read out of a data-phase block still has to
/// pass through [`RouterInfo::verify_signature`] first.
#[derive(Debug, Clone)]
pub struct VerifiedRouterInfo {
    ri: RouterInfo,
}

impl VerifiedRouterInfo {
    /// Borrows the verified RouterInfo without breaking the seal.
    pub fn get(&self) -> &RouterInfo {
        &self.ri
    }

    /// Returns the bytes the signature covers, the received canonical bytes followed by
    /// the signature, exactly as they were verified. A locally built RouterInfo with no
    /// received buffer re-encodes the same way [`RouterInfo::verify_signature`] checked
    /// it.
    pub fn wire_bytes(&self) -> Vec<u8> {
        self.ri.wire_bytes()
    }

    /// Takes the RouterInfo back out for storage.
    ///
    /// The returned value carries no seal, so a later consumer must treat it like any
    /// other `RouterInfo`.
    pub fn into_router_info(self) -> RouterInfo {
        self.ri
    }
}

/// Folds a bandwidth class for publication: a floodfill is published at `O` or
/// above, with `X` and `P` kept as they are, while any other router keeps `L`
/// through `X` as computed. The RouterInfo builder and the web console's
/// published-class display share this helper.
pub fn fold_bandwidth_class(bandwidth: char, floodfill: bool) -> char {
    if floodfill {
        // For a floodfill, `X` (extra and high) and `P` (extra) remain untouched, while
        // every other class is raised to `O` (high or low).
        match bandwidth {
            'X' | 'P' => bandwidth,
            _ => 'O',
        }
    } else {
        match bandwidth {
            'X' | 'P' | 'O' => bandwidth,
            _ => 'L',
        }
    }
}

impl Address {
    /// Writes this address to a byte stream in the order the I2P specification
    /// prescribes.
    fn write_to(&self, out: &mut Vec<u8>) {
        // A single byte carries the cost.
        out.push(self.cost);

        // Eight big-endian bytes carry the date.
        out.extend_from_slice(&self.date.to_be_bytes());

        // The transport style follows as a one-byte length and its bytes, without a null
        // terminator.
        let style = self.transport.to_string();
        out.push(style.len() as u8);
        out.extend_from_slice(style.as_bytes());

        // The options are encoded as length-prefixed `key=value;` pairs.
        let mut opts_buf = Vec::new();
        write_properties(&mut opts_buf, &self.options);

        // A two-byte big-endian size counts the option bytes that remain in the address.
        out.extend_from_slice(&(opts_buf.len() as u16).to_be_bytes());

        // The encoded option bytes follow the size.
        out.extend_from_slice(&opts_buf);
    }

    /// Reads an address from a byte stream and reports how many bytes it consumed,
    /// returning `None` when the transport style is unknown.
    fn read_from(data: &[u8]) -> Result<(Option<Self>, usize), String> {
        let mut i = 0usize;

        // One byte carries the cost.
        if i >= data.len() {
            return Err("truncated cost".into());
        }
        let cost = data[i];
        i += 1;

        // Eight bytes carry the date.
        if i + 8 > data.len() {
            return Err("truncated date".into());
        }
        let date = u64::from_be_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]);
        i += 8;

        // The transport style follows as a one-byte length and its bytes.
        if i >= data.len() {
            return Err("truncated transport style length".into());
        }
        let style_len = data[i] as usize;
        i += 1;

        if i + style_len > data.len() {
            return Err("truncated transport style".into());
        }
        let style = String::from_utf8(data[i..i + style_len].to_vec())
            .map_err(|_| "invalid transport style utf8".to_string())?;
        i += style_len;

        let transport = match style.as_str() {
            "NTCP2" => Transport::NTCP2,
            "SSU2" => Transport::SSU2,
            _ => {
                // An unknown transport style, such as legacy NTCP or SSU or a style from the
                // future, is consumed and skipped instead of rejecting the whole RouterInfo.
                if i + 2 > data.len() {
                    return Err("truncated address size".into());
                }
                let size = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
                i += 2;
                if i + size > data.len() {
                    return Err("truncated address options".into());
                }
                return Ok((None, i + size));
            }
        };

        // A two-byte size counts the option bytes that remain.
        if i + 2 > data.len() {
            return Err("truncated address size".into());
        }
        let size = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        i += 2;

        if i + size > data.len() {
            return Err("truncated address options".into());
        }

        // The options are parsed as length-prefixed `key=value;` pairs.
        let (options, _) =
            read_properties(&data[i..i + size]).map_err(|e| format!("address options: {}", e))?;
        i += size;

        Ok((
            Some(Address {
                cost,
                date,
                transport,
                options,
            }),
            i,
        ))
    }

    /// Looks up one option and returns its value when it is present.
    pub fn get_option(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(|s| s.as_str())
    }

    /// Returns the advertised path MTU from the `mtu` option, or `None` when the option
    /// is absent, zero, or at the 1500-byte default, since the option is published only
    /// when smaller.
    pub fn ssu2_mtu(&self) -> Option<u16> {
        let mtu: u16 = self.get_option("mtu")?.parse().ok()?;
        if mtu == 0 || mtu >= 1500 {
            None
        } else {
            Some(mtu)
        }
    }

    /// Returns the `host` option as a string slice.
    pub fn host(&self) -> Option<&str> {
        self.get_option("host")
    }

    /// Parses and returns the `port` option.
    pub fn port(&self) -> Option<u16> {
        self.get_option("port").and_then(|s| s.parse().ok())
    }

    /// Decodes the static X25519 key in the `s` option as 32 bytes.
    ///
    /// Malformed or absent keys and values of any length other than 32 bytes yield
    /// `None`, and a key with the X25519 high bit set is rejected as well.
    pub fn ssu2_static_key(&self) -> Option<[u8; 32]> {
        let bytes = crate::i2p_base64::decode(self.get_option("s")?).ok()?;
        if bytes.len() != 32 || bytes[31] & 0x80 != 0 {
            return None;
        }
        Some(bytes.try_into().unwrap())
    }

    /// Decodes the SSU2 intro key in the `i` option as 32 bytes.
    pub fn ssu2_intro_key(&self) -> Option<[u8; 32]> {
        let bytes = crate::i2p_base64::decode(self.get_option("i")?).ok()?;
        if bytes.len() != 32 {
            return None;
        }
        Some(bytes.try_into().unwrap())
    }

    /// Decodes the NTCP2 AES-CBC IV in the `i` option as 16 bytes; the presence of a
    /// valid `i` is what marks an NTCP2 address as published.
    pub fn ntcp2_iv(&self) -> Option<[u8; 16]> {
        let bytes = crate::i2p_base64::decode(self.get_option("i")?).ok()?;
        if bytes.len() != 16 {
            return None;
        }
        bytes.try_into().ok()
    }

    /// Parses the SSU2 protocol version from the `v` option.
    pub fn ssu2_version(&self) -> Option<u8> {
        self.get_option("v").and_then(|s| s.parse().ok())
    }

    /// True when this address is usable over IPv4: a published host literal determines
    /// the family directly, while an unpublished address uses the `caps` family flags
    /// `'4'` and `'6'`, treating the absence of `'6'` as IPv4.
    pub fn is_v4(&self) -> bool {
        match self.get_option("host").and_then(|h| h.parse::<IpAddr>().ok()) {
            Some(IpAddr::V4(_)) => true,
            Some(IpAddr::V6(_)) => false,
            None => self
                .get_option("caps")
                .map(|c| !c.contains('6'))
                .unwrap_or(true),
        }
    }

    /// True when this address is usable over IPv6, either through its host literal or
    /// through the `'6'` flag in `caps` for an unpublished address.
    pub fn is_v6(&self) -> bool {
        match self.get_option("host").and_then(|h| h.parse::<IpAddr>().ok()) {
            Some(IpAddr::V6(_)) => true,
            Some(IpAddr::V4(_)) => false,
            None => self
                .get_option("caps")
                .map(|c| c.contains('6'))
                .unwrap_or(false),
        }
    }

    /// Returns the families declared by this address: the host literal when one is
    /// present, and otherwise the `'4'` and `'6'` family flags in `caps`.
    fn declared_families(&self) -> (bool, bool) {
        match self.host().and_then(|h| h.parse::<IpAddr>().ok()) {
            Some(IpAddr::V4(_)) => (true, false),
            Some(IpAddr::V6(_)) => (false, true),
            None => {
                let caps = self.get_option("caps").unwrap_or("");
                (caps.contains('4'), caps.contains('6'))
            }
        }
    }

    /// Returns the directly dialable published endpoint when the address has a globally
    /// routable `host` and a non-zero `port`.
    fn published_endpoint(&self) -> Option<(IpAddr, u16)> {
        let host = self.host()?;
        if !is_globally_routable_host(host) {
            return None;
        }
        let ip = host.parse::<IpAddr>().ok()?;
        let port = self.port()?;
        if port == 0 {
            return None;
        }
        Some((ip, port))
    }

    /// True when at least one introducer slot, described by `ih{i}`, `itag{i}`, and
    /// `iexp{i}`, carries a non-zero hash, an `itag` greater than zero, and an `iexp`
    /// greater than `now_secs`.
    fn has_live_introducer_at(&self, now_secs: u64) -> bool {
        (0..3).any(|i| {
            let Some(raw) = self
                .get_option(&format!("ih{i}"))
                .and_then(|h| crate::i2p_base64::decode(h).ok())
            else {
                return false;
            };
            if raw.len() != 32 || raw.iter().all(|&b| b == 0) {
                return false;
            }
            let tag = self
                .get_option(&format!("itag{i}"))
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let exp = self
                .get_option(&format!("iexp{i}"))
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            tag > 0 && exp > now_secs
        })
    }
}

/// Writes properties as length-prefixed `key=value;` pairs without a size prefix,
/// using the I2P wire form
/// `[key_len:1][key_bytes]['='][value_len:1][value_bytes][';']`.
///
/// The one-byte length caps both keys and values at 255 bytes, so a longer key or
/// value is skipped; this encoder is lossy and is meant only for RouterInfos built
/// locally (see [`RouterInfo::wire_bytes`], which is what a received RouterInfo
/// must be stored and forwarded as).
///
/// Address options use the same encoding because their size is written separately.
fn write_properties(out: &mut Vec<u8>, props: &HashMap<String, String>) {
    let mut keys: Vec<&String> = props.keys().collect();
    keys.sort();
    for key in keys {
        let value = &props[key];

        // Each key follows as a one-byte length and its bytes.
        let key_bytes = key.as_bytes();
        if key_bytes.len() > 255 {
            continue; // Keys longer than 255 bytes are skipped.
        }
        out.push(key_bytes.len() as u8);
        out.extend_from_slice(key_bytes);

        // The '=' byte separates the key from the value.
        out.push(b'=');

        // Each value follows as a one-byte length and its bytes.
        let value_bytes = value.as_bytes();
        if value_bytes.len() > 255 {
            continue; // Values longer than 255 bytes are skipped.
        }
        out.push(value_bytes.len() as u8);
        out.extend_from_slice(value_bytes);

        // A ';' byte terminates the pair.
        out.push(b';');
    }
}

/// Writes properties as length-prefixed `key=value;` pairs preceded by a two-byte
/// size, used for RouterInfo-level properties in the format
/// `[size:2][key_len:1][key_bytes][=][value_len:1][value_bytes][;]...`.
fn write_properties_block(out: &mut Vec<u8>, props: &HashMap<String, String>) {
    let mut content = Vec::new();
    write_properties(&mut content, props);

    // A two-byte big-endian length prefix is written first.
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());

    // The encoded property bytes are written after the prefix.
    out.extend_from_slice(&content);
}

/// Reads properties from the I2P wire format, where keys and values are
/// length-prefixed and the shared grammar looks like this:
/// ```text
/// [key_len:1][key_bytes]['='][value_len:1][value_bytes][';']
/// ```
///
/// The same routine serves RouterInfo-level properties and address options,
/// returning the parsed `HashMap` together with the number of bytes consumed.
fn read_properties(data: &[u8]) -> Result<(HashMap<String, String>, usize), String> {
    let mut props = HashMap::new();
    let mut i = 0usize;

    while i < data.len() {
        // A minimally valid entry needs six bytes: one for the key length, at least one
        // key byte, one for the '=' separator, one for the value length, at least one
        // value byte, and one for the ';' terminator. A shorter tail ends parsing.
        if i + 6 > data.len() {
            break;
        }

        // The key is read as a one-byte length followed by the key bytes.
        let key_len = data[i] as usize;
        i += 1;
        if key_len == 0 || i + key_len > data.len() {
            return Err("property key truncated or empty".into());
        }
        let key = String::from_utf8(data[i..i + key_len].to_vec())
            .map_err(|_| "invalid property key utf8".to_string())?;
        i += key_len;

        // The parser expects the '=' separator here.
        if i >= data.len() || data[i] != b'=' {
            return Err("property missing '=' after key".into());
        }
        i += 1;

        // The value is read as a one-byte length followed by the value bytes.
        if i >= data.len() {
            return Err("property value length truncated".into());
        }
        let value_len = data[i] as usize;
        i += 1;
        if i + value_len > data.len() {
            return Err("property value truncated".into());
        }
        let value = String::from_utf8(data[i..i + value_len].to_vec())
            .map_err(|_| "invalid property value utf8".to_string())?;
        i += value_len;

        // The parser expects the ';' terminator here.
        if i >= data.len() || data[i] != b';' {
            return Err("property missing ';' terminator".into());
        }
        i += 1;

        props.insert(key, value);
    }

    Ok((props, i))
}

#[cfg(test)]
mod tests;
