//! SSU2 path-MTU determination.
//!
//! The effective MTU of a family is taken from the network interface that
//! carries it, with the bound address's adapter taking precedence; when that
//! address is not found among the interfaces, the choice falls back to the
//! smallest interface of the requested family, and the value is published
//! only when it differs from the 1500-byte default. The order of precedence
//! here is explicit `ssu2.mtu4` and `ssu2.mtu6` settings, clamped to the
//! protocol bounds; then the interface MTU reported by the OS for the bind
//! address, or, for a wildcard bind, the interface that owns the OS-chosen
//! egress address, with the smallest interface of the family as the final
//! fallback; and finally 1500. That path keeps a router on a 1492-byte PPPoE
//! link or a 1420-byte VPN link publishing and using the real value instead
//! of emitting 1500-byte datagrams that the path silently drops, and it
//! prevents a Docker, WSL, or Tailscale adapter from dragging the default
//! route's MTU down as though it were the only path.
//!
//! [`resolve`] returns every one of those values per family together with its
//! provenance (`MtuSource`, interface name, egress address, and quirk) for the
//! console, while [`effective_pair`] is the value-only form used by the startup
//! path and the SSU2 engine.
//!
//! A family whose real path lies below [`SSU2_MIN_MTU`] is reported as **not
//! usable** ([`FamilyMtuInfo::usable`]) rather than being rounded up: the
//! ssu2-hybrid specification forbids publishing or dialing SSU2 on such an
//! interface, and a manual `ssu2_mtu*` setting cannot mask the deficiency.

use std::net::IpAddr;

use i2p_config::Config;

/// The smallest datagram size SSU2 permits on a path, the lower bound against
/// which a detected or configured value is judged.
pub const SSU2_MIN_MTU: usize = 1280;
/// The largest datagram size SSU2 permits on a path, which also serves as the
/// 1500-byte default when no other reading is available.
pub const SSU2_MAX_MTU: usize = 1500;

/// How long a [`MtuResolution`] cache entry remains valid; the interval bounds how
/// stale the console's view may become after a network change without placing
/// adapter enumeration on any hot path.
pub const MTU_CACHE_TTL_MS: u64 = 60_000;

/// The provenance of a family's effective SSU2 path MTU.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MtuSource {
    /// A value supplied by the explicit `ssu2_mtu4` or `ssu2_mtu6` setting,
    /// clamped to the protocol bounds.
    Config,
    /// An interface whose address matches the configured bind address.
    InterfaceBind,
    /// An interface that owns the source address the OS picks for outbound
    /// packets.
    InterfaceEgress,
    /// The smallest interface MTU of the family, chosen for a wildcard bind
    /// when no egress address matches.
    InterfaceMin,
    /// An interface value adjusted by a recognized 6in4 provider quirk.
    Quirk,
    /// An in-band SSU2 uplink consensus, reached when our own access link proves
    /// narrower than the OS or configured value.
    Ssu2Probed,
    /// The 1500-byte default, used when there is nothing to detect: no
    /// interfaces of the family, or a configured family.
    #[default]
    Default,
}

impl MtuSource {
    pub fn as_str(self) -> &'static str {
        match self {
            MtuSource::Config => "config",
            MtuSource::InterfaceBind => "interface-bind",
            MtuSource::InterfaceEgress => "interface-egress",
            MtuSource::InterfaceMin => "interface-min",
            MtuSource::Quirk => "quirk",
            MtuSource::Ssu2Probed => "ssu2-probed",
            MtuSource::Default => "default",
        }
    }
}

/// One family's path-MTU resolution, holding every value the console displays and
/// the engine acts upon, together with the provenance that explains how each was
/// obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyMtuInfo {
    /// The `ssu2_mtu4` or `ssu2_mtu6` setting when it is non-zero.
    pub configured: Option<u16>,
    /// The raw value reported by the OS for the selected interface, or zero
    /// when no interface was found.
    pub detected_raw: usize,
    /// [`Self::detected_raw`] after the 6in4 provider quirks have been
    /// applied.
    pub detected_after_quirk: usize,
    /// The MTU SSU2 actually uses, clamped to the interval `1280..=1500`.
    pub effective: usize,
    /// Whether SSU2 may be advertised and dialed on this family at all: the
    /// ssu2-hybrid rule forbids use below 1280, so a detected or manually
    /// configured value in `1..1279` disables the family rather than being rounded
    /// up to the protocol floor.
    pub usable: bool,
    /// The `mtu` option published in `RouterInfo`, or `None` when the value
    /// is the 1500-byte default.
    pub advertised: Option<u16>,
    pub source: MtuSource,
    /// The uplink MTU the SSU2 engine inferred in-band from independent peer
    /// subnets; it remains `None` until a consensus has formed.
    pub probed_uplink: Option<usize>,
    pub interface_name: Option<String>,
    /// The egress address by which the interface was matched, when one was
    /// probed.
    pub egress_ip: Option<IpAddr>,
    /// The quirk that lowered the value, named `"he-6in4"` or `"route48"`.
    pub quirk: Option<&'static str>,
}

impl Default for FamilyMtuInfo {
    fn default() -> Self {
        Self {
            configured: None,
            detected_raw: 0,
            detected_after_quirk: 0,
            effective: 0,
            usable: true,
            advertised: None,
            source: MtuSource::default(),
            probed_uplink: None,
            interface_name: None,
            egress_ip: None,
            quirk: None,
        }
    }
}

/// Both families together with the moment of the last resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MtuResolution {
    pub v4: FamilyMtuInfo,
    pub v6: FamilyMtuInfo,
    pub resolved_at_ms: u64,
}

/// One interface address together with the MTU of its adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub addr: IpAddr,
    pub mtu: usize,
}

/// Loopback (with its artificial 65536-byte MTU), unspecified addresses, IPv6
/// link-local addresses, and IPv4 APIPA addresses in `169.254.0.0/16` are
/// skipped because none of them describes a real path; `include_loopback`
/// lifts the first rule for the bind-host check.
pub(crate) fn ip_is_usable(addr: IpAddr, include_loopback: bool) -> bool {
    match addr {
        IpAddr::V4(a) => {
            !a.is_unspecified() && (include_loopback || !a.is_loopback()) && !a.is_link_local()
        }
        IpAddr::V6(a) => {
            (include_loopback || !a.is_loopback())
                && !a.is_unspecified()
                // The `fe80::/10` prefix covers IPv6 link-local addresses.
                && (a.octets()[0] != 0xfe || (a.octets()[1] & 0xc0) != 0x80)
        }
    }
}

/// Clamps a path MTU to the SSU2 bounds, with zero, the mark of an unknown
/// value, mapping to the 1500-byte default in step with
/// `i2p_transport_ssu2::wire::clamp_mtu`.
pub fn clamp(mtu: usize) -> usize {
    if mtu == 0 {
        return SSU2_MAX_MTU;
    }
    mtu.clamp(SSU2_MIN_MTU, SSU2_MAX_MTU)
}

/// 6in4 tunnel-broker quirks for providers that silently cap the real path
/// below what their interface reports.
fn tunnel_quirk_named(ip: IpAddr, mtu: usize) -> (usize, Option<&'static str>) {
    let IpAddr::V6(v6) = ip else { return (mtu, None) };
    if mtu <= 1420 {
        return (mtu, None);
    }
    let o = v6.octets();
    // Hurricane Electric tunnels in `2001:470::/32` leave 1472 usable bytes.
    if mtu > 1472 && o[..4] == [0x20, 0x01, 0x04, 0x70] {
        return (1472, Some("he-6in4"));
    }
    // Route48 tunnels in `2a06:a004::/32`, carried over WireGuard, leave 1420
    // usable bytes.
    if o[..4] == [0x2a, 0x06, 0xa0, 0x04] {
        return (1420, Some("route48"));
    }
    (mtu, None)
}

/// Interface MTUs reported by the OS for each family, with zero meaning
/// unknown.
///
/// Only the detection smoke test consumes this pair now; the runtime uses
/// [`resolve`], which carries provenance as well.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Detected {
    pub v4: usize,
    pub v6: usize,
}

/// Parses the configured SSU2 bind host into a detection target: a specific
/// address is matched against the interfaces, while `None` means "any
/// interface", either because the host is wildcard or because it cannot be
/// resolved and the smallest interface of the family should be used.
pub fn bind_target(host: &str) -> Option<IpAddr> {
    let ip: IpAddr = host.parse().ok()?;
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

/// Detects the interface MTU for `bind` (see [`bind_target`]). This entry
/// point is test-only; the runtime goes through [`resolve`], which also
/// explains why a value was chosen.
#[cfg(test)]
pub fn detect(bind: Option<IpAddr>) -> Detected {
    let interfaces = plat::interfaces();
    let pick = |want_v4: bool| {
        pick_interface(
            &interfaces,
            want_v4,
            bind.filter(|ip| ip.is_ipv4() == want_v4),
            None,
        )
        .0
    };
    Detected {
        v4: pick(true),
        v6: pick(false),
    }
}

/// Picks the interface of one family for MTU detection: an exact bind match
/// wins, followed by the interface owning the egress address, and then the
/// smallest MTU of the family.
///
/// The egress match is what keeps a Docker, WSL, Tailscale, or WireGuard adapter
/// from lowering the MTU of the interface the default route actually uses.
pub(crate) fn pick_interface(
    interfaces: &[InterfaceInfo],
    want_v4: bool,
    bind: Option<IpAddr>,
    egress: Option<IpAddr>,
) -> (usize, MtuSource, Option<String>) {
    let family: Vec<&InterfaceInfo> = interfaces
        .iter()
        .filter(|i| i.addr.is_ipv4() == want_v4)
        .collect();
    // An adapter with an unreadable name still carries a valid MTU, so a name
    // is reported only when one exists.
    let name_of = |hit: &InterfaceInfo| (!hit.name.is_empty()).then(|| hit.name.clone());
    if let Some(target) = bind {
        if let Some(hit) = family.iter().find(|i| i.addr == target) {
            return (hit.mtu, MtuSource::InterfaceBind, name_of(hit));
        }
    }
    if let Some(target) = egress {
        if let Some(hit) = family.iter().find(|i| i.addr == target) {
            return (hit.mtu, MtuSource::InterfaceEgress, name_of(hit));
        }
    }
    match family.iter().min_by_key(|i| i.mtu) {
        Some(hit) if hit.mtu > 0 => (hit.mtu, MtuSource::InterfaceMin, name_of(hit)),
        _ => (0, MtuSource::Default, None),
    }
}

/// Lists the addresses assigned to this machine's interfaces, loopback
/// included.
///
/// The list is used to reject an `ntcp2_bind_host` or `ssu2_bind_host` that
/// names an address this machine does not own, because the OS fails such a
/// bind with `WSAEADDRNOTAVAIL` (Windows error 10049, "The requested address
/// is not valid in its context") or `EADDRNOTAVAIL`, sometimes mid-startup
/// and, for NTCP2, after the whole router has come up. A public address
/// belongs in `external_ip` or `external_ip6`, never in a bind host.
///
/// IPv6 link-local addresses are omitted because binding one requires a
/// `%scope` suffix that the bind-host syntax here does not support. An empty
/// result means the platform is unknown, and that uncertainty disables the
/// check rather than rejecting every address.
pub fn local_addresses() -> Vec<IpAddr> {
    plat::local_addresses()
}

/// The MTU SSU2 may use: a configured value wins after clamping, then the
/// detected interface MTU with its 6in4 tunnel quirks, and finally the
/// 1500-byte default.
pub fn effective(configured: Option<u16>, detected: usize) -> usize {
    if let Some(c) = configured.filter(|c| *c > 0) {
        return clamp(c as usize);
    }
    if detected > 0 {
        return clamp(detected);
    }
    SSU2_MAX_MTU
}

/// The effective MTUs `(v4, v6)` for this router, obtained with **one**
/// interface enumeration.
///
/// The startup path, the SSU2 engine, and every RouterInfo build all need
/// both families; an earlier per-family entry point made each of them
/// enumerate the adapters again, which meant four or five full
/// `GetAdaptersAddresses` scans before the first packet left.
pub fn effective_pair(cfg: &Config) -> (usize, usize) {
    let res = resolve(cfg);
    (res.v4.effective, res.v6.effective)
}

/// Resolves both families with all the provenance the console displays.
///
/// Cost discipline governs the work: adapters are enumerated only when a family is
/// unconfigured or when a configured family binds a literal address whose adapter
/// MTU still gates SSU2, and the egress address is probed only for a family that is
/// unconfigured and has no literal bind.
pub fn resolve(cfg: &Config) -> MtuResolution {
    let configured4 = cfg.ssu2_mtu4.filter(|m| *m > 0);
    let configured6 = cfg.ssu2_mtu6.filter(|m| *m > 0);
    let bind = bind_target(&cfg.ssu2_bind_host);
    let bind4 = bind.filter(|ip| ip.is_ipv4());
    let bind6 = bind.filter(|ip| ip.is_ipv6());
    let need_v4 = configured4.is_none() || bind4.is_some();
    let need_v6 = configured6.is_none() || bind6.is_some();
    let interfaces = if need_v4 || need_v6 {
        plat::interfaces()
    } else {
        Vec::new()
    };
    let egress4 = if configured4.is_none() && bind4.is_none() {
        crate::external_ip::local_ipv4_sync().map(IpAddr::V4)
    } else {
        None
    };
    let egress6 = if configured6.is_none() && bind6.is_none() {
        crate::external_ip::local_ipv6().map(IpAddr::V6)
    } else {
        None
    };
    resolve_with(cfg, &interfaces, egress4, egress6)
}

/// [`resolve`] evaluated over an explicit interface set: tests pin the
/// adapters, whereas the runtime supplies the OS report.
fn resolve_with(
    cfg: &Config,
    interfaces: &[InterfaceInfo],
    egress4: Option<IpAddr>,
    egress6: Option<IpAddr>,
) -> MtuResolution {
    let configured4 = cfg.ssu2_mtu4.filter(|m| *m > 0);
    let configured6 = cfg.ssu2_mtu6.filter(|m| *m > 0);
    let mut res = MtuResolution::default();
    let bind = bind_target(&cfg.ssu2_bind_host);
    let bind4 = bind.filter(|ip| ip.is_ipv4());
    let bind6 = bind.filter(|ip| ip.is_ipv6());
    // A configured family selects no interface, yet a literal bind still names one,
    // and that adapter's MTU governs whether SSU2 may be used at all; a 1000-byte
    // tunnel therefore cannot be masked by `ssu2_mtu4 = 1400`.
    let bound4 = bind4.and_then(|ip| interfaces.iter().find(|i| i.addr == ip));
    let bound6 = bind6.and_then(|ip| interfaces.iter().find(|i| i.addr == ip));
    let name_of = |hit: &InterfaceInfo| (!hit.name.is_empty()).then(|| hit.name.clone());
    res.v4 = match configured4 {
        Some(_) => family_info(
            configured4,
            bound4.map(|i| i.mtu).unwrap_or(0),
            MtuSource::Config,
            bound4.and_then(name_of),
            None,
            bind4,
        ),
        None => {
            let (raw, source, name) = pick_interface(interfaces, true, bind4, egress4);
            let anchor = bind4.or(egress4);
            family_info(None, raw, source, name, egress4, anchor)
        }
    };
    res.v6 = match configured6 {
        Some(_) => family_info(
            configured6,
            bound6.map(|i| i.mtu).unwrap_or(0),
            MtuSource::Config,
            bound6.and_then(name_of),
            None,
            bind6,
        ),
        None => {
            let (raw, source, name) = pick_interface(interfaces, false, bind6, egress6);
            // A wildcard IPv6 bind offers no literal address on which to key
            // the quirks, but the OS-chosen source address is the one a peer
            // actually reaches.
            let anchor = bind6.or(egress6);
            family_info(None, raw, source, name, egress6, anchor)
        }
    };
    res.resolved_at_ms = now_ms();
    res
}

/// Builds one family's [`FamilyMtuInfo`] from the MTU value selected for its
/// interface.
fn family_info(
    configured: Option<u16>,
    raw: usize,
    source: MtuSource,
    interface_name: Option<String>,
    egress_ip: Option<IpAddr>,
    anchor: Option<IpAddr>,
) -> FamilyMtuInfo {
    let (after_quirk, quirk) = match (anchor, raw) {
        (Some(ip), mtu) if mtu > 0 => match tunnel_quirk_named(ip, mtu) {
            (adjusted, name) if adjusted < mtu => (adjusted, name),
            _ => (mtu, None),
        },
        _ => (raw, None),
    };
    let source = if configured.is_some() {
        MtuSource::Config
    } else if quirk.is_some() {
        MtuSource::Quirk
    } else {
        source
    };
    let effective = effective(configured, after_quirk);
    // The ssu2-hybrid specification states that implementers MUST NOT enable
    // or publish SSU2 on an interface or address family whose MTU is below
    // 1280. Rounding such a value up to the floor, as `clamp` does for the
    // engine's own budget, would advertise a path that cannot carry a
    // SessionRequest.
    let physical_below_min =
        (raw > 0 && raw < SSU2_MIN_MTU) || (after_quirk > 0 && after_quirk < SSU2_MIN_MTU);
    let configured_below_min = configured.is_some_and(|c| (1..SSU2_MIN_MTU as u16).contains(&c));
    let usable = !physical_below_min && !configured_below_min;
    if !usable {
        tracing::warn!(
            configured = configured.unwrap_or(0),
            detected = raw,
            after_quirk,
            "SSU2 is not usable for this address family: its path MTU is below 1280"
        );
    }
    FamilyMtuInfo {
        configured,
        detected_raw: raw,
        detected_after_quirk: after_quirk,
        effective,
        usable,
        advertised: advertised(effective),
        source,
        probed_uplink: None,
        interface_name,
        egress_ip,
        quirk,
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// The `mtu` option to publish: a value is returned only when it differs from
/// the 1500-byte default, so an interface that needs no correction publishes
/// nothing and lets the default speak for itself.
pub fn advertised(mtu: usize) -> Option<u16> {
    let mtu = clamp(mtu);
    if mtu == SSU2_MAX_MTU {
        None
    } else {
        Some(mtu as u16)
    }
}

/// Overlays the SSU2 engine's in-band uplink consensus onto one family's
/// resolution.
///
/// The engine measures the upload side of our own access link from completed MTU
/// scans of independent peer subnets, which is the one hop no OS query can see
/// behind a PPPoE, 6in4, DS-Lite, or WireGuard tunnel, and it never merges the
/// families. The measurement can only narrow what the OS or configuration
/// resolution claims: a manual `ssu2_mtu4` or `ssu2_mtu6` below it keeps winning,
/// because `effective` then equals the clamped configured value and a probe that is
/// not narrower changes nothing here.
///
/// The function is pure, with no OS calls and no locks, and the caller
/// applies it to a fresh resolution.
pub fn apply_probed_uplink(info: &mut FamilyMtuInfo, probed: Option<usize>) {
    info.probed_uplink = probed.filter(|p| *p > 0);
    let Some(probed) = info.probed_uplink else {
        return;
    };
    let capped = clamp(probed);
    if capped >= info.effective {
        return;
    }
    info.effective = capped;
    info.advertised = advertised(capped);
    info.source = MtuSource::Ssu2Probed;
}

#[cfg(windows)]
#[path = "windows.rs"]
mod plat;
#[cfg(unix)]
#[path = "unix.rs"]
mod plat;
#[cfg(not(any(windows, unix)))]
#[path = "fallback.rs"]
mod plat;

#[cfg(test)]
mod tests;
