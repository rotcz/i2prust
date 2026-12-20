use std::collections::HashMap;
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::InterfaceInfo;

struct Entry {
    name: String,
    addr: IpAddr,
    mtu: usize,
}

/// Interface MTUs reported on `AF_LINK` records, where macOS and BSD systems
/// keep `ifi_mtu` while Linux exposes the value in sysfs instead. Each
/// interface is looked up once, and the results are collected before the
/// address pass because the ordering of link records is not guaranteed.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
fn collect_link_mtu(ifap: *mut libc::ifaddrs) -> HashMap<String, usize> {
    let mut out = HashMap::new();
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null()
            && !ifa.ifa_addr.is_null()
            && !ifa.ifa_data.is_null()
            && unsafe { (*ifa.ifa_addr).sa_family } as i32 == libc::AF_LINK
        {
            // SAFETY: An `AF_LINK` record stores `ifa_data` as a pointer to
            // an `if_data` structure, so the cast and dereference match the
            // record's layout.
            let data = unsafe { &*(ifa.ifa_data as *const libc::if_data) };
            if data.ifi_mtu > 0 {
                let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                out.insert(name, data.ifi_mtu as usize);
            }
        }
        cur = unsafe { (*cur).ifa_next };
    }
    out
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly"
)))]
fn collect_link_mtu(_ifap: *mut libc::ifaddrs) -> HashMap<String, usize> {
    HashMap::new()
}

/// Collects address entries. When `fetch_mtu` is false, as it is for the
/// bind-host check, sysfs and ioctl are never touched; otherwise the MTU of
/// an interface is looked up once per pass and only for usable interfaces
/// that are up.
fn entries_filtered(include_loopback: bool, fetch_mtu: bool) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return out;
    }
    let link_mtu = if fetch_mtu {
        collect_link_mtu(ifap)
    } else {
        HashMap::new()
    };
    let mut mtu_cache: HashMap<String, usize> = HashMap::new();
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if family == libc::AF_INET || family == libc::AF_INET6 {
                let cname = unsafe { CStr::from_ptr(ifa.ifa_name) };
                let name = cname.to_string_lossy().into_owned();
                let addr = if family == libc::AF_INET {
                    let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    Some(IpAddr::V4(Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes())))
                } else {
                    let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    Some(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)))
                };
                if let Some(addr) = addr.filter(|a| super::ip_is_usable(*a, include_loopback)) {
                    let up = (ifa.ifa_flags & libc::IFF_UP as u32) != 0;
                    let mtu = if !fetch_mtu || !up {
                        // A down interface has no path of its own, so its
                        // missing MTU must not drag the family minimum down.
                        0
                    } else if cfg!(target_os = "linux") {
                        *mtu_cache
                            .entry(name.clone())
                            .or_insert_with(|| iface_mtu(cname).unwrap_or(0))
                    } else {
                        link_mtu.get(&name).copied().unwrap_or(0)
                    };
                    out.push(Entry { name, addr, mtu });
                }
            }
        }
        cur = unsafe { (*cur).ifa_next };
    }
    unsafe { libc::freeifaddrs(ifap) };
    out
}

/// Linux exposes each interface's MTU in sysfs, where it is the same value
/// that `ioctl(SIOCGIFMTU)` returns, without requiring the unsafe `ifreq`
/// layout that differs between platforms.
#[cfg(target_os = "linux")]
fn iface_mtu(name: &CStr) -> Option<usize> {
    let path = format!("/sys/class/net/{}/mtu", name.to_string_lossy());
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(not(target_os = "linux"))]
fn iface_mtu(_name: &CStr) -> Option<usize> {
    None
}

pub fn local_addresses() -> Vec<IpAddr> {
    entries_filtered(true, false)
        .into_iter()
        .map(|e| e.addr)
        .collect()
}

pub fn interfaces() -> Vec<InterfaceInfo> {
    entries_filtered(false, true)
        .into_iter()
        .filter(|e| e.mtu > 0)
        .map(|e| InterfaceInfo {
            name: e.name,
            addr: e.addr,
            mtu: e.mtu,
        })
        .collect()
}
