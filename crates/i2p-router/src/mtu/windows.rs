use std::net::IpAddr;

use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetIpInterfaceEntry, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};

use super::InterfaceInfo;

/// The `IF_OPER_STATUS` value `IfOperStatusUp`, defined by `ipifcons.h`.
const IF_OPER_STATUS_UP: i32 = 1;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

struct Entry {
    name: String,
    addr: IpAddr,
    mtu: usize,
}

/// The per-family MTU of one adapter. The adapter-level `Mtu` field carries a
/// single value, which on a dual-stack host reports the smaller of the two
/// families, while `GetIpInterfaceEntry` supplies the real per-family
/// `NlMtu`. When that call fails, the function falls back to the adapter
/// field, the coarser value that the common network-interface query exposes.
fn family_mtu(adapter: &IP_ADAPTER_ADDRESSES_LH, ipv6: bool) -> usize {
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    row.Family = if ipv6 { AF_INET6 } else { AF_INET };
    row.InterfaceLuid = adapter.Luid;
    // SAFETY: The row is zeroed and holds a family together with a valid
    // LUID, exactly the contract of `GetIpInterfaceEntry`, and the call
    // writes only into `row`.
    if unsafe { GetIpInterfaceEntry(&mut row) } == 0 && row.NlMtu >= 576 {
        return row.NlMtu as usize;
    }
    adapter.Mtu as usize
}

/// Decodes a NUL-terminated UTF-16 Win32 string (`PWSTR`) into a Rust
/// `String`, returning an empty string when the pointer is null.
unsafe fn wide_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

/// Collects `(name, address, adapter MTU)` for every adapter that is up.
///
/// `include_loopback` lifts the loopback filter for the bind-host check,
/// while `fetch_mtu == false` skips `GetIpInterfaceEntry` and friendly names:
/// the bind-host check needs only addresses, whereas MTU detection keeps the
/// human-readable `FriendlyName` ("Ethernet", "Wi-Fi") for the console
/// instead of the raw adapter GUID.
fn entries_filtered(include_loopback: bool, fetch_mtu: bool) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut flags = GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    if !fetch_mtu {
        flags |= GAA_FLAG_SKIP_FRIENDLY_NAME;
    }
    let mut size: u32 = 16 * 1024;
    loop {
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            if size as usize <= buf.len() {
                return out;
            }
            continue;
        }
        if rc != 0 {
            return out;
        }
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let adapter = unsafe { &*cur };
            let usable = adapter.OperStatus == IF_OPER_STATUS_UP
                && (include_loopback || adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK)
                && adapter.Mtu > 0;
            if usable {
                let name = if !fetch_mtu {
                    String::new()
                } else {
                    let friendly = unsafe { wide_to_string(adapter.FriendlyName) };
                    if !friendly.is_empty() {
                        friendly
                    } else if adapter.AdapterName.is_null() {
                        String::new()
                    } else {
                        unsafe { std::ffi::CStr::from_ptr(adapter.AdapterName.cast()) }
                            .to_string_lossy()
                            .into_owned()
                    }
                };
                // Each adapter needs at most two `GetIpInterfaceEntry` calls,
                // no matter how many addresses it carries.
                let mut v4_mtu: Option<usize> = None;
                let mut v6_mtu: Option<usize> = None;
                let mut uni = adapter.FirstUnicastAddress;
                while !uni.is_null() {
                    let u = unsafe { &*uni };
                    let sa = u.Address.lpSockaddr;
                    if !sa.is_null() {
                        let family = unsafe { (*sa).sa_family };
                        let addr = if family == AF_INET {
                            let v4 = unsafe { &*(sa as *const SOCKADDR_IN) };
                            let raw = unsafe { v4.sin_addr.S_un.S_addr };
                            Some(IpAddr::from(raw.to_ne_bytes()))
                        } else if family == AF_INET6 {
                            let v6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
                            Some(IpAddr::from(unsafe { v6.sin6_addr.u.Byte }))
                        } else {
                            None
                        };
                        if let Some(addr) = addr {
                            // The filter runs before the syscall: an unusable
                            // address such as an APIPA or link-local address
                            // never needs its per-family MTU.
                            if super::ip_is_usable(addr, include_loopback) {
                                let mtu = if !fetch_mtu {
                                    0
                                } else if addr.is_ipv4() {
                                    *v4_mtu
                                        .get_or_insert_with(|| family_mtu(adapter, false))
                                } else {
                                    *v6_mtu
                                        .get_or_insert_with(|| family_mtu(adapter, true))
                                };
                                out.push(Entry {
                                    name: name.clone(),
                                    addr,
                                    mtu,
                                });
                            }
                        }
                    }
                    uni = u.Next;
                }
            }
            cur = adapter.Next;
        }
        return out;
    }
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
