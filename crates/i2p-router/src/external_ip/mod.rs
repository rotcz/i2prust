//! External IP detection at router startup.
//!
//! The external address is learned **only** from the local UPnP IGD and never from
//! public "what is my IP" services, because a plain HTTP query to `ifconfig.me`,
//! `checkip.amazonaws.com`, or `api.ipify.org` announces the router to every
//! on-path observer, whether ISP, DPI scanner, or CGNAT operator, with a
//! distinctive User-Agent, and an on-path attacker can return any address that
//! would then enter our signed RouterInfo. Once the router is running, peers
//! confirm the address through NTCP2 `Address` block and SSU2 PeerTest data
//! instead.
//!
//! 1. **UPnP IGD** -- an SSDP M-SEARCH for
//!    `urn:schemas-upnp-org:device:InternetGatewayDevice:1` leads to the device
//!    description XML, where the `controlURL` of the `WANIPConnection` service or the
//!    fallback `WANPPPConnection` receives a SOAP `GetExternalIPAddress` call. The same
//!    control URL can add and remove UDP and TCP port mappings for the transports.
//!
//! No extra dependencies are needed: SSDP over UDP and HTTP over TCP are built on tokio
//! primitives, while XML handling is a small, tolerant tag scanner, since control URLs
//! and external addresses are simple element texts.

use anyhow::{anyhow, bail, Result};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::debug;

/// This constant names the SSDP multicast group and port where an IGD listens.
pub const SSDP_ADDR: &str = "239.255.255.250:1900";
/// This device type identifies the router's gateway device in the SSDP search.
pub const IGD_DEVICE_ST: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";

// This section covers gateway discovery and the record describing a discovered IGD.

/// This structure represents a discovered UPnP Internet Gateway Device together with
/// its absolute control URL.
#[derive(Debug, Clone)]
pub struct Igd {
    pub service_type: String,
    pub control_url: String,
}

// This section gathers helpers for parsing and resolving the URLs that appear in UPnP
// descriptions.

/// Splits an HTTP URL of the form `host[:port][/path]` into `(host, port, path)`,
/// taking port 80 when no port is named and `/` when the path is empty.
///
/// Rejects control characters (including CR/LF), whitespace, fragments (`#`),
/// and userinfo (`@`) so parsed URL components can never inject HTTP headers or
/// smuggle requests when interpolated into `http_get` / `soap_post`.
pub fn split_url(url: &str) -> Result<(String, u16, String)> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("control or whitespace character in URL");
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("unsupported URL scheme in {url}"))?;
    if rest.contains('#') {
        bail!("fragment not allowed in UPnP URL");
    }
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hostport.is_empty() || hostport.contains('@') {
        bail!("invalid authority in URL");
    }
    let (host, port) = if let Some(after_lbracket) = hostport.strip_prefix('[') {
        let (h, tail) = after_lbracket
            .split_once(']')
            .ok_or_else(|| anyhow!("unclosed IPv6 literal in URL"))?;
        let port = if tail.is_empty() {
            80
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()?
        } else {
            bail!("unexpected suffix after IPv6 literal in URL");
        };
        (h.to_string(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>()?),
            None => (hostport.to_string(), 80),
        }
    };
    if host.is_empty() || port == 0 {
        bail!("empty host or zero port in URL");
    }
    Ok((host, port, path.to_string()))
}

/// Resolves a possibly relative URL against the base HTTP URL, preserving the base host
/// and any non-default port. Validates the resulting URL through [`split_url`] so
/// CRLF/whitespace/control characters in `rel` are rejected immediately.
pub fn resolve_url(base: &str, rel: &str) -> Result<String> {
    if rel.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("control or whitespace character in relative URL");
    }
    if rel.starts_with("http://") {
        let _ = split_url(rel)?;
        return Ok(rel.to_string());
    }
    if rel.contains("://") {
        bail!("unsupported URL scheme in relative controlURL");
    }
    let (host, port, base_path) = split_url(base)?;
    let port_part = if port == 80 {
        String::new()
    } else {
        format!(":{port}")
    };
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let path = if rel.starts_with('/') {
        rel.to_string()
    } else {
        // A relative path is resolved against the directory of the base path.
        let dir = base_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("/");
        format!("{dir}/{rel}")
    };
    let resolved = format!("http://{host_part}{port_part}{path}");
    let _ = split_url(&resolved)?;
    Ok(resolved)
}

/// Validates that a resolved UPnP `controlURL` stays bound to the exact LAN
/// gateway IP literal and port that served the validated SSDP `LOCATION`.
///
/// Without this check, a rogue LAN SSDP responder can serve an XML description
/// whose `<controlURL>` points to `http://127.0.0.1:7650/...` (loopback SSRF).
pub fn control_url_allowed(location: &str, control_url: &str) -> bool {
    let Ok((loc_host, loc_port, _)) = split_url(location) else {
        return false;
    };
    let Ok((ctl_host, ctl_port, _)) = split_url(control_url) else {
        return false;
    };
    let (Ok(loc_ip), Ok(ctl_ip)) = (loc_host.parse::<IpAddr>(), ctl_host.parse::<IpAddr>()) else {
        return false;
    };
    ctl_ip == loc_ip && ctl_port == loc_port && is_lan_gateway(ctl_ip)
}

// This section gathers the small HTTP and SOAP primitives used to talk to the gateway.

/// This upper bound caps an SSDP or SOAP response body: although the IGD lives on
/// the local segment, an unbounded `read_to_end` would still let a hostile or
/// broken gateway stream gigabytes into memory within the timeout.
const MAX_HTTP_RESPONSE: usize = 64 * 1024;

/// Performs a minimal HTTP/1.x GET and returns the body of a 200 response, capped by
/// the response-size bound above.
pub async fn http_get(url: &str, timeout: Duration) -> Result<String> {
    let (host, port, path) = split_url(url)?;
    let mut sock =
        tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port))).await??;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: i2p-rs/0.1\r\nConnection: close\r\nAccept: */*\r\n\r\n"
    );
    tokio::time::timeout(timeout, sock.write_all(req.as_bytes())).await??;
    let mut all = Vec::new();
    let mut limited = (&mut sock).take(MAX_HTTP_RESPONSE as u64);
    tokio::time::timeout(timeout, limited.read_to_end(&mut all)).await??;
    let text = String::from_utf8_lossy(&all);
    let status_line = text.lines().next().unwrap_or("");
    if !(status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) {
        bail!("HTTP request failed: {status_line}");
    }
    let body = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .map(|(_, b)| b)
        .unwrap_or_default();
    Ok(body.trim().to_string())
}

/// Sends a minimal SOAP POST to a UPnP control URL and returns the response body.
pub async fn soap_post(
    control_url: &str,
    service_type: &str,
    action: &str,
    body: &str,
    timeout: Duration,
) -> Result<String> {
    if service_type.bytes().any(|b| b < 0x20 || b == 0x7f)
        || action.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        bail!("control or whitespace character in SOAPAction");
    }
    let (host, port, path) = split_url(control_url)?;
    let mut sock =
        tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port))).await??;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service_type}#{action}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tokio::time::timeout(timeout, sock.write_all(req.as_bytes())).await??;
    let mut all = Vec::new();
    let mut limited = (&mut sock).take(MAX_HTTP_RESPONSE as u64);
    tokio::time::timeout(timeout, limited.read_to_end(&mut all)).await??;
    let text = String::from_utf8_lossy(&all);
    let status_line = text.lines().next().unwrap_or("");
    if !(status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) {
        // UPnP actions report failure as HTTP 500 with the real reason in a SOAP fault
        // body; the status line alone was opaque and made the expected
        // `718 ConflictInMappingEntry` for a port already forwarded by hand look like a
        // broken IGD.
        return Err(UpnpFault {
            code: soap_fault_code(&text).map(|c| c.to_string()),
            status: status_line.to_string(),
        }
        .into());
    }
    Ok(text.to_string())
}

/// A UPnP action failure that carries the SOAP fault code, allowing callers to act on
/// the code rather than parse a message.
#[derive(Debug)]
pub struct UpnpFault {
    /// This field holds the `errorCode` from the SOAP fault body when the IGD supplied
    /// one.
    pub code: Option<String>,
    /// This field carries the HTTP status line of the failed action.
    pub status: String,
}

impl std::fmt::Display for UpnpFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.code {
            Some(code) => write!(f, "SOAP request failed: {} upnp_error={code}", self.status),
            None => write!(f, "SOAP request failed: {}", self.status),
        }
    }
}

impl std::error::Error for UpnpFault {}

/// `718 ConflictInMappingEntry` means an entry for this external port already exists
/// and points somewhere else, normally our own mapping from before the machine's LAN
/// address changed, which then blocks every later attempt.
const UPNP_CONFLICT: &str = "718";

/// This predicate answers whether an error means that the external port is already
/// mapped elsewhere.
fn is_conflict(err: &anyhow::Error) -> bool {
    err.downcast_ref::<UpnpFault>()
        .and_then(|f| f.code.as_deref())
        == Some(UPNP_CONFLICT)
}

/// This helper reads the UPnP error code from a SOAP fault, such as
/// `<errorCode>718</errorCode>`.
fn soap_fault_code(response: &str) -> Option<&str> {
    find_tag_text(response, "errorCode").filter(|c| !c.is_empty())
}

/// Builds the SOAP envelope body that requests `GetExternalIPAddress` from the gateway.
pub fn soap_get_external_ip_body(service_type: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:GetExternalIPAddress xmlns:u=\"{service_type}\"></u:GetExternalIPAddress></s:Body></s:Envelope>"
    )
}

/// Builds the SOAP envelope body that requests `AddPortMapping`.
pub fn soap_add_port_mapping_body(
    service_type: &str,
    protocol: &str,
    external_port: u16,
    internal_port: u16,
    internal_client: &str,
    description: &str,
    lease_secs: u32,
) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:AddPortMapping xmlns:u=\"{service_type}\">\
<NewRemoteHost></NewRemoteHost>\
<NewExternalPort>{external_port}</NewExternalPort>\
<NewProtocol>{protocol}</NewProtocol>\
<NewInternalPort>{internal_port}</NewInternalPort>\
<NewInternalClient>{internal_client}</NewInternalClient>\
<NewEnabled>1</NewEnabled>\
<NewPortMappingDescription>{description}</NewPortMappingDescription>\
<NewLeaseDuration>{lease_secs}</NewLeaseDuration>\
</u:AddPortMapping></s:Body></s:Envelope>"
    )
}

/// Builds the SOAP envelope body that requests `DeletePortMapping`.
pub fn soap_delete_port_mapping_body(
    service_type: &str,
    protocol: &str,
    external_port: u16,
) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:DeletePortMapping xmlns:u=\"{service_type}\">\
<NewRemoteHost></NewRemoteHost>\
<NewExternalPort>{external_port}</NewExternalPort>\
<NewProtocol>{protocol}</NewProtocol>\
</u:DeletePortMapping></s:Body></s:Envelope>"
    )
}

// This section handles tolerant scanning of the tag text found in UPnP descriptions and
// SOAP replies.

/// Scans UPnP XML tolerantly for the text of the first `<tag>...</tag>`, also matching
/// a namespace-prefixed open tag such as `<u:tag>`.
pub fn find_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let start = xml.find(tag)?;
    let after = &xml[start..];
    let open_end = after.find('>')? + 1;
    let close_at = after[open_end..].find("</")? + open_end;
    Some(after[open_end..close_at].trim())
}

/// Returns the first service block's `controlURL` for a WAN IP connection service,
/// preferring `WANIPConnection` over `WANPPPConnection`, together with the matched
/// service type.
pub fn parse_control_url(description: &str) -> Option<(String, String)> {
    const WANT: &[&str] = &[
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    for st in WANT {
        let Some(start) = description.find(st) else {
            continue;
        };
        // The `controlURL` is sought inside the enclosing `<service>` element.
        let tail = &description[start..];
        let window_end = tail.find("</service>").unwrap_or(tail.len());
        if let Some(control) = find_tag_text(&tail[..window_end], "controlURL") {
            return Some((st.to_string(), control.to_string()));
        }
    }
    None
}

/// Extracts the external address returned in a `GetExternalIPAddress` SOAP response.
pub fn parse_external_ip(soap: &str) -> Option<IpAddr> {
    find_tag_text(soap, "NewExternalIPAddress")?.parse().ok()
}

// This section covers SSDP discovery and validation of the gateways that answer it.

/// Extracts the `LOCATION` header value from an SSDP response, ignoring lines that lack
/// it.
pub fn parse_ssdp_location(headers: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("location") {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// Builds the M-SEARCH datagram with its search target scoped to the IGD device type.
fn msearch_request() -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_ADDR}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {IGD_DEVICE_ST}\r\n\r\n"
    )
}

/// Reports whether an SSDP `LOCATION` URL may be followed.
///
/// SSDP replies carry no authentication, so anyone on the link can hand the router
/// an arbitrary `LOCATION`, and following it would make the router fetch, and later
/// SOAP-post, an arbitrary host (SSRF). A UPnP IGD always serves its description
/// from its own LAN address, so the URL host must be an IP literal equal to the
/// datagram source (`src`) and must lie inside a private or link-local range.
pub fn ssdp_location_allowed(location: &str, src: IpAddr) -> bool {
    let Ok((host, _port, _path)) = split_url(location) else {
        return false;
    };
    match host.parse::<IpAddr>() {
        Ok(host_ip) => host_ip == src && is_lan_gateway(host_ip),
        // A DNS name cannot be bound to the respondent's address, so it is refused.
        Err(_) => false,
    }
}

/// Reports whether an address is an RFC1918 private LAN gateway or a
/// non-metadata IPv6 local gateway.
///
/// IPv4 link-local (`169.254.0.0/16`) and the AWS IPv6 metadata address
/// (`fd00:ec2::254`) are explicitly rejected so a spoofed SSDP response on a
/// shared L2 bridge cannot coerce the router into issuing GET/SOAP requests to
/// cloud instance metadata services (IMDS).
fn is_lan_gateway(ip: IpAddr) -> bool {
    const AWS_IMDS_V6: std::net::Ipv6Addr =
        std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => {
            v6 != AWS_IMDS_V6 && (v6.is_unique_local() || v6.is_unicast_link_local())
        }
    }
}

/// Runs one SSDP round from a socket bound to `bind`, retrying up to three times and
/// returning the first location allowed by the respondent check.
async fn ssdp_search_on(bind: IpAddr, timeout: Duration) -> Result<String> {
    let sock = UdpSocket::bind((bind, 0)).await?;
    let msearch = msearch_request();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; 4096];
    for attempt in 0..3 {
        sock.send_to(msearch.as_bytes(), SSDP_ADDR).await?;
        debug!(attempt, %bind, "SSDP M-SEARCH sent");
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            match tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, src))) => {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    // The request was scoped to the IGD device type, so any answer
                    // carrying a `LOCATION` is a candidate.
                    if let Some(loc) = parse_ssdp_location(&text) {
                        // Because the reply is unauthenticated, only a `LOCATION` that
                        // points back at the gateway that sent it is followed; other
                        // answers are skipped rather than treated as fatal, since the
                        // wildcard and per-interface probes run in parallel.
                        if !ssdp_location_allowed(&loc, src.ip()) {
                            debug!(
                                %bind, %src, location = %loc,
                                "SSDP answer rejected: LOCATION is not the respondent"
                            );
                            continue;
                        }
                        debug!(%bind, %src, "SSDP answer");
                        return Ok(loc);
                    }
                }
                Ok(Err(e)) => {
                    debug!(?e, %bind, "SSDP recv error");
                    break;
                }
                Err(_) => break, // The attempt has reached its deadline, so the loop stops.
            }
        }
    }
    bail!("no UPnP IGD found via SSDP (bind={bind})")
}

/// Searches for an IGD with SSDP M-SEARCH and returns the first `LOCATION` URL.
///
/// The probe is **bound to the interface the OS would use for the internet**, not to
/// `0.0.0.0`, because a wildcard socket lets the OS choose the multicast egress and it
/// picks the lowest-metric interface, which on a multi-homed host need not be the one
/// with a gateway. On the development machine (2026-11-26) the wildcard M-SEARCH left
/// through `Ethernet 2`, at 192.168.13.8 with metric 15 and no default route, and
/// answered nothing, while the IGD at 192.168.31.1 replied at once to the same datagram
/// sent from 192.168.31.52; with UPnP enabled and both ports forwarded, the router
/// logged `UPnP IGD discovery failed` and fell back to `advertise_direct` with an
/// UNPUBLISHED address and no transit tunnels. The wildcard probe is kept and runs
/// concurrently so that the caller's timeout does not change, in case an IGD sits on a
/// LAN with no internet route of its own.
pub async fn ssdp_search(timeout: Duration) -> Result<String> {
    let mut targets = vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)];
    if let Some(ip) = local_ipv4().await {
        targets.insert(0, IpAddr::V4(ip));
    }
    let mut probes = tokio::task::JoinSet::new();
    for bind in targets {
        probes.spawn(async move { ssdp_search_on(bind, timeout).await });
    }
    let mut last: Option<anyhow::Error> = None;
    while let Some(joined) = probes.join_next().await {
        match joined {
            Ok(Ok(location)) => {
                probes.abort_all();
                return Ok(location);
            }
            Ok(Err(e)) => last = last.or(Some(e)),
            Err(e) => last = last.or_else(|| Some(anyhow!("SSDP probe task failed: {e}"))),
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no UPnP IGD found via SSDP")))
}

// This section covers the UPnP flow that turns a discovered gateway into an absolute
// control URL and, later, a port mapping.

/// Discovers an IGD through SSDP and resolves its absolute control URL from the device
/// description.
pub async fn discover_igd(timeout: Duration) -> Result<Igd> {
    let location = ssdp_search(timeout).await?;
    debug!(?location, "UPnP IGD location from SSDP");
    let description = http_get(&location, timeout).await?;
    let (service_type, control) = parse_control_url(&description)
        .ok_or_else(|| anyhow!("no WAN IP connection service in IGD description"))?;
    let control_url = resolve_url(&location, &control)?;
    if !control_url_allowed(&location, &control_url) {
        bail!("refused UPnP controlURL outside validated IGD endpoint");
    }
    Ok(Igd {
        service_type,
        control_url,
    })
}

/// Asks the IGD for its external IP address through a SOAP `GetExternalIPAddress` call.
pub async fn get_external_ip(igd: &Igd, timeout: Duration) -> Result<IpAddr> {
    let body = soap_get_external_ip_body(&igd.service_type);
    let resp = soap_post(
        &igd.control_url,
        &igd.service_type,
        "GetExternalIPAddress",
        &body,
        timeout,
    )
    .await?;
    parse_external_ip(&resp).ok_or_else(|| anyhow!("no NewExternalIPAddress in SOAP response"))
}

/// Adds a mapping from `external_port` to `internal_client:internal_port` on the IGD.
///
/// A `718 ConflictInMappingEntry` is **not** an error worth acting on: it means the
/// port already has a mapping, which on this class of IGD is the operator's own static
/// rule bound on purpose to a LAN address. The forwarding works and only our request to
/// own it was refused, so the conflict is treated as already forwarded, because
/// deleting the entry would destroy that rule and defeat the purpose. Checking for an
/// existing mapping before adding one reaches the same conclusion structurally, since
/// it never tries to take a port over.
#[allow(clippy::too_many_arguments)] // The argument list mirrors the fields of the SOAP action one for one.
pub async fn add_port_mapping(
    igd: &Igd,
    protocol: &str,
    external_port: u16,
    internal_port: u16,
    internal_client: &str,
    description: &str,
    lease_secs: u32,
    timeout: Duration,
) -> Result<MappingOutcome> {
    match add_port_mapping_once(
        igd,
        protocol,
        external_port,
        internal_port,
        internal_client,
        description,
        lease_secs,
        timeout,
    )
    .await
    {
        Ok(()) => Ok(MappingOutcome::Added),
        Err(e) if is_conflict(&e) => Ok(MappingOutcome::AlreadyMapped),
        Err(e) => Err(e),
    }
}

/// The outcome of an attempt by [`add_port_mapping`] to install a mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingOutcome {
    /// The IGD accepted the mapping entry presented by this router.
    Added,
    /// The port was already mapped, reported as `718`: forwarding exists, though the
    /// entry is not ours to manage.
    AlreadyMapped,
}

#[allow(clippy::too_many_arguments)] // The arguments correspond one for one with the fields of the port-mapping action.
async fn add_port_mapping_once(
    igd: &Igd,
    protocol: &str,
    external_port: u16,
    internal_port: u16,
    internal_client: &str,
    description: &str,
    lease_secs: u32,
    timeout: Duration,
) -> Result<()> {
    let body = soap_add_port_mapping_body(
        &igd.service_type,
        protocol,
        external_port,
        internal_port,
        internal_client,
        description,
        lease_secs,
    );
    let resp = soap_post(
        &igd.control_url,
        &igd.service_type,
        "AddPortMapping",
        &body,
        timeout,
    )
    .await?;
    if find_tag_text(&resp, "AddPortMappingResponse").is_none() {
        bail!("UPnP AddPortMapping answered without a success response");
    }
    Ok(())
}

/// Removes a mapping through the gateway's control URL, as called during shutdown.
pub async fn delete_port_mapping(
    igd: &Igd,
    protocol: &str,
    external_port: u16,
    timeout: Duration,
) -> Result<()> {
    let body = soap_delete_port_mapping_body(&igd.service_type, protocol, external_port);
    let resp = soap_post(
        &igd.control_url,
        &igd.service_type,
        "DeletePortMapping",
        &body,
        timeout,
    )
    .await?;
    if find_tag_text(&resp, "DeletePortMappingResponse").is_none() {
        bail!("UPnP DeletePortMapping answered without a success response");
    }
    Ok(())
}

/// Synchronous counterpart of [`local_ipv4`] that returns the source address the OS
/// would use for outgoing IPv4 traffic; `connect` on a datagram socket only selects
/// that source address and sends nothing, which keeps this safe on the MTU detection
/// path that runs outside a runtime context.
pub fn local_ipv4_sync() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() => Some(v4),
        _ => None,
    }
}

/// This function makes a best guess at our LAN IPv4 address by connecting a UDP socket
/// to a public address without sending any packet.
pub async fn local_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.connect("8.8.8.8:53").await.ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() => Some(v4),
        _ => None,
    }
}

/// Returns our global IPv6 source address, or `None` when the host has no usable global
/// unicast address.
///
/// IPv6 needs no NAT: the address the OS picks for an outgoing datagram is the one
/// a peer reaches, and only the host firewall has to allow the port. The local
/// global address is therefore the one published, and unlike a clearnet
/// what-is-my-IP query nothing leaves the machine, because `connect` on a datagram
/// socket selects the source address and sends no packet.
///
/// The function is synchronous on purpose, since the startup path and [`crate::mtu`]'s
/// wildcard quirk detection both call it outside a runtime-scoped context.
pub fn local_ipv6() -> Option<std::net::Ipv6Addr> {
    let sock = std::net::UdpSocket::bind("[::]:0").ok()?;
    sock.connect("[2001:4860:4860::8888]:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V6(v6) if i2p_core::router_info::is_globally_routable_host(&v6.to_string()) => {
            Some(v6)
        }
        _ => None,
    }
}

// This section validates candidate external addresses before they are published.

/// This enum records where an external address came from for the startup summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Source {
    /// No source has been detected yet, so the address will have to come from a peer.
    #[default]
    Unknown,
    /// The address was read from the local UPnP IGD.
    Upnp,
    /// The address was taken from the local interface, a case limited to IPv6 where no
    /// NAT is involved.
    LocalInterface,
    /// The address was asserted by the operator through `external_ip` or
    /// `external_ip6`.
    Config,
    /// A peer reported the address through an SSU2 `Address` block or peer test while
    /// no other source was known.
    Peer,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Unknown => "unknown",
            Source::Upnp => "upnp",
            Source::LocalInterface => "local-interface",
            Source::Config => "config",
            Source::Peer => "peer",
        }
    }
}

/// This enum describes the UPnP port-mapping state reported to the web console.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UpnpStatus {
    /// The setting `upnp_enabled = false` leaves UPnP disabled, so no discovery was
    /// attempted.
    #[default]
    Disabled,
    /// UPnP is enabled and the IGD answered, yet no port mapping has been confirmed,
    /// whether because ports are ephemeral, a SOAP action failed, or the check is still
    /// running.
    Enabled,
    /// UPnP is enabled, the IGD answered, and every port mapping that was attempted is
    /// in place.
    Mapped,
    /// UPnP is enabled, but no IGD answered the SSDP search.
    NotFound,
}

impl UpnpStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            UpnpStatus::Disabled => "disabled",
            UpnpStatus::Enabled => "enabled",
            UpnpStatus::Mapped => "mapped",
            UpnpStatus::NotFound => "not-found",
        }
    }
}

/// The result of [`detect_startup`], holding the detected addresses together with the
/// source of each.
#[derive(Debug, Clone, Copy, Default)]
pub struct DetectedStartup {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<std::net::Ipv6Addr>,
    pub v4_source: Source,
    pub v6_source: Source,
    /// This field carries the UPnP check outcome, or `None` when
    /// `upnp_enabled = false`.
    pub upnp: Option<UpnpStatus>,
}

/// Reports whether a discovered IPv4 address is worth publishing.
///
/// An IGD reports whatever its WAN interface holds, and behind CGNAT that is a
/// `100.64/10` or private address that no peer can dial; publishing it made every peer
/// dial a dead endpoint and mark us unreachable while our own caps claimed `R` for
/// reachable. The configured `external_ip` path has always applied this gate, and the
/// discovered path must apply it as well.
pub fn publishable_external_v4(ip: Ipv4Addr) -> bool {
    i2p_core::router_info::is_globally_routable_host(&ip.to_string())
}

/// Overall budget for the UPnP block of startup detection.
///
/// Each HTTP or SOAP exchange carries a 4 s timeout per phase, for connect, write, and
/// read, and the block makes up to five such exchanges, so a slow or half-broken IGD
/// could hold the router for roughly 50 s before the NetDB is even loaded; one deadline
/// covers the whole block, and mappings that miss it are added by the 20-minute
/// maintenance pass.
const STARTUP_UPNP_BUDGET: Duration = Duration::from_secs(8);

/// Detects external addresses at startup, before any RouterInfo is built or published
/// or any transport starts, since publication decisions and peer tests depend on the
/// real addresses.
///
/// The local UPnP IGD, when enabled, supplies IPv4 and the TCP and UDP port
/// mappings, while the local interface supplies IPv6 because no NAT is involved.
/// There is deliberately no public-resolver or what-is-my-IP fallback: such a query
/// announced the router to any on-path observer and let that observer choose the
/// address published in our signed RouterInfo. Without UPnP, the IPv4 address is
/// learned at runtime from peers through SSU2 PeerTest and an in-session `Address`
/// block via `Ssu2Handle::on_observed_address`, and the RouterInfo stays
/// unpublished until then.
pub async fn detect_startup(
    upnp_enabled: bool,
    ntcp2_port: u16,
    ssu2_port: u16,
) -> DetectedStartup {
    let mut out = DetectedStartup::default();
    if upnp_enabled {
        match tokio::time::timeout(
            STARTUP_UPNP_BUDGET,
            detect_via_upnp(ntcp2_port, ssu2_port),
        )
        .await
        {
            Ok((ip, status)) => {
                out.upnp = Some(status);
                if let Some(ip) = ip {
                    out.v4 = Some(ip);
                    out.v4_source = Source::Upnp;
                }
            }
            Err(_) => {
                // The block did not finish, so the option remains on while nothing is
                // confirmed yet, and the 20-minute maintenance pass will retry.
                out.upnp = Some(UpnpStatus::Enabled);
                tracing::warn!(
                    budget_secs = STARTUP_UPNP_BUDGET.as_secs(),
                    "UPnP detection overran its startup budget; continuing without it"
                );
            }
        }
    }
    if out.v4.is_none() {
        // No public-resolver fallback is used, since querying clearnet
        // what-is-my-IP services would expose the router; without a publishable
        // UPnP address, the address is learned from peers through the NTCP2
        // `Address` block or SSU2 PeerTest, or it stays unpublished.
        debug!("no external IPv4: waiting for peer-reported addresses");
    }
    // IPv6 needs no NAT, so the local global address is the external address, and a
    // peer-reported address replaces it only while nothing is known
    // (`Ssu2Handle::on_observed_address`, per family).
    if let Some(v6) = local_ipv6() {
        out.v6 = Some(v6);
        out.v6_source = Source::LocalInterface;
    }
    out
}

/// Runs one UPnP round: discovers the IGD, reads its WAN address, and adds the port
/// mappings, returning the publishable external IPv4 address if any together with the
/// mapping state reported to the web console.
async fn detect_via_upnp(ntcp2_port: u16, ssu2_port: u16) -> (Option<Ipv4Addr>, UpnpStatus) {
    let timeout = Duration::from_secs(4);
    let igd = match discover_igd(timeout).await {
        Ok(igd) => igd,
        Err(e) => {
            tracing::warn!(?e, "UPnP IGD discovery failed");
            return (None, UpnpStatus::NotFound);
        }
    };
    let v4 = match get_external_ip(&igd, timeout).await {
        Ok(IpAddr::V4(ip)) => {
            if publishable_external_v4(ip) {
                // The external address identifies the operator, so it is logged
                // only at DEBUG level.
                debug!(%ip, "external IPv4 detected via UPnP");
                Some(ip)
            } else {
                tracing::warn!(
                    "UPnP WAN address is not globally routable (CGNAT or private WAN); \
                     not publishing it, waiting for a peer-reported address"
                );
                tracing::debug!(
                    %ip,
                    "UPnP WAN address is not globally routable (CGNAT or private WAN); \
                     not publishing it, waiting for a peer-reported address"
                );
                None
            }
        }
        Ok(IpAddr::V6(ip)) => {
            tracing::warn!("UPnP answered with IPv6; ignoring (IPv4 expected)");
            tracing::debug!(%ip, "UPnP answered with IPv6; ignoring (IPv4 expected)");
            None
        }
        Err(e) => {
            tracing::warn!(?e, "UPnP GetExternalIPAddress failed");
            None
        }
    };
    // The mappings are worth having independently of publication, because a forwarded
    // port lets peer tests and inbound handshakes through, so they are attempted either
    // way; a zero port means an ephemeral bind with nothing to forward.
    let mut attempted = 0u32;
    let mut failed = 0u32;
    if let Some(host) = local_ipv4().await {
        for (proto, port, what) in [
            ("TCP", ntcp2_port, "i2p-rs NTCP2"),
            ("UDP", ssu2_port, "i2p-rs SSU2"),
        ] {
            if port == 0 {
                debug!(
                    proto,
                    "UPnP mapping skipped: the transport uses an ephemeral port"
                );
                continue;
            }
            attempted += 1;
            match add_port_mapping(&igd, proto, port, port, &host.to_string(), what, 0, timeout)
                .await
            {
                Ok(MappingOutcome::Added) => {
                    tracing::info!(proto, port, internal = %host, "UPnP port mapping added")
                }
                // A static rule on the gateway already forwards the port to us, so
                // forwarding exists and only the request to own the entry was refused,
                // which is not a fault.
                Ok(MappingOutcome::AlreadyMapped) => {
                    tracing::info!(proto, port, internal = %host, "UPnP port already forwarded by a static rule")
                }
                Err(e) => {
                    failed += 1;
                    tracing::warn!(proto, port, ?e, "UPnP port mapping failed")
                }
            }
        }
    }
    let status = if attempted > 0 && failed == 0 {
        UpnpStatus::Mapped
    } else {
        UpnpStatus::Enabled
    };
    (v4, status)
}

/// Reads the operator-supplied external IPv4 address from the configuration.
///
/// This value is the exit from the no-IGD dead end: with `advertise_direct = true` and
/// a manually forwarded port, the router has everything needed to publish a dialable
/// address from the first RouterInfo onward, and nothing is probed because the operator
/// asserts the address.
///
/// A string that is not an IPv4 literal or not globally routable yields `None` with a
/// warning, since publishing a private or wildcard host would make every peer dial a
/// dead endpoint and mark us unreachable.
pub fn parse_config_v4(raw: Option<&str>) -> Option<Ipv4Addr> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    match raw.parse::<Ipv4Addr>() {
        Ok(ip) if i2p_core::router_info::is_globally_routable_host(raw) => Some(ip),
        Ok(ip) => {
            tracing::warn!(
                %ip,
                "config external_ip is not globally routable (private, loopback, CGNAT or wildcard); ignored"
            );
            None
        }
        Err(_) => {
            tracing::warn!(value = %raw, "config external_ip is not an IPv4 address; ignored");
            None
        }
    }
}

/// Reads the operator-supplied external IPv6 address from the configuration under
/// the same rules as [`parse_config_v4`], rejecting link-local and unique-local
/// addresses.
pub fn parse_config_v6(raw: Option<&str>) -> Option<std::net::Ipv6Addr> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    match raw.parse::<std::net::Ipv6Addr>() {
        Ok(ip) if i2p_core::router_info::is_globally_routable_host(raw) => Some(ip),
        Ok(ip) => {
            tracing::warn!(
                %ip,
                "config external_ip6 is not globally routable (link-local, unique-local or wildcard); ignored"
            );
            None
        }
        Err(_) => {
            tracing::warn!(value = %raw, "config external_ip6 is not an IPv6 address; ignored");
            None
        }
    }
}

// This section holds the startup detection and configuration entry points for external
// address discovery.

#[cfg(test)]
mod tests;
