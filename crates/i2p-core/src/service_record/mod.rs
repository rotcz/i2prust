//! Proposal 167's service records within a LeaseSet2 (`LS2`), gathered into one module.
//!
//! The module carries parsing, validation, canonical encoding, the I2P `Mapping`
//! codecs, extraction of `i2cp.leaseSetOption.nnn` entries, SAMv3 `OPTION:` formatting,
//! and verification of the target's `self` record, all following the I2P Proposal 167
//! specification at <https://i2p.net/en/proposals/167-service-records/>.

use anyhow::{anyhow, Result};
use std::collections::HashMap;

use crate::ls2::LeaseSet2;

/// The greatest number of bytes an I2P `Mapping` key or value may hold, bounded by the
/// single byte that carries its length.
pub const MAX_MAPPING_STRING_BYTES: usize = 255;

/// A validated LS2 service record option key of the form `_<service>._<proto>`, whose
/// two labels are assured lawful before it ever names a record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceKey {
    pub service: String,
    pub proto: String,
}

impl ServiceKey {
    /// Builds and validates a `_<service>._<proto>` key under Proposal 167: both labels
    /// are non-empty, written in lowercase `[a-z0-9-]`, neither begins nor ends with
    /// `-`, and neither contains a wildcard.
    pub fn new(service: impl Into<String>, proto: impl Into<String>) -> Result<Self> {
        let service = service.into();
        let proto = proto.into();
        validate_label(&service, "service")?;
        validate_label(&proto, "proto")?;
        let key = format!("_{service}._{proto}");
        if key.len() > MAX_MAPPING_STRING_BYTES {
            return Err(anyhow!(
                "service record key exceeds {} bytes",
                MAX_MAPPING_STRING_BYTES
            ));
        }
        Ok(Self { service, proto })
    }

    /// Parses an LS2 option key written in the `_<service>._<proto>` shape, insisting
    /// on the leading underscore, the `._` separator, and a final label free of further
    /// dots before handing the labels to validation.
    pub fn parse(option_key: &str) -> Result<Self> {
        if option_key.len() > MAX_MAPPING_STRING_BYTES {
            return Err(anyhow!("service key too long"));
        }
        let rest = option_key
            .strip_prefix('_')
            .ok_or_else(|| anyhow!("service key must start with '_'"))?;
        let (service, proto_part) = rest
            .split_once("._")
            .ok_or_else(|| anyhow!("service key must have '._' separator"))?;
        if proto_part.contains('.') {
            return Err(anyhow!("service key must not have trailing labels or dots"));
        }
        Self::new(service, proto_part)
    }

    /// Returns the canonical option key string, `_<service>._<proto>`, in the only
    /// spelling the encoder will emit.
    pub fn to_option_key(&self) -> String {
        format!("_{}._{}", self.service, self.proto)
    }
}

/// One service record entry as parsed from a Proposal 167 option value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceRecord {
    /// Type `"0"`, a service hosted on the destination that publishes this LS2; its
    /// wire text is `0 <ttl> <port>[ <appoptions>]`.
    SelfService {
        ttl: u32,
        port: u16,
        app_options: Option<String>,
    },
    /// Type `"1"`, an SRV-like redirect toward another destination or hostname; its
    /// wire text is `1 <ttl> <priority> <weight> <port> <target>[ <appoptions>]`.
    Redirect {
        ttl: u32,
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
        app_options: Option<String>,
    },
}

impl ServiceRecord {
    pub fn ttl(&self) -> u32 {
        match self {
            Self::SelfService { ttl, .. } | Self::Redirect { ttl, .. } => *ttl,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::SelfService { port, .. } | Self::Redirect { port, .. } => *port,
        }
    }

    pub fn is_self(&self) -> bool {
        matches!(self, Self::SelfService { .. })
    }

    /// Formats a single record into its canonical Proposal 167 wire string, refusing a
    /// zero TTL, an invalid target hostname, or malformed application options before
    /// any bytes leave the encoder.
    pub fn format(&self) -> Result<String> {
        match self {
            Self::SelfService {
                ttl,
                port,
                app_options,
            } => {
                if *ttl == 0 {
                    return Err(anyhow!("service record TTL must be positive"));
                }
                let mut s = format!("0 {ttl} {port}");
                if let Some(app) = app_options {
                    validate_app_options(app)?;
                    s.push(' ');
                    s.push_str(app);
                }
                Ok(s)
            }
            Self::Redirect {
                ttl,
                priority,
                weight,
                port,
                target,
                app_options,
            } => {
                if *ttl == 0 {
                    return Err(anyhow!("service record TTL must be positive"));
                }
                validate_target_hostname(target)?;
                let mut s = format!("1 {ttl} {priority} {weight} {port} {target}");
                if let Some(app) = app_options {
                    validate_app_options(app)?;
                    s.push(' ');
                    s.push_str(app);
                }
                Ok(s)
            }
        }
    }
}

fn validate_label(label: &str, kind: &str) -> Result<()> {
    if label.is_empty() {
        return Err(anyhow!("{kind} label must not be empty"));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(anyhow!("{kind} label must not start or end with '-'"));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(anyhow!(
            "{kind} label contains invalid characters (allowed: [a-z0-9-])"
        ));
    }
    Ok(())
}

fn validate_app_options(app: &str) -> Result<()> {
    if app.is_empty() {
        return Err(anyhow!("appoptions must not be empty when present"));
    }
    if app.contains(' ') || app.contains(',') || app.contains('\n') || app.contains('\r') {
        return Err(anyhow!(
            "appoptions must not contain spaces, commas, or newlines"
        ));
    }
    Ok(())
}

fn validate_target_hostname(target: &str) -> Result<()> {
    if target.is_empty() || target.ends_with('.') || target.starts_with('.') {
        return Err(anyhow!("invalid target hostname: {target:?}"));
    }
    if !target.contains('.') {
        return Err(anyhow!("target hostname must contain a TLD (e.g. .i2p)"));
    }
    for label in target.split('.') {
        validate_label(label, "hostname")?;
    }
    Ok(())
}

/// Parses an LS2 service record option value, which is either a lone `self` record or a
/// comma-separated sequence of redirect records.
pub fn parse_service_records(value: &str) -> Result<Vec<ServiceRecord>> {
    if value.is_empty() {
        return Err(anyhow!("empty service record value"));
    }
    if value.len() > MAX_MAPPING_STRING_BYTES {
        return Err(anyhow!(
            "service record value exceeds {} bytes",
            MAX_MAPPING_STRING_BYTES
        ));
    }
    let parts: Vec<&str> = value.split(',').collect();
    if parts.len() == 1 {
        let tokens: Vec<&str> = parts[0].split(' ').collect();
        if tokens.first() == Some(&"0") {
            return Ok(vec![parse_self_record(&tokens)?]);
        }
    }

    let mut out = Vec::with_capacity(parts.len());
    for (idx, part) in parts.iter().enumerate() {
        let tokens: Vec<&str> = part.split(' ').collect();
        if tokens.is_empty() {
            return Err(anyhow!("empty service record entry"));
        }
        match tokens[0] {
            "0" => {
                return Err(anyhow!(
                    "self record ('0') cannot be combined with comma-separated redirects"
                ));
            }
            "1" => {
                out.push(parse_redirect_fields(&tokens[1..])?);
            }
            // Tolerates the shorthand of the Proposal 167 multi-record example, where
            // continuations after the first `"1"`, separated by commas, may omit their
            // own leading `"1 "`.
            _ if idx > 0 => {
                out.push(parse_redirect_fields(&tokens)?);
            }
            other => {
                return Err(anyhow!("unknown service record type {other:?}"));
            }
        }
    }
    Ok(out)
}

fn parse_self_record(tokens: &[&str]) -> Result<ServiceRecord> {
    if tokens.len() != 3 && tokens.len() != 4 {
        return Err(anyhow!(
            "self record expects 3 or 4 fields, got {}",
            tokens.len()
        ));
    }
    let ttl: u32 = tokens[1]
        .parse()
        .map_err(|_| anyhow!("invalid TTL in self record"))?;
    if ttl == 0 {
        return Err(anyhow!("self record TTL must be positive"));
    }
    let port: u16 = tokens[2]
        .parse()
        .map_err(|_| anyhow!("invalid port in self record"))?;
    let app_options = match tokens.get(3) {
        Some(&app) => {
            validate_app_options(app)?;
            Some(app.to_string())
        }
        None => None,
    };
    Ok(ServiceRecord::SelfService {
        ttl,
        port,
        app_options,
    })
}

fn parse_redirect_fields(fields: &[&str]) -> Result<ServiceRecord> {
    if fields.len() != 5 && fields.len() != 6 {
        return Err(anyhow!(
            "redirect record expects 5 or 6 fields after type, got {}",
            fields.len()
        ));
    }
    let ttl: u32 = fields[0]
        .parse()
        .map_err(|_| anyhow!("invalid TTL in redirect record"))?;
    if ttl == 0 {
        return Err(anyhow!("redirect record TTL must be positive"));
    }
    let priority: u16 = fields[1]
        .parse()
        .map_err(|_| anyhow!("invalid priority in redirect record"))?;
    let weight: u16 = fields[2]
        .parse()
        .map_err(|_| anyhow!("invalid weight in redirect record"))?;
    let port: u16 = fields[3]
        .parse()
        .map_err(|_| anyhow!("invalid port in redirect record"))?;
    let target = fields[4];
    validate_target_hostname(target)?;
    let app_options = match fields.get(5) {
        Some(&app) => {
            validate_app_options(app)?;
            Some(app.to_string())
        }
        None => None,
    };
    Ok(ServiceRecord::Redirect {
        ttl,
        priority,
        weight,
        port,
        target: target.to_string(),
        app_options,
    })
}

/// Formats one or more [`ServiceRecord`] values into a canonical LS2 option value,
/// enforcing the 255-byte I2P `Mapping` limit and refusing to mix a `self` record with
/// redirect entries in a comma-separated list.
pub fn format_service_records(records: &[ServiceRecord]) -> Result<String> {
    if records.is_empty() {
        return Err(anyhow!("service record list must not be empty"));
    }
    if records.len() > 1 && records.iter().any(ServiceRecord::is_self) {
        return Err(anyhow!(
            "cannot combine self record with comma-separated redirects"
        ));
    }
    let mut parts = Vec::with_capacity(records.len());
    for rec in records {
        parts.push(rec.format()?);
    }
    let joined = parts.join(",");
    if joined.len() > MAX_MAPPING_STRING_BYTES {
        return Err(anyhow!(
            "encoded service record value ({} bytes) exceeds {} bytes",
            joined.len(),
            MAX_MAPPING_STRING_BYTES
        ));
    }
    Ok(joined)
}

/// Encodes the **body** of an LS2 `properties` mapping, without the leading two-byte
/// total length that `LeaseSet2::serialize_fields` writes.
///
/// Options are sorted lexicographically by their key bytes, as Proposal 167 and the LS2
/// signature invariance requirement demand, and when a key appears more than once the
/// last value is the one kept.
pub fn encode_ls2_properties(options: &[(String, String)]) -> Result<Vec<u8>> {
    let mut sorted: Vec<(&str, &str)> = options
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    sorted.sort_by(|(a, _), (b, _)| a.as_bytes().cmp(b.as_bytes()));
    let mut deduped: Vec<(&str, &str)> = Vec::with_capacity(sorted.len());
    for (k, v) in sorted {
        if let Some(last) = deduped.last_mut() {
            if last.0 == k {
                last.1 = v;
                continue;
            }
        }
        deduped.push((k, v));
    }

    let mut body = Vec::new();
    for (k, v) in deduped {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        if kb.len() > MAX_MAPPING_STRING_BYTES {
            return Err(anyhow!(
                "LS2 option key {:?} exceeds {} bytes",
                k,
                MAX_MAPPING_STRING_BYTES
            ));
        }
        if vb.len() > MAX_MAPPING_STRING_BYTES {
            return Err(anyhow!(
                "LS2 option value for {:?} exceeds {} bytes",
                k,
                MAX_MAPPING_STRING_BYTES
            ));
        }
        body.push(kb.len() as u8);
        body.extend_from_slice(kb);
        body.push(b'=');
        body.push(vb.len() as u8);
        body.extend_from_slice(vb);
        body.push(b';');
    }
    if body.len() > u16::MAX as usize {
        return Err(anyhow!("LS2 properties exceed 65535 bytes"));
    }
    Ok(body)
}

/// Decodes the **body** of an LS2 `properties` mapping, meaning the bytes that follow
/// the two-byte length prefix.
pub fn decode_ls2_properties(body: &[u8]) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let klen = *body
            .get(pos)
            .ok_or_else(|| anyhow!("truncated mapping key length"))? as usize;
        pos += 1;
        let kbytes = body
            .get(pos..pos + klen)
            .ok_or_else(|| anyhow!("truncated mapping key"))?;
        pos += klen;
        if body.get(pos) != Some(&b'=') {
            return Err(anyhow!("missing '=' in mapping at offset {pos}"));
        }
        pos += 1;
        let vlen = *body
            .get(pos)
            .ok_or_else(|| anyhow!("truncated mapping value length"))? as usize;
        pos += 1;
        let vbytes = body
            .get(pos..pos + vlen)
            .ok_or_else(|| anyhow!("truncated mapping value"))?;
        pos += vlen;
        if body.get(pos) != Some(&b';') {
            return Err(anyhow!("missing ';' in mapping at offset {pos}"));
        }
        pos += 1;
        let key = std::str::from_utf8(kbytes)
            .map_err(|_| anyhow!("non-UTF-8 mapping key"))?
            .to_string();
        let val = std::str::from_utf8(vbytes)
            .map_err(|_| anyhow!("non-UTF-8 mapping value"))?
            .to_string();
        out.push((key, val));
    }
    Ok(out)
}

/// Encodes a complete I2P `Mapping` as `[total_len:2 BE][body]`, the form used for item
/// 5 of the I2CP `HostReplyMessage` under Proposal 167; an empty option list yields the
/// modest pair `[0x00, 0x00]`.
pub fn encode_i2cp_mapping(options: &[(String, String)]) -> Result<Vec<u8>> {
    let body = encode_ls2_properties(options)?;
    let len = body.len() as u16;
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decodes a complete I2P `Mapping` of the form `[total_len:2 BE][body]`, returning the
/// pairs it carried together with the total number of bytes consumed.
pub fn decode_i2cp_mapping(data: &[u8]) -> Result<(Vec<(String, String)>, usize)> {
    if data.len() < 2 {
        return Err(anyhow!("truncated mapping length prefix"));
    }
    let body_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let end = 2 + body_len;
    let body = data
        .get(2..end)
        .ok_or_else(|| anyhow!("truncated mapping body"))?;
    Ok((decode_ls2_properties(body)?, end))
}

/// Extracts the Proposal 167 `i2cp.leaseSetOption.nnn=key=value` entries from an I2CP
/// or SAM session option map, sorted canonically by their keys.
pub fn extract_i2cp_leaseset_options(options: &HashMap<String, String>) -> Vec<(String, String)> {
    const PREFIX: &str = "i2cp.leaseSetOption.";
    let mut indexed: Vec<(u32, String, String)> = Vec::new();
    for (k, v) in options {
        let Some(suffix) = k.strip_prefix(PREFIX) else {
            continue;
        };
        let Ok(idx) = suffix.parse::<u32>() else {
            continue;
        };
        let Some((opt_k, opt_v)) = v.split_once('=') else {
            continue;
        };
        if opt_k.is_empty()
            || opt_k.len() > MAX_MAPPING_STRING_BYTES
            || opt_v.len() > MAX_MAPPING_STRING_BYTES
        {
            continue;
        }
        indexed.push((idx, opt_k.to_string(), opt_v.to_string()));
    }
    indexed.sort_by_key(|(idx, _, _)| *idx);
    let mut pairs: Vec<(String, String)> = indexed
        .into_iter()
        .map(|(_, k, v)| (k, v))
        .collect();
    pairs.sort_by(|(a, _), (b, _)| a.as_bytes().cmp(b.as_bytes()));
    pairs
}

/// Formats LS2 options for a SAMv3 `NAMING REPLY` line as Proposal 167 prescribes, each
/// rendered as ` OPTION:key=value` with values containing spaces or tabs quoted, while
/// entries whose key contains `'='` or whose key or value contains a newline (`\n` or
/// `\r`) are silently dropped.
pub fn format_sam_options(options: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in options {
        if k.is_empty()
            || k.contains('=')
            || k.contains('\n')
            || k.contains('\r')
            || k.contains(' ')
            || k.contains('\t')
            || v.contains('\n')
            || v.contains('\r')
        {
            continue;
        }
        out.push_str(" OPTION:");
        out.push_str(k);
        out.push('=');
        if v.is_empty() || v.contains(' ') || v.contains('\t') || v.contains('"') {
            out.push('"');
            for ch in v.chars() {
                if ch == '"' || ch == '\\' {
                    out.push('\\');
                }
                out.push(ch);
            }
            out.push('"');
        } else {
            out.push_str(v);
        }
    }
    out
}

/// The security requirement of Proposal 167: when a client follows a redirect (`"1"`)
/// SRV record to another target destination, it MUST verify that the target
/// destination's own LS2 also carries a `"self"` (`"0"`) record for the same
/// `_<service>._<proto>`, so that consent is spoken rather than assumed.
pub fn verify_target_self_record(target_ls2: &LeaseSet2, service: &str, proto: &str) -> bool {
    let Ok(records) = target_ls2.service_records(service, proto) else {
        return false;
    };
    records.iter().any(ServiceRecord::is_self)
}

#[cfg(test)]
mod tests;
