//! Standalone live E2E & protocol conformance test suite for I2CP (port 7654).
//!
//! Run with:
//!   cargo run -p i2p-client --example i2cp_live_e2e
//!
//! Environment overrides:
//!   I2CP_ADDR=127.0.0.1:7654
//!   LOCAL_CONSOLE=127.0.0.1:7650
//!   REMOTE_CONSOLE=127.0.0.1:8888

use anyhow::{anyhow, bail, Context, Result};
use i2p_client::i2cp::{
    I2cpMessageType, I2cpSessionStatus, I2CP_FLAG_SWITCH_OUTBOUND_TUNNEL, I2CP_HOST_LOOKUP_DEST_OPT,
    I2CP_HOST_LOOKUP_HASH, I2CP_HOST_LOOKUP_HASH_OPT, I2CP_HOST_LOOKUP_HOST,
    I2CP_HOST_LOOKUP_HOST_OPT, I2CP_HOST_REPLY_FAILURE, I2CP_HOST_REPLY_LOOKUP_TYPE_UNSUPPORTED,
    I2CP_HOST_REPLY_SUCCESS, I2CP_PROTOCOL_BYTE, I2CP_ROUTER_VERSION,
};
use i2p_core::destination::LocalDestination;
use i2p_core::identity::IdentityEx;
use i2p_core::ls2::{build_signed_ls2, Lease2, LeaseSet2, NETDB_STORE_TYPE_STANDARD_LEASESET2};
use i2p_crypto::sign::sign_bytes;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const STATUS_ACCEPTED: u8 = 1;
const STATUS_GUARANTEED_SUCCESS: u8 = 4;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn now_secs() -> u32 {
    (now_ms() / 1000) as u32
}

fn b32_to_hash(b32: &str) -> Result<[u8; 32]> {
    let s = b32
        .trim()
        .trim_end_matches(".b32.i2p")
        .to_ascii_lowercase();
    let mut out = Vec::with_capacity(32);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for ch in s.bytes() {
        let val = match ch {
            b'a'..=b'z' => (ch - b'a') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => bail!("invalid base32 char: {ch:?}"),
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    out.try_into()
        .map_err(|v: Vec<u8>| anyhow!("expected 32 bytes from b32, got {}", v.len()))
}

async fn http_get_json(host_port: &str, path: &str) -> Result<serde_json::Value> {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(host_port))
        .await
        .with_context(|| format!("connect timeout {host_port}"))??;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), stream.read_to_end(&mut buf)).await??;
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("invalid HTTP response from {host_port}{path}"))?;
    let head = String::from_utf8_lossy(&buf[..split]);
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        let first = head.lines().next().unwrap_or("");
        bail!("HTTP error from {host_port}{path}: {first}");
    }
    let body = &buf[split + 4..];
    Ok(serde_json::from_slice(body)?)
}

async fn find_primary_b32(console: &str) -> Result<String> {
    let data = http_get_json(console, "/api/destinations").await?;
    data["destinations"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|d| d["name"].as_str() == Some("primary"))
                .and_then(|d| d["address"].as_str())
                .map(str::to_string)
        })
        .ok_or_else(|| anyhow!("no primary destination on {console}"))
}

async fn find_dest_on_console(console: &str, b32: &str) -> Result<Option<serde_json::Value>> {
    let data = http_get_json(console, "/api/destinations").await?;
    let target = b32.to_ascii_lowercase();
    Ok(data["destinations"].as_array().and_then(|arr| {
        arr.iter()
            .find(|d| {
                d["address"]
                    .as_str()
                    .map(|a| a.to_ascii_lowercase() == target)
                    .unwrap_or(false)
            })
            .cloned()
    }))
}

async fn find_i2cp_bridge_session(console: &str, sid: u16) -> Result<Option<serde_json::Value>> {
    let data = http_get_json(console, "/api/bridges").await?;
    Ok(data["bridges"]["i2cp"]["sessions"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|s| s["id"].as_u64() == Some(sid as u64))
                .cloned()
        }))
}

fn i2cp_frame(msg_type: I2cpMessageType, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.push(msg_type as u8);
    out.extend_from_slice(payload);
    out
}

async fn send_frame<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    msg_type: I2cpMessageType,
    payload: &[u8],
) -> Result<()> {
    w.write_all(&i2cp_frame(msg_type, payload)).await?;
    w.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncReadExt + Unpin>(
    rd: &mut R,
    timeout: Duration,
) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    tokio::time::timeout(timeout, rd.read_exact(&mut hdr))
        .await
        .context("read_frame header timeout")??;
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let mut payload = vec![0u8; len];
    tokio::time::timeout(timeout, rd.read_exact(&mut payload))
        .await
        .context("read_frame payload timeout")??;
    Ok((hdr[4], payload))
}

fn encode_mapping(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (k, v) in entries {
        body.push(k.len() as u8);
        body.extend_from_slice(k.as_bytes());
        body.push(b'=');
        body.push(v.len() as u8);
        body.extend_from_slice(v.as_bytes());
        body.push(b';');
    }
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_create_session(local: &LocalDestination, opts: &[(&str, &str)]) -> Vec<u8> {
    let mut body = local.to_bytes();
    body.extend_from_slice(&encode_mapping(opts));
    body.extend_from_slice(&now_ms().to_be_bytes());
    let sig = sign_bytes(&local.signing_key, &body);
    body.extend_from_slice(&sig);
    body
}

fn build_reconfigure_session(sid: u16, local: &LocalDestination, opts: &[(&str, &str)]) -> Vec<u8> {
    let mut signed = local.to_bytes();
    signed.extend_from_slice(&encode_mapping(opts));
    signed.extend_from_slice(&now_ms().to_be_bytes());
    let sig = sign_bytes(&local.signing_key, &signed);
    let mut out = Vec::with_capacity(2 + signed.len() + sig.len());
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&signed);
    out.extend_from_slice(&sig);
    out
}

fn parse_request_var_leases(payload: &[u8]) -> Result<(u16, Vec<Lease2>)> {
    if payload.len() < 3 {
        bail!("RequestVariableLeaseSet too short: {}", payload.len());
    }
    let sid = u16::from_be_bytes([payload[0], payload[1]]);
    let count = payload[2] as usize;
    let expected = 3 + count * 44;
    if payload.len() < expected {
        bail!(
            "RequestVariableLeaseSet truncated: got {}, expected {}",
            payload.len(),
            expected
        );
    }
    let mut leases = Vec::with_capacity(count);
    for i in 0..count {
        let base = 3 + i * 44;
        let gw: [u8; 32] = payload[base..base + 32].try_into().unwrap();
        let tid = u32::from_be_bytes(payload[base + 32..base + 36].try_into().unwrap());
        let end_ms = u64::from_be_bytes(payload[base + 36..base + 44].try_into().unwrap());
        leases.push(Lease2::new(gw, tid, (end_ms / 1000) as u32));
    }
    Ok((sid, leases))
}

fn build_create_lease_set2(sid: u16, local: &LocalDestination, leases: &[Lease2]) -> Result<Vec<u8>> {
    let sections = vec![(local.crypto_type, local.encryption_public().to_vec())];
    let ls2 = build_signed_ls2(
        &local.identity,
        &local.signing_key,
        now_secs(),
        600,
        leases,
        &[],
        &sections,
    )?;
    let priv_key = local.encryption_secret.to_bytes();
    let mut out = Vec::with_capacity(3 + ls2.len() + 1 + 4 + priv_key.len());
    out.extend_from_slice(&sid.to_be_bytes());
    out.push(NETDB_STORE_TYPE_STANDARD_LEASESET2);
    out.extend_from_slice(&ls2);
    out.push(1); // num_keys
    out.extend_from_slice(&local.crypto_type.to_be_bytes());
    out.extend_from_slice(&(priv_key.len() as u16).to_be_bytes());
    out.extend_from_slice(&priv_key);
    Ok(out)
}

fn build_send_message(sid: u16, dest: &IdentityEx, data: &[u8], nonce: u32) -> Vec<u8> {
    let ident = dest.to_bytes();
    let mut out = Vec::with_capacity(2 + ident.len() + 4 + data.len() + 4);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&ident);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&nonce.to_be_bytes());
    out
}

fn build_send_message_expires(
    sid: u16,
    dest: &IdentityEx,
    data: &[u8],
    nonce: u32,
    flags: u16,
    exp_ms: u64,
) -> Vec<u8> {
    let mut out = build_send_message(sid, dest, data, nonce);
    out.extend_from_slice(&flags.to_be_bytes());
    let exp_be = exp_ms.to_be_bytes();
    out.extend_from_slice(&exp_be[2..8]);
    out
}

fn build_host_lookup(sid: u16, req_id: u32, timeout_ms: u32, ltype: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(11 + data.len());
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&req_id.to_be_bytes());
    out.extend_from_slice(&timeout_ms.to_be_bytes());
    out.push(ltype);
    out.extend_from_slice(data);
    out
}

fn encode_i2p_string(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + s.len());
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
    out
}

fn deterministic_bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed as u32;
    for i in 0..len {
        x = x.wrapping_mul(1103515245).wrapping_add(12345 ^ (i as u32));
        out.push((x >> 16) as u8);
    }
    out
}

struct I2cpClient {
    rd: BufReader<tokio::net::tcp::OwnedReadHalf>,
    wr: tokio::net::tcp::OwnedWriteHalf,
    local: LocalDestination,
    sid: Option<u16>,
}

impl I2cpClient {
    async fn connect(addr: &str) -> Result<Self> {
        let stream = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connect I2CP {addr}"))?;
        let (r, mut wr) = stream.into_split();
        wr.write_all(&[I2CP_PROTOCOL_BYTE]).await?;
        wr.flush().await?;
        Ok(Self {
            rd: BufReader::new(r),
            wr,
            local: LocalDestination::generate(),
            sid: None,
        })
    }

    fn b32(&self) -> String {
        i2p_client::b32_address(self.local.ident_hash())
    }

    async fn create_session(&mut self, opts: &[(&str, &str)]) -> Result<(u16, u8)> {
        let payload = build_create_session(&self.local, opts);
        send_frame(&mut self.wr, I2cpMessageType::CreateSession, &payload).await?;
        let (ty, body) = read_frame(&mut self.rd, Duration::from_secs(15)).await?;
        if ty != I2cpMessageType::SessionStatus as u8 || body.len() != 3 {
            bail!("unexpected SessionStatus reply: ty={ty} body={body:?}");
        }
        let sid = u16::from_be_bytes([body[0], body[1]]);
        let status = body[2];
        if status == I2cpSessionStatus::Created as u8 {
            self.sid = Some(sid);
        }
        Ok((sid, status))
    }

    /// Wait for a router-pushed RequestVariableLeaseSet and reply with a signed LS2.
    async fn fulfill_lease_set(&mut self, timeout: Duration) -> Result<usize> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("timed out waiting for RequestVariableLeaseSet");
            }
            let (ty, body) = read_frame(&mut self.rd, left).await?;
            if ty == I2cpMessageType::RequestVariableLeaseSet as u8 {
                let (sid, leases) = parse_request_var_leases(&body)?;
                if leases.is_empty() {
                    continue;
                }
                let ls2_msg = build_create_lease_set2(sid, &self.local, &leases)?;
                send_frame(&mut self.wr, I2cpMessageType::CreateLeaseSet2, &ls2_msg).await?;
                return Ok(leases.len());
            }
        }
    }

    /// Perform HostLookup, auto-responding to any interleaved RequestVariableLeaseSet.
    async fn host_lookup(
        &mut self,
        req_id: u32,
        ltype: u8,
        data: &[u8],
        timeout: Duration,
    ) -> Result<(u8, Vec<u8>)> {
        let sid = self.sid.unwrap_or(0);
        let req = build_host_lookup(sid, req_id, 10_000, ltype, data);
        send_frame(&mut self.wr, I2cpMessageType::HostLookup, &req).await?;
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("HostLookup req_id={req_id} timed out");
            }
            let (ty, body) = read_frame(&mut self.rd, left).await?;
            if ty == I2cpMessageType::RequestVariableLeaseSet as u8 {
                if let Ok((rsid, leases)) = parse_request_var_leases(&body) {
                    if !leases.is_empty() {
                        if let Ok(ls2_msg) = build_create_lease_set2(rsid, &self.local, &leases) {
                            let _ = send_frame(
                                &mut self.wr,
                                I2cpMessageType::CreateLeaseSet2,
                                &ls2_msg,
                            )
                            .await;
                        }
                    }
                }
                continue;
            }
            if ty == I2cpMessageType::HostReply as u8 {
                if body.len() < 7 {
                    bail!("HostReply too short: {}", body.len());
                }
                let got_req = u32::from_be_bytes([body[2], body[3], body[4], body[5]]);
                if got_req != req_id {
                    continue;
                }
                return Ok((body[6], body[7..].to_vec()));
            }
        }
    }

    async fn destroy_session(&mut self) -> Result<u8> {
        let Some(sid) = self.sid.take() else {
            return Ok(I2cpSessionStatus::Destroyed as u8);
        };
        send_frame(
            &mut self.wr,
            I2cpMessageType::DestroySession,
            &sid.to_be_bytes(),
        )
        .await?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("DestroySession reply timed out");
            }
            let (ty, body) = read_frame(&mut self.rd, left).await?;
            if ty == I2cpMessageType::SessionStatus as u8 && body.len() == 3 {
                return Ok(body[2]);
            }
        }
    }
}

async fn run_test<F, Fut>(name: &str, f: F, passed: &mut usize, failed: &mut Vec<(String, String)>)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    let t0 = Instant::now();
    match f().await {
        Ok(detail) => {
            *passed += 1;
            println!("[PASS] {name} ({:.2}s) - {detail}", t0.elapsed().as_secs_f64());
        }
        Err(e) => {
            let msg = format!("{e:#}");
            println!("[FAIL] {name} ({:.2}s) - {msg}", t0.elapsed().as_secs_f64());
            failed.push((name.to_string(), msg));
        }
    }
}

async fn test_handshake_getdate_bw_limits(i2cp_addr: String) -> Result<String> {
    // 1. Bad protocol byte must be rejected / closed.
    let mut bad = TcpStream::connect(&i2cp_addr).await?;
    bad.write_all(&[0x00]).await?;
    bad.flush().await?;
    let mut probe = [0u8; 1];
    let bad_res = tokio::time::timeout(Duration::from_secs(3), bad.read(&mut probe)).await;
    match bad_res {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => bail!("expected close on bad protocol byte 0x00, got {n} bytes"),
        Err(_) => bail!("server did not close connection on bad protocol byte 0x00"),
    }

    // 2. Valid handshake + GetDate + GetBandwidthLimits.
    let mut c = I2cpClient::connect(&i2cp_addr).await?;
    send_frame(&mut c.wr, I2cpMessageType::GetDate, &[]).await?;
    let (ty, body) = read_frame(&mut c.rd, Duration::from_secs(5)).await?;
    if ty != I2cpMessageType::SetDate as u8 {
        bail!("expected SetDate (33), got {ty}");
    }
    if body.len() < 9 {
        bail!("SetDate too short: {}", body.len());
    }
    let ts_ms = u64::from_be_bytes(body[0..8].try_into().unwrap());
    let local_ms = now_ms();
    let skew_s = (ts_ms as i128 - local_ms as i128).abs() / 1000;
    if skew_s > 120 {
        bail!("SetDate clock skew too large: {skew_s}s");
    }
    let vlen = body[8] as usize;
    if body.len() != 9 + vlen {
        bail!("SetDate version length mismatch: len={} vlen={vlen}", body.len());
    }
    let ver = std::str::from_utf8(&body[9..])?;
    if ver != I2CP_ROUTER_VERSION {
        bail!("unexpected I2CP version: {ver:?} != {I2CP_ROUTER_VERSION:?}");
    }

    send_frame(&mut c.wr, I2cpMessageType::GetBandwidthLimits, &[]).await?;
    let (ty2, body2) = read_frame(&mut c.rd, Duration::from_secs(5)).await?;
    if ty2 != I2cpMessageType::BandwidthLimits as u8 {
        bail!("expected BandwidthLimits (23), got {ty2}");
    }
    if body2.len() != 64 {
        bail!("expected 64B BandwidthLimits, got {}B", body2.len());
    }
    Ok(format!(
        "bad_byte=closed, SetDate ver={ver} (skew={skew_s}s), BandwidthLimits=64B"
    ))
}

async fn test_session_lifecycle_security_and_console(
    i2cp_addr: String,
    local_console: String,
) -> Result<String> {
    let opts = [("inbound.quantity", "2"), ("outbound.quantity", "2")];

    // 1. Tampered CreateSession signature -> Invalid (3)
    let mut bad_c = I2cpClient::connect(&i2cp_addr).await?;
    let mut bad_payload = build_create_session(&bad_c.local, &opts);
    let last = bad_payload.len() - 1;
    bad_payload[last] ^= 0xFF;
    send_frame(&mut bad_c.wr, I2cpMessageType::CreateSession, &bad_payload).await?;
    let (ty, body) = read_frame(&mut bad_c.rd, Duration::from_secs(10)).await?;
    if ty != I2cpMessageType::SessionStatus as u8
        || body.len() != 3
        || body[2] != I2cpSessionStatus::Invalid as u8
    {
        bail!("tampered CreateSession expected Invalid(3), got ty={ty} body={body:?}");
    }
    drop(bad_c);

    // 2. Valid CreateSession
    let mut c = I2cpClient::connect(&i2cp_addr).await?;
    let b32 = c.b32();
    let (sid, status) = c.create_session(&opts).await?;
    if status != I2cpSessionStatus::Created as u8 || sid == 0 {
        bail!("CreateSession failed: sid={sid} status={status}");
    }

    // 3. Console visibility
    let entry = find_i2cp_bridge_session(&local_console, sid)
        .await?
        .ok_or_else(|| anyhow!("session {sid} not listed in /api/bridges"))?;
    let got_addr = entry["address"].as_str().unwrap_or("");
    if !got_addr.eq_ignore_ascii_case(&b32) {
        bail!("console address mismatch: got {got_addr}, expected {b32}");
    }

    // 4. Second CreateSession on same socket -> Refused (4) echoing sid
    let other = LocalDestination::generate();
    let p2 = build_create_session(&other, &opts);
    send_frame(&mut c.wr, I2cpMessageType::CreateSession, &p2).await?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (ty, body) = read_frame(&mut c.rd, deadline - Instant::now()).await?;
        if ty == I2cpMessageType::RequestVariableLeaseSet as u8 {
            continue;
        }
        if ty != I2cpMessageType::SessionStatus as u8
            || body != [((sid >> 8) as u8), (sid as u8), I2cpSessionStatus::Refused as u8]
        {
            bail!("second CreateSession expected Refused({sid}), got ty={ty} body={body:?}");
        }
        break;
    }

    // 5. Duplicate destination on a second connection -> Invalid (3)
    let mut dup_c = I2cpClient::connect(&i2cp_addr).await?;
    let dup_payload = build_create_session(&c.local, &opts);
    send_frame(&mut dup_c.wr, I2cpMessageType::CreateSession, &dup_payload).await?;
    let (ty, body) = read_frame(&mut dup_c.rd, Duration::from_secs(10)).await?;
    if ty != I2cpMessageType::SessionStatus as u8
        || body.len() != 3
        || body[2] != I2cpSessionStatus::Invalid as u8
    {
        bail!("duplicate dest expected Invalid(3), got ty={ty} body={body:?}");
    }
    drop(dup_c);

    // 6. Tampered ReconfigureSession -> Invalid (3)
    let mut bad_rec = build_reconfigure_session(sid, &c.local, &[("inbound.quantity", "3")]);
    let rlast = bad_rec.len() - 1;
    bad_rec[rlast] ^= 0x55;
    send_frame(&mut c.wr, I2cpMessageType::ReconfigureSession, &bad_rec).await?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (ty, body) = read_frame(&mut c.rd, deadline - Instant::now()).await?;
        if ty == I2cpMessageType::RequestVariableLeaseSet as u8 {
            continue;
        }
        if ty != I2cpMessageType::SessionStatus as u8
            || body.get(2) != Some(&(I2cpSessionStatus::Invalid as u8))
        {
            bail!("tampered ReconfigureSession expected Invalid(3), got ty={ty} body={body:?}");
        }
        break;
    }

    // 7. Valid ReconfigureSession -> Updated (2)
    let ok_rec = build_reconfigure_session(sid, &c.local, &[("inbound.quantity", "3")]);
    send_frame(&mut c.wr, I2cpMessageType::ReconfigureSession, &ok_rec).await?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (ty, body) = read_frame(&mut c.rd, deadline - Instant::now()).await?;
        if ty == I2cpMessageType::RequestVariableLeaseSet as u8 {
            continue;
        }
        if ty != I2cpMessageType::SessionStatus as u8
            || body.get(2) != Some(&(I2cpSessionStatus::Updated as u8))
        {
            bail!("valid ReconfigureSession expected Updated(2), got ty={ty} body={body:?}");
        }
        break;
    }

    // 8. DestroySession -> Destroyed (0) and removed from /api/bridges
    let ds = c.destroy_session().await?;
    if ds != I2cpSessionStatus::Destroyed as u8 {
        bail!("DestroySession expected Destroyed(0), got {ds}");
    }
    drop(c);

    let cleanup_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if find_i2cp_bridge_session(&local_console, sid).await?.is_none() {
            break;
        }
        if Instant::now() >= cleanup_deadline {
            bail!("session {sid} still listed in /api/bridges after DestroySession");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(format!(
        "sid={sid}, bad_sig=Invalid, console=ok, repeat=Refused, dup=Invalid, reconf=ok, destroy=ok"
    ))
}

async fn test_request_variable_leaseset_and_create_ls2(
    i2cp_addr: String,
    local_console: String,
) -> Result<String> {
    let mut c = I2cpClient::connect(&i2cp_addr).await?;
    let b32 = c.b32();
    let (sid, status) = c
        .create_session(&[("inbound.quantity", "2"), ("outbound.quantity", "2")])
        .await?;
    if status != I2cpSessionStatus::Created as u8 {
        bail!("CreateSession failed: status={status}");
    }

    let num_leases = c.fulfill_lease_set(Duration::from_secs(45)).await?;

    // Wait for console to show has_lease_set == true and published == true
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut has_ls = false;
    let mut published = false;
    while Instant::now() < deadline {
        if let Some(entry) = find_i2cp_bridge_session(&local_console, sid).await? {
            has_ls = entry["has_lease_set"].as_bool().unwrap_or(false);
        }
        if let Some(d) = find_dest_on_console(&local_console, &b32).await? {
            published = d["published"].as_bool().unwrap_or(false);
        }
        if has_ls && published {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if !has_ls || !published {
        bail!("LS2 not live: has_lease_set={has_ls} published={published}");
    }

    // Client-initiated RequestVariableLeaseSet poll -> router answers with CreateLeaseSet2
    send_frame(&mut c.wr, I2cpMessageType::RequestVariableLeaseSet, &[]).await?;
    let poll_deadline = Instant::now() + Duration::from_secs(15);
    let ls2_len;
    loop {
        let left = poll_deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("timed out waiting for CreateLeaseSet2 reply to poll");
        }
        let (ty, body) = read_frame(&mut c.rd, left).await?;
        if ty == I2cpMessageType::CreateLeaseSet2 as u8 {
            let parsed = LeaseSet2::parse(&body)
                .map_err(|e| anyhow!("returned LS2 failed to parse: {e}"))?;
            if parsed.destination.ident_hash() != c.local.ident_hash() {
                bail!("returned LS2 destination mismatch");
            }
            ls2_len = body.len();
            break;
        }
    }

    let _ = c.destroy_session().await;
    Ok(format!(
        "leases={num_leases}, has_lease_set=true, published=true, poll_ls2={ls2_len}B"
    ))
}

async fn test_host_lookup_and_proposal_167(
    i2cp_addr: String,
    local_primary_b32: String,
    remote_primary_b32: Option<String>,
) -> Result<String> {
    let mut c = I2cpClient::connect(&i2cp_addr).await?;
    let (_, status) = c
        .create_session(&[("inbound.quantity", "2"), ("outbound.quantity", "2")])
        .await?;
    if status != I2cpSessionStatus::Created as u8 {
        bail!("CreateSession failed: status={status}");
    }
    let _ = c.fulfill_lease_set(Duration::from_secs(45)).await?;

    let local_hash = b32_to_hash(&local_primary_b32)?;

    // DestLookup (34) -> DestReply (35) (32B reply expected)
    send_frame(&mut c.wr, I2cpMessageType::DestLookup, &local_hash).await?;
    let dest_reply = loop {
        let (ty, body) = read_frame(&mut c.rd, Duration::from_secs(10)).await?;
        if ty == I2cpMessageType::DestReply as u8 {
            break body;
        }
    };
    if dest_reply.len() < 32 {
        bail!("DestReply too short: {}", dest_reply.len());
    }

    // Nonexistent HostLookup type 1 -> FAILURE (1)
    let (res_neg, _) = c
        .host_lookup(
            1,
            I2CP_HOST_LOOKUP_HOST,
            &encode_i2p_string("nonexistent-i2cp-xyz.i2p"),
            Duration::from_secs(15),
        )
        .await?;
    if res_neg != I2CP_HOST_REPLY_FAILURE {
        bail!("nonexistent host expected FAILURE(1), got {res_neg}");
    }

    // Unsupported lookup type 99 -> LOOKUP_TYPE_UNSUPPORTED (7)
    let (res_unsup, _) = c
        .host_lookup(2, 99, &local_hash, Duration::from_secs(10))
        .await?;
    if res_unsup != I2CP_HOST_REPLY_LOOKUP_TYPE_UNSUPPORTED {
        bail!("type 99 expected UNSUPPORTED(7), got {res_unsup}");
    }

    // Helper for retryable lookup (allows async NetDB fetch)
    let mut resolve_with_retry = async |req_base: u32, ltype: u8, data: &[u8], label: &str| -> Result<(IdentityEx, usize)> {
        let mut last = 0u8;
        for attempt in 0..8 {
            let (res, body) = c
                .host_lookup(req_base + attempt, ltype, data, Duration::from_secs(15))
                .await?;
            last = res;
            if res == I2CP_HOST_REPLY_SUCCESS {
                let id = IdentityEx::from_bytes(&body)
                    .ok_or_else(|| anyhow!("{label}: invalid IdentityEx in HostReply"))?;
                return Ok((id, body.len()));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        bail!("{label}: failed after retries, last result={last}");
    };

    // Local primary: types 0, 1, 2, 3, 4
    let (lid0, _) = resolve_with_retry(10, I2CP_HOST_LOOKUP_HASH, &local_hash, "local HASH(0)").await?;
    if lid0.ident_hash() != &local_hash {
        bail!("local HASH(0) hash mismatch");
    }
    let (lid1, _) = resolve_with_retry(
        20,
        I2CP_HOST_LOOKUP_HOST,
        &encode_i2p_string(&local_primary_b32),
        "local HOST(1)",
    )
    .await?;
    if lid1.ident_hash() != &local_hash {
        bail!("local HOST(1) hash mismatch");
    }
    let (_, len2) = resolve_with_retry(30, I2CP_HOST_LOOKUP_HASH_OPT, &local_hash, "local HASH_OPT(2)").await?;
    if len2 <= lid0.full_len() {
        bail!("local HASH_OPT(2) missing trailing options mapping");
    }
    let (_, len3) = resolve_with_retry(
        40,
        I2CP_HOST_LOOKUP_HOST_OPT,
        &encode_i2p_string(&local_primary_b32),
        "local HOST_OPT(3)",
    )
    .await?;
    if len3 <= lid0.full_len() {
        bail!("local HOST_OPT(3) missing trailing options mapping");
    }
    let (_, len4) = resolve_with_retry(
        50,
        I2CP_HOST_LOOKUP_DEST_OPT,
        &lid0.to_bytes(),
        "local DEST_OPT(4)",
    )
    .await?;
    if len4 <= lid0.full_len() {
        bail!("local DEST_OPT(4) missing trailing options mapping");
    }

    // Remote primary (8888): types 0, 1, 2, 3, 4
    let mut remote_note = "remote skipped".to_string();
    if let Some(rem_b32) = remote_primary_b32 {
        let rhash = b32_to_hash(&rem_b32)?;
        let (rid0, _) = resolve_with_retry(110, I2CP_HOST_LOOKUP_HASH, &rhash, "remote HASH(0)").await?;
        if rid0.ident_hash() != &rhash {
            bail!("remote HASH(0) hash mismatch");
        }
        let (rid1, _) = resolve_with_retry(
            120,
            I2CP_HOST_LOOKUP_HOST,
            &encode_i2p_string(&rem_b32),
            "remote HOST(1)",
        )
        .await?;
        if rid1.ident_hash() != &rhash {
            bail!("remote HOST(1) hash mismatch");
        }
        let (_, rlen2) = resolve_with_retry(130, I2CP_HOST_LOOKUP_HASH_OPT, &rhash, "remote HASH_OPT(2)").await?;
        let (_, rlen3) = resolve_with_retry(
            140,
            I2CP_HOST_LOOKUP_HOST_OPT,
            &encode_i2p_string(&rem_b32),
            "remote HOST_OPT(3)",
        )
        .await?;
        let (_, rlen4) = resolve_with_retry(
            150,
            I2CP_HOST_LOOKUP_DEST_OPT,
            &rid0.to_bytes(),
            "remote DEST_OPT(4)",
        )
        .await?;
        remote_note = format!(
            "remote(0/1/2/3/4)=ok (opts lens {rlen2}/{rlen3}/{rlen4})"
        );
    }

    let _ = c.destroy_session().await;
    Ok(format!(
        "DestLookup={}B, neg=1, unsup=7, local(0/1/2/3/4)=ok, {remote_note}",
        dest_reply.len()
    ))
}

async fn wait_for_send_status_and_payload(
    sender: &mut I2cpClient,
    receiver: &mut I2cpClient,
    expected_nonce: Option<u32>,
    expected_payload: &[u8],
    timeout: Duration,
) -> Result<(bool, bool)> {
    let deadline = Instant::now() + timeout;
    let mut got_accepted = false;
    let mut got_guaranteed = false;
    let mut got_payload = false;

    while Instant::now() < deadline {
        if (expected_nonce.is_none() || (got_accepted && got_guaranteed)) && got_payload {
            return Ok((got_accepted, got_guaranteed));
        }
        let step = Duration::from_millis(250);
        tokio::select! {
            res = read_frame(&mut sender.rd, step) => {
                if let Ok((ty, body)) = res {
                    if ty == I2cpMessageType::RequestVariableLeaseSet as u8 {
                        if let Ok((rsid, leases)) = parse_request_var_leases(&body) {
                            if !leases.is_empty() {
                                if let Ok(ls2) = build_create_lease_set2(rsid, &sender.local, &leases) {
                                    let _ = send_frame(&mut sender.wr, I2cpMessageType::CreateLeaseSet2, &ls2).await;
                                }
                            }
                        }
                    } else if ty == I2cpMessageType::MessageStatus as u8 && body.len() >= 15 {
                        let st = body[6];
                        let nonce = u32::from_be_bytes(body[11..15].try_into().unwrap());
                        if expected_nonce.is_none() && nonce == 0 {
                            bail!("received unexpected MessageStatus for nonce=0: status={st}");
                        }
                        if expected_nonce == Some(nonce) {
                            if st == STATUS_ACCEPTED {
                                got_accepted = true;
                            } else if st == STATUS_GUARANTEED_SUCCESS {
                                got_guaranteed = true;
                            } else {
                                bail!("unexpected MessageStatus code={st} for nonce={nonce}");
                            }
                        }
                    }
                }
            }
            res = read_frame(&mut receiver.rd, step) => {
                if let Ok((ty, body)) = res {
                    if ty == I2cpMessageType::RequestVariableLeaseSet as u8 {
                        if let Ok((rsid, leases)) = parse_request_var_leases(&body) {
                            if !leases.is_empty() {
                                if let Ok(ls2) = build_create_lease_set2(rsid, &receiver.local, &leases) {
                                    let _ = send_frame(&mut receiver.wr, I2cpMessageType::CreateLeaseSet2, &ls2).await;
                                }
                            }
                        }
                    } else if ty == I2cpMessageType::MessagePayload as u8 && body.len() >= 10 {
                        let plen = u32::from_be_bytes(body[6..10].try_into().unwrap()) as usize;
                        if body.len() < 10 + plen {
                            bail!("MessagePayload truncated: got {}, expected {}", body.len(), 10 + plen);
                        }
                        let data = &body[10..10 + plen];
                        if data == expected_payload {
                            got_payload = true;
                        } else {
                            bail!("MessagePayload mismatch: got {}B, expected {}B", data.len(), expected_payload.len());
                        }
                    }
                }
            }
        }
    }
    if expected_nonce.is_none() && got_payload {
        return Ok((false, false));
    }
    bail!(
        "roundtrip timeout: accepted={got_accepted} guaranteed={got_guaranteed} payload={got_payload}"
    )
}

async fn test_send_message_and_payload_roundtrip_e2e(
    i2cp_addr: String,
    local_console: String,
) -> Result<String> {
    let opts = [("inbound.quantity", "2"), ("outbound.quantity", "2")];
    let mut a = I2cpClient::connect(&i2cp_addr).await?;
    let mut b = I2cpClient::connect(&i2cp_addr).await?;
    let (sid_a, st_a) = a.create_session(&opts).await?;
    let (sid_b, st_b) = b.create_session(&opts).await?;
    if st_a != I2cpSessionStatus::Created as u8 || st_b != I2cpSessionStatus::Created as u8 {
        bail!("CreateSession failed: A={st_a} B={st_b}");
    }
    a.fulfill_lease_set(Duration::from_secs(45)).await?;
    b.fulfill_lease_set(Duration::from_secs(45)).await?;

    let b32_a = a.b32();
    let b32_b = b.b32();
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let da = find_dest_on_console(&local_console, &b32_a).await?;
        let db = find_dest_on_console(&local_console, &b32_b).await?;
        let pub_a = da.as_ref().and_then(|d| d["published"].as_bool()).unwrap_or(false);
        let pub_b = db.as_ref().and_then(|d| d["published"].as_bool()).unwrap_or(false);
        if pub_a && pub_b {
            break;
        }
        if Instant::now() >= deadline {
            bail!("LS2 not published in time: pub_a={pub_a} pub_b={pub_b}");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // 1. A -> B via SendMessage (type 5), 2048B, nonce=1001
    let p1 = deterministic_bytes(0x41, 2048);
    let m1 = build_send_message(sid_a, &b.local.identity, &p1, 1001);
    send_frame(&mut a.wr, I2cpMessageType::SendMessage, &m1).await?;
    wait_for_send_status_and_payload(&mut a, &mut b, Some(1001), &p1, Duration::from_secs(45)).await?;

    // 2. B -> A via SendMessageExpires (type 36) with SWITCH_OUTBOUND_TUNNEL (0x8000), 4096B, nonce=2002
    let p2 = deterministic_bytes(0x9C, 4096);
    let m2 = build_send_message_expires(
        sid_b,
        &a.local.identity,
        &p2,
        2002,
        I2CP_FLAG_SWITCH_OUTBOUND_TUNNEL,
        now_ms() + 30_000,
    );
    send_frame(&mut b.wr, I2cpMessageType::SendMessageExpires, &m2).await?;
    wait_for_send_status_and_payload(&mut b, &mut a, Some(2002), &p2, Duration::from_secs(45)).await?;

    // 3. A -> B via SendMessage with nonce=0 (no MessageStatus expected)
    let p3 = deterministic_bytes(0x2F, 512);
    let m3 = build_send_message(sid_a, &b.local.identity, &p3, 0);
    send_frame(&mut a.wr, I2cpMessageType::SendMessage, &m3).await?;
    wait_for_send_status_and_payload(&mut a, &mut b, None, &p3, Duration::from_secs(30)).await?;

    let _ = a.destroy_session().await;
    let _ = b.destroy_session().await;
    Ok("A->B 2KiB (status 1+4), B->A 4KiB SendMessageExpires+flag (status 1+4), nonce=0 silent ok".into())
}

async fn test_send_message_to_remote_instance(
    i2cp_addr: String,
    remote_primary_b32: String,
) -> Result<String> {
    let mut a = I2cpClient::connect(&i2cp_addr).await?;
    let (sid_a, st_a) = a
        .create_session(&[("inbound.quantity", "2"), ("outbound.quantity", "2")])
        .await?;
    if st_a != I2cpSessionStatus::Created as u8 {
        bail!("CreateSession failed: {st_a}");
    }
    a.fulfill_lease_set(Duration::from_secs(45)).await?;

    let mut remote_id = None;
    for attempt in 0..8 {
        let (res, body) = a
            .host_lookup(
                200 + attempt,
                I2CP_HOST_LOOKUP_HOST,
                &encode_i2p_string(&remote_primary_b32),
                Duration::from_secs(15),
            )
            .await?;
        if res == I2CP_HOST_REPLY_SUCCESS {
            remote_id = IdentityEx::from_bytes(&body);
            if remote_id.is_some() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let remote_id = remote_id.ok_or_else(|| anyhow!("could not resolve remote primary {remote_primary_b32}"))?;

    let payload = b"i2cp-remote-e2e-probe".to_vec();
    let msg = build_send_message_expires(sid_a, &remote_id, &payload, 3003, 0, now_ms() + 30_000);
    let t0 = Instant::now();
    send_frame(&mut a.wr, I2cpMessageType::SendMessageExpires, &msg).await?;

    let mut accepted = false;
    let mut guaranteed = false;
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline && !(accepted && guaranteed) {
        let left = deadline.saturating_duration_since(Instant::now());
        let (ty, body) = read_frame(&mut a.rd, left).await?;
        if ty == I2cpMessageType::RequestVariableLeaseSet as u8 {
            if let Ok((rsid, leases)) = parse_request_var_leases(&body) {
                if !leases.is_empty() {
                    if let Ok(ls2) = build_create_lease_set2(rsid, &a.local, &leases) {
                        let _ = send_frame(&mut a.wr, I2cpMessageType::CreateLeaseSet2, &ls2).await;
                    }
                }
            }
            continue;
        }
        if ty == I2cpMessageType::MessageStatus as u8 && body.len() >= 15 {
            let st = body[6];
            let nonce = u32::from_be_bytes(body[11..15].try_into().unwrap());
            if nonce == 3003 {
                if st == STATUS_ACCEPTED {
                    accepted = true;
                } else if st == STATUS_GUARANTEED_SUCCESS {
                    guaranteed = true;
                } else {
                    bail!("remote send returned failure MessageStatus={st}");
                }
            }
        }
    }
    let dt = t0.elapsed().as_secs_f64();
    let _ = a.destroy_session().await;
    if !(accepted && guaranteed) {
        bail!("remote send incomplete: accepted={accepted} guaranteed={guaranteed}");
    }
    Ok(format!(
        "sent to remote {}... in {dt:.2}s (status 1+4)",
        &remote_primary_b32[..12]
    ))
}

#[tokio::main]
async fn main() -> Result<()> {
    let i2cp_addr = std::env::var("I2CP_ADDR").unwrap_or_else(|_| "127.0.0.1:7654".into());
    let local_console = std::env::var("LOCAL_CONSOLE").unwrap_or_else(|_| "127.0.0.1:7650".into());
    let remote_console = std::env::var("REMOTE_CONSOLE").unwrap_or_else(|_| "127.0.0.1:8888".into());

    let local_primary_b32 = find_primary_b32(&local_console).await?;
    let remote_primary_b32 = find_primary_b32(&remote_console).await.ok();

    println!("I2CP addr     : {i2cp_addr}");
    println!("Local primary : {local_primary_b32}");
    println!(
        "Remote primary: {}",
        remote_primary_b32.as_deref().unwrap_or("<unreachable>")
    );
    println!();

    let mut passed = 0usize;
    let mut failed: Vec<(String, String)> = Vec::new();

    run_test(
        "i2cp/handshake_getdate_bw_limits",
        || test_handshake_getdate_bw_limits(i2cp_addr.clone()),
        &mut passed,
        &mut failed,
    )
    .await;

    run_test(
        "i2cp/session_lifecycle_security_and_console",
        || test_session_lifecycle_security_and_console(i2cp_addr.clone(), local_console.clone()),
        &mut passed,
        &mut failed,
    )
    .await;

    run_test(
        "i2cp/request_variable_leaseset_and_create_ls2",
        || test_request_variable_leaseset_and_create_ls2(i2cp_addr.clone(), local_console.clone()),
        &mut passed,
        &mut failed,
    )
    .await;

    run_test(
        "i2cp/host_lookup_and_proposal_167",
        || {
            test_host_lookup_and_proposal_167(
                i2cp_addr.clone(),
                local_primary_b32.clone(),
                remote_primary_b32.clone(),
            )
        },
        &mut passed,
        &mut failed,
    )
    .await;

    run_test(
        "i2cp/send_message_and_payload_roundtrip_e2e",
        || test_send_message_and_payload_roundtrip_e2e(i2cp_addr.clone(), local_console.clone()),
        &mut passed,
        &mut failed,
    )
    .await;

    if let Some(rem) = remote_primary_b32 {
        run_test(
            "i2cp/send_message_to_remote_instance",
            || test_send_message_to_remote_instance(i2cp_addr.clone(), rem),
            &mut passed,
            &mut failed,
        )
        .await;
    } else {
        println!("[SKIP] i2cp/send_message_to_remote_instance - remote console unreachable");
    }

    println!("\n=== SUMMARY: {passed} PASS, {} FAIL ===", failed.len());
    if !failed.is_empty() {
        for (n, e) in &failed {
            println!("  FAIL {n}: {e}");
        }
        std::process::exit(1);
    }
    Ok(())
}
