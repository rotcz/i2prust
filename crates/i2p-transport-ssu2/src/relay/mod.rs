//! Introducer (Relay) orchestration: pure, deterministic helpers built over
//! the relay blocks from `wire` and the decoded events from `data_phase`.
//!
//! These helpers hold the rules of the four-message introduction without
//! sockets or randomness, so the transport layer, or a test, drives the
//! whole conversation in order:
//!
//! ```text
//! Alice --RelayRequest--> Bob --RelayIntro--> Charlie
//! Alice <--RelayResponse-- Bob <--RelayResponse-- Charlie
//! ```
//!
//! The signatures fall into two families:
//! * Alice signs `"RelayRequestData" || bhash(Bob) || chash(Charlie) ||
//!   nonce..endpoint`, and Charlie re-verifies the signature over the intro
//!   data.
//! * Charlie signs `"RelayAgreementOK" || bhash(Bob) || nonce..endpoint` for
//!   the Accept and Charlie codes, whereas Bob signs the same coverage with
//!   his own hash as `bhash` for the BobRelayTagNotFound rejection; in either
//!   case Alice verifies the signature against Bob's hash.

use crate::data_phase::{RelayIntroEvent, RelayRequestEvent, RelayResponseEvent};
use crate::wire::{
    parse_address_data, relay_intro_block, relay_request_signed_data, relay_response_signed_data,
    RELAY_RESPONSE_ACCEPT, RELAY_RESPONSE_CHARLIE_ALICE_IS_UNKNOWN,
    RELAY_RESPONSE_CHARLIE_SIGNATURE_FAILURE, RELAY_RESPONSE_CHARLIE_UNSUPPORTED_ADDRESS,
};
use i2p_crypto::sign::verify_bytes_raw;
use std::collections::HashMap;
use std::net::SocketAddr;

/// The connIDs Alice uses for her *direct* session to Charlie after a
/// successful introduction: `source = htobe64((nonce << 32) | nonce)` and
/// `dest = ~source`. On little-endian hosts `htobe64` is a byte swap, so the
/// numeric connID equals `X.to_be()`, which reproduces the conventional wire
/// bytes exactly, since header connIDs are written as raw host words.
pub fn relay_conn_ids(nonce: u32) -> (u64, u64) {
    let x = u64::from(nonce) << 32 | u64::from(nonce);
    let source = x.to_be();
    (source, !source)
}

/// The raw RelayRequest data without the leading flag byte, as the intro
/// block carries a copy of `buf + 1, len - 1`:
/// `[nonce][tag][ts][ver][asz][endpoint][sig]`.
pub fn relay_request_data(req: &RelayRequestEvent) -> Vec<u8> {
    let mut d = Vec::with_capacity(14 + req.endpoint.len() + req.signature.len());
    d.extend_from_slice(&req.nonce.to_be_bytes());
    d.extend_from_slice(&req.relay_tag.to_be_bytes());
    d.extend_from_slice(&req.ts_secs.to_be_bytes());
    d.push(req.ver);
    d.push(req.endpoint.len() as u8);
    d.extend_from_slice(&req.endpoint);
    d.extend_from_slice(&req.signature);
    d
}

/// The RelayIntro block Bob forwards to Charlie on Alice's behalf, carrying
/// Alice's ident hash followed by the RelayRequest data.
pub fn bob_intro_block(alice_hash: &[u8; 32], req: &RelayRequestEvent) -> Vec<u8> {
    relay_intro_block(alice_hash, &relay_request_data(req))
}

/// The RelayResponse block Bob forwards to Alice exactly as Charlie sent it;
/// because every field is preserved, rebuilding the block reproduces
/// Charlie's bytes without the slightest alteration.
pub fn bob_response_block(resp: &RelayResponseEvent) -> Vec<u8> {
    crate::wire::relay_response_block(
        resp.code,
        resp.nonce,
        resp.ts_secs,
        resp.ver,
        &resp.endpoint,
        &resp.signature,
        resp.token,
    )
}

/// Verifies Alice's signature over the RelayRequest relayed inside a
/// RelayIntro, whose coverage is prologue || bhash(Bob) || chash(Charlie) ||
/// nonce..endpoint, signed with Alice's raw 32-byte Ed25519 public key.
pub fn verify_relay_request_signature(
    alice_vk: &[u8; 32],
    bob_hash: &[u8; 32],
    charlie_hash: &[u8; 32],
    intro: &RelayIntroEvent,
) -> bool {
    // The intro data runs as [nonce][tag][ts][ver][asz][endpoint][sig], with four bytes each for nonce, tag, and timestamp.
    if intro.data.len() < 15 {
        return false;
    }
    let asz = intro.data[13] as usize;
    let sig_at = 14 + asz;
    if intro.data.len() < sig_at + 64 {
        return false;
    }
    let nonce = u32::from_be_bytes(intro.data[0..4].try_into().unwrap());
    let relay_tag = u32::from_be_bytes(intro.data[4..8].try_into().unwrap());
    let ts_secs = u32::from_be_bytes(intro.data[8..12].try_into().unwrap());
    let ver = intro.data[12];
    let signed = relay_request_signed_data(
        bob_hash,
        charlie_hash,
        nonce,
        relay_tag,
        ts_secs,
        ver,
        &intro.data[14..sig_at],
    );
    verify_bytes_raw(alice_vk, &signed, &intro.data[sig_at..])
}

/// Charlie's decision on a RelayIntro, together with the response code it
/// selects; `alice_vk` is `None` when Alice's router is unknown.
#[derive(Debug, PartialEq, Eq)]
pub enum CharlieIntroOutcome {
    /// The signature and endpoint are valid, and Alice is reachable at `endpoint`.
    Accept { endpoint: SocketAddr },
    /// One of the relay response failure codes defined by the protocol.
    Reject(u8),
}

pub fn charlie_intro_outcome(
    intro: &RelayIntroEvent,
    bob_hash: &[u8; 32],
    charlie_hash: &[u8; 32],
    alice_vk: Option<&[u8; 32]>,
    addr_supported: bool,
) -> CharlieIntroOutcome {
    charlie_intro_outcome_with_policy(
        intro,
        bob_hash,
        charlie_hash,
        alice_vk,
        addr_supported,
        true,
    )
}

/// Like [`charlie_intro_outcome`], with an explicit `check_reserved` toggle for
/// loopback-only transport integration tests. Production callers must use
/// [`charlie_intro_outcome`] (`check_reserved = true`).
pub fn charlie_intro_outcome_with_policy(
    intro: &RelayIntroEvent,
    bob_hash: &[u8; 32],
    charlie_hash: &[u8; 32],
    alice_vk: Option<&[u8; 32]>,
    addr_supported: bool,
    check_reserved: bool,
) -> CharlieIntroOutcome {
    let Some(vk) = alice_vk else {
        return CharlieIntroOutcome::Reject(RELAY_RESPONSE_CHARLIE_ALICE_IS_UNKNOWN);
    };
    if !verify_relay_request_signature(vk, bob_hash, charlie_hash, intro) {
        return CharlieIntroOutcome::Reject(RELAY_RESPONSE_CHARLIE_SIGNATURE_FAILURE);
    }
    let asz = intro.data[13] as usize;
    let endpoint = match parse_address_data(&intro.data[14..14 + asz])
        .map(i2p_core::net::canonical_sockaddr)
    {
        Some(ep) if !ep.ip().is_unspecified() && ep.port() != 0 => ep,
        _ => return CharlieIntroOutcome::Reject(RELAY_RESPONSE_CHARLIE_UNSUPPORTED_ADDRESS),
    };
    if !addr_supported || (check_reserved && i2p_core::net::is_reserved_range(&endpoint)) {
        return CharlieIntroOutcome::Reject(RELAY_RESPONSE_CHARLIE_UNSUPPORTED_ADDRESS);
    }
    CharlieIntroOutcome::Accept { endpoint }
}

/// Verifies a RelayResponse signature as Alice sees it, over the coverage
/// `"RelayAgreementOK" || bhash || nonce..endpoint`. The `bhash` value is
/// always Bob's ident hash in Alice's view: for an Accept it is embedded by
/// Charlie, whose peer is Bob, while for a rejection signed by Bob it is
/// Bob's own hash.
pub fn verify_relay_response_signature(
    vk: &[u8; 32],
    bob_hash: &[u8; 32],
    resp: &RelayResponseEvent,
) -> bool {
    let signed =
        relay_response_signed_data(bob_hash, resp.nonce, resp.ts_secs, resp.ver, &resp.endpoint);
    verify_bytes_raw(vk, &signed, &resp.signature)
}

/// Alice's processing of a RelayResponse for her pending introduction: on
/// Accept it yields Charlie's endpoint and the outgoing token she will
/// present on her direct session.
#[derive(Debug)]
pub enum AliceRelayOutcome {
    /// The introduction was accepted, so Alice connects to `endpoint` with `token`.
    Accepted { endpoint: SocketAddr, token: u64 },
    /// Bob or Charlie rejected the request with a protocol relay response code.
    Rejected(u8),
    /// The response claims acceptance, yet its signature or endpoint is malformed.
    Invalid,
}

pub fn alice_relay_outcome(
    resp: &RelayResponseEvent,
    bob_hash: &[u8; 32],
    charlie_vk: &[u8; 32],
) -> AliceRelayOutcome {
    alice_relay_outcome_with_policy(resp, bob_hash, charlie_vk, true)
}

/// Like [`alice_relay_outcome`], with an explicit `check_reserved` toggle for
/// loopback-only transport integration tests. Production callers must use
/// [`alice_relay_outcome`] (`check_reserved = true`).
pub fn alice_relay_outcome_with_policy(
    resp: &RelayResponseEvent,
    bob_hash: &[u8; 32],
    charlie_vk: &[u8; 32],
    check_reserved: bool,
) -> AliceRelayOutcome {
    if resp.code != RELAY_RESPONSE_ACCEPT {
        return AliceRelayOutcome::Rejected(resp.code);
    }
    let Some(token) = resp.token else {
        return AliceRelayOutcome::Invalid;
    };
    if !verify_relay_response_signature(charlie_vk, bob_hash, resp) {
        return AliceRelayOutcome::Invalid;
    }
    match parse_address_data(&resp.endpoint).map(i2p_core::net::canonical_sockaddr) {
        Some(endpoint)
            if endpoint.port() != 0
                && !endpoint.ip().is_unspecified()
                && (!check_reserved || !i2p_core::net::is_reserved_range(&endpoint)) =>
        {
            AliceRelayOutcome::Accepted { endpoint, token }
        }
        _ => AliceRelayOutcome::Invalid,
    }
}

/// The relay tag to session mapping that a Bob-side server keeps, adding an
/// entry when it issues a tag, finding it when a RelayResponse must be
/// forwarded, and removing it once the tag is spent.
///
/// The `session_key` is the routing key of the session with the introducee,
/// Charlie, which the transport uses to forward RelayIntro and
/// RelayResponse.
#[derive(Default)]
pub struct RelayRegistry {
    tags: HashMap<u32, u64>,
}

impl RelayRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `session_key` under an introducer relay tag.
    pub fn add(&mut self, tag: u32, session_key: u64) {
        self.tags.insert(tag, session_key);
    }

    /// Looks up the session for a relay tag, consuming the tag in the act: the
    /// session is keyed by its *current* tag, and a tag that has expired must be
    /// refreshed before it can be used again.
    pub fn take(&mut self, tag: u32) -> Option<u64> {
        self.tags.remove(&tag)
    }

    /// Looks up the session for a relay tag without consuming the tag.
    pub fn get(&self, tag: u32) -> Option<u64> {
        self.tags.get(&tag).copied()
    }

    pub fn remove(&mut self, tag: u32) -> Option<u64> {
        self.tags.remove(&tag)
    }
}

#[cfg(test)]
mod tests;
