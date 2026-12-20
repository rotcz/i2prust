use super::*;
use i2p_core::destination::LocalDestination;

/// The wire convention fixes the `SendMessage` layout as
/// `[sessionID:2][identity][payloadLen:4][payload][nonce:4]`, a shape the parser must
/// honour down to its last field.
#[test]
fn parse_send_message_roundtrip() {
    let local = LocalDestination::generate();
    let ident = local.to_bytes();
    let data = b"i2cp ping".to_vec();
    let mut buf = Vec::new();
    buf.extend_from_slice(&7u16.to_be_bytes());
    buf.extend_from_slice(&ident);
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(&data);
    buf.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes());

    let (sid, hash, payload, nonce) = parse_i2cp_send_message(&buf).expect("parses");
    assert_eq!(sid, 7);
    assert_eq!(hash, *local.ident_hash());
    assert_eq!(payload, data);
    assert_eq!(nonce, 0xDEAD_BEEF);

    // A buffer truncated at any point is rejected rather than read past its end.
    assert!(parse_i2cp_send_message(&buf[..10]).is_none());
    assert!(parse_i2cp_send_message(&[]).is_none());
}

/// The standard I2CP session `Mapping`, as the wire format defines it, is
/// `[u16 total][<u8 klen>key=<u8 vlen>val;]*`. An older parser assumed
/// `[u16 klen][key][u16 vlen][val]` instead, so a real client's options came out
/// empty and `i2cp.dontPublishLeaseSet` was quietly lost.
#[test]
fn the_mapping_parser_reads_java_properties() {
    // The reference vector is read byte for byte: a single option fills 0x20 (32) entry
    // bytes, the sum of 1 + 24 + 1 + 1 + 4 + 1.
    let mapping = b"\x00\x20\x18i2cp.dontPublishLeaseSet=\x04true;";
    let options = parse_i2cp_mapping(mapping).expect("the reference vector parses");
    assert_eq!(options.len(), 1);
    assert_eq!(
        options.get("i2cp.dontPublishLeaseSet").map(String::as_str),
        Some("true")
    );

    // Two options follow in the order in which they sit on the wire.
    let two = b"\x00\x33\x18i2cp.dontPublishLeaseSet=\x04true;\x0einbound.length=\x013;";
    let options = parse_i2cp_mapping(two).expect("two options parse");
    assert_eq!(options.get("inbound.length").map(String::as_str), Some("3"));
    assert_eq!(
        options.get("i2cp.dontPublishLeaseSet").map(String::as_str),
        Some("true")
    );

    // An empty mapping is legal, for a client may bring no options at all.
    assert!(parse_i2cp_mapping(b"\x00\x00")
        .expect("empty mapping")
        .is_empty());

    // Malformed entries are rejected as a whole: a total cut short, a key without its
    // `=` and a value without its closing `;` all cause the parse to fail.
    assert!(parse_i2cp_mapping(b"\x00\x20\x18i2cp.dontPublishLeaseSet").is_none());
    assert!(parse_i2cp_mapping(b"\x00\x05\x03abcX\x01v").is_none());
    assert!(parse_i2cp_mapping(b"\x00\x05\x01a=\x01v").is_none());
}

/// The `CreateSession` body is `[identity][mapping][date:8][signature]`, and the
/// signature covers the client's own `Mapping` bytes exactly as they arrived rather
/// than any re-encoding of them.
#[test]
fn create_session_parses_the_canonical_mapping_and_verifies() {
    let local = LocalDestination::generate();
    let ident = local.to_bytes();
    let mut body = ident.clone();
    body.extend_from_slice(b"\x00\x20\x18i2cp.dontPublishLeaseSet=\x04true;");
    body.extend_from_slice(&1_800_000_000_000u64.to_be_bytes()); // The creation date follows, eight bytes in big-endian order.
    let sig = i2p_crypto::sign::sign_bytes(&local.signing_key, &body);
    body.extend_from_slice(&sig);

    let (ident_parsed, options) = parse_i2cp_create_session(&body).expect("parses + verifies");
    assert_eq!(ident_parsed.ident_hash(), local.ident_hash());
    assert_eq!(
        options.get("i2cp.dontPublishLeaseSet").map(String::as_str),
        Some("true"),
        "the prefixed option a real client sends survives the parse"
    );

    // A tampered body, here one flipped identity byte, fails verification.
    let mut bad = body.clone();
    bad[0] ^= 0x01;
    assert!(parse_i2cp_create_session(&bad).is_none());
    // A tampered option inside the signed region fails as well, because the signature
    // spans the mapping's own bytes and not a re-encoding of it.
    let mut bad_option = body.clone();
    let value_byte = ident.len() + 2 + 1 + 24 + 1 + 1;
    bad_option[value_byte] ^= 0x01;
    assert!(parse_i2cp_create_session(&bad_option).is_none());
    // A truncated body is rejected.
    assert!(parse_i2cp_create_session(&body[..100]).is_none());
}

/// `CreateSession` is not Ed25519-only. A RedDSA client, type 11, whose signing
/// type is that of b33 and ELS2 destinations, verifies through the shared identity
/// verifier, and the tail of the body must be exactly one signature long.
#[test]
fn create_session_accepts_a_reddsa_client() {
    use i2p_core::ed25519_dalek::{Signer, SigningKey};

    let signing = SigningKey::from_bytes(&[0x5Au8; 32]);
    let identity = IdentityEx::new_reddsa_x25519(
        &[0x33u8; 32],
        &signing.verifying_key().to_bytes(),
    );
    assert_eq!(
        identity.signing_key_type(),
        i2p_core::identity::SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519
    );

    let mut body = identity.to_bytes();
    body.extend_from_slice(b"\x00\x00"); // An empty mapping is written as two zero bytes.
    body.extend_from_slice(&1_800_000_000_000u64.to_be_bytes()); // The date follows, eight bytes in big-endian order.
    body.extend_from_slice(&signing.sign(&body).to_bytes());

    let (parsed, options) =
        parse_i2cp_create_session(&body).expect("a RedDSA client verifies");
    assert_eq!(parsed.ident_hash(), identity.ident_hash());
    assert!(options.is_empty());

    // Anything other than exactly one signature at the tail of the body is malformed.
    let mut short = body.clone();
    short.pop();
    assert!(parse_i2cp_create_session(&short).is_none());

    // One flipped byte within the signed region is enough to invalidate the signature.
    let mut bad = body.clone();
    bad[identity.full_len() + 2] ^= 0x01; // This byte is the first of the date and lies inside the signed region.
    assert!(parse_i2cp_create_session(&bad).is_none());
}

/// Serves one I2CP client connection over a real socket, with `backend` standing for
/// the router side and `None` for the standalone bridge.
async fn serve_one_connection(
    sessions: Arc<RwLock<HashMap<u32, I2cpSession>>>,
    next_sid: u32,
    backend: Option<Arc<dyn I2cpBackend>>,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let _ = handle_i2cp_connection(
            stream,
            sessions,
            I2cpConfig::default(),
            None,
            Arc::new(RwLock::new(next_sid)),
            backend,
        )
        .await;
    });
    addr
}

/// `SetDate` is `[date:8][u8 len][version]`, the version being an I2P router
/// version. The old code wrote the crate version with no length byte at all, so a
/// client following the wire format read the first character as a length and the
/// handshake broke on the very first message.
#[tokio::test]
async fn get_date_reports_a_length_prefixed_router_version() {
    let addr = serve_one_connection(Arc::default(), 7, None).await;
    let sock = TcpStream::connect(addr).await.expect("connect");
    let (rd, mut wr) = sock.into_split();
    let mut rd = tokio::io::BufReader::new(rd);
    wr.write_all(&[I2CP_PROTOCOL_BYTE])
        .await
        .expect("protocol byte");
    wr.write_all(&i2cp_frame(I2cpMessageType::GetDate, &[]))
        .await
        .expect("get date");
    wr.flush().await.expect("flush");

    let (ty, body) = read_i2cp_frame(&mut rd).await;
    assert_eq!(ty, I2cpMessageType::SetDate as u8);
    assert!(body.len() >= 9, "date + length + version");
    let version_len = body[8] as usize;
    assert_eq!(body.len(), 9 + version_len, "[date:8][len:1][version]");
    let version = std::str::from_utf8(&body[9..]).expect("version is ASCII");
    assert_eq!(version, I2CP_ROUTER_VERSION);
    assert_eq!(
        version.split('.').count(),
        3,
        "an I2P router version, not the crate version"
    );
}

/// A second `CreateSession` on a connection that already owns a session is refused
/// with the live session's id and takes no slot. The old path overwrote the
/// connection's session pointer, leaking the backend destination and the
/// `max_sessions` slot on every call.
#[tokio::test]
async fn a_second_create_session_is_refused_and_keeps_the_first() {
    let sessions: Arc<RwLock<HashMap<u32, I2cpSession>>> = Arc::default();
    let addr = serve_one_connection(sessions.clone(), 7, None).await;
    let sock = TcpStream::connect(addr).await.expect("connect");
    let (rd, mut wr) = sock.into_split();
    let mut rd = tokio::io::BufReader::new(rd);
    wr.write_all(&[I2CP_PROTOCOL_BYTE])
        .await
        .expect("protocol byte");

    let local = LocalDestination::generate();
    let body = build_create_session(&local);
    wr.write_all(&i2cp_frame(I2cpMessageType::CreateSession, &body))
        .await
        .expect("create session");
    wr.flush().await.expect("flush");
    let (ty, reply) = read_i2cp_frame(&mut rd).await;
    assert_eq!(ty, I2cpMessageType::SessionStatus as u8);
    assert_eq!(reply, [0u8, 7, I2cpSessionStatus::Created as u8]);

    // A second `CreateSession`, even one for a different identity, would overwrite the
    // connection's session pointer and leak the first destination and its slot if it
    // were accepted.
    let other = LocalDestination::generate();
    wr.write_all(&i2cp_frame(
        I2cpMessageType::CreateSession,
        &build_create_session(&other),
    ))
    .await
    .expect("create session again");
    wr.flush().await.expect("flush");
    let (ty, reply) = read_i2cp_frame(&mut rd).await;
    assert_eq!(ty, I2cpMessageType::SessionStatus as u8);
    assert_eq!(
        reply,
        [0u8, 7, I2cpSessionStatus::Refused as u8],
        "i2pd refuses and echoes the live session id"
    );
    let live = sessions.read().await;
    assert_eq!(live.len(), 1, "no second slot was taken");
    assert!(live.contains_key(&7), "the first session is still there");
}

/// Once the `u16` counter wraps, ids that are still live are skipped instead of
/// being handed out a second time.
#[tokio::test]
async fn a_wrapped_session_id_skips_live_sessions() {
    let sessions: Arc<RwLock<HashMap<u32, I2cpSession>>> = Arc::default();
    sessions.write().await.insert(1, I2cpSession::new(1));
    sessions.write().await.insert(2, I2cpSession::new(2));
    let next = Arc::new(RwLock::new(0xFFFFu32));
    let local = LocalDestination::generate();
    let (status, sid, _, _) = handle_i2cp_create_session(
        &build_create_session(&local),
        None,
        &next,
        &sessions,
        &I2cpConfig::default(),
        &None,
    )
    .await
    .expect("handled");
    assert_eq!(status, I2cpSessionStatus::Created as u8);
    assert_eq!(sid, 3, "1 and 2 are live");
    assert_eq!(sessions.read().await.len(), 3);
}

/// The `HostLookup` body is `[sessionID:2][requestID:4][timeout:4][type:1]`, followed
/// by the 32-byte hash for type 0 or an I2P `String` host name for type 1.
fn host_lookup_frame(lookup_type: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&7u16.to_be_bytes());
    out.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    out.extend_from_slice(&10_000u32.to_be_bytes());
    out.push(lookup_type);
    if lookup_type == 1 {
        out.push(data.len() as u8);
    }
    out.extend_from_slice(data);
    out
}

/// Type 1 carries the name as an I2P `String` with its one-byte length, though that
/// length byte once stayed inside the name, so every lookup asked for
/// `"\x0estats.i2p"`; and type 0 resolves the 32-byte hash from the NetDB instead
/// of always answering "not found".
#[tokio::test]
async fn host_lookup_answers_hash_and_host_types() {
    /// Answers hash lookups from a fixed table.
    struct HashBackend {
        known: HashMap<[u8; 32], IdentityEx>,
    }
    impl I2cpBackend for HashBackend {
        fn create_session(
            &self,
            _identity: &IdentityEx,
            _options: &HashMap<String, String>,
            _out: tokio::sync::mpsc::Sender<ServerToClient>,
        ) -> Result<I2cpCreatedSession> {
            Err(anyhow!("not used by the lookup test"))
        }
        fn destroy_session(&self, _hash: &[u8; 32]) {}
        fn send_message(
            &self,
            _hash: &[u8; 32],
            _dest: &[u8; 32],
            _payload: Vec<u8>,
        ) -> SendReport {
            SendReport::refused(SendRefusal::Unavailable)
        }
        fn lease_set(&self, _hash: &[u8; 32]) -> Option<Vec<u8>> {
            None
        }
        fn resolve_destination(
            &self,
            target: &[u8; 32],
            _requester: Option<&[u8; 32]>,
        ) -> Option<IdentityEx> {
            self.known.get(target).cloned()
        }
    }

    let dest = LocalDestination::generate();
    let dest_hash = *dest.ident_hash();
    let expected = dest.identity.to_bytes();
    let backend: Option<Arc<dyn I2cpBackend>> = Some(Arc::new(HashBackend {
        known: HashMap::from([(dest_hash, dest.identity.clone())]),
    }));

    // For type 1, the callback must see the bare name, without its length prefix.
    let cb_hash = dest_hash;
    let cb: crate::LookupCb = Arc::new(move |name: &str| {
        if name == "stats.i2p" {
            Some(crate::ResolvedDest::Hash(cb_hash))
        } else {
            None
        }
    });
    let cb = Some(cb);
    let reply = handle_i2cp_host_lookup(&host_lookup_frame(1, b"stats.i2p"), &cb, &backend, &None)
        .await;
    assert_eq!(reply.len(), 7 + expected.len());
    assert_eq!(&reply[..7], &[0, 7, 0xDE, 0xAD, 0xBE, 0xEF, 0]);
    assert_eq!(&reply[7..], expected.as_slice());

    // For type 0, the 32-byte hash sits at `payload[11..43]`.
    let reply = handle_i2cp_host_lookup(
        &host_lookup_frame(0, &dest_hash),
        &None,
        &backend,
        &Some(dest_hash),
    )
    .await;
    assert_eq!(reply[6], 0, "a known hash resolves");
    assert_eq!(&reply[7..], expected.as_slice());

    // An unknown hash yields result 1 and nothing besides.
    let reply = handle_i2cp_host_lookup(
        &host_lookup_frame(0, &[0x5Au8; 32]),
        &None,
        &backend,
        &None,
    )
    .await;
    assert_eq!(reply, vec![0, 7, 0xDE, 0xAD, 0xBE, 0xEF, 1]);

    // A truncated name and an unsupported lookup type both answer "not found".
    let mut truncated = host_lookup_frame(1, b"stats.i2p");
    truncated.truncate(truncated.len() - 2);
    let reply = handle_i2cp_host_lookup(&truncated, &cb, &backend, &None).await;
    assert_eq!(reply[6], 1);
    let reply = handle_i2cp_host_lookup(&host_lookup_frame(4, &[0u8; 32]), &cb, &backend, &None)
        .await;
    assert_eq!(reply[6], 1);
}

/// The `ReconfigureSession` body's identity must match the session, and its
/// signature must cover `[identity][optsSize][options][date]`; only then is
/// `Updated` answered.
#[test]
fn reconfigure_requires_a_valid_signature() {
    let local = LocalDestination::generate();
    let mut signed_body = local.identity.to_bytes();
    signed_body.extend_from_slice(&0u16.to_be_bytes()); // The options size occupies two bytes in big-endian order.
    signed_body.extend_from_slice(&1_700_000_000u64.to_be_bytes()); // The date closes the signed region, eight bytes in big-endian order.
    let sig = i2p_crypto::sign::sign_bytes(&local.signing_key, &signed_body);

    let mut payload = 7u16.to_be_bytes().to_vec();
    payload.extend_from_slice(&signed_body);
    payload.extend_from_slice(&sig);

    let hash = *local.identity.ident_hash();
    assert_eq!(
        handle_i2cp_reconfigure(&payload, Some(7), &Some(hash)),
        I2cpSessionStatus::Updated as u8
    );
    // A mismatch between session and destination answers `Invalid`.
    assert_eq!(
        handle_i2cp_reconfigure(&payload, Some(8), &Some(hash)),
        I2cpSessionStatus::Invalid as u8
    );
    assert_eq!(
        handle_i2cp_reconfigure(&payload, Some(7), &Some([0u8; 32])),
        I2cpSessionStatus::Invalid as u8
    );
    // Tampered content and truncation both answer `Invalid`.
    let mut tampered = payload.clone();
    let date_start = 2 + local.identity.full_len() + 2;
    tampered[date_start] ^= 0x01;
    assert_eq!(
        handle_i2cp_reconfigure(&tampered, Some(7), &Some(hash)),
        I2cpSessionStatus::Invalid as u8
    );
    assert_eq!(
        handle_i2cp_reconfigure(&payload[..40], Some(7), &Some(hash)),
        I2cpSessionStatus::Invalid as u8
    );
}

/// Builds a signed standard LS2 for `local` as the router pipeline publishes it: the
/// identity is the legacy filler, while the key section carries the real advertised
/// type (`i2p_core::destination::LocalDestination::build_ls2`).
fn build_test_ls2(local: &LocalDestination, extra_keys: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as u32;
    let leases = vec![i2p_core::ls2::Lease2::new([0x11u8; 32], 42, now + 600)];
    let sections: Vec<(u16, Vec<u8>)> = if extra_keys.is_empty() {
        vec![(local.crypto_type, local.encryption_public().to_vec())]
    } else {
        extra_keys.to_vec()
    };
    i2p_core::ls2::build_signed_ls2(
        &local.identity,
        &local.signing_key,
        now,
        600,
        &leases,
        &[],
        &sections,
    )
    .expect("build ls2")
}

/// Builds the `CreateLeaseSet2` payload:
/// `[sid:2][type:1][LS2][num:1][(type:2, len:2, key)*]`, where each entry of the key
/// container gives its two-byte type, two-byte length and key bytes in that order.
fn build_create_lease_set2(sid: u16, ls2: &[u8], keys: &[(u16, Vec<u8>)]) -> Vec<u8> {        let mut out = Vec::new();
    out.extend_from_slice(&sid.to_be_bytes());
    out.push(NETDB_STORE_TYPE_STANDARD_LEASESET2);
    out.extend_from_slice(ls2);
    out.push(keys.len() as u8);
    for (key_type, key) in keys {
        out.extend_from_slice(&key_type.to_be_bytes());
        out.extend_from_slice(&(key.len() as u16).to_be_bytes());
        out.extend_from_slice(key);
    }
    out
}

/// The Meta variant is `[sid:2][7][MetaLS2]`, with no key container at all, for a Meta
/// LS carries no private keys.
fn build_create_lease_set2_meta(sid: u16, meta: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&sid.to_be_bytes());
    out.push(NETDB_STORE_TYPE_META_LEASESET2);
    out.extend_from_slice(meta);
    out
}

/// The `CreateLeaseSet2` layout fixed by the wire convention is
/// `[sessionID:2][storeType:1][LS2][numKeys:1][(type:2, len:2, key)*]`, and the parser
/// reads it field by field.
#[test]
fn create_lease_set2_parse_roundtrip() {
    let local = LocalDestination::generate();
    let ls2 = build_test_ls2(&local, &[]);
    let priv_key = (
        local.crypto_type,
        local.encryption_secret.to_bytes().to_vec(),
    );
    let payload = build_create_lease_set2(7, &ls2, std::slice::from_ref(&priv_key));

    let (sid, store_type, body, keys) = parse_i2cp_create_lease_set2(&payload).expect("parses");
    assert_eq!(sid, 7);
    assert_eq!(store_type, NETDB_STORE_TYPE_STANDARD_LEASESET2);
    assert_eq!(body, ls2);
    assert_eq!(keys, vec![priv_key]);

    // An encrypted LS2, store type 5, is not accepted yet, and truncations are
    // rejected. A type-7 message that carries an LS2 body passes the structural parse
    // and is then refused by the meta signature check in the handler.
    let mut bad_type = payload.clone();
    bad_type[2] = 5;
    assert!(parse_i2cp_create_lease_set2(&bad_type).is_none());
    assert!(parse_i2cp_create_lease_set2(&payload[..payload.len() - 4]).is_none());
    assert!(parse_i2cp_create_lease_set2(&payload[..3]).is_none());
}

/// The uploaded lease set is applied to the session only when the signature verifies
/// against the session destination and the private keys match the lease set's key
/// sections; deriving the public key from each private key proves the keys effective
/// (`handle_i2cp_create_lease_set2`).
#[tokio::test]
async fn create_lease_set2_application_and_rejection() {
    let local = LocalDestination::generate();
    let ls2 = build_test_ls2(&local, &[]);
    let priv_key = (
        local.crypto_type,
        local.encryption_secret.to_bytes().to_vec(),
    );
    let sessions: Arc<RwLock<HashMap<u32, I2cpSession>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let insert_session = |sid: u32, identity: &IdentityEx| {
        let mut s = I2cpSession::new(sid);
        s.local_dest = Some(identity.clone());
        s
    };

    // A valid upload stores and applies the keys rather than merely accepting them.
    sessions
        .write()
        .await
        .insert(5, insert_session(5, &local.identity));
    let payload = build_create_lease_set2(5, &ls2, std::slice::from_ref(&priv_key));
    assert!(handle_i2cp_create_lease_set2(&payload, &sessions, &None).await);
    {
        let map = sessions.read().await;
        let s = map.get(&5).expect("session");
        assert_eq!(s.lease_set.as_deref(), Some(ls2.as_slice()));
        assert_eq!(s.lease_set_keys, vec![priv_key.clone()]);
    }

    // A tampered signature is rejected, and nothing is stored.
    let mut tampered = ls2.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    sessions
        .write()
        .await
        .insert(6, insert_session(6, &local.identity));
    let tampered_payload = build_create_lease_set2(6, &tampered, std::slice::from_ref(&priv_key));
    assert!(!handle_i2cp_create_lease_set2(&tampered_payload, &sessions, &None).await);
    assert!(sessions.read().await.get(&6).expect("session").lease_set.is_none());

    // A key that does not derive to the lease set public key is rejected.
    sessions
        .write()
        .await
        .insert(7, insert_session(7, &local.identity));
    let wrong_key = (local.crypto_type, vec![0x5Au8; 32]);
    let wrong_payload = build_create_lease_set2(7, &ls2, &[wrong_key]);
    assert!(!handle_i2cp_create_lease_set2(&wrong_payload, &sessions, &None).await);
    assert!(sessions
        .read()
        .await
        .get(&7)
        .expect("session")
        .lease_set_keys
        .is_empty());

    // Missing keys, where the count does not match, are rejected.
    sessions
        .write()
        .await
        .insert(8, insert_session(8, &local.identity));
    let missing_keys = build_create_lease_set2(8, &ls2, &[]);
    assert!(!handle_i2cp_create_lease_set2(&missing_keys, &sessions, &None).await);
    assert!(sessions.read().await.get(&8).expect("session").lease_set.is_none());

    // A lease set belonging to a different destination is rejected.
    let other = LocalDestination::generate();
    let other_ls2 = build_test_ls2(&other, &[]);
    sessions
        .write()
        .await
        .insert(9, insert_session(9, &local.identity));
    let foreign = build_create_lease_set2(
        9,
        &other_ls2,
        &[(
            other.crypto_type,
            other.encryption_secret.to_bytes().to_vec(),
        )],
    );
    assert!(!handle_i2cp_create_lease_set2(&foreign, &sessions, &None).await);
    assert!(sessions.read().await.get(&9).expect("session").lease_set.is_none());

    // An upload for an unknown session is rejected.
    let unknown = build_create_lease_set2(999, &ls2, &[priv_key]);
    assert!(!handle_i2cp_create_lease_set2(&unknown, &sessions, &None).await);

    // A multi-key LS2 with key types `4,0`, the ECIES-X25519 key together with a legacy
    // 256-byte ElGamal key in a combination widely deployed, is accepted when the
    // lengths and the ECIES key match.
    let ecies_pub = local.encryption_public().to_vec();
    let elg_pub = vec![0x42u8; 256];
    let elg_priv = vec![0x24u8; 256];
    let multi_ls2 = build_test_ls2(&local, &[(4, ecies_pub), (0, elg_pub.clone())]);
    sessions
        .write()
        .await
        .insert(10, insert_session(10, &local.identity));
    let multi_payload = build_create_lease_set2(
        10,
        &multi_ls2,
        &[
            (4, local.encryption_secret.to_bytes().to_vec()),
            (0, elg_priv.clone()),
        ],
    );
    assert!(
        handle_i2cp_create_lease_set2(&multi_payload, &sessions, &None).await,
        "standard 4,0 (ECIES + ElGamal) CreateLeaseSet2 must be accepted"
    );

    // A bad ElGamal private key whose length is not 256 bytes is rejected.
    sessions
        .write()
        .await
        .insert(11, insert_session(11, &local.identity));
    let bad_elg_len = build_create_lease_set2(
        11,
        &multi_ls2,
        &[
            (4, local.encryption_secret.to_bytes().to_vec()),
            (0, vec![0x24u8; 32]),
        ],
    );
    assert!(!handle_i2cp_create_lease_set2(&bad_elg_len, &sessions, &None).await);

    // An ElGamal-only LS2 with no ECIES-X25519 section is rejected.
    let elg_only_ls2 = build_test_ls2(&local, &[(0, elg_pub)]);
    sessions
        .write()
        .await
        .insert(12, insert_session(12, &local.identity));
    let elg_only_payload = build_create_lease_set2(12, &elg_only_ls2, &[(0, elg_priv)]);
    assert!(!handle_i2cp_create_lease_set2(&elg_only_payload, &sessions, &None).await);
}

/// A Meta LS2 upload, store type 7, carries no key container and is signed by the
/// session destination; once verified it is applied, while tampered signatures and
/// foreign destinations are rejected.
#[tokio::test]
async fn create_lease_set2_meta_application_and_rejection() {
    let local = LocalDestination::generate();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as u32;
    let entry = i2p_core::ls2::MetaLease2::new([0x77u8; 32], [0u8; 3], 0, now + 500);
    let meta = i2p_core::ls2::build_signed_meta_ls2(
        &local.identity,
        &local.signing_key,
        now,
        600,
        std::slice::from_ref(&entry),
        &[],
        &[],
    )
    .expect("build meta");
    let meta_body = meta.clone(); // The serialized form carries no type byte of its own.

    // The structural parse sees store type 7 together with an empty key container.
    let payload = build_create_lease_set2_meta(21, &meta_body);
    let (sid, store_type, body, keys) =
        parse_i2cp_create_lease_set2(&payload).expect("meta parses");
    assert_eq!(sid, 21);
    assert_eq!(store_type, NETDB_STORE_TYPE_META_LEASESET2);
    assert_eq!(body, meta_body);
    assert!(keys.is_empty());

    let sessions: Arc<RwLock<HashMap<u32, I2cpSession>>> =
        Arc::new(RwLock::new(HashMap::new()));
    {
        let mut s = I2cpSession::new(21);
        s.local_dest = Some(local.identity.clone());
        sessions.write().await.insert(21, s);
    }
    assert!(handle_i2cp_create_lease_set2(&payload, &sessions, &None).await);
    {
        let map = sessions.read().await;
        let s = map.get(&21).expect("session");
        assert_eq!(s.lease_set.as_deref(), Some(meta_body.as_slice()));
        assert!(s.lease_set_keys.is_empty());
    }

    // A signature altered in transit is rejected, and nothing is stored.
    let mut tampered = meta_body.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    {
        let mut s = I2cpSession::new(22);
        s.local_dest = Some(local.identity.clone());
        sessions.write().await.insert(22, s);
    }
    let tampered_payload = build_create_lease_set2_meta(22, &tampered);
    assert!(!handle_i2cp_create_lease_set2(&tampered_payload, &sessions, &None).await);
    assert!(sessions.read().await.get(&22).expect("session").lease_set.is_none());

    // A Meta LS signed by a different destination is rejected.
    let other = LocalDestination::generate();
    let other_meta = i2p_core::ls2::build_signed_meta_ls2(
        &other.identity,
        &other.signing_key,
        now,
        600,
        &[entry],
        &[],
        &[],
    )
    .expect("build foreign meta");
    {
        let mut s = I2cpSession::new(23);
        s.local_dest = Some(local.identity.clone());
        sessions.write().await.insert(23, s);
    }
    let foreign_payload = build_create_lease_set2_meta(23, &other_meta);
    assert!(!handle_i2cp_create_lease_set2(&foreign_payload, &sessions, &None).await);
    assert!(sessions.read().await.get(&23).expect("session").lease_set.is_none());
}

/// A validated `CreateLeaseSet2` upload is handed to the router backend through
/// `I2cpBackend::host_lease_set`, and only then, for rejections never reach it.
#[tokio::test]
async fn create_lease_set2_calls_backend_host_lease_set() {
    type HostedLog = std::sync::Mutex<Vec<(u8, Vec<u8>, Vec<(u16, Vec<u8>)>)>>;
    #[derive(Default)]
    struct MockBackend {
        hosted: HostedLog,
    }
    impl I2cpBackend for MockBackend {
        fn create_session(
            &self,
            identity: &IdentityEx,
            _options: &HashMap<String, String>,
            _out: tokio::sync::mpsc::Sender<ServerToClient>,
        ) -> Result<I2cpCreatedSession> {
            let (_tx, rx) = tokio::sync::mpsc::channel(I2CP_SESSION_QUEUE_DEPTH);
            Ok(I2cpCreatedSession {
                destination: identity.clone(),
                inbound: rx,
            })
        }
        fn destroy_session(&self, _hash: &[u8; 32]) {}
        fn send_message(
            &self,
            _hash: &[u8; 32],
            _dest: &[u8; 32],
            _payload: Vec<u8>,
        ) -> SendReport {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let _ = tx.send(DeliveryOutcome::Success);
            SendReport::accepted(rx)
        }
        fn lease_set(&self, _hash: &[u8; 32]) -> Option<Vec<u8>> {
            None
        }
        fn host_lease_set(
            &self,
            _identity: &IdentityEx,
            store_type: u8,
            ls2: &[u8],
            keys: &[(u16, Vec<u8>)],
        ) -> Result<()> {
            self.hosted
                .lock()
                .unwrap()
                .push((store_type, ls2.to_vec(), keys.to_vec()));
            Ok(())
        }
    }

    let local = LocalDestination::generate();
    let ls2 = build_test_ls2(&local, &[]);
    let priv_key = (
        local.crypto_type,
        local.encryption_secret.to_bytes().to_vec(),
    );
    let sessions: Arc<RwLock<HashMap<u32, I2cpSession>>> =
        Arc::new(RwLock::new(HashMap::new()));
    {
        let mut s = I2cpSession::new(11);
        s.local_dest = Some(local.identity.clone());
        sessions.write().await.insert(11, s);
    }
    let mock = Arc::new(MockBackend::default());
    let backend: Option<Arc<dyn I2cpBackend>> = Some(mock.clone());

    // A valid upload is hosted with the exact bytes and keys it brought.
    let payload = build_create_lease_set2(11, &ls2, std::slice::from_ref(&priv_key));
    assert!(handle_i2cp_create_lease_set2(&payload, &sessions, &backend).await);
    {
        let hosted = mock.hosted.lock().unwrap();
        assert_eq!(hosted.len(), 1);
        assert_eq!(hosted[0].0, NETDB_STORE_TYPE_STANDARD_LEASESET2);
        assert_eq!(hosted[0].1, ls2);
        assert_eq!(hosted[0].2, vec![priv_key.clone()]);
    }

    // No upload that fails validation ever reaches the backend.
    {
        let mut s = I2cpSession::new(12);
        s.local_dest = Some(local.identity.clone());
        sessions.write().await.insert(12, s);
    }
    let mut tampered = ls2.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let bad = build_create_lease_set2(12, &tampered, std::slice::from_ref(&priv_key));
    assert!(!handle_i2cp_create_lease_set2(&bad, &sessions, &backend).await);
    assert_eq!(mock.hosted.lock().unwrap().len(), 1);

    // The Meta upload reaches the backend with store type 7 and no keys.
    {
        let mut s = I2cpSession::new(13);
        s.local_dest = Some(local.identity.clone());
        sessions.write().await.insert(13, s);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as u32;
    let entry = i2p_core::ls2::MetaLease2::new([0x66u8; 32], [0u8; 3], 0, now + 500);
    let meta = i2p_core::ls2::build_signed_meta_ls2(
        &local.identity,
        &local.signing_key,
        now,
        600,
        std::slice::from_ref(&entry),
        &[],
        &[],
    )
    .expect("build meta");
    let meta_payload = build_create_lease_set2_meta(13, &meta);
    assert!(handle_i2cp_create_lease_set2(&meta_payload, &sessions, &backend).await);
    {
        let hosted = mock.hosted.lock().unwrap();
        assert_eq!(hosted.len(), 2);
        assert_eq!(hosted[1].0, NETDB_STORE_TYPE_META_LEASESET2);
        assert_eq!(hosted[1].1, meta.clone());
        assert!(hosted[1].2.is_empty());
    }
}

/// One I2CP frame on the wire is laid out as `[length:4 BE][type:1][payload]`.
fn i2cp_frame(msg_type: I2cpMessageType, payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes().to_vec();
    out.push(msg_type as u8);
    out.extend_from_slice(payload);
    out
}

/// The `CreateSession` body is laid out as
/// `[identity][optsSize:2][options][date:8][sig]`.
fn build_create_session(local: &LocalDestination) -> Vec<u8> {
    let mut body = local.to_bytes();
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&1_800_000_000_000u64.to_be_bytes());
    let sig = i2p_crypto::sign::sign_bytes(&local.signing_key, &body);
    body.extend_from_slice(&sig);
    body
}

/// The `SendMessage` body is laid out as
/// `[sessionID:2][destination identity][payloadLen:4][payload][nonce:4]`.
fn build_send_message(sid: u16, dest: &LocalDestination, payload: &[u8], nonce: u32) -> Vec<u8> {
    let mut body = sid.to_be_bytes().to_vec();
    body.extend_from_slice(&dest.to_bytes());
    body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    body.extend_from_slice(payload);
    body.extend_from_slice(&nonce.to_be_bytes());
    body
}

async fn read_i2cp_frame(
    reader: &mut tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> (u8, Vec<u8>) {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await.expect("frame header");
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await.expect("frame body");
    (header[4], payload)
}

/// The client's `MessageStatus` reports the router's own local admission decision
/// -- `ACCEPTED` only after a slot and the bytes have been reserved,
/// `SEND_FAILURE_OVERFLOW` (13) for a confirmed overflow -- stays bound to the
/// session and to the message's own nonce, and is suppressed for nonce 0. Once it
/// answered `ACCEPTED` whenever a backend existed, even for a message the router
/// had just refused.
#[tokio::test]
async fn send_message_status_reports_the_admission_decision() {
    use std::sync::atomic::{AtomicU8, Ordering};

    /// Scripts the local admission decision of the backend as the test directs.
    struct ScriptedBackend {
        admission: AtomicU8,
    }
    impl I2cpBackend for ScriptedBackend {
        fn create_session(
            &self,
            identity: &IdentityEx,
            _options: &HashMap<String, String>,
            _out: tokio::sync::mpsc::Sender<ServerToClient>,
        ) -> Result<I2cpCreatedSession> {
            let (_tx, rx) = tokio::sync::mpsc::channel(I2CP_SESSION_QUEUE_DEPTH);
            Ok(I2cpCreatedSession {
                destination: identity.clone(),
                inbound: rx,
            })
        }
        fn destroy_session(&self, _hash: &[u8; 32]) {}
        fn send_message(
            &self,
            _hash: &[u8; 32],
            _dest: &[u8; 32],
            _payload: Vec<u8>,
        ) -> SendReport {
            match self.admission.load(Ordering::SeqCst) {
                1 => SendReport::refused(SendRefusal::Overflow),
                2 => SendReport::refused(SendRefusal::Unavailable),
                _ => {
                    // A definite final outcome is supplied here so that the second
                    // `MessageStatus` arrives deterministically.
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let _ = tx.send(DeliveryOutcome::Success);
                    SendReport::accepted(rx)
                }
            }
        }
        fn lease_set(&self, _hash: &[u8; 32]) -> Option<Vec<u8>> {
            None
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let backend = Arc::new(ScriptedBackend {
        admission: AtomicU8::new(0),
    });
    let sessions: Arc<RwLock<HashMap<u32, I2cpSession>>> = Arc::default();
    {
        let sessions = sessions.clone();
        let backend: Option<Arc<dyn I2cpBackend>> = Some(backend.clone());
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let _ = handle_i2cp_connection(
                stream,
                sessions,
                I2cpConfig::default(),
                None,
                Arc::new(RwLock::new(7)),
                backend,
            )
            .await;
        });
    }

    let sock = TcpStream::connect(addr).await.expect("connect");
    let (rd, mut wr) = sock.into_split();
    let mut rd = tokio::io::BufReader::new(rd);
    wr.write_all(&[I2CP_PROTOCOL_BYTE]).await.expect("protocol byte");

    let local = LocalDestination::generate();
    wr.write_all(&i2cp_frame(
        I2cpMessageType::CreateSession,
        &build_create_session(&local),
    ))
    .await
    .expect("create session");
    wr.flush().await.expect("flush");
    let (ty, body) = read_i2cp_frame(&mut rd).await;
    assert_eq!(ty, I2cpMessageType::SessionStatus as u8, "create reply");
    assert_eq!(
        body,
        [0u8, 7, I2cpSessionStatus::Created as u8],
        "session 7 was created"
    );

    let dest = LocalDestination::generate();
    let sid: u16 = 7;

    // One message is sent per scripted admission answer, in order: an accepted
    // message whose final outcome follows as a second status, one that overflows
    // the budget and one for an unavailable session.
    for (nonce, admission, expected, final_status) in [
        (
            0x0102_0304u32,
            0u8,
            I2CP_MSG_STATUS_ACCEPTED,
            Some(I2CP_MSG_STATUS_GUARANTEED_SUCCESS),
        ),
        (
            0xAABB_CCDD,
            1,
            I2CP_MSG_STATUS_SEND_FAILURE_OVERFLOW,
            None,
        ),
        (0x1122_3344, 2, I2CP_MSG_STATUS_NO_LOCAL_TUNNELS, None),
    ] {
        backend.admission.store(admission, Ordering::SeqCst);
        let frame = i2cp_frame(
            I2cpMessageType::SendMessage,
            &build_send_message(sid, &dest, b"payload", nonce),
        );
        wr.write_all(&frame).await.expect("send message");
        wr.flush().await.expect("flush");
        let (ty, body) = read_i2cp_frame(&mut rd).await;
        assert_eq!(ty, I2cpMessageType::MessageStatus as u8, "nonce {nonce:#x}");
        assert_eq!(body.len(), 15, "nonce {nonce:#x}");
        assert_eq!(&body[..2], &sid.to_be_bytes(), "session binding");
        assert_eq!(body[6], expected, "status for nonce {nonce:#x}");
        assert_eq!(&body[11..15], &nonce.to_be_bytes(), "nonce binding");
        if let Some(final_status) = final_status {
            let (ty, body) = read_i2cp_frame(&mut rd).await;
            assert_eq!(ty, I2cpMessageType::MessageStatus as u8);
            assert_eq!(
                body[6], final_status,
                "the accepted message's final status follows"
            );
            assert_eq!(
                &body[11..15],
                &nonce.to_be_bytes(),
                "the final status carries the same nonce"
            );
        }
    }

    // Nonce 0 produces no status at all, so the next frame belongs to the message that
    // follows and carries the next message id.
    backend.admission.store(0, Ordering::SeqCst);
    for nonce in [0u32, 0x5566_7788] {
        let frame = i2cp_frame(
            I2cpMessageType::SendMessage,
            &build_send_message(sid, &dest, b"payload", nonce),
        );
        wr.write_all(&frame).await.expect("send message");
    }
    wr.flush().await.expect("flush");
    let (ty, body) = read_i2cp_frame(&mut rd).await;
    assert_eq!(ty, I2cpMessageType::MessageStatus as u8);
    assert_eq!(
        &body[11..15],
        &0x5566_7788u32.to_be_bytes(),
        "the zero-nonce message answered nothing"
    );
    assert_eq!(
        &body[2..6],
        &4u32.to_be_bytes(),
        "four statuses were sent before this one"
    );
}

/// The `RequestVariableLeaseSet` wire format is
/// `[sessionID:2 BE][numLeases:1][lease*44]`, where each lease fills forty-four bytes
/// after the big-endian session id.
#[test]
fn request_variable_lease_set_wire_format() {        let leases = [
        ServerLease {
            gateway: [0x11u8; 32],
            tunnel_id: 0xAABBCCDD,
            end_date_ms: 0x0102030405060708,
        },
        ServerLease {
            gateway: [0x22u8; 32],
            tunnel_id: 7,
            end_date_ms: 1_800_000_000_000,
        },
    ];
    let body = build_request_variable_lease_set(0x1234, &leases);
    assert_eq!(body.len(), 3 + 44 * 2);
    let mut expected = Vec::new();
    expected.extend_from_slice(&0x1234u16.to_be_bytes());
    expected.push(2u8);
    expected.extend_from_slice(&[0x11u8; 32]);
    expected.extend_from_slice(&0xAABBCCDDu32.to_be_bytes());
    expected.extend_from_slice(&0x0102030405060708u64.to_be_bytes());
    expected.extend_from_slice(&[0x22u8; 32]);
    expected.extend_from_slice(&7u32.to_be_bytes());
    expected.extend_from_slice(&1_800_000_000_000u64.to_be_bytes());
    assert_eq!(body, expected);
}

/// The table read by the console reports I2CP session ids, the public destination
/// address, the lease-set state and the ages, ordered by id.
#[tokio::test]
async fn session_table_snapshots_live_sessions() {
    let sessions: Arc<RwLock<HashMap<u32, I2cpSession>>> = Arc::default();
    let table = I2cpSessionTable {
        sessions: sessions.clone(),
    };
    let local = LocalDestination::generate();
    let address = crate::b32_address(local.ident_hash());

    let mut second = I2cpSession::new(2);
    second.local_dest = Some(local.identity.clone());
    second.lease_set = Some(vec![0xAB; 8]);
    second.created_at = now_ms().saturating_sub(3_000);
    second.last_activity = now_ms();

    let mut first = I2cpSession::new(1);
    first.local_dest = Some(local.identity.clone());
    first.is_transient = true;

    {
        let mut map = sessions.write().await;
        map.insert(2, second);
        map.insert(1, first);
    }

    let rows = table.snapshot().await;
    assert_eq!(
        rows.iter().map(|r| r.id).collect::<Vec<_>>(),
        [1, 2],
        "the console table must not reshuffle between polls"
    );
    assert_eq!(rows[0].address.as_deref(), Some(address.as_str()));
    assert!(rows[0].transient);
    assert!(!rows[0].has_lease_set);
    assert!(rows[1].has_lease_set);
    assert!(rows[1].age_secs >= 2);
    assert!(rows[1].idle_secs < 2);
}

/// Proposal 171: `SendMessageExpiresMessage` carries big-endian 16-bit flags in the
/// upper two bytes of `DateAndFlags`; bit 15 (`0x8000`) is forwarded to
/// `I2cpBackend::send_message_with_flags`, and unknown bits are tolerated.
#[tokio::test]
async fn prop171_send_message_expires_extracts_switch_outbound_flag() {
    use std::sync::atomic::AtomicU16;
    struct FlagCaptureBackend {
        last_flags: AtomicU16,
    }
    impl I2cpBackend for FlagCaptureBackend {
        fn create_session(
            &self,
            identity: &IdentityEx,
            _options: &HashMap<String, String>,
            _out: tokio::sync::mpsc::Sender<ServerToClient>,
        ) -> Result<I2cpCreatedSession> {
            let (_tx, rx) = tokio::sync::mpsc::channel(I2CP_SESSION_QUEUE_DEPTH);
            Ok(I2cpCreatedSession {
                destination: identity.clone(),
                inbound: rx,
            })
        }
        fn destroy_session(&self, _hash: &[u8; 32]) {}
        fn send_message(
            &self,
            _hash: &[u8; 32],
            _dest: &[u8; 32],
            _payload: Vec<u8>,
        ) -> SendReport {
            SendReport::refused(SendRefusal::Unavailable)
        }
        fn send_message_with_flags(
            &self,
            _hash: &[u8; 32],
            _dest: &[u8; 32],
            _payload: Vec<u8>,
            flags: u16,
        ) -> SendReport {
            self.last_flags.store(flags, Ordering::SeqCst);
            let (tx, rx) = tokio::sync::oneshot::channel();
            let _ = tx.send(DeliveryOutcome::Success);
            SendReport::accepted(rx)
        }
        fn lease_set(&self, _hash: &[u8; 32]) -> Option<Vec<u8>> {
            None
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let backend = Arc::new(FlagCaptureBackend {
        last_flags: AtomicU16::new(0),
    });
    let sessions: Arc<RwLock<HashMap<u32, I2cpSession>>> = Arc::default();
    {
        let sessions = sessions.clone();
        let backend: Option<Arc<dyn I2cpBackend>> = Some(backend.clone());
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let _ = handle_i2cp_connection(
                stream,
                sessions,
                I2cpConfig::default(),
                None,
                Arc::new(RwLock::new(9)),
                backend,
            )
            .await;
        });
    }

    let sock = TcpStream::connect(addr).await.expect("connect");
    let (rd, mut wr) = sock.into_split();
    let mut rd = tokio::io::BufReader::new(rd);
    wr.write_all(&[I2CP_PROTOCOL_BYTE]).await.unwrap();

    let local = LocalDestination::generate();
    wr.write_all(&i2cp_frame(
        I2cpMessageType::CreateSession,
        &build_create_session(&local),
    ))
    .await
    .unwrap();
    wr.flush().await.unwrap();
    let (ty, _) = read_i2cp_frame(&mut rd).await;
    assert_eq!(ty, I2cpMessageType::SessionStatus as u8);

    let dest = LocalDestination::generate();
    let mut msg = Vec::new();
    msg.extend_from_slice(&9u16.to_be_bytes());
    msg.extend_from_slice(&dest.to_bytes());
    msg.extend_from_slice(&4u32.to_be_bytes());
    msg.extend_from_slice(b"ping");
    msg.extend_from_slice(&42u32.to_be_bytes()); // The message nonce follows, a 32-bit value in big-endian order.
    // `DateAndFlags` opens with two big-endian flag bytes, `0x8001` here -- bit 15 set
    // together with unknown bit 0 -- and closes with a six-byte big-endian expiration.
    let test_flags: u16 = I2CP_FLAG_SWITCH_OUTBOUND_TUNNEL | 0x0001;
    msg.extend_from_slice(&test_flags.to_be_bytes());
    msg.extend_from_slice(&[0u8; 6]);

    wr.write_all(&i2cp_frame(I2cpMessageType::SendMessageExpires, &msg))
        .await
        .unwrap();
    wr.flush().await.unwrap();
    let (ty, _) = read_i2cp_frame(&mut rd).await;
    assert_eq!(ty, I2cpMessageType::MessageStatus as u8);
    assert_eq!(backend.last_flags.load(Ordering::SeqCst), test_flags);
}

/// Proposal 167: I2CP `HostLookup` types 2 (`HASH_OPT`), 3 (`HOST_OPT`) and 4
/// (`DEST_OPT`) return a `HostReply` carrying an options `Mapping`, empty as `[0,0]`
/// when absent; a failed LeaseSet lookup yields error code 6, and an unsupported lookup
/// type yields error code 7.
#[tokio::test]
async fn prop167_host_lookup_types_2_to_4_and_error_codes() {
    struct OptsBackend {
        target: IdentityEx,
        opts: Vec<(String, String)>,
        missing_hash: [u8; 32],
    }
    impl I2cpBackend for OptsBackend {
        fn create_session(
            &self,
            identity: &IdentityEx,
            _options: &HashMap<String, String>,
            _out: tokio::sync::mpsc::Sender<ServerToClient>,
        ) -> Result<I2cpCreatedSession> {
            let (_tx, rx) = tokio::sync::mpsc::channel(I2CP_SESSION_QUEUE_DEPTH);
            Ok(I2cpCreatedSession {
                destination: identity.clone(),
                inbound: rx,
            })
        }
        fn destroy_session(&self, _hash: &[u8; 32]) {}
        fn send_message(
            &self,
            _hash: &[u8; 32],
            _dest: &[u8; 32],
            _payload: Vec<u8>,
        ) -> SendReport {
            SendReport::refused(SendRefusal::Unavailable)
        }
        fn resolve_destination(
            &self,
            target: &[u8; 32],
            _requester: Option<&[u8; 32]>,
        ) -> Option<IdentityEx> {
            (target == self.target.ident_hash()).then(|| self.target.clone())
        }
        fn resolve_destination_with_options(
            &self,
            target: &[u8; 32],
            _requester: Option<&[u8; 32]>,
        ) -> Option<(IdentityEx, Vec<(String, String)>)> {
            if target == &self.missing_hash {
                return None;
            }
            (target == self.target.ident_hash())
                .then(|| (self.target.clone(), self.opts.clone()))
        }
        fn lease_set(&self, _hash: &[u8; 32]) -> Option<Vec<u8>> {
            None
        }
    }

    let target = LocalDestination::generate();
    let missing = LocalDestination::generate();
    let opts = vec![("_smtp._tcp".to_string(), "0 86400 25".to_string())];
    let backend: Option<Arc<dyn I2cpBackend>> = Some(Arc::new(OptsBackend {
        target: target.identity.clone(),
        opts: opts.clone(),
        missing_hash: *missing.ident_hash(),
    }));
    let target_id_cb = target.identity.clone();
    let missing_id_cb = missing.identity.clone();
    let lookup_cb: Option<crate::LookupCb> = Some(Arc::new(move |name: &str| match name {
        "mail.i2p" => Some(crate::ResolvedDest::Identity(target_id_cb.clone())),
        "offline.i2p" => Some(crate::ResolvedDest::Identity(missing_id_cb.clone())),
        _ => None,
    }));

    let build_req = |req_id: u32, ty: u8, data: &[u8]| -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&req_id.to_be_bytes());
        p.extend_from_slice(&5000u32.to_be_bytes());
        p.push(ty);
        p.extend_from_slice(data);
        p
    };

    // Type 2 carries a hash followed by options.
    let r2 = handle_i2cp_host_lookup(
        &build_req(10, I2CP_HOST_LOOKUP_HASH_OPT, target.ident_hash()),
        &lookup_cb,
        &backend,
        &None,
    )
    .await;
    assert_eq!(r2[6], I2CP_HOST_REPLY_SUCCESS);
    let parsed_id = IdentityEx::from_bytes(&r2[7..]).expect("dest");
    assert_eq!(parsed_id.ident_hash(), target.ident_hash());
    let (decoded_opts, _) =
        i2p_core::service_record::decode_i2cp_mapping(&r2[7 + parsed_id.full_len()..]).unwrap();
    assert_eq!(decoded_opts, opts);

    // Type 3 carries a host name followed by options, and it must fetch the LeaseSet
    // even when the name is already in the address book.
    let mut host_data = vec![8u8];
    host_data.extend_from_slice(b"mail.i2p");
    let r3 = handle_i2cp_host_lookup(
        &build_req(11, I2CP_HOST_LOOKUP_HOST_OPT, &host_data),
        &lookup_cb,
        &backend,
        &None,
    )
    .await;
    assert_eq!(r3[6], I2CP_HOST_REPLY_SUCCESS);
    let (decoded_opts3, _) =
        i2p_core::service_record::decode_i2cp_mapping(&r3[7 + target.identity.full_len()..])
            .unwrap();
    assert_eq!(decoded_opts3, opts);

    // Type 3 for an address-book host whose LeaseSet is missing yields error code 6.
    let mut offline_data = vec![11u8];
    offline_data.extend_from_slice(b"offline.i2p");
    let r3_miss = handle_i2cp_host_lookup(
        &build_req(12, I2CP_HOST_LOOKUP_HOST_OPT, &offline_data),
        &lookup_cb,
        &backend,
        &None,
    )
    .await;
    assert_eq!(r3_miss[6], I2CP_HOST_REPLY_LEASESET_LOOKUP_FAILURE);

    // Type 4 carries a full Destination followed by options.
    let r4 = handle_i2cp_host_lookup(
        &build_req(13, I2CP_HOST_LOOKUP_DEST_OPT, &target.to_bytes()),
        &lookup_cb,
        &backend,
        &None,
    )
    .await;
    assert_eq!(r4[6], I2CP_HOST_REPLY_SUCCESS);
    let (decoded_opts4, _) =
        i2p_core::service_record::decode_i2cp_mapping(&r4[7 + target.identity.full_len()..])
            .unwrap();
    assert_eq!(decoded_opts4, opts);

    // An unsupported lookup type, 9 for instance, yields error code 7.
    let r_bad = handle_i2cp_host_lookup(
        &build_req(14, 9, &[]),
        &lookup_cb,
        &backend,
        &None,
    )
    .await;
    assert_eq!(r_bad[6], I2CP_HOST_REPLY_LOOKUP_TYPE_UNSUPPORTED);
}
