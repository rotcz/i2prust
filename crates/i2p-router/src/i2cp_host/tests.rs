use super::*;
use i2p_client::i2cp::SendAdmission;

const REMOTE: [u8; 32] = [0x42u8; 32];
const BASE_NOW: u64 = 1_800_000_000;

fn test_host() -> I2cpHost {
    use i2p_core::identity::IdentityEx;
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build());
    I2cpHost::new(
        DestinationRegistry::new(),
        ctx,
        NetDb::new(),
        TunnelManager::new(),
        TunnelPoolManager::default(),
        I2cpSessionTable::default(),
        ListenerActivity::default(),
    )
}

/// The rule records that the per-session channel is an internal stage lying behind
/// the dispatcher, which has already counted the message in `app_rx`; draining that
/// channel when the I2CP socket dies must therefore leave the shared gauge
/// untouched, because the old code popped the same message twice and recorded its
/// wait twice.
#[tokio::test]
async fn i2cp_session_drop_does_not_touch_the_shared_gauge() {
    let m = &i2p_metrics::METRICS;
    let depth_before = m.app_rx.depth();
    let dropped_before = m.app_rx_dropped.get();

    let (app_tx, app_rx) = tokio::sync::mpsc::channel::<crate::dest::DestinationAppMessage>(
        crate::dest::APP_INBOX_DEPTH,
    );
    let (tx, rx) = tokio::sync::mpsc::channel(i2p_client::i2cp::I2CP_SESSION_QUEUE_DEPTH);
    for i in 0..3u8 {
        let payload = vec![i; 16];
        app_tx
            .try_send(crate::dest::DestinationAppMessage {
                local_dest: [0x77u8; 32],
                peer: None,
                peer_dest: Some(REMOTE),
                msg_type: i2p_i2np::msg::I2npMessageType::DataMessage as u8,
                msg_id: u32::from(i),
                payload,
                enqueued_ms: i2p_metrics::now_ms(),
                enqueued_epoch: None,
            })
            .expect("the inbox has room");
    }
    // The client's socket has already closed before the adapter gets to forward
    // anything.
    drop(rx);

    tokio::time::timeout(
        Duration::from_secs(1),
        tokio::spawn(forward_app_inbox(app_rx, tx)),
    )
    .await
    .expect("the adapter stops instead of idling on a dead session")
    .expect("the adapter task joins");

    assert!(app_tx.is_closed(), "the session inbox is drained and closed");
    assert_eq!(
        m.app_rx.depth(),
        depth_before,
        "the dispatcher's gauge counts its own inbox only"
    );
    assert_eq!(
        m.app_rx_dropped.get(),
        dropped_before,
        "a session-teardown drain is not a shared-inbox drop"
    );
}

/// `destroy_session` must stop the session's retries at once. An attempt that never
/// returns, such as a lookup or a tunnel send stuck on a dead path, used to keep
/// the task alive for the whole 25 x 3 s schedule, and nothing checked whether the
/// session still existed.
#[tokio::test]
async fn destroy_session_aborts_pending_retries() {
    let host = test_host();
    let hash = [0x11u8; 32];
    let session = host.register_session(hash);
    let permit = session.try_reserve(16).expect("admitted");
    let task = tokio::spawn(async move {
        send_with_retries(
            &permit,
            SendPolicy::i2cp(),
            || BASE_NOW,
            |now| crate::dest::data_message_block(&REMOTE, b"payload", now),
            |_block| std::future::pending::<Result<()>>(),
        )
        .await
    });
    // The sleep gives the task time to enter its first attempt, which is
    // written never to complete.
    tokio::time::sleep(Duration::from_millis(20)).await;
    host.destroy_session(&hash);
    let outcome = tokio::time::timeout(Duration::from_millis(500), task)
        .await
        .expect("the retry loop must stop with its session")
        .expect("the send task joins");
    assert!(
        matches!(outcome, SendOutcome::Cancelled { attempts: 1 }),
        "{outcome:?}"
    );
}

/// Builds a hosted destination around a client-side context, which is all that
/// `send_message` needs to pass its registry lookup.
fn hosted_destination() -> HostedDestination {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let secret = x25519_dalek::StaticSecret::random();
    let local = LocalDestination::from_identity_external(identity, secret);
    HostedDestination {
        name: None,
        ctx: Arc::new(tokio::sync::Mutex::new(
            i2p_client::destination::DestinationContext::new_external(local),
        )),
        streaming: None,
        app: None,
        datagram: None,
        i2cp_out: None,
        publish_leaseset: true,
    }
}

/// The rule makes `send_message` answer the **local admission** decision, so the
/// bridge reports `ACCEPTED` only when a task slot and the payload's bytes were
/// really reserved, and `SEND_FAILURE_OVERFLOW` only for a confirmed local
/// overflow. The function used to return nothing, and so the bridge answered
/// `ACCEPTED` even for messages this very function dropped.
#[tokio::test]
async fn send_message_reports_the_local_admission_decision() {
    let host = test_host();
    let hash = [0x11u8; 32];
    let session = host.register_session(hash);

    // With no destination in the registry there is nothing to send from.
    assert_eq!(
        host.send_message(&hash, &REMOTE, vec![0u8; 8]).admission,
        SendAdmission::Refused(SendRefusal::Unavailable)
    );

    host.registry.add(hash, hosted_destination());
    // There is room in the budget, so a task slot and the payload's bytes are
    // reserved and the call returns an outcome channel.
    let accepted = host.send_message(&hash, &REMOTE, vec![0u8; 8]);
    assert_eq!(accepted.admission, SendAdmission::Accepted);
    assert!(accepted.outcome.is_some(), "accepted sends report an outcome");
    // The task behind that send finds no lease set for the client-hosted
    // context and reports the fact instead of dropping the message in silence.
    let outcome = tokio::time::timeout(Duration::from_secs(2), accepted.outcome.unwrap())
        .await
        .expect("the send task reports its outcome")
        .expect("the outcome channel is held open");
    assert_eq!(outcome, DeliveryOutcome::LocalLeaseSet);

    // The test takes every task slot for itself, so the next send meets a
    // definite local refusal rather than a success.
    let held: Vec<SendPermit> = std::iter::from_fn(|| session.try_reserve(8).ok()).collect();
    assert!(!held.is_empty());
    assert_eq!(
        host.send_message(&hash, &REMOTE, vec![0u8; 8]).admission,
        SendAdmission::Refused(SendRefusal::Overflow)
    );
    drop(held);

    // A payload larger than the whole budget can never be admitted, however
    // long it waits.
    assert_eq!(
        host.send_message(&hash, &REMOTE, vec![0u8; I2CP_MAX_SEND_BYTES + 1])
            .admission,
        SendAdmission::Refused(SendRefusal::Overflow)
    );

    // Once the session is gone its send channel is closed and nothing is sent.
    host.destroy_session(&hash);
    assert_eq!(
        host.send_message(&hash, &REMOTE, vec![0u8; 8]).admission,
        SendAdmission::Refused(SendRefusal::Unavailable)
    );
}

/// The option a real client sends carries the `i2cp.` prefix, as in
/// `i2cp.dontPublishLeaseSet`. Reading only the prefix-less name meant "publish
/// everything", so a hidden destination quietly became discoverable.
#[tokio::test]
async fn the_prefixed_dont_publish_option_is_honoured() {
    let host = test_host();
    let mut options = HashMap::new();
    options.insert("i2cp.dontPublishLeaseSet".to_string(), "true".to_string());
    let local = LocalDestination::generate();
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    host.create_session(&local.identity, &options, tx)
        .expect("session created");
    assert!(
        !host
            .registry
            .get(local.ident_hash())
            .expect("registered")
            .publish_leaseset,
        "the prefixed option hides the destination"
    );

    // The prefix-less alias is still accepted for the sake of older clients.
    let legacy_local = LocalDestination::generate();
    let mut legacy = HashMap::new();
    legacy.insert("dontPublishLeaseSet".to_string(), "true".to_string());
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    host.create_session(&legacy_local.identity, &legacy, tx)
        .expect("session created");
    assert!(!host
        .registry
        .get(legacy_local.ident_hash())
        .expect("registered")
        .publish_leaseset);

    // Without the option the destination publishes, which is the protocol's
    // default.
    let public_local = LocalDestination::generate();
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    host.create_session(&public_local.identity, &HashMap::new(), tx)
        .expect("session created");
    assert!(host
        .registry
        .get(public_local.ident_hash())
        .expect("registered")
        .publish_leaseset);
}

/// `inbound.length`, `outbound.length`, `inbound.quantity` and `outbound.quantity`
/// configure the session's destination pool instead of being silently ignored.
#[tokio::test]
async fn session_tunnel_options_configure_the_destination_pool() {
    let host = test_host();
    let mut options = HashMap::new();
    options.insert("inbound.length".to_string(), "2".to_string());
    options.insert("outbound.length".to_string(), "4".to_string());
    options.insert("inbound.quantity".to_string(), "1".to_string());
    options.insert("outbound.quantity".to_string(), "2".to_string());
    let local = LocalDestination::generate();
    let hash = *local.ident_hash();
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    host.create_session(&local.identity, &options, tx)
        .expect("session created");

    // Pool registration runs in a spawned task, so the test waits for the pool
    // to appear.
    let pool = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(pool) = host.pools.pool_of(&hash).await {
                break pool;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the destination pool is registered");
    let cfg = pool.config().await;
    assert_eq!(cfg.inbound_length, Some(2));
    assert_eq!(cfg.outbound_length, Some(4));
    assert_eq!(cfg.inbound_count, Some(1));
    assert_eq!(cfg.outbound_count, Some(2));

    // `quantity = 0` to be clamped to at least 1, so that a client cannot register
    // a zero-tunnel pool.
    let mut zero_opts = HashMap::new();
    zero_opts.insert("inbound.quantity".to_string(), "0".to_string());
    zero_opts.insert("outbound.quantity".to_string(), "0".to_string());
    let parsed = SessionOptions::from_mapping(&zero_opts);
    assert_eq!(parsed.inbound_count, Some(1));
    assert_eq!(parsed.outbound_count, Some(1));

    // The extended I2CP, SAM and BOB tunnel options are exercised here as well:
    // `lengthVariance`, `backupQuantity`, `reduceOnIdle`, `reduceIdleTime`,
    // `reduceQuantity` and the Proposal 168 bandwidth fields `m`, `r` and `l`.
    let mut ext = HashMap::new();
    ext.insert("inbound.lengthVariance".to_string(), "2".to_string());
    ext.insert("outbound.lengthVariance".to_string(), "9".to_string()); // Clamped to 3.
    ext.insert("inbound.backupQuantity".to_string(), "1".to_string());
    ext.insert("outbound.backupQuantity".to_string(), "7".to_string()); // Clamped to 4.
    ext.insert("i2cp.reduceOnIdle".to_string(), "true".to_string());
    ext.insert("i2cp.reduceIdleTime".to_string(), "120000".to_string());
    ext.insert("i2cp.reduceQuantity".to_string(), "2".to_string());
    ext.insert("i2cp.tunnel.bw.min".to_string(), "25".to_string());
    ext.insert("i2cp.tunnel.bw.req".to_string(), "80".to_string());
    ext.insert("i2cp.tunnel.bw.limit".to_string(), "200".to_string());
    let ext_parsed = SessionOptions::from_mapping(&ext);
    let applied = ext_parsed.pool_config(TunnelPoolConfig::default());
    assert_eq!(applied.inbound_length_variance, 2);
    assert_eq!(applied.outbound_length_variance, 3);
    assert_eq!(applied.inbound_backup_quantity, 1);
    assert_eq!(applied.outbound_backup_quantity, 4);
    assert_eq!(applied.reduce_on_idle, Some(true));
    assert_eq!(applied.reduce_idle_time_ms, Some(120_000));
    assert_eq!(applied.reduce_quantity, Some(2));
    let bw = applied.bandwidth_request.expect("valid prop168 request");
    assert_eq!(bw.min_kbps, Some(25));
    assert_eq!(bw.req_kbps, Some(80));
    assert_eq!(bw.limit_kbps, Some(200));

    // An invalid Proposal 168 relation (`m > r`) must be ignored rather than
    // turned into invalid wire records.
    ext.insert("i2cp.tunnel.bw.min".to_string(), "120".to_string());
    let bad_bw = SessionOptions::from_mapping(&ext);
    assert!(bad_bw.bandwidth_request.is_none());
}

/// Every lease rotation re-uploads the lease set under the **same** X25519 key, so
/// the destination context, together with every established ratchet session, the
/// remote-lease cache and the queues, must survive; only the lease set bytes
/// change.
#[tokio::test]
async fn a_rotated_leaseset_keeps_the_live_ratchet_session() {
    let host = test_host();
    let client = LocalDestination::generate();
    let identity = client.identity.clone();
    let hash = *identity.ident_hash();
    let key = (
        client.crypto_type,
        client.encryption_secret.to_bytes().to_vec(),
    );

    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    host.create_session(&identity, &HashMap::new(), tx)
        .expect("session created");

    let now = crate::dest::now_secs();
    let lease = |gw: u8, tid: u32| {
        i2p_core::ls2::Lease2::new([gw; 32], tid, (now + 600) as u32)
    };
    // The first upload installs the client's keys and its lease set.
    let ls2_v1 = client
        .build_ls2(&[lease(0x11, 1)], now as u32, 600)
        .expect("first ls2");
    host.host_lease_set(
        &identity,
        i2p_core::ls2::NETDB_STORE_TYPE_STANDARD_LEASESET2,
        &ls2_v1,
        std::slice::from_ref(&key),
    )
    .expect("first lease set hosted");
    let ctx = host.registry.get(&hash).expect("registered").ctx;

    // A remote peer now establishes an ECIES ratchet session with the
    // destination.
    let peer = LocalDestination::generate();
    let peer_local = LocalDestination::from_keys_with_padding(
        peer.signing_key.clone(),
        peer.encryption_secret.clone(),
        peer.crypto_type,
        peer.padding,
    );
    let mut peer_ctx = i2p_client::destination::DestinationContext::new(peer_local);
    assert!(peer_ctx.update_our_leases(&[lease(0x22, 2)], now));
    peer_ctx
        .publish_lease_set(now)
        .expect("peer publishes")
        .expect("peer publication due");
    peer_ctx
        .update_remote_leaseset(&ls2_v1, now)
        .expect("peer learns the client's set");
    let clove = |text: &[u8]| {
        i2p_crypto::ratchet_payload::PayloadBlock::GarlicClove(
            i2p_i2np::garlic::build_ecies_clove_body(
                &i2p_i2np::garlic::EciesDelivery::Local,
                10,
                7,
                (now + 60) as u32,
                text,
            ),
        )
    };
    let out = peer_ctx
        .plan_outgoing(&hash, &[clove(b"hello")], now)
        .expect("new session planned");
    {
        let mut hosted = ctx.lock().await;
        hosted
            .handle_incoming(&out.garlic_payload, now)
            .expect("new session accepted");
        // The outgoing reply is the New Session Reply, which establishes the
        // session from this side as well.
        hosted
            .plan_outgoing(peer.ident_hash(), &[clove(b"hi")], now)
            .expect("new session reply planned");
        assert!(
            hosted.sessions.is_established(&peer.encryption_public()),
            "the ratchet session is established before the rotation"
        );
    }

    // The rotation brings new leases under the same key.
    let ls2_v2 = client
        .build_ls2(&[lease(0x33, 3)], now as u32, 600)
        .expect("second ls2");
    assert_ne!(ls2_v1, ls2_v2);
    host.host_lease_set(
        &identity,
        i2p_core::ls2::NETDB_STORE_TYPE_STANDARD_LEASESET2,
        &ls2_v2,
        &[key],
    )
    .expect("rotated lease set hosted");

    let after = host.registry.get(&hash).expect("still registered").ctx;
    assert!(
        Arc::ptr_eq(&ctx, &after),
        "a rotation must not rebuild the destination context"
    );
    let guard = after.lock().await;
    assert_eq!(
        guard.published_lease_set(),
        Some(ls2_v2.as_slice()),
        "the new lease set is adopted"
    );
    assert!(
        guard.sessions.is_established(&peer.encryption_public()),
        "the live ratchet session survived the rotation"
    );
}

/// The same `CreateLeaseSet2` path still rebuilds the context when the client
/// has truly rotated its X25519 key, since a new key cannot inherit the old
/// ratchet state.
#[tokio::test]
async fn a_new_x25519_key_rebuilds_the_destination_context() {
    let host = test_host();
    let local = LocalDestination::generate();
    let identity = local.identity.clone();
    let hash = *identity.ident_hash();
    let now = crate::dest::now_secs();
    let lease = i2p_core::ls2::Lease2::new([0x11u8; 32], 1, (now + 600) as u32);

    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    host.create_session(&identity, &HashMap::new(), tx)
        .expect("session created");
    let first_key = (
        local.crypto_type,
        local.encryption_secret.to_bytes().to_vec(),
    );
    let first = local.build_ls2(&[lease], now as u32, 600).expect("ls2");
    host.host_lease_set(
        &identity,
        i2p_core::ls2::NETDB_STORE_TYPE_STANDARD_LEASESET2,
        &first,
        std::slice::from_ref(&first_key),
    )
    .expect("hosted");
    let ctx = host.registry.get(&hash).expect("registered").ctx;

    // The client re-uploads its lease set with a different encryption key.
    let mut rotated = LocalDestination::from_identity_external(
        identity.clone(),
        x25519_dalek::StaticSecret::random(),
    );
    rotated.crypto_type = local.crypto_type;
    let second_key = (
        rotated.crypto_type,
        rotated.encryption_secret.to_bytes().to_vec(),
    );
    let second = rotated
        .build_ls2(&[lease], now as u32, 600)
        .expect("ls2");
    host.host_lease_set(
        &identity,
        i2p_core::ls2::NETDB_STORE_TYPE_STANDARD_LEASESET2,
        &second,
        std::slice::from_ref(&second_key),
    )
    .expect("re-hosted");

    let after = host.registry.get(&hash).expect("registered").ctx;
    assert!(
        !Arc::ptr_eq(&ctx, &after),
        "a new key needs a fresh context"
    );
    assert_eq!(
        after.lock().await.local_encryption_public(),
        rotated.encryption_public()
    );
}

/// Once a session is past its task or byte budget it refuses the send instead of
/// spawning one more task.
#[test]
fn a_session_rejects_sends_past_its_admission_budget() {
    let session = SessionSends::new();
    let mut held = Vec::new();
    for _ in 0..I2CP_MAX_CONCURRENT_SENDS {
        held.push(session.try_reserve(1024).expect("within the limits"));
    }
    assert_eq!(session.in_flight(), I2CP_MAX_CONCURRENT_SENDS);
    assert_eq!(session.queued_bytes(), I2CP_MAX_CONCURRENT_SENDS * 1024);
    assert_eq!(session.try_reserve(1024).unwrap_err(), SendRejected::Busy);

    // A finished send gives back its slot and its bytes.
    drop(held.pop());
    assert_eq!(session.in_flight(), I2CP_MAX_CONCURRENT_SENDS - 1);
    drop(session.try_reserve(1024).expect("the slot is free again"));
    assert_eq!(
        session.queued_bytes(),
        (I2CP_MAX_CONCURRENT_SENDS - 1) * 1024
    );

    // A payload larger than the whole budget can never be admitted by waiting,
    // so it is refused before any permit is sought.
    let fresh = SessionSends::new();
    assert_eq!(
        fresh.try_reserve(I2CP_MAX_SEND_BYTES + 1).unwrap_err(),
        SendRejected::Oversized
    );
    let _whole = fresh
        .try_reserve(I2CP_MAX_SEND_BYTES)
        .expect("the whole budget still fits one payload");
    assert_eq!(fresh.queued_bytes(), I2CP_MAX_SEND_BYTES);
}

/// The clove used to be built once before the retry loop, so a late attempt handed
/// the tunnels a deadline that had already passed.
#[tokio::test]
async fn every_attempt_rebuilds_the_clove_with_a_fresh_deadline() {
    let session = SessionSends::new();
    let permit = session.try_reserve(16).expect("admitted");
    // Each attempt comes 40 s after the last, so a block built once before the
    // loop would carry an expiration of `BASE_NOW + 60`, which the third
    // attempt has already passed.
    let mut calls = 0u64;
    let mut now = move || {
        let at = BASE_NOW + 40 * calls;
        calls += 1;
        at
    };
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorder = seen.clone();
    let build = move |at: u64| {
        let block = crate::dest::data_message_block(&REMOTE, b"payload", at);
        if let i2p_crypto::ratchet_payload::PayloadBlock::GarlicClove(body) = &block {
            let clove = i2p_i2np::garlic::parse_ecies_clove(body).expect("clove body");
            recorder
                .lock()
                .unwrap()
                .push((at, u64::from(clove.expiration_secs)));
        }
        block
    };
    let mut attempts = 0u32;
    let mut send = move |_block| {
        attempts += 1;
        let fail = attempts < 3;
        async move {
            if fail {
                Err(anyhow!("no outbound tunnel"))
            } else {
                Ok(())
            }
        }
    };
    let outcome = send_with_retries(
        &permit,
        SendPolicy {
            attempts: 5,
            delay: Duration::from_millis(1),
            budget: Duration::from_secs(600),
        },
        &mut now,
        build,
        &mut send,
    )
    .await;
    assert!(
        matches!(outcome, SendOutcome::Sent { attempts: 3 }),
        "{outcome:?}"
    );

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    let horizon = u64::from(i2p_client::destination::CLOVE_EXPIRATION_SECS);
    for (at, expiration) in seen.iter() {
        assert_eq!(
            *expiration,
            at + horizon,
            "every attempt stamps its own deadline"
        );
        assert!(*expiration > *at, "a clove is never built already expired");
    }
    assert!(
        BASE_NOW + horizon < seen[2].0,
        "the third attempt happens after the first clove's deadline"
    );
}

/// Retries stop at the original clove deadline instead of running the full 25 x 3 s
/// schedule.
#[tokio::test]
async fn retries_stop_at_the_original_clove_deadline() {
    let session = SessionSends::new();
    let permit = session.try_reserve(16).expect("admitted");
    let started = std::time::Instant::now();
    let outcome = send_with_retries(
        &permit,
        SendPolicy {
            attempts: 100,
            delay: Duration::from_millis(20),
            budget: Duration::from_millis(60),
        },
        || BASE_NOW,
        |now| crate::dest::data_message_block(&REMOTE, b"payload", now),
        |_block| async { Err::<(), anyhow::Error>(anyhow!("no outbound tunnel")) },
    )
    .await;
    match outcome {
        SendOutcome::Expired { attempts, .. } => {
            assert!(attempts >= 1, "at least one attempt was made");
            assert!(attempts < 100, "the schedule was cut short ({attempts})");
        }
        other => panic!("expected Expired, got {other:?}"),
    }
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the loop stops at the deadline, not after the attempt limit"
    );
}
