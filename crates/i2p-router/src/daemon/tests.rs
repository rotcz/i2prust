use super::*;

/// Only `--daemonize` and `-d` ask the process to step into the background; any
/// other argument, or none at all, leaves it in the foreground.
#[test]
fn test_daemonize_flag_detection() {
    assert!(!daemonize_requested(std::iter::empty::<String>()));
    assert!(!daemonize_requested(
        ["--config".to_string(), "x".to_string()].into_iter()
    ));
    assert!(daemonize_requested(["-d".to_string()].into_iter()));
    assert!(daemonize_requested(["--daemonize".to_string()].into_iter()));
}

#[tokio::test]
async fn test_daemon_initial_state() {
    let daemon = Daemon::default();
    assert_eq!(daemon.status().await, DaemonStatus::Initializing);
}

#[tokio::test]
async fn test_daemon_status_transitions() {
    let daemon = Daemon::default();

    daemon.set_status(DaemonStatus::Starting).await;
    assert_eq!(daemon.status().await, DaemonStatus::Starting);

    daemon.mark_running().await;
    assert_eq!(daemon.status().await, DaemonStatus::Running);
    assert!(daemon.uptime().await.is_some());
}

#[tokio::test]
async fn test_shutdown_request() {
    // Nothing in this test signals completion, so `shutdown()` waits out the
    // whole `shutdown_timeout_secs`; under the production default of 90 s that
    // single wait dominated the suite, 90.08 s across 224 tests, and twice
    // looked like a hung run. One second walks the same path without the
    // spectacle.
    let daemon = Daemon::new(DaemonConfig {
        shutdown_timeout_secs: 1,
        ..DaemonConfig::default()
    });
    daemon.initialize().await.unwrap();
    daemon.mark_running().await;

    // A graceful shutdown is requested first.
    daemon.request_shutdown();
    daemon.wait_for_shutdown().await;

    // The shutdown routine then runs to completion.
    daemon.shutdown().await.unwrap();
    assert_eq!(daemon.status().await, DaemonStatus::Stopped);
}

/// A shutdown request made **before** anyone waits must still be seen, for
/// the earlier `Notify::notify_one` arrangement could park a late waiter
/// forever once its single permit had been consumed elsewhere; the daemon
/// test binary hung on exactly that, and the flag set by `request_shutdown`
/// remembers the request so that every waiter, early or late, returns.
#[tokio::test]
async fn shutdown_request_is_latched_for_late_waiters() {
    let daemon = Daemon::default();
    daemon.request_shutdown();
    // Two waiters in sequence: with a one-shot permit the second would never
    // return, while the latched flag releases both.
    daemon.wait_for_shutdown().await;
    daemon.wait_for_shutdown().await;
}

/// A waiter that began **before** the request is still woken when the
/// request arrives.
#[tokio::test]
async fn shutdown_request_wakes_an_existing_waiter() {
    let daemon = Daemon::default();
    let waiter = {
        let d = daemon.clone();
        tokio::spawn(async move { d.wait_for_shutdown().await })
    };
    tokio::task::yield_now().await;
    daemon.request_shutdown();
    tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
        .await
        .expect("wait_for_shutdown must return after request_shutdown")
        .expect("waiter task panicked");
}

#[tokio::test]
async fn daemon_graceful_then_immediate_shutdown_escalation() {
    let daemon = Daemon::default();
    assert!(!daemon.is_shutdown_requested());
    assert!(!daemon.is_immediate_shutdown());

    // The first signal asks only for a graceful shutdown.
    daemon.request_shutdown();
    assert!(daemon.is_shutdown_requested());
    assert!(!daemon.is_immediate_shutdown());

    // The second signal escalates to an immediate stop and wakes those waiting
    // on it.
    let waiter = {
        let d = daemon.clone();
        tokio::spawn(async move { d.wait_for_immediate_shutdown().await })
    };
    tokio::task::yield_now().await;
    daemon.request_immediate_shutdown();
    assert!(daemon.is_immediate_shutdown());
    tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
        .await
        .expect("wait_for_immediate_shutdown must wake")
        .expect("waiter task panicked");
}

#[tokio::test]
async fn test_router_context() {
    let daemon = Daemon::default();
    assert!(daemon.router_context().await.is_none());

    // A minimal router context is built for the test.
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let config = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, config);

    daemon.set_router_context(ctx.clone()).await;
    assert!(daemon.router_context().await.is_some());
}

#[tokio::test]
async fn test_daemon_status_is_active() {
    assert!(DaemonStatus::Starting.is_active());
    assert!(DaemonStatus::Running.is_active());
    assert!(!DaemonStatus::ShuttingDown.is_active());
    assert!(!DaemonStatus::Stopped.is_active());
    assert!(DaemonStatus::Stopped.is_stopped());
}

#[tokio::test]
async fn test_health_check_response() {
    let daemon = Daemon::default();
    daemon.mark_running().await;

    let status = daemon.status().await;
    assert_eq!(status, DaemonStatus::Running);

    let uptime = daemon.uptime().await;
    assert!(uptime.is_some());
}

/// The PID written in the file is matched by *identity* rather than by bare
/// existence: on 2026-11-11 a stale `i2p-rust.pid` still held 10796, a
/// number the operating system had long since handed to a `powershell`
/// process, and the old probe, which merely asked whether `tasklist`
/// mentioned that number, refused to start the router until someone deleted
/// the file by hand.
#[test]
fn test_identify_pid_recognises_own_process() {
    assert_eq!(identify_pid(std::process::id()), PidCheck::OurInstance);
}

/// A PID that belongs to nothing, as in the Windows invalid-parameter case,
/// must be reported as stale so the PID file can be overwritten rather than
/// blocking startup.
#[cfg(windows)]
#[test]
fn test_identify_pid_reports_free_pid_as_stale() {
    assert_eq!(identify_pid(0), PidCheck::Stale);
}

/// A live process with a different image name is a recycled PID, no longer
/// the router that once owned the number.
#[test]
fn test_image_identity_rejects_other_names() {
    let ours = our_image_name();
    let sep = std::path::MAIN_SEPARATOR;
    assert!(image_matches_ours(&format!("{sep}opt{sep}router{sep}{ours}")));
    assert!(!image_matches_ours("tasklist.exe"));
    assert!(!image_matches_ours(""));
}

#[test]
fn test_desired_nofile_limit_headroom() {
    assert_eq!(desired_nofile_limit(0), 16_384);
    assert_eq!(desired_nofile_limit(900), 16_384);
    assert_eq!(desired_nofile_limit(3000), 16_384);
    assert_eq!(desired_nofile_limit(10_000), 20_512);
}

/// End-to-end guard: a PID file naming a dead PID is overwritten with our
/// own PID instead of aborting startup. The value 4,000,000 lies above the
/// default Linux `pid_max` and never exists on any platform this runs on.
#[tokio::test]
async fn test_stale_pid_file_is_overwritten() {
    const DEAD_PID: u32 = 4_000_000;
    assert_eq!(identify_pid(DEAD_PID), PidCheck::Stale);

    let dir = std::env::temp_dir().join(format!("i2p-pid-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("i2p-rust.pid");
    std::fs::write(&path, DEAD_PID.to_string()).unwrap();

    let daemon = Daemon::new(DaemonConfig {
        pid_file: Some(path.clone()),
        ..Default::default()
    });
    daemon.write_pid_file(&path).await.unwrap();

    let written: u32 = std::fs::read_to_string(&path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(written, std::process::id());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Overwriting a PID file that names a live router would start a second instance on
/// the same data directory, so a refusal must leave the file byte-for-byte intact
/// and let the operator, not the router, decide what happens next.
#[tokio::test]
async fn test_live_pid_file_is_not_overwritten() {
    let live = std::process::id();
    let dir = std::env::temp_dir().join(format!("i2p-pid-live-test-{}", live));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("i2p-rust.pid");
    std::fs::write(&path, live.to_string()).unwrap();

    let daemon = Daemon::new(DaemonConfig {
        pid_file: Some(path.clone()),
        ..Default::default()
    });
    let err = daemon
        .write_pid_file(&path)
        .await
        .expect_err("a live PID file must block startup");
    assert!(
        err.to_string().contains("already running"),
        "unexpected error: {err}"
    );

    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert_eq!(on_disk.trim(), live.to_string());
    let _ = std::fs::remove_dir_all(&dir);
}

/// FreeBSD 15.0+ has no `procfs`, so `sysctl(KERN_PROC_PATHNAME)` is the
/// only way to match a PID against our image, and it must resolve our own
/// process without hesitation.
#[cfg(target_os = "freebsd")]
#[test]
fn test_freebsd_process_path_resolves_own_image() {
    let path = platform::freebsd_process_path(std::process::id()).expect("sysctl must resolve our image");
    assert!(image_matches_ours(&path), "unexpected image path: {path}");
}
