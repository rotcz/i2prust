//! The module manages the life of the I2P router daemon, from its first
//! signal to its last quiet persistence.
//!
//! It gathers the concerns that turn the router into a well-behaved
//! background process: graceful startup and shutdown with signal handling, a
//! PID file that gently discourages a second instance, process status
//! tracking through starting, running, stopping and stopped, a health check
//! endpoint for monitoring, and integration with `RouterContext` for state
//! management. Such a daemon can be managed by systemd, by the Windows
//! Service Manager, or run interactively when someone wishes to watch it
//! work.

use crate::context::RouterContext;

use anyhow::{anyhow, Result};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex, Notify};
use tracing::{error, info, warn};

/// This gathers the configuration for the daemon in one quiet place.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// When set, this is the path to the PID file.
    pub pid_file: Option<PathBuf>,
    /// This is the number of seconds granted to a graceful shutdown before it is
    /// declared overdue.
    pub shutdown_timeout_secs: u64,
    /// This says whether the health check HTTP endpoint should be enabled.
    pub health_check_enabled: bool,
    /// This is the port on which the health check HTTP endpoint listens.
    pub health_check_port: u16,
    /// This says whether a PID file should be written at startup.
    pub write_pid_file: bool,
}

/// This is true when the command line asks for backgrounding through
/// `--daemonize` or `-d`.
pub fn daemonize_requested<I: Iterator<Item = String>>(args: I) -> bool {
    args.into_iter().any(|a| a == "--daemonize" || a == "-d")
}

/// Backgrounds the process in the old `daemon(3)` manner: a fork, `setsid`,
/// a second fork so that no controlling terminal can ever be reacquired,
/// `chdir("/")`, `umask(022)`, and standard streams redirected to append to
/// `<log_dir>/router.out` and `<log_dir>/router.err` when a log directory
/// was given, or to `/dev/null` otherwise.
///
/// It MUST be called before the Tokio runtime exists, because `fork()` in a
/// multi-threaded process is unsound. Windows knows no `fork`, and there the
/// platform equivalent is a Windows service; this function is therefore an
/// explicit no-op that leaves the process in the foreground.
#[cfg(unix)]
#[path = "unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
#[cfg(not(any(unix, windows)))]
#[path = "fallback.rs"]
mod platform;

pub fn daemonize_process(log_dir: Option<&std::path::Path>) -> Result<()> {
    platform::daemonize_process(log_dir)
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            pid_file: None,
            // The data is flushed before the completion signal, as a live trace once
            // recorded with `final netdb saved ... elapsed_ms=319`, so this budget
            // bounds only *cleanup*. It is kept generous because the earlier 30 s was
            // exhausted on every stop, not by slow cleanup but by a completion signal
            // that was itself lost; see `signal_shutdown_complete`.
            shutdown_timeout_secs: 90,
            health_check_enabled: false,
            health_check_port: 7650,
            write_pid_file: true,
        }
    }
}

/// The daemon's status moves through these states as it lives its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonStatus {
    /// This is the initial state, before any startup has begun.
    Initializing,
    /// This state belongs to the router as it stirs into life.
    Starting,
    /// In this state the router is running normally, its work in steady motion.
    Running,
    /// In this state the router is shutting down, gathering what it must keep.
    ShuttingDown,
    /// In this state the router has stopped and its accounts are closed.
    Stopped,
}

impl DaemonStatus {
    #[allow(dead_code)] // It is retained for the unit-test API.
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Starting | Self::Running)
    }

    #[allow(dead_code)] // It is retained for the unit-test API.
    pub fn is_stopped(&self) -> bool {
        matches!(self, Self::Stopped)
    }
}

/// This is the I2P router daemon, which keeps the whole life of the router
/// process in its care from first breath to final persistence.
#[derive(Clone)]
pub struct Daemon {
    /// This is the configuration the daemon was given at birth.
    config: Arc<DaemonConfig>,
    /// This holds the current status of the daemon.
    status: Arc<Mutex<DaemonStatus>>,
    /// This notifier wakes those waiting for a shutdown signal.
    shutdown: Arc<Notify>,
    /// Latched shutdown request.
    ///
    /// `Notify::notify_one` stores at most one permit, so a request made before
    /// any waiter subscribed could be taken by a different waiter, or lost
    /// entirely when `notify_waiters` was used, leaving `wait_for_shutdown`
    /// blocked forever; `test_shutdown_request` hung for over a minute under
    /// parallel test load for exactly that reason. The flag makes the request
    /// durable, so every waiter, present or future, returns once it is set.
    shutdown_requested: Arc<std::sync::atomic::AtomicBool>,
    /// Immediate shutdown escalation, raised by a second Ctrl+C or SIGTERM or by
    /// a forced stop: it abandons the graceful wait for tunnel expiration and
    /// jumps straight to final NetDB and profile persistence before exit.
    immediate_shutdown: Arc<std::sync::atomic::AtomicBool>,
    immediate_notify: Arc<Notify>,
    /// This watch channel announces the completion of shutdown.
    shutdown_complete_tx: Arc<Mutex<Option<watch::Sender<bool>>>>,
    /// This reference to the router context is set once initialization has
    /// finished.
    router_ctx: Arc<Mutex<Option<RouterContext>>>,
    /// This timestamp records the router's start, when one has been recorded.
    started_at: Arc<Mutex<Option<std::time::Instant>>>,
}

impl Daemon {
    /// Creates a new daemon with the given configuration.
    pub fn new(config: DaemonConfig) -> Self {
        Self {
            config: Arc::new(config),
            status: Arc::new(Mutex::new(DaemonStatus::Initializing)),
            shutdown: Arc::new(Notify::new()),
            shutdown_requested: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            immediate_shutdown: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            immediate_notify: Arc::new(Notify::new()),
            shutdown_complete_tx: Arc::new(Mutex::new(None)),
            router_ctx: Arc::new(Mutex::new(None)),
            started_at: Arc::new(Mutex::new(None)),
        }
    }

    /// Creates a new daemon with the default configuration.
    #[allow(dead_code)] // It is kept in place.
    pub fn default() -> Self {
        Self::new(DaemonConfig::default())
    }

    /// Returns the current status of the daemon.
    pub async fn status(&self) -> DaemonStatus {
        *self.status.lock().await
    }

    /// Sets the daemon status.
    async fn set_status(&self, status: DaemonStatus) {
        *self.status.lock().await = status;
    }

    /// Records the router context for later reference.
    pub async fn set_router_context(&self, ctx: RouterContext) {
        *self.router_ctx.lock().await = Some(ctx);
    }

    /// Returns the router context, when one has been set.
    #[allow(dead_code)] // It is kept in place.
    pub async fn router_context(&self) -> Option<RouterContext> {
        self.router_ctx.lock().await.clone()
    }

    /// Returns how long the daemon has been running, when a start time is
    /// known.
    pub async fn uptime(&self) -> Option<Duration> {
        self.started_at.lock().await.map(|t| t.elapsed())
    }

    /// Initializes the daemon in quiet succession: it writes the PID file, sets
    /// up signal handlers, and redirects logs if they were configured.
    pub async fn initialize(&self) -> Result<()> {
        self.set_status(DaemonStatus::Starting).await;

        // The PID file is written first, so a second instance learns of us early.
        if self.config.write_pid_file {
            if let Some(pid_path) = &self.config.pid_file {
                self.write_pid_file(pid_path).await?;
            }
        }

        // The watch channel for shutdown completion is prepared.
        let (tx, _rx) = watch::channel(false);
        *self.shutdown_complete_tx.lock().await = Some(tx);

        info!("daemon initialized");
        Ok(())
    }

    /// Writes the PID file so that a second instance knows the place is taken.
    async fn write_pid_file(&self, path: &PathBuf) -> Result<()> {
        // A PID file blocks startup only when the PID inside it still belongs to
        // *this* router, for existence alone proves nothing now that PIDs are
        // recycled: on 2026-11-11 a stale file held 10796, a number the operating
        // system had since given to a `powershell` process, and although the old
        // probe, which merely asked whether a process with that number existed,
        // matched it, launch after launch was aborted with "another instance already
        // running" on a router that was not running at all.
        if path.exists() {
            let content = tokio::fs::read_to_string(path)
                .await
                .map_err(|e| anyhow!("failed to read PID file: {}", e))?;
            let pid_str = content.trim();
            if let Ok(pid) = pid_str.parse::<u32>() {
                match identify_pid(pid) {
                    PidCheck::OurInstance => {
                        return Err(anyhow!(
                            "PID file {} exists with running process PID={}. \
                             Is another instance already running?",
                            path.display(),
                            pid
                        ));
                    }
                    PidCheck::Stale => {
                        warn!(
                            "PID file {} holds PID={} but no live {} owns it \
                             (stale file or recycled PID). Overwriting.",
                            path.display(),
                            pid,
                            our_image_name()
                        );
                    }
                    PidCheck::Unidentified => {
                        // The process lives, yet it belongs to a user we may not inspect or to a
                        // system without procfs; starting blindly would risk a second router writing
                        // the same NetDB and keys, so the operator is left to decide.
                        return Err(anyhow!(
                            "PID file {} holds PID={}, which is alive but not \
                             inspectable (owned by another user or invisible to \
                             this platform). Refusing to overwrite it; remove \
                             the file if no router is running.",
                            path.display(),
                            pid
                        ));
                    }
                }
            }
        }

        // The parent directory is created if it does not yet exist.
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| anyhow!("failed to create PID file directory: {}", e))?;
        }

        // The current PID is written out.
        let pid = std::process::id();
        tokio::fs::write(path, pid.to_string())
            .await
            .map_err(|e| anyhow!("failed to write PID file: {}", e))?;

        info!(pid, path = %path.display(), "PID file written");
        Ok(())
    }

    /// Removes the PID file once shutdown has released it.
    async fn remove_pid_file(&self) {
        if let Some(pid_path) = &self.config.pid_file {
            if pid_path.exists() {
                if let Err(e) = tokio::fs::remove_file(pid_path).await {
                    warn!(path = %pid_path.display(), error = %e, "failed to remove PID file");
                } else {
                    info!(path = %pid_path.display(), "PID file removed");
                }
            }
        }
    }

    /// Marks the daemon as running and starts its uptime clock.
    pub async fn mark_running(&self) {
        *self.started_at.lock().await = Some(std::time::Instant::now());
        self.set_status(DaemonStatus::Running).await;
        info!("daemon is now running");
    }

    /// Requests a graceful shutdown.
    ///
    /// The call returns immediately, while the shutdown itself runs in the
    /// background at its own pace.
    pub fn request_shutdown(&self) {
        info!("shutdown requested");
        // The flag is latched first and the wake follows, so a waiter that checks
        // the flag after this store is certain to see `true`, while one already
        // parked is woken by `notify_waiters`.
        self.shutdown_requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.shutdown.notify_waiters();
    }

    /// Escalates to an immediate shutdown, skipping any remaining graceful wait
    /// for tunnels to drain, while NetDB and profiles are still saved cleanly.
    pub fn request_immediate_shutdown(&self) {
        info!("immediate shutdown requested");
        self.immediate_shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.immediate_notify.notify_waiters();
        self.request_shutdown();
    }

    /// This is true once a shutdown, graceful or immediate, has been requested.
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// This is true once an immediate shutdown escalation has been requested.
    pub fn is_immediate_shutdown(&self) -> bool {
        self.immediate_shutdown
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Waits for the immediate shutdown escalation signal.
    pub async fn wait_for_immediate_shutdown(&self) {
        if self.is_immediate_shutdown() {
            return;
        }
        self.immediate_notify.notified().await;
    }

    /// Waits for the shutdown signal.
    ///
    /// Returns at once when a shutdown was already requested, because the flag
    /// is latched in [`Self::request_shutdown`].
    pub async fn wait_for_shutdown(&self) {
        if self.shutdown_requested.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        self.shutdown.notified().await;
    }

    /// Performs a graceful shutdown of the daemon.
    ///
    /// The method sets the daemon status to `ShuttingDown`, asks `RouterContext`
    /// to shut down if one is available, waits for the shutdown timeout or for
    /// the completion signal, removes the PID file, and finally sets the status
    /// to `Stopped`.
    pub async fn shutdown(&self) -> Result<()> {
        self.set_status(DaemonStatus::ShuttingDown).await;
        info!("daemon shutting down");

        // The router context, if present, is asked to shut down first.
        if let Some(ctx) = self.router_ctx.lock().await.as_ref() {
            ctx.request_shutdown();
            info!("router context shutdown requested");
        }

        // A deadline is set for the shutdown timeout, so completion and timeout can
        // race without either waiting forever.
        let timeout = Duration::from_secs(self.config.shutdown_timeout_secs);
        let deadline = tokio::time::Instant::now() + timeout;

        // The task then waits for the shutdown completion signal or for the
        // deadline, whichever comes first.
        let rx = {
            let guard = self.shutdown_complete_tx.lock().await;
            guard.as_ref().map(|tx| tx.subscribe())
        };

        if let Some(mut rx) = rx {
            // The completion signal may already have been emitted before this
            // subscription, since the router signals as soon as its tasks stop; the
            // inversion of signal order once made the 30 s timeout fire on every
            // shutdown. `changed()` would then never fire, so the current value is
            // inspected first.
            if !*rx.borrow_and_update() {
                tokio::select! {
                    result = rx.changed() => {
                        if result.is_ok() && *rx.borrow() {
                            info!("shutdown completed gracefully");
                        }
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        warn!("shutdown timed out after {}s", self.config.shutdown_timeout_secs);
                    }
                }
            } else {
                info!("shutdown completed gracefully");
            }
        } else {
            tokio::time::sleep(timeout).await;
        }

        // The wait is over, and the PID file is removed.
        self.remove_pid_file().await;

        self.set_status(DaemonStatus::Stopped).await;
        info!("daemon stopped");
        Ok(())
    }

    /// Signals that shutdown is complete.
    ///
    /// `send_replace` is used because `watch::Sender::send` fails and leaves the
    /// value untouched when nobody is subscribed yet, which is exactly the usual
    /// case here: `shutdown()` subscribes only after this call. A live run
    /// measured the consequence, with the completion swallowed and every stop
    /// still waiting out the full `shutdown_timeout_secs`.
    pub async fn signal_shutdown_complete(&self) {
        let guard = self.shutdown_complete_tx.lock().await;
        if let Some(tx) = guard.as_ref() {
            tx.send_replace(true);
        }
    }

    /// Runs a health check HTTP endpoint.
    ///
    /// A simple HTTP endpoint lets monitoring tools check whether the daemon is
    /// alive and in good health.
    pub async fn run_health_check(&self) -> Result<()> {
        if !self.config.health_check_enabled {
            return Ok(());
        }

        let port = self.config.health_check_port;
        let daemon = self.clone();

        tokio::spawn(async move {
            let addr = format!("127.0.0.1:{}", port);
            let listener = match tokio::net::TcpListener::bind(&addr).await {
                Ok(l) => l,
                Err(e) => {
                    error!(port, error = %e, "failed to bind health check endpoint");
                    return;
                }
            };
            info!(addr = %addr, "health check endpoint started");

            const MAX_HEALTH_CONCURRENT: usize = 16;
            const HEALTH_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_HEALTH_CONCURRENT));

            loop {
                match listener.accept().await {
                    Ok((mut stream, _)) => {
                        let Ok(permit) = std::sync::Arc::clone(&sem).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let daemon = daemon.clone();
                        tokio::spawn(async move {
                            use tokio::io::AsyncWriteExt;
                            let _permit = permit;

                            let status = daemon.status().await;
                            let uptime = daemon.uptime().await.map(|d| d.as_secs()).unwrap_or(0);

                            let (http_status, body) = match status {
                                DaemonStatus::Running => (
                                    "200 OK",
                                    format!(
                                        "{{\"status\":\"running\",\"uptime_secs\":{}}}",
                                        uptime
                                    ),
                                ),
                                DaemonStatus::Starting => (
                                    "503 Service Unavailable",
                                    r#"{"status":"starting"}"#.to_string(),
                                ),
                                DaemonStatus::ShuttingDown => (
                                    "503 Service Unavailable",
                                    r#"{"status":"shutting_down"}"#.to_string(),
                                ),
                                DaemonStatus::Stopped => (
                                    "503 Service Unavailable",
                                    r#"{"status":"stopped"}"#.to_string(),
                                ),
                                DaemonStatus::Initializing => (
                                    "503 Service Unavailable",
                                    r#"{"status":"initializing"}"#.to_string(),
                                ),
                            };

                            let response = format!(
                                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                http_status,
                                body.len(),
                                body
                            );

                            let _ = tokio::time::timeout(
                                HEALTH_WRITE_TIMEOUT,
                                stream.write_all(response.as_bytes()),
                            )
                            .await;
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "health check accept error");
                    }
                }
            }
        });

        Ok(())
    }
}

/// This describes the outcome of checking a PID recorded in an existing PID
/// file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PidCheck {
    /// A live process that is this router, running our image name, owns the PID.
    OurInstance,
    /// Nothing lives at that PID any more, or an unrelated program does.
    Stale,
    /// Here a live process exists that we are not allowed to inspect.
    Unidentified,
}

/// Returns the file name of our own executable, the identity against which a
/// PID is matched.
fn our_image_name() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "i2p-router".to_string())
}

/// This is true when an executable path reported by the operating system names
/// this router's own image.
fn image_matches_ours(image_path: &str) -> bool {
    let Some(name) = std::path::Path::new(image_path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
    else {
        return false;
    };
    if cfg!(windows) {
        name.eq_ignore_ascii_case(&our_image_name())
    } else {
        name == our_image_name()
    }
}

/// Decides whether `pid` is this router, something else, or unknowable.
///
/// The PID-file guard needs all three answers, because refusing to start on
/// a recycled PID leaves a router stuck, while starting twice over a live
/// instance corrupts the data directory.
fn identify_pid(pid: u32) -> PidCheck {
    platform::identify_pid(pid)
}

/// Computes the target soft `RLIMIT_NOFILE` from `session_max` with headroom for
/// listeners, local clients (HTTP, SOCKS, I2CP, SAM, BOB and the web console) and
/// files.
pub fn desired_nofile_limit(session_max: usize) -> u64 {
    (session_max as u64)
        .saturating_mul(2)
        .saturating_add(512)
        .max(16_384)
}

/// Raises the process soft `RLIMIT_NOFILE` on Unix to the headroom that
/// `session_max` needs, clamped to the hard limit and logs the effective
/// `(soft, hard)` limits; on Windows or when `getrlimit` fails it returns `None`.
pub fn raise_nofile_limit(session_max: usize) -> Option<(u64, u64)> {
    platform::raise_nofile_limit(session_max)
}

#[cfg(test)]
mod tests;
