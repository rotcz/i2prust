//! A shared bidirectional pump that carries bytes between a client socket and an
//! I2P stream.
//!
//! The HTTP and SOCKS proxies, SAM and BOB all ferry bytes between a TCP socket and
//! a `Stream`, and formerly each of them read at most 8 KiB in one pass every 20
//! ms: a nominal ceiling of 400 KiB/s per connection, with as much as 20 ms of
//! added latency on every burst, while a slow write towards the local socket held
//! the opposite direction of the same loop still.
//!
//! This implementation instead wakes on [`Stream::read_notify`] and moves up to
//! `READ_CHUNK` bytes per wake-up, arming a timer only for the idle budgets that
//! are actually set. It stops reading the client socket once `send_buffer` holds
//! [`SEND_HIGH_WATERMARK`] bytes and resumes on [`Stream::write_notify`], so a
//! destination that drains slowly throttles the client through TCP backpressure
//! instead of letting our memory grow. It writes towards the client from a pending
//! buffer inside the `select!` (an `AsyncWrite::write` of a slice is cancel-safe),
//! so a slow local write no longer stops the upload direction; it releases both
//! queues when the local socket dies mid-transfer, because nothing queued can be
//! delivered any more; it ends the transfer as soon as an optional [`DeliverHook`]
//! says the application message is complete, instead of waiting for the peer's FIN
//! (HTTP response framing); and it resets the stream when it gives up on it,
//! whether from an idle budget or a dead client socket, while handing every bridge
//! a [`StreamLease`] that ends a stream the caller abandoned on an early `?`.

use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use i2p_streaming::stream::{Stream, StreamStatus, SEND_HIGH_WATERMARK, SYN_COALESCE_MS};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// This constant gives the bytes moved per wake-up. The former pump read 8192
/// bytes once every 20 ms tick, which capped a single connection at 400 KiB/s;
/// this wider stride retires that ceiling.
pub(crate) const READ_CHUNK: usize = 64 * 1024;

/// This structure holds the two read buffers belonging to a single pump run.
///
/// The HTTP proxy serves every request of a keep-alive connection from one instance
/// rather than allocating and zeroing `2 x READ_CHUNK` bytes afresh for each
/// request; one-shot tunnels receive a fresh pair from [`pump`]. The window indices
/// live in the pump loop itself, so a later run never reads what an earlier one
/// left behind.
pub(crate) struct PumpBuffers {
    sock_buf: Vec<u8>,
    app_buf: Vec<u8>,
}

impl PumpBuffers {
    pub(crate) fn new() -> Self {
        Self {
            sock_buf: vec![0u8; READ_CHUNK],
            app_buf: vec![0u8; READ_CHUNK],
        }
    }
}

impl Default for PumpBuffers {
    fn default() -> Self {
        Self::new()
    }
}

/// This span is the longest the pump sleeps when no idle budget is armed. Every
/// armed budget, whether the client idle timeout, the response budget or the
/// post-EOF drain, wakes the loop at its own exact deadline instead of the former
/// 100 ms polling tick, which woke every transfer ten times a second for the whole
/// life of the connection. The value only bounds how late a *new* deadline can be
/// noticed when it is armed from inside an already-running wait, a case the
/// notifies already cover.
const UNTIMED_WAKE: Duration = Duration::from_secs(3600);

/// This window bounds how long the response may keep flowing after the client
/// closed its sending half. The reference HTTP tunnel waits up to 30 s for the peer
/// after the browser socket reaches EOF; the former 3 s limit cut a
/// `printf request | nc` session off while the SYN or its SYN-ACK was still making
/// its way through a tunnel.
const EOF_DRAIN_WINDOW: Duration = Duration::from_secs(30);

/// This function returns the anchor instant for [`EOF_DRAIN_WINDOW`]: once the
/// client half-closes its write side (`eof_at`), silence is counted from whichever
/// happened later, the half-close itself or the most recent byte delivered from
/// the peer.
#[inline]
fn eof_drain_anchor(eof_at: Instant, last_progress: Instant) -> Instant {
    eof_at.max(last_progress)
}

/// The verdict that the pump's inactivity check has reached.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Inactivity {
    /// The transfer goes on.
    Running,
    /// The request/response budget expired before a single byte had been delivered,
    /// and nothing has moved in the other direction either.
    NoResponse,
    /// Some bytes flowed, and then the stream fell silent in the middle of a body.
    Stalled,
}

/// Picks the budget that applies and compares it with how long the pump has been
/// silent; `delivered` is what the pump has already written to the client, so the
/// request/response budget covers the phase before the first byte and the stall
/// budget covers everything after it.
///
/// The two phases read **different clocks**. Before the first delivered byte the
/// request is still being sent, so bytes moving in either direction count as
/// liveness, and a slow upload must not be cut off while it is still moving; the
/// reference HTTP client tunnel leaves the read side of its connection untimed
/// for exactly this reason, its default read timeout set to -1 "so that large
/// POSTs won't timeout on the read side". Once a byte has reached the browser,
/// only delivery counts: that is the "the browser has seen nothing for 60 s"
/// condition, and it must not be masked by an upload that keeps trickling.
pub(crate) fn inactivity(
    delivered: usize,
    since_delivered: Duration,
    since_any_progress: Duration,
    first_byte_timeout: Option<Duration>,
    body_idle_timeout: Option<Duration>,
) -> Inactivity {
    let (budget, silent_for) = if delivered == 0 {
        (first_byte_timeout, since_any_progress)
    } else {
        (body_idle_timeout, since_delivered)
    };
    match budget {
        Some(budget) if silent_for >= budget => {
            if delivered == 0 {
                Inactivity::NoResponse
            } else {
                Inactivity::Stalled
            }
        }
        _ => Inactivity::Running,
    }
}

/// This structure gathers the idle budgets of one pump run, all `None` for a plain
/// tunnel such as SAM, BOB or SOCKS, which the reference leaves untimed; the
/// absolute-URI proxy and the `CONNECT` tunnel pass real budgets.
#[derive(Debug, Default, Clone, Copy)]
pub struct PumpOptions {
    /// This budget governs the request phase, until the first byte reaches the
    /// client.
    pub first_byte_timeout: Option<Duration>,
    /// This budget governs the response phase, from the first delivered byte
    /// onwards.
    pub body_idle_timeout: Option<Duration>,
    /// This option sets the browser-socket failsafe of the reference HTTP proxy,
    /// after which a client that has fallen silent is let go.
    pub client_idle_timeout: Option<Duration>,
}

/// A `DeliverHook` is called with the bytes just written towards the client; a
/// return of `true` means the caller has seen the complete application message, so
/// the pump stops there. The HTTP proxy uses it for the end-of-body detector.
///
/// The callback is `Send` because the HTTP and SOCKS listeners spawn the pump
/// future.
pub type DeliverHook<'a> = &'a mut (dyn FnMut(&[u8]) -> bool + Send);

/// This structure records what a single pump run did, kept for the caller's logs
/// and metrics.
#[derive(Debug, Default, Clone, Copy)]
pub struct PumpOutcome {
    /// This count records the bytes the run delivered to the client socket.
    pub delivered: usize,
    /// This count records the bytes the run read from the client socket.
    pub sent: usize,
    /// The destination went silent in the middle of a body (see `inactivity`).
    pub stalled: bool,
    /// No response byte arrived within the first-byte budget, so the request phase
    /// timed out; this is a different failure from a stall in mid-body and is
    /// counted apart from it.
    pub no_response: bool,
    /// The client has fallen silent beyond its browser-read failsafe.
    pub client_idle: bool,
    /// The delivery hook saw the whole message, so the transfer ended on the last
    /// body byte rather than on the stream's FIN.
    pub completed: bool,
    /// This field holds the bytes already taken out of the stream that were *not*
    /// written to the client when the hook ended the transfer; they lie past the
    /// message boundary, so a keep-alive caller must not reuse the stream.
    pub undelivered: usize,
    /// This field records the measured silence when the run ended on an idle budget.
    pub idle_secs: u64,
}

/// The transfer is over and the peer must learn of it: nothing queued in either
/// direction can be delivered any more, so the stream is reset rather than closed,
/// with a signed `RST` when it had a send id. A `close()` would keep retransmitting
/// into the dead tunnel and could still flush the abandoned request.
fn reset_stream(stream: &Arc<StdMutex<Stream>>) {
    if let Ok(mut st) = stream.lock() {
        st.reset();
    }
}

/// A `StreamLease` is an RAII owner of one bridge stream.
///
/// Every bridge opens a stream and then does a few fallible things with the local
/// socket before the pump starts: the `200 Connection established` line, the SOCKS
/// reply, the SAM or BOB status line. Each of those `?` used to leave the stream in
/// `New`, `Connecting` or `Open`, and nothing ever closed it; the reaper only drops
/// terminal streams, so it stayed in `StreamingDestination.streams` for the
/// lifetime of the router. The lease ends that on the way out of *any* scope:
/// [`StreamLease::close_graceful`] when the transaction ended normally,
/// [`StreamLease::into_pool`] when the stream is parked for keep-alive reuse, and
/// [`StreamLease::mark_abort`] when the transfer failed so that `Drop` resets it.
///
/// `Drop` itself resets a stream that never got its SYN-ACK (`send_stream_id ==
/// 0`): closing one keeps retransmitting the `SYN` for the whole budget and can
/// still flush a request the caller abandoned. An established stream is closed
/// gracefully, so the peer receives its `FIN`.
pub struct StreamLease {
    /// The stream lives here until it is handed over to the caller, after which this
    /// is `None`.
    stream: Option<Arc<StdMutex<Stream>>>,
    /// This flag records whether the transfer failed: when true, `Drop` resets the
    /// stream instead of closing it.
    abort: bool,
}

impl StreamLease {
    pub fn new(stream: Arc<StdMutex<Stream>>) -> Self {
        Self {
            stream: Some(stream),
            abort: false,
        }
    }

    /// This field keeps the stream itself for the pump and for status checks.
    pub fn handle(&self) -> &Arc<StdMutex<Stream>> {
        self.stream.as_ref().expect("stream lease already released")
    }

    /// Hands the stream over without touching its state, so that the HTTP proxy can
    /// park it for keep-alive reuse (`IdleStreamPool::put`).
    pub fn into_pool(mut self) -> Arc<StdMutex<Stream>> {
        self.stream.take().expect("stream lease already released")
    }

    /// Ends the stream in the normal way, so the peer is told with a `FIN`.
    pub fn close_graceful(mut self) {
        if let Some(stream) = self.stream.take() {
            if let Ok(mut st) = stream.lock() {
                st.close();
            }
        }
    }

    /// Marks the transfer as failed, so that `Drop` sends a `RST` instead of a
    /// `FIN`.
    pub fn mark_abort(&mut self) {
        self.abort = true;
    }
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        let Some(stream) = self.stream.take() else {
            return;
        };
        let Ok(mut st) = stream.lock() else {
            return;
        };
        if st.status.is_terminal() {
            return;
        }
        if self.abort || st.send_stream_id == 0 {
            st.reset();
        } else {
            st.close();
        }
    }
}

/// This predicate decides whether the client's half of the connection can be
/// closed without throwing away what it has already written.
///
/// A `close()` on a `New` stream takes it straight to `Closed`: a `SYN` still
/// sitting in the coalescing window (`Stream::open`) never leaves, and the request
/// written with it is lost. Every later state keeps the buffered payload and sends
/// the `FIN` only after the handshake and the send queue drain
/// (`Stream::check_close_complete`), so only a `New` stream that still holds bytes
/// has to wait for its `SYN`.
fn close_ready(st: &Stream) -> bool {
    st.status != StreamStatus::New || st.send_buffered_bytes() == 0
}

/// Pumps bytes in both directions until the stream terminates, the client socket
/// dies, an idle budget expires or `on_deliver` reports the message complete.
///
/// Giving up, whether through an idle budget or a dead client socket, resets the
/// stream so that no bridge ever leaves one `Open` for a reaper that only drops
/// terminal streams.
pub async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    stream: &Arc<StdMutex<Stream>>,
    opts: PumpOptions,
    on_deliver: Option<DeliverHook<'_>>,
) -> Result<PumpOutcome>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffers = PumpBuffers::new();
    pump_with_buffers(&mut buffers, reader, writer, stream, opts, on_deliver).await
}

/// [`pump`] with caller-owned buffers, so that a keep-alive connection reuses them
/// across its requests.
pub(crate) async fn pump_with_buffers<R, W>(
    buffers: &mut PumpBuffers,
    reader: &mut R,
    writer: &mut W,
    stream: &Arc<StdMutex<Stream>>,
    opts: PumpOptions,
    mut on_deliver: Option<DeliverHook<'_>>,
) -> Result<PumpOutcome>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (read_notify, write_notify) = {
        let st = stream
            .lock()
            .map_err(|_| anyhow::anyhow!("stream lock poisoned"))?;
        (st.read_notify(), st.write_notify())
    };
    let started = Instant::now();
    let sock_buf = &mut buffers.sock_buf;
    // Bytes taken out of the stream and not yet accepted by the client socket; they
    // are written from inside the `select!` so that a slow writer does not stop the
    // upload direction.
    let app_buf = &mut buffers.app_buf;
    let mut app_off = 0usize;
    let mut app_len = 0usize;
    let mut need_flush = false;
    let mut socket_eof = false;
    let mut eof_at: Option<Instant> = None;
    let mut outcome = PumpOutcome::default();
    let mut last_progress = started;
    let mut last_activity = started;
    let mut last_client_byte = started;
    // The run ended on an idle budget rather than on the transfer's own end, so the
    // stream has to be reset rather than closed.
    let mut gave_up = false;
    // The client closed its sending half. Our `FIN` waits until `close()` can no
    // longer drop the request, and the peer keeps `EOF_DRAIN_WINDOW` to answer.
    let mut close_requested = false;
    let mut close_sent = false;
    tracing::debug!("pump: started");
    loop {
        // The browser-socket failsafe of the reference HTTP proxy: a client that has
        // sent nothing for the failsafe interval gets its connection closed, exactly
        // where the reference's socket read deadline fires.
        if let Some(cap) = opts.client_idle_timeout {
            if last_client_byte.elapsed() >= cap {
                outcome.client_idle = true;
                gave_up = true;
                break;
            }
        }
        match inactivity(
            outcome.delivered,
            last_progress.elapsed(),
            last_activity.elapsed(),
            opts.first_byte_timeout,
            opts.body_idle_timeout,
        ) {
            Inactivity::Running => {}
            Inactivity::NoResponse => {
                outcome.idle_secs = last_activity.elapsed().as_secs();
                outcome.no_response = true;
                gave_up = true;
                break;
            }
            Inactivity::Stalled => {
                outcome.stalled = true;
                outcome.idle_secs = last_progress.elapsed().as_secs();
                gave_up = true;
                break;
            }
        }
        // After a client half-close (`SHUT_WR`), wait up to `EOF_DRAIN_WINDOW` of
        // *inactivity* from the peer rather than a fixed wall-clock cap measured from
        // `eof_at`: a large download whose client closed its write half after sending
        // the request must keep draining while bytes are still arriving.
        if eof_at.is_some_and(|at| eof_drain_anchor(at, last_progress).elapsed() >= EOF_DRAIN_WINDOW)
        {
            break;
        }
        // The client said goodbye, but the handshake may still be in flight or the
        // request may still sit in the coalescing window, and `close()` now would
        // drop it (`close_ready`).
        if close_requested && !close_sent {
            if let Ok(mut st) = stream.lock() {
                if close_ready(&st) {
                    st.close();
                    close_sent = true;
                }
            }
        }
        // Flush the previous burst before taking more; this is never done inside the
        // `select!`, because `AsyncWrite::flush` is not cancel-safe.
        if need_flush {
            if let Err(e) = writer.flush().await {
                reset_stream(stream);
                return Err(e.into());
            }
            need_flush = false;
        }
        // Refill the delivery window and take the upload backlog in one
        // `stream.lock()`: both feed the same `select!`, pending download and
        // backpressure alike, and the second acquisition was pure overhead. The
        // lock is never held across an await.
        let (refilled, buffered) = {
            let mut st = stream
                .lock()
                .map_err(|_| anyhow::anyhow!("stream lock poisoned"))?;
            let buffered = st.send_buffered_bytes();
            let refilled = if app_off == app_len {
                app_off = 0;
                let got = st.read_some(&mut app_buf[..]);
                // The peer's `FIN` ends its direction even though the stream is
                // only `Closing` until that `FIN` is acknowledged; waiting for a
                // terminal state kept the client socket open past the stream's end.
                Some((got, got == 0 && (st.status.is_terminal() || st.is_read_closed())))
            } else {
                None
            };
            (refilled, buffered)
        };
        if let Some((got, ended)) = refilled {
            app_len = got;
            // Nothing else can arrive, so the pump stops immediately instead of ticking out
            // the drain window.
            if ended {
                break;
            }
        }
        let backpressured = buffered >= SEND_HIGH_WATERMARK;
        let can_read = !socket_eof && !backpressured;
        let can_write = app_off < app_len;
        // Wake exactly when the next armed budget expires instead of every 100 ms:
        // a slow browser used to cost one wake-up per transfer per tick for the
        // whole download.
        let idle_deadline = opts.client_idle_timeout.map(|cap| last_client_byte + cap);
        let response_deadline = if outcome.delivered == 0 {
            opts.first_byte_timeout.map(|budget| last_activity + budget)
        } else {
            opts.body_idle_timeout.map(|budget| last_progress + budget)
        };
        let drain_deadline = eof_at.map(|at| eof_drain_anchor(at, last_progress) + EOF_DRAIN_WINDOW);
        // A close that is still waiting for the stream's own coalescing timer to emit
        // its `SYN` is not covered by a notify, so the check is repeated on the same
        // window the stream uses, and the FIN is not held up for the whole drain
        // window.
        let close_deadline = (close_requested && !close_sent)
            .then(|| Instant::now() + Duration::from_millis(SYN_COALESCE_MS));
        let next_wake = [idle_deadline, response_deadline, drain_deadline, close_deadline]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or_else(|| Instant::now() + UNTIMED_WAKE);
        tokio::select! {
            res = reader.read(&mut sock_buf[..]), if can_read => {
                match res {
                    Ok(0) => {
                        socket_eof = true;
                        if eof_at.is_none() {
                            eof_at = Some(Instant::now());
                        }
                        // The FIN waits for the handshake: closing a stream whose
                        // SYN is still in flight, or still in the coalescing
                        // window, dropped the request.
                        close_requested = true;
                    }
                    Err(e) => {
                        // An explicit socket error (`RST`) is not a clean
                        // half-close: nothing can be delivered to this client, and
                        // the stream must be reset at once instead of waiting out
                        // the EOF drain window.
                        reset_stream(stream);
                        return Err(e.into());
                    }
                    Ok(n) => {
                        if let Ok(mut st) = stream.lock() {
                            st.send(&sock_buf[..n]);
                        }
                        // Bytes moving towards the destination keep the request/response
                        // budget alive (see `inactivity`).
                        outcome.sent += n;
                        let now = Instant::now();
                        last_activity = now;
                        last_client_byte = now;
                    }
                }
            }
            written = writer.write(&app_buf[app_off..app_len]), if can_write => {
                match written {
                    Ok(0) => {
                        reset_stream(stream);
                        return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
                    }
                    Ok(n) => {
                        app_off += n;
                        outcome.delivered += n;
                        let now = Instant::now();
                        last_progress = now;
                        // The local client socket just accepted bytes,
                        // proving that the client is actively reading a download; the
                        // browser-read failsafe is kept from killing multi-hour transfers over
                        // slow I2P tunnels.
                        last_client_byte = now;
                        if app_off == app_len {
                            need_flush = true;
                        }
                        // The hook sees exactly the bytes the client
                        // received; what follows a complete message, whether a pipelined response
                        // or a trailer of garbage, is not this transaction's.
                        let end = match on_deliver.as_mut() {
                            Some(hook) => hook(&app_buf[app_off - n..app_off]),
                            None => false,
                        };
                        if end {
                            outcome.completed = true;
                            outcome.undelivered = app_len - app_off;
                            need_flush = true;
                            break;
                        }
                    }
                    Err(e) => {
                        // The client socket is gone, so what is queued is released rather than held
                        // until the stream is reaped.
                        reset_stream(stream);
                        return Err(e.into());
                    }
                }
            }
            _ = read_notify.notified(), if !can_write => {}
            // A backpressured writer and a pending client-side close both wait for the
            // stream to change: the window freed, a SYN-ACK, or the FIN acknowledged.
            _ = write_notify.notified(), if backpressured || (close_requested && !close_sent) => {}
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_wake)) => {}
        }
    }
    if gave_up {
        // An idle budget expired, so neither side is going to move again; the
        // stream is reset here rather than left in `Open` for a reaper that only
        // looks at terminal streams.
        reset_stream(stream);
    }
    if need_flush {
        if let Err(e) = writer.flush().await {
            reset_stream(stream);
            return Err(e.into());
        }
    }
    tracing::debug!(
        delivered = outcome.delivered,
        sent = outcome.sent,
        stalled = outcome.stalled,
        client_idle = outcome.client_idle,
        completed = outcome.completed,
        "pump: finished"
    );
    Ok(outcome)
}

#[cfg(test)]
mod tests;
