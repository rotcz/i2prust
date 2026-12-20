//! Cancellation handle for outbound work admitted on behalf of one client session.
//!
//! SAM session sockets and SOCKS UDP associations hand a clone of their
//! [`SendCancel`] to every task they start. When the session ends, the handle is
//! cancelled and the task drops its payload instead of finishing a send that nobody
//! can receive, closing gap in which no task lifetime existed and nothing freed the
//! payload on close.

use std::sync::Arc;

use tokio::sync::watch;

/// One client session's cancellation signal.
///
/// Cloning shares the same signal; [`Self::cancel`] flips it once and it stays
/// set. A cancelled handle never becomes usable again, and a new session
/// receives a new handle, which is what ties the work to a session
/// *generation*.
#[derive(Debug, Clone)]
pub struct SendCancel {
    closed: Arc<watch::Sender<bool>>,
}

impl Default for SendCancel {
    fn default() -> Self {
        Self::new()
    }
}

impl SendCancel {
    pub fn new() -> Self {
        Self {
            closed: Arc::new(watch::channel(false).0),
        }
    }

    /// Reports whether the session that owns this handle has ended.
    pub fn is_cancelled(&self) -> bool {
        *self.closed.borrow()
    }

    /// Ends the session, a fact that every admitted task will observe on its
    /// next poll.
    pub fn cancel(&self) {
        self.closed.send_replace(true);
    }

    /// Resolves when the owning session ends, or immediately if it has already
    /// ended.
    pub async fn cancelled(&self) {
        let mut changed = self.closed.subscribe();
        loop {
            if *changed.borrow_and_update() {
                return;
            }
            if changed.changed().await.is_err() {
                // Because the sender lives inside this handle, the watch cannot
                // close while the future still holds `self`; even so, a closed
                // channel is treated as a cancellation rather than as an error.
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests;
