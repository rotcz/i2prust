//! The SSU2 session registry, the core.
//!
//! It gathers the session management rules the protocol requires:
//!
//! - On the server side, routing by connID unmasks bytes 0..8 with the
//!   header mask drawn from `own_intro` over the window `buf+(len-24)`,
//!   which `unmask_conn_id` performs before the lookup.
//! - A registry keyed both by connID and by IdentHash follows the rule that
//!   a new session for an already-known IdentHash **replaces** the old one
//!   and inherits its send queue.
//!
//! The module stays pure and transport-agnostic: the UDP layer, integrated,
//! supplies the datagrams and drives the lookup.

use crate::wire::header_mask;
use std::collections::{HashMap, VecDeque};

/// Sessions that own a queued-payload send queue, so that a replacement
/// session entering the registry under an already-known IdentHash can
/// inherit the waiting payloads as the protocol rule requires.
pub trait SendQueueOwner {
    fn drain_send_queue(&mut self) -> VecDeque<Vec<u8>>;
    fn accept_send_queue(&mut self, queue: VecDeque<Vec<u8>>);
}

/// One registry entry, holding a session together with the connID under which it is registered.
#[derive(Debug)]
pub struct SessionEntry<S> {
    pub conn_id: u64,
    pub session: S,
}

/// The session registry, keyed both by connID and by IdentHash.
#[derive(Debug)]
pub struct SessionRegistry<S> {
    next_id: u64,
    by_conn: HashMap<u64, u64>,
    by_hash: HashMap<[u8; 32], u64>,
    entries: HashMap<u64, SessionEntry<S>>,
}

impl<S: SendQueueOwner> Default for SessionRegistry<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: SendQueueOwner> SessionRegistry<S> {
    pub fn new() -> Self {
        Self {
            next_id: 0,
            by_conn: HashMap::new(),
            by_hash: HashMap::new(),
            entries: HashMap::new(),
        }
    }

    /// Registers a session under its connID while no IdentHash is known yet.
    pub fn insert(&mut self, conn_id: u64, session: S) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.by_conn.insert(conn_id, id);
        self.entries.insert(id, SessionEntry { conn_id, session });
        id
    }

    /// Registers a session under its connID and its IdentHash.
    pub fn insert_with_hash(&mut self, conn_id: u64, ident_hash: [u8; 32], session: S) -> u64 {
        let id = self.insert(conn_id, session);
        self.by_hash.insert(ident_hash, id);
        id
    }

    /// Registers a session by router hash: any existing session with the same
    /// IdentHash is replaced, its old connID deregistered, and its send queue
    /// moved onto the new session, whose entry id is returned.
    pub fn add_by_router_hash(
        &mut self,
        conn_id: u64,
        ident_hash: [u8; 32],
        mut session: S,
    ) -> u64 {
        if let Some(old_id) = self.by_hash.remove(&ident_hash) {
            if let Some(old) = self.entries.remove(&old_id) {
                self.by_conn.remove(&old.conn_id);
                let mut old_session = old.session;
                let queue = old_session.drain_send_queue();
                session.accept_send_queue(queue);
            }
        }
        self.insert_with_hash(conn_id, ident_hash, session)
    }

    pub fn by_conn(&self, conn_id: u64) -> Option<&S> {
        self.by_conn
            .get(&conn_id)
            .and_then(|id| self.entries.get(id).map(|e| &e.session))
    }

    /// Every routing connID that is currently registered.
    pub fn conn_ids(&self) -> Vec<u64> {
        self.by_conn.keys().copied().collect()
    }

    /// Writes the same list as [`Self::conn_ids`] into a caller-owned buffer, so
    /// the maintenance tick can reuse one allocation across every shard instead of
    /// allocating once per shard every 100 ms.
    pub fn conn_ids_into(&self, out: &mut Vec<u64>) {
        out.clear();
        out.extend(self.by_conn.keys().copied());
    }

    pub fn by_conn_mut(&mut self, conn_id: u64) -> Option<&mut S> {
        self.by_conn
            .get(&conn_id)
            .and_then(|id| self.entries.get_mut(id).map(|e| &mut e.session))
    }

    pub fn by_hash(&self, ident_hash: &[u8; 32]) -> Option<&S> {
        self.by_hash
            .get(ident_hash)
            .and_then(|id| self.entries.get(id).map(|e| &e.session))
    }

    pub fn by_hash_mut(&mut self, ident_hash: &[u8; 32]) -> Option<&mut S> {
        self.by_hash
            .get(ident_hash)
            .and_then(|id| self.entries.get_mut(id).map(|e| &mut e.session))
    }

    pub fn remove_by_conn(&mut self, conn_id: u64) -> Option<S> {
        let id = self.by_conn.remove(&conn_id)?;
        let entry = self.entries.remove(&id)?;
        if let Some(hash) = self
            .by_hash
            .iter()
            .find_map(|(h, i)| (*i == id).then_some(*h))
        {
            self.by_hash.remove(&hash);
        }
        Some(entry.session)
    }

    pub fn remove_by_hash(&mut self, ident_hash: &[u8; 32]) -> Option<S> {
        let id = self.by_hash.remove(ident_hash)?;
        let entry = self.entries.remove(&id)?;
        self.by_conn.remove(&entry.conn_id);
        Some(entry.session)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Extracts the still-masked connID from a wire datagram and unmasks it
/// with the server's intro key, taking bytes 0..8 and XORing them with the
/// mask drawn from the window `buf+(len-24)`.
///
/// The result is `None` when the datagram is too short to contain the mask
/// windows.
pub fn unmask_conn_id(own_intro: &[u8; 32], datagram: &[u8]) -> Option<u64> {
    if datagram.len() < 24 {
        return None;
    }
    let mask = header_mask(
        own_intro,
        &datagram[datagram.len() - 24..datagram.len() - 12]
            .try_into()
            .ok()?,
    );
    Some(u64::from_le_bytes(datagram[..8].try_into().ok()?) ^ u64::from_le_bytes(mask))
}

#[cfg(test)]
mod tests;
