//! The address book keeps the router's local naming: a hand-edited
//! `hosts.txt` for names one has chosen oneself, and a set of subscriptions
//! that refresh the wider book in the background.
//!
//! Three long-standing conventions shape the behaviour:
//! - The router-embedded book reads `hosts.txt` lines of the form
//!   `name.i2p=base64destination`, skips `.b32.i2p` keys, requires every key
//!   to contain `.i2p`, lets the first entry win, and lets a changed
//!   non-DSA destination update the existing host.
//! - The naming services lowercase names, fall back from `www.` to the bare
//!   name, strip the `.i2p.alt` suffix (RFC 9476), and accept alias values
//!   such as `name.i2p=other.i2p` as "jump" links.
//! - A subscription list holds one URL per line in `subscriptions.txt`;
//!   refreshes are conditional GETs (ETag and Last-Modified) repeated on a
//!   slow periodic schedule.
//!
//! The files under `<data_dir>/addressbook/` are few, and each has one task:
//! - `hosts.txt`: the user's local names, highest in priority and never
//!   rewritten by the router;
//! - `subscriptions.txt`: subscription URLs, one per line, with `#`
//!   introducing comments;
//! - `published.txt`: the merged output of the downloaded subscriptions,
//!   written after each refresh and read on load, with the local files
//!   re-applied on top so that deleting a local name takes effect at once;
//! - `_published/<key>.txt` and `<key>.meta`: the raw subscription downloads
//!   and their ETag and Last-Modified bookkeeping.
//!
//! Subscription fetching goes through the hosted destination's streaming
//! stack, a minimal HTTP GET over an I2P stream, as described under
//! [`spawn_subscriptions`].

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use i2p_core::identity::IdentityEx;
use i2p_streaming::{Stream, StreamStatus};

use crate::streaming::SharedStreaming;

/// The ceiling on alias hops taken when following `name.i2p=other.i2p`
/// links, so that an overlong or circular chain cannot keep the lookup
/// wandering.
const MAX_ALIAS_HOPS: usize = 4;
/// The published initial update timeout is three minutes; the embedded book
/// holds its first fetch to roughly that delay, waiting until its tunnel
/// pools are ready, because a round attempted earlier is wasted and charges
/// a subscription host such as `stats.i2p` for nothing.
const INITIAL_FETCH_DELAY_SECS: u64 = 180;
/// The published retry step, in minutes: every consecutive failed round
/// multiplies it, so the next delay is the retry count times this step.
const CONTINIOUS_RETRY_MINS: u64 = 5;
/// The published retry ceiling: once this many consecutive rounds have
/// failed in full, the interval jumps to the twelve-hour cap held by
/// `CONTINIOUS_MAX_UPDATE_MINS`.
const CONTINIOUS_MAX_RETRIES: u64 = 10;
/// The upper bound on the retry interval, in minutes: the slowest pace a
/// struggling subscription is asked to keep.
const CONTINIOUS_MAX_UPDATE_MINS: u64 = 720;
/// The published request timeout, in seconds, after which an individual
/// subscription fetch is abandoned.
const FETCH_TIMEOUT_SECS: u64 = 120;
/// A defensive ceiling for a downloaded hosts.txt, set at two mebibytes;
/// public books are ordinarily well under one mebibyte.
const MAX_FETCH_BYTES: usize = 2 * 1024 * 1024;
/// The base cooldown after a subscription host asks us to back off (HTTP
/// 429 or 503), six hours in all; it doubles on each repeated hit up to
/// [`THROTTLE_COOLDOWN_MAX_SECS`].
///
/// A per-destination throttle is not lifted by a fifteen-minute
/// `Retry-After`: one live router watched `stats.i2p` answer 429 to every
/// address-book round for hours while its own rounds returned every twenty
/// to forty-seven minutes. The cooldown is persisted in the per-URL meta
/// file, so a restart cannot quietly bypass it.
const THROTTLE_COOLDOWN_BASE_SECS: u64 = 6 * 3600;
/// The upper bound on the cooldown of a single throttled URL, twenty-four
/// hours, past which the escalation stops.
const THROTTLE_COOLDOWN_MAX_SECS: u64 = 24 * 3600;
/// The shortest cooldown the book accepts, even when the server sends a
/// smaller `Retry-After`; honouring a value such as `900` literally would
/// keep the ban hot and invite another refusal.
const THROTTLE_COOLDOWN_MIN_SECS: u64 = 3600;
/// How often the watcher examines the modification times of the local
/// files, in seconds, so that edits are noticed without a restart.
const WATCH_INTERVAL_SECS: u64 = 15;
/// The subdirectory under the address book that holds the raw downloads and
/// their metadata.
const SUBDIR: &str = "_published";

/// One entry of the address book, whose value may be a destination or an
/// alias.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)] // IdentityEx is by far the common variant, and the enum is short-lived.
pub enum EntryValue {
    /// The full destination decoded from the value written on the file's line.
    Destination(IdentityEx),
    /// An alias of the form `name.i2p=other.i2p`, the "jump" link that hands
    /// another name back to the caller.
    Alias(String),
}

impl EntryValue {
    fn to_line_value(&self) -> String {
        match self {
            EntryValue::Destination(d) => i2p_core::i2p_base64::encode(d.to_bytes()),
            EntryValue::Alias(a) => a.clone(),
        }
    }
}

#[derive(Clone, Debug)]
struct Entry {
    value: EntryValue,
}

/// The result of looking a name up in the address book.
#[allow(clippy::large_enum_variant)] // IdentityEx is the dominant variant, and boxing it would ripple through the lookup chain.
pub enum Resolved {
    /// The name maps to a full destination known to the book.
    Destination(IdentityEx),
    /// The name maps, possibly through one or more aliases, to another name
    /// that the caller's own resolution chain must handle, such as a `b32`
    /// name, a `b33` name, or a base64 destination.
    Name(String),
}

/// The modification times last observed for the local address-book sources,
/// kept together so that a change to any of them can be noticed.
///
/// `deleted.txt` belongs to the comparison as well, so that a deletion made
/// from the console, or a hand edit to the ban list, takes effect without
/// touching a hosts file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mtimes {
    /// The modification time of `addressbook/hosts.txt`.
    local: Option<SystemTime>,
    /// The modification time of the legacy `<data_dir>/hosts.txt`.
    legacy: Option<SystemTime>,
    /// The modification time of `addressbook/deleted.txt`, the ban list.
    deleted: Option<SystemTime>,
}

impl Mtimes {
    /// Reads the current modification times of the three files.
    fn read(dir: &Path) -> Self {
        let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
        Self {
            local: mtime(&dir.join("hosts.txt")),
            legacy: dir.parent().and_then(|p| mtime(&p.join("hosts.txt"))),
            deleted: mtime(&dir.join("deleted.txt")),
        }
    }
}

/// A local address book instance, shared by the lookup closure and by the
/// subscription and watcher tasks.
#[derive(Clone)]
pub struct AddressBook {
    dir: PathBuf,
    map: Arc<StdMutex<HashMap<String, Entry>>>,
    /// The modification times last observed for the local sources (see [`Mtimes`]).
    mtimes: Arc<StdMutex<Mtimes>>,
    /// Woken by [`AddressBook::request_refresh`] when the console button is
    /// pressed: the subscription loop sleeps on this notification instead of on
    /// a bare timer, so a manual refresh need not wait out the interval.
    refresh: Arc<tokio::sync::Notify>,
}

impl AddressBook {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            map: Arc::new(StdMutex::new(HashMap::new())),
            mtimes: Arc::new(StdMutex::new(Mtimes {
                local: None,
                legacy: None,
                deleted: None,
            })),
            refresh: Arc::new(tokio::sync::Notify::new()),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The number of names currently loaded in the book.
    pub fn len(&self) -> usize {
        self.map.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// Loads, or reloads, every local source and returns the number of names
    /// that remain.
    ///
    /// The precedence runs from lowest to highest: `published.txt`, the merged
    /// subscription output, then `<data_dir>/hosts.txt` of the older layout, and
    /// finally `addressbook/hosts.txt`, which carries the address-book layout
    /// and wins over all.
    pub fn load(&self) -> usize {
        let mut map: HashMap<String, Entry> = HashMap::new();
        if let Ok(content) = std::fs::read_to_string(self.dir.join("published.txt")) {
            insert_all(&mut map, parse_hosts_txt(&content), false);
        }
        if let Some(parent) = self.dir.parent() {
            if let Ok(content) = std::fs::read_to_string(parent.join("hosts.txt")) {
                insert_all(&mut map, parse_hosts_txt(&content), true);
            }
        }
        if let Ok(content) = std::fs::read_to_string(self.dir.join("hosts.txt")) {
            insert_all(&mut map, parse_hosts_txt(&content), true);
        }
        // Names matching an entry of `deleted.txt`, where globs are allowed, are
        // removed from every source, so that no subscription can resurrect them;
        // this is the ban list behind the console's delete semantics.
        let deleted = read_deleted(&self.dir);
        if !deleted.is_empty() {
            map.retain(|name, _| !deleted.iter().any(|p| deleted_match(p, name)));
        }
        let n = map.len();
        if let Ok(mut g) = self.map.lock() {
            *g = map;
        }
        self.update_mtimes();
        n
    }

    fn update_mtimes(&self) {
        if let Ok(mut g) = self.mtimes.lock() {
            *g = Mtimes::read(&self.dir);
        }
    }

    /// Re-reads the local files when their modification times have changed,
    /// bringing user edits in without a restart; returns true when a reload
    /// actually happened.
    pub fn reload_if_changed(&self) -> bool {
        let now = Mtimes::read(&self.dir);
        let changed = match self.mtimes.lock() {
            Ok(g) => *g != now,
            Err(_) => true,
        };
        if changed {
            self.load();
        }
        changed
    }

    /// Resolves a name through the address book: the name is lowercased, the
    /// `.i2p.alt` suffix is stripped, a leading `www.` is retried without its
    /// prefix, and aliases are followed up to [`MAX_ALIAS_HOPS`] times; the
    /// result is `None` when the book has no opinion on the name.
    pub fn resolve(&self, name: &str) -> Option<Resolved> {
        if let Some(r) = self.resolve_normalized(name) {
            return Some(r);
        }
        let stripped = name.trim().to_ascii_lowercase();
        if let Some(rest) = stripped.strip_prefix("www.") {
            if !rest.is_empty() {
                return self.resolve_normalized(rest);
            }
        }
        None
    }

    fn resolve_normalized(&self, name: &str) -> Option<Resolved> {
        let original = normalize(name);
        if original.is_empty() {
            return None;
        }
        let mut cur = original.clone();
        for _ in 0..MAX_ALIAS_HOPS {
            let entry = self.map.lock().ok().and_then(|m| m.get(&cur).cloned());
            match entry {
                None => {
                    // The name is absent from the book, so an alias target is handed back to
                    // the caller's chain, while an unknown original name means the book has no
                    // opinion at all.
                    return if cur == original {
                        None
                    } else {
                        Some(Resolved::Name(cur))
                    };
                }
                Some(Entry {
                    value: EntryValue::Destination(d),
                }) => return Some(Resolved::Destination(d)),
                Some(Entry {
                    value: EntryValue::Alias(next),
                }) => {
                    let next = normalize(&next);
                    if next.is_empty() || next == cur {
                        return None; // An empty alias or a loop back to the same name resolves to nothing.
                    }
                    cur = next;
                }
            }
        }
        // The hop limit is reached, so the last name is passed on for the caller's chain to try.
        Some(Resolved::Name(cur))
    }

    /// Merges the downloaded subscription files into `published.txt` and
    /// reloads the book; older files are taken first and each newer fetch
    /// overwrites the duplicates of older ones. The new total name count is
    /// returned.
    pub fn merge_subscriptions(&self, subs: &[(u64, String)]) -> Result<usize> {
        std::fs::create_dir_all(self.dir.join(SUBDIR))?;
        let mut ordered = subs.to_vec();
        ordered.sort_by_key(|(fetched, _)| *fetched);
        let mut merged: HashMap<String, EntryValue> = HashMap::new();
        for (_, content) in &ordered {
            for (name, value) in parse_hosts_txt(content) {
                merged.insert(name, value);
            }
        }
        let mut names: Vec<&String> = merged.keys().collect();
        names.sort();
        let mut out = String::from(
            "# i2p-rs address book — merged subscription output (regenerated on every refresh)\n",
        );
        for name in names {
            out.push_str(name);
            out.push('=');
            out.push_str(&merged[name].to_line_value());
            out.push('\n');
        }
        std::fs::write(self.dir.join("published.txt"), out)?;
        Ok(self.load())
    }

    /// Reports whether the name resolves inside the book itself, whether to a
    /// destination or through an alias chain.
    pub fn known(&self, name: &str) -> bool {
        self.resolve_normalized(name).is_some()
    }

    /// Reports whether `name` already maps to exactly this jump target, given
    /// either as a full base64 destination or as a `xxx.b32.i2p` name.
    pub fn record_matches(&self, name: &str, jump: &str) -> bool {
        let Some(entry_hash) = self.entry_hash(name) else {
            return false;
        };
        hash_of_jump(jump) == Some(entry_hash)
    }

    /// The routing hash of a book entry, taken from the destination identity or
    /// from a `*.b32.i2p` alias target, following alias chains as needed.
    fn entry_hash(&self, name: &str) -> Option<[u8; 32]> {
        let mut cur = normalize(name);
        for _ in 0..MAX_ALIAS_HOPS {
            let entry = self.map.lock().ok().and_then(|m| m.get(&cur).cloned())?;
            match entry.value {
                EntryValue::Destination(d) => return Some(*d.ident_hash()),
                EntryValue::Alias(next) => {
                    let next = normalize(&next);
                    if let Some(h) = hash_of_b32_name(&next) {
                        return Some(h);
                    }
                    if next.is_empty() || next == cur {
                        return None;
                    }
                    cur = next;
                }
            }
        }
        None
    }

    /// Adds or replaces a jump link, as an address helper would: the
    /// `name=value` line is appended to, or substituted in, the local
    /// `addressbook/hosts.txt`, which holds the highest priority among the
    /// sources, and the file is replaced atomically before the map is reloaded.
    /// The `value` is a full base64 destination or a `xxx.b32.i2p` name.
    pub fn insert_address(&self, name: &str, value: &str) -> bool {
        let name = normalize(name);
        if name.is_empty() || !name.contains(".i2p") || name.ends_with(".b32.i2p") {
            return false; // A `.b32.i2p` key is skipped, as the published host-file rule requires.
        }
        if value.trim().is_empty() {
            return false;
        }
        let value = if value.to_ascii_lowercase().ends_with(".b32.i2p") {
            value.trim().to_ascii_lowercase()
        } else {
            value.trim().to_string()
        };
        if hash_of_jump(&value).is_none() {
            return false; // The value is neither a well-formed destination nor a b32 name.
        }
        let path = self.dir.join("hosts.txt");
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        let mut out = String::with_capacity(existing.len() + 128);
        let mut replaced = false;
        for line in existing.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with(';') {
                if let Some((key, _)) = trimmed.split_once('=') {
                    if normalize(key) == name {
                        out.push_str(&format!("{name}={value}\n"));
                        replaced = true;
                        continue;
                    }
                }
            }
            out.push_str(line);
            out.push('\n');
        }
        if !replaced {
            out.push_str(&format!("{name}={value}\n"));
        }
        if std::fs::create_dir_all(&self.dir).is_err() {
            return false;
        }
        let tmp = self.dir.join("hosts.txt.tmp");
        if std::fs::write(&tmp, out.as_bytes()).is_err() {
            return false;
        }
        if std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        // An explicit add lifts any `deleted.txt` ban for the name, following the
        // console's add semantics.
        let _ = self.remove_deleted(&name);
        self.load();
        true
    }

    /// Removes a name from the local `hosts.txt`, as console management does,
    /// and bans it through `deleted.txt` so that no subscription can bring it
    /// back; returns true when a line was actually removed.
    pub fn remove_address(&self, name: &str) -> bool {
        let name = normalize(name);
        if name.is_empty() {
            return false;
        }
        let path = self.dir.join("hosts.txt");
        let Ok(existing) = std::fs::read_to_string(&path) else {
            return false;
        };
        let mut out = String::with_capacity(existing.len());
        let mut removed = false;
        for line in existing.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with(';') {
                if let Some((key, _)) = trimmed.split_once('=') {
                    if normalize(key) == name {
                        removed = true;
                        continue;
                    }
                }
            }
            out.push_str(line);
            out.push('\n');
        }
        if !removed {
            return false;
        }
        let tmp = self.dir.join("hosts.txt.tmp");
        if std::fs::write(&tmp, out.as_bytes()).is_err() {
            return false;
        }
        if std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        let _ = self.add_deleted(&name);
        self.load();
        true
    }

    /// Appends a ban entry to `deleted.txt`, doing nothing when the entry is
    /// already present.
    fn add_deleted(&self, name: &str) -> Result<()> {
        let name = normalize(name);
        if name.is_empty() {
            return Ok(());
        }
        let path = self.dir.join("deleted.txt");
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        if existing
            .lines()
            .any(|l| l.trim().eq_ignore_ascii_case(&name))
        {
            return Ok(());
        }
        let mut out = existing;
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&name);
        out.push('\n');
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join("deleted.txt.tmp");
        std::fs::write(&tmp, out.as_bytes())?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Drops a name from `deleted.txt` when it is explicitly re-added.
    fn remove_deleted(&self, name: &str) -> Result<()> {
        let name = normalize(name);
        let path = self.dir.join("deleted.txt");
        let Ok(existing) = std::fs::read_to_string(&path) else {
            return Ok(());
        };
        let mut out = String::with_capacity(existing.len());
        let mut changed = false;
        for line in existing.lines() {
            if line.trim().eq_ignore_ascii_case(&name) {
                changed = true;
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        if !changed {
            return Ok(());
        }
        let tmp = self.dir.join("deleted.txt.tmp");
        std::fs::write(&tmp, out.as_bytes())?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Asks the subscription task to refresh at once, as the console button
    /// does.
    pub fn request_refresh(&self) {
        self.refresh.notify_one();
    }

    /// Sleeps for `secs`, waking early when a manual refresh is requested.
    async fn sleep_or_refresh(&self, secs: u64) {
        let sleep = tokio::time::sleep(Duration::from_secs(secs));
        tokio::pin!(sleep);
        tokio::select! {
            _ = &mut sleep => {}
            _ = self.refresh.notified() => {
                tracing::info!("addressbook: manual refresh requested");
            }
        }
    }

    /// A snapshot of every known name for the console, each value rendered as
    /// it would appear in `hosts.txt`.
    pub fn entries(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .map
            .lock()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.value.to_line_value()))
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    }

    /// Returns `(total_in_book, total_matching_filter, page_entries)` for the
    /// console without base64-encoding destinations outside the requested page
    /// when no value match is required.
    pub fn entries_page(
        &self,
        filter: &str,
        offset: usize,
        limit: usize,
    ) -> (usize, usize, Vec<(String, String)>) {
        let Ok(map) = self.map.lock() else {
            return (0, 0, Vec::new());
        };
        let count = map.len();
        let filter_lower = filter.to_ascii_lowercase();
        if filter_lower.is_empty() {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let page = keys
                .into_iter()
                .skip(offset)
                .take(limit)
                .filter_map(|k| map.get(k).map(|e| (k.clone(), e.value.to_line_value())))
                .collect();
            return (count, count, page);
        }
        // Defer value base64-encoding until either the name fails to match or
        // the entry falls within the requested page.
        let mut matched: Vec<(&String, Option<String>)> = Vec::new();
        for (k, entry) in map.iter() {
            if k.to_ascii_lowercase().contains(&filter_lower) {
                matched.push((k, None));
            } else {
                let val = entry.value.to_line_value();
                if val.to_ascii_lowercase().contains(&filter_lower) {
                    matched.push((k, Some(val)));
                }
            }
        }
        matched.sort_by(|a, b| a.0.cmp(b.0));
        let total_count = matched.len();
        let page = matched
            .into_iter()
            .skip(offset)
            .take(limit)
            .filter_map(|(k, rendered)| {
                let val = rendered.or_else(|| map.get(k).map(|e| e.value.to_line_value()))?;
                Some((k.clone(), val))
            })
            .collect();
        (count, total_count, page)
    }

    /// The subscription URLs from the configuration value and from
    /// `subscriptions.txt`, each paired with the Unix time of its last
    /// successful fetch (zero when it has never succeeded), for the console.
    pub fn subscription_status(&self, config_value: &str) -> Vec<(String, u64)> {
        subscription_urls(self, config_value)
            .into_iter()
            .map(|url| {
                let fetched = load_meta(self, &url).fetched_secs;
                (url, fetched)
            })
            .collect()
    }
}

/// Normalizes a hosts.txt key by trimming it, lowercasing it, and stripping
/// the RFC 9476 `.i2p.alt` suffix.
fn normalize(name: &str) -> String {
    let n = name.trim().to_ascii_lowercase();
    match n.strip_suffix(".i2p.alt") {
        Some(stripped) => stripped.to_string(),
        None => n,
    }
}

/// Loads the entries of `deleted.txt`: one name or glob per line, stored in
/// lowercase, with `#` starting a comment.
fn read_deleted(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("deleted.txt"))
        .map(|c| {
            c.lines()
                .map(|l| l.trim().to_ascii_lowercase())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect()
        })
        .unwrap_or_default()
}

/// Matches a name against a glob entry of `deleted.txt`: the pattern must
/// cover the whole name, `*` stands for any run of characters, and every
/// other character, dots included, is taken literally.
fn deleted_match(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return name == pattern;
    }
    let mut cursor = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if !name[cursor..].starts_with(part) {
                return false;
            }
            cursor += part.len();
        } else if idx == parts.len() - 1 {
            let rest = &name[cursor..];
            return rest.len() >= part.len() && rest.ends_with(part);
        } else {
            let Some(pos) = name[cursor..].find(part) else {
                return false;
            };
            cursor += pos + part.len();
        }
    }
    true
}

/// The routing hash of a jump target, given either as a full base64
/// destination carrying any I2P identity or as a `xxx.b32.i2p` name.
fn hash_of_jump(jump: &str) -> Option<[u8; 32]> {
    if let Some(h) = hash_of_b32_name(jump) {
        return Some(h);
    }
    let bytes = i2p_core::i2p_base64::decode(jump.trim()).ok()?;
    if let Some(identity) = IdentityEx::from_bytes(&bytes) {
        return Some(*identity.ident_hash());
    }
    if bytes.len() == 32 {
        let mut h = [0u8; 32];
        h.copy_from_slice(&bytes);
        return Some(h);
    }
    None
}

/// Decodes a `xxx.b32.i2p` name into its 32-byte routing hash.
fn hash_of_b32_name(name: &str) -> Option<[u8; 32]> {
    let label = name.trim().to_ascii_lowercase();
    let label = label.strip_suffix(".b32.i2p")?;
    let bytes = i2p_core::blinding::base32_decode(label).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&bytes);
    Some(h)
}

fn insert_all(
    map: &mut HashMap<String, Entry>,
    entries: Vec<(String, EntryValue)>,
    overwrite: bool,
) {
    for (name, value) in entries {
        if overwrite || !map.contains_key(&name) {
            map.insert(name, Entry { value });
        }
    }
}

/// Parses the body of a hosts.txt file, honouring both the host-file rules
/// and alias entries.
///
/// - Lines beginning with `#` or `;` are comments, `#` also starts an
///   inline comment, and empty lines are skipped.
/// - Each remaining line is `name.i2p=value`; keys are lowercased, keys
///   ending in `.b32.i2p` are skipped under the published rule, and every
///   key must contain `.i2p`.
/// - A value that is a full base64 destination becomes
///   [`EntryValue::Destination`]; a value that contains `.i2p` but is not a
///   destination becomes an alias, resolved through the caller's chain; a
///   value that is neither is dropped.
/// - Base64 values are validated by the published length rule: the base64
///   string is 516 to 616 characters long (516 being the standard 387-byte
///   identity) and `len % 4 != 1`, since a remainder of one marks an invalid
///   base64 tail; the decoded bytes must then parse as an identity.
/// - When a key repeats, the **last** entry wins within one file, as though
///   each line overwrote the previous value in a map.
pub fn parse_hosts_txt(content: &str) -> Vec<(String, EntryValue)> {
    let mut out: Vec<(String, EntryValue)> = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = normalize(name);
        if name.is_empty() || !name.contains(".i2p") || name.ends_with(".b32.i2p") {
            continue;
        }
        // An inline comment begins at `#` in the value, and the text from there on
        // is discarded.
        let value = match value.find('#') {
            Some(pos) => value[..pos].trim(),
            None => value.trim(),
        };
        if value.is_empty() {
            continue;
        }
        // A full destination is recognised by the published length rule: the
        // base64 *string* is 516 to 616 characters long, 516 being the standard
        // 387-byte identity, and `len % 4 != 1`, since a remainder of one marks an
        // invalid base64 tail.
        let mut entry: Option<EntryValue> = None;
        let vlen = value.len();
        if (516..=616).contains(&vlen) && vlen % 4 != 1 {
            if let Ok(bytes) = i2p_core::i2p_base64::decode(value) {
                if let Some(ident) = IdentityEx::from_bytes(&bytes) {
                    entry = Some(EntryValue::Destination(ident));
                }
            }
        }
        // Otherwise the value is an alias, either `name.i2p=other.i2p` or a b32 or
        // b33 name; it is stored normalized so that the entry graph stays
        // consistent in case.
        if entry.is_none() && value.contains(".i2p") {
            entry = Some(EntryValue::Alias(normalize(value)));
        }
        let Some(entry) = entry else { continue };
        // The last duplicate wins, so the older entry is dropped entirely and the
        // order of the output stays deterministic.
        if let Some(pos) = out.iter().position(|(n, _)| n == &name) {
            out.remove(pos);
        }
        out.push((name, entry));
    }
    out
}

/// Parses `subscriptions.txt`: one URL per line, `#` starting a comment
/// that runs to the end of the line, and blank lines skipped, following the
/// customary subscription list format.
pub fn parse_subscriptions_txt(content: &str) -> Vec<String> {
    content
        .lines()
        .map(|l| match l.find('#') {
            Some(pos) => &l[..pos],
            None => l,
        })
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

// ---------------------------------------------------------------------------
// HTTP over I2P streams, a minimal client for subscription downloads
// ---------------------------------------------------------------------------

/// A parsed HTTP response, with its status, headers, and body.
#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// The outcome of a conditional subscription fetch.
pub enum FetchOutcome {
    NotModified,
    Fetched {
        body: Vec<u8>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    /// The host asked us to slow down, either with HTTP 429 or with a 503 that
    /// carries `Retry-After`. This is **not** a transient failure: those limits
    /// are counted per client destination, so retrying soon would only refresh
    /// the penalty.
    RateLimited {
        status: u16,
        retry_after_secs: Option<u64>,
    },
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Tries to parse an HTTP response from a buffer that grows as bytes
/// arrive.
///
/// The result is `Ok(Some(_))` once the response is complete, `Ok(None)`
/// while more bytes are still needed, and an error for malformed or
/// truncated data, with `eos` marking that the byte stream has ended.
pub fn try_parse_http_response(buf: &[u8], eos: bool) -> Result<Option<HttpResponse>> {
    let Some(head_end) = find_subslice(buf, b"\r\n\r\n") else {
        return if eos && !buf.is_empty() {
            Err(anyhow!("no HTTP headers in response"))
        } else {
            Ok(None)
        };
    };
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| anyhow!("bad header encoding"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let _http = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("bad status line: {status_line}"))?;
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let rest = &buf[head_end + 4..];
    if status == 304 || status == 204 {
        return Ok(Some(HttpResponse {
            status,
            headers,
            body: Vec::new(),
        }));
    }
    let chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    if chunked {
        return match dechunk(rest)? {
            Some(body) => {
                let body = maybe_gunzip(body, &headers)?;
                Ok(Some(HttpResponse {
                    status,
                    headers,
                    body,
                }))
            }
            None if eos => Err(anyhow!("truncated chunked body")),
            None => Ok(None),
        };
    }
    if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        if rest.len() >= len {
            let body = maybe_gunzip(rest[..len].to_vec(), &headers)?;
            return Ok(Some(HttpResponse {
                status,
                headers,
                body,
            }));
        }
        return Ok(None);
    }
    if eos {
        let body = maybe_gunzip(rest.to_vec(), &headers)?;
        return Ok(Some(HttpResponse {
            status,
            headers,
            body,
        }));
    }
    Ok(None)
}

/// Decodes a chunked body, returning `None` while the terminal chunk is
/// still missing.
fn dechunk(mut rest: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = find_subslice(rest, b"\r\n") else {
            return Ok(None);
        };
        let size_str = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| anyhow!("bad chunk size"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| anyhow!("bad chunk size"))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            // The terminal chunk closes the body; any optional trailing CRLF and
            // trailers are tolerated.
            return Ok(Some(out));
        }
        if rest.len() < size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

fn maybe_gunzip(body: Vec<u8>, headers: &HashMap<String, String>) -> Result<Vec<u8>> {
    let gz = headers
        .get("content-encoding")
        .map(|v| v.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false);
    if !gz {
        return Ok(body);
    }
    use std::io::Read;
    // The cap is enforced while inflating rather than afterwards: the compressed
    // fetch is already bounded by MAX_FETCH_BYTES, yet a gzip bomb must not be
    // allowed to swell past that same limit (10-01).
    let mut out = Vec::new();
    let mut dec = flate2::read::GzDecoder::new(&body[..]).take(MAX_FETCH_BYTES as u64 + 1);
    dec.read_to_end(&mut out)
        .map_err(|e| anyhow!("gzip decode failed: {e}"))?;
    if out.len() > MAX_FETCH_BYTES {
        return Err(anyhow!("subscription larger than {MAX_FETCH_BYTES} bytes"));
    }
    Ok(out)
}

/// Splits a subscription URL into its host, port, and path. Traffic to the
/// I2P network is plain HTTP, so an `https://` URL is rejected, since
/// eepSites carry no TLS.
fn parse_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("unsupported subscription URL (only http://): {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(anyhow!("subscription URL has no host: {url}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (
            h.to_string(),
            p.parse::<u16>().map_err(|_| anyhow!("bad port in {url}"))?,
        ),
        _ => (authority.to_string(), 80),
    };
    Ok((host, port, path.to_string()))
}

/// Fetches a subscription through the hosted destination's streaming stack
/// as a minimal HTTP client; the conditional headers make refreshes cheap
/// when the server supports ETag and Last-Modified.
///
/// The constant below sets how long a subscription host may stay unresolved
/// before this round gives up. A destination that publishes an **encrypted**
/// lease set is resolved in the background, and the lookup callback answers
/// `Pending` in the meantime; failing on that first answer once produced
/// `cannot resolve subscription host stats.i2p` (measured 2026-11-28), while
/// the same name resolved for the proxy seconds later.
const RESOLVE_WAIT_SECS: u64 = 60;

/// The poll interval, in milliseconds, kept while waiting for an
/// asynchronous resolution.
const RESOLVE_POLL_MS: u64 = 400;

/// The number of streams a single subscription fetch may use.
///
/// A subscription download is idempotent, and the failure observed here is
/// a stream that dies in the middle of the body (`truncated HTTP response`
/// after 63 seconds from `stats.i2p`), after which a fresh stream succeeds.
const FETCH_ATTEMPTS: u8 = 2;

/// The pause, in seconds, before a fetch is retried on a fresh stream.
const RETRY_STREAM_PACING_SECS: u64 = 3;

/// Resolves a subscription host, waiting for an asynchronous (ELS2)
/// resolution to arrive.
async fn resolve_subscription_host(
    lookup: &i2p_client::LookupCb,
    host: &str,
) -> Result<[u8; 32]> {
    let deadline = std::time::Instant::now() + Duration::from_secs(RESOLVE_WAIT_SECS);
    let mut pending = false;
    loop {
        match lookup(host) {
            // The hash is `None` while the name is still pending in an ELS2 lookup.
            Some(resolved) => match resolved.hash() {
                Some(hash) => return Ok(hash),
                None => pending = true,
            },
            None => {
                if !pending {
                    return Err(anyhow!("cannot resolve subscription host {host}"));
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(anyhow!(
                "subscription host {host} still resolving (encrypted lease set lookup in flight)"
            ));
        }
        tokio::time::sleep(Duration::from_millis(RESOLVE_POLL_MS)).await;
    }
}

/// Says whether a failed fetch is worth one more stream.
///
/// Only interruptions of the transfer itself qualify; a throttle (`429` or
/// `503`) or an HTTP error is left to the caller's cooldown instead.
fn retryable_fetch_error(e: &anyhow::Error) -> bool {
    let msg = e.to_string();
    msg.contains("truncated") || msg.contains("timed out")
}

async fn eepget(
    streaming: &SharedStreaming,
    lookup: &i2p_client::LookupCb,
    url: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> Result<FetchOutcome> {
    let (host, port, path) = parse_url(url)?;
    let hash = resolve_subscription_host(lookup, &host).await?;
    let mut last: Option<anyhow::Error> = None;
    for attempt in 1..=FETCH_ATTEMPTS {
        match eepget_once(streaming, hash, port, &path, &host, url, etag, last_modified).await {
            Ok(outcome) => return Ok(outcome),
            Err(e) => {
                if attempt >= FETCH_ATTEMPTS || !retryable_fetch_error(&e) {
                    return Err(e);
                }
                tracing::warn!(
                    url = %url,
                    attempt,
                    error = %e,
                    "addressbook: subscription stream died; retrying on a fresh one"
                );
                last = Some(e);
                tokio::time::sleep(Duration::from_secs(RETRY_STREAM_PACING_SECS)).await;
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("subscription fetch failed")))
}

/// A guard that keeps a subscription stream from lingering in a live state.
///
/// `stream_reapable` drops a stream from the endpoint only once its status is
/// terminal, so an early `?` (a timeout, a size cap, a truncated body) used to
/// leave the stream in `New` or `Open` for the lifetime of the router; six of the
/// eight stuck streams on the live router came from here. The guard owns the
/// stream: a complete exchange is closed gracefully, and any other exit resets it.
struct FetchStream {
    stream: Option<Arc<StdMutex<Stream>>>,
    complete: bool,
}

impl FetchStream {
    fn new(stream: Arc<StdMutex<Stream>>) -> Self {
        Self {
            stream: Some(stream),
            complete: false,
        }
    }

    fn handle(&self) -> &Arc<StdMutex<Stream>> {
        self.stream.as_ref().expect("fetch stream already released")
    }

    /// Marks that the peer answered the whole request, so the stream will be
    /// closed with a FIN instead of being reset.
    fn mark_complete(&mut self) {
        self.complete = true;
    }
}

impl Drop for FetchStream {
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
        if self.complete {
            st.close();
        } else {
            st.reset();
        }
    }
}

#[allow(clippy::too_many_arguments)] // There is a single call site, and the flags are spelled out there.
async fn eepget_once(
    streaming: &SharedStreaming,
    hash: [u8; 32],
    port: u16,
    path: &str,
    host: &str,
    url: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> Result<FetchOutcome> {
    let stream = { streaming.lock().await.create_outgoing_stream(hash, port) };
    let mut guard = FetchStream::new(stream);
    // The request wears the same neutral fingerprint as an ordinary proxy fetch: an
    // address-book download must not advertise this router by name, and an explicit
    // `Accept: */*` header was the second half of the old `i2p-rs-addressbook/0.1`
    // signature.
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: MYOB/6.66 (AN/ON)\r\nConnection: close\r\n"
    );
    if let Some(e) = etag {
        req.push_str(&format!("If-None-Match: {e}\r\n"));
    }
    if let Some(lm) = last_modified {
        req.push_str(&format!("If-Modified-Since: {lm}\r\n"));
    }
    req.push_str("\r\n");
    {
        if let Ok(mut st) = guard.handle().lock() {
            st.send(req.as_bytes());
        }
    }
    tracing::debug!(url = %url, "addressbook: subscription request sent");
    let read_notify = match guard.handle().lock() {
        Ok(st) => st.read_notify(),
        Err(_) => return Err(anyhow!("subscription stream lock poisoned")),
    };
    // A packet, a terminal status, and this deadline are the only wake-ups the
    // loop awaits; the old twenty-millisecond poll burned a wake-up per read
    // for the whole transfer.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(FETCH_TIMEOUT_SECS);
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let mut got = 0usize;
        let mut ended = false;
        {
            if let Ok(mut st) = guard.handle().lock() {
                got = st.read_some(&mut tmp);
                ended = got == 0
                    && matches!(
                        st.status,
                        StreamStatus::Closed | StreamStatus::Reset | StreamStatus::Terminated
                    );
            }
        }
        if got > 0 {
            buf.extend_from_slice(&tmp[..got]);
            if buf.len() > MAX_FETCH_BYTES {
                return Err(anyhow!("subscription larger than {MAX_FETCH_BYTES} bytes"));
            }
            if let Some(resp) = try_parse_http_response(&buf, false)? {
                let outcome = finish_fetch(resp);
                if outcome.is_ok() {
                    guard.mark_complete();
                }
                return outcome;
            }
        } else if ended {
            let resp = try_parse_http_response(&buf, true)?
                .ok_or_else(|| anyhow!("truncated HTTP response"))?;
            let outcome = finish_fetch(resp);
            if outcome.is_ok() {
                guard.mark_complete();
            }
            return outcome;
        } else {
            tokio::select! {
                _ = read_notify.notified() => {}
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(anyhow!("subscription fetch timed out"));
                }
            }
        }
    }
}

fn finish_fetch(resp: HttpResponse) -> Result<FetchOutcome> {
    match resp.status {
        304 => Ok(FetchOutcome::NotModified),
        200 => Ok(FetchOutcome::Fetched {
            body: resp.body,
            etag: resp.headers.get("etag").cloned(),
            last_modified: resp.headers.get("last-modified").cloned(),
        }),
        // This is a throttle response rather than an ordinary error, so the caller
        // has to back off for hours (see `throttle_cooldown`).
        429 | 503 => Ok(FetchOutcome::RateLimited {
            status: resp.status,
            retry_after_secs: parse_retry_after(&resp.headers),
        }),
        other => Err(anyhow!("subscription fetch returned HTTP {other}")),
    }
}

/// Reads a `Retry-After` header given in `<delta-seconds>` form.
///
/// The HTTP-date form is ignored, and the escalated cooldown applies in its
/// place: a public address book is not worth the weight of a date parser,
/// and the value is only a lower bound in any case.
fn parse_retry_after(headers: &HashMap<String, String>) -> Option<u64> {
    headers
        .get("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok())
}

/// Computes the cooldown for a throttle response: it begins at six hours,
/// doubles with each consecutive hit, and is capped at twenty-four hours,
/// while the server's `Retry-After` can only raise it and never bring it
/// below [`THROTTLE_COOLDOWN_MIN_SECS`].
fn throttle_cooldown(hits: u32, retry_after_secs: Option<u64>) -> u64 {
    let shift = hits.saturating_sub(1).min(3);
    let escalated = THROTTLE_COOLDOWN_BASE_SECS
        .saturating_mul(1u64 << shift)
        .min(THROTTLE_COOLDOWN_MAX_SECS);
    retry_after_secs
        .unwrap_or(0)
        .max(escalated)
        .max(THROTTLE_COOLDOWN_MIN_SECS)
}

// ---------------------------------------------------------------------------
// Subscription bookkeeping and tasks
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct SubMeta {
    url: String,
    etag: Option<String>,
    last_modified: Option<String>,
    fetched_secs: u64,
    /// The wall-clock second before which this URL must not be fetched again,
    /// with zero meaning no cooldown; it is persisted, so a restart cannot
    /// bypass it.
    #[serde(default)]
    cooldown_until_secs: u64,
    /// The number of consecutive throttle responses, which drives the
    /// escalation of the cooldown.
    #[serde(default)]
    throttle_hits: u32,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A stable per-URL key for the raw download files, taken from a truncated
/// hash of the URL.
fn sub_key(url: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(url.as_bytes());
    hex::encode(&hash[..8])
}

fn sub_path(book: &AddressBook, url: &str) -> PathBuf {
    book.dir.join(SUBDIR).join(format!("{}.txt", sub_key(url)))
}

fn meta_path(book: &AddressBook, url: &str) -> PathBuf {
    book.dir.join(SUBDIR).join(format!("{}.meta", sub_key(url)))
}

fn load_meta(book: &AddressBook, url: &str) -> SubMeta {
    std::fs::read(meta_path(book, url))
        .ok()
        .and_then(|d| serde_json::from_slice::<SubMeta>(&d).ok())
        .unwrap_or_default()
}

fn save_meta(book: &AddressBook, meta: &SubMeta) -> Result<()> {
    std::fs::create_dir_all(book.dir.join(SUBDIR))?;
    std::fs::write(meta_path(book, &meta.url), serde_json::to_vec_pretty(meta)?)?;
    Ok(())
}

/// Collects the subscription URLs: those in `subscriptions.txt`, one per
/// line, followed by the comma-separated `addressbook_subscriptions`
/// configuration value, with duplicates removed in order of first
/// appearance.
fn subscription_urls(book: &AddressBook, config_value: &str) -> Vec<String> {
    let mut urls: Vec<String> = std::fs::read_to_string(book.dir.join("subscriptions.txt"))
        .map(|c| parse_subscriptions_txt(&c))
        .unwrap_or_default();
    for part in config_value.split(',') {
        let part = part.trim();
        if !part.is_empty() {
            urls.push(part.to_string());
        }
    }
    let mut seen = std::collections::HashSet::new();
    urls.retain(|u| seen.insert(u.clone()));
    urls
}

/// Watches the local files for edits, bringing them in without a restart.
pub fn spawn_watcher(tasks: &mut tokio::task::JoinSet<Result<()>>, book: AddressBook) {
    tasks.spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(WATCH_INTERVAL_SECS));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        iv.tick().await; // The immediate first tick is consumed here, so the loop begins one full interval later.
        loop {
            iv.tick().await;
            if book.reload_if_changed() {
                tracing::info!(names = book.len(), "addressbook: reloaded hosts.txt");
            }
        }
    });
}

/// Fetches and merges subscriptions on a slow schedule: the first update
/// comes after [`INITIAL_FETCH_DELAY_SECS`], later rounds repeat every
/// `addressbook_update_hours`, and a fully failed round backs off linearly
/// with `retries * CONTINIOUS_RETRY_MINS`, capped at twelve hours, rather
/// than hammering a down subscription every five minutes.
pub fn spawn_subscriptions(
    tasks: &mut tokio::task::JoinSet<Result<()>>,
    book: AddressBook,
    streaming: Option<SharedStreaming>,
    lookup: i2p_client::LookupCb,
    ctx: &crate::context::RouterContext,
) {
    let ctx = ctx.clone();
    tasks.spawn(async move {
        book.sleep_or_refresh(INITIAL_FETCH_DELAY_SECS).await;
        // Every failed round bumps a retry counter, and the next round waits
        // `retries * CONTINIOUS_RETRY_MINS`, capped at twelve hours once the
        // counter passes `CONTINIOUS_MAX_RETRIES`. The previous flat five-minute
        // retry hammered a down subscription forever, and one live run burned
        // `stats.i2p`'s per-source quota exactly this way.
        let mut retries: u64 = 0;
        loop {
            let cfg = ctx.config();
            let mut sleep_secs = cfg.addressbook_update_hours.max(1) as u64 * 3600;
            if !cfg.addressbook_enabled {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                continue;
            }
            let urls = subscription_urls(&book, &cfg.addressbook_subscriptions);
            if urls.is_empty() {
                tracing::debug!("addressbook: no subscriptions configured");
                book.sleep_or_refresh(sleep_secs).await;
                continue;
            }
            let Some(streaming) = streaming.clone() else {
                tracing::warn!(
                    "addressbook: subscriptions configured but no hosted destination is available"
                );
                book.sleep_or_refresh(sleep_secs).await;
                continue;
            };
            let mut downloaded: Vec<(u64, String)> = Vec::new();
            let mut failures = 0usize;
            let mut attempted = 0usize;
            // The earliest moment at which a skipped, throttled URL becomes fetchable
            // again, kept so that the next wake-up can be chosen when nothing was tried
            // this round.
            let mut next_allowed: Option<u64> = None;
            for url in &urls {
                let mut meta = load_meta(&book, url);
                let now = now_secs();
                if meta.cooldown_until_secs > now {
                    let retry_in_secs = meta.cooldown_until_secs - now;
                    tracing::info!(
                        url = %url,
                        retry_in_secs,
                        hits = meta.throttle_hits,
                        "addressbook: subscription in throttle cooldown, skipping"
                    );
                    next_allowed = Some(match next_allowed {
                        Some(prev) => prev.min(meta.cooldown_until_secs),
                        None => meta.cooldown_until_secs,
                    });
                    continue;
                }
                attempted += 1;
                match eepget(
                    &streaming,
                    &lookup,
                    url,
                    meta.etag.as_deref(),
                    meta.last_modified.as_deref(),
                )
                .await
                {
                    Ok(FetchOutcome::NotModified) => {
                        tracing::info!(url = %url, "addressbook: subscription not modified");
                        if let Ok(content) = std::fs::read_to_string(sub_path(&book, url)) {
                            downloaded.push((meta.fetched_secs, content));
                        }
                        // A genuine answer clears the throttle history, as though the host's
                        // earlier refusals had been forgiven.
                        if meta.throttle_hits > 0 || meta.cooldown_until_secs > 0 {
                            meta.throttle_hits = 0;
                            meta.cooldown_until_secs = 0;
                            meta.fetched_secs = now;
                            if let Err(e) = save_meta(&book, &meta) {
                                tracing::warn!(url = %url, error = %e, "addressbook: meta save failed");
                            }
                        }
                    }
                    Ok(FetchOutcome::Fetched {
                        body,
                        etag,
                        last_modified,
                    }) => {
                        let content = match String::from_utf8(body) {
                            Ok(c) => c,
                            Err(_) => {
                                failures += 1;
                                tracing::warn!(url = %url, "addressbook: subscription is not UTF-8");
                                continue;
                            }
                        };
                        std::fs::create_dir_all(book.dir.join(SUBDIR))?;
                        std::fs::write(sub_path(&book, url), &content)?;
                        let fetched = now_secs();
                        if let Err(e) = save_meta(
                            &book,
                            &SubMeta {
                                url: url.clone(),
                                etag,
                                last_modified,
                                fetched_secs: fetched,
                                // Success wipes the throttle history, so the next refresh starts with a
                                // clean account.
                                cooldown_until_secs: 0,
                                throttle_hits: 0,
                            },
                        ) {
                            tracing::warn!(url = %url, error = %e, "addressbook: meta save failed");
                        }
                        tracing::info!(
                            url = %url,
                            bytes = content.len(),
                            "addressbook: subscription downloaded"
                        );
                        downloaded.push((fetched, content));
                    }
                    Ok(FetchOutcome::RateLimited {
                        status,
                        retry_after_secs,
                    }) => {
                        failures += 1;
                        meta.url = url.clone();
                        meta.throttle_hits = meta.throttle_hits.saturating_add(1);
                        let cooldown = throttle_cooldown(meta.throttle_hits, retry_after_secs);
                        meta.cooldown_until_secs = now_secs() + cooldown;
                        if let Err(e) = save_meta(&book, &meta) {
                            tracing::warn!(url = %url, error = %e, "addressbook: meta save failed");
                        }
                        tracing::warn!(
                            url = %url,
                            status,
                            cooldown_secs = cooldown,
                            hits = meta.throttle_hits,
                            "addressbook: subscription host throttled us, backing off"
                        );
                    }
                    Err(e) => {
                        failures += 1;
                        tracing::warn!(url = %url, error = %e, "addressbook: subscription fetch failed");
                    }
                }
            }
            if !downloaded.is_empty() {
                match book.merge_subscriptions(&downloaded) {
                    Ok(names) => tracing::info!(
                        names,
                        subs = downloaded.len(),
                        attempted,
                        failed = failures,
                        "addressbook: subscriptions merged"
                    ),
                    Err(e) => tracing::warn!(error = %e, "addressbook: merge failed"),
                }
            } else if attempted > 0 {
                // A round that produced nothing has to say so explicitly: the merge line
                // alone once made "one source succeeded, one failed" look as though the
                // router knew only a single subscription.
                tracing::warn!(
                    attempted,
                    failed = failures,
                    "addressbook: subscription round produced no updates"
                );
            }
            if failures > 0 && failures == attempted {
                // A fully failed round backs off linearly, capped at twelve hours, so a
                // silent subscription is not hammered.
                retries += 1;
                let next_mins = retries * CONTINIOUS_RETRY_MINS;
                sleep_secs = if retries > CONTINIOUS_MAX_RETRIES
                    || next_mins > CONTINIOUS_MAX_UPDATE_MINS
                {
                    CONTINIOUS_MAX_UPDATE_MINS * 60
                } else {
                    next_mins * 60
                };
            } else if !downloaded.is_empty() {
                // Any successful round resets the retry counter and so clears the backoff.
                retries = 0;
            } else if let Some(until) = next_allowed {
                // Every subscription is still cooling down after a throttle response, so
                // the task wakes when the first cooldown expires, yet never later than the
                // normal update interval.
                let wait = until.saturating_sub(now_secs()).max(60);
                sleep_secs = sleep_secs.min(wait);
                tracing::info!(wake_in_secs = sleep_secs, "addressbook: waiting out throttled subscriptions");
            }
            book.sleep_or_refresh(sleep_secs).await;
        }
    });
}

#[cfg(test)]
mod tests;
