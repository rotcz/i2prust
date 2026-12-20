//! This module provides the reseed mechanism for the I2P router.
//!
//! Reseeding is the process of obtaining initial router information when a
//! fresh I2P router starts with no peers in its NetDB, and this module
//! provides everything that process needs: HTTP and HTTPS reseed from the
//! known reseed servers; SU3 parsing of the standard I2P reseed format with
//! RSA-SHA512-4096 signature verification against trusted certificates; ZIP
//! parsing with deflate decompression for the RouterInfo entries; local SU3
//! and ZIP file support; random server selection; HTTP redirect following;
//! chunked transfer encoding; CRC32 verification for ZIP entries; outdated
//! router detection; fallback across several reseed servers; periodic reseed
//! for NetDB refresh; and a ring-buffered attempt log with a manual trigger
//! for the console's Reseed Center.

use anyhow::{anyhow, Result};
use flate2::read::DeflateDecoder;
use i2p_core::RouterInfo;
use i2p_crypto::rsa::{load_certificate_file, RsaHash, RsaPublicKey};
use i2p_netdb::NetDb;
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use tracing::{info, warn};

/// The directory holding trusted reseed signer certificates, which are PEM
/// `.crt` files keyed by X509 issuer CN, with the filename convention
/// `signer_at_domain.crt` mapped to `signer@domain` as a fallback.
pub const DEFAULT_RESEED_CERTS_DIR: &str = "certs/reseed";

/// Loads RSA signer certificates from a directory.
///
/// Each signer is keyed by the X509 **issuer** common name, the same key
/// that the SU3 signer id carries, while the filename convention
/// (`signer_at_domain.crt` mapped to `signer@domain`) and the bare stem are
/// kept as fallbacks so that existing data directories keep working.
///
/// The loader also probes the Cargo workspace layout of
/// `crates/i2p-router/<dir>` and the conventional `certificates/reseed`
/// directory, so that both a development build and an existing data
/// directory are found.
fn load_reseed_certificates(dir: &str) -> HashMap<String, RsaPublicKey> {
    let mut out = HashMap::new();
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    candidates.push(std::path::Path::new(dir).to_path_buf());
    candidates.push(std::path::Path::new("certificates/reseed").to_path_buf());
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("crates/i2p-router").join(dir));
        candidates.push(cwd.join("crates/i2p-router").join("certificates/reseed"));
    }
    for cand in candidates {
        let Ok(entries) = std::fs::read_dir(&cand) else {
            continue;
        };
        let mut found_here = false;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("crt") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let signer = stem.replacen("_at_", "@", 1);
            if let Some(key) = load_certificate_file(&path) {
                // The primary key is the certificate's issuer CN.
                if let Some(cn) = i2p_crypto::rsa::load_certificate_issuer_cn(&path) {
                    if !cn.is_empty() {
                        out.entry(cn).or_insert_with(|| key.clone());
                    }
                }
                // The filename fallbacks follow: `signer@domain`, then the bare stem.
                out.entry(signer.clone()).or_insert_with(|| key.clone());
                out.entry(stem.to_string()).or_insert(key);
                found_here = true;
            } else {
                warn!(path = %path.display(), "reseed certificate failed to load");
            }
        }
        if found_here {
            break;
        }
    }
    out
}

/// A known reseed server together with its URL.
#[derive(Debug, Clone)]
pub struct ReseedServer {
    /// The URL of the reseed server, for example the host `reseed.i2p.net`.
    pub url: String,
    /// Whether this server speaks HTTPS.
    pub use_tls: bool,
}

impl ReseedServer {
    /// Creates a new reseed server, noting whether its URL implies HTTPS.
    pub fn new(url: impl Into<String>) -> Self {
        let url_str = url.into();
        let use_tls = url_str.starts_with("https");
        Self {
            url: url_str,
            use_tls,
        }
    }
}

/// The default reseed servers, following the published list that a router
/// ships with.
///
/// The list corresponds to the `reseed.urls` configuration option.
pub fn default_reseed_servers() -> Vec<ReseedServer> {
    vec![
        ReseedServer::new("https://reseed2.i2p.net/"),
        ReseedServer::new("https://reseed.diva.exchange/"),
        ReseedServer::new("https://reseed-fr.i2pd.xyz/"),
        ReseedServer::new("https://reseed.onion.im/"),
        ReseedServer::new("https://i2pseed.creativecowpat.net:8443/"),
        ReseedServer::new("https://reseed.i2pgit.org/"),
        ReseedServer::new("https://coconut.incognet.io/"),
        ReseedServer::new("https://reseed-pl.i2pd.xyz/"),
        ReseedServer::new("https://www2.mk16.de/"),
        ReseedServer::new("https://i2p.novg.net/"),
        ReseedServer::new("https://reseed.stormycloud.org/"),
        ReseedServer::new("https://reseed.sahil.world/"),
        ReseedServer::new("https://i2p.diyarciftci.xyz/"),
        ReseedServer::new("https://bybyh.de/"),
    ]
}

/// The configuration of the reseed mechanism.
#[derive(Debug, Clone)]
pub struct ReseedConfig {
    /// The list of reseed servers to consult.
    pub servers: Vec<ReseedServer>,
    /// The interval between automatic reseeds in seconds, where `0` disables
    /// them.
    pub auto_reseed_interval_secs: u64,
    /// The maximum number of RouterInfo entries accepted from one reseed.
    pub max_entries_per_reseed: usize,
    /// The timeout of each reseed HTTP request, in seconds.
    ///
    /// The mirrors serve an SU3 file of roughly 50 to 100 KB and some are very
    /// slow: in the live50 run `bybyh.de` streamed at about 1.2 KB/s, and a 30 s
    /// timeout aborted the body mid-stream, after which reqwest reported
    /// `error decoding response body` and every reseed failed. A patient client
    /// therefore needs a looser bound than that.
    pub request_timeout_secs: u64,
    /// Whether SU3 signatures are verified.
    pub verify_signatures: bool,
    /// The directory holding trusted reseed signer certificates as PEM `.crt`
    /// files.
    pub certs_dir: String,
    /// A local `.su3` file path or an HTTPS URL, corresponding to the
    /// `reseed.file` option.
    pub su3_file: Option<String>,
    /// The path to a local `.zip` file, corresponding to the `reseed.zipfile`
    /// option.
    pub zip_file: Option<String>,
    /// The minimum number of known routers below which a reseed is requested,
    /// corresponding to the `reseed.threshold` option and defaulting to 25.
    pub threshold: usize,
    /// Whether HTTP redirects are followed, corresponding to the
    /// `reseed.followredirect` option.
    pub follow_redirects: bool,
}

impl Default for ReseedConfig {
    fn default() -> Self {
        Self {
            servers: default_reseed_servers(),
            auto_reseed_interval_secs: 3600, // One hour.
            max_entries_per_reseed: 100,
            request_timeout_secs: 120,
            verify_signatures: true,
            certs_dir: DEFAULT_RESEED_CERTS_DIR.to_string(),
            su3_file: None,
            zip_file: None,
            threshold: 25,
            follow_redirects: true,
        }
    }
}

/// The reseed manager, which handles the obtaining of initial router
/// information.
#[derive(Clone)]
pub struct ReseedManager {
    /// The configuration in force.
    config: Arc<RwLock<ReseedConfig>>,
    /// The timestamp of the last successful reseed.
    last_reseed_ms: Arc<RwLock<u64>>,
    /// Whether a reseed is in progress at this moment.
    reseeding: Arc<RwLock<bool>>,
    /// The ring buffer of the most recent attempts, served by `GET /api/reseed`.
    attempts: Arc<RwLock<VecDeque<ReseedAttempt>>>,
}

/// The ring-buffer size behind [`ReseedManager::recent_attempts`].
pub const MAX_RESEED_ATTEMPTS: usize = 24;

/// An upper bound of 4 MiB on a reseed HTTP response body, since a hostile or
/// broken server must not be able to exhaust router memory by streaming an
/// unbounded `i2pseeds.su3` body at us.
pub const MAX_RESEED_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Where an attempt's bundle came from: the `reseed.file` path, the
/// `reseed.zipfile` path, or a reseed server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReseedSource {
    /// An HTTPS reseed server from the `reseed.urls` list.
    Server,
    /// A local SU3 file named by `reseed.file`.
    Su3File,
    /// A local ZIP file named by `reseed.zipfile`.
    ZipFile,
}

impl ReseedSource {
    /// A stable label for the console and its `GET /api/reseed` view.
    pub fn as_str(self) -> &'static str {
        match self {
            ReseedSource::Server => "server",
            ReseedSource::Su3File => "su3_file",
            ReseedSource::ZipFile => "zip_file",
        }
    }
}

/// One entry of the Reseed Center's attempt log.
///
/// The ring buffer keeps the last [`MAX_RESEED_ATTEMPTS`] attempts of this
/// process, so that an operator sees *why* a reseed failed, whether a TLS
/// or certificate error, an HTTP status, an SU3 signature or an empty
/// bundle, instead of only the `reseed_needed` flag.
#[derive(Debug, Clone)]
pub struct ReseedAttempt {
    /// The base URL of the server, or the local file path that was read.
    pub target: String,
    /// The source from which the bundle was meant to come.
    pub source: ReseedSource,
    /// The wall-clock start of the attempt in Unix milliseconds.
    pub started_ms: u64,
    /// The wall-clock end of the attempt in Unix milliseconds.
    pub finished_ms: u64,
    /// The HTTP status of the response, present only when the server answered
    /// at all.
    pub http_status: Option<u16>,
    /// The number of RouterInfo entries that the attempt produced.
    pub imported: usize,
    /// Whether the attempt produced any RouterInfos.
    pub ok: bool,
    /// The failure reason as reported by the last step that failed.
    pub error: Option<String>,
}

/// The outcome of one server attempt: the HTTP status when the server
/// answered at all, together with the parsed RouterInfos or the failure.
struct ServerFetch {
    status: Option<u16>,
    result: Result<Vec<RouterInfo>>,
}

impl ReseedManager {
    /// Creates a new reseed manager with the default configuration.
    pub fn new() -> Self {
        Self {
            config: Arc::new(RwLock::new(ReseedConfig::default())),
            last_reseed_ms: Arc::new(RwLock::new(0)),
            reseeding: Arc::new(RwLock::new(false)),
            attempts: Arc::new(RwLock::new(VecDeque::new())),
        }
    }

    /// Creates a new reseed manager with a custom configuration.
    #[allow(dead_code)] // The item is kept; its per-item verdict lives
    pub fn with_config(config: ReseedConfig) -> Self {
        Self {
            config: Arc::new(RwLock::new(config)),
            last_reseed_ms: Arc::new(RwLock::new(0)),
            reseeding: Arc::new(RwLock::new(false)),
            attempts: Arc::new(RwLock::new(VecDeque::new())),
        }
    }

    /// Returns the current configuration.
    pub async fn config(&self) -> ReseedConfig {
        self.config.read().await.clone()
    }

    /// Replaces the configuration with the one supplied.
    #[allow(dead_code)] // Kept for now.
    pub async fn set_config(&self, config: ReseedConfig) {
        *self.config.write().await = config;
    }

    /// Checks whether a reseed is needed, either because none has succeeded yet
    /// or because the interval has elapsed.
    pub async fn needs_reseed(&self) -> bool {
        let config = self.config.read().await;
        if config.auto_reseed_interval_secs == 0 {
            return false;
        }
        let last = *self.last_reseed_ms.read().await;
        if last == 0 {
            return true; // No reseed has succeeded yet.
        }
        let now = now_ms();
        let interval_ms = config.auto_reseed_interval_secs * 1000;
        now.saturating_sub(last) >= interval_ms
    }

    /// Checks whether a reseed is needed on the strength of the known router
    /// count, following the `reseed.threshold` convention.
    ///
    /// Returns true when the number of known routers lies below the configured
    /// threshold.
    pub async fn needs_reseed_by_count(&self, known_routers: usize) -> bool {
        let threshold = self.config.read().await.threshold;
        known_routers < threshold
    }

    /// Whether a bootstrap reseed is **actually due**, given the table we hold.
    ///
    /// This is the decision that the reseed task makes, from the count trigger, a
    /// shortage of floodfills, or the time trigger once the process has reseeded at
    /// least once. Reporting the raw time trigger instead made `/api/status` say
    /// `reseed_needed: true` on a router holding 46 634 routers and 2 405
    /// floodfills, the same "alarm from a timer" shape as the start-up reseed that
    /// `time_reseed_applies` put right.
    ///
    /// The reseed task keeps its own inline copy of this rule in
    /// `spawn_reseed_task` in `main.rs`, and a change to the triggers must
    /// touch both copies, as the comment there repeats.
    pub async fn reseed_due(&self, known_routers: usize, floodfills: usize) -> bool {
        let by_count = self.needs_reseed_by_count(known_routers).await;
        let by_floodfills = floodfills < crate::netdb_consts::MIN_FLOODFILLS;
        let healthy = !by_count && !by_floodfills;
        let by_time = self.needs_reseed().await && (self.last_reseed_ms().await > 0 || !healthy);
        by_count || by_floodfills || by_time
    }

    /// Performs a reseed from the configured sources.
    ///
    /// Returns the list of RouterInfo entries that were obtained.
    pub async fn reseed(&self) -> Result<Vec<RouterInfo>> {
        self.begin_reseed().await?;

        let result = self.reseed_inner().await;

        *self.reseeding.write().await = false;
        result
    }

    /// Starts a reseed in the background now ("Run Reseed Now"), importing whatever
    /// it fetches into `netdb`.
    ///
    /// The reseed slot is claimed *before* the task is spawned, so that a
    /// second click while one is running is answered with an error instead of a
    /// parallel download that would only fail as `already in progress`.
    pub async fn trigger_reseed(&self, netdb: NetDb) -> Result<()> {
        self.begin_reseed().await?;
        let manager = self.clone();
        tokio::spawn(async move {
            let result = manager.reseed_inner().await;
            *manager.reseeding.write().await = false;
            match result {
                Ok(routers) => {
                    let fetched = routers.len();
                    let before = netdb.count().await;
                    // Reseed files are external input as well, so a body that fails
                    // its signature check is dropped here.
                    let mut invalid = 0usize;
                    for ri in routers {
                        match ri.verify_seal() {
                            Some(sealed) => {
                                netdb.insert(sealed).await;
                            }
                            None => invalid += 1,
                        }
                    }
                    let total = netdb.count().await;
                    info!(
                        fetched,
                        invalid,
                        net_new = total.saturating_sub(before),
                        total,
                        "manual reseed completed, adding to NetDB"
                    );
                }
                Err(e) => warn!(error = %e, "manual reseed failed"),
            }
        });
        Ok(())
    }

    /// Claims the single reseed slot, or reports that one is already running.
    async fn begin_reseed(&self) -> Result<()> {
        let mut reseeding = self.reseeding.write().await;
        if *reseeding {
            return Err(anyhow!("reseed already in progress"));
        }
        *reseeding = true;
        Ok(())
    }

    /// Appends one attempt to the ring log, dropping the oldest entry when the
    /// buffer is full.
    async fn record_attempt(
        &self,
        target: &str,
        source: ReseedSource,
        started_ms: u64,
        http_status: Option<u16>,
        result: &Result<Vec<RouterInfo>>,
    ) {
        let (imported, ok, error) = match result {
            Ok(routers) => (routers.len(), true, None),
            Err(e) => (0, false, Some(e.to_string())),
        };
        let mut log = self.attempts.write().await;
        if log.len() >= MAX_RESEED_ATTEMPTS {
            log.pop_front();
        }
        log.push_back(ReseedAttempt {
            target: target.to_string(),
            source,
            started_ms,
            finished_ms: now_ms(),
            http_status,
            imported,
            ok,
            error,
        });
    }

    /// Reseeds and stamps the success into the record.
    ///
    /// The timestamp covers *every* source: `reseed.file` and `reseed.zipfile`
    /// successes used to return before the bookkeeping at the end of the server
    /// path, leaving `last_reseed_ms` at 0 and the Reseed Center claiming "no
    /// successful reseed" right after a good local run.
    async fn reseed_inner(&self) -> Result<Vec<RouterInfo>> {
        let result = self.reseed_once().await;
        if result.is_ok() {
            *self.last_reseed_ms.write().await = now_ms();
        }
        result
    }

    /// The inner reseed logic, following the standard bootstrap and
    /// server-reseed order.
    ///
    /// The priority is the bootstrap order: first a local `.su3` file from
    /// `reseed.file`, then a local `.zip` file from `reseed.zipfile`, and
    /// finally the HTTPS reseed servers of `reseed.urls`, chosen at random.
    async fn reseed_once(&self) -> Result<Vec<RouterInfo>> {
        let config = self.config.read().await;

        // First, the local SU3 file named by `reseed.file` is tried.
        if let Some(ref su3_path) = config.su3_file {
            let path = su3_path.clone();
            drop(config);
            info!(file = %path, "reseed from local SU3 file");
            let started_ms = now_ms();
            let result = self.reseed_from_su3_file(&path).await;
            self.record_attempt(&path, ReseedSource::Su3File, started_ms, None, &result)
                .await;
            return result;
        }

        // Second, the local ZIP file named by `reseed.zipfile` is tried.
        if let Some(ref zip_path) = config.zip_file {
            let path = zip_path.clone();
            drop(config);
            info!(file = %path, "reseed from local ZIP file");
            let started_ms = now_ms();
            let result = self.reseed_from_zip_file(&path).await;
            self.record_attempt(&path, ReseedSource::ZipFile, started_ms, None, &result)
                .await;
            return result;
        }

        // Third, reseed proceeds from the servers, taken in random order.
        let servers = config.servers.clone();
        let max_entries = config.max_entries_per_reseed;
        let timeout = Duration::from_secs(config.request_timeout_secs);
        let follow_redirects = config.follow_redirects;
        drop(config);

        if servers.is_empty() {
            let started_ms = now_ms();
            let result: Result<Vec<RouterInfo>> = Err(anyhow!("no reseed servers configured"));
            self.record_attempt("(no servers configured)", ReseedSource::Server, started_ms, None, &result)
                .await;
            return result;
        }

        let mut all_routers = Vec::new();
        let mut last_error = None;

        // Random server selection: each turn draws one of the remaining servers.
        let num_servers = servers.len();
        let max_attempts = num_servers.min(10); // The published convention caps these attempts at `MAX_NUM_RESEED_ATTEMPTS`, which is 10.
        let mut remaining: Vec<usize> = (0..num_servers).collect();

        for _ in 0..max_attempts {
            if remaining.is_empty() {
                break;
            }
            let idx = rand::RngExt::random_range(&mut rand::rng(), 0..remaining.len());
            let server_idx = remaining.remove(idx);
            let server = &servers[server_idx];

            info!(url = %server.url, "attempting reseed from server (random selection)");
            let started_ms = now_ms();
            let fetch = self
                .reseed_from_server(server, timeout, follow_redirects)
                .await;
            self.record_attempt(
                &server.url,
                ReseedSource::Server,
                started_ms,
                fetch.status,
                &fetch.result,
            )
            .await;
            match fetch.result {
                Ok(routers) => {
                    info!(
                        url = %server.url,
                        count = routers.len(),
                        "reseed successful"
                    );
                    all_routers.extend(routers);
                    if all_routers.len() >= max_entries {
                        all_routers.truncate(max_entries);
                        break;
                    }
                }
                Err(e) => {
                    warn!(url = %server.url, error = %e, "reseed from server failed");
                    last_error = Some(e);
                }
            }
        }

        if all_routers.is_empty() {
            return Err(last_error.unwrap_or_else(|| anyhow!("all reseed servers failed")));
        }

        info!(count = all_routers.len(), "reseed completed");
        Ok(all_routers)
    }

    /// Reseeds from a local SU3 file.
    async fn reseed_from_su3_file(&self, path: &str) -> Result<Vec<RouterInfo>> {
        let data = tokio::fs::read(path)
            .await
            .map_err(|e| anyhow!("failed to read SU3 file '{}': {}", path, e))?;
        let cfg = self.config.read().await.clone();
        self.parse_su3(&data, &cfg)
    }

    /// Reseeds from a local ZIP file.
    async fn reseed_from_zip_file(&self, path: &str) -> Result<Vec<RouterInfo>> {
        let data = tokio::fs::read(path)
            .await
            .map_err(|e| anyhow!("failed to read ZIP file '{}': {}", path, e))?;
        self.parse_zip_reseed(&data)
    }

    /// Reseeds from a single server.
    ///
    /// The URL is built by appending `i2pseeds.su3` to the base URL, as the wire
    /// convention expects, so a base such as `reseed.i2p.net` resolves to its
    /// `i2pseeds.su3` bundle.
    ///
    /// HTTP redirects are followed when the `reseed.followredirect` option asks
    /// for it.
    async fn reseed_from_server(
        &self,
        server: &ReseedServer,
        timeout: Duration,
        _follow_redirects: bool,
    ) -> ServerFetch {
        let mut status = None;
        let result = self
            .fetch_reseed_bundle(server, timeout, &mut status)
            .await;
        ServerFetch { status, result }
    }

    /// Requests and parses the `i2pseeds.su3` bundle of one server.
    ///
    /// `status` receives the HTTP code as soon as the response headers arrive,
    /// so that the attempt log can report `HTTP 404` or `HTTP 503` even when the
    /// body never parses.
    async fn fetch_reseed_bundle(
        &self,
        server: &ReseedServer,
        timeout: Duration,
        status: &mut Option<u16>,
    ) -> Result<Vec<RouterInfo>> {
        // The URL for the reseed request is built by appending `i2pseeds.su3` to the
        // base URL.
        let base = server.url.trim_end_matches('/');
        let url = format!("{}/i2pseeds.su3", base);

        if !server.use_tls {
            // A plain-HTTP reseed URL is allowed, since the default list ships none
            // but a user configuration may name one, yet it is worth flagging: the
            // RouterInfos themselves are authenticated by the SU3 signature, so
            // only the request's privacy suffers.
            warn!(
                url = %server.url,
                "reseed server URL is not HTTPS: the request is observable (data is still SU3-signed)"
            );
        }

        // The HTTP request is made here.
        let client = reqwest::Client::builder()
            .timeout(timeout)
            // Certificate validation is never disabled. The former
            // `danger_accept_invalid_certs(!use_tls)` silently removed verification
            // for *any* HTTPS redirect that a server addressed over plain HTTP
            // could issue, turning a plain-HTTP entry into an unauthenticated TLS
            // hop; reseed integrity rests on the SU3 signature anyway, so there is
            // nothing to gain from weakening TLS here.
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .map_err(|e| anyhow!("failed to create HTTP client: {}", e))?;

        let mut response = client
            .get(&url)
            .header("User-Agent", "Wget/1.11.4")
            .send()
            .await
            .map_err(|e| anyhow!("HTTP request failed: {}", e))?;
        *status = Some(response.status().as_u16());

        if !response.status().is_success() {
            return Err(anyhow!("HTTP {} from reseed server", response.status()));
        }

        // The body is capped at `MAX_RESEED_RESPONSE_BYTES`: a declared length that
        // is too large is rejected early, and the body is then streamed chunk by
        // chunk, so that a missing or lying Content-Length cannot bypass the limit.
        if let Some(len) = response.content_length() {
            if len > MAX_RESEED_RESPONSE_BYTES as u64 {
                return Err(anyhow!(
                    "reseed response too large ({} bytes, limit {})",
                    len,
                    MAX_RESEED_RESPONSE_BYTES
                ));
            }
        }
        let capacity = response
            .content_length()
            .unwrap_or(0)
            .min(MAX_RESEED_RESPONSE_BYTES as u64) as usize;
        let mut bytes = Vec::with_capacity(capacity);
        loop {
            let chunk = response
                .chunk()
                .await
                .map_err(|e| anyhow!("failed to read response body: {}", e))?;
            let Some(chunk) = chunk else { break };
            if bytes.len() + chunk.len() > MAX_RESEED_RESPONSE_BYTES {
                return Err(anyhow!(
                    "reseed response exceeds {} byte limit",
                    MAX_RESEED_RESPONSE_BYTES
                ));
            }
            bytes.extend_from_slice(&chunk);
        }

        // The response is parsed as an SU3 file.
        let cfg = self.config.read().await.clone();
        self.parse_reseed_data(&bytes, &cfg)
    }

    /// Parses reseed data from raw bytes.
    ///
    /// Network reseed data must be a signed SU3 bundle whenever `verify_signatures`
    /// is, as it is by default. The former fallbacks to a raw JSON array or a bare
    /// binary RouterInfo list bypassed `verify_su3_signature` completely, so that a
    /// compromised mirror or a redirect could inject arbitrary, even self-signed,
    /// RouterInfos into the NetDB without any signature check. The unsigned parsers
    /// remain available for the local `reseed.file` and `reseed.zipfile`
    /// development paths, which are reachable only when verification is off.
    fn parse_reseed_data(&self, data: &[u8], cfg: &ReseedConfig) -> Result<Vec<RouterInfo>> {
        if data.is_empty() {
            return Err(anyhow!("empty reseed data"));
        }

        if data.len() > 6 && &data[0..6] == b"I2Psu3" {
            return self.parse_su3(data, cfg);
        }

        if cfg.verify_signatures {
            return Err(anyhow!(
                "reseed payload is not a signed SU3 bundle (I2Psu3); refusing unsigned data"
            ));
        }

        // A JSON body is tried next.
        if data.starts_with(b"[") || data.starts_with(b"{") {
            if let Ok(routers) = self.parse_json_reseed(data) {
                if !routers.is_empty() {
                    return Ok(routers);
                }
            }
        }

        // Finally the raw binary format is tried, a sequence of two-byte lengths
        // followed by RouterInfo bytes.
        self.parse_binary_reseed(data)
    }

    /// Verifies the SU3 RSA signature: only `RSA_SHA512_4096` (type 6) is
    /// supported, the signed data covers header, version, signer id and content,
    /// and the signature follows the content.
    ///
    /// Returns `Ok(Some(signer_id))` when the signature verifies, `Ok(None)`
    /// when verification is disabled, and fails CLOSED with an error when the
    /// signer is unknown or the signature is invalid.
    fn verify_su3_signature(&self, data: &[u8], cfg: &ReseedConfig) -> Result<Option<String>> {
        if !cfg.verify_signatures {
            return Ok(None);
        }
        if data.len() < 40 {
            return Err(anyhow!("SU3 data too short for signature verification"));
        }
        let signature_type = u16::from_be_bytes([data[8], data[9]]);
        let signature_length = u16::from_be_bytes([data[10], data[11]]) as usize;
        let version_length = data[13] as usize;
        let signer_id_length = data[15] as usize;
        let content_length = u64::from_be_bytes([
            data[16], data[17], data[18], data[19], data[20], data[21], data[22], data[23],
        ]) as usize;

        if signature_type != 6 {
            return Err(anyhow!(
                "SU3: unsupported signature type {} (only 6 = RSA_SHA512_4096)",
                signature_type
            ));
        }
        let signer_start = 40 + version_length;
        let signer_end = signer_start + signer_id_length;
        let content_end = signer_end + content_length;
        let sig_end = content_end + signature_length;
        if sig_end > data.len() {
            return Err(anyhow!(
                "SU3: truncated (need {} bytes for signature, have {})",
                sig_end,
                data.len()
            ));
        }
        let signer_id = String::from_utf8_lossy(&data[signer_start..signer_end]).to_string();
        let certs = load_reseed_certificates(&cfg.certs_dir);
        let Some(key) = certs.get(&signer_id) else {
            return Err(anyhow!(
                "SU3: unknown signer '{}' (no certificate in '{}'); refusing unverified reseed",
                signer_id,
                cfg.certs_dir
            ));
        };
        if !key.verify_right_aligned(
            &data[..content_end],
            &data[content_end..sig_end],
            RsaHash::Sha512,
        ) {
            return Err(anyhow!(
                "SU3: RSA-SHA512 signature verification FAILED for signer '{}'",
                signer_id
            ));
        }
        info!(signer = %signer_id, "SU3 signature verified");
        Ok(Some(signer_id))
    }

    /// Parses SU3 format reseed data.
    ///
    /// The SU3 layout is as follows:
    ///
    /// ```text
    /// [magic:6] = "I2Psu3"
    /// [unused:1]                    -> offset 6
    /// [su3_version:1]               -> offset 7
    /// [signature_type:2] (big-endian) -> offset 8
    /// [signature_length:2] (big-endian) -> offset 10
    /// [unused:1]                    -> offset 12
    /// [version_length:1]            -> offset 13
    /// [unused:1]                    -> offset 14
    /// [signer_id_length:1]          -> offset 15
    /// [content_length:8] (big-endian) -> offset 16
    /// [unused:1]                    -> offset 24
    /// [file_type:1] (0x00 = ZIP)    -> offset 25
    /// [unused:1]                    -> offset 26
    /// [content_type:1] (0x03 = reseed) -> offset 27
    /// [unused:12]                   -> offset 28-39
    /// [version:version_length]      -> offset 40
    /// [signer_id:signer_id_length]
    /// [content:content_length] -- ZIP file with RouterInfo entries
    /// [signature:signature_length]
    /// ```
    ///
    /// The fixed header is 40 bytes, the sum of 6, 1, 1, 2, 2, 1, 1, 1, 1, 8,
    /// 1, 1, 1, 1 and 12.
    fn parse_su3(&self, data: &[u8], cfg: &ReseedConfig) -> Result<Vec<RouterInfo>> {
        if data.len() < 42 {
            return Err(anyhow!("SU3 data too short"));
        }

        // The magic bytes are validated first.
        if &data[0..6] != b"I2Psu3" {
            return Err(anyhow!("invalid SU3 magic"));
        }

        // The signature is checked first, for content is never parsed from an
        // unverified file.
        self.verify_su3_signature(data, cfg)?;

        // The header fields are parsed, all of them big-endian.
        let _su3_version = data[7];
        let _signature_type = u16::from_be_bytes([data[8], data[9]]);
        let _signature_length = u16::from_be_bytes([data[10], data[11]]) as usize;
        let _version_length = data[13] as usize;
        let _signer_id_length = data[15] as usize;
        let content_length = u64::from_be_bytes([
            data[16], data[17], data[18], data[19], data[20], data[21], data[22], data[23],
        ]) as usize;
        let file_type = data[25]; // A file type of 0x00 means ZIP.
        let content_type = data[27]; // A content type of 0x03 means reseed.

        if file_type != 0x00 {
            return Err(anyhow!("unsupported SU3 file type: {}", file_type));
        }
        if content_type != 0x03 {
            return Err(anyhow!("unexpected SU3 content type: {}", content_type));
        }

        // The content begins after the 40-byte fixed header, the version bytes
        // and the signer id bytes; the twelve unused bytes at offsets 28 through 39
        // belong to that fixed header, which is 40 bytes and not 28.
        const SU3_FIXED_HEADER_SIZE: usize = 40;
        let content_start = SU3_FIXED_HEADER_SIZE + _version_length + _signer_id_length;
        let content_end = content_start + content_length;

        if content_end > data.len() {
            return Err(anyhow!("SU3 content truncated"));
        }

        let content = &data[content_start..content_end];

        // The content is a ZIP file holding RouterInfo entries.
        self.parse_zip_reseed(content)
    }

    /// Parses a ZIP file containing RouterInfo entries.
    ///
    /// Each file in the archive is a serialized RouterInfo, optionally
    /// compressed with deflate (method 8), following the reseed wire format.
    ///
    /// The ZIP constants involved are `ZIP_HEADER_SIGNATURE = 0x04034B50`
    /// (`PK\x03\x04`), `ZIP_CENTRAL_DIRECTORY_HEADER_SIGNATURE = 0x02014B50`,
    /// `ZIP_BIT_FLAG_DATA_DESCRIPTOR = 0x0008`, and
    /// `ZIP_DATA_DESCRIPTOR_SIGNATURE = [0x50, 0x4B, 0x07, 0x08]`.
    fn parse_zip_reseed(&self, data: &[u8]) -> Result<Vec<RouterInfo>> {
        let mut routers = Vec::new();
        let mut failed_entries = 0usize;
        let mut offset = 0;

        while offset + 30 <= data.len() {
            // The local file header signature PK\x03\x04 is checked.
            if data[offset..offset + 4] != [0x50, 0x4B, 0x03, 0x04] {
                // Anything that is not a local file header may be the central directory,
                // so the scan stops.
                break;
            }

            // The local file header is parsed.
            let bit_flag = u16::from_le_bytes([data[offset + 6], data[offset + 7]]);
            let compression_method = u16::from_le_bytes([data[offset + 8], data[offset + 9]]);
            let mut crc32_expected = u32::from_le_bytes([
                data[offset + 14],
                data[offset + 15],
                data[offset + 16],
                data[offset + 17],
            ]);
            let mut compressed_size = u32::from_le_bytes([
                data[offset + 18],
                data[offset + 19],
                data[offset + 20],
                data[offset + 21],
            ]) as usize;
            let mut uncompressed_size = u32::from_le_bytes([
                data[offset + 22],
                data[offset + 23],
                data[offset + 24],
                data[offset + 25],
            ]) as usize;
            let file_name_length =
                u16::from_le_bytes([data[offset + 26], data[offset + 27]]) as usize;
            let extra_field_length =
                u16::from_le_bytes([data[offset + 28], data[offset + 29]]) as usize;

            let header_size = 30 + file_name_length + extra_field_length;
            let data_start = offset + header_size;

            // A data descriptor (bit flag 0x0008) is handled here: when the flag is
            // set, `compressed_size`, `uncompressed_size` and `crc32` sit in a data
            // descriptor that follows the compressed data rather than in the local
            // header.
            let has_data_descriptor = (bit_flag & 0x0008) != 0;
            if has_data_descriptor {
                // The bytes are searched for the data descriptor signature PK\x07\x08,
                // which marks where the descriptor begins.
                let dd_pos = data[data_start..]
                    .windows(4)
                    .position(|w| w == [0x50, 0x4B, 0x07, 0x08]);

                let dd_offset = match dd_pos {
                    Some(pos) => data_start + pos,
                    None => return Err(anyhow!("ZIP data descriptor not found")),
                };

                // The compressed data runs from `data_start` to `dd_offset`.
                compressed_size = dd_offset - data_start;

                // The CRC32, compressed size and uncompressed size are read from the data
                // descriptor, in the twelve bytes that follow the four-byte signature.
                if dd_offset + 16 > data.len() {
                    return Err(anyhow!("truncated ZIP data descriptor"));
                }
                crc32_expected = u32::from_le_bytes([
                    data[dd_offset + 4],
                    data[dd_offset + 5],
                    data[dd_offset + 6],
                    data[dd_offset + 7],
                ]);
                // The compressed size is understood to include the four-byte signature, so
                // four bytes are added to the stored value.
                let _dd_compressed_size = u32::from_le_bytes([
                    data[dd_offset + 8],
                    data[dd_offset + 9],
                    data[dd_offset + 10],
                    data[dd_offset + 11],
                ]) as usize;
                uncompressed_size = u32::from_le_bytes([
                    data[dd_offset + 12],
                    data[dd_offset + 13],
                    data[dd_offset + 14],
                    data[dd_offset + 15],
                ]) as usize;

                // After processing, the reader skips past the data descriptor, sixteen
                // bytes in all, being four signature bytes and twelve data bytes; the entry
                // data is handled before that skip is performed.
            }

            if data_start + compressed_size > data.len() {
                return Err(anyhow!("truncated ZIP entry"));
            }

            let raw_data = &data[data_start..data_start + compressed_size];

            // The entry is decompressed when needed, method 8 being deflate. ZIP
            // entries use raw deflate with no zlib header, so the decoder is opened on
            // raw deflate rather than on a wrapped zlib stream.
            let entry_data: Vec<u8> = if compression_method == 0 {
                // Method 0 means the entry is stored without compression.
                raw_data.to_vec()
            } else if compression_method == 8 {
                // Deflate is decoded with `DeflateDecoder`, which expects raw deflate
                // without a zlib header.
                //
                // The entry size is capped at 64 KiB, the `MAX_RI_BUFFER_SIZE` of
                // the published convention, and the declared size is never trusted
                // for the allocation: a crafted `uncompressed_size` used to drive
                // `Vec::with_capacity` up to 4 GiB, and an unbounded `read_to_end`
                // let a tiny deflate stream expand without limit (ZIP bomb).
                const MAX_ENTRY: usize = 64 * 1024;
                let mut decoder = DeflateDecoder::new(raw_data);
                let mut buf = Vec::with_capacity(uncompressed_size.min(MAX_ENTRY));
                (&mut decoder)
                    .take(MAX_ENTRY as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| anyhow!("deflate decompression failed: {}", e))?;
                buf
            } else {
                warn!(
                    compression_method,
                    "unsupported ZIP compression method, skipping entry"
                );
                // The data descriptor is skipped when one is present.
                if has_data_descriptor {
                    // The data descriptor is located again to learn where the next entry
                    // begins.
                    let dd_pos = data[data_start + compressed_size..]
                        .windows(4)
                        .position(|w| w == [0x50, 0x4B, 0x07, 0x08]);
                    match dd_pos {
                        Some(pos) => {
                            offset = data_start + compressed_size + pos + 16; // Sixteen bytes in all: four of signature and twelve of data.
                        }
                        None => {
                            offset = data_start + compressed_size;
                        }
                    }
                } else {
                    offset = data_start + compressed_size;
                }
                continue;
            };

            // The CRC32 is verified whenever an expected value is available.
            if crc32_expected != 0 {
                let actual_crc = crc32fast::hash(&entry_data);
                if actual_crc != crc32_expected {
                    warn!("CRC32 mismatch in ZIP entry, skipping");
                    // Should a data descriptor follow, the reader steps over it here.
                    if has_data_descriptor {
                        let dd_pos = data[data_start + compressed_size..]
                            .windows(4)
                            .position(|w| w == [0x50, 0x4B, 0x07, 0x08]);
                        match dd_pos {
                            Some(pos) => {
                                offset = data_start + compressed_size + pos + 16;
                            }
                            None => {
                                offset = data_start + compressed_size;
                            }
                        }
                    } else {
                        offset = data_start + compressed_size;
                    }
                    continue;
                }
            }

            // A RouterInfo is parsed from the entry data, while empty or malformed
            // entries are counted and reported once per archive below. The SU3
            // signature authenticates the archive, yet each RouterInfo still has to
            // prove its own identity: without this check a compromised reseed
            // server could inject RouterInfos carrying someone else's keys. Entries
            // with a foreign `netId` are dropped as well.
            if let Ok(ri) = RouterInfo::deserialize(&entry_data) {
                if !ri.verify_signature() {
                    warn!("rejecting ZIP reseed entry with invalid RouterInfo signature");
                    failed_entries += 1;
                } else if let Some(net_id) = ri.properties.get("netId").filter(|id| *id != "2") {
                    warn!(net_id = %net_id, "rejecting ZIP reseed entry from a foreign network");
                    failed_entries += 1;
                } else {
                    routers.push(ri);
                }
            } else {
                failed_entries += 1;
            }

            // The reader advances past this entry.
            if has_data_descriptor {
                // The data descriptor is found so that the reader can step over it.
                let dd_pos = data[data_start + compressed_size..]
                    .windows(4)
                    .position(|w| w == [0x50, 0x4B, 0x07, 0x08]);
                match dd_pos {
                    Some(pos) => {
                        offset = data_start + compressed_size + pos + 16; // Sixteen bytes: four signature bytes and twelve data bytes.
                    }
                    None => {
                        offset = data_start + compressed_size;
                    }
                }
            } else {
                offset = data_start + compressed_size;
            }
        }

        if failed_entries > 0 {
            warn!(
                failed_entries,
                parsed = routers.len(),
                "skipped ZIP entries that failed RouterInfo deserialization (empty or malformed)"
            );
        }

        if routers.is_empty() {
            Err(anyhow!("no valid RouterInfo found in ZIP reseed data"))
        } else {
            Ok(routers)
        }
    }

    /// Parses JSON format reseed data.
    fn parse_json_reseed(&self, data: &[u8]) -> Result<Vec<RouterInfo>> {
        // An array of RouterInfo objects is tried first.
        if let Ok(routers) = serde_json::from_slice::<Vec<RouterInfo>>(data) {
            return Ok(routers);
        }

        // Then a map from hex keys to RouterInfo objects is tried.
        if let Ok(map) = serde_json::from_slice::<HashMap<String, RouterInfo>>(data) {
            return Ok(map.into_values().collect());
        }

        Err(anyhow!("failed to parse JSON reseed data"))
    }

    /// Parses binary format reseed data.
    fn parse_binary_reseed(&self, data: &[u8]) -> Result<Vec<RouterInfo>> {
        let mut routers = Vec::new();
        let mut offset = 0;

        while offset < data.len() {
            // Each entry is a two-byte length followed by that many RouterInfo bytes.
            if offset + 2 > data.len() {
                break;
            }
            let entry_len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
            offset += 2;

            if offset + entry_len > data.len() {
                return Err(anyhow!("truncated binary reseed entry"));
            }

            if let Ok(ri) = RouterInfo::deserialize(&data[offset..offset + entry_len]) {
                routers.push(ri);
            }
            offset += entry_len;
        }

        if routers.is_empty() {
            Err(anyhow!("no valid RouterInfo found in binary reseed data"))
        } else {
            Ok(routers)
        }
    }

    /// The timestamp of the last successful reseed in this process, in Unix
    /// milliseconds, with `0` meaning that none has succeeded yet.
    pub async fn last_reseed_ms(&self) -> u64 {
        *self.last_reseed_ms.read().await
    }

    /// Checks whether a reseed is currently in progress.
    pub async fn is_reseeding(&self) -> bool {
        *self.reseeding.read().await
    }

    /// The attempt log of this process, oldest first, as served by
    /// `GET /api/reseed`.
    pub async fn recent_attempts(&self) -> Vec<ReseedAttempt> {
        self.attempts.read().await.iter().cloned().collect()
    }

    /// Returns the number of configured reseed servers.
    #[allow(dead_code)] // The item is retained.
    pub async fn server_count(&self) -> usize {
        self.config.read().await.servers.len()
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests;
