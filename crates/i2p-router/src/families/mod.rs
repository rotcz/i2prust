//! Router family support for I2P.
//!
//! Router families group together several routers operated by the same entity, and the
//! manager offers:
//!
//! - It manages family membership, including joins, departures, and the list of
//!   members.
//! - It verifies family signatures, which prove membership.
//! - It keeps family configuration, including the name and signing keys.
//! - It guides family-aware peer selection, so that several peers from one family
//!   do not share a tunnel.

use base64::Engine;
use i2p_core::RouterInfo;
use i2p_crypto::rsa::FamilyCertKey;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

/// This structure holds the configuration of one router family.
#[derive(Debug, Clone)]
pub struct FamilyConfig {
    /// The family name is stored here, for example `i2p-projekt` or `mk16`.
    #[allow(dead_code)] // The attribute stays by deliberate choice, with the reason recorded in the dead-code inventory.
    pub name: String,
    /// The family signature verification key is an Ed25519 public key of 32 bytes.
    #[allow(dead_code)] // Retained under the verdict written in the dead-code record.
    pub signing_key: Option<[u8; 32]>,
    /// When this flag is set, the router participates in the family.
    #[allow(dead_code)] // Kept intentionally; the dead-code ledger explains its presence.
    pub enabled: bool,
    /// When set, this preference favors peers from the same family, a mode useful for
    /// testing and private networks.
    #[allow(dead_code)] // This allowance survives because the dead-code inventory says it should.
    pub prefer_family: bool,
    /// When set, this flag excludes peers from the same family so that one family does
    /// not become a single point of failure.
    #[allow(dead_code)] // The dead-code record is the reason this attribute remains.
    pub exclude_family: bool,
}

impl Default for FamilyConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            signing_key: None,
            enabled: false,
            prefer_family: false,
            exclude_family: true,
        }
    }
}

/// This structure describes a known router family together with its members.
#[derive(Debug, Clone)]
pub struct RouterFamily {
    /// This field stores the family name normalized to lowercase.
    #[allow(dead_code)] // Kept by decision, as the dead-code verdict records.
    pub name: String,
    /// The family signature verification key, either `ECDSA-P256` or `Ed25519`, is
    /// present when it was loaded from a certificate or registered explicitly.
    pub signing_key: Option<FamilyCertKey>,
    /// This set holds the public keys of the router members.
    pub members: HashSet<[u8; 32]>,
    /// The last update is recorded here in milliseconds since the epoch.
    pub last_updated_ms: u64,
}

/// The families manager keeps the register of router families and their members.
#[derive(Clone)]
pub struct FamiliesManager {
    /// This field holds our own family configuration.
    #[allow(dead_code)] // This field remains with its verdict noted in the dead-code ledger.
    config: Arc<RwLock<FamilyConfig>>,
    /// Known families are stored here, keyed by family name.
    families: Arc<RwLock<HashMap<String, RouterFamily>>>,
    /// This reverse lookup maps a router key to its family name.
    router_to_family: Arc<RwLock<HashMap<[u8; 32], String>>>,
}

impl FamiliesManager {
    /// Creates a families manager with an empty registry and the default configuration.
    pub fn new() -> Self {
        Self {
            config: Arc::new(RwLock::new(FamilyConfig::default())),
            families: Arc::new(RwLock::new(HashMap::new())),
            router_to_family: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Creates a families manager around the supplied configuration, with an empty
    /// registry.
    #[allow(dead_code)] // The constructor is retained under the recorded dead-code verdict.
    pub fn with_config(config: FamilyConfig) -> Self {
        Self {
            config: Arc::new(RwLock::new(config)),
            families: Arc::new(RwLock::new(HashMap::new())),
            router_to_family: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Returns a copy of the current family configuration.
    #[allow(dead_code)] // This accessor stays for the reason the dead-code inventory gives.
    pub async fn config(&self) -> FamilyConfig {
        self.config.read().await.clone()
    }

    /// Replaces the current family configuration with the supplied one.
    #[allow(dead_code)] // Kept deliberately; the dead-code record carries the explanation.
    pub async fn set_config(&self, config: FamilyConfig) {
        *self.config.write().await = config;
    }

    /// Reports whether this router belongs to a family, which requires an enabled
    /// configuration with a non-empty name.
    #[allow(dead_code)] // This check remains because the dead-code verdict preserves it.
    pub async fn is_in_family(&self) -> bool {
        let cfg = self.config.read().await;
        cfg.enabled && !cfg.name.is_empty()
    }

    /// Returns our family name as configured.
    #[allow(dead_code)] // Allowed to remain, with the dead-code inventory as its record.
    pub async fn family_name(&self) -> String {
        self.config.read().await.name.clone()
    }

    /// Registers a router as a member of a family and returns `true` when it was newly
    /// added or `false` when it was already known.
    #[allow(dead_code)] // The registration helper stays by the dead-code verdict.
    pub async fn register_member(&self, family_name: &str, router_key: [u8; 32]) -> bool {
        let mut families = self.families.write().await;
        let mut router_map = self.router_to_family.write().await;

        let key_name = family_name.trim().to_ascii_lowercase();
        let family = families.entry(key_name.clone()).or_insert_with(|| {
            let now = now_ms();
            RouterFamily {
                name: key_name.clone(),
                signing_key: None,
                members: HashSet::new(),
                last_updated_ms: now,
            }
        });

        let is_new = family.members.insert(router_key);
        if is_new {
            family.last_updated_ms = now_ms();
            router_map.insert(router_key, key_name);
            debug!(
                family = family_name,
                router = ?router_key,
                "registered router family member"
            );
        }
        is_new
    }

    /// Registers a family with an Ed25519 signing key and the given initial members.
    #[allow(dead_code)] // Kept on the authority of the dead-code inventory.
    pub async fn register_family(&self, name: &str, signing_key: [u8; 32], members: Vec<[u8; 32]>) {
        self.register_family_key(name, FamilyCertKey::Ed25519(signing_key), members)
            .await;
    }

    /// Registers a family with either an `ECDSA-P256` or an `Ed25519` verification
    /// key.
    pub async fn register_family_key(
        &self,
        name: &str,
        signing_key: FamilyCertKey,
        members: Vec<[u8; 32]>,
    ) {
        let key_name = name.trim().to_ascii_lowercase();
        if key_name.is_empty() {
            return;
        }
        let mut families = self.families.write().await;
        let mut router_map = self.router_to_family.write().await;
        let now = now_ms();

        let family = families
            .entry(key_name.clone())
            .or_insert_with(|| RouterFamily {
                name: key_name.clone(),
                signing_key: Some(signing_key.clone()),
                members: HashSet::new(),
                last_updated_ms: now,
            });

        family.signing_key = Some(signing_key);
        family.last_updated_ms = now;

        for member in members {
            if family.members.insert(member) {
                router_map.insert(member, key_name.clone());
            }
        }

        info!(
            family = %key_name,
            member_count = family.members.len(),
            "registered router family"
        );
    }

    /// Loads X.509 router family certificates (`*.crt`, using `ECDSA-P256` or
    /// `Ed25519`) from `dir`.
    pub async fn load_certificates_from_dir(&self, dir: &Path) -> usize {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return 0;
        };
        let mut loaded = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("crt") {
                continue;
            }
            let Some((cn, key)) = i2p_crypto::rsa::load_family_certificate_file(&path) else {
                warn!(path = %path.display(), "family certificate failed to parse");
                continue;
            };
            // The family name is taken from the issuer CN up to `.family`, with the
            // filename stem as fallback when that common name is absent.
            let name = cn
                .as_deref()
                .map(|s| s.split(".family").next().unwrap_or(s).trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .or_else(|| {
                    path.file_stem()
                        .and_then(|s| s.to_str())
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                });
            let Some(name) = name else {
                continue;
            };
            self.register_family_key(&name, key, Vec::new()).await;
            loaded += 1;
        }
        loaded
    }

    /// Loads bundled and operator-supplied router family certificates at startup,
    /// checking the bundled `certs/family` and `certificates/family` paths first
    /// and then `data_dir/certificates/family` and `data_dir/certs/family`, so that
    /// operator certificates can extend or override the defaults.
    pub async fn load_default_certificates(&self, data_dir: &Path) -> usize {
        let mut candidates: Vec<std::path::PathBuf> = vec![
            std::path::PathBuf::from("certs/family"),
            std::path::PathBuf::from("certificates/family"),
        ];
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("crates/i2p-router/certs/family"));
        }
        let mut total = 0usize;
        for cand in candidates {
            let n = self.load_certificates_from_dir(&cand).await;
            if n > 0 {
                total += n;
                break;
            }
        }
        for user_dir in [
            data_dir.join("certificates").join("family"),
            data_dir.join("certs").join("family"),
        ] {
            total += self.load_certificates_from_dir(&user_dir).await;
        }
        total
    }

    /// Returns the family to which a specific router belongs, if any.
    #[allow(dead_code)] // The accessor remains, as the dead-code record explains.
    pub async fn get_router_family(&self, router_key: &[u8; 32]) -> Option<String> {
        self.router_to_family.read().await.get(router_key).cloned()
    }

    /// Returns all members of the named family.
    #[allow(dead_code)] // This listing helper stays under the dead-code verdict.
    pub async fn get_family_members(&self, family_name: &str) -> Vec<[u8; 32]> {
        let key_name = family_name.trim().to_ascii_lowercase();
        let families = self.families.read().await;
        families
            .get(&key_name)
            .map(|f| f.members.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns the Ed25519 signing key for a family when that family was registered
    /// with Ed25519.
    #[allow(dead_code)] // Retained for the reason entered in the dead-code inventory.
    pub async fn get_family_signing_key(&self, family_name: &str) -> Option<[u8; 32]> {
        match self.get_family_cert_key(family_name).await? {
            FamilyCertKey::Ed25519(k) => Some(k),
            FamilyCertKey::EcdsaP256(_) => None,
        }
    }

    /// Returns the verification key, either `ECDSA-P256` or `Ed25519`, registered for a
    /// family.
    pub async fn get_family_cert_key(&self, family_name: &str) -> Option<FamilyCertKey> {
        let key_name = family_name.trim().to_ascii_lowercase();
        let families = self.families.read().await;
        families
            .get(&key_name)
            .and_then(|f| f.signing_key.clone())
    }

    /// Reports whether a router is a member of our own family.
    #[allow(dead_code)] // The membership check remains by recorded dead-code decision.
    pub async fn is_our_family_member(&self, router_key: &[u8; 32]) -> bool {
        let cfg = self.config.read().await;
        if !cfg.enabled || cfg.name.is_empty() {
            return false;
        }
        let families = self.families.read().await;
        families
            .get(&cfg.name)
            .map(|f| f.members.contains(router_key))
            .unwrap_or(false)
    }

    /// Reports whether two routers belong to the same family.
    #[allow(dead_code)] // This comparison stays, and the dead-code ledger gives the reason.
    pub async fn are_in_same_family(&self, a: &[u8; 32], b: &[u8; 32]) -> bool {
        let router_map = self.router_to_family.read().await;
        match (router_map.get(a), router_map.get(b)) {
            (Some(fa), Some(fb)) => fa == fb,
            _ => false,
        }
    }

    /// Extracts and verifies family information from a RouterInfo (Proposal 120).
    ///
    /// When a certificate or signing key is known for the claimed family, `family.sig`
    /// is mandatory, must decode through either I2P Base64 or standard Base64 to 64
    /// bytes, and must verify over raw `family_lc || ident_hash` with either
    /// `ECDSA-SHA256-P256` or `Ed25519` without double-hashing; a missing, malformed,
    /// or invalid signature returns `None` (`Forged`). When no key is known for the
    /// claimed family, the normalized claim is still returned, so peer selection can
    /// conservatively avoid placing two peers that claim the same family in one tunnel.
    pub async fn extract_from_router_info(&self, ri: &RouterInfo) -> Option<String> {
        let family_name = ri.properties.get("family")?.trim();
        if family_name.is_empty() {
            return None;
        }
        let family_lc = family_name.to_ascii_lowercase();

        if let Some(cert_key) = self.get_family_cert_key(&family_lc).await {
            let Some(sig_b64) = ri.properties.get("family.sig") else {
                warn!(
                    family = %family_name,
                    "missing family.sig for known router family; treating as forged"
                );
                return None;
            };
            // `family.sig` arrives as I2P Base64 on the wire, using `-` and `~` in
            // place of `+` and `/`; standard Base64 is accepted as a fallback.
            let Ok(sig) = i2p_core::i2p_base64::decode(sig_b64)
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(sig_b64))
            else {
                warn!(
                    family = %family_name,
                    "malformed base64 in family.sig for known router family"
                );
                return None;
            };
            if sig.len() != 64 {
                warn!(
                    family = %family_name,
                    sig_len = sig.len(),
                    "invalid family.sig length for known router family"
                );
                return None;
            }
            // Proposal 120 signs the raw concatenation `family_lc || ident_hash`.
            let mut msg = Vec::with_capacity(family_lc.len() + 32);
            msg.extend_from_slice(family_lc.as_bytes());
            msg.extend_from_slice(ri.identity.ident_hash());

            let valid = match cert_key {
                FamilyCertKey::EcdsaP256(pub_xy) => {
                    i2p_crypto::ecdsa::verify_p256(&pub_xy, &msg, &sig)
                }
                FamilyCertKey::Ed25519(pk) => {
                    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
                    VerifyingKey::from_bytes(&pk)
                        .ok()
                        .zip(Signature::from_slice(&sig).ok())
                        .is_some_and(|(vk, s)| vk.verify(&msg, &s).is_ok())
                }
            };
            if valid {
                debug!(family = %family_name, "verified family signature for router");
                return Some(family_name.to_string());
            } else {
                warn!(family = %family_name, "invalid family signature for router");
                return None;
            }
        }

        // With no known family key, the name-based grouping remains in force as a
        // conservative measure.
        Some(family_name.to_string())
    }

    /// Cryptographically verifies that `ri` belongs to a **known** trusted family whose
    /// certificate key is loaded in this manager and whose `family.sig` verifies over
    /// `family_lc || ident_hash`.
    ///
    /// Unlike [`Self::extract_from_router_info`], which conservatively honors unknown
    /// family names to keep two claimants out of one tunnel, Sybil exemption demands
    /// positive cryptographic proof so that an attacker cannot bypass `/24` or `/48`
    /// subnet checks by inventing an arbitrary `family=foo` property.
    pub async fn is_verified_known_family(&self, ri: &RouterInfo) -> bool {
        let Some(family_name) = ri.properties.get("family").map(|s| s.trim()) else {
            return false;
        };
        if family_name.is_empty() {
            return false;
        }
        let family_lc = family_name.to_ascii_lowercase();
        let Some(cert_key) = self.get_family_cert_key(&family_lc).await else {
            return false;
        };
        let Some(sig_b64) = ri.properties.get("family.sig") else {
            return false;
        };
        let Ok(sig) = i2p_core::i2p_base64::decode(sig_b64)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(sig_b64))
        else {
            return false;
        };
        if sig.len() != 64 {
            return false;
        }
        let mut msg = Vec::with_capacity(family_lc.len() + 32);
        msg.extend_from_slice(family_lc.as_bytes());
        msg.extend_from_slice(ri.identity.ident_hash());
        match cert_key {
            FamilyCertKey::EcdsaP256(pub_xy) => {
                i2p_crypto::ecdsa::verify_p256(&pub_xy, &msg, &sig)
            }
            FamilyCertKey::Ed25519(pk) => {
                use ed25519_dalek::{Signature, Verifier, VerifyingKey};
                VerifyingKey::from_bytes(&pk)
                    .ok()
                    .zip(Signature::from_slice(&sig).ok())
                    .is_some_and(|(vk, s)| vk.verify(&msg, &s).is_ok())
            }
        }
    }

    #[allow(dead_code)] // This utility serves the unit tests, as the dead-code inventory notes.
    /// Filters a list of router keys so that no more than `max_per_family` peers from
    /// one family are kept, since several routers from one family in a tunnel would
    /// create a single point of failure.
    pub async fn filter_same_family(
        &self,
        routers: Vec<[u8; 32]>,
        max_per_family: usize,
    ) -> Vec<[u8; 32]> {
        let router_map = self.router_to_family.read().await;
        let mut family_counts: HashMap<String, usize> = HashMap::new();
        let mut result = Vec::with_capacity(routers.len());

        for router in routers {
            let family = router_map.get(&router);
            let count = family
                .and_then(|f| family_counts.get(f))
                .copied()
                .unwrap_or(0);

            if count < max_per_family {
                if let Some(f) = family {
                    *family_counts.entry(f.clone()).or_insert(0) += 1;
                }
                result.push(router);
            }
        }

        result
    }

    /// Returns every family currently known to the manager.
    #[allow(dead_code)] // Kept by the verdict recorded in the dead-code inventory.
    pub async fn all_families(&self) -> Vec<RouterFamily> {
        self.families.read().await.values().cloned().collect()
    }

    /// Returns how many families the manager currently knows.
    pub async fn family_count(&self) -> usize {
        self.families.read().await.len()
    }

    /// Returns how many routers belong to a family.
    pub async fn member_count(&self) -> usize {
        self.router_to_family.read().await.len()
    }

    #[allow(dead_code)] // Used by the unit tests; the dead-code record explains why it stays.
    /// Removes a family and clears the reverse mapping for each of its members.
    pub async fn remove_family(&self, family_name: &str) {
        let mut families = self.families.write().await;
        let mut router_map = self.router_to_family.write().await;

        if let Some(family) = families.remove(family_name) {
            for member in &family.members {
                router_map.remove(member);
            }
            info!(family = family_name, "removed router family");
        }
    }

    /// Prunes every family whose last update is older than `max_age_ms` milliseconds.
    pub async fn prune_older_than(&self, max_age_ms: u64) {
        let now = now_ms();
        let mut families = self.families.write().await;
        let mut router_map = self.router_to_family.write().await;

        let stale: Vec<String> = families
            .iter()
            .filter(|(_, f)| now.saturating_sub(f.last_updated_ms) > max_age_ms)
            .map(|(name, _)| name.clone())
            .collect();

        for name in stale {
            if let Some(family) = families.remove(&name) {
                for member in &family.members {
                    router_map.remove(member);
                }
                info!(family = name, "pruned stale router family");
            }
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests;
