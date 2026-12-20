//! The on-disk locations a fresh process derives before any configuration file is read, and so before it has heard any word about itself.

use std::ffi::OsString;
use std::path::PathBuf;

/// Where `config.json`, keys and the NetDB live when no data directory is
/// configured.
///
/// The result is always a real path. `~` is a shell invention, not something the
/// kernel expands, so the old `PathBuf::from("~/.local/share")` made the router
/// create a literal `./~` directory in whatever working directory it was started.
/// `XDG_DATA_HOME` and `HOME` are expanded here, and a system daemon that has
/// neither falls back to the platform's per-service state directory, an address the
/// machine keeps even when no one is at home.
///
/// On Windows an empty `LOCALAPPDATA`, the shape a stripped service environment
/// often presents, used to resolve to the relative `./i2p-rs`, which put the
/// router keys and the NetDB into the service's working directory; the fallback
/// chain below is absolute at every step.
pub fn default_data_dir() -> PathBuf {
    default_data_dir_from(|key| std::env::var_os(key))
}

/// The pure form of [`default_data_dir`]: `lookup` returns an environment value
/// (`None` when unset) and is the only source of platform knowledge, which keeps
/// the fallback order testable without mutating the process environment from
/// parallel tests.
fn default_data_dir_from(lookup: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    let non_empty = |key: &str| lookup(key).filter(|value| !value.is_empty());
    if cfg!(target_os = "windows") {
        let base = non_empty("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| non_empty("APPDATA").map(PathBuf::from))
            .or_else(|| {
                non_empty("USERPROFILE")
                    .map(|profile| PathBuf::from(profile).join("AppData").join("Local"))
            })
            // With no user environment at all, the machine-wide location is used, matching
            // the `hier(7)` fallback below; the path is never relative, so the directory
            // cannot wander with the working directory.
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        return base.join("i2p-rs");
    }
    if let Some(xdg) = non_empty("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("i2p-rs");
    }
    if let Some(home) = non_empty("HOME") {
        return PathBuf::from(home).join(".local/share/i2p-rs");
    }
    // A root daemon with no user environment settles on the `hier(7)` state
    // directory.
    if cfg!(target_os = "freebsd") {
        PathBuf::from("/var/db/i2p-rs")
    } else {
        PathBuf::from("/var/lib/i2p-rs")
    }
}

#[cfg(test)]
mod tests;
