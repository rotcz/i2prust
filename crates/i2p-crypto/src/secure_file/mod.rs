//! This module performs atomic, permission-restricted writes for files
//! that hold secrets.
//!
//! D that `keys.json` and `destination.keys.json` were written with `fs::write`,
//! which leaves the file at mode `0666 & ~umask` (0644 under the usual `umask 022`)
//! and publishes it non-atomically. The reference implementations guard such files
//! more carefully: one narrows its process umask so that new files are created at
//! 0027 at worst, and the other sets permissions explicitly on the stream before
//! writing.
//!
//! This helper writes to a temporary file next to the target with mode
//! 0600 (Unix), fsyncs it and renames it into place, so a crash leaves
//! either the old or the new file, never a truncated key.

use std::io::Write;
use std::path::Path;

#[cfg(unix)]
#[path = "unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
#[cfg(not(any(unix, windows)))]
#[path = "fallback.rs"]
mod platform;

/// Writes `data` to `path` atomically, with owner-only permissions.
///
/// Parent directories are created as needed. On Unix the file is created with mode
/// `0600`. On Windows an explicit owner-only NTFS DACL is applied, with
/// `PROTECTED_DACL_SECURITY_INFORMATION` blocking directory ACL inheritance, and
/// `rename` retries the transient `ERROR_SHARING_VIOLATION` and
/// `ERROR_ACCESS_DENIED` failures caused by concurrent antivirus or indexer scans.
pub fn write_secret<P: AsRef<Path>>(path: P, data: &[u8]) -> std::io::Result<()> {
    let path = path.as_ref();
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "secret".to_string());
    let tmp = path.with_file_name(format!(".{}.tmp{}", file_name, std::process::id()));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    platform::configure_open_options(&mut opts);

    let written = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        platform::tighten_permissions_before_write(&tmp)?;
        f.write_all(data)?;
        // The flush is the promise behind the rename that follows: when the
        // machine loses power, the published name must never point at a file
        // whose contents were still lingering in the page cache.
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = platform::rename_with_retry(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    platform::tighten_permissions_after_rename(path)?;
    Ok(())
}

#[cfg(test)]
mod tests;
