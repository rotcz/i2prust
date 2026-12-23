use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub(super) fn configure_open_options(opts: &mut std::fs::OpenOptions) {
    opts.mode(0o600);
}

pub(super) fn tighten_permissions_before_write(_file: &std::fs::File, _path: &Path) -> io::Result<()> {
    Ok(())
}

pub(super) fn tighten_permissions_after_rename(path: &Path) -> io::Result<()> {
    // A file left behind by an older build may keep its 0644 mode across
    // the rename on some filesystems, so the permissions are narrowed once
    // more after the name has settled into place.
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

pub(super) fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::rename(from, to)
}
