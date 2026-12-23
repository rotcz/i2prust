use std::io;
use std::path::Path;

pub(super) fn configure_open_options(_opts: &mut std::fs::OpenOptions) {}

pub(super) fn tighten_permissions_before_write(_file: &std::fs::File, _path: &Path) -> io::Result<()> {
    Ok(())
}

pub(super) fn tighten_permissions_after_rename(_path: &Path) -> io::Result<()> {
    Ok(())
}

pub(super) fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::rename(from, to)
}
