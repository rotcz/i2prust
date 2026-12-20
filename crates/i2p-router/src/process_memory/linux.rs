use super::ProcessMemory;

/// Across Linux, resident memory is read from `/proc/self/statm`, where the
/// resident page count is multiplied by the page size, and because Linux has
/// no per-process commit charge to set beside the Windows `PagefileUsage`
/// value, `commit_mb` remains null rather than presenting virtual size as a
/// commit figure.
pub(crate) fn process_memory() -> ProcessMemory {
    // The columns of `/proc/self/statm` are `size`, `resident`, `shared`,
    // `text`, `lib`, `data`, and `dt`, all expressed in pages.
    // SAFETY: `sysconf` receives a constant name and therefore waits on no
    // caller-side precondition.
    let page_size = match unsafe { libc::sysconf(libc::_SC_PAGESIZE) } {
        n if n > 0 => n as u64,
        _ => 4096,
    };
    let rss = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|statm| {
            let resident: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
            Some(resident.saturating_mul(page_size))
        });
    ProcessMemory {
        rss,
        commit: None,
        rss_source: "procfs./proc/self/statm.resident",
        rss_native_unit: "pages",
        rss_is_peak: false,
    }
}
