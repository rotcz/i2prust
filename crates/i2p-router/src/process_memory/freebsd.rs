use super::ProcessMemory;

/// On FreeBSD, where `procfs` is optional and has been unmounted by default
/// since 15.0, `/proc/curproc/status` offers only the fast path and reports
/// current RSS; `getrusage(RUSAGE_SELF)` always works and reports `ru_maxrss`
/// in kilobytes here, which is a **peak** resident set, unlike macOS where
/// the field counts bytes.
pub(crate) fn process_memory() -> ProcessMemory {
    let from_procfs = std::fs::read_to_string("/proc/curproc/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                let rest = line.strip_prefix("VmRSS:")?;
                let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
                Some(kib.saturating_mul(1024))
            })
        });
    if from_procfs.is_some() {
        return ProcessMemory {
            rss: from_procfs,
            commit: None,
            rss_source: "procfs./proc/curproc/status.VmRSS",
            rss_native_unit: "KiB",
            rss_is_peak: false,
        };
    }
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: The call to `getrusage` initializes every byte of the `rusage`
    // structure behind the supplied pointer.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return ProcessMemory {
            rss: None,
            commit: None,
            rss_source: "getrusage.ru_maxrss",
            rss_native_unit: "KiB",
            rss_is_peak: true,
        };
    }
    // SAFETY: The successful call above has initialized the structure, so
    // reading it is sound.
    let usage = unsafe { usage.assume_init() };
    let rss = (usage.ru_maxrss as u64).saturating_mul(1024);
    ProcessMemory {
        rss: (rss > 0).then_some(rss),
        commit: None,
        rss_source: "getrusage.ru_maxrss",
        rss_native_unit: "KiB",
        rss_is_peak: true,
    }
}
