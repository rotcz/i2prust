use super::ProcessMemory;

/// On macOS the reading comes from `getrusage(RUSAGE_SELF)`, whose
/// `ru_maxrss` is documented in bytes and records a **peak** resident set
/// rather than the volume resident at the moment of the call.
#[cfg(target_os = "macos")]
pub(crate) fn process_memory() -> ProcessMemory {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: `getrusage` writes the entire `rusage` structure into the
    // supplied pointer, which is valid for the duration of the call.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return ProcessMemory {
            rss: None,
            commit: None,
            rss_source: "getrusage.ru_maxrss",
            rss_native_unit: "bytes",
            rss_is_peak: true,
        };
    }
    // SAFETY: The successful call above initialized the whole structure
    // before this read.
    let usage = unsafe { usage.assume_init() };
    ProcessMemory {
        rss: Some(usage.ru_maxrss as u64),
        commit: None,
        rss_source: "getrusage.ru_maxrss",
        rss_native_unit: "bytes",
        rss_is_peak: true,
    }
}

/// On platforms without a native memory probe, the report keeps its shape and
/// leaves both RSS and commit charge as unknown.
#[cfg(not(target_os = "macos"))]
pub(crate) fn process_memory() -> ProcessMemory {
    ProcessMemory {
        rss: None,
        commit: None,
        rss_source: "unavailable",
        rss_native_unit: "bytes",
        rss_is_peak: false,
    }
}
