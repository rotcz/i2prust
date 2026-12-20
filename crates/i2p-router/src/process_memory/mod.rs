/// Point-in-time process memory readings, and the meaning one gives them.
///
/// When the third column of the resource report is read beside the tracked live
/// heap ([`heap::live_bytes`]), a heap close to RSS suggests that the memory
/// remains reachable, while a heap far below RSS suggests an allocator holding
/// pages it cannot return; these were the two candidates the series could not
/// separate. The fields `rss_source`, `rss_native_unit`, and `rss_is_peak` keep a
/// platform whose only reading is a high-water mark (`getrusage.ru_maxrss`) from
/// being mistaken for one that reports current RSS.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ProcessMemory {
    pub(crate) rss: Option<u64>,
    pub(crate) commit: Option<u64>,
    pub(crate) rss_source: &'static str,
    pub(crate) rss_native_unit: &'static str,
    pub(crate) rss_is_peak: bool,
}

#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(target_os = "freebsd")]
#[path = "freebsd.rs"]
mod platform;
#[cfg(not(any(windows, target_os = "linux", target_os = "freebsd")))]
#[path = "fallback.rs"]
mod platform;

pub(crate) use platform::process_memory;
