use super::ProcessMemory;

/// On Windows, current working-set memory and committed memory are both reported in
/// bytes from `GetProcessMemoryInfo`, together with the source metadata that the
/// resource report carries.
pub(crate) fn process_memory() -> ProcessMemory {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: Both calls are process-local queries, and
    // `PROCESS_MEMORY_COUNTERS` is plain old data whose `cb` field the API
    // requires to be filled with the structure's own size; the call writes
    // only into that initialized structure, never beyond it.
    unsafe {
        let mut counters = std::mem::zeroed::<PROCESS_MEMORY_COUNTERS>();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) == 0 {
            return ProcessMemory {
                rss: None,
                commit: None,
                rss_source: "GetProcessMemoryInfo",
                rss_native_unit: "bytes",
                rss_is_peak: false,
            };
        }
        ProcessMemory {
            rss: Some(counters.WorkingSetSize as u64),
            commit: Some(counters.PagefileUsage as u64),
            rss_source: "GetProcessMemoryInfo.WorkingSetSize",
            rss_native_unit: "bytes",
            rss_is_peak: false,
        }
    }
}

