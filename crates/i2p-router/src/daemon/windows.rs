use anyhow::Result;
use tracing::warn;
use super::{image_matches_ours, PidCheck};

/// On Windows there is no `fork`, so the process stays calmly in the
/// foreground and this call does nothing, as its documentation promises.
pub(super) fn daemonize_process(log_dir: Option<&std::path::Path>) -> Result<()> {
    let _ = log_dir;
    warn!(
        "--daemonize is not supported on this platform (Windows services are the \
         equivalent); staying in the foreground"
    );
    Ok(())
}


pub(super) fn identify_pid(pid: u32) -> PidCheck {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    // SAFETY: `OpenProcess` asks only for query access to another process, every
    // path that obtains a handle closes it, and `QueryFullProcessImageNameW`
    // writes at most `len` UTF-16 units into a buffer we own before reporting,
    // truthfully, how many of them it used.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        // In windows-sys 0.52 `HANDLE` is merely an integer, and the cast preserves
        // that quiet assumption should the binding ever become a pointer type.
        if handle as isize == 0 {
            return if GetLastError() == ERROR_ACCESS_DENIED {
                // The process lives, yet it is protected or belongs to another user, so its
                // image stays beyond our reach.
                PidCheck::Unidentified
            } else {
                PidCheck::Stale
            };
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        let verdict = if ok == 0 {
            PidCheck::Unidentified
        } else {
            let image = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
            if image_matches_ours(&image) {
                PidCheck::OurInstance
            } else {
                PidCheck::Stale
            }
        };
        CloseHandle(handle);
        verdict
    }
}


pub(super) fn raise_nofile_limit(_session_max: usize) -> Option<(u64, u64)> {
    None
}
