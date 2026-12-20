use anyhow::{anyhow, Result};
use super::{image_matches_ours, our_image_name, PidCheck};

pub(super) fn daemonize_process(log_dir: Option<&std::path::Path>) -> Result<()> {
    // The first fork lets the parent return to the shell while the child,
    // carrying the future daemon, keeps walking.
    match unsafe { libc::fork() } {
        -1 => return Err(anyhow!("fork failed: {}", std::io::Error::last_os_error())),
        0 => {}
        _ => unsafe { libc::_exit(0) },
    }
    // A new session is begun, deliberately without a controlling terminal.
    if unsafe { libc::setsid() } < 0 {
        return Err(anyhow!(
            "setsid failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // The second fork leaves the daemon no longer a session leader, so no
    // controlling terminal can ever be reacquired by it; this is the old
    // `daemon(3)` discipline, kept for the same reason.
    match unsafe { libc::fork() } {
        -1 => return Err(anyhow!("fork failed: {}", std::io::Error::last_os_error())),
        0 => {}
        _ => unsafe { libc::_exit(0) },
    }
    // The working directory is detached and the file-creation mask is then set,
    // so nothing the daemon later creates inherits the caller's habits.
    let root = std::ffi::CString::new("/").expect("static path");
    if unsafe { libc::chdir(root.as_ptr()) } != 0 {
        return Err(anyhow!(
            "chdir(\"/\") failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // The file-creation mask is set to `umask(S_IWGRP | S_IRWXO)`, which is 0027,
    // because 0022 left every file the router created, `keys.json` included,
    // readable by the group and by the world; a mask this modest keeps those doors
    // shut.
    unsafe { libc::umask(0o027) };

    // The standard streams are redirected: when a log directory was given,
    // output and error append to `router.out` and `router.err`; otherwise all
    // three settle quietly into `/dev/null`.
    let redirect = match log_dir {
        Some(dir) => {
            std::fs::create_dir_all(dir)?;
            let out = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("router.out"))?;
            let err = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("router.err"))?;
            Some((out, err))
        }
        None => None,
    };
    let devnull = std::ffi::CString::new("/dev/null").expect("static path");
    let null_fd = unsafe { libc::open(devnull.as_ptr(), libc::O_RDWR) };
    if null_fd < 0 {
        return Err(anyhow!(
            "open /dev/null failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        use std::os::unix::io::AsRawFd;
        libc::dup2(null_fd, 0);
        match &redirect {
            Some((out, err)) => {
                libc::dup2(out.as_raw_fd(), 1);
                libc::dup2(err.as_raw_fd(), 2);
            }
            None => {
                libc::dup2(null_fd, 1);
                libc::dup2(null_fd, 2);
            }
        }
        if null_fd > 2 {
            libc::close(null_fd);
        }
    }
    drop(redirect); // The originals close here, while descriptors 0, 1 and 2 remain redirected.
    Ok(())
}


pub(super) fn identify_pid(pid: u32) -> PidCheck {
    let ours = our_image_name();
    if let Ok(name) = std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
        let name = name.trim();
        // The kernel truncates `comm` to 15 bytes, so a matching prefix of that
        // length still suffices to recognize our own image.
        let matches = name == ours || (name.len() >= 15 && ours.starts_with(name));
        return if matches {
            PidCheck::OurInstance
        } else {
            PidCheck::Stale
        };
    }
    if let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
        return if image_matches_ours(&exe.to_string_lossy()) {
            PidCheck::OurInstance
        } else {
            PidCheck::Stale
        };
    }
    #[cfg(target_os = "freebsd")]
    if let Some(image) = freebsd_process_path(pid) {
        return if image_matches_ours(&image) {
            PidCheck::OurInstance
        } else {
            PidCheck::Stale
        };
    }
    #[cfg(target_os = "macos")]
    if let Some(image) = macos_process_path(pid) {
        return if image_matches_ours(&image) {
            PidCheck::OurInstance
        } else {
            PidCheck::Stale
        };
    }
    if unsafe { libc::kill(pid as i32, 0) } == 0 {
        return PidCheck::Unidentified;
    }
    PidCheck::Stale
}


/// Returns the executable path of `pid` on macOS through `proc_pidpath`, or `None`
/// when the process has gone quiet or its path cannot be read.
#[cfg(target_os = "macos")]
fn macos_process_path(pid: u32) -> Option<String> {
    // On macOS `PROC_PIDPATHINFO_MAXSIZE` is `4 * MAXPATHLEN`, which comes to
    // 4096 bytes; a buffer of that size asks for all the path the system keeps.
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    // SAFETY: `buf` is valid for writes up to `buf.len()` bytes, and
    // `proc_pidpath` returns the path length in bytes when it succeeds, a value
    // greater than zero, or a value at most zero on error.
    let rc = unsafe {
        proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
        )
    };
    if rc <= 0 || (rc as usize) > buf.len() {
        return None;
    }
    String::from_utf8(buf[..rc as usize].to_vec()).ok()
}


/// Reads the executable path of `pid` from `sysctl(KERN_PROC_PATHNAME)`, and
/// answers `None` when the process has vanished, when it lies beyond our
/// sight, or when it is the kernel itself, whose path is empty.
#[cfg(target_os = "freebsd")]
pub(super) fn freebsd_process_path(pid: u32) -> Option<String> {
    const PATH_BUF_BYTES: usize = 1024;
    let mut buf = [0u8; PATH_BUF_BYTES];
    let mut len: libc::size_t = buf.len();
    let mib: [libc::c_int; 4] = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PATHNAME,
        pid as libc::c_int,
    ];
    // SAFETY: `sysctl` reads the four-element MIB, writes at most `len` bytes
    // into `buf`, and stores back into `len` the number of bytes it actually
    // wrote; `newp` is null because this query only reads.
    let rc = unsafe {
        libc::sysctl(
            mib.as_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null(),
            0,
        )
    };
    if rc != 0 || len == 0 || len > buf.len() {
        return None;
    }
    let written = &buf[..len];
    let end = written
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(written.len());
    if end == 0 {
        return None;
    }
    String::from_utf8(written[..end].to_vec()).ok()
}


pub(super) fn raise_nofile_limit(session_max: usize) -> Option<(u64, u64)> {
    let desired = super::desired_nofile_limit(session_max);
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        let err = std::io::Error::last_os_error();
        tracing::warn!(?err, "RLIMIT_NOFILE: getrlimit failed");
        return None;
    }
    let old_soft = rlim.rlim_cur as u64;
    let hard = rlim.rlim_max as u64;
    if old_soft >= desired {
        tracing::debug!(soft = old_soft, hard, "RLIMIT_NOFILE already sufficient");
        return Some((old_soft, hard));
    }
    let target = if rlim.rlim_max == libc::RLIM_INFINITY {
        desired
    } else {
        desired.min(hard)
    };
    if target > old_soft {
        let next = libc::rlimit {
            rlim_cur: target as libc::rlim_t,
            rlim_max: rlim.rlim_max,
        };
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) };
        if rc == 0 {
            tracing::info!(
                old_soft,
                new_soft = target,
                hard,
                "RLIMIT_NOFILE raised at startup"
            );
            return Some((target, hard));
        }
        #[cfg(target_os = "macos")]
        if target > 10_240 && old_soft < 10_240 {
            let capped = libc::rlimit {
                rlim_cur: 10_240 as libc::rlim_t,
                rlim_max: rlim.rlim_max,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &capped) } == 0 {
                tracing::info!(
                    old_soft,
                    new_soft = 10_240u64,
                    hard,
                    "RLIMIT_NOFILE raised to macOS OPEN_MAX at startup"
                );
                return Some((10_240, hard));
            }
        }
        let err = std::io::Error::last_os_error();
        tracing::warn!(
            old_soft,
            target,
            hard,
            ?err,
            "RLIMIT_NOFILE: setrlimit failed; continuing with existing limit"
        );
    } else {
        tracing::warn!(
            soft = old_soft,
            hard,
            desired,
            "RLIMIT_NOFILE hard limit is below recommended headroom"
        );
    }
    Some((old_soft, hard))
}
