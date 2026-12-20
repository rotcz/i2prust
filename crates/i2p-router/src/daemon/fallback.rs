use anyhow::Result;
use tracing::warn;
use super::{image_matches_ours, our_image_name, PidCheck};

pub(super) fn daemonize_process(_log_dir: Option<&std::path::Path>) -> Result<()> {
    warn!("--daemonize is not supported on this platform; staying in the foreground");
    Ok(())
}

pub(super) fn identify_pid(pid: u32) -> PidCheck {
    let ours = our_image_name();
    if let Ok(name) = std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
        let name = name.trim();
        let matches = name == ours || (name.len() >= 15 && ours.starts_with(name));
        return if matches { PidCheck::OurInstance } else { PidCheck::Stale };
    }
    if let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
        return if image_matches_ours(&exe.to_string_lossy()) { PidCheck::OurInstance } else { PidCheck::Stale };
    }
    PidCheck::Stale
}

pub(super) fn raise_nofile_limit(_session_max: usize) -> Option<(u64, u64)> {
    None
}
