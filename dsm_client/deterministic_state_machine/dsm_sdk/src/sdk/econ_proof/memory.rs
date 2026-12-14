// SPDX-License-Identifier: MIT OR Apache-2.0

//! The process's peak resident memory around each proof: on Android (Linux) the kernel's high-water mark `VmHWM`,
//! lowered to the current resident set before each proof (`/proc/self/clear_refs`, value 5); elsewhere the process's
//! lifetime maximum (`getrusage`), which never lowers.

/// Lowers the high-water mark to what the process holds now, where the kernel allows it.
pub fn reset_peak() -> Result<(), String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::write("/proc/self/clear_refs", b"5").map_err(|e| format!("/proc/self/clear_refs: {e}"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Err("this system keeps only the lifetime peak".to_string())
    }
}

/// The resident memory the process holds now, in KiB (`VmRSS`): read right after the peak is lowered, it is where a
/// proof starts, so the proof's own memory is the peak after it less this. Unread elsewhere.
pub fn current_rss_kb() -> Result<u64, String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        status_kb("VmRSS:")
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Err("this system reports only the lifetime peak".to_string())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn status_kb(key: &str) -> Result<u64, String> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| format!("/proc/self/status: {e}"))?;
    let line = status
        .lines()
        .find(|l| l.starts_with(key))
        .ok_or_else(|| format!("/proc/self/status has no {key} line"))?;
    line.trim_start_matches(key)
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse::<u64>()
        .map_err(|e| format!("{line:?}: {e}"))
}

/// The peak resident memory in KiB.
pub fn peak_rss_kb() -> Result<u64, String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        status_kb("VmHWM:")
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SAFETY: `usage` is a writable `struct rusage`; RUSAGE_SELF names this process.
        let failed = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0;
        if failed {
            return Err(format!("getrusage: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: getrusage succeeded, so it wrote the whole struct.
        let usage = unsafe { usage.assume_init() };
        // macOS reports bytes.
        Ok(u64::try_from(usage.ru_maxrss).map_err(|e| format!("ru_maxrss: {e}"))? / 1024)
    }
}
