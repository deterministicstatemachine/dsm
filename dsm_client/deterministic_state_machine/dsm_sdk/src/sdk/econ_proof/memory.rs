// SPDX-License-Identifier: MIT OR Apache-2.0

//! The process's peak resident memory around each proof: on Android (Linux) the kernel's high-water mark `VmHWM`,
//! lowered to the current resident set before each proof (`/proc/self/clear_refs`, value 5); elsewhere the process's
//! lifetime maximum (`getrusage`), which never lowers.

/// Hands the heap's free pages back to the system: after a proof the allocator keeps up to 0.9 GB it has freed
/// (measured on the A16, 2026-12-14), which the next proof would reuse but which counts against the app the whole
/// time. Bionic's `mallopt(M_PURGE, 0)` releases them; elsewhere there is nothing to do here. Returns whether the
/// allocator took the request.
pub fn release_free() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        // bionic <malloc.h>: M_PURGE releases the allocator's free pages (API level 28 and later).
        const M_PURGE: libc::c_int = -101;
        extern "C" {
            fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
        }
        // SAFETY: bionic's mallopt takes two ints and touches only the allocator's own state.
        let took = unsafe { mallopt(M_PURGE, 0) };
        if took == 1 {
            Ok(())
        } else {
            Err(format!("mallopt(M_PURGE) returned {took}"))
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        Err("only bionic's allocator is asked to release its free pages".to_string())
    }
}

/// Has the allocator hand pages back to the system as soon as they are freed (bionic's `M_DECAY_TIME` 0) while a proof
/// job runs. An app process runs with decay time 1, set by the zygote: freed pages stay resident until a periodic
/// release, so a proof's freed buffers pile up under its live ones. On the A16 (2026-12-14, 8 payments each way) each
/// proof's own memory was median 277 MiB at decay time 1 and 194 MiB at decay time 0, its live heap the same; the
/// jobs took 6 to 11 percent longer. Elsewhere there is nothing to do here.
pub fn release_at_once() -> Result<(), String> {
    decay_time(0)
}

/// Returns the allocator to the app's own decay time (1) once the job is over.
pub fn release_as_the_app_does() -> Result<(), String> {
    decay_time(1)
}

fn decay_time(value: i32) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        // bionic <malloc.h>: M_DECAY_TIME (API level 27 and later).
        const M_DECAY_TIME: libc::c_int = -100;
        extern "C" {
            fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
        }
        // SAFETY: bionic's mallopt takes two ints and touches only the allocator's own state.
        let took = unsafe { mallopt(M_DECAY_TIME, value) };
        if took == 1 {
            Ok(())
        } else {
            Err(format!("mallopt(M_DECAY_TIME, {value}) returned {took}"))
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        Err(format!(
            "only bionic's allocator takes a decay time ({value})"
        ))
    }
}

/// Lowers the high-water mark to what the process holds now, where the kernel allows it.
pub fn reset_peak() -> Result<(), String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::write("/proc/self/clear_refs", b"5")
            .map_err(|e| format!("/proc/self/clear_refs: {e}"))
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
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("/proc/self/status: {e}"))?;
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
