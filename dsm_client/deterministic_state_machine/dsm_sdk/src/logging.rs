// SPDX-License-Identifier: MIT OR Apache-2.0

//! # Portable Logging and Panic Handling
//!
//! Provides platform-adaptive logging (Android logcat via `android_logger`,
//! desktop via `env_logger`) and a chained panic hook that captures Rust
//! panics with full backtraces before forwarding to the previous hook.
//!
//! Log format omits wall-clock unix_tss to comply with the DSM determinism
//! invariant.

use std::sync::Once;
use log::{LevelFilter, info, error};

static LOGGER_INIT: Once = Once::new();
static PANIC_HOOK_INIT: Once = Once::new();

#[cfg(target_os = "android")]
fn init_backend() {
    use android_logger::FilterBuilder;
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(LevelFilter::Debug)
            .with_tag("DSM_RUST")
            .with_filter(FilterBuilder::new().parse("debug").build()),
    );
}

/// On iOS Rust's log goes to the host (`ffi::host_bridge::HostLogger`), so
/// the app's own log and Rust's are read back together.
#[cfg(all(not(target_os = "android"), feature = "ffi"))]
fn init_backend() {
    if let Err(e) = log::set_logger(&crate::ffi::host_bridge::HostLogger) {
        eprintln!("the Rust log backend was not installed: {e}");
        return;
    }
    log::set_max_level(LevelFilter::Debug);
}

#[cfg(all(not(target_os = "android"), not(feature = "ffi")))]
fn init_backend() {
    use std::io::Write;

    let mut b = env_logger::Builder::from_default_env();
    b.filter_level(LevelFilter::Info);
    // Allow RUST_LOG to raise/lower; default to info if unset.
    if std::env::var("RUST_LOG").is_err() {
        b.filter_module("dsm", LevelFilter::Info);
        b.filter_module("dsm_sdk", LevelFilter::Info);
    }
    // NOTE: No wall-clock markers in logs (determinism + repo policy).
    b.format(|buf, record| writeln!(buf, "[{}] {}", record.level(), record.args()));
    let _ = b.try_init();
}

pub fn init_android_device_logging() {
    LOGGER_INIT.call_once(|| {
        init_backend();
        log_initialization_info();
    });
}

fn log_initialization_info() {
    info!("=== DSM Rust Logging Initialized ===");
    info!("Target OS: {0}", std::env::consts::OS);
    info!("Arch    : {0}", std::env::consts::ARCH);
    info!("Package : {0}", env!("CARGO_PKG_NAME"));
    info!("Version : {0}", env!("CARGO_PKG_VERSION"));
    #[cfg(debug_assertions)]
    info!("Build   : Debug");
    #[cfg(not(debug_assertions))]
    info!("Build   : Release");
}

pub fn init_panic_handler() {
    PANIC_HOOK_INIT.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            error!("🦀💥 RUST PANIC: {info}");
            let bt = std::backtrace::Backtrace::capture();
            error!("Backtrace:\n{bt}");
            prev(info);
        }));
        info!("Rust panic handler initialized (chained).");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── init functions ─────────────────────────────────────────────

    #[test]
    fn init_logging_does_not_panic() {
        init_android_device_logging();
    }

    #[test]
    fn init_logging_idempotent() {
        init_android_device_logging();
        init_android_device_logging();
    }

    #[test]
    fn init_panic_handler_does_not_panic() {
        init_panic_handler();
    }

    #[test]
    fn init_panic_handler_idempotent() {
        init_panic_handler();
        init_panic_handler();
    }

    // ── combined init ──────────────────────────────────────────────

    #[test]
    fn init_both_logging_and_panic_handler() {
        init_android_device_logging();
        init_panic_handler();
        init_android_device_logging();
        init_panic_handler();
    }
}
