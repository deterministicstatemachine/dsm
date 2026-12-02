// SPDX-License-Identifier: MIT OR Apache-2.0

//! # Tokio Runtime Singleton
//!
//! Provides a process-wide multi-threaded Tokio runtime for the SDK,
//! initialized lazily on first use by [`get_runtime`]. The runtime is never
//! reset during the process lifetime to preserve production safety
//! invariants.

use once_cell::sync::OnceCell;
use log::{error, info};
use tokio::runtime::{Builder, Runtime};

pub(crate) static RUNTIME: OnceCell<Runtime> = OnceCell::new();

fn build_runtime_or_abort() -> Runtime {
    match Builder::new_multi_thread()
        .enable_all()
        .thread_name("dsm-sdk-runtime")
        .build()
    {
        Ok(rt) => {
            info!("[dsm_sdk] Tokio runtime initialized");
            rt
        }
        Err(e) => {
            error!("[dsm_sdk] CRITICAL: failed to build Tokio runtime: {e}");
            std::process::abort();
        }
    }
}

pub fn get_runtime() -> &'static Runtime {
    RUNTIME.get_or_init(build_runtime_or_abort)
}

/// Run `future` to its end as a task on the SDK runtime, and wait for it
/// from this thread, which must be outside the runtime.
///
/// Why a task and not `get_runtime().block_on(future)`: the SDK's reads
/// nest `block_in_place(|| handle.block_on(..))` inside its futures.
/// `Runtime::block_on`, called from a thread outside the runtime, polls
/// `future` on that thread and parks on that thread's parker; a nested
/// `block_on` on the same thread parks on the same parker. A wake meant for
/// `future` that lands while the nested call is parked is taken by it, and
/// `future` is never polled again. Where `future` was handed a
/// `tokio::sync::Mutex` in that wake, the lock is held for good and every
/// later reader of it waits too: on 2026-12-01 this left all 16 workers of
/// an account host waiting with nothing to wake them. A task is woken through
/// the runtime's scheduler, never through a thread's parker, so no nested
/// call can take its wake. Here this thread only waits on the task's handle.
///
/// A task that panics panics here too, as the call did before. A task the
/// runtime cancels (only when it is shutting down) is an error.
pub fn run_as_task<F>(future: F) -> Result<F::Output, String>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let runtime = get_runtime();
    let task = runtime.spawn(future);
    match runtime.block_on(task) {
        Ok(output) => Ok(output),
        Err(failure) if failure.is_panic() => std::panic::resume_unwind(failure.into_panic()),
        Err(failure) => Err(format!("the SDK runtime cancelled the task: {failure}")),
    }
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;

// NOTE: reset_runtime_for_tests intentionally removed.
// Production safety invariants forbid arbitrary runtime resets.
