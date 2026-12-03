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

/// Wait, from synchronous code, for `future` to finish on `runtime`.
///
/// The future is driven on a thread of its own, never on the calling
/// thread. Synchronous code that waits on the network (Core's verifier
/// reading through `SofiReads`, the register and reserve walks) is often
/// itself reached from inside a future that some thread is driving with
/// `block_on`. A second `block_on` on that same thread parks on the same
/// thread parker, and a wake meant for the outer future that lands while it
/// is parked is taken by it: the outer future is never polled again. Where
/// that wake was the hand-off of a `tokio::sync::Mutex`, the lock stays held
/// and every later reader waits too (2026-12-01: an account host's 16
/// workers, wedged). Here the calling thread waits only on the other
/// thread's end, which is no tokio park, so no wake of its own is taken.
///
/// On a runtime worker the wait is marked blocking (`block_in_place`), as
/// the callers did before, so the worker's other tasks move on. A panic in
/// the future is raised here. The thread is made as `std::thread::spawn`
/// makes one, and fails as it does where the system gives none.
pub fn wait_on<F>(runtime: &tokio::runtime::Handle, future: F) -> F::Output
where
    F: std::future::Future + Send,
    F::Output: Send,
{
    tokio::task::block_in_place(|| {
        std::thread::scope(
            |scope| match scope.spawn(|| runtime.block_on(future)).join() {
                Ok(output) => output,
                Err(panic) => std::panic::resume_unwind(panic),
            },
        )
    })
}

/// Run `future` to its end as a task on `runtime`, and wait for it from this
/// thread, which must be outside the runtime. A task is woken through the
/// runtime's scheduler, never through a thread's parker, so a `block_on`
/// nested inside it cannot take its wake. A panic in the task is raised
/// here; a task the runtime cancels (only when it shuts down) is an error.
pub fn run_as_task_on<F>(runtime: &tokio::runtime::Handle, future: F) -> Result<F::Output, String>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    match runtime.block_on(runtime.spawn(future)) {
        Ok(output) => Ok(output),
        Err(failure) if failure.is_panic() => std::panic::resume_unwind(failure.into_panic()),
        Err(failure) => Err(format!("the runtime cancelled the task: {failure}")),
    }
}

/// Run `future` to its end as a task on the SDK runtime, and wait for it
/// from this thread, which must be outside the runtime: [`run_as_task_on`]
/// on [`get_runtime`].
///
/// Ingress runs router calls this way. Run by `get_runtime().block_on`
/// instead, a router call is polled on the calling thread and parks on that
/// thread's parker, so a `block_on` nested on the same thread could take its
/// wake (2026-12-01: all 16 workers of an account host left waiting with
/// nothing to wake them).
pub fn run_as_task<F>(future: F) -> Result<F::Output, String>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    run_as_task_on(get_runtime().handle(), future)
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;

// NOTE: reset_runtime_for_tests intentionally removed.
// Production safety invariants forbid arbitrary runtime resets.
