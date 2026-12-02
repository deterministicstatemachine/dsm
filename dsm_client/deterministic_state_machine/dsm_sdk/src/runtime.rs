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

/// The most calls left running after their caller went away
/// ([`run_as_task_unless`]) at once. Past it, no new call is taken until
/// some end: a caller that leaves cannot pile up work without bound.
pub const LEFT_RUNNING_AT_MOST: usize = 64;

static LEFT_RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many calls left running after their caller went away are running now.
pub fn left_running() -> usize {
    LEFT_RUNNING.load(std::sync::atomic::Ordering::SeqCst)
}

/// Where a call stands, for the count of calls left running.
const RUNNING: u8 = 0;
const LEFT: u8 = 1;
const DONE: u8 = 2;

/// Marks a call done when it is dropped, and takes it off the count of left
/// calls where its caller had left it.
struct Ends(std::sync::Arc<std::sync::atomic::AtomicU8>);

impl Drop for Ends {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        if self.0.swap(DONE, Ordering::SeqCst) == LEFT {
            LEFT_RUNNING.fetch_sub(1, Ordering::SeqCst);
            // How a call no caller waits for ended, said where it can be seen.
            if std::thread::panicking() {
                log::error!("[runtime] a call its caller left ended in a panic");
            } else {
                log::info!("[runtime] a call its caller left ran on to its end");
            }
        }
    }
}

/// [`run_as_task`], waited for only until `gone` (the caller went away)
/// comes first. Then this thread stops waiting and the call is left to run
/// on to its own end as the task it is: it is never cut off part way, so a
/// call that changes state either completes or never began. Its reads are
/// bounded by their own timeouts. While [`LEFT_RUNNING_AT_MOST`] left calls
/// are still running, a new call is refused before it starts.
pub fn run_as_task_unless<F, G>(future: F, gone: G) -> Result<F::Output, String>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
    G: std::future::Future<Output = ()>,
{
    use std::sync::atomic::{AtomicU8, Ordering};
    if left_running() >= LEFT_RUNNING_AT_MOST {
        return Err(format!(
            "{} calls whose callers went away are still running; try again shortly",
            left_running()
        ));
    }
    let state = std::sync::Arc::new(AtomicU8::new(RUNNING));
    let ends = state.clone();
    let runtime = get_runtime();
    let task = runtime.spawn(async move {
        // However the call ends (its output, a panic, the runtime shutting
        // down), a call its caller left is then taken off the count.
        let _ends = Ends(ends);
        future.await
    });
    let gone = std::pin::pin!(gone);
    match runtime.block_on(futures::future::select(task, gone)) {
        futures::future::Either::Left((Ok(output), _)) => Ok(output),
        futures::future::Either::Left((Err(failure), _)) if failure.is_panic() => {
            std::panic::resume_unwind(failure.into_panic())
        }
        futures::future::Either::Left((Err(failure), _)) => {
            Err(format!("the SDK runtime cancelled the task: {failure}"))
        }
        futures::future::Either::Right(((), _running_on)) => {
            // Counted before it is marked left, so the call's own
            // decrement, whenever it comes, follows this increment; where
            // the call ended first, the count is put back here.
            LEFT_RUNNING.fetch_add(1, Ordering::SeqCst);
            if let Err(ended) =
                state.compare_exchange(RUNNING, LEFT, Ordering::SeqCst, Ordering::SeqCst)
            {
                LEFT_RUNNING.fetch_sub(1, Ordering::SeqCst);
                log::debug!("a call ended as its caller went away (state {ended})");
            }
            // Dropping the handle leaves the task running.
            Err("the caller went away; the call runs on to its end".to_string())
        }
    }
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

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;

// NOTE: reset_runtime_for_tests intentionally removed.
// Production safety invariants forbid arbitrary runtime resets.
