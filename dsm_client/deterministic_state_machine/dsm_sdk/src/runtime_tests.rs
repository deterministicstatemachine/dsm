// SPDX-License-Identifier: MIT OR Apache-2.0

//! `run_as_task` against the shape that wedged an account host on 2026-12-01:
//! one branch of a future waits for a `tokio::sync::Mutex`, a sibling branch
//! makes a nested `block_in_place(|| handle.block_on(..))` read, and the lock
//! is handed over while that nested call is parked.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

use super::{get_runtime, run_as_task};

/// The wedge's shape: `a` waits for `lock`, which another thread releases
/// 50 ms in; `b` is a nested blocking read of 300 ms, so the hand-off wake
/// lands while `b`'s nested `block_on` is parked.
fn the_wedge_shape() -> (
    impl std::future::Future<Output = ()> + Send + 'static,
    std::thread::JoinHandle<()>,
) {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let held = lock
        .clone()
        .try_lock_owned()
        .expect("nothing else holds a lock made just now");
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        drop(held);
    });
    let future = async move {
        let a = async move {
            let _turn = lock.lock().await;
        };
        let b = async {
            tokio::task::block_in_place(|| {
                get_runtime()
                    .handle()
                    .block_on(tokio::time::sleep(Duration::from_millis(300)))
            });
        };
        futures::future::join(a, b).await;
    };
    (future, releaser)
}

/// `run`, on a thread of its own outside the runtime (as a host worker or an
/// app's bridge thread calls the SDK), waited for up to `within`.
fn run_within(
    within: Duration,
    run: impl FnOnce() + Send + 'static,
) -> Result<(), RecvTimeoutError> {
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        run();
        done.send(()).expect("the test is still waiting");
    });
    finished.recv_timeout(within)
}

#[test]
fn a_wake_that_lands_during_a_nested_block_on_reaches_a_task() {
    for _ in 0..10 {
        let (future, releaser) = the_wedge_shape();
        assert_eq!(
            run_within(Duration::from_secs(10), move || {
                run_as_task(future).expect("the runtime is up");
            }),
            Ok(()),
            "run as a task, the future is woken when the lock is handed to it"
        );
        releaser.join().expect("the releaser ends");
    }
}

/// The control: the same future run by `Runtime::block_on` from a thread
/// outside the runtime, as ingress ran it before, loses the wake and never
/// finishes. The thread it runs on is left parked; nothing else waits on it.
#[test]
fn the_same_future_under_block_on_from_outside_the_runtime_loses_the_wake() {
    let (future, releaser) = the_wedge_shape();
    assert_eq!(
        run_within(Duration::from_secs(3), move || get_runtime()
            .block_on(future)),
        Err(RecvTimeoutError::Timeout),
        "Runtime::block_on from outside the runtime loses the wake a nested block_on takes"
    );
    releaser.join().expect("the releaser ends");
}

#[test]
fn a_task_gives_back_its_output() {
    assert_eq!(run_as_task(async { 7 }), Ok(7));
}

#[test]
#[should_panic(expected = "inside the task")]
fn a_panic_in_the_task_is_raised_where_it_was_awaited_as_block_on_raised_it() {
    let never: Result<(), String> = run_as_task(async { panic!("inside the task") });
    never.expect("a task that panics gives back nothing");
}
