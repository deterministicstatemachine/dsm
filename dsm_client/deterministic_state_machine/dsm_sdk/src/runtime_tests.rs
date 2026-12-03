// SPDX-License-Identifier: MIT OR Apache-2.0

//! `wait_on`, `run_as_task` and `run_as_task_on` against the shape that wedged an account
//! host on 2026-12-01: one branch of a future waits for a
//! `tokio::sync::Mutex`, a sibling branch makes a synchronous read that waits
//! on the runtime, and the lock is handed over while that read is waiting.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

use super::{get_runtime, run_as_task, run_as_task_on, wait_on};

/// The wedge's shape: `a` waits for `lock`, which another thread releases
/// 50 ms in; `b` is a synchronous read of 300 ms made the way `read` makes
/// it, so the hand-off wake lands while `b` is waiting.
fn the_wedge_shape(
    read: fn(Duration),
) -> (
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
        let b = async move { read(Duration::from_millis(300)) };
        futures::future::join(a, b).await;
    };
    (future, releaser)
}

/// A synchronous read as the SDK makes it now.
fn read_through_wait_on(for_: Duration) {
    wait_on(get_runtime().handle(), tokio::time::sleep(for_));
}

/// A synchronous read as the SDK made it before: a second `block_on` on the
/// thread already driving the outer future.
fn read_nested_on_the_same_thread(for_: Duration) {
    tokio::task::block_in_place(|| get_runtime().handle().block_on(tokio::time::sleep(for_)));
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
fn a_wake_that_lands_while_a_read_waits_through_wait_on_is_not_lost() {
    for _ in 0..10 {
        let (future, releaser) = the_wedge_shape(read_through_wait_on);
        assert_eq!(
            run_within(Duration::from_secs(10), move || get_runtime()
                .block_on(future)),
            Ok(()),
            "a read waited on on a thread of its own takes no wake of the outer future's"
        );
        releaser.join().expect("the releaser ends");
    }
}

/// The control: the same future, its read a nested `block_on` on the same
/// thread, loses the wake and never finishes. The thread it runs on is left
/// parked; nothing else waits on it.
#[test]
fn the_same_read_nested_on_the_same_thread_loses_the_wake() {
    let (future, releaser) = the_wedge_shape(read_nested_on_the_same_thread);
    assert_eq!(
        run_within(Duration::from_secs(3), move || get_runtime()
            .block_on(future)),
        Err(RecvTimeoutError::Timeout),
        "a block_on nested on the thread driving the outer future takes its wake"
    );
    releaser.join().expect("the releaser ends");
}

#[test]
fn a_future_run_as_a_task_with_a_nested_read_is_woken_too() {
    for _ in 0..10 {
        let (future, releaser) = the_wedge_shape(read_nested_on_the_same_thread);
        assert_eq!(
            run_within(Duration::from_secs(10), move || {
                run_as_task(future).expect("the runtime is up");
            }),
            Ok(()),
            "a task is woken through the scheduler, never through a thread's parker"
        );
        releaser.join().expect("the releaser ends");
    }
}

#[test]
fn wait_on_gives_back_the_futures_output() {
    assert_eq!(wait_on(get_runtime().handle(), async { 7 }), 7);
    assert_eq!(run_as_task_on(get_runtime().handle(), async { 8 }), Ok(8));
    assert_eq!(run_as_task(async { 9 }), Ok(9));
}

#[test]
#[should_panic(expected = "inside the wait")]
fn a_panic_in_a_future_waited_on_is_raised_where_it_was_waited_for() {
    wait_on(get_runtime().handle(), async { panic!("inside the wait") })
}

#[test]
#[should_panic(expected = "inside the task")]
fn a_panic_in_a_task_is_raised_where_it_was_awaited() {
    let never: Result<(), String> =
        run_as_task_on(get_runtime().handle(), async { panic!("inside the task") });
    never.expect("a task that panics gives back nothing");
}
