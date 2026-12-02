// SPDX-License-Identifier: MIT OR Apache-2.0

//! `run_as_task` against the shape that wedged an account host on 2026-12-01:
//! one branch of a future waits for a `tokio::sync::Mutex`, a sibling branch
//! makes a nested `block_in_place(|| handle.block_on(..))` read, and the lock
//! is handed over while that nested call is parked.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

use super::{get_runtime, left_running, run_as_task, run_as_task_unless, LEFT_RUNNING_AT_MOST};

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

/// Wait until `count` reaches `wanted`, for at most `within`.
fn until(
    within: Duration,
    what: &str,
    wanted: usize,
    count: impl Fn() -> usize,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    loop {
        let now = count();
        if now == wanted {
            return Ok(());
        }
        if started.elapsed() > within {
            return Err(format!("{what}: {now}, not {wanted}, after {within:?}"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The calls this module leaves are counted from what was running before.
static LEFT_CALLS: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn a_call_whose_caller_goes_away_is_left_to_run_on_to_its_end() {
    let _alone = LEFT_CALLS.lock().expect("one test of left calls at a time");
    let before = left_running();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let ended = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ends = ended.clone();
    let call = async move {
        released.await.expect("the test releases it");
        ends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    };
    // Made where it is waited on, inside the runtime.
    let gone = async { tokio::time::sleep(Duration::from_millis(50)).await };
    let answered = run_as_task_unless(call, gone);
    assert_eq!(
        answered,
        Err("the caller went away; the call runs on to its end".to_string())
    );
    assert_eq!(
        left_running(),
        before + 1,
        "a left call is counted while it runs"
    );
    assert_eq!(
        ended.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "it was not cut off, and has not ended yet"
    );
    release
        .send(())
        .expect("the call is still there to release");
    assert_eq!(
        until(Duration::from_secs(5), "ended", 1, || ended
            .load(std::sync::atomic::Ordering::SeqCst)),
        Ok(()),
        "it runs on to its end"
    );
    assert_eq!(
        until(Duration::from_secs(5), "left running", before, left_running),
        Ok(()),
        "and is no longer counted once it ends"
    );
}

#[test]
fn a_call_that_ends_before_its_caller_goes_answers_and_is_not_counted() {
    let _alone = LEFT_CALLS.lock().expect("one test of left calls at a time");
    let before = left_running();
    let never = std::future::pending::<()>();
    assert_eq!(run_as_task_unless(async { 8 }, never), Ok(8));
    assert_eq!(left_running(), before);
}

#[test]
fn past_the_most_left_calls_a_new_call_is_refused_before_it_starts() {
    let _alone = LEFT_CALLS.lock().expect("one test of left calls at a time");
    let before = left_running();
    let mut releases = Vec::new();
    while left_running() < LEFT_RUNNING_AT_MOST {
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        releases.push(release);
        let left = run_as_task_unless(
            async move { released.await.expect("released") },
            std::future::ready(()),
        );
        assert_eq!(
            left,
            Err("the caller went away; the call runs on to its end".to_string())
        );
    }
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let starts = started.clone();
    let refused = run_as_task_unless(
        async move {
            starts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        },
        std::future::pending(),
    );
    assert_eq!(
        refused,
        Err(format!("{LEFT_RUNNING_AT_MOST} calls whose callers went away are still running; try again shortly"))
    );
    assert_eq!(
        started.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a refused call never starts"
    );
    for release in releases {
        release.send(()).expect("still running");
    }
    assert_eq!(
        until(Duration::from_secs(5), "left running", before, left_running),
        Ok(()),
        "each left call comes off the count as it ends"
    );
}

#[test]
fn a_left_call_that_panics_still_comes_off_the_count() {
    let _alone = LEFT_CALLS.lock().expect("one test of left calls at a time");
    let before = left_running();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let left = run_as_task_unless(
        async move {
            released.await.expect("released");
            panic!("a left call that panics");
        },
        std::future::ready(()),
    );
    assert_eq!(
        left,
        Err("the caller went away; the call runs on to its end".to_string())
    );
    assert_eq!(left_running(), before + 1);
    release.send(()).expect("still running");
    assert_eq!(
        until(Duration::from_secs(5), "left running", before, left_running),
        Ok(()),
        "a panic ends it, and it comes off the count"
    );
}
