// SPDX-License-Identifier: MIT OR Apache-2.0

//! This device's turn at a position. A swap carries the proof of each vault
//! generation it makes (SoFi Amendment S36): the proof is made before the
//! swap is written, so nothing is proven or published after a position
//! commits, and nothing is owed.

/// This device's one turn at a position (SoFi Amendment S36). A trade, a
/// close, a release and a resolve each hold it for the whole operation, until
/// the answer, and the commit of a position takes it as a parameter, so it
/// lands only inside the turn of the operation it answers. A second operation
/// waits for the first's answer, and never finishes the first's fulfillment
/// in its place while the first is still finishing it. The type is public because the owner-local
/// admit (`sofi_advance::resolve_pending_position`) is; only this crate can
/// take a turn.
pub struct PositionTurn {
    // Given back in this order: the turn first, then the count.
    _held: tokio::sync::MutexGuard<'static, ()>,
    _asked: Asked,
}

/// One operation that asked for its turn, counted from the moment it asks
/// until it gives the turn back or stops waiting for it.
struct Asked;

impl Asked {
    fn new() -> Self {
        OPERATIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        crate::sdk::wallet_backup_flow::operation_begins();
        Self
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        OPERATIONS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        ANSWERED.notify_waiters();
    }
}

fn turn() -> &'static tokio::sync::Mutex<()> {
    static TURN: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    TURN.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// The operations that hold a turn or wait for one.
static OPERATIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Signalled when an operation gives its turn back.
static ANSWERED: tokio::sync::Notify = tokio::sync::Notify::const_new();

impl PositionTurn {
    /// Wait for this device's turn at a position. An operation waits only
    /// for another operation, never for the wallet's backup: the backup
    /// gives way the moment an operation asks for its turn (one being
    /// written is cancelled, and the next waits for the answer,
    /// [`Self::answered`]), and it never takes the turn itself.
    pub(crate) async fn take() -> Self {
        let asked = Asked::new();
        Self {
            _held: turn().lock().await,
            _asked: asked,
        }
    }

    /// Whether an operation holds a turn or waits for one now.
    pub(crate) fn held() -> bool {
        OPERATIONS.load(std::sync::atomic::Ordering::SeqCst) > 0
    }

    /// Wait until no operation holds a turn or waits for one. It takes no
    /// turn, so no operation ever waits behind it.
    pub(crate) async fn answered() {
        loop {
            let answered = ANSWERED.notified();
            tokio::pin!(answered);
            answered.as_mut().enable();
            if !Self::held() {
                return;
            }
            answered.await;
        }
    }
}
