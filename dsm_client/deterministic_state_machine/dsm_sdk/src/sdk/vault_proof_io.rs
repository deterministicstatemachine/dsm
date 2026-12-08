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
    _held: tokio::sync::MutexGuard<'static, ()>,
}

impl PositionTurn {
    /// Wait for this device's turn at a position.
    pub(crate) async fn take() -> Self {
        static TURN: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
        Self {
            _held: TURN
                .get_or_init(|| tokio::sync::Mutex::new(()))
                .lock()
                .await,
        }
    }
}
