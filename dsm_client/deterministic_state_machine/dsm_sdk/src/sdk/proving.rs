// SPDX-License-Identifier: MIT OR Apache-2.0
//! What every proof this process makes shares, whichever prover makes it: the
//! one turn to prove, and the page's notice that a proof is being made.

use std::sync::{Mutex, MutexGuard};

/// The one turn to prove in this process. A trade's proof holds about 600 MB
/// on a Galaxy A16 while it is made, a route's about 850 MB, and the economic
/// prover's own about as much: any two at once pass the memory a phone gives
/// one app. A proof a failed stage left running is finished before the next
/// starts. The setup a first trade through a vault admits is proven before
/// that trade's own proof, which waits for its turn.
pub(crate) static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The page's topic for proofs being made (payload `[1]`) or none (`[0]`).
const PROOF_BUSY_TOPIC: &str = "proof.busy";

/// The proofs being made or waiting for their turn.
static MAKING: Mutex<usize> = Mutex::new(0);

fn making() -> MutexGuard<'static, usize> {
    match MAKING.lock() {
        Ok(making) => making,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Held from a proof's start to its end. While any is held the page holds its
/// endless decorative animations still, so the prover has the CPU: the first
/// one held says so, and the last one let go says it is over.
pub(crate) struct Busy(());

impl Busy {
    pub(crate) fn start() -> Self {
        let mut making = making();
        *making += 1;
        if *making == 1 {
            crate::host::post_event(PROOF_BUSY_TOPIC, &[1]);
        }
        Self(())
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let mut making = making();
        *making -= 1;
        if *making == 0 {
            crate::host::post_event(PROOF_BUSY_TOPIC, &[0]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two proofs overlap: the page is held until the last of them ends.
    /// MUTATION CONTROL: posting the end with each proof, or counting only
    /// one, turns this red.
    #[test]
    #[serial_test::serial]
    fn the_page_is_held_until_the_last_proof_ends() {
        let before = *making();
        let payment = Busy::start();
        let trade = Busy::start();
        assert_eq!(*making(), before + 2);
        drop(payment);
        assert_eq!(*making(), before + 1, "the trade's proof is still made");
        drop(trade);
        assert_eq!(*making(), before);
    }
}
