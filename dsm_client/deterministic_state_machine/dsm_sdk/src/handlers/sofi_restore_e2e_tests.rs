// SPDX-License-Identifier: MIT OR Apache-2.0

//! A wallet that traded in SoFi, restored from its 24 words on storage nodes
//! (DSM Amendment A40). The network holds only the root a realized position
//! selected; the restored wallet derives the leaves that root holds from
//! SoFi's public objects, exactly as its lost device derived them when it took
//! the position, and keeps them only when they recompute that root (owner,
//! 2026-11-19: "There's no reason it shouldn't work").

use dsm::types::proto as generated;
use serial_test::serial;

use super::node_e2e_tests::{
    admitted_position, adopt, args, balance, entered, genesis_root_of,
    head_agrees_with_admitted_root, invoke, member_name, open_market, position_of,
    realized_through, standing_of, Market,
};
use super::restore_from_phrase_tests::{back_up, restore};
use crate::economic_fixtures::{test_mnemonic, NETWORK};
use crate::sdk::app_state::AppState;
use crate::sdk::sofi_exercise::attempt_cell;
use crate::sdk::sofi_reads::VerifierContext;
use crate::sdk::storage_set::canonical_set;
use crate::test_support::two_device::{Pair, TestDevice};

/// `d`'s one-hop trade of `amount_in` ERA for TKN in the market.
fn trade(d: &TestDevice, m: &Market, amount_in: u64) -> Vec<u8> {
    args(&generated::SofiTradeRequest {
        vault_id: m.vault_id.to_vec(),
        token_in_policy_commit: m.era.to_vec(),
        amount_in_entered: entered(d, &m.era, amount_in),
        min_amount_out_entered: entered(d, &m.tkn, 1),
        token_out_policy_commit: m.tkn.to_vec(),
    })
}

/// What `d` holds of the market's two tokens: `(ERA, TKN)`.
fn holdings(d: &TestDevice, m: &Market) -> (u64, u64) {
    (balance(d, &m.era), balance(d, &m.tkn))
}

/// B trades in A's market and the position realizes: B's register holds, at
/// that position, only the root the resolution selected. B backs up and its
/// phone is lost. Restored from its words, B comes back at that position with
/// exactly the ERA and the TKN it held, its head agreeing with the leaves the
/// root holds, and trades again from there: the next position realizes on top
/// of the restored one.
///
/// Under DSM Amendment A49 the restore takes the head through its carry: the
/// resolved position's own carry, proven in its one proof over the carry
/// before it and published by the lost device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_wallet_restored_after_a_realized_trade_holds_both_tokens_and_trades_on() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let q = realized_through(&p.b, "sofi.trade", trade(&p.b, &m, 10)).await;
    let held = holdings(&p.b, &m);
    assert!(held.1 > 0, "the trade paid B in TKN");
    back_up(&p.b, 1).await;

    let mut restored = p.b.on_a_new_device("B-restored");
    let answer = restore(&test_mnemonic(p.b.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&p.fleet);
    assert_eq!(admitted_position(&restored), q, "the register's head");
    assert_eq!(holdings(&restored, &m), held, "both tokens, exactly");
    head_agrees_with_admitted_root(&restored, &[m.era, m.tkn]);

    let next = realized_through(&restored, "sofi.trade", trade(&restored, &m, 10)).await;
    assert_eq!(next, q + 1, "the next position lands on the restored head");
    let after = holdings(&restored, &m);
    assert_eq!(after.0, held.0 - 10, "the second trade spent 10 more");
    assert!(after.1 > held.1, "and paid more TKN");
    head_agrees_with_admitted_root(&restored, &[m.era, m.tkn]);
}

/// The first payment of a wallet restored right after its trade stands on that
/// trade: its proof goes out with the trade's finalization, its vault's
/// creation and that creation's finalization, none of which the restored
/// device ever kept, and the payee accepts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_wallet_restored_after_a_realized_trade_pays_from_it() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let q = realized_through(&p.b, "sofi.trade", trade(&p.b, &m, 10)).await;
    back_up(&p.b, 1).await;
    let mut restored = p.b.on_a_new_device("B-restored");
    let answer = restore(&test_mnemonic(p.b.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&p.fleet);
    assert_eq!(admitted_position(&restored), q, "the register's head");

    let before = p.a.era_balance();
    let sent = restored.send(&p.a, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let synced = p.a.sync().await;
    assert!(synced.errors.is_empty(), "{:?}", synced.errors);
    assert_eq!(p.a.era_balance(), before + 5, "A accepted the payment");
}

/// The same trade with no backup on the nodes: the register alone brings B
/// back at the realized position with both tokens (DSM Amendment A49: this
/// device's own economic head, through its carry; a vault's head is the
/// vault's, not restored here). B adds the token again, as a wallet with no
/// backup must, and trades on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_realized_trade_comes_back_from_the_register_alone() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let q = realized_through(&p.b, "sofi.trade", trade(&p.b, &m, 10)).await;
    let held = holdings(&p.b, &m);

    let mut restored = p.b.on_a_new_device("B-restored");
    let answer = restore(&test_mnemonic(p.b.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&p.fleet);
    assert_eq!(admitted_position(&restored), q);
    assert_eq!(holdings(&restored, &m), held, "both tokens, exactly");
    head_agrees_with_admitted_root(&restored, &[m.era, m.tkn]);

    adopt(&restored, &m.tkn).await;
    let next = realized_through(&restored, "sofi.trade", trade(&restored, &m, 10)).await;
    assert_eq!(next, q + 1);
    assert_eq!(holdings(&restored, &m).0, held.0 - 10);
    head_agrees_with_admitted_root(&restored, &[m.era, m.tkn]);
}

/// B trades while the vault's first attempt key refuses writes at its leader:
/// the fulfillment registers and the position stays open. A restore then is
/// refused, says why and when to try again, and leaves no identity behind,
/// since nothing decides the position's root yet. Once the leader takes writes
/// and the position realizes, the restore tried again on the same device brings
/// B back at that position with what it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_restore_waits_for_an_open_position_and_then_takes_its_result() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let q = admitted_position(&p.b) + 1;
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let r0 = genesis_root_of(&ctx.verifier(), &m.vault_id);
    let attempt = attempt_cell(&set, &m.vault_id, &r0, 0).expect("the first attempt key");
    let leader = member_name(attempt.routed().route().leader());
    p.nodes
        .refuse_cell_writes(&leader, &[*attempt.routed().key()])
        .await;
    let open = invoke(&p.b, "sofi.trade", trade(&p.b, &m, 10)).await;
    assert_eq!(
        position_of(&open, "sofi.trade"),
        (q, generated::SofiPositionState::RetriesExhausted as i32),
        "the position is open"
    );

    p.b.on_a_new_device("B-restored");
    let waiting = restore(&test_mnemonic(p.b.seed)).await;
    assert!(!waiting.success, "nothing decides position {q} yet");
    let why = waiting.error_message.expect("a refusal says why");
    assert!(
        why.contains(&format!("at {q} is a SoFi position not resolved yet"))
            && why.contains("try again"),
        "{why}"
    );
    assert!(
        !AppState::get_has_identity(),
        "a refused restore leaves no identity"
    );

    p.nodes.accept_cell_writes(&leader).await;
    let resolved = position_of(
        &invoke(
            &p.b,
            "sofi.resolve",
            args(&generated::SofiResolveRequest {}),
        )
        .await,
        "sofi.resolve",
    );
    assert_eq!(resolved, (q, generated::SofiPositionState::Realized as i32));
    // Its carry proven and published, as the lost phone made it before it was lost.
    crate::test_support::two_device::carries_settled().await;
    let held = holdings(&p.b, &m);

    // The same new device, its app opened again over what the refused attempt
    // left in its database.
    let mut restored = p.b.on_a_new_device("B-restored");
    let answer = restore(&test_mnemonic(p.b.seed)).await;
    assert!(
        answer.success,
        "the restore again: {:?}",
        answer.error_message
    );
    restored.start(&p.fleet);
    assert_eq!(admitted_position(&restored), q);
    assert_eq!(holdings(&restored, &m), held);
    head_agrees_with_admitted_root(&restored, &[m.era, m.tkn]);
}

/// A resolved position's carry after a restart: B's process stops right after
/// Core admits a realized trade, before its prover made the position's carry,
/// and every job it held in memory is gone. The app opened again proves that
/// position's one proof from what the admission recorded in B's store (its
/// claim C_q, the root and claim entry admitted, the parent's frozen claim),
/// with no read of the network and no retry; B's next trade lands on it.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_resolved_positions_carry_is_proven_from_its_store_after_a_restart() {
    use crate::sdk::econ_proof::{job, store};
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    // The first trade sets up the relationship; its positions are carried as they land.
    realized_through(&p.b, "sofi.trade", trade(&p.b, &m, 10)).await;

    // The second trade's resolved position is admitted, and no carry is made for it.
    p.b.makes_no_carries();
    let q = realized_through(&p.b, "sofi.trade", trade(&p.b, &m, 10)).await;
    p.b.enter();
    let carry_at = |q: u64| {
        let files = store::Files::of_this_device().expect("B's store");
        store::at(&files, |s| s.carry_at(q)).expect("B's store reads")
    };
    assert_eq!(
        carry_at(q),
        None,
        "no carry was made at the resolved position {q}"
    );

    // The process stops: every job, queue and admission held in memory is let go.
    job::abandon_all();

    // The app opened again: the resolved position's job, from B's store alone.
    p.b.enter();
    crate::sdk::econ_proof::resolved(&p.b.router().core_sdk, q);
    crate::test_support::two_device::carries_settled().await;
    p.b.enter();
    assert!(
        carry_at(q).is_some(),
        "the resolved position {q} is carried"
    );

    let next = realized_through(&p.b, "sofi.trade", trade(&p.b, &m, 10)).await;
    assert_eq!(next, q + 1, "the next trade lands on the carried position");
    head_agrees_with_admitted_root(&p.b, &[m.era, m.tkn]);
}

/// A REALIZED TRADE WHOSE CARRY AND ROWS NEVER WENT OUT IS RESTORED AT ITS
/// POSITION IN ONE STEP. B trades in A's market with its prover off, so the
/// realized position's carry and its rows reach no node; then B's phone is
/// lost. Core finds the position final at B's register; the carry and rows
/// before it were published before B traded (`econ_proof::gate`). The restore
/// proves the position's carry once from that carry and the position's own
/// claim, and derives its leaves as Core's admission does
/// (`trader_post_states`), from `C_q`'s `P`, the `P(E)` it names and the
/// balances the published rows before it hold, taking them only as they
/// recompute the proven root. B comes back with both tokens and trades on.
/// MUTATION CONTROL: without the realized derivation
/// (`head_rows::HeadStep::realized_rows`), the restore refuses: red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_realized_trade_whose_carry_and_rows_never_went_out_is_restored_in_one_step() {
    use crate::sdk::econ_proof::store;
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    p.b.makes_no_carries();
    let q = realized_through(&p.b, "sofi.trade", trade(&p.b, &m, 10)).await;
    let held = holdings(&p.b, &m);
    assert!(held.1 > 0, "the trade paid B in TKN");
    let set = canonical_set(NETWORK).expect("the pinned set");
    let published = crate::sdk::econ_proof::transport::candidates(
        &set,
        &crate::sdk::econ_proof::transport::locator(&p.b.genesis, &p.b.device_id, q),
    )
    .await
    .expect("the locator reads");
    assert_eq!(
        published.records.len(),
        0,
        "no carry of the realized position went out"
    );

    let mut restored = p.b.on_a_new_device("B-restored");
    crate::sdk::econ_proof::job::abandon_all();
    let answer = restore(&test_mnemonic(p.b.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&p.fleet);
    assert_eq!(admitted_position(&restored), q, "the register's head");
    assert_eq!(holdings(&restored, &m), held, "both tokens, exactly");
    head_agrees_with_admitted_root(&restored, &[m.era, m.tkn]);
    restored.enter();
    let files = store::Files::of_this_device().expect("B's store");
    assert!(
        store::at(&files, |s| s.carry_at(q))
            .expect("B's store reads")
            .is_some(),
        "the realized position's one proof is kept"
    );

    adopt(&restored, &m.tkn).await;
    let next = realized_through(&restored, "sofi.trade", trade(&restored, &m, 10)).await;
    assert_eq!(next, q + 1, "the next position lands on the restored head");
    assert_eq!(holdings(&restored, &m).0, held.0 - 10);
    head_agrees_with_admitted_root(&restored, &[m.era, m.tkn]);
}

/// `d`, restored on a new device from its words with its prover's state gone,
/// started on the pair's nodes.
async fn restored_from_words(p: &Pair, d: &TestDevice) -> TestDevice {
    let mut restored = d.on_a_new_device("restored");
    crate::sdk::econ_proof::job::abandon_all();
    let answer = restore(&test_mnemonic(d.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&p.fleet);
    restored
}

/// No carry of `d`'s position `q` is under its locator.
async fn no_carry_went_out(d: &TestDevice, q: u64) {
    let set = canonical_set(NETWORK).expect("the pinned set");
    let published = crate::sdk::econ_proof::transport::candidates(
        &set,
        &crate::sdk::econ_proof::transport::locator(&d.genesis, &d.device_id, q),
    )
    .await
    .expect("the locator reads");
    assert_eq!(
        published.records.len(),
        0,
        "no carry of position {q} went out"
    );
}

/// A REALIZED CLOSE WHOSE CARRY AND ROWS NEVER WENT OUT IS RESTORED AT ITS
/// POSITION IN ONE STEP. A closes its vault with its prover off, and its
/// phone is lost. The restore derives the close's leaves as Core's admission
/// does, reading only what the close's `P(E)` commits by hash: the vault's
/// genesis state, taken as the leaf whose value its core states, and the
/// market, fee and release policies by the addresses that state names. A comes back holding the
/// reserves, and its next claim lands on the restored head.
/// MUTATION CONTROL: without the vault terms (`HeadStep::vault_terms`), the
/// close's tokens are not known and the restore refuses: red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_realized_close_whose_carry_and_rows_never_went_out_is_restored_in_one_step() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    super::node_e2e_tests::set_up(&p.a, &m.vault_id).await;
    // What A claimed before is proven and published, as the gate holds A's next claim until it is.
    crate::test_support::two_device::carries_settled().await;
    p.a.makes_no_carries();
    let q = realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    let held = holdings(&p.a, &m);
    no_carry_went_out(&p.a, q).await;

    let restored = restored_from_words(&p, &p.a).await;
    assert_eq!(admitted_position(&restored), q, "the register's head");
    assert_eq!(holdings(&restored, &m), held, "both reserves, exactly");
    head_agrees_with_admitted_root(&restored, &[m.era, m.tkn]);
    restored.fund_admitted(100).await;
    assert_eq!(
        admitted_position(&restored),
        q + 1,
        "the next claim lands on the restored head"
    );
}

/// A REALIZED RELEASE WHOSE CARRY AND ROWS NEVER WENT OUT IS RESTORED AT ITS
/// POSITION IN ONE STEP. The referee decides for A, and A takes B's stake
/// with its prover off; then A's phone is lost. The restore derives the
/// release's leaves as Core's admission does, reading only what the release's
/// `P(E)` commits by hash: the escrow vault's genesis state, taken as the leaf
/// whose value its core states, and its terms by the address that state names. A comes back
/// holding both stakes' worth, and its next claim lands on the restored head.
/// MUTATION CONTROL: without the vault terms (`HeadStep::vault_terms`), the
/// release's token is not known and the restore refuses: red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_realized_release_whose_carry_and_rows_never_went_out_is_restored_in_one_step() {
    use super::escrow_e2e_tests::{adjudicate, open_match, referee};
    let p = Pair::boot(100, 100).await;
    let r = referee(&p).await;
    let m = open_match(&p, &r, b"match 1: A v B, 25 ERA each, referee R").await;
    let decided = adjudicate(&r, &m.a_vault, b"a-wins").await;
    assert!(decided.success, "the verdict: {:?}", decided.error_message);
    let before = balance(&p.a, &m.era);
    // A sets up with B's vault first, so the release is the one position its prover is off for.
    super::node_e2e_tests::set_up(&p.a, &m.b_vault).await;
    // What A claimed before is proven and published, as the gate holds A's next claim until it is.
    crate::test_support::two_device::carries_settled().await;
    p.a.makes_no_carries();
    let q = realized_through(
        &p.a,
        "escrow.release",
        args(&generated::EscrowReleaseRequest {
            vault_id: m.b_vault.to_vec(),
        }),
    )
    .await;
    assert_eq!(balance(&p.a, &m.era), before + m.stake, "A took B's stake");
    no_carry_went_out(&p.a, q).await;

    let restored = restored_from_words(&p, &p.a).await;
    assert_eq!(admitted_position(&restored), q, "the register's head");
    assert_eq!(
        balance(&restored, &m.era),
        before + m.stake,
        "the release's ERA, exactly"
    );
    head_agrees_with_admitted_root(&restored, &[m.era]);
    restored.fund_admitted(100).await;
    assert_eq!(
        admitted_position(&restored),
        q + 1,
        "the next claim lands on the restored head"
    );
}
