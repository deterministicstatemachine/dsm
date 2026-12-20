# The remaining economic pathways: plan (2026-12-11)

The owner, 2026-12-11, after the memory stage: "Then I'd move on to the remaining economic pathways: peer credits,
offline value entering the register, restoration, and receiver-side head comparison. Faucet proving remains a
separate mobile resource problem. I wouldn't authorize the SDK cutover yet."

**Scope.** Everything is in `research/leanvm`, plus Core test files for pinned vectors:
- Core's acceptance code is not changed.
- The SDK is not changed (no cutover, P6).
- Offline bilateral finality is not touched.

Each pathway replaces a walk the approved plan classified:
- W2, the credit source;
- W5a and W5c, the boundary and the settlement's payer;
- W3, own-register restore;
- W1, the payer walk from the kept state.

Each keeps Core's predicate. The guest attests it. It does not redefine it.

What exists to build on:
- **Proof layout.** The step proof π_q, the merge (carry K_q owing facts), the facts nodes and the discharge, with
  the endpoint `accept_head`.
- **Step guest.** `econ_step.py` has a debit and a faucet arm.
- **Merge guest.** `econ_final.py` has the transfer and faucet owed lists.
- **Core's debit vectors.** The 489-position register and the cells vector.

## 1. Peer credits (replaces W2)

Core (survey):
- A credit is `Operation::Transfer` addressed to the device: `semantic_write_set`, write_set.rs:421-458.
- Its source is `CreditSource::ValidatedPeerDebit` (credit.rs:51-58), with the source id
  `validated_peer_debit_source_id` (provenance.rs:854-866).
- Its write set is exactly one balance credit plus one consumed-source leaf inserted from nothing. The leaf names
  the consuming operation (write_set.rs:1433-1525).
- The payer's debit is checked by `prevalidate_sender_debit` (provenance.rs:908-987):
  - the payer's witness post-root is the validated root;
  - mutation j is a balance debit;
  - the operation is an online Transfer to this (G, DevID);
  - asset and amount equal the debit delta.
- The acceptance bundle is checked by `verify_peer_transfer_acceptance` (peer_acceptance.rs:259-402). It covers
  the operation signature under the sender's AK, the receipt's tips, both EK certificates and both signatures.
- Today the payer's step is reached by walking the payer from B's kept state (W2: `source_step`,
  peer_lineage.rs:2477).

**Design.** A credit arm `es_credit` in the step guest, whose step proof has two children:
1. **B's parent carry**, as for a debit.
2. **A's carry at q_A**, of kind carry, owing nothing. Its statement gives A's register (G_A, DevID_A), q_A, its
   root ρ_qA, its operation digest o_qA and its witness address. That is everything W2 walked to establish, read
   from one verified proof.

The guest then does the following:
- It hashes A's witness to its address and opens mutation j. Checks: a balance debit, A's post-root equals ρ_qA.
- It hashes A's operation, with the signature cleared, to o_qA. It reads the recipient (G_B, DevID_B), the asset
  and the amount, and checks they equal the debit delta and B's credit.
- It derives the source id and the consumed-source key as Core does. It proves B's two-mutation write set as one
  root chain from ρ_{q−1}: the consumed-source leaf from empty, naming B's operation id, then the balance up by
  exactly the amount.

> **Superseded, 2026-12-13 (branch `feat/narrow-carry-no-bundle`, commit `4787a4446`).** The two bullets that
> follow (the bundle's hashes and tips, and its signatures as owed facts) and the EK-ancestry open item below are
> historical. The carry as built no longer re-establishes them. It names the acceptance bundle by address only, in
> the witness's source and the manifest. It checks none of the bundle's five signatures (C2-C6), none of its
> tips and no one-time key. The one clause of `prevalidate_sender_debit` the bundle had enforced in the carry, that
> the payer's Transfer has no authority policy, is now a policy byte in the payer's debit statement. That gives
> economic safety equivalence, not exact Core acceptance equivalence: see `narrow-carry-economic-safety.md`.

- (Historical.) It checks the acceptance bundle's hashes and tips:
  - the bundle hashes to its address;
  - its canonical operation bytes equal A's operation with the signature cleared;
  - the receipt names A and B;
  - `child_tip` equals A's C_dsm+;
  - `(b_parent_tip, b_child_tip)` equals B's own (embedded parent, C_dsm+).
- (Historical.) The bundle's signatures become owed facts, discharged by facts nodes, one signature a node (the
  memory rule measured in §7–9): A's operation signature under AK, `sig_a`, `sig_b`, and the two EK certificates.

**Open item, the EK ancestry (historical; dropped 2026-12-13: no EK-chain proof is built, and the narrowed carry
reads no one-time key).** `ek_cert_a` must chain from the sender's EK ancestry. Today that is the W8 walk
(`resolve_expected_prev_pk`, peer_acceptance.rs:138). The approved plan replaces it with an EK-chain proof kind.
I will build that as its own small chain proof, one link per EK step, carried the way the economic carry is. It
comes after the credit arm itself, which takes the EK key the bundle names as an owed fact until then.

**Vector.** Core has no pinned credit vector (`tests/vectors/` holds only the debit and the root cell).
- I add one, as a Core test only, the way `register_vector` was added: A debits B, B's credit step, with the
  acceptance bundle.
- Its Core test asserts that Core's own `advance_validated` accepts it.

**Tests.**
- Every refusal in the survey's credit list that applies to the arm gets a refusal test: `PeerMutationIsNotADebit`,
  `PeerDebitNotAddressedToConsumer`, `AssetMismatch`, `AmountMismatch`, a consumed leaf with a pre-state, a second
  credit of the same source, another consuming operation, a source that is a step rather than a carry, a source
  still owing facts, and a changed bundle byte. (Since 2026-12-13 the narrowed carry does not refuse a changed
  bundle byte; Core still does. `narrow_core_refuses_a_changed_bundle_signature_and_the_carry_reads_no_bundle`
  documents this.)
- A16: B's credit step, its facts and discharge, each under 4 s and under 10⁹ bytes. B then pays C from its new
  carry alone.

## 2. Offline value entering the register (replaces W5a, W5c; offline untouched)

Core (survey):
- Offline value enters through the admission substrate `OfflineBoundary` with kinds Load, Unload and Settle. The
  write set is one balance credit plus the offline debit's consumed leaf (write_set.rs:1860-1958).
- The settlement predicate is `OfflineSettlementBody::verify` (offline_boundary.rs:809-889) with
  `payment_at_cells`. That is at most `MAX_CHAIN_HOPS` = 64 reads, each the cell of the current root, its step
  final, ending at the payment.
- A boundary is checked by `OfflineBoundaryBody::verify` (`verify_ancestry` with `verify_account_hops`, ≤ 64 hops)
  and `continues_the_account`, plus `boundary_holds_its_cells` (each board-signed hop final at its origin cell).
- Today the settlement's start is the payer's boundary step, reached by a walk (W5c, peer_lineage.rs:1493).

**Design.** Two arms, both attesting Core's predicates unchanged, both bounded by 64 hops and not by history:
- **`es_boundary`** (Load and Unload). The guest checks `verify_ancestry` and `verify_account_hops` over the
  body's hops, `continues_the_account` against the previous boundary's account root carried in the parent carry,
  and the boundary write set.
- **`es_settle`.** Its child is the payer's boundary carry, in place of the W5c walk. The guest checks
  `OfflineSettlementBody::verify` over at most 64 cells, the payment's fields against the body, and the write set,
  whose consumed leaf makes incorporation happen once.

**The hop cells' finality.** Each of the at most 64 hop cells must be final:
- The proof states the list of the cells it relied on.
- The endpoint reads them live, as it reads the head's cell: a bounded read, taken at acceptance, with no
  history walk and no finality proved in-circuit.
- This follows the vault model the owner set: DSM establishes which state is accepted.

**Vectors.** Core has no test that drives an admitted Settle through `advance_validated`. I add Core test vectors
for a load, an unload and a settlement, and assert Core accepts each. The offline modules themselves are not
edited; the freeze guard confirms it.

**Tests.**
- Settlements of 1, 8 and 64 hops. The cells read grow with the hops and not with history.
- A 65-hop settlement is refused, as Core refuses it.
- The same settlement twice is refused (the consumed leaf).
- Every write-set refusal in the survey's boundary list is tested.

## 3. Restoration (replaces W3)

Core today (`replay_own_lineage`, peer_lineage.rs:630) walks the device's own register from activation, with no
position limit. It then installs from the backup when the backup's (head, root, balances) match.

**Design.** Restore takes:
- the device's head carry K_head (retrieval is storage's);
- `accept_head`: one proof, plus the head cell read Final;
- the backup's leaves, each checked by an SMT opening against ρ_head.

Balances come from the checked leaves. No step is replayed.

**The backup is required.** If it is missing, or a leaf does not open against ρ_head, restore stops with
Incomplete. There is no replay fallback, per the approved plan's W3 row and the "no reconstruction fallback" rule.
Today Core falls back to replay when no backup matches, so this is a change from today, and it is the approved
design.

**Tests.** A restore from the 489-position register reads one proof, one cell and the backup, whatever the
position. A changed leaf, a dropped leaf and a backup from another root are each refused.

## 4. Receiver-side head comparison (replaces W1 from the kept state)

Core today keeps `KeptPeerState` per payer (peer_lineage.rs:273-325) and walks every position from kept + 1 to
the new head (`walked_step` / `step_after`, 2217-2359).

**Design.** The receiver keeps the payer's last accepted head statement. Given a new head, it first accepts it
(`accept_head`), then compares:
- same network, genesis and device;
- position: the new head's q' is not below the kept q;
- at q' = q, the same claim and root;
- at q' = q + 1, the new head's `claim_prev` and `root_prev` equal the kept claim and root.

For q' > q + 1 the receiver relies on the recursive proof, which stands for the history between q and q'. The
owner, 2026-12-14, asked whether every proof should carry a running record of every earlier position and claim:
"No. That would reintroduce unbounded historical growth, which we explicitly designed the recursive proof
architecture to eliminate." So no statement field is added for this, and the proof stays the same size whatever
the history's length.

The gap closes inside the recursion. The new head's carry proves every step from the register's first position to
q', each from its own parent, and each step's finality was proven once, when its carry was made, and is inherited
after that (2026-12-10). A position has one final successor. The state at q on the new head's history is therefore
the final state at q, which is the state the receiver kept when it accepted the carry at q. So for q' > q + 1 the
receiver checks the same network, genesis and device and that q' > q, and accepts the new head through
`accept_head`. It walks nothing and keeps nothing beyond the kept head statement.

## Order and measurement

1. Credits (the credit vector, `es_credit`, its owed facts, refusals, A16), then the EK-chain proof (dropped
   2026-12-13 with the narrowed carry).
2. Offline (vectors, `es_boundary`, `es_settle`, refusals, A16).
3. Restore.
4. Head comparison: the kept-state checks above; across a gap, the recursion alone (no history field).

For every proof: the A16 at 4 s and 10⁹ bytes (peak RSS), as measured in §9, and positions 2 and 489 where the
pathway has a history. Each pathway gets its own section in `economic-a46-equivalence.md` and its own commits. A
missed target is reported as missed.
