# DSM TLA+ model (abstracted)

This folder contains an **abstract** TLA+ specification of some DSM mechanics.
It is intended to check **control-flow/symmetry/ownership** style invariants, not to
prove the full cryptographic or proof-carrying protocol.

The TLA+ specs do **not** execute the Rust implementation directly. The bridge
to real code lives in `tools/vertical_validation`:

- `cargo run -p dsm_vertical_validation -- tla-check` runs the bounded TLC suite.
- `cargo run -p dsm_vertical_validation -- tla-check --include-liveness` adds the
  extended bounded profile plus the standalone bilateral liveness spec. This is
  opt-in and is intentionally **not** part of the fast CI path.
- `cargo run -p dsm_vertical_validation -- property-tests ...` runs randomized
  checks against the real device head (`DeviceState`) and the SPHINCS+
  sign/verify functions.
- `cargo run -p dsm_vertical_validation -- implementation-traces` runs fixed,
  deterministic traces through the real `LiveDevice`, `BilateralTransactionManager`,
  `DLVManager`, `DeviceState`, and receipt verifier.
- `cargo run -p dsm_vertical_validation -- tla-check` also links the focused
  standard TLA specs to matching real-code traces, and now also replays a
  deterministic TLC-produced simulation trace into Rust 1:1, so the same report
  shows TLC, literal trace replay, and linked real-code enforcement together.
- `tla-check`, `property-tests` and `implementation-traces` run in the
  manually dispatched `formal-validation` CI job; `make release-preflight` runs
  `tla-check`. The guarded-kernel and dBTC configs and the TLAPS modules
  (`cargo run -p dsm_vertical_validation -- proof-check`) are run by hand.

Today the integration links `DSM.tla` configs, `DSM_Tripwire.tla`,
`DSM_OfflineFinality.tla` and `DSM_NonInterference.tla` to
implementation-backed traces covering state-machine execution, bilateral
precommit/finalize behavior, DJTE emission verification, DLV manager state,
token conservation, and receipt-level Tripwire enforcement. The same `tla-check`
command also generates deterministic TLC simulation traces and replays their
exact state paths inside Rust shadow models of `DSM.tla` and `DSM_Tripwire.tla`.
The standalone liveness spec is available via `--include-liveness`, but it is
kept out of the default suite to avoid slowing down the standard regression gate.

## Verification boundary

- `tla/` is a **bounded finite-state** verification layer. It is excellent for
  catching bookkeeping, refinement, and interleaving bugs, but it is not an
  unbounded proof of the full protocol.
- The stronger local invariants in `DSM.tla` act like inductive proof
  obligations over the current abstraction. They tighten what bounded TLC must
  preserve, but they remain bounded checks.
- Post-quantum security assumptions stay **outside** the TLA abstraction.
  SPHINCS+, ML-KEM, and Shor-related rationale are in the explainer's §80 and
  `specs/requirements/SPHINCS_*.md`; the TLA specs assume those external
  guarantees hold.
- Apalache is a future follow-up, not part of the current toolchain. The models
  would need additional reshaping before symbolic checking is worth adopting.

## What this model *does* cover

- Device membership under a genesis (`devices`), with no-duplicate-device invariant.
- The online relationship protocol between two devices: ESTABLISH and TERMINATE (DSM
  Amendment A33), pins, admission, the send gates, crossing sends, the sender's outbox, the
  recipient's journal of countersign deltas and the finality certificates (`online`, `outbox`,
  `journal`, `certs`, `joins`), over an adversarial network bag (`net`).
- Per-device SMT roots and leaves (`deviceRoots`, `smtState`), the accepted-receipt `ledger`,
  and balances (`deviceBalance`).
- A key-generation gate (`keys`) used as a precondition for "sign/encrypt".
- Offline session symmetry (`offlineSessions`) and a transfer step that advances tips.
- DLV ownership (`vaults` + `vaultState.owner`) and a trivial unlock predicate.
- Storage node membership (`storageNodes`).
- DJTE: activations, the shard lists, spent activation digests and spent proofs, a finite
  source, and exact-uniform winner selection by rejection sampling (`UniformIndex`).

## What this model *does NOT* cover

- Canonical protobuf encodings, Base32, b0x addressing, replica placement.
- SPHINCS+/Kyber algorithms, signature validation, proof objects, HKDF.
- Explicit quantum attack simulation or Shor-style crypto-break modeling.
- The storage nodes' cells and route chains (see `DSM_RouteChain.tla`), and resource-key
  derivation (see `DSM_Guarded*.tla` and `lean4/DSMGuardedTripwire.lean`).

If you need those, the model should be refined by introducing explicit structures
(e.g., SMT/accumulator trees) and by replacing nondeterministic `CHOOSE` with
modeled deterministic selection.

## New Modules

### DSM_Tripwire.tla
A focused specification modeling the **Atomic Interlock Tripwire** and **Causal Consistency**
without wall clocks. It specifically verifies that linear device histories + SMT check
prevent fork acceptance even in the presence of an active adversary attempting
replay/fork strategies. This is the bilateral-tip SPECIAL CASE of the general
guarded kernel below: its uniqueness key is the concrete pair `(rel, oldTip)`.

### DSM_OfflineAnchorSingleAppliance.tla
The **offline-anchor SPECIAL CASE** of the same guarded kernel, exactly parallel
to `DSM_Tripwire.tla`'s bilateral case. It models ONE correct enrolled
offline-bearer appliance (v2 "Software Authority, Hardware Identity", July 2026)
through its full `Prepare → Commit → Emit → Finalize` cycle plus `Recover` and
`PowerLoss`, and proves DIRECTLY that a single appliance cannot originate two
valid releases from one SMT anchor origin `(R_i, h_i, u_i)`. Not "they collide
later", not "detected on reconciliation" — the second release cannot be
constructed inside the appliance state machine. The kernel's abstract resource
key is instantiated by the anchor origin: parent `R_i` (device SMT root),
descriptor `(h_i, u_i)` (offline frontier + committed SMT anchor counter).
Uniqueness is a SOFTWARE property of the SMT counter leaf and the
single-prepared-record / atomic-counter-advance discipline; the physical
TROPIC01 counter `H` is a non-rewind floor synchronized one-to-one to `u`
(`u = H0 - H`), never an acceptance authority. No fused anchor head, no boot
ticket, no receiver-witnessed counter read (all removed by the correction).

The two adversary actions `AttemptSecondPrepareSameOrigin` and
`AttemptSecondCommitSameOrigin` are deliberately included and TLC proves them
never enabled: the re-pin `o.u = H0 - physH` and the linearity guard
`RecOrigin ∉ consumedOrigins` are load-bearing (removing either falsifies
`NoTwoCommittedSameOrigin`). Seven invariants hold — `NoTwoEmittedSameOrigin`,
`NoTwoCommittedSameOrigin`, `CounterSync`, `CommitAdvancesOrigin`,
`SecondSameOriginFails`, `RecoveryIdempotence`, `NoCommitWithoutDeliverableConfirm`;
`_ReleaseBeforeReceipt` must violate the last.
The universal counterpart is `lean4/DSMOfflineAnchorOrigin.lean`
(`offline_anchor_origin_unique`, axiom-free), which ties the anchor origin to
the general theorem via `keyOf_inj`. This is the v2 replacement for the
boot-fenced offline model.

```zsh
cd tla
java -cp tla2tools.jar tlc2.TLC -config DSM_OfflineAnchorSingleAppliance.cfg DSM_OfflineAnchorSingleAppliance.tla
```

### DSM_OfflineOriginCells.tla: offline steps final at their origin cells (DSM Amendment A39; `dsm/src/offline_origin.rs`)
Offline steps final at their origin cells. One payer's offline account, its
board, two receivers and one cell per account root. A cell's occupant is the
first recognized write of a step that starts at that root, and anyone holding a
step may write it: the board's signatures are the authority, the writer only
carries it. A receiver settles its payment once every cell on its path holds
that path's own step, with no need for the payer to come back online. A payer
whose phone is wiped resumes from the steps its board kept.

`_Public` (full cells: every reader folds every write) is the design A39
adopts; the base config models the sealed-cell alternative (a cell shows the
board, the starting root and the signatures over a sealed digest of the rest).
Both run with a modified payer wallet, jamming and restore, and hold
`NoCounterfeit`, `AcceptedIsCovered`, `NoHonestBlock`, `RestoreResumes` and
`SettledWasAccepted`. With a broken board (`_BrokenBoard`,
`_BrokenBoardPublic`) nothing is created, but a twin can take an accepted
payment's cell: with full cells only a twin the fold covers
(`_ValidTwinBlocksPublic`), with sealed cells any twin
(`_InvalidTwinBlocksHidden`). The falsifications each break one rule: an unload
signed by the online key (`_OptionA`), an unsigned step (`_UnsignedSettle`),
identifying occupants by bytes (`_ByteIdentity`), recognizing junk
(`_RecognizeJunk`), settling without the cells (`_SettleWithoutCells`), replay
(`_Replay`) and restore without the board's copies (`_NoBoardCopies`).
Storage-member finality is taken from `DSM_RouteChain` and
`DSM_SofiSuccessorCells`, not re-modelled.

```zsh
cd tla
java -cp tla2tools.jar tlc2.TLC -workers auto -config DSM_OfflineOriginCells.cfg DSM_OfflineOriginCells.tla
```

### Guarded kernel: DSM_Guarded.tla and companions
Machine-checkable realization of the guarded linear constraint system paper
(Appendix B), with the general key-scoped statement over an abstract resource
consumption key and an arbitrary guard family. The Lean counterpart
(`lean4/DSMGuardedTripwire.lean`) proves the universal theorems; these modules
model-check concrete instances and, critically, demonstrate the property is
load bearing through deliberate falsification.

The kernel states fork exclusion at two distinct levels, and both are checked:

- **Static (per-state) form**, invariant `Safety`: no reachable state has two
  conflicting `Step_K`-enabled successors. This is the paper's Theorem 2/4 as
  literally written. It requires guard-family well formedness (G5/G7): a
  key-split family violates it at depth 0, before anything is realized.
- **Dynamic (trace) form**, invariant `RealizedHistoryUnique`: the ledger of
  accepted receipts never contains two receipts consuming the same
  `(parent, key)` with different successors. This is the form that matches
  `DSM_Tripwire.tla`'s ledger-style invariant, lifted to the abstract key.

Instances and expected TLC outcomes:

| Config | Module | Family | Expected |
|---|---|---|---|
| `DSM_GuardedMC_WF.cfg` | `DSM_GuardedMC_WF.tla` | well formed | No error (Safety + RealizedHistoryUnique) |
| `DSM_GuardedMC_Fork.cfg` | `DSM_GuardedMC_Fork.tla` | key split | `Invariant Safety is violated` at the initial state (static falsification) |
| `DSM_GuardedMC_Fork_Ledger.cfg` | `DSM_GuardedMC_Fork.tla` | key split | No error: a SINGLE honest verifier never realizes a local fork even under a malformed family (paper Prop 11) |
| `DSM_GuardedMC_BilateralWF.cfg` | `DSM_GuardedMC_BilateralWF.tla` | relationship scoped, attempted same-parent conflict included | No error: derived keys + one receiver per relationship make the fork unconstructible |
| `DSM_GuardedMC_BilateralFork.cfg` | `DSM_GuardedMC_BilateralFork.tla` | structure removed (free keys, two independent receivers of one parent) | `Invariant CrossVerifierAgreement is violated`: the contrast identifying the load-bearing structure |

`DSM_GuardedBilateral.tla` encodes the two structural facts that make
"two receivers, same parent" unconstructible in online DSM. First, every
counterparty relationship is its own straight hash chain and the derived
consumption key embeds the relationship identity, so a parent under one
relationship is not replayable under another even when chains reuse node
names (paper Sec 7, Def 28/34, Rule 2). Second, the topology is bilateral: a
relationship step has exactly one receiver, the counterparty of that
relationship, so each relationship is modeled with a single acceptance locus.
Online acceptance is the receiver's own check: it keeps each payer's last
proven state and validates every step since, each from its own parent
(paper Def 57; DSM Amendments A36, A14);
no co-signing round is part of the online path. The WF instance deliberately
includes an attempted same-parent conflict and TLC proves it cannot fork in
any interleaving. The Fork instance is the structure-removed contrast: free
keys and two independent receivers of one parent, neither of which exists in
online DSM, and only then does the cross-receiver fork appear. The one
setting where a spendable object is genuinely presented to multiple distinct
receivers is offline bearer mode: one release per anchor origin
(`DSM_OfflineAnchorSingleAppliance.tla`), the step final at its origin cell
(`DSM_OfflineOriginCells.tla`, Amendment A39), modeled separately.

```zsh
cd tla
java -cp tla2tools.jar tlc2.TLC -config DSM_GuardedMC_WF.cfg            DSM_GuardedMC_WF.tla
java -cp tla2tools.jar tlc2.TLC -config DSM_GuardedMC_Fork.cfg          DSM_GuardedMC_Fork.tla
java -cp tla2tools.jar tlc2.TLC -config DSM_GuardedMC_Fork_Ledger.cfg   DSM_GuardedMC_Fork.tla
java -cp tla2tools.jar tlc2.TLC -config DSM_GuardedMC_BilateralWF.cfg   DSM_GuardedMC_BilateralWF.tla
java -cp tla2tools.jar tlc2.TLC -config DSM_GuardedMC_BilateralFork.cfg DSM_GuardedMC_BilateralFork.tla
```

Note on `*_TTrace_*` files: TLC writes trace-exploration specs whenever a run
reports a violation, so the two EXPECTED-violation configs above regenerate
them on every run. They are disposable artifacts, and gitignored.

### DSM_dBTC_TrustReduction.tla
A focused dBTC trust-boundary model. It makes the mainnet settlement predicate
explicit and checks that final burn is reachable only when Bitcoin-side evidence
includes SPV inclusion, PoW-valid headers, checkpoint-rooted continuity,
same-chain anchoring, and confirmation depth at or above `dmin`. A weakened
network profile is modeled separately to show that signet/testnet-style evidence
does **not** justify the same minimum-trust claim.

See also `tla/DBTC_RUST_CORRESPONDENCE.md` for the code-level mapping from the
formal predicates to the Rust verifier path.

## Running TLC

The config file `DSM.cfg` defines a larger exploratory model (may not terminate quickly).
A tiny, terminating model is provided as `DSM_tiny.cfg`.
A deeper bounded manual profile is provided as `DSM_extended.cfg`.

From the repo root:

```zsh
./tla/run_tlc.sh tla/DSM.tla tla/DSM_tiny.cfg

# Extended bounded profile (manual / opt-in)
./tla/run_tlc.sh tla/DSM.tla tla/DSM_extended.cfg

# Exploratory (larger state space; consider adding timeout)
./tla/run_tlc.sh tla/DSM.tla tla/DSM.cfg

# Standalone bilateral liveness model
./tla/run_tlc.sh tla/DSM_BilateralLiveness.tla tla/DSM_BilateralLiveness.cfg
```

Or via the integrated Rust wrapper:

```zsh
cargo run -p dsm_vertical_validation -- tla-check
cargo run -p dsm_vertical_validation -- tla-check --include-liveness
cargo run -p dsm_vertical_validation -- property-tests --iterations 5 --seed 42
cargo run -p dsm_vertical_validation -- implementation-traces
```

Tip: if the state space is large, shrink constants in `DSM.cfg` (fewer devices, smaller payloads).

## DSM_RouteChain.tla — route-chain finality at one cell

Finality is a route chain (storage spec §9, §12.6; DSM Amendment A6; SoFi
Amendment S4). A writer writes a value along the cell's route, leader first,
each copy carrying the chain so far; a seat that does not answer is passed
over. `LeaderHeld` is the first value to reach the leader, `Preserved` adds one
further valid link, `Final` adds two. Only a value with a valid leader link can
have valid further links. Nodes append and never remove.

This module replaces the copy rule ("LeaderHeld and two other members hold x").
`DSM_SofiSuccessorCells` and `DSM_NativeReserveRelease` take their finality
from here (G15): a further link is a copy carrying the value's leader record,
copies written before the value held the leader count for nothing, and each
has a `_CopyRule` falsification that counts them and must fail
`FinalRequiresChainLinks`. `DSM_SofiFulfillment` reads a key only as the facts
Core derives (empty, or one final value), which the cells module proves. The
loss rule, handover and retirement are outside beta.

| Invariant | Requirement |
|---|---|
| `ChainUniqueness`, `AtMostOneFinal` | MR-STOR-0143 |
| `StatesNest` | MR-DSM-0270 |
| `FinalSurvivesTwoLosses` | §12.6 durability under the two-seat loss bound |
| `FinalityStable`, `LeaderHeldStable` | MR-DSM-0270, MR-STOR-0127 |

| Mutation config | What it breaks | Must fail |
|---|---|---|
| `_AnyArrivalLeads` | any arrival at the leader counts as its link | `ChainUniqueness` |
| `_CountWithoutLeader` | further links count without a valid leader link | `ChainUniqueness` |
| `_NodeRemoves` | a seat drops what it holds | `FinalityStable` |

The configs state the five seats as a set (`Seats = {s1, …, s5}`; a `.cfg`
cannot state a tuple, so the module chooses the route ordering) and set
`CHECK_DEADLOCK FALSE`: a finished write has no successor, and that is not a
deadlock. The model is finite and exhausts in about a second. It runs through
`dsm_vertical_validation tla-check` (`RouteChain` and its three
falsifications), in the manually dispatched `formal-validation` job and in
`make release-preflight`.

```
java -cp tla2tools.jar tlc2.TLC -config DSM_RouteChain.cfg DSM_RouteChain.tla
```

## DSM_NativeReserveRelease.tla — the native ERA reserve, released leader first

One network's native ERA reserve (Part IX §51, rebuild step R4) at its head
state and the ONE cell where its successor is decided, replicated across the
frozen five-member set: claimants write releases naming themselves, anyone
writes garbage, members keep everything and decide nothing, Core recognizes
(a release that verifies AND is the successor of the state it validated),
resolves leader first, and advances the reserve by exactly the amount the
final release names. The Rust twins are `dsm/src/economic/native_reserve.rs`
(the construction predicate, recognition, the walk) and
`dsm_sdk/src/sdk/native_reserve.rs` (the leader-first write, the memoised
walk, the background carry); the algebra is `lean4/DSMNativeReserve.lean`.

Two properties, kept apart (owner ruling, 2026-09-20): finality is the route
chain's (`DSM_RouteChain`, G15) — the deterministic leader's link plus two
further links, copies at other members that carry the release's leader
record, so a copy written before the release held the leader counts for
nothing — `LeaderAndTwoLinksIsFinal`, `FinalRequiresChainLinks`,
`UnavailableNonLeaderNeverBlocks` — and
replication is all-member, in the background, never a condition of finality
(`_AllMembersHoldReachable` witnesses every member holding the winner). The
reserve's accounting is `Conservation` (`Supply = remaining + Σ balances`),
`NoValidReserveTransitionMints`, `NoCreatorBackout` and `RecipientIsClaimant`
(`FaucetClaim(A, x) ⇒ balance[A] += x`).

### Deliberate falsifications and non-vacuity — machine-gated

| Config | Models | Must violate |
|---|---|---|
| `_CountWithoutLeader` | finality counted over any three holders | `FinalRequiresLeader` |
| `_AvailabilityLeader` | the leader is whoever is reachable | `LeaderFromCommittedSet` |
| `_CopyRule` | finality counted over copies however they were written — the copy rule G15 replaced | `FinalRequiresChainLinks` |
| `_AllMemberFinality` | finality waits for every member (five copies) | `LeaderAndTwoLinksIsFinal` |
| `_UnavailableNonLeaderBlocks` | the same fault, seen from a member that is down | `UnavailableNonLeaderNeverBlocks` |
| `_OverdraftRecognized` | recognition accepts a release of more than remains — the one arm that would mint | `NoValidReserveTransitionMints` |
| `_MintArm` | a transition that raises `remaining` | `Conservation` |
| `_CreatorBackout` | a transition that moves units to a creator without a release | `NoCreatorBackout` |
| `_RecipientSubstitution` | the release credits someone other than its claimant | `RecipientIsClaimant` |
| `_ReleaseReachable` | **non-vacuity**: a release does advance the reserve | `NeverReleased` |
| `_AllMembersHoldReachable` | **non-vacuity**: every member eventually holds the final release | `NeverAllHold` |
| `_LossAtLeaderReachable` | **non-vacuity**: two recognized releases race, one loses at the leader | `NeverLostAtLeader` |

## The foundation: lean4/DSMRecognition.lean

Every DSM proof hangs under one theorem about what may become DSM state at
all:

```text
ConstructibleDSM(x)  ⇒  RecognizedDSM(x)  ⇒  ValidDSM(x)
```

Raw bytes from anyone are one universe; protocol objects are another; Core's
deterministic recognition (rebuild the candidate, keep it only if every
recomputation agrees) is the only way across. `DSMRecognition.lean` models an
adversary that can craft any object and sign with any key it holds, defines
`Constructible` by Core's canonical producer and `Valid` by independent
semantic predicates (authority as the verification relation under the owner
key, ancestry, naming, availability, conservation, proof soundness), and
keeps two statements apart: the producer ladder, what Core emits Core
recognizes and it is valid (`constructible_implies_recognized`, the witness);
and the security statement, nothing crosses the boundary unless every
construction constraint holds (`recognized_implies_valid`,
`hostile_bytes_never_become_state`). Recognized ⇒ Constructible is not
claimed: it would need every verifying signature to be byte for byte the
deterministic signer's output, which is stronger than EUF-CMA and than the
verifier, which has no `sk_prf` and cannot recompute the deterministic `R`.
Seven mutation controls remove one recomputation each (signature binding,
ancestry binding, coordinate derivation, canonical encoding, proof
verification, consumed-key exclusion, the bound); the named theorems rest on
`sorryAx` and the witness stays green (re-run on audit-prep, 2026-10-07, for
all controls but the encoding one). The cryptography assumes no property of
the hash and no binding property of signatures: the hash is an arbitrary
function, deterministic SPHINCS+ is `(keyGen, sign, verify)` with round-trip
soundness, and unforgeability (EUF-CMA) is stated over the adversary's outputs,
with replay allowed. Where two digests must name one input, a theorem concludes
"the same, or an explicit collision" (`msgOf_inj`), and one signature verifying
two messages is reported as `Retarget`, never assumed away. The payload is the
operation's canonical bytes, so the codec is injective by construction. Nothing
is assumed about `sign` as a function of its key, and a public key tells
nothing about its seed.
Conservation, the tripwire, SoFi atomicity and leader finality are refinements
of that boundary: none of them rescues DSM from an invalid state after the
fact, because no invalid state is admissible.

## SoFi settlement: DSM_SofiSuccessorCells.tla and DSM_SofiFulfillment.tla

A route is one unilateral trader operation, P → G₁…Gₙ → F → realization. Two
modules check it at two levels, and each leaves the other level alone:

```text
lean4/DSMSofiSuccessorCells.lean  the ALGEBRA of leader-first cells: members keep every
                                  value; Final(K,x) iff x is the leader's first object and
                                  two further links carry its leader record; one final value ever;
                                  LeaderHeld settles loss; no key is dead; Unknown never
                                  counts; the attempt walk
lean4/DSMSofiAtomicity.lean       identities, the hash order, the two Core predicates
                                  (RouteValidation with SetupValid inside;
                                  FulfillmentConformance), the ladder, the fence
lean4/DSMSofiStorage.lean         the STORAGE FACTS for objects and indexes (R1):
                                  Stored(o) iff three members return bytes that re-hash
                                  to the address; wrong bytes, a wrong namespace and
                                  silence never count; under a locator only the candidate
                                  whose recomputed identity is the locator is kept; a scan
                                  over budget is Unavailable, never None. The storage-fact
                                  theorems have Rust tests of the same name in
                                  CORE/sofi/storage.rs; the acquisition, publication and
                                  discovery theorems do not

tla/DSM_SofiSuccessorCells.tla    the MEMBERS, behind the recognition boundary: raw
                                  member storage takes any bytes from anyone in arrival
                                  order and holds exactly what it was given
                                  (MembersKeepEverything, R2); LeaderHeld and Final are
                                  derived over Core's recognized view; leader-first
                                  writes, copies, partial reads, the position pair
                                  written together, faults (a leader chosen by
                                  reachability, counting without the leader, an unread
                                  member counted, recognition weakened, a member that
                                  refuses a second value or replaces what it holds)

tla/DSM_SofiFulfillment.tla       the OPERATION over the facts Core derives: rivals
                                  between the witnesses and F, abandonment, relayers,
                                  late evidence, parent canonicality settling, the
                                  trader parent's branch selection (P15-3), the
                                  resolution ladder with its conformance rungs, the
                                  fence on Core resolution, genesis
```

**What the storage cut changed (spec Part II, §42).** No member records, refuses
or decides anything, so the models hold no Dead record, no outcome register
`K_out`, no registration written by a member and no ingress rule. Registration
is the race at the leader of the position pair; completion and permanent defeat
are derived from the leg reads; FulfillmentConformance and RouteValidation are
separate three-valued Core predicates and registration supplies no truth value
for either. Early cell occupancy is reachable (`_EarlyCellReachable`,
`_EarlyOccupancyReachable`); early cell consumption is not
(`EarlyCellCannotCauseConsumption`). One skip the walk gained here, and the
Core walk gained in rebuild step R12: an exercise final at a key whose F can
never register, because its trader's position already holds another claim, is
skipped (`LostPosition`, spec §21.1; `_LostPositionDropped`). SoFi Amendment
S14 made it a skip of its own, `SkipReason::RejectedFinalInadmissible`, beside
`RouteImpossible` and never an arm of it, since `RouteImpossible(P, E)` takes
no F.

**The recognition boundary at a cell (P1 of §42.3).** The cells model keeps
hostile bytes: `G` is bytes any caller may send that no recognition rebuilds
into an object, and it may physically arrive first at a leader and be held by
every copy member (`_GarbageFirstReachable`). It is never the occupant, never
final and never consumes: the winner at a key is the first RECOGNIZED object
at the leader, not the first bytes received (`UnrecognizedBytesNeverOccupy`,
`UnrecognizedBytesNeverFinalize`, `UnrecognizedBytesNeverConsume`,
`RecognizedAttemptNamesItsKey`, `FinalImpliesRecognized`,
`RecognizedImpliesConstructible`). The `_RecognizeAnyBytes*` configs weaken
recognition and each named invariant falls. There is no protocol state, before
or after rebuild step R11, in which unclassifiable material occupies a key;
R11 fixes the concrete `SOFI_EXERCISE` encoding that recognition rebuilds.

**The trader parent (P15-3, R17-3).** `parent` carries the claim at `p` that P
was built on: `"single"` for an ordinary claim, or one conditional claim as
`"open"` → `"taken"` / `"other"` / `"none"`, selected once by
`SelectParentBranch`. Both kinds are initial states, so one run covers each.

**Liveness as quiescence.** Every action in both models is bounded, so every
behaviour is finite, and under weak fairness on the required actions a behaviour
ends in a state where none of them is enabled. "A registered F resolves under
evidence availability" (R13-5) and "witnesses never lock" are invariants of the
form *quiescent ⇒ resolved*. A trader that still holds a decision (an open
parent branch, an exercise it carried but never registered) keeps the world
non-quiescent: those are questions a completer cannot answer. P2 of §42.3
(a registered fulfillment can be completed by anyone) is proved by the standard
set — `QuiescentFulfillmentResolved` with no write authorization — and
`_TraderOnlyCompletion` is its mutation: an authorization only the trader
satisfies leaves a registered F unresolved.

### Falsifications and non-vacuity (machine-gated)

Each config lists one invariant and must violate exactly it; the three standard
configs per module (`.cfg`, `_AdverseFacts`, and the cells' `_SecondAttempt`)
carry the full invariant set and must pass.

| Module | Config | Removes / claims | Must violate |
|---|---|---|---|
| cells | `_AdverseFacts` | T's and the rival's operations Invalid, F non-conforming (standard set) | `(standard set)` |
| cells | `_AttemptLiveOmitted` | AttemptLive | `ConsumedImpliesAttemptLive` |
| cells | `_AttemptLiveOmittedTwoConsumers` | AttemptLive | `OneConsumerPerParent` |
| cells | `_AvailabilityLeader` | the leader is whoever is reachable | `LeaderFromCommittedSet` |
| cells | `_AvailabilityLeaderTwoFinals` | the leader is whoever is reachable | `AtMostOneFinalPerCoordinate` |
| cells | `_ConsumptionReachable` | *claim:* nothing is consumed | `NeverConsumed` |
| cells | `_CountWithoutLeader` | finality counted over any three holders | `FinalRequiresLeader` |
| cells | `_CopyRule` | copies of an exercise written before it held the leader count toward finality — the copy rule G15 replaced | `FinalRequiresChainLinks` |
| cells | `_CountWithoutLeaderTwoFinals` | finality counted over any three holders | `AtMostOneFinalPerCoordinate` |
| cells | `_EarlyOccupancyReachable` | *claim:* a key is never occupied early | `NeverEarlyOccupied` |
| cells | `_ExerciseCountsAnywhere` | an exercise consuming at a key it does not name | `ExerciseNamesItsKey` |
| cells | `_ExerciseCountsAnywhereRecognized` | recognition: an exercise read at a key it does not name | `RecognizedAttemptNamesItsKey` |
| cells | `_GarbageFirstReachable` | *claim:* garbage never arrives first at a leader (it does; the exercise behind it is still the occupant, and final) | `GarbageNeverArrivesFirst` |
| cells | `_InvalidFinalNotSkipped` | the Invalid skip | `ObjectiveRejectionImpliesSkipped` |
| cells | `_LossAtLeaderReachable` | *claim:* the race at a leader is never lost | `NeverLostAtLeader` |
| cells | `_OccupancyIsConsumption` | a final exercise consumes with no Core predicate | `EarlyCellCannotCauseConsumption` |
| cells | `_RecognizeAnyBytes` | recognition: bytes that rebuild into no object are read as one | `UnrecognizedBytesNeverOccupy` |
| cells | `_RecognizeAnyBytesConstructible` | recognition: an occupant Core could not construct | `RecognizedImpliesConstructible` |
| cells | `_RecognizeAnyBytesConsume` | recognition, at consumption | `UnrecognizedBytesNeverConsume` |
| cells | `_RecognizeAnyBytesFinal` | recognition, at finality | `UnrecognizedBytesNeverFinalize` |
| cells | `_RegistrationIsConformance` | a registered F taken as conforming | `RegistrationIsNotConformance` |
| cells | `_RegistrationReachable` | *claim:* nothing registers | `NeverRegistered` |
| cells | `_SecondAttempt` | F names attempt 1, the rival's final at K0 Invalid (standard set) | `(standard set)` |
| cells | `_SecondAttemptConsumptionReachable` | *claim:* attempt 1 never consumes | `NeverConsumedAtSecondAttempt` |
| cells | `_SplitPositionPair` | K_ful(q) and K_root(q) written in two steps | `PositionPairAtomic` |
| cells | `_UnavailableAsInvalid` | three-valued validation | `UnavailableNeverRejects` |
| cells | `_UnreadCountedAsCopy` | an unread member counts as a holder | `PartialReadIsSound` |
| fulfillment | `_AdverseFacts` | both routes Invalid, vault B's creation unvalidated (standard set) | `(standard set)` |
| fulfillment | `_CompleteRejectedNotSkipped` | arm (i) without an all-legs-final premise | `ObjectiveRejectionImpliesSkipped` |
| fulfillment | `_CompleteWithoutCanonicalParents` | established parent canonicality | `OnlyCanonicalParentsConsumed` |
| fulfillment | `_ConformanceDropped` | FulfillmentConformance in ConsumedRoute | `RealizedRequiresConformance` |
| fulfillment | `_DescendantOnStorageResolution` | the fence on Core resolution, not storage resolution | `UnresolvedConditionalNeverPredecessor` |
| fulfillment | `_EarlyCellReachable` | *claim:* no key holds an exercise before registration | `EarlyCellNeverOccupied` |
| fulfillment | `_GuaranteedSuccessClaim` | *claim:* valid, canonical F never Voids | `RegisteredValidFulfillmentNeverVoids` |
| fulfillment | `_LockingPolicyFulfillments` | non-locking witnesses | `PolicyFulfillmentNeverLocks` |
| fulfillment | `_LostPositionDropped` | the S14 skip: an exercise whose F can never register is skipped (R12) | `ObjectiveRejectionImpliesSkipped` |
| fulfillment | `_MalformedFulfillmentRegisters` | *claim:* a malformed F never registers | `MalformedFulfillmentNeverRegisters` |
| fulfillment | `_OccupancyIsConsumption` | final legs consume with no Core predicate | `EarlyCellCannotCauseConsumption` |
| fulfillment | `_OccupancyIsConsumptionInvalid` | final legs of an Invalid route consume | `InvalidStoredNeverAdmitted` |
| fulfillment | `_OrdinaryClaimBypassesFence` | the fence for every claim kind | `UnresolvedConditionalNeverPredecessor` |
| fulfillment | `_OrphanNotSkipped` | arm (ii) without an all-legs-final premise | `ObjectiveRejectionImpliesSkipped` |
| fulfillment | `_ParentArmReachable` | *claim:* the parent arm never decides Invalid | `ParentArmNeverDecidesInvalid` |
| fulfillment | `_ParentBranchIgnored` | the branch T0 selected (P15-3) | `MismatchedParentNeverRealizes` |
| fulfillment | `_PendingParentIsImpossible` | an undecided T0 decides nothing | `PendingParentDecidesNothing` |
| fulfillment | `_PermanentEvidenceUnavailability` | R13-5's evidence assumption | `QuiescentFulfillmentResolved` |
| fulfillment | `_PrecommitAsExercise` | P occupies no position | `PrecommitNonEconomic` |
| fulfillment | `_ProducerBuildsOnOpenPredecessor` | the producer fails closed on an open predecessor (R6) | `QuiescentFulfillmentResolved` |
| fulfillment | `_RegisteredGenesisAccepted` | validated creation | `GenesisCanonicalOnlyIfCreationValid` |
| fulfillment | `_RegistrationIsConformance` | a registered F taken as conforming | `RegistrationIsNotConformance` |
| fulfillment | `_RouteRealizable` | *claim:* the route never realizes | `RouteNeverRealized` |
| fulfillment | `_SetupValidRemoved` | SetupValid inside RouteValidation | `RealizedRequiresValidSetup` |
| fulfillment | `_StaleLegNotSkipped` | arm (iii) without an all-legs-final premise | `ObjectiveRejectionImpliesSkipped` |
| fulfillment | `_TraderOnlyCompletion` | *P2:* completion by anyone (a write authorization) | `QuiescentFulfillmentResolved` |
| fulfillment | `_VoidBeforeValidation` | Void requires RouteValidation = Valid | `ResolutionPermanent` |

## Further models and proofs

Modules and proofs in this tree that the sections above do not describe:

- **TLA+:** `DSM_OfflineFinality.tla` (offline finality, with its configs, linked to the real-code
  trace `bilateral_full_offline_finality`), `DSM_WriteLock.tla` (the inbox write lock, DSM
  Amendments A34 and A37), `DSM_NonInterference.tla`, `DSM_dBTC_Abstract.tla`,
  `DSM_dBTC_Concrete.tla` and `DSM_dBTC_TrustReduction.tla` (the dBTC design being replaced),
  `DSM_InitProof.tla` (TLAPS: the concrete `Init` refines `DSM_ProtocolCore!Init`),
  `DSM_Abstract.tla` (TLAPS: the abstract layer `DSM.tla` should refine),
  `DSM_ReceiptWriteSet.tla` (a receipt proves its step's whole write set, with its
  `_RelationshipOnlyCheck` and `_OnePathRule` falsifications). `PROOF_CLAIMS.md` states
  the scope of the TLAPS proof tiers.
- **`DSM.tla` bounded profiles** run by `tla-check` beside `DSM_tiny.cfg`: `DSM_small.cfg`
  and `DSM_system_bounded.cfg`.
- **`DSM.tla` falsification configs:** `DSM_CrossingSettles`, `DSM_RecipientSkipsAdmission`,
  `DSM_RecipientSkipsAdmissionAndPin`, `DSM_SendBeforeEstablishment`, and the
  `DSM_BilateralLiveness_*` reachability configs.
- **Lean 4:** `DSMApplicationCell` (A35), `DSMCertChain`, `DSMCryptoBinding`,
  `DSMNoCounterfeitValue`, `DSMNonInterference`, `DSMOfflineFinality`, `DSMRelationshipLifecycle`
  (A33), `DSMRelationshipWriteLock` (A34, A37), `DSMRouteChain`, `DSMTokenIssuance`,
  `DSM_dBTC_Conservation`, `DSM_dBTC_TrustReduction`, and the SPHINCS+ tree under `lean4/Sphincs/`
  (see `specs/requirements/SPHINCS_PROOF_OVERVIEW.md`).
