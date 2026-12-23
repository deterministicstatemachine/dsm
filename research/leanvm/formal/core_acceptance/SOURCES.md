# Source correspondence

Pinned: Core `dsm_client/deterministic_state_machine/dsm/src`, SDK `.../dsm_sdk/src`, at 6d3f76175
(identical at a12cc7a78 for these files), plus the `parent_claim_ref` amendment (CLAUDE.md §3).
Build: `lake build` here (warnings are errors). Rust tests: `cargo test --release -p dsm --lib --
--exact owned_cell::tests::a_register_keeps_a_signed_opening_claim_whatever_root_it_names
economic::peer_lineage::tests::with_nothing_kept_the_predecessor_root_is_the_carrys`.

## The question
The design under review: a receiver with no previous knowledge of the payer (CLAUDE.md §7) accepts
the payer's step at q from its newest signed claim (with `parent_claim_ref`) and the step's
proof. Does Core, by itself, give that receiver CLAUDE.md §2's cumulative result, or must the proof
supply it?

## Core by itself (`NativeChecks`, `Model.lean`), in path order

| Check | Source | Model |
|---|---|---|
| SIG A under the contact's AK | `recipient_dispatch.rs:287`, `recipient_accept.rs:152` | `w.sigASigner = ct.ak` |
| Addressed to the payee | `recipient_dispatch.rs:316`; `named_debit` `provenance.rs:1025` | `w.op = transferOut … B BG …` |
| Receipt devices | `peer_acceptance.rs:298`; `recipient_dispatch.rs:445` | `receiptDevA/B` |
| Pinned A-head (first transfer: initial tip) | `storage_routes.rs:1544-1569` | `receiptParentTip = pinnedHead` |
| EK cert A from the AK (first transfer) | `storage_routes.rs:136-183`; `peer_acceptance.rs:138-226` | `ekCertASigner = ct.ak` |
| P0 genesis recomputes to G | `authority_resolver.rs:123-125` | `AuthorityValid`, conjunct 1 |
| P1 delegation signed by G's GRK | `authority_resolver.rs:247-283` | conjunct 2 |
| P2 transition signed by the delegated key | `authority_resolver.rs:367-403` | conjunct 3 |
| P4 device in the tree root | `authority_resolver.rs:492`, `device_tree.rs:59` | conjunct 4 |
| P5 `DevID = H(AK‖AttA)`, expected device | `authority_resolver.rs:489`, `authority_evidence.rs:144` | conjunct 5 |
| Network from genesis is the pinned one | `peer_lineage.rs:1403`, `register.rs:498-533` | `ct.G.network = betaNetwork` |
| Signed register set is the pinned one | `peer_lineage.rs:1405` | `c.storageSet = pinnedSet` |
| P6 claim key = proven AK | `peer_lineage.rs:1413` | `c.pk = m.authority.ak` |
| Claim names the payer | `lineage.rs:1071`, `register.rs:87-99` | `c.G = ct.G ∧ c.D = ct.D` |
| Claim canonical, DevID derivation, signature | `claim_envelope.rs:203-253` | `ClaimVerifies` (in `Recognizes`) |
| Claim Final at `K_root(q)` routed from the predecessor root | `peer_lineage.rs:1295-1332`, `2177`; `route_chain.rs:1187-1289` | `Final st ⟨G,D,q,rootPrev⟩ c` |
| Members keep only recognized claims, unsigned reads | `owned_cell.rs:451-456`; `storage_cell.rs:85-174` | `MembersAdmit`, `Final` |
| `sigma_dsm` under the proven AK | `successor_evidence.rs:215-221` | `m.successor.signer = m.authority.ak` |
| Successor's operation = the wire's | `economic_admission_flow.rs:2394` | `m.successor.op = w.op` |
| Receipt child tip = `C_dsm+` | `economic_admission_flow.rs:2399`; `successor_evidence.rs:194-202` | `receiptChildTip = successor.tip` |
| Pre-root is the predecessor | `lineage.rs:1074` | `m.pre = rootPrev` |
| Registered root = witness post-root | `lineage.rs:1086` | `m.post = c.postRoot` |
| The step: exact write set, policy, balances, mutation sequence, provenance | `lineage.rs:1096-1288`, `write_set.rs:414-1700`, `witness.rs:301-340`, `provenance.rs:1083-1437` | `CoreStep env G D q rootPrev w.op c.postRoot` |
| `parent_claim_ref` names the claim at q-1; its own checks and finality | amendment; `claim_envelope.rs:203-253`; `register.rs:87` | `c.parent = parentClaim ∧ …` (more than the design gives) |
| q = 1: predecessor is the activation root | `peer_lineage.rs:3161-3170` | `parentClaim = none → …` |
| q > 1: predecessor root taken from the carry, nothing checked natively | `peer_lineage.rs:3172-3176` (`from_verifier_memo`, `lineage.rs:174`) | `rootPrev` is free in `NativeChecks` |
| Nothing kept: no continuity check | `peer_lineage.rs:3185-3192` | no kept state in the model |

Rust: `with_nothing_kept_the_predecessor_root_is_the_carrys` (the last three rows) and
`a_register_keeps_a_signed_opening_claim_whatever_root_it_names` (`MembersAdmit`).

## `CoreStep` (Core's step predicate) and `Valid`

| Rule | Source |
|---|---|
| Debit: policy transferable/burnable, amount > 0, `checked_sub` | `write_set.rs:719-736`, `1401-1426` |
| Peer credit: one authenticated source, unconsumed, consumption recorded | `write_set.rs:1433-1521`; `provenance.rs:1152-1240`, `1413-1437` |
| CreateToken: protocol fee, genesis release to the creator, created once | `write_set.rs:486-489`, `1633-1682`; `provenance.rs:806-870` |
| Faucet: reserve release | `write_set.rs:506`, `1469-1481`; `provenance.rs:1240-1330` |
| SoFi setup: relationship leaf inserted once | `write_set.rs:519-535`, `1527-1539` |
| Vault / escrow creation: legs debited, record created once | `write_set.rs:559-881`, `1547-1622` |
| Offline unload: boundary source, consumed | `write_set.rs:1860-1946` |
| `Valid` = `activate` then `advance_validated` | `lineage.rs:97`, `759`, `1054` |

## Abstractions, and why none can refuse the counterexample
- **Hashes, signatures, SMT.** Ideal (`Model.lean` header). Every object in the counterexample is
  made by its own key's holder, from states it holds, so no real check on them fails.
- **Encodings, decoders, canonical re-encoding, content addresses.** Not modelled. The payer runs
  the real encoder on every object.
- **Token policy parsing.** Modelled as its result flag; the counterexample uses ERA-like asset 0
  with a transferable policy.
- **The payee's own credit admission** (`advance_validated` with `ValidatedPeerDebit`, the acceptance
  bundle, countersignature B; `provenance.rs:1152-1240`, `peer_acceptance.rs:259-402`). Not in
  `NativeChecks`: it re-runs the payer check and verifies signatures the payer and payee make
  honestly over the same step at q; it reads nothing at the payer's positions before q.
- **Offline and SoFi arms of the receiver path.** Not on a plain payment's path.

## The proof: one per transition (`Transition.lean`)

Pinned separately: `research/leanvm_econ` and Core's `payer_carry.rs` on `feat/evidence-read-only-needed`,
with the resolved SoFi position's node (`EconomicWork::Resolved`, `guests/econ_resolved.py`; the
receiver-path rows above stay pinned at 6d3f76175). Program IV `82188860…0a71`, the same in
`crates/aggregation/src/tests.rs:351`, `dsm_sdk/src/sdk/econ_proof/engine.rs:51` and
`dsm/src/economic/payer_carry.rs:87`.

| What | Source | Model |
|---|---|---|
| Kinds: debit/burn, faucet, credit, create, SoFi | `node.rs:75-88` (`EconomicStepKind`) | `StepKind` (a resolved SoFi position is its own node: next rows) |
| A resolved SoFi position's node: parent carry, register, position, void root, claim and proof before, parent digest, authority | `node.rs:851-896` (refusals `874`, `RESOLVED_REFUSED` `961`); `guest.rs:214`, `368` (`ec_resolved`); `econ_resolved.py:103-257` (`rv_resolved`: `106-108`, `116`, `149`, `153-155`, `180`, `199-208`, `226-242`) | `ResolvedNode`, `Proved.resolved`, `Chain.resolved`, `Steps.resolved`; `void_carry_proved` |
| Its root: Void the parent's, Realized P's realize root (read from P, Core's `realize_root(T°, E)`; no settlement read, the same node for a swap of any legs, a close, a release) | `econ_resolved.py:178`, `186-193` | `StepPrograms.resolved`, `.resolvedSucc` (transcribed) |
| Core's outcomes: `VOID`; `REALIZED` swap of one leg or more, owner's close, escrow release, the vault side their source | `sofi/lineage.rs` (`derive_resolved`), `sofi/validation.rs:1282-1317` (`trader_movements`), `trader_balance_changes` | `Op.sofiVoid`, `Op.sofiSwap`, `Op.sofiClose`, `Op.sofiRelease`, `Source.vaultTrade` (`Model.lean`); `void_is_core_step` |
| The node's pushes | `node.rs:664-665`, `725-835` | `nodePushes` |
| The guest's pops | `guest.rs:192-219` (`ECON_SLOT`), `234-351` (`ec_transition`); `econ_final.py:283`, `succ_seg.py:2184` (`ss_sig`) | `guestRead`; `guest_reads_node_pushes` |
| Step flag 24 (`act`) | `econ_program.rs:238,294,423`; `econ_create.py:394`; `econ_sofi.py:572` | `StepKind.act`; `creation_or_sofi_needs_a_parent` |
| Flag checks, branch | `guest.rs:244-264`; `econ_step.py:1530` | `flagsAdmitted`, `allowed`; `admitted_flags_name_one_kind` |
| Refusals, no second path | `node.rs:775,808,833,835` (`PARENT_MISSING`, `AUTHORITY_NOT_INHERITED`, `SOURCE_MISSING`); no refusal by evidence length (`succ_seg.py` `ss_skip`) | `refusal`; `unrefused_names_its_children` |
| Parent carry checks | `guest.rs:297-310`; node's pick `node.rs:767-776` | `ParentOk`; `parent_pick_passes_guest` |
| Authority: stated at the first step, inherited after | `econ_final.py:365-367`; `econ_final_program.rs:316` (`inherits`) | `Transition`, `Chain`; `proved_carry_chain` |
| Second fact (credit: payer carry; faucet: RC_n) | `guest.rs:330-356`; `econ_final.py:786` (`fx_source_fact`), `805` (`fx_reserve_fact`), `469-482`, `408-431` | `transitionFacts`, `mergeFacts`; `second_fact_forced` |
| Step programs' position and activation | `econ_step.py:361-365`, `388-391`, `708`, `1275` | `StepPrograms.succ`, `.first` (transcribed, not proved from the zkDSL) |
| Receiver | `payer_carry.rs:326` (`verified_carry`), `348` (`verify_economic`), `226` (`engine_pinned`) | `VerifiedCarry`; `receiver_valid` |

Not in any proof, so not in `Transition`: the device's own two signatures (`ss_sig` cells hinted,
not verified), authority evidence, token policy parsing (`SR_PAID`), encodings. Core checks them
natively on the current claim (`NativeChecks`).

Assumptions of `Transition.lean`: ideal hashes (as above); sound recursion (`Proved`: what
`verify_economic` accepting gives; one node's soundness is `formal/Statement`'s, across levels it is
this hypothesis); `StepPrograms`' transcribed facts; and, for `proved_carry_carried` and
`receiver_valid`, `hstep`: each step program run is a Core step, and `hres`: each resolved run is
the outcome Core derived at its position (the verdicts selecting Void or Realized and the vault side
funding the trade, Core's when the position is current; no proof reads them). Each per step, not
cumulative.

## A realized trade tied to its vault steps (`TradeBinding.lean`)

The program before the change is the one of the rows above (IV `82188860…0a71`, at 028b6ad29); the program after it is
IV `dffd40fd…aa5c` on `feat/trade-proof-binds-trader`.

| What | Source | Model |
|---|---|---|
| Before: P's three fields read, the outcome the prover's hint | `econ_resolved.py:103-257` at 028b6ad29 (`rv_real`) | `Precommit`, `TodayRun` |
| A P of an invented realize root is a run, its carry proved and accepted, and no valid history reaches its root | same; Core's step of the payment after it (`lineage.rs:1096-1288`) | `false_trade_is_todays_run`, `false_carry_proved`, `todays_run_carries_a_false_root` |
| After: Realized only with the trade's vault steps in the trace; a vault step only in a resolved position | `guest.rs` (`ECON_SLOT`, `vs_on[0] * (ec_resolve + 1) == 0`), `econ_resolved.py` (`rv_resolved`, `real`) | `BoundRun` |
| After: `E` opened once; `B°` held to the steps; `T°` at q over the root before, its movements exact, each balance checked; the root its fold gives | `econ_trade.py` (`tr_trade`, `tr_swap`, `tr_terminal`, `tr_entry`, `tr_fold_next`); reference `econ_trade_program.rs` (`trade`) | `Trade`, `TraderEffect`, `TradeProved` |
| The bound run's carries are `Valid`; the false one is no bound run | | `bound_run_valid`, `false_trade_refused` |

`hvault` is a hypothesis of both: each proven trade's vault side is a source Core authenticates, that is, the vault's
chain before it is a proven chain and the trade took the vault's cell. The proof establishes the first (each vault step
goes on from its vault's chain proof, or from its genesis root). It does not establish the second, that the trade landed:
that is finality, read from the vault's cells when the position is current.

## The creation a trade's vault descends from (`VaultCreation.lean`)

Before: IV `dffd40fd…aa5c`, main at 413a05832. After: IV `d4bf889b…b1f5`, SoFi Amendment S49 and DSM Amendment A53.

| What | Source | Model |
|---|---|---|
| Before: a vault's chain starts at any generation-0 state its prover states | `guest.rs` (`vs_chained == 0`), `guests/vault_step.py` 1, at 413a05832 | `Rule.today`; `today_pays_from_a_made_up_vault` |
| After: the owner's creation step states the vault's genesis root in its carry (cells 36-37) | `guests/econ_sofi.py` (`es_sofi`); `econ_sofi_program.rs` | `hcreate` |
| After: a vault's first step takes that carry as a child: a carry, owing nothing, stating this step's root before | `guests/econ_origin.py` (`or_creation`); `guest.rs` (`or_from`) | `Rule.proofOnly`, `Rule.full` |
| After: a later step takes the creation from the trade's proof it extends, by the digest that trade's carry states | `guests/econ_origin.py` (`or_extended`, `or_trade`) | the chain's own start, inherited along `Chain` |
| A proof cannot say its creation's claim is final | none: members sign nothing | `proof_only_pays_from_an_unlanded_creation` |
| After: Core requires each creation's claim final at its root cell, from what the payer includes | `peer_lineage.rs` (`includes_its_trades_finalization`), `payer_carry.rs` (`StandsOnTrade::proven_creations`), `register.rs` (`finalized_claim`) | `Rule.full`; `full_rule_valid`, `full_refuses_both` |

`hstep`, `hcreate` and `hauth` are its named hypotheses, each per step (see the module's header). The digests are the ideal
hashes of the rows above.

## Results
See `Theorems.lean`, `Transition.lean`, `TradeBinding.lean` and `VaultCreation.lean`. Axioms: Lean's own `propext`, `Quot.sound`,
`Classical.choice` only (`Axioms.lean`).
