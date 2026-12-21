# The narrowed portable carry: economic safety without the acceptance bundle

Research build, branch `feat/narrow-carry-no-bundle`: commits `4787a4446`, `a08660575` and `95a65c702` on top of
`fbd71d8b9`. Built and tested on a Mac and on a Galaxy A16. Not verified. Written for the external auditor.

Nothing outside `research/leanvm` changed (`git diff --stat fbd71d8b9..95a65c702`): Core, the SDK, `specs/` and `ci/`
are as they were. Core's own credit check still includes the acceptance bundle. Only the portable carry, the
research proof a receiver checks in place of walking a payer's history, stopped re-establishing it.

## 1. The claim, stated exactly

The narrowed carry establishes **economic safety equivalence**. It does **not** establish **exact Core acceptance
equivalence**.

- **Economic safety equivalence** means: the five invariants of section 3 hold over every history the narrowed
  carry accepts, under the threat model of section 2, just as they hold over every history Core accepts.
- **Exact Core acceptance equivalence** would mean: the carry accepts a credit exactly when Core accepts it. That is
  false, and on purpose. The carry accepts credits that Core refuses. Section 7 lists them and says why none of
  them moves value, consumes a source twice or credits another recipient.

The owner, 2026-12-13, stated the standard: "that would establish economic safety equivalence, not exact Core
acceptance equivalence. That distinction must be formally demonstrated and reviewed by the auditor." He authorized
the change on the same day, on its own branch: "Open a new branch and do this."

**What is removed.** The bilateral acceptance bundle carries five signatures, C2 to C6:

| | Signature | Signer |
|---|---|---|
| C2 | the payer's request signature over the Transfer | the payer's authority key (AK) |
| C3 | SIG A over the receipt | the payer's one-time key (EK) |
| C4 | EK certificate A | chains the payer's EK to its AK |
| C5 | SIG B, the countersign | the payee's EK |
| C6 | EK certificate B | chains the payee's EK to its AK |

Core checks them in `verify_peer_transfer_acceptance` (`peer_acceptance.rs` 259-402), called from the peer-debit
arm of `verify_credit_source` (`provenance.rs` 1125-1177). The narrowed carry checks none of them. It checks none
of the bundle's other contents either, and none of the one-time-key ancestry those certificates rest on.

## 2. Threat model

- The payer and the payee are both malicious, and they collude. Other devices may join them.
- They hold their own secrets, choose every byte they publish, and may publish anything the carry accepts.
- **Neither party's native check is relied on.** No argument below assumes that either device ran any check
  honestly, Core's bundle check included. Owner, 2026-12-13: "Test the narrower predicate assuming both the payer
  and payee are malicious and colluding. We cannot rely on either party having performed native verification
  honestly."
- The receiver that checks the carry is honest.
- An honest device signs only steps it built.
- Cryptographic assumptions, all of them Core's own; the narrowing adds none:
  - collision resistance of BLAKE3, behind every address, root, key and source id;
  - unforgeability of SPHINCS+ under keys whose secrets the adversary does not hold;
  - Core's storage assumption that a cell holds at most one Final claim.

## 3. The five invariants

For a peer credit k (a credit in an accepted step whose source is a payer's debit), write
src(k) = (G, D, p, i): the payer's genesis, device, position and mutation index.

- **I1, conservation of supply.** Every peer credit k is funded by a debit. The payer's step at (G, D, p) is
  accepted, its mutation i lowers the payer's balance of asset t by x, and k raises the payee's balance of t by
  exactly x.
- **I2, fork exclusion.** For each register and position, at most one step is accepted (one witness, one
  operation).
- **I3, authorization of the debit.** Every accepted step carries:
  - a claim signature and a successor signature under the key proven for its register by authority evidence;
  - the successor signature is over the step's operation digest.
- **I4, non-reuse of the credit source.** The map k -> src(k) is injective over all accepted peer credits.
- **I5, binding to the intended recipient.** The operation of the payer's step at (G, D, p) names, as recipient,
  exactly the genesis and device of the register that holds k.

I1 is per credit. Every other way value enters or leaves a register was read and found to take no input from the
bundle: genesis release, reserve release, SoFi payouts, burns, the token-creation fee, vault funding. The bundle
takes part only in the peer-debit arm. So those flows are the same under Core and under the narrowed predicate.
Global conservation over all of them is not proved in Lean.

## 4. Each invariant: the carry's checks and the Lean theorem

Shorthand:

| Short | Path |
|---|---|
| ES | `research/leanvm/guests/econ_step.py` (the step program) |
| EF | `research/leanvm/guests/econ_final.py` (merge `ef_carry`, facts `fx_facts`, source `fx_source_fact`, discharge `fx_discharge`) |
| SS | `research/leanvm/guests/succ_seg.py` (successor-evidence leaf) |
| GR | `research/leanvm/crates/aggregation/src/guest.rs` (the node's economic slot, `ECON_SLOT`) |
| INV | `research/leanvm/formal/economic_safety/EconomicSafety/Invariants.lean` |
| CM | `research/leanvm/formal/economic_safety/EconomicSafety/CoreModel.lean` |

Line numbers are at `95a65c702`. Neither later commit touched a guest file. Core references (`PV` =
`economic/provenance.rs`, `PA` = `peer_acceptance.rs`, `PL` = `peer_lineage.rs`, `LN` = `lineage.rs`, `SE` =
`successor_evidence.rs`, `WS` = `write_set.rs`, `WT` = `witness.rs`, under
`dsm_client/deterministic_state_machine/dsm/src/`) are at `b2f98ca9d`, which is byte-identical to this branch
under `dsm_client/`.

**How the carry is put together.** One payment is a few proofs of one bytecode. Each node rebuilds every child's
statement digest from the child's cells and checks the child's proof against it.

- **Step (mark 2).** `es_step`, which runs `es_debit`, `es_credit` or `es_faucet`. A step either starts at
  activation, or extends a child carry (mark 3) of the same network, genesis and device that owes nothing, at the
  step's position before and root before (GR 256-280).
- **Merge (mark 3).** `ef_carry`. It checks the claim signature S1, binds the claim to the step, opens the step's
  statement and builds the list of facts the carry still owes.
- **Facts (mark 4).** `fx_facts`. It states the facts it can prove: authority evidence, successor evidence (through a
  successor-evidence run, mark 7), and a payer carry as source.
- **Discharge.** `fx_discharge`. A carry together with a facts proof whose list equals exactly what the carry owes
  gives the same carry, owing nothing.
- **Endpoint.** `accept_head` (`crates/aggregation/src/endpoint.rs`) takes only a carry that owes nothing.

**The source fact.** F_src = H(KSRC, network, payer genesis, payer device, payer position, terms). The terms are
the payer's debit statement, as the payee's credit step recomputes it.

### I1 Conservation

**Carry checks, payer side (`es_debit`):**
- ES 378: the amount is not zero.
- ES 380: balance before = balance after + amount.
- ES 483-512: the leaf before folds to the root before; the same siblings give the root after.
- ES 405-409: the cleared operation is built from the recipient and the same amount. The native token is fixed at
  ES 413-414.
- ES 637-640: the debit statement names the recipient, the amount and the policy byte.
- The debit's successor fact binds the cleared digest to the evidence's own operation bytes:
  - EF 560-574 (`ef_carry`, debit branch) owes it;
  - SS `ss_end` 1309 (`kind == 39`) and 1326-1335 state it.

**Carry checks, payee side (`es_credit`):**
- ES 1315: the amount is not zero.
- ES 1320: balance after = balance before + amount.
- ES 1328-1350: the payer's terms are recomputed with that same amount.
- ES 1436-1453: the two writes are chained root to root.
- `ef_carry`, credit branch:
  - EF 443-470 opens the credit statement, the amount included; a different amount does not open it;
  - EF 494-515: the credit successor fact names the payee's own operation's amount (`fcs[20] = amt`, EF 512) and
    the native token (`FX_ERA`).
- SS 1311-1324 states that successor fact from the evidence's bytes.

**The payer's debit as the source:**
- `fx_source_fact` (EF 1469-1485) accepts only a carry (mark 3) that owes nothing (EF 1473-1475), and rebuilds
  F_src from its cells: network 2-3, genesis 4-5, device 6-7, position (cell 1), terms (cells 20-21).
- `fx_discharge` (EF 1488-1500) requires the facts list to equal the carry's owed list exactly (EF 1498-1500).

**Lean:** `I1_conservation` (INV 143) over the narrow predicate; `I1_conservation_core` (INV 260) over Core.

**Facts used:**
- F5 `F5_eligible`: the payer's step is accepted, mutation i is a debit, and the operation is an online Transfer to
  the consumer with the same asset and amount (PV 908-987).
- F6 `F6_funding`: the credit equals the debit (PV 1290-1303).
- F3 `F3_step`: the step rule.

### I2 Fork exclusion

**Carry checks:**
- GR 256-280. The step extends only a parent carry with:
  - mark 3 (262);
  - the step's position before (263);
  - the same network, genesis and device (264-265);
  - the step's root before (266-267);
  - nothing owed (268-269).
- ES 391 and 1324: position after = position before + 1, and an overflow is refused.
- ES 371-375 and 1310-1313: position 1 starts from the empty root.
- `ef_carry` EF 247-267: the claim names the step's network, genesis, device, position, root after and manifest.
- EF 301: S1, the claim signature, under the claim's key.
- EF 621: the history leaf for this position is written from empty (`hx_fixed`).

**Finality** (Lean's F1, the one-Final-claim-per-cell fact the proof takes as given) is checked as before. This
change does not touch it. See section 5.

**Lean:**
- `I2_fork_exclusion` (INV 103), proved through `fork_exclusion_aux` (INV 80);
- `I2_steps` (INV 108), for a claim that binds the whole step;
- `I2_fork_exclusion_core` (INV 279).

**Facts used:**
- F1 `F1_final`;
- `claim_binds`: a checked claim fixes its witness and operation;
- F2 `F2_chain`: pre-root and position are the parent's (LN 1074-1080).

### I3 Authorization of the debit

**Carry checks:**
- EF 301: S1, the claim's key signed the claim.
- EF 341-357: F_auth binds the claim's key to the authority evidence (address, G, D, authority position, network).
- The authority leaf (`fx_authority`) checks the delegation and transition signatures (EF 921, 923).
- The step computes the substrate signing digest over (G, D, C, operation digest): ES 599-611 for a debit, ES
  1503-1511 for a credit.
- The merge puts that digest and the claim's key into the successor fact: EF 560-574 for a debit, EF 494-515 for a
  credit.
- The successor-evidence leaf checks S2, the device's SPHINCS+ signature, over the evidence's own bytes (SS
  `ss_end` 1275).
- Every owed fact must be discharged:
  - `fx_discharge` takes exact list equality (EF 1498-1500);
  - a step extends only a parent that owes nothing (GR 268-269);
  - a source must owe nothing (EF 1474-1475).
- So the payer's whole register, from activation to the debit, carries these signatures.
- Inheritance: F_auth is not owed again when the parent carry's authority fact is the same digest (EF 362, 429,
  518, 577), meaning the same evidence at the same address proving the same key.

**Lean:** `I3_debit_authorization` (INV 121); `I3_debit_authorization_core` (INV 284).

**Facts used:** F4 `F4_auth` (SE 215-228, PL 1223-1256, LN 1096-1100).

Removing the payer's authority fact from F_src does not open an unauthorized path. The payer carry offered as the
source must owe nothing, and it could get there only by discharging its own F_auth and successor fact.

### I4 Non-reuse of the credit source

**Carry checks (`es_credit`):**
- ES 1363-1372: source id u = H(source tag, payer genesis, payer device, u64_be(payer position), 0). This is Core's
  `validated_peer_debit_source_id` (PV 854-866) with mutation index 0. It does not depend on the acceptance address.
- ES 1373-1381: consumed key = H(tag, this genesis, this device, u).
- ES 1395-1403: the consumed leaf names this operation's id.
- ES 1436: the consumed leaf is folded from absent (`es_fold(rbc, pc, 0, 0, ...)`).
- ES 1038-1058, 1440, 1448: `es_order` requires the two keys to be strictly ascending.
- ES 1441-1452: both writes are chained from the root before.
- No step program writes a consumed key except from absent:
  - the debit and faucet arms write only the balance key;
  - the two key derivations use separate domain tags.
- Chain continuity is GR 256-280, as for I2.

**Lean:**
- `I4_non_reuse` (INV 218), through `consumed_persists` (INV 164), `consumed_blocks` (INV 193) and `consumes_at`
  (INV 209);
- `I4_non_reuse_core` (INV 290).

**Facts used:**
- F7 `F7_source_id`;
- F8 `F8_consume`: distinct ids, each leaf written from absent (PV 1360-1393);
- F9 `F9_write_once`: no write set changes a consumed leaf (WS 1386-1391);
- F3 `F3_keys`: strictly ascending keys (WT 301-319);
- I2 and I5.

### I5 Binding to the intended recipient

**Carry checks:**
- ES 1346-1347: the credit recomputes the payer's terms with this register's own device and genesis in the
  recipient fields. A credit therefore cannot state the terms of a debit addressed to anyone else.
- ES 637-638: the payer's debit statement names its recipient.
- ES 405-407: the cleared operation names the same recipient.
- EF 568: the cleared digest goes into the debit's successor fact, so the recipient is bound to the payer's signed
  operation.
- ES 386: a debit to the device itself is refused.
- F_src names the network: EF 476-477 (merge side) and EF 1478-1479 (facts side).

**Lean:** `I5_recipient_binding` (INV 131); `I5_recipient_binding_core` (INV 300).

**Facts used:** F5 (PV 973-979: `to_device_id` and `to_genesis` equal the consumer's), and I2.

### What the Lean model proves, and what it does not

- `Core narrow bundle` is defined as `narrow ∧ bundle`, where `bundle` is an arbitrary predicate that no field of
  `CoreModel` mentions (INV 34). This is F10: the bundle yields nothing the other facts read.
- `core_subset_narrow` (INV 38): every history Core accepts, the narrow predicate accepts.
- Each invariant is proved over the narrow predicate and carried to Core through `core_subset_narrow`.
- No proof uses `bundle`.
- `Axioms.lean` pins each theorem's axioms with `#guard_msgs`, so a build fails if a footprint changes. The
  footprints are at most `[propext, Classical.choice, Quot.sound]`, and `core_subset_narrow` uses none.
- The model was built with `lake` at `54ac2a7c6`, and its fields were corrected to match Core at `fbd71d8b9`: a
  debit may leave an absent leaf, and the consumer id is left free. No build was run for this document.

What it does not establish:
- **The facts are assumptions.** F1-F9 are read from Core's code, not proved. They are the fields of `CoreModel`
  (CM), each citing its lines. `NonVacuity.lean` shows only that the fields can all hold at once.
- **Abstractions.**
  - Signatures are predicates; SPHINCS+ unforgeability is not modelled.
  - Storage is a fixed snapshot.
  - Amounts are unbounded naturals.
  - Circularity refusals are modelled as a least fixed point.
  - Each register's chain is rooted at activation.
- **The model is of Core's native check minus the bundle, not of the carry's program.** The link from each fact to
  the carry check that enforces it (the lists above) was read from code. It is not machine-checked.
- **Where the carry is stricter than Core, it refuses more:**
  - only three step shapes exist (native debit, native credit of one peer debit, faucet claim at position 1);
  - the mutation index is 0;
  - one source per credit;
  - the native asset only.

## 5. Finality

Finality is checked as before. This change neither adds nor removes a finality check:
- the acceptance bundle reads no storage cell;
- none of the three commits touches `endpoint.rs`, `econ_final.rs` or any code that reads a cell.

## 6. The no-policy check

**Core's rule.** `prevalidate_sender_debit` (PV 956-972) matches the payer's operation (`peer.verified_operation()`) as
`Operation::Transfer { .., authority_policy: Option::None, .. }`. Anything else returns
`ProvenanceError::PeerDebitIsNotAnOnlineTransfer`. So Core never credits a debit whose Transfer carries the
`OnlineChecked` authority policy's 74-byte tail. This is part of the narrow predicate. It is not a bundle check.

**What enforced it in the carry before.** The step program's debit arm accepts both forms, as Core's step rule does
(ES 369-370, 423-439). The carry refused a policy debit as a credit source only through the bundle:
- a bundle segment asserted that the request's operation is 213 bytes long (`guests/bundle_seg.py` 1831; reference
  `crates/vault_step/src/bundle_stream.rs` 198, `OPERATION_BYTES = 213`);
- the acceptance fact tied that request to the payer's cleared digest (`econ_step.py` 1948 at `fbd71d8b9`).

Removing the bundle would have removed the check, so it was replaced.

**The replacement (`4787a4446`):**
1. **The payer's debit statement says whether the policy is present.** `es_debit` takes `pol`, a Boolean (ES
   369-370):
   - `pol = 1`: the cleared operation is the 324-byte preimage, the tail included (ES 423-436);
   - `pol = 0`: the 250-byte preimage (ES 437-439);
   - `pol` is the statement's last byte, byte 528 (ES 640, hashed at ES 642).
2. **The merge cannot change it.** `ef_carry` re-hashes the debit statement with the hinted `ef_policy`, which must
   be Boolean, and requires the step's statement digest (EF 552-557).
3. **The bit matches the evidence's bytes.**
   - The debit's successor fact names the cleared digest (EF 568).
   - The successor leaf computes that digest over the evidence's own operation bytes, through the operation's end
     (`ss_opend`, SS 1025-1065):
     - with no tail it requires the operation to end right after the signature field (SS 1032);
     - with a tail it requires the operation to end 74 bytes later, with tag 1 and mode 0 (SS 1039-1052);
     - both digests are flushed at that end (SS 1054-1057).
   - So a Transfer that carries the tail, stated with `pol = 0`, owes a successor fact the leaf never states. Such a
     carry can never be discharged, short of a BLAKE3 collision.
4. **Every credit requires `pol = 0`.** `es_credit` recomputes the payer's terms with byte 528 fixed at 0 (ES 1349).
   - A payer carry of a policy Transfer holds terms ending in byte 1.
   - So the F_src it gives differs from the F_src every credit owes.
   - `fx_discharge`'s exact-list check refuses the payee's carry.

Reference (Rust):
- `econ_program::debit_statement` (`crates/vault_step/src/econ_program.rs` 159) uses the policy bit;
  `credit_terms` (167) fixes it at 0;
- `econ_final_program::Owed::of_credit` (`crates/vault_step/src/econ_final_program.rs` 178-181) refuses a payer
  whose Transfer carries a policy, as Core does.

**Result.** The carry refuses a credit of a policy Transfer, as Core does. This item adds no divergence.

## 7. The exact divergence from Core

Credits Core refuses that the narrowed carry accepts:

- **D1. The bundle is missing or bad.** This covers each of the following:
  - the acceptance address names nothing retrievable (Core: `Incomplete`, PV 1130-1135);
  - the bytes do not hash to the address (PV 1136-1144);
  - any of C2-C6 is missing or fails;
  - any other check inside `verify_peer_transfer_acceptance` fails (Core: `Invalid`).

  The carry names the bundle by its 32-byte address only (in the witness's source and in the manifest) and reads
  none of its bytes. Concretely: a payee can credit a final debit addressed to it without holding the payer's
  request and receipt signatures, and without publishing its own countersign.
- **D2. The one-time-key ancestry cannot be resolved.** It runs past 512 unheld steps, or a step of it cannot be
  fetched (PA 154-158, 162). Core answers `Incomplete`; the carry reads no one-time key.
- **D3. Values only the bundle tied to anything.** The carry no longer relates (cold review R1):
  - the payee successor evidence's embedded parent. Core compares it only through the countersign pair
    (PA 359-363). In the carry it is hinted (`ef_credit_parent`, EF 492-493) and compared with nothing.
  - the acceptance address. It is in the witness tail and the manifest only, never in the source id.
  - the payer's C (`child_tip`). Core compares it with the receipt (PA 301-305). The payer's C still sits in its
    terms and is bound to its own signed evidence. It is not compared with any statement of the payee's.
  - one-time-key continuity from one credit to the next.
- **D4. Native checkers that walk through such a credit.** A Core checker that follows the payee's register step by
  step from a kept state refuses at a D1 or D2 credit. So for that checker the divergence also covers every later
  step of that register and every credit funded from those steps. The carry accepts them, and the invariants hold
  over them, because they lie inside the set the carry accepts.

**Why none of D1-D4 moves value, consumes a source twice, or credits another recipient:**
- **Nothing the bundle check returns reaches a register.**
  - `verify_peer_transfer_acceptance` has one caller (PV 1153).
  - Of its result only `ek_steps` is read (PV 1177). Those are held one-time-key steps, read only by later
    one-time-key walks, never by an economic check.
  - The funded credit is built from the descriptor's coordinates and the prevalidated debit (PV 1178-1187).
  - Asset and amount equality is PV 1290-1303.
  - Every check behind I1-I5 lies outside PV 1125-1177 and is kept in the carry (section 4).
- **A colluding pair loses nothing by the bundle's absence.** It can always build a bundle Core accepts:
  - with both prior-step addresses absent, each EK certificate is checked directly under its AK (PA 144-149);
  - the receipt is constrained only in the two devices and the payer's tip (PA 298-305);
  - the receipt decode has no condition between fields.

  Against the threat model of section 2, then, the bundle removes no reachable register state. Histories with and
  without it differ only in the acceptance address and the hashes over it.
- **D1 with an honest payer.** The debit is the payer's own, final, signed under its AK (I3). It is addressed to this
  payee (I5), credited at most once (I4), for exactly its amount (I1). The balances are the same as in the
  countersigned history.
- **D4.** The invariants are proved over every history the carry accepts, not only over Core's. A later step on top
  of a D1 credit is checked by the same rules.
- **Red team.** A read of 15 attacks by a colluding pair found each refused by a check outside the bundle:
  - a debit credited twice, at two positions or in one step;
  - the same position credited by two claims;
  - a credit in another register;
  - two source ids for one debit;
  - a mint with no debit, or of another amount or asset;
  - funding from a burn, a fee, a vault or a credit step;
  - a fork;
  - a debit without the payer's key;
  - a debit that never became final;
  - circular funding;
  - mixed Core and narrow histories.

**What a third party no longer gets from the carry.** These are facts, not judged here:
- a signature by the payer's AK directly over the cleared Transfer bytes. The successor signature still covers the
  operation's digest;
- the one statement signed by both parties' one-time keys, joining the payer's tip to the payee's successor pair;
- the one-time-key records that later one-time-key walks start from.

## 8. What was removed and what was kept

**Removed (`4787a4446`):**
- The bundle-segment runs and joins. The node's `ec_seg`/`ec_join` branches are gone, mark 5 is no longer produced,
  and the facts node's acceptance fact (`fx_acc`) is gone.
- The one-time-key sync proofs (`guests/ek_sync.py`, deleted) and their sync facts.
- The credit's EK key tree: `es_credit_keys`, the key-tree appends, the certificate and receipt messages, and the
  acceptance-fact digest in `es_credit`. `KeyBook` and the EK hints in the Rust reference.
- From the merge's credit branch:
  - the opening of the acceptance part, which held the owed list's start, the payer's keys, both AKs and the
    embedded parent;
  - the payer's authority fact;
  - the payer's EK keys.
- In F_src, the payer's authority fact and EK keys. F_src is now (network, payer genesis, payer device, payer
  position, terms). The payer's genesis, device and position were taken from the acceptance part before; now they
  come from the credit statement (ES 1534-1536), and the terms hash already binds the same values.
- Statement fields t4 and t5 and the part digest from the credit statement. The statement is now 537 bytes: the
  common fields, terms, payer genesis, device, position (little-endian) and amount.
- The carry's EK-key cells 36-37. They are zero everywhere (GR 243-244, EF 625) and no check reads them.
- The bundle-only and EK-only tests:
  - `the_acceptance_bundle_in_segments_states_its_fact`, `the_key_sync_node_takes_each_step_in_once`;
  - `the_split_check_is_cores_check`, `the_ek_sync_takes_each_step_in_once_from_its_predecessor`;
  - `a_credit_whose_keys_lie_is_refused`, `the_vector_credits_acceptance_part_holds`;
  - `a_certificate_under_a_stale_predecessor_is_refused`, `a_credit_naming_a_stale_predecessor_is_refused`.

  No test of a kept check was weakened (cold review, point 12).
- The `measure_credit` example.

**Kept:**
- The claim signature S1.
- The successor (state) signature S2 in its leaf.
- The authority evidence and its leaf.
- The payer's discharged carry as the only credit source.
- The step rule: balance arithmetic, folds, strict key order, the consumed leaf from absent.
- The exact-list discharge.
- The 38-cell economic slot and the child statement digests.
- The history leaf.
- `guests/bundle_seg.py` stays for its stream functions (BLAKE3 streams with their state explicit, `bs_feed_sig`,
  `bs_realign`), which `succ_seg.py` and the facts node's leaves use. Its decode is gone (below).

**Removed so that the narrowed construction is the only economic proof path (2026-12-13, after `95a65c702`).** None
of it was reachable from the narrowed carry, and none is used by the vault program (V1). The economic program's
bytecode was compiled before and after with only `econ_final.py` held back: its IV was the same, so every removal but
the open facts node's left the economic program byte for byte as it was.
- The acceptance bundle's decode: the decode section of `guests/bundle_seg.py`, the decode side of
  `bundle_seg_program.rs` (its plan, segment hints, state cells and digest, arms) and of `bundle_stream.rs` (the
  stream decode, `Ahead`, `State`, the trace functions). The stream reference (`bundle_stream::Stream`) and the
  stream functions stay.
- `vault_step::acceptance` (the Rust restatement of Core's bundle check and the request and step-write decodes) and
  `vault_step::ek` (the EK step, key book and key tree), with `credit_facts::AcceptanceFact`, `Signers`,
  `signatures_hold`, `TAG_ACCEPTANCE_FACT` and `econ_program::credit_vector_signers`.
- The token policy leaf (`guests/policy_seg.py`, `policy_seg_program.rs`, `policy_stream.rs`, `facts::policy`). No proof owed or
  required its fact; it is in git history at `442e4642e` should a multi-asset carry need it (R2).
- The open facts node (R3): `fx_open` in `fx_facts`, `EconomicFacts::given`, `GivenFacts`, and the `ofacts`
  measurement mode. A facts node now always states mark 4.
- `EconomicKind::Bundle` and `EconomicKind::OpenFacts`: marks 5 and 6 no longer parse.
- Tests of only those: `bundle_seg_decode`, `bundle_seg_segments`, `bundle_stream`, `zz_review_guest_walk` (and
  `tests/bundle_cases`), `acceptance`, `request_decode`, `step_writes_decode`, `policy_seg_segments`,
  `policy_stream`, `an_open_facts_node_is_no_facts_child_and_discharges_nothing`, and the "stated as a bundle's run"
  case of the successor segment test. `spx_message` now signs its 213-byte message with dsm-sphincs in place of
  reading SIG A out of the vector's bundle; `narrow_core_refuses_a_changed_bundle_signature_and_the_carry_reads_no_bundle`
  became `narrow_the_carry_reads_no_bundle_bytes` (the credit's inputs and owed values are the same with any bundle
  byte changed; Core's own refusal is Core's).

**Changed in layout (`95a65c702`).**
- A register's first credit owes [authority, credit successor, source]. These are now proven as:
  - the authority leaf;
  - the same facts node a later credit uses (successor evidence + the payer's discharged carry);
  - a fold node that states both lists in owed order and holds no evidence of its own.
- The discharge takes the fold.
- The facts and the exact-list discharge are the same. No guest or reference changed.
- The largest first-credit proof went from 21,692,416 to 16,711,680 words.

## 9. Tests and review

**Refusal tests on the narrowed carry.** Each test proves and checks proofs end to end in the aggregation node,
unless the table says otherwise.

| Test | Attack | Refused by |
|---|---|---|
| `the_narrowed_credit_proves_end_to_end_and_refuses_each_attack` (`crates/aggregation/src/tests.rs` 2823) | a discharge without the fold, with the authority fact missing (`95a65c702`) | `fx_discharge`, exact list (EF 1498-1500) |
| same | a credit of a debit to another device | `es_credit`: the terms name the register's own device (ES 1346-1347) |
| same | a credit of 11 where the payer debited 10 | `es_credit`: one amount for the terms and the delta |
| same | the merge told another amount | `ef_carry`: the credit statement does not open (EF 468-470) |
| same | A's debit credited again at B's position 2 | `es_credit`: the consumed leaf is not absent (ES 1436) |
| same | as source: A's carry still owing, A's step, or a facts proof | `fx_source_fact`: mark 3 owing nothing (EF 1473-1475) |
| same | the merge told other payer terms | `ef_carry`: the credit statement does not open |
| same | the facts of another discharged payer carry (A's K_1) | `fx_discharge`, exact list |
| same | a payer debit with a changed successor-signature byte | the successor leaf: S2 fails (SS 1275) |
| same | A's carry discharged without that leaf's fact | `fx_discharge`, exact list |
| same | a debit merge told policy byte 1 for a Transfer without the tail | `ef_carry`: the debit statement does not open (EF 555-557) |
| `a_credit_of_a_transfer_carrying_an_authority_policy_is_refused` (tests.rs 3020) | the merge of an `OnlineChecked` debit told policy byte 0 | `ef_carry`: the debit statement does not open |
| same | that payer carry as a credit's source | the F_src it gives differs from what any credit owes (ES 1349); `Owed::of_credit` refuses |
| `a_debit_proven_as_carrying_no_policy_is_never_discharged` (tests.rs 3163, `a08660575`) | a tailed Transfer proven with `es_pol = 0` and `ef_policy = 0` | the successor leaf states the tail-covering digest (SS `ss_opend`), so `fx_discharge` refuses; the still-owing carry is refused as a source (`fx_source_fact`) |
| `a_payer_carry_on_another_network_is_no_source` (tests.rs 3253, `a08660575`) | A's K_2 with its network cells changed, offered as source | child replay against the child's statement digest (`InvalidChild` or `ProvingFailed`); F_src differs by network |
| `narrow_core_refuses_a_changed_bundle_signature_and_the_carry_reads_no_bundle` (`crates/aggregation/tests/core_shapes.rs` 1416) | each of the five bundle signatures changed in turn | Core's bundle check refuses each one; the carry's owed list is the same three facts, with no bundle fact. This documents D1 |

The other targeted tests touched by the change also pass:
- `vault_step` `credit_merge.rs`: owed-value lies, and another device, asset or amount in the successor fact;
- `credit_repeated.rs`: Core's write set across repeated payments, and a source already consumed;
- `core_shapes` (18 tests).

Run status:
- The session notes record the suites touched by `4787a4446` and the three tests of `a08660575` as run and passing
  on the Mac.
- The fold refusal of `95a65c702` sits inside the first test above. The notes do not record a separate run of that
  test after `95a65c702`.
- The full suite was not run locally. GitHub runs it on merge.

**Cold review of `4787a4446`.** An independent, read-only review. Verdict: no break found in the committed code.
Each invariant and the no-policy refusal traces to a program check that is still present, and no dropped bundle or
EK value is trusted anywhere. Gaps it named:

- **T1.** The strongest policy forge had no end-to-end test. Closed by
  `a_debit_proven_as_carrying_no_policy_is_never_discharged`.
- **T2.** No test refused an open facts node (mark 6). Closed first by a test
  (`a08660575`), then by removing the open facts node and mark 6 altogether (section 8).
- **T3.** One `credit_merge.rs` lie, "another embedded parent", is refused only by mismatch with the honest public
  digest, not by a guest check. **Open**, and expected under R1: nothing ties the embedded parent.
- **T4.** No test of a source carry on another network. Closed by `a_payer_carry_on_another_network_is_no_source`.
  That test is refused at child replay. Core's vectors hold no carry proven on another network, so the in-circuit
  network comparison itself is not reached.

Residual notes. None of them is an attack:

- **R1. Values the carry no longer ties to anything:** the payee successor's embedded parent, the acceptance
  address, any relation between the payee's C and the payer's C, and one-time-key continuity. None enters I1-I5.
  This is D3.
- **R2. The asset is implicit.** The debit statement and the terms carry no `policy_commit` field. The asset is fixed
  because `es_debit` and `es_credit` both hard-code the native commit (`ES_COMMIT`). If a multi-asset debit is
  added, the terms need the asset as an explicit field, or I1 weakens.
- **R3 (closed 2026-12-13).** Marks 5 and 6 no longer parse, and no node can produce mark 6: the open facts node is
  gone from `fx_facts` (section 8).

## 10. Measured results

Galaxy A16 (RFGYB0PQ8XK, SM-A165M, 8 cores), vector signatures:
- narrowed run: binary sha `7937b536…`, log `a16_narrow_8xk.out`;
- first-credit split: binary sha `68fe9ec1…`, log `a16_split_8xk.out`.

"Before" is `fbd71d8b9`.

| | Before | After |
|---|---|---|
| Later incoming payment | 13 proofs, 34.4-34.7 s | 4 proofs, 12.5-12.9 s (12.48-12.94 s over both runs) |
| First incoming payment | 17 proofs, 47.7 s | 6 proofs, 17.3 s (17.29 s) |
| Largest single proof | facts node 21,692,416 words, 948 MB (first payment) | every proof at most 3.52 s, at most 726 MB process peak, at most 16,711,680 words |
| The carry a receiver gets (one node) | 296,373 B (later), 294,037 B (first) | about 282 KB either way (282,949 and 281,989 B in the split run) |
| Proof bytes made on the device per later payment | 3,622,933 B (3.62 MB) | 1,150,996 B (1.15 MB) |

The four proofs of a later payment:
- step 2.84-3.05 s;
- merge 2.84-2.93 s;
- facts 3.28-3.60 s, 718 MiB, 16,711,680 words;
- discharge 2.99-3.36 s.

The six proofs of a first payment add the authority leaf and the fold:
- facts 3.49-3.52 s, 16,711,680 words;
- fold 3.45 s, 13,043,936 words;
- discharge 3.14 s;
- peak 723 MB.

Whole chain: 42 proofs, longest 3.51 s, peak 726 MB. Before, it was 80 proofs in 212.6 s, peak 1,033 MB. Before the
split, the narrowed chain was 41 proofs in 122.0 s.

The receiver's check: 78 ms, 157 MiB.

Proof bytes for a first payment fell from 4,710,269 B to 1,379,717 B. That figure was taken with the 5-proof layout,
before `95a65c702`. The 6-proof layout's figure is not recorded.

Recursion keeps the carry at constant size, so removing proofs barely moves what is sent. It moves what is proven.

## 11. Worst-case margins

**These are unresolved blockers for production readiness.** The line is 2^24 = 16,777,216 committed words per proof
(`core_shapes` asserts every proof is under it). On Core's vectors the largest proof is 16,711,680 words, 65,536
under. At the deterministic bound of the inputs the carry accepts, three proofs go over, and long successor evidence,
which Core accepts, goes over either way. Isolating the proving engines (section 12) does not change any of this.

Measured on `feat/narrow-carry-no-bundle` at `95a65c702` (Mac), every SPHINCS+ signature at its bound of 16,830 chain
steps (17 layers of 990), with the measured pad-loop overhead removed; formula and measured agree for every padded
proof:

| Proof | Words at the bound | Against 2^24 |
|---|---|---|
| Credit facts (first and later credit) | 19,038,208 | **over by 2,260,992** |
| Release leaf (faucet path) | 20,756,480 | **over by 3,979,264** |
| Authority leaf | 15,759,360 | under |
| Merge (every kind) | 14,598,144 | under |
| Debit successor leaf | 10,893,312 | under |
| Faucet successor leaf | 9,017,344 | under |
| Discharge with a 19M-word facts child | 14,747,020 | under |

- **Thresholds.** The credit facts crosses 2^24 once the credit successor's signature walks more than 11,548 chain
  steps (BLAKE3 +2,684 rows over the vector); the release leaf once its two signatures together walk more than
  20,652. In both, BLAKE3's table moving up a piece size sets the overrun.
- **Long evidence.** Core accepts successor evidence up to the storage cap (1 MiB). The facts node reads evidence
  whole, so long evidence takes it over on any layout that keeps the source child in the node that reads evidence
  (estimates 23,429,120 words read whole, 20,561,920 with the segment planner). The planner is not wired into the
  facts path.
- **Not resolved here.** Proposals (a credit successor leaf with the source fact in a node without evidence, one
  release leaf per signature, the planner in the facts path) are written up in the measurement notes and none is
  built. Moving a signature check away from the proof holding its bytes is not among them.

**Since (`feat/reserve-lineage-carry`): the credit facts and the release leaf are under.** Each signature is still
verified in the proof that holds its bytes, and no check is removed.

- *Credit.* The credit successor's evidence is a leaf of its own (`csucc`, its signature verified there, as the debit
  successor leaf is); the facts node takes two children, that leaf's list and the payer's carry as the source, and
  reads no evidence. The program is unchanged by this.
- *Release.* A release is two proofs: its head (kind 9, `fx_release_head`, no child) verifies the entry's signature and
  runs every check, and the release leaf over it (`fx_release_tail`) verifies the release's signature. The release's
  address message is one BLAKE3 hash across the two, cut after the header's block (chunk 148, block 7): the head
  states the chaining values at the cut and the first 32 bytes of the release's signature (the bytes of it the header's
  block holds, which the head hashes); the leaf hashes the rest from those values and checks that the signature it
  verified begins with those bytes. No byte is hashed twice.

| Proof | Words at the vector | Words at the bound | Margin under 2^24 |
|---|---|---|---|
| Credit successor leaf (`csucc`) | 8,566,784 | 10,893,312 | 5,883,904 |
| Credit facts (two children) | 13,043,936 | 13,043,936 | 3,733,280 |
| Fold, first credit | 13,043,936 | 13,043,936 | 3,733,280 |
| Discharge, first and later credit | 13,043,084 | 13,043,084 | 3,734,132 |
| Release head (kind 9) | 11,761,664 | 15,251,456 | 1,525,760 |
| Release leaf | 12,271,616 | 14,598,144 | 2,179,072 |
| Reserve step, generation 1 and 2 | 7,891,584 / 13,068,928 | same | 4,885,632 / 3,708,288 |

  The head's MUL table is 2,005 rows under its next size at the vector. With the MUL bound (every message digit 15)
  and the step bound taken together, which no signature reaches at once, the head is 16,103,424, still under. Long
  successor evidence is unchanged by this.

## 12. Engine identity

The economic proving engine has its own version, `TAG = leanvm-e1` (`crates/verifier/src/layout.rs`, mirrored in
`formal/Statement/LeanVmVerifier.lean` and `formal/statement.tex`). Every Fiat-Shamir transcript starts at its
program's IV, `Keccak-256(TAG ‖ bytecode)`, so two engines with different tags share no transcript.

- **Why.** Commit `337d97038` changed the shared BLAKE3 circuit while still naming itself `leanvm-b3`. The bytecode
  did not change, so the IV did not either, and a proof of the changed circuit carried the vault engine's identity
  while neither engine accepted the other's proofs (measured: from `337d97038` on, beta's vault proof is refused by
  this build and this build's by beta's). `99628f0ee` then named the build `leanvm-b4`. The economic engine now has a
  name of its own instead of a vault-engine version number.
- **Beta's vault engine stays `leanvm-b3`.** Beta's vault proofs are made and checked by it, its first program at IV
  `a67e878f059545b98f6bd92cd2bac93c1eae09bf56ff863cba67477aaad659ab` (main). Nothing here changes it.
- **Pins.** Under `leanvm-e1`, the vault program built here (V1) has IV
  `7f489e0e997e500b879cb88c0ceebf2ca13c7951c1f3a2aa1ac798b4f21b38d6` and the economic program (V2)
  `7e32d65fc2928b2240ecc0c9cc2c7ccc7150652790604adfaf51a7ecd4b71536` (`the_first_program_is_the_one_earlier_proofs_were_made_with`,
  `the_economic_program_is_pinned`). V2 was `3399ce81cdc184e4cc2c897d86e0a3b869a39bd0116b19214caa0edee033102c` before
  the faucet reserve-lineage carry changed the second program, and `37f44486f60753ee30483e45137716c2cfab08cd184147a5be63eab6a9055936`
  before the release leaf read every varint width of a release's generation and position (one to ten bytes), and
  `0c40189236d38cd68d055129662db1004905edad8c2cd2d34993e28866f7eb05` before a release was read in two proofs, its head
  (kind 9, the entry's signature) and its leaf over it (the release's signature), each signature verified where its
  bytes are, so that each stays under 2^24 committed words at Core's signature bound; no proof made under an earlier
  IV verifies under this one. `the_economic_engine_is_its_own_version` holds that neither equals the vault
  engine's IV or this build's earlier one (`leanvm-b4`, `7a92f6c0…`), and the verifier's
  `the_engine_has_its_own_version_and_iv` that the IV of one bytecode under `leanvm-e1` differs from its IV under
  `leanvm-b3` and `leanvm-b4`. The test that a proof of each engine is refused by the other, both built side by side,
  is the integration branch's.
- **Lean.** `versionTag` is `"leanvm-e1"`; the guards of `tests/LeanVMTests/Protocol/Verifier/Helpers.lean` and
  `Compiled.lean` that depend on the tag (the tag's bytes, the sample IV and seed, the sponge after the first two
  steps) are re-pinned to the Lean definitions' own values.
- **The 2^24 overruns are not touched by this** (section 11).

## 13. For the auditor to review

1. **The facts.** That F1-F9 (CM, each with its Core lines) are Core's. In particular check:
   - `claim_binds`;
   - F5 with the absent-leaf debit;
   - F8's operation-id naming;
   - F9 across every write path, SoFi's resolved positions included.
2. **F10.** That the bundle's result reaches no economic check. One caller (PV 1153), only `ek_steps` read
   (PV 1177).
3. **The mapping from facts to the carry.** Section 4 maps each fact to the carry check that enforces it. That
   mapping was read from code, not machine-checked.
4. **The no-policy replacement** (section 6). In particular, that the successor leaf's cleared digest covers the
   tail in every decode path (SS 1025-1065).
5. **The divergence list** (section 7). Whether D1-D4 is complete, and whether accepting them is acceptable for the
   system's purposes beyond I1-I5. That covers what a third party loses: the payer's direct AK signature over the
   Transfer, the jointly signed receipt, and the one-time-key records.
6. **R2.** The asset is implicit; any multi-asset extension must add it to the terms.
7. **R3.** Marks 5 and 6 are retired (section 8); confirm nothing else states or reads them.
8. **T3.** The embedded parent is untied by design. Confirm nothing outside the bundle needs it.
9. **Worst-case margins** (section 11): three proofs over 2^24 at the bound, and long evidence; unresolved.
10. **The Lean model's abstractions** (section 4, end), and the global conservation across all value sources, which
    is argued by reading and not proved.
