import EconomicSafety.Model

/-!
# Core's facts F1-F9: what the narrow predicate guarantees

`CoreModel U narrow` says what every step that passes `narrow` (with the dependencies it
resolved) satisfies: the paper's facts F1-F9 (section 2), each a field with its paper number and
the Rust lines the paper cites, and Core's own assumptions (collision resistance, one Final claim
per cell) stated as injectivity and uniqueness fields. These fields are the model's trusted
assumptions: an auditor checks each against Core. Nothing here is an `axiom`.

Citations: `C:` is `dsm_client/deterministic_state_machine/dsm/src`, `PV` `C:economic/provenance.rs`,
`PA` `C:economic/peer_acceptance.rs`, `LN` `C:economic/lineage.rs`, `PL`
`C:economic/peer_lineage.rs`, `SE` `C:economic/successor_evidence.rs`, `WS`
`C:economic/write_set.rs`, `WT` `C:economic/witness.rs`; line numbers at commit b2f98ca9d, as in
the paper.

F10 (what Bundle yields: nothing that F1-F9 read, PV:1153, PV:1177) is not a field: it is the
fact that the bundle predicate is not a parameter of this structure. `Core` is `narrow ∧ bundle`
for an arbitrary `bundle` (`Invariants.lean`).

Three fields are not in the paper's list (marked **not in the paper**): `F1` routes the cell from
the previous root as well as `(r, q)`, with `rho0` the activation root (`F2`'s first case);
`claim_binds`; `F3_keys`. See the module docstring of `Invariants.lean`.
-/

namespace EconomicSafety

/-- The model of Core's step check, over a narrow predicate `narrow`. -/
structure CoreModel (U : Sorts) (narrow : Step U → Deps U → Prop) where
  /-- The root of a state (a sparse Merkle root). -/
  commit : State U → U.Root
  /-- The activation root `rho_0` (`empty_economic_root()`, LN:623). **Not in the paper** as a
  named constant: the paper's `rho_0`. -/
  rho0 : U.Root
  /-- The storage cell routed for position `q` of register `r` from the previous root. -/
  cell : Reg U → Nat → U.Root → U.Cell
  /-- A claim is Final at a cell. -/
  Final : U.Cell → U.Claim → Prop
  /-- Authority evidence proves a key for a register (PL:1223-1256). -/
  ProvenKey : Reg U → U.AuthEv → U.PubKey → Prop
  /-- A SPHINCS+ signature verifies under a key over `(g, d, C_dsm+, operation digest)`
  (SE:215-228). -/
  SigOk : U.PubKey → U.Gen → U.Dev → U.Succ → U.Digest → U.Sig → Prop
  /-- The operation digest of an operation. -/
  opDigest : Op U → U.Digest
  /-- `H(G, D, p, i)`, the peer-debit source id (PV:1178-1185). -/
  srcHash : U.Gen → U.Dev → Nat → Nat → U.SrcId
  /-- The source id the checker funds for a credit source. -/
  sourceId : Source U → U.SrcId
  /-- The key of the consumed-source leaf for a source id. -/
  ckey : U.SrcId → U.Key
  /-- Collision resistance of the hash behind roots: a root binds its state (the paper's
  "Assumptions", section 2). -/
  commit_injective : ∀ σ σ' : State U, commit σ = commit σ' → σ = σ'
  /-- A cell holds at most one Final claim (F1: "Assumption as in Core"). -/
  final_unique : ∀ c x y, Final c x → Final c y → x = y
  /-- **Not in the paper.** The claim of a step that passes the check binds the step's witness
  and operation (the check authenticates the claim's manifest by content address, PL after
  `final_claim`, and the hash is collision resistant). Stated of checked steps only: over all
  steps it would be false, a step's claim being a field of its own. The paper's I2 proof ("two distinct accepted steps at (r, q)
  would need two Final claims there") uses it silently; its assumption list names the hashes
  behind addresses, roots and source ids only. -/
  claim_binds : ∀ s δ s' δ', narrow s δ → narrow s' δ' → s.claim = s'.claim →
    s.w = s'.w ∧ s.op = s'.op
  /-- **F1 Finality.** A step is accepted only if its claim is Final at the storage cell routed
  for it (PL:1135-1171 `final_claim`). **Differs from the paper:** the paper says "the storage
  cell routed for (r, q)"; Core routes it from `(G, D, position, previous root, set, storage set)`
  (PL:1142-1149, `RootCell::new(.., &previous.economic_root(), ..)`), so the cell is a function of
  `(r, q, pre-root)`. -/
  F1_final : ∀ s δ, narrow s δ → Final (cell s.reg s.pos s.w.preRoot) s.claim
  /-- **F2 Chain.** The witness's pre-root equals the previous accepted state's root and the
  position is the previous plus one (LN:1074-1080): either the step is the first, at position 1
  on the activation root `rho0` (LN:623, `empty_economic_root`), or its resolved parent is the step
  at the position before, of the same register, whose post-root is this pre-root. -/
  F2_chain : ∀ s δ, narrow s δ →
    (s.pos = 1 ∧ s.w.preRoot = rho0) ∨
    (∃ d, δ.parent = some d ∧ d.reg = s.reg ∧ d.pos + 1 = s.pos ∧ d.w.postRoot = s.w.preRoot)
  /-- **F3 Step rule.** The post-root is the pre-root with the witness's mutations applied, each
  mutation's pre-state opened against the pre-root (WS:1279 onward). The write-set conjunct of F3
  is used here only through F9. -/
  F3_step : ∀ s δ, narrow s δ → ∃ σ, commit σ = s.w.preRoot ∧
    (∀ m ∈ s.w.muts, σ m.key = m.pre) ∧ commit (applyMuts σ s.w.muts) = s.w.postRoot
  /-- **Not in the paper.** The mutations' keys are distinct: `verify_mutation_sequence` refuses
  keys not strictly ascending (WT:301-319, `KeysNotStrictlyAscending`). Without it a step could
  write the consumed-source leaf from absent and then overwrite it in the same step, and the
  leaf would not be present in the step's post-state (I4's induction base). It also makes
  "opened against the pre-root" agree with Core's sequential openings against the running root. -/
  F3_keys : ∀ s δ, narrow s δ → (s.w.muts.map Mutation.key).Nodup
  /-- **F4 Debit authorization.** The successor evidence's signature verifies under `AK_r` over
  `(g, d, C_dsm+, operation digest)` (SE:215-228), `AK_r` is the key proven from authority
  evidence (PL:1223-1256), and the witness binds the same operation digest (LN:1096-1100). -/
  F4_auth : ∀ s δ, narrow s δ → ProvenKey s.reg s.authEv s.ak ∧
    SigOk s.ak s.reg.1 s.reg.2 s.succ s.w.opDigest s.succSig ∧ s.w.opDigest = opDigest s.op
  /-- **F5 Eligible debit.** For a peer-debit source, the payer's step at `(G, D, p)` is resolved
  and must be accepted (PV:1106-1111, by the checker's own predicate: `Accepted`'s payer clause)
  and `prevalidate_sender_debit` holds (PV:908-987): mutation `i` is a debit of asset `t` by `x`
  (PV:942-952, `debit_delta` PV:1009-1027), and the payer's operation is an online `Transfer`
  whose recipient genesis and device are the consumer's (PV:956-979) and whose asset and amount
  are `t` and `x` (PV:980-982). (Single-root and "post-root is the accepted root" are not
  modelled: a step has one root pair.) -/
  F5_eligible : ∀ s δ j c desc, narrow s δ → s.w.sources[j]? = some c →
    c.kind = .peerDebit desc →
    ∃ d m t x, δ.payer j = some d ∧ d.reg = (desc.G, desc.D) ∧ d.pos = desc.p ∧
      d.w.muts[desc.i]? = some m ∧ Debits m t x ∧ d.op = .transfer true s.reg t x
  /-- **F6 Funding.** The credit's mutation is a credit of the debit's asset and amount
  (PV:1290-1303). -/
  F6_funding : ∀ s δ j c desc d m t x, narrow s δ → s.w.sources[j]? = some c →
    c.kind = .peerDebit desc → δ.payer j = some d → d.w.muts[desc.i]? = some m → Debits m t x →
    ∃ mc, s.w.muts[c.credit]? = some mc ∧ Credits mc t x
  /-- **F7 Source id.** The funded source id is `H(G, D, p, i)` (PV:1178-1185,
  `validated_peer_debit_source_id`); it does not depend on `a`. -/
  F7_source_id : ∀ s δ c desc, narrow s δ → c ∈ s.w.sources → c.kind = .peerDebit desc →
    sourceId c = srcHash desc.G desc.D desc.p desc.i
  /-- **F8 Single consumption.** The source ids of one step are distinct (PV:1362-1366), and for
  each peer-debit source the step writes a consumed-source leaf with that id from absent, naming
  its consumer (PV:1368-1393; Core names `economic_operation_id`, PV:1387, LN:1124-1134, which the
  invariants do not read, so the field leaves the consumer free). -/
  F8_consume : ∀ s δ, narrow s δ → (s.w.sources.map sourceId).Nodup ∧
    ∀ c ∈ s.w.sources, ∀ desc, c.kind = .peerDebit desc →
      ∃ m ∈ s.w.muts, m.key = ckey (sourceId c) ∧ m.pre = none ∧
        ∃ o, m.post = some (.consumed (sourceId c) o)
  /-- **F9 Write-once.** No mutation of an accepted step has a consumed-source leaf as its
  pre-state (WS:1387; the boundary write sets accept only balance pre-states of their asset,
  WS:1869-1877). The paper states it of every write set; here it is stated of the accepted
  step's mutations, which form its operation's write set (F3). -/
  F9_write_once : ∀ s δ, narrow s δ → ∀ m ∈ s.w.muts, ∀ sid o,
    m.pre ≠ some (.consumed sid o)

end EconomicSafety
