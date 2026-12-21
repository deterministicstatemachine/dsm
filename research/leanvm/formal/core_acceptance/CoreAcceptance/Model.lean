/-!
# Core as implemented: economic validity and every check on a receiver's path

Pinned source: `dsm_client/deterministic_state_machine/dsm/src` (Core) and `dsm_sdk/src` (SDK) at
6d3f76175 (= a12cc7a78 for these files), plus the `parent_claim_ref` amendment (CLAUDE.md §3).
Every definition names its source. The source table is `SOURCES.md` beside this file.

## Cryptographic idealization (the model's only assumptions about primitives)
* **Hashes are injective.** A digest is represented by its preimage: a device id is the pair
  `(AK, AttA)` (`derive_devid`, `core/identity/genesis_v2.rs:146`), a genesis id is the genesis
  parameters (`genesis_v3_commitment`, `ccb/genesis.rs:120`), an economic root is the tree's
  contents (SMT, `economic/tree.rs`), `claim_ref` / `parent_claim_ref` is the envelope itself
  (`claim_envelope.rs:264`), `C_dsm+` is the tuple it hashes (`types/device_state.rs:461`).
* **Signatures are unforgeable.** A signed object records the key that signed it; verification
  under `k` is `signer = k` (SPHINCS+ via `sphincs_verify`). Only `k`'s holder makes such an object.
* **Proofs are sound.** A carry that `verified_carry` accepts (`payer_carry.rs:317`, its
  `proof.verify_economic` l.348, under the pinned engine and program, `engine_pinned` l.226) holds
  its node's relation with every child verified: `Proved`, `Transition.lean`, which models the one
  proof per transition at 12e6adb06.
These are stronger than the real primitives: every attack the model admits needs no break of any.
-/

namespace CoreAcceptance

abbrev Key := Nat
abbrev Asset := Nat

/-- `DevID = H(AK ‖ AttA)` (A10), ideal. -/
structure DevId where
  ak : Key
  attA : Nat
  deriving DecidableEq, Repr

/-- Genesis v3 parameters; the genesis id `G` is their ideal hash (P0). -/
structure Genesis where
  grk : Key
  network : Nat
  deriving DecidableEq, Repr

/-- The pinned beta network (`register.rs:498`, `"dsm-testnet"`) and its pinned storage set
(`BETA_ROOT_REGISTER_MEMBERS`, `register.rs:424-465`). -/
def betaNetwork : Nat := 1
def pinnedSet : Nat := 1

/-! ## Economic state and Core's step predicate -/

/-- A funding source (`economic/credit.rs`, `provenance.rs`). Its id is derived, never supplied. -/
inductive Source where
  /-- `ValidatedPeerDebit` (0x0025): the payer's debit at `(G, DevID, position, index)`
  (`validated_peer_debit_source_id`, `provenance.rs:885`). -/
  | peerDebit (payerG : Genesis) (payer : DevId) (position index : Nat)
  /-- `GenesisRelease` (0x005F): a token's supply at creation (`provenance.rs:783`). -/
  | genesisRelease (creatorG : Genesis) (creator : DevId) (position : Nat) (asset : Asset)
  /-- `NativeReserveRelease` (0x005D): a reserve generation (`release_source_id`). -/
  | reserveRelease (generation : Nat)
  /-- `OfflineBoundaryDebit` (0x0075): the device's own offline unload. -/
  | offlineBoundary (boundaryId : Nat)
  /-- A vault's side of a realized trade of device `(G, D)` at `position`: what the vault releases
  to the trader, which Core establishes when the position is current from the vault's state, the
  verdicts selecting the outcome, the route and the setup (`sofi/resolve.rs`, `sofi/validation.rs`,
  `sofi/lineage.rs` `derive_resolved`). -/
  | vaultTrade (vault : Nat) (traderG : Genesis) (trader : DevId) (position : Nat)
  deriving DecidableEq, Repr

/-- The authenticated economic tree, ideal (`economic/state.rs` leaf classes): balances (an absent
leaf is 0, `state.rs:65`), consumed-source leaves (write-once), relationship leaves (setups),
vault and token creation records. Its root is itself. -/
structure State where
  bal : Asset → Nat
  consumed : Source → Bool
  rel : Nat → Bool
  created : Nat → Bool

/-- `empty_economic_root` (`tree.rs:98`). -/
def State.empty : State := ⟨fun _ => 0, fun _ => false, fun _ => false, fun _ => false⟩

/-- An operation's economic content, as `semantic_write_set` classifies it (`write_set.rs:414`).
Operations with no economic write set (`classifier.rs:56-129`) never reach a value step. -/
inductive Op where
  /-- An online `Transfer` out (`authority_policy: None`), `DebitOnly`; `transferable` is the parsed
  token policy's flag (`moved_token_policy`, `write_set.rs:719`). -/
  | transferOut (asset amount : Nat) (to : DevId) (toG : Genesis) (transferable : Bool)
  /-- The receiving side of a `Transfer`: `Credit{PeerDebit}`. -/
  | transferIn (asset amount : Nat) (src : Source)
  | burn (asset amount : Nat) (burnable : Bool)
  /-- `CreateToken`: protocol fee debit plus the supply's `GenesisRelease` credit. -/
  | createToken (feeAsset fee asset supply : Nat)
  /-- `FaucetClaim`: `Credit{NativeReserveRelease}`. -/
  | faucet (asset amount : Nat) (src : Source)
  | sofiSetup (vault : Nat)
  | vaultCreate (vault assetA amtA assetB amtB : Nat)
  | escrowCreate (vault asset stake : Nat)
  /-- An offline unload: `Credit{OfflineBoundaryDebit}` plus its consumption. -/
  | unload (asset amount : Nat) (src : Source)
  /-- A resolved SoFi position Core derived `VOID` (`sofi/lineage.rs` `derive_resolved`): the
  predecessor's root, no mutation installed. -/
  | sofiVoid
  /-- A resolved SoFi position Core derived `REALIZED` for a swap through `route` (one leg or more,
  `trader_movements`, `sofi/validation.rs:1287`): the trader's side `T°` (its debit of `amountIn` of
  `assetIn`, its credit of `amountOut` of `assetOut`, its relationship with each leg's vault
  advanced), the route's last vault's side its funding source. -/
  | sofiSwap (route : List Nat) (assetIn amountIn assetOut amountOut : Nat)
  /-- `REALIZED` for the owner's close of `vault` (`sofi/validation.rs:1294`): both reserves credited
  to the owner, the vault's side their source. -/
  | sofiClose (vault assetA amountA assetB amountB : Nat)
  /-- `REALIZED` for an escrow vault's release (SoFi Amendment S21, `sofi/validation.rs:1309`): the
  whole amount of its one token credited to the branch's recipient, the vault's side its source. -/
  | sofiRelease (vault asset amount : Nat)

def setBal (b : Asset → Nat) (a : Asset) (v : Nat) : Asset → Nat :=
  fun x => if x = a then v else b x
def setTrue {α} [DecidableEq α] (f : α → Bool) (a : α) : α → Bool :=
  fun x => if x = a then true else f x

/-- The fee `CreateToken` must pay (`TOKEN_CREATION_FEE_ERA`, `write_set.rs:489`). -/
def creationFee : Nat := 10

/-- The environment of authenticated sources: `funds s a v` means Core's provenance resolver
authenticates source `s` as funding `v` of asset `a` (`verify_credit_source`, `provenance.rs:1083`,
with each arm's checks: 5.1 genesis release, 5.2 offline boundary, 5.3 validated peer debit, 5.4
reserve release). -/
structure Env where
  funds : Source → Asset → Nat → Prop

/-- Core's predicate for one step of device `(G, D)` at `position`, from `pre` to `post`
(`advance_validated`, `lineage.rs:1054-1310`, and what it calls). Each arm is the exact write set:
no missing and no extra mutation (`write_set.rs:1279-1700`), the exact root (`verify_mutation_
sequence`, `witness.rs:301`), insufficient balance and underflow refused (`checked_sub`), a credit
only from an authenticated, unconsumed source whose consumption is recorded (`provenance.rs:1395`,
`1413-1437`). -/
def CoreStep (env : Env) (G : Genesis) (D : DevId) (position : Nat) :
    State → Op → State → Prop
  | pre, .transferOut a v _ _ tr, post =>
      tr = true ∧ 0 < v ∧ v ≤ pre.bal a ∧
      post = { pre with bal := setBal pre.bal a (pre.bal a - v) }
  | pre, .transferIn a v s, post =>
      0 < v ∧ env.funds s a v ∧ pre.consumed s = false ∧
      post = { pre with bal := setBal pre.bal a (pre.bal a + v), consumed := setTrue pre.consumed s }
  | pre, .burn a v bn, post =>
      bn = true ∧ 0 < v ∧ v ≤ pre.bal a ∧
      post = { pre with bal := setBal pre.bal a (pre.bal a - v) }
  | pre, .createToken fa f a sup, post =>
      fa ≠ a ∧ f = creationFee ∧ 0 < sup ∧ f ≤ pre.bal fa ∧ pre.created a = false ∧
      env.funds (.genesisRelease G D position a) a sup ∧
      post = { pre with bal := setBal (setBal pre.bal fa (pre.bal fa - f)) a (pre.bal a + sup),
                        created := setTrue pre.created a }
  | pre, .faucet a v s, post =>
      env.funds s a v ∧ (∃ g, s = .reserveRelease g) ∧
      post = { pre with bal := setBal pre.bal a (pre.bal a + v) }
  | pre, .sofiSetup vlt, post =>
      pre.rel vlt = false ∧ post = { pre with rel := setTrue pre.rel vlt }
  | pre, .vaultCreate vlt aa va ab vb, post =>
      aa < ab ∧ 0 < va ∧ 0 < vb ∧ va ≤ pre.bal aa ∧ vb ≤ pre.bal ab ∧ pre.created vlt = false ∧
      post = { pre with bal := setBal (setBal pre.bal aa (pre.bal aa - va)) ab (pre.bal ab - vb),
                        created := setTrue pre.created vlt }
  | pre, .escrowCreate vlt a st, post =>
      0 < st ∧ st ≤ pre.bal a ∧ pre.created vlt = false ∧
      post = { pre with bal := setBal pre.bal a (pre.bal a - st), created := setTrue pre.created vlt }
  | pre, .unload a v s, post =>
      0 < v ∧ env.funds s a v ∧ (∃ b, s = .offlineBoundary b) ∧ pre.consumed s = false ∧
      post = { pre with bal := setBal pre.bal a (pre.bal a + v), consumed := setTrue pre.consumed s }
  | pre, .sofiVoid, post => post = pre
  | pre, .sofiSwap route ai vi ao vo, post =>
      ai ≠ ao ∧ 0 < vi ∧ vi ≤ pre.bal ai ∧ (route ≠ [] ∧ ∀ v ∈ route, pre.rel v = true) ∧
      env.funds (.vaultTrade (route.getLastD 0) G D position) ao vo ∧
      post = { pre with bal := setBal (setBal pre.bal ai (pre.bal ai - vi)) ao (pre.bal ao + vo) }
  | pre, .sofiClose vlt aa va ab vb, post =>
      aa ≠ ab ∧ pre.rel vlt = true ∧ env.funds (.vaultTrade vlt G D position) aa va ∧
      env.funds (.vaultTrade vlt G D position) ab vb ∧
      post = { pre with bal := setBal (setBal pre.bal aa (pre.bal aa + va)) ab (pre.bal ab + vb) }
  | pre, .sofiRelease vlt a v, post =>
      pre.rel vlt = true ∧ env.funds (.vaultTrade vlt G D position) a v ∧
      post = { pre with bal := setBal pre.bal a (pre.bal a + v) }

/-- `ValidatedEconomicRoot` (`lineage.rs:97`): `activate` (`lineage.rs:759`) and `advance_validated`
from a validated predecessor. The other constructors are a device's own store
(`rehydrate_from_admitted_store`, `lineage.rs:117`, "NOT for peers"), SoFi resolution
(`from_resolved_sofi_position`), and `from_verifier_memo` (`lineage.rs:174`), which is how a
receiver takes a predecessor root it did not validate; that is the subject of this model, so it
is not a constructor of `Valid`. `Valid env G D p s` is CLAUDE.md §2's cumulative result. -/
inductive Valid (env : Env) (G : Genesis) (D : DevId) : Nat → State → Prop where
  | activate : Valid env G D 0 State.empty
  | advance {p pre op post} :
      Valid env G D p pre → CoreStep env G D (p + 1) pre op post → Valid env G D (p + 1) post

/-! ## Signed and fetched objects -/

/-- P1-P2 material: a delegation signed by the GRK naming the delegated key, and a device-tree
transition signed by that key naming the tree root (`authority_resolver.rs:202-283`, `320-423`). -/
structure Delegation where
  delegatedKey : Key
  grkSigner : Key
  deriving DecidableEq, Repr

structure TreeTransition where
  treeRoot : List DevId
  delegateSigner : Key
  deriving DecidableEq, Repr

/-- `AuthorityEvidence` (`authority_evidence.rs:93`). -/
structure AuthorityEvidence where
  genesisParams : Genesis
  delegation : Delegation
  transition : TreeTransition
  ak : Key
  attA : Nat
  deriving DecidableEq, Repr

/-- `resolve_owner_authority_at_position` P0-P5 and `verify_authority_evidence`'s device check
(`authority_resolver.rs:456-505`, `authority_evidence.rs:144`): P0 the parameters are `G`; P1 the
delegation is signed by `G`'s GRK; P2 the transition is signed by the delegated key; P5 `d_o =
H(AK ‖ AttA)`; P4 `d_o` is in the transition's tree root; `d_o` is the expected device. Yields
`proven_ak` and the network. -/
def AuthorityValid (G : Genesis) (D : DevId) (ev : AuthorityEvidence) : Prop :=
  ev.genesisParams = G ∧
  ev.delegation.grkSigner = G.grk ∧
  ev.transition.delegateSigner = ev.delegation.delegatedKey ∧
  D ∈ ev.transition.treeRoot ∧
  (⟨ev.ak, ev.attA⟩ : DevId) = D

/-- `EconomicRootClaimBody` fields 1-9 (`claim.rs:171`) and field 10, `parent_claim_ref` (amendment),
with the envelope's signer. `parent` is `none` at position 1 (32 zero bytes). -/
inductive Claim where
  | mk (G : Genesis) (D : DevId) (position : Nat) (postRoot : State) (manifest : Nat)
      (storageSet : Nat) (pk : Key) (attA : Nat) (parent : Option Claim) (signer : Key)

namespace Claim
def G : Claim → Genesis | mk g _ _ _ _ _ _ _ _ _ => g
def D : Claim → DevId | mk _ d _ _ _ _ _ _ _ _ => d
def position : Claim → Nat | mk _ _ p _ _ _ _ _ _ _ => p
def postRoot : Claim → State | mk _ _ _ r _ _ _ _ _ _ => r
def manifest : Claim → Nat | mk _ _ _ _ m _ _ _ _ _ => m
def storageSet : Claim → Nat | mk _ _ _ _ _ s _ _ _ _ => s
def pk : Claim → Key | mk _ _ _ _ _ _ k _ _ _ => k
def attA : Claim → Nat | mk _ _ _ _ _ _ _ a _ _ => a
def parent : Claim → Option Claim | mk _ _ _ _ _ _ _ _ r _ => r
def signer : Claim → Key | mk _ _ _ _ _ _ _ _ _ s => s
end Claim

/-- `decode_and_verify_economic_root_claim` (`claim_envelope.rs:203-253`): `derive_devid(pk, AttA)
= trader_devid` (l.237) and the signature verifies under `pk` (l.245). -/
def ClaimVerifies (c : Claim) : Prop := (⟨c.pk, c.attA⟩ : DevId) = c.D ∧ c.signer = c.pk

/-- The root cell `K_root(G, D, q)` routed by `s(q) = H(G ‖ D ‖ q ‖ parent_root)` (`register.rs:68`,
`216`). -/
structure Cell where
  G : Genesis
  D : DevId
  position : Nat
  parentRoot : State

/-- `root_claim_naming` (`register.rs:87-99`): what a member checks before keeping a value at a
root cell (`admit_cell_write`, `owned_cell.rs:451-456`). Nothing economic. -/
def Recognizes (cell : Cell) (c : Claim) : Prop :=
  c.G = cell.G ∧ c.D = cell.D ∧ c.position = cell.position ∧ ClaimVerifies c

/-- Storage: each cell's five seats' arrival logs, in route order (`route_chain.rs`). Members keep
only what they recognize; seat reads are unsigned (`storage_cell.rs:85-174`). -/
abbrev Storage := Cell → Fin 5 → List Claim

/-- The storage members keep: every kept value was recognized by `admit_cell_write`. -/
def MembersAdmit (st : Storage) : Prop := ∀ cell i c, c ∈ st cell i → Recognizes cell c

/-- `evaluate` → `Held{state: Final}` (`route_chain.rs:1187-1289`, `ROUTE_LEN = 5`, `FINAL_LINKS =
3`): the leader's first recognized value is `c` (leader-first, the only per-cell conflict rule)
and two further seats link it. -/
def Final (st : Storage) (cell : Cell) (c : Claim) : Prop :=
  Recognizes cell c ∧ (st cell 0).head? = some c ∧ c ∈ st cell 1 ∧ c ∈ st cell 2

/-- `DsmSuccessorEvidenceV1` (`successor_evidence.rs:175-230`): `C_dsm+` is the ideal hash of
`(rel_key, embedded_parent, counterparty, op, entropy)`; `sigma_dsm` by `signer`. -/
structure Successor where
  relKey : Nat
  embeddedParent : Nat
  counterparty : DevId
  op : Op
  entropy : Nat
  signer : Key

/-- `C_dsm+`, ideal (`relationship_chain_tip_v2`). -/
def Successor.tip (s : Successor) : Nat × Nat × DevId × Nat := (s.relKey, s.embeddedParent, s.counterparty, s.entropy)

/-- The transition witness (`witness.rs`), its manifest (`claim.rs:99-149`): `pre`, `post` and the
operation; the manifest names the witness, the authority evidence and the successor evidence by
content address (ideal: the objects themselves). -/
structure Manifest where
  pre : State
  post : State
  successor : Successor
  authority : AuthorityEvidence

/-! ## The receiver's path for a payer it has never seen -/

/-- What the payee holds of the payer before any economic step (`recipient_dispatch.rs:235`,
`storage_routes.rs:1499-1569`): the contact's AK and genesis, an established relationship, and
the pinned A-head (the initial tip from device ids on a first transfer). No economic state. -/
structure Contact where
  ak : Key
  G : Genesis
  D : DevId
  relKey : Nat
  pinnedHead : Nat

/-- The wire half (`OnlineTransferRequest`) and the A-side receipt (`StitchedReceiptV2`). -/
structure Wire where
  op : Op
  sigASigner : Key
  receiptDevA : DevId
  receiptDevB : DevId
  receiptParentTip : Nat
  receiptChildTip : Nat × Nat × DevId × Nat
  ekCertASigner : Key

/-- Every native check on the payee's path at step `q` of payer `(G, D)` to payee `B`, in order,
for the design under review (CLAUDE.md §7: no kept state, no history, no earlier proof).
`rootPrev` is the predecessor root the step proof's statement names; `parentClaim` is the claim
`parent_claim_ref` names, given to the receiver with its own finality (more than the design
gives it). Source: the trace in `SOURCES.md`, phases A-E. -/
def NativeChecks (env : Env) (st : Storage) (ct : Contact) (B : DevId) (BG : Genesis) (w : Wire)
    (c : Claim) (m : Manifest) (rootPrev : State) (parentClaim : Option Claim) : Prop :=
  -- Phase A/B, transport (`recipient_dispatch.rs`, `storage_routes.rs`)
  w.sigASigner = ct.ak ∧                                   -- SIG A under the contact AK, l.287
  (∃ a v tr, w.op = .transferOut a v B BG tr) ∧            -- addressed here, l.316
  w.receiptDevA = ct.D ∧ w.receiptDevB = B ∧                -- l.298, l.445
  w.receiptParentTip = ct.pinnedHead ∧                      -- pinned head, l.1544-1569
  w.ekCertASigner = ct.ak ∧                                 -- first-transfer EK cert from AK, l.528
  -- Core `authenticate` (`peer_lineage.rs:1364-1423`)
  AuthorityValid ct.G ct.D m.authority ∧                    -- P0-P6, l.1388
  ct.G.network = betaNetwork ∧                              -- network from genesis, l.1403
  c.storageSet = pinnedSet ∧                                -- signed set is pinned, l.1405
  c.pk = m.authority.ak ∧                                   -- P6 claim key = proven AK, l.1413
  -- the claim and its finality at q (`final_claim`, l.1295; `carried_step` l.2177)
  c.G = ct.G ∧ c.D = ct.D ∧
  Final st ⟨ct.G, ct.D, c.position, rootPrev⟩ c ∧
  -- successor evidence (`successor_evidence.rs:175-230`)
  m.successor.signer = m.authority.ak ∧                     -- sigma_dsm under proven AK
  m.successor.op = w.op ∧                                   -- l.2394, operation bytes
  w.receiptChildTip = m.successor.tip ∧                     -- receipt child tip = C_dsm+, l.2399
  m.successor.counterparty = B ∧
  -- `advance_validated` structural binds (`lineage.rs:1071-1191`)
  m.pre = rootPrev ∧                                        -- l.1074 pre-root is the predecessor
  m.post = c.postRoot ∧                                     -- l.1086
  -- the step itself, run natively by `full_step` → `advance_validated` (l.2231): operation digest,
  -- successor evidence address, op id, exact write set (`verify_operation_write_set`), manifest
  -- address and provenance index, mutation sequence from `rootPrev` to the claimed root
  -- (`verify_mutation_sequence`), register set, provenance (`verify_transition_provenance`)
  CoreStep env ct.G ct.D c.position rootPrev w.op c.postRoot ∧
  -- the carry's binds (`bind_to_debit`, `payer_carry.rs:558`) and `parent_claim_ref`
  c.parent = parentClaim ∧
  (∀ pc, parentClaim = some pc →
      ClaimVerifies pc ∧ pc.pk = m.authority.ak ∧ pc.G = ct.G ∧ pc.D = ct.D ∧
      pc.position + 1 = c.position ∧ pc.postRoot = rootPrev ∧ pc.storageSet = pinnedSet ∧
      ∃ pr, Final st ⟨ct.G, ct.D, pc.position, pr⟩ pc) ∧
  (parentClaim = none → c.position = 1 ∧ rootPrev = State.empty)  -- `carried_parent` at q = 1

end CoreAcceptance
