import CoreAcceptance.Model
import CoreAcceptance.Theorems
import CoreAcceptance.Transition
import CoreAcceptance.TradeBinding

/-!
# A trade's vault, and the creation it must descend from

`TradeBinding.lean` ties a realized position to its trade and leaves the vault's side as the named
hypothesis `hvault`. This module opens that hypothesis: what a proven vault chain says of where the
vault came from.

A vault's chain starts, in the program, at a step that makes generation 1 of a generation-0 state
whose vault id derives from the owner coordinates it carries (`vs_chained == 0`,
`guests/lean_ethereum.py`; `guests/vault_step.py`, 1). Nothing there, in the trade's position
(`guests/econ_resolved.py`, `guests/econ_trade.py`) or in what Core reads for the payment after it
(`economic/peer_lineage.rs` `includes_its_trades_finalization`, DSM Amendment A52) says that the
owner made that vault: that the state's reserves were ever debited from anyone. Core establishes it
for a device that trades with the vault itself (`sofi/resolve.rs` `chain`), which is not on the path
of the receiver of a later payment.

The proofs are one family, `Carry` and `Chain`, under a `Rule`:

* `today`: a chain starts at any generation-0 state;
* `proofOnly`: a chain starts only at a state the owner's own proved creation step states;
* `full`: and that creation's claim is final at its root cell.

1. `today_pays_from_a_made_up_vault`: under `today`, with every trade final at its vault's cell, a
   carry the fresh receiver verifies whose root is `Valid` at no position, and Core's own step of
   the payment after it. The vault is in no register.
2. `proof_only_pays_from_an_unlanded_creation`: the same under `proofOnly`, the owner holding what
   it says it funds and its creation never final. A proof cannot say its claim landed.
3. `full_rule_valid`: under `full` every verified carry is `Valid`, by induction over the proofs
   (each owner's register included): no carry's validity is assumed.

So each of the two added checks is needed, and together they are enough. Both are needed as
guarantees; neither theorem says the mechanism chosen for one is the only one.

Named hypotheses of 3: `hstep` (each step program run is Core's step), `hcreate` (a run whose
statement names a creation is that creation's Core step: `es_sofi`'s own checks), `hauth` (the
sources Core authenticates for a vault's side are exactly those of a created vault whose reserves
pay it, for a trade final at the vault's cell). Finality of each trade is granted to all three rules
(`Carry.realized`, `landed`): these results are not about a trade that did not land.
-/

namespace CoreAcceptance.VaultCreation

open CoreAcceptance CoreAcceptance.Transition CoreAcceptance.TradeBinding

/-! ## Vaults -/

/-- A vault's generation-0 state: its owner, the position of its creation, its two reserves. An
escrow vault's second reserve is zero. -/
structure Start where
  G : Genesis
  D : DevId
  position : Nat
  assetA : Asset
  amountA : Nat
  assetB : Asset
  amountB : Nat
  escrow : Bool

/-- The vault id, any function of the generation-0 state (`H(vault-id ‖ G ‖ D ‖ p)`). -/
abbrev VaultId := Start → Nat

/-- The owner's creation of it. -/
def creationOp (vid : VaultId) (st : Start) : Op :=
  if st.escrow then .escrowCreate (vid st) st.assetA st.amountA
  else .vaultCreate (vid st) st.assetA st.amountA st.assetB st.amountB

/-- One swap in a vault (`validate_swap`): the reserve paid out of is not emptied and the product
does not fall. -/
def SwapStep (r r' : Nat × Nat) (aToB : Bool) (vi vo : Nat) : Prop :=
  if aToB then vo < r.2 ∧ r' = (r.1 + vi, r.2 - vo) ∧ r.1 * r.2 ≤ r'.1 * r'.2
  else vo < r.1 ∧ r' = (r.1 - vo, r.2 + vi) ∧ r.1 * r.2 ≤ r'.1 * r'.2

/-- A vault with reserves `r` pays `op` its credits: a swap's output within a reserve, a close both
reserves, an escrow's release its whole stake (`sofi/validation.rs`). -/
def Pays (vid : VaultId) (st : Start) (r : Nat × Nat) : Op → Prop
  | .sofiSwap route ai vi ao vo => route.getLast? = some (vid st) ∧
      ((ai = st.assetA ∧ ao = st.assetB ∧ ∃ r', SwapStep r r' true vi vo) ∨
       (ai = st.assetB ∧ ao = st.assetA ∧ ∃ r', SwapStep r r' false vi vo))
  | .sofiClose v aa va ab vb => v = vid st ∧ aa = st.assetA ∧ ab = st.assetB ∧ r = (va, vb)
  | .sofiRelease v a x => v = vid st ∧ st.escrow = true ∧ a = st.assetA ∧ r.1 = x
  | _ => False

/-- What `op` credits its trader. -/
def Credited : Op → Asset → Nat → Prop
  | .sofiSwap _ _ _ ao vo, a, v => a = ao ∧ v = vo
  | .sofiClose _ aa va ab vb, a, v => (a = aa ∧ v = va) ∨ (a = ab ∧ v = vb)
  | .sofiRelease _ ao vo, a, v => a = ao ∧ v = vo
  | _, _, _ => False

/-! ## The proofs -/

/-- What a chain's start is held to. -/
structure Rule where
  /-- The owner's creation step, in its own proved carry, states the start. -/
  proved : Bool
  /-- That creation's claim is final at its root cell. -/
  final : Bool

def today : Rule := ⟨false, false⟩
def proofOnly : Rule := ⟨true, false⟩
def full : Rule := ⟨true, true⟩

/-- What the proofs and the native checks beside them read of the world: `names o st`, the step
program run `o`'s statement names the creation of `st` (`es_sofi`'s statement and the values X in
it); `landed v g d q`, the trade of `(g, d)` at `q` is final at vault `v`'s cell; `created st`, the
creation of `st` is final at its owner's root cell. -/
structure World where
  vid : VaultId
  gid : Genesis → Nat
  did : DevId → Nat
  names : StepOut State → Start → Prop
  landed : Nat → Nat → Nat → Nat → Prop
  created : Start → Prop

mutual
/-- A carry's proof, every child's with it (sound recursion, as `Transition.Proved`), a realized
position over its trade's vault chains (`TradeBinding.BoundRun`, the vault steps opened). -/
inductive Carry (ρ : Rule) (W : World) (S : StepPrograms State) (act : Nat)
    (RR : Stmt State → Prop) : Stmt State → Prop where
  | reserve {s : Stmt State} : RR s → s.mark = 8 → Carry ρ W S act RR s
  | transition {kids : List (Kid State)} {out : Stmt State} :
      (∀ k ∈ kids, Carry ρ W S act RR k.stmt) → Transition S act kids out → Carry ρ W S act RR out
  | void {pv out : Stmt State} {o : StepOut State} :
      Carry ρ W S act RR pv → ParentOk o pv → o.position = o.positionPrev + 1 → o.root = o.rootPrev →
      out.mark = 3 → out.position = o.position → out.genesis = o.genesis → out.device = o.device →
      out.root = o.root → Carry ρ W S act RR out
  | realized {pv out : Stmt State} {o : StepOut State} {t : Trade} {st : Start} {n : Nat}
      {r : Nat × Nat} :
      Carry ρ W S act RR pv → ParentOk o pv → o.position = o.positionPrev + 1 →
      -- the trade: the trader's effect from the parent's root, the root installed the one it gives
      (∀ G D, W.gid G = o.genesis → W.did D = o.device → TraderEffect G D t) →
      t.position = o.position → t.rootPrev = o.rootPrev → t.realizeRoot = o.root →
      -- the vault paying it: its proven chain, its reserves pay the settlement
      Chain ρ W S act RR st n r → Pays W.vid st r t.op →
      -- granted: this trade is the one final at the vault's cell (DSM Amendment A52)
      W.landed (W.vid st) o.genesis o.device o.position →
      out.mark = 3 → out.position = o.position → out.genesis = o.genesis → out.device = o.device →
      out.root = o.root → Carry ρ W S act RR out

/-- A vault's proven chain: its start, its generation and its reserves. -/
inductive Chain (ρ : Rule) (W : World) (S : StepPrograms State) (act : Nat)
    (RR : Stmt State → Prop) : Start → Nat → Nat × Nat → Prop where
  /-- Without `ρ.proved`: any generation-0 state. -/
  | anyStart (st : Start) : ρ.proved = false → Chain ρ W S act RR st 0 (st.amountA, st.amountB)
  /-- With it: the owner's creation carry, opened: the run whose statement names this start, over
  the owner's proved carry before it. -/
  | origin (st : Start) {pv : Stmt State} {o : StepOut State} :
      Carry ρ W S act RR pv → ParentOk o pv → S.rel .esSofi o → W.names o st →
      o.genesis = W.gid st.G → o.device = W.did st.D → o.position = st.position →
      (ρ.final = true → W.created st) → Chain ρ W S act RR st 0 (st.amountA, st.amountB)
  | swap {st : Start} {n : Nat} {r r' : Nat × Nat} {d : Bool} {vi vo : Nat} :
      Chain ρ W S act RR st n r → SwapStep r r' d vi vo → Chain ρ W S act RR st (n + 1) r'
end

/-- What the fresh receiver accepts (`verified_carry`). -/
def Verified (ρ : Rule) (W : World) (S : StepPrograms State) (act : Nat) (RR : Stmt State → Prop)
    (s : Stmt State) (g d q : Nat) : Prop :=
  s.mark = 3 ∧ s.genesis = g ∧ s.device = d ∧ s.position = q ∧ Carry ρ W S act RR s

/-! ## The vault side Core authenticates -/

/-- `st` was made: from a valid state its owner's creation step debited its reserves, and that
creation is the claim final at its position. -/
def Created (env : Env) (W : World) (st : Start) : Prop :=
  W.created st ∧ ∃ p pre post, st.position = p + 1 ∧ Valid env st.G st.D p pre ∧
    CoreStep env st.G st.D (p + 1) pre (creationOp W.vid st) post

/-- A vault's side backs `v` of `a` for `(G, D)` at `q`: a vault that was made, at reserves its
swaps reached, pays a trade that credits it, final at the vault's cell. -/
def Backed (env : Env) (W : World) (vlt : Nat) (G : Genesis) (D : DevId) (q : Nat) (a : Asset)
    (v : Nat) : Prop :=
  ∃ st, W.vid st = vlt ∧ Created env W st ∧ W.landed vlt (W.gid G) (W.did D) q ∧
    ∃ r op, Pays W.vid st r op ∧ Credited op a v

/-- The sources Core authenticates for a vault's side are exactly the backed ones. -/
def Authentic (env : Env) (W : World) : Prop :=
  ∀ vlt G D q a v, env.funds (.vaultTrade vlt G D q) a v ↔ Backed env W vlt G D q a v

/-! ## 3: with both checks, every verified carry is valid -/

/-- A trade's effect becomes Core's step once its vault's side is authentic. -/
theorem effect_backed {env : Env} {W : World} (ha : Authentic env W) {G : Genesis} {D : DevId}
    {t : Trade} {st : Start} {r : Nat × Nat} (he : TraderEffect G D t) (hc : Created env W st)
    (hp : Pays W.vid st r t.op) (hl : W.landed (W.vid st) (W.gid G) (W.did D) t.position) :
    CoreStep env G D t.position t.rootPrev t.op t.realizeRoot := by
  obtain ⟨env', he⟩ := he
  have back : ∀ a v, Credited t.op a v → env.funds (.vaultTrade (W.vid st) G D t.position) a v :=
    fun a v hcr => (ha _ _ _ _ _ _).mpr ⟨st, rfl, hc, hl, r, t.op, hp, hcr⟩
  generalize hop : t.op = op at *
  cases op <;> simp only [Pays] at hp
  case sofiSwap route ai vi ao vo =>
    obtain ⟨hlast, -⟩ := hp
    obtain ⟨h1, h2, h3, h4, -, h6⟩ := he
    have hd : route.getLastD 0 = W.vid st := by
      rw [List.getLastD_eq_getLast?, hlast]; rfl
    exact ⟨h1, h2, h3, h4, by rw [hd]; exact back _ _ ⟨rfl, rfl⟩, h6⟩
  case sofiClose v aa va ab vb =>
    obtain ⟨rfl, -⟩ := hp
    obtain ⟨h1, h2, -, -, h5⟩ := he
    exact ⟨h1, h2, back _ _ (Or.inl ⟨rfl, rfl⟩), back _ _ (Or.inr ⟨rfl, rfl⟩), h5⟩
  case sofiRelease v a x =>
    obtain ⟨rfl, -⟩ := hp
    obtain ⟨h1, -, h3⟩ := he
    exact ⟨h1, back _ _ ⟨rfl, rfl⟩, h3⟩

section Full
variable {W : World} {S : StepPrograms State} {act : Nat} {RR : Stmt State → Prop} {env : Env}

mutual
theorem carry_valid (ha : Authentic env W) (hempty : S.emptyRoot = State.empty)
    (hstep : ∀ G D p o, S.rel p o → o.genesis = W.gid G → o.device = W.did D →
      ∃ op, CoreStep env G D o.position o.rootPrev op o.root)
    (hcreate : ∀ o st, S.rel .esSofi o → W.names o st → o.position = st.position →
      CoreStep env st.G st.D o.position o.rootPrev (creationOp W.vid st) o.root)
    {s : Stmt State} (h : Carry full W S act RR s) (hm : s.mark = 3) (G : Genesis) (D : DevId)
    (hg : s.genesis = W.gid G) (hd : s.device = W.did D) : Valid env G D s.position s.root := by
  match h with
  | .reserve _ h8 => omega
  | .transition hk ht =>
    obtain ⟨p, o, hrel, _, _, hpos, _, hog, hod, _, hroot, _, hlater, _⟩ := ht
    obtain ⟨op, hcore⟩ := hstep G D p o hrel (hog ▸ hg) (hod ▸ hd)
    rw [hpos, hroot]
    cases hact : o.act with
    | true =>
      obtain ⟨hq, hr⟩ := S.first _ _ hrel hact
      rw [S.succ _ _ hrel, hq, hr, hempty] at hcore
      rw [S.succ _ _ hrel, hq]
      exact Valid.advance Valid.activate hcore
    | false =>
      obtain ⟨i, kid, hi, ⟨km, kq, _, kg, kd, kr, _⟩, _⟩ := hlater hact
      have hv := carry_valid ha hempty hstep hcreate (hk kid (List.mem_of_getElem? hi)) km G D
        (by rw [kg, ← hog, hg]) (by rw [kd, ← hod, hd])
      rw [kq, kr] at hv
      rw [S.succ _ _ hrel] at hcore ⊢
      exact Valid.advance hv hcore
  | .void (o := o) hk hp hs hr _ hq hg' hd' hr' =>
    obtain ⟨km, kq, _, kg, kd, kr, _⟩ := hp
    have hv := carry_valid ha hempty hstep hcreate hk km G D
      (by rw [kg, ← hg', hg]) (by rw [kd, ← hd', hd])
    rw [kq, kr] at hv
    rw [hq, hr', hs, hr]
    exact Valid.advance (op := .sofiVoid) hv rfl
  | .realized (o := o) (t := t) hk hp hs he htp htr hrr hc hpay hl _ hq hg' hd' hr' =>
    obtain ⟨km, kq, _, kg, kd, kr, _⟩ := hp
    have hv := carry_valid ha hempty hstep hcreate hk km G D
      (by rw [kg, ← hg', hg]) (by rw [kd, ← hd', hd])
    rw [kq, kr] at hv
    have hcr := chain_created ha hempty hstep hcreate hc
    have hG : W.gid G = o.genesis := by rw [← hg', hg]
    have hD : W.did D = o.device := by rw [← hd', hd]
    have hcore := effect_backed ha (he G D hG hD) hcr hpay (by rw [hG, hD, htp]; exact hl)
    rw [htp, htr, hrr, hs] at hcore
    rw [hq, hr', hs]
    exact Valid.advance hv hcore

theorem chain_created (ha : Authentic env W) (hempty : S.emptyRoot = State.empty)
    (hstep : ∀ G D p o, S.rel p o → o.genesis = W.gid G → o.device = W.did D →
      ∃ op, CoreStep env G D o.position o.rootPrev op o.root)
    (hcreate : ∀ o st, S.rel .esSofi o → W.names o st → o.position = st.position →
      CoreStep env st.G st.D o.position o.rootPrev (creationOp W.vid st) o.root)
    {st : Start} {n : Nat} {r : Nat × Nat} (h : Chain full W S act RR st n r) :
    Created env W st := by
  match h with
  | .anyStart _ hf => exact absurd hf (by decide)
  | .origin _ (o := o) hk hp hrel hn hg hd hq hfin =>
    obtain ⟨km, kq, _, kg, kd, kr, _⟩ := hp
    have hv := carry_valid ha hempty hstep hcreate hk km st.G st.D (by rw [kg, hg]) (by rw [kd, hd])
    rw [kq, kr] at hv
    have hcore := hcreate o st hrel hn hq
    rw [S.succ _ _ hrel] at hcore hq
    exact ⟨hfin rfl, o.positionPrev, o.rootPrev, o.root, hq.symm, hv, hcore⟩
  | .swap hc _ => exact chain_created ha hempty hstep hcreate hc
end

/-- **Both checks.** Every carry the fresh receiver verifies under `full` is `Valid`: its own
register's steps, its trades' vaults and those vaults' owners' registers by the one induction. -/
theorem full_rule_valid (ha : Authentic env W) (hempty : S.emptyRoot = State.empty)
    (hstep : ∀ G D p o, S.rel p o → o.genesis = W.gid G → o.device = W.did D →
      ∃ op, CoreStep env G D o.position o.rootPrev op o.root)
    (hcreate : ∀ o st, S.rel .esSofi o → W.names o st → o.position = st.position →
      CoreStep env st.G st.D o.position o.rootPrev (creationOp W.vid st) o.root)
    {s : Stmt State} {G : Genesis} {D : DevId} {q : Nat}
    (h : Verified full W S act RR s (W.gid G) (W.did D) q) : Valid env G D q s.root := by
  obtain ⟨hm, hg, hd, hq, hc⟩ := h
  subst hq
  exact carry_valid ha hempty hstep hcreate hc hm G D hg hd
end Full

/-! ## 1-2: without either, a payment from nothing -/

/-- The sources of asset 1 and of the owner's asset 0. -/
def sourceB : Source := .peerDebit ⟨11, betaNetwork⟩ ⟨12, 120⟩ 2 0
def sourceC : Source := .peerDebit ⟨11, betaNetwork⟩ ⟨12, 120⟩ 3 0

/-- Three payer debits and nothing else: no vault's side is authentic. -/
def debits : Env := ⟨fun s a v => (s = source ∧ a = 0 ∧ v = 1000000) ∨
  (s = sourceB ∧ a = 1 ∧ v = 10000000) ∨ (s = sourceC ∧ a = 0 ∧ v = 1000000)⟩

/-- Asset 1 is held only by a state that consumed its one source. -/
theorem asset_one_from_its_source {G : Genesis} {D : DevId} {p : Nat} {s : State}
    (h : Valid debits G D p s) : s.bal 1 = 0 ∨ s.consumed sourceB = true := by
  have low : ∀ (b : Asset → Nat) a v, b 1 = 0 → setBal b a (b a - v) 1 = 0 := by
    intro b a v hb
    exact Nat.le_zero.mp (hb ▸ debited_le b a v 1)
  induction h with
  | activate => exact Or.inl rfl
  | @advance p pre op post _ step ih =>
    cases op <;> simp only [CoreStep] at step
    case transferOut a v _ _ _ =>
      obtain ⟨_, _, _, rfl⟩ := step; exact ih.imp (low _ _ _) id
    case transferIn a v src =>
      obtain ⟨_, hf, _, rfl⟩ := step
      rcases hf with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩
      · exact ih.imp (by intro h; simp [setBal, h]) (by intro h; simp [setTrue, h])
      · exact Or.inr (by simp [setTrue])
      · exact ih.imp (by intro h; simp [setBal, h]) (by intro h; simp [setTrue, h])
    case burn a v _ =>
      obtain ⟨_, _, _, rfl⟩ := step; exact ih.imp (low _ _ _) id
    case createToken => have := step.2.2.2.2.2.1; simp [debits, source, sourceB, sourceC] at this
    case faucet =>
      obtain ⟨hf, ⟨g, rfl⟩, _⟩ := step; simp [debits, source, sourceB, sourceC] at hf
    case sofiSetup => obtain ⟨_, rfl⟩ := step; exact ih
    case vaultCreate _ aa va ab vb =>
      obtain ⟨hlt, _, _, _, _, _, rfl⟩ := step
      refine ih.imp (fun h => ?_) id
      show setBal (setBal pre.bal aa (pre.bal aa - va)) ab (pre.bal ab - vb) 1 = 0
      have h1 := low pre.bal aa va h
      by_cases hb : 1 = ab
      · subst hb; simp [setBal, h]
      · simpa [setBal, hb] using h1
    case escrowCreate _ a st =>
      obtain ⟨_, _, _, rfl⟩ := step; exact ih.imp (low _ _ _) id
    case unload =>
      obtain ⟨_, hf, ⟨b, rfl⟩, _⟩ := step; simp [debits, source, sourceB, sourceC] at hf
    case sofiVoid => rw [step]; exact ih
    case sofiSwap => have := step.2.2.2.2.1; simp [debits, source, sourceB, sourceC] at this
    case sofiClose => have := step.2.2.1; simp [debits, source, sourceB, sourceC] at this
    case sofiRelease => have := step.2.1; simp [debits, source, sourceB, sourceC] at this

/-- The owner of the vault. -/
def ownerG : Genesis := ⟨20, betaNetwork⟩
def owner : DevId := ⟨21, 210⟩

/-- The vault: 500,000 of asset 0 and 9,000,000 of asset 1, created at the owner's position 3. -/
def vault : Start := ⟨ownerG, owner, 3, 0, 500000, 1, 9000000, false⟩

def credited (s : State) (a : Asset) (v : Nat) (src : Source) : State :=
  { s with bal := setBal s.bal a (s.bal a + v), consumed := setTrue s.consumed src }
def created (s : State) : State :=
  { s with bal := setBal (setBal s.bal 0 (s.bal 0 - 500000)) 1 (s.bal 1 - 9000000),
           created := setTrue s.created 77 }
/-- The payer after its setup with the vault, and after a swap of 500,000 for 4,500,000. -/
def set (s : State) : State := { s with rel := setTrue s.rel 77 }
def swapped (s : State) : State :=
  { s with bal := setBal (setBal s.bal 0 (s.bal 0 - 500000)) 1 (s.bal 1 + 4500000) }

/-- The owner's steps at 1 to 3, and the payer's at 1 and 2; genesis and device numbers 20, 21 and
1, 2. -/
def ow1 : StepOut State := ⟨20, 21, State.empty, credited State.empty 0 1000000 sourceC, 0, 1, 9, 4, true⟩
def ow2 : StepOut State := ⟨20, 21, ow1.root, credited ow1.root 1 10000000 sourceB, 1, 2, 9, 0, false⟩
def ow3 : StepOut State := ⟨20, 21, ow2.root, created ow2.root, 2, 3, 9, 0, false⟩
def pa1 : StepOut State := ⟨1, 2, State.empty, credited State.empty 0 1000000 source, 0, 1, 9, 4, true⟩
def pa2 : StepOut State := ⟨1, 2, pa1.root, set pa1.root, 1, 2, 9, 0, false⟩
/-- The payer's trade with the vault. -/
def pa3 : StepOut State := ⟨1, 2, pa2.root, swapped pa2.root, 2, 3, 9, 0, false⟩

/-- The step programs' runs: each is Core's step (`every_run_is_cores_step`). -/
def runs : StepPrograms State where
  rel := fun p o => (p = .esCredit ∧ (o = ow1 ∨ o = ow2 ∨ o = pa1)) ∨ (p = .esSofi ∧ (o = ow3 ∨ o = pa2))
  emptyRoot := State.empty
  succ := by rintro _ _ (⟨-, rfl | rfl | rfl⟩ | ⟨-, rfl | rfl⟩) <;> rfl
  first := by
    rintro _ _ (⟨-, rfl | rfl | rfl⟩ | ⟨-, rfl | rfl⟩) h <;>
      first | exact ⟨rfl, rfl⟩ | (simp [ow2, ow3, pa2] at h)
  resolved := fun _ => False
  resolvedSucc := fun _ h => h.elim

/-- Every trade is final at its vault's cell; no vault was ever created at its owner's root cell. -/
def world : World where
  vid := fun _ => 77
  gid := fun g => if g = payerG then 1 else if g = ownerG then 20 else 0
  did := fun d => if d = payer then 2 else if d = owner then 21 else 0
  names := fun o st => o = ow3 ∧ st = vault
  landed := fun _ _ _ _ => True
  created := fun _ => False

/-- The world of the counterexamples is Core's own: its vault sources are exactly the backed ones
(none), and each step program run is Core's step for its register's device. -/
theorem world_authentic : Authentic debits world := by
  intro vlt G D q a v
  constructor
  · intro h; simp [debits, source, sourceB, sourceC] at h
  · rintro ⟨_, _, ⟨hc, _⟩, _⟩; exact hc.elim

theorem every_run_is_cores_step :
    CoreStep debits ownerG owner 1 ow1.rootPrev (.transferIn 0 1000000 sourceC) ow1.root ∧
    CoreStep debits ownerG owner 2 ow2.rootPrev (.transferIn 1 10000000 sourceB) ow2.root ∧
    CoreStep debits ownerG owner 3 ow3.rootPrev (creationOp world.vid vault) ow3.root ∧
    CoreStep debits payerG payer 1 pa1.rootPrev (.transferIn 0 1000000 source) pa1.root ∧
    CoreStep debits payerG payer 2 pa2.rootPrev (.sofiSetup 77) pa2.root := by
  refine ⟨⟨by decide, .inr (.inr ⟨rfl, rfl, rfl⟩), rfl, rfl⟩,
    ⟨by decide, .inr (.inl ⟨rfl, rfl, rfl⟩), by decide, rfl⟩,
    ⟨by decide, by decide, by decide, by decide, by decide, rfl, rfl⟩,
    ⟨by decide, .inl ⟨rfl, rfl, rfl⟩, rfl, rfl⟩, ⟨rfl, rfl⟩⟩

/-- A carry of a run. -/
def carryOf (o : StepOut State) (cp pp au pr cl : Nat) : Stmt State :=
  ⟨3, o.position, 9, o.genesis, o.device, o.rootPrev, o.root, cp, pp, 0, au, pr, 0, cl, 0, 0⟩

/-- The carries of the funding payer's debits. -/
def fund (n : Nat) : Stmt State := ⟨3, n, 9, 11, 12, State.empty, State.empty, 0, 0, 0, 0, 0, 0, 0, 0, 0⟩

section Counterexamples
variable {ρ : Rule} {RR : Stmt State → Prop}

theorem first_credit {o : StepOut State} {n : Nat} (hrel : runs.rel .esCredit o) (hnet : o.network = 9)
    (hact : o.act = true) (hc0 : o.c0 = 4) (hf : Carry ρ world runs 7 RR (fund n)) :
    Carry ρ world runs 7 RR (carryOf o 7 4 11 4 0) :=
  .transition (kids := [⟨fund n, 21⟩]) (by intro k hk; simp at hk; subst hk; exact hf)
    ⟨.esCredit, o, hrel, rfl, rfl, rfl, hnet.symm, rfl, rfl, rfl, rfl,
      fun _ => ⟨rfl, hc0.symm, hc0.symm⟩, by simp [hact],
      1, some (fund n), (9, 11, 12, n, 0), (0, 0), .inr ⟨0, ⟨fund n, 21⟩, rfl, rfl⟩,
      by simp [transitionFacts, mergeFacts, fund]⟩

/-- The owner's first two positions: it holds what its vault would lock. -/
theorem owner_holds (h2 : Carry ρ world runs 7 RR (fund 2)) (h3 : Carry ρ world runs 7 RR (fund 3)) :
    Carry ρ world runs 7 RR (carryOf ow2 0 0 11 13 0) := by
  have h1 := first_credit (o := ow1) (ρ := ρ) (RR := RR) (.inl ⟨rfl, .inl rfl⟩) rfl rfl rfl h3
  exact .transition (kids := [⟨carryOf ow1 7 4 11 4 0, 13⟩, ⟨fund 2, 21⟩])
    (by intro k hk; simp at hk; rcases hk with rfl | rfl
        · exact h1
        · exact h2)
    ⟨.esCredit, ow2, .inl ⟨rfl, .inr (.inl rfl)⟩, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
      by simp [ow2], fun _ => ⟨0, ⟨carryOf ow1 7 4 11 4 0, 13⟩, rfl,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩, rfl, rfl, rfl, rfl⟩,
      1, some (fund 2), (9, 11, 12, 2, 0), (0, 0), .inr ⟨1, ⟨fund 2, 21⟩, rfl, rfl⟩,
      by simp [transitionFacts, mergeFacts, fund]⟩

/-- The payer after its setup. -/
theorem payer_set_up (h1 : Carry ρ world runs 7 RR (fund 1)) :
    Carry ρ world runs 7 RR (carryOf pa2 0 0 11 13 0) := by
  have h := first_credit (o := pa1) (ρ := ρ) (RR := RR) (.inl ⟨rfl, .inr (.inr rfl)⟩) rfl rfl rfl h1
  exact .transition (kids := [⟨carryOf pa1 7 4 11 4 0, 13⟩])
    (by intro k hk; simp at hk; subst hk; exact h)
    ⟨.esSofi, pa2, .inr ⟨rfl, .inr rfl⟩, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
      by simp [pa2], fun _ => ⟨0, ⟨carryOf pa1 7 4 11 4 0, 13⟩, rfl,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩, rfl, rfl, rfl, rfl⟩,
      0, none, (0, 0, 0, 0, 0), (0, 0), .inl rfl, by simp [transitionFacts, mergeFacts]⟩

def trade : Trade := ⟨5, 3, pa2.root, pa3.root, .sofiSwap [77] 0 500000 1 4500000⟩
def tradeCarry : Stmt State := carryOf pa3 0 0 11 13 0

/-- The payer's trade over any proven chain of the vault at its start. -/
theorem trade_proved (h1 : Carry ρ world runs 7 RR (fund 1))
    (hc : Chain ρ world runs 7 RR vault 0 (500000, 9000000)) :
    Carry ρ world runs 7 RR tradeCarry := by
  refine .realized (o := pa3) (t := trade) (payer_set_up h1) ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ rfl
    ?_ rfl rfl rfl hc ⟨rfl, .inl ⟨rfl, rfl, (1000000, 4500000), ?_⟩⟩ trivial rfl rfl rfl rfl rfl
  · intro G D _ _
    exact ⟨⟨fun _ _ _ => True⟩, by decide, by decide, by decide, by
      simp [trade, pa2, set, setTrue], trivial, rfl⟩
  · simp [SwapStep]

/-- The payment after it: 4,500,000 of asset 1. -/
def spend : Op := .transferOut 1 4500000 payee payeeG true
def spent : State := { pa3.root with bal := setBal pa3.root.bal 1 (pa3.root.bal 1 - 4500000) }

/-- The trade's root is no valid state. -/
theorem trade_root_invalid : ¬ ∃ p, Valid debits payerG payer p tradeCarry.root := by
  rintro ⟨p, hv⟩
  have := asset_one_from_its_source hv
  simp [tradeCarry, carryOf, pa3, swapped, pa2, set, pa1, credited, State.empty, setBal, setTrue,
    source, sourceB] at this

/-- **Today's rule.** The vault is stated by nobody but the trade: no creation of it exists. The
fresh receiver verifies the payer's carry, Core's step of the 4,500,000 payment after it holds, and
the root it is paid from is no valid state. -/
theorem today_pays_from_a_made_up_vault (h1 : Carry today world runs 7 RR (fund 1)) :
    Verified today world runs 7 RR tradeCarry (world.gid payerG) (world.did payer) 3 ∧
    CoreStep debits payerG payer 4 tradeCarry.root spend spent ∧
    ¬ ∃ p, Valid debits payerG payer p tradeCarry.root :=
  ⟨⟨rfl, rfl, rfl, rfl, trade_proved h1 (.anyStart vault rfl)⟩,
    ⟨rfl, by decide, by decide, rfl⟩, trade_root_invalid⟩

/-- **The proof alone.** The owner holds the funds and its creation step is proved, but its claim
never lands (`world.created` is false: it may land another claim there, and keep the funds). The
receiver still verifies the carry, and the root is still no valid state. -/
theorem proof_only_pays_from_an_unlanded_creation (h1 : Carry proofOnly world runs 7 RR (fund 1))
    (h2 : Carry proofOnly world runs 7 RR (fund 2)) (h3 : Carry proofOnly world runs 7 RR (fund 3)) :
    Verified proofOnly world runs 7 RR tradeCarry (world.gid payerG) (world.did payer) 3 ∧
    CoreStep debits payerG payer 4 tradeCarry.root spend spent ∧
    ¬ ∃ p, Valid debits payerG payer p tradeCarry.root := by
  refine ⟨⟨rfl, rfl, rfl, rfl, trade_proved h1 ?_⟩, ⟨rfl, by decide, by decide, rfl⟩,
    trade_root_invalid⟩
  exact .origin vault (o := ow3) (owner_holds h2 h3) ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
    (.inr ⟨rfl, .inl rfl⟩) ⟨rfl, rfl⟩ rfl rfl rfl (by intro h; exact absurd h (by decide))

/-- With both checks neither carry has a proof. -/
theorem full_refuses_both : ¬ Carry full world runs 7 RR tradeCarry := by
  intro h
  refine trade_root_invalid ⟨3, full_rule_valid world_authentic rfl ?_ ?_ (G := payerG) (D := payer)
    ⟨rfl, rfl, rfl, rfl, h⟩⟩
  · obtain ⟨c1, c2, c3, c4, c5⟩ := every_run_is_cores_step
    -- The numbers name the two registers.
    have gen : ∀ G, (world.gid G = 1 → G = payerG) ∧ (world.gid G = 20 → G = ownerG) := by
      intro G
      by_cases g1 : G = payerG
      · exact ⟨fun _ => g1, fun h => by rw [g1] at h; exact absurd h (by decide)⟩
      · by_cases g2 : G = ownerG
        · exact ⟨fun h => by rw [g2] at h; exact absurd h (by decide), fun _ => g2⟩
        · have h0 : world.gid G = 0 := by show (if _ then _ else _) = _; rw [ite_eq_right g1, ite_eq_right g2]
          exact ⟨fun h => absurd (h0.symm.trans h) (by decide), fun h => absurd (h0.symm.trans h) (by decide)⟩
    have dev : ∀ D, (world.did D = 2 → D = payer) ∧ (world.did D = 21 → D = owner) := by
      intro D
      by_cases d1 : D = payer
      · exact ⟨fun _ => d1, fun h => by rw [d1] at h; exact absurd h (by decide)⟩
      · by_cases d2 : D = owner
        · exact ⟨fun h => by rw [d2] at h; exact absurd h (by decide), fun _ => d2⟩
        · have h0 : world.did D = 0 := by show (if _ then _ else _) = _; rw [ite_eq_right d1, ite_eq_right d2]
          exact ⟨fun h => absurd (h0.symm.trans h) (by decide), fun h => absurd (h0.symm.trans h) (by decide)⟩
    have own : ∀ G D, (20 : Nat) = world.gid G → (21 : Nat) = world.did D → G = ownerG ∧ D = owner :=
      fun G D hG hD => ⟨(gen G).2 hG.symm, (dev D).2 hD.symm⟩
    have pay : ∀ G D, (1 : Nat) = world.gid G → (2 : Nat) = world.did D → G = payerG ∧ D = payer :=
      fun G D hG hD => ⟨(gen G).1 hG.symm, (dev D).1 hD.symm⟩
    rintro G D p o (⟨-, rfl | rfl | rfl⟩ | ⟨-, rfl | rfl⟩) hG hD
    · obtain ⟨rfl, rfl⟩ := own G D hG hD; exact ⟨_, c1⟩
    · obtain ⟨rfl, rfl⟩ := own G D hG hD; exact ⟨_, c2⟩
    · obtain ⟨rfl, rfl⟩ := pay G D hG hD; exact ⟨_, c4⟩
    · obtain ⟨rfl, rfl⟩ := own G D hG hD; exact ⟨_, c3⟩
    · obtain ⟨rfl, rfl⟩ := pay G D hG hD; exact ⟨_, c5⟩
  · rintro o st _ ⟨rfl, rfl⟩ _; exact every_run_is_cores_step.2.2.1

end Counterexamples

end CoreAcceptance.VaultCreation
