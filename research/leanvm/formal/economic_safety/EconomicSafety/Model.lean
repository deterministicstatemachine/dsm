/-!
# The model of section 1

The paper is `narrow-carry-invariants-paper.md` (draft, 2026-12-13), "Economic safety of the
narrow predicate". This module is its section 1, abstractly: registers, positions, steps with a
claim, a witness (pre-root, post-root, operation digest, mutations, credit sources), an operation
and a proven key; peer-debit credit source descriptors `(G, D, p, i, a)`; states as maps from keys
to leaves. Hashes and signatures are abstract: their properties are hypotheses of
`EconomicSafety.CoreModel` (`CoreModel.lean`), never axioms.

A checker's predicate `P` sees a step together with the dependencies it resolved (`Deps`: the
parent step at `q - 1`, the payer step each credit source names); `Accepted P` is the least set
closed under "the predicate holds and every resolved dependency is accepted", so it is well
founded by construction (the paper's "Core refuses circular dependencies").
-/

namespace EconomicSafety

/-- The sorts the model is abstract over. Only leaf keys need decidable equality, to apply
mutations to a state. -/
structure Sorts where
  Gen : Type
  Dev : Type
  Asset : Type
  Key : Type
  SrcId : Type
  Digest : Type
  Root : Type
  Cell : Type
  Claim : Type
  PubKey : Type
  Sig : Type
  AuthEv : Type
  /-- The successor commitment `C_dsm+` the successor signature covers. -/
  Succ : Type
  /-- Acceptance addresses (the `a` of a peer-debit descriptor). -/
  Addr : Type
  decKey : DecidableEq Key

instance (U : Sorts) : DecidableEq U.Key := U.decKey

variable (U : Sorts)

/-- A register `r = (g, d)`: genesis and device. -/
abbrev Reg := U.Gen × U.Dev

/-- Leaves of the economic state: balance leaves `(asset, amount)`, consumed-source leaves
`(source id, consumer operation digest)`, and others not used here. -/
inductive Leaf (Asset SrcId Digest : Type) where
  | balance (t : Asset) (amount : Nat)
  | consumed (sid : SrcId) (consumer : Digest)
  | other (tag : Nat)

/-- The leaves over `U`'s sorts. -/
abbrev LeafU := Leaf U.Asset U.SrcId U.Digest

/-- A state: a map from keys to leaves (`none`: absent). Its root is `CoreModel.commit`. -/
abbrev State := U.Key → Option (LeafU U)

/-- A mutation: a key, its pre-state and its post-state. -/
structure Mutation where
  key : U.Key
  pre : Option (LeafU U)
  post : Option (LeafU U)

/-- A peer-debit credit source descriptor: peer genesis `G`, peer device `D`, peer position `p`,
debit mutation index `i`, acceptance address `a`. -/
structure PeerDebit where
  G : U.Gen
  D : U.Dev
  p : Nat
  i : Nat
  a : U.Addr

/-- `src(k) = (G, D, p, i)`: the descriptor without its acceptance address. -/
def PeerDebit.src {U : Sorts} (d : PeerDebit U) : U.Gen × U.Dev × Nat × Nat :=
  (d.G, d.D, d.p, d.i)

/-- Credit source kinds: peer debit, and the others (genesis release, reserve release, offline
boundary), which the five invariants do not speak about. -/
inductive SourceKind where
  | peerDebit (desc : PeerDebit U)
  | other (tag : Nat)

/-- A credit source and the index of the credit mutation it funds. -/
structure Source where
  kind : SourceKind U
  credit : Nat

/-- The witness: pre-root, post-root, operation digest, mutations, credit sources. -/
structure Witness where
  preRoot : U.Root
  postRoot : U.Root
  opDigest : U.Digest
  muts : List (Mutation U)
  sources : List (Source U)

/-- Operations: an online or offline `Transfer` (recipient register, asset, amount), and the
others. -/
inductive Op where
  | transfer (online : Bool) (recipient : Reg U) (asset : U.Asset) (amount : Nat)
  | other (tag : Nat)

/-- A step at position `pos` of register `reg`. -/
structure Step where
  reg : Reg U
  pos : Nat
  claim : U.Claim
  w : Witness U
  op : Op U
  /-- Authority evidence. -/
  authEv : U.AuthEv
  /-- The proven key `AK_r`. -/
  ak : U.PubKey
  /-- `C_dsm+`. -/
  succ : U.Succ
  /-- The successor evidence's signature. -/
  succSig : U.Sig

/-- The dependencies a checker resolved for a step: its parent (the accepted step at `q - 1`
whose state its witness names) and, by credit source index, the payer step a peer-debit source
names. -/
structure Deps where
  parent : Option (Step U)
  payer : Nat → Option (Step U)

variable {U}

/-- `A_P`: a step is accepted when `P` holds of it with the dependencies it resolved and each of
those is accepted. -/
inductive Accepted (P : Step U → Deps U → Prop) : Step U → Prop where
  | intro (s : Step U) (δ : Deps U) (hP : P s δ)
      (hParent : ∀ d, δ.parent = some d → Accepted P d)
      (hPayer : ∀ j d, δ.payer j = some d → Accepted P d) : Accepted P s

theorem Accepted.mono {P Q : Step U → Deps U → Prop} (hPQ : ∀ s δ, P s δ → Q s δ) {s : Step U}
    (h : Accepted P s) : Accepted Q s := by
  induction h with
  | intro s δ hP _ _ ihParent ihPayer => exact .intro s δ (hPQ s δ hP) ihParent ihPayer

/-- An accepted step, opened once: the dependencies it was accepted with. -/
theorem Accepted.view {P : Step U → Deps U → Prop} {s : Step U} (h : Accepted P s) :
    ∃ δ, P s δ ∧ (∀ d, δ.parent = some d → Accepted P d) ∧
      (∀ j d, δ.payer j = some d → Accepted P d) := by
  cases h with
  | intro _ δ hP hParent hPayer => exact ⟨δ, hP, hParent, hPayer⟩

/-- One key of a state overwritten. -/
def upd (σ : State U) (k : U.Key) (v : Option (LeafU U)) : State U :=
  fun k' => if k' = k then v else σ k'

/-- A state with mutations applied in order, each writing its post-state. -/
def applyMuts : State U → List (Mutation U) → State U
  | σ, [] => σ
  | σ, m :: ms => applyMuts (upd σ m.key m.post) ms

theorem applyMuts_untouched (σ : State U) (ms : List (Mutation U)) (k : U.Key)
    (h : ∀ m ∈ ms, m.key ≠ k) : applyMuts σ ms k = σ k := by
  induction ms generalizing σ with
  | nil => rfl
  | cons m ms ih =>
    have hm : m.key ≠ k := h m (List.mem_cons_self ..)
    rw [applyMuts, ih _ (fun m' hm' => h m' (List.mem_cons_of_mem _ hm'))]
    simp [upd, Ne.symm hm]

theorem applyMuts_mem (σ : State U) (ms : List (Mutation U))
    (hnd : (ms.map Mutation.key).Nodup) {m : Mutation U} (hm : m ∈ ms) :
    applyMuts σ ms m.key = m.post := by
  induction ms generalizing σ with
  | nil => cases hm
  | cons m0 ms ih =>
    rw [List.map_cons, List.nodup_cons] at hnd
    rw [applyMuts]
    rcases List.mem_cons.mp hm with rfl | hm'
    · rw [applyMuts_untouched]
      · simp [upd]
      · intro m' hm' heq
        exact hnd.1 (heq ▸ List.mem_map_of_mem hm')
    · exact ih _ hnd.2 hm'

/-- The balance of asset `t` falls by `x > 0` (`debit_delta`, PV:1009-1027): the pre-state is a
balance leaf of `t`, and the post-state is a balance leaf of `t`, or absent when the balance falls to
`0` (Core stores a zero balance as an absent leaf, PV:1015-1019, WS:1378-1383). -/
def Debits (m : Mutation U) (t : U.Asset) (x : Nat) : Prop :=
  0 < x ∧ ∃ b, m.pre = some (.balance t (b + x)) ∧
    (m.post = some (.balance t b) ∨ (m.post = none ∧ b = 0))

/-- The balance of asset `t` rises by `x` (an absent leaf counts as balance `0`). -/
def Credits (m : Mutation U) (t : U.Asset) (x : Nat) : Prop :=
  ∃ b, (m.pre = some (.balance t b) ∨ (m.pre = none ∧ b = 0)) ∧
    m.post = some (.balance t (b + x))

end EconomicSafety
