import EconomicSafety.Invariants

/-!
# The assumptions are jointly satisfiable, with a peer credit accepted

A concrete `CoreModel` whose narrow predicate accepts two steps: a payer `(0, 0)` debiting 3 of
asset 0 at position 1 by an online transfer to `(1, 1)`, and the payee `(1, 1)` crediting it at
position 1 from a peer-debit source naming `(0, 0, 1, 0)`. So the fields of `CoreModel` are not
contradictory and the invariants are not vacuous. It shows consistency only, not that the model
is Core: every register here starts from a state holding 10 of asset 0 (`rho0`).
-/

namespace EconomicSafety.NonVacuity

open EconomicSafety

/-- Every sort is `Nat`, except roots: a root is the state itself (`commit = id`). -/
abbrev U : Sorts where
  Gen := Nat
  Dev := Nat
  Asset := Nat
  Key := Nat
  SrcId := Nat
  Digest := Nat
  Root := Nat → Option (Leaf Nat Nat Nat)
  Cell := (Nat × Nat) × Nat
  Claim := Nat
  PubKey := Nat
  Sig := Nat
  AuthEv := Nat
  Succ := Nat
  Addr := Nat
  decKey := instDecidableEqNat

def rho0 : State U := fun k => if k = 0 then some (.balance 0 10) else none

def debitM : Mutation U := ⟨(0 : Nat), some (.balance 0 10), some (.balance 0 7)⟩
def creditM : Mutation U := ⟨(0 : Nat), some (.balance 0 10), some (.balance 0 13)⟩
def consumeM : Mutation U := ⟨(100 : Nat), none, some (.consumed (0 : Nat) (5 : Nat))⟩
def src : Source U := ⟨.peerDebit ⟨(0 : Nat), (0 : Nat), 1, 0, (0 : Nat)⟩, 0⟩

def payer : Step U where
  reg := ((0 : Nat), (0 : Nat))
  pos := 1
  claim := (0 : Nat)
  w := ⟨rho0, applyMuts rho0 [debitM], (5 : Nat), [debitM], []⟩
  op := .transfer true ((1 : Nat), (1 : Nat)) (0 : Nat) 3
  authEv := (0 : Nat)
  ak := (0 : Nat)
  succ := (0 : Nat)
  succSig := (0 : Nat)

def payee : Step U where
  reg := ((1 : Nat), (1 : Nat))
  pos := 1
  claim := (1 : Nat)
  w := ⟨rho0, applyMuts rho0 [creditM, consumeM], (5 : Nat), [creditM, consumeM], [src]⟩
  op := .other 0
  authEv := (0 : Nat)
  ak := (0 : Nat)
  succ := (0 : Nat)
  succSig := (0 : Nat)

def payerDeps : Deps U := ⟨none, fun _ => none⟩
def payeeDeps : Deps U := ⟨none, fun j => if j = 0 then some payer else none⟩

def narrow (s : Step U) (δ : Deps U) : Prop :=
  (s = payer ∧ δ = payerDeps) ∨ (s = payee ∧ δ = payeeDeps)

def model : CoreModel U narrow where
  commit := id
  rho0 := rho0
  cell r q _ := (r, q)
  Final c x := (c = (((0 : Nat), (0 : Nat)), 1) ∧ x = (0 : Nat)) ∨
    (c = (((1 : Nat), (1 : Nat)), 1) ∧ x = (1 : Nat))
  ProvenKey _ _ _ := True
  SigOk _ _ _ _ _ _ := True
  opDigest _ := (5 : Nat)
  srcHash _ _ _ _ := (0 : Nat)
  sourceId _ := (0 : Nat)
  ckey sid := (100 + sid : Nat)
  commit_injective _ _ h := h
  final_unique c x y hx hy := by
    rcases hx with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> rcases hy with ⟨h, rfl⟩ | ⟨h, rfl⟩ <;>
      first | rfl | simp at h
  claim_binds s δ s' δ' h h' hc := by
    rcases h with ⟨rfl, -⟩ | ⟨rfl, -⟩ <;> rcases h' with ⟨rfl, -⟩ | ⟨rfl, -⟩ <;>
      first | exact ⟨rfl, rfl⟩ | simp [payer, payee] at hc
  F1_final s δ h := by
    rcases h with ⟨rfl, -⟩ | ⟨rfl, -⟩
    · exact .inl ⟨rfl, rfl⟩
    · exact .inr ⟨rfl, rfl⟩
  F2_chain s δ h := by
    rcases h with ⟨rfl, -⟩ | ⟨rfl, -⟩ <;> exact .inl ⟨rfl, rfl⟩
  F3_step s δ h := by
    rcases h with ⟨rfl, -⟩ | ⟨rfl, -⟩
    · refine ⟨rho0, rfl, ?_, rfl⟩
      intro m hm; simp only [payer, List.mem_singleton] at hm; subst hm; rfl
    · refine ⟨rho0, rfl, ?_, rfl⟩
      intro m hm
      simp only [payee, List.mem_cons, List.not_mem_nil, or_false] at hm
      rcases hm with rfl | rfl <;> simp [rho0, creditM, consumeM]
  F3_keys s δ h := by
    rcases h with ⟨rfl, -⟩ | ⟨rfl, -⟩ <;> decide
  F4_auth s δ h := by
    rcases h with ⟨rfl, -⟩ | ⟨rfl, -⟩ <;> exact ⟨trivial, trivial, rfl⟩
  F5_eligible s δ j c desc h hc hk := by
    rcases h with ⟨rfl, -⟩ | ⟨rfl, rfl⟩
    · simp [payer] at hc
    · cases j with
      | succ j => simp [payee] at hc
      | zero =>
        simp only [payee, List.getElem?_cons_zero, Option.some.injEq] at hc
        subst hc
        simp only [src, SourceKind.peerDebit.injEq] at hk
        subst hk
        exact ⟨payer, debitM, (0 : Nat), 3, rfl, rfl, rfl, rfl,
          ⟨by decide, 7, by simp [debitM], .inl (by simp [debitM])⟩, rfl⟩
  F6_funding s δ j c desc d m t x h hc hk hd hm hdeb := by
    rcases h with ⟨rfl, -⟩ | ⟨rfl, rfl⟩
    · simp [payer] at hc
    · cases j with
      | succ j => simp [payee] at hc
      | zero =>
        simp only [payee, List.getElem?_cons_zero, Option.some.injEq] at hc
        subst hc
        simp only [src, SourceKind.peerDebit.injEq] at hk
        subst hk
        simp only [payeeDeps, ite_true, Option.some.injEq] at hd
        subst hd
        simp only [payer, List.getElem?_cons_zero, Option.some.injEq] at hm
        subst hm
        obtain ⟨-, b, hpre, hpost⟩ := hdeb
        replace hpost : debitM.post = some (.balance t b) := by
          rcases hpost with h | ⟨h, -⟩
          · exact h
          · simp [debitM] at h
        simp only [debitM, Option.some.injEq, Leaf.balance.injEq] at hpre hpost
        obtain ⟨rfl, hb⟩ := hpost
        subst hb
        obtain ⟨-, hx⟩ := hpre
        have hx3 : x = 3 := by omega
        subst hx3
        exact ⟨creditM, rfl, 10, .inl rfl, rfl⟩
  F7_source_id _ _ _ _ _ _ _ := rfl
  F8_consume s δ h := by
    rcases h with ⟨rfl, -⟩ | ⟨rfl, -⟩
    · exact ⟨by simp [payer], by simp [payer]⟩
    · refine ⟨by simp [payee, src], ?_⟩
      intro c hc desc _
      simp only [payee, List.mem_singleton] at hc
      subst hc
      exact ⟨consumeM, by simp [payee], rfl, rfl, _, rfl⟩
  F9_write_once s δ h := by
    rcases h with ⟨rfl, -⟩ | ⟨rfl, -⟩
    · intro m hm sid o
      simp only [payer, List.mem_singleton] at hm; subst hm; simp [debitM]
    · intro m hm sid o
      simp only [payee, List.mem_cons, List.not_mem_nil, or_false] at hm
      rcases hm with rfl | rfl <;> simp [creditM, consumeM]

theorem payer_accepted : Accepted narrow payer :=
  .intro payer payerDeps (.inl ⟨rfl, rfl⟩) (fun _ h => by cases h) (fun _ _ h => by cases h)

theorem payee_accepted : Accepted narrow payee := by
  refine .intro payee payeeDeps (.inr ⟨rfl, rfl⟩) (fun _ h => by cases h) ?_
  intro j d h
  simp only [payeeDeps] at h
  split at h
  · cases h; exact payer_accepted
  · cases h

/-- `A_Narrow` of this model holds a peer credit, so the invariants speak about something. -/
theorem peer_credit_accepted :
    ∃ (s : Step U) (j : Nat) (c : Source U) (desc : PeerDebit U),
      Accepted narrow s ∧ s.w.sources[j]? = some c ∧ c.kind = .peerDebit desc :=
  ⟨payee, 0, src, _, payee_accepted, rfl, rfl⟩

end EconomicSafety.NonVacuity
