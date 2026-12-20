import CoreAcceptance.Model

/-!
# Theorems

1. `fresh_receiver_without_parent_proof_accepts_invalid`: without a parent proof check, a receiver
   that never saw the device accepts a claim whose state is not `Valid`, under ideal hashes and
   signatures and with the payer's claims admitted by members. Concrete: no funding source exists;
   the device signs position 1 at balance 1,000,000 and position 2 paying 500,000 out.
2. `gap_is_exactly_parent_validity`: what the receiver lacks is the parent's `Valid`, nothing more:
   with it, acceptance gives `Valid`. The guarantee, apart from any mechanism.
3. `carry_gives_valid`: a step proof that verifies its parent's proof (sound recursion) gives
   `Valid` to that receiver, binding the parent only through `parent_claim_ref`; no hash of proof
   bytes enters.
4. `honest_chain_is_carried`: non-vacuity; a funded chain is accepted with the parent check.
-/

namespace CoreAcceptance

/-- With no funding source, every `Valid` state holds nothing. -/
theorem no_funding_valid_zero {p : Nat} {s : State}
    (h : Valid (fun _ => none) p s) : s.bal = 0 := by
  induction h with
  | activate => rfl
  | @advance p pre op post _ step ih =>
    cases op with
    | debit a =>
      obtain ⟨hle, rfl⟩ := step
      simp only [] at ih ⊢
      omega
    | credit src =>
      obtain ⟨a, hf, _, _⟩ := step
      cases hf

def noFunding : Nat → Option Nat := fun _ => none
def keyOf : Nat → Nat := id
/-- The device's opening claim: a balance no transition produced. -/
def opening : Env := .mk 7 1 ⟨1000000, []⟩ none 7
/-- The device's next claim: an exact debit of 500,000 from the opening claim's state. -/
def payment : Env := .mk 7 2 ⟨500000, []⟩ (some opening) 7

theorem payment_accepted_without_parent_proof : AcceptNoParent noFunding keyOf payment := by
  refine ⟨rfl, Or.inr ⟨opening, rfl, rfl, rfl, .debit 500000, ?_, rfl⟩, ?_⟩
  · show 500000 ≤ 1000000
    decide
  · intro par h
    cases h
    exact ⟨rfl, rfl⟩

theorem payment_not_valid : ¬ ∃ p, Valid noFunding p payment.post := by
  rintro ⟨p, h⟩
  have := no_funding_valid_zero h
  simp [payment, Env.post] at this

theorem fresh_receiver_without_parent_proof_accepts_invalid :
    ∃ (funding : Nat → Option Nat) (k : Nat → Nat) (e : Env),
      AcceptNoParent funding k e ∧ ¬ ∃ p, Valid funding p e.post :=
  ⟨noFunding, keyOf, payment, payment_accepted_without_parent_proof, payment_not_valid⟩

/-- The opening claim itself is no Core step: no proof of it exists, with or without recursion. -/
theorem opening_not_step_proved : ¬ StepProved noFunding opening := by
  rintro (⟨_, _, op, hop⟩ | ⟨par, h, _⟩)
  · cases op with
    | debit a =>
      obtain ⟨_, h⟩ := hop
      simp [opening, Env.post, empty] at h
    | credit src =>
      obtain ⟨a, hf, _⟩ := hop
      cases hf
  · cases h

theorem gap_is_exactly_parent_validity {funding : Nat → Option Nat} {k : Nat → Nat} {e : Env}
    (h : AcceptNoParent funding k e)
    (hpar : ∀ par, e.parent = some par → Valid funding par.position par.post) :
    Valid funding e.position e.post := by
  obtain ⟨_, step, _⟩ := h
  rcases step with ⟨_, hpos, op, hop⟩ | ⟨par, hp, _, hpos, op, hop⟩
  · rw [hpos]
    exact Valid.advance Valid.activate hop
  · rw [hpos]
    exact Valid.advance (hpar par hp) hop

theorem carry_gives_valid {funding : Nat → Option Nat} {e : Env}
    (h : Carry funding e) : Valid funding e.position e.post := by
  induction h with
  | first _ hpos hop =>
    rw [hpos]
    exact Valid.advance Valid.activate hop
  | next _ hpos _ hop ih =>
    rw [hpos]
    exact Valid.advance ih hop

theorem accept_with_parent_gives_valid {funding : Nat → Option Nat} {k : Nat → Nat} {e : Env}
    (h : AcceptWithParent funding k e) : Valid funding e.position e.post :=
  carry_gives_valid h.2

/-- The counterexample is refused once the step proof verifies its parent's proof. -/
theorem payment_refused_with_parent_proof : ¬ AcceptWithParent noFunding keyOf payment := by
  intro h
  exact payment_not_valid ⟨_, accept_with_parent_gives_valid h⟩

/-- Non-vacuity: source 0 funds 1,000,000; position 1 credits it, position 2 pays 500,000 out. -/
def funded : Nat → Option Nat := fun s => if s = 0 then some 1000000 else none
def honestOpening : Env := .mk 7 1 ⟨1000000, [0]⟩ none 7
def honestPayment : Env := .mk 7 2 ⟨500000, [0]⟩ (some honestOpening) 7

theorem honest_chain_is_carried : AcceptWithParent funded keyOf honestPayment := by
  have h1 : Carry funded honestOpening :=
    Carry.first (op := .credit 0) rfl rfl ⟨1000000, rfl, by simp [empty], rfl⟩
  exact ⟨rfl, Carry.next (op := .debit 500000) rfl rfl h1 ⟨by decide, rfl⟩⟩

end CoreAcceptance
