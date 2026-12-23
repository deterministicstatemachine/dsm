import CoreAcceptance.Model
import CoreAcceptance.Theorems
import CoreAcceptance.Transition

/-!
# A realized trade's result, and the trade it must follow from

`Transition.lean` takes each resolved run as the outcome Core derived (its hypothesis `hres`). Here the
run is instead exactly what `rv_resolved` checks (`research/leanvm_econ/guests/econ_resolved.py`, at
028b6ad29): P's void root the parent's root, and the root installed the parent's or, when the
prover's hint `rv_real` says so, P's realize root. No settlement is read.

1. `todays_run_carries_a_false_root`: that rule admits a carry a fresh receiver verifies whose root
   is `Valid` at no position, and Core's own step for the payment after it holds. Every credit of the
   history but the invented one is funded. The same construction on the real programs and nodes is
   the test in `probe_false_trade_result.patch` (2026-12-22).
2. `BoundRun`: the change. A realized root is installed only as the statement of a trade proof: the
   trader's side opened from the `E` that P names, folded from the parent's root.
3. `bound_run_valid`: with it every verified carry is `Valid`, given that a proven trade's vault side
   is a funding source Core authenticates (`hvault`).

`hvault` is the vault side's own acceptance: its proven chain and its successor cell, which decides
whether the trade is the one that landed. It is a named hypothesis and is not claimed from the trade proof.
-/

namespace CoreAcceptance.TradeBinding

open CoreAcceptance CoreAcceptance.Transition

/-- What `rv_resolved` reads of P (`Precommit`, `econ_resolved_program.rs`), ideal. -/
structure Precommit where
  external : Nat
  realizeRoot : State
  voidRoot : State

/-- `rv_resolved`'s run as the program checks it: `real` is the prover's hint. -/
def TodayRun (o : StepOut State) : Prop :=
  o.position = o.positionPrev + 1 ∧ ∃ (p : Precommit) (real : Bool),
    p.voidRoot = o.rootPrev ∧ o.root = if real then p.realizeRoot else o.rootPrev

/-! ## 1: today's rule carries a root no valid history reached -/

/-- The register's first step: an honest credit of 1,000,000 of asset 0 (`Theorems.received`). -/
def honest : StepOut State := ⟨1, 2, State.empty, received, 0, 1, 9, 4, true⟩

/-- The balance the trader writes into P: 7,000,000, from no trade. -/
def invented : State := { received with bal := fun a => if a = 0 then 7000000 else 0 }

/-- The position after it: P's void root the honest root, its realize root the invented one. -/
def falseTrade : StepOut State := ⟨1, 2, received, invented, 1, 2, 9, 0, false⟩

def today : StepPrograms State where
  rel := fun p o => p = .esCredit ∧ o = honest
  emptyRoot := State.empty
  succ := by rintro _ _ ⟨-, rfl⟩; rfl
  first := by rintro _ _ ⟨-, rfl⟩ -; exact ⟨rfl, rfl⟩
  resolved := TodayRun
  resolvedSucc := fun _ h => h.1

/-- The payer whose debit funds the first credit, as a carry owing nothing. -/
def sourceCarry : Stmt State := ⟨3, 1, 9, 11, 12, State.empty, State.empty, 0, 0, 0, 0, 0, 0, 0, 0, 0⟩

def honestCarry : Stmt State := ⟨3, 1, 9, 1, 2, State.empty, received, 7, 4, 0, 11, 4, 0, 0, 0, 0⟩
def falseCarry : Stmt State := ⟨3, 2, 9, 1, 2, received, invented, 0, 0, 0, 11, 13, 0, 0, 0, 0⟩

theorem false_trade_is_todays_run : TodayRun falseTrade :=
  ⟨rfl, ⟨0, invented, received⟩, true, rfl, rfl⟩

/-- With the credit's source carry proved, the false position's carry is proved. -/
theorem false_carry_proved {RR : Stmt State → Prop}
    (hsrc : Proved today 7 RR sourceCarry) : Proved today 7 RR falseCarry := by
  have h1 : Proved today 7 RR honestCarry :=
    Proved.transition (kids := [⟨sourceCarry, 21⟩])
      (by intro k hk; simp at hk; subst hk; exact hsrc)
      ⟨.esCredit, honest, ⟨rfl, rfl⟩, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
        fun _ => ⟨rfl, rfl, rfl⟩, by simp [honest],
        1, some sourceCarry, (9, 11, 12, 1, 0), (0, 0), Or.inr ⟨0, ⟨sourceCarry, 21⟩, rfl, rfl⟩,
        by simp [transitionFacts, mergeFacts, sourceCarry]⟩
  exact Proved.resolved (kids := [⟨honestCarry, 13⟩])
    (by intro k hk; simp at hk; subst hk; exact h1)
    ⟨falseTrade, false_trade_is_todays_run, 0, ⟨honestCarry, 13⟩, rfl,
      ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem debited_le (b : Asset → Nat) (a : Asset) (v : Nat) (x : Asset) :
    setBal b a (b a - v) x ≤ b x := by
  unfold setBal; split
  · rename_i e; subst e; exact Nat.sub_le _ _
  · exact Nat.le_refl _

/-- Holding is bounded by the one source: 1,000,000 of asset 0 until it is consumed, nothing else. -/
theorem held_bounded {G : Genesis} {D : DevId} {p : Nat} {s : State}
    (h : Valid funded G D p s) :
    s.bal 0 ≤ (if s.consumed source then 1000000 else 0) ∧ ∀ a, a ≠ 0 → s.bal a = 0 := by
  induction h with
  | activate => simp [State.empty]
  | @advance p pre op post _ step ih =>
    obtain ⟨h0, hn⟩ := ih
    cases op <;> simp only [CoreStep] at step
    case transferOut a v _ _ _ =>
      obtain ⟨_, _, _, rfl⟩ := step
      exact ⟨Nat.le_trans (debited_le _ _ _ _) h0,
        fun x hx => Nat.le_zero.mp (hn x hx ▸ debited_le pre.bal a v x)⟩
    case transferIn a v src =>
      obtain ⟨_, ⟨rfl, rfl, rfl⟩, hc, rfl⟩ := step
      rw [hc] at h0
      refine ⟨by simp [setBal, setTrue] at *; omega, fun x hx => by simp [setBal, hx, hn x hx]⟩
    case burn a v _ =>
      obtain ⟨_, _, _, rfl⟩ := step
      exact ⟨Nat.le_trans (debited_le _ _ _ _) h0,
        fun x hx => Nat.le_zero.mp (hn x hx ▸ debited_le pre.bal a v x)⟩
    case createToken => have := step.2.2.2.2.2.1.1; simp [source] at this
    case faucet =>
      obtain ⟨⟨hs, _⟩, ⟨g, hg⟩, _⟩ := step; rw [hs] at hg; simp [source] at hg
    case sofiSetup => obtain ⟨_, rfl⟩ := step; exact ⟨h0, hn⟩
    case vaultCreate _ aa va ab vb =>
      obtain ⟨hlt, _, hvb, _, hle, _⟩ := step
      have := hn ab (Nat.ne_of_gt (Nat.lt_of_le_of_lt (Nat.zero_le _) hlt)); omega
    case escrowCreate _ a st =>
      obtain ⟨_, _, _, rfl⟩ := step
      exact ⟨Nat.le_trans (debited_le _ _ _ _) h0,
        fun x hx => Nat.le_zero.mp (hn x hx ▸ debited_le pre.bal a st x)⟩
    case unload =>
      obtain ⟨_, ⟨hs, _⟩, ⟨b, hb⟩, _⟩ := step; rw [hs] at hb; simp [source] at hb
    case sofiVoid => rw [step]; exact ⟨h0, hn⟩
    case sofiSwap => have := step.2.2.2.2.1.1; simp [source] at this
    case sofiClose => have := step.2.2.1.1; simp [source] at this
    case sofiRelease => have := step.2.1.1; simp [source] at this

/-- **Today's rule.** A carry the fresh receiver verifies at position 2, with the credit before it
funded, whose root no valid history reaches; and Core's own step of the 500,000 payment after it
holds, from a root the receiver takes from that carry. -/
theorem todays_run_carries_a_false_root {RR : Stmt State → Prop}
    (hsrc : Proved today 7 RR sourceCarry) :
    VerifiedCarry today 7 RR falseCarry 1 2 2 ∧
    CoreStep funded payerG payer 1 State.empty (.transferIn 0 1000000 source) received ∧
    CoreStep funded payerG payer 3 falseCarry.root payment (after invented) ∧
    (¬ ∃ p, Valid funded payerG payer p falseCarry.root) ∧
    ¬ ∃ p, Valid funded payerG payer p (after invented) := by
  refine ⟨⟨rfl, rfl, rfl, rfl, rfl, false_carry_proved hsrc⟩,
    ⟨by decide, ⟨rfl, rfl, rfl⟩, rfl, rfl⟩, ⟨rfl, by decide, by decide, rfl⟩, ?_, ?_⟩
  · rintro ⟨p, hv⟩
    have h := (held_bounded hv).1
    simp [falseCarry, invented, received, setTrue] at h
  · rintro ⟨p, hv⟩
    have h := (held_bounded hv).1
    simp [after, invented, received, setTrue, setBal] at h

/-! ## 2-3: the realized root taken from the trade it follows from -/

/-- What a trade proof states: the `E` it opened, the trader's position and root before, and the root
its side folds to; `op` is the settlement opened (its amounts the vault steps'). -/
structure Trade where
  external : Nat
  position : Nat
  rootPrev : State
  realizeRoot : State
  op : Op

/-- The trader's effect, which the proof checks from the opened settlement: Core's step but for its
funding source, the vault's side. Quantifying the environment of sources is what leaves it out. -/
def TraderEffect (G : Genesis) (D : DevId) (t : Trade) : Prop :=
  ∃ env : Env, CoreStep env G D t.position t.rootPrev t.op t.realizeRoot

/-- The run after the change: void keeps the root; a realized root is a proven trade's, of the `E` P
names, from the parent's root at this position. -/
def BoundRun (TradeProved : Trade → Prop) (o : StepOut State) : Prop :=
  o.position = o.positionPrev + 1 ∧ ∃ p : Precommit, p.voidRoot = o.rootPrev ∧
    (o.root = o.rootPrev ∨ ∃ t, TradeProved t ∧ t.external = p.external ∧ t.position = o.position ∧
      t.rootPrev = o.rootPrev ∧ t.realizeRoot = p.realizeRoot ∧ o.root = p.realizeRoot)

/-- **The change.** With the realized root bound to a proven trade, every verified carry is `Valid`,
given each proven trade's vault side is a source Core authenticates (`hvault`; per trade). -/
theorem bound_run_valid {S : StepPrograms State} {TradeProved : Trade → Prop} {actParent : Nat}
    {RR : Stmt State → Prop} {env : Env} {G : Genesis} {D : DevId} {s : Stmt State} {g d q : Nat}
    (hempty : S.emptyRoot = State.empty)
    (hstep : ∀ p o, S.rel p o → o.genesis = g → o.device = d →
      ∃ op, CoreStep env G D o.position o.rootPrev op o.root)
    (hrun : ∀ o, S.resolved o → BoundRun TradeProved o)
    (hvault : ∀ t, TradeProved t → CoreStep env G D t.position t.rootPrev t.op t.realizeRoot)
    (h : VerifiedCarry S actParent RR s g d q) : Valid env G D q s.root := by
  refine receiver_valid hempty hstep ?_ h
  intro o ho _ _
  obtain ⟨_, p, _, hroot | ⟨t, ht, _, hpos, hprev, hreal, hroot⟩⟩ := hrun o ho
  · exact ⟨.sofiVoid, hroot⟩
  · have hc := hvault t ht
    rw [hpos, hprev, hreal, ← hroot] at hc
    exact ⟨t.op, hc⟩

/-- The false position is no bound run, whatever trades are proven with the trader's effect checked
and a vault side the sources authenticate. -/
theorem false_trade_refused {TradeProved : Trade → Prop}
    (hvault : ∀ t, TradeProved t →
      CoreStep funded payerG payer t.position t.rootPrev t.op t.realizeRoot) :
    ¬ BoundRun TradeProved falseTrade := by
  rintro ⟨_, p, _, hroot | ⟨t, ht, _, hpos, hprev, hreal, hroot⟩⟩
  · have := congrArg (fun s => s.bal 0) hroot
    simp [falseTrade, invented, received, setBal, State.empty] at this
  · have hc := hvault t ht
    rw [hpos, hprev, hreal, ← hroot] at hc
    have hv1 : Valid funded payerG payer 1 received :=
      Valid.advance (op := .transferIn 0 1000000 source) Valid.activate
        ⟨by decide, ⟨rfl, rfl, rfl⟩, rfl, rfl⟩
    have h := (held_bounded (Valid.advance hv1 hc)).1
    simp [falseTrade, invented, received, setTrue] at h

end CoreAcceptance.TradeBinding
