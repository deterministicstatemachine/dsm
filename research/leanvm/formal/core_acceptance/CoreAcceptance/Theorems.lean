import CoreAcceptance.Model

/-!
# Theorems

Two parts, kept apart as CLAUDE.md requires:
* **Core by itself** (`NativeChecks`): every check a receiver that never saw the payer runs
  natively on the design under review (no kept state, no history, no earlier proof), including
  `advance_validated` at q.
* **The proof operation under review** (`Carried`): what a step proof that verifies its parent's
  proof supplies under sound recursion: that the step's predecessor root is `Valid`.

Results:
1. `core_alone_accepts_invalid`: with every native check satisfied and ideal primitives, a
   receiver accepts the payer's step at position 2 whose resulting state is `Valid` at no position.
   No funding source exists anywhere; the payer signed position 1 with a balance of 1,000,000 and
   pays 500,000 to the payee at position 2. Every signature is made by its own key's holder.
2. `opening_is_no_core_step`: the payer's position 1 is not a Core step from the empty root.
3. `gap_is_predecessor_validity`: the native checks plus the predecessor's validity give `Valid`;
   that one fact is the whole missing guarantee (the guarantee, apart from any mechanism).
4. `carried_gives_valid`, `with_parent_accepts_only_valid`: the parent-verifying proof supplies
   it; the counterexample is refused under it.
5. `honest_world_accepted`: non-vacuity; the same construction with a funded opening credit
   passes every native check and is carried.

Cumulative validity is the conclusion of these theorems and an input to none, except where it is
the proof operation's supplied fact (3, 4), which is what is under review.
-/

namespace CoreAcceptance

/-! ## Core by itself admits no value without a source -/

theorem setBal_zero {b : Asset → Nat} (hb : ∀ x, b x = 0) (a : Asset) (v : Nat) (hv : v = 0) :
    ∀ x, setBal b a v x = 0 := by
  intro x; unfold setBal; split <;> simp [hb, hv]

/-- With no authenticated source, every `Valid` state holds nothing of any asset. -/
theorem no_source_nothing_held {G : Genesis} {D : DevId} {p : Nat} {s : State}
    (h : Valid ⟨fun _ _ _ => False⟩ G D p s) : ∀ a, s.bal a = 0 := by
  induction h with
  | activate => intro _; rfl
  | @advance p pre op post _ step ih =>
    cases op <;> simp only [CoreStep] at step
    case transferOut a v _ _ _ =>
      obtain ⟨_, hv, hle, rfl⟩ := step
      have := ih a; omega
    case transferIn => exact step.2.1.elim
    case burn a v _ =>
      obtain ⟨_, hv, hle, rfl⟩ := step
      have := ih a; omega
    case createToken => exact step.2.2.2.2.2.1.elim
    case faucet => exact step.1.elim
    case sofiSetup =>
      obtain ⟨_, rfl⟩ := step; exact ih
    case vaultCreate _ aa va _ _ =>
      obtain ⟨_, hva, _, hle, _⟩ := step
      have := ih aa; omega
    case escrowCreate _ a st =>
      obtain ⟨hst, hle, _⟩ := step
      have := ih a; omega
    case unload => exact step.2.1.elim
    case sofiVoid => rw [step]; exact ih
    case sofiSwap => exact step.2.2.2.2.1.elim
    case sofiClose => exact step.2.2.1.elim
    case sofiRelease => exact step.2.1.elim

/-! ## The construction, for any opening state -/

def payerG : Genesis := ⟨8, betaNetwork⟩
def payer : DevId := ⟨7, 70⟩
def payeeG : Genesis := ⟨10, betaNetwork⟩
def payee : DevId := ⟨9, 90⟩
def payment : Op := .transferOut 0 500000 payee payeeG true

def authority : AuthorityEvidence :=
  ⟨payerG, ⟨5, 8⟩, ⟨[payer], 5⟩, 7, 70⟩
def successor : Successor := ⟨3, 4, payee, payment, 6, 7⟩
def contact : Contact := ⟨7, payerG, payer, 3, 4⟩
def wire : Wire := ⟨payment, 7, payer, payee, 4, successor.tip, 7⟩

/-- The resulting state of the payment from `s1`. -/
def after (s1 : State) : State := { s1 with bal := setBal s1.bal 0 (s1.bal 0 - 500000) }

def opening (s1 : State) : Claim := .mk payerG payer 1 s1 0 pinnedSet 7 70 none 7
def next (s1 : State) : Claim := .mk payerG payer 2 (after s1) 0 pinnedSet 7 70 (some (opening s1)) 7
def manifest (s1 : State) : Manifest := ⟨s1, after s1, successor, authority⟩

/-- What the payer delivers: its claim at each position, first at the leader and at the two
further seats of its cell; nothing anywhere else. -/
def storage (s1 : State) : Storage := fun cell i =>
  if cell.G = payerG ∧ cell.D = payer ∧ i.val < 3 then
    (if cell.position = 1 then [opening s1] else if cell.position = 2 then [next s1] else [])
  else []

theorem storage_members_admit (s1 : State) : MembersAdmit (storage s1) := by
  intro cell i c hc
  unfold storage at hc
  split at hc
  · rename_i h
    obtain ⟨hg, hd, _⟩ := h
    split at hc
    · rename_i hp
      simp only [List.mem_singleton] at hc
      subst hc
      exact ⟨hg.symm, hd.symm, hp.symm, rfl, rfl⟩
    · split at hc
      · rename_i _ hp
        simp only [List.mem_singleton] at hc
        subst hc
        exact ⟨hg.symm, hd.symm, hp.symm, rfl, rfl⟩
      · simp at hc
  · simp at hc

theorem final_at (s1 : State) (q : Nat) (pr : State) (c : Claim)
    (hq : q = 1 ∧ c = opening s1 ∨ q = 2 ∧ c = next s1) :
    Final (storage s1) ⟨payerG, payer, q, pr⟩ c := by
  rcases hq with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
  · exact ⟨⟨rfl, rfl, rfl, rfl, rfl⟩, by simp [storage], by simp [storage], by simp [storage]⟩
  · exact ⟨⟨rfl, rfl, rfl, rfl, rfl⟩, by simp [storage], by simp [storage], by simp [storage]⟩

/-- Every native check holds for any opening state that holds 500,000 of asset 0. -/
theorem native_checks_hold (env : Env) (s1 : State) (h : 500000 ≤ s1.bal 0) :
    NativeChecks env (storage s1) contact payee payeeG wire (next s1) (manifest s1) s1
      (some (opening s1)) := by
  refine ⟨rfl, ⟨0, 500000, true, rfl⟩, rfl, rfl, rfl, rfl,
    ⟨rfl, rfl, rfl, List.mem_singleton.mpr rfl, rfl⟩, rfl, rfl, rfl, rfl, rfl,
    final_at s1 2 s1 _ (Or.inr ⟨rfl, rfl⟩), rfl, rfl, rfl, rfl, rfl, rfl,
    ⟨rfl, by decide, h, rfl⟩, rfl, ?_, ?_⟩
  · intro pc hpc
    cases hpc
    exact ⟨⟨rfl, rfl⟩, rfl, rfl, rfl, rfl, rfl, rfl,
      ⟨State.empty, final_at s1 1 State.empty _ (Or.inl ⟨rfl, rfl⟩)⟩⟩
  · intro h; cases h

/-! ## 1-2: Core by itself accepts a state no valid history reached -/

def noSource : Env := ⟨fun _ _ _ => False⟩
/-- The opening state the payer signed: 1,000,000 of asset 0, from nowhere. -/
def fabricated : State := { State.empty with bal := fun a => if a = 0 then 1000000 else 0 }

theorem core_alone_accepts_invalid :
    MembersAdmit (storage fabricated) ∧
    NativeChecks noSource (storage fabricated) contact payee payeeG wire (next fabricated)
      (manifest fabricated) fabricated (some (opening fabricated)) ∧
    ¬ ∃ p, Valid noSource payerG payer p (next fabricated).postRoot := by
  refine ⟨storage_members_admit _, native_checks_hold _ _ (by decide), ?_⟩
  rintro ⟨p, hv⟩
  have := no_source_nothing_held hv 0
  simp [next, Claim.postRoot, after, setBal, fabricated] at this

theorem opening_is_no_core_step :
    ¬ ∃ op, CoreStep noSource payerG payer 1 State.empty op fabricated := by
  rintro ⟨op, h⟩
  have hv : Valid noSource payerG payer 1 fabricated := Valid.advance Valid.activate h
  have := no_source_nothing_held hv 0
  simp [fabricated] at this

/-! ## 3-4: the missing guarantee, and the proof operation that supplies it -/

theorem gap_is_predecessor_validity {env : Env} {st : Storage} {ct : Contact} {B : DevId}
    {BG : Genesis} {w : Wire} {c : Claim} {m : Manifest} {rootPrev : State}
    {pcl : Option Claim} (h : NativeChecks env st ct B BG w c m rootPrev pcl)
    (hprev : Valid env ct.G ct.D (c.position - 1) rootPrev) :
    Valid env ct.G ct.D c.position c.postRoot := by
  obtain ⟨-, -, -, -, -, -, -, -, -, -, -, -, -, -, -, -, -, -, -, step, -, hpar, hnone⟩ := h
  have hpos : c.position = (c.position - 1) + 1 := by
    cases hp : pcl with
    | none => have := (hnone hp).1; omega
    | some pc => have := (hpar pc hp).2.2.2.2.1; omega
  rw [hpos] at step ⊢
  exact Valid.advance hprev step

/-- What a step proof that verifies its parent's proof supplies, under sound recursion: the
statement's predecessor root is reached from the empty root by Core steps, one per proof. The
economic program's one proof per transition gives it: `Transition.proved_carry_carried`. -/
inductive Carried (env : Env) (G : Genesis) (D : DevId) : Nat → State → Prop where
  | activate : Carried env G D 0 State.empty
  | step {p pre op post} :
      Carried env G D p pre → CoreStep env G D (p + 1) pre op post → Carried env G D (p + 1) post

theorem carried_gives_valid {env : Env} {G : Genesis} {D : DevId} {p : Nat} {s : State}
    (h : Carried env G D p s) : Valid env G D p s := by
  induction h with
  | activate => exact Valid.activate
  | step _ hs ih => exact Valid.advance ih hs

def AcceptWithParent (env : Env) (st : Storage) (ct : Contact) (B : DevId) (BG : Genesis)
    (w : Wire) (c : Claim) (m : Manifest) (rootPrev : State) (pcl : Option Claim) : Prop :=
  NativeChecks env st ct B BG w c m rootPrev pcl ∧ Carried env ct.G ct.D (c.position - 1) rootPrev

theorem with_parent_accepts_only_valid {env : Env} {st : Storage} {ct : Contact} {B : DevId}
    {BG : Genesis} {w : Wire} {c : Claim} {m : Manifest} {rootPrev : State}
    {pcl : Option Claim} (h : AcceptWithParent env st ct B BG w c m rootPrev pcl) :
    Valid env ct.G ct.D c.position c.postRoot :=
  gap_is_predecessor_validity h.1 (carried_gives_valid h.2)

theorem counterexample_refused_with_parent :
    ¬ AcceptWithParent noSource (storage fabricated) contact payee payeeG wire (next fabricated)
      (manifest fabricated) fabricated (some (opening fabricated)) := by
  intro h
  exact core_alone_accepts_invalid.2.2 ⟨_, with_parent_accepts_only_valid h⟩

/-! ## 5: non-vacuity -/

def source : Source := .peerDebit ⟨11, betaNetwork⟩ ⟨12, 120⟩ 1 0
def funded : Env := ⟨fun s a v => s = source ∧ a = 0 ∧ v = 1000000⟩
/-- The opening state an honest credit of 1,000,000 produces. -/
def received : State :=
  { State.empty with bal := setBal State.empty.bal 0 (State.empty.bal 0 + 1000000),
                     consumed := setTrue State.empty.consumed source }

theorem honest_world_accepted :
    AcceptWithParent funded (storage received) contact payee payeeG wire (next received)
      (manifest received) received (some (opening received)) := by
  refine ⟨native_checks_hold _ _ (by decide), ?_⟩
  exact Carried.step (op := .transferIn 0 1000000 source) Carried.activate
    ⟨by decide, ⟨rfl, rfl, rfl⟩, rfl, rfl⟩

end CoreAcceptance
