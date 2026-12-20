/-!
# Core's economic validity, and what a receiver that never saw the payer checks

Source: `dsm_client/deterministic_state_machine/dsm/src` at 6d3f76175 plus the `parent_claim_ref`
amendment of CLAUDE.md section 3.

* `State`, `CoreStep`: Core's per-step predicate, `advance_validated` (`economic/lineage.rs:1054`):
  a debit needs the balance (`write_set.rs`, insufficient balance refused) and leaves the exact
  difference; a credit needs an authenticated funding source of that amount
  (`verify_transition_provenance`, `lineage.rs` ~1275, `provenance.rs`) that the state has not
  consumed, and records its consumption. Every credit kind Core has (peer debit, authorized
  issuance, reserve release, offline) is a credit from a source in `funding`.
* `Valid`: Core's `ValidatedEconomicRoot` (`lineage.rs:97`). Its only constructors are `activate`
  (`lineage.rs:759`, position 0, the empty root) and `advance_validated`, which takes a
  `&ValidatedEconomicRoot` of the predecessor (`lineage.rs:1055`, `1074`). `Valid p s` is exactly
  "s descends through valid transitions from a valid starting state" (CLAUDE.md section 2).
* `Env`: a signed claim. `parent` is `parent_claim_ref`. The hash is modelled as ideal: `parent`
  holds the previous envelope itself, so two envelopes with the same reference are equal.
  `signer` is the key that produced the signature; `sigOK` is ideal signature verification under
  the device's key (`claim_envelope.rs`, `DevID = H(AK ‖ AttA)`). Nothing is assumed about either
  primitive beyond being ideal: no collision, no forgery.
* `admitted`: what a storage member checks before keeping a claim at `K_root`
  (`owned_cell.rs:451-456`, `register.rs:87-98`): the claim names the cell and verifies under the
  device's key. Nothing economic; `owned_cell::tests::a_register_keeps_a_signed_opening_claim_\
  whatever_root_it_names` checks this on the code.
-/

namespace CoreAcceptance

/-- One asset's balance and the funding sources this state has consumed. -/
structure State where
  bal : Nat
  consumed : List Nat
  deriving DecidableEq, Repr

/-- Position 0's canonical empty root (`empty_economic_root`, `economic/tree.rs:98`). -/
def empty : State := ⟨0, []⟩

inductive Op where
  | debit (amount : Nat)
  | credit (source : Nat)
  deriving DecidableEq, Repr

/-- Core's predicate for one step. `funding id` is the amount of the authenticated source `id`,
or `none` if no such source exists; what Core's provenance resolver accepts. -/
def CoreStep (funding : Nat → Option Nat) : State → Op → State → Prop
  | pre, .debit a, post => a ≤ pre.bal ∧ post = ⟨pre.bal - a, pre.consumed⟩
  | pre, .credit s, post =>
      ∃ a, funding s = some a ∧ s ∉ pre.consumed ∧ post = ⟨pre.bal + a, s :: pre.consumed⟩

/-- `ValidatedEconomicRoot`: built only by `activate` and `advance_validated`. -/
inductive Valid (funding : Nat → Option Nat) : Nat → State → Prop where
  | activate : Valid funding 0 empty
  | advance {p pre op post} :
      Valid funding p pre → CoreStep funding pre op post → Valid funding (p + 1) post

/-- A signed claim; `parent` is `parent_claim_ref` under an ideal hash. -/
inductive Env where
  | mk (device position : Nat) (post : State) (parent : Option Env) (signer : Nat)

namespace Env
def device : Env → Nat | mk d _ _ _ _ => d
def position : Env → Nat | mk _ p _ _ _ => p
def post : Env → State | mk _ _ s _ _ => s
def parent : Env → Option Env | mk _ _ _ r _ => r
def signer : Env → Nat | mk _ _ _ _ k => k
end Env

/-- Ideal verification under the device's key: `keyOf d` is device `d`'s authority key. -/
def sigOK (keyOf : Nat → Nat) (e : Env) : Prop := e.signer = keyOf e.device

/-- What a storage member checks before keeping `e` at its `K_root(G, DevID, q)`. -/
def admitted (keyOf : Nat → Nat) (e : Env) : Prop := sigOK keyOf e

/-- The step's own proof, without a parent proof inside: a sound proof that this step is a Core
step from the state its parent claim names. At position 1 the parent is none and the step starts
at the empty root (`parent_claim_ref` is 32 zero bytes there). -/
def StepProved (funding : Nat → Option Nat) (e : Env) : Prop :=
  (e.parent = none ∧ e.position = 1 ∧ ∃ op, CoreStep funding empty op e.post) ∨
  (∃ par, e.parent = some par ∧ par.device = e.device ∧ e.position = par.position + 1 ∧
    ∃ op, CoreStep funding par.post op e.post)

/-- A receiver with no previous knowledge of the device (CLAUDE.md section 7), with no parent proof
check. It is given more than the design gives it: it also checks the parent claim's signature and
that a member admitted it. -/
def AcceptNoParent (funding : Nat → Option Nat) (keyOf : Nat → Nat) (e : Env) : Prop :=
  sigOK keyOf e ∧ StepProved funding e ∧
  ∀ par, e.parent = some par → sigOK keyOf par ∧ admitted keyOf par

/-- A step proof that also verifies its parent's proof, under ideal (sound) recursion: a proof of
`e` exists only if `e` is a Core step from its parent claim's state and its parent has one. -/
inductive Carry (funding : Nat → Option Nat) : Env → Prop where
  | first {e op} : e.parent = none → e.position = 1 → CoreStep funding empty op e.post →
      Carry funding e
  | next {e par op} : e.parent = some par → e.position = par.position + 1 →
      Carry funding par → CoreStep funding par.post op e.post → Carry funding e

def AcceptWithParent (funding : Nat → Option Nat) (keyOf : Nat → Nat) (e : Env) : Prop :=
  sigOK keyOf e ∧ Carry funding e

end CoreAcceptance
