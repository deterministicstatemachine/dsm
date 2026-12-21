import CoreAcceptance.Model
import CoreAcceptance.Theorems

/-!
# One proof per transition: the economic program's `EconomicTransition`

Pinned: `research/leanvm_econ` on branch `feat/evidence-read-only-needed` (after the proof programs no
transition runs were removed and `feat/mandatory-proof-acceptance`'s resolved SoFi position merged,
2026-12-21), the second program (`GuestVersion::V2`), program IV `82188860f3ac…0a71`, pinned in
`crates/aggregation/src/tests.rs` (`SECOND_PROGRAM_IV`), the SDK's `econ_proof/engine.rs`
(`ECON_PROGRAM_IV`) and Core's `economic/payer_carry.rs` (`ECON_PROGRAM_IV`, checked by
`engine_pinned`). Paths below are under `research/leanvm_econ/` unless they name Core.

Every economic transition is one node of the second program (`EconomicWork::Transition`, node.rs):
its step, its merge, its successor evidence's read in one segment and, for a credit or a faucet
claim, its source fact, in one trace, over its parent carry (none at the register's first step).
There is no other economic node: no facts, merge, discharge, step or segment node, no standalone
debit step. The device's own two signatures (the claim's S1 and the successor evidence's), any
authority evidence, any token policy (in a payment, the carried policy is the unread run
`SR_PAID = 16`, `guests/succ_seg.py`) and the encodings are read by no proof: Core checks them
natively on the current claim (`NativeChecks`, `Model.lean`).

This module models, at the pinned commit:

1. **The witness streams** (`nodePushes`, `guestRead`): what `aggregate_node`'s transition block
   pushes (`crates/aggregation/src/node.rs`, l.661-667 and l.740-849), and the order the guest pops them
   (`crates/aggregation/src/guest.rs`, `ECON_SLOT` l.192-219 and `ec_transition` l.242-357). The step
   program's, the merge's and the successor segment's own streams are each one opaque run here
   (`Run`); their names are disjoint from each other's and from the node's own (`es_`/`cr_`/`sf_`;
   `ef_`/`fx_`/`hx_`/`au_`; `ss_` without `ss_sig`, which the node pushes itself), so only the
   runs' order is read. Results: `guest_reads_node_pushes`, `creation_or_sofi_needs_a_parent`,
   `admitted_flags_name_one_kind`.
2. **The refusals before proving** (`refusal`, node.rs l.775, 808, 833-835; messages l.951-959): `PARENT_MISSING`,
   `AUTHORITY_NOT_INHERITED`, `SOURCE_MISSING`. There is no second path: a refused transition gets
   no proof. Successor evidence of every length the store holds is read in the one segment (runs
   no step reads enter its digests as their chunks' chaining values, `succ_seg.py` `ss_skip`), so
   no refusal names its length. (The reserve step, `reserve::extend`, is taken as given here:
   `Proved.reserve`.)
3. **The statement relation** (`Transition`): the cells `ec_transition` and `ef_carry_of`
   (`guests/econ_final.py`, l.199) write and check, and the second fact
   (`fx_source_fact` l.786, `fx_reserve_fact` l.805). Results: `second_fact_forced`,
   `parent_pick_passes_guest`.
4. **A resolved SoFi position's node** (`ResolvedNode`; `EconomicWork::Resolved`, node.rs l.851-896;
   `ec_resolved`, guest.rs l.365; `rv_resolved`, `guests/econ_resolved.py` l.103-257): over its
   parent carry, `C_q` hashed to the claim the carry states, F naming P at q, P naming the parent's
   register, position, root (its void root) and claim, the root installed the parent's (Void) or
   P's realize root (Realized). The same node for a swap of any number of legs, a close and a
   release: no settlement, `T°`, `B°` or `E`, verdict, F or P signature, vault side, setup or
   finality is read, all Core's when the position is current (the realize root is Core's
   `realize_root(T°, E)`). Its refusal before proving is `RESOLVED_REFUSED` (node.rs l.870, 953),
   or `PARENT_MISSING` when no child is its parent.
5. **What a verified carry gives a receiver** (`proved_carry_chain`, `chain_steps`,
   `proved_carry_carried`, `receiver_valid`): under the two assumptions named below, a carry
   owing nothing is reached from the activation root by one step program run per position, every
   step after the first inheriting the first step's authority fact, a resolved position's run
   among them; with each run being Core's step, that is `Carried`, hence `Valid` (CLAUDE.md §2's
   cumulative result).

## Assumptions (all explicit; no `axiom`)
* **Ideal hashes.** A digest is its preimage, as in `Model.lean`: a fact list's digest
  (`fx_append`) is the list, a fact's digest is the fact.
* **Sound recursion.** A statement whose proof `verify_economic` accepts (`proof.rs` l.118;
  Core's `verified_carry`, `payer_carry.rs` l.326) is `Proved`: its node's relation holds with every
  child's statement itself `Proved`. One node's knowledge soundness is `formal/Statement`'s; across
  recursion levels it is not proved in `formal/` (`formal/README.md`), so it is this hypothesis.
* **The step programs' statements** (`StepPrograms`): the facts about `es_debit`, `es_credit`,
  `es_faucet`, `es_create`, `es_sofi` that the chain theorems read (the position is the one before
  plus one; the activation flag means position 0 and the empty root), and about `rv_resolved` (its
  position the parent's plus one), transcribed from the guest and cited, not proved from the zkDSL
  here. That each step program is Core's step predicate is the hypothesis `hstep` of
  `proved_carry_carried`, and that each resolved run is the outcome Core derived at its position
  (`derive_resolved`: the verdicts selecting Void or Realized, the trader's effect of the swap,
  close or release that gives P's realize root, the vault side funding it) is
  its hypothesis `hres`; each per step, never cumulative. `void_is_core_step` shows a Void run's
  root is a Core step.
-/

namespace CoreAcceptance.Transition

/-! ## Step kinds -/

/-- The kinds of transition (`EconomicStepKind`, node.rs l.76-89): a debit or a burn, a faucet
claim, a credit of a peer's debit, a token creation, a SoFi setup or vault creation. A resolved SoFi
position is not one of them: its node is `ec_resolved`, not `ec_transition` (guest.rs l.214), with
no step program, no merge and no fact list (`ResolvedNode`). -/
inductive StepKind where
  | debit
  | faucet
  | credit
  | create
  | sofi
  deriving DecidableEq, Repr

/-- The step programs `ec_transition` runs (guest.rs l.255-264; `es_step`, `guests/econ_step.py`
l.1530, picks `es_credit` or `es_faucet` on its stream `es_credit`). -/
inductive StepProgram where
  | esDebit
  | esFaucet
  | esCredit
  | esCreate
  | esSofi
  deriving DecidableEq, Repr

/-- The step program of each kind (`EconomicStepKind::hints`, node.rs l.145-161). -/
def StepKind.program : StepKind → StepProgram
  | .debit => .esDebit
  | .faucet => .esFaucet
  | .credit => .esCredit
  | .create => .esCreate
  | .sofi => .esSofi

/-- The node's three kind flags `ec_create`, `ec_sofi`, `ec_debit` (node.rs l.756-758). -/
def StepKind.flags : StepKind → Bool × Bool × Bool
  | .create => (true, false, false)
  | .sofi => (false, true, false)
  | .debit => (false, false, true)
  | .faucet | .credit => (false, false, false)

/-- The step's activation flag, its cell 24, as the step's streams carry it: `es_act`,
`position_prev == 0`, for a debit, a faucet claim and a credit (`vault_step/src/econ_program.rs`
l.238, 294, 423); the constant 0 for a creation and a SoFi step (`guests/econ_create.py` l.394,
`guests/econ_sofi.py` l.572), which push no `es_act`. -/
def StepKind.act (k : StepKind) (first : Bool) : Bool :=
  match k with
  | .create | .sofi => false
  | _ => first

/-- The node's `ec_second` (node.rs l.828-834): a credit's payer carry 1, a faucet claim's RC_n 2,
none 0. -/
def StepKind.second : StepKind → Nat
  | .credit => 1
  | .faucet => 2
  | _ => 0

/-- `ec_transition`'s checks on the flags (guest.rs l.244-254): each a bit, `tc * tf == 0`,
`(tc + tf) * td == 0`; in the binary field `GF(2^128)` the sum of two bits is their XOR. -/
def flagsAdmitted (tc tf td : Bool) : Bool :=
  !(tc && tf) && !(xor tc tf && td)

/-- The step programs the guest's branch on the flags can run (guest.rs l.255-264): `es_create`,
`es_sofi`, `es_debit`, else `es_step`, which is `es_credit` or `es_faucet` by its own stream. -/
def allowed (tc tf td : Bool) (p : StepProgram) : Bool :=
  if tc then p == .esCreate
  else if tf then p == .esSofi
  else if td then p == .esDebit
  else p == .esCredit || p == .esFaucet

/-! ## The witness streams -/

/-- The streams the transition's own code pushes and pops (node.rs l.664-840, guest.rs), and
`run`, which stands for the three opaque runs below in their order. -/
inductive Name where
  | ec_rstep
  | ec_pay
  | ec_create
  | ec_sofi
  | ec_debit
  | ec_extends
  | ss_sig
  | ec_second
  | ec_source
  | run
  deriving DecidableEq, Repr

/-- The runs of streams the node pushes whole (`push_all`, node.rs l.680-689):
* `step p act`: the step program `p`'s streams (`EconomicStepKind::hints`, node.rs l.145-161:
  `debit_hints`, `faucet_hints`, `credit_hints`, `create_hints`, `sofi_hints`), its activation
  flag `act` among them (`StepKind.act`);
* `merge`: `econ_final_program::witness` (`vault_step/src/econ_final_program.rs` l.829) without
  `ef_step`, `ef_step_digest`, `ef_act` (the standalone program's), `ss_sig` (pushed by the node)
  and any `sx_*` (no signature is verified) (node.rs l.812-814, `ss_sig` l.815);
* `successor`: the one segment's streams (`successor_seg_program::Plan::transition`, `hints`)
  without any `sx_*` (node.rs l.820-826, its `ss_sig` l.827). -/
inductive Run where
  | step (p : StepProgram) (act : Bool)
  | merge
  | successor
  deriving DecidableEq, Repr

/-- Whose signature an `ss_sig` entry is: its 3,116 cells (`sig_cells`, node.rs l.745-752),
hinted to the cells a check would write, verified by no proof (node.rs l.746-753, 815, 827; `ss_sig_cells`,
`guests/succ_seg.py` l.2393). -/
inductive SigOf where
  | claim
  | successor
  deriving DecidableEq, Repr

/-- One entry: a bit (`bit`), `g^n` (`count`), a raw value (`F128::from`), a signature's cells,
or a run. -/
inductive Entry where
  | bit (b : Bool)
  | count (n : Nat)
  | value (n : Nat)
  | sig (o : SigOf)
  | run (r : Run)
  deriving DecidableEq, Repr

abbrev Push := Name × Entry

/-- Streams by name, each its entries in the order the guest pops them. -/
abbrev Streams := List (Name × List Entry)

/-- The pushes grouped by stream, the streams in the order of their first push (`Hints::push`,
`crates/aggregation/src/hints.rs`), as `formal/Statement/LeanVmGuestProver.lean`'s `group`. -/
def group (pushes : List Push) : Streams :=
  let names := pushes.foldl (fun ns p => if ns.contains p.1 then ns else ns ++ [p.1]) []
  names.map fun n => (n, (pushes.filter (·.1 == n)).map (·.2))

/-- `hint_witness(name)`: the stream's next entry, and the streams after it. -/
def pop : Streams → Name → Option (Entry × Streams)
  | [], _ => none
  | (m, es) :: st, n =>
    if m = n then
      match es with
      | [] => none
      | e :: es => some (e, (m, es) :: st)
    else (pop st n).map fun (e, st') => (e, (m, es) :: st')

/-- What the node chooses for a transition: its kind; whether it is the register's first step
(`first = position_prev == 0`, node.rs l.760); the parent carry's child index (`ec_extends`,
l.778) and the source's (`ec_source`, l.840). -/
structure Choice where
  kind : StepKind
  first : Bool
  parent : Nat
  source : Nat

/-- **Every push of a transition's node**, in the order `aggregate_node` makes them
(node.rs l.664-665, 756-758, 759, 778, 812-827, 834, 840): the economic slot's two flags (`ec_rstep` 0, `ec_pay` 1), the kind's three,
the step program's run, the parent carry's index unless the step is the first, the merge's run,
the claim's signature cells, the successor segment's run, the successor's signature cells, the
second fact's source kind and, for a credit or a faucet claim, the source's index. -/
def nodePushes (c : Choice) : List Push :=
  let (tc, tf, td) := c.kind.flags
  [(.ec_rstep, .bit false), (.ec_pay, .bit true),
    (.ec_create, .bit tc), (.ec_sofi, .bit tf), (.ec_debit, .bit td),
    (.run, .run (.step c.kind.program (c.kind.act c.first)))] ++
  (if c.first then [] else [(.ec_extends, .count c.parent)]) ++
  [(.run, .run .merge), (.ss_sig, .sig .claim), (.run, .run .successor), (.ss_sig, .sig .successor),
    (.ec_second, .value c.kind.second)] ++
  (if c.kind.second = 0 then [] else [(.ec_source, .count c.source)])

/-- What the guest read: the step program and its activation flag, the parent index it read (none
when the step is the first), the second fact's kind, the source index, and the streams left. -/
structure Reading where
  program : StepProgram
  act : Bool
  parent : Option Nat
  second : Nat
  source : Option Nat
  rest : Streams

/-- **The guest's pops on a transition**, in its order: `ECON_SLOT` (guest.rs l.192-219: `ec_rstep`,
`ec_pay`, each a bit, not both; `ec_pay` runs `ec_transition`), then `ec_transition` (l.242-357):
the flags and their checks, the step program the flags allow, `ec_extends` when the step's
activation flag is 0 (`assert ncg != 1`, `log(xc) < log(ncg)`: a child below `nkids`), the merge
(`ef_carry_of`, which pops the claim's `ss_sig`, `econ_final.py` l.283), the successor segment
(`ss_read`, whose `ss_end` pops the successor's `ss_sig`, `succ_seg.py` l.2184),
`ec_second` (`sk * (sk + 1) * (sk + 2) == 0`), and `ec_source` when it is not 0. `none`: an
assertion fails or a stream runs dry, and there is no proof. -/
def guestRead (nkids : Nat) (st : Streams) : Option Reading := do
  let (.bit rstep, st) ← pop st .ec_rstep | none
  let (.bit pay, st) ← pop st .ec_pay | none
  if rstep && pay then none
  if !pay then none
  let (.bit tc, st) ← pop st .ec_create | none
  let (.bit tf, st) ← pop st .ec_sofi | none
  let (.bit td, st) ← pop st .ec_debit | none
  if !flagsAdmitted tc tf td then none
  let (.run (.step p act), st) ← pop st .run | none
  if !allowed tc tf td p then none
  let (parent, st) ← (if act then pure (none, st) else do
      let (.count xc, st) ← pop st .ec_extends | none
      if nkids = 0 ∨ nkids ≤ xc then none
      pure (some xc, st))
  let (.run .merge, st) ← pop st .run | none
  let (.sig .claim, st) ← pop st .ss_sig | none
  let (.run .successor, st) ← pop st .run | none
  let (.sig .successor, st) ← pop st .ss_sig | none
  let (.value sk, st) ← pop st .ec_second | none
  if !(sk = 0 ∨ sk = 1 ∨ sk = 2) then none
  let (source, st) ← (if sk = 0 then pure (none, st) else do
      let (.count xs, st) ← pop st .ec_source | none
      if nkids = 0 ∨ nkids ≤ xs then none
      pure (some xs, st))
  pure ⟨p, act, parent, sk, source, st⟩

/-- Every stream read to its end. -/
def Streams.drained (st : Streams) : Bool := st.all fun p => p.2.isEmpty

/-- **The guest reads exactly the node's pushes**, for every kind, at the register's first step and
after it: the step program of the kind, its activation flag, the parent index the node chose
(none at the first step), the kind's second fact, the source index for a credit or a faucet
claim, every stream drained. Given the children the node indexes exist, and the step not being a
creation or a SoFi step at the register's first position (`creation_or_sofi_needs_a_parent`). -/
theorem guest_reads_node_pushes (c : Choice) (nkids : Nat)
    (hparent : c.first = false → c.parent < nkids)
    (hsource : c.kind.second ≠ 0 → c.source < nkids)
    (hfirst : c.first = true → c.kind ≠ .create ∧ c.kind ≠ .sofi) :
    ∃ r, guestRead nkids (group (nodePushes c)) = some r ∧
      r.program = c.kind.program ∧ r.act = c.first ∧
      r.parent = (if c.first then none else some c.parent) ∧ r.second = c.kind.second ∧
      r.source = (if c.kind.second = 0 then none else some c.source) ∧ r.rest.drained = true := by
  obtain ⟨k, first, parent, source⟩ := c
  simp only at hparent hsource hfirst
  cases first <;> cases k <;> simp only [StepKind.second, ne_eq] at hsource hfirst <;>
    first
    | exact ((hfirst trivial).1 trivial).elim
    | exact ((hfirst trivial).2 trivial).elim
    | (have hp : ¬ (nkids = 0 ∨ nkids ≤ parent) := by have := hparent rfl; omega
       have hs : ¬ (nkids = 0 ∨ nkids ≤ source) := by have := hsource (by decide); omega
       simp [nodePushes, StepKind.flags, StepKind.program, StepKind.act, StepKind.second, group,
         pop, guestRead, flagsAdmitted, allowed, Streams.drained, -List.all_eq_true, hp, hs])
    | (have hp : ¬ (nkids = 0 ∨ nkids ≤ parent) := by have := hparent rfl; omega
       simp [nodePushes, StepKind.flags, StepKind.program, StepKind.act, StepKind.second, group,
         pop, guestRead, flagsAdmitted, allowed, Streams.drained, -List.all_eq_true, hp])
    | (have hs : ¬ (nkids = 0 ∨ nkids ≤ source) := by have := hsource (by decide); omega
       simp [nodePushes, StepKind.flags, StepKind.program, StepKind.act, StepKind.second, group,
         pop, guestRead, flagsAdmitted, allowed, Streams.drained, -List.all_eq_true, hs])
    | simp [nodePushes, StepKind.flags, StepKind.program, StepKind.act, StepKind.second, group,
         pop, guestRead, flagsAdmitted, allowed, Streams.drained, -List.all_eq_true]

/-- **A creation or a SoFi step proves only over a parent carry.** Their step programs state the
activation flag 0 (`econ_create.py` l.394, `econ_sofi.py` l.572), so the guest reads `ec_extends`,
which the node pushes only after the first step: at `position_prev = 0` the node's pushes do not
read, and `aggregate_node` fails proving. -/
theorem creation_or_sofi_needs_a_parent (c : Choice) (nkids : Nat) (hf : c.first = true)
    (hk : c.kind = .create ∨ c.kind = .sofi) : guestRead nkids (group (nodePushes c)) = none := by
  obtain ⟨k, first, parent, source⟩ := c
  simp only at hf hk
  subst hf
  rcases hk with rfl | rfl <;>
    simp [nodePushes, StepKind.flags, StepKind.program, StepKind.act, StepKind.second, group, pop,
      guestRead, flagsAdmitted, allowed]

/-- **No sixth path.** Flags the guest admits and a step program they allow are one kind's flags and
program: the guest runs no step program but the five kinds', each under its own flags. -/
theorem admitted_flags_name_one_kind (tc tf td : Bool) (p : StepProgram)
    (h : flagsAdmitted tc tf td = true) (hp : allowed tc tf td p = true) :
    ∃ k : StepKind, k.flags = (tc, tf, td) ∧ k.program = p := by
  cases tc <;> cases tf <;> cases td <;> cases p <;>
    simp_all [flagsAdmitted, allowed] <;>
    first
    | exact ⟨.debit, rfl, rfl⟩ | exact ⟨.faucet, rfl, rfl⟩ | exact ⟨.credit, rfl, rfl⟩
    | exact ⟨.create, rfl, rfl⟩ | exact ⟨.sofi, rfl, rfl⟩

/-! ## The refusals before proving -/

/-- A transition's refusals, before proving, with no second path (node.rs l.951-959). -/
inductive Refusal where
  /-- `PARENT_MISSING` (l.775): a step after the first with no parent carry among the children. -/
  | parentMissing
  /-- `AUTHORITY_NOT_INHERITED` (l.808): a step after the first whose parent carry's authority fact
  is not its own (`econ_final_program::inherits`, `econ_final_program.rs` l.316). -/
  | authorityNotInherited
  /-- `SOURCE_MISSING` (l.815-817): a credit or a faucet claim with no source child. -/
  | sourceMissing
  deriving DecidableEq, Repr

/-- The node's refusal, in its order (node.rs l.760-836): `parent` the child the node found
(`find_map`, l.767-775), `inherits` the authority check, `source` the source child named, `nkids`
the children. -/
def refusal (k : StepKind) (first : Bool) (parent : Option Nat) (inherits : Bool)
    (source : Option Nat) (nkids : Nat) : Option Refusal :=
  if !first && parent.isNone then some .parentMissing
  else if !first && !inherits then some .authorityNotInherited
  else if k.second ≠ 0 && (source.all (nkids ≤ ·)) then some .sourceMissing
  else none

/-- A transition the node does not refuse names a source child for a credit or a faucet claim,
and a parent for every step after the first. -/
theorem unrefused_names_its_children {k : StepKind} {first : Bool} {parent : Option Nat}
    {inherits : Bool} {source : Option Nat} {nkids : Nat}
    (h : refusal k first parent inherits source nkids = none) :
    (first = false → parent.isSome ∧ inherits = true) ∧
      (k.second ≠ 0 → ∃ s, source = some s ∧ s < nkids) := by
  unfold refusal at h
  cases first <;> cases parent <;> cases inherits <;> cases source <;>
    simp_all <;> omega

/-! ## The statement relation -/

/-- The economic statement's cells (`claims::EconomicStatement`, `crates/claims/src/lib.rs`
l.85-116; guest.rs l.183-186, two cells a digest after the mark and the position): 0 mark,
1 position, 2 network, 4 genesis, 6 device, 8 root before, 10 root, 12 claim before, 14 proof
before, 20 anchors (a carry's: its step's terms), 24 authority fact, 26 parent, 28 proof, 30 claim,
32 owed, 34 history. Not read by any result here, so not modelled: 16 operation, 18 witness,
22 manifest, 36 keys (zero). Roots are of the type `R`, ideal: under `R := State` a root is its
state (`Model.lean`). -/
structure Stmt (R : Type) where
  mark : Nat
  position : Nat
  network : Nat
  genesis : Nat
  device : Nat
  rootPrev : R
  root : R
  claimPrev : Nat
  proofPrev : Nat
  anchors : Nat
  authority : Nat
  parent : Nat
  proof : Nat
  claim : Nat
  owed : Nat
  history : Nat

/-- A child as the node sees it: its statement, and the statement digest the node rebuilt for it
(`child_pi`, the `cpi` `ec_transition` reads, guest.rs l.310-312). -/
structure Kid (R : Type) where
  stmt : Stmt R
  digest : Nat

/-- A step program's statement, its `out` cells (`econ_step.py` l.321-325): 0 genesis, 2 device,
4 root before, 6 root after, 8 and 9 positions before and after, 20 network, 22 `c_0`, 24 the
activation flag. -/
structure StepOut (R : Type) where
  genesis : Nat
  device : Nat
  rootPrev : R
  root : R
  positionPrev : Nat
  position : Nat
  network : Nat
  c0 : Nat
  act : Bool

/-- What the step programs state, as the chain theorems read it (transcribed, cited, not proved
from the zkDSL here): `rel p o`, the program `p` accepts with the statement `o`. -/
structure StepPrograms (R : Type) where
  rel : StepProgram → StepOut R → Prop
  /-- The activation root (`ES_EMPTY_ROOT`, Core's `empty_economic_root`). -/
  emptyRoot : R
  /-- The position after is the one before plus one, with no carry out of its top digit
  (`add_digits`, `econ_step.py` l.377-380, and each step program's own). -/
  succ : ∀ p o, rel p o → o.position = o.positionPrev + 1
  /-- The activation flag means position 0 and the empty root (`econ_step.py` l.361-365 in
  `es_debit`, l.696 in `es_faucet`, l.1263 in `es_credit`; 0 in `es_create`, `es_sofi`). -/
  first : ∀ p o, rel p o → o.act = true → o.positionPrev = 0 ∧ o.rootPrev = emptyRoot
  /-- `rv_resolved`'s run (`guests/econ_resolved.py`, `rv_resolved`): `resolved o`, a resolved
  position at `o.position` of `o`'s register, from the root `o.rootPrev` to the root `o.root` (Void:
  the same root; Realized: P's realize root, Core's `realize_root(T°, E)`, read from P and not
  recomputed). -/
  resolved : StepOut R → Prop
  /-- Its position is the parent's plus one (F's position read as `q`, l.149, against P's parent
  position `p`, l.116 and l.155). -/
  resolvedSucc : ∀ o, resolved o → o.position = o.positionPrev + 1

/-- `ec_transition`'s checks on the parent carry it extends (guest.rs l.297-310): mark 3 (a carry),
at the step's position before, of the step's network, genesis and device, at the step's root
before, owing nothing. -/
def ParentOk {R : Type} (o : StepOut R) (pv : Stmt R) : Prop :=
  pv.mark = 3 ∧ pv.position = o.positionPrev ∧ pv.network = o.network ∧ pv.genesis = o.genesis ∧
    pv.device = o.device ∧ pv.root = o.rootPrev ∧ pv.owed = 0

/-- A fact the merge's list holds (ideal: a fact is its digest's preimage): the successor
evidence's (`ss_read`'s); a credit's source, the payer's network, genesis, device,
position and terms (`F_src`, `econ_final.py` l.469-482); a faucet claim's reserve fact, here by
its set and generation (`F_res`, l.408-431; its other cells, the release's address, recipient,
position, operation digest and claimant key, are compared the same way). -/
inductive Fact where
  | succ
  | src (network genesis device position terms : Nat)
  | res (network generation : Nat)
  deriving DecidableEq, Repr

/-- The list the merge computes (`ef_carry_of`, `econ_final_program::owed_facts`, `econ_final_program.rs` l.330): the
successor's fact, then a credit's source fact or a faucet claim's reserve fact, from the step's
own statement (`payer`: the credit's payer cells; `reserve`: the faucet claim's). -/
def mergeFacts (p : StepProgram) (payer : Nat × Nat × Nat × Nat × Nat) (reserve : Nat × Nat) :
    List Fact :=
  match p with
  | .esCredit => [.succ, .src payer.1 payer.2.1 payer.2.2.1 payer.2.2.2.1 payer.2.2.2.2]
  | .esFaucet => [.succ, .res reserve.1 reserve.2]
  | _ => [.succ]

/-- The list `ec_transition` closes from the second fact's kind `sk` and the source child
(guest.rs l.325-356): `fx_source_fact` (mark 3, owing nothing; its network, genesis, device,
position and terms, `econ_final.py` l.786-803) or `fx_reserve_fact` (mark 8, owing nothing; its set and
generation, l.805-830); any other `sk` fails `sk * (sk + 1) * (sk + 2) == 0` (l.322).
`none`: an assertion fails. -/
def transitionFacts {R : Type} (sk : Nat) (src : Option (Stmt R)) : Option (List Fact) :=
  if sk = 0 then some [.succ]
  else match src with
    | none => none
    | some c =>
      if sk = 1 then
        if c.mark = 3 ∧ c.owed = 0 then some [.succ, .src c.network c.genesis c.device c.position c.anchors]
        else none
      else if sk = 2 then
        if c.mark = 8 ∧ c.owed = 0 then some [.succ, .res c.network c.position] else none
      else none

/-- **The second fact is the kind's.** The prover names `sk` freely, but the list it closes must be
the merge's (`assert lt[0] == o0`, guest.rs l.355-356): a credit's is the payer's carry owing
nothing, at the payer's position, holding the credit's payer terms; a faucet claim's is a
reserve-lineage carry owing nothing of the claim's set and generation; any other kind's is none. -/
theorem second_fact_forced {R : Type} {p : StepProgram} {payer : Nat × Nat × Nat × Nat × Nat}
    {reserve : Nat × Nat} {sk : Nat} {src : Option (Stmt R)}
    (h : transitionFacts sk src = some (mergeFacts p payer reserve)) :
    (p = .esCredit → sk = 1 ∧ ∃ c, src = some c ∧ c.mark = 3 ∧ c.owed = 0 ∧
        (c.network, c.genesis, c.device, c.position, c.anchors) = payer) ∧
    (p = .esFaucet → sk = 2 ∧ ∃ c, src = some c ∧ c.mark = 8 ∧ c.owed = 0 ∧
        (c.network, c.position) = reserve) ∧
    (p ≠ .esCredit → p ≠ .esFaucet → sk = 0) := by
  obtain ⟨a, b, d, e, f⟩ := payer
  obtain ⟨r1, r2⟩ := reserve
  unfold transitionFacts at h
  by_cases h0 : sk = 0
  · subst h0
    cases p <;> simp_all [mergeFacts]
  · cases src with
    | none => simp_all
    | some c =>
      by_cases h1 : sk = 1
      · subst h1
        by_cases hm : c.mark = 3 ∧ c.owed = 0
        · cases p <;> simp_all [mergeFacts]
        · simp_all
      · by_cases h2 : sk = 2
        · subst h2
          by_cases hm : c.mark = 8 ∧ c.owed = 0
          · cases p <;> simp_all [mergeFacts]
          · simp_all
        · simp_all

/-- **One transition's node** (`ec_transition`, guest.rs l.242-357, and `ef_carry_of`,
`econ_final.py` l.199): a step program run `S.rel p o`; the carry it states: mark 3, owing
nothing (`EconomicKind::Carry`, `owed: [0; 32]`, node.rs l.839-848), the step's position,
register and roots. At the first step (`act`): its claim before Core's activation parent
(`EF_ACT_PARENT`, field 10 of a claim at position 1), its proof before and parent `c_0`. After it:
a child carry passing `ParentOk`, whose claim and proof it takes as its claim and proof before,
whose rebuilt digest is its parent, and whose authority fact is its own (`fa == step[20..21]`,
`econ_final.py` l.365-367; the node states it as the carry's, node.rs l.845). The authority fact at the
first step is the one its hinted values hash to: no authority evidence is read. The merge's fact
list closed by the second fact (`second_fact_forced`). Not modelled: the claim's cells the merge
compares with the step (network, genesis, device, position, root, manifest, field 10), its id, and
the history leaf write, which bind the carry's `claim` and `history` and are read by no result
here. -/
def Transition {R : Type} (S : StepPrograms R) (actParent : Nat) (kids : List (Kid R))
    (out : Stmt R) : Prop :=
  ∃ p o, S.rel p o ∧
    out.mark = 3 ∧ out.owed = 0 ∧ out.position = o.position ∧ out.network = o.network ∧
    out.genesis = o.genesis ∧ out.device = o.device ∧ out.rootPrev = o.rootPrev ∧ out.root = o.root ∧
    (o.act = true → out.claimPrev = actParent ∧ out.proofPrev = o.c0 ∧ out.parent = o.c0) ∧
    (o.act = false → ∃ (i : Nat) (kid : Kid R), kids[i]? = some kid ∧ ParentOk o kid.stmt ∧
        out.claimPrev = kid.stmt.claim ∧ out.proofPrev = kid.stmt.proof ∧
        out.parent = kid.digest ∧ out.authority = kid.stmt.authority) ∧
    ∃ sk src payer reserve, (src = none ∨ ∃ (j : Nat) (kid : Kid R), kids[j]? = some kid ∧ src = some kid.stmt) ∧
      transitionFacts sk src = some (mergeFacts p payer reserve)

/-- The node's parent pick (node.rs l.767-776: kind `Carry`, the step's network, genesis and
device, root `root_prev`, position `position_prev`), with every carry owing nothing (each carry
the program states owes nothing: `Transition`), passes the guest's `ParentOk`; the node does not
check `owed` itself, and need not. -/
theorem parent_pick_passes_guest {R : Type} (o : StepOut R) (pv : Stmt R) (hmark : pv.mark = 3)
    (hnet : pv.network = o.network) (hg : pv.genesis = o.genesis) (hd : pv.device = o.device)
    (hroot : pv.root = o.rootPrev) (hpos : pv.position = o.positionPrev) (howed : pv.owed = 0) :
    ParentOk o pv :=
  ⟨hmark, hpos, hnet, hg, hd, hroot, howed⟩

/-- **A resolved SoFi position's node** (`ec_resolved`, guest.rs l.365; `rv_resolved`,
`guests/econ_resolved.py` l.103-257): a resolved run `S.resolved o` over a child carry passing
`ParentOk` (mark 3 and owing nothing, l.106-108; at P's parent position, l.116 and l.155; of P's
genesis and device, l.153-154; at P's void root, l.180; its network the carry's, l.199-200); the
carry it states: mark 3, owing nothing (l.226, l.241-242), the position, register and roots, the
parent's claim and proof as its claim and proof before (l.205-208), the parent's rebuilt digest its
parent (l.235-236, `cpi`), the parent's authority fact its own (l.233-234). Not modelled: `C_q`'s entry
as the carry's claim and P's parent reference (l.135, l.158-172), the history leaf, which bind the
carry's `claim` and `history` and are read by no result here. Nothing of the settlement is read
(no `T°`, `B°` or `E`): the realized root is P's (l.178, l.188-190), Core's when current. -/
def ResolvedNode {R : Type} (S : StepPrograms R) (kids : List (Kid R)) (out : Stmt R) : Prop :=
  ∃ o, S.resolved o ∧ ∃ (i : Nat) (kid : Kid R), kids[i]? = some kid ∧ ParentOk o kid.stmt ∧
    out.mark = 3 ∧ out.owed = 0 ∧ out.position = o.position ∧ out.network = o.network ∧
    out.genesis = o.genesis ∧ out.device = o.device ∧ out.rootPrev = o.rootPrev ∧ out.root = o.root ∧
    out.claimPrev = kid.stmt.claim ∧ out.proofPrev = kid.stmt.proof ∧ out.parent = kid.digest ∧
    out.authority = kid.stmt.authority

/-! ## What a verified carry gives a receiver -/

/-- **Sound recursion** (an assumption; see the module docstring): the statements whose proofs
verify. A reserve-lineage carry (`rs_step`, `econ_final.py` l.877; `reserve::extend`,
`crates/aggregation/src/reserve.rs` l.81) is taken as given by `ReserveRel`, its mark 8; a
transition's statement holds its relation with every child verified. -/
inductive Proved {R : Type} (S : StepPrograms R) (actParent : Nat) (ReserveRel : Stmt R → Prop) :
    Stmt R → Prop where
  | reserve {s : Stmt R} : ReserveRel s → s.mark = 8 → Proved S actParent ReserveRel s
  | transition {kids : List (Kid R)} {out : Stmt R} :
      (∀ k ∈ kids, Proved S actParent ReserveRel k.stmt) → Transition S actParent kids out →
      Proved S actParent ReserveRel out
  | resolved {kids : List (Kid R)} {out : Stmt R} :
      (∀ k ∈ kids, Proved S actParent ReserveRel k.stmt) → ResolvedNode S kids out →
      Proved S actParent ReserveRel out

/-- A register's carries, by genesis, device, authority fact, position and root: a first step's
from the activation root, stating its authority fact, or a step after an earlier carry of the same
register at the position before and its root, keeping its authority fact. -/
inductive Chain {R : Type} (S : StepPrograms R) : Nat → Nat → Nat → Nat → R → Prop where
  | first {p : StepProgram} {o : StepOut R} (a : Nat) :
      S.rel p o → o.act = true → Chain S o.genesis o.device a o.position o.root
  | next {g d a q : Nat} {r : R} {p : StepProgram} {o : StepOut R} :
      Chain S g d a q r → S.rel p o → o.act = false → o.genesis = g → o.device = d →
      o.positionPrev = q → o.rootPrev = r → Chain S g d a o.position o.root
  | resolved {g d a q : Nat} {r : R} {o : StepOut R} :
      Chain S g d a q r → S.resolved o → o.genesis = g → o.device = d →
      o.positionPrev = q → o.rootPrev = r → Chain S g d a o.position o.root

/-- **A verified carry is a chain**: its register's steps from the activation root, one step
program run per position, every step after the first inheriting the first step's authority fact. -/
theorem proved_carry_chain {R : Type} {S : StepPrograms R} {actParent : Nat}
    {ReserveRel : Stmt R → Prop} {s : Stmt R} (h : Proved S actParent ReserveRel s)
    (hmark : s.mark = 3) : Chain S s.genesis s.device s.authority s.position s.root := by
  induction h with
  | reserve _ h8 => omega
  | @transition kids out _ ht ih =>
    obtain ⟨p, o, hrel, _, _, hpos, _, hg, hd, _, hroot, _, hlater, _⟩ := ht
    rw [hpos, hg, hd, hroot]
    cases hact : o.act with
    | true => exact Chain.first _ hrel hact
    | false =>
      obtain ⟨i, kid, hi, ⟨hm, hq, _, hpg, hpd, hpr, _⟩, _, _, _, hauth⟩ := hlater hact
      have hc := ih kid (List.mem_of_getElem? hi) hm
      rw [hpg, hpd, hq, hpr, ← hauth] at hc
      exact Chain.next hc hrel hact rfl rfl rfl rfl
  | @resolved kids out _ hr ih =>
    obtain ⟨o, hres, i, kid, hi, ⟨hm, hq, _, hpg, hpd, hpr, _⟩, _, _, hpos, _, hg, hd, _, hroot,
      _, _, _, hauth⟩ := hr
    rw [hpos, hg, hd, hroot]
    have hc := ih kid (List.mem_of_getElem? hi) hm
    rw [hpg, hpd, hq, hpr, ← hauth] at hc
    exact Chain.resolved hc hres rfl rfl rfl rfl

/-- The steps of a register from the activation root, by genesis, device, position and root. -/
inductive Steps {R : Type} (S : StepPrograms R) (g d : Nat) : Nat → R → Prop where
  | activate : Steps S g d 0 S.emptyRoot
  | step {q : Nat} {r : R} {p : StepProgram} {o : StepOut R} :
      Steps S g d q r → S.rel p o → o.genesis = g → o.device = d → o.positionPrev = q →
      o.rootPrev = r → Steps S g d o.position o.root
  | resolved {q : Nat} {r : R} {o : StepOut R} :
      Steps S g d q r → S.resolved o → o.genesis = g → o.device = d → o.positionPrev = q →
      o.rootPrev = r → Steps S g d o.position o.root

theorem chain_steps {R : Type} {S : StepPrograms R} {g d a q : Nat} {r : R}
    (h : Chain S g d a q r) : Steps S g d q r := by
  induction h with
  | first a hrel hact =>
    obtain ⟨hq, hr⟩ := S.first _ _ hrel hact
    exact Steps.step Steps.activate hrel rfl rfl hq hr
  | next _ hrel _ hg hd hq hr ih => exact Steps.step ih hrel hg hd hq hr
  | resolved _ hres hg hd hq hr ih => exact Steps.resolved ih hres hg hd hq hr

/-- With each step program run being Core's step (`hstep`, per step), the steps are `Carried`
(`Theorems.lean`). For a debit, `CoreStep`'s `transferable` conjunct is Core's native
`moved_token_policy` check on the current operation, not the debit program's (the carried policy
is the unread run `SR_PAID`, owner 2026-12-21, commit 3e417ae89): `hstep` names whatever
establishes each conjunct. -/
theorem steps_carried {S : StepPrograms State} {env : Env} {G : Genesis} {D : DevId} {g d q : Nat}
    {r : State} (hempty : S.emptyRoot = State.empty)
    (hstep : ∀ p o, S.rel p o → o.genesis = g → o.device = d →
      ∃ op, CoreStep env G D o.position o.rootPrev op o.root)
    (hres : ∀ o, S.resolved o → o.genesis = g → o.device = d →
      ∃ op, CoreStep env G D o.position o.rootPrev op o.root)
    (h : Steps S g d q r) : Carried env G D q r := by
  induction h with
  | activate => rw [hempty]; exact Carried.activate
  | @step q r p o _ hrel hg hd hq hr ih =>
    obtain ⟨op, hcore⟩ := hstep p o hrel hg hd
    rw [S.succ p o hrel, hq, hr] at hcore
    rw [S.succ p o hrel, hq]
    exact Carried.step ih hcore
  | @resolved q r o _ hro hg hd hq hr ih =>
    obtain ⟨op, hcore⟩ := hres o hro hg hd
    rw [S.resolvedSucc o hro, hq, hr] at hcore
    rw [S.resolvedSucc o hro, hq]
    exact Carried.step ih hcore

/-- A Void run (the root before kept) is Core's step at its position: `VOID` preserves the
preceding economic root without installing the proposed mutations (CLAUDE.md §1.K). -/
theorem void_is_core_step (env : Env) (G : Genesis) (D : DevId) (q : Nat) (r : State) :
    CoreStep env G D q r .sofiVoid r :=
  rfl

/-- **A verified carry owing nothing is `Carried`**, hence `Valid` (CLAUDE.md §2's cumulative
result), under sound recursion (`Proved`) and the step programs being Core's step (`hstep`). -/
theorem proved_carry_carried {S : StepPrograms State} {actParent : Nat}
    {ReserveRel : Stmt State → Prop} {env : Env} {G : Genesis} {D : DevId} {s : Stmt State}
    (hempty : S.emptyRoot = State.empty)
    (hstep : ∀ p o, S.rel p o → o.genesis = s.genesis → o.device = s.device →
      ∃ op, CoreStep env G D o.position o.rootPrev op o.root)
    (hres : ∀ o, S.resolved o → o.genesis = s.genesis → o.device = s.device →
      ∃ op, CoreStep env G D o.position o.rootPrev op o.root)
    (h : Proved S actParent ReserveRel s) (hmark : s.mark = 3) :
    Valid env G D s.position s.root :=
  carried_gives_valid (steps_carried hempty hstep hres (chain_steps (proved_carry_chain h hmark)))

/-- `verified_carry` (`payer_carry.rs` l.326-370): the pinned engine and program, kind `Carry`,
owing nothing, the payer's genesis, device and position, and `verify_economic`. -/
def VerifiedCarry {R : Type} (S : StepPrograms R) (actParent : Nat) (ReserveRel : Stmt R → Prop)
    (s : Stmt R) (g d q : Nat) : Prop :=
  s.mark = 3 ∧ s.owed = 0 ∧ s.genesis = g ∧ s.device = d ∧ s.position = q ∧
    Proved S actParent ReserveRel s

/-- **A receiver that never saw the payer**: from the carry `verified_carry` accepts, the payer's
state at `q` is `Valid`, with no history, no kept state and no earlier proof. -/
theorem receiver_valid {S : StepPrograms State} {actParent : Nat} {ReserveRel : Stmt State → Prop}
    {env : Env} {G : Genesis} {D : DevId} {s : Stmt State} {g d q : Nat}
    (hempty : S.emptyRoot = State.empty)
    (hstep : ∀ p o, S.rel p o → o.genesis = g → o.device = d →
      ∃ op, CoreStep env G D o.position o.rootPrev op o.root)
    (hres : ∀ o, S.resolved o → o.genesis = g → o.device = d →
      ∃ op, CoreStep env G D o.position o.rootPrev op o.root)
    (h : VerifiedCarry S actParent ReserveRel s g d q) : Valid env G D q s.root := by
  obtain ⟨hm, -, hg, hd, hq, hp⟩ := h
  subst hg hd hq
  exact proved_carry_carried hempty hstep hres hp hm

/-! ## Non-vacuity -/

/-- One debit program run at the register's first step, from the activation root. -/
def firstOut : StepOut Nat := ⟨1, 2, 0, 5, 0, 1, 9, 4, true⟩

/-- A Void run at position 2 over it: the root 5 kept. -/
def voidOut : StepOut Nat := ⟨1, 2, 5, 5, 1, 2, 9, 0, false⟩

def oneStep : StepPrograms Nat where
  rel := fun p o => p = .esDebit ∧ o = firstOut
  emptyRoot := 0
  succ := by rintro _ _ ⟨-, rfl⟩; rfl
  first := by rintro _ _ ⟨-, rfl⟩ -; exact ⟨rfl, rfl⟩
  resolved := fun o => o = voidOut
  resolvedSucc := by rintro _ rfl; rfl

/-- Its carry. -/
def firstCarry : Stmt Nat := ⟨3, 1, 9, 1, 2, 0, 5, 7, 4, 0, 11, 4, 0, 0, 0, 0⟩

/-- The relation is satisfiable: a debit's first carry is `Proved` with no child. -/
theorem first_carry_proved : Proved oneStep 7 (fun _ => False) firstCarry :=
  Proved.transition (kids := []) (by simp)
    ⟨.esDebit, firstOut, ⟨rfl, rfl⟩, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
      fun _ => ⟨rfl, rfl, rfl⟩, by simp [firstOut],
      0, none, (0, 0, 0, 0, 0), (0, 0), Or.inl rfl, by simp [transitionFacts, mergeFacts]⟩

/-- The void position's carry over the first carry (its rebuilt digest 13). -/
def voidCarry : Stmt Nat := ⟨3, 2, 9, 1, 2, 5, 5, 0, 0, 0, 11, 13, 0, 0, 0, 0⟩

/-- A resolved node is satisfiable: the void position's carry is `Proved` over the first carry. -/
theorem void_carry_proved : Proved oneStep 7 (fun _ => False) voidCarry :=
  Proved.resolved (kids := [⟨firstCarry, 13⟩])
    (by intro k hk; simp at hk; subst hk; exact first_carry_proved)
    ⟨voidOut, rfl, 0, ⟨firstCarry, 13⟩, rfl, ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩,
      rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

end CoreAcceptance.Transition
