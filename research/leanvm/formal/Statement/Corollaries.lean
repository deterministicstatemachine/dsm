module

public import Statement.Theorems

/-!
# Corollaries

End statements that follow from `Statement.Theorems`, stated in their composed form: what an
accepted proof of the leanISA guest program establishes (`AggregateSound`), and that the guest's
prover, run on a node's statement and witness, makes a proof the verifier accepts
(`GuestProverComplete`). `lean_vm` proves
`LeanVM.corollaries_of_theorems`, that `Statement.Theorems` implies `Statement.Corollaries` for the
same extractor and decoder programs, from the fields of `Theorems` alone, and
`LeanVM.corollaries_hold`. A reviewer who trusts `Theorems` need not read this file.
-/

@[expose] public section

open scoped ENNReal

namespace LeanVM.Node

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.KeccakHash
open LeanVM.Protocol.Compile LeanVM.Protocol.Verifier

/-- **The decoding `decoding` explains the statement `statement`**: it is the deployed seed,
`statement` and a witness holding `statement`; or the decoded seed and statement, with the deployed
seed and `statement`, give a Keccak-256 collision among the candidates. -/
def ExplainsStatement (guest : LeanIsaProgram) (statement : NodeStatement)
    (decoding : SeedStatementAndWitness) : Prop :=
  (decoding.seed = deployedSeed guest ∧ decoding.statement = statement ∧
      NodeRelation (bytecodeWords guest) (deployedSeed guest) statement decoding.witness) ∨
    HasCollision
      (collisionCandidates decoding.seed decoding.statement (deployedSeed guest) statement)

open OracleComp OracleSpec in
/-- **The outer verifier's acceptance, explained.** In the random-permutation experiment of
`LeanVm.lean`, the adversary, querying `π` and `π⁻¹`, outputs a proof. The event: the verifier
accepts it as a proof of `guest` on the digest, under the deployed seed, of a statement `statement`
whose deferred claim holds of the guest program's bytecode (`DeferredBytecodeClaim.HoldsWithShape`, as the
deployed outer verifier checks by recomputing it) and whose vault chains are the Rust's
(`NodeStatement.VaultsWellFormed`, as the deployed outer verifier checks before it hashes them,
`is_sorted`), and yet the execution the knowledge extractor
`extractor` reads off the adversary's transcript and the proof does not explain `statement`: no
execution is extracted, or the decoder program `guestWitnessDecoder`, run on it within its budget
(`LeanVmGuest.lean`), outputs the encoding of no decoding that explains `statement`
(`ExplainsStatement`). It composes `KnowledgeSoundness`, `GuestKnowledgeSoundness` and
`StatementDigestBinds`; its probability is at most the bound of `KnowledgeSoundness`,
`(Q + 2^14) · 2^-125 + 5 (Q + 2^14)² · 2^-256`, for `Q ≤ 2^128` queries to `π`, `π⁻¹`.

Keccak-256 and Keccak-f[1600] outside the executed program are built from `π`, so the verifier
seeds its transcript with the IV over `π`; the statement's digest, its seed (`deployedSeed`, the IV
over the deployed Keccak-f[1600]) and the collisions are of the deployed Keccak-256, which the guest
program computes. A child's claims carry knowledge only through its fresh claim, which this
statement does not make true: the root's deferred claim holds, but the batching that ties it to the
children's fresh claims is sound only outside the circuit (`LeanVmGuest.lean`). -/
def AggregateSound (guest : LeanIsaProgram) (guestWitnessDecoder : LeanVM.Cost.MachineProgram)
    (extractor : StraightLineExtractor) : Prop :=
  ∀ (adversary : RandomPermutationAdversary) (Q : ℕ),
    Common.QueryCostAtMost adversary Common.permutationCallCost Q → Q ≤ 2 ^ 128 →
    Pr{let outcome ← knowledgeSoundnessExperiment adversary}[∃ statement : NodeStatement,
      outcome.accepted ∧ outcome.program = guest ∧
      publicInputDigest outcome.input = statementDigest (deployedSeed guest) statement ∧
      statement.deferredClaim.HoldsWithShape (bytecodeWords guest) ∧ statement.VaultsWellFormed ∧
      ¬ ∃ execution, ∃ decoding : SeedStatementAndWitness,
        extractor outcome.program outcome.input outcome.transcript outcome.proof = some execution ∧
        Cost.outputWithin guestWitnessDecoder guestWitnessDecoderSizeBound
          (guestWitnessDecoderBudget execution)
          (Cost.encodeGuestWitnessDecoderInput outcome.program execution) =
            some (Cost.encodeValue decoding) ∧
        ExplainsStatement guest statement decoding] ≤
      (Q + 2 ^ 14 : ℝ≥0∞) * (2 : ℝ≥0∞)⁻¹ ^ 125 +
        5 * (Q + 2 ^ 14 : ℝ≥0∞) ^ 2 * (2 : ℝ≥0∞)⁻¹ ^ 256

/-- Research build: **the root as the outer verifier checks it**: the verifier accepts the
outcome's proof as a proof of `guest` on the digest, under the deployed seed, of `statement`, whose
vault chains are the Rust's (`NodeStatement.VaultsWellFormed`, `is_sorted`), and whose deferred
claims both hold: the bytecode claim of the guest program's bytecode
(`DeferredBytecodeClaim.HoldsWithShape`) and the matrix claim (`DeferredMatrixClaim.Holds`), the
two values the outer verifier recomputes from the points before it hashes the statement
(`DeferredClaim::recompute` in `AggregateProof::verify_of` and `commitment_of`,
`crates/aggregation/src/proof.rs`). `AggregateSound`'s event takes the first recompute only; this
is the root event with both, for a statement across recursion levels. -/
def RootChecked (guest : LeanIsaProgram) (outcome : ExperimentOutcome)
    (statement : NodeStatement) : Prop :=
  outcome.accepted ∧ outcome.program = guest ∧
    publicInputDigest outcome.input = statementDigest (deployedSeed guest) statement ∧
    statement.deferredClaim.HoldsWithShape (bytecodeWords guest) ∧
    statement.matrixClaim.Holds ∧ statement.VaultsWellFormed

end LeanVM.Node

/-! ## Research build: the cross-level theorem's groundwork (route R)

The guest's execution semantics over a permutation `p` in place of Keccak-f[1600] (`Exec^p`), the
assumption that carries a statement over a random permutation to the deployed Keccak-f[1600]
(`KeccakInstantiation`), and drafts of the cross-level statements. Definitions only; nothing here
is proved, and the three cross-level statements are open. -/

namespace LeanVM.Semantics

open LeanVM.Parameters

/-- Research build: `KeccakCellsRelation` over a permutation `p`: the first
`outCells.cellCount` cells written are those cells, in the layout `outOdd`, of `p` of the state the
cells read hold in the layout `inOdd`. `KeccakCellsRelationP keccakF1600` is `KeccakCellsRelation`
(by unfolding; `lean_vm` proves it, `LeanVM.Semantics.keccakCellsRelationP_keccakF1600`). -/
def KeccakCellsRelationP (p : KeccakState → KeccakState) (input : Fin 13 → E) (inOdd : Bool)
    (output : Fin 13 → E) (outOdd : Bool) (outCells : KeccakOutputCells) : Prop :=
  ∀ c : Fin 13, c.val < outCells.cellCount →
      output c = cellsOfState (p (stateOfCells input inOdd)) outOdd c

instance {p : KeccakState → KeccakState} {input : Fin 13 → E} {inOdd : Bool}
    {output : Fin 13 → E} {outOdd : Bool} {outCells : KeccakOutputCells} :
    Decidable (KeccakCellsRelationP p input inOdd output outOdd outCells) := by
  unfold KeccakCellsRelationP; infer_instance

/-- Research build: **`executeWith` over a permutation `p`** (`Exec^p`): every instruction as
`executeWith`, but `KECCAK`, whose relation is `KeccakCellsRelationP p`. `executeWithP keccakF1600`
is `executeWith` (`lean_vm`: `LeanVM.Semantics.executeWithP_keccakF1600`). -/
def executeWithP (p : KeccakState → KeccakState) (read : K → Option E) (registers : Registers K) :
    LeanIsaInstruction → Option (Registers K)
  | .xor oA oB oC => do
    let vA ← read (registers.fp * oA)
    let vB ← read (registers.fp * oB)
    let vC ← read (registers.fp * oC)
    guard (vC = vA + vB)
    pure registers.next
  | .mulNative oA oB oC => do
    let vA ← read (registers.fp * oA)
    let vB ← read (registers.fp * oB)
    let vC ← read (registers.fp * oC)
    guard (vC = vA * vB)
    pure registers.next
  | .setConstant o k => do
    let v ← read (registers.fp * o)
    guard (v = k)
    pure registers.next
  | .deref o1 o2 o3 mode => do
    let p ← read (registers.fp * o1)
    guard (IsInK p)
    let v3 ← read (registers.fp * o3)
    let v2 ← read (p.limb 0 * o2)
    guard (v2 = derefSource mode registers v3)
    pure registers.next
  | .jump oc od of => do
    let c ← read (registers.fp * oc)
    let d ← read (registers.fp * od)
    let f ← read (registers.fp * of)
    guard (IsInK c ∧ IsInK d ∧ IsInK f)
    pure (if c = 0 then registers.next else ⟨d.limb 0, f.limb 0⟩)
  | .keccak om otail ob8 ocap oout inOdd outOdd outCells => do
    let input ← readCells read registers.fp (keccakInputCellOffset om otail ob8 ocap)
    let output ← readFirstCells read registers.fp (fun c ↦ g ^ c.val * oout) outCells.cellCount
    guard (KeccakCellsRelationP p input inOdd output outOdd outCells)
    pure registers.next
  | .blake3 om ocv oout omd ox oy ow => do
    let input ← readCells read registers.fp (blake3InputCellOffset om ocv omd ox oy ow)
    let output ← readFirstCells read registers.fp (fun c ↦ g ^ c.val * oout) 2
    guard (Blake3CellsRelation input output)
    pure registers.next

/-- Research build: `execute` over a permutation `p`. -/
noncomputable def executeP (p : KeccakState → KeccakState) {κ : ℕ} (memory : MemoryImage κ)
    (registers : Registers K) : LeanIsaInstruction → Option (Registers K) :=
  executeWithP p memory.read registers

/-- Research build: `step` over a permutation `p`. -/
noncomputable def stepP (p : KeccakState → KeccakState) {κ : ℕ} (program : LeanIsaProgram)
    (memory : MemoryImage κ) (registers : Registers K) : Option (Registers K) :=
  program.fetch registers.pc >>= executeP p memory registers

/-- Research build: `run` over a permutation `p`. -/
noncomputable def runP (p : KeccakState → KeccakState) {κ : ℕ} (program : LeanIsaProgram)
    (memory : MemoryImage κ) : ℕ → Registers K → Option (Registers K)
  | 0, r => some r
  | n + 1, r =>
    if r = Registers.final program then none else stepP p program memory r >>= runP p program memory n

/-- Research build: **a valid execution over a permutation `p`** (`ValidExecution^p`): as
`ValidExecution`, each `KECCAK` instruction's output `p` of its input. `ValidExecutionP keccakF1600`
is `ValidExecution` (`lean_vm`: `LeanVM.Semantics.validExecutionP_keccakF1600`). -/
def ValidExecutionP (p : KeccakState → KeccakState) (program : LeanIsaProgram)
    (input : PublicInput) (execution : Execution program) : Prop :=
  HoldsPublicInput input execution ∧
    runP p program execution.memory execution.stepCount Registers.initial =
      some (Registers.final program)

/-- Research build: **valid over the random permutation as far as it is sampled**: valid over
every permutation that extends the edges `edges` (the lazily sampled permutation's record at the
end of a run), so each `KECCAK` instruction reads a state whose image the record holds and writes
that image: the instruction is an oracle gate of the relativized model. -/
def ValidExecutionLogged (edges : Common.PermutationEdges KeccakState) (program : LeanIsaProgram)
    (input : PublicInput) (execution : Execution program) : Prop :=
  ∀ π : Equiv.Perm KeccakState, (∀ e ∈ edges, π e.1 = e.2) →
    ValidExecutionP π program input execution

end LeanVM.Semantics

namespace LeanVM.Node

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.KeccakHash
open LeanVM.Protocol.Compile LeanVM.Protocol.Verifier

/-- Research build: a statement's digest with Keccak-256 over a permutation `p` (`statementDigest`
is `statementDigestP keccakF1600`). -/
def statementDigestP (p : KeccakState → KeccakState) (seed : Digest) (statement : NodeStatement) :
    Digest :=
  Id.run (keccak256With (fun s ↦ pure (p s)) (statementPreimage seed statement))

/-- Research build: the inverse of Keccak-f[1600], for the deployed world's `π⁻¹` queries
(Keccak-f[1600] is a bijection; this is its inverse as a function, chosen, and nothing here
depends on how). -/
noncomputable def keccakF1600Inverse : KeccakState → KeccakState :=
  Function.invFun keccakF1600

/-- Research build: **the deployed world's oracles**: coins uniform, `π` Keccak-f[1600] and `π⁻¹`
its inverse. -/
noncomputable def deployedOracles : QueryImpl Common.RandomPermutationOracles ProbComp
  | .inl n => (unifSpec.query n : ProbComp (Fin (n + 1)))
  | .inr (.forward x) => pure (keccakF1600 x)
  | .inr (.inverse y) => pure (keccakF1600Inverse y)

/-- Research build: the knowledge-soundness game (`knowledgeSoundnessExperiment`'s, the
adversary's queries recorded, then the verifier), as an oracle computation. -/
noncomputable def knowledgeSoundnessGame (adversary : RandomPermutationAdversary) :
    OracleComp Common.RandomPermutationOracles ExperimentOutcome := do
  let (((program, input), proof), transcript) ← (simulateQ Common.loggedOracles adversary).run []
  let accepted ← leanVmVerifier Common.queryPermutation program input proof
  return ⟨program, input, proof, accepted, transcript⟩

/-- Research build: **the ideal cross-level experiment**: the knowledge-soundness game against the
lazily sampled random permutation from no edge, returning the outcome and the permutation's record
at the end (every point the adversary or the verifier queried). -/
noncomputable def crossLevelExperimentIdeal (adversary : RandomPermutationAdversary) :
    ProbComp (ExperimentOutcome × Common.PermutationEdges KeccakState) :=
  (simulateQ Common.lazyRandomPermutationOracles (knowledgeSoundnessGame adversary)).run []

/-- Research build: **the deployed cross-level experiment**: the same game, its `π` and `π⁻¹`
Keccak-f[1600] and its inverse (`deployedOracles`). -/
noncomputable def crossLevelExperimentKeccak (adversary : RandomPermutationAdversary) :
    ProbComp ExperimentOutcome :=
  simulateQ deployedOracles (knowledgeSoundnessGame adversary)

/-- Research build: **a node the cross-level extractor reads off one query log**: its public input
(the root's the outcome's, a child's the one its parent's verification of it used), its statement,
the execution extracted for it, the decoding the decoder program outputs on that execution, its
children (indices into the extractor's list, in the order of the decoding's children), and its
rank: the index, in the log's permutation queries (`permutationQueries`), of the last query of its
proof's transcript. -/
structure ExtractedNode (guest : LeanIsaProgram) where
  /-- Its public input. -/
  input : PublicInput
  /-- Its statement. -/
  statement : NodeStatement
  /-- The execution extracted for it. -/
  execution : Execution guest
  /-- The decoding of that execution. -/
  decoding : SeedStatementAndWitness
  /-- Its children, as indices into the extractor's list. -/
  children : List ℕ
  /-- The index of its transcript's last permutation query in the log. -/
  rank : ℕ

/-- Research build: **a cross-level extractor**: from the root's statement (a program and a public
input), the adversary's transcript and the root proof, the extracted nodes, the root first. It
reads nothing else (straight-line: it neither queries `π` nor runs the adversary again). -/
abbrev CrossLevelExtractor (guest : LeanIsaProgram) : Type :=
  LeanIsaProgram → PublicInput → Common.OracleQueryLog → Proof → List (ExtractedNode guest)

/-- Research build: the sponge's capacity lanes of a Keccak state (lanes `17 … 24`: Keccak-256's
rate is `136` bytes, `17` lanes): what a sponge carries from one permutation call to the next
unchanged. -/
def capacityLanes (s : KeccakState) : Fin 8 → UInt64 := fun k ↦ s.toArray.getD (17 + k.val) 0

/-- Research build: the edges `(x, π x)` of a log's permutation queries, in order (a forward query
`π x = y` and an inverse query `π⁻¹ y = x` both give `(x, y)`). -/
def logEdges (transcript : Common.OracleQueryLog) : List (KeccakState × KeccakState) :=
  (permutationQueries transcript).map fun
    | (.forward x, y) => (x, y)
    | (.inverse y, x) => (x, y)

/-- Research build: **a guessed permutation value** (the well-foundedness bad event): some query's
input carries, in its capacity, the capacity of an output that no earlier query produced but a
query at or after it does, the input's capacity not zero (a fresh sponge's). -/
def GuessedLink (transcript : Common.OracleQueryLog) : Prop :=
  ∃ i j, j ≤ i ∧ i < (logEdges transcript).length ∧
    capacityLanes ((logEdges transcript).getD j (default, default)).1 =
      capacityLanes ((logEdges transcript).getD i (default, default)).2 ∧
    capacityLanes ((logEdges transcript).getD j (default, default)).1 ≠ (fun _ ↦ 0) ∧
    ∀ i' < j, capacityLanes ((logEdges transcript).getD i' (default, default)).2 ≠
      capacityLanes ((logEdges transcript).getD j (default, default)).1

/-- Research build, open: **extraction is well founded** (to be proved as
`extraction_wellFounded`): outside a guessed permutation value (`GuessedLink`), every child index
the extractor `extractor` outputs names a node of its list, of rank strictly below its parent's,
and every rank is a query of the log. So the parent-to-child relation lies in `>` on ranks: no
cycle, no node naming itself or an ancestor, height at most the log's length, and induction over
the extracted nodes is well-founded induction on rank. Two parents may share a child (a DAG). -/
def ExtractionWellFounded {guest : LeanIsaProgram} (extractor : CrossLevelExtractor guest) :
    Prop :=
  ∀ program input transcript proof, ¬ GuessedLink transcript →
    ∀ n ∈ extractor program input transcript proof,
      n.rank < (logEdges transcript).length ∧
      ∀ j ∈ n.children, ∃ c ∈ (extractor program input transcript proof)[j]?, c.rank < n.rank

/-- Research build: **every extracted node explained, over the permutations `Ps`**: the first node
is the root, of statement `statement` on `rootInput`, and every node `n` is valid over every
permutation of `Ps` on its input, with its decoding's statement digest (Keccak-256 over that
permutation) its input's; the decoder program outputs its decoding within its budget; the decoding's
statement is `n`'s, its vault chains the Rust's; and its children are nodes of the list whose
statements are its decoding's children's, in order. Not yet here: the decoding's witness holding
its statement over the permutation (`NodeRelation` over `p`), which needs the node relation's
hashes (the signature verifiers, the DA commitment, the batching) written over `p`. -/
def CrossLevelExplained {guest : LeanIsaProgram} (guestWitnessDecoder : LeanVM.Cost.MachineProgram)
    (Ps : (KeccakState → KeccakState) → Prop) (statement : NodeStatement)
    (rootInput : PublicInput) (nodes : List (ExtractedNode guest)) : Prop :=
  (∃ root ∈ nodes.head?, root.statement = statement ∧ root.input = rootInput) ∧
    ∀ n ∈ nodes,
      (∀ p, Ps p → ValidExecutionP p guest n.input n.execution ∧
        statementDigestP p n.decoding.seed n.statement = publicInputDigest n.input) ∧
      Cost.outputWithin guestWitnessDecoder guestWitnessDecoderSizeBound
          (guestWitnessDecoderBudget n.execution)
          (Cost.encodeGuestWitnessDecoderInput guest n.execution) =
        some (Cost.encodeValue n.decoding) ∧
      n.decoding.statement = n.statement ∧ n.statement.VaultsWellFormed ∧
      n.children.map (fun j ↦ nodes[j]?.map ExtractedNode.statement) =
        n.decoding.witness.children.map (fun c ↦ some c.statement)

/-- Research build: **the cross-level bound** for `Q` permutation queries, one union bound over the
one log (`Q'` = `Q + 2^14`, the adversary's queries and the outer verifier's): extraction
`Q' · 2^-125`, collisions `5 Q'² · 2^-256`, a guessed permutation value `Q' · 2^-256`, the bytecode
batching `(Q' + 1) · max(2M - 3, 8) · 2^-130` and the matrix batching
`(Q' + 1) · max(3M - 4, 16) · 2^-131`, at `M = 17` (at most `16` children, `MAX_RECURSIONS`). No
factor per level. -/
noncomputable def crossLevelBound (Q : ℕ) : ℝ≥0∞ :=
  (Q + 2 ^ 14 : ℝ≥0∞) * (2 : ℝ≥0∞)⁻¹ ^ 125 + 5 * (Q + 2 ^ 14 : ℝ≥0∞) ^ 2 * (2 : ℝ≥0∞)⁻¹ ^ 256 +
    (Q + 2 ^ 14 : ℝ≥0∞) * (2 : ℝ≥0∞)⁻¹ ^ 256 +
    ((Q + 2 ^ 14 : ℝ≥0∞) + 1) * (max (2 * 17 - 3) 8 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 130 +
    ((Q + 2 ^ 14 : ℝ≥0∞) + 1) * (max (3 * 17 - 4) 16 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 131

open OracleComp OracleSpec in
/-- Research build, open: **cross-level soundness over the random permutation** (to be proved, no
assumption). In the ideal experiment (`crossLevelExperimentIdeal`: the adversary, `Q ≤ 2^128`
queries to `π` and `π⁻¹`, then the outer verifier, the permutation lazily sampled), the
probability that the root is checked as the outer verifier checks it (`RootChecked`: accepted, the
guest, the digest under the deployed seed, both recomputes, the bytecode claim and the matrix
claim, vault chains well formed) and yet the extracted nodes are not all explained over the
permutation as far as it is sampled (`CrossLevelExplained` over the permutations extending the
run's record) is at most `crossLevelBound Q`. Child validity is not assumed: it is in the event.
Draft: the event's explanation does not yet include the node relation over `π` (see
`CrossLevelExplained`), and the root's digest in `RootChecked` is the deployed Keccak-256's, the
in-circuit digest Keccak-256 over `π`. -/
def CrossLevelSoundIdeal (guest : LeanIsaProgram) (guestWitnessDecoder : LeanVM.Cost.MachineProgram)
    (extractor : CrossLevelExtractor guest) : Prop :=
  ∀ (adversary : RandomPermutationAdversary) (Q : ℕ),
    Common.QueryCostAtMost adversary Common.permutationCallCost Q → Q ≤ 2 ^ 128 →
    Pr{let r ← crossLevelExperimentIdeal adversary}[∃ statement : NodeStatement,
      RootChecked guest r.1 statement ∧
      ¬ CrossLevelExplained guestWitnessDecoder
          (fun p ↦ ∃ π : Equiv.Perm KeccakState, ⇑π = p ∧ ∀ e ∈ r.2, π e.1 = e.2) statement
          r.1.input (extractor r.1.program r.1.input r.1.transcript r.1.proof)] ≤
      crossLevelBound Q

open OracleComp OracleSpec in
/-- Research build: **the instantiation assumption** `KeccakInstantiation size t δ`. **An
assumption: never proved, and nothing here claims any `δ`.** For every adversary of size at most
`t` (by the measure `size`, which this statement leaves as a parameter), the deployed cross-level
experiment's failure probability (`crossLevelExperimentKeccak`, `π` Keccak-f[1600], the event of
`CrossLevelSoundKeccak` over Keccak-f[1600]) exceeds the ideal one's (`crossLevelExperimentIdeal`,
the event of `CrossLevelSoundIdeal`) by at most `δ`, for the extractor `extractor`. Substituting
Keccak-f[1600] for the random permutation does not by itself carry a probability bound over; no
standard falsifiable assumption on Keccak is known to imply this for recursive Fiat-Shamir. It is
a hypothesis of `CrossLevelSoundKeccak`, written in its signature, never folded into an
experiment's definition. -/
def KeccakInstantiation {guest : LeanIsaProgram} (guestWitnessDecoder : LeanVM.Cost.MachineProgram)
    (extractor : CrossLevelExtractor guest) (size : RandomPermutationAdversary → ℕ) (t : ℕ)
    (δ : ℝ≥0∞) : Prop :=
  ∀ adversary : RandomPermutationAdversary, size adversary ≤ t →
    Pr{let outcome ← crossLevelExperimentKeccak adversary}[∃ statement : NodeStatement,
      RootChecked guest outcome statement ∧
      ¬ CrossLevelExplained guestWitnessDecoder (· = keccakF1600) statement outcome.input
          (extractor outcome.program outcome.input outcome.transcript outcome.proof)] ≤
    Pr{let r ← crossLevelExperimentIdeal adversary}[∃ statement : NodeStatement,
      RootChecked guest r.1 statement ∧
      ¬ CrossLevelExplained guestWitnessDecoder
          (fun p ↦ ∃ π : Equiv.Perm KeccakState, ⇑π = p ∧ ∀ e ∈ r.2, π e.1 = e.2) statement
          r.1.input (extractor r.1.program r.1.input r.1.transcript r.1.proof)] + δ

open OracleComp OracleSpec in
/-- Research build, open: **cross-level soundness over the deployed Keccak-f[1600]**, conditional:
exactly as strong as its assumption `KeccakInstantiation` (written here as a hypothesis). Under it,
an adversary of size at most `t` making at most `Q ≤ 2^128` oracle calls fails the deployed
cross-level event (`RootChecked`, and the extracted nodes not all explained over Keccak-f[1600],
where `ValidExecutionP keccakF1600` is `ValidExecution` and `statementDigestP keccakF1600` is
`statementDigest`) with probability at most `crossLevelBound Q + δ`. It follows from
`CrossLevelSoundIdeal` and the assumption; neither is proved. -/
def CrossLevelSoundKeccak (guest : LeanIsaProgram) (guestWitnessDecoder : LeanVM.Cost.MachineProgram)
    (extractor : CrossLevelExtractor guest) : Prop :=
  ∀ (size : RandomPermutationAdversary → ℕ) (t : ℕ) (δ : ℝ≥0∞),
    KeccakInstantiation guestWitnessDecoder extractor size t δ →
    ∀ (adversary : RandomPermutationAdversary) (Q : ℕ), size adversary ≤ t →
      Common.QueryCostAtMost adversary Common.permutationCallCost Q → Q ≤ 2 ^ 128 →
      Pr{let outcome ← crossLevelExperimentKeccak adversary}[∃ statement : NodeStatement,
        RootChecked guest outcome statement ∧
        ¬ CrossLevelExplained guestWitnessDecoder (· = keccakF1600) statement outcome.input
            (extractor outcome.program outcome.input outcome.transcript outcome.proof)] ≤
        crossLevelBound Q + δ

end LeanVM.Node

namespace LeanVM.Guest.Completeness

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.KeccakHash
open LeanVM.Protocol.Compile LeanVM.Node

open OracleComp OracleSpec in
/-- **The guest's prover makes a proof the verifier accepts.** On every node
`GuestExecutionComplete` covers (`NodeRelation` under the deployed seed, `DeployedLimits`,
every child a `HonestChild`), in the random-permutation model, at an inverse rate `2^ρ`,
`1 ≤ ρ ≤ 4`, with `2^35` nonces per proof of work: the guest's prover (`LeanVM.Guest.guestProve`,
`LeanVmGuestProver.lean`: the advice from the statement and the witness, the executor, then the honest
prover) makes no proof, or the verifier rejects it, with probability at most `2^-256`; and makes no
proof, or the verifier refusing every zero challenge (`verifierRefusingZero`) rejects it, with
probability at most `2^-100`. From `GuestExecutionComplete`, `Completeness` and
`HonestProofRarelyRefused`. -/
def GuestProverComplete : Prop :=
  ∀ (statement : NodeStatement) (witness : NodeWitness),
    NodeRelation (bytecodeWords guestProgram) (deployedSeed guestProgram) statement witness →
    DeployedLimits statement witness →
    (∀ child ∈ witness.children, HonestChild child) →
    ∀ ρ : ℕ, 1 ≤ ρ ∧ ρ ≤ 4 →
      let input := PublicInput.ofDigest (statementDigest (deployedSeed guestProgram) statement)
      Pr{let accepted ← Common.runWithRandomPermutation (do
          match ← guestProve Common.queryPermutation guestProgram statement witness ρ
              (2 ^ 35) with
          | none => pure false
          | some proof => leanVmVerifier Common.queryPermutation guestProgram input proof)}[
          accepted = false] ≤ (2 : ℝ≥0∞)⁻¹ ^ 256 ∧
      Pr{let accepted ← Common.runWithRandomPermutation (do
          match ← guestProve Common.queryPermutation guestProgram statement witness ρ
              (2 ^ 35) with
          | none => pure false
          | some proof => verifierRefusingZero Common.queryPermutation guestProgram input proof)}[
          accepted = false] ≤ (2 : ℝ≥0∞)⁻¹ ^ 100

end LeanVM.Guest.Completeness

namespace Statement

/-- **The corollaries**, each following from `Theorems`, for the same extractor and decoder
programs (two parameters of the same type: every use names them). -/
structure Corollaries
    (leanVmKnowledgeExtractor guestWitnessDecoder : LeanVM.Cost.MachineProgram) : Prop where
  /-- An accepted proof of the leanISA guest program on the digest of `s` under the deployed seed,
  `s`'s deferred claim holding and its vault chains the Rust's, is explained by the execution the
  extractor program extracts (the decoder program outputs, on it, the encoding of that seed, `s`
  and a witness holding `s`) or by a
  Keccak-256 collision, except with the bound of `leanVmKnowledgeSoundness`: from
  `leanVmKnowledgeSoundness`, `guestKnowledgeSoundness` and `statementDigestBinds`. Claims held
  through children carry no knowledge of their own (`AggregateSound`). -/
  aggregateSound : LeanVM.Node.AggregateSound LeanVM.Guest.guestProgram guestWitnessDecoder
    (LeanVM.extractorComputedBy leanVmKnowledgeExtractor)
  /-- The guest's prover (`LeanVM.Guest.guestProve`), run on the statement and the witness of a
  node `guestExecutionComplete` covers, makes a proof the verifier rejects, or none, with
  probability at most `2^-256`, and that the verifier refusing every zero challenge rejects, or
  none, with probability at most `2^-100`, in the random-permutation model: from
  `guestExecutionComplete`, `leanVmCompleteness` and `honestProofRarelyRefused`
  (`GuestProverComplete`). -/
  guestProverComplete : LeanVM.Guest.Completeness.GuestProverComplete

end Statement

end
