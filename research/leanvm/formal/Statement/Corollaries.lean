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

/-! ### The node relation over a permutation

Each hash the node relation reads, written over a permutation `p` in place of Keccak-f[1600]:
the parallel definitions below are today's, word for word, with `keccakF1600` replaced by `p`
(each hash of today's is already a function of its permutation: `keccak256With`,
`fiatShamirIvWith`, `verifyDeferredWith`, `Compile.run`, `runBatching`, the signature schemes'
`Verification.verify` and LeanDA's `commitCells`). At `p = keccakF1600` each is today's
(`lean_vm`'s `Semantics/Permutation.lean`, `nodeRelationP_keccakF1600` and the others). Under
`Exec^p` the guest program computes every one of them with its `KECCAK` instruction, so `p`. -/

/-- Research build: Keccak-256 over a permutation `p` (`keccak256` is `keccak256P keccakF1600`). -/
def keccak256P (p : KeccakState → KeccakState) (data : List UInt8) : Digest :=
  Id.run (keccak256With (fun s ↦ pure (p s)) data)

/-- Research build: `claimListDigest` over `p`: the guest program hashes each claim list itself
(`claim_list_digest`, `lean_ethereum.py`). -/
def claimListDigestP (p : KeccakState → KeccakState) {PublicKey : Type}
    (publicKeyBytes : PublicKey → List UInt8) (claims : List (PublicKey × HashSig.Message)) :
    Digest :=
  keccak256P p (claimListPreimage publicKeyBytes claims)

/-- Research build: `statementPreimage` with the claim lists' digests over `p`. -/
def statementPreimageP (p : KeccakState → KeccakState) (seed : Digest)
    (statement : NodeStatement) : List UInt8 :=
  digestBytes seed ++ digestBytes (claimListDigestP p xmssPublicKeyBytes statement.claims.xmss) ++
    digestBytes (claimListDigestP p Sphincs.PublicKey.toBytes statement.claims.sphincs) ++
    digestBytes statement.claims.daDigest ++
    (Vault.vaultCells statement.vaults).flatMap E.toBytes ++
    (statement.deferredClaim.cells ++ statement.matrixClaim.cells).flatMap E.toBytes

/-- Research build: a statement's digest with Keccak-256 over a permutation `p`, its claim lists'
digests over `p` too (`statementDigest` is `statementDigestP keccakF1600`). -/
def statementDigestP (p : KeccakState → KeccakState) (seed : Digest) (statement : NodeStatement) :
    Digest :=
  keccak256P p (statementPreimageP p seed statement)

/-- Research build: the guest program's seed over `p`: its Fiat-Shamir IV over `p`
(`deployedSeed` is `deployedSeedP keccakF1600`; the outer verifier, over `π`, hashes this IV
itself, `verifyWith`'s `fiatShamirIvWith`). -/
def deployedSeedP (p : KeccakState → KeccakState) (guest : LeanIsaProgram) : Digest :=
  Id.run (fiatShamirIvWith (m := Id) p (bytecodeWords guest))

/-- Research build: `daClaimDigest` over `p`. -/
def daClaimDigestP (p : KeccakState → KeccakState) (claim : DaClaim) : Digest :=
  keccak256P p (digestBytes claim.daRoot ++ E.toBytes claim.membershipChallenge ++
    List.replicate 16 0)

/-- Research build: `Da.MatrixWitness.Opens` with the matrix's commitment over `p`. -/
def matrixWitnessOpensP (p : KeccakState → KeccakState) (root : Digest) (z : E)
    (witness : LeanVM.Da.MatrixWitness) : Prop :=
  1 ≤ witness.rows.length ∧ witness.rows.length ≤ LeanDa.maxRows ∧
    (∀ row ∈ witness.rows, row.length = 2 ^ LeanDa.logM) ∧
    LeanDa.commitCells p (LeanDa.cellsOfRows witness.rows) = root.toBytes ∧
    ∀ row ∈ witness.rows, LeanDa.innerProduct (LeanDa.dualCodewordAt z) (fun b ↦ row.getD b 0) = 0

/-- Research build: the deferring verifier over `p` (`verifyDeferred` is
`verifyDeferredP keccakF1600`). -/
def verifyDeferredP (p : KeccakState → KeccakState) (bytecode : List K) (iv publicInput : Digest)
    (claim : BytecodeClaim) (proof : Proof) : Bool :=
  Id.run (verifyDeferredWith (m := Id) p bytecode iv publicInput claim proof)

/-- Research build: `deferredFlockClaims` over `p`. -/
def deferredFlockClaimsP (p : KeccakState → KeccakState) (bytecode : List K)
    (iv publicInput : Digest) (claim : BytecodeClaim) (proof : Proof) : Option FlockClaims :=
  (Id.run (Compile.run (m := Id) p (deferredFlockProgram claim bytecode publicInput)
    ⟨⟨p (seedInput iv publicInput), [], none⟩, proof.stream, proof.openings, []⟩)).map (·.1)

/-- Research build: `SignatureClaimsHeld` with both schemes' verification over `p`. -/
def SignatureClaimsHeldP (p : KeccakState → KeccakState) (statement : NodeStatement)
    (witness : NodeWitness) : Prop :=
  (∀ raw ∈ witness.xmssSignatures,
    Id.run (LeanXmss.Verification.verify (m := Id) p raw.1.1 raw.1.2 raw.2) = true) ∧
  (∀ raw ∈ witness.sphincsSignatures,
    Id.run (Sphincs.Verification.verify (m := Id) p raw.1.1 raw.1.2 raw.2) = true) ∧
  (∀ claim ∈ statement.claims.xmss, claim ∈ witness.xmssSignatures.map (·.1) ∨
    ∃ child ∈ witness.children, claim ∈ child.statement.claims.xmss) ∧
  (∀ claim ∈ statement.claims.sphincs, claim ∈ witness.sphincsSignatures.map (·.1) ∨
    ∃ child ∈ witness.children, claim ∈ child.statement.claims.sphincs)

/-- Research build: `DaDigestHeld` with the DA digest and the matrix's commitment over `p`. -/
def DaDigestHeldP (p : KeccakState → KeccakState) (statement : NodeStatement)
    (witness : NodeWitness) : Prop :=
  match witness.daMatrix with
  | some (claim, matrix) =>
    statement.claims.daDigest = daClaimDigestP p claim ∧
      matrixWitnessOpensP p claim.daRoot claim.membershipChallenge matrix
  | none =>
    statement.claims.daDigest = zeroDigest ∨
      ∃ child ∈ witness.children, child.statement.claims.daDigest = statement.claims.daDigest

/-- Research build: `ChildrenProven` with the deferring verifier and the children's digests over
`p`. -/
def ChildrenProvenP (p : KeccakState → KeccakState) (bytecode : List K) (seed : Digest)
    (witness : NodeWitness) : Prop :=
  ∀ child ∈ witness.children, child.statement.deferredClaim.HasBytecodeShape bytecode ∧
    verifyDeferredP p bytecode seed (statementDigestP p seed child.statement) child.freshClaim
      child.proof = true

/-- Research build: `DeferredClaimBatched` with the children's digests, their Flock claims and the
batching's sponge over `p`. -/
def DeferredClaimBatchedP (p : KeccakState → KeccakState) (bytecode : List K) (seed : Digest)
    (statement : NodeStatement) (witness : NodeWitness) : Prop :=
  if witness.children = [] then
    statement.deferredClaim.HasZeroPoint bytecode ∧
      statement.matrixClaim.point = List.replicate (2 * blake3R1csLogSize) 0
  else
    let children : List ChildClaims := witness.children.map fun child ↦
      ⟨statementDigestP p seed child.statement, child.freshClaim,
        FreshFlockClaim.ofFlockClaims
          ((deferredFlockClaimsP p bytecode seed (statementDigestP p seed child.statement)
            child.freshClaim child.proof).getD default) child.flockMatrix,
        child.statement.deferredClaim, child.statement.matrixClaim⟩
    witness.batchingHints.sumcheckMessages.length = Nat.log2 bytecode.length ∧
    witness.batchingHints.matrixMessages.length = 2 * blake3R1csLogSize ∧
    Guest.Batch.runBatching (m := Id) p
      (Guest.Batch.nodeBatchingProgram (· = ⟨statement.deferredClaim, statement.matrixClaim⟩)
        bytecode children)
      ⟨Guest.Batch.batchingStream children witness.batchingHints, []⟩ = true

/-- Research build: **`NodeRelation` over a permutation `p`** (`NodeRelation` is
`NodeRelationP keccakF1600`): the signature verifiers' hashes, the DA digest and the matrix's
commitment, the children's digests and the deferring verifier, the children's Flock claims and the
batching's sponge, all over `p`. -/
def NodeRelationP (p : KeccakState → KeccakState) (bytecode : List K) (seed : Digest)
    (statement : NodeStatement) (witness : NodeWitness) : Prop :=
  SignatureClaimsHeldP p statement witness ∧ DaDigestHeldP p statement witness ∧
    ChildrenProvenP p bytecode seed witness ∧
    DeferredClaimBatchedP p bytecode seed statement witness

/-- Research build: `collisionCandidates` with the preimages over `p`. -/
def collisionCandidatesP (p : KeccakState → KeccakState) (seed : Digest)
    (statement : NodeStatement) (seed' : Digest) (statement' : NodeStatement) :
    List (List UInt8 × List UInt8) :=
  [(statementPreimageP p seed statement, statementPreimageP p seed' statement'),
    (claimListPreimage xmssPublicKeyBytes statement.claims.xmss,
      claimListPreimage xmssPublicKeyBytes statement'.claims.xmss),
    (claimListPreimage Sphincs.PublicKey.toBytes statement.claims.sphincs,
      claimListPreimage Sphincs.PublicKey.toBytes statement'.claims.sphincs)]

/-- Research build: `HasCollision` of Keccak-256 over `p`. -/
def HasCollisionP (p : KeccakState → KeccakState) (pairs : List (List UInt8 × List UInt8)) :
    Prop :=
  ∃ q ∈ pairs, q.1 ≠ q.2 ∧ keccak256P p q.1 = keccak256P p q.2

/-- Research build: **`ExplainsStatement` over a permutation `p`** (`ExplainsStatement` is
`ExplainsStatementP keccakF1600`). -/
def ExplainsStatementP (p : KeccakState → KeccakState) (guest : LeanIsaProgram)
    (statement : NodeStatement) (decoding : SeedStatementAndWitness) : Prop :=
  (decoding.seed = deployedSeedP p guest ∧ decoding.statement = statement ∧
      NodeRelationP p (bytecodeWords guest) (deployedSeedP p guest) statement decoding.witness) ∨
    HasCollisionP p
      (collisionCandidatesP p decoding.seed decoding.statement (deployedSeedP p guest) statement)

/-- Research build: **the root as the outer verifier checks it, over a permutation `p`**
(`RootChecked` is `RootCheckedP keccakF1600`): `RootChecked` with the statement's digest and the
seed Keccak-256 over `p`. The two recomputes (the bytecode claim, the matrix claim) read no
hash. -/
def RootCheckedP (p : KeccakState → KeccakState) (guest : LeanIsaProgram)
    (outcome : ExperimentOutcome) (statement : NodeStatement) : Prop :=
  outcome.accepted ∧ outcome.program = guest ∧
    publicInputDigest outcome.input = statementDigestP p (deployedSeedP p guest) statement ∧
    statement.deferredClaim.HoldsWithShape (bytecodeWords guest) ∧
    statement.matrixClaim.Holds ∧ statement.VaultsWellFormed

/-- Research build: the permutations extending a record `edges` (every recorded edge `(x, y)` has
`π x = y`): the permutations the ideal experiment's lazily sampled `π` may still be, at its end. -/
def RecordExtensions (edges : Common.PermutationEdges KeccakState)
    (p : KeccakState → KeccakState) : Prop :=
  ∃ π : Equiv.Perm KeccakState, ⇑π = p ∧ ∀ e ∈ edges, π e.1 = e.2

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
  /-- Its rank: the index in the log of the last permutation query of its statement digest's
  Keccak-256 sponge (`statementDigestP` over the log's permutation, the first occurrence of that
  query), the query whose output is its public input's digest. -/
  rank : ℕ

/-- Research build: **a cross-level extractor**: from the root's statement (a program and a public
input), the adversary's transcript and the root proof, the extracted nodes, the root first. It
reads nothing else (straight-line: it neither queries `π` nor runs the adversary again). -/
abbrev CrossLevelExtractor (guest : LeanIsaProgram) : Type :=
  LeanIsaProgram → PublicInput → Common.OracleQueryLog → Proof → List (ExtractedNode guest)

/-- Research build: the sponge's capacity lanes of a Keccak state (lanes `17 … 24`: Keccak-256's
rate is `136` bytes, `17` lanes): what a sponge carries from one permutation call to the next
unchanged. Keccak-256 keeps lanes `17 … 24`; the duplex transcript (`Compile.Sponge`, overwrite
mode, rate lanes `0 … 15`) keeps lanes `16 … 24`, so these too. A fresh sponge's first input has
them zero (Keccak-256's zero state, the duplex's `seedInput`). -/
def capacityLanes (s : KeccakState) : Fin 8 → UInt64 := fun k ↦ s.toArray.getD (17 + k.val) 0

/-- Research build: the edges `(x, π x)` of a log's permutation queries, in order (a forward query
`π x = y` and an inverse query `π⁻¹ y = x` both give `(x, y)`). -/
def logEdges (transcript : Common.OracleQueryLog) : List (KeccakState × KeccakState) :=
  (permutationQueries transcript).map fun
    | (.forward x, y) => (x, y)
    | (.inverse y, x) => (x, y)

/-- Research build: the permutation queries of a log, in order, each as its direction (`true`
forward) and its edge `(x, π x)`: a forward query chooses `x` and draws `y`, an inverse query
chooses `y` and draws `x`. -/
def logQueries (transcript : Common.OracleQueryLog) : List (Bool × KeccakState × KeccakState) :=
  (permutationQueries transcript).map fun
    | (.forward x, y) => (true, x, y)
    | (.inverse y, x) => (false, x, y)

/-- Research build: lanes `a … a + n - 1` of a Keccak state, in order. -/
def stateLanes (s : KeccakState) (a n : ℕ) : List UInt64 :=
  (List.range n).map fun l ↦ s.toArray.getD (a + l) 0

/-- Research build: a state's digest lanes `0 … 3` (a Keccak-256 digest, a Merkle node's). -/
def digestLanes (s : KeccakState) : List UInt64 := stateLanes s 0 4

/-- Research build: a state's challenge lanes `0 … 1`, the two limbs `challengeOf` reads (a
squeezed challenge, an element of `E`). -/
def challengeLanes (s : KeccakState) : List UInt64 := stateLanes s 0 2

/-- Research build: a state's rate lanes `0 … 16` (Keccak-256's rate; the duplex's is
`0 … 15`). -/
def rateLanes (s : KeccakState) : List UInt64 := stateLanes s 0 17

/-- Research build: the query whose output query `j`'s input continues as a sponge: the latest
earlier query whose output's capacity is the input's, the input's capacity not zero (not a fresh
sponge). -/
def continuedQuery (edges : List (KeccakState × KeccakState)) (j : ℕ) : Option ℕ :=
  if capacityLanes (edges.getD j (default, default)).1 = (fun _ ↦ 0) then none
  else (List.range j).reverse.find? fun m ↦
    decide (capacityLanes (edges.getD m (default, default)).2 =
      capacityLanes (edges.getD j (default, default)).1)

/-- Research build: what query `j`'s input may have absorbed, as lanes: its rate as it is (the
duplex overwrites its rate; a fresh Keccak-256 sponge's first block), and its rate XOR the rate of
the output it continues (Keccak-256 XORs a block into the rate). -/
def absorbedViews (edges : List (KeccakState × KeccakState)) (j : ℕ) : List (List UInt64) :=
  rateLanes (edges.getD j (default, default)).1 ::
    match continuedQuery edges j with
    | some m => [List.zipWith (· ^^^ ·) (rateLanes (edges.getD j (default, default)).1)
        (rateLanes (edges.getD m (default, default)).2)]
    | none => []

/-- Research build: the data query `j`'s input carries: its absorbed views, and each view of the
input it continues followed by each of its own (a value split across two consecutive blocks of one
sponge: a digest across a Keccak-256 block boundary, two scalars across two duplex inputs). -/
def dataViews (edges : List (KeccakState × KeccakState)) (j : ℕ) : List (List UInt64) :=
  absorbedViews edges j ++
    match continuedQuery edges j with
    | some m => (absorbedViews edges m).flatMap fun v ↦ (absorbedViews edges j).map (v ++ ·)
    | none => []

/-- Research build: query `j`'s input carries the lanes `d`, in order, among its data (a digest's
four lanes: in a row in a Keccak-256 block, or as two scalars' limbs in the duplex, the zero and
tag lanes between). -/
def CarriesLanes (edges : List (KeccakState × KeccakState)) (j : ℕ) (d : List UInt64) : Prop :=
  ∃ v ∈ dataViews edges j, d.Sublist v

/-- Research build: the data a Keccak-256 block query `j` absorbed, when it continues an earlier
output (`continuedQuery`): its input's rate lanes XOR that output's (Keccak-256 XORs each block
after the first into the rate). -/
def blockData (edges : List (KeccakState × KeccakState)) (j : ℕ) : Option (List UInt64) :=
  (continuedQuery edges j).map fun m ↦
    List.zipWith (· ^^^ ·) (rateLanes (edges.getD j (default, default)).1)
      (rateLanes (edges.getD m (default, default)).2)

/-- Research build: where a statement's bytecode point sits in its digest's block `5`: the preimage
(`statementPreimage`) is the seed and three digests (`16` lanes), the vault cells (`vaultCells`,
always `16 · vaultSlots = 32` cells, `64` lanes), then the bytecode point, each coordinate two lanes,
so coordinate `i` is lanes `80 + 2i`, `81 + 2i` of the absorbed stream, and Keccak-256's block `5`
(lanes `85 … 101`, `17` to a block) holds coordinates `3 … 10` whole: coordinate `3 + t` is the
block's lanes `2t + 1`, `2t + 2`. -/
def pointLanesInBlock (data : List UInt64) (t : ℕ) : List UInt64 :=
  [data.getD (2 * t + 1) 0, data.getD (2 * t + 2) 0]

/-- Research build: query `k` of the log draws its output: a forward query on an input no earlier
query has (so the lazily sampled permutation draws `y`, not a value fixed before, possibly chosen in
an inverse query). -/
def DrawsForward (transcript : Common.OracleQueryLog) (k : ℕ) : Prop :=
  ((logQueries transcript).getD k (true, default, default)).1 = true ∧
    ∀ i < k, ((logEdges transcript).getD i (default, default)).1 ≠
      ((logEdges transcript).getD k (default, default)).1

/-- Research build: **a statement's point guessed** (the challenge part of the well-foundedness bad
event): a block query `j` whose absorbed data (`blockData`) holds, at the eight positions of a
statement digest's block `5` (`pointLanesInBlock`), the challenges of eight later fresh forward
draws `j < k₀ < … < k₇` (`challengeLanes`, the two limbs `challengeOf` reads; `K.ofLane` is the
identity on bits, so a challenge's cell bytes are its lanes): eight `128`-bit values written into an
input before they were drawn. Each tuple `(j, k₀, …, k₇)` is fixed by the log before `k₀`, and each
draw is uniform over at least `2^1600 - Q'` values, at most `2^1472` of them with given challenge
lanes, so a tuple has probability at most `(2^-127)^8`; there are at most `C(Q', 9) ≤ Q'^9 / 2^18`
tuples (`9! ≥ 2^18`): at most `Q'^9 · 2^-1034`. -/
def StatementPointGuessed (transcript : Common.OracleQueryLog) : Prop :=
  ∃ j data, blockData (logEdges transcript) j = some data ∧
    ∃ ks : List ℕ, ks.length = 8 ∧ (j :: ks).Pairwise (· < ·) ∧
      ∀ t < 8, ks.getD t 0 < (logQueries transcript).length ∧ DrawsForward transcript (ks.getD t 0) ∧
        challengeLanes ((logQueries transcript).getD (ks.getD t 0) (true, default, default)).2.2 =
          pointLanesInBlock data t

/-- Research build: **a guessed permutation value** (the well-foundedness bad event): a value the
permutation draws lands on something already used, the only way an input can contain an output that
no earlier query produced. Only fresh draws count: a forward query on an input no earlier query has
(`DrawsForward`), an inverse query on an output no earlier query has (a value an inverse query
returns as its output was chosen, not drawn). A forward draw `k` of `y`: an input at or before it
continues a sponge from `y` (its capacity `y`'s, not zero) or carries `y`'s digest lanes among its
data (`CarriesLanes`), whatever produced those lanes before (the draft before required that no
earlier output had them, which an inverse query with a chosen output defeats for free). An inverse
draw `k` of `x`: `x` starts a fresh sponge (its capacity zero) or continues an earlier output's (its
capacity an earlier output's). And a statement's point guessed (`StatementPointGuessed`). A link
whose first occurrence is an inverse query with a chosen output is not itself a draw; going back
along its sponge, each earlier step's first occurrence is a fresh draw that one of the cases catches,
or an inverse query with a chosen output, down to the sponge's first input (capacity zero, a fresh
inverse draw caught, or a fresh forward step whose successor is caught).

Why these links, with nodes ranked by their statement digest's last query (`ExtractedNode.rank`).
For a child `c` of a parent `p` the log holds, in this order outside the bad event: `c`'s digest
query (its output is `c`'s public input); the query of `p`'s batching sponge that absorbs that
digest (four lanes as data in the aggregate block, at the child's fixed offsets: the digest case);
the batching sponge's later queries, one capacity link each, among them the squeezes that draw the
bytecode point's `23` coordinates (the sumcheck's round challenges, one squeeze per round, after its
round polynomial); `p`'s digest sponge, whose block `5` carries coordinates `3 … 10` of that point
(`pointLanesInBlock`), and its later blocks, one capacity link each, up to its last query, `p`'s
rank. Every one of these is a query of the log when `p` is listed with children: they are `p`'s
in-circuit Keccak calls (its batching sponge, its children's digests) and its parent's or, for the
root, the outer verifier's (its own digest), and an execution whose calls the log does not fix is not
valid under every extension of the record, so not explained: the extractor lists a node's children
only when those calls are in the log. If `rank c ≥ rank p`, then every squeeze drawing a coordinate
comes after `p`'s last digest query, hence after block `5`, which already holds the coordinates:
outside the capacity and digest cases, the eight squeezes of coordinates `3 … 10` are fresh forward
draws after block `5` whose challenges block `5` already holds, `StatementPointGuessed`. So a cycle
needs every coordinate of a parent's point written before it is drawn, at fixed positions: eight
`128`-bit values (`2^-1016`), not one. No link from a child's transcript into its parent's is
needed, neither the child's fresh-claim challenges the parent's batching absorbs nor the parent's
trace commitment (the Reed-Solomon-encoded trace in Merkle leaves): the rank orders digests, and the
chain from a child's digest to its parent's runs through the parent's batching sponge and digest
sponge alone.

What the cases cover (checked against both sponges, `Compile.Sponge` and `keccak256With`): a link
within one sponge, by its capacity (Keccak-256 keeps lanes `17 … 24`, the duplex `16 … 24`); a digest
(`4` lanes) carried as data, within one absorbed block or across two consecutive blocks of one
sponge, in a row (Keccak-256, XORed into the rate after the first block) or as two scalars (the
duplex, overwrite): the IV and the public input's digest in `seedInput`, a child's digest the
batching absorbs, a Merkle root absorbed as two scalars. A digest case is a fresh draw of `256` or
`512` bits hitting one of at most `2^18` targets per earlier query, at most `Q'² · 2^18 · 2^-255`; the
capacity cases are below it; a statement's point guessed is at most `Q'^9 · 2^-1034`. -/
def GuessedLink (transcript : Common.OracleQueryLog) : Prop :=
  (∃ k < (logQueries transcript).length, DrawsForward transcript k ∧
      ∃ j ≤ k,
        (capacityLanes ((logEdges transcript).getD j (default, default)).1 =
            capacityLanes ((logQueries transcript).getD k (true, default, default)).2.2 ∧
          capacityLanes ((logEdges transcript).getD j (default, default)).1 ≠ (fun _ ↦ 0)) ∨
        CarriesLanes (logEdges transcript) j
          (digestLanes ((logQueries transcript).getD k (true, default, default)).2.2)) ∨
    (∃ k < (logQueries transcript).length,
      ((logQueries transcript).getD k (true, default, default)).1 = false ∧
      (∀ i < k, ((logEdges transcript).getD i (default, default)).2 ≠
        ((logEdges transcript).getD k (default, default)).2) ∧
      (capacityLanes ((logQueries transcript).getD k (true, default, default)).2.1 =
          (fun _ ↦ 0) ∨
        ∃ i < k, capacityLanes ((logEdges transcript).getD i (default, default)).2 =
          capacityLanes ((logQueries transcript).getD k (true, default, default)).2.1)) ∨
    StatementPointGuessed transcript

/-- Research build, open: **extraction is well founded** (to be proved as
`extraction_wellFounded`): outside a guessed permutation value (`GuessedLink`), every child index
the extractor `extractor` outputs names a node of its list, of rank strictly below its parent's,
and every rank is a query of the log. So the parent-to-child relation lies in `>` on ranks: no
cycle, no node naming itself or an ancestor, height at most the log's length, and induction over
the extracted nodes is well-founded induction on rank. Two parents may share a child (a DAG).

A rank is a node's statement digest's last query (`ExtractedNode.rank`), and the links the proof
uses are `GuessedLink`'s docstring's: a child's digest absorbed by its parent's batching sponge
(digest case), the batching and digest sponges' capacity links, and the parent's point at block `5`
of its digest sponge (`StatementPointGuessed`); neither a child's transcript nor the parent's trace
commitment. It holds of an extractor that lists a node's children only when the node's in-circuit
Keccak calls (its batching sponge, its children's digest sponges) and its own digest sponge are
queries of the log; an extractor that lists fewer children meets it more easily but then fails
`CrossLevelExplained`, which `CrossLevelSoundIdeal`'s event counts. -/
def ExtractionWellFounded {guest : LeanIsaProgram} (extractor : CrossLevelExtractor guest) :
    Prop :=
  ∀ program input transcript proof, ¬ GuessedLink transcript →
    ∀ n ∈ extractor program input transcript proof,
      n.rank < (logEdges transcript).length ∧
      ∀ j ∈ n.children, ∃ c ∈ (extractor program input transcript proof)[j]?, c.rank < n.rank

/-- Research build: **every extracted node explained, over the permutations `Ps`**: the first node
is the root, of statement `statement` on `rootInput`, and every node `n`, over every permutation
`p` of `Ps`, is valid on its input (`ValidExecutionP p`), its decoding's statement digest
(Keccak-256 over `p`, `statementDigestP p`) is its input's, its decoding's seed is the guest
program's seed over `p` (`deployedSeedP p`), and its decoding's witness holds its statement over `p`
(`NodeRelationP p`: the signature verifiers, the DA digest and commitment, the children's digests,
the deferring verifier and the batching, all over `p`); the decoder program outputs its decoding
within its budget; the decoding's statement is `n`'s, its vault chains the Rust's; and its children
are nodes of the list whose statements are its decoding's children's, in order. For the root, over
each `p` of `Ps`, this is `ExplainsStatementP p` without its collision case
(`lean_vm`'s `explainsStatementP_of_crossLevelExplained`), so at `p = keccakF1600`
`ExplainsStatement`, `AggregateSound`'s explanation. -/
def CrossLevelExplained {guest : LeanIsaProgram} (guestWitnessDecoder : LeanVM.Cost.MachineProgram)
    (Ps : (KeccakState → KeccakState) → Prop) (statement : NodeStatement)
    (rootInput : PublicInput) (nodes : List (ExtractedNode guest)) : Prop :=
  (∃ root ∈ nodes.head?, root.statement = statement ∧ root.input = rootInput) ∧
    ∀ n ∈ nodes,
      (∀ p, Ps p → ValidExecutionP p guest n.input n.execution ∧
        statementDigestP p n.decoding.seed n.statement = publicInputDigest n.input ∧
        n.decoding.seed = deployedSeedP p guest ∧
        NodeRelationP p (bytecodeWords guest) (deployedSeedP p guest) n.statement
          n.decoding.witness) ∧
      Cost.outputWithin guestWitnessDecoder guestWitnessDecoderSizeBound
          (guestWitnessDecoderBudget n.execution)
          (Cost.encodeGuestWitnessDecoderInput guest n.execution) =
        some (Cost.encodeValue n.decoding) ∧
      n.decoding.statement = n.statement ∧ n.statement.VaultsWellFormed ∧
      n.children.map (fun j ↦ nodes[j]?.map ExtractedNode.statement) =
        n.decoding.witness.children.map (fun c ↦ some c.statement)

/-- Research build: **the cross-level bound** for `Q` permutation queries, one union bound over the
one log (`Q'` = `Q + 2^14`, the adversary's queries and the outer verifier's): extraction
`Q' · 2^-125`, collisions `5 Q'² · 2^-256`, a guessed permutation value (`GuessedLink`)
`Q'² · 2^18 · 2^-255` for a digest and `Q'^9 · 2^-1034` for a statement's point
(`StatementPointGuessed`: eight `128`-bit challenges at fixed positions of one digest block, all
drawn after it), the bytecode batching `(Q' + 1) · max(2M - 3, 8) · 2^-130` and the matrix batching
`(Q' + 1) · max(3M - 4, 16) · 2^-131`, at `M = 17` (at most `16` children, `MAX_RECURSIONS`). No
factor per level. The bound is below `2^-32` for `Q' ≤ 2^91` (the extraction and batching terms,
about `Q' · 2^-123.6`, then dominate; the point term is below `2^-34` up to `Q' ≈ 2^111`) and below
`1` for `Q' ≤ 2^114` (the point term reaches `1` at `Q' ≈ 2^114.9`). The draft before charged a
single `128`-bit challenge anywhere in any input, `Q'² · 2^12 · 2^-127`, below `1` only for
`Q' < 2^57`. -/
noncomputable def crossLevelBound (Q : ℕ) : ℝ≥0∞ :=
  (Q + 2 ^ 14 : ℝ≥0∞) * (2 : ℝ≥0∞)⁻¹ ^ 125 + 5 * (Q + 2 ^ 14 : ℝ≥0∞) ^ 2 * (2 : ℝ≥0∞)⁻¹ ^ 256 +
    (Q + 2 ^ 14 : ℝ≥0∞) ^ 2 * 2 ^ 18 * (2 : ℝ≥0∞)⁻¹ ^ 255 +
    (Q + 2 ^ 14 : ℝ≥0∞) ^ 9 * (2 : ℝ≥0∞)⁻¹ ^ 1034 +
    ((Q + 2 ^ 14 : ℝ≥0∞) + 1) * (max (2 * 17 - 3) 8 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 130 +
    ((Q + 2 ^ 14 : ℝ≥0∞) + 1) * (max (3 * 17 - 4) 16 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 131

open OracleComp OracleSpec in
/-- Research build, open: **cross-level soundness over the random permutation** (to be proved, no
assumption). In the ideal experiment (`crossLevelExperimentIdeal`: the adversary, `Q ≤ 2^128`
queries to `π` and `π⁻¹`, then the outer verifier, the permutation lazily sampled), the
probability that the root is checked as the outer verifier checks it, over `π` (`RootCheckedP`
over every permutation extending the run's record: accepted, the guest, the digest under the seed,
both Keccak-256 over `π`, both recomputes, the bytecode claim and the matrix claim, vault chains well
formed) and yet the extracted nodes are not all explained over the permutation as far as it is
sampled (`CrossLevelExplained` over the permutations extending the run's record, `RecordExtensions`,
the node relation over `π` included) is at most `crossLevelBound Q`. Child validity is not assumed:
it is in the event.

The root's digest. The deployed outer verifier hashes the one statement it is given with the
deployed Keccak-256 (`statement_digest`, `AggregateProof::verify`, `crates/aggregation/src/proof.rs`)
and its seed is the IV over the deployed Keccak-f[1600]. In this model every Keccak-f[1600]
evaluation, the circuit's and the outer verifier's, is `π`, so that recompute is Keccak-256 over `π`
and the seed the IV over `π` (`deployedSeedP π`, which the verifier `verifyWith π` itself queries,
so the record holds it). The event counts a statement only where the record fixes its digest to the
input's (the same under every extension). The recompute run as further queries after the verifier
would differ only where the record does not fix the digest of the one statement the outer verifier is
given: the recompute's last call then has a fresh input, and its first four lanes are the input's
digest with probability at most `2^1344 / (2^1600 - Q')`, about `2^-256` (a written argument, not
proved here). Over the deployed Keccak-f[1600] (`CrossLevelSoundKeccak`) `RootCheckedP keccakF1600`
is `RootChecked` (`lean_vm`'s `rootCheckedP_keccakF1600`), the deployed recompute exactly. -/
def CrossLevelSoundIdeal (guest : LeanIsaProgram) (guestWitnessDecoder : LeanVM.Cost.MachineProgram)
    (extractor : CrossLevelExtractor guest) : Prop :=
  ∀ (adversary : RandomPermutationAdversary) (Q : ℕ),
    Common.QueryCostAtMost adversary Common.permutationCallCost Q → Q ≤ 2 ^ 128 →
    Pr{let r ← crossLevelExperimentIdeal adversary}[∃ statement : NodeStatement,
      (∀ p, RecordExtensions r.2 p → RootCheckedP p guest r.1 statement) ∧
      ¬ CrossLevelExplained guestWitnessDecoder (RecordExtensions r.2) statement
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
      RootCheckedP keccakF1600 guest outcome statement ∧
      ¬ CrossLevelExplained guestWitnessDecoder (· = keccakF1600) statement outcome.input
          (extractor outcome.program outcome.input outcome.transcript outcome.proof)] ≤
    Pr{let r ← crossLevelExperimentIdeal adversary}[∃ statement : NodeStatement,
      (∀ p, RecordExtensions r.2 p → RootCheckedP p guest r.1 statement) ∧
      ¬ CrossLevelExplained guestWitnessDecoder (RecordExtensions r.2) statement
          r.1.input (extractor r.1.program r.1.input r.1.transcript r.1.proof)] + δ

open OracleComp OracleSpec in
/-- Research build, open: **cross-level soundness over the deployed Keccak-f[1600]**, conditional:
exactly as strong as its assumption `KeccakInstantiation` (written here as a hypothesis). Under it,
an adversary of size at most `t` making at most `Q ≤ 2^128` oracle calls fails the deployed
cross-level event (`RootCheckedP keccakF1600`, which is `RootChecked`, and the extracted nodes not
all explained over Keccak-f[1600], where `ValidExecutionP keccakF1600` is `ValidExecution`,
`statementDigestP keccakF1600` is `statementDigest`, `deployedSeedP keccakF1600` is `deployedSeed`
and `NodeRelationP keccakF1600` is `NodeRelation`) with probability at most `crossLevelBound Q + δ`.
It follows from `CrossLevelSoundIdeal` and the assumption; neither is proved.

What it says of the root, against `AggregateSound`: outside its event, the root node's decoding
explains the root's statement (`ExplainsStatement`, without the collision case:
`lean_vm`'s `explainsStatement_of_crossLevelExplained_keccak`, given that the straight-line
extractor yields the root node's execution). It does not imply `AggregateSound` as a theorem: the two
are probabilities in different experiments (`AggregateSound`'s, `knowledgeSoundnessExperiment`, has
`π` outside the circuit and Keccak-f[1600] inside it; this one has Keccak-f[1600] on both sides);
its event also requires the matrix claim (`DeferredMatrixClaim.Holds`), which `AggregateSound`'s
does not; and its bound is larger. `AggregateSound` stays an end statement beside it. -/
def CrossLevelSoundKeccak (guest : LeanIsaProgram) (guestWitnessDecoder : LeanVM.Cost.MachineProgram)
    (extractor : CrossLevelExtractor guest) : Prop :=
  ∀ (size : RandomPermutationAdversary → ℕ) (t : ℕ) (δ : ℝ≥0∞),
    KeccakInstantiation guestWitnessDecoder extractor size t δ →
    ∀ (adversary : RandomPermutationAdversary) (Q : ℕ), size adversary ≤ t →
      Common.QueryCostAtMost adversary Common.permutationCallCost Q → Q ≤ 2 ^ 128 →
      Pr{let outcome ← crossLevelExperimentKeccak adversary}[∃ statement : NodeStatement,
        RootCheckedP keccakF1600 guest outcome statement ∧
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
