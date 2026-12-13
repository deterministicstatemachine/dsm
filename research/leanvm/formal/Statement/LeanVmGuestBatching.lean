module

public import Statement.LeanVm

/-!
# The leanISA guest program: the batching of the children's claims

The batching program `LeanVmGuest.lean`'s `DeferredClaimBatched` runs, transcribed: the claim a
node defers on the guest program's bytecode (`DeferredBytecodeClaim`), what a node knows of each child
(`ChildClaims`), and the batching of the children's deferred claims as a program of the verifier's
language (`Batch.nodeBatchingProgram`). Reference material: a first reading takes the program as
the batching of `crates/aggregation/src/deferred.rs` and looks things up here.

Transcribed from leanVM: the modules of
`crates/aggregation/src/` and `guests/lean_ethereum.py`,
cited by their items' names.
-/

@[expose] public section

namespace LeanVM.Node

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.KeccakHash
open LeanVM.Protocol.Compile LeanVM.Protocol.Verifier

/-! ## The deferred claim -/

/-- The claim a statement defers on the stacked bytecode: its value at a point (`DeferredBytecodeClaim`,
`crates/aggregation/src/deferred.rs`), the shape of a proof's claim (`BytecodeClaim`). -/
abbrev DeferredBytecodeClaim : Type := BytecodeClaim

/-- The cells a deferred claim is hashed and absorbed as, and a proof's claim on the bytecode
exported as: the point, then the value (`DeferredBytecodeClaim::cells`,
`crates/aggregation/src/deferred.rs`; the guest program's `defer_stmt`, and `verify_sub`'s
`defer_out`, `lean_ethereum.py`). -/
def DeferredBytecodeClaim.cells (claim : DeferredBytecodeClaim) : List E :=
  claim.bytecodePoint ++ [claim.bytecodeValue]

/-- Research build: the claim a statement defers on Flock's BLAKE3 matrices `A0`, `B0`: their
multilinear extensions' values at a point, rows' variables then columns' (`DeferredMatrixClaim`,
`crates/aggregation/src/deferred.rs`); what makes it true is `DeferredMatrixClaim.Holds`. -/
structure DeferredMatrixClaim where
  /-- The point, `2 · BLAKE3_R1CS_LOG_SIZE` coordinates. -/
  point : List E
  /-- `A0`'s value there. -/
  a : E
  /-- `B0`'s value there. -/
  b : E

/-- The cells a deferred matrix claim is hashed and absorbed as: the point, then the two values
(`DeferredMatrixClaim::cells`). -/
def DeferredMatrixClaim.cells (claim : DeferredMatrixClaim) : List E :=
  claim.point ++ [claim.a, claim.b]

/-- Research build: `A0`'s and `B0`'s multilinear extensions at a point of `2 · blake3R1csLogSize`
coordinates, the rows' then the columns' (`matrix_values`, `crates/verifier/src/flock.rs`): the
circuit walked forward on `eq` at the columns' coordinates (`blake3RowValues`, `A0 w` and `B0 w`),
each read at the rows' coordinates. -/
def matrixValues (point : List E) : E × E :=
  let (left, right) :=
    blake3RowValues (eqKernel (point.drop blake3R1csLogSize)).toArray
  (multilinearEval left.toList (point.take blake3R1csLogSize),
    multilinearEval right.toList (point.take blake3R1csLogSize))

/-- Research build: **a deferred matrix claim holds**: its point has `2 · blake3R1csLogSize`
coordinates and its two values are `A0`'s and `B0`'s there, the values the Rust recomputes from the
point on receipt (`DeferredMatrixClaim::recompute`, `crates/aggregation/src/deferred.rs`; the outer
verifier's `DeferredClaim::recompute`, `crates/aggregation/src/proof.rs`). -/
def DeferredMatrixClaim.Holds (claim : DeferredMatrixClaim) : Prop :=
  claim.point.length = 2 * blake3R1csLogSize ∧ (claim.a, claim.b) = matrixValues claim.point

/-- Research build: everything a node defers, the bytecode claim and the matrix claim
(`DeferredClaim`, `crates/aggregation/src/deferred.rs`). -/
structure DeferredClaim extends DeferredBytecodeClaim where
  /-- The claim on Flock's matrices. -/
  matrix : DeferredMatrixClaim

/-- Research build: the claim on Flock's `A0`, `B0` a child's verification raises
(`FreshFlockClaim`, `crates/aggregation/src/deferred.rs`): its lincheck's matrix part
`Σ_(r, c) (A0 + α B0)[r][c] U(r) W(c)`, that `α`, the skip coordinate, the zerocheck's first
`flockNumLincheckRounds` coordinates, the lincheck's round challenges, and the `64` slices. The
guest program takes the matrix part as advice (`flock_matrix`) and defers it. -/
structure FreshFlockClaim where
  /-- The lincheck's matrix part. -/
  matrix : E
  /-- The lincheck's batching challenge `α`. -/
  alpha : E
  /-- The skip coordinate `z_skip`. -/
  zSkip : E
  /-- The zerocheck's first `flockNumLincheckRounds` coordinates. -/
  zchi : List E
  /-- The lincheck's round challenges, in round order. -/
  rs : List E
  /-- The `64` slices. -/
  s : List E

/-- The cells of a fresh Flock claim, in the guest program's `defer_out` order after the
bytecode's (`FreshFlockClaim::cells`). -/
def FreshFlockClaim.cells (claim : FreshFlockClaim) : List E :=
  [claim.matrix, claim.alpha, claim.zSkip] ++ claim.zchi ++ claim.rs ++ claim.s

/-- The fresh Flock claim of a verification's Flock claims, with the matrix part `matrix`
(`FreshFlockClaim::of`). -/
def FreshFlockClaim.ofFlockClaims (claims : FlockClaims) (matrix : E) : FreshFlockClaim :=
  ⟨matrix, claims.alpha, claims.zSkip, claims.chi.take flockNumLincheckRounds,
    claims.roundChallenges, claims.s⟩

/-- The row weights `U` of a fresh Flock claim's bilinear form, `2^blake3R1csLogSize` of them:
the skip coordinate's Lagrange weights on `PHI[:2^flockKSkip]` in the low index bits, times `eq`
at `zchi` above (`FreshFlockClaim::weights`' `build_quirky_eq_table(z_skip, zchi, FLOCK_K_SKIP)`,
an outer product, the skip index low). -/
def FreshFlockClaim.rowWeights (claim : FreshFlockClaim) : List E :=
  (eqKernel claim.zchi).flatMap fun high ↦
    (flockLagrangeWeights (2 ^ flockKSkip) claim.zSkip).map (· * high)

/-- The column weights `W` of a fresh Flock claim's bilinear form: column `col`'s slice
`s[col mod 64]` times, for each round challenge `rs_j`, `rs_j` or `1 + rs_j` by the column's bit
`blake3R1csLogSize - 1 - j` (`FreshFlockClaim::weights`; the rounds bind the column's bits top
down, so `eq` at the reversed challenges above the slice's bits, `flockSliceColumns`). -/
def FreshFlockClaim.columnWeights (claim : FreshFlockClaim) : List E :=
  (flockSliceColumns kBits claim.s.toArray (eqKernel claim.rs.reverse).toArray).toList

/-- Research build: a fresh Flock claim's bilinear form, `Σ_(r, c) (A0 + α B0)[r][c] U(r) W(c)`: the
circuit walked forward on the column weights (`blake3RowValues`, `A0 W` and `B0 W`), met with the
row weights, `B0`'s part times `α` (`matrix_batch`'s `form`, `crates/aggregation/src/deferred.rs`,
which asserts that a child's fresh matrix claim is it). -/
def FreshFlockClaim.matrixForm (claim : FreshFlockClaim) : E :=
  let values := blake3RowValues claim.columnWeights.toArray
  dot claim.rowWeights (List.zipWith (fun a b ↦ a + claim.alpha * b) values.1.toList values.2.toList)

/-- Research build: **a fresh Flock claim holds**: its matrix part is its bilinear form
(`FreshFlockClaim.matrixForm`; the guest program takes the part as advice, `flock_matrix`, and the
parent's matrix batch is what holds it to the form). -/
def FreshFlockClaim.Holds (claim : FreshFlockClaim) : Prop :=
  claim.matrix = claim.matrixForm

/-- Research build: **the advice and the verifier's inline term**: of the claims Flock's lincheck
leaves, the zerocheck's coordinates at least `flockNumLincheckRounds` and the lincheck's round
challenges `flockNumLincheckRounds` (as `verifyFlockLincheck` leaves them), the fresh Flock claim with
matrix part `advice` holds exactly when `advice` is the lincheck terminal's matrix part the
verifier computes inline (`flockMatrixTerm`, `matrix_term`, `crates/verifier/src/flock.rs`). The
guest program checks the lincheck's terminal with the advice (`verify_flock`'s `matpart`,
`lean_ethereum.py`) where the statement's deferring verifier computes the term
(`verifyFlockLincheck`); the Rust ties the two through the parent's matrix batch
(`matrix_batch`, `crates/aggregation/src/deferred.rs`), whose soundness
(`Guest.Batch.BatchingMatrixSound`, `LeanVmGuestCompleteness.lean`) makes every child's fresh Flock
claim hold, and so by this the advice the inline term. Both sides are the same sum over the
circuit's rows, `Σ_h eq(zchi, h) Σ_l L_l(z_skip) (A0 W + α B0 W)[64h + l]`, the row weights the
skip coordinate's Lagrange weights times `eq` at the zerocheck's coordinates; proved by
`LeanVM.Node.flockMatrixAdviceTie_holds` (`lean_vm/LeanVM/Guest/Batch/MatrixTie.lean`). -/
def FlockMatrixAdviceTie : Prop :=
  ∀ (claims : FlockClaims) (advice : E), flockNumLincheckRounds ≤ claims.chi.length →
    claims.roundChallenges.length = flockNumLincheckRounds →
    ((FreshFlockClaim.ofFlockClaims claims advice).Holds ↔ advice = flockMatrixTerm claims)

/-! ## The batching program

The batching of the children's deferred claims (`aggregate_claims`, `lean_ethereum.py`;
`aggregate_deferred_claims`, `crates/aggregation/src/deferred.rs`), as a program of the verifier's
language (`VerifierProgram`): the cells absorbed before the challenge (`cellsBeforeChallenge`: the
count `n` as `g^n`, then each child's words, each padded with zeros to a whole rate), then a proof of
work of `batchLambdaGrindBits` bits and one challenge, whose powers are the lambdas, the sumcheck's `log₂ |bytecode|` rounds
(`sumcheckRoundsProgram`) and the final value, accepted if the final claim is the value times the
batched weight and the deferred claim meets a check (`batchingAfterChildren`); run from the batching
transcript's seed (`runBatching`). -/

/-- What a node knows of one child: the child's public input, the claims its proof makes (on the
bytecode, `freshClaim`, and research build: on Flock's matrices, `freshFlock`), and the claims its
statement defers (`carriedClaim`, and research build: `carriedMatrix`). -/
structure ChildClaims where
  /-- The child's public input. -/
  publicInput : Digest
  /-- The claim the child's proof makes. -/
  freshClaim : BytecodeClaim
  /-- Research build: the claim on Flock's matrices the child's verification raises. -/
  freshFlock : FreshFlockClaim
  /-- The claim the child's statement defers. -/
  carriedClaim : DeferredBytecodeClaim
  /-- Research build: the claim on Flock's matrices the child's statement defers. -/
  carriedMatrix : DeferredMatrixClaim

/-- The words the batching absorbs of a child: its public input's two cells, its proof's claims
(the bytecode's, then Flock's), the claims its statement defers (the bytecode's, then the
matrices') (`AGG_CHILD_WORDS`, `lean_ethereum.py`; `aggregate_deferred_claims`'s `words`,
`crates/aggregation/src/deferred.rs`). -/
def ChildClaims.words (child : ChildClaims) : List E :=
  [(digestHalves child.publicInput).1, (digestHalves child.publicInput).2] ++
    DeferredBytecodeClaim.cells child.freshClaim ++ child.freshFlock.cells ++
    child.carriedClaim.cells ++ child.carriedMatrix.cells

/-- The prover's part of a batching: the nonce of the proof of work before the challenge, the
sumcheck's rounds and the bytecode's value at its end (`bc_sumcheck_msgs`, `bc_star_hint`). -/
structure BatchingHints where
  /-- The nonce of the proof of work before the batching challenge, sent only if it is of nonzero
  bits (`Batch.lambdaGrindNonceCells`). -/
  lambdaGrindNonce : E
  /-- Each round's message `(g(1), g(∞))`. -/
  sumcheckMessages : List (E × E)
  /-- The bytecode's value at the sumcheck's final point. -/
  finalBytecodeValue : E
  /-- Research build: the nonce of the proof of work before the matrix batch's challenge
  (`matrix_batch`, `crates/aggregation/src/deferred.rs`), sent only if it is of nonzero bits. -/
  matrixGrindNonce : E
  /-- Research build: each round's message `(g(1), g(∞))` of the matrix batch's sumcheck, rows first. -/
  matrixMessages : List (E × E)
  /-- Research build: `A0`'s and `B0`'s values at the matrix sumcheck's final point (`mat_stars_hint`). -/
  finalMatrixValues : E × E

/-- The batching transcript's label (`RECURSION_AGG_LABEL`,
`crates/aggregation/src/deferred.rs`). -/
def batchingLabel : List UInt8 := "leanvm/recursion-aggregation/v1".toUTF8.toList

end LeanVM.Node

namespace LeanVM.Guest.Batch

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.KeccakHash
open LeanVM.Protocol.Compile LeanVM.Protocol.Verifier LeanVM.Node

/-- The most children a node has, the arity of an aggregation tree (`MAX_RECURSIONS`,
`crates/aggregation/src/lib.rs`, which the guest program's `MAX_RECURSIONS`, `lean_ethereum.py`, is
set to). -/
def maxRecursions : ℕ := 16

/-- The bits of the proof of work before the batching challenge, whose powers weigh at most
`2 · maxRecursions` claims: `grinding_bits(2 · MAX_RECURSIONS - 1)` (`BATCH_LAM_GRIND_BITS`,
`crates/aggregation/src/deferred.rs`), `2` at `maxRecursions = 16`; at zero bits the batching
neither reads nor absorbs a nonce (`grindProofOfWork`; the guest program's
`const(BATCH_LAM_GRIND_BITS == 0)`). -/
def batchLambdaGrindBits : ℕ := grindingBits (2 * maxRecursions - 1)

/-- The proof of work's nonce in the batching's messages: the nonce, unless the proof of work is of
zero bits (`aggregate_deferred_claims`'s `messages`; `BC_LAM_WORDS`, `lean_ethereum.py`). -/
def lambdaGrindNonceCells (hints : BatchingHints) : List E :=
  if batchLambdaGrindBits = 0 then [] else [hints.lambdaGrindNonce]

/-- Research build: the bits of the proof of work before the matrix batch's challenge, whose powers
weigh at most `3 · maxRecursions` claims (`MAT_LAM_GRIND_BITS`, `crates/aggregation/src/deferred.rs`). -/
def matrixLambdaGrindBits : ℕ := grindingBits (3 * maxRecursions - 1)

/-- Research build: the matrix batch's nonce in its messages, unless its proof of work is of zero
bits (`matrix_batch`'s `messages`). -/
def matrixGrindNonceCells (hints : BatchingHints) : List E :=
  if matrixLambdaGrindBits = 0 then [] else [hints.matrixGrindNonce]

/-- A round's cells in the batching's messages: `(g(1), g(∞))`. A round, of degree two, grinds
`grindingBits 2` bits (`absorb_round`), zero at `securityBits = 125`, so it sends no nonce and
`BatchingHints` holds none (`BC_ROUND_WORDS = 2`, `lean_ethereum.py`). Were `grindingBits 2`
nonzero, `sumcheckRoundsProgram` would read a nonce these cells lack: the guest program's
completeness proofs (`lean_vm`) and the comparison of the guest's streams with the Rust's
(`guest-diff`) would fail, until `BatchingHints` carried the rounds' nonces. -/
def sumcheckRoundCells (g : E × E) : List E := [g.1, g.2]

/-- The zeros that pad `wordCount` words to a whole rate. -/
def zerosToWholeRate (wordCount : ℕ) : ℕ := (rateScalars - wordCount % rateScalars) % rateScalars

/-- Words padded with zeros to a whole rate, `rateScalars` words (`pad`,
`crates/aggregation/src/deferred.rs`; `AGG_CHILD_PAD`). -/
def _root_.LeanVM.Node.padToRate (words : List E) : List E :=
  words ++ List.replicate (zerosToWholeRate words.length) 0

/-- **The lambdas of one challenge `λ`**: child `i`'s pair `(λ^(2i), λ^(2i+1))`, for its fresh
claim and its carried one (`lean_ethereum.py`, `crates/aggregation/src/deferred.rs`). -/
def lambdaPowers (challenge : E) (childCount : ℕ) : List (E × E) :=
  (List.range childCount).map fun i ↦ (challenge ^ (2 * i), challenge ^ (2 * i + 1))

/-- The bytecode's batched claim at the lambdas. -/
def batchedClaim (children : List ChildClaims) (lambdas : List (E × E)) : E :=
  sumE (List.zipWith (fun child l ↦
    l.1 * child.freshClaim.bytecodeValue + l.2 * child.carriedClaim.bytecodeValue) children lambdas)

/-- The bytecode's batched weight at `point`. -/
def batchedBytecodeWeight (children : List ChildClaims) (lambdas : List (E × E))
    (point : List E) : E :=
  sumE (List.zipWith (fun child l ↦
    l.1 * eqEval child.freshClaim.bytecodePoint point +
      l.2 * eqEval child.carriedClaim.bytecodePoint point) children lambdas)

/-- Research build: the matrix batch's batched claim at the challenge `λ`: child `t`'s fresh
claim weighted `λ^(3t)`, its carried `A0` and `B0` values `λ^(3t+1)` and `λ^(3t+2)`
(`matrix_batch`, `crates/aggregation/src/deferred.rs`). -/
def matrixBatchedClaim (children : List ChildClaims) (challenge : E) : E :=
  sumE (children.zipIdx.map fun (child, t) ↦
    challenge ^ (3 * t) * (child.freshFlock.matrix +
      challenge * (child.carriedMatrix.a + challenge * child.carriedMatrix.b)))

/-- Research build: the matrix batch's weights at the point `(rowPoint, columnPoint)`, `A0`'s then
`B0`'s: child `t`'s fresh claim's `U(rowPoint)·W(columnPoint)` with coefficients `λ^(3t)` and
`λ^(3t)·α`, its carried claim's `eq` at its point with `λ^(3t+1)` and `λ^(3t+2)` (`matrix_batch`'s
terminal, `wa[0]` and `wb[0]`: each claim's row weights folded at the row challenges times its
column weights folded at the column challenges). -/
def matrixBatchedWeights (children : List ChildClaims) (challenge : E)
    (rowPoint columnPoint : List E) : E × E :=
  let terms := children.zipIdx.map fun (child, t) ↦
    let power := challenge ^ (3 * t)
    let fresh := multilinearEval child.freshFlock.rowWeights rowPoint *
      multilinearEval child.freshFlock.columnWeights columnPoint
    let carried := eqEval (child.carriedMatrix.point.take blake3R1csLogSize) rowPoint *
      eqEval (child.carriedMatrix.point.drop blake3R1csLogSize) columnPoint
    (power * fresh + power * challenge * carried,
      power * child.freshFlock.alpha * fresh + power * challenge * challenge * carried)
  (sumE (terms.map (·.1)), sumE (terms.map (·.2)))

/-- **The round polynomial** from the claim before the round and its message `(g(1), g(∞))`:
`g(0) = claim + g(1)`, and `g(x) = (g(∞)·x + g(0) + g(1) + g(∞))·x + g(0)`, the degree-2 round
polynomial whose `g(0)` the claim fixes. -/
def sumcheckRoundPolynomial (claim : E) (g : E × E) (x : E) : E :=
  (g.2 * x + ((claim + g.1) + g.1 + g.2)) * x + (claim + g.1)

/-- `roundCount` rounds of the batching sumcheck from `claim`: read `g(1)` and `g(∞)`, a proof of
work of `grindingBits 2` bits, none at zero (`absorb_round`), sample the challenge, fold
(`sumcheckRoundPolynomial`). The challenges and the final claim. -/
def sumcheckRoundsProgram : (claim : E) → (roundCount : ℕ) → VerifierProgram (List E × E)
  | claim, 0 => pure ([], claim)
  | claim, roundCount + 1 => do
    let g1 ← VerifierProgram.readScalar
    let gInfinity ← VerifierProgram.readScalar
    VerifierProgram.grindProofOfWork (grindingBits 2)
    let challenge ← VerifierProgram.sampleChallenge
    let rest ← sumcheckRoundsProgram (sumcheckRoundPolynomial claim (g1, gInfinity) challenge)
      roundCount
    return (challenge :: rest.1, rest.2)

open Classical in
/-- **The batching after its children**: a proof of work, one challenge and the lambdas of its powers, the
sumcheck's `log₂ |bytecode|` rounds; research build: then the matrix batch (`matrix_batch`,
`crates/aggregation/src/deferred.rs`), a proof of work of `matrixLambdaGrindBits` bits, one
challenge `λ_m`, and the sumcheck's `2 · blake3R1csLogSize` rounds, rows first. Then the final
values, the bytecode's (`bc_star_hint`) and `A0`'s and `B0`'s (`mat_stars_hint`), the two final
checks, and `deferredClaimCheck` of the deferred claims.

The Rust and the guest program absorb none of the final values: `bc_star_hint` is a hint read
before the matrix batch, but not observed, so the matrix batch's proof of work and challenges do not
depend on it. The verifier's language absorbs every scalar it reads; reading the three values after
the matrix sumcheck's last challenge, where no challenge follows, makes their absorption change
nothing the run samples, so the challenges are the Rust's, and the checks, which read nothing, are
the same where they sit. -/
noncomputable def batchingAfterChildren (deferredClaimCheck : DeferredClaim → Prop)
    (bytecode : List K) (children : List ChildClaims) : VerifierProgram Bool := do
  VerifierProgram.grindProofOfWork batchLambdaGrindBits
  let challenge ← VerifierProgram.sampleChallenge
  let lambdas := lambdaPowers challenge children.length
  let rounds ← sumcheckRoundsProgram (batchedClaim children lambdas) (Nat.log2 bytecode.length)
  VerifierProgram.grindProofOfWork matrixLambdaGrindBits
  let matrixChallenge ← VerifierProgram.sampleChallenge
  let matrixRounds ← sumcheckRoundsProgram (matrixBatchedClaim children matrixChallenge)
    (2 * blake3R1csLogSize)
  let finalValue ← VerifierProgram.readScalar
  let finalA ← VerifierProgram.readScalar
  let finalB ← VerifierProgram.readScalar
  let weights := matrixBatchedWeights children matrixChallenge
    (matrixRounds.1.take blake3R1csLogSize) (matrixRounds.1.drop blake3R1csLogSize)
  VerifierProgram.require (rounds.2 = finalValue * batchedBytecodeWeight children lambdas rounds.1 ∧
    matrixRounds.2 = finalA * weights.1 + finalB * weights.2 ∧
    deferredClaimCheck ⟨⟨rounds.1, finalValue⟩, ⟨matrixRounds.1, finalA, finalB⟩⟩)
  return true

/-- The count's cells: the generator's power, padded to a whole rate. -/
def childCountCells (childCount : ℕ) : List E := padToRate [Verifier.gpow childCount]

/-- A child's cells: its words, padded to a whole rate. -/
def childCells (child : ChildClaims) : List E := padToRate child.words

/-- What the batching absorbs before its first challenge. -/
def cellsBeforeChallenge (children : List ChildClaims) : List E :=
  childCountCells children.length ++ children.flatMap childCells

/-- **The batching of a node's children** (`aggregate_claims`): what it absorbs before its first
challenge (`cellsBeforeChallenge`, the count's cells and the children's), read as they are, then the
batching after them, its deferred claim meeting `deferredClaimCheck`. -/
noncomputable def nodeBatchingProgram (deferredClaimCheck : DeferredClaim → Prop)
    (bytecode : List K) (children : List ChildClaims) : VerifierProgram Bool := do
  let cells ← VerifierProgram.readScalars (cellsBeforeChallenge children).length
  VerifierProgram.require (cells = cellsBeforeChallenge children)
  batchingAfterChildren deferredClaimCheck bytecode children

/-- **The batching transcript run**, over a permutation `π` in any monad: from the seed
`π(H(label) ‖ 0)`, `H` Keccak-256 over `π` (`FiatShamirState::from_label`; the guest program bakes
its capacity, `AGG_SEED_*`, `crates/aggregation/src/placeholders.rs`), the program on the proof. -/
noncomputable def runBatching {m : Type → Type} [Monad m] (π : KeccakState → m KeccakState)
    (program : VerifierProgram Bool) (proof : Proof) : m Bool := do
  let seed ← π (seedInput (← keccak256With π batchingLabel) (Vector.replicate 4 0))
  runProof π program seed proof

/-- The stream of a node's batching: the count's and the children's cells, the proof of work's
nonce, if it grinds (`lambdaGrindNonceCells`), the sumcheck's messages `(g(1), g(∞))`
(`sumcheckRoundCells`); research build: the matrix batch's nonce, if it grinds
(`matrixGrindNonceCells`), and its sumcheck's messages; then the final values, the bytecode's,
`A0`'s and `B0`'s (`batchingAfterChildren` reads them last). -/
def batchingStream (children : List ChildClaims) (hints : BatchingHints) : List E :=
  cellsBeforeChallenge children ++ lambdaGrindNonceCells hints ++
    hints.sumcheckMessages.flatMap sumcheckRoundCells ++ matrixGrindNonceCells hints ++
    hints.matrixMessages.flatMap sumcheckRoundCells ++
    [hints.finalBytecodeValue, hints.finalMatrixValues.1, hints.finalMatrixValues.2]

end LeanVM.Guest.Batch

end
