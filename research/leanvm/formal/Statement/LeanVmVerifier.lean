module

public import Statement.LeanIsa
public import Mathlib.Algebra.BigOperators.Group.Finset.Basic

/-!
# The leanVM verifier

The readable reference of the deployed Rust verifier (`crates/verifier`), which the differential
tests compare it with. Every citation names an item of the Rust in this tree and its file,
with its path at its first citation. The Lean is the Rust's
checked walk, `verify_execution`; `replay_unchecked`, the same walk with the checks left out, is
not transcribed. Part 1 fixes the WHIR parameters. Part 2 is the transcript: a program
`VerifierProgram` of a small language, which `runProof` reads on a proof over a permutation
`π : KeccakState → m KeccakState` in any monad `m`, Keccak-256 the sponge over `π`,
`keccak256With π`. Part 3 is the verifier, ending with `verifyWith π bytecode publicInput proof`.

The proof claims one value of the polynomial the statement fixes (the bytecode's multilinear
extension) at a point the bus phase derives; the verifier checks that claim with a parameter
`bytecodeValue : List K → List E → E → VerifierProgram Unit`. The deployed verifier evaluates the
polynomial (`computedBytecodeValue`). The deferring verifier (`verifyDeferred`), which the Rust
verifier does not have, instead holds the point and the value to a claim it hands on, as an
aggregate's in-circuit verifier of its children does
(`guests/lean_ethereum.py`, `verify_sub`).
-/

@[expose] public section

/-! # Part 1: the constants

### The WHIR parameters

The Rust verifier carries its WHIR constants, the ladder geometry (`derive_config`) and the query
counts (`WHIR_QUERIES`) itself (`crates/verifier/src/whir.rs`); they are the prover's
(`crates/pcs/src/whir_config.rs`, its ladder `derive_ladder` and `derive_ladder_shape`), as the tests `whir_query_table_matches_the_search` and
`grinding_constants_match_the_prover` (`crates/lean_vm_core/tests/verifiers/whir_query_table.rs`)
check, the latter on this file's constants too. The stacking window is `MIN_STACKED_LOG` and
`MAX_STACKED_LOG` (`crates/verifier/src/layout.rs`). The specification describes the protocol these
parameters instantiate (Annex B, `fig:protocol`, `doc/leanvm/body/b-polynomial-commitment-scheme.tex`)
and gives no numbers.

An opening of a stack of `2^μ` elements of `K` at rate `2^-R` runs a *ladder* of levels. Level 0
folds `initialFold = 6` variables; every later level folds `subsequentFold = 4`, or what remains,
until at most `residualMaxLog = 5` variables remain, which the final level closes with a sumcheck.
The rate exponent of a level is the previous one plus the previous fold minus a domain reduction,
`initialReduction = 3` after level 0 and `subsequentReduction = 1` after every later level. Every
fold round grinds `foldGrindingBits = 7` bits before its challenges; each level opens `queries`
positions after `queryGrindingBits = 17` bits of grinding; every level but the last commits its
folded lane and draws its batching challenge right after its query positions, in the same message;
every commitment, the stack's and each level's, takes one out-of-domain point after
`oodGrindingBits = 15` bits (`read_ood`, `crates/verifier/src/lib.rs`), and the stacked
opening's batching grinds `batchGrindingBits = 13` bits.

The query counts are the Rust's *output*, not its derivation: the prover's search (`search_level`,
`whir_config.rs`) minimises the queries of each level subject to the round-by-round target
`2^-125` of Annex B's Theorem `thm:rbr`, through an exact integer check of each count
(`query_count`, `whir_config.rs`), and this module does not restate that search. The table is the Rust
verifier's `WHIR_QUERIES` (`whir.rs`), indexed by rate exponent `1..4` and stack size
`16..30`; outside that window `ladder` is `none`, as the verifier rejects (`whir_queries`,
`whir.rs`; the prover's `validate_log_inv_rate`, `whir_config.rs`). `ladder` takes
the stack size `μ`, as the verifier's `derive_config` does (the PCS crate's API takes
`m = μ + LOG_PACKING`, `crates/pcs/src/pack.rs`), and the rate exponent is announced with the
sizes.
-/

namespace LeanVM.Parameters.Whir

/-- Variables folded at level 0: the lane fold (`INITIAL_FOLDING_FACTOR`, `whir.rs`). -/
def initialFold : ℕ := 6

/-- Variables folded at every later level (`SUBSEQUENT_FOLDING_FACTOR`, `whir.rs`). -/
def subsequentFold : ℕ := 4

/-- Bits the Reed-Solomon domain shrinks by after level 0, so that the rate exponent rises by
`initialFold - initialReduction` (`RS_DOMAIN_INITIAL_REDUCTION_FACTOR`, `whir.rs`). -/
def initialReduction : ℕ := 3

/-- Bits the domain shrinks by after every later level (`RS_DOMAIN_SUBSEQUENT_REDUCTION_FACTOR`,
`whir.rs`). -/
def subsequentReduction : ℕ := 1

/-- Folding stops once at most this many variables remain; the final level closes them with a
sumcheck (`RESIDUAL_MAX_LOG`, `whir.rs`). -/
def residualMaxLog : ℕ := 5

/-- Grinding bits before each level's query positions are sampled (`QUERY_GRINDING_BITS`,
`whir.rs`). -/
def queryGrindingBits : ℕ := 17

/-- Grinding bits before each fold round's `(α, β)` (`FOLD_GRINDING_BITS`, `whir.rs`). -/
def foldGrindingBits : ℕ := 7

/-- Grinding bits before the stacked opening's batching: the ring-switching map and `λ`
(`BATCH_GRINDING_BITS`, `whir.rs`). A non-final level's `λ` is drawn with its query
positions, after their grind. -/
def batchGrindingBits : ℕ := 13

/-- Grinding bits before every commitment's out-of-domain point, the stack's and each later
level's (`OOD_GRINDING_BITS`, `whir.rs`). -/
def oodGrindingBits : ℕ := 15

/-- The smallest stack the PCS commits, a smaller witness padded up to it: `MIN_STACKED_LOG`
(`crates/verifier/src/layout.rs`). -/
def minLogStack : ℕ := 16

/-- The largest stack the PCS commits: `MAX_STACKED_LOG` (`crates/verifier/src/layout.rs`), the
cap every size shares. -/
def maxLogStack : ℕ := 30

/-- One level of an opening: the number of fold rounds it makes (`ℓ_i`), the rate exponent of
the code its commitment is in (`ν_i`), and the number of positions queried (`ω_i`), in the
notation of Annex B. -/
structure Level where
  /-- `ℓ_i`: the fold rounds it makes. -/
  fold : ℕ
  /-- `ν_i`: the rate exponent of its commitment's code. -/
  logInvRate : ℕ
  /-- `ω_i`: the positions queried. -/
  queries : ℕ
  deriving DecidableEq

/-- The levels after the first, as pairs (fold, rate exponent): while more than `residualMaxLog`
variables remain, fold `subsequentFold` of them (or all that remain) at the rate exponent the
previous level's fold and the pending domain reduction give (`derive_config`, `whir.rs`;
the prover's `derive_ladder`, `whir_config.rs`, with `derive_ladder_shape`'s rate rule). `fuel` bounds the
recursion; every level folds at least one variable, so `remaining` fuel is enough. -/
def levelsFrom : (fuel remaining prevFold prevRate reduction : ℕ) → List (ℕ × ℕ)
  | 0, _, _, _, _ => []
  | fuel + 1, remaining, prevFold, prevRate, reduction =>
    if remaining ≤ residualMaxLog then []
    else
      let rate := prevRate + prevFold - reduction
      let fold := min subsequentFold remaining
      (fold, rate) :: levelsFrom fuel (remaining - fold) fold rate subsequentReduction

/-- The ladder geometry of a `μ`-variable stack at rate exponent `logInvRate`: level 0 folds
`initialFold` at that rate, then `levelsFrom` (`derive_config`, `whir.rs`). -/
def ladderShape (μ logInvRate : ℕ) : List (ℕ × ℕ) :=
  (initialFold, logInvRate) ::
    levelsFrom μ (μ - initialFold) initialFold logInvRate initialReduction

/-- The query counts `WHIR_QUERIES` of `whir.rs`, verbatim: row `R - 1` for the rate
exponent `R`, entry `μ - 16` for the stack size `μ`, one count per level. -/
def queryTable : List (List (List ℕ)) := [
  [[230, 60, 42], [225, 58, 38], [222, 57, 35], [220, 56, 34], [219, 55, 33, 27],
   [218, 55, 32, 25], [218, 55, 32, 24], [218, 55, 32, 23], [218, 55, 32, 23, 20],
   [218, 55, 32, 23, 19], [218, 55, 32, 23, 18], [218, 55, 32, 23, 18], [218, 55, 32, 23, 18, 16],
   [218, 55, 32, 23, 18, 15], [218, 55, 32, 23, 18, 15]],
  [[112, 47, 35], [111, 46, 32], [110, 45, 31], [110, 45, 29], [109, 44, 29, 24],
   [109, 44, 28, 23], [109, 44, 28, 22], [109, 44, 28, 21], [109, 44, 28, 21, 18],
   [109, 44, 28, 21, 17], [109, 44, 28, 21, 17], [109, 44, 28, 21, 17], [109, 44, 28, 21, 17, 15],
   [109, 44, 28, 21, 17, 15], [109, 44, 28, 21, 17, 15]],
  [[74, 39, 30], [74, 38, 28], [73, 37, 27], [73, 37, 26], [73, 37, 25, 22],
   [73, 37, 25, 20], [73, 37, 25, 20], [73, 37, 25, 19], [73, 37, 25, 19, 17], [73, 37, 25, 19, 16],
   [73, 37, 25, 19, 16], [73, 37, 25, 19, 16], [73, 37, 25, 19, 16, 15], [73, 37, 25, 19, 16, 14],
   [73, 37, 25, 19, 16, 15]],
  [[56, 33, 27], [55, 32, 25], [55, 32, 24], [55, 32, 23], [55, 32, 23, 20],
   [55, 32, 23, 19], [55, 32, 23, 18], [55, 32, 23, 18], [55, 32, 23, 18, 16], [55, 32, 23, 18, 15],
   [55, 32, 23, 18, 15], [55, 32, 23, 18, 15], [55, 32, 23, 18, 15, 14], [55, 32, 23, 18, 16, 14],
   [55, 32, 23, 18, 16, 14]]]

/-- The window the parameters are defined on: the stacking window and the rate range `1..4`
(`whir_queries`, `whir.rs`; the rate also `lib.rs` and `whir_config.rs`). -/
def Admissible (μ logInvRate : ℕ) : Prop :=
  minLogStack ≤ μ ∧ μ ≤ maxLogStack ∧ 1 ≤ logInvRate ∧ logInvRate ≤ 4

instance {μ logInvRate : ℕ} : Decidable (Admissible μ logInvRate) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _))

/-- The ladder of an admissible stack size and rate (`derive_config(log_n, log_inv_rate)`,
`whir.rs`): the geometry of `ladderShape` paired with the tabulated query counts, level by
level. `none` outside the window (`WhirShape`), and `none` if the table did not have one count per
level (`QueryCountLadder`, `whir.rs`), so that no level is silently dropped. -/
def ladder (μ logInvRate : ℕ) : Option (List Level) :=
  if Admissible μ logInvRate then
    let geometry := ladderShape μ logInvRate
    let queries := (queryTable.getD (logInvRate - 1) []).getD (μ - minLogStack) []
    if geometry.length = queries.length then
      some (List.zipWith (fun (g : ℕ × ℕ) q ↦ ⟨g.1, g.2, q⟩) geometry queries)
    else none
  else none

end LeanVM.Parameters.Whir

/-! # Part 2: the transcript

The verifier touches the proof through five operations of its `Transcript`
(`crates/verifier/src/transcript.rs`): `next_scalar`, `sample`, `grind_check`, a root read
as two scalars, and `merkle`. It computes everything else from their results; `VerifierProgram α`
is the free monad over them, run (`run`, `runProof`) as the deployed non-interactive verifier: the
challenges squeezed out of a duplex sponge and the rows authenticated by Merkle paths.

The sponge is the duplex of `Field.lean` (`Sponge`, `absorb`, `squeeze`, `absorbNonce`,
`seedInput`), over Keccak-f[1600] in the deployed verifier. A proof of work absorbs its nonce with
the tag `4` and permutes at once; the permutation's third lane is the proof of work, and its first
two lanes the challenge the next `sample` returns (`ground`). The Rust asserts that nothing is
absorbed while that challenge waits (`Sponge::absorb`, `transcript.rs`); `run` rejects there.
Merkle openings come from a separate channel that the sponge does not absorb: each query's
opening is its position, the leaf's words, hashed as bytes, then one sibling per level, the
position's bit at the level choosing the side.

The proof is the Rust verifier's `Proof` (`transcript.rs`): the scalar stream, and the Merkle
openings grouped in phases, one phase per opened commitment, each query's opening (`MerklePath`,
`crates/verifier/src/merkle.rs`: position, leaf, siblings) in the order the verifier samples
the queries; the proof's wire encoding (`wire.rs`, a compression layer formalized in `lean_vm`)
needs the phases. A phase is checked as `Transcript::merkle` checks it (`transcript.rs`):
its shape, then its positions, then its roots.
-/

namespace LeanVM.Protocol.Compile

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol.KeccakHash

/-- `SECURITY_BITS`: every verifier message's round-by-round error, after its grind, is at most
`2^-125` (`transcript.rs`). -/
def securityBits : ℕ := 125

/-- `grinding_bits(numerator)`: the grind before a verifier message whose round-by-round error is
`numerator / |E|`, `|E| = 2^128`, the fewest bits that bring it to `2^-securityBits`: the bit
length of `numerator - 1` (`0` for `numerator ≤ 1`), less `128 - securityBits`, saturating
(`transcript.rs`). -/
def grindingBits (numerator : ℕ) : ℕ :=
  (if numerator ≤ 1 then 0 else Nat.log2 (numerator - 1) + 1) - (128 - securityBits)

/-- The verifier language: a program returns a value of type `α` after reading scalars,
sampling challenges, checking proofs of work, reading commitments and opening rows, or fails. -/
inductive VerifierProgram (α : Type) : Type where
  /-- Return `a`. -/
  | ret (a : α)
  /-- Reject. -/
  | fail
  /-- Read the next prover scalar, absorbed into the sponge (`next_scalar`). -/
  | read (k : E → VerifierProgram α)
  /-- Sample a challenge, squeezed from the sponge (`sample`). -/
  | sample (k : E → VerifierProgram α)
  /-- Check a proof of work of `bits` bits, the nonce read, absorbed and permuted (`grind_check`).
  The programs build it with `bits ≥ 1` only (`grindProofOfWork`). -/
  | grind (bits : ℕ) (k : VerifierProgram α)
  /-- Read a Merkle root as two scalars (`Digest::from_halves` of `next_scalars(2)`), the committed
  matrix being `2^height` rows of `width` words. -/
  | commit (height width : ℕ) (k : VerifierProgram α)
  /-- Open rows of the `i`-th commitment at `positions`, each with its authentication path
  (`merkle`); continue with the rows. -/
  | query (i : ℕ) (positions : List ℕ) (k : List (List K) → VerifierProgram α)

namespace VerifierProgram

variable {α β γ : Type}

/-- Sequencing. -/
def bind : VerifierProgram α → (α → VerifierProgram β) → VerifierProgram β
  | ret a, f => f a
  | fail, _ => fail
  | read k, f => read fun x ↦ (k x).bind f
  | sample k, f => sample fun x ↦ (k x).bind f
  | grind b k, f => grind b (k.bind f)
  | commit h w k, f => commit h w (k.bind f)
  | query i ps k, f => query i ps fun r ↦ (k r).bind f

instance : Monad VerifierProgram where
  pure := ret
  bind := bind

/-- Read one prover scalar. -/
def readScalar : VerifierProgram E := read ret

/-- Read `n` prover scalars, in order. -/
def readScalars : ℕ → VerifierProgram (List E)
  | 0 => ret []
  | n + 1 => do
    let x ← readScalar
    let xs ← readScalars n
    return x :: xs

/-- Sample one challenge. -/
def sampleChallenge : VerifierProgram E := sample ret

/-- Sample `n` challenges, in order. -/
def sampleChallenges : ℕ → VerifierProgram (List E)
  | 0 => ret []
  | n + 1 => do
    let x ← sampleChallenge
    let xs ← sampleChallenges n
    return x :: xs

/-- Check a proof of work of `bits` bits (`Transcript::grind_check`, `transcript.rs`). A
grind of zero bits is nothing: no nonce, no permutation, no step of the program. -/
def grindProofOfWork (bits : ℕ) : VerifierProgram Unit :=
  if bits = 0 then ret () else grind bits (ret ())

/-- Read a commitment to a matrix of `2^height` rows of `width` words. -/
def readCommitment (height width : ℕ) : VerifierProgram Unit := commit height width (ret ())

/-- Open rows of the `i`-th commitment. -/
def queryOpenings (i : ℕ) (positions : List ℕ) : VerifierProgram (List (List K)) := query i
    positions ret

/-- Reject unless `c` holds (`require`, `lib.rs`). -/
def require (c : Prop) [Decidable c] : VerifierProgram Unit := if c then ret () else fail

end VerifierProgram

/-- Byte strings, the hash's inputs. -/
abbrev Bytes : Type := List UInt8

/-! ## Proofs and the run -/

/-- The proof-of-work predicate on the third lane of the permutation that absorbed the nonce: its
low `bits` bits are zero (`Transcript::grind_check`, `transcript.rs`, the mask all ones
from `64` bits on). -/
def powOk (bits : ℕ) (pow : UInt64) : Bool := decide (pow.toNat % 2 ^ bits = 0)

/-- One Merkle opening (`MerklePath`, `crates/verifier/src/merkle.rs`): the position it
opens, the leaf's words and the siblings from the leaf up. -/
structure Opening where
  /-- The position of the leaf (`leaf_index`). -/
  leafIndex : ℕ
  /-- The leaf's words. -/
  leaf : List K
  /-- The siblings from the leaf up. -/
  path : List Digest

/-- A proof (`Proof`, `crates/verifier/src/transcript.rs`): the scalar stream, and the Merkle
openings, one phase per commitment opened, each query's opening in the order the verifier samples
the queries. -/
structure Proof where
  /-- The scalars the prover sends, in order. -/
  stream : List E
  /-- The Merkle openings, one list per phase, in order. -/
  openings : List (List Opening)

/-- The compiled verifier's state: the sponge, the scalars and openings not yet read, and the
roots read so far, each with its height and width. -/
structure VerifierProgramState where
  /-- The Fiat-Shamir sponge. -/
  sponge : Sponge
  /-- The scalars not yet read. -/
  stream : List E
  /-- The phases of openings not yet read. -/
  openings : List (List Opening)
  /-- The roots read so far, each with its tree's height and width. -/
  roots : List (Digest × ℕ × ℕ)

section Run

variable {m : Type → Type} [Monad m] (π : KeccakState → m KeccakState)

/-- Climb a Merkle path from `node` at position `q`: at each level the position's low bit says
whether `node` is the left child (`MerklePath::root`, `merkle.rs`). -/
def climb : Digest → ℕ → List Digest → m Digest
  | node, _, [] => pure node
  | node, q, s :: ss => do
    let parent ← if q % 2 = 0 then keccak256With π (digestBytes node ++ digestBytes s)
      else keccak256With π (digestBytes s ++ digestBytes node)
    climb parent (q / 2) ss

/-- Check one opening against a root of the given shape at position `position`: its shape
(`transcript.rs`), then its leaf hashed and climbed to the root (`hash_leaf` and
`MerklePath::root`, `merkle.rs`). -/
def openOne (root : Digest) (height width position : ℕ) (opening : Opening) : m Bool :=
  if opening.leaf.length = width ∧ opening.path.length = height then do
    let leafDigest ← keccak256With π (opening.leaf.flatMap K.toBytes)
    let top ← climb π leafDigest position opening.path
    pure (decide (top.toList = root.toList))
  else pure false

/-- Open every position in order, consuming one opening each; the leaves, and the openings
left. -/
def openAll (root : Digest) (height width : ℕ) :
    List ℕ → List Opening → m (Option (List (List K) × List Opening))
  | [], os => pure (some ([], os))
  | _ :: _, [] => pure none
  | q :: qs, o :: os => do
    if ← openOne π root height width q o then
      let rest ← openAll root height width qs os
      pure (rest.map fun r ↦ (o.leaf :: r.1, r.2))
    else pure none

/-- Open one phase of a commitment of the given shape at `positions` (`Transcript::merkle`,
`crates/verifier/src/transcript.rs`): reject unless every leaf is `width` words and every
path `height` siblings, then unless the phase's positions are `positions`, in order, then unless
each path climbs to `root`, in order (at its position, which is the query's). The leaves. -/
def openPhase (root : Digest) (height width : ℕ) (positions : List ℕ) (phase : List Opening) :
    m (Option (List (List K))) :=
  if (∀ opening ∈ phase, opening.leaf.length = width ∧ opening.path.length = height) ∧
      phase.map Opening.leafIndex = positions then do
    match ← openAll π root height width positions phase with
    | some (rows, _) => pure (some rows)
    | none => pure none
  else pure none

/-- The compiled reading of a program: run it on the state, every challenge squeezed out of the
sponge and every opening authenticated; `none` on rejection. What absorbs (a read, a commitment's
two halves, a proof of work's nonce) rejects while a grind's challenge waits, where the Rust's
`Sponge::absorb` asserts (`transcript.rs`); a sample returns that challenge. A proof of work
reads its nonce (`next`, unobserved), absorbs it with its tag and permutes (`absorbNonce`), and
checks the permutation's third lane (`grind_check`, `transcript.rs`). A commitment's root
is its two halves' digest (`Digest::from_halves`, `crates/verifier/src/hash.rs`). -/
def run {α : Type} : VerifierProgram α → VerifierProgramState → m (Option (α ×
    VerifierProgramState))
  | .ret a, s => pure (some (a, s))
  | .fail, _ => pure none
  | .read k, s => match s.stream, s.sponge.ground with
    | x :: xs, none => do
      let sponge ← absorb π s.sponge x dsObserve
      run (k x) { s with sponge := sponge, stream := xs }
    | _, _ => pure none
  | .sample k, s => do
    let (c, sponge) ← squeeze π s.sponge
    run (k c) { s with sponge := sponge }
  | .grind bits k, s => match s.stream, s.sponge.ground with
    | n :: xs, none => do
      let (pow, sponge) ← absorbNonce π s.sponge n
      if powOk bits pow then run k { s with sponge := sponge, stream := xs } else pure none
    | _, _ => pure none
  | .commit height width k, s => match s.stream, s.sponge.ground with
    | x0 :: x1 :: xs, none => do
      let sponge ← absorb π s.sponge x0 dsObserve
      let sponge ← absorb π sponge x1 dsObserve
      let root := digestFromHalves (x0, x1)
      run k { s with sponge := sponge, stream := xs, roots := s.roots ++ [(root, height, width)] }
    | _, _ => pure none
  | .query i ps k, s => match s.roots[i]?, s.openings with
    | some (root, height, width), phase :: rest => do
      match ← openPhase π root height width ps phase with
      | some rows => run (k rows) { s with openings := rest }
      | none => pure none
    | _, _ => pure none

/-- Run a program on a proof from a seed state, and accept when it returns `true` with the
stream and the openings fully consumed (`Transcript::finish`, `transcript.rs`). -/
def runProof (program : VerifierProgram Bool) (seed : KeccakState) (proof : Proof) : m Bool := do
  match ← run π program ⟨⟨seed, [], none⟩, proof.stream, proof.openings, []⟩ with
  | some (true, s) => pure (s.stream.isEmpty && s.openings.isEmpty)
  | _ => pure false

end Run

end LeanVM.Protocol.Compile

/-! # Part 3: the verifier -/

namespace LeanVM.Protocol.Verifier

open LeanVM.Parameters
open LeanVM.Semantics

/-!
## Verifier arithmetic (`crates/verifier/src/field.rs`, `crates/verifier/src/multilinear.rs`)

A function that transcribes a Rust function has its name in `lowerCamelCase` and computes the same
value on the inputs the verifier gives it; the products and sums are taken in the Rust's order
where it is visible (`foldl` from `1` or `0`), although `E` is a field and neither the order nor
the grouping changes a value. The Rust's `E::new(n, 0)` for an integer `n < 2^64` is
`eOfNat n`: the natural-number cast of `E` is the characteristic-two one (`(2 : E) = 0`) and is
never used for a wire integer. A `K` value that the Rust lifts into `E` (`E::from`,
`field.rs`) is `ofK`.

**Preconditions the Rust checks and the verifier always meets.** `multilinear_eval` rejects a
table not of `2^|point|` entries, and `eq_eval` and `dot` assert equal lengths. At every call site
of the verifier the lengths agree by construction (the table sizes are `2^k` for the `k`
coordinates the caller passes), so these functions are total here: an excess entry is ignored, as
`zip` ignores it.
-/

/-- The integer value of a `K` word (the Rust's `K.0`). -/
def kToNat (a : K) : ℕ := a.toBitVec.toNat

/-- The two limbs of `e` as one 128-bit integer, limb `0` lowest: the bits `sample_queries`
reads (`whir.rs`). -/
def eToNat (e : E) : ℕ :=
  kToNat (e.limb 0) + 2 ^ 64 * kToNat (e.limb 1)

/-- `gpow(index) = GEN.pow(index)` (`layout.rs`): `Parameters.addressOfIndex index`, the
same power in `K`, in limb `0`. -/
def gpow (index : ℕ) : E := gen ^ index

/-- `E::sum(values)`: the sum from `ZERO`, left to right (`field.rs`). -/
def sumE (values : List E) : E := values.foldl (· + ·) 0

/-- The product from `ONE`, left to right, as the GKR step takes a child's
(`crates/verifier/src/bus.rs`). -/
def prodE (values : List E) : E := values.foldl (· * ·) 1

/-- `acc, acc·base, acc·base², …`, `count` terms. -/
def powersFrom (acc base : E) : ℕ → List E
  | 0 => []
  | count + 1 => acc :: powersFrom (acc * base) base count

/-- `powers(base, count)`: `1, base, base², …`, `count` terms (`field.rs`). -/
def powers (base : E) (count : ℕ) : List E := powersFrom 1 base count

/-- `eq_kernel(point)`: the `2^|point|` equality weights, the first coordinate the lowest bit
(`multilinear.rs`). -/
def eqKernel (point : List E) : List E :=
  point.foldl (fun out r ↦ out.map (· * (1 + r)) ++ out.map (· * r)) [1]

/-- One fold of `multilinear_eval`: adjacent pairs `(a, b)` become `a·(1 + r) + b·r`. -/
def foldPairs (r : E) : List E → List E
  | a :: b :: rest => (a * (1 + r) + b * r) :: foldPairs r rest
  | _ => []

/-- `multilinear_eval(mle, point)`: the multilinear extension of the table at the point, the
first coordinate folding adjacent entries (`multilinear.rs`). A table of the wrong size,
which the Rust rejects, never reaches it (see the section note); `0` for an empty result. -/
def multilinearEval (mle point : List E) : E :=
  (point.foldl (fun cur r ↦ foldPairs r cur) mle).headD 0

/-- The bit length of a natural number, `0` at `0`. -/
def bitLength (n : ℕ) : ℕ := if n = 0 then 0 else Nat.log2 n + 1

/-- `log2_ceil(value)`: the bit length of `value - 1`, saturating (`multilinear.rs`); `0`
at `value = 0`, the height of a table with no row. -/
def log2Ceil (value : ℕ) : ℕ := bitLength (value - 1)

/-- `log2_strict(value)`: the exponent of a power of two, `none` otherwise
(`multilinear.rs`). -/
def log2Strict (value : ℕ) : Option ℕ :=
  if 0 < value ∧ value &&& (value - 1) = 0 then some (bitLength value - 1) else none

/-- `eq_eval(left, right) = Π (1 + x + y)` (`multilinear.rs`). -/
def eqEval (left right : List E) : E :=
  (List.zipWith (fun x z ↦ 1 + x + z) left right).foldl (· * ·) 1

/-- `dot(left, right) = Σ x·y` (`multilinear.rs`). -/
def dot (left right : List E) : E :=
  (List.zipWith (· * ·) left right).foldl (· + ·) 0

/-- `padding_weight(point, n)`: `pad_n(point)`, the multilinear extension of `[z ≥ n]` for
`n ≤ 2^|point|`, unrolled from the low bit (`multilinear.rs`; `doc/leanvm`, Lemma
`lem:suffix`). -/
def paddingWeight (point : List E) (n : ℕ) : E :=
  (1 + eOfNat ((n >>> point.length) % 2)) *
    point.zipIdx.foldl (fun pad (r, k) ↦
      let b := eOfNat ((n >>> k) % 2)
      (1 + b) * r + (1 + b + r) * pad) 1

/-- `index_mle(point)`: the multilinear extension of `[1, g, g², …]` at an LSB-first point,
`Π (1 + r_i·(1 + g^(2^i)))` (`multilinear.rs`). -/
def indexMleFrom (generatorPower : E) : List E → E → E
  | [], acc => acc
  | r :: rs, acc => indexMleFrom (generatorPower ^ 2) rs (acc * (1 + r * (1 + generatorPower)))

/-- `index_mle(point)` (`multilinear.rs`). -/
def indexMle (point : List E) : E := indexMleFrom gen point 1

/-- `poly_eval(coefficients, point)`: Horner's rule over the coefficients, constant first
(`multilinear.rs`). -/
def polyEval (coefficients : List E) (point : E) : E :=
  coefficients.foldr (fun c acc ↦ acc * point + c) 0

/-- `selector_point(selector, length)`: the low `length` bits of `selector` as `0/1` elements,
lowest first (`multilinear.rs`). -/
def selectorPoint (selector length : ℕ) : List E :=
  (List.range length).map fun bit ↦ eOfNat ((selector >>> bit) % 2)

/-! ## The verifier's layout (`multilinear.rs`, `layout.rs`, `bus.rs`) -/

/-! ### Constants (`layout.rs`;
`crates/verifier/src/keccak.rs`) -/

/-- `BUS_BITS`: the bus communicates tuples of `2^BUS_BITS` field elements (`layout.rs`). -/
def busBits : ℕ := 4

/-- `NUM_GLOBAL_COLUMNS`: the columns no instruction table owns, first in the global numbering
(`layout.rs`; the research build's sixth, `QFLOCK`). -/
def globalColumnCount : ℕ := 6

/-- Global column `MEMORY_0` (`layout.rs`), the memory's low limb; then `MEMORY_1`, its high
limb, `MEMORY_FINAL_COUNTERS`, `BYTECODE_FINAL_COUNTERS`. -/
def memory0 : ℕ := 0
def memory1 : ℕ := 1
def memoryFinalCounters : ℕ := 2
def bytecodeFinalCounters : ℕ := 3
/-- Global column `QKECCAK`, the Keccak reduction's committed column: per step, its input state's
lanes and the state after every `KECCAK_DEPTH` rounds but the last, a lane per slot, and in the
slots left over the `KECCAK` table's own first committed columns (`keccakSlot`; `layout.rs`). -/
def qkeccak : ℕ := 4
/-- Global column `QFLOCK` (research build), Flock's packed witness of every `BLAKE3` instance,
committed slot-major: word `w` of instance `j` at `w · 2^height + j`, so each 64-bit word the VM
reads or writes is a column block of its own (`flockSlot`; `layout.rs`). -/
def qflock : ℕ := 5

/-- `K_BITS`: a `K` word's bits (`layout.rs`). -/
def kBits : ℕ := 64

/-- `BLAKE3_R1CS_LOG_SIZE`: Flock's BLAKE3 circuit, one compression per block of `2^14` witness
bits, `2^8` words (`layout.rs`). -/
def blake3R1csLogSize : ℕ := 14

/-- `FLOCK_K_SKIP`: the univariate skip binds the `6` packing bits (`layout.rs`). -/
def flockKSkip : ℕ := 6

/-- `FLOCK_NUM_LINCHECK_ROUNDS`: the lincheck binds the `8` word bits (`layout.rs`). -/
def flockNumLincheckRounds : ℕ := blake3R1csLogSize - flockKSkip

/-- `QFLOCK_SLOT_BITS`: the bits of a word's index in an instance, `8` (`layout.rs`). -/
def qflockSlotBits : ℕ := blake3R1csLogSize - flockKSkip

/-- `BLAKE3_CONSTANT_COLUMN`: bit `512` of an instance is the constant wire (`layout.rs`). -/
def blake3ConstantColumn : ℕ := 512

/-- `KECCAK_DEPTH`: the reduction commits a step's state every `12` rounds (`layout.rs`). -/
def keccakDepth : ℕ := 12

/-- `KeccakShape::segments`, `ROUNDS / depth` at `depth = KECCAK_DEPTH`, `ROUNDS = 24`
(`keccak.rs`). -/
def keccakSegments : ℕ := 24 / keccakDepth

/-- The bits of a segment index, `log2_ceil(shape.segments())` (`keccak.rs`). -/
def keccakSegmentBits : ℕ := log2Ceil keccakSegments

/-- `KeccakShape::slot_bits`, `log2_ceil(STATE_LANES * segments)`, `STATE_LANES = 25`
(`keccak.rs`): lane `l` of the state after `KECCAK_DEPTH · m` rounds is slot `25m + l`; the
`2^6 - 50` slots above the states carry `KECCAK` columns (`keccakSlot`). -/
def qkeccakSlotBits : ℕ := log2Ceil (25 * keccakSegments)

/-- `KECCAK_MIN_STEPS_LOG`: the reduction is sized for at least one block of `512` steps
(`layout.rs`). -/
def keccakMinStepsLog : ℕ := 9

/-- `BITS = 64 * STATE_LANES`: a state's bits (`keccak.rs`). -/
def keccakBits : ℕ := 1600

/-- `LOCAL_BITS`: a bit position is `z + 64 · lane`, in a cube of `2^11` (`keccak.rs`). -/
def keccakLocalBits : ℕ := 11

/-- `LANE_BITS`: the bits of a lane's index, `25 ≤ 2^5` (`keccak.rs`). -/
def keccakLaneBits : ℕ := 5

/-- The bus separators `SEP_STATE`, `SEP_MEM`, `SEP_BYTECODE` (`layout.rs`). -/
def sepState : E := 1
def sepMem : E := gen
def sepBytecode : E := gen ^ 2

/-- The opcodes' numbers `OP_XOR`, `OP_MUL`, `OP_SET`, `OP_DEREF`, `OP_JUMP`, `OP_KECCAK`,
`OP_BLAKE3` (`layout.rs`). -/
def opXor : ℕ := 0
def opMul : ℕ := 1
def opSet : ℕ := 2
def opDeref : ℕ := 3
def opJump : ℕ := 4
def opKeccak : ℕ := 5
def opBlake3 : ℕ := 6

/-! ### Placements (`Placement`, `multilinear.rs`) -/

/-- Where something sits in the stacked cube: a claim's point fills the low `variableCount`
coordinates, the bits of the selector `index` fixing the rest. -/
structure Placement where
  /-- The coordinates the claim's point fills. -/
  variableCount : ℕ
  /-- The selector whose bits fix the other coordinates. -/
  index : ℕ
  deriving Inhabited, DecidableEq

/-- `Placement::stack_point`: the point on the stacked cube (`multilinear.rs`). -/
def Placement.stackPoint (p : Placement) (point : List E) (stackLog : ℕ) : List E :=
  point ++ selectorPoint (p.index >>> p.variableCount) (stackLog - p.variableCount)

/-- `Placement::eq_above`: the equality weight of the coordinates above the window
(`multilinear.rs`). -/
def Placement.eqAbove (p : Placement) (point : List E) : E :=
  eqEval (selectorPoint (p.index >>> p.variableCount) (point.length - p.variableCount))
    (point.drop p.variableCount)

/-- `stack_offsets(sizes)`: blocks of `2^size` laid end to end, largest first, ties by index;
their offsets, and the log-size of the total (`multilinear.rs`). -/
def stackOffsets (sizes : List ℕ) : List ℕ × ℕ :=
  let size := fun i ↦ sizes.getD i 0
  let order := (List.range sizes.length).mergeSort fun i j ↦
    decide (size j < size i) || (decide (size i = size j) && decide (i ≤ j))
  let placed := order.foldl (fun (acc : List ℕ × ℕ) i ↦
    (acc.1.set i acc.2, acc.2 + 2 ^ size i)) (List.replicate sizes.length 0, 0)
  (placed.1, log2Ceil placed.2)

/-! ### Forms (`Form`, `layout.rs`) -/

/-- A polynomial of degree at most two in a table's columns: monomial (sorted column indices) to
coefficient, in insertion order (the Rust's `BTreeMap` orders them by monomial; a form's value does
not depend on the order). -/
structure Form where
  /-- The monomials, each with its coefficient. -/
  terms : List (List ℕ × E) := []
  deriving Inhabited

/-- Add `c` into the coefficient of `m`, appending the monomial if it is new (the
`entry(monomial).or_default() +=` of `Form::add_scaled`). -/
def addTerm : List (List ℕ × E) → List ℕ → E → List (List ℕ × E)
  | [], m, c => [(m, 0 + c)]
  | (m', c') :: rest, m, c =>
    if m' = m then (m', c' + c) :: rest else (m', c') :: addTerm rest m c

/-- `Form::add_scaled`: add `weight · other`. -/
def Form.addScaled (f other : Form) (weight : E) : Form :=
  ⟨other.terms.foldl (fun acc t ↦ addTerm acc t.1 (weight * t.2)) f.terms⟩

/-- `Form + Form`. -/
def Form.add (f g : Form) : Form := f.addScaled g 1

/-- `Form::sum`: the empty sum is the zero polynomial. -/
def Form.sum (forms : List Form) : Form := forms.foldl Form.add {}

/-- `Form::evaluate`: `Σ c · Π column(i)` over the terms. -/
def Form.evaluate (f : Form) (column : ℕ → E) : E :=
  sumE (f.terms.map fun t ↦ t.1.foldl (fun acc i ↦ acc * column i) t.2)

/-- `constant(value)`. -/
def Form.const (value : E) : Form := ⟨[([], value)]⟩

/-- `col(index, exponent)`: `g^exponent · x_index`. -/
def Form.col (index : ℕ) (exponent : ℕ := 0) : Form := ⟨[([index], gpow exponent)]⟩

/-- `prod(a, b, exponent)`: `g^exponent · x_a · x_b`. -/
def Form.prod (a b : ℕ) (exponent : ℕ := 0) : Form := ⟨[([min a b, max a b], gpow exponent)]⟩

/-! ### Flushes (`Flushes`, `layout.rs`) -/

/-- A table's bus flushes: the tuples it pushes and pulls, in pairs. -/
structure Flushes where
  /-- The tuples pushed. -/
  push : List (List Form) := []
  /-- The tuples pulled, each paired with the push at its position. -/
  pull : List (List Form) := []
  deriving Inhabited

namespace Flushes

/-- `Flushes::pair`. -/
def pair (f : Flushes) (push pull : List Form) : Flushes := ⟨f.push ++ [push], f.pull ++ [pull]⟩

/-- `Flushes::state_derived`. -/
def stateDerived (f : Flushes) (pc fp : ℕ) (npc nfp : Form) : Flushes :=
  f.pair [Form.const sepState, npc, nfp] [Form.const sepState, Form.col pc, Form.col fp]

/-- `Flushes::state_step`. -/
def stateStep (f : Flushes) (pc fp : ℕ) : Flushes :=
  f.stateDerived pc fp (Form.col pc 1) (Form.col fp)

/-- `Flushes::counted`: a pull at `count` and a push at `counter`, the same otherwise. -/
def counted (f : Flushes) (pre : List Form) (counter : Form) (count : ℕ) (suffix : List Form) :
    Flushes :=
  f.pair (pre ++ [counter] ++ suffix) (pre ++ [Form.col count] ++ suffix)

/-- `Flushes::bytecode`. -/
def bytecode (f : Flushes) (pc count opcode : ℕ) (operands : List Form) : Flushes :=
  f.counted [Form.const sepBytecode, Form.col pc] (Form.col count 1) count
    (Form.const (gpow opcode) :: operands)

/-- `Flushes::memory`. -/
def memory (f : Flushes) (address : Form) (count : ℕ) (values : List Form) : Flushes :=
  f.counted [Form.const sepMem, address] (Form.col count 1) count values

/-- `Flushes::memory_if`: `memory` when the column `flag` is `1`. The push's counter is
`count·(1 + flag·(g + 1))`: `g·count` at `1`, and the pull's `count` at `0`, so the pair cancels
and touches no cell. -/
def memoryIf (f : Flushes) (flag : ℕ) (address : Form) (count : ℕ) (values : List Form) :
    Flushes :=
  f.counted [Form.const sepMem, address]
    (Form.sum [Form.col count, Form.prod flag count 1, Form.prod flag count]) count values

/-- `Flushes::memory_cols`: the columns, a missing high limb zero. -/
def memoryCols (f : Flushes) (address : Form) (count : ℕ) (columns : List ℕ) : Flushes :=
  f.memory address count
    (columns.map (Form.col ·) ++ List.replicate (2 - columns.length) (Form.const 0))

end Flushes

/-! ### The instruction tables (`layout.rs`) -/

/-- `cols(columns, names)`, one name: the index of a column by name (every name the tables use is
in its list, as the Rust's `expect` checks, `layout.rs`). -/
def columnIndexByName (columns : List String) (name : String) : ℕ := columns.idxOf name

/-- `ARITH_COLUMNS` (`layout.rs`). -/
def arithColumns : List String :=
  ["pc", "fp", "o_a", "o_b", "o_c", "va_0", "va_1", "vb_0", "vb_1", "cnt_a", "cnt_b", "cnt_c",
    "cnt_bc"]

/-- `SET_COLUMNS` (`layout.rs`). -/
def setColumns : List String := ["pc", "fp", "o", "k_0", "k_1", "cnt", "cnt_bc"]

/-- `DEREF_COLUMNS` (`layout.rs`). -/
def derefColumns : List String :=
  ["pc", "fp", "o1", "o2", "o3", "f_pc", "f_fp", "ptr", "v3_0", "v3_1", "cnt_ptr", "cnt_target",
    "cnt_local", "cnt_bc"]

/-- `JUMP_COLUMNS` (`layout.rs`). -/
def jumpColumns : List String :=
  ["pc", "fp", "o_c", "o_d", "o_f", "v_cond", "v_pc", "v_fp", "cnt_c", "cnt_d", "cnt_f", "cnt_bc",
    "w", "b"]

/-- The decimal numeral of `n` (`format!`'s `{}`): its digits below `100`, the column names'
numbers (`toString` past them). -/
def decimalNumeral (n : ℕ) : String :=
  if n < 10 then (Char.ofNat (48 + n)).toString
  else if n < 100 then (Char.ofNat (48 + n / 10)).toString ++ (Char.ofNat (48 + n % 10)).toString
  else toString n

/-- The names of the `25` lanes of a state, with a prefix: `prefix_0, …, prefix_24`. -/
def laneNames (namePrefix : String) : List String :=
  (List.range 25).map fun l ↦ namePrefix ++ "_" ++ decimalNumeral l

/-- `keccak_columns()` (`layout.rs`): the operands, the layout flags, the
bytecode's flags for the output cells written (`out_two`: cell `1`; `out_all`: cells `2…12`), the
read limb that holds no lane (`free`), the fifty value lanes (`in_l`, one of `q_keccak`'s slots
each; `out_l`, claimed by the Keccak reduction, committed nowhere), then the read counts. The
first `QKECCAK_SPARE` (`14`) committed columns, `pc` through `out_all`, ride `q_keccak`'s spare
slots `50…63` (`keccakSlotOf`). -/
def keccakColumns : List String :=
  ["pc", "fp", "o_m0", "o_m1", "o_m2", "o_m3", "o_tail", "o_b8", "o_cap", "o_out", "odd_in",
    "odd_out", "out_two", "out_all", "free"] ++ laneNames "in" ++ laneNames "out" ++
    (List.range 26).map (fun c ↦ "cnt_" ++ decimalNumeral c) ++ ["cnt_bc"]

/-- `KECCAK_IN` (`layout.rs`): the local column of input lane `0`. -/
def keccakIn : ℕ := columnIndexByName keccakColumns "in_0"

/-- `KECCAK_OUT` (`layout.rs`): the local column of output lane `0`. -/
def keccakOut : ℕ := columnIndexByName keccakColumns "out_0"

/-- `KECCAK_CNT` (`layout.rs`): the local column of the first read count. -/
def keccakCnt : ℕ := columnIndexByName keccakColumns "cnt_0"

/-- `QKECCAK_SLOTS = STATE_LANES * (ROUNDS / KECCAK_DEPTH)` (`layout.rs`): the slots of
`q_keccak` the states take. -/
def qkeccakSlots : ℕ := 25 * keccakSegments

/-- `QKECCAK_SPARE`, `2^qkeccakSlotBits - QKECCAK_SLOTS` (`layout.rs`): the slots of
`q_keccak` left over, which carry `KECCAK` columns. -/
def qkeccakSpare : ℕ := 2 ^ qkeccakSlotBits - qkeccakSlots

/-- The local `KECCAK` columns outside the value lanes, `KECCAK_IN ≤ local < KECCAK_CNT`, in
order: the `k`-th is `spare_local(k)` (`layout.rs`). -/
def keccakCommitted : List ℕ :=
  (List.range keccakColumns.length).filter fun l ↦ ¬ (keccakIn ≤ l ∧ l < keccakCnt)

/-- The `q_keccak` slot of a local `KECCAK` column, if it has one (`qkeccak_slot`,
`layout.rs`, past the table's base): input lane `l` (local column `KECCAK_IN + l`) is
slot `l`, and the first `QKECCAK_SPARE` committed columns take the slots from `QKECCAK_SLOTS` on,
in order. The Rust tries the spare slots first; the two parts have disjoint keys
(`keccakSlotOf_disjoint`), so the order in which they are tried does not matter. -/
def keccakSlotOf (l : ℕ) : Option ℕ :=
  if keccakIn ≤ l ∧ l < keccakIn + 25 then some (l - keccakIn)
  else ((keccakCommitted.take qkeccakSpare).idxOf? l).map (qkeccakSlots + ·)

/-- `TOWER_LANES`: each limb of an `E` product, its terms `g^e · va_j · vb_k` as `(j, k, e)`,
folded by `y² = x·y + 1` and `x = g` (`layout.rs`). -/
def towerLanes : List (List (ℕ × ℕ × ℕ)) :=
  [[(0, 0, 0), (1, 1, 0)], [(0, 1, 0), (1, 0, 0), (1, 1, 1)]]

/-- `flushes_arith(opcode, multiply)` (`layout.rs`). -/
def flushesArith (opcode : ℕ) (multiply : Bool) : Flushes :=
  let c := columnIndexByName arithColumns
  let va := [c "va_0", c "va_1"]
  let vb := [c "vb_0", c "vb_1"]
  let result : List Form :=
    if multiply then
      towerLanes.map fun lane ↦
        Form.sum (lane.map fun (j, k, e) ↦ Form.prod (va.getD j 0) (vb.getD k 0) e)
    else (List.range 2).map fun i ↦ (Form.col (va.getD i 0)).add (Form.col (vb.getD i 0))
  let f : Flushes := {}
  let f := f.stateStep (c "pc") (c "fp")
  let f := f.bytecode (c "pc") (c "cnt_bc") opcode
    [Form.col (c "o_a"), Form.col (c "o_b"), Form.col (c "o_c"), Form.const 0, Form.const 0]
  let f := f.memoryCols (Form.prod (c "fp") (c "o_a")) (c "cnt_a") va
  let f := f.memoryCols (Form.prod (c "fp") (c "o_b")) (c "cnt_b") vb
  f.memory (Form.prod (c "fp") (c "o_c")) (c "cnt_c") result

/-- `flushes_set()` (`layout.rs`). -/
def flushesSet : Flushes :=
  let c := columnIndexByName setColumns
  let k := [c "k_0", c "k_1"]
  let f : Flushes := {}
  let f := f.stateStep (c "pc") (c "fp")
  let f := f.bytecode (c "pc") (c "cnt_bc") opSet
    (Form.col (c "o") :: k.map (Form.col ·) ++ [Form.const 0, Form.const 0])
  f.memoryCols (Form.prod (c "fp") (c "o")) (c "cnt") k

/-- `flushes_deref()` (`layout.rs`). -/
def flushesDeref : Flushes :=
  let c := columnIndexByName derefColumns
  let pc := c "pc"
  let fp := c "fp"
  let fPc := c "f_pc"
  let fFp := c "f_fp"
  let v3 := [c "v3_0", c "v3_1"]
  let gated := fun lane ↦ [Form.col lane, Form.prod fPc lane, Form.prod fFp lane]
  let store : List Form :=
    [Form.sum (gated (v3.getD 0 0) ++ [Form.prod fPc pc 2, Form.prod fFp fp]),
      Form.sum (gated (v3.getD 1 0))]
  let f : Flushes := {}
  let f := f.stateStep pc fp
  let f := f.bytecode pc (c "cnt_bc") opDeref
    [Form.col (c "o1"), Form.col (c "o2"), Form.col (c "o3"), Form.col fPc, Form.col fFp]
  let f := f.memoryCols (Form.prod fp (c "o1")) (c "cnt_ptr") [c "ptr"]
  let f := f.memory (Form.prod (c "ptr") (c "o2")) (c "cnt_target") store
  f.memoryCols (Form.prod fp (c "o3")) (c "cnt_local") v3

/-- `flushes_jump()` (`layout.rs`): `next_pc = b·dest + (b + 1)·g·pc`,
`next_fp = b·frame + (b + 1)·fp`. -/
def flushesJump : Flushes :=
  let c := columnIndexByName jumpColumns
  let pc := c "pc"
  let fp := c "fp"
  let b := c "b"
  let f : Flushes := {}
  let f := f.stateDerived pc fp
    (((Form.prod b (c "v_pc")).add (Form.prod b pc 1)).add (Form.col pc 1))
    (((Form.prod b (c "v_fp")).add (Form.prod b fp)).add (Form.col fp))
  let f := f.bytecode pc (c "cnt_bc") opJump
    [Form.col (c "o_c"), Form.col (c "o_d"), Form.col (c "o_f"), Form.const 0, Form.const 0]
  let f := f.memoryCols (Form.prod fp (c "o_c")) (c "cnt_c") [c "v_cond"]
  let f := f.memoryCols (Form.prod fp (c "o_d")) (c "cnt_d") [c "v_pc"]
  f.memoryCols (Form.prod fp (c "o_f")) (c "cnt_f") [c "v_fp"]

/-- `jump_constraints(columns)`: `b + cond·w` and `cond·(b + 1)` (`layout.rs`). -/
def jumpConstraints (columns : List E) : List E :=
  let c := columnIndexByName jumpColumns
  let condition := columns.getD (c "v_cond") 0
  let inverse := columns.getD (c "w") 0
  let flag := columns.getD (c "b") 0
  [flag + condition * inverse, condition * (flag + 1)]

/-- `layout_limb(even, odd, flag, missing)` (`layout.rs`): a cell limb holding the
column `even` in the even layout and `odd` in the odd one, as the column `flag` selects,
`a + flag·(a + b)`; a missing column is `missing`. -/
def layoutLimb (even odd : Option ℕ) (flag : ℕ) (missing : Option ℕ) : Form :=
  let a := even.orElse fun _ ↦ missing
  let b := odd.orElse fun _ ↦ missing
  if a = b then
    match a with
    | none => Form.const 0
    | some a => Form.col a
  else
    Form.sum ((match a with
      | some a => [Form.col a, Form.prod flag a]
      | none => []) ++
      (match b with
      | some b => [Form.prod flag b]
      | none => []))

/-- `flushes_keccak()` (`layout.rs`): the state step, the bytecode read, then the
thirteen cells read (four addressed ones, the tail run, `b8`, the cap run) and the thirteen
written, each holding its lanes in the layout its flag names (`keccak_cell_lanes`,
`layout.rs`, which is `cellLanes`, `LeanIsa.lean`): a read cell's free limb is the column
`free`, a written one's zero. Output cell `0` is always written, cell `1` when `out_two` is `1`,
and cells `2…12` when `out_all` is `1` (`memoryIf`). -/
def flushesKeccak : Flushes :=
  let c := columnIndexByName keccakColumns
  let oM := ["o_m0", "o_m1", "o_m2", "o_m3"].map c
  let fp := c "fp"
  let f : Flushes := {}
  let f := f.stateStep (c "pc") fp
  let f := f.bytecode (c "pc") (c "cnt_bc") opKeccak
    ((oM ++ ["o_tail", "o_b8", "o_cap", "o_out", "odd_in", "odd_out", "out_two",
      "out_all"].map c).map (Form.col ·))
  let address := fun (cell : ℕ) ↦
    if cell < 4 then Form.prod fp (oM.getD cell 0)
    else if cell < 8 then Form.prod fp (c "o_tail") (cell - 4)
    else if cell = 8 then Form.prod fp (c "o_b8")
    else Form.prod fp (c "o_cap") (cell - 9)
  let sides : List (ℕ × ℕ × Option ℕ) := [(keccakIn, c "odd_in", some (c "free")),
    (keccakOut, c "odd_out", none)]
  sides.zipIdx.foldl (fun f ((lanes, flag, missing), side) ↦
    let lane := fun (l : Option ℕ) ↦ l.map (lanes + ·)
    (List.range 13).foldl (fun f cell ↦
      let values := ([0, 1] : List ℕ).map (fun h ↦
        let pick := fun (p : Option ℕ × Option ℕ) ↦ if h = 0 then p.1 else p.2
        layoutLimb (lane (pick (cellLanes false cell)))
          (lane (pick (cellLanes true cell))) flag missing)
      let count := keccakCnt + 13 * side + cell
      if side = 0 then f.memory (address cell) count values
      else if cell = 0 then f.memory (Form.prod fp (c "o_out")) count values
      else f.memoryIf (if cell = 1 then c "out_two" else c "out_all")
        (Form.prod fp (c "o_out") cell) count values) f) f

/-- `BLAKE3_COLUMNS` (`layout.rs`, research build): the operands, the thirty value limbs, which
are `q_flock`'s words and not committed here (`flockSlot`), then the read counts. -/
def blake3Columns : List String :=
  ["pc", "fp", "o_0", "o_1", "o_2", "o_3", "o_v", "o_out", "o_md", "o_x", "o_y", "o_w",
    "m0_lo", "m0_hi", "m1_lo", "m1_hi", "m2_lo", "m2_hi", "m3_lo", "m3_hi",
    "out0_lo", "out0_hi", "out1_lo", "out1_hi", "cv0_lo", "cv0_hi", "cv1_lo", "cv1_hi", "md_lo",
    "md_hi", "x0_lo", "x0_hi", "x1_lo", "x1_hi", "y0_lo", "y0_hi", "y1_lo", "y1_hi", "w0_lo",
    "w0_hi", "w1_lo", "w1_hi",
    "cnt_m0", "cnt_m1", "cnt_m2", "cnt_m3", "cnt_cv0", "cnt_cv1", "cnt_out0", "cnt_out1", "cnt_md",
    "cnt_x0", "cnt_x1", "cnt_y0", "cnt_y1", "cnt_w0", "cnt_w1", "cnt_bc"]

/-- `BLAKE3_SLOTS` (`layout.rs`): which of Flock's 64-bit words each value limb is: the chaining
value (words `0…4`), the output (`4…8`), the message block (`10…18`), the metadata (`18`, `19`),
then `X`, `Y`, `W` (`181…193`). Word `8` holds the constant wire. -/
def blake3Slots : List (String × ℕ) :=
  [("cv0_lo", 0), ("cv0_hi", 1), ("cv1_lo", 2), ("cv1_hi", 3), ("out0_lo", 4), ("out0_hi", 5),
    ("out1_lo", 6), ("out1_hi", 7), ("m0_lo", 10), ("m0_hi", 11), ("m1_lo", 12), ("m1_hi", 13),
    ("m2_lo", 14), ("m2_hi", 15), ("m3_lo", 16), ("m3_hi", 17), ("md_lo", 18), ("md_hi", 19),
    ("x0_lo", 181), ("x0_hi", 182), ("x1_lo", 183), ("x1_hi", 184), ("y0_lo", 185), ("y0_hi", 186),
    ("y1_lo", 187), ("y1_hi", 188), ("w0_lo", 189), ("w0_hi", 190), ("w1_lo", 191), ("w1_hi", 192)]

/-- `blake3_slot(name)` (`layout.rs`): the slot a `BLAKE3` column's name is, if it is a value
limb. -/
def blake3Slot (name : String) : Option ℕ := (blake3Slots.find? (·.1 = name)).map (·.2)

/-- `limb(lo, hi)` (`blake3.rs`): two little-endian 32-bit words as a 64-bit limb. -/
def blake3Limb (lo hi : UInt32) : ℕ := lo.toNat + 2 ^ 32 * hi.toNat

/-- `ONE_BLOCK` (`blake3.rs`): the chunk counter, block length and flags of a one-block 64-byte
message, `CHUNK_START | CHUNK_END | ROOT`. -/
def blake3OneBlock : UInt64 × UInt32 × UInt32 := (0, 64, 1 ||| 2 ||| 8)

/-- `BLAKE3_PIECE_STEPS` (`layout.rs`): the `BLAKE3` table is committed in two pieces, and so is
`q_flock`: the table's first half, then that size halved up to this many times, as the rows past
the first half allow. -/
def blake3PieceSteps : ℕ := 2

/-- `blake3_pieces(rows, height)` (`layout.rs`): the log-sizes of the `BLAKE3` table's two
committed pieces, a function of its announced rows and so of the transcript: `2^(height - 1)` rows
from row `0`, then `2^(height - 1 - j)` rows from row `2^(height - 1)`. `j` is read off the rows'
bits under bit `height - 1`, one halving for each clear bit from the top, up to
`blake3PieceSteps`: with `j` of them clear the rows past the first piece are under
`2^(height - 1 - j)`. A table of `2^height` rows has `j = 0`, and one whose rows end in its first
half (a table at its floor) the most. The rows past the second piece are padding rows, which are
zero, and are not committed. The Rust asserts `height - 1 ≥ BLAKE3_PIECE_STEPS` and
`rows ≤ 2^height`, which `buildLayout`'s heights give (`tableLogFloors`, `log2Ceil`). -/
def blake3Pieces (rows height : ℕ) : ℕ × ℕ :=
  let first := height - 1
  let steps : ℕ :=
    if rows = 2 ^ height then 0
    else if (rows >>> first) % 2 = 0 then blake3PieceSteps
    else ((List.range blake3PieceSteps).takeWhile fun k ↦
      (rows >>> (first - 1 - k)) % 2 = 0).length
  (first, first - steps)

/-- `flushes_blake3()` (`layout.rs`): the state step, the bytecode read of the ten operands, then
the fifteen cells accessed, as (cell, operand, offset from it): four addressed message cells, the
consecutive chaining-value and output pairs, the metadata cell, then the `X`, `Y` and `W` pairs,
each holding two of `q_flock`'s words, a low limb and a high one. -/
def flushesBlake3 : Flushes :=
  let c := columnIndexByName blake3Columns
  let fp := c "fp"
  let f : Flushes := {}
  let f := f.stateStep (c "pc") fp
  let f := f.bytecode (c "pc") (c "cnt_bc") opBlake3
    (["o_0", "o_1", "o_2", "o_3", "o_v", "o_out", "o_md", "o_x", "o_y", "o_w"].map
      fun name ↦ Form.col (c name))
  let cells : List (String × String × ℕ) :=
    [("m0", "o_0", 0), ("m1", "o_1", 0), ("m2", "o_2", 0), ("m3", "o_3", 0), ("cv0", "o_v", 0),
      ("cv1", "o_v", 1), ("out0", "o_out", 0), ("out1", "o_out", 1), ("md", "o_md", 0),
      ("x0", "o_x", 0), ("x1", "o_x", 1), ("y0", "o_y", 0), ("y1", "o_y", 1), ("w0", "o_w", 0),
      ("w1", "o_w", 1)]
  cells.foldl (fun f (cell, operand, exponent) ↦
    f.memoryCols (Form.prod fp (c operand) exponent) (c ("cnt_" ++ cell))
      [c (cell ++ "_lo"), c (cell ++ "_hi")]) f

/-- One instruction's table: its columns, its bus flushes, its constraints
(`layout.rs`). -/
structure Table where
  /-- Its opcode, also its index in `tables()`. -/
  opcode : ℕ
  /-- Its columns' names, in order. -/
  columns : List String
  /-- Its bus flushes. -/
  flushes : Flushes
  /-- Its constraints, as a function of a row's evaluations. -/
  constraints : List E → List E := fun _ ↦ []
  deriving Inhabited

/-- `Table::width`. -/
def Table.width (t : Table) : ℕ := t.columns.length

/-- `Table::n_constraints`: the number of constraints, read off the zero row. -/
def Table.nConstraints (t : Table) : ℕ := (t.constraints (List.replicate t.width 0)).length

/-- `Table::count_columns`: the columns whose name starts with `cnt`. -/
def Table.countColumns (t : Table) : List ℕ :=
  (t.columns.zipIdx.filter fun (name, _) ↦ name.startsWith "cnt").map (·.2)

/-- `tables()`, in opcode order (`layout.rs`). -/
def tables : List Table :=
  [⟨opXor, arithColumns, flushesArith opXor false, fun _ ↦ []⟩,
    ⟨opMul, arithColumns, flushesArith opMul true, fun _ ↦ []⟩,
    ⟨opSet, setColumns, flushesSet, fun _ ↦ []⟩,
    ⟨opDeref, derefColumns, flushesDeref, fun _ ↦ []⟩,
    ⟨opJump, jumpColumns, flushesJump, jumpConstraints⟩,
    ⟨opKeccak, keccakColumns, flushesKeccak, fun _ ↦ []⟩,
    ⟨opBlake3, blake3Columns, flushesBlake3, fun _ ↦ []⟩]

/-- `Table::padding` (`layout.rs`): the row a padding row holds, zero but for
`KECCAK`'s output lanes `KECCAK_OUT …`, a padding row permuting zeros (`keccak_f` of the zero
state). `BLAKE3`'s value limbs are zero too: they are `q_flock`'s words, whose padding instances
are zero. -/
def Table.padding (t : Table) : List E :=
  let output := keccakF1600 (Vector.replicate 25 0)
  (List.range t.width).map fun i ↦
    if t.opcode = opKeccak ∧ keccakOut ≤ i ∧ i < keccakOut + 25 then
      eOfNat (Keccak.lane output (i - keccakOut)).toNat
    else 0

/-- `TABLE_WIDTHS` (`layout.rs`). -/
def tableWidths : List ℕ := tables.map Table.width

/-- `GLOBAL_COLUMN_BASES`: each table's first global column (`layout.rs`). -/
def globalColumnBases : List ℕ :=
  (List.range tables.length).map fun t ↦ globalColumnCount + (tableWidths.take t).sum

/-- `TABLE_LOG_FLOORS` (`layout.rs`): each table's least log-height, `0` but for
`KECCAK`, the Keccak reduction's block of steps, and for `BLAKE3`, what its smallest second piece
takes (`blake3Pieces`). -/
def tableLogFloors : List ℕ := [0, 0, 0, 0, 0, keccakMinStepsLog, blake3PieceSteps + 1]

/-! ### The bus layout (`layout.rs`, `bus.rs`, `lib.rs`) -/

/-- One block of a bus side, owned by a table (`BusBlock`, `layout.rs`). -/
structure BusBlock where
  /-- The owner's log-height: the block spans `2 ^ logRows` rows. -/
  logRows : ℕ
  /-- The owner's row count: the first `rows` rows flush, the others are padding rows, whose
  leaves are `1`. -/
  rows : ℕ
  /-- The tuple flushed, over the owner's local columns. -/
  coordinates : List Form
  /-- The owner's opcode. -/
  owner : ℕ
  deriving Inhabited

/-- Where a side's blocks sit in the stacked leaf cube: its log-size, the framework blocks'
placements, and the table blocks', in the side's block order (`BusLayout`, `bus.rs`). -/
structure BusLayout where
  /-- The log-size of the stacked leaf cube. -/
  depth : ℕ
  /-- The framework blocks' placements. -/
  framework : List Placement
  /-- The table blocks' placements, in the side's block order. -/
  tables : List Placement

/-- `bus_layout(framework_log_rows, blocks)` (`bus.rs`). -/
def busLayout (frameworkLogRows : List ℕ) (blocks : List BusBlock) : BusLayout :=
  let sizes := frameworkLogRows ++ blocks.map (·.logRows)
  let (offsets, depth) := stackOffsets sizes
  let placements := List.zipWith (fun size offset ↦ ({ variableCount := size, index := offset } :
    Placement)) sizes offsets
  ⟨depth, placements.take frameworkLogRows.length, placements.drop frameworkLogRows.length⟩

/-- A column claim: the global column's multilinear extension at `point` (over the column's own
variables) is `value` (`ColumnClaim`, `bus.rs`). -/
structure ColumnClaim where
  /-- The global column. -/
  column : ℕ
  /-- The point, over the column's own variables. -/
  point : List E
  /-- The claimed value. -/
  value : E
  deriving Inhabited

/-- A claim on the stack: the weight it puts on the stack, and the value it claims for it
(`StackClaim`, `lib.rs`). -/
abbrev StackClaim : Type := (List E → E) × E

/-! ### `build_layout` (`layout.rs`) -/

/-- A committed piece of a column (`Piece`, `layout.rs`): `2^placement.variableCount` of its rows,
from row `base` on (a multiple of the piece's size), as a block of the stack. A column's rows
outside its pieces are not committed: they are zero. `q_flock`'s own pieces are the exception in
what `base` counts: each holds its instances' words slot-major, so `base` is the instance it starts
at while `placement.variableCount` counts words. `Piece.above` is not for them: the ring-switched
claim weighs `q_flock`'s pieces itself (`ringSwitchClaim`). -/
structure Piece where
  /-- Where the piece sits in the stack. -/
  placement : Placement
  /-- The row of the column the piece starts at. -/
  base : ℕ
  deriving Inhabited, DecidableEq

/-- `Piece::above(point)` (`layout.rs`): the weight of the piece in the column's multilinear
extension at `point`, the equality weight of the coordinates above the piece's own against where
it starts, the bits of `base >> variables`. The extension is the sum over the pieces of this times
the piece's own extension at the point's low coordinates, the rows outside every piece being
zero. -/
def Piece.above (piece : Piece) (point : List E) : E :=
  eqEval (selectorPoint (piece.base >>> piece.placement.variableCount)
      (point.length - piece.placement.variableCount))
    (point.drop piece.placement.variableCount)

/-- The layout the verifier derives from the bytecode and the announced sizes. -/
structure Layout where
  /-- The memory's log-size, `κ`. -/
  logMemory : ℕ
  /-- The bytecode's log-size, in tuples of `2^BUS_BITS` words. -/
  logBytecode : ℕ
  /-- The bytecode's words. -/
  bytecode : List K
  /-- The push side's blocks. -/
  push : List BusBlock
  /-- The pull side's blocks. -/
  pull : List BusBlock
  /-- The count side's blocks. -/
  count : List BusBlock
  /-- Where every global column sits, a piece at a time (`Layout::pieces`): one piece, but the
  two of a `BLAKE3` column and of `q_flock` (`blake3Pieces`), and none for a column nothing
  commits, a `KECCAK` output lane. -/
  pieces : List (List Piece)
  /-- The stack's log-size: the committed columns stacked in one cube. -/
  stackLog : ℕ
  /-- The tables' log-heights, each the least `h` with `rows ≤ 2 ^ h`, at least its floor. -/
  tableLogHeights : List ℕ
  /-- The tables' announced row counts (`table_rows`, which the Rust's `walk` holds beside the
  layout, `lib.rs`): Flock's reduction takes `BLAKE3`'s (`flockPhase`). -/
  tableRows : List ℕ

/-- `ColumnClaim::on_stack` (`bus.rs`): the claim as a weight on the stack; `none` for a column
nothing commits (a `KECCAK` output lane), whose claim never reaches the stack. The column's
extension at the point is the sum over its pieces of the piece's own extension, at the point's low
coordinates, weighted by where the piece starts (`Piece.above`): one claim on the stack, an
equality weight per piece. The Rust asserts that the point spans the column (a piece's own
coordinates, and one more for a column in two pieces) and that the column is not `q_flock`, whose
claim is the ring-switched one; every claim the verifier makes is so. -/
def ColumnClaim.onStack (c : ColumnClaim) (layout : Layout) : Option StackClaim :=
  let pieces := layout.pieces.getD c.column []
  if pieces.isEmpty then none
  else
    let terms : List (E × List E) := pieces.map fun piece ↦
      (piece.above c.point,
        piece.placement.stackPoint (c.point.take piece.placement.variableCount) layout.stackLog)
    some (fun x ↦ sumE (terms.map fun term ↦ term.1 * eqEval term.2 x), c.value)

/-- The bus blocks of every table, side by side: pushes, pulls, counts, each block at its
table's log-height and row count (`layout.rs`). -/
def busBlocks (tableLogHeights tableRows : List ℕ) :
    List BusBlock × List BusBlock × List BusBlock :=
  let rows := List.zip tables (List.zip tableLogHeights tableRows)
  (rows.flatMap fun (t, h, n) ↦ t.flushes.push.map fun c ↦ ⟨h, n, c, t.opcode⟩,
    rows.flatMap fun (t, h, n) ↦ t.flushes.pull.map fun c ↦ ⟨h, n, c, t.opcode⟩,
    rows.flatMap fun (t, h, n) ↦ t.countColumns.map fun l ↦ ⟨h, n, [Form.col l], t.opcode⟩)

/-- The `q_keccak` slot of a global column (`qkeccak_slot`, `layout.rs`): a `KECCAK`
input lane's, or a spare slot's column's; `none` for every other column, those of the other tables
(below the `KECCAK` base, where `checked_sub` fails) among them. -/
def keccakSlot (column : ℕ) : Option ℕ :=
  if globalColumnBases.getD opKeccak 0 ≤ column then
    keccakSlotOf (column - globalColumnBases.getD opKeccak 0)
  else none

/-- The `q_flock` word a global column is, if it is one of the `BLAKE3` value limbs
(`qflock_slot`, `layout.rs`); `none` for every other column, those below the `BLAKE3` base
(where `checked_sub` fails) among them. -/
def flockSlot (column : ℕ) : Option ℕ :=
  if globalColumnBases.getD opBlake3 0 ≤ column then
    (blake3Columns[column - globalColumnBases.getD opBlake3 0]?).bind blake3Slot
  else none

/-- The global columns of the `KECCAK` output lanes, in lane order (`outputs`,
`layout.rs`; the columns of `values[KECCAK_OUT..KECCAK_OUT + STATE_LANES]`,
`lib.rs`). -/
def keccakOutputColumns : List ℕ :=
  (List.range 25).map (globalColumnBases.getD opKeccak 0 + keccakOut + ·)

/-- `second_piece(column, columns)` (`layout.rs`): the block of the stack holding the second
piece of `q_flock` or of a `BLAKE3` column, numbered after the `columns` columns: `q_flock`'s, then
one per column of the table; `none` for every other column. -/
def secondPiece (column columns : ℕ) : Option ℕ :=
  let base := globalColumnBases.getD opBlake3 0
  if column = qflock then some columns
  else if base ≤ column ∧ column < base + blake3Columns.length then
    some (columns + 1 + column - base)
  else none

/-- Every column's log-size, in global order: the framework's, `q_keccak`'s, `q_flock`'s, then
each table's block; then the second pieces' (`secondPiece`): `q_flock`'s, and one per `BLAKE3`
column (`column_kappas`, `layout.rs`). `blake3` is the two pieces' log-sizes (`blake3Pieces`):
`q_flock`'s and a `BLAKE3` column's own entry is its first piece's. -/
def columnKappas (logMemory logBytecode : ℕ) (tableLogHeights : List ℕ) (blake3 : ℕ × ℕ) :
    List ℕ :=
  let qkeccakKappa := tableLogHeights.getD opKeccak 0 + qkeccakSlotBits
  let qflockKappa := blake3.1 + qflockSlotBits
  [logMemory, logMemory, logMemory, logBytecode, qkeccakKappa, qflockKappa] ++
    (tables.flatMap fun t ↦ List.replicate t.width
      (if t.opcode = opBlake3 then blake3.1 else tableLogHeights.getD t.opcode 0)) ++
    [blake3.2 + qflockSlotBits] ++ List.replicate blake3Columns.length blake3.2

/-- `stacked_blocks(columns)` (`layout.rs`): the blocks of the stack. First the columns with a
block of their own, out of `columns`: every column but those with a `q_keccak` slot (the `KECCAK`
input lanes and the table's first fourteen committed columns), those with a `q_flock` slot (the
`BLAKE3` value limbs), and the `KECCAK` output lanes. Then the second pieces (`secondPiece`) of
those of them that have one, in the same order: `q_flock`'s, and the `BLAKE3` columns' that are
no value limb. -/
def stackedBlocks (columns : ℕ) : List ℕ :=
  let first := (List.range columns).filter fun c ↦
    (keccakSlot c).isNone ∧ (flockSlot c).isNone ∧ c ∉ keccakOutputColumns
  first ++ first.filterMap fun c ↦ secondPiece c columns

/-- The pieces of every column, and the stack's log-size (`stack` and `build_layout`,
`layout.rs`), from the log-sizes `kappas` (`columnKappas`, the columns' then the second pieces')
and the log-size `blake3First` of the `BLAKE3` table's first piece. The blocks (`stackedBlocks`)
are stacked by `stack_offsets`, the stack floored at the PCS minimum. A column's first piece is at
its own block, or at its slot's `2^κ` words of `q_keccak`'s or `q_flock`'s; a `KECCAK` output lane
has no piece. `q_flock` and a `BLAKE3` column have a second piece, from row `2^blake3First` on: at
the second block of the column, or of `q_flock` at the slot's words for a value limb, a slot of
`q_flock` in each piece. The Rust `expect`s the second piece's own log-size, which `q_flock` and
every `BLAKE3` column have (`secondPiece`). -/
def piecesOf (kappas : List ℕ) (blake3First : ℕ) : List (List Piece) × ℕ :=
  let columns := kappas.length - 1 - blake3Columns.length
  let blocks := stackedBlocks columns
  let (blockOffsets, totalLog) := stackOffsets (blocks.map (kappas.getD · 0))
  let offsetOf := fun c ↦ blockOffsets.getD (blocks.idxOf c) 0
  let pieces : List (List Piece) := (List.range columns).map fun column ↦
    let carried : Option (ℕ × ℕ) :=
      match keccakSlot column, flockSlot column with
      | some slot, _ => some (qkeccak, slot)
      | none, some slot => some (qflock, slot)
      | none, none => if column ∈ blocks then some (column, 0) else none
    match carried with
    | none => []
    | some (carrier, slot) =>
      let kappa := kappas.getD column 0
      let first : Piece :=
        { placement := { variableCount := kappa, index := offsetOf carrier + slot * 2 ^ kappa },
          base := 0 }
      match secondPiece carrier columns, secondPiece column columns with
      | some block, some own =>
        let kappaSecond := kappas.getD own 0
        let second : Piece :=
          { placement :=
              { variableCount := kappaSecond, index := offsetOf block + slot * 2 ^ kappaSecond },
            base := 2 ^ blake3First }
        [first, second]
      | _, _ => [first]
  (pieces, max Whir.minLogStack totalLog)

/-- `build_layout(bytecode, log_memory, table_rows)` (`layout.rs`); `none` exactly where
the Rust returns an error: a bytecode whose length is not a power of two (`log2_strict`) or whose
log-length is outside `BUS_BITS ..= 30 + BUS_BITS`, and sizes outside the window. It is also `none`
on row counts not one per table, which the verifier never passes (it reads `N_TABLES` of them). A
table's log-height is the least `h` with `rows ≤ 2^h` (`log2Ceil`), and at least its floor
(`tableLogFloors`). The `BLAKE3` table's two pieces are read off its announced rows
(`blake3Pieces`). -/
def buildLayout (bytecode : List K) (logMemory : ℕ) (tableRows : List ℕ) : Option Layout :=
  match log2Strict bytecode.length with
  | none => none
  | some logLength =>
    if busBits ≤ logLength ∧ 1 ≤ logMemory ∧ logMemory ≤ 30 ∧
        tableRows.all (· ≤ 2 ^ 30) ∧ logLength - busBits ≤ 30 ∧
        tableRows.length = tables.length then
      let logBytecode := logLength - busBits
      let tableLogHeights := List.zipWith (fun rows floor ↦ max (log2Ceil rows) floor) tableRows
        tableLogFloors
      let (push, pull, count) := busBlocks tableLogHeights tableRows
      let blake3 := blake3Pieces (tableRows.getD opBlake3 0) (tableLogHeights.getD opBlake3 0)
      let (pieces, stackLog) :=
        piecesOf (columnKappas logMemory logBytecode tableLogHeights blake3) blake3.1
      some ⟨logMemory, logBytecode, bytecode, push, pull, count, pieces, stackLog,
        tableLogHeights, tableRows⟩
    else none

open LeanVM.Protocol.Compile

/-!
## Sumcheck rounds (`transcript.rs`)

A round polynomial of `count` coefficients is sent with one coefficient left out, which the
verifier derives from the running claim: in plain mode (`eq_factor = None`) `q(0) + q(1) = claim`
fixes `c1`; in equality mode (`eq_factor = r`) `(1 + r)·q(0) + r·q(1) = claim` fixes `c0`
(characteristic two). Each round's challenge follows a grind for the degree of the whole round
polynomial, the equality factor included: `grindingBits (count - 1 + [eq])`, zero bits at every
round the verifier runs (`count ≤ 5`).
-/

/-- Fail on `none`: a pure step that returns a `Result` in the Rust. -/
def liftOption {α : Type} : Option α → VerifierProgram α
  | none => VerifierProgram.fail
  | some a => VerifierProgram.ret a

/-- `Transcript::sumcheck_round_poly(count, claim, eq_factor)`: read a round polynomial of `count`
coefficients, deriving the one the claim fixes, then grind for its degree; its coefficients,
constant first (`transcript.rs`). -/
def sumcheckRoundPoly (count : ℕ) (claim : E) : Option E → VerifierProgram (List E)
  | none => do
    let constant ← VerifierProgram.readScalar
    let tail ← VerifierProgram.readScalars (count - 2)
    VerifierProgram.grindProofOfWork (grindingBits (count - 1))
    return constant :: (claim + sumE tail) :: tail
  | some eqFactor => do
    let tail ← VerifierProgram.readScalars (count - 1)
    VerifierProgram.grindProofOfWork (grindingBits (count - 1 + 1))
    return (claim + eqFactor * sumE tail) :: tail

/-- `sumcheck(transcript, claim, count, equalities)`: one round per entry of `equalities`, each
reading its polynomial and sampling its challenge; the challenges in order, and the final claim
(`transcript.rs`). -/
def sumcheck (claim : E) (count : ℕ) : List (Option E) → VerifierProgram (List E × E)
  | [] => return ([], claim)
  | equality :: equalities => do
    let message ← sumcheckRoundPoly count claim equality
    let challenge ← VerifierProgram.sampleChallenge
    let (point, final) ← sumcheck (polyEval message challenge) count equalities
    return (challenge :: point, final)

/-!
## The bus phase (`bus.rs`)

After a grind for the push tree's depth, the fingerprint is sixteen independent slot weights and
`β`. The three GKR trees (push, pull, count) are batched, their roots read as `shared, count`
(push and pull share their root, which is the balance), the layers walked two at a time, one first
when the depth is odd. The bytecode's share of the bytecode leaf is then reduced by a sumcheck over
the tuple slot to one value of the stacked bytecode, at a point the verifier checks it at (or, an
aggregate's verifier, defers). The leaf decomposition is pure (`accumulateSide`): every side's
framework blocks are evaluated outright, its table blocks accumulate into the owner's form for that
side, and the side's total is the GKR value less the framework and the padding.
-/

/-- `N_TREES`: the trees the bus GKR batches, push, pull and count (`bus.rs`). -/
def nTrees : ℕ := 3

/-- `bus_grinding_bits(mu)`: the grind before the fingerprint, unequal push and pull multisets
passing the product check with probability at most `2^mu / |E|`, `mu` the push depth
(`bus.rs`). -/
def busGrindingBits (mu : ℕ) : ℕ := grindingBits (2 ^ mu)

/-- The state of the GKR walk: the push, pull and count trees' values at `point`. -/
structure GkrState where
  /-- The push, pull and count trees' values. -/
  values : List E
  /-- The point they are at. -/
  point : List E

/-- One step of `step` levels of the GKR walk (`bus.rs`): a grind and the combiner, the
sumcheck, every tree's children, then a grind for the children's degree `step` in `y`, doubled on
the `last` layer, whose `y` the table sumcheck's zerocheck reads too. -/
def gkrStep (step : ℕ) (last : Bool) (state : GkrState) : VerifierProgram GkrState := do
  VerifierProgram.grindProofOfWork (grindingBits (nTrees - 1))
  let combiner ← VerifierProgram.sampleChallenge
  let claim := polyEval state.values combiner
  let (x, claim) ← sumcheck claim (2 ^ step + 1) (state.point.map some)
  let child0 ← VerifierProgram.readScalars (2 ^ step)
  let child1 ← VerifierProgram.readScalars (2 ^ step)
  let child2 ← VerifierProgram.readScalars (2 ^ step)
  let children := [child0, child1, child2]
  let products := children.map prodE
  VerifierProgram.require (claim = polyEval products combiner)
  VerifierProgram.grindProofOfWork (grindingBits (if last then 2 * step else step))
  let y ← VerifierProgram.sampleChallenges step
  let values := children.map (multilinearEval · y)
  return ⟨values, y ++ x⟩

/-- The `while layer > 0` loop: one level when the remaining depth is odd, two otherwise; the
step that ends the walk is the last. -/
def gkrLayers : ℕ → GkrState → VerifierProgram GkrState
  | 0, s => return s
  | 1, s => do
    let s ← gkrStep 1 true s
    gkrLayers 0 s
  | n + 2, s =>
    if n % 2 = 1 then do
      let s ← gkrStep 1 false s
      gkrLayers (n + 1) s
    else do
      let s ← gkrStep 2 (n = 0) s
      gkrLayers n s

/-- `verify_gkr_grand_products(depth)`: the count root, the GKR point, and the three trees'
values there (`bus.rs`). -/
def verifyGkrGrandProducts (depth : ℕ) : VerifierProgram (E × List E × List E) := do
  let shared ← VerifierProgram.readScalar
  let count ← VerifierProgram.readScalar
  let s ← gkrLayers depth ⟨[shared, shared, count], []⟩
  return (count, s.point, s.values)

/-- `BusResult` (`bus.rs`): the framework columns' claims, the point the bytecode sumcheck
leaves the stacked bytecode at (the summary's `bytecode_point`, the claim an aggregate defers), the
GKR point (which the table sumcheck reuses), each table's form per side (`forms[table][side]`), and
the three sides' totals. -/
structure BusResult where
  /-- The framework columns' claims. -/
  claims : List ColumnClaim
  /-- The bytecode's point: the GKR point's low coordinates, then the slot sumcheck's. -/
  bytecodePoint : List E
  /-- The GKR point. -/
  point : List E
  /-- Each table's form per side. -/
  forms : List (List Form)
  /-- The three sides' totals. -/
  totals : List E
  deriving Inhabited

/-- The three framework fingerprints of a side (`framework`, `bus.rs`; the Rust hoists
`memory_index` and `bytecode_index`, `bus.rs`, pure values inlined here), each its tuple's
coordinates weighted by the slot weights: the boundary state, the memory cell (the two limbs of
`memory`), and the bytecode tuple, the program's share of it `bytecodeShare`. -/
def fingerprints (weights memory memoryLow bytecodeLow : List E) (bytecodeShare : E)
    (pc memoryCount bytecodeCount : E) : List E :=
  [dot (weights.take 3) [sepState, pc, gpow 0],
    dot (weights.take 5) ([sepMem, indexMle memoryLow, memoryCount] ++ memory),
    dot (weights.take 3) [sepBytecode, indexMle bytecodeLow, bytecodeCount] + bytecodeShare]

/-- One table block's form on a side: `side_beta` plus the block's fingerprint, one tuple slot at
a time (`bus.rs`). -/
def blockForm (block : BusBlock) (sideWeights : List E) (sideBeta : E) : Form :=
  block.coordinates.zipIdx.foldl
    (fun form (coordinate, slot) ↦ form.addScaled coordinate (sideWeights.getD slot 0))
    (Form.const sideBeta)

/-- One side of the leaf decomposition (`bus.rs`): the forms with the side's table
blocks added, and the side's total. A table's form is summed over its padding rows too, whose
leaves hold `1` instead: the difference, `padding_rows`, is public. -/
def accumulateSide (forms : List (List Form)) (side : ℕ) (blocks : List BusBlock)
    (sideLayout : BusLayout) (frameworkFingerprints sideWeights : List E) (sideBeta : E)
    (point : List E) (treeValue : E) : List (List Form) × E :=
  let frameworkSelectors := sideLayout.framework.map (·.eqAbove point)
  let tableSelectors := sideLayout.tables.map (·.eqAbove point)
  let known := dot frameworkSelectors (frameworkFingerprints.map (sideBeta + ·))
  let (forms, paddingRows) := (List.zip tableSelectors blocks).foldl
    (fun (forms, paddingRows) (selector, block) ↦
      let form := blockForm block sideWeights sideBeta
      let padding := (tables.getD block.owner default).padding
      (forms.modify block.owner fun row ↦ row.modify side fun f ↦ f.addScaled form selector,
        paddingRows + selector * paddingWeight (point.take block.logRows) block.rows *
          (form.evaluate (padding.getD · 0) + 1))) (forms, 0)
  let onesPadding := sumE (frameworkSelectors ++ tableSelectors) + 1
  (forms, treeValue + known + onesPadding + paddingRows)

/-- The bytecode's share and its sumcheck (`bus.rs`): the program's share of a bytecode
leaf, `Σ_x weights[x]·P(bytecode_low, x)` over the stacked bytecode's slots, reduced by a
sumcheck over `x`, its low bit first, to one value of `P`, read from the proof. The share, the
point `(bytecode_low, x)` and the value; the sumcheck's end is checked here (`BytecodeShare`), the
value against `P` by the caller's `bytecodeValue` (`BytecodeValue`). -/
def bytecodeShare (weights bytecodeLow : List E) : VerifierProgram (E × List E × E) := do
  let share ← VerifierProgram.readScalar
  let (slotPoint, claim) ← sumcheck share 3 (List.replicate busBits none)
  let value ← VerifierProgram.readScalar
  VerifierProgram.require (claim = dot (eqKernel slotPoint) weights * value)
  return (share, bytecodeLow ++ slotPoint, value)

/-- `verify_bus_balance(layout, transcript)` (`bus.rs`). **Where the verifier meets the
fixed polynomial**, the stacked bytecode's multilinear extension: the proof claims its value at the
point the bytecode sumcheck leaves (`bus.rs`), and `bytecodeValue` checks the claim. The
deployed verifier evaluates the polynomial (`computedBytecodeValue`); the verifier inside an
aggregate holds the point and the value to a claim it hands on (`claimedBytecodeValue`). -/
def verifyBusBalance (bytecodeValue : List K → List E → E → VerifierProgram Unit)
    (layout : Layout) : VerifierProgram BusResult := do
  let frameworkLogRows := [0, layout.logMemory, layout.logBytecode]
  let pushLayout := busLayout frameworkLogRows layout.push
  let pullLayout := busLayout frameworkLogRows layout.pull
  let countLayout := busLayout [] layout.count
  VerifierProgram.require (pushLayout.depth < 64)
  VerifierProgram.grindProofOfWork (busGrindingBits pushLayout.depth)
  let weights ← VerifierProgram.sampleChallenges (2 ^ busBits)
  let beta ← VerifierProgram.sampleChallenge
  let (countRoot, point, treeValues) ← verifyGkrGrandProducts pushLayout.depth
  VerifierProgram.require (countRoot ≠ 0)
  let memoryLow := point.take layout.logMemory
  let bytecodeLow := point.take layout.logBytecode
  let memory ← VerifierProgram.readScalars 2
  let memoryFinal ← VerifierProgram.readScalar
  let bytecodeFinal ← VerifierProgram.readScalar
  let claims : List ColumnClaim :=
    (List.zipWith (fun column value ↦ ⟨column, memoryLow, value⟩) [memory0, memory1] memory) ++
    [⟨memoryFinalCounters, memoryLow, memoryFinal⟩, ⟨bytecodeFinalCounters, bytecodeLow,
      bytecodeFinal⟩]
  let (share, bytecodePoint, value) ← bytecodeShare weights bytecodeLow
  bytecodeValue layout.bytecode bytecodePoint value
  let fp := fingerprints weights memory memoryLow bytecodeLow share
  let pcFinal := gpow (2 ^ layout.logBytecode - 1)
  let forms0 : List (List Form) := tables.map fun _ ↦ [{}, {}, {}]
  let (forms1, total0) := accumulateSide forms0 0 layout.push pushLayout (fp (gpow 0) 1 1)
    weights beta point (treeValues.getD 0 0)
  let (forms2, total1) := accumulateSide forms1 1 layout.pull pullLayout
    (fp pcFinal memoryFinal bytecodeFinal) weights beta point (treeValues.getD 1 0)
  let (forms3, total2) := accumulateSide forms2 2 layout.count countLayout [] [1] 0 point
    (treeValues.getD 2 0)
  return ⟨claims, bytecodePoint, point, forms3, [total0, total1, total2]⟩

/-!
## The table sumcheck (`bus.rs`)

One plain-mode sumcheck over `max` of the tables' log-heights, its challenges reversed the point;
the terminal claim is `Σ weight · (constraints + forms)`, and a table of log-height `h` has its
evaluations at the point's first `h` coordinates.
-/

/-- The tables' weights at the point (`bus.rs`): coordinate `v` contributes
`1 + equality_point[v] + r_v` to a table taller than `v`, and `r_v` to the others. -/
def tableWeights (heights : List ℕ) (equalityPoint point : List E) : List E :=
  point.zipIdx.foldl (fun weights (challenge, coord) ↦
    let equality := 1 + equalityPoint.getD coord 0 + challenge
    List.zipWith (fun weight height ↦ weight * if coord < height then equality else challenge)
      weights heights) (heights.map fun _ ↦ 1)

/-- The per-table loops of `table_sumcheck` (`bus.rs`): read each table's row
evaluations, add its weighted terms to `final`, and collect its point and evaluations. The Rust
reads every table's evaluations before it sums the terms: the same reads, in the same order. -/
def tableTerms (constraintPowers formPowers point : List E) :
    List (Table × ℕ × List Form × E) → ℕ → E → VerifierProgram (E × List (List E × List E))
  | [], _, final => return (final, [])
  | (table, height, forms, weight) :: rest, cursor, final => do
    let evaluations ← VerifierProgram.readScalars table.width
    let summand := dot ((constraintPowers.drop cursor).take table.nConstraints)
      (table.constraints evaluations)
    let final := final +
      weight * (summand + dot formPowers (forms.map (·.evaluate (evaluations.getD · 0))))
    let (final, rows) ← tableTerms constraintPowers formPowers point rest
      (cursor + table.nConstraints) final
    return (final, (point.take height, evaluations) :: rows)

/-- `table_sumcheck(tables, table_log_heights, bus_forms, constraint_powers, form_powers,
equality_point, target, transcript)` (`bus.rs`): each table's point and its columns'
evaluations there. -/
def tableSumcheck (heights : List ℕ) (busForms : List (List Form))
    (constraintPowers formPowers equalityPoint : List E) (target : E) : VerifierProgram
    (List (List E × List E)) := do
  let nRounds := heights.foldl max 0
  let (challenges, claim) ← sumcheck target 4 (List.replicate nRounds none)
  let point := challenges.reverse
  let weights := tableWeights heights equalityPoint point
  let rows := List.zip tables (List.zip heights (List.zip busForms weights))
  let (final, evaluations) ← tableTerms constraintPowers formPowers point rows 0 0
  VerifierProgram.require (final = claim)
  return evaluations

/-!
## The WHIR opening (`whir.rs`, `lib.rs`)

The opening of [CWYZ26]'s affine folds (Annex B, `fig:protocol`): a level's rounds fold its
lanes by the affine combiner `G + (α + β·X)·F`, the claim carried by four scalars a round
and the weight folded by the same `α`, so the `α`s are the weight's point. A non-final level then commits
the folded lane's low part, sends its high part, and glues its out-of-domain claim and its queries,
each opened row folded as the lanes were and corrected by the high part. The final level sends the
whole folded lane, checks the queries against it, and closes with a sumcheck over the low part.

**Commitments.** The Rust reads a Merkle root as two scalars (`Digest::from_halves` of
`next_scalars(2)`, `whir.rs`) and opens it a level later with
`transcript.merkle(current_root, block_length, &queries, leaf_words)` (`whir.rs`). The
language's `commit height width` fixes the matrix shape when the root is read, so the shape is
computed from the ladder there:

* the stack's root (commitment `0`, read by `verify_execution` before the bus phase, `commitStack`)
  is opened at level `0`: `2^(log_n − folds[0] + rate_0)` leaves of `2^folds[0]` words;
* the root read at level `ℓ` (commitment `ℓ + 1`) is opened at level `ℓ + 1`:
  `2^(μ_ℓ − folds[ℓ+1] + rate_{ℓ+1})` leaves of `2 · 2^folds[ℓ+1]` words, `μ_ℓ` the variables left
  after level `ℓ`'s folds.

Level `ℓ` therefore opens commitment `ℓ` (`VerifierProgram.queryOpenings ℓ`). The rows come back as
raw words; the level-0 reversal and the regrouping of deeper rows into `E` (`ext_row`) are the
program's.

`derive_config` is `LeanVM.Parameters.Whir.ladder`. `induced_weight` requires
`point.len() == message_log` (`InducedBasisDimensions`, `whir.rs`); every glued claim is
evaluated at `point[fold_start..]`, the `α`s from `fold_start` on and then the tail's, of length
`log_n − fold_start = μ` of its level, so the check always holds and is not repeated. The error
after the level loop (`WhirNoTerminalLevel`, `whir.rs`) is `VerifierProgram.fail` on an empty
ladder, which `derive_config` never returns. `novel_basis` asserts it has a basis element for every
coefficient (`whir.rs`): on the final level `2^μ + fold` coefficients against `2^(μ+1)`
elements, which holds as the ladder leaves the final level `μ ≥ 2` variables and folds at most `4`;
here a missing element would leave its coefficient out.
-/

/-- The loop of `sample_queries`: each sample yields up to `128 / depth` positions of `depth`
bits, low bits first, from the 128-bit integer of its two limbs (`whir.rs`). -/
def sampleQueriesAux (depth : ℕ) : ℕ → ℕ → VerifierProgram (List ℕ)
  | 0, _ => return []
  | fuel + 1, remaining =>
    if remaining = 0 then return []
    else do
      let bits := eToNat (← VerifierProgram.sampleChallenge)
      let n := min (128 / depth) remaining
      let chunk := (List.range n).map fun c ↦ (bits >>> (c * depth)) % 2 ^ depth
      let rest ← sampleQueriesAux depth fuel (remaining - n)
      return chunk ++ rest

/-- `sample_queries(transcript, 2^depth, count)` (`whir.rs`), from the block's log-length
`depth` (the Rust recovers it from the length by `log2_strict`, which cannot fail).
`count` rounds of fuel suffice: each yields `min(128 / depth, remaining) ≥ 1` positions, as
`depth ≤ 64`. -/
def sampleQueries (depth count : ℕ) : VerifierProgram (List ℕ) := sampleQueriesAux depth count count

/-- `ext_row(words)`: a deeper level's leaf words regrouped into the `E` values they encode, two
per lane (`whir.rs`). A trailing odd word, which the leaf width rules out, is dropped, as
the Rust drops it. -/
def extRow : List K → List E
  | c0 :: c1 :: rest => E.ofLimbs c0 c1 :: extRow rest
  | _ => []

/-- The layers of `subspace_roots`: square-and-shift the layer by the last root, pop the next
root (`whir.rs`). -/
def subspaceRootsAux : ℕ → K → List K → List K
  | 0, _, _ => []
  | n + 1, last, layer =>
    match layer.map fun value ↦ value * value + last * value with
    | [] => []
    | root :: rest => root :: subspaceRootsAux n root rest

/-- `subspace_roots(log_n)`: `1`, then the `log_n` subspace polynomials' normalizers, the
subspaces spanned by powers of `x`, so in `K` (`whir.rs`). -/
def subspaceRoots (logN : ℕ) : List K :=
  1 :: subspaceRootsAux logN 1 ((List.range logN).map fun i ↦ K.ofBits (2 ^ (i + 1)))

/-- The loop of `Subspace::at`: `What_i(x)` from `W_i(x)`, then `W_(i+1) = W_i^2 + W_i(β_i)·W_i`. -/
def subspaceAtAux : List (K × K) → K → List K
  | [], _ => []
  | (root, inverse) :: rest, basis =>
    basis * inverse :: subspaceAtAux rest (basis * basis + root * basis)

/-- `Subspace::new(mu).at(x)`: the normalized subspace polynomials `What_i(x) = W_i(x) / W_i(β_i)`
for `i ≤ mu` (`whir.rs`; `K::inv` maps zero to zero, as `⁻¹` does). -/
def subspaceAt (mu : ℕ) (x : K) : List K :=
  subspaceAtAux ((subspaceRoots mu).map fun root ↦ (root, root⁻¹)) x

/-- `novel_basis(what, count)`: `X_c(x) = Π_{c_i = 1} What_i(x)` for every `c < count`, doubling
the basis by each `What_i` until it has `count` elements (`whir.rs`; Annex D's novel
basis). -/
def novelBasis (what : List K) (count : ℕ) : List K :=
  (what.foldl (fun basis value ↦
    if count ≤ basis.length then basis else basis ++ basis.map (· * value)) [1]).take count

/-- `novel_eval(coefficients, what)`: `P(x) = Σ_c p_c·X_c(x)` (`whir.rs`). -/
def novelEval (coefficients : List E) (what : List K) : E :=
  sumE (List.zipWith (fun p b ↦ p * ofK b) coefficients (novelBasis what coefficients.length))

/-- The challenges of one fold round that act on the oracle, `P = G + (α + β·X)·F`
(`FoldRound`, `whir.rs`). -/
structure FoldRound where
  /-- `α`, the combiner's constant term. -/
  alpha : E
  /-- `β`, the combiner's coefficient of `X`. -/
  beta : E

/-- One fold of `fold_row`: adjacent lanes `(f, g)` become `g + (α + β·x)·f`. -/
def foldLanes (x : K) (round : FoldRound) : List E → List E
  | f :: g :: rest => (g + (round.alpha + round.beta * ofK x) * f) ::
    foldLanes x round rest
  | _ => []

/-- `fold_row(values, x, rounds)`: an opened row, its lanes in `eq_kernel` order, folded at its
domain point `x` round by round as the prover folds the lanes (`whir.rs`; the pairing of
[CWYZ26], Theorem 5.2). The Rust asserts one value is left, one round per lane variable, which
the level's shape always gives; `0` otherwise. -/
def foldRow (values : List E) (x : K) (rounds : List FoldRound) : E :=
  (rounds.foldl (fun values round ↦ foldLanes x round values) values).headD 0

/-- `induced_weight(message_log, queries, query_weights, point)`: the level's batched query
claims as one weight at `point`, `Σ_q w_q Π_k (1 + p_k (1 + What_k(x_q)))`, the novel-basis
column weight of Annex D, Lemma `lem:colweight` (`whir.rs`). -/
def inducedWeight (messageLog : ℕ) (queries : List ℕ) (queryWeights point : List E) : E :=
  (List.zip queryWeights queries).foldl (fun total (weight, query) ↦
    let what := subspaceAt messageLog (K.ofBits query)
    total + (List.zip point what).foldl
      (fun product (challenge, value) ↦ product * (1 + challenge * ofK (1 + value))) weight) 0

/-- `GluedClaim`: a claim glued into the running claim, and the weight it owes back
(`whir.rs`). -/
structure GluedClaim where
  /-- The power of the level's `λ` it was glued with. -/
  scalar : E
  /-- How many fold rounds preceded the level. -/
  foldStart : ℕ
  /-- Its weight at the terminal point, restricted to the level's message coordinates. -/
  weightAt : List E → E

/-! ### The level loop (`whir.rs`) -/

/-- The running state of `verify_whir`: the running `claim`, every fold round's `α` so far, and
the glued claims so far. -/
structure WhirState where
  /-- `claim`: the running claim. -/
  claim : E
  /-- `alphas`: every fold round's `α` so far, the coordinates the weight is folded at. -/
  alphas : List E
  /-- `glued`: the glued claims so far. -/
  glued : List GluedClaim

/-- One fold round (`whir.rs`): the four scalars `u0, w, c0, c1`
(`⟨W₀, G⟩, ⟨W₀ + W₁, F⟩, ⟨W₀, XF⟩, ⟨W₁, XF⟩`); a grind and `α, β`; the claim folded at `α`,
`u0 + α (u0 + claim) + α² w + β c0 + α β (c0 + c1)`. -/
def foldRound (s : WhirState) : VerifierProgram (WhirState × FoldRound) := do
  let u0 ← VerifierProgram.readScalar
  let w ← VerifierProgram.readScalar
  let c0 ← VerifierProgram.readScalar
  let c1 ← VerifierProgram.readScalar
  VerifierProgram.grindProofOfWork Whir.foldGrindingBits
  let alpha ← VerifierProgram.sampleChallenge
  let beta ← VerifierProgram.sampleChallenge
  let claim := u0 + alpha * (u0 + s.claim) + alpha * alpha * w + beta * c0 +
    alpha * beta * (c0 + c1)
  return ({ s with claim := claim, alphas := s.alphas ++ [alpha] }, ⟨alpha, beta⟩)

/-- A level's fold rounds, in order. -/
def foldRounds : ℕ → WhirState → VerifierProgram (WhirState × List FoldRound)
  | 0, s => return (s, [])
  | n + 1, s => do
    let (s, round) ← foldRound s
    let (s, rounds) ← foldRounds n s
    return (s, round :: rounds)

/-- The shape of the commitment a level opens: `2^(μ + rate)` leaves of `width` words, `μ` the
variables left after the level's folds. -/
def levelShape (messageLogBefore : ℕ) (level : Whir.Level) (width : ℕ) : ℕ × ℕ :=
  (messageLogBefore - level.fold + level.logInvRate, width)

/-- Glue a non-final level's claims into the running claim (`whir.rs`): the
out-of-domain claim with `λ`, its weight `eq(point, ·)`, then the query batch with `λ²`, its
weight the induced one. -/
def glueLevel (s : WhirState) (lam : E) (mu : ℕ) (oodPoint : List E) (oodValue : E)
    (queries : List ℕ) (queryWeights : List E) (batched : E) : WhirState :=
  { s with claim := s.claim + lam * oodValue + lam * lam * batched,
           glued := s.glued ++ [⟨lam, s.alphas.length, fun x ↦ eqEval oodPoint x⟩,
             ⟨lam * lam, s.alphas.length, inducedWeight mu queries queryWeights⟩] }

/-- One level of `verify_whir` and every level after it (`whir.rs`). `index` is the
level's index, which is also the index of the commitment it opens; `laneFolds` is
`config.folds[0]`. -/
def whirLevels (logN laneFolds : ℕ) (evaluateBasis : List E → E) :
    ℕ → List Whir.Level → WhirState → VerifierProgram Unit
  | _, [], _ => VerifierProgram.fail
  | index, level :: rest, s => do
    let (s, rounds) ← foldRounds level.fold s
    let mu := logN - s.alphas.length
    let depth := mu + level.logInvRate
    -- The opened rows' lanes in `eq_kernel` order: level 0's leaf image reversed, a deeper
    -- level's regrouped (`whir.rs`).
    let lanesOf : List K → List E := fun row ↦
      if index = 0 then row.reverse.map ofK else extRow row
    match rest with
    | [] => do
      -- The final level (`whir.rs`).
      let folded ← VerifierProgram.readScalars (2 ^ mu + level.fold)
      VerifierProgram.grindProofOfWork Whir.queryGrindingBits
      let queries ← sampleQueries depth level.queries
      let words ← VerifierProgram.queryOpenings index queries
      VerifierProgram.require ((List.zip queries words).all fun (query, row) ↦
        foldRow (lanesOf row) (K.ofBits query) rounds =
          novelEval folded (subspaceAt mu (K.ofBits query)))
      let (tail, claim) ← sumcheck s.claim 3 (List.replicate mu none)
      let point := s.alphas ++ tail
      let weight := s.glued.foldl
        (fun weight glued ↦ weight + glued.scalar * glued.weightAt (point.drop glued.foldStart))
        (evaluateBasis (point.drop laneFolds ++ point.take laneFolds))
      VerifierProgram.require (weight * multilinearEval (folded.take (2 ^ mu)) tail = claim)
    | next :: _ => do
      -- A non-final level (`whir.rs`).
      let (height, width) := levelShape mu next (2 * 2 ^ next.fold)
      VerifierProgram.readCommitment height width
      let high ← VerifierProgram.readScalars level.fold
      -- Its out-of-domain point (`read_ood`, `lib.rs`).
      VerifierProgram.grindProofOfWork Whir.oodGrindingBits
      let oodPoint ← VerifierProgram.sampleChallenges mu
      let oodValue ← VerifierProgram.readScalar
      VerifierProgram.grindProofOfWork Whir.queryGrindingBits
      let queries ← sampleQueries depth level.queries
      let lam ← VerifierProgram.sampleChallenge
      let queryWeights := powers lam queries.length
      let words ← VerifierProgram.queryOpenings index queries
      -- Each row folds to the folded lane at its point; less the high part,
      -- `What_μ(x) Σ_j p_(2^μ + j) X_j(x)`, it is the low part's value there.
      let batched := sumE (List.zipWith (fun (query, row) queryWeight ↦
        let what := subspaceAt mu (K.ofBits query)
        queryWeight * (foldRow (lanesOf row) (K.ofBits query) rounds +
          novelEval high what * ofK (what.getD mu 0))) (List.zip queries words) queryWeights)
      let s := glueLevel s lam mu oodPoint oodValue queries queryWeights batched
      whirLevels logN laneFolds evaluateBasis (index + 1) rest s

/-- `verify_whir(transcript, log_n, log_inv_rate, target, root, evaluate_basis)`, the root being
commitment `0` (`whir.rs`). -/
def verifyWhir (logN logInvRate : ℕ) (target : E) (evaluateBasis : List E → E) : VerifierProgram
    Unit := do
  let config ← liftOption (Whir.ladder logN logInvRate)
  whirLevels logN ((config.head?.map (·.fold)).getD 0) evaluateBasis 0 config ⟨target, [], []⟩

/-- Read the stack's root (`verify_execution`, step 2, `lib.rs`): commitment `0`, the
shape level `0` opens it at. -/
def commitStack (logN logInvRate : ℕ) : VerifierProgram Unit := do
  let config ← liftOption (Whir.ladder logN logInvRate)
  match config with
  | [] => VerifierProgram.fail
  | level :: _ =>
    let (height, width) := levelShape logN level (2 ^ level.fold)
    VerifierProgram.readCommitment height width

/-- `read_ood(transcript, stack_log, OOD_GRINDING_BITS)`: the stack commitment's out-of-domain
sample, read right after its root, outside the PCS: a grind, a point `z` of the stack's variables,
then the stack's multilinear at `z`; its claim `eq(z, ·)` is the last of the stacked opening's
(`lib.rs`). A later level reads its point the same way, inline in `whirLevels`. -/
def readOod (stackLog : ℕ) : VerifierProgram StackClaim := do
  VerifierProgram.grindProofOfWork Whir.oodGrindingBits
  let z ← VerifierProgram.sampleChallenges stackLog
  let value ← VerifierProgram.readScalar
  return (fun x ↦ eqEval z x, value)

/-- `MAX_STACKED_CLAIMS`: the stacked opening's batching is accounted for up to this many claims,
the ring-switched one included (`lib.rs`; the prover's `whir_config.rs`). -/
def maxStackedClaims : ℕ := 512

/-- `verify_stacked_opening(transcript, root, stack_log, log_inv_rate, claims)`: at most
`maxStackedClaims` claims (`StackedClaims`), batched with the powers of one challenge into one
WHIR opening (`lib.rs`). The challenge takes no grind of its own: it is drawn right after
the ring switch's map, one verifier message under that grind. -/
def verifyStackedOpening (stackLog logInvRate : ℕ) (claims : List StackClaim) : VerifierProgram
    Unit := do
  VerifierProgram.require (claims.length ≤ maxStackedClaims)
  let scales := powers (← VerifierProgram.sampleChallenge) claims.length
  verifyWhir stackLog logInvRate (dot scales (claims.map (·.2)))
    fun point ↦ dot scales (claims.map fun c ↦ c.1 point)

/-!
## Keccak, by GKR over its rounds (`keccak.rs`)

The protocol is `doc/leanvm/body/c-keccak-gkr.tex`; `KECCAK_RC`, `KECCAK_RHO`, `KECCAK_PI`
(`crates/verifier/src/hash.rs`) are `keccakRC`, `keccakRho`, `keccakPi` of `Keccak.lean`.
A claim is a weighted sum of the bits of one state per segment, the weight of bit `j` of instance
`i` of pack `y` (sixteen consecutive steps) in segment `m` being
`eq(point, (y, m)) · weights[j] · mu[i]`; each layer turns a claim on the states after a round into
one on the states before it.

**Representation.**

* The Rust tabulates the embedding, `RMFE_EMBED` and `RMFE_PROJECT` (`keccak.rs`); it is
  derived here (`rmfe`), from integer polynomials over `GF(2)` as natural numbers, bit `i` the
  coefficient of `x^i`. Their loops are bounded by fuel: `carryless a b` by `b` (each step halves
  `b`), `carrylessDivmod a f` by the bit length of `a` plus one (each step lowers the bit length of
  the remainder when `f ≠ 0`; `f = 0` is never passed).
* A factor's inverse is the first `g` in `1 .. 2^degree - 1` that inverts the cofactor modulo the
  factor, by `List.find?`, `0` if none (every factor of `rmfeFactors` is irreducible, so one is
  found).
* The weight array `g` of `linear_transpose` is an array here, set where the Rust sets it.
-/

/-! ### Constants (`keccak.rs`) -/

/-- `EMBED_BITS`: a pack's bits embed in a polynomial of `24` coefficients (`keccak.rs`). -/
def embedBits : ℕ := 24

/-- `PRODUCT_BITS = 2 · EMBED_BITS − 1`: the product of two embeddings has `47` coefficients
(`keccak.rs`). -/
def productBits : ℕ := 2 * embedBits - 1

/-- The moduli the embedding is glued from, with the bits each holds. -/
def rmfeFactors : List (ℕ × ℕ) :=
  [(0b10, 1), (0b11, 1), (0b1011, 2), (0b1101, 2), (0b100101, 3), (0b101001, 3), (0b101111, 3)]

/-! ### The embedding (`RMFE_EMBED`, `RMFE_PROJECT`, `keccak.rs`) -/

/-- The loop of `carryless`: while `b ≠ 0`, add `a` if `b`'s low bit is set, then shift. -/
def carrylessAux : (fuel a b out : ℕ) → ℕ
  | 0, _, _, out => out
  | fuel + 1, a, b, out =>
    if b = 0 then out
    else carrylessAux fuel (a <<< 1) (b >>> 1) (if b % 2 = 1 then out ^^^ a else out)

/-- `carryless a b`: the product of two binary polynomials. -/
def carryless (a b : ℕ) : ℕ := carrylessAux b a b 0

/-- The loop of `carrylessDivmod`: while the remainder is nonzero and no shorter than `f`,
subtract `f` shifted under its leading bit. -/
def carrylessDivmodAux : (fuel f quotient a : ℕ) → ℕ × ℕ
  | 0, _, quotient, a => (quotient, a)
  | fuel + 1, f, quotient, a =>
    if a ≠ 0 ∧ bitLength f ≤ bitLength a then
      let shift := bitLength a - bitLength f
      carrylessDivmodAux fuel f (quotient ||| (1 <<< shift)) (a ^^^ (f <<< shift))
    else (quotient, a)

/-- `carrylessDivmod a f`: the quotient and remainder of binary polynomials. -/
def carrylessDivmod (a f : ℕ) : ℕ × ℕ := carrylessDivmodAux (bitLength a + 1) f 0 a

/-- The parity of the set bits. -/
def bitParity (n : ℕ) : ℕ := ((List.range (bitLength n)).countP fun i ↦ n.testBit i) % 2

/-- The product of the moduli, by `carryless`. -/
def rmfeModulus : ℕ :=
  match rmfeFactors.map Prod.fst with
  | [] => 0
  | f :: fs => fs.foldl carryless f

/-- One factor's share of `rmfe`: its bits' embeddings (the residues,
lifted through the Chinese remainder theorem), and per bit the projection's mask, the product
coefficients whose parity is the bit. -/
def rmfeFactor (modulus f bits : ℕ) : List ℕ × List ℕ :=
  let cofactor := (carrylessDivmod modulus f).1
  let degree := bitLength f - 1
  let inverse := (((List.range (2 ^ degree)).drop 1).find? fun g ↦
    (carrylessDivmod (carryless (carrylessDivmod cofactor f).2 g) f).2 = 1).getD 0
  let lift := (carrylessDivmod (carryless cofactor inverse) modulus).2
  -- A residue is the polynomial taking the bits as its values at 0, 1 and infinity.
  let residues : List ℕ := if bits = 1 then [1] else if bits = 2 then [0b11, 0b10]
    else [0b011, 0b010, 0b110]
  let embed := residues.map fun r ↦ (carrylessDivmod (carryless lift r) modulus).2
  let masks := (List.range productBits).foldl (fun masks c ↦
    let g := (carrylessDivmod (1 <<< c) f).2
    let atZero := g % 2
    let atOne := bitParity g
    let values : List ℕ := if bits = 1 then [if f = 0b10 then atZero else atOne]
      else if bits = 2 then [atZero, atOne] else [atZero, atOne, g >>> 4]
    List.zipWith (fun mask value ↦ mask ||| (value <<< c)) masks values)
    (List.replicate bits 0)
  (embed, masks)

/-- The embedding (`keccak.rs`): sixteen bits embed in a binary polynomial of degree at
most `23`, and a product of two embeddings projects to the AND of what they embed. Each unit
vector's embedding, and per bit of the projection the product coefficients it is the parity of;
the last bit rides the leading coefficient, which the residues do not see. -/
def rmfe : List ℕ × List ℕ :=
  let (embed, project) := rmfeFactors.foldl (fun (acc : List ℕ × List ℕ) (f, bits) ↦
    let (e, p) := rmfeFactor rmfeModulus f bits
    (acc.1 ++ e, acc.2 ++ p)) ([], [])
  (embed ++ [rmfeModulus], project ++ [1 <<< (productBits - 1)])

/-- `RMFE_EMBED` (`keccak.rs`). -/
def rmfeEmbed : List ℕ := rmfe.1

/-- `RMFE_PROJECT` (`keccak.rs`). -/
def rmfeProject : List ℕ := rmfe.2

/-! ### Claims and the round's linear map (`keccak.rs`) -/

/-- `Claim` (`keccak.rs`): a claim's value, the weight of each instance of a pack, its point
(a pack index, then a segment index), and the weight of each bit position. -/
structure KeccakClaim where
  /-- The claimed value. -/
  value : E
  /-- The weight of each instance of a pack. -/
  mu : List E
  /-- Its point: a pack index, then a segment index. -/
  point : List E
  /-- The weight of each bit position. -/
  weights : List E
  deriving Inhabited

/-- `along(j, k)`: the position `k` columns along from `j`, in the same row and slice
(`keccak.rs`). -/
def keccakAlong (j k : ℕ) : ℕ :=
  let lane := j / 64
  let z := j % 64
  64 * ((lane % 5 + k) % 5 + 5 * (lane / 5)) + z

/-- `linear_transpose(w)` (`keccak.rs`): the transpose of θ, ρ, π on weight
vectors, `⟨w, L(a)⟩ = ⟨Lᵀ(w), a⟩`. `g` is the weight each position of θ's output carries. -/
def keccakLinearTranspose (w : List E) : List E :=
  let w := w.toArray
  let g : Array E := (List.range 25).foldl (fun g lane ↦ (List.range 64).foldl (fun g z ↦
    g.setIfInBounds (64 * lane + z)
      (w.getD (64 * keccakPi lane + (z + keccakRho.getD lane 0) % 64) 0)) g)
    (Array.replicate keccakBits 0)
  let columns : Array E := ((List.range 5).flatMap fun x ↦ (List.range 64).map fun z ↦
    sumE ((List.range 5).map fun y ↦ g.getD (64 * (x + 5 * y) + z) 0)).toArray
  (List.range 25).flatMap fun lane ↦ (List.range 64).map fun z ↦
    g.getD (64 * lane + z) 0 + columns.getD (64 * ((lane % 5 + 1) % 5) + z) 0 +
      columns.getD (64 * ((lane % 5 + 4) % 5) + (z + 1) % 64) 0

/-- `instance_weights(s)` (`keccak.rs`): the instance weights of a claim made
at the polynomial point `s`, each unit vector's embedding at `s`. -/
def keccakInstanceWeights (s : E) : List E :=
  let sPowers := powers s embedBits
  rmfeEmbed.map fun e ↦
    sumE ((List.range embedBits).filterMap fun b ↦
      if e.testBit b then some (sPowers.getD b 0) else none)

/-! ### A layer (`keccak.rs`) -/

/-- `verify_layer(transcript, shape, step, claim)` (`keccak.rs`): a claim on the states
`step` layers below the committed outputs becomes one on the states a layer further down. The Rust
splits `eq(local, j)`, `j = 64 · lane + z`, into `eq_z[z] · eq_lane[lane]` (`keccak.rs`);
here it is the one kernel `eqKernel localPoint`, the same values. -/
def verifyKeccakLayer (logSteps step : ℕ) (claim : KeccakClaim) : VerifierProgram KeccakClaim := do
  let packBits := logSteps - 4
  -- 1] The product polynomial: the claim's weighted sum of the packs' unprojected chi.
  let product ← VerifierProgram.readScalars productBits
  let projected := sumE ((List.range productBits).map fun c ↦
    sumE ((List.zip claim.mu rmfeProject).filterMap fun (m, mask) ↦
      if mask.testBit c then some m else none) * product.getD c 0)
  -- iota flips known positions of lane 0 in every instance.
  let segments := eqKernel (claim.point.drop packBits)
  let iota := sumE ((List.range keccakSegments).map fun segment ↦
    let constant := keccakRC.getD (keccakDepth * (segment + 1) - step - 1) 0
    segments.getD segment 0 * sumE ((List.range 64).filterMap fun z ↦
      if constant.toNat.testBit z then some (claim.weights.getD z 0) else none))
  VerifierProgram.require (projected + iota * sumE claim.mu = claim.value)
  -- 2] At a random point a pack is one field element, and the polynomial's value a sumcheck
  -- claim. The polynomial has degree `PRODUCT_BITS - 1`.
  VerifierProgram.grindProofOfWork (grindingBits (productBits - 1))
  let s ← VerifierProgram.sampleChallenge
  let mu := keccakInstanceWeights s
  let kappa := sumE mu
  -- 3] The pack and the segment: an equality-mode round per coordinate of the claim's point.
  let (point, value) ← sumcheck (polyEval product s) 3 (claim.point.map some)
  -- 4] The bit position: `Σ_j w[j] (κ T[j] + (κ + T[j + 1]) T[j + 2])`.
  let (localPoint, value) ← sumcheck value 4 (List.replicate keccakLocalBits none)
  let t ← VerifierProgram.readScalars 3
  let eq := eqKernel localPoint
  let t0 := t.getD 0 0
  let t1 := t.getD 1 0
  let t2 := t.getD 2 0
  VerifierProgram.require
    (dot (eq.take keccakBits) claim.weights * (kappa * t0 + (kappa + t1) * t2) = value)
  -- 5] `t[k] = Σ_j eq[j] T[j + k]`: one claim on the state before chi, then on the round's
  -- input through the linear map. The next claim is quadratic in `beta`.
  VerifierProgram.grindProofOfWork (grindingBits 2)
  let beta ← VerifierProgram.sampleChallenge
  let weights := (List.range keccakBits).map fun j ↦
    eq.getD j 0 + beta * (eq.getD (keccakAlong j 4) 0 + beta * eq.getD (keccakAlong j 3) 0)
  return ⟨t0 + beta * (t1 + beta * t2), mu, point, keccakLinearTranspose weights⟩

/-- The layers, `step` from `0` to `KECCAK_DEPTH - 1` (`keccak.rs`). -/
def keccakLayers (logSteps : ℕ) : List ℕ → KeccakClaim → VerifierProgram KeccakClaim
  | [], claim => return claim
  | step :: steps, claim => do
    let claim ← verifyKeccakLayer logSteps step claim
    keccakLayers logSteps steps claim

/-! ### Opening `q_keccak` (`keccak.rs`) -/

/-- The weights of `open` (`keccak.rs`): the weight a claim puts on each
`(slot, z)`, its position weights on the slots of the states it speaks of, scaled by the segment;
`first` is the state segment `0` claims, and only the first `count` segments' states are committed.
The slots above the states (`qkeccakSlots …`), which carry `KECCAK` columns, weigh nothing. -/
def keccakSlotWeights (logSteps : ℕ) (claim : KeccakClaim) (first count : ℕ) : List (List E) :=
  let segments := eqKernel (claim.point.drop (logSteps - 4))
  let weights := claim.weights.toArray
  let rows : Array (Array E) := (List.range count).foldl (fun rows segment ↦
    (List.range keccakBits).foldl (fun rows j ↦
      rows.modify (25 * (first + segment) + j / 64) fun row ↦
        row.setIfInBounds (j % 64) (segments.getD segment 0 * weights.getD j 0)) rows)
    (Array.replicate (2 ^ qkeccakSlotBits) (Array.replicate 64 0))
  rows.toList.map Array.toList

/-- `open(transcript, shape, claim, first, count, value)` (`keccak.rs`): a sumcheck over
the slot; the point it ends on, the weight the claim puts on each slice there, and what is left to
match. The sumcheck draws nothing from the weights, so computing them after it, as the Rust does,
or before is the same. The Rust sums each slot's row scaled by `eq(slot, ·)` (`eq_kernel(&slot)`);
here the table of rows is folded by the slot's challenges, the same values. -/
def keccakOpen (logSteps : ℕ) (claim : KeccakClaim) (first count : ℕ) (value : E) :
    VerifierProgram (List E × List E × E) := do
  let (slot, value) ← sumcheck value 3 (List.replicate qkeccakSlotBits none)
  let rows := slot.foldl (fun rows challenge ↦
    (List.range (rows.length / 2)).map fun i ↦
      List.zipWith (fun lo hi ↦ lo + challenge * (lo + hi)) (rows.getD (2 * i) [])
        (rows.getD (2 * i + 1) [])) (keccakSlotWeights logSteps claim first count)
  return (slot, rows.headD [], value)

/-- The first claim of `verify_keccak` (`keccak.rs`), on every segment's output at
`instance` and the segment `segment`: the last segment's output is the permutation's, claimed by
the table's lanes `output`, the others' `committed`; the lanes are combined as words at
`lanePoint`, bit `z` of a word weighing `x^z`. -/
def keccakFirstClaim (inst segment lanePoint output : List E) (committed : E) : KeccakClaim :=
  let lanes := eqKernel lanePoint
  let weights := (List.range keccakBits).map fun j ↦ lanes.getD (j / 64) 0 * eOfNat (2 ^ (j % 64))
  let last := (eqKernel segment).getD (keccakSegments - 1) 0 * dot (lanes.take 25) output
  ⟨committed + last, eqKernel (inst.take 4), inst.drop 4 ++ segment, weights⟩

/-- `verify_keccak(transcript, shape, instance, output)` (`keccak.rs`): the reduction, a
random claim on every segment's output at `instance`, `KECCAK_DEPTH` layers down to the committed
inputs. The last segment's output is the permutation's, claimed by the table's lanes `output` at
`instance`; the others are committed. It leaves openings of `q_keccak`: the committed outputs as
words at one point (column claims), and the column's 64 slices at another (the point and the
slices, for ring switching). The Rust first checks the shape (`keccak.rs`), which the
`KECCAK` table's point and lanes always meet, its log-height at least `keccakMinStepsLog`. -/
def verifyKeccak (logSteps : ℕ) (inst output : List E) : VerifierProgram
    (List ColumnClaim × List E × List E) := do
  let packBits := logSteps - 4
  let rLow := inst.take 4
  -- One message, the segment then the lane: the first claim is multilinear in them.
  VerifierProgram.grindProofOfWork (grindingBits (keccakSegmentBits + keccakLaneBits))
  let segment ← VerifierProgram.sampleChallenges keccakSegmentBits
  let lanePoint ← VerifierProgram.sampleChallenges keccakLaneBits
  let committed ← if 1 < keccakSegments then VerifierProgram.readScalar else pure 0
  let first := keccakFirstClaim inst segment lanePoint output committed
  let claim ← keccakLayers logSteps (List.range keccakDepth) first
  -- The committed outputs, whose instance weights are an eq already: slice 0 holds the slot's
  -- weight, the others `x^z` times it.
  let outputs ← if 1 < keccakSegments then do
      let (slot, weights, value) ← keccakOpen logSteps first 1 (keccakSegments - 1) committed
      let word ← VerifierProgram.readScalar
      VerifierProgram.require (weights.headD 0 * word = value)
      pure [(⟨qkeccak, rLow ++ inst.drop 4 ++ slot, word⟩ : ColumnClaim)]
    else pure []
  -- The inputs: the instances of a pack first, then the slot.
  let (low, value) ← sumcheck claim.value 3 (List.replicate 4 none)
  let (slot, weights, value) ← keccakOpen logSteps claim 0 keccakSegments value
  let slices ← VerifierProgram.readScalars kBits
  VerifierProgram.require (multilinearEval claim.mu low * dot weights slices = value)
  return (outputs, low ++ claim.point.take packBits ++ slot, slices)

/-!
## Flock (`crates/verifier/src/flock.rs`, research build)

Flock's reduction of the `BLAKE3` table's validity (Succinct Labs' Flock, carried to this tree's
`E`): a zerocheck of the circuit's rank-one constraints `(A z) ∘ (B z) = C z`, `C = I`, over every
instance of `q_flock`, its first `6` variables bound by one univariate-skip round on the `64`-point
domain `PHI[0..64]`; then a lincheck of `A z`, `B z` and `C z` at the zerocheck's point, whose `64`
slice claims ring switching binds to `q_flock`. The circuit is BLAKE3's compression, walked once
forward (`blake3RowValues`) to evaluate `A₀ w` and `B₀ w`.
-/

/-- `PHI_BASIS` (`flock.rs`): the images of the eight bits of a byte. -/
def flockPhiBasis : List ℕ :=
  [0x0000000000000001, 0x033CE8BEDDC8A656, 0x512620375ED2A108, 0x0C9E636090AAFC01,
    0xBA4F3CD82801769C, 0xBA26E7904ADB4A47, 0x467698598926DC01, 0x4418AE808B28BDD0]

/-- `flockPhi(value)` (`flock.rs`): the F2-linear image of the byte `value` in the PHI basis, in
limb `0`. -/
def flockPhi (value : ℕ) : E :=
  eOfNat ((List.range 8).foldl (fun acc bit ↦
    if (value >>> bit) % 2 = 1 then acc ^^^ flockPhiBasis.getD bit 0 else acc) 0)

/-- `MEDIUM_GENERATOR` (`flock.rs`): the old generator's first two limbs (hex digits of `π`). -/
def flockMediumGenerator : E := E.ofLimbs (K.ofBits 0x243F6A8885A308D3) (K.ofBits 0x13198A2E03707344)

/-- `N_FIXED_CHALLENGES` (`flock.rs`): the zerocheck point's fixed coordinates. -/
def nFixedChallenges : ℕ := 7

/-- `FLOCK_POINT_GRIND_BITS` (`flock.rs`): the grind before the zerocheck's sampled coordinates,
whose count is at most `32`. -/
def flockPointGrindBits : ℕ := grindingBits 32

/-- `FLOCK_SKIP_GRIND_BITS` (`flock.rs`): the grind before the univariate-skip challenge, `P`
being of degree `2·(2^k_skip − 1)` in it. -/
def flockSkipGrindBits : ℕ := grindingBits (2 * (kBits - 1))

/-- `fixed_challenges()` (`flock.rs`): `PHI[0xF7]`, `PHI[0x53]`, `PHI[0xB5]`, then
`v/(1 + v)` for `v` the medium generator to the powers `2^0 … 2^3`. -/
def flockFixedChallenges : List E :=
  let medium := fun (power : ℕ) ↦
    let value := flockMediumGenerator ^ (2 ^ power)
    value * (1 + value)⁻¹
  [flockPhi 0xF7, flockPhi 0x53, flockPhi 0xB5, medium 0, medium 1, medium 2, medium 3]

/-- `window_denominator(count)` (`flock.rs`): `Π_{0 < k < count} PHI[k]`, inverted, the one
barycentric denominator of `PHI[:count]` (PHI is F2-linear, so every node has the same). -/
def flockWindowDenominator (count : ℕ) : E :=
  ((List.range count).drop 1).foldl (fun acc k ↦ acc * flockPhi k) 1 |>.inv

/-- `lagrange_weights(count, point)` (`flock.rs`): the barycentric weights of `PHI[:count]` at
`point`, by prefix and suffix products of `point + PHI[node]`. -/
def flockLagrangeWeights (count : ℕ) (point : E) : List E :=
  let differences := (List.range count).map fun node ↦ point + flockPhi node
  let prefixes := differences.scanl (· * ·) 1
  let suffixes := differences.scanr (· * ·) 1
  let denominator := flockWindowDenominator count
  (List.range count).map fun i ↦ prefixes.getD i 1 * suffixes.getD (i + 1) 1 * denominator

/-- `lagrange_interpolate(count, values, point)` (`flock.rs`). -/
def flockLagrangeInterpolate (count : ℕ) (values : List E) (point : E) : E :=
  dot (flockLagrangeWeights count point) values

/-- What the zerocheck leaves (`ZerocheckResult`, `flock.rs`): the skip challenge, the round
challenges, and the three claims at that point. -/
structure FlockZerocheck where
  zSkip : E
  chi : List E
  vA : E
  vB : E
  vC : E
  deriving Inhabited

/-- `verify_flock_zerocheck(log_n, transcript)` (`flock.rs`): the point `r`, seven fixed
coordinates and `log_n − 13` sampled after a grind; `P = P^{AB} + P^C` on the coset `PHI[64..128]`,
its `64` zeros on `PHI[0..64]` assumed; a grind, the skip challenge `z_skip`, `P(z_skip)`; then a
sumcheck of degree-two rounds in equality mode at `r`, closed by `v_a`, `v_b`, and `v_c` the running
claim less `v_a·v_b`. -/
def verifyFlockZerocheck (logN : ℕ) : VerifierProgram FlockZerocheck := do
  let nSampled := logN - flockKSkip - nFixedChallenges
  -- `if n_sampled > 0 { grind_check(FLOCK_POINT_GRIND_BITS) }`: a grind of zero bits is none
  VerifierProgram.grindProofOfWork (if 0 < nSampled then flockPointGrindBits else 0)
  let sampled ← VerifierProgram.sampleChallenges nSampled
  let r := flockFixedChallenges ++ sampled
  let pCoset ← VerifierProgram.readScalars kBits
  VerifierProgram.grindProofOfWork flockSkipGrindBits
  let zSkip ← VerifierProgram.sampleChallenge
  let vP := flockLagrangeInterpolate (2 * kBits) (List.replicate kBits 0 ++ pCoset) zSkip
  let (chi, running) ← sumcheck vP 3 (r.map some)
  let vA ← VerifierProgram.readScalar
  let vB ← VerifierProgram.readScalar
  return ⟨zSkip, chi, vA, vB, running + vA * vB⟩

/-- What the reduction leaves (`FlockClaims`, `flock.rs`): the zerocheck's point and its three
claims there, the lincheck's batching challenge, its round challenges in round order, the `64`
slices it closes on, the terminal's matrix part (`flockMatrixTerm`), and the claim its rounds leave. -/
structure FlockClaims where
  zSkip : E
  chi : List E
  vA : E
  vB : E
  vC : E
  alpha : E
  roundChallenges : List E
  s : List E
  matrix : E
  terminal : E
  deriving Inhabited

/-- `FlockClaims::point` (`flock.rs`): the point the slices are claims at, the lincheck's
challenges in coordinate order, then the rest of `chi`. -/
def FlockClaims.point (claims : FlockClaims) : List E :=
  claims.roundChallenges.reverse ++ claims.chi.drop flockNumLincheckRounds

/-- `G_LANES` (`blake3.rs`): the lanes `(a, b, c, d)` of each `G`, four columns, then four
diagonals. -/
def blake3GLanes : List (List ℕ) :=
  [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15], [0, 5, 10, 15], [1, 6, 11, 12],
    [2, 7, 8, 13], [3, 4, 9, 14]]

/-- `SIGMA` (`blake3.rs`): the message word each `G` input takes, per round, BLAKE3's permutation
applied round by round. -/
def blake3Sigma : List (List ℕ) :=
  [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13]]

/-- `SHIFT_SELECTOR_BITS` (`flock.rs`): the shift. The bytes the circuit places into the block are
`64` consecutive bytes of `S = W ‖ X ‖ Y`, from byte `s` of it, `s` in `0..16`. `s = 7` puts `W`'s
last `25` bytes at `0..25`, `X` at `25..57` and `Y`'s first `7` at `57..64`. Bits `8..12` of the
block-length word, these selector bits, hold `s XOR 7`, and are not part of the length hashed. -/
def flockShiftSelectorBits : ℕ := 4

/-- `SHIFT_DEFAULT` (`flock.rs`): the shift a zero selector means. -/
def flockShiftDefault : ℕ := 7

/-- `SHIFT_STAGES` (`flock.rs`): the shift's stages in order, each (the bit of `s` that turns it
on, the bytes it moves, the bytes it outputs). -/
def flockShiftStages : List (ℕ × ℕ × ℕ) := [(3, 8, 71), (2, 4, 67), (1, 2, 65), (0, 1, 64)]

/-- `SHIFT_SOURCE_BYTES` (`flock.rs`): the bytes of `S` the first stage reads. -/
def flockShiftSourceBytes : ℕ := 79

/-- `shift_source(q, k)` (`flock.rs`): the bit of `X ‖ Y ‖ W` (counted from `X`'s first) that is
bit `k` of byte `q` of `S = W ‖ X ‖ Y`. -/
def flockShiftSource (q k : ℕ) : ℕ :=
  if q < 32 then 512 + 8 * q + k
  else if q < 64 then 8 * (q - 32) + k
  else 256 + 8 * (q - 64) + k

/-- A word of the circuit walk: its `32` bits, each a linear combination of the columns' weights
(`Word`, `flock.rs`). -/
abbrev FlockWord : Type := Array E

/-- The rows the walk has set so far, `(row, A₀ w, B₀ w)` in order (`RowValues`'s `left_values`
and `right_values`, filled row by row, `flock.rs`). -/
abbrev FlockRows : Type := Array (ℕ × E × E)

/-- `RowValues::slots(base)` (`flock.rs`): the word of the columns `base … base + 31`. -/
def flockSlots (w : Array E) (base : ℕ) : FlockWord :=
  Array.ofFn (n := 32) fun bit ↦ w.getD (base + bit.val) 0

/-- `RowValues::literal(value)` (`flock.rs`): a constant word, the constant column's weight at
its one bits. -/
def flockLiteral (w : Array E) (value : ℕ) : FlockWord :=
  Array.ofFn (n := 32) fun bit ↦
    if (value >>> bit.val) % 2 = 1 then w.getD blake3ConstantColumn 0 else 0

/-- `xor(x, y)` (`flock.rs`). -/
def flockXor (x y : FlockWord) : FlockWord :=
  Array.ofFn (n := 32) fun bit ↦ x.getD bit.val 0 + y.getD bit.val 0

/-- `rotate_right(word, amount)` (`flock.rs`). -/
def flockRotr (word : FlockWord) (amount : ℕ) : FlockWord :=
  Array.ofFn (n := 32) fun bit ↦ word.getD ((bit.val + amount) % 32) 0

/-- `RowValues::add(x, y, carry_base)` (`flock.rs`): a ripple-carry add, row `carry_base + i`
(`i < 31`) the carry step `(x_i + c_i)·(y_i + c_i)`, `c_i` the sum of the rows below it. -/
def flockAdd (w : Array E) (rows : FlockRows) (x y : FlockWord) (carryBase : ℕ) :
    FlockRows × FlockWord :=
  let st := (List.range 32).foldl (fun (st : FlockRows × E × FlockWord) bit ↦
    let (rows, carry, output) := st
    let xb := x.getD bit 0
    let yb := y.getD bit 0
    let rows := if bit < 31 then rows.push (carryBase + bit, xb + carry, yb + carry) else rows
    let output := output.push (xb + yb + carry)
    let carry := if bit < 31 then carry + w.getD (carryBase + bit) 0 else carry
    (rows, carry, output)) (rows, 0, #[])
  (st.1, st.2.2)

/-- `RowValues::add3(x, y, z, base)` (`flock.rs`): a fused three-operand add, `31` majority rows,
then `30` ripple rows of `x ⊕ y ⊕ z` against the majorities shifted up one bit. -/
def flockAdd3 (w : Array E) (rows : FlockRows) (x y z : FlockWord) (base : ℕ) :
    FlockRows × FlockWord :=
  let rows := (List.range 31).foldl (fun rows bit ↦
    rows.push (base + bit, x.getD bit 0 + z.getD bit 0, y.getD bit 0 + z.getD bit 0)) rows
  let majority : Array E := Array.ofFn (n := 31) fun bit ↦
    w.getD (base + bit.val) 0 + z.getD bit.val 0
  let rippleBase := base + 31
  let st := (List.range 32).foldl (fun (st : FlockRows × E × FlockWord) bit ↦
    let (rows, carry, output) := st
    let q := if bit = 0 then 0 else majority.getD (bit - 1) 0
    let left := x.getD bit 0 + y.getD bit 0 + z.getD bit 0 + carry
    let output := output.push (left + q)
    if 1 ≤ bit ∧ bit ≤ 30 then
      (rows.push (rippleBase + bit - 1, left, q + carry),
        carry + w.getD (rippleBase + bit - 1) 0, output)
    else (rows, carry, output)) (rows, 0, #[])
  (st.1, st.2.2)

/-- `blake3_row_values(column_weights)` (`flock.rs`): `A₀ w` and `B₀ w`, by one forward walk of the
circuit: the identity rows of the chaining value, the message, the metadata and `X`, `Y`, `W`
against the constant column; the state `v` from the chaining value, the IV and the metadata, the
block-length word's selector bits left out of it; the shift, stage by stage (`flockShiftStages`),
stage row `base + 8i + k` having `A` = the stage's bit of `s` (its selector slot, plus the constant
where the default shift has the bit) and `B` = byte `i` plus byte `i + step`, bit `k`, the stage's
output byte `i` plus the row's slot; the effective message, the slots XOR the placed bytes; the
seven rounds of eight `G`s, each two fused and two plain adds over `184` rows; the output words
`h ⊕ v[w] ⊕ v[w + 8]` as linear rows; the constant row. -/
def blake3RowValues (w : Array E) : Array E × Array E :=
  let size := 2 ^ blake3R1csLogSize
  let constant := blake3ConstantColumn
  let one := w.getD constant 0
  let messageBase := 640
  let counterLow := 1152
  let counterHigh := 1184
  let finalFlag := 1216
  let lastNodeFlag := 1248
  let gatesBase := 1280
  let gateStride := 184
  let xBase := gatesBase + gateStride * blake3Sigma.length * blake3GLanes.length
  let shiftBase := xBase + 768
  let selectorBase := finalFlag + 8
  let rows : FlockRows := ([(0, 256), (messageBase, 512), (counterLow, 128), (xBase, 768)] :
      List (ℕ × ℕ)).foldl (fun rows (base, length) ↦
    (List.range length).foldl (fun rows i ↦ rows.push (base + i, w.getD (base + i) 0, one)) rows)
    #[]
  let iv := Semantics.Blake3.iv
  let state : Array FlockWord := Array.ofFn (n := 16) fun word ↦
    if word.val < 8 then flockSlots w (32 * word.val)
    else if word.val < 12 then flockLiteral w (iv.getD (word.val - 8) 0).toNat
    else
      let slots :=
        flockSlots w ([counterLow, counterHigh, finalFlag, lastNodeFlag].getD (word.val - 12) 0)
      -- the block-length word's selector bits are not part of the length hashed
      if word.val = 14 then Array.ofFn (n := 32) fun bit ↦
        if 8 ≤ bit.val ∧ bit.val < 8 + flockShiftSelectorBits then 0 else slots.getD bit.val 0
      else slots
  let source : Array (Array E) := Array.ofFn (n := flockShiftSourceBytes) fun q ↦
    Array.ofFn (n := 8) fun k ↦ w.getD (xBase + flockShiftSource q.val k.val) 0
  let shifted := flockShiftStages.foldl
    (fun (st : FlockRows × Array (Array E) × ℕ) (selectorBit, step, outputs) ↦
      let (rows, placed, stageBase) := st
      let selector := w.getD (selectorBase + selectorBit) 0 +
        if (flockShiftDefault >>> selectorBit) % 2 = 1 then one else 0
      let rows := (List.range outputs).foldl (fun rows i ↦
        (List.range 8).foldl (fun rows k ↦
          rows.push (stageBase + 8 * i + k, selector,
            (placed.getD i #[]).getD k 0 + (placed.getD (i + step) #[]).getD k 0)) rows) rows
      let placed : Array (Array E) := Array.ofFn (n := outputs) fun i ↦
        Array.ofFn (n := 8) fun k ↦
          (placed.getD i.val #[]).getD k.val 0 + w.getD (stageBase + 8 * i.val + k.val) 0
      (rows, placed, stageBase + 8 * outputs)) (rows, source, shiftBase)
  let rows := shifted.1
  let placed := shifted.2.1
  let message : Array FlockWord := Array.ofFn (n := 16) fun i ↦ Array.ofFn (n := 32) fun j ↦
    w.getD (messageBase + 32 * i.val + j.val) 0 +
      (placed.getD ((32 * i.val + j.val) / 8) #[]).getD ((32 * i.val + j.val) % 8) 0
  let walked := blake3Sigma.zipIdx.foldl (fun (st : FlockRows × Array FlockWord) (sigma, round) ↦
    blake3GLanes.zipIdx.foldl (fun (st : FlockRows × Array FlockWord) (lanes, gateIndex) ↦
      let (rows, state) := st
      let la := lanes.getD 0 0
      let lb := lanes.getD 1 0
      let lc := lanes.getD 2 0
      let ld := lanes.getD 3 0
      let gateBase := gatesBase + gateStride * (round * 8 + gateIndex)
      let a := state.getD la #[]
      let b := state.getD lb #[]
      let c := state.getD lc #[]
      let d := state.getD ld #[]
      let mx := message.getD (sigma.getD (2 * gateIndex) 0) #[]
      let my := message.getD (sigma.getD (2 * gateIndex + 1) 0) #[]
      let (rows, a1) := flockAdd3 w rows a b mx gateBase
      let d1 := flockRotr (flockXor d a1) 16
      let (rows, c1) := flockAdd w rows c d1 (gateBase + 61)
      let b1 := flockRotr (flockXor b c1) 12
      let (rows, a2) := flockAdd3 w rows a1 b1 my (gateBase + 92)
      let d2 := flockRotr (flockXor d1 a2) 8
      let (rows, c2) := flockAdd w rows c1 d2 (gateBase + 153)
      let b2 := flockRotr (flockXor b1 c2) 7
      (rows, ((state.set! la a2).set! lb b2 |>.set! lc c2).set! ld d2)) st) (rows, state)
  let (rows, state) := walked
  let rows := (List.range 8).foldl (fun rows word ↦
    let out := flockXor (state.getD word #[]) (state.getD (word + 8) #[])
    (List.range 32).foldl (fun rows bit ↦ rows.push (256 + 32 * word + bit, out.getD bit 0, one))
      rows) rows
  let rows := rows.push (constant, one, one)
  rows.foldl (fun (lr : Array E × Array E) (row, left, right) ↦
    match lr with
    | (ls, rs) => (ls.set! row left, rs.set! row right))
    (Array.replicate size 0, Array.replicate size 0)

/-- `w_col = eq(χ_in') ⊗ s` (`matrix_term`, `flock.rs`): entry `h·count + l` is slice `l` times
the weight `h`, a column of it per slice. -/
def flockSliceColumns (count : ℕ) (slices high : Array E) : Array E :=
  Array.ofFn (n := high.size * count) fun i ↦
    slices.getD (i.val % count) 0 * high.getD (i.val / count) 0

/-- Each block of `count` rows met with the skip weights, a column at a time (`matrix_term`,
`flock.rs`): block `h`'s `Σ_l skip_l · values[h·count + l]`. -/
def flockSkipBlocks (count : ℕ) (skip values : Array E) (blocks : ℕ) : List E :=
  (List.range blocks).map fun h ↦
    (List.range count).foldl (fun acc l ↦ acc + skip.getD l 0 * values.getD (h * count + l) 0) 0

/-- `left + α·right`, the two matrices' parts batched (`matrix_term`, `flock.rs`). -/
def flockBatchPair (alpha left right : E) : E := left + alpha * right

/-- `matrix_term(claims)` (`flock.rs`): the lincheck terminal's matrix part,
`Σ_{r, c} (A₀ + α B₀)[r][c] e_row(r) w_col(c)`, `e_row` the PHI Lagrange weights at the skip
coordinate times `eq` at the zerocheck's first coordinates, `w_col` the `64` slices times `eq` at
the lincheck's challenges (bound top-down). -/
def flockMatrixTerm (claims : FlockClaims) : E :=
  let skipWeights := (flockLagrangeWeights kBits claims.zSkip).toArray
  let chiIn := claims.chi.take flockNumLincheckRounds
  let chiInPrime := claims.roundChallenges.reverse
  let high := (eqKernel chiInPrime).toArray
  let values := blake3RowValues (flockSliceColumns kBits claims.s.toArray high)
  flockBatchPair claims.alpha (multilinearEval (flockSkipBlocks kBits skipWeights values.1 high.size) chiIn)
    (multilinearEval (flockSkipBlocks kBits skipWeights values.2 high.size) chiIn)

/-- `verify_flock_lincheck(zc, instances, transcript)` (`flock.rs`): a grind for the batch's
degree `3`, the batching challenge `α` over the two matrix identities, the `c` claim and the
constant-position claim; `8` plain rounds of degree two binding the high column coordinates; the
`64` slices; then the terminal identity, the matrix part plus the `c` term (`C = I`:
`eq(χ_in, χ_in')` times the skip weights against the slices) plus the constant column's pin.

The constant wire is `1` in the first `instances` instances and `0` in the rest, which are padding:
its claim is the extension of `[t < instances]` at the zerocheck's instance coordinates,
`1 + pad_instances` (`paddingWeight`). An instance whose constant wire is `1` is a compression; one
whose constant wire is `0` states nothing, and no row of the table past the announced ones reads
it. -/
def verifyFlockLincheck (zc : FlockZerocheck) (instances : ℕ) : VerifierProgram FlockClaims := do
  VerifierProgram.grindProofOfWork (grindingBits 3)
  let alpha ← VerifierProgram.sampleChallenge
  let live := 1 + paddingWeight (zc.chi.drop flockNumLincheckRounds) instances
  let claim := zc.vA + alpha * zc.vB + alpha ^ 2 * zc.vC + alpha ^ 3 * live
  let (roundChallenges, rLc) ← sumcheck claim 3 (List.replicate flockNumLincheckRounds none)
  let s ← VerifierProgram.readScalars kBits
  let unmatched : FlockClaims :=
    ⟨zc.zSkip, zc.chi, zc.vA, zc.vB, zc.vC, alpha, roundChallenges, s, 0, rLc⟩
  -- A guest defers the matrix part, so a replay computes it too.
  let claims : FlockClaims :=
    ⟨zc.zSkip, zc.chi, zc.vA, zc.vB, zc.vC, alpha, roundChallenges, s, flockMatrixTerm unmatched, rLc⟩
  let skipWeights := flockLagrangeWeights kBits claims.zSkip
  let chiIn := claims.chi.take flockNumLincheckRounds
  let chiInPrime := claims.roundChallenges.reverse
  let pin := claims.s.getD (blake3ConstantColumn % kBits) 0 *
    (eqKernel chiInPrime).getD (blake3ConstantColumn / kBits) 0
  let terminal := claims.matrix + alpha ^ 2 * eqEval chiIn chiInPrime * dot skipWeights claims.s +
    alpha ^ 3 * pin
  VerifierProgram.require (terminal = rLc)
  return claims

/-- `verify_flock(log_n, instances, transcript)` (`flock.rs`): the zerocheck, then the lincheck.
`instances` of the `2^(log_n - 14)` are compressions, the first ones; the rest are padding, all
zero. -/
def verifyFlock (logN instances : ℕ) : VerifierProgram FlockClaims := do
  let zc ← verifyFlockZerocheck logN
  verifyFlockLincheck zc instances

/-!
## Ring switching (`crates/verifier/src/ring_switch.rs`)

Each claim's 64 slices `s[i] = z(i, point)` become one dense claim `Σ_u W(u) q(u) = target` on its
region, `q_keccak`'s, then `q_flock`'s, with one map for every claim, drawn once they are all fixed. The map is `Φ(v) = Σ_p f_p Ψ(v)^(2^(8p))`
of the inner stage `Ψ(v) = Σ_b g_b v^(2^b)`, sixteen challenges, `f` then `g` (Annex A).
-/

/-- `RING_MAP_WIDTH`: `Φ`'s challenges come in two rows of this many, `f_p` then `g_b`
(`ring_switch.rs`). -/
def ringMapWidth : ℕ := 8

/-- `frobenius_8(value, p)`: `value^(2^(8p))`, by `8p` squarings (`ring_switch.rs`). -/
def frobenius8 (value : E) (p : ℕ) : E := value ^ 2 ^ (ringMapWidth * p)

/-- `ring_psi(value, g)`: the inner stage `Ψ(v) = Σ_b g_b v^(2^b)` (`ring_switch.rs`). -/
def ringPsi (value : E) (g : List E) : E :=
  (g.foldl (fun (acc : E × E) gB ↦ (acc.1 + gB * acc.2, acc.2 * acc.2)) (0, value)).1

/-- `ring_target(s, f, g)`: `T = Σ_i x^i Φ(s_i) = Σ_p f_p (Σ_i z_p^i Ψ(s_i))^(2^(8p))`, with
`z_p = x^(2^(64 - 8p))`, `p` from `7` down to `0`, `z` squared eight times a step from `x`
(`ring_switch.rs`). -/
def ringTarget (s f g : List E) : E :=
  let images := s.map (ringPsi · g)
  ((List.range ringMapWidth).reverse.foldl (fun (acc : E × E) p ↦
    let z := frobenius8 acc.2 1
    (acc.1 + f.getD p 0 * frobenius8 (polyEval images z) p, z)) (0, gen)).1

/-- `ring_coefficients(f, g)`: the same map as a Frobenius sum, `Φ(v) = Σ_{k < 64} c_k v^(2^k)`,
`c_(8p+b) = f_p · g_b^(2^(8p))` (`ring_switch.rs`). -/
def ringCoefficients (f g : List E) : List E :=
  (f.foldl (fun (acc : List E × List E) fP ↦
    (acc.1 ++ acc.2.map (fP * ·), acc.2.map (frobenius8 · 1))) ([], g)).1

/-- `ring_weight(r, r_prime, coefficients)`: `W(u) = Φ(eq(r, u))` at the opening's point,
`Σ_k c_k Π_n (1 + r_n^(2^k) + r'_n)` (`ring_switch.rs`). -/
def ringWeight (r rPrime coefficients : List E) : E :=
  (coefficients.foldl (fun (acc : E × List E) c ↦
    let product := (List.zip acc.2 rPrime).foldl
      (fun product (value, challenge) ↦ product * (1 + value + challenge)) c
    (acc.1 + product, acc.2.map fun value ↦ value * value)) (0, r)).1

/-- `ring_switch(claims, transcript)` (`ring_switch.rs`): one grind for the map's sixteen
challenges and the stacked opening's batching challenge drawn next, the map, and for each claim
`(point, s)` its target `T` and the weight `W(u) = Φ(eq(point, u))` as a function of the opening
point. -/
def ringSwitch (claims : List (List E × List E)) : VerifierProgram (List (E × (List E → E))) := do
  VerifierProgram.grindProofOfWork Whir.batchGrindingBits
  let challenges ← VerifierProgram.sampleChallenges (2 * ringMapWidth)
  let f := challenges.take ringMapWidth
  let g := challenges.drop ringMapWidth
  let coefficients := ringCoefficients f g
  return claims.map fun (point, s) ↦
    (ringTarget s f g, fun rPrime ↦ ringWeight point rPrime coefficients)

open LeanVM.Semantics LeanVM.Protocol.KeccakHash

/-!
## The leanVM verifier (`lib.rs`; `layout.rs`; `transcript.rs`)

`leanVmVerifierProgram bytecode publicInput` is `verify_execution` in the verifier language, one
`VerifierProgram` function per numbered step of the Rust's `walk` (the steps of `verifyExecution`).
The program returns `true` where the Rust returns `Ok`; `Transcript::finish`, the check that the
proof is consumed, is `runProof`'s.

**The seed.** The sponge starts at Keccak-f of `IV ‖ public_input ‖ 0^17`, `IV` the Keccak-256 hash
of `TAG ‖ bytecode`, the tag `"leanvm-e1"` (this research build's, the economic proving engine's own: the `BLAKE3` table in two pieces, and Flock; beta's vault engine is `"leanvm-b3"`) naming the proof
system's version and the bytecode as its
little-endian words. The seed's input has the capacity lanes zero, Keccak-256's initial state, and
nothing separates its domain from a Keccak-256 block: in the random-permutation model the
transcript's duplex calls and Keccak-256's sponge calls query the one permutation from states of the
same kind. This is harmless for the end statements, which are proved for exactly this experiment.
-/

/-- The announced sizes, read and checked, and the layout they give
(`lib.rs`): the layout and the WHIR rate exponent. -/
def readAnnouncedSizes (bytecode : List K) : VerifierProgram (Layout × ℕ) := do
  let announced ← VerifierProgram.readScalars (2 + tables.length)
  VerifierProgram.require (announced.all fun value ↦ value.limb 1 = 0)
  let logMemory := kToNat ((announced.headD 0).limb 0)
  let tableRows := ((announced.drop 1).take tables.length).map fun value ↦ kToNat (value.limb 0)
  let logInverseRate := kToNat ((announced.getLastD 0).limb 0)
  VerifierProgram.require (1 ≤ logInverseRate ∧ logInverseRate ≤ 4)
  let layout ← liftOption (buildLayout bytecode logMemory tableRows)
  VerifierProgram.require (Whir.minLogStack ≤ layout.stackLog ∧ layout.stackLog ≤ Whir.maxLogStack)
  return (layout, logInverseRate)

/-- Step 4, the table sumcheck at the bus point (`lib.rs`): a grind for the batch's degree
in `xi`, its `n_constraints + N_TREES` powers less one, then `xi`; each table's point and
evaluations. -/
def tablePhase (layout : Layout) (bus : BusResult) : VerifierProgram (List (List E × List E)) := do
  let nConstraints := (tables.map Table.nConstraints).sum
  let nPowers := nConstraints + nTrees
  VerifierProgram.grindProofOfWork (grindingBits (nPowers - 1))
  let xi ← VerifierProgram.sampleChallenge
  let xiPowers := powers xi nPowers
  let constraintPowers := xiPowers.take nConstraints
  let formPowers := xiPowers.drop nConstraints
  let target := dot formPowers bus.totals
  tableSumcheck layout.tableLogHeights bus.forms constraintPowers formPowers bus.point target

/-- The tables' column claims (`lib.rs`): each table's evaluations at its point,
on the table's global columns. -/
def tableColumnClaims (evaluations : List (List E × List E)) : List ColumnClaim :=
  (globalColumnBases.zip evaluations).flatMap fun (base, point, values) ↦
    values.zipIdx.map fun (value, column) ↦ ⟨base + column, point, value⟩

/-- Step 5, binding the public input (`lib.rs`): a challenge, with no grind (a line has
error `1/|E|`), and claims on the two memory columns at `(challenge, 0, …, 0)`, each limb's claim
the line through that limb of the public input's two halves, evaluated at the challenge by the
verifier itself. The prover sends nothing. -/
def publicInputPhase (layout : Layout) (publicInput : Digest) : VerifierProgram
    (List ColumnClaim) := do
  let publicChallenge ← VerifierProgram.sampleChallenge
  let halves := digestHalves publicInput
  let publicLimbs := ([0, 1] : List (Fin 2)).map fun limb ↦
    multilinearEval [ofK (halves.1.limb limb), ofK (halves.2.limb limb)] [publicChallenge]
  let publicPoint := publicChallenge :: List.replicate (layout.logMemory - 1) 0
  return List.zipWith (fun column value ↦ ⟨column, publicPoint, value⟩)
    [memory0, memory1] publicLimbs

/-- Step 6, `KECCAK`'s validity (`lib.rs`): the `KECCAK` table's point and its
output lanes' evaluations, `values[KECCAK_OUT..KECCAK_OUT + STATE_LANES]`, are the Keccak
reduction's claim on the permutation's output. The reduction's column claims, and the point and
slices of `q_keccak` it leaves for ring switching. -/
def keccakPhase (layout : Layout) (evaluations : List (List E × List E)) : VerifierProgram
    (List ColumnClaim × List E × List E) :=
  let (point, values) := evaluations.getD opKeccak ([], [])
  verifyKeccak (layout.tableLogHeights.getD opKeccak 0) point
    ((List.range 25).map fun lane ↦ values.getD (keccakOut + lane) 0)

/-- Step 6b, `BLAKE3`'s validity (`lib.rs`, research build): Flock's zerocheck then lincheck over
every instance of `q_flock`, `2^14` variables an instance and the `BLAKE3` table's height for the
instances, the first `table_rows[OP_BLAKE3]` of them compressions and the rest padding. Its `64`
slices sit at the lincheck's point over `q_flock`'s words in instance-major order (word bits low);
`q_flock` is committed slot-major, so the point's two halves trade places. The point and slices it
leaves for ring switching. -/
def flockPhase (layout : Layout) : VerifierProgram (List E × List E) := do
  let flock ← verifyFlock (blake3R1csLogSize + layout.tableLogHeights.getD opBlake3 0)
    (layout.tableRows.getD opBlake3 0)
  return (flock.point.drop qflockSlotBits ++ flock.point.take qflockSlotBits, flock.s)

/-- Step 7's ring-switching claim on the stack for the region `region`, of `slotBits` slot
coordinates: supported on that region, its weight carries each piece's placement's selector
(`lib.rs`). A region in pieces is its instances from the piece's base on, every slot of them:
within a piece the slot's coordinates follow the instance's low ones, and the instance's high ones
are the base's bits. So the claim is the sum over the region's pieces of the piece's selector times
the ring-switched weight at the point of the stack point's low instance coordinates, the bits of
the piece's base from there up to the region's instance coordinates (the first piece's, and one
more for a second piece), then the slot coordinates. -/
def ringSwitchClaim (layout : Layout) (region slotBits : ℕ) (target : E) (weight : List E → E) :
    StackClaim :=
  let pieces := layout.pieces.getD region []
  let instanceBits :=
    (pieces.headD default).placement.variableCount - slotBits + pieces.length - 1
  (fun x ↦ sumE (pieces.map fun piece ↦
      let low := piece.placement.variableCount - slotBits
      let above := selectorPoint (piece.base >>> low) (instanceBits - low)
      piece.placement.eqAbove x * weight (x.take low ++ above ++ (x.drop low).take slotBits)),
    target)

/-- `verify_execution(bytecode, public_input, proof)` without its `finish` (`walk`,
`lib.rs`), the fixed polynomial's claimed value checked by `bytecodeValue`. The stacked
opening's claims are the ring-switched ones, `q_keccak`'s then `q_flock`'s, every column claim with
a piece, then the stack commitment's out-of-domain claim. -/
def verifyExecution (bytecodeValue : List K → List E → E → VerifierProgram Unit)
    (bytecode : List K) (publicInput : Digest) : VerifierProgram Unit := do
  -- 1] memory log-size, table row counts, and the WHIR rate
  let (layout, logInverseRate) ← readAnnouncedSizes bytecode
  -- 2] the stack's commitment, and its out-of-domain sample
  commitStack layout.stackLog logInverseRate
  let ood ← readOod layout.stackLog
  -- 3] the bus
  let bus ← verifyBusBalance bytecodeValue layout
  -- 4] the table sumcheck, and the tables' column claims
  let evaluations ← tablePhase layout bus
  let claims := bus.claims ++ tableColumnClaims evaluations
  -- 5] the public input
  let publicClaims ← publicInputPhase layout publicInput
  let claims := claims ++ publicClaims
  -- 6] KECCAK validity, by GKR over the rounds
  let (outputs, keccakPoint, keccakSlices) ← keccakPhase layout evaluations
  let claims := claims ++ outputs
  -- 6b] BLAKE3 validity, by Flock: the zerocheck then the lincheck over every instance of q_flock
  let (flockPoint, flockSlices) ← flockPhase layout
  -- 7] ring switching, one map for both regions, then one opening of the stack for every claim
  -- with a piece
  let rings ← ringSwitch [(keccakPoint, keccakSlices), (flockPoint, flockSlices)]
  verifyStackedOpening layout.stackLog logInverseRate
    (List.zipWith (fun (region, slotBits) (target, weight) ↦
          ringSwitchClaim layout region slotBits target weight)
        [(qkeccak, qkeccakSlotBits), (qflock, qflockSlotBits)] rings ++
      claims.filterMap (·.onStack layout) ++ [ood])

/-! ### The fixed polynomial's value -/

/-- The deployed verifier evaluates the fixed polynomial at the point and checks the claimed value
(`BytecodeValue`, `bus.rs`; `Bytecode::evaluate`, `crates/verifier/src/bytecode.rs`,
the same value by a sparse sum). -/
def computedBytecodeValue (words : List K) (point : List E) (value : E) : VerifierProgram Unit :=
  VerifierProgram.require (multilinearEval (words.map ofK) point = value)

/-- What a proof claims of the fixed polynomial, for a verifier that does not evaluate it: the
bytecode's value at its point, the walk's `bytecode_point` (`Summary`, `lib.rs`). -/
structure BytecodeClaim where
  bytecodePoint : List E
  bytecodeValue : E

/-- The claim `claim` in place of the evaluation: the point the proof's bytecode sumcheck leaves
and the value it claims there must be the claim's, so the run fails unless the proof defers exactly
`claim`. -/
def claimedBytecodeValue (claim : BytecodeClaim) (_ : List K) (point : List E) (value : E) :
    VerifierProgram Unit :=
  VerifierProgram.require (point = claim.bytecodePoint ∧ value = claim.bytecodeValue)

/-- The claim's value is the bytecode's multilinear extension at its point (the value only;
`DeferredBytecodeClaim.HoldsWithShape`, `LeanVmGuest.lean`, adds the shape and the
power-of-two length). -/
def BytecodeClaim.Holds (bytecode : List K) (claim : BytecodeClaim) : Prop :=
  multilinearEval (bytecode.map ofK) claim.bytecodePoint = claim.bytecodeValue

/-! ### The programs -/

/-- **The leanVM verifier program**: `verify_execution` in the verifier language, accepting
where the Rust returns `Ok`. -/
def leanVmVerifierProgram (bytecode : List K) (publicInput : Digest) : VerifierProgram Bool := do
  verifyExecution computedBytecodeValue bytecode publicInput
  return true

/-- The verifier program with the fixed polynomial's claimed point and value held to `claim`. -/
def deferringVerifierProgram (claim : BytecodeClaim) (bytecode : List K) (publicInput : Digest) :
    VerifierProgram Bool := do
  verifyExecution (claimedBytecodeValue claim) bytecode publicInput
  return true

/-! ### The seed and the compiled verifier -/

/-- `TAG`, the proof system's version (`layout.rs`), as
bytes. -/
def versionTag : Bytes := "leanvm-e1".toUTF8.toList

section Hash

variable {m : Type → Type} [Monad m] (π : KeccakState → m KeccakState)

/-- The IV over the permutation `π`: Keccak-256 over `π` of the tag, then the bytecode as its
little-endian words (`Bytecode::new`, `bytecode.rs`). -/
def fiatShamirIvWith (bytecode : List K) : m Digest :=
  keccak256With π (versionTag ++ bytecode.flatMap K.toBytes)

/-- The sponge's initial state over the permutation `π`: `π` of the IV's and the public input's
words, the other lanes zero (`Sponge::new`, `transcript.rs`). -/
def spongeSeedWith (bytecode : List K) (publicInput : Digest) : m KeccakState := do
  let fiatShamirIv ← fiatShamirIvWith π bytecode
  π (seedInput fiatShamirIv publicInput)

/-- The compiled verifier over the permutation `π`: the program run on the proof from the seed. -/
def verifyWith (bytecode : List K) (publicInput : Digest) (proof : Proof) : m Bool := do
  let seed ← spongeSeedWith π bytecode publicInput
  runProof π (leanVmVerifierProgram bytecode publicInput) seed proof

/-- **The deferring verifier** over the permutation `π`, as an aggregate runs it on a child's proof
(`verify_sub`): the IV is given rather than hashed from the bytecode, and the fixed polynomial's
point and value are held to `claim` instead of evaluated. Only the bytecode's length is read. -/
def verifyDeferredWith (bytecode : List K) (iv publicInput : Digest) (claim : BytecodeClaim)
    (proof : Proof) : m Bool := do
  let seed ← π (seedInput iv publicInput)
  runProof π (deferringVerifierProgram claim bytecode publicInput) seed proof

end Hash

/-- The deployed IV, over Keccak-f[1600]. -/
def fiatShamirIv (bytecode : List K) : Digest :=
  Id.run (fiatShamirIvWith (m := Id) keccakF1600 bytecode)

/-- The deployed deferring verifier, over Keccak-f[1600]. -/
def verifyDeferred (bytecode : List K) (iv publicInput : Digest) (claim : BytecodeClaim)
    (proof : Proof) : Bool :=
  Id.run (verifyDeferredWith (m := Id) keccakF1600 bytecode iv publicInput claim proof)

/-- Research build: the deferring verifier's steps up to Flock's (`verifyExecution`'s steps 1 to
6b, the same calls in the same order), returning the claims Flock's reduction leaves
(`FlockClaims`, `verify_flock`). What a node reads of a child's verification for the child's
fresh Flock claim (`FreshFlockClaim::of(&summary.flock)`, `crates/aggregation/src/node.rs`; the
guest program's `verify_sub`, whose `defer_out` carries them, `lean_ethereum.py`). -/
def deferredFlockProgram (claim : BytecodeClaim) (bytecode : List K) (publicInput : Digest) :
    VerifierProgram FlockClaims := do
  let (layout, logInverseRate) ← readAnnouncedSizes bytecode
  commitStack layout.stackLog logInverseRate
  let _ ← readOod layout.stackLog
  let bus ← verifyBusBalance (claimedBytecodeValue claim) layout
  let evaluations ← tablePhase layout bus
  let _ ← publicInputPhase layout publicInput
  let _ ← keccakPhase layout evaluations
  verifyFlock (blake3R1csLogSize + layout.tableLogHeights.getD opBlake3 0)
    (layout.tableRows.getD opBlake3 0)

/-- Research build: the claims Flock's reduction leaves in the deployed deferring verifier's run on
`proof` (`deferredFlockProgram` on the proof's first part, from `verifyDeferred`'s seed); `none`
where that part rejects, as the whole run then does. -/
def deferredFlockClaims (bytecode : List K) (iv publicInput : Digest) (claim : BytecodeClaim)
    (proof : Proof) : Option FlockClaims :=
  (Id.run (Compile.run (m := Id) keccakF1600 (deferredFlockProgram claim bytecode publicInput)
    ⟨⟨keccakF1600 (seedInput iv publicInput), [], none⟩, proof.stream, proof.openings, []⟩)).map
    (·.1)

end LeanVM.Protocol.Verifier

/-! ## The sizes a proof announces

The verifier's first step reads the announced sizes and nothing else (`readAnnouncedSizes`): its
reads only absorb, so no hash or permutation is consulted for a value, and running it with every
permutation answered by `default` gives the layout the proof announces. The extractor's budget
(`Statement/CostMachine.lean`) grows with the stack size it announces. -/

namespace LeanVM.Protocol.Compile

open LeanVM.Parameters

/-- A run with every permutation answered by `default`, for the steps that only read scalars: what
they read does not depend on the sponge. -/
def runPure {α : Type} (program : VerifierProgram α) (s : VerifierProgramState) : Option
    (α × VerifierProgramState) :=
  Id.run (run (m := Id) (fun _ ↦ default) program s)

end LeanVM.Protocol.Compile

namespace LeanVM.Protocol.Verifier

open LeanVM.Parameters LeanVM.Protocol.Compile

/-- The announced layout and rate exponent of a stream, read by the program's own
`readAnnouncedSizes` (reads only absorb: no hash or permutation is consulted for a value). -/
def announcedLayoutAndRate (bytecode : List K) (stream : List E) : Option (Layout × ℕ) :=
  (runPure (readAnnouncedSizes bytecode) ⟨⟨default, [], none⟩, stream, [], []⟩).map (·.1)

end LeanVM.Protocol.Verifier

end
