/-
  LeanVM.Guest.Batch.MatrixRpm

  The matrix batch in the random-permutation model, and `BatchingMatrixSound`.
-/

module

public import LeanVM.Guest.Batch.Rpm
public import LeanVM.Guest.Batch.MatrixRom

@[expose] public section

/-!
# The matrix batch in the random-permutation model

As `LeanVM.Guest.Batch.Rpm` for the bytecode's claims, for the matrix claims: Keccak-256 and
Keccak-f[1600] built from one random permutation `π`, queried forward and inverse
(`Rpm.detRun_le_rom`, after `Rpm.rpmRun_le_det` for an adversary with coins), with `mat_rom`.
`mat_rpm`: the probability that `matrixCheckedBatchingProgram M bytecode` accepts a proof that
begins with fewer than `M` children of the bytecode's shapes one of whose matrix claims is false
(`SomeChildMatrixClaimFalse`) is at most `mat_rom`'s bound plus `rpmError (QA + QV · 2^32)`.
`mat_bound_le`: for `QA ≤ 2^128` and `QV ≤ 2^96`, at most
`(QA + QV + 1) · max(3M - 4, 16) · 2^-131 + 5 (QA + QV)² · 2^-256`, the per-query
`max(3M - 4, 16) · 2^-131` being `matε M` (`MatrixRomSpec.lean`). `batching_matrix_sound_holds` is it
as `BatchingMatrixSound` (`Statement/LeanVmGuestCompleteness.lean`) states it.
-/

namespace LeanVM.Guest.Batch

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.KeccakHash
open LeanVM.Protocol.Compile LeanVM.Protocol.Compile.Rom LeanVM.Protocol.Verifier
open LeanVM.Protocol.EndToEnd.Sound LeanVM.Node LeanVM.Rpm OracleComp OracleSpec
open scoped ENNReal

/-! ## The program commits nothing and follows the duplex discipline -/

theorem movesOK_matAny (M : ℕ) (bytecode : List K) :
    BMoves (matrixCheckedBatchingProgram M bytecode) := by
  unfold matrixCheckedBatchingProgram batchingProgram
  exact Moves.seq' (movesOK_readCount M) fun n _ ↦
    Moves.seq' (movesOK_readChildren _ n) fun cs _ ↦ movesOK_batchRestOf _ bytecode cs

/-- **The matrix-checked batching program follows the duplex discipline.** -/
theorem duplexVm_mat (M : ℕ) (bytecode : List K) (z : Unit × Proof) :
    DuplexVm (verifierFam batchSeeds (matrixCheckedBatchingProgram M bytecode) z) [] := by
  rw [duplexVm_iff_duplexP, verifierFam_mat]
  change DuplexP (do
    let seed ← batchSeedOf.run callKeccak256 callKeccakF1600
    runProofWithHash callKeccak256 callKeccakF1600 (matrixCheckedBatchingProgram M bytecode)
      seed z.2) [] _
  exact (duplexP_batchSeed []).bind fun seed h' hs ↦ duplexP_runProof _ hs _

theorem allQ_mat (M : ℕ) (bytecode : List K) (z : Unit × Proof) :
    AllQueriesSatisfy (verifierFam batchSeeds (matrixCheckedBatchingProgram M bytecode) z) Short := by
  rw [verifierFam_mat]
  exact allQueriesSatisfy_bind allQ_batchSeed fun seed ↦
    allQ_runProof _ seed z.2 (WidthsLE.of_moves (movesOK_matAny M bytecode))

/-- **The matrix-checked batching program makes at most `QV · 2^32` permutation calls**, `QV` its
query bound. -/
theorem isWeightBound_mat (M : ℕ) (bytecode : List K) (z : Unit × Proof) :
    Common.QueryCostAtMost (verifierFam batchSeeds (matrixCheckedBatchingProgram M bytecode) z)
      hashBlocks (batchingQueryBound bytecode M * 2 ^ 32) :=
  isWeightBound_of_isTotalQueryBound hashBlocks (2 ^ 32) (isTotalQueryBound_matFam M bytecode z)
    ((allQ_mat M bytecode z).mono fun _ h ↦ (hashBlocks_le_of_short h).trans (by norm_num))

/-! ## The matrix batch in the random-permutation model -/

variable {M : ℕ} {bytecode : List K}

/-- **The matrix batch in the random-permutation model.** An adversary of `QA` queries to `π` and
`π⁻¹` outputs a proof; the probability that the matrix-checked batching program accepts it while
it begins with fewer than `M` children of the bytecode's shapes one of whose matrix claims is
false is at most `mat_rom`'s bound plus `rpmError (QA + QV · 2^32)`. -/
theorem mat_rpm (hM : M ≤ 2 ^ 64 - 1)
    (A : OracleComp (Common.permutationOracleSpec KeccakState) (Unit × Proof)) (QA : ℕ)
    (hA : A.IsTotalQueryBound QA) :
    Pr{let z ← detRun A (verifierFam batchSeeds (matrixCheckedBatchingProgram M bytecode))}[
      z.2 = true ∧ SomeChildMatrixClaimFalse bytecode M z.1.2] ≤
      ((QA + batchingQueryBound bytecode M : ℕ) : ℝ≥0∞) *
          (matε M + failBound batchSeeds (QA + batchingQueryBound bytecode M)) +
        rpmError (QA + batchingQueryBound bytecode M * 2 ^ 32) := by
  obtain ⟨A', hA', hle⟩ := detRun_le_rom A
    (verifierFam batchSeeds (matrixCheckedBatchingProgram M bytecode))
    (duplexVm_mat M bytecode) hA (isWeightBound_mat M bytecode)
    (fun z ↦ z.2 = true ∧ SomeChildMatrixClaimFalse bytecode M z.1.2)
  refine hle.trans (add_le_add (le_of_eq_of_le ?_ (mat_rom hM A' QA hA')) le_rfl)
  rw [romStep_eq, prEvent_map]

/-- **The matrix batch's bound up to `2^128` queries of the adversary**: for `QA ≤ 2^128` and a
program bound `QV ≤ 2^96`, `mat_rpm`'s bound is at most
`(QA + QV + 1) · max(3M - 4, 16) · 2^-131 + 5 (QA + QV)² · 2^-256`. -/
theorem mat_bound_le {QA QV M : ℕ} (hQA : QA ≤ 2 ^ 128) (hQV : QV ≤ 2 ^ 96) :
    ((QA + QV : ℕ) : ℝ≥0∞) * (matε M + failBound batchSeeds (QA + QV)) +
        rpmError (QA + QV * 2 ^ 32) ≤
      (((QA + QV : ℕ) : ℝ≥0∞) + 1) * (max (3 * M - 4) 16 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 131 +
        5 * ((QA + QV : ℕ) : ℝ≥0∞) ^ 2 * (2 : ℝ≥0∞)⁻¹ ^ 256 := by
  have hq : QA + QV * 2 ^ 32 ≤ 2 ^ 129 :=
    calc QA + QV * 2 ^ 32 ≤ 2 ^ 128 + 2 ^ 96 * 2 ^ 32 :=
          Nat.add_le_add hQA (Nat.mul_le_mul_right _ hQV)
      _ = 2 ^ 129 := by norm_num
  have hm : (1 : ℝ≥0∞) ≤ (max (3 * M - 4) 16 : ℕ) := by
    exact_mod_cast (show 1 ≤ max (3 * M - 4) 16 by omega)
  have hr : rpmError (QA + QV * 2 ^ 32) ≤ (max (3 * M - 4) 16 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 131 :=
    calc rpmError (QA + QV * 2 ^ 32) ≤ ((QA + QV * 2 ^ 32 : ℕ) : ℝ≥0∞) * (2 : ℝ≥0∞)⁻¹ ^ 379 :=
          Common.sq_div_le_mul_inv_pow (k := 129) 379 hq
      _ ≤ (2 : ℝ≥0∞) ^ 129 * (2 : ℝ≥0∞)⁻¹ ^ 379 := by
          gcongr
          exact_mod_cast hq
      _ = (2 : ℝ≥0∞)⁻¹ ^ 250 := Common.two_pow_mul_inv_pow 129 250
      _ ≤ (2 : ℝ≥0∞)⁻¹ ^ 131 := Common.inv_two_pow_le_of_le (by norm_num)
      _ ≤ (max (3 * M - 4) 16 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 131 := le_mul_of_one_le_left zero_le hm
  have hf : ((QA + QV : ℕ) : ℝ≥0∞) * failBound batchSeeds (QA + QV) =
      5 * ((QA + QV : ℕ) : ℝ≥0∞) ^ 2 * (2 : ℝ≥0∞)⁻¹ ^ 256 := by
    rw [failBound_batchSeeds, Nat.cast_mul, Nat.cast_ofNat, div_eq_mul_inv, ENNReal.inv_pow]
    ring
  rw [matε, mul_add, hf]
  calc ((QA + QV : ℕ) : ℝ≥0∞) * ((max (3 * M - 4) 16 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 131) +
        5 * ((QA + QV : ℕ) : ℝ≥0∞) ^ 2 * (2 : ℝ≥0∞)⁻¹ ^ 256 + rpmError (QA + QV * 2 ^ 32)
      ≤ ((QA + QV : ℕ) : ℝ≥0∞) * ((max (3 * M - 4) 16 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 131) +
        5 * ((QA + QV : ℕ) : ℝ≥0∞) ^ 2 * (2 : ℝ≥0∞)⁻¹ ^ 256 +
          (max (3 * M - 4) 16 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 131 :=
        add_le_add le_rfl hr
    _ = (((QA + QV : ℕ) : ℝ≥0∞) + 1) * (max (3 * M - 4) 16 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 131 +
        5 * ((QA + QV : ℕ) : ℝ≥0∞) ^ 2 * (2 : ℝ≥0∞)⁻¹ ^ 256 := by ring

/-! ## The end statement -/

/-- The matrix-checked batching's statement family run on a proof is the batching's verifier
with the oracle calls. -/
theorem verifierFam_eq_matRun (M : ℕ) (bytecode : List K) :
    verifierFam batchSeeds (matrixCheckedBatchingProgram M bytecode) =
      fun z ↦ runBatchingWithHash callKeccak256 callKeccakF1600
        (matrixCheckedBatchingProgram M bytecode) z.2 := by
  funext z
  rw [verifierFam_mat]
  simp only [verifierComp, Rom.verify, Seed.run, batchSeedOf, Seed.hsRun, runBatchingWithHash,
    bind_assoc, pure_bind, List.nil_append, List.getD_cons_zero]

open LeanVM.Rpm OracleComp OracleSpec in
/-- `BatchingMatrixSound` (`Statement/LeanVmGuestCompleteness.lean`) with the two calls,
Keccak-256 the sponge over `π` and Keccak-f[1600] `π`, as `BatchingSoundWithHash` is
`BatchingSound`'s. -/
def BatchingMatrixSoundWithHash : Prop :=
  ∀ (M : ℕ) (bytecode : List K), bytecode.length = 2 ^ Nat.log2 bytecode.length →
    M ≤ 2 ^ 64 - 1 → ∀ (A : OracleComp Common.RandomPermutationOracles (Unit × Proof)) (QA : ℕ),
    Common.QueryCostAtMost A Common.permutationCallCost QA → QA ≤ 2 ^ 128 →
    batchingQueryBound bytecode M ≤ 2 ^ 96 →
    Pr{let z ← runAdversaryThen A fun z ↦
         runBatchingWithHash callKeccak256 callKeccakF1600
           (matrixCheckedBatchingProgram M bytecode) z.2}[
      z.1.2 = true ∧ SomeChildMatrixClaimFalse bytecode M z.1.1.2] ≤
      (((QA + batchingQueryBound bytecode M : ℕ) : ℝ≥0∞) + 1) * (max (3 * M - 4) 16 : ℕ) *
          (2 : ℝ≥0∞)⁻¹ ^ 131 +
        5 * ((QA + batchingQueryBound bytecode M : ℕ) : ℝ≥0∞) ^ 2 * (2 : ℝ≥0∞)⁻¹ ^ 256

/-- **`BatchingMatrixSound` with the two calls**: the adversary's coins do not help
(`rpmRun_le_det`), then `mat_rpm` and `mat_bound_le`. -/
theorem batchingMatrixSoundWithHash_holds : BatchingMatrixSoundWithHash := by
  intro M bytecode _ hM B QA hB hQA hQV
  rw [← verifierFam_eq_matRun]
  obtain ⟨A, hA, hle⟩ := rpmRun_le_det hB
    (verifierFam batchSeeds (matrixCheckedBatchingProgram M bytecode))
    (fun z ↦ z.2 = true ∧ SomeChildMatrixClaimFalse bytecode M z.1.2)
  exact hle.trans ((mat_rpm hM A QA hA).trans (mat_bound_le hQA hQV))

/-- **`BatchingMatrixSound`** (`Statement/LeanVmGuestCompleteness.lean`): the game over `π` is the
experiment with the two calls (`batchingGame_eq_withHash`). -/
theorem batching_matrix_sound_holds : BatchingMatrixSound := by
  intro M bytecode hb hM A QA hA hQA hQV
  rw [batchingGame_eq_withHash, prEvent_map]
  exact batchingMatrixSoundWithHash_holds M bytecode hb hM A QA hA hQA hQV

end LeanVM.Guest.Batch

end
