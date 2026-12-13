/-
  LeanVM.Guest.Batch.MatrixRomSpec

  The doom specification of the batching after its children, its deferred matrix claim checked:
  children with a false matrix claim leave the prover doomed, and each challenge escapes with
  probability at most `max(3M - 4, 16) · 2^-131`, for fewer than `M` children, `λ_m` after its
  proof of work.
-/

module

public import LeanVM.Guest.Batch.RomSpec
public import LeanVM.Guest.Batch.MatrixPoly

/-!
# The matrix batch's doom specification

For children `cs` of the bytecode's shapes with some nonzero matrix gap (`SomeMatGap`),
`matRestSpec` is a specification of `batchingAfterChildren (·.matrix.Holds) bytecode cs` from the
empty history, with doom at the start, rejection at the end, and every challenge escaping doom
with probability at most `matε M = max(3M - 4, 16) · 2^-131`, discounted by the proof of work
before it:

* **the bytecode's half** (its proof of work, `λ` and its sumcheck): a fixed doom, the gap
  (`constSpec`);
* **the challenge `λ_m`**: the batched claim less the claims' true combination is the gaps' power
  batch at `λ_m`, nonzero of degree below `3n` (`lamM_bad_card`): `λ_m` escapes at no more than
  `3n - 1 ≤ 3M - 4` of its values, `(3M - 4)/|E|`, and its proof of work of
  `matrixLambdaGrindBits = 3` bits brings that to `(3M - 4) · 2^-131`;
* **a round** of the matrix sumcheck, `2 · blake3R1csLogSize` of them: the claim is not the cube
  sum of `matrixPoly` after the earlier challenges (`cubeSum_matrixPoly`, a polynomial quadratic in
  each coordinate, `matrixPoly_quadraticIn`), and its challenge breaks that at a root of a nonzero
  quadratic: at most `2/|E| = 16 · 2^-131`;
* **the final values and the check**: the final claim, not `matrixPoly` at the challenges,
  contradicts the terminal check and the deferred matrix claim's truth (`matrixPoly_eq_values`),
  so the program rejects.
-/

namespace LeanVM.Guest.Batch

open LeanVM.Parameters LeanVM.Protocol LeanVM.Protocol.Compile LeanVM.Protocol.Verifier
open LeanVM.Node
open scoped ENNReal

@[expose] public section

attribute [local instance 1100] LeanVM.Parameters.instFintypeK

/-- The matrix batch's escape bound per challenge, for fewer than `M` children:
`max(3M - 4, 16) · 2^-131` (a round's `2/|E| = 16 · 2^-131`; `λ_m`'s `(3M - 4)/|E|`, discounted by
its proof of work of `3` bits). -/
noncomputable def matε (M : ℕ) : ℝ≥0∞ := (max (3 * M - 4) 16 : ℕ) * (2 : ℝ≥0∞)⁻¹ ^ 131

/-- A round's bound, `2/|E| = 16 · 2^-131`, is within `matε M`. -/
theorem invE_two_le_matε (M : ℕ) : invE * 2 ≤ matε M := by
  have h8 : (2 : ℝ≥0∞) ^ 3 * (2 : ℝ≥0∞)⁻¹ ^ 3 = 1 := by
    rw [← mul_pow, ENNReal.mul_inv_cancel two_ne_zero ENNReal.ofNat_ne_top, one_pow]
  calc invE * 2 = (2 : ℝ≥0∞)⁻¹ ^ 128 * 2 * ((2 : ℝ≥0∞) ^ 3 * (2 : ℝ≥0∞)⁻¹ ^ 3) := by
        rw [invE_eq, h8, mul_one]
    _ = ((16 : ℕ) : ℝ≥0∞) * (2 : ℝ≥0∞)⁻¹ ^ 131 := by push_cast; ring
    _ ≤ matε M := by
        unfold matε
        gcongr
        exact le_max_right _ _

/-- **`λ_m`'s bound through its proof of work**: `(3M - 4)/|E|` discounted by `2⁻¹ ^ 3` is within
`matε M`. -/
theorem grind_lamM_le_matε (M : ℕ) :
    (2 : ℝ≥0∞)⁻¹ ^ matrixLambdaGrindBits * (invE * (3 * M - 4 : ℕ)) ≤ matε M := by
  calc (2 : ℝ≥0∞)⁻¹ ^ matrixLambdaGrindBits * (invE * (3 * M - 4 : ℕ))
      = ((3 * M - 4 : ℕ) : ℝ≥0∞) * (2 : ℝ≥0∞)⁻¹ ^ 131 := by
        rw [invE_eq, show matrixLambdaGrindBits = 3 by decide]
        ring
    _ ≤ matε M := by
        unfold matε
        gcongr
        exact le_max_left _ _

/-- **The rounds** of a sumcheck, at any escape bound `ε` within which a round's `2/|E|` falls:
`roundsSpec` with its bound a parameter. -/
noncomputable def roundsSpecOf (ε : ℝ≥0∞) (hε : invE * 2 ≤ ε) {n : ℕ} {f : List E → E}
    (hf : QuadraticIn n f) :
    (k : ℕ) → (claim : E) → (pre : List E) → pre.length + k = n →
    Spec (sumcheckRoundsProgram claim k) (fun _ ↦ claim ≠ cubeSum n f pre)
      (fun r _ ↦ r.2 ≠ f (pre ++ r.1)) ε 0 0
  | 0, claim, pre, hk => (Spec.ret (Post := fun r _ ↦ r.2 ≠ f (pre ++ r.1)) ([], claim)).mono
      (fun _ h ↦ by simpa [cubeSum_full (f := f) (by simpa using hk)] using h) (fun _ _ h ↦ h)
      le_rfl le_rfl le_rfl
  | k + 1, claim, pre, hk => by
    rw [sumcheckRoundsProgram_succ]
    exact (Spec.readE (Pre := fun _ ↦ claim ≠ cubeSum n f pre)
        (Post := fun _ _ ↦ claim ≠ cubeSum n f pre) (T := 0) (fun _ _ h ↦ h)
        (zero_le)).bind' fun g1 ↦
      (Spec.readE (Pre := fun _ ↦ claim ≠ cubeSum n f pre)
          (Post := fun _ _ ↦ claim ≠ cubeSum n f pre) (T := ε + 0) (fun _ _ h ↦ h)
          (add_zero _).le).bind' fun gInf ↦
        (Spec.sampleE (Pre := fun _ ↦ claim ≠ cubeSum n f pre)
            (Post := fun r _ ↦ sumcheckRoundPolynomial claim (g1, gInf) r ≠ cubeSum n f (pre ++ [r]))
            (T := 0) ε fun _ h ↦ by
              refine (card_filter_le (round_bad hf (by omega) (g1, gInf) h)).trans ?_
              exact le_of_eq_of_le (by simp) hε).bind' fun r ↦
          (roundsSpecOf ε hε hf k _ (pre ++ [r]) (by simp; omega)).bind' fun rest ↦
            (Spec.ret (r :: rest.1, rest.2)).mono (fun _ h ↦ by simpa using h)
              (fun _ _ h ↦ h) le_rfl le_rfl le_rfl

/-- **The challenge `λ_m`**, for `n < M` children with a nonzero matrix gap: doom kept, the
batched claim not the true combination, but for a fraction `(3M - 4)/|E|` of its values. -/
noncomputable def lamMSpec {cs : List ChildClaims} {M : ℕ} (hn : cs.length < M) :
    Spec VerifierProgram.sampleChallenge (fun _ ↦ SomeMatGap cs)
      (fun c _ ↦ matrixBatchedClaim cs c ≠ matTrueAt 0 cs c) (matε M)
      (invE * (3 * M - 4 : ℕ)) 0 :=
  (Spec.sampleE (Pre := fun _ ↦ SomeMatGap cs)
      (Post := fun c _ ↦ matrixBatchedClaim cs c ≠ matTrueAt 0 cs c) (T := 0)
      (invE * (3 * M - 4 : ℕ))
      fun _ hg ↦ by
        exact (card_filter_le (lamM_bad_card hg)).trans
          (mul_le_mul_of_nonneg_left (Nat.cast_le.2 (show 3 * cs.length - 1 ≤ 3 * M - 4 by omega))
            zero_le)).mono
    (fun _ h ↦ h) (fun _ _ h ↦ h) le_rfl (add_zero _).le le_rfl

/-- A batched claim that is not the true combination is not the cube sum. -/
theorem claimM_ne {bytecode : List K} {cs : List ChildClaims}
    (hs : ∀ c ∈ cs, ChildHasBytecodeShape bytecode c) {lm : E}
    (h : matrixBatchedClaim cs lm ≠ matTrueAt 0 cs lm) :
    matrixBatchedClaim cs lm ≠ cubeSum (2 * blake3R1csLogSize) (matrixPoly cs lm) [] := by
  rwa [cubeSum_matrixPoly hs]

open Classical in
/-- **The matrix batch's doom specification** after `n < M` children with a nonzero matrix gap:
the bytecode's half a fixed doom, the proof of work, whose discount takes `λ_m`'s `(3M - 4)/|E|`
within `matε M`, the challenge `λ_m` and the matrix rounds tracked, then the final values and the
check, which the deferred matrix claim's truth contradicts. -/
noncomputable def matRestSpec {M : ℕ} {bytecode : List K} {cs : List ChildClaims}
    (hn : cs.length < M) (hs : ∀ c ∈ cs, ChildHasBytecodeShape bytecode c)
    (hg : SomeMatGap cs) :
    Spec (batchingAfterChildren (fun d : DeferredClaim ↦ d.matrix.Holds) bytecode cs)
      (fun h ↦ h = []) (fun b _ ↦ b = false) (matε M) 0 0 :=
  ((constSpec _ (SomeMatGap cs) zero_le).bind' fun _ ↦
    (constSpec _ (SomeMatGap cs) zero_le).bind' fun _ ↦
    (constSpec _ (SomeMatGap cs) zero_le).bind' fun _ ↦
    (Spec.grindPos (Post := fun _ _ ↦ SomeMatGap cs) (by decide) (fun _ h ↦ h)
      (grind_lamM_le_matε M)).bind' fun _ ↦
    (lamMSpec hn).bind' fun lm ↦
    ((roundsSpecOf (matε M) (invE_two_le_matε M) (matrixPoly_quadraticIn hs lm) _
        (matrixBatchedClaim cs lm) [] (by simp)).mono
        (fun _ h ↦ claimM_ne hs h) (fun _ _ h ↦ h) le_rfl le_rfl le_rfl).bind' fun mr ↦
    (constSpec _ (mr.2 ≠ matrixPoly cs lm ([] ++ mr.1)) zero_le).bind' fun _ ↦
    (constSpec _ (mr.2 ≠ matrixPoly cs lm ([] ++ mr.1)) zero_le).bind' fun fa ↦
    (constSpec _ (mr.2 ≠ matrixPoly cs lm ([] ++ mr.1)) zero_le).bind' fun fb ↦
    (Spec.require (Post := fun _ _ ↦ False) fun _ hφ hc ↦ by
      have hm := hc.2.1
      have hlen : mr.1.length = 2 * blake3R1csLogSize := hc.2.2.1
      have hv : (fa, fb) = matrixValues mr.1 := hc.2.2.2
      apply hφ
      rw [List.nil_append, matrixPoly_eq_values cs lm hlen, ← hv]
      exact hm).bind' fun _ ↦
    Spec.dead).mono
    (fun _ _ ↦ hg) (fun _ _ h ↦ h) le_rfl le_rfl le_rfl

end
end LeanVM.Guest.Batch
