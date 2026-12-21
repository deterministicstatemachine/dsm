/-
  LeanVM.Guest.Batch.MatrixTie

  The matrix part the guest program takes as advice for a child's Flock lincheck, tied to the term
  the statement's verifier computes inline: `FlockMatrixAdviceTie`.
-/

module

public import LeanVM.Protocol.Whir.Complete.Tables
public import Statement.LeanVmGuestBatching

/-!
# Flock's matrix advice and the verifier's inline term

The guest program checks a child's Flock lincheck terminal with its matrix part taken as advice
(`verify_flock`'s `flock_matrix`, `lean_ethereum.py`; `Child.flockMatrix`), where the statement's
verifier computes it (`flockMatrixTerm`, `verifyFlockLincheck`). The fresh Flock claim the node
defers holds (`FreshFlockClaim.Holds`) when its matrix part is its bilinear form
(`FreshFlockClaim.matrixForm`, the Rust's `matrix_batch` assertion). `matrixForm_ofFlockClaims`:
of the claims a lincheck leaves, the bilinear form is the inline term, both being
`Σ_h eq(zchi, h) Σ_l L_l(z_skip) (A0 W + α B0 W)[64h + l]`, the row weights the skip coordinate's
Lagrange weights times `eq` at the zerocheck's coordinates. So the fresh claim with the advice holds
exactly when the advice is the inline term (`flockMatrixAdviceTie_holds`).
-/

namespace LeanVM.Node

open LeanVM.Parameters LeanVM.Protocol LeanVM.Protocol.Verifier LeanVM.Protocol.Whir.Complete
open Finset

public section

/-- A sum over `a · b` indices, block by block. -/
theorem sum_range_mul_blocks (a b : ℕ) (f : ℕ → E) :
    ∑ i ∈ range (a * b), f i = ∑ h ∈ range a, ∑ l ∈ range b, f (h * b + l) := by
  induction a with
  | zero => simp
  | succ a ih => rw [Nat.succ_mul, sum_range_add, ih, sum_range_succ]

/-- An accumulating fold over `List.range n` is a sum. -/
theorem foldl_range_add (n : ℕ) (g : ℕ → E) :
    (List.range n).foldl (fun acc l ↦ acc + g l) 0 = ∑ l ∈ range n, g l := by
  suffices h : ∀ a, (List.range n).foldl (fun acc l ↦ acc + g l) a = a + ∑ l ∈ range n, g l by
    simpa using h 0
  induction n with
  | zero => simp
  | succ n ih =>
    intro a
    rw [List.range_succ, List.foldl_append, ih, sum_range_succ]
    simp [add_assoc]

theorem length_flatMap_const (f : E → List E) (n : ℕ) (hf : ∀ x, (f x).length = n) :
    ∀ l : List E, (l.flatMap f).length = l.length * n
  | [] => by simp
  | x :: l => by
    rw [List.flatMap_cons, List.length_append, length_flatMap_const f n hf l, hf, List.length_cons]
    ring

theorem getD_flatMap_const (f : E → List E) (n : ℕ) (hf : ∀ x, (f x).length = n) :
    ∀ (l : List E) (h k : ℕ), h < l.length → k < n →
      (l.flatMap f).getD (h * n + k) 0 = (f (l.getD h 0)).getD k 0
  | [], h, k, hh, _ => by simp at hh
  | x :: l, 0, k, _, hk => by
    rw [List.flatMap_cons, zero_mul, zero_add, List.getD_append _ _ _ _ (by rw [hf]; exact hk)]
    simp
  | x :: l, h + 1, k, hh, hk => by
    rw [List.flatMap_cons, List.getD_append_right _ _ _ _ (by rw [hf, Nat.succ_mul]; omega), hf,
      show (h + 1) * n + k - n = h * n + k by rw [Nat.succ_mul]; omega,
      getD_flatMap_const f n hf l h k (by simpa using hh) hk]
    simp

theorem foldl_sizes {β : Type} (f : Array E × Array E → β → Array E × Array E)
    (hf : ∀ acc x, (f acc x).1.size = acc.1.size ∧ (f acc x).2.size = acc.2.size) :
    ∀ (rows : List β) (init : Array E × Array E),
      (rows.foldl f init).1.size = init.1.size ∧ (rows.foldl f init).2.size = init.2.size
  | [], _ => ⟨rfl, rfl⟩
  | x :: rows, init => by
    rw [List.foldl_cons]
    obtain ⟨h1, h2⟩ := foldl_sizes f hf rows (f init x)
    exact ⟨h1.trans (hf init x).1, h2.trans (hf init x).2⟩

/-- `blake3RowValues` returns two tables of `2^blake3R1csLogSize` entries. -/
theorem size_blake3RowValues (w : Array E) :
    (blake3RowValues w).1.size = 2 ^ blake3R1csLogSize ∧
      (blake3RowValues w).2.size = 2 ^ blake3R1csLogSize := by
  rw [blake3RowValues.eq_1]
  generalize List.foldl (α := FlockRows × Array FlockWord) _ _ _ = p
  obtain ⟨rows, st⟩ := p
  dsimp only
  rw [← Array.foldl_toList]
  refine (foldl_sizes _ ?_ _ _).imp (fun h ↦ h.trans ?_) (fun h ↦ h.trans ?_)
  · rintro ⟨ls, rs⟩ ⟨row, left, right⟩
    simp
  all_goals simp only [Array.size_replicate]

theorem length_flockLagrangeWeights (count : ℕ) (point : E) :
    (flockLagrangeWeights count point).length = count := by
  simp [flockLagrangeWeights]

theorem length_flockSkipBlocks (count : ℕ) (skip values : Array E) (blocks : ℕ) :
    (flockSkipBlocks count skip values blocks).length = blocks := by
  simp [flockSkipBlocks]

/-- A skip block as a sum. -/
theorem getD_flockSkipBlocks (count : ℕ) (skip values : Array E) (blocks h : ℕ) (hh : h < blocks) :
    (flockSkipBlocks count skip values blocks).getD h 0 =
      ∑ l ∈ range count, skip.getD l 0 * values.getD (h * count + l) 0 := by
  simp only [flockSkipBlocks, List.getD_eq_getElem?_getD, List.getElem?_map,
    List.getElem?_range hh, Option.map_some, Option.getD_some]
  exact foldl_range_add count _

/-- **The bilinear form met with the row weights is the skip blocks' multilinear extension**: the
row weights of a fresh Flock claim against `A0 W + α B0 W` are the inline term's two parts. -/
theorem dot_rowWeights (zs alpha : E) (zchi : List E) (hz : zchi.length = flockNumLincheckRounds)
    (L R : Array E) (hL : L.size = 2 ^ blake3R1csLogSize) (hR : R.size = 2 ^ blake3R1csLogSize) :
    dot ((eqKernel zchi).flatMap fun high ↦
          (flockLagrangeWeights (2 ^ flockKSkip) zs).map (· * high))
        (List.zipWith (fun a b ↦ a + alpha * b) L.toList R.toList) =
      flockBatchPair alpha
        (multilinearEval (flockSkipBlocks kBits (flockLagrangeWeights kBits zs).toArray L
          (2 ^ flockNumLincheckRounds)) zchi)
        (multilinearEval (flockSkipBlocks kBits (flockLagrangeWeights kBits zs).toArray R
          (2 ^ flockNumLincheckRounds)) zchi) := by
  rw [show 2 ^ flockKSkip = kBits from rfl]
  have hlen : ∀ high : E,
      ((flockLagrangeWeights kBits zs).map (· * high)).length = kBits := fun high ↦ by
    simp [length_flockLagrangeWeights]
  have hE : (eqKernel zchi).length = 2 ^ flockNumLincheckRounds := by
    rw [length_eqKernel, hz]
  have hsize : 2 ^ flockNumLincheckRounds * kBits = 2 ^ blake3R1csLogSize := rfl
  rw [dot_eq_sum _ _ (by
      rw [length_flatMap_const _ _ hlen, hE, hsize, List.length_zipWith, Array.length_toList,
        Array.length_toList, hL, hR, min_self]),
    length_flatMap_const _ _ hlen, hE, sum_range_mul_blocks, flockBatchPair,
    multilinearEval_eq_sum flockNumLincheckRounds _ _ (length_flockSkipBlocks ..) hz,
    multilinearEval_eq_sum flockNumLincheckRounds _ _ (length_flockSkipBlocks ..) hz,
    mul_sum, ← sum_add_distrib]
  refine sum_congr rfl fun h hh ↦ ?_
  have hh' : h < 2 ^ flockNumLincheckRounds := mem_range.mp hh
  rw [getD_flockSkipBlocks _ _ _ _ _ hh', getD_flockSkipBlocks _ _ _ _ _ hh', sum_mul, sum_mul,
    mul_sum, ← sum_add_distrib]
  refine sum_congr rfl fun l hl ↦ ?_
  have hl' : l < kBits := mem_range.mp hl
  have hi : h * kBits + l < 2 ^ blake3R1csLogSize := by
    rw [← hsize]; nlinarith
  rw [getD_flatMap_const _ _ hlen _ _ _ (by rw [hE]; exact hh') hl',
    getD_eqKernel zchi h (by rw [hz]; exact hh')]
  have hz' : zchi.length = flockNumLincheckRounds := hz
  rw [hz']
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_zipWith,
    Array.getElem?_toList, Array.getD_eq_getD_getElem?, List.getElem?_toArray,
    List.getElem?_eq_getElem (show l < (flockLagrangeWeights kBits zs).length by
      rw [length_flockLagrangeWeights]; exact hl'),
    Array.getElem?_eq_getElem (show h * kBits + l < L.size by rw [hL]; exact hi),
    Array.getElem?_eq_getElem (show h * kBits + l < R.size by rw [hR]; exact hi),
    Option.map_some, Option.getD_some]
  ring

/-- `FreshFlockClaim.matrixForm` unfolded: its two tables are `blake3RowValues`' projections. -/
theorem matrixForm_eq (F : FreshFlockClaim) :
    F.matrixForm = dot F.rowWeights (List.zipWith (fun a b ↦ a + F.alpha * b)
      (blake3RowValues F.columnWeights.toArray).1.toList
      (blake3RowValues F.columnWeights.toArray).2.toList) := rfl

/-- `flockMatrixTerm` unfolded: its two tables are `blake3RowValues`' projections. -/
theorem flockMatrixTerm_eq (claims : FlockClaims) :
    flockMatrixTerm claims = flockBatchPair claims.alpha
      (multilinearEval (flockSkipBlocks kBits (flockLagrangeWeights kBits claims.zSkip).toArray
        (blake3RowValues (flockSliceColumns kBits claims.s.toArray
          (eqKernel claims.roundChallenges.reverse).toArray)).1
        (eqKernel claims.roundChallenges.reverse).toArray.size)
        (claims.chi.take flockNumLincheckRounds))
      (multilinearEval (flockSkipBlocks kBits (flockLagrangeWeights kBits claims.zSkip).toArray
        (blake3RowValues (flockSliceColumns kBits claims.s.toArray
          (eqKernel claims.roundChallenges.reverse).toArray)).2
        (eqKernel claims.roundChallenges.reverse).toArray.size)
        (claims.chi.take flockNumLincheckRounds)) := rfl

/-- **The bilinear form of the claims a lincheck leaves is the verifier's inline term**: the fresh
Flock claim made of the claims and any matrix part has, as its bilinear form, `flockMatrixTerm` of
the claims (which reads no matrix part). -/
theorem matrixForm_ofFlockClaims (claims : FlockClaims) (advice : E)
    (hchi : flockNumLincheckRounds ≤ claims.chi.length)
    (hrs : claims.roundChallenges.length = flockNumLincheckRounds) :
    (FreshFlockClaim.ofFlockClaims claims advice).matrixForm = flockMatrixTerm claims := by
  have hsz := size_blake3RowValues
    (flockSliceColumns kBits claims.s.toArray (eqKernel claims.roundChallenges.reverse).toArray)
  have hhigh : (eqKernel claims.roundChallenges.reverse).toArray.size =
      2 ^ flockNumLincheckRounds := by
    rw [List.size_toArray, length_eqKernel, List.length_reverse, hrs]
  rw [matrixForm_eq, flockMatrixTerm_eq, hhigh]
  exact dot_rowWeights claims.zSkip claims.alpha _
    (by simp only [FreshFlockClaim.ofFlockClaims, List.length_take]; omega) _ _ hsz.1 hsz.2

/-- **`FlockMatrixAdviceTie`**: the fresh Flock claim with the advice holds exactly when the advice
is the verifier's inline term. -/
theorem flockMatrixAdviceTie_holds : FlockMatrixAdviceTie := by
  intro claims advice hchi hrs
  unfold FreshFlockClaim.Holds
  rw [matrixForm_ofFlockClaims claims advice hchi hrs]
  exact Iff.rfl

end

end LeanVM.Node
