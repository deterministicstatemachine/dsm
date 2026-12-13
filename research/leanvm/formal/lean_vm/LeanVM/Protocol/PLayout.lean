/-
  LeanVM.Protocol.PLayout

  A layout in pieces as a weight on the stack, and pieces built from layouts: the two pieces of a
  `BLAKE3` column.
-/

module

public import LeanVM.Protocol.Stack
public import LeanVM.Protocol.ToArkLib.InnerProduct

/-!
# Layouts in pieces: weights and two-piece columns

`PLayout` (`Spine/Layout.lean`) reads a column in sub-cube pieces. Here a claim on such a column
is a weighted claim on the stack (`PLayout.read_eval_pair`): the weight `PLayout.weight` is the
sum over the column's pieces of the piece's weight (the verifier's `Piece.above`) times the
equality kernel at the piece's lift, the stack claim `ColumnClaim.onStack` makes of a column
claim. `LPiece.ofLayout` makes a piece of a column of a layout, and `twoPieces` the two pieces of
a column committed as `blake3_pieces` commits it: its first half, then `2 ^ k₂` rows from the
middle, pairwise disjoint (`twoPieces_pairwise`).

Written from the specification.
-/

namespace LeanVM.Protocol

open LeanVM.Parameters CompPoly CMlPolynomialEval

@[expose] public section

namespace PLayout

variable {μ : ℕ} {ι : Type} {κ : ι → ℕ}

/-- A finite sum of list sums is the list sum of finite sums. -/
private theorem sum_list_sum {n : ℕ} {α : Type*} (f : α → Fin (2 ^ n) → E) :
    ∀ P : List α, ∑ i : Fin (2 ^ n), (P.map fun p ↦ f p i).sum =
      (P.map fun p ↦ ∑ i : Fin (2 ^ n), f p i).sum
  | [] => by simp
  | p :: P => by
    simp only [List.map_cons, List.sum_cons, Finset.sum_add_distrib, sum_list_sum f P]

/-- A list sum times a constant. -/
private theorem list_sum_mul {α : Type*} (f : α → E) (a : E) :
    ∀ l : List α, (l.map f).sum * a = (l.map fun x ↦ f x * a).sum
  | [] => by simp
  | x :: l => by simp only [List.map_cons, List.sum_cons, add_mul, list_sum_mul f a l]

/-- The values on the stack of the weight of a claim on column `c` at `z`. -/
def weightCube (L : PLayout μ ι κ) (c : ι) (z : Vector E (κ c)) : CMlPolynomialEval E μ :=
  Vector.ofFn fun i ↦ ((L.pieces c).map fun p ↦
    p.cube.weight z * (lagrangeBasis (p.lift (p.cube.lowPoint z)))[i]).sum

/-- The extension of the weight's values: the pieces' weights times the equality kernels'. -/
theorem evalMle_weightCube (L : PLayout μ ι κ) (c : ι) (z : Vector E (κ c)) (r : Vector E μ) :
    evalMle (L.weightCube c z) r = ((L.pieces c).map fun p ↦
      p.cube.weight z * evalMle (lagrangeBasis (p.lift (p.cube.lowPoint z))) r).sum := by
  rw [evalMle_eq_sum]
  simp only [weightCube, Fin.getElem_fin, Vector.getElem_ofFn, list_sum_mul]
  rw [sum_list_sum]
  refine congrArg List.sum (List.map_congr_left fun p _ ↦ ?_)
  rw [evalMle_eq_sum, Finset.mul_sum]
  exact Finset.sum_congr rfl fun i _ ↦ by simp only [Fin.getElem_fin]; ring

/-- The weight on the stack of a claim on column `c` at `z`: the sum over the column's pieces
of the piece's weight at `z` times the equality kernel at the piece's lift of `z`'s low
coordinates. Its extension is what the verifier evaluates: `Σ above · eq(lift, r)`. -/
def weight (L : PLayout μ ι κ) (c : ι) (z : Vector E (κ c)) : Weight E μ where
  onCube := L.weightCube c z
  mle r := ((L.pieces c).map fun p ↦
    p.cube.weight z * (eqWeight (p.lift (p.cube.lowPoint z))).mle r).sum
  mle_eq r := by
    rw [evalMle_weightCube]
    exact congrArg List.sum (List.map_congr_left fun p _ ↦ by rw [(eqWeight _).mle_eq]; rfl)

/-- **A claim on a column read in pieces is a weighted claim on the stack**: the column's
extension at `z` is the pairing of the stack with `L.weight c z`. -/
theorem read_eval_pair (L : PLayout μ ι κ) (q : Column μ) (c : ι) (z : Vector E (κ c)) :
    eval₂Mle (L.read q c).values (algebraMap K E) z =
      (L.weight c z).pair (algebraMap K E) q.values := by
  rw [read_eval]
  simp only [Weight.pair, weight, weightCube, Fin.getElem_fin, Vector.getElem_ofFn, list_sum_mul]
  rw [sum_list_sum]
  refine congrArg List.sum (List.map_congr_left fun p _ ↦ ?_)
  rw [← Weight.pair_eqWeight, Weight.pair, eqWeight, Finset.mul_sum]
  exact Finset.sum_congr rfl fun i _ ↦ by simp only [Fin.getElem_fin]; ring

end PLayout

/-! ## Pieces from layouts, and the two pieces of a `BLAKE3` column -/

/-- Column `c` of a layout as a piece of a column of height `2 ^ k`: the sub-cube `cube`, of
`c`'s own height, at `c`'s lift. -/
def LPiece.ofLayout {μ : ℕ} {ι : Type} {κ : ι → ℕ} (L : Layout μ ι κ) (c : ι) {k : ℕ}
    (cube : SubCube k) (h : κ c = cube.low) : LPiece μ k where
  cube := cube
  lift := (L.comap (fun _ : Unit ↦ c) (fun _ ↦ h)).extend ()
  read_eval q z := (L.comap (fun _ : Unit ↦ c) (fun _ ↦ h)).read_eval q () z

namespace SubCube

/-- The first piece of a column of height `2 ^ (k₁ + 1)` (`blake3_pieces`): its first half,
`2 ^ k₁` rows from row `0`. -/
def firstHalf (k₁ : ℕ) : SubCube (k₁ + 1) := ⟨k₁, 1, rfl, 0⟩

/-- The second piece of a column of height `2 ^ (k₁ + 1)` (`blake3_pieces`): `2 ^ k₂` rows from
row `2 ^ k₁`, `k₂ ≤ k₁`; its fixed bits are `2 ^ k₁ / 2 ^ k₂ = 2 ^ (k₁ - k₂)`. -/
def afterHalf (k₁ k₂ : ℕ) (h : k₂ ≤ k₁) : SubCube (k₁ + 1) :=
  ⟨k₂, k₁ + 1 - k₂, by omega, ⟨2 ^ (k₁ - k₂), Nat.pow_lt_pow_right (by norm_num) (by omega)⟩⟩

/-- The first half holds the rows below `2 ^ k₁`. -/
theorem mem_firstHalf {k₁ : ℕ} (i : Fin (2 ^ (k₁ + 1))) :
    (firstHalf k₁).Mem i ↔ i.val < 2 ^ k₁ := by
  simp only [Mem, firstHalf, Fin.val_zero]
  exact Nat.div_eq_zero_iff_lt (Nat.two_pow_pos _)

/-- The second piece holds the rows from `2 ^ k₁` to `2 ^ k₁ + 2 ^ k₂`. -/
theorem mem_afterHalf {k₁ k₂ : ℕ} (h : k₂ ≤ k₁) (i : Fin (2 ^ (k₁ + 1))) :
    (afterHalf k₁ k₂ h).Mem i ↔ 2 ^ k₁ ≤ i.val ∧ i.val < 2 ^ k₁ + 2 ^ k₂ := by
  simp only [Mem, afterHalf]
  have e : 2 ^ k₁ = 2 ^ (k₁ - k₂) * 2 ^ k₂ := by rw [← pow_add, Nat.sub_add_cancel h]
  constructor
  · intro hd
    have h1 := Nat.div_mul_le_self i.val (2 ^ k₂)
    have h2 := Nat.lt_div_mul_add (a := i.val) (Nat.two_pow_pos k₂)
    rw [hd, ← e] at h1 h2
    omega
  · rintro ⟨h1, h2⟩
    refine Nat.div_eq_of_lt_le ?_ ?_
    · rw [← e]; exact h1
    · rw [add_mul, one_mul, ← e]; exact h2

/-- The two pieces are disjoint. -/
theorem firstHalf_afterHalf {k₁ k₂ : ℕ} (h : k₂ ≤ k₁) (i : Fin (2 ^ (k₁ + 1))) :
    ¬ ((firstHalf k₁).Mem i ∧ (afterHalf k₁ k₂ h).Mem i) := by
  rw [mem_firstHalf, mem_afterHalf]
  omega

end SubCube

/-- A column of height `2 ^ (k₁ + 1)` committed in two pieces (`blake3_pieces`): its first half at
column `c₁` of a layout, `2 ^ k₂` rows from row `2 ^ k₁` at column `c₂` of another; the rows
past both are not committed and read as `0`. -/
def twoPieces {μ : ℕ} {ι₁ ι₂ : Type} {κ₁ : ι₁ → ℕ} {κ₂ : ι₂ → ℕ} (L₁ : Layout μ ι₁ κ₁)
    (L₂ : Layout μ ι₂ κ₂) (c₁ : ι₁) (c₂ : ι₂) {k₁ k₂ : ℕ} (hk : k₂ ≤ k₁) (h₁ : κ₁ c₁ = k₁)
    (h₂ : κ₂ c₂ = k₂) : List (LPiece μ (k₁ + 1)) :=
  [LPiece.ofLayout L₁ c₁ (SubCube.firstHalf k₁) h₁,
    LPiece.ofLayout L₂ c₂ (SubCube.afterHalf k₁ k₂ hk) h₂]

/-- The two pieces of a column are disjoint. -/
theorem twoPieces_pairwise {μ : ℕ} {ι₁ ι₂ : Type} {κ₁ : ι₁ → ℕ} {κ₂ : ι₂ → ℕ}
    (L₁ : Layout μ ι₁ κ₁) (L₂ : Layout μ ι₂ κ₂) (c₁ : ι₁) (c₂ : ι₂) {k₁ k₂ : ℕ} (hk : k₂ ≤ k₁)
    (h₁ : κ₁ c₁ = k₁) (h₂ : κ₂ c₂ = k₂) :
    (twoPieces L₁ L₂ c₁ c₂ hk h₁ h₂).Pairwise fun p p' ↦ ∀ i, ¬ (p.cube.Mem i ∧ p'.cube.Mem i) :=
  List.pairwise_pair.mpr fun i ↦ SubCube.firstHalf_afterHalf hk i

end
end LeanVM.Protocol
