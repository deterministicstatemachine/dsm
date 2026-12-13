/-
  LeanVM.Protocol.ToCompPoly.Pieces

  A table read in sub-cube pieces: its extension is the sum over the pieces of the Lagrange
  weight of each piece's fixed high coordinates times the piece's own extension at the low
  coordinates.
-/

module

public import LeanVM.Protocol.ToCompPoly.Multilinear

/-!
# Tables in pieces

The verifier commits a column in up to two pieces (`Piece`, `Layout.pieces`,
`Statement/LeanVmVerifier.lean`; `crates/verifier/src/layout.rs`): `2^low` of its rows from a row
`base` on, `base` a multiple of `2^low`, the rows outside every piece zero. Such a piece is a
sub-cube of the column's cube (`SubCube`): the indices whose bits from `low` on are
`fixed = base / 2^low`. `evalMle_pieces` is the identity the verifier's column claim rests on
(`ColumnClaim.onStack`): for pairwise disjoint pieces and a table zero off them,

  `t̃(z) = Σ_p L(z_high)[fixed_p] · t̃_p(z_low)`,

`L` the Lagrange basis of the coordinates from `low_p` on (`Piece.above`, the equality weight of
those coordinates against the bits of `fixed_p`) and `t_p` the table on the piece
(`SubCube.restrict`, a slice). A single piece covering the cube (`SubCube.whole`) has weight `1`.

## Wrong readings excluded

* The weight is of the *high* coordinates, from the piece's own `low` on; pieces of different
  sizes split the point at different places.
* A table that is not zero off its pieces is not the sum: the uncovered entries would carry
  weight too, which is why `hzero` is a hypothesis.
-/

namespace LeanVM.Protocol

open CompPoly CMlPolynomialEval

@[expose] public section

variable {R : Type*} [CommRing R]

/-- A sub-cube of the cube on `k` variables: the indices whose bits from `low` on are `fixed`,
`2 ^ low` of them, from `fixed · 2 ^ low` on. -/
structure SubCube (k : ℕ) where
  /-- The piece's own variables. -/
  low : ℕ
  /-- The fixed coordinates' number. -/
  high : ℕ
  /-- They split the cube's. -/
  split : low + high = k
  /-- The fixed coordinates' values, as a number. -/
  fixed : Fin (2 ^ high)

namespace SubCube

variable {k : ℕ}

/-- Index `i` lies in the sub-cube: its bits from `low` on are `fixed`. -/
abbrev Mem (p : SubCube k) (i : Fin (2 ^ k)) : Prop := i.val / 2 ^ p.low = p.fixed.val

/-- The table on the sub-cube, on its own `low` variables: the slice at `fixed`. -/
def restrict (p : SubCube k) (t : CMlPolynomialEval R k) : CMlPolynomialEval R p.low :=
  slice (Vector.cast (congrArg (2 ^ ·) p.split.symm) t) p.fixed

/-- The point's low coordinates, the sub-cube's own. -/
def lowPoint (p : SubCube k) (z : Vector R k) : Vector R p.low :=
  lowVec (Vector.cast p.split.symm z : Vector R (p.low + p.high))

/-- The sub-cube's weight in the extension at `z`: the Lagrange basis of the point's coordinates
from `low` on, at `fixed`. -/
def weight (p : SubCube k) (z : Vector R k) : R :=
  (lagrangeBasis (highVec (Vector.cast p.split.symm z : Vector R (p.low + p.high))))[p.fixed]

/-- **The sum over a sub-cube**: the terms of `t̃(z)` on the sub-cube add up to its weight times
its own table's extension at the low point. -/
theorem sum_mem (p : SubCube k) (t : CMlPolynomialEval R k) (z : Vector R k) :
    ∑ i : Fin (2 ^ k), (if p.Mem i then t[i] * (lagrangeBasis z)[i] else 0) =
      p.weight z * evalMle (p.restrict t) (p.lowPoint z) := by
  obtain ⟨low, high, rfl, fixed⟩ := p
  simp only [Mem, weight, restrict, lowPoint, Vector.cast_rfl]
  rw [sum_cube_split, Finset.sum_eq_single fixed]
  · rw [evalMle_eq_sum, Finset.mul_sum]
    refine Finset.sum_congr rfl fun i _ ↦ ?_
    split_ifs with hc
    · rw [lagrangeBasis_cubeIndex, slice_getElem]
      ring
    · exact absurd (cubeIndex_div i fixed) hc
  · intro j _ hj
    refine Finset.sum_eq_zero fun i _ ↦ ?_
    rw [cubeIndex_div]
    exact ite_eq_right_iff.mpr fun h ↦ absurd (Fin.ext h) hj
  · intro h
    exact absurd (Finset.mem_univ _) h

/-- The whole cube, as one piece. -/
def whole (k : ℕ) : SubCube k := ⟨k, 0, Nat.add_zero k, 0⟩

/-- The whole cube holds every index. -/
theorem mem_whole (i : Fin (2 ^ k)) : (whole k).Mem i := by
  simp only [Mem, whole, Fin.val_zero]
  exact Nat.div_eq_of_lt i.isLt

/-- The whole cube weighs `1`. -/
theorem weight_whole (z : Vector R k) : (whole k).weight z = 1 := by
  simp [weight, whole]
  rfl

end SubCube

/-- Over pairwise disjoint pieces, the pieces holding an index contribute it once, or not at
all. -/
private theorem sum_ite_of_pairwise {k : ℕ} (a : R) (i : Fin (2 ^ k)) :
    ∀ P : List (SubCube k), P.Pairwise (fun p p' ↦ ∀ i, ¬ (p.Mem i ∧ p'.Mem i)) →
      (P.map fun p ↦ if p.Mem i then a else 0).sum = if ∃ p ∈ P, p.Mem i then a else 0
  | [], _ => by simp
  | p :: P, h => by
    rw [List.pairwise_cons] at h
    rw [List.map_cons, List.sum_cons, sum_ite_of_pairwise a i P h.2]
    by_cases hp : p.Mem i
    · have hn : ¬ ∃ p' ∈ P, p'.Mem i := fun ⟨p', hp', hm⟩ ↦ h.1 p' hp' i ⟨hp, hm⟩
      have hy : ∃ p' ∈ p :: P, p'.Mem i := ⟨p, List.mem_cons_self, hp⟩
      rw [ite_eq_left_iff.mpr fun h ↦ absurd hp h, ite_eq_right_iff.mpr fun h ↦ absurd h hn,
        ite_eq_left_iff.mpr fun h ↦ absurd hy h, add_zero]
    · have he : (∃ p' ∈ p :: P, p'.Mem i) ↔ ∃ p' ∈ P, p'.Mem i := by
        constructor
        · rintro ⟨p', hp', hm⟩
          rcases List.mem_cons.mp hp' with rfl | hp'
          · exact absurd hm hp
          · exact ⟨p', hp', hm⟩
        · rintro ⟨p', hp', hm⟩
          exact ⟨p', List.mem_cons_of_mem _ hp', hm⟩
      rw [ite_eq_right_iff.mpr fun h ↦ absurd h hp, zero_add]
      exact if_congr he.symm rfl rfl

/-- A cube sum of a list sum is the list sum of the cube sums. -/
private theorem sum_list_sum {k : ℕ} {α : Type*} (f : α → Fin (2 ^ k) → R) :
    ∀ P : List α, ∑ i : Fin (2 ^ k), (P.map fun p ↦ f p i).sum =
      (P.map fun p ↦ ∑ i : Fin (2 ^ k), f p i).sum
  | [] => by simp
  | p :: P => by
    simp only [List.map_cons, List.sum_cons, Finset.sum_add_distrib, sum_list_sum f P]

/-- **A table read in pieces.** If the pieces are pairwise disjoint and the table is zero off
them, its extension at `z` is the sum over the pieces of the piece's weight times the piece's
own table's extension at its low point. -/
theorem evalMle_pieces {k : ℕ} (t : CMlPolynomialEval R k) (P : List (SubCube k))
    (hdisj : P.Pairwise fun p p' ↦ ∀ i, ¬ (p.Mem i ∧ p'.Mem i))
    (hzero : ∀ i, (∀ p ∈ P, ¬ p.Mem i) → t[i] = 0) (z : Vector R k) :
    evalMle t z = (P.map fun p ↦ p.weight z * evalMle (p.restrict t) (p.lowPoint z)).sum := by
  have key : ∀ i : Fin (2 ^ k), t[i] * (lagrangeBasis z)[i] =
      (P.map fun p ↦ if p.Mem i then t[i] * (lagrangeBasis z)[i] else 0).sum := by
    intro i
    rw [sum_ite_of_pairwise _ i P hdisj]
    by_cases h : ∃ p ∈ P, p.Mem i
    · rw [ite_eq_left_iff.mpr fun h' ↦ absurd h h']
    · rw [ite_eq_right_iff.mpr fun h' ↦ absurd h' h, hzero i (fun p hp hm ↦ h ⟨p, hp, hm⟩),
        zero_mul]
  rw [evalMle_eq_sum, Finset.sum_congr rfl fun i _ ↦ key i]
  refine (sum_list_sum (fun p i ↦ if p.Mem i then t[i] * (lagrangeBasis z)[i] else 0) P).trans ?_
  exact congrArg List.sum (List.map_congr_left fun p _ ↦ SubCube.sum_mem p t z)

end
end LeanVM.Protocol
