/-
  LeanVM.Protocol.Spine.Layout

  How the columns of an instance are read off the one committed stack: a layout lifts a column's
  points to the stack's; a layout in pieces reads a column in sub-cube pieces, each at its own
  lift.
-/

module

public import LeanVM.Parameters.Field
public import LeanVM.Protocol.Field
public import LeanVM.Protocol.ToCompPoly.Pieces

/-!
# Layouts

`Layout` lifts a point of a column to one point of the stack, with the reading law (moved
unchanged from `Spine/Instance.lean`). `PLayout` reads a column through a list of pairwise
disjoint pieces (`LPiece`), each a sub-cube of the column's cube (`SubCube`) with its own lift
and that lift's reading law: cell `x` is the cell of the piece holding it, at the piece's own
index `x mod 2^low`, and `0` off every piece (`PLayout.read`). The verifier commits a column in
up to two pieces (`Layout.pieces`, `Piece`, `Statement/LeanVmVerifier.lean`;
`crates/verifier/src/layout.rs`): the `BLAKE3` table's columns and `q_flock` in two, the others
in one; a column in two pieces lifts to no one point of the stack.

`PLayout.read_eval` is the reading law in pieces: the column's extension at `z` is the sum over
its pieces of the piece's weight, the Lagrange basis of `z`'s coordinates from the piece's `low`
on at its fixed bits (the verifier's `Piece.above`), times the stack's extension at the piece's
lift of `z`'s low coordinates. `Layout.toPLayout` is a layout as one piece per column, the whole
cube, of weight `1`; it reads the same columns (`Layout.toPLayout_read`).

## Wrong readings excluded

* The cell off every piece is `0`, not the stack's cell anywhere: the verifier commits no row
  outside the pieces, and the weight of those rows is not on the stack.
* Disjointness is a law of the layout: two pieces holding one cell would count it twice in the
  sum, which is why `read` takes the first piece holding the cell and the law needs no other.

Written from the specification.
-/

namespace LeanVM.Protocol

open LeanVM.Parameters CompPoly CMlPolynomialEval

@[expose] public section

/-! ## Layouts -/

/-- Read column `c` off the stack through a lift of points: cell `x` of the column is the cell
of the stack at the cube point the lift sends `x` to. -/
def Layout.readWith {μ : ℕ} {ι : Type} {κ : ι → ℕ}
    (extend : (c : ι) → Vector E (κ c) → Vector E μ) (q : Column μ) (c : ι) : Column (κ c) :=
  ⟨Vector.ofFn fun x ↦ q.values.get (boolIndex (extend c (boolVec x)))⟩

/-- How a point of a column of height `2 ^ κ c` lifts to a point of the stack of height `2 ^ μ`
(for an aligned block at selector bits `sel`, `extend c z = (z, sel)`; for a strided slot, the
slot's bits below the point), with the one law that reading the column through the lift and
evaluating it equals evaluating the stack at the lifted point (§4.1, the stacking identity, and
§5.4, equation (2)). It is a reading law, not a stacking law: it does not say the columns are
disjoint slices of `q`. The weaker law "a cube point of the column lifts to a cube point of the
stack" would not do: `z ↦ (z, z)` sends the cube to the cube and `q̃(z, z)` is no column's
extension. -/
structure Layout (μ : ℕ) (ι : Type) (κ : ι → ℕ) where
  /-- Lift a point of column `c` to the point of the stack that reads the same value. -/
  extend : (c : ι) → Vector E (κ c) → Vector E μ
  /-- The reading law: reading then evaluating is lifting then evaluating. -/
  read_eval : ∀ (q : Column μ) (c : ι) (z : Vector E (κ c)),
    eval₂Mle (Layout.readWith extend q c).values (algebraMap K E) z =
      eval₂Mle q.values (algebraMap K E) (extend c z)

/-- Read column `c` off the stack. -/
abbrev Layout.read {μ : ℕ} {ι : Type} {κ : ι → ℕ} (L : Layout μ ι κ) :
    Column μ → (c : ι) → Column (κ c) :=
  Layout.readWith L.extend

/-! ## Layouts in pieces -/

/-- A piece of a column of height `2 ^ k` on a stack of height `2 ^ μ`: a sub-cube of the
column's cube, where its own points sit on the stack, and the reading law of the piece alone. -/
structure LPiece (μ k : ℕ) where
  /-- The column's cells the piece holds. -/
  cube : SubCube k
  /-- Lift a point of the piece to the point of the stack that reads the same value. -/
  lift : Vector E cube.low → Vector E μ
  /-- The piece's reading law. -/
  read_eval : ∀ (q : Column μ) (z : Vector E cube.low),
    eval₂Mle (Layout.readWith (ι := Unit) (κ := fun _ ↦ cube.low) (fun _ ↦ lift) q ()).values
        (algebraMap K E) z =
      eval₂Mle q.values (algebraMap K E) (lift z)

/-- The piece's own cell `y`: the stack's cell at the lifted cube point. -/
def LPiece.cell {μ k : ℕ} (p : LPiece μ k) (q : Column μ) (y : Fin (2 ^ p.cube.low)) : K :=
  q.values.get (boolIndex (p.lift (boolVec y)))

/-- A layout in pieces: every column a list of pairwise disjoint pieces. -/
structure PLayout (μ : ℕ) (ι : Type) (κ : ι → ℕ) where
  /-- The pieces of column `c`. -/
  pieces : (c : ι) → List (LPiece μ (κ c))
  /-- No cell is in two pieces. -/
  disjoint : ∀ c, (pieces c).Pairwise fun p p' ↦ ∀ i, ¬ (p.cube.Mem i ∧ p'.cube.Mem i)

namespace PLayout

variable {μ : ℕ} {ι : Type} {κ : ι → ℕ}

/-- A column cell's index in a piece holding it: its low `low` bits. -/
def lowIndex {k : ℕ} (p : SubCube k) (x : Fin (2 ^ k)) : Fin (2 ^ p.low) :=
  ⟨x.val % 2 ^ p.low, Nat.mod_lt _ (Nat.two_pow_pos _)⟩

/-- Column `c` read off the stack: cell `x` from the first piece holding it, at its index there;
`0` off every piece. -/
def read (L : PLayout μ ι κ) (q : Column μ) (c : ι) : Column (κ c) :=
  ⟨Vector.ofFn fun x ↦ match (L.pieces c).find? (fun p ↦ decide (p.cube.Mem x)) with
    | some p => p.cell q (lowIndex p.cube x)
    | none => 0⟩

/-- Over pairwise disjoint pieces, a piece holding a cell is the first. -/
private theorem find?_eq_some {k : ℕ} {x : Fin (2 ^ k)} :
    ∀ (P : List (LPiece μ k)), P.Pairwise (fun p p' ↦ ∀ i, ¬ (p.cube.Mem i ∧ p'.cube.Mem i)) →
      ∀ p ∈ P, p.cube.Mem x → P.find? (fun p ↦ decide (p.cube.Mem x)) = some p
  | [], _, _, hp, _ => absurd hp List.not_mem_nil
  | p' :: P, h, p, hp, hx => by
    rw [List.pairwise_cons] at h
    rcases List.mem_cons.mp hp with rfl | hp
    · exact List.find?_cons_of_pos (by simpa using hx)
    · have hn : ¬ p'.cube.Mem x := fun h' ↦ h.1 p hp x ⟨h', hx⟩
      rw [List.find?_cons_of_neg (by simpa using hn)]
      exact find?_eq_some P h.2 p hp hx

/-- Off every piece, no piece is found. -/
private theorem find?_eq_none {k : ℕ} {x : Fin (2 ^ k)} (P : List (LPiece μ k))
    (h : ∀ p ∈ P, ¬ p.cube.Mem x) : P.find? (fun p ↦ decide (p.cube.Mem x)) = none :=
  List.find?_eq_none.mpr fun p hp ↦ by simpa using h p hp

/-- A cell in a piece of its column is that piece's cell at its index there. -/
theorem read_get_of_mem (L : PLayout μ ι κ) (q : Column μ) (c : ι) (p : LPiece μ (κ c))
    (hp : p ∈ L.pieces c) (x : Fin (2 ^ κ c)) (hx : p.cube.Mem x) :
    (L.read q c).values.get x = p.cell q (lowIndex p.cube x) := by
  simp only [read, Vector.get_ofFn]
  rw [find?_eq_some _ (L.disjoint c) p hp hx]

/-- A cell in no piece of its column is `0`. -/
theorem read_get_of_not_mem (L : PLayout μ ι κ) (q : Column μ) (c : ι) (x : Fin (2 ^ κ c))
    (hx : ∀ p ∈ L.pieces c, ¬ p.cube.Mem x) : (L.read q c).values.get x = 0 := by
  simp only [read, Vector.get_ofFn]
  rw [find?_eq_none _ hx]

/-- The cell of a piece's own index `y` is the column's cell `y + 2^low · fixed`. -/
private theorem restrict_read (L : PLayout μ ι κ) (q : Column μ) (c : ι) (p : LPiece μ (κ c))
    (hp : p ∈ L.pieces c) :
    p.cube.restrict (CMlPolynomialEval.map (algebraMap K E) (L.read q c).values) =
      CMlPolynomialEval.map (algebraMap K E)
        (Layout.readWith (ι := Unit) (κ := fun _ ↦ p.cube.low) (fun _ ↦ p.lift) q ()).values := by
  apply Vector.ext
  intro y hy
  have hx : y + 2 ^ p.cube.low * p.cube.fixed.val < 2 ^ κ c := by
    have h1 := cubeIndex_lt hy p.cube.fixed
    rwa [p.cube.split] at h1
  have hmem : p.cube.Mem ⟨y + 2 ^ p.cube.low * p.cube.fixed.val, hx⟩ := by
    show (y + 2 ^ p.cube.low * p.cube.fixed.val) / 2 ^ p.cube.low = p.cube.fixed.val
    rw [Nat.add_mul_div_left _ _ (Nat.two_pow_pos _), Nat.div_eq_of_lt hy, zero_add]
  simp only [SubCube.restrict, slice_getElem_nat _ _ hy, Vector.getElem_cast,
    CMlPolynomialEval.map, Vector.getElem_map, read, Layout.readWith, Vector.getElem_ofFn]
  rw [find?_eq_some _ (L.disjoint c) p hp hmem]
  have he : (⟨(y + 2 ^ p.cube.low * p.cube.fixed.val) % 2 ^ p.cube.low,
      Nat.mod_lt _ (Nat.two_pow_pos _)⟩ : Fin (2 ^ p.cube.low)) = ⟨y, hy⟩ :=
    Fin.ext (by simp only; rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hy])
  simp only [LPiece.cell, lowIndex]
  rw [he]

/-- **The reading law in pieces**: column `c`'s extension at `z` is the sum over its pieces of
the piece's weight at `z` times the stack's extension at the piece's lift of `z`'s low
coordinates. -/
theorem read_eval (L : PLayout μ ι κ) (q : Column μ) (c : ι) (z : Vector E (κ c)) :
    eval₂Mle (L.read q c).values (algebraMap K E) z =
      ((L.pieces c).map fun p ↦
        p.cube.weight z * eval₂Mle q.values (algebraMap K E) (p.lift (p.cube.lowPoint z))).sum := by
  unfold eval₂Mle
  rw [evalMle_pieces _ ((L.pieces c).map LPiece.cube) (List.pairwise_map.mpr (L.disjoint c)) ?_ z,
    List.map_map]
  · refine congrArg List.sum (List.map_congr_left fun p hp ↦ ?_)
    simp only [Function.comp_apply]
    rw [restrict_read L q c p hp]
    exact congrArg (p.cube.weight z * ·) (p.read_eval q (p.cube.lowPoint z))
  · intro i hi
    have hn : ∀ p ∈ L.pieces c, ¬ p.cube.Mem i := fun p hp ↦
      hi p.cube (List.mem_map_of_mem hp)
    simp only [CMlPolynomialEval.map, read, Fin.getElem_fin, Vector.getElem_map,
      Vector.getElem_ofFn, Fin.eta]
    rw [find?_eq_none _ hn, map_zero]

end PLayout

/-! ## A layout as one piece per column -/

/-- A layout as a layout in pieces: one piece per column, the whole cube, at the layout's lift. -/
def Layout.toPLayout {μ : ℕ} {ι : Type} {κ : ι → ℕ} (L : Layout μ ι κ) : PLayout μ ι κ where
  pieces c := [⟨SubCube.whole (κ c), L.extend c, fun q z ↦ L.read_eval q c z⟩]
  disjoint _ := List.pairwise_singleton _ _

/-- A layout and its pieces read the same columns. -/
theorem Layout.toPLayout_read {μ : ℕ} {ι : Type} {κ : ι → ℕ} (L : Layout μ ι κ) (q : Column μ)
    (c : ι) : L.toPLayout.read q c = L.read q c := by
  unfold PLayout.read Layout.read Layout.readWith
  congr 1
  apply Vector.ext
  intro x hx
  simp only [Vector.getElem_ofFn, Layout.toPLayout]
  rw [List.find?_cons_of_pos (by simpa using SubCube.mem_whole (k := κ c) ⟨x, hx⟩)]
  simp only [LPiece.cell, PLayout.lowIndex, SubCube.whole]
  congr 4
  exact Fin.ext (Nat.mod_eq_of_lt hx)

end
end LeanVM.Protocol
