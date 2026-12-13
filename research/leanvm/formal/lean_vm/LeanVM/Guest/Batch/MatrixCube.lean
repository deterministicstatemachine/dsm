/-
  LeanVM.Guest.Batch.MatrixCube

  Groundwork for `BatchingMatrixSound`: the matrix batch's cube sums factor over rows and columns,
  and `matrixValues` is the multilinear extension of the matrix table.
-/

module

public import LeanVM.Guest.Batch.Blake3Lin
public import LeanVM.Guest.Batch.MatrixTie
public import LeanVM.Guest.Batch.Bytecode

/-!
# The matrix batch's cube sums

The matrix batch sums, over the cube of `2 · blake3R1csLogSize` coordinates (the rows' low, the
columns' high: a point's first `blake3R1csLogSize` coordinates are the row's), the matrices'
multilinear extensions times the batched weights. A table of `2^(a + b)` entries indexed
`r + 2^a · c` (`matTable`) is a matrix's, row `r` and column `c`.

* `sum_range_two_pow_add`: a sum over `2^(a + b)` indices is a double sum over rows and columns.
* `sum_cube_tensor` (**the cube-sum factorization**): against a weight that is a row weight's
  extension at the row coordinates times a column weight's at the column coordinates (a fresh
  Flock claim's `U(r) · W(c)`, `matrixBatchedWeights`), the cube sum of a table's extension is the
  double sum `Σ_(r, c) t[r + 2^a c] · U[r] · W[c]`.
* `sum_cube_eqEval_split`: against the equality weight at a point, split into its row and column
  parts as `matrixBatchedWeights` writes it for a carried claim, the cube sum is the table's
  extension at the point.
* `multilinearEval_matTable`: a matrix table's extension at a point is the double sum of its
  entries against the row and column equality weights.
* `multilinearEval_rows_eq_matTable`: the walk on the column coordinates' equality weights
  (`blake3RowValues`, by `getD_blake3RowValues_fst` and `_snd` a matrix applied to them), read at
  the row coordinates, is the matrix table's extension at the point (`tableA0`, `tableB0`): the
  step `matrixValues`' two halves take.

Not here yet: `matrixValues p` rewritten to its pair's projections (unfolding its `let (left,
right) := blake3RowValues …` lets the kernel reduce the match, which evaluates `blake3RowValues`
and runs out of recursion depth; a kernel-safe unfolding is still to be found), the batched claim's
identity over all children (the cube sum of the batched polynomial is the claims' true values'
combination), the matrix batch's doom spec and its random-permutation accounting, the rest of
`BatchingMatrixSound`.
-/

namespace LeanVM.Guest.Batch.Lin

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol.Verifier LeanVM.Protocol.EndToEnd
open LeanVM.Protocol.Whir.Complete LeanVM.Node Finset

@[expose] public section

/-- **A sum over `2^(a + b)` indices, by rows and columns**: index `r + 2^a · c`. -/
theorem sum_range_two_pow_add (a b : ℕ) (f : ℕ → E) :
    ∑ i ∈ range (2 ^ (a + b)), f i = ∑ c ∈ range (2 ^ b), ∑ r ∈ range (2 ^ a), f (r + 2 ^ a * c) := by
  rw [pow_add, mul_comm, sum_range_mul_blocks]
  refine sum_congr rfl fun c _ ↦ sum_congr rfl fun r _ ↦ ?_
  congr 1
  ring

/-- The table of a matrix `T`, `2^a` rows and `2^b` columns: entry `r + 2^a · c` is `T r c`. -/
def matTable (a b : ℕ) (T : ℕ → ℕ → E) : List E :=
  (List.range (2 ^ (a + b))).map fun i ↦ T (i % 2 ^ a) (i / 2 ^ a)

theorem length_matTable (a b : ℕ) (T : ℕ → ℕ → E) : (matTable a b T).length = 2 ^ (a + b) := by
  simp [matTable]

theorem getD_matTable (a b : ℕ) (T : ℕ → ℕ → E) {r c : ℕ} (hr : r < 2 ^ a) (hc : c < 2 ^ b) :
    (matTable a b T).getD (r + 2 ^ a * c) 0 = T r c := by
  have hi : r + 2 ^ a * c < 2 ^ (a + b) := by
    rw [pow_add]
    nlinarith
  have hpos : 0 < 2 ^ a := Nat.two_pow_pos a
  have hmod : (r + 2 ^ a * c) % 2 ^ a = r := by
    rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hr]
  have hdiv : (r + 2 ^ a * c) / 2 ^ a = c := by
    rw [Nat.add_mul_div_left _ _ hpos, Nat.div_eq_of_lt hr, zero_add]
  simp only [matTable, List.getD_eq_getElem?_getD, List.getElem?_map,
    List.getElem?_range hi, Option.map_some, Option.getD_some, hmod, hdiv]

/-- A cube point of `a + b` coordinates, row `r` and column `c`: its first `a` coordinates are
`r`'s point, the rest `c`'s. -/
theorem take_boolPoint_add {a b r c : ℕ} (hr : r < 2 ^ a) :
    (boolPoint (a + b) (r + 2 ^ a * c)).take a = boolPoint a r := by
  rw [boolPoint_add a b r c hr, List.take_left' (length_boolPoint a r)]

theorem drop_boolPoint_add {a b r c : ℕ} (hr : r < 2 ^ a) :
    (boolPoint (a + b) (r + 2 ^ a * c)).drop a = boolPoint b c := by
  rw [boolPoint_add a b r c hr, List.drop_left' (length_boolPoint a r)]

/-- **The cube-sum factorization**: against the row weights' extension at the row coordinates
times the column weights' at the column coordinates, the cube sum of a table's extension is the
double sum of its entries times the row and column weights. -/
theorem sum_cube_tensor {a b : ℕ} {t U W : List E} (ht : t.length = 2 ^ (a + b))
    (hU : U.length = 2 ^ a) (hW : W.length = 2 ^ b) :
    ∑ y ∈ range (2 ^ (a + b)),
        multilinearEval t (boolPoint (a + b) y) *
          (multilinearEval U ((boolPoint (a + b) y).take a) *
            multilinearEval W ((boolPoint (a + b) y).drop a)) =
      ∑ c ∈ range (2 ^ b), ∑ r ∈ range (2 ^ a),
        t.getD (r + 2 ^ a * c) 0 * (U.getD r 0 * W.getD c 0) := by
  rw [sum_range_two_pow_add]
  refine sum_congr rfl fun c hc ↦ sum_congr rfl fun r hr ↦ ?_
  have hr' : r < 2 ^ a := mem_range.mp hr
  have hc' : c < 2 ^ b := mem_range.mp hc
  have hi : r + 2 ^ a * c < 2 ^ (a + b) := by
    rw [pow_add]
    nlinarith
  rw [take_boolPoint_add hr', drop_boolPoint_add hr',
    LeanVM.Protocol.EndToEnd.Complete.multilinearEval_boolPoint_getD (a + b) t _ ht hi,
    LeanVM.Protocol.EndToEnd.Complete.multilinearEval_boolPoint_getD a U r hU hr',
    LeanVM.Protocol.EndToEnd.Complete.multilinearEval_boolPoint_getD b W c hW hc']

/-- **A carried claim's weight**: against the equality weight at `p`, its row part at the row
coordinates times its column part at the column coordinates (`matrixBatchedWeights`' carried
term), the cube sum of a table's extension is its extension at `p`. -/
theorem sum_cube_eqEval_split {a b : ℕ} {t p : List E} (ht : t.length = 2 ^ (a + b))
    (hp : p.length = a + b) :
    ∑ y ∈ range (2 ^ (a + b)),
        multilinearEval t (boolPoint (a + b) y) *
          (eqEval (p.take a) ((boolPoint (a + b) y).take a) *
            eqEval (p.drop a) ((boolPoint (a + b) y).drop a)) =
      multilinearEval t p := by
  rw [← sum_cube_mul_eqEval ht hp]
  refine sum_congr rfl fun y _ ↦ ?_
  congr 1
  rw [← eqEval_append _ _ _ _ (by simp [length_boolPoint, hp]), List.take_append_drop,
    List.take_append_drop]

/-- **A matrix table's extension at a point**: the double sum of its entries against the row
coordinates' and the column coordinates' equality weights. -/
theorem multilinearEval_matTable (a b : ℕ) (T : ℕ → ℕ → E) {p : List E} (hp : p.length = a + b) :
    multilinearEval (matTable a b T) p =
      ∑ c ∈ range (2 ^ b), ∑ r ∈ range (2 ^ a),
        T r c * (eqEval (boolPoint a r) (p.take a) * eqEval (boolPoint b c) (p.drop a)) := by
  rw [multilinearEval_eq_sum (a + b) _ p (length_matTable a b T) hp, sum_range_two_pow_add]
  refine sum_congr rfl fun c hc ↦ sum_congr rfl fun r hr ↦ ?_
  have hr' : r < 2 ^ a := mem_range.mp hr
  rw [getD_matTable a b T hr' (mem_range.mp hc), boolPoint_add a b r c hr',
    ← eqEval_append _ _ _ _ (by simp [length_boolPoint, hp]), List.take_append_drop]

/-- `A₀`'s table, `2^blake3R1csLogSize` rows and columns. -/
noncomputable def tableA0 : List E := matTable blake3R1csLogSize blake3R1csLogSize matA0

/-- `B₀`'s table. -/
noncomputable def tableB0 : List E := matTable blake3R1csLogSize blake3R1csLogSize matB0

/-- The walk on the equality weights at the column coordinates, read at the row coordinates, is
the matrix table's extension: the step shared by `matrixValues`' two halves. -/
theorem multilinearEval_rows_eq_matTable {T : ℕ → ℕ → E} {left : Array E}
    (hleft : left.size = 2 ^ blake3R1csLogSize) {p : List E}
    (hp : p.length = 2 * blake3R1csLogSize)
    (hT : ∀ r, left.getD r 0 = ∑ c ∈ range (2 ^ blake3R1csLogSize),
      T r c * (eqKernel (p.drop blake3R1csLogSize)).toArray.getD c 0) :
    multilinearEval left.toList (p.take blake3R1csLogSize) =
      multilinearEval (matTable blake3R1csLogSize blake3R1csLogSize T) p := by
  have hp' : p.length = blake3R1csLogSize + blake3R1csLogSize := by rw [hp]; ring
  have htake : (p.take blake3R1csLogSize).length = blake3R1csLogSize := by
    simp [hp']
  have hdrop : (p.drop blake3R1csLogSize).length = blake3R1csLogSize := by
    simp [hp']
  rw [multilinearEval_matTable _ _ T hp',
    multilinearEval_eq_sum blake3R1csLogSize _ _ (by rw [Array.length_toList, hleft]) htake,
    sum_comm]
  refine sum_congr rfl fun r hr ↦ ?_
  have hr' : r < 2 ^ blake3R1csLogSize := mem_range.mp hr
  rw [show left.toList.getD r 0 = left.getD r 0 by
      simp [List.getD_eq_getElem?_getD, Array.getD_eq_getD_getElem?],
    hT r, sum_mul]
  refine sum_congr rfl fun c hc ↦ ?_
  have hc' : c < 2 ^ (p.drop blake3R1csLogSize).length := by
    rw [hdrop]; exact mem_range.mp hc
  rw [show (eqKernel (p.drop blake3R1csLogSize)).toArray.getD c 0 =
      (eqKernel (p.drop blake3R1csLogSize)).getD c 0 by
      simp [List.getD_eq_getElem?_getD, Array.getD_eq_getD_getElem?],
    getD_eqKernel _ c hc', hdrop, eqEval_comm (boolPoint blake3R1csLogSize r)]
  ring

end

end LeanVM.Guest.Batch.Lin
