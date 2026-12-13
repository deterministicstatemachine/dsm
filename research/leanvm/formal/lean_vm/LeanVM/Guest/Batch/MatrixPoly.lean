/-
  LeanVM.Guest.Batch.MatrixPoly

  The matrix batch's sumcheck polynomial: `matrixValues` as the matrix tables' extensions, the
  cube sum of the batched polynomial as the claims' true combination, its degree along each
  coordinate, and the gaps' power combination.
-/

module

public import LeanVM.Guest.Batch.MatrixCube
public import LeanVM.Protocol.ToCompPoly.PowerBatching
public import Statement.LeanVmGuestCompleteness

/-!
# The matrix batch's polynomial

The matrix batch (`batchingAfterChildren`'s second half, `matrix_batch`,
`crates/aggregation/src/deferred.rs`) squeezes one challenge `λ_m` and combines child `t`'s fresh
Flock claim with `λ_m^(3t)` and its carried `A0` and `B0` values with `λ_m^(3t+1)` and
`λ_m^(3t+2)` (`matrixBatchedClaim`); its sumcheck runs over the cube of
`2 · blake3R1csLogSize` coordinates on `matrixPoly`: `A0`'s and `B0`'s extensions (`tableA0`,
`tableB0`) times the batched weights (`matrixBatchedWeights`).

* `matrixValues_eq`, `matrixValues_eq_match`: `matrixValues` reads its pair by projections (the
  definition), the same value as the pair pattern it was written with before (by cases).
* `matrixValues_eq_tables`: at a point of `2 · blake3R1csLogSize` coordinates, `matrixValues` is
  the two matrix tables' extensions.
* `cubeSum_matrixPoly` (**the batched identity**): for children of the bytecode's shapes, the cube
  sum of `matrixPoly` is the claims' true combination `matTrueAt 0` (each fresh claim's bilinear
  form, each carried claim's `matrixValues`).
* `matrixPoly_quadraticIn`: `matrixPoly` is quadratic along each coordinate.
* `matrixBatchedClaim_sub`: the batched claim less the true combination is the gaps' power batch at
  `λ_m`, a polynomial of degree below `3n`; `lamM_bad_card`: with a nonzero gap it vanishes at no
  more than `3n - 1` values of `λ_m`.
-/

namespace LeanVM.Guest.Batch

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol.Verifier LeanVM.Protocol.EndToEnd
open LeanVM.Protocol.Whir.Complete LeanVM.Node Finset

@[expose] public section

/-! ## `matrixValues` -/

/-- `matrixValues` unfolded: the walk's two tables by projections. -/
theorem matrixValues_eq (point : List E) :
    matrixValues point =
      (multilinearEval (blake3RowValues (eqKernel (point.drop blake3R1csLogSize)).toArray).1.toList
          (point.take blake3R1csLogSize),
        multilinearEval (blake3RowValues (eqKernel (point.drop blake3R1csLogSize)).toArray).2.toList
          (point.take blake3R1csLogSize)) := rfl

/-- **The same function as the pair pattern**: `matrixValues` read through the pattern
`let (left, right) := blake3RowValues …`, its earlier text. -/
theorem matrixValues_eq_match (point : List E) :
    matrixValues point =
      (match blake3RowValues (eqKernel (point.drop blake3R1csLogSize)).toArray with
        | (left, right) => (multilinearEval left.toList (point.take blake3R1csLogSize),
            multilinearEval right.toList (point.take blake3R1csLogSize))) := by
  have h : ∀ v : Array E × Array E,
      (multilinearEval v.1.toList (point.take blake3R1csLogSize),
          multilinearEval v.2.toList (point.take blake3R1csLogSize)) =
        (match v with
          | (left, right) => (multilinearEval left.toList (point.take blake3R1csLogSize),
              multilinearEval right.toList (point.take blake3R1csLogSize))) :=
    fun ⟨_, _⟩ ↦ rfl
  exact (matrixValues_eq point).trans (h _)

/-- `A₀`'s table has `2^(2 · blake3R1csLogSize)` entries. -/
theorem length_tableA0 : Lin.tableA0.length = 2 ^ (2 * blake3R1csLogSize) := by
  rw [two_mul]; exact Lin.length_matTable _ _ _

/-- `B₀`'s table has `2^(2 · blake3R1csLogSize)` entries. -/
theorem length_tableB0 : Lin.tableB0.length = 2 ^ (2 * blake3R1csLogSize) := by
  rw [two_mul]; exact Lin.length_matTable _ _ _

/-- **`matrixValues` is the matrix tables' extensions** at a point of `2 · blake3R1csLogSize`
coordinates. -/
theorem matrixValues_eq_tables {p : List E} (hp : p.length = 2 * blake3R1csLogSize) :
    matrixValues p = (multilinearEval Lin.tableA0 p, multilinearEval Lin.tableB0 p) := by
  have hw : (eqKernel (p.drop blake3R1csLogSize)).toArray.size = 2 ^ blake3R1csLogSize := by
    rw [List.size_toArray, length_eqKernel, List.length_drop, hp,
      show 2 * blake3R1csLogSize - blake3R1csLogSize = blake3R1csLogSize by omega]
  have hs := LeanVM.Node.size_blake3RowValues (eqKernel (p.drop blake3R1csLogSize)).toArray
  rw [matrixValues_eq]
  refine Prod.ext ?_ ?_
  · exact Lin.multilinearEval_rows_eq_matTable hs.1 hp fun r ↦
      Lin.getD_blake3RowValues_fst _ hw r
  · exact Lin.multilinearEval_rows_eq_matTable hs.2 hp fun r ↦
      Lin.getD_blake3RowValues_snd _ hw r

/-! ## The weights, the polynomial and the true combination -/

/-- `matrixBatchedWeights` with the children's indices from `k`. -/
def matWeightsAt (k : ℕ) (children : List ChildClaims) (challenge : E)
    (rowPoint columnPoint : List E) : E × E :=
  let terms := (children.zipIdx k).map fun (child, t) ↦
    let power := challenge ^ (3 * t)
    let fresh := multilinearEval child.freshFlock.rowWeights rowPoint *
      multilinearEval child.freshFlock.columnWeights columnPoint
    let carried := eqEval (child.carriedMatrix.point.take blake3R1csLogSize) rowPoint *
      eqEval (child.carriedMatrix.point.drop blake3R1csLogSize) columnPoint
    (power * fresh + power * challenge * carried,
      power * child.freshFlock.alpha * fresh + power * challenge * challenge * carried)
  (sumE (terms.map (·.1)), sumE (terms.map (·.2)))

theorem matWeightsAt_zero (children : List ChildClaims) (challenge : E)
    (rowPoint columnPoint : List E) :
    matWeightsAt 0 children challenge rowPoint columnPoint =
      matrixBatchedWeights children challenge rowPoint columnPoint := rfl

/-- The matrix batch's polynomial with the children's indices from `k`. -/
noncomputable def matrixPolyAt (k : ℕ) (children : List ChildClaims) (challenge : E) (y : List E) : E :=
  multilinearEval Lin.tableA0 y *
      (matWeightsAt k children challenge (y.take blake3R1csLogSize)
        (y.drop blake3R1csLogSize)).1 +
    multilinearEval Lin.tableB0 y *
      (matWeightsAt k children challenge (y.take blake3R1csLogSize)
        (y.drop blake3R1csLogSize)).2

/-- **The polynomial the matrix batch sums**: `A0`'s extension times the batched `A0` weight plus
`B0`'s times the batched `B0` weight. -/
noncomputable def matrixPoly (children : List ChildClaims) (challenge : E) : List E → E :=
  matrixPolyAt 0 children challenge

/-- At a full point the polynomial is `matrixValues`' two values against the batched weights,
the terminal the matrix batch checks. -/
theorem matrixPoly_eq_values (children : List ChildClaims) (challenge : E) {r : List E}
    (hr : r.length = 2 * blake3R1csLogSize) :
    matrixPoly children challenge r =
      (matrixValues r).1 * (matrixBatchedWeights children challenge (r.take blake3R1csLogSize)
          (r.drop blake3R1csLogSize)).1 +
        (matrixValues r).2 * (matrixBatchedWeights children challenge
          (r.take blake3R1csLogSize) (r.drop blake3R1csLogSize)).2 := by
  rw [matrixValues_eq_tables hr]
  rfl

/-- The claims' true combination with the children's indices from `k`: each fresh claim's
bilinear form, each carried claim's `matrixValues`. -/
def matTrueAt (k : ℕ) (children : List ChildClaims) (challenge : E) : E :=
  sumE ((children.zipIdx k).map fun (child, t) ↦
    challenge ^ (3 * t) * (child.freshFlock.matrixForm +
      challenge * ((matrixValues child.carriedMatrix.point).1 +
        challenge * (matrixValues child.carriedMatrix.point).2)))

/-- The batched claim with the children's indices from `k`. -/
def matClaimAt (k : ℕ) (children : List ChildClaims) (challenge : E) : E :=
  sumE ((children.zipIdx k).map fun (child, t) ↦
    challenge ^ (3 * t) * (child.freshFlock.matrix +
      challenge * (child.carriedMatrix.a + challenge * child.carriedMatrix.b)))

theorem matClaimAt_zero (children : List ChildClaims) (challenge : E) :
    matClaimAt 0 children challenge = matrixBatchedClaim children challenge := rfl

/-! ## The cube sum -/

/-- A fresh claim's row weights: `2^blake3R1csLogSize` of them. -/
theorem length_rowWeights {F : FreshFlockClaim} (hz : F.zchi.length = flockNumLincheckRounds) :
    F.rowWeights.length = 2 ^ blake3R1csLogSize := by
  rw [FreshFlockClaim.rowWeights,
    LeanVM.Node.length_flatMap_const _ (2 ^ flockKSkip) (fun x ↦ by
      rw [List.length_map, length_flockLagrangeWeights]),
    length_eqKernel, hz, ← pow_add]
  rfl

/-- A fresh claim's column weights: `2^blake3R1csLogSize` of them. -/
theorem length_columnWeights {F : FreshFlockClaim} (hrs : F.rs.length = flockNumLincheckRounds) :
    F.columnWeights.length = 2 ^ blake3R1csLogSize := by
  rw [FreshFlockClaim.columnWeights, Array.length_toList, flockSliceColumns, Array.size_ofFn,
    List.size_toArray, length_eqKernel, List.length_reverse, hrs]
  rfl

/-- The table of `A₀`, read at row `r` and column `c`. -/
theorem getD_tableA0 {r c : ℕ} (hr : r < 2 ^ blake3R1csLogSize) (hc : c < 2 ^ blake3R1csLogSize) :
    Lin.tableA0.getD (r + 2 ^ blake3R1csLogSize * c) 0 = Lin.matA0 r c :=
  Lin.getD_matTable _ _ _ hr hc

theorem getD_tableB0 {r c : ℕ} (hr : r < 2 ^ blake3R1csLogSize) (hc : c < 2 ^ blake3R1csLogSize) :
    Lin.tableB0.getD (r + 2 ^ blake3R1csLogSize * c) 0 = Lin.matB0 r c :=
  Lin.getD_matTable _ _ _ hr hc

/-- Two arrays' entries, added with a weight, read through their lists' `zipWith` (stated over any
arrays, so the kernel never unfolds the arrays it is applied to). -/
theorem getD_zipWith_add (a b : Array E) (α : E) {r : ℕ} (ha : r < a.size) (hb : r < b.size) :
    (List.zipWith (fun x y ↦ x + α * y) a.toList b.toList).getD r 0 =
      a.getD r 0 + α * b.getD r 0 := by
  simp only [List.getD_eq_getElem?_getD, List.getElem?_zipWith, Array.getElem?_toList,
    Array.getD_eq_getD_getElem?, Array.getElem?_eq_getElem ha, Array.getElem?_eq_getElem hb,
    Option.getD_some]

/-- **A fresh claim's bilinear form as a cube sum**: against its row weights' extension at the
row coordinates times its column weights' at the column coordinates, `A0`'s table plus `α` times
`B0`'s. -/
theorem cube_fresh {F : FreshFlockClaim} (hU : F.rowWeights.length = 2 ^ blake3R1csLogSize)
    (hW : F.columnWeights.length = 2 ^ blake3R1csLogSize) :
    ∑ y ∈ range (2 ^ (2 * blake3R1csLogSize)),
        multilinearEval Lin.tableA0 (boolPoint (2 * blake3R1csLogSize) y) *
          (multilinearEval F.rowWeights
              ((boolPoint (2 * blake3R1csLogSize) y).take blake3R1csLogSize) *
            multilinearEval F.columnWeights
              ((boolPoint (2 * blake3R1csLogSize) y).drop blake3R1csLogSize)) +
      F.alpha * ∑ y ∈ range (2 ^ (2 * blake3R1csLogSize)),
        multilinearEval Lin.tableB0 (boolPoint (2 * blake3R1csLogSize) y) *
          (multilinearEval F.rowWeights
              ((boolPoint (2 * blake3R1csLogSize) y).take blake3R1csLogSize) *
            multilinearEval F.columnWeights
              ((boolPoint (2 * blake3R1csLogSize) y).drop blake3R1csLogSize)) =
      F.matrixForm := by
  have hA := length_tableA0
  have hB := length_tableB0
  rw [two_mul] at hA hB ⊢
  rw [Lin.sum_cube_tensor hA hU hW, Lin.sum_cube_tensor hB hU hW]
  have hsz := LeanVM.Node.size_blake3RowValues F.columnWeights.toArray
  have hWs : F.columnWeights.toArray.size = 2 ^ blake3R1csLogSize := by
    rw [List.size_toArray, hW]
  have hWc : ∀ c, F.columnWeights.toArray.getD c 0 = F.columnWeights.getD c 0 := fun c ↦ by
    simp [List.getD_eq_getElem?_getD, Array.getD_eq_getD_getElem?]
  have hLA : ∑ c ∈ range (2 ^ blake3R1csLogSize), ∑ r ∈ range (2 ^ blake3R1csLogSize),
        Lin.tableA0.getD (r + 2 ^ blake3R1csLogSize * c) 0 *
          (F.rowWeights.getD r 0 * F.columnWeights.getD c 0) =
      ∑ r ∈ range (2 ^ blake3R1csLogSize), ∑ c ∈ range (2 ^ blake3R1csLogSize),
        Lin.matA0 r c * (F.rowWeights.getD r 0 * F.columnWeights.getD c 0) := by
    rw [Finset.sum_comm]
    exact Finset.sum_congr rfl fun r hr ↦ Finset.sum_congr rfl fun c hc ↦ by
      rw [getD_tableA0 (mem_range.mp hr) (mem_range.mp hc)]
  have hLB : ∑ c ∈ range (2 ^ blake3R1csLogSize), ∑ r ∈ range (2 ^ blake3R1csLogSize),
        Lin.tableB0.getD (r + 2 ^ blake3R1csLogSize * c) 0 *
          (F.rowWeights.getD r 0 * F.columnWeights.getD c 0) =
      ∑ r ∈ range (2 ^ blake3R1csLogSize), ∑ c ∈ range (2 ^ blake3R1csLogSize),
        Lin.matB0 r c * (F.rowWeights.getD r 0 * F.columnWeights.getD c 0) := by
    rw [Finset.sum_comm]
    exact Finset.sum_congr rfl fun r hr ↦ Finset.sum_congr rfl fun c hc ↦ by
      rw [getD_tableB0 (mem_range.mp hr) (mem_range.mp hc)]
  rw [hLA, hLB, matrixForm_eq, dot_eq_sum _ _ (by
    rw [hU, List.length_zipWith, Array.length_toList, Array.length_toList, hsz.1, hsz.2,
      Nat.min_self]), hU, Finset.mul_sum, ← Finset.sum_add_distrib]
  refine Finset.sum_congr rfl fun r hr ↦ ?_
  have hr' : r < 2 ^ blake3R1csLogSize := mem_range.mp hr
  have hz : (List.zipWith (fun a b ↦ a + F.alpha * b)
        (blake3RowValues F.columnWeights.toArray).1.toList
        (blake3RowValues F.columnWeights.toArray).2.toList).getD r 0 =
      (blake3RowValues F.columnWeights.toArray).1.getD r 0 +
        F.alpha * (blake3RowValues F.columnWeights.toArray).2.getD r 0 :=
    getD_zipWith_add _ _ _ (by rw [hsz.1]; exact hr') (by rw [hsz.2]; exact hr')
  rw [hz, Lin.getD_blake3RowValues_fst _ hWs r, Lin.getD_blake3RowValues_snd _ hWs r]
  simp only [hWc, mul_add, Finset.mul_sum, ← Finset.sum_add_distrib]
  exact Finset.sum_congr rfl fun c _ ↦ by ring

/-- **A carried claim's weight on `A0`**: the cube sum against the equality weight at its point is
`matrixValues`' first value there. -/
theorem cube_carriedA {p : List E} (hp : p.length = 2 * blake3R1csLogSize) :
    ∑ y ∈ range (2 ^ (2 * blake3R1csLogSize)),
        multilinearEval Lin.tableA0 (boolPoint (2 * blake3R1csLogSize) y) *
          (eqEval (p.take blake3R1csLogSize)
              ((boolPoint (2 * blake3R1csLogSize) y).take blake3R1csLogSize) *
            eqEval (p.drop blake3R1csLogSize)
              ((boolPoint (2 * blake3R1csLogSize) y).drop blake3R1csLogSize)) =
      (matrixValues p).1 := by
  rw [matrixValues_eq_tables hp]
  dsimp only
  have hA := length_tableA0
  rw [two_mul] at hA hp ⊢
  exact Lin.sum_cube_eqEval_split hA hp

/-- A carried claim's weight on `B0`. -/
theorem cube_carriedB {p : List E} (hp : p.length = 2 * blake3R1csLogSize) :
    ∑ y ∈ range (2 ^ (2 * blake3R1csLogSize)),
        multilinearEval Lin.tableB0 (boolPoint (2 * blake3R1csLogSize) y) *
          (eqEval (p.take blake3R1csLogSize)
              ((boolPoint (2 * blake3R1csLogSize) y).take blake3R1csLogSize) *
            eqEval (p.drop blake3R1csLogSize)
              ((boolPoint (2 * blake3R1csLogSize) y).drop blake3R1csLogSize)) =
      (matrixValues p).2 := by
  rw [matrixValues_eq_tables hp]
  dsimp only
  have hB := length_tableB0
  rw [two_mul] at hB hp ⊢
  exact Lin.sum_cube_eqEval_split hB hp

/-- One child's terms: the cube sum of its part of the polynomial is its part of the true
combination. -/
theorem cube_child {bytecode : List K} {c : ChildClaims} (hc : ChildHasBytecodeShape bytecode c)
    (challenge : E) (t : ℕ) :
    ∑ y ∈ range (2 ^ (2 * blake3R1csLogSize)),
        (multilinearEval Lin.tableA0 (boolPoint (2 * blake3R1csLogSize) y) *
            (challenge ^ (3 * t) *
                (multilinearEval c.freshFlock.rowWeights
                    ((boolPoint (2 * blake3R1csLogSize) y).take blake3R1csLogSize) *
                  multilinearEval c.freshFlock.columnWeights
                    ((boolPoint (2 * blake3R1csLogSize) y).drop blake3R1csLogSize)) +
              challenge ^ (3 * t) * challenge *
                (eqEval (c.carriedMatrix.point.take blake3R1csLogSize)
                    ((boolPoint (2 * blake3R1csLogSize) y).take blake3R1csLogSize) *
                  eqEval (c.carriedMatrix.point.drop blake3R1csLogSize)
                    ((boolPoint (2 * blake3R1csLogSize) y).drop blake3R1csLogSize))) +
          multilinearEval Lin.tableB0 (boolPoint (2 * blake3R1csLogSize) y) *
            (challenge ^ (3 * t) * c.freshFlock.alpha *
                (multilinearEval c.freshFlock.rowWeights
                    ((boolPoint (2 * blake3R1csLogSize) y).take blake3R1csLogSize) *
                  multilinearEval c.freshFlock.columnWeights
                    ((boolPoint (2 * blake3R1csLogSize) y).drop blake3R1csLogSize)) +
              challenge ^ (3 * t) * challenge * challenge *
                (eqEval (c.carriedMatrix.point.take blake3R1csLogSize)
                    ((boolPoint (2 * blake3R1csLogSize) y).take blake3R1csLogSize) *
                  eqEval (c.carriedMatrix.point.drop blake3R1csLogSize)
                    ((boolPoint (2 * blake3R1csLogSize) y).drop blake3R1csLogSize)))) =
      challenge ^ (3 * t) * (c.freshFlock.matrixForm +
        challenge * ((matrixValues c.carriedMatrix.point).1 +
          challenge * (matrixValues c.carriedMatrix.point).2)) := by
  obtain ⟨-, -, hz, hrs, -, hp⟩ := hc
  rw [← cube_fresh (length_rowWeights hz) (length_columnWeights hrs), ← cube_carriedA hp,
    ← cube_carriedB hp]
  simp only [mul_add, Finset.mul_sum, ← Finset.sum_add_distrib]
  refine Finset.sum_congr rfl fun y _ ↦ ?_
  ring

/-- **The cube sum of the polynomial**, children's indices from `k`: their true combination. -/
theorem cubeSum_matrixPolyAt {bytecode : List K} (challenge : E) :
    ∀ (k : ℕ) (cs : List ChildClaims), (∀ c ∈ cs, ChildHasBytecodeShape bytecode c) →
      ∑ y ∈ range (2 ^ (2 * blake3R1csLogSize)),
          matrixPolyAt k cs challenge (boolPoint (2 * blake3R1csLogSize) y) =
        matTrueAt k cs challenge
  | k, [], _ => by simp [matrixPolyAt, matWeightsAt, matTrueAt, sumE]
  | k, c :: cs, hs => by
    have ih := cubeSum_matrixPolyAt challenge (k + 1) cs
      (fun c' h ↦ hs c' (List.mem_cons_of_mem _ h))
    have hc := cube_child (hs c List.mem_cons_self) challenge k
    simp only [matrixPolyAt, matWeightsAt, matTrueAt, List.zipIdx_cons, List.map_cons, sumE_eq,
      List.sum_cons] at ih ⊢
    rw [← ih, ← hc, ← Finset.sum_add_distrib]
    refine Finset.sum_congr rfl fun y _ ↦ ?_
    ring

/-- **The batched identity**: for children of the bytecode's shapes, the cube sum of the matrix
batch's polynomial is the claims' true combination. -/
theorem cubeSum_matrixPoly {bytecode : List K} {cs : List ChildClaims}
    (hs : ∀ c ∈ cs, ChildHasBytecodeShape bytecode c) (challenge : E) :
    cubeSum (2 * blake3R1csLogSize) (matrixPoly cs challenge) [] = matTrueAt 0 cs challenge := by
  simp only [cubeSum, List.length_nil, Nat.sub_zero, List.nil_append]
  exact cubeSum_matrixPolyAt challenge 0 cs hs

/-! ## The polynomial is quadratic along each coordinate -/

/-- A product of a multilinear function of the first `a` coordinates and one of the rest is
multilinear. -/
theorem multilinear_split {a b : ℕ} {g h : List E → E} (hg : Multilinear a g)
    (hh : Multilinear b h) : Multilinear (a + b) fun y ↦ g (y.take a) * h (y.drop a) := by
  intro pre post hlen x
  by_cases hp : pre.length < a
  · obtain ⟨m, hm⟩ : ∃ m, a - pre.length = m + 1 := ⟨a - pre.length - 1, by omega⟩
    have ht : ∀ z : E, (pre ++ z :: post).take a = pre ++ z :: post.take m := fun z ↦ by
      rw [List.take_append, List.take_of_length_le (by omega), hm, List.take_succ_cons]
    have hd : ∀ z : E, (pre ++ z :: post).drop a = post.drop m := fun z ↦ by
      rw [List.drop_append, List.drop_of_length_le (by omega), hm, List.drop_succ_cons,
        List.nil_append]
    simp only [ht, hd]
    rw [hg pre (post.take m) (by rw [List.length_take]; omega) x]
    ring
  · have ht : ∀ z : E, (pre ++ z :: post).take a = pre.take a := fun z ↦ by
      rw [List.take_append_of_le_length (by omega)]
    have hd : ∀ z : E, (pre ++ z :: post).drop a = pre.drop a ++ z :: post := fun z ↦ by
      rw [List.drop_append_of_le_length (by omega)]
    simp only [ht, hd]
    rw [hh (pre.drop a) post (by rw [List.length_drop]; omega) x]
    ring

/-- The batched weights are multilinear in the cube's coordinates. -/
theorem multilinear_matWeights {bytecode : List K} {cs : List ChildClaims}
    (hs : ∀ c ∈ cs, ChildHasBytecodeShape bytecode c) (challenge : E) :
    Multilinear (2 * blake3R1csLogSize) (fun y ↦ (matWeightsAt 0 cs challenge
        (y.take blake3R1csLogSize) (y.drop blake3R1csLogSize)).1) ∧
      Multilinear (2 * blake3R1csLogSize) (fun y ↦ (matWeightsAt 0 cs challenge
        (y.take blake3R1csLogSize) (y.drop blake3R1csLogSize)).2) := by
  have hpt : ∀ c ∈ cs.zipIdx,
      Multilinear (2 * blake3R1csLogSize) (fun y ↦
          multilinearEval c.1.freshFlock.rowWeights (y.take blake3R1csLogSize) *
            multilinearEval c.1.freshFlock.columnWeights (y.drop blake3R1csLogSize)) ∧
        Multilinear (2 * blake3R1csLogSize) (fun y ↦
          eqEval (c.1.carriedMatrix.point.take blake3R1csLogSize) (y.take blake3R1csLogSize) *
            eqEval (c.1.carriedMatrix.point.drop blake3R1csLogSize)
              (y.drop blake3R1csLogSize)) := by
    intro c hc
    obtain ⟨-, -, hz, hrs, -, hp⟩ := hs c.1 (List.fst_mem_of_mem_zipIdx hc)
    rw [two_mul]
    refine ⟨multilinear_split (multilinear_multilinearEval (length_rowWeights hz))
      (multilinear_multilinearEval (length_columnWeights hrs)),
      multilinear_split (multilinear_eqEval (by rw [List.length_take, hp]; omega))
        (multilinear_eqEval (by rw [List.length_drop, hp]; omega))⟩
  refine ⟨?_, ?_⟩
  · simp only [matWeightsAt, List.map_map]
    refine multilinear_sumE _ fun ct hct ↦ ?_
    obtain ⟨h1, h2⟩ := hpt ct hct
    obtain ⟨c, t⟩ := ct
    exact (h1.const_mul _).add (h2.const_mul _)
  · simp only [matWeightsAt, List.map_map]
    refine multilinear_sumE _ fun ct hct ↦ ?_
    obtain ⟨h1, h2⟩ := hpt ct hct
    obtain ⟨c, t⟩ := ct
    exact (h1.const_mul _).add (h2.const_mul _)

/-- **The matrix batch's polynomial is quadratic along each coordinate.** -/
theorem matrixPoly_quadraticIn {bytecode : List K} {cs : List ChildClaims}
    (hs : ∀ c ∈ cs, ChildHasBytecodeShape bytecode c) (challenge : E) :
    QuadraticIn (2 * blake3R1csLogSize) (matrixPoly cs challenge) := by
  obtain ⟨h1, h2⟩ := multilinear_matWeights hs challenge
  exact (quadraticIn_mul (multilinear_multilinearEval length_tableA0) h1).add
    (quadraticIn_mul (multilinear_multilinearEval length_tableB0) h2)

/-! ## The gaps -/

/-- **The gaps the children's matrix claims leave**, claimed less true, in the order of their
powers of `λ_m`: each child's fresh claim's matrix part less its bilinear form, its carried `A0`
and `B0` values less `matrixValues` at its point. -/
def matGapsB (cs : List ChildClaims) : List E :=
  cs.flatMap fun c ↦ [c.freshFlock.matrix - c.freshFlock.matrixForm,
    c.carriedMatrix.a - (matrixValues c.carriedMatrix.point).1,
    c.carriedMatrix.b - (matrixValues c.carriedMatrix.point).2]

/-- Some child's matrix claim leaves a nonzero gap. -/
def SomeMatGap (cs : List ChildClaims) : Prop := ∃ g ∈ matGapsB cs, g ≠ 0

/-- The gaps are three per child. -/
theorem length_matGapsB : ∀ cs : List ChildClaims, (matGapsB cs).length = 3 * cs.length
  | [] => rfl
  | c :: cs => by
    rw [show matGapsB (c :: cs) = _ :: _ :: _ :: matGapsB cs from rfl, List.length_cons,
      List.length_cons, List.length_cons, length_matGapsB cs, List.length_cons]
    ring

/-- The batched claim less the true combination, children's indices from `k`. -/
theorem claim_sub_true_at (challenge : E) : ∀ (k : ℕ) (cs : List ChildClaims),
    matClaimAt k cs challenge - matTrueAt k cs challenge =
      ∑ j ∈ range (3 * cs.length), (matGapsB cs).getD j 0 * challenge ^ (3 * k + j)
  | k, [] => by simp [matClaimAt, matTrueAt, sumE]
  | k, c :: cs => by
    have ih := claim_sub_true_at challenge (k + 1) cs
    simp only [matClaimAt, matTrueAt, List.zipIdx_cons, List.map_cons, sumE_eq,
      List.sum_cons] at ih ⊢
    rw [show matGapsB (c :: cs) = _ :: _ :: _ :: matGapsB cs from rfl,
      show 3 * (c :: cs).length = 3 * cs.length + 1 + 1 + 1 by rw [List.length_cons]; ring,
      Finset.sum_range_succ', Finset.sum_range_succ', Finset.sum_range_succ']
    simp only [List.getD_cons_succ, List.getD_cons_zero]
    have hs : ∑ i ∈ range (3 * cs.length),
        (matGapsB cs).getD i 0 * challenge ^ (3 * k + (i + 1 + 1 + 1)) =
          ∑ j ∈ range (3 * cs.length), (matGapsB cs).getD j 0 * challenge ^ (3 * (k + 1) + j) :=
      Finset.sum_congr rfl fun i _ ↦ by
        rw [show 3 * k + (i + 1 + 1 + 1) = 3 * (k + 1) + i by ring]
    rw [hs, ← ih]
    ring

/-- **The batched claim less the true combination is the gaps' power batch at `λ_m`.** -/
theorem matrixBatchedClaim_sub (cs : List ChildClaims) (challenge : E) :
    matrixBatchedClaim cs challenge - matTrueAt 0 cs challenge =
      LeanVM.Protocol.powerBatch (fun j : Fin (3 * cs.length) ↦ (matGapsB cs).getD j 0)
        challenge := by
  rw [← matClaimAt_zero, claim_sub_true_at, LeanVM.Protocol.powerBatch,
    Fin.sum_univ_eq_sum_range (fun j ↦ (matGapsB cs).getD j 0 * challenge ^ j)]
  simp

/-- **`λ_m` is bad at fewer than `3n` values**: with a nonzero gap, the batched claim equals the
true combination for at most `3n - 1` challenges. -/
theorem lamM_bad_card {cs : List ChildClaims} (hg : SomeMatGap cs) :
    {c | ¬ matrixBatchedClaim cs c ≠ matTrueAt 0 cs c}.ncard ≤ 3 * cs.length - 1 := by
  classical
  have ha : ∃ j : Fin (3 * cs.length), (matGapsB cs).getD j 0 ≠ (fun _ ↦ (0 : E)) j := by
    obtain ⟨g, hgm, hne⟩ := hg
    obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hgm
    refine ⟨⟨i, length_matGapsB cs ▸ hi⟩, ?_⟩
    show (matGapsB cs).getD i 0 ≠ 0
    rw [List.getD_eq_getElem _ _ hi]
    exact hne
  have h := LeanVM.Protocol.card_false_batch_le _ _ ha
  rw [← Set.ncard_coe_finset] at h
  refine le_of_eq_of_le (congrArg Set.ncard ?_) h
  ext c
  simp only [ne_eq, not_not, Set.mem_ofPred_eq, Finset.coe_filter, Finset.mem_univ, true_and]
  rw [← sub_eq_zero, matrixBatchedClaim_sub]
  simp [LeanVM.Protocol.powerBatch]

end

end LeanVM.Guest.Batch
