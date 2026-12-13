/-
  LeanVM.Protocol.EndToEnd.Front.RingMultilinear

  The weight of the program's ring-switching claim is the multilinear extension of its values on
  the cube: what WHIR's terminal check needs of a weight it evaluates at a random point.
-/

module

public import LeanVM.Protocol.EndToEnd.Front.RingSwitch

/-!
# The ring claim's weight is multilinear

The program's ring claim (`ringSwitchClaim`, `crates/verifier/src/lib.rs`) has the weight
`W(u) = eqAbove(u) · Σ_k c_k Π_n (1 + r_n^(2^k) + u_n)`, `eqAbove` the equality kernel of the
coordinates above the placement's window. On points of `μ` coordinates every summand is a product
of one affine function per coordinate (`eq_eval` reads the window's coordinates, `eqAbove` the
coordinates above it, disjoint), and such a product is the multilinear extension of its values on
the cube (`isMultilinearFn_affineProd`, characteristic two: `eq(b, p) = 1 + b + p` on a bit `b`).
A combination of them is too, so the weight is (`isMultilinearFn_ringWeight`), whatever the point,
the coefficients and the placement.
-/

namespace LeanVM.Protocol.EndToEnd.Front

open LeanVM.Parameters LeanVM.Protocol.Verifier
open scoped ENNReal NNReal

@[expose] public section

/-! ## The cube and products of affine functions -/

/-- Bit `i` of a cube point, as `0` or `1` in `E`. -/
def cubeBit (x i : ℕ) : E := if x.testBit i then 1 else 0

/-- **A sum over the cube of a product of one function per coordinate is the product of the
sums over each bit.** -/
theorem sum_cube_prod (G : ℕ → E → E) :
    ∀ μ : ℕ, ∑ x ∈ Finset.range (2 ^ μ), ∏ i ∈ Finset.range μ, G i (cubeBit x i) =
      ∏ i ∈ Finset.range μ, (G i 0 + G i 1)
  | 0 => by simp
  | μ + 1 => by
    rw [pow_succ, mul_two, Finset.sum_range_add, Finset.prod_range_succ]
    have hlow : ∀ x ∈ Finset.range (2 ^ μ),
        ∏ i ∈ Finset.range (μ + 1), G i (cubeBit x i) =
          (∏ i ∈ Finset.range μ, G i (cubeBit x i)) * G μ 0 := fun x hx ↦ by
      rw [Finset.prod_range_succ, cubeBit,
        Nat.testBit_lt_two_pow (Finset.mem_range.mp hx)]
      rfl
    have hhigh : ∀ x ∈ Finset.range (2 ^ μ),
        ∏ i ∈ Finset.range (μ + 1), G i (cubeBit (2 ^ μ + x) i) =
          (∏ i ∈ Finset.range μ, G i (cubeBit x i)) * G μ 1 := fun x hx ↦ by
      rw [Finset.prod_range_succ]
      congr 1
      · refine Finset.prod_congr rfl fun i hi ↦ ?_
        rw [cubeBit, cubeBit, Nat.testBit_two_pow_add_gt (Finset.mem_range.mp hi)]
      · rw [cubeBit, Nat.testBit_two_pow_add_eq,
          Nat.testBit_lt_two_pow (Finset.mem_range.mp hx)]
        rfl
    rw [Finset.sum_congr rfl hlow, Finset.sum_congr rfl hhigh, ← Finset.sum_mul, ← Finset.sum_mul,
      sum_cube_prod G μ, ← mul_add]

/-- `eq_eval` of two lists is the product over their common length. -/
theorem eqEval_eq_prod (a b : List E) :
    eqEval a b = ∏ i ∈ Finset.range (min a.length b.length),
      (1 + a.getD i 0 + b.getD i 0) := by
  induction a generalizing b with
  | nil => simp [eqEval]
  | cons x a ih =>
    cases b with
    | nil => simp [eqEval]
    | cons z b =>
      have h : eqEval (x :: a) (z :: b) = (1 + x + z) * eqEval a b := by
        rw [Ring.eqEval_eq_prod, Ring.eqEval_eq_prod, List.zipWith_cons_cons, List.prod_cons]
      rw [h, ih, List.length_cons, List.length_cons, Nat.add_min_add_right,
        Finset.prod_range_succ']
      simp [mul_comm]

/-- A product of one affine function per coordinate. -/
def AffineProd (μ : ℕ) (f : List E → E) : Prop :=
  ∃ α β : ℕ → E, ∀ y : List E, y.length = μ →
    f y = ∏ i ∈ Finset.range μ, (α i + β i * y.getD i 0)

/-- The cube point of index `x`, read at a coordinate. -/
theorem boolPoint_getD (μ x i : ℕ) (hi : i < μ) : (boolPoint μ x).getD i 0 = cubeBit x i := by
  simp [boolPoint, cubeBit, List.getD_eq_getElem?_getD, hi]

/-- **A product of affine functions is multilinear.** -/
theorem isMultilinearFn_affineProd {μ : ℕ} {f : List E → E} (hf : AffineProd μ f) :
    IsMultilinearFn μ f := by
  obtain ⟨α, β, hf⟩ := hf
  intro p hp
  have hlen : ∀ x : ℕ, (boolPoint μ x).length = μ := fun x ↦ by simp [boolPoint]
  rw [hf p hp]
  have hterm : ∀ x : Fin (2 ^ μ), f (boolPoint μ x) * eqEval (boolPoint μ x) p =
      ∏ i ∈ Finset.range μ, ((α i + β i * cubeBit x i) * (1 + cubeBit x i + p.getD i 0)) :=
    fun x ↦ by
      rw [hf _ (hlen x), eqEval_eq_prod, hlen, hp, min_self, ← Finset.prod_mul_distrib]
      refine Finset.prod_congr rfl fun i hi ↦ ?_
      rw [boolPoint_getD μ x i (Finset.mem_range.mp hi)]
  simp only [hterm]
  rw [Fin.sum_univ_eq_sum_range (fun x ↦ ∏ i ∈ Finset.range μ,
    ((α i + β i * cubeBit x i) * (1 + cubeBit x i + p.getD i 0))),
    sum_cube_prod (fun i b ↦ (α i + β i * b) * (1 + b + p.getD i 0)) μ]
  refine Finset.prod_congr rfl fun i _ ↦ ?_
  have h2 : (2 : E) = 0 := CharTwo.two_eq_zero
  simp only [mul_zero, add_zero, mul_one]
  linear_combination (-(α i + α i * p.getD i 0 + β i)) * h2

/-- Multilinear functions are closed under linear combinations. -/
theorem isMultilinearFn_sum {μ : ℕ} {ι : Type} (s : Finset ι) (c : ι → E) (f : ι → List E → E)
    (hf : ∀ k ∈ s, IsMultilinearFn μ (f k)) :
    IsMultilinearFn μ (fun y ↦ ∑ k ∈ s, c k * f k y) := by
  intro p hp
  simp only [Finset.sum_mul]
  rw [Finset.sum_comm]
  refine Finset.sum_congr rfl fun k hk ↦ ?_
  rw [hf k hk p hp, Finset.mul_sum]
  refine Finset.sum_congr rfl fun x _ ↦ ?_
  ring

/-! ## The ring claim's weight -/

/-- `sumE` is the list's sum. -/
theorem sumE_eq_sum' (l : List E) : sumE l = l.sum := by
  rw [sumE, List.sum_eq_foldl]

/-- A product over the coordinates from `o` on, as a product over all the coordinates. -/
theorem prod_range_shift (f : ℕ → E) (o μ : ℕ) :
    ∏ i ∈ Finset.range (μ - o), f (o + i) =
      ∏ i ∈ Finset.range μ, (if o ≤ i then f i else 1) := by
  by_cases h : o ≤ μ
  · obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le h
    rw [Nat.add_sub_cancel_left, Finset.prod_range_add]
    have e1 : ∏ i ∈ Finset.range o, (if o ≤ i then f i else 1) = 1 :=
      Finset.prod_eq_one fun i hi ↦ by
        simp only [Finset.mem_range] at hi
        simp [show ¬ o ≤ i by omega]
    rw [e1, one_mul]
    exact Finset.prod_congr rfl fun i _ ↦ by simp
  · rw [show μ - o = 0 by omega, Finset.prod_range_zero]
    exact (Finset.prod_eq_one fun i hi ↦ by
      simp only [Finset.mem_range] at hi
      simp [show ¬ o ≤ i by omega]).symm

/-- A product over the first `m ≤ μ` coordinates, as a product over all the coordinates. -/
theorem prod_range_lt (f : ℕ → E) {m μ : ℕ} (h : m ≤ μ) :
    ∏ i ∈ Finset.range m, f i = ∏ i ∈ Finset.range μ, (if i < m then f i else 1) := by
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le h
  rw [Finset.prod_range_add]
  rw [Finset.prod_eq_one (s := Finset.range d) fun i _ ↦ by simp, mul_one]
  exact Finset.prod_congr rfl fun i hi ↦ by simp [Finset.mem_range.mp hi]

/-- **A window's equality kernel times the kernel above it is a product of affine functions**: the
two read disjoint coordinates. -/
theorem affineProd_eqAbove_mul (μ : ℕ) (pl : Placement) (a : List E) :
    AffineProd μ fun y ↦ pl.eqAbove y * eqEval a (y.take pl.variableCount) := by
  let o := pl.variableCount
  let bits := selectorPoint (pl.index >>> o) (μ - pl.variableCount)
  let m := min a.length (min pl.variableCount μ)
  refine ⟨fun i ↦ if i < m then 1 + a.getD i 0 else if o ≤ i then 1 + bits.getD (i - o) 0 else 1,
    fun i ↦ if i < m then 1 else if o ≤ i then 1 else 0, fun y hy ↦ ?_⟩
  have hbits : bits.length = μ - o := by simp [bits, selectorPoint, o]
  have h1 : pl.eqAbove y = ∏ i ∈ Finset.range μ,
      (if o ≤ i then 1 + bits.getD (i - o) 0 + y.getD i 0 else 1) := by
    unfold Placement.eqAbove
    rw [eqEval_eq_prod]
    simp only [hy, List.length_drop]
    rw [show (selectorPoint (pl.index >>> pl.variableCount) (μ - pl.variableCount)) = bits from
      rfl, hbits, min_self]
    rw [← prod_range_shift (fun i ↦ 1 + bits.getD (i - o) 0 + y.getD i 0) o μ]
    refine Finset.prod_congr rfl fun i _ ↦ ?_
    simp [List.getD_eq_getElem?_getD]
    rfl
  have h2 : eqEval a (y.take pl.variableCount) = ∏ i ∈ Finset.range μ,
      (if i < m then 1 + a.getD i 0 + y.getD i 0 else 1) := by
    rw [eqEval_eq_prod, List.length_take, hy]
    rw [prod_range_lt _ (show min a.length (min pl.variableCount μ) ≤ μ by omega)]
    refine Finset.prod_congr rfl fun i _ ↦ ?_
    split_ifs with hi
    · simp only [List.getD_eq_getElem?_getD, List.getElem?_take]
      simp [show i < pl.variableCount by omega]
    · rfl
  show pl.eqAbove y * eqEval a (y.take pl.variableCount) = _
  rw [h1, h2, ← Finset.prod_mul_distrib]
  refine Finset.prod_congr rfl fun i _ ↦ ?_
  by_cases hm : i < m
  · have : ¬ o ≤ i := by simp only [o, m] at hm ⊢; omega
    simp [hm, this]
  · by_cases ho : o ≤ i
    · simp [hm, ho]
    · simp [hm, ho]

/-- **The ring claim's weight is multilinear**: `u ↦ eqAbove(u) · Σ_k c_k eq(r^(2^k), u_window)`,
for any placement, point and coefficients. -/
theorem isMultilinearFn_ringWeight (μ : ℕ) (pl : Placement) (r cs : List E) :
    IsMultilinearFn μ fun y ↦ pl.eqAbove y * ringWeight r (y.take pl.variableCount) cs := by
  have h : (fun y ↦ pl.eqAbove y * ringWeight r (y.take pl.variableCount) cs) = fun y ↦
      ∑ k ∈ Finset.range cs.length, cs.getD k 0 *
        (pl.eqAbove y * eqEval (r.map (· ^ 2 ^ k)) (y.take pl.variableCount)) := by
    funext y
    rw [ringWeight, Ring.ringWeight_fold, zero_add, Ring.idxSum_eq_sum_range, Finset.mul_sum]
    exact Finset.sum_congr rfl fun k _ ↦ by ring
  rw [h]
  exact isMultilinearFn_sum _ _ _ fun k _ ↦
    isMultilinearFn_affineProd (affineProd_eqAbove_mul μ pl _)

/-! ## A piece of a region in pieces -/

/-- `eq_eval` reads its right list only as far as its left one. -/
theorem eqEval_take_right (a v : List E) : eqEval a v = eqEval a (v.take a.length) := by
  rw [eqEval_eq_prod, eqEval_eq_prod, List.length_take]
  rw [show min a.length (min a.length v.length) = min a.length v.length by omega]
  refine Finset.prod_congr rfl fun i hi ↦ ?_
  have hi' : i < a.length := lt_of_lt_of_le (Finset.mem_range.mp hi) (min_le_left _ _)
  simp only [List.getD_eq_getElem?_getD, List.getElem?_take, hi', ↓reduceIte]

/-- `eq_eval` reads its left list only as far as its right one. -/
theorem eqEval_take_left (a v : List E) : eqEval a v = eqEval (a.take v.length) v := by
  rw [eqEval_eq_prod, eqEval_eq_prod, List.length_take]
  rw [show min (min v.length a.length) v.length = min a.length v.length by omega]
  refine Finset.prod_congr rfl fun i hi ↦ ?_
  have hi' : i < v.length := lt_of_lt_of_le (Finset.mem_range.mp hi) (min_le_right _ _)
  simp only [List.getD_eq_getElem?_getD, List.getElem?_take, hi', ↓reduceIte]

/-- `eq_eval` against a concatenation: the first part against the left list, the second against
what the left list has past it. -/
theorem eqEval_append_right : ∀ (a u v : List E),
    eqEval a (u ++ v) = eqEval a u * eqEval (a.drop u.length) v
  | a, [], v => by simp [Ring.eqEval_eq_prod]
  | [], _ :: _, v => by simp [Ring.eqEval_eq_prod]
  | z :: a, x :: u, v => by
    have ih := eqEval_append_right a u v
    rw [Ring.eqEval_eq_prod (z :: a), Ring.eqEval_eq_prod (z :: a), List.cons_append,
      List.zipWith_cons_cons, List.zipWith_cons_cons, List.prod_cons, List.prod_cons,
      ← Ring.eqEval_eq_prod, ← Ring.eqEval_eq_prod, ih, List.length_cons, List.drop_succ_cons,
      mul_assoc]

/-- `eq_eval` of two concatenations whose first parts have one length. -/
theorem eqEval_append_both (u₁ u₂ v₁ v₂ : List E) (h : u₁.length = v₁.length) :
    eqEval (u₁ ++ u₂) (v₁ ++ v₂) = eqEval u₁ v₁ * eqEval u₂ v₂ := by
  rw [Ring.eqEval_eq_prod, List.zipWith_append h, List.prod_append, ← Ring.eqEval_eq_prod,
    ← Ring.eqEval_eq_prod]

/-- A function equal, on the points of `μ` coordinates, to a multiple of a multilinear one is
multilinear. -/
theorem isMultilinearFn_of_eq_smul {μ : ℕ} {f g : List E → E} (κ : E)
    (h : ∀ y : List E, y.length = μ → f y = κ * g y) (hg : IsMultilinearFn μ g) :
    IsMultilinearFn μ f := by
  intro p hp
  have hlen : ∀ x : ℕ, (boolPoint μ x).length = μ := fun x ↦ by simp [boolPoint]
  rw [h p hp, hg p hp, Finset.mul_sum]
  refine Finset.sum_congr rfl fun x _ ↦ ?_
  rw [h _ (hlen x), mul_assoc]

/-- **A piece's weight is multilinear**: `u ↦ eqAbove(u) · eq(a, u_low ‖ c ‖ u_slots)`, the low
coordinates and the slot coordinates the piece's window's, `c` constant, when the slot
coordinates fit in the window (`sb ≤ variableCount`, the low ones the rest of it). -/
theorem isMultilinearFn_pieceWeight (μ : ℕ) (pl : Placement) (a c : List E) (sb : ℕ)
    (hsb : sb ≤ pl.variableCount) :
    IsMultilinearFn μ fun y ↦ pl.eqAbove y *
      eqEval a (y.take (pl.variableCount - sb) ++ c ++ (y.drop (pl.variableCount - sb)).take sb) := by
  set low := pl.variableCount - sb with hlowdef
  have hvc : low + sb = pl.variableCount := by omega
  set low' := min low μ
  by_cases ha : low' ≤ a.length
  · let aStar := a.take low' ++ a.drop (low' + c.length)
    refine isMultilinearFn_of_eq_smul (eqEval (a.drop low') c) (fun y hy ↦ ?_)
      (isMultilinearFn_affineProd (affineProd_eqAbove_mul μ pl aStar))
    have htl : (y.take low).length = low' := by simp [hy, low']
    rw [eqEval_append_right, eqEval_append_right, List.length_append, htl,
      eqEval_take_left a (y.take low), htl]
    have hj := eqEval_append_both (a.take low') (a.drop (low' + c.length)) (y.take low)
      ((y.drop low).take sb) (by rw [htl]; simp [ha])
    rw [← List.take_add, hvc] at hj
    rw [show pl.eqAbove y * (eqEval (List.take low' a) (List.take low y) * eqEval (List.drop low' a) c *
        eqEval (List.drop (low' + c.length) a) (List.take sb (List.drop low y))) =
        eqEval (List.drop low' a) c * (pl.eqAbove y * (eqEval (List.take low' a) (List.take low y) *
          eqEval (List.drop (low' + c.length) a) (List.take sb (List.drop low y)))) by ring, ← hj]
  · refine isMultilinearFn_of_eq_smul 1 (fun y hy ↦ ?_)
      (isMultilinearFn_affineProd (affineProd_eqAbove_mul μ pl a))
    have htl : (y.take low).length = low' := by simp [hy, low']
    have hd1 : a.drop low' = [] := List.drop_eq_nil_of_le (by omega)
    have hd2 : a.drop (low' + c.length) = [] := List.drop_eq_nil_of_le (by omega)
    rw [eqEval_append_right, eqEval_append_right, List.length_append, htl, hd1, hd2]
    have e1 : eqEval a (y.take low) = eqEval a (y.take pl.variableCount) := by
      rw [eqEval_take_right a (y.take low), eqEval_take_right a (y.take pl.variableCount),
        List.take_take, List.take_take]
      congr 2
      omega
    have e0 : ∀ v : List E, eqEval [] v = 1 := fun v ↦ by simp [Ring.eqEval_eq_prod]
    rw [e1, e0, e0]
    ring

/-- **A piece's ring weight is multilinear**: `u ↦ eqAbove(u) · Σ_k c_k eq(r^(2^k), u_low ‖ c ‖
u_slots)`, when the slot coordinates fit in the window. -/
theorem isMultilinearFn_pieceRingWeight (μ : ℕ) (pl : Placement) (r cs c : List E) (sb : ℕ)
    (hsb : sb ≤ pl.variableCount) :
    IsMultilinearFn μ fun y ↦ pl.eqAbove y * ringWeight r
      (y.take (pl.variableCount - sb) ++ c ++ (y.drop (pl.variableCount - sb)).take sb) cs := by
  have h : (fun y ↦ pl.eqAbove y * ringWeight r
      (y.take (pl.variableCount - sb) ++ c ++ (y.drop (pl.variableCount - sb)).take sb) cs) =
      fun y ↦ ∑ k ∈ Finset.range cs.length, cs.getD k 0 *
        (pl.eqAbove y * eqEval (r.map (· ^ 2 ^ k))
          (y.take (pl.variableCount - sb) ++ c ++ (y.drop (pl.variableCount - sb)).take sb)) := by
    funext y
    rw [ringWeight, Ring.ringWeight_fold, zero_add, Ring.idxSum_eq_sum_range, Finset.mul_sum]
    exact Finset.sum_congr rfl fun k _ ↦ by ring
  rw [h]
  exact isMultilinearFn_sum _ _ _ fun k _ ↦ isMultilinearFn_pieceWeight _ _ _ _ _ hsb

/-- Multilinear functions are closed under sums over a list. -/
theorem isMultilinearFn_listSum {μ : ℕ} {α : Type} (l : List α) (F : α → List E → E)
    (hF : ∀ a ∈ l, IsMultilinearFn μ (F a)) :
    IsMultilinearFn μ fun y ↦ (l.map fun a ↦ F a y).sum := by
  induction l with
  | nil =>
    intro p _
    simp
  | cons a l ih =>
    intro p hp
    have h1 := hF a (by simp) p hp
    have h2 := ih (fun b hb ↦ hF b (by simp [hb])) p hp
    simp only [List.map_cons, List.sum_cons] at h2 ⊢
    rw [h1, h2, ← Finset.sum_add_distrib]
    refine Finset.sum_congr rfl fun x _ ↦ ?_
    ring

/-- **The program's ring claim has a multilinear weight** (WHIR evaluates it at its terminal
point), for a region whose every piece's window holds the slot coordinates
(`slotBits ≤ variableCount`; `ringPiecesFit_piecesOf` gives it of the layout `buildLayout`
builds). -/
theorem isMultilinearFn_ringSwitchClaim (layout : LeanVM.Protocol.Verifier.Layout)
    (region slotBits : ℕ) (target : E) (point cs : List E)
    (hfit : ∀ piece ∈ layout.pieces.getD region [], slotBits ≤ piece.placement.variableCount) :
    IsMultilinearFn layout.stackLog
      (ringSwitchClaim layout region slotBits target fun rPrime ↦ ringWeight point rPrime cs).1 := by
  unfold ringSwitchClaim
  simp only [sumE_eq_sum']
  exact isMultilinearFn_listSum _ _ fun piece hp ↦
    isMultilinearFn_pieceRingWeight _ _ _ _ _ _ (hfit piece hp)

/-! ## The regions' pieces hold their slot coordinates -/

/-- The column log-sizes have the `217` columns', then the second pieces' (`q_flock`'s, then one
per `BLAKE3` column). -/
theorem length_columnKappas (lm lb : ℕ) (t : List ℕ) (bl : ℕ × ℕ) :
    (columnKappas lm lb t bl).length = 217 + 1 + blake3Columns.length := by
  simp only [columnKappas, List.length_append, List.length_cons, List.length_nil,
    List.length_replicate, List.length_flatMap]
  decide

/-- `q_keccak`'s log-size is its height plus its slot bits. -/
theorem columnKappas_qkeccak (lm lb : ℕ) (t : List ℕ) (bl : ℕ × ℕ) :
    (columnKappas lm lb t bl).getD qkeccak 0 = t.getD opKeccak 0 + qkeccakSlotBits := by
  simp [columnKappas, qkeccak]

/-- `q_flock`'s log-size is its first piece's height plus its slot bits. -/
theorem columnKappas_qflock (lm lb : ℕ) (t : List ℕ) (bl : ℕ × ℕ) :
    (columnKappas lm lb t bl).getD qflock 0 = bl.1 + qflockSlotBits := by
  simp [columnKappas, qflock]

/-- The log-size of `q_flock`'s second piece, numbered after the `217` columns. -/
theorem columnKappas_second (lm lb : ℕ) (t : List ℕ) (bl : ℕ × ℕ) :
    (columnKappas lm lb t bl).getD 217 0 = bl.2 + qflockSlotBits := by
  have h : (List.flatten [[lm, lm, lm, lb, t.getD opKeccak 0 + qkeccakSlotBits,
      bl.1 + qflockSlotBits], tables.flatMap fun t' ↦ List.replicate t'.width
        (if t'.opcode = opBlake3 then bl.1 else t.getD t'.opcode 0)]).length = 217 := by
    simp only [List.flatten_cons, List.flatten_nil, List.append_nil, List.length_append,
      List.length_cons, List.length_nil, List.length_flatMap, List.length_replicate]
    decide
  have e : columnKappas lm lb t bl = List.flatten [[lm, lm, lm, lb,
      t.getD opKeccak 0 + qkeccakSlotBits, bl.1 + qflockSlotBits],
      tables.flatMap fun t' ↦ List.replicate t'.width
        (if t'.opcode = opBlake3 then bl.1 else t.getD t'.opcode 0)] ++
      ([bl.2 + qflockSlotBits] ++ List.replicate blake3Columns.length bl.2) := by
    simp [columnKappas]
  rw [e, List.getD_append_right _ _ _ _ (by omega), h]
  simp

/-- **The pieces of `q_keccak` and `q_flock` hold their slot coordinates**, in the layout
`buildLayout` builds: each piece's window has at least `qkeccakSlotBits`, `qflockSlotBits`
coordinates (its log-size is a height plus them). -/
theorem ringPiecesFit_piecesOf (lm lb : ℕ) (t : List ℕ) (bl : ℕ × ℕ) (region slotBits : ℕ)
    (hr : (region = qkeccak ∧ slotBits = qkeccakSlotBits) ∨
      (region = qflock ∧ slotBits = qflockSlotBits)) :
    ∀ piece ∈ (piecesOf (columnKappas lm lb t bl) bl.1).1.getD region [],
      slotBits ≤ piece.placement.variableCount := by
  intro piece hp
  have hcols : (columnKappas lm lb t bl).length - 1 - blake3Columns.length = 217 := by
    rw [length_columnKappas]; omega
  unfold piecesOf at hp
  simp only [hcols] at hp
  rcases hr with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
  · rw [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range (by decide),
      Option.map_some, Option.getD_some] at hp
    have hk : keccakSlot qkeccak = none := by decide
    have hf : flockSlot qkeccak = none := by decide
    have hs : secondPiece qkeccak 217 = none := by decide
    simp only [hk, hf, hs] at hp
    split_ifs at hp
    · simp only [hs, List.mem_singleton] at hp
      subst hp
      show qkeccakSlotBits ≤ (columnKappas lm lb t bl).getD qkeccak 0
      rw [columnKappas_qkeccak]
      exact Nat.le_add_left _ _
    · simp at hp
  · rw [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range (by decide),
      Option.map_some, Option.getD_some] at hp
    have hk : keccakSlot qflock = none := by decide
    have hf : flockSlot qflock = none := by decide
    have hs : secondPiece qflock 217 = some 217 := by decide
    simp only [hk, hf, hs] at hp
    split_ifs at hp
    · simp only [hs, List.mem_cons, List.not_mem_nil, or_false] at hp
      rcases hp with rfl | rfl
      · show qflockSlotBits ≤ (columnKappas lm lb t bl).getD qflock 0
        rw [columnKappas_qflock]
        exact Nat.le_add_left _ _
      · show qflockSlotBits ≤ (columnKappas lm lb t bl).getD 217 0
        rw [columnKappas_second]
        exact Nat.le_add_left _ _
    · simp at hp

/-- The two ring-switched regions' pieces hold their slot coordinates: every piece of `q_keccak`
has at least `qkeccakSlotBits` coordinates, every piece of `q_flock` at least `qflockSlotBits`. -/
def RingPiecesFit (layout : LeanVM.Protocol.Verifier.Layout) : Prop :=
  (∀ piece ∈ layout.pieces.getD qkeccak [], qkeccakSlotBits ≤ piece.placement.variableCount) ∧
    ∀ piece ∈ layout.pieces.getD qflock [], qflockSlotBits ≤ piece.placement.variableCount

/-- **A layout of the pieces `buildLayout` derives fits** (`ringPiecesFit_piecesOf`). -/
theorem ringPiecesFit_of_pieces (layout : LeanVM.Protocol.Verifier.Layout) (lm lb : ℕ)
    (t : List ℕ) (bl : ℕ × ℕ) (h : layout.pieces = (piecesOf (columnKappas lm lb t bl) bl.1).1) :
    RingPiecesFit layout := by
  rw [RingPiecesFit, h]
  exact ⟨ringPiecesFit_piecesOf lm lb t bl _ _ (.inl ⟨rfl, rfl⟩),
    ringPiecesFit_piecesOf lm lb t bl _ _ (.inr ⟨rfl, rfl⟩)⟩

end
end LeanVM.Protocol.EndToEnd.Front
