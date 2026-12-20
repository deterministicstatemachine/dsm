/-
  LeanVM.Guest.Batch.Blake3Lin

  Groundwork for `BatchingMatrixSound`: `blake3RowValues` is linear in its column weights, the
  matrices `A₀`, `B₀` applied to them.
-/

module

public import LeanVM.Protocol.Whir.Complete.Tables
public import Statement.LeanVmVerifier

/-!
# The circuit walk is linear

`blake3RowValues w` (`blake3_row_values`, `crates/verifier/src/flock.rs`) walks BLAKE3's circuit
once forward: every value it writes is a sum of column weights, at a row its index fixes. This
file names the step functions it folds, as written there (`gateE`, `gateStepE`, `shiftStepE`,
`rows0StepE`, `stateE`, `sourceE`, `messageE`, `outStepE`, `finStepE`, `addStepE`, `add3RowsE`,
`majorityE`, `add3StepE`), and proves, for three weight arrays `u`, `v`, `w = a • u + b • v`,
that each piece maps related inputs to related outputs (`LinE`, `LinA`, `LinR`, `LinW`):
the adders (`lin_add`, `lin_add3`), the slots and literals, `flockXor`, `flockRotr`, the first
rows, the shift, the state, the source, the message, a round's gate (`lin_gate`, `lin_gateStep`),
the output words (`lin_out`) and the last fold into the two arrays (`lin_fin`, through
`array_foldl_range`, which reads three related row lists at one index list). Then the whole walk:
`lin_blake3RowValues`, both arrays of `blake3RowValues w` are `a` times those of `u` plus `b` times
those of `v` (`LinPair`).

The walk's proof never evaluates the circuit: it rewrites `blake3RowValues` by its equation,
generalizes the concrete lists it folds over (`blake3Sigma.zipIdx`, `blake3GLanes.zipIdx`,
`flockShiftStages`, the first rows' list) and each fold's result, and takes every pair apart
before a projection is read, so neither the elaborator nor the kernel unfolds a fold over a
concrete list (a definitional `blake3RowValues w = …` restatement does, and runs out of
recursion depth). Inside a round the steps are the source's own `fun`s, so the gate is proved there
the way `lin_gate` proves it, not by unifying with `gateE`.

The matrix view: `A₀[r][c]` and `B₀[r][c]` are row `r` of the walk on the unit weight at column
`c` (`matA0`, `matB0`), and for weights on the `2^blake3R1csLogSize` columns
`(A₀ w)[r] = Σ_c A₀[r][c] · w[c]` and likewise for `B₀` (`getD_blake3RowValues_fst`, `_snd`), by
linearity from `w`'s first `k` columns to its first `k + 1` (`getD_fst_partialW`).

Not here yet: the cube-sum factorization, the matrix batch's doom spec and the random-permutation
bound, the rest of `BatchingMatrixSound`.
-/

namespace LeanVM.Guest.Batch.Lin

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol.Verifier Finset

@[expose] public section


/-! ## `blake3RowValues`' steps, named

Each is the step function `blake3RowValues` folds, as written there (`flock.rs`). -/

/-- A gate's step: one `G` of a round. -/
def gateE (w : Array E) (message : Array FlockWord) (sigma : List ℕ) (round : ℕ) :
    FlockRows × Array FlockWord → List ℕ × ℕ → FlockRows × Array FlockWord :=
  fun (st : FlockRows × Array FlockWord) (lanes, gateIndex) ↦
      let (rows, state) := st
      let la := lanes.getD 0 0
      let lb := lanes.getD 1 0
      let lc := lanes.getD 2 0
      let ld := lanes.getD 3 0
      let gateBase := 1280 + 184 * (round * 8 + gateIndex)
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
      (rows, ((state.set! la a2).set! lb b2 |>.set! lc c2).set! ld d2)

/-- A round's step: its eight gates. -/
def gateStepE (w : Array E) (message : Array FlockWord) :
    FlockRows × Array FlockWord → List ℕ × ℕ → FlockRows × Array FlockWord :=
  fun (st : FlockRows × Array FlockWord) (sigma, round) ↦
    blake3GLanes.zipIdx.foldl (gateE w message sigma round) st

def shiftStepE (w : Array E) (one : E) (selectorBase : ℕ) :
    FlockRows × Array (Array E) × ℕ → ℕ × ℕ × ℕ → FlockRows × Array (Array E) × ℕ :=
    fun (st : FlockRows × Array (Array E) × ℕ) (selectorBit, step, outputs) ↦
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
      (rows, placed, stageBase + 8 * outputs)

def rows0StepE (w : Array E) (one : E) : FlockRows → ℕ × ℕ → FlockRows := fun rows (base, length) ↦
    (List.range length).foldl (fun rows i ↦ rows.push (base + i, w.getD (base + i) 0, one)) rows

def stateE (w : Array E) : Array FlockWord :=
  Array.ofFn (n := 16) fun word ↦
    if word.val < 8 then flockSlots w (32 * word.val)
    else if word.val < 12 then flockLiteral w (Semantics.Blake3.iv.getD (word.val - 8) 0).toNat
    else
      let slots :=
        flockSlots w ([1152, 1184, 1216, 1248].getD (word.val - 12) 0)
      if word.val = 14 then Array.ofFn (n := 32) fun bit ↦
        if 8 ≤ bit.val ∧ bit.val < 8 + flockShiftSelectorBits then 0 else slots.getD bit.val 0
      else slots

def sourceE (w : Array E) (xBase : ℕ) : Array (Array E) :=
  Array.ofFn (n := flockShiftSourceBytes) fun q ↦
    Array.ofFn (n := 8) fun k ↦ w.getD (xBase + flockShiftSource q.val k.val) 0

def messageE (w : Array E) (placed : Array (Array E)) : Array FlockWord :=
  Array.ofFn (n := 16) fun i ↦ Array.ofFn (n := 32) fun j ↦
    w.getD (640 + 32 * i.val + j.val) 0 +
      (placed.getD ((32 * i.val + j.val) / 8) #[]).getD ((32 * i.val + j.val) % 8) 0

def outStepE (state : Array FlockWord) (one : E) : FlockRows → ℕ → FlockRows := fun rows word ↦
    let out := flockXor (state.getD word #[]) (state.getD (word + 8) #[])
    (List.range 32).foldl (fun rows bit ↦ rows.push (256 + 32 * word + bit, out.getD bit 0, one))
      rows

def finStepE : Array E × Array E → ℕ × E × E → Array E × Array E :=
  fun (lr : Array E × Array E) (row, left, right) ↦
    match lr with
    | (ls, rs) => (ls.set! row left, rs.set! row right)

/-! ## Linear relations -/

section Rel

variable (a b : E)

/-- `z = a·x + b·y`. -/
def LinE (x y z : E) : Prop := z = a * x + b * y

/-- Three arrays of one size, the third `a` times the first plus `b` times the second. -/
structure LinA (X Y Z : Array E) : Prop where
  s1 : X.size = Z.size
  s2 : Y.size = Z.size
  get : ∀ i, LinE a b (X.getD i 0) (Y.getD i 0) (Z.getD i 0)

/-- Three row lists of one size and one index per row, the third's values `a` times the first's
plus `b` times the second's. -/
structure LinR (X Y Z : FlockRows) : Prop where
  s1 : X.size = Z.size
  s2 : Y.size = Z.size
  idx1 : ∀ i, (X.getD i (0, 0, 0)).1 = (Z.getD i (0, 0, 0)).1
  idx2 : ∀ i, (Y.getD i (0, 0, 0)).1 = (Z.getD i (0, 0, 0)).1
  l : ∀ i, LinE a b (X.getD i (0, 0, 0)).2.1 (Y.getD i (0, 0, 0)).2.1 (Z.getD i (0, 0, 0)).2.1
  r : ∀ i, LinE a b (X.getD i (0, 0, 0)).2.2 (Y.getD i (0, 0, 0)).2.2 (Z.getD i (0, 0, 0)).2.2

variable {a b}

theorem linE_add {x y z x' y' z' : E} (h : LinE a b x y z) (h' : LinE a b x' y' z') :
    LinE a b (x + x') (y + y') (z + z') := by
  unfold LinE at *; rw [h, h']; ring

theorem linE_zero : LinE a b 0 0 0 := by unfold LinE; ring

theorem linE_ite {p : Prop} [Decidable p] {x y z x' y' z' : E} (h : LinE a b x y z)
    (h' : LinE a b x' y' z') :
    LinE a b (if p then x else x') (if p then y else y') (if p then z else z') := by
  split_ifs <;> assumption

theorem getD_ofFn' {α : Type} {n : ℕ} (f : Fin n → α) (i : ℕ) (d : α) :
    (Array.ofFn f).getD i d = if h : i < n then f ⟨i, h⟩ else d := by
  simp only [Array.getD_eq_getD_getElem?, Array.getElem?_ofFn]
  split <;> simp

theorem getD_push' {α : Type} (X : Array α) (x : α) (i : ℕ) (d : α) :
    (X.push x).getD i d = if i = X.size then x else X.getD i d := by
  simp only [Array.getD_eq_getD_getElem?, Array.getElem?_push]
  split <;> simp

theorem getD_set' {α : Type} (X : Array α) (j : ℕ) (x : α) (i : ℕ) (d : α) :
    (X.set! j x).getD i d = if j = i ∧ j < X.size then x else X.getD i d := by
  simp only [Array.set!_eq_setIfInBounds, Array.getD_eq_getD_getElem?,
    Array.getElem?_setIfInBounds]
  by_cases h1 : j = i
  · subst h1
    by_cases h2 : j < X.size <;> simp [h2]
  · simp [h1]

theorem linA_ofFn {n : ℕ} {f g h : Fin n → E} (hf : ∀ i, LinE a b (f i) (g i) (h i)) :
    LinA a b (Array.ofFn f) (Array.ofFn g) (Array.ofFn h) := by
  refine ⟨by simp, by simp, fun i ↦ ?_⟩
  simp only [getD_ofFn']
  split
  · exact hf _
  · exact linE_zero

theorem linA_push {X Y Z : Array E} {x y z : E} (h : LinA a b X Y Z) (hx : LinE a b x y z) :
    LinA a b (X.push x) (Y.push y) (Z.push z) := by
  refine ⟨by simp [h.s1], by simp [h.s2], fun i ↦ ?_⟩
  simp only [getD_push', h.s1, h.s2]
  split
  · exact hx
  · exact h.get i

theorem linA_set {X Y Z : Array E} {x y z : E} (h : LinA a b X Y Z) (j : ℕ)
    (hx : LinE a b x y z) : LinA a b (X.set! j x) (Y.set! j y) (Z.set! j z) := by
  refine ⟨by simp [h.s1], by simp [h.s2], fun i ↦ ?_⟩
  simp only [getD_set', h.s1, h.s2]
  split
  · exact hx
  · exact h.get i

theorem linA_empty : LinA a b #[] #[] #[] := ⟨rfl, rfl, fun i ↦ by simp [LinE]⟩

theorem linR_empty : LinR a b #[] #[] #[] :=
  ⟨rfl, rfl, fun _ ↦ rfl, fun _ ↦ rfl, fun _ ↦ by simp [LinE], fun _ ↦ by simp [LinE]⟩

theorem linR_push {X Y Z : FlockRows} (h : LinR a b X Y Z) (k : ℕ) {x y z x' y' z' : E}
    (hx : LinE a b x y z) (hx' : LinE a b x' y' z') :
    LinR a b (X.push (k, x, x')) (Y.push (k, y, y')) (Z.push (k, z, z')) := by
  refine ⟨by simp [h.s1], by simp [h.s2], fun i ↦ ?_, fun i ↦ ?_, fun i ↦ ?_, fun i ↦ ?_⟩ <;>
    simp only [getD_push', h.s1, h.s2] <;> split
  all_goals first | rfl | exact hx | exact hx' | exact h.idx1 i | exact h.idx2 i | exact h.l i |
    exact h.r i

/-- A relation kept by three folds' steps holds of their results. -/
theorem foldl_rel3 {α₁ α₂ α₃ β : Type} (P : α₁ → α₂ → α₃ → Prop) {f₁ : α₁ → β → α₁}
    {f₂ : α₂ → β → α₂} {f₃ : α₃ → β → α₃}
    (hs : ∀ s₁ s₂ s₃ x, P s₁ s₂ s₃ → P (f₁ s₁ x) (f₂ s₂ x) (f₃ s₃ x)) :
    ∀ (l : List β) {i₁ : α₁} {i₂ : α₂} {i₃ : α₃}, P i₁ i₂ i₃ →
      P (l.foldl f₁ i₁) (l.foldl f₂ i₂) (l.foldl f₃ i₃)
  | [], _, _, _, h => h
  | x :: l, _, _, _, h => foldl_rel3 P hs l (hs _ _ _ x h)

/-! ## The circuit's words -/

variable {u v w : Array E}

theorem lin_slots (hw : LinA a b u v w) (base : ℕ) :
    LinA a b (flockSlots u base) (flockSlots v base) (flockSlots w base) :=
  linA_ofFn fun _ ↦ hw.get _

theorem lin_literal (hw : LinA a b u v w) (value : ℕ) :
    LinA a b (flockLiteral u value) (flockLiteral v value) (flockLiteral w value) :=
  linA_ofFn fun _ ↦ linE_ite (hw.get _) linE_zero

theorem lin_xor {X₁ X₂ X₃ Y₁ Y₂ Y₃ : FlockWord} (hx : LinA a b X₁ X₂ X₃)
    (hy : LinA a b Y₁ Y₂ Y₃) : LinA a b (flockXor X₁ Y₁) (flockXor X₂ Y₂) (flockXor X₃ Y₃) :=
  linA_ofFn fun _ ↦ linE_add (hx.get _) (hy.get _)

theorem lin_rotr {X₁ X₂ X₃ : FlockWord} (hx : LinA a b X₁ X₂ X₃) (amount : ℕ) :
    LinA a b (flockRotr X₁ amount) (flockRotr X₂ amount) (flockRotr X₃ amount) :=
  linA_ofFn fun _ ↦ hx.get _


/-! ## The adders -/

/-- `flockAdd`'s step. -/
def addStepE (w x y : Array E) (carryBase : ℕ) :
    FlockRows × E × FlockWord → ℕ → FlockRows × E × FlockWord :=
  fun (st : FlockRows × E × FlockWord) bit ↦
    let (rows, carry, output) := st
    let xb := x.getD bit 0
    let yb := y.getD bit 0
    let rows := if bit < 31 then rows.push (carryBase + bit, xb + carry, yb + carry) else rows
    let output := output.push (xb + yb + carry)
    let carry := if bit < 31 then carry + w.getD (carryBase + bit) 0 else carry
    (rows, carry, output)

theorem flockAdd_eq (w : Array E) (rows : FlockRows) (x y : FlockWord) (cb : ℕ) :
    flockAdd w rows x y cb =
      (((List.range 32).foldl (addStepE w x y cb) (rows, 0, #[])).1,
        ((List.range 32).foldl (addStepE w x y cb) (rows, 0, #[])).2.2) := rfl

/-- `flockAdd3`'s majority rows. -/
def add3RowsE (x y z : Array E) (base : ℕ) : FlockRows → ℕ → FlockRows := fun rows bit ↦
  rows.push (base + bit, x.getD bit 0 + z.getD bit 0, y.getD bit 0 + z.getD bit 0)

/-- `flockAdd3`'s majorities. -/
def majorityE (w z : Array E) (base : ℕ) : Array E :=
  Array.ofFn (n := 31) fun bit ↦ w.getD (base + bit.val) 0 + z.getD bit.val 0

/-- `flockAdd3`'s ripple step. -/
def add3StepE (w x y z majority : Array E) (rippleBase : ℕ) :
    FlockRows × E × FlockWord → ℕ → FlockRows × E × FlockWord :=
  fun (st : FlockRows × E × FlockWord) bit ↦
    let (rows, carry, output) := st
    let q := if bit = 0 then 0 else majority.getD (bit - 1) 0
    let left := x.getD bit 0 + y.getD bit 0 + z.getD bit 0 + carry
    let output := output.push (left + q)
    if 1 ≤ bit ∧ bit ≤ 30 then
      (rows.push (rippleBase + bit - 1, left, q + carry),
        carry + w.getD (rippleBase + bit - 1) 0, output)
    else (rows, carry, output)

theorem flockAdd3_eq (w : Array E) (rows : FlockRows) (x y z : FlockWord) (base : ℕ) :
    flockAdd3 w rows x y z base =
      (((List.range 32).foldl (add3StepE w x y z (majorityE w z base) (base + 31))
          ((List.range 31).foldl (add3RowsE x y z base) rows, 0, #[])).1,
        ((List.range 32).foldl (add3StepE w x y z (majorityE w z base) (base + 31))
          ((List.range 31).foldl (add3RowsE x y z base) rows, 0, #[])).2.2) := rfl

/-- The adder's state, related. -/
def AddRel (a b : E) (s₁ s₂ s₃ : FlockRows × E × FlockWord) : Prop :=
  LinR a b s₁.1 s₂.1 s₃.1 ∧ LinE a b s₁.2.1 s₂.2.1 s₃.2.1 ∧ LinA a b s₁.2.2 s₂.2.2 s₃.2.2

variable {a b : E} {u v w : Array E}

/-- **`flockAdd` is linear**: in its weights, its rows and its operands. -/
theorem lin_add (hw : LinA a b u v w) {R₁ R₂ R₃ : FlockRows} (hR : LinR a b R₁ R₂ R₃)
    {X₁ X₂ X₃ Y₁ Y₂ Y₃ : FlockWord} (hx : LinA a b X₁ X₂ X₃) (hy : LinA a b Y₁ Y₂ Y₃)
    (cb : ℕ) :
    LinR a b (flockAdd u R₁ X₁ Y₁ cb).1 (flockAdd v R₂ X₂ Y₂ cb).1 (flockAdd w R₃ X₃ Y₃ cb).1 ∧
      LinA a b (flockAdd u R₁ X₁ Y₁ cb).2 (flockAdd v R₂ X₂ Y₂ cb).2
        (flockAdd w R₃ X₃ Y₃ cb).2 := by
  have key := foldl_rel3 (f₁ := addStepE u X₁ Y₁ cb) (f₂ := addStepE v X₂ Y₂ cb)
    (f₃ := addStepE w X₃ Y₃ cb) (AddRel a b)
    (by
      rintro ⟨r₁, c₁, o₁⟩ ⟨r₂, c₂, o₂⟩ ⟨r₃, c₃, o₃⟩ bit ⟨hr, hc, ho⟩
      simp only [addStepE]
      refine ⟨?_, ?_, linA_push ho (linE_add (linE_add (hx.get _) (hy.get _)) hc)⟩
      · split_ifs
        · exact linR_push hr _ (linE_add (hx.get _) hc) (linE_add (hy.get _) hc)
        · exact hr
      · split_ifs
        · exact linE_add hc (hw.get _)
        · exact hc)
    (List.range 32) (i₁ := (R₁, 0, #[])) (i₂ := (R₂, 0, #[])) (i₃ := (R₃, 0, #[]))
    ⟨hR, linE_zero, linA_empty⟩
  rw [flockAdd_eq, flockAdd_eq, flockAdd_eq]
  exact ⟨key.1, key.2.2⟩

/-- **`flockAdd3` is linear**. -/
theorem lin_add3 (hw : LinA a b u v w) {R₁ R₂ R₃ : FlockRows} (hR : LinR a b R₁ R₂ R₃)
    {X₁ X₂ X₃ Y₁ Y₂ Y₃ Z₁ Z₂ Z₃ : FlockWord} (hx : LinA a b X₁ X₂ X₃)
    (hy : LinA a b Y₁ Y₂ Y₃) (hz : LinA a b Z₁ Z₂ Z₃) (base : ℕ) :
    LinR a b (flockAdd3 u R₁ X₁ Y₁ Z₁ base).1 (flockAdd3 v R₂ X₂ Y₂ Z₂ base).1
        (flockAdd3 w R₃ X₃ Y₃ Z₃ base).1 ∧
      LinA a b (flockAdd3 u R₁ X₁ Y₁ Z₁ base).2 (flockAdd3 v R₂ X₂ Y₂ Z₂ base).2
        (flockAdd3 w R₃ X₃ Y₃ Z₃ base).2 := by
  have hrows := foldl_rel3 (f₁ := add3RowsE X₁ Y₁ Z₁ base) (f₂ := add3RowsE X₂ Y₂ Z₂ base)
    (f₃ := add3RowsE X₃ Y₃ Z₃ base) (LinR a b)
    (fun _ _ _ bit hr ↦ linR_push hr _ (linE_add (hx.get bit) (hz.get bit))
      (linE_add (hy.get bit) (hz.get bit))) (List.range 31) hR
  have hm : LinA a b (majorityE u Z₁ base) (majorityE v Z₂ base) (majorityE w Z₃ base) :=
    linA_ofFn fun _ ↦ linE_add (hw.get _) (hz.get _)
  have key := foldl_rel3 (f₁ := add3StepE u X₁ Y₁ Z₁ (majorityE u Z₁ base) (base + 31))
    (f₂ := add3StepE v X₂ Y₂ Z₂ (majorityE v Z₂ base) (base + 31))
    (f₃ := add3StepE w X₃ Y₃ Z₃ (majorityE w Z₃ base) (base + 31)) (AddRel a b)
    (by
      rintro ⟨r₁, c₁, o₁⟩ ⟨r₂, c₂, o₂⟩ ⟨r₃, c₃, o₃⟩ bit ⟨hr, hc, ho⟩
      have hq := linE_ite (p := bit = 0) (linE_zero (a := a) (b := b)) (hm.get (bit - 1))
      have hl := linE_add (linE_add (linE_add (hx.get bit) (hy.get bit)) (hz.get bit)) hc
      simp only [add3StepE]
      by_cases hb : 1 ≤ bit ∧ bit ≤ 30
      · rw [ite_eq_left hb, ite_eq_left hb, ite_eq_left hb]
        exact ⟨linR_push hr _ hl (linE_add hq hc), linE_add hc (hw.get _),
          linA_push ho (linE_add hl hq)⟩
      · rw [ite_eq_right hb, ite_eq_right hb, ite_eq_right hb]
        exact ⟨hr, hc, linA_push ho (linE_add hl hq)⟩)
    (List.range 32) (i₁ := (_, 0, #[])) (i₂ := (_, 0, #[])) (i₃ := (_, 0, #[]))
    ⟨hrows, linE_zero, linA_empty⟩
  rw [flockAdd3_eq, flockAdd3_eq, flockAdd3_eq]
  exact ⟨key.1, key.2.2⟩

/-! ## Arrays of words -/

/-- Three arrays of words of one size, related word by word. -/
structure LinW (a b : E) (X Y Z : Array (Array E)) : Prop where
  s1 : X.size = Z.size
  s2 : Y.size = Z.size
  get : ∀ i, LinA a b (X.getD i #[]) (Y.getD i #[]) (Z.getD i #[])

theorem linW_ofFn {n : ℕ} {f g h : Fin n → Array E} (hf : ∀ i, LinA a b (f i) (g i) (h i)) :
    LinW a b (Array.ofFn f) (Array.ofFn g) (Array.ofFn h) := by
  refine ⟨by simp, by simp, fun i ↦ ?_⟩
  simp only [getD_ofFn']
  split
  · exact hf _
  · exact linA_empty

theorem linW_set {X Y Z : Array (Array E)} {x y z : Array E} (h : LinW a b X Y Z) (j : ℕ)
    (hx : LinA a b x y z) : LinW a b (X.set! j x) (Y.set! j y) (Z.set! j z) := by
  refine ⟨by simp [h.s1], by simp [h.s2], fun i ↦ ?_⟩
  simp only [getD_set', h.s1, h.s2]
  split
  · exact hx
  · exact h.get i

/-! ## The stages -/

theorem lin_rows0 (hw : LinA a b u v w) {o₁ o₂ o₃ : E} (ho : LinE a b o₁ o₂ o₃)
    (L : List (ℕ × ℕ)) {R₁ R₂ R₃ : FlockRows} (hR : LinR a b R₁ R₂ R₃) :
    LinR a b (L.foldl (rows0StepE u o₁) R₁) (L.foldl (rows0StepE v o₂) R₂)
      (L.foldl (rows0StepE w o₃) R₃) :=
  foldl_rel3 (LinR a b) (fun _ _ _ x hr ↦ by
    obtain ⟨base, len⟩ := x
    exact foldl_rel3 (LinR a b) (fun _ _ _ i h ↦ linR_push h (base + i) (hw.get (base + i)) ho)
      (List.range len) hr) L hR

/-- The shift's state, related. -/
def ShiftRel (a b : E) (s₁ s₂ s₃ : FlockRows × Array (Array E) × ℕ) : Prop :=
  LinR a b s₁.1 s₂.1 s₃.1 ∧ LinW a b s₁.2.1 s₂.2.1 s₃.2.1 ∧ s₁.2.2 = s₃.2.2 ∧ s₂.2.2 = s₃.2.2

theorem lin_shift (hw : LinA a b u v w) {o₁ o₂ o₃ : E} (ho : LinE a b o₁ o₂ o₃) (sb : ℕ)
    (L : List (ℕ × ℕ × ℕ)) {i₁ i₂ i₃ : FlockRows × Array (Array E) × ℕ}
    (hi : ShiftRel a b i₁ i₂ i₃) :
    ShiftRel a b (L.foldl (shiftStepE u o₁ sb) i₁) (L.foldl (shiftStepE v o₂ sb) i₂)
      (L.foldl (shiftStepE w o₃ sb) i₃) := by
  refine foldl_rel3 (ShiftRel a b) ?_ L hi
  rintro ⟨r₁, p₁, b₁⟩ ⟨r₂, p₂, b₂⟩ ⟨r₃, p₃, b₃⟩ ⟨sel, step, outs⟩ ⟨hr, hp, e₁, e₂⟩
  dsimp only at e₁ e₂ hr hp
  subst b₁ b₂
  have hs := linE_add (hw.get (sb + sel))
    (linE_ite (p := (flockShiftDefault >>> sel) % 2 = 1) ho linE_zero)
  refine ⟨?_, ?_, rfl, rfl⟩
  · exact foldl_rel3 (LinR a b) (fun _ _ _ i h ↦ foldl_rel3 (LinR a b) (fun _ _ _ k h' ↦
      linR_push h' (b₃ + 8 * i + k) hs
        (linE_add ((hp.get i).get k) ((hp.get (i + step)).get k))) (List.range 8) h)
      (List.range outs) hr
  · exact linW_ofFn fun i ↦ linA_ofFn fun k ↦
      linE_add ((hp.get i.val).get k.val) (hw.get (b₃ + 8 * i.val + k.val))

theorem lin_state (hw : LinA a b u v w) : LinW a b (stateE u) (stateE v) (stateE w) := by
  refine linW_ofFn fun word ↦ ?_
  dsimp only
  by_cases h8 : word.val < 8
  · rw [ite_eq_left h8, ite_eq_left h8, ite_eq_left h8]
    exact lin_slots hw _
  · rw [ite_eq_right h8, ite_eq_right h8, ite_eq_right h8]
    by_cases h12 : word.val < 12
    · rw [ite_eq_left h12, ite_eq_left h12, ite_eq_left h12]
      exact lin_literal hw _
    · rw [ite_eq_right h12, ite_eq_right h12, ite_eq_right h12]
      by_cases h14 : word.val = 14
      · rw [ite_eq_left h14, ite_eq_left h14, ite_eq_left h14]
        exact linA_ofFn fun bit ↦ linE_ite linE_zero ((lin_slots hw _).get bit.val)
      · rw [ite_eq_right h14, ite_eq_right h14, ite_eq_right h14]
        exact lin_slots hw _

theorem lin_source (hw : LinA a b u v w) (xBase : ℕ) :
    LinW a b (sourceE u xBase) (sourceE v xBase) (sourceE w xBase) :=
  linW_ofFn fun _ ↦ linA_ofFn fun _ ↦ hw.get _

theorem lin_message (hw : LinA a b u v w) {P₁ P₂ P₃ : Array (Array E)} (hP : LinW a b P₁ P₂ P₃) :
    LinW a b (messageE u P₁) (messageE v P₂) (messageE w P₃) :=
  linW_ofFn fun _ ↦ linA_ofFn fun _ ↦ linE_add (hw.get _) ((hP.get _).get _)

def WalkRel (a b : E) (s₁ s₂ s₃ : FlockRows × Array FlockWord) : Prop :=
  LinR a b s₁.1 s₂.1 s₃.1 ∧ LinW a b s₁.2 s₂.2 s₃.2

theorem lin_gate (hw : LinA a b u v w) {M₁ M₂ M₃ : Array FlockWord} (hM : LinW a b M₁ M₂ M₃)
    (sigma : List ℕ) (round : ℕ) (s₁ s₂ s₃ : FlockRows × Array FlockWord) (x : List ℕ × ℕ)
    (hs : WalkRel a b s₁ s₂ s₃) :
    WalkRel a b (gateE u M₁ sigma round s₁ x) (gateE v M₂ sigma round s₂ x)
      (gateE w M₃ sigma round s₃ x) := by
  obtain ⟨r₁, t₁⟩ := s₁
  obtain ⟨r₂, t₂⟩ := s₂
  obtain ⟨r₃, t₃⟩ := s₃
  obtain ⟨lanes, gi⟩ := x
  obtain ⟨hr, ht⟩ := hs
  dsimp only at hr ht
  unfold gateE
  dsimp only
  have h1 := lin_add3 hw hr (ht.get (lanes.getD 0 0)) (ht.get (lanes.getD 1 0))
    (hM.get (sigma.getD (2 * gi) 0)) (1280 + 184 * (round * 8 + gi))
  generalize flockAdd3 u r₁ _ _ _ _ = p₁ at h1 ⊢
  generalize flockAdd3 v r₂ _ _ _ _ = p₂ at h1 ⊢
  generalize flockAdd3 w r₃ _ _ _ _ = p₃ at h1 ⊢
  obtain ⟨q₁, a₁⟩ := p₁
  obtain ⟨q₂, a₂⟩ := p₂
  obtain ⟨q₃, a₃⟩ := p₃
  dsimp only at h1 ⊢
  have hd1 := lin_rotr (lin_xor (ht.get (lanes.getD 3 0)) h1.2) 16
  have h2 := lin_add hw h1.1 (ht.get (lanes.getD 2 0)) hd1 (1280 + 184 * (round * 8 + gi) + 61)
  generalize flockAdd u q₁ _ _ _ = p₁ at h2 ⊢
  generalize flockAdd v q₂ _ _ _ = p₂ at h2 ⊢
  generalize flockAdd w q₃ _ _ _ = p₃ at h2 ⊢
  obtain ⟨q₁, c₁⟩ := p₁
  obtain ⟨q₂, c₂⟩ := p₂
  obtain ⟨q₃, c₃⟩ := p₃
  dsimp only at h2 ⊢
  have hb1 := lin_rotr (lin_xor (ht.get (lanes.getD 1 0)) h2.2) 12
  have h3 := lin_add3 hw h2.1 h1.2 hb1 (hM.get (sigma.getD (2 * gi + 1) 0))
    (1280 + 184 * (round * 8 + gi) + 92)
  generalize flockAdd3 u q₁ _ _ _ _ = p₁ at h3 ⊢
  generalize flockAdd3 v q₂ _ _ _ _ = p₂ at h3 ⊢
  generalize flockAdd3 w q₃ _ _ _ _ = p₃ at h3 ⊢
  obtain ⟨q₁, e₁⟩ := p₁
  obtain ⟨q₂, e₂⟩ := p₂
  obtain ⟨q₃, e₃⟩ := p₃
  dsimp only at h3 ⊢
  have hd2 := lin_rotr (lin_xor hd1 h3.2) 8
  have h4 := lin_add hw h3.1 h2.2 hd2 (1280 + 184 * (round * 8 + gi) + 153)
  generalize flockAdd u q₁ _ _ _ = p₁ at h4 ⊢
  generalize flockAdd v q₂ _ _ _ = p₂ at h4 ⊢
  generalize flockAdd w q₃ _ _ _ = p₃ at h4 ⊢
  obtain ⟨q₁, f₁⟩ := p₁
  obtain ⟨q₂, f₂⟩ := p₂
  obtain ⟨q₃, f₃⟩ := p₃
  dsimp only at h4 ⊢
  have hb2 := lin_rotr (lin_xor hb1 h4.2) 7
  exact ⟨h4.1, linW_set (linW_set (linW_set (linW_set ht (lanes.getD 0 0) h3.2)
    (lanes.getD 1 0) hb2) (lanes.getD 2 0) h4.2) (lanes.getD 3 0) hd2⟩


theorem lin_gateStep (hw : LinA a b u v w) {M₁ M₂ M₃ : Array FlockWord}
    (hM : LinW a b M₁ M₂ M₃) (s₁ s₂ s₃ : FlockRows × Array FlockWord) (x : List ℕ × ℕ)
    (hs : WalkRel a b s₁ s₂ s₃) :
    WalkRel a b (gateStepE u M₁ s₁ x) (gateStepE v M₂ s₂ x) (gateStepE w M₃ s₃ x) := by
  obtain ⟨sigma, round⟩ := x
  unfold gateStepE
  dsimp only
  exact foldl_rel3 (f₁ := gateE u M₁ sigma round) (f₂ := gateE v M₂ sigma round)
    (f₃ := gateE w M₃ sigma round) (WalkRel a b)
    (fun _ _ _ y h ↦ lin_gate hw hM sigma round _ _ _ y h) blake3GLanes.zipIdx hs

/-- Two pairs of arrays related: both halves. -/
structure LinPair (a b : E) (p q r : Array E × Array E) : Prop where
  fst : LinA a b p.1 q.1 r.1
  snd : LinA a b p.2 q.2 r.2

theorem linA_replicate (n : ℕ) :
    LinA a b (Array.replicate n 0) (Array.replicate n 0) (Array.replicate n 0) :=
  ⟨rfl, rfl, fun i ↦ by
    simp only [Array.getD_eq_getD_getElem?, Array.getElem?_replicate]
    split <;> simp [LinE]⟩

theorem list_foldl_range {α β : Type} (f : α → β → α) (d : β) :
    ∀ (l : List β) (init : α),
      l.foldl f init = (List.range l.length).foldl (fun acc i ↦ f acc (l.getD i d)) init
  | [], _ => rfl
  | x :: l, init => by
    rw [List.foldl_cons, list_foldl_range f d l (f init x), List.length_cons,
      List.range_succ_eq_map, List.foldl_cons, List.foldl_map]
    rfl

theorem array_foldl_range {α β : Type} (f : α → β → α) (d : β) (X : Array β) (init : α) :
    X.foldl f init = (List.range X.size).foldl (fun acc i ↦ f acc (X.getD i d)) init := by
  rw [← Array.foldl_toList, list_foldl_range f d X.toList init, Array.length_toList]
  congr 1
  funext acc i
  simp only [Array.getD_eq_getD_getElem?, List.getD_eq_getElem?_getD, Array.getElem?_toList]

/-- **The last fold is linear**: rows related give both arrays related. -/
theorem lin_fin {R₁ R₂ R₃ : FlockRows} (hR : LinR a b R₁ R₂ R₃) (n : ℕ) :
    LinPair a b (R₁.foldl finStepE (Array.replicate n 0, Array.replicate n 0))
      (R₂.foldl finStepE (Array.replicate n 0, Array.replicate n 0))
      (R₃.foldl finStepE (Array.replicate n 0, Array.replicate n 0)) := by
  rw [array_foldl_range _ (0, 0, 0) R₁, array_foldl_range _ (0, 0, 0) R₂,
    array_foldl_range _ (0, 0, 0) R₃, hR.s1, hR.s2]
  refine foldl_rel3 (LinPair a b) ?_ (List.range R₃.size)
    ⟨linA_replicate n, linA_replicate n⟩
  rintro ⟨l₁, r₁⟩ ⟨l₂, r₂⟩ ⟨l₃, r₃⟩ i ⟨hl, hr⟩
  have e1 := hR.idx1 i
  have e2 := hR.idx2 i
  have hl' := hR.l i
  have hr' := hR.r i
  generalize R₁.getD i (0, 0, 0) = x₁ at e1 hl' hr' ⊢
  generalize R₂.getD i (0, 0, 0) = x₂ at e2 hl' hr' ⊢
  generalize R₃.getD i (0, 0, 0) = x₃ at e1 e2 hl' hr' ⊢
  obtain ⟨k₁, y₁, z₁⟩ := x₁
  obtain ⟨k₂, y₂, z₂⟩ := x₂
  obtain ⟨k₃, y₃, z₃⟩ := x₃
  dsimp only at e1 e2 hl' hr' ⊢
  subst e1 e2
  exact ⟨linA_set hl _ hl', linA_set hr _ hr'⟩

theorem lin_out {T₁ T₂ T₃ : Array FlockWord} (hT : LinW a b T₁ T₂ T₃) {o₁ o₂ o₃ : E}
    (ho : LinE a b o₁ o₂ o₃) (L : List ℕ) {R₁ R₂ R₃ : FlockRows} (hR : LinR a b R₁ R₂ R₃) :
    LinR a b (L.foldl (outStepE T₁ o₁) R₁) (L.foldl (outStepE T₂ o₂) R₂)
      (L.foldl (outStepE T₃ o₃) R₃) :=
  foldl_rel3 (LinR a b) (fun s₁ s₂ s₃ word h ↦ by
    unfold outStepE
    exact foldl_rel3 (LinR a b) (fun _ _ _ bit h' ↦
      linR_push h' (256 + 32 * word + bit)
        ((lin_xor (hT.get word) (hT.get (word + 8))).get bit) ho) (List.range 32) h) L hR

theorem lin_blake3RowValues (hw : LinA a b u v w) :
    LinPair a b (blake3RowValues u) (blake3RowValues v) (blake3RowValues w) := by
  have hone : LinE a b (u.getD blake3ConstantColumn 0) (v.getD blake3ConstantColumn 0)
      (w.getD blake3ConstantColumn 0) := hw.get _
  rw [blake3RowValues.eq_1, blake3RowValues.eq_1, blake3RowValues.eq_1]
  generalize blake3Sigma.zipIdx = SL
  generalize blake3GLanes.zipIdx = lanesL
  generalize flockShiftStages = stagesL
  generalize ([(0, 256), (640, 512), (1152, 128), ((1280 + 184 * blake3Sigma.length * blake3GLanes.length), 768)] : List (ℕ × ℕ)) = L0
  generalize hP₁ : List.foldl _ _ stagesL = P₁
  generalize hP₂ : List.foldl _ _ stagesL = P₂
  generalize hP₃ : List.foldl _ _ stagesL = P₃
  have hsh : ShiftRel a b P₁ P₂ P₃ := by
    rw [← hP₁, ← hP₂, ← hP₃]
    exact lin_shift hw hone (1216 + 8) stagesL
      (i₁ := (L0.foldl (rows0StepE u (u.getD blake3ConstantColumn 0)) #[], sourceE u (1280 + 184 * blake3Sigma.length * blake3GLanes.length), (1280 + 184 * blake3Sigma.length * blake3GLanes.length) + 768))
      (i₂ := (L0.foldl (rows0StepE v (v.getD blake3ConstantColumn 0)) #[], sourceE v (1280 + 184 * blake3Sigma.length * blake3GLanes.length), (1280 + 184 * blake3Sigma.length * blake3GLanes.length) + 768))
      (i₃ := (L0.foldl (rows0StepE w (w.getD blake3ConstantColumn 0)) #[], sourceE w (1280 + 184 * blake3Sigma.length * blake3GLanes.length), (1280 + 184 * blake3Sigma.length * blake3GLanes.length) + 768))
      ⟨lin_rows0 hw hone L0 linR_empty, lin_source hw (1280 + 184 * blake3Sigma.length * blake3GLanes.length), rfl, rfl⟩
  clear hP₁ hP₂ hP₃
  generalize hW₁ : List.foldl _ _ SL = W₁
  generalize hW₂ : List.foldl _ _ SL = W₂
  generalize hW₃ : List.foldl _ _ SL = W₃
  have hW : WalkRel a b W₁ W₂ W₃ := by
    rw [← hW₁, ← hW₂, ← hW₃]
    refine foldl_rel3 (WalkRel a b) (fun s₁ s₂ s₃ x h ↦ ?_) SL ⟨hsh.1, lin_state hw⟩
    obtain ⟨sigma, round⟩ := x
    dsimp only
    have hM := lin_message hw hsh.2.1
    unfold messageE at hM
    refine foldl_rel3 (WalkRel a b) (fun t₁ t₂ t₃ y hy ↦ ?_) lanesL h
    obtain ⟨r₁, t₁⟩ := t₁
    obtain ⟨r₂, t₂⟩ := t₂
    obtain ⟨r₃, t₃⟩ := t₃
    obtain ⟨lanes, gi⟩ := y
    obtain ⟨hr, ht⟩ := hy
    dsimp only at hr ht ⊢
    have h1 := lin_add3 hw hr (ht.get (lanes.getD 0 0)) (ht.get (lanes.getD 1 0))
      (hM.get (sigma.getD (2 * gi) 0)) (1280 + 184 * (round * 8 + gi))
    generalize flockAdd3 u r₁ _ _ _ _ = p₁ at h1 ⊢
    generalize flockAdd3 v r₂ _ _ _ _ = p₂ at h1 ⊢
    generalize flockAdd3 w r₃ _ _ _ _ = p₃ at h1 ⊢
    obtain ⟨q₁, a₁⟩ := p₁
    obtain ⟨q₂, a₂⟩ := p₂
    obtain ⟨q₃, a₃⟩ := p₃
    dsimp only at h1 ⊢
    have hd1 := lin_rotr (lin_xor (ht.get (lanes.getD 3 0)) h1.2) 16
    have h2 := lin_add hw h1.1 (ht.get (lanes.getD 2 0)) hd1 (1280 + 184 * (round * 8 + gi) + 61)
    generalize flockAdd u q₁ _ _ _ = p₁ at h2 ⊢
    generalize flockAdd v q₂ _ _ _ = p₂ at h2 ⊢
    generalize flockAdd w q₃ _ _ _ = p₃ at h2 ⊢
    obtain ⟨q₁, c₁⟩ := p₁
    obtain ⟨q₂, c₂⟩ := p₂
    obtain ⟨q₃, c₃⟩ := p₃
    dsimp only at h2 ⊢
    have hb1 := lin_rotr (lin_xor (ht.get (lanes.getD 1 0)) h2.2) 12
    have h3 := lin_add3 hw h2.1 h1.2 hb1 (hM.get (sigma.getD (2 * gi + 1) 0))
      (1280 + 184 * (round * 8 + gi) + 92)
    generalize flockAdd3 u q₁ _ _ _ _ = p₁ at h3 ⊢
    generalize flockAdd3 v q₂ _ _ _ _ = p₂ at h3 ⊢
    generalize flockAdd3 w q₃ _ _ _ _ = p₃ at h3 ⊢
    obtain ⟨q₁, e₁⟩ := p₁
    obtain ⟨q₂, e₂⟩ := p₂
    obtain ⟨q₃, e₃⟩ := p₃
    dsimp only at h3 ⊢
    have hd2 := lin_rotr (lin_xor hd1 h3.2) 8
    have h4 := lin_add hw h3.1 h2.2 hd2 (1280 + 184 * (round * 8 + gi) + 153)
    generalize flockAdd u q₁ _ _ _ = p₁ at h4 ⊢
    generalize flockAdd v q₂ _ _ _ = p₂ at h4 ⊢
    generalize flockAdd w q₃ _ _ _ = p₃ at h4 ⊢
    obtain ⟨q₁, f₁⟩ := p₁
    obtain ⟨q₂, f₂⟩ := p₂
    obtain ⟨q₃, f₃⟩ := p₃
    dsimp only at h4 ⊢
    have hb2 := lin_rotr (lin_xor hb1 h4.2) 7
    exact ⟨h4.1, linW_set (linW_set (linW_set (linW_set ht (lanes.getD 0 0) h3.2)
      (lanes.getD 1 0) hb2) (lanes.getD 2 0) h4.2) (lanes.getD 3 0) hd2⟩
  clear hW₁ hW₂ hW₃
  obtain ⟨R₁, T₁⟩ := W₁
  obtain ⟨R₂, T₂⟩ := W₂
  obtain ⟨R₃, T₃⟩ := W₃
  obtain ⟨hR, hT⟩ := hW
  dsimp only at hR hT ⊢
  exact lin_fin (linR_push (lin_out hT hone (List.range 8) hR) _ hone hone) _

/-! ## The matrix view -/

/-- The unit weight at column `c`: `1` there, `0` at every other of the `2^blake3R1csLogSize`
columns. -/
def unitW (c : ℕ) : Array E :=
  Array.ofFn (n := 2 ^ blake3R1csLogSize) fun i ↦ if i.val = c then 1 else 0

/-- `w`'s first `k` columns, the rest zero. -/
def partialW (w : Array E) (k : ℕ) : Array E :=
  Array.ofFn (n := 2 ^ blake3R1csLogSize) fun i ↦ if i.val < k then w.getD i.val 0 else 0

/-- `A₀[r][c]`: row `r` of the walk on the unit weight at `c` (`A₀ w`'s array). -/
def matA0 (r c : ℕ) : E := (blake3RowValues (unitW c)).1.getD r 0

/-- `B₀[r][c]`: row `r` of the walk on the unit weight at `c` (`B₀ w`'s array). -/
def matB0 (r c : ℕ) : E := (blake3RowValues (unitW c)).2.getD r 0

theorem lin_partialW_zero (w : Array E) :
    LinA 0 0 (partialW w 0) (partialW w 0) (partialW w 0) := by
  refine ⟨rfl, rfl, fun i ↦ ?_⟩
  unfold LinE partialW
  simp only [getD_ofFn']
  split_ifs <;> first | (exfalso; omega) | ring1

theorem lin_partialW_succ (w : Array E) (k : ℕ) :
    LinA 1 (w.getD k 0) (partialW w k) (unitW k) (partialW w (k + 1)) := by
  refine ⟨by simp [partialW], by simp [partialW, unitW], fun i ↦ ?_⟩
  unfold LinE partialW unitW
  simp only [getD_ofFn']
  split_ifs <;> first | (exfalso; omega) | ring1 | (subst_vars; ring1)

/-- **`A₀ w`, row by row**, on `w`'s first `k` columns: `Σ_(c < k) A₀[r][c] · w[c]`. -/
theorem getD_fst_partialW (w : Array E) (r : ℕ) :
    ∀ k, (blake3RowValues (partialW w k)).1.getD r 0 =
      ∑ c ∈ range k, matA0 r c * w.getD c 0
  | 0 => by
    rw [(lin_blake3RowValues (lin_partialW_zero w)).fst.get r]
    simp
  | k + 1 => by
    rw [(lin_blake3RowValues (lin_partialW_succ w k)).fst.get r, getD_fst_partialW w r k,
      sum_range_succ]
    unfold matA0
    ring

/-- **`B₀ w`, row by row**, on `w`'s first `k` columns. -/
theorem getD_snd_partialW (w : Array E) (r : ℕ) :
    ∀ k, (blake3RowValues (partialW w k)).2.getD r 0 =
      ∑ c ∈ range k, matB0 r c * w.getD c 0
  | 0 => by
    rw [(lin_blake3RowValues (lin_partialW_zero w)).snd.get r]
    simp
  | k + 1 => by
    rw [(lin_blake3RowValues (lin_partialW_succ w k)).snd.get r, getD_snd_partialW w r k,
      sum_range_succ]
    unfold matB0
    ring

theorem partialW_size (w : Array E) (hw : w.size = 2 ^ blake3R1csLogSize) :
    partialW w (2 ^ blake3R1csLogSize) = w := by
  apply Array.ext
  · simp [partialW, hw]
  · intro i h₁ h₂
    simp only [partialW, Array.getElem_ofFn]
    have hi : i < 2 ^ blake3R1csLogSize := by simpa [partialW] using h₁
    simp [hi, Array.getD_eq_getD_getElem?, h₂]

/-- **The walk is the matrices applied to the weights**: for weights on the
`2^blake3R1csLogSize` columns, `(A₀ w)[r] = Σ_c A₀[r][c] · w[c]`. -/
theorem getD_blake3RowValues_fst (w : Array E) (hw : w.size = 2 ^ blake3R1csLogSize) (r : ℕ) :
    (blake3RowValues w).1.getD r 0 =
      ∑ c ∈ range (2 ^ blake3R1csLogSize), matA0 r c * w.getD c 0 := by
  rw [← getD_fst_partialW, partialW_size w hw]

/-- `(B₀ w)[r] = Σ_c B₀[r][c] · w[c]`. -/
theorem getD_blake3RowValues_snd (w : Array E) (hw : w.size = 2 ^ blake3R1csLogSize) (r : ℕ) :
    (blake3RowValues w).2.getD r 0 =
      ∑ c ∈ range (2 ^ blake3R1csLogSize), matB0 r c * w.getD c 0 := by
  rw [← getD_snd_partialW, partialW_size w hw]

end Rel

end

end LeanVM.Guest.Batch.Lin
