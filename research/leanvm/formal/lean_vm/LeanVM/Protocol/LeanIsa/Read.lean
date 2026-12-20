/-
  LeanVM.Protocol.LeanIsa.Read

  Reading the leanISA stack: a committed column's cells at its block's offset, a `KECCAK` input
  lane's or spare column's cells at its slot of `QKECCAK`, an output lane's as the permutation of
  the input lanes.
-/

module

public import LeanVM.Protocol.LeanIsa

/-!
# Reading the leanISA stack

The leanISA instance reads every column off the one stack `q`. Cell `x` of a committed column `c`
is the stack's cell `x + offset`, at the offset of `c`'s block (`column_committed`). Cell `x` of
input lane `l` of the `KECCAK` table is the stack's cell `x + l · 2^τ` past `QKECCAK`'s offset,
which is word `x` of slot `l` of the Keccak region (`column_inCol`); cell `x` of a column riding
a spare slot is word `x` of its slot `50 … 63` (`column_spare`). Cell `x` of output lane `l`
is lane `l` of Keccak-f[1600] of the state the region's slots `0 … 24` hold at step `x`
(`column_outCol`): the derived column, read through the same slices.
-/

namespace LeanVM.Protocol.LeanIsa

open LeanVM.Parameters LeanVM.Semantics LeanVM.Arithmetization CompPoly CMlPolynomialEval

@[expose] public section

variable (prog : LeanIsaProgram) (s : Sizes) (q : Column (leanIsaμ prog s))

/-- An output lane is a lane. -/
theorem IsOut.isLane {c : Col} (h : IsOut c) : IsLane c := ⟨h.1, by have := h.2.1; omega, h.2.2⟩

/-- An output lane is virtual. -/
theorem IsOut.isVirtual {c : Col} (h : IsOut c) : IsVirtual c := h.isLane.isVirtual

/-- A spare column is not an output lane. -/
theorem IsSpare.not_isOut {c : Col} (h : IsSpare c) : ¬ IsOut c := fun ho ↦ by
  have := ho.2.1; have := h.2; omega

/-- Only the output lanes are derived. -/
theorem derived_eq_none {c : Col} (h : ¬ IsOut c) : derived prog s c = none := by
  simp [derived, h]

/-- A column that is not derived is read off the stack through the layout. -/
theorem column_of_not_isOut {c : Col} (h : ¬ IsOut c) :
    (leanIsaInstance prog s).column q c = (layout prog s).read q c := by
  unfold M3Instance.column
  rw [show (leanIsaInstance prog s).derived c = none from derived_eq_none prog s h]
  rfl

/-- A `BLAKE3` value limb is not an output lane. -/
theorem IsLimb.not_isOut {c : Col} (h : IsLimb c) : ¬ IsOut c := fun ho ↦ by
  have := ho.1.symm.trans h.1
  simp [opIdx] at this

/-- A `BLAKE3` value limb does not ride `QKECCAK`. -/
theorem IsLimb.not_isKVirtual {c : Col} (h : IsLimb c) : ¬ IsKVirtual c := fun hk ↦ by
  have := hk.1.symm.trans h.1
  simp [opIdx] at this

/-- A cell of a column that is not derived, in one of its pieces, is that piece's cell. -/
private theorem column_get_piece {c : Col} (h : ¬ IsOut c) (p : LPiece (leanIsaμ prog s) (kappa prog s c))
    (hp : p ∈ colPieces prog s c) (x : Fin (2 ^ kappa prog s c)) (hx : p.cube.Mem x) :
    ((leanIsaInstance prog s).column q c).values.get x = p.cell q (PLayout.lowIndex p.cube x) := by
  rw [column_of_not_isOut prog s q h]
  exact PLayout.read_get_of_mem (layout prog s) q c p hp x hx

/-- A cell of a column that is not derived, in none of its pieces, is `0`. -/
private theorem column_get_none {c : Col} (h : ¬ IsOut c) (x : Fin (2 ^ kappa prog s c))
    (hx : ∀ p ∈ colPieces prog s c, ¬ p.cube.Mem x) :
    ((leanIsaInstance prog s).column q c).values.get x = 0 := by
  rw [column_of_not_isOut prog s q h]
  exact PLayout.read_get_of_not_mem (layout prog s) q c x hx

/-- Two cells of a vector at equal indices are equal. -/
private theorem getElem_idx {n : ℕ} (v : Vector K n) {a b : ℕ} (h : a = b) (ha : a < n)
    (hb : b < n) : v[a] = v[b] := by
  subst h; rfl

/-- The pieces of a committed column in one piece: its block, whole. -/
theorem colPieces_committed (c : Col) (h : ¬ IsVirtual c) (h2 : ¬ HasSecond c) :
    colPieces prog s c = [LPiece.ofLayout (blockLayout prog s) (blockOf c h) (SubCube.whole (kappa prog s c))
      (size_blockOf prog s c h h2)] := by
  have hk : ¬ IsKVirtual c := fun h' ↦ h (.inl h')
  have hl : ¬ IsLimb c := fun h' ↦ h (.inr h')
  have hf : ¬ c = flockCol := fun h' ↦ h2 (.inl h')
  have hb : ¬ c.1 = opIdx 6 := fun h' ↦ h2 (.inr h')
  unfold colPieces
  rw [dite_eq_right hk, dite_eq_right hl, dite_eq_right hf, dite_eq_right hb]

/-- Cell `x` of a committed column in one piece is the stack's cell `x` past its block's
offset. -/
theorem column_committed (c : Col) (h : ¬ IsVirtual c) (h2 : ¬ HasSecond c)
    (x : Fin (2 ^ kappa prog s c)) :
    ((leanIsaInstance prog s).column q c).values.get x =
      q.values[x.val + (blocks prog s).offset (blockOf c h)]'(by
        have := (blocks prog s).offset_add_pow_le_total (blockOf c h)
        have := blocks_fits prog s
        have h1 := x.isLt
        have h2 : 2 ^ kappa prog s c = 2 ^ (blocks prog s).size (blockOf c h) := by
          rw [size_blockOf prog s c h h2]
        omega) := by
  rw [column_get_piece prog s q (fun ho ↦ h ho.isVirtual) _
    (by rw [colPieces_committed prog s c h h2]; exact List.mem_singleton_self _) x
    (SubCube.mem_whole x)]
  refine (LPiece.ofLayout_block_cell _ _ _ _ _ _ _).trans ?_
  simp only [PLayout.lowIndex, LPiece.ofLayout, SubCube.whole, Nat.mod_eq_of_lt x.isLt]

/-! ## The committed `BLAKE3` columns, in two pieces -/

/-- A committed `BLAKE3` column is in two pieces. -/
theorem HasSecond.of_blake3 {c : Col} (hb : c.1 = opIdx 6) : HasSecond c := .inr hb

/-- The pieces of a committed `BLAKE3` column: its first and second blocks. -/
theorem colPieces_blake3 (c : Col) (h : ¬ IsVirtual c) (hb : c.1 = opIdx 6) :
    colPieces prog s c =
      [LPiece.ofLayout (blockLayout prog s) (blockOf c h)
          (firstCube s _ (kappa_of_blake3 prog s hb).symm) (size_blockOf_blake3 prog s c h hb),
        LPiece.ofLayout (blockLayout prog s) (blockOf2 c h (.inr hb))
          (secondCube s _ (kappa_of_blake3 prog s hb).symm)
          (size_blockOf2_blake3 prog s c h hb)] := by
  have hk : ¬ IsKVirtual c := fun h' ↦ h (.inl h')
  have hl : ¬ IsLimb c := fun h' ↦ h (.inr h')
  have hf : ¬ c = flockCol := fun e ↦ by rw [e] at hb; exact absurd hb (by decide)
  unfold colPieces
  rw [dite_eq_right hk, dite_eq_right hl, dite_eq_right hf, dite_eq_left hb]

/-- Cell `x < 2 ^ piece1` of a committed `BLAKE3` column is the stack's cell `x` past its first
block's offset. -/
theorem column_blake3_first (c : Col) (h : ¬ IsVirtual c) (hb : c.1 = opIdx 6)
    (x : Fin (2 ^ kappa prog s c)) (hx : x.val < 2 ^ s.piece1) :
    ((leanIsaInstance prog s).column q c).values.get x =
      q.values[x.val + (blocks prog s).offset (blockOf c h)]'(by
        have := (blocks prog s).offset_add_pow_le_total (blockOf c h)
        have := blocks_fits prog s
        rw [size_blockOf_blake3 prog s c h hb] at *
        omega) := by
  rw [column_get_piece prog s q (fun ho ↦ h ho.isVirtual) _
    (by rw [colPieces_blake3 prog s c h hb]; exact List.mem_cons_self) x
    ((mem_firstCube s _ (kappa_of_blake3 prog s hb).symm x).mpr hx)]
  refine (LPiece.ofLayout_block_cell _ _ _ _ _ _ _).trans ?_
  simp only [PLayout.lowIndex, LPiece.ofLayout, firstCube, SubCube.window, Nat.mod_eq_of_lt hx]

/-- Cell `x` of a committed `BLAKE3` column, `2 ^ piece1 ≤ x < 2 ^ piece1 + 2 ^ piece2`, is the
stack's cell `x - 2 ^ piece1` past its second block's offset. -/
theorem column_blake3_second (c : Col) (h : ¬ IsVirtual c) (hb : c.1 = opIdx 6)
    (x : Fin (2 ^ kappa prog s c)) (hx1 : 2 ^ s.piece1 ≤ x.val)
    (hx2 : x.val < 2 ^ s.piece1 + 2 ^ s.piece2) :
    ((leanIsaInstance prog s).column q c).values.get x =
      q.values[x.val - 2 ^ s.piece1 + (blocks prog s).offset (blockOf2 c h (.inr hb))]'(by
        have := (blocks prog s).offset_add_pow_le_total (blockOf2 c h (.inr hb))
        have := blocks_fits prog s
        rw [size_blockOf2_blake3 prog s c h hb] at *
        omega) := by
  rw [column_get_piece prog s q (fun ho ↦ h ho.isVirtual) _
    (by rw [colPieces_blake3 prog s c h hb]; exact List.mem_cons_of_mem _ List.mem_cons_self) x
    ((mem_secondCube s _ (kappa_of_blake3 prog s hb).symm x).mpr ⟨hx1, hx2⟩)]
  refine (LPiece.ofLayout_block_cell _ _ _ _ _ _ _).trans ?_
  simp only [PLayout.lowIndex, LPiece.ofLayout, secondCube, SubCube.window,
    SubCube.window_lowIndex s.pow_piece2_dvd x.val hx1 hx2]

/-- Cell `x ≥ 2 ^ piece1 + 2 ^ piece2` of a committed `BLAKE3` column is `0`: no piece holds
it. -/
theorem column_blake3_past (c : Col) (h : ¬ IsVirtual c) (hb : c.1 = opIdx 6)
    (x : Fin (2 ^ kappa prog s c)) (hx : 2 ^ s.piece1 + 2 ^ s.piece2 ≤ x.val) :
    ((leanIsaInstance prog s).column q c).values.get x = 0 := by
  refine column_get_none prog s q (fun ho ↦ h ho.isVirtual) x fun p hp hm ↦ ?_
  rw [colPieces_blake3 prog s c h hb] at hp
  rcases List.mem_pair.mp hp with rfl | rfl
  · have := (mem_firstCube s _ (kappa_of_blake3 prog s hb).symm x).mp hm
    have := Nat.two_pow_pos s.piece2
    omega
  · have := (mem_secondCube s _ (kappa_of_blake3 prog s hb).symm x).mp hm; omega

/-! ## The columns riding `QKECCAK` -/

/-- The pieces of a column riding `QKECCAK`: its slot, whole. -/
theorem colPieces_kvirtual (c : Col) (hk : IsKVirtual c) :
    colPieces prog s c = [LPiece.ofLayout (keccakSlices prog s) (qSlot c) (SubCube.whole (kappa prog s c))
      (kappa_of_isKVirtual prog s hk).symm] := by
  unfold colPieces
  rw [dite_eq_left hk]

/-- Cell `x` of a column riding `QKECCAK` is the stack's cell `x + slot · 2 ^ τ` past
`QKECCAK`'s offset. -/
private theorem column_kvirtual (c : Col) (hk : IsKVirtual c) (ho : ¬ IsOut c)
    (x : Fin (2 ^ kappa prog s c)) :
    ((leanIsaInstance prog s).column q c).values.get x =
      q.values[x.val + 2 ^ s.τ 5 * (qSlot c).val + (blocks prog s).offset (keccakBlock prog s)]'(by
        have := (blocks prog s).offset_add_pow_le_total (keccakBlock prog s)
        have := blocks_fits prog s
        have h1 := (cubeIndex (k := s.τ 5) (m := 6)
          (Fin.cast (congrArg (2 ^ ·) (kappa_of_isKVirtual prog s hk)) x) ⟨qSlot c, by omega⟩).isLt
        have h2 : 2 ^ (s.τ 5 + 6) = 2 ^ (blocks prog s).size (keccakBlock prog s) := by
          rw [size_keccakBlock]
        simp only [cubeIndex, Fin.val_cast] at h1
        omega) := by
  rw [column_get_piece prog s q ho _
    (by rw [colPieces_kvirtual prog s c hk]; exact List.mem_singleton_self _) x
    (SubCube.mem_whole x)]
  refine (LPiece.ofLayout_slice_cell _ _ _ _ _ _ _ _ _ _ _).trans ?_
  simp only [PLayout.lowIndex, LPiece.ofLayout, SubCube.whole, Nat.mod_eq_of_lt x.isLt]

/-- Input lane `l` of the `KECCAK` table reads the stack at slot `l` of `QKECCAK`: its cell `x`
is the region's cell `x + l · 2 ^ τ`. -/
theorem column_inCol_stack (l : Fin 25) (x : Fin (2 ^ s.τ 5)) :
    ((leanIsaInstance prog s).column q (inCol l)).values.get x =
      q.values[x.val + 2 ^ s.τ 5 * l.val + (blocks prog s).offset (keccakBlock prog s)]'(by
        have := (blocks prog s).offset_add_pow_le_total (keccakBlock prog s)
        have := blocks_fits prog s
        have h1 := (cubeIndex (k := s.τ 5) (m := 6) x ⟨l, by omega⟩).isLt
        have h2 : 2 ^ (s.τ 5 + 6) = 2 ^ (blocks prog s).size (keccakBlock prog s) := by
          rw [size_keccakBlock]
        simp only [cubeIndex] at h1
        omega) := by
  have hl : IsKVirtual (inCol l) := ⟨rfl, by simp [inCol]; omega⟩
  have ho : ¬ IsOut (inCol l) := fun h ↦ by have := h.2.1; simp [inCol] at this; omega
  refine (column_kvirtual prog s q (inCol l) hl ho x).trans ?_
  have e : (qSlot (inCol l)).val = l.val := by rw [qSlot_inCol]
  simp only [e]

/-- Word `x` of slot `slot < 64` is a cell of `QKECCAK`. -/
theorem slot_lt {n : ℕ} (x : Fin (2 ^ n)) (slot : ℕ) (hslot : slot < 64) :
    x.val + 2 ^ n * slot < 2 ^ (n + 6) :=
  (cubeIndex (k := n) (m := 6) x ⟨slot, hslot⟩).isLt

/-- Word `x` of slot `slot < 64` of the Keccak region is cell `x + slot · 2 ^ τ` of `QKECCAK`. -/
theorem word_eq_column (slot : ℕ) (hslot : slot < 64) (x : Fin (2 ^ s.τ 5)) :
    (keccakRegion prog s).word
        ((leanIsaInstance prog s).keccakColumn (keccakRegion prog s) q) slot x =
      ((leanIsaInstance prog s).column q keccakCol).values.get
        ⟨x.val + 2 ^ s.τ 5 * slot, slot_lt x slot hslot⟩ := by
  have hlt : x.val + 2 ^ s.τ 5 * slot < 2 ^ (s.τ 5 + 6) := slot_lt x slot hslot
  show ((leanIsaInstance prog s).column q keccakCol).values.toArray.getD
    (x.val + 2 ^ s.τ 5 * slot) 0 = _
  rw [Array.getD_eq_getD_getElem?,
    Array.getElem?_eq_getElem (by rw [Vector.size_toArray]; exact hlt), Option.getD_some]
  rfl

/-- Word `x` of slot `slot < 64` of the Keccak region is the stack's cell `x + slot · 2 ^ τ`
past `QKECCAK`'s offset. -/
theorem word_keccakColumn (slot : ℕ) (hslot : slot < 64) (x : Fin (2 ^ s.τ 5)) :
    (keccakRegion prog s).word
        ((leanIsaInstance prog s).keccakColumn (keccakRegion prog s) q) slot x =
      q.values[x.val + 2 ^ s.τ 5 * slot + (blocks prog s).offset (keccakBlock prog s)]'(by
        have := (blocks prog s).offset_add_pow_le_total (keccakBlock prog s)
        have := blocks_fits prog s
        have h1 := (cubeIndex (k := s.τ 5) (m := 6) x ⟨slot, hslot⟩).isLt
        have h2 : 2 ^ (s.τ 5 + 6) = 2 ^ (blocks prog s).size (keccakBlock prog s) := by
          rw [size_keccakBlock]
        simp only [cubeIndex] at h1
        omega) := by
  have hlt : x.val + 2 ^ s.τ 5 * slot < 2 ^ (s.τ 5 + 6) := slot_lt x slot hslot
  exact (word_eq_column prog s q slot hslot x).trans
    (column_committed prog s q keccakCol not_isVirtual_keccakCol (by decide) ⟨_, hlt⟩)

/-- **The input lanes are the region's input slots**: cell `x` of input lane `l` is word `x`
of slot `l` of the Keccak region. -/
theorem column_inCol (l : Fin 25) (x : Fin (2 ^ s.τ 5)) :
    ((leanIsaInstance prog s).column q (inCol l)).values.get x =
      (keccakRegion prog s).word
        ((leanIsaInstance prog s).keccakColumn (keccakRegion prog s) q) l x := by
  rw [column_inCol_stack, word_keccakColumn prog s q l (by omega)]

/-- **The spare columns are the region's spare slots**: cell `x` of a column riding a spare slot
of `QKECCAK` (`IsSpare`) is word `x` of its slot `qSlot c`, one of `50 … 63`. -/
theorem column_spare (c : Col) (h : IsSpare c) (x : Fin (2 ^ s.τ 5)) :
    ((leanIsaInstance prog s).column q c).values.get
        (Fin.cast (congrArg (2 ^ ·) (kappa_of_isKVirtual prog s h.isKVirtual).symm) x) =
      (keccakRegion prog s).word
        ((leanIsaInstance prog s).keccakColumn (keccakRegion prog s) q) (qSlot c) x := by
  have hk := (kappa_of_isKVirtual prog s h.isKVirtual).symm
  refine (column_kvirtual prog s q c h.isKVirtual h.not_isOut _).trans ?_
  rw [word_keccakColumn prog s q (qSlot c) (qSlot c).isLt x]
  rfl

/-- The region's column is `QKECCAK` read off the stack. -/
theorem keccakColumn_eq :
    (leanIsaInstance prog s).keccakColumn (keccakRegion prog s) q =
      ((layout prog s).read q keccakCol : Column (s.τ 5 + 6)) := by
  unfold M3Instance.keccakColumn
  rw [column_of_not_isOut prog s q (c := (keccakRegion prog s).col)
    (fun h ↦ not_isVirtual_keccakCol h.isVirtual)]
  rfl

/-- **The output lanes are the second segment of the committed middle state**: cell `x` of
output lane `l` is lane `l` of the last twelve rounds of Keccak-f[1600] of the state the region's
slots `25 … 49` hold at step `x`. -/
theorem column_outCol (l : Fin 25) (x : Fin (2 ^ s.τ 5)) :
    ((leanIsaInstance prog s).column q (outCol l)).values.get x =
      stateLanes (keccakSegment 1 ((keccakRegion prog s).state
        ((leanIsaInstance prog s).keccakColumn (keccakRegion prog s) q) 25 x)) l := by
  have ho : IsOut (outCol l) := ⟨rfl, by simp [outCol], by simp [outCol]; omega⟩
  have hd : (leanIsaInstance prog s).derived (outCol l) =
      some fun q ↦ outColumn prog s q (outCol l) ho := by
    show derived prog s (outCol l) = _
    unfold derived
    rw [dite_eq_left ho]
  unfold M3Instance.column
  rw [hd]
  show (outColumn prog s q (outCol l) ho).values.get x = _
  simp only [outColumn]
  refine (Vector.get_ofFn _ _).trans ?_
  have hl : (⟨(outCol l).2.val - 40, by have := ho.2.2; omega⟩ : Fin 25) = l := by
    ext
    simp [outCol]
  rw [hl, keccakColumn_eq]
  rfl

/-- **With the Keccak predicate, the output lanes are the permutation of the input slots**: cell
`x` of output lane `l` is lane `l` of Keccak-f[1600] of the state the region's slots `0 … 24`
hold at step `x`. -/
theorem column_outCol_of_aux (h : (leanIsaInstance prog s).aux q) (l : Fin 25)
    (x : Fin (2 ^ s.τ 5)) :
    ((leanIsaInstance prog s).column q (outCol l)).values.get x =
      stateLanes (keccakF1600 ((keccakRegion prog s).state
        ((leanIsaInstance prog s).keccakColumn (keccakRegion prog s) q) 0 x)) l := by
  rw [column_outCol, h.1 (keccakRegion prog s) rfl x, keccakF_eq_segments]

/-! ## `QFLOCK` and the `BLAKE3` value limbs, in two pieces (research build) -/

/-- Word `x` of slot `slot < 256` is a cell of `QFLOCK`. -/
theorem fslot_lt {n : ℕ} (x : Fin (2 ^ n)) (slot : ℕ) (hslot : slot < 256) :
    x.val + 2 ^ n * slot < 2 ^ (n + 8) :=
  (cubeIndex (k := n) (m := 8) x ⟨slot, hslot⟩).isLt

/-- A word of a Flock region is a cell of its column. -/
private theorem flockRegion_word {I : M3Instance} (r : FlockRegion I.toShape) (q : Column I.μ)
    (slot : ℕ) (x : Fin (2 ^ r.logSteps)) (h : x.val + 2 ^ r.logSteps * slot < 2 ^ I.κ r.col) :
    r.word (I.flockColumn r q) slot x = (I.column q r.col).values.get ⟨_, h⟩ := by
  unfold FlockRegion.word M3Instance.flockColumn
  rw [Vector.toArray_cast, Array.getD_eq_getD_getElem?,
    Array.getElem?_eq_getElem (by rw [Vector.size_toArray]; exact h), Option.getD_some]
  rfl

/-- Word `x` of slot `slot < 256` of the Flock region is cell `x + slot · 2 ^ τ` of `QFLOCK`. -/
theorem flockWord_eq_column (slot : ℕ) (hslot : slot < 256) (x : Fin (2 ^ s.τ 6)) :
    (flockRegion prog s).word
        ((leanIsaInstance prog s).flockColumn (flockRegion prog s) q) slot x =
      ((leanIsaInstance prog s).column q flockCol).values.get
        ⟨x.val + 2 ^ s.τ 6 * slot, fslot_lt x slot hslot⟩ := by
  exact flockRegion_word (I := leanIsaInstance prog s) (flockRegion prog s) q slot x
    (fslot_lt x slot hslot)

/-- `QFLOCK` is not an output lane. -/
theorem not_isOut_flockCol : ¬ IsOut flockCol := fun h ↦ not_isVirtual_flockCol h.isVirtual

/-- `QFLOCK`'s piece `j` is one of its pieces. -/
private theorem flockPiece_mem (j : Fin 512) :
    flockPiece prog s (s.τ 6 + 8) rfl j ∈ colPieces prog s flockCol := by
  have e : colPieces prog s flockCol = List.ofFn (flockPiece prog s (s.τ 6 + 8) rfl) := by
    unfold colPieces
    rw [dite_eq_right (by decide), dite_eq_right (by decide), dite_eq_left rfl]
    rfl
  rw [e]
  exact List.mem_ofFn.mpr ⟨j, rfl⟩

/-- The first piece's cells sit at `QFLOCK`'s first block, the words slot-major. -/
private theorem pow_piece1_mul (slot : ℕ) :
    2 ^ s.τ 6 * slot = 2 ^ s.piece1 * (2 * slot) := by
  rw [s.pow_τ6]; ring

/-- Word `x < 2 ^ piece1` of slot `slot < 256` of the Flock region is the stack's cell
`x + slot · 2 ^ piece1` past the offset of `QFLOCK`'s first block. -/
theorem word_flockColumn_first (slot : ℕ) (hslot : slot < 256) (x : Fin (2 ^ s.τ 6))
    (hx : x.val < 2 ^ s.piece1) :
    (flockRegion prog s).word
        ((leanIsaInstance prog s).flockColumn (flockRegion prog s) q) slot x =
      q.values[x.val + 2 ^ s.piece1 * slot + (blocks prog s).offset (flockBlock1 prog s)]'(by
        have := (blocks prog s).offset_add_pow_le_total (flockBlock1 prog s)
        have := blocks_fits prog s
        have h1 := (cubeIndex (k := s.piece1) (m := 8) ⟨x, hx⟩ ⟨slot, hslot⟩).isLt
        have h2 : 2 ^ (s.piece1 + 8) = 2 ^ (blocks prog s).size (flockBlock1 prog s) := by
          rw [size_flockBlock1]
        simp only [cubeIndex] at h1
        omega) := by
  let j : Fin 512 := ⟨2 * slot, by omega⟩
  have hj : j.val % 2 = 0 := by simp [j]
  have hj2 : j.val / 2 = slot := by simp [j]
  have hm : (flockPiece prog s (s.τ 6 + 8) rfl j).cube.Mem
      ⟨x.val + 2 ^ s.τ 6 * slot, fslot_lt x slot hslot⟩ := by
    rw [flockPiece_cube, mem_flockCube, ite_eq_left hj, hj2]
    simp only
    omega
  rw [flockWord_eq_column prog s q slot hslot x]
  refine (column_get_piece prog s q not_isOut_flockCol _ (flockPiece_mem prog s j) _ hm).trans ?_
  unfold flockPiece
  rw [dite_eq_left hj]
  refine (LPiece.ofLayout_slice_cell _ _ _ _ _ _ _ _ _ _ _).trans (getElem_idx _ ?_ _ _)
  simp only [PLayout.lowIndex, LPiece.ofLayout, flockCube, ite_eq_left hj, SubCube.window, hj2]
  rw [pow_piece1_mul, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hx]

/-- Word `x` of slot `slot < 256` of the Flock region, `2 ^ piece1 ≤ x < 2 ^ piece1 + 2 ^ piece2`,
is the stack's cell `(x - 2 ^ piece1) + slot · 2 ^ piece2` past the offset of `QFLOCK`'s second
block. -/
theorem word_flockColumn_second (slot : ℕ) (hslot : slot < 256) (x : Fin (2 ^ s.τ 6))
    (hx1 : 2 ^ s.piece1 ≤ x.val) (hx2 : x.val < 2 ^ s.piece1 + 2 ^ s.piece2) :
    (flockRegion prog s).word
        ((leanIsaInstance prog s).flockColumn (flockRegion prog s) q) slot x =
      q.values[x.val - 2 ^ s.piece1 + 2 ^ s.piece2 * slot +
          (blocks prog s).offset (flockBlock2 prog s)]'(by
        have := (blocks prog s).offset_add_pow_le_total (flockBlock2 prog s)
        have := blocks_fits prog s
        have h1 := (cubeIndex (k := s.piece2) (m := 8) ⟨x.val - 2 ^ s.piece1, by omega⟩
          ⟨slot, hslot⟩).isLt
        have h2 : 2 ^ (s.piece2 + 8) = 2 ^ (blocks prog s).size (flockBlock2 prog s) := by
          rw [size_flockBlock2]
        simp only [cubeIndex] at h1
        omega) := by
  let j : Fin 512 := ⟨2 * slot + 1, by omega⟩
  have hj : ¬ j.val % 2 = 0 := by simp [j]
  have hj2 : j.val / 2 = slot := by simp [j]; omega
  have hm : (flockPiece prog s (s.τ 6 + 8) rfl j).cube.Mem
      ⟨x.val + 2 ^ s.τ 6 * slot, fslot_lt x slot hslot⟩ := by
    rw [flockPiece_cube, mem_flockCube, ite_eq_right hj, hj2]
    simp only
    omega
  have hd : 2 ^ s.piece2 ∣ 2 ^ s.τ 6 * slot + 2 ^ s.piece1 :=
    Nat.dvd_add (Dvd.dvd.mul_right (s.pow_piece2_dvd.trans
      (Nat.pow_dvd_pow 2 (by have := s.piece1_succ; omega))) _) s.pow_piece2_dvd
  rw [flockWord_eq_column prog s q slot hslot x]
  refine (column_get_piece prog s q not_isOut_flockCol _ (flockPiece_mem prog s j) _ hm).trans ?_
  unfold flockPiece
  rw [dite_eq_right hj]
  refine (LPiece.ofLayout_slice_cell _ _ _ _ _ _ _ _ _ _ _).trans (getElem_idx _ ?_ _ _)
  simp only [PLayout.lowIndex, LPiece.ofLayout, flockCube, ite_eq_right hj, SubCube.window, hj2]
  rw [SubCube.window_lowIndex hd _ (by omega) (by omega)]
  omega

/-- Word `x ≥ 2 ^ piece1 + 2 ^ piece2` of the Flock region is `0`: no piece holds it. -/
theorem word_flockColumn_past (slot : ℕ) (hslot : slot < 256) (x : Fin (2 ^ s.τ 6))
    (hx : 2 ^ s.piece1 + 2 ^ s.piece2 ≤ x.val) :
    (flockRegion prog s).word
        ((leanIsaInstance prog s).flockColumn (flockRegion prog s) q) slot x = 0 := by
  rw [flockWord_eq_column prog s q slot hslot x]
  refine column_get_none prog s q not_isOut_flockCol _ fun p hp hm ↦ ?_
  have e : colPieces prog s flockCol = List.ofFn (flockPiece prog s (s.τ 6 + 8) rfl) := by
    unfold colPieces
    rw [dite_eq_right (by decide), dite_eq_right (by decide), dite_eq_left rfl]
    rfl
  rw [e] at hp
  obtain ⟨j, rfl⟩ := List.mem_ofFn.mp hp
  rw [flockPiece_cube] at hm
  have ht := flockTag_of_mem s (s.τ 6 + 8) rfl j ⟨_, fslot_lt x slot hslot⟩ hm
  replace hm := (mem_flockCube s (s.τ 6 + 8) rfl j ⟨_, fslot_lt x slot hslot⟩).mp hm
  have hT := s.pow_τ6
  have hp2 := s.pow_piece2_le
  have hpos := Nat.two_pow_pos s.piece1
  have hdiv : (x.val + 2 ^ s.τ 6 * slot) / 2 ^ s.τ 6 = slot := by
    rw [Nat.add_mul_div_left _ _ (Nat.two_pow_pos _), Nat.div_eq_of_lt x.isLt, zero_add]
  have hjw : j.val / 2 = slot := by
    unfold flockTag at ht
    simp only at ht
    rw [hdiv] at ht
    split_ifs at ht <;> omega
  rw [hjw] at hm
  have := Nat.two_pow_pos s.piece2
  have hv : (⟨x.val + 2 ^ s.τ 6 * slot, fslot_lt x slot hslot⟩ : Fin (2 ^ (s.τ 6 + 8))).val =
    x.val + 2 ^ s.τ 6 * slot := rfl
  rw [hv] at hm
  split_ifs at hm <;> omega

/-- The pieces of a `BLAKE3` value limb: its word of each of `QFLOCK`'s pieces. -/
theorem colPieces_limb (c : Col) (h : IsLimb c) :
    colPieces prog s c =
      [LPiece.ofLayout (flockSlices1 prog s) (fSlot c)
          (firstCube s _ (kappa_of_isLimb prog s h).symm) rfl,
        LPiece.ofLayout (flockSlices2 prog s) (fSlot c)
          (secondCube s _ (kappa_of_isLimb prog s h).symm) rfl] := by
  unfold colPieces
  rw [dite_eq_right h.not_isKVirtual, dite_eq_left h]

/-- **The `BLAKE3` value limbs are words of the Flock region**: cell `x` of a value limb is word
`x` of its slot `fSlot c` of `QFLOCK`, in each piece, and `0` past both. -/
theorem column_limb (c : Col) (h : IsLimb c) (x : Fin (2 ^ s.τ 6)) :
    ((leanIsaInstance prog s).column q c).values.get
        (Fin.cast (congrArg (2 ^ ·) (kappa_of_isLimb prog s h).symm) x) =
      (flockRegion prog s).word
        ((leanIsaInstance prog s).flockColumn (flockRegion prog s) q) (fSlot c) x := by
  have hk := kappa_of_isLimb prog s h
  have hp1 := Nat.two_pow_pos s.piece1
  have hp2 := Nat.two_pow_pos s.piece2
  by_cases h1 : x.val < 2 ^ s.piece1
  · rw [word_flockColumn_first prog s q _ (fSlot c).isLt x h1]
    refine (column_get_piece prog s q h.not_isOut _
      (by rw [colPieces_limb prog s c h]; exact List.mem_cons_self) _
      ((mem_firstCube s _ hk.symm _).mpr h1)).trans ?_
    refine (LPiece.ofLayout_slice_cell _ _ _ _ _ _ _ _ _ _ _).trans (getElem_idx _ ?_ _ _)
    simp only [PLayout.lowIndex, LPiece.ofLayout, firstCube, SubCube.window, Fin.val_cast,
      Nat.mod_eq_of_lt h1]
  by_cases h2 : x.val < 2 ^ s.piece1 + 2 ^ s.piece2
  · rw [word_flockColumn_second prog s q _ (fSlot c).isLt x (by omega) h2]
    refine (column_get_piece prog s q h.not_isOut _
      (by rw [colPieces_limb prog s c h]; exact List.mem_cons_of_mem _ List.mem_cons_self) _
      ((mem_secondCube s _ hk.symm (Fin.cast (congrArg (2 ^ ·) hk.symm) x)).mpr
        ⟨by simp only [Fin.val_cast]; omega, h2⟩)).trans ?_
    refine (LPiece.ofLayout_slice_cell _ _ _ _ _ _ _ _ _ _ _).trans (getElem_idx _ ?_ _ _)
    simp only [PLayout.lowIndex, LPiece.ofLayout, secondCube, SubCube.window, Fin.val_cast,
      SubCube.window_lowIndex s.pow_piece2_dvd x.val (by omega) h2]
  · rw [word_flockColumn_past prog s q _ (fSlot c).isLt x (by omega)]
    refine column_get_none prog s q h.not_isOut _ fun p hp hm ↦ ?_
    rw [colPieces_limb prog s c h] at hp
    rcases List.mem_pair.mp hp with rfl | rfl
    · have := (mem_firstCube s _ hk.symm _).mp hm; simp only [Fin.val_cast] at this; omega
    · have := (mem_secondCube s _ hk.symm _).mp hm; simp only [Fin.val_cast] at this; omega

end

end LeanVM.Protocol.LeanIsa
