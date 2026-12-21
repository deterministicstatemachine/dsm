/-
  LeanVM.Protocol.EndToEnd.Front.LayoutInstance

  The layout the verifier program builds from the bytecode and the announced sizes is the
  leanISA instance's: the bytecode words, the global column numbering, the stacked size and
  every column's placement on the stack.
-/

module

public import LeanVM.Protocol.Verifier.Claims
public import LeanVM.Protocol.EndToEnd.Front.LayoutStack
public import LeanVM.Protocol.LeanIsa.Read
public import LeanVM.Protocol.Verifier
public import LeanVM.Facts.Verifier
public import Statement.Fast.Keccak
public import Statement.Fast.QuadExt
public import Statement.Fast.FieldWords

/-!
# The verifier's layout is the instance's

The verifier program (`LeanVM.Protocol.Verifier`, `crates/verifier/src/layout.rs` at leanVM
`40f877dc`) computes its own layout (`buildLayout`) from the bytecode words and the announced sizes;
the oracle protocol reads the stack through the leanISA instance's layout (`leanIsaInstance prog s`,
`LeanVM.Protocol.LeanIsa`). This module proves they are one layout, for every program and every size
vector:

* `bytecodeWords prog`: the bytecode the verifier takes, the instance's public bytecode column
  (`bytecodeColumn`, `FixedColumns.lean`) as a list: `2 ^ (logSize + 4)` words, instruction bits
  low, slot bits high, sixteen slots per instruction, the entry at slots 3 to 13.
* `refCol c`: the verifier's global column number of the instance's column `c`, its position in the
  instance's global order (`columns`): the memory columns `0 to 2`, `BYTECODE_FINAL_COUNTERS` `3`, `QKECCAK` `4`,
  `QFLOCK` `5` (research build), then the seven opcode tables' columns in order. `refCol_*` give the
  named columns.
* `buildLayout_eq`: the layout is built from the announced rows (`tableRows`) exactly when the
  sizes are in the windows `buildLayout` checks (`LayoutOk`), and is then `verifierLayout prog s`,
  whose log-heights are `tableLogs s` (`logHeights_tableRows`, with `KECCAK`'s floor).
* `stackLog_verifierLayout`: its stacked size is the instance's `μ`.
* `refKappas_eq`: the verifier's `276` column log-sizes, the `217` columns' first pieces' then
  `QFLOCK`'s and the fifty-eight `BLAKE3` columns' second pieces' (`blake3Pieces`, `piece1` and
  `piece2`); `stackedBlocks_eq`: its blocks are the instance's (`committedBlocks`), firsts then
  seconds; `stackOffsets_getD`: each at the instance's offset.
* `pieces_committed`, `pieces_blake3`, `pieces_slot`, `pieces_limb`, `pieces_outLane`: every
  global column's pieces (`Layout::pieces`): a committed column in one piece at its block; a
  `BLAKE3` column in two, rows below `2 ^ piece1` at its first block and the rest at its second; a
  column riding `QKECCAK` at its slot (`qSlot`); a `BLAKE3` value limb at its word (`fSlot`) of
  `QFLOCK`'s two pieces; an output lane in none.
* `pieceTerms`: each verifier piece's `above` is the instance piece's weight and its placed point
  the instance piece's lift; hence `onStack_holds_iff`: a verifier column claim on a column that
  is neither an output lane nor `QFLOCK` holds of a stack exactly when the instance's column claim
  holds.
-/

namespace LeanVM.Protocol.EndToEnd.Front

open LeanVM.Parameters LeanVM.Semantics LeanVM.Arithmetization LeanVM.Protocol.Verifier
open LeanVM.Protocol.LeanIsa CompPoly CMlPolynomialEval

@[expose] public section

/-! ## The bytecode -/

export LeanVM (bytecodeWords)

/-- The bytecode the verifier takes (`LeanVM.bytecodeWords`) is the program's sixteen-slot
bytecode column as a list of words, instruction bits low, slot bits high (`bytecodeColumn`). -/
theorem bytecodeWords_eq_column (prog : LeanIsaProgram) :
    bytecodeWords prog = (bytecodeColumn prog).values.toList := by
  have h16 : 2 ^ prog.logSize * 16 = 2 ^ (prog.logSize + 4) := by rw [pow_add]; norm_num
  rw [bytecodeColumn, Vector.toList_ofFn, List.ofFn_congr h16.symm, List.ofFn_mul',
    LeanVM.bytecodeWords, List.flatMap_def]
  simp only [← List.ofFn_eq_map]
  congr 1
  refine List.ofFn_inj.mpr (funext fun s ↦ List.ofFn_inj.mpr (funext fun i ↦ ?_))
  have hs : (cubeSplit prog.logSize 4).symm
      (Fin.cast h16 ⟨2 ^ prog.logSize * s + i, by have := s.isLt; have := i.isLt; nlinarith⟩) =
        (i, s) := by
    rw [Equiv.symm_apply_eq, cubeSplit_apply]
    ext
    simp only [Fin.val_cast, cubeIndex]
    ring
  simp only [hs]

/-- The bytecode has `2 ^ (logSize + 4)` words. -/
theorem length_bytecodeWords (prog : LeanIsaProgram) :
    (bytecodeWords prog).length = 2 ^ (prog.logSize + 4) := by
  simp [bytecodeWords_eq_column]

/-- **The bytecode names the program.** -/
theorem bytecodeWords_injective : Function.Injective bytecodeWords := by
  intro prog prog' h
  have hl := congrArg List.length h
  rw [length_bytecodeWords, length_bytecodeWords] at hl
  have hs : prog.logSize = prog'.logSize := by
    have := Nat.pow_right_injective (le_refl 2) hl
    omega
  exact bytecodeColumn_injective hs (by rwa [bytecodeWords_eq_column, bytecodeWords_eq_column] at h)

/-- `log2_strict` of a power of two. -/
theorem log2Strict_two_pow (n : ℕ) : log2Strict (2 ^ n) = some n := by
  have hpos : 0 < 2 ^ n := Nat.two_pow_pos n
  have hand : 2 ^ n &&& (2 ^ n - 1) = 0 := by
    apply Nat.eq_of_testBit_eq
    intro i
    rw [Nat.testBit_and, Nat.testBit_two_pow_sub_one, Nat.testBit_two_pow]
    simp only [Nat.zero_testBit, Bool.and_eq_false_iff, decide_eq_false_iff_not]
    by_cases h : n = i <;> simp [h]
  have hbl : bitLength (2 ^ n) = n + 1 := by
    simp [bitLength, Nat.log2_two_pow]
  simp [log2Strict, hpos, hand, hbl]

/-- The bytecode's `log2_strict` length. -/
theorem log2Strict_length_bytecodeWords (prog : LeanIsaProgram) :
    log2Strict (bytecodeWords prog).length = some (prog.logSize + 4) := by
  rw [length_bytecodeWords, log2Strict_two_pow]

/-! ## The global columns -/

/-- The table row counts the prover announces, in opcode order. -/
def tableRows (s : Sizes) : List ℕ := List.ofFn s.rows

/-- The tables' log-heights, in opcode order. -/
def tableLogs (s : Sizes) : List ℕ := List.ofFn s.τ

/-- The verifier's log-heights of the announced rows (`log2_ceil`, at least the table's floor)
are the tables'. -/
theorem logHeights_tableRows (s : Sizes) :
    List.zipWith (fun rows floor ↦ max (log2Ceil rows) floor) (tableRows s) tableLogFloors =
      tableLogs s := by
  simp only [tableRows, tableLogs, List.ofFn_succ, List.ofFn_zero, tableLogFloors,
    List.zipWith_cons_cons, List.zipWith_nil_left, log2Ceil_eq_clog]
  rfl

/-- The verifier's global column number of the instance's column `c`: its position in the global
order. -/
def refCol (c : Col) : ℕ := columns.idxOf c

/-- The instance has `217` columns, as the verifier. -/
theorem length_columns : columns.length = 217 := by decide +kernel

/-- Every column is in the global order. -/
theorem mem_columns (c : Col) : c ∈ columns := by
  simp only [columns, List.mem_flatMap, List.mem_finRange, List.mem_map, true_and]
  exact ⟨c.1, c.2, rfl⟩

/-- A global column number is below `217`. -/
theorem refCol_lt (c : Col) : refCol c < 217 :=
  length_columns ▸ List.idxOf_lt_length_of_mem (mem_columns c)

/-- The column at a global number. -/
theorem getElem_columns_pyCol (c : Col) :
    columns[refCol c]'(length_columns ▸ refCol_lt c) = c :=
  List.getElem_idxOf _

/-- The memory columns are global columns `0 to 2`: `MEMORY_0, MEMORY_1` and
`MEMORY_FINAL_COUNTERS`. -/
theorem refCol_memCol (i : Fin 3) : refCol (memCol i) = i := by
  revert i; decide +kernel

/-- The instance's `bfcntCol` is the reference's `BYTECODE_FINAL_COUNTERS`. -/
theorem refCol_bfcntCol : refCol bfcntCol = bytecodeFinalCounters := by decide +kernel

/-- The instance's `keccakCol` is the reference's `QKECCAK`. -/
theorem refCol_keccakCol : refCol keccakCol = qkeccak := by decide +kernel

/-- The instance's `flockCol` is the reference's `QFLOCK` (research build). -/
theorem refCol_flockCol : refCol flockCol = qflock := by decide +kernel

/-- Column `i` of opcode table `j` is the verifier's `GLOBAL_COLUMN_BASES[j] + i`. -/
theorem refCol_opIdx (j : Fin 7) (i : Fin (width (opIdx j))) :
    refCol ⟨opIdx j, i⟩ = globalColumnBases.getD j 0 + i := by
  revert j i; decide +kernel

/-- A table's width in the verifier is the instance's. -/
theorem width_opIdx (j : Fin 7) : width (opIdx j) = (tables.getD j default).width := by
  revert j; decide +kernel

/-! ## The layout -/

/-- The checks `build_layout` makes of the sizes (`layout.rs`) for the program's
bytecode: the memory window `[1, 30]` and the row cap `2 ^ 30`. The bytecode's checks hold by
construction (`LeanIsaProgram.logSize_le`). -/
def LayoutOk (s : Sizes) : Prop :=
  minLogMem ≤ s.logMem ∧ s.logMem ≤ maxLogMem ∧ ∀ j, s.rows j ≤ 2 ^ maxLogRows

instance (s : Sizes) : Decidable (LayoutOk s) := inferInstanceAs (Decidable (_ ∧ _))

/-- The `BLAKE3` table's two pieces' log-heights at the sizes `s` (`blake3Pieces`). -/
abbrev refBlake3 (s : Sizes) : ℕ × ℕ :=
  blake3Pieces ((tableRows s).getD opBlake3 0) ((tableLogs s).getD opBlake3 0)

/-- The verifier's column log-sizes, in global order (`columnKappas`). -/
abbrev refKappas (prog : LeanIsaProgram) (s : Sizes) : List ℕ :=
  columnKappas s.logMem prog.logSize (tableLogs s) (refBlake3 s)

/-- The layout the verifier builds for the program `prog` at the sizes `s`: `build_layout`'s
value when its checks pass. -/
def verifierLayout (prog : LeanIsaProgram) (s : Sizes) : Verifier.Layout :=
  let (push, pull, count) := busBlocks (tableLogs s) (tableRows s)
  let (pieces, stackLog) := piecesOf (refKappas prog s) (refBlake3 s).1
  ⟨s.logMem, prog.logSize, bytecodeWords prog, push, pull, count, pieces, stackLog,
    tableLogs s, tableRows s⟩

/-- Every table's announced row count is within the cap, as a list. -/
private theorem all_tableRows (s : Sizes) :
    ((tableRows s).all fun t ↦ decide (t ≤ 2 ^ 30)) = true ↔ ∀ j, s.rows j ≤ 2 ^ maxLogRows := by
  simp [tableRows, maxLogRows, Fin.forall_fin_succ]

/-- **The layout is built** exactly when the sizes pass `build_layout`'s checks, and it is then
`verifierLayout prog s`. -/
theorem buildLayout_eq (prog : LeanIsaProgram) (s : Sizes) :
    buildLayout (bytecodeWords prog) s.logMem (tableRows s) =
      if LayoutOk s then some (verifierLayout prog s) else none := by
  have hL := prog.logSize_le
  unfold buildLayout
  rw [log2Strict_length_bytecodeWords]
  simp only [busBits, Nat.add_sub_cancel, logHeights_tableRows]
  have hlen : (tableRows s).length = tables.length := by
    simp [tableRows, tables]
  by_cases hok : LayoutOk s
  · obtain ⟨h1, h2, h3⟩ := hok
    have hc : 4 ≤ prog.logSize + 4 ∧ 1 ≤ s.logMem ∧ s.logMem ≤ 30 ∧
        ((tableRows s).all fun t ↦ decide (t ≤ 2 ^ 30)) = true ∧
        prog.logSize ≤ 30 ∧ (tableRows s).length = tables.length :=
      ⟨by omega, h1, h2, (all_tableRows s).mpr h3, by simpa [maxLogBytecode] using hL, hlen⟩
    have hok : LayoutOk s := ⟨h1, h2, h3⟩
    simp only [hc, hok, and_self, ↓reduceIte]
    rfl
  · have hc : ¬ (4 ≤ prog.logSize + 4 ∧ 1 ≤ s.logMem ∧ s.logMem ≤ 30 ∧
        ((tableRows s).all fun t ↦ decide (t ≤ 2 ^ 30)) = true ∧
        prog.logSize ≤ 30 ∧ (tableRows s).length = tables.length) := by
      rintro ⟨-, h1, h2, h3, -, -⟩
      exact hok ⟨h1, h2, (all_tableRows s).mp h3⟩
    simp only [hc, hok, ↓reduceIte]

/-! ## The column sizes and the blocks -/

/-- The instance's widths, table by table. -/
theorem width_vals : width 0 = 3 ∧ width 1 = 1 ∧ width 2 = 1 ∧ width 3 = 1 ∧ width 4 = 13 ∧
    width 5 = 13 ∧ width 6 = 7 ∧ width 7 = 14 ∧ width 8 = 14 ∧ width 9 = 92 ∧ width 10 = 58 := by
  decide +kernel

/-- A function of the table, along the global order. -/
theorem columns_map_fst (h : Fin 11 → ℕ) :
    columns.map (fun c ↦ h c.1) =
      (List.finRange 11).flatMap fun j ↦ List.replicate (width j) (h j) := by
  simp only [columns, List.map_flatMap, List.map_map]
  congr 1
  funext j
  simp [Function.comp_def, List.map_const']

/-- A table's first-piece log-height (`column_kappas`): `QFLOCK`'s `piece1 + 8`, the `BLAKE3`
table's `piece1`, every other table's its height. -/
def firstHeight (prog : LeanIsaProgram) (s : Sizes) : Fin 11 → ℕ
  | ⟨3, _⟩ => s.piece1 + 8
  | ⟨10, _⟩ => s.piece1
  | j => height prog s j

/-- `QFLOCK` is table `3`'s one column. -/
theorem eq_flockCol_iff : ∀ c : Col, c = flockCol ↔ c.1 = 3 := by decide +kernel

/-- A column's first block's log-size is its table's first-piece height. -/
theorem blockSize_inl (prog : LeanIsaProgram) (s : Sizes) (c : Col) :
    blockSize prog s (.inl c) = firstHeight prog s c.1 := by
  simp only [blockSize, eq_flockCol_iff c]
  obtain ⟨j, i⟩ := c
  fin_cases j <;> rfl

/-- A column in one piece has its height as its block's log-size. -/
theorem blockSize_inl_of_not (prog : LeanIsaProgram) (s : Sizes) (c : Col) (h2 : ¬ HasSecond c) :
    blockSize prog s (.inl c) = kappa prog s c := by
  rw [blockSize, ite_eq_right (fun e ↦ h2 (.inl e)), ite_eq_right (fun e ↦ h2 (.inr e))]

/-- The verifier's column log-sizes (`column_kappas`): the columns' first pieces', in global
order, then `QFLOCK`'s second piece's and the fifty-eight `BLAKE3` columns' second pieces'. -/
theorem refKappas_eq (prog : LeanIsaProgram) (s : Sizes) :
    refKappas prog s = columns.map (fun c ↦ blockSize prog s (.inl c)) ++ [s.piece2 + 8] ++
      List.replicate 58 s.piece2 := by
  simp only [blockSize_inl]
  rw [columns_map_fst (firstHeight prog s)]
  obtain ⟨h0, h1, h2, h3, h4, h5, h6, h7, h8, h9, h10⟩ := width_vals
  rw [show List.finRange 11 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10] by decide]
  simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, h0, h1, h2, h3, h4, h5, h6,
    h7, h8, h9, h10]
  simp only [refKappas, columnKappas, tables, List.flatMap_cons, List.flatMap_nil,
    List.append_nil]
  have hq : (tableLogs s).getD opKeccak 0 + qkeccakSlotBits = height prog s 2 := by
    rw [show qkeccakSlotBits = 6 by decide]
    rfl
  have hf : (refBlake3 s).1 + qflockSlotBits = s.piece1 + 8 := by
    rw [show qflockSlotBits = 8 by decide]
    rfl
  have hb : blake3Columns.length = 58 := by decide +kernel
  rw [hq, hf, hb]
  rfl

/-- The verifier has `276` column log-sizes: `217` columns and `59` second pieces. -/
theorem length_pyKappas (prog : LeanIsaProgram) (s : Sizes) : (refKappas prog s).length = 276 := by
  rw [refKappas_eq]
  simp [length_columns]

/-- The verifier's log-size of a column's first piece is its first block's. -/
theorem getD_pyKappas (prog : LeanIsaProgram) (s : Sizes) (c : Col) :
    (refKappas prog s).getD (refCol c) 0 = blockSize prog s (.inl c) := by
  have h : refCol c < (columns.map fun c ↦ blockSize prog s (.inl c)).length := by
    rw [List.length_map, length_columns]
    exact refCol_lt c
  rw [refKappas_eq, List.append_assoc, List.getD_eq_getElem?_getD,
    List.getElem?_append_left h, List.getElem?_map, List.getElem?_eq_getElem
      (by rw [length_columns]; exact refCol_lt c), getElem_columns_pyCol]
  rfl

/-- The verifier's log-size of `QFLOCK`'s second piece. -/
theorem getD_pyKappas_217 (prog : LeanIsaProgram) (s : Sizes) :
    (refKappas prog s).getD 217 0 = s.piece2 + 8 := by
  rw [refKappas_eq, List.append_assoc, List.getD_eq_getElem?_getD,
    List.getElem?_append_right (by simp [length_columns])]
  simp [length_columns]

/-- The verifier's log-size of a `BLAKE3` column's second piece. -/
theorem getD_pyKappas_second (prog : LeanIsaProgram) (s : Sizes) (k : ℕ) (hk : k < 58) :
    (refKappas prog s).getD (218 + k) 0 = s.piece2 := by
  have hl : ((columns.map fun c ↦ blockSize prog s (.inl c)) ++ [s.piece2 + 8]).length = 218 := by
    simp [length_columns]
  rw [refKappas_eq, List.getD_eq_getElem?_getD,
    List.getElem?_append_right (by rw [hl]; omega), hl, Nat.add_sub_cancel_left,
    List.getElem?_replicate, ite_eq_left hk]
  rfl

/-- The `q_keccak` slot of a global column below `217`: lane `l`'s for input lane `l` (global
columns `82 … 106`), `50 + k` for the `KECCAK` table's column `k < 14` (global `67 … 80`), none
otherwise. Checked in the kernel. -/
theorem keccakSlot_lt : ∀ c : Fin 217,
    keccakSlot c = if 82 ≤ c.val ∧ c.val < 107 then some (c.val - 82)
      else if 67 ≤ c.val ∧ c.val < 81 then some (c.val - 17) else none := by
  decide +kernel

/-- The `q_flock` word of a global column below `217` (research build): the `BLAKE3` value limbs
are global columns `171 … 200`, at their `BLAKE3_SLOTS` words; none otherwise. Checked in the
kernel. -/
theorem flockSlot_lt : ∀ c : Fin 217,
    flockSlot c = if h : 171 ≤ c.val ∧ c.val < 201 then
      some (limbSlot ⟨c.val - 171, by omega⟩).val else none := by
  decide +kernel

/-- The output lanes are global columns `107 … 131`. -/
theorem keccakOutputColumns_eq : keccakOutputColumns = (List.range 25).map (107 + ·) := by
  decide +kernel

/-- The instance's input lanes are global columns `82 … 106`, its output lanes `107 … 131`, its
spare columns `67 … 80`, the `BLAKE3` value limbs `171 … 200`. -/
theorem refCol_lanes : ∀ c : Col, (IsLane c ∧ ¬ IsOut c ↔ 82 ≤ refCol c ∧ refCol c < 107) ∧
    (IsOut c ↔ 107 ≤ refCol c ∧ refCol c < 132) ∧
    (IsSpare c ↔ 67 ≤ refCol c ∧ refCol c < 81) ∧
    (IsKVirtual c → refCol c = 67 + c.2.val) ∧
    (IsLimb c ↔ 171 ≤ refCol c ∧ refCol c < 201) ∧
    (IsLimb c → refCol c = 159 + c.2.val) := by
  decide +kernel

/-- The `q_keccak` slot of a global column: its `qSlot` for a column riding `QKECCAK` but an output
lane (an input lane or a spare column), none otherwise. -/
theorem keccakSlot_pyCol (c : Col) :
    keccakSlot (refCol c) = if IsKVirtual c ∧ ¬ IsOut c then some (qSlot c).val else none := by
  have h1 := keccakSlot_lt ⟨refCol c, refCol_lt c⟩
  obtain ⟨hin, hout, hsp, hval, -, -⟩ := refCol_lanes c
  simp only at h1
  rw [h1]
  by_cases h : IsKVirtual c ∧ ¬ IsOut c
  · rw [ite_eq_left h]
    have hv := hval h.1
    have hq : (qSlot c).val = if c.2.val < 14 then 50 + c.2.val else
        if c.2.val < 65 then (c.2.val - 15) % 25 else 0 := rfl
    rw [hq]
    rcases h.1.lane_or_spare with hl | hs
    · have h88 := hin.mp ⟨hl, h.2⟩
      have := hl.2.1
      rw [ite_eq_left h88]
      congr 1
      split_ifs <;> omega
    · have h' := hsp.mp hs
      rw [ite_eq_right (by omega), ite_eq_left h']
      congr 1
      split_ifs <;> omega
  · rw [ite_eq_right h, ite_eq_right (fun h' ↦ h ⟨(hin.mpr h').1.isKVirtual, (hin.mpr h').2⟩),
      ite_eq_right (fun h' ↦ h ⟨(hsp.mpr h').isKVirtual, (hsp.mpr h').not_isOut⟩)]

/-- The `q_flock` word of a global column: its `fSlot` for a `BLAKE3` value limb, none
otherwise. -/
theorem flockSlot_pyCol (c : Col) :
    flockSlot (refCol c) = if IsLimb c then some (fSlot c).val else none := by
  have h1 := flockSlot_lt ⟨refCol c, refCol_lt c⟩
  obtain ⟨-, -, -, -, hl, hv⟩ := refCol_lanes c
  simp only at h1
  rw [h1]
  by_cases h : IsLimb c
  · have hr := hl.mp h
    have h2 := hv h
    have h3 := h.2
    rw [dite_eq_left hr, ite_eq_left h]
    unfold fSlot
    rw [dite_eq_left ⟨h3.1, h3.2⟩]
    exact congrArg (fun i ↦ some (limbSlot i).val) (Fin.ext (by simp only; omega))
  · rw [ite_eq_right h, dite_eq_right (fun h' ↦ h (hl.mpr h'))]

/-- A global column is an output lane exactly when its instance column is. -/
theorem mem_keccakOutputColumns_pyCol (c : Col) :
    refCol c ∈ keccakOutputColumns ↔ IsOut c := by
  rw [keccakOutputColumns_eq, (refCol_lanes c).2.1]
  simp only [List.mem_map, List.mem_range]
  constructor
  · rintro ⟨l, hl, he⟩; omega
  · intro h; exact ⟨refCol c - 107, by omega, by omega⟩

/-- The verifier's block number of a block of the stack (`stacked_blocks`): a column's first
piece at the column's global number; a second piece at `second_piece`'s, `217` for `QFLOCK` and
`218 + i` for the `BLAKE3` table's column `i`. -/
def refBlock : BlockId → ℕ
  | .inl c => refCol c
  | .inr c => if c = flockCol then 217 else 218 + (refCol c - 159)

/-- `second_piece` of a global column: the block of its second piece, for `QFLOCK` and a `BLAKE3`
column; none otherwise. Checked in the kernel. -/
theorem secondPiece_pyCol : ∀ c : Col,
    secondPiece (refCol c) 217 = if HasSecond c then some (refBlock (.inr c)) else none := by
  decide +kernel

/-- **The verifier's blocks are the instance's** (`stacked_blocks`), in order: the committed
columns' first pieces, then the second pieces of `QFLOCK` and of the `BLAKE3` columns. -/
theorem stackedBlocks_eq : stackedBlocks 217 = committedBlocks.map refBlock := by
  decide +kernel

/-- The instance's blocks are distinct. -/
theorem nodup_committedBlocks : committedBlocks.Nodup := by decide +kernel

/-- The verifier's index of a block is the instance's. -/
theorem idxOf_refBlocks : ∀ d ∈ committedBlocks,
    (committedBlocks.map refBlock).idxOf (refBlock d) = committedBlocks.idxOf d := by
  decide +kernel

/-- A second-piece block is of a column in two pieces. -/
theorem hasSecond_of_inr : ∀ c : Col, Sum.inr c ∈ committedBlocks → HasSecond c := by
  decide +kernel

/-- A `BLAKE3` column's global number. -/
theorem refCol_blake3 : ∀ c : Col, c.1 = opIdx 6 → refCol c = 159 + c.2.val ∧ c.2.val < 58 := by
  decide +kernel

/-- A committed column's first piece is a block. -/
theorem inl_committed {c : Col} (h : ¬ IsVirtual c) : Sum.inl c ∈ committedBlocks :=
  List.mem_append_left _ (List.mem_map_of_mem (mem_committedColumns h))

/-- A committed column in two pieces has its second piece as a block. -/
theorem inr_committed {c : Col} (h : ¬ IsVirtual c) (h2 : HasSecond c) :
    Sum.inr c ∈ committedBlocks :=
  List.mem_append_right _ (List.mem_map_of_mem
    (List.mem_filter.mpr ⟨mem_committedColumns h, decide_eq_true h2⟩))

/-- The verifier's log-size of a block is the instance's. -/
theorem getD_pyKappas_block (prog : LeanIsaProgram) (s : Sizes) (d : BlockId)
    (hd : d ∈ committedBlocks) : (refKappas prog s).getD (refBlock d) 0 = blockSize prog s d := by
  rcases d with c | c
  · exact getD_pyKappas prog s c
  · have h2 := hasSecond_of_inr c hd
    by_cases hf : c = flockCol
    · subst hf
      exact getD_pyKappas_217 prog s
    · have hb : c.1 = opIdx 6 := h2.resolve_left hf
      obtain ⟨e, hlt⟩ := refCol_blake3 c hb
      simp only [refBlock, blockSize, hf, ↓reduceIte, e, Nat.add_sub_cancel_left]
      exact getD_pyKappas_second prog s _ hlt

/-- The block sizes the verifier stacks are the instance's. -/
theorem blockSizes_eq (prog : LeanIsaProgram) (s : Sizes) :
    (committedBlocks.map refBlock).map ((refKappas prog s).getD · 0) =
      committedBlocks.map (blockSize prog s) := by
  rw [List.map_map]
  exact List.map_congr_left fun d hd ↦ getD_pyKappas_block prog s d hd

/-! ## The stacking order -/

/-- The blocks' indices, in order, are the range. -/
private theorem map_idxOf_self {α : Type} [BEq α] [LawfulBEq α] {l : List α} (hl : l.Nodup) :
    l.map l.idxOf = List.range l.length := by
  apply List.ext_getElem (by simp)
  intro i h1 h2
  simp only [List.getElem_map, List.getElem_range]
  exact hl.idxOf_getElem i _

/-- The size of the block at a block's index. -/
private theorem getD_blockSizes (prog : LeanIsaProgram) (s : Sizes) {d : BlockId}
    (hd : d ∈ committedBlocks) :
    (committedBlocks.map (blockSize prog s)).getD (committedBlocks.idxOf d) 0 =
      blockSize prog s d := by
  rw [List.getD_eq_getElem _ _ (by
      rw [List.length_map]; exact List.idxOf_lt_length_of_mem hd),
    List.getElem_map, List.getElem_idxOf]

/-- **The verifier's stacking order is the instance's**: `stack_offsets`' sort of the blocks'
indices is the instance's stacking order, read as indices. -/
theorem order_eq (prog : LeanIsaProgram) (s : Sizes) :
    (List.range committedBlocks.length).mergeSort
        (fun i j ↦ decide ((committedBlocks.map (blockSize prog s)).getD j 0 ≤
          (committedBlocks.map (blockSize prog s)).getD i 0)) =
      (stackOrder prog s).map committedBlocks.idxOf := by
  rw [stackOrder, List.map_mergeSort (s := fun i j ↦ decide
      ((committedBlocks.map (blockSize prog s)).getD j 0 ≤
        (committedBlocks.map (blockSize prog s)).getD i 0)),
    map_idxOf_self nodup_committedBlocks]
  intro a ha b hb
  rw [getD_blockSizes prog s ha, getD_blockSizes prog s hb]

/-- The instance's offsets: the heights of the blocks before, in stacking order. -/
theorem offsetNat_eq (prog : LeanIsaProgram) (s : Sizes) (k : ℕ) (hk : k ≤ (blocks prog s).n) :
    (blocks prog s).offsetNat k =
      (((stackOrder prog s).take k).map fun d ↦ 2 ^ blockSize prog s d).sum := by
  induction k with
  | zero => simp [Blocks.offsetNat]
  | succ k ih =>
    rw [Blocks.offsetNat_succ _ k (by omega), ih (by omega),
      List.take_succ_eq_append_getElem (by simpa [blocks] using hk), List.map_append,
      List.sum_append]
    rfl

/-- The stacking order holds the blocks. -/
private theorem mem_committed_of_mem_stackOrder (prog : LeanIsaProgram) (s : Sizes) {d : BlockId}
    (h : d ∈ stackOrder prog s) : d ∈ committedBlocks :=
  List.mem_mergeSort.mp h

/-- **The verifier's offsets are the instance's**: in `stack_offsets` of the blocks' sizes, a
block starts at the instance's offset of its place `b` in the stacking order. -/
theorem stackOffsets_getD (prog : LeanIsaProgram) (s : Sizes) (d : BlockId)
    (b : Fin (blocks prog s).n) (hb : (stackOrder prog s)[b.val]'b.isLt = d) :
    (stackOffsets (committedBlocks.map (blockSize prog s))).1.getD (committedBlocks.idxOf d) 0 =
      (blocks prog s).offset b := by
  have hnd := (List.mergeSort_perm (List.range committedBlocks.length)
    (fun i j ↦ decide ((committedBlocks.map (blockSize prog s)).getD j 0 ≤
      (committedBlocks.map (blockSize prog s)).getD i 0))).nodup_iff.mpr List.nodup_range
  rw [order_eq] at hnd
  rw [stackOffsets_eq]
  simp only [List.length_map]
  rw [order_eq]
  have hk : b.val < ((stackOrder prog s).map committedBlocks.idxOf).length := by
    rw [List.length_map]; exact b.isLt
  have hget : ((stackOrder prog s).map committedBlocks.idxOf)[b.val] =
      committedBlocks.idxOf d := by
    rw [List.getElem_map]
    exact congrArg committedBlocks.idxOf hb
  have hfold := placeFold_getElem? (fun i ↦ 2 ^ (committedBlocks.map (blockSize prog s)).getD i 0)
    _ hnd (List.replicate committedBlocks.length 0, 0) (fun i hi ↦ by
      obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hi
      simpa using List.idxOf_lt_length_of_mem (mem_committed_of_mem_stackOrder prog s ha)) _ hk
  rw [hget] at hfold
  rw [List.getD_eq_getElem?_getD, hfold, Option.getD_some, zero_add, Blocks.offset,
    offsetNat_eq prog s _ b.isLt.le, ← List.map_take, List.map_map]
  refine congrArg List.sum (List.map_congr_left fun a ha ↦ ?_)
  simp only [Function.comp_apply]
  rw [getD_blockSizes prog s (mem_committed_of_mem_stackOrder prog s
    (List.mem_of_mem_take ha))]

/-- The verifier's stacked total is the instance's. -/
theorem stackOffsets_snd (prog : LeanIsaProgram) (s : Sizes) :
    (stackOffsets (committedBlocks.map (blockSize prog s))).2 =
      Nat.clog 2 (blocks prog s).total := by
  rw [stackOffsets_eq]
  simp only [List.length_map]
  rw [order_eq, placeFold_snd, log2Ceil_eq_clog, Blocks.total,
    offsetNat_eq prog s _ le_rfl, zero_add]
  congr 2
  rw [List.take_of_length_le (by simp [blocks]), List.map_map]
  refine List.map_congr_left fun a ha ↦ ?_
  simp only [Function.comp_apply]
  rw [getD_blockSizes prog s (mem_committed_of_mem_stackOrder prog s ha)]

/-! ## The pieces -/

/-- The verifier's offset of a block (`offset_of` in `stack`, `layout.rs`). -/
def refOffset (prog : LeanIsaProgram) (s : Sizes) (block : ℕ) : ℕ :=
  (stackOffsets ((stackedBlocks 217).map ((refKappas prog s).getD · 0))).1.getD
    ((stackedBlocks 217).idxOf block) 0

/-- The verifier's offset of a block is the instance's offset of its place in the stacking
order. -/
theorem refOffset_block (prog : LeanIsaProgram) (s : Sizes) (d : BlockId)
    (hd : d ∈ committedBlocks) (b : Fin (blocks prog s).n)
    (hb : (stackOrder prog s)[b.val]'b.isLt = d) :
    refOffset prog s (refBlock d) = (blocks prog s).offset b := by
  unfold refOffset
  rw [stackedBlocks_eq, blockSizes_eq, idxOf_refBlocks d hd, stackOffsets_getD prog s d b hb]

/-- The pieces `piecesOf` gives a global column `column` below `217`, at the verifier's
column log-sizes (the body of `pieces` in `stack`, `layout.rs`). -/
def refColumnPieces (prog : LeanIsaProgram) (s : Sizes) (column : ℕ) : List Piece :=
  let carried : Option (ℕ × ℕ) :=
    match keccakSlot column, flockSlot column with
    | some slot, _ => some (qkeccak, slot)
    | none, some slot => some (qflock, slot)
    | none, none => if column ∈ stackedBlocks 217 then some (column, 0) else none
  match carried with
  | none => []
  | some (carrier, slot) =>
    let kappa := (refKappas prog s).getD column 0
    let first : Piece :=
      { placement := { variableCount := kappa, index := refOffset prog s carrier + slot * 2 ^ kappa },
        base := 0 }
    match secondPiece carrier 217, secondPiece column 217 with
    | some block, some own =>
      let kappaSecond := (refKappas prog s).getD own 0
      let second : Piece :=
        { placement :=
            { variableCount := kappaSecond,
              index := refOffset prog s block + slot * 2 ^ kappaSecond },
          base := 2 ^ (refBlake3 s).1 }
      [first, second]
    | _, _ => [first]

/-- `piecesOf`, unfolded at the verifier's column log-sizes: `217` columns. -/
theorem piecesOf_pyKappas (prog : LeanIsaProgram) (s : Sizes) :
    piecesOf (refKappas prog s) (refBlake3 s).1 =
      ((List.range 217).map (refColumnPieces prog s),
        max Whir.minLogStack
          (stackOffsets ((stackedBlocks 217).map ((refKappas prog s).getD · 0))).2) := by
  have hc : (refKappas prog s).length - 1 - blake3Columns.length = 217 := by
    rw [length_pyKappas, show blake3Columns.length = 58 by decide +kernel]
  unfold piecesOf
  rw [hc]
  rfl

/-- **The stacked size is the instance's `μ`.** -/
theorem stackLog_verifierLayout (prog : LeanIsaProgram) (s : Sizes) :
    (verifierLayout prog s).stackLog = leanIsaμ prog s := by
  show (piecesOf (refKappas prog s) (refBlake3 s).1).2 = _
  rw [piecesOf_pyKappas]
  simp only [stackedBlocks_eq, blockSizes_eq]
  rw [stackOffsets_snd, max_comm]
  rfl

/-- The verifier's pieces of a global column. -/
theorem pieces_getD (prog : LeanIsaProgram) (s : Sizes) (c : Col) :
    (verifierLayout prog s).pieces.getD (refCol c) [] = refColumnPieces prog s (refCol c) := by
  show (piecesOf (refKappas prog s) (refBlake3 s).1).1.getD (refCol c) [] = _
  rw [piecesOf_pyKappas, List.getD_eq_getElem?_getD, List.getElem?_map,
    List.getElem?_range (refCol_lt c)]
  rfl

/-- **A committed column in one piece**: its log-size, at its block's offset, from row `0`. -/
theorem pieces_committed (prog : LeanIsaProgram) (s : Sizes) (c : Col) (h : ¬ IsVirtual c)
    (h2 : ¬ HasSecond c) :
    (verifierLayout prog s).pieces.getD (refCol c) [] =
      [⟨⟨kappa prog s c, (blocks prog s).offset (blockOf c h)⟩, 0⟩] := by
  have hns : ¬ (IsKVirtual c ∧ ¬ IsOut c) := fun h' ↦ h (.inl h'.1)
  have hnl : ¬ IsLimb c := fun h' ↦ h (.inr h')
  have hmem : refCol c ∈ stackedBlocks 217 := by
    rw [stackedBlocks_eq]
    exact List.mem_map_of_mem (f := refBlock) (inl_committed h)
  have ho : refOffset prog s (refCol c) = (blocks prog s).offset (blockOf c h) :=
    refOffset_block prog s (.inl c) (inl_committed h) _ (stackOrder_blockOf prog s c h)
  rw [pieces_getD]
  unfold refColumnPieces
  rw [keccakSlot_pyCol, ite_eq_right hns, flockSlot_pyCol, ite_eq_right hnl]
  simp only [hmem, ↓reduceIte, secondPiece_pyCol, h2, getD_pyKappas,
    blockSize_inl_of_not prog s c h2, ho, zero_mul, add_zero]

/-- **A `BLAKE3` column that is no value limb is in two pieces**: rows below `2 ^ piece1` at its
first block, the rest at its second block, from row `2 ^ piece1`. -/
theorem pieces_blake3 (prog : LeanIsaProgram) (s : Sizes) (c : Col) (h : ¬ IsVirtual c)
    (hb : c.1 = opIdx 6) :
    (verifierLayout prog s).pieces.getD (refCol c) [] =
      [⟨⟨s.piece1, (blocks prog s).offset (blockOf c h)⟩, 0⟩,
       ⟨⟨s.piece2, (blocks prog s).offset (blockOf2 c h (.inr hb))⟩, 2 ^ s.piece1⟩] := by
  have hns : ¬ (IsKVirtual c ∧ ¬ IsOut c) := fun h' ↦ h (.inl h'.1)
  have hnl : ¬ IsLimb c := fun h' ↦ h (.inr h')
  have hmem : refCol c ∈ stackedBlocks 217 := by
    rw [stackedBlocks_eq]
    exact List.mem_map_of_mem (f := refBlock) (inl_committed h)
  have ho : refOffset prog s (refCol c) = (blocks prog s).offset (blockOf c h) :=
    refOffset_block prog s (.inl c) (inl_committed h) _ (stackOrder_blockOf prog s c h)
  have ho2 : refOffset prog s (refBlock (.inr c)) =
      (blocks prog s).offset (blockOf2 c h (.inr hb)) :=
    refOffset_block prog s (.inr c) (inr_committed h (.inr hb)) _
      (stackOrder_blockOf2 prog s c h (.inr hb))
  have hf : c ≠ flockCol := fun e ↦ by
    have := congrArg (fun c : Col ↦ c.1.val) e
    simp [hb, opIdx, flockCol] at this
  have hk1 : blockSize prog s (.inl c) = s.piece1 := by simp only [blockSize, hf, hb, ↓reduceIte]
  have hk2 := getD_pyKappas_block prog s (.inr c) (inr_committed h (.inr hb))
  simp only [blockSize, hf, ↓reduceIte] at hk2
  rw [pieces_getD]
  unfold refColumnPieces
  rw [keccakSlot_pyCol, ite_eq_right hns, flockSlot_pyCol, ite_eq_right hnl]
  simp only [hmem, ↓reduceIte, secondPiece_pyCol, (Or.inr hb : HasSecond c), getD_pyKappas, hk1,
    hk2, ho, ho2, zero_mul, add_zero]
  rfl

/-- **A column riding `QKECCAK`** (an input lane or a spare column) is one piece: `τ_KECCAK`
variables at its slot `k = qSlot c` of `QKECCAK`, the cells `offset + k · 2 ^ τ_KECCAK + x`. -/
theorem pieces_slot (prog : LeanIsaProgram) (s : Sizes) (c : Col) (h : IsKVirtual c ∧ ¬ IsOut c) :
    (verifierLayout prog s).pieces.getD (refCol c) [] =
      [⟨⟨s.τ 5, (blocks prog s).offset (keccakBlock prog s) + (qSlot c).val * 2 ^ s.τ 5⟩, 0⟩] := by
  have h2 : ¬ HasSecond c := by
    have h9 := h.1.1
    rintro (e | e)
    · rw [e] at h9; exact absurd h9 (by decide)
    · rw [e] at h9; exact absurd h9 (by decide)
  have hk : kappa prog s c = s.τ 5 := kappa_of_isKVirtual prog s h.1
  have ho : refOffset prog s qkeccak = (blocks prog s).offset (keccakBlock prog s) := by
    rw [← refCol_keccakCol]
    exact refOffset_block prog s (.inl keccakCol) (inl_committed not_isVirtual_keccakCol) _
      (stackOrder_blockOf prog s keccakCol not_isVirtual_keccakCol)
  have hq : secondPiece qkeccak 217 = none := by decide +kernel
  rw [pieces_getD]
  unfold refColumnPieces
  rw [keccakSlot_pyCol, ite_eq_left h]
  simp only [hq, getD_pyKappas, blockSize_inl_of_not prog s c h2, hk, ho]

/-- **A `BLAKE3` value limb is in two pieces** (research build): its word `k = fSlot c` of
`QFLOCK`'s two pieces, `piece1` variables at the cells `offset₁ + k · 2 ^ piece1 + x` and, from
row `2 ^ piece1`, `piece2` variables at `offset₂ + k · 2 ^ piece2 + x`. -/
theorem pieces_limb (prog : LeanIsaProgram) (s : Sizes) (c : Col) (h : IsLimb c) :
    (verifierLayout prog s).pieces.getD (refCol c) [] =
      [⟨⟨s.piece1, (blocks prog s).offset (flockBlock1 prog s) + (fSlot c).val * 2 ^ s.piece1⟩, 0⟩,
       ⟨⟨s.piece2, (blocks prog s).offset (flockBlock2 prog s) + (fSlot c).val * 2 ^ s.piece2⟩,
         2 ^ s.piece1⟩] := by
  have hns : ¬ (IsKVirtual c ∧ ¬ IsOut c) := fun h' ↦ h.not_isKVirtual h'.1
  have hb : c.1 = opIdx 6 := h.1
  have hf : c ≠ flockCol := fun e ↦ by
    have := congrArg (fun c : Col ↦ c.1.val) e
    simp [hb, opIdx, flockCol] at this
  have hk1 : blockSize prog s (.inl c) = s.piece1 := by simp only [blockSize, hf, hb, ↓reduceIte]
  obtain ⟨e, hlt⟩ := refCol_blake3 c hb
  have hk2 : (refKappas prog s).getD (refBlock (.inr c)) 0 = s.piece2 := by
    simp only [refBlock, hf, ↓reduceIte, e, Nat.add_sub_cancel_left]
    exact getD_pyKappas_second prog s _ hlt
  have ho1 : refOffset prog s qflock = (blocks prog s).offset (flockBlock1 prog s) := by
    rw [← refCol_flockCol]
    exact refOffset_block prog s (.inl flockCol) (inl_committed not_isVirtual_flockCol) _
      (stackOrder_blockOf prog s flockCol not_isVirtual_flockCol)
  have ho2 : refOffset prog s 217 = (blocks prog s).offset (flockBlock2 prog s) :=
    refOffset_block prog s (.inr flockCol) (inr_committed not_isVirtual_flockCol (.inl rfl)) _
      (stackOrder_blockOf2 prog s flockCol not_isVirtual_flockCol (.inl rfl))
  have hq : secondPiece qflock 217 = some 217 := by decide +kernel
  rw [pieces_getD]
  unfold refColumnPieces
  rw [keccakSlot_pyCol, ite_eq_right hns, flockSlot_pyCol, ite_eq_left h]
  simp only [hq, secondPiece_pyCol, (Or.inr hb : HasSecond c), ↓reduceIte, getD_pyKappas, hk1,
    hk2, ho1, ho2]
  rfl

/-- **An output lane has no piece**: the instance commits none. -/
theorem pieces_outLane (prog : LeanIsaProgram) (s : Sizes) (c : Col) (h : IsOut c) :
    (verifierLayout prog s).pieces.getD (refCol c) [] = [] := by
  have hns : ¬ (IsKVirtual c ∧ ¬ IsOut c) := fun h' ↦ h'.2 h
  have hnl : ¬ IsLimb c := fun h' ↦ IsLimb.not_isOut h' h
  have hmem : refCol c ∉ stackedBlocks 217 := by
    rw [stackedBlocks_eq]
    intro hm
    obtain ⟨d, hd, e⟩ := List.mem_map.mp hm
    have hdecide : ∀ c : Col, IsOut c → ∀ d ∈ committedBlocks, refBlock d ≠ refCol c := by
      decide +kernel
    exact hdecide c h d hd e
  rw [pieces_getD]
  unfold refColumnPieces
  rw [keccakSlot_pyCol, ite_eq_right hns, flockSlot_pyCol, ite_eq_right hnl]
  simp only [hmem, ↓reduceIte]

/-! ## Column claims on the stack -/

/-- `boolVec` as a list is the cube point. -/
theorem toList_boolVec {m : ℕ} (x : Fin (2 ^ m)) :
    (boolVec x : Vector E m).toList = boolPoint m x := (boolPoint_eq_toList_boolVec x).symm

/-- `eq_eval` is symmetric. -/
private theorem eqEval_comm' (a b : List E) : eqEval a b = eqEval b a := by
  rw [eqEval_eq_list_prod, eqEval_eq_list_prod, List.zipWith_comm]
  have hf : (fun x y : E ↦ 1 + y + x) = fun x y ↦ 1 + x + y := by
    funext x y; ring
  rw [hf]

/-- `sumE` is the sum. -/
private theorem sumE_eq_sum' (l : List E) : sumE l = l.sum := by
  suffices h : ∀ a : E, l.foldl (· + ·) a = a + l.sum by rw [sumE, h, zero_add]
  induction l with
  | nil => simp
  | cons b l ih => intro a; rw [List.foldl_cons, ih, List.sum_cons, add_assoc]

/-- **A sum of weighted equality claims on the stack**: the claim
`(Σ_t a_t · eq_eval(z_t, ·), v)` holds of `q` exactly when `Σ_t a_t · q̃(z_t) = v`. -/
theorem stackClaim_holds_sum_iff {μ : ℕ} (L : List (E × Vector E μ)) (v : E) (q : Column μ) :
    StackClaim.Holds μ (fun x ↦ sumE (((L.map fun t ↦ (t.1, t.2.toList))).map
        fun term ↦ term.1 * eqEval term.2 x), v) q ↔
      (L.map fun t ↦ t.1 * eval₂Mle q.values (algebraMap K E) t.2).sum = v := by
  have hone : ∀ z : Vector E μ, ∑ x : Fin (2 ^ μ), eqEval z.toList (boolPoint μ x) *
      ofK (q.values.getD x 0) = eval₂Mle q.values (algebraMap K E) z :=
    fun z ↦ (stackClaim_holds_eqEval_iff z _ q).mpr rfl
  unfold StackClaim.Holds
  refine Eq.congr_left ?_
  simp only [List.map_map, Function.comp_def, sumE_eq_sum']
  induction L with
  | nil => simp
  | cons t L ih =>
    simp only [List.map_cons, List.sum_cons, add_mul, Finset.sum_add_distrib, ih, mul_assoc,
      ← Finset.mul_sum, hone]

/-- The low point of a sub-cube, as a list: the point's first `low` coordinates. -/
theorem toList_lowPoint {k : ℕ} (p : SubCube k) (z : Vector E k) :
    (p.lowPoint z).toList = z.toList.take p.low := by
  obtain ⟨low, high, rfl, fixed⟩ := p
  apply List.ext_getElem (by simp)
  intro i h1 h2
  simp [SubCube.lowPoint, lowVec]

/-- **A piece's weight is the verifier's `Piece.above`**: the equality weight of the point's
coordinates from `low` on against the bits of `base >> low`, the piece's fixed bits. -/
theorem above_eq_weight {k : ℕ} (p : SubCube k) (z : Vector E k) (v idx base : ℕ)
    (hv : v = p.low) (hb : base / 2 ^ p.low = p.fixed.val) :
    (⟨⟨v, idx⟩, base⟩ : Piece).above z.toList = p.weight z := by
  subst hv
  obtain ⟨low, high, rfl, fixed⟩ := p
  simp only at hb
  simp only [Piece.above, SubCube.weight, Vector.cast_rfl, selectorPoint_eq_boolPoint,
    Vector.length_toList, Nat.add_sub_cancel_left, Nat.shiftRight_eq_div_pow, hb]
  have hd : z.toList.drop low = (highVec z).toList := by
    apply List.ext_getElem (by simp)
    intro i h1 h2
    simp [highVec]
  rw [eqEval_comm', hd, eqEval_boolPoint]

/-- The lift of a piece of a block's column: the point, then the bits of the block's
selector. -/
theorem lift_block_toList {μ : ℕ} (B : Blocks) (hμ : B.total ≤ 2 ^ μ) (b : Fin B.n) {k : ℕ}
    (cube : SubCube k) (h : B.size b = cube.low) (w : Vector E cube.low) :
    ((LPiece.ofLayout (B.layout hμ) b cube h).lift w).toList =
      w.toList ++ boolPoint (μ - B.size b) (B.offset b / 2 ^ B.size b) := by
  simp only [LPiece.ofLayout, Layout.comap, Blocks.layout, Blocks.extendPoint,
    Vector.toList_cast, Vector.toList_append, toList_boolVec, Blocks.selector_val]

/-- The lift of a piece of a slice's column: the point, the slot's bits, then the bits of the
block's selector. -/
theorem lift_slice_toList {μ : ℕ} (B : Blocks) (hμ : B.total ≤ 2 ^ μ) (b : Fin B.n) (m : ℕ)
    {ι : Type} {κ : ι → ℕ} (slot : ι → Fin (2 ^ m)) (hs : ∀ c, B.size b = κ c + m) (c : ι)
    {k : ℕ} (cube : SubCube k) (h : κ c = cube.low) (w : Vector E cube.low) :
    ((LPiece.ofLayout (B.sliceLayout hμ b m slot hs) c cube h).lift w).toList =
      w.toList ++ boolPoint m (slot c) ++ boolPoint (μ - B.size b) (B.offset b / 2 ^ B.size b) := by
  simp only [LPiece.ofLayout, Layout.comap, Blocks.sliceLayout, Blocks.extendPoint,
    Vector.toList_cast, Vector.toList_append, toList_boolVec, Blocks.selector_val,
    List.append_assoc]

/-- A placed slice point: `stackPoint_slice` at a block of the stack. -/
private theorem stackPoint_block_slice (prog : LeanIsaProgram) (s : Sizes)
    (b : Fin (blocks prog s).n) (v m slot : ℕ) (hsz : (blocks prog s).size b = v + m)
    (hslot : slot < 2 ^ m) (y : List E) :
    ({ variableCount := v, index := (blocks prog s).offset b + slot * 2 ^ v } : Placement).stackPoint
        y (leanIsaμ prog s) =
      y ++ boolPoint m slot ++ boolPoint (leanIsaμ prog s - (blocks prog s).size b)
        ((blocks prog s).offset b / 2 ^ (blocks prog s).size b) := by
  have hle := Blocks.size_le _ (blocks_fits prog s) b
  have hdvd := Blocks.pow_size_dvd_offset _ b
  rw [hsz] at hle hdvd ⊢
  exact stackPoint_slice _ _ _ _ _ hle hdvd hslot y

/-- **The verifier's terms of a column claim are the instance's pieces'**: for a column that is
neither an output lane nor `QFLOCK`, each piece's `above` is the instance piece's weight and its
placed point the instance piece's lift. -/
theorem pieceTerms (prog : LeanIsaProgram) (s : Sizes) (c : Col) (hc : ¬ IsOut c)
    (hf : c ≠ flockCol) (z : Vector E (kappa prog s c)) :
    ((verifierLayout prog s).pieces.getD (refCol c) []).map (fun piece : Piece ↦
        (piece.above z.toList,
          piece.placement.stackPoint (z.toList.take piece.placement.variableCount)
            (leanIsaμ prog s))) =
      ((LeanIsa.layout prog s).pieces c).map fun p ↦
        (p.cube.weight z, (p.lift (p.cube.lowPoint z)).toList) := by
  show _ = (colPieces prog s c).map _
  by_cases hk : IsKVirtual c
  · have ht := kappa_of_isKVirtual prog s hk
    rw [pieces_slot prog s c ⟨hk, hc⟩, colPieces_kvirtual prog s c hk]
    simp only [List.map_cons, List.map_nil, List.cons.injEq, Prod.mk.injEq, and_true]
    refine ⟨above_eq_weight _ z _ _ _ ht.symm (by simp [LPiece.ofLayout, SubCube.whole]), ?_⟩
    refine Eq.trans ?_ (lift_slice_toList (μ := leanIsaμ prog s) (blocks prog s)
      (blocks_fits prog s) _ _ _ _ _ _ _ _).symm
    have e : List.take (s.τ 5) z.toList = List.take (kappa prog s c) z.toList :=
      congrArg (fun n ↦ List.take n z.toList) ht.symm
    erw [toList_lowPoint]
    rw [stackPoint_block_slice prog s _ _ 6 _
      (size_keccakBlock prog s) (by have := (qSlot c).isLt; omega), e]
    rfl
  by_cases hl : IsLimb c
  · rw [pieces_limb prog s c hl, colPieces_limb prog s c hl]
    simp only [List.map_cons, List.map_nil, List.cons.injEq, Prod.mk.injEq, and_true]
    refine ⟨⟨above_eq_weight _ z _ _ _ rfl (by simp [LPiece.ofLayout, firstCube, SubCube.window]),
      ?_⟩, above_eq_weight _ z _ _ _ rfl rfl, ?_⟩
    · refine Eq.trans ?_ (lift_slice_toList (μ := leanIsaμ prog s) (blocks prog s)
        (blocks_fits prog s) _ _ _ _ _ _ _ _).symm
      erw [toList_lowPoint]
      rw [stackPoint_block_slice prog s _ _ 8 _
        (size_flockBlock1 prog s) (by have := (fSlot c).isLt; omega)]
      rfl
    · refine Eq.trans ?_ (lift_slice_toList (μ := leanIsaμ prog s) (blocks prog s)
        (blocks_fits prog s) _ _ _ _ _ _ _ _).symm
      erw [toList_lowPoint]
      rw [stackPoint_block_slice prog s _ _ 8 _
        (size_flockBlock2 prog s) (by have := (fSlot c).isLt; omega)]
      rfl
  have hv : ¬ IsVirtual c := by rintro (h' | h') <;> contradiction
  by_cases hb : c.1 = opIdx 6
  · rw [pieces_blake3 prog s c hv hb, colPieces_blake3 prog s c hv hb]
    simp only [List.map_cons, List.map_nil, List.cons.injEq, Prod.mk.injEq, and_true]
    refine ⟨⟨above_eq_weight _ z _ _ _ rfl (by simp [LPiece.ofLayout, firstCube, SubCube.window]),
      ?_⟩, above_eq_weight _ z _ _ _ rfl rfl, ?_⟩
    · refine Eq.trans ?_ (lift_block_toList (μ := leanIsaμ prog s) (blocks prog s)
        (blocks_fits prog s) _ _ _ _).symm
      erw [toList_lowPoint]
      rw [stackPoint_aligned, size_blockOf_blake3 prog s c hv hb]
      rfl
    · refine Eq.trans ?_ (lift_block_toList (μ := leanIsaμ prog s) (blocks prog s)
        (blocks_fits prog s) _ _ _ _).symm
      erw [toList_lowPoint]
      rw [stackPoint_aligned, size_blockOf2_blake3 prog s c hv hb]
      rfl
  · have h2 : ¬ HasSecond c := by rintro (e | e) <;> contradiction
    rw [pieces_committed prog s c hv h2, colPieces_committed prog s c hv h2]
    simp only [List.map_cons, List.map_nil, List.cons.injEq, Prod.mk.injEq, and_true]
    refine ⟨above_eq_weight _ z _ _ _ rfl (by simp [LPiece.ofLayout, SubCube.whole]), ?_⟩
    refine Eq.trans ?_ (lift_block_toList (μ := leanIsaμ prog s) (blocks prog s)
      (blocks_fits prog s) _ _ _ _).symm
    erw [toList_lowPoint]
    rw [stackPoint_aligned, size_blockOf prog s c hv h2]
    rfl

/-- **A verifier column claim means the instance's column claim**: for a column that is neither
an output lane nor `QFLOCK` (whose claim is the ring-switched one, `ColumnClaim::on_stack`
asserts as much), the claim on global column `refCol c` at `z` with value `v`, weighed on the
stack piece by piece by the verifier's layout, holds of a stack exactly when the instance's claim
on `c` at `z` with value `v` holds of it. -/
theorem onStack_holds_iff (prog : LeanIsaProgram) (s : Sizes) (c : Col) (hc : ¬ IsOut c)
    (hf : c ≠ flockCol) (z : Vector E (kappa prog s c)) (v : E) (q : Column (leanIsaμ prog s)) :
    StackClaim.Holds (leanIsaμ prog s)
        ((⟨refCol c, z.toList, v⟩ : Verifier.ColumnClaim).stackClaim (verifierLayout prog s)) q ↔
      (⟨c, z, v⟩ : LeanVM.Protocol.ColumnClaim (leanIsaInstance prog s)).Holds q := by
  have key : ((verifierLayout prog s).pieces.getD (refCol c) []).map (fun piece : Piece ↦
      (piece.above z.toList,
        piece.placement.stackPoint (z.toList.take piece.placement.variableCount)
          (verifierLayout prog s).stackLog)) =
      ((((LeanIsa.layout prog s).pieces c).map fun p ↦
        (p.cube.weight z, p.lift (p.cube.lowPoint z))).map fun t ↦ (t.1, t.2.toList)) := by
    rw [List.map_map, stackLog_verifierLayout]
    exact pieceTerms prog s c hc hf z
  unfold Verifier.ColumnClaim.stackClaim
  simp only
  rw [key, stackClaim_holds_sum_iff]
  show _ ↔ eval₂Mle ((leanIsaInstance prog s).column q c).values (algebraMap K E) z = v
  rw [column_of_not_isOut prog s q hc]
  refine Iff.of_eq (congrArg (· = v) (Eq.trans ?_ ((LeanIsa.layout prog s).read_eval q c z).symm))
  rw [List.map_map]
  rfl

/-! ## The bytecode fingerprint -/

/-- The bytecode column's extension at `(z, w)` is the thirteen entry columns' extensions at `z`,
weighted by the Lagrange basis of `w` at slots `3 to 15`: the other slots are zero. -/
theorem bytecodeColumnEval_eq_entries (prog : LeanIsaProgram) (z : Vector E prog.logSize)
    (w : Vector E 4) :
    bytecodeColumnEval prog z w =
      ∑ k : Fin 13, (lagrangeBasis w)[k.val + 3] *
        eval₂Mle (entryColumn prog k).values (algebraMap K E) z := by
  unfold bytecodeColumnEval
  let e : Fin 13 → Fin 16 := fun k ↦ ⟨k.val + 3, by omega⟩
  have he : Function.Injective e := fun a b h ↦ by
    simp only [e, Fin.mk.injEq] at h; exact Fin.ext (by omega)
  rw [← Finset.sum_subset (Finset.subset_univ (Finset.univ.image e)), Finset.sum_image
    (fun a _ b _ h ↦ he h)]
  · refine Finset.sum_congr rfl fun k _ ↦ ?_
    simp only [e, eval₂Mle, evalMle_eq_sum]
    refine congrArg₂ (· * ·) rfl (Finset.sum_congr rfl fun i _ ↦ ?_)
    refine congrArg₂ (· * ·) ?_ rfl
    have h := encodeSlots_getElem (prog.instructions i) (k.val + 3) (by omega)
    simp only [show 3 ≤ k.val + 3 ∧ k.val + 3 < 16 from ⟨by omega, by omega⟩] at h
    simp only [Fin.getElem_fin] at h ⊢
    rw [h]
    simp [CMlPolynomialEval.map, entryColumn]
  · intro s _ hs
    have hs' : ¬ 3 ≤ s.val := by
      intro h1
      have h2 := s.isLt
      exact hs (Finset.mem_image.mpr ⟨⟨s.val - 3, by omega⟩, Finset.mem_univ _,
        Fin.ext (by simp only [e]; omega)⟩)
    simp [encodeSlots_getElem _ _ s.isLt, hs']

/-- **The bytecode fingerprint**: the verifier's evaluation of the bytecode at `(low, alphas)`
(`crates/verifier/src/bus.rs`) is the sum over the instance's thirteen entry coordinates
(`entryColumn`, coordinates `3 to 15` of the bytecode boundary blocks) of the fingerprint weight
times the column's extension at `low`. Added to the weighted separator, index and count (slots
`0 to 2`), it is the instance's fingerprint of the bytecode block at `low`. -/
theorem multilinearEval_bytecodeWords (prog : LeanIsaProgram) (z : Vector E prog.logSize)
    (w : Vector E 4) :
    multilinearEval ((bytecodeWords prog).map ofK) (z.toList ++ w.toList) =
      ∑ k : Fin 13, (lagrangeBasis w)[k.val + 3] *
        eval₂Mle (entryColumn prog k).values (algebraMap K E) z := by
  rw [← bytecodeColumnEval_eq_entries, ← bytecodeColumn_eval, ← Vector.toList_append]
  have : (bytecodeWords prog).map ofK =
      (CMlPolynomialEval.map (algebraMap K E) (bytecodeColumn prog).values).toList := by
    simp [bytecodeWords_eq_column, CMlPolynomialEval.map, Vector.toList_map]
  rw [this, multilinearEval_eq_evalMle]
  rfl

end
end LeanVM.Protocol.EndToEnd.Front
