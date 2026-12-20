/-
  LeanVM.Guest.B1.Digest.Statement

  B1 for `statement_digest`: the statement's digest, byte for byte.
-/

module

public import LeanVM.Guest.B1.Digest.Basic
import LeanVM.Guest.ValRef
import LeanVM.Guest.Data.ValNames.«statement_digest»

/-!
# `statement_digest`

`statement_digest(seed_0, seed_1, xd_0, xd_1, sd_0, sd_1, da_0, da_1, defer, vault)` hashes 94
cells: the seed's two cells, the two claim lists' digests' two each, the DA digest's two, then
(research build) the 32 vault cells (read at `vault`), then the 54 deferred cells (read at
`defer`), each cell its two limbs: `1504` bytes in twelve `KECCAK` blocks, the padding's `0x01`
(byte `1504`, cell `94`) and `0x80` (byte `1631`, cell `101`) in the last, whose message part is
cell `93`'s high half and the `0x01` cell; the other cells of the last block are the previous
state's, the padding's zeros XORed in by nothing. Its core IR (`fn% «statement_digest»`) is the
template `sdAtoms` (`sd_body`, by kernel evaluation); `keccak_final_digest` makes the chain
Keccak-256 of the cells' bytes.
-/

namespace LeanVM.Guest.B1.Digest

open LeanVM.Parameters LeanVM.Semantics LeanVM.Guest.Core LeanVM.Guest.Value LeanVM.Guest.Value.Keccak
open LeanVM.Protocol LeanVM.Protocol.KeccakHash LeanVM.Protocol.Compile LeanVM.Protocol.Verifier

@[expose] public section

/-! ## The template -/

/-- The value of hashed cell `m < 95`: the eight header cells, the 32 vault cells, the 54 deferred
cells, then the padding's `0x01` cell. -/
def sdCell (m : ℕ) : ℕ := 10 + m

/-- The value of output cell `c` of block `k < 12`. -/
def sdOut (k c : ℕ) : ℕ := if k < 11 then 109 + 22 * k + c else 346 + c

/-- The value of input cell `c` of block `k < 12`: the last block's message cells are cell `93`'s
and the `0x01` cell's, its `0x80` cell the ninth; its other rate cells the previous output's. -/
def sdIn (k c : ℕ) : ℕ :=
  if c < 9 then
    (if k = 0 then sdCell c else if k < 11 then 122 + 22 * (k - 1) + c
      else if c = 0 then 342 else if c = 1 then 343 else if c < 8 then sdOut 10 c else 345)
  else (if k = 0 then 105 + (c - 9) else sdOut (k - 1) c)

/-- The cells block `k` writes: the thirteen of the state, the last block the digest's two
(`out_cells`). -/
def sdOutN (k : ℕ) : ℕ := if k < 11 then 13 else 2

/-- The `KECCAK` of block `k`. -/
def sdKeccak (k : ℕ) : Atom :=
  .keccak ((List.range 13).map fun c => .n (sdIn k c))
    ((List.range (sdOutN k)).map fun c => .n (sdOut k c)) (inLayout k) (outLayout 12 k)

/-- The header cells. -/
def sdHdr : List Atom :=
  [.copy (.n (val% «statement_digest» "cells[0]")) (.n (val% «statement_digest» "seed_0")), .copy (.n (val% «statement_digest» "cells[1]")) (.n (val% «statement_digest» "seed_1")), .copy (.n (val% «statement_digest» "cells[2]")) (.n (val% «statement_digest» "xd_0")), .copy (.n (val% «statement_digest» "cells[3]")) (.n (val% «statement_digest» "xd_1")),
   .copy (.n (val% «statement_digest» "cells[4]")) (.n (val% «statement_digest» "sd_0")), .copy (.n (val% «statement_digest» "cells[5]")) (.n (val% «statement_digest» "sd_1")), .copy (.n (val% «statement_digest» "cells[6]")) (.n (val% «statement_digest» "da_0")), .copy (.n (val% «statement_digest» "cells[7]")) (.n (val% «statement_digest» "da_1"))]

/-- The vault cells, read at `vault` (research build). -/
def sdLoadsV : List Atom := (List.range 32).map fun i => .load (.n ((val% «statement_digest» "cells[8]") + i)) (.n (val% «statement_digest» "vault")) i

/-- The deferred cells, read at `defer`. -/
def sdLoads : List Atom := (List.range 54).map fun i => .load (.n ((val% «statement_digest» "cells[40]") + i)) (.n (val% «statement_digest» "defer")) i

/-- The constants: the padding's `0x01` cell and the zero capacity of the first block. -/
def sdConsts : List Atom :=
  [.const (.n (val% «statement_digest» "s12#1")) (word 1 0), .const (.n (val% «statement_digest» "s12#1[1]")) (word 0 0), .const (.n (val% «statement_digest» "s12#1[2]")) (word 0 0),
   .const (.n (val% «statement_digest» "s12#1[3]")) (word 0 0), .const (.n (val% «statement_digest» "s12#1[4]")) (word 0 0)]

/-- Block `k ∈ [1, 10]`: nine message cells XORed into the previous output, then its `KECCAK`. -/
def sdBlk (k : ℕ) : List Atom :=
  (List.range 9).map (fun c => .add (.n (122 + 22 * (k - 1) + c)) (.n (sdOut (k - 1) c))
    (.n (sdCell (17 * k / 2 + c)))) ++ [sdKeccak k]

/-- The padding's last cell (`0x80` at byte `1631`, the last byte of the twelfth block). -/
abbrev padWord : E := word 0 9223372036854775808

/-- The last block: cell `93` and the padding's `0x01` cell XORed in, the padding's `0x80` cell,
its `KECCAK`. -/
def sdBlk11 : List Atom :=
  [.add (.n (val% «statement_digest» "s12#72")) (.n (sdOut 10 0)) (.n (sdCell 93)),
    .add (.n (val% «statement_digest» "s12#73")) (.n (sdOut 10 1)) (.n (sdCell 94)),
    .const (.n (val% «statement_digest» "s12#74")) padWord,
    .add (.n (val% «statement_digest» "s12#75")) (.n (sdOut 10 8)) (.n (val% «statement_digest» "s12#74")), sdKeccak 11]

/-- `statement_digest`'s atoms. -/
def sdAtoms : List Atom :=
  sdHdr ++ sdLoadsV ++ sdLoads ++ sdConsts ++ [sdKeccak 0] ++ (List.range 10).flatMap (fun j => sdBlk (j + 1)) ++
    sdBlk11 ++ [.copy (.n (val% «statement_digest» "s13#0")) (.n (val% «statement_digest» "st[0]")), .copy (.n (val% «statement_digest» "s13#0[1]")) (.n (val% «statement_digest» "st[1]"))]

set_option maxRecDepth 100000 in
theorem sd_body : Fn.body fn% «statement_digest» = sdAtoms.map Stmt.atom ++ [.ret [.n (val% «statement_digest» "s13#0"),
    .n (val% «statement_digest» "s13#0[1]")]] :=
  stmtsEqb_sound (by decide +kernel)

theorem sd_params : Fn.params fn% «statement_digest» =
    [.n (val% «statement_digest» "seed_0"), .n (val% «statement_digest» "seed_1"), .n (val% «statement_digest» "xd_0"), .n (val% «statement_digest» "xd_1"), .n (val% «statement_digest» "sd_0"), .n (val% «statement_digest» "sd_1"), .n (val% «statement_digest» "da_0"), .n (val% «statement_digest» "da_1"), .n (val% «statement_digest» "defer"), .n (val% «statement_digest» "vault")] := rfl

/-! ## The cells -/

theorem cells13_map_range (σ : Val) (f : ℕ → ℕ) (c : Fin 13) :
    cells13 (((List.range 13).map fun c => V.n (f c)).map σ) c = σ (.n (f c)) := by
  simp [cells13, List.getD_eq_getElem?_getD, c.isLt]

/-- Block `k`'s `KECCAK`: its written cells are the first of their Keccak-f. -/
theorem keccak_holds {rd : Reader} {σ : Val} {k : ℕ} (h : (sdKeccak k).Holds rd σ) :
    ∀ c : Fin 13, c.val < sdOutN k →
      σ (.n (sdOut k c)) = cellsOfState (keccakF1600 (stateOfCells
        (fun c : Fin 13 => σ (.n (sdIn k c))) (inLayout k))) (outLayout 12 k) c := by
  obtain ⟨-, -, O, hK, hw⟩ := keccak_holds_full h
  have e1 : cells13 (((List.range 13).map fun c => V.n (sdIn k c)).map σ) =
      fun c : Fin 13 => σ (.n (sdIn k c)) := funext (cells13_map_range σ _)
  rw [e1] at hK
  intro c hc
  have := hw c (by simpa using hc)
  simp only [List.getElem_map, List.getElem_range] at this
  rw [this, hK c c.isLt]

/-- The padded 94-cell message past its cells: the `0x01` cell at `94`, zeros, the `0x80` cell at
`101`. -/
theorem padCells_94 (cells : List E) (hl : cells.length = 94) {i : ℕ} (h1 : 94 ≤ i) (h2 : i < 102) :
    (padCells cells 1504).getD i 0 = if i = 94 then word 1 0 else if i = 101 then padWord else 0 := by
  have hr : padRead 1504 - cells.length = 8 := by rw [hl]; rfl
  unfold padCells xorByte
  rw [show rate * (1504 / rate + 1) - 1 = 1631 from rfl, show (1631 : ℕ) / 16 = 101 from rfl,
    show (1504 : ℕ) / 16 = 94 from rfl, hr, List.getD_eq_getElem?_getD, List.getElem?_modify,
    List.getElem?_modify, List.getElem?_append_right (by omega), hl,
    List.getElem?_replicate_of_lt (by omega)]
  unfold byteCell
  simp only [show (1504 : ℕ) % 16 = 0 from rfl, show (1631 : ℕ) % 16 = 15 from rfl]
  rcases (show i = 94 ∨ (95 ≤ i ∧ i ≤ 100) ∨ i = 101 by omega) with rfl | ⟨h3, h4⟩ | rfl
  · simp [word_eOfNat]
  · simp [show i ≠ 94 by omega, show i ≠ 101 by omega, show (94 : ℕ) ≠ i by omega,
      show (101 : ℕ) ≠ i by omega]
  · simp [padWord]

/-! ## Soundness -/

set_option maxRecDepth 100000 in
/-- **`statement_digest` computes the statement's digest.** -/
theorem statement_digest_sound : statement_digest_sound_Spec := by
  intro rd args rets h
  obtain ⟨σ, hp, hb⟩ := (rel_iff_sem find_statement_digest args rets).mp h
  rw [sd_body, holdsList_atoms_ret] at hb
  obtain ⟨hat, hr⟩ := hb
  simp only [sdAtoms, List.forall_mem_append, List.forall_mem_cons, List.not_mem_nil,
    IsEmpty.forall_iff, implies_true, and_true] at hat
  obtain ⟨⟨⟨⟨⟨⟨⟨hH, hLV⟩, hL⟩, hC⟩, hK0⟩, hB⟩, hB11⟩, h348, h349⟩ := hat
  rw [forall_mem_flatMap_range] at hB
  -- the header
  simp only [sdHdr, List.forall_mem_cons, Atom.Holds, List.not_mem_nil, IsEmpty.forall_iff,
    implies_true, and_true] at hH
  obtain ⟨h9, h10, h11, h12, h13, h14, h15, h16⟩ := hH
  -- the constants
  simp only [sdConsts, List.forall_mem_cons, Atom.Holds, List.not_mem_nil, IsEmpty.forall_iff,
    implies_true, and_true] at hC
  obtain ⟨c104, c105, c106, c107, c108⟩ := hC
  -- the loads
  have hloadV : ∀ i < 32, LoadHolds rd (σ (.n (val% «statement_digest» "vault"))) i (σ (.n ((val% «statement_digest» "cells[8]") + i))) := fun i hi =>
    hLV _ (List.mem_map.mpr ⟨i, List.mem_range.mpr hi, rfl⟩)
  have hload : ∀ i < 54, LoadHolds rd (σ (.n (val% «statement_digest» "defer"))) i (σ (.n ((val% «statement_digest» "cells[40]") + i))) := fun i hi =>
    hL _ (List.mem_map.mpr ⟨i, List.mem_range.mpr hi, rfl⟩)
  -- the blocks
  have hadd : ∀ k, 1 ≤ k → k ≤ 10 → ∀ c < 9, σ (.n (122 + 22 * (k - 1) + c)) =
      σ (.n (sdOut (k - 1) c)) + σ (.n (sdCell (17 * k / 2 + c))) := by
    intro k hk1 hk2 c hc
    have := hB (k - 1) (by omega) _
      (List.mem_append_left _ (List.mem_map.mpr ⟨c, List.mem_range.mpr hc, rfl⟩))
    rwa [show k - 1 + 1 = k by omega] at this
  have hkk : ∀ k, 1 ≤ k → k ≤ 10 → (sdKeccak k).Holds rd σ := by
    intro k hk1 hk2
    have := hB (k - 1) (by omega) (sdKeccak (k - 1 + 1))
      (List.mem_append_right _ (List.mem_singleton_self _))
    rwa [show k - 1 + 1 = k by omega] at this
  simp only [sdBlk11, List.forall_mem_cons, List.not_mem_nil, IsEmpty.forall_iff, implies_true,
    and_true] at hB11
  obtain ⟨a342, a343, c344, a345, hk11⟩ := hB11
  simp only [Atom.Holds] at a342 a343 c344 a345
  -- the chain
  let C : List E := (List.range 94).map fun m => σ (.n (sdCell m))
  have hC94 : C.length = 94 := by simp [C]
  have hCget : ∀ m < 94, C.getD m 0 = σ (.n (sdCell m)) := fun m hm => by
    simp [C, List.getD_eq_getElem?_getD, hm]
  let I : ℕ → Fin 13 → E := fun k c => σ (.n (sdIn k c))
  let O : ℕ → Fin 13 → E := fun k c => if k = 0 then 0 else σ (.n (sdOut (k - 1) c))
  have hkk' : ∀ k ≤ 11, (sdKeccak k).Holds rd σ := fun k hk => by
    rcases (show k = 0 ∨ (1 ≤ k ∧ k ≤ 10) ∨ k = 11 by omega) with rfl | ⟨hk1, hk2⟩ | rfl
    · exact hK0
    · exact hkk k hk1 hk2
    · exact hk11
  -- the true outputs: the state after block `k - 1`, whose cells the written values are
  let O' : ℕ → Fin 13 → E := fun k c => if k = 0 then 0 else
    cellsOfState (keccakF1600 (stateOfCells (I (k - 1)) (inLayout (k - 1)))) (outLayout 12 (k - 1)) c
  have hOO : ∀ k ≤ 11, O' k = O k := fun k hk => by
    funext c
    rcases Nat.eq_zero_or_pos k with rfl | hk0
    · rfl
    · simp only [O', O, show k ≠ 0 by omega, ↓reduceIte]
      exact (keccak_holds (hkk' (k - 1) (by omega)) c
        (by simp [sdOutN, show k - 1 < 11 by omega])).symm
  have hP : ∀ m < 94, (padCells C 1504).getD m 0 = σ (.n (sdCell m)) := fun m hm => by
    rw [padCells_getD_lt _ _ (by omega) (by rw [show (1504 : ℕ) / 16 = 94 from rfl]; omega)
      (by rw [show rate * (1504 / rate + 1) - 1 = 1631 from rfl]; omega), hCget m hm]
  have hB12 : 1504 / rate + 1 = 12 := rfl
  have hrate : ∀ k < 1504 / rate + 1, ∀ c : Fin 13, c.val < 9 →
      I k c = O k c + (padCells C 1504).getD (17 * k / 2 + c) 0 := by
    intro k hk c hc
    rw [hB12] at hk
    rcases (show k = 0 ∨ (1 ≤ k ∧ k ≤ 10) ∨ k = 11 by omega) with rfl | ⟨hk1, hk2⟩ | rfl
    · simp only [I, O, sdIn, hc, ↓reduceIte, Nat.mul_zero, Nat.zero_div, zero_add]
      rw [hP _ (by omega)]
    · simp only [I, O, sdIn, hc, ↓reduceIte, show k ≠ 0 by omega, show k < 11 by omega]
      rw [hadd k hk1 hk2 c hc, hP _ (by omega)]
    · rw [show 17 * 11 / 2 + c.val = 93 + c.val by omega]
      rcases (show c.val = 0 ∨ c.val = 1 ∨ (2 ≤ c.val ∧ c.val ≤ 7) ∨ c.val = 8 by omega) with
        h0 | h1 | ⟨h2, h7⟩ | h8
      · simp (config := {decide := true}) only [I, O, sdIn, h0, ↓reduceIte]
        rw [a342, hP _ (by omega)]
      · simp (config := {decide := true}) only [I, O, sdIn, h1, ↓reduceIte]
        rw [a343, padCells_94 C hC94 (by omega) (by omega)]
        simp only [sdCell, ↓reduceIte, Nat.reduceAdd, c104]
      · simp (config := {decide := true}) only [I, O, sdIn, hc, ↓reduceIte,
          show c.val ≠ 0 by omega, show c.val ≠ 1 by omega, show c.val < 8 by omega]
        rw [padCells_94 C hC94 (by omega) (by omega)]
        simp only [show 93 + c.val ≠ 94 by omega, show 93 + c.val ≠ 101 by omega, ↓reduceIte,
          add_zero]
      · simp (config := {decide := true}) only [I, O, sdIn, h8, ↓reduceIte]
        rw [a345, c344, padCells_94 C hC94 (by omega) (by omega)]
        simp
  have hcap : ∀ k < 1504 / rate + 1, ∀ c : Fin 13, 9 ≤ c.val → I k c = O k c := by
    intro k hk c hc
    rw [hB12] at hk
    rcases Nat.eq_zero_or_pos k with rfl | hk0
    · simp only [I, O, sdIn, show ¬ c.val < 9 by omega, ↓reduceIte]
      rcases (show c.val - 9 = 0 ∨ c.val - 9 = 1 ∨ c.val - 9 = 2 ∨ c.val - 9 = 3 by omega) with
        h | h | h | h <;> simp only [h, Nat.reduceAdd] <;>
        first | rw [c105, word_zero] | rw [c106, word_zero] | rw [c107, word_zero] |
          rw [c108, word_zero]
    · simp only [I, O, sdIn, show ¬ c.val < 9 by omega, ↓reduceIte, show k ≠ 0 by omega]
  have hrate' : ∀ k < 1504 / rate + 1, ∀ c : Fin 13, c.val < 9 →
      I k c = O' k c + (padCells C 1504).getD (17 * k / 2 + c) 0 := fun k hk c hc => by
    rw [hOO k (by rw [hB12] at hk; omega)]; exact hrate k hk c hc
  have hcap' : ∀ k < 1504 / rate + 1, ∀ c : Fin 13, 9 ≤ c.val → I k c = O' k c :=
    fun k hk c hc => by
      rw [hOO k (by rw [hB12] at hk; omega)]; exact hcap k hk c hc
  have hK : ∀ k < 1504 / rate + 1,
      KeccakCellsRelation (I k) (inLayout k) (O' (k + 1)) (outLayout (1504 / rate + 1) k) .all := by
    intro k hk
    rw [hB12] at hk ⊢
    exact fun c _ => by simp [O']
  have h0 : O' 0 = cellsOfState (absorbChunks 0 zeroState []) false := by
    funext c
    simp only [O', ↓reduceIte]
    exact (cellsOfState_zero false c).symm
  have hz : ∀ j, 1504 ≤ j → (cellsBytes C).getD j 0 = 0 := fun j hj =>
    getD_of_length_le (by rw [length_cellsBytes, hC94]; omega)
  have hdig := keccak_final_digest (pre := []) (n := 0) rfl (by rw [hC94]) hz h0 hrate' hcap' hK
  rw [hB12, List.nil_append, List.take_of_length_le (by rw [length_cellsBytes, hC94])] at hdig
  -- the vault cells and the deferred cells
  let vcells : List E := (List.range 32).map fun q => σ (.n ((val% «statement_digest» "cells[8]") + q))
  let cells : List E := (List.range 54).map fun q => σ (.n ((val% «statement_digest» "cells[40]") + q))
  have e1 : (List.range 8).map (fun m => σ (.n (sdCell m))) =
      [σ (.n (val% «statement_digest» "seed_0")), σ (.n (val% «statement_digest» "seed_1")), σ (.n (val% «statement_digest» "xd_0")), σ (.n (val% «statement_digest» "xd_1")), σ (.n (val% «statement_digest» "sd_0")), σ (.n (val% «statement_digest» "sd_1")), σ (.n (val% «statement_digest» "da_0")), σ (.n (val% «statement_digest» "da_1"))] := by
    rw [← h9, ← h10, ← h11, ← h12, ← h13, ← h14, ← h15, ← h16]; rfl
  have hsplit : C = (List.range 8).map (fun m => σ (.n (sdCell m))) ++ (vcells ++ cells) := by
    simp only [C, vcells, cells, sdCell]
    apply List.ext_getElem (by simp)
    intro i h1 h2
    simp only [List.length_map, List.length_range] at h1
    rcases (show i < 8 ∨ (8 ≤ i ∧ i < 40) ∨ 40 ≤ i by omega) with h | ⟨h3, h4⟩ | h
    · rw [List.getElem_append_left (by simpa using h)]; simp
    · rw [List.getElem_append_right (by simp; omega), List.getElem_append_left (by simp; omega)]
      simp only [List.getElem_map, List.getElem_range, List.length_map, List.length_range]
      congr 2; omega
    · rw [List.getElem_append_right (by simp; omega), List.getElem_append_right (by simp; omega)]
      simp only [List.getElem_map, List.getElem_range, List.length_map, List.length_range]
      congr 2; omega
  have hbytes : cellsBytes C =
      stmtBytes [σ (.n (val% «statement_digest» "seed_0")), σ (.n (val% «statement_digest» "seed_1")), σ (.n (val% «statement_digest» "xd_0")), σ (.n (val% «statement_digest» "xd_1")), σ (.n (val% «statement_digest» "sd_0")), σ (.n (val% «statement_digest» "sd_1")), σ (.n (val% «statement_digest» "da_0")), σ (.n (val% «statement_digest» "da_1"))]
        (vcells ++ cells) := by
    rw [hsplit, e1, cellsBytes_append, stmtBytes]
    rfl
  -- the meaning
  simp only [sd_params, List.map_cons, List.map_nil] at hp
  subst hp
  refine ⟨vcells, cells, by simp only [vcells, List.length_map, List.length_range],
    fun k hk => ?_, by simp only [cells, List.length_map, List.length_range], fun k hk => ?_, ?_⟩
  · have hk' : k < 32 := by simpa [vcells] using hk
    simp only [vcells, List.getElem_map, List.getElem_range]
    exact hloadV k hk'
  · have hk' : k < 54 := by simpa [cells] using hk
    simp only [cells, List.getElem_map, List.getElem_range]
    exact hload k hk'
  · simp only [Atom.Holds] at h348 h349
    have hO12 : ∀ c : Fin 13, c.val < 2 → O' 12 c = σ (.n (sdOut 11 c)) := fun c hc =>
      ((keccak_holds hk11) c (by simpa [sdOutN] using hc)).symm
    rw [hO12 0 (by decide), hO12 1 (by decide)] at hdig
    rw [← hbytes, digestCells, ← hdig, ← hr]
    simp only [List.map_cons, List.map_nil, h348, h349]
    rfl

end
end LeanVM.Guest.B1.Digest
