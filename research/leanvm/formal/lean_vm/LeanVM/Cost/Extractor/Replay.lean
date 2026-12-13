module

public import LeanVM.Cost.FastLib
public import LeanVM.Cost.Extractor.Runner
public import LeanVM.Protocol.Extraction.Fast.AfterRoot
import all LeanVM.Protocol.Extraction.Fast.AfterRoot
import all LeanVM.Protocol.Extraction.Extractor
import all Statement.LeanVmVerifier

/-!
# The verifier's replay up to the stack's root, compiled

`afterRootLite bytecode π` (`Fast/AfterRoot.lean`): the announced sizes read and absorbed
(`readSizesLite`, `readPure`), the layout's fields the extractor reads (`buildLayoutLite`:
`piecesOf`, `blake3Pieces`, `columnKappas`, `stackOffsets`), and the stack's root read and absorbed at the shape
of the ladder's first level (`commitStackPure`, `commitPure`). Every permutation is answered by
`default` (`absorbPure`): no Keccak-f is computed.
-/

namespace LeanVM.Cost.Extractor

open LeanVM.Cost LeanVM.Parameters LeanVM.Extraction LeanVM.Extraction.Fast
open LeanVM.Protocol.Compile LeanVM.Protocol.Verifier LeanVM.Semantics LeanVM.Cost.FastLib

public section

/-! The functions the bounds name (`Bounds/Replay.lean`), compiled under names of their own, so
that their names do not depend on the program's indices. -/

cost_compile absorbPureC := absorbPure

cost_compile readPureC := readPure

cost_compile initialStateC := initialState

cost_compile digestOfScalarsC := LeanVM.Protocol.KeccakHash.digestFromHalves

cost_compile commitPureC := commitPure

cost_compile bitLengthC := bitLength

cost_compile log2StrictC := log2Strict

cost_compile tableLogFloorsC := tableLogFloors

cost_compile keccakSlotC := keccakSlot

cost_compile stackOffsetsC := stackOffsets

/-- `flockSlot` without its column names (`FastLib.flockSlotLit`): the cost machine reads no
strings. -/
def flockSlotLite (c : ℕ) : Option ℕ :=
  if 171 ≤ c ∧ c < 201 then some (flockSlotTable.getD (c - 171) 0) else none

/-- **`flockSlotLite` is `flockSlot`.** -/
theorem flockSlot_eq_lite (c : ℕ) : flockSlot c = flockSlotLite c := flockSlotLit c

cost_compile flockSlotC := flockSlotLite

/-- The `BLAKE3` table's column count, as a number. -/
theorem length_blake3Columns : blake3Columns.length = 58 := rfl

/-- `secondPiece` with the `BLAKE3` table's column count as a number. -/
def secondPieceLite (column columns : ℕ) : Option ℕ :=
  let base := globalColumnBases.getD opBlake3 0
  if column = qflock then some columns
  else if base ≤ column ∧ column < base + 58 then
    some (columns + 1 + column - base)
  else none

theorem secondPiece_eq_lite (column columns : ℕ) :
    secondPiece column columns = secondPieceLite column columns := by
  rw [secondPiece, secondPieceLite, length_blake3Columns]

cost_rewrite secondPiece_eq_lite

/-- `piecesOf` with the `BLAKE3` table's column count as a number. -/
def piecesOfLite (kappas : List ℕ) (blake3First : ℕ) : List (List Piece) × ℕ :=
  let columns := kappas.length - 1 - 58
  let blocks := stackedBlocks columns
  let (blockOffsets, totalLog) := stackOffsets (blocks.map (kappas.getD · 0))
  let offsetOf := fun c ↦ blockOffsets.getD (blocks.idxOf c) 0
  let pieces : List (List Piece) := (List.range columns).map fun column ↦
    let carried : Option (ℕ × ℕ) :=
      match keccakSlot column, flockSlot column with
      | some slot, _ => some (qkeccak, slot)
      | none, some slot => some (qflock, slot)
      | none, none => if column ∈ blocks then some (column, 0) else none
    match carried with
    | none => []
    | some (carrier, slot) =>
      let kappa := kappas.getD column 0
      let first : Piece :=
        { placement := { variableCount := kappa, index := offsetOf carrier + slot * 2 ^ kappa },
          base := 0 }
      match secondPiece carrier columns, secondPiece column columns with
      | some block, some own =>
        let kappaSecond := kappas.getD own 0
        let second : Piece :=
          { placement :=
              { variableCount := kappaSecond, index := offsetOf block + slot * 2 ^ kappaSecond },
            base := 2 ^ blake3First }
        [first, second]
      | _, _ => [first]
  (pieces, max Whir.minLogStack totalLog)

theorem piecesOf_eq_lite (kappas : List ℕ) (blake3First : ℕ) :
    piecesOf kappas blake3First = piecesOfLite kappas blake3First := by
  rw [piecesOf, piecesOfLite, length_blake3Columns]; rfl

cost_rewrite piecesOf_eq_lite

cost_compile blake3PiecesC := blake3Pieces

cost_compile piecesOfC := piecesOfLite

-- `List.zipIdx` at the index the library's bound names (`Bounds/ListLib.lean`, `zipIdx_cost`):
-- the replay's layout no longer calls it (its pieces are by column, `piecesOf`).
cost_compile zipIdxC := @List.zipIdx.{0}

cost_compile queryTableC := LeanVM.Parameters.Whir.queryTable

cost_compile levelsFromC := LeanVM.Parameters.Whir.levelsFrom

cost_compile shapeC := LeanVM.Parameters.Whir.ladderShape

cost_compile ladderC := LeanVM.Parameters.Whir.ladder

/-! The replay. -/

cost_compile buildLayoutLiteC := buildLayoutLite

cost_compile readSizesLiteC := readSizesLite

cost_compile commitStackPureC := commitStackPure

cost_compile afterRootLiteC := afterRootLite

end

end LeanVM.Cost.Extractor
