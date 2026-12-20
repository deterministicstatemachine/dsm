/-
  LeanVM.Guest.B1.VerifySub.NodeShapes

  Where `verify_sub`, `certify_placement` and `verify_tables` pop: their bodies' witness hints and noisy calls by position, every block between them free of witness hints, its callees passing `noWitness` (kernel evaluation).
-/

module

public import LeanVM.Guest.B1.Common.PopsSeg
public import LeanVM.Guest.B1.Common.NoWitMute
public import LeanVM.Guest.B1.Common.Basic
import LeanVM.Guest.ValRef
import LeanVM.Guest.Data.ValNames.«certify_placement»
import LeanVM.Guest.Data.ValNames.«verify_sub»
import LeanVM.Guest.Data.ValNames.«verify_tables»

/-!
# The bodies' shapes

`segOk j l a n`: the block of `n` statements from position `a` of `l`, a body of function `j`, cannot return and passes `noWitBlock j`. `stmtAt l a s`: statement `a` of `l` is `s`.

* `verify_sub` (`vsShape_ok`): the stream's hint at `8`, the table logs' at `60`, the BLAKE3 table's pieces' logs at `61`, `certify_placement` at `305`, `verify_tables` at `376`, `verify_flock` at `392` (research build), the `open_stacked` dispatch at `1843`;
* `verify_flock` (`vfShape_ok`, research build): the lincheck's matrix part's hint at `1323`;
* `certify_placement` (`cpShape_ok`): the group order's hint at `194`;
* `verify_tables` (`vtShape_ok`): the block group order's hint at `18`, `zc_tau_max`'s at `3205`.
-/

namespace LeanVM.Guest.B1.VerifySub

open LeanVM.Guest.Core LeanVM.Guest.Memory LeanVM.Guest.B1

@[expose] public section

/-- The block of `n` statements from `a` of function `j`'s body `l` cannot return and has no witness hint in its subtree. -/
noncomputable def segOk (j : ℕ) (l : List Stmt) (a n : ℕ) : Bool :=
  Stmt.noRetList ((l.drop a).take n) && noWitBlock j ((l.drop a).take n)

/-- Statement `a` of `l` is `s`. -/
def stmtAt (l : List Stmt) (a : ℕ) (s : Stmt) : Bool := stmtsEqb ((l.drop a).take 1) [s]

theorem stmtAt_sound {l : List Stmt} {a : ℕ} {s : Stmt} (h : stmtAt l a s = true) : l[a]? = some s := by
  have e := congrArg (·[0]?) (stmtsEqb_sound h)
  simpa [List.getElem?_take, List.getElem?_drop] using e

/-- The `open_stacked` arms. -/
def vsOpen : List String :=
  ["open_stacked__L0", "open_stacked__L1", "open_stacked__L2", "open_stacked__L3", "open_stacked__L4",
    "open_stacked__L5", "open_stacked__L6", "open_stacked__L7", "open_stacked__L8", "open_stacked__L9",
    "open_stacked__L10"]

/-- `verify_sub`'s stream hint. -/
def vsStreamA : Atom := .hint (.witness "stream" (.heap (.n (val% «verify_sub» "stream")) 0 8192))

/-- `verify_sub`'s table logs hint, one per table. -/
def vsLogsA : Atom := .hint (.witness "table_logs" (.heap (.n (val% «verify_sub» "dims_g")) 1 7))

/-- `verify_sub`'s hint of the BLAKE3 table's two pieces' logs (research build). -/
def vsPiecesA : Atom := .hint (.witness "blake3_pieces" (.heap (.n (val% «verify_sub» "dims_g")) 8 2))

/-- `verify_sub`'s call of `certify_placement`. -/
def vsCpS : Stmt := .call "certify_placement" [.n (val% «verify_sub» "kappa_base"), .n (val% «verify_sub» "g_squares")] [.n (val% «verify_sub» "g_total"), .n (val% «verify_sub» "col_offsets")]

/-- `verify_sub`'s call of `verify_tables`. -/
def vsVtS : Stmt :=
  .call "verify_tables" ([600, 601, 602, 603, 604, 605, 0, 1, 324, 323, 87, 26, 4, 389, 585, 6, 607, 606, 610, 608, 25].map .n)
    ((List.range 10).map fun k => .n (611 + k))

/-- `verify_sub`'s call of `verify_flock` (research build). -/
def vsVfS : Stmt :=
  .call "verify_flock" ([628, 629, 630, 631, 632, 633, 635, 639, 636, 637, 638, 641].map .n)
    ((List.range 9).map fun k => .n (642 + k))

/-- `verify_sub`'s dispatch to `open_stacked`. -/
def vsOsS : Stmt :=
  .dispatch (.n (val% «verify_sub» "size_sel")) vsOpen ([82, 1429, 1430, 1431, 1432, 1433, 2210, 325, 328, 2212, 2214].map .n)
    ((List.range 5).map fun k => .n ((val% «verify_sub» "sumcheck_target") + k))

/-- `verify_sub`'s shape. -/
noncomputable def vsShapeOk : Bool :=
  let l := (fn% «verify_sub»).body
  let j := idx% «verify_sub»
  segOk j l 0 8 && stmtAt l 8 (.atom vsStreamA) && segOk j l 9 51 && stmtAt l 60 (.atom vsLogsA) &&
    stmtAt l 61 (.atom vsPiecesA) && segOk j l 62 243 && stmtAt l 305 vsCpS && segOk j l 306 70 &&
    stmtAt l 376 vsVtS && segOk j l 377 15 && stmtAt l 392 vsVfS && segOk j l 393 1450 &&
    stmtAt l 1843 vsOsS && noWitBlock j (l.drop 1844)

theorem vsShape_ok : vsShapeOk = true := by decide +kernel

/-- `verify_flock`'s hint of the lincheck's matrix part (`flock_matrix`, research build). -/
def vfMatA : Atom := .hint (.witness "flock_matrix" (.stack [.n 1678]))

/-- `verify_flock`'s shape (research build). -/
noncomputable def vfShapeOk : Bool :=
  let l := (fn% «verify_flock»).body
  let j := idx% «verify_flock»
  segOk j l 0 1323 && stmtAt l 1323 (.atom vfMatA) && noWitBlock j (l.drop 1324)

theorem vfShape_ok : vfShapeOk = true := by decide +kernel

/-- `certify_placement`'s group order hint. -/
def cpOrdA : Atom := .hint (.witness "col_group_order" (.heap (.n (val% «certify_placement» "group_order")) 0 13))

/-- `certify_placement`'s shape. -/
noncomputable def cpShapeOk : Bool :=
  let l := (fn% «certify_placement»).body
  let j := idx% «certify_placement»
  segOk j l 0 194 && stmtAt l 194 (.atom cpOrdA) && noWitBlock j (l.drop 195)

theorem cpShape_ok : cpShapeOk = true := by decide +kernel

/-- `verify_tables`' block group order hint. -/
def vtOrdA : Atom := .hint (.witness "block_group_order" (.heap (.n (val% «verify_tables» "group_order")) 0 27))

/-- `verify_tables`' round count hint. -/
def vtZcA : Atom := .hint (.witness "zc_tau_max" (.stack [.n (val% «verify_tables» "g_zc_n")]))

/-- `verify_tables`' shape. -/
noncomputable def vtShapeOk : Bool :=
  let l := (fn% «verify_tables»).body
  let j := idx% «verify_tables»
  segOk j l 0 18 && stmtAt l 18 (.atom vtOrdA) && segOk j l 19 3186 && stmtAt l 3205 (.atom vtZcA) &&
    noWitBlock j (l.drop 3206)

theorem vtShape_ok : vtShapeOk = true := by decide +kernel

end
end LeanVM.Guest.B1.VerifySub
