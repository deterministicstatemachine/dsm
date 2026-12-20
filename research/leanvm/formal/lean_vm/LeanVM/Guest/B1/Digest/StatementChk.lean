/-
  LeanVM.Guest.B1.Digest.StatementChk

  `statement_digest`'s template, evaluated: its values defined in order, no store, its side
  conditions in its loads (by kernel evaluation).
-/

module

public import LeanVM.Guest.B1.Digest.Statement
public import LeanVM.Guest.B1.Fwd.Canon
import LeanVM.Guest.ValRef
import LeanVM.Guest.Data.ValNames.«statement_digest»

namespace LeanVM.Guest.B1.Digest

open LeanVM.Parameters LeanVM.Semantics LeanVM.Guest.Core LeanVM.Guest.Value
open LeanVM.Guest.B1.Fwd

@[expose] public section

/-- `statement_digest`'s body, as its template. -/
def sdBody : List Stmt := sdAtoms.map Stmt.atom ++ [.ret [.n (val% «statement_digest» "s13#0"), .n (val% «statement_digest» "s13#0[1]")]]

set_option maxRecDepth 100000 in
theorem sd_chk : chk 10 sdBody = some 350 := by decide +kernel

set_option maxRecDepth 100000 in
theorem sd_stores : storesOf 10 sdBody = [] := by decide +kernel

set_option maxRecDepth 100000 in
theorem sd_needs : sdAtoms.filter needsSide = sdLoadsV ++ sdLoads := by decide +kernel

end
end LeanVM.Guest.B1.Digest
