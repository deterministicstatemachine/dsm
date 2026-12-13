/-
  LeanVM.Guest.B1.VerifySub.NodePops

  The witness-stream entries a valid call instance of `verify_sub`, `certify_placement` or `verify_tables` pops: its own hints' words, its noisy callees' entries spliced in.
-/

module

public import LeanVM.Guest.B1.VerifySub.NodeShapes
public import LeanVM.Guest.B1.Common.Find
import LeanVM.Guest.ValRef
import LeanVM.Guest.Data.ValNames.«certify_placement»
import LeanVM.Guest.Data.ValNames.«verify_sub»
import LeanVM.Guest.Data.ValNames.«verify_tables»

/-!
# The nodes' pops

* `cp_pops`: `certify_placement` pops its group order's buffer (`col_group_order`);
* `vt_pops`: `verify_tables` pops its block group order's buffer (`block_group_order`), then its round count (`zc_tau_max`);
* `vf_pops` (research build): `verify_flock` pops the lincheck's matrix part (`flock_matrix`);
* `vs_pops`: `verify_sub` pops its stream's buffer (`stream`), `dims_g`'s heights (`table_logs`) and the BLAKE3 table's pieces' logs (`blake3_pieces`), then its `certify_placement`'s, `verify_tables`', `verify_flock`'s and `open_stacked`'s entries; every other callee pops nothing (`noWitS_mute`).
-/

namespace LeanVM.Guest.B1.VerifySub

open LeanVM.Parameters LeanVM.Semantics LeanVM.Guest.Core LeanVM.Guest.Memory LeanVM.Guest.B1

@[expose] public section

theorem find_cp : coreProgram.find? name% «certify_placement» = some fn% «certify_placement» :=
  coreProgram_find?_at (j := idx% «certify_placement») rfl

theorem find_vt : coreProgram.find? name% «verify_tables» = some fn% «verify_tables» :=
  coreProgram_find?_at (j := idx% «verify_tables») rfl

theorem find_vf : coreProgram.find? name% «verify_flock» = some fn% «verify_flock» :=
  coreProgram_find?_at (j := idx% «verify_flock») rfl

theorem find_vsub : coreProgram.find? name% «verify_sub» = some fn% «verify_sub» :=
  coreProgram_find?_at (j := idx% «verify_sub») rfl

variable {rd : Reader} {σ : Val} {bufs : List ℕ} {kids : List Memory.Tree} {args rets : List E}

theorem segOk_parts {j : ℕ} {l : List Stmt} {a n : ℕ} (h : segOk j l a n = true) :
    (Stmt.noRetList ((l.drop a).take n) && Stmt.muteList noWitS ((l.drop a).take n)) = true := by
  simp only [segOk, Bool.and_eq_true] at h ⊢
  exact ⟨h.1, noWitBlock_mute h.2⟩

/-- `certify_placement`'s entry: its group order's buffer. -/
def cpPop (rd : Reader) (σ : Val) : Pop := ("col_group_order", (Dest.heap (.n (val% «certify_placement» "group_order")) 0 13).words rd σ)

/-- **`certify_placement` pops its group order's buffer.** -/
theorem cp_pops (hv : (Memory.Tree.node "certify_placement" σ bufs kids).Valid coreProgram rd args rets) :
    (Memory.Tree.node "certify_placement" σ bufs kids).pops coreProgram rd = [cpPop rd σ] := by
  have h := cpShape_ok
  simp only [cpShapeOk, Bool.and_eq_true] at h
  obtain ⟨⟨h1, h2⟩, h3⟩ := h
  have h0 := Memory.Tree.retKids hv find_cp
  rw [← List.drop_zero (l := Fn.body _)] at h0
  obtain ⟨k1, h0, -⟩ := h0.dropMute noWitS_mute (segOk_parts h1)
  obtain ⟨k2, p2, h0, e, -⟩ := h0.dropAtom (a := 194) (stmtAt_sound h2)
  rw [e, h0.endMute noWitS_mute (noWitBlock_mute h3)]
  rfl

/-- `verify_tables`' entries: its block group order's buffer, its round count. -/
def vtPops (rd : Reader) (σ : Val) : List Pop :=
  [("block_group_order", (Dest.heap (.n (val% «verify_tables» "group_order")) 0 27).words rd σ), ("zc_tau_max", [σ (.n (val% «verify_tables» "g_zc_n"))])]

/-- **`verify_tables` pops its block group order's buffer, then its round count.** -/
theorem vt_pops (hv : (Memory.Tree.node "verify_tables" σ bufs kids).Valid coreProgram rd args rets) :
    (Memory.Tree.node "verify_tables" σ bufs kids).pops coreProgram rd = vtPops rd σ := by
  have h := vtShape_ok
  simp only [vtShapeOk, Bool.and_eq_true] at h
  obtain ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩ := h
  have h0 := Memory.Tree.retKids hv find_vt
  rw [← List.drop_zero (l := Fn.body _)] at h0
  obtain ⟨k1, h0, -⟩ := h0.dropMute noWitS_mute (segOk_parts h1)
  obtain ⟨k2, p2, h0, e2, -⟩ := h0.dropAtom (a := 18) (stmtAt_sound h2)
  obtain ⟨k3, h0, -⟩ := h0.dropMute noWitS_mute (segOk_parts h3)
  obtain ⟨k4, p4, h0, e4, -⟩ := h0.dropAtom (a := 3205) (stmtAt_sound h4)
  rw [e2, e4, h0.endMute noWitS_mute (noWitBlock_mute h5)]
  rfl

/-- `verify_flock`'s entry: the lincheck's matrix part (research build). -/
def vfPop (σ : Val) : Pop := ("flock_matrix", [σ (.n 1678)])

/-- **`verify_flock` pops the lincheck's matrix part** (research build). -/
theorem vf_pops (hv : (Memory.Tree.node "verify_flock" σ bufs kids).Valid coreProgram rd args rets) :
    (Memory.Tree.node "verify_flock" σ bufs kids).pops coreProgram rd = [vfPop σ] := by
  have h := vfShape_ok
  simp only [vfShapeOk, Bool.and_eq_true] at h
  obtain ⟨⟨h1, h2⟩, h3⟩ := h
  have h0 := Memory.Tree.retKids hv find_vf
  rw [← List.drop_zero (l := Fn.body _)] at h0
  obtain ⟨k1, h0, -⟩ := h0.dropMute noWitS_mute (segOk_parts h1)
  obtain ⟨k2, p2, h0, e, -⟩ := h0.dropAtom (a := 1323) (stmtAt_sound h2)
  rw [e, h0.endMute noWitS_mute (noWitBlock_mute h3)]
  rfl

/-- `verify_sub`'s own entries: its stream's buffer, `dims_g`'s heights, the BLAKE3 table's pieces' logs. -/
def vsPops (rd : Reader) (σ : Val) : List Pop :=
  [("stream", (Dest.heap (.n (val% «verify_sub» "stream")) 0 8192).words rd σ),
    ("table_logs", (Dest.heap (.n (val% «verify_sub» "dims_g")) 1 7).words rd σ),
    ("blake3_pieces", (Dest.heap (.n (val% «verify_sub» "dims_g")) 8 2).words rd σ)]

/-- **`verify_sub` pops its stream, its tables' heights and the BLAKE3 table's pieces' logs, then its `certify_placement`'s, `verify_tables`',
`verify_flock`'s (research build) and `open_stacked`'s entries.** -/
theorem vs_pops (hv : (Memory.Tree.node "verify_sub" σ bufs kids).Valid coreProgram rd args rets) :
    ∃ (tcp tvt tvf tos : Memory.Tree) (i : ℕ), ∃ hi : i < vsOpen.length, σ (.n (val% «verify_sub» "size_sel")) = ofK (addressOfIndex i) ∧
      tcp.name = "certify_placement" ∧ tcp.Valid coreProgram rd [σ (.n (val% «verify_sub» "kappa_base")), σ (.n (val% «verify_sub» "g_squares"))] [σ (.n (val% «verify_sub» "g_total")), σ (.n (val% «verify_sub» "col_offsets"))] ∧
      tvt.name = "verify_tables" ∧
      tvt.Valid coreProgram rd
        (([600, 601, 602, 603, 604, 605, 0, 1, 324, 323, 87, 26, 4, 389, 585, 6, 607, 606, 610, 608, 25].map V.n).map σ)
        (((List.range 10).map fun k => V.n ((val% «verify_sub» "fs0@4") + k)).map σ) ∧
      tvf.name = "verify_flock" ∧
      tvf.Valid coreProgram rd (([628, 629, 630, 631, 632, 633, 635, 639, 636, 637, 638, 641].map V.n).map σ)
        (((List.range 9).map fun k => V.n (642 + k)).map σ) ∧
      tos.name = vsOpen[i] ∧
      tos.Valid coreProgram rd (([82, 1429, 1430, 1431, 1432, 1433, 2210, 325, 328, 2212, 2214].map V.n).map σ)
        (((List.range 5).map fun k => V.n ((val% «verify_sub» "sumcheck_target") + k)).map σ) ∧ tcp ∈ kids ∧ tvt ∈ kids ∧ tvf ∈ kids ∧
      tos ∈ kids ∧
      (Memory.Tree.node "verify_sub" σ bufs kids).pops coreProgram rd =
        vsPops rd σ ++ tcp.pops coreProgram rd ++ tvt.pops coreProgram rd ++ tvf.pops coreProgram rd ++
          tos.pops coreProgram rd := by
  have h := vsShape_ok
  simp only [vsShapeOk, Bool.and_eq_true] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h4'⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩, hf1⟩, hf2⟩, h10⟩, h11⟩ := h
  have h0 := Memory.Tree.retKids hv find_vsub
  rw [← List.drop_zero (l := Fn.body _)] at h0
  obtain ⟨q1, h0, m1⟩ := h0.dropMute noWitS_mute (segOk_parts h1)
  obtain ⟨q2, p2, h0, e2, m2⟩ := h0.dropAtom (a := 8) (stmtAt_sound h2)
  obtain ⟨q3, h0, m3⟩ := h0.dropMute noWitS_mute (segOk_parts h3)
  obtain ⟨q4, p4, h0, e4, m4⟩ := h0.dropAtom (a := 60) (stmtAt_sound h4)
  obtain ⟨q4', p4', h0, e4', m4'⟩ := h0.dropAtom (a := 61) (stmtAt_sound h4')
  obtain ⟨q5, h0, m5⟩ := h0.dropMute noWitS_mute (segOk_parts h5)
  obtain ⟨tcp, qa, p6, ncp, vcp, h0, e6, icp, m6⟩ := h0.dropCall (a := 305) (stmtAt_sound h6)
  obtain ⟨q6, h0, m7⟩ := h0.dropMute noWitS_mute (segOk_parts h7)
  obtain ⟨tvt, qb, p8, nvt, vvt, h0, e8, ivt, m8⟩ := h0.dropCall (a := 376) (stmtAt_sound h8)
  obtain ⟨q7, h0, m9⟩ := h0.dropMute noWitS_mute (segOk_parts h9)
  obtain ⟨tvf, qf, pf, nvf, vvf, h0, ef, ivf, mf⟩ := h0.dropCall (a := 392) (stmtAt_sound hf1)
  obtain ⟨q8, h0, mf2⟩ := h0.dropMute noWitS_mute (segOk_parts hf2)
  obtain ⟨tos, i, qc, p10, hi, hx, nos, vos, h0, e10, ios, -⟩ := h0.dropDispatch (a := 1843) (stmtAt_sound h10)
  have m5' : ∀ x ∈ q5, x ∈ kids := fun x hx => m1 _ (m2 _ (m3 _ (m4 _ (m4' _ (m5 _ hx)))))
  have m7' : ∀ x ∈ q6, x ∈ kids := fun x hx => m5' _ (m6 _ (m7 _ hx))
  have m9' : ∀ x ∈ q7, x ∈ kids := fun x hx => m7' _ (m8 _ (m9 _ hx))
  refine ⟨tcp, tvt, tvf, tos, i, hi, hx, ncp, vcp, nvt, vvt, nvf, vvf, nos, vos, m5' _ icp, m7' _ ivt,
    m9' _ ivf, m9' _ (mf _ (mf2 _ ios)), ?_⟩
  rw [e2, e4, e4', e6, e8, ef, e10, h0.endMute noWitS_mute (noWitBlock_mute h11)]
  simp [vsPops, vsStreamA, vsLogsA, vsPiecesA, Atom.pops, Hint.pops]

end
end LeanVM.Guest.B1.VerifySub
