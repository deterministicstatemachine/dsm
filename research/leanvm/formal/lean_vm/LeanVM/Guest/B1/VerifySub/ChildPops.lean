/-
  LeanVM.Guest.B1.VerifySub.ChildPops

  A child's in-guest verification pops what `Hints.childHints` pushes, stream by stream: `verify_sub`'s stream and heights, `certify_placement`'s column group order, `verify_tables`' block group order and round count, `open_stacked`'s Merkle entries.
-/

module

public import LeanVM.Guest.B1.VerifySub.NodePops
public import LeanVM.Guest.B1.VerifySub.C.Own
public import LeanVM.Guest.B1.VerifySub.GroupOrderCol
import LeanVM.Guest.ValRef
import LeanVM.Guest.Data.ValNames.«certify_placement»
import LeanVM.Guest.Data.ValNames.«verify_sub»
import LeanVM.Guest.Data.ValNames.«verify_tables»

/-!
# A child's pops against its hints

* `childHints_some`: on an announced layout, `childHints` is the stream, `zc_tau_max`, the heights, the two group orders, then the Merkle entries;
* `heap_words`: a heap hint's words, read where the memory holds a buffer;
* `vsPops_honest`, `cpPop_honest`, `vtPops_honest`: the nodes' own entries on the honest buffers and values;
* `childPops_sameStreams`: those entries, and `open_stacked`'s, are `childHints`', stream by stream;
* `vs_child_pops`: a valid `verify_sub` node on the honest stream and `dims_g` pops them, given its `certify_placement`, `verify_tables` and `open_stacked` callees pop theirs; research build: with its `verify_flock` callee's `flock_matrix` entry in front, a stream `childHints` does not hold.
-/

namespace LeanVM.Guest.B1.VerifySub

open LeanVM.Parameters LeanVM.Semantics LeanVM.Guest.Core LeanVM.Guest.Value LeanVM.Guest.Memory LeanVM.Guest.B1
open LeanVM.Protocol LeanVM.Protocol.Verifier LeanVM.Node

@[expose] public section

/-! ## The hints -/

/-- The `BLAKE3` table's two pieces' log heights as `childHints` pushes them (`blake3_pieces`). -/
def vsPiecesW (layout : Layout) : List E :=
  [Hints.count (blake3Pieces (layout.tableRows.getD opBlake3 0) (layout.tableLogHeights.getD opBlake3 0)).1,
    Hints.count (blake3Pieces (layout.tableRows.getD opBlake3 0) (layout.tableLogHeights.getD opBlake3 0)).2]

/-- The entries `childHints` pushes before its Merkle entries. -/
def childMid (stream : List E) (layout : Layout) : List (String × Hints.Entry) :=
  [("stream", vsStreamW stream), ("zc_tau_max", [Hints.count (layout.tableLogHeights.foldl max 0)]),
    ("table_logs", layout.tableLogHeights.map Hints.count), ("blake3_pieces", vsPiecesW layout),
    ("col_group_order", Hints.colGroupOrder layout), ("block_group_order", Hints.blockGroupOrder layout)]

theorem childHints_some {bytecode : List K} {seed : Digest} {c : Child} {layout : Layout} {r : ℕ}
    (hann : announcedLayoutAndRate bytecode c.proof.stream = some (layout, r)) :
    Hints.childHints bytecode seed c = childMid c.proof.stream layout ++
      Hints.merkleHints true (Hints.childQueries bytecode seed c) c.proof.openings := by
  simp only [Hints.childHints, hann, childMid, vsStreamW, vsPiecesW, List.cons_append, List.nil_append]

/-- **A child's pops are its hints**, stream by stream: the stream, the heights and the pieces' logs, the column group
order, the block group order and the round count, then `open_stacked`'s, given those are the Merkle entries. -/
theorem childPops_sameStreams {bytecode : List K} {seed : Digest} {c : Child} {layout : Layout} {r : ℕ}
    (hann : announcedLayoutAndRate bytecode c.proof.stream = some (layout, r)) {os : List Pop}
    (hos : SameStreams os (Hints.merkleHints true (Hints.childQueries bytecode seed c) c.proof.openings)) :
    SameStreams ([("stream", vsStreamW c.proof.stream), ("table_logs", layout.tableLogHeights.map Hints.count),
        ("blake3_pieces", vsPiecesW layout)] ++
      [("col_group_order", Hints.colGroupOrder layout)] ++
      [("block_group_order", Hints.blockGroupOrder layout),
        ("zc_tau_max", [Hints.count (layout.tableLogHeights.foldl max 0)])] ++ os)
      (Hints.childHints bytecode seed c) := by
  rw [childHints_some hann, childMid]
  refine SameStreams.append ?_ hos
  have e : ∀ (a b b' c d e : Pop), [a, b, b'] ++ [c] ++ [d, e] = [a] ++ ([b, b', c, d] ++ [e]) :=
    fun _ _ _ _ _ _ => rfl
  rw [e, show ∀ (a b c d e f : Pop), [a, b, c, d, e, f] = [a] ++ ([b] ++ [c, d, e, f]) from
    fun _ _ _ _ _ _ => rfl]
  refine (SameStreams.refl _).append (sameStreams_append_comm ?_)
  intro p hp q hq
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hp hq
  rcases hp with rfl | rfl | rfl | rfl <;> (rw [hq]; dsimp only; decide)

/-! ## The honest entries -/

variable {rd : Reader} {σ : Val}

/-- **A heap hint's words** where the memory holds a buffer. -/
theorem heap_words {p : V} {b off len : ℕ} {ws : List E} (hp : σ p = ofK (addressOfIndex b))
    (h : ReadsAt rd (ofK (addressOfIndex b)) ws) (hl : off + len ≤ ws.length) :
    (Dest.heap p off len).words rd σ = (ws.drop off).take len := by
  refine List.ext_getElem (by simp [Dest.words]; omega) fun k h1 h2 => ?_
  simp only [Dest.words, List.length_map, List.length_range] at h1
  simp only [Dest.words, List.getElem_map, List.getElem_range, List.getElem_take, List.getElem_drop, hp]
  rw [(h (off + k) (by omega)).2]
  rfl

/-- **`verify_sub`'s own entries on the honest buffers**: the stream padded, the heights, the pieces' logs, which
`dims_g` holds after the heights (`dims_g = HeapBuf(N_TABLES + 3)`). -/
theorem vsPops_honest {b1 b3 lm : ℕ} {stream : List E} {hs : List ℕ} {ps : List E}
    (h1 : σ (.n (val% «verify_sub» "stream")) = ofK (addressOfIndex b1))
    (h3 : σ (.n (val% «verify_sub» "dims_g")) = ofK (addressOfIndex b3)) (hm1 : ReadsAt rd (ofK (addressOfIndex b1)) (vsStreamW stream))
    (hm3 : ReadsAt rd (ofK (addressOfIndex b3)) (vsDimsW lm hs ++ ps)) (hst : stream.length ≤ Coverage.childStreamCap)
    (hl : hs.length = 7) (hp : ps.length = 2) :
    vsPops rd σ = [("stream", vsStreamW stream), ("table_logs", hs.map Hints.count), ("blake3_pieces", ps)] := by
  have hw : (vsStreamW stream).length = 8192 := by
    simp only [vsStreamW, List.length_append, List.length_replicate]
    have : Coverage.childStreamCap = 8192 := rfl
    omega
  rw [vsPops, heap_words h1 hm1 (by omega), heap_words h3 hm3 (by simp [vsDimsW, hl]),
    heap_words h3 hm3 (by simp [vsDimsW, hl, hp]), List.drop_zero, List.take_of_length_le (by omega)]
  simp [vsDimsW, hl, hp, List.drop_append, List.take_append]

/-- **`certify_placement`'s entry on its group order's buffer.** -/
theorem cpPop_honest {b : ℕ} {ws : List E} (h : σ (.n (val% «certify_placement» "group_order")) = ofK (addressOfIndex b))
    (hm : ReadsAt rd (ofK (addressOfIndex b)) ws) (hl : ws.length = 13) : cpPop rd σ = ("col_group_order", ws) := by
  rw [cpPop, heap_words h hm (by omega), List.drop_zero, List.take_of_length_le (by omega)]

/-- **`verify_tables`' entries on its block group order's buffer and its round count `g^n`.** -/
theorem vtPops_honest {b n : ℕ} {ws : List E} (h : σ (.n (val% «verify_tables» "group_order")) = ofK (addressOfIndex b))
    (hm : ReadsAt rd (ofK (addressOfIndex b)) ws) (hl : ws.length = 27) (hz : σ (.n (val% «verify_tables» "g_zc_n")) = gen ^ n)
    (hn : n < 2 ^ 64) : vtPops rd σ = [("block_group_order", ws), ("zc_tau_max", [Hints.count n])] := by
  rw [vtPops, heap_words h hm (by omega), List.drop_zero, List.take_of_length_le (by omega), hz,
    count_eq_gen hn]

/-! ## The node -/

/-- **A valid `verify_sub` node on the honest stream and `dims_g` pops `childHints` past its sizes**, stream by
stream, given its `certify_placement` callee pops the column group order, its `verify_tables` callee the block group
order and the round count, and its `open_stacked` callee the Merkle entries; research build: and, in a stream of its
own, its `verify_flock` callee's entry, the lincheck's matrix part, which the node pushes per child outside
`childHints` (`flock_matrix`, `aggregate`'s pushes, `crates/aggregation/src/node.rs`). -/
theorem vs_child_pops {bytecode : List K} {seed : Digest} {c : Child} {layout : Layout} {r : ℕ}
    (hann : announcedLayoutAndRate bytecode c.proof.stream = some (layout, r)) {bufs : List ℕ} {kids : List Memory.Tree}
    {args rets : List E} (hv : (Memory.Tree.node "verify_sub" σ bufs kids).Valid coreProgram rd args rets)
    {b1 b3 lm : ℕ} (h1 : σ (.n (val% «verify_sub» "stream")) = ofK (addressOfIndex b1)) (h3 : σ (.n (val% «verify_sub» "dims_g")) = ofK (addressOfIndex b3))
    (hm1 : ReadsAt rd (ofK (addressOfIndex b1)) (vsStreamW c.proof.stream))
    (hm3 : ReadsAt rd (ofK (addressOfIndex b3)) (vsDimsW lm layout.tableLogHeights ++ vsPiecesW layout))
    (hst : c.proof.stream.length ≤ Coverage.childStreamCap) (hl : layout.tableLogHeights.length = 7) :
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
        (((List.range 5).map fun k => V.n ((val% «verify_sub» "sumcheck_target") + k)).map σ) ∧ tcp ∈ kids ∧ tvt ∈ kids ∧
      tvf ∈ kids ∧ tos ∈ kids ∧
      ∀ m : E, (tcp.pops coreProgram rd = [("col_group_order", Hints.colGroupOrder layout)] →
        tvt.pops coreProgram rd = [("block_group_order", Hints.blockGroupOrder layout),
          ("zc_tau_max", [Hints.count (layout.tableLogHeights.foldl max 0)])] →
        tvf.pops coreProgram rd = [("flock_matrix", [m])] →
        SameStreams (tos.pops coreProgram rd)
          (Hints.merkleHints true (Hints.childQueries bytecode seed c) c.proof.openings) →
        SameStreams ((Memory.Tree.node "verify_sub" σ bufs kids).pops coreProgram rd)
          (("flock_matrix", [m]) :: Hints.childHints bytecode seed c)) := by
  obtain ⟨tcp, tvt, tvf, tos, i, hi, hx, ncp, vcp, nvt, vvt, nvf, vvf, nos, vos, icp, ivt, ivf, ios, e⟩ := vs_pops hv
  refine ⟨tcp, tvt, tvf, tos, i, hi, hx, ncp, vcp, nvt, vvt, nvf, vvf, nos, vos, icp, ivt, ivf, ios,
    fun m ecp evt evf eos => ?_⟩
  rw [e, vsPops_honest h1 h3 hm1 hm3 hst hl (by simp [vsPiecesW]), ecp, evt, evf]
  have hc : SameStreams ([("stream", vsStreamW c.proof.stream), ("table_logs", layout.tableLogHeights.map Hints.count),
        ("blake3_pieces", vsPiecesW layout)] ++
      [("col_group_order", Hints.colGroupOrder layout)] ++
      [("block_group_order", Hints.blockGroupOrder layout),
        ("zc_tau_max", [Hints.count (layout.tableLogHeights.foldl max 0)])] ++ [("flock_matrix", [m])])
      ([("flock_matrix", [m])] ++ ([("stream", vsStreamW c.proof.stream),
        ("table_logs", layout.tableLogHeights.map Hints.count), ("blake3_pieces", vsPiecesW layout)] ++
      [("col_group_order", Hints.colGroupOrder layout)] ++
      [("block_group_order", Hints.blockGroupOrder layout),
        ("zc_tau_max", [Hints.count (layout.tableLogHeights.foldl max 0)])])) := by
    refine sameStreams_append_comm ?_
    intro p hp q hq
    simp only [List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at hp hq
    rw [hq]
    rcases hp with ((rfl | rfl | rfl) | rfl) | rfl | rfl <;> (dsimp only; decide)
  refine (hc.append eos).trans ?_
  exact (SameStreams.refl [("flock_matrix", [m])]).append
    (childPops_sameStreams hann (SameStreams.refl _))

end
end LeanVM.Guest.B1.VerifySub
