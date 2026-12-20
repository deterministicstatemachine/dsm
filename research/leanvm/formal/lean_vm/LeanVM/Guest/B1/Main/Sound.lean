/-
  LeanVM.Guest.B1.Main.Sound

  B1 for `main` (TRIAGE #96): a run of `main`'s body establishes `NodeRelation` of the
  seed, the statement and the witness its decoders read.
-/

module

public import LeanVM.Guest.B1.Main.Digests
import LeanVM.Guest.ValRef
import LeanVM.Guest.Data.ValNames.«main»
import LeanVM.Guest.Binding

/-!
# `main`, soundly, its witness decoded

`main_sound_w`: `main_sound_Spec bytecode` (`Main/Interface`), given `exponent_tables`' statement
(B1-a). From a run of the body (`main_facts`), the children's records (`kid_rec`), the coverage
table's writers (`writers`), every slot its writer's (`Writers.onto`):

* the statement's digest (`own_digest_of_vaults`): the bytes `statement_digest` hashes are the decoded
  statement's (`statementDigest_parts`), and its two cells are the public input's;
* each child's statement's digest (`kid_digest`), so each child's proof is the deferring
  verifier's on the decoded child's statement (`verify_sub`'s contract);
* the raw signatures, each at the slot its mark is in, verify; every declared signature claim's
  holder, by the mark in its slot: a raw signature or the child whose segment holds the mark
  (`signatures_held`);
* the DA digest, by the slot `da_pick`: the direct DA check's claim, zeros, or a child's
  (`da_rel`);
* the deferred claim: the leaf's zero point, or the batching (`aggregate_claims`' contract).
-/

namespace LeanVM.Guest.B1.Main

open LeanVM.Parameters LeanVM.Semantics LeanVM.Guest.Core LeanVM.Guest.Value LeanVM.Guest.Value.Keccak
open LeanVM.Protocol LeanVM.Protocol.KeccakHash LeanVM.Protocol.Compile LeanVM.Protocol.Verifier
open LeanVM.Guest.B1.Digest LeanVM.Node

@[expose] public section

variable {C : CallRel}

variable {rd : Reader} {σ : Val} {K : ℕ → KidRec}

theorem digestBytes_decSeed (σ : Val) :
    digestBytes (decSeed σ) = cellsBytes [σ (.n (val% «main» "fs_seed[0]")), σ (.n (val% «main» "fs_seed[1]"))] := digestBytes_ofCells _ _

theorem gLog_lg (σ : Val) (v : ℕ) : gLog (σ (.n v)) = lg σ v := (lg_eq_gLog σ v).symm

/-! ## A statement's vault cells, decoded

`decVaults` reads each slot's chain back (`vaultOfCells`, a choice): on cells that are the vault cells of
chains of the Rust's type (`VaultCellsEncode`), the decoded chains are those chains, so their cells are the
cells read. On other cells (a slot neither zeros nor a chain's cells: a marker other than `1`, a generation
cell that is no `16`-digit number, a chain after an empty slot) no chain list has them, and the decoded
statement's cells differ from the cells hashed. -/

/-- **The cells are a statement's vault cells**: those (`Vault.vaultCells`) of at most `Vault.vaultSlots`
chains of the Rust's type, as a statement the Rust's claims can be carries (`NodeStatement.VaultsWellFormed`). -/
def VaultCellsEncode (cs : List E) : Prop :=
  ∃ vs : List Vault.VaultChain, (vs.length ≤ Vault.vaultSlots ∧ ∀ v ∈ vs, v.WellFormed) ∧
    Vault.vaultCells vs = cs

/-- The `VS_ALL` cells at `p` are a statement's vault cells. -/
def VaultsEncodeAt (rd : Reader) (p : E) : Prop :=
  VaultCellsEncode (readCells rd p (Vault.vaultSlots * vsCells))

theorem readsAt_slice {p : E} {cs : List E} (h : ReadsAt rd p cs) (j n : ℕ) :
    ReadsAt rd (p * gen ^ j) ((cs.drop j).take n) := by
  intro i hi
  rw [loadHolds_mul_gen_pow]
  simp only [List.length_take, List.length_drop] at hi
  have := h (j + i) (by omega)
  simpa only [List.getElem_take, List.getElem_drop] using this

/-- A chain of the Rust's type is the one its cells decode to. -/
theorem vaultOfCells_chainCells {v : Vault.VaultChain} (hv : v.WellFormed) :
    vaultOfCells (Vault.chainCells v) = some v := by
  have hex : ∃ w : Vault.VaultChain, w.WellFormed ∧ Vault.chainCells w = Vault.chainCells v := ⟨v, hv, rfl⟩
  unfold vaultOfCells
  rw [dite_eq_left_of_eq_true (eq_true hex)]
  exact congrArg some (Binding.chainCells_inj (Classical.choose_spec hex).1 hv (Classical.choose_spec hex).2)

/-- An empty slot decodes to no chain: a chain's marker cell is `1`. -/
theorem vaultOfCells_zeros (n : ℕ) : vaultOfCells (List.replicate n 0) = none := by
  have hne : ¬∃ w : Vault.VaultChain, w.WellFormed ∧ Vault.chainCells w = List.replicate n 0 := by
    rintro ⟨w, -, hw⟩
    have := Binding.chainCells_marker w []
    have h0 : (List.replicate n (0 : E)).getD 11 0 = 0 := by
      rw [List.getD_eq_getElem?_getD, List.getElem?_replicate]; split <;> rfl
    rw [List.append_nil, hw, h0] at this
    exact zero_ne_one this
  unfold vaultOfCells
  rw [dite_eq_right_of_eq_false (eq_false hne)]

/-- **A statement's vault cells decode to its chains.** -/
theorem decVaults_of_reads {p : E} {vs : List Vault.VaultChain} (hr : ReadsAt rd p (Vault.vaultCells vs))
    (hvs : vs.length ≤ Vault.vaultSlots ∧ ∀ v ∈ vs, v.WellFormed) : decVaults rd p = vs := by
  obtain ⟨hn, hw⟩ := hvs
  have hs : ∀ k < Vault.vaultSlots,
      readCells rd (p * gen ^ (vsCells * k)) vsCells = ((Vault.vaultCells vs).drop (16 * k)).take 16 := by
    intro k hk
    apply readCells_of_readsAt_len (readsAt_slice hr _ _)
    rw [List.length_take, List.length_drop, Binding.length_vaultCells, show vsCells = 16 from rfl]
    unfold Vault.vaultSlots at hk ⊢
    omega
  have e : decVaults rd p = [vaultOfCells (((Vault.vaultCells vs).drop 0).take 16),
      vaultOfCells (((Vault.vaultCells vs).drop 16).take 16)].filterMap id := by
    unfold decVaults
    rw [show List.range Vault.vaultSlots = [0, 1] from rfl]
    simp only [List.filterMap_cons, List.filterMap_nil]
    rw [hs 0 (by decide), hs 1 (by decide)]
    rfl
  rw [e, Binding.vaultCells_eq hn]
  have lc := Binding.length_chainCells
  unfold Vault.vaultSlots at hn
  match vs, hn with
  | [], _ =>
    simp only [List.flatMap_nil, List.nil_append, List.length_nil, List.drop_replicate,
      List.take_replicate, vaultOfCells_zeros]
    rfl
  | [a], _ =>
    have wa := hw a (by simp)
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.length_singleton,
      List.drop_zero]
    rw [List.take_left' (lc a), List.drop_left' (lc a), vaultOfCells_chainCells wa,
      List.take_replicate, vaultOfCells_zeros]
    rfl
  | [a, b], _ =>
    have wa := hw a (by simp)
    have wb := hw b (by simp)
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.length_cons,
      List.length_nil, List.drop_zero, List.append_assoc]
    rw [List.take_left' (lc a), List.drop_left' (lc a), vaultOfCells_chainCells wa,
      show Vault.vaultSlots - (0 + 1 + 1) = 0 from rfl, Nat.mul_zero, List.replicate_zero,
      List.append_nil, List.take_of_length_le (by rw [lc b]), vaultOfCells_chainCells wb]
    rfl

/-- **Vault cells that are a statement's are the cells of the chains they decode to.** -/
theorem vaultCells_decVaults {p : E} {cs : List E} (hr : ReadsAt rd p cs) (he : VaultCellsEncode cs) :
    Vault.vaultCells (decVaults rd p) = cs := by
  obtain ⟨vs, hvs, rfl⟩ := he
  rw [decVaults_of_reads hr hvs]

/-- `VaultsEncodeAt` of cells read there. -/
theorem vaultCellsEncode_of_at {p : E} {cs : List E} (hr : ReadsAt rd p cs)
    (hl : cs.length = Vault.vaultSlots * vsCells) (he : VaultsEncodeAt rd p) : VaultCellsEncode cs := by
  unfold VaultsEncodeAt at he
  rwa [readCells_of_readsAt_len hr hl] at he

/-! ## Slots that encode chains

A slot's 32-byte fields take any cells (`vaultCellBytes`, `cells32_vaultBytes32`), and its generation cell, `16`
digits each below `16` in the polynomial basis's positions `4k`, is a generation below `2^64`
(`digits_number`). So a slot whose marker cell is `1` and whose generation cell is such a sum is a chain's
cells (`slot_chain`), and two slots, zeros after the last chain, are a statement's vault cells
(`vaultCellsEncode_of_slots`). -/

/-- Sixteen bytes whose cell (`Vault.cell16`) is `x`: its two limbs' lanes' bytes. -/
def vaultCellBytes (x : E) : List UInt8 := wordBytes (x.limb 0).lane ++ wordBytes (x.limb 1).lane

theorem length_vaultCellBytes (x : E) : (vaultCellBytes x).length = 16 := by
  simp [vaultCellBytes]

theorem cell16_vaultCellBytes_append (x : E) (rest : List UInt8) : Vault.cell16 (vaultCellBytes x ++ rest) = x := by
  unfold Vault.cell16 vaultCellBytes
  rw [Wire.littleEndianLane_eq_drop _ 1, List.append_assoc, Wire.littleEndianLane_wordBytes_append,
    show 8 * 1 = (wordBytes (x.limb 0).lane).length by rw [wordBytes_length], List.drop_left,
    Wire.littleEndianLane_wordBytes_append, K.ofLane_lane, K.ofLane_lane]
  exact (Value.eq_ofLimbs x).symm

theorem cell16_vaultCellBytes (x : E) : Vault.cell16 (vaultCellBytes x) = x := by
  simpa using cell16_vaultCellBytes_append x []

/-- Thirty-two bytes whose two cells (`Vault.cells32`) are `x`, `y`. -/
def vaultBytes32 (x y : E) : List UInt8 := vaultCellBytes x ++ vaultCellBytes y

theorem length_vaultBytes32 (x y : E) : (vaultBytes32 x y).length = 32 := by
  simp [vaultBytes32, length_vaultCellBytes]

theorem cells32_vaultBytes32 (x y : E) : Vault.cells32 (vaultBytes32 x y) = [x, y] := by
  unfold Vault.cells32 vaultBytes32
  rw [cell16_vaultCellBytes_append, List.drop_left' (length_vaultCellBytes x), cell16_vaultCellBytes]

/-- The number of `j` base-`16` digits, and each digit read back. -/
theorem digits_aux (d : ℕ → ℕ) (hd : ∀ k, d k < 16) : ∀ j,
    (∑ k ∈ Finset.range j, d k * 16 ^ k) < 16 ^ j ∧
      ∀ k < j, (∑ i ∈ Finset.range j, d i * 16 ^ i) / 16 ^ k % 16 = d k
  | 0 => by simp
  | j + 1 => by
    obtain ⟨hlt, hdig⟩ := digits_aux d hd j
    rw [Finset.sum_range_succ]
    generalize hS : (∑ k ∈ Finset.range j, d k * 16 ^ k) = S at hlt hdig
    have hP : 0 < 16 ^ j := by positivity
    refine ⟨?_, fun k hk => ?_⟩
    · have h1 : d j * 16 ^ j ≤ 15 * 16 ^ j := Nat.mul_le_mul_right _ (by have := hd j; omega)
      rw [pow_succ]
      generalize 16 ^ j = P at *
      generalize d j * P = Q at *
      omega
    · rcases Nat.lt_succ_iff_lt_or_eq.mp hk with hk | rfl
      · have e : 16 ^ j = 16 ^ (j - k - 1) * 16 * 16 ^ k := by
          rw [← pow_succ, ← pow_add]; congr 1; omega
        rw [e, show d j * (16 ^ (j - k - 1) * 16 * 16 ^ k) = (d j * 16 ^ (j - k - 1) * 16) * 16 ^ k by ring,
          Nat.add_mul_div_right _ _ (by positivity), Nat.add_mul_mod_self_right]
        exact hdig k hk
      · rw [Nat.add_mul_div_right _ _ hP, Nat.div_eq_of_lt hlt, Nat.zero_add, Nat.mod_eq_of_lt (hd _)]

/-- **Sixteen digits below `16` are a generation below `2^64`**, digit by digit. -/
theorem digits_number (d : ℕ → ℕ) (hd : ∀ k < 16, d k < 16) :
    ∃ n < 2 ^ 64, ∀ k < 16, n / 16 ^ k % 16 = d k := by
  obtain ⟨hlt, hdig⟩ := digits_aux (fun k => d k % 16) (fun k => Nat.mod_lt _ (by decide)) 16
  refine ⟨_, by rw [show (2 : ℕ) ^ 64 = 16 ^ 16 by norm_num]; exact hlt, fun k hk => ?_⟩
  rw [hdig k hk, Nat.mod_eq_of_lt (hd k hk)]

/-- **A slot's cells as `main` writes a step's**: `16` cells, the marker `1` at cell `11`, and at cell `10`
the generation's `16` digits, each below `16`, as `Σ d_k g^(4k)` (`int_limb` of the step's new
generation, `vault_step.py`). -/
def SlotEncodes (cs : List E) : Prop :=
  cs.length = 16 ∧ cs.getD 11 0 = 1 ∧ ∃ d : ℕ → ℕ, (∀ k < 16, d k < 16) ∧
    cs.getD 10 0 = ((List.range 16).map fun k ↦ Vault.intCell (d k) * gpow (4 * k)).sum

/-- **A slot as `main` writes a step's is a chain's cells**, of a chain of the Rust's type. -/
theorem slot_chain {cs : List E} (h : SlotEncodes cs) :
    ∃ v : Vault.VaultChain, v.WellFormed ∧ Vault.chainCells v = cs := by
  obtain ⟨hl, h11, d, hd, h10⟩ := h
  obtain ⟨n, hn, hdig⟩ := digits_number d hd
  match cs, hl with
  | [c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15], _ =>
    simp only [List.getD_cons_succ, List.getD_cons_zero] at h10 h11
    refine ⟨⟨vaultBytes32 c0 c1, vaultBytes32 c2 c3, vaultBytes32 c4 c5, n, vaultBytes32 c6 c7, vaultBytes32 c8 c9,
      vaultBytes32 c12 c13, vaultBytes32 c14 c15⟩, ⟨length_vaultBytes32 _ _, length_vaultBytes32 _ _, length_vaultBytes32 _ _, hn,
      length_vaultBytes32 _ _, length_vaultBytes32 _ _, length_vaultBytes32 _ _, length_vaultBytes32 _ _⟩, ?_⟩
    have hg : ((List.range 16).map fun k ↦ Vault.intCell (n / 16 ^ k % 16) * gpow (4 * k)).sum = c10 := by
      rw [h10]
      exact congrArg List.sum (List.map_congr_left fun k hk => by rw [hdig k (List.mem_range.mp hk)])
    have h1 : Vault.intCell 1 = c11 := by rw [Binding.intCell_eq, Value.eOfNat_one, h11]
    simp only [Vault.chainCells, cells32_vaultBytes32]
    rw [hg, h1]
    rfl

/-- **Two slots, each zeros or a step's, zeros only after the last step, are a statement's vault cells.** -/
theorem vaultCellsEncode_of_slots {a b : List E}
    (h : (a = List.replicate 16 0 ∧ b = List.replicate 16 0) ∨ (SlotEncodes a ∧ b = List.replicate 16 0) ∨
      (SlotEncodes a ∧ SlotEncodes b)) : VaultCellsEncode (a ++ b) := by
  rcases h with ⟨rfl, rfl⟩ | ⟨ha, rfl⟩ | ⟨ha, hb⟩
  · refine ⟨[], ⟨by simp, by simp⟩, ?_⟩
    rw [Binding.vaultCells_eq (by simp [Vault.vaultSlots])]
    simp [Vault.vaultSlots]
  · obtain ⟨v, hv, rfl⟩ := slot_chain ha
    refine ⟨[v], ⟨by simp [Vault.vaultSlots], by simpa using hv⟩, ?_⟩
    rw [Binding.vaultCells_eq (by simp [Vault.vaultSlots])]
    simp [Vault.vaultSlots]
  · obtain ⟨v, hv, rfl⟩ := slot_chain ha
    obtain ⟨w, hw, rfl⟩ := slot_chain hb
    refine ⟨[v, w], ⟨by simp [Vault.vaultSlots], by simp [hv, hw]⟩, ?_⟩
    rw [Binding.vaultCells_eq (by simp [Vault.vaultSlots])]
    simp [Vault.vaultSlots]

/-! ## The statement's digest -/

/-- The DA digest at the slot `da_pick` holds the cells `statement_digest` reads. -/
theorem pick_cells (MF : MainFacts C rd σ) :
    LoadHolds rd (σ (.n (val% «main» "da_digests"))) (2 * lg σ (val% «main» "da_pick")) (σ (.n (val% «main» "own_0~2"))) ∧
      LoadHolds rd (σ (.n (val% «main» "da_digests"))) (2 * lg σ (val% «main» "da_pick") + 1) (σ (.n (val% «main» "own_0~3"))) := by
  obtain ⟨h0, h1⟩ := MF.dacells
  rw [MF.picked, loadHolds_gen_pow_iff] at h0 h1
  rw [Nat.add_zero] at h0
  exact ⟨h0, h1⟩

/-- **The decoded statement's digest** is the one `statement_digest` computes, where the node's vault
cells are a statement's (`VaultsEncodeAt`). -/
theorem own_digest_of_vaults (MF : MainFacts C rd σ) (hE : VaultsEncodeAt rd (σ (.n (val% «main» "own_vault")))) :
    [σ (.n (val% «main» "own_0")), σ (.n (val% «main» "own_1"))] = digestCells (statementDigest (decSeed σ) (decStmt σ rd)) := by
  obtain ⟨vault, cells, hvlen, hvreads, hlen, hreads, hrets⟩ := statement_digest_sound rd _ _ MF.stmt
  obtain ⟨cx, hlx, hrx, hdx⟩ := MF.xlist
  obtain ⟨cs, hls, hrs, hds⟩ := MF.slist
  have hx := xmss_digest_id (slotsHold_of_readsAt hrx hlx)
  have hs := sphincs_digest_id (slotsHold_of_readsAt hrs hls)
  obtain ⟨p0, p1⟩ := pick_cells MF
  have eX : (decStmt σ rd).claims.xmss = (List.range (lg σ 0)).map (xmssAt rd (σ (.n (val% «main» "lx_table")))) := by
    unfold decStmt; simp only [gLog_lg]
  have eS : (decStmt σ rd).claims.sphincs =
      (List.range (lg σ 3)).map (sphincsAt rd (σ (.n (val% «main» "lean_sphincs_table")))) := by
    unfold decStmt; simp only [gLog_lg]
  have eD : (decStmt σ rd).claims.daDigest = daDigestAt rd σ (lg σ (val% «main» "da_pick")) := by
    unfold decStmt; simp only [gLog_lg]
  have hdm : (decStmt σ rd).deferredClaim.cells ++ (decStmt σ rd).matrixClaim.cells = cells := by
    unfold decStmt; simp only; rw [readCells_of_readsAt_len hreads hlen]; exact deferMat_cells hlen
  have hvault : Vault.vaultCells (decStmt σ rd).vaults = vault := by
    unfold decStmt; simp only
    exact vaultCells_decVaults hvreads (vaultCellsEncode_of_at hvreads hvlen hE)
  have hxd : digestBytes (claimListDigest xmssPublicKeyBytes (decStmt σ rd).claims.xmss) =
      cellsBytes [σ (.n (val% «main» "xd_0")), σ (.n (val% «main» "xd_1"))] := by
    rw [eX, hx]; exact digestBytes_of_cells hdx
  have hsd : digestBytes (claimListDigest Sphincs.PublicKey.toBytes (decStmt σ rd).claims.sphincs) =
      cellsBytes [σ (.n (val% «main» "sd_0")), σ (.n (val% «main» "sd_1"))] := by
    rw [eS, hs]; exact digestBytes_of_cells hds
  have hda : digestBytes (decStmt σ rd).claims.daDigest = cellsBytes [σ (.n (val% «main» "own_0~2")), σ (.n (val% «main» "own_0~3"))] := by
    rw [eD]; exact (daDigestAt_of_loads p0 p1).2
  rw [hrets, statementDigest_parts (digestBytes_decSeed σ) hxd hsd hda (by rw [hvault, hdm])]

/-! The node's own vault cells being a statement's (`VaultsEncodeAt` at `own_vault`) is open: it
follows from `main`'s vault block (each slot a step's cells or zeros, the steps from the first slot)
and `vs_step`'s outputs (the marker `1`, the generation's `16` digits), neither of whose meanings is
proved yet. `main_sound_C` (`Main/Final`) carries it as its one open condition with the children's. -/

end
end LeanVM.Guest.B1.Main

namespace LeanVM.Guest.B1.Main

open LeanVM.Parameters LeanVM.Semantics LeanVM.Guest.Core LeanVM.Guest.Value LeanVM.Guest.Value.Keccak
open LeanVM.Protocol LeanVM.Protocol.KeccakHash LeanVM.Protocol.Compile LeanVM.Protocol.Verifier
open LeanVM.Guest.B1.Digest LeanVM.Node

@[expose] public section

variable {C : CallRel}

variable {rd : Reader} {σ : Val} {K : ℕ → KidRec}

/-! ## A child's statement's digest -/

/-- Child `c`'s hinted vault cells (`child_vault`) are a statement's (`VaultsEncodeAt`). -/
def KidVaultsEncode (rd : Reader) (σ : Val) (c : ℕ) : Prop :=
  VaultsEncodeAt rd (σ (.n (val% «main» "child_vaults")) * gen ^ (Vault.vaultSlots * vsCells * c))

/-- **Child `c`'s statement's digest** is the one its `statement_digest` call computes, where its
hinted vault cells are a statement's (`KidVaultsEncode`: `main` hashes them as hinted, so on other cells
the decoded child's digest is not the one hashed). -/
theorem kid_digest (MF : MainFacts C rd σ) (hK : ∀ c < lg σ 6, KidOk C rd σ c (K c))
    {rx rs : ℕ → ℕ} (hW : Writers rd (σ (.n (val% «main» "cover"))) (segsOf σ K) (LXS σ) (LSS σ) (slOf σ K rx rs))
    {c : ℕ}
    (hc : c < lg σ 6) (hV : KidVaultsEncode rd σ c) :
    [(K c).p0, (K c).p1] = digestCells (statementDigest (decSeed σ) (kidStmt rd σ c)) := by
  have k := hK c hc
  rw [kidStmt_eq MF hK hW hc]
  have hx := xmss_digest (o := (K c).ox) (n := (K c).ex) (p := σ (.n (val% «main» "lx_table")))
    ⟨k.xlen, fun j hj i hi => (k.xrec j hj).2.2 i hi⟩
  have hs := sphincs_digest (o := (K c).os) (n := (K c).es) (p := σ (.n (val% «main» "lean_sphincs_table")))
    ⟨k.slen, fun j hj i hi => (k.srec j hj).2.2 i hi⟩
  have hxd : digestBytes (claimListDigest xmssPublicKeyBytes
      ((List.range (K c).ex).map fun j => xmssAt rd (σ (.n (val% «main» "lx_table"))) ((K c).ox j))) =
      cellsBytes [(K c).cx0, (K c).cx1] := by
    rw [hx]; exact digestBytes_of_cells k.xdig
  have hsd : digestBytes (claimListDigest Sphincs.PublicKey.toBytes
      ((List.range (K c).es).map fun j => sphincsAt rd (σ (.n (val% «main» "lean_sphincs_table"))) ((K c).os j))) =
      cellsBytes [(K c).cs0, (K c).cs1] := by
    rw [hs]; exact digestBytes_of_cells k.sdig
  have hda := (daDigestAt_of_loads k.da0 k.da1).2
  have hdm :
      (deferOfCells (readCells rd (σ (.n (val% «main» "child_carried")) * gen ^ (deferStmtCells * c)) deferStmtCells)).cells ++
        (matOfCells (readCells rd (σ (.n (val% «main» "child_carried")) * gen ^ (deferStmtCells * c)) deferStmtCells)).cells =
        (K c).defer := by
    rw [show deferStmtCells * c = 54 * c from rfl, readCells_of_readsAt_len k.defreads k.deflen]
    exact deferMat_cells k.deflen
  have hvault : Vault.vaultCells (decVaults rd (σ (.n (val% «main» "child_vaults")) * gen ^ (Vault.vaultSlots * vsCells * c))) =
      (K c).vault := by
    have hr : ReadsAt rd (σ (.n (val% «main» "child_vaults")) * gen ^ (Vault.vaultSlots * vsCells * c)) (K c).vault := by
      rw [show Vault.vaultSlots * vsCells * c = 32 * c from rfl]; exact k.vaultreads
    exact vaultCells_decVaults hr (vaultCellsEncode_of_at hr k.vaultlen hV)
  have hst := statementDigest_parts (seed := decSeed σ)
    (s := ⟨⟨(List.range (K c).ex).map fun j => xmssAt rd (σ (.n (val% «main» "lx_table"))) ((K c).ox j),
        (List.range (K c).es).map fun j => sphincsAt rd (σ (.n (val% «main» "lean_sphincs_table"))) ((K c).os j),
        daDigestAt rd σ c⟩,
       deferOfCells (readCells rd (σ (.n (val% «main» "child_carried")) * gen ^ (deferStmtCells * c)) deferStmtCells),
       matOfCells (readCells rd (σ (.n (val% «main» "child_carried")) * gen ^ (deferStmtCells * c)) deferStmtCells),
       decVaults rd (σ (.n (val% «main» "child_vaults")) * gen ^ (Vault.vaultSlots * vsCells * c))⟩)
    (digestBytes_decSeed σ) hxd hsd hda (by rw [hvault, hdm])
  rw [k.pdig, hst]

end
end LeanVM.Guest.B1.Main
