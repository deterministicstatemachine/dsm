/-
  LeanVM.Guest.B1.Main.Interface

  The interface of B1 for `main` and `aggregate_claims`: what the batching of the children
  computes, what `main` asks of its callees, the decoders of the seed, the statement and the
  witness, and the statement that `main`'s run establishes `NodeRelation` of what they decode.
-/

module

public import LeanVM.Guest.B1.Da.Interface
public import LeanVM.Guest.B1.Bits.Meaning
public import LeanVM.Guest.B1.Sig.Interface
public import LeanVM.Guest.Data.NameStrings
public import LeanVM.Guest.GuestConst
-- Private: `guest_const%` inserts literals, so importers need not see the guest's source.
import LeanVM.Guest.Data.Consts
import LeanVM.Guest.ValRef
import LeanVM.Guest.Data.ValNames.«main»
import LeanVM.Guest.Data.ValNames.«main_loop2»

/-!
# `main` and `aggregate_claims`: meanings (TRIAGE G #96, #97)

**`aggregate_claims`**: from the batching seed (`AGG_SEED_*`), the duplex sponge
absorbs the children's count and every child's words, checks the proof of work on the hinted
nonce, squeezes the challenge `λ`, and one sumcheck (`batch_sumcheck`) reduces the children's
claims on the bytecode to the claim written at `defer_stmt`: `Node.batch` of the children whose
words the memory holds (`ChildWordsAt`) returns that claim, for the hints `bc_sumcheck_msgs` (the
nonce first) and `bc_star_hint` (`MeaningAggregateClaims`), given the grind's window tables at
its last argument (`WinTabs`).

**`main`**. Its callees with a witness, each through a witness function of
the call's words (`CalleesW`): a leanXMSS signature `wX args` for the raw iteration of
`main_loop2` at `args` (the leanXMSS check is inline there at 40f877dc: `Loop2Out`, its segment read
as `Sig.XmssOut` at its signer), a leanSPHINCS signature `wS p` (`verify_sig_lean_sphincs`,
`Sig.SphincsOut`, with the byte table), a matrix `wD args rets` (`da_verify`, `Da.MatrixWitness.Opens`),
a child's proof `wV args` (`verify_sub`: `verifyDeferred` of the child's public input under the
seed, its fresh claim at the call's pointer, `VerifySubOut`), and the batching's hints
`wA args` (`aggregate_claims`). The function's other callees are the deterministic functions
whose `…_Spec`s are stated in `Digest/Interface`, `Da/Interface`, `Bits/Meaning` (B1-a's
`exponent_tables`) and here.

**The decoders** read `main`'s valuation and the memory:
* `decSeed σ`: the seed `fs_seed`;
* `decStmt σ rd`: the claims of the declared prefixes of the leanXMSS and leanSPHINCS tables
  (`Sig.xmssClaimOf`, `Sig.sphincsClaimOf`), the DA digest at the slot `da_pick` of `da_digests`,
  the deferred claim at `defer_stmt`;
* `decWit σ rd wX wS wD wV wA`: the children (child `c`'s statement read off the coverage table:
  its claims are the slots whose marks lie in its segment from its base `written[c]`, by slot
  for a gap-walked list, else by mark, `kidStmt`; its fresh
  claim at `child_fresh · g^(24c)`; its proof `wV` at its `verify_sub` call's words); the raw
  signatures, the `j`-th leanXMSS one at the slot holding the mark `j` (`slotOf`), its signature
  `wX` of `main_loop2`'s iteration `j` (`l2Args`), the `j`-th
  leanSPHINCS one at the slot holding `n_raw_x + j`, each with its slot's claim (`rawXmss`,
  `rawSphincs`); the matrix `da_verify` checks, with the claim it returns, when `n_direct_da = g`;
  and the batching's hints `wA`.

**The statement** (`main_sound_Spec`): on a memory image, given the callees' contracts, a run of
`main`'s body whose public input cells hold the digest `D` gives `statementDigest (decSeed σ)
(decStmt σ rd) = D` and `NodeRelation bytecode (decSeed σ) (decStmt σ rd) (decWit …)`. Its proof,
`main_sound_w`, composes the `…_Spec`s of every family.
-/

namespace LeanVM.Guest.B1.Main

open LeanVM.Parameters LeanVM.Semantics LeanVM.Guest.Core LeanVM.Guest.Value LeanVM.Guest.Value.Keccak
open LeanVM.Protocol LeanVM.Protocol.KeccakHash LeanVM.Protocol.Compile LeanVM.Protocol.Verifier
open LeanVM.Guest.B1.Digest LeanVM.Node

@[expose] public section

/-! ## Reading the memory -/

/-- The index of `a` among the powers `g^i`, `i < 2^κ`, by a search: the first `i` with `a = g^i`
(`addressIndex?` on at most `2^63` words, `indexSearch_eq`), decided by evaluation. -/
def indexSearch (κ : ℕ) (a : K) : Option (Fin (2 ^ κ)) :=
  (List.finRange (2 ^ κ)).find? fun i ↦ decide (a = Parameters.addressOfIndex i)

/-- The exponent `i < 2^34` with `g^i` the word's low limb, `0` if there is none. Only the low limb
is read: a word whose `y` limb is nonzero gets the exponent of its low limb. -/
@[irreducible] noncomputable def gLog (x : E) : ℕ := ((indexSearch 34 (x.limb 0)).map Fin.val).getD 0

/-- The digest of two cells, their limbs its four words (`digestFromHalves`). -/
def digestOfCells (a b : E) : Digest :=
  #v[(a.limb 0).lane, (a.limb 1).lane, (b.limb 0).lane, (b.limb 1).lane]

/-- The word at `p · g^k`, or `0`. -/
noncomputable def cellAt (rd : Reader) (p : E) (k : ℕ) : E :=
  (rd (p.limb 0 * Parameters.addressOfIndex k)).getD 0

/-- The `n` words from `p`. -/
noncomputable def readCells (rd : Reader) (p : E) (n : ℕ) : List E := (List.range n).map (cellAt rd p)

/-- `BYTECODE_VARS`. -/
abbrev bytecodeVars : ℕ := guest_const% BYTECODE_VARS

/-- A deferred claim of its first `24` cells: the point, then the value. -/
def deferOfCells (cs : List E) : DeferredBytecodeClaim := ⟨cs.take bytecodeVars, cs.getD bytecodeVars 0⟩

/-- `MATRIX_VARS`. -/
abbrev matrixVars : ℕ := guest_const% MATRIX_VARS

/-- `DEFER_STMT_CELLS`: a statement's deferred region, the bytecode claim then the matrix claim. -/
abbrev deferStmtCells : ℕ := guest_const% DEFER_STMT_CELLS

/-- `DEFER_SIZE`: the region a child's verification exports (its fresh claims). -/
abbrev deferSize : ℕ := guest_const% DEFER_SIZE

/-- `VS_CELLS`: a vault slot's cells. -/
abbrev vsCells : ℕ := guest_const% VS_CELLS

/-- Research build: the deferred matrix claim of a statement's deferred region, past its bytecode
claim (`DEFER_STMT_MAT_POINT`, `DEFER_STMT_MAT_A`, `DEFER_STMT_MAT_B`, `lean_ethereum.py`): the point,
then `A0`'s and `B0`'s values (`DeferredMatrixClaim::cells`). -/
def matOfCells (cs : List E) : DeferredMatrixClaim :=
  ⟨(cs.drop (bytecodeVars + 1)).take matrixVars, cs.getD (bytecodeVars + 1 + matrixVars) 0,
    cs.getD (bytecodeVars + 2 + matrixVars) 0⟩

open Classical in
/-- Research build: the vault chain whose cells (`Vault.chainCells`) a slot holds, if a chain of the
Rust's type has them (a slot without a step holds zeros, which no chain's cells are: their marker
cell is `1`). -/
noncomputable def vaultOfCells (cs : List E) : Option Vault.VaultChain :=
  if h : ∃ v : Vault.VaultChain, v.WellFormed ∧ Vault.chainCells v = cs then some (Classical.choose h)
  else none

/-- Research build: the vault chains of a statement's `VS_ALL` cells at `p`: each of its
`Vault.vaultSlots` slots of `VS_CELLS` cells (slot `k` at `p · g^(16k)`, `own_vault`,
`lean_ethereum.py`) that holds one, in slot order (`Vault.vaultCells`). -/
noncomputable def decVaults (rd : Reader) (p : E) : List Vault.VaultChain :=
  (List.range Vault.vaultSlots).filterMap fun k ↦ vaultOfCells (readCells rd (p * gen ^ (vsCells * k)) vsCells)

theorem vaultOfCells_wellFormed {cs : List E} {v : Vault.VaultChain} (h : vaultOfCells cs = some v) :
    v.WellFormed := by
  unfold vaultOfCells at h
  split at h
  · rename_i hex
    cases h
    exact (Classical.choose_spec hex).1
  · cases h

/-- **The decoded vault chains are of the Rust's type**, at most `Vault.vaultSlots` of them
(`NodeStatement.VaultsWellFormed`). -/
theorem decVaults_wellFormed (rd : Reader) (p : E) :
    (decVaults rd p).length ≤ Vault.vaultSlots ∧ ∀ v ∈ decVaults rd p, v.WellFormed := by
  refine ⟨?_, fun v hv ↦ ?_⟩
  · unfold decVaults
    exact (List.length_filterMap_le _ _).trans (by simp)
  · obtain ⟨k, -, hk⟩ := List.mem_filterMap.mp hv
    exact vaultOfCells_wellFormed hk

/-- A proof's claim on the bytecode of its `24` cells (`defer_out`). -/
def fixedOfCells (cs : List E) : BytecodeClaim := ⟨cs.take bytecodeVars, cs.getD bytecodeVars 0⟩

/-! ## `aggregate_claims` (TRIAGE #97) -/

/-- **Child `c`'s words in memory**: its public input's two cells at `child_pi · g^(2c)`; at
`child_fresh · g^(107c)` its proof's claim, then (research build) its fresh Flock claim's `83`
cells; at `child_carried · g^(54c)` its statement's deferred claim, then its carried matrix claim's
`30` cells; both bytecode claims at `23` coordinates, the Flock claim at `8`, `8` and `64`, the
matrix claim at `28`. -/
def ChildWordsAt (rd : Reader) (cpi cfresh ccarried : E) (c : ℕ) (cc : ChildClaims) : Prop :=
  cc.freshClaim.bytecodePoint.length = bytecodeVars ∧ cc.carriedClaim.bytecodePoint.length = bytecodeVars ∧
    cc.freshFlock.zchi.length = flockNumLincheckRounds ∧ cc.freshFlock.rs.length = flockNumLincheckRounds ∧
    cc.freshFlock.s.length = kBits ∧ cc.carriedMatrix.point.length = 2 * blake3R1csLogSize ∧
    LoadHolds rd cpi (2 * c) (digestHalves cc.publicInput).1 ∧
    LoadHolds rd cpi (2 * c + 1) (digestHalves cc.publicInput).2 ∧
    ReadsAt rd (cfresh * gen ^ (107 * c))
      (DeferredBytecodeClaim.cells cc.freshClaim ++ cc.freshFlock.cells) ∧
    ReadsAt rd (ccarried * gen ^ (54 * c)) (cc.carriedClaim.cells ++ cc.carriedMatrix.cells)

/-- **`aggregate_claims(n_children_g, child_pi, child_fresh, child_carried, defer_stmt, tabs)`**,
for `n_children_g = g^m`, `1 ≤ m ≤ 16`, with the window tables at `tabs`: it returns nothing, and
for some hints the claim written at `defer_stmt` (`23` coordinates, then the value; research build:
then the matrix claim's `28` coordinates and its two values, its point of `2 BLAKE3_R1CS_LOG_SIZE`
coordinates) is the batching (`Node.batch`) of every list of `m` children whose words the memory holds. -/
def MeaningAggregateClaims (rd : Reader) : List E → List E → Prop
  | [ncg, cpi, cfresh, ccarried, dst, tabs], rets => WinTabs rd tabs →
      ∀ m, 1 ≤ m → m ≤ 16 → ncg = gen ^ m →
      rets = [] ∧ ∃ (h : BatchingHints) (out : DeferredClaim),
        out.bytecodePoint.length = bytecodeVars ∧ out.matrix.point.length = 2 * blake3R1csLogSize ∧
          ReadsAt rd dst (DeferredBytecodeClaim.cells out.toBytecodeClaim ++ out.matrix.cells) ∧
        ∀ cs : List ChildClaims, cs.length = m →
          (∀ c (hc : c < cs.length), ChildWordsAt rd cpi cfresh ccarried c cs[c]) →
          batch cs h = some out
  | _, _ => False

/-- `aggregate_claims`' core IR gives its meaning, on a memory image. -/
def aggregate_claims_sound_Spec : Prop :=
  ∀ (rd : Reader), MemOk rd → ∀ (args rets : List E),
    coreProgram.Rel rd "aggregate_claims" args rets → MeaningAggregateClaims rd args rets

/-! ## What `main` asks of its callees with a witness -/

/-- **What a `verify_sub` call establishes for the proof `π`** (B1-d's `verify_sub`;
`VerifySub.MeaningVerifySub`): its first four cells hold a public input and a seed, its sixth
argument the child proof's claim on the bytecode (`23` coordinates, then the value), and the
deferring verifier accepts `π` for the public input under the seed; and from the sixth argument's
cell `FRESH_FLOCK = 24` on, the `83` cells of the fresh Flock claim (`verify_sub`'s last stores of
`defer_out`, `lean_ethereum.py`): the Flock claims of the deferring verifier's run on `π`
(`deferredFlockClaims`, `verify_flock`'s returns and its buffers `flock_chis`, `flock_rs`,
`flock_slices`) with the matrix part it takes as advice (`flock_matrix`), of the shapes
`FLOCK_LC_ROUNDS`, `FLOCK_LC_ROUNDS` and `BASE_FIELD_BITS` (`FreshFlockClaim.cells`). -/
def VerifySubOut (bytecode : List K) (rd : Reader) (args : List E) (π : Proof) : Prop :=
  ∃ pi0 pi1 s0 s1 gsq out, args = [pi0, pi1, s0, s1, gsq, out] ∧
    ∃ (seed pi : Digest) (fresh : BytecodeClaim), (s0, s1) = digestHalves seed ∧
      (pi0, pi1) = digestHalves pi ∧ fresh.bytecodePoint.length = bytecodeVars ∧
      ReadsAt rd out (DeferredBytecodeClaim.cells fresh) ∧ verifyDeferred bytecode seed pi fresh π = true ∧
      ∃ (fc : FlockClaims) (matrix : E), deferredFlockClaims bytecode seed pi fresh π = some fc ∧
        (FreshFlockClaim.ofFlockClaims fc matrix).zchi.length = flockNumLincheckRounds ∧
        (FreshFlockClaim.ofFlockClaims fc matrix).rs.length = flockNumLincheckRounds ∧
        (FreshFlockClaim.ofFlockClaims fc matrix).s.length = kBits ∧
        ReadsAt rd (out * gen ^ 24) (FreshFlockClaim.ofFlockClaims fc matrix).cells

/-- **A run of `main_loop2` at `args`, its leanXMSS segment read as its meaning**: a valuation of
its parameters at which its body without the segment holds (`l2Pre ++ l2Post`, `Sig.loop2_split`),
and, when the tag parameters hold the chain indices, `sig` verifies the claim at the signer
`.n 65`. -/
def Loop2Out (C : CallRel) (rd : Reader) (args : List E) (sig : LeanXmss.Signature) : Prop :=
  ∃ σ : Val, (fn% «main_loop2»).params.map σ = args ∧
    Stmt.HoldsList C rd σ (Sig.l2Pre ++ Sig.l2Post) False (fun rs => rs = []) ∧
    (Sig.LxTagsHold (fun j => σ (.n (5 + j))) → Sig.XmssOut rd (σ (.n (val% «main_loop2» "s3#2"))) sig)

/-- **The callees' contracts with witness functions**, on the call relation `coreProgram.Rel`. -/
structure CalleesW (bytecode : List K) (rd : Reader) (wX : List E → LeanXmss.Signature)
    (wS : E → Sphincs.Signature) (wD : List E → List E → LeanVM.Da.MatrixWitness)
    (wV : List E → Proof) (wA : List E → BatchingHints) : Prop where
  /-- A raw leanXMSS iteration (`main_loop2`, the leanXMSS check inline): its body around the
  segment, and the signature `wX args` verifying the claim at its signer (`Loop2Out`). -/
  xmss : ∀ args, coreProgram.Rel rd name% «main_loop2» args [] → Loop2Out (coreProgram.Rel rd) rd
      args (wX args)
  /-- A leanSPHINCS check with the byte table: the signature `wS p` verifies the claim at `p`. -/
  sphincs : ∀ p bb, coreProgram.Rel rd "verify_sig_lean_sphincs" [p, bb] [] →
    Sig.ByteBits rd bb → Sig.SphincsOut rd p (wS p)
  /-- The DA check with the count table: the matrix `wD [bb] rets` opens the returned claim, the
  root's cells and the challenge (`Da.MeaningDaVerify`). -/
  da : ∀ bb rets, coreProgram.Rel rd "da_verify" [bb] rets → Da.CountWords rd bb →
    ∃ (root : Digest) (z : E), (wD [bb] rets).Opens root z ∧ rets = digestCells root ++ [z]
  /-- A child proof's check with the exponent and window tables: the proof `wV args`. -/
  sub : ∀ pi0 pi1 s0 s1 gsq out,
    coreProgram.Rel rd "verify_sub" [pi0, pi1, s0, s1, gsq, out] [] →
      ExpTables rd gsq ∧ ExpWinTab rd gsq →
    VerifySubOut bytecode rd [pi0, pi1, s0, s1, gsq, out] (wV [pi0, pi1, s0, s1, gsq, out])
  /-- The batching, for `n_children_g = g^m`, `1 ≤ m ≤ 16`, with the window tables at `tabs`,
  with the hints `wA args`. -/
  agg : ∀ ncg cpi cfresh ccarried dst tabs, coreProgram.Rel rd "aggregate_claims"
    [ncg, cpi, cfresh, ccarried, dst, tabs] [] → WinTabs rd tabs → ∀ m, 1 ≤ m → m ≤ 16 →
      ncg = gen ^ m →
      ∃ out : DeferredClaim, out.bytecodePoint.length = bytecodeVars ∧
        out.matrix.point.length = 2 * blake3R1csLogSize ∧
        ReadsAt rd dst (DeferredBytecodeClaim.cells out.toBytecodeClaim ++ out.matrix.cells) ∧
        ∀ cs : List ChildClaims, cs.length = m →
          (∀ c (hc : c < cs.length), ChildWordsAt rd cpi cfresh ccarried c cs[c]) →
          batch cs (wA [ncg, cpi, cfresh, ccarried, dst, tabs]) = some out

/-! ## The decoders

`main`'s values: the counts `n_lx = .n 0`, `n_xdup = .n 1`, `n_raw_x = .n 2`,
`n_ls = .n 3`, `n_sdup = .n 4`, `n_raw_s = .n 5`, `n_children = .n 6`, `n_direct_da = .n 7`
(each `g^count`); the region sizes `lx_slots = .n 22`, `ls_slots = .n 23`, `n_total = .n 24`;
`fs_seed = .n 26, .n 27`; the exponent table `.n 46`; the pointers
`lx_table = .n 47`, `ls_table = .n 48`, `cover = .n 59`, `da_digests = .n 375`,
`child_pi = .n 393`, `child_fresh = .n 394`, `child_carried = .n 395`, `written = .n 398`,
`defer_stmt = .n 416`; the direct DA check's words `.n 380 … .n 382`; `da_pick = .n 405`; the
window tables `.n 444`. -/

/-- The four cells of slot `s` of a table at `p`. -/
noncomputable def slotCells (rd : Reader) (p : E) (s : ℕ) : List E := readCells rd (p * gen ^ (4 * s)) 4

/-- The leanXMSS claim of slot `s` of the table at `p`. -/
noncomputable def xmssAt (rd : Reader) (p : E) (s : ℕ) : LeanXmssClaim :=
  let c := slotCells rd p s
  Sig.xmssClaimOf (c.getD 0 0) (c.getD 1 0) (c.getD 2 0) (c.getD 3 0)

/-- The leanSPHINCS claim of slot `s` of the table at `p`. -/
noncomputable def sphincsAt (rd : Reader) (p : E) (s : ℕ) : LeanSphincsClaim :=
  let c := slotCells rd p s
  Sig.sphincsClaimOf (c.getD 0 0) (c.getD 1 0) (c.getD 2 0) (c.getD 3 0)


/-- The mark in coverage slot `s`, as a log. -/
noncomputable def markOf (rd : Reader) (σ : Val) (s : ℕ) : ℕ := gLog (cellAt rd (σ (.n (val% «main» "cover"))) s)

/-- The running count `written[c]`, as a log. -/
noncomputable def countOf (rd : Reader) (σ : Val) (c : ℕ) : ℕ := gLog (cellAt rd (σ (.n (val% «main» "written"))) c)

/-- The number of children. -/
noncomputable def nKids (σ : Val) : ℕ := gLog (σ (.n (val% «main» "meta[6]")))

/-- The slot of the region `[lo, lo + len)` holding the mark `e` (relative to `lo`). -/
noncomputable def slotOf (rd : Reader) (σ : Val) (lo len e : ℕ) : ℕ :=
  ((List.range len).find? fun s => decide (markOf rd σ (lo + s) = e)).getD 0

/-- The number of slots of the region `[lo, lo + len)` whose marks lie in `[a, b)`. -/
noncomputable def segCount (rd : Reader) (σ : Val) (lo len a b : ℕ) : ℕ :=
  ((List.range len).filter fun s => decide (a ≤ markOf rd σ (lo + s) ∧ markOf rd σ (lo + s) < b)).length

/-- The region sizes, as logs: leanXMSS slots, leanSPHINCS slots. -/
noncomputable def lxSlots (σ : Val) : ℕ := gLog (σ (.n (val% «main» "lx_slots_g")))
noncomputable def lsSlots (σ : Val) : ℕ := gLog (σ (.n (val% «main» "lean_sphincs_slots_g")))

/-- The DA digest of slot `k` of `da_digests`: its two cells at `g^(2k)` (child `c`'s at `k = c`,
the node's own at `k = n_children`). -/
noncomputable def daDigestAt (rd : Reader) (σ : Val) (k : ℕ) : Digest :=
  digestOfCells (cellAt rd (σ (.n (val% «main» "da_digests"))) (2 * k)) (cellAt rd (σ (.n (val% «main» "da_digests"))) (2 * k + 1))

/-- **A child's list's slots** in the region `[lo, lo + len)` of the coverage table, its marks in
`[a, b)`: when as many of the region's slots hold the list's first mark `a` as hold a mark of
`[a, b)` (a gap-walked list, `child_claim_list_mono`, marks every claim with `a`; or a list of at
most one claim), the slots in slot order (the gap walk's slots strictly increase); else the slot
of each mark `a + j` in turn (`child_claim_list_any` marks claim `j` with `a + j`). -/
noncomputable def kidSlots (rd : Reader) (σ : Val) (lo len a b : ℕ) : List ℕ :=
  if segCount rd σ lo len a (a + 1) = segCount rd σ lo len a b then
    (List.range len).filter fun s => decide (a ≤ markOf rd σ (lo + s) ∧ markOf rd σ (lo + s) < b)
  else (List.range (segCount rd σ lo len a b)).map fun j => slotOf rd σ lo len (a + j)

/-- **Child `c`'s statement**, read off the coverage table: of the marks in its segment
`[written[c], written[c + 1])`, the leanXMSS region's list, then the leanSPHINCS region's from
the mark after the leanXMSS ones (`kidSlots`), each the claim of its slot; its DA digest at
`da_digests · g^(2c)`; its deferred claims (bytecode, matrix) at `child_carried · g^(DEFER_STMT_CELLS·c)`, its vault chains at `child_vaults · g^(VS_ALL·c)`. -/
noncomputable def kidStmt (rd : Reader) (σ : Val) (c : ℕ) : NodeStatement :=
  let a := countOf rd σ c
  let b := countOf rd σ (c + 1)
  let nx := segCount rd σ 0 (lxSlots σ) a b
  ⟨⟨(kidSlots rd σ 0 (lxSlots σ) a b).map (xmssAt rd (σ (.n (val% «main» "lx_table")))),
    (kidSlots rd σ (lxSlots σ) (lsSlots σ) (a + nx) b).map (sphincsAt rd (σ (.n (val% «main» "lean_sphincs_table")))),
    daDigestAt rd σ c⟩,
   deferOfCells (readCells rd (σ (.n (val% «main» "child_carried")) * gen ^ (deferStmtCells * c)) deferStmtCells),
   matOfCells (readCells rd (σ (.n (val% «main» "child_carried")) * gen ^ (deferStmtCells * c)) deferStmtCells),
   decVaults rd (σ (.n (val% «main» "child_vaults")) * gen ^ (Vault.vaultSlots * vsCells * c))⟩

/-- The words of child `c`'s `verify_sub` call. -/
noncomputable def subArgs (rd : Reader) (σ : Val) (c : ℕ) : List E :=
  [cellAt rd (σ (.n (val% «main» "child_pi"))) (2 * c), cellAt rd (σ (.n (val% «main» "child_pi"))) (2 * c + 1), σ (.n (val% «main» "fs_seed[0]")), σ (.n (val% «main» "fs_seed[1]")),
    σ (.n (val% «main» "g_squares")), σ (.n (val% «main» "child_fresh")) * gen ^ (deferSize * c)]

/-- **Child `c`**: its statement (`kidStmt`), its fresh claim at `child_fresh · g^(DEFER_SIZE·c)`, its
Flock lincheck's matrix part at `FRESH_FLOCK + FF_MATRIX` there, its
proof `wV` at its `verify_sub` call's words. -/
noncomputable def decKid (rd : Reader) (σ : Val) (wV : List E → Proof) (c : ℕ) : Child :=
  ⟨kidStmt rd σ c, fixedOfCells (readCells rd (σ (.n (val% «main» "child_fresh")) * gen ^ (deferSize * c)) deferSize),
    cellAt rd (σ (.n (val% «main» "child_fresh")) * gen ^ (deferSize * c))
      (guest_const% FRESH_FLOCK + guest_const% FF_MATRIX),
    wV (subArgs rd σ c)⟩

/-- **The seed**: the cells `fs_seed`. -/
def decSeed (σ : Val) : Digest := digestOfCells (σ (.n (val% «main» "fs_seed[0]"))) (σ (.n (val% «main» "fs_seed[1]")))

/-- **The statement**: the declared claims at the leanXMSS and leanSPHINCS tables, the DA digest
at the slot `da_pick` of `da_digests`, the deferred claims (bytecode, matrix) at `defer_stmt`, the vault
chains at `own_vault`. -/
noncomputable def decStmt (σ : Val) (rd : Reader) : NodeStatement :=
  ⟨⟨(List.range (gLog (σ (.n (val% «main» "meta[0]"))))).map (xmssAt rd (σ (.n (val% «main» "lx_table")))),
    (List.range (gLog (σ (.n (val% «main» "meta[3]"))))).map (sphincsAt rd (σ (.n (val% «main» "lean_sphincs_table")))),
    daDigestAt rd σ (gLog (σ (.n (val% «main» "da_pick"))))⟩,
   deferOfCells (readCells rd (σ (.n (val% «main» "defer_stmt"))) deferStmtCells),
   matOfCells (readCells rd (σ (.n (val% «main» "defer_stmt"))) deferStmtCells),
   decVaults rd (σ (.n (val% «main» "own_vault")))⟩

/-- **The decoded statement's vault chains are the Rust's** (`NodeStatement.VaultsWellFormed`). -/
theorem decStmt_vaultsWellFormed (σ : Val) (rd : Reader) : (decStmt σ rd).VaultsWellFormed :=
  decVaults_wellFormed rd _

/-- The number of raw leanXMSS signatures, raw leanSPHINCS signatures, direct DA checks. -/
noncomputable def nRawX (σ : Val) : ℕ := gLog (σ (.n (val% «main» "meta[2]")))
noncomputable def nRawS (σ : Val) : ℕ := gLog (σ (.n (val% «main» "meta[5]")))
noncomputable def nDirect (σ : Val) : ℕ := gLog (σ (.n (val% «main» "meta[7]")))

/-- The DA claim `da_verify` returns: its root and its challenge. -/
noncomputable def dvClaim (σ : Val) : DaClaim :=
  ⟨digestOfCells (σ (.n (val% «main» "root_0"))) (σ (.n (val% «main» "root_1"))), σ (.n (val% «main» "z"))⟩

/-- `main_loop2`'s arguments after its counter: `n_raw_x`, `lx_slots`, `cover`, `lx_table`, then
the `51` carried tags `lx_tags` (`.n 318 ..< .n 369`; lean_ethereum.py). -/
def l2Args (σ : Val) : List E :=
  [σ (.n (val% «main» "meta[2]")), σ (.n (val% «main» "lx_slots_g")), σ (.n (val% «main» "cover")), σ (.n (val% «main» "lx_table"))] ++ (List.range 51).map fun j => σ (.n ((val% «main» "lx_tags[0]") + j))

/-- The raw leanXMSS signature of mark `j`: the claim of the slot holding the mark, with the
signature `wX` of `main_loop2`'s iteration `j` (its arguments `g^j :: l2Args σ`). -/
noncomputable def rawXmss (rd : Reader) (σ : Val) (wX : List E → LeanXmss.Signature) (j : ℕ) :
    LeanXmssClaim × LeanXmss.Signature :=
  let s := slotOf rd σ 0 (lxSlots σ) j
  (xmssAt rd (σ (.n (val% «main» "lx_table"))) s, wX (gen ^ j :: l2Args σ))

/-- The raw leanSPHINCS signature of mark `n_raw_x + j`, in the leanSPHINCS region (`rawXmss`). -/
noncomputable def rawSphincs (rd : Reader) (σ : Val) (wS : E → Sphincs.Signature) (j : ℕ) :
    LeanSphincsClaim × Sphincs.Signature :=
  let s := slotOf rd σ (lxSlots σ) (lsSlots σ) (nRawX σ + j)
  (sphincsAt rd (σ (.n (val% «main» "lean_sphincs_table"))) s, wS (σ (.n (val% «main» "lean_sphincs_table")) * gen ^ (4 * s)))

/-- Research build: the vault steps `main` proves (`vaultPushes`, `Statement/LeanVmGuestProver.lean`):
for each of the `Vault.vaultSlots` slots whose `vs_on` cell (`.n vs_on[k]`, the hint `vs_on`) is
`1`, in slot order, the step witness `wVs` of its `vs_step` call (`vs_step__L0`, its argument
`vs_out = vs_outs · g^(16·k)`; lean_ethereum.py). -/
noncomputable def decVaultSteps (σ : Val) (wVs : List E → Vault.StepWitness) : List Vault.StepWitness :=
  (List.range Vault.vaultSlots).filterMap fun k ↦
    if σ (.n ((val% «main» "vs_on[0]") + k)) = 1 then
      some (wVs [σ (.n (val% «main» "vs_outs")) * gen ^ (vsCells * k)])
    else none

/-- **The witness**: the children, the raw signatures by their marks (`rawXmss`, `rawSphincs`),
the matrix `da_verify` checks with the claim it returns, the batching's hints, the vault steps
(`decVaultSteps`). -/
noncomputable def decWit (σ : Val) (rd : Reader) (wX : List E → LeanXmss.Signature)
    (wS : E → Sphincs.Signature) (wD : List E → List E → LeanVM.Da.MatrixWitness)
    (wV : List E → Proof) (wA : List E → BatchingHints) (wVs : List E → Vault.StepWitness) :
    NodeWitness :=
  ⟨(List.range (nKids σ)).map (decKid rd σ wV),
    (List.range (nRawX σ)).map (rawXmss rd σ wX),
    (List.range (nRawS σ)).map (rawSphincs rd σ wS),
    if nDirect σ = 1 then
      some (dvClaim σ, wD [σ (.n (val% «main» "byte_bits"))] [σ (.n (val% «main» "root_0")), σ (.n (val% «main» "root_1")), σ (.n (val% «main» "z"))])
    else none,
    wA [σ (.n (val% «main» "meta[6]")), σ (.n (val% «main» "child_pi")), σ (.n (val% «main» "child_fresh")), σ (.n (val% «main» "child_carried")), σ (.n (val% «main» "defer_stmt")), σ (.n (val% «main» "s67.e.s0#1"))],
    decVaultSteps σ wVs⟩

/-! ## The statement -/

/-- **`main`, soundly, its witness decoded** (TRIAGE #96): on a memory image whose
public input cells (`[1]`, `[g]`) hold the digest `D`, given the callees' contracts with the
witness functions, every run of `main`'s body (under `coreProgram.Rel`) gives the seed
`decSeed σ` and the statement `decStmt σ rd` of digest `D`, which the witness
`decWit σ rd wX wS wD wV wA wVs` holds (`NodeRelation`) for the guest's bytecode of `2^23` words,
whatever the vault steps' witness function `wVs` (`NodeRelation` reads no vault step). -/
def main_sound_Spec (bytecode : List K) : Prop :=
  bytecode.length = 2 ^ bytecodeVars →
  ∀ (rd : Reader), MemOk rd →
  ∀ (wX : List E → LeanXmss.Signature) (wS : E → Sphincs.Signature)
    (wD : List E → List E → LeanVM.Da.MatrixWitness) (wV : List E → Proof) (wA : List E → BatchingHints),
    CalleesW bytecode rd wX wS wD wV wA → ∀ (wVs : List E → Vault.StepWitness),
  ∀ (D : Digest) (σ : Val), LoadHolds rd 1 0 (digestHalves D).1 →
    LoadHolds rd 1 1 (digestHalves D).2 →
    Stmt.HoldsList (coreProgram.Rel rd) rd σ (fn% «main»).body False (fun rs => rs = []) →
      statementDigest (decSeed σ) (decStmt σ rd) = D ∧
        NodeRelation bytecode (decSeed σ) (decStmt σ rd) (decWit σ rd wX wS wD wV wA wVs)

/-! ## The functions, found -/

theorem find_main : coreProgram.find? "main" = some fn% «main» :=
  coreProgram_find?_at (j := idx% «main») rfl

theorem find_aggregate_claims : coreProgram.find? "aggregate_claims" = some fn% «aggregate_claims»
    :=
  coreProgram_find?_at (j := idx% «aggregate_claims») rfl

end
end LeanVM.Guest.B1.Main
