/-
  LeanVM.Guest.Binding

  The statement's digest binds the seed and the statement, unless one of three named pairs of
  byte strings is a Keccak-256 collision.
-/

module

public import Statement.LeanVmGuest
public import LeanXmss.Scheme
public import Statement.LeanSphincs
public import Statement.Fast.Schemes
public import LeanDa.Scheme
public import Statement.Fast.Keccak
public import Statement.Fast.QuadExt
public import Statement.Fast.FieldWords
public import LeanVM.Facts.Verifier
public import LeanVM.Protocol.KeccakHash
public import LeanVM.Facts.ClaimBytes
public import LeanVM.Guest.Value.Tower
public import LeanVM.Wire.ReadWrite

/-!
# The statement's digest binds

`statementDigest seed s` hashes the seed, the two claim lists' digests, the DA digest, the vault
chains' cells and the deferred claims' cells, each as its two lanes (`statement_digest`,
`crates/aggregation/src/statement.rs`). Every encoding on the way is injective at a fixed width
(`digestBytes`, 32 bytes; `claimBytesOf`, 64; `E.toBytes`, 16), and the vault chains' cells
(`Vault.vaultCells`) are injective on chains of the Rust's type, at most `Vault.vaultSlots` of them
(`NodeStatement.VaultsWellFormed`; `vaultCells_inj`): each 32-byte field is its two cells, the
generation, below `2^64`, is the one cell of its sixteen hexadecimal digits (`genCell_eq`), and a
chain's marker `1` tells a chain's slot from an empty one. So two such statements with the same
digest are equal, or one of the three Keccak-256 hashes on the way was given two different inputs
with the same output: the pairs `collisionCandidates` lists (`statementDigest_binds`, and
`digest_binds : StatementDigestBinds`). Without the well-formedness the digest still fixes what it
records (`DigestAgrees`, `statementDigest_agrees_of_length`).

The deferred claim's cells carry no lengths: `[x] ++ [y]` and `[x, y] ++ []` are the same cells.
The binding needs the two deferred claims' points to have the same length, which
`DeferredBytecodeClaim.HasBytecodeShape` gives at one bytecode (`statementDigest_binds_of_length` takes the length
itself).

A consumer compares the public input's digest with that of its own statement under the deployed
seed, while the guest's execution decodes a seed and a statement of that digest
(`decoded_binds`; the decoded statement's shape is `NodeRelation.hasBytecodeShape`'s, its vault
chains' well-formedness `ExplainsPublicInput`'s).
-/

namespace LeanVM.Guest.Binding

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.KeccakHash LeanVM.Node

@[expose] public section

/-! ## The bytes each digest hashes (`Statement/LeanVmGuest.lean`) -/


/-! ## Fixed-width encodings are injective -/

/-- A concatenation of encodings of one positive width is injective. -/
theorem flatMap_inj {α β : Type} {f : α → List β} {n : ℕ} (hn : 0 < n)
    (hlen : ∀ a, (f a).length = n) (hf : ∀ a b, f a = f b → a = b) :
    ∀ {l l' : List α}, l.flatMap f = l'.flatMap f → l = l'
  | [], [], _ => rfl
  | [], b :: l', h => by
    have := congrArg List.length h
    rw [List.flatMap_nil, List.flatMap_cons, List.length_append, hlen] at this
    simp at this
    omega
  | a :: l, [], h => by
    have := congrArg List.length h
    rw [List.flatMap_nil, List.flatMap_cons, List.length_append, hlen] at this
    simp at this
    omega
  | a :: l, b :: l', h => by
    rw [List.flatMap_cons, List.flatMap_cons] at h
    obtain ⟨h1, h2⟩ := List.append_inj h (by rw [hlen, hlen])
    rw [hf a b h1, flatMap_inj hn hlen hf h2]

theorem kBytes_inj {a b : K} (h : K.toBytes a = K.toBytes b) : a = b :=
  K.lane_injective (wordBytes_injective h)

theorem length_eBytes (x : E) : (E.toBytes x).length = 16 := rfl

theorem eBytes_inj {x y : E} (h : E.toBytes x = E.toBytes y) : x = y := by
  obtain ⟨h1, h2⟩ := List.append_inj h rfl
  apply CompPoly.Extension.Ext.ext
  rintro ⟨i, hi⟩
  match i, hi with
  | 0, _ => exact kBytes_inj h1
  | 1, _ => exact kBytes_inj h2
  | n + 2, hi => exact absurd hi (show ¬ (n + 2 < 2) by omega)

theorem length_bytesLE (n : ℕ) (v : BitVec (8 * n)) : (HashSig.littleEndianBytes n v).length = n :=
  List.length_ofFn

theorem bytesLE_inj {n : ℕ} {v v' : BitVec (8 * n)}
    (h : HashSig.littleEndianBytes n v = HashSig.littleEndianBytes n v') : v = v' := by
  have hf := List.ofFn_injective h
  apply BitVec.eq_of_getLsbD_eq
  intro j hj
  have e := congrArg (fun f ↦ (f ⟨j / 8, by omega⟩ : UInt8).toBitVec.getLsbD (j % 8)) hf
  have hj' : 8 * (j / 8) + j % 8 = j := by omega
  simpa [BitVec.getLsbD_extractLsb', hj', Nat.mod_lt] using e

theorem claimBytes_inj {r p r' p' : BitVec 128} {m m' : BitVec 256}
    (h : claimBytesOf r p m = claimBytesOf r' p' m') : r = r' ∧ p = p' ∧ m = m' := by
  obtain ⟨h12, h3⟩ := List.append_inj h (by simp [length_bytesLE])
  obtain ⟨h1, h2⟩ := List.append_inj h12 (by simp [length_bytesLE])
  exact ⟨bytesLE_inj (n := 16) h1, bytesLE_inj (n := 16) h2, bytesLE_inj (n := 32) h3⟩

theorem length_claimBytes (r p : BitVec 128) (m : BitVec 256) :
    (claimBytesOf r p m).length = 64 := by
  simp [claimBytesOf, length_bytesLE]

theorem xmssPreimage_inj {l l' : List LeanXmssClaim}
    (h : claimListPreimage xmssPublicKeyBytes l = claimListPreimage xmssPublicKeyBytes l') :
    l = l' := by
  rw [claimListPreimage_xmss, claimListPreimage_xmss] at h
  exact flatMap_inj (n := 64) (by decide) (fun _ ↦ length_claimBytes _ _ _)
    (fun ⟨⟨_, _⟩, _⟩ ⟨⟨_, _⟩, _⟩ h ↦ by
      obtain ⟨rfl, rfl, rfl⟩ := claimBytes_inj h
      rfl) h

theorem sphincsPreimage_inj {l l' : List LeanSphincsClaim}
    (h : claimListPreimage Sphincs.PublicKey.toBytes l =
      claimListPreimage Sphincs.PublicKey.toBytes l') : l = l' := by
  rw [claimListPreimage_sphincs, claimListPreimage_sphincs] at h
  exact flatMap_inj (n := 64) (by decide) (fun _ ↦ length_claimBytes _ _ _)
    (fun ⟨⟨_, _⟩, _⟩ ⟨⟨_, _⟩, _⟩ h ↦ by
      obtain ⟨rfl, rfl, rfl⟩ := claimBytes_inj h
      rfl) h

/-- Two deferred claims with the same cells and points of the same length are equal. -/
theorem cells_inj {c c' : DeferredBytecodeClaim}
    (hb : c.bytecodePoint.length = c'.bytecodePoint.length) (h : c.cells = c'.cells) : c = c' := by
  obtain ⟨b, v⟩ := c
  obtain ⟨b', v'⟩ := c'
  simp only [DeferredBytecodeClaim.cells] at h hb
  obtain ⟨h1, h2⟩ := List.append_inj h hb
  simp only [List.cons.injEq, and_true] at h2
  subst h1 h2
  rfl

/-- Two deferred matrix claims with the same cells are equal: the last two cells are the values,
the rest the point. -/
theorem matrixCells_inj {c c' : DeferredMatrixClaim} (h : c.cells = c'.cells) : c = c' := by
  obtain ⟨p, a, b⟩ := c
  obtain ⟨p', a', b'⟩ := c'
  simp only [DeferredMatrixClaim.cells] at h
  have hl : p.length = p'.length := by
    have := congrArg List.length h
    simp only [List.length_append, List.length_cons, List.length_nil] at this
    omega
  obtain ⟨h1, h2⟩ := List.append_inj h hl
  simp only [List.cons.injEq, and_true] at h2
  obtain ⟨rfl, rfl⟩ := h2
  subst h1
  rfl

theorem length_vaultCells (chains : List Vault.VaultChain) :
    (Vault.vaultCells chains).length = 16 * Vault.vaultSlots := by
  have hc : ∀ v : Vault.VaultChain, (Vault.chainCells v).length = 16 := fun v ↦ by
    simp [Vault.chainCells, Vault.cells32]
  have hle : ((chains.take Vault.vaultSlots).flatMap Vault.chainCells).length ≤
      16 * Vault.vaultSlots := by
    rw [List.length_flatMap]
    have : ∀ l : List Vault.VaultChain, (l.map fun v ↦ (Vault.chainCells v).length).sum =
        16 * l.length := fun l ↦ by
      induction l with
      | nil => rfl
      | cons v l ih => rw [List.map_cons, List.sum_cons, ih, hc, List.length_cons]; ring
    rw [this, List.length_take]
    exact Nat.mul_le_mul_left _ (min_le_left _ _)
  simp only [Vault.vaultCells, List.length_append, List.length_replicate]
  omega

/-! ## The vault chains' cells are injective on the Rust's chains -/

theorem ofLane_inj {a b : UInt64} (h : K.ofLane a = K.ofLane b) : a = b :=
  congrArg K.lane h

/-- A cell of 16 bytes (`Vault.cell16`) fixes its bytes. -/
theorem cell16_take {x y : List UInt8} (hx : 16 ≤ x.length) (hy : 16 ≤ y.length)
    (h : Vault.cell16 x = Vault.cell16 y) : x.take 16 = y.take 16 := by
  obtain ⟨h0, h1⟩ := Value.ofLimbs_inj.mp h
  have l0 := ofLane_inj h0
  have l1 := ofLane_inj h1
  rw [Wire.littleEndianLane_eq_drop x 1, Wire.littleEndianLane_eq_drop y 1] at l1
  have t0 : x.take 8 = y.take 8 := by
    rw [← Wire.wordBytes_littleEndianLane (by omega), ← Wire.wordBytes_littleEndianLane (by omega), l0]
  have t1 : (x.drop 8).take 8 = (y.drop 8).take 8 := by
    rw [← Wire.wordBytes_littleEndianLane (by simp; omega), ← Wire.wordBytes_littleEndianLane (by simp; omega)]
    exact congrArg wordBytes l1
  rw [show (16 : ℕ) = 8 + 8 from rfl, List.take_add, List.take_add, t0, t1]

/-- A 32-byte value's two cells (`Vault.cells32`) fix it. -/
theorem cells32_inj {x y : List UInt8} (hx : x.length = 32) (hy : y.length = 32)
    (h0 : Vault.cell16 x = Vault.cell16 y) (h1 : Vault.cell16 (x.drop 16) = Vault.cell16 (y.drop 16)) :
    x = y := by
  have a := cell16_take (by omega) (by omega) h0
  have b := cell16_take (by simp; omega) (by simp; omega) h1
  rw [List.take_of_length_le (by simp; omega), List.take_of_length_le (by simp; omega)] at b
  rw [← List.take_append_drop 16 x, ← List.take_append_drop 16 y, a, b]

theorem intCell_eq (n : ℕ) : Vault.intCell n = Verifier.eOfNat n := by
  rw [Value.eOfNat_eq_ofLimbs]
  rfl

/-- The generation's cell, its first `n` digits: the number below `16^n` they spell. -/
theorem genCell_take (v : ℕ) {n : ℕ} (hn : n ≤ 16) :
    ((List.range n).map fun k ↦ Vault.intCell (v / 16 ^ k % 16) * Verifier.gpow (4 * k)).sum =
      Verifier.eOfNat (v % 16 ^ n) := by
  induction n with
  | zero => simp [Nat.mod_one, Value.eOfNat_zero]
  | succ n ih =>
    rw [List.range_succ, List.map_append, List.sum_append, ih (by omega), List.map_singleton,
      List.sum_singleton, intCell_eq, Verifier.gpow, Value.gen_pow_eq_eOfNat (by omega), mul_comm,
      Value.eOfNat_two_pow_mul (by
        have := Nat.mod_lt (v / 16 ^ n) (show 0 < 16 by decide)
        calc 2 ^ (4 * n) * (v / 16 ^ n % 16) < 2 ^ (4 * n) * 16 :=
              Nat.mul_lt_mul_of_pos_left this (Nat.two_pow_pos _)
          _ = 2 ^ (4 * n + 4) := by rw [pow_add]; rfl
          _ ≤ 2 ^ 64 := Nat.pow_le_pow_right (by decide) (by omega)),
      add_comm, Value.eOfNat_add_of_lt (s := 4 * n) (by
        rw [pow_mul]; exact Nat.mod_lt _ (by positivity))]
    congr 1
    rw [pow_mul, show (2 : ℕ) ^ 4 = 16 from rfl, pow_succ, Nat.mod_mul, Nat.add_comm]

/-- **The generation's cell is the generation below `2^64`** (`digits_cell`,
`crates/aggregation/src/statement.rs`). -/
theorem genCell_eq (v : ℕ) :
    ((List.range 16).map fun k ↦ Vault.intCell (v / 16 ^ k % 16) * Verifier.gpow (4 * k)).sum =
      Verifier.eOfNat (v % 2 ^ 64) := by
  rw [genCell_take v le_rfl, show (16 : ℕ) ^ 16 = 2 ^ 64 by norm_num]

theorem length_chainCells (v : Vault.VaultChain) : (Vault.chainCells v).length = 16 := by
  simp [Vault.chainCells, Vault.cells32]

/-- **A chain's cells fix a chain of the Rust's type.** -/
theorem chainCells_inj {v v' : Vault.VaultChain} (hv : v.WellFormed) (hv' : v'.WellFormed)
    (h : Vault.chainCells v = Vault.chainCells v') : v = v' := by
  obtain ⟨a1, a2, a3, a4, a5, a6, a7, a8⟩ := hv
  obtain ⟨b1, b2, b3, b4, b5, b6, b7, b8⟩ := hv'
  obtain ⟨i, f, l, gen, e, at', o, p⟩ := v
  obtain ⟨i', f', l', gen', e', at'', o', p'⟩ := v'
  simp only [Vault.chainCells, Vault.cells32, List.cons_append, List.nil_append,
    List.cons.injEq] at h
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, hg, -, h13, h14, h15, h16, -⟩ := h
  rw [genCell_eq, genCell_eq, Nat.mod_eq_of_lt a4, Nat.mod_eq_of_lt b4] at hg
  dsimp only at *
  rw [cells32_inj a1 b1 h1 h2, cells32_inj a2 b2 h3 h4, cells32_inj a3 b3 h5 h6,
    Value.eOfNat_inj a4 b4 hg, cells32_inj a5 b5 h7 h8, cells32_inj a6 b6 h9 h10,
    cells32_inj a7 b7 h13 h14, cells32_inj a8 b8 h15 h16]

theorem chainCells_marker (v : Vault.VaultChain) (r : List E) :
    (Vault.chainCells v ++ r).getD 11 0 = 1 := by
  simp [Vault.chainCells, Vault.cells32, intCell_eq, Value.eOfNat_one]

theorem length_flatMap_chainCells (l : List Vault.VaultChain) :
    (l.flatMap Vault.chainCells).length = 16 * l.length := by
  induction l with
  | nil => rfl
  | cons v l ih => rw [List.flatMap_cons, List.length_append, length_chainCells, ih, List.length_cons]; ring

/-- The cells of at most `Vault.vaultSlots` chains: theirs, then zeros. -/
theorem vaultCells_eq {l : List Vault.VaultChain} (hn : l.length ≤ Vault.vaultSlots) :
    Vault.vaultCells l = l.flatMap Vault.chainCells ++ List.replicate (16 * (Vault.vaultSlots - l.length)) 0 := by
  unfold Vault.vaultCells
  dsimp only
  rw [List.take_of_length_le hn, length_flatMap_chainCells]
  congr 2
  unfold Vault.vaultSlots at hn ⊢
  omega

/-- **The vault chains' cells fix the chains**, at most `Vault.vaultSlots` of the Rust's type on
each side: a chain's slot carries the marker `1` where an empty slot is zero. -/
theorem vaultCells_inj {l l' : List Vault.VaultChain}
    (hl : l.length ≤ Vault.vaultSlots ∧ ∀ v ∈ l, v.WellFormed)
    (hl' : l'.length ≤ Vault.vaultSlots ∧ ∀ v ∈ l', v.WellFormed)
    (h : Vault.vaultCells l = Vault.vaultCells l') : l = l' := by
  obtain ⟨hn, hw⟩ := hl
  obtain ⟨hn', hw'⟩ := hl'
  rw [vaultCells_eq hn, vaultCells_eq hn'] at h
  have m : ∀ (v : Vault.VaultChain) (r : List E), (Vault.chainCells v ++ r).getD 11 0 = 1 :=
    chainCells_marker
  have z : ∀ n, 12 ≤ n → (List.replicate n (0 : E)).getD 11 0 = 0 := fun n hn ↦ by
    simp [List.getD_eq_getElem?_getD, show 11 < n by omega]
  have one_ne : (0 : E) ≠ 1 := zero_ne_one
  have lc : ∀ v : Vault.VaultChain, (Vault.chainCells v).length = 16 := length_chainCells
  unfold Vault.vaultSlots at hn hn'
  match l, l', hn, hn' with
  | [], [], _, _ => rfl
  | [], [b], _, _ =>
    have := congrArg (·.getD 11 0) h
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.nil_append, m] at this
    rw [z _ (by simp [Vault.vaultSlots])] at this
    exact (one_ne this).elim
  | [a], [], _, _ =>
    have := congrArg (·.getD 11 0) h
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.nil_append, m] at this
    rw [z _ (by simp [Vault.vaultSlots])] at this
    exact (one_ne this.symm).elim
  | [], [b, c], _, _ =>
    have := congrArg (·.getD 11 0) h
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.nil_append] at this
    rw [List.append_assoc, m] at this
    rw [z _ (by simp [Vault.vaultSlots])] at this
    exact (one_ne this).elim
  | [a, b], [], _, _ =>
    have := congrArg (·.getD 11 0) h
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.nil_append] at this
    rw [List.append_assoc, m] at this
    rw [z _ (by simp [Vault.vaultSlots])] at this
    exact (one_ne this.symm).elim
  | [a], [a'], _, _ =>
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil] at h
    obtain ⟨h1, -⟩ := List.append_inj h (by rw [lc, lc])
    rw [chainCells_inj (hw a (by simp)) (hw' a' (by simp)) h1]
  | [a, b], [a', b'], _, _ =>
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.append_assoc] at h
    obtain ⟨h1, h2⟩ := List.append_inj h (by rw [lc, lc])
    obtain ⟨h2, -⟩ := List.append_inj h2 (by rw [lc, lc])
    rw [chainCells_inj (hw a (by simp)) (hw' a' (by simp)) h1,
      chainCells_inj (hw b (by simp)) (hw' b' (by simp)) h2]
  | [a], [a', b'], _, _ =>
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.append_assoc] at h
    obtain ⟨-, h2⟩ := List.append_inj h (by rw [lc, lc])
    have := congrArg (·.getD 11 0) h2
    simp only [m] at this
    rw [z _ (by simp [Vault.vaultSlots])] at this
    exact (one_ne this).elim
  | [a, b], [a'], _, _ =>
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.append_assoc] at h
    obtain ⟨-, h2⟩ := List.append_inj h (by rw [lc, lc])
    have := congrArg (·.getD 11 0) h2
    simp only [m] at this
    rw [z _ (by simp [Vault.vaultSlots])] at this
    exact (one_ne this.symm).elim

/-- The outer preimage determines the seed, the two claim lists' digests, the DA digest, the vault
chains' cells and, at a fixed point length, the deferred claim and the deferred matrix claim. -/
theorem statementPreimage_inj {seed seed' : Digest} {s s' : NodeStatement}
    (hb : s.deferredClaim.bytecodePoint.length = s'.deferredClaim.bytecodePoint.length)
    (h : statementPreimage seed s = statementPreimage seed' s') :
    seed = seed' ∧
      claimListDigest xmssPublicKeyBytes s.claims.xmss =
        claimListDigest xmssPublicKeyBytes s'.claims.xmss ∧
      claimListDigest Sphincs.PublicKey.toBytes s.claims.sphincs =
        claimListDigest Sphincs.PublicKey.toBytes s'.claims.sphincs ∧
      s.claims.daDigest = s'.claims.daDigest ∧
      Vault.vaultCells s.vaults = Vault.vaultCells s'.vaults ∧
      s.deferredClaim = s'.deferredClaim ∧ s.matrixClaim = s'.matrixClaim := by
  unfold statementPreimage at h
  obtain ⟨h12345, h6⟩ := List.append_inj h (by
    simp [digestBytes_length, List.length_flatMap, length_eBytes, length_vaultCells])
  obtain ⟨h1234, h5⟩ := List.append_inj h12345 (by simp [digestBytes_length])
  obtain ⟨h123, h4⟩ := List.append_inj h1234 (by simp [digestBytes_length])
  obtain ⟨h12, h3⟩ := List.append_inj h123 (by simp [digestBytes_length])
  obtain ⟨h1, h2⟩ := List.append_inj h12 (by simp [digestBytes_length])
  have hvault := flatMap_inj (n := 16) (by decide) length_eBytes (fun _ _ ↦ eBytes_inj) h5
  have hcells := flatMap_inj (n := 16) (by decide) length_eBytes (fun _ _ ↦ eBytes_inj) h6
  obtain ⟨hd, hm⟩ := List.append_inj hcells (by simp [DeferredBytecodeClaim.cells, hb])
  exact ⟨digestBytes_injective h1, digestBytes_injective h2, digestBytes_injective h3,
    digestBytes_injective h4, hvault, cells_inj hb hd, matrixCells_inj hm⟩

/-! ## The binding -/

/-- **What a statement's digest records of it**: its claims, its two deferred claims, and its vault
chains' cells (`Vault.vaultCells`). -/
def DigestAgrees (statement statement' : NodeStatement) : Prop :=
  statement.claims = statement'.claims ∧ statement.deferredClaim = statement'.deferredClaim ∧
    statement.matrixClaim = statement'.matrixClaim ∧
    Vault.vaultCells statement.vaults = Vault.vaultCells statement'.vaults

/-- **The statement's digest fixes what it records**, at point lengths equal on both sides: the
seeds are equal and the statements agree on what the digest records (`DigestAgrees`), or a
candidate pair is a Keccak-256 collision. -/
theorem statementDigest_agrees_of_length {seed seed' : Digest} {s s' : NodeStatement}
    (hb : s.deferredClaim.bytecodePoint.length = s'.deferredClaim.bytecodePoint.length)
    (h : statementDigest seed s = statementDigest seed' s') :
    (seed = seed' ∧ DigestAgrees s s') ∨ HasCollision (collisionCandidates seed s seed' s') := by
  by_cases h0 : statementPreimage seed s = statementPreimage seed' s'
  swap
  · exact Or.inr ⟨(statementPreimage seed s, statementPreimage seed' s'),
      by simp [collisionCandidates], h0, h⟩
  obtain ⟨hseed, hx, hp, hda, hvault, hdef, hmat⟩ := statementPreimage_inj hb h0
  by_cases h2 : claimListPreimage xmssPublicKeyBytes s.claims.xmss =
      claimListPreimage xmssPublicKeyBytes s'.claims.xmss
  swap
  · exact Or.inr ⟨(claimListPreimage xmssPublicKeyBytes s.claims.xmss,
      claimListPreimage xmssPublicKeyBytes s'.claims.xmss), by simp [collisionCandidates], h2, hx⟩
  by_cases h3 : claimListPreimage Sphincs.PublicKey.toBytes s.claims.sphincs =
      claimListPreimage Sphincs.PublicKey.toBytes s'.claims.sphincs
  swap
  · exact Or.inr ⟨(claimListPreimage Sphincs.PublicKey.toBytes s.claims.sphincs,
      claimListPreimage Sphincs.PublicKey.toBytes s'.claims.sphincs),
      by simp [collisionCandidates], h3, hp⟩
  left
  refine ⟨hseed, ?_, hdef, hmat, hvault⟩
  have e1 := xmssPreimage_inj h2
  have e2 := sphincsPreimage_inj h3
  obtain ⟨⟨x, p, d⟩, _, _, _⟩ := s
  obtain ⟨⟨x', p', d'⟩, _, _, _⟩ := s'
  dsimp only at e1 e2 hda
  subst e1 e2 hda
  rfl

/-- Two statements whose vault chains are the Rust's and that agree on what the digest records
are equal. -/
theorem eq_of_agrees {s s' : NodeStatement} (hw : s.VaultsWellFormed) (hw' : s'.VaultsWellFormed)
    (h : DigestAgrees s s') : s = s' := by
  obtain ⟨hc, hd, hm, hv⟩ := h
  have := vaultCells_inj hw hw' hv
  obtain ⟨_, _, _, _⟩ := s
  obtain ⟨_, _, _, _⟩ := s'
  dsimp only at hc hd hm this
  subst hc hd hm this
  rfl

/-- **The statement's digest binds**, at point lengths equal on both sides and vault chains of the
Rust's type: the seeds and the statements are equal, or a candidate pair is a Keccak-256
collision. -/
theorem statementDigest_binds_of_length {seed seed' : Digest} {s s' : NodeStatement}
    (hb : s.deferredClaim.bytecodePoint.length = s'.deferredClaim.bytecodePoint.length)
    (hw : s.VaultsWellFormed) (hw' : s'.VaultsWellFormed)
    (h : statementDigest seed s = statementDigest seed' s') :
    (seed = seed' ∧ s = s') ∨ HasCollision (collisionCandidates seed s seed' s') :=
  (statementDigest_agrees_of_length hb h).imp (fun ⟨h1, h2⟩ ↦ ⟨h1, eq_of_agrees hw hw' h2⟩) id

/-- **The statement's digest binds the seed and the statement**, for two statements whose deferred
claims have the shape of one bytecode and whose vault chains are the Rust's: the seeds and the
statements are equal, or one of the candidate pairs is a Keccak-256 collision. The shape fixes the
length of the deferred claim's point, which its cells do not record. -/
theorem statementDigest_binds {b : List K} {seed seed' : Digest} {s s' : NodeStatement}
    (hs : s.deferredClaim.HasBytecodeShape b) (hs' : s'.deferredClaim.HasBytecodeShape b)
    (hw : s.VaultsWellFormed) (hw' : s'.VaultsWellFormed)
    (h : statementDigest seed s = statementDigest seed' s') :
    (seed = seed' ∧ s = s') ∨ HasCollision (collisionCandidates seed s seed' s') :=
  statementDigest_binds_of_length (hs.trans hs'.symm) hw hw' h

/-- **`StatementDigestBinds`** (`Statement/LeanVmGuest.lean`): `statementDigest_binds`. -/
theorem digest_binds : StatementDigestBinds :=
  fun _ _ _ _ _ hs hs' hw hw' h ↦ statementDigest_binds hs hs' hw hw' h

/-! ## What a consumer learns -/

/-- **A consumer learns the decoded statement**: it checks that the public input's digest is its
statement `s₀`'s under the deployed seed `iv`; an execution decodes a seed and a statement `s` of
the same digest. Both statements' vault chains being the Rust's, the decoded seed is `iv` and `s`
is `s₀`, or a candidate pair is a Keccak-256 collision. -/
theorem decoded_binds {b : List K} {iv seed : Digest} {s₀ s : NodeStatement}
    {input : PublicInput} (hs₀ : s₀.deferredClaim.HasBytecodeShape b) (hs : s.deferredClaim.HasBytecodeShape b)
    (hw₀ : s₀.VaultsWellFormed) (hw : s.VaultsWellFormed)
    (hpub : publicInputDigest input = statementDigest iv s₀)
    (hdec : statementDigest seed s = publicInputDigest input) :
    (seed = iv ∧ s = s₀) ∨ HasCollision (collisionCandidates seed s iv s₀) :=
  statementDigest_binds hs hs₀ hw hw₀ (hdec.trans hpub)

/-- **The node relation reads of its statement only what the digest records**: the claims and the
two deferred claims. -/
theorem nodeRelation_of_agrees {b : List K} {seed : Digest} {s s' : NodeStatement}
    {w : NodeWitness} (ha : DigestAgrees s s') (h : NodeRelation b seed s w) :
    NodeRelation b seed s' w := by
  obtain ⟨hc, hd, hm, -⟩ := ha
  obtain ⟨h1, h2, h3, h4⟩ := h
  refine ⟨?_, ?_, h3, ?_⟩
  · unfold SignatureClaimsHeld at h1 ⊢
    rw [← hc]
    exact h1
  · unfold DaDigestHeld at h2 ⊢
    rw [← hc]
    exact h2
  · unfold DeferredClaimBatched at h4 ⊢
    rw [← hd, ← hm]
    exact h4

end
end LeanVM.Guest.Binding
