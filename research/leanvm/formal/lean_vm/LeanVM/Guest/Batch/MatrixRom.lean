/-
  LeanVM.Guest.Batch.MatrixRom

  The matrix batch in the random-oracle model: the batching program with its deferred matrix claim
  checked, with Keccak-256 and Keccak-f[1600] independent random oracles, accepts children with a
  false matrix claim with probability at most the number of queries times
  `max(3M - 4, 16) · 2^-131` plus the oracles' collision terms.
-/

module

public import LeanVM.Guest.Batch.Rom
public import LeanVM.Guest.Batch.MatrixRomSpec

/-!
# The matrix batch in the random-oracle model

As `LeanVM.Guest.Batch.Rom` for the bytecode's claims, for the matrix claims: the batching's
statements are the family of one (`batchSeeds`), the program is `matrixCheckedBatchingProgram`
(the deferred matrix claim checked, `DeferredMatrixClaim.Holds`), the certificate (`matCert`) is
`matRestSpec`'s doom past the reads of the count and of fewer than `M` children of the bytecode's
shapes with a nonzero matrix gap (`MatPre`), and `mat_rom` bounds the probability that the program
accepts while the proof's stream begins with such children one of whose matrix claims is false
(`SomeChildMatrixClaimFalse`) by `(QA + QV) · (matε M + 5 (QA + QV) / 2^256)`, `QV` the program's
query bound (`batchingQueryBound`, the same as the bytecode's).
-/

namespace LeanVM.Guest.Batch

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.KeccakHash
open LeanVM.Protocol.Compile LeanVM.Protocol.Compile.Rom LeanVM.Protocol.Verifier
open LeanVM.Protocol.EndToEnd.Sound LeanVM.Protocol.Rom LeanVM.Node OracleComp OracleSpec
open scoped ENNReal

@[expose] public section

/- The enumerations of `Digest` and `KState` must never be unfolded by unification. -/
attribute [local irreducible] instFintypeDigest instFintypeKState

theorem rootOk_mat (M : ℕ) (bytecode : List K) :
    RootOk (matrixCheckedBatchingProgram M bytecode) [] :=
  ⟨VerifierProgram.Reachable.nil, trivial, rfl, rfl, rfl⟩

/-- The verifier of a proof is the matrix-checked batching program from the batching's seeding. -/
theorem verifierFam_mat (M : ℕ) (bytecode : List K) (z : Unit × Proof) :
    verifierFam batchSeeds (matrixCheckedBatchingProgram M bytecode) z =
      verifierComp batchSeedOf (matrixCheckedBatchingProgram M bytecode) z.2 := rfl

/-- **Past the count's and the children's cells, the matrix-checked batching is
`batchingAfterChildren`.** -/
theorem after_matAny {M : ℕ} (hM : M ≤ 2 ^ 64 - 1) {bytecode : List K} {cs : List ChildClaims}
    (hn : cs.length < M) (hs : ∀ c ∈ cs, ChildHasBytecodeShape bytecode c) (l : List Ev) :
    (matrixCheckedBatchingProgram M bytecode).after ((cellsBeforeChallenge cs).map Ev.read ++ l) =
      (batchingAfterChildren (fun d : DeferredClaim ↦ d.matrix.Holds) bytecode cs).after l := by
  rw [cellsBeforeChallenge, List.map_append, List.append_assoc]
  exact (VerifierProgram.after_bind_append _ (after_readCount hM hn) _).trans
    (VerifierProgram.after_bind_append _ (after_readChildren hs) l)

/-! ## The moves -/

theorem movesOK_batchRestOf (check : DeferredClaim → Prop) (bytecode : List K)
    (cs : List ChildClaims) : BMoves (batchingAfterChildren check bytecode cs) := by
  unfold batchingAfterChildren
  refine Moves.seq (Moves.grindP fun _ ↦ by decide) (fun _ _ ↦ ?_)
    (fun _ _ _ ↦ Moves.startsSample_sampleChallenge _)
  refine Moves.seq' Moves.sampleE fun _ _ ↦ ?_
  refine Moves.seq' (movesOK_roundsProg _ _) fun _ _ ↦ ?_
  refine Moves.seq (Moves.grindP fun _ ↦ by decide) (fun _ _ ↦ ?_)
    (fun _ _ _ ↦ Moves.startsSample_sampleChallenge _)
  refine Moves.seq' Moves.sampleE fun _ _ ↦ ?_
  refine Moves.seq' (movesOK_roundsProg _ _) fun _ _ ↦ ?_
  refine Moves.seq' Moves.readE fun _ _ ↦ ?_
  refine Moves.seq' Moves.readE fun _ _ ↦ ?_
  refine Moves.seq' Moves.readE fun _ _ ↦ ?_
  exact Moves.seq' (movesOK_require _ _) fun _ _ ↦ trivial

/-! ## The certificate -/

/-- **A matrix batch's doomed prefix**: fewer than `M` children of the bytecode's shapes, with a
nonzero matrix gap. -/
structure MatPre (M : ℕ) (bytecode : List K) where
  /-- The children. -/
  cs : List ChildClaims
  /-- Fewer than `M`. -/
  lt : cs.length < M
  /-- They have the bytecode's shapes. -/
  shaped : ∀ c ∈ cs, ChildHasBytecodeShape bytecode c
  /-- Some matrix claim leaves a nonzero gap. -/
  gap : SomeMatGap cs

namespace MatPre

variable {M : ℕ} {bytecode : List K}

/-- The history of a prefix: the count's and the children's cells read. -/
def hist (p : MatPre M bytecode) : List Ev := (cellsBeforeChallenge p.cs).map Ev.read

/-- The certificate of the batching after a prefix's children: `matRestSpec`'s. -/
noncomputable def cert (p : MatPre M bytecode) :
    Cert (batchingAfterChildren (fun d : DeferredClaim ↦ d.matrix.Holds) bytecode p.cs) :=
  (matRestSpec p.lt p.shaped p.gap).toCertOfLead

theorem after_hist (hM : M ≤ 2 ^ 64 - 1) (p : MatPre M bytecode) :
    (matrixCheckedBatchingProgram M bytecode).after p.hist =
      some (batchingAfterChildren (fun d : DeferredClaim ↦ d.matrix.Holds) bytecode p.cs) := by
  rw [hist, ← List.append_nil (List.map _ _), after_matAny hM p.lt p.shaped]
  simp [VerifierProgram.after]

theorem commits_hist (p : MatPre M bytecode) : commits p.hist = [] := commits_map_read _

theorem grindBits_hist (p : MatPre M bytecode) (h' : List Ev) :
    grindBits (p.hist ++ h') = grindBits h' := by
  rcases List.eq_nil_or_concat h' with rfl | ⟨h'', e, rfl⟩
  · rw [List.append_nil]; exact grindBits_map_read _
  · rw [List.concat_eq_append, ← List.append_assoc]
    simp [grindBits]

/-- **Prefixes are prefix-free**: two prefixes on one history are one prefix. -/
theorem hist_inj (hM : M ≤ 2 ^ 64 - 1) {p q : MatPre M bytecode} {h' h'' : List Ev}
    (he : p.hist ++ h' = q.hist ++ h'') : p = q ∧ h' = h'' := by
  simp only [hist, cellsBeforeChallenge, headCells_eq, List.map_cons, List.cons_append, List.nil_append,
    List.cons.injEq, Ev.read.injEq] at he
  obtain ⟨h0, -, -, -, he⟩ := he
  have hl : p.cs.length = q.cs.length := by
    have := congrArg (childCountOfGeneratorPower M) h0
    rwa [countOf_gpow hM p.lt, countOf_gpow hM q.lt, Option.some.injEq] at this
  obtain ⟨e1, e2⟩ := List.append_inj he (by
    simp only [List.length_map, length_flatMap_childCells p.shaped,
      length_flatMap_childCells q.shaped, hl])
  have hcs := eq_of_flatMap_childCells p.shaped q.shaped
    (List.map_injective_iff.mpr (fun a b h ↦ Ev.read.inj h) e1)
  refine ⟨?_, e2⟩
  cases p
  cases q
  subst hcs
  rfl

end MatPre

variable {M : ℕ} {bytecode : List K}

/-- **Doom of the matrix batch**: past a prefix, the doom of its certificate on the rest. -/
def matD (h : List Ev) : Prop :=
  ∃ (p : MatPre M bytecode) (h' : List Ev), h = p.hist ++ h' ∧ p.cert.D h'

open Classical in
/-- The matrix batch's escape bound: its certificate's past a prefix, `0` elsewhere. -/
noncomputable def matCertε (h : List Ev) : ℝ≥0∞ :=
  if hx : ∃ (p : MatPre M bytecode) (h' : List Ev), h = p.hist ++ h' then
    hx.choose.cert.ε hx.choose_spec.choose
  else 0

theorem matD_iff (hM : M ≤ 2 ^ 64 - 1) (p : MatPre M bytecode) (h' : List Ev) :
    matD (M := M) (bytecode := bytecode) (p.hist ++ h') ↔ p.cert.D h' := by
  constructor
  · rintro ⟨q, h'', he, hD⟩
    obtain ⟨rfl, rfl⟩ := MatPre.hist_inj hM he
    exact hD
  · intro hD
    exact ⟨p, h', rfl, hD⟩

theorem matCertε_eq (hM : M ≤ 2 ^ 64 - 1) (p : MatPre M bytecode) (h' : List Ev) :
    matCertε (M := M) (bytecode := bytecode) (p.hist ++ h') = p.cert.ε h' := by
  have key : ∀ (q : MatPre M bytecode) (h'' : List Ev), p.hist ++ h' = q.hist ++ h'' →
      q.cert.ε h'' = p.cert.ε h' := by
    intro q h'' he
    obtain ⟨rfl, rfl⟩ := MatPre.hist_inj hM he
    rfl
  unfold matCertε
  split
  · rename_i hx
    exact key _ _ hx.choose_spec.choose_spec
  · rename_i hx
    exact absurd ⟨p, h', rfl⟩ hx

/-- **The matrix batch's certificate.** -/
noncomputable def matCert (hM : M ≤ 2 ^ 64 - 1) : Cert (matrixCheckedBatchingProgram M bytecode) where
  D := matD (M := M) (bytecode := bytecode)
  ε := matCertε (M := M) (bytecode := bytecode)
  read := by
    intro h k e hr ha hD
    obtain ⟨p, h', rfl, hDp⟩ := hD
    have hap := p.after_hist hM
    rw [List.append_assoc, matD_iff hM]
    exact p.cert.read e (reachable_drop hap p.commits_hist hr h' rfl)
      (by rwa [after_drop hap] at ha) hDp
  grind := by
    intro h b k hr ha hD
    obtain ⟨p, h', rfl, hDp⟩ := hD
    have hap := p.after_hist hM
    rw [List.append_assoc, matD_iff hM]
    exact p.cert.grind (reachable_drop hap p.commits_hist hr h' rfl)
      (by rwa [after_drop hap] at ha) hDp
  commit := by
    intro h ht w k word hr ha hw hD
    obtain ⟨p, h', rfl, hDp⟩ := hD
    have hap := p.after_hist hM
    rw [List.append_assoc, matD_iff hM]
    exact p.cert.commit word (reachable_drop hap p.commits_hist hr h' rfl)
      (by rwa [after_drop hap] at ha) hw hDp
  group := by
    intro h q hr hbd ha hq hD
    obtain ⟨p, h', rfl, hDp⟩ := hD
    have hap := p.after_hist hM
    rw [esc_drop (h₀ := p.hist) p.commits_hist (matD_iff hM p), matCertε_eq hM]
    exact p.cert.group (reachable_drop hap p.commits_hist hr h' rfl)
      (boundary_drop hbd) (by rwa [after_drop hap] at ha) hq hDp
  final := by
    intro h hr ha hD
    obtain ⟨p, h', rfl, hDp⟩ := hD
    have hap := p.after_hist hM
    exact p.cert.final (reachable_drop hap p.commits_hist hr h' rfl)
      (by rwa [after_drop hap] at ha) hDp

/-- **The certificate's bound**: every escape bound, discounted by the proof of work before its
challenge, is at most `matε M`. -/
theorem matCert_bound (hM : M ≤ 2 ^ 64 - 1) (h : List Ev) :
    (2 : ℝ≥0∞)⁻¹ ^ min (grindBits h) 64 * (matCert (bytecode := bytecode) hM).ε h ≤ matε M := by
  by_cases hx : ∃ (p : MatPre M bytecode) (h' : List Ev), h = p.hist ++ h'
  · obtain ⟨p, h', rfl⟩ := hx
    show _ * matCertε _ ≤ _
    rw [matCertε_eq hM, p.grindBits_hist]
    by_cases hr : (batchingAfterChildren (fun d : DeferredClaim ↦ d.matrix.Holds) bytecode
        p.cs).Reachable h'
    · rw [min_eq_left ((movesOK_batchRestOf _ bytecode p.cs).grindBits_le hr)]
      exact Spec.toCertOfLead_bound _ zero_le h'
    · simp only [MatPre.cert, Spec.toCertOfLead, Spec.toCert_ε, hr, false_and, ↓reduceIte,
        mul_zero, zero_le]
  · show _ * matCertε _ ≤ _
    simp only [matCertε, hx, ↓reduceDIte, mul_zero, zero_le]

/-! ## The query bound -/

section Costs

open VerifierProgram

/-- The batching after its children costs the same whatever its deferred claim's check. -/
theorem costs_batchRestOf (check : DeferredClaim → Prop) (bytecode : List K)
    (cs : List ChildClaims) :
    CostLE 0 (batchingAfterChildren check bytecode cs)
      (5 + 4 + 6 * Nat.log2 bytecode.length + 5 + 4 + 6 * (2 * blake3R1csLogSize) + 3) := by
  unfold batchingAfterChildren
  refine Costs.seq (Costs.grindP _) (fun _ _ ↦ ?_) (by omega)
  refine Costs.seq Costs.sampleE (fun _ _ ↦ ?_) (by omega)
  refine Costs.seq (costs_roundsProg _ _) (fun _ _ ↦ ?_) (by omega)
  refine Costs.seq (Costs.grindP _) (fun _ _ ↦ ?_) (by omega)
  refine Costs.seq Costs.sampleE (fun _ _ ↦ ?_) (by omega)
  refine Costs.seq (costs_roundsProg _ _) (fun _ _ ↦ ?_) (by omega)
  refine Costs.seq Costs.readE (fun _ _ ↦ ?_) (by omega)
  refine Costs.seq Costs.readE (fun _ _ ↦ ?_) (by omega)
  refine Costs.seq Costs.readE (fun _ _ ↦ ?_) (by omega)
  exact Costs.seq (costs_require _ _ (n := 0)) (fun _ _ ↦ trivial) (by omega)

/-- **The matrix-checked batching of fewer than `M` children costs** as the bytecode-checked
one. -/
theorem costs_matAny (M : ℕ) (bytecode : List K) :
    CostLE 0 (matrixCheckedBatchingProgram M bytecode)
      (rateScalars + (M * (childWordCount (Nat.log2 bytecode.length) +
        zerosToWholeRate (childWordCount (Nat.log2 bytecode.length))) + 5 + 4 +
          6 * Nat.log2 bytecode.length + 5 + 4 + 6 * (2 * blake3R1csLogSize) + 3)) :=
  Costs.bind (costs_readCount M) fun n hn ↦
    (Costs.bind (costs_readChildren _ n) fun cs _ ↦ costs_batchRestOf _ bytecode cs).mono
      (by nlinarith) fun _ h ↦ h

end Costs

/-- The verifier makes at most `batchingQueryBound` queries. -/
theorem isTotalQueryBound_matFam (M : ℕ) (bytecode : List K) (z : Unit × Proof) :
    IsTotalQueryBound (verifierFam batchSeeds (matrixCheckedBatchingProgram M bytecode) z)
      (batchingQueryBound bytecode M) :=
  isTotalQueryBound_verifierComp (costs_matAny M bytecode) batchSeedOf z.2

/-! ## Doom on accepted runs -/

/-- **False matrix claims leave a nonzero gap**, for children of the bytecode's shapes. -/
theorem someMatGap_of_false {cs : List ChildClaims}
    (hs : ∀ c ∈ cs, ChildHasBytecodeShape bytecode c)
    (hn : ¬ ∀ c ∈ cs, c.freshFlock.Holds ∧ c.carriedMatrix.Holds) : SomeMatGap cs := by
  by_contra hz
  refine hn fun c hc ↦ ?_
  have g : ∀ g ∈ [c.freshFlock.matrix - c.freshFlock.matrixForm,
      c.carriedMatrix.a - (matrixValues c.carriedMatrix.point).1,
      c.carriedMatrix.b - (matrixValues c.carriedMatrix.point).2], g = 0 := fun g hg ↦ by
    by_contra h
    exact hz ⟨g, List.mem_flatMap.mpr ⟨c, hc, hg⟩, h⟩
  have e1 := sub_eq_zero.mp (g _ (List.mem_cons_self ..))
  have e2 := sub_eq_zero.mp (g _ (List.mem_cons_of_mem _ (List.mem_cons_self ..)))
  have e3 := sub_eq_zero.mp
    (g _ (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (List.mem_cons_self ..))))
  refine ⟨e1, (hs c hc).2.2.2.2.2, ?_⟩
  rw [e2, e3]

/-- **False matrix claims doom an accepted run**: past their reads, `matRestSpec` is doomed at its
start. -/
theorem doomed_of_falseMatChildren (hM : M ≤ 2 ^ 64 - 1) {z : Unit × Proof}
    {c : KeccakCalls.QueryCache}
    (hv : Rom.verify (fun x ↦ c (.inl x)) (fun s ↦ c (.inr s)) (batchSeeds.seed z.1)
      (nodeAt (matrixCheckedBatchingProgram M bytecode) (batchSeeds.root z.1)) z.2 = some true)
    (hf : SomeChildMatrixClaimFalse bytecode M z.2) :
    Doomed (matCert (bytecode := bytecode) hM) batchSeeds z c := by
  obtain ⟨cs, hlt, hs, hpre, hn⟩ := hf
  let p : MatPre M bytecode := ⟨cs, hlt, hs, someMatGap_of_false hs hn⟩
  refine ⟨p.hist, ?_, Nat.zero_le _, ?_, ?_⟩
  · obtain ⟨seed, s, -, hxr⟩ := xrun_of_verify_from [] hv
    have ha : (matrixCheckedBatchingProgram M bytecode).after
        ((cellsBeforeChallenge cs).map Ev.read) =
        some (batchingAfterChildren (fun d : DeferredClaim ↦ d.matrix.Holds) bytecode cs) :=
      p.after_hist hM
    have h := xrun_reads _ _ _ _ _ [] ha hpre hxr
    rw [List.nil_append] at h
    exact h
  · exact boundary_map_read (by simp [cellsBeforeChallenge, headCells_eq])
  · exact ⟨p, [], by rw [List.append_nil], (matRestSpec p.lt p.shaped p.gap).start_D [] rfl⟩

/-- **The matrix batch in the random-oracle model.** An adversary of `QA` queries to Keccak-256
and Keccak-f[1600], independent random oracles, outputs a proof; the probability that the
matrix-checked batching program accepts it while it begins with fewer than `M` children of the
bytecode's shapes one of whose matrix claims is false is at most
`(QA + QV) · (matε M + failBound (QA + QV))`, `QV` the program's query bound. -/
theorem mat_rom (hM : M ≤ 2 ^ 64 - 1) (A : OracleComp KeccakCalls (Unit × Proof)) (QA : ℕ)
    (hA : IsTotalQueryBound A QA) :
    Pr{let z ← romExperiment A (verifierFam batchSeeds (matrixCheckedBatchingProgram M bytecode))}[
      z.1.2 = true ∧ SomeChildMatrixClaimFalse bytecode M z.1.1.2] ≤
      ((QA + batchingQueryBound bytecode M : ℕ) : ℝ≥0∞) *
        (matε M + failBound batchSeeds (QA + batchingQueryBound bytecode M)) :=
  romSound_of_imp (matrixCheckedBatchingProgram M bytecode) (matCert hM) batchSeeds
    (fun _ ↦ rootOk_mat M bytecode) (matε M) (matCert_bound hM) A QA hA
    (batchingQueryBound bytecode M) (isTotalQueryBound_matFam M bytecode)
    (fun z _ ↦ SomeChildMatrixClaimFalse bytecode M z.2)
    fun _ _ hv hf ↦ doomed_of_falseMatChildren hM hv hf

end
end LeanVM.Guest.Batch
