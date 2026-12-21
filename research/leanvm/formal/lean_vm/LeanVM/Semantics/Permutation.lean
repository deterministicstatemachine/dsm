/-
  LeanVM.Semantics.Permutation

  The guest's execution semantics over a permutation (`Statement/Corollaries.lean`'s
  `executeWithP`, `runP`, `ValidExecutionP`, research build) at Keccak-f[1600] are today's.
-/

module

public import Statement.Corollaries

/-!
# `Exec^p` at Keccak-f[1600] is `Exec`

`ValidExecutionP p` is `ValidExecution` with each `KECCAK` instruction's output `p` of its input.
At `p = keccakF1600` every piece is the original one: the relation (`rfl`), one instruction
(`executeWithP_keccakF1600`, by cases, each `rfl`), a step, a run (by induction on the steps), a
valid execution, and the statement's digest. So the relativized statements, read at Keccak-f[1600],
are about today's semantics, and no existing definition changes.
-/

namespace LeanVM.Semantics

open LeanVM.Parameters

public section

theorem keccakCellsRelationP_keccakF1600 :
    KeccakCellsRelationP keccakF1600 = KeccakCellsRelation := rfl

theorem executeWithP_keccakF1600 : executeWithP keccakF1600 = executeWith := by
  funext read registers ins
  cases ins <;> rfl

theorem executeP_keccakF1600 {κ : ℕ} (memory : MemoryImage κ) :
    executeP keccakF1600 memory = execute memory := by
  funext registers ins
  unfold executeP execute
  rw [executeWithP_keccakF1600]

theorem stepP_keccakF1600 {κ : ℕ} (program : LeanIsaProgram) (memory : MemoryImage κ) :
    stepP keccakF1600 program memory = step program memory := by
  funext registers
  unfold stepP step
  rw [executeP_keccakF1600]

theorem runP_keccakF1600 {κ : ℕ} (program : LeanIsaProgram) (memory : MemoryImage κ) :
    ∀ n r, runP keccakF1600 program memory n r = run program memory n r
  | 0, _ => rfl
  | n + 1, r => by
    unfold runP run
    rw [stepP_keccakF1600]
    split
    · rfl
    · congr 1
      funext r'
      exact runP_keccakF1600 program memory n r'

theorem validExecutionP_keccakF1600 :
    ValidExecutionP keccakF1600 = ValidExecution := by
  funext program input execution
  unfold ValidExecutionP ValidExecution
  rw [runP_keccakF1600]

end

end LeanVM.Semantics

namespace LeanVM.Node

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.KeccakHash
open LeanVM.Protocol.Compile LeanVM.Protocol.Verifier

public section

/-! ### The node relation over a permutation, at Keccak-f[1600]

Each parallel definition is today's with `keccakF1600` for `p`, so each equation is `rfl` on open
terms (no Keccak-f[1600] is evaluated). -/

theorem keccak256P_keccakF1600 : keccak256P keccakF1600 = keccak256 := rfl

theorem claimListDigestP_keccakF1600 {PublicKey : Type} (publicKeyBytes : PublicKey → List UInt8) :
    claimListDigestP keccakF1600 publicKeyBytes = claimListDigest publicKeyBytes := rfl

theorem statementPreimageP_keccakF1600 :
    statementPreimageP keccakF1600 = statementPreimage := rfl

theorem statementDigestP_keccakF1600 : statementDigestP LeanVM.Semantics.keccakF1600 = statementDigest :=
  rfl

theorem deployedSeedP_keccakF1600 : deployedSeedP keccakF1600 = deployedSeed := rfl

theorem daClaimDigestP_keccakF1600 : daClaimDigestP keccakF1600 = daClaimDigest := rfl

theorem matrixWitnessOpensP_keccakF1600 :
    matrixWitnessOpensP keccakF1600 = LeanVM.Da.MatrixWitness.Opens := rfl

theorem verifyDeferredP_keccakF1600 : verifyDeferredP keccakF1600 = verifyDeferred := rfl

theorem deferredFlockClaimsP_keccakF1600 :
    deferredFlockClaimsP keccakF1600 = deferredFlockClaims := rfl

theorem signatureClaimsHeldP_keccakF1600 :
    SignatureClaimsHeldP keccakF1600 = SignatureClaimsHeld := rfl

theorem daDigestHeldP_keccakF1600 : DaDigestHeldP keccakF1600 = DaDigestHeld := rfl

theorem childrenProvenP_keccakF1600 : ChildrenProvenP keccakF1600 = ChildrenProven := rfl

theorem deferredClaimBatchedP_keccakF1600 :
    DeferredClaimBatchedP keccakF1600 = DeferredClaimBatched := rfl

/-- **The node relation over Keccak-f[1600] is today's.** -/
theorem nodeRelationP_keccakF1600 : NodeRelationP keccakF1600 = NodeRelation := rfl

theorem collisionCandidatesP_keccakF1600 :
    collisionCandidatesP keccakF1600 = collisionCandidates := rfl

theorem hasCollisionP_keccakF1600 : HasCollisionP keccakF1600 = HasCollision := rfl

/-- **The explanation over Keccak-f[1600] is today's** (`AggregateSound`'s). -/
theorem explainsStatementP_keccakF1600 : ExplainsStatementP keccakF1600 = ExplainsStatement := rfl

/-- **The root check over Keccak-f[1600] is today's**: the deployed outer verifier's digest and
seed. -/
theorem rootCheckedP_keccakF1600 : RootCheckedP keccakF1600 = RootChecked := rfl

/-! ### What the cross-level explanation says of the root -/

/-- **The root's explanation, over each permutation**: where the extracted nodes are all explained
over `Ps` (`CrossLevelExplained`), the first node is the root, on the root's input, and over every
`p` of `Ps` its execution is valid over `p`, the decoder program outputs its decoding, and the
decoding explains the root's statement over `p` (`ExplainsStatementP p`, its first case). -/
theorem explainsStatementP_of_crossLevelExplained {guest : LeanIsaProgram}
    {guestWitnessDecoder : LeanVM.Cost.MachineProgram} {Ps : (KeccakState → KeccakState) → Prop}
    {statement : NodeStatement} {rootInput : PublicInput} {nodes : List (ExtractedNode guest)}
    (h : CrossLevelExplained guestWitnessDecoder Ps statement rootInput nodes) :
    ∃ root ∈ nodes.head?, root.input = rootInput ∧
      Cost.outputWithin guestWitnessDecoder guestWitnessDecoderSizeBound
          (guestWitnessDecoderBudget root.execution)
          (Cost.encodeGuestWitnessDecoderInput guest root.execution) =
        some (Cost.encodeValue root.decoding) ∧
      ∀ p, Ps p → ValidExecutionP p guest rootInput root.execution ∧
        ExplainsStatementP p guest statement root.decoding := by
  obtain ⟨⟨root, hroot, hst, hin⟩, hall⟩ := h
  have hmem : root ∈ nodes := List.mem_of_mem_head? hroot
  obtain ⟨hp, hdec, hdst, -, -⟩ := hall root hmem
  refine ⟨root, hroot, hin, hdec, fun p hP ↦ ?_⟩
  obtain ⟨hval, -, hseed, hrel⟩ := hp p hP
  subst hin
  refine ⟨hval, Or.inl ⟨hseed, hdst.trans hst, ?_⟩⟩
  rw [← hst]
  exact hrel

/-- **The cross-level explanation over Keccak-f[1600] gives `AggregateSound`'s explanation of the
root**: where the extracted nodes are all explained over Keccak-f[1600] and the straight-line
extractor `extractor` yields the root node's execution, the execution `extractor` extracts, the
decoder program's output on it and `ExplainsStatement` stand as `AggregateSound`'s event negates
them (at the outcome's program the guest). -/
theorem explainsStatement_of_crossLevelExplained_keccak {guest : LeanIsaProgram}
    {guestWitnessDecoder : LeanVM.Cost.MachineProgram} (extractor : StraightLineExtractor)
    {statement : NodeStatement} {rootInput : PublicInput} {nodes : List (ExtractedNode guest)}
    {transcript : Common.OracleQueryLog} {proof : Proof}
    (hext : ∀ root ∈ nodes.head?, extractor guest rootInput transcript proof = some root.execution)
    (h : CrossLevelExplained guestWitnessDecoder (· = keccakF1600) statement rootInput nodes) :
    ∃ execution, ∃ decoding : SeedStatementAndWitness,
      extractor guest rootInput transcript proof = some execution ∧
      Cost.outputWithin guestWitnessDecoder guestWitnessDecoderSizeBound
          (guestWitnessDecoderBudget execution)
          (Cost.encodeGuestWitnessDecoderInput guest execution) =
        some (Cost.encodeValue decoding) ∧
      ExplainsStatement guest statement decoding := by
  obtain ⟨root, hroot, -, hdec, hall⟩ := explainsStatementP_of_crossLevelExplained h
  obtain ⟨-, hexp⟩ := hall keccakF1600 rfl
  rw [explainsStatementP_keccakF1600] at hexp
  exact ⟨root.execution, root.decoding, hext root hroot, hdec, hexp⟩

/-- **The ideal experiment's outcome is the knowledge-soundness experiment's**: forgetting the
permutation's record, `crossLevelExperimentIdeal` is `knowledgeSoundnessExperiment`, so an event
of the outcome alone has the same probability in both. -/
theorem crossLevelExperimentIdeal_fst (adversary : RandomPermutationAdversary) :
    Prod.fst <$> crossLevelExperimentIdeal adversary = knowledgeSoundnessExperiment adversary :=
  rfl

end

end LeanVM.Node
