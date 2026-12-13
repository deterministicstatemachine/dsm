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

public section

theorem statementDigestP_keccakF1600 : statementDigestP LeanVM.Semantics.keccakF1600 = statementDigest :=
  rfl

end

end LeanVM.Node
