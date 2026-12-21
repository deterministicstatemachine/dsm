import LeanVM.Guest.Batch.Blake3Lin
import LeanVM.Semantics.Permutation
import LeanVM.Guest.Batch.MatrixCube

/-!
# Tests: BLAKE3's circuit walk is linear; the guest semantics over a permutation

* The linearity of `blake3RowValues` in its column weights (`lin_blake3RowValues`), its matrix
  view (`getD_blake3RowValues_fst`, `_snd`), the matrix batch's cube-sum factorization
  (`sum_cube_tensor`, `sum_cube_eqEval_split`, `multilinearEval_rows_eq_matTable`) and the guest semantics over a permutation at
  Keccak-f[1600] being today's (`validExecutionP_keccakF1600`, `statementDigestP_keccakF1600`),
  the node relation, the explanation and the root check over a permutation at Keccak-f[1600] being
  today's (`nodeRelationP_keccakF1600`, `explainsStatementP_keccakF1600`,
  `rootCheckedP_keccakF1600`, `deployedSeedP_keccakF1600`), what the cross-level explanation says of
  the root (`explainsStatementP_of_crossLevelExplained`,
  `explainsStatement_of_crossLevelExplained_keccak`) and the ideal experiment's outcome being the
  knowledge-soundness experiment's (`crossLevelExperimentIdeal_fst`) rest on Lean's three standard
  axioms at most.
-/

/-- info: 'LeanVM.Guest.Batch.Lin.lin_blake3RowValues' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Guest.Batch.Lin.lin_blake3RowValues

/-- info: 'LeanVM.Guest.Batch.Lin.getD_blake3RowValues_fst' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Guest.Batch.Lin.getD_blake3RowValues_fst

/-- info: 'LeanVM.Guest.Batch.Lin.getD_blake3RowValues_snd' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Guest.Batch.Lin.getD_blake3RowValues_snd

/-- info: 'LeanVM.Semantics.validExecutionP_keccakF1600' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Semantics.validExecutionP_keccakF1600

/-- info: 'LeanVM.Node.statementDigestP_keccakF1600' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Node.statementDigestP_keccakF1600

/-- info: 'LeanVM.Node.nodeRelationP_keccakF1600' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Node.nodeRelationP_keccakF1600

/-- info: 'LeanVM.Node.explainsStatementP_keccakF1600' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Node.explainsStatementP_keccakF1600

/-- info: 'LeanVM.Node.rootCheckedP_keccakF1600' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Node.rootCheckedP_keccakF1600

/-- info: 'LeanVM.Node.deployedSeedP_keccakF1600' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Node.deployedSeedP_keccakF1600

/-- info: 'LeanVM.Node.explainsStatementP_of_crossLevelExplained' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Node.explainsStatementP_of_crossLevelExplained

/-- info: 'LeanVM.Node.explainsStatement_of_crossLevelExplained_keccak' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Node.explainsStatement_of_crossLevelExplained_keccak

/-- info: 'LeanVM.Node.crossLevelExperimentIdeal_fst' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Node.crossLevelExperimentIdeal_fst

/-- info: 'LeanVM.Guest.Batch.Lin.sum_cube_tensor' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Guest.Batch.Lin.sum_cube_tensor

/-- info: 'LeanVM.Guest.Batch.Lin.sum_cube_eqEval_split' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Guest.Batch.Lin.sum_cube_eqEval_split

/-- info: 'LeanVM.Guest.Batch.Lin.multilinearEval_rows_eq_matTable' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanVM.Guest.Batch.Lin.multilinearEval_rows_eq_matTable
