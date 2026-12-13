import LeanVM.Guest.Batch.Blake3Lin
import LeanVM.Semantics.Permutation

/-!
# Tests: BLAKE3's circuit walk is linear; the guest semantics over a permutation

* The linearity of `blake3RowValues` in its column weights (`lin_blake3RowValues`), its matrix
  view (`getD_blake3RowValues_fst`, `_snd`) and the guest semantics over a permutation at
  Keccak-f[1600] being today's (`validExecutionP_keccakF1600`, `statementDigestP_keccakF1600`)
  rest on Lean's three standard axioms at most.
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
