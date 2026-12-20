import EconomicSafety.Invariants
import EconomicSafety.NonVacuity

/-!
# Axiom footprint of the main theorems

Each `#print axioms` is pinned by `#guard_msgs`: the build fails if a theorem's footprint changes.
-/

open EconomicSafety

/-- info: 'EconomicSafety.core_subset_narrow' does not depend on any axioms -/
#guard_msgs in #print axioms core_subset_narrow
/-- info: 'EconomicSafety.I1_conservation' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms I1_conservation
/-- info: 'EconomicSafety.I2_fork_exclusion' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms I2_fork_exclusion
/-- info: 'EconomicSafety.I2_steps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms I2_steps
/-- info: 'EconomicSafety.I3_debit_authorization' depends on axioms: [propext] -/
#guard_msgs in #print axioms I3_debit_authorization
/-- info: 'EconomicSafety.I4_non_reuse' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms I4_non_reuse
/-- info: 'EconomicSafety.I5_recipient_binding' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms I5_recipient_binding
/-- info: 'EconomicSafety.I1_conservation_core' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms I1_conservation_core
/-- info: 'EconomicSafety.I2_fork_exclusion_core' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms I2_fork_exclusion_core
/-- info: 'EconomicSafety.I3_debit_authorization_core' depends on axioms: [propext] -/
#guard_msgs in #print axioms I3_debit_authorization_core
/-- info: 'EconomicSafety.I4_non_reuse_core' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms I4_non_reuse_core
/-- info: 'EconomicSafety.I5_recipient_binding_core' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms I5_recipient_binding_core
/-- info: 'EconomicSafety.NonVacuity.peer_credit_accepted' depends on axioms: [propext] -/
#guard_msgs in #print axioms NonVacuity.peer_credit_accepted
