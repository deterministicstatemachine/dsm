import CoreAcceptance.Theorems

/-! Each main theorem's axioms. Primitives are ideal by construction (`Model`), so no cryptographic
axiom appears; anything beyond Lean's own `propext`, `Quot.sound`, `Classical.choice` would. -/

#print axioms CoreAcceptance.core_alone_accepts_invalid
#print axioms CoreAcceptance.opening_is_no_core_step
#print axioms CoreAcceptance.gap_is_predecessor_validity
#print axioms CoreAcceptance.with_parent_accepts_only_valid
#print axioms CoreAcceptance.counterexample_refused_with_parent
#print axioms CoreAcceptance.honest_world_accepted
