import CoreAcceptance.Theorems

/-! Each main theorem's axioms. Hashes and signatures are ideal by construction (`Model`), so no
cryptographic axiom appears; anything beyond Lean's own `propext`, `Quot.sound`, `Classical.choice`
would be listed here. -/

#print axioms CoreAcceptance.fresh_receiver_without_parent_proof_accepts_invalid
#print axioms CoreAcceptance.opening_not_step_proved
#print axioms CoreAcceptance.gap_is_exactly_parent_validity
#print axioms CoreAcceptance.carry_gives_valid
#print axioms CoreAcceptance.payment_refused_with_parent_proof
#print axioms CoreAcceptance.honest_chain_is_carried
