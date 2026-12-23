import CoreAcceptance.Theorems
import CoreAcceptance.Transition
import CoreAcceptance.TradeBinding
import CoreAcceptance.VaultCreation

/-! Each main theorem's axioms. Primitives are ideal by construction (`Model`), so no cryptographic
axiom appears; anything beyond Lean's own `propext`, `Quot.sound`, `Classical.choice` would. -/

#print axioms CoreAcceptance.core_alone_accepts_invalid
#print axioms CoreAcceptance.opening_is_no_core_step
#print axioms CoreAcceptance.gap_is_predecessor_validity
#print axioms CoreAcceptance.with_parent_accepts_only_valid
#print axioms CoreAcceptance.counterexample_refused_with_parent
#print axioms CoreAcceptance.honest_world_accepted
#print axioms CoreAcceptance.Transition.guest_reads_node_pushes
#print axioms CoreAcceptance.Transition.creation_or_sofi_needs_a_parent
#print axioms CoreAcceptance.Transition.admitted_flags_name_one_kind
#print axioms CoreAcceptance.Transition.unrefused_names_its_children
#print axioms CoreAcceptance.Transition.second_fact_forced
#print axioms CoreAcceptance.Transition.parent_pick_passes_guest
#print axioms CoreAcceptance.Transition.proved_carry_chain
#print axioms CoreAcceptance.Transition.chain_steps
#print axioms CoreAcceptance.Transition.steps_carried
#print axioms CoreAcceptance.Transition.proved_carry_carried
#print axioms CoreAcceptance.Transition.receiver_valid
#print axioms CoreAcceptance.Transition.first_carry_proved
#print axioms CoreAcceptance.Transition.void_is_core_step
#print axioms CoreAcceptance.Transition.void_carry_proved
#print axioms CoreAcceptance.TradeBinding.todays_run_carries_a_false_root
#print axioms CoreAcceptance.TradeBinding.bound_run_valid
#print axioms CoreAcceptance.TradeBinding.false_trade_refused
#print axioms CoreAcceptance.VaultCreation.today_pays_from_a_made_up_vault
#print axioms CoreAcceptance.VaultCreation.proof_only_pays_from_an_unlanded_creation
#print axioms CoreAcceptance.VaultCreation.full_rule_valid
#print axioms CoreAcceptance.VaultCreation.full_refuses_both
