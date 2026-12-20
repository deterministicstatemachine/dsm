import EconomicSafety.Model
import EconomicSafety.CoreModel
import EconomicSafety.Invariants
import EconomicSafety.NonVacuity
import EconomicSafety.Axioms

/-!
# Economic safety of the narrow predicate

A Lean core model of the paper draft "Economic safety of the narrow predicate: five invariants
and their proof" (2026-12-13). `Model` is its section 1; `CoreModel` states Core's facts F1-F9
(section 2) as the fields of a structure, the model's trusted assumptions; `Invariants` proves
`A_Core ⊆ A_Narrow` and the invariants I1-I5 (section 4) over `A_Narrow`, then over `A_Core` for
any bundle predicate, following section 5 with the changes its docstring lists; `NonVacuity`
gives a concrete model of the assumptions with an accepted peer credit; `Axioms` pins each main
theorem's axioms. Proved in Lean from the stated fields; whether the fields are Core is for an
auditor.
-/
