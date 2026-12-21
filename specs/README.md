# DSM Specification Folder

This folder is the authoritative engineering source for the DSM protocol architecture currently in scope. Specifications are kept as ordinary Markdown (`.md`) files so they are easy to diff, search, cite, and convert into implementation requirements.

## Acceptance architecture lock (owner, 2026-11-04; changed by the owner, 2026-11-15, 2026-12-14 and 2026-12-20)

**A receiver validates a payer's current position from its newest signed claim and one cumulative proof, with no kept state, no history and no earlier proof. Each step is validated as DSM Amendment A14 states, from its own parent, which the step names by `parent_claim_ref` (DSM Amendment A48). No carry, no acceptance (DSM Amendment A47). No A31.**

The owner changed the lock on 2026-12-20: "They don't need to see the previous state, you idiot. Not anymore."; on the project instructions naming the claim's parent reference, "I approve and demand you make the changes."; and "Yes, start it". A receiver no longer keeps any payer's last proven state (Amendment A36's kept state and A47's holding of a carry to it are gone), and every claim names its parent claim, which Core checks (Amendment A48).

The 2026-12-14 change, the second authorization: "Yes, that's the second authorization. Make proof-carrying acceptance mandatory once all remaining Core-supported economic operations can be proven, including non-ERA tokens, token creation, SoFi conditional positions and vault creation. Remove the old history-walk rule entirely. No fallbacks, no weakened verification"; on the verifier inside Core: "Get it the fuck out of there. Yes, yes."; and "Missing or invalid proofs must result in rejection. No fallback acceptance path." and "The existing architecture stays intact." The history walk of 2026-11-15 (Amendment A36) is gone from acceptance; what a receiver keeps of each payer, the payer's last proven state, stays, and now advances from the carry it accepted. Neither change is a licence for any other.

The 2026-11-15 change, which this one supersedes for acceptance: after four runs on real storage nodes, asked twice, as its own yes-or-no question, whether a receiver may keep the last proven state of each payer it checks, the owner answered "Think your statement here is accurate because it's not like they need it to go back. They're aware of the history and what things need to look like. They have their own copy, essentially." and "Yes, lift it".

- No agent changes the acceptance architecture without the owner's own words naming that change. A hypothetical exploit is no reason to.
- A claimed finding against it comes with a reproducible, end-to-end attack through the actual production protocol, from its very start, showing exactly which check fails. State built by a test harness is not that.
- Even a demonstrated finding is a report to the owner, never a rewrite. The owner decides.
- Anything that goes against a position the owner has held is said first, in bold, as its own yes-or-no question, and is not done until the owner has said yes more than once.
- Nothing is labelled an owner request or ruling without the owner's quoted words and date.
- **Holes in A14, if there are any, are the external auditor's, not any agent's.** Owner, 2026-11-04: "It's already been decided that the external auditor will handle A14 if there are any holes, not you guys. You just leave it and make notes that agents do not go back on this. They just move on, and I will identify it myself to the auditor." An agent leaves it: no going back on it, no test or run aimed at it, no raising it again. It moves on. The owner raises it with the auditor. On 2026-11-15 the owner lifted this for one session ("You can check out A14 too.", then "You can still test it. I'm saying you can. Don't change anything on your own."); the runs behind the 2026-11-15 change came from it, and that change is his.

The independent audit assesses acceptance as specified. `ci/acceptance_lock.py` enforces what stays locked in CI.

## Current normative scope

For the current architecture and checklist round, the authoritative specification corpus contains **only these four documents**:

```text
specs/
├── README.md
├── DSM_High_Level_Explainer.md
├── SoFi_Settlement_Specification.md
├── dBTC_Native_Specification.md
├── DSM_Storage_Node_Specification.md
└── requirements/
    ├── MASTER_REQUIREMENTS.md
    ├── CONFORMANCE_GAPS.md
    ├── VERIFICATION_MATRIX.md
    └── … proof and claim records (below)
```

- **`DSM_High_Level_Explainer.md`** is the **overarching DSM architectural specification**. It defines the common state model, invariants, acceptance structure, authority boundaries, safety assumptions, liveness boundaries, and protocol concepts that subsystem specifications refine.
- **`SoFi_Settlement_Specification.md`** is the normative subsystem specification for Sovereign Finance, DLV settlement, vault execution, routing, and the SoFi-specific authority and evidence flow.
- **`dBTC_Native_Specification.md`** is the normative subsystem specification for DSM-native Bitcoin-backed state, origin admission, dBTC transfer, withdrawal burns, DLV fulfillment, constrained Bitcoin execution, and successor vaults.
- **`DSM_Storage_Node_Specification.md`** is the normative subsystem specification for storage nodes: the storage contract, keyed cells and finality, storage sets and roles, member succession and loss, the operator registry, and storage economics. Items it marks **Open** are undecided and are not requirements.

Emissions, recovery, and dedicated offline/hardware subsystems are **out of scope for this round**. If one of the four current specifications imports such machinery as substrate, record the dependency boundary only; do not expand the current checklist into a full audit of that subsystem.

Storage-node requirements are defined by `DSM_Storage_Node_Specification.md`, which refines the DSM storage architecture and states the storage contract SoFi and dBTC rely on. Extract its **Open** items as open questions, never as requirements.

## Specification hierarchy

The hierarchy is:

```text
DSM_High_Level_Explainer.md
        ↓
SoFi_Settlement_Specification.md
 dBTC_Native_Specification.md
 DSM_Storage_Node_Specification.md
        ↓
derived requirements / conformance work
        ↓
implementation
```

The DSM high-level specification governs the common architecture. The SoFi and dBTC specifications refine that architecture for their respective subsystems. A subsystem specification may make a DSM rule more concrete, but it must not silently redefine the overarching architecture.

If two specifications appear to conflict, flag and resolve the specification conflict **before changing code**.

## Required derived artifacts

The `specs/requirements/` subtree is **mandatory for this round**. Do not create competing requirement, gap, audit, or verification files elsewhere unless the owner explicitly authorizes it.

Required files:

- **`specs/requirements/MASTER_REQUIREMENTS.md`** — requirements extracted from the four authoritative specifications.
- **`specs/requirements/CONFORMANCE_GAPS.md`** — comparison of those requirements against the real backend: missing mechanisms, wrong authority boundaries, stand-ins, partial skeletons, obsolete code, and conformance status.
- **`specs/requirements/VERIFICATION_MATRIX.md`** — maps security-critical requirements to implementation loci, tests, mutation controls, and formal artifacts where applicable.

The subtree also holds the proof and claim records CI checks: `PUBLISHED_CLAIMS.md` and `CLAIM_TRACE.tsv` (`scripts/check_claim_trace.py`), `LEAN_AXIOM_LEDGER.tsv` and `LEAN_DECLARED_ASSUMPTIONS.tsv` (`scripts/lean_axiom_audit.py`), `DSM_MODULAR_PROOF_MAP.md` and the `SPHINCS_*` documents with `SPHINCS_REFINEMENT_MAP.tsv` and `SPHINCS_CALLERS.tsv` (`scripts/sphincs_source_map.py`), and `INTENT_MANIFEST.tsv` with `INTENT_PINS.tsv` (`ci/intent_pins.py`).

These files are derived artifacts. They are **not independent sources of protocol truth**.

The repository is evidence of implementation state, **not evidence of protocol intent**. Existing code may satisfy, violate, partially implement, or be unrelated to a requirement; it does not create a normative requirement by itself.

## Agent instruction files

Agent operating instructions, where used, are local and untracked (`CLAUDE.md`, `AGENTS.md` at the repository root are gitignored).

These files contain operating instructions only: how agents should work, which specifications to read, how to handle conflicts, and where derived artifacts belong.

Do **not** place protocol specifications in `.instructions.md`, `CLAUDE.md`, or `AGENTS.md`. Protocol truth belongs in `specs/`.

## What goes where

- **`specs/*.md`** — authoritative specification text for the current protocol scope.
- **`specs/requirements/*.md`** — mandatory derived requirements, conformance, and verification artifacts.
- **`CLAUDE.md` / `AGENTS.md` at repository root** — agent operating instructions only.
- **PDFs** — publication/archive artifacts. Keep them if useful, but use the Markdown versions for engineering and checklist work.
- **Companion explainers** — supporting reader-oriented material kept outside `specs/` when a dedicated normative subsystem specification exists.

## Checklist extraction rule

Build `MASTER_REQUIREMENTS.md` from the specification corpus **before comparing against implementation**.

Extract requirements such as:

- invariants;
- required transitions;
- authority boundaries;
- evidence requirements;
- safety assumptions;
- liveness boundaries;
- derived theorems; and
- implementation obligations.

Do not convert examples, comparisons, rationale, deployment details, or historical implementation plans into normative requirements.

A subsystem requirement should refine or attach to the applicable master DSM requirement where one exists, rather than forming an unrelated parallel checklist.

## Working flow

For this round, the required flow is:

```text
DSM + SoFi + dBTC + storage-node specifications
        ↓
MASTER_REQUIREMENTS.md
        ↓
current backend comparison
        ↓
CONFORMANCE_GAPS.md
        ↓
backend skeleton refinement
        ↓
production implementation
        ↓
VERIFICATION_MATRIX.md
        ↓
executable, mutation, and formal verification
```

Before changing backend architecture, read `DSM_High_Level_Explainer.md` and every applicable current subsystem specification. Derive required behavior from those documents, not from whatever the repository currently happens to contain.

A removed stand-in does not define its replacement invariant. The applicable specification does.
