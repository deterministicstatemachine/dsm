#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# ci/acceptance_lock.py: the acceptance lock (owner, 2026-11-04; changed by the
# owner, 2026-11-15, 2026-12-14 and 2026-12-20). See specs/README.md.
#
# On 2026-12-20 the owner removed a receiver's kept state of a payer ("They
# don't need to see the previous state, you idiot. Not anymore.") and approved
# the claim's parent reference ("I approve and demand you make the changes.";
# "Yes, start it"): DSM Amendment A48. A receiver validates a payer's current
# position from its newest signed claim and one carry, keeping nothing; every
# claim names its parent claim by `parent_claim_ref`, and Core refuses one
# naming any other.
#
# On 2026-12-14 the owner made proof-carrying acceptance mandatory, the second
# authorization ("Yes, that's the second authorization. Make proof-carrying
# acceptance mandatory ... Remove the old history-walk rule entirely. No
# fallbacks, no weakened verification"; "Missing or invalid proofs must result
# in rejection. No fallback acceptance path."): DSM Amendment A47. A receiver
# accepts a payer's step only through the payer's carry, held to the head it
# kept of the payer; the history walk of 2026-11-15 (Amendment A36) is gone
# from acceptance, and its identifiers now stay out of the code.
#
# What stays locked: the amendments the owner never made (A31, S35) and A28's
# first-spend exception stay out of the specifications, and the A31 walk's,
# the first-spend exception's and the A36 walk's identifiers stay out of the
# code; the explainer keeps Amendment A14, which still defines how each step
# is validated, and Amendment A47; Core's peer step check reads the payer's
# carries and verifies and binds one before any step is accepted; and this
# file changes only with the owner's words, so a copy that differs from the
# reference is refused.
#
#   python3 ci/acceptance_lock.py [--root DIR] [--reference REF]
#
# --reference refuses a copy of this file that differs from REF's.

import argparse
import re
import subprocess
import sys
from pathlib import Path

EXPLAINER = "specs/DSM_High_Level_Explainer.md"
SOFI = "specs/SoFi_Settlement_Specification.md"
REQUIREMENTS = "specs/requirements/MASTER_REQUIREMENTS.md"
SELF = "ci/acceptance_lock.py"

CORE = "dsm_client/deterministic_state_machine"
SOURCE_TREES = (f"{CORE}/dsm/src", f"{CORE}/dsm_sdk/src")

FORBIDDEN_IDENTIFIERS = (
    # The A31 walk.
    "validated_to",
    "validated_to_inner",
    "validated_position",
    "steps_validated",
    "VALIDATION_STEP_BUDGET",
    # A28's exception: a step at position 2 held to the step before it.
    "FIRST_SPEND_POSITION",
    # The A36 walk of a payer's positions, removed by Amendment A47.
    "walk_peer_to_head",
    "KEPT_WALK_POSITIONS",
    "PeerWalk",
    "walked_step",
    "walked_full_step",
    "proved_below",
    "walk_contact",
    "walk_contacts",
    "start_contact_walks",
    # A receiver's kept state of a payer, removed by Amendment A48.
    "KeptPeerState",
    "KeptPeerStates",
    "KeptCarry",
    "peer_kept_state",
    "peer_kept_carry",
)

# Amendment A47: Core's peer step check takes the payer's carries, and verifies
# and binds one, before it accepts a step.
PEER_LINEAGE = f"{CORE}/dsm/src/economic/peer_lineage.rs"
PAYER_CARRY = f"{CORE}/dsm/src/economic/payer_carry.rs"
LINEAGE = f"{CORE}/dsm/src/economic/lineage.rs"
REQUIRED_IN_CORE = {
    PEER_LINEAGE: ("fetcher.payer_carries(", "verified_carry(", "bind_to_debit(", "CarryRefusal::Missing"),
    PAYER_CARRY: ("verify_economic(", "econ_verifier::TAG"),
    # Amendment A48: advance_validated refuses a claim naming another parent.
    LINEAGE: ("registered.parent_claim_ref() != previous.claim_entry", "ParentClaimIsNotThePredecessors"),
}

FORBIDDEN_AMENDMENTS = re.compile(r"Amendment (A31|S35)\b")

# A28's exception, in the words the explainer held it in.
FORBIDDEN_RULE = "An offered step at position 2 is held to the step before it"


def read(root, path, problems):
    file = root / path
    if not file.is_file():
        problems.append(f"{path}: missing")
        return ""
    return file.read_text(encoding="utf-8", errors="replace")


def check_identifiers(root, problems):
    pattern = re.compile(r"\b(" + "|".join(FORBIDDEN_IDENTIFIERS) + r")\b")
    for tree in SOURCE_TREES:
        directory = root / tree
        files = sorted(directory.rglob("*.rs")) if directory.is_dir() else []
        if not files:
            problems.append(f"{tree}: no Rust sources found; the identifier lock cannot be checked")
        for file in files:
            text = file.read_text(encoding="utf-8", errors="replace")
            for number, line in enumerate(text.splitlines(), 1):
                for found in pattern.finditer(line):
                    where = file.relative_to(root)
                    problems.append(f"{where}:{number}: {found.group(1)}")


def check_carry_acceptance(root, problems):
    for path, needles in REQUIRED_IN_CORE.items():
        text = read(root, path, problems)
        for needle in needles:
            if text and needle not in text:
                problems.append(f"{path}: no longer contains '{needle}' (DSM Amendments A47, A48)")


def check_specifications(root, problems):
    explainer = read(root, EXPLAINER, problems)
    if "Amendment A14" not in explainer:
        problems.append(f"{EXPLAINER}: no longer states 'Amendment A14'")
    if "Amendment A47" not in explainer:
        problems.append(f"{EXPLAINER}: no longer states 'Amendment A47'")
    if "Amendment A48" not in explainer:
        problems.append(f"{EXPLAINER}: no longer states 'Amendment A48'")
    if FORBIDDEN_RULE in explainer:
        problems.append(f"{EXPLAINER}: states A28's first-spend exception")
    for path in (EXPLAINER, SOFI, REQUIREMENTS):
        for number, line in enumerate(read(root, path, problems).splitlines(), 1):
            found = FORBIDDEN_AMENDMENTS.search(line)
            if found:
                problems.append(f"{path}:{number}: {found.group(0)}")


def check_self(root, reference, problems):
    shown = subprocess.run(
        ["git", "-C", str(root), "show", f"{reference}:{SELF}"],
        capture_output=True,
    )
    if shown.returncode == 0 and shown.stdout != (root / SELF).read_bytes():
        problems.append(f"{SELF}: differs from {reference}; this lock changes only on the owner's words")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--reference")
    args = parser.parse_args()
    root = Path(args.root).resolve()

    problems = []
    check_identifiers(root, problems)
    check_carry_acceptance(root, problems)
    check_specifications(root, problems)
    if args.reference:
        check_self(root, args.reference, problems)

    if problems:
        print("BLOCKED by the acceptance lock (ci/acceptance_lock.py, specs/README.md)\n")
        for problem in problems:
            print(f"  {problem}")
        print(
            f"\n{len(problems)} violation(s). Acceptance changes only on the owner's own words "
            "naming the change."
        )
        sys.exit(1)
    print("acceptance lock: holds as the owner set it on 2026-12-20")


if __name__ == "__main__":
    main()
