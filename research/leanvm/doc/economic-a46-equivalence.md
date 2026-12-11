# The economic proof against DSM Amendment A46 and the vault acceptance model

Research build, branch `feat/proof-carrying-acceptance`. Built and tested against Core's vectors, not verified.
Nothing here changes Core, A46 or the acceptance lock. A46 is not in force.

The reference is the vault acceptance model (SoFi Amendments S39, S41 and S45, in Core's `sofi/exercise.rs`), as the
owner directed on 2026-12-11: "LeanVM should prove the validity of the economic state progression. DSM should
establish which state is accepted. Storage should remain responsible for retrieval."

## 1. The vault model, element by element

| Vault model (S39, S41, S45; `exercise.rs`) | Economic register here | Same? |
|---|---|---|
| The step program proves the generation's checks (S36) and verifies the parent proof | The step program proves A14's step for the supported operations and verifies the parent carry (`guest.rs` 138-153) | Same mechanism |
| `parent` is the statement digest the program rebuilt for the child it verified, never a witness value | The step's `parent` (cells 26-27) is the digest the node rebuilt for the parent carry and verified against (`guest.rs` 153) | Same |
| `C(π)` is the public statement digest, which commits `parent`, so one commitment names one sequence of proofs | `AggregateProof::commitment_economic`, the same function; the carry commits `parent`, `claim_prev` and `proof_prev` | Same |
| A chain that starts at its step extended no proof and names `r_first` | The first step names A46's `c_0` as parent and as the proof before it (`econ_step.py` 598; `guest.rs` 124-133) | Same in kind |
| Storage is retrieval, not canonicality; no separate storage authentication, no ByteCommit change, no traversal | The proof takes no storage evidence (`35cef1420`); a carry's cell 20 is zero | Same |
| The reader verifies one proof and checks the head's consumption at its own cell, with its own reads; it never reads further back | `endpoint::accept_head`: a carry owing nothing, its proof verified once, then Core's reading of `K_root(G, DevID, q)` on the route `ρ_{q−1}` seeds, which must hold the carry's claim Final | Same |
| A reader that holds no accepted proof at the parent root compares nothing (`extends_accepted`, `is_none_or`) | A fresh endpoint holds nothing and compares nothing at the parent | Same |
| A reader that holds the commitment accepted at the parent root refuses a swap naming another (`extends_accepted`) | The head's statement exposes `claim_prev`, `proof_prev` and `parent`; an endpoint holding the head before can compare them in constant work. `accept_head` does not do this yet | Available, not built |
| The proof is in the trade: the record names its parent commitment, and the consumption cell recognizes only a trade extending the accepted proof, so the proof is a prerequisite of state advancement | Core's claim body names no proof commitment, and its cell recognizes any signed claim naming the key. The binding runs the other way: the carry names the claim's entry digest, and the endpoint requires the cell's Final claim to be that one | Different direction; see §3 |
| One proof per trade, for all its legs (S45) | One head proof per position for the endpoint. Four proofs make it: step, merge, facts and discharge | Same for the endpoint |

## 2. A46's statement, field by field

`z_q = (N, G, DevID, q, ρ_{q−1}, ρ_q, a_{q−1}, c_{q−1}, o_q, w_q, H(b_q), ν)`. Cells are those of the node's slot
(`guest.rs` 72-80).

| A46 | Here | Derivation |
|---|---|---|
| N, the network and pinned set | cells 2-3, the storage set id; the network name is the program's constant (`FX_NET`) | The merge asserts the claim names the step's set (`econ_final.py`, `ef_same32(cm, 143, …)`) |
| G, DevID | cells 4-7 | The step's; the merge asserts the claim names them, and DevID is recomputed from the claim's key and AttA |
| q | cell 1 | The step asserts parent's + 1; the merge asserts the claim's position |
| ρ_{q−1} | cells 8-9 | Equal to the parent carry's root (`guest.rs` 142-143), and the root the write set starts from |
| ρ_q | cells 10-11 | The root the write set ends at; the merge asserts the claim names it |
| a_{q−1} | cells 12-13 (`claim_prev`) | The parent carry's claim (`guest.rs` 147) |
| c_{q−1} | cells 14-15 (`proof_prev`) | The parent carry's `proof`, the statement digest of the step proof at q − 1 (`guest.rs` 149) |
| o_q | cells 16-17 | The step's operation digest, bound to the successor evidence by the facts node |
| w_q | cells 18-19 (witness address) and 22-23 (manifest address) | The witness hashed to its address and named by the manifest the step hashes |
| H(b_q), the anchor vector | cells 20-21: zero in a carry; in a step, the parent's authority fact | Not carried: the vault model takes no storage evidence. See §3 |
| ν | The Fiat-Shamir seed over the bytecode | `statement_digest` hashes the program's point |

These cells are here but not in A46's statement:
- `manifest`;
- `authority` (a step's authority position, a carry's authority fact);
- `parent` (`C(K_{q−1})`, the carry it verified);
- `proof` (`c_q`);
- `claim` (`a_q`);
- `owed`;
- the kind.

Each is computed inside the proofs from the fields above, or from the evidence those fields commit to.

## 3. Where this differs from A46's text, and whether an invariant is missing

Each item is a difference from A46 as written. Each follows the vault model the owner named as the reference. None
is a change to Core.

1. **The prior claim's finality is not inside the proof.** A46 says the step program proves the claim at q − 1 was
   final, and its realization clause ties every ByteCommit to the anchor vector `b_q`. Here the proof takes no
   storage evidence. The endpoint checks the head's finality with its own reads, as a vault reader does, and earlier
   positions are carried by the proof chain.
   - A46's text would need amending at the cutover: the anchor clause and `H(b_q)`. That is the owner's to say.
2. **The claim does not name its proof.** In A46 the claim body names `c_q`, the proof's address, `a_{q−1}` and `ν`,
   and a claim naming no valid proof is unrecognized. In S39 the record names the parent commitment. Here the
   carry names the claim. Checked for a missing invariant:
   - **Acceptance:** no endpoint accepts a head without a carry, owing nothing, whose claim is the one Final at the
     head's cell. A carry exists only for a step the program proves valid from the root its parent carry proved.
     Acceptance therefore requires validity, as in A46.
   - **Multiple proofs:** more than one proof can name the same Final claim. Each states the same register,
     position, roots, manifest and claim. The owner allowed this on 2026-12-11, provided it creates no distinct
     spendable identity and no duplicate credit; the state is the claim's.
   - **What is lost:** registration does not require a proof. An invalid claim can occupy a position, and it blocks
     only that payer's own register. Under Core today, a walking receiver refuses it and the register stops at the
     same place.
   - **Verdict:** no missing invariant is demonstrated, so no Core change or new commitment is proposed.
3. **The "proof is in the trade" ordering (S39).** The step proof is made before registration and needs nothing from
   the claim. The carry is made after it. No commitment contains itself. The cycle A46 guards against cannot arise
   here, because the claim names nothing of the proof.

## 4. A46's other clauses

| Clause | State |
|---|---|
| Offline bilateral finality unchanged | No offline file touched; no offline path reads anything of this |
| No commitment contains itself | Holds (§3.3) |
| The step proves `advance_validated` | Built for a transfer (debit) and the faucet claim at generation 1. Not built: credits from a peer's debit, offline load, unload and settlement, SoFi positions, faucet generations past 1 |
| A credit | Not built |
| Realization and anchors | Not carried (§3.1) |
| Owed signatures: bound under the statement, bounded, never a parent | Bound in `owed`; the facts node verifies at most `FX_SPX` = 2 a node; a carry owing anything is never extended (`guest.rs` 144-145) and never accepted as a head (`HeadRefused::Owes`) |
| Discharge keeps the statement and names `c_q` | The discharge states the carry's fields with `owed` zero; `proof` is still the step's digest |
| What a receiver checks | The claim read from the head's cell and that the carry names it; owed signatures (none outstanding); one proof; finality now at the cell routed from `ρ_{q−1}`. Not built: opening the debit to this receiver from `w_q` |
| Reads no earlier position | `accept_head` reads one cell; nothing earlier |
| A restore | Not built |
| Gates | None machine-checked. Tests cover the built arms only. A16 figures not yet measured |

## 5. Tested (Mac, `cores_register_extends_from_activation_through_its_faucet_claim_and_a_transfer`)

- **The head is accepted:** K_1 at position 1 and K_2 at position 2. The endpoint at 2 takes 13.4 ms, for verifying
  K_2 and reading its cell.
- **Refused by `accept_head`:**
  - a carry still owing facts;
  - a step proof;
  - another proof than the head's.
- **Refused by the cell check:**
  - another position's cell;
  - a head naming another claim than its cell holds;
  - a head extending another root.
- **Refused by the step:** Core's step at 3 offered as extending K_1.
- **Refused by the merge:** a claim of another position, and a claim naming another root, manifest, position,
  network, device or genesis.
- **Refused by the discharge:** a list missing facts, extra, reordered, or with a fact substituted.
