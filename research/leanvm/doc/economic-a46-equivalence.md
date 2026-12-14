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

This table is as of 2026-12-11. Peer credits were built later. Since 2026-12-13 (branch `feat/narrow-carry-no-bundle`),
the credit's carry checks no acceptance bundle: no C2-C6 signature, no bundle segment, no one-time-key sync. It
names the bundle by address only. That is economic safety equivalence, not exact Core acceptance equivalence; see
`narrow-carry-economic-safety.md`.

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

## 6. Positions 2 and 489 on the A16 (2026-12-11)

**The register.** Core's own:
- Its debit-vector builder, run with `DSM_REGISTER_POSITIONS=489`, gives the faucet claim at 1, the two pinned
  transfers at 2 and 3, and a transfer of 1 at each position from 4 to 489.
- Every step passed `advance_validated`. The pinned vectors are unchanged (asserted).

**The chain.** On the Mac, `measure_register chain` proved K_1 and then K_2 … K_488: 487 transfers in 508 s.

**Inputs on the phone.** For position q the phone holds only three things:
- the parent carry `k{q−1}.node`;
- position q's own step, in `step{q}.in`;
- position q's cell, in `cells{q}.in`.

Nothing of any earlier position is on the phone.

**How it was run.** RFGYB0PQ8XK (SM-A165M, 8 cores, 3.7 GB):
- build: `target-cpu=cortex-a76`, 8 threads;
- each stage in its own process, so its peak memory is its own;
- two runs a stage; both are given.

| | position 2 | position 489 |
|---|---|---|
| step (verifies the parent carry) | 418,609 cycles, 2.96 / 3.23 s, 816 MB | 418,594 cycles, 3.45 / 3.49 s, 816 MB |
| merge (after registration) | 340,622 cycles, 2.71 / 2.71 s, 664 MB | 340,618 cycles, 2.88 / 2.94 s, 665 MB |
| facts (two device signatures, successor evidence) | 1,106,524 cycles, 17.9 / 16.1 s, 1,946 / 1,969 MB | 1,106,342 cycles, 16.4 / 16.6 s, 1,968 / 1,969 MB |
| discharge | 500,557 cycles, 3.34 / 3.56 s, 827 MB | 500,548 cycles, 3.69 / 3.58 s, 827 MB |
| head proof size | 286,112 B | 286,048 B |
| a node's verification | 63–93 ms | 64–90 ms |
| **receiver: `accept_head`** (verify the head, read its cell) | **90.3–90.9 ms** (first of five 90.5), 299 MB | **90.6–91.5 ms** (first of five 94.7), 298 MB |
| receiver's storage reads | one cell, q2: the leader's opening and two later seats'. No other position | one cell, q489: the same. No other position |
| payer's storage reads | none: the parent carry and its own step | none: the same |

- **Cycles.** The step's cycles differ by 15 between the two positions. The two transfers' own bytes differ: the
  amount (0x0A0B against 1) and the nonce. No input depends on the position's history.
- **Second phone.** Position 2 on RF8Y90PX5GN gave the same figures within 5%: step 3.0–3.3 s, merge 2.7 s, facts
  17.5 s at 1.9 GB, discharge 3.7 s, receiver 90 ms.

**Against A46's gates**

| Gate | Result |
|---|---|
| Head verification the same at 2 and 489 | **Met.** 90.3–90.9 ms against 90.6–91.5 ms, with one cell's reads each and no earlier position read. It is a fixed program over a fixed-size statement, with one proof and one cell |
| A payment's proofs ≤ 4 s | **Missed by the facts node:** 16–18 s. The step, merge and discharge are each within 4 s. In sequence the four proofs take 25–27 s, of which the merge waits for registration |
| A16 ≤ 1 GB | **Missed by the facts node:** 1.95–1.97 GB. The others are 664–827 MB |

**The faucet issuance, apart.**
- Mac: position 1's ten proofs in 4.3 s. The release leaf, at 2,844,217 cycles, is 0.93 s of that, and the process
  peaks at 6.0 GB.
- A16 (RF8Y90PX5GN): the first five proofs were measured:

  | Faucet proof | A16 |
  |---|---|
  | step | 8.0 s (first in process, with setup) |
  | merge | 2.5 s |
  | authority leaf | 1.3 s |
  | authority signatures | 6.0 s |
  | device signatures and successor | 4.0 s |

  Then the phone left the network and came back without ADB, which fits a reboot. The release leaf is the likely
  cause. **Not completed on the A16, and not run again on a phone.**

## 7. The facts proof optimized, and split by obligation (2026-12-11)

**Correction to §6.** The facts figures there (16–18 s) included compiling the program, 6.5 s once per process on
the A16, because the facts stage loads no child before its timer. The step, merge and discharge figures excluded
it. Measured with the compile outside the timer, the facts proof before this work took 7.97–8.05 s at 1.97 GB.
`measure_register` now compiles before any timer.

**Profile.** Each obligation was proven alone (`measure_register profile`, `DBG_PROF=1`). Of the transfer facts
node's 1,106,524 cycles, the successor evidence took 878,728 and each device signature about 114,000. Within the
successor's:

| Successor-evidence work | cycles | note |
|---|---|---|
| BLAKE3 block loop | 201,100 | 64 cycles per block around one `blake3` instruction: a heap allocation, two branches and address arithmetic per block |
| Assembling the tip's and the evidence's cells | 155,702 | Two loops of 25 cycles a cell, for one multiply-add each |
| The cut (`fx_unit`) | 417,411 | 134 cycles a cell |

The three hashes over the operation are Core's three relations: the evidence address, the chain tip and the
operation digest. None repeats another, and no other proof hashes the operation.

**Changes, `guests/econ_final.py` only:**
- `fx_chunk16`: a whole chunk's 16 blocks unrolled, with constant flags and its cells read once.
- The successor's cut and the two cell-assembly loops fused into one loop, six cells an iteration.

The cut itself, about 110 cycles a cell, is near its floor: 128 bits in 12 range-checked windows.

| Transfer facts, A16, compile excluded | cycles | prove | peak |
|---|---|---|---|
| before | 1,106,524 | 7.97–8.05 s | 1.97 GB |
| after, one node | 677,069 | 4.66–5.27 s | 1.63 GB |
| successor alone | 449,273 | 2.59–2.76 s | 824 MB |
| one signature alone | 133,904 | 2.14–2.23 s | 841–847 MB |
| two signatures | 248,091 | 3.24–3.64 s | 1.42 GB |

Memory follows the BLAKE3 table's padded height. Each signature adds about 10,000 rows, so two signatures in one
node cross 16,384 rows.

**Split along the obligations, for the unchanged discharge.**
- **The owed list** is `[S2, S1, F_succ]`. The facts node already takes child lists plus its own signatures, so no
  program change is needed:

  | Node | Proves |
  |---|---|
  | A | `[S2]` |
  | B | A's list and S1 |
  | S | `[F_succ]` |
  | join | B's list and S's |

- **The discharge is unchanged.**
- **Tested:** in the progression, the join discharges to the identical K_2 statement, and a facts list missing
  `F_succ` is refused. The earlier refusals (missing, extra, reordered or substituted facts, and authority
  inheritance) still pass.

**Positions 2 and 489, one clean paired pass.**
- Phone: RFGYB0PQ8XK. The chain was re-proved with the new program: K_2 … K_488 in 401 s on the Mac.
- Every stage ran in its own process, 2 then 489 back to back. Every node's verification was 88–89 ms throughout.

| | position 2 | position 489 |
|---|---|---|
| step | 3.22 s, 816 MB | 3.36 s, 816 MB |
| merge | 2.71 s, 664 MB | 2.61 s, 665 MB |
| **one facts node** | 5.27 s, 1,631 MB | 5.00 s, 1,631 MB |
| discharge (from it) | 4.19 s, 827 MB | 3.31 s, 826 MB |
| **split: A** | 2.22 s, 841 MB | 2.23 s, 847 MB |
| **split: B** | 3.35 s, 969 MB | 3.47 s, 970 MB |
| **split: S** | 2.74 s, 824 MB | 2.59 s, 824 MB |
| **split: join** | 3.08 s, 826 MB | 3.08 s, 825 MB |
| discharge (from the join) | 3.28 s, 827 MB | 3.23 s, 827 MB |
| receiver `accept_head` | 89.8–95.2 ms | 90.0–91.2 ms |
| **payment proving, in sequence, one facts node** | **15.4 s** (largest proof 5.27 s, 1.63 GB) | **14.3 s** (5.00 s, 1.63 GB) |
| **payment proving, in sequence, split** | **20.6 s** (largest 3.35 s, 969 MB) | **20.6 s** (3.47 s, 970 MB) |

What the figures show:
- **Before this work,** with the compile excluded, a payment's four proofs took about 17.3 s.
- **With the split,** every proof is within 4 s and 1 GiB (peaks are MiB from `getrusage`; B's 970 MiB is
  1.02 × 10⁹ bytes, see §8). Payment proving takes 6 s longer than with one facts
  node, because each join verifies its children. Running S beside A and B would cut that, but needs 1.8 GB at once.
- **History.** The step and merge take the claim's bytes, not its finality, so all of a payment's proofs can run
  while the claim is being registered.
- **Not counted above:** the 6.5 s program compile, once per process.

**Measurement conditions.** On both A16s `system_server` used about two-thirds of a core throughout. In stretches
the phone ran every stage 1.5–2× slower, verification included, at both positions alike. The earlier paired runs
taken in those stretches showed 2 and 489 equal within noise. The table above is the pass in which every
verification ran at its clean 88–89 ms.

**The faucet.** It shares `fx_chunks`, so its release leaf fell from 2,844,217 to 2,282,118 cycles without any
faucet work. It has not been run on a phone again.

## 8. No join proof, one compile, one process (2026-12-11)

The owner chose the split and asked for three things: optimize the joining proofs, compile the program once, and
overlap proving with claim registration. Keep the layout deterministic. No runtime fallback, no Core change, no
cryptographic obligation relaxed.

**The discharge against the 4 s gate.**
- The 4.2 s figure was the discharge from the one-node layout (494,739 cycles), which ran 3.3–4.2 s.
- The split's discharge, five runs at each position: 3.16–3.24 s, all ten under 4 s.
- In the phone's slow stretches (§7) every proof ran up to 5.7 s. Those stretches are outside the gate's figures.

**The join removed, not optimized.**
- The join (492,395 cycles) was almost all the verification of its two children. On the Mac, `DBG_PROF`:
  opening queries 131,456; level residual 42,176; Keccak layers 38,764; Merkle paths 20,045. That is recursion
  verifier work, and none of it repeats.
- The join existed only because of order. A transfer owed `[S2, S1, F_succ]`, and a facts node lists its child's
  facts before its own. So the successor's fact, proven alone, could only come in through a node that takes two
  children.
- A transfer now owes `[F_succ, S2, S1]`. That is the same three facts, in the order its facts proofs make them.
  Where the authority is owed, its three facts still come first. The faucet's order is unchanged.
  - The change is in the merge program (`guests/econ_final.py`) and its Rust reference (`owed_facts`).
  - The facts and discharge programs are unchanged.

  | Proof | Proves | Cycles |
  |---|---|---|
  | S | `[F_succ]` | 449,273 |
  | N2 | S's list, and S2 | 370,732 |
  | N3 | N2's list, and S1 | 371,511 |
  | discharge | carry + N3, unchanged | 489,903 |

- **Before this:** one signature and the successor in one node, to save a proof, measured 4.26–4.28 s and
  1,107 MiB on the A16. That is over both gates, so it is not used.
- **Tested (progression):**
  - N3 discharges to K_2.
  - The discharge refuses N2's list (short of S1).
  - It refuses S's list alone.
  - It refuses the same three facts in the one-node order (signatures first).
  - The earlier refusals all still pass: K_1's missing, extra, reordered and substituted facts, and authority
    inheritance.
  - `vault_step` (69 tests) and the aggregation filters of §5 pass. Three asserts on the old order were updated
    to the new one.

**Compiled once.**
- `guest_of` searched for the program's size starting at 2^19. The program is 2^20, so every process compiled it
  twice.
- The search now starts at 2^20.
  - A16: 3.65 s, was 6.5 s.
  - Mac: 0.76 s, was 1.27 s (0.50 s compile, 0.26 s bytecode commitment).
- `measure_register payment` proves a payer's six proofs in one process after one compile.
- **A shipped precompiled program** would save the 3.65 s. `isa`'s `CompiledProgram` (ops, hints, frames) has no
  serialization yet. This is an option, not built.

**Overlap with registration.**
- None of the six proofs waits for the claim to be Final:
  - the step, S, N2 and N3 need only the payer's evidence;
  - the merge needs the claim's bytes;
  - the discharge needs the two proofs before it.
- Finality is read once, by the receiver (`accept_head`).
- So a payer can prove the whole payment while the claim registers. Running that overlap in the wallet is SDK
  work, which is the cutover (P6) and not authorized. Here it is measured as sequential proving.

**Positions 2 and 489 on the A16 (RFGYB0PQ8XK).**
- The chain was re-proved with the new merge program: K_2 … K_488 in 544 s on the Mac.
- Stages ran one process each, 2 then 489 back to back, then the one-process payment twice at each position.
- Every verification ran at 88–90 ms (S, 58 ms).
- Peaks are MiB from `getrusage`.

| | position 2 | position 489 |
|---|---|---|
| step | 3.04 s, 816 MiB | 3.08 s, 816 MiB |
| merge | 2.59 s, 664 MiB | 2.67 s, 664 MiB |
| facts S | 2.58 s, 824 MiB | 2.54 s, 824 MiB |
| facts N2 | 3.31 s, 970 MiB | 3.19 s, 970 MiB |
| facts N3 | 3.45 s, 1,006 MiB | 3.25 s, 970 MiB |
| discharge | 3.28 s, 827 MiB | 3.23 s, 827 MiB |
| receiver `accept_head` | 90.2–91.7 ms, 298 MiB | 89.3–90.2 ms, 298 MiB |
| **payment, one process, six proofs** | **18.64 s, 18.61 s** (peak 1,008 MiB) | **18.34 s, 18.37 s** (peak 973 MiB) |
| program compile, once | 3.65 s | 3.65 s |

**Against the gates.**
- **Time.** Every proof is under 4 s. The largest is N3 at position 2, at 3.45 s.
- **Memory.** It depends on what "1 GB" means:
  - Every proof is under 1 GiB (1,024 MiB).
  - Against 10⁹ bytes, N2 and N3 are over: N2's 970 MiB is 1.02 × 10⁹ bytes, and N3's 1,006 MiB at position 2
    is 1.05 × 10⁹. This was also true of B in §7.
  - N3 at position 2 is heavier than at 489. Its proof is 300,768 bytes against 290,256: a table of that
    instance pads to the next height.
  - If the gate is 10⁹ bytes, the signature nodes are over it. That is reported as missed.
- **Payment.** 18.3–18.6 s in sequence, with the compile done once before it:
  - 2.0–2.3 s less than the split with a join (20.6 s);
  - 3.0–4.0 s more than the one-node layout (14.3–15.4 s), whose facts proof needs 1.63 GB.
- **History.** The two positions are equal within noise, in every proof and at the receiver.

## 9. Prover memory under 10⁹ bytes (2026-12-11)

The owner set the gate at exactly 1,000,000,000 bytes, which is 953.7 MiB, aiming for 900 MiB. The six-proof layout
stays. The task was to cut allocations and buffer lifetimes, with no change to the cryptographic obligations, Core
or the proof structure.

**Where the memory went.**
- `measure_register` counts every heap allocation and reports each prover stage's heap at entry, at its peak and
  at exit, with `MEMPROF=1`.
- Profile of N3 at position 2, on the Mac with eight threads (heap):

  | Held | MiB |
  |---|---|
  | The compiled program, resident before any proof | 203 |
  | of which the stacked bytecode table (16 slots × 2^20 words; slots 0–2 all zero) | 128 |
  | of which instructions, hints, line table, the verifier's bytecode | 75 |
  | Peak: the BLAKE3 (Flock) reduction, its three folded tables plus the first fold's scratch | 1,019 |
  | Second peak: the bus GKR, its leaves and levels | 992 |

**Two changes.**
1. **The stacked bytecode is no longer kept** (`isa::Program`).
   - Every word of it is a function of one instruction. So the prover reads an instruction's tuple when it needs
     it (`bytecode_slots`), in three places:
     - the bus leaves, eight rows at a time;
     - the bytecode's share, an eq sum over the instructions;
     - the node's deferred bytecode claims, in one accumulating pass each.
   - The whole table is built only at the program's construction, for its Fiat-Shamir IV and the verifier's form,
     and is then dropped.
   - Resident heap before a proof: 76 MiB, was 204.
2. **The BLAKE3 tables are stored one fold later on ARM** (`flock::zerocheck::PAIR_PASSES`, 0 → 1 without GFNI).
   - The first two rounds are folded straight from the packed bits, as x86 with GFNI already did. The tables are
     then stored at a quarter of the size.
   - The round messages are the same, so the transcript is the same.
   - The stage's peak, before change 1 is counted: 803 MiB, was 1,019.

**Proofs unchanged.**
- The prover is deterministic. All twelve proofs (step, merge, S, N2, N3 and discharge, at positions 2 and 489),
  re-proved after the changes, are byte-identical to the proofs before them.
- Tests: `isa`, the stable prover (lib and integration), Flock (44, its round paths checked against naive
  references), `vault_step` (69), and the aggregation filters of §5. The latter include the progression and the
  bytecode-evaluation test, which runs the deferred passes at nonzero points.
- The experimental prover does not compile, before or after these changes: it has no BLAKE3 instruction. Its one
  call site was updated to the new signature.

**A16 (RFGYB0PQ8XK), positions 2 and 489.**
- Peaks are `getrusage` RSS in MiB; in bytes, × 1.048576 × 10⁶.
- The new binary also carries the counting allocator, so its times include that overhead.

| | position 2 | position 489 |
|---|---|---|
| step | 3.05 s, 712 MiB | 3.10 s, 712 MiB |
| merge | 2.66 s, 560 MiB | 2.71 s, 561 MiB |
| facts S | 2.57 s, 720 MiB | 2.52 s, 720 MiB |
| facts N2 | 3.31 s, 798 MiB | 3.22 s, 798 MiB |
| facts N3 | 3.49 s, **871 MiB** (9.13 × 10⁸ B) | 3.27 s, 798 MiB |
| discharge | 3.31 s, 723 MiB | 3.31 s, 723 MiB |
| receiver `accept_head` | 89.7–90.3 ms, 298 MiB | 89.9–90.3 ms, 298 MiB |
| **payment, one process, six proofs** | **18.84 s, 18.90 s; peak 875 MiB** (9.17 × 10⁸ B) | **18.62 s, 18.72 s; peak 802 MiB** |
| the same, previous binary, alternated | 18.66 s, 18.74 s; peak 1,009 MiB | 18.48 s, 18.45 s; peak 973 MiB |

**Against the gate.**
- **Memory.**
  - Every proof and the whole one-process payment are under 10⁹ bytes, and under the 900 MiB aim.
  - The largest is 875 MiB, which is 9.17 × 10⁸ bytes: 78 MiB of headroom to the gate.
- **Time.**
  - Every proof is under 4 s. The largest is N3 at position 2, at 3.49 s.
  - The payment takes 0.15–0.27 s longer than with the previous binary, measured alternately: about 1%.
  - A first version built the table for the deferred claims instead of accumulating. It cost 0.9 s a payment, and
    was replaced.
- **History.** Unchanged: the two positions agree within noise, and the receiver reads one cell.

**The figures are peak process RSS, not the heap.**
- The phone's `peak_mb` is `getrusage`'s `ru_maxrss`: the kernel's high-water mark of the process's resident set.
  It is not the tracked heap.
- Checked three ways on the A16, during the one-process payment.
- The payment took about 21 s in these runs, because the outside poller shares the CPU. The timings in the table
  above stand.

| Payment | Kernel VmHWM, read inside the process at the end | Max VmRSS, polled from outside every 20 ms | Tracked heap peak |
|---|---|---|---|
| position 2 | 895,548 kB = 874.6 MiB = **9.17 × 10⁸ bytes** | 870 MiB | 865 MiB |
| position 489 | 820,888 kB = 801.6 MiB = 8.41 × 10⁸ bytes | 801 MiB | 791 MiB |
| position 2, previous binary | 1,032,576 kB = 1,008 MiB = 1.06 × 10⁹ bytes | 1,008 MiB | not counted |

- `peak_mb` equals VmHWM. The resident set includes about 5 MB of mapped binary (RssFile) above the heap.
- The outside poll comes within 5 MiB of VmHWM; it samples, so it can miss the exact moment.

## 10. The history commitment: MMR against a fixed-depth tree (2026-12-11)

The owner, 2026-12-11: "Yes, add the authenticated history commitment. Without it, a receiver cannot establish that
its previously accepted head is an ancestor of a newer head across an arbitrary gap without walking the history." The
owner also asked: "Benchmark an append-only Merkle accumulator against a fixed-depth sparse Merkle tree before
selecting the implementation."

**Built:**
- Both accumulators, in `crates/vault_step/src/history.rs` (the reference) and `guests/history.py` (one append,
  proven). The leaf, node and root are the same in both.
- **Leaf:** BLAKE3(tag ‖ 0 ‖ N ‖ G ‖ DevID ‖ position cell ‖ claim ‖ root), 192 bytes. Each leaf binds the register,
  the position, the claim accepted at it and the economic root after it.
- **Node:** one compression flagged PARENT.
- **MMR root:** (bag ‖ count) flagged PARENT | ROOT.
- **MMR:** the peaks over positions 1 … q − 1 are hinted, checked against the root before, merged with the new leaf
  and bagged again.
- **Fixed tree:** depth 32, leaf q. The leaf is shown empty under the root before, and the same 32 siblings give the
  root after.
- The position's 32 binary digits are hinted, pinned Boolean, and rebuild the position cell. So both trees take
  positions below 2³².

**Tests** (Mac, all passing):
- 5 reference tests: every position is an ancestor of every later head (to 70 positions), and a changed entry,
  witness or position fails.
- The program under both accumulators at positions 1, 2, 3, 4, 7, 8, 63, 64, 255 and 489, giving the reference's
  root.
- Each of these is refused, by the prover and by both forging tactics: another root before, another root after, a
  changed peak or sibling, another position's digits, a digit that is not Boolean, the entry of another position.
  The fixed tree also refuses writing a leaf already written.

**One append, standalone** (`measure history-mmr|history-fixed <runs> <q>`). The history before is synthetic, which
is all the program sees. A16 times are runs 3–4 of 5.

| Position | MMR compressions | MMR cycles | MMR on the A16 | Fixed compressions | Fixed cycles | Fixed on the A16 |
|---|---|---|---|---|---|---|
| 2 | 7 | 1,012 | 190–209 ms, 18 MiB | 68 | 3,705 | 242–256 ms, 22 MiB |
| 489 | 15 | 1,376 | 182–214 ms | 68 | 3,705 | 278–284 ms |
| 2²⁰ | 45 | 2,741 | 207–263 ms | 68 | 3,705 | 243–248 ms |
| 2³¹ − 1 | 65 | 3,651 | 289–326 ms | 68 | 3,705 | 248–259 ms |

These standalone times are mostly the prover's fixed overhead. The append belongs in the merge, which sees the claim
accepted at q. The merge today runs 340,626 cycles, padded to 2¹⁹, and every table is padded to a power of two:

| Table (merge, position 489) | Rows today | + MMR, worst | + fixed | Padded to |
|---|---|---|---|---|
| 0 | 71,667 | +156 | +415 | 131,072 |
| 1 | 117,409 | +793 | +850 | 131,072 |
| 2 | 53,115 | +1,066 | +811 | 65,536 |
| 3 | 74,894 | +1,165 | +1,294 | 131,072 |
| 4 | 15,972 | **+406 → 16,378** | +267 → 16,239 | 16,384 |
| BLAKE3 | 871 | +65 | +68 | 1,024 |

Neither accumulator moves a table past its power of two, so neither should add measurable proving time to the merge.
The MMR's worst case leaves table 4 six rows short of doubling; the fixed tree leaves 145.

**What a receiver checks** (`measure history-witness`): the witness for a kept position under a newer head.

| Head | Kept | MMR witness | MMR check, A16 | Fixed witness | Fixed check, A16 |
|---|---|---|---|---|---|
| 2 | 1 | 40 bytes | 3.2–3.4 µs | 1,024 bytes | 9.7 µs |
| 489 | 1 / 244 / 488 | 424 / 424 / 264 bytes | 5.0–6.3 µs | 1,024 bytes | 9.7–9.8 µs |
| 2²⁰ | 1 / middle / last | 648 bytes | 7.8 µs | 1,024 bytes | 9.7 µs |

**Chosen: the fixed-depth tree.**
- **The P5 head gate.** It asks that verifying a head cost the same requests and bytes for a 2-position and a
  489-position payer. The fixed tree's witness and check are identical at every position. The MMR's grow with log₂ q.
- **Proving.** The fixed tree's merge cost is one constant. The MMR's varies with the position's digits, and its
  worst case leaves 6 rows of headroom in one table.
- **Simplicity.** The fixed tree is straight-line: the same 64 compressions at every position. The MMR takes one of
  four branches at each of 32 levels.
- **The same bound.** As built, both take positions below 2³². That is a limit of the proof, not of Core: a merge
  refuses position 2³² and above, with no fallback.
  - A depth of 64 would remove it, at 132 compressions. That would put table 4 past 16,384.
  - At one position a second, a register reaches 2³² after 136 years.

Next: the fixed tree's append in the merge, the root in the carry statement, and the step carrying its parent's root.

## 11. The history root in the proofs, and the receiver's forward check (2026-12-11)

**Built** (commit 06a1cb603):
- **Statement.** The history root is the 17th digest of the economic statement, cells 34–35.
  - A step names its parent carry's root, or the empty tree's root at the first step.
  - A carry names the root with its own position written.
  - A discharge copies it. A facts statement holds zero.
- **The merge** (`ef_carry`) writes leaf q from the step's register, the position, the claim's entry digest and the
  step's root after.
  - Leaf q must be empty under the step's root before, shown by 32 hinted siblings (`EconomicMerge::history`).
  - Missing or wrong siblings fail the merge. There is no other path.
- **The receiver** (`endpoint::accept_head_from`). Given the payer's state it kept and a newer head:
  1. `accept_head`: the proof, and the head's cell read Final.
  2. The head must be of the same register.
  3. The head must not be behind the kept position.
  4. At the kept position, the head must be the kept state.
  5. Past it, the kept entry (register, position, claim, root after) must be a leaf of the head's history root, by
     the payer's 32-sibling witness.

  A missing witness is `NoAncestry`; a wrong or short one is `NotAnAncestor`. Nothing between the two positions is
  read.
- **The payer** keeps a witness current with `history::advance_witness`. Each append changes one sibling of a kept
  path, folded from the new leaf by the siblings the append already uses. It was tested against a rebuilt tree at
  every append from 2 to 300.

**Tests**, all passing:
- `vault_step`: every suite. The merge's history test refuses each of these:
  - a changed sibling;
  - a step naming another history root;
  - a leaf already written;
  - a carry stating another root;
  - a merge with no witness.
- `claims`: both tests. The test listing mark 4 as no kind's had been failing since the Facts kind took mark 4
  (104dc08d8); it now uses 5.
- `aggregation` progression: the first step names the empty history, and K_1 and K_2 hold the prover's tree. A merge
  given position 1's siblings for position 2 is refused.
- The receiver accepts K_2 from a kept K_1 and refuses each of these:
  - no witness;
  - a changed witness;
  - a short witness;
  - another kept claim;
  - another kept root;
  - another register;
  - K_1 after a kept K_2;
  - another state at the kept position.
- The other targeted node tests (merge, facts, leaves, bytecode, the economic step) also pass.

**Measured on the A16** (RFGYB0PQ8XK, `measure_register`, two runs each).
- **The chain.** The 489-position chain was re-proved on the desktop with the new layout. Every K_q's history root
  equals the prover's tree. Exit 0, 556 s.

| | Position 2 | Position 489 | Gate |
|---|---|---|---|
| Slowest single proof | N3, 3.38 s | N2, 3.73 s | 4 s |
| Merge (the history append) | 2.67–2.69 s, 344,303 cycles | 2.68 s, 344,305 cycles | 4 s |
| Six proofs in sequence | 18.6–18.8 s | 19.4 s | (none) |
| Peak process RSS (kernel VmHWM) | 896,456 kB = 917,970,944 B | 821,044 kB = 840,749,056 B | 10⁹ B |

- **Merge rows.** [72086, 118256, 53908, 76187, 16233, 6695, 938]. Every table stays in its power of two.
- **The receiver.** Taking K_489 from a kept K_1 or K_2 (`accept-from`, five runs each) costs about the same as a
  plain accept: 89.7–91.0 ms in all, against a plain accept of 89.5–90.0 ms.
  - The ancestry check itself is 9.8–10.2 µs, with one outlier at 18.8 µs.
  - The witness is 1,024 bytes at any distance.
  - The payer's witness for K_1 and for K_2 was advanced from K_488 to K_489 on the phone with `advance_witness`,
    from K_489's leaf and the siblings of its append.
- **Logs.** `a16-hist-payment2.log`, `a16-hist-payment489.log` and `a16-hist-accept489.log` in the session
  scratchpad.
