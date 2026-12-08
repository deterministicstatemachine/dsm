---
title: DSM Storage Node Specification
document_role: engineering-source
status: accepted by the owner on 2026-09-22; items marked Open remain undecided
supersedes: .github/instructions/storagenodes.instructions.md (Envelope v3, Schema 2.4.0, 27 Oct 2025)
---

# DSM Storage Node Specification

<!-- spec-section: STOR-PREAMBLE -->
## Read this first

A storage node is bytes in, bytes out. It holds no key, signs nothing, and decides nothing. The reader checks every byte a node returns against its hash and the signatures it carries, and every fact the protocol draws from storage is derived by the verifier from raw reads.

This document is the single statement of the storage contract. It refines the storage rules of `DSM_High_Level_Explainer.md` (§9, §11, §80) and states the contract that `SoFi_Settlement_Specification.md` (Part II) and `dBTC_Native_Specification.md` (§24) rely on. It adds what those documents leave open: how a storage set survives the replacement or loss of a member without changing the meaning of any historical cell.

### Authority

- `DSM_High_Level_Explainer.md` governs. This document refines it and must not silently redefine it.
- This document does not redefine SoFi or dBTC. Where it appears to conflict with either, the conflict is listed in §23 for the owner to resolve before code changes.
- `.github/instructions/storagenodes.instructions.md` is superseded. Its mechanisms that are compatible with the corpus are adopted here and marked as such; the rest are listed in §23.2 as not adopted.

### Status markers

Every rule carries one of these:

| Marker | Meaning |
|---|---|
| **Imported** | Restates a rule already normative in DSM, SoFi or dBTC. The citation governs. |
| **Owner decision** | Decided by the owner (2026-09-22). Normative. |
| **Adopted** | Taken from the superseded October 2025 storage specification, compatible with the corpus. Normative. |
| **Open** | A decision this document needs and does not make. |

### Normative words

MUST and MUST NOT state requirements an implementation cannot relax. SHOULD states a requirement that may be departed from only with a written reason. MAY states a permission. Statements without these words are explanatory unless labelled Rule, Invariant, Property or Proof Obligation.

### Notation

| Symbol | Meaning |
|---|---|
| `H(tag; x)` | Domain-separated BLAKE3, as in SoFi §1.4. |
| `S` | A committed storage set: five member ids, sorted by raw bytes (SoFi §6). |
| `r` | A role: one member id of a committed set (§11). |
| `op(r)` | The operator currently bound to role `r` (§12). |
| `K` | A cell key, derived by Core from committed state. |
| `L(K)` | The leader of `K`: `FisherYates(s, S)[0]` (SoFi §7). |
| `Final(K, x)` | The finality rule of SoFi §8. |
| `Reg` | The active operator registry (§13). |

---

## Part I — Role and fault model

<!-- spec-section: STOR-001 -->
### 1 What a storage node is

**Rule (Imported: DSM §11; SoFi §2, Part II, §12)**

1. A node MUST hold no protocol key and MUST sign no protocol object. A transport key that authenticates the node's endpoint (its TLS server key) certifies nothing a verifier relies on as a protocol fact, and is permitted (Owner decision, 2026-10-28).
2. A node MUST NOT validate a protocol rule, evaluate a guard, compute a balance, compute a leader, compare one value with another, or decide whether a transition is valid.
3. Economic and protocol payloads MUST be opaque to the node apart from content addressing. The node MUST NOT vary what it stores by what a payload would parse as.
4. No protocol-relevant path in the node MAY read a clock. Ordering inside the node uses logical ticks. Transport liveness is not a protocol path: the node MAY use timers to bound how long a connection may sit with no request in flight, how slowly a request body may arrive, and how long a response may wait to be written, and to close the connection or answer the request that passes such a bound (Owner decision, 2026-10-16). No such timer decides validity, ordering, finality, retention or what is stored, and a connection or request it ends changes nothing, as an unreachable node changes nothing.
5. Inter-node gossip is state synchronisation only. There is no leader election, no Raft, no Paxos, and no vote between nodes.

> **Owner decision, 2026-10-28 — transport keys, not protocol keys.** On 2026-10-28 the owner adopted one set of rulings on the storage decisions recorded in CONFORMANCE §6.101, relayed into the session and confirmed in the owner's words "No more beating around the … bush." (DSM Amendment A21.) Its words: "Transport keys permitted, protocol-signing keys prohibited. Build the CI gate. TLS authenticates endpoints; nodes never sign DSM protocol objects." A node serves TLS with a key that authenticates its endpoint to set-mates and devices, which pin the set's CA and the member's name; that authentication is what keeps a network attacker's bytes out of a mirror (§22 obligation 8). The node holds no protocol signing key and has no protocol signing path, and the build refuses one (the gate is `dsm_storage_node`'s `no_protocol_signing` test).

> **Owner decision, 2026-11-05 — each operator's own certificate.** The owner's words, on the five people who run the public beta nodes: "It's their own accounts. It's up to them." and "It's theirs. They're setting it up, so it's their own certificate." So a storage set has no shared CA. Each member's operator holds a CA of its own, and that CA issues the certificate the member serves. Set-mates and devices pin each member to the CA named for that member, together with the member's name: a certificate from another member's CA is refused, so no member can stand in for another. This replaces "the set's CA" in the 2026-10-28 decision above, whose transport-key and no-protocol-signing rulings stand unchanged.

**Rule — the layer test (Imported: SoFi §2.2)**

Every addition to the node answers one question before it is written: does storage need to know what this means? If yes, the addition is in the wrong layer.

<!-- spec-section: STOR-002 -->
### 2 What a node never does

**Rule (Imported: dBTC Requirement 24.1; DSM §64 "Storage, again")**

A node MUST NOT decide who owns an asset, validate a burn as an economic authority, possess a mint key, possess a plaintext reusable Bitcoin vault key, sign a Bitcoin exit, convert an invalid DSM transition into a valid one, or choose a successor on behalf of the protocol. A malicious or unavailable node may degrade availability. It MUST NOT gain authority from the bytes it stores.

<!-- spec-section: STOR-003 -->
### 3 Fault model

**Rule (Imported: SoFi §5.1; DSM §11, §80.11)**

1. A node may crash and may omit messages.
2. A node never equivocates, never alters content it holds, never reorders what it holds for a key, and never permanently loses stored bytes, including across restart, restoration, and storage migration.
3. Restoring a node from a snapshot that predates a value it held is a safety violation, not an availability event.
4. Misresponses about immutable objects are detectable by hash and affect availability only.
5. A store that falls outside this model fails closed.

**Rule — safety and liveness (Imported: DSM §80)**

Failure to reach a cell's leader, or two further seats of its route, is a liveness failure: the cell waits. Violation of durable memory is a safety failure.

**Rule — the fault model binds roles (Owner decision)**

Items 2 and 3 bind a *role* (§11), not a machine. A role's memory survives the machine that serves it through handover (§12.5). The loss of every copy of a role's memory is handled by §12.6, never by treating a new machine's empty memory as the role's history.

<!-- spec-section: STOR-004 -->
### 4 What storage facts are

**Rule (Imported: SoFi §13, §2.3)**

Core derives exactly three storage facts from raw reads: `LeaderHeld(K, x)`, `Final(K, x)`, and `Stored(o)`, with `LeaderHeld` and `Final` defined by route chains (§9). It uses nothing else from storage, except that the loss rule (§12.6) also reads `Preserved` (§9). Registered is not Validated, and a storage fact implies nothing about semantic validity.

**Rule — nothing negative is recorded (Owner decision; DSM Amendment A1)**

A storage fact is either established from the reads in hand or not established, and a fact that is not established is never read as its negation. A verifier records nothing for a presentation it does not accept. Nothing a node returns is a verdict.

---

## Part II — Objects and operations

<!-- spec-section: STOR-005 -->
### 5 Immutable objects

**Rule (Imported: DSM §11; SoFi §10)**

1. A payload `P` in namespace `N` is stored at `addr = H(DSM/storage-object ∥ N ∥ H(N ∥ P))`, computed by the node from the input.
2. A caller-supplied address is checked against the computed one and never used as the key.
3. There is no update path and no overwrite path. The path is absent, not a path that refuses.
4. Replaying identical bytes re-acknowledges. Different bytes at the same address are reported as corruption.
5. On read, the node recomputes the address before serving. The client re-hashes regardless.
6. `Stored(o)` holds when three members of `S` return the exact bytes of `o`.
7. **Every member is written at once (SoFi Amendment S43; owner, 2026-12-07, superseding the direction of 2026-11-15).** A writer puts an object at every member at the same time, each put marked as a set-mate's copy, so each member stores it alone and passes it on to no one. A member takes the copy by the same address check as any put (rule 2), and answers that it took it only once it has stored it. For a trade's objects, the producer takes three members' answers as `Stored` (SoFi Amendment S42). Every reader still decides `Stored` from the members' bytes (rule 6), so a member whose answer is untrue costs availability only. A put not marked as a copy is still stored and copied to each set-mate before the member answers, at the endpoint its own configuration names, each copy bounded in time and in copies in flight. This is state synchronisation (§1 rule 5): the member decides nothing, and a copy is checked by its hash alone.

<!-- spec-section: STOR-006 -->
### 6 Keyed cells

**Rule (Imported: SoFi §8, §12; DSM §11)**

1. Put at a key stores the bytes a writer sends for that key after everything already held there.
2. Get returns what is held at the key in the order it arrived, a page at a time (Owner decision, 2026-10-16). A get names the arrival index it reads from, the first entry when it names none. Its page holds the entries from that index on, in arrival order, for at most the cell-value cap (the largest entry a member takes at a key) in value bytes and at most a fixed number of entries, and always at least the first of them, so no entry is left out of every page. The page names the arrival index the next page starts at, or that it reaches the last entry held. Reading every page returns everything held at the key, or that it holds none. A page also states where the cell ends when the member read it (SoFi Amendment S45; owner, 2026-12-08): the cycle of the member's latest ByteCommit, the arrival index of the cell's last entry that ByteCommit commits, and the arrival index of the last entry held, each 0 when there is none. A page read from past the last entry is empty and still states them. They are numbers only and decide nothing: a reader takes the ByteCommit from a mirror and the entry from the member's proof under it (§14), and uses the numbers to ask for neither in a request of its own.
3. No member replaces or compares anything held at a key. A member refuses a write only on the one owner check below, one addressed to an account that has not met the spend-gate (§16, §17), or one in `DSM/wallet-backup/v1`, the namespace of the wallet backup cells of before 2026-11-23, which takes no write any more (rule 7; owner, 2026-11-23: "adjust the code after that so that there's no longer that spot"). A write that names a part the member does not hold is not refused for what it is: the member answers that it lacks the part, and takes the write once it holds it (rule 8).
4. Any party MAY carry bytes to members not yet reached.
5. A put to a keyed cell returns the entry's **arrival record**: the member id, the key, the entry's per-key arrival index, and the member's running hash for that key after the entry (§14). The record is bytes, not a signature. It becomes checkable when the member's ByteCommit that commits it closes (Owner decision, 2026-09-22).
6. A cell one party pays for is theirs (owner, 2026-11-19; DSM Amendment A41): "If they're renting it, no one else should be able to write to it.", "Everything that they pay for should be that way. It's theirs. It's not someone else's." Such a cell's address is its route bound to its owner's **cell lock**, `H(DSM/owned-cell/v1 ‖ route ‖ lock)`, the key the owner's directory entry publishes; a device's own directory cell is bound to the device id. A put to such a cell carries the owner's proof (`OwnedCellWriteV1`: the route, the lock and the lock's signature over the namespace, the address and the value's entry digest; or, at a directory cell, `DirectoryCellWriteV1`: the genesis, the AK and AttA whose hash is the device id, and the AK's signature), and a member keeps it only when the address is the route bound to the key the proof carries (at a directory cell, the directory key of the genesis and the device id those keys hash to) and that key signed this write. The check is the protocol's code, the same on every member, with no setting, no list of owners and no state: the member reads public keys, the address and the value's digest, never what the value means, and signs nothing (§1 rule 1). A single put carries no proof, so a member refuses it at such a cell; an owned cell is written in a batch. Which namespaces hold owned cells is fixed in the protocol (`dsm::owned_cell::ownership`): recovery's cells and the device directory today. The economic register is the trader's as well, and anyone delivers to it (owner, 2026-11-19: "only the owner authorizes the economic transition, but anyone may deliver its authenticated proof"; "Trader authorizes the claim, anyone can relay it"). Its cell stays at `K_root(G, DevID, q)`, with no lock in the address and no directory read to find it, so a rotated key never makes a second valid location; a write carries no proof, and a member keeps it only when the value is a route entry for that namespace and key whose claim the trader authorized: a signed claim whose AK and AttA hash to the DevID it names, whose AK signed it, and whose genesis, DevID and position derive the key. Here the member decodes a value, the claim's signed envelope, and reads no economic state from it. A relayer delivers those bytes unchanged and holds none of the trader's keys (SoFi S20, S25). An application cell (DSM Amendment A35) is its committed writer set's, and anyone delivers to it in the same way (owner, 2026-11-20: "the fulfillment cell and application cells still need the same kind of write protection. Add that without breaking any legitimate multi-party protocol steps."): its address is unchanged, a write carries no proof, and a member keeps it only when the value is a route entry for that namespace and key carrying a write whose application, writer set and name derive the key and which one writer of that set signed. A trader's fulfillment cell `K_ful(q)` is the trader's, and anyone delivers to it (SoFi S20); a write there carries the trader's 32-byte genesis as its proof, a public hint since `F` carries none (owner, 2026-11-20: "The storage node should recompute the cell address from the provided genesis, device ID, and position, then verify the trader's signature and its binding. The genesis is a public hint, not a secret."), and a member keeps it only when the value is a route entry for that namespace and key carrying an `F` whose key and AttA derive a device that, with that genesis and `F`'s position, derives the key, and which verifies under its own key. A single put carries no proof, so a member refuses one there. An offline account's origin cell (DSM Amendment A39) is the account's, and anyone holding a step delivers it (owner, 2026-11-21: "sure protect them"): a write carries no proof, and a member keeps it only when the value is a route entry for that namespace and key carrying a step the account's board signed from the cell's root, or the departure of a boundary leaving it. These four are the only cells where the member decodes a value, and it decodes only the signed object it checks. A cell several parties write by protocol carries no proof and is read under §9's first recognized value; a signed object there still carries its signer's authority, and a derived object is recomputed by whoever reads it.
7. **A device's one backup slot** (DSM Amendment A40; owner, 2026-11-23: "There only should be one backup per phone, per device, basically, and of course, there's the full history for the mirroring", "It should replace it. It should be a separate thing, and yes, it needs the key to do such a thing", "incomplete backups should still be written over"). A slot is not a cell: it is the one thing a member writes over. Its address is `S = H(DSM/wallet-backup/slot/v1 ‖ route ‖ lock)`, the device's secret route bound to its cell lock (rule 6). A write starts with a start (`BackupSlotStartV1`: the route, the lock, a generation `g` and the digest `H(DSM/wallet-backup/part/v1 ‖ part)` of every part, at most 64, with the lock's signature over `H(DSM/wallet-backup/slot-write/v1 ‖ S ‖ g ‖ parts ‖ digests)`), and a member takes it only when `S` is the route bound to the lock it carries and that lock signed exactly this (`dsm::wallet_backup::admit_start`), and only when `g` is higher than every generation the slot took, so a start replayed is refused. A member then takes a part only as the digest its start names. It holds one whole backup per slot and at most one being written: a new start replaces the one being written, whose parts it deletes, and the one being written replaces the whole one the moment the member holds its every part, and the whole one's parts are deleted. A read of a slot returns the whole backup's generation and digests and the highest generation taken; a read of a part returns it only from the whole backup. As at rule 6, the check is the protocol's code, the same on every member, with no setting and no list of owners; the member compares generations and digests and never reads what a part means, and signs nothing (§1 rule 1). A slot is outside the cells a ByteCommit commits (§14): it is no record of anything, and the network's full history is its cells and objects.
8. **A value in parts (SoFi Amendment S45; owner, 2026-12-08: "The only redundancy that should exist is the mirrored storage nodes").** A writer whose cell values share a run of bytes sends that run once. It puts the run as an immutable object in `DSM/storage/cell-value-part/v1` at one member, not marked as a copy, so that member stores it and copies it to each set-mate before it answers (§5 rule 7). A put in a batch then gives its value in parts, in order, at most 16: each part is bytes sent in the put, or the address of an immutable object the member holds, whose payload is the part. The value is the parts' bytes one after another. The member puts it together, and from there treats it as the value sent whole: the same cap, the same owner check (rule 6), the same entry digest, running hash and arrival record (§14), and the same bytes on every get. The address is the object's own (§5 rule 1), so a member can put together only the bytes the writer named. A member that does not hold a named object keeps nothing of the batch and answers `424`; the writer puts the object at that member and writes again. No reader reads a part, `Stored` is never decided of one, and nothing rests on the copying: a member that holds no copy only costs the writer the bytes sent to it. A put with both a value and parts, or a part that is both or neither, is refused.

<!-- spec-section: STOR-007 -->
### 7 Indexes

**Rule (Imported: SoFi §11)**

Anyone MAY append the content address of an object the member already holds under any locator. Appends are never removed. A read returns addresses in append order, paged. The member interprets nothing.

<!-- spec-section: STOR-008 -->
### 8 Mirror, spool, and identity storage

**Rule (Imported: DSM §11)**

1. **Tip mirror.** A public head and encrypted per-relationship leaves, keyed by device and relationship.
2. **Inbox spool.** Unilateral delivery to an offline counterparty. Envelopes are strictly versioned, ordered by insertion, and never opened by the node. The spool is append-only and read from a position: nothing is marked, hidden, expired or removed after a write, and which messages a device has consumed is the device's own state. Every payload is ciphertext, sealed end to end under a key from that payload's own Kyber encapsulation to the recipient device (Owner decision, 2026-09-23; DSM Amendment A7, refined by the owner's ruling of 2026-10-27). The seal authenticates no sender: the recipient takes a payload's content only on the signature that content carries.
3. **Identity and recovery.** Genesis anchoring, device-tree indexing, and recovery capsules, stored as bytes under derived keys. Recovery is out of scope for this round; this document imports it as substrate only.

**Rule — routing exists only through a pre-established contact (Owner decision; Imported: DSM §9, §13)**

Nothing can be sent to a party that has not pre-established the sender as a contact. A relationship is created by mutual pre-add from committed state, never by first contact (DSM §9, §13), and the same rule governs token policies.

1. A message is sent to a relationship, never to a genesis account. The relationship is the address. Its inbox address is per relationship and changes every step: the hash of the recipient's genesis, the recipient's device id and the relationship's current chain tip (owner, 2026-09-23), bound at the relationship's first inbox to the writer's published first-inbox lock (DSM Amendment A37) and after it to the recipient's write lock (owner, 2026-11-11; DSM Amendment A34).
2. **Sender side.** The sender's device sends only over a relationship it has pre-added. With no relationship there is nothing to address, so nothing is sent.
3. **Recipient side.** The recipient's device reads only relationships it has pre-added, and accepts a message only if it is signed by the other device of that relationship.
4. The checks listed in DSM §11 (canonical encoding, device authentication, replay-protected message id, recipient key) are performed by the devices at both ends.

**Rule — a relationship's inbox opens only to the key its first write fixed (Owner decision, 2026-11-10; DSM Amendment A34)**

An inbox's route is as rule 1 above says. The relationship's first inbox is the route bound to the writer's first-inbox lock, the public key its directory entry publishes (DSM Amendment A37); every later inbox is the route bound to the public key of the recipient's write lock (owner, 2026-11-11). A write carries its route, and a node stores it only when the address is that route bound to the key the write carries, at every inbox, the first included, with no arrival order entering it. The write carries a grant that verifies under the key, naming the writer's key, and a signature by the writer's key over the protocol domain, the inbox address, the commitment of the bytes written and the write's message id; an exact copy of a write is the same write, and a reader takes it once. Every node runs this one check, in the protocol's code, with no setting, no list and no judgment: a write that passes is stored and one that fails is not. The node sees public keys alone, never a genesis, device, tip or AK (at a first inbox, the writer's first-inbox lock, which the public directory names), and never reads the sealed write; the recipient's device still accepts a message only on the signature its content carries (rules 2 and 3 above). Which key belongs to whom is the two wallets' business, settled at establishment by the recipient's AK (DSM Amendment A34). No inbox stands open: a third party who computes a relationship's first inbox from public bytes holds no key it is bound to, and nothing that arrives first fixes anything. This replaces the earlier rule that the node never checks the writer. It stops a write into an inbox that is not the writer's; storage a writer uses under keys of its own is storage it pays for (§17), and how it uses it is its own business. A node keeps no key per address; a store made with one is reprovisioned, not migrated.

<!-- spec-section: STOR-009 -->
### 9 Route, leader and finality

**Rule — the route and the leader (Imported: SoFi §7, §7.1; DSM §80.12. Route: Owner decision, 2026-09-22)**

1. The writer and Core compute a cell's **route** as `R(K) = FisherYates(s, S) = [r0, r1, r2, r3, r4]`, with the shuffle of SoFi §7.1. The **leader** is `L(K) = r0`. A node never computes a route or a leader and does not know which cells it leads.
2. The seed `s` is derived from committed state only. Availability, the caller's identity, and node ids never enter a seed.
3. `S` is the storage set committed in the state that seeds the cell. A member that is offline is still in `S`, and keeps its position in the route.
4. A verifier reads a cell only after every check it can decide from evidence already in hand has passed. A transition that is Invalid on what the verifier holds never causes a storage read (Imported: DSM Amendment A4).

**Rule — route chains (Owner decision, 2026-09-22)**

1. A writer writes a value `x` to the leader first. Once the leader has returned its record, the writer writes `x` to every later seat at once. Each copy after the leader carries the leader's slot and nothing else (SoFi Amendment S42; before it, each copy carried the chain built so far, and such a copy counts by its first slot).
2. A **link** at seat `ri` is the arrival record that seat returned for `x` (§6). It names the cell, the seat and its route position `i`. A later link commits the leader link its copy carries.
3. The **leader link** is valid only if `x` is the first recognized object naming `K` in the leader's arrival log. Bytes that are not a recognized object naming `K` never count, so junk written to the leader blocks nothing.
4. A later link is valid only if all of these hold: the entry it records is the cell's copy at that position of the value holding the leader link; the first slot the entry carries is the leader link; its seat's ByteCommit commits it; and its seat's own mirror of the leader's ByteCommits (§14) covers the leader link. Nothing else the entry carries counts. A seat counts once, by its first such link in arrival order (SoFi Amendment S42).
5. Where a seat yields no link, the writer records an **empty** for that position. An empty is either **taken** (another value's valid chain is already first at that seat, provable from that seat's arrival record) or **no response** (recorded, and proving nothing, because nobody can prove that a seat failed). An empty never counts as a link.
6. A node verifies nothing about a chain. It stores the bytes it receives, in arrival order, and returns their arrival record. Verifiers evaluate chains.
7. The writer waits for no ByteCommit, and for no later seat. A link becomes verifiable when the ByteCommit that commits its arrival record has closed (§14).
8. Normal operation writes to all five seats. Any party MAY write the value's copy, carrying the leader link, at any later position that holds no link of it (SoFi Amendment S42).

**Rule — finality (Owner decision, 2026-09-22; replaces "first at the leader and held by two other members"; applied to SoFi §8 as Amendment S4 and to DSM §3, §9, §11, §63 and §80 as Amendment A6)**

- `LeaderHeld(K, x) ⇔ x has a valid leader link at K`.
- `Preserved(K, x) ⇔ x has a valid leader link and a valid link at at least one later position`.
- `Final(K, x) ⇔ x has a valid leader link and valid links at at least two later positions` (SoFi Amendment S42).

1. Core evaluates these from raw reads and the leader link each copy carries. No node evaluates them.
2. At most one value has a valid leader link at a cell, so at most one value is preserved or final.
3. A receiver relies only on `Final`. A preserved value is not final and is never spendable; preservation matters only for loss (§12.6). Stopping a chain at two links gains a writer nothing, and any party can complete it.
4. If the leader is unreachable, the cell waits. No other member stands in.
5. Three links are not a quorum and do not vote. They are three positions of one route: the leader fixes the order, and the two later links carry the leader link to seats that survive the leader.

**Rule — the leader first, every later seat at once, and the completion proof (Owner decision, 2026-09-23; SoFi Amendment S42, 2026-12-06)**

Positions are numbered 0 to 4 in route order. Position 0 is always the leader.

*The leader first*

1. A write begins at the leader. Nothing is written to a later seat until the leader has returned its arrival record for the value, because every later copy carries that record. The writer puts at the leader first and reads nothing before it; an answer that is the cell's first arrival is the leader link, and only another answer is followed by one read of the leader's log (SoFi Amendment S44).
2. A writer whose put was not the cell's first arrival, or whose answer was lost, takes the leader link from the leader's arrival log: it is the record of the value's first position-0 copy. A second copy's record is never the leader link, and no chain is built on it.
3. The only race is for the leader link. The value that holds it has the cell and no other value ever can. Nobody races it for the later seats; its writer only has to finish. A value that lost the leader between the writer's read and its put sends later copies carrying a record that is not the leader link, and none of them counts.

*Every later seat at once (SoFi Amendment S42)*

4. The copies for positions 1 to 4 are put at the same time, and each seat's answer fills its own position. A seat's answer is recorded as it came and never read back: no other copy carries it, so a false answer costs only that seat's link.
5. No position is closed. A continued write puts every later position that holds no link of the value yet.
6. A seat that stays down leaves its position empty; the value needs links at two of the other later positions.
7. `Final(K, x)` holds when `x` has the leader link and two further links, at any two of positions 1 to 4.

*The completion proof*

8. The **completion proof** of `x` at `K` is `x` itself and one slot per position from 0 through the second later link: the leader link, the two lowest later positions holding a link of `x` (each by its first link in arrival order), and an empty at every other position in that range.
9. A completion proof is checked online. The verifier reads the seats itself and accepts the proof only if:
   - `x` is the value holding the leader link at `K`;
   - every link in it is valid under the route-chain rules above;
   - each link's copy carries the leader link first, and nothing else it carries counts (SoFi Amendment S42).

   The proof carries no seat logs.
10. The **completion digest** is computed from the proof's fields, never from a transport encoding:

    `c = H_dom(DSM/storage/route-completion/v1, len(N) ‖ N ‖ K ‖ d_x ‖ n ‖ s_0 ‖ … ‖ s_(n−1))`

    - `d_x = H_dom(DSM/storage/route-value/v1, x)`;
    - `n` is the number of positions in the proof;
    - a link at position `j` is encoded `s_j = 0x01 ‖ i ‖ h_i`, the arrival index and running hash its seat returned. The seat's member id, `N` and `K` are fixed by the position and the cell.
    - an empty is encoded `s_j = 0x00`;
    - `len(N)` is 2 bytes; `n` is 1 byte; `i` is 8 bytes, big-endian.

    The digest excludes the ByteCommits that make the links checkable, because a verifier may obtain them at different cycles. Every verifier of the same proof computes the same digest.
11. The client that relies on a `Final` keeps its completion proof. Nothing else stores or commits the proof or its digest: the seats already hold everything the proof is made of — the chain's copies, their arrival records and the ByteCommits that commit them — so any verifier rebuilds and checks the proof from its own reads.

**Invariant — historical routes are fixed (Owner decision)**

A cell's route, and so its leader, is a function of the set committed when the cell was seeded. It MUST NOT be re-derived over any later set, registry, or binding. Changing who serves a role (§12) never changes which role holds which position of a cell's route.

<!-- spec-section: STOR-009-1 -->
#### 9.1 Pending challenges counted in the leader's ByteCommits

**Rule (Owner decision)**

1. When a result is pending on one party, any party MAY write a challenge to the pending cell's leader.
2. The challenged party answers by supplying what is missing. The alternative is a drop claim.
3. The answer and the drop claim race to the cell's leader, like every race: the first to reach the leader wins.
4. A drop claim counts only if the leader's own ByteCommit chain shows at least X ByteCommits closed after the first of the leader's ByteCommits whose root includes the challenge. A drop claim that arrives before that counts as nothing.
5. Once a drop claim wins, the pending result is dropped for every verifier, and later evidence for it is ignored. In SoFi, a dropped trade is Void: it never executes and moves no balance.
6. If the leader is unreachable, its chain does not advance and the deadline does not arrive. The cell waits, as it always does.
7. A challenge applies only where the missing piece can come from the challenged party alone. Anything a relayer can complete is completed by relaying.

**Why it resists gaming**

The leader's cadence is driven by all of its customers' traffic, and a node does not know which cells it leads (§9), so it cannot target one challenge. Speeding up its whole chain is visible to every customer and is scored (§13). Operators that underperform are never admitted and are cut, and parties may opt out of members of their own sets.

**Open:** the value of X, and the wire form of a challenge and a drop claim. SoFi resolves a dropped position Void (SoFi §24, step 3a; Amendment S5).

---

## Part III — Storage sets, roles, and succession

<!-- spec-section: STOR-010 -->
### 10 Storage sets

**Rule (Imported: SoFi §6, §19.8)**

1. A storage set is five members committed in state. Each member is committed as its member id paired with the register incarnation it serves, and `storage_set_id` covers those pairs, never endpoints (Owner decision, 2026-09-23; SoFi Amendment S6).
2. A vault's set is the network's pinned set. Vault genesis is accepted only if `storage_set_id` equals it.

*Why the incarnation is committed.* A member that loses its register and is rebuilt under the same member id gets a new incarnation. Committing the pair makes the rebuilt member a different member of the set, so it cannot answer for cells its lost register held, for example by reporting a cell empty. Once members run enrolled appliances whose hardware identity carries this continuity, the incarnation may be revisited; until then it stays in the set identity.

> **Owner decision, 2026-10-28 — the incarnation names a register history.** On 2026-10-28 the owner adopted one set of rulings on the storage decisions recorded in CONFORMANCE §6.101, relayed into the session and confirmed in the owner's words "No more beating around the … bush." (DSM Amendment A21.) Its words: "Keep incarnation in `storage_set_id`. Live handover carries the register history and preserves the set. Complete register loss ends that incarnation and requires a new set. Never treat a rebuilt empty register as the old leader's history." A live handover (§12.5) carries the register and its incarnation, so `S` is unchanged. A complete loss (§12.6) ends the incarnation, and with it `S`: in beta a lost register means a new set and a reprovision. MR-STOR-0066 holds for handover only until §12.6 is built.

**Rule — party sets (Owner decision)**

1. Every party has its own storage set for its own objects and cells. Traders' objects and cells go to the trader's set; an owner's objects and cells go to the owner's set.
2. A party's set is assigned from the active registry by Fisher–Yates. The party never chooses a member.
3. A party MAY opt out of a member. The replacement is drawn by Fisher–Yates (§12.4). The party may draw another poor performer; that is accepted.
4. A party pays for storage with credits (§17).

> **Owner decision, 2026-10-28 — party sets equal the pinned set during beta.** On 2026-10-28 the owner adopted one set of rulings on the storage decisions recorded in CONFORMANCE §6.101, relayed into the session and confirmed in the owner's words "No more beating around the … bush." (DSM Amendment A21.) Its words: "Pinned-set equivalence during beta. Five available operators means each party uses the same five members. No opt-out without a replacement. Future per-party set commitments belong in authenticated canonical device state, not an SQL projection." While the registry holds five operators, a Fisher–Yates draw of five returns those five, so every party's set is the pinned set, and no opt-out is possible because there is no replacement to draw. When per-party sets begin, a party's set is committed in its authenticated canonical device state.

**Open — device register set.** DSM §9 and §80.12 require the economic-root register's set to be "owner-committed". Where that set is committed in device state is not specified.

<!-- spec-section: STOR-011 -->
### 11 Member ids are seats

**Rule (Owner decision)**

1. A member id in a committed set names a **seat**: a stable logical position together with that seat's ordered memory (every key's arrival log and every immutable object stored under it). This document also calls a seat a *role*.
2. A seat is served by one operator at a time, `op(r)`. Which operator occupies a seat is not committed in any party's state.
3. Once `S` is committed, it never changes. The leader of every cell is a seat, so it is fixed forever (§9), whichever machine later occupies that seat.
4. Operator endpoints are resolved outside committed state. Whether endpoint resolution is network configuration or a committed object is Open.

**Why**

SoFi §6 already separates member ids from endpoints, and nodes hold no keys, so a member id is not bound to hardware. Treating the id as a role lets the machine change while every historical cell keeps its meaning. No party's state has to change, so succession never depends on an owner who is offline, lapsed, or dead.

<!-- spec-section: STOR-011-1 -->
#### 11.1 Two separate Fisher–Yates selections

**Rule (Owner decision)**

Fisher–Yates is used for two unrelated purposes. They share the primitive and nothing else.

| | Seat assignment | Leader selection |
|---|---|---|
| Question it answers | Which operator occupies a seat | Which seat leads a cell |
| Drawn from | The active registry, excluding operators already seated in the set | The five seats of the committed set |
| When | At set creation (§12.1) and on replacement (§12.4) | For every cell (§9) |
| Seed tags | `DSM/storage/seat-bind/v1` at creation; `DSM/storage/rebind/v1` on replacement | SoFi §7.2 (`storage-seed/v4` for vault cells; `DSM/economic/position-seed/v1` for positions) |
| Draw function | Its own tag, `DSM/storage/seat-fy-prf/v1` | SoFi §7.1 (`fy-prf/v1`), unchanged |

1. The two selections MUST use distinct domain tags for their seeds and for their draw functions, so that no input to one can influence the other.
2. Seat assignment never changes a leader: replacing the operator in seat 3 leaves seat 3 as seat 3, and every cell seat 3 led it still leads.
3. Leader selection never reads which operator occupies a seat.

```text
Seat assignment                        Leader selection
chooses WHO occupies seat 3            chooses WHICH SEAT leads cell K
        |                                      |
seat 3 remains seat 3                  historically chose seat 3
        |                                      |
        +---------- replacement does not alter that result
```

**Why**

Without seats, replacing machine A with machine B would change the membership input to every historical leader derivation, and two observers could derive different winners for the same past race. With seats, leader selection refers only to the stable position, and the separate assignment mechanism decides which machine currently serves it.

<!-- spec-section: STOR-012 -->
### 12 Binding and succession

<!-- spec-section: STOR-012-1 -->
#### 12.1 Initial binding

**Rule (Owner decision)**

When a set is created, each seat is bound to an operator drawn from the active registry by the seat-assignment selection (§11.1), with seed `H(DSM/storage/seat-bind/v1; creating state commitment ∥ seat)`. Operators already seated in the same set are excluded from the draw.

<!-- spec-section: STOR-012-2 -->
#### 12.2 Retirement triggers

**Rule (Owner decision)**

An operator's binding to a role ends only by:

1. **Opt-out.** The party that owns a party set retires one of its members. This applies to party sets only, never to a vault's network-pinned set.
2. **Network cut.** The registry process (§13) removes an operator for under-performance. Every role bound to that operator is retired.

No owner action is ever required for a network cut. There is no other trigger.

<!-- spec-section: STOR-012-3 -->
#### 12.3 Retirement records

**Rule (Owner decision)**

1. A retirement is recorded as an immutable object naming **one or two** seats of a set and, for each seat, whether it is a handover (§12.5) or a loss (§12.6). A network cut's record is the registry successor that removes the operator (§13).
2. The **survivors** of a record are the seats it does not name. A record is **effective** once every survivor's current operator holds it. This is every survivor, not a count.
3. **Simultaneous or unreachable members.** A record never waits on a seat it names. If a survivor of a pending record is itself unreachable and is to be replaced, a new record naming both seats is issued; its survivors are the remaining three, and it becomes effective without the unreachable seat. Records only add: a seat is retired once any effective record names it, and a pending record that names the same seat is superseded.
4. **Verifier rule.**
   - A verifier that finds a record at none of the members it read proceeds as though no such record is effective.
   - A verifier that finds a record at any member MUST either confirm it at every survivor, and then treat it as effective, or wait. It MUST NOT proceed as though the record were not effective.
5. **More than two seats out at once is outside the model.** Finality already needs three live seats, the leader and two further seats of the route (§9), so a set with three or more seats out cannot advance any cell. It waits. No rule here resolves it, and safety is unaffected.

**Property — retirement convergence (Owner decision)**

Every finality read touches three seats: the leader and two further seats of the route. A record names at most two seats, so every finality read touches at least one survivor. If a record is effective, every survivor holds it, so every verifier that can read a cell sees it. A verifier that sees it nowhere among the members it read is therefore right that it is not effective. A verifier that sees it but cannot confirm it waits rather than acting on the old occupant, so no two verifiers act on different occupants of one seat. This is full replication among the survivors, not quorum overlap.

**Why not a quorum**

A quorum rule (say, three of four) would let a record become effective while one survivor has never seen it. A verifier reading that survivor and two named seats could then act on the old occupant while another verifier acts on the new one. Naming the unreachable seat in the record, instead of counting past it, keeps every survivor informed.

<!-- spec-section: STOR-012-4 -->
#### 12.4 Rebinding

**Rule (Owner decision)**

1. The replacement operator is drawn by the seat-assignment selection (§11.1) from the active registry, excluding operators already seated in the set.
2. The seed MUST NOT be computable by the party before the retirement is effective. Construction: `s_rebind = H(DSM/storage/rebind/v1; role ∥ H(record) ∥ D)`, where `D` is the sorted list of digests of the first ByteCommit (§14) of each surviving operator whose root includes the record. `D` depends on everything those operators hold, so the party cannot predict it or steer it by repeating opt-outs.
3. Under per-write credits, opting out carries no payment. The unpredictable seed (item 2) is the defence against steering a seat by repeated opt-outs. Whether opting out should carry a cost is Open (§24).

<!-- spec-section: STOR-012-5 -->
#### 12.5 Handover

**Rule (Owner decision)**

1. When a retiring operator is live, it MUST transfer the role's memory to the new operator: every key's full arrival log in order, and every immutable object.
2. The new operator's commitments for the role MUST continue from the retiring operator's last ByteCommit that covers the role, so that peers holding the mirrored chain can detect any reordering during handover.
3. Until handover completes, the role is served by the retiring operator.
4. A retiring operator's stake cannot be released until it has handed over every role it served (§15).

**Rule — replicate before counting (Owner decision; route chains 2026-09-23)**

A write is replicated by its route chain, not by copies kept behind one seat.

1. Each seat MUST write a value durably before it returns that value's arrival record.
2. A write counts only once its chain holds the leader's link and two further links (§9). Each link commits the one before it, so the three records qualify each other: none of them stands alone, and together they are the proof.
3. Losing one or two of those seats leaves a surviving link whose chain carries the leader's link, and the value is completed under §12.6, not lost. Permanent loss of a final value requires the loss of all three seats holding its links.
4. An operator is not required to keep a second copy of a role's memory.

<!-- spec-section: STOR-012-6 -->
#### 12.6 Loss

**Rule (Owner decision; route chains 2026-09-22, finding GPT-4)**

1. If a role's memory is lost with no handover, the retirement record carries a loss marker.
2. Each surviving operator records the loss marker at a point in its own ordered memory. For each survivor, material it held before that point is **pre-loss** material.
3. For a cell `K` whose leader role was lost, the verifier looks in the survivors' pre-loss material for valid chains of `K` (§9) and resolves `K` as follows:

| Pre-loss chains at survivors | Result |
|---|---|
| Valid chains for exactly one value `x` | `x` is the winner at `K`. If its chain has fewer than three links, any party MAY continue it along the remaining route. |
| No valid chain | No value was final at `K` before the loss. The role's new operator serves the leader position for `K` from here, and `K` is written afresh. |
| Valid chains for two different values | `Frozen(K)`: no winner. Two valid leader links for one cell mean the leader recorded two values first, which §3 excludes; the chains are evidence that it did. |

4. Only pre-loss material identifies the winner. A chain first presented after the loss marker counts as nothing for `K`, even if its leader link verifies. Otherwise a value that never reached a second seat could appear after `K` had been written afresh.
5. For a cell with a valid pre-loss chain, the new operator's arrival log MUST NOT be used as the leader's order.

**Property — loss never reverses or loses a final value (Owner decision)**

If `Final(K, x)` held before the loss, `x`'s chain was held by the leader and two further seats, and each of those seats' links counted only once that seat's own mirror covered the leader link (§9). A record names at most two seats, so at least one of those two further seats survives, holding the chain and the means to verify it: `x` is the winner. Only one value can have a valid leader link (§3), so no other value is ever selected. If no survivor holds a valid chain, no value was final, so writing `K` afresh creates no second final value. The rule freezes a cell only if the leader equivocated.

**Open — consequences of `Frozen(K)`.** What a frozen cell means for DSM acceptance, SoFi resolution, and dBTC, and whether it triggers the DSM tripwire (§53), is not decided here. Under route chains a frozen cell requires a leader that equivocated, which §3 excludes.

---

<!-- spec-section: STOR-013 -->
### 13 The operator registry

**Rule (Adopted: October 2025 spec §9; succession mechanism by Owner decision)**

1. The active registry `Reg` is the sorted list of operator ids, stored as an immutable object.
2. The registry advances by a pure function of the prior registry and input objects referenced by hash: capacity and performance evidence (Up/Down signals, §14), and applicant packs.
3. Each registry successor is a keyed cell on the network's pinned set, keyed by the prior registry's address. Any party MAY write a candidate successor. A verifier recomputes a candidate from the inputs it references; an object that does not recompute is not a candidate. The winner is the first candidate at the cell's leader, and it is final under the ordinary rule (§9). This settles which of several valid candidates (built from different discovered inputs) becomes the registry, without a vote.
4. Pruning MUST be computed from committed evidence only (ByteCommit chains and signals that reference them). Measurements a node makes locally, such as latency or uptime, MUST NOT enter the rule, because different nodes observe different values.
5. Growth selects new operators by a salted applicant ranking anchored in a genesis commit-reveal, so no party can bias selection. **Open:** the ranking and the commit-reveal are defined only in the October 2025 spec (§9 and §5 there), which is outside this corpus; they are to be specified here (§24 item 14).
6. A new operator is protected from pruning for a grace period counted in ByteCommit cycles, never in time (October 2025 spec §10).
7. **Owner decision:** an operator that does not meet the performance bar is never admitted, and one that falls below it is cut. Cadence regularity, meaning the size and spacing of an operator's ByteCommit cycles compared with its own history and its peers, is part of the performance score.

**Open — the performance criterion.** The October 2025 spec prunes by lowest utilisation. The owner's intent is to prune under-performers. Which performance measures are expressible over committed evidence is not decided here.

> **Owner decision, 2026-10-28 — no registry, pruning or growth in beta.** On 2026-10-28 the owner adopted one set of rulings on the storage decisions recorded in CONFORMANCE §6.101, relayed into the session and confirmed in the owner's words "No more beating around the … bush." (DSM Amendment A21.) Its words: on the registry, "Outside beta. Keep the pinned five-operator set. Do not build a registry that has no functional inputs merely to mark a requirement complete"; on pruning, "No pruning during beta. Future pruning must be justified by objectively verifiable evidence. Don't use subjective uptime or locally measured latency as protocol authority"; on growth, "No dynamic growth during beta." Beta runs on the five operators pinned in Core and configuration. Rules 1–7 and the Open items here and in §14 stay unbuilt.

> **Owner decision, 2026-11-10 — storage-node hardware.** The 2026-10-28 text also said future admission must not require storage-node hardware binding, and ruled out hardware attestation by storage nodes. Both are removed. Storage nodes will run on the anchor appliance with their own firmware (owner, 2026-11-10: "It's a modified version. It's just a different firmware. I haven't done it yet, but it's how it's going to work."). Nodes still hold no protocol authority: §1 and §2 stand.

<!-- spec-section: STOR-014 -->
### 14 ByteCommit

**Rule (Imported: DSM §11; format Adopted: October 2025 spec §7)**

1. Each cycle, a node emits an unsigned ByteCommit containing: its node id, a cycle index (a counter, never time), the SMT root over what it holds, the bytes used, and the digest of its previous ByteCommit.
2. A ByteCommit is stored as an ordinary object under a deterministic address and mirrored by peers.
3. A verifier checks the chain link and the root itself. A ByteCommit is **not** accepted by counting how many mirrors hold it; the October 2025 mirror-count rule is not adopted.
4. Up and Down capacity signals reference windows of accepted ByteCommits and are checked against them. **Open:** how the signals are computed is defined only in the October 2025 spec (§8 there), outside this corpus (§24 item 14).

**Rule — arrival order is committed (Owner decision)**

Each keyed-cell entry is committed with its per-key arrival index and the member's running hash for that key, `hi = H(running hash of the key before the entry ∥ digest of the entry)`, so that arrival records (§6), route links (§9), handover (§12.5) and pre-loss partitioning (§12.6) are checkable against mirrored commitments.

**Rule — keyed-cell commitment formats (Owner decision, 2026-09-23)**

`H_dom(d, x) = BLAKE3(d ‖ 0x00 ‖ x)`, the same primitive as immutable addressing (§5). `N` is the namespace bytes and `K` the 32-byte key. Integers are 8-byte big-endian.

1. **Entry digest.** `d_i = H_dom(DSM/storage/cell-entry/v1, v_i)`, where `v_i` is the `i`-th value the member holds at `(N, K)`.
2. **Running hash.** `h_0 = H_dom(DSM/storage/cell-run-init/v1, N ‖ K)` and `h_i = H_dom(DSM/storage/cell-run/v1, h_(i-1) ‖ d_i)`. The arrival index `i` starts at 1.
3. **Arrival record.** `ArrivalRecordV1 { member id, N, K, i, h_i }`, where the member id is the seat's member id bytes exactly as the storage set commits them (§10, §11). A put returns the record of the entry it created. A get returns each entry's index and running hash beside its value, for every entry its page holds (§6).
4. **Committed leaf.** The SMT whose root a ByteCommit carries holds one leaf per `(N, K)`, at key `H_dom(DSM/storage/cell-leaf-key/v1, N ‖ K)`, with value `H_dom(DSM/storage/cell-leaf/v1, i ‖ h_i)` for the latest entry. An earlier arrival record is checked by replaying the values from `h_0` to the committed running hash.
5. **Route entry.** A writer writes to each seat of the route a `RouteEntryV1 { N, K, value, seat member id, route position 0–4, chain }`, where `chain` holds the links collected at the earlier positions. The link at a seat is the arrival record that seat returned for that entry. Because the entry's bytes carry the chain, each link commits the ones before it (§9). A position with no link carries an empty: `taken`, with the arrival record showing another value's chain first at that seat, or `no_response`.

**Rule — ByteCommit format, closing and proofs (Owner decision, 2026-09-23)**

1. **Fields.** `ByteCommitV4 { member id, t, root, bytes used, parent }`. The member id is the seat's member id bytes exactly as the storage set commits them. `t` starts at 1. `parent` is the previous ByteCommit's digest, or 32 zero bytes at `t = 1`. Bytes used counts the member's cell values and immutable payloads.
2. **Digest.** `d_t = H_dom(DSM/storage/bytecommit/v1, len(M) ‖ M ‖ t ‖ root ‖ bytes used ‖ parent)`, with `len(M)` as 2 bytes and the integers as 8 bytes, big-endian. The digest is computed from the fields, never from a transport encoding.
3. **Root.** `root` is the root of the DSM 256-bit sparse Merkle tree whose leaves are the committed cell leaves (keyed-cell formats, item 4), one per cell, for each cell's latest entry committed at or before `t`.
4. **Closing.** A cycle closes when any party asks and at least one cell entry has arrived since the last close. A quiet node emits nothing. Closing assigns every entry that arrived since the last close to cycle `t`, so the set of entries committed by `t` is a prefix of every key's arrival order. Whether cycles must also close at a regular cadence is part of the open performance criterion (§24 item 4).
5. **Proof.** For a cell and a cycle, a member answers with the cell's latest entry committed by that cycle (its index and running hash) and the SMT inclusion proof of the cell's leaf. A verifier checks the proof against the root of a ByteCommit it obtained from a mirror (below), never against one the member vouches for alone. An arrival record is committed when such a proof verifies, the proven index is at or after the record's, and the member's values replay to both running hashes.
6. **Mirror sync.** Any party may ask a node to update its mirror. Nothing the caller sends chooses a peer or supplies a byte: the node fetches from each set-mate at the address in its own configuration, and keeps a fetched ByteCommit only if the answering node's echoed member id equals the member id the ByteCommit names and that member is in its set. The node checks nothing else. Every distinct ByteCommit for a member and cycle is kept, so an equivocation remains visible.

**Rule — mirror provenance (Owner decision, 2026-09-22)**

1. A node mirrors the ByteCommits of every node it shares a storage set with, by fetching them from that node itself.
2. The mirror is its own namespace. No third-party write enters it: bytes someone else presents as another node's ByteCommit never populate a node's mirror of that node.
3. A verifier treats a member's mirror of another node's ByteCommits under the same fault model as the member's own memory (§3). ByteCommits stay unsigned, and nodes hold no key.

<!-- spec-section: STOR-015 -->
### 15 Stake and exit

**Rule (Adopted: October 2025 spec §15; DSM §11)**

1. An operator stakes through a stake DLV.
2. The stake unlocks only when a DrainProof is mirrored: two consecutive accepted ByteCommits with bytes used equal to zero.

**Property — exit implies handover (Owner decision)**

Retention never depends on payment (§19), so an operator's memory empties only when every role it served has been handed over (§12.5). A DrainProof therefore proves completed handover, and an operator that refuses handover never recovers its stake.

---

## Part IV — Economics at the storage boundary

<!-- spec-section: STOR-016 -->
### 16 The PaidK spend-gate

**Rule (Imported: DSM §11; Adopted: October 2025 spec §16; enforcement by Owner decision)**

1. A device is receive-only after genesis until it has paid a flat rate to K = 3 distinct storage operators. On first satisfaction, spending is enabled permanently, with no renewal.
2. Payment receipts are device-signed objects stored like any other object.
3. A node enforces the gate itself: it stores the receipts, counts distinct operators, and MAY refuse writes addressed to a device that has not met the gate (§17, enforcement bounds). This is the one place a node reads content, and its scope is exact: the node parses only payment receipts addressed to the account being written to, and counts the distinct operator ids among them. It reads nothing else. Credit refills (§17) are checked by receivers, never by nodes.
4. `PaidK` is also the join event that drives DJTE, which verifiers evaluate over the same receipts. Emissions are out of scope for this round; this document imports the gate as substrate only.

<!-- spec-section: STOR-017 -->
### 17 Storage credits

**Rule (Owner decision)**

1. Storage is paid on-chain with credits. A party's credit balance is a leaf in its own committed state.
2. The credit price is fixed in token units as a committed network parameter and is charged by the storage a write actually uses. Operators do not set prices; they compete on performance (§13). The real-world cost of storage follows the token's exchange value.
3. A sender-authored, state-advancing transition consumes the credits for the storage it uses, inside that transition. The receiver checks the debit as part of acceptance, like any balance debit. Receiving never debits.
4. Credits are refilled by paying operators. The payment receipts are the evidence for the refill, through the same path as the spend-gate (§16).
5. Credits are counted in storage used, never in time, so no clock enters any protocol path.
6. A party whose credits are exhausted cannot act. That is a liveness consequence only, never an invalidity. Before acting, the client checks its own credit balance.
7. Paying and getting through are separate: a write goes through at a cell once its route chain has three links, the leader's and two more (§9).

**Rule — node refusal is bounded (Owner decision)**

1. A node MAY refuse a write addressed to an account that has not met the spend-gate (§16), and MAY refuse a write addressed to an account whose credits are exhausted: the spend-gate is the first payment and credits the continuing one, so an account keeps paying for its storage (Owner decision, 2026-09-23). Both refusals are keyed on the account written to, never on the writer; both are outside beta.
2. Any refusal is keyed on the account the write is addressed to, never on who is connected. A relayer carrying a party's bytes is admitted, and the node still never checks the writer (§8).
3. Refusal never applies to DLVs (§18), and never depends on a payload's content or on what else is held at a key.
4. To the protocol, a refusal is indistinguishable from unavailability: liveness only, never validity.
5. A node is one of five in a party's set, and the others carry a write it refuses. A refusal can only stall the cells that node leads, and only until the party opts it out (§10) or it is cut (§13).

<!-- spec-section: STOR-018 -->
### 18 DLV exemption

**Rule (Owner decision)**

1. Creating a DLV consumes the creator's credits like any write.
2. After creation, a DLV's objects and cells, and writes to them, never depend on anyone's credits or payment, the owner's included, because everyone depends on them.
3. A lapse in payment never removes or cancels a DLV.
4. A DLV's storage set is the network-pinned set (§10); its succession is driven by the network (§12.2), never by the owner.

<!-- spec-section: STOR-019 -->
### 19 Retention

**Rule (Owner decision)**

1. A node MUST NOT delete, expire, or age out held bytes because of lapsed payment, owner inactivity, or owner death.
2. The only path by which an operator's memory for a role empties is handover (§12.5).
3. Reads for verification cost no credits. Receiving value, and verifying provenance, MUST NOT cost the reader anything.
4. **Pruning (Owner direction).** Data past a certain age is to be pruned by a sliding window, with age measured in logical units (positions, generations or ByteCommit cycles), never time.
   - **Settled now:** nothing is pruned until the window and its exemptions are specified. Whatever rule is adopted MUST NOT make a slot that held a claim read as empty, MUST NOT prune live DLV or dBTC backing material, and MUST NOT prune chain evidence that the loss rule needs (§9, §12.6).
   - **Open:** the window and its exemptions (§24 item 11).
5. **A device's backup slot (owner, 2026-11-23).** A slot (§6 rule 7) is the one place a member writes over and deletes what it held: the backup being written when a new start comes, and the whole one when the next is whole. The values of the wallet backup cells of before 2026-11-23 (`DSM/wallet-backup/v1`) are cleared once each device has written its slot (owner, 2026-11-23: "force the new backup in the new design, and then probably manually, after you've done that, delete the old ones"); each entry's arrival record is kept, so every ByteCommit that committed it still proves it. Nothing else a member holds is ever written over or deleted.

<!-- spec-section: STOR-020 -->
### 20 Owner independence

**Rule (Owner decision)**

No safety property, and no party's liveness other than the owner's own, may depend on the owner continuing to exist. In particular:

1. Retention is never tied to owner activity (§19).
2. Operator exit is by handover, never by dropping held memory (§15).
3. Retirement effectiveness, the survivor rule, and any consequence of `Frozen(K)` are verifier rules, never owner actions.

---

## Part V — Repair

<!-- spec-section: STOR-021 -->
### 21 Repair

**Rule (Adopted: October 2025 spec §11)**

1. After a prune or an exit, any client MAY restore missing replicas of immutable objects. Acceptance is by hash only, so a client's repair is equivalent to an operator's. A publisher outside a trade whose read-back of an object falls short repairs it the same way, with its own put at every member again (§5 rule 7).
2. Keyed-cell arrival order is not repairable by clients. It moves only by handover (§12.5). If it is lost, the cell is resolved by §12.6.

---

## Part VI — Obligations, conflicts, and open items

<!-- spec-section: STOR-022 -->
### 22 Proof obligations

| # | Obligation |
|---|---|
| 22.1 | History invariance: a handover changes no `LeaderHeld`, `Preserved` or `Final` fact for any cell. |
| 22.2 | Loss soundness: under §3, with at most two seats lost, the rule of §12.6 selects the pre-loss final value whenever one existed, never selects another value, and freezes only if the leader equivocated. |
| 22.3 | Retirement convergence: with at most two seats named per record, no two verifiers act on different occupants of one seat. |
| 22.4 | Registry determinism: any two verifiers holding the same winning registry candidate and its referenced inputs compute the same registry. |
| 22.5 | Rebind unpredictability: the party cannot compute `s_rebind` before its retirement is effective. |
| 22.6 | Route immutability: no binding, registry, or retirement event changes `R(K)`, and so `L(K)`, for any committed cell. |
| 22.7 | Chain uniqueness: at most one value has a valid leader link at a cell, so at most one value is preserved or final. |
| 22.8 | Mirror soundness: bytes a third party presents as a node's ByteCommit never enter another node's mirror of that node (§14). |

<!-- spec-section: STOR-023 -->
### 23 Conflicts for the owner

<!-- spec-section: STOR-023-1 -->
#### 23.1 With the pinned corpus

| # | Conflict | Resolution |
|---|---|---|
| 1 | DSM §11 says the node "stores the payment receipts and counts distinct operators" before permitting writes. | **Owner ruling:** nodes enforce their own payment (§16, §17). Applied as DSM Amendment A2. |
| 2 | DSM §11 says a node never refuses a value, yet gives the spool admission gates. | **Owner ruling:** routing exists only through a pre-established contact, so a non-contact has nowhere to send; the node refuses nothing on protocol grounds and the checks are done by the devices at both ends (§8). Applied as DSM Amendment A3. |
| 3 | SoFi §40.4 (Part VIII, a historical implementation plan) keeps a gate requiring the root register to decode and verify signed single root claims and check attribution. SoFi §12 says a member never checks, decodes, or decides anything, and DSM §11 agrees. | **Owner ruling (by §8's reasoning):** a node that checks the writer can block, so the root register must not verify caller signatures. SoFi §12 governs and the Part VIII gate is retired. Applied as SoFi Amendment S2. |
| 4 | SoFi §6 says membership is frozen per vault and replacement is unspecified; SoFi §46 reserves `DSM/sofi/membership-handover/v1`. | Part III of this document; the reserved tag becomes SoFi's encoding of §12.5. |
| 5 | DSM §62 prices storage traffic with prepaid credits, while an earlier decision priced storage by monthly subscription. | **Owner ruling:** credits adopted, at a fixed network price per storage used (§17); the subscription is removed. |
| 6 | DSM §63 calls a vault's storage set owner-chosen, while SoFi §6 and §10 here make it the network-pinned set. | **Owner ruling:** the set is assigned, never chosen. Applied as DSM Amendment A5. |
| 7 | SoFi §8 and DSM §9, §11 define finality as first at the leader and held by two other members, which cannot recover a lost leader soundly (finding GPT-4). | **Owner ruling (2026-09-22):** finality is the route chain of §9. Applied as SoFi Amendment S4 and DSM Amendment A6. |

<!-- spec-section: STOR-023-2 -->
#### 23.2 From the October 2025 specification, not adopted

| Item | Why not |
|---|---|
| "No validators, sequencers, or leaders" | Every keyed cell has a leader (DSM §9, §11; SoFi §7). |
| Nodes MUST reject on partition, address, or capacity mismatch | A node refuses nothing on protocol grounds (DSM §11); the only refusal it may make is for its own payment (§17). Address checking on immutable objects is kept (§5). |
| Redundancy N = 6 per object, reads succeed with any K = 3 | Five members per committed set; finality is a three-link route chain, the leader first (§9; SoFi §6, §8 as amended by S4). |
| Per-object placement over the whole registry | Committed sets per vault or party (§10). |
| ByteCommit accepted by mirror count | "Nobody counts toward a threshold" (DSM §3); §14 here. |
| Its keyed Fisher–Yates variant | SoFi §7.1 governs. |
| `DLVCreateV3` / `DLVOpenV3` | Superseded by the SoFi DLV model. |
| Storage in an `.instructions.md` file with `applyTo: '**'` | Protocol text belongs in `specs/` (specs README). |

<!-- spec-section: STOR-024 -->
### 24 Open items

| # | Item |
|---|---|
| 1 | Where the device register's committed set lives in device state (§10). |
| 2 | Endpoint resolution for roles: network configuration or a committed object (§11). |
| 3 | Consequences of `Frozen(K)`, and whether it triggers the tripwire (§12.6). |
| 4 | The performance criterion for pruning, expressible over committed evidence (§13). Cadence regularity (§9.1, §13.7) is one criterion; the rest are undecided. |
| 5 | Whether vaults keep a single network-pinned set as the network grows (§10). |
| 6 | Wire formats and domain tags for retirement, loss, handover, and registry-successor objects (§12, §13), and for payment receipts (§16). Arrival records, route links, empties and the per-key running hash were settled on 2026-09-23 (§14). |
| 7 | The challenge deadline X, and the wire form of challenges and drop claims (§9.1). |
| 8 | The credit price, its token, and how a price change is made (§17). |
| 9 | How a credit payment is split among the five operators that store a write (§17). |
| 10 | Settled 2026-09-23: nodes may refuse writes addressed to an account whose credits are exhausted (§17). |
| 11 | The pruning window and its exemptions (§19). |
| 12 | The minimum network size: a set needs five distinct operators, and replacements need more to draw from (§12). |
| 13 | Whether opting out of a member should carry a cost (§12.4). |
| 14 | The registry growth ranking, its genesis commit-reveal anchor, and the Up and Down capacity-signal computations, now referenced from the October 2025 spec outside this corpus (§13, §14). |
| 15 | An ancestry accumulator over each member's ByteCommits, so a reader holding a member's current ByteCommit can check an earlier one with a proof whose size does not grow with the cycles between them. DSM Amendment A15's phase C (a validity proof of a shared lineage's history) needs it to rely on historical finality facts. Whether it holds against a member showing different histories to different readers is undecided (§14). **Deferred with phase C (owner, 2026-10-28):** "Defer phase C. The native reserve remains at phase A, expressly without claiming phase-C guarantees. Evaluate a hash-based, logarithmic Merkle accumulator when phase C is designed." |
| 16 | **Noted for after beta, not built (owner, 2026-11-15: "Just make a note for beta. Don't actually implement it.").** Storage-node misbehaviour, slashing and reassignment, from the owner's storage design (*DSM Storage Nodes — Architecture Synthesis*, §7, §17, §18; *Protobuf-Only Implementation Specification*, October 2025, §7, §15). (a) Each ByteCommit's root also commits the immutable objects a member holds (its node storage SMT over `[addr, H(content), len]`), so a member that cannot produce an object it committed is provably at fault; today the root covers keyed cells only (§14). (b) Evidence is byte contradiction and committed inconsistency, never a node signature (§1 rule 1): bytes that do not hash to their address, two values for one address, a broken ByteCommit parent link, bytes used that disagree with the committed tree, a capacity signal whose ByteCommits do not meet its threshold, an assigned object not produced. (c) Valid evidence burns the member's stake DLV (§15), paid to no one (owner, 2026-11-15: "Happens when it takes its stake. It burns it."), and puts the operator on a deny list, with no vote; anyone may write the evidence, and every verifier checks it from the bytes. The staked member never leads its own stake vault's cell. (d) The member's seat is retired and rebound from the registry (§12), and Up/Down capacity signals govern admission and pruning (§13, §14). All of it needs the registry, which beta does not run (§13, owner decision 2026-10-28), and more than five operators to draw a replacement from (item 12). |
