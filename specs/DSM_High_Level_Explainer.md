---
title: Deterministic State Machines Explained Mathematically
document_role: engineering-source
source_format: PDF
conversion_policy: faithful
normative_note: The source PDF controls if conversion layout is ambiguous.
amendments: Owner amendments of 2026-09-22 are marked "Amendment" in the text. Where marked, this Markdown governs over the source PDF.
---

# Deterministic State Machines Explained Mathematically

> **Engineering-source conversion.** Original wording and section numbering are preserved. `Source PDF page` markers provide publication traceability. Formatting added by this Markdown edition (stable section anchors, Markdown tables, and conversion notes) is non-normative. Where a diagram's spatial layout matters, the source PDF graphic controls.


<!-- Source PDF page 1 -->

**Subtitle:** Bilateral State, Sparse Merkle Trees, Determinism, Precommitment, Linear Resources, Canonical State Chaining, and Conflict-Local Finality

**Author:** Brandon Ramsay
**Organization:** Irrefutable Labs Inc.


## Abstract
The Deterministic State Machine (DSM) is a guarded, linear, forward-only, constraint-based state
architecture. Its purpose is to make state validity derivable from canonical cryptographically committed
state rather than from a global ordering authority.
DSM does not require a blockchain, validator set, sequencer, mempool, gas market, clock-based
transaction ordering, or global consensus mechanism for ordinary state evolution. Instead, validity
is established locally from canonical bytes, bilateral relationship chains, Sparse Merkle Tree (SMT)
commitments, cryptographic precommitment of candidate futures, deterministic guards, explicit
linear-resource consumption keys, signatures, policies, and proofs.
The important architectural change is not merely that DSM orders fewer things. DSM removes
global ordering from the state-validity mechanism. Where an application itself requires an ordering
relation, that relation can be represented explicitly and deterministically inside committed state or
policy rather than being supplied by a universal external transaction-ordering system.
Multiple possible futures may be precommitted from one parent state. However, conflicting futures
over the same linear resource are forced to derive the same authoritative resource-consumption key.
Once one such resource is consumed in a realized state lineage, a second conflicting consumption
contradicts the validity rules.
The mathematics needed to understand the construction is intentionally elementary. Functions,
sets, Boolean logic, hashes, trees, algebra, and proof by contradiction are sufficient to understand the
principal safety theorem.
Throughout the paper, shaded comparison boxes explain how Bitcoin solves the corresponding
problem and where DSM differs architecturally. These comparisons do not rely on claiming that
Bitcoin is defective. Bitcoin deliberately solves global decentralized monetary ordering with proof of
work and UTXOs. DSM solves the state-transition problem differently: by making conflict, linearity,
authority, and admissible futures properties of authenticated state itself.


<!-- Source PDF page 6 -->

## Part I — What Is Claimed, and Who Decides
The reader’s objections, answered in the order they occur. The mathematical claims used here are
constructed and proved in Part II. Operational claims about storage, position binding, leader selection,
and offline identity are stated explicitly as protocol assumptions and implementation obligations, and are
revisited in Parts IV and V.


<!-- spec-section: DSM-HL-001 -->
### 1 The Central Question
A distributed system must answer a basic question:

If several machines can propose changes to state, how does a verifier know which changes are
valid?

A common answer is to construct a universally ordered history.
For example,

T1 < T2 < T3 < T4 < T5 .
If everybody accepts the same ordering, then a conflict can be resolved by asking which transaction
came first in the accepted history.
DSM takes a fundamentally different approach.
It asks:

Can the validity and conflict rules be represented directly inside cryptographically committed
state so that a verifier does not need a global ordering service at all?

DSM’s answer is yes.
The core safety objective is:

For one committed linear resource, two conflicting consumptions
cannot both occur in one valid realized history.

This does not require every operation in the entire system to be placed into one total order.
Instead, each transition carries enough canonical structure for a verifier to determine whether it is a
valid continuation of the state it claims to extend.

<!-- spec-section: DSM-HL-001-1 -->
#### 1.1 Candidate Futures Versus Realized Futures
DSM permits multiple candidate futures.
Suppose state s has candidates

P (s) = {c1 , c2 , c3 }.
All three candidates may be legitimate possibilities.
But possibility is not realization.

candidate future ≠ realized future
The safety property concerns which candidates can become part of one valid realized state lineage.


<!-- Source PDF page 7 -->

#### Bitcoin Comparison

Bitcoin solves double-spend prevention by maintaining a shared proof-of-work blockchain from which
the accepted UTXO state is derived.
Conflicting transactions may exist, but the accepted chain history determines which spend survives.
DSM does not use a global chain-selection rule as the state-validity mechanism.
Instead, a conflicting set of DSM branches is tied to a common linear resource. The shared resource
is consumed once, and the canonical successor state records that fact.
#### Architectural consequence
DSM removes the requirement that unrelated state transitions participate in one common ordering
contest.
The conflict rule travels with the state resource itself.


<!-- spec-section: DSM-HL-002 -->
### 2 The Entire DSM Idea in One Diagram

Canonical parent state


Precommitted candidate futures


the successor becomes the next parent
Deterministic guards


Canonical linear-resource descriptors


Derived shared resource-consumption keys


Consumed-resource set Σ


Canonical successor state


Next precommitted future space

Colour key used in every diagram:

parent state        candidate          resource / key      realized   rejected                                           evidence


The system therefore forms a repeating cycle:

state → candidate space → guarded realization → resource consumption → new state


<!-- spec-section: DSM-HL-003 -->
### 3 Six Answers Before the Mathematics
A reader coming from Bitcoin or Ethereum will not read this document in the order its mathematics
is built. They will read it with a list of objections, and each time an objection is not answered on the


<!-- Source PDF page 8 -->

page where it occurs they will fill the gap themselves, usually with “validator set,” “hidden consensus,”
“payment channel,” or “trusted database.” The rest of the document would then be spent undoing a
misconception it allowed to form.
So the answers come first, in one table, with the section that earns each one. Everything after this
section is explanation, not suspense.

| The question the reader has | The answer, and where it is earned |
|---|---|
| What replaces global chain ordering? | Deterministic derivability from committed state. A verifier recomputes validity from the parent, the candidate, and proofs; it never asks which transaction came first in a shared history. (Sections 6, 52) |
| What stops two branches consuming one resource? | They derive the same consumption key K from the same committed parent and the same resource descriptor. Realization adds K to a monotonic consumed set Σ; the second branch fails the check K ∉ Σ. This is a theorem, not a policy. (Sections 7–8, 52) |
| What if Bob and Charlie see different branches? | Alice’s balance is one resource in Alice’s own device root, and that root carries a position. Each position has one cell, and one member of the storage set, its leader, is derived from the position and the committed root. Alice writes her signed root claim there first. The first claim that names the cell at the leader is the one that counts; only Alice can sign one. Charlie reads the next cell before accepting. Two phones do not help her. (Section 9) |
| Who determines whether a transition is valid? | The recipient. Bob verifies what Alice presents against his own copy of the frontier and the committed policies. No third party is consulted for validity, and no third party could be. (Sections 5, 11, 12) |
| What does storage determine? | Persistence and availability, nothing else. A storage node holds no key and signs nothing, never evaluates a guard, never computes a balance, never refuses a value and never compares one with another. It keeps what it is given, in the order it arrived, and returns it. Every byte it returns proves itself. (Section 11) |
| Is there a quorum? | No. For each cell, one member of the owner-committed storage set is the leader, computed by a deterministic shuffle seeded from committed state; no node id and no availability view enters the seed, and no node knows which cells it leads. The writer writes to the leader first, then to the other members. The first object naming the cell at the leader is the winner; the value is final once the leader and two other members hold it. The verifier reads the members raw and derives both facts itself. Nobody votes, nobody counts toward a threshold, and the other members are copies. (Sections 9, 11, 63) |

The reader who holds those six answers can read the rest of this document as a proof that they are
true, rather than as a search for whether they will be.


<!-- spec-section: DSM-HL-004 -->
### 4 The Two Halves of an Agreement
One more frame before the mathematics, because it is the frame the whole system is easiest to hold in.
Every agreement between two parties has two halves, and DSM settles them in different ways.

Truth. Given the prior state, is this a possible and truthful outcome? The state machine settles that
by construction. A transition that is not a valid successor of the state it claims to extend cannot be
built: it fails the realization predicate of Part II and therefore never exists as a state. So a malformed or


<!-- Source PDF page 9 -->

malicious transition is not something a verifier has to discover and discard; it is not producible in the
first place. This is what lets a local operation be trustworthy at global scale without global coordination.
Two parties settle between themselves, and the result is true for everyone, because everyone who holds
the bytes recomputes the same answer.

Consent. Out of the outcomes that are possible and true, which ones do the parties actually agree
to? Truth alone does not settle that. An outcome can be true and still not be one the other side would
accept, because the other side may have terms. Consent is the parties’ own, and it is captured in one of
two ways depending on whether the other party is present.

- Offline, both parties are present. They decide on the spot what their terms are, and if both
agree, both sign. Liveness is there, so consent is gathered live (Part IV).

- Online, movement is unilateral (Section 12) and the other party need not be present, so its
consent has to exist already. That is what a Deterministic Limbo Vault is: one party’s terms, stated
ahead of time and committed into its own state, so that anyone who meets them completes an
agreement the owner already consented to, without the owner being there (Sections 58 and 63). A
bilateral chain converges to global consistency without global coordination, and the vault is how
one side of an agreement is supplied in advance.

#### Key Idea

Truth is never negotiated, on any path: the transition predicate settles it. Consent is always the
parties’ own: gathered live when both are present, and posted in advance as a vault when one is not.

Both halves are recomputable by anyone who holds the bytes. The difference is only where the second
half comes from: two live signatures, or one committed set of conditions and one transition that meets
them.

#### Just enough notation to read Part I
Part I uses the following symbols before they are formally constructed in Part II. The constructions are
exact there; here they are only named.

State s, root ρ. A device’s core state is committed by ρcore , the root of a Sparse Merkle Tree over the
device’s leaves; the full state commitment ρ additionally binds the digests of the precommitted
candidate space and the guard family. Changing any of them changes ρ.

Position u. In online mode, u is a committed integer position that increments on every value-moving
advance. More generally, u is the mode’s monotonic progression object. A root is always presented
together with its position, (ρ, u).

Candidate, realized. A candidate is a successor a device is allowed to construct from s; many candidates
may exist at once. A successor is realized when a counterparty accepts it and it becomes part of
the lineage. At most one conflicting consumption of a linear resource can occur in one valid realized
lineage; showing why is the job of Part II.

Guard g. A deterministic predicate a candidate must satisfy to be accepted: a signature, a hash preimage,
a threshold, an arithmetic bound. Some guards are static (their family is written G5 ); some depend
on what has already been realized (G7 ).


<!-- Source PDF page 10 -->

Resource descriptor x, key K. A descriptor names the thing being consumed: a balance, a vault
generation, a recovery generation. The consumption key is derived as K = κres (s, x) from the parent
state and the descriptor, and only from those, so two candidates that consume the same thing from
the same parent derive the same K whatever else they differ in.

Consumed set Σ. The set of keys already consumed in a lineage. It only grows. The realization rule
includes K ∉ Σ.

Relationship chain. Every pair of parties A ↔ B has its own hash chain with its own leaf in each
device’s tree. Chains never share a parent, key, or counterparty.

Mirror, register. Storage nodes hold copies of committed roots and receipts (the mirror) and a set of
keyed cells, one per (genesis, device, position) (the register), each with one leader member derived
from committed state. Neither validates anything, and a member never refuses a value.

That is all Part I needs. Where a section in Part I relies on a claim that Part II proves, it says so and
gives the reference.


<!-- spec-section: DSM-HL-005 -->
### 5 The Six Questions Every Transition Must Answer
Given parent state s, candidate successor s′ , and witness w, DSM asks:

1. Was s′ actually precommitted by s?

2. Has the correct deterministic guard been fulfilled?

3. Does s′ preserve the required state structure?

4. Are the linear resources required by the branch still unconsumed?

5. Does the transition obey committed deterministic policy?

6. Does it satisfy any mode-specific requirements?

The full acceptance predicate is

Accept(s, s′ , w) = CandidateOK(s, s′ )
∧ GuardOK(s, s′ , w)
∧ StructuralOK(s, s′ )
∧ LinearityOK(s, s′ )
∧ PolicyOK(s, s′ )
∧ ModeOK(s, s′ ).

Every term is Boolean.
Therefore,

Accept(s, s′ , w) ∈ {True, False}.

> **Amendment A1 (owner, 2026-09-22) — acceptance stays binary.** A transition either satisfies the full acceptance predicate or it does not execute. There is no third kind of protocol truth. Everything that can be decided from evidence already in hand is evaluated first, and a transition found Invalid there never reaches the network layer (Amendment A4).
>
> - **Evidence that cannot be obtained yet is not a verdict.** If the network evidence the predicate needs is not currently in hand, Accept has not been evaluated. The attempt does not execute and can be retried. Fetching and retrying belong to the network layer beneath the protocol, and Unavailable is never a value of any protocol predicate. Software may report it through an API status such as Pending or Unavailable, so that it retries rather than reporting the transition as invalid. Both layers can end in Invalid. Evidence obtained from the network is checked like anything else and can show the transition Invalid, for example a register cell holding a different root. And when retrying ends without the evidence, the transition does not execute: Accept is False, nothing moves, and nothing is recorded. Where other parties depend on the outcome, retrying ends only through the challenge rule of `DSM_Storage_Node_Specification.md` §9.1, so every verifier reaches the same result at the same point.
> - **Nothing negative is recorded.** A transition that does not execute changes no state, and nothing negative is recorded anywhere. Bytes written while it was attempted (a losing attempt, a challenge, a chain that never completed) stay in storage as raw material, and are never a verdict.
>
> Where something else waits on the outcome, the subsystem derives for itself, from raw reads, whether a transition that has not executed can still execute. SoFi does this for a vault's attempt slots (SoFi §23, §24). The next trade against a vault needs a reliable available balance, so it proceeds only once the trade ahead of it has either realized or can provably never realize. Treating "not yet" as "never" there would let two trades spend the same reserves; treating "never" as "not yet" would stall the vault. A pending outcome can be brought to an end by the challenge rule of `DSM_Storage_Node_Specification.md` §9.1.


<!-- Source PDF page 11 -->

<!-- spec-section: DSM-HL-006 -->
### 6 DSM Does Not Need Global Ordering
This point deserves explicit wording.
DSM does not merely reduce global ordering.
It removes global ordering from the validity mechanism.
The system’s validity rules are expressed through:

- canonical parent state;

- explicit dependencies;

- bilateral chain adjacency;

- authenticated roots;

- precommitted successor space;

- deterministic guards;

- linear-resource consumption;

- policy.

If an application requires a sequence relation, that relation can be encoded as part of state.
For example, if an application needs:

x1 ≺ x2 ≺ x3 ,
that dependency can be represented explicitly in the canonical state machine.
It does not require the entire network to globally order unrelated operations alongside it.

#### Bitcoin Comparison

Bitcoin intentionally constructs a global proof-of-work ordering for monetary transactions.
DSM does not use a universal transaction-ordering system.
#### Architectural consequence
Ordering becomes an explicit state constraint only when the application semantics require it.
It is not an infrastructure requirement imposed on all state.
Therefore DSM sacrifices neither deterministic validity nor linear-resource safety by removing global
ordering from the architecture.


<!-- spec-section: DSM-HL-007 -->
### 7 Concrete Double-Spend Example
Suppose Alice controls one 10-unit resource xA .
Two candidates are precommitted:

cB : 10 → Bob,


cC : 10 → Charlie.
Both consume the same source generation.
Therefore:


<!-- Source PDF page 12 -->

KB = κres (s, xA )
and:

KC = κres (s, xA ).
Hence:

KB = KC = K.
Initially:

K ∉ Σs .
Suppose Bob’s branch realizes.
Then:

ΣB = Σs ∪ {K}.
Charlie’s branch would now require:

K ∉ ΣB .
But:

K ∈ ΣB .
Therefore the second conflicting realization is invalid.


<!-- spec-section: DSM-HL-008 -->
### 8 Both Candidates Can Look Valid
A careful reader will notice something about the example above.
Charlie’s branch is rejected after Bob’s branch has been folded into the lineage. Before that, against
Σs alone, both branches pass every check: both are precommitted, both guards can be satisfied, both
derive K, and K ∈ / Σs .
That is not a flaw. It is the same situation as Bitcoin, and it is worth saying so plainly.
Two Bitcoin transactions spending the same UTXO are each individually valid. The scripts verify,
the signatures verify, the input exists. What decides between them is not validity; it is which one the
chain includes.
DSM has the same two-valid-candidates moment. What differs is what settles it.

#### So who picks?
In Bitcoin, the chain picks, and the chain is a global object that many parties contend to extend.
In DSM, nobody picks, because there is nothing to pick between at the point where it matters. A
resource has one acceptor, and that acceptor’s accept step is atomic: the successor root and the updated
Σ are adopted together or not at all. Whichever candidate the acceptor folds in first has consumed K by
the time the second is evaluated. There is no window in which two candidates are both accepted and
awaiting resolution.

Bitcoin: two valid candidates → ordering contest → one survives
DSM: two valid candidates → one atomic accept → the other is no longer valid


<!-- Source PDF page 13 -->

#### Bitcoin Comparison

Bitcoin readers already know that “valid” and “confirmed” are different words. DSM keeps that
distinction and renames the second half: a candidate is valid against a parent, and it is realized once
the one acceptor has folded it into the lineage.
#### Architectural consequence
The step from valid to realized is a local, atomic accept at one party, not a global contest. There is
no interval during which two conflicting candidates are both “accepted but unresolved.”
#### Tradeoff / boundary
The static form of the theorem, where at most one candidate even passes the predicate, is a property
of selector families only. The explainer’s uniqueness theorem in Section 52 is the realized-history
form, which is the one that covers every family.


Bitcoin                                        DSM

Parent state s
Spendable UTXO U
linear resource x


Transaction TB        Transaction TC          Candidate cB          Candidate cC


Accepted proof-of-work                        Shared consumption key
chain history                                  K = κres (s, x)

conflict resolved by ordering         conflict excluded by one key, consumed once


<!-- figure-note: Figure 1; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 1: Different double-spend exclusion structures. Bitcoin resolves conflicting spends through the accepted
proof-of-work chain. DSM binds conflicting candidates to the same canonical linear-resource consumption key.

#### Bitcoin Comparison

#### Architectural consequence
DSM does not need a globally ordered chain to establish the exclusivity of the resource.
The exclusion condition is already committed into the resource state.
#### Tradeoff / boundary
This is a state-safety theorem about one parent and one verifier. The harder case, one payer and
two verifiers who never speak, is the subject of the next section.


<!-- spec-section: DSM-HL-009 -->
### 9 Same Balance, Two Counterparties
The sections above showed two candidates from one parent state.
A Bitcoin reader will immediately ask a harder question.
Suppose Alice does not present two candidates to one verifier. Suppose she presents one candidate to
Bob and a different candidate to Charlie, and Bob and Charlie never speak to each other.
This is the unconfirmed double spend: pay two merchants with the same coin and hope neither learns
about the other before the goods change hands.
Set it up in DSM terms.


<!-- Source PDF page 14 -->

Alice holds a balance of 10. She has a relationship with Bob and a relationship with Charlie:

rAB ,        rAC .
Step one. Alice constructs and presents a transfer of 10 to Bob over rAB . Her device state advances:

s0 → s1 ,        ρ0 → ρ1 .
Two words matter here and will be kept apart throughout: the transfer is constructed and presented
by Alice; it is accepted and realized only when Bob’s verifier says so. What Bob requires before saying so
is the subject of this section.
Step two. Alice constructs a second transfer of 10, this time to Charlie over rAC , and builds it from
s0 as if step one had never happened.

#### Why the relationship chains alone do not catch it
The two relationship parents are different resources:

xAB = (relationship, kAB , hAB,n ),         xAC = (relationship, kAC , hAC,m ).
They derive different keys. Neither chain knows about the other. Relationship linearity is not what
stops this case, and neither is the non-crossability of Section 10: Alice is not replaying a Bob transition
to Charlie, she is building a fresh, correctly addressed A ↔ C transition from a stale root.

#### Where the balance lives
Alice’s balance is not stored inside either relationship chain. It is a leaf in Alice’s device SMT, committed
by her core root ρcore .
Its resource descriptor is holder-scoped:

xbal = (cpta-balance, GT , PT , Alice).
Both transfers consume the balance. Both therefore derive the same key from the same parent:

Kbal = κres (s0 , xbal ).
After step one:

Kbal ∈ Σ1 .
The transfer to Charlie is a second child of s0 consuming a key that s1 already records as consumed.
By the uniqueness theorem it cannot join the lineage that contains s1 .
But Charlie has never seen s1 . Against s0 alone, the transfer to Charlie looks perfect: the rAC leaf is
present, the balance leaf reads 10, and Kbal ∉ Σ0 .
So the remaining question is exactly the Bitcoin reader’s question:

How does Charlie know that s0 already has a child?


<!-- Source PDF page 15 -->

#### The committed position counter
Every DSM device root carries a committed progression object u (see the state object in Section 29). In
online mode it is a position counter. Every root advance increments it:

(ρ0 , n) → (ρ1 , n + 1).
The counter is inside the root, so the root cannot advance without the counter and the counter cannot
advance without the root.

#### What Charlie holds
A relationship is not created by first contact. It is created by both sides taking the counterparty’s
committed device state from the storage-node mirror and verifying it. From that moment Charlie holds
Alice’s committed position:

(ρA , uA ).
Charlie does not trust the mirror. He verifies the signed root chain that produced (ρA , uA ). The
mirror supplies bytes; Charlie supplies the verdict.

#### The check at acceptance
When Alice presents a transfer to Charlie, the presented parent carries a position. Once he has
checked everything he can from what he already holds (Amendment A4), Charlie asks one question: what root does Alice’s device hold at the next position?
He can ask it because every value-moving advance of a device root has to be registered. The storage
set keeps an economic-root register : a cell for each

(G, DevID, position),

where G is the genesis and DevID the device. The cell’s key is derived from those three values, so anyone
can compute it. So is the cell’s leader : one member of the storage set, chosen by a deterministic shuffle
seeded from G, DevID, the position and Alice’s validated root at the previous position. No node id and
no availability view enters the seed, so nobody, Alice included, can choose the leader, and no node knows
which cells it leads.
What Alice writes there is a signed root claim, and only Alice can sign one. She writes it to the leader
first, then the same bytes to the other members. A member keeps everything it is given, in arrival order;
it authorizes nothing, refuses nothing and compares nothing (Section 11). The rule that decides the cell
is Charlie’s to evaluate, from raw reads: the root at position n + 1 is the first claim naming that cell at
the leader, and it is final once the leader and two other members hold it. A claim the leader does not
hold is never final, and if the leader is unreachable the cell waits; no other member stands in, because a
fallback chosen by who is reachable would let two writers settle at two different nodes. There are exactly
three outcomes:

- The cell holds a root that is not the one Alice is presenting. Alice’s device has already moved past
n; the presented parent is superseded. Reject.

- The cell is empty. Charlie will accept only once Alice has registered the Charlie-transfer root at
n + 1 and Charlie has derived it final from his own reads. If Alice will not register, Charlie does not
accept.

- The cell holds exactly the presented root. Accept.

> **Amendment A10 (owner, 2026-10-01) — an occupant proves its own authority for the cell.** Owner ruling on the 2026-10-01 security pre-audit. The audit found that a claim signed under any key, or a conditional SoFi claim with no signature, was recognized at another device's cell, so anyone could occupy a device's next position before it did. The ruling: "If an object can win/occupy a root position, the object itself proves authority for that position."
>
> "Only Alice can sign one" is enforced from the bytes in hand. Every object that can occupy one of a device's position cells carries its signing key and the device's attestation digest `AttA`, and is recognized only when its signature verifies over its canonical bytes under that key and `derive_devid(key, AttA)` is the `DevID` the cell belongs to (`DevID = H(DSM/devid ‖ AK ‖ AttA)`). That covers a root claim and a SoFi conditional claim `C_q` at `K_root(q)`, and a SoFi fulfillment at `K_ful(q)` (SoFi Amendment S20 gives their formats). Recognition fetches nothing.
>
> An object that fails either check is not an occupant: it is neither a rival nor a winner, however early it arrived.

> **Amendment A4 (owner, 2026-09-22) — order of checks at acceptance.** The receiver first evaluates everything it can decide from what it already holds: it decodes the presentation, verifies its signatures and the payer's signed root chain, and runs the precommitment, guard, linearity and policy checks as far as the evidence in hand allows. If any of these is Invalid, the transition is Invalid and the network is never touched. Only then does it read the register cell and fetch any other evidence it still needs. This supersedes the order drawn in Figure 2 (§12), which places the register read before the precommitment and guard checks.
>
> - **Why checks on what is in hand come first.** A transition that is invalid on what the receiver already holds never reaches the network part: no storage read is spent on it, and no one's cell is read on its behalf.
> - **Why authentication comes before the register read.** The cell's leader is derived from the payer's validated root at the previous position, so the receiver cannot even compute which member to ask until that root is verified.
> - **The verdict does not depend on the order.** Accept is a conjunction, so every order gives the same result. The order binds only what the receiver does on the way: nothing is fetched from the network for a transition that is already Invalid on what the receiver holds.

> **Amendment A8 (owner, 2026-09-30; corrected the same day, and for credit sources 2026-10-01) — frontier-relative verification.** A receiver never replays a payer's history to genesis, and it never takes an authenticated root for a valid transition: they are different facts. Root-chain continuity says which ordered roots are authoritative; each step of the receiver's segment must still explain `ρ_n → ρ_{n+1}`.
>
> - **The frontier.** The receiver's frontier for an identity is the last coordinate `(ρ, u)` of that identity it validated itself: the coordinate of a step it accepted from it, or the end of a segment of it the receiver validated whole on the way to such a step, a credit source's step included. Where it has none, its frontier is the identity's activation root, authenticated by its device identity. A root an identity merely claims is never a frontier, and a frontier becomes trusted only after the complete segment to it has passed validation.
> - **The segment.** For each position in the frontier-to-parent segment, the receiver authenticates the authoritative signed root claim and verifies the transition producing that root against its authenticated parent, using only that transition's directly required evidence and the provenance of its credits, each held to account as below. The claim is final at the register cell the receiver derives from `(G, DevID, position)` and the root it authenticated at the position before, its signature verifies under the payer's authenticated key, and the positions follow in order; the register proves which signed claim occupies each authoritative position in that lineage and excludes a conflicting claim from also being authoritative there.
> - **Credit sources (owner, 2026-10-01).** A credit's source is held to account the way the payer is. The receiver validates the source identity's segment backward from the referenced source step to the latest frontier it holds for that identity, verifying every economic transition in that segment, and the source step itself is an online transfer's debit. A root the source merely registered is not thereby valid ancestry: "admitted" means only that the source signed it, and a source walked by its root claims alone could invent a root and pay out of it through a second wallet of its own. The coordinate each source step reaches is a frontier for that source for the rest of the verification, and the receiver records it with the acceptance, so a later credit from that source is validated only over the new suffix. When the walk reaches its budget before a trusted frontier, the result is incomplete and retried, never an accepted credit. A debit, a policy change and a relationship leaf are each checked by their own transition predicate. Owner ruling, 2026-10-01: “Apply A8 transitively to credit sources. Validate each source identity backward from the referenced source step to the latest locally trusted frontier for that identity. Every economic transition in that segment must be verified. A frontier becomes trusted only after the complete segment to it has passed validation. Never treat "admitted" or "signed" alone as proof of valid economic ancestry. If validation reaches the walk budget before a trusted frontier, fail closed as incomplete/retry; do not accept the credit. Cache/update validated frontiers so subsequent interactions validate only the new suffix.” Succinct recursive validity proofs are the intended longer-term replacement for the walk and are not part of this amendment.
> - **The offered step.** The transition presented to the receiver is validated the same way, with the precommitment, guard, linearity and policy checks (Amendment A4).
> - **SoFi positions in the chain.** A position inside that segment whose claim is conditional (`C_q`) selects no root by its bytes alone. The receiver derives the root it selected from SoFi's public objects for that position only (SoFi Amendment S15) and continues the chain from it. It does so only for such positions inside its own frontier-to-parent segment that it has not resolved before.
> - **Never read.** Anything behind a frontier the receiver holds for the identity being walked, the payer or a source, and any position outside the segments it validates.
>
> **Superseded for acceptance by Amendment A14 (owner, 2026-10-06).** The frontier walk above, and its extension to credit sources, are no longer how a receiver verifies a peer: a peer's step is validated one hop, from its own parent. **Restored for acceptance by Amendment A19 (owner, 2026-10-20)**, below: a step's parent is the root the receiver validated before it, and the walk runs from the receiver's own frontier. **Removed again by Amendment A28 (owner, 2026-11-03)**, below: a peer's step is validated one hop, as Amendment A14 states.

> **Amendment A14 (owner, 2026-10-06) — one-hop acceptance.** Online acceptance is local and constant (owner paper, *Deterministic State Machines as Guarded Linear Constraint Systems*, July 2026: Definition 57, "a receiver accepts a candidate only if the candidate is adjacent to the receiver's current local frontier for the named relationship or object, the candidate satisfies Step, and no local pending lock for the same consumed parent blocks the transition"; §29; Remark 6). A receiver validates a peer's step from that step's own parent and reads nothing behind it. There is no frontier and no walk. **Superseded for acceptance by Amendment A36 (owner, 2026-11-15)**, below: a receiver keeps each payer's last proven state and checks every step since; the step itself is validated as A14 states. **Superseded for acceptance by Amendment A47 (owner, 2026-12-14)**, below: a payer's step is accepted only through its carry; the step itself is still validated as A14 states.
>
> - **Discovery.** For the peer's step at position `n`, the receiver reads `K_root(n)`, a hash of `(G, DevID, n)` independent of any route, at every member of the register. What it finds there is where to look, never authority (Rule 7: a verifier never accepts a transition because a storage node served it).
> - **The parent.** For each claim of the peer found there, the parent is the root its own transition witness was built on (`pre_economic_root`), and the activation root at position 1.
> - **Finality (Tripwire).** The claim must be the one final at the cell routed from that parent. Exactly one claim may survive: none leaves the step not yet established, and two, each final at the cell routed from its own parent, are a fork and are refused, never one chosen.
> - **The step.** The transition is validated from that parent with the same predicate any device runs (`advance_validated`): candidate, guard, structure, linearity, policy (conservation and non-negativity), and the witness must have been built on exactly that parent.
> - **Credit sources.** A credit's source is the source's own step, validated the same way, one hop. It must be an online transfer, a debit that names no source of its own; nothing behind it is read.
> - **Conditional positions.** A conditional claim at `n` selects no root by its bytes. Its parent is one of the roots the claims at `n − 1` commit: the root a single-root claim there installed, or either root a conditional claim there commits. The claim at `n` must be final at the cell routed from exactly one of them; that root, with the claim it names, is the parent, and the root `n` selected is derived from SoFi's public objects (SoFi Amendment S15). Nothing at `n − 2` is read, so trades made back to back resolve one hop each.
> - **Cost.** A constant number of lookup stages, whatever `n`: one probe and one routed read for each claim found, at most one position back for a conditional claim, one step for each credit's source.
> - **Boundary.** First contact is not a special case. Against a sender that controls both ends of an invalid step, DSM's stated boundary is exposure and non-mergeability at reconciliation (owner paper §3.1), not a history walk at acceptance.
>
> **Superseded for acceptance by Amendment A19 (owner, 2026-10-20).** A step's parent is the root the receiver validated at the position before, never the root the step's own witness names. The discovery, fork, conditional-parent and cost bullets above, and the boundary sentence, no longer describe acceptance. **Restored for acceptance by Amendment A28 (owner, 2026-11-03)**, below: every bullet above describes acceptance again.

> **Amendment A19 (owner, 2026-10-20) — acceptance adjacent to the receiver's own frontier.** From the security audit of 2026-10-15 (finding SA-02): under A14 a step's parent was the root its own witness was built on, so a payer's software could build a valid step on a root it invented, and a receiver holding nothing of the payer accepted value that never existed. A claim is self-signed and the register stores whatever is written first, so nothing checked where that root came from. Owner's words, 2026-10-20: "Supposed to be checked against the storage nodes"; on the receiver's cost, "Why wouldn't you just recache with the update? … every time there's a new one, you recache and then you still only have one step each new time"; and "Get cracking." On what a frontier records, owner direction pasted into the session on 2026-10-21: "Record every successfully validated economic frontier, including those reached through read-only operations, rather than only through contact creation or transaction acceptance. Persist those frontiers atomically and ensure they can only advance after the complete segment has passed validation. Never promote a sender-supplied, registered, or merely signed root into a trusted frontier." This restores Amendment A8 for acceptance. It reads Definition 57's "adjacent to the receiver's current local frontier" as the receiver's own frontier, never a root the candidate names.
>
> - **The parent.** A step's parent is the root the receiver validated at the position before it: its frontier for the identity, or the end of the segment it validated from there. The claim at a position is the one final at the cell routed from that root. The root the step's witness names must equal it (`advance_validated` refuses any other), and is never taken in its place.
> - **The frontier.** As Amendment A8: the last coordinate of the identity the receiver validated itself, or, where it holds none, the identity's activation root, authenticated by its device identity. A frontier is trusted only once the whole segment to it has passed. It moves forward whenever the receiver validates a segment whole, whatever the validation was for: an acceptance, a contact add (below), or a read such as a SetupValid read or a holdings check. The walk's frontiers are recorded together, in one transaction, only after the walk has passed; a walk that fails records none, and a root a peer sends, registers or signs is never made a frontier. Nothing behind it is read again, so a receiver current with an identity validates one step per payment.
> - **Contact add.** Adding a contact is online (Amendment A3: nothing is accepted from a party that is not a pre-added contact). On adding one, the receiver validates the contact's lineage from its frontier for it as far as the register holds, and records the frontier it reached, so the contact's first payment is one step. The add does not wait for that validation. A validation that stops short, at its budget or on a read not yet decided, records the frontier its validated segment reached, and acceptance continues from there.
> - **Credit sources.** As Amendment A8 for credit sources: a source is validated from the receiver's frontier for that source, or its activation root, to the source step, and the coordinate reached is recorded with the acceptance.
> - **Cost.** One step per payment from an identity the receiver is current with. Otherwise, the steps it has not yet validated, of the payer and of each credit's source, within the walk budget; past the budget the step is held and retried, never accepted.
>
> **Removed by Amendment A28 (owner, 2026-11-03).** No part of this amendment describes acceptance. A receiver keeps no frontier for a peer and walks no lineage.

> **Amendment A28 (owner, 2026-11-03) — one-hop acceptance restored; the frontier walk removed.** Owner's words, 2026-11-03: "a14 worked the whole fucking time. Put it back. Get rid of your a19 bullshit". The owner's position is that the regular protocol's checks already cover each transition, and that finding SA-02 assumed a state nobody showed could be reached. This amendment records that ruling. It is not proven by any test: the record marks SA-02 confirmed from reading the mechanism, no run has shown the attack end to end, and the tests that read on it hand-build their state rather than reaching it through the protocol. **Superseded for acceptance by Amendment A36 (owner, 2026-11-15)**, below.
>
> - **Acceptance.** Amendment A14 as written: a receiver validates a peer's step from that step's own parent, reads nothing behind it, and keeps no frontier. Its discovery, parent, finality, step, credit-source, conditional and cost bullets, and its boundary sentence, describe acceptance.
> - **Removed.** Amendment A19 whole: the parent rule, the frontier, the validation on a contact add, and the recording of frontiers. Amendment A25's first and third bullets go with it, since there is no peer frontier to stand. Its second bullet stays: a cell two claims hold fails closed where it is read, and nothing accepted before is rolled back. SoFi Amendments S15 and S16 name Amendment A8's segment; they read as one hop, as they did under A14, with `q − 1` the one position back that A14's conditional bullet reads.
> - **Unchanged.** The EK steps a verifier recorded (SA-93), and a process keeping no verdict (SA-92).
> - **Offline boundaries, the owner's call.** A boundary is validated in its own step. It continues the account its previous boundary left where this receiver recorded that one, and where it recorded none, nothing behind the step is read to find it. This was the default the owner was told of and did not object to; it is not a ruling.
> - **Finding what a payer exposed, the owner's call.** Offline settlement used A19's walk to record the spends a payer's boundaries exposed. In its place a receiver holding a payment received offline scans that payer's positions by register key, from the position after the latest boundary it recorded and within a named bound, validating one hop only the steps whose manifest substrate is an offline boundary. A payer's next boundary past the bound is not found. This too was a default the owner did not object to, and not a ruling.
> - **A first spend: removed (direction pasted into the session, 2026-11-04: "the A28-specific exception does not stay. A14 is the authority.").** A receiver reads nothing behind the offered step at any position, position 2 included. The check this bullet held from 2026-11-03 is gone; CONFORMANCE §6.143 and §6.148 are its record.
> - **Conditional parents.** A conditional claim's parent is the root it names as its predecessor's, its void root, as the A14 line had it when A19 replaced it (SA-95, in part). Without this, an honest trader's back-to-back trades read as a fork: the same claim, final along both roots its conditional predecessor commits. This narrows Amendment A14's conditional bullet, which offered either root.
> - **Findings.** SA-02 is ruled by the owner, with no run having shown the attack end to end. SA-95 and SA-135, which were A14 mechanisms that A19 removed, are reopened. SA-95's part above is back; the owner's condition on it, that a conditional predecessor yields only its selected root, is not met.


<!-- Source PDF page 16 -->

In the story above, Alice presented a transfer to Bob at n + 1. Bob, being an honest acceptor, applied
the same rule: he treated the transfer as realized only once the cell at n + 1 held ρ1 . So either Alice
registered ρ1 , in which case Bob accepted and Charlie’s read returns ρ1 ≠ ρ′0 and he rejects; or she
never registered it, in which case Bob never accepted, holds candidate and receipt material rather than a
realized transfer, and Charlie’s acceptance is what forces ρ′0 into the cell. She cannot have both.
Bob’s own copy of the receipt is still on the mirror, and it is still useful: it is a second witness to the
same fact. But it is not what the argument rests on.

register cell
Alice s0     spend 10 to Bob       Alice s1           Alice registers
(G, DevA , n + 1)
(ρ0 , n)                          (ρ1 , n + 1)
first claim at its leader: ρ1

verified, not trusted


spend 10 to Charlie                    presents ρ′0 at n + 1                     Charlie reads cell n + 1
built from s0
at the leader and two others
(ρ0 , n) → (ρ′0 , n + 1)


rejected: cell holds ρ1 ≠ ρ′0
before any guard runs
Only Alice’s device can write Alice’s cells,
and it can write each one once.


#### Two wallets, one owner
The obvious way to try to defeat a check that relies on a counterparty is to be the counterparty. Alice
runs two wallets, W1 and W2 . She pays W2 from W1 at position n + 1 and tells nobody: no push to any
mirror, no receipt anywhere. Then W1 pays Bob from the same balance, also at n + 1.
If the position check were “ask the previous counterparty,” this would work, because the previous
counterparty is Alice. Bob would see W1 at n, accept, and Alice would hold the value in W2 while Bob
believed he held it too.
Against the register it fails in the same way as before, because the cell for (G, DevW1 , n + 1) belongs
to W1 , not to whoever W1 paid. Bob’s acceptance requires that cell to hold the Bob-transfer root. Either
it already holds the W2 -transfer root, and Bob rejects; or it is empty, Bob requires W1 to fill it with
ρBob , and from then on W2 ’s incoming receipt names a root at n + 1 that the register contradicts. The
next time W2 tries to spend that value to an honest acceptor who walks provenance back one hop, the
equivocation is a comparison of two leaves.
The register does not care who the counterparty was. It cares that a device can name one root per
position, and that the device is the only party who can do the naming.

#### Two roots at one position
Suppose instead that Alice tries to present a root at position n + 1 that differs from ρ1 . Then two distinct
roots claim the same position under the same device. That is a fork, and it is decidable on sight: any
party holding both compares two leaves and is done. The register exists so that the second leaf can never
be acknowledged anywhere honest; the fork is refused at the cell, not discovered afterward.

#### What this does and does not depend on
It depends on the leader keeping what it holds, in the order it arrived, across restarts and restores, and
never altering or losing it. That is the storage fault model, stated as such in Section 11 and listed in


<!-- Source PDF page 17 -->

Section 80. It does not depend on the storage node validating anything, ranking anything, refusing
anything, or signing anything; a node will store a nonsense claim perfectly consistently, and whether the
root inside it is the result of a valid transition is Charlie’s question. Storage remains outside the authority
path.
If the leader is unreachable, Charlie is not a weaker online verifier. He is, by definition, an offline
receiver. That case has its own machinery: the committed anchor counter, commit-time identity witnesses,
and the measurement gate of Sections 66–71.

#### Key Idea

Online, a device names one root per position: the first signed claim that reaches the cell’s leader,
and only the device can sign one. The double spend is not resolved later by a chain. It is refused at
acceptance by reading one cell.


#### Bitcoin Comparison

A Bitcoin merchant who accepts an unconfirmed transaction is exposed until the transaction is
mined, because a conflicting transaction may be mined first. The merchant cannot know, at the
counter, whether the coin has already been spent elsewhere. Confirmation depth is the remedy, and
it is a waiting period.
DSM requires no confirmation-depth waiting period for this case; acceptance still requires the cell’s
leader and two other members to respond. The payer’s committed position is part of the payer’s
state, the payer’s root at each position is the first claim its own device got to the cell’s leader, and
the receiver reads the next cell at the moment of acceptance.
#### Architectural consequence
The information a Bitcoin merchant is waiting for is exactly the information a DSM receiver already
has: whether the payer’s state has moved past the parent being presented. DSM commits that fact
as a counter inside the payer’s root and binds each position to one root: the first claim at the cell’s
leader, which nobody but the payer can sign and which no later write can displace.
#### Tradeoff / boundary
This is an online property. It relies on reaching the cell’s leader and two other members, and on the
leader keeping what it holds in arrival order, which is an availability and storage-integrity question,
not a validity one. A payer who withholds does not gain a second spend; the receiver simply cannot
accept, which is a liveness failure. When the leader is unreachable at the moment of exchange, the
cell waits and the receiver is in offline mode, where the offline machinery applies.


<!-- spec-section: DSM-HL-010 -->
### 10 A Transition Cannot Cross Relationships
There is a second exclusion in DSM that is easy to miss because it never needs a theorem. It is built into
the addressing.
Every relationship is its own hash chain. A ↔ B and A ↔ C do not share a parent, a leaf, a key, or a
counterparty. A transition that happened between Alice and Bob is not an object that can be picked up
and replayed between Alice and Charlie.
Look at what a transition on A ↔ B actually carries:
- its parent hAB,n , which is a node of the A ↔ B chain and of no other chain;
- its SMT leaf key kA↔B , which embeds both device identifiers;
- its resource descriptor xAB = (relationship, kAB , hAB,n ), and therefore its consumption key KAB =
κres (s, xAB );


<!-- Source PDF page 18 -->

- Bob’s signature, over canonical bytes that name Bob’s device.

Now try to present that transition to Charlie as a step on A ↔ C. It fails four separate times.

parent hAB,n              is not adjacent to hAC,m
leaf key kAB              ≠ kAC
consumption key KAB        ≠ KAC
signature by B              is not a signature by C
Any one of these is fatal. There is no reframing, re-keying, or re-signing that turns a A ↔ B object
into a valid A ↔ C object, because the relationship identity is hashed into every layer.

A ↔ B chain                  receipt for hAB,n → hAB,n+1
· · · → hAB,n → hAB,n+1                   kAB , KAB , sigB


replay into A ↔ C?


A ↔ C chain                     not adjacent / wrong leaf key
· · · → hAC,m               wrong consumption key / wrong signer

the relationship identity is hashed into every layer


This gives DSM three orthogonal exclusions, and it helps to keep them apart:

1. Within a relationship: the parent is a linear resource. Two successors of hAB,n cannot both be
realized (Section 52).

2. Across relationships: nothing transfers. A step on A ↔ B is not a candidate on A ↔ C at all.
This section.

3. Across relationships, same balance: the balance is a holder-scoped resource in Alice’s device
root, and the root register, read at its leader, is how the second counterparty learns the root has
moved (Section 9).

The first is a theorem. The second is addressing. The third is the register.

#### Bitcoin Comparison

In Bitcoin a signed transaction is a free-standing object. Anyone who holds the bytes can relay
them anywhere, and the network will accept them from any source, because the transaction names
a UTXO rather than a counterparty.
A DSM transition is not free-standing. It names its relationship in its parent, its leaf key, its
consumption key, and its co-signature, and it is valid only against that relationship’s frontier.
#### Architectural consequence
There is no “relay it somewhere else” attack surface. A transition that exists for one relationship is
meaningless bytes to every other relationship, and the verifier does not need a rule to reject it; it
simply fails to verify.
#### Tradeoff / boundary
This is scoping, not secrecy. Charlie can be shown the A ↔ B receipt as evidence of something (for
example, as a stitched proof in a multi-party workflow). What he cannot do is accept it as a step on
his own chain.


<!-- Source PDF page 19 -->

<!-- spec-section: DSM-HL-011 -->
### 11 Storage Nodes
This document will say “storage is not authority” many times. A Bitcoin reader will want to know what
a storage node actually is, because in their world the thing that stores the chain is also the thing that
validates it, and separating the two sounds like a trick.
The description below is of the shipping node: a Rust service in front of a PostgreSQL database,
speaking protobuf over TLS. The production set is six nodes across three cloud regions at roughly ninety
dollars a month. That number is worth holding in mind against what Bitcoin’s storage-and-ordering layer
costs.

#### The rule the code enforces
A storage node holds no key and signs nothing, ever. It never validates a protocol rule, never evaluates
a guard, never computes a balance, never refuses a value on protocol grounds (Amendment A2), never
compares one value with another, and
never decides whether a transition is valid. Economic and protocol payloads are opaque to it apart from
content addressing: it stores bytes under the hash of the bytes, keeps what it is given for a key in the
order it arrived, and returns what it holds. The node does not vary acceptance by what a payload would
parse as; an earlier store did, and it was replaced because a generic substrate cannot. Nothing in any
protocol-relevant path reads a clock; ordering inside the node uses logical ticks.
Inter-node gossip exists, and it is state synchronisation only: no leader election, no Raft, no Paxos
between nodes, no vote.

> **Amendment A2 (owner, 2026-09-22) — payment is the one refusal.** A node may refuse a write addressed to an account that has not met the one-time spend-gate below. It refuses nothing else, and nothing on protocol grounds. It may also refuse a write addressed to an account whose storage credits are exhausted: the spend-gate is the first payment and credits are the continuing one, so an account keeps paying for its storage (owner, 2026-09-23). Both refusals are keyed on the account written to, and both are outside beta.
>
> - **Paying and getting through are separate.** A party pays for storage with credits (storage spec §17); how a payment is split among the five members of its set is open (storage spec §24, item 9). A write goes through once its route chain has three links (Amendment A6), so the other seats carry what one member refuses.
> - **The one exception is a leader.** No member stands in for a cell's leader, so if a member refuses a cell it happens to lead, that cell waits until the party opts the member out or the network cuts it. That is a stall, never a change in validity.
> - **No further protection is needed.** A node is one of five. Refusing a paying customer loses that customer and counts against the node's performance score, for a negligible gain.
> - **Enforcement is keyed on the account the write is addressed to, never on who is writing.** Anyone may still carry a paid-up party's bytes, and the node never checks the writer (Amendment A3).
> - **It never applies to DLVs.** Creating a vault consumes its creator's credits like any write; after that, a vault's storage never depends on anyone's payment, because everyone depends on it.
> - **Storage is paid on-chain with credits.** Credits are charged by storage used at a fixed network price, counted in storage and never in time, and checked by the receiver like any debit (storage spec §17). Before acting, a client checks its own credit balance.
>
> Details: `DSM_Storage_Node_Specification.md` §16–§19.

#### What it stores
Immutable objects. A payload P in namespace N is stored at

addr = H(DSM/storage-object ∥ N ∥ H(N ∥P )),

computed by the node from the input. A caller-supplied address is checked, never used as the
key. There is no update path and no overwrite path in the code, not an update path that refuses.
Replaying identical bytes re-acknowledges; different bytes at the same address are reported as
corruption. On read the node recomputes the address before serving. The client re-hashes anyway,
because a check performed by the party being verified is not a check.

Per-device tip mirror. A public head and encrypted per-relationship leaves, keyed by device and
relationship. This is where a counterparty’s copy of a receipt lives: a second witness to a device’s
frontier, alongside the register below.

Inbox spool. Unilateral delivery for the offline counterparty. Envelopes are strictly versioned, ordered
by insertion, and read from a position; nothing is marked, hidden, expired or removed after a write. The
node never opens the envelope and checks nothing about it (Amendment A3), and every payload it holds is
ciphertext (Amendment A7).

> **Amendment A3 (owner, 2026-09-22) — routing exists only through a pre-established contact, and the node never checks the writer.** This replaces the admission gates the source placed at the node (canonical encoding, device authentication, a replay-protected message id, and a recipient key).
>
> - **A message goes to a relationship, never to a genesis account.** The relationship is the address: Its inbox address is per relationship and changes every step: the hash of the recipient's genesis, the recipient's device id and the relationship's current chain tip (owner, 2026-09-23). Nobody can send to a party it has not pre-added: with no relationship there is nothing to address.
> - **Both ends check.** The sender's device sends only over relationships it has pre-added. The recipient's device reads only relationships it has pre-added, and accepts only messages signed by the other device of that relationship. The checks the source listed are performed by the devices at both ends.
> - **The node does not check who is writing,** not even whether the writer is one of the relationship's two devices. A node that can check can block, and blocking is an authority a node must not have. For a relationship's inbox, Amendment A34 replaces this bullet: a write is stored only when it carries the key its inbox address is bound to (at a relationship's first inbox, the writer's published first-inbox lock, Amendment A37), a check the protocol makes the same way on every node. For any cell one party owns, Amendment A41 replaces it the same way: a write is kept only when the owner's cell lock (at a device's directory cell, its AK) signed it.
> - **What that leaves is worthless to an attacker.** Software that skips the sender-side check can compute a relationship id and write bytes under it, but nothing changes: writing into someone else's relationship needs two victims' ids and fails the recipient's signature check, and writing under one's own id and a victim's is never read, because the victim never pre-added it.

> **Amendment A7 (owner, 2026-09-23) — the spool is append-only and its payloads are sealed.**
>
> - **Append-only.** A node never marks, hides, expires or removes a spool envelope after it is written, and serves a spool from a position. Which messages a device has consumed is the device's own state, kept on the device; no node holds read state, and no one can change another party's. This replaces "acknowledged per routing key".
> - **Sealed.** Every spool payload — a transfer body, a reply, a message — is encrypted end to end between the two parties of its relationship. Each payload's own ML-KEM encapsulation to the recipient device's Kyber key yields its key under its own domain tag, never used for another payload, and the payload is sealed under an authenticated cipher. A node holds ciphertext only. This is what makes "only the parties to a relationship hold its bytes" true of the spool. (Refined by the owner's ruling of 2026-10-27, below: the key was first described as coming from each step's own Kyber encapsulation.)
> - **Not SoFi.** SoFi's objects and cells are public verification material by design — any trader walks a vault's head, any verifier checks a route, any relayer completes a registered fulfillment — and stay unencrypted.

> **Amendment A7, refinement (owner ruling, 2026-10-27) — the seal's key, and what the seal does not do.** Owner's words: "First establish whether the existing fresh per-payload Kyber encapsulation is cryptographically equivalent to A7's intended per-step exchange. If equivalent, correct the specification rather than introducing an unnecessary key schedule. … Do not silently weaken A7." The check found the two equivalent in every property A7 states, so the construction is named here and nothing on the wire changes.
>
> - **The key.** Each sealed payload carries its own ML-KEM-768 encapsulation to the recipient device's Kyber key, the key its directory entry publishes (A18). The shared secret yields the payload's key under the domain tag `DSM/spool-seal/v1`, bound to the payload's message id: `K = H(DSM/spool-seal/v1 ‖ ss ‖ message_id)`. The payload is sealed with XChaCha20-Poly1305, the message id as associated data, so a sealed body cannot be moved onto another id. A message id is sealed once: a re-emission resends the bytes first sealed, never a second seal under it.
> - **Why not the step's exchange.** Both constructions encapsulate to the same recipient key and are equally confidential against everyone but its holder. The step's own encapsulation could not supply the key without further machinery: its ciphertext travels in the step's receipt, which is itself inside the sealed payload; its coins are derived from the sender's master seed, so a compromise of that seed would open every payload ever sealed under it, where a fresh encapsulation leaves nothing derivable behind; and payloads that belong to no step — a checkpoint, a certificate resync — have no step exchange to take a key from.
> - **What the seal does not do.** It authenticates no sender. Anyone can encapsulate to a public Kyber key, and no signature covers either the seal's ciphertext or the step's. The seal gives confidentiality from everyone but the recipient and the integrity of the sealed bytes under its key, nothing more. A recipient takes a payload's content only on the signature that content carries, made by the other device of a pre-added relationship (A3), and a payload whose content carries no such signature changes nothing on the recipient's device.

Identity and recovery. Genesis anchoring, device-tree indexing, and recovery capsules, all stored as
bytes under derived keys.

> **Amendment A18 (owner, 2026-10-16) — a device's directory entry proves the genesis it names.** From the security audit of 2026-10-15 (finding SA-43): a directory entry named its genesis on the device's own word, so any device could present itself as a device of any account, another person's included. Owner's words, 2026-10-16: "You can do the spec amendments"; the same day the owner chose that each entry carries its P0–P6 evidence.
>
> - **The directory.** A device's entries live in one keyed cell, `H(DSM/device-directory-key/v1 ‖ 0x00 ‖ G ‖ DevID)`, on every member of the set. The device writes its own entry. A node stores every entry it is given and checks nothing.
> - **The entry.** It names the genesis `G`, the device's `DevID`, its signing key `AK`, its attestation digest `AttA`, its Kyber key and a counter, and it carries its authority evidence: the genesis parameters, the GRK's delegation and the device-tree transition chain to a transition `t` the entry names, and the device's inclusion proof under the tree root `t` installs. The device signs the entry with `AK`.
> - **What a reader keeps.** An entry proves itself when `DevID = H(DSM/devid ‖ AK ‖ AttA)`, its signature verifies under `AK`, and P0–P6, run on its evidence at `t` with nothing fetched, prove `AK` as the owner authority of `DevID` under `G`: `G` recomputes from the parameters and so commits the GRK, the chain authenticates under the GRK, and `DevID` is a leaf of the tree at `t`. Among the entries that prove themselves the highest counter wins. Anything else is ignored.
> - **What that proves.** That the device belongs to the account `G` at `t`: descent, not currency. Naming a genesis is not membership in it, because only that genesis's GRK delegates its tree.

The node’s own commitments. Each cycle a node emits an unsigned ByteCommit: a Sparse Merkle
root over what it holds, linked to the previous cycle’s digest, stored as an ordinary object under a
deterministic address and mirrored by peers. Capacity is regulated against it, and an operator exits
by proving two consecutive empty cycles. Verifiers check the chain link and the root themselves;
the node’s word is not part of it.


<!-- Source PDF page 20 -->

#### The spend-gate
Writes are not free. A device may write only once it has paid a flat rate to K = 3 distinct operators; the
node stores the payment receipts and counts distinct operators, and once the threshold is met the device
is enabled permanently. This is the join event that drives DJTE (Section 62) and it is the floor under the
spam argument: an identity costs three receipts before it can store a byte. The node enforces this gate
itself (Amendment A2).

#### The keyed cells, and where a race ends
The registers are where an honest description used to carry an exception: earlier versions of the node
refused a second value for a key, checked who was writing, and echoed a member id so that a client
could count answers toward a threshold. None of that survives, because each of those is a decision, and a
member that decides is an authority. The cells now follow one rule.
A keyed cell is a place, derived from committed state, where competing objects meet: a device’s
root claim at a position, or the successor of a vault parent in SoFi (Section 63). For each cell the writer
and the verifier compute one leader : the first member of a Fisher–Yates shuffle of the owner-committed
storage set, seeded from committed state (a device’s genesis, id, position and validated root; a vault id
and parent root). Node ids, availability and the caller’s identity never enter a seed, so the leader of a cell
never depends on who is online, nobody can choose it, and no node knows which cells it leads.

- The writer writes to the leader first, then the same bytes to the other members. Any party may
carry the bytes to members not yet reached.

- Every member keeps everything it is given for a key, in arrival order. Nothing is refused, replaced
or compared. There is no write authorization: a signed object carries its signer’s authority, and a
derived object is recomputed by whoever reads it.

- The winner at a cell is the first object naming that cell at the leader. The value is final once the
leader and two other members hold it. A value the leader does not hold is never final, so the race
ends at the leader.

- The verifier derives both facts from raw reads. No node evaluates them; the other members are
copies.

- If the leader is unreachable, the cell waits. No other member stands in, because a fallback chosen
from who is reachable would let two writers settle at two different nodes.

> **Amendment A6 (owner, 2026-09-22) — finality is a route chain.** Wherever this document says a value is final once the leader and two other members hold it (here, and in §3, §9, §63 and §80), read the rule of `DSM_Storage_Node_Specification.md` §9. The cell's Fisher–Yates shuffle fixes a route through all five seats, and its first seat is the leader. The writer writes to the seats in route order, and each copy after the leader carries the chain of arrival records returned so far, proving the value was first at the leader. A value is final when its chain has the leader's link and two further links. Three links are not a vote: the leader fixes the order, and the two later links carry the proof of that order to seats that survive the leader, so a lost leader is recovered without guessing (storage spec §12.6). Nodes still check nothing, sign nothing and decide nothing; verifiers evaluate the chain.

Registered is not validated. A malicious device can register an arbitrary claim perfectly consistently
and the leader will store it; whether the root inside it is the result of a valid transition is the verifier’s
question and nothing the node says bears on it. What the node contributes is memory: the leader keeps
what arrived, in the order it arrived, and that fact survives restart and restore. Restoring a member from
a snapshot that predates a held value is a safety violation, not an availability event.
That is a real assumption and it should be read as one, and it is narrower than a crash-versus-
Byzantine label. Immutable-object misresponses are detectable by hash and affect availability only. The
safety-critical assumption is that a member never alters, reorders or loses what it holds. No intersection
arithmetic is needed: at most one value is final at a cell because exactly one member is the place the race
ends.


<!-- Source PDF page 21 -->

immutable objects
device                           addr = H(· · · ), no overwrite

ByteCommit
lea                           tip mirror
de               public head, encrypted leaves
SMT root, parent link,
r fi
rst                                                     unsigned
,t
he
n              inbox spool
co
pie envelopes, per-key ack
s

keyed cells
everything kept, in arrival order

every row is content-blind;
the verifier derives the winner of a cell from what the leader holds


#### Bitcoin Comparison

A Bitcoin full node stores the chain and validates every block and transaction in it; storage and
validation are one program. It cannot be trusted for anything, and it does not need to be, because
every other node re-validates.
A DSM storage node stores bytes and does not validate anything; validation happens on the two
devices at the ends of a relationship. It cannot be trusted for content either, and it does not need to
be, because the recipient re-hashes and re-verifies. What it is trusted for is narrower: to keep bytes
available, and to keep what it holds for a key in the order it arrived.
#### Architectural consequence
The entire storage tier for the network is six small instances, none of which runs a consensus protocol,
holds a DSM validation or consensus authority key, or knows what a transaction is. There is no
miner or validator role to capture because there is no role that semantically validates or globally
orders transitions.
#### Tradeoff / boundary
The keyed cells carry a durable memory assumption: a member never alters, reorders or loses what
it holds for a key, and that survives restarts and restores. And the leader of a cell must be reachable
for the cell to advance; while it is not, the cell waits, which is a liveness cost and nothing else.


<!-- spec-section: DSM-HL-012 -->
### 12 Online DSM
Ordinary online DSM does not require hardware to determine transition uniqueness.
A verifier may receive:

- canonical state bytes;

- relationship proof;

- signatures;

- Merkle proofs;

- precommitment information;

- guard witness;

- resource-consumption proof;

- policy information.


<!-- Source PDF page 22 -->

Then it performs local verification.

Receive canonical bytes and proofs


Canonical decode
authenticate
Recompute hashes and Merkle roots


Verify signatures


Read sender’s register cell at next position;
position
must be empty or hold exactly this root


Verify candidate precommitment
candidate
Verify deterministic guard


linearity       Verify resource key is unconsumed


Recompute successor state
commit
no ordering
Accept or reject locally
service consulted


<!-- figure-note: Figure 2; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 2: Online Verification Path


<!-- spec-section: DSM-HL-013 -->
### 13 DSM Is Not a Payment Channel
A Bitcoin reader who has followed this far will have a name ready: Lightning.
Two parties, a private chain of signed states, no on-chain transaction for the ordinary case. The
resemblance is real and it stops early.
A payment channel is bilateral off chain, but its safety is rooted on chain. The channel exists because
a funding transaction was mined. It closes by broadcasting the latest signed state. If a counterparty
broadcasts a stale state, the honest party must notice within a timeout and publish a penalty transaction,
which is why watchtowers exist. Every dispute reduces to one question: which state does the global ledger
accept?
DSM has no ledger to reduce to.
There is no funding transaction, because there is no chain to fund on. There is no channel close,
because the bilateral chain is not a temporary detour from a canonical record; it is the canonical record
for that relationship. And there is no stale-state attack, because a stale state is not a thing that can
be broadcast anywhere. The only party who accepts a step on A ↔ B is the counterparty, and the
counterparty holds the frontier. A stale parent presented to the party who already advanced past it is
simply not adjacent.


<!-- Source PDF page 23 -->

| Property | Lightning channel | DSM bilateral chain |
|---|---|---|
| Opened by | on-chain funding transaction | mutual pre-add from committed state |
| Safety rooted in | the global ledger | the consumed resource itself |
| Stale state | broadcastable, penalised on chain | not adjacent, never accepted |
| Dispute window | timeout, must be watched | none |
| Watchtower | needed if offline | no role |
| Hostile counterparty | can force a close | can only refuse to advance |
| Court of last resort | the chain | none on the common path |

The last two rows are the honest trade.
In Lightning a hostile counterparty can hurt you, but the chain will eventually settle what you are
owed, provided the honest party or its watchtower acts within the relevant protocol window. In DSM a
hostile counterparty cannot take anything from you and cannot forge a state you did not sign, but they
can decline to continue, and no third party will continue on their behalf. DSM classifies that as a liveness
failure and keeps it out of the safety theorem entirely.

#### Bitcoin Comparison

Lightning moves the common case off chain and keeps the chain as the arbiter for the uncommon
case.
DSM removes the arbiter. Conflicting successors of one consumed resource are excluded by resource
linearity at the one acceptor who holds the frontier, not selected among by whichever history a
network eventually agrees on.
#### Architectural consequence
No timeouts, no penalty transactions, no watchtowers, and no requirement that the counterparty be
live within a deadline. Safety does not depend on anyone broadcasting anything in time.
#### Tradeoff / boundary
Lightning buys something DSM does not offer: a stranger who has never held your frontier can still
be made whole by the chain. In DSM, the party who holds your frontier is the party who can accept
your next step. That is the design, not a gap, and the position check of Section 9 is how the frontier
reaches a counterparty who was not present for your last step.


## Part II — The Construction
The primitives, built in order, ending in the uniqueness theorem that Part I relied on.


<!-- spec-section: DSM-HL-014 -->
### 14 Determinism
The word deterministic is not decorative. It is the foundation of the architecture.
#### Mathematical primer — optional for technical readers

Consider the elementary function f (x) = 2x + 3. For x = 5 the answer is f (5) = 13. Alice obtains
13, Bob obtains 13, Charlie obtains 13. The answer does not depend on which person evaluates the
function. DSM imposes exactly that property on state verification.

Let


<!-- Source PDF page 24 -->

V(s, c, w)
be the verifier.
Then for identical canonical inputs,

VA (s, c, w) = VB (s, c, w).
No verifier gets to interpret the bytes according to preference.
No storage node gets to declare an invalid object valid.
No ordering service gets to decide which mathematical rule applies.
The rule is already fixed.

#### Key Idea

Determinism allows authority to reside in the transition predicate rather than in the identity of
whoever announces the result.
A conforming verifier should be able to reproduce the decision from the canonical inputs alone.


<!-- spec-section: DSM-HL-014-1 -->
#### 14.1 Determinism Is Broader Than Arithmetic
DSM requires deterministic:

- serialization;

- hashing;

- relationship identifiers;

- candidate digests;

- guard evaluation;

- resource descriptors;

- resource-consumption keys;

- SMT updates;

- policy evaluation;

- successor construction;

- root recomputation.

Thus determinism is distributed throughout the architecture.

#### Bitcoin Comparison

Bitcoin is deterministic at the level of consensus validation as well. Conforming nodes should agree
whether the same block or transaction is valid.
The architectural difference is that Bitcoin still uses a shared proof-of-work chain to establish the
accepted global transaction history from which the current UTXO state follows.
DSM removes global transaction ordering from the validity model.
Given a committed parent and a proposed transition, DSM attempts to make the answer derive


<!-- Source PDF page 25 -->

entirely from canonical state, precommitments, guards, consumption state, policy, and proofs.
#### Architectural consequence
DSM does not require another system to decide which state-transition rule wins. The same canonical
state produces the same validity answer locally.


<!-- spec-section: DSM-HL-015 -->
### 15 Canonical Encoding
Deterministic logic is useless if machines encode the same object differently.
Suppose two programs represent the same balances as:

Alice=10,Bob=20
and

Bob=20,Alice=10.
A human may say they mean the same thing.
Cryptographically, they are different byte strings.
Normally,

H(Alice=10,Bob=20) ≠ H(Bob=20,Alice=10).
DSM therefore requires canonical encoding.
For logical object x,

enc(x)
means its unique protocol-defined byte representation.
Then

dx = H(enc(x)).
Every correct implementation must generate exactly the same bytes.

<!-- spec-section: DSM-HL-015-1 -->
#### 15.1 Canonical Equality
DSM attempts to convert logical equality into byte equality.
If

x=y
as protocol objects, then a canonical encoder must satisfy

enc(x) = enc(y).
If two implementations produce different encodings for the same logical state, they have not implemented the same protocol object.


<!-- Source PDF page 26 -->

<!-- spec-section: DSM-HL-015-2 -->
#### 15.2 Why This Matters Everywhere
Canonical encoding affects:

- signatures;

- hashes;

- state roots;

- relationship heads;

- candidate commitments;

- guards;

- SMT leaves;

- resource keys;

- policy;

- proofs.

A serialization disagreement becomes a state disagreement.

#### Bitcoin Comparison

Bitcoin also uses consensus-critical canonical structures and exact byte interpretation.
The difference is how widely DSM relies on committed canonical state.
In DSM, not only transactions but also current relationship heads, precommitted successor spaces,
guards, resource descriptors, consumed-state sets, and policies participate in the deterministic
commitment structure.
#### Architectural consequence
A verifier does not need to ask a database operator what an object was supposed to mean. It
reproduces the canonical object byte-for-byte.


<!-- spec-section: DSM-HL-016 -->
### 16 Domain Separation
A cryptographic hash should also know what kind of object it is hashing.
For example,

H(DSM/consume resource/v1 ∥ x)
should not be confused with

H(DSM/smt-key ∥ x).
The prefixes are called domain separators.
They make semantically different hash operations live in cryptographically different namespaces.
Thus the same raw field cannot accidentally be interpreted as two different protocol object types.


<!-- Source PDF page 27 -->

<!-- spec-section: DSM-HL-017 -->
### 17 Cryptographic Hashes
A hash function maps arbitrary input to a fixed-size digest.

H(x) = h.
For a 256-bit digest,

h ∈ {0, 1}256 .
A useful intuitive analogy is a cryptographic fingerprint.
Changing the input changes the fingerprint.
If

x ≠ y,
then, under the collision-resistance assumption,

H(x) ≠ H(y)
except with negligible probability.
Hashes allow DSM to commit to large state objects using compact fixed-size identifiers.


<!-- spec-section: DSM-HL-018 -->
### 18 Forward-Only Hash Chaining
Suppose states evolve as

S0 , S1 , S2 , S3 .
Define

hn = H(enc(Sn )).
A successor binds its predecessor:

Sn+1 ⊃ hn .
Thus:

S0 → S1 → S2 → S3 .
If somebody changes S1 , then

h1 → h′1 .
But S2 was committed to the original h1 .
The chain no longer verifies.


<!-- Source PDF page 28 -->

<!-- spec-section: DSM-HL-019 -->
### 19 Bilateral Relationships
A DSM bilateral relationship is an independently evolving state chain between two identified participants
or devices.
Let the devices be

A, B, C, D.
The relationship between A and B is

rAB .
The relationship between A and C is

rAC .
These are not the same state resource:

rAB ≠ rAC .
Each relationship has its own forward-only chain.
For A ↔ B:

hAB,0 → hAB,1 → hAB,2 → hAB,3 .
For A ↔ C:

hAC,0 → hAC,1 .
For A ↔ D:

hAD,0 → hAD,1 → hAD,2 .


A↔B       0         1          2            3       current head hAB,3


A↔C       0         1      current head hAC,1


A↔D       0         1          2        current head hAD,2


genesis

<!-- figure-note: Figure 3; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 3: Independent Bilateral Chains

The important point is that these are distinct chains.
An update to one does not imply an update to the others.

> **Amendment A20 (owner ruling, 2026-10-28) — a certificate restart continues the relationship's chain.** Owner's words: "Implement an explicit, jointly authenticated certificate restart step that continues the existing bilateral lineage. Both parties must AK-sign the same canonical restart statement, including the exact predecessor certificate-step address, relationship, agreed accepted tip, preserved acceptance commitment, monotonic epoch and new EK. Have B provide the missing predecessor evidence. A must validate its relationship-state binding before signing. Add another handshake if required. Neither party may unilaterally change the predecessor or re-root the chain. Core remains the sole authority for verifying the restarted certificate chain."
>
> - **What a restart is for.** Each device's per-step keys on a relationship form one chain of certificate steps. A step's key is certified by the key of the step before it, at the relationship tip its step was taken from; the first is certified by the device's AK. A device that loses its record of that chain cannot certify its next key, because the lost key's secret is gone. It restarts the chain instead. It never re-roots the chain at its AK and never starts a separate one.
> - **The restart step.** A restart step stands in its chain where an ordinary step would. It names the step it continues (the restarting device's latest step), the relationship, the agreed accepted tip, the preserved acceptance commitment, the epoch and the new key. It carries both devices' AK signatures over one statement of exactly those fields: `H(DSM/cert-restart/v1 ‖ relationship ‖ predecessor ‖ agreed tip ‖ epoch ‖ commitment ‖ new key)`. The epoch is greater than that of every earlier restart of the relationship.
> - **Who supplies what.** The agreed accepted step is the relationship's latest accepted step, in either direction; both devices hold it, and its tip is the relationship's current tip. The restarting device asks under its AK, naming the agreed tip, that step's acceptance commitment, the epoch and its new key. Its counterparty checks the tip and the commitment against its own record of the latest accepted step. It answers with the address of the restarting device's latest step it holds, the address of its own latest step, and its AK signature over the statement. The restarting device fetches both steps. It signs only if each is its owner's (its certificates chain to that device's AK) and was certified at the agreed accepted step, and, while it still holds any step of its own chain, only if the predecessor is its latest step or continues it through restart steps it signed. Then it sends the restart step with its signature. Its counterparty records the step as the restarting device's next step and confirms under its AK; the restarting device records the same step only on that confirmation. The step is published like any certificate step, and a message lost anywhere is recovered by asking again at a later epoch.
> - **Who verifies.** Core alone. Walking a signer's chain, a verifier checks the predecessor a restart step names as it checks any step. The restart step's new key is then the next expected key exactly when both AK signatures verify over the statement recomputed from the step's own fields. A restart that names no predecessor, or whose epoch does not exceed that of an earlier restart in the same walk, does not chain. Neither device can change the predecessor alone, and no restart re-roots a chain at an AK.


<!-- Source PDF page 29 -->

<!-- spec-section: DSM-HL-020 -->
### 20 Relationship State as a Vector
Alice’s current relationship state can be written as a vector:

RA = (hAB,3 , hAC,1 , hAD,2 ).
Suppose Alice and Bob advance.
Then

′
RA = (hAB,4 , hAC,1 , hAD,2 ).
Only one coordinate changed.
This is mathematically similar to changing one component of a vector while leaving the others fixed.


<!-- spec-section: DSM-HL-021 -->
### 21 Relationship Projections
Let the total state space be

S.
For relationship r, define projection

πr : S → Sr .
The projection extracts the state belonging to r.
If

s = (x, y, z),
then

π1 (s) = x,       π2 (s) = y,        π3 (s) = z.
Suppose transition fAB touches only A ↔ B.
Then:

πAB (s′ ) = fAB (πAB (s)).
For an unrelated relationship:

πAC (s′ ) = πAC (s).
This means that any valid DSM state transition involving a relationship must agree exactly with the
deterministic transition defined for that relationship, while leaving unrelated relationship projections
unchanged.


<!-- Source PDF page 30 -->

s                               fAB                           s′
(hAB,3 , hAC,1 , hAD,2 )                                      (hAB,4 , hAC,1 , hAD,2 )

πAB                                                                  πAB


πAB (s) = hAB,3
fAB
πAB (s′ ) = hAB,4

Only the A ↔ B coordinate changes; the square commutes.

<!-- figure-note: Figure 4; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 4: Projection-Preserving Update


<!-- spec-section: DSM-HL-022 -->
### 22 Why Bilateral State Matters
Bilateral relationships allow local state to advance independently.
DSM does not need a global statement such as

hAB,4 < hCD,7
unless some explicit state rule actually creates a dependency between those operations.
The validity of A ↔ B is determined from the state relevant to A ↔ B, together with any named
shared resources or policy.

#### Bitcoin Comparison

Bitcoin does not maintain a separate canonical state chain for every pair of participants.
Bitcoin transactions consume globally recognizable UTXOs and eventually participate in the same
proof-of-work blockchain history.
DSM uses explicit bilateral chains and authenticated projections.
#### Architectural consequence
A relationship can progress without requiring unrelated relationships to be placed before or after it
in one global history.
DSM replaces global ordering entirely as a validity mechanism rather than merely trying to reduce
how often it is used.
If an application needs an ordering relation, that relation can itself be represented deterministically
in committed state.


<!-- spec-section: DSM-HL-023 -->
### 23 Why a Device Needs a Compact Commitment
A device may have a large number of relationships:

r1 , r2 , . . . , rn .
One could store a giant ordered list:

(h1 , h2 , . . . , hn ).
But proving one relationship would be inefficient if the verifier had to receive the entire list.
DSM therefore uses authenticated tree commitments.
The important structure is the Sparse Merkle Tree.


<!-- Source PDF page 31 -->

<!-- spec-section: DSM-HL-024 -->
### 24 Ordinary Merkle Trees
Suppose there are four leaves:

L1 , L2 , L3 , L4 .
Hash each leaf:

a = H(L1 ),     b = H(L2 ),        c = H(L3 ),    d = H(L4 ).
Then:

u = H(a ∥ b),


v = H(c ∥ d),
and finally:

ρ = H(u ∥ v).


ρ = H(u∥v)                recomputed when L2 → L′2


u = H(a∥b)                            v = H(c∥d)


a = H(L1 )     b = H(L2 )           c = H(L3 )        d = H(L4 )

<!-- figure-note: Figure 5; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 5: Ordinary Merkle Tree

Change one leaf:

L2 → L′2 .
Then:

H(L2 ) → H(L′2 ),
which changes u, which changes ρ.
Therefore one small change creates a new root commitment.


<!-- spec-section: DSM-HL-025 -->
### 25 Sparse Merkle Trees
A Sparse Merkle Tree uses a fixed logical key space.
For a 256-bit key:

k ∈ {0, 1}256 .
The logical tree has

possible leaf positions.


<!-- Source PDF page 32 -->

That does not mean the implementation stores 2256 leaves.
Almost all positions are empty.
Empty subtrees have deterministic default hashes.
Only populated paths and necessary nodes need to be represented.
Thus a sparse tree can logically address an enormous namespace while physically storing a tiny subset
of it.

ρA


N0                                                     N1


default                   N01                        N10                            N11


kAB                        kAC                                        kAD
default                    default        default
hAB                        hAC                                        hAD


dashed nodes are empty subtrees with deterministic default hashes: addressed logically, never stored


<!-- figure-note: Figure 6; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 6: Sparse Merkle Tree Concept

This miniature diagram shows only a few levels.
A real 256-bit SMT has a logical depth of 256.


<!-- spec-section: DSM-HL-026 -->
### 26 Relationship Keys
DSM can derive a bilateral relationship key deterministically.
For devices A and B:

kA↔B = H(DSM/smt-key ∥ min(DevIDA , DevIDB ) ∥ max(DevIDA , DevIDB )).

> **Amendment A9 (owner, 2026-09-30) — the relationship-key tag.** The domain tag of a relationship's SMT key is `DSM/smt-key`. The `/v1` suffix this section and §16 carried was an error: relationship keys have no `/v1` namespace, and no key derived under `DSM/smt-key` migrates.

Because the device IDs are canonically sorted:

kA↔B = kB↔A .
The relationship leaf stores its current head:

SMTA [kAB ] = hAB,n .
Likewise:

SMTA [kAC ] = hAC,m ,


SMTA [kAD ] = hAD,q .


<!-- Source PDF page 33 -->

A↔B                            A↔C                        A↔D
chains
hAB,0 → hAB,1 → hAB,2              hAC,0 → hAC,1          hAD,0 → hAD,1 → hAD,2

head                             head                        head


SMT leaves       kAB ↦ hAB,2                     kAC ↦ hAC,1               kAD ↦ hAD,2


Device authenticated state commitment
SMT root
ρA

<!-- figure-note: Figure 7; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 7: Bilateral Chains Into One Device SMT

The relationship chains remain independent.
The SMT commits their current heads.


<!-- spec-section: DSM-HL-027 -->
### 27 Updating One SMT Leaf
Suppose Alice and Bob advance:

hAB,n → hAB,n+1 .
Before:

SMTA [kAB ] = hAB,n .
After:

SMT′A [kAB ] = hAB,n+1 .
All unrelated leaves remain unchanged.
The root changes:

ρA → ρ′A .

root advance
ρA                                         ρ′A


all other leaves
old path hash              unchanged
new path hash


kAB                                           kAB
hAB,n              relationship advance      hAB,n+1

<!-- figure-note: Figure 8; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 8: One Leaf Changes the Root


<!-- Source PDF page 34 -->

<!-- spec-section: DSM-HL-028 -->
### 28 Merkle Proofs
A Merkle proof proves that one leaf belongs to one committed root without sending every leaf.
Suppose the verifier wants to prove:

kAB ↦ hAB,n .
The proof supplies the sibling hashes needed to recompute the path.
At each level, the verifier performs:

pi+1 = H(pi ∥ siblingi )
or

pi+1 = H(siblingi ∥ pi )
depending on whether the path goes left or right.
After the final level, the verifier obtains:

p256 .
The proof is valid if

p256 = ρA .

p256        =?
3                               committed ρA

···


2        p2 = H(· ∥ ·)                  sibling s2


1        p1 = H(· ∥ ·)                  sibling s1


kAB ↦ hAB                     sibling s0

prover supplies the leaf and the siblings; verifier recomputes upward and compares

<!-- figure-note: Figure 9; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 9: Merkle Inclusion Proof

In a 256-bit SMT, the logical proof path has depth 256, although default subtrees may be represented
compactly by implementation-specific proof compression.

#### Bitcoin Comparison

Bitcoin also uses Merkle trees.
A Bitcoin block’s transaction Merkle root commits the transactions contained in that block.
DSM uses authenticated tree structures as part of current state itself.
For example:


<!-- Source PDF page 35 -->

kAB ↦ hAB
represents the presently committed bilateral relationship head.
#### Architectural consequence
The tree is not merely a proof that an event occurred in an historical block. It participates directly
in authenticated state evolution.
#### Tradeoff / boundary
The important distinction is not “Bitcoin has no Merkle trees.” Both use Merkle commitments. The
difference is what the tree commits and how the root participates in the state model.


<!-- spec-section: DSM-HL-029 -->
### 29 The DSM State Object
A complete abstract DSM state can be represented as:

s = (R, u, P, Γ, Σ, Π, Ω, ρ).
Each component has a distinct function.

#### R: Relationship Map
R : R → H.
For relationship identifier r,

R(r) = hr .
It records the current authenticated relationship head.

#### u: Progression Object
The object u represents monotonic progression.
Depending on the protocol mode, it may be:

- a sequence digest;

- a local progression coordinate;

- a receipt frontier;

- a committed offline anchor counter.

#### P : Candidate Precommitment Space
P = {c1 , c2 , . . . , cn }.
It commits the currently permitted future candidates.

#### Γ: Guard Family
Γ = {(bi , gi , Ki )}ni=1 .
It associates candidate branches with deterministic fulfillment rules and resource sets.


<!-- Source PDF page 36 -->

#### Σ: Consumed Resource Set
Σ
contains resource-consumption keys already consumed in the realized lineage.

#### Π: Policy
Π
contains deterministic policy and authority data.

#### Ω: Mode Evidence
Ω
contains mode-specific evidence. In an ordinary online state it may be empty.

#### ρ: State Commitment
ρ
is the canonical state root.


<!-- spec-section: DSM-HL-030 -->
### 30 The Layered Root
There is a subtle dependency problem.
Candidates need to bind the parent state.
But if the parent root includes candidate commitments, then naively defining the candidates in terms
of the full root could produce a cycle.
DSM avoids this using a core root.
First:

ρcore = SMT(R, u, Σ, Π, Ω).
Candidates and guards may safely bind:

ρcore .
Then the full root is:

ρ = H(ρcore ∥ digest(P ) ∥ digest(Γ)).


<!-- Source PDF page 37 -->

R            u             Σ          Π           Ω

core layer
(no candidates)


ρcore = SMT(R, u, Σ, Π, Ω)

bind                                bind


future layer
(binds ρcore )
digest(P )                                                 digest(Γ)


ρ = H(ρcore ∥ digest(P )∥ digest(Γ))

<!-- figure-note: Figure 10; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 10: Layered Canonical Commitment

The dependency graph is acyclic.

(R, u, Σ, Π, Ω) → ρcore → (P, Γ) → ρ.


<!-- spec-section: DSM-HL-031 -->
### 31 Canonical State Chaining
The complete state itself advances forward.

s0 → s1 → s2 → s3 .
At the root level:

ρ0 → ρ1 → ρ2 → ρ3 .
The arrow means derivability.
It does not mean:

“A global network placed these states in chronological order.”

It means:

“The successor is a valid deterministic transformation of the committed parent.”


s0        derives       s1           derives       s2     derives      s3
ρ0                      ρ1                         ρ2                  ρ3

commits                commits                    commits               commits
P 0 , Γ0               P1 , Γ1                    P2 , Γ2               P3 , Γ3

<!-- figure-note: Figure 11; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 11: Canonical DSM state derivation. Each successor is a valid deterministic derivation of its committed
parent.

Every state commits both current facts and its permitted transition structure.


<!-- Source PDF page 38 -->

<!-- spec-section: DSM-HL-032 -->
### 32 Bitcoin Chain Versus DSM State Chain
#### Bitcoin Comparison

Bitcoin chains blocks:

B0 → B1 → B2 → B3 .
Each block contributes to one shared proof-of-work history.
DSM chains authenticated state derivations:

s0 → s1 → s2 → s3 .
The DSM state already commits current relationship heads, consumed resources, policy, progression,
mode evidence, precommitments, and guards.
#### Architectural consequence
DSM does not need a global event history to define whether an unrelated local transition is valid.
The authenticated state and derivation rule are themselves sufficient for the transition-validity test.


<!-- spec-section: DSM-HL-033 -->
### 33 Logical Generations
DSM uses logical generations.
A generation is not a wall-clock timestamp.
Suppose:

V0 → V1 → V2 .
Then V2 is later because it is derivable from V1 , not because a universal clock says it happened later.
This distinction is important.
DSM state progression is ordered by dependency.
It is not ordered by universal time.


<!-- spec-section: DSM-HL-034 -->
### 34 Precommitment
Precommitment means the parent state commits its allowed candidate future space before one of those
futures becomes realized.
Given parent s:

P (s) = {c1 , c2 , . . . , cn }.
For example:

P (s) = {crelease , crefund , crecovery }.
The three candidates are not three completed transitions.
They are three cryptographically committed possibilities.


<!-- spec-section: DSM-HL-035 -->
### 35 Candidate Structure
A candidate may be written as:


<!-- Source PDF page 39 -->

ci = (si , bi , gi , Ki , di ).
where:

- si is the candidate successor;

- bi is the branch identifier;

- gi is the guard descriptor;

- Ki is the required resource-key set;

- di is the candidate digest.

The digest is:

di = H(enc(si )).
The candidate must be bound to the parent.
An arbitrary future state that was never committed cannot simply be inserted later.


Candidate c1
release
ted
mit
com
pre


Parent state      precommitted             Candidate c2
P (sn )
sn                                       refund

pre
one realized        com
mit
parent                    ted

Candidate c3
recovery


three committed possibilities, none realized

<!-- figure-note: Figure 12; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 12: Precommitted Future Space


<!-- spec-section: DSM-HL-036 -->
### 36 Candidate Forks Are Allowed
DSM permits:

|P (s)| > 1.
Therefore:

c1 , c2 , c3
may all coexist as candidate branches.


<!-- Source PDF page 40 -->

This is intentional.
Candidate branching is not itself a double execution.
The safety theorem applies to realized conflicting branches.

Many candidates may exist.

One linear resource may be consumed once in a valid realized lineage.


<!-- spec-section: DSM-HL-037 -->
### 37 Precommitment Chaining
Precommitment is not temporary metadata.
It is part of canonical state evolution.
State sn commits:

Pn ,          Γn .
Suppose candidate ci ∈ Pn realizes and creates:

sn+1 .
That new state commits a new future space:

Pn+1 ,              Γn+1 .
Thus:

(sn , Pn , Γn ) → (sn+1 , Pn+1 , Γn+1 ) → (sn+2 , Pn+2 , Γn+2 ).

realize ci ∈ Pn                         realize cj ∈ Pn+1
sn                                sn+1                                 sn+2

commits                         commits                               commits

Pn , Γn                      Pn+1 , Γn+1                              Pn+2 , Γn+2

<!-- figure-note: Figure 13; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 13: Chained Precommitment

Each realized successor becomes the parent of the next precommitted future space.

#### Bitcoin Comparison

Bitcoin outputs can encode spending conditions, and advanced Bitcoin constructions can commit
alternative paths.
DSM makes the candidate successor set itself a first-class component of the general state model.

P (s) = {c1 , . . . , cn }.
#### Architectural consequence
The verifier does not ask:

“What arbitrary new state is somebody trying to execute?”

It asks:


<!-- Source PDF page 41 -->

“Is this successor one of the futures already committed by the parent?”

That sharply constrains the valid state-transition space.


<!-- spec-section: DSM-HL-038 -->
### 38 Guards
A precommitted candidate does not automatically realize.
It must satisfy a deterministic guard.
For branch bi :

gi (s, w) ∈ {True, False}.
Here w is witness material.
A witness may be:

- a signature;

- a cryptographic preimage;

- a completion certificate;

- a receipt;

- a recovery proof;

- a mode-specific evidence bundle.

A guard should bind:

- the parent;

- the branch identifier;

- the required resource keys;

- the accepted witness type;

- the deterministic witness predicate;

- the conflict class.


<!-- spec-section: DSM-HL-039 -->
### 39 Guard Families
For state s:

Γs = {(bi , gi , Ki )}ni=1 .
Each branch has a guard and a resource set.
A well-formed guard family requires deterministic verification and correct binding to the state and
branch.


<!-- Source PDF page 42 -->

witness w


ci ∈ P (s)                                              True
Parent s                 Candidate ci              gi (s, w)?             Realized si


False


Reject

<!-- figure-note: Figure 14; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 14: Guarded Candidate Realization


<!-- spec-section: DSM-HL-040 -->
### 40 Guards Alone Are Not the Exclusion Mechanism
Suppose two conflicting guards are both satisfiable:

g1 (s, w1 ) = True,


g2 (s, w2 ) = True.
DSM must still remain safe.
Therefore the safety theorem cannot rely only on assuming that every pair of conflicting guards is
logically exclusive.
The load-bearing mechanism is shared resource consumption.

Conflicting branches must contend for the same authoritative linear-resource key.

#### Bitcoin Comparison

Bitcoin Script also provides deterministic spending conditions.
DSM’s guard is integrated with a precommitted candidate successor and an explicit conflict-resource
set.
Thus:

candidate → guard → resource consumption → successor
forms one deterministic transition structure.
#### Architectural consequence
Even overlapping successful guards do not imply that two conflicting successors can both become
realized state, because shared linear-resource consumption remains independently enforced.


<!-- spec-section: DSM-HL-041 -->
### 41 Linear Resources
A linear resource is an object whose committed generation can produce at most one realized successor
inside its conflict class.
Examples include:

- a bilateral relationship parent;


<!-- Source PDF page 43 -->

- a spendable balance object;

- a vault generation;

- a recovery generation;

- an emission-source generation;

- an offline anchor step;

- another canonically defined single-consumption state object.


<!-- spec-section: DSM-HL-042 -->
### 42 Resource Descriptors
Let x be the canonical description of a resource.
For a relationship:

xrel = (relationship, kA↔B , hn ).
The descriptor is derived from committed state.
A branch is not free to invent a different descriptor merely to evade conflict.


<!-- spec-section: DSM-HL-043 -->
### 43 Resource-Consumption Keys
DSM derives the authoritative consumption key as:

κres (s, x) = H(DSM/consume resource/v1 ∥ ρcore,s ∥ x).
Let:

K = κres (s, x).
If two branches consume the same resource x, then both derive the same:

K.
That equality is the point.

Branch b1
release
co
nsu
me
s


derive
Parent state s                       Same resource x             K = κres (s, x)
es
m


one key,
nsu


not two
co


Branch b2
refund

<!-- figure-note: Figure 15; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 15: Two Branches, One Resource Key

The branches are different.


<!-- Source PDF page 44 -->

The consumed resource is the same.
Therefore the authoritative key is the same.


> **Amendment A15 (owner, 2026-10-07) — shared lineages: anchored induction, discovery without authority.** A resource with no single writer — a SoFi vault, the native reserve, a source vault — advances one generation at a time, each generation consuming its parent through the key derived from that parent (above). On 2026-10-07 the owner ruled that such lineages carry their history as proof-carrying generations, so that a fresh reader is not made to wait on its whole history.
>
> - **Authority is the induction.** Generation 0 is the accepted genesis. Generation `g + 1` is the successor Core establishes from generation `g` by that lineage's rules: the value final at the consumption key derived from `g`'s root, and the transition from it valid. Nothing else establishes a generation. A successor of a root no reader stands on — a fork built on a parent that was never established — sits at a key no reader derives, and is never read.
> - **The consumption key stays derived from the parent.** It is never re-keyed by generation number to make history findable: a key that exists before its parent would let anyone place bytes at it in advance, and the exclusion this section requires holds because the key is derived from the committed parent.
> - **Discovery is separate and carries no authority.** A discovered root is allowed to tell the wallet where to look. It is never allowed to tell the wallet what state is. Hints, checkpoints and bundles (SoFi Amendment S23) decide which cells and objects a reader fetches, and in what order; whatever they say that the reads and Core do not bear out is passed over. Exhausting a discovery budget means discovery is unavailable, never that the lineage is invalid or that it has no later generation.
> - **No path from discovery to state.** Code that handles discovered objects has no way to construct an established lineage, a vault chain, a reserve state or a device's record of one. Established state is built only by the Core verifier extending an established generation.
> - **One boundary for every backend.** A reader's result is an established head: `(kind, lineage_id, generation, generation_digest, state_root)`. Today it is produced by Core replaying each generation from evidence fetched in parallel (phase A): the reads it waits on in sequence grow with the logarithm of the lineage's age, and the evidence, bytes and work still grow with the age. The required end state (phase C) is a validity proof `π_g ⊢ ValidHistory(G_0 → G_g)`, recursive over generations, that commits to the external finality facts it relied on, `F_g = {(K_i, ByteCommit_i)}`. A fresh reader then checks `π_g`, the live ByteCommit facts it needs, and their membership in each member's ByteCommit ancestry, and fetches no historical transition: its work is independent of the lineage's age. Phase C needs an ancestry accumulator over each member's ByteCommits (Storage §24 item 15) and is not yet built; nothing may claim phase A meets it.
> - **Refinement (owner, 2026-10-07): owned lineages.** For a lineage with an owner — a SoFi vault — the owner ruled out the recursive proof and named the end state: a reader that holds nothing starts from the latest authenticated owner baseline, and every generation after it is authenticated by its own transition evidence, its leaves proven by path against the authenticated root (SoFi Amendment S24). The baseline is the owner's own single-writer authority over a frontier `(lineage, generation, root)`; the transition evidence is created during each transition and carried forward, exactly as an ordinary transfer's. A fresh reader's work is then constant whenever the owner is current. The recursive proof above remains the stated end state only for a lineage with no owner — the native reserve — which stays at phase A.
> - **Scope of the refinement (owner, 2026-10-27).** Owner's words, 2026-10-27: "Treat owned vault lineages as refined out of A15's established-head requirement by S24. A wallet beginning at an authenticated owner baseline must not need inaccessible history extending to genesis. Document the precise scope of this refinement. Preserve the existing cryptographic validity and lineage requirements."
>   - *Refined out.* For an owned lineage — a SoFi market vault, an escrow vault, a computed escrow vault — the reader's result is the composed state of SoFi Amendment S24, not an established head built from generation 0: the latest authenticated owner baseline, followed by every successor whose transition evidence verifies from it, with any root below the baseline proven from the vault's history (SoFi Amendment S26). Pricing, trading, setup, close, release and discovery read that composed state. A reader holding a valid baseline holds and fetches no generation below it, and needs nothing that only the vault's history before the baseline holds.
>   - *Not refined out.* The established head of "One boundary for every backend" stays the reader's result for every lineage with no owner, the native reserve, and the phase-C end state above applies only there.
>   - *Kept for owned lineages.* Every generation after the baseline is established by Core from its parent by the lineage's rules: its consumption key derived from the parent, the value final at that key, the transition valid. Discovery carries no authority, and no path leads from discovered objects to established state. A reader with no valid baseline composes from the accepted genesis, generation by generation (SoFi §30). Two authenticated baselines of one vault at one generation whose frontiers differ quarantine the vault for that reader, and neither is chosen (SoFi Amendment S24).
> - **Vaults carry their proof (owner, 2026-11-22).** Owner's words, 2026-11-22: "Okay, good, then do it." and "Do it. That's two.", on a vault's state carried with a recursive proof in one record per trade, a reader checking one proof per vault and never its history. This reverses the refinement of 2026-10-07 for vaults: every swap leaves a record holding the vault's whole tree after it and a hash-based leanVM proof of every step from the accepted genesis to it (SoFi Amendment S36), and a reader starts at the newest record that verifies and whose trade consumed its parent, judging that one consumption by the lineage's rules as before. The owner baseline and the vault's history (SoFi Amendments S24, S26, S34) are gone. The consumption key stays derived from the parent, and the records' indexes are discovery only, as above.

<!-- spec-section: DSM-HL-044 -->
### 44 Why Branch-Specific Exclusion Keys Would Be Wrong
Suppose exclusion were defined as:

K1 = H(s ∥ x ∥ b1 )
and

K2 = H(s ∥ x ∥ b2 ).
Then:

K1 ≠ K2 .
Both could appear unconsumed.
That would fail to represent the fact that both branches consume one parent resource.
DSM therefore derives the exclusion key from the resource, not from the choice of conflicting branch.
Branch-local identifiers may still exist for audit or indexing, but they are not the authoritative
exclusion mechanism.


<!-- spec-section: DSM-HL-045 -->
### 45 Conflict Classes
Define the conflict class for key K:

CK (s) = {bi : K ∈ Ki }.
The branches inside CK (s) are mutually conflicting with respect to the same linear resource.
This allows conflict to be explicitly scoped.
Not every branch in DSM conflicts with every other branch.
Only branches sharing relevant linear state need exclusion.


<!-- spec-section: DSM-HL-046 -->
### 46 The Consumed Set
DSM records consumed resource keys in:

Σs .
Initially:

K ∉ Σs .
After a valid transition consuming K:

Σs′ = Σs ∪ {K}.
Therefore:

K ∈ Σs′ .
Consumption is monotonic:


<!-- Source PDF page 45 -->

Σ s ⊆ Σ s′ .

Σn ⊆ Σn+1

sn                                                 sn+1
Σn = {K1 , K2 }             consume K3           Σn+1 = {K1 , K2 , K3 }


no path removes K3

<!-- figure-note: Figure 16; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 16: Monotonic Consumption


<!-- spec-section: DSM-HL-047 -->
### 47 The Consumed Set Can Also Be an SMT
The consumed set may itself be represented as an authenticated sparse map.
For example:
(
0, not consumed,
Σ[K] =
1, consumed.
A proof can demonstrate:

K ∉ Σs
before execution and:

K ∈ Σs′
after execution.
This ties linearity directly into authenticated state.


<!-- spec-section: DSM-HL-048 -->
### 48 Bitcoin UTXOs Versus DSM Linear Resources
#### Bitcoin Comparison

Bitcoin’s UTXO model already contains an important linear concept.
A UTXO can be consumed once.
Once spent in the accepted chain state:

U ∉ UTXOSet.
DSM generalizes this idea from monetary outputs to arbitrary committed state resources.
A DSM linear resource can be:

- a monetary balance generation;

- a relationship parent;

- a vault generation;

- a recovery generation;


<!-- Source PDF page 46 -->

- a policy-controlled object;

- an offline anchor step.

#### Architectural consequence
DSM promotes single-consumption semantics to a general state-machine primitive.
Instead of only asserting:

“this coin output cannot be spent twice”,
DSM can assert:

“this committed state resource cannot produce two conflicting realized successors.”
#### Tradeoff / boundary
Bitcoin’s narrower UTXO model is deliberately simple and is well suited to its purpose as a global
monetary system.


<!-- spec-section: DSM-HL-049 -->
### 49 The Complete Realization Predicate
A potential transition:

fi : s → si
becomes realized only if:

Realize(s, si , w) = CandidateOK(s, si )
∧ GuardOK(s, si , w)
∧ StructuralOK(s, si )
∧ LinearityOK(s, si )
∧ PolicyOK(s, si )
∧ ModeOK(s, si ).


<!-- spec-section: DSM-HL-050 -->
### 50 Potential and Realized Morphisms
A mathematically useful interpretation is:

fi : s → si
is a potential morphism.
It represents a possible structure-preserving transformation.
When all required predicates become true, the potential morphism becomes a realized morphism.
Therefore DSM can be understood as:


a deterministic detector of which precommitted state morphisms are currently realizable.


<!-- Source PDF page 47 -->

<!-- spec-section: DSM-HL-051 -->
### 51 Realized Histories
A realized history is:

s0 → s1 → s2 → · · · → sn
such that every edge is a valid DSM realization.
The consumed set threads forward:

Σ0 ⊆ Σ1 ⊆ Σ2 ⊆ · · · ⊆ Σn .
This is essential.
A branch is not repeatedly evaluated against an old snapshot while ignoring the state created by
earlier realized transitions.


<!-- spec-section: DSM-HL-052 -->
### 52 The Core Uniqueness Theorem
Theorem 1 (Conflict-Local Realized Uniqueness). Let b1 and b2 be two conflicting branches over the
same committed linear resource x.
Let:

K = κres (s, x).
Then b1 and b2 cannot both consume K as separate realized transitions in one valid DSM history.

Proof. Assume the opposite.
Initially:

K ∉ Σs .
Suppose b1 realizes first.
Validity requires:

Σ1 = Σs ∪ {K}.
Therefore:

K ∈ Σ1 .
Now suppose b2 also realizes as another consumption of the same resource.
Linearity requires:

K ∉ Σ1 .
But we already established:

K ∈ Σ1 .
Thus both statements would have to be true:

K ∈ Σ1
and

K ∉ Σ1 .


<!-- Source PDF page 48 -->

Contradiction.
Therefore both conflicting branches cannot be co-realized as separate consumptions of the same
resource in one valid history.


#### Two forms of the theorem
The formal paper states uniqueness in two forms, because guard families come in two kinds.
Selector families. Some conflict classes carry a deterministic selector: a vault decision function, a
recovery decision object. At most one branch can ever be fulfilled, so at most one candidate passes the
predicate even against the untouched parent. For these families the theorem holds statically, at the level
of the predicate.
Shared-key families. Other conflict classes let several guards be true at once. Release, refund, and
recovery witnesses may all be available. Every branch passes the predicate against Σs . For these families
the theorem holds in its realized-history form: the first acceptance updates Σ, and every later conflicting
candidate fails linearity against the updated set.
The realized-history form is the operational safety statement. It holds for every well-formed family,
and it is the form that is machine checked as an invariant (Section 81).

consume K       s1
Branch b1                  K ∈ Σ1
t
firs
l i zes
rea

s                                                                      Σ1 threads forward
into the second attempt
K ∉ Σs


second consumption needs K ∉ Σ1
attempt b2
Branch b2                               but K ∈ Σ1
⊥

<!-- figure-note: Figure 17; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 17: The Contradiction


<!-- spec-section: DSM-HL-053 -->
### 53 Tripwire
DSM refers to the same-parent conflict exclusion property as Tripwire.
Tripwire does not mean malicious bytes cannot exist.
An attacker can construct:

c1
and:

c2 .
The attacker can transmit both.
The theorem is not:

“conflicting bytes cannot be created.”
The theorem is:


<!-- Source PDF page 49 -->

conflicting same-resource branches cannot both be derived as realized state in one valid lineage.
This distinction is important.
Anyone may write:

1=2
on a sheet of paper.
That does not mean the equation is derivable from ordinary arithmetic.
Likewise, anyone may manufacture conflicting serialized objects.
That does not make them jointly derivable DSM state.

one valid
Conflicting bytes c1                                  realized branch

DSM deterministic
verification

Conflicting bytes c2                                 conflicting branch
non-derivable
anyone can write both
only one can be derived

<!-- figure-note: Figure 18; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 18: Conflicting byte strings may exist and may be transmitted, but deterministic DSM verification does
not permit conflicting same-resource branches to coexist as realized state in one valid lineage.


<!-- spec-section: DSM-HL-054 -->
### 54 Safety and Liveness
DSM safety does not imply guaranteed progress.
A valid candidate may fail to realize because:

- a counterparty refuses;
- required data is unavailable;
- a witness is never produced;
- storage is temporarily unreachable;
- policy conditions are not met;
- an offline proof cannot be produced.

Therefore:

safety ≠ liveness.
Safety answers:

Can two conflicting realizations both become valid?

Liveness answers:

Will some valid transition eventually occur?

These are different properties.


<!-- Source PDF page 50 -->

<!-- spec-section: DSM-HL-055 -->
### 55 Concurrency Without Global Ordering
Suppose transition f touches resource set X.
Suppose transition g touches resource set Y .
If:

X ∩ Y = ∅
and neither transition depends on state modified by the other, then they may commute:

f (g(s)) = g(f (s)).
Their relative order is unnecessary.

X ∩ Y = ∅
AB0             AB1             AB2          independent resources


no relation ABi ≶ CDj is ever defined


f (g(s)) = g(f (s))
CD0              CD1             CD2
order is irrelevant

<!-- figure-note: Figure 19; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 19: Independent Concurrent State

There is no need to define:

AB1 < CD1
or:

CD1 < AB1 .
Both can be valid independently.


<!-- spec-section: DSM-HL-056 -->
### 56 Token Conservation
Suppose Alice has balance:

BA
and Bob has:

BB .
Alice transfers amount:

α.
Then:

′
BA = BA − α,

′
BB = BB + α.


<!-- Source PDF page 51 -->

Therefore:

′    ′
BA + BB = (BA − α) + (BB + α).
The transfer terms cancel:

′    ′
BA + BB = BA + BB .
So ordinary transfer is zero-sum.

Alice         transfer α = 20       Bob
BA = 100                            BB = 50


−α                                      +α


Alice                               Bob
′                                  ′
BA = 80                            BB = 70
100 + 50 = 80 + 70 = 150     the transfer terms cancel

<!-- figure-note: Figure 20; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 20: Conservation


<!-- spec-section: DSM-HL-057 -->
### 57 Why Conservation Is Not Enough
Suppose Alice has 10.
Branch one:

A : 10 → 0,        B : 0 → 10.
Branch two:

A : 10 → 0,        C : 0 → 10.
Each branch individually conserves value.
But if both consumed the same source parent independently, the source would have effectively produced
20 units.
Therefore:

conservation + linearity
are both required.


## Part III — What Is Built on It
Vaults, smart commitments, multi-party workflows, asset policy, emissions, and markets, each a precommitted branch family over linear resources.


<!-- Source PDF page 52 -->

<!-- spec-section: DSM-HL-058 -->
### 58 Deterministic Limbo Vaults
A Deterministic Limbo Vault illustrates precommitted alternative outcomes.
Suppose vault generation Vn allows:

P (Vn ) = {crelease , crefund , crecovery , cabort }.
Each branch has a distinct guard.
But all terminal branches consume:

x Vn .
Therefore:

KVn = κres (s, xVn ).

four precommitted branches


Release


Refund
Vault generation                                               shared resource key          at most one
Vn                                                             KVn                     realizes
Recovery
each branch has its own guard,
but all consume xVn

Abort

<!-- figure-note: Figure 21; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 21: Deterministic Limbo Vault

Once one terminal branch consumes:

KVn ,
another terminal branch cannot consume the same generation in that lineage.

#### Bitcoin Comparison

Bitcoin can encode alternative spending conditions.
DSM explicitly models the alternatives as precommitted successor branches over one shared linear
vault generation.
#### Architectural consequence
The exclusivity of release, refund, recovery, and abort does not depend on a global transaction-ordering decision.
They are mathematically recognized as alternative consumers of one committed state resource.


<!-- spec-section: DSM-HL-059 -->
### 59 Smart Commitments
An Ethereum reader will have been waiting for this section.
DSM has no contract virtual machine. That is a design decision, not a limitation discovered later, and
the reasoning is worth stating in full because the obvious objection is “then it cannot do what Ethereum
does.”


<!-- Source PDF page 53 -->

#### What a contract is
An Ethereum contract is code plus mutable storage, executed by every node in a globally agreed order.
Any transaction can call any function; the function may loop, recurse, call other contracts, and modify
storage arbitrarily. The global order is what makes the result well-defined, and the gas market is what
keeps execution finite.
Everything that makes Ethereum powerful comes from that general-purpose programmable execution
and dynamic composition. So does most of what makes it dangerous: reentrancy, unbounded recursion,
dynamic call-stack behaviour, gas-budget execution failure, and the difficulty of knowing in advance what
a transaction will do once it starts calling other contracts.

#### What a smart commitment is
A smart commitment is a bounded deterministic predicate over committed inputs:


C = {∆in , ∆out , invariants, external commitments, encumbrances, intent bounds, budget}.

It is not code that runs. It is a guard family (Section 38) attached to a precommitted candidate space
(Section 34) over linear resources (Section 41). The reader has already seen the whole mechanism; this
section only names it.
A smart commitment can use:

- checked integer arithmetic and comparison;

- Boolean composition;

- hashing and signature verification;

- Sparse Merkle inclusion and non-inclusion;

- membership in committed bounded sets;

- iteration with a cardinality fixed at commit time.

It cannot use recursion, dynamic dispatch, or unbounded loops, and every predicate family declares a
static evaluation budget.

#### Why the restriction costs less than it looks
The things people build on Ethereum are not, for the most part, unbounded computations. They are
conditional transfers: move this value if that condition holds. The unbounded VM is the delivery
mechanism, not the product.
DSM keeps the product and drops the mechanism. Every application below is a precommitted branch
family with guards over linear resources, verified by the counterparty who accepts the step.


<!-- Source PDF page 54 -->

| Ethereum pattern | DSM smart commitment | Where in |
|---|---|---|
| ERC-20 token | CPTA fungible policy | Section 61 |
| ERC-721 / soulbound | CPTA NFT / SBT with allowlist proofs | Section 61 |
| Multisig wallet | multi-party authority branches | Section 60 |
| Escrow, HTLC | DLV with hash-fulfillment guard | Section 58 |
| Airdrop, emission schedule | DJTE join-triggered emission from a source vault | Section 62 |
| Oracle | external commitment, co-signed reference window | Section 60 |
| AMM / DEX | DLV with committed market policy | Section 63 |
| Perpetuals, liquidation | precommitted liquidation branch, activity-based funding | Section 63 |
| Social recovery | recovery generation | Section 65 |
| Wrapped or bridged Bitcoin | dBTC: a sovereign tap, Bitcoin origin, DSM lineage, consumption-gated withdrawal | Section 64 |
| Time-lock | iteration budget on the local chain | below |

#### What is genuinely different

#### What is genuinely different
Two things do not carry across unchanged, and the honest version of this section says so.
No clocks. Ethereum has block timestamps and heights. DSM has neither, by design. Where a
contract would say “after time t,” a smart commitment says “after n accepted transitions on this chain”
using an iteration budget β that decrements only on accepted local steps. This is strictly weaker for
wall-clock deadlines and strictly stronger for determinism: no verifier ever disagrees about whether the
condition holds.
No open-ended composition. On Ethereum any contract can call any other. In DSM a commitment
can only reference what was committed when it was created: the candidate space, the guards, the external
commitments by hash. Composition across parties is done by bilateral composition and shared external
commitments (Section 60), not by a call stack.
Those are the two costs. In exchange, reentrancy, unbounded recursion, dynamic call-stack behaviour,
and gas-budget execution failure are structurally excluded, and every outcome of a commitment is
bounded by the committed candidate space and the static evaluation budget, so it can be enumerated
before acceptance.

#### Ethereum Comparison

Bitcoin Script is deliberately not Turing complete. Ethereum’s founding argument was that this
was too restrictive to build applications on.
DSM takes Bitcoin’s side of that argument and then shows the applications can be built anyway,
because a precommitted candidate space with guards is expressive enough for conditional transfer,
and conditional transfer is what the applications are.
#### Architectural consequence
Bounded predicates over committed inputs mean a verifier can enumerate every possible outcome of
a commitment before accepting it. There is no reentrancy, no gas griefing, and no “what does this
contract actually do” question.
#### Tradeoff / boundary
“Everything Ethereum does” means every application pattern in the table. It does not mean arbitrary
computation. A workload that genuinely needs unbounded on-chain computation, rather than
conditional transfer, is not a DSM workload.


<!-- spec-section: DSM-HL-060 -->
### 60 Multi-Party Workflows Through External Commitments
DSM is bilateral at the protocol layer. A reader will reasonably ask how three or more parties agree on
anything if every chain has exactly two ends.


<!-- Source PDF page 55 -->

The answer is that they do not agree on a chain. They agree on a hash.

#### External commitments
An external commitment is a digest of data that lives outside the DSM core:

Y = H(DSM/external/v1 ∥ X).
DSM never executes X. It verifies only equality, inclusion, signature, or proof predicates bound to Y .
A guard can say “this branch is fulfilled if a witness proves H(·) = Y ,” and nothing more is asked of X.
That one rule is enough to bind any number of bilateral chains to the same external fact, because two
chains that both name Y refer to that fact without sharing a parent.

#### Three parties, two chains, one commitment
Carol is to be paid by both Alice and Bob if she delivers service Y = H(DSM/external/v1 ∥ delivery proof).
There is no three-party ledger and no contract account. There are two relationships and one hash.
1. Alice funds a vault VA on A ↔ C whose release guard requires Y and Alice’s acknowledgement.
2. Bob funds a vault VB on B ↔ C whose release guard requires the same Y and Bob’s acknowledgement.
3. Carol presents the delivery proof in each relationship. Each release realizes independently as an
ordinary bilateral step.

A↔C           vault VA
Alice                guard: Y ∧ sigA
rele
ase
external commitment
Y = H(· · · )                                                                 Carol
e
eas
reltwo   bilateral releases,
B↔C           vault VB               no shared parent
Bob                  guard: Y ∧ sigB

If Bob disputes and refuses to acknowledge, Alice’s vault still releases or refunds under her own
precommitted branches. Bob’s refusal is a liveness failure on B ↔ C; it cannot touch A ↔ C.

#### Authority does not multiply the parent
Multi-party guards can be thresholds or Boolean formulas over signatures:

grelease = sig(A),     gcancel = sig(B),   grecover = sig(C) ∧ sig(D).
Suppose every witness for every branch is available at once. Release, cancel, and recover are all
fulfilled. This is the shared-key situation of Section 8: all three branches consume the same derived key
for the resource they share, so the first one folded into the lineage marks it consumed and the other two
fail linearity.

authority chooses an eligible branch; it cannot multiply the consumed parent.
This is why DSM does not need a contract account to referee between authorised parties. Overlapping
authority does not multiply the resource: authority changes branch eligibility, and it does not permit
more than one consumption of the parent.


<!-- Source PDF page 56 -->

#### Bitcoin Comparison

Bitcoin multisig puts all signers on one output and settles the result on one chain. Ethereum puts
all parties into one contract’s storage.
DSM keeps every party on their own bilateral chains and binds them through a shared hash. No
party ever writes to another party’s chain.
#### Architectural consequence
There is no shared mutable object for the parties to contend over, so there is no ordering question
between them. Each bilateral step is accepted by its own counterparty against its own frontier; the
external commitment is what makes those independent steps refer to the same fact.
#### Tradeoff / boundary
Atomicity across the bilateral legs is not automatic. If Alice’s leg releases and Bob’s does not, that
is the outcome, and each vault’s precommitted refund or abort branch is the remedy. Workflows
that require all-or-none across several parties’ resources use the one-bundle settlement of Section 63.

> **Amendment A13 (owner, 2026-10-06) — computed outcome authority.** Under Amendment A12 an application's staked match was decided by the application's own key, as an escrow signer (SoFi Amendment S21). A referee that lied, was compromised or stopped answering paid the wrong player or held both stakes. The owner's ruling, 2026-10-06: "the outcome is computed, not decided." The owner ruled the same day that a computed outcome enters DSM as a generic primitive with no game logic in Core, so S21's ruling ("no wager logic in Core") stands; that no clock and no deadline enters it; that the application may relay the players' moves to their wallets, a residual trust the owner accepted; and that whether a match can end level is the program's concern, not Core's.
>
> - **An outcome may be computed.** An escrow outcome's authority may be a deterministic program `P`, pinned by its hash in the vault's terms when the stake locks, evaluated over a transcript that the parties authenticated and that is fixed in a storage cell. The outcome is a derived fact: what `P` computes from those bytes. No one signs a verdict, and nothing occupies a verdict cell (SoFi §19.10).
> - **Core runs a program only through a registry.** A verifier evaluates `P` only when `P` is registered with it. Registration is the verifier's own act, as pinning a storage set is; nothing a party sends registers a program. An unregistered `P` leaves the outcome not established: it is never refused as invalid, never guessed, and never approximated by another program.
> - **What Core checks before `P` sees anything.** Every transcript entry is canonical: it decodes, and re-encodes to exactly the bytes it came in. The head chain over the entries recomputes. Every entry is covered by a signature of its side's session key, the key that side committed at lock. `P` sees only entries that passed all three. Its answer counts only when it names a branch the terms precommitted. `P` chooses among precommitted branches; it never sets an amount or a recipient.
> - **Bounded, as §59 requires.** `P` is a total function of the committed setup and the opened entries, and the transcript's encoding bounds both in number and size. `P` keeps no state between evaluations, calls nothing, reads no clock and fetches nothing. A computed outcome is therefore one more guard over committed inputs (§59): its predicate is "`P` maps this transcript to this branch", and its static budget is the one the transcript bound gives it.
> - **Equivocation proves itself.** A session key that signed two different heads at one index of one match proves its own holder cheated. The two signatures are an outcome for the other side, recognized from their own bytes (Amendment A10).
> - **No clock.** A match that is not finished waits. A party that stops playing holds both stakes until it returns, and can never gain by stopping: a transcript with no end computes no outcome, and resigning is always open to a side that wants out.
>
> This amends §59 (a computed outcome is a guard over committed inputs whose budget the transcript bound fixes) and §60 (DSM still never executes `X`; it evaluates a pinned `P` over the transcript of the match bound to `Y`). It composes with Amendments A10 and A12, and with SoFi Amendments S21 and S22.


> **Amendment A23 (owner, 2026-10-28) — the general smart commitment is outside beta; registered programs are verified one by one.** From the rulings of 2026-10-28 (Amendment A21 records how they were adopted), on what the ruling of 2026-09-23 that put G3 outside beta covers ("Apply the original exclusion only to the general construct. Keep verification obligations for specialized beta mechanisms"):
>
> - **Outside beta:** the general smart-commitment framework (§59) and its seven-component commitment object (B1, B2); open-ended composition of commitments (B6); general candidate-space enumeration (B7), while escrow's own branch restrictions stay enforced; and native-reserve phase C (B10; storage spec §24 item 15). No general guard language, interpreter or static evaluation budget exists in beta, and nothing claims one.
> - **Registered programs (B3, B4).** "Use the existing build-registered computed-program model for beta; no new interpreter. Require each registered program's allowed operations and deterministic behaviour to be explicitly verified", and "Each active program must have a demonstrable execution bound. Don't pretend the general language's static-budget guarantee exists when it doesn't." A13's registered program is compiled Rust, so nothing meters it while it runs. Its bound and its determinism are shown from its source for each program a verifier registers. No function its evaluation can reach loops except over a collection or a range with an end, recurses, dispatches dynamically, reads a clock, randomness or the outside world, keeps state between evaluations, runs unsafe code or computes in floating point. Each loop runs over a collection the inputs bound (the transcript bound, the decoded setup, the constant tables). The program is also run to its end on the largest transcript Core admits. Both checks are tests on the board (`dsm_sdk` `outcome_program_bounds`), so a program that fails either does not ship.
> - **The iteration budget (B5).** "No time-lock mechanism in beta. Keep the currently encoded `iteration_budget` field inert; it must not authorize any behaviour." The vault state encodes and decodes it, and nothing else reads it. "There are no clocks" holds as before.
> - **In scope:** derived consumption keys and their verification (B8, `K_root` included), and model-to-code correspondence for the mechanisms beta runs, by executable tests and mutation controls, never by matching names (B9).

<!-- spec-section: DSM-HL-061 -->
### 61 CPTA and Deterministic Policy
DSM can place authority and policy inside committed state.
Let Π represent a deterministic policy. Possible operations might include:

transfer,   claim,   emission,   burn,   recovery.
An authorized actor may satisfy a policy condition. That does not exempt the actor from linearity.
Even an authorized branch must obey K ∈ / Σ. Therefore:

authority determines eligibility; it does not override single-consumption state.

#### A token is an asset with a policy, not a contract with an API
The Ethereum reader will map CPTA onto ERC-20 and get it slightly wrong, so it is worth being exact
about the difference.
ERC-20 is not a boundary on what a token can be. It is a standard interface: balances, transfers,
approvals, total supply, allowances. A token contract implements that interface and may put any logic
it likes behind it. Interoperability comes from every application calling the same function names. The
token’s rules live in the token contract, and once a token is handed to another contract, a pool, a lending
market, a bridge, it is that contract’s code that decides what happens to it next.
A CPTA token is the other way round. The asset is bound to a committed policy describing which
state transitions involving that asset are valid: who may issue it, whether further issuance exists, what
conditions a transfer must meet, what authority each operation requires, which operations exist at all.
The policy is a hash-committed input to every verifier that ever touches the asset. It does not have a
function interface, and nothing implements it; it is checked.
The consequence is that the rules travel with the asset. When a CPTA token enters a limbo vault,
the vault has its own policy and the token keeps its own. A market swap of A for B is valid only if every
one of the following holds:

PDLV ∧ ΠA ∧ ΠB ∧ reserve arithmetic ∧ economic-root admission.
There is no operation that lets an application bypass a token’s policy by wrapping it, because validity
is the intersection of the operation’s rules and each asset’s rules. If ΠA says a movement is invalid,
putting A in a vault does not make it valid.


<!-- Source PDF page 57 -->

The last term deserves one sentence so it is not misread. Economic validity is decided by the predicates;
a valid transition produces an exact economic write set; that write set is admitted into the device’s
economic root, which DSM’s implementation calls Recon ; and the keyed cell of Section 11, read at its
leader, then makes the admitted root durable and conflict-detectable. The order is


economic validity → exact write set → economic-root admission → register: anti-equivocation.

The register is the last step and only the last step. It is not a policy engine and it decides nothing
about whether the transition was valid.
So DSM is simultaneously more customisable and more restrictive than ERC-20. The creator has
considerable freedom in defining the policy. Once committed, no later transfer, vault, or application can
route around it.

#### What the combination enables
The intersection rule is easy to state and easy to underrate. Here is what it actually buys once a CPTA
asset is inside a limbo vault.
A market cannot validly move a token in a way its committed policy forbids. On Ethereum
a token’s safety inside a pool depends on the pool contract. If the pool is upgradeable, buggy, or malicious,
the token’s own rules do not help; they ended at the contract boundary. In DSM the vault’s policy PM
can only narrow what ΠA already permits. A vault that tried to move A in a way ΠA forbids produces
an invalid successor, and the trader’s own verifier rejects it. There is no “audit the pool to know if the
token is safe there” step, because the token is checking.
Compliance-scoped assets can trade in open markets. A token whose policy says “only to
holders of credential c” can be placed in a public vault. Anyone can read the vault; only a credentialed
trader can produce a valid fulfilment, because ΠA is evaluated on the market successor like on any other
transfer. The issuer did not have to build a permissioned exchange, and the market did not have to know
the rule existed.
Supply commitments survive every hop. If ΠA fixes issuance, no vault, route, or emission
mechanism can mint more A, because each of them is just a transition over A and each is checked against
ΠA . A Bitcoin reader will recognise this: the twenty-one-million cap holds in every context because every
context is a transaction. CPTA gives an arbitrary asset the same property.
Multi-asset routes check themselves. A route through several vaults touching A, B, and C
satisfies each asset’s policy on each leg automatically, since every leg is a transition and every asset carries
its own predicate. The route constructor does not assemble a special safety argument; the intersection
does it.
Issuer, vault, and trader are three independent authors. The issuer committed ΠA once.
The liquidity provider committed PM and PR once. The trader supplies the live side. None of the three
can override the other two, none needs to be online for the other two’s rules to hold, and none had to
coordinate with the others when writing them.
That last point is the one worth sitting with. Three parties wrote three predicates at three different
times without talking to each other, and any market transition must satisfy all three. That is composability
without a shared contract, and it falls out of nothing more than “validity is an intersection.”

#### What a token policy should not say
A natural next question: does every token then need a rule saying which other tokens it may be exchanged
for? No, and it would be a mistake to design it that way.
A token’s policy says what makes a transfer of that token valid. It does not enumerate trading pairs.
The exchange relationship between A and B is the vault’s business, in PDLV . For a swap, ΠA asks whether


<!-- Source PDF page 58 -->

this movement of A is permitted under A’s rules; ΠB asks the same for B; the vault policy asks whether
this A-for-B exchange is permitted under this vault’s rules.
A more restrictive token can certainly say “only against approved assets,” “only through approved
vault policies,” or “only with counterparties who hold this credential.” That is an optional capability,
and it is how soulbound and compliance-scoped assets are built. It is not the default, because a default
that required editing the token’s committed policy every time someone opened a legitimate new pair
would defeat the purpose of having a stable committed policy at all.

#### Ethereum Comparison

An ERC-20 token’s rules live in its contract and stop at the contract’s boundary; once the token is
inside a pool or a bridge, that application’s code decides its fate.
A CPTA token’s rules are a committed policy that every verifier evaluates on every transition the
asset is part of, including transitions inside vaults and markets.
#### Architectural consequence
Asset-level invariants hold across every financial operation, not only inside the token’s own contract.
The token’s policy, the vault’s policy, and the arithmetic must all pass; there is no wrapping trick.
#### Tradeoff / boundary
This is a claim about enforcing asset-level invariants, not a claim that DSM is universally more secure
than Ethereum, which has a mature and well-studied security model of its own. And the flexibility
cuts both ways: a badly written policy is committed just as firmly as a good one. Cryptographic
commitment guarantees faithful enforcement of the policy, not that the policy was well designed.


<!-- spec-section: DSM-HL-062 -->
### 62 Deterministic Emissions (DJTE)
A Bitcoin reader has a specific question about any token system: where do the units come from, who
decides who gets them, and what stops that party from printing more.
Bitcoin’s answer is mining: a coinbase per block, a fixed schedule, halvings, and proof-of-work as the
lottery. That answer needs a chain, a block cadence, and a clock. DSM has none of those, so it needs a
different one.

#### Emission is a vault transition, not minting
All units exist from the start inside a locked source vault under a CPTA policy. Nothing is ever created;
the vault reveals units by moving them out. The vault state at emission index e carries the remaining
supply, and every emission transition must prove

remaininge+1 = remaininge − amounte ,         amounte ≤ remaininge .
That is the entire supply-cap argument. The remaining counter starts at the total and can only
decrease; when it reaches zero the vault emits zero forever. The schedule is halving-shaped: sixteen
epochs, each with twice the emission count and half the per-emission amount of the last. It will look
familiar.
Two things sit here and they should not be confused. The token policy designates the supply: how
many units can ever exist and the schedule on which they are released. The vault holds the units
themselves and the authority to release them, under that policy. A native token therefore has no minting
path at all: the full supply is created once, at the beginning, and everything afterwards is subtraction
from a reserve. That is a security decision, not a bookkeeping one. There is no transition anywhere in
the system that makes a native unit which was not there at genesis.


<!-- Source PDF page 59 -->

External assets are the one exception, and they are logically different. dBTC (Section 64) does mint
on admission and burn on withdrawal, because its supply is not fixed by a DSM policy; it is whatever
is locked on the chain it came from, and outstanding units can never exceed what is provably locked.
DSM secures the units while they are on DSM. The backing rests on the security of the chain that holds
it, and that is the holder’s risk to weigh: DSM’s post-quantum primitives do not extend to an external
backing chain that lacks them.

#### What triggers an emission
There is no block to trigger it, so DJTE is join-triggered. When a device passes the spend-gate (it has
paid for its genesis storage replicas), it produces a Join Activation Proof. Each valid proof is consumed
exactly once to drive one emission, by the same mechanism the reader has now seen several times: the
proof’s hash must be proved absent from a spent-set Sparse Merkle Tree before, and present after.
So the emission rate is set by how many devices join, and nothing else. No timer, no difficulty
adjustment, no miner.

#### Who receives it
The recipient is drawn uniformly over every activated identity, and the draw is proof-carrying: the
transition must carry evidence that the selection was computed correctly, and any verifier can check it
offline.

1. Seed: R0 = H(DJTE.SEED ∥ tip ∥ e ∥ jap hash). Nothing in it is choosable after the fact.

2. Total: a proof from a count tree that there are N activated identities.

3. Rank: k = UniformIndex(R0 , N ), exact rejection sampling, no modulo bias.

4. Descent: walk the count tree from the root. At each level, if k is less than the left child’s count go
left; otherwise subtract it and go right. After b levels you are at one shard with a local index.

5. Inclusion: a proof that the leaf at that index in that shard is the winner.

root
N =12
k=9 ≥ 5: subtract, go right

0: 5                                         1: 7
k=4 ≥ 4: go right
00: 2                          01: 3
10: 4                       11: 3

every step is an SMT opening a verifier recomputes

shard 11, index 0
SMT inclusion ⇒ winner


Because ranks are routed by counts, a shard with more identities gets proportionally more draws and
an empty shard gets none. That is not a skew; it is exactly what uniform-over-individuals means. The
paper proves the sharded descent is equivalent to sampling the concatenated global list, and that the O(b)
descent cost is information-theoretically minimal: choosing one of 2b shards needs b bits, so no cheaper
proof-carrying scheme exists.


<!-- Source PDF page 60 -->

#### No coordinator
Nobody runs the lottery. The seed is a hash of committed state, the count tree and shard accumulators
are committed roots, and the emission transition is verified by whoever receives it. Storage nodes mirror
the objects and are not asked to sign, order, or count anything. Two verifiers holding the same committed
state compute the same winner, and the source vault’s generation is a linear resource exactly like every
other, so two competing emissions from one De collide on the same key.

#### Bitcoin Comparison

Bitcoin’s issuance is a lottery weighted by hashpower, run by block cadence, capped by a schedule
every node enforces.
DJTE’s issuance is a lottery weighted uniformly over activated identities, run by device joins, capped
by a decreasing counter inside a vault every verifier enforces.
#### Architectural consequence
The lottery is a deterministic function of committed roots and a consumed join proof. There is no
miner to bribe, no timing to manipulate, and no party who could emit more than the counter allows.
#### Tradeoff / boundary
Uniform-over-identities is only as fair as identity creation is expensive. DJTE is mechanically correct
under Sybil behaviour, but the social fairness depends on the spend-gate making identity grinding
cost more than an emission is worth. That is DSM’s spend-gate property, not DJTE’s.


#### Aside: spam resistance without a global mempool
The DJTE paper also answers a question a Bitcoin reader will ask about any system with no mempool
and no fee market: what stops flooding?
Most of the answer is structural. A transition must bind to a receiver’s committed context (the
expected parent, index, and policy anchors), so random bytes cannot be represented as a valid candidate
at all and fail the cheapest check first. Inboxes are contact-gated: a device processes objects only from
relationships it has established, so a victim can stay fully online while declining to ingest a hostile sender.
And a zero-effect transition is not a transition, so “send nothing a million times” is not representable.
The residual case, valid high-volume traffic against storage capacity, is priced by prepaid credit
bundles: a sender-authored, state-advancing, accepted transition costs one credit, and refills go through
the spend-gate. Receiving never debits, so a victim’s credits cannot be drained remotely. There is no
time window in any of this. Bitcoin’s fee market solves congestion with a clock and a global queue; DSM
removes the global queue and prices only the sender’s own accepted steps.

> **Note (2026-09-22).** Credits are the storage payment mechanism: charged by storage used, at a fixed network price in token units (storage spec §17).

> **Amendment A21 (owner, 2026-10-28) — the aside's index, and what a zero-effect transition is.** On 2026-10-28 the owner adopted one set of rulings on the decisions recorded in CONFORMANCE §6.101 and §6.105, relayed into the session and confirmed in the owner's words "No more beating around the … bush." On the index: "Online position `u`; bilateral hash adjacency. No relationship counter or wire change." On zero-effect transitions: "Refuse genuine no-effect operations in Core, as already done for `Noop`. A meaningful state mutation isn't a no-op merely because its monetary delta is zero. Test both cases."
>
> - **The index is the mode's progression object** (Position u, above). Online, a transition binds to the committed position `u` its claim body names. On a relationship chain it binds by hash adjacency to the tip; the relationship state carries no counter.
> - **A zero-effect transition is refused by Core**, at the advance every step crosses, online and offline. An operation is zero-effect when the advance applies nothing for it and no verifier reads it as an effect: an operation that is nothing, an application payload, a bare receipt or lock that moves nothing, and a second adoption of a policy already adopted. An operation that moves no value but changes state is a transition: an adoption writes its policy leaf, a setup its relationship leaf, a vault operation the vault's lifecycle.


<!-- spec-section: DSM-HL-063 -->
### 63 Sovereign Finance (SoFi)
The hardest test of “you can build the applications” is a market. A decentralised exchange needs liquidity
that trades while its owner is asleep, prices that are deterministic, and no operator who can reorder
trades. On Ethereum that is a pool contract plus the global order.
SoFi is DSM’s answer. It is built entirely from pieces this document has already introduced, plus one
scoped mechanism it introduces honestly.

#### A vault holds the liquidity
A liquidity provider funds a Deterministic Limbo Vault by moving value out of ordinary spendable balance
and into encumbered vault reserves:


<!-- Source PDF page 61 -->

fund
BLP −−−−→ RDLV .
There is no second spendable copy. The LP owns and controls the vault by committing its policies at
creation:

- PM : the bounded market policy (the invariant, fees, and a per-transition size ceiling);

- PR : the release/close policy under which reserves may come back to ordinary balance.

Once funded, the LP is bound by those policies exactly as a trader is. The owner cannot reach into
the vault and take the reserves out; a release is a governed DLV transition like any other.

#### Why an absent LP can trade
In an ordinary DSM relationship, a present party can send its own value toward an absent one but cannot
make the absent party’s value move outward. There is no fresh authority for that.
A funded vault is the authority, committed in advance. The value is already inside an executable
state object and the conditions under which it may be exchanged were fixed before any trader existed. A
live trader supplies consideration and receives the corresponding reserve output while the LP is absent.
The trader is online; only the LP is away.

LP absent


reserve output
LP spendable          fund          DLV reserves                                   Trader
balance                         PM , PR committed                               (online)
consideration

release under PR


LP spendable
balance

reserves move only through committed policy, in either direction


#### The one new problem, and where it is settled
Everything above is bilateral DSM. But a public vault is executable by anyone, and two unrelated traders
can read the same vault parent and each construct a valid fulfilment before either sees the other. Within
one trader’s own chain, Tripwire handles it. Across two strangers’ chains there is no shared history to be
linear in.
A cell with a leader. The LP commits a storage-member set S when the vault is created. Every
vault parent Rn has a successor cell, and that cell has one leader: the first member of a deterministic
shuffle of S seeded from the vault id and Rn (Section 11). A trader who exercises writes one object to
that cell, the exercise: its signed fulfilment, its signed precommit, the settlement preimage and the policy
witnesses, all bound together by hash. It writes to the leader first, then the same bytes to the other
members, and any party may finish the copies. Members keep everything they are given in arrival order;
none authorizes, refuses, compares or signs anything.
The rule that decides the cell is the trader’s own device’s to evaluate, and anyone else’s, from raw
reads: the winner is the first exercise at the leader naming that cell, and it is final once the leader and
two other members hold it. Everything else at the cell counts as nothing. A losing attempt is dropped


<!-- Source PDF page 62 -->

and never becomes a state, so there is nothing to order; the next attempt key for that parent goes live,
and the loser builds again from the parent that was actually selected.
A reader may still want to call this consensus. Call it that, then, and ask the question that actually
matters: where is the bottleneck? A blockchain’s consensus is a bottleneck because every transaction in
the system passes through one ordering decision. Here there is no such decision. The cell of vault V1 and
the cell of vault V2 have different leaders derived from different roots, are read by different traders, and
never wait for each other. Ten thousand vaults trading at once are ten thousand independent cells, and
adding a vault adds a key, not a load on anything shared. Nobody votes and nobody counts toward a
threshold; the other members are copies. What the model achieves is that there is no shared sequencer
whose throughput caps the system, and that is the property the label was supposed to be about.

#### Winning the cell is not realization
Reaching the leader first settles who may consume the parent. It does not move the reserves. Reserves
move only when the trader’s position resolves: its fulfilment is registered at its own position cell, the
fulfilment conforms to the precommit, the route validates against the exact vault parents it names, and
every leg’s cell is final on this operation with a live attempt and a canonical parent. Then the trader’s
own bilateral successor is accepted under ordinary DSM and the vault’s successor follows from the same
operation. If any leg cannot resolve that way, the position resolves Void : no leg is consumed, nothing
rolls back, and the trader’s balance is untouched.


exercise written → first at the leader → every leg final → trader accepts own step → reserves advance

A trader who registers and walks away leaves nothing locked. There is no write authorization, so any
party can carry the remaining copies, and a registered fulfilment either completes or resolves Void on
what the cells hold. Losing attempts strand nothing: a skipped cell moves the parent’s attempt chain
forward.

#### What this gives you
- Independent vaults, atomic aggregation. A large trade may draw from several LPs’ vaults at
once. The route binds all of their parents in one settlement bundle; it executes fully or not at all.
The vaults remain independently owned. There is no pooled custody.

- Deterministic pricing. Allocation and pricing are checked integer arithmetic; two conforming
SDKs given the same vault states produce byte-identical routes.

- No global mempool or validator-reordering MEV surface. There is no global pending queue
and no validator with a reordering surface. A settlement bundle is visible to its storage set before
binding, but visibility grants no priority.

- Perpetuals and liquidation. Funding is denominated in trade activity rather than elapsed time,
and liquidation is a precommitted branch the position holder committed at open. No clock, no
oracle feed as authority; reference prices are co-signed windows over verified trade digests.

- Clockless. No timestamp, height, or duration appears in any validity rule.

#### Ethereum Comparison

On Ethereum a DEX is a pool contract: pooled custody, global ordering, priority-fee auctions, and
a well-documented MEV industry built on watching the mempool.


<!-- Source PDF page 63 -->

SoFi has sovereign vaults inside each LP’s own state, local verification, horizontal aggregation
without pooling, and no ordering surface to extract from.
#### Architectural consequence
Liquidity trades while its owner is absent without handing custody to a contract. The vault is the
owner’s consent, posted in advance (Section 4); the only shared place in the whole system is one cell
per vault parent, decided by which exercise reached its leader first, and read by the trader from an
owner-chosen storage set.
#### Tradeoff / boundary
Two costs are explicit in the specification. First, a market trade is online: it needs the vault’s storage
set reachable, so SoFi does not inherit DSM’s offline-bearer path. Second, the leader of a cell must
be reachable for that cell to advance; while it is not, the cell waits, and no other member stands in.
Both are liveness properties. Neither lets reserves move without a completed bilateral exchange.

> **Amendment A5 (owner, 2026-09-22) — a vault's storage set is assigned, never chosen.** A vault's storage set is the network's pinned set (SoFi §6; storage spec §10). No owner, liquidity provider or trader chooses storage members. Where this section says the LP commits a storage-member set or calls it owner-chosen, read: the vault commits the network's pinned set.


<!-- spec-section: DSM-HL-064 -->
### 64 dBTC: Bitcoin as a DSM Asset
#### The keg and tap model
DSM does not bridge Bitcoin. It taps it.
A bridge is one shared piece of infrastructure that every unit of the asset passes through: a custodian,
a federation, a multisig, a contract, a committee. Everyone’s Bitcoin sits behind the same door, and one
party or one quorum decides when the door opens. The bridge exists because the system on the far side
needs a single agreed answer to “what is backed and what may be released,” and a single agreed answer
is exactly what a consensus system produces. So the bridge is the consensus, and it carries consensus’s
failure modes: it is the thing that gets captured, and when it fails it fails for everyone at once.
Bitcoin itself is the keg. A tap is an HTLC: a depositor locks Bitcoin in a hash time-locked contract
under a dBTC vault profile, and that lock is their own sovereign tap into the keg. Anyone can put a
tap anywhere in the keg; there is no single spot, and no tap is shared. Nothing routes through a tap
but the units locked behind it. There is no shared operator, no shared key, no shared decision, and no
shared failure. One tap being drained, abandoned or misconfigured touches no other tap. The HTLC is
an ordinary Bitcoin construction; the tap is the shape of how it is used.
DSM is the first system able to do this, and the reason is the reason for everything else in this
document: it has no consensus. Where validity is local, “is this unit backed and may it be released” is a
question one verifier answers from one tap’s committed state, so there is nothing for a bridge to decide.
The shared structure is not removed by engineering; it was never required.
This is also not a Bitcoin-only arrangement. It is how value from any external system enters DSM:
that system is the keg, each lock into it is a sovereign tap, and nothing is bridged over. The rest of this
section is the Bitcoin instance of that rule.

#### dBTC is not a BitVM bridge
The Lightning reader had a name ready in Section 13; the bridge reader has one here. The least-trusting
design the rest of the field has produced is the BitVM2 bridge, in production as Citrea’s Clementine since
January 2026. It deserves the comparison because it is a real improvement on everything before it, and
because it is still a bridge.
A BitVM2 bridge locks all deposits behind one covenant emulated by an n-of-n signer committee that
pre-signs the whole transaction graph at setup. Safety rests on existential honesty: one honest signer at
setup (who is supposed to delete their key) and one honest watchtower during operation, drawn from
a permissioned set, plus a challenger willing to pay for an on-chain dispute. Withdrawals go through
operators who front the Bitcoin and later post a kickoff transaction to be reimbursed; the kickoff opens a


<!-- Source PDF page 64 -->

window in which watchtowers can challenge and, if the operator lied, a fraud proof is executed in Bitcoin
Script. In deployed practice the signers keep their keys so that they can sign an optimistic payout when
all are online, which the designers argue changes nothing because a compromised n-of-n can forge deposits
either way.
That is the shape: one shared door, a committee behind it, operators in front of it, and a challenge
game to keep the operators honest. It is 1-of-n instead of majority-of-n, and that is the whole advance.

| Property | BitVM2 bridge | dBTC tap |
|---|---|---|
| What holds the Bitcoin | one covenant for every deposit | one HTLC per depositor |
| Set up by | an n-of-n signer committee | the depositor alone |
| Safety needs | one honest signer and one honest watchtower | the holder’s own live state |
| Withdrawal path | an operator fronts funds, then claims | the holder burns, then signs Tn |
| Who must watch | a watchtower set, continuously | nobody |
| Dispute | a challenge game in Bitcoin Script | none; an invalid burn is not producible |
| Failure scope | the bridge, for everyone | one tap, for its holders |
| Anyone with copies of everything | is a signer or an operator, or nothing | has nothing |

The last row is the one to hold onto. In a BitVM2 bridge the parties who hold the bridge’s bytes
are exactly the parties whose honesty the design depends on. In dBTC, holding every byte of a vault,
including the sealed key, is worth nothing, because release begins with the consumption of live DSM state
that the holder of copies does not have.

#### Bitcoin Comparison

BitVM2 makes the committee small and the assumption thin, and it does so without changing
Bitcoin, which is a serious achievement.
dBTC has no committee to make small. Each depositor locks their own HTLC, each holder withdraws
against their own state, and no third party authorises, fronts, watches or challenges anything.
#### Architectural consequence
No signer set, no operator, no watchtower, no permissioned role, no dispute window, and no way for
one failure to touch another depositor’s Bitcoin. The trust assumption is not reduced to one honest
party; there is no party.
#### Tradeoff / boundary
A BitVM2 bridge delivers Bitcoin into a general execution environment with its own applications. A
dBTC tap delivers it into DSM, where what can be built is what Section 59 allows. Both inherit
Bitcoin’s own settlement assumptions at the boundary. And the ordinary caveat applies in both
directions: the deployed BitVM2 bridges are new and lightly used, and so is this.


#### What a holder holds
Every design that puts Bitcoin somewhere else has to answer one question: what exactly must a holder
hold to get the Bitcoin back, and what stops someone else who holds bytes from getting it instead?
Most answers name an authority: a custodian’s database, a mint’s signature, a federation’s threshold, a
statechain entity’s key share. In every case the thing that decides ownership is not the thing the holder
holds.
dBTC answers with the machinery this document has already built. The asset is live DSM state. The
Bitcoin key is settlement machinery, sealed, and useless to anyone who merely has a copy of it.


<!-- Source PDF page 65 -->

#### Two authorities, never conflated
Economic authority is ownership of live dBTC state in a device root: it is what transfers, what is
proved, what is consumed. It is the asset. Execution authority is the narrowly scoped Bitcoin material
needed to realise one authorised withdrawal. It is not evidence of ownership, it is not bearer state, and it
is not what anyone holds between transfers. The rule everything follows from is

Bitcoin bytes ⇏ dBTC ownership.
A party may know the vault identifier, the whole lineage, every public receipt, the ciphertext of the
execution capsule, the public execution key, the fulfilment hash, and hold a copy of every storage record.
None of that is ownership and none of it produces a withdrawal, because a withdrawal begins with the
consumption of real dBTC state, and there is nothing valid to consume.

#### Origin, transfer, withdrawal
Origin. A real Bitcoin output is locked in an HTLC under a dBTC vault profile. The admitting device
verifies the transaction, its inclusion, the exact script and amount, the network and the confirmation
depth the profile chose, the way a full node would. Exactly that quantity enters DSM as dBTC,
bound to its origin lineage v. After admission the depositor has no continuing role: it signs nothing
later, approves nothing, and need not exist.

Transfer. A dBTC transfer is an ordinary DSM economic transition (Section 9): the sender’s balance leaf
is consumed, the recipient is credited, provenance is preserved. It carries nothing Bitcoin-specific:
no pre-signed spend, no key, no vault material. There is no Bitcoin transaction per transfer, no
confirmation, no fee per hop, and no dust floor on what can be sent. dBTC adds no second
double-spend system; the same theorem that protects every other asset protects it.

Withdrawal. The holder constructs an exact intent W (amount, destination, fee, successor) and commits
cW . Live dBTC is verified and consumed in a burn bound to cW : spendable state becomes a
non-spendable completion object, and completion evidence σ exists for that consumption only. The
vault’s fulfilment secret is derived from the lock, the committed parameters and that evidence,

skVn = H(DSM/dlv-unlock ∥ Ln ∥ Cn ∥ σ),           SHA256(skVn ) = hf,n ,

and it opens a sealed execution capsule that signs exactly the committed transaction Tn and no
other.

The order is the whole design. The intuitive order, get the key, spend the Bitcoin, then burn the dBTC
you promised to burn, requires trusting the promise, and that is how a bridge acquires a custodian. Here
the burn is a completed DSM transition that the verifier checks, and the Bitcoin secret is a consequence
of its evidence. The hash equality is the last check, not the first, and it is never independently sufficient.


<!-- Source PDF page 66 -->

Bitcoin output paid under a vault profile, verified at depth
origin

exactly that quantity enters DSM as dBTC, bound to origin v


the wide middle   dBTC moves as ordinary DSM transitions, online or offline, touching no Bitcoin


the successor becomes the backing
holder commits exact intent W : amount, destination, fee, successor


live dBTC verified and consumed: S → S ′ , bound to cW

withdrawal
one way only            completion evidence σ exists for this consumption only


skVn = H(DSM/dlv-unlock ∥ Ln ∥ Cn ∥ σ) opens the sealed capsule


exactly Tn is signed: full exit, or payout plus successor vault


The middle band is wide and touches nothing. The bottom band runs one way: every arrow from the
intent to the signature is a consequence of the one above it, and there is no path to the signature that
does not begin with a consumed dBTC state.

#### Knowledge is not possession
Suppose an adversary has all of it: the complete vault descriptor, the complete lineage, every receipt, the
entire Bitcoin history, the encrypted capsule, the public execution key, the fulfilment hash, and a copy of
every storage replica. None of it creates a valid burn, and the withdrawal relation is conjunctive:


Withdrawable = LiveState ∧ StateAuthority ∧ ValidBurn ∧ ValidCompletion ∧ Preimage.

The secret is derived from one specific burn’s evidence. Substituting the lock, the parameters or the
evidence changes the derivation except with negligible probability, so there is no value an adversary can
compute, copy or replay that stands in for a consumption that never happened. Because the asset is
state rather than a secret, copying does not steal it, publishing does not weaken it, and storing the vault
material publicly is safe enough to be the default. That is what lets a holder withdraw years later without
ever meeting the depositor.

#### Partial withdrawal
If the holder wants only part out, the committed transaction pays the destination and, in the same
transaction, creates a successor vault holding the remainder under fresh execution authority, in the same
origin lineage. The spent parent is terminal; parent and successor are never both live backing. A successor
cannot be left at dust: the floor is fixed in the vault profile and enforced by the burn predicate, so a split
that would leave less than the floor is refused as a DSM transition and nothing downstream happens.
The remainder is never trimmed into fee, because the successor is collateral for outstanding dBTC the
withdrawer may not hold.


<!-- Source PDF page 67 -->

#### Storage, again
Storage exists here for one reason: so that a holder years from now can retrieve the vault material
although the depositor is gone. A node may hold the descriptor, the sealed capsule, proofs and indexes.
It decides nothing: it does not determine who owns dBTC, validate a burn, hold a mint key or a plaintext
vault key, sign an exit, or choose a successor. Holding the ciphertext is worth nothing, exactly as in
Section 11. A withheld or unreachable node delays retrieval and creates no authority; holders keep their
own copies.

#### Bitcoin Comparison

A wrapped-Bitcoin custodian’s database is the ledger, a federation’s signers are the authority, a
statechain entity holds a key share, and Lightning needs a responsive counterparty or an awake
watchtower. In each, the infrastructure holds something that matters.
In dBTC there is no shared infrastructure to hold anything. Each HTLC is its own tap into the
Bitcoin keg, and what storage holds for it is ciphertext and proofs. “Not your keys, not your coins”
is exactly right on Bitcoin, where the key is the asset. On dBTC the sentence is “not your live state,
not your coins.”
#### Architectural consequence
A bearer asset that moves offline, in any amount, with no third party in a transfer, and where the
set of parties who could steal it by being compromised includes only the holder. The depositor never
comes back, and nobody has to be online but the withdrawer.
#### Tradeoff / boundary
Withdrawal is online by design and inherits Bitcoin’s own settlement assumptions: the confirmation
depth the profile chose, and no claim that a deeper reorganisation is impossible. And the converse
of “knowledge is not possession” is that possession is whatever DSM says it is: an attacker who
compromises enough of a holder’s DSM authority to produce a transition the verifier accepts has
that dBTC, and the vault will not save them. dBTC is exactly as safe as the holder’s chain, and no
safer.


<!-- spec-section: DSM-HL-065 -->
### 65 Recovery as a Linear Generation
Suppose recovery generation Rn permits:

P (Rn ) = {csuccession , ccancel , cfailure }.
All three terminal alternatives consume:

x Rn .
Therefore:

KR = κres (s, xRn ).
Once one terminal outcome realizes:

KR ∈ Σ.
The same recovery generation cannot terminate a second conflicting way.


<!-- spec-section: DSM-HL-A11 -->
### Connecting Web2 Applications
Section 78 describes a game whose economy is DSM and whose game is not: movement, battles and
matchmaking run on the studio's servers at game speed, and only scarce value lives in the players' own
device state. This section is how such an application and a player's wallet meet. The application stays
an ordinary Web2 application. It gains an account, and a way to ask the player's wallet to act.

> **Amendment A11 (owner, 2026-10-04) — a Web2 application connects to a wallet; the application stays Web2.** Owner's words: "the whole point is that, unlike blockchain, this can just be DSM getting it properly hooked up to these Web2 apps, and they just remain Web2 apps for the most part"; "We'll have to make it so the wallet could connect to apps"; "it needs to be like Wallet Connect, kind of"; "It should basically just allow you to control it through the game once it's connected, so you don't have to go back and forth between the two, because it'll only need to worry about that one specific swap, right? Multi-hop will happen if it needs to." The owner chose the same day: the application's own endpoint is the relay, and the wallet's consent is a scoped grant approved once on the device.
>
> - **The application is an account.** It holds a DSM identity of its own (genesis, device id, signing key) like any other party, and every transition it takes part in is an ordinary DSM transition: it issues assets under policies it committed (Section 61), sends them over relationships, and may create vaults (Section 58, Section 63). It never holds a player's keys, and nothing it does is accepted for a player except by the player's own device.
> - **Only scarce value is DSM.** What the application decides on its own servers (a battle's outcome, a reward it chooses to pay, a character's health) stays application data. What a player owns (a currency, an item, a creature) is a CPTA asset in the player's device state. The application decides when to pay; DSM decides what a payment is.
> - **An application-issued state object is an asset of supply one.** Its committed policy names the application's account as issuer and commits the object's kind and the application's own identifier for it; the policy commitment is the object's identity. Ownership is a balance of one, moved like any other balance and checked against the policy at every acceptance. Data the application keeps about the object (a level, a health total) is application data keyed by the object's identity and never decides ownership.
>
> **Pairing.** The application shows a code: `dsm:connect/v1:` followed by, in Base32 Crockford, the application's endpoint, a pin of that endpoint's TLS certificate and the digest of an offer. The offer is fetched from the endpoint over TLS bound to the pin. It carries the application's contact card, a display name, the scopes it asks for and the policy anchors of the assets it issues, and it is signed by the application's key under `DSM/connect/offer`. The wallet accepts an offer only when its digest is the one the code named and its signature verifies under the key on the card it carries. On the player's approval the wallet adds the application as a contact, roots the offered anchors (Section 61), records the grant, and answers with its own contact card and the grant, signed under `DSM/connect/accept`. The application adds the wallet as a contact from that card. Each side therefore holds the relationship before the first step over it (Amendment A3); the code and the answer only name the parties, and each side resolves the other's directory entry itself. The code reaches the wallet however the player carries it: scanned from another screen, pasted, or, when application and wallet share a device, as a link that opens the wallet (a `dsm:connect/v1:` URI; owner ruling 2026-10-04, amending pre-audit item 16). A link carries the code and nothing more: the wallet fetches nothing until the player asks it to read the code, and trusts nothing until the offer verifies. A link that carries the code of an application the wallet is already connected to asks for no second connection (owner, 2026-11-19: "when you hit [...] buy, it goes to the wallet, and it goes to where it asks you to approve because you're already connected"; "then the user hits the approve button, and it should take it. After that's done, it should go back into the game automatically"; "Wallet is supposed to work with everything. I don't want custom game logic in the [...] wallet"): the wallet finds the connection the code's offer made in its own record, fetching nothing the link names, shows the requests of that application that wait for the player, and once the player has approved or declined them steps back to the app that opened it, as it does after a connect a link brought. This is the same for every application; the requests are taken in from the endpoint the wallet connected to, as at any other time.
>
> **The relay is transport, never evidence.** After pairing, the wallet asks the application's endpoint for requests and posts its answers there. A request (accept an object this account issued; pay this account; quote or make a swap; prove holdings) is signed by the application under `DSM/connect/request` and carries a sequence number; an answer is signed by the wallet under `DSM/connect/response`. No relay message is evidence of a payment, an ownership or a trade. Each fact is established by DSM evidence its receiver checks itself:
>
> - **A payment** is a transfer accepted onto the application's own relationship with the player. An answer saying "paid" grants nothing.
> - **A trade** is a transition the SoFi predicates accept. The application learns of a trade through its own vault (its owner view of a realized generation) or through a later holdings proof. An answer saying "traded" grants nothing.
> - **An object's issuance** is accepted by the wallet only after it fetches the policy and re-hashes it to the anchor. The request only names the anchor.
> - **Holdings** are a proof, never a statement. The holder presents a position p and, for each asked anchor, the amount and the Sparse Merkle path from its balance key to the economic root. The application validates the holder's root at p from its own frontier (Amendment A8) and recomputes the root from the path. The proof is current only when the register cell of the holder's next position is empty at its leader when the application reads it (Section 9): a holder who has since moved past p has a later root, and the application asks again. A proof that does not verify is not a smaller balance; it is no balance at all.
>
> The relay endpoint is the application's own server. Storage nodes play no part in it; they carry only the DSM transitions themselves.
>
> **The scoped grant is the wallet's consent, not a validity rule.** At pairing the player approves a list of request kinds, each bound to the assets or the pair it may touch, with a cap per request and a cap in total. While the grant stands, the wallet carries out an in-scope request without asking again; a request outside it waits for the player's approval on the device. The wallet's own state counts what the grant has spent. The highest sequence number the wallet has carried out is the replay guard: a request at or below it is never carried out again. There is no expiry by time; a grant ends when the player disconnects the application or its total is spent (*amended by A22: each request kind's total is its own, and a spent total ends only that kind's spending*). A transition the wallet constructs under a grant passes exactly the predicates it would pass had the player started it by hand: consent covers the risk the player accepts, never the validity of what is constructed. A swap made under a grant is an ordinary trade, and it chains or splits across vaults as SoFi's routing finds it (SoFi Amendment S19).
>
> **A market belongs to whoever funds it.** An application that wants its currency traded against ERA creates a vault pairing the two (Section 63) and funds it like any liquidity provider. A connected wallet trades against it, or along any route through it, under the player's grant. The application gains no power over the trade by having created the vault; its policy is one of the three independent predicates every trade satisfies (Section 61).

> **Amendment A22 (owner, 2026-10-28) — a spent total ends its own kind's spending, not the grant.** From the rulings of 2026-10-28 (Amendment A21 records how they were adopted): "Per-scope caps. Exhausting one spending scope does not terminate unrelated scopes or an active match. Amend A11's wording." A11's "its total" is the total of one request kind: each kind carries its own cap per request and its own cap in total, and the wallet counts each against its own. Once a kind's total is spent, that kind's spending requests wait for the player's approval on the device; every other kind, including those that spend nothing (holdings, quotes, contacts, a collect, a match's moves), runs as before. The grant ends only when the player disconnects the application.

> **Amendment A12 (owner, 2026-10-05) — a match stake under a grant: the wallet builds the wager.** This extends Amendment A11 and composes with SoFi Amendment S21 (escrow vaults, SoFi §19.9). Owner's words: "The wallet should build the wager template itself from a small fixed set of outcomes: `a-wins`, `b-wins`, `void`, `cancel`. The game can request the stake amount and identify the two players, but it should **not** be allowed to invent arbitrary escrow branches or arbitrary payout recipients. That gives you the right separation: Game — picks the match, knows the players, chooses the stake, referees the result. Wallet / DSM — constructs the escrow terms, enforces who can receive funds, locks the stake, only releases according to the precommitted outcome table." The owner chose the same day: a new escrow scope, capped per request and in total as a payment scope is, and two request kinds, lock a stake and collect a result.
>
> - **What the application may ask.** A grant may hold an escrow scope: the tokens it may lock, each with a cap per request and a cap in total, counted against the grant as a payment is. Under it the application may ask two things, signed under `DSM/connect/request` like every request (A11). *Lock a stake* names the match's agreed bytes `X`, the token and the amount, which side of the match the wallet plays (A or B), the opponent's identity (genesis, device id and signing key) and, for side B only, side A's vault. *Collect a result* names one or two escrow vaults. Neither names a branch, a signer or a recipient: the application has no way to say who is paid or who decides.
> - **The wallet builds the terms.** For a lock the wallet constructs the escrow terms (SoFi §19.9) itself, from one fixed outcome table: `a-wins`, decided by the application's key, pays A; `b-wins`, decided by the application's key, pays B; `cancel`, decided by A and B together, pays the vault's owner back; `void`, decided by the application's key, pays the vault's owner back. The application's key is the key on the contact card its offer carried, the key its requests verify under. The only recipients are the two players, and a refund goes only to the stake's own owner. Two players who lock for one match commit the same `Y` and the same table, so their vaults share one verdict cell (S21, "Linked vaults") and settle on one outcome.
> - **What the wallet refuses.** An opponent that is this wallet, or the application itself; a side-A lock that names a vault, or a side-B lock that names none; and a side-B lock unless side A's vault is accepted, Active, owned by the named opponent, holds the same token and the same amount, and carries exactly the terms the template gives side A with this wallet as B. The wallet collects a vault only when its terms are exactly the template with this wallet as one of the two players and the application's key deciding; the release itself is SoFi's (§19.9), built only once the cell's verdict is final on a branch that pays this wallet.
> - **The grant.** A lock within the escrow scope's caps is carried out without asking; one beyond them waits for the player. A collect pays nothing but this wallet, so it is inside the grant whenever an escrow scope stands. A lock, like a holdings proof, waits while this wallet is still admitting its latest position.
> - **The relay is still transport.** The application learns that a stake is locked only from the vaults bound to the verdict cell the template derives, read and walked by its own account: the wallet's vault there, Active, holding exactly the asked token and amount under exactly the template's terms. It learns that a result was collected only when each named vault is Retired at its walked head and the cell's verdict, final, names an outcome whose branch pays the wallet. An answer saying "locked" or "collected" grants nothing.
> - **The game referees as an escrow signer.** The application decides `a-wins`, `b-wins` or `void` with SoFi's own escrow routes, as any signer does; `cancel` needs both players. Nothing in Core knows what a match is: the template lives in the wallet's Connect layer, and the vault, the verdict cell and the release are S21's, unchanged (S21's ruling, "no wager logic in Core"). If side B never locks, `void` returns side A's stake; if the application never decides, the players' joint `cancel` returns each stake (S21, "Liveness, with no clock").
>
> This amends A11's list of request kinds (lock a stake; collect a result) and its scoped grant (the escrow scope).

> **Amendment A16 (owner, 2026-10-08) — a contacts scope: an application sees which of the wallet's contacts play.** Owner direction, from the phones: "any friends that are in your actual contacts should just show up under friends in a list, and you don't have to find them every time. It should just say if they're online or offline", and, asked whether the list comes from the game or the wallet, "both game member friends and wallet." The wallet's contacts never left it before: no A11 scope covered them. This extends A11.
>
> - **What the application may ask.** A grant may hold a contacts scope. It names no token, caps nothing and names no program; one per grant. Under it the application may ask one thing, signed under `DSM/connect/request` like every request (A11): *which of your contacts are who*. The request carries nothing.
> - **What the wallet shares.** The device id of each of its contacts, once each, and nothing else about a contact: no alias, key, chain tip, balance or history. It leaves out the accounts of the applications it connected to, the asking application's own among them, and shares at most 1,024. The application matches a device id to its own players by the identity their connected sessions carry; a contact that never connected to it matches no one.
> - **The grant.** A contacts request inside a grant that holds a contacts scope is carried out without asking; outside one it waits for the player, as every request outside its grant does (A11). It spends nothing and admits no position, so it never waits on the wallet's admission.
> - **The wallet's word.** The answer is information, like a quote: it establishes no fact and grants nothing. Which of the shared identities are online, and anything else the application shows about them, is the application's own record.
>
> This amends A11's list of request kinds (which of your contacts are who) and its scoped grant (the contacts scope).

> **Amendment A17 (owner, 2026-10-09) — a person's details, your own card, and email receipts.** Owner direction, for a plain wallet for people new to Web3: "import a contact from the phone instead of just an alias", "the option to create your own contact card", and "the option to email receipts when you send a transaction … a pre-made generic email … only with the ones they've provided the email address for and if they have it turned on. And permissioned." There is no directory of people: a contact is still added by its contact code.
>
> - **A person's details.** The wallet may hold, for each contact, a name, an email, a phone and the lookup key of a linked phone contact; and, for its owner, a card of a name, an email and a phone. Display only: no validity check reads them, no step carries them, and they leave the device only as the fields of the owner's card that the owner chose to share.
> - **The contact code.** A contact code may carry its owner's name, email and phone. A reader shows them and may fill in the new contact's details from them; they establish nothing about the device the code names.
> - **Email receipts.** After a send, a wallet may ask the network's receipt service to email the person paid a plain receipt: only when its owner switched receipts on after being told exactly what the service is given, and only for a contact whose details hold an email. The request names the email, the owner's name, what was sent, the transfer's hash and the phone's time, and carries the device's AK signature over `H(DSM/receipt-email ‖ request with an empty signature)`. The service emails only a request whose signature verifies, holds each device and each address to a rate, and keeps no record of who was emailed.
> - **Outside the protocol.** A receipt is a courtesy note about a transfer that already happened. The service decides nothing about any transfer and nothing reads a receipt back. Its time is the sender's phone time, labelled as such, never DSM time. The service does not read the device directory: a signature proves a device asked, not that the device is in the directory (open).
>
> This adds to A11's contact card its shared details, and names a service outside the protocol.


<!-- Source PDF page 68 -->

## Part IV — Offline DSM and Conflict-Local Finality
The offline operating mode, what it depends on, what a two-recipient attack looks like there, and what
finality means when there is no chain to wait for.


<!-- spec-section: DSM-HL-066 -->
### 66 Offline Bearer DSM
Offline operation creates a physical-state problem.
If two devices cannot consult online infrastructure, there are two separate questions:

1. Is the state transition mathematically unique under DSM?

2. Did the transition originate from the intended physical device?

DSM keeps these questions separate.
Software linearity answers the first.
Hardware identity evidence can strengthen the second.


<!-- spec-section: DSM-HL-067 -->
### 67 Offline Origin
An offline origin may be committed by coordinates such as:

(Ri , hi , ui ),
where:

- Ri identifies the authenticated device/root state;

- hi identifies the relevant frontier;

- ui is the committed progression coordinate.

All candidates originating from the same anchor step consume the same offline resource:

xoffline .
Therefore:

Koffline = κres (s, xoffline ).


<!-- Source PDF page 69 -->

Candidate c1


Offline origin                                   one commit   Next anchor state
Koffline
(Ri , hi , ui )                                               ui+1 = ui + 1

same origin ⇒ same key


Candidate c2

<!-- figure-note: Figure 22; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 22: Offline Anchor Step


<!-- spec-section: DSM-HL-068 -->
### 68 The Committed Software Counter
Suppose:

ui = n.
A valid next anchor generation requires:

ui+1 = n + 1.
The new value is committed into authenticated state.
Thus logical monotonicity belongs to the software state machine.


<!-- spec-section: DSM-HL-069 -->
### 69 Hardware Counter Versus Software Authority
A hardware counter may be useful for:

- anti-rewind evidence;

- clone resistance;

- stale-state detection;

- physical-device exposure limits.

But the hardware counter is not the transaction authority.
The uniqueness theorem remains:

K ∉ Σ
before consumption and:

K ∈ Σ′
after consumption.


<!-- Source PDF page 70 -->

<!-- spec-section: DSM-HL-070 -->
### 70 The Observer Model, Inverted
Anyone who has looked at offline digital cash will recognise the shape of a secure element that co-signs
payments.
Chaum and Pedersen proposed it in 1992 as the wallet with observer : a tamper-resistant chip inside
the user’s wallet that co-signs every payment and refuses to sign the same value twice. Brands’ cash sits
in the same model. Fielded smartcard purses used it, and most recent offline CBDC and secure-element
payment designs still do.
In that model the hardware is the double-spend authority. It is trusted to enforce uniqueness. That
means the protocol inherits the hardware’s entire attack surface as its own: extract the key, break the
counter, or emulate the chip, and double spending follows.
DSM refuses that assignment.
Transfer uniqueness, offline included, is a software theorem of the guarded linear kernel (Sections 52
and 67). It holds with the anchor hardware deleted. The proof mentions no chip, no counter read, and
no measurement.
What software cannot do is tell an enrolled device from a perfect copy of its host-readable bytes.
That is the one job left, and it is the only job the hardware is given.


| Property | Observer model | DSM offline bearer |
|---|---|---|
| Who enforces uniqueness? | the chip | the state predicate |
| What does the chip prove? | “this value was not spent” | “this is the enrolled device” |
| Break the chip and… | double spend | forge a device, not a transfer |

The last row is the inversion. In the observer model a hardware compromise is a protocol compromise.
In DSM a hardware compromise lets an attacker impersonate a device; it does not let two successors of
one origin both become realized state, because that exclusion never lived in the hardware.

#### Bitcoin Comparison

Bitcoin readers know hardware wallets, and know that a hardware wallet protects a key, not the
ledger. If the wallet is compromised the coins can be stolen, but the UTXO set does not become
inconsistent.
DSM holds the same line one layer deeper. The offline anchor protects the identity of the physical
device, not the uniqueness of the transfer. Uniqueness comes from the same resource-consumption
theorem that runs online.
#### Architectural consequence
The security argument for offline transfer does not reduce to “trust the chip.” The chip answers one
narrow question, and the answer to that question cannot create a second valid consumption of a
consumed resource.
#### Tradeoff / boundary
A perfect live clone of every non-exportable factor is indistinguishable from the original by any
offline-only protocol. That is the stated boundary of the identity claim. It is a boundary on who the
device is, not on whether a transfer is unique.


<!-- spec-section: DSM-HL-071 -->
### 71 Three-Factor Offline Identity
An offline release may be supported by multiple signatures over the same state-advance message.
Conceptually:

1. seed-rooted DSM signature;


<!-- Source PDF page 71 -->

2. chip-rooted non-exportable signature;
3. measurement-gated host/partition signature.
These witnesses answer:
Did this state advance come from the enrolled physical execution environment?
They do not replace the software state theorem.

software establishes state uniqueness;

hardware strengthens physical-instance authenticity.


Software DSM state                               Physical identity evidence
K, Σ, ρ                                  chip / measurement / counter

theorem                                                        witness


State-transition uniqueness                         Physical-instance assurance

answers: unique?                            answers: enrolled device?

Accepted offline release

different questions; neither mechanism answers the other’s

<!-- figure-note: Figure 23; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 23: Software and Hardware Roles

#### Bitcoin Comparison

Bitcoin transactions can be signed offline, but ordinary settlement requires eventual reconciliation
with the Bitcoin network’s accepted chain state.
DSM’s offline mode is designed around an explicit authenticated state origin and locally verifiable
linear-resource progression.
#### Architectural consequence
Offline uniqueness still comes from the same software resource-consumption theorem used online.
Hardware adds identity and anti-clone evidence without becoming the canonical transaction register.


<!-- spec-section: DSM-HL-072 -->
### 72 Two Offline Recipients
Part I traced the online double spend to its refusal at the register. The offline case deserves the same
treatment, because it is where every offline-cash design in history has failed, and because the previous
sections have described the machinery abstractly.

#### The setup
Alice’s device holds an offline origin at coordinates (Ri , hi , ui ) with ui = n. She is in a place with no
connectivity, and so are Bob and Carol. She pays Bob from that origin, then walks across the room and
pays Carol from the same origin.
Neither recipient can reach the register. Neither can reach the other. Each sees only what Alice hands
them.


<!-- Source PDF page 72 -->

#### What each recipient sees
Bob receives a state advance from (Ri , hi , n) to (Ri+1 , hi+1 , n + 1), consuming Koffline = κres (s, xoffline ),
carried by the three-factor witness of Section 71: the seed-rooted DSM signature, the chip-rooted non-exportable signature, and the measurement-gated partition signature, all over the same state-advance
message. Bob verifies the software predicate against the origin, verifies each witness against the enrolled
device’s committed identity, and accepts.
Carol is handed something that claims to be the same thing: an advance from (Ri , hi , n), consuming
the same Koffline , with a three-factor witness. She has no way to ask whether n has already been consumed.
So the question is not what she can observe about Alice’s history. It is whether Alice can produce that
object at all.

#### What the genuine device can and cannot do
After paying Bob, the enrolled device’s committed progression coordinate is n + 1. The software state
machine will only construct the next advance from n + 1. To pay Carol from n, Alice needs a state-advance
message from the stale coordinate, signed by all three factors.
The seed-rooted signature she can produce: it is software, she holds the seed, she can run modified
code. The other two she cannot. The chip-rooted signature is issued only inside the measured execution
environment, and the measurement gate binds that signature to the enrolled partition running the enrolled
code. Modified code that would sign a stale coordinate is not the measured code, so the partition witness
fails, and the chip does not co-sign an advance the partition did not attest. Carol’s verifier sees a witness
with one valid factor of three and refuses.
This is the whole content of Section 71 made concrete. The software theorem says two consumptions
of Koffline cannot both be realized in one lineage. The hardware does not repeat that theorem. It answers
the only question the theorem leaves open offline: did this advance come from the enrolled device running
the code that respects the theorem?

#### The clone
Now suppose Alice has done the expensive thing: extracted every non-exportable factor and built a
second device that is, at the moment of use, indistinguishable from the enrolled one. Both devices hold
the origin at n. Device one pays Bob; device two pays Carol. Both witnesses verify. Both recipients
accept.
This is the stated boundary, and the document does not pretend otherwise: a perfect live clone of
every factor is indistinguishable from the original by any offline-only protocol. That was true of the
Chaum–Pedersen observer, of every smartcard purse, and of every offline CBDC design, and it is true
here. The same holds for a single board broken open so that it signs two payments from one frontier:
both payments carry every check a receiver makes, the owner's stamp (Amendment A38) included, since
the stamp names the board, not the payment.

#### What happens later
Both payments name position n + 1 of one offline account, from one frontier. Alice's next online step
from that account, a load or an unload, carries the chain of payments the account made since its last
boundary. That chain starts from the account where it stood, so it can carry only one of the two
branches: whichever Alice's board or wallet puts in it. That payment settles. The other receiver's
payment never settles.
Nothing in the protocol detects the fork or reports it, offline or after either receiver reconnects.
No proof of equivocation is assembled, no device identity is revoked, and no limit on what a broken
board can pay is enforced beyond what its offline account held. What the protocol does not do is let
both payments become realized state: only one root occupies n + 1, and only one consumption of
Koffline is in Alice's lineage.
A run on 2026-11-17, with a test harness standing in for a board that does not keep the one-release
rule, showed this: two receivers each accepted a payment from one origin, and one boundary could carry
only one of them.

#### The two questions, answered separately
Section 66 said offline operation poses two questions and that DSM keeps them apart. The trace shows
why that separation is the whole design.
Is the transition unique? Yes, by the software theorem, with the hardware deleted: two consumptions
of one Koffline cannot both realize. The payer's next boundary decides which one does.
Did it come from the enrolled device? Yes if the witness verifies and the board was neither cloned nor
broken open. If it was, nothing detects or attributes it, and the loss falls on the receiver whose
payment never settles.

#### Bitcoin Comparison

An unconfirmed Bitcoin payment accepted offline is exposed until the transaction reaches the chain,
and if a conflicting transaction is mined first, the merchant holds nothing and can prove nothing
about who defrauded them.
An offline DSM payment is exposed only to a payer whose board was cloned or broken open. An intact
board cannot sign two payments from one frontier: it prepares a payment only from its current frontier
and releases it only once committed, which moves the frontier on. If the board was broken, one
receiver's payment never settles, and that receiver is told nothing about why.
#### Architectural consequence
The offline double spend requires breaking the hardware rather than winning a race. It is not detected
and leaves no attributable evidence; it costs one receiver the payment.
#### Tradeoff / boundary
There is neither detection nor recovery. Whether that receiver is made whole is a question for the
issuer, not for the state machine. And the clone boundary is real: no offline-only protocol
distinguishes a perfect clone, and DSM does not claim to. The owner's stamp shows that the owner set a
board up, not that it was never broken afterwards.

> **Amendment A24 (owner, 2026-11-01) — the anchor's identity is pinned on first use, and offline acceptance claims no more than it checks.** From the security audit of 2026-10-31 (finding SA-175): the receiver's acceptance carried a flag set to "uncompromised" on every pin, a first-transfer flag set to "not genesis" on every release, so that an upgrade-certificate check never ran, and a delivery check that repeated the recipient check. Owner's words, 2026-11-01: "Delete, state TOFU", provided that "the pinned appliance identity is bound to the intended DSM account", that "subsequent identity changes cannot silently replace that binding", that "Core's existing state-continuity, authorization, and replay checks remain mandatory", and that "the specification explicitly acknowledges that offline verification cannot necessarily detect a compromise or revocation discovered elsewhere." **Superseded in part by Amendment A38 (owner, 2026-11-18):** a board is pinned only on the owner's stamp, which also attests `pk_chip`; the second to fourth points below stand.
>
> - **Pinned on first use, to the account.** A receiver pins a holder's anchor (its bundle `B`, its anchor identity, `pk_chip` and `pk_host`) at the first offline payment it accepts from that holder, and only when `B` recomputes for the holder's pinned online key, device id, offline policy and birth commitment. The anchor is then the one the holder's own online load named.
> - **Never replaced silently.** A later release whose anchor identity, bundle, policy, enrolled counter, `pk_host` or `pk_chip` differs from the pin is refused, and the pin is kept.
> - **Core's checks stay mandatory.** Acceptance runs only on a confirm Core has decided. State continuity, the sender's authorization and the replay guards are Core's, and nothing here weakens them. Delivery to this receiver is the receipt's.
> - **What offline acceptance cannot know.** An offline receiver checks the evidence it is handed. It cannot learn of a compromise or revocation of an anchor discovered elsewhere. A compromised anchor is answered online: the holder unloads its offline account.
> - **What pinning does not prove.** The anchor's identity rests on the holder's online provisioning, through `B`. The chip vendor's certificate chain certifies the chip's pairing key, not its signing key `pk_chip`, so no certificate check attests `pk_chip`. Removing the flags does not change that, and this amendment does not claim it.
>
> **Superseded in part by Amendment A28 (owner, 2026-11-03):** no peer frontier is kept; the second bullet below stands.
>
> **Amendment A25 (owner, 2026-11-01) — a validated frontier stands.** From the security audit of 2026-10-18 (finding SA-92): a receiver keeps the frontier it validated for each peer and walks on from it, so a contradiction that appears later below that frontier is never read again by that receiver. Owner's words, 2026-11-01: "Keep the frontier, state it", because "a frontier represents state the receiver has already independently validated. It isn't merely a cached guess."
>
> - **A frontier is not withdrawn.** A frontier is a coordinate the receiver validated itself (A19): each step from the root it validated at the position before, at the cell routed from that root. Later evidence off that chain, such as a second claim final at a cell routed from another root, does not invalidate it, and the receiver does not walk that history again.
> - **A same-cell contradiction fails closed where it is read.** Two claims holding one cell a walk reads is not an economic verdict but a storage equivocation: at most one value holds a cell's leader link. The walk that reads such a cell stops there with the lineage quarantined at that position. Nothing the receiver accepted before is rolled back.
> - **What this means for two verifiers.** A receiver that validated a lineage before such a contradiction became readable keeps its frontier; a verifier first reading the lineage afterwards stops at the contradicted cell. That is A19's monotonicity, stated, not a gap this amendment closes.
>
> **Amendment A26 (owner, 2026-11-01) — a reader's established reserve head persists as a sealed checkpoint.** From the security audit of 2026-10-18 (finding SA-75): every load of the native reserve re-established each release since `R_0` from what the device kept, and the device kept every release. Owner's words, 2026-11-01: "Keep verified head", provided that "the persisted head must be treated as an authenticated checkpoint, not an arbitrary database value. It must be bound to the correct reserve identity, history, and generation, and rollback or corruption must not let an unverified state become trusted."
>
> - **What is kept.** The reader keeps the step of every generation its walks established, in order, and a seal over the head they reach, `(reserve_id, n, d_n, R_n)`, under a key derived from its own wallet seed. `d_n` binds every generation's root and step before it (A15).
> - **How it is taken back.** Core rebuilds the lineage from the steps alone, deriving each generation's state from the genesis, its generation and its step, and recomputing every root and digest; it takes the result only when the seal holds over it. Nothing in the checkpoint is read as a state, and a checkpoint is never a fact about the network or another reader's.
> - **Refused means verified again.** A checkpoint whose seal does not hold, whose steps were bent or cut short, or which names another reserve, is refused, and the reader re-establishes every generation from what it kept, or from storage. A checkpoint rolled back to an earlier generation is an earlier head this reader established; the reader establishes the generations after it again.
> - **What it lets go.** A load verifies only the releases after the checkpoint. The reader lets go of the releases the checkpoint covers, keeping its own, and a verifier asking for one is answered from its cell, the release final there checked against the step the sealed lineage holds.
>
> **Amendment A27 (owner, 2026-11-01) — a BLE link between contacts is an authenticated session, and the radio carries nothing in the clear.** From the security audit of 2026-10-15 (finding SA-35): the GATT identity characteristic gave any scanner a device's permanent identity, and bilateral frames crossed the radio in the clear, terms and salt included. Owner's words, 2026-11-01: the per-link session, "provided the session is properly authenticated, uses unique nonces, and handles reconnection safely", after checking that no existing channel could be reused (none could: the spool seal is one-way and authenticates no sender); "a passive BLE observer must not learn permanent identifiers, transfer amounts, salts, or other private transfer data." On the design: a device that connects without knowing which contact answered tries each contact; the handshake replaces the three-phase pairing, keeping its completion guarantees; Rust chooses the link.
>
> - **The handshake.** A post-quantum KK pattern over the ML-KEM-768 keys each contact pinned from the other's AK-signed directory entry (A3), so no signature crosses the link. The connecting side sends a Hello: a fresh ephemeral ML-KEM key, a ciphertext to the answering contact's pinned key, and its own device id, genesis and a fresh nonce, sealed under a key from that shared secret and a transcript naming the answering device. Only that device opens it, and it answers only a contact whose pinned genesis matches; to anything else it sends a Decline, and the connecting side tries its next contact. The Reply carries ciphertexts to the connecting side's pinned key and to its ephemeral key, and a fresh nonce sealed under the key all three shared secrets chain; the Confirm is an empty message sealed under the next key, whose transcript names that nonce. Each message is sealed under a key only the holder of the right pinned secret derives, so each side has proved itself when its message opens. The chain gives one key per direction and a session id; the ephemeral key gives forward secrecy.
> - **Records.** After the handshake every byte on the link is a record: a counter, then XChaCha20-Poly1305 over a plaintext padded to one fixed length, its nonce the direction, the counter and the session id. A record is taken only with a counter past the last one taken on that link, so none opens twice or out of order, and none opens on another link. Every record is the same length.
> - **Pairing.** The answering side completes pairing when the Confirm opens and answers with a sealed ready record; the connecting side completes it when it opens that record. Neither stores the contact's address before then, as neither did before the old protocol's third phase.
> - **Reconnection.** A session lives in memory for one link and ends with it. Every connection runs the handshake again; nothing a link sealed opens on the next. Frames owed to a contact are sealed again on the next link that pairs with it.
> - **What remains visible.** The DSM service and its advertisement, the radio's own address, and the timing and count of records: transport facts, carrying no identity, amount or salt.

> **Amendment A29 (owner, 2026-11-03) — a wallet signs what its holder read.** An application signing a person in, or recording a person's handoff or report, had no way to ask for a signature: a holdings proof stood in for sign-in, which showed the wrong words and bound the approval to nothing. The owner approved a Connect request that shows and signs words the application chooses. This extends A11.
>
> - **The request.** `sign` carries one statement of at most 512 bytes: one line, with no control character and nothing a screen would hide or reorder. A statement that breaks this is refused before it is signed for the relay and by the wallet reading it.
> - **Never in a grant.** No scope covers it. Every one waits on the device, whatever the grant says, and the wallet shows the statement whole before Approve or Decline.
> - **The signature.** Approved, the wallet answers with the statement in the body of its signed answer, so the answer's own signature covers the words, the session and the request. Domain separation is the answer's. Nothing new is signed, and nothing moves or is committed.
> - **The fact.** The application's account reports `CONNECT_FACT_SIGNED` only for a carried-out answer holding exactly the words asked, and gives the signature with the body so that anyone holding the wallet's key can check them again.
> - **What it proves.** That the wallet's key signed those words after approval on its device. It does not prove who pressed Approve, and it does not place the signature in any chain or on the storage nodes.

> **Amendment A30 (owner, 2026-11-04) — a payer's offline boundaries reach its contacts.** The owner's receive rule of 2026-10-22 takes an offline payment only from the offline account its receiver validated itself, and the same day the owner set how the receiver learns of it: "it automatically alerts their contacts and gives them a package to sync up with", "just part of the synchronization process". The record's only producer was the validation on a contact add, which Amendment A28 removed, so no first payment could be taken. Owner's words, 2026-11-04, asked whether to keep the rule and build the record at sync: "Yes, build it".
>
> - **The rule stands.** Sections 69 and 70 hold: the chip proves the enrolled device, and the counter is not the transaction authority. The chip signs the device roots its host gives it, and the proofs a release carries fold to those roots, so neither says the account was ever funded. The record is the one input at acceptance the payer does not author.
> - **The notice.** Each load and each unload is told to each of the payer's contacts, sealed to that contact on the relationship's route, naming the economic position it is admitted at. It is owed from the transaction that commits the boundary, delivered once the boundary is admitted, and delivered again at a later sync if that failed. A holder whose contacts could not all be told is told so.
> - **What a contact is told.** A contact told of some boundaries is told of every one since, in order, each continuing the account the one before it left. A contact told of none, a contact added after the boundary among them, is told of the latest alone at the payer's next sync.
> - **A notice is discovery, never authority.** It is unsigned and believed in nothing. A contact's sync validates the step it names, one hop, by the check that validates any other step at a cost that does not grow with the payer's history, and only that check records an account. A notice naming a step that is no boundary records nothing. A position not established is left and read again; one that verifies as wrong is refused.
> - **What this does not change.** A receiver that has not synced since the boundary has validated nothing of it and takes nothing from it (the owner's "you have to be at least that current"). Value received offline stays pending until the payer's return online exposes it. A receiver restored to a state older than a boundary it was told of refuses later boundaries of that account as not continuing it; recovery is out of this round's scope.

> **Amendment A32 (owner, 2026-11-04) — an anchor's install is never automatic, and it is tried first.** Owner direction: "It should always be a safety: before anything's installed on these things, there's a run-a-try", "as part of it, not just for testing", "a pre-installer, pre-firmware test", "Just go through with it, but have the permanent parts substituted." Connecting an anchor makes nothing permanent: reading its status binds nothing, and an anchor never installed is reported as such. An install happens only when its holder tells the wallet to, after the wallet has shown what the install makes permanent. Before anything permanent, the anchor goes through the install on its real chip and board: it derives the identity it would bind and writes its first record, makes a whole payment with both keys and the chip's counter, restores from that record as a boot does, then erases all of it and sets the counter back, and tries the slots its real record will use. Three things cannot be undone, and it checks instead that the chip would take them: the board's key written to its pairing slot, the factory slot invalidated, and the cage. The firmware goes through this again inside the provisioning itself and refuses, with nothing written, unless it passes. A trial image does the same on a new board before anything is burned: its secret is fresh each boot and held nowhere, its digest is measured at boot, it refuses a board whose OTP is sealed, and it cannot provision. Nothing a try-run signs leaves the anchor. The substitution is the try-run's alone, by the owner's words above, and the install itself substitutes nothing.

> **Amendment A33 (owner, 2026-11-10) — a relationship opens and ends on its own chain.** Owner direction: "They shouldn't be able to send to someone they haven't added", "they shouldn't be able to send to someone that hasn't added them either", "The first transaction should have to be established on both sides, the moneyless one", "there still should be a way to refuse it later on too, so you should be able to terminate a relationship as well", "implement the chain step", "Need to do it for both the initial and then the rejection as well." A relationship's leaf enters a device's tree at `h_0` when the device adds the contact (§26); nothing has happened on it yet, and nothing moves on it. Its first step is ESTABLISH, a step on the relationship's chain that moves no value: the device with the lower device id makes it when its person adds the contact, and the other device countersigns it when its person has added too, as any step is countersigned. The relationship is established on a device once that device holds the countersigned step; a transfer on a relationship that is not established is refused by Core at the advance, on the sender and on the receiver alike, and the sender's wallet refuses it before anything is built. Either device may end the relationship with TERMINATE, a step that moves no value, made from its current tip; nothing moves on the relationship on that device from the moment the step is made, and the other device countersigns the step when it reads it, which is its acknowledgement, not its consent. A termination is final: no step follows it, and a termination that reaches a relationship already ended is recorded and changes nothing. A device that has not added the other holds no contact, reads no spool and sees no step: declining is not adding. Both steps are operations on the chain (`CreateRelationship` with the marker `establish`, the operation recovery's re-establishment already makes; `RemoveRelationship` with the marker `terminate`), signed by their maker, countersigned by the other device, carried, applied and finalized as a transfer is, with nothing economic: no admission, no debit, no release. A receiver validates each from the step's own parent and reads nothing behind it (Amendment A14). The leaf's lifecycle is Core's: opened at `h_0`, established by the ESTABLISH step, ended by a TERMINATE; a device's own relationship is established from its creation and takes neither step. A Connect approval (Amendment A11) adds the contact on each side and goes through the same step; the application's first request waits behind it.

> **Amendment A34 (owner, 2026-11-10) — a relationship's inbox opens to the keys its recipient granted.** Owner direction, asked whether anything checks a write before it reaches the storage nodes: "There needs to be, so people can't spam other people's storage", "It has to be something built into the protocol so that it's not someone's discretion", "Think of it like a key and a lock", "It's embedded in the protocol", "Is it them checking, or is it just the protocol running? I don't think it's up to them", "I care about sovereignty and that there's no favoritism or blocking", "People just get it when they come online"; and, asked twice whether storage §8 changes so every node checks each write's key against the recipient's grant: "Yeah, I don't care", then "Yeah, that's perfect." Once a relationship is established (Amendment A33), each device has a write key toward the other, one per relationship instance and direction: a SPHINCS+ key generated from a keyed hash of the device's master seed, the instance and the two device ids, so nothing secret is stored, and never the device's AK. The instance is the relationship key and the tip its ESTABLISH step reached, so no two establishments share one. A device offers its key to the other: its AK binds the key to the instance and the two devices, and the key proves possession by signing the same body. The other device, holding the relationship established and the offer naming its own instance, grants the key its inbox: a write grant naming the instance, its own genesis and device, the sender, the key and the one scope (its inbox for that relationship, at every address that relationship's tips route to), identified by a hash of those fields and signed by the relationship's write lock (below). A grant authorizes no step, moves no value, names no other relationship, recipient or namespace, and delegates nothing; a grant for any other instance, recipient, sender or key verifies as nothing, and so does a key its holder signed for itself. The offers and grants ride with the messages establishment already sends: the maker's offer with its ESTABLISH, frozen in the same transaction; the other device's offer frozen with its apply of the step, and its grant made and delivered in the same sync; the maker's grant in the sync that reads that offer, once it has finalized on the countersignature. Nobody waits for anything establishment does not already wait for, and a device that comes online takes what is waiting for it. The write lock, owner direction of the same day: "If the public key doesn't match the private key, it doesn't work", "The key cannot be removed or moved", "Why isn't it done all in the same ... step then", "I think it's pretty good, so yeah, I'd say do it." An inbox's route is the hash of the recipient's genesis, device and current tip, as before. Then, owner direction of 2026-11-11, asked whether each inbox address should include a hash of the recipient's lock so nodes check writes against the lock the two wallets set up instead of the first write's key: "Yes", then "Yes, man, yes." The relationship's first inbox is the open address of its route; every later inbox is the route bound to the recipient's lock, so the lock is the address's own by derivation. Each relationship has one write lock, a key pair the recipient's wallet derives for that relationship from its master seed, never its AK; the recipient's AK binds the lock's public key to the relationship for the other wallet, so the wallets know whose lock it is and a node never sees an AK. The lock signs the grant, and one lock serves every address the relationship's tips route to. A write carries the lock's public key, the grant, and the sender's write-key signature over the protocol domain, the inbox address, the commitment of the bytes written and the write's message id; an exact copy of a write is the same write, and a reader takes it once. A write carries its route, and a node stores it at a later inbox only when the address is that route bound to the key the write carries, the grant verifies under the key, and the write signature verifies under the granted key: no arrival order enters it. At a relationship's first inbox, where no lock exists yet, the first write stored fixes the address's key, immutable: never replaced, moved or removed, and every later write there must carry it. Every node runs this one check, in the protocol's code, with no setting, no list and no judgment: a write that passes is stored and one that fails is not, the node sees public keys alone (never a genesis, device, tip or AK), and it never reads the sealed write, which the recipient's device alone validates, as before. The key is set by the same write that opens an inbox, so no inbox stands open: the maker's ESTABLISH write fixes the key of the relationship's first inbox (the maker's own lock, granting its own write key, since the other side holds no lock for the relationship yet), and the first write to each later address fixes the recipient's lock there. A later address hashes the sealed receipt of the step that reached it, so only the two wallets can compute it; the first inbox can be computed only from both contact codes, and getting there before the maker's own first write would take knowing that those two are about to connect, which nobody else does: there is no global network to watch (owner, the same day: "There's no global ... network"). This stops anyone writing into an inbox that is not theirs; storage a writer uses under keys of its own is storage it pays for, like any other (storage §17), and how it uses it is its own business. For a relationship's inbox this replaces "the node does not check who is writing" (Amendment A3; storage §8). A wallet writes to a counterparty's later addresses only once it holds the counterparty's grant, which reaches it with the counterparty's countersignature or certificate; until then it writes on the first inbox, under its own key there. A grant ends with its relationship: once the relationship has ended (Amendment A33) and nothing on it is awaited (no finalization owed to the recipient, no step of the recipient's own waiting on the other side), the recipient reads none of its inboxes, so whatever the grant's holder writes there from then on reaches no one; no node keeps any revocation state for it. The node's store keeps each inbox's key beside its spool, and a store made before the key existed is reprovisioned, not migrated. **Its first inbox is superseded by Amendment A37 (owner, 2026-11-15)**, below: the first inbox is bound to the writer's published first-inbox lock, and no node keeps a key per address.

> **Amendment A35 (owner, 2026-11-12) — an application's shared state and its members' commitments.** Owner direction: "Generally, the app-specific cell is for arbitrary successor states the app defines"; "the protocol must guarantee that every replica recognizes the same canonical occupant. First arrival at different replicas is not sufficient to establish a unique successor"; "Recognized but application-invalid occupant: The cell is occupied, but the base remains unchanged. Every replica records the occupant in the authenticated lineage and proceeds to the next cell"; on escrow, asked whether Amendment A12 is reversed: "No, do not reverse it", "Applications cannot unilaterally invent arbitrary settlement branches or payout recipients. The wallet constructs and validates the actual escrow terms", "A generic escrow primitive is appropriate, but unrestricted application-defined payouts are not", "Preserve the existing match template"; asked whether a hold on a member's own withdrawal is enforced by DSM or left to the application: "Game rule only"; on the three designs below: "Approved, build"; and on whom they are for: "These are generalized features for DSM", "These sound like building blocks people are going to want to build." Three facilities follow, and none of them knows what any application means by them. **An application cell** is a storage cell an application names: `K_app = H(DSM/app/cell/v1 ‖ application ‖ ω ‖ u32be(|name|) ‖ name)`, where `application` is 32 bytes naming the application (its account's genesis), `name` is 1 to 64 bytes the application chooses and DSM never reads, and `ω = H(DSM/app/writers/v1 ‖ u32be(|W|) ‖ ⨁ (u16be(alg) ‖ u32be(|key|) ‖ key))` commits the exact set of 1 to 64 keys that may write it, in canonical order. The cell's route is seeded by `H(DSM/app/cell-seed/v1 ‖ K_app)` over the network's pinned set. A write is the object `0x0077 AppCellWrite`: the application, the name, the writer set, which writer signed, a payload of 1 to 16,384 bytes and that writer's signature over `m(p) = H(DSM/app/write/v1 ‖ K_app ‖ u32be(|p|) ‖ p)`. It carries the set, so it proves its own authority for the cell from its own bytes: its application, set and name derive the cell, and its signature verifies under the writer it names. No reader's position and no application rule enters that, so every reader reaches the same answer about it. The canonical occupant is storage §9's and nothing new: the first recognized write in the leader's arrival log, final once its chain has three links. What arrived first at any other seat decides nothing, and a second write, even one validly signed by another writer of the set, never becomes the cell's value. DSM does not judge the payload: a recognized write holds the cell whether or not the application accepts what it says, and `step = H(DSM/app/step/v1 ‖ K_app ‖ occupant bytes)` commits the cell and the exact bytes holding it, so an application that names its next cell from the step advances past an occupant it accepts and one it passes over alike, and its lineage records both. An application advances only past a final occupant. A member keeps at an application cell only a route entry for that cell carrying a write that proves its own authority there, the same check a reader makes, whoever delivers it (Amendment A41; owner, 2026-11-20: "the fulfillment cell and application cells still need the same kind of write protection. Add that without breaking any legitimate multi-party protocol steps."); a reader still checks every value it counts, since a member may hold anything. **A contribution** is an escrow vault (SoFi Amendment S21) under one more template the wallet builds, beside the match template of Amendment A12 and inside the same boundary: two outcomes, `return`, decided by the application's key, and `withdraw`, decided by the vault's owner's key, and both pay the vault's owner. The application names what the amount is committed to (`X`, 1 to 256 bytes), the object and the amount, and nothing else; it names no branch, signer or recipient, and it is never the owner. It decides when the owner gets the amount back, never who gets it, and the owner can take it back at any time: DSM holds no one's amount for an application. A wallet treats a vault as a contribution of an application only when its terms are exactly the template for its owner; any other branch, signer or recipient is another agreement. The outcome table names the owner's key, so an owner's contributions to one commitment settle at that owner's own verdict cell, which anyone derives from the commitment, the owner's key and the application's key. The match template is unchanged. **Two grant scopes** carry these over DSM Connect (Amendment A11). Under a contribute scope, capped per object as a payment scope is, an application asks a wallet to commit an amount and to take contributions back; a take-back decides the wallet's own `withdraw` unless a verdict already holds the cell, and releases to the wallet. Under a state scope, which spends nothing and runs within the grant's count of requests that spend nothing, an application asks a wallet to write a payload at a cell: the request names the cell's name, its writers and the payload, and never the application, which the wallet takes from the session, so a grant writes no other application's cells; the wallet signs with its own key as one of the writers, puts the write at the cell's leader first, and does not read the payload. In both, the wallet's answer is a notification: the application's own account establishes a contribution from the vault it walks itself, and a write from the cell it derives and reads itself, where the wallet's write of exactly the asked payload is the final occupant. Recovery past an occupant an application passes over is proven for two writers racing at one cell on storage nodes; under a leader that withholds or a hostile seat it stays proposed until it is run adversarially.

> **Amendment A36 (owner, 2026-11-15) — a receiver keeps each payer's last proven state.** **Superseded for acceptance by Amendment A47 (owner, 2026-12-14)**, below: a payer's step is accepted only through its carry, held to the head the receiver kept, and nothing between is read. Four runs on real storage nodes, through the production routes, credited payments standing on a payer's old state, on the payer's own unseen step, on a state no registered step installed, and on a balance no step paid for. Asked twice whether a receiver may keep the last proven state of each payer it checks, the owner answered: "Think your statement here is accurate because it's not like they need it to go back. They're aware of the history and what things need to look like. They have their own copy, essentially." and "Yes, lift it". A receiver keeps, for each peer it checks (a payer, and a credit's source), the state it proved at each position: the root the peer's step installed and the claim accepted there. A check of a peer's step starts from the highest state kept below it, and validates every step after it up to the step asked about: each is read at the cell routed from the root the receiver proved before it, and validated from that root with the predicate any device runs (`advance_validated`, as Amendment A14 states the step). With nothing kept, the walk starts at the activation root. A credit's source is checked the same way, from the state kept of the source; a step that is, through its credits' sources, its own source is refused. When a contact is added the receiver walks it toward its head beside the add, which does not wait for it, so the contact's first payment reads only what is new; a walk that stops short keeps what it proved. This is "What Charlie holds" (§9) and the owner paper's Definition 57. It supersedes, for acceptance, A14's parent, discovery, credit-source, cost and boundary bullets and A28's "keeps no frontier"; A14's step bullet stands. The lock in specs/README.md states it.

> **Amendment A37 (owner, 2026-11-15) — a relationship's first inbox is bound to its writer's published key.** A run on five storage nodes, through the production routes, on 2026-11-15: a third party who knew only two devices' genesis and device ids wrote once at each one's first inbox for the other, under a key of its own; every member stored it and fixed that key there, and the two devices never became contacts, every member refusing their own writes. Asked whether to close it by publishing each sender's key in its directory entry or by letting a first inbox take many writers, the owner chose "Sender's key in directory". Each device's directory entry carries one more public key, its **first-inbox lock**: a SPHINCS+ key its wallet derives from its master seed (`keyed-BLAKE3(Smaster, "DSM/first-inbox-lock/v1" ‖ device id)`), never its AK, which the AK signs into the entry with everything else. A relationship's first inbox is its route bound to the writer's first-inbox lock, as every later inbox is bound to the recipient's write lock: the writer writes there under that key, lock and write key at once, granting itself, and the recipient derives the same address from the entry it added the writer from. A node stores a write there only when the address is the route bound to the key the write carries, the one derivation every inbox uses, so a third party who computes the address cannot write there, and nothing that arrives first fixes anything: no node keeps a key per address. What a node learns: a write at a first inbox carries the writer's first-inbox lock, which the public directory names, so a node can tell which device opened a relationship (before, it could tell only by trying pairs of devices). It supersedes A34's open first inbox and its first write's key; the rest of A34 stands.

> **Amendment A38 (owner, 2026-11-18) — a board pays or is paid offline only under the owner's stamp.** Under Amendment A24 a receiver pins any anchor whose bundle recomputes, so nothing told a board the owner set up from one built and keyed by anyone else; and runs on 2026-11-17, with a test harness standing in for a board that does not keep the one-release rule, had two receivers each accept a release from one origin. Owner's words, 2026-11-18: "So I'll just set them all up with my key before they get sent out, then.", "Anyways, we'll put my stamp on it then.", and, asked again, "I told you what I wanted." and "Yes, yes." Every board is set up by the owner before it ships: his boot key is burned and the board locked down, so it runs only firmware he signed. When the seal command is sent to its signed image (`OP_SEAL_SECRET`), and never because it started (owner, 2026-11-18: "fix the image so it doesn't auto-write"), the board draws its sealed secret from its own TRNG inside the Secure firmware, writing the page's lock row, which bars Non-secure and bootloader reads, before any row of the secret; no phone or computer draws or sees it, so the partition key derived from it, `pk_host`, exists only inside the board, and a try-run checks that the board would seal while writing nothing (A32). The owner then signs the board's public identity, `H("DSM/anchor/board-stamp/v1" ‖ anchor_id ‖ commit(pk_host) ‖ commit(pk_chip))`, with his **stamp key**, a BLAKE3-SPHINCS+ SPX128f key separate from his boot key, kept encrypted under his passphrase and never on a board. The signature is the board's **stamp**; the board keeps it in its chip's memory and reports it with its identity (`OP_BOARD_IDENTITY`), and the wallet and the board's firmware carry the stamp key's public half. A receiver admits a payer's board only when its stamp verifies under that key over the identity `B` binds, and checks it again on every payment; a payer admits a receiver's board on the same rule; a receiving board refuses a payment whose payer's stamp does not verify; and a holder's wallet refuses to install a board whose stamp does not verify. Each refusal says the board is unstamped, never that it changed. A pin is never replaced silently, Core's checks stay mandatory, and offline acceptance still cannot learn of a compromise found elsewhere (A24's second, third and fourth points); a pin kept from before this amendment stands, and every payment under it is checked for the stamp. Online steps are unchanged: a load or unload is checked as before. A trial install's keys change at every boot, so it is never stamped and never pays or is paid offline. The stamp proves that the owner set the board up and saw this identity on it, not that the board was never broken afterwards: a physical attack on a stamped board stays outside these claims, as it is outside the measurement boundary of the owner's paper. It supersedes A24's first and fifth points: a board is pinned on its stamp, not on first use alone, and the stamp attests `pk_chip`.
> **Amendment A39 (owner, 2026-11-19) — an offline step is final at its origin cell: a receiver settles without the payer, and every step of an offline account is its board's.** Owner's words: "It should be final offline, and it shouldn't depend on them coming back online." (2026-11-17); "Offline has to be done in a way where it doesn't depend on the other party. I've said that a bunch of times." (2026-11-19); shown this change, "Yes, wire it" (2026-11-19); on loads and unloads, "Option B. Security first. Don't allow any chance of robbing a receiver." (2026-11-19); and on what a cell shows, "Security comes first, privacy is secondary. If we can achieve both, then we do." and "Full cells" (2026-11-19). Every step an offline account's board signs starts from one account root `R`. The **origin cell** of that root, `K_off = H("DSM/offline-origin/v1" ‖ B ‖ R)`, routed by `H("DSM/offline-origin/seed/v1" ‖ K_off)`, holds the first recognized write of a step starting there, decided and made final by storage §9 as every cell is. A write proves its own authority from its own bytes: class `0x0078` carries a step between boundaries in its one encoding, class `0x0079` a load's or an unload's departure (the boundary with no steps carried), each with the owner's online key, device and the anchor material `B` recomputes from. It is recognized only when `B` recomputes, the step is the board's signed advance from the cell's root, and it folds there; every reader folds every write and passes over one that does not, so a step the account could not take never holds a cell. Anyone holding a step may write it: the authority is the board's signatures under `B`, and the writer only carries it.
>
> - **Every step is the board's.** A load, an unload and the unload of a payment received offline are each signed by the account's board at its next counter, as a payment and a receive are, so the account's counter and frontier advance with every step. The board's transition is built by one function the wallet and every verifier share: from the account's frontier and counter, to the device itself, under the action `ACTION_OFFLINE_LOAD`, `ACTION_OFFLINE_UNLOAD` or `ACTION_OFFLINE_SETTLE` (Core's constants; the board signs every action but a receive alike, so its measured image is unchanged), its payload the step's own name (a boundary's operation id, a settlement's id), under the challenge `H("DSM/offline-origin/boundary-challenge/v1" ‖ payload)`. A boundary's body (schema 5) and an unload's step carry the board's release, and every verifier checks it: the transition, the signatures under the keys `B` commits, and the device roots before and after committing the account at the counter's step and the advanced frontier. A board that signed a payment from a root has left it, so no load or unload from that root, and no unload of what it paid, is ever signed, whether or not the payment's receiver has published it.
> - **A receiver settles from the cells.** A receiver keeps, with each payment it takes offline, the payer's steps it was carried and the payment's own step, each as a write at the payer's origin cell. It settles by writing them and reading the payer's cells from the account the payer's boundary left, which it recorded before it took the payment, through the cell its payment starts from, each final, the last holding its payment to it. The settlement (schema 3) names that boundary's position and the root the payment starts from; anyone checking it validates that boundary and reads the same cells. The payer is never needed.
> - **A boundary holds its cells.** A load or an unload counts only when each board-signed step it carries, and its own departure, are final at their cells. A boundary from a root a payment holds is refused by every checker.
> - **A broken board.** A board that signs twice at one counter can make two steps from one root. Both are valid, and the cell holds whichever is final first: that is the account's one history, and a payment, a load or an unload off it never counts. Nothing is created and nothing is counted twice; the receiver whose payment is off it loses it, and §72 states what a broken board can still do.
>
> It supersedes A30's sentence "Value received offline stays pending until the payer's return online exposes it", and the owner's ruling of 2026-11-07 that a contact takes money received offline only once the payer's own online history shows the spend. Amendment A14, which defines how each step is validated, and Amendment A36, which keeps a payer's last proven state, stand unchanged. (Amendment A46, once in force, supersedes A36; it changes nothing of this amendment, whose checks a register step's proof then states.)

> **Amendment A40 (owner, 2026-11-19) — a wallet restored from its 24 words is the same wallet, back at its last online balance from the network.** Owner's words, 2026-11-19: "It needs to come back from the network then." and, asked again, "Yes, it recovers you to your last online balance. If your board is within that, then you're good. If it's outside of that, then it's not going to work, is it? When you restore, it needs to reestablish your counter position, I guess, and everything off the network." The restore is offered right under the creation of a wallet ("it should be right under where it initializes an option"). The words re-derive the wallet's genesis, device id and keys exactly as its creation derived them, as SoFi §19.7 has it (the same `(G, DevID)` and key); no other identity is ever made. Before anything is installed, the network's directory must hold the wallet's own entry, proving itself and naming exactly that genesis, device id and authentication key; words of no wallet on the network restore nothing. The wallet's register is then re-verified from its activation root to its head with the predicate any device runs for a peer (Amendment A14), and the leaves of every validated step are folded from its witness and must recompute every root the walk proved. At a SoFi position that realized, the register holds only the root the resolution selected, so the leaves it installed are derived again exactly as the wallet's device derived them when it admitted the position, from SoFi's public objects and the facts the resolution was reached on (owner, 2026-11-19: "Then why wouldn't you be able to have access to the SoFi? It's online too. There's no reason it shouldn't work."): the same verdict, balances, leaves and vault states, over the leaves the step before left, refused unless they recompute that root; the vault states are recorded as the device recorded them. The wallet's admitted position, its leaf cache and its balances are those, and its next step lands at the position after its head. A register that does not reach its head, or one holding a position nothing decides yet, holds the restore with its reason, and the identity is rolled back; once the position resolves, the restore tried again takes its result. **Contacts come back from the wallet's backup.** Owner's words, 2026-11-19: "It should be decrypted by the, well, by the 24-word phrase", "Make it simple", and on when: "It should happen automatically unless you're starting another transaction right away. If another transaction comes through, it should interrupt it and cancel it". What a phone needs to carry on with each contact (each relationship's chain tip and its key chain, its write grants and inbox routes, the contact's head as the wallet holds it, the steps in flight, the replay guards, and the device head they sit in) is kept on the storage nodes as a backup, taken in one read of the wallet once it has been still a while and cancelled by any step that comes while it is written. A device keeps one backup, written over each time, apart from the cells; the network's record of every payment stays the full history (owner, 2026-11-23: "There only should be one backup per phone, per device, basically, and of course, there's the full history for the mirroring", "It should replace it. It should be a separate thing, and yes, it needs the key to do such a thing", and "incomplete backups should still be written over"). Its keys come from the wallet seed alone: the seal key `H(DSM/wallet-backup/key/v1 ‖ seed)` and a secret route `l = H(DSM/wallet-backup/locator/v1 ‖ seed)`; the device's slot is `S = H(DSM/wallet-backup/slot/v1 ‖ l ‖ lock)`, bound to the device's cell lock (A41), which its master seed alone derives. A backup of generation `g` is split into parts that each fit one cell value, each sealed with XChaCha20-Poly1305 under the seal key, bound to `S` and naming `g`, its index and the count of parts. A write starts with a start the lock signs over `S`, `g` and the digest `H(DSM/wallet-backup/part/v1 ‖ part)` of every part (storage §6 rule 7); a member takes a start only so signed and of a generation higher than any it took, and a part only as the digest its start names, so no one but the device writes its slot and an older write replayed is refused. A member holds one whole backup per slot and at most one being written: a new start writes over the one being written, and the one being written replaces the whole one the moment the member holds its every part. A wallet takes each generation higher than the last it used, so an attempt its next step cut short is written over by the next; a backup is written once the set's quorum of members holds it whole. A restore reads the slot at every member and takes the highest generation whose every part a member serves as its digest and opens as that part; a slot the reads do not decide rolls the restore back. A backup whose head carries an admission in flight is never installed. **A board's account comes back from the network.** Once online and still, a wallet puts each of its own board-signed offline steps at its origin cell (A39), so the cells hold the account's whole history; a restored account is the backup's advanced through every step final at its cells after it, each checked under the board's signatures and folded, and it must reach exactly the root the last one installs. It is used only when its counter and frontier are exactly its board's, as every use requires; a board past what the cells hold leaves it frozen (owner, 2026-11-19: "If your board is within that, then you're good. If it's outside of that, then it's not going to work"). A relationship step taken after the last backup is not in it, and that contact refuses a step from the backup's older tip. It installs that backup only when it was taken at exactly the register position the restore re-verified and its head holds exactly the register's balances; an older one is never installed, so a node that withholds the latest can keep contacts from coming back but never roll them back. Time decides only when a phone writes a backup, never whether a restore takes one. Cells the reads do not decide yet roll the restore back, so contacts that are there are never given up. What the lost phone held only since its last backup, its Connect sessions and its local history do not come back. Nothing here changes how a receiver accepts a step: the restore runs a receiver's own check over the wallet's own register. **Superseded, for how the restore reaches the last online balance, by Amendment A49 (owner, 2026-12-21)**, below: the register's head is validated one hop, its carry verified and its published leaves taken only when they recompute its root; nothing before the head is re-verified or folded.

> **Amendment A41 (owner, 2026-11-19) — a cell a person pays for is theirs, and only their key writes it.** A run on five storage nodes, through the production routes, on 2026-11-19 (the core audit of that day): a third device that held none of a device's keys read the device's published recovery-authority anchor, changed its one unsigned field, and wrote the copy to the device's anchor cell; every member kept it beside the original, every reader then counted two anchors and found none, and the device's own publish was refused the same way, for good. A member kept any write at any cell but an inbox. Owner's words, 2026-11-19: "If they're renting it, no one else should be able to write to it.", then "Everything that they pay for should be that way. It's theirs. It's not someone else's. ... Of course, that should have been done. I shouldn't even have to ask." A cell one party owns is that party's, as an inbox already was (Amendments A34, A37). Each device has a **cell lock**: a SPHINCS+ key its wallet derives from its master seed (`keyed-BLAKE3(Smaster, "DSM/cell-lock/v1" ‖ device id)`), never its AK nor its first-inbox lock, so it comes back from the phrase with nothing stored; the AK signs it into the device's directory entry with everything else. A cell the device owns lives at its route bound to its cell lock, `H(DSM/owned-cell/v1 ‖ route ‖ lock)`, and a write there carries the route, the lock and the lock's signature over `H(DSM/owned-cell-write/v1 ‖ u16be(|namespace|) ‖ namespace ‖ address ‖ entry digest of the value)`. A device's own directory cell, where readers learn its lock, is bound to the device itself: its address is the directory key of the genesis and the device id, and a write carries the AK and AttA whose hash is that device id, signed by the AK over `H(DSM/directory-cell-write/v1 ‖ …)` of the same shape. A member keeps a write at an owned cell only when the address is the route bound to the key the write carries and that key signed this write; at a directory cell, only when the AK and AttA hash to the device id the address names and the AK signed it. Every member runs this one check, the protocol's code, with no setting, no list of owners and no state, and it never reads what the value means; a write that fails it is not kept, and a single put, which carries no proof, is refused at an owned cell. A reader names whose cell it reads and finds the owner's lock in the owner's self-proving directory entry, so nothing anyone else writes is ever read from it. Recovery's cells are owned by the device that writes each of them (its anchor, its PDSMT heads and leaves, its relationship segments, its establishment receipts and succession proofs, its tombstone notices and acknowledgements); a tombstone notice lives in the tombstoned device's own cell, written under same-identity restore by the restored device, and a contact reads its contacts' cells. The economic register `K_root(G, DevID, q)` is the trader's, and anyone delivers to it (owner, 2026-11-19: "only the owner authorizes the economic transition, but anyone may deliver its authenticated proof", "Trader authorizes the claim, anyone can relay it", and the register's address must stay "stable across directory updates, so lock rotation can't create more than one valid location"): its address is unchanged, with no lock in it and no directory read, and a member keeps a write there only when it is a route entry for that cell whose claim the trader's AK signed, the AK and AttA hashing to the DevID the claim names and the claim's coordinates deriving the key; a relayer holding none of the trader's keys delivers those bytes unchanged (SoFi S20, S25), and nothing in acceptance changes. An application cell `K_app` (Amendment A35) is its committed writer set's, and anyone delivers to it in the same way (owner, 2026-11-20: "the fulfillment cell and application cells still need the same kind of write protection. Add that without breaking any legitimate multi-party protocol steps." and "make sure the authorization proof matches the actual write authority"): its address is unchanged, a write carries no proof, and a member keeps it only when it is a route entry for that cell carrying a write whose application, writer set and name derive the cell and which a writer of that set signed, so every writer's write is kept and writers still race at the leader. A trader's fulfillment cell `K_ful(q)` is the trader's, and anyone delivers to it (SoFi S20: "Any caller MAY relay F"); since `F` carries no genesis, a write there carries the trader's 32-byte genesis as a public hint (owner, 2026-11-20: "The storage node should recompute the cell address from the provided genesis, device ID, and position, then verify the trader's signature and its binding. The genesis is a public hint, not a secret." and "the genesis hint must be available wherever storage-node admission is replayed or revalidated, including persisted write records"), and a member keeps it only when it is a route entry for that cell carrying an `F` whose key and AttA derive a device that, with the carried genesis and `F`'s position, derives the cell, and which verifies under its own key; `F`, its id, `C_q` and acceptance are unchanged, a wrong genesis derives another cell, and a writer records the genesis with the write so a continued write carries it. A member cannot tell a device's genesis from its id, so a trader's own `F` or claim delivered with another genesis is kept at the cell that genesis derives, which no reader of that trader reads. An offline account's origin cell `K_off = H(DSM/offline-origin/v1 ‖ B ‖ R)` (Amendment A39) is the account's, its authority the board's signatures under `B`, and anyone holding a step delivers it, the payer, its receiver or a later payee (owner, 2026-11-21, asked whether to protect origin cells as the other cells are: "sure protect them"; and, of what it touches: "That's only for settling. If you're off, the nodes aren't involved in the individual offline transactions."): a write carries no proof, and a member keeps it only when it is a route entry for that cell carrying a step the board signed starting from the cell's root, or the departure of a boundary leaving it, the check every reader makes; a broken board's two valid steps from one root are both kept and the leader's first still decides. Nothing of an offline step between boards, nor of the board, changes. A cell several parties write by protocol (a SoFi vault's attempt cells, the native reserve's successor cell, an escrow verdict, a computed match's cells) belongs to no one party and stays open, read under storage §9's first recognized value. For a cell one party owns, this replaces "the node does not check who is writing" (Amendment A3; storage §6 rule 3, §8); it changes no step's validation.

> **Amendment A42 (owner, 2026-12-04) — an application's page as an input device for the wallet's own escrow screen.** An index's page was to let a person make an escrow, and DSM Connect had no request that carries terms a person types: its only escrow requests were the match lock and collect of Amendment A12 and the contributions of Amendment A35, each built by the wallet from its own template. The owner rejected the match template for this, where the application's key referees; it is Wildstate's and stays as it is. Owner's words, 2026-12-04: "It's just a UI for your wallet that you connect through. That's what it's supposed to be." "The site should never have control." "It would just input it through your wallet. Just like an external controller... It's like having a fucking Bluetooth keyboard equivalent... it's always actually happening in your wallet." This extends A11.
>
> - **The request.** `escrow_terms` carries what the person typed into the application's page, in the shape of `escrow.lock`'s request: the agreed bytes `X` (1 to 256), the object, the amount exactly as entered, and 1 to 16 outcomes, each with its label (1 to 64 bytes), the 1 to 4 devices that decide it and the device it pays, by device id. It names no linked vault. Its shape is checked before the application's account signs it and again by the wallet reading it; whether the terms can be locked is decided only by `escrow.lock`, on the terms the person approves.
> - **Never in a grant.** No scope covers it: every one waits on the device, as a statement to sign does (A29), and nothing runs on it while the wallet is locked.
> - **The wallet's own escrow screen.** The waiting request opens the wallet's escrow screen filled in with the terms: the stake, the agreement, and each outcome with who decides it and who it pays, each party by its name and its device's fingerprint as the screen names any party, and a device that is neither this one nor a contact said to be so. The person sees and may change every term, signer and recipient, or decline. The application's text is shown without the characters a screen would hide or reorder.
> - **Only the person's approval locks anything, on the terms they approved.** The approval carries the terms exactly as the person approved them on that screen, changed or not, and those are what the wallet locks, through its own `escrow.lock`, exactly as the screen locks a stake by hand: the SDK names every party's genesis and signing key from what the wallet holds, puts the outcomes and each signer set in their canonical order, and creates the vault (SoFi Amendment S21). The application's terms are never locked in their place. An approval is never kept for later: terms that cannot be locked when approved leave the request waiting, and the person approves it again. Its operations are bound to the request as every Connect request's are, so it is never carried out twice.
> - **The answer.** The wallet answers with the vault and its verdict cell, the escrow's reference. It is a notification, never a fact: the terms are the person's, so the application's account has nothing to hold them to and establishes nothing from it. A reader finds the escrow from DSM itself, at the vault and the verdict cell.
> - **What stays.** The match template (A12) and the contribution template (A35) are unchanged, and so is every escrow vault's validation. The owner's words of 2026-11-12 under A35, "Applications cannot unilaterally invent arbitrary settlement branches or payout recipients. The wallet constructs and validates the actual escrow terms", still hold: here the person enters the terms and approves each of them in the wallet, which builds and checks the terms it locks; the application chooses nothing and controls nothing.

> **Amendment A43 (owner, 2026-12-04) — liquidity and escrow steps asked for on an application's page, each approved in the wallet.** The index's page was to let a person add and remove liquidity and decide and collect an escrow, as it lets them trade, and DSM Connect had no request for any of them. Owner's words, 2026-12-04: "Yeah, it's the same as fucking Wild State, man. You have to approve it in the wallet, so what? That's what I want." and "Just remember, the authority does not live in the UI. It's all wallet. That's why you're asking." This extends A42 to four more steps.
>
> - **The requests.** `vault_open` carries the two tokens, each reserve exactly as the person entered it (digits with at most one point, so what the wallet shows is what it parses) and a fee under 10,000 basis points; `vault_close`, `escrow_collect` name one vault; `escrow_decide` names one vault and an outcome's label, one line of words a screen shows whole. Each shape is checked before the application's account signs it and again by the wallet reading it.
> - **Never in a grant.** No scope covers any of them: every one waits on the device, shown whole in one line (the tokens by ticker and address, the amounts as entered, the fee; the vault by its address; the outcome in quotes), and nothing runs on it while the wallet is locked.
> - **Only the person's approval runs anything, through the wallet's own steps.** An approved `vault_open` runs `sofi.createVault`'s own steps, each reserve parsed against its token as the wallet holds it; `vault_close` runs `sofi.close`, which closes only a vault the wallet owns; `escrow_decide` runs `escrow.sign` and then `escrow.adjudicate`, which writes the verdict only once every signature of the outcome is in; `escrow_collect` runs `escrow.release`, which releases only on a final verdict whose branch pays the wallet. Declined, nothing moves. Its operations are bound to the request as every Connect request's are, so it is never carried out twice.
> - **The answer.** The wallet answers with the vault it opened, closed or collected, or what the verdict cell holds after it decided and why no verdict is written yet. It is a notification, never a fact: the application's account establishes nothing from it, and a reader finds each vault and verdict from DSM itself.
> - **What stays.** Every vault's and every escrow's validation, and every route the wallet's own screens use, are unchanged. The application holds no authority: it carries what a person typed, and the wallet decides.

> **Amendment A44 (owner, 2026-12-04) — a token added from an application's page, approved in the wallet.** The index's page shows tokens a wallet may not hold yet, and a wallet receives only a token it has added (a send to a wallet that never adopted the token fails). DSM Connect's only request that adds a token was `accept_issued` (A11), which a grant runs and which takes only the application's own object (SA-124), so the page could only show the token's address for the wallet's scanner. Owner's words, 2026-12-04, of one-tap adding with the items left open: "This all done, all in one PR too." This extends A43 to one more step.
>
> - **The request.** `token_add` names one token by its anchor, its policy commit. Its shape is checked before the application's account signs it and again by the wallet reading it.
> - **Never in a grant.** No scope covers it: which tokens a wallet holds is the person's choice, so every one waits on the device, shown in one line with the token's whole address, and nothing runs on it while the wallet is locked. `accept_issued` under a grant is unchanged and still takes only the application's own object.
> - **Only the person's approval adds anything, through the wallet's own step.** An approved `token_add` runs `tokens.addByAnchor`, which fetches the token's policy, checks that it hashes to the anchor and adopts it, whoever issued it. Declined, nothing is adopted. Its operations are bound to the request as every Connect request's are, so it is never carried out twice.
> - **The answer.** The wallet answers that it was carried out, with no result. It is a notification, never a fact: whether the wallet holds any of the token shows when it proves what it owns.
> - **What stays.** Every token's policy and its validation, and the wallet's own add-token screen, are unchanged.

> **Amendment A45 (owner, 2026-12-07) — a payment's debit commits only when its position is final.** A payment's economic admission races for the payer's next position, and the Send screen was answered once the debit was committed, with the admission running beside it (owner, 2026-11-21: "Admission after answering"). A payment whose position was then held by another claim left the payer debited and its admission held, and the payer's next payment to the same payee was refused. Owner's words, 2026-12-07, superseding the ruling of 2026-11-21 "wherever it permits a losing payment to debit the payer or leave their admission permanently held": "A definitively lost payment must leave the payer's balance unchanged.", "Neither party's committed hash chain may advance as a result of the losing payment.", "The failed admission must be released so subsequent payments can proceed.", "Pending and definitively lost payments must remain distinct. Missing evidence is not proof of loss.", "Do not introduce compensating transactions, hash chain rollbacks, additional network scans or fallbacks to correct an improperly ordered debit." and "If admission needs the successor's commitment, B should be able to construct and persist that candidate without advancing its canonical head or committing the debit. If admission succeeds, proceed normally. If it definitively loses, discard the candidate and release the admission." The protocol is unchanged: admission needs the successor's commitment (its chain-tip preimage and `C_dsm+`, which carry no balance), never a committed successor.
>
> - **Staged.** The payment's step is prepared once, and its signed successor (the candidate whose commitment the admission carries) and its admission are built from it. The payer's committed head carries the pending admission and moves no balance, chain tip or relationship chain. What is kept is the candidate, the balance deltas it moves and what its send needs. The relationship's send gate is armed at staging, from the routing tip and the target staging derives, under the payment's intent id (owner, 2026-12-07: "The send gate should use a deterministic payment intent ID rather than a receipt-derived message ID."): domain-separated BLAKE3 (`DSM/payment-intent-id/v1`) over the payer's device id, its next persisted payment sequence and the canonical operation digest, the same after a restart and on every retry; no receipt, envelope, proposal or outbox row exists yet. Everything that would refuse the send and does not depend on the head is checked at staging.
> - **Installed when final** (owner, 2026-12-07: "finalization installs an already authorized state transition; it does not execute the operation again."). In the admit transaction Core installs the kept candidate exactly once: only while the admission it carries is accepted, its registered claim and successor evidence are the admission's, the candidate is that successor and the relationship's tip is still its parent. The original signed successor commitment is unchanged; only the receipt, over the head as the candidate is installed on it, and its per-step EK signature are made then, and the proposal, outbox row, gate and sealed envelopes are written deliverable in the same transaction as the debit, which also binds the receipt's message id once to the intent the gate was armed under. A crash before that commit leaves everything staged; the resume installs it, and a second install is refused because the tip is no longer the parent. The Send screen is still answered before the admission finishes, with the balance as committed.
> - **Discarded when lost.** Only Core's final reading of the position for another claim discards the step: in one transaction its pending admission, its frozen root claim and its staged payment go, its send gate is released and the contact's own tip returns to the committed tip. Nothing was committed and no send exists, so nothing is undone. Missing or unanswered evidence leaves the payment pending and resumable.
> - **One relationship waits.** While a payment is staged its own relationship takes no other step, so its candidate's parent stays that relationship's tip; and a restore from backup is refused. Every other relationship and every other wallet operation proceeds wherever it did before.
> - **What stays.** Acceptance (A14), fork exclusion and conservation are unchanged. A burn is staged and installed as a payment is (owner, 2026-12-07: "The token burn code needs updating."): its debit commits only in the admit transaction, it sends nothing, and a lost position discards it. A faucet claim and a token's creation still commit their step with their pending admission.

> **Amendment A46 (owner, 2026-12-10) — an economic claim carries the proof of its history, and a receiver walks nothing. Adopted; it comes into force at the cutover its gates allow, and until then Amendment A36 is the acceptance rule.** A run on two phones on 2026-12-10, on a test build of branch `fix/wallet-reads-bytes-once` (9bf1a73a5): a wallet that added a payer whose register held 489 positions walked them for 24 minutes, grew past 1.3 GB, was killed once for low memory, and settled that payer's first payment 17 minutes after it was sent; the payer checked the receiver's four positions in 0.1 s. Owner's words, 2026-12-10, on the paper "DSM Proof-Carrying Economic State": "I want you to change it. No walks, man."; asked whether it supersedes Amendment A36 and the ruling of 2026-11-15, "I don't care if it supersedes it. That's the whole point."; and on its limits, "The objective is proof-carrying economic state, not a redesign of offline DSM. Preserve what is already correct and replace only the historical verification mechanism that requires replacement.", "Verification complexity must remain independent of historical transaction count.", "No historical traversal fallback is permitted in the new online acceptance path." and "Do not modify the ByteCommit format, introduce node signatures, add consensus mechanisms or introduce reconstruction fallbacks." What a receiver verifies is the proof of a step, not the steps the proof was made from.
>
> - **Scope: the economic register.** This amendment governs how a device's economic register `K_root(G, DevID, q)` is verified online and at a restore: the validity of a state, where a credit came from, that a step was realized, that a source is used once, conservation, the keys an acceptance is signed under, the native reserve's lineage, and SoFi's economic positions. It governs nothing else.
> - **Offline bilateral finality is unchanged** (owner, 2026-12-10: "The existing offline protocol is not being replaced."). The two signatures, the relationship identities, the authenticated bilateral steps, the consumption and monotonicity rules, Tripwire and fork exclusion, the replay and double-spend rules, and acceptance with no connection at all stand exactly as Amendments A24, A30, A33, A38 and A39 state them. No offline step proves or verifies a recursive proof, reads a mirror or a ByteCommit, needs a storage node, or waits on the register.
> - **The statement.** A claim at position `q > 0` carries a recursive proof `π_q` whose public statement is `z_q = (N, G, DevID, q, ρ_{q−1}, ρ_q, a_{q−1}, c_{q−1}, o_q, w_q, H(b_q), ν)`: the network and the pinned register set, the device, the position, the roots before and after, the reference of the claim accepted at `q − 1`, the commitment of that claim's proof, the operation digest, a commitment to the step's mutations and substrate facts, the digest of the anchor vector, and the program version. `c_q = C(π_q)` is the proof's public statement digest, computed as SoFi Amendment S39 computes a vault's. At activation there is no proof: `ρ_0` is the canonical empty root and `c_0 = H(DSM/economic-proof/activation/v1 ‖ N ‖ G ‖ DevID ‖ ρ_0)`; no value exists by assertion there.
> - **No commitment contains itself.** Each of these is computed only from those before it: the statement `z_q`, which holds nothing derived from `π_q`, from claim `q`'s bytes or from `c_q`; the proof `π_q` against it; `c_q` and the address of the proof's bytes; the claim's body, which names `c_q`, that address, `a_{q−1}` and `ν`; the claim's signature; the claim's reference `a_q`; the claim's finality at its cell; and the statement `z_{q+1}`, which names `a_q` and `c_q`. A claim whose named commitment is not the digest of the proof it carries, or that carries none, is unrecognized bytes: no proof is made for it afterwards.
> - **What the step program proves.** That the proof named at `q − 1` verifies for the same device, network and program, and that its statement gives `ρ_{q−1}`, `q − 1` and the parent's own parent; that the claim at `q − 1`, with exactly that commitment, was final at its canonical cell (storage §9); and that the step from `ρ_{q−1}` to `ρ_q` satisfies the predicate any device runs, `advance_validated`, as Amendment A14 states the step: the authority, the operation and manifest bindings, the closed write set, the openings and the recomputed root, the policy, and the provenance of every credit. It takes no verdict on anyone's word: whatever a resolver supplied natively is a witness the program checks.
> - **A credit.** For a credit funded by a peer's debit, the program verifies the source device's proof and that the source's claim was final, derives the source identifier `H_peer-debit(G_A ‖ DevID_A ‖ u64be(q_A) ‖ u32be(j))` from the verified statement (never from a caller), checks that the debit is the online transfer's own, to this device, of exactly this asset and amount, checks the acceptance the recipient signed over its exact parent and successor, and writes the consumed-source leaf from zero. The keys an acceptance is signed under are proven to chain to each side's authentication key; that chain is not walked. A realized SoFi position is proven with its vault proof as it stands (SoFi Amendment S46); an unresolved one proves nothing and funds nothing. A native reserve release is proven from the reserve's own chain.
> - **Realization, without a new storage rule.** That a claim was final is a fact about bytes the members hold, and the proof that states it for a past claim opens the same evidence Core reads for a live one: the leader's first recognized entry, the copies at two later seats each carrying the leader's link, each seat's ByteCommit, and each later seat's own mirror of the leader. Every ByteCommit it opens is tied by its parent digests, cycle by cycle, to one of at most twenty mirror commitments, one for each ordered pair of members: the anchor vector `b_q`. A verifier reads those twenty records itself, from the members that keep them; bytes a payer or a prover supplies are never that reading. A ByteCommit is unchanged, no member signs anything, and no member judges a step. Only positive facts are carried this way; that nothing newer exists is still decided at the cell.
> - **Signatures.** A signature a step relies on is verified inside a proof, or it is published in the step's own statement as owed, under `c_q`, so that it cannot be dropped or exchanged. Owed signatures are the step's own and no one else's, at most a constant fixed in the program, and a proof that owes any is never taken as a parent or a source. Whoever accepts a head verifies every signature it owes before accepting anything. The proof that discharges them verifies the original proof, proves exactly the owed set, keeps the step's statement as it was, and still names `c_q`, the commitment the claim named.
> - **What a receiver checks.** The claim, and that its statement is the claim's; every signature the head owes; the one proof, and that its digest is the commitment the claim names; the anchor records; and that the claim is final now, at the cell routed from the root before it, by storage §9 as before. For a payment it opens the debit from `w_q`. It reads no earlier position of the payer or of any source. Adding a contact walks nothing. A receiver may keep what it has verified to refuse a conflict or to skip work it has done; it keeps no state per past position, and nothing it lacks is rebuilt by reading history. Evidence that is missing leaves the step incomplete, never accepted, and the classes incomplete, invalid, unresolved and quarantined stay distinct.
> - **Offline value entering the register** (owner, 2026-12-10: "Recursive proofs must attest to the existing offline mechanism, not redefine it." and "Online incorporation must not retroactively determine whether an already finalized offline bilateral transaction was final."). A load, an unload and a settlement are register steps, and their proofs state the checks Amendment A39 already makes, unchanged: the board's release, the account a boundary continues, the cells a boundary holds, and a settlement's path through the payer's origin cells, each final. A settlement is entered once, by the leaf its own name writes from zero, and what an account holds offline is not spendable online while it is there. The account a receiver records before it takes a payment offline is still recorded, from a boundary claim accepted by its proof.
> - **A restore.** A wallet restored from its words (Amendment A40) takes its head's proof and the leaves its backup holds, which must recompute the proven root; its register is not re-verified position by position.
> - **Gates.** This amendment is in force only when all of these hold, and the owner then says so. Machine-checked: offline acceptance is unchanged; entering offline value preserves the economic predicate; nothing held offline is spendable online at once; no offline payment enters twice; provenance across relationships is sound; proof composition preserves Tripwire, conservation and realization; no commitment is circular, and owed signatures are bound, bounded and never inherited; the ancestry, coverage and finality equivalence the anchors rest on, against storage §3, §9 and §14 as pinned; and that discharging owed signatures changes neither the claim a proof is bound to nor what was signed. Shown by test: each proof program accepts exactly what its native predicate accepts, on every operation; each forgery this replaces a walk against is refused, and each such test fails when its check is removed; offline payments on real devices are no slower and no larger than before; and on a Galaxy A16 no proof passes 1 GB, a payment's own proof takes at most 4 s, and verifying a head costs the same for a payer of two positions and one of 489.
> - **What it supersedes when in force.** Amendment A36 whole: the state kept per position, the walk from it, the walk of a credit's source, and the walk beside a contact's add. Amendment A40's re-verification of the wallet's register from its activation root. The walk of the native reserve's lineage and of an acceptance's key chain, wherever they establish validity. Amendment A14's step bullet stands, as the relation the program proves; so do its finality and fork bullets, for the claim at the head. The lock in specs/README.md is restated with the cutover and not before.
> - **Not claimed.** No size or time is claimed beyond the gates. The anchor bound is for the pinned five-member set with nothing pruned; a change of set or of a member's incarnation needs its own construction before this is in force across it. Registers written before the cutover carry no proofs: whether they are proven once or beta is reset is the owner's to say at the cutover. No code and no acceptance rule is changed by this text.

> **Amendment A47 (owner, 2026-12-14) — a payer's step is accepted only through its carry.** Owner's words, 2026-12-14, the second authorization: "Yes, that's the second authorization. Make proof-carrying acceptance mandatory once all remaining Core-supported economic operations can be proven, including non-ERA tokens, token creation, SoFi conditional positions and vault creation. Remove the old history-walk rule entirely. No fallbacks, no weakened verification"; on the verifier living inside Core: "Get it the fuck out of there. Yes, yes."; and "Missing or invalid proofs must result in rejection. No fallback acceptance path." and "The existing architecture stays intact." **Supersedes Amendment A36 for acceptance**: a receiver no longer validates every step of a payer since the state it kept. A14's step stands: each step is validated from its own parent with the predicate any device runs.
>
> - **The carry.** A payer proves, with the economic engine (`leanvm-e1`, pinned apart from the vault engine `leanvm-b3`), a carry of its debit: a recursive proof whose statement names the register set, the payer's genesis and device, the position, the root before and after the step, the claim it registered (by `storage_cell::entry_digest`), the step's terms, and what it still owes, which must be nothing. It publishes the carry record under the locator `H("DSM/economic-proof/carry-locator/v2" ‖ G ‖ DevID ‖ u64be(n))`. Anyone may append there, so a receiver reads at most eight candidates.
> - **Acceptance.** A receiver accepts the payer's step at `n` only when one candidate (1) is a carry record of the pinned economic engine, a carry owing nothing, naming the payer's genesis, device and `n`, and verifying; (2) is held to the head the receiver kept of the payer: at the kept position, the kept root; one position on, the kept root as its root before; further on, the carry's recursion stands for the steps between, and no record of earlier positions is carried or asked for; (3) binds the debit being accepted: the claim final at the cell routed from the carry's root before is the one the carry names, the register set is the one the claim names, the witness's roots are the carry's, and the source fact recomputed from the debit's own terms is the one the carry proves; and (4) the step itself validates from that root before, as Amendment A14 states, its root being the carry's root after. The receiver then keeps the payer's head at `n` from that carry. Nothing of the payer between its kept head and `n` is read.
> - **Refusal.** No carry, or no candidate that binds, is a typed refusal (`CarryRefused`): the step is not accepted. It is not terminal, since a carry is published once proven and anyone can append junk under a locator; it is never acceptance. There is no flag, mode or path that accepts a step without its carry.
> - **Credit sources** are accepted the same way, through the source payer's carry.
> - **Coverage.** A step the carry does not cover is refused for want of one: today a transfer of ERA. Non-ERA tokens, token creation, SoFi conditional positions and vault or escrow creation are refused until the economic engine proves them.
> - **What stays.** Bilateral authentication, finality, fork exclusion and the native per-step check are unchanged. Core links the economic engine's verifier only; the prover is the wallet's. A wallet's restore reads only its own register's head, validated one hop, through its own carry (Amendment A49, superseding A40's replay), never a payer's.

> **Amendment A48 (owner, 2026-12-20) — a claim names its parent claim, and a receiver keeps nothing of a payer.** Owner's words, 2026-12-20: "They don't need to see the previous state, you idiot. Not anymore."; on the project instructions that name the change ("Introduce the minimal approved Core amendment: `parent_claim_ref: [u8; 32]`"), "I approve and demand you make the changes."; and, asked whether to start the claim-format change, "Yes, start it". **Supersedes Amendment A47's holding of a carry to a kept head** and A36's kept state: a receiver keeps no state of any payer.
>
> - **The field.** The economic root claim body (`0x001B`) is schema 3. Field 10, `parent_claim_ref`, 32 bytes, signed with the rest of the body, is `storage_cell::entry_digest` of the exact bytes the register holds at the claimant's root cell one position back: the previous signed claim envelope, or, after a resolved SoFi position, the exact `K_root(q)` value, `F` under its one signature and `P` (SoFi Amendment S40). A `P` on a conditional parent names that same exact value (SoFi Amendment S47). A fulfillment body's id is not enough: the exact signed bytes are in the digest. At position 1 it is the activation parent, `entry_digest` of the canonical empty economic root, which every verifier computes. Schema 2 is burned; no decoder reads it.
> - **The rolling commitment.** The envelope digest covers the body and its signature, and the body signs the position, the root after and the manifest. The claim at `q` therefore binds the exact authenticated predecessor, and through it every earlier signed claim of its register, with no accumulator and no new object. Each validated position carries the entry of the claim that installed it, and the wallet keeps it with each admitted position.
> - **What it is, and what it is not.** `parent_claim_ref` is a continuity binding: it preserves continuity and the inheritance of validity Core already establishes for each position. It does not by itself establish economic validity, and is not meant to; that stays with Core's acceptance predicates (activation, authority, exact effect, sourced credits, finality) and the carry. Nor is this distinction a reason for any additional proof operation: any such necessity is shown mathematically against the complete Core invariants, or it is not claimed.
> - **Core's check.** `advance_validated` refuses a claim whose `parent_claim_ref` is not the entry of the predecessor's claim (`ParentClaimIsNotThePredecessors`), beside the existing check that the claim's root before is the predecessor's. A stale, arbitrary or another register's parent is refused. The peer verifier classifies the refusal as invalid.
> - **Acceptance.** A receiver validates a payer's current position from its newest signed claim and one carry: the carry verifies under the pinned economic engine, owes nothing, and its parent claim is the one the newest claim names; the step validates from the carry's root before as Amendment A14 states. Nothing of the payer is kept, read back or walked, and no earlier proof is fetched.
> - **What does not change.** The root-cell key and route, the witness, successor evidence, authority evidence, the history leaf and the register's identification of a conditional occupant.

> **Amendment A49 (owner, 2026-12-21) — a wallet's head leaves are published beside its carry, and a restore reads only its head.** Owner's words, 2026-12-21, asked whether a device should publish the leaves at its head, encrypted, beside each carry, so that a restore needs no walk: "Yes, publish them"; and "Remove the fallbacks, all of them." It supersedes, for how a restored wallet reaches its last online balance, Amendment A40's re-verification of the register from its activation root and its fold of every step's leaves. Everything else in A40 stands: the identity re-derived from the 24 words, the directory entry, the backup and its contacts, the board's account.
>
> - **What is published.** Once a position the device admitted has its carry and history witness published (Amendment A47), the device publishes every leaf of the economic root at that position, `(leaf key, leaf value, state bytes)`, as one immutable object under the locator `H(DSM/economic/head-rows-locator/v1 ‖ G ‖ DevID ‖ u64be(q))`. The rows are sealed with the wallet backup's seal key (A40: XChaCha20-Poly1305 under `H(DSM/wallet-backup/key/v1 ‖ seed)`), in parts each bound to the locator and naming `q`, its index and the count of parts; no other device reads them. Only the newest position's are needed: a witness of a position that is no longer the head publishes none, and the rows are published only when they recompute the head's root. An object over the immutable object limit is not published.
> - **The restore.** The head is the last position Core accepts with its finality, each position checked one hop from its own parent (Amendment A14). The highest position holding a claim the device signed, found by register key, doubling then halving, bounds it from above (a member cannot place one, since a claim is taken only under the key that derives the device), and final positions are a prefix of the register, so the head is found by halving below that bound; a held claim Core finds not final is past the head, which is what the head is, not a step back. The head's carry, verified under the pinned economic engine, owes nothing and states the device, the register set, the head's root and the claim accepted there (A47); it stands for every step before the head. The rows are taken only when they recompute the root Core accepted at the head: the root commits every leaf's key and value, so they are the head's whole state. The wallet's admitted position is the head, its leaf cache those rows and its balances what they hold; the head's carry and the history witness for the next position become the parent its next carry is proven from.
> - **No walk, no fallback.** Nothing before the head is read, folded or replayed at restore. A head not decided yet, a head no verified carry proves (since Amendment A50, every kind of position is proven), and a head whose rows are missing or do not recompute its root each refuse the restore with its reason, and the identity is rolled back. There is no other path to a restored balance.
> - **Positions before the head.** A restored wallet's admitted record starts at its head. A position of the wallet's own before its head that a later step needs (the root a SoFi setup or closure was built on, the claim a setup names) is always read when it is asked for, validated one hop by Core from its own parent, as any trader's position is; it is never read from a kept history. The head itself is read as the wallet admitted it.
> - **Vaults.** A vault's head comes from the vault's own proof (SoFi Amendment S36), never from the wallet's history.
> - **What does not change.** Acceptance (A47, A48), the carry, the history witness, the claim, the register and the backup.
>
> **Amendment A50 (owner, 2026-12-21) — every transition Core accepts is one proof, its recovery data is published before the next claim, and a restore refuses what its reads do not decide.** Owner's words, 2026-12-21: "fix restore fail-closed. Don't treat a generic incomplete result as non-final and step back."; "Yes, authorize the narrow Core change that distinguishes positively established non-finality from incomplete evidence. Never install a stale head because verification is incomplete. Do not change the finality rules themselves."; "Resolved SoFi: Complete the single canonical history proof. Do not duplicate economic validation already performed by Core unless mathematically necessary."; "Remove the unnecessary evidence processing from the proof. Every Core-valid transition must be provable without fallbacks."; "Use authenticated multipart storage rather than imposing a single-object limit on the wallet's recoverable state."; "Resolve the publication durability problem without changing Core finality or introducing historical replay. If the necessary data is unavailable, restoration must explicitly refuse." It supersedes, in A49, the rows as one immutable object, the limit on their size and the refusal of a head at a resolved SoFi position. Everything else in A49 stands.
>
> - **Not final, or not decided.** Core reads a position's root cell as before and decides finality as before. When it finds no claim final there, it says which: *not final* when the reads establish that none is (the leader holds no claim, or holds one short of final that the seats not read could not complete), *incomplete* when they do not decide it. Everywhere but a restore the two are one refusal. A restore takes a position as past its head only when it is not final, and reads the position past the highest one its members answered for at that position's cell, routed from the head's own root; a key no member reported holding decides nothing. Any read that does not decide refuses the restore. A head below one the restore could not rule out is never installed.
> - **A resolved SoFi position is one proof.** Its proof is over its parent's carry: `C_q`, the exact `K_root(q)` value, hashed to the claim entry the position accepted; `F` naming `P` at `q`; `P` naming the parent's register, position, root and claim (a single-root parent by its envelope digest, a conditional one by its entry); and the root installed, `P`'s realize root when Realized, the parent's root when Void. It holds for a swap over any number of vaults, a close and a release. Which outcome Core derived, the vault side, the verdicts, `F`'s signature and finality are Core's checks of the position when it is current, and the proof repeats none of them. The next claim names `C_q`'s entry as its parent (A48).
> - **The proof reads only what a step reads.** Of the successor evidence and the claim, the proof compresses only the chunks holding bytes a step reads; every run between enters as the chaining values of its aligned BLAKE3 subtrees at their chunk counters, giving exactly the digest Core computes. Evidence up to the store's object cap proves in one proof, and no transition Core accepts is refused for its length. The encodings of texts no step reads (a burn's message, a creation's name, symbol and metadata) are Core's check of the current operation.
> - **Rows in parts.** The head's rows are sealed under the wallet backup's seal key in parts, each no larger than the immutable object limit and each its own immutable object, and a manifest naming the count of parts, each part's address and length and the total length, sealed with the locator and `q` bound in, is published under `H(DSM/economic/head-rows-locator/v2 ‖ G ‖ DevID ‖ u64be(q))`. A restore checks every part's address and length, the count and the total, and takes the rows only when they recompute the head's proven root. There is no limit on the rows but the manifest's.
> - **Published before the next claim.** A device submits a claim at `q + 1`, or installs a resolved pair there, only once the carry, the history witness and the rows of `q` are published and read back from its register set under the carry store's own rule; a record not read back is published once more and read again, and otherwise the claim is held with its reason. On starting, a device whose admitted head has no carry runs that one step's proof from what it stored when it admitted the head. A position before an offline boundary, which makes no carry, is not gated.
> - **A head missing its records.** Because of that gate, when a final head `h` has no published carry or rows, `h − 1` has both. A restore then proves `h`'s carry once from `h − 1`'s carry and `h`'s own stored objects (a credit's source by its payer's published carry, a resolved position's parent claim from `h − 1`'s cell), and takes `h`'s rows as `h − 1`'s with `h`'s own mutations applied, only when they recompute the proven root; then it publishes both. When `h − 1`'s records are missing too, or any input is unavailable, the restore refuses with its reason. Nothing further back is read.
> - **What does not change.** Finality, acceptance (A47, A48), the claim, the register, the backup and the restore's one hop.

> **Amendment A51 (owner, 2026-12-21) — an online payment is final at its sender once it is delivered, and the storage nodes hold the order of a relationship's steps.** Owner's words, 2026-12-21: "the payment's final the minute it's received by the receiver, not after it is done checking stuff."; "Finality happens on the sender side."; "It needs to confirm that it hit the receiver's inbox, though. No counter-signature or anything."; on evidence a receiver lacks, "Attach by reference. Do not raise the node limit.", "Missing evidence means pending, not invalid." and "Cryptographically invalid evidence means terminal rejection."; on two devices sending at once, "Is there not a way that you could use the STORAGE nodes as the order", "I meant for the order, not as the authoritator, but just as a reference on the order." and "If one's committed first, then it's obvious who's committed first."; and, on building it, "go ahead and fix it, please."
>
> - **Final on delivery.** A payment whose economic position is final (A45) is final at its sender when a quorum of the storage nodes holds its transfer and its receipt in the recipient's inbox. In one transaction the relationship's tip moves to the step's, the step's key becomes the sender's head and the send gate is released. The recipient need not be online, countersigns nothing the sender waits for, and gives no certificate. Whether it credits the payment is its own check, as before.
> - **The acceptance travels with the next transfer.** The recipient's signed acceptance of a step is published by the recipient. When it next sends on the relationship, its evidence names, by content address, the acceptances the other side needs to follow its keys. A receiver fetches them first. One it cannot read leaves the transfer pending; one that does not verify refuses it for good. A termination names them as a transfer does, and a reply to a termination goes out after the acceptances still owed, since no transfer follows an ending. A sender does not wait, so its next steps can be read before the one they follow is taken in: a step or an acceptance made from a head the receiver does not hold yet is pending, never refused, and one made from the head it holds is judged.
> - **A key restart takes in what had not arrived.** Because an acceptance waits for the next transfer, a device that lost its keys (A20) may never have received the other side's newest steps, or may not have sent its own newest acceptances. It sends the acceptances it owes before it asks for the restart. The other side's latest step it is offered must continue the latest it holds, and it records every step between them once Core's check of the chain passes. An acceptance that arrives for a step already recorded is checked against the key of the step before it in the chain. Nothing is refused for good against keys a device has lost and is restarting.
> - **One slot for each step.** Every tip of a relationship names one slot: the application cell (A35) of the application `H(DSM/relationship-slot/v1)`, the writer set of the relationship's two devices, and the tip as its name. A payment or a termination takes the slot of the tip it steps from, and the slot carries the tip the step reaches. The first write recognized at the cell's leader holds the slot. An establishment has one maker and takes none.
> - **The second takes the next.** A device that finds the other's step in the slot moves its tip to the one that slot carries, keeps the passed step as one still to be read, on the inbox route of the tip it was made from, and takes the slot there. A payment takes its slot after its position is final and before its receipt and route are built, so its signed operation, its debit and its position do not change. Nobody waits for the other to be online, and both devices hold the steps in one order. A slot whose step never comes holds up no payment. A device does not end a relationship while a step of the other side's that came first is still to be read, since a relationship takes nothing once it is ending.
> - **Order, never validity.** A slot decides which step comes first and nothing else. A step is valid by its signatures, by its sender's own parent and by Core's acceptance, whatever its slot holds.
> - **A device that could not catch up sends nothing.** When the sync before a payment could not read its inboxes from enough members, the payment is refused with the reason and nothing is debited or staged.
> - **What does not change.** Acceptance (A47, A48, A50), the economic register, the staged debit (A45) and inbox addressing (A34, A37). The ruling of 2026-10-29 that two sends that cross both settle, each keeping the parent it was signed against, stands, and it holds by this order: the joined tip computed from two crossing steps is retired.

> **Amendment A52 (owner, 2026-12-22) — a payer that stands on a trade includes the trade's finalization.** Owner's words, 2026-12-22: "they have to have the finalization of it. They have to have whatever proof that they get or receipt from the vault. And only one person gets that."; "That's the thing we have to fix. That's it. One small little thing. Ask for it, and we're done. It doesn't do it in the zero knowledge proof."; "You just add it to the core."; and "you don't need to read one position back [...] You're just asking that the proof will be included, and by default, that's it." A trade's proof states what the trade pays (SoFi Amendment S48) and not that the vault's key took it, so a trader whose trade lost the key could state it Realized and pay from it.
>
> - **What is included.** A carry past a register's first position is published with the claim its step stands on, the exact bytes the carry names one position before. Where that claim is a SoFi trade and the step stands on the root the trade realizes, it is published also with the completion proof made for that trade at each vault's key (storage spec §9), in `P`'s leg order. The payer kept each of them when its trade settled.
> - **What Core checks.** The claim is the one the carry names. For each leg, the completion proof is checked against the reads of that vault's key as any completion proof is, and the exercise it proves final there is this trade's, by its `E`. A step without the claim, or without the finalization of its trade, or with another trade's, is refused (`CarryRefused`) and never accepted. A step that stands on a trade's void root, or on no trade, includes no finalization.
> - **No position is read back.** The receiver reads the vault's key the trade names and nothing of the payer's earlier positions. Nothing is added to a proof, no member judges anything, and a member keeps no new record.
> - **What does not change.** The carry, the claim, the finality rules, and acceptance as Amendments A14, A47, A48 and A50 state it.

> **Amendment A53 (owner, 2026-12-23) — a payer that stands on a trade includes its vaults' creations.** Owner's words, 2026-12-23: "If everything's secure on the initial, it just needs to be able to be that it can't be faked. It doesn't mean they need to check it. There are other ways of doing that."; and, asked whether to build it (the vault's first trade takes in the proof of the vault's creation, later trades inherit it, and the payer includes the creation's finalization, which Core requires), "Yes, build it". Amendment A52 shows that a trade took its vault's key. It does not show that the vault was ever made: a proof can state a vault its owner never funded, or one whose creation another claim displaced.
>
> - **What the proof states.** A trade's proof names the creation of each of its vaults: the owner's register, the position, the claim and the root before it (SoFi Amendment S49). It cannot state that the claim is final. That is read from the register.
> - **What is included (amends Amendment A52).** Beside the trade's finalization the payer includes, for each vault in the trade's order, the creation as the trade's proof names it and the completion proof (storage spec §9) of the owner's claim at its root cell. The payer kept both when it accepted the vault to trade with it.
> - **What Core checks.** The creations included are the ones the trade's proof states, one for each vault of the trade and no other, on the receiver's network. Each creation's claim is final at its root cell, its completion proof checked against the reads of that cell as any completion proof is. A step without them, or with another creation, or one whose cell another claim holds, is refused (`CarryRefused`) and never accepted. A cell whose reads do not decide it is read again later.
> - **What a receiver reads.** For each vault of the trade the payer stands on, one public cell more than Amendment A52 reads. It reads nothing else of the vault's owner, no history of the vault and no earlier position of the payer's. A step that stands on no trade includes and reads none of this.
> - **What does not change.** The finality rules, and acceptance as Amendments A14, A47, A48, A50 and A52 state it.

<!-- spec-section: DSM-HL-073 -->
### 73 Conflict-Local Finality as a State Property
DSM uses finality in a specific sense.
It does not mean:

Every machine in the world has observed the transition.

It means:

The consumed committed resource cannot produce another conflicting realized successor inside
the same valid state lineage.

Suppose:

K = κres (s, x).
After realization:

K ∈ Σs′ .
A second consumption requires:


<!-- Source PDF page 74 -->

K ∉ Σs′ .
That fails.
Therefore the exclusion follows from the state itself.


<!-- spec-section: DSM-HL-074 -->
### 74 Bitcoin Confirmation Versus DSM Finality
#### Bitcoin Comparison

Bitcoin confirmation confidence increases as additional proof-of-work blocks extend the chain
containing a transaction.
DSM does not use confirmation depth as the core validity mechanism.
Its question is:

Accept(s, s′ , w) = True?
and:

K ∉ Σs ?
#### Architectural consequence
A resource’s single-consumption property does not become mathematically stronger merely because
unrelated future blocks are produced.
Once the canonical DSM successor consumes the resource, a conflicting second consumption is
non-derivable under the same realized lineage.


<!-- spec-section: DSM-HL-075 -->
### 75 End-to-End Worked Example
Suppose Alice’s device A has a bilateral relationship with Bob’s device B.
Current relationship head:

hAB,n .
Relationship key:

kAB .
Current relationship mapping:

Rn (kAB ) = hAB,n .
Current consumed set:

Σn .
Current core root:

ρcore,n = SMT(Rn , un , Σn , Πn , Ωn ).
Current future candidates:

Pn .


<!-- Source PDF page 75 -->

Suppose candidate:

cB = (sn+1 , bB , gB , KB , dB ).
The candidate digest is:

dB = H(enc(sn+1 )).
The relationship-parent descriptor is:

xAB,n = (relationship, kAB , hAB,n ).
The resource-consumption key is:

KAB,n = H(DSM/consume resource/v1 ∥ ρcore,n ∥ xAB,n ).
The current state must prove:

KAB,n ∉ Σn .
The guard must verify:

gB (sn , w) = True.
The relationship advances:

hAB,n → hAB,n+1 .
Thus:

Rn+1 (kAB ) = hAB,n+1 .
The resource is consumed:

Σn+1 = Σn ∪ {KAB,n }.
The next core root is:

ρcore,n+1 = SMT(Rn+1 , un+1 , Σn+1 , Πn+1 , Ωn+1 ).
The next state commits its future space:

Pn+1 ,        Γn+1 .
Then:

ρn+1 = H(ρcore,n+1 ∥ digest(Pn+1 ) ∥ digest(Γn+1 )).
The result is:

sn → sn+1 .
The old relationship parent is consumed.
The new relationship head becomes current.
The new root becomes canonical for that lineage.
The next candidate future space is already cryptographically bound to the new state.


<!-- Source PDF page 76 -->

This is the core realization pipeline, common to every mode. Online acceptance additionally applies
the register step of Section 12: before the candidate is evaluated, the sender’s cell at the next position
must be empty or hold exactly the presented root.


Canonical parent state sn
parent

Recompute ρcore,n


Verify ci ∈ Pn
candidate
& guard
Evaluate gi (sn , w)


Derive canonical resource descriptor xi


linearity                Derive Ki = κres (sn , xi )


Verify Ki ∉ Σn


Apply named relationship/state projections


apply                   Set Σn+1 = Σn ∪ {Ki }


Apply deterministic policy/mode updates


Recompute ρcore,n+1


commit                   Commit Pn+1 and Γn+1


Canonical successor state sn+1


<!-- figure-note: Figure 24; nearby loose-layout text was extracted from the source graphic; use the PDF for spatial relationships -->
Figure 24: Core DSM Realization Pipeline


## Part V — Assessment
Why every piece is necessary, what is assumed, what is proved, and the whole system in one picture.


<!-- Source PDF page 77 -->

<!-- spec-section: DSM-HL-076 -->
### 76 Why Every Piece Is Necessary
No individual DSM mechanism is sufficient by itself.

#### Hash chaining alone
Hash chains establish ancestry.
They do not by themselves prevent two successors from referencing the same parent.

#### SMTs alone
SMTs authenticate state.
They do not define which transitions are legal.

#### Precommitment alone
Precommitment constrains possible futures.
It does not by itself stop two conflicting committed futures from both trying to realize.

#### Guards alone
Guards determine fulfillment.
They do not provide the strongest exclusion rule if multiple guards can be satisfied.

#### Resource keys alone
Resource keys work only if conflicting branches are forced to derive the same key.

#### Consumed state alone
The consumed set is useful only if it is cryptographically authenticated and carried forward monotonically.
Therefore:

canonical encoding
+ determinism
+ bilateral hash chains
+ SMT authentication
+ precommitment
+ guards
+ canonical resource derivation
+ shared consumption keys
+ monotonic consumed state


=⇒ guarded-linear-kernel realized-history safety.

That conclusion is the kernel’s: within one valid realized lineage, no linear resource is consumed twice.
The full online story of Part I, in which two counterparties who never speak must both be protected from
a stale root, requires one more piece on top of the kernel: the economic-root register, one cell per position
with one leader, where the first signed claim to arrive is the root at that position (Sections 9 and 11).


<!-- Source PDF page 78 -->

The kernel makes the second consumption invalid; the register makes the stale parent undeniable to an
independent recipient.


<!-- spec-section: DSM-HL-077 -->
### 77 Architecture Comparison

| Property | Bitcoin | DSM |
|---|---|---|
| Primary model | UTXO monetary state derived from a globally accepted proof-of-work blockchain | General guarded linear state derived from authenticated state transitions |
| Global ordering | Fundamental to accepted chain history | Not part of the state-validity mechanism |
| State progression | Blocks and transactions advance a shared public history | Canonical state generations advance by deterministic derivation |
| Pairwise state | Not fundamentally organized as bilateral chains | Explicit bilateral forward-only relationship chains |
| Merkle role | Transaction inclusion commitment in blocks | Authenticated current-state relationships, resources, and other state components |
| Future state | Spending conditions constrain valid spends | Exact candidate successor spaces may be precommitted |
| Conditional execution | Script/witness conditions | Deterministic guard families over candidate branches |
| Single consumption | UTXO outputs | General linear state resources |
| Conflict handling | Accepted blockchain history determines the surviving spend | Conflicting candidates share a resource key that can be consumed once |
| Invalid transactions | Can be produced, propagated and mined; found and discarded after the fact | Not producible: a transition that breaks a rule fails the predicate and never exists as a state |
| Guarantee | Probabilistic: confirmation depth makes reversal expensive, never impossible | By construction, exactly as strong as the predicate being the only door; a bug that lets a step be skipped breaks it, and no step can be skipped once it holds |
| Consent of an absent party | Script conditions on an output | A vault: the party’s terms committed in its own state in advance, met by the other party’s transition |
| The middleman | Replaced by a network that decides what stands | Removed: storage keeps bytes and decides nothing; validity is recomputed by the parties |
| Finality | Proof-of-work confirmation depth and accepted chain | Conflict-local non-derivability after canonical resource consumption |
| Independent state | Still ultimately represented relative to one blockchain history | Independent bilateral/resource state can advance without universal ordering |
| Availability | Peer-to-peer block/transaction propagation | Storage and routing are separated from state authority |
| Offline bearer model | Offline signing possible; ordinary settlement requires later chain reconciliation | Optional authenticated offline origin plus software linearity and physical-device evidence |
| Bitcoin held elsewhere | Wrapped or federated: a custodian’s database or a signer set is the authority | dBTC: tapped, not bridged; Bitcoin is the keg, each HTLC is a sovereign tap, live DSM state is the asset, and the Bitcoin key is sealed machinery released only by a consumed burn |

<!-- spec-section: DSM-HL-078 -->
### 78 Produced and Discarded, or Never Producible
The rows above reduce to one difference, and it is the difference every other comparison in this Part
descends from.
A blockchain lets malicious and malformed transactions be produced. They are broadcast, they sit in
mempools, and the network’s job is to find them and discard them after the fact. That is why it needs a
global machine to agree on what stands, and why, even with that machine, its answer is probabilistic:
a high probability that a transaction is settled, never a guarantee, because a deeper reorganisation is
expensive rather than impossible.
In DSM a transition that breaks a rule is never producible. The realization predicate of Part II is the
only way a state comes into existence, and it produces nothing unless every rule holds. There is nothing
to find and nothing to discard. That is the sense in which the guarantee is unconditional, and it is worth
stating its condition precisely: the guarantee is exactly as strong as the predicate being the only door. A
bug that lets a step be skipped breaks it. Once no step can be skipped, it holds. That is what the formal
work of Section 81 exists for: to show that the predicate as written has the property, and to bind the
predicate as written to the code that runs.

Zero knowledge proofs. The comparison a cryptographer will reach for is not the blockchain but the
proof system bolted onto it. Both identify attributes of an object. A zero knowledge proof uses them
to convince a verifier that something is correct without disclosing the object. DSM is a linear object
consumption system: it uses the same attributes to make incorrectness impossible to construct. The
privacy that results is structural rather than added. There is no global ledger; only the parties to a
relationship hold its bytes; and nothing heavy has to be computed to prove what the construction already
guarantees. A zero knowledge proof is expensive precisely because it proves correctness on top of an
architecture that admits incorrect things. Here the problem is solved one level down, so there is no such
proof to build.

The middleman. A bank is a middleman. A blockchain replaces the middleman with a network that
plays the same role: it decides what stands. DSM has no such role. Storage nodes hold bytes and decide
nothing (Section 11); the two parties to a relationship recompute validity themselves; and a party that is


<!-- Source PDF page 80 -->

absent has already committed its consent in a vault (Section 4). Nothing sits in the middle, so there is
nothing to capture, bribe, or wait for.

#### Key Idea

Blockchain replaces the middleman. DSM removes it. Blockchain produces the bad transaction and
discards it later, with high probability. DSM cannot produce it.

DSM’s architectural advantage is not merely speed.
It changes what must be coordinated.
Suppose there are one million independent state relationships.
If none shares a resource with another, then their relative ordering is not a state-validity question.
DSM permits them to remain mathematically independent.
The governing rule is:

dependencies are explicit state relationships, not a global ordering requirement.
Where ordering is semantically required, DSM can encode that ordering as state.
Where ordering is not semantically required, DSM does not invent one.
Therefore the validity architecture remains deterministic without a global sequencing layer.

#### What this looks like at scale: a game
Take the most demanding consumer economy there is: a game with a hundred million players, hundreds
of millions of items, and a match running at sixty frames a second.
The blockchain answer to “put this economy on-chain” has been tried, on Ethereum first and then on
faster and object-oriented chains. It runs into the same wall each time: the chain is a shared execution
environment, so every economic action becomes work for the whole network. Faster chains raise the
ceiling. None removes it, because each still asks a shared network to order and validate every state
change.
DSM’s proposition is the inverse. Do not globally execute what does not need global agreement.
The game keeps running on the studio’s servers and the players’ devices, at game speed. Movement,
physics, shooting, matchmaking are not economic events and never touch DSM. Underneath, the things
that actually represent scarce value, a rare skin, a currency, a crafting input, a tournament prize, are
CPTA assets with committed policies in the players’ own device state. When Alice gives Bob the skin,
Bob verifies its lineage and policy himself, at acceptance, against Alice’s economic root. Nobody else ran
anything.

not the game on a chain; sovereign ownership underneath the game.
This is why DSM is horizontally scalable in the ordinary sense of the term. Adding a player adds that
player’s device and its relationships. It does not add that player’s actions to every other participant’s
workload, because there is no every-other-participant role. A hundred million players are a hundred
million concurrent verifiers of their own state, and the only shared surfaces are the storage set’s keyed
cells, which are per-device, per-position, content-blind, and decided by which object reached the cell’s
leader first.
The caveat belongs in the same paragraph. Horizontal scalability is a property of the architecture:
no global execution, no global ordering, per-device economic roots. How close the implementation gets
to it at a hundred million devices is an empirical question about verification cost, storage throughput,
anti-equivocation under load, and recovery. Those are benchmarks to run, not theorems, and this
document does not claim them.


<!-- Source PDF page 81 -->

<!-- spec-section: DSM-HL-079 -->
### 79 What Bitcoin Optimizes For
Bitcoin’s design solves a different primary problem.
It provides one highly replicated, proof-of-work-secured monetary history.
That makes the question:
What is the accepted Bitcoin chain?
fundamental to its operation.
DSM does not attempt to reproduce a global ledger under a different name.
It changes the state model itself.
The core question becomes:
Is this successor deterministically derivable from this committed parent, under the exact
guards, resources, policies, and proofs already bound to that state?


<!-- spec-section: DSM-HL-080 -->
### 80 Security Assumptions
DSM’s guarantees depend on explicit assumptions.
These include:
1. cryptographic hash collision resistance;
2. signature unforgeability;
3. canonical serialization correctness;
4. correct relationship-key derivation;
5. correct resource-descriptor derivation;
6. conflicting branches deriving the same authoritative resource key;
7. correct SMT proof verification;
8. correct monotonic consumed-state updates;
9. faithful implementation of the deterministic transition predicate;
10. for offline physical claims, security of the relevant fused hardware and measurement boundary;
11. durable member memory: a storage member never alters, reorders or loses what it holds for a
key, including after restart, restoration, or storage migration, so the first object to reach a cell’s
leader stays first;
12. leader derivation: the writer and the verifier compute a cell’s leader from the owner-committed
member set and committed state only, so no availability view, node id or caller choice can move a
cell to a different member.
Failure to reach a cell’s leader, or two other members, is a liveness failure: the cell waits. Violation of
durable member memory is a safety failure.

> **Note (2026-09-22).** How member replacement and storage migration preserve assumption 11 is specified in `DSM_Storage_Node_Specification.md` Part III.
The concrete primitives behind the first two assumptions were chosen for post-quantum security: BLAKE3
for hashing, SPHINCS+ (instantiated with BLAKE3) for signatures, and Kyber for key encapsulation. The
safety theorem itself is scheme-agnostic: a break of it yields an explicit hash collision or signature
forgery, so it holds for any collision-resistant hash and EUF-CMA signature. Whether these instantiations
meet those assumptions against quantum adversaries is a property of the primitives, not of DSM.
DSM's BLAKE3 instantiation of SPHINCS+ is not a standardized parameter set, the published SPHINCS+
proofs do not transfer to it automatically, and what remains owed is listed in
`specs/requirements/SPHINCS_BLAKE3_ROLE_MAP.md`. No numerical security level is claimed until those
reductions exist.
No cryptographic protocol eliminates assumptions.
The important requirement is that the safety theorem follows from clearly stated assumptions rather
than from informal trust.


<!-- Source PDF page 82 -->

<!-- spec-section: DSM-HL-081 -->
### 81 Formal Verification
The safety theorems in this document are not only stated. They are supported by machine-checked
artifacts, and the scope of those artifacts is stated precisely so that the reader can see what is covered
and what is not.

#### What has been proved
Lean 4. The key-scoped uniqueness theorem and Tripwire are proved over an abstract guarded model:

- an abstract type of states and an abstract type of resource keys;

- a step relation scoped by consumed keys;

- a history fold that threads the consumed set forward;

- the theorem that no valid realized history contains a key-scoped realized fork.

The uniqueness and Tripwire core depends on no axioms. The desired result is not assumed anywhere
and then rediscovered; it follows from resource-key uniqueness, consumed-set threading, and the absence
check before each accepted step.
TLA+ . A companion model checks the same statements on concrete guard families, in both the
per-state form and the realized-history form of Section 8. Three checks are worth naming:

- a well-formed family, in which one conflict class resolves to a single successor and a disjoint branch
consumes a second key, satisfies both safety and realized-history uniqueness;

- a deliberately malformed family, in which conflicting branches are given different keys for a shared
resource, is shown to violate uniqueness. This is the falsification that confirms guard-family
well-formedness is load-bearing rather than decorative;

- a relationship-scoped model, in which keys embed the relationship identity and each relationship
has one acceptance locus, confirms that same-parent multi-receiver forks are unconstructible in
online DSM;

- a storage-cell model, in which members keep every value in arrival order and one leader per cell is
derived from committed state, checks that a value is final only if the leader holds it, that at most
one value is final per cell, that the leader is a function of the seed and the committed set only, and
that bytes which are not a recognized object never occupy, finalize or consume a cell. Each property
has a companion configuration that weakens one rule and fails on exactly that property.

The recognition boundary. A second Lean module proves the statement that the two halves of
Section 4 and the whole of Section 78 rest on: for arbitrary bytes from an adversary, constructible implies
recognized implies valid. Whatever bytes arrive, if the canonical constructor recognizes them, then every
field but the signature is the constructor’s own derivation from committed state and every rule holds; and
hostile bytes never become state. The converse, that a recognized object is byte for byte the constructor’s
own output, is deliberately not claimed, because a verifier holds only the public key, the message and the
signature and cannot recompute a deterministic signer’s randomizer. Seven mutation controls each delete
one hypothesis and turn the named theorem red while a non-vacuity witness stays green.


<!-- Source PDF page 83 -->

#### What the artifacts do not cover
The TLA+ module treats resource keys as given inputs and guard well-formedness as an opaque flag. It
exercises the consumed-set threading and the linearity layer. It does not exercise resource-key derivation
or descriptor injectivity; those are discharged by the derived-keys-only rule and the implementation
enforcement skeleton of the formal paper, not by the model checker.
The Lean development does not attempt to prove hardware behaviour, firmware correctness, secure-element behaviour, or transport liveness. Those appear in this document as assumptions or implementation
obligations.
No offline-specific uniqueness artifact is required: offline steps are accepted through the same realized-history fold the artifacts already check.
The storage-cell model covers the rule that decides a cell; it does not cover the members’ durable
memory, which is a fault-model obligation stated as an assumption in Section 80, not a theorem of the
kernel.

#### The standing caveat
proved model property ≠ automatically proved implementation.
A production implementation must faithfully refine the abstract model. The artifacts prove that the
model is safe; conformance testing and the enforcement skeleton are what tie the code to the model.

#### Bitcoin Comparison

Bitcoin’s safety argument is empirical and economic: the chain has held under adversarial conditions
for a long time, and the cost of rewriting it is public.
DSM’s core safety argument is a proof over an abstract model, with the model’s boundaries written
down.
#### Architectural consequence
The claim “two conflicting consumptions cannot both be realized” is a theorem with a machine-checked proof, not a track record. A reader can inspect exactly which assumptions it rests on.
#### Tradeoff / boundary
A proof about a model says nothing about a bug in the code that implements it. Bitcoin’s decade
of adversarial uptime is evidence of a kind no proof supplies. The two arguments are different in
nature, and the honest position is to want both.


<!-- spec-section: DSM-HL-082 -->
### 82 One Mathematical Picture of DSM
Start with:

sn = (Rn , un , Pn , Γn , Σn , Πn , Ωn , ρn ).
Compute:

ρcore,n = SMT(Rn , un , Σn , Πn , Ωn ).
Select candidate:

ci ∈ Pn .
Verify guard:

gi (sn , w) = True.


<!-- Source PDF page 84 -->

Derive resource descriptor:

xi .
Derive resource key:

Ki = κres (sn , xi ).
Verify:

Ki ∉ Σn .
Apply the named state transformation:

Rn → Rn+1 .
Consume the resource:

Σn+1 = Σn ∪ {Ki }.
Update:

un → un+1 ,


Πn → Πn+1 ,


Ωn → Ωn+1 .
Recompute:

ρcore,n+1 .
Commit:

Pn+1 ,          Γn+1 .
Then:

ρn+1 = H(ρcore,n+1 ∥ digest(Pn+1 ) ∥ digest(Γn+1 )).
Thus:

sn → sn+1 .
And because:

Ki ∈ Σn+1 ,
the consumed parent cannot be used again as a second conflicting consumption inside that valid
lineage.


<!-- Source PDF page 85 -->

<!-- spec-section: DSM-HL-083 -->
### 83 Intuitive Analogy
Imagine a sealed mathematical workbook.
Each page contains:

1. the current state;

2. a fingerprint of the previous state;

3. the current bilateral relationship heads;

4. a compact authenticated tree root;

5. a list of one-use resources already crossed out;

6. the exact possible next pages;

7. the conditions that would permit each next page;

8. deterministic policy.

A valid next page must have been listed in advance.
It must satisfy the correct condition.
It must consume a resource that has not already been crossed out.
When that resource is used, the next page permanently commits the fact that it was consumed.
The new page then commits its own possible successors.
Two unrelated sections of the workbook may progress independently.
But two pages that claim to consume the same one-use resource cannot both belong to one valid
derivation.
That is the intuitive DSM construction.


<!-- spec-section: DSM-HL-084 -->
### 84 Final Summary
DSM is built from several mechanisms that reinforce one another.

#### 1. Canonical deterministic state
x → enc(x) → H(enc(x)).
The same logical state must produce the same bytes and commitment.

#### 2. Bilateral relationship chains
hr,0 → hr,1 → hr,2 .
Relationships progress independently.

#### 3. Sparse Merkle authentication
kr ↦ hr
is committed into a compact authenticated root.


<!-- Source PDF page 86 -->

#### 4. Canonical state chaining
sn → sn+1
means the successor is deterministically derivable from its parent.

#### 5. Precommitment
P (s) = {c1 , . . . , cn }.
The future state space is constrained before realization.

#### 6. Guards
gi (s, w) = True
determines whether one candidate’s fulfillment condition has been met.

#### 7. Linear resources
K = κres (s, x).
All conflicting branches consuming resource x derive the same authoritative key.

#### 8. Monotonic consumption
K ∉ Σs
before realization and:

K ∈ Σs′
after realization.

#### 9. Conflict-local uniqueness
Two conflicting branches cannot both consume the same linear resource in one valid realized history.

#### 10. No global ordering requirement
State validity is determined from explicit committed dependencies.
A universal transaction ordering layer is not required.
If an application requires an ordering relation, that relation can be encoded as deterministic state
rather than supplied by global consensus.


<!-- spec-section: DSM-HL-085 -->
### 85 The Core DSM Statement
The entire construction can be summarized as:


<!-- Source PDF page 87 -->

canonical bytes
+ deterministic verification
+ bilateral state chains
+ Sparse Merkle commitments
+ canonical state roots
+ precommitted candidate futures
+ deterministic guards
+ linear-resource descriptors
+ shared consumption keys
+ monotonic consumed state


=⇒ conflict-local realized-state uniqueness without global ordering.
Bitcoin solves double spending by placing monetary transactions into a globally accepted proof-of-work
history and deriving the valid UTXO state from that history.
DSM removes global ordering from the validity architecture entirely.
It does not replace one global ordering system with a smaller global ordering system. Applications
with genuinely shared public resources use one keyed cell per resource, with one leader derived from
committed state, where the first object to arrive is the one that counts; that establishes exclusivity for
the named resource without constructing a universal transaction order.
It replaces ordering authority with explicit authenticated state constraints.
The verifier asks:

Is this successor mathematically derivable from the committed parent?
The decisive facts are already present in or cryptographically bound to the state:
- the current relationship heads;
- the canonical state root;
- the candidate successor set;
- the deterministic guard family;
- the exact linear resources involved;
- the consumed-resource state;
- the deterministic policy;
- the required signatures and proofs.
Many futures may be precommitted.
Many independent relationships may progress concurrently.
Many machines may store and relay the data.
But for one committed linear resource:

one valid realized lineage cannot contain
two conflicting consumptions of the same resource.
That is the central mathematical idea of DSM.
