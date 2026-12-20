//! The claims an aggregate proof attests, and their byte form: shared by the library, which proves and verifies
//! them, and the sidecar's client, which builds neither.

use lean_sphincs::LeanSphincsPublicKey;
use lean_xmss::LeanXmssPublicKey;

/// One leanXMSS claim: a pubkey, and the message it signed at whatever leaf index its
/// signature carries.
pub type LeanXmssClaim = (LeanXmssPublicKey, lean_xmss::Message);

/// One leanSPHINCS claim: a pubkey, and the message it signed.
pub type LeanSphincsClaim = (LeanSphincsPublicKey, lean_sphincs::Message);

/// What an aggregate proof proves: every `(pubkey, message)` claim of two lists, one of leanXMSS and one of
/// leanSPHINCS, had a valid signature, and, optionally, a commitment is the root of a well-formed matrix of blobs
/// (`lean_da::BlobMatrix`).
///
/// Each list is strictly sorted (so without duplicates), and may be empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AggregateClaims {
    pub lean_xmss: Vec<LeanXmssClaim>,
    pub lean_sphincs: Vec<LeanSphincsClaim>,
    /// `None` for no blobs.
    pub da_commitment: Option<[u8; 32]>,
    /// Research build: the vault chain each of this node's steps extends, in the steps' order: none for a node
    /// without a vault step, one for a trade of one vault, [`VAULT_SLOTS`] for a route, which is one node with a step
    /// in each of its vaults.
    pub vaults: Vec<VaultChain>,
}

/// Research build: the most vault steps one node proves, and so the vault chains one statement carries: a route's
/// legs (DSM's `ROUTE_MAX_LEGS`).
pub const VAULT_SLOTS: usize = 2;

/// Research build: a run of consecutive steps of one SoFi vault, as a reader sees it: the vault, the tree root the
/// run starts from and the one it ends at, the last step's new generation, its external commitment, its attempt key,
/// and, when it is a release, the digest of the verdict cell and outcome it names (zeros otherwise).
///
/// `parent` is the commitment of the proof the last step extended: that proof's public statement digest, which the
/// step recomputes from the proof's own claims and deferred claim before it verifies the proof against it. It binds
/// everything the parent proof states, its own `parent` included, so a chain is one sequence of proofs and no other
/// with the same roots. `r_first` when the chain starts at this step, which extended no proof.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaultChain {
    pub vault_id: [u8; 32],
    pub r_first: [u8; 32],
    pub r_last: [u8; 32],
    pub generation: u64,
    pub external_commitment: [u8; 32],
    pub attempt_key: [u8; 32],
    pub op_digest: [u8; 32],
    pub parent: [u8; 32],
}

/// Research build: which program a proof is of. A proof verifies against a statement that leads with its program's
/// digest, so a proof of one program is no proof of the other, and a node verifies children of its own program only.
///
/// `V1` is the program of every vault proof made so far. `V2` adds one economic statement to a statement. `V3`
/// (research build) states SoFi conditional positions in the same economic slot: a statement of V2's layout, its own
/// program and pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GuestVersion {
    V1,
    V2,
    V3,
}

/// Research build: what a proof of the second program states of one position of a device's economic register
/// (DSM Amendment A46, not in force). A **step** proves the step from `root_prev` to `root` and the bundle's
/// relations; a **carry** (the merge, made after the claim is registered) verifies that step's proof, binds the
/// claim to the step and owes its signature, and states the same fields with `proof` and `claim` filled. No proof
/// takes storage evidence: which claim DSM accepted at a head is the receiving endpoint's own reading of the head's
/// cell (the vault model). Only a carry is ever a parent or a credit's source.
///
/// A46's statement `z_q = (N, G, DevID, q, ρ_{q−1}, ρ_q, a_{q−1}, c_{q−1}, o_q, w_q, H(b_q), ν)` is here field for
/// field: `network`, `genesis`, `device`, `position`, `root_prev`, `root`, `claim_prev`, `proof_prev`, `operation`,
/// `witness`, `anchors` (a step holds its parent carry's authority fact there; a carry holds its step's terms, the
/// step's owed statement the merge opened, which a payee's credit opens; A46's anchor vector itself is the
/// endpoint's reading, never proven), and ν is the program,
/// bound by the statement digest's environment seed. Added: `manifest` (the admission manifest's address, which
/// commits the bundle), `authority` (a step's authority position, a carry's authority fact), `parent`
/// (the statement digest of the parent carry, or A46's `c_0` at activation), the kind, and in a carry `proof`
/// (`c_q`, the step proof's statement digest, what the claim names) and `claim` (`a_q`, the claim's reference).
/// `owed` is A46's owed set: in a step, the digest of the facts it takes as given (the successor evidence's
/// relations and the signatures over it); in a carry, the digest of the list of facts it owes, zero once a
/// discharge node has proven them. Only a carry owing nothing is extended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EconomicStatement {
    pub kind: EconomicKind,
    pub network: [u8; 32],
    pub genesis: [u8; 32],
    pub device: [u8; 32],
    pub position: u64,
    pub root_prev: [u8; 32],
    pub root: [u8; 32],
    pub claim_prev: [u8; 32],
    pub proof_prev: [u8; 32],
    pub operation: [u8; 32],
    pub witness: [u8; 32],
    /// Zero in a carry (it names no storage evidence); in a step, its parent carry's authority fact (zero at the
    /// first step).
    pub anchors: [u8; 32],
    pub manifest: [u8; 32],
    /// A step's authority position; a carry's authority fact (`vault_step::facts::authority`), proven once per
    /// change of authority and inherited while it stays.
    pub authority: [u8; 32],
    pub parent: [u8; 32],
    pub proof: [u8; 32],
    pub claim: [u8; 32],
    pub owed: [u8; 32],
    /// The register's history root (`vault_step::history`, a fixed-depth tree of every position, the claim accepted
    /// at it and the root after it): in a step, its parent carry's (the empty tree's at the first step); in a carry,
    /// the root with this position's leaf written. A receiver that kept an earlier head checks it is an ancestor of
    /// this one against it, without walking the positions between.
    pub history: [u8; 32],
    /// Unused, zero in every statement the second program makes: the narrowed carry checks no acceptance bundle, so it
    /// holds no EK keys. Kept so the statement's layout (18 digests) is unchanged.
    pub keys: [u8; 32],
}

/// A step, its claim not yet registered, or a carry, the step with the claim registered for it; or facts, a list of verified facts a carry
/// may owe (its digest in `network`, every other field zero).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EconomicKind {
    #[default]
    Step,
    Carry,
    Facts,
    /// Research build: a run of successor evidence's segments (`guests/succ_seg.py`) from the evidence's first byte:
    /// `network` the digest of the state it starts from (the start state's, a constant of the program), `genesis`
    /// the digest of the state it ends at or, ending the evidence with its device's signature verified, the
    /// successor fact, `device` byte 0 whether it starts the evidence and byte 16 whether it ends it.
    Successor,
    /// Research build: the faucet reserve's lineage carry RC_g (`vault_step::reserve`): `position` the generation g,
    /// `network` the storage set, `genesis` X_g, `device` d_g, `root_prev` step_g (release g's address), `root`
    /// step_{g-1}, `claim_prev` and `proof_prev` release g's recipient genesis and device, `operation` its operation
    /// digest, `witness` its recipient position (a value), `anchors` and `manifest` its claimant key, `authority` the
    /// authority fact of its entry, `parent` the statement digest of the RC_{g-1} proof it extends, `owed` (zero
    /// once discharged), `history`; `proof`, `claim` and `keys` zero.
    Reserve,
    /// Research build: a range of authority evidence's read in segments (`guests/auth_seg.py`): one segment, a run
    /// extending it, or a join of two ranges. `network` the digest of the state it starts from (the evidence's start
    /// state when it starts the evidence), `genesis` the digest of the state it ends at or, ending the evidence, the
    /// authority fact, `device` byte 0 whether it starts the evidence and byte 16 whether it ends it.
    AuthoritySegment,
    /// Research build: a range of a faucet claimant's reserve release read in segments (`guests/rel_seg.py`), as
    /// `AuthoritySegment`: `network` the digest of the state it starts from, `genesis` the digest of the state it ends
    /// at or, ending the release, the release fact, `device` byte 0 whether it starts the release and byte 16 whether
    /// it ends it.
    ReleaseSegment,
    /// Research build, the third program: a range of the `0x007A` claim's read at a conditional position's root cell
    /// (`guests/sofi_claim.py`), as `AuthoritySegment`, ending with F_claim.
    SofiClaimSegment,
    /// Research build, the third program: a range of the trader fold's read over `CCB(T°)` (`guests/sofi_fold.py`),
    /// as `AuthoritySegment`, ending with the fold's fact.
    SofiFoldSegment,
    /// Research build, the third program: a range of the exercise reader's read at a conditional position's first
    /// leg's attempt cell (`guests/sofi_exercise.py`), as `AuthoritySegment`, ending with the exercise's fact.
    SofiExerciseSegment,
    /// Research build, the third program: a range of the setups a conditional position's validation fetches, one leg
    /// a segment (`guests/sofi_setups.py`), as `AuthoritySegment`, ending with the setups' fact.
    SofiSetupsSegment,
    /// Research build, the third program: a range of the computed-escrow match cell's read (`guests/sofi_duel.py`),
    /// as `AuthoritySegment`, ending with F_duel.
    SofiDuelSegment,
    /// Research build, the third program: a range of a policy object's read by its content address
    /// (`guests/sofi_object.py`), as `AuthoritySegment`, ending with F_obj.
    SofiObjectSegment,
    /// Research build, the third program: the SoFi conditional carry at a conditional position q
    /// (`guests/sofi_carry.py`, `vault_step::sofi_carry_program`): `position` q, `network`, `genesis`, `device`,
    /// `root_prev` the parent's root (C_q's void root), `root` the root after, `claim_prev` P's parent digest,
    /// `operation` the exercise's cell-entry id, `anchors` the parent's history root, `manifest` F's identity,
    /// `authority` the authority fact, `claim` the 0x007A claim's cell-entry id, `owed` the ladder's facts (never zero
    /// yet), `history` the history root with q's leaf; `witness`, `parent`, `proof` and `keys` zero (`keys` reserved).
    SofiCarry,
    /// Research build, the third program: the carry's facts (`ca_pair`, `vault_step::sofi_carry_program::pair_cells`):
    /// F_claim and the exercise at the first leg's attempt cell, each opened once and compared, the cells the carry
    /// reads stated as they are (`position` q, the digests in order the claim's id, G, DevID, F's identity, the
    /// realize and void roots, P's parent digest, E, the legs' and attempts' digests, the key's two halves, the
    /// exercise's id, then p with the closure setups' fingerprint, and g^(parent conditional) with zero).
    SofiCarryFacts,
    /// Research build, the third program: a leg's vault's values in the conditional carry's legs' creations chain
    /// (`ca_xnode`, `vault_step::sofi_carry_program::values_cells`): X opened from the head's fields, the genesis state
    /// checked, the chain carried (the setups' fact, legs done, pinned set, legs' vaults, done legs' T) and the leg's
    /// values pending (S1b).
    SofiCarryValues,
    /// Research build, the third program: a leg's creation statement T in the legs' creations chain (`ca_tnode`,
    /// `vault_step::sofi_carry_program::statement_cells`), from the leg's values node; the leg done.
    SofiCarryStatement,
    /// Research build, the third program (S1c): a computed escrow leg's binding (`ca_bind`,
    /// `vault_step::sofi_carry_program::bind_cells`): its values node with its consumer owed and its consumer, the
    /// terms' address the three slots; the values node's cells with the consumer cleared and the link products
    /// multiplied.
    SofiCarryBind,
    /// Research build, the third program (S1c): a computed escrow's duel pair (`ca_dpair`,
    /// `vault_step::sofi_carry_program::pair_label`): the start cell's F_duel and, after a Start, the match cell's;
    /// K_match, K_start, both cell-entry ids and the label Core's `standing_for` releases along.
    SofiDuelPair,
    /// Research build, the third program (S1c): a computed escrow's consumer (`ca_cons`,
    /// `vault_step::sofi_carry_program::consumer_cells`): the duel pair and F_terms queried at its label.
    SofiConsumer,
    /// Research build, the third program: a range of an escrow vault's terms' read by their content address
    /// (`guests/sofi_terms.py`), as `AuthoritySegment`, ending with F_terms.
    SofiTermsSegment,
    /// Research build, the third program: a range of a token's policy's read by its commit (`guests/sofi_tpol.py`),
    /// as `AuthoritySegment`, ending with F_tp.
    SofiTokenPolicySegment,
    /// Research build, the third program: the trader balances (`guests/sofi_bal.py`), one segment ending with F_bal.
    SofiBalancesSegment,
    /// Research build, the third program: SoFi validation of a swap, a close or a release over the operation's values
    /// and the evidence's facts, in one segment (`guests/sofi_val.py`), as `AuthoritySegment`, ending with F_val.
    SofiValSegment,
    /// Research build, the third program: the vault side of SoFi validation, one DLV core's post state and write set
    /// over the hinted elements, in one segment (`guests/sofi_ws.py`), as `AuthoritySegment`, ending with F_ws.
    SofiWsSegment,
    /// Research build, the third program: SoFi route validation, Core's binary `route_validation` and conformance item
    /// 6 over the facts other proofs state, in one segment (`guests/sofi_rv.py`), as `AuthoritySegment`, ending with
    /// F_rv.
    SofiRvSegment,
    /// Research build, the third program: a range of a cell's Final reading (`guests/sofi_cell.py`): the route, the
    /// value, the leader's link and two later links, as `AuthoritySegment`, ending with F_cell.
    SofiCellSegment,
    /// Research build, the third program: a range of an escrow verdict's read at its verdict cell
    /// (`guests/sofi_verdict.py`), each SPX256f signature in the segment holding its bytes, as `AuthoritySegment`,
    /// ending with F_verdict.
    SofiVerdictSegment,
    /// Research build, the third program: a value's refusal at a cell kind the ladder reads (`guests/sofi_refusal.py`):
    /// the value's leading bytes are no head its kind's recognizer reads on, ending with F_refusal.
    SofiRefusalSegment,
    /// Research build, the third program: a SoFi ladder state (`guests/sofi_ladder.py`): the facts a conditional
    /// carry's ladder took so far, from its head (the carry and F_val) through each ingest node; reading nothing.
    SofiLadder,
}

impl EconomicKind {
    /// The statement's mark cell: a vault chain's is 1, an economic step's 2, a carry's 3, a facts list's 4, a run of
    /// successor evidence's segments 7, a reserve-lineage carry's 8, a run of authority evidence's read 10, a run of
    /// a reserve release's read 11. Marks 5, 6 and 9 (once a run of an acceptance bundle's segments, a facts list
    /// with its source fact given, and a reserve release's head) are no kind: the second program makes no statement
    /// with any of them, and none parses.
    pub fn mark(self) -> u8 {
        match self {
            Self::Step => 2,
            Self::Carry => 3,
            Self::Facts => 4,
            Self::Successor => 7,
            Self::Reserve => 8,
            Self::AuthoritySegment => 10,
            Self::ReleaseSegment => 11,
            Self::SofiClaimSegment => 16,
            Self::SofiFoldSegment => 17,
            Self::SofiExerciseSegment => 20,
            Self::SofiSetupsSegment => 21,
            Self::SofiDuelSegment => 24,
            Self::SofiObjectSegment => 25,
            Self::SofiCarry => 18,
            Self::SofiCarryFacts => 19,
            Self::SofiCarryValues => 32,
            Self::SofiCarryStatement => 33,
            Self::SofiCarryBind => 34,
            Self::SofiDuelPair => 35,
            Self::SofiConsumer => 36,
            Self::SofiTermsSegment => 26,
            Self::SofiTokenPolicySegment => 27,
            Self::SofiBalancesSegment => 29,
            Self::SofiValSegment => 30,
            Self::SofiWsSegment => 31,
            Self::SofiRvSegment => 40,
            Self::SofiVerdictSegment => 43,
            Self::SofiLadder => 41,
            Self::SofiCellSegment => 42,
            Self::SofiRefusalSegment => 44,
        }
    }

    fn from_mark(mark: u8) -> Option<Self> {
        match mark {
            2 => Some(Self::Step),
            3 => Some(Self::Carry),
            4 => Some(Self::Facts),
            7 => Some(Self::Successor),
            8 => Some(Self::Reserve),
            10 => Some(Self::AuthoritySegment),
            11 => Some(Self::ReleaseSegment),
            16 => Some(Self::SofiClaimSegment),
            17 => Some(Self::SofiFoldSegment),
            20 => Some(Self::SofiExerciseSegment),
            21 => Some(Self::SofiSetupsSegment),
            24 => Some(Self::SofiDuelSegment),
            25 => Some(Self::SofiObjectSegment),
            18 => Some(Self::SofiCarry),
            19 => Some(Self::SofiCarryFacts),
            32 => Some(Self::SofiCarryValues),
            33 => Some(Self::SofiCarryStatement),
            34 => Some(Self::SofiCarryBind),
            35 => Some(Self::SofiDuelPair),
            36 => Some(Self::SofiConsumer),
            26 => Some(Self::SofiTermsSegment),
            27 => Some(Self::SofiTokenPolicySegment),
            29 => Some(Self::SofiBalancesSegment),
            30 => Some(Self::SofiValSegment),
            31 => Some(Self::SofiWsSegment),
            40 => Some(Self::SofiRvSegment),
            43 => Some(Self::SofiVerdictSegment),
            41 => Some(Self::SofiLadder),
            42 => Some(Self::SofiCellSegment),
            44 => Some(Self::SofiRefusalSegment),
            _ => None,
        }
    }
}

/// Research build: the claims of a proof of the second program: the first program's, and at most one economic
/// statement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EconomicClaims {
    pub claims: AggregateClaims,
    pub economic: Option<EconomicStatement>,
}

/// Which covered claims an aggregation proves.
#[derive(Clone, Copy, Debug)]
pub enum OutputClaims<'a> {
    /// Every covered signature claim. The DA root is `blobs`' if any, otherwise the first
    /// child's that has one, otherwise none.
    All,
    /// Exactly these, each covered by the inputs.
    Only(&'a AggregateClaims),
}

// The claims' byte form is specified in `bins/leanvm-sidecar/README.md` (Claims). Decoding is canonical: it rejects
// any other flag and trailing bytes. Order is kept, sorted or not.

const _: () = assert!(lean_xmss::PUB_KEY_SIZE == 32 && lean_sphincs::PUB_KEY_SIZE == 32);
const _: () = assert!(lean_xmss::MESSAGE_LEN == 32 && lean_sphincs::MESSAGE_LEN == 32);

fn encode_claims<K>(out: &mut Vec<u8>, claims: &[(K, [u8; 32])], pk_bytes: impl Fn(&K) -> [u8; 32]) {
    out.extend((claims.len() as u64).to_le_bytes());
    for (pk, message) in claims {
        out.extend(pk_bytes(pk));
        out.extend(message);
    }
}

/// Reads a count and that many `(pubkey, message)` pairs off the front of `bytes`. A forged count allocates nothing.
fn decode_claims<K>(bytes: &mut &[u8], pk: impl Fn(&[u8; 32]) -> K) -> Option<Vec<(K, [u8; 32])>> {
    let (count, rest) = bytes.split_first_chunk::<8>()?;
    let count = usize::try_from(u64::from_le_bytes(*count)).ok()?;
    let (pairs, rest) = rest.split_at_checked(count.checked_mul(64)?)?;
    *bytes = rest;
    let pairs = pairs.as_chunks::<32>().0.as_chunks::<2>().0;
    Some(pairs.iter().map(|[key, message]| (pk(key), *message)).collect())
}

impl AggregateClaims {
    /// The number of `(pubkey, message)` claims, not of distinct signers: a pubkey may sign
    /// several messages.
    pub fn num_signature_claims(&self) -> usize {
        self.lean_xmss.len() + self.lean_sphincs.len()
    }

    /// Encode claims, which [`Self::from_bytes`] reads back.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_claims(&mut out, &self.lean_xmss, LeanXmssPublicKey::to_bytes);
        encode_claims(&mut out, &self.lean_sphincs, LeanSphincsPublicKey::to_bytes);
        match self.da_commitment {
            None => out.push(0),
            Some(root) => {
                out.push(1);
                out.extend(root);
            }
        }
        out.push(self.vaults.len() as u8);
        for chain in &self.vaults {
            out.extend(chain.to_bytes());
        }
        out
    }

    /// Decode claims, `None` if the bytes are not exactly one encoding.
    pub fn from_bytes(mut bytes: &[u8]) -> Option<Self> {
        let lean_xmss = decode_claims(&mut bytes, LeanXmssPublicKey::from_bytes)?;
        let lean_sphincs = decode_claims(&mut bytes, LeanSphincsPublicKey::from_bytes)?;
        let (da_commitment, rest) = match bytes.split_first()? {
            (0, rest) => (None, rest),
            (1, rest) => {
                let (root, rest) = rest.split_first_chunk::<32>()?;
                (Some(*root), rest)
            }
            _ => return None,
        };
        let (&count, rest) = rest.split_first()?;
        if usize::from(count) > VAULT_SLOTS {
            return None;
        }
        let (chains, rest) = rest.as_chunks::<{ VaultChain::BYTES }>();
        if chains.len() != usize::from(count) || !rest.is_empty() {
            return None;
        }
        Some(Self {
            lean_xmss,
            lean_sphincs,
            da_commitment,
            vaults: chains.iter().map(VaultChain::from_bytes).collect(),
        })
    }
}

impl VaultChain {
    /// The byte length of [`Self::to_bytes`].
    pub const BYTES: usize = 7 * 32 + 8;

    /// The vault, the first root, the last root, the generation (`u64`), the external commitment, the attempt key,
    /// the op digest and the parent proof's commitment.
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut out = [0; Self::BYTES];
        let parts: [&[u8]; 8] = [
            &self.vault_id,
            &self.r_first,
            &self.r_last,
            &self.generation.to_le_bytes(),
            &self.external_commitment,
            &self.attempt_key,
            &self.op_digest,
            &self.parent,
        ];
        let mut at = 0;
        for part in parts {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        out
    }

    /// Reads [`Self::to_bytes`] back; every byte string of the length is one.
    pub fn from_bytes(bytes: &[u8; Self::BYTES]) -> Self {
        let d32 = |at: usize| -> [u8; 32] { bytes[at..at + 32].try_into().unwrap() };
        Self {
            vault_id: d32(0),
            r_first: d32(32),
            r_last: d32(64),
            generation: u64::from_le_bytes(bytes[96..104].try_into().unwrap()),
            external_commitment: d32(104),
            attempt_key: d32(136),
            op_digest: d32(168),
            parent: d32(200),
        }
    }
}

impl EconomicStatement {
    /// The byte length of [`Self::to_bytes`].
    pub const BYTES: usize = 1 + 18 * 32 + 8;

    /// The digests, in the statement's order.
    pub fn digests(&self) -> [&[u8; 32]; 18] {
        [
            &self.network,
            &self.genesis,
            &self.device,
            &self.root_prev,
            &self.root,
            &self.claim_prev,
            &self.proof_prev,
            &self.operation,
            &self.witness,
            &self.anchors,
            &self.manifest,
            &self.authority,
            &self.parent,
            &self.proof,
            &self.claim,
            &self.owed,
            &self.history,
            &self.keys,
        ]
    }

    /// The kind's mark, the eighteen digests in [`Self::digests`]' order, then the position (`u64`, little-endian).
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut out = Vec::with_capacity(Self::BYTES);
        out.push(self.kind.mark());
        for field in self.digests() {
            out.extend(field);
        }
        out.extend(self.position.to_le_bytes());
        out.try_into().expect("the fields' lengths")
    }

    /// Reads [`Self::to_bytes`] back; `None` for a mark that is no kind's.
    pub fn from_bytes(bytes: &[u8; Self::BYTES]) -> Option<Self> {
        let d32 = |i: usize| -> [u8; 32] { bytes[1 + 32 * i..33 + 32 * i].try_into().expect("32 bytes") };
        Some(Self {
            kind: EconomicKind::from_mark(bytes[0])?,
            network: d32(0),
            genesis: d32(1),
            device: d32(2),
            root_prev: d32(3),
            root: d32(4),
            claim_prev: d32(5),
            proof_prev: d32(6),
            operation: d32(7),
            witness: d32(8),
            anchors: d32(9),
            manifest: d32(10),
            authority: d32(11),
            parent: d32(12),
            proof: d32(13),
            claim: d32(14),
            owed: d32(15),
            history: d32(16),
            keys: d32(17),
            position: u64::from_le_bytes(bytes[1 + 18 * 32..].try_into().expect("8 bytes")),
        })
    }
}

impl EconomicClaims {
    /// The first program's claims' bytes behind their length (`u32`, little-endian), then 0 for no economic statement or
    /// 1 and the chain's bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let claims = self.claims.to_bytes();
        let mut out = (claims.len() as u32).to_le_bytes().to_vec();
        out.extend(claims);
        match &self.economic {
            None => out.push(0),
            Some(chain) => {
                out.push(1);
                out.extend(chain.to_bytes());
            }
        }
        out
    }

    /// Decode claims, `None` if the bytes are not exactly one encoding.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (len, rest) = bytes.split_first_chunk::<4>()?;
        let (claims, rest) = rest.split_at_checked(usize::try_from(u32::from_le_bytes(*len)).ok()?)?;
        let claims = AggregateClaims::from_bytes(claims)?;
        let economic = match rest.split_first()? {
            (0, []) => None,
            (1, statement) => Some(EconomicStatement::from_bytes(statement.try_into().ok()?)?),
            _ => return None,
        };
        Some(Self { claims, economic })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn economic_claims_round_trip_and_are_canonical() {
        let mut chain = EconomicStatement {
            kind: EconomicKind::Carry,
            position: 0x0102_0304_0506_0708,
            ..EconomicStatement::default()
        };
        // Each field its own bytes, so a field read at another's offset shows.
        let mut fill = 1u8;
        for field in [
            &mut chain.network,
            &mut chain.genesis,
            &mut chain.device,
            &mut chain.root_prev,
            &mut chain.root,
            &mut chain.claim_prev,
            &mut chain.proof_prev,
            &mut chain.operation,
            &mut chain.witness,
            &mut chain.anchors,
            &mut chain.manifest,
            &mut chain.authority,
            &mut chain.parent,
            &mut chain.proof,
            &mut chain.claim,
            &mut chain.owed,
            &mut chain.history,
            &mut chain.keys,
        ] {
            *field = [fill; 32];
            fill += 1;
        }
        let bytes = chain.to_bytes();
        assert_eq!(bytes[0], 3);
        assert_eq!(bytes[1 + 18 * 32..], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(bytes[1 + 13 * 32..1 + 14 * 32], [14; 32]);
        assert_eq!(EconomicStatement::from_bytes(&bytes), Some(chain));
        // Each kind's mark is its own, and reads back as that kind.
        for kind in [EconomicKind::Step, EconomicKind::Carry, EconomicKind::Facts, EconomicKind::Successor, EconomicKind::Reserve, EconomicKind::AuthoritySegment, EconomicKind::ReleaseSegment] {
            let mut other = bytes;
            other[0] = kind.mark();
            assert_eq!(EconomicStatement::from_bytes(&other).map(|s| s.kind), Some(kind));
        }
        // A mark that is no kind's is no statement (the kinds are 2, 3, 4, 7, 8, 10 and 11; 5, 6 and 9 are retired).
        for mark in [0, 1, 5, 6, 9, 12, 255] {
            let mut other = bytes;
            other[0] = mark;
            assert_eq!(EconomicStatement::from_bytes(&other), None);
        }
        for economic in [None, Some(chain)] {
            let claims = EconomicClaims {
                claims: AggregateClaims {
                    da_commitment: Some([9; 32]),
                    ..AggregateClaims::default()
                },
                economic,
            };
            let bytes = claims.to_bytes();
            assert_eq!(EconomicClaims::from_bytes(&bytes), Some(claims.clone()));
            assert_eq!(EconomicClaims::from_bytes(&[&bytes[..], &[0]].concat()), None);
            assert_eq!(EconomicClaims::from_bytes(&bytes[..bytes.len() - 1]), None);
            // A length that is not the first claims'.
            let mut len = bytes.clone();
            len[0] ^= 1;
            assert_eq!(EconomicClaims::from_bytes(&len), None);
        }
    }

    #[test]
    fn byte_form_round_trips_and_is_canonical() {
        let vault = VaultChain {
            vault_id: [1; 32],
            r_first: [2; 32],
            r_last: [3; 32],
            generation: 0x0102_0304_0506_0708,
            external_commitment: [5; 32],
            attempt_key: [6; 32],
            op_digest: [7; 32],
            parent: [8; 32],
        };
        let other = VaultChain {
            vault_id: [4; 32],
            ..vault
        };
        for (da_commitment, vaults) in [
            (None, vec![]),
            (Some([9; 32]), vec![]),
            (None, vec![vault]),
            (Some([9; 32]), vec![vault]),
            (None, vec![vault, other]),
            (Some([9; 32]), vec![vault, other]),
        ] {
            let claims = AggregateClaims {
                da_commitment,
                vaults: vaults.clone(),
                ..AggregateClaims::default()
            };
            let bytes = claims.to_bytes();
            assert_eq!(AggregateClaims::from_bytes(&bytes), Some(claims.clone()));
            // One byte more, one less, or another flag: not an encoding.
            assert_eq!(AggregateClaims::from_bytes(&[&bytes[..], &[0]].concat()), None);
            assert_eq!(AggregateClaims::from_bytes(&bytes[..bytes.len() - 1]), None);
            let mut flag = bytes.clone();
            let at = bytes.len() - 1 - vaults.len() * VaultChain::BYTES;
            flag[at] = VAULT_SLOTS as u8 + 1;
            assert_eq!(AggregateClaims::from_bytes(&flag), None);
            // A count that is not the chains that follow.
            flag[at] = (vaults.len() as u8 + 1) % (VAULT_SLOTS as u8 + 1);
            assert_eq!(AggregateClaims::from_bytes(&flag), None);
        }
        // The vault's fields at their offsets.
        let bytes = vault.to_bytes();
        assert_eq!(bytes[96..104], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(VaultChain::from_bytes(&bytes), vault);
    }
}
