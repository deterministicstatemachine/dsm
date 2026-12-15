//! The entry point that proves one node of an aggregation tree. The witness streams it pushes, and their order, are
//! transcribed in Lean as `formal/Statement/LeanVmGuestProver.lean`'s `honestPushes`: a change here lands there too.

use super::cells::count;
use super::child::gen_verify;
use super::coverage::plan_coverage;
use super::deferred::{
    DeferredBytecodeClaim, DeferredClaim, DeferredMatrixClaim, FreshFlockClaim, aggregate_deferred_claims,
    bytecode_sums,
};
use super::error::AggregateError;
use super::guest::{fs_seed, guest_of};
#[cfg(test)]
use super::hints::FORGE;
use super::hints::{Hints, lean_sphincs_hints, lean_xmss_hints};
use super::proof::{AggregateProof, is_sorted};
use super::statement::{lean_sphincs_claim_cells, lean_xmss_claim_cells, list_split, slot_cells, statement_digest};
use super::{
    AggregateClaims, EconomicClaims, EconomicKind, EconomicStatement, GuestVersion, MAX_RECURSIONS, MIN_LOG_INV_RATE,
    OutputClaims,
};
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::{Prover, Stats};
use lean_da::CELLS_PER_ROW;
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature};
use lean_vm_core::cpu::{from_scalar, public_input_bytes, to_scalar};
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use primitives::field::F128;
use std::sync::{Mutex, PoisonError};

/// Aggregate leanXMSS and leanSPHINCS signatures, blobs and the claims of child proofs, on the prover `P`, also
/// returning the prover's statistics (what the CLI's benchmarks report).
///
/// - `children`: at most [`MAX_RECURSIONS`], each with its claims.
/// - `raw_lean_xmss`, `raw_lean_sphincs`: `(public_key, message, signature)`, in any order.
/// - `blobs`: the encoded blobs, if any ([`lean_da::BlobMatrix`]).
/// - `output`: which covered claims the proof attests.
/// - `log_inv_rate`: the code rate's log, in [`MIN_LOG_INV_RATE`]..=[`crate::MAX_LOG_INV_RATE`] for the first program
///   and [`MIN_LOG_INV_RATE`] alone for the second; higher gives smaller proof size but slower proving time.
///
/// Calls run one at a time: a second waits for the first.
///
/// # WARNING
/// - Signatures and children must be valid (children checked with [`AggregateProof::verify`]):
///   otherwise proving fails.
/// - Call [`P::init`](Prover::init) once before the first.
pub fn aggregate<P: Prover>(
    children: &[(AggregateClaims, AggregateProof)],
    raw_lean_xmss: Vec<(LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature)>,
    raw_lean_sphincs: Vec<(LeanSphincsPublicKey, lean_sphincs::Message, LeanSphincsSignature)>,
    blobs: Option<&lean_da::BlobMatrix>,
    output: OutputClaims,
    log_inv_rate: usize,
) -> Result<(AggregateClaims, AggregateProof, Stats), AggregateError> {
    aggregate_with_vault::<P>(
        children,
        raw_lean_xmss,
        raw_lean_sphincs,
        blobs,
        output,
        log_inv_rate,
        &[],
    )
}

/// Research build: one SoFi vault step a node proves, from the tree root `r_prev`.
///
/// When one of the node's children carries a chain of this step's vault that ends at this step's `R_prev`, the step
/// extends it: the guest checks that child's chain is this vault's and its last root is this step's `R_prev`, and
/// the node publishes that chain's first root. Otherwise the node's chain starts at this step, which must then make
/// the vault's generation 1.
pub struct VaultStep {
    pub witness: vault_step::reference::StepWitness,
    pub r_prev: [u8; 32],
}

/// Research build: one step of a device's economic register for the second program's economic slot, a payer's
/// transfer as `vault_step::econ::debit_step` accepts it, with the state it starts from.
pub struct EconomicStep<'a> {
    pub step: EconomicStepKind<'a>,
    pub position_prev: u64,
    pub root_prev: [u8; 32],
}

/// The kinds of step the program proves: a transfer the device pays, (research build) a faucet claim at any
/// position, or a credit of a peer's debit.
pub enum EconomicStepKind<'a> {
    Debit(vault_step::econ::DebitStep<'a>),
    Faucet(vault_step::econ::FaucetStep<'a>),
    Credit(vault_step::econ_program::CreditInputs<'a>),
    /// Research build: a token creation (`vault_step::econ::create_step_unsigned`), with its witness's bytes, which
    /// the creation program hashes.
    Create(vault_step::econ::CreateStep<'a>, &'a [u8]),
    /// Research build: a SoFi setup, market vault creation or escrow vault creation
    /// (`vault_step::econ::sofi_step_unsigned`), with its witness's bytes, which the SoFi program hashes.
    Sofi(vault_step::econ::SofiStep<'a>, &'a [u8]),
}

impl EconomicStepKind<'_> {
    fn network(&self) -> [u8; 32] {
        match self {
            Self::Debit(s) => s.claim.storage_set_id,
            Self::Faucet(s) => s.claim.storage_set_id,
            Self::Credit(c) => c.storage_set_id,
            Self::Create(s, _) => s.claim.storage_set_id,
            Self::Sofi(s, _) => s.claim.storage_set_id,
        }
    }
    fn genesis(&self) -> [u8; 32] {
        match self {
            Self::Debit(s) => s.claim.genesis,
            Self::Faucet(s) => s.claim.genesis,
            Self::Credit(c) => c.genesis,
            Self::Create(s, _) => s.claim.genesis,
            Self::Sofi(s, _) => s.claim.genesis,
        }
    }
    fn device(&self) -> [u8; 32] {
        match self {
            Self::Debit(s) => s.claim.device,
            Self::Faucet(s) => s.claim.device,
            Self::Credit(c) => c.device,
            Self::Create(s, _) => s.claim.device,
            Self::Sofi(s, _) => s.claim.device,
        }
    }
    fn manifest(&self) -> &vault_step::econ::Manifest {
        match self {
            Self::Debit(s) => &s.manifest,
            Self::Faucet(s) => &s.manifest,
            Self::Credit(c) => &c.manifest,
            Self::Create(s, _) => &s.manifest,
            Self::Sofi(s, _) => &s.manifest,
        }
    }
    fn root(&self) -> [u8; 32] {
        match self {
            Self::Debit(s) => s.witness.root,
            Self::Faucet(s) => s.witness.root,
            Self::Credit(c) => c.witness.root,
            Self::Create(s, _) => s.witness.root,
            Self::Sofi(s, _) => s.witness.root,
        }
    }
    fn operation_digest(&self) -> [u8; 32] {
        match self {
            Self::Debit(s) => s.successor.operation_digest,
            Self::Faucet(s) => s.successor.operation_digest,
            Self::Credit(c) => c.witness.operation_digest,
            Self::Create(s, _) => s.successor.operation_digest,
            Self::Sofi(s, _) => s.successor.operation_digest,
        }
    }
}

/// Research build: the merge for the second program's economic slot: the claim registered for one position of a
/// register. The node merges it with the child stated as that position's step, and states the carry. It takes no
/// storage evidence: which claim DSM accepted is the receiving endpoint's own reading of the head
/// (`vault_step::econ_final::head_accepted`).
pub struct EconomicMerge {
    /// The claim envelope, as registered.
    pub claim: Vec<u8>,
    /// The step's owed statement's other fields and its authority values, which the merge opens and lists.
    pub owed: vault_step::econ_final_program::Owed,
    /// The siblings of the step's position in the register's history before (`vault_step::history::Fixed`: 32 below
    /// 2^32, 64 from 2^32 on, `vault_step::history::height`): the merge writes the position's leaf, which must be
    /// empty under the step's history root, by them. Missing or wrong, the merge fails.
    pub history: Vec<[u8; 32]>,
}

/// Research build: a facts node for the second program's economic slot. It replays each facts child's list (the
/// child's index and its facts, at most two children), appends the facts of the evidence it holds, and states the
/// list. It verifies no signature of its own: each is verified in the leaf or segment holding its bytes.
#[derive(Clone)]
pub struct EconomicFacts {
    pub kids: Vec<(usize, Vec<[u8; 32]>)>,
    /// Research build: the authority evidence's fact, from the child that is the run of all its segments
    /// ([`EconomicWork::AuthoritySegment`], mark 10, from its first byte to its last): the evidence read as Core reads
    /// it, whatever its layout (`guests/auth_seg.py`), each walked object's signature verified in the segment holding
    /// its bytes (`crate::authority::prove`). Its fact is the first of the node's own.
    pub authority: Option<usize>,
    /// Successor evidence whose fact the node states after it: read as Core reads it, whatever its layout
    /// (`guests/succ_seg.py`), hashed to its address, its chain tip and operation digests computed in the program,
    /// its device's signature verified in it under the key over the digest given. At most one of `successor`,
    /// `credit_successor` and `faucet_successor` is given.
    pub successor: Option<(Vec<u8>, [u8; vault_step::spx::PK_BYTES], [u8; 32])>,
    /// Research build: a credit's own successor evidence (the payee's), opened as `successor` is, its fact the
    /// credit's: it names the evidence's embedded parent and, of its operation, the recipient device, the policy
    /// commit and the amount, what Core holds of a payee's own operation. At most one of the two is given.
    pub credit_successor: Option<(Vec<u8>, [u8; vault_step::spx::PK_BYTES], [u8; 32])>,
    /// A faucet claim's successor evidence (with its signer's key and signed digest), read by the same arm as
    /// `successor`: the operation the evidence carries decides which fact is stated.
    pub faucet_successor: Option<(Vec<u8>, [u8; vault_step::spx::PK_BYTES], [u8; 32])>,
    /// Research build: successor evidence read in more than one proof (`guests/succ_seg.py`, `EconomicSuccessorSegment`):
    /// the child that is the run of its segments. With the evidence given too (in `successor`, `credit_successor` or
    /// `faucet_successor`), this node reads the evidence's last segment, with its device's signature, and the child
    /// is the run of the segments before it; with no evidence given, the child is the run of all of them, and its
    /// end is the fact. The fact takes the successor's place in the list either way.
    pub successor_run: Option<SuccessorRun>,
    /// Research build: a faucet claimant's reserve release, its fact after the faucet successor's, from the child
    /// that is the run of all its segments ([`EconomicWork::ReleaseSegment`], mark 11, from its first byte to its
    /// last): the release read as Core reads it, whatever its layout (`guests/rel_seg.py`), each signature verified in
    /// the segment holding its bytes (`crate::release::prove`).
    pub release_run: Option<usize>,
    /// Research build: a credit's source, the child that is the payer's carry owing nothing; its fact after the
    /// release's.
    pub source: Option<usize>,
    /// Research build: a faucet claim's reserve fact F_res, from the child that is the reserve-lineage carry RC_n
    /// owing nothing (`vault_step::reserve::claim_fact`); its fact after the source's.
    pub reserve: Option<usize>,
}

/// Research build: the run of successor evidence's segments a facts node takes as a child ([`EconomicFacts::successor_run`]).
#[derive(Clone)]
pub struct SuccessorRun {
    pub child: usize,
    /// When the node reads the last segment itself: the evidence offsets the read was cut at, as the run's segments
    /// were (`vault_step::successor_seg_program::Plan::new`). Unread otherwise.
    pub cuts: Vec<u64>,
}

/// Research build: one segment of successor evidence in a node of its own (`vault_step::successor_seg_program`): the
/// read as Core reads the evidence over the segment's bytes, from the digest of the state the previous segment ended
/// at (or the evidence's start) to the digest of the state it ends at or, the last, with the device's signature
/// verified whole in it, the successor fact. The first segment has no child; every other extends the child that is
/// the run of the segments before it, and the node states the run from the evidence's first byte.
pub struct EconomicSuccessorSegment<'a> {
    pub evidence: &'a [u8],
    pub plan: &'a vault_step::successor_seg_program::Plan,
    pub index: usize,
    /// The register's authority key and the digest its device signed, read by the last segment alone.
    pub key: [u8; vault_step::spx::PK_BYTES],
    pub signed: [u8; 32],
    /// A credit's fact rather than a debit's, of a transfer: read by the last segment alone.
    pub credit: bool,
    /// The child that is the run of the segments before this one; none for the first.
    pub child: Option<usize>,
}

/// Research build: one segment of authority evidence in a node of its own (`vault_step::authority_seg_program`): the
/// read as Core reads the evidence over the segment's bytes, under the walk the plan names, from the digest of the
/// state the previous segment ended at (or the evidence's start) to the digest of the state it ends at or, the last,
/// the authority fact. The first segment has no child; any other extends the child that is the run of the segments
/// before it, or stands alone (no child), stating its range from the state it starts at, for a join
/// ([`EconomicWork::AuthorityJoin`]) to put after the run before it.
pub struct EconomicAuthoritySegment<'a> {
    pub evidence: &'a [u8],
    pub plan: &'a vault_step::authority_seg_program::Plan,
    pub index: usize,
    /// The authority fact the last segment states (`vault_step::authority_seg_program::Resolved::fact`).
    pub fact: [u8; 32],
    /// The child that is the run of the segments before this one; none for the first, or for one standing alone.
    pub child: Option<usize>,
}

/// Research build: one segment of a faucet claimant's reserve release in a node of its own
/// (`vault_step::release_seg_program`): the read as Core reads the release over the segment's bytes, from the digest
/// of the state the previous segment ended at (or the release's start) to the digest of the state it ends at or, the
/// last, the release fact. The first segment has no child; any other extends the child that is the run of the
/// segments before it, or stands alone (no child), for a join ([`EconomicWork::ReleaseJoin`]) to put after the run
/// before it.
pub struct EconomicReleaseSegment<'a> {
    pub envelope: &'a [u8],
    pub plan: &'a vault_step::release_seg_program::Plan,
    pub index: usize,
    /// The release fact the last segment states (`vault_step::release_seg_program::Resolved::fact`).
    pub fact: [u8; 32],
    /// The child that is the run of the segments before this one; none for the first, or for one standing alone.
    pub child: Option<usize>,
}

/// Research build: a discharge node: the carry among its children, whose owed list is the list its facts child
/// states, owing nothing.
pub struct EconomicDischarge {
    pub carry: usize,
    pub facts: usize,
}

/// Research build: the reserve step RS_n (`vault_step::reserve::reserve_step`, `guests/econ_final.py` `rs_step`):
/// release n, whose fact the facts child states as its whole list, extending the child that is RC_{n-1} owing nothing,
/// or R_0 at n = 1 (`parent` none). It states the reserve-lineage carry of generation n owing its release's entry's
/// authority fact; a discharge with the authority leaf over the entry's evidence makes it RC_n.
pub struct EconomicReserveStep {
    pub parent: Option<usize>,
    pub facts: usize,
    /// The release fact's values, as the release leaf states them (`vault_step::reserve::release_read`).
    pub release: vault_step::facts::Release,
    /// The entry's authority values the authority leaf over its evidence states.
    pub authority: vault_step::reserve::EntryAuthority,
    /// The 32 siblings of leaf n in the lineage's history before (`vault_step::history::Fixed` over the carries'
    /// entries).
    pub history: Vec<[u8; 32]>,
}

/// Research build: the second program's economic work other than a step.
#[derive(Clone, Copy)]
pub enum EconomicWork<'a> {
    Merge(&'a EconomicMerge),
    Facts(&'a EconomicFacts),
    Discharge(&'a EconomicDischarge),
    SuccessorSegment(&'a EconomicSuccessorSegment<'a>),
    ReserveStep(&'a EconomicReserveStep),
    /// Research build: a segment of authority evidence (`guests/auth_seg.py`): mark 10.
    AuthoritySegment(&'a EconomicAuthoritySegment<'a>),
    /// Research build: the range of authority evidence's read two children state (mark 10), the first (`.0`) not
    /// ended, ending where the second (`.1`), not at the evidence's start, starts: from the first's start to the
    /// second's end. It reads nothing.
    AuthorityJoin(usize, usize),
    /// Research build: a segment of a reserve release (`guests/rel_seg.py`): mark 11.
    ReleaseSegment(&'a EconomicReleaseSegment<'a>),
    /// Research build: the range of a reserve release's read two children state (mark 11), as
    /// [`EconomicWork::AuthorityJoin`]. It reads nothing.
    ReleaseJoin(usize, usize),
}

/// [`aggregate`], and, with `vault`, the vault steps proven in the same node (research build): at most
/// [`claims::VAULT_SLOTS`], a route's one step in each of its vaults, each extending its own vault's chain. The node
/// publishes one chain a step, in the steps' order.
pub fn aggregate_with_vault<P: Prover>(
    children: &[(AggregateClaims, AggregateProof)],
    raw_lean_xmss: Vec<(LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature)>,
    raw_lean_sphincs: Vec<(LeanSphincsPublicKey, lean_sphincs::Message, LeanSphincsSignature)>,
    blobs: Option<&lean_da::BlobMatrix>,
    output: OutputClaims,
    log_inv_rate: usize,
    vault: &[VaultStep],
) -> Result<(AggregateClaims, AggregateProof, Stats), AggregateError> {
    let economic = vec![None; children.len()];
    let (claims, proof, stats) = aggregate_node::<P>(
        GuestVersion::V1,
        children,
        &economic,
        raw_lean_xmss,
        raw_lean_sphincs,
        blobs,
        output,
        log_inv_rate,
        vault,
        None,
        None,
        None,
    )?;
    Ok((claims.claims, proof, stats))
}

/// Research build: [`aggregate_with_vault`] on the second program, whose statement carries one economic statement
/// after its vault chains. Its children are proofs of the second program, each with its claims.
///
/// With `economic_step`, the node proves that step in its economic slot: the first from the activation root, or one
/// extending the carry among the children that ends where the step starts; without it, the node states none.
#[allow(clippy::too_many_arguments)]
pub fn aggregate_economic<P: Prover>(
    children: &[(EconomicClaims, AggregateProof)],
    raw_lean_xmss: Vec<(LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature)>,
    raw_lean_sphincs: Vec<(LeanSphincsPublicKey, lean_sphincs::Message, LeanSphincsSignature)>,
    blobs: Option<&lean_da::BlobMatrix>,
    output: OutputClaims,
    log_inv_rate: usize,
    vault: &[VaultStep],
    economic_step: Option<&EconomicStep<'_>>,
) -> Result<(EconomicClaims, AggregateProof, Stats), AggregateError> {
    let (first, economic): (Vec<_>, Vec<_>) = children
        .iter()
        .map(|(claims, proof)| ((claims.claims.clone(), proof.clone()), claims.economic))
        .unzip();
    aggregate_node::<P>(
        GuestVersion::V2,
        &first,
        &economic,
        raw_lean_xmss,
        raw_lean_sphincs,
        blobs,
        output,
        log_inv_rate,
        vault,
        economic_step,
        None,
        None,
    )
}

/// Research build: a node of the second program that merges its child stated as a step with the claim Final at that
/// step's position, and states the carry ([`EconomicMerge`]).
pub fn aggregate_economic_merge<P: Prover>(
    children: &[(EconomicClaims, AggregateProof)],
    log_inv_rate: usize,
    merge: &EconomicMerge,
) -> Result<(EconomicClaims, AggregateProof, Stats), AggregateError> {
    aggregate_economic_work::<P>(children, log_inv_rate, EconomicWork::Merge(merge))
}

/// Research build: a node of the second program doing one piece of [`EconomicWork`].
pub fn aggregate_economic_work<P: Prover>(
    children: &[(EconomicClaims, AggregateProof)],
    log_inv_rate: usize,
    work: EconomicWork<'_>,
) -> Result<(EconomicClaims, AggregateProof, Stats), AggregateError> {
    let (first, economic): (Vec<_>, Vec<_>) = children
        .iter()
        .map(|(claims, proof)| ((claims.claims.clone(), proof.clone()), claims.economic))
        .unzip();
    aggregate_node::<P>(
        GuestVersion::V2,
        &first,
        &economic,
        vec![],
        vec![],
        None,
        OutputClaims::All,
        log_inv_rate,
        &[],
        None,
        Some(work),
        None,
    )
}

/// Research build: a node of the third program (SoFi conditional positions) doing one piece of SoFi work
/// (`crate::sofi`). Its children are proofs of the third program, each with its claims.
pub(crate) fn aggregate_sofi<P: Prover>(
    children: &[(EconomicClaims, AggregateProof)],
    work: super::sofi::SofiWork<'_>,
) -> Result<(EconomicClaims, AggregateProof, Stats), AggregateError> {
    let (first, economic): (Vec<_>, Vec<_>) = children
        .iter()
        .map(|(claims, proof)| ((claims.claims.clone(), proof.clone()), claims.economic))
        .unzip();
    aggregate_node::<P>(
        GuestVersion::V3,
        &first,
        &economic,
        vec![],
        vec![],
        None,
        OutputClaims::All,
        MIN_LOG_INV_RATE,
        &[],
        None,
        None,
        Some(&work),
    )
}

/// One node of the program of `version`. `child_economic` is each child's economic statement, in the children's order:
/// none of them under the first program, whose statement has no cell for one.
#[allow(clippy::too_many_arguments)]
fn aggregate_node<P: Prover>(
    version: GuestVersion,
    children: &[(AggregateClaims, AggregateProof)],
    child_economic: &[Option<EconomicStatement>],
    mut raw_lean_xmss: Vec<(LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature)>,
    mut raw_lean_sphincs: Vec<(LeanSphincsPublicKey, lean_sphincs::Message, LeanSphincsSignature)>,
    blobs: Option<&lean_da::BlobMatrix>,
    output: OutputClaims,
    log_inv_rate: usize,
    vault: &[VaultStep],
    economic_step: Option<&EconomicStep<'_>>,
    economic_work: Option<EconomicWork<'_>>,
    sofi: Option<&super::sofi::SofiWork<'_>>,
) -> Result<(EconomicClaims, AggregateProof, Stats), AggregateError> {
    let economic_merge = match economic_work {
        Some(EconomicWork::Merge(merge)) => Some(merge),
        _ => None,
    };
    assert_eq!(children.len(), child_economic.len());
    assert!(version == GuestVersion::V2 || economic_work.is_none());
    assert!(economic_step.is_none() || economic_work.is_none());
    assert!(version == GuestVersion::V2 || economic_step.is_none());
    // A proof whose deferred point is not this program's length is no child of it. Both programs are now 2^19
    // instructions, so this does not tell them apart: the Fiat-Shamir seed and the bytecode in the statement do.
    if children
        .iter()
        .any(|(_, proof)| proof.bytecode_point.len() != super::deferred::bytecode_vars(version))
    {
        return Err(AggregateError::InvalidChild);
    }
    assert!(version != GuestVersion::V1 || child_economic.iter().all(Option::is_none));
    // Each child is a proof of this program or (econ-cross) of the other economic program.
    let program_of = |i: usize| children[i].1.program;
    #[cfg(feature = "econ-cross")]
    let cross_on = super::cross::on(version);
    #[cfg(not(feature = "econ-cross"))]
    let cross_on = false;
    let is_cross = |i: usize| program_of(i) != version;
    #[cfg(feature = "econ-cross")]
    if children.iter().any(|(_, p)| {
        p.program != version && (!cross_on || p.program != super::cross::other(version))
            || p.cross_point.len() != super::proof::cross_vars(p.program)
    }) {
        return Err(AggregateError::InvalidChild);
    }
    if !cross_on && (0..children.len()).any(is_cross) {
        return Err(AggregateError::InvalidChild);
    }
    // The third program does SoFi work and nothing else; no other program does any.
    assert_eq!(version == GuestVersion::V3, sofi.is_some());
    // Two proofs at once would share the pool and hold both proofs' memory.
    static PROVING: Mutex<()> = Mutex::new(());
    let _proving = PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    let declare = match output {
        OutputClaims::All => None,
        OutputClaims::Only(claims) => Some(claims),
    };
    // Proving checks the rate too, but only after the witness is built.
    if !(MIN_LOG_INV_RATE..=super::placeholders::max_log_inv_rate(version)).contains(&log_inv_rate) {
        return Err(AggregateError::InvalidInput("log_inv_rate out of range"));
    }
    if children.len() > MAX_RECURSIONS {
        return Err(AggregateError::InvalidInput("more than MAX_RECURSIONS children"));
    }
    if vault.len() > claims::VAULT_SLOTS {
        return Err(AggregateError::InvalidInput(
            "more vault steps than a statement has slots",
        ));
    }
    // The published root and the guest's slot for it: a child's, or `children.len()` for the node's own, its blobs'
    // or none.
    let own = children.len();
    let (da_pick, da_root) = match (blobs, declare.map(|claims| claims.da_commitment)) {
        (Some(matrix), declared) => {
            let root = Some(matrix.commitment());
            if declared.is_some_and(|declared| declared != root) {
                return Err(AggregateError::InvalidInput("a node with blobs publishes their root"));
            }
            (own, root)
        }
        (None, None) => children
            .iter()
            .position(|(claims, _)| claims.da_commitment.is_some())
            .map_or((own, None), |i| (i, children[i].0.da_commitment)),
        (None, Some(None)) => (own, None),
        (None, Some(root)) => children
            .iter()
            .position(|(claims, _)| claims.da_commitment == root)
            .map(|i| (i, root))
            .ok_or(AggregateError::InvalidInput("the requested DA root is not a child's"))?,
    };

    // The request's checks, on the claim lists alone, before any costly work.
    if !children.iter().all(|(claims, _)| is_sorted(claims)) {
        return Err(AggregateError::InvalidChild);
    }
    let raw_lean_xmss_claims = sorted_claims(&mut raw_lean_xmss);
    let raw_lean_sphincs_claims = sorted_claims(&mut raw_lean_sphincs);
    let cover = plan_coverage(&raw_lean_xmss_claims, &raw_lean_sphincs_claims, children, declare)?;
    if cover.lean_xmss.signers.is_empty()
        && cover.lean_sphincs.signers.is_empty()
        && da_root.is_none()
        && vault.is_empty()
        && economic_step.is_none()
        && economic_work.is_none()
        && sofi.is_none()
    {
        return Err(AggregateError::InvalidInput("nothing to publish"));
    }

    // Nothing here verifies a child (see `AGENTS.md`): the replay reads out of its proof the summary `gen_verify`
    // builds the guest's witness from, and fails only on a proof it cannot walk.
    let _span = tracing::info_span!("Replay children").entered();
    let carried_points: Vec<Vec<F128>> = children.iter().map(|(_, proof)| proof.bytecode_point.clone()).collect();
    // Each child's sums over the bytecode of the program it is a proof of.
    let sums_of = |of: &dyn Fn(usize) -> GuestVersion, points: &[Vec<F128>]| -> Vec<Vec<F128>> {
        points
            .iter()
            .enumerate()
            .map(|(i, point)| bytecode_sums::<P>(of(i), std::slice::from_ref(point)).remove(0))
            .collect()
    };
    let carried_sums = if cross_on {
        sums_of(&program_of, &carried_points)
    } else {
        bytecode_sums::<P>(version, &carried_points)
    };
    let carried_matrix: Vec<DeferredMatrixClaim> = P::map_collect(children.len(), |i| {
        DeferredMatrixClaim::recompute(children[i].1.matrix_point.clone())
    });
    // Measurement only (econ-cross): each child's claim on the other bytecode of its own program's pair, with sums.
    #[cfg(feature = "econ-cross")]
    let cross_claims: Vec<(DeferredBytecodeClaim, Vec<F128>)> = if cross_on {
        let other_of = |i: usize| super::cross::other(program_of(i));
        let points: Vec<Vec<F128>> = children.iter().map(|(_, proof)| proof.cross_point.clone()).collect();
        let sums = sums_of(&other_of, &points);
        points.into_iter().zip(sums).map(|(point, sums)| (DeferredBytecodeClaim::from_sums(point, &sums), sums)).collect()
    } else {
        vec![]
    };
    #[cfg(not(feature = "econ-cross"))]
    let cross_claims: Vec<(DeferredBytecodeClaim, Vec<F128>)> = vec![];
    let carried: Vec<DeferredClaim> = carried_points
        .into_iter()
        .zip(&carried_sums)
        .zip(carried_matrix)
        .enumerate()
        .map(|(i, ((point, sums), matrix))| DeferredClaim {
            bytecode: DeferredBytecodeClaim::from_sums(point, sums),
            matrix,
            cross: cross_claims.get(i).map(|(c, _)| c.clone()),
        })
        .collect();
    let public_inputs: Vec<[F128; 2]> = children
        .iter()
        .zip(&carried)
        .zip(child_economic)
        .enumerate()
        .map(|(i, (((claims, _), defer), economic))| statement_digest(program_of(i), claims, economic.as_ref(), defer))
        .collect();
    // One single-threaded replay per worker: nothing inside dispatches.
    let summaries = P::map_collect(children.len(), |i| {
        let pi = public_input_bytes(&public_inputs[i]);
        verifier::replay_unchecked(guest_of(program_of(i)).bytecode(), &pi, &children[i].1.proof)
    });
    let summaries: Vec<verifier::Summary> = summaries
        .into_iter()
        .collect::<Result<_, _>>()
        .map_err(|_| AggregateError::InvalidChild)?;
    drop(_span);

    let _span = tracing::info_span!("Build witness").entered();
    let mut hints = Hints::default();
    hints.push(
        "meta",
        vec![
            count(cover.lean_xmss.signers.len()),
            count(cover.lean_xmss.dups.len()),
            count(raw_lean_xmss.len()),
            count(cover.lean_sphincs.signers.len()),
            count(cover.lean_sphincs.dups.len()),
            count(raw_lean_sphincs.len()),
            count(children.len()),
            count(usize::from(blobs.is_some())),
        ],
    );
    hints.push("fs_seed", fs_seed(version).to_vec());
    // Measurement only (econ-cross): the other program's seed; whether the other batch runs (a child of the other
    // program, or a child whose other claim is not the all-zeros point's); the all-zeros claim's value.
    #[cfg(feature = "econ-cross")]
    let x_on = cross_on
        && (0..children.len()).any(|i| is_cross(i) || cross_claims[i].0.bytecode_point.iter().any(|x| *x != F128::ZERO));
    #[cfg(feature = "econ-cross")]
    if cross_on {
        let other = super::cross::other(version);
        hints.push("fs_xseed", fs_seed(super::cross::xseed_of(other)).to_vec());
        hints.push("x_on", vec![F128::from(u128::from(x_on && !super::cross::x_forced_off()))]);
        hints.push("x_val", vec![DeferredBytecodeClaim::leaf(other).bytecode_value]);
    }
    // Both lists in the guest's order, leanXMSS first: each one's split, its declared claims, then its duplicates.
    let lean_xmss_cells: Vec<[F128; 4]> = cover.lean_xmss.signers.iter().map(lean_xmss_claim_cells).collect();
    let lean_sphincs_cells: Vec<[F128; 4]> = cover
        .lean_sphincs
        .signers
        .iter()
        .map(lean_sphincs_claim_cells)
        .collect();
    for cells in [&lean_xmss_cells, &lean_sphincs_cells] {
        if !cells.is_empty() {
            hints.push("signers_split", list_split(cells.len()));
        }
        for claim in cells {
            hints.push("claims", claim.to_vec());
        }
    }
    let dups = cover.lean_xmss.dups.iter().map(lean_xmss_claim_cells);
    for claim in dups.chain(cover.lean_sphincs.dups.iter().map(lean_sphincs_claim_cells)) {
        hints.push("dup_claims", claim.to_vec());
    }
    // Each slot is hinted as an offset into its scheme's region, which is how one range check keeps a scheme's
    // writers off the other's claims.
    let raw = [
        (
            "raw_index",
            &cover.lean_xmss.raw,
            P::map_collect(raw_lean_xmss.len(), |i| {
                let (pk, message, sig) = &raw_lean_xmss[i];
                lean_xmss_hints(pk, sig, message)
            }),
        ),
        (
            "sp_raw_index",
            &cover.lean_sphincs.raw,
            P::map_collect(raw_lean_sphincs.len(), |i| {
                let (pk, message, sig) = &raw_lean_sphincs[i];
                lean_sphincs_hints(pk, sig, message)
            }),
        ),
    ];
    for (name, offsets, signatures) in raw {
        for (&offset, signature) in offsets.iter().zip(signatures) {
            hints.push(name, vec![count(offset)]);
            hints.extend(signature?);
        }
    }

    // Each child's fresh claim, the one its verification raises.
    let fresh_points: Vec<Vec<F128>> = summaries
        .iter()
        .map(|summary| summary.bytecode_point.iter().copied().map(from_scalar).collect())
        .collect();
    let fresh_sums = if cross_on {
        sums_of(&program_of, &fresh_points)
    } else {
        bytecode_sums::<P>(version, &fresh_points)
    };
    let kbc = guest_of(version).prog.len().trailing_zeros() as usize;
    // Each child's witness is its own, one child per worker: nothing inside dispatches.
    let verified = P::map_collect(children.len(), |i| gen_verify(kbc, &children[i].1.proof, &summaries[i]));
    for (i, ((claims, _), verified)) in children.iter().zip(verified).enumerate() {
        hints.push(
            "child_meta",
            vec![count(claims.lean_xmss.len()), count(claims.lean_sphincs.len())],
        );
        for offsets in [&cover.lean_xmss.children[i], &cover.lean_sphincs.children[i]] {
            if offsets.is_empty() {
                continue;
            }
            hints.push("signers_split", list_split(offsets.len()));
            // Strictly increasing slots go as gaps (`child_claim_list_mono`).
            if offsets.is_sorted_by(|a, b| a < b) {
                hints.push("child_mono", vec![count(1)]);
                let mut next = 0;
                for &offset in offsets {
                    hints.push("child_claim_gap", vec![count(offset - next)]);
                    next = offset + 1;
                }
            } else {
                hints.push("child_mono", vec![count(0)]);
                for &offset in offsets {
                    hints.push("child_claim_index", vec![count(offset)]);
                }
            }
        }
        let mut defer_cells = carried[i].cells();
        if let Some(x) = &carried[i].cross {
            defer_cells.extend(x.cells());
            #[cfg(feature = "econ-cross")]
            if super::cross::forged_child_cross(i) {
                let at = defer_cells.len() - x.cells().len();
                defer_cells[at] += F128::ONE;
            }
            #[cfg(feature = "econ-cross")]
            hints.push("child_x", vec![F128::from(u128::from(super::cross::forged_child_x(i, is_cross(i))))]);
        }
        hints.push("child_defer", defer_cells);
        // The lincheck's matrix part, which the guest's `verify_flock` takes as advice and defers.
        hints.push("flock_matrix", vec![from_scalar(summaries[i].flock.matrix)]);
        let child_da = verifier::da::digest(claims.da_commitment);
        hints.push("child_da", hash_to_scalars(&child_da).to_vec());
        hints.push(
            "child_vault",
            slot_cells(version, &claims.vaults, child_economic[i].as_ref()),
        );
        hints.extend(verified?);
    }
    drop(_span);

    let defer = if children.is_empty() {
        let leaf = DeferredClaim::leaf(version);
        hints.push(
            "leaf_defer",
            vec![leaf.bytecode.bytecode_value, leaf.matrix.a, leaf.matrix.b],
        );
        leaf
    } else if cross_on {
        #[cfg(feature = "econ-cross")]
        {
            let _span = tracing::info_span!("Batch deferred claims").entered();
            let kids: Vec<super::deferred::CrossChild> = (0..children.len())
                .map(|i| super::deferred::CrossChild {
                    cross: is_cross(i),
                    fresh: (DeferredBytecodeClaim::from_sums(fresh_points[i].clone(), &fresh_sums[i]), fresh_sums[i].clone()),
                    own: (carried[i].bytecode.clone(), carried_sums[i].clone()),
                    other: cross_claims[i].clone(),
                })
                .collect();
            let carried_matrix: Vec<DeferredMatrixClaim> = carried.iter().map(|c| c.matrix.clone()).collect();
            let fresh_flock: Vec<FreshFlockClaim> = summaries.iter().map(|s| FreshFlockClaim::of(&s.flock)).collect();
            let (batch_hints, reduced) = super::deferred::aggregate_deferred_claims_cross::<P>(
                version,
                &public_inputs,
                &kids,
                &fresh_flock,
                &carried_matrix,
                x_on,
            );
            hints.extend(batch_hints);
            reduced
        }
        #[cfg(not(feature = "econ-cross"))]
        unreachable!("econ-cross is off")
    } else {
        let _span = tracing::info_span!("Batch deferred claims").entered();
        // Each child's fresh claim, then its carried one: the batch's order.
        let fresh = (fresh_points.into_iter().zip(&fresh_sums))
            .map(|(point, sums)| DeferredBytecodeClaim::from_sums(point, sums));
        let carried_matrix: Vec<DeferredMatrixClaim> = carried.iter().map(|c| c.matrix.clone()).collect();
        let claims: Vec<_> = fresh
            .zip(carried)
            .flat_map(|(fresh, carried)| [fresh, carried.bytecode])
            .collect();
        let sums = fresh_sums
            .into_iter()
            .zip(carried_sums)
            .flat_map(|(fresh, carried)| [fresh, carried]);
        let fresh_flock: Vec<FreshFlockClaim> = summaries.iter().map(|s| FreshFlockClaim::of(&s.flock)).collect();
        let (batch_hints, reduced) = aggregate_deferred_claims::<P>(
            version,
            &public_inputs,
            &claims,
            sums.collect(),
            &fresh_flock,
            &carried_matrix,
        );
        hints.extend(batch_hints);
        reduced
    };

    if let Some(matrix) = blobs {
        let commitment = matrix.commitment();
        hints.push(
            "da_challenge",
            vec![from_scalar(verifier::da::membership_challenge(&commitment))],
        );
        hints.push("da_n_blobs", vec![count(matrix.n_blobs())]);
        // Padding rows are constants the guest bakes, so only the real rows' symbols ride the stream, blob by blob.
        for i in 0..matrix.n_blobs() {
            for j in 0..CELLS_PER_ROW {
                let cell = matrix.cell(i, j).expect("a cell of a blob below n_blobs");
                hints.push("da_symbols", cell.iter().map(|&w| F128::from(w)).collect());
            }
        }
    }
    hints.push("da_pick", vec![count(da_pick)]);
    // Research build: the vault steps, one slot each in their order, each extending the chain of its vault that one
    // of the children carries to the step's parent root.
    let bit = |b: bool| F128::from(u128::from(b));
    hints.push(
        "vs_on",
        (0..claims::VAULT_SLOTS).map(|slot| bit(slot < vault.len())).collect(),
    );
    let mut vault_chains = Vec::with_capacity(vault.len());
    for VaultStep { witness, r_prev } in vault {
        let public = vault_step::reference::step(witness, r_prev).map_err(AggregateError::InvalidInput)?;
        let (streams, _) = vault_step::program::hints(witness, r_prev, &public);
        for (name, entries) in streams {
            for entry in entries {
                hints.push(&name, entry);
            }
        }
        // The chain the step extends: a child's, of this vault, that ends where the step starts. The child and the
        // slot of its statement the chain is in.
        let prev = children.iter().enumerate().find_map(|(child, (claims, proof))| {
            let slot = claims
                .vaults
                .iter()
                .position(|chain| chain.vault_id == public.vault_id && chain.r_last == public.r_prev)?;
            let commitment = proof.commitment_of(version, claims, child_economic[child].as_ref());
            Some((child, slot, claims.vaults[slot], commitment))
        });
        #[cfg(test)]
        let prev = match super::hints::EXTENDS.take() {
            Some((child, slot)) => {
                let (claims, proof) = &children[child];
                // A slot that holds no chain is zeros in the child's statement.
                let chain = claims.vaults.get(slot).copied().unwrap_or_default();
                let commitment = proof.commitment_of(version, claims, child_economic[child].as_ref());
                Some((child, slot, chain, commitment))
            }
            None => prev,
        };
        // A chain starts at the vault's origin: the step that extends no proof makes generation 1.
        if prev.is_none() && public.generation != 1 {
            return Err(AggregateError::InvalidInput(
                "a vault chain starts at the vault's generation 0",
            ));
        }
        hints.push("vs_chained", vec![bit(prev.is_some())]);
        if let Some((child, slot, _, _)) = prev {
            hints.push("vs_extends", vec![count(child), count(slot)]);
        }
        vault_chains.push(claims::VaultChain {
            vault_id: public.vault_id,
            r_first: prev.map_or(public.r_prev, |(_, _, chain, _)| chain.r_first),
            r_last: public.r_next,
            generation: public.generation,
            external_commitment: public.external_commitment,
            attempt_key: public.attempt_key,
            op_digest: public.op_digest,
            // The commitment of the proof this step extends: the statement the guest rebuilds for that child and
            // verifies it against. A step that extends no proof extends the root its chain starts at, and names
            // that root.
            parent: prev.map_or(public.r_prev, |(_, _, _, commitment)| commitment),
        });
    }

    let mut economic = None;
    // Measurement only (econ-unify): which of the unified program's slots this node runs.
    #[cfg(feature = "econ-unify")]
    if version != GuestVersion::V1 {
        hints.push("u_sofi", vec![bit(sofi.is_some())]);
    }
    // Research build: the economic step (DSM Amendment A46, not in force). The first step, from the activation root
    // at position 0, names A46's `c_0`; every other extends the carry one of the children is, of the same register at
    // the step's position and root before, whatever its authority. A step is never a parent: the program reads
    // the child's mark and takes only a carry's. Without such a child the run is refused.
    if version == GuestVersion::V2 {
        hints.push("ec_on", vec![bit(economic_step.is_some())]);
        hints.push("ec_merge", vec![bit(economic_merge.is_some())]);
        hints.push("ec_facts", vec![bit(matches!(economic_work, Some(EconomicWork::Facts(_))))]);
        hints.push("ec_discharge", vec![bit(matches!(economic_work, Some(EconomicWork::Discharge(_))))]);
        hints.push("ec_sseg", vec![bit(matches!(economic_work, Some(EconomicWork::SuccessorSegment(_))))]);
        hints.push("ec_rstep", vec![bit(matches!(economic_work, Some(EconomicWork::ReserveStep(_))))]);
        hints.push(
            "ec_aseg",
            vec![bit(matches!(
                economic_work,
                Some(
                    EconomicWork::AuthoritySegment(_)
                        | EconomicWork::AuthorityJoin(..)
                        | EconomicWork::ReleaseSegment(_)
                        | EconomicWork::ReleaseJoin(..)
                )
            ))],
        );
        #[cfg(feature = "bound-pad")]
        {
            let pad = std::env::var("DBG_PAD")
                .expect("bound-pad: DBG_PAD=blake3,set,xor,mul blocks of 64, and optionally single BLAKE3s");
            let mut blocks: Vec<F128> = pad
                .split(',')
                .map(|n| F128::from(primitives::field::g_pow(n.parse::<usize>().expect("a block count"))))
                .collect();
            assert!(matches!(blocks.len(), 4 | 5), "DBG_PAD names four block counts, and optionally single BLAKE3s");
            blocks.resize(5, F128::ONE);
            hints.push("dbg_pad", blocks);
        }
    }
    // Research build: the third program's SoFi slot (`crate::sofi`, `guest.rs` `SOFI_SLOT`).
    if let Some(work) = sofi {
        economic = Some(super::sofi::hints(work, child_economic, &mut |name, entry| hints.push(name, entry))?);
    }
    // Research build: a segment of successor evidence, the first with no child, any other extending the run before
    // it. What the node states of the child's run (where it starts, whether from the evidence's first byte) is the
    // child's own statement, which the program reads from the cells it verified the child against.
    if let Some(EconomicWork::SuccessorSegment(seg)) = economic_work {
        use vault_step::successor_seg_program as sp;
        let plan = seg.plan;
        if seg.index >= plan.segments.len() {
            return Err(AggregateError::InvalidInput("a segment the plan does not have"));
        }
        if plan.segments.len() == 1 {
            if plan.segments[0].from.policy_mode() {
                // Research build: an anchored policy's lone segment, held to the budget the planner holds each of
                // a policy's segments to (`planned_policy_cuts`).
                if sp::hashed(seg.evidence, plan)[0] > sp::BUDGET.middle {
                    return Err(AggregateError::InvalidInput("an anchored policy past a segment's budget is cut"));
                }
            } else {
                whole_read_fits(seg.evidence, plan)?;
            }
        }
        let signer = sp::Signer { key: &seg.key, signed: &seg.signed, credit: seg.credit };
        let mut w = sp::Streams::default();
        plan.hints(seg.evidence, seg.index, &signer, &mut w);
        for (name, entries) in w.into_entries() {
            for entry in entries {
                hints.push(&name, entry);
            }
        }
        let (own_from, to) = plan.digests(seg.evidence, seg.index, &signer);
        let mut flags = [0u8; 32];
        let from = match (seg.index, seg.child) {
            (0, None) => {
                flags[0] = 1;
                own_from
            }
            (0, Some(_)) => return Err(AggregateError::InvalidInput("the evidence's first segment extends no run")),
            (_, None) => return Err(AggregateError::InvalidInput("a segment after the first extends the run before it")),
            (_, Some(child)) => {
                let run = child_economic
                    .get(child)
                    .copied()
                    .flatten()
                    .ok_or(AggregateError::InvalidInput("a segment extends a child with an economic statement"))?;
                hints.push("sg_extends", vec![count(child)]);
                flags[0] = run.device[0];
                run.network
            }
        };
        flags[16] = u8::from(seg.index + 1 == plan.segments.len());
        economic = Some(EconomicStatement {
            kind: EconomicKind::Successor,
            network: from,
            genesis: to,
            device: flags,
            ..EconomicStatement::default()
        });
    }
    // Research build: a segment of authority evidence, as a successor segment: the first with no child, any other
    // extending the run before it, whose statement the program reads from the cells it verified the child against.
    if let Some(EconomicWork::AuthoritySegment(seg)) = economic_work {
        let plan = seg.plan;
        if seg.index >= plan.segments.len() {
            return Err(AggregateError::InvalidInput("a segment the plan does not have"));
        }
        let mut w = vault_step::authority_seg_program::Streams::default();
        plan.hints(seg.evidence, seg.index, &mut w);
        for (name, entries) in w.into_entries() {
            for entry in entries {
                hints.push(&name, entry);
            }
        }
        hints.push("ag_rel", vec![bit(false)]);
        hints.push("ag_join", vec![bit(false)]);
        let (own_from, to) = plan.digests(seg.index, &seg.fact);
        let mut flags = [0u8; 32];
        let from = match (seg.index, seg.child) {
            (0, None) => {
                flags[0] = 1;
                own_from
            }
            (0, Some(_)) => return Err(AggregateError::InvalidInput("the evidence's first segment extends no run")),
            (_, None) => {
                hints.push("ag_alone", vec![bit(true)]);
                own_from
            }
            (_, Some(child)) => {
                hints.push("ag_alone", vec![bit(false)]);
                let run = child_economic
                    .get(child)
                    .copied()
                    .flatten()
                    .ok_or(AggregateError::InvalidInput("a segment extends a child with an economic statement"))?;
                hints.push("ag_extends", vec![count(child)]);
                flags[0] = run.device[0];
                run.network
            }
        };
        flags[16] = u8::from(seg.index + 1 == plan.segments.len());
        economic = Some(EconomicStatement {
            kind: EconomicKind::AuthoritySegment,
            network: from,
            genesis: to,
            device: flags,
            ..EconomicStatement::default()
        });
    }
    // Research build: a join of two ranges of authority evidence's read, reading nothing.
    if let Some(EconomicWork::AuthorityJoin(left, right)) = economic_work {
        let side = |i: usize| {
            child_economic
                .get(i)
                .copied()
                .flatten()
                .filter(|s| s.kind == EconomicKind::AuthoritySegment)
                .ok_or(AggregateError::InvalidInput("a join takes two children stating ranges of authority evidence"))
        };
        let (l, r) = (side(left)?, side(right)?);
        if l.device[16] != 0 || r.device[0] != 0 || l.genesis != r.network {
            return Err(AggregateError::InvalidInput("a join takes a range not ended and the range from where it ends"));
        }
        hints.push("ag_rel", vec![bit(false)]);
        hints.push("ag_join", vec![bit(true)]);
        hints.push("ag_left", vec![count(left)]);
        hints.push("ag_right", vec![count(right)]);
        let mut flags = [0u8; 32];
        flags[0] = l.device[0];
        flags[16] = r.device[16];
        economic = Some(EconomicStatement {
            kind: EconomicKind::AuthoritySegment,
            network: l.network,
            genesis: r.genesis,
            device: flags,
            ..EconomicStatement::default()
        });
    }
    // Research build: a segment of a reserve release, as an authority segment: the first with no child, any other
    // extending the run before it or standing alone, whose statement the program reads from the cells it verified the
    // child against.
    if let Some(EconomicWork::ReleaseSegment(seg)) = economic_work {
        let plan = seg.plan;
        if seg.index >= plan.segments.len() {
            return Err(AggregateError::InvalidInput("a segment the plan does not have"));
        }
        let mut w = vault_step::release_seg_program::Streams::default();
        plan.hints(seg.envelope, seg.index, &mut w);
        for (name, entries) in w.into_entries() {
            for entry in entries {
                hints.push(&name, entry);
            }
        }
        hints.push("ag_rel", vec![bit(true)]);
        hints.push("ag_join", vec![bit(false)]);
        let (own_from, to) = plan.digests(seg.index, &seg.fact);
        let mut flags = [0u8; 32];
        let from = match (seg.index, seg.child) {
            (0, None) => {
                flags[0] = 1;
                own_from
            }
            (0, Some(_)) => return Err(AggregateError::InvalidInput("the release's first segment extends no run")),
            (_, None) => {
                hints.push("ag_alone", vec![bit(true)]);
                own_from
            }
            (_, Some(child)) => {
                hints.push("ag_alone", vec![bit(false)]);
                let run = child_economic
                    .get(child)
                    .copied()
                    .flatten()
                    .ok_or(AggregateError::InvalidInput("a segment extends a child with an economic statement"))?;
                hints.push("ag_extends", vec![count(child)]);
                flags[0] = run.device[0];
                run.network
            }
        };
        flags[16] = u8::from(seg.index + 1 == plan.segments.len());
        economic = Some(EconomicStatement {
            kind: EconomicKind::ReleaseSegment,
            network: from,
            genesis: to,
            device: flags,
            ..EconomicStatement::default()
        });
    }
    // Research build: a join of two ranges of a reserve release's read, reading nothing.
    if let Some(EconomicWork::ReleaseJoin(left, right)) = economic_work {
        let side = |i: usize| {
            child_economic
                .get(i)
                .copied()
                .flatten()
                .filter(|s| s.kind == EconomicKind::ReleaseSegment)
                .ok_or(AggregateError::InvalidInput("a join takes two children stating ranges of a release"))
        };
        let (l, r) = (side(left)?, side(right)?);
        if l.device[16] != 0 || r.device[0] != 0 || l.genesis != r.network {
            return Err(AggregateError::InvalidInput("a join takes a range not ended and the range from where it ends"));
        }
        hints.push("ag_rel", vec![bit(true)]);
        hints.push("ag_join", vec![bit(true)]);
        hints.push("ag_left", vec![count(left)]);
        hints.push("ag_right", vec![count(right)]);
        let mut flags = [0u8; 32];
        flags[0] = l.device[0];
        flags[16] = r.device[16];
        economic = Some(EconomicStatement {
            kind: EconomicKind::ReleaseSegment,
            network: l.network,
            genesis: r.genesis,
            device: flags,
            ..EconomicStatement::default()
        });
    }
    // Research build: a facts node. Its children's lists first, in the order given, then the facts of its evidence.
    if let Some(EconomicWork::Facts(facts)) = economic_work {
        const KIDS: usize = 2;
        const MAX: usize = 8;
        if facts.kids.len() > KIDS || facts.kids.iter().any(|(_, l)| l.len() > MAX) {
            return Err(AggregateError::InvalidInput("more facts than a facts node takes"));
        }
        let mut all = Vec::new();
        for c in 0..KIDS {
            hints.push("fx_kid_on", vec![bit(c < facts.kids.len())]);
            if let Some((child, list)) = facts.kids.get(c) {
                hints.push("fx_kid", vec![count(*child)]);
                hints.push("fx_count", vec![count(list.len())]);
                for f in list {
                    hints.push("fx_fact", vault_step::program::cells(f).to_vec());
                }
                all.extend_from_slice(list);
            }
        }
        hints.push("fx_auth_on", vec![bit(facts.authority.is_some())]);
        if let Some(child) = facts.authority {
            // The child's cells are read as they are: the program refuses a child that is not a whole run.
            let run = child_economic
                .get(child)
                .copied()
                .flatten()
                .ok_or(AggregateError::InvalidInput("an authority run names a child with an economic statement"))?;
            hints.push("fx_auth_kid", vec![count(child)]);
            all.push(run.genesis);
        }
        // Successor evidence, read as Core reads it whatever its layout (`guests/succ_seg.py`): a transfer's, a
        // credit's own, or a faucet claim's. One a node: an owed list never names two.
        let opened: Vec<(&(Vec<u8>, [u8; vault_step::spx::PK_BYTES], [u8; 32]), bool)> = [
            facts.successor.as_ref().map(|s| (s, false)),
            facts.credit_successor.as_ref().map(|s| (s, true)),
            facts.faucet_successor.as_ref().map(|s| (s, false)),
        ]
        .into_iter()
        .flatten()
        .collect();
        if opened.len() > 1 {
            return Err(AggregateError::InvalidInput("more than one successor evidence in one node"));
        }
        hints.push("fx_succ_on", vec![bit(!opened.is_empty() || facts.successor_run.is_some())]);
        {
            use vault_step::successor_seg_program as sp;
            let run_of = |child: usize| {
                child_economic
                    .get(child)
                    .copied()
                    .flatten()
                    .ok_or(AggregateError::InvalidInput("a successor run names a child with an economic statement"))
            };
            // Nothing is refused here that the program refuses: the fact pushed is the one the program states if
            // its run completes, and the program refuses what Core refuses.
            match (opened.first(), &facts.successor_run) {
                (None, None) => {}
                // The whole evidence read here, as one segment that is the first and the last.
                (Some(((evidence, key, signed), credit)), None) => {
                    hints.push("fx_succ_run", vec![bit(false)]);
                    hints.push("fx_succ_here", vec![bit(true)]);
                    let signer = sp::Signer { key, signed, credit: *credit };
                    let plan = sp::Plan::new(evidence, &[]);
                    whole_read_fits(evidence, &plan)?;
                    let mut w = sp::Streams::default();
                    plan.hints(evidence, 0, &signer, &mut w);
                    for (name, entries) in w.into_entries() {
                        for entry in entries {
                            hints.push(&name, entry);
                        }
                    }
                    all.push(plan.digests(evidence, 0, &signer).1);
                }
                // The evidence's last segment read here, the child the run of the segments before it.
                (Some(((evidence, key, signed), credit)), Some(run)) => {
                    run_of(run.child)?;
                    let plan = sp::Plan::new(evidence, &run.cuts);
                    let last = plan.segments.len() - 1;
                    if last == 0 {
                        return Err(AggregateError::InvalidInput("a successor run before the evidence's only segment"));
                    }
                    hints.push("fx_succ_run", vec![bit(true)]);
                    hints.push("fx_succ_here", vec![bit(true)]);
                    hints.push("fx_succ_kid", vec![count(run.child)]);
                    let signer = sp::Signer { key, signed, credit: *credit };
                    let mut w = sp::Streams::default();
                    plan.hints(evidence, last, &signer, &mut w);
                    for (name, entries) in w.into_entries() {
                        for entry in entries {
                            hints.push(&name, entry);
                        }
                    }
                    all.push(plan.digests(evidence, last, &signer).1);
                }
                // The child the run of all the evidence's segments: its end is the fact.
                (None, Some(run)) => {
                    let stated = run_of(run.child)?;
                    hints.push("fx_succ_run", vec![bit(true)]);
                    hints.push("fx_succ_here", vec![bit(false)]);
                    hints.push("fx_succ_kid", vec![count(run.child)]);
                    all.push(stated.genesis);
                }
            }
        }
        hints.push("fx_rel_on", vec![bit(facts.release_run.is_some())]);
        if let Some(child) = facts.release_run {
            // The child's cells are read as they are: the program refuses a child that is not a whole run.
            let run = child_economic
                .get(child)
                .copied()
                .flatten()
                .ok_or(AggregateError::InvalidInput("a release run names a child with an economic statement"))?;
            hints.push("fx_rel_kid", vec![count(child)]);
            all.push(run.genesis);
        }
        hints.push("fx_src_on", vec![bit(facts.source.is_some())]);
        if let Some(child) = facts.source {
            let carry = child_economic
                .get(child)
                .copied()
                .flatten()
                .ok_or(AggregateError::InvalidInput("a source names a child with an economic statement"))?;
            hints.push("fx_src", vec![count(child)]);
            all.push(vault_step::credit_facts::source(
                &carry.network,
                &carry.genesis,
                &carry.device,
                carry.position,
                &carry.anchors,
            ));
        }
        hints.push("fx_res_on", vec![bit(facts.reserve.is_some())]);
        if let Some(child) = facts.reserve {
            let carry = child_economic
                .get(child)
                .copied()
                .flatten()
                .ok_or(AggregateError::InvalidInput("a reserve fact names a child with an economic statement"))?;
            hints.push("fx_res", vec![count(child)]);
            // The fact the program states from the child's cells, whatever its mark: the program refuses one that
            // is not a reserve-lineage carry owing nothing.
            all.push(crate::reserve::claim_fact_of_cells(&carry));
        }
        economic = Some(EconomicStatement {
            kind: EconomicKind::Facts,
            network: vault_step::facts::list(&all),
            ..EconomicStatement::default()
        });
    }
    // Research build: a discharge node: the carry child, owing nothing, when the facts child proves what it owes.
    if let Some(EconomicWork::Discharge(d)) = economic_work {
        hints.push("dc_carry", vec![count(d.carry)]);
        hints.push("dc_facts", vec![count(d.facts)]);
        let carry = child_economic
            .get(d.carry)
            .copied()
            .flatten()
            .ok_or(AggregateError::InvalidInput("a discharge needs a carry child"))?;
        economic = Some(EconomicStatement {
            owed: [0; 32],
            ..carry
        });
    }
    // Research build: the reserve step. The release fact's values, the parent carry's statement (the program reads its
    // cells) and the digest this node rebuilt for it, which the step names as its parent.
    if let Some(EconomicWork::ReserveStep(rs)) = economic_work {
        use vault_step::reserve as rv;
        hints.push("rs_facts", vec![count(rs.facts)]);
        let parent = match rs.parent {
            None => None,
            Some(child) => {
                let st = child_economic
                    .get(child)
                    .copied()
                    .flatten()
                    .ok_or(AggregateError::InvalidInput("a reserve step extends a child with an economic statement"))?;
                hints.push("rs_carry", vec![count(child)]);
                let commitment = children[child].1.commitment_of(version, &children[child].0, Some(&st));
                // A child of another kind: the program refuses it at its mark; the cells are read as they are.
                let carry = rv::Carry::of_digests(st.position, &st.digests().map(|d| *d)).unwrap_or(rv::Carry {
                    generation: st.position,
                    storage_set_id: st.network,
                    root: st.genesis,
                    digest: st.device,
                    step: st.root_prev,
                    step_prev: st.root,
                    recipient_genesis: st.claim_prev,
                    recipient_device: st.proof_prev,
                    operation_digest: st.operation,
                    position: 0,
                    key: [0; vault_step::spx::PK_BYTES],
                    authority: st.authority,
                    parent: st.parent,
                    owed: st.owed,
                    history: st.history,
                });
                Some((carry, commitment))
            }
        };
        for (name, entries) in rv::step_hints(rs.parent.is_none(), &rs.release, &rs.authority, &rs.history) {
            for entry in entries {
                hints.push(&name, entry);
            }
        }
        let stated = rv::reserve_step_unchecked(parent.as_ref().map(|(c, d)| (c, d)), &rs.release, &rs.authority, &rs.history);
        economic = Some(crate::reserve::statement(&stated));
    }
    // Research build: the merge. The child stated as a step is merged (else the first child with a statement, which
    // the program refuses unless it is a step); its fields name the claim, and the digest this node rebuilt for it is
    // the carry's proof.
    if let Some(EconomicMerge { claim, owed, history }) = economic_merge {
        use vault_step::econ_final_program as ef;
        if children.is_empty() {
            return Err(AggregateError::InvalidInput("a merge needs a child stated as a step"));
        }
        // Without a step child the first child is offered, its statement or none (zeros), and the program refuses.
        let chosen = match child_economic.iter().position(|e| e.is_some_and(|e| e.kind == EconomicKind::Step)) {
            Some(child) => child,
            None => 0,
        };
        let step = match child_economic[chosen] {
            Some(statement) => statement,
            None => EconomicStatement::default(),
        };
        let commitment = children[chosen].1.commitment_of(version, &children[chosen].0, child_economic[chosen].as_ref());
        let (decoded, _) = vault_step::econ::claim(claim)
            .map_err(|_| AggregateError::InvalidInput("the claim does not decode"))?;
        hints.push("ec_merges", vec![count(chosen)]);
        let slot = ef::slot_of(step.kind.mark(), step.position, step.digests());
        for (name, entries) in ef::witness(claim, &slot, &commitment, owed, history) {
            if name == "ef_step" || name == "ef_step_digest" {
                continue;
            }
            for entry in entries {
                hints.push(&name, entry);
            }
        }
        economic = Some(EconomicStatement {
            kind: EconomicKind::Carry,
            // The step's terms: its owed statement, which the merge opened.
            anchors: step.owed,
            authority: ef::authority_fact(&slot, owed, &decoded),
            proof: commitment,
            claim: decoded.entry_digest,
            owed: ef::carry_owed(&slot, owed, &decoded),
            history: ef::carry_history(&slot, &decoded, history),
            ..step
        });
    }
    if let Some(EconomicStep {
        step,
        position_prev,
        root_prev,
    }) = economic_step
    {
        let (streams, statement) = match step {
            EconomicStepKind::Debit(d) => (
                vault_step::econ_program::econ_hints(d, *position_prev, root_prev).0,
                vault_step::econ_program::debit_statement(d, *position_prev, root_prev),
            ),
            EconomicStepKind::Faucet(f) => (vault_step::econ_program::faucet_hints(f).0, vault_step::econ_program::faucet_statement(f)),
            EconomicStepKind::Credit(c) => (vault_step::econ_program::credit_hints(c).0, vault_step::econ_program::credit_statement(c)),
            EconomicStepKind::Create(s, witness) => (
                vault_step::econ_create_program::create_hints(s, *position_prev, root_prev, witness).0,
                vault_step::econ_create_program::create_statement(s, root_prev),
            ),
            EconomicStepKind::Sofi(s, witness) => (
                vault_step::econ_sofi_program::sofi_hints(s, *position_prev, root_prev, witness).0,
                vault_step::econ_sofi_program::sofi_statement(s, root_prev),
            ),
        };
        hints.push("ec_create", vec![F128::from(u128::from(matches!(step, EconomicStepKind::Create(..))))]);
        hints.push("ec_sofi", vec![F128::from(u128::from(matches!(step, EconomicStepKind::Sofi(..))))]);
        for (name, entries) in streams {
            for entry in entries {
                hints.push(&name, entry);
            }
        }
        let network = step.network();
        let authority = step.manifest().authority_position;
        let first = *position_prev == 0;
        let parent = (!first).then(|| {
            children.iter().enumerate().find_map(|(child, (claims, proof))| {
                let carry = child_economic[child].as_ref()?;
                let extends = carry.kind == EconomicKind::Carry
                    && carry.network == network
                    && carry.genesis == step.genesis()
                    && carry.device == step.device()
                    && carry.root == *root_prev
                    && carry.position == *position_prev;
                extends.then(|| (child, *carry, proof.commitment_of(version, claims, Some(carry))))
            })
        });
        let c0 = vault_step::econ::activation_commitment(&network, &step.genesis(), &step.device());
        // A step names its parent carry's authority fact in cell 20 (zero in a carry): the merge owes the
        // authority's facts again only when the step's differs.
        // And its parent's history root: at the first step, the empty tree's.
        // Research build (S2): a conditional carry of the third program the caller names (`conditional.rs`), of this
        // register at this position and root, owing nothing; the program names it by its statement digest.
        let conditional = (!first).then(super::conditional::parent).flatten().and_then(|(claims, proof)| {
            let c = claims.economic?;
            let extends = c.kind == EconomicKind::SofiCarry
                && c.network == network
                && c.genesis == step.genesis()
                && c.device == step.device()
                && c.root == *root_prev
                && c.position == *position_prev
                && c.owed == [0; 32];
            extends.then(|| (c, proof.commitment_of(GuestVersion::V3, &claims.claims, Some(&c)), super::conditional::defer_cells(&proof)))
        });
        // Measurement only (econ-unify): the conditional parent is a child of this bytecode (mark 18), verified as a
        // carry child is; the caller's named parent (`conditional.rs`) is not used.
        #[cfg(any(feature = "econ-unify", feature = "econ-cross"))]
        let conditional_child = (!first)
            .then(|| {
                children.iter().enumerate().find_map(|(child, (claims, proof))| {
                    let c = child_economic[child].as_ref()?;
                    // econ-cross: a child of the third program, its statement rebuilt under that program.
                    let of = if cfg!(feature = "econ-cross") { GuestVersion::V3 } else { version };
                    let extends = c.kind == EconomicKind::SofiCarry
                        && proof.program == of
                        && c.network == network
                        && c.genesis == step.genesis()
                        && c.device == step.device()
                        && c.root == *root_prev
                        && c.position == *position_prev;
                    extends.then(|| (child, *c, proof.commitment_of(of, claims, Some(c))))
                })
            })
            .flatten();
        #[cfg(any(feature = "econ-unify", feature = "econ-cross"))]
        let conditional: Option<(EconomicStatement, [u8; 32], Vec<F128>)> = {
            let _ = conditional;
            None
        };
        #[cfg(feature = "econ-cross")]
        let conditional_child = match super::cross::forced_conditional() {
            Some(child) => children.get(child).and_then(|(claims, proof)| {
                let c = child_economic[child]?;
                Some((child, c, proof.commitment_of(GuestVersion::V3, claims, Some(&c))))
            }),
            None => conditional_child,
        };
        #[cfg(any(feature = "econ-unify", feature = "econ-cross"))]
        let parent = match conditional_child {
            Some((child, c, commitment)) => {
                hints.push("ec_cond", vec![F128::ONE]);
                hints.push("ec_cextends", vec![count(child)]);
                Some(Some((child, c, commitment)))
            }
            None => {
                if !first {
                    hints.push("ec_cond", vec![F128::ZERO]);
                }
                parent
            }
        };
        #[cfg(not(any(feature = "econ-unify", feature = "econ-cross")))]
        if !first {
            hints.push("ec_cond", vec![F128::from(u128::from(conditional.is_some()))]);
        }
        let parent = match conditional {
            Some((c, commitment, defer)) => {
                let cells = super::statement::slot_cells(GuestVersion::V3, &[], Some(&c));
                hints.push("ec_cparent", cells[cells.len() - super::statement::ECON_CELLS..].to_vec());
                hints.push("ec_cdefer", defer);
                Some(Some((usize::MAX, c, commitment)))
            }
            None => parent,
        };
        let (claim_prev, proof_prev, anchors, parent_digest, history) = match parent {
            None => ([0; 32], c0, [0; 32], c0, vault_step::history::empty(vault_step::history::DEPTH)),
            Some(Some((usize::MAX, carry, commitment))) => (carry.claim, carry.proof, carry.authority, commitment, carry.history),
            Some(None) => {
                // No carry to extend: the program is told the first child, which is none, and refuses the run.
                hints.push("ec_extends", vec![count(0)]);
                ([0; 32], [0; 32], [0; 32], [0; 32], [0; 32])
            }
            Some(Some((child, carry, commitment))) => {
                hints.push("ec_extends", vec![count(child)]);
                (carry.claim, carry.proof, carry.authority, commitment, carry.history)
            }
        };
        economic = Some(EconomicStatement {
            kind: EconomicKind::Step,
            network,
            genesis: step.genesis(),
            device: step.device(),
            position: position_prev + 1,
            root_prev: *root_prev,
            root: step.root(),
            claim_prev,
            proof_prev,
            operation: step.operation_digest(),
            witness: step.manifest().witness_addr,
            anchors,
            manifest: step.manifest().addr,
            authority,
            parent: parent_digest,
            proof: [0; 32],
            claim: [0; 32],
            owed: statement,
            history,
            // Unused since the carry holds no EK keys: zero in every economic statement.
            keys: [0; 32],
        });
    }

    let claims = AggregateClaims {
        lean_xmss: cover.lean_xmss.signers,
        lean_sphincs: cover.lean_sphincs.signers,
        da_commitment: da_root,
        vaults: vault_chains,
    };
    #[cfg(test)]
    if let Some(forge) = FORGE.with(|forge| forge.borrow_mut().take()) {
        forge(&mut hints);
    }
    let claims = EconomicClaims { claims, economic };
    #[cfg(test)]
    let stated = EconomicClaims {
        economic: super::hints::STATES.take(),
        ..claims.clone()
    };
    #[cfg(test)]
    let claims = if stated.economic.is_some() { stated } else { claims };
    let public_input =
        statement_digest(version, &claims.claims, claims.economic.as_ref(), &defer).map(|x| to_scalar(&x));
    let (proof, stats) =
        P::prove(guest_of(version), &hints.witness(), public_input, log_inv_rate).map_err(|error| {
            tracing::debug!(%error, "proving failed");
            #[cfg(test)]
            eprintln!("NODE proving failed: {}", &error.to_string()[..error.to_string().len().min(200)]);
            AggregateError::ProvingFailed
        })?;
    let proof = AggregateProof {
        bytecode_point: defer.bytecode.bytecode_point,
        matrix_point: defer.matrix.point,
        proof,
        cross_point: defer.cross.map(|x| x.bytecode_point).unwrap_or_default(),
        program: version,
    };
    Ok((claims, proof, stats))
}

/// Sort raw signatures on their claims and drop repeats: on the whole (pubkey, message) pair, so a signer may appear
/// once per message, and one claim needs one signature, whatever leaf index a leanXMSS one carries. Returns the claims.
fn sorted_claims<K: Ord + Copy, S>(raw: &mut Vec<(K, [u8; 32], S)>) -> Vec<(K, [u8; 32])> {
    raw.sort_by_key(|(pk, message, _)| (*pk, *message));
    raw.dedup_by_key(|(pk, message, _)| (*pk, *message));
    raw.iter().map(|(pk, message, _)| (*pk, *message)).collect()
}

/// Eight BLAKE3 words as the two memory cells holding them.
pub(super) fn b3_cells(words: &[u32; 8]) -> [F128; 2] {
    let limb = |k: usize| verifier::blake3::limb(words[2 * k], words[2 * k + 1]);
    [F128::new(limb(0), limb(1)), F128::new(limb(2), limb(3))]
}

/// Research build: successor evidence read whole in one proof hashes no more than one proof's budget
/// (`successor_seg_program::BUDGET.single`, measured under 2^24 committed words at Core's signature bound). Longer
/// evidence is not refused: it is read in segments where the planner cuts it (`crate::successor::prove`), and this is
/// what keeps a whole read of it from making one proof over the gate.
fn whole_read_fits(evidence: &[u8], plan: &vault_step::successor_seg_program::Plan) -> Result<(), AggregateError> {
    use vault_step::successor_seg_program as sp;
    if sp::hashed(evidence, plan)[0] > sp::BUDGET.single {
        return Err(AggregateError::InvalidInput(
            "successor evidence past one proof's budget is read in segments (aggregation::successor::prove)",
        ));
    }
    Ok(())
}
