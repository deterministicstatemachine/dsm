//! The entry point that proves one node of an aggregation tree. The economic transition's witness streams and their
//! order are transcribed in Lean as `formal/core_acceptance/CoreAcceptance/Transition.lean` (`nodePushes`,
//! `guestRead`): a change here lands there too.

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

/// The kinds of transition the program proves, each in its one proof ([`EconomicTransition`]): a debit or a burn, a
/// faucet claim, a credit of a peer's debit, a token creation, or a SoFi step.
pub enum EconomicStepKind<'a> {
    /// A debit or a burn (`vault_step::econ::debit_step`).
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
    /// The genesis root of the vault the step creates, which its carry states; zeros for every other step.
    fn origin(&self) -> [u8; 32] {
        match self {
            Self::Sofi(s, _) => vault_step::econ_sofi_program::origin(s),
            Self::Debit(_) | Self::Faucet(_) | Self::Credit(_) | Self::Create(..) => [0; 32],
        }
    }
    /// The step program's streams and the statement it makes, from `root_prev` at `position_prev`.
    fn hints(&self, position_prev: u64, root_prev: &[u8; 32]) -> (Vec<(String, Vec<Vec<F128>>)>, [u8; 32]) {
        use vault_step::econ_program as ep;
        match self {
            Self::Debit(d) => (ep::debit_hints(d, position_prev, root_prev), ep::debit_statement(d, position_prev, root_prev)),
            Self::Faucet(f) => (ep::faucet_hints(f).0, ep::faucet_statement(f)),
            Self::Credit(c) => (ep::credit_hints(c).0, ep::credit_statement(c)),
            Self::Create(s, witness) => (
                vault_step::econ_create_program::create_hints(s, position_prev, root_prev, witness).0,
                vault_step::econ_create_program::create_statement(s, root_prev),
            ),
            Self::Sofi(s, witness) => (
                vault_step::econ_sofi_program::sofi_hints(s, position_prev, root_prev, witness).0,
                vault_step::econ_sofi_program::sofi_statement(s, root_prev),
            ),
        }
    }
}

/// Research build: the reserve step RS_n in one proof (`vault_step::reserve::reserve_step`, `guests/econ_final.py`
/// `rs_step`): release n read whole in the node (`guests/rel_seg.py`, one segment), both its signatures (the faucet
/// claimant's) verified there, extending the child that is RC_{n-1} owing nothing, or R_0 at n = 1 (`parent` none).
/// It states RC_n owing nothing, its entry's authority fact stated.
pub struct EconomicReserveStep<'a> {
    pub parent: Option<usize>,
    /// The release's exact bytes (Core's envelope, as its successor cell holds them).
    pub envelope: &'a [u8],
    /// The release fact's values (`vault_step::reserve::release_read`).
    pub release: vault_step::facts::Release,
    /// The entry's authority values (`vault_step::reserve::EntryAuthority::of`), which its stated fact names.
    pub authority: vault_step::reserve::EntryAuthority,
    /// The 32 siblings of leaf n in the lineage's history before (`vault_step::history::Fixed` over the carries'
    /// entries).
    pub history: Vec<[u8; 32]>,
}

/// Research build: a transition's one proof (`guest.rs`, `ec_transition`), the only proof of one: its step, its merge,
/// its successor evidence's read in one segment and the facts the merge lists closed, in one node over its parent
/// carry (none at the register's first step, from the activation root), whose authority the step inherits, and, for a
/// credit or a faucet claim, its source carry (the payer's carry, or RC_n). The node states the carry owing nothing.
/// The device's own two signatures (the claim's and the successor evidence's), any authority evidence and any token
/// policy are not read in it: Core checks them natively for the current claim. A step after the first not inheriting
/// its parent carry's authority ([`AUTHORITY_NOT_INHERITED`]) or a credit or faucet claim without its source
/// ([`SOURCE_MISSING`]) is refused. Successor evidence of every length the store holds is read in the one segment.
pub struct EconomicTransition<'a> {
    pub step: EconomicStepKind<'a>,
    pub position_prev: u64,
    pub root_prev: [u8; 32],
    /// The claim envelope, as registered.
    pub claim: &'a [u8],
    /// The step's owed statement's other fields and its authority values (`econ_final_program::Owed::of*`).
    pub owed: vault_step::econ_final_program::Owed,
    /// The siblings of the step's position in the register's history before (`vault_step::history::Fixed`: 32 below
    /// 2^32, 64 from 2^32 on): the merge writes the position's leaf, which must be empty there, by them.
    pub history: Vec<[u8; 32]>,
    /// The successor evidence's exact bytes, read in one segment in the node.
    pub successor: &'a [u8],
    /// A credit's payer carry, or a faucet claim's RC_n: the child whose fact the merge's second is.
    pub source: Option<usize>,
}

/// Research build: a resolved SoFi position's one proof (`guest.rs`, `ec_resolved`; `guests/econ_resolved.py`,
/// `guests/econ_trade.py`): the trader's register at q = p + 1 after Core's `derive_resolved`, over its parent carry at
/// p among the children (its register the one P names, at P's position, at P's void root). It states the carry at q
/// owing nothing: C_q's entry its claim, the root installed, its history leaf written.
///
/// A realized position carries its trade: the same proof proves the trade's vault steps, each over its vault's chain
/// proof among the children (a first step over the carry of the vault's creation, [`CREATION_MISSING`]), opens E once, holds the trader's write set T° to what those steps
/// did, and installs the root T° gives over the parent's. A position proving no vault step is void and keeps the
/// parent's root. What Core establishes when the position is current is not read in it: F's signature, the verdicts and
/// route facts selecting the outcome, the setups, finality. A position without its parent carry ([`PARENT_MISSING`]) or
/// one the reference refuses is refused before proving.
pub struct EconomicResolved<'a> {
    pub resolved: vault_step::econ_resolved_program::Resolved<'a>,
    /// The siblings of q in the register's history before (`vault_step::history::Fixed`).
    pub history: Vec<[u8; 32]>,
    /// The vaults' creations each trade's proof among the children states, opened (`vault_step::econ_origin`): one for
    /// each such proof a step of this trade extends, in any order.
    pub opened: Vec<vault_step::econ_origin::Origins>,
}

/// Research build: the second program's economic work.
#[derive(Clone, Copy)]
pub enum EconomicWork<'a> {
    /// A register's transition, in one proof ([`EconomicTransition`]).
    Transition(&'a EconomicTransition<'a>),
    /// The faucet reserve's step, in one proof ([`EconomicReserveStep`]).
    ReserveStep(&'a EconomicReserveStep<'a>),
    /// A resolved SoFi position, in one proof ([`EconomicResolved`]).
    Resolved(&'a EconomicResolved<'a>),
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
    )?;
    Ok((claims.claims, proof, stats))
}

/// Research build: [`aggregate_with_vault`] on the second program, whose statement carries one economic statement
/// after its vault chains, here none (a transition or a reserve step is [`aggregate_economic_work`]'s). Its children
/// are proofs of the second program, each with its claims.
#[allow(clippy::too_many_arguments)]
pub fn aggregate_economic<P: Prover>(
    children: &[(EconomicClaims, AggregateProof)],
    raw_lean_xmss: Vec<(LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature)>,
    raw_lean_sphincs: Vec<(LeanSphincsPublicKey, lean_sphincs::Message, LeanSphincsSignature)>,
    blobs: Option<&lean_da::BlobMatrix>,
    output: OutputClaims,
    log_inv_rate: usize,
    vault: &[VaultStep],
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
        None,
    )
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
    // A realized position's trade is proven with its vault steps, in its hops' order.
    let vault: Vec<VaultStep> = match work {
        EconomicWork::Resolved(EconomicResolved { resolved: vault_step::econ_resolved_program::Resolved { trade: Some(t), .. }, .. }) => {
            t.steps.iter().map(|(witness, r_prev)| VaultStep { witness: witness.clone(), r_prev: *r_prev }).collect()
        }
        _ => Vec::new(),
    };
    aggregate_node::<P>(
        GuestVersion::V2,
        &first,
        &economic,
        vec![],
        vec![],
        None,
        OutputClaims::All,
        log_inv_rate,
        &vault,
        Some(work),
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
    economic_work: Option<EconomicWork<'_>>,
) -> Result<(EconomicClaims, AggregateProof, Stats), AggregateError> {
    assert_eq!(children.len(), child_economic.len());
    assert!(version == GuestVersion::V2 || economic_work.is_none());
    // A proof whose deferred point is not this program's length is no child of it. Both programs are now 2^19
    // instructions, so this does not tell them apart: the Fiat-Shamir seed and the bytecode in the statement do.
    if children
        .iter()
        .any(|(_, proof)| proof.bytecode_point.len() != super::deferred::bytecode_vars(version))
    {
        return Err(AggregateError::InvalidChild);
    }
    assert!(version != GuestVersion::V1 || child_economic.iter().all(Option::is_none));
    // Each child is a proof of this program.
    if children.iter().any(|(_, p)| p.program != version) {
        return Err(AggregateError::InvalidChild);
    }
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
        && economic_work.is_none()
    {
        return Err(AggregateError::InvalidInput("nothing to publish"));
    }

    // Nothing here verifies a child (see `AGENTS.md`): the replay reads out of its proof the summary `gen_verify`
    // builds the guest's witness from, and fails only on a proof it cannot walk.
    let _span = tracing::info_span!("Replay children").entered();
    let carried_points: Vec<Vec<F128>> = children.iter().map(|(_, proof)| proof.bytecode_point.clone()).collect();
    let carried_sums = bytecode_sums::<P>(version, &carried_points);
    let carried_matrix: Vec<DeferredMatrixClaim> = P::map_collect(children.len(), |i| {
        DeferredMatrixClaim::recompute(children[i].1.matrix_point.clone())
    });
    let carried: Vec<DeferredClaim> = carried_points
        .into_iter()
        .zip(&carried_sums)
        .zip(carried_matrix)
        .map(|((point, sums), matrix)| DeferredClaim {
            bytecode: DeferredBytecodeClaim::from_sums(point, sums),
            matrix,
        })
        .collect();
    let public_inputs: Vec<[F128; 2]> = children
        .iter()
        .zip(&carried)
        .zip(child_economic)
        .map(|(((claims, _), defer), economic)| statement_digest(version, claims, economic.as_ref(), defer))
        .collect();
    // One single-threaded replay per worker: nothing inside dispatches.
    let summaries = P::map_collect(children.len(), |i| {
        let pi = public_input_bytes(&public_inputs[i]);
        verifier::replay_unchecked(guest_of(version).bytecode(), &pi, &children[i].1.proof)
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
    let fresh_sums = bytecode_sums::<P>(version, &fresh_points);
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
        hints.push("child_defer", carried[i].cells());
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
    // The second program's: each step's vault's creation, from the creation's carry or the trade the step extends.
    let mut origins: vault_step::econ_origin::Origins = Default::default();
    let opened: &[vault_step::econ_origin::Origins] = match &economic_work {
        Some(EconomicWork::Resolved(rp)) => &rp.opened,
        _ => &[],
    };
    for (at, VaultStep { witness, r_prev }) in vault.iter().enumerate() {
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
        if version == GuestVersion::V2 {
            use vault_step::econ_origin as origin;
            match prev {
                Some((child, slot, _, _)) => {
                    let stated = child_economic[child].map(|e| e.origin);
                    let held = opened
                        .iter()
                        .find(|o| stated == Some(origin::trade_digest(o)))
                        .ok_or(AggregateError::InvalidInput(ORIGIN_NOT_OPENED))?;
                    hints.push("or_opened", origin::origins_cells(held));
                    origins[at] = held[slot];
                }
                None => {
                    let created_by = child_economic.iter().enumerate().find_map(|(child, e)| {
                        let e = e.as_ref().filter(|e| e.kind == EconomicKind::Carry && e.origin == public.r_prev)?;
                        Some((child, creation_of(e).digest()))
                    });
                    #[cfg(test)]
                    let created_by = super::hints::CREATED_BY.take().or(created_by);
                    let (child, creation) = created_by.ok_or(AggregateError::InvalidInput(CREATION_MISSING))?;
                    hints.push("or_from", vec![count(child)]);
                    origins[at] = creation;
                }
            }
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
    // Research build: the economic slot's work, one node per transition or reserve step, there being no other.
    if version == GuestVersion::V2 {
        hints.push("ec_rstep", vec![bit(matches!(economic_work, Some(EconomicWork::ReserveStep(_))))]);
        hints.push("ec_pay", vec![bit(matches!(economic_work, Some(EconomicWork::Transition(_))))]);
        hints.push("ec_resolve", vec![bit(matches!(economic_work, Some(EconomicWork::Resolved(_))))]);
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
    let push_all = |hints: &mut Hints, streams: Vec<(String, Vec<Vec<F128>>)>, skip: &dyn Fn(&str) -> bool| {
        for (name, entries) in streams {
            if skip(&name) {
                continue;
            }
            for entry in entries {
                hints.push(&name, entry);
            }
        }
    };
    // Research build: the reserve step. Its release read whole in one segment (both signatures verified in it), the
    // parent carry's statement (the program reads its cells) and the digest this node rebuilt for it, which the step
    // names as its parent.
    if let Some(EconomicWork::ReserveStep(rs)) = economic_work {
        use vault_step::release_seg_program as rp;
        use vault_step::reserve as rv;
        let plan = rp::Plan::new(rs.envelope);
        let mut w = rp::Streams::default();
        plan.hints(rs.envelope, &mut w);
        push_all(&mut hints, w.into_entries().into_iter().collect(), &|_| false);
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
        push_all(&mut hints, rv::step_hints(rs.parent.is_none(), &rs.release, &rs.authority, &rs.history), &|_| false);
        let stated = rv::reserve_step_unchecked(parent.as_ref().map(|(c, d)| (c, d)), &rs.release, &rs.authority, &rs.history);
        economic = Some(crate::reserve::statement(&stated));
    }
    // Research build: a transition's one proof. The step's streams, the parent carry it extends (none at the first
    // step), the merge's streams over the step's statement (the claim's signature as its cells, not checked), the
    // successor evidence's read in one segment (its signature as its cells, not checked), and a credit's or a faucet
    // claim's source child. What the node states: the carry the merge makes, owing nothing, its proof the step's
    // statement digest.
    if let Some(EconomicWork::Transition(p)) = economic_work {
        use vault_step::econ_final_program as ef;
        use vault_step::successor_seg_program as sp;
        const SIG: usize = 49_856;
        let sig_cells = |bytes: &[u8]| -> Result<Vec<F128>, AggregateError> {
            let sig = bytes
                .len()
                .checked_sub(SIG)
                .map(|at| &bytes[at..])
                .ok_or(AggregateError::InvalidInput("an object shorter than its signature"))?;
            Ok(sig.chunks(16).map(vault_step::program::cell).collect())
        };
        let step = &p.step;
        let (streams, statement) = step.hints(p.position_prev, &p.root_prev);
        hints.push("ec_create", vec![bit(matches!(step, EconomicStepKind::Create(..)))]);
        hints.push("ec_sofi", vec![bit(matches!(step, EconomicStepKind::Sofi(..)))]);
        hints.push("ec_debit", vec![bit(matches!(step, EconomicStepKind::Debit(_)))]);
        push_all(&mut hints, streams, &|_| false);
        let network = step.network();
        let first = p.position_prev == 0;
        let c0 = vault_step::econ::activation_commitment(&network, &step.genesis(), &step.device());
        let (claim_prev, proof_prev, anchors, parent_digest, history) = if first {
            // The first step's claim before is Core's activation parent, the field 10 of a claim at position 1.
            (vault_step::econ::activation_parent(), c0, [0; 32], c0, vault_step::history::empty(vault_step::history::DEPTH))
        } else {
            let parent = children.iter().enumerate().find_map(|(child, (claims, proof))| {
                let carry = child_economic[child].as_ref()?;
                let extends = carry.kind == EconomicKind::Carry
                    && carry.network == network
                    && carry.genesis == step.genesis()
                    && carry.device == step.device()
                    && carry.root == p.root_prev
                    && carry.position == p.position_prev;
                extends.then(|| (child, *carry, proof.commitment_of(version, claims, Some(carry))))
            });
            let (child, carry, commitment) = parent.ok_or(AggregateError::InvalidInput(PARENT_MISSING))?;
            hints.push("ec_extends", vec![count(child)]);
            (carry.claim, carry.proof, carry.authority, commitment, carry.history)
        };
        let manifest = step.manifest();
        let stated = EconomicStatement {
            kind: EconomicKind::Step,
            network,
            genesis: step.genesis(),
            device: step.device(),
            position: p.position_prev + 1,
            root_prev: p.root_prev,
            root: step.root(),
            claim_prev,
            proof_prev,
            operation: step.operation_digest(),
            witness: manifest.witness_addr,
            anchors,
            manifest: manifest.addr,
            authority: manifest.authority_position,
            parent: parent_digest,
            proof: [0; 32],
            claim: [0; 32],
            owed: statement,
            history,
            origin: step.origin(),
        };
        let slot = ef::slot_of(stated.kind.mark(), stated.position, stated.digests());
        let step_digest = ef::slot_digest(&slot);
        let (decoded, _) = vault_step::econ::claim(p.claim)
            .map_err(|_| AggregateError::InvalidInput("the claim does not decode"))?;
        // A step after the first inherits its authority from its parent carry: the proof reads no authority evidence.
        if !first && !ef::inherits(&slot, &p.owed, &decoded) {
            return Err(AggregateError::InvalidInput(AUTHORITY_NOT_INHERITED));
        }
        push_all(&mut hints, ef::witness(p.claim, &slot, &step_digest, &p.owed, &p.history), &|n| {
            n == "ef_step" || n == "ef_step_digest" || n == "ef_act" || n == "ss_sig" || n.starts_with("sx_")
        });
        hints.push("ss_sig", sig_cells(p.claim)?);
        let credit = matches!(step, EconomicStepKind::Credit(_));
        let signer = sp::Signer { key: &decoded.key, signed: &p.owed.sign_digest, credit };
        // The evidence, read in one segment (`Plan::transition` has no cut). Every run no step reads (any token
        // policy it carries, the operation's own signature field, the entropy, the encapsulated part, a text, the
        // device's signature) enters the digests as its whole chunks' chaining values (`ss_skip`), so what is
        // compressed is the fields read and the chunks at each run's ends, whatever the evidence's length.
        let plan = sp::Plan::transition(p.successor);
        let mut w = sp::Streams::default();
        plan.hints(p.successor, &signer, &mut w);
        push_all(&mut hints, w.into_entries().into_iter().collect(), &|_| false);
        hints.push("ss_sig", sig_cells(p.successor)?);
        // The second fact's source: a credit's payer carry (1), a faucet claim's RC_n (2), none (0).
        let second = match step {
            EconomicStepKind::Credit(_) => 1u128,
            EconomicStepKind::Faucet(_) => 2,
            _ => 0,
        };
        hints.push("ec_second", vec![F128::from(second)]);
        if second != 0 {
            let source = p.source.ok_or(AggregateError::InvalidInput(SOURCE_MISSING))?;
            if source >= children.len() {
                return Err(AggregateError::InvalidInput(SOURCE_MISSING));
            }
            hints.push("ec_source", vec![count(source)]);
        }
        economic = Some(EconomicStatement {
            kind: EconomicKind::Carry,
            anchors: stated.owed,
            authority: ef::authority_fact(&slot, &p.owed, &decoded),
            proof: step_digest,
            claim: decoded.entry_digest,
            owed: [0; 32],
            history: ef::carry_history(&slot, &decoded, &p.history),
            ..stated
        });
    }
    // Research build: a resolved SoFi position's one proof. The parent carry among the children (P's register, at P's
    // position and void root, owing nothing), the position's streams over it, and the carry it states.
    if let Some(EconomicWork::Resolved(rp)) = economic_work {
        use vault_step::econ_final_program as ef;
        use vault_step::econ_resolved_program as rv;
        let (_, p_bytes) = rv::parts_of(rp.resolved.held).map_err(|_| AggregateError::InvalidInput("C_q does not decode"))?;
        let pc = rv::precommit(p_bytes).map_err(|_| AggregateError::InvalidInput("P does not decode"))?;
        let parent = children.iter().enumerate().find_map(|(child, (claims, proof))| {
            let carry = child_economic[child].as_ref()?;
            let extends = carry.kind == EconomicKind::Carry
                && carry.genesis == pc.genesis
                && carry.device == pc.device
                && carry.position == pc.position
                && carry.root == pc.void_root
                && carry.owed == [0; 32];
            extends.then(|| (child, *carry, proof.commitment_of(version, claims, Some(carry))))
        });
        let (child, carry, commitment) = parent.ok_or(AggregateError::InvalidInput(PARENT_MISSING))?;
        hints.push("ec_extends", vec![count(child)]);
        let slot = ef::slot_of(carry.kind.mark(), carry.position, carry.digests());
        let (streams, stated) = rv::hints(&rp.resolved, &slot, &commitment, carry.position, &rp.history, &origins)
            .map_err(|_| AggregateError::InvalidInput(RESOLVED_REFUSED))?;
        push_all(&mut hints, streams.into_iter().map(|(n, e)| (n.to_string(), e)).collect(), &|_| false);
        let o = stated.outcome;
        economic = Some(EconomicStatement {
            kind: EconomicKind::Carry,
            network: carry.network,
            genesis: carry.genesis,
            device: carry.device,
            position: carry.position + 1,
            root_prev: carry.root,
            root: o.root,
            claim_prev: carry.claim,
            proof_prev: carry.proof,
            operation: o.external_commitment,
            witness: [0; 32],
            anchors: [0; 32],
            manifest: [0; 32],
            authority: carry.authority,
            parent: commitment,
            proof: ef::slot_digest(&stated.step),
            claim: o.claim,
            owed: [0; 32],
            history: ef::digest_at(&stated.carry, 34),
            origin: ef::digest_at(&stated.carry, 36),
        });
        debug_assert!(economic.is_some_and(|e| ef::slot_of(e.kind.mark(), e.position, e.digests()) == stated.carry));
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

/// A transition's refusal, before proving, of a step after the first whose authority its parent carry does not hold:
/// the proof reads no authority evidence.
pub const AUTHORITY_NOT_INHERITED: &str =
    "a step whose authority its parent carry does not hold: the transition's proof reads no authority evidence";
/// A trade's refusal, before proving, of a vault's first step without the carry of the vault's creation among the
/// children.
pub const CREATION_MISSING: &str = "a vault's first trade with no proof of the vault's creation among the children";
/// A trade's refusal, before proving, of a step over an earlier trade whose vaults' creations are not opened.
pub const ORIGIN_NOT_OPENED: &str = "a step over an earlier trade whose vaults' creations are not opened";

/// The creation a creation's carry is of.
pub fn creation_of(e: &EconomicStatement) -> vault_step::econ_origin::Creation {
    vault_step::econ_origin::Creation {
        network: e.network,
        genesis: e.genesis,
        device: e.device,
        position: e.position,
        claim: e.claim,
        root_prev: e.root_prev,
    }
}

/// The step statement of the resolved position whose carry states `carry`: what the next step's carry names as its
/// proof before ([`stated_digest`] of it).
pub fn resolved_step(carry: &EconomicStatement) -> EconomicStatement {
    EconomicStatement {
        kind: EconomicKind::Step,
        anchors: carry.authority,
        authority: [0; 32],
        proof: [0; 32],
        claim: [0; 32],
        history: [0; 32],
        ..*carry
    }
}

/// A statement's digest, as a carry names its step's.
pub fn stated_digest(s: &EconomicStatement) -> [u8; 32] {
    use vault_step::econ_final_program as ef;
    ef::slot_digest(&ef::slot_of(s.kind.mark(), s.position, s.digests()))
}

/// A resolved position's refusal, before proving, of one the reference refuses (`econ_resolved_program::resolved`).
pub const RESOLVED_REFUSED: &str = "a resolved SoFi position the reference refuses";
/// A transition's refusal, before proving, of a step after the first with no parent carry among the children.
pub const PARENT_MISSING: &str = "a step after the register's first with no parent carry among the children";
/// A transition's refusal, before proving, of a credit or a faucet claim with no source child (the payer's carry, or
/// the reserve-lineage carry RC_n).
pub const SOURCE_MISSING: &str = "a credit or a faucet claim with no source carry among the children";
