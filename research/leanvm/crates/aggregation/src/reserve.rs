//! Research build: the faucet reserve's lineage carry RC_g (`vault_step::reserve`) as the second program proves it,
//! and the calls an SDK makes:
//!
//! - [`extend`]: build RC_n for a new release from RC_{n-1} (or from R_0 at n = 1): the release's head and its leaf,
//!   the reserve step, the authority leaf over the release's entry's evidence, the reserve discharge. Five proofs.
//! - [`claim_fact`]: the facts node that proves a faucet claim's F_res from RC_n (and the claim's other owed facts
//!   from a facts child): what discharges the claim's carry together with the register discharge.
//! - [`verify`]: a carry's proof verified, a reserve-lineage carry owing nothing.
//! - `crate::endpoint::accept_reserve_head` and `accept_reserve_head_from`: a carry authenticated as DSM's current
//!   reserve state from the head's two successor cells as Core's `resolve_successor` reads them.
//!
//! Proving is the prover's `P`. Nothing here reads storage or a cell: the endpoint takes Core's readings as given.

use crate::{AggregateError, AggregateProof, EconomicClaims, EconomicDischarge, EconomicFacts, EconomicKind, EconomicStatement, EconomicWork, aggregate_economic_work};
use crate::node::EconomicReserveStep;
use isa::Prover;
use vault_step::facts;
use vault_step::reserve::{self as rv, Carry};

type D32 = [u8; 32];

/// A proof of the second program with its claims.
pub type Proven = (EconomicClaims, AggregateProof);

/// The carry's statement: the economic slot's fields (`claims::EconomicKind::Reserve`).
pub fn statement(c: &Carry) -> EconomicStatement {
    let d = c.digests();
    EconomicStatement {
        kind: EconomicKind::Reserve,
        position: c.generation,
        network: d[0],
        genesis: d[1],
        device: d[2],
        root_prev: d[3],
        root: d[4],
        claim_prev: d[5],
        proof_prev: d[6],
        operation: d[7],
        witness: d[8],
        anchors: d[9],
        manifest: d[10],
        authority: d[11],
        parent: d[12],
        proof: d[13],
        claim: d[14],
        owed: d[15],
        history: d[16],
        keys: d[17],
    }
}

/// The carry a statement of kind 8 states; None for another kind or cells no carry has.
pub fn carry_of(s: &EconomicStatement) -> Option<Carry> {
    if s.kind != EconomicKind::Reserve {
        return None;
    }
    Carry::of_digests(s.position, &s.digests().map(|d| *d))
}

/// F_res as the facts node builds it from a child's cells, whatever the child is: the program refuses a child that is
/// not a reserve-lineage carry owing nothing.
pub(crate) fn claim_fact_of_cells(s: &EconomicStatement) -> D32 {
    let mut key = [0u8; vault_step::spx::PK_BYTES];
    key[..32].copy_from_slice(&s.anchors);
    key[32..].copy_from_slice(&s.manifest);
    let position = u64::from_le_bytes(s.witness[..8].try_into().expect("8 bytes"));
    facts::reserve_claim(&s.root_prev, s.position, &s.network, &s.claim_prev, &s.proof_prev, position, &s.operation, &key)
}

/// Why a carry cannot be built or used.
#[derive(Debug)]
pub enum ReserveError {
    /// The release does not decode as Core decodes a faucet claimant's release, or its entry's authority evidence does
    /// not decode for the entry.
    NotARelease,
    /// The release is in no layout of the release leaf's (a generation or position of zero, varint bytes that are not
    /// Core's varint of the value, the entry's evidence of another length than the program's).
    NotTheLayout,
    /// The release is of another reserve than the network's era reserve, or Core's `release_entitled` refuses it.
    NotEntitled(&'static str),
    /// The release's signature, or its entry's, does not verify.
    SignatureInvalid,
    /// The reference refuses the step: Core's `release_constructible` refuses the release against the carry's state.
    Refused(&'static str),
    /// A node did not prove.
    Node(&'static str, AggregateError),
}

/// The five proofs [`extend`] makes, each with its claims: the release's head and its leaf, the reserve step, the
/// authority leaf, and RC_n.
pub struct Extended {
    pub release_head: Proven,
    pub release_leaf: Proven,
    pub step: Proven,
    pub authority_leaf: Proven,
    pub carry: Proven,
}

fn work<P: Prover>(what: &'static str, children: &[Proven], w: EconomicWork<'_>) -> Result<Proven, ReserveError> {
    aggregate_economic_work::<P>(children, 1, w)
        .map(|(claims, proof, _)| (claims, proof))
        .map_err(|e| ReserveError::Node(what, e))
}

fn facts_of() -> EconomicFacts {
    EconomicFacts {
        kids: vec![],
        authority: None,
        successor: None,
        credit_successor: None,
        faucet_successor: None,
        release: None,
        release_head: None,
        source: None,
        successor_run: None,
        reserve: None,
    }
}

/// RC_n for the release `envelope` (Core's encoding, as written to the reserve's successor cell): extending `parent`,
/// RC_{n-1} owing nothing, or R_0 when `parent` is None (n = 1). `siblings` are the 32 siblings of leaf n under the
/// parent's history root (under the empty tree at n = 1): the left ones are the parent lineage's frontier, the right
/// ones empty subtrees; the program refuses siblings that do not fold to the parent's root, so they may come from
/// anywhere. The reference checks the step first (Core's `release_constructible` against the parent's state), so a
/// release Core refuses is refused here before anything is proven.
pub fn extend<P: Prover>(parent: Option<&Proven>, envelope: &[u8], siblings: &[D32]) -> Result<Extended, ReserveError> {
    use vault_step::econ;
    use vault_step::econ_final_program as efp;
    efp::release_fact(envelope).map_err(|e| match e {
        efp::ReleaseRefused::NotARelease => ReserveError::NotARelease,
        efp::ReleaseRefused::NotTheEra => ReserveError::NotEntitled("the release is of another reserve than the era's"),
        efp::ReleaseRefused::NotEntitled(why) => ReserveError::NotEntitled(why),
        efp::ReleaseRefused::NotTheLayout => ReserveError::NotTheLayout,
        efp::ReleaseRefused::SignatureInvalid => ReserveError::SignatureInvalid,
    })?;
    let read = rv::release_read(envelope).ok_or(ReserveError::NotARelease)?;
    let (r, parts) = econ::release(envelope).map_err(|_| ReserveError::NotARelease)?;
    let (entry_authority, _) =
        econ::authority(parts.entry_evidence, &r.entry.genesis, &r.entry.device, &r.entry.authority_position)
            .map_err(|_| ReserveError::NotARelease)?;
    if entry_authority.key != r.entry.key || entry_authority.network != facts::NETWORK {
        return Err(ReserveError::NotARelease);
    }
    let authority = rv::EntryAuthority::of(&entry_authority);
    let parent_carry = match parent {
        None => None,
        Some(p) => {
            let s = p.0.economic.as_ref().ok_or(ReserveError::Refused("the parent states no carry"))?;
            let c = carry_of(s).ok_or(ReserveError::Refused("the parent is not a reserve-lineage carry"))?;
            Some((c, p.1.commitment_economic(&p.0)))
        }
    };
    rv::reserve_step(parent_carry.as_ref().map(|(c, d)| (c, d)), &read, &authority, siblings).map_err(|e| ReserveError::Refused(e.0))?;
    // The release in two proofs, each signature verified where its bytes are: the head (the entry's signature, every
    // byte but the release's signature's past the header's block), then the leaf over it (the release's signature,
    // the rest of the address, F_rel).
    let release_head = work::<P>("the release's head", &[], EconomicWork::ReleaseHead(envelope))?;
    let release_leaf = work::<P>(
        "the release leaf",
        std::slice::from_ref(&release_head),
        EconomicWork::Facts(&EconomicFacts { release: Some(envelope.to_vec()), release_head: Some(0), ..facts_of() }),
    )?;
    let (children, rs) = match parent {
        None => (vec![release_leaf.clone()], EconomicReserveStep { parent: None, facts: 0, release: read, authority, history: siblings.to_vec() }),
        Some(p) => (
            vec![p.clone(), release_leaf.clone()],
            EconomicReserveStep { parent: Some(0), facts: 1, release: read, authority, history: siblings.to_vec() },
        ),
    };
    let step = work::<P>("the reserve step", &children, EconomicWork::ReserveStep(&rs))?;
    let authority_leaf =
        crate::authority::leaf::<P>(parts.entry_evidence, &r.entry.genesis, &r.entry.device, &r.entry.authority_position)
            .map_err(|e| ReserveError::Node("the entry's authority leaf", e))?;
    let carry = work::<P>(
        "the reserve discharge",
        &[step.clone(), authority_leaf.clone()],
        EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }),
    )?;
    Ok(Extended { release_head, release_leaf, step, authority_leaf, carry })
}

/// The facts node that proves a faucet claim's F_res from `carry` (RC_n owing nothing), after the facts `kid` states
/// (`kid_facts`, its list): the claim's authority and successor facts, or its successor fact alone when it inherits
/// its authority. Its list is the claim's owed list when RC_n is the release's carry at the claim's generation,
/// recipient and position.
pub fn claim_fact<P: Prover>(kid: &Proven, kid_facts: &[D32], carry: &Proven) -> Result<Proven, ReserveError> {
    work::<P>(
        "the claim's reserve fact",
        &[kid.clone(), carry.clone()],
        EconomicWork::Facts(&EconomicFacts { kids: vec![(0, kid_facts.to_vec())], reserve: Some(1), ..facts_of() }),
    )
}

/// A carry's proof verified, a reserve-lineage carry owing nothing: its statement's carry.
pub fn verify(claims: &EconomicClaims, proof: &AggregateProof) -> Option<Carry> {
    let c = carry_of(claims.economic.as_ref()?)?;
    (c.owed == [0; 32] && proof.verify_economic(claims)).then_some(c)
}
