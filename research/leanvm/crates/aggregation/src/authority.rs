//! Research build: the fact of authority evidence of any layout Core accepts, as the second program proves it, and
//! the call an SDK makes ([`prove`], [`leaf`]).
//!
//! Core's `verify_authority_evidence` takes the delegations as a bag consulted lazily and the transitions as a bag
//! folded by predecessor edge to the bound position; every device of a multi-device identity, any number of entries
//! no walk reads, an inclusion proof of any sibling count in either order. The one bound on the evidence is the
//! store's (`storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`, 1,048,576 bytes). So the evidence is read in segments
//! (`guests/auth_seg.py`, `EconomicWork::AuthoritySegment`, each over the run before it), cut where the planner says
//! (`vault_step::authority_seg_program::planned_cuts`): each walked object's signature is verified in the segment
//! holding its bytes, at most one a segment, and the facts node takes the whole run as a child and lists its fact.

use crate::{AggregateError, AggregateProof, EconomicAuthoritySegment, EconomicClaims, EconomicFacts, EconomicWork, aggregate_economic_work};
use isa::{Prover, Stats};
use vault_step::authority_seg_program as ap;

type D32 = [u8; 32];

/// A proof of the second program with its claims.
pub type Proven = (EconomicClaims, AggregateProof);

/// What a proof of an evidence's run is: a segment's read, or a join of two ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// Segment `.0`, extending the run before it (or the first).
    Extends(usize),
    /// Segment `.0` standing alone: a segment that verifies a signature, so that its node verifies no child.
    Alone(usize),
    /// The run before segment `.0` joined with that segment standing alone.
    Join(usize),
}

/// The proofs of one evidence's run, in the order made, the last the whole run (mark 10, first and last), whose end
/// is the fact.
pub struct Proofs {
    pub cuts: Vec<u64>,
    pub parts: Vec<Part>,
    pub proofs: Vec<Proven>,
    pub fact: D32,
    /// Each proof's run statistics and proving time in milliseconds, in order.
    pub stats: Vec<(Stats, u128)>,
}

impl Proofs {
    /// The run of all the segments: the last proof.
    pub fn run(&self) -> &Proven {
        self.proofs.last().expect("a segment at least")
    }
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

fn node<P: Prover>(out: &mut Proofs, part: Part, kids: Vec<Proven>, w: EconomicWork<'_>) -> Result<Proven, AggregateError> {
    let t = std::time::Instant::now();
    let (claims, proof, s) = aggregate_economic_work::<P>(&kids, 1, w)?;
    out.stats.push((s, t.elapsed().as_millis()));
    out.parts.push(part);
    out.proofs.push((claims.clone(), proof.clone()));
    Ok((claims, proof))
}

/// The run of `evidence`'s segments for the register of genesis `genesis` and device `device` at the authority
/// position `position`, each proof `P`'s. The walk is the one Core's resolver takes (`ap::resolve`): evidence Core
/// refuses has none, and is refused here; a walk is a hint, and the program checks it as it reads.
///
/// A segment that verifies a signature, after the first, stands alone and is joined to the run before it: a node
/// verifying a signature at Core's bound and a child proof is past 2^24 committed words with little else in it. Any
/// other segment extends the run before it.
pub fn prove<P: Prover>(evidence: &[u8], genesis: &D32, device: &D32, position: &D32) -> Result<Proofs, AggregateError> {
    let r = ap::resolve(evidence, genesis, device, position).map_err(AggregateError::InvalidInput)?;
    let fact = r.fact();
    let cuts = ap::planned_cuts(evidence, &r.walk, &ap::BUDGET);
    let plan = ap::Plan::new(evidence, &r.walk, &cuts);
    let mut out = Proofs { cuts, parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let signs = plan.segments[index].steps.iter().any(|t| t.arm == ap::arm::SIGNATURE);
        run = Some(match run.take() {
            None => {
                let seg = EconomicAuthoritySegment { evidence, plan: &plan, index, fact, child: None };
                node::<P>(&mut out, Part::Extends(index), vec![], EconomicWork::AuthoritySegment(&seg))?
            }
            Some(before) if signs => {
                let seg = EconomicAuthoritySegment { evidence, plan: &plan, index, fact, child: None };
                let alone = node::<P>(&mut out, Part::Alone(index), vec![], EconomicWork::AuthoritySegment(&seg))?;
                node::<P>(&mut out, Part::Join(index), vec![before, alone], EconomicWork::AuthorityJoin(0, 1))?
            }
            Some(before) => {
                let seg = EconomicAuthoritySegment { evidence, plan: &plan, index, fact, child: Some(0) };
                node::<P>(&mut out, Part::Extends(index), vec![before], EconomicWork::AuthoritySegment(&seg))?
            }
        });
    }
    Ok(out)
}

/// The authority leaf: a facts node whose list is the evidence's fact, over the run [`prove`] makes.
pub fn leaf<P: Prover>(evidence: &[u8], genesis: &D32, device: &D32, position: &D32) -> Result<Proven, AggregateError> {
    let p = prove::<P>(evidence, genesis, device, position)?;
    let facts = EconomicFacts { authority: Some(0), ..facts_of() };
    let (claims, proof, _) = aggregate_economic_work::<P>(&[p.run().clone()], 1, EconomicWork::Facts(&facts))?;
    Ok((claims, proof))
}

/// The authority position a step's manifest names: a debit's, or a faucet claim's (one provenance entry).
pub fn position_of(manifest: &[u8]) -> Result<D32, AggregateError> {
    use vault_step::econ;
    econ::manifest(manifest)
        .or_else(|_| econ::faucet_manifest(manifest).map(|(m, _)| m))
        .map(|m| m.authority_position)
        .map_err(|e| AggregateError::InvalidInput(e.0))
}

/// [`leaf`] of a step's authority evidence, for its register at the authority position its manifest names.
pub fn leaf_of<P: Prover>(i: &vault_step::econ::StepInputs<'_>) -> Result<Proven, AggregateError> {
    leaf::<P>(i.authority, &i.genesis, &i.device, &position_of(i.manifest)?)
}

/// [`leaf`] for the register the evidence itself names (the genesis its parameters hash to, the device its key and
/// attestation hash to: the only ones Core accepts it for) at the authority position `position`.
pub fn leaf_at<P: Prover>(evidence: &[u8], position: &D32) -> Result<Proven, AggregateError> {
    let (genesis, device) = ap::register_of(evidence).ok_or(AggregateError::InvalidInput("authority evidence that does not decode"))?;
    leaf::<P>(evidence, &genesis, &device, position)
}
