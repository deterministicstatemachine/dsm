//! Research build: the fact of a faucet claimant's reserve release of any layout Core accepts, as the second program
//! proves it, and the call an SDK makes ([`prove`], [`leaf`]).
//!
//! Core reads a release strictly (`decode_and_verify_release`, then `DirectoryEntry::decode` of the claimant's entry):
//! the generation, the recipient's position and the entry's counter are any `u64` (the position and the counter left
//! out at 0), the entry's authority evidence any evidence Core's resolver accepts, the entry up to
//! `MAX_DIRECTORY_ENTRY_BYTES` (262,144 bytes). So the release is read in segments (`guests/rel_seg.py`,
//! `EconomicWork::ReleaseSegment`), cut where the planner says (`vault_step::release_seg_program::planned_cuts`): each
//! of its two signatures verified in the segment holding its bytes, at most one a segment, and the facts node takes
//! the whole run as a child and lists its fact.

use crate::{AggregateError, AggregateProof, EconomicClaims, EconomicFacts, EconomicReleaseSegment, EconomicWork, aggregate_economic_work};
use isa::{Prover, Stats};
use vault_step::release_seg_program as rp;

type D32 = [u8; 32];

/// A proof of the second program with its claims.
pub type Proven = (EconomicClaims, AggregateProof);

pub use crate::authority::Part;

/// The proofs of one release's run, in the order made, the last the whole run (mark 11, first and last), whose end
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
        release_run: None,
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

/// The run of `envelope`'s segments, each proof `P`'s. A release the reference refuses (`rp::resolve`: what Core
/// checks of it but its parent and its entry's evidence) is refused here; the program refuses it too.
///
/// A segment that verifies a signature, after the first, stands alone and is joined to the run before it, as an
/// authority segment's is (`crate::authority::prove`). Any other segment extends the run before it.
pub fn prove<P: Prover>(envelope: &[u8]) -> Result<Proofs, AggregateError> {
    let fact = rp::resolve(envelope).map_err(AggregateError::InvalidInput)?.fact();
    let cuts = rp::planned_cuts(envelope, &rp::BUDGET);
    let plan = rp::Plan::new(envelope, &cuts);
    let mut out = Proofs { cuts, parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let signs = plan.signs(index);
        run = Some(match run.take() {
            None => {
                let seg = EconomicReleaseSegment { envelope, plan: &plan, index, fact, child: None };
                node::<P>(&mut out, Part::Extends(index), vec![], EconomicWork::ReleaseSegment(&seg))?
            }
            Some(before) if signs => {
                let seg = EconomicReleaseSegment { envelope, plan: &plan, index, fact, child: None };
                let alone = node::<P>(&mut out, Part::Alone(index), vec![], EconomicWork::ReleaseSegment(&seg))?;
                node::<P>(&mut out, Part::Join(index), vec![before, alone], EconomicWork::ReleaseJoin(0, 1))?
            }
            Some(before) => {
                let seg = EconomicReleaseSegment { envelope, plan: &plan, index, fact, child: Some(0) };
                node::<P>(&mut out, Part::Extends(index), vec![before], EconomicWork::ReleaseSegment(&seg))?
            }
        });
    }
    Ok(out)
}

/// The release leaf: a facts node whose list is the release's fact, over the run [`prove`] makes.
pub fn leaf<P: Prover>(envelope: &[u8]) -> Result<Proven, AggregateError> {
    let p = prove::<P>(envelope)?;
    leaf_over::<P>(p.run().clone())
}

/// The release leaf over a run already made.
pub fn leaf_over<P: Prover>(run: Proven) -> Result<Proven, AggregateError> {
    let facts = EconomicFacts { release_run: Some(0), ..facts_of() };
    let (claims, proof, _) = aggregate_economic_work::<P>(&[run], 1, EconomicWork::Facts(&facts))?;
    Ok((claims, proof))
}
