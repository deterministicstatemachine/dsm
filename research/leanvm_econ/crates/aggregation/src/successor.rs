//! Research build: the fact of successor evidence of any length Core stores, as the second program proves it, and
//! the call an SDK makes ([`prove`]).
//!
//! Core's `verify_dsm_successor_evidence` bounds no field of the evidence; the one bound is the store's
//! (`storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`, 1,048,576 bytes). The facts node reads the evidence as Core does,
//! whatever its layout (`guests/succ_seg.py`), but one proof holds only so many bytes hashed under 2^24 committed
//! words. So the read is cut where the planner says (`vault_step::successor_seg_program::planned_cuts`, from the
//! evidence's bytes alone): evidence within one proof's budget is one facts leaf, as before; longer evidence is a
//! run of segment proofs (`EconomicWork::SuccessorSegment`, each over the run before it), and the facts node reads
//! the last segment itself, with the device's signature, over the run of the rest. Each signature is verified in the
//! proof that holds its bytes, and each byte range is hashed once, into the stream state the next segment takes.
//!
//! The node refuses a read longer than its proof's budget (`node.rs`), so there is no other way to a successor
//! fact: the cut is how a long evidence is proven, never a reason one is refused. The facts node's list is the one
//! fact, the leaf's: a credit's own (`csucc`), a faucet claim's, or the fact a creation's or a SoFi operation's kind
//! names. A debit's fact is stated by a payment's one proof alone (`EconomicWork::Payment`), never by a leaf.

use crate::{AggregateError, AggregateProof, EconomicClaims, EconomicFacts, EconomicSuccessorSegment, EconomicWork, SuccessorRun, aggregate_economic_work};
use isa::{Prover, Stats};
use vault_step::spx::PK_BYTES;
use vault_step::successor_seg_program as sp;

type D32 = [u8; 32];

/// A proof of the second program with its claims.
pub type Proven = (EconomicClaims, AggregateProof);

/// Which fact the evidence's facts node states: the one its operation's kind names (a creation's, a SoFi
/// operation's), of a credit's own transfer (the payee's), of a faucet claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Of {
    Kind,
    Credit,
    Faucet,
}

/// The proofs of one evidence's fact: the segment proofs before the facts node (none when one proof holds the
/// read), and the facts node, whose list is the fact.
pub struct Proofs {
    /// Where the read was cut (`planned_cuts`): empty for one proof.
    pub cuts: Vec<u64>,
    pub segments: Vec<Proven>,
    pub facts: Proven,
    /// Each proof's run statistics and proving time in milliseconds, the segments' first, the facts node's last.
    pub stats: Vec<(Stats, u128)>,
}

impl Proofs {
    /// How many proofs the fact took.
    pub fn count(&self) -> usize {
        self.segments.len() + 1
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

/// The facts node's evidence, in the slot of its kind.
fn holding(of: Of, evidence: &[u8], key: [u8; PK_BYTES], signed: D32) -> EconomicFacts {
    let here = Some((evidence.to_vec(), key, signed));
    match of {
        Of::Kind => EconomicFacts { successor: here, ..facts_of() },
        Of::Credit => EconomicFacts { credit_successor: here, ..facts_of() },
        Of::Faucet => EconomicFacts { faucet_successor: here, ..facts_of() },
    }
}

/// The fact of `evidence`, signed by the register whose authority key is `key` over `signed` (its substrate signing
/// digest of the evidence's commitment and operation digest), proven at any length: the read cut where
/// [`sp::planned_cuts`] says, each proof `P`'s. Nothing is checked here that the program does not check: evidence
/// Core refuses makes a segment or the facts node fail to prove.
pub fn prove<P: Prover>(evidence: &[u8], key: [u8; PK_BYTES], signed: D32, of: Of) -> Result<Proofs, AggregateError> {
    let cuts = sp::planned_cuts(evidence, &sp::BUDGET);
    let plan = sp::Plan::new(evidence, &cuts);
    let n = plan.segments.len();
    let mut stats = Vec::with_capacity(n);
    let mut work = |children: &[Proven], w: EconomicWork<'_>| -> Result<Proven, AggregateError> {
        let t = std::time::Instant::now();
        let (claims, proof, s) = aggregate_economic_work::<P>(children, 1, w)?;
        stats.push((s, t.elapsed().as_millis()));
        Ok((claims, proof))
    };
    let mut segments: Vec<Proven> = Vec::with_capacity(n.saturating_sub(1));
    for index in 0..n - 1 {
        let segment = EconomicSuccessorSegment {
            evidence,
            plan: &plan,
            index,
            key,
            signed,
            credit: of == Of::Credit,
            child: (index > 0).then_some(0),
        };
        let kids: Vec<Proven> = segments.last().cloned().into_iter().collect();
        segments.push(work(&kids, EconomicWork::SuccessorSegment(&segment))?);
    }
    let mut facts = holding(of, evidence, key, signed);
    let kids: Vec<Proven> = match segments.last() {
        None => vec![],
        Some(run) => {
            facts.successor_run = Some(SuccessorRun { child: 0, cuts: cuts.clone() });
            vec![run.clone()]
        }
    };
    let facts = work(&kids, EconomicWork::Facts(&facts))?;
    Ok(Proofs { cuts, segments, facts, stats })
}

/// Research build: the anchored policy fact (`vault_step::facts::anchored_policy`) of the policy bytes `policy` that
/// must re-hash to `commit`, proven as the run of its segments, each a node of its own (the first alone, any other over
/// the run before it), cut where [`sp::planned_policy_cuts`] says: the last proof's statement is the run, from the
/// policy's first byte to its end, ending in the fact. A facts node takes it whole (`SuccessorRun` with no evidence
/// given). Nothing is checked here that the program does not check: a policy Core refuses makes a segment fail.
pub fn prove_policy<P: Prover>(policy: &[u8], commit: D32) -> Result<(Vec<u64>, Proven, Vec<(Stats, u128)>), AggregateError> {
    let cuts = sp::planned_policy_cuts(policy, &commit, &sp::BUDGET);
    let plan = sp::Plan::policy(policy, &commit, &cuts);
    let n = plan.segments.len();
    let mut stats = Vec::with_capacity(n);
    let mut run: Option<Proven> = None;
    for index in 0..n {
        let segment = EconomicSuccessorSegment {
            evidence: policy,
            plan: &plan,
            index,
            key: [0; PK_BYTES],
            signed: [0; 32],
            credit: false,
            child: (index > 0).then_some(0),
        };
        let kids: Vec<Proven> = run.take().into_iter().collect();
        let t = std::time::Instant::now();
        let (claims, proof, s) = aggregate_economic_work::<P>(&kids, 1, EconomicWork::SuccessorSegment(&segment))?;
        stats.push((s, t.elapsed().as_millis()));
        run = Some((claims, proof));
    }
    Ok((cuts, run.expect("a policy has a segment"), stats))
}
