// SPDX-License-Identifier: MIT OR Apache-2.0

//! The narrowed economic proof, made and checked with the economic engine (leanvm-e1): a debit's carry, a transfer of
//! any token or a burn (step, merge, successor leaf, the authority leaf and facts when the step does not inherit its
//! authority, discharge); a token creation's carry (creation step, merge, the creation's successor leaf, its anchored
//! policy read in segments, the authority leaf unless inherited, facts, discharge); a credit's carry (step, merge, its
//! own successor leaf, facts with the payer's carry as the source, discharge; a credit that does not inherit its
//! authority also proves its authority leaf and folds the two lists); the faucet reserve's lineage carry RC_n (release
//! read in segments and its leaf, reserve step, the entry's authority leaf, reserve discharge) and a faucet claim's
//! carry at any position discharged against it (step, merge, the authority and faucet successor leaves, the facts node
//! proving F_res from RC_n, discharge). Every read Core stores at any length (successor evidence, authority evidence,
//! a release, a policy) is cut where the research build's planner cuts it, each signature verified in the proof
//! holding its bytes. The stages are the research build's (`measure_payments`, `token_create`, `reserve_carry`), from
//! the exact objects Core produced and accepted, which the caller supplies.
//!
//! A debit or a burn whose authority its parent carry already holds is also proven in one proof ([`prove_payment`]):
//! its step, merge, successor read and discharge in one trace, the device's own two signatures left to the receiver's
//! native check in Core.
//!
//! Both engines are pinned here: the economic engine's version and program, and beta's vault engine's (the crates
//! Core links), so a build that carries anything else refuses to prove.
//!
//! Pure: no storage, no network, no clock. Every stage is recorded as it ends (its cycles, committed words, proof bytes
//! and the process's peak resident memory), and named in the log as it starts and ends, so the host measures its time
//! from the log's own stamps.

use econ_aggregation::{
    aggregate_economic, aggregate_economic_work, AggregateProof, EconomicClaims, EconomicDischarge, EconomicFacts,
    EconomicKind, EconomicMerge, EconomicPayment, EconomicReserveStep, EconomicStatement, EconomicStep, EconomicStepKind,
    EconomicWork,
    GuestVersion, OutputClaims, SuccessorRun,
};
use econ_aggregation::successor::Of;
use econ_isa::Prover as _;
use econ_prover::StableProver;
use econ_vault_step as vs;

pub type D32 = [u8; 32];

/// A proof of the second program and what it states.
pub type Node = (EconomicClaims, AggregateProof);

/// The economic engine's version: its own, apart from beta's vault engine.
pub const ECON_ENGINE_TAG: &[u8] = b"leanvm-e1";
/// The economic program (the second program, the narrowed carry's) under the economic engine. Re-pinned from
/// a244922e... for the schema-3 claim (field 10, `parent_claim_ref`), which the merge checks is the step's claim before;
/// then from 559f564a... for a payment's one proof ([`prove_payment`]).
pub const ECON_PROGRAM_IV: &str = "4c45500a464dace48eee5f0521691cdf9f39c35ad3fe04855755d987aca37cf9";
/// Beta's vault engine: the crates Core links (research/leanvm), unchanged.
pub const VAULT_ENGINE_TAG: &[u8] = b"leanvm-b3";
/// Beta's vault program (the first program) under the vault engine.
pub const VAULT_PROGRAM_IV: &str = "a67e878f059545b98f6bd92cd2bac93c1eae09bf56ff863cba67477aaad659ab";

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The economic program's IV as this build computes it (compiling the program the first time).
pub fn econ_program_iv() -> String {
    hex(&econ_aggregation::guest_of(GuestVersion::V2).bytecode().fiat_shamir_iv())
}

/// Beta's vault program's IV as the vault engine this build links computes it. The program is compiled for the check
/// and dropped (about 112 MiB on the A16), unless a vault proof already holds it.
pub fn vault_program_iv() -> String {
    hex(&vault_aggregation::unified_guest_iv())
}

/// Both engines are the pinned ones, or what differs.
pub fn engines_pinned() -> Result<(), String> {
    if econ_verifier::TAG != ECON_ENGINE_TAG {
        return Err(format!("the economic engine is {:?}, not leanvm-e1", String::from_utf8_lossy(econ_verifier::TAG)));
    }
    if vault_verifier::TAG != VAULT_ENGINE_TAG {
        return Err(format!("the vault engine is {:?}, not leanvm-b3", String::from_utf8_lossy(vault_verifier::TAG)));
    }
    let econ = econ_program_iv();
    if econ != ECON_PROGRAM_IV {
        return Err(format!("the economic program's IV is {econ}, not the pinned {ECON_PROGRAM_IV}"));
    }
    let vault = vault_program_iv();
    if vault != VAULT_PROGRAM_IV {
        return Err(format!("the vault program's IV is {vault}, not the pinned {VAULT_PROGRAM_IV}"));
    }
    Ok(())
}

/// Starts the economic prover's thread pool and compiles the economic program, once; the engines must be the pinned
/// ones.
pub fn init() -> Result<(), String> {
    StableProver::init();
    engines_pinned()
}

/// Whether `node` is a proof of the economic program of what it states.
pub fn verify(node: &Node) -> bool {
    node.1.verify_economic(&node.0)
}

/// The statement a proof makes, if it makes one.
pub fn statement(node: &Node) -> Option<EconomicStatement> {
    node.0.economic
}

/// A node's bytes: its claims, then its proof, each length-prefixed.
pub fn encode_node(node: &Node) -> Result<Vec<u8>, String> {
    let claims = node.0.to_bytes();
    let proof = node.1.to_bytes();
    let mut out = Vec::with_capacity(8 + claims.len() + proof.len());
    put(&mut out, &claims)?;
    put(&mut out, &proof)?;
    Ok(out)
}

pub fn decode_node(bytes: &[u8]) -> Result<Node, String> {
    let mut rest = bytes;
    let claims = take(&mut rest).ok_or("a node's claims are cut short")?;
    let proof = take(&mut rest).ok_or("a node's proof is cut short")?;
    if !rest.is_empty() {
        return Err("a node has bytes past its proof".into());
    }
    let claims = EconomicClaims::from_bytes(claims).ok_or("a node's claims do not decode")?;
    let proof = AggregateProof::from_bytes_of(GuestVersion::V2, proof).ok_or("a node's proof does not decode")?;
    Ok((claims, proof))
}

/// Appends `bytes` with a four-byte big-endian length.
pub fn put(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let n = u32::try_from(bytes.len()).map_err(|e| format!("a field of {} bytes: {e}", bytes.len()))?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Takes one length-prefixed field off the front of `rest`.
pub fn take<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, tail) = rest.split_first_chunk::<4>()?;
    // A u32 fits a usize on every target the SDK builds for (32 and 64 bits).
    let len = u32::from_be_bytes(*len) as usize;
    let (field, tail) = tail.split_at_checked(len)?;
    *rest = tail;
    Some(field)
}

// ── What each stage cost ────────────────────────────────────────────────────

/// One proof made: its stage, cycles, committed words, proof bytes, and the process's peak resident memory after it
/// (`None` where it could not be read, with why in `peak_note`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageRecord {
    pub stage: String,
    pub cycles: u64,
    pub committed_words: u64,
    pub proof_bytes: u64,
    pub peak_rss_kb: Option<u64>,
    /// The resident memory when the proof started (the peak lowered to it), so the proof's own is the peak less this.
    pub start_rss_kb: Option<u64>,
    pub peak_note: String,
}

/// The stages of one carry, in order, and the label each log line carries.
pub struct Recorder {
    pub label: String,
    pub stages: Vec<StageRecord>,
}

pub(super) type Made = Result<(EconomicClaims, AggregateProof, econ_isa::Stats), econ_aggregation::AggregateError>;

/// What a producer of several proofs made: the last proof (the one carried on), its cycles summed over its proofs, its
/// most committed words of any one of them (the figure each proof is held to), and its proofs' bytes summed.
pub(super) struct Many<T> {
    made: T,
    cycles: u64,
    committed_words: u64,
    proof_bytes: u64,
}

impl<T> Many<T> {
    pub(super) fn of(made: T, stats: &[(econ_isa::Stats, u128)], proofs: &[&Node]) -> Self {
        Many {
            made,
            cycles: stats.iter().map(|(s, _)| s.cycles as u64).sum(),
            committed_words: stats.iter().fold(0, |most, (s, _)| most.max(s.total_committed as u64)),
            proof_bytes: proofs.iter().map(|n| n.1.to_bytes().len() as u64).sum(),
        }
    }

    /// One more proof made after the others, with its run statistics.
    fn then(mut self, node: Node, stats: &econ_isa::Stats) -> Many<Node> {
        self.cycles += stats.cycles as u64;
        self.committed_words = self.committed_words.max(stats.total_committed as u64);
        self.proof_bytes += node.1.to_bytes().len() as u64;
        Many { made: node, cycles: self.cycles, committed_words: self.committed_words, proof_bytes: self.proof_bytes }
    }
}

impl Recorder {
    pub fn new(label: String) -> Self {
        Recorder { label, stages: Vec::new() }
    }

    pub(super) fn stage(&mut self, stage: &str, make: impl FnOnce() -> Made) -> Result<Node, String> {
        self.stages_of(stage, || {
            let (claims, proof, stats) = make().map_err(|e| format!("{e:?}"))?;
            let proof_bytes = proof.to_bytes().len() as u64;
            Ok(Many { made: (claims, proof), cycles: stats.cycles as u64, committed_words: stats.total_committed as u64, proof_bytes })
        })
    }

    /// A stage that makes one proof or several (a read cut in segments), recorded as one stage.
    pub(super) fn stages_of<T>(&mut self, stage: &str, make: impl FnOnce() -> Result<Many<T>, String>) -> Result<T, String> {
        let released = super::memory::release_free();
        let reset = super::memory::reset_peak();
        let release_note = match released {
            Ok(()) => String::new(),
            Err(e) => format!("the free pages were not released: {e}"),
        };
        let (start_rss_kb, start_note) = match super::memory::current_rss_kb() {
            Ok(kb) => (Some(kb), String::new()),
            Err(e) => (None, format!("the start was not read: {e}")),
        };
        log::info!("[econ-proof] stage-start {} {stage}", self.label);
        let made = make();
        log::info!("[econ-proof] stage-end {} {stage}", self.label);
        let many = made.map_err(|e| format!("{stage}: {e}"))?;
        let (peak_rss_kb, peak_note) = match (reset, super::memory::peak_rss_kb()) {
            (Ok(()), Ok(kb)) => (Some(kb), String::new()),
            (Err(e), Ok(kb)) => (Some(kb), format!("the peak since the process started: {e}")),
            (_, Err(e)) => (None, e),
        };
        let peak_note = [peak_note, start_note, release_note].into_iter().filter(|n| !n.is_empty()).collect::<Vec<_>>().join("; ");
        let record = StageRecord {
            stage: stage.to_string(),
            cycles: many.cycles,
            committed_words: many.committed_words,
            proof_bytes: many.proof_bytes,
            peak_rss_kb,
            start_rss_kb,
            peak_note,
        };
        log::info!(
            "[econ-proof] stage {} {stage} cycles={} words={} proof_bytes={} peak_kb={:?} start_kb={:?}",
            self.label,
            record.cycles,
            record.committed_words,
            record.proof_bytes,
            record.peak_rss_kb,
            record.start_rss_kb
        );
        self.stages.push(record);
        Ok(many.made)
    }
}

// ── The inputs ──────────────────────────────────────────────────────────────

/// One position of a register as Core produced it: the claim envelope registered at it and the four objects its
/// manifest names, exact bytes, and the root before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawStep {
    pub network: Vec<u8>,
    pub genesis: D32,
    pub device: D32,
    pub position_prev: u64,
    pub root_prev: D32,
    pub claim: Vec<u8>,
    pub manifest: Vec<u8>,
    pub witness: Vec<u8>,
    pub successor: Vec<u8>,
    pub authority: Vec<u8>,
}

impl RawStep {
    pub fn inputs(&self) -> Result<vs::econ::StepInputs<'_>, String> {
        let (claim, _) = vs::econ::claim(&self.claim).map_err(|e| format!("the claim: {e:?}"))?;
        Ok(vs::econ::StepInputs {
            network: &self.network,
            storage_set_id: claim.storage_set_id,
            genesis: self.genesis,
            device: self.device,
            position_prev: self.position_prev,
            root_prev: self.root_prev,
            claim: &self.claim,
            manifest: &self.manifest,
            witness: &self.witness,
            successor: &self.successor,
            authority: &self.authority,
        })
    }
}

fn refused(what: &'static str) -> impl Fn(vs::econ::Refused) -> String {
    move |e| format!("{what}: {e:?}")
}

fn facts(kids: Vec<(usize, Vec<D32>)>) -> EconomicFacts {
    EconomicFacts {
        kids,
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

fn work(kids: &[Node], w: EconomicWork<'_>) -> Made {
    aggregate_economic_work::<StableProver>(kids, 1, w)
}

fn step_node(kids: &[Node], step: &EconomicStep<'_>) -> Made {
    aggregate_economic::<StableProver>(kids, vec![], vec![], None, OutputClaims::All, 1, &[], Some(step))
}

fn agg(e: econ_aggregation::AggregateError) -> String {
    format!("{e:?}")
}

/// The facts a merge leaves owed after the list its step started (the authority's unless inherited, then the
/// step's own facts).
fn rest_owed(step: &Node, owed: &vs::econ_final_program::Owed, claim: &[u8]) -> Result<Vec<D32>, String> {
    let s = step.0.economic.ok_or("the step states nothing")?;
    let slot = vs::econ_final_program::slot_of(EconomicKind::Step.mark(), s.position, s.digests());
    let (fin, _) = vs::econ::claim(claim).map_err(refused("the claim"))?;
    Ok(vs::econ_final_program::owed_facts(&slot, owed, &fin))
}

// ── The facts' leaves ───────────────────────────────────────────────────────

/// Successor evidence's fact (a debit's or a burn's, a creation's, a credit's own, a faucet claim's), proven at any
/// length Core stores: the read cut where the planner says, each signature verified in the proof holding its bytes
/// (`econ_aggregation::successor::prove`). The facts node, whose list is the one fact.
fn successor_leaf(rec: &mut Recorder, stage: &str, evidence: &[u8], key: [u8; vs::spx::PK_BYTES], signed: D32, of: Of) -> Result<Node, String> {
    rec.stages_of(stage, || {
        let p = econ_aggregation::successor::prove::<StableProver>(evidence, key, signed, of).map_err(agg)?;
        let mut proofs: Vec<&Node> = p.segments.iter().collect();
        proofs.push(&p.facts);
        Ok(Many::of(p.facts.clone(), &p.stats, &proofs))
    })
}

/// Authority evidence's fact for `(genesis, device)` at the authority position `position`, whatever its layout: the
/// evidence read in segments (`econ_aggregation::authority::prove`), then the facts node over the whole run, whose
/// list is the fact.
fn authority_leaf(rec: &mut Recorder, stage: &str, evidence: &[u8], genesis: &D32, device: &D32, position: &D32) -> Result<Node, String> {
    rec.stages_of(stage, || {
        let p = econ_aggregation::authority::prove::<StableProver>(evidence, genesis, device, position).map_err(agg)?;
        let proofs: Vec<&Node> = p.proofs.iter().collect();
        let f = EconomicFacts { authority: Some(0), ..facts(vec![]) };
        let (claims, proof, stats) = work(std::slice::from_ref(p.run()), EconomicWork::Facts(&f)).map_err(agg)?;
        Ok(Many::of((), &p.stats, &proofs).then((claims, proof), &stats))
    })
}

/// The authority leaf of a step's own evidence, at the authority position its manifest names.
fn step_authority_leaf(rec: &mut Recorder, i: &vs::econ::StepInputs<'_>) -> Result<Node, String> {
    let position = econ_aggregation::authority::position_of(i.manifest).map_err(agg)?;
    authority_leaf(rec, "authority leaf", i.authority, &i.genesis, &i.device, &position)
}

/// What a proof of one owed fact is to the facts node that takes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    /// A proof whose list is the fact.
    Proof,
    /// The run of a read's segments, whose end is the fact (an anchored policy's): the facts node takes it whole.
    Run,
}

/// The facts a step owes after its merge, proven and listed in that order: the authority leaf first when the first
/// owed fact is the authority's (the step does not inherit it), then `own`, each a proof whose list is its one fact
/// (or, marked, a run the facts node takes whole: an anchored policy's), joined two at a time by facts nodes. The last
/// node's list is `owes`.
fn owed_proven(rec: &mut Recorder, i: &vs::econ::StepInputs<'_>, owes: &[D32], own: Vec<(D32, Node, Part)>) -> Result<Node, String> {
    let own_facts: Vec<D32> = own.iter().map(|o| o.0).collect();
    if owes.len() < own_facts.len() || owes[owes.len() - own_facts.len()..] != own_facts[..] {
        return Err("the facts the merge owes are not the step's own facts in their order".into());
    }
    let mut parts: Vec<(Vec<D32>, Node, Part)> = Vec::with_capacity(own.len() + 1);
    match owes.len() - own_facts.len() {
        0 => {}
        1 => {
            let fa = vs::econ_final_program::authority_fact_of(i.authority).ok_or("Core's authority evidence")?;
            if owes[0] != fa {
                return Err("the first fact the merge owes is not the step's authority's".into());
            }
            parts.push((vec![fa], step_authority_leaf(rec, i)?, Part::Proof));
        }
        _ => return Err("the merge owes facts the step does not give".into()),
    }
    parts.extend(own.into_iter().map(|(f, n, run)| (vec![f], n, run)));
    let mut parts = parts.into_iter();
    let (mut listed, mut acc, first) = parts.next().ok_or("a step owes no fact")?;
    if first == Part::Run {
        return Err("a run is never the first fact".into());
    }
    for (more, node, part) in parts {
        let f = match part {
            Part::Run => {
                EconomicFacts { kids: vec![(0, listed.clone())], successor_run: Some(SuccessorRun { child: 1, cuts: vec![] }), ..facts(vec![]) }
            }
            Part::Proof => EconomicFacts { kids: vec![(0, listed.clone()), (1, more.clone())], ..facts(vec![]) },
        };
        acc = rec.stage("facts", || work(&[acc, node], EconomicWork::Facts(&f)))?;
        listed.extend(more);
    }
    if listed != owes {
        return Err("the facts proven are not the owed list".into());
    }
    Ok(acc)
}

fn discharge(rec: &mut Recorder, carry: Node, all: Node) -> Result<Node, String> {
    let discharge = EconomicDischarge { carry: 0, facts: 1 };
    rec.stage("discharge", || work(&[carry, all], EconomicWork::Discharge(&discharge)))
}

// ── A debit or a burn ───────────────────────────────────────────────────────

/// The payer's carry of its debit at `raw.position_prev + 1` (a transfer of any token, or a burn), from its parent
/// carry and its history witness: step, merge, the successor's fact (and the authority's unless inherited),
/// discharge.
pub fn prove_debit(raw: &RawStep, parent: &Node, history: &[D32], rec: &mut Recorder) -> Result<Node, String> {
    let i = raw.inputs()?;
    let d = vs::econ::debit_step(&i).map_err(refused("Core's debit"))?;
    let what = if d.successor.kind == vs::facts::KIND_BURN { "burn" } else { "debit" };
    let step = EconomicStep { step: EconomicStepKind::Debit(d.clone()), position_prev: i.position_prev, root_prev: i.root_prev };
    let stepped = rec.stage(&format!("{what} step"), || step_node(std::slice::from_ref(parent), &step))?;
    let owed = vs::econ_final_program::Owed::of(&d);
    let rest = rest_owed(&stepped, &owed, i.claim)?;
    let merge = EconomicMerge { claim: i.claim.to_vec(), owed, history: history.to_vec() };
    let carry = rec.stage(&format!("{what} merge"), || work(std::slice::from_ref(&stepped), EconomicWork::Merge(&merge)))?;
    let s = &d.owed[3];
    let fs = vs::successor_stream::successor_fact(i.successor, &i.genesis, &i.device, &s.key).ok_or("Core's successor evidence")?;
    let succ = successor_leaf(rec, "successor leaf", i.successor, s.key, s.message, Of::Debit)?;
    let all = owed_proven(rec, &i, &rest, vec![(fs, succ, Part::Proof)])?;
    discharge(rec, carry, all)
}

// ── A debit or a burn, one proof ────────────────────────────────────────────

/// The payer's carry of its debit at `raw.position_prev + 1` (a transfer of any token, or a burn) in one proof over its
/// parent carry (`EconomicWork::Payment`): the step, the merge, the successor evidence read whole and the one fact the
/// merge owes discharged, in one trace, stating the carry [`prove_debit`]'s four proofs state, owing nothing (its
/// proof cell names the step's statement digest, there being no step proof). The device's own two signatures (the
/// claim's and the successor evidence's) are not verified in it: the receiver verifies both natively in Core. A debit
/// whose authority is not inherited from its parent carry owes its authority's fact too, and successor evidence past
/// the one proof's measured budget (a token's carried policy, entropy) does not fit it: the engine refuses both before
/// proving anything, and their carries are proven by [`prove_debit`] here, the same carry in four proofs.
pub fn prove_payment(raw: &RawStep, parent: &Node, history: &[D32], rec: &mut Recorder) -> Result<Node, String> {
    let i = raw.inputs()?;
    let d = vs::econ::debit_step(&i).map_err(refused("Core's debit"))?;
    let what = if d.successor.kind == vs::facts::KIND_BURN { "burn" } else { "debit" };
    let owed = vs::econ_final_program::Owed::of(&d);
    let payment = EconomicPayment {
        step: d,
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        claim: i.claim,
        owed,
        history: history.to_vec(),
        successor: i.successor,
    };
    // The engine's reason, when it sends this debit to the four-proof path before proving anything.
    let mut four_proof: Option<&'static str> = None;
    let made = rec.stage(&format!("{what} payment"), || {
        match work(std::slice::from_ref(parent), EconomicWork::Payment(&payment)) {
            Err(econ_aggregation::AggregateError::InvalidInput(why))
                if why == econ_aggregation::PAYMENT_NOT_INHERITED || why == econ_aggregation::PAYMENT_PAST_BUDGET =>
            {
                four_proof = Some(why);
                Err(econ_aggregation::AggregateError::InvalidInput(why))
            }
            other => other,
        }
    });
    if let Some(why) = four_proof {
        log::info!("[econ-proof] {what} at {}: {why}", i.position_prev + 1);
        return prove_debit(raw, parent, history, rec);
    }
    made
}

// ── A token creation ────────────────────────────────────────────────────────

/// The creator's carry of its token creation at `raw.position_prev + 1`, from its parent carry, the token's anchored
/// policy (`policy`, the bytes the creation's commit names, as Core re-hashes them) and its history witness: the
/// creation step, merge, the facts it owes (the authority's unless inherited, the creation's successor fact, the
/// anchored policy's fact, the policy read in segments), discharge.
pub fn prove_create(raw: &RawStep, policy: &[u8], parent: Option<&Node>, history: &[D32], rec: &mut Recorder) -> Result<Node, String> {
    let i = raw.inputs()?;
    let c = vs::econ::create_step(&i, policy).map_err(refused("Core's creation"))?;
    let step = EconomicStep { step: EconomicStepKind::Create(c.clone(), i.witness), position_prev: i.position_prev, root_prev: i.root_prev };
    let kids: Vec<Node> = parent.into_iter().cloned().collect();
    let stepped = rec.stage("creation step", || step_node(&kids, &step))?;
    let owed = vs::econ_final_program::Owed::of_create(&c);
    let rest = rest_owed(&stepped, &owed, i.claim)?;
    let merge = EconomicMerge { claim: i.claim.to_vec(), owed, history: history.to_vec() };
    let carry = rec.stage("creation merge", || work(std::slice::from_ref(&stepped), EconomicWork::Merge(&merge)))?;
    let (key, signed) = (c.owed[3].key, c.owed[3].message);
    let commit = c.witness.policy_commit;
    let fcs = vs::successor_stream::create_successor_fact(i.successor, &i.genesis, &i.device, &key).ok_or("Core's creation evidence")?;
    let fpol = vs::successor_stream::anchored_policy_fact(policy, &commit).ok_or("the anchored policy")?;
    let succ = successor_leaf(rec, "creation successor leaf", i.successor, key, signed, Of::Debit)?;
    let pol = rec.stages_of("anchored policy", || {
        let (_, run, stats) = econ_aggregation::successor::prove_policy::<StableProver>(policy, commit).map_err(agg)?;
        let proofs = [&run];
        Ok(Many::of(run.clone(), &stats, &proofs))
    })?;
    let all = owed_proven(rec, &i, &rest, vec![(fcs, succ, Part::Proof), (fpol, pol, Part::Run)])?;
    discharge(rec, carry, all)
}

// ── A single-root SoFi step ─────────────────────────────────────────────────

/// The trader's carry of its single-root SoFi step at `raw.position_prev + 1` (a setup, a market vault creation or an
/// escrow vault creation), from its parent carry and its history witness: the SoFi step, merge, the facts it owes
/// (the authority's unless inherited, the step's successor fact: the evidence read as Core reads it, the device's
/// signature verified in the proof holding its bytes, the digest of the operation's head the step statement names),
/// discharge.
pub fn prove_sofi(raw: &RawStep, parent: Option<&Node>, history: &[D32], rec: &mut Recorder) -> Result<Node, String> {
    let i = raw.inputs()?;
    let st = vs::econ::sofi_step(&i).map_err(refused("Core's SoFi step"))?;
    let step = EconomicStep { step: EconomicStepKind::Sofi(st.clone(), i.witness), position_prev: i.position_prev, root_prev: i.root_prev };
    let kids: Vec<Node> = parent.into_iter().cloned().collect();
    let stepped = rec.stage("sofi step", || step_node(&kids, &step))?;
    let owed = vs::econ_final_program::Owed::of_sofi(&st);
    let rest = rest_owed(&stepped, &owed, i.claim)?;
    let merge = EconomicMerge { claim: i.claim.to_vec(), owed, history: history.to_vec() };
    let carry = rec.stage("sofi merge", || work(std::slice::from_ref(&stepped), EconomicWork::Merge(&merge)))?;
    let (key, signed) = (st.owed[3].key, st.owed[3].message);
    let fact = vs::successor_stream::sofi_successor_fact(i.successor, &i.genesis, &i.device, &key).ok_or("Core's SoFi evidence")?;
    let succ = successor_leaf(rec, "sofi successor leaf", i.successor, key, signed, Of::Debit)?;
    let all = owed_proven(rec, &i, &rest, vec![(fact, succ, Part::Proof)])?;
    discharge(rec, carry, all)
}

// ── A credit ────────────────────────────────────────────────────────────────

/// The payee's own position of a credit: its claim and the four objects, exact bytes, the root before it.
pub struct RawCredit {
    pub genesis: D32,
    pub device: D32,
    pub position_prev: u64,
    pub root_prev: D32,
    pub claim: Vec<u8>,
    pub manifest: Vec<u8>,
    pub witness: Vec<u8>,
    pub successor: Vec<u8>,
    pub authority: Vec<u8>,
}

/// The payee's carry of its credit, from its parent carry (none at its register's first position), the payer's
/// debit (`payer`, as Core accepted it) and the payer's carry of it (owing nothing), and the payee's history witness.
/// The credit step and merge and its own successor's fact read only the payer's debit, so the payer's carry is asked
/// of `payer_carry` after them: the payee proves those while the payer is still proving.
pub fn prove_credit(
    own: &RawCredit,
    payer: &RawStep,
    payer_carry: impl FnOnce() -> Result<Node, String>,
    parent: Option<&Node>,
    history: &[D32],
    rec: &mut Recorder,
) -> Result<Node, String> {
    let payer_inputs = payer.inputs()?;
    let payer_step = vs::econ::debit_step(&payer_inputs).map_err(refused("the payer's debit"))?;
    let (claim, _) = vs::econ::claim(&own.claim).map_err(refused("the credit's claim"))?;
    let (manifest, acceptance_addr) = vs::econ::faucet_manifest(&own.manifest).map_err(refused("the credit's manifest"))?;
    let witness = vs::econ::credit_witness(&own.witness).map_err(refused("the credit's witness"))?;
    let (embedded_parent, c_dsm_plus) = vs::econ::successor_pair(&own.successor).map_err(refused("the credit's successor"))?;
    let (authority, _) = vs::econ::authority(&own.authority, &own.genesis, &own.device, &manifest.authority_position)
        .map_err(refused("the credit's authority"))?;
    let c = vs::econ_program::CreditInputs {
        genesis: own.genesis,
        device: own.device,
        storage_set_id: claim.storage_set_id,
        position_prev: own.position_prev,
        root_prev: own.root_prev,
        c_dsm_plus,
        embedded_parent,
        manifest,
        acceptance_addr,
        witness,
        amount: payer_step.successor.amount,
        payer: &payer_step,
        payer_position_prev: payer.position_prev,
        payer_root_prev: payer.root_prev,
        authority,
    };
    let step = EconomicStep { step: EconomicStepKind::Credit(c.clone()), position_prev: c.position_prev, root_prev: c.root_prev };
    let kids: Vec<Node> = parent.into_iter().cloned().collect();
    let step_proof = rec.stage("credit step", || step_node(&kids, &step))?;
    let owed = vs::econ_final_program::Owed::of_credit(&c).map_err(refused("the credit's owed values"))?;
    let rest = rest_owed(&step_proof, &owed, &own.claim)?;
    let merge = EconomicMerge { claim: own.claim.clone(), owed, history: history.to_vec() };
    let carry = rec.stage("credit merge", || work(&[step_proof], EconomicWork::Merge(&merge)))?;
    let key = c.authority.key;
    let sign = vs::econ_program::credit_sign_digest(&c);
    let fc = vs::successor_stream::credit_successor_fact(&own.successor, &own.genesis, &own.device, &key)
        .ok_or("the credit's own successor evidence")?;
    let csucc = successor_leaf(rec, "credit successor leaf", &own.successor, key, sign, Of::Credit)?;
    let fa = vs::econ_final_program::authority_fact_of(&own.authority).ok_or("Core's authority evidence")?;
    let auth = match rest.len() {
        3 => Some(authority_leaf(rec, "authority leaf", &own.authority, &own.genesis, &own.device, &c.manifest.authority_position)?),
        _ => None,
    };
    let payer_carry = &payer_carry()?;
    let p = payer_carry.0.economic.ok_or("the payer's carry states nothing")?;
    let src = vs::credit_facts::source(&p.network, &p.genesis, &p.device, p.position, &p.anchors);
    let source_facts = EconomicFacts { source: Some(1), ..facts(vec![(0, vec![fc])]) };
    let facts_node = rec.stage("credit facts", || work(&[csucc, payer_carry.clone()], EconomicWork::Facts(&source_facts)))?;
    let all = match auth {
        Some(auth) => {
            if rest != [fa, fc, src] {
                return Err("the facts the credit's merge owes are not its authority's, its successor's and its source's".into());
            }
            let folded = facts(vec![(0, vec![fa]), (1, vec![fc, src])]);
            rec.stage("fold", || work(&[auth, facts_node], EconomicWork::Facts(&folded)))?
        }
        None => {
            if rest != [fc, src] {
                return Err("the facts the credit's merge owes are not its successor's and its source's".into());
            }
            facts_node
        }
    };
    discharge(rec, carry, all)
}

// ── The faucet reserve's lineage ────────────────────────────────────────────

/// The reserve-lineage carry RC_n a release makes (`envelope`, Core's exact bytes as its successor cell holds them):
/// extending `parent` (RC_{n-1} owing nothing), or R_0 when `parent` is None (n = 1). `siblings` are the siblings of
/// leaf n under the parent's history (the empty tree's at n = 1). The reference checks the release and the step first
/// (Core's decoding, era, entitlement and signatures, then `release_constructible` against the parent's state and the
/// siblings against its history), so nothing is proven for a step it refuses. The release read in segments and its
/// leaf, the reserve step, the release's entry's authority leaf, the reserve discharge (as
/// `econ_aggregation::reserve::extend` makes them).
pub fn extend_reserve(parent: Option<&Node>, envelope: &[u8], siblings: &[D32], rec: &mut Recorder) -> Result<Node, String> {
    let (r, parts) = vs::econ::release(envelope).map_err(refused("the release"))?;
    if r.reserve_id != vs::econ::era_reserve_id(vs::facts::NETWORK) {
        return Err("the release is of another reserve than the era's".into());
    }
    vs::econ::release_entitled(&r).map_err(refused("the release's entitlement"))?;
    if !(vs::spx::verifies(&r.claimant_key, &r.sign_digest, parts.signature)
        && vs::spx::verifies(&r.entry.key, &r.entry.sign_digest, parts.entry_signature))
    {
        return Err("a signature of the release does not verify".into());
    }
    vs::release_seg_program::resolve(envelope).map_err(|e| format!("the release does not read as Core reads it: {e}"))?;
    let read = vs::reserve::release_read(envelope).ok_or("the release does not decode as Core decodes it")?;
    let (entry_authority, _) =
        vs::econ::authority(parts.entry_evidence, &r.entry.genesis, &r.entry.device, &r.entry.authority_position)
            .map_err(refused("the release's entry evidence"))?;
    if entry_authority.key != r.entry.key || entry_authority.network != vs::facts::NETWORK {
        return Err("the release's entry evidence is not its entry's".into());
    }
    let authority = vs::reserve::EntryAuthority::of(&entry_authority);
    let parent_carry = match parent {
        None => None,
        Some(p) => {
            let s = p.0.economic.as_ref().ok_or("the parent states no carry")?;
            let c = econ_aggregation::reserve::carry_of(s).ok_or("the parent is not a reserve-lineage carry")?;
            Some((c, p.1.commitment_economic(&p.0)))
        }
    };
    vs::reserve::reserve_step(parent_carry.as_ref().map(|(c, d)| (c, d)), &read, &authority, siblings)
        .map_err(|e| format!("the reserve step: {}", e.0))?;
    let g = read.generation;
    let release_leaf = rec.stages_of(&format!("reserve {g} release leaf"), || {
        let p = econ_aggregation::release::prove::<StableProver>(envelope).map_err(agg)?;
        let proofs: Vec<&Node> = p.proofs.iter().collect();
        let f = EconomicFacts { release_run: Some(0), ..facts(vec![]) };
        let (claims, proof, stats) = work(std::slice::from_ref(p.run()), EconomicWork::Facts(&f)).map_err(agg)?;
        Ok(Many::of((), &p.stats, &proofs).then((claims, proof), &stats))
    })?;
    let history = siblings.to_vec();
    let (kids, rs) = match parent {
        None => (vec![release_leaf], EconomicReserveStep { parent: None, facts: 0, release: read, authority, history }),
        Some(p) => (vec![p.clone(), release_leaf], EconomicReserveStep { parent: Some(0), facts: 1, release: read, authority, history }),
    };
    let step = rec.stage(&format!("reserve {g} step"), || work(&kids, EconomicWork::ReserveStep(&rs)))?;
    let entry_leaf = authority_leaf(
        rec,
        &format!("reserve {g} entry authority leaf"),
        parts.entry_evidence,
        &r.entry.genesis,
        &r.entry.device,
        &r.entry.authority_position,
    )?;
    let discharge = EconomicDischarge { carry: 0, facts: 1 };
    rec.stage(&format!("reserve {g} discharge"), || work(&[step, entry_leaf], EconomicWork::Discharge(&discharge)))
}

/// The reserve-lineage carry a proof states (its proof not verified here). Whether it owes nothing is checked where
/// it is used: the head check refuses a carry that owes, the reserve step a parent that owes, and F_res a carry that
/// owes.
pub fn reserve_carry_of(node: &Node) -> Result<vs::reserve::Carry, String> {
    let s = node.0.economic.as_ref().ok_or("the reserve carry states nothing")?;
    econ_aggregation::reserve::carry_of(s).ok_or_else(|| "not a reserve-lineage carry".into())
}

// ── A faucet claim ──────────────────────────────────────────────────────────

/// The claimant's carry of its faucet claim at any position, from its parent carry (none at its register's first
/// position, where the step proves the activation state), the release Core accepted (`release`, exact bytes) and RC_n,
/// the reserve-lineage carry of that release (`reserve`, owing nothing): faucet step, merge, the authority leaf
/// (unless inherited) and the faucet successor leaf, the facts node proving F_res from RC_n, discharge.
pub fn prove_faucet(
    raw: &RawStep,
    release: &[u8],
    reserve: &Node,
    parent: Option<&Node>,
    history: &[D32],
    rec: &mut Recorder,
) -> Result<Node, String> {
    let i = raw.inputs()?;
    let f = vs::econ::faucet_step(&i, release).map_err(refused("Core's faucet claim"))?;
    let rc = reserve_carry_of(reserve)?;
    let fres = vs::reserve::claim_fact(&rc).map_err(|e| format!("F_res of the reserve carry: {}", e.0))?;
    let step = EconomicStep { step: EconomicStepKind::Faucet(f.clone()), position_prev: i.position_prev, root_prev: i.root_prev };
    let kids: Vec<Node> = parent.into_iter().cloned().collect();
    let stepped = rec.stage("faucet step", || step_node(&kids, &step))?;
    let owed = vs::econ_final_program::Owed::of_faucet(&f);
    let rest = rest_owed(&stepped, &owed, i.claim)?;
    let merge = EconomicMerge { claim: i.claim.to_vec(), owed, history: history.to_vec() };
    let carry = rec.stage("faucet merge", || work(std::slice::from_ref(&stepped), EconomicWork::Merge(&merge)))?;
    let o = &f.owed[3];
    let fs = vs::successor_stream::faucet_successor_fact(i.successor, &i.genesis, &i.device, &o.key).ok_or("Core's faucet claim evidence")?;
    let Some((last, kid_facts)) = rest.split_last() else {
        return Err("the faucet claim's merge owes nothing".into());
    };
    if *last != fres {
        return Err("the facts the merge owes are not the reserve carry's last: the reserve carry is another release's".into());
    }
    let succ = successor_leaf(rec, "faucet successor leaf", i.successor, o.key, o.message, Of::Faucet)?;
    let kid = owed_proven(rec, &i, kid_facts, vec![(fs, succ, Part::Proof)])?;
    let reserve_facts = EconomicFacts { reserve: Some(1), ..facts(vec![(0, kid_facts.to_vec())]) };
    let all = rec.stage("reserve fact", || work(&[kid, reserve.clone()], EconomicWork::Facts(&reserve_facts)))?;
    discharge(rec, carry, all)
}
