// SPDX-License-Identifier: MIT OR Apache-2.0

//! The narrowed economic proof, made and checked with the economic engine (leanvm-e1): a debit's carry (step, merge,
//! successor leaf, the authority leaf and facts when the step does not inherit its authority, discharge) and a credit's
//! carry (step, merge, facts with the payer's carry as the source, discharge; a register's first credit also proves
//! its authority leaf and folds the two lists); the faucet reserve's lineage carry RC_n (release leaf, reserve step,
//! the entry's authority leaf, reserve discharge) and a faucet claim's carry discharged against it (step, merge, the
//! authority and faucet successor leaves, the facts node proving F_res from RC_n, discharge). The stages are the
//! research build's (`measure_payments`, the `fold` layout), from the exact objects Core produced and accepted, which
//! the caller supplies.
//!
//! Both engines are pinned here: the economic engine's version and program, and beta's vault engine's (the crates
//! Core links), so a build that carries anything else refuses to prove.
//!
//! Pure: no storage, no network, no clock. Every stage is recorded as it ends (its cycles, committed words, proof bytes
//! and the process's peak resident memory), and named in the log as it starts and ends, so the host measures its time
//! from the log's own stamps.

use econ_aggregation::{
    aggregate_economic, aggregate_economic_work, AggregateProof, EconomicClaims, EconomicDischarge, EconomicFacts,
    EconomicKind, EconomicMerge, EconomicReserveStep, EconomicStatement, EconomicStep, EconomicStepKind, EconomicWork,
    GuestVersion, OutputClaims,
};
use econ_isa::Prover as _;
use econ_prover::StableProver;
use econ_vault_step as vs;

pub type D32 = [u8; 32];

/// A proof of the second program and what it states.
pub type Node = (EconomicClaims, AggregateProof);

/// The economic engine's version: its own, apart from beta's vault engine.
pub const ECON_ENGINE_TAG: &[u8] = b"leanvm-e1";
/// The economic program (the second program, the narrowed carry's) under the economic engine.
pub const ECON_PROGRAM_IV: &str = "37f44486f60753ee30483e45137716c2cfab08cd184147a5be63eab6a9055936";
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

type Made = Result<(EconomicClaims, AggregateProof, econ_isa::Stats), econ_aggregation::AggregateError>;

impl Recorder {
    pub fn new(label: String) -> Self {
        Recorder { label, stages: Vec::new() }
    }

    fn stage(&mut self, stage: &str, make: impl FnOnce() -> Made) -> Result<Node, String> {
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
        let (claims, proof, stats) = made.map_err(|e| format!("{stage}: {e:?}"))?;
        let (peak_rss_kb, peak_note) = match (reset, super::memory::peak_rss_kb()) {
            (Ok(()), Ok(kb)) => (Some(kb), String::new()),
            (Err(e), Ok(kb)) => (Some(kb), format!("the peak since the process started: {e}")),
            (_, Err(e)) => (None, e),
        };
        let peak_note = [peak_note, start_note, release_note].into_iter().filter(|n| !n.is_empty()).collect::<Vec<_>>().join("; ");
        let record = StageRecord {
            stage: stage.to_string(),
            cycles: stats.cycles as u64,
            committed_words: stats.total_committed as u64,
            proof_bytes: proof.to_bytes().len() as u64,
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
        Ok((claims, proof))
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
        release: None,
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

/// The facts a merge leaves owed after the list its step started (the authority's unless inherited, then the
/// successor's, and a credit's source).
fn rest_owed(step: &Node, owed: &vs::econ_final_program::Owed, claim: &[u8]) -> Result<Vec<D32>, String> {
    let s = step.0.economic.ok_or("the step states nothing")?;
    let slot = vs::econ_final_program::slot_of(EconomicKind::Step.mark(), s.position, s.digests());
    let (fin, _) = vs::econ::claim(claim).map_err(refused("the claim"))?;
    Ok(vs::econ_final_program::owed_facts(&slot, owed, &fin))
}

// ── A debit ─────────────────────────────────────────────────────────────────

/// The payer's carry of its debit at `raw.position_prev + 1`, from its parent carry and its history witness.
pub fn prove_debit(raw: &RawStep, parent: &Node, history: &[D32], rec: &mut Recorder) -> Result<Node, String> {
    let i = raw.inputs()?;
    let d = vs::econ::debit_step(&i).map_err(refused("Core's debit"))?;
    let step = EconomicStep { step: EconomicStepKind::Debit(d.clone()), position_prev: i.position_prev, root_prev: i.root_prev };
    let stepped = rec.stage("debit step", || step_node(std::slice::from_ref(parent), &step))?;
    let owed = vs::econ_final_program::Owed::of(&d);
    let rest = rest_owed(&stepped, &owed, i.claim)?;
    let merge = EconomicMerge { claim: i.claim.to_vec(), owed, history: history.to_vec() };
    let carry = rec.stage("debit merge", || work(std::slice::from_ref(&stepped), EconomicWork::Merge(&merge)))?;
    let s2 = &d.owed[3];
    let fs = vs::econ_final_program::successor_fact_unchecked(i.successor, &s2.key, &s2.message);
    let succ_facts = EconomicFacts { successor: Some((i.successor.to_vec(), s2.key, s2.message)), ..facts(vec![]) };
    let succ = rec.stage("successor leaf", || work(&[], EconomicWork::Facts(&succ_facts)))?;
    let all = if rest.len() == 2 {
        let fa = vs::econ_final_program::authority_fact_of(i.authority).ok_or("Core's authority evidence")?;
        if rest != [fa, fs] {
            return Err("the facts the merge owes are not the authority's and the successor's".into());
        }
        let auth_facts = EconomicFacts { authority: Some(i.authority.to_vec()), ..facts(vec![]) };
        let auth = rec.stage("authority leaf", || work(&[], EconomicWork::Facts(&auth_facts)))?;
        let joined = facts(vec![(0, vec![fa]), (1, vec![fs])]);
        rec.stage("facts", || work(&[auth, succ], EconomicWork::Facts(&joined)))?
    } else {
        if rest != [fs] {
            return Err("the fact the merge owes is not the successor's".into());
        }
        succ
    };
    let discharge = EconomicDischarge { carry: 0, facts: 1 };
    rec.stage("discharge", || work(&[carry, all], EconomicWork::Discharge(&discharge)))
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
/// The credit step and merge read only the payer's debit, so the payer's carry is asked of `payer_carry` after them:
/// the payee proves both while the payer is still proving.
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
    let first = c.position_prev == 0;
    let step = EconomicStep { step: EconomicStepKind::Credit(c.clone()), position_prev: c.position_prev, root_prev: c.root_prev };
    let kids: Vec<Node> = parent.into_iter().cloned().collect();
    let step_proof = rec.stage("credit step", || step_node(&kids, &step))?;
    let owed = vs::econ_final_program::Owed::of_credit(&c).map_err(refused("the credit's owed values"))?;
    let merge = EconomicMerge { claim: own.claim.clone(), owed, history: history.to_vec() };
    let carry = rec.stage("credit merge", || work(&[step_proof], EconomicWork::Merge(&merge)))?;
    let payer_carry = &payer_carry()?;
    let sign = vs::econ_program::credit_sign_digest(&c);
    let succ = Some((own.successor.clone(), c.authority.key, sign));
    let source_facts = EconomicFacts { credit_successor: succ, source: Some(0), ..facts(vec![]) };
    let all = if first {
        let fa = vs::econ_final_program::authority_fact_of(&own.authority).ok_or("Core's authority evidence")?;
        let auth_facts = EconomicFacts { authority: Some(own.authority.clone()), ..facts(vec![]) };
        let auth = rec.stage("authority leaf", || work(&[], EconomicWork::Facts(&auth_facts)))?;
        let facts_node = rec.stage("credit facts", || work(std::slice::from_ref(payer_carry), EconomicWork::Facts(&source_facts)))?;
        let p = payer_carry.0.economic.ok_or("the payer's carry states nothing")?;
        let src = vs::credit_facts::source(&p.network, &p.genesis, &p.device, p.position, &p.anchors);
        let fc = vs::econ_final_program::credit_successor_fact_unchecked(&own.successor, &c.authority.key, &sign);
        let folded = facts(vec![(0, vec![fa]), (1, vec![fc, src])]);
        rec.stage("fold", || work(&[auth, facts_node], EconomicWork::Facts(&folded)))?
    } else {
        rec.stage("credit facts", || work(std::slice::from_ref(payer_carry), EconomicWork::Facts(&source_facts)))?
    };
    let discharge = EconomicDischarge { carry: 0, facts: 1 };
    rec.stage("discharge", || work(&[carry, all], EconomicWork::Discharge(&discharge)))
}

// ── The faucet reserve's lineage ────────────────────────────────────────────

/// The reserve-lineage carry RC_n a release makes (`envelope`, Core's exact bytes as its successor cell holds them):
/// extending `parent` (RC_{n-1} owing nothing), or R_0 when `parent` is None (n = 1). `siblings` are the 32 siblings
/// of leaf n under the parent's history (the empty tree's at n = 1). The reference checks the release and the step
/// first (Core's decoding, era, entitlement and signatures, then `release_constructible` against the parent's state and
/// the siblings against its history), so nothing is proven for a step it refuses. Four proofs: the release leaf, the
/// reserve step, the release's entry's authority leaf, the reserve discharge.
pub fn extend_reserve(parent: Option<&Node>, envelope: &[u8], siblings: &[D32], rec: &mut Recorder) -> Result<Node, String> {
    vs::econ_final_program::release_fact(envelope).map_err(|e| format!("the release has no release fact: {e:?}"))?;
    let read = vs::reserve::release_read(envelope).ok_or("the release does not decode as Core decodes it")?;
    let (r, parts) = vs::econ::release(envelope).map_err(refused("the release"))?;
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
    let release_facts = EconomicFacts { release: Some(envelope.to_vec()), ..facts(vec![]) };
    let release_leaf = rec.stage(&format!("reserve {g} release leaf"), || work(&[], EconomicWork::Facts(&release_facts)))?;
    let history = siblings.to_vec();
    let (kids, rs) = match parent {
        None => (vec![release_leaf], EconomicReserveStep { parent: None, facts: 0, release: read, authority, history }),
        Some(p) => (vec![p.clone(), release_leaf], EconomicReserveStep { parent: Some(0), facts: 1, release: read, authority, history }),
    };
    let step = rec.stage(&format!("reserve {g} step"), || work(&kids, EconomicWork::ReserveStep(&rs)))?;
    let entry_facts = EconomicFacts { authority: Some(parts.entry_evidence.to_vec()), ..facts(vec![]) };
    let entry_leaf = rec.stage(&format!("reserve {g} entry authority leaf"), || work(&[], EconomicWork::Facts(&entry_facts)))?;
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

/// The claimant's carry of its faucet claim at its register's first position, from the release Core accepted
/// (`release`, exact bytes) and RC_n, the reserve-lineage carry of that release (`reserve`, owing nothing): faucet
/// step, merge, the authority leaf (unless inherited) and the faucet successor leaf, the facts node proving F_res from
/// RC_n, discharge. A claim at a later position is refused: the step proves the activation state only.
pub fn prove_faucet(raw: &RawStep, release: &[u8], reserve: &Node, history: &[D32], rec: &mut Recorder) -> Result<Node, String> {
    if raw.position_prev != 0 {
        return Err(format!(
            "a faucet claim at position {}: the narrowed carry proves a faucet claim at a register's first position only",
            raw.position_prev.saturating_add(1)
        ));
    }
    let i = raw.inputs()?;
    let f = vs::econ::faucet_step(&i, release).map_err(refused("Core's faucet claim"))?;
    let rc = reserve_carry_of(reserve)?;
    let fres = vs::reserve::claim_fact(&rc).map_err(|e| format!("F_res of the reserve carry: {}", e.0))?;
    let step = EconomicStep { step: EconomicStepKind::Faucet(f.clone()), position_prev: i.position_prev, root_prev: i.root_prev };
    let stepped = rec.stage("faucet step", || step_node(&[], &step))?;
    let owed = vs::econ_final_program::Owed::of_faucet(&f);
    let rest = rest_owed(&stepped, &owed, i.claim)?;
    let merge = EconomicMerge { claim: i.claim.to_vec(), owed, history: history.to_vec() };
    let carry = rec.stage("faucet merge", || work(std::slice::from_ref(&stepped), EconomicWork::Merge(&merge)))?;
    let o = &f.owed[3];
    let fs = vs::econ_final_program::faucet_successor_fact_unchecked(i.successor, &o.key, &o.message);
    let succ_facts = EconomicFacts { faucet_successor: Some((i.successor.to_vec(), o.key, o.message)), ..facts(vec![]) };
    let succ = rec.stage("faucet successor leaf", || work(&[], EconomicWork::Facts(&succ_facts)))?;
    let (kid, kid_facts) = if rest.len() == 3 {
        let fa = vs::econ_final_program::authority_fact_of(i.authority).ok_or("Core's authority evidence")?;
        if rest != [fa, fs, fres] {
            return Err("the facts the merge owes are not the authority's, the faucet successor's and the reserve carry's".into());
        }
        let auth_facts = EconomicFacts { authority: Some(i.authority.to_vec()), ..facts(vec![]) };
        let auth = rec.stage("authority leaf", || work(&[], EconomicWork::Facts(&auth_facts)))?;
        let joined = facts(vec![(0, vec![fa]), (1, vec![fs])]);
        (rec.stage("facts", || work(&[auth, succ], EconomicWork::Facts(&joined)))?, vec![fa, fs])
    } else {
        if rest != [fs, fres] {
            return Err("the facts the merge owes are not the faucet successor's and the reserve carry's".into());
        }
        (succ, vec![fs])
    };
    let reserve_facts = EconomicFacts { reserve: Some(1), ..facts(vec![(0, kid_facts)]) };
    let all = rec.stage("reserve fact", || work(&[kid, reserve.clone()], EconomicWork::Facts(&reserve_facts)))?;
    let discharge = EconomicDischarge { carry: 0, facts: 1 };
    rec.stage("discharge", || work(&[carry, all], EconomicWork::Discharge(&discharge)))
}
