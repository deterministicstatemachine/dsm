// SPDX-License-Identifier: MIT OR Apache-2.0

//! The narrowed economic proof, made and checked with the economic engine (leanvm-e1). Every transition of a register
//! is one proof (`EconomicWork::Transition`): a debit or a burn ([`prove_payment`]), a token creation
//! ([`prove_create`]), a SoFi step ([`prove_sofi`]), a credit ([`prove_credit`], the payer's carry a second child) and
//! a faucet claim ([`prove_faucet`], RC_n a second child); the faucet reserve's lineage carry RC_n is one proof too
//! ([`extend_reserve`], the release read in one segment and its two signatures verified there once, the claimant being
//! a third party to the reserve). In each: the step over its parent carry (none at the register's first step), the
//! merge, the successor evidence read in one segment and the facts the merge lists, closed in one trace. The device's
//! own signatures, its authority evidence and token policies are not read in any of them: the first step states its
//! authority fact, every later step inherits it, and Core checks the current claim natively. There is no other path:
//! a shape one proof does not take is refused with the engine's plain reason.
//!
//! Both engines are pinned here: the economic engine's version and program, and beta's vault engine's (the crates
//! Core links), so a build that carries anything else refuses to prove.
//!
//! Pure: no storage, no network, no clock. Every proof is recorded as it ends (its cycles, committed words, proof bytes
//! and the process's peak resident memory), and named in the log as it starts and ends, so the host measures its time
//! from the log's own stamps.

use econ_aggregation::{
    aggregate_economic_work, AggregateProof, EconomicClaims, EconomicStatement, EconomicStepKind,
    EconomicTransition, EconomicWork, GuestVersion,
};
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
/// then from 559f564a... for a payment's one proof ([`prove_payment`]); then from 4c45500a... (through 602d6e39...) for
/// the step node taking no debit: a debit or a burn is that one proof alone, its evidence read in one segment, its
/// authority inherited; then from 307af8f1... for the step routine with no debit arm (a credit or a faucet claim);
/// then from 522769... for the merge refusing a debit outside a payment; then from 09cb6a52... for a payment's carried
/// token policy read as hashed bytes, not parsed (Core checks whether the token may move); then from 9cdc201b... for
/// no read but a payment's stating a debit's fact (no debit or burn successor leaf); then from c7a1fd5a... for one
/// proof per transition: a credit, a faucet claim, a creation and a SoFi step each one proof like a payment (a
/// credit's payer carry and a faucet claim's RC_n its second child), RC_n one proof, no authority read and no device
/// signature in any proof; then from 0d2d2b70... for every run no read takes (and the claim's S1 in the claim id)
/// entering its digests as its whole chunks' chaining values, so evidence of every length the store holds is one
/// proof; then from 7ce55110... for the proof programs no transition runs removed (the successor and release reads
/// one segment each, no carried policy's parse); then from 60317637... for a resolved SoFi position's one proof
/// ([`prove_resolved`]), which reads no settlement: one proof for a swap of any number of legs, a close and a release.
pub const ECON_PROGRAM_IV: &str =
    "82188860f3ac1e0c529a598bd0874cdfc22256599f03dd5633ef9985f9730a71";
/// Beta's vault engine: the crates Core links (research/leanvm), unchanged.
pub const VAULT_ENGINE_TAG: &[u8] = b"leanvm-b3";
/// Beta's vault program (the first program) under the vault engine.
pub const VAULT_PROGRAM_IV: &str =
    "a67e878f059545b98f6bd92cd2bac93c1eae09bf56ff863cba67477aaad659ab";

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The economic program's IV as this build computes it (compiling the program the first time).
pub fn econ_program_iv() -> String {
    hex(&econ_aggregation::guest_of(GuestVersion::V2)
        .bytecode()
        .fiat_shamir_iv())
}

/// Beta's vault program's IV as the vault engine this build links computes it. The program is compiled for the check
/// and dropped (about 112 MiB on the A16), unless a vault proof already holds it.
pub fn vault_program_iv() -> String {
    hex(&vault_aggregation::unified_guest_iv())
}

/// Both engines are the pinned ones, or what differs.
pub fn engines_pinned() -> Result<(), String> {
    if econ_verifier::TAG != ECON_ENGINE_TAG {
        return Err(format!(
            "the economic engine is {:?}, not leanvm-e1",
            String::from_utf8_lossy(econ_verifier::TAG)
        ));
    }
    if vault_verifier::TAG != VAULT_ENGINE_TAG {
        return Err(format!(
            "the vault engine is {:?}, not leanvm-b3",
            String::from_utf8_lossy(vault_verifier::TAG)
        ));
    }
    let econ = econ_program_iv();
    if econ != ECON_PROGRAM_IV {
        return Err(format!(
            "the economic program's IV is {econ}, not the pinned {ECON_PROGRAM_IV}"
        ));
    }
    let vault = vault_program_iv();
    if vault != VAULT_PROGRAM_IV {
        return Err(format!(
            "the vault program's IV is {vault}, not the pinned {VAULT_PROGRAM_IV}"
        ));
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
    let proof = AggregateProof::from_bytes_of(GuestVersion::V2, proof)
        .ok_or("a node's proof does not decode")?;
    Ok((claims, proof))
}

/// Appends `bytes` with a four-byte big-endian length.
pub fn put(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let n =
        u32::try_from(bytes.len()).map_err(|e| format!("a field of {} bytes: {e}", bytes.len()))?;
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

pub(super) type Made =
    Result<(EconomicClaims, AggregateProof, econ_isa::Stats), econ_aggregation::AggregateError>;

/// What a stage made: its proof, its cycles, its committed words and its proof's bytes.
pub(super) struct Many<T> {
    made: T,
    cycles: u64,
    committed_words: u64,
    proof_bytes: u64,
}

impl Recorder {
    pub fn new(label: String) -> Self {
        Recorder {
            label,
            stages: Vec::new(),
        }
    }

    pub(super) fn stage(
        &mut self,
        stage: &str,
        make: impl FnOnce() -> Made,
    ) -> Result<Node, String> {
        self.stages_of(stage, || {
            let (claims, proof, stats) = make().map_err(|e| format!("{e:?}"))?;
            let proof_bytes = proof.to_bytes().len() as u64;
            Ok(Many {
                made: (claims, proof),
                cycles: stats.cycles as u64,
                committed_words: stats.total_committed as u64,
                proof_bytes,
            })
        })
    }

    /// A stage that makes one proof, recorded as it ends. It waits for the process's one turn to prove, which a
    /// trade's own proof takes too, so its peak is its own.
    pub(super) fn stages_of<T>(
        &mut self,
        stage: &str,
        make: impl FnOnce() -> Result<Many<T>, String>,
    ) -> Result<T, String> {
        let _turn = crate::sdk::proving::TURN.blocking_lock();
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
        let peak_note = [peak_note, start_note, release_note]
            .into_iter()
            .filter(|n| !n.is_empty())
            .collect::<Vec<_>>()
            .join("; ");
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

fn work(kids: &[Node], w: EconomicWork<'_>) -> Made {
    aggregate_economic_work::<StableProver>(kids, 1, w)
}

/// A transition's one proof over `kids` (its parent carry, if any, then its source, if any).
fn transition(
    rec: &mut Recorder,
    stage: &str,
    kids: &[Node],
    t: &EconomicTransition<'_>,
) -> Result<Node, String> {
    rec.stage(stage, || work(kids, EconomicWork::Transition(t)))
}

/// The transition's input for a register's own step (no source child).
fn own_step<'a>(
    i: &vs::econ::StepInputs<'a>,
    step: EconomicStepKind<'a>,
    owed: vs::econ_final_program::Owed,
    history: &[D32],
) -> EconomicTransition<'a> {
    EconomicTransition {
        step,
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        claim: i.claim,
        owed,
        history: history.to_vec(),
        successor: i.successor,
        source: None,
    }
}

// ── A debit or a burn ───────────────────────────────────────────────────────

/// The payer's carry of its debit at `raw.position_prev + 1` (a transfer of any token, or a burn), from its parent
/// carry and its history witness, in one proof.
pub fn prove_payment(
    raw: &RawStep,
    parent: &Node,
    history: &[D32],
    rec: &mut Recorder,
) -> Result<Node, String> {
    let i = raw.inputs()?;
    let d = vs::econ::debit_step(&i).map_err(refused("Core's debit"))?;
    let what = if d.successor.kind == vs::facts::KIND_BURN {
        "burn"
    } else {
        "debit"
    };
    let owed = vs::econ_final_program::Owed::of(&d);
    let t = own_step(&i, EconomicStepKind::Debit(d), owed, history);
    transition(
        rec,
        &format!("{what} payment"),
        std::slice::from_ref(parent),
        &t,
    )
}

// ── A token creation ────────────────────────────────────────────────────────

/// The creator's carry of its token creation at `raw.position_prev + 1`, from its parent carry (none at its
/// register's first step) and its history witness, in one proof: its write set, the supply credited, the root, the
/// creation's identity and uniqueness and the protocol's fee. The anchored policy (`policy`) is Core's to check
/// natively; the reference here takes it so a creation Core refuses is refused before proving.
pub fn prove_create(
    raw: &RawStep,
    policy: &[u8],
    parent: Option<&Node>,
    history: &[D32],
    rec: &mut Recorder,
) -> Result<Node, String> {
    let i = raw.inputs()?;
    let c = vs::econ::create_step(&i, policy).map_err(refused("Core's creation"))?;
    let owed = vs::econ_final_program::Owed::of_create(&c);
    let t = own_step(&i, EconomicStepKind::Create(c, i.witness), owed, history);
    let kids: Vec<Node> = parent.into_iter().cloned().collect();
    transition(rec, "creation", &kids, &t)
}

// ── A single-root SoFi step ─────────────────────────────────────────────────

/// The trader's carry of its single-root SoFi step at `raw.position_prev + 1` (a setup, a market vault creation or an
/// escrow vault creation), from its parent carry (none at its register's first step) and its history witness, in one
/// proof.
pub fn prove_sofi(
    raw: &RawStep,
    parent: Option<&Node>,
    history: &[D32],
    rec: &mut Recorder,
) -> Result<Node, String> {
    let i = raw.inputs()?;
    let st = vs::econ::sofi_step(&i).map_err(refused("Core's SoFi step"))?;
    let owed = vs::econ_final_program::Owed::of_sofi(&st);
    let t = own_step(&i, EconomicStepKind::Sofi(st, i.witness), owed, history);
    let kids: Vec<Node> = parent.into_iter().cloned().collect();
    transition(rec, "sofi", &kids, &t)
}

// ── A resolved SoFi position ────────────────────────────────────────────────

/// A resolved SoFi position of this device at q (Core's `derive_resolved`): `C_q` as `K_root(q)` holds it, the
/// single-root parent's exact claim envelope (none for a conditional parent), and the outcome Core selected.
#[derive(Clone, Debug)]
pub struct RawResolved {
    pub held: Vec<u8>,
    pub parent_envelope: Option<Vec<u8>>,
    pub realized: bool,
}

/// The carry of a resolved SoFi position at q from its parent carry at q - 1 and its history witness, in one proof
/// (`EconomicWork::Resolved`), for a swap of any number of legs, a close or a release: `C_q` hashed to the claim
/// entry the carry states, F naming P at q, P naming the parent's register, position, root and claim, and the root
/// Core installs (Void the parent's, Realized P's realize root). Core establishes the rest when the position is
/// current: F's signature, the verdicts selecting the outcome, the settlement and its effect, the vault side,
/// finality.
pub fn prove_resolved(
    raw: &RawResolved,
    parent: &Node,
    history: &[D32],
    rec: &mut Recorder,
) -> Result<Node, String> {
    let resolved = vs::econ_resolved_program::Resolved {
        held: &raw.held,
        parent_envelope: raw.parent_envelope.as_deref(),
        realized: raw.realized,
    };
    let w = econ_aggregation::EconomicResolved {
        resolved,
        history: history.to_vec(),
    };
    rec.stage("resolved", || {
        work(std::slice::from_ref(parent), EconomicWork::Resolved(&w))
    })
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
/// debit (`payer`, as Core accepted it), the payer's carry of it (owing nothing, asked of `payer_carry` once the
/// credit's inputs are read), and the payee's history witness, in one proof: the payer's carry is verified in it as
/// its second child, its terms the source.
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
    let (manifest, acceptance_addr) =
        vs::econ::faucet_manifest(&own.manifest).map_err(refused("the credit's manifest"))?;
    let witness =
        vs::econ::credit_witness(&own.witness).map_err(refused("the credit's witness"))?;
    let (embedded_parent, c_dsm_plus) =
        vs::econ::successor_pair(&own.successor).map_err(refused("the credit's successor"))?;
    let (authority, _) = vs::econ::authority(
        &own.authority,
        &own.genesis,
        &own.device,
        &manifest.authority_position,
    )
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
    let owed =
        vs::econ_final_program::Owed::of_credit(&c).map_err(refused("the credit's owed values"))?;
    let payer_carry = payer_carry()?;
    let mut kids: Vec<Node> = parent.into_iter().cloned().collect();
    let source = kids.len();
    kids.push(payer_carry);
    let t = EconomicTransition {
        step: EconomicStepKind::Credit(c),
        position_prev: own.position_prev,
        root_prev: own.root_prev,
        claim: &own.claim,
        owed,
        history: history.to_vec(),
        successor: &own.successor,
        source: Some(source),
    };
    transition(rec, "credit", &kids, &t)
}

// ── The faucet reserve's lineage ────────────────────────────────────────────

/// The reserve-lineage carry RC_n a release makes (`envelope`, Core's exact bytes as its successor cell holds them):
/// extending `parent` (RC_{n-1} owing nothing), or R_0 when `parent` is None (n = 1). `siblings` are the siblings of
/// leaf n under the parent's history (the empty tree's at n = 1). In one proof (`econ_aggregation::reserve::extend`):
/// the release read in one segment, its two signatures verified there once, and the reserve step. The reference checks
/// the release and the step first, so nothing is proven for a step it refuses.
pub fn extend_reserve(
    parent: Option<&Node>,
    envelope: &[u8],
    siblings: &[D32],
    rec: &mut Recorder,
) -> Result<Node, String> {
    let g = vs::reserve::release_read(envelope)
        .ok_or("the release does not decode as Core decodes it")?
        .generation;
    rec.stages_of(&format!("reserve {g} step"), || {
        let (node, stats) =
            econ_aggregation::reserve::extend::<StableProver>(parent, envelope, siblings)
                .map_err(|e| format!("{e:?}"))?;
        let proof_bytes = node.1.to_bytes().len() as u64;
        Ok(Many {
            made: node,
            cycles: stats.cycles as u64,
            committed_words: stats.total_committed as u64,
            proof_bytes,
        })
    })
}

/// The reserve-lineage carry a proof states (its proof not verified here). Whether it owes nothing is checked where
/// it is used: the head check refuses a carry that owes, the reserve step a parent that owes, and F_res a carry that
/// owes.
pub fn reserve_carry_of(node: &Node) -> Result<vs::reserve::Carry, String> {
    let s = node
        .0
        .economic
        .as_ref()
        .ok_or("the reserve carry states nothing")?;
    econ_aggregation::reserve::carry_of(s).ok_or_else(|| "not a reserve-lineage carry".into())
}

// ── A faucet claim ──────────────────────────────────────────────────────────

/// The claimant's carry of its faucet claim at any position, from its parent carry (none at its register's first
/// position), the release Core accepted (`release`, exact bytes) and RC_n, the reserve-lineage carry of that release
/// (`reserve`, owing nothing), in one proof: RC_n is verified in it as its second child, its F_res the claim's.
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
    vs::reserve::claim_fact(&rc).map_err(|e| format!("F_res of the reserve carry: {}", e.0))?;
    let owed = vs::econ_final_program::Owed::of_faucet(&f);
    let of = owed
        .faucet
        .as_ref()
        .ok_or("the faucet claim's owed values")?;
    let named = (
        of.release_addr,
        of.generation,
        i.genesis,
        i.device,
        i.position_prev.checked_add(1),
    );
    if (
        rc.step,
        rc.generation,
        rc.recipient_genesis,
        rc.recipient_device,
        Some(rc.position),
    ) != named
    {
        return Err(
            "the claim's F_res is not the reserve carry's: the reserve carry is another release's"
                .into(),
        );
    }
    let mut kids: Vec<Node> = parent.into_iter().cloned().collect();
    let source = kids.len();
    kids.push(reserve.clone());
    let t = EconomicTransition {
        source: Some(source),
        ..own_step(&i, EconomicStepKind::Faucet(f), owed, history)
    };
    transition(rec, "faucet claim", &kids, &t)
}
