//! The setups a SoFi conditional position's validation fetches (`guests/sofi_setups.py`, research build), one leg a
//! segment: each leg's setup recognized (its signature verified under its own key in the proof that holds it),
//! compared with P and the leg as conformance item 7 and validation's `setup_signed` and `setup_valid` compare it, and
//! the claim the trader's lineage accepted at the setup's position read against the history root P's trader's carry
//! states (an ancestry witness), never from an older proof.
//!
//! Three parts, as the exercise reader's:
//! - the reference: [`resolve`], what this reader accepts of the fetch, giving its fact ([`Resolved::fact`]), and
//!   [`Resolved::binds`], what the carry compares between it and F_claim;
//! - the program's side: the state between two segments ([`State`]) and its digest;
//! - a plan of segments, one a leg ([`Plan`]), a segment's hints ([`Plan::hints`]) and its statement.
use crate::econ::TAG_CELL_ENTRY;
use crate::history::{self, Entry};
use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
use crate::sofi_claim_program as claim;
use crate::sofi_exercise_program as exercise;
use crate::spx::{PK_BYTES, SIG_BYTES};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_setups.py");
/// The tag of a state's digest, the start's, and the fact's key `H(tag || 0)`.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-setups-stream/state/v1";
pub const TAG_START: &[u8] = b"DSM/economic-proof/sofi-setups-stream/start/v1";
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-setups/v1";
/// The state's cells (`SU_STW`) and a segment's (`SU_NB`); where the claim starts in them and its length (a
/// single-root claim with a SPX256f signature, `econ_final_program::CLAIM_BYTES`).
pub const STATE_CELLS: usize = 27;
pub const SRC_CELLS: usize = 3154;
pub const CLAIM_AT: usize = 288;
pub const CLAIM_BYTES: usize = crate::econ_final_program::CLAIM_BYTES;
/// A setup body's length, and the setup envelope's: the signed object's head (10), the body, the algorithm and the
/// signature's length (6), the signature.
pub const SETUP_BODY: usize = 242;
pub const SETUP_BYTES: usize = 10 + SETUP_BODY + 6 + SIG_BYTES;

const CONSTANTS: &str = "# ======================================================================== sofi setups: constants";
const FUNCTIONS: &str = "# ======================================================================== sofi setups: functions";

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

fn bit(x: bool) -> F128 {
    F128::new(u64::from(x), 0)
}

fn key_cells(k: &[u8; PK_BYTES]) -> [F128; 4] {
    let (a, b): (D32, D32) = (k[..32].try_into().expect("32"), k[32..].try_into().expect("32"));
    let ([c0, c1], [c2, c3]) = (cells(&a), cells(&b));
    [c0, c1, c2, c3]
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders (the streams' start constants are the claim program's and the exercise's).
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("SU_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("SU_START", &start_digest()));
    out.extend(pair("SU_KFACT", &h(TAG_FACT, &[])));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the exercise reader's source,
/// the history accumulator's functions, then this file's constants and functions.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = exercise::source_with(main);
    let hx_functions = "# ======================================================================== history: functions";
    let hx_bench = "# ======================================================================== history: benchmark";
    let (hx_consts, hx_rest) = history::SOURCE.split_once(hx_functions).expect("the history program's functions");
    let (hx_defs, _) = hx_rest.split_once(hx_bench).expect("the history program's benchmark");
    // The history file's constants after its import, but those the base defines already (the IV, the tower's).
    let defined = |l: &str| l.split_once(" = ").is_some_and(|(k, _)| base.contains(&format!("\n{k} = ")));
    let hx_consts: String =
        hx_consts.lines().filter(|l| !l.starts_with("from ") && !defined(l)).collect::<Vec<_>>().join("\n");
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!(
        "{}\n{hx_consts}\n{consts}\n{}\n{hx_functions}{hx_defs}\n{defs}\n{}",
        &base[..fn_at],
        &base[fn_at..main_at],
        &base[main_at..]
    );
    for (k, v) in history::placeholders(history::Kind::Fixed) {
        map.entry(k).or_insert(v);
    }
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi setups program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

// ── the reference ───────────────────────────────────────────────────────────────────────────────────────────────

/// Why a fetch is refused (no proof of it).
pub type Refused = &'static str;

/// What the reader takes of P (F_claim states each, for the carry to compare): its trader, its position and key;
/// and the network and history root of P's trader's carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trader {
    pub network: D32,
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub key: [u8; PK_BYTES],
    pub history: D32,
    /// F's identity's two cells (the exercise's challenge and weight): the closure setups' fingerprint's.
    pub z: F128,
    pub al: F128,
}

/// One leg's fetch: the leg's vault id and parent root (P's), the setup envelope fetched under its setup reference,
/// and the claim the lineage accepted at the setup's position with its root and its ancestry witness under the
/// history root (absent when the reader needs none).
#[derive(Clone, Debug)]
pub struct LegFetch {
    pub vault_id: D32,
    pub parent_root: D32,
    pub setup: Vec<u8>,
    pub claim: Option<Vec<u8>>,
    pub siblings: Vec<D32>,
    /// Whether the exercise's closure carries this setup: the exercise reader then verified and hashed it, and this
    /// reader takes its fields into the closure setups' fingerprint instead of verifying or hashing it again.
    pub closure: bool,
}

/// A setup body's fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupBody {
    /// The whole envelope, and the body's bytes.
    pub envelope: Vec<u8>,
    pub bytes: Vec<u8>,
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub vault_id: D32,
    pub claim_ref: D32,
    pub key: [u8; PK_BYTES],
    pub signature: Vec<u8>,
}

fn d32(b: &[u8]) -> D32 {
    b.try_into().expect("32 bytes")
}

/// `recognize_setup`: a signed SoFi object (0x005c, schema 1) of a setup body (0x0036, 242 bytes, SPX256f), its
/// signature SPX256f's length and verifying under the body's own key over m_setup.
pub fn recognize(env: &[u8]) -> Result<SetupBody, Refused> {
    let body = parse(env).ok_or("the setup is not recognized")?;
    if !crate::spx::verifies(&body.key, &signing_digest(&body.bytes), &body.signature) {
        return Err("the setup is not recognized");
    }
    Ok(body)
}

/// A setup envelope's layout and fields, its signature unchecked.
pub fn parse(env: &[u8]) -> Option<SetupBody> {
    const NO: Option<SetupBody> = None;
    if env.len() != SETUP_BYTES || env[..6] != [0x00, 0x5c, 0x00, 0x01, 0x00, 0x36] {
        return NO;
    }
    if env[6..10] != (SETUP_BODY as u32).to_be_bytes() {
        return NO;
    }
    let body = &env[10..10 + SETUP_BODY];
    let tail = &env[10 + SETUP_BODY..16 + SETUP_BODY];
    if body[..4] != [0x00, 0x36, 0x00, 0x01] || body[172..178] != [0x00, 0x02, 0x00, 0x00, 0x00, 0x40] {
        return NO;
    }
    if tail[..2] != [0x00, 0x02] || tail[2..] != (SIG_BYTES as u32).to_be_bytes() {
        return NO;
    }
    loose(env)
}

/// The fields at a setup envelope's fixed offsets, whatever its head, tail and length say (at least its head, body
/// and tail): what a prover hands the program for an envelope the reference refuses.
pub fn loose(env: &[u8]) -> Option<SetupBody> {
    if env.len() < 16 + SETUP_BODY {
        return None;
    }
    let body = &env[10..10 + SETUP_BODY];
    let key: [u8; PK_BYTES] = body[178..242].try_into().expect("64");
    let signature = env[16 + SETUP_BODY..].to_vec();
    Some(SetupBody {
        envelope: env.to_vec(),
        bytes: body.to_vec(),
        genesis: d32(&body[4..36]),
        device: d32(&body[36..68]),
        position: u64::from_be_bytes(body[68..76].try_into().expect("8")),
        vault_id: d32(&body[76..108]),
        claim_ref: d32(&body[108..140]),
        key,
        signature,
    })
}

/// rho and m_setup over a setup body (`derive::setup_ref`, `derive::setup_signing_digest`).
pub fn setup_ref(body: &[u8]) -> D32 {
    h(exercise::TAG_SETUP_REF, &[body])
}

pub fn signing_digest(body: &[u8]) -> D32 {
    h(exercise::TAG_SETUP_SIGN, &[body])
}

/// What one leg sets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegRead {
    pub body: SetupBody,
    pub rho: D32,
    /// The setup's cell-entry id over its whole envelope (zero for a setup the closure carries: the exercise holds
    /// its bytes and the fingerprint binds them).
    pub entry_id: D32,
    pub closure: bool,
    /// Another trader, another vault, another key than P's; the setup not before P.
    pub other_trader: bool,
    pub other_vault: bool,
    pub other_key: bool,
    pub late: bool,
    /// With the claim read: the root its history leaf holds, and whether its reference is another than the setup
    /// names.
    pub claim_root: Option<D32>,
    pub other_claim: bool,
    /// With the claim read at a resolved SoFi position: C_q's canonical bytes (`derive::resolution_claim(P', F')`).
    pub resolution_claim: Option<Vec<u8>>,
}

impl LegRead {
    pub fn needs_claim(&self) -> bool {
        !(self.other_trader || self.other_vault || self.other_key || self.late)
    }
    pub fn conformance_invalid(&self) -> bool {
        self.other_trader || self.other_vault || self.late
    }
    pub fn validation_invalid(&self) -> bool {
        self.other_trader || self.other_vault || self.other_key || self.other_claim
    }
}

/// What a prover would give for one leg, whatever the reference says of it (the setup parsed, its signature
/// unchecked; the claim's root from its bytes, its history leaf unchecked): to show the program refuses what the
/// reference refuses.
pub fn prover_read(p: &Trader, leg: &LegFetch) -> Option<LegRead> {
    let body = loose(&leg.setup)?;
    let mut r = flags(p, leg, body);
    if r.needs_claim() {
        let claim = leg.claim.as_ref()?;
        if is_sofi_claim(claim) {
            let c = claim::resolve_unsigned(claim).ok()?;
            let root = sofi_at(p, r.body.position, claim, &leg.siblings).map_or(c.realize_root, |(_, root)| root);
            r.claim_root = Some(root);
            r.other_claim = c.claim_ref() != r.body.claim_ref;
            r.resolution_claim = Some(c.resolution_claim());
        } else {
            r.claim_root = Some(crate::econ::claim(claim).ok()?.0.root);
            r.other_claim = h(exercise::TAG_ROOT_CLAIM_ENVELOPE, &[claim]) != r.body.claim_ref;
        }
    }
    Some(r)
}

fn flags(p: &Trader, leg: &LegFetch, body: SetupBody) -> LegRead {
    let rho = setup_ref(&body.bytes);
    LegRead {
        entry_id: if leg.closure { [0; 32] } else { h(TAG_CELL_ENTRY, &[&body.envelope]) },
        closure: leg.closure,
        other_trader: body.genesis != p.genesis || body.device != p.device,
        other_vault: body.vault_id != leg.vault_id,
        other_key: body.key != p.key,
        late: body.position >= p.position,
        body,
        rho,
        claim_root: None,
        other_claim: false,
        resolution_claim: None,
    }
}

/// Whether a claim's bytes are a 0x007A claim (a SoFi conditional position's root cell) rather than a single-root one.
pub fn is_sofi_claim(claim: &[u8]) -> bool {
    claim.starts_with(&[0x00, 0x7A])
}

/// The claim the lineage accepted at a resolved SoFi position: C_q from the 0x007A claim `claim` (F''s signature not
/// checked again), and the root its leaf holds of the two C_q commits (the one the position selected), found by the
/// witness folding to `history`.
fn sofi_at(p: &Trader, position: u64, claim: &[u8], siblings: &[D32]) -> Result<(claim::Resolved, D32), Refused> {
    let c = claim::resolve_unsigned(claim).map_err(|_| "the claim at the setup's position does not decode")?;
    let leaf = |root: D32| {
        history::leaf(&Entry {
            network: p.network,
            genesis: p.genesis,
            device: p.device,
            position,
            claim: h(TAG_CELL_ENTRY, &[claim]),
            root,
        })
    };
    [c.realize_root, c.void_root]
        .into_iter()
        .find(|&r| history::fold(leaf(r), position, siblings) == p.history)
        .map(|r| (c.clone(), r))
        .ok_or("the claim is not the one the history holds at the setup's position")
}

/// Reads one leg against P.
pub fn read_leg(p: &Trader, leg: &LegFetch) -> Result<LegRead, Refused> {
    // A setup the closure carries is verified by the exercise reader; here its layout and fields only.
    let body = if leg.closure { parse(&leg.setup).ok_or("the setup is not recognized")? } else { recognize(&leg.setup)? };
    let mut r = flags(p, leg, body);
    if r.needs_claim() {
        let claim = leg.claim.as_ref().ok_or("no claim accepted at the setup's position")?;
        let fits = match leg.siblings.len() {
            history::DEPTH => r.body.position < 1 << 32,
            history::TOP => true,
            _ => false,
        };
        if is_sofi_claim(claim) {
            if !fits {
                return Err("the witness is not of the history's 32 or 64 levels at the setup's position");
            }
            let (c, root) = sofi_at(p, r.body.position, claim, &leg.siblings)?;
            r.claim_root = Some(root);
            r.other_claim = c.claim_ref() != r.body.claim_ref;
            r.resolution_claim = Some(c.resolution_claim());
            return Ok(r);
        }
        if claim.len() != CLAIM_BYTES {
            return Err("the claim at the setup's position is not a single-root claim");
        }
        let (decoded, _) = crate::econ::claim(claim).map_err(|_| "the claim at the setup's position does not decode")?;
        if !fits {
            return Err("the witness is not of the history's 32 or 64 levels at the setup's position");
        }
        let entry = Entry {
            network: p.network,
            genesis: p.genesis,
            device: p.device,
            position: r.body.position,
            claim: h(TAG_CELL_ENTRY, &[claim]),
            root: decoded.root,
        };
        if history::fold(history::leaf(&entry), r.body.position, &leg.siblings) != p.history {
            return Err("the claim is not the one the history holds at the setup's position");
        }
        r.claim_root = Some(decoded.root);
        r.other_claim = h(exercise::TAG_ROOT_CLAIM_ENVELOPE, &[claim]) != r.body.claim_ref;
    }
    Ok(r)
}

/// What the reader states of a fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub trader: Trader,
    /// The plain BLAKE3 of the legs' (vault id, parent root, rho) items: F_claim's legs digest when the setups are
    /// the ones P's legs name.
    pub legs_digest: D32,
    pub legs: u64,
    /// The plain BLAKE3 of the setups' cell-entry ids, in P's leg order: what acceptance compares with the bytes the
    /// storage nodes hold under each setup reference.
    pub setups_digest: D32,
    pub conformance_invalid: bool,
    pub validation_invalid: bool,
    /// The product of (z + a setup's element, `exercise::setup_element`) over the legs whose setup the closure
    /// carries: the carry compares it with the exercise's closure setups' fingerprint (an S1 obligation).
    pub setups_fingerprint: F128,
    pub reads: Vec<LegRead>,
}

/// A leg's factor in the closure setups' fingerprint: one unless the closure carries its setup.
pub fn fingerprint_factor(p: &Trader, r: &LegRead) -> F128 {
    if r.closure { p.z + exercise::setup_element(p.al, &r.body.bytes, &r.rho) } else { F128::new(1, 0) }
}

/// The fetch read in P's leg order.
pub fn resolve(p: &Trader, legs: &[LegFetch]) -> Result<Resolved, Refused> {
    if legs.is_empty() {
        return Err("no legs");
    }
    let mut reads = Vec::new();
    for leg in legs {
        reads.push(read_leg(p, leg)?);
    }
    Ok(resolved_of(p, legs, reads))
}

/// The fact of `legs` read as `reads`, whether or not the reference accepts them.
pub fn resolved_of(p: &Trader, legs: &[LegFetch], reads: Vec<LegRead>) -> Resolved {
    let (mut ls, mut se) = (Hash::default(), Hash::default());
    for (leg, r) in legs.iter().zip(&reads) {
        ls.absorb(&[leg.vault_id, leg.parent_root, r.rho].concat());
        se.absorb(&r.entry_id);
    }
    Resolved {
        trader: p.clone(),
        legs_digest: ls.finalize(),
        setups_digest: se.finalize(),
        legs: legs.len() as u64,
        conformance_invalid: reads.iter().any(LegRead::conformance_invalid),
        validation_invalid: reads.iter().any(LegRead::validation_invalid),
        setups_fingerprint: reads.iter().fold(F128::new(1, 0), |fp, r| fp * fingerprint_factor(p, r)),
        reads,
    }
}

impl Resolved {
    /// The fact's 25 cells, as `su_segment` writes them after its zero cell.
    pub fn fact_cells(&self) -> Vec<F128> {
        let p = &self.trader;
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        c.extend(cells(&p.network));
        c.extend(cells(&p.genesis));
        c.extend(cells(&p.device));
        c.push(F128::new(p.position, 0));
        c.extend(key_cells(&p.key));
        c.extend(cells(&p.history));
        c.extend(cells(&self.legs_digest));
        c.push(gp(self.legs));
        c.push(bit(self.conformance_invalid));
        c.push(bit(self.validation_invalid));
        c.extend(cells(&self.setups_digest));
        c.extend([p.z, p.al, self.setups_fingerprint]);
        debug_assert_eq!(c.len(), 25);
        c
    }

    /// The fact: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }

    /// What the carry compares between this fetch and the claim at `K_root(q)` (F_claim): P's trader, position, key
    /// and legs (so the setup read for leg j is the one P's leg j names, and every leg is read).
    pub fn binds(&self, c: &claim::Resolved) -> Result<(), Refused> {
        let p = &self.trader;
        if p.genesis != c.genesis || p.device != c.device || p.position != c.precommit_position || p.key != c.key {
            return Err("the fetch is not of P's trader");
        }
        if self.legs_digest != c.legs_digest || self.legs != c.legs.len() as u64 {
            return Err("the setups are not the ones P's legs name");
        }
        Ok(())
    }
}

// ── the state between two segments ──────────────────────────────────────────────────────────────────────────────

fn start_digest() -> D32 {
    h(TAG_START, &[])
}

/// The state after `j` legs.
#[derive(Clone, Debug)]
pub struct State {
    pub trader: Trader,
    pub j: u64,
    pub conformance_invalid: bool,
    pub validation_invalid: bool,
    pub legs: Hash,
    pub setups: Hash,
    pub fingerprint: F128,
    /// A claim read at a SoFi setup position pending: the reference the setup names, the setup's position, and the
    /// claim read's state digest (the claim program's start digest before its first segment).
    pub pending: Option<(D32, u64, D32)>,
}

impl State {
    pub fn start(p: &Trader) -> State {
        State {
            trader: p.clone(),
            j: 0,
            conformance_invalid: false,
            validation_invalid: false,
            legs: Hash::default(),
            setups: Hash::default(),
            fingerprint: F128::new(1, 0),
            pending: None,
        }
    }

    /// The state's cells, the legs' stream pointer zero.
    pub fn cells(&self) -> Vec<F128> {
        let p = &self.trader;
        let mut c = vec![gp(self.j)];
        c.extend(cells(&p.genesis));
        c.extend(cells(&p.device));
        c.push(F128::new(p.position, 0));
        c.extend(key_cells(&p.key));
        c.extend(cells(&p.network));
        c.extend(cells(&p.history));
        c.push(bit(self.conformance_invalid));
        c.push(bit(self.validation_invalid));
        c.push(F128::new(0, 0));
        c.push(F128::new(0, 0));
        c.extend([p.z, p.al, self.fingerprint]);
        let (cr, qp, scd) = self.pending.unwrap_or(([0; 32], 0, [0; 32]));
        c.push(bit(self.pending.is_some()));
        c.extend(cells(&cr));
        c.push(F128::new(qp, 0));
        c.extend(cells(&scd));
        debug_assert_eq!(c.len(), STATE_CELLS);
        c
    }

    /// P's fields as the first segment takes them (`su_p`).
    pub fn trader_cells(&self) -> Vec<F128> {
        let c = self.cells();
        [&c[1..14], &c[18..20]].concat()
    }

    pub fn stream_cells(&self) -> Vec<F128> {
        let mut c = stream_cells(&self.legs);
        c.extend(stream_cells(&self.setups));
        c
    }

    pub fn digest(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_STATE, &[]));
        for c in self.cells().iter().chain(self.stream_cells().iter()) {
            hasher.update(&cell_bytes(c));
        }
        *hasher.finalize().as_bytes()
    }

    fn after(&self, leg: &LegFetch, r: &LegRead) -> State {
        let mut s = self.clone();
        s.j += 1;
        s.conformance_invalid |= r.conformance_invalid();
        // A claim at a SoFi position is compared at its read's end.
        let sofi = r.needs_claim() && r.resolution_claim.is_some();
        s.validation_invalid |= if sofi { r.other_trader || r.other_vault || r.other_key } else { r.validation_invalid() };
        if sofi {
            s.pending = Some((r.body.claim_ref, r.body.position, claim::start_digest()));
        }
        s.legs.absorb(&[leg.vault_id, leg.parent_root, r.rho].concat());
        s.setups.absorb(&r.entry_id);
        s.fingerprint = s.fingerprint * fingerprint_factor(&self.trader, r);
        s
    }

    /// The state after claim segment `k` of `plan` (the claim at leg `r`'s SoFi position).
    fn after_claim(&self, plan: &claim::Plan, k: usize, r: &LegRead) -> State {
        let mut s = self.clone();
        let (cr, qp, _) = s.pending.expect("a claim read pending");
        if k + 1 == plan.segments.len() {
            s.pending = None;
            s.validation_invalid |= r.other_claim;
        } else {
            s.pending = Some((cr, qp, plan.segments[k].to.digest()));
        }
        s
    }
}

/// A segment of the fetch: leg `j`'s, or segment `k` of the read of the claim at leg `j`'s SoFi setup position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg {
    Leg(usize),
    Claim(usize, usize),
}

// ── plans ───────────────────────────────────────────────────────────────────────────────────────────────────────

/// The fetch's read, one leg a segment: the states between them.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segs: Vec<Seg>,
    pub states: Vec<State>,
    /// The claim program's plan of each leg's SoFi claim (none for any other leg).
    pub claims: Vec<Option<claim::Plan>>,
}

/// The first byte at which the eight big-endian bytes a and b differ (8 when none does).
fn first_difference(a: u64, b: u64) -> u64 {
    (0..8).find(|&i| a.to_be_bytes()[i] != b.to_be_bytes()[i]).unwrap_or(8) as u64
}

impl Plan {
    pub fn new(p: &Trader, legs: &[LegFetch], reads: &[LegRead]) -> Plan {
        Plan::with_claim_plans(p, legs, reads, &claim::Plan::planned)
    }

    /// [`Plan::new`] with each SoFi claim's read cut as `plan_of` plans it (the claim program's planner in
    /// [`Plan::new`]).
    pub fn with_claim_plans(p: &Trader, legs: &[LegFetch], reads: &[LegRead], plan_of: &dyn Fn(&[u8]) -> claim::Plan) -> Plan {
        let mut states = vec![State::start(p)];
        let (mut segs, mut claims) = (vec![], vec![]);
        for (j, (leg, r)) in legs.iter().zip(reads).enumerate() {
            let next = states.last().expect("a state").after(leg, r);
            states.push(next);
            segs.push(Seg::Leg(j));
            let plan = leg
                .claim
                .as_ref()
                .filter(|_| r.needs_claim() && r.resolution_claim.is_some())
                .map(|c| plan_of(c));
            if let Some(plan) = &plan {
                for k in 0..plan.segments.len() {
                    let next = states.last().expect("a state").after_claim(plan, k, r);
                    states.push(next);
                    segs.push(Seg::Claim(j, k));
                }
            }
            claims.push(plan);
        }
        Plan { segs, states, claims }
    }

    pub fn segments(&self) -> usize {
        self.segs.len()
    }

    /// The leg segment `k` reads (its setup or the claim at its position).
    pub fn leg_of(&self, k: usize) -> usize {
        match self.segs[k] {
            Seg::Leg(j) | Seg::Claim(j, _) => j,
        }
    }

    /// The digests segment `k` starts from and ends at: the start's for the first, a state's between two segments,
    /// the fact for the last.
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let from = if k == 0 { start_digest() } else { self.states[k].digest() };
        let to = if k + 1 == self.segments() { *fact } else { self.states[k + 1].digest() };
        (from, to)
    }

    /// Segment `k`'s hints, as `su_segment` pops them: its leg of `legs`, read as in `reads` (which a refused fetch's
    /// prover gives as an honest one would, to show the program refuses it too).
    pub fn hints(&self, k: usize, legs: &[LegFetch], reads: &[LegRead], w: &mut Streams) {
        let j = self.leg_of(k);
        let (leg, r) = (&legs[j], &reads[j]);
        if let Seg::Claim(_, c) = self.segs[k] {
            return self.claim_hints(k, c, leg, r, w);
        }
        let (first, last) = (k == 0, k + 1 == self.segments());
        let s = &self.states[k];
        w.push("su_k", vec![bit(false)]);
        w.push("su_first", vec![bit(first)]);
        w.push("su_last", vec![bit(last)]);
        if first {
            w.push("su_p", s.trader_cells());
        } else {
            w.push("su_s0", s.cells());
            w.push("su_sw", s.stream_cells());
        }
        let mut m = vec![0u8; 16 * SRC_CELLS];
        m[16..16 + SETUP_BODY + 16].copy_from_slice(&r.body.envelope[..SETUP_BODY + 16]);
        if let Some(c) = leg.claim.as_ref().filter(|_| r.needs_claim()) {
            m[CLAIM_AT..CLAIM_AT + c.len().min(CLAIM_BYTES)].copy_from_slice(&c[..c.len().min(CLAIM_BYTES)]);
        }
        w.push("su_src", byte_cells(&m));
        w.push("su_cl", vec![bit(r.closure)]);
        if r.closure {
            w.push("su_rho", cells(&r.rho).to_vec());
        } else {
            let mut sig = r.body.signature.clone();
            sig.resize(SIG_BYTES, 0);
            for (name, entries) in crate::spx::hints(&r.body.key, &signing_digest(&r.body.bytes), &sig).0 {
                if matches!(name.as_str(), "sx_r" | "sx_fors_sk" | "sx_kids" | "sx_wots") {
                    for entry in entries {
                        w.push(&name, entry);
                    }
                }
            }
        }
        let [v0, v1] = cells(&leg.vault_id);
        let [p0, p1] = cells(&leg.parent_root);
        w.push("su_leg", vec![v0, v1, p0, p1]);
        // su_ne2's, in the program's order: G, DevID, the vault, the key's halves; the claim's reference after.
        let key = key_cells(&r.body.key);
        let pkey = key_cells(&s.trader.key);
        for (a, b) in [
            (cells(&r.body.genesis), cells(&s.trader.genesis)),
            (cells(&r.body.device), cells(&s.trader.device)),
            (cells(&r.body.vault_id), cells(&leg.vault_id)),
            ([key[0], key[1]], [pkey[0], pkey[1]]),
            ([key[2], key[3]], [pkey[2], pkey[3]]),
        ] {
            ne_hints(a, b, w);
        }
        w.push("su_late", vec![bit(r.late)]);
        let (a, b) = if r.late { (s.trader.position, r.body.position) } else { (r.body.position, s.trader.position) };
        w.push("su_j", vec![gp(first_difference(a, b))]);
        if r.needs_claim() {
            let sofi = r.resolution_claim.is_some();
            w.push("su_cq", vec![bit(sofi)]);
            if !sofi {
                if let Some(c) = &leg.claim {
                    ne_hints(cells(&h(exercise::TAG_ROOT_CLAIM_ENVELOPE, &[c])), cells(&r.body.claim_ref), w);
                }
                membership_hints(leg, r, w);
            }
        }
    }

    /// The hints of segment `k`, segment `c` of the read of the claim at leg `r`'s SoFi position: the claim program's
    /// (`claim::Plan::hints`) but F''s signature's check and that program's first and last bits; this state; at the
    /// read's end the claim's membership, C_q's bytes and the reference comparison.
    fn claim_hints(&self, k: usize, c: usize, leg: &LegFetch, r: &LegRead, w: &mut Streams) {
        let plan = self.claims[self.leg_of(k)].as_ref().expect("the claim's plan");
        let bytes = leg.claim.as_ref().expect("the claim");
        let done = c + 1 == plan.segments.len();
        let s = &self.states[k];
        w.push("su_k", vec![bit(true)]);
        w.push("su_last", vec![bit(k + 1 == self.segments())]);
        let mut cw = Streams::default();
        plan.hints(bytes, c, &mut cw);
        for (name, entries) in cw.into_entries() {
            if name == "sc_first" || name == "sc_last" || name.starts_with("sx_") {
                continue;
            }
            for entry in entries {
                w.push(&name, entry);
            }
        }
        w.push("su_cfirst", vec![bit(c == 0)]);
        w.push("su_cdone", vec![bit(done)]);
        w.push("su_s0", s.cells());
        w.push("su_sw", s.stream_cells());
        if done {
            membership_hints(leg, r, w);
            let q = r.resolution_claim.as_ref().expect("C_q");
            let mut b = vec![0u8; 16 * 14];
            b[16..16 + q.len()].copy_from_slice(q);
            w.push("su_cqb", byte_cells(&b));
            ne_hints(cells(&h(exercise::TAG_ROOT_CLAIM_ENVELOPE, &[q])), cells(&r.body.claim_ref), w);
        }
    }
}

/// The hints of the claim's membership: the root its leaf holds, the history's height, the position's bits and the
/// witness.
fn membership_hints(leg: &LegFetch, r: &LegRead, w: &mut Streams) {
    w.push("su_root", cells(&r.claim_root.unwrap_or([0; 32])).to_vec());
    let q = r.body.position;
    let levels = leg.siblings.len();
    w.push("su_hi", vec![bit(levels == history::TOP)]);
    let bits = (0..levels).map(|l| F128::from(u128::from((q >> l) & 1))).collect();
    w.push(if levels == history::TOP { "hx_bits64" } else { "hx_bits" }, bits);
    w.push("su_sib", leg.siblings.iter().flat_map(cells).collect());
}

/// su_ne2's hints for the digests a and b (their cells): whether they differ, and if so the first cell that does and
/// the inverse of the difference there.
fn ne_hints(a: [F128; 2], b: [F128; 2], w: &mut Streams) {
    match (0..2).find(|&k| a[k] != b[k]) {
        None => w.push("su_ne", vec![F128::new(0, 0)]),
        Some(k) => {
            w.push("su_ne", vec![F128::new(1, 0)]);
            w.push("su_nk", vec![F128::new(k as u64, 0)]);
            w.push("su_ni", vec![(a[k] + b[k]).inv()]);
        }
    }
}

/// A segment's statement: 21, the mark of a SoFi setups segment; 0; from; to (the fact, the last); first; last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(21, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}
