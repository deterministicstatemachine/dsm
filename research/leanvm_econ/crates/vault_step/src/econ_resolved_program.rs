//! Research build: a resolved SoFi position's program (`guests/econ_resolved.py`, `rv_resolved`): its source, its
//! constants, the reference it must agree with ([`resolved`]), a position's hint streams and the carry it states.
//!
//! A resolved position is the trader's register at `q = p + 1` after Core's `sofi::lineage::derive_resolved`: the cell
//! `K_root(q)` holds `C_q = (F, P)` (SoFi Amendment S40), and Core installs `P.R_realize` (Realized) or the parent's
//! root (Void). A position is Realized when its node proves the trade's vault steps, and then its root is the one the
//! trade gives over the parent's (`crate::econ_trade_program`); without them it is Void. What Core establishes when the
//! position is current, and the program does not read: F's signature, the verdicts and route facts that select the
//! outcome, the setups, finality and adoption. What the program proves is the position's place in the register's
//! history, from the parent carry at `p`, the same for a swap, a close and a release:
//!
//! - `C_q` hashed to the claim entry the carry states;
//! - F names this P at `q`; P names the parent's genesis, device and position, the parent's root as its void root,
//!   and the parent's claim: a conditional parent by the claim entry the parent carry states, a single-root parent
//!   by its envelope digest (the parent claim's bytes hashed both ways);
//! - Void installs the parent's root; Realized installs `P.R_realize`.
//!
//! The reference refuses what the program refuses.
use crate::econ::{TAG_CELL_ENTRY, TAG_ROOT_CLAIM_ENVELOPE};
use crate::econ_trade_program::{self as tr, Place, Refusals, Trade};
use crate::econ_final_program::{Slot, digest_at, slot, slot_digest};
use crate::econ_origin::{self as origin, Origins};
use crate::program::{Witness, cell, cells, digits_u128, literal};
use crate::reference::{D32, StepWitness, h};
use crate::successor_stream::Hash;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/econ_resolved.py");

pub const TAG_PRECOMMIT_ID: &[u8] = b"DSM/sofi/trader-precommit-id/v1";

/// The envelopes the program reads (Core's `ccb::class` and schemas).
const ENV_HELD: &[u8] = &[0x00, 0x7A, 0, 1];
const ENV_SIGNED: &[u8] = &[0x00, 0x5C, 0, 1, 0x00, 0x39];
const ENV_F: &[u8] = &[0x00, 0x39, 0, 1];
const ENV_P: &[u8] = &[0x00, 0x37, 0, 1];
const ENV_SINGLE: &[u8] = &[0x00, 0x3B, 0, 1];
const ENV_COND: &[u8] = &[0x00, 0x3C, 0, 2];

/// The longest `C_q` the program holds, and a single-root parent claim's length (a SPHINCS+-256f claim).
pub const HELD_MAX: usize = 51_200;
pub const PARENT_BYTES: usize = crate::econ_final_program::CLAIM_BYTES;

/// The cells a buffer of `n` bytes takes: a zero cell, the bytes from byte 16, a cell of slack.
const fn cells_for(n: usize) -> usize {
    1 + n.div_ceil(16) + 1
}

/// What the program is given of a resolved position: `C_q` as `K_root(q)` holds it, a single-root parent's exact claim
/// envelope, and a realized position's trade (none for a void one).
#[derive(Clone, Copy, Debug)]
pub struct Resolved<'a> {
    pub held: &'a [u8],
    pub parent_envelope: Option<&'a [u8]>,
    pub trade: Option<Trade<'a>>,
}

/// P's fields the program reads.
#[derive(Clone, Debug)]
pub struct Precommit {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    /// The conditional parent's claim entry, or the single-root parent's claim reference.
    pub conditional: bool,
    pub parent_ref: D32,
    pub external_commitment: D32,
    pub realize_root: D32,
    pub void_root: D32,
}

/// What a resolved position installs: its root, its claim entry and `E`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub root: D32,
    pub claim: D32,
    pub external_commitment: D32,
}

fn d32(b: &[u8], at: usize) -> Result<D32, String> {
    b.get(at..at + 32).map(|s| s.try_into().expect("32 bytes")).ok_or_else(|| "short bytes".to_string())
}

fn u32_at(b: &[u8], at: usize) -> Result<usize, String> {
    let s: [u8; 4] = b.get(at..at + 4).ok_or("short bytes")?.try_into().expect("4 bytes");
    Ok(u32::from_be_bytes(s) as usize)
}

fn u64_at(b: &[u8], at: usize) -> Result<u64, String> {
    let s: [u8; 8] = b.get(at..at + 8).ok_or("short bytes")?.try_into().expect("8 bytes");
    Ok(u64::from_be_bytes(s))
}

fn expect(what: &str, ok: bool) -> Result<(), String> {
    if ok { Ok(()) } else { Err(what.to_string()) }
}

/// `C_q`'s two parts: F's signed object and P.
pub fn parts_of(held: &[u8]) -> Result<(&[u8], &[u8]), String> {
    expect("C_q's envelope", held.get(..4) == Some(ENV_HELD))?;
    let lf = u32_at(held, 4)?;
    let f = held.get(8..8 + lf).ok_or("C_q's F")?;
    let lp = u32_at(held, 8 + lf)?;
    let p = held.get(12 + lf..12 + lf + lp).ok_or("C_q's P")?;
    expect("C_q is F and P", held.len() == 12 + lf + lp)?;
    Ok((f, p))
}

/// F's precommit id and position.
fn fulfillment(f: &[u8]) -> Result<(D32, u64), String> {
    expect("F's signed envelope", f.get(..6) == Some(ENV_SIGNED))?;
    let body = f.get(10..10 + u32_at(f, 6)?).ok_or("F's body")?;
    expect("F's envelope", body.get(..4) == Some(ENV_F))?;
    let n = u32_at(body, 36)?;
    let m = u32_at(body, 40 + 32 * n)?;
    Ok((d32(body, 4)?, u64_at(body, 44 + 32 * n + 40 * m)?))
}

pub fn precommit(p: &[u8]) -> Result<Precommit, String> {
    expect("P's envelope", p.get(..4) == Some(ENV_P))?;
    let r = p.get(76..80).ok_or("P's parent")?;
    let conditional = r == ENV_COND;
    expect("P's parent", conditional || r == ENV_SINGLE)?;
    let (parent_ref, xe) = if conditional { (d32(p, 112)?, 144) } else { (d32(p, 80)?, 112) };
    let xz = xe + 36 + 96 * u32_at(p, xe + 32)?;
    Ok(Precommit {
        genesis: d32(p, 4)?,
        device: d32(p, 36)?,
        position: u64_at(p, 68)?,
        conditional,
        parent_ref,
        external_commitment: d32(p, xe)?,
        realize_root: d32(p, xz)?,
        void_root: d32(p, xz + 32)?,
    })
}

/// The parent carry's cells the program reads.
struct Parent {
    genesis: D32,
    device: D32,
    position: u64,
    root: D32,
    claim: D32,
}

fn parent_of(s: &Slot) -> Result<Parent, String> {
    expect("the parent is a carry", s[0] == F128::from(3u128))?;
    expect("the parent owes nothing", digest_at(s, 32) == [0; 32])?;
    Ok(Parent {
        genesis: digest_at(s, 4),
        device: digest_at(s, 6),
        position: 0,
        root: digest_at(s, 10),
        claim: digest_at(s, 30),
    })
}

/// Core's `derive_resolved` as the program states it, from the parent carry's genesis, device, position, root and
/// claim: the root installed, the claim entry, E; what the program refuses goes to `no`.
fn check(r: &Resolved<'_>, parent: &Parent, no: &mut Refusals) -> Result<(Precommit, Outcome, tr::Streams), String> {
    let (f, p_bytes) = parts_of(r.held)?;
    let (precommit_id, f_position) = fulfillment(f)?;
    let p = precommit(p_bytes)?;
    no.check("F names P", precommit_id == h(TAG_PRECOMMIT_ID, &[p_bytes]));
    no.check("P's trader the parent's", p.genesis == parent.genesis && p.device == parent.device);
    no.check("P at the parent's position", p.position == parent.position);
    no.check("F at q", f_position == parent.position + 1);
    no.check("P's void root the parent's root", p.void_root == parent.root);
    if p.conditional {
        no.check("a conditional parent's claim entry the parent's claim", p.parent_ref == parent.claim);
    } else {
        let envelope = r.parent_envelope.ok_or("a single-root parent's claim")?;
        no.check("the parent claim's length", envelope.len() == PARENT_BYTES);
        no.check("the parent claim the parent carry's", h(TAG_CELL_ENTRY, &[envelope]) == parent.claim);
        no.check("P's reference the parent claim's", h(TAG_ROOT_CLAIM_ENVELOPE, &[envelope]) == p.parent_ref);
    }
    no.check("C_q's length", r.held.len() <= HELD_MAX);
    let (root, streams) = match &r.trade {
        Some(t) => {
            let at = Place { genesis: parent.genesis, device: parent.device, root: parent.root, position: parent.position + 1 };
            let (root, streams) = tr::trade(t, &at, &p.external_commitment, no)?;
            no.check("P's realize root the trade's", root == p.realize_root);
            (p.realize_root, streams)
        }
        None => (parent.root, Vec::new()),
    };
    let outcome = Outcome { root, claim: h(TAG_CELL_ENTRY, &[r.held]), external_commitment: p.external_commitment };
    Ok((p, outcome, streams))
}

/// The reference: what the position installs, from the parent carry's slot, or why the program refuses it.
pub fn resolved(r: &Resolved<'_>, parent: &Slot, position_prev: u64) -> Result<Outcome, String> {
    let mut pa = parent_of(parent)?;
    pa.position = position_prev;
    expect("the parent at its position", crate::econ_final_program::position_cell(position_prev) == parent[1])?;
    let mut no = Refusals::default();
    let outcome = check(r, &pa, &mut no)?.1;
    no.none()?;
    Ok(outcome)
}

/// The step slot (kind 2) of the position and the carry (kind 3) it states, from the parent carry's slot, its
/// statement digest, the siblings of `q` under the parent's history and its vaults' creations (none for a void one).
#[derive(Clone)]
pub struct Stated {
    pub step: Slot,
    pub carry: Slot,
    pub outcome: Outcome,
}

pub fn stated(
    parent: &Slot,
    parent_digest: &D32,
    position_prev: u64,
    outcome: &Outcome,
    siblings: &[D32],
    origins: Option<&Origins>,
) -> Stated {
    let created = origins.map_or([0; 32], origin::trade_digest);
    let q = position_prev + 1;
    let z = [0u8; 32];
    let at = |i: usize| digest_at(parent, i);
    let step = slot(
        2,
        q,
        &[at(2), at(4), at(6), at(10), outcome.root, at(30), at(28), outcome.external_commitment, z, at(24), z, z, *parent_digest, z, z, z, z, created],
    );
    let entry = crate::history::Entry { network: at(2), genesis: at(4), device: at(6), position: q, claim: outcome.claim, root: outcome.root };
    let history = crate::history::fold(crate::history::leaf(&entry), q, siblings);
    let carry = slot(
        3,
        q,
        &[
            at(2),
            at(4),
            at(6),
            at(10),
            outcome.root,
            at(30),
            at(28),
            outcome.external_commitment,
            z,
            z,
            z,
            at(24),
            *parent_digest,
            slot_digest(&step),
            outcome.claim,
            z,
            history,
            created,
        ],
    );
    Stated { step, carry, outcome: *outcome }
}

/// The step slot of the resolved position whose carry is `carry`: the carry names its digest as its proof, and so does
/// the next step as its proof before.
pub fn step_of(carry: &Slot) -> Slot {
    let at = |i: usize| digest_at(carry, i);
    let z = [0u8; 32];
    let mut step = slot(
        2,
        0,
        &[at(2), at(4), at(6), at(8), at(10), at(12), at(14), at(16), z, at(24), z, z, at(26), z, z, z, z, at(36)],
    );
    step[1] = carry[1];
    step
}

fn bytes_cells(b: &[u8], n: usize) -> Vec<F128> {
    let mut out = vec![F128::new(0, 0)];
    out.extend(b.chunks(16).map(|c| {
        let mut x = [0u8; 16];
        x[..c.len()].copy_from_slice(c);
        cell(&x)
    }));
    assert!(out.len() <= n, "bytes past the program's buffer");
    out.resize(n, F128::new(0, 0));
    out
}

/// The program's hint streams, in the order it pops them, for the position over the parent carry `parent` at
/// `position_prev` (the node pushes `ec_extends` before them), its vaults' creations `origins`, and what it states. Refused as [`resolved`] refuses.
pub fn hints(
    r: &Resolved<'_>,
    parent: &Slot,
    parent_digest: &D32,
    position_prev: u64,
    siblings: &[D32],
    origins: &Origins,
) -> Result<(HintStreams, Stated), String> {
    let (streams, stated, no) = hints_of_refused(r, parent, parent_digest, position_prev, siblings, origins)?;
    no.none()?;
    Ok((streams, stated))
}

/// The program's hint streams by name, in the order it first pops each.
pub type HintStreams = Vec<(&'static str, Vec<Vec<F128>>)>;

/// [`hints`] whatever the reference refuses, with its refusals: what a dishonest prover sends the program, which must
/// refuse it itself.
pub fn hints_of_refused(
    r: &Resolved<'_>,
    parent: &Slot,
    parent_digest: &D32,
    position_prev: u64,
    siblings: &[D32],
    origins: &Origins,
) -> Result<(HintStreams, Stated, Refusals), String> {
    let mut no = Refusals::default();
    let mut pa = parent_of(parent)?;
    pa.position = position_prev;
    expect("the parent at its position", crate::econ_final_program::position_cell(position_prev) == parent[1])?;
    let (p, outcome, trade) = check(r, &pa, &mut no)?;
    let mut streams: BTreeMap<&'static str, Vec<Vec<F128>>> = BTreeMap::new();
    let mut order: Vec<&'static str> = Vec::new();
    let mut put = |name: &'static str, v: Vec<F128>| {
        if !order.contains(&name) {
            order.push(name);
        }
        streams.entry(name).or_default().push(v);
    };
    let bit = |b: bool| F128::from(u128::from(b));
    put("rv_cond", vec![bit(p.conditional)]);
    put("es_digits", digits_u128(u128::from(position_prev), 16));
    put("rv_held", bytes_cells(r.held, cells_for(HELD_MAX)));
    if let Some(envelope) = r.parent_envelope.filter(|_| !p.conditional) {
        put("rv_penv", bytes_cells(envelope, cells_for(PARENT_BYTES)));
    }
    for (name, entry) in trade {
        put(name, entry);
    }
    let q = position_prev + 1;
    for (name, entries) in crate::history::fixed_hints(q, siblings) {
        for e in entries {
            put(name, e);
        }
    }
    let out = order.into_iter().map(|n| (n, streams.remove(n).expect("a stream"))).collect();
    let created = r.trade.is_some().then_some(origins);
    Ok((out, stated(parent, parent_digest, position_prev, &outcome, siblings, created), no))
}

/// The program's constants (without its placeholders) and its functions, the trade's with them, for the node program.
pub fn parts() -> (String, String) {
    let (head, defs) = SOURCE.split_once("# ---- body ----").expect("the resolved program's body");
    let (trade_head, trade_defs) = tr::parts();
    let (origin_head, origin_defs) = origin::parts();
    (format!("{head}\n{trade_head}\n{origin_head}"), format!("{trade_defs}\n{origin_defs}\n{defs}"))
}

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

fn env_cell(b: &[u8]) -> String {
    let mut x = [0u8; 16];
    x[..b.len()].copy_from_slice(b);
    literal(cell(&x))
}

pub fn placeholders() -> BTreeMap<String, String> {
    let slots = crate::successor_stream::SLOTS;
    let start = |tag: &[u8]| cell_list(&crate::successor_seg_program::short_stream(&Hash::tagged(tag), slots));
    let n = |v: usize| v.to_string();
    let mut p = BTreeMap::from([
        ("RV_HCELLS_PLACEHOLDER".to_string(), n(cells_for(HELD_MAX))),
        ("RV_PCELLS_PLACEHOLDER".to_string(), n(cells_for(PARENT_BYTES))),
        ("RV_PLEN_PLACEHOLDER".to_string(), n(PARENT_BYTES)),
        ("RV_ENT0_PLACEHOLDER".to_string(), start(TAG_CELL_ENTRY)),
        ("RV_ENV0_PLACEHOLDER".to_string(), start(TAG_ROOT_CLAIM_ENVELOPE)),
        ("RV_PID0_PLACEHOLDER".to_string(), start(TAG_PRECOMMIT_ID)),
        ("RV_ENV_HELD_PLACEHOLDER".to_string(), env_cell(ENV_HELD)),
        ("RV_ENV_SIGNED_PLACEHOLDER".to_string(), env_cell(ENV_SIGNED)),
        ("RV_ENV_F_PLACEHOLDER".to_string(), env_cell(ENV_F)),
        ("RV_ENV_P_PLACEHOLDER".to_string(), env_cell(ENV_P)),
        ("RV_ENV_SINGLE_PLACEHOLDER".to_string(), env_cell(ENV_SINGLE)),
        ("RV_ENV_COND_PLACEHOLDER".to_string(), env_cell(ENV_COND)),
    ]);
    p.extend(tr::placeholders());
    p.extend(origin::placeholders());
    p
}

/// The standalone resolved program: the SoFi program's (with the step program's, the merge's and the creation
/// program's), this program's, and a main that fills the window tables, takes the parent carry's cells and statement
/// digest as hints, states the carry and publishes its slot's digest.
pub fn source() -> String {
    let sofi = crate::econ_sofi_program::source();
    // The vault program's functions the step program leaves out: its vault step, with what a trade reads of it.
    let vault = crate::program::SOURCE;
    let from = vault.find("def length_split(").expect("the vault program's lengths");
    let to = vault.find("# ================================================================== main").expect("the vault program's main");
    let vault_defs = tr::with_exports(&vault[from..to]);
    let (rv_consts, rv_defs) = parts();
    let (head, _) = sofi.split_once("\ndef main():").expect("the SoFi program's main");
    let head = head.replacen("TWO_32 = 4294967296\n", &format!("TWO_32 = 4294967296\n{rv_consts}\n"), 1);
    format!(
        "{head}\n{vault_defs}\n{rv_defs}\n\ndef main():\n    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB\n    \
         sx_tab_fill0(tabs)\n    sx_tab_fill123(tabs)\n    pv = HeapBuf(38)\n    hint_witness(pv[0:38], \"rv_parent\")\n    \
         pd = HeapBuf(2)\n    hint_witness(pd[0:2], \"rv_parent_digest\")\n    own = HeapBuf(40)\n    org = HeapBuf(4)\n    \
         on = StackBuf(2)\n    hint_witness(on, \"vs_on\")\n    vx = HeapBuf(2 * VS_OUT)\n    \
         for i in unroll(0, 2):\n        if on[i] == 1:\n            vs_step(vx * GEN ** (VS_OUT * i), 0)\n    \
         hint_witness(org[0:4], \"rv_origins\")\n    \
         rv_resolved(pv, pd[1], pd[GEN], own, vx, on[0], on[1], org)\n    own[GEN ** 38] = 0\n    own[GEN ** 39] = 0\n    sd = ef_chunk(own, 0, GEN ** 10, 32, 10)\n    pub = GEN ** 0\n    \
         pub[1] = sd[0]\n    pub[GEN] = sd[1]\n    return\n"
    )
}

pub fn all_placeholders() -> BTreeMap<String, String> {
    let mut p = crate::econ_sofi_program::all_placeholders();
    p.extend(placeholders());
    p
}

pub fn program() -> Program {
    let ast = zkdsl_compiler::parse_with_replacements(&source(), &all_placeholders()).expect("the resolved program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// The standalone program's witness and public input: the parent carry's cells and digest first, then the position's
/// vault steps' and its own streams (from [`hints`]); the public input the digest of the carry's slot `stated` names.
pub fn standalone(
    steps: &[(StepWitness, D32)],
    streams: HintStreams,
    stated: &Stated,
    parent: &Slot,
    parent_digest: &D32,
    origins: &Origins,
) -> (Witness, [F128; 2]) {
    let mut all = vec![("rv_parent", vec![parent.to_vec()]), ("rv_parent_digest", vec![cells(parent_digest).to_vec()])];
    all.push(("rv_origins", vec![origin::origins_cells(origins)]));
    all.push(("vs_on", vec![(0..2).map(|i| F128::from(u128::from(i < steps.len()))).collect()]));
    all.extend(streams);
    let mut all: Witness = all.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    for (w, r_prev) in steps {
        let step = crate::reference::step(w, r_prev).expect("a step the reference takes");
        for (name, entries) in crate::program::hints(w, r_prev, &step).0 {
            match all.iter_mut().find(|(n, _)| *n == name) {
                Some((_, held)) => held.extend(entries),
                None => all.push((name, entries)),
            }
        }
    }
    (all, cells(&slot_digest(&stated.carry)))
}
