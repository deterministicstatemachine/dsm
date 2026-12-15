//! The SoFi exercise reader (`guests/sofi_exercise.py`, research build): the exercise Core reads at a conditional
//! position's first leg's attempt cell (`sofi::exercise::recognize_exercise`, SoFi Amendments S40 and S45), read in
//! segments, F's signature in the exercise's envelope verified in the proof that holds its bytes.
//!
//! What it reads and what it leaves to the other pieces is in the guest's header (design (b)). Three parts, as the
//! claim program's:
//! - the reference: [`resolve`], what this reader accepts of the exercise's bytes, giving its fact
//!   ([`Resolved::fact`]), and [`Resolved::binds`], what the conditional carry compares between it and F_claim;
//! - the program's side: the state between two steps ([`Image`]) and its digest, the steps ([`Image::step`]);
//! - a plan of segments ([`Plan`], [`planned_cuts`]), a segment's hints ([`Plan::hints`]) and its statement.

use crate::econ::TAG_CELL_ENTRY;
use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
use crate::sofi_claim_program as claim;
use crate::spx::{PK_BYTES, SIG_BYTES};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_exercise.py");

/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-exercise-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-exercise/v1";
/// The exercise's first byte in M (the cell-entry tag and its zero byte first).
pub const M_OFF: u64 = TAG_CELL_ENTRY.len() as u64 + 1;
/// The state's cells (`guests/sofi_exercise.py`, EX_STW).
pub const STATE_CELLS: usize = 46;

const CONSTANTS: &str =
    "# ======================================================================== sofi exercise: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi exercise: functions";

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The five lazy streams of the start state, in the state's order: the exercise's cell-entry id (taking from its
/// first byte), F's identity, m_F, P's identity, a record's plain BLAKE3.
fn start_streams() -> [Hash; 5] {
    [
        Hash::tagged(TAG_CELL_ENTRY),
        Hash::tagged(claim::TAG_FULFILLMENT_ID),
        Hash::tagged(claim::TAG_FULFILLMENT_SIGN),
        Hash::tagged(claim::TAG_PRECOMMIT_ID),
        Hash::default(),
    ]
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders (the streams' start constants are the claim program's).
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("EX_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("EX_START", &Image::start().digest()));
    out.extend(pair("EX_KFACT", &h(TAG_FACT, &[])));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the claim program's source
/// with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = claim::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi exercise program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

// ── the reference ───────────────────────────────────────────────────────────────────────────────────────────────

/// Why an exercise is refused.
pub type Refused = &'static str;

/// Core's `MAX_EXERCISE_RECORD_BYTES`, `MAX_EXERCISE_PROOF_BYTES`, `MAX_CLOSURE_REFS`; `claims::VAULT_SLOTS`.
pub const MAX_RECORD_BYTES: u64 = 131_072;
pub const MAX_PROOF_BYTES: u64 = 524_288;
pub const MAX_CLOSURE: u64 = 64;
pub const VAULT_SLOTS: u64 = 2;
/// Core's `MAX_EXERCISE_BYTES`.
pub const MAX_EXERCISE_BYTES: usize = 1_114_112;
/// A record's head this reader reads: version, vault id, generation, r_prev, attempt, root.
const RECORD_HEAD: u64 = 114;
/// A vault chain's bytes (`claims::VaultChain::BYTES`).
const CHAIN_BYTES: u64 = 232;
/// A witness's bytes: `DlvPolicyFulfillmentBody`.
const WITNESS_BYTES: u64 = 164;

/// What the reader states of an exercise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The exercise's cell-entry id: what acceptance names to fetch the exercise and run b3's `check_records` on it.
    pub exercise_id: D32,
    /// F's identity and P's identity over the exercise's own copies.
    pub fulfillment_id: D32,
    pub precommit_id: D32,
    /// P's E.
    pub external_commitment: D32,
    /// The plain BLAKE3 of the witnesses' (vault id, parent root, setup ref) items, the setup refs P's legs'.
    pub witness_legs: D32,
    /// The plain BLAKE3 of the witnesses' shadow cores, in leg order.
    pub shadows: D32,
    /// The plain BLAKE3 of the records' (vault id, r_prev, setup ref) items, of their (vault id, attempt) items, of
    /// their digests (each the plain BLAKE3 of the record's bytes), and of the chains' bytes.
    pub record_legs: D32,
    pub record_attempts: D32,
    pub record_digests: D32,
    pub chains: D32,
    /// The chains' op digest (every chain's; zero without records).
    pub op_digest: D32,
    /// The first record's attempt (zero without records).
    pub first_attempt: u64,
    pub records: u64,
    pub witnesses: u64,
    pub closure: u64,
    /// P(E)'s byte range in the exercise.
    pub preimage: (u64, u64),
    /// For the hints: P's legs (the setup refs), the witnesses' shadows, the records' (vault, r_prev, attempt).
    pub legs: Vec<claim::Leg>,
    pub witness_shadows: Vec<D32>,
}

impl Resolved {
    /// The fact's 30 cells, as `ex_segment` writes them after its zero cell.
    pub fn fact_cells(&self) -> Vec<F128> {
        let [k0, k1] = cells(&h(TAG_FACT, &[]));
        let mut c = vec![k0, k1];
        for d in [
            &self.exercise_id,
            &self.fulfillment_id,
            &self.precommit_id,
            &self.external_commitment,
            &self.witness_legs,
            &self.shadows,
            &self.record_legs,
            &self.record_attempts,
            &self.record_digests,
            &self.chains,
            &self.op_digest,
        ] {
            c.extend(cells(d));
        }
        c.push(F128::new(self.first_attempt, 0));
        c.push(gp(self.records));
        c.push(gp(self.witnesses));
        c.push(gp(self.closure));
        c.push(gp(M_OFF + self.preimage.0));
        c.push(gp(M_OFF + self.preimage.1));
        debug_assert_eq!(c.len(), 30);
        c
    }

    /// The exercise's fact: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }

    /// What the conditional carry compares between this exercise and the claim at `K_root(q)` (F_claim): the same F
    /// body and P; witness j is leg j's; with records, record j is leg j's and names F's attempt for it (the attempts
    /// are exactly the legs', conformance item 4, which every carry requires), and there are as many records as legs.
    /// What the piece reading P(E) compares (the shadows, the op digest, the closure) is not here.
    pub fn binds(&self, c: &claim::Resolved) -> Result<(), Refused> {
        if self.fulfillment_id != c.fulfillment_id || self.precommit_id != c.precommit_id {
            return Err("the exercise's F or P is not the claim's");
        }
        if self.witness_legs != c.legs_digest {
            return Err("the witnesses are not the legs'");
        }
        if self.records != 0 && (self.record_legs != c.legs_digest || self.record_attempts != c.attempts_digest) {
            return Err("the records are not the legs' at F's attempts");
        }
        Ok(())
    }
}

/// Core's `Cursor` over the exercise: big-endian, every read bounded.
struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refused> {
        let end = self.i.checked_add(n).filter(|&e| e <= self.b.len()).ok_or("truncated")?;
        let out = &self.b[self.i..end];
        self.i = end;
        Ok(out)
    }
    fn u32(&mut self) -> Result<u64, Refused> {
        Ok(u64::from(u32::from_be_bytes(self.take(4)?.try_into().expect("4"))))
    }
    fn part(&mut self, min: u64, max: u64) -> Result<&'a [u8], Refused> {
        let n = self.u32()?;
        if n < min || n > max {
            return Err("a part outside its bounds");
        }
        self.take(n as usize)
    }
}

fn d32(b: &[u8], at: usize) -> D32 {
    b[at..at + 32].try_into().expect("32")
}

/// What this reader accepts of `exercise`: `SofiExercise::decode`'s layout and bounds; F's envelope (class 0x005C,
/// body 0x0039, SPX256f, a signature of 49,856 bytes) and its signature over `m_F` by the key at the body's tail; each
/// witness 164 bytes of class 0x0038 naming P's id and P's E; the closure objects' count; each record's head; without
/// records no proof, with them the proof's claims vault chains alone, one a record, at most `VAULT_SLOTS`, each with
/// P's E and the first's op digest. F's body and P are F_claim's (bound by [`Resolved::binds`]): their fields are read
/// at the places F_claim's layout gives them.
pub fn resolve(exercise: &[u8]) -> Result<Resolved, Refused> {
    if exercise.len() > MAX_EXERCISE_BYTES {
        return Err("an exercise past MAX_EXERCISE_BYTES");
    }
    let mut c = Cursor { b: exercise, i: 0 };
    if c.take(4)? != [0x00, 0x5E, 0x00, 0x04] {
        return Err("not an exercise");
    }
    let f_env = c.part(1, claim::MAX_PART_BYTES)?;
    let p_body = c.part(1, claim::MAX_PART_BYTES)?;
    let pre_at = c.i as u64 + 4;
    let preimage = c.part(1, claim::MAX_PART_BYTES)?;
    let pre_end = pre_at + preimage.len() as u64;
    // F's envelope.
    let mut f = Cursor { b: f_env, i: 0 };
    if f.take(6)? != [0x00, 0x5C, 0x00, 0x01, 0x00, 0x39] {
        return Err("F's envelope");
    }
    let body = f.part(1, claim::MAX_BODY_BYTES)?;
    if body.len() < 111 || body[..4] != [0x00, 0x39, 0x00, 0x01] {
        return Err("F's body");
    }
    if f.take(6)? != [0x00, 0x02, 0x00, 0x00, 0xC2, 0xC0] {
        return Err("F's signature is not SPX256f's");
    }
    let signature = f.take(SIG_BYTES)?;
    if f.i != f_env.len() {
        return Err("trailing bytes in F's envelope");
    }
    let key: [u8; PK_BYTES] = body[body.len() - 96..body.len() - 32].try_into().expect("64");
    let m_f = h(claim::TAG_FULFILLMENT_SIGN, &[body]);
    if !crate::spx::verifies(&key, &m_f, signature) {
        return Err("F's signature does not verify");
    }
    // P: E and the legs at their places (P is F_claim's by its identity; only its E is read here).
    if p_body.len() < 144 {
        return Err("P shorter than its head");
    }
    let e = d32(p_body, 112);
    let nl = p_body.get(144..148).map_or(0, |b| u32::from_be_bytes(b.try_into().expect("4")) as usize);
    let legs: Vec<claim::Leg> = (0..nl)
        .map_while(|j| {
            let at = 148 + 96 * j;
            (at + 96 <= p_body.len())
                .then(|| claim::Leg { vault_id: d32(p_body, at), parent_root: d32(p_body, at + 32), setup_ref: d32(p_body, at + 64) })
        })
        .collect();
    let pid = h(claim::TAG_PRECOMMIT_ID, &[p_body]);
    let setup = |j: usize| legs.get(j).map_or([0; 32], |l| l.setup_ref);
    // Witnesses.
    let n = c.u32()?;
    if n == 0 || n > claim::MAX_ITEMS {
        return Err("the witnesses' count");
    }
    let (mut lw, mut sh) = (blake3::Hasher::new(), blake3::Hasher::new());
    let mut witness_shadows = Vec::with_capacity(n as usize);
    for j in 0..n as usize {
        let w = c.part(1, claim::MAX_PART_BYTES)?;
        if w.len() as u64 != WITNESS_BYTES || w[..4] != [0x00, 0x38, 0x00, 0x01] {
            return Err("a witness is not a policy fulfillment");
        }
        if d32(w, 4) != pid || d32(w, 36) != e {
            return Err("a witness names another precommit or E");
        }
        lw.update(&w[68..132]);
        lw.update(&setup(j));
        sh.update(&w[132..164]);
        witness_shadows.push(d32(w, 132));
    }
    // Closure objects.
    let m = c.u32()?;
    if m > MAX_CLOSURE {
        return Err("the closure's count");
    }
    for _ in 0..m {
        c.part(1, claim::MAX_PART_BYTES)?;
    }
    // Records.
    let k = c.u32()?;
    if k > claim::MAX_ITEMS {
        return Err("the records' count");
    }
    let (mut lr, mut ar, mut rl) = (blake3::Hasher::new(), blake3::Hasher::new(), blake3::Hasher::new());
    let mut first_attempt = 0;
    for j in 0..k as usize {
        let r = c.part(1, MAX_RECORD_BYTES)?;
        if (r.len() as u64) < RECORD_HEAD {
            return Err("a record shorter than its head");
        }
        lr.update(&r[2..34]);
        lr.update(&r[42..74]);
        lr.update(&setup(j));
        ar.update(&r[2..34]);
        ar.update(&r[74..82]);
        rl.update(blake3::hash(r).as_bytes());
        if j == 0 {
            first_attempt = u64::from_be_bytes(r[74..82].try_into().expect("8"));
        }
    }
    // The proof.
    let ql = c.u32()?;
    if ql > MAX_PROOF_BYTES {
        return Err("the proof's length");
    }
    let proof = c.take(ql as usize)?;
    if c.i != exercise.len() {
        return Err("trailing bytes");
    }
    let mut ch = blake3::Hasher::new();
    let mut op_digest = [0; 32];
    if k == 0 {
        if ql != 0 {
            return Err("a proof without records");
        }
    } else {
        if ql == 0 {
            return Err("records without their proof");
        }
        if k > VAULT_SLOTS {
            return Err("more records than a proof's chains");
        }
        let mut p = Cursor { b: proof, i: 0 };
        p.take(2)?;
        let claims = p.part(0, u64::MAX)?;
        if claims.len() as u64 != 18 + CHAIN_BYTES * k || claims[..16] != [0; 16] || claims[16] != 0 || u64::from(claims[17]) != k {
            return Err("the proof's claims are not one vault chain a record");
        }
        for j in 0..k as usize {
            let chain = &claims[18 + 232 * j..18 + 232 * (j + 1)];
            if d32(chain, 104) != e {
                return Err("a chain of another E");
            }
            let op = d32(chain, 168);
            if j == 0 {
                op_digest = op;
            } else if op != op_digest {
                return Err("the chains' op digests differ");
            }
            ch.update(chain);
        }
        let inner = p.u32()?;
        if p.i as u64 + inner != proof.len() as u64 {
            return Err("the inner proof's length");
        }
    }
    Ok(Resolved {
        exercise_id: h(TAG_CELL_ENTRY, &[exercise]),
        fulfillment_id: h(claim::TAG_FULFILLMENT_ID, &[body]),
        precommit_id: pid,
        external_commitment: e,
        witness_legs: *lw.finalize().as_bytes(),
        shadows: *sh.finalize().as_bytes(),
        record_legs: *lr.finalize().as_bytes(),
        record_attempts: *ar.finalize().as_bytes(),
        record_digests: *rl.finalize().as_bytes(),
        chains: *ch.finalize().as_bytes(),
        op_digest,
        first_attempt,
        records: k,
        witnesses: n,
        closure: m,
        preimage: (pre_at, pre_end),
        legs,
        witness_shadows,
    })
}

// ── the program's side ─────────────────────────────────────────────────────────────────────────────────────────

/// What the next step reads (XT_*), as the program numbers its arms (`ex_steps`).
pub mod arm {
    pub const HEAD: u8 = 0;
    pub const SKIP: u8 = 1;
    pub const F_TAIL: u8 = 2;
    pub const F_SIGNATURE: u8 = 3;
    pub const P_HEAD: u8 = 4;
    pub const P_END: u8 = 5;
    pub const WITNESSES_HEAD: u8 = 6;
    pub const WITNESS: u8 = 7;
    pub const CLOSURE_HEAD: u8 = 8;
    pub const CLOSURE: u8 = 9;
    pub const RECORDS_HEAD: u8 = 10;
    pub const RECORD: u8 = 11;
    pub const RECORD_END: u8 = 12;
    pub const PROOF_HEAD: u8 = 13;
    pub const CHAIN: u8 = 14;
    pub const PROOF_TAIL: u8 = 15;
    pub const DONE: u8 = 16;
}

/// The lazy streams, in the state's order.
const ID: usize = 0;
const FID: usize = 1;
const MF: usize = 2;
const PID: usize = 3;
const REC: usize = 4;
/// The value streams, in the state's order.
const LW: usize = 0;
const SH: usize = 1;
const LR: usize = 2;
const AR: usize = 3;
const RL: usize = 4;
const CH: usize = 5;

/// The state between two steps (`guests/sofi_exercise.py`, EX_*), as the program holds it at a segment's end: every
/// lazy stream taking bytes has taken them to the position. Offsets are the exercise's; `None` for one not yet set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub p: u64,
    pub at: u8,
    pub run: u64,
    pub end: Option<u64>,
    pub then: Option<u8>,
    pub streams: [Hash; 5],
    pub taking: [bool; 5],
    pub values: [Hash; 6],
    pub f_end: Option<u64>,
    pub body_end: Option<u64>,
    pub p_end: Option<u64>,
    pub key: [u8; PK_BYTES],
    pub m_f: D32,
    pub fid: D32,
    pub pid: D32,
    pub e: D32,
    pub witnesses: Option<u64>,
    pub records: Option<u64>,
    pub op: D32,
    pub first_attempt: u64,
    pub pre: Option<(u64, u64)>,
    pub closure: Option<u64>,
    pub x_end: Option<u64>,
    pub claims_end: Option<u64>,
}

/// One step of a plan: its arm, and of a skip its count of bytes (0 otherwise).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u8,
    pub take: u64,
}

fn byte(e: &[u8], i: u64) -> u8 {
    e.get(i as usize).copied().unwrap_or(0)
}

fn span(e: &[u8], from: u64, n: u64) -> Vec<u8> {
    (from..from + n).map(|i| byte(e, i)).collect()
}

fn d32_at(e: &[u8], at: u64) -> D32 {
    span(e, at, 32).try_into().expect("32 bytes")
}

fn u32_at(e: &[u8], at: u64) -> u64 {
    u64::from(u32::from_be_bytes(span(e, at, 4).try_into().expect("4")))
}

impl Image {
    /// The state before the exercise's first byte: its id taking from it, the other streams after their tags (a
    /// record's a plain BLAKE3), not taking; the value streams plain BLAKE3s.
    pub fn start() -> Self {
        Image {
            p: 0,
            at: arm::HEAD,
            run: 0,
            end: None,
            then: None,
            streams: start_streams(),
            taking: [true, false, false, false, false],
            values: Default::default(),
            f_end: None,
            body_end: None,
            p_end: None,
            key: [0; PK_BYTES],
            m_f: [0; 32],
            fid: [0; 32],
            pid: [0; 32],
            e: [0; 32],
            witnesses: None,
            records: None,
            op: [0; 32],
            first_attempt: 0,
            pre: None,
            closure: None,
            x_end: None,
            claims_end: None,
        }
    }

    /// The state's cells (EX_*), its stream pointers as zero.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let m = |x: u64| gp(M_OFF + x);
        let pos = |x: Option<u64>| x.map_or(z, m);
        let exp = |x: Option<u64>| x.map_or(z, gp);
        let from = |k: usize| if self.taking[k] { m(self.p) } else { F128::new(1, 0) };
        let mut out = vec![m(self.p), gp(u64::from(self.at)), gp(self.run), pos(self.end), self.then.map_or(z, |t| gp(u64::from(t)))];
        for k in 0..5 {
            out.push(from(k));
            out.push(z);
        }
        out.extend([z; 6]);
        out.extend([pos(self.f_end), pos(self.body_end), pos(self.p_end)]);
        out.extend(byte_cells(&self.key));
        for d in [&self.m_f, &self.fid, &self.pid, &self.e] {
            out.extend(cells(d));
        }
        out.push(exp(self.witnesses));
        out.push(exp(self.records));
        out.extend(cells(&self.op));
        out.push(F128::new(self.first_attempt, 0));
        out.push(pos(self.pre.map(|p| p.0)));
        out.push(pos(self.pre.map(|p| p.1)));
        out.push(exp(self.closure));
        out.push(pos(self.x_end));
        out.push(pos(self.claims_end));
        debug_assert_eq!(out.len(), STATE_CELLS);
        out
    }

    /// What the program states at the read's end, were every check to hold: the fields the read leaves in the state
    /// (the exercise's id over the bytes read, to the proof's end). `None` before the end.
    pub fn resolved(&self) -> Option<Resolved> {
        (self.at == arm::DONE).then(|| Resolved {
            exercise_id: self.streams[ID].finalize(),
            fulfillment_id: self.fid,
            precommit_id: self.pid,
            external_commitment: self.e,
            witness_legs: self.values[LW].finalize(),
            shadows: self.values[SH].finalize(),
            record_legs: self.values[LR].finalize(),
            record_attempts: self.values[AR].finalize(),
            record_digests: self.values[RL].finalize(),
            chains: self.values[CH].finalize(),
            op_digest: self.op,
            first_attempt: self.first_attempt,
            records: self.records.unwrap_or(0),
            witnesses: self.witnesses.unwrap_or(0),
            closure: self.closure.unwrap_or(0),
            preimage: self.pre.unwrap_or((0, 0)),
            legs: vec![],
            witness_shadows: vec![],
        })
    }

    /// The eleven streams' cells, the lazy ones then the value ones, as one list (`ex_sw`).
    pub fn stream_cells(&self) -> Vec<F128> {
        self.streams.iter().chain(self.values.iter()).flat_map(stream_cells).collect()
    }

    /// The state's digest, as `ex_digest` hashes it.
    pub fn digest(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_STATE, &[]));
        for c in self.cells().iter().chain(self.stream_cells().iter()) {
            hasher.update(&cell_bytes(c));
        }
        *hasher.finalize().as_bytes()
    }

    /// The bytes [from, to) taken by every lazy stream taking bytes.
    fn take(&mut self, e: &[u8], from: u64, to: u64) {
        if to > from {
            let bytes = span(e, from, to - from);
            for k in 0..5 {
                if self.taking[k] {
                    self.streams[k].absorb(&bytes);
                }
            }
        }
    }

    fn skip_to(&mut self, p: u64, end: u64, then: u8) {
        self.p = p;
        self.at = arm::SKIP;
        self.end = Some(end);
        self.then = Some(then);
    }

    /// The program's next step of the exercise `e`, with `r` the reference's reading (the setup refs the hints name);
    /// a skip stops at `until` (one byte at least). With `hints`, the step's hints as the program pops them. `None` at
    /// the exercise's end. It checks nothing.
    pub fn step(&mut self, e: &[u8], r: Option<&Resolved>, until: Option<u64>, hints: Option<&mut Streams>) -> Option<Step> {
        let from = self.p;
        let want = hints.is_some();
        let mut out: Vec<(String, Vec<F128>)> = Vec::new();
        let mut push = |name: &str, v: Vec<F128>| out.push((name.to_string(), v));
        let setup = |j: u64| r.and_then(|r| r.legs.get(j as usize)).map_or([0; 32], |l| l.setup_ref);
        let mut take = 0;
        let at = self.at;
        match at {
            arm::DONE => return None,
            arm::HEAD => {
                let lf = u32_at(e, from + 4);
                let lb = u32_at(e, from + 14);
                let b = from + 18;
                self.take(e, from, b);
                self.taking[FID] = true;
                self.taking[MF] = true;
                self.f_end = Some(from + 8 + lf);
                self.body_end = Some(b + lb);
                self.run = 0;
                self.skip_to(b, (b + lb).saturating_sub(110), arm::F_TAIL);
            }
            arm::SKIP => {
                let end = self.end.unwrap_or(from);
                let mut np = end;
                if let Some(u) = until {
                    np = np.min(u.max(from + 1));
                }
                take = np - from;
                push("ex_take", vec![gp(take)]);
                self.take(e, from, np);
                self.p = np;
                if np == end {
                    self.at = self.then.unwrap_or(arm::DONE);
                }
            }
            arm::F_TAIL => {
                self.key = span(e, from + 14, PK_BYTES as u64).try_into().expect("64");
                let x = from + 110;
                self.take(e, from, x);
                self.fid = self.streams[FID].finalize();
                self.m_f = self.streams[MF].finalize();
                self.taking[FID] = false;
                self.taking[MF] = false;
                self.take(e, x, x + 6);
                self.p = x + 6;
                self.at = arm::F_SIGNATURE;
            }
            arm::F_SIGNATURE => {
                let sig = span(e, from, SIG_BYTES as u64);
                if want {
                    signature_hints(&self.key, &self.m_f, &sig, &mut push);
                }
                self.take(e, from, from + SIG_BYTES as u64);
                self.p = from + SIG_BYTES as u64;
                self.at = arm::P_HEAD;
            }
            arm::P_HEAD => {
                let lp = u32_at(e, from);
                let q = from + 4;
                self.e = d32_at(e, q + 112);
                self.take(e, from, q);
                self.taking[PID] = true;
                self.p_end = Some(q + lp);
                self.skip_to(q, q + lp, arm::P_END);
            }
            arm::P_END => {
                self.pid = self.streams[PID].finalize();
                self.taking[PID] = false;
                let lx = u32_at(e, from);
                let r0 = from + 4;
                self.take(e, from, r0);
                self.pre = Some((r0, r0 + lx));
                self.skip_to(r0, r0 + lx, arm::WITNESSES_HEAD);
            }
            arm::WITNESSES_HEAD => {
                let n = u32_at(e, from);
                self.witnesses = Some(n);
                self.take(e, from, from + 4);
                self.p = from + 4;
                self.run = n;
                self.at = arm::WITNESS;
            }
            arm::WITNESS => {
                let j = self.witnesses.unwrap_or(0) - self.run;
                let s = setup(j);
                push("ex_setup", cells(&s).to_vec());
                self.values[LW].absorb(&span(e, from + 72, 64));
                self.values[LW].absorb(&s);
                self.values[SH].absorb(&span(e, from + 136, 32));
                self.take(e, from, from + 168);
                self.p = from + 168;
                self.run -= 1;
                self.at = if self.run == 0 { arm::CLOSURE_HEAD } else { arm::WITNESS };
            }
            arm::CLOSURE_HEAD => {
                let m = u32_at(e, from);
                self.closure = Some(m);
                self.take(e, from, from + 4);
                self.p = from + 4;
                self.run = m;
                self.at = if m == 0 { arm::RECORDS_HEAD } else { arm::CLOSURE };
            }
            arm::CLOSURE => {
                let ln = u32_at(e, from);
                let np = from + 4;
                self.take(e, from, np);
                self.run -= 1;
                let then = if self.run == 0 { arm::RECORDS_HEAD } else { arm::CLOSURE };
                self.skip_to(np, np + ln, then);
            }
            arm::RECORDS_HEAD => {
                let k = u32_at(e, from);
                self.records = Some(k);
                self.take(e, from, from + 4);
                self.p = from + 4;
                self.run = k;
                self.at = if k == 0 { arm::PROOF_HEAD } else { arm::RECORD };
            }
            arm::RECORD => {
                let ln = u32_at(e, from);
                let r0 = from + 4;
                let k = self.records.unwrap_or(0);
                let j = k - self.run;
                let s = setup(j);
                push("ex_setup", cells(&s).to_vec());
                self.values[LR].absorb(&span(e, r0 + 2, 32));
                self.values[LR].absorb(&span(e, r0 + 42, 32));
                self.values[LR].absorb(&s);
                self.values[AR].absorb(&span(e, r0 + 2, 32));
                self.values[AR].absorb(&span(e, r0 + 74, 8));
                if self.run == k {
                    self.first_attempt = u64::from_be_bytes(span(e, r0 + 74, 8).try_into().expect("8"));
                }
                self.take(e, from, r0);
                self.streams[REC] = Hash::default();
                self.taking[REC] = true;
                self.skip_to(r0, r0 + ln, arm::RECORD_END);
            }
            arm::RECORD_END => {
                let dg = self.streams[REC].finalize();
                self.taking[REC] = false;
                self.values[RL].absorb(&dg);
                self.run -= 1;
                self.at = if self.run == 0 { arm::PROOF_HEAD } else { arm::RECORD };
            }
            arm::PROOF_HEAD => {
                let ql = u32_at(e, from);
                let x = from + 4;
                self.x_end = Some(x + ql);
                if self.records.unwrap_or(0) == 0 {
                    self.take(e, from, x);
                    self.p = x;
                    self.run = 0;
                    self.claims_end = None;
                    self.at = arm::DONE;
                } else {
                    let cl = u32_at(e, x + 2);
                    let c = x + 6;
                    self.claims_end = Some(c + cl);
                    self.take(e, from, c + 18);
                    self.p = c + 18;
                    self.run = self.records.unwrap_or(0);
                    self.at = arm::CHAIN;
                }
            }
            arm::CHAIN => {
                self.op = d32_at(e, from + 168);
                self.values[CH].absorb(&span(e, from, CHAIN_BYTES));
                self.take(e, from, from + CHAIN_BYTES);
                self.p = from + CHAIN_BYTES;
                self.run -= 1;
                self.at = if self.run == 0 { arm::PROOF_TAIL } else { arm::CHAIN };
            }
            _ => {
                let il = u32_at(e, from);
                let np = from + 4;
                self.take(e, from, np);
                self.run = 0;
                if il == 0 {
                    self.p = np;
                    self.at = arm::DONE;
                } else {
                    self.skip_to(np, self.x_end.unwrap_or(np), arm::DONE);
                }
            }
        }
        drop(push);
        if let Some(h) = hints {
            for (name, v) in out {
                h.push(&name, v);
            }
        }
        Some(Step { arm: at, take })
    }
}

/// The SPX256f check's hints for the signature `sig` by `key` over `digest`, as `sx_verify` pops them.
fn signature_hints(key: &[u8; PK_BYTES], digest: &D32, sig: &[u8], push: &mut dyn FnMut(&str, Vec<F128>)) {
    for (name, entries) in crate::spx::hints(key, digest, sig).0 {
        if matches!(name.as_str(), "sx_r" | "sx_fors_sk" | "sx_kids" | "sx_wots") {
            for entry in entries {
                push(&name, entry);
            }
        }
    }
}

// ── plans ───────────────────────────────────────────────────────────────────────────────────────────────────────

/// One segment of a plan: the state it starts from, its steps, the state after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The exercise's read in segments.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
}

impl Plan {
    /// The read of `e` cut at the exercise offsets `cuts` (ascending): a cut inside a skip falls where it says (one
    /// byte at least), any other at the end of the step it falls in.
    pub fn new(e: &[u8], r: &Resolved, cuts: &[u64]) -> Plan {
        Self::new_with(e, Some(r), cuts)
    }

    /// [`Self::new`] with or without the reference's reading (without it, every setup ref hinted zero): the plan of an
    /// exercise the reference refuses, to show the program refuses it too.
    pub fn new_with(e: &[u8], r: Option<&Resolved>, cuts: &[u64]) -> Plan {
        let mut s = Image::start();
        let mut segments = Vec::new();
        for &cut in cuts {
            if s.at == arm::DONE || cut <= s.p {
                continue;
            }
            let from = s.clone();
            let mut steps = Vec::new();
            while s.p < cut {
                match s.step(e, r, Some(cut), None) {
                    Some(step) => steps.push(step),
                    None => break,
                }
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        if s.at != arm::DONE {
            let from = s.clone();
            let mut steps = Vec::new();
            while let Some(step) = s.step(e, r, None, None) {
                steps.push(step);
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { segments }
    }

    /// The digests segment `k` starts from and ends at: the start state's for the first, a state's digest between two
    /// segments, and the fact for the last.
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { Image::start().digest() } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() { *fact } else { seg.to.digest() };
        (from, to)
    }

    /// Whether segment `k` verifies a signature.
    pub fn signs(&self, k: usize) -> bool {
        self.segments[k].steps.iter().any(|t| t.arm == arm::F_SIGNATURE)
    }

    /// The hints of segment `k`, as `ex_segment` pops them.
    pub fn hints(&self, e: &[u8], r: Option<&Resolved>, k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mut m = TAG_CELL_ENTRY.to_vec();
        m.push(0);
        m.extend_from_slice(e);
        let c0 = (M_OFF + seg.from.p) / 16 - 1;
        let c1 = (M_OFF + seg.to.p + 256) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < m.len() {
            let hi = m.len().min(lo + 16 * src.len());
            for (c, v) in byte_cells(&m[lo..hi]).into_iter().enumerate() {
                src[c] = v;
            }
        }
        w.push("ex_first", one(bit(first)));
        w.push("ex_last", one(bit(last)));
        w.push("ex_c0", one(gp(c0)));
        w.push("ex_nch", one(gp(nch)));
        w.push("ex_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("ex_src", sixteen.to_vec());
        }
        if !first {
            w.push("ex_s0", seg.from.cells());
            w.push("ex_sw", seg.from.stream_cells());
        }
        let mut s = seg.from.clone();
        for step in &seg.steps {
            w.push("ex_op", one(gp(u64::from(step.arm))));
            let until = (step.arm == arm::SKIP).then(|| s.p + step.take);
            s.step(e, r, until, Some(w));
        }
        debug_assert_eq!(s, seg.to);
    }
}

/// A segment's statement cells (`ex_statement`): 20, 0, the digest it starts from, the digest it ends at or, the
/// last, the fact, first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(20, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}

// ── the planner ─────────────────────────────────────────────────────────────────────────────────────────────────

/// What a proof may hold, in the planner's units (bytes hashed by each stream taking them, a step's fixed work
/// counted as the bytes it is worth): a segment that verifies the signature holds that and `sig` units; any other
/// `plain` units. The claim program's measured budgets (`claim::BUDGET`) to start from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub sig: u64,
    pub plain: u64,
}

pub const BUDGET: Budget = Budget { sig: 120_000, plain: 250_000 };

const PER_BYTE_NUM: u64 = 31;
const PER_BYTE_DEN: u64 = 100;
/// A segment's skip at most: the bytes one skip step takes.
const SKIP_MAX: u64 = 1 << 20;

fn byte_units(bytes: u64) -> u64 {
    (bytes * PER_BYTE_NUM).div_ceil(PER_BYTE_DEN)
}

fn streams_taking(s: &Image) -> u64 {
    s.taking.iter().filter(|&&t| t).count() as u64
}

/// A step's units: its bytes, once for each lazy stream taking them, the value streams' bytes, and its fixed work.
pub fn units(before: &Image, after: &Image, step: &Step) -> u64 {
    let n = after.p - before.p;
    let lazy = byte_units(streams_taking(before).max(streams_taking(after)) * n);
    lazy + match step.arm {
        arm::HEAD => 6_000,
        arm::SKIP => 1_500,
        arm::F_TAIL => 6_000,
        arm::F_SIGNATURE => 0,
        arm::P_HEAD | arm::P_END => 4_000,
        arm::WITNESS => 4_000 + byte_units(96 + 32),
        arm::RECORD => 5_000 + byte_units(96 + 40),
        arm::RECORD_END => 3_000 + byte_units(32),
        arm::PROOF_HEAD => 4_000,
        arm::CHAIN => 3_000 + byte_units(CHAIN_BYTES),
        _ => 2_000,
    }
}

/// THE PLANNER'S RULE: segments are filled from the exercise's first byte, a step never split but a skip (cut where
/// the budget is reached, one byte at least); a segment holds at most one signature, and the segment that holds it
/// holds no more than `budget.sig` other units.
pub fn planned_cuts(e: &[u8], r: &Resolved, budget: &Budget) -> Vec<u64> {
    let mut s = Image::start();
    let mut cuts = Vec::new();
    let (mut used, mut has_sig) = (0u64, false);
    loop {
        let before = s.clone();
        let room = if has_sig { budget.sig } else { budget.plain };
        let until = (before.at == arm::SKIP).then(|| {
            let left = room.saturating_sub(used).saturating_sub(1_500);
            let bytes = (left * PER_BYTE_DEN / (PER_BYTE_NUM * streams_taking(&before).max(1))).clamp(1, SKIP_MAX);
            before.p + bytes
        });
        let Some(step) = s.step(e, Some(r), until, None) else { break };
        let u = units(&before, &s, &step);
        let sig = step.arm == arm::F_SIGNATURE;
        let fits = if sig { !has_sig && used + u <= budget.sig } else { used + u <= room };
        if !fits && used != 0 {
            cuts.push(before.p);
            s = before;
            used = 0;
            has_sig = false;
            continue;
        }
        used += u;
        has_sig |= sig;
    }
    cuts
}

impl Plan {
    /// The planner's plan of `e`.
    pub fn planned(e: &[u8], r: &Resolved) -> Plan {
        Plan::new(e, r, &planned_cuts(e, r, &BUDGET))
    }
}
