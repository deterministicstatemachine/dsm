//! The SoFi claim segment program (`guests/sofi_claim.py`, research build): F_claim, the `0x007A` claim at a
//! conditional position's root cell, `AuthorizedSofiResolutionClaim{F, P}` (SoFi Amendment S40), read in segments,
//! F's signature verified in the proof that holds its bytes.
//!
//! Core reads the claim with `AuthorizedSofiResolutionClaim::decode` and `sofi::signature::authorize`
//! (`recognize_precommit`, `fulfillment_naming`, `verify_fulfillment`), derives `C_q = derive::resolution_claim(P, F)`,
//! and `sofi::lineage::derive_resolved` requires `F.position == P.position + 1`. Three parts, as the release segment
//! program's:
//! - the reference: [`resolve`], what Core's `AuthorizedSofiResolutionClaim::decode`, `authorize` and `derive_resolved`'s
//!   position check accept of the claim's bytes, giving F_claim ([`Resolved::fact`]);
//! - the program's side: the state between two steps ([`Image`]) and its digest, the steps ([`Image::step`]);
//! - a plan of segments ([`Plan`], [`planned_cuts`]), a segment's hints ([`Plan::hints`]) and its statement.

use crate::econ::{TAG_CELL_ENTRY, TAG_DEVID, TAG_ROOT_CLAIM_ENVELOPE};
use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
use crate::spx::{PK_BYTES, SIG_BYTES};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_claim.py");

/// `DSM/sofi/fulfillment-id/v1`: `FulfillmentId(F) = H(tag || 0 || CCB(F))`.
pub const TAG_FULFILLMENT_ID: &[u8] = b"DSM/sofi/fulfillment-id/v1";
/// `DSM/sofi/fulfillment-sign/v1`: `m_F = H(tag || 0 || CCB(F))`.
pub const TAG_FULFILLMENT_SIGN: &[u8] = b"DSM/sofi/fulfillment-sign/v1";
/// `DSM/sofi/trader-precommit-id/v1`: `PrecommitId(P) = H(tag || 0 || CCB(P))`.
pub const TAG_PRECOMMIT_ID: &[u8] = b"DSM/sofi/trader-precommit-id/v1";
/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-claim-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-claim/v1";
/// The claim's first byte in M (the cell-entry tag and its zero byte first).
pub const M_OFF: u64 = TAG_CELL_ENTRY.len() as u64 + 1;
/// The state's cells (`guests/sofi_claim.py`, SC_STW).
pub const STATE_CELLS: usize = 70;
/// Where F's signed envelope begins in the claim (after `00 7a 00 01` and its length): its entry id's stream takes
/// from there.
pub const F_ENV_AT: u64 = 8;

const CONSTANTS: &str =
    "# ======================================================================== sofi claim: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi claim: functions";

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The six streams of the start state, in the state's order: the claim's cell-entry id (taking bytes from the
/// claim's first), F's identity, m_F, P's identity (each after its tag, not yet taking), a plain BLAKE3 (the lists'),
/// and F's envelope's cell-entry id (taking bytes from the claim's byte [`F_ENV_AT`], where the envelope begins).
fn start_streams() -> [Hash; 6] {
    [
        Hash::tagged(TAG_CELL_ENTRY),
        Hash::tagged(TAG_FULFILLMENT_ID),
        Hash::tagged(TAG_FULFILLMENT_SIGN),
        Hash::tagged(TAG_PRECOMMIT_ID),
        Hash::default(),
        Hash::tagged(TAG_CELL_ENTRY),
    ]
}

/// The digest of the start state, as `sc_digest` hashes it: the state's cells (the claim's position and its id's
/// `from` at M's byte `M_OFF`, the arm the head, the run and every other `from` g^0 but F's envelope's, at M's byte
/// `M_OFF + F_ENV_AT`, the stream pointers and every value zero), then the six streams' cells.
pub fn start_digest() -> D32 {
    let z = F128::new(0, 0);
    let one = gp(0);
    let mut c = vec![z; STATE_CELLS];
    c[0] = gp(M_OFF);
    c[1] = gp(0);
    c[2] = one;
    c[3] = gp(M_OFF);
    for from in [5, 7, 9, 11] {
        c[from] = one;
    }
    c[66] = gp(M_OFF + F_ENV_AT);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_STATE, &[]));
    for x in c.iter() {
        hasher.update(&cell_bytes(x));
    }
    for s in start_streams().iter() {
        for x in stream_cells(s).iter() {
            hasher.update(&cell_bytes(x));
        }
    }
    *hasher.finalize().as_bytes()
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (name, tag) in [
        ("SC_ID0", TAG_CELL_ENTRY),
        ("SC_FID0", TAG_FULFILLMENT_ID),
        ("SC_MF0", TAG_FULFILLMENT_SIGN),
        ("SC_PID0", TAG_PRECOMMIT_ID),
        ("SC_DEV0", TAG_DEVID),
    ] {
        out.insert(format!("{name}_PLACEHOLDER"), cell_list(&stream_cells(&Hash::tagged(tag))));
    }
    out.extend(pair("SC_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("SC_START", &start_digest()));
    out.extend(pair("SC_KFACT", &h(TAG_FACT, &[])));
    out
}

/// The source of a program of this file's functions with `main`, and the placeholders it is parsed with: the release
/// segment program's source (the successor program's streams, the SPX256f check, `as_take`, `as_at`) with this file's
/// constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::release_seg_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi claim program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

// ── the reference ───────────────────────────────────────────────────────────────────────────────────────────────

/// Why a claim is refused.
pub type Refused = &'static str;

/// Core's `CANONICAL_MAX_LEGS`: `MAX_SETTLEMENT_PREIMAGE_BYTES / SMALLEST_LEG_BYTES`.
pub const MAX_ITEMS: u64 = 2_730;
/// Core's `MAX_EXERCISE_PART_BYTES`: F's envelope and P's body each at most this.
pub const MAX_PART_BYTES: u64 = 327_680;
/// Core's `MAX_SETTLEMENT_PREIMAGE_BYTES`: F's body at most this.
pub const MAX_BODY_BYTES: u64 = 262_144;

/// One leg of P.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leg {
    pub vault_id: D32,
    pub parent_root: D32,
    pub setup_ref: D32,
}

/// A claim Core accepts at a conditional position's root cell, as F_claim states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The claim's cell-entry id: what the cell at `K_root(G, DevID, q)` holds.
    pub claim_id: D32,
    /// q, F's position.
    pub position: u64,
    pub genesis: D32,
    pub device: D32,
    pub fulfillment_id: D32,
    pub realize_root: D32,
    pub void_root: D32,
    pub precommit_position: u64,
    /// P's parent: a conditional claim (0x003C) or a single-root claim (0x003B), and its digest.
    pub parent_conditional: bool,
    pub parent_digest: D32,
    pub external_commitment: D32,
    /// The plain BLAKE3 of P's legs' bytes, of F's set's and of F's attempts'.
    pub legs_digest: D32,
    pub set_digest: D32,
    pub attempts_digest: D32,
    pub set_id: D32,
    pub legs: Vec<Leg>,
    pub attempts: Vec<(D32, u64)>,
    pub policy_fulfillment_set: Vec<D32>,
    pub precommit_id: D32,
    pub key: [u8; PK_BYTES],
    pub att: D32,
    /// `m_F`.
    pub signing_digest: D32,
    /// F's signed envelope's cell-entry id, `H(DSM/storage/cell-entry/v1 || 0 || F's envelope)`: what the fulfillment
    /// cell at `K_ful(G, DevID, q)` holds.
    pub envelope_id: D32,
}

impl Resolved {
    /// F_claim's 43 cells, as `sc_segment` writes them after its zero cell.
    pub fn fact_cells(&self) -> Vec<F128> {
        let [k0, k1] = cells(&h(TAG_FACT, &[]));
        let mut c = vec![k0, k1];
        c.extend(cells(&self.claim_id));
        c.push(F128::new(self.position, 0));
        for d in [&self.genesis, &self.device, &self.fulfillment_id, &self.realize_root, &self.void_root] {
            c.extend(cells(d));
        }
        c.push(F128::new(self.precommit_position, 0));
        c.push(gp(u64::from(self.parent_conditional)));
        for d in [
            &self.parent_digest,
            &self.external_commitment,
            &self.legs_digest,
            &self.set_digest,
            &self.attempts_digest,
            &self.set_id,
            &self.legs[0].vault_id,
            &self.legs[0].parent_root,
            &self.precommit_id,
        ] {
            c.extend(cells(d));
        }
        c.extend(byte_cells(&self.key));
        c.extend(cells(&self.att));
        c.extend(cells(&self.envelope_id));
        debug_assert_eq!(c.len(), 43);
        c
    }

    /// F_claim: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }

    /// `C_q = derive::resolution_claim(P, F)`'s canonical bytes (class 0x003A).
    pub fn resolution_claim(&self) -> Vec<u8> {
        let mut out = vec![0x00, 0x3A, 0x00, 0x01];
        out.extend_from_slice(&self.genesis);
        out.extend_from_slice(&self.device);
        out.extend_from_slice(&self.position.to_be_bytes());
        out.extend_from_slice(&self.fulfillment_id);
        out.extend_from_slice(&self.realize_root);
        out.extend_from_slice(&self.void_root);
        out
    }

    /// `claim_ref(C_q)`: the claim Core accepts at q (`derive_resolved`).
    pub fn claim_ref(&self) -> D32 {
        h(TAG_ROOT_CLAIM_ENVELOPE, &[&self.resolution_claim()])
    }
}

/// Core's `Cursor` over a part: big-endian, every read bounded.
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
    fn u16(&mut self) -> Result<u16, Refused> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }
    fn u32(&mut self) -> Result<u32, Refused> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn u64(&mut self) -> Result<u64, Refused> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn d32(&mut self) -> Result<D32, Refused> {
        Ok(self.take(32)?.try_into().expect("32"))
    }
    fn envelope(&mut self, class: u16) -> Result<(), Refused> {
        if self.u16()? != class || self.u16()? != 1 {
            return Err("wrong class or schema");
        }
        Ok(())
    }
    fn count(&mut self, max: u64) -> Result<usize, Refused> {
        let n = u64::from(self.u32()?);
        if n == 0 || n > max {
            return Err("a count outside its bounds");
        }
        Ok(n as usize)
    }
    fn part(&mut self, max: u64) -> Result<&'a [u8], Refused> {
        let n = self.count(max)?;
        self.take(n)
    }
    fn key(&mut self) -> Result<[u8; PK_BYTES], Refused> {
        if self.u16()? != 2 || self.u32()? != PK_BYTES as u32 {
            return Err("not an SPX256f key");
        }
        Ok(self.take(PK_BYTES)?.try_into().expect("64"))
    }
    fn end(&self) -> Result<(), Refused> {
        if self.i == self.b.len() { Ok(()) } else { Err("trailing bytes") }
    }
}

fn ascending(keys: &[D32]) -> Result<(), Refused> {
    if keys.windows(2).all(|w| w[0] < w[1]) { Ok(()) } else { Err("not strictly ascending") }
}

/// What Core accepts of `claim` at a conditional position's root cell: `AuthorizedSofiResolutionClaim::decode`, then
/// `authorize` (P recognized; F's envelope decoded with its body class 0x0039, F naming P, the same key, the key with
/// F's AttA deriving P's DevID, F's signature over `m_F`), then `derive_resolved`'s position rule (P not at
/// `u64::MAX`, F at P's next position).
pub fn resolve(claim: &[u8]) -> Result<Resolved, Refused> {
    read(claim, true)
}

/// [`resolve`] without F's signature: what the setups fetch reads of the claim the history holds at a SoFi setup
/// position (Core accepted it there with the signature verified).
pub fn resolve_unsigned(claim: &[u8]) -> Result<Resolved, Refused> {
    read(claim, false)
}

fn read(claim: &[u8], verify: bool) -> Result<Resolved, Refused> {
    let mut c = Cursor { b: claim, i: 0 };
    c.envelope(0x007A)?;
    let f_env = c.part(MAX_PART_BYTES)?;
    let p_body = c.part(MAX_PART_BYTES)?;
    c.end()?;
    // P.
    let mut p = Cursor { b: p_body, i: 0 };
    p.envelope(0x0037)?;
    let genesis = p.d32()?;
    let device = p.d32()?;
    let precommit_position = p.u64()?;
    let parent_conditional = match p.u16()? {
        0x003B => false,
        0x003C => true,
        _ => return Err("P's parent is of no parent class"),
    };
    if p.u16()? != 1 {
        return Err("P's parent's schema");
    }
    let parent_digest = p.d32()?;
    let external_commitment = p.d32()?;
    let n = p.count(MAX_ITEMS)?;
    let legs_at = p.i;
    let mut legs = Vec::with_capacity(n);
    for _ in 0..n {
        legs.push(Leg { vault_id: p.d32()?, parent_root: p.d32()?, setup_ref: p.d32()? });
    }
    let legs_digest = *blake3::hash(&p_body[legs_at..p.i]).as_bytes();
    ascending(&legs.iter().map(|l| l.vault_id).collect::<Vec<_>>())?;
    let realize_root = p.d32()?;
    let void_root = p.d32()?;
    let set_id = p.d32()?;
    let p_key = p.key()?;
    p.end()?;
    if precommit_position == u64::MAX {
        return Err("P at the last position names no successor");
    }
    // F's envelope.
    let mut f = Cursor { b: f_env, i: 0 };
    f.envelope(0x005C)?;
    if f.u16()? != 0x0039 {
        return Err("F's envelope carries another body class");
    }
    let body = f.part(MAX_BODY_BYTES)?;
    let alg = f.u16()?;
    let sig_len = f.u32()?;
    if sig_len == 0 || sig_len > 65_536 {
        return Err("F's signature's length");
    }
    let signature = f.take(sig_len as usize)?;
    f.end()?;
    // F's body.
    let mut b = Cursor { b: body, i: 0 };
    b.envelope(0x0039)?;
    let precommit_id = b.d32()?;
    let n = b.count(MAX_ITEMS)?;
    let set_at = b.i;
    let mut set = Vec::with_capacity(n);
    for _ in 0..n {
        set.push(b.d32()?);
    }
    let set_digest = *blake3::hash(&body[set_at..b.i]).as_bytes();
    let m = b.count(MAX_ITEMS)?;
    let att_at = b.i;
    let mut attempts = Vec::with_capacity(m);
    for _ in 0..m {
        attempts.push((b.d32()?, b.u64()?));
    }
    let attempts_digest = *blake3::hash(&body[att_at..b.i]).as_bytes();
    let position = b.u64()?;
    let key = b.key()?;
    let att = b.d32()?;
    b.end()?;
    ascending(&set)?;
    ascending(&attempts.iter().map(|a| a.0).collect::<Vec<_>>())?;
    // authorize.
    if precommit_id != h(TAG_PRECOMMIT_ID, &[p_body]) {
        return Err("F names another precommit");
    }
    if key != p_key {
        return Err("F's key is not P's");
    }
    if h(TAG_DEVID, &[&key, &att]) != device {
        return Err("F's key and AttA do not derive P's device");
    }
    let signing_digest = h(TAG_FULFILLMENT_SIGN, &[body]);
    if alg != 2 || (verify && !crate::spx::verifies(&key, &signing_digest, signature)) {
        return Err("F's signature does not verify");
    }
    if position != precommit_position + 1 {
        return Err("F is not at P's next position");
    }
    Ok(Resolved {
        claim_id: h(TAG_CELL_ENTRY, &[claim]),
        position,
        genesis,
        device,
        fulfillment_id: h(TAG_FULFILLMENT_ID, &[body]),
        realize_root,
        void_root,
        precommit_position,
        parent_conditional,
        parent_digest,
        external_commitment,
        legs_digest,
        set_digest,
        attempts_digest,
        set_id,
        legs,
        attempts,
        policy_fulfillment_set: set,
        precommit_id,
        key,
        att,
        signing_digest,
        envelope_id: h(TAG_CELL_ENTRY, &[f_env]),
    })
}

// ── the program's side ─────────────────────────────────────────────────────────────────────────────────────────

/// The arms of a step, as the program numbers them (`sc_steps`).
pub mod arm {
    pub const HEAD: u64 = 0;
    pub const SET: u64 = 1;
    pub const ATTEMPTS_HEAD: u64 = 2;
    pub const ATTEMPTS: u64 = 3;
    pub const F_TAIL: u64 = 4;
    pub const F_SIGNATURE: u64 = 5;
    pub const P_HEAD: u64 = 6;
    pub const LEGS: u64 = 7;
    pub const P_TAIL: u64 = 8;
}

/// What the next step reads (ST_*).
pub const AT_DONE: u8 = 9;

/// The six streams, in the state's order.
const ID: usize = 0;
const FID: usize = 1;
const MF: usize = 2;
const PID: usize = 3;
const LIST: usize = 4;
const ENV: usize = 5;

/// The state between two steps (`guests/sofi_claim.py`, SC_*), as the program holds it at a segment's end: every
/// stream taking bytes has taken them to the position. Offsets are the claim's; 0 for an end not yet read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub p: u64,
    pub at: u8,
    pub run: u64,
    pub streams: [Hash; 6],
    pub taking: [bool; 6],
    pub pv: D32,
    pub f_end: u64,
    pub body_end: u64,
    pub p_end: u64,
    pub pid: D32,
    pub set_digest: D32,
    pub attempts_digest: D32,
    pub f_position: Option<[u8; 8]>,
    pub key: [u8; PK_BYTES],
    pub att: D32,
    pub dev_f: D32,
    pub fid: D32,
    pub m_f: D32,
    pub genesis: D32,
    pub device: D32,
    pub p_position: u64,
    pub parent_kind: Option<bool>,
    pub parent: D32,
    pub e: D32,
    pub legs_digest: D32,
    pub v0: D32,
    pub r0: D32,
    pub realize: D32,
    pub void: D32,
    pub set: D32,
    /// F's envelope's cell-entry id, once its signature (the envelope's last bytes) is read.
    pub envelope_id: D32,
}

/// One step of a plan: its arm, and of a list its count of items (0 otherwise).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u64,
    pub take: u64,
}

fn byte(e: &[u8], i: u64) -> u8 {
    e.get(i as usize).copied().unwrap_or(0)
}

fn span(e: &[u8], from: u64, n: u64) -> Vec<u8> {
    (from..from + n).map(|i| byte(e, i)).collect()
}

fn d32(e: &[u8], at: u64) -> D32 {
    span(e, at, 32).try_into().expect("32 bytes")
}

fn u32_at(e: &[u8], at: u64) -> u64 {
    u64::from(u32::from_be_bytes(span(e, at, 4).try_into().expect("4")))
}

/// The first byte at which `a` and `b` differ (32 when they do not).
fn first_difference(a: &D32, b: &D32) -> u64 {
    (0..32).find(|&j| a[j] != b[j]).unwrap_or(32) as u64
}

impl Image {
    /// The state before the claim's first byte: the claim's id taking from it, F's envelope's id taking from its
    /// byte [`F_ENV_AT`], the other streams after their tags (the lists' a plain BLAKE3), not taking.
    pub fn start() -> Self {
        Image {
            p: 0,
            at: 0,
            run: 0,
            streams: start_streams(),
            taking: [true, false, false, false, false, true],
            pv: [0; 32],
            f_end: 0,
            body_end: 0,
            p_end: 0,
            pid: [0; 32],
            set_digest: [0; 32],
            attempts_digest: [0; 32],
            f_position: None,
            key: [0; PK_BYTES],
            att: [0; 32],
            dev_f: [0; 32],
            fid: [0; 32],
            m_f: [0; 32],
            genesis: [0; 32],
            device: [0; 32],
            p_position: 0,
            parent_kind: None,
            parent: [0; 32],
            e: [0; 32],
            legs_digest: [0; 32],
            v0: [0; 32],
            r0: [0; 32],
            realize: [0; 32],
            void: [0; 32],
            set: [0; 32],
            envelope_id: [0; 32],
        }
    }

    /// The state's cells (SC_*), its stream pointers as zero.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let m = |x: u64| gp(M_OFF + x);
        let end = |x: u64| if x == 0 { z } else { m(x) };
        let from = |k: usize| match (self.taking[k], k) {
            (true, ENV) => m(self.p.max(F_ENV_AT)),
            (true, _) => m(self.p),
            _ => F128::new(1, 0),
        };
        let mut out = vec![m(self.p), gp(u64::from(self.at)), gp(self.run)];
        for k in 0..5 {
            out.push(from(k));
            out.push(z);
        }
        out.extend(cells(&self.pv));
        out.extend([end(self.f_end), end(self.body_end), end(self.p_end)]);
        out.extend(cells(&self.pid));
        out.extend(cells(&self.set_digest));
        out.extend(cells(&self.attempts_digest));
        match self.f_position {
            Some(b) => out.extend(b.iter().map(|&x| gp(u64::from(x)))),
            None => out.extend([z; 8]),
        }
        out.extend(byte_cells(&self.key));
        for d in [&self.att, &self.dev_f, &self.fid, &self.m_f, &self.genesis, &self.device] {
            out.extend(cells(d));
        }
        out.push(F128::new(self.p_position, 0));
        out.push(self.parent_kind.map_or(z, |k| gp(u64::from(k))));
        for d in [&self.parent, &self.e, &self.legs_digest, &self.v0, &self.r0, &self.realize, &self.void, &self.set] {
            out.extend(cells(d));
        }
        out.push(from(ENV));
        out.push(z);
        out.extend(cells(&self.envelope_id));
        debug_assert_eq!(out.len(), STATE_CELLS);
        out
    }

    /// The six streams' cells, in the state's order, as one list (`sc_sw`).
    pub fn stream_cells(&self) -> Vec<F128> {
        self.streams.iter().flat_map(stream_cells).collect()
    }

    /// The state's digest, as `sc_digest` hashes it.
    pub fn digest(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_STATE, &[]));
        for c in self.cells().iter().chain(self.stream_cells().iter()) {
            hasher.update(&cell_bytes(c));
        }
        *hasher.finalize().as_bytes()
    }

    /// The bytes [from, to) taken by every stream taking bytes (F's envelope's from [`F_ENV_AT`] on).
    fn take(&mut self, e: &[u8], from: u64, to: u64) {
        for k in 0..6 {
            let lo = if k == ENV { from.max(F_ENV_AT) } else { from };
            if self.taking[k] && to > lo {
                self.streams[k].absorb(&span(e, lo, to - lo));
            }
        }
    }

    /// A list of `sz`-byte items begins at `at`: its stream starts over and takes from there.
    fn begin_list(&mut self, e: &[u8], from: u64, at: u64) {
        self.take(e, from, at);
        self.streams[LIST] = Hash::default();
        self.taking[LIST] = true;
    }

    /// The list's stream ends where the list does: its digest.
    fn end_list(&mut self) -> D32 {
        self.taking[LIST] = false;
        self.streams[LIST].finalize()
    }

    /// The program's next step of the claim `e`: the arm the bytes name, and the state after it; a list stops at
    /// `until` (a cut, in items no fewer than one). With `hints`, the step's hints as the program pops them. `None` at
    /// the claim's end. It checks nothing.
    pub fn step(&mut self, e: &[u8], until: Option<u64>, hints: Option<&mut Streams>) -> Option<Step> {
        let from = self.p;
        let want = hints.is_some();
        let mut out: Vec<(String, Vec<F128>)> = Vec::new();
        let mut push = |name: &str, v: Vec<F128>| out.push((name.to_string(), v));
        let one = |x: F128| vec![x];
        let mut take = 0;
        let list = |s: &mut Image, sz: u64, next: u8, take: &mut u64, push: &mut dyn FnMut(&str, Vec<F128>)| {
            let mut tk = s.run;
            if let Some(u) = until {
                tk = tk.min((u.saturating_sub(from) / sz).max(1));
            }
            push("sc_take", vec![gp(tk)]);
            let mut prev = s.pv;
            for i in 0..tk {
                let k = d32(e, from + i * sz);
                push("sc_j", vec![gp(first_difference(&prev, &k).min(31))]);
                prev = k;
            }
            s.take(e, from, from + tk * sz);
            s.p = from + tk * sz;
            s.pv = prev;
            s.run -= tk;
            if s.run == 0 {
                s.at = next;
            }
            *take = tk;
        };
        let arm = match self.at {
            AT_DONE => return None,
            0 => {
                let lf = u32_at(e, from + 4);
                let lb = u32_at(e, from + 14);
                let b = from + 18;
                self.pid = d32(e, b + 4);
                let n = u32_at(e, b + 36);
                self.pv = d32(e, b + 40);
                self.take(e, from, b);
                self.taking[FID] = true;
                self.taking[MF] = true;
                self.begin_list(e, b, b + 40);
                self.take(e, b + 40, b + 72);
                self.p = b + 72;
                self.run = n.saturating_sub(1);
                self.at = if self.run == 0 { 2 } else { 1 };
                self.f_end = from + 8 + lf;
                self.body_end = b + lb;
                arm::HEAD
            }
            1 => {
                list(self, 32, 2, &mut take, &mut push);
                arm::SET
            }
            2 => {
                self.set_digest = self.end_list();
                let n = u32_at(e, from);
                self.pv = d32(e, from + 4);
                self.begin_list(e, from, from + 4);
                self.take(e, from + 4, from + 44);
                self.p = from + 44;
                self.run = n.saturating_sub(1);
                self.at = if self.run == 0 { 4 } else { 3 };
                arm::ATTEMPTS_HEAD
            }
            3 => {
                list(self, 40, 4, &mut take, &mut push);
                arm::ATTEMPTS
            }
            4 => {
                self.attempts_digest = self.end_list();
                self.f_position = Some(span(e, from, 8).try_into().expect("8"));
                self.key = span(e, from + 14, PK_BYTES as u64).try_into().expect("64");
                self.att = d32(e, from + 78);
                let x = from + 110;
                self.take(e, from, x);
                self.fid = self.streams[FID].finalize();
                self.m_f = self.streams[MF].finalize();
                self.taking[FID] = false;
                self.taking[MF] = false;
                self.dev_f = h(TAG_DEVID, &[&self.key, &self.att]);
                self.take(e, x, x + 6);
                self.p = x + 6;
                self.at = 5;
                arm::F_TAIL
            }
            5 => {
                let sig = span(e, from, SIG_BYTES as u64);
                if want {
                    signature_hints(&self.key, &self.m_f, &sig, &mut push);
                }
                self.take(e, from, from + SIG_BYTES as u64);
                self.envelope_id = self.streams[ENV].finalize();
                self.taking[ENV] = false;
                self.p = from + SIG_BYTES as u64;
                self.at = 6;
                arm::F_SIGNATURE
            }
            6 => {
                let lp = u32_at(e, from);
                let q = from + 4;
                self.genesis = d32(e, q + 4);
                self.device = d32(e, q + 36);
                let pos = span(e, q + 68, 8);
                self.p_position = u64::from_be_bytes(pos.clone().try_into().expect("8"));
                let carry = pos.iter().rev().take_while(|&&b| b == 0xff).count().min(7) as u64;
                push("sc_carry", one(gp(carry)));
                let kind = byte(e, q + 77) == 0x3C;
                push("sc_pk", one(gp(u64::from(kind))));
                self.parent_kind = Some(kind);
                self.parent = d32(e, q + 80);
                self.e = d32(e, q + 112);
                let n = u32_at(e, q + 144);
                self.v0 = d32(e, q + 148);
                self.r0 = d32(e, q + 180);
                self.pv = self.v0;
                self.take(e, from, q);
                self.taking[PID] = true;
                self.begin_list(e, q, q + 148);
                self.take(e, q + 148, q + 244);
                self.p = q + 244;
                self.run = n.saturating_sub(1);
                self.at = if self.run == 0 { 8 } else { 7 };
                self.p_end = q + lp;
                arm::P_HEAD
            }
            7 => {
                list(self, 96, 8, &mut take, &mut push);
                arm::LEGS
            }
            _ => {
                self.legs_digest = self.end_list();
                self.realize = d32(e, from);
                self.void = d32(e, from + 32);
                self.set = d32(e, from + 64);
                let x = from + 166;
                self.take(e, from, x);
                self.taking[PID] = false;
                self.p = x;
                self.at = AT_DONE;
                arm::P_TAIL
            }
        };
        drop(push);
        if let Some(h) = hints {
            for (name, v) in out {
                h.push(&name, v);
            }
        }
        Some(Step { arm, take })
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

/// The claim's read in segments.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
}

impl Plan {
    /// The read of `e` cut at the claim offsets `cuts` (ascending): a cut inside a list falls at an item's end (one
    /// item at least), any other at the end of the step it falls in.
    pub fn new(e: &[u8], cuts: &[u64]) -> Plan {
        let mut s = Image::start();
        let mut segments = Vec::new();
        for &cut in cuts {
            if s.at == AT_DONE || cut <= s.p {
                continue;
            }
            let from = s.clone();
            let mut steps = Vec::new();
            while s.p < cut {
                match s.step(e, Some(cut), None) {
                    Some(step) => steps.push(step),
                    None => break,
                }
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        if s.at != AT_DONE {
            let from = s.clone();
            let mut steps = Vec::new();
            while let Some(step) = s.step(e, None, None) {
                steps.push(step);
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { segments }
    }

    /// The digests segment `k` starts from and ends at: the start constant for the first, a state's digest between
    /// two segments, and the fact for the last.
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { start_digest() } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() { *fact } else { seg.to.digest() };
        (from, to)
    }

    /// Whether segment `k` verifies a signature.
    pub fn signs(&self, k: usize) -> bool {
        self.segments[k].steps.iter().any(|t| t.arm == arm::F_SIGNATURE)
    }

    /// The hints of segment `k`, as `sc_segment` pops them.
    pub fn hints(&self, e: &[u8], k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mut m = TAG_CELL_ENTRY.to_vec();
        m.push(0);
        m.extend_from_slice(e);
        let c0 = (M_OFF + seg.from.p) / 16 - 1;
        let c1 = (M_OFF + seg.to.p + 128) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < m.len() {
            let hi = m.len().min(lo + 16 * src.len());
            for (c, v) in byte_cells(&m[lo..hi]).into_iter().enumerate() {
                src[c] = v;
            }
        }
        w.push("sc_first", one(bit(first)));
        w.push("sc_last", one(bit(last)));
        w.push("sc_c0", one(gp(c0)));
        w.push("sc_nch", one(gp(nch)));
        w.push("sc_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("sc_src", sixteen.to_vec());
        }
        if !first {
            w.push("sc_s0", seg.from.cells());
            w.push("sc_sw", seg.from.stream_cells());
        }
        let mut s = seg.from.clone();
        for step in &seg.steps {
            w.push("sc_op", one(gp(step.arm)));
            let until = matches!(step.arm, arm::SET | arm::ATTEMPTS | arm::LEGS).then(|| {
                let sz = match step.arm {
                    arm::SET => 32,
                    arm::ATTEMPTS => 40,
                    _ => 96,
                };
                s.p + step.take * sz
            });
            s.step(e, until, Some(w));
        }
        debug_assert_eq!(s, seg.to);
    }
}

/// A segment's statement cells (`sc_statement`): 16, 0, the digest it starts from, the digest it ends at or, the
/// last, the fact, first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(16, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}

// ── the planner ─────────────────────────────────────────────────────────────────────────────────────────────────

/// What a proof may hold, in the planner's units (bytes hashed by each stream taking them, a step's fixed work and a
/// list item's comparison counted as the bytes they are worth): a segment that verifies the signature holds that and
/// `sig` units; any other `plain` units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub sig: u64,
    pub plain: u64,
}

/// The planner's budgets. Measured (`aggregation` test `sofi_claim`): at 250,000 plain units a segment of the
/// largest claim Core takes was at most 14,078,976 committed words (400,000 gave 18,353,152, past 2^24); the
/// signature's segment, alone, 11,646,976 at the signature bound. Since the sorted-order check loops over the equal
/// bytes (one copy of its code, V3 re-pinned), a segment extending a run passes 2^18 rows in its second table at
/// 239 keys (17,945,600 words at 225,000 units, 264,314 rows), so the plain budget is 200,000.
pub const BUDGET: Budget = Budget { sig: 120_000, plain: 200_000 };

const PER_BYTE_NUM: u64 = 31;
const PER_BYTE_DEN: u64 = 100;
/// A list item's key comparison (`sc_lt`: four cells' bytes and the match), in units.
const PER_ITEM: u64 = 900;

fn byte_units(bytes: u64) -> u64 {
    (bytes * PER_BYTE_NUM).div_ceil(PER_BYTE_DEN)
}

fn streams_taking(s: &Image) -> u64 {
    s.taking.iter().filter(|&&t| t).count() as u64
}

fn item_units(s: &Image, sz: u64) -> u64 {
    byte_units(streams_taking(s) * sz) + PER_ITEM
}

fn list_size(at: u8) -> Option<u64> {
    match at {
        1 => Some(32),
        3 => Some(40),
        7 => Some(96),
        _ => None,
    }
}

/// A step's units: its bytes, once for each stream taking them, its items' comparisons and its fixed work.
pub fn units(before: &Image, after: &Image, step: &Step) -> u64 {
    let n = after.p - before.p;
    match step.arm {
        arm::HEAD => byte_units(5 * n) + 8_000,
        arm::SET => step.take * item_units(before, 32) + 300,
        arm::ATTEMPTS => step.take * item_units(before, 40) + 300,
        arm::LEGS => step.take * item_units(before, 96) + 300,
        arm::ATTEMPTS_HEAD => byte_units(5 * n) + 3_000,
        arm::F_TAIL => byte_units(5 * n) + 6_000,
        arm::F_SIGNATURE => byte_units(2 * SIG_BYTES as u64),
        arm::P_HEAD => byte_units(3 * n) + 8_000,
        _ => byte_units(3 * n) + 5_000,
    }
}

/// THE PLANNER'S RULE: segments are filled from the claim's first byte, a step never split but a list (cut at the
/// item where the budget is reached); a segment holds at most one signature, and the segment that holds it holds no
/// more than `budget.sig` other units.
pub fn planned_cuts(e: &[u8], budget: &Budget) -> Vec<u64> {
    let mut s = Image::start();
    let mut cuts = Vec::new();
    let (mut used, mut has_sig) = (0u64, false);
    loop {
        let before = s.clone();
        let room = if has_sig { budget.sig } else { budget.plain };
        let until = list_size(before.at).map(|sz| {
            let items = (room.saturating_sub(used).saturating_sub(300) / item_units(&before, sz)).max(1);
            before.p + items * sz
        });
        let Some(step) = s.step(e, until, None) else { break };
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
    pub fn planned(e: &[u8]) -> Plan {
        Plan::new(e, &planned_cuts(e, &BUDGET))
    }
}
