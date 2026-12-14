//! The authority segment program (`guests/auth_seg.py`, research build): authority evidence of any layout Core
//! accepts, read in segments, each walked object's signature verified in the proof that holds its bytes.
//!
//! Three parts:
//! - the reference: [`parse`] (Core's strict decode of `AuthorityEvidenceV1`, its CCB decoders and
//!   `DevTreeProof::from_bytes`, for evidence of the deployment's network) and [`resolve`] (Core's
//!   `resolve_owner_authority_at_position`: the bag of delegations consulted lazily, the transitions folded by
//!   predecessor edge to the bound position, P3 to P5), giving the [`Walk`] the resolver takes and the fact;
//! - the program's side: the state between two steps ([`Image`]) and its digest, the steps ([`Image::step`]), the
//!   walk's cells ([`Walk::cells`]);
//! - a plan of segments ([`Plan`], [`planned_cuts`]), a segment's hints ([`Plan::hints`]) and its statement.
//!
//! [`Image::step`] is the program's step, not the reference's: it moves as the program's arms move and checks
//! nothing, so it also lays out evidence the program refuses (the refusal is the program's own).

use crate::econ::{
    CLASS_DELEGATION, CLASS_GENESIS_PARAMS, CLASS_TRANSITION, ROLE_ROOT_PROGRESSION, SPX256F, TAG_AUTHORITY_EVIDENCE,
    TAG_DELEGATION, TAG_DELEGATION_SENTINEL, TAG_DELEGATION_SIGN, TAG_DEV_LEAF, TAG_DEV_MERKLE, TAG_DEVID,
    TAG_GENESIS, TAG_TRANSITION, TAG_TRANSITION_SENTINEL, TAG_TRANSITION_SIGN,
};
use crate::program::{cell, cells, gp, literal};
use crate::reference::{D32, h};
use crate::spx::{PK_BYTES, SIG_BYTES};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use isa::Program;
use primitives::field::F128;
use std::collections::{BTreeMap, HashMap};

pub const SOURCE: &str = include_str!("../../../guests/auth_seg.py");

/// Evidence byte j is byte 35 + j of M (the address's tag and its zero byte first).
pub const M_OFF: u64 = TAG_AUTHORITY_EVIDENCE.len() as u64 + 1;
/// The longest evidence a storage node holds (`storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`).
pub const MAX_EVIDENCE_BYTES: u64 = 1_048_576;
/// The most delegations, and the most transitions, a walk holds: a walked object carries a 49,856-byte signature,
/// so 1 MiB holds at most 20 of them.
pub const WMAX: usize = 20;
/// The state's cells (`guests/auth_seg.py`, AS_STW), the walk's (AW), the direction bits' (AS_BC).
pub const STATE_CELLS: usize = 74;
pub const WALK_CELLS: usize = 562;
pub const BITS_CELLS: usize = 257;
/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/authority-stream/state/v1";

const CONSTANTS: &str =
    "# ======================================================================== authority segments: constants";
const FUNCTIONS: &str =
    "# ======================================================================== authority segments: functions";

// ── the reference: Core's decode ────────────────────────────────────────────────────────────────────────────────

/// Why evidence is refused.
pub type Refused = &'static str;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Delegation,
    Transition,
}

/// One entry of the bags, where it lies in the evidence.
#[derive(Clone, Debug)]
pub struct Entry {
    pub kind: Kind,
    /// The entry's field key's offset.
    pub at: u64,
    /// Its CCB's offset and length (182 or 140).
    pub ccb: u64,
    /// Its signature's offset and length (length 0: none).
    pub sig: u64,
    pub sig_len: u64,
    /// The offset after it.
    pub end: u64,
}

/// The evidence as Core decodes it.
#[derive(Clone, Debug)]
pub struct Parsed {
    /// The genesis parameters' offset and length.
    pub params: (u64, u64),
    pub entries: Vec<Entry>,
    /// The inclusion proof's field key's offset, its sibling count and order, its bits' and siblings' offsets.
    pub proof_at: u64,
    pub n: u64,
    pub leaf_to_root: bool,
    pub bits_at: u64,
    pub sibs_at: u64,
    /// The key's field key's offset; the evidence ends 100 bytes after it.
    pub ak_at: u64,
}

fn varint(e: &[u8], at: usize) -> Result<(u64, usize), Refused> {
    const WHAT: &str = "authority evidence malformed: decode";
    let mut v = 0u64;
    for i in 0..3 {
        let b = *e.get(at + i).ok_or(WHAT)?;
        v |= u64::from(b & 0x7f) << (7 * i);
        if b < 0x80 {
            // Minimal (re-encode equality): a last byte of zero is a longer encoding of a shorter value.
            if i > 0 && b == 0 {
                return Err("authority evidence malformed: non-canonical encoding (re-encode mismatch)");
            }
            return Ok((v, i + 1));
        }
    }
    Err(WHAT)
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().expect("eight bytes"))
}

fn d32(b: &[u8]) -> D32 {
    b[..32].try_into().expect("32 bytes")
}

fn key64(b: &[u8]) -> [u8; PK_BYTES] {
    b[..PK_BYTES].try_into().expect("64 bytes")
}

/// `decode_authority_evidence` and the decoders `verify_authority_evidence` runs before the resolver, for evidence of
/// the deployment's network (a register of another network is not resolvable, so its evidence is never asked for):
/// the canonical layout, the genesis parameters, every delegation and transition CCB, the inclusion proof's
/// framing, a 32-byte attestation, and (every consumer of the proven key takes SPX256f's) a 64-byte key.
pub fn parse(e: &[u8]) -> Result<Parsed, Refused> {
    const BAD: &str = "authority evidence malformed: decode";
    if e.len() as u64 > MAX_EVIDENCE_BYTES {
        return Err("longer than a storage node holds");
    }
    // Field 1: the genesis parameters (decode_genesis_params: the envelope, the nonce, the network's name, the
    // version, SPX256f's algorithm and a 64-byte root key, nothing after).
    const PARAMS: &str = "authority evidence malformed: genesis params";
    if e.first() != Some(&0x0a) {
        return Err(BAD);
    }
    let (plen, pvl) = varint(e, 1)?;
    let params_at = 1 + pvl;
    let pr = e.get(params_at..params_at + plen as usize).ok_or(BAD)?;
    if pr.len() < 40 || be16(&pr[0..2]) != CLASS_GENESIS_PARAMS || be16(&pr[2..4]) != 1 {
        return Err(PARAMS);
    }
    let nl = be32(&pr[36..40]) as usize;
    if pr.len() != 40 + nl + 4 + 2 + 4 + PK_BYTES {
        return Err(PARAMS);
    }
    let tail = &pr[40 + nl..];
    if be16(&tail[4..6]) != SPX256F || be32(&tail[6..10]) != PK_BYTES as u32 {
        return Err(PARAMS);
    }
    let mut at = params_at + plen as usize;
    let mut entries = Vec::new();
    let mut seen_transition = false;
    loop {
        let key = *e.get(at).ok_or(BAD)?;
        let kind = match key {
            0x12 if !seen_transition => Kind::Delegation,
            0x1a => Kind::Transition,
            0x22 => break,
            _ => return Err(BAD),
        };
        seen_transition |= kind == Kind::Transition;
        let (len, vl) = varint(e, at + 1)?;
        let q = at + 1 + vl;
        let ccb_len: usize = if kind == Kind::Delegation { 182 } else { 140 };
        let end = q + len as usize;
        if end > e.len() || len < ccb_len as u64 + 3 {
            return Err(BAD);
        }
        if e[q] != 0x0a || varint(e, q + 1)? != (ccb_len as u64, 2) {
            return Err(BAD);
        }
        let ccb = q + 3;
        let c = &e[ccb..ccb + ccb_len];
        let class = if kind == Kind::Delegation { CLASS_DELEGATION } else { CLASS_TRANSITION };
        if be16(&c[0..2]) != class || be16(&c[2..4]) != 1 {
            return Err(if kind == Kind::Delegation {
                "authority evidence malformed: delegation"
            } else {
                "authority evidence malformed: transition"
            });
        }
        if kind == Kind::Delegation && (be16(&c[40..42]) != SPX256F || be32(&c[42..46]) != PK_BYTES as u32) {
            return Err("authority evidence malformed: delegation");
        }
        let after = ccb + ccb_len;
        let (sig, sig_len) = if after == end {
            (after as u64, 0)
        } else {
            if e[after] != 0x12 {
                return Err(BAD);
            }
            let (s, sl) = varint(e, after + 1)?;
            if s == 0 || after + 1 + sl + s as usize != end {
                return Err(BAD);
            }
            ((after + 1 + sl) as u64, s)
        };
        entries.push(Entry { kind, at: at as u64, ccb: ccb as u64, sig, sig_len, end: end as u64 });
        at = end;
    }
    // Field 4: the inclusion proof.
    let (len, vl) = varint(e, at + 1)?;
    let q = at + 1 + vl;
    let hd = e.get(q..q + 9).ok_or(BAD)?;
    let n = u32::from_le_bytes(hd[0..4].try_into().expect("four")) as u64;
    let flag = hd[4];
    let n2 = u32::from_le_bytes(hd[5..9].try_into().expect("four")) as u64;
    const PROOF: &str = "authority evidence malformed: inclusion proof does not parse";
    if flag > 1 || n2 != n {
        return Err(PROOF);
    }
    let b = n.div_ceil(8);
    if 9 + b + 32 * n != len {
        return Err(PROOF);
    }
    let bits_at = q as u64 + 9;
    if n % 8 != 0 && e[(bits_at + b - 1) as usize] >> (n % 8) != 0 {
        return Err(PROOF);
    }
    let ak_at = q + len as usize;
    // Fields 5 and 6, and the end.
    if e.len() != ak_at + 100 || e[ak_at..ak_at + 2] != [0x2a, 0x40] || e[ak_at + 66..ak_at + 68] != [0x32, 0x20] {
        return Err(BAD);
    }
    Ok(Parsed {
        params: (params_at as u64, plen),
        entries,
        proof_at: at as u64,
        n,
        leaf_to_root: flag == 1,
        bits_at,
        sibs_at: bits_at + b,
        ak_at: ak_at as u64,
    })
}

// ── the reference: Core's resolver ──────────────────────────────────────────────────────────────────────────────

/// A walked delegation (the ladder's D_j).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalkedDelegation {
    pub digest: D32,
    pub key: [u8; PK_BYTES],
    pub sign_digest: D32,
    /// The chain position it activates at (0: the sentinel).
    pub activation: u64,
    /// The digest of its signature's transcript ([`transcript`]).
    pub transcript: D32,
}

/// A walked transition (the chain's T_i).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalkedTransition {
    pub digest: D32,
    pub sign_digest: D32,
    /// The delegation it binds: the ladder's top at it.
    pub delegation: u64,
    pub transcript: D32,
    pub new_root: D32,
    pub version: u64,
}

/// The walk Core's resolver takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Walk {
    pub delegations: Vec<WalkedDelegation>,
    pub transitions: Vec<WalkedTransition>,
}

/// The digest of an SPX256f signature's transcript, the nodes its check computes: R, the FORS key, the roots of
/// layers 0..15 (`as_verify_t`).
pub fn transcript(key: &[u8; PK_BYTES], m: &D32, sig: &[u8]) -> D32 {
    let w = crate::spx::walk(key, m, sig);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&w.r);
    hasher.update(&w.fors_pk);
    for r in &w.roots[..crate::spx::D - 1] {
        hasher.update(r);
    }
    *hasher.finalize().as_bytes()
}

/// What resolved evidence states (the fact's values).
#[derive(Clone, Debug)]
pub struct Resolved {
    pub walk: Walk,
    /// The network the genesis parameters name.
    pub network: Vec<u8>,
    /// Where the signatures of the delegation T_m binds and of T_m lie (offset, length): the two the fact names.
    pub signatures: [(u64, u64); 2],
    pub genesis: D32,
    pub device: D32,
    pub position: D32,
    pub key: [u8; PK_BYTES],
    pub root_key: [u8; PK_BYTES],
    pub addr: D32,
}

impl Resolved {
    /// `facts::authority` of it.
    pub fn fact(&self) -> D32 {
        let m = self.walk.transitions.last().expect("a transition");
        let d = &self.walk.delegations[m.delegation as usize];
        crate::facts::authority(
            &self.addr,
            &self.genesis,
            &self.device,
            &self.position,
            &crate::facts::network(&self.network),
            &self.key,
            &self.root_key,
            &d.key,
            &d.sign_digest,
            &m.sign_digest,
        )
    }
}

fn dev_node(l: &D32, r: &D32) -> D32 {
    h(TAG_DEV_MERKLE, &[l, r])
}

/// The inclusion proof's fold in level order from the device's leaf: acc_0 the leaf, acc_l after level l - 1.
pub fn fold(e: &[u8], p: &Parsed, device: &D32) -> Vec<D32> {
    let n = p.n as usize;
    let sib = |j: usize| d32(&e[p.sibs_at as usize + 32 * j..]);
    let bit = |l: usize| e[p.bits_at as usize + l / 8] >> (l % 8) & 1 == 1;
    let mut acc = vec![h(TAG_DEV_LEAF, &[device])];
    for l in 0..n {
        let s = if p.leaf_to_root { sib(l) } else { sib(n - 1 - l) };
        let a = acc[l];
        acc.push(if bit(l) { dev_node(&s, &a) } else { dev_node(&a, &s) });
    }
    acc
}

/// `verify_authority_evidence(e, genesis, device, position)` for evidence of the deployment's network: the walk and
/// the fact's values, or Core's refusal.
pub fn resolve(e: &[u8], genesis: &D32, device: &D32, position: &D32) -> Result<Resolved, Refused> {
    let p = parse(e)?;
    let params = &e[p.params.0 as usize..(p.params.0 + p.params.1) as usize];
    // P0.
    if h(TAG_GENESIS, &[params]) != *genesis {
        return Err("P0: presented genesis parameters do not recompute to g_o");
    }
    let grk = key64(&params[params.len() - PK_BYTES..]);
    let ccb = |x: &Entry| -> &[u8] {
        let n = if x.kind == Kind::Delegation { 182 } else { 140 };
        &e[x.ccb as usize..x.ccb as usize + n]
    };
    let sig = |x: &Entry| -> &[u8] { &e[x.sig as usize..(x.sig + x.sig_len) as usize] };
    let dsent = h(TAG_DELEGATION_SENTINEL, &[]);
    let tsent = h(TAG_TRANSITION_SENTINEL, &[]);
    let mut by_number: BTreeMap<u64, Vec<&Entry>> = BTreeMap::new();
    let mut by_pred: HashMap<D32, Vec<&Entry>> = HashMap::new();
    let delegations: Vec<&Entry> = p.entries.iter().filter(|x| x.kind == Kind::Delegation).collect();
    for x in &p.entries {
        let c = ccb(x);
        match x.kind {
            Kind::Delegation => by_number.entry(be64(&c[110..118])).or_default().push(x),
            Kind::Transition => by_pred.entry(d32(&c[36..68])).or_default().push(x),
        }
    }
    if delegations.is_empty() {
        return Err("P1: no delegations presented");
    }
    // The ladder: (entry, its chain position) of each authenticated delegation.
    let mut ladder: Vec<(&Entry, u64)> = Vec::new();
    let mut expected_parent = dsent;
    let mut position_of: HashMap<D32, u64> = HashMap::new();
    let mut chain: Vec<(&Entry, u64)> = Vec::new();
    let mut cursor = tsent;
    let mut last_version: Option<u64> = None;
    let mut reached = false;
    while let Some(cands) = by_pred.get(&cursor) {
        let st = cands[0];
        for other in &cands[1..] {
            if ccb(other) != ccb(st) {
                return Err("P2: transition fork — two successors of one predecessor, refused");
            }
            if sig(other) != sig(st) {
                return Err("P2: one transition presented with two different signatures");
            }
        }
        let t = ccb(st);
        if d32(&t[4..36]) != *genesis {
            return Err("P2: transition bound to a different genesis");
        }
        let version = be64(&t[100..108]);
        if let Some(prev) = last_version {
            if version <= prev {
                return Err("P2: version_number does not strictly increase");
            }
        }
        // advance
        loop {
            let next = ladder.len() as u64;
            let Some(cands) = by_number.get(&next) else { break };
            let resolves = |x: &Entry| -> Option<u64> {
                let a = d32(&ccb(x)[150..182]);
                if a == tsent { Some(0) } else { position_of.get(&a).copied() }
            };
            if !cands.iter().any(|x| resolves(x).is_some()) {
                break;
            }
            let sd = cands[0];
            for other in &cands[1..] {
                if ccb(other) != ccb(sd) {
                    return Err("P1: delegation fork");
                }
                if sig(other) != sig(sd) {
                    return Err("P1: delegation presented with two different signatures");
                }
            }
            let d = ccb(sd);
            if d32(&d[4..36]) != *genesis {
                return Err("P1: delegation bound to a different genesis");
            }
            if (be16(&d[36..38]), be16(&d[38..40])) != ROLE_ROOT_PROGRESSION {
                return Err("P1: not a supported root-progression role");
            }
            if d32(&d[118..150]) != expected_parent {
                return Err("P1: delegation does not chain its predecessor");
            }
            let pos = resolves(sd).ok_or("P1: consulted without a resolved activation")?;
            if let Some((_, prev)) = ladder.last() {
                if pos <= *prev {
                    return Err("P2: retroactive activation");
                }
            }
            if !crate::spx::verifies(&grk, &h(TAG_DELEGATION_SIGN, &[d]), sig(sd)) {
                return Err("P1: delegation is not GRK-signed");
            }
            expected_parent = h(TAG_DELEGATION, &[d]);
            ladder.push((sd, pos));
        }
        let Some((top, _)) = ladder.last() else {
            return Err("P1: no delegation at number 0 with a genesis-sentinel activation");
        };
        let top_ccb = ccb(top);
        if d32(&t[108..140]) != h(TAG_DELEGATION, &[top_ccb]) {
            return Err("P2: transition is not bound to the applicable delegation");
        }
        if !crate::spx::verifies(&key64(&top_ccb[46..110]), &h(TAG_TRANSITION_SIGN, &[t]), sig(st)) {
            return Err("P2: transition signature does not verify under the applicable delegation's key");
        }
        let digest = h(TAG_TRANSITION, &[t]);
        chain.push((st, (ladder.len() - 1) as u64));
        last_version = Some(version);
        position_of.insert(digest, chain.len() as u64);
        if digest == *position {
            reached = true;
            break;
        }
        cursor = digest;
    }
    if chain.is_empty() {
        return Err("P2: no transition extends the genesis sentinel");
    }
    if !reached {
        return Err("P3: the bound position is not on the authenticated chain");
    }
    // P5, P4.
    let ak = &e[p.ak_at as usize + 2..p.ak_at as usize + 66];
    let atta = &e[p.ak_at as usize + 68..p.ak_at as usize + 100];
    let d_o = h(TAG_DEVID, &[ak, atta]);
    let (last, _) = chain.last().expect("a transition");
    let new_root = d32(&ccb(last)[68..100]);
    if *fold(e, &p, &d_o).last().expect("the leaf") != new_root {
        return Err("P4: recomputed d_o is not included under the bound position's root");
    }
    if d_o != *device {
        return Err("DeviceMismatch");
    }
    let walk = Walk {
        delegations: ladder
            .iter()
            .map(|(x, pos)| {
                let d = ccb(x);
                let key = key64(&d[46..110]);
                let sd = h(TAG_DELEGATION_SIGN, &[d]);
                WalkedDelegation {
                    digest: h(TAG_DELEGATION, &[d]),
                    key,
                    sign_digest: sd,
                    activation: *pos,
                    transcript: transcript(&grk, &sd, sig(x)),
                }
            })
            .collect(),
        transitions: chain
            .iter()
            .map(|(x, j)| {
                let t = ccb(x);
                let sd = h(TAG_TRANSITION_SIGN, &[t]);
                let key = key64(&ccb(ladder[*j as usize].0)[46..110]);
                WalkedTransition {
                    digest: h(TAG_TRANSITION, &[t]),
                    sign_digest: sd,
                    delegation: *j,
                    transcript: transcript(&key, &sd, sig(x)),
                    new_root: d32(&t[68..100]),
                    version: be64(&t[100..108]),
                }
            })
            .collect(),
    };
    if walk.delegations.len() > WMAX || walk.transitions.len() > WMAX {
        return Err("a walk longer than 1 MiB holds");
    }
    let (last_t, last_j) = chain.last().expect("a transition");
    let last_d = ladder[*last_j as usize].0;
    let signatures = [(last_d.sig, last_d.sig_len), (last_t.sig, last_t.sig_len)];
    Ok(Resolved {
        walk,
        signatures,
        network: params[40..40 + be32(&params[36..40]) as usize].to_vec(),
        genesis: *genesis,
        device: d_o,
        position: *position,
        key: key64(ak),
        root_key: grk,
        addr: h(TAG_AUTHORITY_EVIDENCE, &[e]),
    })
}

/// The register authority evidence names: the genesis its parameters hash to (P0) and the device its key and
/// attestation hash to (P5), the only ones Core accepts it for; `None` when it does not decode.
pub fn register_of(e: &[u8]) -> Option<(D32, D32)> {
    let p = parse(e).ok()?;
    let params = &e[p.params.0 as usize..(p.params.0 + p.params.1) as usize];
    let ak = &e[p.ak_at as usize + 2..p.ak_at as usize + 66];
    let atta = &e[p.ak_at as usize + 68..p.ak_at as usize + 100];
    Some((h(TAG_GENESIS, &[params]), h(TAG_DEVID, &[ak, atta])))
}

impl Walk {
    /// The walk's cells as the program pops them (`guests/auth_seg.py`, AW).
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let mut out = vec![gp(self.delegations.len() as u64), gp(self.transitions.len() as u64)];
        for j in 0..WMAX {
            match self.delegations.get(j) {
                Some(d) => {
                    out.extend(cells(&d.digest));
                    out.extend(byte_cells(&d.key));
                    out.extend(cells(&d.sign_digest));
                    out.push(gp(d.activation));
                    out.extend(cells(&d.transcript));
                }
                None => out.extend([z; 11]),
            }
        }
        for i in 0..WMAX {
            match self.transitions.get(i) {
                Some(t) => {
                    out.extend(cells(&t.digest));
                    out.extend(cells(&t.sign_digest));
                    out.push(gp(t.delegation));
                    out.extend(cells(&t.transcript));
                    out.extend(cells(&t.new_root));
                    out.extend(t.version.to_be_bytes().iter().map(|&b| gp(u64::from(b))));
                }
                None => out.extend([z; 17]),
            }
        }
        debug_assert_eq!(out.len(), WALK_CELLS);
        out
    }

    /// The walk's digest, as the program hashes its cells.
    pub fn digest(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }

    /// The walked edges' digests: the sentinel, then T_1..T_m.
    fn edges(&self) -> Vec<D32> {
        let mut v = vec![h(TAG_TRANSITION_SENTINEL, &[])];
        v.extend(self.transitions.iter().map(|t| t.digest));
        v
    }
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

// ── the program's side ─────────────────────────────────────────────────────────────────────────────────────────

/// The arms of a step, as the program numbers them.
pub mod arm {
    pub const GENESIS: u64 = 0;
    pub const DELEGATION: u64 = 1;
    pub const TRANSITION: u64 = 2;
    pub const SIGNATURE: u64 = 3;
    pub const RUN: u64 = 4;
    pub const PROOF: u64 = 5;
    pub const SIBLINGS: u64 = 6;
    pub const KEY: u64 = 7;
}

pub const AT_GEN: u8 = 0;
pub const AT_D: u8 = 1;
pub const AT_T: u8 = 2;
pub const AT_SIGV: u8 = 3;
pub const AT_RUN: u8 = 4;
pub const AT_SIB: u8 = 5;
pub const AT_AK: u8 = 6;
pub const AT_DONE: u8 = 7;

/// The state between two steps as the program holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub p: u64,
    pub at: u8,
    pub run: u64,
    pub ret: u8,
    pub addr: Hash,
    /// The inclusion proof's direction bits, BITS_CELLS cells' bytes.
    pub bits: Vec<u8>,
    pub psd: D32,
    pub pkey: [u8; PK_BYTES],
    pub ptau: D32,
    pub g: D32,
    pub grk: [u8; PK_BYTES],
    pub n: u64,
    pub flag: bool,
    pub j: u64,
    pub devid: D32,
    pub acc: D32,
    pub ak: [u8; PK_BYTES],
    pub wd: D32,
    pub seen_d: [bool; WMAX],
    pub seen_t: [bool; WMAX],
}

/// One step of a plan: its arm, and of a run or siblings its count (0 otherwise).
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

/// `varint` without checks, as the program's `ss_head` reads one (one to three bytes).
fn head(e: &[u8], at: u64) -> (u64, u64) {
    let mut v = 0;
    for i in 0..3 {
        let b = byte(e, at + i);
        v |= u64::from(b & 0x7f) << (7 * i);
        if b < 0x80 {
            return (v, i + 1);
        }
    }
    (v, 3)
}

impl Image {
    /// Before the evidence's first byte, for the walk of digest `wd`.
    pub fn start(wd: D32) -> Self {
        Image {
            p: 0,
            at: AT_GEN,
            run: 0,
            ret: 0,
            addr: Hash::tagged(TAG_AUTHORITY_EVIDENCE),
            bits: vec![0; 16 * BITS_CELLS],
            psd: [0; 32],
            pkey: [0; PK_BYTES],
            ptau: [0; 32],
            g: [0; 32],
            grk: [0; PK_BYTES],
            n: 0,
            flag: false,
            j: 0,
            devid: [0; 32],
            acc: [0; 32],
            ak: [0; PK_BYTES],
            wd,
            seen_d: [false; WMAX],
            seen_t: [false; WMAX],
        }
    }

    /// The state's cells (`guests/auth_seg.py`, AQ_*), its pointers as zero.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let m = |x: u64| gp(M_OFF + x);
        let bit = |b: bool| F128::new(u64::from(b), 0);
        let mut out = vec![
            m(self.p),
            gp(u64::from(self.at)),
            gp(self.run),
            gp(u64::from(self.ret)),
            m(self.p),
            z,
            z,
        ];
        out.extend(cells(&self.psd));
        out.extend(byte_cells(&self.pkey));
        out.extend(cells(&self.ptau));
        out.extend(cells(&self.g));
        out.extend(byte_cells(&self.grk));
        out.push(gp(self.n));
        out.push(bit(self.flag));
        out.push(gp(self.j));
        out.extend(cells(&self.devid));
        out.extend(cells(&self.acc));
        out.extend(byte_cells(&self.ak));
        out.extend(cells(&self.wd));
        out.extend(self.seen_d.iter().map(|&b| bit(b)));
        out.extend(self.seen_t.iter().map(|&b| bit(b)));
        debug_assert_eq!(out.len(), STATE_CELLS);
        out
    }

    pub fn bit_cells(&self) -> Vec<F128> {
        byte_cells(&self.bits)
    }

    /// The state's digest, as `as_digest` hashes it.
    pub fn digest(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_STATE, &[]));
        for c in self.cells().iter().chain(stream_cells(&self.addr).iter()).chain(self.bit_cells().iter()) {
            hasher.update(&cell_bytes(c));
        }
        *hasher.finalize().as_bytes()
    }

    /// The program's next step of the evidence `e` under the walk `w`: the arm the bytes and the walk name, and the
    /// state after it; a run or siblings stop at `until` (a cut). With `hints`, the step's hints as the program pops
    /// them. `None` at the evidence's end. It checks nothing.
    pub fn step(&mut self, e: &[u8], w: &Walk, until: Option<u64>, hints: Option<&mut Streams>) -> Option<Step> {
        let from = self.p;
        if self.at == AT_DONE {
            return None;
        }
        let want = hints.is_some();
        let mut out: Vec<(String, Vec<F128>)> = Vec::new();
        let mut push = |name: &str, v: Vec<F128>| out.push((name.to_string(), v));
        let one = |x: F128| vec![x];
        let z = F128::new(0, 0);
        let edges = w.edges();
        let m = w.transitions.len();
        let k1 = w.delegations.len() as u64;
        let notin = |x: &D32, push: &mut dyn FnMut(&str, Vec<F128>)| {
            let [x0, x1] = cells(x);
            for t in &edges[..m] {
                let [t0, t1] = cells(t);
                let (d0, d1) = (x0 + t0, x1 + t1);
                let pair = if !d0.is_zero() {
                    vec![z, d0.inv()]
                } else if !d1.is_zero() {
                    vec![F128::new(1, 0), d1.inv()]
                } else {
                    vec![z, z]
                };
                push("as_nm", pair);
            }
        };
        let seen = |i: usize, push: &mut dyn FnMut(&str, Vec<F128>)| {
            let mut v = vec![z; WMAX];
            v[i.min(WMAX - 1)] = F128::new(1, 0);
            push("as_seen", v);
        };
        let mut take = 0;
        let arm = match self.at {
            AT_GEN => {
                self.g = h(TAG_GENESIS, &[&span(e, from + 2, 125)]);
                self.grk = key64(&span(e, from + 63, 64));
                self.p = from + 127;
                self.at = AT_D;
                arm::GENESIS
            }
            AT_D | AT_T if byte(e, from) == 0x22 => {
                let (len, vl) = head(e, from + 1);
                let q = from + 1 + vl;
                let n = u64::from(byte(e, q)) | u64::from(byte(e, q + 1)) << 8;
                let flag = byte(e, q + 4) == 1;
                let b = n.div_ceil(8);
                debug_assert!(len >= 9 + b);
                let mut bits = span(e, q + 9, b);
                bits.resize(16 * BITS_CELLS, 0);
                self.bits = bits;
                // The device id, from the key and attestation the evidence ends with.
                let ak_at = q + 9 + b + 32 * n;
                let devid = h(TAG_DEVID, &[&span(e, ak_at + 2, 64), &span(e, ak_at + 68, 32)]);
                push("as_devid", cells(&devid).to_vec());
                self.devid = devid;
                self.n = n;
                self.flag = flag;
                self.j = 0;
                self.acc = if flag {
                    h(TAG_DEV_LEAF, &[&devid])
                } else {
                    w.transitions.last().map_or([0; 32], |t| t.new_root)
                };
                self.p = q + 9 + b;
                self.at = if n == 0 { AT_AK } else { AT_SIB };
                arm::PROOF
            }
            AT_D | AT_T => {
                let delegation = byte(e, from) == 0x12 && self.at == AT_D;
                let (len, vl) = head(e, from + 1);
                let q = from + 1 + vl;
                let ccb_len = if delegation { 182 } else { 140 };
                let base = ccb_len + 3;
                let after = q + base;
                let has_sig = len > base;
                push("as_hs", one(F128::new(u64::from(has_sig), 0)));
                let (sig_len, sig_at) = if has_sig {
                    let (s, sl) = head(e, after + 1);
                    (s, after + 1 + sl)
                } else {
                    (0, after)
                };
                let c = span(e, q + 3, ccb_len);
                let mut walked = None;
                if delegation {
                    let number = be64(&c[110..118]);
                    if number < k1 {
                        push("as_cls", one(gp(0)));
                        push("as_idx", one(gp(number)));
                        walked = Some(number as usize);
                    } else if number == k1 {
                        push("as_cls", one(gp(1)));
                        notin(&d32(&c[150..182]), &mut push);
                    } else {
                        push("as_cls", one(gp(2)));
                        let nb = &c[110..118];
                        match nb[..7].iter().position(|&x| x != 0) {
                            Some(i) => {
                                push("as_hi", one(F128::new(1, 0)));
                                let mut v = vec![z; 7];
                                v[i] = F128::new(1, 0);
                                push("as_hix", v);
                                push("as_inv", one((gp(u64::from(nb[i])) + F128::new(1, 0)).inv()));
                            }
                            None => push("as_hi", one(z)),
                        }
                    }
                    if let Some(j) = walked {
                        seen(j, &mut push);
                        self.seen_d[j.min(WMAX - 1)] = true;
                        self.pkey = self.grk;
                        if let Some(d) = w.delegations.get(j) {
                            self.psd = d.sign_digest;
                            self.ptau = d.transcript;
                        }
                    }
                } else {
                    let pred = d32(&c[36..68]);
                    match edges[..m].iter().position(|t| *t == pred) {
                        Some(i) => {
                            push("as_cls", one(F128::new(1, 0)));
                            push("as_idx", one(gp(i as u64)));
                            walked = Some(i);
                            let t = &w.transitions[i];
                            self.seen_t[i] = true;
                            self.pkey = w.delegations.get(t.delegation as usize).map_or([0; PK_BYTES], |d| d.key);
                            self.psd = t.sign_digest;
                            self.ptau = t.transcript;
                        }
                        None => {
                            push("as_cls", one(z));
                            notin(&pred, &mut push);
                        }
                    }
                    if let Some(i) = walked {
                        seen(i, &mut push);
                    }
                }
                let ret = if delegation { AT_D } else { AT_T };
                self.p = sig_at;
                if walked.is_some() {
                    self.at = AT_SIGV;
                    self.ret = ret;
                    self.run = 0;
                } else if sig_len != 0 {
                    self.at = AT_RUN;
                    self.run = sig_len;
                    self.ret = ret;
                } else {
                    self.at = ret;
                    self.run = 0;
                    self.ret = 0;
                }
                if delegation { arm::DELEGATION } else { arm::TRANSITION }
            }
            AT_SIGV => {
                if want {
                    let sig = span(e, from, SIG_BYTES as u64);
                    for (name, entries) in crate::spx::hints(&self.pkey, &self.psd, &sig).0 {
                        if matches!(name.as_str(), "sx_r" | "sx_fors_sk" | "sx_kids" | "sx_wots") {
                            for entry in entries {
                                push(&name, entry);
                            }
                        }
                    }
                }
                self.p = from + SIG_BYTES as u64;
                self.at = self.ret;
                self.ret = 0;
                arm::SIGNATURE
            }
            AT_RUN => {
                take = self.run;
                if let Some(u) = until {
                    take = take.min(u.saturating_sub(from).max(1));
                }
                push("as_take", one(gp(take)));
                self.p = from + take;
                self.run -= take;
                if self.run == 0 {
                    self.at = self.ret;
                    self.ret = 0;
                }
                arm::RUN
            }
            AT_SIB => {
                take = self.n - self.j;
                if let Some(u) = until {
                    take = take.min((u.saturating_sub(from) / 32).max(1));
                }
                push("as_take", one(gp(take)));
                let n = self.n;
                let (lo, hi) = if self.flag { (self.j, self.j + take - 1) } else { (n - self.j - take, n - self.j - 1) };
                for c in lo / 128..=hi / 128 {
                    let bytes = &self.bits[16 * c as usize..16 * c as usize + 16];
                    let v: Vec<F128> = (0..128).map(|i| F128::new(u64::from(bytes[i / 8] >> (i % 8) & 1), 0)).collect();
                    push("as_bits", v);
                }
                let sib = |j: u64| d32(&span(e, from + 32 * (j - self.j), 32));
                let bit = |l: u64| self.bits[(l / 8) as usize] >> (l % 8) & 1 == 1;
                let mut acc = self.acc;
                if self.flag {
                    for j in self.j..self.j + take {
                        let s = sib(j);
                        acc = if bit(j) { dev_node(&s, &acc) } else { dev_node(&acc, &s) };
                    }
                } else {
                    // Root to leaf: the lower node of each level, from the fold of the device's leaf up.
                    let pp = Parsed {
                        params: (0, 0),
                        entries: Vec::new(),
                        proof_at: 0,
                        n,
                        leaf_to_root: false,
                        bits_at: 0,
                        sibs_at: from - 32 * self.j,
                        ak_at: 0,
                    };
                    let accs = fold_with_bits(e, &pp, &self.devid, &self.bits);
                    for j in self.j..self.j + take {
                        let lower = accs[(n - 1 - j) as usize];
                        push("as_acc", cells(&lower).to_vec());
                        acc = lower;
                    }
                }
                self.acc = acc;
                self.j += take;
                self.p = from + 32 * take;
                if self.j == n {
                    self.at = AT_AK;
                }
                arm::SIBLINGS
            }
            _ => {
                self.ak = key64(&span(e, from + 2, 64));
                self.p = from + 100;
                self.at = AT_DONE;
                arm::KEY
            }
        };
        drop(push);
        if let Some(h) = hints {
            for (name, v) in out {
                h.push(&name, v);
            }
        }
        self.addr.absorb(&span(e, from, self.p - from));
        Some(Step { arm, take })
    }
}

/// [`fold`] with the bits given (the state's copy) and the siblings from `p.sibs_at`, root to leaf stored.
fn fold_with_bits(e: &[u8], p: &Parsed, device: &D32, bits: &[u8]) -> Vec<D32> {
    let n = p.n as usize;
    let sib = |j: usize| d32(&span(e, p.sibs_at + 32 * j as u64, 32));
    let mut acc = vec![h(TAG_DEV_LEAF, &[device])];
    for l in 0..n {
        let s = if p.leaf_to_root { sib(l) } else { sib(n - 1 - l) };
        let a = acc[l];
        acc.push(if bits[l / 8] >> (l % 8) & 1 == 1 { dev_node(&s, &a) } else { dev_node(&a, &s) });
    }
    acc
}

// ── the program's source ────────────────────────────────────────────────────────────────────────────────────────

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

/// The program's constants and functions for another program to take in (the aggregation guest): that program has
/// the bundle segment program's, the SPX256f program's and the successor segment program's already.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// A stream after its tag and zero byte, at the successor streams' slots.
fn tag_stream(tag: &[u8]) -> Vec<F128> {
    stream_cells(&Hash::tagged(tag))
}

/// The digest the first segment states it starts from: the start state's for a walk of digest zero.
pub fn start_digest() -> D32 {
    Image::start([0; 32]).digest()
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (name, tag) in [
        ("AS_ADDR0", TAG_AUTHORITY_EVIDENCE),
        ("AS_GEN0", TAG_GENESIS),
        ("AS_DLG0", TAG_DELEGATION),
        ("AS_DLGS0", TAG_DELEGATION_SIGN),
        ("AS_TRN0", TAG_TRANSITION),
        ("AS_TRNS0", TAG_TRANSITION_SIGN),
        ("AS_DEV0", TAG_DEVID),
    ] {
        out.insert(format!("{name}_PLACEHOLDER"), cell_list(&tag_stream(tag)));
    }
    out.extend(pair("AS_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("AS_START", &start_digest()));
    out.extend(pair("AS_DSENT", &h(TAG_DELEGATION_SENTINEL, &[])));
    out.extend(pair("AS_TSENT", &h(TAG_TRANSITION_SENTINEL, &[])));
    out.extend(pair("AS_KAUTH", &h(crate::facts::TAG_AUTHORITY, &[])));
    out.extend(pair("AS_NET", &crate::facts::network(crate::facts::NETWORK)));
    let net = crate::facts::NETWORK;
    assert_eq!(net.len(), 11, "the genesis parameters' layout the program reads");
    out.insert(
        "AS_NETB_PLACEHOLDER".to_string(),
        format!("[{}]", net.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", ")),
    );
    let mut merkle = [0u8; 16];
    merkle[1..1 + TAG_DEV_MERKLE.len()].copy_from_slice(TAG_DEV_MERKLE);
    assert_eq!(TAG_DEV_MERKLE.len() + 1, 15, "the merkle tag's placing");
    let mut leaf = [0u8; 16];
    leaf[3..3 + TAG_DEV_LEAF.len()].copy_from_slice(TAG_DEV_LEAF);
    assert_eq!(TAG_DEV_LEAF.len() + 1, 13, "the leaf tag's placing");
    out.insert("AS_MERKLE_C_PLACEHOLDER".to_string(), literal(cell(&merkle)));
    out.insert("AS_LEAF_C_PLACEHOLDER".to_string(), literal(cell(&leaf)));
    out
}

/// The source of a program of this file's functions with `main`, and the placeholders it is parsed with: the
/// successor segment program's source (its streams, decode helpers, the SPX256f check) with this file's constants
/// and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let slots = crate::successor_stream::SLOTS;
    let (base, mut map) = crate::successor_seg_program::source_with(main, slots);
    let (consts, defs) = parts();
    // This file's constants after the successor program's (it reads SS_SW, SS_E0), its functions before main.
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the authority segment program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

// ── plans ───────────────────────────────────────────────────────────────────────────────────────────────────────

/// One segment of a plan: the state it starts from, its steps, the state after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The evidence's read in segments, under its walk.
#[derive(Clone, Debug)]
pub struct Plan {
    pub walk: Walk,
    pub segments: Vec<Segment>,
}

impl Plan {
    /// The read of `e` under `walk` cut at the evidence offsets `cuts` (ascending): a cut inside a run or the
    /// siblings falls there (a run's byte, a sibling's start), any other at the end of the step it falls in.
    pub fn new(e: &[u8], walk: &Walk, cuts: &[u64]) -> Plan {
        let mut s = Image::start(walk.digest());
        let mut segments = Vec::new();
        for &cut in cuts {
            if s.at == AT_DONE || cut <= s.p {
                continue;
            }
            let from = s.clone();
            let mut steps = Vec::new();
            while s.p < cut {
                match s.step(e, walk, Some(cut), None) {
                    Some(step) => steps.push(step),
                    None => break,
                }
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        if s.at != AT_DONE {
            let from = s.clone();
            let mut steps = Vec::new();
            while let Some(step) = s.step(e, walk, None, None) {
                steps.push(step);
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { walk: walk.clone(), segments }
    }

    /// The digests segment `k` starts from and ends at: the start constant for the first, a state's digest between
    /// two segments, and the fact for the last (`fact`, what the program states of a whole read).
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { start_digest() } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() { *fact } else { seg.to.digest() };
        (from, to)
    }

    /// The hints of segment `k`, as `as_segment` pops them.
    pub fn hints(&self, e: &[u8], k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mut m = TAG_AUTHORITY_EVIDENCE.to_vec();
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
        w.push("as_first", one(bit(first)));
        w.push("as_last", one(bit(last)));
        w.push("as_c0", one(gp(c0)));
        w.push("as_nch", one(gp(nch)));
        w.push("as_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("as_src", sixteen.to_vec());
        }
        w.push("as_w", self.walk.cells());
        if first {
            // The walk's checks: the first differing version byte of each pair of consecutive transitions.
            for pair in self.walk.transitions.windows(2) {
                let (a, b) = (pair[0].version.to_be_bytes(), pair[1].version.to_be_bytes());
                let i = (0..8).find(|&i| a[i] != b[i]).unwrap_or(7);
                w.push("as_vd", one(gp(i as u64)));
            }
        } else {
            w.push("as_s0", seg.from.cells());
            w.push("as_sa", stream_cells(&seg.from.addr));
            w.push("as_sb", seg.from.bit_cells());
        }
        let mut s = seg.from.clone();
        for step in &seg.steps {
            w.push("as_op", one(gp(step.arm)));
            let until = match step.arm {
                arm::RUN => Some(s.p + step.take),
                arm::SIBLINGS => Some(s.p + 32 * step.take),
                _ => None,
            };
            s.step(e, &self.walk, until, Some(w));
        }
        debug_assert_eq!(s, seg.to);
    }
}

/// A segment's statement cells (`as_statement`): 10, 0, the digest it starts from, the digest it ends at or, the
/// last, the fact, first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(10, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}

// ── the planner ─────────────────────────────────────────────────────────────────────────────────────────────────

/// What a proof may hold, in the planner's units (bytes hashed, a step's fixed work counted as the bytes it is
/// worth): a segment that verifies a walked object's signature holds that and `sig` units; any other `plain` units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub sig: u64,
    pub plain: u64,
}

/// The planner's budgets, in units of about one interpreter cycle, measured as the node proves each segment
/// (aggregation's tests/authority_range.rs) at the signature bound: a segment verifying a signature (about 117,000
/// cycles of its own) holds `sig` more, and its node verifies no child (`aggregation::authority::prove` joins it to
/// the run before it); any other segment's node also verifies the run before it, about 5,000,000 committed words more
/// than the segment's own read, so `plain` leaves that room under 2^24.
pub const BUDGET: Budget = Budget { sig: 120_000, plain: 400_000 };

/// Units of the address's bytes, a step's hashes and its fixed work: about the interpreter's cycles.
const PER_BYTE_NUM: u64 = 31;
const PER_BYTE_DEN: u64 = 100;
const PER_SIBLING: u64 = 540;

fn byte_units(bytes: u64) -> u64 {
    (bytes * PER_BYTE_NUM).div_ceil(PER_BYTE_DEN)
}

/// A step's units.
pub fn units(before: &Image, after: &Image, step: &Step) -> u64 {
    let bytes = byte_units(after.p - before.p);
    match step.arm {
        arm::GENESIS => bytes + 8_000,
        arm::DELEGATION | arm::TRANSITION => bytes + if after.at == AT_SIGV { 9_000 } else { 2_800 },
        arm::SIGNATURE => 0,
        arm::RUN => bytes + 300,
        arm::PROOF => bytes + 8_000,
        arm::SIBLINGS => bytes + PER_SIBLING * step.take + 3_000,
        _ => bytes + 6_000,
    }
}

/// THE PLANNER'S RULE: segments are filled from the evidence's first byte, a step never split but a run (cut at the
/// byte where the budget is reached) or the siblings (at the sibling); a segment holds at most one walked object's
/// signature, and the segment that holds one holds no more than `budget.sig` other units.
pub fn planned_cuts(e: &[u8], walk: &Walk, budget: &Budget) -> Vec<u64> {
    let mut s = Image::start(walk.digest());
    let mut cuts = Vec::new();
    let (mut used, mut has_sig) = (0u64, false);
    loop {
        let before = s.clone();
        let room = if has_sig { budget.sig } else { budget.plain };
        // A run or the siblings: as much of it as the room holds.
        let until = match before.at {
            AT_RUN => Some(before.p + (room.saturating_sub(used).saturating_sub(300) * PER_BYTE_DEN / PER_BYTE_NUM).max(1)),
            AT_SIB => Some(
                before.p + 32 * (room.saturating_sub(used).saturating_sub(3_000) / (PER_SIBLING + byte_units(32))).max(1),
            ),
            _ => None,
        };
        let Some(step) = s.step(e, walk, until, None) else { break };
        let u = units(&before, &s, &step);
        let sig = step.arm == arm::SIGNATURE;
        let fits = if sig { !has_sig && used <= budget.sig } else { used + u <= room };
        if !fits && used != 0 {
            cuts.push(before.p);
            // Redo the step in a fresh segment.
            s = before;
            used = 0;
            has_sig = false;
            continue;
        }
        used += if sig { 0 } else { u };
        has_sig |= sig;
    }
    cuts
}

impl Plan {
    /// The planner's plan of `e` under its walk.
    pub fn planned(e: &[u8], walk: &Walk) -> Plan {
        Plan::new(e, walk, &planned_cuts(e, walk, &BUDGET))
    }
}
