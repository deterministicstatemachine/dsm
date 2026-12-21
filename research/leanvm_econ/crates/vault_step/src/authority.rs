//! The reference for authority evidence: [`parse`] (Core's strict decode of `AuthorityEvidenceV1`, its CCB decoders
//! and `DevTreeProof::from_bytes`, for evidence of the deployment's network) and [`resolve`] (Core's
//! `resolve_owner_authority_at_position`: the bag of delegations consulted lazily, the transitions folded by
//! predecessor edge to the bound position, P3 to P5), giving the [`Walk`] the resolver takes and the fact. Native
//! only: no proof reads authority evidence (Core checks it for the current claim, and later steps inherit the first
//! step's authority fact).

use crate::econ::{
    CLASS_DELEGATION, CLASS_GENESIS_PARAMS, CLASS_TRANSITION, ROLE_ROOT_PROGRESSION, SPX256F, TAG_AUTHORITY_EVIDENCE,
    TAG_DELEGATION, TAG_DELEGATION_SENTINEL, TAG_DELEGATION_SIGN, TAG_DEV_LEAF, TAG_DEV_MERKLE, TAG_DEVID,
    TAG_GENESIS, TAG_TRANSITION, TAG_TRANSITION_SENTINEL, TAG_TRANSITION_SIGN,
};
use crate::reference::{D32, h};
use crate::spx::PK_BYTES;
use std::collections::{BTreeMap, HashMap};

/// The most delegations, and the most transitions, a walk holds: a walked object carries a 49,856-byte signature,
/// so 1 MiB holds at most 20 of them.
pub const WMAX: usize = 20;
/// The longest evidence a storage node holds (`storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`).
pub const MAX_EVIDENCE_BYTES: u64 = 1_048_576;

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
