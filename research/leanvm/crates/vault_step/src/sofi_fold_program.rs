//! The SoFi trader fold program (`guests/sofi_fold.py`, research build): Core's `validation::realize_root(T°, E)`
//! read in segments over `CCB(T°)`, with `c_T° = H(trader-core/v3 || 0 || CCB(T°))` streamed over the same bytes.
//!
//! It runs inside the node program beside the economic step guest, whose tree functions it calls, and it reads a
//! count with the SoFi claim program's `sc_count`. Three parts, as the release segment program's: the reference
//! ([`resolve`], Core's decode of `T°` and its fold), the program's side ([`Image`], [`Image::step`]) and a plan of
//! segments with its hints and planner ([`Plan`], [`planned_cuts`]).

use crate::econ::TAG_LEAF_STATE;
use crate::program::{cells, gp, literal};
use crate::reference::{D32, FoldEntry, HEIGHT, get_bit, h};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_fold.py");

/// `DSM/sofi/trader-core/v3`: `c_T° = H(tag || 0 || CCB(T°))`.
pub const TAG_TRADER_CORE: &[u8] = b"DSM/sofi/trader-core/v3";
/// `DSM/sofi/rel-key/v1`: `k_{T,v} = H(tag || 0 || G || DevID || v)`.
pub const TAG_REL_KEY: &[u8] = b"DSM/sofi/rel-key/v1";
/// `DSM/sofi/rel-leaf/v1`: `h^(j+1) = H(tag || 0 || h^j || E)`.
pub const TAG_REL_LEAF: &[u8] = b"DSM/sofi/rel-leaf/v1";
/// `TraderRelationshipLeaf`'s envelope: class 0x004D, schema 1.
pub const TRADER_RELATIONSHIP_LEAF_ENV: [u8; 4] = [0x00, 0x4D, 0x00, 0x01];
/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-fold-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-fold/v1";
/// T°'s first byte in M (its digest's tag and zero byte first).
pub const M_OFF: u64 = TAG_TRADER_CORE.len() as u64 + 1;
/// The state's cells (`guests/sofi_fold.py`, SF_STW).
pub const STATE_CELLS: usize = 19;

const CONSTANTS: &str =
    "# ======================================================================== sofi fold: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi fold: functions";

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The relationship leaf value's stream before the leaf's fields: `economic-leaf-state/v1`, its zero byte, the
/// leaf's envelope.
fn leaf_state_stream() -> Hash {
    let mut s = Hash::tagged(TAG_LEAF_STATE);
    s.absorb(&TRADER_RELATIONSHIP_LEAF_ENV);
    s
}

/// The digest of the start state with E `e`, as `sf_digest` hashes it. A first segment states the digest of the
/// start state with E zero as where its range starts (`SF_START`): E is hinted there, carried in every later state
/// and stated in the fact, which is what binds it.
pub fn start_digest(e: &D32) -> D32 {
    let z = F128::new(0, 0);
    let mut c = vec![z; STATE_CELLS];
    c[0] = gp(M_OFF);
    c[1] = gp(0);
    c[2] = gp(0);
    c[3] = gp(M_OFF);
    let [e0, e1] = cells(e);
    c[17] = e0;
    c[18] = e1;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_STATE, &[]));
    for x in c.iter() {
        hasher.update(&cell_bytes(x));
    }
    for x in stream_cells(&Hash::tagged(TAG_TRADER_CORE)).iter() {
        hasher.update(&cell_bytes(x));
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
    out.insert("SF_CORE0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_TRADER_CORE))));
    out.insert("SF_RKEY0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_REL_KEY))));
    out.insert("SF_RLS0_PLACEHOLDER".into(), cell_list(&stream_cells(&leaf_state_stream())));
    out.insert("SF_RNX0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_REL_LEAF))));
    out.extend(pair("SF_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("SF_START", &start_digest(&[0; 32])));
    out.extend(pair("SF_KFACT", &h(TAG_FACT, &[])));
    out
}

// ── the reference ───────────────────────────────────────────────────────────────────────────────────────────────

/// Why a trader core is refused.
pub type Refused = &'static str;

/// Core's `MAX_CORE_ENTRIES`.
pub const MAX_ENTRIES: usize = 31;
/// The bytes of an entry's path after its count: `ECONOMIC_SMT_HEIGHT` siblings.
const PATH_BYTES: u64 = 32 * HEIGHT as u64;

/// What the fold states of `T°` under `E`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// `c_T° = H(trader-core/v3 || 0 || CCB(T°))`.
    pub core_digest: D32,
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub pre_root: D32,
    pub external_commitment: D32,
    /// `realize_root(T°, E)`.
    pub realize_root: D32,
    /// The fold's entries, in `T°`'s order, with the leaves Core folds.
    pub entries: Vec<FoldEntry>,
}

impl Resolved {
    /// The fact's 15 cells, as `sf_segment` writes them after its zero cell.
    pub fn fact_cells(&self) -> Vec<F128> {
        let [k0, k1] = cells(&h(TAG_FACT, &[]));
        let mut c = vec![k0, k1];
        c.extend(cells(&self.core_digest));
        c.extend(cells(&self.genesis));
        c.extend(cells(&self.device));
        c.push(F128::new(self.position, 0));
        c.extend(cells(&self.pre_root));
        c.extend(cells(&self.external_commitment));
        c.extend(cells(&self.realize_root));
        debug_assert_eq!(c.len(), 15);
        c
    }

    /// The fold's fact: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }
}

fn take<'a>(b: &'a [u8], i: &mut usize, n: usize) -> Result<&'a [u8], Refused> {
    let end = i.checked_add(n).filter(|&e| e <= b.len()).ok_or("truncated")?;
    let out = &b[*i..end];
    *i = end;
    Ok(out)
}

fn take32(b: &[u8], i: &mut usize) -> Result<D32, Refused> {
    Ok(take(b, i, 32)?.try_into().expect("32"))
}

fn present(v: D32) -> Option<D32> {
    (v != [0; 32]).then_some(v)
}

/// A relationship leaf's value: `H(economic-leaf-state/v1 || 0 || CCB(TraderRelationshipLeaf{vault, leaf}))`.
pub fn relationship_value(vault: &D32, leaf: &D32) -> D32 {
    h(TAG_LEAF_STATE, &[&TRADER_RELATIONSHIP_LEAF_ENV, vault, leaf])
}

/// Core's `realize_root(T°, E)`: `TraderCore::decode` (envelope 0x0051, G, DevID, the position, the pre-root, one to
/// `MAX_CORE_ENTRIES` entries, each a mutation 0x004E, a read 0x004F or a relationship 0x0050 with exactly
/// `ECONOMIC_SMT_HEIGHT` siblings, nothing after), the keys strictly ascending, then the batch fold of
/// `trader_fold_entries(T°, E)` checked against the pre-root, giving the root after.
pub fn resolve(core: &[u8], e: &D32) -> Result<Resolved, Refused> {
    let (r, folds) = read(core, e)?;
    if !folds {
        return Err("the entries do not fold to the pre-root");
    }
    Ok(r)
}

/// T° as [`resolve`] decodes it, and whether its entries fold to its pre-root (`fold_core`'s verdict): the exercise
/// reader states this instead of refusing (Core's `CoreDoesNotFold` is then piece 4's). Every entry's own path folds
/// its pre leaf to the pre-root exactly when Core's batch fold accepts the entries (one tree under collision
/// resistance); when they do not fold the realize root is zero (no BLAKE3 output).
pub fn read(core: &[u8], e: &D32) -> Result<(Resolved, bool), Refused> {
    let mut i = 0;
    if take(core, &mut i, 4)? != [0x00, 0x51, 0x00, 0x01] {
        return Err("not a trader core");
    }
    let genesis = take32(core, &mut i)?;
    let device = take32(core, &mut i)?;
    let position = u64::from_be_bytes(take(core, &mut i, 8)?.try_into().expect("8"));
    let pre_root = take32(core, &mut i)?;
    let n = u32::from_be_bytes(take(core, &mut i, 4)?.try_into().expect("4")) as usize;
    if n == 0 || n > MAX_ENTRIES {
        return Err("entries outside 1..=MAX_CORE_ENTRIES");
    }
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        let env = take(core, &mut i, 4)?;
        if env[0] != 0 || env[2] != 0 || env[3] != 1 {
            return Err("an entry's envelope");
        }
        let (key, pre, post) = match env[1] {
            0x4E => {
                let key = take32(core, &mut i)?;
                (key, present(take32(core, &mut i)?), present(take32(core, &mut i)?))
            }
            0x4F => {
                let key = take32(core, &mut i)?;
                let v = present(take32(core, &mut i)?);
                (key, v, v)
            }
            0x50 => {
                let g = take32(core, &mut i)?;
                let d = take32(core, &mut i)?;
                let vault = take32(core, &mut i)?;
                let base = take32(core, &mut i)?;
                let key = crate::reference::relationship_key(&g, &d, &vault);
                let next = crate::reference::relationship_leaf_next(&base, e);
                (key, Some(relationship_value(&vault, &base)), Some(relationship_value(&vault, &next)))
            }
            _ => return Err("an entry of no entry class"),
        };
        if take(core, &mut i, 4)? != [0, 0, 1, 0] {
            return Err("a path of another length");
        }
        let path = (0..HEIGHT).map(|_| take32(core, &mut i)).collect::<Result<Vec<_>, _>>()?;
        entries.push(FoldEntry { key, pre, post, path });
    }
    if i != core.len() {
        return Err("trailing bytes");
    }
    let folds = entries.iter().all(|f| own_root(f) == pre_root);
    let realize_root = if folds {
        let (pre, post) = crate::reference::batch_fold(&entries)?;
        if pre != pre_root {
            return Err("the entries do not fold to the pre-root");
        }
        post
    } else {
        [0; 32]
    };
    Ok((
        Resolved {
            core_digest: h(TAG_TRADER_CORE, &[core]),
            genesis,
            device,
            position,
            pre_root,
            external_commitment: *e,
            realize_root,
            entries,
        },
        folds,
    ))
}

/// The root an entry's own path folds its pre leaf to.
pub fn own_root(f: &FoldEntry) -> D32 {
    let mut node = crate::reference::leaf_node(&f.key, f.pre.as_ref());
    for level in (0..HEIGHT).rev() {
        let sibling = f.path[HEIGHT - 1 - level];
        node = if get_bit(&f.key, level) == 0 { crate::reference::econ_node(&node, &sibling) } else { crate::reference::econ_node(&sibling, &node) };
    }
    node
}

/// Entry `i`'s path in the tree after the entries before it took their post leaves (`sf_upd`), leaf to root: at a
/// depth where the key goes right, the sibling subtree holds only entries before it (the keys ascend), every one
/// updated; where it goes left, the sibling holds only entries after it, none updated.
pub fn updated_path(entries: &[FoldEntry], i: usize) -> Vec<D32> {
    let key = &entries[i].key;
    let mut path = entries[i].path.clone();
    for depth in 0..HEIGHT {
        if get_bit(key, depth) != 1 {
            continue;
        }
        let theirs: Vec<&FoldEntry> = entries[..i]
            .iter()
            .filter(|f| (0..depth).all(|b| get_bit(&f.key, b) == get_bit(key, b)) && get_bit(&f.key, depth) == 0)
            .collect();
        if !theirs.is_empty() {
            let (_, post) = crate::reference::subtree(depth + 1, &theirs).expect("a consistent fold");
            path[HEIGHT - 1 - depth] = post;
        }
    }
    path
}

// ── the program's side ─────────────────────────────────────────────────────────────────────────────────────────

/// The arms of a step (`sf_steps`).
pub mod arm {
    pub const HEAD: u64 = 0;
    pub const ENTRY: u64 = 1;
}

pub const AT_DONE: u8 = 2;

/// The state between two steps (`guests/sofi_fold.py`, SF_*), at a segment's end: the stream has taken every byte
/// to the position. `entry` is the index of the next entry (the reference's), for the hints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub p: u64,
    pub at: u8,
    pub run: u64,
    pub stream: Hash,
    pub pv: Option<D32>,
    pub running: D32,
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub pre_root: D32,
    pub e: D32,
    pub entry: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u64,
}

fn byte(c: &[u8], i: u64) -> u8 {
    c.get(i as usize).copied().unwrap_or(0)
}

fn span(c: &[u8], from: u64, n: u64) -> Vec<u8> {
    (from..from + n).map(|i| byte(c, i)).collect()
}

fn d32(c: &[u8], at: u64) -> D32 {
    span(c, at, 32).try_into().expect("32 bytes")
}

/// `es_meet`: one-hot, in fold order, at the first level the two keys differ.
fn meet(first: &D32, second: &D32) -> Vec<F128> {
    let level = (0..HEIGHT).find(|&l| get_bit(first, l) != get_bit(second, l)).unwrap_or(0);
    (0..HEIGHT).map(|i| F128::from(u128::from(i == HEIGHT - 1 - level))).collect()
}

fn path_cells(path: &[D32]) -> Vec<F128> {
    path.iter().flat_map(cells).collect()
}

impl Image {
    pub fn start(e: &D32) -> Self {
        Image {
            p: 0,
            at: 0,
            run: 0,
            stream: Hash::tagged(TAG_TRADER_CORE),
            pv: None,
            running: [0; 32],
            genesis: [0; 32],
            device: [0; 32],
            position: 0,
            pre_root: [0; 32],
            e: *e,
            entry: 0,
        }
    }

    /// The state's cells (SF_*), its stream pointer as zero.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let mut out = vec![gp(M_OFF + self.p), gp(u64::from(self.at)), gp(self.run), gp(M_OFF + self.p), z];
        out.extend(cells(&self.pv.unwrap_or([0; 32])));
        out.push(if self.pv.is_some() { gp(1) } else { z });
        out.extend(cells(&self.running));
        out.extend(cells(&self.genesis));
        out.extend(cells(&self.device));
        out.push(F128::new(self.position, 0));
        out.extend(cells(&self.pre_root));
        out.extend(cells(&self.e));
        debug_assert_eq!(out.len(), STATE_CELLS);
        out
    }

    pub fn stream_cells(&self) -> Vec<F128> {
        stream_cells(&self.stream)
    }

    pub fn digest(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_STATE, &[]));
        for c in self.cells().iter().chain(self.stream_cells().iter()) {
            hasher.update(&cell_bytes(c));
        }
        *hasher.finalize().as_bytes()
    }

    /// The program's next step over `core`, with `r` the reference's reading of it (for the leaves and the updated
    /// paths the hints name). `None` at the core's end.
    pub fn step(&mut self, core: &[u8], r: Option<&Resolved>, hints: Option<&mut Streams>) -> Option<Step> {
        self.step_in(core, r, hints, None)
    }

    /// The exercise reader's step over T° (`ex_tc`, `ex_sfe`): as [`Self::step`], but each entry's fold is stated in
    /// `folds` (`EX_DO`: `Some(true)` every entry so far folds to the pre-root) instead of asserted: while every entry
    /// before it folds, an entry's own path folds its pre leaf to the pre-root (`ex_dok` 1, then its updated path) or
    /// to another root (`ex_dok` 0, the cell that differs `ex_dsl`), and after one does not nothing more is folded.
    pub fn step_folding(&mut self, core: &[u8], r: Option<&Resolved>, hints: Option<&mut Streams>, folds: &mut Option<bool>) -> Option<Step> {
        self.step_in(core, r, hints, Some(folds))
    }

    fn step_in(&mut self, core: &[u8], r: Option<&Resolved>, hints: Option<&mut Streams>, folds: Option<&mut Option<bool>>) -> Option<Step> {
        let from = self.p;
        let mut out: Vec<(String, Vec<F128>)> = Vec::new();
        let mut push = |name: &str, v: Vec<F128>| out.push((name.to_string(), v));
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let arm = match self.at {
            AT_DONE => return None,
            0 => {
                self.genesis = d32(core, from + 4);
                self.device = d32(core, from + 36);
                self.position = u64::from_be_bytes(span(core, from + 68, 8).try_into().expect("8"));
                self.pre_root = d32(core, from + 76);
                self.running = self.pre_root;
                self.run = u64::from(u32::from_be_bytes(span(core, from + 108, 4).try_into().expect("4")));
                self.stream.absorb(&span(core, from, 112));
                self.p = from + 112;
                self.at = 1;
                arm::HEAD
            }
            _ => {
                let class = byte(core, from + 1).wrapping_sub(0x4E);
                push("sf_class", vec![gp(u64::from(class))]);
                let key = d32(core, from + 4);
                let pc = match class {
                    0 => {
                        for v in [d32(core, from + 36), d32(core, from + 68)] {
                            let absent = v == [0; 32];
                            push("sf_absent", vec![bit(absent)]);
                            if !absent {
                                push("sf_nz", vec![bit(v[..16] == [0; 16])]);
                            }
                        }
                        from + 100
                    }
                    1 => {
                        let v = d32(core, from + 36);
                        let absent = v == [0; 32];
                        push("sf_absent", vec![bit(absent)]);
                        if !absent {
                            push("sf_nz", vec![bit(v[..16] == [0; 16])]);
                        }
                        from + 68
                    }
                    _ => from + 132,
                };
                let entry_key = r.and_then(|r| r.entries.get(self.entry)).map_or(key, |f| f.key);
                if let Some(prev) = self.pv {
                    push("es_meet", meet(&prev, &entry_key));
                }
                let ok = match folds {
                    None => true,
                    Some(state) if *state == Some(true) => {
                        let own = r.and_then(|r| r.entries.get(self.entry)).map_or(self.pre_root, own_root);
                        let ok = own == self.pre_root;
                        push("ex_dok", vec![bit(ok)]);
                        if !ok {
                            push("ex_dsl", vec![bit(own[..16] == self.pre_root[..16])]);
                            *state = Some(false);
                        }
                        ok
                    }
                    Some(_) => false,
                };
                let up = match r {
                    Some(r) if ok && self.entry < r.entries.len() => updated_path(&r.entries, self.entry),
                    _ => vec![[0; 32]; HEIGHT],
                };
                if ok {
                    push("sf_upd", path_cells(&up));
                }
                if let Some(f) = r.and_then(|r| r.entries.get(self.entry)).filter(|_| ok) {
                    let mut leaf = crate::reference::leaf_node(&f.key, f.post.as_ref());
                    for level in (0..HEIGHT).rev() {
                        let sibling = up[HEIGHT - 1 - level];
                        leaf = if get_bit(&f.key, level) == 0 {
                            crate::reference::econ_node(&leaf, &sibling)
                        } else {
                            crate::reference::econ_node(&sibling, &leaf)
                        };
                    }
                    self.running = leaf;
                }
                let end = pc + 4 + PATH_BYTES;
                self.stream.absorb(&span(core, from, end - from));
                self.p = end;
                self.pv = Some(entry_key);
                self.run = self.run.saturating_sub(1);
                self.entry += 1;
                if self.run == 0 {
                    self.at = AT_DONE;
                }
                arm::ENTRY
            }
        };
        drop(push);
        if let Some(h) = hints {
            for (name, v) in out {
                h.push(&name, v);
            }
        }
        Some(Step { arm })
    }
}

// ── plans ───────────────────────────────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The fold's read in segments.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
}

impl Plan {
    /// The read of `core` under `e`, cut after the steps `cuts` names (each a count of steps from the start,
    /// ascending).
    pub fn new(core: &[u8], r: &Resolved, cuts: &[usize]) -> Plan {
        let mut s = Image::start(&r.external_commitment);
        let mut segments = Vec::new();
        let mut done = 0;
        for &cut in cuts {
            if s.at == AT_DONE || cut <= done {
                continue;
            }
            let from = s.clone();
            let mut steps = Vec::new();
            while done < cut {
                match s.step(core, Some(r), None) {
                    Some(step) => steps.push(step),
                    None => break,
                }
                done += 1;
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        if s.at != AT_DONE {
            let from = s.clone();
            let mut steps = Vec::new();
            while let Some(step) = s.step(core, Some(r), None) {
                steps.push(step);
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { segments }
    }

    /// The digests segment `k` starts from and ends at: the start constant (E zero) for the first, a state's digest
    /// between two segments, and the fact for the last.
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { start_digest(&[0; 32]) } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() { *fact } else { seg.to.digest() };
        (from, to)
    }

    /// The hints of segment `k`, as `sf_segment` pops them.
    pub fn hints(&self, core: &[u8], r: &Resolved, k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mut m = TAG_TRADER_CORE.to_vec();
        m.push(0);
        m.extend_from_slice(core);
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
        w.push("sf_first", one(bit(first)));
        w.push("sf_last", one(bit(last)));
        w.push("sf_c0", one(gp(c0)));
        w.push("sf_nch", one(gp(nch)));
        w.push("sf_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("sf_src", sixteen.to_vec());
        }
        if first {
            w.push("sf_e", cells(&r.external_commitment).to_vec());
        } else {
            w.push("sf_s0", seg.from.cells());
            w.push("sf_sw", seg.from.stream_cells());
        }
        let mut s = seg.from.clone();
        for step in &seg.steps {
            w.push("sf_op", one(gp(step.arm)));
            s.step(core, Some(r), Some(w));
        }
        debug_assert_eq!(s, seg.to);
    }
}

/// A segment's statement cells: 17, 0, the digest it starts from, the digest it ends at or, the last, the fact,
/// first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(17, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}

// ── the planner ─────────────────────────────────────────────────────────────────────────────────────────────────

/// An entry's weight in the planner: a mutation or a read 3, a relationship 4 (its key and both leaf values hashed
/// besides the two 256-level folds). Measured (`aggregation` test `sofi_fold`, committed words from a state's digest):
/// three mutations 14,811,136; three relationships 16,646,144, only 131,072 under 2^24; four mixed entries passed 2^24
/// (17,227,776).
pub const WEIGHT_MUTATION: usize = 3;
pub const WEIGHT_RELATIONSHIP: usize = 4;
/// The most weight one proof folds: three mutations or reads, two relationships, or a relationship and one other.
pub const SEGMENT_WEIGHT: usize = 9;

/// The class of each entry of `core` (0x4E mutation, 0x4F read, 0x50 relationship), in order, as the program reads
/// them (`sf_class`). `core` is one the reference accepted.
pub fn entry_classes(core: &[u8]) -> Vec<u8> {
    let n = u32::from_be_bytes(span(core, 108, 4).try_into().expect("4")) as usize;
    let mut at = 112u64;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let class = byte(core, at + 1);
        let body = match class {
            0x4E => 100,
            0x4F => 68,
            _ => 132,
        };
        out.push(class);
        at += body + 4 + PATH_BYTES;
    }
    out
}

fn weight(class: u8) -> usize {
    if class == 0x50 { WEIGHT_RELATIONSHIP } else { WEIGHT_MUTATION }
}

/// THE PLANNER'S RULE: the head and entries in order while their weights sum to at most `budget` in the first
/// segment, then the same in each later one. A cut is a count of steps from the start.
pub fn planned_cuts(core: &[u8], budget: usize) -> Vec<usize> {
    let classes = entry_classes(core);
    let mut cuts = Vec::new();
    let mut load = 0;
    for (i, &c) in classes.iter().enumerate() {
        let w = weight(c);
        if load + w > budget {
            // Entry i starts a new segment: the cut is after the head and the i entries before it.
            cuts.push(1 + i);
            load = 0;
        }
        load += w;
    }
    cuts
}

impl Plan {
    pub fn planned(core: &[u8], r: &Resolved) -> Plan {
        Plan::new(core, r, &planned_cuts(core, SEGMENT_WEIGHT))
    }
}
