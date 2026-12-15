//! The vault side of SoFi validation (piece 5 of V3's port of `sofi::validation::validate`, research build): one DLV
//! core's `swap_vault_post` (a swap) or `retire_vault_post` (a close or a release), then `check_vault_write_set` over
//! the post state, as `validate_swap`, `validate_close` and `validate_release` run them. [`rule`] is Core's, checked
//! against Core's verdict on every row of `reserve_vectors/vectors/sofi_ws.bin`; [`walk`] gives the program's hints
//! (`guests/sofi_ws.py`, mark 31) and is [`rule`] on every row; [`Resolved::fact`] is what the program states.
//!
//! What this piece decides, and what it takes:
//! - It decides the vault side's code: 0, or the first Invalid of the post state's computation (VaultIsNotActive,
//!   TokenIsNotInTheVaultPair, PriceIsNotTheConstantProduct, CheckedArithmetic) and then of the write set
//!   (WriteSetNotExact, LeafPreValueMismatch, LeafPostValueMismatch, RelationshipIdentityMismatch). Piece 4 takes it as
//!   its evidence element (20, the vault, g^code).
//! - It takes as elements, never reading their objects: the swap's hop (tag 4, as piece 4's), the core (tag 8, as
//!   piece 4's) and each of the core's entries (tag 10: g^j, g^k, g^kind, four values), the vault's state at its
//!   parent root (tag 16, as piece 4's) and, in a swap, its market (tag 17, as piece 4's). Each enters one
//!   fingerprint, FP_op or FP_ev, the product of (z + element), z and al F's identity's cells; the carry compares each
//!   with the product the elements' sources state (inventory, piece 5).
//! - A side exists only where Core computes one: the vault's state is held and decodes, and in a swap the core's vault
//!   is a hop's and its terms are a market. Its inputs are those facts, so the program has a verdict for every input.
use crate::program::{cells, digits_u128, gp};
use crate::reference::{self as rf, D32, h};
use crate::sofi_val_program::{code, fingerprint, horner, Core, Entry, Hop, Leg, State, STATUS_ACTIVE};
use primitives::field::F128;
use std::collections::BTreeMap;

pub type Refused = &'static str;

/// Core's `Invalid` discriminants the side reaches beyond [`code`]'s.
pub mod side {
    pub const PRICE: u8 = 11;
    pub const PAIR: u8 = 14;
    pub const REL_ID: u8 = 27;
}

/// `VAULT_STATUS_RETIRED`.
pub const STATUS_RETIRED: u16 = 2;

/// One core's vault side: B's branch (0 swap, 1 close, 2 release), the swap's hop with its index, the core with its
/// index and entries, the vault's state and, in a swap, its market (token a, token b, fee).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsIn {
    pub branch: u8,
    pub hop: Option<(usize, Hop)>,
    pub core_index: usize,
    pub core: Core,
    pub entries: Vec<Entry>,
    pub state: State,
    pub market: Option<(D32, D32, u32)>,
}

fn leaf(s: &State) -> rf::VaultStateLeaf {
    rf::VaultStateLeaf {
        owner_genesis: s.owner_genesis,
        owner_device_id: s.owner_device,
        create_position: s.create_position,
        market_policy: s.slots[0],
        fee_policy: s.slots[1],
        release_policy: s.slots[2],
        storage_set_id: s.storage_set,
        generation: s.generation,
        reserve_a: s.reserve_a,
        reserve_b: s.reserve_b,
        status: s.status,
    }
}

/// `vault_state_leaf_value`.
pub fn leaf_value(s: &State) -> D32 {
    rf::vault_state_leaf_value(&leaf(s))
}

/// `constant_product_output_classified`, its refusals collapsed.
pub fn constant_product(input: u64, reserve_in: u64, reserve_out: u64, fee_bps: u32) -> Option<u64> {
    if input == 0 || reserve_in == 0 || reserve_out == 0 || fee_bps >= rf::BPS_DENOMINATOR {
        return None;
    }
    let after = u128::from(input).checked_mul(u128::from(rf::BPS_DENOMINATOR - fee_bps))?;
    let den = u128::from(reserve_in).checked_mul(u128::from(rf::BPS_DENOMINATOR))?.checked_add(after)?;
    let num = u128::from(reserve_out).checked_mul(after)?;
    let out = num / den;
    if out == 0 {
        return None;
    }
    u64::try_from(out).ok()
}

/// `swap_vault_post`.
fn swap_post(s: &State, hop: &Hop, market: (D32, D32, u32)) -> Result<State, u8> {
    if s.status != STATUS_ACTIVE {
        return Err(code::NOT_ACTIVE);
    }
    let (a, b, fee) = market;
    let (tin, tout) = (hop.token_in, hop.token_out);
    if !(tin != tout && (tin == a || tin == b) && (tout == a || tout == b)) {
        return Err(side::PAIR);
    }
    let in_a = tin == a;
    let (rin, rout) = if in_a { (s.reserve_a, s.reserve_b) } else { (s.reserve_b, s.reserve_a) };
    let priced = constant_product(hop.amount_in, rin, rout, fee).ok_or(side::PRICE)?;
    if priced != hop.amount_out {
        return Err(side::PRICE);
    }
    let new_in = rin.checked_add(hop.amount_in).ok_or(code::CHECKED)?;
    let new_out = rout.checked_sub(hop.amount_out).ok_or(code::CHECKED)?;
    if new_out == 0 {
        return Err(code::CHECKED);
    }
    let generation = s.generation.checked_add(1).ok_or(code::CHECKED)?;
    let (reserve_a, reserve_b) = if in_a { (new_in, new_out) } else { (new_out, new_in) };
    Ok(State { generation, reserve_a, reserve_b, ..s.clone() })
}

/// `retire_vault_post`.
fn retire_post(s: &State) -> Result<State, u8> {
    let generation = s.generation.checked_add(1).ok_or(code::CHECKED)?;
    Ok(State { generation, reserve_a: 0, reserve_b: 0, status: STATUS_RETIRED, ..s.clone() })
}

/// `check_vault_write_set(core, post, pre)`.
fn write_set(x: &WsIn, post: &State) -> Result<(), u8> {
    if x.entries.len() != 2 {
        return Err(code::WRITE_SET);
    }
    let state_key = rf::vault_state_key(&x.core.vault);
    let (mut saw_state, mut saw_rel) = (false, false);
    for e in &x.entries {
        match e {
            Entry::Mutation { key, pre, post: q } if *key == state_key => {
                if *pre != leaf_value(&x.state) {
                    return Err(code::LEAF_PRE);
                }
                if *q != leaf_value(post) {
                    return Err(code::LEAF_POST);
                }
                saw_state = true;
            }
            Entry::Relationship { genesis, device, vault, .. } if *vault == x.core.vault => {
                if *genesis != x.core.genesis || *device != x.core.device {
                    return Err(side::REL_ID);
                }
                saw_rel = true;
            }
            _ => return Err(code::WRITE_SET),
        }
    }
    if saw_state && saw_rel { Ok(()) } else { Err(code::WRITE_SET) }
}

/// Core's vault side: 0, or its first Invalid's discriminant.
pub fn rule(x: &WsIn) -> u8 {
    let post = match (x.branch, &x.hop, x.market) {
        (0, Some((_, hop)), Some(m)) => swap_post(&x.state, hop, m),
        (0, ..) => panic!("a swap's side has its hop and market"),
        _ => retire_post(&x.state),
    };
    match post {
        Err(c) => c,
        Ok(p) => write_set(x, &p).err().unwrap_or(0),
    }
}

// ── the vector's layout ─────────────────────────────────────────────────────────────────────────────────────────

struct R<'a> {
    b: &'a [u8],
    i: usize,
}

impl R<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Refused> {
        let s = self.b.get(self.i..self.i + n).ok_or("a field past the end")?;
        self.i += n;
        Ok(s)
    }
    fn d(&mut self) -> Result<D32, Refused> {
        Ok(self.take(32)?.try_into().expect("32"))
    }
    fn u64(&mut self) -> Result<u64, Refused> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn u32(&mut self) -> Result<usize, Refused> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize)
    }
    fn u16(&mut self) -> Result<u16, Refused> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }
    fn b(&mut self) -> Result<u8, Refused> {
        Ok(self.take(1)?[0])
    }
}

/// `{row}_ws` (`reserve_vectors/tests/sofi_val_vectors.rs`): each core's side inputs and Core's side code.
pub fn sides_of(b: &[u8]) -> Result<Vec<(WsIn, u8)>, Refused> {
    let mut r = R { b, i: 0 };
    let mut out = vec![];
    for _ in 0..r.u32()? {
        let branch = r.b()?;
        let hop = match r.b()? {
            1 => {
                let i = r.u32()?;
                let leg = Leg { vault: r.d()?, parent: r.d()?, setup: r.d()? };
                Some((i, Hop { leg, token_in: r.d()?, amount_in: r.u64()?, token_out: r.d()?, amount_out: r.u64()? }))
            }
            _ => None,
        };
        let core_index = r.u32()?;
        let core = Core { vault: r.d()?, pre_root: r.d()?, genesis: r.d()?, device: r.d()?, base: r.d()?, digest: r.d()? };
        let mut entries = vec![];
        for _ in 0..r.u32()? {
            entries.push(match r.b()? {
                0 => Entry::Mutation { key: r.d()?, pre: r.d()?, post: r.d()? },
                1 => Entry::Read { key: r.d()?, value: r.d()? },
                _ => Entry::Relationship { genesis: r.d()?, device: r.d()?, vault: r.d()?, base: r.d()? },
            });
        }
        let state = State {
            owner_genesis: r.d()?,
            owner_device: r.d()?,
            create_position: r.u64()?,
            slots: [r.d()?, r.d()?, r.d()?],
            storage_set: r.d()?,
            generation: r.u64()?,
            reserve_a: r.u64()?,
            reserve_b: r.u64()?,
            status: r.u16()?,
        };
        let market = match r.b()? {
            1 => Some((r.d()?, r.d()?, u32::try_from(r.u32()?).expect("u32"))),
            _ => None,
        };
        let c = r.b()?;
        out.push((WsIn { branch, hop, core_index, core, entries, state, market }, c));
    }
    if r.i != b.len() {
        return Err("trailing bytes");
    }
    Ok(out)
}

// ── the fingerprints' elements ──────────────────────────────────────────────────────────────────────────────────

fn int(v: u64) -> F128 {
    F128::new(v, 0)
}

fn d2(out: &mut Vec<F128>, d: &D32) {
    out.extend(cells(d));
}

/// An entry's kind and four values, as piece 4's T° entries (`Op::elements`, tag 7).
fn entry_cells(e: &Entry) -> (u64, [D32; 4]) {
    match e {
        Entry::Mutation { key, pre, post } => (0, [*key, *pre, *post, [0; 32]]),
        Entry::Read { key, value } => (1, [*key, *value, [0; 32], [0; 32]]),
        Entry::Relationship { genesis, device, vault, base } => (2, [*genesis, *device, *vault, *base]),
    }
}

impl WsIn {
    /// The operation's elements this piece reads, each `horner(al, [tag, ..cells])`: a swap's hop (tag 4: g^i, vault,
    /// parent, setup, token in, amount in, token out, amount out), the core (tag 8: g^j, vault, pre-root, G, DevID,
    /// base, c_V), each of its entries (tag 10: g^j, g^k, g^kind, four values).
    pub fn op_elements(&self, al: F128) -> Vec<F128> {
        let mut out = vec![];
        if let Some((i, hp)) = &self.hop {
            let mut c = vec![int(4), gp(*i as u64)];
            for d in [&hp.leg.vault, &hp.leg.parent, &hp.leg.setup, &hp.token_in] {
                d2(&mut c, d);
            }
            c.push(int(hp.amount_in));
            d2(&mut c, &hp.token_out);
            c.push(int(hp.amount_out));
            out.push(horner(al, &c));
        }
        let j = gp(self.core_index as u64);
        let co = &self.core;
        let mut c = vec![int(8), j];
        for d in [&co.vault, &co.pre_root, &co.genesis, &co.device, &co.base, &co.digest] {
            d2(&mut c, d);
        }
        out.push(horner(al, &c));
        for (k, e) in self.entries.iter().enumerate() {
            let (kind, vals) = entry_cells(e);
            let mut c = vec![int(10), j, gp(k as u64), gp(kind)];
            for d in &vals {
                d2(&mut c, d);
            }
            out.push(horner(al, &c));
        }
        out
    }

    /// The evidence's elements this piece reads, as piece 4's (`Ev::elements`): the vault's state (tag 16: vault, 0,
    /// its fields) and a swap's market (tag 17: vault, g^0, token a, token b, fee, 0, zero recipient).
    pub fn ev_elements(&self, al: F128) -> Vec<F128> {
        let s = &self.state;
        let v = &self.core.vault;
        let mut c = vec![int(16)];
        d2(&mut c, v);
        c.push(int(0));
        d2(&mut c, &s.owner_genesis);
        d2(&mut c, &s.owner_device);
        c.push(int(s.create_position));
        for d in s.slots.iter().chain([&s.storage_set]) {
            d2(&mut c, d);
        }
        c.extend([int(s.generation), int(s.reserve_a), int(s.reserve_b), int(u64::from(s.status))]);
        let mut out = vec![horner(al, &c)];
        if let Some((a, b, fee)) = &self.market {
            let mut c = vec![int(17)];
            d2(&mut c, v);
            c.push(gp(0));
            d2(&mut c, a);
            d2(&mut c, b);
            c.extend([int(u64::from(*fee)), int(0)]);
            c.extend([int(0); 4]);
            out.push(horner(al, &c));
        }
        out
    }
}

// ── the program (`guests/sofi_ws.py`, mark 31) ──────────────────────────────────────────────────────────────────

pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::stream_cells;
use crate::successor_stream::Hash;

pub const SOURCE: &str = include_str!("../../../guests/sofi_ws.py");

const CONSTANTS: &str = "# ======================================================================== sofi ws: constants";
const FUNCTIONS: &str = "# ======================================================================== sofi ws: functions";

/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-ws/v1";
/// The digest the one segment states it starts from.
pub const TAG_START: &[u8] = b"DSM/economic-proof/sofi-ws/start/v1";
/// The economic kind's mark.
pub const MARK: u64 = 31;

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| crate::program::literal(*c)).collect::<Vec<_>>().join(", "))
}

/// The leaf value's stream after its tag and the state leaf's envelope.
fn leaf_stream() -> Hash {
    let mut s = Hash::tagged(rf::TAG_VAULT_LEAF_STATE);
    s.absorb(&[&rf::CLASS_VAULT_STATE_LEAF.to_be_bytes()[..], &rf::SCHEMA_V1.to_be_bytes()].concat());
    s
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), crate::program::literal(a)), (format!("{name}1_PLACEHOLDER"), crate::program::literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("WS_START", &h(TAG_START, &[])));
    out.extend(pair("WS_KFACT", &h(TAG_FACT, &[])));
    out.insert("WS_SK0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(rf::TAG_VAULT_STATE_KEY))));
    out.insert("WS_LS0_PLACEHOLDER".into(), cell_list(&stream_cells(&leaf_stream())));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the validation program's
/// source with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::sofi_val_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> isa::Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the vault side program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// What the program states: F's identity's cells (z, al), B's branch, FP_op, FP_ev, the vault and the side's code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub z: F128,
    pub al: F128,
    pub branch: u8,
    pub fp_op: F128,
    pub fp_ev: F128,
    pub vault: D32,
    pub code: u8,
    /// The state's three slots (market, fee, release), as FP_ev's state element holds them: the conditional carry's
    /// ladder holds each to the policy object's or the escrow terms' fact it takes for the vault.
    pub slots: [D32; 3],
    /// A swap's market (token a, token b, fee), as FP_ev's market element holds it; none for a close or a release.
    pub market: Option<(D32, D32, u32)>,
}

impl Resolved {
    /// F_ws's 21 cells: the key, z, al, g^branch, FP_op, FP_ev, the vault, g^code, the state's three slots, the
    /// market's token a, token b and fee (an integer cell; zeros without a market).
    pub fn fact_cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        c.extend([self.z, self.al, gp(u64::from(self.branch)), self.fp_op, self.fp_ev]);
        c.extend(cells(&self.vault));
        c.push(gp(u64::from(self.code)));
        for d in &self.slots {
            c.extend(cells(d));
        }
        let (a, b, fee) = self.market.unwrap_or(([0; 32], [0; 32], 0));
        c.extend(cells(&a));
        c.extend(cells(&b));
        c.push(int(u64::from(fee)));
        c
    }

    /// F_ws: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }

    /// Piece 4's vault-side element for this side: `horner(al, [20, vault, g^code])`.
    pub fn side_element(&self) -> F128 {
        let mut c = vec![int(20)];
        d2(&mut c, &self.vault);
        c.push(gp(u64::from(self.code)));
        horner(self.al, &c)
    }
}

/// The digest the one segment starts from.
pub fn start() -> D32 {
    h(TAG_START, &[])
}

/// The segment's statement cells: 31, 0, the start digest, the fact, first, last.
pub fn statement(fact: &D32) -> [F128; 8] {
    let ([i0, i1], [o0, o1]) = (cells(&h(TAG_START, &[])), cells(fact));
    [int(MARK), int(0), i0, i1, o0, o1, int(1), int(1)]
}

/// A forged hint, for the refusal tests: the k-th comparison's bit flipped, or the price's quotient moved by one.
#[derive(Clone, Copy, Debug)]
pub enum Forge {
    Bit(usize),
    Quotient,
}

/// The hints' bit and digit streams as the program pops them.
#[derive(Default)]
struct W {
    b: Vec<Vec<F128>>,
    d: Vec<Vec<F128>>,
    forge: Option<Forge>,
    nv: usize,
}

impl W {
    fn bit(&mut self, x: bool) {
        let mut v = x;
        if matches!(self.forge, Some(Forge::Bit(k)) if k == self.nv) {
            v = !v;
        }
        self.nv += 1;
        self.b.push(vec![int(u64::from(v))]);
    }
    fn eq1(&mut self, a: F128, b: F128) -> bool {
        let e = a == b;
        self.bit(e);
        e
    }
    fn eq2(&mut self, a: &D32, b: &D32) -> bool {
        let (a, b) = (cells(a), cells(b));
        let e = a == b;
        self.bit(e);
        if !e {
            self.b.push(vec![int(u64::from(a[0] == b[0]))]);
        }
        e
    }
}

/// `n` as the product `a * b` of a u64 and a u128 under 2^79, three 64-bit limbs, least significant first.
fn mul_wide(a: u64, b: u128) -> [u64; 3] {
    let lo = u128::from(b as u64) * u128::from(a);
    let t = (lo >> 64) + (b >> 64) * u128::from(a);
    [lo as u64, t as u64, (t >> 64) as u64]
}

/// `n / d` and `n % d`, d under 2^80 and the quotient under 2^64.
fn divmod(n: [u64; 3], d: u128) -> (u128, u128) {
    let (mut q, mut r) = (0u128, 0u128);
    for i in (0..192).rev() {
        r = (r << 1) | u128::from((n[i / 64] >> (i % 64)) & 1);
        q <<= 1;
        if r >= d {
            r -= d;
            q |= 1;
        }
    }
    (q, r)
}

struct Walk {
    w: W,
}

impl Walk {
    /// `ws_price`: whether Core prices the hop at `aout`.
    fn price(&mut self, ain: u64, rin: u64, rout: u64, aout: u64, fee: u32) -> bool {
        let zi = self.w.eq1(int(ain), int(0));
        let zr = self.w.eq1(int(rin), int(0));
        let zo = self.w.eq1(int(rout), int(0));
        if zi || zr || zo {
            return false;
        }
        let fc = rf::BPS_DENOMINATOR.checked_sub(fee).filter(|c| *c != 0).expect("a market's fee is under 10,000");
        self.w.d.push(digits_u128(u128::from(fc), 4));
        let af = u128::from(ain) * u128::from(fc);
        let den = u128::from(rin) * u128::from(rf::BPS_DENOMINATOR) + af;
        let num = mul_wide(rout, af);
        let nov = self.w.eq1(int(num[2]), int(0));
        let (mut q, rem) = divmod(num, den);
        if matches!(self.w.forge, Some(Forge::Quotient)) {
            q += 1;
        }
        self.w.d.push(digits_u128(q, 16));
        self.w.d.push(digits_u128(rem, 21));
        self.w.d.push(digits_u128(den - rem - 1, 21));
        let q = q as u64;
        let qz = self.w.eq1(int(q), int(0));
        let qe = self.w.eq1(int(q), int(aout));
        nov && !qz && qe
    }

    /// `ws_entry`: (an Invalid's code, saw the state, saw the relationship).
    fn entry(&mut self, x: &WsIn, e: &Entry, sk: &D32, pv: &D32, qv: &D32) -> (Option<u8>, bool, bool) {
        let (kind, v) = entry_cells(e);
        let co = &x.core;
        let ek = self.w.eq2(&v[0], sk);
        let ev = self.w.eq2(&v[2], &co.vault);
        let ep = self.w.eq2(&v[1], pv);
        let eq = self.w.eq2(&v[2], qv);
        let eg = self.w.eq2(&v[0], &co.genesis);
        let ed = self.w.eq2(&v[1], &co.device);
        let ms = kind == 0 && ek;
        let ro = kind == 2 && ev;
        let c = if ms && !ep {
            Some(code::LEAF_PRE)
        } else if ms && !eq {
            Some(code::LEAF_POST)
        } else if ro && !(eg && ed) {
            Some(side::REL_ID)
        } else if !(ms || ro) {
            Some(code::WRITE_SET)
        } else {
            None
        };
        (c, ms, ro)
    }

    /// The program's rule: the side's code.
    fn rule(&mut self, x: &WsIn) -> u8 {
        let s = &x.state;
        let next = s.generation.checked_add(1);
        let (first, post) = match (&x.hop, x.market) {
            (Some((_, hop)), Some((a, b, fee))) if x.branch == 0 => {
                let act = self.w.eq1(int(u64::from(s.status)), int(1));
                let eio = self.w.eq2(&hop.token_in, &hop.token_out);
                let eia = self.w.eq2(&hop.token_in, &a);
                let eib = self.w.eq2(&hop.token_in, &b);
                let eoa = self.w.eq2(&hop.token_out, &a);
                let eob = self.w.eq2(&hop.token_out, &b);
                let pair = !eio && (eia || eib) && (eoa || eob);
                let (rin, rout) = if eia { (s.reserve_a, s.reserve_b) } else { (s.reserve_b, s.reserve_a) };
                let pr = self.price(hop.amount_in, rin, rout, hop.amount_out, fee);
                let ni = rin.checked_add(hop.amount_in);
                let no = rout.checked_sub(hop.amount_out);
                let zn = self.w.eq1(int(no.unwrap_or_else(|| rout.wrapping_sub(hop.amount_out))), int(0));
                let ck = ni.is_some() && no.is_some() && !zn && next.is_some();
                let first = [(act, code::NOT_ACTIVE), (pair, side::PAIR), (pr, side::PRICE), (ck, code::CHECKED)]
                    .into_iter()
                    .find(|(ok, _)| !ok)
                    .map(|(_, c)| c);
                let (ni, no) = (rin.wrapping_add(hop.amount_in), rout.wrapping_sub(hop.amount_out));
                let (reserve_a, reserve_b) = if eia { (ni, no) } else { (no, ni) };
                (first, State { generation: s.generation.wrapping_add(1), reserve_a, reserve_b, ..s.clone() })
            }
            _ if x.branch == 0 => panic!("a swap's side has its hop and market"),
            _ => {
                let first = next.is_none().then_some(code::CHECKED);
                (first, State { generation: s.generation.wrapping_add(1), reserve_a: 0, reserve_b: 0, status: STATUS_RETIRED, ..s.clone() })
            }
        };
        if let Some(c) = first {
            return c;
        }
        if !self.w.eq1(gp(x.entries.len() as u64), gp(2)) {
            return code::WRITE_SET;
        }
        let sk = rf::vault_state_key(&x.core.vault);
        let (pv, qv) = (leaf_value(s), leaf_value(&post));
        let (c0, ms0, ro0) = self.entry(x, &x.entries[0], &sk, &pv, &qv);
        let (c1, ms1, ro1) = self.entry(x, &x.entries[1], &sk, &pv, &qv);
        c0.or(c1).or((!((ms0 || ms1) && (ro0 || ro1))).then_some(code::WRITE_SET)).unwrap_or(0)
    }
}

/// How many comparisons' bits the program takes for `x`.
pub fn forgeable(x: &WsIn) -> usize {
    let mut wk = Walk { w: W::default() };
    wk.rule(x);
    wk.w.nv
}

/// Whether the program divides for `x` (a swap whose input and reserves are nonzero).
pub fn divides(x: &WsIn) -> bool {
    let mut wk = Walk { w: W::default() };
    wk.rule(x);
    !wk.w.d.is_empty()
}

/// The program's hints for `x` with F's identity `fid` (z, al its cells), and what it states. `forge` (refusal tests
/// only) forges one hint.
pub fn walk(x: &WsIn, fid: &D32, forge: Option<Forge>) -> (Streams, Resolved) {
    let [z, al] = cells(fid);
    let mut wk = Walk { w: W { forge, ..W::default() } };
    let code = wk.rule(x);
    let mut s = Streams::default();
    s.push("ws_n", vec![gp(x.entries.len() as u64), gp(u64::from(x.branch))]);
    s.push("ws_z", vec![z, al]);
    let co = &x.core;
    let mut c = vec![gp(x.core_index as u64)];
    for d in [&co.vault, &co.pre_root, &co.genesis, &co.device, &co.base, &co.digest] {
        c.extend(cells(d));
    }
    s.push("ws_c", c);
    let st = &x.state;
    let mut c = vec![];
    c.extend(cells(&st.owner_genesis));
    c.extend(cells(&st.owner_device));
    c.push(int(st.create_position));
    for d in st.slots.iter().chain([&st.storage_set]) {
        c.extend(cells(d));
    }
    c.extend([int(st.generation), int(st.reserve_a), int(st.reserve_b), int(u64::from(st.status))]);
    s.push("ws_s", c);
    let mut c = vec![int(0); 13];
    if let Some((i, hp)) = &x.hop {
        c = vec![gp(*i as u64)];
        for d in [&hp.leg.vault, &hp.leg.parent, &hp.leg.setup, &hp.token_in] {
            c.extend(cells(d));
        }
        c.push(int(hp.amount_in));
        c.extend(cells(&hp.token_out));
        c.push(int(hp.amount_out));
    }
    s.push("ws_h", c);
    let mut c = vec![int(0); 5];
    if let Some((a, b, fee)) = &x.market {
        c = cells(a).to_vec();
        c.extend(cells(b));
        c.push(int(u64::from(*fee)));
    }
    s.push("ws_t", c);
    for e in &x.entries {
        let (kind, vals) = entry_cells(e);
        let mut c = vec![gp(kind)];
        for d in &vals {
            c.extend(cells(d));
        }
        s.push("ws_e", c);
    }
    let W { b, d, .. } = wk.w;
    for v in b {
        s.push("va_b", v);
    }
    for v in d {
        s.push("ws_d", v);
    }
    let resolved = Resolved {
        z,
        al,
        branch: x.branch,
        fp_op: fingerprint(z, &x.op_elements(al)),
        fp_ev: fingerprint(z, &x.ev_elements(al)),
        vault: x.core.vault,
        code,
        slots: x.state.slots,
        market: if x.branch == 0 { x.market } else { None },
    };
    (s, resolved)
}
