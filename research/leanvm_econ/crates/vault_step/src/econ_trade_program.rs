//! Research build: a realized trade tied to its vault steps (`guests/econ_trade.py`, `tr_trade`): its source, its
//! constants, what a vault step leaves for it ([`with_exports`]), the reference it must agree with ([`trade`]) and its
//! hint streams.
//!
//! The trader's signature fixes P and P fixes E. E is opened once: the settlement `B°` and the trader's write set `T°`
//! are read from the bytes it commits, and held to what the vault steps proven in the same node did (their vaults,
//! parent roots, tokens, amounts, relationship leaves). The reference refuses what the program refuses.
use crate::econ::{TAG_BALANCE_KEY, TAG_LEAF_STATE, balance_key, balance_leaf};
use crate::program::{cell, cells, digits_u128, literal};
use crate::reference::{
    D32, FoldEntry, HEIGHT, Hop, Kind, Release, StepPublic, StepWitness, VaultStateLeaf, batch_fold, econ_node, get_bit, h, leaf_node, relationship_key,
    relationship_leaf_next, release_op_digest, step,
};
use crate::successor_stream::Hash;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/econ_trade.py");

pub const TAG_TRADER_CORE: &[u8] = b"DSM/sofi/trader-core/v3";
pub const TAG_SETTLEMENT_CORE: &[u8] = b"DSM/sofi/settlement-core/v3";
pub const TAG_DLV_CORE: &[u8] = b"DSM/sofi/dlv-core/v3";
pub const TAG_ATOMIC_EXT: &[u8] = b"DSM/sofi/atomic-ext/v4";
pub const TAG_ATOMIC_EXT_ROUTE: &[u8] = b"DSM/sofi/atomic-ext/multivault/v5";
pub const TAG_ROUTE_DIGEST: &[u8] = b"DSM/sofi/route-digest/v1";
pub const TAG_ROUTE_LEG_SET: &[u8] = b"DSM/sofi/route-leg-set/v1";

const ENV_PREIMAGE_BYTES: usize = 4;
const ENV_CORE: [u8; 4] = [0x00, 0x51, 0, 1];
const ENV_MUT: [u8; 4] = [0x00, 0x4E, 0, 1];
const ENV_REL: [u8; 4] = [0x00, 0x50, 0, 1];
const ENV_READ: [u8; 4] = [0x00, 0x4F, 0, 1];
const ENV_SWAP: [u8; 4] = [0x00, 0x53, 0, 1];
const ENV_CLOSE: [u8; 4] = [0x00, 0x54, 0, 1];
const ENV_RELEASE: [u8; 4] = [0x00, 0x65, 0, 1];
const ENV_ORIGIN: [u8; 4] = [0x00, 0x55, 0, 1];
const ENV_ROUTE_SWAP: [u8; 4] = [0x00, 0x57, 0, 1];
const ENV_ROUTE_CLOSE: [u8; 4] = [0x00, 0x58, 0, 1];
const ENV_ROUTE_RELEASE: [u8; 4] = [0x00, 0x66, 0, 1];
const ENV_LEG_SET: [u8; 4] = [0x00, 0x4A, 0, 1];
const ENV_BALANCE: [u8; 4] = [0x00, 0x1F, 0, 1];
const ENV_TRADER_REL_LEAF: [u8; 4] = [0x00, 0x4D, 0, 1];
const PATH_COUNT: [u8; 4] = [0, 0, 1, 0];

/// The longest settlement the program reads: a swap of two hops with Core's 64 closure references of a
/// single-root parent's width and more.
pub const SETTLEMENT_MAX: usize = 8_192;
/// The longest write set: two movements and two relationship entries.
pub const CORE_MAX: usize = 112 + 2 * MUTATION_BYTES + 2 * RELATION_BYTES;
const PATH_BYTES: usize = 32 * HEIGHT;
const MUTATION_BYTES: usize = 104 + PATH_BYTES;
const RELATION_BYTES: usize = 136 + PATH_BYTES;
const HOP_BYTES: usize = 176;

/// The cells a vault step's output takes in a program that ties a trade to it: its statement's sixteen, then what the
/// trade reads (guests/econ_trade.py, VX_*).
pub const VS_OUT: usize = 64;

const fn cells_for(n: usize) -> usize {
    1 + n.div_ceil(16) + 1
}

/// What the program is given of a realized trade: `P(E)`, the settlement preimage's bytes, and its vault steps in its
/// hops' order, each with its vault's root before.
#[derive(Clone, Copy, Debug)]
pub struct Trade<'a> {
    pub preimage: &'a [u8],
    pub steps: &'a [(StepWitness, D32)],
    /// The trader's balance before of each token the trade moves; `T°` states their hashes.
    pub balances: &'a [(D32, u64)],
}

/// The trader's place: the parent carry's register and root, and q.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    pub genesis: D32,
    pub device: D32,
    pub root: D32,
    pub position: u64,
}

type Checked<T> = Result<T, String>;

/// What a trade reads of one vault that `P(E)` does not carry: the vault's state before, its market's pair and fee, and
/// whether its tree held the trader's relationship leaf; the attempt `F` fixes there; an escrow's terms.
#[derive(Clone, Debug)]
pub struct VaultRead<'a> {
    pub state: VaultStateLeaf,
    pub token_a: D32,
    pub token_b: D32,
    pub fee_bps: u32,
    pub present: bool,
    pub attempt: u64,
    pub terms: Option<&'a [u8]>,
}

/// The trade's vault steps in its hops' order, each with its vault's root before: `P(E)`'s settlement and vault cores
/// over `vaults`, one per vault, in any order.
pub fn steps_of(preimage: &[u8], e: &D32, vaults: &[(D32, VaultRead<'_>)]) -> Checked<Vec<(StepWitness, D32)>> {
    let p = parts_of(preimage)?;
    let b = p.settlement;
    let mut i = 4;
    let mut named: Vec<(D32, Option<(D32, u64, u64)>)> = Vec::new();
    let mut release = None;
    if b[..4] == ENV_SWAP {
        take(b, &mut i, 80)?;
        for _ in 0..u32_at(b, &mut i)? {
            let vault = d32(b, &mut i)?;
            take(b, &mut i, 64)?;
            let (token_in, amount_in) = (d32(b, &mut i)?, u64_at(b, &mut i)?);
            take(b, &mut i, 32)?;
            named.push((vault, Some((token_in, amount_in, u64_at(b, &mut i)?))));
        }
    } else {
        named.push((d32(b, &mut i)?, None));
        if b[..4] == ENV_RELEASE {
            take(b, &mut i, 64)?;
            let cell = d32(b, &mut i)?;
            let n = u32_at(b, &mut i)?;
            release = Some((cell, take(b, &mut i, n)?.to_vec()));
        }
    }
    let mut out = Vec::new();
    for (vault_id, hop) in named {
        let v = &vaults.iter().find(|(id, _)| *id == vault_id).ok_or("a vault of the trade not read")?.1;
        let core = p.dlvs.iter().find(|c| c.get(4..36) == Some(&vault_id[..])).ok_or("a vault core of each vault")?;
        let mut i = 36;
        let (root, trader_genesis, trader_device_id, base) = (d32(core, &mut i)?, d32(core, &mut i)?, d32(core, &mut i)?, d32(core, &mut i)?);
        let (mut state_path, mut relationship_path) = (Vec::new(), Vec::new());
        for _ in 0..u32_at(core, &mut i)? {
            let relation = take(core, &mut i, 4)? == ENV_REL;
            take(core, &mut i, if relation { 128 } else { 96 })?;
            expect("a path of the tree's height", take(core, &mut i, 4)? == PATH_COUNT)?;
            let path = (0..HEIGHT).map(|_| d32(core, &mut i)).collect::<Checked<Vec<_>>>()?;
            *(if relation { &mut relationship_path } else { &mut state_path }) = path;
        }
        let kind = match (&release, hop, v.terms) {
            (Some((cell, outcome)), None, Some(terms)) => {
                Kind::Release(Release { terms: terms.to_vec(), verdict_cell: *cell, outcome: outcome.clone() })
            }
            (None, Some(_), None) => Kind::Swap,
            (None, None, None) => Kind::Close,
            _ => return Err("the settlement is not of its vault's kind".into()),
        };
        let hop = hop.map_or(Hop::none(), |(token_in, amount_in, amount_out)| Hop { in_is_a: token_in == v.token_a, amount_in, amount_out });
        let witness = StepWitness {
            vault_id,
            state: v.state.clone(),
            token_a: v.token_a,
            token_b: v.token_b,
            fee_bps: v.fee_bps,
            hop,
            kind,
            trader_genesis,
            trader_device_id,
            relationship_base: base,
            relationship_present: v.present,
            external_commitment: *e,
            attempt: v.attempt,
            state_path,
            relationship_path,
        };
        out.push((witness, root));
    }
    Ok(out)
}

fn expect(what: &str, ok: bool) -> Checked<()> {
    if ok { Ok(()) } else { Err(what.to_string()) }
}

/// What the reference refuses of a trade, collected, so that a test can send the program what a dishonest prover would
/// ([`crate::econ_resolved_program::hints_of_refused`]). Bytes that do not parse at all are an error.
#[derive(Clone, Debug, Default)]
pub struct Refusals(pub Vec<String>);

impl Refusals {
    pub fn check(&mut self, what: &str, ok: bool) {
        if !ok {
            self.0.push(what.to_string());
        }
    }

    /// Nothing refused, or the first refusal.
    pub fn none(self) -> Checked<()> {
        self.0.into_iter().next().map_or(Ok(()), Err)
    }
}

fn take<'a>(b: &'a [u8], i: &mut usize, n: usize) -> Checked<&'a [u8]> {
    let out = b.get(*i..*i + n).ok_or("short bytes")?;
    *i += n;
    Ok(out)
}

fn d32(b: &[u8], i: &mut usize) -> Checked<D32> {
    Ok(take(b, i, 32)?.try_into().expect("32 bytes"))
}

fn u32_at(b: &[u8], i: &mut usize) -> Checked<usize> {
    Ok(u32::from_be_bytes(take(b, i, 4)?.try_into().expect("4 bytes")) as usize)
}

fn u64_at(b: &[u8], i: &mut usize) -> Checked<u64> {
    Ok(u64::from_be_bytes(take(b, i, 8)?.try_into().expect("8 bytes")))
}

/// An entry of `T°` as its bytes state it.
struct Entry {
    relation: bool,
    key: D32,
    pre: D32,
    post: D32,
    /// A relationship's trader, vault and base.
    named: [D32; 4],
    path: Vec<D32>,
}

/// `P(E)`'s parts: `B°`, `T°` and each `V°`'s bytes.
struct Parts<'a> {
    settlement: &'a [u8],
    core: &'a [u8],
    dlvs: Vec<&'a [u8]>,
}

/// Past the entries of a core (`T°` or `V°`) from their count.
fn skip_entries(b: &[u8], i: &mut usize) -> Checked<()> {
    for _ in 0..u32_at(b, i)? {
        let env = take(b, i, 4)?;
        let fields = if env == ENV_MUT {
            96
        } else if env == ENV_READ {
            64
        } else {
            128
        };
        take(b, i, fields)?;
        let n = u32_at(b, i)?;
        take(b, i, 32 * n)?;
    }
    Ok(())
}

fn settlement_len(b: &[u8]) -> Checked<usize> {
    let mut i = 0;
    let env = take(b, &mut i, 4)?.to_vec();
    if env == ENV_SWAP {
        take(b, &mut i, 80)?;
        let n = u32_at(b, &mut i)?;
        take(b, &mut i, HOP_BYTES * n + 32)?;
        let m = u32_at(b, &mut i)?;
        take(b, &mut i, 32 * m)?;
    } else if env == ENV_CLOSE {
        take(b, &mut i, 100 + 16 + 64)?;
    } else {
        expect("a settlement", env == ENV_RELEASE)?;
        take(b, &mut i, 128)?;
        let n = u32_at(b, &mut i)?;
        take(b, &mut i, n + 8 + 64)?;
    }
    // The closure index: its envelope, its count and its references, each of its own class's width.
    take(b, &mut i, 4)?;
    for _ in 0..u32_at(b, &mut i)? {
        let class = take(b, &mut i, 4)?[1];
        let width = REFERENCE_WIDTHS.iter().find(|(c, _)| *c == class).ok_or("a closure reference")?.1;
        take(b, &mut i, width)?;
    }
    Ok(i)
}

/// Core's `ValidationRef` classes and the bytes each holds after its envelope: a content address, a single-root claim,
/// a conditional claim, a setup.
const REFERENCE_WIDTHS: [(u8, usize); 4] = [(0x3D, 34), (0x3E, 32), (0x3F, 104), (0x40, 32)];

fn parts_of(p: &[u8]) -> Checked<Parts<'_>> {
    let b = p.get(ENV_PREIMAGE_BYTES..).ok_or("P(E)")?;
    let n = settlement_len(b)?;
    let (settlement, rest) = b.split_at(n);
    let mut i = 108;
    skip_entries(rest, &mut i)?;
    let (core, rest) = rest.split_at(i);
    let mut i = 0;
    let n = u32_at(rest, &mut i)?;
    let mut dlvs = Vec::new();
    for _ in 0..n {
        let from = i;
        // V°: its envelope, the vault, its parent root, the trader, the relationship base.
        take(rest, &mut i, 4 + 160)?;
        skip_entries(rest, &mut i)?;
        dlvs.push(&rest[from..i]);
    }
    expect("P(E) ends with its vault cores", i == rest.len())?;
    Ok(Parts { settlement, core, dlvs })
}

fn core_entries(core: &[u8]) -> Checked<Vec<Entry>> {
    let mut i = 108;
    let n = u32_at(core, &mut i)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let env = take(core, &mut i, 4)?;
        let z = [0u8; 32];
        let mut e = if env == ENV_MUT {
            let (key, pre, post) = (d32(core, &mut i)?, d32(core, &mut i)?, d32(core, &mut i)?);
            Entry { relation: false, key, pre, post, named: [z; 4], path: Vec::new() }
        } else {
            expect("an entry of the trader's write set", env == ENV_REL)?;
            let named = [d32(core, &mut i)?, d32(core, &mut i)?, d32(core, &mut i)?, d32(core, &mut i)?];
            Entry { relation: true, key: relationship_key(&named[0], &named[1], &named[2]), pre: z, post: z, named, path: Vec::new() }
        };
        expect("a path of the tree's height", take(core, &mut i, 4)? == PATH_COUNT)?;
        e.path = (0..HEIGHT).map(|_| d32(core, &mut i)).collect::<Checked<_>>()?;
        out.push(e);
    }
    expect("T° ends with its entries", i == core.len())?;
    Ok(out)
}

/// Core's trader relationship leaf value: `H(economic-leaf-state/v1 ‖ 0 ‖ CCB(vault, leaf))`.
pub fn trader_relationship_value(vault: &D32, leaf: &D32) -> D32 {
    h(TAG_LEAF_STATE, &[&ENV_TRADER_REL_LEAF, vault, leaf])
}

pub fn balance_value(token: &D32, amount: u64) -> D32 {
    h(TAG_LEAF_STATE, &[&ENV_BALANCE, token, &amount.to_be_bytes()])
}

/// A movement of the trader's balances: the token, the amount, and whether it is credited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Movement {
    token: D32,
    amount: u64,
    credit: bool,
}

/// A step's tokens and amounts from the trader's side: (in, amount in, out, amount out).
fn sides(w: &StepWitness) -> (D32, u64, D32, u64) {
    let Hop { in_is_a, amount_in, amount_out } = w.hop;
    let (a, b) = (w.token_a, w.token_b);
    if in_is_a { (a, amount_in, b, amount_out) } else { (b, amount_in, a, amount_out) }
}

/// `B°` read against the steps: its movements, whether two hops split, the setup of the one vault, where its trader
/// core's digest is, and `X_route`.
struct Settled {
    movements: Vec<Movement>,
    split: bool,
    setups: Vec<D32>,
    core_at: usize,
    route: D32,
}

fn settled(b: &[u8], steps: &[(StepWitness, D32)], public: &[StepPublic], no: &mut Refusals) -> Checked<Settled> {
    let mut i = 0;
    let env = take(b, &mut i, 4)?;
    let kind = &steps.first().ok_or("a trade of no vault step")?.0.kind;
    if matches!(kind, Kind::Swap) {
        no.check("a swap's settlement", env == ENV_SWAP);
        let (token_in, amount_in, token_out, exact_out) = (d32(b, &mut i)?, u64_at(b, &mut i)?, d32(b, &mut i)?, u64_at(b, &mut i)?);
        let hops_at = i;
        no.check("a step for each hop", u32_at(b, &mut i)? == steps.len() && steps.len() <= 2);
        let mut hops = Vec::new();
        let mut setups = Vec::new();
        for (w, r_prev) in steps {
            no.check("a swap's step", matches!(w.kind, Kind::Swap));
            no.check("a hop's vault its step's", d32(b, &mut i)? == w.vault_id);
            no.check("a hop's parent root its step's", d32(b, &mut i)? == *r_prev);
            setups.push(d32(b, &mut i)?);
            let hop = (d32(b, &mut i)?, u64_at(b, &mut i)?, d32(b, &mut i)?, u64_at(b, &mut i)?);
            no.check("a hop's tokens and amounts its step's", hop == sides(w));
            hops.push(hop);
        }
        let route = h(TAG_ROUTE_DIGEST, &[&ENV_ROUTE_SWAP, &b[hops_at..i]]);
        let split = hops.len() == 2 && hops[0].0 == hops[1].0 && hops[0].2 == hops[1].2;
        let ends = if split {
            let sum = |x: u64, y: u64| x.checked_add(y).ok_or("a split past a u64".to_string());
            (hops[0].0, sum(hops[0].1, hops[1].1)?, hops[0].2, sum(hops[0].3, hops[1].3)?)
        } else {
            for pair in hops.windows(2) {
                no.check("each hop feeds the next", (pair[0].2, pair[0].3) == (pair[1].0, pair[1].1));
            }
            let last = hops[hops.len() - 1];
            (hops[0].0, hops[0].1, last.2, last.3)
        };
        no.check("the route's ends the intent's", ends == (token_in, amount_in, token_out, exact_out));
        let movements = vec![
            Movement { token: token_out, amount: exact_out, credit: true },
            Movement { token: token_in, amount: amount_in, credit: false },
        ];
        return Ok(Settled { movements, split, setups, core_at: i, route });
    }
    no.check("a close or a release of one vault", steps.len() == 1);
    let (w, r_prev) = &steps[0];
    let named = i;
    no.check("the settlement's vault the step's", d32(b, &mut i)? == w.vault_id);
    no.check("the settlement's parent root the step's", d32(b, &mut i)? == *r_prev);
    let setups = vec![d32(b, &mut i)?];
    let (ra, rb) = (w.state.reserve_a, w.state.reserve_b);
    if let Kind::Release(r) = &w.kind {
        no.check("a release's settlement", env == ENV_RELEASE);
        let cell = d32(b, &mut i)?;
        let n = u32_at(b, &mut i)?;
        let outcome = take(b, &mut i, n)?;
        no.check("the release the step's", release_op_digest(&cell, outcome) == public[0].op_digest);
        no.check("the whole amount", u64_at(b, &mut i)? == ra);
        let route = h(TAG_ROUTE_DIGEST, &[&ENV_ROUTE_RELEASE, &b[named..i]]);
        let token = r.terms.get(4..36).ok_or("the terms' token")?.try_into().expect("32 bytes");
        return Ok(Settled { movements: vec![Movement { token, amount: ra, credit: true }], split: false, setups, core_at: i, route });
    }
    no.check("a close's settlement", env == ENV_CLOSE && take(b, &mut i, 4)? == ENV_ORIGIN);
    let reserves = i;
    no.check("both reserves", (u64_at(b, &mut i)?, u64_at(b, &mut i)?) == (ra, rb));
    let route = h(TAG_ROUTE_DIGEST, &[&ENV_ROUTE_CLOSE, &b[named..named + 96], &b[reserves..i]]);
    let movements = vec![
        Movement { token: w.token_a, amount: ra, credit: true },
        Movement { token: w.token_b, amount: rb, credit: true },
    ];
    Ok(Settled { movements, split: false, setups, core_at: i, route })
}

/// The root an entry's own path folds its leaf before to.
fn own_root(f: &FoldEntry) -> D32 {
    let mut node = leaf_node(&f.key, f.pre.as_ref());
    for level in (0..HEIGHT).rev() {
        let sibling = &f.path[HEIGHT - 1 - level];
        node = if get_bit(&f.key, level) == 0 { econ_node(&node, sibling) } else { econ_node(sibling, &node) };
    }
    node
}

fn bytes_cells(b: &[u8], n: usize) -> Vec<F128> {
    let mut out = vec![F128::new(0, 0)];
    out.extend(b.chunks(16).map(|c| {
        let mut x = [0u8; 16];
        x[..c.len()].copy_from_slice(c);
        cell(&x)
    }));
    assert!(out.len() < n, "bytes past the program's buffer");
    out.resize(n, F128::new(0, 0));
    out
}

pub type Streams = Vec<(&'static str, Vec<F128>)>;

/// The reference: the root the trade of `e` gives the trader at `at`, and the program's hint streams in the order it
/// pops them; what the program refuses of it goes to `no`.
pub fn trade(t: &Trade<'_>, at: &Place, e: &D32, no: &mut Refusals) -> Checked<(D32, Streams)> {
    let public = t
        .steps
        .iter()
        .map(|(w, r)| step(w, r).map_err(|why| format!("a vault step: {why}")))
        .collect::<Checked<Vec<_>>>()?;
    for (w, _) in t.steps {
        no.check("the step's trader the parent's", w.trader_genesis == at.genesis && w.trader_device_id == at.device);
        no.check("the step's E the trade's", w.external_commitment == *e);
    }
    let p = parts_of(t.preimage)?;
    no.check("the settlement's length", p.settlement.len() <= SETTLEMENT_MAX);
    let s = settled(p.settlement, t.steps, &public, no)?;
    let core_digest = h(TAG_TRADER_CORE, &[p.core]);
    no.check("the settlement's trader core T°'s", p.settlement.get(s.core_at..s.core_at + 32) == Some(&core_digest[..]));

    // T°'s head, then its entries: each movement and each vault's relationship once, in the keys' order.
    let mut i = 0;
    no.check("T°'s envelope", take(p.core, &mut i, 4)? == ENV_CORE);
    no.check("T° the trader's", d32(p.core, &mut i)? == at.genesis && d32(p.core, &mut i)? == at.device);
    no.check("T° at q", u64_at(p.core, &mut i)? == at.position);
    no.check("T° over the root before", d32(p.core, &mut i)? == at.root);
    let entries = core_entries(p.core)?;
    no.check("the write set exact", entries.len() == s.movements.len() + t.steps.len());
    let bit = |b: bool| F128::from(u128::from(b));
    let to = |i: usize| F128::from(primitives::field::g_pow(i));
    let mut streams: Streams = vec![
        ("tr_settlement", bytes_cells(p.settlement, cells_for(SETTLEMENT_MAX))),
        ("tr_settlement_len", vec![to(p.settlement.len())]),
        ("tr_core", bytes_cells(p.core, cells_for(CORE_MAX))),
    ];
    if t.steps.len() == 2 {
        streams.push(("tr_split", vec![bit(s.split)]));
    }
    let mut taken = Vec::new();
    let mut folds = Vec::new();
    for e_ in &entries {
        let fold = if e_.relation {
            let j = t.steps.iter().position(|(w, _)| w.vault_id == e_.named[2]).ok_or("a relationship of no vault of the trade")?;
            let w = &t.steps[j].0;
            no.check("a relationship the trader's", e_.named[0] == at.genesis && e_.named[1] == at.device);
            no.check("a relationship at the vault's base", e_.named[3] == w.relationship_base);
            taken.push((true, j));
            streams.push(("tr_class", vec![bit(true)]));
            streams.push(("tr_to", vec![to(j)]));
            let next = relationship_leaf_next(&w.relationship_base, e);
            (Some(trader_relationship_value(&w.vault_id, &w.relationship_base)), Some(trader_relationship_value(&w.vault_id, &next)))
        } else {
            let j = s
                .movements
                .iter()
                .position(|m| balance_key(&at.genesis, &at.device, &m.token) == e_.key)
                .ok_or("a mutation of no movement")?;
            let m = s.movements[j];
            taken.push((false, j));
            streams.push(("tr_class", vec![bit(false)]));
            streams.push(("tr_to", vec![to(j)]));
            let value = |n: u64| (n != 0).then(|| balance_value(&m.token, n));
            let before = t.balances.iter().find(|(token, _)| *token == m.token).ok_or("the balance before of a token the trade moves")?.1;
            no.check("the value before the balance's", e_.pre == value(before).unwrap_or([0; 32]));
            let after = if m.credit { before.checked_add(m.amount) } else { before.checked_sub(m.amount) };
            no.check("a balance out of range", after.is_some());
            let after = after.unwrap_or(if m.credit { before.wrapping_add(m.amount) } else { before.wrapping_sub(m.amount) });
            streams.push(("es_digits", digits_u128(u128::from(before), 16)));
            if !m.credit {
                streams.push(("es_digits", digits_u128(u128::from(after), 16)));
            }
            no.check("the value after the movement's", e_.post == value(after).unwrap_or([0; 32]));
            debug_assert!(value(after).is_none_or(|v| crate::reference::econ_leaf(&e_.key, &v) == balance_leaf(&e_.key, &m.token, after)));
            (value(before), value(after))
        };
        folds.push(FoldEntry { key: e_.key, pre: fold.0, post: fold.1, path: e_.path.clone() });
    }
    for k in 1..folds.len() {
        no.check("the entries' keys ascend", folds[k - 1].key < folds[k].key);
        streams.push(("es_meet", crate::econ_program::meet(&folds[k - 1].key, &folds[k].key)));
    }
    taken.sort_unstable();
    taken.dedup();
    no.check("each movement and relationship once", taken.len() == entries.len());
    for f in &folds {
        no.check("each entry in the root before", own_root(f) == at.root);
    }
    let root = match batch_fold(&folds) {
        Ok((_, root)) => root,
        Err(why) => {
            no.check(why, false);
            at.root
        }
    };

    // E, as Core recomputes it.
    let (commitment, legs) = commitment(&p, &s, t.steps)?;
    streams.push(("tr_route", cells(&s.route).to_vec()));
    if let Some(legs) = legs {
        streams.push(("tr_legs", cells(&legs).to_vec()));
    }
    no.check("E the trade's", commitment == *e);
    Ok((root, streams))
}

/// `E` as Core recomputes it over the parts of `P(E)`, and a route's leg set digest.
fn commitment(p: &Parts<'_>, s: &Settled, steps: &[(StepWitness, D32)]) -> Checked<(D32, Option<D32>)> {
    let core = h(TAG_TRADER_CORE, &[p.core]);
    let settlement = h(TAG_SETTLEMENT_CORE, &[p.settlement]);
    let dlv = |w: &StepWitness| {
        p.dlvs.iter().find(|v| v.get(4..36) == Some(&w.vault_id[..])).map(|v| h(TAG_DLV_CORE, &[v])).ok_or("a vault core of each step")
    };
    if let [(w, r_prev)] = steps {
        return Ok((h(TAG_ATOMIC_EXT, &[&w.vault_id, r_prev, &s.setups[0], &core, &dlv(w)?, &settlement, &s.route]), None));
    }
    let mut legs = Vec::new();
    for ((w, r_prev), setup) in steps.iter().zip(&s.setups) {
        legs.push([w.vault_id, *r_prev, *setup, dlv(w)?]);
    }
    legs.sort_unstable();
    let set = h(TAG_ROUTE_LEG_SET, &[&ENV_LEG_SET, &(legs.len() as u32).to_be_bytes(), &legs.concat().concat()]);
    Ok((h(TAG_ATOMIC_EXT_ROUTE, &[&core, &settlement, &s.route, &set]), Some(set)))
}

/// `E` of the trade's bytes, whatever its steps name.
pub fn external_commitment(preimage: &[u8], steps: &[(StepWitness, D32)]) -> Checked<D32> {
    let public = steps.iter().map(|(w, r)| step(w, r).map_err(str::to_string)).collect::<Checked<Vec<_>>>()?;
    let p = parts_of(preimage)?;
    let s = settled(p.settlement, steps, &public, &mut Refusals::default())?;
    Ok(commitment(&p, &s, steps)?.0)
}

/// The program's constants (without its placeholders) and its functions, for the node program.
pub fn parts() -> (String, String) {
    let (head, defs) = SOURCE.split_once("# ---- body ----").expect("the trade program's body");
    (format!("VS_OUT = {VS_OUT}\n{head}"), defs.to_string())
}

/// A program's source whose vault step also leaves what a trade reads (VX_*), in the cells of its output after its
/// statement's sixteen: `vs_step`'s output is then [`VS_OUT`] cells.
pub fn with_exports(source: &str) -> String {
    let patches = [
        ("    opc = HeapBuf(2)\n", "    opc = HeapBuf(4)\n".to_string()),
        ("        opc[1] = 0\n        opc[GEN] = 0\n", "        for k in unroll(0, 4):\n            opc[GEN ** k] = 0\n".to_string()),
        (
            "    opc[1] = op[1]\n    opc[GEN] = op[GEN]\n",
            "    opc[1] = op[1]\n    opc[GEN] = op[GEN]\n    \
             # The terms' token, their bytes 4 to 36.\n    \
             for c in unroll(0, 2):\n        lo = 0\n        hi = 0\n        for k in unroll(0, 16):\n            \
             lo = lo + pt[GEN ** (8 + 32 * c + k)] * GEN ** (4 * k)\n            \
             hi = hi + pt[GEN ** (24 + 32 * c + k)] * GEN ** (4 * k)\n        opc[GEN ** (2 + c)] = lo + Y_TOWER * hi\n"
                .to_string(),
        ),
        (
            "    out[GEN ** 13] = opc[GEN]\n",
            "    out[GEN ** 13] = opc[GEN]\n    \
             # ---- what a trade reads of the step ----\n    \
             out[GEN ** VX_TERM] = term\n    out[GEN ** VX_REL] = rel\n    \
             out[GEN ** VX_G] = g0\n    out[GEN ** (VX_G + 1)] = g1\n    \
             out[GEN ** VX_DEV] = dv0\n    out[GEN ** (VX_DEV + 1)] = dv1\n    \
             out[GEN ** VX_BASE] = h0\n    out[GEN ** (VX_BASE + 1)] = h1\n    \
             out[GEN ** VX_IN] = tb0 + in_is_a * (ta0 + tb0)\n    out[GEN ** (VX_IN + 1)] = tb1 + in_is_a * (ta1 + tb1)\n    \
             out[GEN ** VX_OUT] = ta0 + in_is_a * (ta0 + tb0)\n    out[GEN ** (VX_OUT + 1)] = ta1 + in_is_a * (ta1 + tb1)\n    \
             out[GEN ** VX_AIN] = amount_in\n    out[GEN ** VX_AOUT] = amount_out\n    \
             out[GEN ** VX_TA] = ta0\n    out[GEN ** (VX_TA + 1)] = ta1\n    \
             out[GEN ** VX_TB] = tb0\n    out[GEN ** (VX_TB + 1)] = tb1\n    \
             out[GEN ** VX_RA] = reserve_a\n    out[GEN ** VX_RB] = reserve_b\n    \
             out[GEN ** VX_KEY] = rel_key[0]\n    out[GEN ** (VX_KEY + 1)] = rel_key[1]\n    \
             out[GEN ** VX_NEXT] = rel_next[0]\n    out[GEN ** (VX_NEXT + 1)] = rel_next[1]\n    \
             out[GEN ** VX_TOKEN] = opc[GEN ** 2]\n    out[GEN ** (VX_TOKEN + 1)] = opc[GEN ** 3]\n"
                .to_string(),
        ),
    ];
    let mut out = source.to_string();
    for (at, with) in patches {
        assert_eq!(out.matches(at).count(), 1, "the vault step's patch point: {at:?}");
        out = out.replace(at, &with);
    }
    out
}

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

pub fn placeholders() -> BTreeMap<String, String> {
    let start = |tag: &[u8], after: &[u8]| {
        let mut s = Hash::tagged(tag);
        s.absorb(after);
        cell_list(&crate::successor_seg_program::short_stream(&s, crate::successor_stream::SLOTS))
    };
    let env = |b: &[u8; 4]| {
        let mut x = [0u8; 16];
        x[..4].copy_from_slice(b);
        literal(cell(&x))
    };
    let none: &[u8] = &[];
    BTreeMap::from(
        [
            ("TR_BCELLS", cells_for(SETTLEMENT_MAX).to_string()),
            ("TR_TCELLS", cells_for(CORE_MAX).to_string()),
            ("TR_S0", start(TAG_TRADER_CORE, none)),
            ("TR_S1", start(TAG_SETTLEMENT_CORE, none)),
            ("TR_S2", start(TAG_ATOMIC_EXT, none)),
            ("TR_S3", start(TAG_ATOMIC_EXT_ROUTE, none)),
            ("TR_S4", start(TAG_BALANCE_KEY, none)),
            ("TR_S5", start(TAG_LEAF_STATE, &ENV_BALANCE)),
            ("TR_S6", start(TAG_LEAF_STATE, &ENV_TRADER_REL_LEAF)),
            ("TR_S7", start(crate::reference::TAG_RELEASE_OP, none)),
            ("TR_ENV_CORE", env(&ENV_CORE)),
            ("TR_ENV_MUT", env(&ENV_MUT)),
            ("TR_ENV_REL", env(&ENV_REL)),
            ("TR_ENV_SWAP", env(&ENV_SWAP)),
            ("TR_ENV_CLOSE", env(&ENV_CLOSE)),
            ("TR_ENV_RELEASE", env(&ENV_RELEASE)),
            ("TR_ENV_ORIGIN", env(&ENV_ORIGIN)),
            ("TR_PATH_COUNT", env(&PATH_COUNT)),
        ]
        .map(|(k, v)| (format!("{k}_PLACEHOLDER"), v)),
    )
}
