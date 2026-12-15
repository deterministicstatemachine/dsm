//! SoFi trader balances (piece 7 of V3's port of `sofi::validation`, research build): Core's `trader_posts`, behind
//! `trader_post_states` and `trader_balance_changes`, over the exercise's trader balances' items and the facts that
//! supply what they do not hold.
//!
//! - [`Input`]: P's trader, the items the exercise reader streams (`sofi_exercise_program::balance_items`: the
//!   settlement's movement source, then T°'s mutation and read entries), a close's market policy fact or a release's
//!   escrow terms fact, and the trader pre-balance facts the evidence holds (mark 25, class g^3).
//! - [`rule`]: Core's verdict, per entry in T°'s order and stopping at the first Invalid: the first movement keyed to
//!   the entry (else `WriteSetNotExact`), the balance before (zero for a stated pre absent, else the pre-balance's
//!   amount when its commit is the movement's token, else `LeafPreValueMismatch`), after = before + credit - debit
//!   (`CheckedArithmetic`), its leaf value the stated post (`LeafPostValueMismatch`). An input whose verdict is not
//!   this piece's has no proof ([`Refused`]): a pre-balance fact missing, not P's trader's or keyed to no entry (piece
//!   3 and piece 4 decide the pre-balance set, `trader_pre_balances`), a market fact that does not decode or terms
//!   that do not (piece 4: `TermsAreNotAMarket`, `TermsAreNotEscrow`, the policy's or terms' decoding).
//! - The program (`guests/sofi_bal.py`, mark 29) states F_bal in one segment ([`Resolved::fact`]); [`walk`] gives its
//!   hints and its outcome is [`rule`]'s.
//!
//! What the fact's reader compares (inventory, piece 7): G, DevID with P's; the items' digest with the exercise's
//! `balances`; every digest in the facts' list a proven fact (mark 25 or 26) naming an address the closure names (a
//! pre-balance) or the vault's terms (the vault's state's slots, `VaultTerms::resolve`); the changes are what
//! acceptance installs at the realize root.
use crate::econ::{CLASS_BALANCE, TAG_BALANCE_KEY, TAG_LEAF_STATE, balance_key};
use crate::program::{cells, literal};
use crate::reference::{D32, h};
use crate::sofi_object_program as obj;
use crate::sofi_terms_program as terms;
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::stream_cells;
use crate::successor_stream::Hash;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_bal.py");

const CONSTANTS: &str = "# ======================================================================== sofi bal: constants";
const FUNCTIONS: &str = "# ======================================================================== sofi bal: functions";

/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-balance/v1";
/// The digest the one segment states it starts from.
pub const TAG_START: &[u8] = b"DSM/economic-proof/sofi-balance/start/v1";
/// The economic kind's mark.
pub const MARK: u64 = 29;
/// `MAX_CORE_ENTRIES`.
pub const MAX_ENTRIES: usize = 31;

/// Core's `Invalid` discriminants this piece reaches.
pub mod code {
    pub const WRITE_SET: u8 = 8;
    pub const LEAF_PRE: u8 = 9;
    pub const LEAF_POST: u8 = 10;
    pub const CHECKED: u8 = 23;
}

pub type Refused = &'static str;

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

fn leaf_value_stream() -> Hash {
    let mut s = Hash::tagged(TAG_LEAF_STATE);
    s.absorb(&[&CLASS_BALANCE.to_be_bytes()[..], &1u16.to_be_bytes()].concat());
    s
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("BL_START", &h(TAG_START, &[])));
    out.extend(pair("BL_KFACT", &h(TAG_FACT, &[])));
    out.extend(pair("BL_OKF", &h(obj::TAG_FACT, &[])));
    out.extend(pair("BL_TKF", &h(terms::TAG_FACT, &[])));
    out.insert("BL_BK0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_BALANCE_KEY))));
    out.insert("BL_LV0_PLACEHOLDER".into(), cell_list(&stream_cells(&leaf_value_stream())));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the exercise reader's source
/// with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::sofi_exercise_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> isa::Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi balances program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

fn int(v: u64) -> F128 {
    F128::new(v, 0)
}

fn d32(c: &[F128]) -> D32 {
    let mut d = [0u8; 32];
    d[..16].copy_from_slice(&cell_bytes(&c[0]));
    d[16..].copy_from_slice(&cell_bytes(&c[1]));
    d
}

/// The settlement's movement source, as the items carry it, with the fact a close's or a release's tokens come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Swap { token_in: D32, amount_in: u64, token_out: D32, exact_out: u64 },
    Close { vault: D32, reserve_a: u64, reserve_b: u64, market: Option<obj::Resolved> },
    Release { vault: D32, amount: u64, terms: Option<terms::Resolved> },
}

/// A mutation's (key, pre, post) or a read's (key, value, value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub read: bool,
    pub key: D32,
    pub pre: D32,
    pub post: D32,
}

/// What the program takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub genesis: D32,
    pub device: D32,
    pub source: Source,
    pub entries: Vec<Entry>,
    /// The trader pre-balance facts the reader holds (F_obj, class g^3).
    pub pre_balances: Vec<obj::Resolved>,
}

/// One balance a settlement moves: its key, its token, the amount before and after (zero is the leaf's absence).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub key: D32,
    pub token: D32,
    pub before: u64,
    pub after: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Changes(Vec<Change>),
    Invalid(u8),
}

/// `EconomicLeafState::Balance(token, amount).leaf_value()`.
pub fn balance_value(token: &D32, amount: u64) -> D32 {
    let state = [&CLASS_BALANCE.to_be_bytes()[..], &1u16.to_be_bytes(), token, &amount.to_be_bytes()].concat();
    h(TAG_LEAF_STATE, &[&state])
}

impl Input {
    /// The input of the trader balances' items `items` (as `balance_items` gives them), with the facts.
    pub fn from_items(genesis: D32, device: D32, items: &[F128], market: Option<obj::Resolved>, escrow: Option<terms::Resolved>, pre_balances: Vec<obj::Resolved>) -> Result<Input, Refused> {
        let pat = |c: &F128| c.c0;
        let (source, rest) = match items.first().map(pat) {
            Some(0) if items.len() >= 7 => (
                Source::Swap { token_in: d32(&items[1..3]), amount_in: pat(&items[3]), token_out: d32(&items[4..6]), exact_out: pat(&items[6]) },
                &items[7..],
            ),
            Some(1) if items.len() >= 5 => (Source::Close { vault: d32(&items[1..3]), reserve_a: pat(&items[3]), reserve_b: pat(&items[4]), market }, &items[5..]),
            Some(2) if items.len() >= 4 => (Source::Release { vault: d32(&items[1..3]), amount: pat(&items[3]), terms: escrow }, &items[4..]),
            _ => return Err("the items' head"),
        };
        if rest.len() % 7 != 0 {
            return Err("the items' entries");
        }
        let entries = rest.chunks(7).map(|c| Entry { read: pat(&c[0]) == 1, key: d32(&c[1..3]), pre: d32(&c[3..5]), post: d32(&c[5..7]) }).collect();
        Ok(Input { genesis, device, source, entries, pre_balances })
    }

    /// The items, each integer its cell: the program's hash input.
    pub fn items(&self) -> Vec<F128> {
        let mut out = vec![];
        match &self.source {
            Source::Swap { token_in, amount_in, token_out, exact_out } => {
                out.push(int(0));
                out.extend(cells(token_in));
                out.push(int(*amount_in));
                out.extend(cells(token_out));
                out.push(int(*exact_out));
            }
            Source::Close { vault, reserve_a, reserve_b, .. } => {
                out.push(int(1));
                out.extend(cells(vault));
                out.push(int(*reserve_a));
                out.push(int(*reserve_b));
            }
            Source::Release { vault, amount, .. } => {
                out.push(int(2));
                out.extend(cells(vault));
                out.push(int(*amount));
            }
        }
        for e in &self.entries {
            out.push(int(u64::from(e.read)));
            for d in [&e.key, &e.pre, &e.post] {
                out.extend(cells(d));
            }
        }
        out
    }

    /// The movements (token, credit, debit) in Core's order (`trader_movements`), and the fact they take: none for a
    /// swap; a close's market fact, a release's terms fact, each required to decode.
    fn movements(&self) -> Result<(Vec<(D32, u64, u64)>, Option<D32>), Refused> {
        Ok(match &self.source {
            Source::Swap { token_in, amount_in, token_out, exact_out } => (vec![(*token_out, *exact_out, 0), (*token_in, 0, *amount_in)], None),
            Source::Close { reserve_a, reserve_b, market, .. } => {
                let m = market.as_ref().ok_or("no market policy fact (Core: Missing, or piece 4's verdict)")?;
                if m.class != 0 || !m.decodes {
                    return Err("a market policy fact that is not a decoding market (piece 4's verdict)");
                }
                (vec![(m.token_a, *reserve_a, 0), (m.token_b, *reserve_b, 0)], Some(m.fact()))
            }
            Source::Release { amount, terms, .. } => {
                let t = terms.as_ref().ok_or("no escrow terms fact (Core: Missing, or piece 4's verdict)")?;
                if !t.decodes {
                    return Err("escrow terms that do not decode (piece 4's verdict)");
                }
                (vec![(t.token, *amount, 0)], Some(t.fact()))
            }
        })
    }

    /// The pre-balance fact keyed to `key`: P's trader's, its balance key `key`.
    fn pre_balance(&self, key: &D32) -> Option<&obj::Resolved> {
        self.pre_balances
            .iter()
            .find(|b| b.class == 3 && b.decodes && b.genesis == self.genesis && b.device == self.device && balance_key(&self.genesis, &self.device, &b.commit) == *key)
    }
}

/// Core's `trader_posts` over the input, and the facts it took in order. `Err`: no proof (the verdict is another
/// piece's, or a fact is missing).
pub fn rule(i: &Input) -> Result<(Outcome, Vec<D32>), Refused> {
    let (moves, terms) = i.movements()?;
    let mut facts: Vec<D32> = terms.into_iter().collect();
    let mut out = vec![];
    for e in &i.entries {
        let Some((token, credit, debit)) = moves.iter().find(|(t, ..)| balance_key(&i.genesis, &i.device, t) == e.key) else {
            return Ok((Outcome::Invalid(code::WRITE_SET), facts));
        };
        let before = if e.pre == [0; 32] {
            0
        } else {
            let b = i.pre_balance(&e.key).ok_or("no pre-balance fact keyed to the entry (piece 3 and piece 4 decide it)")?;
            facts.push(b.fact());
            if b.commit != *token {
                return Ok((Outcome::Invalid(code::LEAF_PRE), facts));
            }
            b.amount
        };
        let Some(after) = before.checked_add(*credit).and_then(|v| v.checked_sub(*debit)) else {
            return Ok((Outcome::Invalid(code::CHECKED), facts));
        };
        let value = if after == 0 { [0; 32] } else { balance_value(token, after) };
        if value != e.post {
            return Ok((Outcome::Invalid(code::LEAF_POST), facts));
        }
        out.push(Change { key: e.key, token: *token, before, after });
    }
    Ok((Outcome::Changes(out), facts))
}

/// What the program states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub genesis: D32,
    pub device: D32,
    /// The plain BLAKE3 of the items' cells: the exercise's `balances`.
    pub items: D32,
    /// The plain BLAKE3 of the facts' digests, in the order taken.
    pub facts: D32,
    pub outcome: Outcome,
}

/// The plain BLAKE3 of the cells' bytes.
pub fn cells_digest(c: &[F128]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    for x in c {
        hasher.update(&cell_bytes(x));
    }
    *hasher.finalize().as_bytes()
}

impl Resolved {
    pub fn new(i: &Input) -> Result<Resolved, Refused> {
        let (outcome, facts) = rule(i)?;
        let mut fh = blake3::Hasher::new();
        for f in &facts {
            fh.update(f);
        }
        Ok(Resolved { genesis: i.genesis, device: i.device, items: cells_digest(&i.items()), facts: *fh.finalize().as_bytes(), outcome })
    }

    /// The changes' digest: the plain BLAKE3 of each change's cells (key, token, before, after); zero when Invalid.
    pub fn changes(&self) -> D32 {
        match &self.outcome {
            Outcome::Changes(c) => {
                let cs: Vec<F128> = c.iter().flat_map(|c| [cells(&c.key).to_vec(), cells(&c.token).to_vec(), vec![int(c.before), int(c.after)]].concat()).collect();
                cells_digest(&cs)
            }
            Outcome::Invalid(_) => [0; 32],
        }
    }

    /// F_bal's 13 cells, as `bl_segment` writes them after its zero cell: the key, G, DevID, the items' digest, the
    /// facts' digest, valid (1 or 0), the reason (Core's Invalid discriminant, 0 when valid), the changes' digest.
    pub fn fact_cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        for d in [&self.genesis, &self.device, &self.items, &self.facts] {
            c.extend(cells(d));
        }
        match &self.outcome {
            Outcome::Changes(_) => c.extend([int(1), int(0)]),
            Outcome::Invalid(r) => c.extend([int(0), int(u64::from(*r))]),
        }
        c.extend(cells(&self.changes()));
        c
    }

    /// F_bal: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        cells_digest(&self.fact_cells())
    }
}

/// The digest the segment states it starts from.
pub fn start() -> D32 {
    h(TAG_START, &[])
}

/// The program's statement cells: mark 29, 0, the start digest, the fact, first and last.
pub fn statement(fact: &D32) -> [F128; 8] {
    let [a, b] = cells(&start());
    let [c, d] = cells(fact);
    [int(MARK), int(0), a, b, c, d, int(1), int(1)]
}

/// A hint the walk gives otherwise, for the tests: each names the n-th of its kind, counted over the whole walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forge {
    None,
    /// The n-th movement index (`bl_j`) one higher (zero past the last).
    Index(usize),
    /// The n-th "stated pre absent" bit flipped.
    Absent(usize),
    /// The n-th "the pre-balance's commit is the movement's token" bit flipped.
    Same(usize),
    /// The n-th "after is zero" bit flipped.
    Zero(usize),
    /// The n-th "the post is the leaf value" bit flipped.
    Post(usize),
    /// The n-th pre-balance fact's amount one higher.
    Amount(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ne,
    Absent,
    Same,
    Zero,
    Post,
}

/// The program's hints for `i`, as it pops them, `forge` applied, and Core's outcome; `Err` when [`rule`] has no
/// proof.
pub fn walk(i: &Input, forge: Forge) -> Result<(Streams, Outcome), Refused> {
    let (outcome, _) = rule(i)?;
    Ok((walk_any(i, forge, true), outcome))
}

/// The hints for `i` without [`rule`]'s refusals: with `strict` false a pre-balance fact is taken by its commit
/// alone, whoever's it is (for the tests of rows that have no proof).
pub fn walk_any(i: &Input, forge: Forge, strict: bool) -> Streams {
    let moves = i.movements().unwrap_or_default().0;
    let mut w = Streams::default();
    let mut seen = [0usize; 5];
    let (mut nj, mut np) = (0usize, 0usize);
    let mut bit = |w: &mut Streams, k: Kind, v: bool| {
        let n = seen[k as usize];
        seen[k as usize] += 1;
        let f = matches!((k, forge), (Kind::Absent, Forge::Absent(m)) | (Kind::Same, Forge::Same(m)) | (Kind::Zero, Forge::Zero(m)) | (Kind::Post, Forge::Post(m)) if m == n);
        w.push("bl_b", vec![int(u64::from(v ^ f))]);
    };
    let ne2 = |w: &mut Streams, a: &D32, b: &D32, bit: &mut dyn FnMut(&mut Streams, Kind, bool)| bit(w, Kind::Ne, a[..16] == b[..16]);
    let k = match &i.source {
        Source::Swap { .. } => 0,
        Source::Close { .. } => 1,
        Source::Release { .. } => 2,
    };
    let mut hd = vec![crate::program::gp(k)];
    hd.extend(cells(&i.genesis));
    hd.extend(cells(&i.device));
    hd.push(crate::program::gp(i.entries.len() as u64));
    w.push("bl_h", hd);
    let items = i.items();
    let head = [7, 5, 4][k as usize];
    let mut src = items[1..head].to_vec();
    src.resize(6, int(0));
    w.push("bl_src", src);
    for e in items[head..].chunks(7) {
        w.push("bl_e", e.to_vec());
    }
    match &i.source {
        Source::Close { market: Some(m), .. } => {
            let c = m.fact_cells();
            w.push("bl_mk", [&c[3..5], &c[6..10]].concat());
        }
        Source::Release { terms: Some(t), .. } => {
            let c = t.fact_cells();
            w.push("bl_tm", [&c[2..4], &c[5..]].concat());
        }
        _ => {}
    }
    for e in &i.entries {
        let j = moves.iter().position(|(t, ..)| balance_key(&i.genesis, &i.device, t) == e.key);
        let jj = j.unwrap_or(moves.len());
        let fj = if forge == Forge::Index(nj) { (jj + 1) % (moves.len() + 1) } else { jj };
        nj += 1;
        w.push("bl_j", vec![crate::program::gp(fj as u64)]);
        for (t, ..) in moves.iter().take(jj) {
            ne2(&mut w, &balance_key(&i.genesis, &i.device, t), &e.key, &mut bit);
        }
        let Some(j) = j else { break };
        let (token, credit, debit) = moves[j];
        let absent = e.pre == [0; 32];
        bit(&mut w, Kind::Absent, absent);
        let mut before = 0;
        if !absent {
            ne2(&mut w, &e.pre, &[0; 32], &mut bit);
            let found = if strict { i.pre_balance(&e.key) } else { i.pre_balances.iter().find(|b| b.class == 3 && b.commit == token) };
            let Some(b) = found else { break };
            let mut c = b.fact_cells();
            if forge == Forge::Amount(np) {
                let mut am = [0u8; 16];
                am[..8].copy_from_slice(&(b.amount.wrapping_add(1)).to_be_bytes());
                c[12] = crate::program::cell(&am);
            }
            np += 1;
            w.push("bl_p", [&c[3..5], &c[6..13]].concat());
            let same = b.commit == token;
            bit(&mut w, Kind::Same, same);
            if !same {
                ne2(&mut w, &b.commit, &token, &mut bit);
                break;
            }
            before = b.amount;
        }
        let Some(after) = before.checked_add(credit).and_then(|v| v.checked_sub(debit)) else { break };
        bit(&mut w, Kind::Zero, after == 0);
        let value = if after == 0 { [0; 32] } else { balance_value(&token, after) };
        let eq = value == e.post;
        bit(&mut w, Kind::Post, eq);
        if !eq {
            ne2(&mut w, &e.post, &value, &mut bit);
            break;
        }
    }
    w
}
