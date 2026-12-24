//! Research build: resolved SoFi positions DSM Core made and judged (`research/reserve_vectors/vectors/sofi_resolved.bin`:
//! register B after its setups, `r1` a realized swap over b3's single-root claim, `r2` a realized swap over r1's
//! conditional claim, `r3` a void position over r2's, `r4` a realized escrow release over d7's single-root claim, `m1`
//! a realized route of two legs over r4's conditional claim; and `c1`, A's realized close of its market vault over
//! a7's single-root claim). The reference (`econ_resolved_program::resolved`) states what Core installs; the standalone
//! program (`guests/econ_resolved.py`, run in the interpreter) states the same carry for each kind, and refuses a
//! wrong root for the stated outcome, a wrong parent and a tampered C_q.
//!
//! The parent carry here is built from the row (its register, position, root and claim, the history of positions
//! before it): the program reads those cells of it. The node test (`aggregation/tests/sofi_resolved.rs`) proves the
//! positions over the carries the transitions' proofs state.

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use vault_step::econ_final_program::{Slot, slot, slot_digest};
use vault_step::econ_origin::Origins;
use vault_step::econ_resolved_program::{self as rv, Resolved};
use vault_step::history::{Entry, Fixed};
use vault_step::reference::h;

const RESOLVED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_resolved.bin");

include!("common/sofi_trade.rs");

type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;
type D32 = [u8; 32];

/// The vaults' creations each position here is given, as the node takes them from the creations' carries; the node tests
/// (`aggregation/tests/sofi_resolved.rs`) take the real ones.
const MADE: Origins = [[0x11; 32], [0x22; 32]];

fn fields() -> Fields {
    vault_step::econ::vector_fields(RESOLVED).expect("the resolved vector")
}

fn field(f: &Fields, row: &str, name: &str) -> &'static [u8] {
    f.get(format!("{row}_{name}").as_str()).copied().unwrap_or_else(|| panic!("no {row}_{name}"))
}

fn d32(b: &[u8]) -> D32 {
    b.try_into().expect("32 bytes")
}

/// The row's position: Realized with its trade, Void with none.
fn resolved<'a>(f: &Fields, row: &str, trade: &'a TradeRow) -> Resolved<'a> {
    Resolved {
        held: field(f, row, "held"),
        parent_envelope: f.get(format!("{row}_parent").as_str()).copied(),
        trade: (field(f, row, "outcome") == b"realized").then(|| trade.trade()),
    }
}

/// The vault steps a position's node proves.
fn steps<'a>(r: &Resolved<'a>) -> &'a [(StepWitness, D32)] {
    r.trade.map_or(&[], |t| t.steps)
}

/// The row's parent: a carry at its position before, of its register, at its root before, its claim the claim the
/// row's precommit names (the single-root parent's entry digest, or the position before's claim entry), with a
/// history of the positions before it; the parent's statement digest; the siblings of q.
struct Parent {
    slot: Slot,
    digest: D32,
    position: u64,
    siblings: Vec<D32>,
}

fn parent(f: &Fields, row: &str, claim: D32) -> Parent {
    parent_of(f, row, claim, d32(field(f, row, "device")))
}

/// [`parent`], of the register of the device `d`.
fn parent_of(f: &Fields, row: &str, claim: D32, d: D32) -> Parent {
    let network = h(b"research/sofi-resolved/network", &[f["network"]]);
    let g = d32(field(f, row, "genesis"));
    let p = u64::from_be_bytes(field(f, row, "position_prev").try_into().expect("a position"));
    let root = d32(field(f, row, "root_prev"));
    let mut history = Fixed::default();
    for k in 1..=p {
        let at = |what: &[u8]| h(b"research/sofi-resolved/history", &[what, &k.to_be_bytes()]);
        let (c, r) = if k == p { (claim, root) } else { (at(b"claim"), at(b"root")) };
        history.append(&Entry { network, genesis: g, device: d, position: k, claim: c, root: r });
    }
    let tag = |what: &[u8]| h(b"research/sofi-resolved/parent", &[what, row.as_bytes()]);
    let z = [0u8; 32];
    let slot = slot(
        3,
        p,
        &[network, g, d, tag(b"root before"), root, tag(b"claim before"), tag(b"proof before"), tag(b"operation"), z, z, z, tag(b"authority"), tag(b"parent"), tag(b"proof"), claim, z, history.root(), z],
    );
    Parent { digest: slot_digest(&slot), slot, position: p, siblings: history.siblings(p + 1) }
}

/// The resolved rows, each kind of settlement.
const ROWS: [&str; 6] = ["r1", "r2", "r3", "r4", "m1", "c1"];

/// The claim each row's parent is: a single-root parent's claim entry (r1, r4, c1), else the resolved row before's
/// claim entry.
fn parent_claim(f: &Fields, row: &str) -> D32 {
    match row {
        "r1" | "r4" | "c1" => h(vault_step::econ::TAG_CELL_ENTRY, &[field(f, row, "parent")]),
        "r2" => d32(field(f, "r1", "claim_entry")),
        "r3" => d32(field(f, "r2", "claim_entry")),
        "m1" => d32(field(f, "r4", "claim_entry")),
        other => panic!("{other}"),
    }
}

fn runs(program: &isa::Program, w: &vault_step::program::Witness, public: [F128; 2]) -> bool {
    match execute(program, w, public) {
        Ok(r) => r.unconstrained_reads.is_empty(),
        Err(e) => {
            eprintln!("TOKEN   refused at {e:?}");
            false
        }
    }
}

/// The reference states what Core installed for every row, of each kind.
#[test]
fn the_reference_resolves_each_position_as_core_does() {
    let f = fields();
    for row in ROWS {
        assert_eq!(field(&f, row, "verdict"), b"accepted", "{row}");
        let pa = parent(&f, row, parent_claim(&f, row));
        let trade = trade_row(&f, row);
        let out = rv::resolved(&resolved(&f, row, &trade), &pa.slot, pa.position).unwrap_or_else(|e| panic!("{row}: {e}"));
        assert_eq!(out.root, d32(field(&f, row, "root")), "{row}: the root Core installs");
        assert_eq!(out.claim, d32(field(&f, row, "claim_entry")), "{row}: C_q's entry");
    }
    // Wrong parents: r2's C_q over a parent whose claim is not r1's, r1's over a parent whose claim is not b3's.
    for (row, claim) in [("r2", d32(field(&f, "r2", "claim_entry"))), ("r1", d32(field(&f, "r1", "claim_entry")))] {
        let pa = parent(&f, row, claim);
        let trade = trade_row(&f, row);
        assert!(rv::resolved(&resolved(&f, row, &trade), &pa.slot, pa.position).is_err(), "{row} over another parent");
    }
}

/// C_q with one byte of P's realize root flipped: P is no longer the precommit F names.
fn tampered(held: &[u8]) -> Vec<u8> {
    let (_, p) = rv::parts_of(held).expect("C_q's parts");
    let at = held.len() - p.len() + p.windows(32).position(|w| w == rv::precommit(p).expect("P").realize_root).expect("P's realize root");
    let mut out = held.to_vec();
    out[at] ^= 1;
    out
}

/// The program states the reference's carry for each row, of each kind, and refuses: a carry naming another root for
/// the stated outcome (Realized the parent's, Void a moved one), a position over another parent, a tampered C_q.
#[test]
fn the_program_states_each_resolved_position_and_refuses_the_rest() {
    let f = fields();
    let program = rv::program();
    for row in ROWS {
        let trade = trade_row(&f, row);
        let r = resolved(&f, row, &trade);
        let vs = steps(&r);
        let pa = parent(&f, row, parent_claim(&f, row));
        let (streams, stated) = rv::hints(&r, &pa.slot, &pa.digest, pa.position, &pa.siblings, &MADE).unwrap_or_else(|e| panic!("{row}: {e}"));
        let (w, public) = rv::standalone(vs, streams.clone(), &stated, &pa.slot, &pa.digest, &MADE);
        assert_eq!(rv::step_of(&stated.carry), stated.step, "{row}: the step from its carry");
        let t = std::time::Instant::now();
        let ran = execute(&program, &w, public);
        match &ran {
            Ok(res) => eprintln!(
                "TOKEN {row} ({}): the program states the carry, {} cycles, {} cells, C_q {} bytes ({} ms, {} unconstrained reads)",
                std::str::from_utf8(field(&f, row, "settlement_kind")).expect("words"),
                res.cycles,
                res.mem_used,
                r.held.len(),
                t.elapsed().as_millis(),
                res.unconstrained_reads.len()
            ),
            Err(e) => panic!("{row}: the program refuses an accepted position: {e:?}"),
        }
        assert!(runs(&program, &w, public), "{row}");
        // Other creations than its vaults': a realized position naming another, or none, and a void one naming any.
        let created = r.trade.map(|_| &MADE);
        let others: &[Option<&Origins>] = if created.is_some() { &[None, Some(&[[0x33; 32], MADE[1]])] } else { &[Some(&MADE)] };
        for other in others {
            let forged = rv::stated(&pa.slot, &pa.digest, pa.position, &stated.outcome, &pa.siblings, *other);
            let (w, public) = rv::standalone(vs, streams.clone(), &forged, &pa.slot, &pa.digest, &MADE);
            assert!(!runs(&program, &w, public), "{row}: a carry naming other creations");
        }
        // Another root for the stated outcome: Realized stating the parent's, Void stating the realized one's.
        let other = if r.trade.is_some() { d32(field(&f, row, "root_prev")) } else { d32(field(&f, "r2", "root")) };
        let wrong = rv::Outcome { root: if other == stated.outcome.root { [7; 32] } else { other }, ..stated.outcome };
        let forged = rv::stated(&pa.slot, &pa.digest, pa.position, &wrong, &pa.siblings, created);
        let (w2, public2) = rv::standalone(vs, streams.clone(), &forged, &pa.slot, &pa.digest, &MADE);
        assert!(!runs(&program, &w2, public2), "{row}: a carry naming another root");
        // Another parent: the same streams over a parent carry whose claim is another.
        let other_parent = parent(&f, row, h(b"research/sofi-resolved/another", &[row.as_bytes()]));
        let moved = rv::stated(&other_parent.slot, &other_parent.digest, pa.position, &stated.outcome, &other_parent.siblings, created);
        let (w3, public3) = rv::standalone(vs, streams.clone(), &moved, &other_parent.slot, &other_parent.digest, &MADE);
        assert!(!runs(&program, &w3, public3), "{row}: over another parent");
        // A tampered C_q: the reference refuses it, and the program refuses it sent in the accepted position's place.
        let bent = tampered(r.held);
        let bent_r = Resolved { held: &bent, ..r };
        assert!(rv::resolved(&bent_r, &pa.slot, pa.position).is_err(), "{row}: the reference takes a tampered C_q");
        let (bent_streams, _) = rv::hints(&r, &pa.slot, &pa.digest, pa.position, &pa.siblings, &MADE).expect("streams");
        let bent_streams: Vec<_> = bent_streams
            .into_iter()
            .map(|(n, v)| if n == "rv_held" { (n, vec![held_cells(&bent, &v[0])]) } else { (n, v) })
            .collect();
        let (w4, public4) = rv::standalone(vs, bent_streams, &stated, &pa.slot, &pa.digest, &MADE);
        assert!(!runs(&program, &w4, public4), "{row}: a tampered C_q");
    }
}

/// `held`'s bytes as the program's cells, as long as `like`.
fn held_cells(held: &[u8], like: &[F128]) -> Vec<F128> {
    let mut out = vec![F128::new(0, 0)];
    out.extend(held.chunks(16).map(|c| {
        let mut x = [0u8; 16];
        x[..c.len()].copy_from_slice(c);
        vault_step::program::cell(&x)
    }));
    out.resize(like.len(), F128::new(0, 0));
    out
}

// ── Trades that never could be ──────────────────────────────────────────────

/// A trade as a dishonest prover would send it: its own bytes, vault steps and balances. [`Forged::seal`] gives it an
/// `E`, a `P` and an `F` that agree with them, as its trader would sign, so what refuses it is the rule it breaks.
struct Forged {
    preimage: Vec<u8>,
    steps: Vec<(StepWitness, D32)>,
    balances: Vec<(D32, u64)>,
    held: Vec<u8>,
    device: D32,
    /// The device `P` names.
    device_in_precommit: D32,
    genesis: D32,
}

const SETTLEMENT: usize = 4;
const MORE: u64 = 1_000_000_000;

impl Forged {
    fn of(f: &Fields, row: &str) -> Self {
        let t = trade_row(f, row);
        Self {
            preimage: t.preimage.to_vec(),
            steps: t.steps,
            balances: t.balances,
            held: field(f, row, "held").to_vec(),
            device: d32(field(f, row, "device")),
            device_in_precommit: d32(field(f, row, "device")),
            genesis: d32(field(f, row, "genesis")),
        }
    }

    fn u64_in_settlement(&mut self, at: usize, v: u64) {
        self.preimage[SETTLEMENT + at..SETTLEMENT + at + 8].copy_from_slice(&v.to_be_bytes());
    }

    /// Where `T°` starts.
    fn core(&self) -> usize {
        let head = [&[0x00, 0x51, 0, 1][..], &self.genesis].concat();
        self.preimage.windows(36).position(|w| w == head).expect("T°")
    }

    fn balance(&mut self, token: &D32) -> &mut u64 {
        &mut self.balances.iter_mut().find(|(t, _)| t == token).expect("a token the trade moves").1
    }

    /// `T°`'s entry of `token` set to these balances before and after.
    fn entry(&mut self, token: &D32, before: u64, after: u64) {
        let key = vault_step::econ::balance_key(&self.genesis, &self.device, token);
        let at = self.preimage.windows(36).position(|w| w[..4] == [0x00, 0x4E, 0, 1] && w[4..] == key).expect("the token's entry") + 36;
        let value = |n: u64| if n == 0 { [0; 32] } else { vault_step::econ_trade_program::balance_value(token, n) };
        self.preimage[at..at + 32].copy_from_slice(&value(before));
        self.preimage[at + 32..at + 64].copy_from_slice(&value(after));
    }

    /// `B°`'s digest of `T°`, `E` over the bytes as they now are, the steps of that `E`, and `C_q` whose `P` names that
    /// `E` and `root` (the one the trade gives, with none) and whose `F` names that `P`.
    fn seal(&mut self, at: &vault_step::econ_trade_program::Place, root: Option<D32>) {
        use vault_step::econ_trade_program as tr;
        let core = self.core();
        // `T°` ends where the count of the vault cores is: its entries are as the row's, whose length nothing here changes.
        let n = u32::from_be_bytes(self.preimage[core + 108..core + 112].try_into().expect("4 bytes")) as usize;
        let mut end = core + 112;
        for _ in 0..n {
            end += if self.preimage[end + 1] == 0x4E { 104 } else { 136 } + 8192;
        }
        let digest = h(tr::TAG_TRADER_CORE, &[&self.preimage[core..end]]);
        let hops = u32::from_be_bytes(self.preimage[SETTLEMENT + 84..SETTLEMENT + 88].try_into().expect("4 bytes")) as usize;
        let named = SETTLEMENT + 88 + 176 * hops;
        self.preimage[named..named + 32].copy_from_slice(&digest);
        let e = tr::external_commitment(&self.preimage, &self.steps).expect("the trade's E");
        for (w, _) in &mut self.steps {
            w.external_commitment = e;
        }
        let trade = tr::Trade { preimage: &self.preimage, steps: &self.steps, balances: &self.balances };
        let given = tr::trade(&trade, at, &e, &mut tr::Refusals::default()).expect("a trade that parses").0;
        let (_, p) = rv::parts_of(&self.held).expect("C_q's parts");
        let (from, xe) = (self.held.len() - p.len(), if rv::precommit(p).expect("P").conditional { 144 } else { 112 });
        let legs = u32::from_be_bytes(p[xe + 32..xe + 36].try_into().expect("4 bytes")) as usize;
        let xz = xe + 36 + 96 * legs;
        self.held[from + 36..from + 68].copy_from_slice(&self.device_in_precommit);
        self.held[from + xe..from + xe + 32].copy_from_slice(&e);
        self.held[from + xz..from + xz + 32].copy_from_slice(&root.unwrap_or(given));
        let id = h(rv::TAG_PRECOMMIT_ID, &[&self.held[from..]]);
        self.held[22..54].copy_from_slice(&id);
    }
}

/// A trade the trader could not make, or whose result is not what the trade gives, is refused by the program itself, for
/// the rule it breaks and no other: its `E`, `P` and `F` agree with it, and the position it states is the one its `P`
/// names.
#[test]
fn a_trade_that_never_could_be_has_no_position() {
    let f = fields();
    let program = rv::program();
    let place = |row: &str, device: D32| vault_step::econ_trade_program::Place {
        genesis: d32(field(&f, row, "genesis")),
        device,
        root: d32(field(&f, row, "root_prev")),
        position: u64::from_be_bytes(field(&f, row, "position_prev").try_into().expect("a position")) + 1,
    };
    let hop = |t: &Forged| t.steps[0].0.hop;
    let tokens = |t: &Forged| {
        let w = &t.steps[0].0;
        if w.hop.in_is_a { (w.token_a, w.token_b) } else { (w.token_b, w.token_a) }
    };
    type Edit<'a> = Box<dyn Fn(&mut Forged) -> Option<D32> + 'a>;
    let cases: Vec<(&str, &str, Edit<'_>, &[&str])> = vec![
        ("the trade as it was", "r1", Box::new(|_| None), &[]),
        (
            "a balance before the trader never had",
            "r1",
            Box::new(|t| {
                let ((token, _), paid) = (tokens(t), hop(t).amount_in);
                *t.balance(&token) += MORE;
                let before = *t.balance(&token);
                t.entry(&token, before, before - paid);
                None
            }),
            // Its own path does not reach the root before, nor do the entries' paths meet in one tree.
            &["each entry in the root before", "InconsistentPath"],
        ),
        (
            "more than the trader held, at the vault's own price",
            "r1",
            Box::new(|t| {
                let (paid_in, paid_out) = tokens(t);
                let amount_in = *t.balance(&paid_in) + 1;
                let w = &t.steps[0].0;
                let (into, from) = if w.hop.in_is_a { (w.state.reserve_a, w.state.reserve_b) } else { (w.state.reserve_b, w.state.reserve_a) };
                let amount_out = vault_step::reference::constant_product_output(amount_in, into, from, w.fee_bps).expect("the vault's price");
                (t.steps[0].0.hop.amount_in, t.steps[0].0.hop.amount_out) = (amount_in, amount_out);
                for (at, v) in [(36, amount_in), (76, amount_out), (88 + 128, amount_in), (88 + 168, amount_out)] {
                    t.u64_in_settlement(at, v);
                }
                let (held_in, held_out) = (*t.balance(&paid_in), *t.balance(&paid_out));
                t.entry(&paid_in, held_in, held_in.wrapping_sub(amount_in));
                t.entry(&paid_out, held_out, held_out + amount_out);
                None
            }),
            &["a balance out of range"],
        ),
        (
            "a debit the trader did not take",
            "r1",
            Box::new(|t| {
                let (token, _) = tokens(t);
                let before = *t.balance(&token);
                t.entry(&token, before, before);
                None
            }),
            &["the value after the movement's"],
        ),
        (
            "a credit above what the vault paid",
            "r1",
            Box::new(|t| {
                let ((_, token), got) = (tokens(t), hop(t).amount_out);
                let before = *t.balance(&token);
                t.entry(&token, before, before + got + MORE);
                None
            }),
            &["the value after the movement's"],
        ),
        (
            "a settlement the vault did not make",
            "r1",
            Box::new(|t| {
                let ((_, token), got) = (tokens(t), hop(t).amount_out + MORE);
                t.u64_in_settlement(76, got);
                t.u64_in_settlement(88 + 168, got);
                let before = *t.balance(&token);
                t.entry(&token, before, before + got);
                None
            }),
            &["a hop's tokens and amounts its step's"],
        ),
        ("a root the trade does not give", "r1", Box::new(|_| Some([9; 32])), &["P's realize root the trade's"]),
        (
            "a trade of another position",
            "r1",
            Box::new(|t| {
                let at = t.core() + 68;
                t.preimage[at + 7] ^= 1;
                None
            }),
            &["T° at q"],
        ),
    ];
    let mut wrong = Vec::new();
    for (what, row, edit, refusals) in &cases {
        let pa = parent(&f, row, parent_claim(&f, row));
        let mut t = Forged::of(&f, row);
        let root = edit(&mut t);
        t.seal(&place(row, t.device), root);
        wrong.extend(sent(&program, what, &t, &pa, f.get(format!("{row}_parent").as_str()).copied(), refusals));
    }
    // Another trader's trade: B's whole trade, its bytes and vault steps, under a `P` and a parent of another device.
    let mut t = Forged::of(&f, "r1");
    let own = parent(&f, "r1", parent_claim(&f, "r1"));
    let r = resolved_of(&t, f.get("r1_parent").copied());
    let (streams, _) = rv::hints(&r, &own.slot, &own.digest, own.position, &own.siblings, &MADE).expect("B's own position");
    let other = h(b"research/sofi-resolved/another device", &[]);
    let pa = parent_of(&f, "r1", parent_claim(&f, "r1"), other);
    let root = d32(field(&f, "r1", "root"));
    let as_b = place("r1", t.device);
    t.device_in_precommit = other;
    t.seal(&as_b, Some(root));
    let r = resolved_of(&t, f.get("r1_parent").copied());
    assert!(rv::resolved(&r, &pa.slot, pa.position).is_err(), "the reference takes another trader's trade");
    let streams = streams.into_iter().map(|(n, v)| if n == "rv_held" { (n, vec![held_cells(&t.held, &v[0])]) } else { (n, v) }).collect();
    let outcome = rv::Outcome { root, claim: h(vault_step::econ::TAG_CELL_ENTRY, &[&t.held]), external_commitment: t.steps[0].0.external_commitment };
    let stated = rv::stated(&pa.slot, &pa.digest, pa.position, &outcome, &pa.siblings, Some(&MADE));
    let (w, public) = rv::standalone(&t.steps, streams, &stated, &pa.slot, &pa.digest, &MADE);
    match execute(&program, &w, public) {
        Ok(_) => wrong.push("another trader's trade: the program takes it".into()),
        Err(e) => eprintln!("TOKEN another trader's trade: refused at {}", e.site),
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn resolved_of<'a>(t: &'a Forged, envelope: Option<&'a [u8]>) -> Resolved<'a> {
    let trade = vault_step::econ_trade_program::Trade { preimage: &t.preimage, steps: &t.steps, balances: &t.balances };
    Resolved { held: &t.held, parent_envelope: envelope, trade: Some(trade) }
}

/// The forged trade sent to the program; what is not as `refusals` says: the reference's refusals are exactly those, and
/// the program takes it when there are none and refuses it when there is one.
fn sent(program: &isa::Program, what: &str, t: &Forged, pa: &Parent, envelope: Option<&[u8]>, refusals: &[&str]) -> Option<String> {
    let r = resolved_of(t, envelope);
    let (streams, stated, mut no) = match rv::hints_of_refused(&r, &pa.slot, &pa.digest, pa.position, &pa.siblings, &MADE) {
        Ok(x) => x,
        Err(why) => return Some(format!("{what}: no streams: {why}")),
    };
    no.0.dedup();
    if no.0 != refusals {
        return Some(format!("{what}: the reference refuses {:?}, not {refusals:?}", no.0));
    }
    let (w, public) = rv::standalone(&t.steps, streams, &stated, &pa.slot, &pa.digest, &MADE);
    match execute(program, &w, public) {
        Ok(ran) if refusals.is_empty() && ran.unconstrained_reads.is_empty() => {
            eprintln!("TOKEN {what}: taken");
            None
        }
        Err(e) if !refusals.is_empty() => {
            eprintln!("TOKEN {what}: refused at {}", e.site);
            None
        }
        Ok(_) => Some(format!("{what}: the program takes it")),
        Err(e) => Some(format!("{what}: the program refuses it: {e:?}")),
    }
}

/// A realized root has no position without the trade's vault steps, all of them: with none proven the position is Void,
/// and a route proven without one of its legs is refused.
#[test]
fn a_realized_root_needs_its_vault_steps() {
    let f = fields();
    let program = rv::program();
    for row in ["r1", "r4", "m1", "c1"] {
        let pa = parent(&f, row, parent_claim(&f, row));
        let r = Resolved { held: field(&f, row, "held"), parent_envelope: f.get(format!("{row}_parent").as_str()).copied(), trade: None };
        let (streams, void) = rv::hints(&r, &pa.slot, &pa.digest, pa.position, &pa.siblings, &MADE).expect("the void position");
        assert_eq!(void.outcome.root, d32(field(&f, row, "root_prev")), "{row}: a void position keeps the parent's root");
        let claimed = rv::Outcome { root: d32(field(&f, row, "root")), ..void.outcome };
        let stated = rv::stated(&pa.slot, &pa.digest, pa.position, &claimed, &pa.siblings, Some(&MADE));
        let (w, public) = rv::standalone(&[], streams, &stated, &pa.slot, &pa.digest, &MADE);
        assert!(!runs(&program, &w, public), "{row}: a realized root with no vault step");
    }
    let mut t = Forged::of(&f, "m1");
    t.steps.pop();
    let pa = parent(&f, "m1", parent_claim(&f, "m1"));
    assert!(rv::resolved(&resolved_of(&t, None), &pa.slot, pa.position).is_err(), "a route without a leg");
}
