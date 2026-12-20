// Shared by the SoFi ladder's tests (vault_step's tests/sofi_ladder.rs and aggregation's `sofi_ladder_tests`): each
// ladder row's facts (`reserve_vectors/vectors/sofi_ladder.bin`, Core-built) as the pieces' references state them, in
// the order the ladder takes them, with what each fact's whole run is proven from.
#[allow(unused_imports)]
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::program::cells;
use vault_step::reference::D32;
use vault_step::sofi_bal_program as bl;
use vault_step::sofi_carry_program as ca;
use vault_step::sofi_cell_program as sc;
use vault_step::sofi_claim_program as cp;
use vault_step::sofi_exercise_program as xp;
use vault_step::sofi_ladder_program::{self as ld, Ingest};
use vault_step::sofi_object_program as obj;
use vault_step::sofi_rv_program as rv;
use vault_step::sofi_terms_program as tp;
use vault_step::sofi_tpol_program as tq;
use vault_step::sofi_verdict_program as vd;
use vault_step::sofi_val_program::{self as vp, Terms};
use vault_step::sofi_ws_program as ws;

const LADDER: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_ladder.bin");
const KEYED: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_route_keyed.bin");
const RELEASES: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_release_keyed.bin");
const OWNER_COMPUTED: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_route_owner_computed.bin");
const LADDER_SIGNED: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_ladder_signed.bin");
const RELEASES_SIGNED: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_release_signed.bin");
const OWNER_SIGNED: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_route_owner_signed.bin");
const LADDER_TRADER: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_ladder_trader.bin");
const KEYED_TRADER: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_route_keyed_trader.bin");
const RELEASES_TRADER: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_release_trader.bin");
const OWNER_TRADER_ESCROW: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_route_trader_escrow.bin");
#[allow(dead_code)]
const LADDER_TRADER_U: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_ladder_trader_u.bin");
#[allow(dead_code)]
const KEYED_TRADER_U: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_route_keyed_trader_u.bin");
const DUEL: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_duel.bin");
const DUEL_START: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_duel_start.bin");
#[allow(dead_code)]
const CELLS_TRADER: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_cell_keyed_trader.bin");
#[allow(dead_code)]
const CELLS_RELEASE_TRADER: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_cell_release_trader.bin");
#[allow(dead_code)]
const CELLS_TRADER_U: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_cell_keyed_trader_u.bin");
/// Releases by T that Core resolves Void, their cells and the signed rows' ladder inputs (`sofi_void_trader.bin`).
#[allow(dead_code)]
const VOID_TRADER: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_void_trader.bin");
#[allow(dead_code)]
const CELLS_VOID_TRADER: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_cell_void_trader.bin");
#[allow(dead_code)]
const OWNER_TRADER_U: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_route_trader_u.bin");

/// Where a row's ladder inputs, its route and its escrow vault's terms are kept.
struct Files {
    ladder: &'static [u8],
    routes: &'static [u8],
    owner: &'static [u8],
    /// The cells the row's position reads (`sofi_cell_*.bin`), for a trader whose cells Core kept.
    cells: Option<&'static [u8]>,
    /// The row whose ladder inputs (the static facts) the row takes, when they are another row's of the same route,
    /// exercise and claim (a computed release Core resolves Void: `r_a_wins`').
    ladder_as: Option<&'static str>,
}

/// What a fact's whole run is proven from: each piece's input.
#[derive(Clone)]
pub enum Src {
    Rv(rv::RvIn),
    Ws(ws::WsIn),
    /// The object read's bytes (`obj::read_bytes`).
    Obj(Vec<u8>),
    /// The token policy's bytes.
    Tp(Vec<u8>),
    Era,
    Bal(bl::Input),
    /// Signed escrow terms: the terms read's bytes (`tp::read_bytes`) and the query (the release's outcome).
    Terms(Vec<u8>, Vec<u8>),
    /// A signed escrow leg's verdict: its bytes and its verdict cell.
    Verdict(Vec<u8>, D32),
    /// The claim's bytes (F_claim).
    Claim(Vec<u8>),
}

/// One row's facts as the pieces' references state them, in the order the ladder takes them, and what each is proven
/// from.
#[derive(Clone)]
pub struct Row {
    pub claim: cp::Resolved,
    pub exercise: xp::Resolved,
    pub op: vp::Op,
    pub ev: vp::Ev,
    pub val: vp::Resolved,
    pub dc_terms: Option<tp::Resolved>,
    pub ingests: Vec<(Ingest, Src)>,
    /// What names the cells the position relies on (the computed leg's start and match ids, the signed leg's terms).
    pub needs: ld::Needs,
    /// The honest readings of every cell the position reads, each with the F_cell the cell reader states: the ladder
    /// takes them after the other facts (`Ingest::Cell`). None for a fixture trader (no cells kept).
    pub cells: Vec<(sc::Finality, sc::Reading)>,
    /// The same cells' busy readings (`busy` in the cell vector), in the same order: Core's leader holds three entries
    /// before its copy, the third a position-0 copy of the cell with a refused value. None for a fixture trader.
    pub busy: Vec<sc::Reading>,
}

impl Row {
    /// Dv: the signed terms' verdict digest when the row takes signed terms, zeros otherwise.
    /// The cells' ingests, in the order the vector keeps them.
    pub fn cell_ingests(&self) -> Vec<Ingest> {
        self.cells.iter().map(|(f, _)| Ingest::Cell(f.clone())).collect()
    }

    pub fn terms_verdict(&self) -> D32 {
        self.ingests
            .iter()
            .find_map(|(i, _)| match i {
                Ingest::Terms { f, .. } => Some(ld::verdict_digest(f)),
                _ => None,
            })
            .unwrap_or([0; 32])
    }
}

pub fn carry_of(r: &Row) -> ca::Carry {
    carry_branch(r, true)
}

/// The row's carry stating `realized` (C_q's realize root) or Void (its void root), its owed digest naming the branch.
pub fn carry_branch(r: &Row, realized: bool) -> ca::Carry {
    let (c, x) = (&r.claim, &r.exercise);
    let [z, al] = cells(&c.fulfillment_id);
    let one = F128::new(1, 0);
    let dc = r.dc_terms.as_ref().map_or([0; 32], tp::Resolved::fact);
    let p1 = r.dc_terms.as_ref().map_or(one, |t| z + ld::escrow_element(al, &c.legs[0].vault_id, t));
    let p2 = match (r.dc_terms.as_ref(), r.needs.duel, r.needs.label.as_ref()) {
        (Some(t), Some((s, m)), Some(l)) => z + ld::e64(al, &c.legs[0].vault_id, t, l, &s, &m.unwrap_or([0; 32])),
        _ => one,
    };
    ca::Carry {
        position: c.position,
        // The network's pinned set: the set every cell the row reads is routed over.
        network: r.cells.first().map_or([0; 32], |(f, _)| f.set_id),
        genesis: c.genesis,
        device: c.device,
        root_prev: c.void_root,
        root: if realized { c.realize_root } else { c.void_root },
        claim_prev: c.parent_digest,
        operation: x.exercise_id,
        witness: [0; 32],
        anchors: [0; 32],
        manifest: c.fulfillment_id,
        authority: [0; 32],
        links: ca::d32_of(p1, p2),
        anchor: ld::anchor(c, x, &dc),
        dc,
        claim: c.claim_id,
        owed: ca::owed(realized, c, x),
        verdict: r.terms_verdict(),
        history: [0; 32],
    }
}

pub fn row(name: &str) -> Row {
    // `s_…`: the releases over O's signed escrow vault o6 (`sofi_release_signed.bin`, `sofi_ladder_signed.bin`).
    let signed = name.starts_with("s_");
    let release = name.starts_with("r_");
    let files = Files {
        ladder: if signed { LADDER_SIGNED } else { LADDER },
        routes: if signed {
            RELEASES_SIGNED
        } else if release {
            RELEASES
        } else {
            KEYED
        },
        owner: if signed { OWNER_SIGNED } else { OWNER_COMPUTED },
        cells: None,
        ladder_as: None,
    };
    row_in(name, &files)
}

/// The row `name` by the routes' trader T over its real register (`sofi_ladder_trader.bin`): `k_route` and
/// `k_route_closure` of `sofi_route_keyed_trader.bin`, the releases (`r_…`, `s_…`) of `sofi_release_trader.bin` over
/// O's escrow vaults of `sofi_route_trader_escrow.bin`.
#[allow(dead_code)]
pub fn row_trader(name: &str) -> Row {
    let release = name.starts_with("r_") || name.starts_with("s_");
    row_in(
        name,
        &Files {
            ladder: LADDER_TRADER,
            routes: if release { RELEASES_TRADER } else { KEYED_TRADER },
            owner: OWNER_TRADER_ESCROW,
            cells: Some(if release { CELLS_RELEASE_TRADER } else { CELLS_TRADER }),
            ladder_as: None,
        },
    )
}

/// The row `name` by T that Core resolves Void (`sofi_void_trader.bin`): `s_a_win_void` (o8's verdict cell holding
/// the verdict on another outcome), `s_a_win_key_lost` (the attempt key holding another exercise), and the computed
/// releases `r_a_wins_match_lost` (o7's match cell holding `e_equiv_a`, b-wins) and `r_a_wins_withdrawn` (o7's start
/// cell holding the Withdraw `w_a`, void). The computed rows are `r_a_wins`' route, exercise and claim (Core's producer
/// checks it, and this checks the kept bytes), so their static facts are `r_a_wins`' ladder inputs
/// (`sofi_ladder_trader.bin`); their duel facts and cells are their own.
#[allow(dead_code)]
pub fn row_void(name: &str) -> Row {
    if name.starts_with("r_") {
        let (v, r) = (vector_fields(VOID_TRADER).expect("the Void vector"), vector_fields(RELEASES_TRADER).expect("the releases"));
        for k in ["claim", "exercise", "creation_row0", "creation_head0", "label"] {
            assert_eq!(v[format!("{name}_{k}").as_str()], r[format!("r_a_wins_{k}").as_str()], "{name}: r_a_wins' {k}");
        }
        return row_in(name, &Files { ladder: LADDER_TRADER, routes: VOID_TRADER, owner: OWNER_TRADER_ESCROW, cells: Some(CELLS_VOID_TRADER), ladder_as: Some("r_a_wins") });
    }
    row_in(name, &Files { ladder: VOID_TRADER, routes: VOID_TRADER, owner: OWNER_TRADER_ESCROW, cells: Some(CELLS_VOID_TRADER), ladder_as: None })
}

/// The row `name` by the second trader U over its real register (`sofi_ladder_trader_u.bin`): `k_route` of
/// `sofi_route_keyed_trader_u.bin`, over O's market vaults of `sofi_route_trader_u.bin`.
#[allow(dead_code)]
pub fn row_trader_u(name: &str) -> Row {
    row_in(name, &Files { ladder: LADDER_TRADER_U, routes: KEYED_TRADER_U, owner: OWNER_TRADER_U, cells: Some(CELLS_TRADER_U), ladder_as: None })
}

fn row_in(name: &str, files: &Files) -> Row {
    let signed = name.starts_with("s_");
    let release = name.starts_with("r_");
    let l = vector_fields(files.ladder).expect("the ladder vector");
    let routes = vector_fields(files.routes).expect("the route vector");
    let lname = files.ladder_as.unwrap_or(name);
    let g = |k: &str| l[format!("{lname}_{k}").as_str()];
    let era: D32 = l["era"].try_into().expect("32");
    assert_eq!(era, ld::era(), "ERA's commit is Core's");
    let claim = cp::resolve(routes[format!("{name}_claim").as_str()]).expect("Core accepts the claim");
    let e = routes[format!("{name}_exercise").as_str()];
    let exercise = xp::resolve(e).expect("the exercise reads");
    let fid = claim.fulfillment_id;
    let member = g("member") == [1];
    assert!(member && exercise.parent_in_closure, "{name}: the closure carries P's parent reference");
    let op = vp::op_of(g("in"), member).expect("the operation");
    let ev = vp::ev_of(g("ev")).expect("the evidence");
    let val = vp::walk(&op, &ev, &fid, None).1;
    assert_eq!(val.outcome, vp::Outcome::Valid, "{name}: piece 4 says Valid, as Core's validate");
    let mut ingests = vec![];
    let rin = rv::RvIn { val: Some((true, 0)), setups: Some(rv::Setups { legs: claim.legs.len() as u64, conformance_invalid: false, validation_invalid: false }), member: Some(true) };
    ingests.push((Ingest::Rv(rv::walk(&rin, &fid, None).1), Src::Rv(rin)));
    // The policy objects and pre-balances.
    let mut market_of: std::collections::BTreeMap<D32, obj::Resolved> = Default::default();
    let mut pres = vec![];
    let mut objs = vec![];
    let mut reads = vec![];
    for (k, addr, bytes) in ld::objs_of(g("objs")).expect("objs") {
        let class = [0x0007u16, 0x0009, 0x000A, 0x0061][usize::from(k)];
        let m = obj::read_bytes(class, &bytes);
        let f = obj::resolve(&m).expect("the object reads");
        reads.push(m);
        assert_eq!(f.address, addr, "{name}: the object's address");
        if f.class == 0 {
            market_of.insert(addr, f.clone());
        }
        if f.class == 3 {
            pres.push(f.clone());
        }
        objs.push(f);
    }
    // Each core's side.
    let close = matches!(op.body, vp::Body::Close { .. });
    let mut market_fact = None;
    for (x, code) in ws::sides_of(g("ws")).expect("the sides") {
        assert_eq!(code, 0, "{name}: Core's side");
        let f = ws::walk(&x, &fid, None).1;
        let escrow = x.state.slots[0] == x.state.slots[1] && x.state.slots[1] == x.state.slots[2];
        let market = (close && !escrow).then(|| {
            let m = &market_of[&x.state.slots[0]];
            market_fact = Some(m.clone());
            (m.token_a, m.token_b, objs.iter().find(|o| o.address == x.state.slots[1]).expect("the fee").fee_bps)
        });
        ingests.push((Ingest::Ws { f, k: x.core_index, escrow, market }, Src::Ws(x.clone())));
    }
    for (f, m) in objs.iter().zip(&reads) {
        let bal = f.class == 3 || (close && market_fact.as_ref() == Some(f));
        ingests.push((Ingest::Obj { f: f.clone(), bal }, Src::Obj(m.clone())));
    }
    // Each token of each vault's terms piece 4 takes.
    let tpols = ld::tpols_of(g("tpols")).expect("tpols");
    for (v, t) in &ev.terms {
        let toks = match t {
            Terms::Market { token_a, token_b, .. } => vec![*token_a, *token_b],
            Terms::Escrow { token, .. } => vec![*token],
            _ => vec![],
        };
        for tk in toks.into_iter().filter(|tk| ev.tokens.contains_key(tk)) {
            if tk == era {
                ingests.push((Ingest::Era { vault: *v }, Src::Era));
            } else {
                let bytes = &tpols.iter().find(|p| p.0 == tk).expect("the token's policy").1;
                ingests.push((Ingest::Tp { f: tq::resolve(bytes).expect("the policy parses"), vault: *v }, Src::Tp(bytes.clone())));
            }
        }
    }
    // The computed leg's terms (Dc).
    let dc_terms = release.then(|| {
        let o = vector_fields(files.owner).expect("the owner's vector");
        let label = match &op.body {
            vp::Body::Release { outcome, .. } => outcome.clone(),
            _ => unreachable!(),
        };
        let vault_row = std::str::from_utf8(routes[format!("{name}_creation_row0").as_str()]).expect("the vault's row");
        tp::resolve(&tp::read_bytes(o[format!("{vault_row}_terms").as_str()]), &label).expect("the terms read")
    });
    // The signed leg's terms (F_terms, taken by an ingest node and by F_bal).
    let signed_terms = signed.then(|| {
        let o = vector_fields(files.owner).expect("the owner's vector");
        let (vault, label) = match &op.body {
            vp::Body::Release { leg, outcome, .. } => (leg.vault, outcome.clone()),
            _ => unreachable!(),
        };
        let vault_row = std::str::from_utf8(routes[format!("{name}_creation_row0").as_str()]).expect("the vault's row");
        let m = tp::read_bytes(o[format!("{vault_row}_terms").as_str()]);
        let f = tp::resolve(&m, &label).expect("the terms read");
        ingests.push((Ingest::Terms { f: f.clone(), vault, bal: true }, Src::Terms(m, label.clone())));
        // The release's verdict at the vault's verdict cell (Core's verdict_occupying), its signatures verified.
        let bytes = routes[format!("{name}_verdict_bytes").as_str()].to_vec();
        let cell: D32 = routes[format!("{vault_row}_verdict_cell").as_str()].try_into().expect("32");
        let v = vd::resolve(&bytes, &cell).expect("Core's verdict authorizes the release");
        // On the release's outcome (`VerdictStanding::Final`), or on another (`Lost`): then held to Dv through the
        // release's outcome as F_terms holds it (its cells 10-14).
        let i = if v.outcome == label { Ingest::Verdict(v) } else { Ingest::VerdictLost { f: v, release: f.fact_cells()[10..15].to_vec() } };
        ingests.push((i, Src::Verdict(bytes, cell)));
        f
    });
    // F_claim, for F's envelope's entry id (the fulfillment cell's value).
    let cb = routes[format!("{name}_claim").as_str()].to_vec();
    ingests.push((Ingest::Claim(claim.clone()), Src::Claim(cb)));
    // F_bal.
    let pe = xp::preimage_bytes(e).expect("P(E)");
    let items = xp::balance_items_of(pe).expect("the items");
    let signed_need = signed_terms.clone();
    let escrow = dc_terms.clone().or(signed_terms);
    let input = bl::Input::from_items(claim.genesis, claim.device, &items, market_fact, escrow, pres).expect("the items");
    let (_, list) = bl::rule(&input).expect("F_bal");
    let f = bl::Resolved::new(&input).expect("F_bal");
    ingests.push((Ingest::Bal { f, list }, Src::Bal(input)));
    // The computed leg's start and match cells' entry ids: the occupants Core read there (the match's none after a
    // Withdraw).
    // The duel's label (Core's `ComputedCellRead::standing_for`: a Withdraw settles `void`, a Start lets the match cell's
    // occupant decide), from the occupants' duel facts.
    let (dv, ds) = (vector_fields(DUEL).expect("sofi_duel.bin"), vector_fields(DUEL_START).expect("sofi_duel_start.bin"));
    let occupant = |row: &[u8]| -> &[u8] {
        let row = std::str::from_utf8(row).expect("a row");
        dv.get(format!("{row}_bytes").as_str()).or_else(|| ds.get(format!("{row}_bytes").as_str())).copied().expect("a duel row")
    };
    let id = |b: &[u8]| -> D32 { vault_step::reference::h(vault_step::econ::TAG_CELL_ENTRY, &[b]) };
    let starts = release.then(|| occupant(routes[format!("{name}_start_row").as_str()]));
    let matches = release.then(|| routes.get(format!("{name}_match_row").as_str()).map(|m| occupant(m))).flatten();
    let duel = starts.map(|s| (id(s), matches.map(id)));
    let label = starts.map(|s| {
        let st = vault_step::sofi_duel_program::resolve(s).expect("the start cell's occupant");
        let mt = matches.map(|m| vault_step::sofi_duel_program::resolve(m).expect("the match cell's occupant"));
        ca::pair_label(&st, mt.as_ref()).expect("the duel decides a label").to_vec()
    });
    let needs = ld::Needs { duel, signed: signed_need, label, claim_lost: None };
    let cells = files.cells.map_or_else(Vec::new, |b| cells_of(b, name));
    let busy = files.cells.map_or_else(Vec::new, |b| busy_of(b, name));
    Row { claim, exercise, op, ev, val, dc_terms, ingests, needs, cells, busy }
}

/// The honest readings of every cell of `row` a cell vector keeps, each with the F_cell Core's reading states.
pub fn cells_of(b: &[u8], row: &str) -> Vec<(sc::Finality, sc::Reading)> {
    let f = vector_fields(b).expect("the cell vector");
    let n = u32::from_be_bytes(f[format!("{row}_cells").as_str()].try_into().expect("a count"));
    (0..n)
        .map(|c| {
            let r = sc::vector_reading(&f, &format!("{row}_c{c}"), "honest").expect("an honest reading");
            (sc::reading(&r).expect("Core reads it Final"), r)
        })
        .collect()
}

/// The busy readings of every cell of `row` a cell vector keeps.
pub fn busy_of(b: &[u8], row: &str) -> Vec<sc::Reading> {
    let f = vector_fields(b).expect("the cell vector");
    let n = u32::from_be_bytes(f[format!("{row}_cells").as_str()].try_into().expect("a count"));
    (0..n).map(|c| sc::vector_reading(&f, &format!("{row}_c{c}"), "busy").expect("a busy reading")).collect()
}

/// `b` (a busy reading) with its refused copy (the third entry before the leader's copy) replaced by another seat's
/// copy of the cell (class Tail): a busy leader owing no refusal, the leader's and later seats' ByteCommits re-rooted
/// (`sofi_cell_program::with_before`; no Core vector).
#[allow(dead_code)]
pub fn busy_unowed(b: &sc::Reading) -> sc::Reading {
    let mut before = b.leader.before.clone();
    let mut seat = sc::leader_id(b);
    seat[0] ^= 1;
    before[2] = sc::copy_bytes(&b.namespace, &b.key, b"another seat's copy", &seat, 0, None);
    sc::with_before(b, before)
}

pub fn run(r: &Row, carry: &ca::Carry) -> Result<ca::Carry, &'static str> {
    let mut s = ld::head(&ld::Head { carry, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), needs: &r.needs })?;
    for i in r.ingests.iter().map(|(i, _)| i.clone()).chain(r.cell_ingests()) {
        s = ld::apply(&s, &i)?;
    }
    ld::discharge(carry, &s)
}

/// The six rows Core realizes whose ladders discharge their carries.
pub const LADDER_ROWS: [&str; 6] = ["k_route", "k_route_closure", "r_a_wins", "r_b_wins", "r_void", "r_b_wins_x"];

/// The two rows Core realizes over O's signed escrow vault o6 (`sofi_release_signed.bin`), each discharged through the
/// ladder's signed terms arm.
pub const SIGNED_ROWS: [&str; 2] = ["s_a_win", "s_b_win"];

/// The rows Core realizes by the routes' trader T over its real register (`sofi_ladder_trader.bin`), each discharged
/// through the ladder.
#[allow(dead_code)]
pub const TRADER_ROWS: [&str; 8] = ["k_route", "k_route_closure", "r_a_wins", "r_b_wins", "r_void", "r_b_wins_x", "s_a_win", "s_b_win"];

/// The rows by T Core resolves Void whose ladders discharge their Void carries (`sofi_void_trader.bin`): a release's
/// verdict lost, signed (`s_…`) or computed (`r_…`).
#[allow(dead_code)]
pub const VOID_ROWS: [&str; 3] = ["s_a_win_void", "r_a_wins_match_lost", "r_a_wins_withdrawn"];
