// Shared by the conditional carry's tests (tests/sofi_carry.rs and the crate's own `sofi_carry_tests`): the rows'
// three runs over `reserve_vectors/vectors/sofi_route.bin` and the parent each carry names.
use aggregation::sofi::{Part, Proven};
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::history::{Entry, Fixed};
use vault_step::program::cells;
use vault_step::reference::{D32, h};
use vault_step::sofi_carry_program::{self as ca, Authority, Parent};
use vault_step::sofi_claim_program as cp;
use vault_step::sofi_exercise_program::{self as xp, Plan, arm};
use vault_step::sofi_setups_program::{self as sp, LegFetch, Trader};

const VECTOR: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_route.bin");
const CREATIONS: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_creation.bin");
const ESCROWS: &[u8] = include_bytes!("../../../../../reserve_vectors/vectors/sofi_creation_escrow.bin");
/// A chain node's memory, held at least about 10% under 2^19 cells.
const MEMORY_GATE: usize = (1 << 19) - (1 << 19) / 10;
/// A chain node's committed words, held at least 1.5M under 2^24.
const WORDS_GATE: usize = GATE - 1_500_000;
const STEP_BOUND: u32 = 16_830;
const GATE: usize = 1 << 24;
/// The network an authority fact names (Core's authority evidence, `AuthorityFacts::network_id`: the network's name,
/// `register::BETA_NETWORK_ID`), as V2's `authority_fact_of` names it: `facts::network(facts::NETWORK)`. A register's
/// history and the setups name the network by its pinned set (Core's claim body, `root_register_storage_set_id`).
fn authority_network() -> D32 {
    vault_step::facts::network(vault_step::facts::NETWORK)
}

type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;

fn committed_of(memory: usize, rows: [usize; 7]) -> usize {
    let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
    l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
}

fn at_bound(s: &Stats, key: &[u8; 64], m: &D32, sig: &[u8]) -> usize {
    let walk = vault_step::spx::walk(key, m, sig);
    let (mut message, mut steps, mut d15) = (walk.fors_pk, 0u32, 0u32);
    for root in &walk.roots {
        let digits = vault_step::spx::wots_digits(&message);
        steps += digits.iter().map(|d| 15 - d).sum::<u32>();
        d15 += digits.iter().filter(|&&d| d == 15).count() as u32;
        message = *root;
    }
    let mut rows = s.table_heights;
    rows[6] += (STEP_BOUND - steps) as usize;
    rows[4] += d15 as usize;
    rows[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, rows);
    rows[1] += 2 * 1088;
    jump.max(committed_of(s.memory_used, rows))
}

/// The key, signed digest and signature's first byte of the signature exercise segment `k` verifies, if any.
fn x_signature_in(e: &[u8], plan: &Plan, k: usize) -> Option<([u8; 64], D32, usize)> {
    let seg = &plan.segments[k];
    let mut s = seg.from.clone();
    for t in &seg.steps {
        if s.at == arm::F_SIGNATURE {
            return Some((s.key, s.m_f, s.p as usize));
        }
        let until = (t.arm == arm::SKIP).then_some(s.p + t.take);
        s.step(e, None, until, None)?;
    }
    None
}

/// F's signature's bytes in the claim: after F's body, its algorithm and its length.
fn f_signature(claim: &[u8]) -> &[u8] {
    let lb = u32::from_be_bytes(claim[14..18].try_into().unwrap()) as usize;
    let at = 18 + lb + 6;
    &claim[at..at + vault_step::spx::SIG_BYTES]
}

/// The trader's history over positions 1 ..= p (the claims at the setups' positions among them), the fetch the
/// validation makes under it, and the parent named by its fields: that history, leaf q's siblings and an authority
/// fact of F's key for this register.
pub fn fetch(f: &Fields, name: &str, closure: bool) -> (Trader, Vec<LegFetch>, Parent) {
    fetch_with(f, name, closure, None)
}

/// A trader whose register the economic engine proved: its network as its carries state it, the history entries of
/// its carries at positions 1 ..= p (in order), and its authority fact's fields.
#[allow(dead_code)]
pub struct RealParent {
    pub network: D32,
    pub entries: Vec<Entry>,
    pub authority: Authority,
}

/// [`fetch`], over the real register `real` when given: its network, its history and its authority, in the fixture's
/// place.
pub fn fetch_with(f: &Fields, name: &str, closure: bool, real: Option<&RealParent>) -> (Trader, Vec<LegFetch>, Parent) {
    let g = |k: String| f[format!("{name}_{k}").as_str()];
    let c = cp::resolve(g("claim".into())).expect("the row's claim is one Core accepts");
    let n = u32::from_be_bytes(g("legs".into()).try_into().expect("a u32")) as usize;
    let held: Vec<(u64, Vec<u8>)> = (0..n)
        .map(|i| (u64::from_be_bytes(g(format!("setup_pos{i}")).try_into().expect("a u64")), g(format!("setup_claim{i}")).to_vec()))
        .collect();
    let pinned = pinned_set();
    let entry = |q: u64| -> Entry {
        let (cid, root) = match held.iter().find(|(p, _)| *p == q) {
            Some((_, b)) => (h(vault_step::econ::TAG_CELL_ENTRY, &[b]), vault_step::econ::claim(b).expect("a claim").0.root),
            None => (h(b"another claim", &[&q.to_be_bytes()]), [q as u8; 32]),
        };
        Entry { network: pinned, genesis: c.genesis, device: c.device, position: q, claim: cid, root }
    };
    let mut t = Fixed::default();
    for q in 1..=c.precommit_position {
        match real {
            Some(r) => {
                let e = r.entries[(q - 1) as usize].clone();
                assert_eq!((e.position, e.genesis, e.device), (q, c.genesis, c.device), "the real register's entry at {q}");
                t.append(&e);
            }
            None => t.append(&entry(q)),
        }
    }
    let network = real.map_or(pinned, |r| r.network);
    let [z, al] = cells(&c.fulfillment_id);
    let p = Trader { network, genesis: c.genesis, device: c.device, position: c.precommit_position, key: c.key, history: t.root(), z, al };
    let legs = c
        .legs
        .iter()
        .enumerate()
        .map(|(i, l)| LegFetch {
            vault_id: l.vault_id,
            parent_root: l.parent_root,
            setup: g(format!("setup{i}")).to_vec(),
            claim: Some(held[i].1.clone()),
            siblings: t.siblings(held[i].0),
            closure,
        })
        .collect();
    let authority = if let Some(r) = real {
        r.authority.clone()
    } else { Authority {
        addr: [0xA1; 32],
        genesis: c.genesis,
        device: c.device,
        position: [0xA2; 32],
        network: authority_network(),
        key: c.key,
        root_key: [0xA3; 64],
        delegated_key: [0xA4; 64],
        dd: [0xA5; 32],
        td: [0xA6; 32],
    } };
    let parent = Parent { history: t.root(), siblings: t.siblings(c.position), authority };
    (p, legs, parent)
}

/// The owner carry's fields of a creation step that T holds besides G, D, the position and X (root_prev, root,
/// manifest, od, C, signed, successor_addr, authority_position, authority_addr, witness_addr): the routes vector's
/// vault owner has no key, so no creation step of it is proven here; these stand for the step's own values, which T
/// carries through unread and acceptance holds to the anchors of the owner carry it verifies.
pub fn creation_rest(vault: &D32) -> [D32; 10] {
    std::array::from_fn(|i| h(b"the owner carry's creation step field", &[vault, &[i as u8]]))
}

/// The creation of `row` of the creations vector (Core's head, its verdict).
pub fn creation(row: &str) -> (ca::Creation, String) {
    let f = vector_fields(CREATIONS).expect("the creations vector's fields");
    let head = f[format!("{row}_head").as_str()];
    let vault: D32 = f[format!("{row}_vault").as_str()].try_into().expect("32");
    let c = ca::Creation::of_head(head, creation_rest(&vault));
    assert_eq!(c.values(), vault_step::econ::sofi_values(head).x, "{row}: X is the read's");
    assert_eq!(c.vault_id(), vault, "{row}");
    (c, String::from_utf8_lossy(f[format!("{row}_verdict").as_str()]).into_owned())
}

/// The escrow vault's creation of `row` of the escrow creations vector (Core's head, its verdict).
pub fn escrow_creation(row: &str) -> (ca::Creation, String) {
    let f = vector_fields(ESCROWS).expect("the escrow creations vector's fields");
    let head = f[format!("{row}_head").as_str()];
    let vault: D32 = f[format!("{row}_vault").as_str()].try_into().expect("32");
    let c = ca::Creation::of_head(head, creation_rest(&vault));
    assert_eq!(c.values(), vault_step::econ::sofi_values(head).x, "{row}: X is the read's");
    assert_eq!(c.vault_id(), vault, "{row}");
    assert_eq!(f["pinned_set"], pinned_set(), "{row}: the same pinned set");
    (c, String::from_utf8_lossy(f[format!("{row}_verdict").as_str()]).into_owned())
}

/// One node of the legs' creations chain over `child`: leg `leg`'s values node, or its statement node.
pub fn chain_node(
    s: &sp::Resolved,
    v: &ca::Vaults,
    leg: usize,
    statement: bool,
    child: Proven,
) -> Result<(Proven, Stats, u128), aggregation::AggregateError> {
    let w = aggregation::sofi::CarryChainWork { setups: s, vaults: v, leg, child: 0 };
    let work = if statement { aggregation::sofi::SofiWork::CarryStatement(&w) } else { aggregation::sofi::SofiWork::CarryValues(&w) };
    let t = std::time::Instant::now();
    let (claims, proof, st) = aggregation::sofi::aggregate_sofi_work::<StableProver>(&[child], work)?;
    Ok(((claims, proof), st, t.elapsed().as_millis()))
}

/// The memory and words of a chain node, held under the gates (about 10% under 2^19 cells, 1.5M words under 2^24)
/// and reported.
pub fn chain_gate(name: &str, what: &str, st: &Stats, ms: u128) {
    eprintln!(
        "CA {name:16} {what:10}: memory={} ({:.1}% under 2^19) committed={} margin={} prove_ms={ms}",
        st.memory_used,
        100.0 * ((1usize << 19) as f64 - st.memory_used as f64) / (1usize << 19) as f64,
        st.total_committed,
        GATE - st.total_committed
    );
    assert!(st.memory_used <= MEMORY_GATE, "{name} {what}: {} memory cells, past about 10% under 2^19", st.memory_used);
    assert!(st.total_committed <= WORDS_GATE, "{name} {what}: {} words, past 1.5M under 2^24", st.total_committed);
}

/// The legs' creations chain over the setups' whole run (each leg's values node, then its statement node), each node
/// held under the gates; the last statement node.
pub fn chain(name: &str, s: &sp::Resolved, v: &ca::Vaults, setups_run: Proven) -> Proven {
    let mut at = setups_run;
    for leg in 0..v.creations.len() {
        for statement in [false, true] {
            let (p, st, ms) = chain_node(s, v, leg, statement, at).unwrap_or_else(|err| panic!("{name}: leg {leg}: {err}"));
            assert!(p.1.verify_sofi(&p.0), "{name}: leg {leg}: the chain node verifies");
            let what = format!("{} {leg}", if statement { "statement" } else { "values" });
            chain_gate(name, &what, &st, ms);
            at = p;
        }
    }
    at
}

/// The network's pinned set, as the creations vector names it.
pub fn pinned_set() -> D32 {
    vector_fields(CREATIONS).expect("the creations vector's fields")["pinned_set"].try_into().expect("32")
}

/// The legs' vaults of `c`: each leg's the creation Core accepted of its vault (the routes vector's vaults 0 and 1).
pub fn vaults(c: &cp::Resolved) -> ca::Vaults {
    let accepted = [creation("c_route0"), creation("c_route1")];
    let creations = c
        .legs
        .iter()
        .map(|l| {
            let (cr, verdict) = accepted.iter().find(|(cr, _)| cr.vault_id() == l.vault_id).expect("a creation of the leg's vault");
            assert_eq!(verdict, "accepted");
            cr.clone()
        })
        .collect();
    ca::Vaults { pinned: pinned_set(), creations }
}

/// The three whole runs of a row, each proof checked under 2^24 at the bound; the worst words.
pub fn runs(f: &Fields, name: &str) -> (cp::Resolved, xp::Resolved, sp::Resolved, Parent, [Proven; 3], usize) {
    runs_with(f, name, None)
}

/// [`runs`], the setups fetched under the real register `real` when given ([`fetch_with`]).
pub fn runs_with(f: &Fields, name: &str, real: Option<&RealParent>) -> (cp::Resolved, xp::Resolved, sp::Resolved, Parent, [Proven; 3], usize) {
    let claim = f[format!("{name}_claim").as_str()];
    let e = f[format!("{name}_exercise").as_str()];
    let mut worst = 0;
    let mut check = |what: &str, part: Part, s: &Stats, w: usize, ms: u128| {
        assert!(s.total_committed < GATE && w < GATE, "{name} {what} {part:?}: {w} committed words at the bound");
        worst = worst.max(w);
        eprintln!("CA {name:16} {what:8} {part:?}: committed={} bound={w} prove_ms={ms}", s.total_committed);
    };
    let cr = cp::resolve(claim).expect("Core accepts the row's claim");
    let (cplan, co) = aggregation::sofi::claim::<StableProver>(claim).unwrap_or_else(|err| panic!("{name}: the claim: {err}"));
    for (k, (s, ms)) in co.stats.iter().enumerate() {
        let part = co.parts[k];
        let signs = matches!(part, Part::Extends(i) | Part::Alone(i) if cplan.segments[i].steps.iter().any(|t| t.arm == cp::arm::F_SIGNATURE));
        let w = if signs { at_bound(s, &cr.key, &cr.signing_digest, f_signature(claim)) } else { s.total_committed };
        check("claim", part, s, w, *ms);
    }
    let (xr, xplan, xo) = aggregation::sofi::exercise::<StableProver>(e).unwrap_or_else(|err| panic!("{name}: the exercise: {err}"));
    for (k, (s, ms)) in xo.stats.iter().enumerate() {
        let part = xo.parts[k];
        let w = match part {
            Part::Extends(i) | Part::Alone(i) => match x_signature_in(e, &xplan, i) {
                Some((key, m, at)) => at_bound(s, &key, &m, &e[at..at + vault_step::spx::SIG_BYTES]),
                None => s.total_committed,
            },
            Part::Join(_) => s.total_committed,
        };
        check("exercise", part, s, w, *ms);
    }
    // The rows whose setups are fetched under their references (the closure carries none): m_route, k_route and the
    // release routes (`sofi_release_keyed.bin`, rows `r_…`; `sofi_release_signed.bin`, rows `s_…`).
    let (p, legs, parent) = fetch_with(f, name, !(matches!(name, "m_route" | "k_route") || name.starts_with("r_") || name.starts_with("s_")), real);
    let (sr, splan, so) = aggregation::sofi::setups::<StableProver>(&p, &legs).unwrap_or_else(|err| panic!("{name}: the setups: {err}"));
    for (k, (s, ms)) in so.stats.iter().enumerate() {
        let part = so.parts[k];
        let w = match part {
            Part::Extends(i) | Part::Alone(i) if matches!(splan.segs[i], sp::Seg::Leg(_)) => {
                let read = &sr.reads[splan.leg_of(i)];
                if read.closure {
                    s.total_committed
                } else {
                    at_bound(s, &read.body.key, &sp::signing_digest(&read.body.bytes), &read.body.signature)
                }
            }
            _ => s.total_committed,
        };
        check("setups", part, s, w, *ms);
    }
    eprintln!("CA {name:16} runs: claim {} proofs, exercise {}, setups {}", co.proofs.len(), xo.proofs.len(), so.proofs.len());
    let kids = [co.run().clone(), xo.run().clone(), so.run().clone()];
    (cr, xr, sr, parent, kids, worst)
}


/// A fixture trader's row gets no carry: its trader has no register the economic engine proves, so it has no trader's
/// parent carry, and the first leg's values node, which must verify one (`cross.rs` `XN_PARENT`, `pq_on == 1`), is
/// refused by constraint. Without that node there is no chain, so no carry.
#[allow(dead_code)]
pub fn no_carry_without_a_parent(name: &str, s: &sp::Resolved, v: &ca::Vaults, setups_run: Proven) {
    let out = chain_node(s, v, 0, false, setups_run);
    assert!(
        matches!(out, Err(aggregation::AggregateError::ProvingFailed)),
        "{name}: the first leg's values node without the trader's parent: {:?}",
        out.err()
    );
    eprintln!("CA {name:16} no carry: a fixture trader, no proven register; the first values node without the trader's parent is refused by constraint");
}

/// The first leg's values node over `setups_run` with the trader's parent carry `parent` as its second child (a
/// two-child node: the 2^20 memory bin, its words 1.5M under 2^24), reported. Call within `with_trader_parent`.
#[allow(dead_code)]
#[cfg(not(feature = "econ-unify"))]
pub fn values_over(name: &str, s: &sp::Resolved, v: &ca::Vaults, setups_run: Proven, parent: &Proven) -> Result<(Proven, Stats, u128), aggregation::AggregateError> {
    let w = aggregation::sofi::CarryChainWork { setups: s, vaults: v, leg: 0, child: 0 };
    let t = std::time::Instant::now();
    let (c, p, st) = aggregation::sofi::aggregate_sofi_work::<StableProver>(&[setups_run, parent.clone()], aggregation::sofi::SofiWork::CarryValues(&w))?;
    let ms = t.elapsed().as_millis();
    assert!(p.verify_sofi(&c), "{name}: values 0 with the parent child verifies");
    eprintln!(
        "CA {name:16} values 0+P : memory={} (under 2^20 by {}) committed={} margin={} prove_ms={ms}",
        st.memory_used,
        (1usize << 20) - st.memory_used,
        st.total_committed,
        GATE - st.total_committed
    );
    assert!(st.memory_used <= 1 << 20 && st.total_committed <= WORDS_GATE, "{name}: values 0 over the parent");
    Ok(((c, p), st, ms))
}

/// The legs' creations chain with the trader's parent carry `parent` (the first leg's values node's second child), every
/// other node under the chain's gates; the last statement node.
#[allow(dead_code)]
#[cfg(not(feature = "econ-unify"))]
pub fn chain_over(name: &str, s: &sp::Resolved, v: &ca::Vaults, setups_run: Proven, parent: &Proven) -> Proven {
    let ps = parent.0.economic.expect("the parent's statement");
    aggregation::sofi::with_trader_parent(1, ps, || {
        let mut at = values_over(name, s, v, setups_run, parent).unwrap_or_else(|e| panic!("{name}: values 0 over the parent: {e}")).0;
        for leg in 0..v.creations.len() {
            for statement in [false, true] {
                if leg == 0 && !statement {
                    continue;
                }
                let (p, st, ms) = chain_node(s, v, leg, statement, at).unwrap_or_else(|err| panic!("{name}: leg {leg}: {err}"));
                assert!(p.1.verify_sofi(&p.0), "{name}: leg {leg}: the chain node verifies");
                chain_gate(name, &format!("{} {leg}", if statement { "statement" } else { "values" }), &st, ms);
                at = p;
            }
        }
        at
    })
}

/// The routes' trader T as the trader's parent at its row `rows`' last (its carry there, in `carries`): its history
/// entries over `rows` (from t1, in order) as its carries state them, and its authority fact (`o`: a vector holding T's
/// rows). Every includer of this file has the register harness as `register`.
#[allow(dead_code)]
pub fn real_parent_of(o: &Fields, carries: &std::collections::BTreeMap<String, Proven>, rows: &[&str]) -> RealParent {
    let entries: Vec<Entry> = rows
        .iter()
        .map(|r| {
            let c = carries[*r].0.economic.expect("a carry");
            Entry { network: c.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim, root: c.root }
        })
        .collect();
    let last = rows.last().expect("a row");
    let i = register::inputs(o, last);
    let position: D32 = register::field(o, last, "authority_position").try_into().expect("32");
    let (a, _) = vault_step::econ::authority(i.authority, &i.genesis, &i.device, &position).expect("T's authority");
    let authority = Authority {
        addr: a.addr,
        genesis: i.genesis,
        device: i.device,
        position,
        network: vault_step::facts::network(&a.network),
        key: a.key,
        root_key: a.root_key,
        delegated_key: a.delegated_key,
        dd: a.delegation_sign_digest,
        td: a.transition_sign_digest,
    };
    let k = carries[*last].0.economic.expect("T's carry");
    RealParent { network: k.network, entries, authority }
}

/// The leg's T of O's creation `row` (its real step, from `o`), held to the anchors of O's carry after it.
#[allow(dead_code)]
pub fn real_creation_of(o: &Fields, carries: &std::collections::BTreeMap<String, Proven>, row: &str, head: &[u8]) -> ca::Creation {
    let i = register::inputs(o, row);
    let step = vault_step::econ::sofi_step(&i).unwrap_or_else(|e| panic!("{row}: the step: {}", e.0));
    let (m, sc) = (&step.manifest, &step.successor);
    let rest = [i.root_prev, step.witness.root, m.addr, sc.operation_digest, sc.c_dsm_plus, step.sign_digest, m.successor_addr, m.authority_position, m.authority_addr, m.witness_addr];
    let cr = ca::Creation::of_head(head, rest);
    let k = carries[row].0.economic.expect("the owner's carry");
    assert_eq!(k.anchors, cr.statement(), "{row}: T is the anchors of O's carry after the creation");
    cr
}

/// O and T of `vectors/sofi_route_trader.bin` proven by V2 (O o1..o6, T t1..t4), each step's carry by row.
#[allow(dead_code)]
pub fn route_trader_carries(o: &Fields) -> std::collections::BTreeMap<String, Proven> {
    let oc = register::carried_with(o, &["o1"], &["o1", "o2", "o3", "o4", "o5", "o6"], &[], &[]);
    let tc = register::carried_with(o, &["o1", "t1"], &["t1", "t2", "t3", "t4"], &[], &oc);
    oc.into_iter().chain(tc).collect()
}

/// T's carry at 4 (`sofi_route_trader.bin`, O and T proven by V2): the parent child a fixture trader's chain is measured
/// over. The chain's nodes do not compare the parent child with the setups' trader; the carry does, so a fixture
/// trader's route, whose trader has no register the economic engine proves, never has a carry.
#[allow(dead_code)]
pub fn measuring_parent() -> Proven {
    let o = vector_fields(include_bytes!("../../../../../reserve_vectors/vectors/sofi_route_trader.bin")).expect("the trader's vector");
    route_trader_carries(&o)["t4"].clone()
}
