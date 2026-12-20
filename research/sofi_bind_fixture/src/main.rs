//! The values Core's `payer_carry::bind_to_conditional` tests are written over (feat/mandatory-proof-acceptance,
//! `dsm/src/economic/payer_carry.rs`, `conditional_tests`), regenerated from the Core-built vectors through the third
//! program's Rust reference. Run from this directory:
//!
//! ```text
//! cargo run -- ../reserve_vectors/vectors > fixture.txt
//! ```
//!
//! Per row it prints, as Rust, what the conditional carry states (`sofi_carry_program::statement`'s fields the binding
//! reads) and what Core read or computed when it resolved the position:
//! - `C_q` from the 0x007A claim, its cell-entry id, the root Core selected (`realized`: the realize root; `s_void`: the
//!   vector's root after, C_q's void root);
//! - the exercise's cell-entry id (cell 16), held equal to the exercise program's `exercise_id`;
//! - P's parent digest (cell 12) and the parent claim in the exercise's closure (its envelope digest is the digest; its
//!   cell-entry id is what the parent's V2 carry names at cell 30), the parent's history and authority (cells 20, 24)
//!   as V3's own carry tests build them (aggregation `tests/common/sofi_carry_rows.rs::fetch`);
//! - W (cell 18): the pinned set and each leg's T, the real creation step statement of the owner's vault (o6 of
//!   `sofi_route_owner_computed.bin` or `sofi_route_owner_signed.bin`), and W itself, held equal to the plain BLAKE3 of
//!   those bytes; `s_void`'s vault has no creation in the vectors, so its T is a stand-in (as V3's tests'
//!   `creation_rest` is);
//! - a computed leg's terms element inputs (token, K_match, the outcome's recipient) and E64's (K_start, the start's
//!   and the match's entry ids), and both link products (cells 26, 27);
//! - a signed leg's K_verdict, the verdict's entry id and F_terms' digest, and Dv (the carry's cells 36-37,
//!   `sofi_ladder_program::verdict_digest`), held equal to the plain BLAKE3 of its nine cells' bytes from K_verdict and
//!   the queried label (Core's formula).
//!
//! Every value is asserted against Core's verdict in the vector or against the reference before it is printed.
use std::collections::BTreeMap;
use vault_step::econ::{self, StepInputs, TAG_CELL_ENTRY, TAG_ROOT_CLAIM_ENVELOPE};
use vault_step::history::{Entry, Fixed};
use vault_step::program::cells;
use vault_step::reference::{h, D32};
use vault_step::sofi_carry_program::{self as ca, Authority};
use vault_step::sofi_claim_program as claim;
use vault_step::sofi_duel_program as dp;
use vault_step::sofi_exercise_program as xp;
use vault_step::sofi_terms_program as tp;

type Fields = BTreeMap<String, Vec<u8>>;

/// The network an authority fact names, as V3's carry tests name it (aggregation `sofi_carry_rows.rs`): the network's
/// name digest, V2's `authority_fact_of` and Core's `AuthorityFacts::network_id`. The history names the network by the
/// pinned set (Core's claim body, `root_register_storage_set_id`).
fn authority_network() -> D32 {
    vault_step::facts::network(vault_step::facts::NETWORK)
}

fn fields(b: &[u8]) -> Fields {
    econ::vector_fields(b)
        .expect("a vector")
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_vec()))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn d32(b: &[u8]) -> D32 {
    b.try_into().expect("32 bytes")
}

/// The owner's creation step statement T for `row` of an owner vector, as the creation step states it
/// (`econ_sofi_program::sofi_statement`), and the creation `of_head` builds with it.
fn real_creation(o: &Fields, row: &str, head: &[u8]) -> ca::Creation {
    let g = |k: &str| o[&format!("{row}_{k}")].as_slice();
    let i = StepInputs {
        network: &o["network"],
        storage_set_id: d32(&o["storage_set_id"]),
        genesis: d32(g("genesis")),
        device: d32(g("device")),
        position_prev: u64::from_be_bytes(g("position_prev").try_into().expect("8")),
        root_prev: d32(g("root_prev")),
        claim: g("claim"),
        manifest: g("manifest"),
        witness: g("witness"),
        successor: g("successor"),
        authority: g("authority"),
    };
    let step = econ::sofi_step(&i).unwrap_or_else(|e| panic!("{row}: the step: {}", e.0));
    let (m, sc) = (&step.manifest, &step.successor);
    let rest = [
        i.root_prev,
        step.witness.root,
        m.addr,
        sc.operation_digest,
        sc.c_dsm_plus,
        step.sign_digest,
        m.successor_addr,
        m.authority_position,
        m.authority_addr,
        m.witness_addr,
    ];
    let cr = ca::Creation::of_head(head, rest);
    assert_eq!(cr.values(), step.step_values, "{row}: X is the step's");
    assert_eq!(cr.statement(), vault_step::econ_sofi_program::sofi_statement(&step, &i.root_prev), "{row}: T is the step's");
    assert_eq!(ca::check_creation(&cr, &i.storage_set_id), Ok(()), "{row}");
    cr
}

/// The parent's history root and authority fact as V3's carry tests build them (`sofi_carry_rows::fetch`): the
/// history of positions 1 ..= p, the setups' claims at their positions and another claim elsewhere.
fn parent_of(f: &Fields, name: &str, c: &claim::Resolved, pinned: &D32) -> (D32, D32) {
    let n = f.get(&format!("{name}_legs")).map_or(0, |b| u32::from_be_bytes(b[..].try_into().expect("4")) as usize);
    let held: Vec<(u64, Vec<u8>)> = (0..n)
        .filter_map(|i| {
            let pos = f.get(&format!("{name}_setup_pos{i}"))?;
            Some((u64::from_be_bytes(pos[..].try_into().expect("8")), f[&format!("{name}_setup_claim{i}")].clone()))
        })
        .collect();
    let entry = |q: u64| -> Entry {
        let (cid, root) = match held.iter().find(|(p, _)| *p == q) {
            Some((_, b)) => (h(TAG_CELL_ENTRY, &[b]), econ::claim(b).expect("a claim").0.root),
            None => (h(b"another claim", &[&q.to_be_bytes()]), [q as u8; 32]),
        };
        Entry { network: *pinned, genesis: c.genesis, device: c.device, position: q, claim: cid, root }
    };
    let mut t = Fixed::default();
    for q in 1..=c.precommit_position {
        t.append(&entry(q));
    }
    let authority = Authority {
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
    };
    (t.root(), authority.fact())
}

enum Leg {
    Computed { label: &'static [u8], start: dp::Resolved, matched: Option<dp::Resolved>, terms: tp::Resolved, k_match: D32 },
    Signed { label: Vec<u8>, k_verdict: D32, verdict_entry: D32, terms: tp::Resolved },
    /// `s_void`: a swap, no escrow leg.
    None,
}

fn main() {
    let dir = std::env::args().nth(1).expect("the vectors' directory");
    let read = |n: &str| fields(&std::fs::read(format!("{dir}/{n}")).unwrap_or_else(|e| panic!("{n}: {e}")));
    let keyed = read("sofi_release_keyed.bin");
    let signed = read("sofi_release_signed.bin");
    let resolution = read("sofi_resolution.bin");
    let o_computed = read("sofi_route_owner_computed.bin");
    let o_signed = read("sofi_route_owner_signed.bin");
    let duel = read("sofi_duel.bin");
    let start = read("sofi_duel_start.bin");
    let occupant = |row: &str| duel.get(&format!("{row}_bytes")).or_else(|| start.get(&format!("{row}_bytes"))).expect("the occupant").clone();
    assert_eq!(o_computed["storage_set_id"], o_signed["storage_set_id"], "one pinned set");
    let pinned = d32(&o_computed["storage_set_id"]);
    println!("// Regenerated by research/sofi_bind_fixture (cargo run -- ../reserve_vectors/vectors).");
    println!("const PINNED: &str = \"{}\";", hex(&pinned));
    println!("const O6_COMPUTED_TERMS: &str = \"{}\";", hex(&o_computed["o6_terms"]));
    println!("const O6_SIGNED_TERMS: &str = \"{}\";", hex(&o_signed["o6_terms"]));
    println!("const ROWS: [Row; 7] = [");
    for name in ["r_a_wins", "r_b_wins", "r_void", "r_b_wins_x", "s_a_win", "s_b_win", "s_void"] {
        let f = if name.starts_with("r_") {
            &keyed
        } else if name == "s_void" {
            &resolution
        } else {
            &signed
        };
        let g = |k: &str| f[&format!("{name}_{k}")].clone();
        let cr = claim::resolve(&g("claim")).expect("the claim");
        let (verdict, selected) = if name == "s_void" {
            assert_eq!(g("verdict"), b"void");
            assert_eq!(d32(&g("root_after")), cr.void_root, "{name}: Core's root after is C_q's void root");
            (false, cr.void_root)
        } else {
            assert_eq!(g("verdict"), b"realized", "{name}");
            (true, cr.realize_root)
        };
        // The exercise and its cell-entry id.
        let exercise = g("exercise");
        let xr = xp::resolve(&exercise).unwrap_or_else(|why| panic!("{name}: the exercise: {why}"));
        assert_eq!(xr.exercise_id, h(TAG_CELL_ENTRY, &[&exercise]), "{name}: cell 16 is the exercise's cell-entry id");
        // P's parent: the closure's single-root claim whose envelope digest P names.
        assert!(!cr.parent_conditional, "{name}: a single-root parent");
        let closure = xp::closure_objects(&exercise).expect("the closure");
        let parent_claim = closure
            .iter()
            .find(|o| h(TAG_ROOT_CLAIM_ENVELOPE, &[o]) == cr.parent_digest)
            .unwrap_or_else(|| panic!("{name}: the parent claim P names is in the closure"));
        let (history, authority) = parent_of(f, name, &cr, &pinned);
        // The legs, W and the links.
        let vault = d32(f.get(&format!("{name}_vault0")).or_else(|| f.get(&format!("{name}_vault_id"))).expect("the leg's vault"));
        let (creation, leg) = if name.starts_with("r_") {
            let label: &'static [u8] = match g("label").as_slice() {
                b"a-wins" => ca::LABEL_A,
                b"b-wins" => ca::LABEL_B,
                b"void" => ca::LABEL_VOID,
                _ => panic!(),
            };
            let vault_row = String::from_utf8(g("creation_row0")).unwrap();
            assert_eq!(vault_row, "o6");
            let st_bytes = occupant(std::str::from_utf8(&g("start_row")).unwrap());
            let m_bytes = f.get(&format!("{name}_match_row")).map(|m| occupant(std::str::from_utf8(m).unwrap()));
            let sres = dp::resolve(&st_bytes).expect("the start");
            let mres = m_bytes.as_ref().map(|m| dp::resolve(m).expect("the match"));
            let terms = tp::resolve(&tp::read_bytes(&o_computed["o6_terms"]), label).expect("the terms");
            let k_match = d32(&f["o6_match"]);
            assert_eq!(terms.k_verdict, k_match);
            assert_eq!(sres.match_cell, k_match);
            let mut creation = real_creation(&o_computed, "o6", &g("creation_head0"));
            assert!(creation.computed());
            creation.consumer = Some(ca::Consumer { start: sres.clone(), matched: mres.clone(), terms: terms.clone() });
            (Some(creation), Leg::Computed { label, start: sres, matched: mres, terms, k_match })
        } else if name == "s_void" {
            (None, Leg::None)
        } else {
            let label = g("label");
            let creation = real_creation(&o_signed, "o6", &g("creation_head0"));
            assert!(!creation.computed());
            let terms = tp::resolve(&tp::read_bytes(&o_signed["o6_terms"]), &label).expect("the terms");
            let k_verdict = d32(&f["o6_verdict_cell"]);
            assert_eq!(terms.k_verdict, k_verdict, "{name}: the terms' K_verdict is Core's");
            assert!(g("verdict_occupying").starts_with(b"accepted: "), "{name}: Core accepts the verdict at the cell");
            let verdict_entry = h(TAG_CELL_ENTRY, &[&g("verdict_bytes")]);
            (Some(creation), Leg::Signed { label, k_verdict, verdict_entry, terms })
        };
        if let Some(c) = &creation {
            assert_eq!(c.vault_id(), vault, "{name}: the leg's vault is its creation's");
        }
        let t = creation.as_ref().map_or_else(|| h(b"the owner carry's creation step statement (stand-in)", &[&vault]), ca::Creation::statement);
        // W as the carry states it, and as the plain BLAKE3 of its bytes (Core's formula).
        let w = match &creation {
            Some(c) => ca::creations_digest(&ca::Vaults { pinned, creations: vec![c.clone()] }),
            None => *blake3::hash(&[&h(ca::TAG_CREATIONS, &[])[..], &pinned, &t, &[0u8; 32]].concat()).as_bytes(),
        };
        assert_eq!(w, *blake3::hash(&[&h(ca::TAG_CREATIONS, &[])[..], &pinned, &t, &[0u8; 32]].concat()).as_bytes(), "{name}: W is the plain BLAKE3 of its bytes");
        let links = {
            let (p1, p2) = ca::links(cells(&cr.fulfillment_id), creation.as_slice());
            ca::d32_of(p1, p2)
        };
        println!("    Row {{");
        println!("        name: {name:?},");
        println!("        realized: {verdict},");
        for (k, v) in [
            ("genesis", cr.genesis),
            ("device", cr.device),
        ] {
            println!("        {k}: \"{}\",", hex(&v));
        }
        println!("        position: {},", cr.position);
        for (k, v) in [
            ("fulfillment", cr.fulfillment_id),
            ("realize", cr.realize_root),
            ("void", cr.void_root),
            ("claim", cr.claim_id),
            ("selected", selected),
            ("exercise", xr.exercise_id),
            ("parent_digest", cr.parent_digest),
            ("parent_claim_entry", h(TAG_CELL_ENTRY, &[parent_claim])),
            ("parent_history", history),
            ("parent_authority", authority),
            ("vault", vault),
            ("creation", t),
            ("witness", w),
            ("links", links),
        ] {
            println!("        {k}: \"{}\",", hex(&v));
        }
        match leg {
            Leg::Computed { label, start, matched, terms, k_match } => {
                let (rg, rd) = terms.recipient.expect("the outcome's branch");
                println!("        leg: Leg::Computed {{");
                println!("            label: b{:?},", String::from_utf8_lossy(label));
                for (k, v) in [
                    ("token", terms.token),
                    ("k_match", k_match),
                    ("k_start", dp::start_cell(&k_match)),
                    ("start_entry", start.entry_id),
                    ("match_entry", matched.map_or([0; 32], |m| m.entry_id)),
                    ("recipient_genesis", rg),
                    ("recipient_device", rd),
                ] {
                    println!("            {k}: \"{}\",", hex(&v));
                }
                println!("        }},");
            }
            Leg::Signed { label, k_verdict, verdict_entry, terms } => {
                println!("        leg: Leg::Signed {{");
                println!("            label: b{:?},", String::from_utf8_lossy(&label));
                // Dv as the ladder states it, and as the plain BLAKE3 of its cells' bytes (Core's formula): the key's
                // two cells, K_verdict's two, the label zero-padded to 64 bytes (four) and g^len.
                let dv = vault_step::sofi_ladder_program::verdict_digest(&terms);
                let formula = {
                    let mut label64 = [0u8; 64];
                    label64[..label.len()].copy_from_slice(&label);
                    let mut cs = cells(&h(vault_step::sofi_ladder_program::TAG_VERDICT, &[])).to_vec();
                    cs.extend(cells(&k_verdict));
                    cs.extend(label64.chunks(16).map(vault_step::program::cell));
                    cs.push(vault_step::program::gp(label.len() as u64));
                    let mut hasher = blake3::Hasher::new();
                    for c in cs {
                        hasher.update(&c.c0.to_le_bytes());
                        hasher.update(&c.c1.to_le_bytes());
                    }
                    *hasher.finalize().as_bytes()
                };
                assert_eq!(dv, formula, "{name}: Dv is the plain BLAKE3 of its nine cells");
                assert_eq!(terms.query, label, "{name}: the terms' query is the release's label");
                for (k, v) in [("k_verdict", k_verdict), ("verdict_entry", verdict_entry), ("terms_fact", terms.fact()), ("verdict_digest", dv)] {
                    println!("            {k}: \"{}\",", hex(&v));
                }
                println!("        }},");
            }
            Leg::None => println!("        leg: Leg::None,"),
        }
        println!("    }},");
    }
    println!("];");
}
