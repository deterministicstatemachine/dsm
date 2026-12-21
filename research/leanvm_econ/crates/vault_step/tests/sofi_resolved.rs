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
use vault_step::econ_resolved_program::{self as rv, Resolved};
use vault_step::history::{Entry, Fixed};
use vault_step::reference::h;

const RESOLVED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_resolved.bin");

type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;
type D32 = [u8; 32];

fn fields() -> Fields {
    vault_step::econ::vector_fields(RESOLVED).expect("the resolved vector")
}

fn field(f: &Fields, row: &str, name: &str) -> &'static [u8] {
    f.get(format!("{row}_{name}").as_str()).copied().unwrap_or_else(|| panic!("no {row}_{name}"))
}

fn d32(b: &[u8]) -> D32 {
    b.try_into().expect("32 bytes")
}

fn resolved(f: &Fields, row: &str) -> Resolved<'static> {
    Resolved {
        held: field(f, row, "held"),
        parent_envelope: f.get(format!("{row}_parent").as_str()).copied(),
        realized: field(f, row, "outcome") == b"realized",
    }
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
    let network = h(b"research/sofi-resolved/network", &[f["network"]]);
    let (g, d) = (d32(field(f, row, "genesis")), d32(field(f, row, "device")));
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
        let out = rv::resolved(&resolved(&f, row), &pa.slot, pa.position).unwrap_or_else(|e| panic!("{row}: {e}"));
        assert_eq!(out.root, d32(field(&f, row, "root")), "{row}: the root Core installs");
        assert_eq!(out.claim, d32(field(&f, row, "claim_entry")), "{row}: C_q's entry");
    }
    // Wrong parents: r2's C_q over a parent whose claim is not r1's, r1's over a parent whose claim is not b3's.
    for (row, claim) in [("r2", d32(field(&f, "r2", "claim_entry"))), ("r1", d32(field(&f, "r1", "claim_entry")))] {
        let pa = parent(&f, row, claim);
        assert!(rv::resolved(&resolved(&f, row), &pa.slot, pa.position).is_err(), "{row} over another parent");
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
        let r = resolved(&f, row);
        let pa = parent(&f, row, parent_claim(&f, row));
        let (streams, stated) = rv::hints(&r, &pa.slot, &pa.digest, pa.position, &pa.siblings).unwrap_or_else(|e| panic!("{row}: {e}"));
        let (w, public) = rv::standalone(streams.clone(), &stated, &pa.slot, &pa.digest);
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
        // Another root for the stated outcome: Realized stating the parent's, Void stating the realized one's.
        let other = if r.realized { d32(field(&f, row, "root_prev")) } else { d32(field(&f, "r2", "root")) };
        let wrong = rv::Outcome { root: if other == stated.outcome.root { [7; 32] } else { other }, ..stated.outcome };
        let forged = rv::stated(&pa.slot, &pa.digest, pa.position, &wrong, &pa.siblings);
        let (w2, public2) = rv::standalone(streams.clone(), &forged, &pa.slot, &pa.digest);
        assert!(!runs(&program, &w2, public2), "{row}: a carry naming another root");
        // Another parent: the same streams over a parent carry whose claim is another.
        let other_parent = parent(&f, row, h(b"research/sofi-resolved/another", &[row.as_bytes()]));
        let moved = rv::stated(&other_parent.slot, &other_parent.digest, pa.position, &stated.outcome, &other_parent.siblings);
        let (w3, public3) = rv::standalone(streams.clone(), &moved, &other_parent.slot, &other_parent.digest);
        assert!(!runs(&program, &w3, public3), "{row}: over another parent");
        // A tampered C_q: the reference refuses it, and the program refuses it sent in the accepted position's place.
        let bent = tampered(r.held);
        let bent_r = Resolved { held: &bent, ..r };
        assert!(rv::resolved(&bent_r, &pa.slot, pa.position).is_err(), "{row}: the reference takes a tampered C_q");
        let (bent_streams, _) = rv::hints(&r, &pa.slot, &pa.digest, pa.position, &pa.siblings).expect("streams");
        let bent_streams: Vec<_> = bent_streams
            .into_iter()
            .map(|(n, v)| if n == "rv_held" { (n, vec![held_cells(&bent, &v[0])]) } else { (n, v) })
            .collect();
        let (w4, public4) = rv::standalone(bent_streams, &stated, &pa.slot, &pa.digest);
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
