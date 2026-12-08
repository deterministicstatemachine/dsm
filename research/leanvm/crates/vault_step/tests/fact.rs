//! The fact-opening program (`guests/fact_open.py`) against Core's storage cell hashes.
//!
//! The reference in `src/fact.rs` must reach the bytes Core pins for the same inputs
//! (`dsm::storage_cell::tests::the_fact_opening_vector_is_pinned`); the program must prove a fact a ByteCommit
//! commits, and refuse one it does not, the verifier with it.
mod common;

use common::{out_of_range, refused, run, stream};
use isa::Program;
use lean_vm_core::cpu::{Tactic, prove, prove_forging, verify};
use primitives::field::F128;
use vault_step::fact::{self, Fact, hints, program, vector};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The values Core pins for the vector, in its order.
const CORE: [(&str, &str); 8] = [
    (
        "entry digest",
        "36f82fa1a5e16f7aafae6430037851246005b75c63c81854c26a5b06a4c1a457",
    ),
    (
        "running hash before",
        "c5b4a278a493d6da9fdb9f4303c8f3fa086e0923b6e5823cc519670a68a80f39",
    ),
    (
        "running hash",
        "d78ea0d5b2a74fee295d629da5b462fff837f295cc37aa9f694285dd6deb1025",
    ),
    (
        "leaf key",
        "37ab48782ee3a660f4da4b387f0e2d74509db4bbe9d8046c45faf59ddb5b293c",
    ),
    (
        "leaf value",
        "5f5d4056aa7d770eb8cd6bd8cf418b76b399c6948c9a559907a8050fa4f882d8",
    ),
    (
        "root",
        "e3547a4c20d7d7e89f28418835fb53d2e978225bebac9d52eb09697fe455ab7c",
    ),
    (
        "bytecommit digest",
        "4d81ebe1ac6b4a52bf519f8f697df02e2187cfa2004cc0300715e27d3b2e22b5",
    ),
    (
        "siblings, hashed in path order",
        "14a82ea1b36ca60074adb57f53c98a2a38b1e4bdda8027f1ff554167687925ee",
    ),
];

#[test]
fn the_reference_is_cores_vector() {
    let f = vector();
    let o = f.opened();
    let mut path = blake3::Hasher::new();
    for s in &f.siblings {
        path.update(s);
    }
    let got = [
        hex(&o.entry_digest),
        hex(&f.before),
        hex(&o.running_hash),
        hex(&o.leaf_key),
        hex(&o.leaf_value),
        hex(&o.root),
        hex(&f.commit.digest()),
        hex(path.finalize().as_bytes()),
    ];
    for (value, (what, want)) in got.iter().zip(CORE) {
        assert_eq!(value, want, "{what}");
    }
    assert!(f.holds());
    // What does not hold in Core does not hold here: another entry, index, running hash before, key, sibling, root.
    let lies: [(&str, fn(&mut Fact)); 6] = [
        ("another entry", |f| f.entry[200] ^= 1),
        ("another index", |f| f.index += 1),
        ("another running hash before", |f| f.before[0] ^= 1),
        ("another key", |f| f.key[31] ^= 1),
        ("another sibling", |f| f.siblings[250][7] ^= 1),
        ("another root", |f| f.commit.smt_root[0] ^= 1),
    ];
    for (what, lie) in lies {
        let mut g = f.clone();
        lie(&mut g);
        assert!(!g.holds(), "{what}: the reference accepts");
    }
}

fn the_program(f: &Fact) -> Program {
    program(&f.namespace, f.commit.member_id.len())
}

#[test]
fn a_fact_opens() {
    let f = vector();
    let p = the_program(&f);
    let (witness, public) = hints(&f);
    assert_eq!(public, fact::public(&f), "a fact that holds states its own ByteCommit");
    let t = std::time::Instant::now();
    let (proof, stats) = match prove(&p, &witness, public, 1) {
        Ok(x) => x,
        Err(e) => panic!("proving failed: {e:?}"),
    };
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = std::time::Instant::now();
    verify(&p, &public, &proof).expect("verifies");
    eprintln!(
        "FACT cycles={} prove_ms={prove_ms:.0} verify_ms={:.1} rows={:?} code={} memory={}",
        stats.cycles,
        t.elapsed().as_secs_f64() * 1e3,
        stats.table_heights,
        p.prog.len(),
        stats.memory_used,
    );
    // The same proof says nothing about another ByteCommit.
    let mut other = f.clone();
    other.commit.cycle_index += 1;
    assert!(
        verify(&p, &fact::public(&other), &proof).is_err(),
        "a proof verified for another ByteCommit"
    );
    // A working forging prover: on an honest run it goes past no check and its proof verifies.
    let (forged, _, gone_past) =
        prove_forging(&p, &witness, public, 1, Tactic::KeepFirst).expect("the forging prover proves an honest run");
    assert_eq!(gone_past, 0);
    verify(&p, &public, &forged).expect("the forging prover's proof of an honest run verifies");
}

#[test]
fn another_cell_and_member_open() {
    // The first entry of a cell on the other side of the tree, under another member's ByteCommit.
    let namespace = b"DSM/another-namespace/v1".to_vec();
    let key = [0xC3; 32];
    let entry: Vec<u8> = (0..fact::ENTRY_BYTES).map(|i| (i % 251) as u8).collect();
    let before = fact::running_hash_init(&namespace, &key);
    let running_hash = fact::running_hash_next(&before, &fact::entry_digest(&entry));
    let leaves: Vec<_> = (0u8..9)
        .map(|i| {
            (
                fact::leaf_key(&namespace, &[i; 32]),
                fact::leaf_value(3, &[i ^ 0x5A; 32]),
            )
        })
        .chain([(fact::leaf_key(&namespace, &key), fact::leaf_value(1, &running_hash))])
        .collect();
    let (root, siblings) = fact::tree(&leaves, &fact::leaf_key(&namespace, &key));
    let f = Fact {
        namespace,
        key,
        entry,
        before,
        index: 1,
        siblings,
        commit: fact::Commit {
            member_id: b"member-of-16-byt".to_vec(),
            cycle_index: u64::MAX - 2,
            smt_root: root,
            bytes_used: 0,
            parent_digest: [0; 32],
        },
    };
    assert!(f.holds());
    let (witness, public) = hints(&f);
    assert_eq!(public, fact::public(&f));
    run(&the_program(&f), &witness, public).unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn what_is_not_committed_is_refused() {
    let f = vector();
    let p = the_program(&f);
    // A fact the ByteCommit does not commit, the prover's hints its own consistent opening of it: every hash is
    // right and the fold ends at a root that is not the ByteCommit's. The statement is the one a verifier holds for
    // the claim: this ByteCommit commits this entry here.
    let lies: [(&str, fn(&mut Fact)); 9] = [
        ("another entry", |f| f.entry[200] ^= 1),
        ("another first byte of the entry", |f| f.entry[0] ^= 0x80),
        ("another last byte of the entry", |f| f.entry[389] ^= 1),
        ("another running hash before", |f| f.before[9] ^= 4),
        ("another index", |f| f.index = 3),
        ("another key", |f| f.key[31] ^= 1),
        ("another deepest sibling", |f| f.siblings[0][0] ^= 1),
        ("another sibling half way", |f| f.siblings[128][18] ^= 0x10),
        ("another sibling under the root", |f| f.siblings[255][31] ^= 0x80),
    ];
    for (what, lie) in lies {
        let mut g = f.clone();
        lie(&mut g);
        assert!(!g.holds());
        let (witness, own) = hints(&g);
        assert_ne!(
            own,
            fact::public(&g),
            "{what}: the opening states the ByteCommit it does not reach"
        );
        refused(&p, what, &witness, fact::public(&g));
    }
    // The ByteCommit's own fields: an opening under another cycle, member, size or parent is an opening under
    // another digest, and is refused for this one.
    let fields: [(&str, fn(&mut Fact)); 4] = [
        ("another cycle", |f| f.commit.cycle_index += 1),
        ("another member", |f| f.commit.member_id[9] = b'2'),
        ("another size", |f| f.commit.bytes_used ^= 1 << 40),
        ("another parent", |f| f.commit.parent_digest[31] ^= 1),
    ];
    for (what, lie) in fields {
        let mut g = f.clone();
        lie(&mut g);
        let (witness, _) = hints(&g);
        refused(&p, what, &witness, fact::public(&f));
    }
    // Honest values and the true statement, one piece out of its range each: a sibling's first three bytes with a
    // fourth, its last five with a sixth, and the entry's first six bytes with a seventh.
    let (honest, public) = hints(&f);
    let mut wide = honest.clone();
    let s = &mut stream(&mut wide, "fo_sibling")[3];
    s[0] = s[0] + F128::from(1u128 << 24);
    out_of_range(&p, "a sibling's first piece of four bytes", &wide, public);
    let mut wide = honest.clone();
    let s = &mut stream(&mut wide, "fo_sibling")[200];
    s[3] = s[3] + F128::from(1u128 << 40);
    out_of_range(&p, "a sibling's last piece of six bytes", &wide, public);
    let mut wide = honest.clone();
    let h = &mut stream(&mut wide, "fo_entry_head")[0];
    h[0] = h[0] + F128::from(1u128 << 48);
    out_of_range(&p, "an entry head of seven bytes", &wide, public);
    // A sibling's limb outside the base field, and a cycle of nine bytes: no check rebuilds these, so every run
    // past them is refused.
    let mut wide = honest.clone();
    let s = &mut stream(&mut wide, "fo_sibling")[77];
    s[2] = s[2] + F128::new(0, 1);
    refused(&p, "a sibling's limb outside the base field", &wide, public);
    let mut wide = honest.clone();
    let c = &mut stream(&mut wide, "fo_commit")[0];
    c[1] = c[1] + F128::new(0, 1);
    refused(&p, "a cycle of nine bytes", &wide, public);
}
