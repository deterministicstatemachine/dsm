//! The storage cell reference (`src/fact.rs`, which the endpoint's reading of a cell, `econ_final`, uses) against
//! Core's storage cell hashes: it must reach the bytes Core pins for the same inputs
//! (`dsm::storage_cell::tests::the_fact_opening_vector_is_pinned`), and refuse what Core refuses.
use vault_step::fact::{Fact, vector};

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
