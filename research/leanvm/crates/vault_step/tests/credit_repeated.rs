//! Repeated payments both ways, on the bytes of four credits Core's own check accepted.
//!
//! `economic_credit_repeated.bin` is one run of the `dsm_sdk` test
//! `a_repeated_payments_vector_is_what_cores_checks_of_the_credits_read`: A pays B 10, B pays A 4, A pays B 3, B pays
//! A 2 through the production route. Every claim of both registers is in it, and every object Core's check of each
//! credit read, each once. Its keys are fresh each run, so the pinned file is that run's.
//!
//! What these tests hold: each credit's write set is Core's, from the payee's last root, its source the payer's
//! debit; each credit step proves; a credit of a source already consumed is refused. The narrowed carry checks no
//! acceptance bundle, so no EK key is carried from one credit to the next.
mod common;
use std::collections::BTreeMap;
use vault_step::econ::{CreditLeaf, CreditWitness, DebitStep, ERA_POLICY, TAG_POLICY, credit_write_set, vector_fields};
use vault_step::econ_program::{
    CreditInputs, REPEATED_PAYMENTS, Side, credit_hints, econ_program, vector_credit, vector_debit, vector_root,
};
use vault_step::reference::{D32, h};

const REPEATED: &[u8] = include_bytes!(
    "../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit_repeated.bin"
);

fn fields() -> BTreeMap<&'static str, &'static [u8]> {
    vector_fields(REPEATED).expect("the vector's fields")
}

/// Every payer's debit, as the debit reference takes it (its signatures checked).
fn debits(f: &BTreeMap<&'static str, &'static [u8]>) -> Vec<DebitStep<'static>> {
    REPEATED_PAYMENTS
        .iter()
        .map(|p| vault_step::econ::debit_step(&vector_debit(f, p.payer, p.debit_at).expect("the debit's inputs")).expect("Core's debit"))
        .collect()
}

/// Every credit's inputs, in order.
fn credits<'a>(f: &BTreeMap<&'static str, &'static [u8]>, debits: &'a [DebitStep<'static>]) -> Vec<CreditInputs<'a>> {
    REPEATED_PAYMENTS.iter().zip(debits).map(|(p, d)| vector_credit(f, p, d).expect("the credit's inputs")).collect()
}

fn era() -> D32 {
    h(TAG_POLICY, &[&ERA_POLICY])
}

#[test]
fn each_credit_is_cores_write_set_of_the_payers_debit() {
    let f = fields();
    let d = debits(&f);
    let cs = credits(&f, &d);
    for ((p, debit), c) in REPEATED_PAYMENTS.iter().zip(&d).zip(&cs) {
        let what = format!("{:?} pays at {}, credited at {}", p.payer, p.debit_at, p.credit_at);
        // The debit leaves the payer's register at the root it registered; the credit the payee's.
        assert_eq!(debit.witness.root, vector_root(&f, p.payer, p.debit_at).expect("root"), "{what}: the debit's root");
        let ws = credit_write_set(&c.witness, &c.genesis, &c.device, &era(), c.amount).expect("Core's write set");
        assert_eq!(ws.amount, debit.successor.amount, "{what}: the amount the payer debited");
        assert_eq!(c.witness.root_prev, c.root_prev, "{what}: from the payee's last root");
        assert_eq!(c.witness.root, vector_root(&f, p.payer.other(), p.credit_at).expect("root"), "{what}: the payee's root");
        assert_eq!(c.witness.source.peer_position, p.debit_at, "{what}: the source is the payer's debit");
        // The terms the credit owes are the payer's debit statement, its policy byte 0 (no authority policy).
        assert!(debit.successor.authority_policy.is_none(), "{what}: the payer's debit carries no policy");
    }
    let amounts: Vec<u64> = cs.iter().map(|c| c.amount).collect();
    assert_eq!(amounts, [10, 4, 3, 2]);
}

#[test]
fn each_credit_step_of_the_repeated_payments_proves() {
    let f = fields();
    let d = debits(&f);
    let p = econ_program();
    for (c, pay) in credits(&f, &d).iter().zip(REPEATED_PAYMENTS) {
        let (witness, public) = credit_hints(c);
        let t = std::time::Instant::now();
        let (proof, stats) = match lean_vm_core::cpu::prove(&p, &witness, public, 1) {
            Ok(x) => x,
            Err(e) => panic!("the credit at {} did not prove: {e:?}", pay.credit_at),
        };
        eprintln!("ECON-CREDIT {:?}->{} cycles={} prove_ms={:.0}", pay.payer, pay.credit_at, stats.cycles, t.elapsed().as_secs_f64() * 1e3);
        lean_vm_core::cpu::verify(&p, &public, &proof).expect("verifies");
    }
}

/// The leaves of `side`'s register after position `q`, rebuilt from its own steps' mutations (each key's latest leaf,
/// a balance spent to nothing removed), and checked against the root it registered at each position.
fn leaves_after(f: &BTreeMap<&'static str, &'static [u8]>, side: Side, q: u64, d: &[DebitStep<'static>], cs: &[CreditInputs<'_>]) -> Vec<(D32, D32)> {
    let mut leaves: BTreeMap<D32, D32> = BTreeMap::new();
    let name = if side == Side::A { "a" } else { "b" };
    let d32 = |what: &str| -> D32 { f[format!("{name}_{what}").as_str()].try_into().expect("32 bytes") };
    let (genesis, device) = (d32("genesis"), d32("device"));
    let kb = vault_step::econ::balance_key(&genesis, &device, &era());
    for at in 1..=q {
        if let Some(i) = REPEATED_PAYMENTS.iter().position(|p| p.payer.other() == side && p.credit_at == at) {
            let c = &cs[i];
            for (leaf, _) in &c.witness.mutations {
                match leaf {
                    CreditLeaf::Consumed { source_id, consumer } => {
                        let k = vault_step::econ::consumed_source_key(&genesis, &device, source_id);
                        leaves.insert(k, vault_step::econ::consumed_leaf(&k, source_id, consumer));
                    }
                    CreditLeaf::Balance { policy_commit, after, .. } => {
                        leaves.insert(kb, vault_step::econ::balance_leaf(&kb, policy_commit, *after));
                    }
                }
            }
        } else if let Some(i) = REPEATED_PAYMENTS.iter().position(|p| p.payer == side && p.debit_at == at) {
            let after = d[i].witness.after;
            if after == 0 {
                leaves.remove(&kb);
            } else {
                leaves.insert(kb, vault_step::econ::balance_leaf(&kb, &era(), after));
            }
        } else {
            // A's faucet claim at 1: its balance only, the amount its release gave.
            let (first, release) = vault_step::econ_program::vector_faucet(f, side).expect("the faucet claim");
            let faucet = vault_step::econ::faucet_step(&first, release).expect("Core's faucet claim");
            leaves.insert(kb, vault_step::econ::balance_leaf(&kb, &era(), faucet.witness.amount));
        }
        let v: Vec<(D32, D32)> = leaves.iter().map(|(k, l)| (*k, *l)).collect();
        assert_eq!(subtree(0, &v), vector_root(f, side, at).expect("root"), "{side:?}'s leaves after {at}");
    }
    leaves.into_iter().collect()
}

/// The node of a depth-`depth` subtree holding `leaves` (each a key and its leaf node), nothing else present.
fn subtree(depth: usize, leaves: &[(D32, D32)]) -> D32 {
    use vault_step::reference::{HEIGHT, default_node, econ_node, get_bit};
    match leaves {
        [] => default_node(HEIGHT - depth),
        [(_, node)] if depth == HEIGHT => *node,
        _ => {
            let (l, r): (Vec<_>, Vec<_>) = leaves.iter().partition(|(k, _)| get_bit(k, depth) == 0);
            econ_node(&subtree(depth + 1, &l), &subtree(depth + 1, &r))
        }
    }
}

/// The 256 siblings of `key`, deepest first, in the tree holding `leaves`.
fn siblings(key: &D32, leaves: &[(D32, D32)]) -> Vec<D32> {
    use vault_step::reference::{HEIGHT, get_bit};
    let mut path = vec![[0u8; 32]; HEIGHT];
    for depth in 0..HEIGHT {
        let side: Vec<_> = leaves
            .iter()
            .filter(|(k, _)| (0..depth).all(|d| get_bit(k, d) == get_bit(key, d)) && get_bit(k, depth) != get_bit(key, depth))
            .copied()
            .collect();
        path[HEIGHT - 1 - depth] = subtree(depth + 1, &side);
    }
    path
}

#[test]
fn a_source_already_consumed_is_refused() {
    // B's credit of A's first debit, offered again at B's position 5, after B's own debit at 4: its consumed-source
    // leaf is in B's register since position 1, so no witness takes it in from absent.
    let f = fields();
    let d = debits(&f);
    let cs = credits(&f, &d);
    let leaves = leaves_after(&f, Side::B, 4, &d, &cs);
    let first = &cs[0];
    let (genesis, device) = (first.genesis, first.device);
    let u = vault_step::econ::peer_debit_source_id(&first.witness.source);
    let kc = vault_step::econ::consumed_source_key(&genesis, &device, &u);
    assert!(leaves.iter().any(|(k, _)| *k == kc), "the source is consumed in B's register");
    let kb = vault_step::econ::balance_key(&genesis, &device, &era());
    let before = 10 - 4 + 3 - 2;
    let oid = first.witness.operation_id;
    let consumed = (kc, vault_step::econ::consumed_leaf(&kc, &u, &oid));
    let balance = (kb, vault_step::econ::balance_leaf(&kb, &era(), before + first.amount));
    let cfirst = kc < kb;
    let (one, two) = if cfirst { (consumed, balance) } else { (balance, consumed) };
    let s1 = siblings(&one.0, &leaves);
    let mid: Vec<(D32, D32)> = leaves.iter().filter(|(k, _)| *k != one.0).copied().chain([one]).collect();
    let s2 = siblings(&two.0, &mid);
    let post: Vec<(D32, D32)> = mid.iter().filter(|(k, _)| *k != two.0).copied().chain([two]).collect();
    let cl = CreditLeaf::Consumed { source_id: u, consumer: oid };
    let bl = CreditLeaf::Balance { policy_commit: era(), before, after: before + first.amount };
    let root_4 = vector_root(&f, Side::B, 4).expect("B's root at 4");
    let w = CreditWitness {
        root_prev: root_4,
        root: subtree(0, &post),
        operation_id: oid,
        operation_digest: first.witness.operation_digest,
        mutations: if cfirst { [(cl, s1), (bl, s2)] } else { [(bl, s1), (cl, s2)] },
        source: first.witness.source.clone(),
        addr: first.witness.addr,
    };
    let refused = credit_write_set(&w, &genesis, &device, &era(), first.amount);
    assert!(refused.is_err(), "the reference takes in a source already consumed");
    eprintln!("the reference refuses: {refused:?}");
    // The step, told the same: from B's root at 4, the consumed-source leaf from absent.
    let mut again = vector_credit(&f, &REPEATED_PAYMENTS[0], &d[0]).expect("the first credit's inputs");
    again.position_prev = 4;
    again.root_prev = root_4;
    again.witness = w;
    let (witness, public) = credit_hints(&again);
    common::refused(&econ_program(), "a source already consumed", &witness, public);
}
