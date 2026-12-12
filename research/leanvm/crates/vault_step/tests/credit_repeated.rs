//! Repeated payments both ways, on the bytes of four credits Core's own check accepted.
//!
//! `economic_credit_repeated.bin` is one run of the `dsm_sdk` test
//! `a_repeated_payments_vector_is_what_cores_checks_of_the_credits_read`: A pays B 10, B pays A 4, A pays B 3, B pays
//! A 2 through the production route. Every claim of both registers is in it, and every object Core's check of each
//! credit read, each once. Its keys are fresh each run, so the pinned file is that run's.
//!
//! What these tests hold: each credit is Core's (its write set, its acceptance part, its five signatures) from the
//! keys the registers already hold: the relationship's ESTABLISH steps are taken in once, by the first credit; each
//! later credit opens both predecessors in its payer's carried keys, takes in nothing and reads no history. Each
//! credit step proves. A credit of a source already consumed is refused, and so is a certificate checked under a
//! predecessor that is not the latest one.
mod common;
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use vault_step::bundle_seg_program::{program_with, segment_hints, state_digest, Plan, Segment, Streams};
use vault_step::credit_facts::{Keys, Signers};
use vault_step::econ::{CreditLeaf, CreditWitness, DebitStep, ERA_POLICY, TAG_POLICY, credit_write_set, vector_fields};
use vault_step::econ_program::{
    CreditInputs, KeyBook, REPEATED_PAYMENTS, Side, credit_hints, credit_part, econ_program, vector_credit,
    vector_debit, vector_root,
};
use vault_step::program::cells;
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

/// Every credit's inputs, in order, the key book carried from one to the next.
fn credits<'a>(f: &BTreeMap<&'static str, &'static [u8]>, debits: &'a [DebitStep<'static>]) -> Vec<CreditInputs<'a>> {
    let mut book = KeyBook::default();
    REPEATED_PAYMENTS
        .iter()
        .zip(debits)
        .map(|(p, d)| vector_credit(f, p, d, &mut book).expect("the credit's inputs"))
        .collect()
}

fn era() -> D32 {
    h(TAG_POLICY, &[&ERA_POLICY])
}

fn bundle<'a>(f: &BTreeMap<&str, &'a [u8]>, c: &CreditInputs<'_>) -> &'a [u8] {
    vault_step::econ_program::credit_vector_object(f, "DSM/peer-transfer-acceptance/v1", &c.acceptance_addr).expect("the bundle")
}

#[test]
fn each_credit_is_cores_from_the_keys_already_held() {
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
        // The acceptance: its five signatures under the keys the fact names, and the step's obligations.
        let acc = vault_step::acceptance::acceptance(bundle(&f, c)).expect("the bundle decodes as Core decodes it");
        assert!(vault_step::credit_facts::signatures_hold(&acc, &c.keys.fact), "{what}: the five signatures");
        credit_part(c).expect("the acceptance part holds");
    }
    let amounts: Vec<u64> = cs.iter().map(|c| c.amount).collect();
    assert_eq!(amounts, [10, 4, 3, 2]);
    // The ESTABLISH steps are taken in once, by the first credit; every later credit takes in nothing and opens both
    // predecessors in its payer's carried keys.
    assert_eq!(cs[0].keys.syncs.len(), 2, "the first credit takes in the two ESTABLISH steps");
    for (i, c) in cs.iter().enumerate().skip(1) {
        assert!(c.keys.syncs.is_empty(), "credit {i} takes in no step");
        for o in [&c.keys.open_a, &c.keys.open_b] {
            assert_eq!(o.as_ref().map(|o| o.keys), Some(Keys::Payer), "credit {i}: a predecessor in the payer's keys");
        }
    }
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
    let mut again = vector_credit(&f, &REPEATED_PAYMENTS[0], &d[0], &mut KeyBook::default()).expect("the first credit's inputs");
    again.position_prev = 4;
    again.root_prev = root_4;
    again.witness = w;
    let (witness, public) = credit_hints(&again);
    common::refused(&econ_program(), "a source already consumed", &witness, public);
}

const SEG_MAIN: &str = r#"
def main():
    w = StackBuf(6)
    hint_witness(w, "t_io")
    fi, la, i0, i1, o0, o1 = bs_segment()
    assert fi == w[0]
    assert la == w[1]
    assert i0 == w[2]
    assert i1 == w[3]
    assert o0 == w[4]
    assert o1 == w[5]
    return
"#;

fn seg_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(SEG_MAIN))
}

/// Segment `k` of `segs` run alone, from its own state: Ok(cycles), or the program's refusal.
fn run_segment(b: &[u8], segs: &[Segment], k: usize, fact: &D32) -> Result<u64, String> {
    let seg = &segs[k];
    let (first, last) = (k == 0, k + 1 == segs.len());
    let mut w = Streams::default();
    let din = cells(&state_digest(&seg.from));
    let dout = if last { cells(fact) } else { cells(&state_digest(&segs[k + 1].from)) };
    let one = |x: bool| F128::new(u64::from(x), 0);
    w.push("t_io", vec![one(first), one(last), din[0], din[1], dout[0], dout[1]]);
    segment_hints(b, &seg.from, &seg.steps, seg.x1, first, last, &mut w);
    execute(seg_program(), &w.witness(), [F128::new(0, 0); 2]).map(|e| e.cycles as u64).map_err(|e| format!("{e:?}"))
}

#[test]
fn a_certificate_under_a_stale_predecessor_is_refused() {
    // The last payment (B pays A 2): B's certificate is under the key B's step of the payment before appended (A
    // paid B 3). Under B's key from two payments back (B paid A 4), the reference refuses the bundle and the segment
    // holding the certificate refuses it.
    let f = fields();
    let d = debits(&f);
    let cs = credits(&f, &d);
    let (last, two_back) = (&cs[3], &cs[1]);
    let b = bundle(&f, last);
    let honest = last.keys.fact.signers();
    let stale_key = two_back.keys.fact.ek_pk_a;
    assert_ne!(stale_key, honest.prev_a, "B's key two payments back is not its latest");
    let stale = Signers { prev_a: stale_key, ..honest };
    let acc = vault_step::acceptance::acceptance(b).expect("the bundle decodes");
    let stale_fact = vault_step::credit_facts::AcceptanceFact::of(&acc, &stale);
    assert!(!vault_step::credit_facts::signatures_hold(&acc, &stale_fact), "the reference refuses the stale key");
    let n = b.len() as u64;
    let cuts: Vec<u64> = (1..5).map(|i| i * n / 5).collect();
    assert!(Plan::new(b, &stale, &cuts).is_none(), "the reference's trace refuses the stale key");
    let plan = Plan::new(b, &honest, &cuts).expect("the reference accepts the latest keys");
    let fact = plan.fact.digest();
    assert_eq!(fact, last.keys.fact.digest(), "the segments state the credit's fact");
    let mut total = 0;
    for k in 0..plan.segments.len() {
        total += run_segment(b, &plan.segments, k, &fact).unwrap_or_else(|e| panic!("segment {k}: {e}"));
    }
    eprintln!("the last payment's bundle in {} segments: {total} cycles", plan.segments.len());
    // The certificate's segment, its state naming the stale key.
    let cert_a = plan
        .segments
        .iter()
        .position(|g| g.steps.iter().any(|(st, _)| st.kind == vault_step::bundle_stream::RunKind::Sig(vault_step::bundle_stream::Sig::CertA)))
        .expect("the segment holding A's certificate");
    let mut segs = plan.segments.clone();
    segs[cert_a].from.ahead.signers.prev_a = stale_key;
    for (st, _) in segs[cert_a].steps.iter_mut() {
        st.ahead.signers.prev_a = stale_key;
    }
    assert!(run_segment(b, &segs, cert_a, &fact).is_err(), "a certificate checked under a stale predecessor");
}

#[test]
fn a_credit_naming_a_stale_predecessor_is_refused() {
    // The last credit's acceptance fact naming B's key from two payments back as its certificate's signer: the
    // step's opening of the latest predecessor does not give it.
    let f = fields();
    let d = debits(&f);
    let mut cs = credits(&f, &d);
    let stale_key = cs[1].keys.fact.ek_pk_a;
    let last = &mut cs[3];
    last.keys.fact.prev_a = stale_key;
    assert!(credit_part(last).is_err(), "the reference takes a stale predecessor");
    let (witness, public) = credit_hints(last);
    common::refused(&econ_program(), "a stale predecessor", &witness, public);
}
