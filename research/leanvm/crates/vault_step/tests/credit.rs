//! A peer credit's write set, on the bytes of a credit Core's own step check accepted.
//!
//! `economic_credit.bin` is one run of the `dsm_sdk` test `a_credit_vector_is_what_cores_check_of_the_credit_reads`:
//! A pays B 10 ERA through the production route, and every object Core's check of B's credit at position 1 read is
//! in it, beside the claims. Its keys are fresh each run, so the pinned file is that run's; the test regenerates it
//! into `target/tmp`.

mod common;
use vault_step::econ::{
    CreditLeaf, CreditWitness, ERA_POLICY, TAG_POLICY, credit_witness, credit_witness_bytes, credit_write_set,
    vector_fields,
};
use vault_step::reference::{D32, h};

const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

fn d32(fields: &std::collections::BTreeMap<&str, &[u8]>, name: &str) -> D32 {
    fields[name].try_into().expect("32 bytes")
}

/// B's witness, the one recorded witness that is a credit's, with its recorded address.
fn b_witness() -> (Vec<u8>, D32, CreditWitness) {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let n = u64::from_be_bytes(f["objects"].try_into().expect("a count"));
    let found: Vec<_> = (0..n)
        .filter(|i| f[format!("obj{i}_ns").as_str()] == b"DSM/economic-transition-witness/v1")
        .filter_map(|i| {
            let bytes = f[format!("obj{i}_bytes").as_str()];
            credit_witness(bytes).ok().map(|w| (bytes.to_vec(), d32(&f, &format!("obj{i}_addr")), w))
        })
        .collect();
    assert_eq!(found.len(), 1, "one credit witness: B's");
    found.into_iter().next().expect("B's witness")
}

fn era() -> D32 {
    h(TAG_POLICY, &[&ERA_POLICY])
}

#[test]
fn cores_credit_is_its_consumed_source_and_its_balance() {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let (bytes, addr, w) = b_witness();
    assert_eq!(credit_witness_bytes(&w), bytes, "the witness re-encodes to its bytes");
    assert_eq!(w.addr, addr, "the witness is at the address Core read it from");
    assert_eq!(w.root, d32(&f, "b_root_1"), "the root B admitted");
    let (g, d) = (d32(&f, "b_genesis"), d32(&f, "b_device"));
    let ws = credit_write_set(&w, &g, &d, &era(), 10).expect("Core's credit");
    assert_eq!(
        (ws.source.peer_genesis, ws.source.peer_devid, ws.source.peer_position, ws.source.peer_debit_index),
        (d32(&f, "a_genesis"), d32(&f, "a_device"), 2, 0),
        "the source: A's debit, mutation 0 of its position 2"
    );
}

#[test]
fn a_credit_is_refused_as_core_refuses_it() {
    let (_, _, w) = b_witness();
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let (g, d) = (d32(&f, "b_genesis"), d32(&f, "b_device"));
    let refused = |w: &CreditWitness, g: &D32, d: &D32, pc: &D32, amount: u64, what: &str| {
        let r = credit_write_set(w, g, d, pc, amount);
        assert!(r.is_err(), "{what} was accepted");
        eprintln!("{what}: {:?}", r.err());
    };
    refused(&w, &g, &d, &era(), 9, "another amount");
    refused(&w, &g, &d, &[7; 32], 10, "another asset");
    let mut other_g = g;
    other_g[0] ^= 1;
    refused(&w, &other_g, &d, &era(), 10, "another register");
    let consumed = w.mutations.iter().position(|(l, _)| matches!(l, CreditLeaf::Consumed { .. })).expect("a consumed leaf");
    let with = |change: &dyn Fn(&mut CreditWitness)| {
        let mut x = w.clone();
        change(&mut x);
        x
    };
    refused(&with(&|x| x.mutations.swap(0, 1)), &g, &d, &era(), 10, "the mutations out of key order");
    refused(
        &with(&|x| if let CreditLeaf::Consumed { consumer, .. } = &mut x.mutations[consumed].0 { consumer[0] ^= 1 }),
        &g, &d, &era(), 10, "consumed by another operation",
    );
    refused(&with(&|x| x.source.peer_position = 3), &g, &d, &era(), 10, "another source than the leaf records");
    refused(&with(&|x| x.source.credit_mutation_index = consumed as u32), &g, &d, &era(), 10, "the source funding the leaf");
    refused(&with(&|x| x.mutations[1 - consumed].1[0][0] ^= 1), &g, &d, &era(), 10, "a changed sibling");
    refused(&with(&|x| x.root[0] ^= 1), &g, &d, &era(), 10, "another root after");
    // A consumed leaf that was present before is no shape a credit decodes. Its pre-state byte follows its envelope:
    // in the first mutation after the witness's header (envelope, four roots, the count), in the second ahead of
    // its own 8,266 bytes and the 120-byte source list.
    let (bytes, _, _) = b_witness();
    let at = if consumed == 0 { 4 + 4 * 32 + 4 + 4 } else { bytes.len() - 120 - 8_266 + 4 };
    assert_eq!(bytes[at], 0, "the consumed leaf is absent before");
    let mut b = bytes.clone();
    b[at] = 1;
    assert!(credit_witness(&b).is_err(), "a consumed leaf with a pre-state decoded");
}

fn credit_inputs<'a>(
    f: &std::collections::BTreeMap<&str, &'a [u8]>,
    payer: &'a vault_step::econ::DebitStep<'a>,
) -> vault_step::econ_program::CreditInputs<'a> {
    vault_step::econ_program::credit_vector_inputs(f, payer).expect("B's credit at 1")
}

fn object<'a>(f: &std::collections::BTreeMap<&str, &'a [u8]>, ns: &str, addr: &D32) -> &'a [u8] {
    vault_step::econ_program::credit_vector_object(f, ns, addr).expect("the object Core read")
}

fn payer_step<'a>(f: &std::collections::BTreeMap<&str, &'a [u8]>) -> vault_step::econ::StepInputs<'a> {
    vault_step::econ_program::credit_vector_payer(f).expect("A's debit at 2")
}

const NS_MANIFEST: &str = "DSM/economic-admission-manifest/v1";

#[test]
fn cores_credit_step_proves() {
    use vault_step::econ_program::{credit_hints, econ_program};
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let a = payer_step(&f);
    let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit at 2");
    let c = credit_inputs(&f, &payer);
    assert_eq!(c.witness.operation_id, h(vault_step::econ::TAG_OPERATION_ID, &[&c.genesis, &c.device, &c.c_dsm_plus]), "B's operation id");
    let (witness, public) = credit_hints(&c);
    let p = econ_program();
    let t = std::time::Instant::now();
    let (proof, stats) = match lean_vm_core::cpu::prove(&p, &witness, public, 1) {
        Ok(x) => x,
        Err(e) => panic!("the credit did not prove: {e:?}"),
    };
    eprintln!("ECON-CREDIT cycles={} prove_ms={:.0} rows={:?}", stats.cycles, t.elapsed().as_secs_f64() * 1e3, stats.table_heights);
    lean_vm_core::cpu::verify(&p, &public, &proof).expect("verifies");
}

type Hints = Vec<(String, Vec<Vec<primitives::field::F128>>)>;

/// Core's credit with one lie told, to the payer's step, to the credit's inputs, or to the hints; the program must
/// refuse it, and the verifier any proof of a run past the failed check.
fn credit_lie(
    what: &str,
    payer_lie: impl Fn(&mut vault_step::econ::DebitStep<'_>),
    lie: impl Fn(&mut vault_step::econ_program::CreditInputs<'_>),
    hint_lie: impl Fn(&mut Hints),
) {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let a = payer_step(&f);
    let mut payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit at 2");
    payer_lie(&mut payer);
    let mut c = credit_inputs(&f, &payer);
    lie(&mut c);
    let (mut witness, public) = vault_step::econ_program::credit_hints(&c);
    hint_lie(&mut witness);
    common::refused(&vault_step::econ_program::econ_program(), what, &witness, public);
}

/// The hint stream `name`'s only entry, to change.
fn stream<'a>(w: &'a mut Hints, name: &str) -> &'a mut Vec<primitives::field::F128> {
    &mut w.iter_mut().find(|(n, _)| n == name).expect("the stream").1[0]
}

fn flip(v: &mut primitives::field::F128) {
    *v = if *v == primitives::field::F128::from(0u128) { primitives::field::F128::from(1u128) } else { primitives::field::F128::from(0u128) };
}

#[test]
fn a_credit_of_other_terms_is_refused() {
    credit_lie("amount one more", |_| {}, |c| c.amount += 1, |_| {});
    credit_lie("amount one less", |_| {}, |c| c.amount -= 1, |_| {});
    credit_lie("the payer's debit to another device", |p| p.successor.to_device[0] ^= 1, |_| {}, |_| {});
    credit_lie("the payer's debit to another genesis", |p| p.successor.to_genesis[0] ^= 1, |_| {}, |_| {});
    credit_lie("the payer's debit of another amount", |p| p.successor.amount += 1, |_| {}, |_| {});
    // The payer's root before, like the rest of its terms, is what the credit owes: other terms prove a credit
    // owing them, which no carry of the payer states (the facts proof's refusals).
    credit_lie("another payer position as the source", |_| {}, |c| c.witness.source.peer_position += 1, |_| {});
    credit_lie("another payer device as the source", |_| {}, |c| c.witness.source.peer_devid[0] ^= 1, |_| {});
}

#[test]
fn a_credit_of_another_write_set_is_refused() {
    credit_lie("another root before", |_| {}, |c| c.root_prev[0] ^= 1, |_| {});
    credit_lie("a consumed-leaf sibling changed", |_| {}, |c| c.witness.mutations[0].1[200][5] ^= 1, |_| {});
    credit_lie("a balance sibling changed", |_| {}, |c| c.witness.mutations[1].1[3][0] ^= 1, |_| {});
    credit_lie("consumed by another operation", |_| {}, |c| c.c_dsm_plus[0] ^= 1, |_| {});
    credit_lie("the keys in the other order", |_| {}, |_| {}, |w| flip(&mut stream(w, "es_cfirst")[0]));
    credit_lie("the balance told present before", |_| {}, |_| {}, |w| flip(&mut stream(w, "es_present")[0]));
    credit_lie("the keys' meet one level off", |_| {}, |_| {}, |w| {
        let m = stream(w, "es_meet");
        let at = m.iter().position(|v| *v == primitives::field::F128::from(1u128)).expect("one-hot");
        m.swap(at, if at == 0 { 1 } else { at - 1 });
    });
}

#[test]
fn a_credit_naming_other_evidence_is_refused() {
    credit_lie("another witness address", |_| {}, |c| c.manifest.witness_addr[0] ^= 1, |_| {});
    credit_lie("another acceptance address", |_| {}, |c| c.acceptance_addr[0] ^= 1, |_| {});
    credit_lie("another successor address", |_| {}, |c| c.manifest.successor_addr[0] ^= 1, |_| {});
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

/// Core's credit made over again in another shape: B holding `before` already (at position 1) or nothing, and the
/// payer's position chosen so the consumed-source key sorts first or not. The witness is built in Core's form and
/// order (`credit_witness_bytes`, which `credit_witness` decodes), the manifest names it, and the reference's write
/// set check must accept it.
fn reshaped<'a>(
    f: &std::collections::BTreeMap<&str, &'a [u8]>,
    payer: &'a vault_step::econ::DebitStep<'a>,
    q_a: u64,
    before: u64,
) -> vault_step::econ_program::CreditInputs<'a> {
    let mut c = credit_inputs(f, payer);
    let commit = h(TAG_POLICY, &[&ERA_POLICY]);
    let mut source = c.witness.source.clone();
    source.peer_position = q_a;
    let u = vault_step::econ::peer_debit_source_id(&source);
    let kc = vault_step::econ::consumed_source_key(&c.genesis, &c.device, &u);
    let kb = vault_step::econ::balance_key(&c.genesis, &c.device, &commit);
    let oid = c.witness.operation_id;
    let pre: Vec<(D32, D32)> = if before == 0 { vec![] } else { vec![(kb, vault_step::econ::balance_leaf(&kb, &commit, before))] };
    let consumed = (kc, vault_step::econ::consumed_leaf(&kc, &u, &oid));
    let balance = (kb, vault_step::econ::balance_leaf(&kb, &commit, before + c.amount));
    let cfirst = kc < kb;
    let (first, second) = if cfirst { (consumed, balance) } else { (balance, consumed) };
    let s1 = siblings(&first.0, &pre);
    let mid: Vec<(D32, D32)> = pre.iter().filter(|(k, _)| *k != first.0).copied().chain([first]).collect();
    let s2 = siblings(&second.0, &mid);
    let post: Vec<(D32, D32)> = mid.iter().filter(|(k, _)| *k != second.0).copied().chain([second]).collect();
    let cl = CreditLeaf::Consumed { source_id: u, consumer: oid };
    let bl = CreditLeaf::Balance { policy_commit: commit, before, after: before + c.amount };
    source.credit_mutation_index = if cfirst { 1 } else { 0 };
    let mut w = CreditWitness {
        root_prev: subtree(0, &pre),
        root: subtree(0, &post),
        operation_id: oid,
        operation_digest: c.witness.operation_digest,
        mutations: if cfirst { [(cl, s1), (bl, s2)] } else { [(bl, s1), (cl, s2)] },
        source,
        addr: [0; 32],
    };
    let bytes = credit_witness_bytes(&w);
    w = credit_witness(&bytes).expect("the reshaped witness decodes");
    assert_eq!(credit_witness_bytes(&w), bytes);
    credit_write_set(&w, &c.genesis, &c.device, &commit, c.amount).expect("the reference accepts the reshaped credit");
    let (claim, _) = vault_step::econ::claim(f["b_claim_1"]).expect("B's claim at 1");
    let mut m = object(f, NS_MANIFEST, &claim.manifest_addr).to_vec();
    m[36..68].copy_from_slice(&w.addr);
    let (manifest, acceptance) = vault_step::econ::faucet_manifest(&m).expect("the reshaped manifest");
    assert_eq!((manifest.witness_addr, acceptance), (w.addr, c.acceptance_addr));
    c.root_prev = w.root_prev;
    c.position_prev = u64::from(before != 0);
    c.manifest = manifest;
    c.witness = w;
    c.payer_position_prev = q_a - 1;
    c
}

/// The payer's position from 2 at which the consumed-source key sorts first (`cfirst`) or after the balance key.
fn position_for(f: &std::collections::BTreeMap<&str, &[u8]>, cfirst: bool) -> u64 {
    let commit = h(TAG_POLICY, &[&ERA_POLICY]);
    let kb = vault_step::econ::balance_key(&d32(f, "b_genesis"), &d32(f, "b_device"), &commit);
    let (_, w) = (0, credit_witness(object(f, "DSM/economic-transition-witness/v1", &{
        let (claim, _) = vault_step::econ::claim(f["b_claim_1"]).expect("B's claim");
        vault_step::econ::faucet_manifest(object(f, NS_MANIFEST, &claim.manifest_addr)).expect("manifest").0.witness_addr
    }))
    .expect("B's witness"));
    (2..)
        .find(|&q| {
            let mut s = w.source.clone();
            s.peer_position = q;
            let kc = vault_step::econ::consumed_source_key(&d32(f, "b_genesis"), &d32(f, "b_device"), &vault_step::econ::peer_debit_source_id(&s));
            (kc < kb) == cfirst
        })
        .expect("a position")
}

#[test]
fn every_credit_shape_proves() {
    use vault_step::econ_program::{credit_hints, econ_program};
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let p = econ_program();
    for (cfirst, before) in [(true, 0), (true, 7), (false, 0), (false, 7)] {
        let q_a = position_for(&f, cfirst);
        // The payer's step is Core's at 2; the terms owed name position q_a, which the facts proof would refuse.
        let a = payer_step(&f);
        let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit");
        let c = reshaped(&f, &payer, q_a, before);
        let (witness, public) = credit_hints(&c);
        let (proof, stats) = match lean_vm_core::cpu::prove(&p, &witness, public, 1) {
            Ok(x) => x,
            Err(e) => panic!("consumed first {cfirst}, balance before {before}: {e:?}"),
        };
        lean_vm_core::cpu::verify(&p, &public, &proof).expect("verifies");
        eprintln!("ECON-CREDIT consumed first {cfirst}, before {before}, payer at {q_a}: cycles={}", stats.cycles);
    }
}

#[test]
fn a_sibling_is_taken_from_the_default_table_only_when_it_is_the_default_node() {
    use primitives::field::F128;
    use vault_step::econ_program::{credit_hints, econ_program};
    // The second mutation's siblings hold the first's leaf at the keys' meet: told it is the default node there, the
    // program refuses.
    credit_lie("a real sibling flagged as the default node", |_| {}, |_| {}, |w| {
        for name in ["es_def_c", "es_def_b"] {
            stream(w, name).iter_mut().for_each(|v| *v = F128::from(1u128));
        }
    });
    // Unflagged, a default sibling is cut from its bytes as any other: the credit proves, at its greatest cost.
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let a = payer_step(&f);
    let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit at 2");
    let c = credit_inputs(&f, &payer);
    let (mut witness, public) = credit_hints(&c);
    for name in ["es_def_c", "es_def_b"] {
        stream(&mut witness, name).iter_mut().for_each(|v| *v = F128::from(0u128));
    }
    let p = econ_program();
    let (proof, stats) = match lean_vm_core::cpu::prove(&p, &witness, public, 1) {
        Ok(x) => x,
        Err(e) => panic!("every sibling cut from its bytes: {e:?}"),
    };
    lean_vm_core::cpu::verify(&p, &public, &proof).expect("verifies");
    eprintln!("ECON-CREDIT every sibling cut from its bytes: cycles={}", stats.cycles);
}

/// The hint stream `name`'s entry `i`, to change.
fn entry<'a>(w: &'a mut Hints, name: &str, i: usize) -> &'a mut Vec<primitives::field::F128> {
    &mut w.iter_mut().find(|(n, _)| n == name).expect("the stream").1[i]
}

fn bump(v: &mut primitives::field::F128) {
    *v += primitives::field::F128::from(1u128);
}

/// The credit's acceptance part: each lie about the steps taken in, a predecessor's opening, an append or the
/// fact's values is refused. Streams: `ek_bits` is the count after the syncs, then each opening's index and count;
/// `ek_sib` each opening's siblings, then the two appends'.
#[test]
fn a_credit_whose_keys_lie_is_refused() {
    credit_lie("A's predecessor key changed", |_| {}, |_| {}, |w| bump(&mut entry(w, "ek_key", 0)[0]));
    credit_lie("B's predecessor key changed", |_| {}, |_| {}, |w| bump(&mut entry(w, "ek_key", 1)[3]));
    credit_lie("A's predecessor opened in the payer's keys", |_| {}, |_| {}, |w| flip(&mut entry(w, "ek_where", 0)[0]));
    credit_lie("an opening's sibling changed", |_| {}, |_| {}, |w| bump(&mut entry(w, "ek_sib", 0)[7]));
    credit_lie("A's append sibling changed", |_| {}, |_| {}, |w| bump(&mut entry(w, "ek_sib", 2)[0]));
    credit_lie("B's append sibling changed", |_| {}, |_| {}, |w| bump(&mut entry(w, "ek_sib", 3)[63]));
    credit_lie("the count after the syncs one more", |_| {}, |_| {}, |w| flip(&mut entry(w, "ek_bits", 0)[0]));
    credit_lie("A's predecessor at another index", |_| {}, |_| {}, |w| flip(&mut entry(w, "ek_bits", 1)[0]));
    credit_lie("an opening's count past the keys", |_| {}, |_| {}, |w| flip(&mut entry(w, "ek_bits", 2)[5]));
    credit_lie("A's predecessor told absent", |_| {}, |_| {}, |w| flip(&mut stream(w, "ek_a_has")[0]));
    credit_lie("the devices told in the other order", |_| {}, |_| {}, |w| flip(&mut stream(w, "ek_lo")[0]));
    credit_lie("one step fewer taken in", |_| {}, |_| {}, |w| {
        let s = stream(w, "ek_syncs");
        s[0] = vault_step::program::gp(1);
    });
    credit_lie("a step taken in as the other side's", |_| {}, |_| {}, |w| flip(&mut entry(w, "ek_side", 0)[0]));
    credit_lie("the keys after a step taken in changed", |_| {}, |_| {}, |w| bump(&mut entry(w, "ek_sync", 1)[2]));
    credit_lie("A's new key changed", |_| {}, |_| {}, |w| bump(&mut stream(w, "ek_vals")[16]));
    credit_lie("B's new key changed", |_| {}, |_| {}, |w| bump(&mut stream(w, "ek_vals")[23]));
    credit_lie("the parent tip changed (the certificates' message)", |_| {}, |_| {}, |w| bump(&mut stream(w, "ek_vals")[12]));
    credit_lie("the commitment changed (the receipt signatures' message)", |_| {}, |_| {}, |w| bump(&mut stream(w, "ek_vals")[14]));
    credit_lie("another payer AK", |_| {}, |_| {}, |w| bump(&mut stream(w, "ek_vals")[0]));
    credit_lie("the register's keys before changed", |_| {}, |_| {}, |w| bump(&mut stream(w, "es_keys")[0]));
}

/// On Core's vector the step's part of Core's check holds (both ESTABLISH steps taken in, each predecessor opened,
/// both new steps appended), and the digest the program states is the checked part's.
#[test]
fn the_vector_credits_acceptance_part_holds() {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let a = payer_step(&f);
    let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit at 2");
    let c = credit_inputs(&f, &payer);
    let part = vault_step::econ_program::credit_part(&c).expect("the acceptance part holds");
    assert_eq!(c.keys.syncs.len(), 2, "two ESTABLISH steps taken in");
    assert!(c.keys.open_a.is_some() && c.keys.open_b.is_some(), "each predecessor is an ESTABLISH step, opened");
    assert_eq!(part.digest, c.keys.stated(&vault_step::econ_program::payer_carry(&c), &c.device), "what the program states");
}
