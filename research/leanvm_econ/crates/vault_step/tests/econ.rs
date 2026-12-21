//! The economic step's reference against DSM Core: the bytes of one payer step and every digest Core derived of
//! them, as Core's test `a_transfer_debit_step_is_the_vector_the_step_proof_is_pinned_to` made and keeps them.
use std::collections::BTreeMap;
use vault_step::econ::*;
use vault_step::reference::D32;

const VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");

/// The vector's fields: each a name's length, the name, a length as four big-endian bytes, the bytes.
fn fields() -> BTreeMap<&'static str, &'static [u8]> {
    let mut rest = VECTOR;
    let mut fields = BTreeMap::new();
    while let Some((&n, after)) = rest.split_first() {
        let (name, after) = after.split_at(n as usize);
        let (len, after) = after.split_at(4);
        let (value, after) = after.split_at(u32::from_be_bytes(len.try_into().unwrap()) as usize);
        assert!(fields.insert(std::str::from_utf8(name).unwrap(), value).is_none());
        rest = after;
    }
    fields
}

fn d(f: &BTreeMap<&'static str, &'static [u8]>, name: &str) -> D32 {
    f[name].try_into().unwrap()
}

fn inputs(f: &BTreeMap<&'static str, &'static [u8]>) -> StepInputs<'static> {
    StepInputs {
        network: f["network"],
        storage_set_id: d(f, "storage_set_id"),
        genesis: d(f, "genesis"),
        device: d(f, "device"),
        position_prev: u64::from_be_bytes(f["position_prev"].try_into().unwrap()),
        root_prev: d(f, "root_prev"),
        claim: f["claim"],
        manifest: f["manifest"],
        witness: f["witness"],
        successor: f["successor"],
        authority: f["authority"],
    }
}

#[test]
fn the_reference_accepts_cores_step_and_derives_cores_values() {
    let f = fields();
    let step = debit_step(&inputs(&f)).expect("Core validated this step");
    let derived: [(&str, D32); 15] = [
        ("root", step.claim.root),
        ("claim_ref", step.claim.claim_ref),
        ("claim_entry_digest", step.claim.entry_digest),
        ("claim_sign_digest", step.claim.sign_digest),
        ("manifest_addr", step.manifest.addr),
        ("witness_addr", step.witness.addr),
        ("authority_addr", step.authority.addr),
        ("authority_position", step.manifest.authority_position),
        ("successor_addr", step.successor.addr),
        ("operation_digest", step.successor.operation_digest),
        ("c_dsm_plus", step.successor.c_dsm_plus),
        ("operation_id", step.witness.operation_id),
        ("substrate_sign_digest", step.successor.sign_digest),
        ("policy_commit", step.successor.policy_commit),
        ("to_device", step.successor.to_device),
    ];
    for (name, value) in derived {
        assert_eq!(value[..], *f[name], "{name}");
    }
    assert_eq!(step.successor.to_genesis[..], *f["to_genesis"]);
    assert_eq!(step.successor.amount.to_be_bytes()[..], *f["amount"]);
    assert_eq!(step.authority.key[..], *f["ak"]);
    assert_eq!(step.witness.root, step.claim.root);
    assert_eq!(step.claim.position, 2);
    // The signatures owed are the claim's, the authority's two and the successor's, each under the key Core checks
    // it with: the device's key signs three, the genesis root key the delegation.
    assert_eq!(
        step.owed.map(|o| o.message),
        [
            step.claim.sign_digest,
            step.authority.delegation_sign_digest,
            step.authority.transition_sign_digest,
            step.successor.sign_digest
        ]
    );
    assert_eq!(step.owed[0].key[..], *f["ak"]);
    assert_eq!(step.owed[3].key[..], *f["ak"]);
    assert_ne!(step.owed[1].key[..], *f["ak"]);
}

#[test]
fn the_native_tokens_policy_is_the_one_the_vector_carries() {
    let f = fields();
    let successor = f["successor"];
    assert!(successor.windows(ERA_POLICY.len()).any(|w| w == ERA_POLICY));
}

/// One byte of any object changed, anywhere, and the step is refused: every byte a step is read from is held by a
/// decoder, an address, a commitment or a signature.
#[test]
fn a_changed_byte_of_any_object_is_refused() {
    let f = fields();
    let base = inputs(&f);
    for name in ["claim", "manifest", "witness", "successor", "authority"] {
        let bytes = f[name];
        // The first and last bytes, and a spread between: 64 offsets, the same on every run.
        let offsets = (0..64).map(|k| k * (bytes.len() - 1) / 63);
        for at in offsets {
            let mut changed = bytes.to_vec();
            changed[at] ^= 1;
            let mut i = base;
            match name {
                "claim" => i.claim = &changed,
                "manifest" => i.manifest = &changed,
                "witness" => i.witness = &changed,
                "successor" => i.successor = &changed,
                _ => i.authority = &changed,
            }
            assert!(debit_step(&i).is_err(), "{name} with byte {at} changed was accepted");
        }
    }
}

/// What the unsigned checks leave to the signatures is exactly the signatures: a changed signature byte passes
/// them and fails the step.
#[test]
fn a_changed_signature_passes_the_unsigned_checks_only_where_no_address_holds_it() {
    let f = fields();
    let base = inputs(&f);
    // The claim's signature is the envelope's tail and no address in the step covers the envelope.
    let mut claim = f["claim"].to_vec();
    let last = claim.len() - 1;
    claim[last] ^= 1;
    let mut i = base;
    i.claim = &claim;
    assert!(debit_step_unsigned(&i).is_ok());
    assert_eq!(debit_step(&i), Err(Refused("SignatureInvalid")));
    // The successor's is under the manifest's address of the evidence.
    let mut successor = f["successor"].to_vec();
    let last = successor.len() - 1;
    successor[last] ^= 1;
    let mut i = base;
    i.successor = &successor;
    assert_eq!(
        debit_step_unsigned(&i).map(|_| ()),
        Err(Refused("SubstrateEvidenceMismatch"))
    );
}

#[test]
fn a_step_from_another_state_or_for_another_device_is_refused() {
    let f = fields();
    let base = inputs(&f);
    let refused = |change: &dyn Fn(&mut StepInputs<'static>), why: &'static str| {
        let mut i = base;
        change(&mut i);
        assert_eq!(debit_step(&i).map(|_| ()), Err(Refused(why)));
    };
    refused(&|i| i.root_prev[0] ^= 1, "PreRootIsNotThePredecessor");
    refused(&|i| i.position_prev = 0, "PositionIsNotSuccessor");
    refused(&|i| i.position_prev = 2, "PositionIsNotSuccessor");
    refused(&|i| i.position_prev = u64::MAX, "PositionIsNotSuccessor");
    refused(&|i| i.storage_set_id[31] ^= 1, "the claim names another register");
    refused(&|i| i.network = b"dsm-mainnet", "RegisterNotResolvable");
    refused(
        &|i| i.genesis[0] ^= 1,
        "P0: presented genesis parameters do not recompute to g_o",
    );
    refused(&|i| i.device[0] ^= 1, "DeviceMismatch");
}

/// The fold is the tree's: the vector's siblings open the balance before under the root before, and the balance
/// after under the root after, at the key Core derives.
#[test]
fn the_balance_leaf_folds_to_both_roots() {
    let f = fields();
    let w = witness(f["witness"]).unwrap();
    let key = balance_key(&d(&f, "genesis"), &d(&f, "device"), &w.policy_commit);
    assert_eq!(w.before - w.after, 0x0A0B);
    assert_eq!(
        root_from_path(&key, balance_leaf(&key, &w.policy_commit, w.before), &w.siblings),
        d(&f, "root_prev")
    );
    assert_eq!(
        root_from_path(&key, balance_leaf(&key, &w.policy_commit, w.after), &w.siblings),
        d(&f, "root")
    );
    // A removed leaf is the absent leaf, not a hash of zero.
    assert_eq!(balance_leaf(&key, &w.policy_commit, 0), [0; 32]);
}

/// Core's second step, at position 3, follows the first: the reference accepts it from the state the first leaves
/// and derives Core's values for it.
#[test]
fn the_second_step_follows_the_first() {
    let f = vector_fields(VECTOR).expect("the vector's container");
    let [a, b] = vector_steps(&f).expect("two steps");
    let first = debit_step(&a).expect("Core validated the first");
    let second = debit_step(&b).expect("Core validated the second");
    assert_eq!(second.witness.root_prev, first.witness.root);
    assert_eq!(second.claim.position, 3);
    for (name, value) in [
        ("next_root", second.claim.root),
        ("next_claim_ref", second.claim.claim_ref),
        ("next_manifest_addr", second.manifest.addr),
        ("next_operation_digest", second.successor.operation_digest),
        ("next_substrate_sign_digest", second.successor.sign_digest),
    ] {
        assert_eq!(value[..], *f[name], "{name}");
    }
    // The second step from the state before the first is refused.
    assert!(
        debit_step(&StepInputs {
            root_prev: a.root_prev,
            ..b
        })
        .is_err()
    );
}

/// Each claim's field 10 (schema 3, Core's `parent_claim_ref`) is the entry digest of the claim at the position
/// before; the claim at position 1 names `lineage::activation_parent`.
#[test]
fn each_claim_names_the_claim_before() {
    let f = fields();
    let (first, _) = vector_first(&f).expect("position 1");
    let [a, b] = vector_steps(&f).expect("positions 2 and 3");
    let c = |bytes: &[u8]| claim(bytes).expect("a schema-3 claim").0;
    let (c1, c2, c3) = (c(first.claim), c(a.claim), c(b.claim));
    assert_eq!((c1.position, c2.position, c3.position), (1, 2, 3));
    assert_eq!(c1.parent_claim_ref, activation_parent(), "position 1 names the activation parent");
    assert_eq!(c2.parent_claim_ref, c1.entry_digest, "position 2 names position 1's claim");
    assert_eq!(c3.parent_claim_ref, c2.entry_digest, "position 3 names position 2's claim");
}

#[test]
fn cores_witness_and_manifest_bytes_are_rebuilt() {
    let f = fields();
    let step = debit_step(&inputs(&f)).expect("Core validated this step");
    assert_eq!(witness_bytes(&step.witness), f["witness"]);
    let m = &step.manifest;
    assert_eq!(manifest_bytes(&m.authority_position, &m.witness_addr, &m.authority_addr, &m.successor_addr), f["manifest"]);
}

/// A46's `c_0` as the reference computes it: over the network, the device and the empty tree's root, which is Core's.
#[test]
fn the_activation_root_is_the_empty_trees() {
    let mut node = [0u8; 32];
    for _ in 0..256 {
        node = vault_step::reference::h(b"DSM/economic-smt-node/v1", &[&node, &node]);
    }
    assert_eq!(empty_root(), node);
    let f = fields();
    let step = debit_step(&inputs(&f)).expect("Core validated this step");
    let c = &step.claim;
    assert_eq!(
        activation_commitment(&c.storage_set_id, &c.genesis, &c.device),
        vault_step::reference::h(TAG_ACTIVATION, &[&c.storage_set_id, &c.genesis, &c.device, &node])
    );
}
