use super::cells::{count, pack_16_bytes};
use super::deferred::{DeferredBytecodeClaim, bytecode_sums, bytecode_value, bytecode_vars};
use super::error::AggregateError;
use super::guest::{compile_guest, guest_source, unified_guest};
use super::hints::{FORGE, Forgery, Hints};
use super::placeholders::placeholder_map;
use super::proof::{AggregateProof, decode, encode};
use super::statement::{CLAIM_GROUP, claim_list_digest, list_split};
use super::*;
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::Program;
use isa::Prover;
use keccak256::{hash, hash_pair};
use lean_da::{BLOB_SYMBOLS, CELL_SYMBOLS, CELLS_PER_ROW, Codeword, DA_MAX_ROWS, Hash};
use lean_sphincs::LeanSphincsSignature;
use lean_vm_core::StableProver;
use lean_vm_core::cpu::{execute, from_scalar, to_scalar};
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use primitives::field::F128;
use rand::SeedableRng;
use rand::rngs::StdRng;
use zkdsl_compiler::{compile, parse_with_replacements};

use crate::signers_cache::{
    LeanSphincsSigner, LeanXmssSigner, get_lean_sphincs_signers, get_signers, get_signers_for, message, message_for,
};

/// A second cached message, sorting after [`message`]; signer `i` holds the same
/// pubkey under both, at another leaf index.
const MESSAGE_B: u32 = 2;
const SMALL_LEAF_SIZE: usize = 6;

/// An aggregate's claims and proof.
type Node = (AggregateClaims, AggregateProof);

/// [`aggregate`](super::aggregate) on the stable prover at the test rate, without the statistics.
fn aggregate(
    children: &[Node],
    raw_lean_xmss: Vec<LeanXmssSigner>,
    raw_lean_sphincs: Vec<LeanSphincsSigner>,
    blobs: Option<&lean_da::BlobMatrix>,
    output: OutputClaims,
) -> Result<Node, AggregateError> {
    StableProver::init();
    let rate = lean_vm_core::pcs::TEST_LOG_INV_RATE;
    super::aggregate::<StableProver>(children, raw_lean_xmss, raw_lean_sphincs, blobs, output, rate)
        .map(|(claims, proof, _)| (claims, proof))
}

/// A node publishing every claim it covers, which must aggregate and verify.
fn prove(children: &[Node], raw_lean_xmss: &[LeanXmssSigner], raw_lean_sphincs: &[LeanSphincsSigner]) -> Node {
    let node = aggregate(
        children,
        raw_lean_xmss.to_vec(),
        raw_lean_sphincs.to_vec(),
        None,
        OutputClaims::All,
    )
    .expect("aggregates");
    assert!(node.1.verify(&node.0), "verifies");
    node
}

/// The blobs' matrix, `None` for no blobs.
fn matrix(blobs: &[lean_da::Blob]) -> Option<lean_da::BlobMatrix> {
    (!blobs.is_empty()).then(|| lean_da::BlobMatrix::build(blobs).unwrap())
}

fn da_rows(n_rows: usize, seed: u64) -> Vec<lean_da::Blob> {
    let mut rng = StdRng::seed_from_u64(seed);
    let symbols: Vec<u128> = (0..n_rows * BLOB_SYMBOLS)
        .map(|_| rand::Rng::random(&mut rng))
        .collect();
    symbols.as_chunks().0.to_vec()
}

/// Aggregating this fails in the guest's run once `forgery` edits the node's hints.
fn assert_forgery_rejected(
    forgery: Forgery,
    children: &[Node],
    raw: Vec<LeanXmssSigner>,
    sphincs: Vec<LeanSphincsSigner>,
    blobs: &[lean_da::Blob],
) {
    FORGE.with(|forge| *forge.borrow_mut() = Some(forgery));
    let result = aggregate(children, raw, sphincs, matrix(blobs).as_ref(), OutputClaims::All);
    assert!(
        result.err() == Some(AggregateError::ProvingFailed),
        "a forged hint is rejected"
    );
}

/// The guest's helpers under a `main` of their own, compiled at the bytecode size `2^kbc`.
fn guest_snippet(main: &str, kbc: usize) -> Program {
    let (helpers, _) = guest_source(GuestVersion::V1).split_once("\ndef main():").unwrap();
    let source = format!("{helpers}\ndef main():\n{main}");
    Program::from(compile(
        &parse_with_replacements(&source, &placeholder_map(GuestVersion::V1, kbc)).unwrap(),
    ))
}

#[test]
fn the_wire_layout_is_pinned() {
    let le = u64::to_le_bytes;
    let (point, proof) = (vec![F128::new(1, 2), F128::new(4, 5)], vec![9, 8, 7]);
    let bytes = encode(&point, &proof);
    assert_eq!(bytes, [&le(2)[..], &le(1), &le(2), &le(4), &le(5), &proof].concat());
    assert_eq!(decode(&bytes), Some((point, &proof[..])));
    // A count beyond the input, or beyond any input, fails whatever it claims.
    assert_eq!(decode(&[&le(3)[..], &bytes[8..]].concat()), None);
    assert_eq!(decode(&le(u64::MAX)), None);
}

/// The guest compiles to one program, always.
///
/// `unified_guest` finds a fixed point by compiling repeatedly and comparing
/// the result's log size, so a compiler that read a hash seed would not just
/// produce two incompatible transcripts, it could fail to converge at all.
/// The small programs in `zkdsl_compiler`'s `determinism` suite pin the
/// digests; this pins the one program large enough to hit every path that
/// walks a map. A fixed `kbc` is enough: reproducibility does not depend on
/// the size being the fixed point.
#[test]
fn guest_compiles_reproducibly() {
    let (one, two) = (compile_guest(GuestVersion::V1, 20), compile_guest(GuestVersion::V1, 20));
    assert_eq!(
        format!("{:?}", one.prog),
        format!("{:?}", two.prog),
        "two compilations of the guest produced different bytecode, \
             so the compiler is reading a hash seed"
    );
}

/// The program every proof made so far was made with. A proof is checked against a statement that leads with this
/// digest, so a change to it, by a change to the guest's source, its constants or the compiler, leaves every
/// earlier proof unverifiable. The economic programs are added as another program beside this one; this value
/// changes only with a change to what earlier proofs are checked against, said as such.
#[test]
fn the_first_program_is_the_one_earlier_proofs_were_made_with() {
    let iv: String = unified_guest()
        .bytecode()
        .fiat_shamir_iv()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(iv, FIRST_PROGRAM_IV);
}

const FIRST_PROGRAM_IV: &str = "7a92f6c0f0c6ef30ed4c73cd6d93d3aa6db401714d3ad2052d65a7ea3ab01a9d";

/// The guest builds a leanXMSS address as its type's cell plus `lo`,
/// `hi · 2^32` and `step · 2^61` in the low lane, and the top layer's flag, which
/// must be the native address's bytes.
#[test]
fn guest_addresses_are_the_native_ones() {
    let cell = |tw| pack_16_bytes(&lean_xmss::internals::address(&tw));
    let top = cell(lean_xmss::internals::tweak(0, lean_xmss::internals::TOP, 0));
    for tag in [
        lean_xmss::internals::TWEAK_CHAIN,
        lean_xmss::internals::TWEAK_LEAF,
        lean_xmss::internals::TWEAK_NODE,
        lean_xmss::internals::TWEAK_MSG,
    ] {
        for layer in 0..2 {
            for (hi, lo, step) in [(0u32, 0u32, 0usize), (5, 0x1234_5678, 2), (16, u32::MAX, 0)] {
                let tw = lean_xmss::internals::tweak(tag, lean_xmss::internals::layer_hi(layer, hi), lo).step(step);
                let fields = F128::new(u64::from(lo) | u64::from(hi) << 32 | (step as u64) << 61, 0);
                let guest =
                    cell(lean_xmss::internals::tweak(tag, 0, 0)) + fields + if layer == 1 { top } else { F128::ZERO };
                assert_eq!(guest, cell(tw));
            }
        }
    }
}

/// A leaf of both schemes, each list in its own region, with no blobs and so no root. One leanSPHINCS pubkey signs
/// two messages, the repeat the statement allows: two claims, ordered by the pair, each needing its own signature.
/// Generated here rather than cached, the cache holding one message per pubkey.
#[test]
fn aggregate_mixed_leaf() {
    let secret_key = [77; lean_sphincs::SECRET_KEY_LEN];
    let public_key = lean_sphincs::key_gen(&secret_key);
    let mut sphincs = get_lean_sphincs_signers::<StableProver>(3);
    for tag in [3u8, 9] {
        let signed: lean_sphincs::Message = std::array::from_fn(|i| tag.wrapping_mul(i as u8 + 1));
        sphincs.push((public_key, signed, lean_sphincs::sign(&secret_key, &signed)));
    }
    let leaf = prove(&[], &get_signers::<StableProver>(3), &sphincs);
    assert_eq!((leaf.0.lean_xmss.len(), leaf.0.lean_sphincs.len()), (3, 5));
    assert_eq!(leaf.0.lean_xmss[0].1, message());
    assert_eq!(leaf.0.da_commitment, None);
    let twice: Vec<_> = leaf.0.lean_sphincs.iter().filter(|(pk, _)| *pk == public_key).collect();
    assert!(
        twice.len() == 2 && twice[0].1 < twice[1].1,
        "the same pubkey twice, ordered by the message"
    );
}

/// A leanSPHINCS signature's digest and openings are bound in-circuit: a node whose
/// hints put the digest's unused bytes off by one, order a FORS node and its sibling
/// the other way, or give a layer another counter fails the guest's run.
#[test]
fn forged_lean_sphincs_hints_are_rejected() {
    let signers = get_lean_sphincs_signers::<StableProver>(1);
    let forgeries: [Forgery; 3] = [
        Box::new(|hints: &mut Hints| hints.entry_mut("sp_unused", 0)[0] *= count(1)),
        Box::new(|hints: &mut Hints| hints.entry_mut("sp_fors_nodes", 0).swap(0, 1)),
        Box::new(|hints: &mut Hints| hints.entry_mut("sp_counter", 1)[0] *= count(1)),
    ];
    for forgery in forgeries {
        assert_forgery_rejected(forgery, &[], vec![], signers.clone(), &[]);
    }
}

/// A leanXMSS signature's leaf index and codeword are bound in-circuit: a node whose
/// hints change the index, dispatch a path window other than the index's, or
/// dispatch a digit group other than the digest's fails the guest's run.
#[test]
fn forged_lean_xmss_hints_are_rejected() {
    let signers = get_signers::<StableProver>(1);
    let forgeries: [Forgery; 3] = [
        Box::new(|hints: &mut Hints| hints.entry_mut("lx_index", 0)[0] += F128::ONE),
        Box::new(|hints: &mut Hints| hints.entry_mut("lx_windows", 0)[0] *= count(1)),
        Box::new(|hints: &mut Hints| hints.entry_mut("lx_digits", 0)[0] *= count(1)),
    ];
    for forgery in forgeries {
        assert_forgery_rejected(forgery, &[], signers.clone(), vec![], &[]);
    }
}

/// The guest reads each child's root off its statement and publishes the one the
/// node picks, which must be its own with blobs: a child's root other than the one
/// its proof carries, a pick past the children, a child's root picked over the
/// node's blobs, or a membership challenge other than the root's fails the guest's run.
#[test]
fn forged_da_hints_are_rejected() {
    let child = aggregate(
        &[],
        get_signers::<StableProver>(SMALL_LEAF_SIZE),
        vec![],
        matrix(&da_rows(1, 7)).as_ref(),
        OutputClaims::All,
    )
    .unwrap();
    let forgeries: [(Forgery, bool); 4] = [
        (
            Box::new(|hints: &mut Hints| hints.entry_mut("child_da", 0)[0] += F128::ONE),
            false,
        ),
        (
            Box::new(|hints: &mut Hints| hints.entry_mut("da_pick", 0)[0] *= count(2)),
            false,
        ),
        (
            Box::new(|hints: &mut Hints| hints.entry_mut("da_pick", 0)[0] = count(0)),
            true,
        ),
        (
            Box::new(|hints: &mut Hints| hints.entry_mut("da_challenge", 0)[0] += F128::ONE),
            true,
        ),
    ];
    for (forgery, with_blobs) in forgeries {
        let blobs = if with_blobs { da_rows(1, 8) } else { vec![] };
        assert_forgery_rejected(forgery, std::slice::from_ref(&child), vec![], vec![], &blobs);
    }
}

/// The child's opening rides in as hints: a forged opened row or cap node fails the guest's Merkle check.
#[test]
fn forged_opening_hints_are_rejected() {
    let child = prove(&[], &get_signers::<StableProver>(SMALL_LEAF_SIZE), &[]);
    let forgeries: [Forgery; 2] = [
        Box::new(|hints: &mut Hints| hints.entry_mut("merkle_leaf_rows", 0)[0] += F128::ONE),
        Box::new(|hints: &mut Hints| hints.entry_mut("merkle_caps", 0)[4] += F128::ONE),
    ];
    for forgery in forgeries {
        assert_forgery_rejected(forgery, std::slice::from_ref(&child), vec![], vec![], &[]);
    }
}

/// The log sizes of the two pieces a child's `BLAKE3` table is committed in ride in as hints, which the guest
/// certifies against the child's announced rows: this child has none, so its pieces are of `2^2` rows and `2^0`,
/// and any other size for either fails the guest's run.
#[test]
fn forged_blake3_piece_hints_are_rejected() {
    let child = prove(&[], &get_signers::<StableProver>(SMALL_LEAF_SIZE), &[]);
    assert_eq!(verifier::layout::blake3_pieces(0, verifier::layout::TABLE_LOG_FLOORS[verifier::layout::OP_BLAKE3]), [2, 0]);
    for (piece, log) in [(0, 1), (0, 3), (1, 1), (1, 2)] {
        let forgery: Forgery =
            Box::new(move |hints: &mut Hints| hints.entry_mut("blake3_pieces", 0)[piece] = count(log));
        assert_forgery_rejected(forgery, std::slice::from_ref(&child), vec![], vec![], &[]);
    }
}

/// Flock's part of a child's verification and the matrix batch ride in as hints: a forged lincheck matrix part, a
/// forged batch round or a forged reduced value fails the guest's run; a forged leaf matrix value changes the
/// statement, which the guest's own digest then refuses; and a proof whose deferred matrix point is moved verifies
/// for nothing, the outer verifier recomputing the values there.
#[test]
fn forged_flock_hints_are_rejected() {
    let signers = get_signers::<StableProver>(SMALL_LEAF_SIZE);
    let child = prove(&[], &signers, &[]);
    let forgeries: [Forgery; 4] = [
        Box::new(|hints: &mut Hints| hints.entry_mut("flock_matrix", 0)[0] += F128::ONE),
        Box::new(|hints: &mut Hints| hints.entry_mut("mat_stars_hint", 0)[0] += F128::ONE),
        Box::new(|hints: &mut Hints| hints.entry_mut("mat_stars_hint", 0)[1] += F128::ONE),
        Box::new(|hints: &mut Hints| hints.entry_mut("mat_sumcheck_msgs", 0)[3] += F128::ONE),
    ];
    for forgery in forgeries {
        assert_forgery_rejected(forgery, std::slice::from_ref(&child), vec![], vec![], &[]);
    }
    for value in [1, 2] {
        assert_forgery_rejected(
            Box::new(move |hints: &mut Hints| hints.entry_mut("leaf_defer", 0)[value] += F128::ONE),
            &[],
            signers.clone(),
            vec![],
            &[],
        );
    }
    // The child's own Flock words, as the guest reads them off its proof stream: each tampered one is refused.
    let defer = super::deferred::DeferredClaim::recompute(
        GuestVersion::V1,
        child.1.bytecode_point.clone(),
        child.1.matrix_point.clone(),
    );
    let pi = super::statement::statement_digest(GuestVersion::V1, &child.0, None, &defer);
    let summary = verifier::verify_execution(
        unified_guest().bytecode(),
        &lean_vm_core::cpu::public_input_bytes(&pi),
        &child.1.proof,
    )
    .expect("the child verifies");
    let flock = summary.flock_scalars;
    for at in [
        flock.start,
        flock.start + 70,
        (flock.start + flock.end) / 2,
        flock.end - 1,
    ] {
        assert_forgery_rejected(
            Box::new(move |hints: &mut Hints| hints.entry_mut("stream", 0)[at] += F128::ONE),
            std::slice::from_ref(&child),
            vec![],
            vec![],
            &[],
        );
    }
    let node = prove(std::slice::from_ref(&child), &[], &[]);
    let mut moved = node.1.clone();
    moved.matrix_point[5] += F128::ONE;
    assert!(!moved.verify(&node.0), "a moved deferred matrix point verifies nothing");
    let bytes = node.1.to_bytes();
    assert!(super::AggregateProof::from_bytes(&bytes).is_some_and(|p| p.verify(&node.0)));
}

#[test]
fn guest_column_selectors_match_native_eq() {
    let kbc = 18;
    let guest = guest_snippet(
        r#"    # The selector tables read whole nibbles of coordinates, zero past the stack.
    point = HeapBuf(4 * SEL_NIBBLES)
    hint_witness(point[0:MAX_STACK_LOG], "point")
    for k in unroll(MAX_STACK_LOG, 4 * SEL_NIBBLES):
        point[GEN ** k] = 0
    point1 = HeapBuf(4 * SEL_NIBBLES)
    for k in unroll(0, 4 * SEL_NIBBLES):
        point1[GEN ** k] = 1 + point[GEN ** k]
    sel_eq = selector_tables(point, point1)
    g_squares = exponent_tables()
    sel_g = g_squares * GEN ** SIZE_BITS
    offset = hint_witness("offset")
    kappa_g = hint_witness("kappa")
    weight = match(log(kappa_g), range(0, N_COLUMN_LOGS), lambda kappa: column_selector(offset, sel_eq, sel_g, kappa))
    public = GEN ** 0
    assert public[1] == weight
    return
"#,
        kbc,
    );
    let mut rng = StdRng::seed_from_u64(813);
    for mu in verifier::min_execution_stacked_log(kbc)..=verifier::MAX_STACKED_LOG {
        let mut point: Vec<F128> = (0..mu)
            .map(|_| {
                let (c0, c1) = rand::Rng::random(&mut rng);
                F128::new(c0, c1)
            })
            .collect();
        point.resize(verifier::MAX_STACKED_LOG, F128::ZERO);
        for kappa in 0..=mu {
            let mask = ((1usize << mu) - 1) & !((1usize << kappa) - 1);
            for offset in [0, mask, 0x0555_5555 & mask] {
                let selector: Vec<_> = (kappa..mu).map(|k| F128::new(((offset >> k) & 1) as u64, 0)).collect();
                let expected = selector
                    .iter()
                    .zip(&point[kappa..mu])
                    .fold(F128::ONE, |acc, (&s, &r)| acc * (F128::ONE + s + r));
                let mut hints = Hints::default();
                hints.push("point", point.clone());
                hints.push("offset", vec![count(offset)]);
                hints.push("kappa", vec![count(kappa)]);
                let execution = execute(&guest, &hints.0, [expected, F128::ZERO]).unwrap();
                assert!(execution.unconstrained_reads.is_empty());
            }
        }
    }
}

/// The right leaf holds more claims than one loop frame of its list hashes
/// ([`CLAIM_GROUP`]), so both that leaf and the parent rebuilding it run the
/// list's group loop and then a partial last group, while the left leaf's list is
/// a partial group alone. The leaves share three signers, so the parent rebuilds the
/// right list on the walk that allows repeated slots (`child_claim_list_any`).
#[test]
fn aggregate_two_to_one() {
    let big = 2 * CLAIM_GROUP + 3;
    let signers = get_signers::<StableProver>(SMALL_LEAF_SIZE + big);
    let left = prove(&[], &signers[..SMALL_LEAF_SIZE], &[]);
    let right = prove(&[], &signers[SMALL_LEAF_SIZE - 3..], &[]);
    let cover = super::coverage::plan_coverage(&[], &[], &[left.clone(), right.clone()], None).unwrap();
    assert!(
        !cover.lean_xmss.children[1].is_sorted_by(|a, b| a < b),
        "the right list takes the repeated-slot walk"
    );
    // A child whose claims are out of order, or whose proof the replay cannot walk, is refused before proving.
    let node_of = |left: Node| aggregate(&[left, right.clone()], vec![], vec![], None, OutputClaims::All).err();
    let mut unsorted = left.clone();
    unsorted.0.lean_xmss.reverse();
    assert_eq!(node_of(unsorted), Some(AggregateError::InvalidChild));
    let mut cut = left.clone();
    cut.1.proof.stream.truncate(cut.1.proof.stream.len() / 2);
    assert_eq!(node_of(cut), Some(AggregateError::InvalidChild));
    let node = prove(&[left, right], &[], &[]);
    assert_eq!(node.0.lean_xmss.len(), SMALL_LEAF_SIZE + big);
}

/// A LeanDA payload of the most blobs a node takes, proven without signatures and published in the statement. The
/// node has to reach the native committer's root, and the aggregate verifies against the receiver's claims only.
#[test]
fn aggregate_with_a_da_payload() {
    let rows = da_rows(DA_MAX_ROWS, 97);
    let matrix = lean_da::BlobMatrix::build(&rows).unwrap();
    let node = aggregate(&[], vec![], vec![], Some(&matrix), OutputClaims::All).expect("node aggregates");
    let expected = AggregateClaims {
        da_commitment: Some(matrix.commitment()),
        ..AggregateClaims::default()
    };
    assert_eq!(node.0, expected, "the guest committed to something else");
    // The receiver's own claims verify, any others fail.
    let bytes = node.1.to_bytes();
    let received = AggregateProof::from_bytes(&bytes).unwrap();
    assert!(received.verify(&expected));
    let other = AggregateClaims {
        da_commitment: Some([0; 32]),
        ..AggregateClaims::default()
    };
    assert!(!received.verify(&other));
    let claim = (
        LeanXmssPublicKey::from_bytes(&[0; lean_xmss::PUB_KEY_SIZE]),
        [0; lean_xmss::MESSAGE_LEN],
    );
    let unsorted = AggregateClaims {
        lean_xmss: vec![claim, claim],
        ..expected.clone()
    };
    assert!(!received.verify(&unsorted));
    let trailing = AggregateProof::from_bytes(&[&bytes[..], &[0]].concat());
    assert!(trailing.is_none());
}

/// A node publishes a root it holds, and with blobs only their matrix's.
#[test]
fn invalid_da_selections_are_rejected_before_building_the_proof() {
    let select = AggregateClaims {
        da_commitment: Some([0xa5; 32]),
        ..AggregateClaims::default()
    };
    let blobs = matrix(&da_rows(1, 3));
    let with = |blobs: Option<&lean_da::BlobMatrix>, declare: &AggregateClaims| {
        aggregate(&[], vec![], vec![], blobs, OutputClaims::Only(declare)).unwrap_err()
    };
    assert_eq!(
        with(None, &select),
        AggregateError::InvalidInput("the requested DA root is not a child's")
    );
    let blobs_root = AggregateError::InvalidInput("a node with blobs publishes their root");
    assert_eq!(with(blobs.as_ref(), &select), blobs_root);
    assert_eq!(with(blobs.as_ref(), &AggregateClaims::default()), blobs_root);
}

/// A proof carries one blob matrix. A node without blobs passes on one child's
/// root, the first's by default or the one it selects, or none; a node with blobs
/// publishes their matrix's, whatever its children hold.
#[test]
fn a_node_passes_on_one_childs_da_root() {
    let signers = get_signers::<StableProver>(SMALL_LEAF_SIZE);
    let mut children = vec![prove(&[], &signers, &[])];
    for (n_rows, seed) in [(1, 509), (2, 510)] {
        let rows = da_rows(n_rows, seed);
        children.push(aggregate(&[], signers.clone(), vec![], matrix(&rows).as_ref(), OutputClaims::All).unwrap());
    }
    let (first, second) = (
        children[1].0.da_commitment.unwrap(),
        children[2].0.da_commitment.unwrap(),
    );
    assert_ne!(first, second);
    let pass_on = |selected: Option<Option<[u8; 32]>>, blobs: &[lean_da::Blob]| {
        let declare = selected.map(|da_commitment| AggregateClaims {
            lean_xmss: children[0].0.lean_xmss.clone(),
            lean_sphincs: vec![],
            da_commitment,
            vaults: vec![],
        });
        let node = aggregate(
            &children,
            vec![],
            vec![],
            matrix(blobs).as_ref(),
            declare.as_ref().map_or(OutputClaims::All, OutputClaims::Only),
        )
        .unwrap();
        assert!(node.1.verify(&node.0));
        node.0.da_commitment
    };
    assert_eq!(pass_on(None, &[]), Some(first));
    assert_eq!(pass_on(Some(Some(second)), &[]), Some(second));
    assert_eq!(pass_on(Some(None), &[]), None);
    let rows = da_rows(1, 511);
    assert_eq!(
        pass_on(None, &rows),
        Some(lean_da::BlobMatrix::build(&rows).unwrap().commitment())
    );

    // Passed on again, one level up.
    let middle = prove(&children[1..], &[], &[]);
    let top = prove(&[children[0].clone(), middle], &[], &[]);
    assert_eq!(top.0.da_commitment, Some(first));
}

/// A list hash's split is advice the guest then dispatches on, so the claim count
/// after the last group has to be bounded before the `match`: a negative
/// exponent that satisfies the product identity must fail the range check in
/// `list_split` itself, not reach the dispatch as a wild jump.
#[test]
fn list_split_rejects_a_negative_rest() {
    let guest = guest_snippet(
        r#"    n_g = hint_witness("n")
    bigs, body, rest = list_split(n_g)
    public = GEN ** 0
    assert public[1] == body
    assert public[GEN] == rest
    return
"#,
        20,
    );
    let split = |body: F128, rest: F128| {
        let mut hints = Hints::default();
        hints.push("n", vec![count(6)]);
        hints.push("signers_split", vec![count(0), body, rest]);
        execute(&guest, &hints.0, [body, rest])
    };
    // Six claims: no whole group, then six.
    assert!(split(count(0), count(6)).is_ok());
    // One group and -11 claims after it: the product identity holds, the range
    // check must not.
    let negative = count(11).inv();
    let Err(err) = split(count(1), negative) else {
        panic!("a negative last-block count was accepted");
    };
    assert!(err.to_string().contains("list_split"), "rejected elsewhere: {err}");
}

/// `grind_check` rebuilds a lane from bit windows: an honest run cannot show a proof of work
/// is checked, so this pins that a set bit below the window fails and one at or above it passes.
#[test]
fn grind_check_reads_the_low_bits() {
    let guest = guest_snippet(
        r#"    word = hint_witness("w")
    grind_check(word, exponent_tables() * GEN ** WIN_TAB_AT, 3)
    return
"#,
        20,
    );
    let check = |lane: u64| {
        let mut hints = Hints::default();
        hints.push("w", vec![F128::new(lane, 0x0123_4567_89AB_CDEF)]);
        execute(&guest, &hints.0, [F128::ZERO, F128::ZERO])
    };
    for lane in [0, 0b1000, 1 << 63, 0xFEDC_BA98_7654_3218] {
        assert!(check(lane).is_ok(), "{lane:#x} has its low 3 bits zero");
    }
    for lane in [1, 0b100, 0xFEDC_BA98_7654_321A] {
        assert!(check(lane).is_err(), "{lane:#x} has a low bit set");
    }
}

/// The guest accepts committed codewords, and rejects a matrix with one symbol of
/// one row flipped, in either limb, though its root and vector are that matrix's: the row is no codeword.
#[test]
fn da_guest_checks_codeword_membership() {
    let guest = guest_snippet(
        r#"    byte_bits = HeapBuf(SP_BYTE_VALUES)
    for v in unroll(0, SP_BYTE_VALUES):
        byte_bits[GEN ** v] = v
    r0, r1, z = da_verify(byte_bits)
    digest = StackBuf(2)
    keccak([r0, r1], [z, 0], digest)
    public = GEN ** 0
    assert public[1] == digest[0]
    assert public[GEN] == digest[1]
    return
"#,
        20,
    );
    let blobs = da_rows(3, 101);
    let witness = lean_da::BlobMatrix::build(&blobs).unwrap();
    let rows: Vec<Codeword> = (0..blobs.len()).map(|i| *witness.row(i).unwrap()).collect();
    assert_eq!(da_root(&rows), witness.commitment());
    let verify = |rows: &[Codeword]| {
        let commitment = da_root(rows);
        let mut hints = Hints::default();
        hints.push(
            "da_challenge",
            vec![from_scalar(verifier::da::membership_challenge(&commitment))],
        );
        hints.push("da_n_blobs", vec![count(rows.len())]);
        for row in rows {
            for j in 0..CELLS_PER_ROW {
                let cell = &row.as_chunks::<CELL_SYMBOLS>().0[j];
                hints.push("da_symbols", cell.iter().map(|&w| F128::from(w)).collect());
            }
        }
        execute(
            &guest,
            &hints.0,
            hash_to_scalars(&verifier::da::digest(Some(commitment))),
        )
    };
    assert!(verify(&rows).unwrap().unconstrained_reads.is_empty());
    for (position, flip) in [(0, 1), (BLOB_SYMBOLS + 5, 1 << 64)] {
        let mut corrupted = rows.clone();
        corrupted[1][position] ^= flip;
        assert!(verify(&corrupted).is_err(), "a flip of {flip:#x} at {position} passed");
    }
}

/// The commitment to rows that need not be codewords, rebuilt as `BlobMatrix::build` does it.
fn da_root(rows: &[Codeword]) -> Hash {
    fn root(mut level: Vec<Hash>) -> Hash {
        while level.len() > 1 {
            level = level.chunks(2).map(|pair| hash_pair(&pair[0], &pair[1])).collect();
        }
        level[0]
    }
    let cell_digest = |cell: &[u128]| hash(&cell.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>());
    let mut blob_roots: Vec<Hash> = rows
        .iter()
        .map(|row| root(row.chunks(CELL_SYMBOLS).map(cell_digest).collect()))
        .collect();
    blob_roots.resize(DA_MAX_ROWS, lean_da::root_of_padding_blob());
    let mut count = [0; 32];
    count[0] = rows.len() as u8;
    hash_pair(&root(blob_roots), &count)
}

/// Claims left undeclared take duplicate slots. The first narrowing drops every
/// claim on one message, the second all but one claim.
#[test]
fn a_node_may_publish_less_than_it_covers() {
    let at_a = get_signers::<StableProver>(3);
    let at_b = get_signers_for::<StableProver>(2, MESSAGE_B);
    let wide = prove(&[], &[at_a.clone(), at_b].concat(), &[]);
    assert_eq!(wide.0.lean_xmss.len(), 5);

    let narrowed = |declare: &AggregateClaims| {
        aggregate(
            std::slice::from_ref(&wide),
            vec![],
            vec![],
            None,
            OutputClaims::Only(declare),
        )
    };
    let only = |lean_xmss: Vec<LeanXmssClaim>| AggregateClaims {
        lean_xmss,
        ..AggregateClaims::default()
    };
    let on_b: Vec<LeanXmssClaim> = wide
        .0
        .lean_xmss
        .iter()
        .filter(|(_, message)| *message == message_for(MESSAGE_B))
        .cloned()
        .collect();
    assert_eq!(on_b.len(), 2);

    let narrow = narrowed(&only(on_b.clone())).expect("narrows to one message");
    assert!(narrow.1.verify(&narrow.0), "the one-message narrowing verifies");
    assert_eq!(narrow.0.lean_xmss, on_b);

    let one = vec![(at_a[0].0, message())];
    let part = narrowed(&only(one.clone())).expect("narrows to one claim");
    assert!(part.1.verify(&part.0), "the one-claim narrowing verifies");
    assert_eq!(part.0.lean_xmss, one);

    assert_eq!(
        narrowed(&AggregateClaims::default()).err(),
        Some(AggregateError::InvalidInput("nothing to publish")),
        "a declaration has to publish something"
    );
    let uncovered = Some(AggregateError::InvalidInput(
        "a requested claim is not covered by the inputs",
    ));
    // A pubkey that signed A only, declared on B: the cache reuses pubkeys.
    assert_eq!(
        narrowed(&only(vec![(at_a[2].0, message_for(MESSAGE_B))])).err(),
        uncovered
    );
    // A covered pubkey, against a message nobody signed.
    assert_eq!(
        narrowed(&only(vec![(at_a[0].0, message_for(MESSAGE_B + 1))])).err(),
        uncovered
    );
}

/// A raw signature whose claim goes undeclared covers a duplicate slot.
#[test]
fn raw_signatures_may_go_undeclared() {
    let b = get_signers_for::<StableProver>(1, MESSAGE_B);
    let claim_b = vec![(b[0].0, message_for(MESSAGE_B))];
    let declare = AggregateClaims {
        lean_xmss: claim_b.clone(),
        ..AggregateClaims::default()
    };
    let raw = [get_signers::<StableProver>(1), b].concat();
    let node = aggregate(&[], raw, vec![], None, OutputClaims::Only(&declare)).expect("the narrowing leaf aggregates");
    assert!(node.1.verify(&node.0), "it verifies");
    assert_eq!(node.0.lean_xmss, claim_b);
}

/// Two messages in one tree. Signer `i` holds the same pubkey under both, at
/// different leaf indices, so its claims on B are distinct from those on A; the
/// left leaf holds one message, the right both, and the node needs a duplicate
/// slot for the claim both leaves cover.
#[test]
fn aggregate_two_messages() {
    let at_a = get_signers::<StableProver>(4);
    let at_b = get_signers_for::<StableProver>(2, MESSAGE_B);
    assert_eq!(at_a[0].0, at_b[0].0, "the cache reuses pubkeys across messages");
    assert_ne!(at_a[0].2.leaf_index(), at_b[0].2.leaf_index());
    let left = prove(&[], &at_a[..3], &[]);
    let right = prove(&[], &[&at_a[2..], &at_b[..]].concat(), &[]);
    // A pubkey of `left` signing a second message is a second claim of that pubkey.
    let crossed = prove(std::slice::from_ref(&left), &at_b[..1], &[]);
    let of_first: Vec<lean_xmss::Message> = crossed
        .0
        .lean_xmss
        .iter()
        .filter(|(pubkey, _)| *pubkey == at_a[0].0)
        .map(|(_, message)| *message)
        .collect();
    assert_eq!(of_first, vec![message(), message_for(MESSAGE_B)]);
    assert_eq!(crossed.0.lean_xmss.len(), 4);
    let node = prove(&[left, right], &[], &[]);
    let mut expected: Vec<LeanXmssClaim> = [at_a, at_b]
        .concat()
        .into_iter()
        .map(|(pubkey, message, _)| (pubkey, message))
        .collect();
    expected.sort();
    assert_eq!(node.0.lean_xmss, expected);
}

/// A child list walked by gaps (`child_claim_list_mono`) moves strictly forward. A
/// child may declare a claim twice, and a gap of `g^-1` would walk the copy back onto
/// the slot it just covered, with the same coverage mark, so write-once memory alone
/// would not see it: only the gap's `assert_gpow` does.
#[test]
fn a_child_walk_cannot_step_back() {
    let guest = guest_snippet(
        r#"    n_c = hint_witness("n")
    table = HeapBuf(GEN ** 8)
    hint_witness(table[0:8], "claims")
    cover = HeapBuf(GEN ** 2)
    d0, d1 = child_claim_list_digest(table, cover, GEN ** 3, GEN ** 2, n_c)
    public = GEN ** 0
    assert public[1] == d0
    assert public[GEN] == d1
    return
"#,
        20,
    );
    let claim = |i: u64| [1, 2, 3, 4].map(|k| F128::new(i * 7919 + k, k));
    let table: Vec<F128> = [claim(0), claim(1)].concat();
    let walk = |child: &[[F128; 4]], gaps: &[F128]| {
        let mut hints = Hints::default();
        hints.push("n", vec![count(child.len())]);
        hints.push("claims", table.clone());
        hints.push("signers_split", list_split(child.len()));
        hints.push("child_mono", vec![count(1)]);
        for &gap in gaps {
            hints.push("child_claim_gap", vec![gap]);
        }
        execute(&guest, &hints.0, claim_list_digest(child.iter().copied()))
    };
    assert!(walk(&[claim(0), claim(1)], &[count(0), count(0)]).is_ok());
    let back = count(1).inv();
    assert!(
        walk(&[claim(0), claim(0)], &[count(0), back]).is_err(),
        "a walk revisited a slot"
    );
}

/// Three levels, both schemes. Each node has a child of one scheme only, so it rebuilds a list empty on one side,
/// which is the only way the guest's claim-absorbing loops run over an empty range and reach their bound `log(x) <
/// log(g^0)` (unsatisfiable, so nothing may be written there). Leaves overlap in claims of each scheme, within a node
/// and across the two nodes, so the left node needs a duplicate slot and the root one in each region, each child's two
/// lists landing in their own; the root adds a raw signature of each scheme, leanXMSS on a second message, alongside its
/// children. The root's proof goes over the wire.
#[test]
fn aggregate_three_levels() {
    let xmss = get_signers::<StableProver>(17);
    let sphincs = get_lean_sphincs_signers::<StableProver>(5);
    let left = prove(
        &[prove(&[], &xmss[..6], &sphincs[..2]), prove(&[], &xmss[5..11], &[])],
        &[],
        &[],
    );
    let right = prove(
        &[prove(&[], &xmss[10..], &sphincs[1..3]), prove(&[], &[], &sphincs[3..4])],
        &[],
        &[],
    );
    let root = prove(
        &[left, right],
        &get_signers_for::<StableProver>(2, MESSAGE_B),
        &sphincs[4..],
    );
    assert_eq!(root.0.lean_xmss.len(), 17 + 2);
    assert_eq!(root.0.lean_sphincs.len(), 5, "the repeats merged");
    let received = AggregateProof::from_bytes(&root.1.to_bytes()).expect("round trip");
    assert_eq!(received.to_bytes(), root.1.to_bytes());
    assert!(received.verify(&root.0), "the receiver's claims verify");
}

/// A claim's value, read off its sums or recomputed, is the bytecode's evaluation, at a random point and at a leaf's,
/// where both take a fast path.
#[test]
fn bytecode_values_are_the_bytecode_evaluation() {
    let mut rng = StdRng::seed_from_u64(11);
    let limbs = (0..bytecode_vars(GuestVersion::V1)).map(|_| rand::Rng::random::<(u64, u64)>(&mut rng));
    let points = [
        limbs.map(|(c0, c1)| F128::new(c0, c1)).collect(),
        DeferredBytecodeClaim::leaf(GuestVersion::V1).bytecode_point,
    ];
    StableProver::init();
    for (sums, point) in bytecode_sums::<StableProver>(GuestVersion::V1, &points)
        .iter()
        .zip(&points)
    {
        let scalars: Vec<_> = point.iter().map(to_scalar).collect();
        let value = from_scalar(unified_guest().bytecode().evaluate(&scalars).unwrap());
        assert_eq!(bytecode_value(sums, point), value);
        assert_eq!(
            DeferredBytecodeClaim::recompute(GuestVersion::V1, point.clone()).bytecode_value,
            value
        );
    }
}

/// A raw signature the hint builder cannot walk is a typed error, not a panic: a leanXMSS randomizer whose digest is
/// not a codeword, and a leanSPHINCS counter that does not encode.
#[test]
fn malformed_raw_signatures_are_errors() {
    let message = message();
    let pk = LeanXmssPublicKey::from_bytes(&[0; lean_xmss::PUB_KEY_SIZE]);
    let randomizer = (0..=u8::MAX)
        .map(|byte| [byte; lean_xmss::internals::RANDOMIZER_LEN])
        .find(|r| {
            let digest =
                lean_xmss::internals::message_digest(lean_xmss::internals::pk_public_param(&pk), 0, 0, r, &message);
            lean_xmss::internals::codeword(&digest).is_none()
        })
        .expect("some randomizer fails the codeword");
    // Leaf index 0, then both layers: the randomizer, zero chain values, a zero path.
    let mut bytes = [0; lean_xmss::SIG_SIZE];
    let layer_size = (lean_xmss::SIG_SIZE - 4) / 2;
    bytes[4..4 + lean_xmss::internals::RANDOMIZER_LEN].copy_from_slice(&randomizer);
    bytes[4 + layer_size..][..lean_xmss::internals::RANDOMIZER_LEN].copy_from_slice(&randomizer);
    let xmss = vec![(pk, message, LeanXmssSignature::from_bytes(&bytes))];

    let (public_key, signed, signature) = get_lean_sphincs_signers::<StableProver>(1).pop().expect("one signer");
    // The bottom layer's counter follows the randomizer and the FORS openings.
    let mut bytes = signature.to_bytes();
    bytes[lean_sphincs::internals::N
        + lean_sphincs::internals::FORS_TREES * lean_sphincs::internals::FORS_OPENING_SIZE] ^= 1;
    let signature = LeanSphincsSignature::from_bytes(&bytes);
    assert!(!lean_sphincs::verify(&public_key, &signed, &signature));
    let sphincs = vec![(public_key, signed, signature)];

    for (xmss, sphincs) in [(xmss, vec![]), (vec![], sphincs)] {
        assert_eq!(
            aggregate(&[], xmss, sphincs, None, OutputClaims::All).err(),
            Some(AggregateError::InvalidSignature)
        );
    }
}

/// Research build: one node per vault step, each verifying the node before it in the VM. A node of steps
/// `steps[..k]` of one vault, the first node without children.
fn vault_nodes(steps: &[vault_step::fixture::Fixture]) -> Vec<(AggregateClaims, AggregateProof, isa::Stats)> {
    let mut nodes: Vec<(AggregateClaims, AggregateProof, isa::Stats)> = Vec::new();
    for f in steps {
        let children: Vec<_> = nodes
            .last()
            .map(|(c, p, _)| (c.clone(), p.clone()))
            .into_iter()
            .collect();
        let step = VaultStep {
            witness: f.witness.clone(),
            r_prev: f.r_prev,
        };
        nodes.push(
            aggregate_with_vault::<StableProver>(
                &children,
                vec![],
                vec![],
                None,
                OutputClaims::All,
                1,
                std::slice::from_ref(&step),
            )
            .expect("a vault node"),
        );
    }
    nodes
}

/// Research build: a chain of vault-step nodes publishes the chain's first root and its last, verifies, and a node
/// whose step does not extend its child's chain, or belongs to another vault, does not prove.
#[test]
fn vault_steps_chain() {
    StableProver::init();
    let steps = vault_step::fixture::chain(11, 3);
    let nodes = vault_nodes(&steps);
    for (i, (claims, proof, _)) in nodes.iter().enumerate() {
        assert_eq!(claims.vaults.len(), 1, "node {i} proves one step");
        let chain = claims.vaults[0];
        assert_eq!(chain.r_first, steps[0].r_prev, "node {i} carries the first root");
        assert_eq!(chain.r_last, steps[i].public.r_next, "node {i} ends at its step's root");
        assert_eq!(chain.generation, steps[i].public.generation);
        // The chain names the exact proof its step extended: the commitment of the node below, computed from
        // that node's own proof and claims; the root the chain starts at for the node that extended no proof.
        let parent = match i.checked_sub(1) {
            Some(below) => nodes[below].1.commitment(&nodes[below].0),
            None => steps[0].r_prev,
        };
        assert_eq!(chain.parent, parent, "node {i} names the proof it extended");
        assert!(proof.verify(claims), "node {i} verifies");
        // Its claims' byte form (the sidecar's wire) carries the chain: the decoded claims verify, the proof too.
        let wire = AggregateClaims::from_bytes(&claims.to_bytes()).expect("claims decode");
        assert_eq!(&wire, claims);
        let proof_wire = AggregateProof::from_bytes(&proof.to_bytes()).expect("proof decodes");
        assert!(proof_wire.verify(&wire), "node {i} verifies from its bytes");
        // Its statement binds the chain: any other chain is refused.
        for forge in [
            |c: &mut VaultChain| c.r_first[0] ^= 1,
            |c: &mut VaultChain| c.r_last[31] ^= 1,
            |c: &mut VaultChain| c.generation += 1,
            |c: &mut VaultChain| c.vault_id[5] ^= 1,
            |c: &mut VaultChain| c.parent[7] ^= 1,
        ] {
            let mut other = claims.clone();
            forge(&mut other.vaults[0]);
            assert!(!proof.verify(&other), "node {i} verified another chain");
        }
        let mut none = claims.clone();
        none.vaults.clear();
        assert!(!proof.verify(&none), "node {i} verified without its chain");
        // Nor is its chain the second slot's, or one of two.
        let mut twice = claims.clone();
        twice.vaults.push(chain);
        assert!(!proof.verify(&twice), "node {i} verified with its chain in both slots");
        let mut more = claims.clone();
        more.vaults = vec![chain; claims::VAULT_SLOTS + 1];
        assert!(!proof.verify(&more), "node {i} verified with more chains than slots");
    }
    // Step 2 straight onto the node of step 0: its R_prev is not that chain's last root. The node's own search finds
    // no chain for it to extend, and a prover that hints that chain anyway is refused in the VM.
    let child = (nodes[0].0.clone(), nodes[0].1.clone());
    let skip = VaultStep {
        witness: steps[2].witness.clone(),
        r_prev: steps[2].r_prev,
    };
    let onto = |children: &[(AggregateClaims, AggregateProof)], step: &VaultStep, extends: Option<(usize, usize)>| {
        super::hints::EXTENDS.set(extends);
        aggregate_with_vault::<StableProver>(
            children,
            vec![],
            vec![],
            None,
            OutputClaims::All,
            1,
            std::slice::from_ref(step),
        )
        .map(|(claims, _, _)| claims)
    };
    assert_eq!(
        onto(std::slice::from_ref(&child), &skip, None).err(),
        Some(AggregateError::InvalidInput(
            "a vault chain starts at the vault's generation 0"
        )),
        "a step that skips one extends nothing"
    );
    assert_eq!(
        onto(std::slice::from_ref(&child), &skip, Some((0, 0))).err(),
        Some(AggregateError::ProvingFailed),
        "a step that skips one, hinted onto the chain"
    );
    // The chain's slot is the first: the second holds none to extend.
    let next = VaultStep {
        witness: steps[1].witness.clone(),
        r_prev: steps[1].r_prev,
    };
    assert_eq!(
        onto(std::slice::from_ref(&child), &next, Some((0, 1))).err(),
        Some(AggregateError::ProvingFailed),
        "a step hinted onto a slot without a chain"
    );
    // Another vault's step onto this chain.
    let other = vault_step::fixture::chain(12, 1);
    let foreign = VaultStep {
        witness: other[0].witness.clone(),
        r_prev: other[0].r_prev,
    };
    assert_eq!(
        onto(std::slice::from_ref(&child), &foreign, Some((0, 0))).err(),
        Some(AggregateError::ProvingFailed),
        "another vault's step"
    );
    // A chain that starts past the vault's origin: a step from generation 1 that extends no proof.
    let late = VaultStep {
        witness: steps[1].witness.clone(),
        r_prev: steps[1].r_prev,
    };
    assert_eq!(
        onto(&[], &late, None).err(),
        Some(AggregateError::InvalidInput(
            "a vault chain starts at the vault's generation 0"
        )),
        "a chain that does not start at the origin"
    );
}

/// Measurement, not a check (research build): the per-trade node, one vault step proven in the VM plus the node of
/// the step before verified in the VM, at rate 1/2. The whole `aggregate_with_vault` call timed, median of three; one
/// native verify; the proof's bytes; the process's peak memory.
#[test]
#[ignore = "benchmark"]
fn vault_bench() {
    StableProver::init();
    let steps = vault_step::fixture::chain(11, 2);
    let nodes = vault_nodes(&steps[..1]);
    let child = (nodes[0].0.clone(), nodes[0].1.clone());
    let step = VaultStep {
        witness: steps[1].witness.clone(),
        r_prev: steps[1].r_prev,
    };
    let mut times = Vec::new();
    let mut last = None;
    for _ in 0..3 {
        let t = std::time::Instant::now();
        let out = aggregate_with_vault::<StableProver>(
            std::slice::from_ref(&child),
            vec![],
            vec![],
            None,
            OutputClaims::All,
            1,
            std::slice::from_ref(&step),
        )
        .expect("node");
        times.push(t.elapsed().as_secs_f64() * 1e3);
        last = Some(out);
    }
    let (claims, node, stats) = last.unwrap();
    let t = std::time::Instant::now();
    assert!(node.verify(&claims), "the node verifies");
    let verify_ms = t.elapsed().as_secs_f64() * 1e3;
    times.sort_by(f64::total_cmp);
    let hwm = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        })
        .unwrap_or_default();
    println!(
        "VAULT-NODE cycles={} committed={} memory={} blake3_rows={} keccak_rows={} prove_median_ms={:.1} verify_ms={verify_ms:.2} proof_kib={:.1} {hwm}",
        stats.cycles,
        stats.total_committed,
        stats.memory_used,
        stats.table_heights[verifier::layout::OP_BLAKE3],
        stats.table_heights[verifier::layout::OP_KECCAK],
        times[1],
        node.to_bytes().len() as f64 / 1024.0
    );
}

/// Research build: writes the Lean vectors of the vault step (`formal/Statement/VaultStepVectors.lean`, to the path in
/// `LEAN_VAULT_VECTORS`): three steps' witnesses, their keys and the hint pushes the node makes of them, and a vault
/// chain's statement cells, all from this Rust, for the Lean transcription (`Statement/VaultStep.lean`) to match.
#[test]
#[ignore]
fn write_lean_vault_vectors() {
    use std::fmt::Write;
    use vault_step::reference::{relationship_key, vault_state_key};
    let path = std::env::var("LEAN_VAULT_VECTORS").expect("LEAN_VAULT_VECTORS: where to write the Lean vectors");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let cells_hex = |cells: &[F128]| {
        hex(&cells
            .iter()
            .flat_map(|c| [c.c0.to_le_bytes(), c.c1.to_le_bytes()].concat())
            .collect::<Vec<u8>>())
    };
    let bool_lean = |b: bool| if b { "true" } else { "false" };
    let mut out = String::from(
        "import Statement.VaultStep\n\n/-!\n# Research build: the vault step's vectors, from the Rust\n\n\
         Generated by `write_lean_vault_vectors` (`crates/aggregation/src/tests.rs`); not edited. Six steps' witnesses \
         (`vault_step::fixture`: three swaps, a close, a 16-branch signed release, a computed release), their keys (the `blake3` crate) and the hint pushes the node makes of them \
         (`vault_step::program::hints`), and a vault chain's statement cells (`vault_cells`). Each `#guard` checks the \
         Lean transcription against them, cell by cell, as limbs. A plain file, not a module, so the guards may run \
         what it imports.\n-/\n\n\
         namespace LeanVM.Vault.Vectors\n\nopen LeanVM.Parameters\n\n\
         /-- A hex string's bytes. -/\ndef hexBytes (s : String) : List UInt8 :=\n  \
         let d := fun (c : Char) ↦ if c.isDigit then c.toNat - 48 else c.toNat - 87\n  \
         let cs := s.toList\n  (List.range (cs.length / 2)).map fun i ↦ (16 * d (cs.getD (2 * i) '0') + d (cs.getD (2 * i + 1) '0')).toUInt8\n\n\
         /-- A byte string's 32-byte pieces. -/\ndef chunks32 (b : List UInt8) : List (List UInt8) :=\n  \
         (List.range (b.length / 32)).map fun i ↦ (b.drop (32 * i)).take 32\n\n\
         /-- A cell's two limbs, which `K`'s equality compares. -/\ndef limbs (x : E) : K × K := (x.limb 0, x.limb 1)\n\n\
         /-- Cells written as their limbs' little-endian bytes, 16 per cell. -/\ndef hexCells (s : String) : List (K × K) :=\n  \
         let b := hexBytes s\n  (List.range (b.length / 16)).map fun i ↦ limbs (cell16 (b.drop (16 * i)))\n\n\
         /-- Pushes as limbs, for comparison. -/\ndef asLimbs (p : List (String × List E)) : List (String × List (K × K)) :=\n  \
         p.map fun e ↦ (e.1, e.2.map limbs)\n\n",
    );
    use vault_step::fixture::{Terms, terminal};
    use vault_step::reference::Kind;
    let mut fixtures: Vec<_> = [(1u64, true, 3usize, 0u64), (2, false, 0, 5), (6, false, 2, 0)]
        .into_iter()
        .map(|(seed, present, others, attempt)| vault_step::fixture::fixture(seed, present, others, attempt))
        .collect();
    fixtures.push(terminal(1, None, true, 2));
    fixtures.push(terminal(5, Some(Terms::Signed { branches: 16 }), false, 2));
    fixtures.push(terminal(2, Some(Terms::Computed), true, 1));
    let mut sides = [false; 2];
    for (n, f) in fixtures.iter().enumerate() {
        let w = &f.witness;
        sides[usize::from(w.hop.in_is_a)] = true;
        let s = &w.state;
        let path = |p: &[[u8; 32]]| hex(&p.concat());
        writeln!(
            out,
            "def witness{n} : StepWitness where\n  vaultId := hexBytes \"{}\"\n  state := {{ ownerGenesis := hexBytes \"{}\", \
             ownerDeviceId := hexBytes \"{}\", createPosition := {}, releasePolicy := hexBytes \"{}\", storageSetId := hexBytes \"{}\", \
             generation := {}, reserveA := {}, reserveB := {} }}\n  tokenA := hexBytes \"{}\"\n  tokenB := hexBytes \"{}\"\n  \
             feeBps := {}\n  inIsA := {}\n  amountIn := {}\n  amountOut := {}\n  kind := {}\n  traderGenesis := hexBytes \"{}\"\n  \
             traderDeviceId := hexBytes \"{}\"\n  relationshipBase := hexBytes \"{}\"\n  relationshipPresent := {}\n  \
             externalCommitment := hexBytes \"{}\"\n  attempt := {}\n  statePath := chunks32 (hexBytes \"{}\")\n  \
             relationshipPath := chunks32 (hexBytes \"{}\")\n  rPrev := hexBytes \"{}\"\n",
            hex(&w.vault_id),
            hex(&s.owner_genesis),
            hex(&s.owner_device_id),
            s.create_position,
            hex(&s.release_policy),
            hex(&s.storage_set_id),
            s.generation,
            s.reserve_a,
            s.reserve_b,
            hex(&w.token_a),
            hex(&w.token_b),
            w.fee_bps,
            bool_lean(w.hop.in_is_a),
            w.hop.amount_in,
            w.hop.amount_out,
            match &w.kind {
                Kind::Swap => ".swap".to_string(),
                Kind::Close => ".close".to_string(),
                Kind::Release(r) => format!(
                    ".release (hexBytes \"{}\") (hexBytes \"{}\") (hexBytes \"{}\")",
                    hex(&r.terms),
                    hex(&r.verdict_cell),
                    hex(&r.outcome)
                ),
            },
            hex(&w.trader_genesis),
            hex(&w.trader_device_id),
            hex(&w.relationship_base),
            bool_lean(w.relationship_present),
            hex(&w.external_commitment),
            w.attempt,
            path(&w.state_path),
            path(&w.relationship_path),
            hex(&f.r_prev),
        )
        .unwrap();
        // The keys, by the `blake3` crate.
        writeln!(
            out,
            "#guard vaultStateKey witness{n}.vaultId == hexBytes \"{}\"\n#guard relationshipKey witness{n}.traderGenesis \
             witness{n}.traderDeviceId witness{n}.vaultId == hexBytes \"{}\"\n",
            hex(&vault_state_key(&w.vault_id)),
            hex(&relationship_key(&w.trader_genesis, &w.trader_device_id, &w.vault_id)),
        )
        .unwrap();
        // The pushes, as the node makes them: each stream's entries in order, the streams by name.
        let (streams, _) = vault_step::program::hints(w, &f.r_prev, &f.public);
        let entries: Vec<String> = streams
            .iter()
            .flat_map(|(name, entries)| entries.iter().map(move |e| (name, e)))
            .map(|(name, e)| format!("(\"{name}\", hexCells \"{}\")", cells_hex(e)))
            .collect();
        writeln!(
            out,
            "def pushes{n} : List (String × List (K × K)) :=\n  [{}]\n\n#guard asLimbs (stepPushes witness{n}) == pushes{n}\n",
            entries.join(",\n   ")
        )
        .unwrap();
    }
    assert_eq!(sides, [true, true], "both sides come in");
    // A vault chain's cells and no chain's, as the statement absorbs them.
    let f = vault_step::fixture::fixture(1, true, 3, 0);
    let chain = claims::VaultChain {
        vault_id: f.public.vault_id,
        r_first: f.public.r_prev,
        r_last: f.public.r_next,
        generation: 0xfedc_ba98_7654_3210,
        external_commitment: f.public.external_commitment,
        attempt_key: f.public.attempt_key,
        op_digest: vault_step::fixture::terminal(5, Some(vault_step::fixture::Terms::Computed), true, 1)
            .public
            .op_digest,
        parent: f.public.digest(),
    };
    writeln!(
        out,
        "def chain : VaultChain where\n  vaultId := hexBytes \"{}\"\n  rFirst := hexBytes \"{}\"\n  rLast := hexBytes \"{}\"\n  \
         generation := {}\n  externalCommitment := hexBytes \"{}\"\n  attemptKey := hexBytes \"{}\"\n  opDigest := hexBytes \"{}\"\n  parent := hexBytes \"{}\"\n\n\
         #guard (vaultCells [chain]).map limbs == hexCells \"{}\"\n#guard (vaultCells []).map limbs == hexCells \"{}\"\n\
         #guard (vaultCells [chain, chain]).map limbs == hexCells \"{}\"\n\n\
         end LeanVM.Vault.Vectors\n",
        hex(&chain.vault_id),
        hex(&chain.r_first),
        hex(&chain.r_last),
        chain.generation,
        hex(&chain.external_commitment),
        hex(&chain.attempt_key),
        hex(&chain.op_digest),
        hex(&chain.parent),
        cells_hex(&super::statement::vault_cells(&[chain])),
        cells_hex(&super::statement::vault_cells(&[])),
        cells_hex(&super::statement::vault_cells(&[chain, chain])),
    )
    .unwrap();
    std::fs::write(&path, out).unwrap();
}

/// Research build: a two-hop route is one step in each vault's chain, the two steps sharing E and the second hop
/// taking what the first paid out; a close and a release are each a node's step, and the release's node publishes its
/// op digest. Every node verifies, from its bytes too.
#[test]
fn vault_routes_closes_and_releases() {
    use vault_step::fixture::{Terms, fixture_from, terminal_from};
    use vault_step::reference::*;
    StableProver::init();
    // The route: hop 1 in vault A, hop 2 in vault B, chained (B's input A's output), under one E.
    let a = fixture_from(21, true, 2, 0, true);
    let mut b = fixture_from(22, false, 1, 0, true);
    let e = a.witness.external_commitment;
    b.witness.external_commitment = e;
    b.witness.hop.amount_in = a.witness.hop.amount_out;
    let (r_in, r_out) = if b.witness.hop.in_is_a {
        (b.witness.state.reserve_a, b.witness.state.reserve_b)
    } else {
        (b.witness.state.reserve_b, b.witness.state.reserve_a)
    };
    b.witness.hop.amount_out =
        constant_product_output(b.witness.hop.amount_in, r_in, r_out, b.witness.fee_bps).expect("a priced hop");
    b.public = step(&b.witness, &b.r_prev).expect("hop 2 is valid");
    let route = [a, b];
    let nodes: Vec<_> = route
        .iter()
        .map(|f| vault_nodes(std::slice::from_ref(f)).remove(0))
        .collect();
    for (f, (claims, proof, _)) in route.iter().zip(&nodes) {
        let chain = claims.vaults[0];
        assert_eq!(chain.vault_id, f.witness.vault_id);
        assert_eq!(chain.external_commitment, e, "both hops under one E");
        assert!(proof.verify(claims));
    }
    assert_ne!(nodes[0].0.vaults[0].vault_id, nodes[1].0.vaults[0].vault_id);

    // A close and the largest signed release, each a node's step.
    for (release, seed) in [
        (None, 31),
        (Some(Terms::Signed { branches: 16 }), 32),
        (Some(Terms::Computed), 33),
    ] {
        let f = terminal_from(seed, release, false, 2, true);
        let (claims, proof, _) = vault_nodes(std::slice::from_ref(&f)).remove(0);
        let chain = claims.vaults[0];
        assert_eq!(chain.op_digest, f.public.op_digest);
        assert_eq!(chain.op_digest == [0; 32], release.is_none());
        assert!(proof.verify(&claims));
        let wire = AggregateClaims::from_bytes(&claims.to_bytes()).unwrap();
        assert!(AggregateProof::from_bytes(&proof.to_bytes()).unwrap().verify(&wire));
        // Another op digest is another statement.
        let mut other = claims.clone();
        other.vaults[0].op_digest[0] ^= 1;
        assert!(!proof.verify(&other));
    }
}

/// Research build: a route is one node. It proves a step in each of its two vaults, each extending its own vault's
/// chain in its own child, and publishes both chains in the steps' order; a later step of either vault extends the
/// route's node from the slot its vault's chain is in, and from no other.
#[test]
fn a_route_is_one_node_with_a_step_in_each_vault() {
    StableProver::init();
    let a = vault_step::fixture::chain(41, 3);
    let b = vault_step::fixture::chain(42, 2);
    let step_of = |f: &vault_step::fixture::Fixture| VaultStep {
        witness: f.witness.clone(),
        r_prev: f.r_prev,
    };
    let node = |children: &[(AggregateClaims, AggregateProof)], steps: &[VaultStep]| {
        aggregate_with_vault::<StableProver>(children, vec![], vec![], None, OutputClaims::All, 1, steps)
            .map(|(claims, proof, _)| (claims, proof))
    };
    // Vault A's first step alone; vault B at its origin.
    let a1 = node(&[], &[step_of(&a[0])]).expect("A's first step");
    // The route: A's second step onto A's node, B's first from its origin.
    let route = node(std::slice::from_ref(&a1), &[step_of(&a[1]), step_of(&b[0])]).expect("the route's node");
    let (claims, proof) = &route;
    assert!(proof.verify(claims), "the route's node verifies");
    assert_eq!(claims.vaults.len(), 2);
    let (in_a, in_b) = (claims.vaults[0], claims.vaults[1]);
    assert_eq!(
        (in_a.vault_id, in_a.r_first, in_a.r_last, in_a.generation),
        (a[1].public.vault_id, a[0].r_prev, a[1].public.r_next, 2)
    );
    assert_eq!(
        in_a.parent,
        a1.1.commitment(&a1.0),
        "A's step names the proof it extended"
    );
    assert_eq!(
        (in_b.vault_id, in_b.r_first, in_b.r_last, in_b.generation),
        (b[0].public.vault_id, b[0].r_prev, b[0].public.r_next, 1)
    );
    assert_eq!(in_b.parent, b[0].r_prev, "B's chain starts at its step");
    let wire = AggregateClaims::from_bytes(&claims.to_bytes()).expect("claims decode");
    assert!(AggregateProof::from_bytes(&proof.to_bytes()).unwrap().verify(&wire));
    // The statement binds both chains, each in its slot.
    for vaults in [vec![in_b, in_a], vec![in_a], vec![in_b], vec![in_a, in_a], vec![]] {
        let mut other = claims.clone();
        other.vaults = vaults;
        assert!(!proof.verify(&other), "the route's node verified other chains");
    }
    // Each vault goes on from the route's node, from its own slot.
    let a3 = node(std::slice::from_ref(&route), &[step_of(&a[2])]).expect("A's next step");
    assert!(a3.1.verify(&a3.0));
    assert_eq!(a3.0.vaults[0].parent, proof.commitment(claims));
    assert_eq!(a3.0.vaults[0].r_first, a[0].r_prev);
    let b2 = node(std::slice::from_ref(&route), &[step_of(&b[1])]).expect("B's next step");
    assert!(b2.1.verify(&b2.0));
    assert_eq!(b2.0.vaults[0].parent, proof.commitment(claims));
    assert_eq!((b2.0.vaults[0].r_first, b2.0.vaults[0].generation), (b[0].r_prev, 2));
    // B's next step hinted onto A's slot of the route's node is refused in the VM.
    super::hints::EXTENDS.set(Some((0, 0)));
    assert_eq!(
        node(std::slice::from_ref(&route), &[step_of(&b[1])]).err(),
        Some(AggregateError::ProvingFailed),
        "a step hinted onto another vault's slot"
    );
    // A second route, both steps onto the first: one child, a slot each.
    let again = node(std::slice::from_ref(&route), &[step_of(&b[1]), step_of(&a[2])]).expect("a second route");
    assert!(again.1.verify(&again.0));
    assert_eq!(
        again.0.vaults.iter().map(|chain| chain.vault_id).collect::<Vec<_>>(),
        [b[1].public.vault_id, a[2].public.vault_id]
    );
    // More steps than slots are no node.
    assert_eq!(
        node(&[], &[step_of(&a[0]), step_of(&b[0]), step_of(&a[0])]).err(),
        Some(AggregateError::InvalidInput(
            "more vault steps than a statement has slots"
        ))
    );
}

/// Research build: the second program. A vault chain proves and verifies under it as under the first; a proof of one
/// program is no proof of the other and no child of the other's node; and a node of the second with no economic step
/// states no economic chain, in its claims or in the statement its run publishes.
#[test]
fn the_second_program_states_no_economic_chain_without_a_step() {
    StableProver::init();
    let (v1, v2) = (GuestVersion::V1, GuestVersion::V2);
    assert_ne!(
        guest_of(v1).bytecode().fiat_shamir_iv(),
        guest_of(v2).bytecode().fiat_shamir_iv(),
        "the two programs are one"
    );
    let steps = vault_step::fixture::chain(11, 2);
    let step_of = |f: &vault_step::fixture::Fixture| VaultStep {
        witness: f.witness.clone(),
        r_prev: f.r_prev,
    };
    let node = |children: &[(EconomicClaims, AggregateProof)], step: &VaultStep| {
        aggregate_economic::<StableProver>(
            children,
            vec![],
            vec![],
            None,
            OutputClaims::All,
            1,
            std::slice::from_ref(step),
            None,
        )
        .map(|(claims, proof, _)| (claims, proof))
    };
    let chain = EconomicStatement {
        position: 1,
        root: [7; 32],
        ..EconomicStatement::default()
    };
    let mut nodes: Vec<(EconomicClaims, AggregateProof)> = Vec::new();
    for (i, f) in steps.iter().enumerate() {
        let children: Vec<_> = nodes.last().cloned().into_iter().collect();
        let (claims, proof) = node(&children, &step_of(f)).expect("a node of the second program");
        assert_eq!(claims.economic, None, "node {i} states an economic chain");
        assert_eq!(claims.claims.vaults.len(), 1);
        assert_eq!(claims.claims.vaults[0].r_last, f.public.r_next);
        assert!(proof.verify_economic(&claims), "node {i} verifies");
        // Its statement binds the economic slot: the proof is of no claims that state a chain there.
        for economic in [EconomicStatement::default(), chain] {
            let stated = EconomicClaims {
                economic: Some(economic),
                ..claims.clone()
            };
            assert!(!proof.verify_economic(&stated), "node {i} verified an economic chain");
        }
        // It is no proof of the first program.
        assert!(
            !proof.verify(&claims.claims),
            "node {i} verified as the first program's"
        );
        let wire = AggregateProof::from_bytes_of(v2, &proof.to_bytes()).expect("the proof decodes");
        let claims_wire = EconomicClaims::from_bytes(&claims.to_bytes()).expect("the claims decode");
        assert!(wire.verify_economic(&claims_wire), "node {i} verifies from its bytes");
        nodes.push((claims, proof));
    }
    assert_eq!(
        nodes[1].0.claims.vaults[0].parent,
        nodes[0].1.commitment_economic(&nodes[0].0),
        "the chain names the proof it extended, as the second program states it"
    );
    // A prover that publishes a statement with a chain in the slot its run wrote zeros to.
    super::hints::STATES.set(Some(chain));
    assert_eq!(
        node(&[], &step_of(&steps[0])).err(),
        Some(AggregateError::ProvingFailed),
        "a node stated an economic chain"
    );
    // A proof of the first program: no proof of the second, and no child of the second's node.
    let (first_claims, first_proof, _) = vault_nodes(&steps[..1]).remove(0);
    assert!(first_proof.verify(&first_claims));
    let as_second = EconomicClaims {
        claims: first_claims,
        economic: None,
    };
    assert!(
        !first_proof.verify_economic(&as_second),
        "the first program's proof verified as the second's"
    );
    let mixed = node(&[(as_second, first_proof)], &step_of(&steps[1])).err();
    assert!(
        matches!(
            mixed,
            Some(AggregateError::InvalidChild | AggregateError::ProvingFailed)
        ),
        "a node of the second program took a proof of the first: {mixed:?}"
    );
}

/// Research build: the second program verifies no raw signature and checks no blob matrix (`second_source` pins their
/// counts to none and leaves their code out), and it proves at the least rate alone, the one its recursive verifier
/// takes a child at: a node offered a raw signature, a raw leanSPHINCS signature or another rate is refused.
#[test]
fn the_second_program_takes_no_raw_signature_and_one_rate() {
    StableProver::init();
    let xmss = get_signers::<StableProver>(1);
    let sphincs = get_lean_sphincs_signers::<StableProver>(1);
    let node = |x: Vec<LeanXmssSigner>, s: Vec<LeanSphincsSigner>, rate: usize| {
        aggregate_economic::<StableProver>(&[], x, s, None, OutputClaims::All, rate, &[], None).map(|_| ())
    };
    assert!(node(xmss, vec![], 1).is_err(), "a raw leanXMSS signature in the second program");
    assert!(node(vec![], sphincs, 1).is_err(), "a raw leanSPHINCS signature in the second program");
    assert!(
        matches!(node(vec![], vec![], 2), Err(AggregateError::InvalidInput(_))),
        "the second program at rate 2"
    );
    assert_eq!(super::placeholders::max_log_inv_rate(GuestVersion::V1), crate::MAX_LOG_INV_RATE);
}

/// Core's two transfer steps (`dsm/tests/vectors/economic_debit_step.bin`, positions 2 and 3).
const ECONOMIC_VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");

/// Research build (DSM Amendment A46, not in force): a step is the first, from the activation root at position 0, or
/// it extends a carry. Core's step at 2 has neither: with no child it does not prove, nor when told it is the first,
/// nor when told to extend a child that is none, nor when it states a parent its run did not write. The positive
/// case needs a carry, which only the finality merge makes; it is tested with the merge.
#[test]
fn an_economic_step_extends_only_a_carry_or_the_activation_root() {
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let [a, _] = vault_step::econ::vector_steps(&fields).expect("two steps");
    let first = EconomicStep {
        step: EconomicStepKind::Debit(vault_step::econ::debit_step(&a).expect("Core's step at 2")),
        position_prev: a.position_prev,
        root_prev: a.root_prev,
    };
    let node = |children: &[(EconomicClaims, AggregateProof)], step: &EconomicStep<'_>| {
        aggregate_economic::<StableProver>(children, vec![], vec![], None, OutputClaims::All, 1, &[], Some(step))
            .map(|(claims, proof, _)| (claims, proof))
    };
    assert_eq!(
        node(&[], &first).err(),
        Some(AggregateError::ProvingFailed),
        "a step at 2 with no carry before it"
    );
    FORGE.with(|forge| {
        *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| {
            *hints.entry_mut("es_act", 0) = vec![F128::from(1u128)];
        }))
    });
    assert_eq!(
        node(&[], &first).err(),
        Some(AggregateError::ProvingFailed),
        "a step at 2 told it is the first"
    );
    // Stated as the first, naming A46's c_0, by a prover whose run had no carry to extend.
    let EconomicStepKind::Debit(core) = &first.step else { unreachable!("a debit") };
    let c = &core.claim;
    let c0 = vault_step::econ::activation_commitment(&c.storage_set_id, &c.genesis, &c.device);
    super::hints::STATES.set(Some(EconomicStatement {
        kind: EconomicKind::Step,
        network: c.storage_set_id,
        genesis: c.genesis,
        device: c.device,
        position: 2,
        root_prev: a.root_prev,
        root: core.witness.root,
        proof_prev: c0,
        parent: c0,
        ..EconomicStatement::default()
    }));
    assert_eq!(
        node(&[], &first).err(),
        Some(AggregateError::ProvingFailed),
        "a step at 2 stating the activation as its parent"
    );
}

/// Core's final root cells (`dsm/tests/vectors/economic_root_cell_final.bin`, positions 2 and 3).
const ROOT_CELL_VECTOR: &[u8] = include_bytes!(
    "../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_root_cell_final.bin"
);

/// Research build: the merge in the node. It takes only a child stated as a step: offered a child that states no
/// economic chain, with Core's claim for position 2, the program refuses, and a carry stated for it does not verify. The positive case, a step child at 1 and at 2, is in
/// `cores_register_extends_from_activation_through_its_faucet_claim_and_a_transfer`.
#[test]
fn the_merge_takes_only_a_step_child() {
    StableProver::init();
    eprintln!("NODE-V2 code={}", guest_of(GuestVersion::V2).prog.len());
    let steps_fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the step vector");
    let [a, _] = vault_step::econ::vector_steps(&steps_fields).expect("two steps");
    let owed = vault_step::econ_final_program::Owed::of(&vault_step::econ::debit_step(&a).expect("Core's step at 2"));
    let merge = EconomicMerge { claim: a.claim.to_vec(), owed, history: vault_step::history::Fixed::default().siblings(2) };
    assert!(
        matches!(aggregate_economic_merge::<StableProver>(&[], 1, &merge).err(), Some(AggregateError::InvalidInput(_))),
        "a merge with no child"
    );
    let steps = vault_step::fixture::chain(11, 1);
    let vault = VaultStep {
        witness: steps[0].witness.clone(),
        r_prev: steps[0].r_prev,
    };
    // What the merge's code costs a node that does not merge: the same vault node under the first program (2^19,
    // untouched) and the second (with the merge), three times each, after one warm-up.
    for _ in 0..2 {
        let mut first = vec![];
        let mut second = vec![];
        for _ in 0..3 {
            let t = std::time::Instant::now();
            aggregate_with_vault::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, std::slice::from_ref(&vault))
                .expect("a vault node of the first program");
            first.push(t.elapsed().as_millis());
            let t = std::time::Instant::now();
            aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, std::slice::from_ref(&vault), None)
                .expect("a vault node of the second program");
            second.push(t.elapsed().as_millis());
        }
        eprintln!(
            "NODE-COST vault node ms: first program {first:?} (code {}), second {second:?} (code {})",
            unified_guest().prog.len(),
            guest_of(GuestVersion::V2).prog.len()
        );
    }
    let (claims, proof, stats) =
        aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, std::slice::from_ref(&vault), None)
            .expect("a vault node of the second program");
    eprintln!("NODE-COST second program vault node: cycles={} proof={} B", stats.cycles, proof.to_bytes().len());
    assert_eq!(claims.economic, None);
    let t = std::time::Instant::now();
    assert_eq!(
        aggregate_economic_merge::<StableProver>(&[(claims, proof)], 1, &merge).err(),
        Some(AggregateError::ProvingFailed),
        "a merge of a child that states no step"
    );
    eprintln!("NODE-V2 refused merge in {:.1} s", t.elapsed().as_secs_f64());
}


/// Research build: a facts node takes only facts proofs as children, and a discharge takes only a carry. The child is
/// the key-sync leaf of the credit's first ESTABLISH step (a facts proof stating one fact); concatenating children's
/// lists is the progression test's (facts 1-2, 1-3, reordered, one more).
#[test]
fn a_facts_node_takes_only_facts_children() {
    use vault_step::econ_program::SyncInputs;
    StableProver::init();
    let f = vault_step::econ::vector_fields(ECONOMIC_CREDIT_VECTOR).expect("the credit vector");
    let a = vault_step::econ_program::credit_vector_payer(&f).expect("A's debit at 2");
    let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit");
    let c = vault_step::econ_program::credit_vector_inputs(&f, &payer).expect("B's credit at 1");
    let (pd, dv) = (c.witness.source.peer_devid, c.device);
    let syncs = vault_step::econ_program::credit_vector_syncs(&f, &pd, &c.keys.ak_a, &dv, &c.keys.ak_b).expect("the steps");
    let sync: &SyncInputs = &syncs[0];
    let leaf = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Sync(sync))
        .map(|(claims, proof, _)| (claims, proof))
        .expect("the sync leaf");
    let fact = sync.fact().expect("taken in");
    let node = |children: &[(EconomicClaims, AggregateProof)], facts: EconomicFacts| {
        aggregate_economic_work::<StableProver>(children, 1, EconomicWork::Facts(&facts)).map(|(claims, proof, _)| (claims, proof))
    };
    let none = EconomicFacts { kids: vec![], authority: None, successor: None, credit_successor: None, faucet_successor: None, release: None, source: None, acceptance: None, successor_run: None, given: None };
    let one = node(std::slice::from_ref(&leaf), EconomicFacts { kids: vec![(0, vec![fact])], ..none.clone() }).expect("the leaf's list");
    assert_eq!(one.0.economic.map(|e| (e.kind, e.network)), Some((EconomicKind::Facts, vault_step::facts::list(&[fact]))));
    assert_eq!(
        node(std::slice::from_ref(&leaf), EconomicFacts { kids: vec![(0, vec![[7; 32]])], ..none.clone() }).err(),
        Some(AggregateError::ProvingFailed),
        "a child's list replayed with another fact"
    );
    let steps = vault_step::fixture::chain(11, 1);
    let vault = VaultStep { witness: steps[0].witness.clone(), r_prev: steps[0].r_prev };
    let not_facts =
        aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, std::slice::from_ref(&vault), None)
            .map(|(claims, proof, _)| (claims, proof))
            .expect("a vault node");
    assert_eq!(
        node(&[not_facts], EconomicFacts { kids: vec![(0, vec![])], ..none.clone() }).err(),
        Some(AggregateError::ProvingFailed),
        "a child that is not a facts proof"
    );
    // A discharge takes only a carry: offered a facts proof as the carry, it does not prove.
    assert_eq!(
        aggregate_economic_work::<StableProver>(&[leaf, one], 1, EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })).err(),
        Some(AggregateError::ProvingFailed),
        "a facts proof discharged as a carry"
    );
}

/// Research build: a facts node opens Core's authority evidence (100,294 bytes) and states its fact, the one the
/// merge owes for Core's step: the evidence hashed to its address, its structure Core's, P0 to P5 checked. Changed
/// where Core's checks read it, each stating the fact of the changed bytes, it does not prove.
#[test]
fn an_authority_leaf_proves_cores_evidence() {
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let evidence = fields["authority"].to_vec();
    let fact = vault_step::econ_final_program::authority_fact_of(&evidence).expect("Core accepts its evidence");
    let node = |evidence: Vec<u8>| {
        let t = std::time::Instant::now();
        let facts = EconomicFacts { kids: vec![], authority: Some(evidence), successor: None, credit_successor: None, faucet_successor: None, release: None, source: None, acceptance: None, successor_run: None, given: None };
        let out = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&facts));
        if let Ok((_, proof, stats)) = &out {
            eprintln!(
                "AUTHORITY leaf: {} ms, cycles={}, proof={} B",
                t.elapsed().as_millis(),
                stats.cycles,
                proof.to_bytes().len()
            );
        }
        out.map(|(claims, proof, _)| (claims, proof))
    };
    let (claims, proof) = node(evidence.clone()).expect("Core's evidence");
    assert_eq!(claims.economic.map(|e| e.network), Some(vault_step::facts::list(&[fact])));
    assert!(proof.verify_economic(&claims), "the authority leaf verifies");
    let changed = |what: &str, at: usize, to: u8| {
        let mut e = evidence.clone();
        e[at] = to;
        assert_ne!(e, evidence);
        assert_eq!(node(e).err(), Some(AggregateError::ProvingFailed), "{what}");
    };
    changed("another role than root progression", 134 + 36 + 1, 2);
    changed("a delegation number other than 0", 134 + 46 + 64 + 7, 1);
    changed("the delegation's genesis", 134 + 4, evidence[134 + 4] ^ 1);
    changed("the transition's genesis", 50_183 + 4, evidence[50_183 + 4] ^ 1);
    changed("a transition naming another delegation", 50_183 + 108, evidence[50_183 + 108] ^ 1);
    changed("another tree root than the device's leaf", 50_183 + 68, evidence[50_183 + 68] ^ 1);
    changed("another network", 2 + 4 + 32 + 4, b'x');
    // Both signatures are verified in the evidence's own bytes.
    for at in vault_step::econ_final_program::AUTHORITY_SIG_AT.into_iter().flat_map(|a| [a, a + 25_000, a + vault_step::spx::SIG_BYTES - 1]) {
        changed("a changed byte of a signature", at, evidence[at] ^ 1);
    }
    changed("an inclusion direction byte of 2", 100_185 + 4, 2);
    changed("an inclusion of one sibling", 100_185, 1);
}

/// Research build: a facts node opens Core's successor evidence (100,103 bytes) and states its fact, the one the
/// merge owes for Core's step: the address, the chain tip equal to the C it carries, the operation digest and the
/// cleared digest, each hashed once from the one copy of the bytes. Changed where Core reads it, stating the fact of
/// the changed bytes, it does not prove.
#[test]
fn a_successor_leaf_proves_cores_evidence() {
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let evidence = fields["successor"].to_vec();
    let g: [u8; 32] = fields["genesis"].try_into().expect("G");
    let d: [u8; 32] = fields["device"].try_into().expect("DevID");
    let [a, _] = vault_step::econ::vector_steps(&fields).expect("two steps");
    let debit = vault_step::econ::debit_step(&a).expect("Core's step at 2");
    let (key, signed) = (debit.owed[3].key, debit.owed[3].message);
    let fact = vault_step::econ_final_program::successor_fact_of(&evidence, &g, &d, &key).expect("Core accepts it");
    assert_eq!(fact, vault_step::econ_final_program::successor_fact_unchecked(&evidence, &key, &signed));
    let signer = |evidence: Vec<u8>, key: [u8; vault_step::spx::PK_BYTES], signed: [u8; 32]| {
        let t = std::time::Instant::now();
        let facts = EconomicFacts { kids: vec![], authority: None, successor: Some((evidence, key, signed)), credit_successor: None, faucet_successor: None, release: None, source: None, acceptance: None, successor_run: None, given: None };
        let out = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&facts));
        if let Ok((_, proof, stats)) = &out {
            eprintln!(
                "SUCCESSOR leaf: {} ms, cycles={}, proof={} B, rows={:?}",
                t.elapsed().as_millis(),
                stats.cycles,
                proof.to_bytes().len(),
                stats.table_heights
            );
        }
        out.map(|(claims, proof, _)| (claims, proof))
    };
    let node = |evidence: Vec<u8>| signer(evidence, key, signed);
    let (claims, proof) = node(evidence.clone()).expect("Core's evidence");
    assert_eq!(claims.economic.map(|e| e.network), Some(vault_step::facts::list(&[fact])));
    assert!(proof.verify_economic(&claims), "the successor leaf verifies");
    // The device's signature is verified in the evidence's own bytes: another key, another signed digest, or one
    // changed byte of the signature (the address the fact states then that of the changed bytes) is refused.
    let mut other_key = key;
    other_key[40] ^= 1;
    assert_eq!(signer(evidence.clone(), other_key, signed).err(), Some(AggregateError::ProvingFailed), "another key");
    let mut other_signed = signed;
    other_signed[3] ^= 1;
    assert_eq!(signer(evidence.clone(), key, other_signed).err(), Some(AggregateError::ProvingFailed), "another digest");
    let changed = |what: &str, at: usize| {
        let mut e = evidence.clone();
        e[at] ^= 1;
        assert_eq!(node(e).err(), Some(AggregateError::ProvingFailed), "{what}");
    };
    for at in [0, 1_000, 30_000, vault_step::spx::SIG_BYTES - 1] {
        changed("a changed byte of the device's signature", vault_step::econ_final_program::SUCCESSOR_SIG_AT + at);
    }
    changed("another C than the fields' chain tip", 50_211);
    changed("another relationship key", 2);
    changed("another entropy", 50_177 + 5);
    changed("another token policy", 106 + 169 + 3);
    changed("an operation that is not a transfer", 106);
}

const ONLINE_CHECKED_VECTOR: &[u8] = include_bytes!(
    "../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_online_checked.bin"
);

/// Research build: a facts node opens Core's successor evidence for a transfer declaring the `OnlineChecked`
/// authority policy (100,177 bytes: the operation's 74-byte tail after its signature) and states the fact Core's
/// step owes: the cleared digest keeps the tail, as Core's does. A tail Core does not take as a debit (mode
/// `OfflineBearerRequired`, another tag, another length) does not prove, nor does another policy id: the chain tip
/// over the changed operation is no longer the C the evidence carries.
#[test]
fn a_successor_leaf_proves_an_online_checked_transfer() {
    StableProver::init();
    let f = vault_step::econ::vector_fields(ONLINE_CHECKED_VECTOR).expect("the vector");
    let d32 = |name: &str| -> [u8; 32] { f[name].try_into().expect("32 bytes") };
    let inputs = vault_step::econ::StepInputs {
        network: f["network"],
        storage_set_id: d32("storage_set_id"),
        genesis: d32("genesis"),
        device: d32("device"),
        position_prev: u64::from_be_bytes(f["position_prev"].try_into().expect("8 bytes")),
        root_prev: d32("root_prev"),
        claim: f["claim"],
        manifest: f["manifest"],
        witness: f["witness"],
        successor: f["successor"],
        authority: f["authority"],
    };
    let debit = vault_step::econ::debit_step(&inputs).expect("Core's step at 2");
    let evidence = f["successor"].to_vec();
    assert_eq!(evidence.len(), vault_step::econ_final_program::SUCCESSOR_BYTES + 74);
    let (key, signed) = (debit.owed[3].key, debit.owed[3].message);
    let fact = vault_step::econ_final_program::successor_fact_of(&evidence, &inputs.genesis, &inputs.device, &key)
        .expect("Core accepts it");
    assert_eq!(fact, vault_step::econ_final_program::successor_fact_unchecked(&evidence, &key, &signed));
    let node = |evidence: Vec<u8>| {
        let t = std::time::Instant::now();
        let facts = EconomicFacts { kids: vec![], authority: None, successor: Some((evidence, key, signed)), credit_successor: None, faucet_successor: None, release: None, source: None, acceptance: None, successor_run: None, given: None };
        let out = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&facts));
        if let Ok((_, _, stats)) = &out {
            eprintln!("SUCCESSOR leaf (OnlineChecked): {} ms, cycles={}, rows={:?}", t.elapsed().as_millis(), stats.cycles, stats.table_heights);
        }
        out.map(|(claims, proof, _)| (claims, proof))
    };
    let (claims, proof) = node(evidence.clone()).expect("Core's evidence");
    assert_eq!(claims.economic.map(|e| e.network), Some(vault_step::facts::list(&[fact])));
    assert!(proof.verify_economic(&claims), "the successor leaf verifies");
    let tail_at = 106 + 50_069;
    let changed = |what: &str, at: usize, to: u8| {
        let mut e = evidence.clone();
        e[at] = to;
        assert_ne!(e, evidence);
        assert_eq!(node(e).err(), Some(AggregateError::ProvingFailed), "{what}");
    };
    changed("the mode OfflineBearerRequired", tail_at + 1, 1);
    changed("another tag", tail_at, 2);
    changed("another policy id length", tail_at + 2, 31);
    changed("a changed byte of the device's signature", vault_step::econ_final_program::SUCCESSOR_SIG_AT + 74 + 9, evidence[vault_step::econ_final_program::SUCCESSOR_SIG_AT + 74 + 9] ^ 1);
    changed("another policy id", tail_at + 6, evidence[tail_at + 6] ^ 1);
    changed("another anchor set id", tail_at + 40 + 3, evidence[tail_at + 40 + 3] ^ 1);
}

/// Research build: a facts node opens Core's faucet successor evidence (position 1, 50,077 bytes) and states its
/// fact: the address, the chain tip equal to its C and the operation digest, each hashed once from the one copy of
/// its bytes, and the generation. Changed where Core reads it, it does not prove.
#[test]
fn a_faucet_successor_leaf_proves_cores_evidence() {
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let evidence = fields["first_successor"].to_vec();
    let g: [u8; 32] = fields["genesis"].try_into().expect("G");
    let d: [u8; 32] = fields["device"].try_into().expect("DevID");
    let (first, release) = vault_step::econ::vector_first(&fields).expect("position 1");
    let faucet = vault_step::econ::faucet_step(&first, release).expect("Core's faucet claim");
    let (key, signed) = (faucet.owed[3].key, faucet.owed[3].message);
    let fact = vault_step::econ_final_program::faucet_successor_fact_of(&evidence, &g, &d, &key).expect("Core accepts it");
    assert_eq!(fact, vault_step::econ_final_program::faucet_successor_fact_unchecked(&evidence, &key, &signed));
    let node = |evidence: Vec<u8>| {
        let t = std::time::Instant::now();
        let facts = EconomicFacts {
            kids: vec![],
            authority: None,
            successor: None,
            credit_successor: None, faucet_successor: Some((evidence, key, signed)),
            release: None,
            source: None,
            acceptance: None,
            successor_run: None,
            given: None,
        };
        let out = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&facts));
        if let Ok((_, proof, stats)) = &out {
            eprintln!(
                "FAUCET-SUCCESSOR leaf: {} ms, cycles={}, proof={} B, rows={:?}",
                t.elapsed().as_millis(),
                stats.cycles,
                proof.to_bytes().len(),
                stats.table_heights
            );
        }
        out.map(|(claims, proof, _)| (claims, proof))
    };
    let (claims, proof) = node(evidence.clone()).expect("Core's evidence");
    assert_eq!(claims.economic.map(|e| e.network), Some(vault_step::facts::list(&[fact])));
    assert!(proof.verify_economic(&claims), "the faucet successor leaf verifies");
    let changed = |what: &str, at: usize| {
        let mut e = evidence.clone();
        e[at] ^= 1;
        assert_eq!(node(e).err(), Some(AggregateError::ProvingFailed), "{what}");
    };
    for at in [0, 25_000, vault_step::spx::SIG_BYTES - 1] {
        changed("a changed byte of the device's signature", vault_step::econ_final_program::FAUCET_SUCCESSOR_SIG_AT + at);
    }
    changed("another C than the fields' chain tip", 185);
    changed("another relationship key", 2);
    changed("another entropy", 151 + 5);
    changed("another reserve", 104 + 5 + 3);
    changed("an operation that is not a faucet claim", 104);
}

/// Research build: a facts node opens Core's reserve release of position 1 (201,868 bytes) and states its fact:
/// its address, its signing digest, its entry's and the entry's evidence address, each hashed once from the one
/// copy of its bytes, read in place at each hash's own alignment, and its fields as Core checks them from R_0.
/// Changed where Core reads it, or anywhere a digest covers (the entry's evidence and its two signatures, the
/// entry's other keys, either signature, the release signature's header), it does not prove.
#[test]
fn a_release_leaf_proves_cores_release() {
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let envelope = fields["first_release"].to_vec();
    let set: [u8; 32] = fields["storage_set_id"].try_into().expect("the set");
    let fact = vault_step::econ_final_program::release_fact_of(&envelope, &set).expect("Core accepts it");
    assert_eq!(fact, vault_step::econ_final_program::release_fact_unchecked(&envelope));
    let node = |envelope: Vec<u8>| {
        let t = std::time::Instant::now();
        let facts = EconomicFacts {
            kids: vec![],
            authority: None,
            successor: None,
            credit_successor: None, faucet_successor: None,
            release: Some(envelope),
            source: None,
            acceptance: None,
            successor_run: None,
            given: None,
        };
        let out = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&facts));
        if let Ok((_, proof, stats)) = &out {
            eprintln!(
                "RELEASE leaf: {} ms, cycles={}, proof={} B, rows={:?}",
                t.elapsed().as_millis(),
                stats.cycles,
                proof.to_bytes().len(),
                stats.table_heights
            );
        }
        out.map(|(claims, proof, _)| (claims, proof))
    };
    let (claims, proof) = node(envelope.clone()).expect("Core's release");
    assert_eq!(claims.economic.map(|e| e.network), Some(vault_step::facts::list(&[fact])));
    assert!(proof.verify_economic(&claims), "the release leaf verifies");
    let changed = |what: &str, at: usize| {
        let mut e = envelope.clone();
        e[at] ^= 1;
        assert_eq!(node(e).err(), Some(AggregateError::ProvingFailed), "{what}");
    };
    // Both signatures are verified in the release's own bytes.
    let (rs, es) = (vault_step::econ_final_program::RELEASE_SIG_AT, vault_step::econ_final_program::RELEASE_ENTRY_SIG_AT);
    for at in [rs, rs + 21, rs + 22, rs + 30_000, rs + vault_step::spx::SIG_BYTES - 1, es, es + 30_000, es + vault_step::spx::SIG_BYTES - 1] {
        changed("a changed byte of a signature", at);
    }
    changed("another header of the release's signature", rs - 2);
    // The entry's authority evidence (from 1,722): its fields, its delegation signature (from 2,042), its
    // transition signature (from 52,049), its last byte; and the entry's other keys.
    let ev = 1722 + vault_step::econ_final_program::AUTHORITY_EVIDENCE_BYTES;
    for at in [1722, 1722 + 200, 2042 + 7, 2042 + 25_000, 51_898 + 70, 52_049 + 49_855, ev - 31, ev - 1] {
        changed("a changed byte of the entry's evidence", at);
    }
    changed("another Kyber key", 498 + 600);
    changed("another first-inbox lock", 102_018 + 9);
    changed("another cell lock", 102_084 + 63);
    changed("another reserve", 6);
    changed("another parent root than R_0", 40);
    changed("another generation", 73);
    changed("another amount", 75);
    changed("another position", 146);
    changed("another recipient device than the claimant's", 113);
    changed("an entry naming another genesis", 329);
    changed("an entry naming another key", 397);
    changed("an entry naming another AttA", 463);
    changed("a counter of another value", 1683);
    let mut e = envelope.clone();
    e.copy_within(102_018..102_082, 102_084);
    assert_eq!(node(e).err(), Some(AggregateError::ProvingFailed), "a cell lock equal to the first-inbox lock");
}

/// Research build: the recursive progression on Core's own evidence, on the vault model. Position 1 is Core's faucet
/// claim from the activation root: its step proof, the merge of the claim registered for it, the facts it owes proven (the
/// authority, its two signatures, the device's successor and claim signatures, the faucet successor, the release
/// and its two signatures), the discharge: the carry K_1. Position 2 is Core's transfer, a step extending K_1 alone,
/// its merge, its facts (the authority inherited), its discharge: K_2. A discharge takes exactly the list the carry
/// owes: a list missing facts, extra, reordered or with another fact in place of one is refused. No proof takes
/// storage evidence: the receiving endpoint checks the head it is given with Core's reading of the head's cell alone
/// (`head_accepted`), and reads nothing before it.
#[test]
fn cores_register_extends_from_activation_through_its_faucet_claim_and_a_transfer() {
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let cells = vault_step::econ::vector_fields(ROOT_CELL_VECTOR).expect("the root-cell vector");
    let (first, release) = vault_step::econ::vector_first(&fields).expect("position 1");
    let faucet = vault_step::econ::faucet_step(&first, release).expect("Core's faucet claim");
    let [a, _] = vault_step::econ::vector_steps(&fields).expect("two steps");
    let debit = vault_step::econ::debit_step(&a).expect("Core's step at 2");
    let timed = |what: &str, out: Result<(EconomicClaims, AggregateProof, isa::Stats), AggregateError>| {
        let (claims, proof, stats) = match out {
            Ok(x) => x,
            Err(e) => panic!("{what}: {e:?}"),
        };
        eprintln!("PROGRESSION {what}: cycles={} proof={} B", stats.cycles, proof.to_bytes().len());
        assert!(proof.verify_economic(&claims), "{what} verifies");
        (claims, proof)
    };
    let economic = |children: &[(EconomicClaims, AggregateProof)], step: EconomicStep<'_>| {
        aggregate_economic::<StableProver>(children, vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step))
    };
    let work = |children: &[(EconomicClaims, AggregateProof)], w: EconomicWork<'_>| {
        aggregate_economic_work::<StableProver>(children, 1, w)
    };
    let facts = |kids| EconomicFacts {
        kids,
        authority: None,
        successor: None,
        credit_successor: None, faucet_successor: None,
        release: None,
        source: None,
        acceptance: None,
        successor_run: None,
        given: None,
    };
    let list_of = |n: &(EconomicClaims, AggregateProof)| n.0.economic.expect("a statement").network;

    // ---- position 1: the faucet claim ----
    let t = std::time::Instant::now();
    let step1 = timed(
        "step 1 (faucet)",
        economic(&[], EconomicStep { step: EconomicStepKind::Faucet(faucet.clone()), position_prev: 0, root_prev: first.root_prev }),
    );
    // The register's history, kept by the prover: empty before position 1, each position's entry appended once its
    // carry is made.
    let mut hist = vault_step::history::Fixed::default();
    assert_eq!(step1.0.economic.expect("step 1").history, hist.root(), "the first step names the empty history");
    let entry_of = |c: &EconomicStatement| vault_step::history::Entry {
        network: c.network,
        genesis: c.genesis,
        device: c.device,
        position: c.position,
        claim: c.claim,
        root: c.root,
    };
    let owed = vault_step::econ_final_program::Owed::of_faucet(&faucet);
    let carry1 = timed(
        "merge 1",
        work(&[step1], EconomicWork::Merge(&EconomicMerge { claim: first.claim.to_vec(), owed, history: hist.siblings(1) })),
    );
    let c1 = carry1.0.economic.expect("the carry");
    assert_eq!((c1.kind, c1.position, c1.root), (EconomicKind::Carry, 1, faucet.witness.root));
    hist.append(&entry_of(&c1));
    assert_eq!(c1.history, hist.root(), "the carry's history holds position 1");

    // The owed list, [F_auth, F_fsucc, F_rel], from three leaves: each verifies the signatures in its own evidence
    // (the authority's two, the device's S2, the release's two), and the merge verified S1. No signature is a fact.
    let o = &faucet.owed;
    let leaf_a = timed("authority leaf", work(&[], EconomicWork::Facts(&EconomicFacts { authority: Some(first.authority.to_vec()), ..facts(vec![]) })));
    let fa = list_of(&leaf_a);
    let fa_fact = vault_step::econ_final_program::authority_fact_of(first.authority).expect("Core's authority");
    assert_eq!(fa, vault_step::facts::list(&[fa_fact]));
    let succ = vault_step::econ_final_program::faucet_successor_fact_unchecked(first.successor, &o[3].key, &o[3].message);
    let b = timed(
        "faucet successor leaf",
        work(&[], EconomicWork::Facts(&EconomicFacts { faucet_successor: Some((first.successor.to_vec(), o[3].key, o[3].message)), ..facts(vec![]) })),
    );
    let rel = vault_step::econ_final_program::release_fact_unchecked(release);
    let r = timed("release leaf", work(&[], EconomicWork::Facts(&EconomicFacts { release: Some(release.to_vec()), ..facts(vec![]) })));
    let n2 = timed("facts 1-2", work(&[leaf_a.clone(), b.clone()], EconomicWork::Facts(&facts(vec![(0, vec![fa_fact]), (1, vec![succ])]))));
    let l12 = vec![fa_fact, succ];
    let all = timed("facts 1-3", work(&[n2.clone(), r.clone()], EconomicWork::Facts(&facts(vec![(0, l12.clone()), (1, vec![rel])]))));
    assert_eq!(list_of(&all), c1.owed, "the facts proven are the list the carry owes");

    // Exact discharge: missing, extra, reordered, substituted.
    let refused = |what: &str, facts_node: &(EconomicClaims, AggregateProof)| {
        assert_eq!(
            work(&[carry1.clone(), facts_node.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })).err(),
            Some(AggregateError::ProvingFailed),
            "{what}"
        );
    };
    refused("two of the three owed facts", &n2);
    let reordered = timed("facts reordered", work(&[r.clone(), n2.clone()], EconomicWork::Facts(&facts(vec![(0, vec![rel]), (1, l12.clone())]))));
    refused("the three owed facts in another order", &reordered);
    let one = timed("authority leaf again", work(&[], EconomicWork::Facts(&EconomicFacts { authority: Some(first.authority.to_vec()), ..facts(vec![]) })));
    let r_more = timed("fact 3 and one more", work(&[r.clone(), one], EconomicWork::Facts(&facts(vec![(0, vec![rel]), (1, vec![fa_fact])]))));
    let extra = timed("facts with one more", work(&[n2.clone(), r_more], EconomicWork::Facts(&facts(vec![(0, l12.clone()), (1, vec![rel, fa_fact])]))));
    refused("the three owed facts and one more", &extra);
    let d3 = &debit.owed[3];
    let other = timed(
        "another successor's fact",
        work(&[], EconomicWork::Facts(&EconomicFacts { successor: Some((a.successor.to_vec(), d3.key, d3.message)), ..facts(vec![]) })),
    );
    let succ_x = vault_step::econ_final_program::successor_fact_unchecked(a.successor, &d3.key, &d3.message);
    let n2x = timed("facts 1-2, another successor", work(&[leaf_a, other], EconomicWork::Facts(&facts(vec![(0, vec![fa_fact]), (1, vec![succ_x])]))));
    let allx = timed("facts 1-3, another successor", work(&[n2x, r.clone()], EconomicWork::Facts(&facts(vec![(0, vec![fa_fact, succ_x]), (1, vec![rel])]))));
    refused("another fact in place of the faucet successor's", &allx);

    let k1 = timed("discharge 1", work(&[carry1.clone(), all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })));
    let s1 = k1.0.economic.expect("K_1");
    assert_eq!((s1.kind, s1.position, s1.root, s1.owed), (EconomicKind::Carry, 1, faucet.witness.root, [0; 32]));
    eprintln!("PROGRESSION position 1 in {:.1} s", t.elapsed().as_secs_f64());

    // ---- position 2: the transfer, extending K_1 alone ----
    let t = std::time::Instant::now();
    assert_eq!(a.root_prev, faucet.witness.root, "Core's step at 2 extends position 1's root");
    let step2 = timed(
        "step 2 (transfer)",
        economic(std::slice::from_ref(&k1), EconomicStep { step: EconomicStepKind::Debit(debit.clone()), position_prev: 1, root_prev: a.root_prev }),
    );
    assert_eq!(step2.0.economic.expect("step 2").parent, k1.1.commitment_economic(&k1.0), "the step names K_1");

    // Predecessor binding: a step names its predecessor by the pre-root its witness carries and the position it
    // extends, as Core's advance_validated does (lineage.rs 1074-1085); the claim names neither. Core's step at 3,
    // whose witness extends position 2's root, offered as extending K_1, is refused.
    let [_, b3] = vault_step::econ::vector_steps(&fields).expect("two steps");
    let at3 = vault_step::econ::debit_step(&b3).expect("Core's step at 3");
    assert!(
        economic(std::slice::from_ref(&k1), EconomicStep { step: EconomicStepKind::Debit(at3), position_prev: 1, root_prev: a.root_prev }).is_err(),
        "a step whose witness names another pre-root than K_1's root, offered as extending K_1"
    );
    let owed = vault_step::econ_final_program::Owed::of(&debit);
    assert_eq!(step2.0.economic.expect("step 2").history, c1.history, "the step names K_1's history");
    let step2_kept = step2.clone();
    // The merge with another history witness (the siblings of position 1, not 2) is refused.
    assert_eq!(
        work(&[step2.clone()], EconomicWork::Merge(&EconomicMerge { claim: a.claim.to_vec(), owed: owed.clone(), history: hist.siblings(1) })).err(),
        Some(AggregateError::ProvingFailed),
        "a merge with another position's history witness"
    );
    let carry2 = timed(
        "merge 2",
        work(&[step2], EconomicWork::Merge(&EconomicMerge { claim: a.claim.to_vec(), owed, history: hist.siblings(2) })),
    );
    let carry2_kept = carry2.clone();
    let c2 = carry2.0.economic.expect("the carry");
    hist.append(&entry_of(&c2));
    assert_eq!(c2.history, hist.root(), "the carry's history holds positions 1 and 2");
    // The transfer's facts: [F_succ] alone, from the successor leaf, which verifies S2 in the evidence (the merge
    // verified S1, the authority is inherited). The list it states is the one the carry owes.
    let succ2 = vault_step::econ_final_program::successor_fact_unchecked(a.successor, &d3.key, &d3.message);
    let fs2 = timed("facts: successor", work(&[], EconomicWork::Facts(&EconomicFacts { successor: Some((a.successor.to_vec(), d3.key, d3.message)), ..facts(vec![]) })));
    assert_eq!(list_of(&fs2), vault_step::facts::list(&[succ2]));
    assert_eq!(list_of(&fs2), c2.owed, "the authority inherited: the successor's fact alone");
    let k2 = timed("discharge 2", work(&[carry2.clone(), fs2.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })));
    let s2 = k2.0.economic.expect("K_2");
    assert_eq!((s2.kind, s2.position, s2.root, s2.owed), (EconomicKind::Carry, 2, debit.witness.root, [0; 32]));
    // K_2 names the exact claim K_1 holds Final (its entry digest) and K_1's proof: the predecessor's identity is
    // carried by the proofs, though Core's claim names neither.
    assert_eq!((s2.claim_prev, s2.proof_prev), (s1.claim, s1.proof), "K_2 names K_1's claim and proof");

    // The same evidence read in three proofs (`guests/succ_seg.py` in segments, cut twice inside the operation's own
    // signature field): each segment over the run before it, the device's signature whole in the last. A facts node
    // over the whole run, and one that reads the last segment itself over the run before it, each state the list
    // the carry owes, and the carry discharged by either is K_2.
    let seg_plan = vault_step::successor_seg_program::Plan::new(a.successor, &[20_000, 40_000]);
    assert_eq!(seg_plan.segments.len(), 3);
    let seg = |index: usize| EconomicSuccessorSegment {
        evidence: a.successor,
        plan: &seg_plan,
        index,
        key: d3.key,
        signed: d3.message,
        credit: false,
        child: (index > 0).then_some(0),
    };
    let run0 = timed("successor segment 0", work(&[], EconomicWork::SuccessorSegment(&seg(0))));
    let run1 = timed("successor segment 1", work(std::slice::from_ref(&run0), EconomicWork::SuccessorSegment(&seg(1))));
    let run2 = timed("successor segment 2", work(std::slice::from_ref(&run1), EconomicWork::SuccessorSegment(&seg(2))));
    let r2 = run2.0.economic.expect("the run");
    assert_eq!((r2.kind, r2.genesis, r2.device[0], r2.device[16]), (EconomicKind::Successor, succ2, 1, 1), "the whole run ends at the fact");
    let over_run = timed(
        "facts: successor, over the run",
        work(std::slice::from_ref(&run2), EconomicWork::Facts(&EconomicFacts { successor_run: Some(SuccessorRun { child: 0, cuts: vec![] }), ..facts(vec![]) })),
    );
    let with_last = timed(
        "facts: successor, the last segment over the run before it",
        work(
            std::slice::from_ref(&run1),
            EconomicWork::Facts(&EconomicFacts {
                successor: Some((a.successor.to_vec(), d3.key, d3.message)),
                successor_run: Some(SuccessorRun { child: 0, cuts: vec![20_000, 40_000] }),
                ..facts(vec![])
            }),
        ),
    );
    for (what, node) in [("over the run", &over_run), ("with the last segment", &with_last)] {
        assert_eq!(list_of(node), c2.owed, "{what}: the list the carry owes");
        let k = timed("discharge 2, the successor in segments", work(&[carry2.clone(), node.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })));
        let s = k.0.economic.expect("K_2");
        assert_eq!(
            (s.kind, s.position, s.root, s.owed, s.claim, s.claim_prev, s.proof_prev, s.history),
            (s2.kind, s2.position, s2.root, s2.owed, s2.claim, s2.claim_prev, s2.proof_prev, s2.history),
            "{what}: K_2"
        );
    }
    // A run is not what any other node takes: not the facts a discharge takes (though its end is the very fact
    // owed), not a carry, not a step for the merge, not a carry for a step to extend.
    for (what, run) in [("the whole run", &run2), ("an unfinished run", &run1)] {
        assert_eq!(
            work(&[carry2.clone(), run.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })).err(),
            Some(AggregateError::ProvingFailed),
            "{what} discharged as the facts"
        );
        assert_eq!(
            work(&[run.clone(), fs2.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })).err(),
            Some(AggregateError::ProvingFailed),
            "{what} discharged as the carry"
        );
        assert_eq!(
            work(std::slice::from_ref(run), EconomicWork::Merge(&EconomicMerge { claim: a.claim.to_vec(), owed: vault_step::econ_final_program::Owed::of(&debit), history: hist.siblings(2) })).err(),
            Some(AggregateError::ProvingFailed),
            "{what} merged as a step"
        );
        assert!(
            economic(std::slice::from_ref(run), EconomicStep { step: EconomicStepKind::Debit(debit.clone()), position_prev: 1, root_prev: a.root_prev }).is_err(),
            "{what} extended as a carry"
        );
    }
    // A receiver that kept K_1 checks it is an ancestor of K_2 from one witness against K_2's history, and nothing
    // that K_2's history does not hold passes.
    assert!(vault_step::history::fixed_holds(&s2.history, &entry_of(&s1), &hist.witness(1)), "K_1 under K_2");
    let mut forged = entry_of(&s1);
    forged.claim[0] ^= 1;
    assert!(!vault_step::history::fixed_holds(&s2.history, &forged, &hist.witness(1)), "another claim at 1 under K_2");
    eprintln!("PROGRESSION position 2 in {:.1} s", t.elapsed().as_secs_f64());

    // ---- a credit's source: the payer's carry, owing nothing, as a fact ----
    // A facts node takes K_2 as a child and states the source fact of its cells: its network, register, position,
    // terms, authority fact and keys. A carry still owing facts, a step and a facts proof are refused.
    let src = timed("facts: K_2 as a source", work(std::slice::from_ref(&k2), EconomicWork::Facts(&EconomicFacts { source: Some(0), ..facts(vec![]) })));
    let src_fact = vault_step::credit_facts::source(&s2.network, &s2.genesis, &s2.device, s2.position, &s2.anchors, &s2.authority, &s2.keys);
    assert_eq!(list_of(&src), vault_step::facts::list(&[src_fact]), "the source fact of K_2's cells");
    // The program refuses each (the node states the fact of whatever child it is given).
    let source_refused = |what: &str, child: &(EconomicClaims, AggregateProof)| {
        assert_eq!(
            work(std::slice::from_ref(child), EconomicWork::Facts(&EconomicFacts { source: Some(0), ..facts(vec![]) })).err(),
            Some(AggregateError::ProvingFailed),
            "{what}"
        );
    };
    source_refused("a carry still owing facts", &carry2_kept);
    source_refused("a step", &step2_kept);
    source_refused("a facts proof", &src);
    source_refused("a run of successor segments", &run2);

    // Exact discharge of a transfer's facts: the inherited authority's fact listed again, and another evidence's fact
    // in place of the successor's, are each refused.
    let refused2 = |what: &str, facts_node: &(EconomicClaims, AggregateProof)| {
        assert_eq!(
            work(&[carry2.clone(), facts_node.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })).err(),
            Some(AggregateError::ProvingFailed),
            "{what}"
        );
    };
    let again = timed("facts: authority again and successor", work(&[n2, fs2], EconomicWork::Facts(&facts(vec![(0, l12)]))));
    refused2("the inherited authority's fact listed again", &again);
    refused2("the faucet successor's fact in place of the successor's", &b);

    // ---- the receiving endpoint: the head it is given, checked by Core's reading of the head's cell ----
    // The reads are the vector's: each position's cell as Core's writer writes it, which Core's own reader reads
    // Final (dsm/tests/economic_root_cell_vector.rs). An endpoint reads the seats itself; nothing before the head is
    // read, whatever the position.
    use crate::endpoint::{HeadRefused, accept_head};
    let reads = |q: &str| vault_step::econ_final::vector_reading(&cells, q, [1, 2]).expect("the cell's reads");
    let t = std::time::Instant::now();
    let fin = accept_head(&k2.0, &k2.1, &reads("q2")).expect("the endpoint accepts K_2");
    eprintln!("PROGRESSION endpoint at 2 (verify K_2, read its cell): {} us", t.elapsed().as_micros());
    assert_eq!(fin.claim_id, s2.claim);
    accept_head(&k1.0, &k1.1, &reads("q1")).expect("the endpoint accepts K_1");
    assert_eq!(accept_head(&carry2_kept.0, &carry2_kept.1, &reads("q2")).err(), Some(HeadRefused::Owes), "a carry still owing facts");
    assert_eq!(accept_head(&step2_kept.0, &step2_kept.1, &reads("q2")).err(), Some(HeadRefused::NotACarry), "a step proof");
    assert_eq!(accept_head(&run2.0, &run2.1, &reads("q2")).err(), Some(HeadRefused::NotACarry), "a run of successor segments");
    assert!(matches!(accept_head(&k2.0, &k1.1, &reads("q2")).err(), Some(HeadRefused::ProofInvalid)), "another proof than the head's");
    let head = |s: &EconomicStatement| vault_step::econ_final::Head {
        storage_set_id: s.network,
        genesis: s.genesis,
        device: s.device,
        position: s.position,
        root_prev: s.root_prev,
        claim_id: s.claim,
    };
    // The cell check alone, on heads the proof did not make.
    // A head is accepted only on its own cell, and only for the claim that cell holds.
    assert!(vault_step::econ_final::head_accepted(&head(&s2), &reads("q3")).is_err(), "reads of another position's cell");
    assert!(
        vault_step::econ_final::head_accepted(&vault_step::econ_final::Head { claim_id: s1.claim, ..head(&s2) }, &reads("q2")).is_err(),
        "a head naming another claim than its cell holds"
    );
    assert!(
        vault_step::econ_final::head_accepted(&vault_step::econ_final::Head { root_prev: s2.root, ..head(&s2) }, &reads("q2")).is_err(),
        "a head extending another root than the cell's route is seeded from"
    );

    // ---- a receiver that kept the payer's state at K_1, given K_2: checked forward from K_1 ----
    // One witness, K_1's 32 siblings in K_2's history, which the payer gives; nothing between is read.
    use crate::endpoint::accept_head_from;
    let anc = hist.witness(1);
    let t = std::time::Instant::now();
    accept_head_from(&s1, &k2.0, &k2.1, &reads("q2"), Some(&anc)).expect("K_2 from a kept K_1");
    eprintln!("PROGRESSION endpoint from a kept K_1 (verify K_2, read its cell, check the ancestry): {} us", t.elapsed().as_micros());
    assert_eq!(accept_head_from(&s1, &k2.0, &k2.1, &reads("q2"), None).err(), Some(HeadRefused::NoAncestry), "no ancestry witness");
    let mut bad = anc.clone();
    bad[0][0] ^= 1;
    assert_eq!(accept_head_from(&s1, &k2.0, &k2.1, &reads("q2"), Some(&bad)).err(), Some(HeadRefused::NotAnAncestor), "a changed witness");
    assert_eq!(
        accept_head_from(&s1, &k2.0, &k2.1, &reads("q2"), Some(&anc[..31].to_vec())).err(),
        Some(HeadRefused::NotAnAncestor),
        "a short witness"
    );
    // A kept state K_2's history does not hold: another claim, or another root, at position 1.
    let other_claim = EconomicStatement { claim: s2.claim, ..s1 };
    assert_eq!(accept_head_from(&other_claim, &k2.0, &k2.1, &reads("q2"), Some(&anc)).err(), Some(HeadRefused::NotAnAncestor), "another kept claim");
    let other_root = EconomicStatement { root: s2.root, ..s1 };
    assert_eq!(accept_head_from(&other_root, &k2.0, &k2.1, &reads("q2"), Some(&anc)).err(), Some(HeadRefused::NotAnAncestor), "another kept root");
    // Another register kept; a head behind the kept one; the kept position itself.
    let other_device = EconomicStatement { device: [7; 32], ..s1 };
    assert_eq!(accept_head_from(&other_device, &k2.0, &k2.1, &reads("q2"), Some(&anc)).err(), Some(HeadRefused::AnotherRegister), "another register");
    assert_eq!(accept_head_from(&s2, &k1.0, &k1.1, &reads("q1"), None).err(), Some(HeadRefused::Behind), "K_1 after a kept K_2");
    accept_head_from(&s2, &k2.0, &k2.1, &reads("q2"), None).expect("the kept head itself");
    let moved = EconomicStatement { history: s1.history, ..s2 };
    assert_eq!(accept_head_from(&moved, &k2.0, &k2.1, &reads("q2"), None).err(), Some(HeadRefused::NotTheKeptHead), "another state at the kept position");
}

const ECONOMIC_CREDIT_VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

/// Research build: a payee's first step, Core's production credit of a peer's debit, proven in the node from the
/// activation root, and the step's statement owing the credit's statement.
#[test]
fn a_payees_credit_is_a_step_in_the_node() {
    StableProver::init();
    let f = vault_step::econ::vector_fields(ECONOMIC_CREDIT_VECTOR).expect("the credit vector");
    let a = vault_step::econ_program::credit_vector_payer(&f).expect("A's debit at 2");
    let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit");
    let c = vault_step::econ_program::credit_vector_inputs(&f, &payer).expect("B's credit at 1");
    let owed = vault_step::econ_program::credit_statement(&c);
    let (root, manifest) = (c.witness.root, c.manifest.addr);
    let step = EconomicStep { step: EconomicStepKind::Credit(c), position_prev: 0, root_prev: vault_step::econ::empty_root() };
    let t = std::time::Instant::now();
    let (claims, proof, stats) =
        match aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step)) {
            Ok(x) => x,
            Err(e) => panic!("the credit step: {e:?}"),
        };
    eprintln!("NODE-CREDIT cycles={} prove_ms={} proof={} B", stats.cycles, t.elapsed().as_millis(), proof.to_bytes().len());
    assert!(proof.verify_economic(&claims), "the credit step verifies");
    let s = claims.economic.expect("a step");
    assert_eq!((s.kind, s.position, s.root, s.manifest, s.owed), (EconomicKind::Step, 1, root, manifest, owed));

    // The merge: B's claim at 1, the credit's owed values. The carry owes the list the step started, then the
    // register's authority facts, the credit's successor, the device's two signatures and the payer's carry.
    let c = vault_step::econ_program::credit_vector_inputs(&f, &payer).expect("B's credit at 1");
    let merge_owed = vault_step::econ_final_program::Owed::of_credit(&c).expect("the credit's owed values");
    let claim = f["b_claim_1"].to_vec();
    let hist = vault_step::history::Fixed::default();
    let t = std::time::Instant::now();
    let (carry, carry_proof, stats) = match aggregate_economic_work::<StableProver>(
        &[(claims.clone(), proof.clone())],
        1,
        EconomicWork::Merge(&EconomicMerge { claim: claim.clone(), owed: merge_owed.clone(), history: hist.siblings(1) }),
    ) {
        Ok(x) => x,
        Err(e) => panic!("the credit's merge: {e:?}"),
    };
    eprintln!("NODE-CREDIT-MERGE cycles={} prove_ms={}", stats.cycles, t.elapsed().as_millis());
    assert!(carry_proof.verify_economic(&carry), "the credit's carry verifies");
    let k = carry.economic.expect("a carry");
    let (fin, _) = vault_step::econ::claim(&claim).expect("B's claim");
    let step_slot = vault_step::econ_final_program::slot_of(EconomicKind::Step.mark(), s.position, s.digests());
    let listed = vault_step::econ_final_program::carry_owed(&step_slot, &merge_owed, &fin);
    assert_eq!((k.kind, k.position, k.owed, k.keys), (EconomicKind::Carry, 1, listed, s.keys));
    let cr = merge_owed.credit.as_ref().expect("a credit");
    let facts = vault_step::econ_final_program::owed_facts(&step_slot, &merge_owed, &fin);
    assert_eq!(listed, facts.iter().fold(cr.list, |l, x| vault_step::facts::append(&l, x)));
    // Another acceptance part than the step states is refused.
    let mut lie = merge_owed.clone();
    if let Some(x) = lie.credit.as_mut() {
        x.payer.position += 1;
    }
    assert_eq!(
        aggregate_economic_work::<StableProver>(
            &[(claims, proof)],
            1,
            EconomicWork::Merge(&EconomicMerge { claim, owed: lie, history: hist.siblings(1) }),
        )
        .err(),
        Some(AggregateError::ProvingFailed),
        "a merge naming another payer position than the step's part"
    );
}

/// Research build: a facts node opens the payee's own successor evidence of Core's production credit and states the
/// credit's successor fact, the one the credit's merge owes: the address, the chain tip over the evidence's fields
/// (its embedded parent among them) equal to the C it carries, the operation digest, the embedded parent the
/// acceptance's countersign names, the device's signature verified in the evidence's bytes, and what Core holds of
/// the payee's own operation: its recipient the register's device, its asset and its amount the credit's. Another
/// parent byte, key or digest does not prove.
#[test]
fn a_credit_successor_leaf_states_the_fact_the_credit_owes() {
    StableProver::init();
    let f = vault_step::econ::vector_fields(ECONOMIC_CREDIT_VECTOR).expect("the credit vector");
    let a = vault_step::econ_program::credit_vector_payer(&f).expect("A's debit at 2");
    let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit");
    let c = vault_step::econ_program::credit_vector_inputs(&f, &payer).expect("B's credit at 1");
    let evidence = vault_step::econ_program::credit_vector_object(&f, "DSM/economic-dsm-successor-evidence/v1", &c.manifest.successor_addr)
        .expect("B's successor evidence")
        .to_vec();
    let (key, signed) = (c.authority.key, vault_step::econ_program::credit_sign_digest(&c));
    let owed = vault_step::facts::credit_successor(
        &c.manifest.successor_addr,
        &c.c_dsm_plus,
        &c.witness.operation_digest,
        &c.keys.fact.b_parent,
        &key,
        &signed,
        &c.device,
        &vault_step::econ_final_program::native_policy_commit(),
        c.amount,
    );
    let fact = vault_step::econ_final_program::credit_successor_fact_of(&evidence, &c.genesis, &c.device, &key).expect("Core accepts it");
    assert_eq!(fact, owed, "the fact the credit's merge owes");
    assert_eq!(fact, vault_step::econ_final_program::credit_successor_fact_unchecked(&evidence, &key, &signed));
    let node = |evidence: Vec<u8>, key: [u8; vault_step::spx::PK_BYTES], signed: [u8; 32]| {
        let t = std::time::Instant::now();
        let facts = EconomicFacts { kids: vec![], authority: None, successor: None, credit_successor: Some((evidence, key, signed)), faucet_successor: None, release: None, source: None, acceptance: None, successor_run: None, given: None };
        let out = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&facts));
        if let Ok((_, _, stats)) = &out {
            eprintln!("CREDIT SUCCESSOR leaf: {} ms, cycles={}", t.elapsed().as_millis(), stats.cycles);
        }
        out.map(|(claims, proof, _)| (claims, proof))
    };
    let (claims, proof) = node(evidence.clone(), key, signed).expect("B's successor evidence");
    assert_eq!(claims.economic.map(|e| e.network), Some(vault_step::facts::list(&[owed])));
    assert!(proof.verify_economic(&claims), "the credit successor leaf verifies");
    let mut parent = evidence.clone();
    parent[36 + 3] ^= 1;
    assert_eq!(node(parent, key, signed).err(), Some(AggregateError::ProvingFailed), "another embedded parent");
    let mut other_key = key;
    other_key[7] ^= 1;
    assert_eq!(node(evidence.clone(), other_key, signed).err(), Some(AggregateError::ProvingFailed), "another key");
    let mut other_signed = signed;
    other_signed[0] ^= 1;
    assert_eq!(node(evidence.clone(), key, other_signed).err(), Some(AggregateError::ProvingFailed), "another digest");
    // One node opens one successor.
    let both = EconomicFacts {
        kids: vec![],
        authority: None,
        successor: Some((evidence.clone(), key, signed)),
        credit_successor: Some((evidence, key, signed)),
        faucet_successor: None,
        release: None,
        source: None,
        acceptance: None,
        successor_run: None,
        given: None,
    };
    assert!(matches!(aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&both)), Err(AggregateError::InvalidInput(_))));
}

#[test]
fn the_node_program_size() {
    for v in [GuestVersion::V1, GuestVersion::V2] {
        let c = crate::guest::compile_guest(v, 20);
        eprintln!("{v:?}: {} instructions (padded {})", c.code_len(), c.prog.len());
    }
    // The bundle program's placeholders are its own in the second program: none is another program's name.
    let map = placeholder_map(GuestVersion::V2, 20);
    for (k, v) in vault_step::bundle_seg_program::own_placeholders() {
        assert_eq!(map.get(&k), Some(&v), "{k}");
    }
}

/// Research build: Core's acceptance bundle proven in segments (`guests/bundle_seg.py`), each verifying the signatures
/// whose bytes it holds, joined into one run from its first byte to its last, and its acceptance fact stated by a
/// facts node: the fact the reference states, naming the signers and messages the credit step derives. A segment
/// over a changed signature byte does not prove.
#[test]
fn the_acceptance_bundle_in_segments_states_its_fact() {
    let fields = vault_step::econ::vector_fields(ECONOMIC_CREDIT_VECTOR).expect("the vector");
    let n = (0..20)
        .find(|i| fields.get(format!("obj{i}_ns").as_str()) == Some(&&b"DSM/peer-transfer-acceptance/v1"[..]))
        .expect("the bundle");
    let bundle = fields[format!("obj{n}_bytes").as_str()].to_vec();
    let len = bundle.len() as u64;
    let signers = vault_step::econ_program::credit_vector_signers(&fields).expect("the credit's signers");
    let plan = vault_step::bundle_seg_program::Plan::new(&bundle, &signers, &[len / 2]).expect("the reference accepts");
    assert_eq!(plan.segments.len(), 2);
    let timed = |what: &str, out: Result<(EconomicClaims, AggregateProof, isa::Stats), AggregateError>| {
        let t = std::time::Instant::now();
        let (claims, proof, stats) = match out {
            Ok(x) => x,
            Err(e) => panic!("{what}: {e:?}"),
        };
        assert!(proof.verify_economic(&claims), "{what} verifies");
        eprintln!("BUNDLE {what}: cycles={} proof={} B, verified in {:.0} ms", stats.cycles, proof.to_bytes().len(), t.elapsed().as_secs_f64() * 1e3);
        (claims, proof)
    };
    let work = |children: &[(EconomicClaims, AggregateProof)], w: EconomicWork<'_>| {
        let t = std::time::Instant::now();
        let out = aggregate_economic_work::<StableProver>(children, 1, w);
        eprintln!("BUNDLE proved in {:.0} ms", t.elapsed().as_secs_f64() * 1e3);
        out
    };
    let seg = |index| EconomicSegment { bundle: &bundle, plan: &plan, index };
    let (s0, s1) = (seg(0), seg(1));
    let a = timed("segment 0", work(&[], EconomicWork::Segment(&s0)));
    let b = timed("segment 1", work(&[], EconomicWork::Segment(&s1)));
    let whole = timed("join", work(&[a.clone(), b.clone()], EconomicWork::Join(&EconomicJoin { first: 0, second: 1 })));
    let st = whole.0.economic.expect("a statement");
    assert_eq!(st.kind, EconomicKind::Bundle);
    assert_eq!(st.genesis, plan.fact.digest(), "the run ends at the reference's acceptance fact");
    assert_eq!((st.device[0], st.device[16]), (1, 1), "from the bundle's first byte to its last");
    let none = EconomicFacts { kids: vec![], authority: None, successor: None, credit_successor: None, faucet_successor: None, release: None, source: None, acceptance: None, successor_run: None, given: None };
    let fact = timed("facts: the acceptance fact", work(std::slice::from_ref(&whole), EconomicWork::Facts(&EconomicFacts { acceptance: Some(0), ..none })));
    assert_eq!(fact.0.economic.expect("a list").network, vault_step::facts::list(&[plan.fact.digest()]));
    // Refused: the runs joined the other way round, a run joined with itself, and a run that is not the whole bundle
    // offered as its fact.
    for (what, children, j) in [
        ("the other way round", vec![a.clone(), b.clone()], EconomicJoin { first: 1, second: 0 }),
        ("a run with itself", vec![a.clone()], EconomicJoin { first: 0, second: 0 }),
    ] {
        assert_eq!(work(&children, EconomicWork::Join(&j)).err(), Some(AggregateError::ProvingFailed), "{what}");
    }
    for part in [&a, &b] {
        let none = EconomicFacts { kids: vec![], authority: None, successor: None, credit_successor: None, faucet_successor: None, release: None, source: None, acceptance: Some(0), successor_run: None, given: None };
        assert_eq!(work(std::slice::from_ref(part), EconomicWork::Facts(&none)).err(), Some(AggregateError::ProvingFailed), "a part as the whole");
    }
    // A changed byte inside a signature the second segment holds (B's receipt signature): the segment does not prove.
    let mut changed = bundle.clone();
    let at = (plan.segments[1].from.p + 1000) as usize;
    changed[at] ^= 1;
    let bad = EconomicSegment { bundle: &changed, plan: &plan, index: 1 };
    assert_eq!(work(&[], EconomicWork::Segment(&bad)).err(), Some(AggregateError::ProvingFailed), "a changed signature byte");
}

/// Research build: successor evidence read in a chain of segments (`guests/succ_seg.py`, statement mark 7). Each
/// segment after the first is bound to the run before it by that run's own proven statement: the same mark, not
/// ended, ending at the digest this segment starts from; the run's start and whether it starts at the evidence's
/// first byte are carried from it. A facts node takes the fact only from a run from the first byte to the last, or
/// reads the last segment itself over a run that ends where it starts. A bundle's run (mark 5) and a successor's
/// (mark 7) are never taken for each other, whichever node is offered one.
#[test]
fn successor_segments_bind_to_the_run_before_them_and_to_nothing_else() {
    use vault_step::successor_seg_program as sp;
    use vault_step::successor_stream as stream;
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let g: [u8; 32] = fields["genesis"].try_into().expect("G");
    let d: [u8; 32] = fields["device"].try_into().expect("DevID");
    let [a, _] = vault_step::econ::vector_steps(&fields).expect("two steps");
    let debit = vault_step::econ::debit_step(&a).expect("Core's step at 2");
    let (key, signed) = (debit.owed[3].key, debit.owed[3].message);
    let evidence = a.successor;
    let fact = stream::successor_fact(evidence, &g, &d, &key).expect("Core accepts the evidence");
    let cuts = [20_000u64, 40_000];
    let plan = sp::Plan::new(evidence, &cuts);
    assert_eq!(plan.segments.len(), 3);
    let work = |children: &[(EconomicClaims, AggregateProof)], w: EconomicWork<'_>| {
        aggregate_economic_work::<StableProver>(children, 1, w).map(|(claims, proof, stats)| {
            assert!(proof.verify_economic(&claims), "the node's proof verifies");
            eprintln!("SUCCESSOR-RUN node: cycles={} committed={} proof={} B", stats.cycles, stats.total_committed, proof.to_bytes().len());
            (claims, proof)
        })
    };
    let refused = |what: &str, out: Result<(EconomicClaims, AggregateProof), AggregateError>| {
        assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{what}");
    };
    let seg_of = |index: usize, credit: bool, child: Option<usize>| EconomicSuccessorSegment { evidence, plan: &plan, index, key, signed, credit, child };
    let seg = |index: usize, child: Option<usize>| seg_of(index, false, child);
    let none = EconomicFacts { kids: vec![], authority: None, successor: None, credit_successor: None, faucet_successor: None, release: None, source: None, acceptance: None, successor_run: None, given: None };
    let here = Some((evidence.to_vec(), key, signed));
    let over = |child: usize| EconomicFacts { successor_run: Some(SuccessorRun { child, cuts: vec![] }), ..none.clone() };
    let last_over = |child: usize, cuts: &[u64]| EconomicFacts {
        successor: here.clone(),
        successor_run: Some(SuccessorRun { child, cuts: cuts.to_vec() }),
        ..none.clone()
    };
    let st = |n: &(EconomicClaims, AggregateProof)| n.0.economic.expect("a statement");
    let list = vault_step::facts::list(&[fact]);

    // ---- the chain: each run from the evidence's first byte, the last ending at the fact ----
    let r0 = work(&[], EconomicWork::SuccessorSegment(&seg(0, None))).expect("segment 0");
    let r1 = work(std::slice::from_ref(&r0), EconomicWork::SuccessorSegment(&seg(1, Some(0)))).expect("segment 1 over the run of 0");
    let r2 = work(std::slice::from_ref(&r1), EconomicWork::SuccessorSegment(&seg(2, Some(0)))).expect("segment 2 over the run of 0 and 1");
    let start = sp::start_digest(stream::SLOTS);
    let at = |k: usize| plan.segments[k].to.digest();
    let flags = |first: u8, last: u8| {
        let mut f = [0u8; 32];
        (f[0], f[16]) = (first, last);
        f
    };
    for (what, run, to, last) in [("0", &r0, at(0), 0), ("0..1", &r1, at(1), 0), ("0..2", &r2, fact, 1)] {
        let s = st(run);
        assert_eq!(
            s,
            EconomicStatement { kind: EconomicKind::Successor, network: start, genesis: to, device: flags(1, last), ..EconomicStatement::default() },
            "the run of segments {what}"
        );
    }
    let whole = work(std::slice::from_ref(&r2), EconomicWork::Facts(&over(0))).expect("facts over the whole run");
    assert_eq!((st(&whole).kind, st(&whole).network), (EconomicKind::Facts, list));
    let with_last = work(std::slice::from_ref(&r1), EconomicWork::Facts(&last_over(0, &cuts))).expect("facts with the last segment");
    assert_eq!((st(&with_last).kind, st(&with_last).network), (EconomicKind::Facts, list));
    // A credit's own evidence (the payee's, a transfer to its own device) in three segments, and with its last
    // segment read in the facts node: the run ends at the credit's fact, the one the credit's merge owes. The same
    // run ended as a debit's ends at the debit's fact of that evidence, another fact.
    let cf = vault_step::econ::vector_fields(ECONOMIC_CREDIT_VECTOR).expect("the credit vector");
    let payer = vault_step::econ::debit_step_unsigned(&vault_step::econ_program::credit_vector_payer(&cf).expect("A's debit at 2")).expect("A's debit");
    let c = vault_step::econ_program::credit_vector_inputs(&cf, &payer).expect("B's credit at 1");
    let c_evidence = vault_step::econ_program::credit_vector_object(&cf, "DSM/economic-dsm-successor-evidence/v1", &c.manifest.successor_addr)
        .expect("B's successor evidence");
    let (c_key, c_signed) = (c.authority.key, vault_step::econ_program::credit_sign_digest(&c));
    let credit_fact = stream::credit_successor_fact(c_evidence, &c.genesis, &c.device, &c_key).expect("Core accepts it as a credit's");
    let c_plan = sp::Plan::new(c_evidence, &cuts);
    assert_eq!(c_plan.segments.len(), 3);
    let c_seg = |index: usize, credit: bool, child| EconomicSuccessorSegment { evidence: c_evidence, plan: &c_plan, index, key: c_key, signed: c_signed, credit, child };
    let c0 = work(&[], EconomicWork::SuccessorSegment(&c_seg(0, true, None))).expect("the credit evidence's segment 0");
    let c1 = work(std::slice::from_ref(&c0), EconomicWork::SuccessorSegment(&c_seg(1, true, Some(0)))).expect("the credit evidence's segment 1");
    let c2 = work(std::slice::from_ref(&c1), EconomicWork::SuccessorSegment(&c_seg(2, true, Some(0)))).expect("the credit evidence's last segment");
    assert_eq!((st(&c2).genesis, st(&c2).device), (credit_fact, flags(1, 1)));
    let credit_whole = work(std::slice::from_ref(&c2), EconomicWork::Facts(&over(0))).expect("facts over a credit's run");
    assert_eq!(st(&credit_whole).network, vault_step::facts::list(&[credit_fact]));
    let credit_last = work(
        std::slice::from_ref(&c1),
        EconomicWork::Facts(&EconomicFacts {
            credit_successor: Some((c_evidence.to_vec(), c_key, c_signed)),
            successor_run: Some(SuccessorRun { child: 0, cuts: cuts.to_vec() }),
            ..none.clone()
        }),
    )
    .expect("facts with a credit's last segment");
    assert_eq!(st(&credit_last).network, vault_step::facts::list(&[credit_fact]));
    let as_debit = work(std::slice::from_ref(&c1), EconomicWork::SuccessorSegment(&c_seg(2, false, Some(0)))).expect("the same run ended as a debit's");
    assert_ne!(st(&as_debit).genesis, credit_fact);
    let summary = stream::read(c_evidence).expect("the reference reads it");
    let stream::Operation::Transfer { cleared_digest, .. } = summary.operation else { panic!("a transfer") };
    assert_eq!(
        st(&as_debit).genesis,
        vault_step::facts::successor(&summary.addr, &summary.c_dsm_plus, &summary.operation_digest, &cleared_digest, &c_key, &c_signed),
        "a fact names its form: a debit's fact of a credit's evidence is no credit's fact"
    );
    // A faucet claim's evidence in two segments: the run ends at the faucet successor's fact.
    let f_evidence = fields["first_successor"];
    let (first, release) = vault_step::econ::vector_first(&fields).expect("position 1");
    let faucet = vault_step::econ::faucet_step(&first, release).expect("Core's faucet claim");
    let (f_key, f_signed) = (faucet.owed[3].key, faucet.owed[3].message);
    let f_fact = stream::faucet_successor_fact(f_evidence, &g, &d, &f_key).expect("Core accepts the faucet claim's evidence");
    let f_plan = sp::Plan::new(f_evidence, &[120]);
    assert_eq!(f_plan.segments.len(), 2);
    let f_seg = |index: usize, child| EconomicSuccessorSegment { evidence: f_evidence, plan: &f_plan, index, key: f_key, signed: f_signed, credit: false, child };
    let f0 = work(&[], EconomicWork::SuccessorSegment(&f_seg(0, None))).expect("the faucet evidence's segment 0");
    let f1 = work(std::slice::from_ref(&f0), EconomicWork::SuccessorSegment(&f_seg(1, Some(0)))).expect("the faucet evidence's segment 1");
    assert_eq!((st(&f1).genesis, st(&f1).device), (f_fact, flags(1, 1)));
    let f_whole = work(std::slice::from_ref(&f1), EconomicWork::Facts(&over(0))).expect("facts over the faucet run");
    assert_eq!(st(&f_whole).network, vault_step::facts::list(&[f_fact]));

    // ---- a segment and the run before it ----
    assert!(
        matches!(work(std::slice::from_ref(&r0), EconomicWork::SuccessorSegment(&seg(0, Some(0)))).err(), Some(AggregateError::InvalidInput(_))),
        "the first segment given a run to extend"
    );
    assert!(
        matches!(work(&[], EconomicWork::SuccessorSegment(&seg(1, None))).err(), Some(AggregateError::InvalidInput(_))),
        "a later segment given no run"
    );
    refused("segment 2 over the run of segment 0 alone: the run ends before the segment starts", work(std::slice::from_ref(&r0), EconomicWork::SuccessorSegment(&seg(2, Some(0)))));
    refused("segment 1 over the run of 0 and 1: the run ends after the segment starts", work(std::slice::from_ref(&r1), EconomicWork::SuccessorSegment(&seg(1, Some(0)))));
    refused("segment 1 over the whole run", work(std::slice::from_ref(&r2), EconomicWork::SuccessorSegment(&seg(1, Some(0)))));
    refused("segment 1 over another evidence's run", work(std::slice::from_ref(&f0), EconomicWork::SuccessorSegment(&seg(1, Some(0)))));
    // A segment that is not the first, told it is the first and given no run: the state it starts from is not the
    // start state. Stated as it would be were it the first.
    let orphan = |index: usize| {
        FORGE.with(|forge| {
            *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| {
                *hints.entry_mut("ss_first", 0) = vec![F128::from(1u128)];
            }))
        });
        let to = if index == 2 { fact } else { at(index) };
        super::hints::STATES.set(Some(EconomicStatement {
            kind: EconomicKind::Successor,
            network: start,
            genesis: to,
            device: flags(1, u8::from(index == 2)),
            ..EconomicStatement::default()
        }));
        work(std::slice::from_ref(&r0), EconomicWork::SuccessorSegment(&seg(index, Some(0))))
    };
    refused("segment 1 as a first segment, with no run before it", orphan(1));
    refused("the last segment as a first segment, with no run before it", orphan(2));
    // A run stated otherwise than its program wrote it: as ended, as a bundle's, from another start.
    for (what, change) in [
        ("stated as ended", Box::new(|s: &mut EconomicStatement| s.device[16] = 1) as Box<dyn Fn(&mut EconomicStatement)>),
        ("stated as a bundle's run", Box::new(|s: &mut EconomicStatement| s.kind = EconomicKind::Bundle)),
        ("stated as a facts list", Box::new(|s: &mut EconomicStatement| s.kind = EconomicKind::Facts)),
        ("stated as ending at the fact", Box::new(move |s: &mut EconomicStatement| s.genesis = fact)),
        ("stated as starting elsewhere", Box::new(|s: &mut EconomicStatement| s.network[0] ^= 1)),
        ("stated as not from the first byte", Box::new(|s: &mut EconomicStatement| s.device[0] = 0)),
    ] {
        let mut stated = st(&r1);
        change(&mut stated);
        super::hints::STATES.set(Some(stated));
        refused(&format!("the run of 0 and 1 {what}"), work(std::slice::from_ref(&r0), EconomicWork::SuccessorSegment(&seg(1, Some(0)))));
    }

    // ---- the facts node and the run ----
    refused("facts over a run that has not ended", work(std::slice::from_ref(&r1), EconomicWork::Facts(&over(0))));
    refused("facts over a run of one segment of three", work(std::slice::from_ref(&r0), EconomicWork::Facts(&over(0))));
    refused("the last segment over the whole run", work(std::slice::from_ref(&r2), EconomicWork::Facts(&last_over(0, &cuts))));
    refused("the last segment over the run of segment 0 alone", work(std::slice::from_ref(&r0), EconomicWork::Facts(&last_over(0, &cuts))));
    refused("the last segment over another evidence's run", work(std::slice::from_ref(&f0), EconomicWork::Facts(&last_over(0, &cuts))));
    assert!(
        matches!(work(std::slice::from_ref(&r1), EconomicWork::Facts(&last_over(0, &[]))).err(), Some(AggregateError::InvalidInput(_))),
        "the whole evidence read here and a run before it"
    );
    // The last segment read in the facts node, told it is the first and the last and given no run.
    FORGE.with(|forge| {
        *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| {
            *hints.entry_mut("fx_succ_run", 0) = vec![F128::from(0u128)];
            *hints.entry_mut("ss_first", 0) = vec![F128::from(1u128)];
        }))
    });
    refused("the last segment alone, as the whole evidence", work(std::slice::from_ref(&r1), EconomicWork::Facts(&last_over(0, &cuts))));
    // The last segment read in the facts node with its run named but the run check told off.
    FORGE.with(|forge| {
        *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| {
            *hints.entry_mut("fx_succ_run", 0) = vec![F128::from(0u128)];
        }))
    });
    refused("the last segment, not the first, with no run checked", work(std::slice::from_ref(&r1), EconomicWork::Facts(&last_over(0, &cuts))));
    // Neither a run nor a segment here, with the successor's place taken: the two flags cannot both be off.
    FORGE.with(|forge| {
        *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| {
            *hints.entry_mut("fx_succ_run", 0) = vec![F128::from(0u128)];
        }))
    });
    refused("a successor fact from neither a run nor a segment", work(std::slice::from_ref(&r2), EconomicWork::Facts(&over(0))));
    // A facts node takes a run as nothing else: not as a child's list, not as a source, not as a bundle's fact.
    refused("the whole run as a facts child", work(std::slice::from_ref(&r2), EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fact])], ..none.clone() })));
    refused("the whole run as a credit's source", work(std::slice::from_ref(&r2), EconomicWork::Facts(&EconomicFacts { source: Some(0), ..none.clone() })));
    refused("the whole successor run as the acceptance bundle's", work(std::slice::from_ref(&r2), EconomicWork::Facts(&EconomicFacts { acceptance: Some(0), ..none.clone() })));

    // ---- a bundle's run and a successor's ----
    let credit = vault_step::econ::vector_fields(ECONOMIC_CREDIT_VECTOR).expect("the credit vector");
    let n = (0..20)
        .find(|i| credit.get(format!("obj{i}_ns").as_str()) == Some(&&b"DSM/peer-transfer-acceptance/v1"[..]))
        .expect("the bundle");
    let bundle = credit[format!("obj{n}_bytes").as_str()].to_vec();
    let signers = vault_step::econ_program::credit_vector_signers(&credit).expect("the credit's signers");
    let b_plan = vault_step::bundle_seg_program::Plan::new(&bundle, &signers, &[bundle.len() as u64 / 2]).expect("the reference accepts");
    let b_seg = |index| EconomicSegment { bundle: &bundle, plan: &b_plan, index };
    let b0 = work(&[], EconomicWork::Segment(&b_seg(0))).expect("the bundle's segment 0");
    let b1 = work(&[], EconomicWork::Segment(&b_seg(1))).expect("the bundle's segment 1");
    let b_whole = work(&[b0.clone(), b1.clone()], EconomicWork::Join(&EconomicJoin { first: 0, second: 1 })).expect("the bundle's run");
    assert_eq!((st(&b_whole).kind, st(&b_whole).device), (EconomicKind::Bundle, flags(1, 1)));
    assert_eq!((st(&r2).kind, st(&r2).device), (EconomicKind::Successor, flags(1, 1)));
    // The whole bundle run where the whole successor run is taken, and the other way: each is a run from the first
    // byte to the last whose end the node would state as the fact, and differs from what is taken only in its mark.
    refused("the whole bundle run as the successor's", work(std::slice::from_ref(&b_whole), EconomicWork::Facts(&over(0))));
    refused("the whole successor run as the bundle's", work(std::slice::from_ref(&r2), EconomicWork::Facts(&EconomicFacts { acceptance: Some(0), ..none.clone() })));
    // The honest ones, for the pair: each node takes its own kind.
    work(std::slice::from_ref(&b_whole), EconomicWork::Facts(&EconomicFacts { acceptance: Some(0), ..none.clone() })).expect("the bundle's fact");
    // Both in one facts node, each where the other is taken.
    refused(
        "a bundle run and a successor run, each in the other's place",
        work(&[b_whole.clone(), r2.clone()], EconomicWork::Facts(&EconomicFacts { acceptance: Some(1), successor_run: Some(SuccessorRun { child: 0, cuts: vec![] }), ..none.clone() })),
    );
    let both = work(&[b_whole.clone(), r2.clone()], EconomicWork::Facts(&EconomicFacts { acceptance: Some(0), successor_run: Some(SuccessorRun { child: 1, cuts: vec![] }), ..none.clone() }))
        .expect("a bundle run and a successor run, each in its own place");
    assert_eq!(st(&both).network, vault_step::facts::list(&[b_plan.fact.digest(), fact]), "the bundle's fact, then the successor's");
    // A bundle's unfinished run as the run before a successor segment, and before the last segment in a facts node.
    refused("segment 1 over a bundle's run", work(std::slice::from_ref(&b0), EconomicWork::SuccessorSegment(&seg(1, Some(0)))));
    refused("the last segment over a bundle's run", work(std::slice::from_ref(&b0), EconomicWork::Facts(&last_over(0, &cuts))));
    // The bundle's join takes no successor run, on either side or both.
    refused("a join of two successor runs", work(&[r0.clone(), r1.clone()], EconomicWork::Join(&EconomicJoin { first: 0, second: 1 })));
    refused("a join of a successor run and a bundle run", work(&[r0.clone(), b1.clone()], EconomicWork::Join(&EconomicJoin { first: 0, second: 1 })));
    refused("a join of a bundle run and a successor run", work(&[b0.clone(), r1.clone()], EconomicWork::Join(&EconomicJoin { first: 0, second: 1 })));
}

/// The key-sync node takes each of Core's ESTABLISH steps (A's, then B's, each its relationship's first, under its
/// AK) into the keys once and states the reference's sync fact; then a later step, signed by the first step's EK and
/// naming it as its prior, opened in the keys. What the reference refuses the node does not prove.
#[test]
fn the_key_sync_node_takes_each_step_in_once() {
    use vault_step::econ_program::SyncInputs;
    StableProver::init();
    let f = vault_step::econ::vector_fields(ECONOMIC_CREDIT_VECTOR).expect("the credit vector");
    let a = vault_step::econ_program::credit_vector_payer(&f).expect("A's debit at 2");
    let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit");
    let c = vault_step::econ_program::credit_vector_inputs(&f, &payer).expect("B's credit at 1");
    let (pd, dv) = (c.witness.source.peer_devid, c.device);
    let syncs = vault_step::econ_program::credit_vector_syncs(&f, &pd, &c.keys.ak_a, &dv, &c.keys.ak_b).expect("the steps");
    assert_eq!(syncs.len(), 2);
    let prove = |what: &str, s: &SyncInputs| {
        let t = std::time::Instant::now();
        let out = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Sync(s));
        let ms = t.elapsed().as_millis();
        out.map(|(claims, proof, stats)| {
            let t = std::time::Instant::now();
            assert!(proof.verify_economic(&claims), "{what} verifies");
            eprintln!(
                "KEY-SYNC {what}: cycles={} prove_ms={ms} verify_ms={:.1} proof={} B",
                stats.cycles,
                t.elapsed().as_secs_f64() * 1e3,
                proof.to_bytes().len()
            );
            claims
        })
    };
    let refused = |what: &str, s: &SyncInputs| {
        assert!(s.fact().is_err(), "{what}: the reference takes it in");
        assert_eq!(
            aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Sync(s)).err(),
            Some(AggregateError::ProvingFailed),
            "{what}: the node proves it"
        );
    };
    for (i, s) in syncs.iter().enumerate() {
        let claims = match prove(&format!("ESTABLISH step {i}"), s) {
            Ok(x) => x,
            Err(e) => panic!("ESTABLISH step {i}: {e:?}"),
        };
        let st = claims.economic.expect("a statement");
        let fact = s.fact().expect("the reference takes it in");
        assert_eq!((st.kind, st.network), (EconomicKind::Facts, vault_step::facts::list(&[fact])));
        // The fact is the credit's: the sync the credit step owes for this step.
        assert_eq!(c.keys.syncs[i].addr, vault_step::ek::step_addr(&s.bytes));
        let other_ak = if s.signer == pd { c.keys.ak_b } else { c.keys.ak_a };
        refused("under the other AK", &SyncInputs { ak: other_ak, ..s.clone() });
        let mut changed = s.clone();
        changed.bytes[2000] ^= 1;
        refused("a changed certificate byte", &changed);
        let mut last = s.clone();
        let n = last.bytes.len();
        last.bytes[n - 1] ^= 1;
        refused("a changed h_n byte", &last);
        refused("the siblings of another count", &SyncInputs { append: syncs[1 - i].append.clone(), ..s.clone() });
        refused("other keys before", &SyncInputs { e: syncs[1 - i].e, count: syncs[1 - i].count, ..s.clone() });
        // An opening for a first step: the reference refuses the input; the node reads no opening for a step that
        // names no prior (it checks it under the AK), so the one statement it can reach is this step's own fact
        // above, never the one asked for here.
        refused(
            "an opening for a first step",
            &SyncInputs { opened: Some((0, s.ak, syncs[1].append.clone())), ..s.clone() },
        );
    }

    // A later step on a relationship of test keys: its first step under a test AK, then a step signed by the first
    // step's EK naming it as its prior.
    use dsm_sphincs::{SphincsVariant, generate_keypair_from_seed, sphincs_sign};
    let key = |seed: u8| generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).expect("a test key pair");
    let pk = |k: &dsm_sphincs::SphincsKeyPair| -> [u8; vault_step::spx::PK_BYTES] { k.public_key.clone().try_into().expect("64 bytes") };
    let (ak, ek1, ek2) = (key(41), key(42), key(43));
    let (signer, counterparty) = ([0x31; 32], [0x07; 32]);
    let rel = vault_step::ek::relationship(&signer, &counterparty);
    let (h1, h2) = ([0x51; 32], [0x52; 32]);
    let cert1 = sphincs_sign(&ak.secret_key, &vault_step::ek::cert_hash(&pk(&ek1), &h1)).expect("a signature");
    let first = vault_step::acceptance::step_bytes(&pk(&ek1), &cert1, &h1, None);
    let a1 = vault_step::ek::step_addr(&first);
    let cert2 = sphincs_sign(&ek1.secret_key, &vault_step::ek::cert_hash(&pk(&ek2), &h2)).expect("a signature");
    let later = vault_step::acceptance::step_bytes(&pk(&ek2), &cert2, &h2, Some(&a1));
    let mut tree = vault_step::ek::KeyTree::default();
    let s1 = SyncInputs {
        bytes: first,
        signer,
        ak: pk(&ak),
        counterparty,
        e: tree.commitment(),
        count: 0,
        opened: None,
        append: tree.siblings(0),
    };
    if let Err(e) = prove("a first step of test keys", &s1) {
        panic!("a first step of test keys: {e:?}");
    }
    tree.append(&signer, &rel, &a1, &pk(&ek1));
    assert_eq!(s1.fact().expect("taken in"), vault_step::credit_facts::ek_sync_fact(&signer, &pk(&ak), &counterparty, &a1, &s1.e, &tree.commitment()));
    let (index, held) = tree.find(&signer, &rel, &a1).expect("held");
    let s2 = SyncInputs {
        bytes: later.clone(),
        signer,
        ak: pk(&ak),
        counterparty,
        e: tree.commitment(),
        count: tree.count(),
        opened: Some((index, held, tree.siblings(index))),
        append: tree.siblings(tree.count()),
    };
    let claims = match prove("a later step, its predecessor opened", &s2) {
        Ok(x) => x,
        Err(e) => panic!("a later step: {e:?}"),
    };
    let st = claims.economic.expect("a statement");
    assert_eq!(st.network, vault_step::facts::list(&[s2.fact().expect("taken in")]));
    refused("a later step with no opening", &SyncInputs { opened: None, ..s2.clone() });
    refused("a later step opened at another key", &SyncInputs { opened: Some((index, pk(&ak), tree.siblings(index))), ..s2.clone() });
    refused("a later step under another relationship", &SyncInputs { counterparty: [0x08; 32], ..s2.clone() });
    let elsewhere = vault_step::acceptance::step_bytes(&pk(&ek2), &cert2, &h2, Some(&[9; 32]));
    refused("a later step naming a prior the keys do not hold", &SyncInputs { bytes: elsewhere, ..s2.clone() });
}

