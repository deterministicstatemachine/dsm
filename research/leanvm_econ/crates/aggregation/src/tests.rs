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

/// The first program (the vault program) under this engine. A proof is checked against a statement that leads with
/// this digest, so a change to it, by a change to the guest's source, its constants, the compiler or the engine's
/// version, leaves every earlier proof of this engine unverifiable. The economic program is another program beside
/// this one; this value changes only with a change to what earlier proofs are checked against, said as such.
///
/// Research build: this is not beta's vault program. Beta's vault proofs are made by the vault engine (`leanvm-b3`),
/// whose first program's IV is [`BETA_VAULT_ENGINE_FIRST_PROGRAM_IV`]; this engine (`leanvm-e1`) has its own BLAKE3
/// circuit and recursive verifier, so its first program is another program, under another IV.
#[test]
fn the_first_program_is_the_one_earlier_proofs_were_made_with() {
    assert_eq!(hex_iv(GuestVersion::V1), FIRST_PROGRAM_IV);
}

const FIRST_PROGRAM_IV: &str = "7f489e0e997e500b879cb88c0ceebf2ca13c7951c1f3a2aa1ac798b4f21b38d6";

/// Research build: the economic program (the second program), the narrowed carry's, under this engine: pinned as the
/// first is, so a change to it is said as such. Changed by the reserve-lineage carry (kind 8: the reserve step, the
/// release fact F_rel' with the parent root and the release's generation and position, F_res owed by a faucet claim
/// and proven from RC_n): every earlier proof of the second program is unverifiable under it. Changed again by the
/// release leaf's layouts (a release's generation and position each a varint of one to ten bytes, every width Core's
/// encoding gives a `uint64`, where the leaf had one layout of one byte each): every earlier proof of the second
/// program is unverifiable under it. Changed again by the release's head (kind 9, `fx_release_head`): a release is
/// read in two proofs, each verifying the signature whose bytes it holds (the entry's in the head, the release's in
/// the leaf over it), because at Core's signature bound the two signatures alone are more BLAKE3 rows than a proof
/// under 2^24 committed words holds; the release's address message runs across the two as one hash, cut after the
/// header's block: every earlier proof of the second program is unverifiable under it. Changed again by the faucet
/// step at any position (`es_faucet`): Core accepts a faucet claim from any state its register holds, onto an absent
/// or a present ERA balance (`write_set.rs` Credit arm: `post - pre == ERA_FAUCET_PAYOUT`), where the step proved the
/// claim from the activation root alone; the step now takes the activation flag and the balance before as the credit
/// step does: every earlier proof of the second program is unverifiable under it. Changed again by authority
/// evidence of every layout Core accepts (`guests/auth_seg.py`, kind 10, the authority segment): Core's resolver takes
/// any number of delegations and transitions, entries it never consults, every device of a multi-device identity and
/// an inclusion proof of any sibling count, up to the store's 1 MiB, where the facts node read one layout of 100,294
/// bytes; the evidence is now read in segments, each walked object's signature verified in the segment holding its
/// bytes (a segment verifying a signature in a node of its own, joined to the run before it by a node that reads
/// nothing), and the facts node's authority fact comes from a child that is the whole run (`fx_auth_on` with
/// `fx_auth_kid`): every earlier proof of the second program is unverifiable under it. Changed again by reserve
/// releases of every layout Core accepts (`guests/rel_seg.py`, kind 11, the release segment): Core takes a release
/// whose entry's counter is any `u64` (0 left out), whose entry's authority evidence is any Core's resolver accepts and
/// whose entry is up to 262,144 bytes, at any recipient position (0 left out), where the release's head and leaf (kind
/// 9, retired) read one layout of a 100,294-byte evidence and a counter of 1; the release is now read in segments, each
/// of its two signatures verified in the segment holding its bytes (in a node of its own, joined to the run before it
/// by a node that reads nothing), and the facts node's release fact comes from a child that is the whole run
/// (`fx_rel_on` with `fx_rel_kid`): every earlier proof of the second program is unverifiable under it. Changed again
/// by economic positions past 2^32 (`guests/history.py` `hx_fixed`): Core's economic position is a `u64` and Core
/// accepts a step at any position after the state before it, where the history's fixed tree had 32 levels and refused
/// a position at or past 2^32; the tree now has 32 levels while every position is below 2^32 (every root below 2^32
/// as it was) and 64 from 2^32 on, widened by the append at 2^32 (`history::height`): every earlier proof of the
/// second program is unverifiable under it. Changed again by token moves of every token Core moves (Core's
/// `semantic_write_set` Transfer and Burn arms and `moved_token_policy`): the debit statement (v2) names the token
/// (its policy commit) and the debit's kind (a transfer, one declaring OnlineChecked, a burn) where v1 named the
/// cleared operation digest of the native token alone; the credit statement names the token; the debit's successor
/// fact (v2) states the debit's recipient, token, amount and kind; the successor segment parses the carried policy
/// as Core's `parse_token_policy` does (UTF-8 texts, distinct signer keys, the allowlist) in the proofs holding its
/// bytes, hashes it to the operation's commit and requires a transfer's token transferable, a burn's burnable, and
/// reads a burn (tag 5, its message UTF-8): every earlier proof of the second program is unverifiable under it.
/// Changed again by token creation (Core's `semantic_write_set` CreateToken arm and the genesis-release credit's
/// provenance): the step takes a creation (`es_create`, `guests/econ_create.py`: the 1,000 ERA fee debited, the
/// creation record inserted from absent, the supply credited, funded by the one GenesisRelease source at the credit's
/// place, the three mutations in key order) and states the creation statement naming the token; the merge owes for
/// it the creation's successor fact and its anchored policy's fact (`ef_create`); the successor segment reads a
/// CreateToken (tag 20, the protocol's fee, its strings UTF-8) and, in its policy mode, the anchored policy alone
/// (re-hashed to the token, parsed, releasing all its supply at creation, naming the creator, admitting its device,
/// its supply), where no step, merge or segment took a creation: every earlier proof of the second program is
/// unverifiable under it. Changed again by SoFi setups, market vault creations and escrow vault creations (Core's
/// `semantic_write_set` SofiSetup, SofiVaultCreate and EscrowVaultCreate arms): the step takes a SoFi step (`es_sofi`,
/// `guests/econ_sofi.py`: the operation's head laid out again from the values it checks, a creation's vault and
/// genesis root derived, a market vault's policy at the address its state names with its pair ordered, the funded
/// balances debited by exactly their amounts, the record inserted from absent, the mutations in key order, no credit
/// source) and states the SoFi statement naming the head's digest; the merge owes for it the SoFi successor fact
/// (`ef_sofi`); the successor segment reads the three operations (tags 34, 35 and 38: the head's lengths and digest,
/// a market vault's funding policies, each transferable, an escrow's terms decoded strictly, at the address its three
/// slots name, and its token's policy), where no step, merge or segment took one: every earlier proof of the second
/// program is unverifiable under it. Changed again so that no byte of a SoFi operation is hashed twice: the
/// successor read, the one proof holding the head's bytes, checks every rule they hold (`econ::sofi_head_checks`:
/// envelopes, the state's owner and position, status, reserves, vault id, a market vault's policy and pair, an
/// escrow's three slots, which nothing required equal before) and computes the Core digests over them (the state and
/// record leaf values, a setup's h0), and states one values digest X (`econ::sofi_values`) where it stated the head's
/// digest; the step no longer lays the head out or hashes it, and builds X from the values it checks
/// (`econ::sofi_step_values`); the merge owes X where it owed the head's digest. Changed again to drop the head's
/// digest from X: a second digest over the head's bytes in the read is still those bytes hashed twice, the address
/// stream being the one hash over them; X carries instead, as the head's own byte runs, the fields the program that
/// later reads the vault needs (the genesis state, an escrow's terms' class and external commitment, a setup's claim
/// reference and key). Was 9e7375520cf08d3d07a917c11c306bc80bd668df1ac4aeabb35318a08d3100bb (feat/reserve-lineage-carry
/// 5c6e9f4d8, merged into feat/sofi-carry).
///
/// Changed for S2 on feat/sofi-carry (`conditional.rs`): a step's parent may be a conditional carry of the third
/// program (mark 18, owing nothing), which this program does not verify: it rebuilds the parent's statement digest
/// under the third program's seed (a constant of this program, so this IV now follows the third program's), over the
/// parent's cells and its proof's deferred cells, hinted, and names it as the step's parent; the parent's cells are
/// compared as a carry child's are. Acceptance verifies the named proof beside the step
/// (`conditional::names_conditional_parent`). 469,554 instructions.
///
/// Re-pinned for the third program's seed after the merge of feat/sofi-proofs up to 904097d12 (signed and computed
/// escrow terms, mark 26); this program's source otherwise unchanged, 469,554 instructions. Was
/// e992a14841a37e315f250299337817fce7881f4449867d5e4212482d3307dbe6.
///
/// Re-pinned for the third program's seed after S1b (each leg's vault bound to its creation, mark 32); this program's
/// source unchanged, 469,554 instructions. Was 2525805f800ba2173ad1c8a56e4e89120d92da523e2f844f3ba2befcabc4f06d.
///
/// Re-pinned for the third program's seed after the legs' creations chain (mark 32 split into marks 32 and 33); this
/// program's source unchanged, 469,554 instructions. Was
/// 5aa8f8555e23fb36acc135f3acfc08adc53d043965b46489bbda9b87c81bc346.
///
/// Re-pinned for the merge of two changes:
/// - each carried policy's parse beginning afresh in the successor read (`guests/succ_seg.py` `ss_len`, the policy's
///   length: the parse's cells as `successor_stream::Parse::default`, no signer key's fingerprint kept). Core parses
///   each carried policy on its own (`write_set.rs` `funded_tokens_permitted`, `parse_token_policy` per policy;
///   `token_policy.rs` `creator_and_signers`, a key distinct within its own signer set), so a market vault creation
///   whose two funding policies name one key (one owner's two tokens) is Core-valid and had no proof: the
///   fingerprints were kept across both policies and `ss_key` refused the second. A key twice within one policy is
///   still refused at the key's end. 469,532 instructions (was 469,554);
/// - the third program's seed after S1c (the computed escrow consumer, marks 34-36), a constant of this program.
/// Was 7ecd2a63cb979ad689bbd9a22e29993b85dea81bdea900ef23e5bbcf4ab38036 (S1c's seed, old successor read) and
/// 0109cb2d9e39606efae2875b0b4b415de0ea8731dd380c2e364cc3090ccf1a33 (new successor read, the seed before S1c).
///
/// Re-pinned for the third program's seed after the merge of feat/sofi-carry (d6b24550d) into feat/sofi-proofs
/// (9778b8cea); this program's source unchanged, 469,532 instructions. Was
/// a5a640e82b5b3dc8d8359c0c1f65f4e021bbc62649eef4da3a52e0d4075af1b3 (and, on feat/sofi-proofs,
/// 4b78e77f03b8a77b07a11acc6696c357222e273dbc731cb3ea12911d6818e3c7).
///
/// Re-pinned for the third program's seed after F_val states the release's outcome element and g^branch and F_ws the
/// state's slots and the market (the ladder's facts); this program's source unchanged. Was
/// 8c29dadb38434a13890b32f7ce44b827eb994b3f697202dce915677302f4f149.
///
/// Re-pinned for the third program's seed after the carry's facts node states the ladder's partial FP_op, the DLV
/// folds, balances and cores' products (mark 19 cells 31-37); this program's source unchanged. Was
/// df15b722ffbf3eb539250796894c88eb0f0975af86a76f1ffaaf41dcc8f02233.
///
/// Re-pinned for the third program's seed after the ladder (mark 41) and the carry's anchor; this program's source
/// unchanged, 469,532 instructions. Was 528b84ad2d0b517a05434c99dd583fc715636dde771440a6e805eab65d75929e.
///
/// Changed so that this program verifies a child of the third inside the recursion (`cross.rs`), closing the S2 gap
/// in which a conditional parent was named and never verified: each statement carries, after its deferred cells, the
/// third program's seed and a second deferred claim, on the third program's bytecode. A node is hinted which
/// children are of the third program (`child_x`); their fresh and own claims are batched in that second claim, and
/// this program's children's second claims in it too, while the third program's children's claims on this program's
/// bytecode join the node's own batch. The root recomputes both claims against both pinned programs. A step's
/// conditional parent (mark 18) is such a child, compared as a carry child is. The third program's seed is a hint
/// the root fixes, not a constant here, so this IV no longer follows the third program's. 470,238 instructions
/// (476,217 as the payment benchmark compiles it, from 475,548). Was
/// cf466f626268ae2c4453cd11b7a82787842a83592e8191efa7a8ba0a402680a4.
///
/// Re-pinned for the merge of feat/econ-cross-measure (81c45f56b) into feat/sofi-proofs (9f44353bf): this program
/// verifies a conditional parent (mark 18) of the third as a child, with sofi-proofs' successor read. 470,216
/// instructions. Was 88e690a96269fbf1a84469aa9a4aa2b984d2d15f6dc686b6ccf24faf0120c86a on feat/sofi-proofs and
/// 6438ab106fda884bac154d91a25e07b09a60b6807c48a16ea562e3a55f9a1c4f on feat/econ-cross-measure.
///
/// Re-pinned after the third program was removed: a step's parent is a carry of this program among the children, and
/// a statement carries no other program's seed or bytecode claim. 469,451 instructions (compiled for 2^20). Was
/// e2991da8a2b620f20de3ec323c0fd5651f3295f9795c94fa3c80b70c4eedfddf.
///
/// Re-pinned for Core's schema-3 claim (field 10, `parent_claim_ref`, 32 bytes more): the merge reads the longer claim
/// and checks its field 10 is the step's claim before, which a first step states as Core's activation parent. Was
/// a244922e7233b121c36a79cfc811c90056f53c57dcb2477d83b4d1ba0d3bd833.
///
/// Re-pinned for a payment's one proof (`EconomicWork::Payment`, `ec_payment`): a debit's or a burn's step, merge,
/// successor read and discharge in one node over its parent carry, the device's own two signatures left to Core.
/// 470,337 instructions (compiled for 2^20). Was 559f564a60480b34b78511e1a56a465e3d1e28d05d6543fc9264a782b969cd99.
///
/// Re-pinned for the step node taking no debit: a debit or a burn is that one proof alone, its successor evidence
/// read in one segment, its authority inherited from its parent carry. 470,317 instructions (compiled for 2^20). Was
/// 4c45500a464dace48eee5f0521691cdf9f39c35ad3fe04855755d987aca37cf9, then 602d6e39f963361f577f3fb1f070129f98159a89e3187fb9af523e2e8b966930.
///
/// Re-pinned for `es_step` with no debit arm (a credit or a faucet claim; the `es_kind` flag gone), which the step
/// node runs: es_debit runs only in a payment's one proof. 470,325 instructions (compiled for 2^20). Was
/// 307af8f1867cd77d6b8aa88703e6daae3bca1abb66a6cd7ba5f48e0bd4b7e599.
///
/// Re-pinned for the merge refusing a debit outside a payment (`ef_carry_of` with pay 0 asserts a faucet claim, a
/// credit, a creation or a SoFi step) and the debit arm's non-inherited branch gone (pay 1 asserts inheritance).
/// 470,300 instructions (compiled for 2^20). Was 522769522667b4830e63200c19009b3e310425ffa2c3969b782e67631c208f15.
///
/// Re-pinned for a payment's carried token policy read as a run of hashed bytes (`ss_len` with ns 1, `SR_PAID`), not
/// parsed: whether the token may move is Core's own check (`moved_token_policy`), and the policy commit stays bound
/// as the operation's 32 bytes. 470,995 instructions (compiled for 2^20). Was 09cb6a52a05ae91a199991d2fac652325e1879622c809004fb508d65c4dd915f.
///
/// Re-pinned for no read but a payment's stating a debit's fact (`ss_end`'s debit arm asserts ns 1) and the burn
/// branch gone from the carried policy's end (`ss_polfin`: a burn's policy is never parsed). 470,987 instructions
/// (compiled for 2^20). Was 9cdc201b5dc674f5df3d4ae05f638c90ec05d71aba47ca803d4294f699195964.
///
/// Re-pinned for one proof per transition (owner, 2026-12-21: "It all has to go to the one proof system"): every
/// kind (a debit or a burn, a credit, a faucet claim, a creation, a SoFi step) is one node (`ec_transition`) over its
/// parent carry, a credit's payer carry or a faucet claim's RC_n its second child; the reserve step reads its release
/// in one segment (`rr_segment`). No authority read and no device signature in any proof: the first step states its
/// authority fact, later steps inherit it (`ef_carry_of` with `act`); no creation policy fact and no SoFi funding
/// policy parse. The facts, discharge, merge, step and segment nodes are gone. 434,747 instructions (compiled for
/// 2^20). Was
/// c7a1fd5a5dd05b55fbdd528977b461119c95f120ee865cb9ce0ef7be69c06606.
///
/// Re-pinned for the evidence read only where a step reads it (owner, 2026-12-21: "Remove the unnecessary evidence
/// processing from the proof"): every run of successor evidence no step reads (a carried policy, an operation's own
/// signature field, entropy, an encapsulated part, a text, the device's signature) enters its digests as its whole
/// chunks' chaining values (`ss_skip`), the address a lazy stream like the others; the claim id takes S1's chunks
/// 1-48 as chaining values (`ef_s1cv`). No refusal by evidence length. Was
/// 0d2d2b70551f138202d442fcb15723270d6e1da19ff5cb69ce77be7567be8292.
///
/// Re-pinned for the proof programs no transition runs removed (owner, 2026-12-21: "remove all obsolete proof
/// programs"): the successor read is one segment from the evidence's start (`ss_read`, no state handed on, no policy
/// mode, no carried policy's parse and no UTF-8 automaton), the reserve step's release read one segment
/// (`rr_read`). 420,654 instructions (compiled for 2^20). Was
/// 7ce551108bb7865548ad5c80e4895c76424e0e00b55e55c6a0b63d5ed004961b.
///
/// Re-pinned for a resolved SoFi position's one proof (`ec_resolve`, `rv_resolved`): over its parent carry, `C_q`
/// hashed to the claim entry the carry states, F naming P at q, P naming the parent's register, position, root and
/// claim, Void installing the parent's root and Realized P's realize root, the same for a swap of any number of legs,
/// a close and a release. No settlement (`T°`, `B°`, `E`), no verdict, no F or P signature, no vault side, no setup and
/// no finality in it: Core's, when the position is current. Pinned on its own branch as
/// 750e7611f9fc10a31569b06c47f759979ddbe8694be95932710834476349589f.
///
/// Re-pinned for the two merged: the resolved position's proof beside the one-segment reads. 422,038 instructions
/// (compiled for 2^20). Was
/// 6031763766a9134f16716fd54beab1487a6d2a9b2e308e52b25e5451ac2da79d.
///
/// Re-pinned for a realized trade tied to its vault steps (`tr_trade`; owner, 2026-12-22: "Tie it into the vault
/// proof." and "Yes, build it"): a resolved position is Realized only by proving its trade's vault steps in the same
/// trace, `E` opened once there, `T°` and `B°` held to what the steps did, every balance checked, the root installed the
/// one `T°` gives over the parent's; no vault step is proven outside a trader's position. 424,729 instructions (compiled
/// for 2^20). Was 82188860f3ac1e0c529a598bd0874cdfc22256599f03dd5633ef9985f9730a71.
///
/// Re-pinned for a vault's first trade proving the vault's creation (`econ_origin`; owner, 2026-12-23: "Yes, build
/// it"): a first step in a vault takes the owner's creation carry as a child and starts at the root that creation
/// states, a later one opens the creation its vault's chain descends from, and a trade's position names both. Was
/// dffd40fdaec638f5377782f618a16ffb6344679a70d69b37009e44ced47aaa5c.
#[test]
fn the_economic_program_is_pinned() {
    assert_eq!(hex_iv(GuestVersion::V2), SECOND_PROGRAM_IV);
}

const SECOND_PROGRAM_IV: &str = "d4bf889b7fb4db18f16ad691ee1d7f94016c75cc9a6a5ee204b3cc948c9db1f5";

/// Beta's vault program as the vault engine (`leanvm-b3`, main) computes its IV, measured on main's build.
const BETA_VAULT_ENGINE_FIRST_PROGRAM_IV: &str = "a67e878f059545b98f6bd92cd2bac93c1eae09bf56ff863cba67477aaad659ab";

/// The first program's IV this research build had while it still named itself `leanvm-b4`, measured at 4787a4446.
const EARLIER_RESEARCH_FIRST_PROGRAM_IV: &str = "7a92f6c0f0c6ef30ed4c73cd6d93d3aa6db401714d3ad2052d65a7ea3ab01a9d";

/// Research build: the economic engine has its own version, `leanvm-e1`, and neither of its programs has an IV a
/// verifier of the vault engine (beta's vault program, `leanvm-b3`) or of this build's earlier version (`leanvm-b4`)
/// holds. Every transcript starts at its program's IV (`verifier::Bytecode::new`), so a verifier holding another IV
/// replays another transcript, and its checks fail: there is no IV both engines accept. The proof-level test (a proof
/// of each engine refused by the other) runs where both engines are built side by side, in the integration branch.
#[test]
fn the_economic_engine_is_its_own_version() {
    assert_eq!(verifier::TAG, b"leanvm-e1");
    for v in [GuestVersion::V1, GuestVersion::V2] {
        for other in [BETA_VAULT_ENGINE_FIRST_PROGRAM_IV, EARLIER_RESEARCH_FIRST_PROGRAM_IV] {
            assert_ne!(hex_iv(v), other, "{v:?} under this engine has an IV another engine's verifier holds");
        }
    }
    assert_ne!(hex_iv(GuestVersion::V1), hex_iv(GuestVersion::V2), "the two programs are one");
}

fn hex_iv(version: GuestVersion) -> String {
    guest_of(version).bytecode().fiat_shamir_iv().iter().map(|b| format!("{b:02x}")).collect()
}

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

/// Research build: the second program proves no vault step outside its trader's position (owner, 2026-12-22: "Tie it
/// into the vault proof."), so a vault's chain in one of its statements is a trade its trader could cover. A step alone
/// is refused by the program, at a vault's first step and over the first program's proof of it; a proof of one program
/// is no proof of the other and no child of the other's node; and a node states the economic chain its run wrote and no
/// other. The chains a trade's proof states are `tests/sofi_resolved.rs`'s.
#[test]
fn the_second_program_proves_no_vault_step_alone() {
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
        aggregate_economic::<StableProver>(children, vec![], vec![], None, OutputClaims::All, 1, std::slice::from_ref(step))
            .map(|(claims, proof, _)| (claims, proof))
    };
    // The first program proves the step alone; the second does not.
    let (first_claims, first_proof, _) = vault_nodes(&steps[..1]).remove(0);
    assert!(first_proof.verify(&first_claims));
    assert_eq!(
        node(&[], &step_of(&steps[0])).err(),
        Some(AggregateError::InvalidInput(super::CREATION_MISSING)),
        "a vault step alone"
    );
    // Nor for a prover that says a creation is there.
    super::hints::CREATED_BY.set(Some((0, [7; 32])));
    assert_eq!(
        node(&[], &step_of(&steps[0])).err(),
        Some(AggregateError::ProvingFailed),
        "a vault step alone, said to be over its vault's creation"
    );
    // The first program's proof: no proof of the second, and no child of the second's node.
    let as_second = EconomicClaims {
        claims: first_claims,
        economic: None,
    };
    assert!(
        !first_proof.verify_economic(&as_second),
        "the first program's proof verified as the second's"
    );
    assert_eq!(
        node(&[(as_second, first_proof)], &step_of(&steps[1])).err(),
        Some(AggregateError::InvalidChild),
        "a node of the second program took a proof of the first"
    );
    // A payment's proof: none of the first program, from its bytes as made, and of the carry its run wrote alone.
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let (first, release) = vault_step::econ::vector_first(&fields).expect("position 1");
    let [a, _] = vault_step::econ::vector_steps(&fields).expect("two steps");
    let k1 = e_faucet(&first, release);
    let mut hist = vault_step::history::Fixed::default();
    hist.append(&e_entry(&k1));
    let d = vault_step::econ::debit_step(&a).expect("Core's debit at 2");
    let payment = e_payment(&a, d, &hist.siblings(2));
    let (claims, proof) = e_made("the payment", e_pay(std::slice::from_ref(&k1), &payment));
    assert!(claims.claims.vaults.is_empty(), "a payment states a vault's chain");
    assert!(!proof.verify(&claims.claims), "a payment's proof verified as the first program's");
    let wire = AggregateProof::from_bytes_of(v2, &proof.to_bytes()).expect("the proof decodes");
    let claims_wire = EconomicClaims::from_bytes(&claims.to_bytes()).expect("the claims decode");
    assert!(wire.verify_economic(&claims_wire), "the payment verifies from its bytes");
    let carry = claims.economic.expect("the carry");
    let richer = EconomicStatement { root: [7; 32], ..carry };
    for economic in [None, Some(EconomicStatement::default()), Some(richer)] {
        assert!(!proof.verify_economic(&EconomicClaims { economic, ..claims.clone() }), "another economic chain verified");
    }
    // A prover that publishes a statement with a root its run did not write.
    super::hints::STATES.set(Some(richer));
    e_refused("a node stating a root its run did not write", e_pay(std::slice::from_ref(&k1), &payment));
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
        aggregate_economic::<StableProver>(&[], x, s, None, OutputClaims::All, rate, &[]).map(|_| ())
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

#[test]
fn the_node_program_size() {
    for v in [GuestVersion::V1, GuestVersion::V2] {
        let c = crate::guest::compile_guest(v, 20);
        eprintln!("{v:?}: {} instructions (padded {})", c.code_len(), c.prog.len());
    }
}

// ── One proof per transition ────────────────────────────────────────────────
//
// Research build: every transition of a register (a debit or a burn, a credit, a faucet claim, a token creation, a
// SoFi step) is one node (`EconomicWork::Transition`, `guest.rs` `ec_transition`) over its parent carry (none at the
// register's first step): the step, the merge, the successor evidence's read in one segment and the facts the merge
// lists, closed in one trace, a credit's payer carry or a faucet claim's RC_n a second child. The faucet reserve's
// step is one node too (`EconomicWork::ReserveStep`). The device's own signatures, authority evidence and token
// policies are not read: Core checks them natively for the current claim.

const ONLINE_CHECKED_VECTOR: &[u8] = include_bytes!(
    "../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_online_checked.bin"
);

pub(super) const REPEATED_VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit_repeated.bin");

pub(super) type ENode = (EconomicClaims, AggregateProof);
pub(super) type EMade = Result<(EconomicClaims, AggregateProof, isa::Stats), AggregateError>;

/// The node's proof made and verified.
pub(super) fn e_made(what: &str, out: EMade) -> ENode {
    let (claims, proof, stats) = out.unwrap_or_else(|e| panic!("{what}: {e:?}"));
    assert!(proof.verify_economic(&claims), "{what} verifies");
    eprintln!(
        "ONE {what}: committed={} (2^{:.2}) memory={} cycles={}",
        stats.total_committed,
        (stats.total_committed as f64).log2(),
        stats.memory_used,
        stats.cycles
    );
    (claims, proof)
}

/// The node refuses: its program's run fails a check, so no proof is made.
pub(super) fn e_refused(what: &str, out: EMade) {
    assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{what}");
    eprintln!("ONE refused: {what}");
}

/// The node refuses once `forge` edits the hints an honest prover gives.
pub(super) fn e_forged(what: &str, forge: impl FnOnce(&mut Hints) + 'static, run: impl FnOnce() -> EMade) {
    FORGE.with(|f| *f.borrow_mut() = Some(Box::new(forge)));
    e_refused(what, run());
}

fn e_work(kids: &[ENode], w: EconomicWork<'_>) -> EMade {
    aggregate_economic_work::<StableProver>(kids, 1, w)
}

fn e_entry(n: &ENode) -> vault_step::history::Entry {
    let s = n.0.economic.expect("a carry");
    vault_step::history::Entry { network: s.network, genesis: s.genesis, device: s.device, position: s.position, claim: s.claim, root: s.root }
}

fn e_tr(kids: &[ENode], t: &EconomicTransition<'_>) -> EMade {
    e_work(kids, EconomicWork::Transition(t))
}

/// RC_n of `release` over `parent` (RC_{n-1}; none at n = 1), in its one proof.
fn e_reserve(parent: Option<&ENode>, release: &[u8], siblings: &[[u8; 32]]) -> ENode {
    let (node, stats) = crate::reserve::extend::<StableProver>(parent, release, siblings).unwrap_or_else(|e| panic!("the reserve step: {e:?}"));
    assert!(node.1.verify_economic(&node.0), "the reserve step verifies");
    eprintln!(
        "ONE reserve step: committed={} (2^{:.2}) memory={} cycles={}",
        stats.total_committed,
        (stats.total_committed as f64).log2(),
        stats.memory_used,
        stats.cycles
    );
    assert_eq!(node.0.economic.expect("RC_n").owed, [0; 32], "RC_n owes nothing");
    node
}

/// A faucet claim's one proof's input: the claim at `i.position_prev + 1`, RC_n the child at `source`.
fn e_faucet_of<'a>(i: &vault_step::econ::StepInputs<'a>, f: vault_step::econ::FaucetStep<'a>, history: &[[u8; 32]], source: usize) -> EconomicTransition<'a> {
    let owed = vault_step::econ_final_program::Owed::of_faucet(&f);
    EconomicTransition {
        step: EconomicStepKind::Faucet(f),
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        claim: i.claim,
        owed,
        history: history.to_vec(),
        successor: i.successor,
        source: Some(source),
    }
}

/// A register's faucet claim at 1, from the activation root, in its one proof over RC_1: RC_1 and K_1.
fn e_faucet_parts(first: &vault_step::econ::StepInputs<'_>, release: &[u8]) -> (ENode, ENode) {
    let rc1 = e_reserve(None, release, &vault_step::history::Fixed::default().siblings(1));
    let faucet = vault_step::econ::faucet_step(first, release).expect("Core's faucet claim");
    let t = e_faucet_of(first, faucet, &vault_step::history::Fixed::default().siblings(1), 0);
    let k = e_made("faucet claim", e_tr(std::slice::from_ref(&rc1), &t));
    assert_eq!(k.0.economic.expect("K_1").owed, [0; 32], "K_1 owes nothing");
    (rc1, k)
}

/// A register's faucet claim at 1 proven to its carry K_1, owing nothing.
pub(super) fn e_faucet(first: &vault_step::econ::StepInputs<'_>, release: &[u8]) -> ENode {
    e_faucet_parts(first, release).1
}

/// A debit's or a burn's one proof's input for Core's debit `i` (as `debit_step` accepts it) with the history
/// siblings of its position.
fn e_payment<'a>(i: &vault_step::econ::StepInputs<'a>, d: vault_step::econ::DebitStep<'a>, history: &[[u8; 32]]) -> EconomicTransition<'a> {
    let owed = vault_step::econ_final_program::Owed::of(&d);
    EconomicTransition {
        step: EconomicStepKind::Debit(d),
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        claim: i.claim,
        owed,
        history: history.to_vec(),
        successor: i.successor,
        source: None,
    }
}

fn e_pay(kids: &[ENode], p: &EconomicTransition<'_>) -> EMade {
    e_tr(kids, p)
}

/// A debit's or a burn's one proof over its parent carry: the carry owing nothing.
fn e_debit(i: &vault_step::econ::StepInputs<'_>, parent: &ENode, history: &[[u8; 32]]) -> ENode {
    let d = vault_step::econ::debit_step(i).expect("Core's debit");
    let k = e_made("payment", e_pay(std::slice::from_ref(parent), &e_payment(i, d, history)));
    assert_eq!(k.0.economic.expect("the carry").owed, [0; 32], "the debit's carry owes nothing");
    k
}

/// B's credit of A's first payment (`economic_credit_repeated.bin`, A pays B 10), its inputs and its own objects.
struct ECredit {
    f: std::collections::BTreeMap<&'static str, &'static [u8]>,
    a1: ENode,
    a2: ENode,
    a_debit: vault_step::econ::DebitStep<'static>,
    b_succ: Vec<u8>,
}

fn e_first_payment() -> ECredit {
    use vault_step::econ_program::{Side, vector_debit, vector_faucet};
    let f = vault_step::econ::vector_fields(REPEATED_VECTOR).expect("the repeated vector");
    let (first, release) = vector_faucet(&f, Side::A).expect("A's faucet claim");
    let a1 = e_faucet(&first, release);
    let mut hist = vault_step::history::Fixed::default();
    hist.append(&e_entry(&a1));
    let ai = vector_debit(&f, Side::A, 2).expect("A's debit inputs");
    let a2 = e_debit(&ai, &a1, &hist.siblings(2));
    let a_debit = vault_step::econ::debit_step(&ai).expect("A's debit");
    let c = vault_step::econ_program::vector_credit(&f, &vault_step::econ_program::REPEATED_PAYMENTS[0], &a_debit).expect("B's credit inputs");
    let b_succ = vault_step::econ_program::credit_vector_object(&f, "DSM/economic-dsm-successor-evidence/v1", &c.manifest.successor_addr)
        .expect("an object Core read")
        .to_vec();
    ECredit { f, a1, a2, a_debit, b_succ }
}

/// B's credit at 1 (its register's first step) in its one proof, the payer's carry the child at `source`.
fn e_credit_of<'a>(p: &'a ECredit, c: vault_step::econ_program::CreditInputs<'a>, source: usize) -> EconomicTransition<'a> {
    let owed = vault_step::econ_final_program::Owed::of_credit(&c).expect("the credit's owed values");
    EconomicTransition {
        step: EconomicStepKind::Credit(c),
        position_prev: 0,
        root_prev: vault_step::econ::empty_root(),
        claim: p.f["b_claim_1"],
        owed,
        history: vault_step::history::Fixed::default().siblings(1),
        successor: &p.b_succ,
        source: Some(source),
    }
}

/// The OnlineChecked register (`economic_debit_online_checked.bin`) at positions 1 and 2, and its K_1 proven.
fn e_online_register() -> (vault_step::econ::StepInputs<'static>, ENode, vault_step::history::Fixed) {
    let f = vault_step::econ::vector_fields(ONLINE_CHECKED_VECTOR).expect("the vector");
    let d = |name: &str| -> [u8; 32] { f[name].try_into().expect("32 bytes") };
    let at2 = vault_step::econ::StepInputs {
        network: f["network"],
        storage_set_id: d("storage_set_id"),
        genesis: d("genesis"),
        device: d("device"),
        position_prev: u64::from_be_bytes(f["position_prev"].try_into().expect("8 bytes")),
        root_prev: d("root_prev"),
        claim: f["claim"],
        manifest: f["manifest"],
        witness: f["witness"],
        successor: f["successor"],
        authority: f["authority"],
    };
    let first = vault_step::econ::StepInputs {
        position_prev: 0,
        root_prev: vault_step::econ::empty_root(),
        claim: f["first_claim"],
        manifest: f["first_manifest"],
        witness: f["first_witness"],
        successor: f["first_successor"],
        ..at2
    };
    let k1 = e_faucet(&first, f["first_release"]);
    let mut hist = vault_step::history::Fixed::default();
    hist.append(&e_entry(&k1));
    (at2, k1, hist)
}

/// Research build (review T1): the strongest policy forge. The OnlineChecked transfer at 2 (its operation carries
/// the 74-byte tail) proven as if it carried none: the payment told the transfer with no policy, of kind 0 (its
/// step's statement's kind byte 0, the merge's `ef_opkind = 0`). The step and the merge read the transfer's fields,
/// not its bytes; the successor evidence's read in the same trace states the fact of kind 1 (`succ_seg.py`
/// `ss_opend`, the tail's branch, and `ss_end`), which is not the fact the merge owes: the payment refuses, so no
/// carry of the transfer owing nothing exists, and a credit of it has no source.
#[test]
fn a_debit_proven_as_carrying_no_policy_has_no_carry() {
    StableProver::init();
    let (at2, k1, hist) = e_online_register();
    let honest = vault_step::econ::debit_step(&at2).expect("Core's OnlineChecked transfer");
    assert!(honest.successor.authority_policy.is_some(), "the transfer carries the tail");
    assert_eq!(honest.successor.kind, vault_step::facts::KIND_ONLINE_CHECKED);
    let mut forged = honest.clone();
    forged.successor.authority_policy = None;
    forged.successor.kind = vault_step::facts::KIND_TRANSFER;
    assert_eq!(vault_step::econ_final_program::Owed::of(&forged).kind, vault_step::facts::KIND_TRANSFER);
    e_refused(
        "ec_payment: the OnlineChecked transfer told it carries no policy (the read's fact is of kind OnlineChecked)",
        e_pay(std::slice::from_ref(&k1), &e_payment(&at2, forged, &hist.siblings(2))),
    );
}

/// The carry a payment states over its parent carry: at the step's position and root after, owing nothing, naming
/// its parent's claim and proof, the debit's statement as its terms, the history holding it.
fn e_carry_of(what: &str, k: &ENode, parent: &ENode, i: &vault_step::econ::StepInputs<'_>, d: &vault_step::econ::DebitStep<'_>, history: &vault_step::history::Fixed) {
    let c = k.0.economic.expect("a carry");
    let pc = parent.0.economic.expect("the parent carry");
    assert_eq!((c.kind, c.position, c.root_prev, c.root, c.owed), (EconomicKind::Carry, i.position_prev + 1, i.root_prev, d.witness.root, [0; 32]), "{what}: the carry");
    assert_eq!((c.claim_prev, c.proof_prev), (pc.claim, pc.proof), "{what}: its parent's claim and proof");
    assert_eq!(c.parent, parent.1.commitment_economic(&parent.0), "{what}: its parent");
    assert_eq!(c.anchors, vault_step::econ_program::debit_statement(d, i.position_prev, &i.root_prev), "{what}: its terms");
    assert_eq!(c.history, history.root(), "{what}: its history");
}

/// Research build: Core's debits at 2 and 3 (`economic_debit_step.bin`), each one proof over its parent carry, the
/// one at 3 over the one at 2; and the first payment of `economic_credit_repeated.bin` (A pays B 10), A's debit one
/// proof over A's K_1, and B's credit one proof with that carry as its source child.
#[test]
fn a_payment_is_one_proof_of_its_carry_and_a_credits_source() {
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let (first, release) = vault_step::econ::vector_first(&fields).expect("position 1");
    let [a, b] = vault_step::econ::vector_steps(&fields).expect("two steps");
    let k1 = e_faucet(&first, release);
    let mut hist = vault_step::history::Fixed::default();
    hist.append(&e_entry(&k1));
    let da = vault_step::econ::debit_step(&a).expect("Core's debit at 2");
    let k2 = e_made("payment at 2", e_pay(std::slice::from_ref(&k1), &e_payment(&a, da.clone(), &hist.siblings(2))));
    hist.append(&e_entry(&k2));
    e_carry_of("the debit at 2", &k2, &k1, &a, &da, &hist);
    let db = vault_step::econ::debit_step(&b).expect("Core's debit at 3");
    let k3 = e_made("payment at 3, over the payment at 2", e_pay(std::slice::from_ref(&k2), &e_payment(&b, db.clone(), &hist.siblings(3))));
    hist.append(&e_entry(&k3));
    e_carry_of("the debit at 3", &k3, &k2, &b, &db, &hist);

    // A pays B 10, and B's credit, its register's first step, takes A's payment carry as its source.
    let p = e_first_payment();
    let c = vault_step::econ_program::vector_credit(&p.f, &vault_step::econ_program::REPEATED_PAYMENTS[0], &p.a_debit).expect("B's credit inputs");
    let bk1 = e_made("B credit (A's payment carry the source)", e_tr(std::slice::from_ref(&p.a2), &e_credit_of(&p, c, 0)));
    let s = bk1.0.economic.expect("B's K_1");
    assert_eq!((s.kind, s.position, s.owed), (EconomicKind::Carry, 1, [0; 32]), "B's credit of A's payment owes nothing");
}

/// Research build: each attack on a credit's one proof, refused by the check named.
///
/// - another source than the payer's carry at its debit (A's K_1): the source fact it gives is not the one the
///   credit's statement names (`ec_transition`'s list against `ef_carry_of`'s);
/// - a source that is the reserve-lineage carry: `fx_source_fact` takes only a carry (mark 3);
/// - a payer carry stating another network: the child's proof is verified against the statement it is given;
/// - another amount than the payer debited: `es_credit` (the terms' amount and the balance's delta are one value);
/// - another recipient (the payee's device changed): `es_credit` recomputes the terms with the register's device;
/// - the merge told another payer position: the credit statement no longer opens (`ef_carry_of`);
/// - no source child: refused before proving.
#[test]
fn a_credit_is_one_proof_and_refuses_each_attack() {
    StableProver::init();
    let p = e_first_payment();
    let pay = vault_step::econ_program::REPEATED_PAYMENTS[0];
    let credit = || vault_step::econ_program::vector_credit(&p.f, &pay, &p.a_debit).expect("B's credit inputs");
    let refused = |what: &str, out: EMade| match out {
        Err(e @ (AggregateError::ProvingFailed | AggregateError::InvalidChild)) => eprintln!("ONE refused ({e:?}): {what}"),
        other => panic!("{what}: not refused: {:?}", other.map(|(c, _, _)| c.economic)),
    };
    refused("A's K_1 as the credit's source", e_tr(std::slice::from_ref(&p.a1), &e_credit_of(&p, credit(), 0)));
    let rf = vault_step::econ::vector_fields(REPEATED_VECTOR).expect("the repeated vector");
    let (_, release) = vault_step::econ_program::vector_faucet(&rf, vault_step::econ_program::Side::A).expect("A's release");
    let rc1 = e_reserve(None, release, &vault_step::history::Fixed::default().siblings(1));
    refused("the reserve-lineage carry as the credit's source", e_tr(std::slice::from_ref(&rc1), &e_credit_of(&p, credit(), 0)));
    let mut moved = p.a2.clone();
    if let Some(e) = moved.0.economic.as_mut() {
        e.network[31] ^= 1;
    }
    refused("A's K_2 stating another network as the source", e_tr(std::slice::from_ref(&moved), &e_credit_of(&p, credit(), 0)));
    let mut more = credit();
    more.amount += 1;
    refused("a credit of another amount than the payer debited", e_tr(std::slice::from_ref(&p.a2), &e_credit_of(&p, more, 0)));
    let mut elsewhere = credit();
    elsewhere.device[0] ^= 1;
    refused("a credit to another device than the debit's recipient", e_tr(std::slice::from_ref(&p.a2), &e_credit_of(&p, elsewhere, 0)));
    let honest = e_credit_of(&p, credit(), 0);
    let kids = [p.a2.clone()];
    e_forged(
        "the merge told another payer position",
        |h| *h.entry_mut("ef_payer_position", 0) = vec![F128::from(7u128)],
        move || e_tr(&kids, &honest),
    );
    // Another embedded parent than the one the successor evidence holds: the owed successor fact is not the one the
    // successor read states.
    let (honest, kids) = (e_credit_of(&p, credit(), 0), [p.a2.clone()]);
    e_forged(
        "the merge told another embedded parent",
        |h| h.entry_mut("ef_credit_parent", 0)[0] += F128::from(1u128),
        move || e_tr(&kids, &honest),
    );
    let none = EconomicTransition { source: None, ..e_credit_of(&p, credit(), 0) };
    assert_eq!(e_tr(std::slice::from_ref(&p.a2), &none).err(), Some(AggregateError::InvalidInput(crate::SOURCE_MISSING)), "no source child");
}

/// Research build: the faucet reserve's lineage and a faucet claim, each in one proof: RC_1 from R_0 (the release
/// read whole, both its signatures verified in the trace), K_1 over RC_1 from the activation root; then each attack
/// refused: RC_2 of another release as the claim's source (F_res is not the claim's), a release changed (its read
/// does not verify), RC_1 extended by the same release again (the generation does not follow), no source child.
#[test]
fn a_faucet_claim_and_its_reserve_step_are_one_proof_each() {
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let (first, release) = vault_step::econ::vector_first(&fields).expect("position 1");
    let (rc1, k1) = e_faucet_parts(&first, release);
    let s = k1.0.economic.expect("K_1");
    assert_eq!((s.kind, s.position, s.owed), (EconomicKind::Carry, 1, [0; 32]));
    let r = rc1.0.economic.expect("RC_1");
    assert_eq!((r.kind, r.position, r.owed), (EconomicKind::Reserve, 1, [0; 32]));
    let faucet = vault_step::econ::faucet_step(&first, release).expect("Core's faucet claim");
    let refused = |what: &str, out: EMade| match out {
        Err(e @ (AggregateError::ProvingFailed | AggregateError::InvalidChild)) => eprintln!("ONE refused ({e:?}): {what}"),
        other => panic!("{what}: not refused: {:?}", other.map(|(c, _, _)| c.economic)),
    };
    let mut forged = rc1.clone();
    let mut fs = forged.0.economic.expect("RC_1");
    fs.witness[0] ^= 1;
    forged.0.economic = Some(fs);
    refused("RC_1 stating another recipient position", e_tr(std::slice::from_ref(&forged), &e_faucet_of(&first, faucet.clone(), &vault_step::history::Fixed::default().siblings(1), 0)));
    let none = EconomicTransition { source: None, ..e_faucet_of(&first, faucet.clone(), &vault_step::history::Fixed::default().siblings(1), 0) };
    assert_eq!(e_tr(std::slice::from_ref(&rc1), &none).err(), Some(AggregateError::InvalidInput(crate::SOURCE_MISSING)));
    let mut bad = release.to_vec();
    let at = bad.len() - 7;
    bad[at] ^= 1;
    assert!(crate::reserve::extend::<StableProver>(None, &bad, &vault_step::history::Fixed::default().siblings(1)).is_err(), "a release whose signature does not verify");
    let mut rh = vault_step::history::Fixed::default();
    rh.append(&crate::reserve::carry_of(&r).expect("RC_1's carry").entry());
    assert!(crate::reserve::extend::<StableProver>(Some(&rc1), release, &rh.siblings(2)).is_err(), "the same release again");
}

/// Research build: the no-policy check. Core refuses a credit of a transfer carrying an authority policy
/// (`provenance.rs` 956-972). Core's register with an `OnlineChecked` transfer at 2 is proven to its carry K_2 in its
/// one proof: the debit's statement, which K_2 holds as its terms, ends in the policy byte 1 (`es_debit`), and the
/// payment cannot be told 0 (`ef_carry_of` opens the step's statement with that byte). Every credit recomputes the payer's terms with the
/// byte 0 (`es_credit`), so the source fact any credit of this transfer owes is not the one K_2 gives, and no
/// discharge takes it. The reference refuses such a credit as Core does.
#[test]
fn a_credit_of_a_transfer_carrying_an_authority_policy_is_refused() {
    StableProver::init();
    let f = vault_step::econ::vector_fields(ONLINE_CHECKED_VECTOR).expect("the vector");
    let d = |name: &str| -> [u8; 32] { f[name].try_into().expect("32 bytes") };
    let at2 = vault_step::econ::StepInputs {
        network: f["network"],
        storage_set_id: d("storage_set_id"),
        genesis: d("genesis"),
        device: d("device"),
        position_prev: u64::from_be_bytes(f["position_prev"].try_into().expect("8 bytes")),
        root_prev: d("root_prev"),
        claim: f["claim"],
        manifest: f["manifest"],
        witness: f["witness"],
        successor: f["successor"],
        authority: f["authority"],
    };
    assert_eq!(at2.position_prev, 1);
    let first = vault_step::econ::StepInputs {
        position_prev: 0,
        root_prev: vault_step::econ::empty_root(),
        claim: f["first_claim"],
        manifest: f["first_manifest"],
        witness: f["first_witness"],
        successor: f["first_successor"],
        ..at2
    };
    let k1 = e_faucet(&first, f["first_release"]);
    let mut hist = vault_step::history::Fixed::default();
    hist.append(&e_entry(&k1));
    let debit = vault_step::econ::debit_step(&at2).expect("Core's OnlineChecked transfer");
    assert!(debit.successor.authority_policy.is_some(), "the transfer carries the policy");
    let k2 = e_debit(&at2, &k1, &hist.siblings(2));
    let s2 = k2.0.economic.expect("K_2");
    let with_policy = vault_step::econ_program::debit_statement(&debit, 1, &at2.root_prev);
    let owed_by_a_credit = vault_step::econ_program::credit_terms(&debit, 1, &at2.root_prev);
    assert_eq!(s2.anchors, with_policy, "K_2's terms: the debit's statement with the kind byte 1 (OnlineChecked)");
    assert_ne!(with_policy, owed_by_a_credit, "the terms any credit recomputes differ");
    // The payment told the kind 0.
    assert_eq!(vault_step::econ_final_program::Owed::of(&debit).kind, vault_step::facts::KIND_ONLINE_CHECKED);
    let p = e_payment(&at2, debit.clone(), &hist.siblings(2));
    let k1c = k1.clone();
    e_forged(
        "ef_carry_of: the payment of an OnlineChecked transfer told the kind 0",
        |h: &mut Hints| h.entry_mut("ef_opkind", 0)[0] = F128::from(0u128),
        move || e_pay(std::slice::from_ref(&k1c), &p),
    );
    // K_2 as a source: the fact it gives (`fx_source_fact`, from its terms) is the policy terms', never the one a
    // credit owes.
    let gives = vault_step::credit_facts::source(&s2.network, &s2.genesis, &s2.device, 2, &s2.anchors);
    let owes = vault_step::credit_facts::source(&s2.network, &s2.genesis, &s2.device, 2, &owed_by_a_credit);
    assert_ne!(gives, owes, "the source fact a credit owes is not the one K_2 gives");
    // The reference: a credit of this transfer is refused, as Core refuses it.
    let cf = vault_step::econ::vector_fields(REPEATED_VECTOR).expect("the repeated vector");
    let ai = vault_step::econ_program::vector_debit(&cf, vault_step::econ_program::Side::A, 2).expect("A's debit");
    let a_debit = vault_step::econ::debit_step(&ai).expect("A's debit");
    let mut c = vault_step::econ_program::vector_credit(&cf, &vault_step::econ_program::REPEATED_PAYMENTS[0], &a_debit).expect("B's credit");
    assert!(vault_step::econ_final_program::Owed::of_credit(&c).is_ok());
    c.payer = &debit;
    assert!(vault_step::econ_final_program::Owed::of_credit(&c).is_err(), "the reference takes a credit of a policy transfer");
}

/// Research build: Core's OnlineChecked transfer (`economic_debit_online_checked.bin`: its successor evidence carrying
/// the authority tail) in one proof over its K_1, its terms the debit's statement with the kind byte 1.
#[test]
fn an_online_checked_transfer_is_one_proof() {
    StableProver::init();
    let (at2, k1, mut hist) = e_online_register();
    let d = vault_step::econ::debit_step(&at2).expect("Core's OnlineChecked transfer");
    assert_eq!(d.successor.kind, vault_step::facts::KIND_ONLINE_CHECKED);
    let t = std::time::Instant::now();
    let (c, proof, s) = e_pay(std::slice::from_ref(&k1), &e_payment(&at2, d.clone(), &hist.siblings(2))).expect("the OnlineChecked transfer in one proof");
    let ms = t.elapsed().as_millis();
    assert!(proof.verify_economic(&c), "the proof verifies");
    eprintln!(
        "PAY OnlineChecked: evidence {} bytes, committed={} (2^{:.2}) memory={} cycles={} prove_ms={ms}",
        at2.successor.len(),
        s.total_committed,
        (s.total_committed as f64).log2(),
        s.memory_used,
        s.cycles
    );
    let k2 = (c, proof);
    hist.append(&e_entry(&k2));
    e_carry_of("the OnlineChecked transfer", &k2, &k1, &at2, &d, &hist);
}

const LONG_VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/long_successor.bin");

/// The long vector's debit at the store's cap (`long_successor.bin`, row `debit`): the register of
/// `economic_debit_step.bin` paying at 2 with evidence of 1,048,576 bytes.
fn e_long_debit() -> vault_step::econ::StepInputs<'static> {
    let f = vault_step::econ::vector_fields(LONG_VECTOR).expect("the vector");
    let d = |name: &str| -> [u8; 32] { f[name].try_into().expect("32 bytes") };
    assert_eq!(f["debit_verdict"], b"accepted", "Core's verdict");
    vault_step::econ::StepInputs {
        network: f["network"],
        storage_set_id: d("storage_set_id"),
        genesis: d("debit_genesis"),
        device: d("debit_device"),
        position_prev: u64::from_be_bytes(f["debit_position_prev"].try_into().expect("8 bytes")),
        root_prev: d("debit_root_prev"),
        claim: f["debit_claim"],
        manifest: f["debit_manifest"],
        witness: f["debit_witness"],
        successor: f["debit_successor"],
        authority: f["debit_authority"],
    }
}

/// Research build: each attack on a debit's one proof (`EconomicWork::Transition`), refused. The check named is the one the run fails at (the
/// failing line of the program, printed as `NODE proving failed: ... (in <function> (line N))`, read against
/// `guest_source(V2)`, which this test writes to `PAY_SOURCE` when that is set). Then the shape the one proof does
/// not take, refused before proving with its plain error: a step not inheriting its parent carry's authority. And
/// Core's debit at the store's cap, which proves.
#[test]
fn a_payment_refuses_each_attack() {
    StableProver::init();
    if let Ok(path) = std::env::var("PAY_SOURCE") {
        std::fs::write(path, guest_source(GuestVersion::V2)).expect("the program's source written");
    }
    let refused = |what: &str, out: EMade| {
        match out {
            Err(e @ (AggregateError::ProvingFailed | AggregateError::InvalidChild)) => eprintln!("PAY refused ({e:?}): {what}"),
            // No carry of the step's register, position and root before is among the children: refused before
            // proving.
            Err(AggregateError::InvalidInput(crate::PARENT_MISSING)) => eprintln!("PAY refused before proving (no parent): {what}"),
            other => panic!("{what}: not refused: {:?}", other.map(|(c, _, _)| c.economic)),
        }
    };
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let (first, release) = vault_step::econ::vector_first(&fields).expect("position 1");
    let [a, b] = vault_step::econ::vector_steps(&fields).expect("two steps");
    let (rc1, k1) = e_faucet_parts(&first, release);
    let mut hist = vault_step::history::Fixed::default();
    hist.append(&e_entry(&k1));
    let h2 = hist.siblings(2);
    let d = vault_step::econ::debit_step(&a).expect("Core's debit at 2");
    let honest = e_payment(&a, d.clone(), &h2);
    let k2 = e_made("the honest payment at 2", e_pay(std::slice::from_ref(&k1), &honest));
    let mut h3 = hist.clone();
    h3.append(&e_entry(&k2));
    let pb = e_payment(&b, vault_step::econ::debit_step(&b).expect("Core's debit at 3"), &h3.siblings(3));

    // ---- the parent ----
    assert_eq!(e_pay(&[], &honest).err(), Some(AggregateError::InvalidInput(crate::PARENT_MISSING)), "no parent");
    assert_eq!(e_pay(std::slice::from_ref(&k2), &honest).err(), Some(AggregateError::InvalidInput(crate::PARENT_MISSING)), "K_2 for the debit at 2");
    assert_eq!(e_pay(std::slice::from_ref(&k1), &pb).err(), Some(AggregateError::InvalidInput(crate::PARENT_MISSING)), "K_1 for the debit at 3");
    let f = vault_step::econ::vector_fields(REPEATED_VECTOR).expect("the repeated vector");
    let (af, ar) = vault_step::econ_program::vector_faucet(&f, vault_step::econ_program::Side::A).expect("A's faucet claim");
    let other_k1 = e_faucet(&af, ar);
    assert_ne!(other_k1.0.economic.expect("K_1").genesis, k1.0.economic.expect("K_1").genesis, "another register");
    assert_eq!(e_pay(std::slice::from_ref(&other_k1), &honest).err(), Some(AggregateError::InvalidInput(crate::PARENT_MISSING)), "another register's carry at position 1");
    // The program, not the node, refuses another register's carry: the node told it is the parent.
    {
        let honest = e_payment(&a, d.clone(), &h2);
        let both = [k1.clone(), other_k1.clone()];
        e_forged("another register's carry at position 1, told the parent", |h| *h.entry_mut("ec_extends", 0) = vec![count(1)], move || e_pay(&both, &honest));
    }
    // A reserve-lineage carry (mark 8) told the parent, its cells naming the register's: the program takes a carry of
    // mark 3 alone.
    let mut as_register = rc1.clone();
    let mut rs = as_register.0.economic.expect("RC_1");
    let ks = k1.0.economic.expect("K_1");
    rs.kind = EconomicKind::Carry;
    rs.network = ks.network;
    rs.genesis = ks.genesis;
    rs.device = ks.device;
    rs.root = ks.root;
    as_register.0.economic = Some(rs);
    refused("a parent that is the reserve-lineage carry, stated as a register's carry", e_pay(std::slice::from_ref(&as_register), &honest));
    // A carry statement never proven: K_1's proof under K_1's statement with one cell changed (its proof cell, which the
    // step copies and nothing else reads), so that only the child's verification can refuse it.
    let mut forged = k1.clone();
    let mut fs = forged.0.economic.expect("K_1");
    fs.proof = [7; 32];
    forged.0.economic = Some(fs);
    refused("a parent whose statement its proof does not prove", e_pay(std::slice::from_ref(&forged), &honest));

    // ---- the claim ----
    let mut c10 = a.claim.to_vec();
    c10[277] ^= 1;
    refused("a claim whose field 10 is not the step's claim before", e_pay(std::slice::from_ref(&k1), &EconomicTransition { claim: &c10, ..e_payment(&a, d.clone(), &h2) }));
    let mut croot = a.claim.to_vec();
    croot[79] ^= 1;
    refused("a claim naming a root after that the write set does not reach", e_pay(std::slice::from_ref(&k1), &EconomicTransition { claim: &croot, ..e_payment(&a, d.clone(), &h2) }));

    // ---- the operation's fields against the evidence's bytes ----
    let with = |edit: &dyn Fn(&mut vault_step::econ::DebitStep<'static>)| {
        let mut e = d.clone();
        edit(&mut e);
        e_payment(&a, e, &h2)
    };
    refused("a recipient other than the evidence's", e_pay(std::slice::from_ref(&k1), &with(&|e| e.successor.to_device[31] ^= 1)));
    refused("a recipient genesis other than the evidence's", e_pay(std::slice::from_ref(&k1), &with(&|e| e.successor.to_genesis[0] ^= 1)));
    refused("an amount other than the evidence's", e_pay(std::slice::from_ref(&k1), &with(&|e| e.successor.amount += 1)));
    refused("a token other than the evidence's", e_pay(std::slice::from_ref(&k1), &with(&|e| e.successor.policy_commit[0] ^= 1)));
    refused("a kind other than the evidence's (a transfer stated a burn)", e_pay(std::slice::from_ref(&k1), &with(&|e| e.successor.kind = vault_step::facts::KIND_BURN)));
    let mut ev = a.successor.to_vec();
    let last = ev.len() - 1;
    ev[last] ^= 1;
    refused("evidence other than at the address the manifest names (a signature byte changed)", e_pay(std::slice::from_ref(&k1), &EconomicTransition { successor: &ev, ..e_payment(&a, d.clone(), &h2) }));
    // The evidence changed where Core reads it, each byte alone: the bytes read are the bytes hashed to the address
    // the manifest names, the carried policy's among them though it is not parsed.
    for (what, at, flip) in [
        ("evidence with another relationship key", 2usize, 1u8),
        ("evidence with another C than its fields' chain tip", 50_211, 1),
        ("evidence with another entropy", 50_177 + 5, 1),
        ("evidence with another byte of its carried token policy", 106 + 169 + 3, 1),
        ("evidence whose operation is not a transfer (its tag 39 made 37)", 106, 2),
    ] {
        let mut ev = a.successor.to_vec();
        ev[at] ^= flip;
        refused(what, e_pay(std::slice::from_ref(&k1), &EconomicTransition { successor: &ev, ..e_payment(&a, d.clone(), &h2) }));
    }

    // ---- the write set ----
    let before = d.witness.before;
    refused("a balance below the amount", e_pay(std::slice::from_ref(&k1), &with(&|e| {
        e.successor.amount = before + 1;
        e.witness.after = 0;
    })));
    e_forged(
        "a root after that removes the balance leaf though its balance after is not zero",
        |h| *h.entry_mut("es_gone", 0) = vec![F128::from(1u128)],
        || e_pay(std::slice::from_ref(&k1), &honest),
    );
    // The balance after told zero (its third es_digits entry, sixteen digits 0, each the g-power g^0), the leaf kept:
    // es_debit's `left + 1 + gone != 0`.
    e_forged(
        "a balance after of zero whose leaf is kept",
        |h| *h.entry_mut("es_digits", 2) = vec![vault_step::program::gp(0); 16],
        || e_pay(std::slice::from_ref(&k1), &honest),
    );
    refused("an amount one less, the balance after the same", e_pay(std::slice::from_ref(&k1), &with(&|e| e.successor.amount -= 1)));
    refused("the balance after raised by the amount", e_pay(std::slice::from_ref(&k1), &with(&|e| e.witness.after += e.successor.amount)));
    refused("a balance sibling changed", e_pay(std::slice::from_ref(&k1), &with(&|e| e.witness.siblings[200][5] ^= 1)));
    // Another device's balance: no carry of that register is among the children, so the node refuses it before
    // proving (a parent of another register told the parent is the program's refusal, above).
    assert_eq!(
        e_pay(std::slice::from_ref(&k1), &with(&|e| e.claim.device[3] ^= 1)).err(),
        Some(AggregateError::InvalidInput(crate::PARENT_MISSING)),
        "another device's balance"
    );
    refused("a payment to the device itself", e_pay(std::slice::from_ref(&k1), &with(&|e| e.successor.to_device = e.claim.device)));
    let mut other_root = a.root_prev;
    other_root[0] ^= 1;
    refused("another root before", e_pay(std::slice::from_ref(&k1), &EconomicTransition { root_prev: other_root, ..e_payment(&a, d.clone(), &h2) }));

    // ---- the witness and the operation digest the step names ----
    // The witness named by its bytes' address, the manifest by its own.
    fn renamed(e: &mut vault_step::econ::DebitStep<'_>) {
        use vault_step::econ::{TAG_ADMISSION_MANIFEST, TAG_TRANSITION_WITNESS, manifest_bytes, witness_bytes};
        e.witness.addr = vault_step::reference::h(TAG_TRANSITION_WITNESS, &[&witness_bytes(&e.witness)]);
        let m = &mut e.manifest;
        m.witness_addr = e.witness.addr;
        m.addr = vault_step::reference::h(TAG_ADMISSION_MANIFEST, &[&manifest_bytes(&m.authority_position, &m.witness_addr, &m.authority_addr, &m.successor_addr)]);
    }
    refused("the manifest naming another witness", e_pay(std::slice::from_ref(&k1), &with(&|e| {
        use vault_step::econ::{TAG_ADMISSION_MANIFEST, manifest_bytes};
        e.manifest.witness_addr[0] ^= 1;
        let m = &mut e.manifest;
        m.addr = vault_step::reference::h(TAG_ADMISSION_MANIFEST, &[&manifest_bytes(&m.authority_position, &m.witness_addr, &m.authority_addr, &m.successor_addr)]);
    })));
    refused("a witness whose operation id is another", e_pay(std::slice::from_ref(&k1), &with(&|e| {
        e.witness.operation_id[0] ^= 1;
        renamed(e);
    })));
    refused("a witness whose operation digest is another", e_pay(std::slice::from_ref(&k1), &with(&|e| {
        e.witness.operation_digest[0] ^= 1;
        renamed(e);
    })));
    e_forged(
        "another operation digest than the witness's (es_value 12)",
        |h| h.entry_mut("es_value", 12)[0] += F128::from(1u128),
        || e_pay(std::slice::from_ref(&k1), &honest),
    );

    // ---- the position ----
    refused("the position after u64::MAX", e_pay(std::slice::from_ref(&k1), &EconomicTransition { position_prev: u64::MAX, ..e_payment(&a, d.clone(), &h2) }));
    refused("the first step from a root that is not the activation root", e_pay(&[], &EconomicTransition { position_prev: 0, ..e_payment(&a, d.clone(), &h2) }));
    e_forged(
        "a step from position 1 stated as the first",
        |h| *h.entry_mut("es_act", 0) = vec![F128::from(1u128)],
        || e_pay(std::slice::from_ref(&k1), &honest),
    );
    // An OnlineChecked transfer (its evidence carrying the authority tail) told it carries no policy, of kind 0: the
    // fact the merge owes is not the evidence's.
    let (at2, ok1, ohist) = e_online_register();
    let oc = vault_step::econ::debit_step(&at2).expect("Core's OnlineChecked transfer");
    let mut no_policy = oc.clone();
    no_policy.successor.authority_policy = None;
    no_policy.successor.kind = vault_step::facts::KIND_TRANSFER;
    refused("an OnlineChecked transfer told it carries no policy", e_pay(std::slice::from_ref(&ok1), &e_payment(&at2, no_policy, &ohist.siblings(2))));
    // The reverse: an ordinary transfer's evidence, its step told it is OnlineChecked, carrying that policy.
    let mut with_policy = d.clone();
    with_policy.successor.authority_policy = oc.successor.authority_policy.clone();
    with_policy.successor.kind = vault_step::facts::KIND_ONLINE_CHECKED;
    refused("an ordinary transfer told it is OnlineChecked, carrying a policy", e_pay(std::slice::from_ref(&k1), &e_payment(&a, with_policy, &h2)));
    // The OnlineChecked transfer's step told another kind than its statement's (es_opkind): a plain transfer, a burn,
    // or no debit's kind at all.
    let op = e_payment(&at2, oc.clone(), &ohist.siblings(2));
    for (k, what) in [(0u128, "the OnlineChecked step told a plain transfer"), (2, "the OnlineChecked step told a burn"), (3, "the OnlineChecked step told no debit's kind")] {
        let (ok, op) = (ok1.clone(), &op);
        e_forged(what, move |h| *h.entry_mut("es_opkind", 0) = vec![F128::from(k)], move || e_pay(std::slice::from_ref(&ok), op));
    }
    // The OnlineChecked transfer's evidence changed in its authority tail (after the operation's 50,069 bytes), each
    // byte alone: a tail Core does not take as a debit's (the mode OfflineBearerRequired, another tag, another policy
    // id length), another policy id, another anchor set id.
    let tail_at = 106 + 50_069;
    assert_eq!(at2.successor.len(), vault_step::econ_final_program::SUCCESSOR_BYTES + 74);
    for (what, at, to) in [
        ("an OnlineChecked tail of the mode OfflineBearerRequired", tail_at + 1, Some(1u8)),
        ("an OnlineChecked tail with another tag", tail_at, Some(2)),
        ("an OnlineChecked tail with another policy id length", tail_at + 2, Some(31)),
        ("an OnlineChecked tail naming another policy id", tail_at + 6, None),
        ("an OnlineChecked tail naming another anchor set id", tail_at + 40 + 3, None),
    ] {
        let mut ev = at2.successor.to_vec();
        ev[at] = to.unwrap_or(ev[at] ^ 1);
        assert_ne!(ev, at2.successor, "{what}");
        refused(what, e_pay(std::slice::from_ref(&ok1), &EconomicTransition { successor: &ev, ..e_payment(&at2, oc.clone(), &ohist.siblings(2)) }));
    }

    // ---- the authority, inherited ----
    // The authority values hinted to the merge changed: the authority fact they give is not the parent carry's.
    e_forged(
        "a payment whose authority fact is not its parent carry's",
        |h| h.entry_mut("ef_authority", 0)[0] += F128::from(1u128),
        || e_pay(std::slice::from_ref(&k1), &honest),
    );

    // ---- the shapes the one proof does not take, refused before proving ----
    // A step whose authority position is not the authority fact its claim names (`econ_final_program::inherits`): it
    // would not inherit its authority, and the payment reads no authority evidence.
    assert_eq!(
        e_pay(std::slice::from_ref(&k1), &with(&|e| e.manifest.authority_position[0] ^= 1)).err(),
        Some(AggregateError::InvalidInput(crate::AUTHORITY_NOT_INHERITED)),
        "a step not inheriting its parent carry's authority"
    );
    // Core's debit at the store's cap (`long_successor.bin`, its own signature field filling the evidence to 1,048,576
    // bytes): its one proof, as any debit's. No step reads that field: its whole chunks enter the digests as their
    // chaining values (`ss_skip`).
    let long = e_long_debit();
    assert_eq!((long.position_prev, long.root_prev), (1, a.root_prev), "a debit at 2 of the same register");
    let dl = vault_step::econ::debit_step(&long).expect("Core's debit at the cap");
    e_made("Core's debit at the store's cap", e_pay(std::slice::from_ref(&k1), &e_payment(&long, dl, &h2)));
}

/// Research build: a payment's one proof on Core's debit at 2 of `economic_debit_step.bin`, A's debit at 2 of
/// `economic_credit_repeated.bin` and the OnlineChecked transfer, each over its real K_1. `PAY_REPS` rounds (default
/// 3); each proof's committed words, memory cells, cycles and median proving time on this machine.
#[test]
#[ignore = "benchmark"]
fn payment_one_proof_bench() {
    StableProver::init();
    let reps: usize = std::env::var("PAY_REPS").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
    let kbc = crate::guest::guest_of(GuestVersion::V2).prog.len().trailing_zeros();
    let code = crate::guest::compile_guest(GuestVersion::V2, kbc as usize).code_len();
    println!("PAY program: instructions={code} bin=2^{kbc}");
    let ef = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let (first, release) = vault_step::econ::vector_first(&ef).expect("position 1");
    let [a, _] = vault_step::econ::vector_steps(&ef).expect("two steps");
    let rf = vault_step::econ::vector_fields(REPEATED_VECTOR).expect("the repeated vector");
    let (af, ar) = vault_step::econ_program::vector_faucet(&rf, vault_step::econ_program::Side::A).expect("A's faucet claim");
    let ai = vault_step::econ_program::vector_debit(&rf, vault_step::econ_program::Side::A, 2).expect("A's debit inputs");
    let (oi, ok1, _) = e_online_register();
    for (label, k1, i) in [("economic_debit_step@2", e_faucet(&first, release), a), ("credit_repeated A@2", e_faucet(&af, ar), ai), ("online_checked@2", ok1, oi)] {
        let mut hist = vault_step::history::Fixed::default();
        hist.append(&e_entry(&k1));
        let p = e_payment(&i, vault_step::econ::debit_step(&i).expect("Core's debit"), &hist.siblings(2));
        let mut ms = vec![];
        let mut last = None;
        for _ in 0..reps {
            let t = std::time::Instant::now();
            let (c, proof, s) = e_pay(std::slice::from_ref(&k1), &p).expect("the payment");
            ms.push(t.elapsed().as_secs_f64() * 1e3);
            assert!(proof.verify_economic(&c));
            last = Some(s);
        }
        let s = last.expect("a run");
        ms.sort_by(f64::total_cmp);
        println!(
            "PAY {label:24} committed={:>9} memory={:>9} cycles={:>9} median_ms={:8.1}",
            s.total_committed,
            s.memory_used,
            s.cycles,
            ms[ms.len() / 2]
        );
    }
}
