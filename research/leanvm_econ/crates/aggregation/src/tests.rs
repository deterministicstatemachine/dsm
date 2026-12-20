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
#[test]
fn the_economic_program_is_pinned() {
    assert_eq!(hex_iv(GuestVersion::V2), SECOND_PROGRAM_IV);
}

/// Research build: the third program, SoFi conditional positions (design (b)), under this engine: pinned as the first
/// and second are, so a change to it is said as such. Built from the second program's node and statement (the same
/// layout: the economic slot after the vault slots), with no vault step and the SoFi slot in place of the economic
/// slot: the `0x007A` claim at a conditional position's root cell read in segments (`guests/sofi_claim.py`, mark 16,
/// F's signature verified in the segment holding its bytes), the trader fold over `CCB(T°)` (`guests/sofi_fold.py`,
/// mark 17) and the exercise at the first leg's attempt cell read in segments (`guests/sofi_exercise.py`, mark 20, F's
/// signature in the exercise verified in the segment holding its bytes). A proof of it verifies under neither other
/// program, and neither other program's proof verifies under it.
///
/// Re-pinned for the exercise reader (mark 20, the slot's piece named by `sp_fold` and `sp_ex`), and for three changes
/// that keep what the claim and fold pieces check and only shrink their code, so the program's self-referential compile
/// settles at 2^18 (260,102 instructions): `as_at` called once per piece instead of inlined in every arm, the state
/// digests' stream cells copied in loops, and the claim's sorted-order check looping over the equal bytes instead of
/// one specialised copy per first differing byte. Was 865c6932ae326dff86e508bbd2c0a178e96f222fa7343ead0ff2fc72f33f4509.
///
/// Re-pinned for the exercise reader's P(E) and closure objects: the settlement preimage decoded and E recomputed from
/// it, the trader fold run on T° inside P(E) (T° hashed once), the canonical legs and shadows the witnesses', the
/// witnesses' ids F's set and each closure object (a content address's, a single-root claim's) its reference's, by
/// fingerprints, P's parent reference stated. The compile settles at 2^19 (264,817 instructions). Was
/// 002a5811538a4a2f96b17bef336a5b41157a631ec0a63a0a8de6d03edc521a52.
///
/// Re-pinned for the remaining closure objects: a setup's (its rho over its body, its signature verified in its own
/// segment) and a conditional claim's (its cell-entry id and the reference's fields stated, the carry naming the
/// claim's own reading). 265,943 instructions at 2^19. Was
/// 3b9dca976aca37438dd32a1ccbd008c2d7bf2273290110b4a34b03757485aea3.
///
/// Re-pinned for the setups the validation fetches (mark 21, `guests/sofi_setups.py`): one leg a segment, the setup's
/// signature verified under its own key, conformance item 7's and validation's setup checks, and the claim at the
/// setup's position read against the carry's history root. 268,421 instructions at 2^19. Was
/// 247beea662368e29de52ff4037469b6f00a3a78a9cbbe7f0c3abbd3f2f3298c7.
///
/// Re-pinned for the setups' exact recognition: the whole envelope in the proof (every rule of `recognize_setup` and
/// `SofiSetupBody::decode`), its cell-entry id over it once (the signature's bytes from the cells the check wrote)
/// stated for acceptance, and history witnesses of 64 levels from 2^32. 270,503 instructions at 2^19. Was
/// 5e1a300b5024af5473af5d225eb2fd31549266df605bfde9059bda384b3c163c.
///
/// Re-pinned for the closure setups' fingerprint: the exercise, the one reader of a setup its closure carries, states
/// the product of (z + its element over rho, G, DevID, its position, its vault, its claim reference and its key), z
/// F's identity's; the setups fetch takes such a setup's fields from the bytes it holds without verifying or hashing
/// it again and states the same product over those legs, for the carry to compare. 270,861 instructions at 2^19. Was
/// 942de6c1bf29f64eaf7ff6d69604a7552c9a19dfbfc90285560dddf505e02e2d.
///
/// Re-pinned for a setup at a resolved SoFi position: the 0x007A claim its K_root holds read in segments after the
/// leg's (the claim program's steps and lazy streams over a variable source buffer, F''s signature not verified
/// again, the claim's membership in the history at its end) and C_q's reference derived from it as Core derives it.
/// 272,378 instructions at 2^19. Was 2ab7edf7ca16696e7b25cba82ef675545293c313a00889f00b8910803cc4745b.
///
/// On feat/sofi-duel, from the same 247beea6... base:
///
/// Re-pinned for computed escrow (`guests/sofi_duel.py`, mark 24, the slot's piece named by `sp_du`): the match
/// cell's occupant read in segments, `wildstate-duel` v1 played in the proof, each signature verified in the segment
/// holding its bytes, F_duel stated. 282,172 instructions at 2^19. Was
/// 247beea662368e29de52ff4037469b6f00a3a78a9cbbe7f0c3abbd3f2f3298c7.
///
/// Re-pinned for the start cell's `0x006B MatchStart` (a Start's two readies and reveals, a Withdraw's signature,
/// each signature in its own segment; F_duel's kind 2 or 3) and for the equivocation proof reading no program (Core's
/// `equivocation_authority` reads none; the program pin is the transcript's alone). 283,781 instructions at 2^19.
/// Was f91561c8345f346a110e58818bd02bf930b3b8f5aff40ea7eb27d2f12361759e.
///
/// Re-pinned for the merge of feat/sofi-duel (9e3da4d9d) into feat/sofi-proofs: the slot holds both the setups
/// (mark 21, `sp_su`) and computed escrow (mark 24, `sp_du`), `sp_m = 16 + sp_fold + 4 sp_ex + 5 sp_su + 8 sp_du`,
/// at most one of them. 290,217 instructions at 2^19. Was 6238f65cc27e200f3c667056ca1fa4ee3b5606cb177b663facd5372c06d0bb64
/// (feat/sofi-proofs) and bb7a15013bde19dc6cde2ecf5d375468cafcd1ab4b7f50aa5f8f9e6440134975 (feat/sofi-duel).
///
/// Re-pinned for the closure matching rule Core's code gives (a closure may carry a setup no leg names, and two legs
/// may name one setup): each closure setup's factor in the exercise's fingerprint is raised to the prover's m, twelve
/// bits, which the honest prover gives as the number of P's legs naming it. 290,302 instructions at 2^19. Was
/// 920f8ada1f058e820e6863a573ec8aa517cfcf519006a1806ac75818269067c5.
///
/// Re-pinned for a policy object by its content address (mark 25, `sp_ob`, `guests/sofi_object.py`): the market, fee
/// and release objects SoFi validation reads, each read to F_obj (class, address, decodes, content).
/// `sp_m = 16 + sp_fold + 4 sp_ex + 5 sp_su + 8 sp_du + 9 sp_ob`, at most one piece. 292,699 instructions at 2^19.
/// Was b4bb24fd8b9ebb93806502656e34684f854375e41766bde6c6e0470e621cfb3d.
///
/// On feat/sofi-carry, after the merge of feat/reserve-lineage-carry (5c6e9f4d8, which left this program as it was):
///
/// Re-pinned for the conditional carry (S1, `guests/sofi_carry.py`): the carry's facts node (mark 19, `sp_cp`), F_claim
/// and the exercise each opened once and compared (F, P, E, the legs, the records at F's attempts, P's parent
/// reference, T° at q with C_q's void root, the fold's root C_q's realize root), and the carry (mark 18, `sp_ca`)
/// over it and the setups' run (P's trader, key and legs, the closure setups' fingerprints with z and al F's identity,
/// both Invalid bits clear, the parent's history and authority fact named, F's key the authority's, q's history leaf
/// written, the ladder's facts owed). 292,570 instructions (298,564 compiled for 2^19). Was
/// 4c1c7ca5c3e4e196d1005fab24978cd8ddf42cbd7e8b6760afbb496232311f1e.
///
/// From feat/sofi-proofs (merged up to 904097d12):
///
/// Re-pinned for an escrow vault's signed terms by their content address (mark 26, `sp_te`, `guests/sofi_terms.py`):
/// each read to F_terms (address, decodes, token, K_verdict, the queried outcome's branch and recipient), every
/// refusal of Core's decoder named by the prover and checked. `sp_m = ... + 9 sp_ob + 10 sp_te`, at most one piece.
/// 300,228 instructions compiled for 2^19. Was 4c1c7ca5c3e4e196d1005fab24978cd8ddf42cbd7e8b6760afbb496232311f1e.
///
/// Re-pinned for computed escrow terms (0x0067) as the terms program's second kind (mark 26, kind g^2): the 560-byte
/// layout's fixed bytes, distinct session keys, tau_c over the 268-byte table and K_match in K_verdict's cells, the
/// query one of a-wins, b-wins, void or none; a decode refused by one named rule. 301,979 instructions compiled for
/// 2^19. Was 683baf18af0d0abd529bcdb21ab48d5dafccddebbca8e0e5f5b3fe64c3dfa7f3.
///
/// The merge of the two (feat/sofi-carry and feat/sofi-proofs at 904097d12): the carry nodes and the terms piece
/// together. 301,850 instructions (307,844 compiled for 2^19). Was
/// 269983555dfe9fec07cfbe533ff382d20d1edc8c48805b6a5675abb18afc824a on feat/sofi-carry and
/// 6e5317143692fd13dca6ded6dd1bf47ccc0b4d887e1a480a645631a59a61a77a on feat/sofi-proofs.
///
/// Re-pinned for S1b (`guests/sofi_carry.py`): the setups and legs' vaults node (mark 32, `sp_cv`, `ca_vnode`) takes
/// the setups' run in the carry's place, opens P's legs' items to the setups' legs digest, and for each leg opens the
/// creation step's statement T and the values digest X inside it (the head's own fields), the leg's vault X's, the
/// genesis state generation zero, active and pinned to the set named; it states W (its key, the set, each leg's T),
/// which the carry names as its witness. 302,929 instructions (308,923 compiled for 2^19). Was
/// b448e05fdec24d1060dfcd7c165ad46a1516a1b69c200f4ba281df0c8bb14119.
///
/// Re-pinned for the legs' creations chain, sized for Core's worst case (ROUTE_MAX_LEGS escrow legs): mark 32 split so
/// that every node verifies one child and stays about 20% under 2^19 memory cells. Each leg's values node (mark 32,
/// `sp_cx`, `ca_xnode`: X opened from the head's fields, the genesis state generation zero, active and pinned, an
/// escrow's class signed or computed, a computed leg owing its consumer; its child the setups' whole run or the leg
/// before's statement node) and statement node (mark 33, `sp_ct`, `ca_tnode`: T over the leg's X, G, D and p, refused
/// while a consumer is owed); the carry takes the chain's end, opens the setups' fact and P's legs, holds each leg's
/// vault to the chain's and states W. 302,795 instructions (308,789 compiled for 2^19). Was
/// f1794ee213ae9a4163ef1002a288429944443efea1aeb37083df5cb1c82ec595.
///
/// Re-pinned for S1c, the computed escrow consumer: a computed leg's duel pair (mark 35, `sp_cd`, `ca_dpair`: the
/// start cell's F_duel and, after a Start, the match cell's; Core's `standing_for` label; K_start computed), consumer
/// (mark 36, `sp_cc`, `ca_cons`: F_terms computed, K_match and label the pair's, the branch found) and binding (mark 34,
/// `sp_cb`, `ca_bind`: the values node owing its consumer, class 00 67 00 02, the terms' address the three slots; cell
/// 15 cleared, the link products multiplied); the statement node takes a values or binding node; the chain carries z,
/// al and the link products at cells 28-31 (the values node the other slots at 32-35) and the carry checks z, al
/// against F's identity and states the products at cells 26-27. 303,556 instructions (309,550 compiled for 2^19). Was
/// fddf6183e136d7afe6eb1a4ba8d8a2333f80b7cb65eb406ed858550f83e0aee9.
///
/// Re-pinned for a token's policy by its commit (mark 27, `sp_tp`, `guests/sofi_tpol.py`): the successor read's own
/// policy arms over the policy alone, the commit under `TAG_DSM_POLICY` and the transferable flag stated (F_tp).
/// 318,321 instructions at 2^19. Was 6e5317143692fd13dca6ded6dd1bf47ccc0b4d887e1a480a645631a59a61a77a.
///
/// Re-pinned for a trader pre-balance as class g^3 of the object program (mark 25, `guests/sofi_object.py`): 108 bytes,
/// 00 61 00 01, the amount not zero, addressed under DSM/sofi/trader-pre-balance-object/v1; F_obj's content its genesis,
/// device, commit and amount. 318,606 instructions at 2^19. Was
/// 992dbf05069f7d2e8f7dcba32851730dc3dc206f7e8162fc3463e63d9a120642.
///
/// Re-pinned for each DLV core's fold inside the exercise (SoFi validation piece 6, `ex_dleaf`, `ex_dfold`): Core's
/// `dlv_fold_entries` with the leaves `vault_leaves_from_core` gives and `fold_core`, each core's (vault id, pre-root,
/// root after, relationship checks, fold) an item of a value stream whose digest the fact states. 319,893
/// instructions at 2^19. Was dab042197a0f13825ae050ead0dc2537953b49f82692371f58cb43d8e8c43c8a.
///
/// Re-pinned for the trader balances (SoFi piece 7, mark 29, `sp_bl`, `guests/sofi_bal.py`): Core's `trader_posts`
/// over the items the exercise now streams in EX_RL (its digest F_ex's 43rd cell, in SF_P and SF_AT after `ex_vn`),
/// with the market policy, escrow terms and pre-balance facts, F_bal stated. 322,283 instructions at 2^19. Was
/// 0deb4f02ed68c96ea24289ccb88d8a7a4be48a96561b49bcd68ac54f74528b59.
///
/// Re-pinned for the exercise's operation (pieces 4 and 5) and P's parent reference: FP_op over P(E)'s elements of
/// piece 4's `Op::elements`, tags 3 to 9 (B's head, hops, a swap's core references, T°'s head and entries, the cores,
/// the named pre-balances); each DLV core's product (its hop, its own and its entries' elements, piece 5's) an item of
/// a value stream; whether P's parent reference is in the closure (non-membership by the closure's strict order). F_ex
/// 47 cells. 324,763 instructions at 2^19. Was dd7b65524183e3aad7f459bc1e01c5577c40e7dd4752132ae80e17a9bc073b4d.
///
/// Re-pinned for T° that does not fold: the exercise states T°'s fold in EX_DO (`ex_sfe`, as a DLV core's) instead of
/// asserting it, FP_op's tag-6 folds cell 0 and the realize root zero when an entry's own path folds its pre leaf to
/// another root (Core's `CoreDoesNotFold`). 325,115 instructions at 2^19. Was
/// 088a9162ba457dd02232e91dbdd2109b6273f0720e4eb995d4e5d2495dcedfd9.
///
/// Re-pinned for SoFi validation of a swap, a close and a release (mark 30, `sp_va`, `guests/sofi_val.py`): one
/// segment stating F_val (F's identity, Core's verdict and first reason, FP_op, FP_ev) over the hinted values and
/// facts, Core's checks in Core's order. `sp_m = ... + 10 sp_te + 14 sp_va`, at most one piece. 307,370 instructions
/// compiled for 2^19. Was 683baf18af0d0abd529bcdb21ab48d5dafccddebbca8e0e5f5b3fe64c3dfa7f3.
///
/// Re-pinned for the vault side of SoFi validation (mark 31, `sp_ws`, `guests/sofi_ws.py`): one segment stating F_ws
/// (F's identity, B's branch, FP_op, FP_ev, the vault and its side's code) over one DLV core's hinted elements, the
/// price in digits and the state key and leaf values hashed. `sp_m = ... + 14 sp_va + 15 sp_ws`, at most one piece.
/// 316,394 instructions compiled for 2^19. Was 7ef21e032417c5313d4e454ce5c209af8c926ca333b400cf3f43a8255322c80c.
///
/// Re-pinned for SoFi route validation (mark 40, `sp_rv`, `guests/sofi_rv.py`): one segment stating F_rv (F's
/// identity, Core's `route_validation` verdict, conformance item 6, item 5's cell at zero, FP_in) over the facts taken
/// (F_val's, the setups' and the closure's membership). `sp_m = ... + 15 sp_ws + 56 sp_rv`, at most one piece.
/// 316,615 instructions compiled for 2^19. Was 52a63a4b57ab011897f0d48b9be9dd81687213252f58e7abc65e51b675a9449e.
///
/// Re-pinned for the merge of SoFi validation (marks 30, 31 and 40) with T° that does not fold (`sp_m = ... + 11 sp_tp +
/// 13 sp_bl + 14 sp_va + 15 sp_ws + 56 sp_rv`, at most one piece) and for piece 4 taking the exercise's parent bit
/// (`va_m`): Core's `ParentReferenceNotInClosure` noted after `VoidRootIsNotThePreRoot` and before the core
/// references, the bit FP_op's element of tag 11, and route validation's tag 3 that bit. 341,527 instructions at 2^19.
/// Was 813345093284e4764156a2d497a0c7e612d857595a90f883fb2d7815dd604528 (and, on feat/sofi-val2,
/// 407a3d4d0906d27941581b6f1f49a1efec353f2adb90dd68033e7bf8333414ef).
///
/// Re-pinned for the merge of feat/sofi-carry (d6b24550d: the carry, marks 18 and 19, the legs' creations chain, marks
/// 32 and 33, and the computed escrow consumer, marks 34 to 36) into feat/sofi-proofs (9778b8cea): both slots' pieces
/// beside each other, and the carry's facts node opening the exercise's 47 cells (was 39). 343,677 instructions
/// (349,671 compiled for 2^19). Was 962b6aea9416726b65f5322d9fb3b9b9dab504daae37bd62db91b72e99ad447d on
/// feat/sofi-proofs and 62807131868cb4e56cd30acb79482477864856444edfc961ccd194ee4e660933 on feat/sofi-carry.
///
/// Re-pinned for the ladder's facts: F_val's 10 cells (the release's outcome element, g^branch) and F_ws's 21 (the
/// state's three slots, a swap's market). 343,725 instructions
/// (349,719 compiled for 2^19). Was 1b273dfb5e2ae1407ea9f4d2c38db907b71dd942fba9fc3a53e47de85e6db8cc.
///
/// Re-pinned for the carry's facts node (mark 19) stating, for the ladder, F_val's FP_op less P's legs' elements and
/// the exercise's DLV folds, balances and cores' products at cells 31-37. 343,779 instructions (349,773 compiled for
/// 2^19). Was e7254aeb038237e1106019b79c512030390a8571c4f59f1bbc4df1b9030b7da9.
///
/// Re-pinned for the ladder (mark 41, `guests/sofi_ladder.py`: its head, ingest node and discharge), the carry's
/// anchor at cells 14-15, the facts node's P* with the exercise's parent bit (cell 47), and the legs' creations chain
/// carrying Dc (the computed leg's F_terms digest). 347,955 instructions (353,949 compiled for 2^19). Was
/// 31396e79155e442e234f395cff34cb7bffcc0d2d8483cab0e4c712cd0c9a67ff.
///
/// Changed so that this program and the second verify each other's children inside the recursion (`cross.rs`): each
/// statement carries the second program's seed and a second deferred claim, on the second program's bytecode, which
/// the root recomputes against the pinned second program. The first leg's values node may verify the trader's parent
/// carry as a second child (a carry of the second program, mark 3, or a conditional carry of this one, mark 18,
/// owing nothing) and states its position, network, G, DevID, root, authority fact and history; the chain carries
/// them to its end, and the carry holds them to its claim's parent position, register, void root, authority fact and
/// history whenever the chain states a parent. 303,646 instructions (309,625 compiled for 2^19). Was
/// fddf6183e136d7afe6eb1a4ba8d8a2333f80b7cb65eb406ed858550f83e0aee9.
///
/// Re-pinned for the merge of feat/econ-cross-measure (81c45f56b) into feat/sofi-proofs (9f44353bf): the cross
/// verification with the ladder and pieces 4, 5 and 8. The chain's cells being full since S1c and Dc, the trader's
/// parent rides it as its position (cell 1) and one digest of its block (`sofi_carry_program::trader_parent_digest`:
/// cells 13-14 of a values or binding node, 15-16 of a statement node), which the carry recomputes from its own fields.
/// 348,815 instructions (354,794 compiled for 2^19). Was afa4a024c87b4f397a4277f44dc4c6d9b3798d79d512ee2471a1383b729ea1fe
/// on feat/sofi-proofs and 4899a305c4901ddce1a5965b7db2b30b9022885c237d09c604451f0e99b7cf6c on feat/econ-cross-measure.
///
/// Re-pinned for Dv, a signed escrow leg's verdict digest (`sofi_ladder_program::verdict_digest`): the leg's statement
/// node states it at cells 17-18 (the prover's for a signed leg, zeros for any other), the carry at 36-37 (`keys`), the
/// ladder's head at state cells 30-31, and the signed terms ingest (`ld_terms`) holds it to the K_verdict and query it
/// takes. 348,853 instructions (354,832 compiled for 2^19). Was
/// c49b92408eacc1bb0f2c95649f589e3a63f6cf653367a0ebb5f60f65d1ff6275.
///
/// Re-pinned for the authority fact's network: the carry holds it to the named network's digest
/// (`facts::network(facts::NETWORK)`, constants `CA_NET`), as V2's `authority_fact_of` and Core's authority evidence
/// name it (`AuthorityFacts::network_id`, the network's name, held to the network verified and mapped to its pinned
/// set in `peer_lineage`), no longer to the setups' network (the register's pinned set, the network V2's carry
/// states). 348,857 instructions (354,836 compiled for 2^19). Was
/// a84fa07d8eb2d687946f58e845074cd18e6e88c41b209d807f01d6f9afe939ea.
///
/// Re-pinned for the setups' network: the carry holds it (the register's history's network, its claims' set) to the
/// chain's pinned set, the set every leg's vault state is pinned to, as Core ties them (the claim binds the canonical
/// set of the committed network, economic/claim.rs `root_register_storage_set_id` 177, 234, economic/peer_lineage.rs
/// 1244; the position's cells under the register's pinned set, sofi/registration.rs 109-132; a leg's vault state
/// pinned to P's set, sofi/validation.rs 2534, 2678, 2804). 348,857 instructions (354,836 compiled for 2^19): the two
/// equalities cost no instruction. Was 909c8a3395c788cdf3fc87735602e42ffcf8cb3f68bfe6b03166b5280eaca2a6.
///
/// Re-pinned for the trader's parent made mandatory (`cross.rs` `XN_PARENT`, `CA_PCHECK`): the first leg's values
/// node always verifies the trader's parent carry as a second child (`pq_on == 1`), and the carry always holds the
/// parent the chain states to its own fields (`pc_on == 1`), so a carry without its trader's parent, or with another
/// register's carry, is refused by constraint. 348,853 instructions (354,832 compiled for 2^19). Was
/// fd4fc6152cbf3a0fc10d6d4207fa6576746002de3e6aa1138ebbbf6a6d36598a.
///
/// Re-pinned for the SoFi cell reader (mark 42, `sp_ce`, `guests/sofi_cell.py`): a cell's Final reading in segments,
/// the route at counters M gives, the value into the entry id's and the copies' streams, the leader's link and two
/// later links with their openings, ending with F_cell. `sp_m` adds `58 sp_ce` (42), at most one piece. 359,395
/// instructions (365,374 compiled for 2^19). Was 4f2304848c3f25d5c0c5f7fa1110306f9cbcf5e99932768a51c0f8ab1b1358d7.
///
/// Re-pinned for the ladder's cells (`Ingest::Cell`, arm `ld_ice`; state cell 23 the cells owed): the head names every
/// cell Core relies on for the position (K_ful(q), K_root(q), each leg's attempt cell, the computed leg's start and match
/// cells through E64, the signed leg's verdict cell through Dv) as elements of the pinned set, key, seed and value id;
/// each F_cell ingested divides its element out; the discharge requires none owed. 360,481 instructions (366,460
/// compiled for 2^19). Was 0a508882140e00ace5fbdcabad8c45d0e1fd78f5a19099929cc94cf4f83b8b52.
///
/// Re-pinned for the verdict reader (mark 43, `sp_vd`, `guests/sofi_verdict.py`): an escrow verdict at its verdict
/// cell read in segments to F_verdict (its entry id, K_verdict, the outcome), each SPX256f signature verified in the
/// segment holding its bytes, Core's `verdict_authority` by constraint. `sp_m = ... + 56 sp_rv + 59 sp_vd`, at most one
/// piece. 351,518 instructions (357,497 compiled for 2^19). Was
/// 4f2304848c3f25d5c0c5f7fa1110306f9cbcf5e99932768a51c0f8ab1b1358d7.
///
/// Re-pinned for the ladder's verdict arm (`ld_verdict`, flag `ld_ivd`): F_verdict's K_verdict and outcome are the
/// carry's Dv, state cell 32 the verdict taken; the discharge requires it whenever Dv is not zero. 351,638 instructions
/// (357,617 compiled for 2^19). Was 150462d2dd418cc2d12208e3e0fbfb48de9ee11d2e260cdffbf3bbf28b58f09e.
///
/// Re-pinned for the SoFi cell reader's before-entry arm (mark 42, `guests/sofi_cell.py`): every entry the leader
/// holds before its copy read in full, its entry digest in a stream of its own (segmented), the leader's running hash
/// folded over them, each with its proof of no copy (too short, prefix, tail, field byte, no varint fits) or, for a
/// copy, its value's id owed refused (F_cell's refusals owed). 361,476 instructions (367,455 compiled for 2^19). Was
/// 0a508882140e00ace5fbdcabad8c45d0e1fd78f5a19099929cc94cf4f83b8b52.
///
/// Re-pinned once after merging the verdict reader (feat/sofi-verdict) and the before-entry arm (feat/sofi-cell-before)
/// and closing the ladder's two value-id slots: `sp_vd` excluded with `sp_ce` (`sp_m` 42 or 43); the ladder's arms
/// `ld_ice` (7), `ld_ivd` (8), `ld_icl` (9, F_claim, mark 16: the carry's claim, state cells 33-34); F_verdict's and
/// F_claim's ingests multiply a tie `(z + horner(al, [54 or 55, the entry id]))` into the cells owed, the verdict or
/// fulfillment cell's ingest divides the tie of its value id out; F_claim states F's envelope's cell-entry id (a sixth
/// stream in `guests/sofi_claim.py`, 43 cells), the carry opening its 43 cells. 365,687 instructions (371,666 compiled
/// for 2^19). Was 3dcb9e09b1a5f332d9ada95453672bec6b617ba709fb0782bb9a23c42c21a9c7 on feat/sofi-proofs (e704758a on
/// feat/sofi-verdict, 435a4935 on feat/sofi-cell-before).
///
/// Re-pinned for the ladder's branch by Core's rule (`resolve_position`): the head opens the carry's owed digest to the
/// branch it states (state cell 35), `ld_verdict`'s lost arm (`ld_vlost`: the verdict's K_verdict with the release's
/// outcome is Dv, its outcome another) sets state cell 36, and the discharge holds Realized to no verdict lost and Void
/// to one. 365,777 instructions (371,756 compiled for 2^19). Was
/// 09d1f97acdb9227047302cb072fab24b16d9b23932615e871a8187ac878f4fc3.
///
/// Re-pinned for a computed leg's verdict lost (Core's `ComputedCellRead::standing_for`): the consumer (mark 36) no
/// longer holds the terms' query to the duel's label; the ladder's head reads the label E64 holds (`ld_clab`) and sets
/// state cell 37 when it is not Dc's query (`ld_clost`), and the discharge holds Realized to neither verdict lost and
/// Void to one. 365,829 instructions (371,808 compiled for 2^19). Was
/// c667a50d245c0158b0de43350dda1a584d2578d69031f3c6e7d0dbef6382f323.
///
/// Re-pinned for the refusal reader (mark 44, `sp_rf`, `guests/sofi_refusal.py`; `sp_m = ... + 60 sp_rf`, at most one
/// piece): a value's refusal at a cell kind, its leading bytes no head the kind's recognizer reads on, read in segments
/// to F_refusal (the kind's namespace, the value's entry id); and the ladder's refusal arm (`ld_refusal`, flag `ld_irf`,
/// 10): F_refusal's id folded into state cells 35-36 as F_cell folds its refusals owed, its kind in cell 37; `ld_cell`
/// requires F_cell's refusals owed to equal that fold, of its kind, and clears both. 366,664 instructions (372,643
/// compiled for 2^19). Was 09d1f97acdb9227047302cb072fab24b16d9b23932615e871a8187ac878f4fc3 (on
/// feat/sofi-refusals).
///
/// Re-pinned with the refusal reader taken out (no mark 44, no `sp_rf`): the cell reader folds each refused copy's
/// value's head cell (its first bytes, at most two, and their count) beside its id into F_cell's refusals owed, the
/// value read once; `ld_refusal` takes one owed copy with no child, its id and head cell hinted, `rf_refused`
/// (`guests/sofi_refusal.py`) holding the head to no head of the kind's, folded as F_cell folds. 366,205 instructions
/// (372,184 compiled for 2^19). Was 712e485cecb46896909302c6c195c7377ff54c56701ff8812ea9a71afda11429.
///
/// Re-pinned for the merge of feat/sofi-refusals (4b398dc20) over the branch by Core's rule: the economic statement's
/// 38 cells are V2's too, so the ladder state gets no new cell; cell 35 packs the branch bit, g * the computed verdict
/// lost bit, g^2 * the signed verdict lost bit and g^8 * the refusals' kind (`ld_flags`, hint `ld_flg`, held by every
/// node reading it), and the refusals taken move to cells 36-37. 366,417 instructions (372,396 compiled for 2^19). Was
/// 098d020fad18b2a477efe0899426dc543c262d86d97bd33036f2e80c80017a1c (76b981ed on feat/sofi-refusals).
///
/// Re-pinned for the cell reader's refused-copy head (mark 42, `guests/sofi_cell.py`): a copy's value's head cell is
/// read at the entry's start, where the value begins, into a new state cell CE_HD (the state 61 cells), and the
/// refusals owed fold that cell. Before, it was read where the value-id stream resumed, which past a segment boundary
/// is the segment's start: a refused copy longer than a segment failed to prove (any Core verdict, about 50 KB), and a
/// prover choosing segment ends could state a copy's head as later bytes of its value. 366,440 instructions (372,419
/// compiled for 2^19). Was b23486c89896de845ea79f0304ef51d23ccfa43d3aea73b17b0a0b8f63a38c4d.
///
/// Re-pinned with the program stripped to what DSM needs (owner, 2026-12-20): the cell reader (mark 42, `Ingest::Cell`,
/// the cells owed, the before-entry arm), the refusals and the duel (mark 24, with the consumer, marks 34-36) are taken
/// out. Finality is Core's live read when the step is made, and later steps inherit it; unsigned storage evidence in a
/// proof only showed prover-chosen bytes agreeing with each other. The ladder decides the branch by Core's
/// `resolve_position` from the kept facts: a signed leg's verdict (mark 43) on the release's outcome is Realized, on
/// another Void, taken once; a computed escrow leg has no carry (its branch is its outcome program's to decide), so the
/// carry's cells 26-27 are one and one. F_claim is back to 41 cells, the anchor 24. 333,094 instructions (339,073
/// compiled for 2^19). Was 05461970ef6b009a974906cd1c369d34cb033b67fd7597b4ee2b06bd9f9a0e5c.
#[test]
fn the_sofi_program_is_pinned() {
    assert_eq!(hex_iv(GuestVersion::V3), THIRD_PROGRAM_IV);
}

const THIRD_PROGRAM_IV: &str = "ca4b912961f29b070bba9e2bcce3761d2eacc3b4bf76f4d46d7d4cbda9c7e09c";

const SECOND_PROGRAM_IV: &str = "e2991da8a2b620f20de3ec323c0fd5651f3295f9795c94fa3c80b70c4eedfddf";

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
    for v in [GuestVersion::V1, GuestVersion::V2, GuestVersion::V3] {
        for other in [BETA_VAULT_ENGINE_FIRST_PROGRAM_IV, EARLIER_RESEARCH_FIRST_PROGRAM_IV] {
            assert_ne!(hex_iv(v), other, "{v:?} under this engine has an IV another engine's verifier holds");
        }
    }
    assert_ne!(hex_iv(GuestVersion::V1), hex_iv(GuestVersion::V2), "the two programs are one");
    assert_ne!(hex_iv(GuestVersion::V1), hex_iv(GuestVersion::V3), "the first and third programs are one");
    assert_ne!(hex_iv(GuestVersion::V2), hex_iv(GuestVersion::V3), "the second and third programs are one");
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
/// the credit successor leaf of Core's credit (a facts proof stating one fact); concatenating children's lists is the
/// progression test's (facts 1-2, 1-3, reordered, one more).
#[test]
fn a_facts_node_takes_only_facts_children() {
    StableProver::init();
    let f = vault_step::econ::vector_fields(ECONOMIC_CREDIT_VECTOR).expect("the credit vector");
    let a = vault_step::econ_program::credit_vector_payer(&f).expect("A's debit at 2");
    let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit");
    let c = vault_step::econ_program::credit_vector_inputs(&f, &payer).expect("B's credit at 1");
    let evidence = vault_step::econ_program::credit_vector_object(&f, "DSM/economic-dsm-successor-evidence/v1", &c.manifest.successor_addr)
        .expect("B's successor evidence")
        .to_vec();
    let (key, signed) = (c.authority.key, vault_step::econ_program::credit_sign_digest(&c));
    let fact = vault_step::econ_final_program::credit_successor_fact_unchecked(&evidence, &key, &signed);
    let node = |children: &[(EconomicClaims, AggregateProof)], facts: EconomicFacts| {
        aggregate_economic_work::<StableProver>(children, 1, EconomicWork::Facts(&facts)).map(|(claims, proof, _)| (claims, proof))
    };
    let none = EconomicFacts { kids: vec![], authority: None, successor: None, credit_successor: None, faucet_successor: None, release_run: None, source: None, successor_run: None, reserve: None };
    let leaf = node(&[], EconomicFacts { credit_successor: Some((evidence, key, signed)), ..none.clone() }).expect("the credit successor leaf");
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

/// Research build: Core's authority evidence (100,294 bytes) read in segments (`guests/auth_seg.py`, mark 10) and a
/// facts node over the run states its fact, the one the merge owes for Core's step: the evidence hashed to its
/// address, its structure Core's, P0 to P5 checked, each signature verified in the segment holding its bytes. Changed
/// where Core's checks read it, and read under the walk of the original (the reference has none for the changed
/// bytes), the segment holding the change does not prove.
#[test]
fn an_authority_leaf_proves_cores_evidence() {
    use vault_step::authority_seg_program as ap;
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let first = vault_step::econ::vector_first(&fields).expect("position 1").0;
    let evidence = first.authority.to_vec();
    let position = crate::authority::position_of(first.manifest).expect("the manifest");
    let fact = vault_step::econ_final_program::authority_fact_of(&evidence).expect("Core accepts its evidence");
    let t = std::time::Instant::now();
    let (claims, proof) =
        crate::authority::leaf::<StableProver>(&evidence, &first.genesis, &first.device, &position).expect("Core's evidence");
    eprintln!("AUTHORITY leaf: {} ms with its run", t.elapsed().as_millis());
    assert_eq!(claims.economic.map(|e| e.network), Some(vault_step::facts::list(&[fact])));
    assert!(proof.verify_economic(&claims), "the authority leaf verifies");
    let walk = ap::resolve(&evidence, &first.genesis, &first.device, &position).expect("Core's evidence").walk;
    let changed = |what: &str, at: usize, to: u8| {
        let mut e = evidence.clone();
        e[at] = to;
        assert_ne!(e, evidence);
        // Each segment alone (the first from the start): the changed byte lies in one, which does not prove.
        let plan = ap::Plan::new(&e, &walk, &ap::planned_cuts(&e, &walk, &ap::BUDGET));
        for index in 0..plan.segments.len() {
            let seg = EconomicAuthoritySegment { evidence: &e, plan: &plan, index, fact, child: None };
            if let Err(err) = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::AuthoritySegment(&seg)) {
                assert_eq!(err, AggregateError::ProvingFailed, "{what}");
                return;
            }
        }
        panic!("{what}: every segment proved");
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
        let facts = EconomicFacts { kids: vec![], authority: None, successor: Some((evidence, key, signed)), credit_successor: None, faucet_successor: None, release_run: None, source: None, successor_run: None, reserve: None };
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
    // The transfer's tag 39 made 37, a tag no arm of the read takes: the read goes on as a transfer's and the
    // transfer arm's tag check (guests/succ_seg.py:1083, `assert w[16] == 39`) refuses it. 39 ^ 1 is 38, an escrow
    // vault creation's tag, which the SoFi arm takes since a711ff959; that read is not this check's.
    let mut e = evidence.clone();
    e[106] ^= 2;
    assert_eq!(e[106], 37);
    assert_eq!(node(e).err(), Some(AggregateError::ProvingFailed), "an operation that is not a transfer");
}

/// Research build: a transfer's operation tag (byte 106 of Core's successor evidence, 39) forged to a SoFi operation's
/// (34 a setup, 35 a market vault creation, 38 an escrow vault creation), read in segments. The hints are a forging
/// prover's: the planner follows the bytes, so the read takes the SoFi tag arm (`ss_optag` k 4, which takes 34, 35
/// and 38) and then the SoFi head arm of that kind (`ss_sofi`). The head's first check is its length behind the tag,
/// `ss_b4(src, p, 242, 0, 0, 0)` (guests/succ_seg.py:2176, a setup's body) or `ss_b4(src, p, 50, 1, 0, 0)` (2209, a
/// market vault creation's preimage; 2298, an escrow vault creation's), whose first assertion `assert w[16] == b0`
/// (succ_seg.py:1932) refuses: the transfer's bytes there are its recipient device's length, 32. The segment holding
/// the tag does not prove; the honest evidence's does. The executor names it: a write-once conflict in `ss_b4`, the
/// constant 0xf2 (242) or 0x32 (50) against the evidence's 0x20 (32).
#[test]
fn a_transfer_whose_tag_is_forged_to_a_sofi_tag_is_refused_in_segments() {
    use vault_step::successor_seg_program as sp;
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let [a, _] = vault_step::econ::vector_steps(&fields).expect("two steps");
    let debit = vault_step::econ::debit_step(&a).expect("Core's step at 2");
    let (key, signed) = (debit.owed[3].key, debit.owed[3].message);
    let evidence = a.successor.to_vec();
    assert_eq!(evidence[106], 39, "a transfer's tag");
    // The bytes the SoFi head arm's first check reads: the recipient device's length, not a SoFi head's.
    assert_eq!(evidence[107..111], [32, 0, 0, 0], "the transfer's recipient device's length");
    let cuts = [20_000u64, 40_000];
    let segment0 = |e: &[u8]| {
        let plan = sp::Plan::new(e, &cuts);
        assert!(plan.segments[0].to.p > 111, "segment 0 holds the tag and the head's length");
        let seg = EconomicSuccessorSegment { evidence: e, plan: &plan, index: 0, key, signed, credit: false, child: None };
        aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::SuccessorSegment(&seg)).map(|(claims, proof, _)| (claims, proof))
    };
    let (claims, proof) = segment0(&evidence).expect("the honest transfer's segment 0");
    assert!(proof.verify_economic(&claims), "the honest segment verifies");
    for (tag, check) in [
        (34u8, "ss_b4(src, p, 242, 0, 0, 0) at succ_seg.py:2176: assert w[16] == b0 (succ_seg.py:1932), 32 is not 242"),
        (35, "ss_b4(src, p, 50, 1, 0, 0) at succ_seg.py:2209: assert w[16] == b0 (succ_seg.py:1932), 32 is not 50"),
        (38, "ss_b4(src, p, 50, 1, 0, 0) at succ_seg.py:2298: assert w[16] == b0 (succ_seg.py:1932), 32 is not 50"),
    ] {
        let mut e = evidence.clone();
        e[106] = tag;
        assert_eq!(segment0(&e).err(), Some(AggregateError::ProvingFailed), "tag {tag}: refused by {check}");
        eprintln!("SUCCESSOR transfer tag forged to {tag}: segment 0 refused by {check}");
    }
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
        let facts = EconomicFacts { kids: vec![], authority: None, successor: Some((evidence, key, signed)), credit_successor: None, faucet_successor: None, release_run: None, source: None, successor_run: None, reserve: None };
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
            release_run: None,
            source: None,
            reserve: None,
            successor_run: None,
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
        match node(e.clone()).err() {
            Some(AggregateError::ProvingFailed) => {}
            // The planner weighs the changed bytes past one proof's budget (another operation's fields read as a
            // transfer's, its carried policy's keys at the key weight), so the leaf refuses before proving; read in
            // the planner's segments, as the SDK proves it, it has no proof either.
            Some(AggregateError::InvalidInput(why)) if why.contains("past one proof's budget") => {
                let r = crate::successor::prove::<StableProver>(&e, key, signed, crate::successor::Of::Faucet);
                assert!(r.is_err(), "{what}: read in segments");
            }
            other => panic!("{what}: {other:?}"),
        }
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

/// Research build: Core's reserve release of position 1 (201,868 bytes) read in segments (`guests/rel_seg.py`,
/// `crate::release::prove`), and a facts node over the whole run states its fact: its address, its signing digest, its
/// entry's and the entry's evidence address, each hashed once from the one copy of its bytes, its fields as Core
/// checks them from R_0, each signature verified in the segment holding its bytes. A segment over the release changed
/// where Core reads it, or anywhere a digest covers (the entry's evidence and its two signatures, the entry's other
/// keys, either signature, the release signature's header), does not prove.
#[test]
fn a_release_run_proves_cores_release() {
    use vault_step::release_seg_program as rp;
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let envelope = fields["first_release"].to_vec();
    let fact = vault_step::econ_final_program::release_fact_of(&envelope).expect("Core accepts it");
    assert_eq!(rp::resolve(&envelope).expect("the reference reads it").fact(), fact);
    let t = std::time::Instant::now();
    let run = crate::release::prove::<StableProver>(&envelope).expect("Core's release");
    for (i, (part, (stats, ms))) in run.parts.iter().zip(&run.stats).enumerate() {
        eprintln!("RELEASE {i} {part:?}: {ms} ms, cycles={}, committed={}", stats.cycles, stats.total_committed);
    }
    let (claims, proof) = crate::release::leaf_over::<StableProver>(run.run().clone()).expect("the release leaf");
    eprintln!("RELEASE run and leaf: {} ms, {} proofs", t.elapsed().as_millis(), run.proofs.len() + 1);
    assert_eq!(claims.economic.map(|e| e.network), Some(vault_step::facts::list(&[fact])));
    assert!(proof.verify_economic(&claims), "the release leaf verifies");
    for (c, p) in &run.proofs {
        assert!(p.verify_economic(c), "each segment proof verifies");
    }
    // The honest plan's segment holding `at`, over the release with that byte changed: refused.
    let plan = rp::Plan::new(&envelope, &run.cuts);
    let holding = |at: usize| {
        plan.segments.iter().position(|s| s.from.p as usize <= at && at < s.to.p as usize).expect("a segment holds every byte")
    };
    let changed = |what: &str, at: usize| {
        let mut e = envelope.clone();
        e[at] ^= 1;
        let index = holding(at);
        let seg = EconomicReleaseSegment { envelope: &e, plan: &plan, index, fact, child: None };
        let out = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::ReleaseSegment(&seg));
        assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{what} (segment {index})");
    };
    let (rs, es) = (vault_step::econ_final_program::RELEASE_SIG_AT, vault_step::econ_final_program::RELEASE_ENTRY_SIG_AT);
    for at in [rs, rs + 21, rs + 22, rs + 30_000, rs + vault_step::spx::SIG_BYTES - 1, es, es + 30_000, es + vault_step::spx::SIG_BYTES - 1] {
        changed("a changed byte of a signature", at);
    }
    changed("another header of the release's signature", rs - 2);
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
    // The facts node takes only a whole run: a run's first segment alone (not ended) is refused, and a child of
    // another mark (an authority leaf) is refused.
    let first = run.proofs[0].clone();
    assert_eq!(crate::release::leaf_over::<StableProver>(first).err(), Some(AggregateError::ProvingFailed), "a run not ended");
    let not_a_run =
        crate::authority::leaf_of::<StableProver>(&vault_step::econ::vector_first(&fields).expect("position 1").0).expect("an authority leaf");
    assert_eq!(crate::release::leaf_over::<StableProver>(not_a_run).err(), Some(AggregateError::ProvingFailed), "a child that is no run");
}

/// Research build: ranges of a reserve release's read join only where one ends and the next starts, as authority
/// ranges do (`authority_ranges_join_only_where_one_ends_and_the_next_starts`): a segment alone told it is the first,
/// a join with its children swapped, a join whose second range is from the start, and a join onto another release's
/// segment are refused, by the program and by the node's own checks.
#[test]
fn release_ranges_join_only_where_one_ends_and_the_next_starts() {
    use vault_step::release_seg_program as rp;
    const ROWS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/release_range.bin");
    StableProver::init();
    let f = vault_step::econ::vector_fields(ROWS).expect("the rows");
    let row = |name: &str| {
        let e: &'static [u8] = f[format!("{name}_release").as_str()];
        let fact = rp::resolve(e).expect("Core accepts it").fact();
        (e, rp::Plan::planned(e), fact)
    };
    let work = |kids: &[(EconomicClaims, AggregateProof)], w: EconomicWork<'_>| {
        aggregate_economic_work::<StableProver>(kids, 1, w).map(|(c, p, _)| (c, p))
    };
    let refused = |what: &str, out: Result<(EconomicClaims, AggregateProof), AggregateError>| {
        assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{what}");
    };
    let forge = |name: &'static str, value: u128| {
        FORGE.with(|forge| *forge.borrow_mut() = Some(Box::new(move |hints: &mut Hints| *hints.entry_mut(name, 0) = vec![F128::from(value)])));
    };
    let (e, plan, fact) = row("c1");
    let (e_b, plan_b, fact_b) = row("c2");
    let n = plan.segments.len();
    assert!(n >= 2 && plan.signs(1), "a release's second segment verifies a signature");
    let seg = |index: usize, child: Option<usize>| EconomicReleaseSegment { envelope: e, plan: &plan, index, fact, child };
    let r0 = work(&[], EconomicWork::ReleaseSegment(&seg(0, None))).expect("segment 0");
    let a1 = work(&[], EconomicWork::ReleaseSegment(&seg(1, None))).expect("segment 1 alone");
    let seg_b = EconomicReleaseSegment { envelope: e_b, plan: &plan_b, index: 1, fact: fact_b, child: None };
    let b1 = work(&[], EconomicWork::ReleaseSegment(&seg_b)).expect("another release's segment 1 alone");
    let joined = work(&[r0.clone(), a1.clone()], EconomicWork::ReleaseJoin(0, 1)).expect("the join");
    let st = |x: &(EconomicClaims, AggregateProof)| x.0.economic.expect("a statement");
    assert_eq!(st(&joined).kind, EconomicKind::ReleaseSegment);
    assert_eq!((st(&a1).device[0], st(&a1).device[16]), (0, u8::from(n == 2)), "a segment alone: not from the start");

    // A segment alone told it is the first: the state it starts from is not the start state.
    forge("rr_first", 1);
    let mut stated = st(&a1);
    stated.device[0] = 1;
    super::hints::STATES.set(Some(stated));
    refused("segment 1 alone as the first", work(&[], EconomicWork::ReleaseSegment(&seg(1, None))));
    // A segment alone stated as from the start.
    super::hints::STATES.set(Some(stated));
    refused("segment 1 alone stated as from the start", work(&[], EconomicWork::ReleaseSegment(&seg(1, None))));
    // A release segment told it is an authority segment (ag_rel 0): it does not read as one.
    forge("ag_rel", 0);
    refused("a release segment read as authority evidence", work(&[], EconomicWork::ReleaseSegment(&seg(0, None))));
    // The facts node over a range not from the start.
    let facts = EconomicFacts { release_run: Some(0), ..e_facts(vec![]) };
    refused("facts over segment 1 alone", work(std::slice::from_ref(&a1), EconomicWork::Facts(&facts)));
    // Joins: the children swapped (the first ended or not from the start), the second from the start, the second
    // another release's.
    FORGE.with(|forge| {
        *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| {
            *hints.entry_mut("ag_left", 0) = vec![count(1)];
            *hints.entry_mut("ag_right", 0) = vec![count(0)];
        }))
    });
    refused("the join's children swapped", work(&[r0.clone(), a1.clone()], EconomicWork::ReleaseJoin(0, 1)));
    FORGE.with(|forge| *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| *hints.entry_mut("ag_right", 0) = vec![count(0)])));
    refused("a join whose second range is from the start", work(&[r0.clone(), a1.clone()], EconomicWork::ReleaseJoin(0, 1)));
    FORGE.with(|forge| *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| *hints.entry_mut("ag_right", 0) = vec![count(2)])));
    refused("a join onto another release's segment", work(&[r0.clone(), a1.clone(), b1.clone()], EconomicWork::ReleaseJoin(0, 1)));
    // A join of release ranges told they are authority ranges (mark 10): the children are of mark 11.
    forge("ag_rel", 0);
    refused("a join of release ranges as authority ranges", work(&[r0.clone(), a1.clone()], EconomicWork::ReleaseJoin(0, 1)));
    // The node's own checks refuse these before proving.
    for (what, kids, w) in [
        ("swapped", vec![a1.clone(), r0.clone()], EconomicWork::ReleaseJoin(0, 1)),
        ("onto another release's segment", vec![r0.clone(), b1.clone()], EconomicWork::ReleaseJoin(0, 1)),
    ] {
        assert!(matches!(work(&kids, w).err(), Some(AggregateError::InvalidInput(_))), "a join {what}");
    }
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
        release_run: None,
        source: None,
        reserve: None,
        successor_run: None,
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

    // The owed list, [F_auth, F_fsucc, F_res], from two leaves and the reserve-lineage carry RC_1 the release makes:
    // each leaf verifies the signatures in its own evidence (the authority's two, the device's S2), the release leaf
    // under RC_1 the release's two, and F_res is RC_1's fact.
    // (the authority's two, the device's S2, the release's two), and the merge verified S1. No signature is a fact.
    let o = &faucet.owed;
    let leaf_a = crate::authority::leaf_of::<StableProver>(&first).expect("the authority leaf");
    let fa = list_of(&leaf_a);
    let fa_fact = vault_step::econ_final_program::authority_fact_of(first.authority).expect("Core's authority");
    assert_eq!(fa, vault_step::facts::list(&[fa_fact]));
    let succ = vault_step::econ_final_program::faucet_successor_fact_unchecked(first.successor, &o[3].key, &o[3].message);
    let b = timed(
        "faucet successor leaf",
        work(&[], EconomicWork::Facts(&EconomicFacts { faucet_successor: Some((first.successor.to_vec(), o[3].key, o[3].message)), ..facts(vec![]) })),
    );
    let rc1 = crate::reserve::extend::<StableProver>(None, release, &vault_step::history::Fixed::default().siblings(1))
        .unwrap_or_else(|e| panic!("RC_1: {e:?}"))
        .carry;
    let rel = vault_step::reserve::claim_fact(&crate::reserve::verify(&rc1.0, &rc1.1).expect("RC_1 verifies")).expect("F_res");
    // RC_1 as a facts child alone: its fact F_res.
    let r = timed("F_res from RC_1", work(std::slice::from_ref(&rc1), EconomicWork::Facts(&EconomicFacts { reserve: Some(0), ..facts(vec![]) })));
    assert_eq!(list_of(&r), vault_step::facts::list(&[rel]));
    let n2 = timed("facts 1-2", work(&[leaf_a.clone(), b.clone()], EconomicWork::Facts(&facts(vec![(0, vec![fa_fact]), (1, vec![succ])]))));
    let l12 = vec![fa_fact, succ];
    let all = timed(
        "facts 1-3",
        work(&[n2.clone(), rc1.clone()], EconomicWork::Facts(&EconomicFacts { kids: vec![(0, l12.clone())], reserve: Some(1), ..facts(vec![]) })),
    );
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
    let one = crate::authority::leaf_of::<StableProver>(&first).expect("the authority leaf again");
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
    // The reserve-lineage carry of this claim's own release (mark 8, position 1, owing nothing) is no register carry:
    // the step's parent arm takes mark 3 alone.
    assert_eq!(
        economic(std::slice::from_ref(&rc1), EconomicStep { step: EconomicStepKind::Debit(debit.clone()), position_prev: 1, root_prev: a.root_prev })
            .err(),
        Some(AggregateError::ProvingFailed),
        "RC_1 as the parent of the transfer at position 2"
    );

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
    // A facts node takes K_2 as a child and states the source fact of its cells: its network, register, position
    // and terms. A carry still owing facts, a step and a facts proof are refused.
    let src = timed("facts: K_2 as a source", work(std::slice::from_ref(&k2), EconomicWork::Facts(&EconomicFacts { source: Some(0), ..facts(vec![]) })));
    let src_fact = vault_step::credit_facts::source(&s2.network, &s2.genesis, &s2.device, s2.position, &s2.anchors);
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
    assert_eq!(accept_head(&rc1.0, &rc1.1, &reads("q1")).err(), Some(HeadRefused::NotACarry), "a reserve-lineage carry");
    assert_eq!(
        crate::endpoint::accept_head_from(&s1, &rc1.0, &rc1.1, &reads("q1"), None).err(),
        Some(HeadRefused::NotACarry),
        "a reserve-lineage carry, from the kept K_1"
    );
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

    // The merge: B's claim at 1, the credit's owed values. The carry owes the register's authority facts, the
    // credit's successor and the payer's carry.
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
    let facts = vault_step::econ_final_program::owed_facts(&step_slot, &merge_owed, &fin);
    assert_eq!(facts.len(), 3, "the authority's fact, the credit successor's, the source");
    assert_eq!(listed, facts.iter().fold(vault_step::facts::empty(), |l, x| vault_step::facts::append(&l, x)));
    // Another payer position than the step's statement holds is refused.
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
/// (its embedded parent among them) equal to the C it carries, the operation digest, the embedded parent as the
/// evidence holds it, the device's signature verified in the evidence's bytes, and what Core holds of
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
        &c.embedded_parent,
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
        let facts = EconomicFacts { kids: vec![], authority: None, successor: None, credit_successor: Some((evidence, key, signed)), faucet_successor: None, release_run: None, source: None, successor_run: None, reserve: None };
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
        release_run: None,
        source: None,
        reserve: None,
        successor_run: None,
    };
    assert!(matches!(aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&both)), Err(AggregateError::InvalidInput(_))));
}

#[test]
fn the_node_program_size() {
    for v in [GuestVersion::V1, GuestVersion::V2, GuestVersion::V3] {
        let c = crate::guest::compile_guest(v, 20);
        eprintln!("{v:?}: {} instructions (padded {})", c.code_len(), c.prog.len());
    }
    // The third program at each size its own compile may assume (its bytecode's log size is baked into it).
    for kbc in [18, 19] {
        let c = crate::guest::compile_guest(GuestVersion::V3, kbc);
        eprintln!("V3 compiled for 2^{kbc}: {} instructions (padded {})", c.code_len(), c.prog.len());
    }
}

/// Research build: authority evidence read in segments (`guests/auth_seg.py`, statement mark 10). A segment standing
/// alone states its range from the state it starts at, never from the evidence's start; a join takes a range not
/// ended and the range starting where it ends, not at the start; a facts node takes only a range from the start to
/// the end. Each forged below is refused by the program, not by the node's own checks.
#[test]
fn authority_ranges_join_only_where_one_ends_and_the_next_starts() {
    use vault_step::authority_seg_program as ap;
    const ROWS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/authority_range.bin");
    StableProver::init();
    let f = vault_step::econ::vector_fields(ROWS).expect("the rows");
    let row = |name: &str| {
        let g = |k: &str| -> &'static [u8] { f[format!("{name}_{k}").as_str()] };
        let d = |k: &str| -> [u8; 32] { g(k).try_into().expect("32 bytes") };
        let e = g("evidence");
        let r = ap::resolve(e, &d("genesis"), &d("device"), &d("position")).expect("Core accepts it");
        let plan = ap::Plan::planned(e, &r.walk);
        (e, plan, r.fact())
    };
    let work = |kids: &[(EconomicClaims, AggregateProof)], w: EconomicWork<'_>| {
        aggregate_economic_work::<StableProver>(kids, 1, w).map(|(c, p, _)| (c, p))
    };
    let refused = |what: &str, out: Result<(EconomicClaims, AggregateProof), AggregateError>| {
        assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{what}");
    };
    let forge = |name: &'static str, value: u128| {
        FORGE.with(|forge| *forge.borrow_mut() = Some(Box::new(move |hints: &mut Hints| *hints.entry_mut(name, 0) = vec![F128::from(value)])));
    };
    let (e, plan, fact) = row("two_a");
    // Another identity's evidence (two_a's other device, two_b, has two_a's first segment byte for byte, so its
    // second segment does join onto two_a's first: that run is two_b's evidence, and states two_b's fact).
    let (e_b, plan_b, fact_b) = row("single");
    assert_eq!(plan.segments.len(), 2);
    let seg = |index: usize, child: Option<usize>| EconomicAuthoritySegment { evidence: e, plan: &plan, index, fact, child };
    let r0 = work(&[], EconomicWork::AuthoritySegment(&seg(0, None))).expect("segment 0");
    let a1 = work(&[], EconomicWork::AuthoritySegment(&seg(1, None))).expect("segment 1 alone");
    let seg_b = EconomicAuthoritySegment { evidence: e_b, plan: &plan_b, index: 1, fact: fact_b, child: None };
    let b1 = work(&[], EconomicWork::AuthoritySegment(&seg_b)).expect("another identity's segment 1 alone");
    let run = work(&[r0.clone(), a1.clone()], EconomicWork::AuthorityJoin(0, 1)).expect("the join");
    let facts = EconomicFacts { authority: Some(0), ..e_facts(vec![]) };
    let leaf = work(std::slice::from_ref(&run), EconomicWork::Facts(&facts)).expect("the facts node over the join");
    assert_eq!(leaf.0.economic.expect("a list").network, vault_step::facts::list(&[fact]));
    let st = |n: &(EconomicClaims, AggregateProof)| n.0.economic.expect("a statement");
    assert_eq!((st(&a1).device[0], st(&a1).device[16]), (0, 1), "a segment alone: not from the start, ended");

    // A segment alone told it is the first: the state it starts from is not the start state.
    forge("as_first", 1);
    let mut stated = st(&a1);
    stated.device[0] = 1;
    super::hints::STATES.set(Some(stated));
    refused("segment 1 alone as the first", work(&[], EconomicWork::AuthoritySegment(&seg(1, None))));
    // A segment alone stated as from the start.
    super::hints::STATES.set(Some(stated));
    refused("segment 1 alone stated as from the start", work(&[], EconomicWork::AuthoritySegment(&seg(1, None))));
    // The facts node over a range not from the start.
    refused("facts over segment 1 alone", work(std::slice::from_ref(&a1), EconomicWork::Facts(&facts)));
    // Joins: the children swapped (the first ended), the second from the start, the second another evidence's.
    FORGE.with(|forge| {
        *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| {
            *hints.entry_mut("ag_left", 0) = vec![count(1)];
            *hints.entry_mut("ag_right", 0) = vec![count(0)];
        }))
    });
    refused("the join's children swapped", work(&[r0.clone(), a1.clone()], EconomicWork::AuthorityJoin(0, 1)));
    FORGE.with(|forge| *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| *hints.entry_mut("ag_right", 0) = vec![count(0)])));
    refused("a join whose second range is from the start", work(&[r0.clone(), a1.clone()], EconomicWork::AuthorityJoin(0, 1)));
    FORGE.with(|forge| *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| *hints.entry_mut("ag_right", 0) = vec![count(2)])));
    refused("a join onto another identity's segment", work(&[r0.clone(), a1.clone(), b1.clone()], EconomicWork::AuthorityJoin(0, 1)));
    // The node's own checks refuse these before proving.
    for (what, kids, w) in [
        ("swapped", vec![a1.clone(), r0.clone()], EconomicWork::AuthorityJoin(0, 1)),
        ("onto another identity's segment", vec![r0.clone(), b1.clone()], EconomicWork::AuthorityJoin(0, 1)),
    ] {
        assert!(matches!(work(&kids, w).err(), Some(AggregateError::InvalidInput(_))), "a join {what}");
    }
}

/// Research build: successor evidence read in a chain of segments (`guests/succ_seg.py`, statement mark 7). Each
/// segment after the first is bound to the run before it by that run's own proven statement: the same mark, not
/// ended, ending at the digest this segment starts from; the run's start and whether it starts at the evidence's
/// first byte are carried from it. A facts node takes the fact only from a run from the first byte to the last, or
/// reads the last segment itself over a run that ends where it starts.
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
    let none = EconomicFacts { kids: vec![], authority: None, successor: None, credit_successor: None, faucet_successor: None, release_run: None, source: None, successor_run: None, reserve: None };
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
    let stream::Operation::Transfer { to_device, to_genesis, amount, policy_commit, .. } = summary.operation else { panic!("a transfer") };
    let as_a_debit = vault_step::facts::Debit { to_device, to_genesis, policy_commit, amount, kind: vault_step::facts::KIND_TRANSFER };
    assert_eq!(
        st(&as_debit).genesis,
        vault_step::facts::successor(&summary.addr, &summary.c_dsm_plus, &summary.operation_digest, &c_key, &c_signed, &as_a_debit),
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
    // A run stated otherwise than its program wrote it: as ended, as a facts list, from another start.
    for (what, change) in [
        ("stated as ended", Box::new(|s: &mut EconomicStatement| s.device[16] = 1) as Box<dyn Fn(&mut EconomicStatement)>),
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
    // A facts node takes a run as nothing else: not as a child's list, not as a source.
    refused("the whole run as a facts child", work(std::slice::from_ref(&r2), EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fact])], ..none.clone() })));
    refused("the whole run as a credit's source", work(std::slice::from_ref(&r2), EconomicWork::Facts(&EconomicFacts { source: Some(0), ..none.clone() })));
}

// ── The narrowed credit, end to end ──────────────────────────────────────────
//
// Research build: the carry checks no acceptance bundle. A credit is proven by its step, its merge, one facts node
// (the register's authority where it is owed, the payee's own successor evidence, the payer's discharged carry as
// the source) and the discharge. Each attack below is refused by a named check of the programs, through the node
// that proves and verifies every proof.

pub(super) const REPEATED_VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit_repeated.bin");

pub(super) type ENode = (EconomicClaims, AggregateProof);
pub(super) type EMade = Result<(EconomicClaims, AggregateProof, isa::Stats), AggregateError>;

/// The node's proof made and verified.
pub(super) fn e_made(what: &str, out: EMade) -> ENode {
    let (claims, proof, stats) = out.unwrap_or_else(|e| panic!("{what}: {e:?}"));
    assert!(proof.verify_economic(&claims), "{what} verifies");
    eprintln!("NARROW {what}: cycles={}", stats.cycles);
    (claims, proof)
}

/// The node refuses: its program's run fails a check, so no proof is made.
pub(super) fn e_refused(what: &str, out: EMade) {
    assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{what}");
    eprintln!("NARROW refused: {what}");
}

/// The node refuses once `forge` edits the hints an honest prover gives.
pub(super) fn e_forged(what: &str, forge: impl FnOnce(&mut Hints) + 'static, run: impl FnOnce() -> EMade) {
    FORGE.with(|f| *f.borrow_mut() = Some(Box::new(forge)));
    e_refused(what, run());
}

fn e_work(kids: &[ENode], w: EconomicWork<'_>) -> EMade {
    aggregate_economic_work::<StableProver>(kids, 1, w)
}

pub(super) fn e_step(kids: &[ENode], step: &EconomicStep<'_>) -> EMade {
    aggregate_economic::<StableProver>(kids, vec![], vec![], None, OutputClaims::All, 1, &[], Some(step))
}

fn e_facts(kids: Vec<(usize, Vec<[u8; 32]>)>) -> EconomicFacts {
    EconomicFacts { kids, authority: None, successor: None, credit_successor: None, faucet_successor: None, release_run: None, source: None, successor_run: None, reserve: None }
}

fn e_entry(n: &ENode) -> vault_step::history::Entry {
    let s = n.0.economic.expect("a carry");
    vault_step::history::Entry { network: s.network, genesis: s.genesis, device: s.device, position: s.position, claim: s.claim, root: s.root }
}

/// A register's faucet claim at 1 proven to its carry K_1, owing nothing.
pub(super) fn e_faucet(first: &vault_step::econ::StepInputs<'_>, release: &[u8]) -> ENode {
    let faucet = vault_step::econ::faucet_step(first, release).expect("Core's faucet claim");
    let step = EconomicStep { step: EconomicStepKind::Faucet(faucet.clone()), position_prev: 0, root_prev: first.root_prev };
    let s1 = e_made("faucet step", e_step(&[], &step));
    let owed = vault_step::econ_final_program::Owed::of_faucet(&faucet);
    let history = vault_step::history::Fixed::default().siblings(1);
    let carry = e_made("faucet merge", e_work(&[s1], EconomicWork::Merge(&EconomicMerge { claim: first.claim.to_vec(), owed, history })));
    let o = &faucet.owed[3];
    let fa = vault_step::econ_final_program::authority_fact_of(first.authority).expect("Core's authority");
    let succ = vault_step::econ_final_program::faucet_successor_fact_unchecked(first.successor, &o.key, &o.message);
    // F_res from the reserve-lineage carry RC_1 the release makes (its release leaf verifies the release's two
    // signatures).
    let rc1 = crate::reserve::extend::<StableProver>(None, release, &vault_step::history::Fixed::default().siblings(1))
        .unwrap_or_else(|e| panic!("RC_1: {e:?}"))
        .carry;
    let la = crate::authority::leaf_of::<StableProver>(&first).expect("the authority leaf");
    let ls = e_made("faucet successor leaf", e_work(&[], EconomicWork::Facts(&EconomicFacts { faucet_successor: Some((first.successor.to_vec(), o.key, o.message)), ..e_facts(vec![]) })));
    let n2 = e_made("facts 1-2", e_work(&[la, ls], EconomicWork::Facts(&e_facts(vec![(0, vec![fa]), (1, vec![succ])]))));
    let all = e_made("facts 1-3", e_work(&[n2, rc1], EconomicWork::Facts(&EconomicFacts { reserve: Some(1), ..e_facts(vec![(0, vec![fa, succ])]) })));
    let k = e_made("faucet discharge", e_work(&[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })));
    assert_eq!(k.0.economic.expect("K_1").owed, [0; 32], "K_1 owes nothing");
    k
}

/// A debit's proofs from its parent carry: the step, the merge (a carry owing the successor's fact), the successor
/// leaf and the discharge (the carry owing nothing). The authority is inherited from the parent.
struct EDebit {
    step: ENode,
    merge: ENode,
    leaf: ENode,
    k: ENode,
}

fn e_debit(i: &vault_step::econ::StepInputs<'_>, parent: &ENode, history: &[[u8; 32]]) -> EDebit {
    let d = vault_step::econ::debit_step(i).expect("Core's debit");
    let es = EconomicStep { step: EconomicStepKind::Debit(d.clone()), position_prev: i.position_prev, root_prev: i.root_prev };
    let step = e_made("debit step", e_step(std::slice::from_ref(parent), &es));
    let owed = vault_step::econ_final_program::Owed::of(&d);
    let merge = e_made("debit merge", e_work(std::slice::from_ref(&step), EconomicWork::Merge(&EconomicMerge { claim: i.claim.to_vec(), owed, history: history.to_vec() })));
    let s2 = &d.owed[3];
    let leaf = e_made("debit successor leaf", e_work(&[], EconomicWork::Facts(&EconomicFacts { successor: Some((i.successor.to_vec(), s2.key, s2.message)), ..e_facts(vec![]) })));
    let k = e_made("debit discharge", e_work(&[merge.clone(), leaf.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })));
    assert_eq!(k.0.economic.expect("the carry").owed, [0; 32], "the debit's carry owes nothing");
    EDebit { step, merge, leaf, k }
}

/// The node of a depth-`depth` subtree of Core's economic SMT holding `leaves`, nothing else present.
fn e_subtree(depth: usize, leaves: &[([u8; 32], [u8; 32])]) -> [u8; 32] {
    use vault_step::reference::{HEIGHT, default_node, econ_node, get_bit};
    match leaves {
        [] => default_node(HEIGHT - depth),
        [(_, node)] if depth == HEIGHT => *node,
        _ => {
            let (l, r): (Vec<_>, Vec<_>) = leaves.iter().partition(|(k, _)| get_bit(k, depth) == 0);
            econ_node(&e_subtree(depth + 1, &l), &e_subtree(depth + 1, &r))
        }
    }
}

/// The 256 siblings of `key`, deepest first, in the tree holding `leaves`.
fn e_siblings(key: &[u8; 32], leaves: &[([u8; 32], [u8; 32])]) -> Vec<[u8; 32]> {
    use vault_step::reference::{HEIGHT, get_bit};
    let mut path = vec![[0u8; 32]; HEIGHT];
    for depth in 0..HEIGHT {
        let side: Vec<_> = leaves
            .iter()
            .filter(|(k, _)| (0..depth).all(|d| get_bit(k, d) == get_bit(key, d)) && get_bit(k, depth) != get_bit(key, depth))
            .copied()
            .collect();
        path[HEIGHT - 1 - depth] = e_subtree(depth + 1, &side);
    }
    path
}

/// Research build: Core's first payment (A pays B 10) proven end to end with no acceptance bundle: A's faucet claim
/// and debit to their carries K_1 and K_2, then B's credit at 1 as a first credit is proven (step, merge, B's
/// authority leaf, a facts node over B's own successor evidence and A's K_2 as the source, the fold of the two lists
/// in the owed order, discharge) to a carry owing nothing. The one facts node holding all three (the authority
/// leaf's list, the evidence, the source) states the same list. Then each attack on the credit, each refused by the
/// check named:
///
/// - a credit of a debit to another device (the recipient other than the payee): the credit program puts the
///   register's own device and genesis in the payer's terms it recomputes (`es_credit`), so it cannot state terms of
///   a debit to another device;
/// - a credit of another amount than the payer debited: `es_credit` (the terms' amount and the balance's delta are
///   the one value); and the merge told another amount: the credit statement no longer opens (`ef_carry`);
/// - the same payer debit credited again at B's position 2: `es_credit`'s write set takes the consumed-source leaf
///   in from absent, and it is present since position 1 (Core's consumed-source rule, provenance.rs 1345-1393);
/// - a source that is A's carry still owing its successor's fact, A's step, or a facts proof: `fx_source_fact` takes
///   only a carry (mark 3) owing nothing;
/// - a forged payer terms digest in the merge: the credit statement no longer opens (`ef_carry`); and a facts node
///   with another discharged carry (A's K_1) as the source: the discharge's exact-list check (`ef_discharge`);
/// - a payer debit without the payer's successor signature: A's successor leaf over a changed signature byte does
///   not prove (the leaf verifies S2 in the evidence's bytes), and A's carry discharged without that leaf's fact is
///   refused, so no carry of A's debit owing nothing exists to be the source;
/// - a debit merge told the policy byte 1 for a transfer without the tail: its statement no longer opens.
#[test]
fn the_narrowed_credit_proves_end_to_end_and_refuses_each_attack() {
    use vault_step::econ::{CreditLeaf, CreditWitness};
    use vault_step::econ_program::{REPEATED_PAYMENTS, Side, credit_sign_digest, vector_credit, vector_debit, vector_faucet};
    StableProver::init();
    let t = std::time::Instant::now();
    let f = vault_step::econ::vector_fields(REPEATED_VECTOR).expect("the repeated vector");
    let pay = REPEATED_PAYMENTS[0];
    assert_eq!((pay.payer, pay.debit_at, pay.credit_at), (Side::A, 2, 1));

    // ---- A: K_1 (the faucet claim) and K_2 (the debit to B) ----
    let (first, release) = vector_faucet(&f, Side::A).expect("A's faucet claim");
    let a1 = e_faucet(&first, release);
    let mut hist = vault_step::history::Fixed::default();
    hist.append(&e_entry(&a1));
    let ai = vector_debit(&f, Side::A, 2).expect("A's debit inputs");
    let a2 = e_debit(&ai, &a1, &hist.siblings(2));
    let a_debit = vault_step::econ::debit_step(&ai).expect("A's debit");
    assert!(a_debit.successor.authority_policy.is_none(), "A's transfer carries no authority policy");

    // ---- B: the credit at 1, from the activation root ----
    let c = vector_credit(&f, &pay, &a_debit).expect("B's credit inputs");
    let b_claim = f["b_claim_1"];
    let es = EconomicStep { step: EconomicStepKind::Credit(c.clone()), position_prev: 0, root_prev: c.root_prev };
    let b_step = e_made("B credit step", e_step(&[], &es));
    let owed = vault_step::econ_final_program::Owed::of_credit(&c).expect("the credit's owed values");
    let merge = EconomicMerge { claim: b_claim.to_vec(), owed: owed.clone(), history: vault_step::history::Fixed::default().siblings(1) };
    let b_merge = e_made("B credit merge", e_work(std::slice::from_ref(&b_step), EconomicWork::Merge(&merge)));
    let object = |ns: &str, addr: &[u8; 32]| vault_step::econ_program::credit_vector_object(&f, ns, addr).expect("an object Core read").to_vec();
    let b_auth = object("DSM/economic-authority-evidence/v1", &c.manifest.authority_addr);
    let b_succ = object("DSM/economic-dsm-successor-evidence/v1", &c.manifest.successor_addr);
    let fa_b = vault_step::econ_final_program::authority_fact_of(&b_auth).expect("B's authority");
    let b_leaf = crate::authority::leaf_at::<StableProver>(&b_auth, &c.manifest.authority_position).expect("B's authority leaf");
    let succ = || Some((b_succ.clone(), c.authority.key, credit_sign_digest(&c)));
    let fc = vault_step::econ_final_program::credit_successor_fact_unchecked(&b_succ, &c.authority.key, &credit_sign_digest(&c));
    let src_of = |n: &ENode| {
        let k = n.0.economic.expect("a carry");
        vault_step::credit_facts::source(&k.network, &k.genesis, &k.device, k.position, &k.anchors)
    };
    // The credit successor's leaf: its evidence read and its device's signature verified, no child. Then the facts
    // node a credit proves: the leaf's list and the payer's carry as the source, two children and no evidence (a node
    // reading evidence beside a child is over 2^24 committed words at Core's signature bound).
    let b_csucc = e_made("B credit successor leaf", e_work(&[], EconomicWork::Facts(&EconomicFacts { credit_successor: succ(), ..e_facts(vec![]) })));
    let facts_with = |source: &ENode| {
        e_work(&[b_csucc.clone(), source.clone()], EconomicWork::Facts(&EconomicFacts { source: Some(1), ..e_facts(vec![(0, vec![fc])]) }))
    };
    // A first credit's fold: the authority leaf's list, then the facts node's.
    let fold = |facts: &ENode, src: [u8; 32]| {
        e_work(&[b_leaf.clone(), facts.clone()], EconomicWork::Facts(&e_facts(vec![(0, vec![fa_b]), (1, vec![fc, src])])))
    };
    let owes = b_merge.0.economic.expect("the carry").owed;
    let b_facts = e_made("B facts (credit successor, A's K_2 as the source)", facts_with(&a2.k));
    let b_fold = e_made("B fold (authority, then the facts' list)", fold(&b_facts, src_of(&a2.k)));
    assert_eq!(b_fold.0.economic.expect("a list").network, owes, "the facts proven are the list B's carry owes");
    let one = e_made(
        "B facts in one node (the authority leaf's list, the evidence, the source)",
        e_work(&[b_leaf.clone(), a2.k.clone()], EconomicWork::Facts(&EconomicFacts { credit_successor: succ(), source: Some(1), ..e_facts(vec![(0, vec![fa_b])]) })),
    );
    assert_eq!(one.0.economic.expect("a list").network, owes, "one node states the same list");
    let discharge = |facts: &ENode| e_work(&[b_merge.clone(), facts.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }));
    e_refused("ef_discharge: B's carry against the facts node without the fold (the authority's fact missing)", discharge(&b_facts));
    let b1 = e_made("B discharge", discharge(&b_fold));
    let s = b1.0.economic.expect("B's K_1");
    assert_eq!((s.kind, s.position, s.root, s.owed, s.keys), (EconomicKind::Carry, 1, c.witness.root, [0; 32], [0; 32]), "B's K_1");
    eprintln!("NARROW the credit end to end in {:.1} s", t.elapsed().as_secs_f64());

    // ---- the recipient other than the payee ----
    let mut to_other = a_debit.clone();
    to_other.successor.to_device[0] ^= 1;
    match vector_credit(&f, &pay, &to_other) {
        Err(why) => eprintln!("NARROW the reference refuses a credit of a debit to another device: {why:?}"),
        Ok(other) => {
            let es = EconomicStep { step: EconomicStepKind::Credit(other.clone()), position_prev: 0, root_prev: other.root_prev };
            e_refused("es_credit: a credit of a debit to another device (the terms name the register's own device)", e_step(&[], &es));
        }
    }

    // ---- an amount the payer did not debit ----
    let mut more = c.clone();
    more.amount += 1;
    let es = EconomicStep { step: EconomicStepKind::Credit(more.clone()), position_prev: 0, root_prev: more.root_prev };
    e_refused("es_credit: a credit of 11 where the payer debited 10", e_step(&[], &es));
    let bs = b_step.clone();
    let m = EconomicMerge { claim: merge.claim.clone(), owed: merge.owed.clone(), history: merge.history.clone() };
    e_forged(
        "ef_carry: the merge told another amount (the credit statement does not open)",
        |h: &mut Hints| h.entry_mut("ef_amount", 0)[0] += F128::from(1u128),
        move || e_work(std::slice::from_ref(&bs), EconomicWork::Merge(&m)),
    );

    // ---- the same payer debit credited twice: again at B's position 2, from B's K_1 ----
    // B's credit made over again at position 2 from B's root at 1, the witness in Core's form and the manifest naming
    // it, of the source at the payer's position `q`. Of A's debit at 2, consumed at B's position 1, it is refused; of
    // a source not consumed (a debit at 3), the same shape proves: the consumed-source check is what refuses.
    let at_two = |q: u64| {
        let (g, d) = (c.genesis, c.device);
        let commit = vault_step::econ_final_program::native_policy_commit();
        let u1 = vault_step::econ::peer_debit_source_id(&c.witness.source);
        let k1 = vault_step::econ::consumed_source_key(&g, &d, &u1);
        let kb = vault_step::econ::balance_key(&g, &d, &commit);
        let oid = c.witness.operation_id;
        let leaves = vec![(k1, vault_step::econ::consumed_leaf(&k1, &u1, &oid)), (kb, vault_step::econ::balance_leaf(&kb, &commit, c.amount))];
        assert_eq!(e_subtree(0, &leaves), c.witness.root, "B's leaves after position 1");
        let mut source = c.witness.source.clone();
        source.peer_position = q;
        let u = vault_step::econ::peer_debit_source_id(&source);
        let kc = vault_step::econ::consumed_source_key(&g, &d, &u);
        let consumed = (kc, vault_step::econ::consumed_leaf(&kc, &u, &oid));
        let balance = (kb, vault_step::econ::balance_leaf(&kb, &commit, 2 * c.amount));
        let cfirst = kc < kb;
        let (one, two) = if cfirst { (consumed, balance) } else { (balance, consumed) };
        let s1 = e_siblings(&one.0, &leaves);
        let mid: Vec<_> = leaves.iter().filter(|(k, _)| *k != one.0).copied().chain([one]).collect();
        let s2 = e_siblings(&two.0, &mid);
        let post: Vec<_> = mid.iter().filter(|(k, _)| *k != two.0).copied().chain([two]).collect();
        let cl = CreditLeaf::Consumed { source_id: u, consumer: oid };
        let bl = CreditLeaf::Balance { policy_commit: commit, before: c.amount, after: 2 * c.amount };
        source.credit_mutation_index = if cfirst { 1 } else { 0 };
        let w = CreditWitness {
            root_prev: c.witness.root,
            root: e_subtree(0, &post),
            operation_id: oid,
            operation_digest: c.witness.operation_digest,
            mutations: if cfirst { [(cl, s1), (bl, s2)] } else { [(bl, s1), (cl, s2)] },
            source,
            addr: [0; 32],
        };
        let w = vault_step::econ::credit_witness(&vault_step::econ::credit_witness_bytes(&w)).expect("the witness decodes");
        let reference = vault_step::econ::credit_write_set(&w, &g, &d, &commit, c.amount).is_ok();
        let (claim, _) = vault_step::econ::claim(b_claim).expect("B's claim");
        let mut mb = vault_step::econ_program::credit_vector_object(&f, "DSM/economic-admission-manifest/v1", &claim.manifest_addr).expect("B's manifest").to_vec();
        mb[36..68].copy_from_slice(&w.addr);
        let (manifest, _) = vault_step::econ::faucet_manifest(&mb).expect("the manifest naming the witness");
        assert_eq!(manifest.witness_addr, w.addr);
        let mut again = c.clone();
        again.position_prev = 1;
        again.root_prev = c.witness.root;
        again.witness = w;
        again.manifest = manifest;
        again.payer_position_prev = q - 1;
        let es = EconomicStep { step: EconomicStepKind::Credit(again.clone()), position_prev: 1, root_prev: again.root_prev };
        (reference, e_step(std::slice::from_ref(&b1), &es))
    };
    let (reference, out) = at_two(2);
    assert!(!reference, "the reference takes in a source already consumed");
    e_refused("es_credit: A's debit credited again at B's position 2 (the consumed-source leaf is not absent before)", out);
    let (reference, out) = at_two(3);
    assert!(reference, "the reference takes in a source not consumed");
    e_made("control: the same shape at B's position 2 of a source not consumed", out);

    // ---- a source that is not a carry owing nothing ----
    e_refused("fx_source_fact: A's carry still owing its successor's fact as the source", facts_with(&a2.merge));
    e_refused("fx_source_fact: A's step as the source", facts_with(&a2.step));
    e_refused("fx_source_fact: a facts proof as the source", facts_with(&a2.leaf));

    // ---- a forged payer terms digest ----
    let bs = b_step.clone();
    let m = EconomicMerge { claim: merge.claim.clone(), owed: merge.owed.clone(), history: merge.history.clone() };
    e_forged(
        "ef_carry: the merge told other payer terms (the credit statement does not open)",
        |h: &mut Hints| h.entry_mut("ef_credit_owed", 0)[0] += F128::from(1u128),
        move || e_work(std::slice::from_ref(&bs), EconomicWork::Merge(&m)),
    );
    let other = e_made("B facts with A's K_1 as the source", facts_with(&a1));
    let other = e_made("B fold over them", fold(&other, src_of(&a1)));
    assert_ne!(other.0.economic.expect("a list").network, owes);
    e_refused("ef_discharge: the facts of another payer carry (A's K_1: other terms, another position)", discharge(&other));

    // ---- a payer debit without the payer's successor signature ----
    let d3 = &a_debit.owed[3];
    let mut bad = ai.successor.to_vec();
    bad[vault_step::econ_final_program::SUCCESSOR_SIG_AT + 100] ^= 1;
    e_refused(
        "the successor leaf: S2 does not verify over A's evidence with a changed signature byte",
        e_work(&[], EconomicWork::Facts(&EconomicFacts { successor: Some((bad, d3.key, d3.message)), ..e_facts(vec![]) })),
    );
    e_refused(
        "ef_discharge: A's carry discharged with a facts proof not holding its successor's fact",
        e_work(&[a2.merge.clone(), b_leaf.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })),
    );

    // ---- the kind told OnlineChecked (the policy byte 1 before the debit statement v2) for a transfer without the
    // tail ----
    let owed_a = vault_step::econ_final_program::Owed::of(&a_debit);
    let sa = a2.step.clone();
    let ha = hist.siblings(2);
    let claim_a = ai.claim.to_vec();
    e_forged(
        "ef_carry: a debit merge told the kind OnlineChecked for a transfer without the tail",
        |h: &mut Hints| h.entry_mut("ef_opkind", 0)[0] = F128::from(u128::from(vault_step::facts::KIND_ONLINE_CHECKED)),
        move || e_work(std::slice::from_ref(&sa), EconomicWork::Merge(&EconomicMerge { claim: claim_a, owed: owed_a, history: ha })),
    );
    eprintln!("NARROW all in {:.1} s", t.elapsed().as_secs_f64());
}

/// Research build: the no-policy check. Core refuses a credit of a transfer carrying an authority policy
/// (`provenance.rs` 956-972). Core's register with an `OnlineChecked` transfer at 2 is proven to its carry K_2: the
/// debit's statement, which K_2 holds as its terms, ends in the policy byte 1 (`es_debit`), and the merge cannot be
/// told 0 (`ef_carry` opens the step's statement with that byte). Every credit recomputes the payer's terms with the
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
    let s2 = k2.k.0.economic.expect("K_2");
    let with_policy = vault_step::econ_program::debit_statement(&debit, 1, &at2.root_prev);
    let owed_by_a_credit = vault_step::econ_program::credit_terms(&debit, 1, &at2.root_prev);
    assert_eq!(s2.anchors, with_policy, "K_2's terms: the debit's statement with the kind byte 1 (OnlineChecked)");
    assert_ne!(with_policy, owed_by_a_credit, "the terms any credit recomputes differ");
    // The merge told the kind 0.
    let owed = vault_step::econ_final_program::Owed::of(&debit);
    assert_eq!(owed.kind, vault_step::facts::KIND_ONLINE_CHECKED);
    let step = k2.step.clone();
    let history = hist.siblings(2);
    let claim = at2.claim.to_vec();
    e_forged(
        "ef_carry: the debit merge of an OnlineChecked transfer told the kind 0",
        |h: &mut Hints| h.entry_mut("ef_opkind", 0)[0] = F128::from(0u128),
        move || e_work(std::slice::from_ref(&step), EconomicWork::Merge(&EconomicMerge { claim, owed, history })),
    );
    // K_2 as a source: the fact it gives is the policy terms', never the one a credit owes.
    let src = e_made("K_2 as a source", e_work(std::slice::from_ref(&k2.k), EconomicWork::Facts(&EconomicFacts { source: Some(0), ..e_facts(vec![]) })));
    let gives = vault_step::credit_facts::source(&s2.network, &s2.genesis, &s2.device, 2, &with_policy);
    let owes = vault_step::credit_facts::source(&s2.network, &s2.genesis, &s2.device, 2, &owed_by_a_credit);
    assert_eq!(src.0.economic.expect("a list").network, vault_step::facts::list(&[gives]));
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

/// Core's first payment (A pays B 10) proven to B's merge, with what B's facts node and discharge take.
struct EFirstPayment {
    a2: EDebit,
    b_merge: ENode,
    b_leaf: ENode,
    b_succ: Vec<u8>,
    key: [u8; vault_step::spx::PK_BYTES],
    signed: [u8; 32],
    fa_b: [u8; 32],
}

fn e_first_payment() -> EFirstPayment {
    use vault_step::econ_program::{REPEATED_PAYMENTS, Side, credit_sign_digest, vector_credit, vector_debit, vector_faucet};
    let f = vault_step::econ::vector_fields(REPEATED_VECTOR).expect("the repeated vector");
    let (first, release) = vector_faucet(&f, Side::A).expect("A's faucet claim");
    let a1 = e_faucet(&first, release);
    let mut hist = vault_step::history::Fixed::default();
    hist.append(&e_entry(&a1));
    let ai = vector_debit(&f, Side::A, 2).expect("A's debit inputs");
    let a2 = e_debit(&ai, &a1, &hist.siblings(2));
    let a_debit = vault_step::econ::debit_step(&ai).expect("A's debit");
    let c = vector_credit(&f, &REPEATED_PAYMENTS[0], &a_debit).expect("B's credit inputs");
    let es = EconomicStep { step: EconomicStepKind::Credit(c.clone()), position_prev: 0, root_prev: c.root_prev };
    let b_step = e_made("B credit step", e_step(&[], &es));
    let owed = vault_step::econ_final_program::Owed::of_credit(&c).expect("the credit's owed values");
    let merge = EconomicMerge { claim: f["b_claim_1"].to_vec(), owed, history: vault_step::history::Fixed::default().siblings(1) };
    let b_merge = e_made("B credit merge", e_work(std::slice::from_ref(&b_step), EconomicWork::Merge(&merge)));
    let object = |ns: &str, addr: &[u8; 32]| vault_step::econ_program::credit_vector_object(&f, ns, addr).expect("an object Core read").to_vec();
    let b_auth = object("DSM/economic-authority-evidence/v1", &c.manifest.authority_addr);
    let b_succ = object("DSM/economic-dsm-successor-evidence/v1", &c.manifest.successor_addr);
    let fa_b = vault_step::econ_final_program::authority_fact_of(&b_auth).expect("B's authority");
    let b_leaf = crate::authority::leaf_at::<StableProver>(&b_auth, &c.manifest.authority_position).expect("B's authority leaf");
    EFirstPayment { a2, b_merge, b_leaf, b_succ, key: c.authority.key, signed: credit_sign_digest(&c), fa_b }
}

/// Research build (review T1): the strongest policy forge. The OnlineChecked transfer at 2 (its operation carries
/// the 74-byte tail) proven as if it carried none: the step told `es_opkind = 0` (its statement's kind byte 0, the
/// statement the node states consistent with it), the merge told `ef_opkind = 0`. Both prove: they read the
/// transfer's fields, not its bytes. The carry then owes the successor fact of kind 0, and the successor leaf over the
/// evidence's bytes states the fact of kind 1 (`succ_seg.py` `ss_opend`, the tail's branch, and `ss_end`). So the
/// discharge refuses (the exact-list check), no carry of the transfer owing nothing exists, and a credit of it has no
/// source: the facts node refuses the undischarged carry (`fx_source_fact`).
#[test]
fn a_debit_proven_as_carrying_no_policy_is_never_discharged() {
    StableProver::init();
    let (at2, k1, hist) = e_online_register();
    let honest = vault_step::econ::debit_step(&at2).expect("Core's OnlineChecked transfer");
    let s = &honest.successor;
    assert!(s.authority_policy.is_some(), "the transfer carries the tail");
    assert_eq!(s.kind, vault_step::facts::KIND_ONLINE_CHECKED);
    // What the forging prover gives: the transfer with no policy, of kind 0. The node writes the hints of such a
    // transfer (es_opkind 0) and states that statement.
    let mut forged = honest.clone();
    forged.successor.authority_policy = None;
    forged.successor.kind = vault_step::facts::KIND_TRANSFER;
    let es = EconomicStep { step: EconomicStepKind::Debit(forged.clone()), position_prev: 1, root_prev: at2.root_prev };
    let step = e_made("the OnlineChecked step told es_opkind = 0", e_step(std::slice::from_ref(&k1), &es));
    let terms0 = vault_step::econ_program::debit_statement(&forged, 1, &at2.root_prev);
    assert_eq!(step.0.economic.expect("a step").owed, terms0, "the step states the terms with the kind byte 0");
    let owed = vault_step::econ_final_program::Owed::of(&forged);
    assert_eq!(owed.kind, vault_step::facts::KIND_TRANSFER);
    let merge = e_made(
        "its merge told ef_opkind = 0",
        e_work(std::slice::from_ref(&step), EconomicWork::Merge(&EconomicMerge { claim: at2.claim.to_vec(), owed, history: hist.siblings(2) })),
    );
    let s2 = &honest.owed[3];
    let leaf = e_made(
        "the successor leaf over the evidence's bytes",
        e_work(&[], EconomicWork::Facts(&EconomicFacts { successor: Some((at2.successor.to_vec(), s2.key, s2.message)), ..e_facts(vec![]) })),
    );
    let stated = vault_step::econ_final_program::successor_fact_unchecked(at2.successor, &s2.key, &s2.message);
    assert_eq!(leaf.0.economic.expect("a list").network, vault_step::facts::list(&[stated]), "the leaf states the fact of the bytes");
    let m = merge.0.economic.expect("the carry");
    let debit_of = |kind: u8| vault_step::facts::Debit {
        to_device: s.to_device,
        to_genesis: s.to_genesis,
        policy_commit: s.policy_commit,
        amount: s.amount,
        kind,
    };
    let owed_fact = vault_step::facts::successor(&s.addr, &s.c_dsm_plus, &s.operation_digest, &s2.key, &s.sign_digest, &debit_of(vault_step::facts::KIND_TRANSFER));
    let tail_fact = vault_step::facts::successor(&s.addr, &s.c_dsm_plus, &s.operation_digest, &s2.key, &s.sign_digest, &debit_of(vault_step::facts::KIND_ONLINE_CHECKED));
    assert_eq!(stated, tail_fact, "the leaf's fact is of kind OnlineChecked: the bytes carry the tail");
    assert_eq!(m.owed, vault_step::facts::list(&[owed_fact]), "the forged carry owes the fact of kind 0");
    e_refused(
        "ef_discharge: the forged carry against the successor leaf (its fact is of kind OnlineChecked)",
        e_work(&[merge.clone(), leaf], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })),
    );
    e_refused(
        "fx_source_fact: the forged carry, still owing, as a credit's source",
        e_work(std::slice::from_ref(&merge), EconomicWork::Facts(&EconomicFacts { source: Some(0), ..e_facts(vec![]) })),
    );
}

/// Research build (review T4): a payer carry on another network as a credit's source. Every register in Core's
/// vectors is on the one test storage set, so no carry proven on another network exists to offer; what can be
/// offered is A's K_2 stating another network in its statement's cells 2-3. The facts node refuses it: the child's
/// proof is verified against the statement it is given (the child's statement digest), and A's K_2 was proven on
/// B's network. On the merge side B's carry owes the source fact with the step's network, and the network is in the
/// source fact: the same register, position and terms on another network give another fact, so a facts node
/// stating it would not be the list B's carry owes.
#[test]
fn a_payer_carry_on_another_network_is_no_source() {
    StableProver::init();
    let p = e_first_payment();
    let k2 = p.a2.k.0.economic.expect("A's K_2");
    let b = p.b_merge.0.economic.expect("B's carry");
    assert_eq!(k2.network, b.network, "A and B are on one network");
    let mut moved = p.a2.k.clone();
    if let Some(e) = moved.0.economic.as_mut() {
        e.network[31] ^= 1;
    }
    let out = e_work(&[p.b_leaf.clone(), moved], EconomicWork::Facts(&EconomicFacts {
        credit_successor: Some((p.b_succ.clone(), p.key, p.signed)),
        source: Some(1),
        ..e_facts(vec![(0, vec![p.fa_b])])
    }));
    let err = out.err();
    assert!(
        matches!(err, Some(AggregateError::ProvingFailed) | Some(AggregateError::InvalidChild)),
        "a payer carry stating another network taken as the source: {err:?}"
    );
    eprintln!("NARROW refused ({err:?}): the child's statement digest: A's K_2 stating another network as the source");
    let mut other = k2.network;
    other[31] ^= 1;
    let theirs = vault_step::credit_facts::source(&other, &k2.genesis, &k2.device, k2.position, &k2.anchors);
    let on_b = vault_step::credit_facts::source(&b.network, &k2.genesis, &k2.device, k2.position, &k2.anchors);
    assert_ne!(theirs, on_b, "the network is in the source fact");
}

/// Measurement, not a check (econ-unify): the plain payment set, timed per proof. A's debit from K_1 (step, merge,
/// successor leaf, discharge: K_2), then B's first credit with K_2 as the source (step, merge, authority leaf, credit
/// successor leaf, facts, fold, discharge: B's K_1). K_1 is made once, untimed. `PAY_REPS` rounds (default 5); each
/// proof's median, the set's median, each proof's committed words and memory cells, and the process's peak resident
/// set where the OS reports it in-process (Linux/Android `VmHWM`; on the Mac run under `/usr/bin/time -l`). Run with
/// and without `--features econ-unify` to compare today's V2 with the unified program.
#[test]
#[ignore = "benchmark"]
fn payment_bench() {
    use vault_step::econ_program::{REPEATED_PAYMENTS, Side, credit_sign_digest, vector_credit, vector_debit, vector_faucet};
    StableProver::init();
    let reps: usize = std::env::var("PAY_REPS").ok().and_then(|v| v.parse().ok()).unwrap_or(5);
    let kbc = crate::guest::guest_of(GuestVersion::V2).prog.len().trailing_zeros();
    let code = crate::guest::compile_guest(GuestVersion::V2, kbc as usize).code_len();
    println!("PAY program: unified={} instructions={code} bin=2^{kbc}", cfg!(feature = "econ-unify"));
    let f = vault_step::econ::vector_fields(REPEATED_VECTOR).expect("the repeated vector");
    let pay = REPEATED_PAYMENTS[0];
    let (first, release) = vector_faucet(&f, Side::A).expect("A's faucet claim");
    let a1 = e_faucet(&first, release);
    let mut hist = vault_step::history::Fixed::default();
    hist.append(&e_entry(&a1));
    let ai = vector_debit(&f, Side::A, 2).expect("A's debit inputs");
    let d = vault_step::econ::debit_step(&ai).expect("A's debit");
    let c = vector_credit(&f, &pay, &d).expect("B's credit inputs");
    let object = |ns: &str, addr: &[u8; 32]| vault_step::econ_program::credit_vector_object(&f, ns, addr).expect("an object Core read").to_vec();
    let b_auth = object("DSM/economic-authority-evidence/v1", &c.manifest.authority_addr);
    let b_succ = object("DSM/economic-dsm-successor-evidence/v1", &c.manifest.successor_addr);
    let fa_b = vault_step::econ_final_program::authority_fact_of(&b_auth).expect("B's authority");
    let fc = vault_step::econ_final_program::credit_successor_fact_unchecked(&b_succ, &c.authority.key, &credit_sign_digest(&c));
    let mut times: std::collections::BTreeMap<&'static str, Vec<f64>> = Default::default();
    let mut stats: std::collections::BTreeMap<&'static str, (usize, usize, usize)> = Default::default();
    let mut totals = vec![];
    let mut order: Vec<&'static str> = vec![];
    for _ in 0..reps {
        let mut total = 0.0;
        let mut run = |name: &'static str, f: &mut dyn FnMut() -> EMade| -> ENode {
            let t = std::time::Instant::now();
            let (claims, proof, s) = f().unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let ms = t.elapsed().as_secs_f64() * 1e3;
            total += ms;
            times.entry(name).or_default().push(ms);
            stats.insert(name, (s.total_committed, s.memory_used, s.cycles));
            if !order.contains(&name) {
                order.push(name);
            }
            (claims, proof)
        };
        let es = EconomicStep { step: EconomicStepKind::Debit(d.clone()), position_prev: ai.position_prev, root_prev: ai.root_prev };
        let step = run("A debit step", &mut || e_step(std::slice::from_ref(&a1), &es));
        let owed = vault_step::econ_final_program::Owed::of(&d);
        let merge = run("A debit merge", &mut || {
            e_work(std::slice::from_ref(&step), EconomicWork::Merge(&EconomicMerge { claim: ai.claim.to_vec(), owed: owed.clone(), history: hist.siblings(2) }))
        });
        let s2 = &d.owed[3];
        let leaf = run("A successor leaf", &mut || {
            e_work(&[], EconomicWork::Facts(&EconomicFacts { successor: Some((ai.successor.to_vec(), s2.key, s2.message)), ..e_facts(vec![]) }))
        });
        let k2 = run("A discharge (K_2)", &mut || e_work(&[merge.clone(), leaf.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })));
        let bes = EconomicStep { step: EconomicStepKind::Credit(c.clone()), position_prev: 0, root_prev: c.root_prev };
        let b_step = run("B credit step", &mut || e_step(&[], &bes));
        let bowed = vault_step::econ_final_program::Owed::of_credit(&c).expect("the credit's owed values");
        let b_merge = run("B credit merge", &mut || {
            e_work(
                std::slice::from_ref(&b_step),
                EconomicWork::Merge(&EconomicMerge { claim: f["b_claim_1"].to_vec(), owed: bowed.clone(), history: vault_step::history::Fixed::default().siblings(1) }),
            )
        });
        let b_leaf = run("B authority leaf", &mut || {
            let n = crate::authority::leaf_at::<StableProver>(&b_auth, &c.manifest.authority_position).expect("B's authority leaf");
            Ok((n.0, n.1, isa::Stats::default()))
        });
        let b_csucc = run("B credit successor leaf", &mut || {
            e_work(&[], EconomicWork::Facts(&EconomicFacts { credit_successor: Some((b_succ.clone(), c.authority.key, credit_sign_digest(&c))), ..e_facts(vec![]) }))
        });
        let b_facts = run("B facts (source K_2)", &mut || {
            e_work(&[b_csucc.clone(), k2.clone()], EconomicWork::Facts(&EconomicFacts { source: Some(1), ..e_facts(vec![(0, vec![fc])]) }))
        });
        let k = k2.0.economic.expect("K_2");
        let src = vault_step::credit_facts::source(&k.network, &k.genesis, &k.device, k.position, &k.anchors);
        let b_fold = run("B fold", &mut || e_work(&[b_leaf.clone(), b_facts.clone()], EconomicWork::Facts(&e_facts(vec![(0, vec![fa_b]), (1, vec![fc, src])]))));
        let b1 = run("B discharge (K_1)", &mut || e_work(&[b_merge.clone(), b_fold.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })));
        assert_eq!(b1.0.economic.expect("B's K_1").owed, [0; 32]);
        totals.push(total);
    }
    let median = |v: &mut Vec<f64>| {
        v.sort_by(f64::total_cmp);
        v[v.len() / 2]
    };
    for name in &order {
        let (w, m, cy) = stats[name];
        let mut v = times[name].clone();
        println!("PAY {name:28} median_ms={:9.1} committed={w:>9} memory={m:>8} cycles={cy:>8}", median(&mut v));
    }
    let hwm = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM:")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default();
    let all: Vec<String> = totals.iter().map(|t| format!("{t:.0}")).collect();
    println!("PAY set median_ms={:.1} rounds=[{}] {hwm}", median(&mut totals), all.join(","));
}

/// Measurement only (econ-unify): in the unified program a step's conditional parent is a recursion child of the one
/// bytecode (`ec_cextends`), read from the cells the node verified it against. A's debit at 2 proves over its parent
/// carry K_1 (mark 3); told that K_1 is its conditional parent, the program reads the child's mark and refuses it (a
/// carry is not a conditional carry). No real conditional carry owes nothing until the ladder exists, so no honest
/// step over one is proven here.
#[cfg(feature = "econ-unify")]
#[test]
fn unified_conditional_parent_is_a_verified_child() {
    use vault_step::econ_program::{Side, vector_debit, vector_faucet};
    StableProver::init();
    let f = vault_step::econ::vector_fields(REPEATED_VECTOR).expect("the repeated vector");
    let (first, release) = vector_faucet(&f, Side::A).expect("A's faucet claim");
    let a1 = e_faucet(&first, release);
    let ai = vector_debit(&f, Side::A, 2).expect("A's debit inputs");
    let d = vault_step::econ::debit_step(&ai).expect("A's debit");
    let es = EconomicStep { step: EconomicStepKind::Debit(d.clone()), position_prev: ai.position_prev, root_prev: ai.root_prev };
    let ok = e_made("A debit step (unified)", e_step(std::slice::from_ref(&a1), &es));
    assert!(ok.1.verify_economic(&ok.0));
    e_forged(
        "K_1 (mark 3) read as the step's conditional parent (mark 18)",
        |hints: &mut Hints| {
            *hints.entry_mut("ec_cond", 0) = vec![F128::ONE];
            hints.push("ec_cextends", vec![F128::ONE]);
        },
        || e_step(std::slice::from_ref(&a1), &es),
    );
}
