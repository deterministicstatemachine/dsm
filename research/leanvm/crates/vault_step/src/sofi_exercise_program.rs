//! The SoFi exercise reader (`guests/sofi_exercise.py`, research build): the exercise Core reads at a conditional
//! position's first leg's attempt cell (`sofi::exercise::recognize_exercise`, SoFi Amendments S40 and S45), read in
//! segments, F's signature in the exercise's envelope verified in the proof that holds its bytes.
//!
//! What it reads and what it leaves to the other pieces is in the guest's header (design (b)). Three parts, as the
//! claim program's:
//! - the reference: [`resolve`], what this reader accepts of the exercise's bytes, giving its fact
//!   ([`Resolved::fact`]), and [`Resolved::binds`], what the conditional carry compares between it and F_claim;
//! - the program's side: the state between two steps ([`Image`]) and its digest, the steps ([`Image::step`]);
//! - a plan of segments ([`Plan`], [`planned_cuts`]), a segment's hints ([`Plan::hints`]) and its statement.

use crate::econ::TAG_CELL_ENTRY;
use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
use crate::sofi_claim_program as claim;
use crate::sofi_fold_program as fold;
use crate::spx::{PK_BYTES, SIG_BYTES};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_exercise.py");

/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-exercise-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-exercise/v1";
/// The exercise's first byte in M (the cell-entry tag and its zero byte first).
pub const M_OFF: u64 = TAG_CELL_ENTRY.len() as u64 + 1;
/// The state's cells (`guests/sofi_exercise.py`, EX_STW).
pub const STATE_CELLS: usize = 127;
/// P(E)'s digests' tags (Core's `derive`): b, X_route, c_V, Gamma's, E's two forms; a witness's id; a single-root
/// claim's envelope digest; the storage object's (a content address's outer hash).
pub const TAG_SETTLEMENT_CORE: &[u8] = b"DSM/sofi/settlement-core/v3";
pub const TAG_ROUTE_DIGEST: &[u8] = b"DSM/sofi/route-digest/v1";
pub const TAG_DLV_CORE: &[u8] = b"DSM/sofi/dlv-core/v3";
pub const TAG_ROUTE_LEG_SET: &[u8] = b"DSM/sofi/route-leg-set/v1";
pub const TAG_ATOMIC_EXT_V4: &[u8] = b"DSM/sofi/atomic-ext/v4";
pub const TAG_ATOMIC_EXT_V5: &[u8] = b"DSM/sofi/atomic-ext/multivault/v5";
pub const TAG_DLV_POLICY_FULFILLMENT: &[u8] = b"DSM/sofi/dlv-policy-fulfillment/v1";
pub const TAG_ROOT_CLAIM_ENVELOPE: &[u8] = b"DSM/economic-root-claim-envelope/v1";
pub const TAG_STORAGE_OBJECT: &[u8] = b"DSM/storage-object";
/// A setup's reference and its signing digest over its body (`derive::setup_ref`, `derive::setup_signing_digest`).
pub const TAG_SETUP_REF: &[u8] = b"DSM/sofi/setup-ref/v1";
pub const TAG_SETUP_SIGN: &[u8] = b"DSM/sofi/setup-sign/v1";
/// A setup closure object's bytes: the signed object's head (10), a setup body (242), the algorithm and the
/// signature's length (6), the signature.
const SETUP_BODY: u64 = 242;
const SETUP_OBJECT: u64 = 10 + SETUP_BODY + 6 + SIG_BYTES as u64;

const CONSTANTS: &str =
    "# ======================================================================== sofi exercise: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi exercise: functions";

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The nine lazy streams of the start state, in the state's order: the exercise's cell-entry id (taking from its
/// first byte), F's identity, m_F, P's identity, a record's plain BLAKE3; b's, X_route's (after a swap's envelope),
/// c_V's, a closure object's (a single-root claim's envelope digest).
fn start_streams() -> [Hash; 9] {
    [
        Hash::tagged(TAG_CELL_ENTRY),
        Hash::tagged(claim::TAG_FULFILLMENT_ID),
        Hash::tagged(claim::TAG_FULFILLMENT_SIGN),
        Hash::tagged(claim::TAG_PRECOMMIT_ID),
        Hash::default(),
        Hash::tagged(TAG_SETTLEMENT_CORE),
        tagged_with(TAG_ROUTE_DIGEST, &[0x00, 0x57, 0x00, 0x01]),
        Hash::tagged(TAG_DLV_CORE),
        Hash::tagged(TAG_ROOT_CLAIM_ENVELOPE),
    ]
}

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders (the streams' start constants are the claim program's).
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("EX_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("EX_START", &Image::start().digest()));
    out.extend(pair("EX_KFACT", &h(TAG_FACT, &[])));
    let mut list = |name: &str, st: Hash| {
        out.insert(format!("{name}_PLACEHOLDER"), cell_list(&stream_cells(&st)));
    };
    list("EX_B0", Hash::tagged(TAG_SETTLEMENT_CORE));
    list("EX_XS0", tagged_with(TAG_ROUTE_DIGEST, &[0x00, 0x57, 0x00, 0x01]));
    list("EX_XC0", tagged_with(TAG_ROUTE_DIGEST, &[0x00, 0x58, 0x00, 0x01]));
    list("EX_XR0", tagged_with(TAG_ROUTE_DIGEST, &[0x00, 0x66, 0x00, 0x01]));
    list("EX_V0", Hash::tagged(TAG_DLV_CORE));
    list("EX_G0", tagged_with(TAG_ROUTE_LEG_SET, &[0x00, 0x4A, 0x00, 0x01]));
    list("EX_W0", Hash::tagged(TAG_DLV_POLICY_FULFILLMENT));
    list("EX_E10", Hash::tagged(TAG_ATOMIC_EXT_V4));
    list("EX_E20", Hash::tagged(TAG_ATOMIC_EXT_V5));
    list("EX_OP0", Hash::tagged(crate::reference::TAG_RELEASE_OP));
    list("EX_CL0", Hash::tagged(TAG_ROOT_CLAIM_ENVELOPE));
    for (c, (_, ns)) in CONTENT_CLASSES.iter().enumerate() {
        list(&format!("EX_CI{c}"), Hash::tagged(ns));
        list(&format!("EX_CA{c}"), tagged_with(TAG_STORAGE_OBJECT, ns));
    }
    list("EX_SR0", Hash::tagged(TAG_SETUP_REF));
    list("EX_SS0", Hash::tagged(TAG_SETUP_SIGN));
    list("EX_VL0", tagged_with(crate::reference::TAG_VAULT_LEAF_STATE, &VAULT_RELATIONSHIP_LEAF_ENV));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the claim program's source
/// with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    // The trader fold (`guests/sofi_fold.py`) runs inside the exercise over T°: its pieces come before this one's, as
    // in the third program.
    let (base, mut map) = claim::source_with(main);
    let (mut fc, mut fd) = fold::parts();
    // The fold uses functions and constants of the vault step and the economic step (`guests/vault_step.py`,
    // `guests/econ_step.py`), which the third program holds through the second's source and this test program does
    // not: taken from there unchanged, with what they use in turn.
    let (more_c, more_d, more_map) = borrowed(&base, &format!("{fc}\n{fd}"));
    fc = format!("{more_c}{fc}");
    fd = format!("{more_d}\n{fd}");
    map.extend(more_map);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source =
        format!("{}\n{fc}\n{consts}\n{}\n{fd}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(fold::placeholders());
    map.extend(placeholders());
    (source, map)
}

/// What `text` uses of the vault step's and the economic step's sources that `base` does not define: their functions
/// (with an `@inline` before one), their constant lines, and the placeholders those constants name.
fn borrowed(base: &str, text: &str) -> (String, String, BTreeMap<String, String>) {
    let sources = [crate::program::SOURCE, crate::econ_program::ECON_SOURCE];
    let mut ph = crate::program::placeholders();
    ph.extend(crate::econ_program::econ_placeholders());
    let word = |t: &str, k: &str| {
        t.match_indices(k).any(|(i, _)| {
            let ok = |c: Option<char>| c.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
            ok(t[..i].chars().next_back()) && ok(t[i + k.len()..].chars().next())
        })
    };
    let (mut consts, mut defs, mut map) = (String::new(), String::new(), BTreeMap::new());
    let (mut have_c, mut have_f) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
    loop {
        let all = format!("{text}\n{consts}\n{defs}");
        let mut grew = false;
        for src in sources {
            for (i, _) in src.match_indices("\ndef ") {
                let name: String = src[i + 5..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                if have_f.contains(&name) || base.contains(&format!("\ndef {name}(")) || !all.contains(&format!("{name}(")) {
                    continue;
                }
                if !word(&all, &name) {
                    continue;
                }
                let start = if src[..i].ends_with("@inline") { src[..i].rfind("\n@inline").unwrap_or(i) } else { i };
                let end = src[i + 1..].find("\n\n\n").map_or(src.len(), |e| i + 1 + e);
                defs += &format!("{}\n", &src[start..end]);
                have_f.insert(name);
                grew = true;
            }
            for line in src.lines() {
                let Some((k, v)) = line.split_once(" = ") else { continue };
                if k.is_empty() || !k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
                    continue;
                }
                if have_c.contains(k) || base.contains(&format!("\n{k} = ")) || !word(&all, k) {
                    continue;
                }
                consts = format!("{line}\n{consts}");
                if let Some(p) = v.trim().strip_suffix("_PLACEHOLDER") {
                    let p = format!("{p}_PLACEHOLDER");
                    if let Some(x) = ph.get(&p) {
                        map.insert(p, x.clone());
                    }
                }
                have_c.insert(k.to_string());
                grew = true;
            }
        }
        if !grew {
            return (consts, defs, map);
        }
    }
}

pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi exercise program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

// ── the reference ───────────────────────────────────────────────────────────────────────────────────────────────

/// Why an exercise is refused.
pub type Refused = &'static str;

/// Core's `MAX_EXERCISE_RECORD_BYTES`, `MAX_EXERCISE_PROOF_BYTES`, `MAX_CLOSURE_REFS`; `claims::VAULT_SLOTS`.
pub const MAX_RECORD_BYTES: u64 = 131_072;
pub const MAX_PROOF_BYTES: u64 = 524_288;
pub const MAX_CLOSURE: u64 = 64;
pub const VAULT_SLOTS: u64 = 2;
/// Core's `MAX_EXERCISE_BYTES`, `MAX_SETTLEMENT_PREIMAGE_BYTES`, `CANONICAL_MAX_LEGS`, `ESCROW_MAX_OUTCOME_BYTES`,
/// `MAX_CORE_ENTRIES`.
pub const MAX_EXERCISE_BYTES: usize = 1_114_112;
pub const MAX_PREIMAGE_BYTES: u64 = 262_144;
pub const MAX_LEGS: u64 = 2_730;
pub const MAX_OUTCOME_BYTES: u64 = 64;
pub const MAX_CORE_ENTRIES: u64 = 31;
/// A record's head this reader reads: version, vault id, generation, r_prev, attempt, root.
const RECORD_HEAD: u64 = 114;
/// A vault chain's bytes (`claims::VaultChain::BYTES`).
const CHAIN_BYTES: u64 = 232;
/// A witness's bytes: `DlvPolicyFulfillmentBody`.
const WITNESS_BYTES: u64 = 164;
/// A hop's bytes: vault id, parent root, setup ref, token in, amount in, token out, amount out.
const HOP_BYTES: u64 = 176;
/// An entry's path: its count (256) and 256 siblings.
const PATH_BYTES: u64 = 4 + 32 * 256;

/// What the reader states of an exercise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The exercise's cell-entry id: what acceptance names to fetch the exercise and run b3's `check_records` on it.
    pub exercise_id: D32,
    /// F's identity and P's identity over the exercise's own copies.
    pub fulfillment_id: D32,
    pub precommit_id: D32,
    /// P's E, which P(E) recomputes.
    pub external_commitment: D32,
    /// The plain BLAKE3 of the witnesses' (vault id, parent root, setup ref) items, the setup refs P's legs': the
    /// canonical legs P(E) derives, in its cores' order.
    pub witness_legs: D32,
    /// The plain BLAKE3 of the records' (vault id, r_prev, setup ref) items, of their (vault id, attempt) items, of
    /// their digests (each the plain BLAKE3 of the record's bytes), and of the chains' bytes.
    pub record_legs: D32,
    pub record_attempts: D32,
    pub record_digests: D32,
    pub chains: D32,
    /// The chains' op digest (every chain's, the settlement's; zero without records).
    pub op_digest: D32,
    /// The first record's attempt (zero without records).
    pub first_attempt: u64,
    pub records: u64,
    pub witnesses: u64,
    /// T°'s fields and the root the trader fold gives (`realize_root(T°, E)`).
    pub trader_genesis: D32,
    pub trader_device: D32,
    pub trader_position: u64,
    pub trader_pre_root: D32,
    pub realize_root: D32,
    /// The plain BLAKE3 of the encoding of P's parent reference, as the closure index carries it.
    pub parent_reference: D32,
    /// The plain BLAKE3 of the conditional claims in the closure, each its cell-entry id's, G's, DevID's, position's
    /// and fulfillment id's cells' bytes, in the closure's order: each a claim whose own reading (F_claim, mark 16,
    /// which verifies its signature) the carry names with these fields.
    pub conditional_claims: D32,
    /// The closure setups' fingerprint: the product of (z + a setup's element)^m over every setup the closure carries
    /// ([`setup_element`]), m the number of P's legs naming it ([`setup_multiplicity`], zero for a setup no leg
    /// names), z and al F's identity's cells. The setups fetch states the product of the same elements
    /// over the legs whose setup the closure carries; the carry compares the two (an S1 obligation).
    pub setups_fingerprint: F128,
    /// The plain BLAKE3 of the DLV folds' items ([`DlvFold::item`]), one a core in P(E)'s order: what each core's fold
    /// gives under Core's `dlv_fold_entries` and `fold_core`.
    pub dlv_folds: D32,
    /// The plain BLAKE3 of the trader balances' items ([`balance_head`], [`balance_entry`]): the settlement's
    /// movement source, then each mutation and read entry of T° in its order. The trader balances' program (piece 7,
    /// mark 29) takes the same list and states the same digest.
    pub balances: D32,
    /// The operation's fingerprint over P(E)'s elements (piece 4's `Op::elements`, tags 3 to 9: [`OpView::elements`]),
    /// z and al F's identity's cells: what piece 4's FP_op is, times F_claim's product over tags 1 and 2.
    pub fp_op: F128,
    /// The plain BLAKE3 of the cores' products' items ([`OpView::core_products`]): per DLV core j, g^j and the product
    /// piece 5's F_ws of core j states as its FP_op (its hop's, its own and its entries' elements).
    pub core_products: D32,
    /// Whether P's parent reference is in the closure (Core's `ParentReferenceNotInClosure` when it is not).
    pub parent_in_closure: bool,
    /// For the tests: P(E)'s operation those two are over (none in the image's).
    pub operation: Option<OpView>,
    /// For the reader and the tests: those folds ([`DlvFold::verdict`]).
    pub folds: Vec<DlvFold>,
    /// For the carry and the tests: those claims (cell-entry id, G, DevID, position, fulfillment id).
    pub conditional_list: Vec<(D32, D32, D32, u64, D32)>,
    /// For the hints: P's legs (the setup refs).
    pub legs: Vec<claim::Leg>,
}

impl Resolved {
    /// The fact's 47 cells, as `ex_segment` writes them after its zero cell.
    pub fn fact_cells(&self) -> Vec<F128> {
        let [k0, k1] = cells(&h(TAG_FACT, &[]));
        let mut c = vec![k0, k1];
        for d in [
            &self.exercise_id,
            &self.fulfillment_id,
            &self.precommit_id,
            &self.external_commitment,
            &self.witness_legs,
            &self.record_legs,
            &self.record_attempts,
            &self.record_digests,
            &self.chains,
            &self.op_digest,
        ] {
            c.extend(cells(d));
        }
        c.push(F128::new(self.first_attempt, 0));
        c.push(gp(self.records));
        c.push(gp(self.witnesses));
        c.extend(cells(&self.trader_genesis));
        c.extend(cells(&self.trader_device));
        c.push(F128::new(self.trader_position, 0));
        c.extend(cells(&self.trader_pre_root));
        c.extend(cells(&self.realize_root));
        c.extend(cells(&self.parent_reference));
        c.extend(cells(&self.conditional_claims));
        c.push(self.setups_fingerprint);
        c.extend(cells(&self.dlv_folds));
        c.extend(cells(&self.balances));
        c.push(self.fp_op);
        c.extend(cells(&self.core_products));
        c.push(F128::new(u64::from(self.parent_in_closure), 0));
        debug_assert_eq!(c.len(), 47);
        c
    }

    /// The exercise's fact: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }

    /// What the conditional carry compares between this exercise and the claim at `K_root(q)` (F_claim): the same F
    /// body and P; the canonical legs P(E) derives are P's (conformance item 7, and witness j is leg j's); with
    /// records, record j is leg j's and names F's attempt for it (the attempts are exactly the legs', conformance
    /// item 4, which every carry requires), and there are as many records as legs; P's parent reference is the one
    /// the closure carries (conformance item 1); T° is P's trader's (piece 3's validation reads it further).
    pub fn binds(&self, c: &claim::Resolved) -> Result<(), Refused> {
        if self.fulfillment_id != c.fulfillment_id || self.precommit_id != c.precommit_id {
            return Err("the exercise's F or P is not the claim's");
        }
        if self.witness_legs != c.legs_digest {
            return Err("the witnesses are not the legs'");
        }
        if self.records != 0 && (self.record_legs != c.legs_digest || self.record_attempts != c.attempts_digest) {
            return Err("the records are not the legs' at F's attempts");
        }
        if self.parent_reference != *blake3::hash(&parent_reference(c)).as_bytes() {
            return Err("the closure's parent reference is not P's");
        }
        Ok(())
    }
}

/// P's parent reference as the closure index encodes it (`TraderPrecommitBody::parent_reference`): a single-root
/// claim's `00 3e 00 01 claim_ref`, a conditional claim's `00 3f 00 01 G DevID position fulfillment_id`.
pub fn parent_reference(c: &claim::Resolved) -> Vec<u8> {
    if c.parent_conditional {
        let mut out = vec![0x00, 0x3F, 0x00, 0x01];
        out.extend_from_slice(&c.genesis);
        out.extend_from_slice(&c.device);
        out.extend_from_slice(&c.precommit_position.to_be_bytes());
        out.extend_from_slice(&c.parent_digest);
        out
    } else {
        let mut out = vec![0x00, 0x3E, 0x00, 0x01];
        out.extend_from_slice(&c.parent_digest);
        out
    }
}

/// Core's `Cursor` over the exercise: big-endian, every read bounded.
struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refused> {
        let end = self.i.checked_add(n).filter(|&e| e <= self.b.len()).ok_or("truncated")?;
        let out = &self.b[self.i..end];
        self.i = end;
        Ok(out)
    }
    fn d32(&mut self) -> Result<D32, Refused> {
        Ok(self.take(32)?.try_into().expect("32"))
    }
    fn u32(&mut self) -> Result<u64, Refused> {
        Ok(u64::from(u32::from_be_bytes(self.take(4)?.try_into().expect("4"))))
    }
    fn count(&mut self, min: u64, max: u64) -> Result<u64, Refused> {
        let n = self.u32()?;
        if n < min || n > max {
            return Err("a count outside its bounds");
        }
        Ok(n)
    }
    fn part(&mut self, min: u64, max: u64) -> Result<&'a [u8], Refused> {
        let n = self.count(min, max)?;
        self.take(n as usize)
    }
    fn env(&mut self, class: u16) -> Result<(), Refused> {
        let [a, b] = class.to_be_bytes();
        if self.take(4)? != [a, b, 0x00, 0x01] {
            return Err("an envelope of another class");
        }
        Ok(())
    }
}

fn d32(b: &[u8], at: usize) -> D32 {
    b[at..at + 32].try_into().expect("32")
}

/// A closure reference: its kind (0 a content address, 1 a single-root claim, 2 a conditional claim, 3 a setup), a
/// content address's class index (`CONTENT_CLASSES`), its content, its encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    pub kind: u8,
    pub class: u8,
    pub content: Vec<u8>,
    pub encoding: Vec<u8>,
}

impl Reference {
    /// The reference's element of the references' fingerprint: its position tag, its kind and its content's cells.
    fn element(&self, al: F128, tag: F128) -> F128 {
        let mut c = vec![tag, gp(u64::from(self.kind))];
        match self.kind {
            0 => {
                c.push(gp(u64::from(self.class)));
                c.extend(cells(&self.content[2..34].try_into().expect("32")));
            }
            2 => {
                c.extend(cells(&self.content[..32].try_into().expect("32")));
                c.extend(cells(&self.content[32..64].try_into().expect("32")));
                c.push(F128::new(u64::from_be_bytes(self.content[64..72].try_into().expect("8")), 0));
                c.extend(cells(&self.content[72..104].try_into().expect("32")));
            }
            _ => c.extend(cells(&self.content[..32].try_into().expect("32"))),
        }
        horner(al, &c)
    }
}

/// The classes a closure content address may name, each with its own addressing rule (`closure_content_address`:
/// the trader pre-balance object's, then `policy_object_address`'s three), in the program's order, with the
/// namespaces their addresses are taken under.
pub const CONTENT_CLASSES: [(u16, &[u8]); 4] = [
    (0x0007, b"DSM/market-policy-object/v1"),
    (0x0009, b"DSM/release-policy-object/v1"),
    (0x000A, b"DSM/fee-policy-object/v1"),
    (0x0061, b"DSM/sofi/trader-pre-balance-object/v1"),
];

/// `immutable_addr(namespace, payload)`: H(storage-object || namespace || H(namespace || payload)).
pub fn content_address(namespace: &[u8], payload: &[u8]) -> D32 {
    let inner = h(namespace, &[payload]);
    h(TAG_STORAGE_OBJECT, &[namespace, &inner])
}

fn reference_at(c: &mut Cursor<'_>) -> Result<Reference, Refused> {
    let at = c.i;
    let head = c.take(4)?;
    if head[0] != 0 || !(0x3D..=0x40).contains(&head[1]) || head[2] != 0 || head[3] != 1 {
        return Err("a closure reference of no reference class");
    }
    let kind = head[1] - 0x3D;
    let (class, n) = match kind {
        0 => {
            let cl = u16::from_be_bytes(c.b[c.i..].get(..2).ok_or("truncated")?.try_into().expect("2"));
            let class = CONTENT_CLASSES.iter().position(|(k, _)| *k == cl).ok_or("a content address of a class with no addressing rule")?;
            (class as u8, 34)
        }
        2 => (0, 104),
        _ => (0, 32),
    };
    let content = c.take(n)?.to_vec();
    Ok(Reference { kind, class, content, encoding: c.b[at..c.i].to_vec() })
}

/// The trader fold's T° and a DLV core's length from `at` (its entries' classes give their lengths).
fn core_len(x: &[u8], at: usize, head: usize) -> Result<usize, Refused> {
    let mut c = Cursor { b: x, i: at + head - 4 };
    let n = c.count(1, MAX_CORE_ENTRIES)?;
    for _ in 0..n {
        let env = c.take(4)?;
        let body = match env[1] {
            0x4E => 96,
            0x4F => 64,
            0x50 => 128,
            _ => return Err("an entry of no entry class"),
        };
        c.take(body + PATH_BYTES as usize)?;
    }
    Ok(c.i - at)
}

/// What P(E) gives the reader: the canonical legs and shadows, E recomputed, the settlement's op digest, the closure
/// references, T°'s range.
struct Preimage {
    legs: Vec<(D32, D32, D32)>,
    shadows: Vec<D32>,
    e: D32,
    op: D32,
    refs: Vec<Reference>,
    trader: (usize, usize),
    folds: Vec<DlvFold>,
    balances: D32,
}

// ── the trader balances' items (SoFi piece 7) ────────────────────────────────────────────────────────────────────

fn u64_be(x: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    for (i, v) in b.iter_mut().enumerate() {
        *v = x.get(at + i).copied().unwrap_or(0);
    }
    u64::from_be_bytes(b)
}

fn d32_or_zero(x: &[u8], at: usize) -> D32 {
    let mut b = [0u8; 32];
    for (i, v) in b.iter_mut().enumerate() {
        *v = x.get(at + i).copied().unwrap_or(0);
    }
    b
}

/// The trader balances' head (`ex_pek`) of the settlement whose envelope begins at `b0` of `x`: a swap's (0, token in,
/// amount in, token out, exact out), a close's (1, vault, reserve a, reserve b), a release's (2, vault, amount); every
/// integer its cell (`F128::new(v, 0)`).
pub fn balance_head(x: &[u8], b0: usize) -> Vec<F128> {
    let int = |v: u64| F128::new(v, 0);
    let mut out = vec![];
    match x.get(b0 + 1) {
        Some(0x54) => {
            out.push(int(1));
            out.extend(cells(&d32_or_zero(x, b0 + 4)));
            let q = if x.get(b0 + 101) == Some(&0x56) { b0 + 138 } else { b0 + 104 };
            out.push(int(u64_be(x, q)));
            out.push(int(u64_be(x, q + 8)));
        }
        Some(0x65) => {
            out.push(int(2));
            out.extend(cells(&d32_or_zero(x, b0 + 4)));
            let ol = u32::from_be_bytes([0, 1, 2, 3].map(|i| x.get(b0 + 132 + i).copied().unwrap_or(0))) as usize;
            out.push(int(u64_be(x, b0 + 136 + ol)));
        }
        _ => {
            out.push(int(0));
            out.extend(cells(&d32_or_zero(x, b0 + 4)));
            out.push(int(u64_be(x, b0 + 36)));
            out.extend(cells(&d32_or_zero(x, b0 + 44)));
            out.push(int(u64_be(x, b0 + 76)));
        }
    }
    out
}

/// A trader core entry's item (`ex_tc`) at `at` of `x`: a mutation's (0, key, pre, post), a read's (1, key, value,
/// value); none for a relationship.
pub fn balance_entry(x: &[u8], at: usize) -> Option<Vec<F128>> {
    let mut out = vec![];
    match x.get(at + 1) {
        Some(0x4E) => {
            out.push(F128::new(0, 0));
            for k in 0..3 {
                out.extend(cells(&d32_or_zero(x, at + 4 + 32 * k)));
            }
        }
        Some(0x4F) => {
            out.push(F128::new(1, 0));
            out.extend(cells(&d32_or_zero(x, at + 4)));
            out.extend(cells(&d32_or_zero(x, at + 36)));
            out.extend(cells(&d32_or_zero(x, at + 36)));
        }
        _ => return None,
    }
    Some(out)
}

/// The trader balances' items of the preimage `x` as the reader streams them, or why it has no read of `x`.
pub fn balance_items_of(x: &[u8]) -> Result<Vec<F128>, Refused> {
    let pe = preimage(x)?;
    Ok(balance_items(x, pe.trader.0))
}

/// The trader balances' items of the preimage `x` (whose T° begins at `t0`), each cell's bytes in order.
pub fn balance_items(x: &[u8], t0: usize) -> Vec<F128> {
    let mut out = balance_head(x, 4);
    let n = u32::from_be_bytes([0, 1, 2, 3].map(|i| x.get(t0 + 108 + i).copied().unwrap_or(0))) as usize;
    let mut at = t0 + 112;
    for _ in 0..n {
        if let Some(c) = balance_entry(x, at) {
            out.extend(c);
        }
        let pc = match x.get(at + 1) {
            Some(0x4E) => at + 100,
            Some(0x4F) => at + 68,
            _ => at + 132,
        };
        at = pc + PATH_BYTES as usize;
    }
    out
}

// ── the operation's fingerprint (piece 4's Op::elements, tags 3 to 9) and the cores' products (piece 5) ───────────
//
// The structures and the element code below are piece 4's (`sofi_val_program`, feat/sofi-val2: `Leg`, `Hop`, `Body`,
// `Entry`, `Core`, `Op::elements` from tag 3 on) and piece 5's (`sofi_ws_program::WsIn::op_elements`), taken over
// unchanged but for the names, so the elements this reader states are theirs cell for cell. Tags 1 and 2 (P's head and
// legs) are F_claim's.

/// A leg as piece 4 reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpLeg {
    pub vault: D32,
    pub parent: D32,
    pub setup: D32,
}

/// A swap's hop as piece 4 reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpHop {
    pub leg: OpLeg,
    pub token_in: D32,
    pub amount_in: u64,
    pub token_out: D32,
    pub amount_out: u64,
}

/// B as piece 4 reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpBody {
    Swap { token_in: D32, amount_in: u64, token_out: D32, exact_out: u64, hops: Vec<OpHop>, trader_ref: D32, core_refs: Vec<D32> },
    Close { leg: OpLeg, activated: bool, reserve_a: u64, reserve_b: u64, trader_ref: D32, core_ref: D32 },
    Release { leg: OpLeg, cell: D32, outcome: Vec<u8>, amount: u64, trader_ref: D32, core_ref: D32 },
}

/// A core entry as piece 4 reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpEntry {
    Mutation { key: D32, pre: D32, post: D32 },
    Read { key: D32, value: D32 },
    Relationship { genesis: D32, device: D32, vault: D32, base: D32 },
}

/// A DLV core as piece 4 reads it, with its entries (piece 5's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpCore {
    pub vault: D32,
    pub pre_root: D32,
    pub genesis: D32,
    pub device: D32,
    pub base: D32,
    /// `dlv_core_digest` of its encoding (c_V).
    pub digest: D32,
    pub entries: Vec<OpEntry>,
}

/// P(E)'s part of piece 4's `Op`, as this reader reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpView {
    pub body: OpBody,
    pub t_genesis: D32,
    pub t_device: D32,
    pub t_position: u64,
    pub t_pre_root: D32,
    pub entries: Vec<OpEntry>,
    pub t_digest: D32,
    /// `realize_root(T°, E)`, none when T°'s entries do not fold to its pre-root (Core's `CoreDoesNotFold`).
    pub fold: Option<D32>,
    pub cores: Vec<OpCore>,
    /// The `TraderPreBalance` addresses the closure names, in reference order.
    pub named: Vec<D32>,
}

fn op_int(v: u64) -> F128 {
    F128::new(v, 0)
}

fn op_d2(out: &mut Vec<F128>, d: &D32) {
    out.extend(cells(d));
}

/// The product of (z + element) over `elements` (piece 4's `fingerprint`).
pub fn fingerprint(z: F128, elements: &[F128]) -> F128 {
    elements.iter().fold(F128::new(1, 0), |acc, &e| acc * (z + e))
}

/// The outcome's first 64 bytes as four cells, zero-padded, and g^(its length) (piece 4's `outcome_cells`).
fn outcome_cells(o: &[u8]) -> Vec<F128> {
    let mut b = [0u8; 64];
    let n = o.len().min(64);
    b[..n].copy_from_slice(&o[..n]);
    let mut out: Vec<F128> = b.chunks(16).map(crate::program::cell).collect();
    out.push(gp(o.len() as u64));
    out
}

/// An entry's kind and four values (piece 4's tag 7, piece 5's `entry_cells`).
fn entry_cells(e: &OpEntry) -> (u64, [D32; 4]) {
    match e {
        OpEntry::Mutation { key, pre, post } => (0, [*key, *pre, *post, [0; 32]]),
        OpEntry::Read { key, value } => (1, [*key, *value, [0; 32], [0; 32]]),
        OpEntry::Relationship { genesis, device, vault, base } => (2, [*genesis, *device, *vault, *base]),
    }
}

fn hop_element(al: F128, i: usize, hp: &OpHop) -> F128 {
    let mut c = vec![op_int(4), gp(i as u64)];
    for d in [&hp.leg.vault, &hp.leg.parent, &hp.leg.setup, &hp.token_in] {
        op_d2(&mut c, d);
    }
    c.push(op_int(hp.amount_in));
    op_d2(&mut c, &hp.token_out);
    c.push(op_int(hp.amount_out));
    horner(al, &c)
}

/// The hop at `at` of the exercise `e` (176 bytes: vault, parent, setup, token in, amount in, token out, amount out).
fn hop_at(e: &[u8], at: u64) -> OpHop {
    let u = |k: u64| u64::from_be_bytes(span(e, at + k, 8).try_into().expect("8"));
    OpHop {
        leg: OpLeg { vault: d32_at(e, at), parent: d32_at(e, at + 32), setup: d32_at(e, at + 64) },
        token_in: d32_at(e, at + 96),
        amount_in: u(128),
        token_out: d32_at(e, at + 136),
        amount_out: u(168),
    }
}

fn core_element(al: F128, j: usize, co: &OpCore) -> F128 {
    let mut c = vec![op_int(8), gp(j as u64)];
    for d in [&co.vault, &co.pre_root, &co.genesis, &co.device, &co.base, &co.digest] {
        op_d2(&mut c, d);
    }
    horner(al, &c)
}

impl OpView {
    /// Piece 4's `Op::elements` from tag 3 on: B's head (by branch), each hop, each of a swap's core references, T°'s
    /// head, each entry, each core, each named pre-balance.
    pub fn elements(&self, al: F128) -> Vec<F128> {
        let mut out = vec![];
        let mut e = |c: Vec<F128>| out.push(horner(al, &c));
        let mut c = vec![op_int(3)];
        match &self.body {
            OpBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_ref, core_refs } => {
                c.push(gp(0));
                op_d2(&mut c, token_in);
                c.push(op_int(*amount_in));
                op_d2(&mut c, token_out);
                c.push(op_int(*exact_out));
                c.push(gp(hops.len() as u64));
                op_d2(&mut c, trader_ref);
                c.push(gp(core_refs.len() as u64));
                e(c);
                for (i, hp) in hops.iter().enumerate() {
                    let mut c = vec![op_int(4), gp(i as u64)];
                    for d in [&hp.leg.vault, &hp.leg.parent, &hp.leg.setup, &hp.token_in] {
                        op_d2(&mut c, d);
                    }
                    c.push(op_int(hp.amount_in));
                    op_d2(&mut c, &hp.token_out);
                    c.push(op_int(hp.amount_out));
                    e(c);
                }
                for (i, r) in core_refs.iter().enumerate() {
                    let mut c = vec![op_int(5), gp(i as u64)];
                    op_d2(&mut c, r);
                    e(c);
                }
            }
            OpBody::Close { leg, activated, reserve_a, reserve_b, trader_ref, core_ref } => {
                c.push(gp(1));
                for d in [&leg.vault, &leg.parent, &leg.setup] {
                    op_d2(&mut c, d);
                }
                c.push(op_int(u64::from(*activated)));
                c.push(op_int(*reserve_a));
                c.push(op_int(*reserve_b));
                op_d2(&mut c, trader_ref);
                op_d2(&mut c, core_ref);
                e(c);
            }
            OpBody::Release { leg, cell, outcome, amount, trader_ref, core_ref } => {
                c.push(gp(2));
                for d in [&leg.vault, &leg.parent, &leg.setup, cell] {
                    op_d2(&mut c, d);
                }
                c.extend(outcome_cells(outcome));
                c.push(op_int(*amount));
                op_d2(&mut c, trader_ref);
                op_d2(&mut c, core_ref);
                e(c);
            }
        }
        let mut c = vec![op_int(6)];
        op_d2(&mut c, &self.t_genesis);
        op_d2(&mut c, &self.t_device);
        c.push(op_int(self.t_position));
        op_d2(&mut c, &self.t_pre_root);
        op_d2(&mut c, &self.t_digest);
        c.push(op_int(u64::from(self.fold.is_some())));
        op_d2(&mut c, &self.fold.unwrap_or([0; 32]));
        c.push(gp(self.entries.len() as u64));
        c.push(gp(self.cores.len() as u64));
        c.push(gp(self.named.len() as u64));
        e(c);
        for (k, en) in self.entries.iter().enumerate() {
            let (kind, vals) = entry_cells(en);
            let mut c = vec![op_int(7), gp(k as u64), gp(kind)];
            for d in &vals {
                op_d2(&mut c, d);
            }
            e(c);
        }
        for (j, co) in self.cores.iter().enumerate() {
            let mut c = vec![op_int(8), gp(j as u64)];
            for d in [&co.vault, &co.pre_root, &co.genesis, &co.device, &co.base, &co.digest] {
                op_d2(&mut c, d);
            }
            e(c);
        }
        for (j, a) in self.named.iter().enumerate() {
            let mut c = vec![op_int(9), gp(j as u64)];
            op_d2(&mut c, a);
            e(c);
        }
        out
    }

    /// Piece 5's `op_elements` for core j: the swap's hop of the core (tag 4; a one-hop swap's one hop, as Core's
    /// `canonical_legs` takes it; none for a close or a release), the core (tag 8), each of its entries (tag 10: g^j,
    /// g^k, g^kind, four values).
    pub fn core_elements(&self, al: F128, j: usize) -> Vec<F128> {
        let mut out = vec![];
        let co = &self.cores[j];
        if let OpBody::Swap { hops, .. } = &self.body {
            let at = if hops.len() == 1 { Some(0) } else { hops.iter().position(|h| h.leg.vault == co.vault) };
            if let Some(i) = at {
                out.push(hop_element(al, i, &hops[i]));
            }
        }
        out.push(core_element(al, j, co));
        let gj = gp(j as u64);
        for (k, e) in co.entries.iter().enumerate() {
            let (kind, vals) = entry_cells(e);
            let mut c = vec![op_int(10), gj, gp(k as u64), gp(kind)];
            for d in &vals {
                op_d2(&mut c, d);
            }
            out.push(horner(al, &c));
        }
        out
    }

    /// The cores' products' items: per core j, [g^j, the product of (z + element) over its elements].
    pub fn core_products(&self, z: F128, al: F128) -> Vec<F128> {
        (0..self.cores.len()).flat_map(|j| [gp(j as u64), fingerprint(z, &self.core_elements(al, j))]).collect()
    }
}

fn op_entries(x: &[u8], mut at: usize, n: usize) -> Vec<OpEntry> {
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let d = |k: usize| d32_or_zero(x, at + 4 + 32 * k);
        let (en, pc) = match x.get(at + 1) {
            Some(0x4E) => (OpEntry::Mutation { key: d(0), pre: d(1), post: d(2) }, at + 100),
            Some(0x4F) => (OpEntry::Read { key: d(0), value: d(1) }, at + 68),
            _ => (OpEntry::Relationship { genesis: d(0), device: d(1), vault: d(2), base: d(3) }, at + 132),
        };
        out.push(en);
        at = pc + PATH_BYTES as usize;
    }
    out
}

/// P(E)'s part of piece 4's `Op` (the preimage `x`, which [`preimage`] accepted and gave `pe`; the fold
/// `realize_root(T°, E)`, none when T° does not fold).
fn op_view(x: &[u8], pe: &Preimage, realize: Option<D32>) -> OpView {
    let b0 = 4;
    let lg = |at: usize| OpLeg { vault: d32_or_zero(x, at), parent: d32_or_zero(x, at + 32), setup: d32_or_zero(x, at + 64) };
    let body = match x[b0 + 1] {
        0x54 => {
            let succ = x[b0 + 101] == 0x56;
            let r = if succ { b0 + 138 } else { b0 + 104 };
            OpBody::Close {
                leg: lg(b0 + 4),
                activated: !succ,
                reserve_a: u64_be(x, r),
                reserve_b: u64_be(x, r + 8),
                trader_ref: d32_or_zero(x, r + 16),
                core_ref: d32_or_zero(x, r + 48),
            }
        }
        0x65 => {
            let ol = u32::from_be_bytes(x[b0 + 132..b0 + 136].try_into().expect("4")) as usize;
            OpBody::Release {
                leg: lg(b0 + 4),
                cell: d32_or_zero(x, b0 + 100),
                outcome: x[b0 + 136..b0 + 136 + ol].to_vec(),
                amount: u64_be(x, b0 + 136 + ol),
                trader_ref: d32_or_zero(x, b0 + 144 + ol),
                core_ref: d32_or_zero(x, b0 + 176 + ol),
            }
        }
        _ => {
            let nh = u32::from_be_bytes(x[b0 + 84..b0 + 88].try_into().expect("4")) as usize;
            let hops: Vec<OpHop> = (0..nh)
                .map(|i| {
                    let at = b0 + 88 + HOP_BYTES as usize * i;
                    OpHop {
                        leg: lg(at),
                        token_in: d32_or_zero(x, at + 96),
                        amount_in: u64_be(x, at + 128),
                        token_out: d32_or_zero(x, at + 136),
                        amount_out: u64_be(x, at + 168),
                    }
                })
                .collect();
            let t = b0 + 88 + HOP_BYTES as usize * nh;
            let nd = u32::from_be_bytes(x[t + 32..t + 36].try_into().expect("4")) as usize;
            let core_refs = (0..nd).map(|i| d32_or_zero(x, t + 36 + 32 * i)).collect();
            OpBody::Swap {
                token_in: d32_or_zero(x, b0 + 4),
                amount_in: u64_be(x, b0 + 36),
                token_out: d32_or_zero(x, b0 + 44),
                exact_out: u64_be(x, b0 + 76),
                hops,
                trader_ref: d32_or_zero(x, t),
                core_refs,
            }
        }
    };
    let (t0, t1) = pe.trader;
    let ne = u32::from_be_bytes(x[t0 + 108..t0 + 112].try_into().expect("4")) as usize;
    let mut cores = Vec::new();
    let mut at = t1 + 4;
    for shadow in &pe.shadows {
        let n = u32::from_be_bytes(x[at + 164..at + 168].try_into().expect("4")) as usize;
        let len = core_len(x, at, 168).expect("a core the preimage read");
        cores.push(OpCore {
            vault: d32_or_zero(x, at + 4),
            pre_root: d32_or_zero(x, at + 36),
            genesis: d32_or_zero(x, at + 68),
            device: d32_or_zero(x, at + 100),
            base: d32_or_zero(x, at + 132),
            digest: *shadow,
            entries: op_entries(x, at + 168, n),
        });
        at += len;
    }
    OpView {
        body,
        t_genesis: d32_or_zero(x, t0 + 4),
        t_device: d32_or_zero(x, t0 + 36),
        t_position: u64_be(x, t0 + 68),
        t_pre_root: d32_or_zero(x, t0 + 76),
        entries: op_entries(x, t0 + 112, ne),
        t_digest: h(fold::TAG_TRADER_CORE, &[&x[t0..t1]]),
        fold: realize,
        cores,
        named: pe.refs.iter().filter(|r| r.kind == 0 && r.class == 3).map(|r| r.content[2..34].try_into().expect("32")).collect(),
    }
}

/// The plain BLAKE3 of the cells' bytes.
pub fn cells_digest(c: &[F128]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    for x in c {
        hasher.update(&cell_bytes(x));
    }
    *hasher.finalize().as_bytes()
}

/// `SettlementPreimage::decode` and `recompute_e` over `x`, as this reader reads them: the layout and bounds, B's
/// three branches, the closure index (each reference of a reference class, a content address of a class with an
/// addressing rule, strictly ascending), T° (read by the trader fold), the DLV cores (one a leg, strictly ascending
/// by vault id, each entry of an entry class with its keys strictly ascending and a path of 256), the hops' vaults
/// distinct, each core's vault a hop's on a route.
fn preimage(x: &[u8]) -> Result<Preimage, Refused> {
    if x.len() as u64 > MAX_PREIMAGE_BYTES {
        return Err("a preimage past MAX_SETTLEMENT_PREIMAGE_BYTES");
    }
    let mut c = Cursor { b: x, i: 0 };
    c.env(0x0059)?;
    let b0 = c.i;
    let class = *x.get(b0 + 1).ok_or("truncated")?;
    let mut route = Hash::tagged(TAG_ROUTE_DIGEST);
    let (hops, op, leg): (Vec<(D32, D32, D32)>, D32, Option<(D32, D32, D32)>) = match class {
        0x53 => {
            c.env(0x0053)?;
            c.take(80)?;
            let at = c.i;
            let nh = c.count(1, MAX_LEGS)?;
            let mut hops = Vec::with_capacity(nh as usize);
            for _ in 0..nh {
                let hop = c.take(HOP_BYTES as usize)?;
                hops.push((d32(hop, 0), d32(hop, 32), d32(hop, 64)));
            }
            route.absorb(&[0x00, 0x57, 0x00, 0x01]);
            route.absorb(&x[at..c.i]);
            c.take(32)?;
            let nd = c.count(1, MAX_LEGS)?;
            c.take(32 * nd as usize)?;
            let mut vaults: Vec<D32> = hops.iter().map(|h| h.0).collect();
            vaults.sort();
            if vaults.windows(2).any(|w| w[0] == w[1]) {
                return Err("two hops of one vault");
            }
            (hops, [0; 32], None)
        }
        0x54 => {
            c.env(0x0054)?;
            let lg = (c.d32()?, c.d32()?, c.d32()?);
            route.absorb(&[0x00, 0x58, 0x00, 0x01]);
            route.absorb(&x[b0 + 4..b0 + 100]);
            match x.get(c.i + 1) {
                Some(0x55) => c.env(0x0055)?,
                Some(0x56) => {
                    c.env(0x0056)?;
                    c.take(34)?;
                }
                _ => return Err("an owner authority of no authority class"),
            }
            let r = c.take(16)?;
            route.absorb(r);
            c.take(64)?;
            (vec![], [0; 32], Some(lg))
        }
        0x65 => {
            c.env(0x0065)?;
            let lg = (c.d32()?, c.d32()?, c.d32()?);
            let verdict = c.d32()?;
            let outcome = c.part(1, MAX_OUTCOME_BYTES)?;
            c.take(8)?;
            route.absorb(&[0x00, 0x66, 0x00, 0x01]);
            route.absorb(&x[b0 + 4..c.i]);
            c.take(64)?;
            (vec![], crate::reference::release_op_digest(&verdict, outcome), Some(lg))
        }
        _ => return Err("a settlement of no settlement class"),
    };
    // The closure index.
    c.env(0x0041)?;
    let nr = c.count(0, MAX_CLOSURE)?;
    let mut refs: Vec<Reference> = Vec::with_capacity(nr as usize);
    for _ in 0..nr {
        let r = reference_at(&mut c)?;
        if refs.last().is_some_and(|p| p.encoding >= r.encoding) {
            return Err("the closure's references are not strictly ascending");
        }
        refs.push(r);
    }
    let b = h(TAG_SETTLEMENT_CORE, &[&x[b0..c.i]]);
    let x_route = route.finalize();
    // T°.
    let t0 = c.i;
    if x.get(t0..t0 + 4) != Some(&[0x00, 0x51, 0x00, 0x01][..]) {
        return Err("not a trader core");
    }
    let tl = core_len(x, t0, 112)?;
    let c_t = h(fold::TAG_TRADER_CORE, &[&x[t0..t0 + tl]]);
    c.i = t0 + tl;
    // The DLV cores.
    let leg_count = if hops.is_empty() { 1 } else { hops.len() as u64 };
    let n = c.count(1, MAX_LEGS)?;
    if n != leg_count {
        return Err("not one DLV core a leg");
    }
    let (mut legs, mut shadows, mut ranges) = (Vec::new(), Vec::new(), Vec::new());
    let mut prev: Option<D32> = None;
    for _ in 0..n {
        let v0 = c.i;
        c.env(0x0052)?;
        let v = c.d32()?;
        if prev.is_some_and(|p| p >= v) {
            return Err("the DLV cores are not strictly ascending");
        }
        prev = Some(v);
        c.take(128)?;
        let ne = c.count(1, MAX_CORE_ENTRIES)?;
        let mut kp: Option<D32> = None;
        for _ in 0..ne {
            let env = c.take(4)?;
            if env[0] != 0 || env[2] != 0 || env[3] != 1 {
                return Err("an entry's envelope");
            }
            let key = match env[1] {
                0x4E => {
                    let k = c.d32()?;
                    c.take(64)?;
                    k
                }
                0x4F => {
                    let k = c.d32()?;
                    c.take(32)?;
                    k
                }
                0x50 => {
                    let (g, d, vault) = (c.d32()?, c.d32()?, c.d32()?);
                    c.take(32)?;
                    crate::reference::relationship_key(&g, &d, &vault)
                }
                _ => return Err("an entry of no entry class"),
            };
            if kp.is_some_and(|p| p >= key) {
                return Err("a core's entries are not strictly ascending");
            }
            kp = Some(key);
            if c.take(4)? != [0, 0, 1, 0] {
                return Err("a path of another length");
            }
            c.take(32 * 256)?;
        }
        let shadow = h(TAG_DLV_CORE, &[&x[v0..c.i]]);
        ranges.push((v0, c.i));
        let lg = match leg {
            Some(lg) => lg,
            None if n == 1 => hops[0],
            None => *hops.iter().find(|h| h.0 == v).ok_or("a DLV core of no hop's vault")?,
        };
        legs.push(lg);
        shadows.push(shadow);
    }
    if c.i != x.len() {
        return Err("trailing bytes in the preimage");
    }
    let e = if n == 1 {
        let (v, r, rho) = legs[0];
        h(TAG_ATOMIC_EXT_V4, &[&v, &r, &rho, &c_t, &shadows[0], &b, &x_route])
    } else {
        let mut gamma = vec![0x00, 0x4A, 0x00, 0x01];
        gamma.extend_from_slice(&(n as u32).to_be_bytes());
        for ((v, r, rho), s) in legs.iter().zip(&shadows) {
            for d in [v, r, rho, s] {
                gamma.extend_from_slice(d);
            }
        }
        h(TAG_ATOMIC_EXT_V5, &[&c_t, &b, &x_route, &h(TAG_ROUTE_LEG_SET, &[&gamma])])
    };
    let folds = ranges.iter().map(|&(a, b)| dlv_core(&x[a..b], &e).map(|(f, _)| f)).collect::<Result<Vec<_>, _>>()?;
    let balances = cells_digest(&balance_items(x, t0));
    Ok(Preimage { legs, shadows, e, op, refs, trader: (t0, t0 + tl), folds, balances })
}

/// What this reader accepts of `exercise`: `SofiExercise::decode`'s layout and bounds; F's envelope (class 0x005C,
/// body 0x0039, SPX256f, a signature of 49,856 bytes) and its signature over `m_F` by the key at the body's tail; P(E)
/// ([`preimage`]) recomputing P's E, its legs P's (in its cores' order), the trader fold over T°; each witness 164
/// bytes of class 0x0038 naming P's id, P's E and the canonical shadow of its leg, their ids sorted F's set; the
/// closure objects one a reference, each the object its reference names (a content address's or a single-root
/// claim's; a conditional claim's or a setup's is not read by this build), P's parent reference among them; each
/// record's head; without records no proof, with them the proof's claims vault chains alone, one a record, at most
/// `VAULT_SLOTS`, each with P's E and the settlement's op digest. F's body and P are F_claim's (bound by
/// [`Resolved::binds`]): their fields are read at the places F_claim's layout gives them.
/// P(E)'s bytes inside an exercise (its third part), for the readers that take P(E) itself (the trader balances).
pub fn preimage_bytes(exercise: &[u8]) -> Result<&[u8], Refused> {
    let mut c = Cursor { b: exercise, i: 0 };
    if c.take(4)? != [0x00, 0x5E, 0x00, 0x04] {
        return Err("not an exercise");
    }
    c.part(1, claim::MAX_PART_BYTES)?;
    c.part(1, claim::MAX_PART_BYTES)?;
    c.part(1, claim::MAX_PART_BYTES)
}

pub fn resolve(exercise: &[u8]) -> Result<Resolved, Refused> {
    if exercise.len() > MAX_EXERCISE_BYTES {
        return Err("an exercise past MAX_EXERCISE_BYTES");
    }
    let mut c = Cursor { b: exercise, i: 0 };
    if c.take(4)? != [0x00, 0x5E, 0x00, 0x04] {
        return Err("not an exercise");
    }
    let f_env = c.part(1, claim::MAX_PART_BYTES)?;
    let p_body = c.part(1, claim::MAX_PART_BYTES)?;
    let pre = c.part(1, claim::MAX_PART_BYTES)?;
    // F's envelope.
    let mut f = Cursor { b: f_env, i: 0 };
    if f.take(6)? != [0x00, 0x5C, 0x00, 0x01, 0x00, 0x39] {
        return Err("F's envelope");
    }
    let body = f.part(1, claim::MAX_BODY_BYTES)?;
    if body.len() < 111 || body[..4] != [0x00, 0x39, 0x00, 0x01] {
        return Err("F's body");
    }
    if f.take(6)? != [0x00, 0x02, 0x00, 0x00, 0xC2, 0xC0] {
        return Err("F's signature is not SPX256f's");
    }
    let signature = f.take(SIG_BYTES)?;
    if f.i != f_env.len() {
        return Err("trailing bytes in F's envelope");
    }
    let key: [u8; PK_BYTES] = body[body.len() - 96..body.len() - 32].try_into().expect("64");
    let m_f = h(claim::TAG_FULFILLMENT_SIGN, &[body]);
    if !crate::spx::verifies(&key, &m_f, signature) {
        return Err("F's signature does not verify");
    }
    // F's set (F_claim reads it strictly ascending, and its count's bounds).
    let mut fs = Cursor { b: body, i: 36 };
    let ns = fs.count(1, claim::MAX_ITEMS)?;
    let set: Vec<D32> = (0..ns).map(|_| fs.d32()).collect::<Result<_, _>>()?;
    if fs.i + 1 > body.len() - 110 {
        return Err("F's set past its tail");
    }
    // P: E and the legs at their places (P is F_claim's by its identity).
    if p_body.len() < 148 {
        return Err("P shorter than its head");
    }
    let e = d32(p_body, 112);
    let nl = u32::from_be_bytes(p_body[144..148].try_into().expect("4")) as usize;
    let legs: Vec<claim::Leg> = (0..nl)
        .map_while(|j| {
            let at = 148 + 96 * j;
            (at + 96 <= p_body.len())
                .then(|| claim::Leg { vault_id: d32(p_body, at), parent_root: d32(p_body, at + 32), setup_ref: d32(p_body, at + 64) })
        })
        .collect();
    let pid = h(claim::TAG_PRECOMMIT_ID, &[p_body]);
    let setup = |j: usize| legs.get(j).map_or([0; 32], |l| l.setup_ref);
    // P(E).
    let pe = preimage(pre)?;
    if pe.e != e {
        return Err("recompute_e(P(E)) is not P's E");
    }
    let named: Vec<(D32, D32, D32)> = legs.iter().map(|l| (l.vault_id, l.parent_root, l.setup_ref)).collect();
    if named != pe.legs {
        return Err("P's legs are not the preimage's");
    }
    let tr = &pre[pe.trader.0..pe.trader.1];
    let (folded, t_folds) = fold::read(tr, &e)?;
    let view = op_view(pre, &pe, t_folds.then_some(folded.realize_root));
    let (z, al) = challenge(exercise);
    // Witnesses.
    let n = c.u32()?;
    if n == 0 || n > claim::MAX_ITEMS {
        return Err("the witnesses' count");
    }
    let mut lw = blake3::Hasher::new();
    let mut ids = Vec::with_capacity(n as usize);
    for j in 0..n as usize {
        let w = c.part(1, claim::MAX_PART_BYTES)?;
        if w.len() as u64 != WITNESS_BYTES || w[..4] != [0x00, 0x38, 0x00, 0x01] {
            return Err("a witness is not a policy fulfillment");
        }
        if d32(w, 4) != pid || d32(w, 36) != e {
            return Err("a witness names another precommit or E");
        }
        if pe.shadows.get(j) != Some(&d32(w, 132)) {
            return Err("a witness's shadow is not its leg's canonical one");
        }
        lw.update(&w[68..132]);
        lw.update(&setup(j));
        ids.push(h(TAG_DLV_POLICY_FULFILLMENT, &[w]));
    }
    if n as usize != pe.legs.len() {
        return Err("not one witness a leg");
    }
    ids.sort();
    if ids != set {
        return Err("the witnesses' ids are not F's set");
    }
    // Closure objects.
    let mut cq = blake3::Hasher::new();
    let mut conditional_list = Vec::new();
    let m = c.u32()?;
    if m != pe.refs.len() as u64 {
        return Err("not one closure object a reference");
    }
    for r in &pe.refs {
        let obj = c.part(1, claim::MAX_PART_BYTES)?;
        let named = match r.kind {
            0 => content_address(CONTENT_CLASSES[r.class as usize].1, obj).as_slice() == &r.content[2..34],
            1 => h(TAG_ROOT_CLAIM_ENVELOPE, &[obj]).as_slice() == &r.content[..],
            2 => {
                // decode_registered_economic_claim's ConditionalSofi: F_claim's reading, with the reference's fields.
                let c = claim::resolve(obj).map_err(|_| "a closure conditional claim F_claim refuses")?;
                let (g, d, pos, fid) = conditional_fields(&r.content);
                if c.genesis == g && c.device == d && c.position == pos && c.fulfillment_id == fid {
                    let id = h(TAG_CELL_ENTRY, &[obj]);
                    for x in conditional_cells(&id, &g, &d, pos, &fid) {
                        cq.update(&cell_bytes(&x));
                    }
                    conditional_list.push((id, g, d, pos, fid));
                    true
                } else {
                    false
                }
            }
            _ => setup_object(obj).is_some_and(|rho| rho.as_slice() == &r.content[..]),
        };
        if !named {
            return Err("a closure object is not its reference's");
        }
    }
    // P's parent reference.
    let mut pref = vec![0x00, 0x00, 0x00, 0x01];
    match p_body[77] {
        0x3B => {
            pref[1] = 0x3E;
            pref.extend_from_slice(&p_body[80..112]);
        }
        0x3C => {
            pref[1] = 0x3F;
            pref.extend_from_slice(&p_body[4..76]);
            pref.extend_from_slice(&p_body[80..112]);
        }
        _ => return Err("P's parent of no parent class"),
    }
    // In the closure or not, the reader states which (Core's ParentReferenceNotInClosure is validation's verdict).
    let parent_in_closure = pe.refs.iter().any(|r| r.encoding == pref);
    // Records.
    let k = c.u32()?;
    if k > claim::MAX_ITEMS {
        return Err("the records' count");
    }
    let (mut lr, mut ar, mut rl) = (blake3::Hasher::new(), blake3::Hasher::new(), blake3::Hasher::new());
    let mut first_attempt = 0;
    for j in 0..k as usize {
        let r = c.part(1, MAX_RECORD_BYTES)?;
        if (r.len() as u64) < RECORD_HEAD {
            return Err("a record shorter than its head");
        }
        lr.update(&r[2..34]);
        lr.update(&r[42..74]);
        lr.update(&setup(j));
        ar.update(&r[2..34]);
        ar.update(&r[74..82]);
        rl.update(blake3::hash(r).as_bytes());
        if j == 0 {
            first_attempt = u64::from_be_bytes(r[74..82].try_into().expect("8"));
        }
    }
    // The proof.
    let ql = c.u32()?;
    if ql > MAX_PROOF_BYTES {
        return Err("the proof's length");
    }
    let proof = c.take(ql as usize)?;
    if c.i != exercise.len() {
        return Err("trailing bytes");
    }
    let mut ch = blake3::Hasher::new();
    let mut op_digest = [0; 32];
    if k == 0 {
        if ql != 0 {
            return Err("a proof without records");
        }
    } else {
        if ql == 0 {
            return Err("records without their proof");
        }
        if k > VAULT_SLOTS {
            return Err("more records than a proof's chains");
        }
        let mut p = Cursor { b: proof, i: 0 };
        p.take(2)?;
        let claims = p.part(0, u64::MAX)?;
        if claims.len() as u64 != 18 + CHAIN_BYTES * k || claims[..16] != [0; 16] || claims[16] != 0 || u64::from(claims[17]) != k {
            return Err("the proof's claims are not one vault chain a record");
        }
        for j in 0..k as usize {
            let chain = &claims[18 + 232 * j..18 + 232 * (j + 1)];
            if d32(chain, 104) != e {
                return Err("a chain of another E");
            }
            let op = d32(chain, 168);
            if j == 0 {
                op_digest = op;
            } else if op != op_digest {
                return Err("the chains' op digests differ");
            }
            ch.update(chain);
        }
        if op_digest != pe.op {
            return Err("the chains' op digest is not the settlement's");
        }
        let inner = p.u32()?;
        if p.i as u64 + inner != proof.len() as u64 {
            return Err("the inner proof's length");
        }
    }
    Ok(Resolved {
        exercise_id: h(TAG_CELL_ENTRY, &[exercise]),
        fulfillment_id: h(claim::TAG_FULFILLMENT_ID, &[body]),
        precommit_id: pid,
        external_commitment: e,
        witness_legs: *lw.finalize().as_bytes(),
        record_legs: *lr.finalize().as_bytes(),
        record_attempts: *ar.finalize().as_bytes(),
        record_digests: *rl.finalize().as_bytes(),
        chains: *ch.finalize().as_bytes(),
        op_digest,
        first_attempt,
        records: k,
        witnesses: n,
        trader_genesis: folded.genesis,
        trader_device: folded.device,
        trader_position: folded.position,
        trader_pre_root: folded.pre_root,
        realize_root: folded.realize_root,
        parent_reference: *blake3::hash(&pref).as_bytes(),
        conditional_claims: *cq.finalize().as_bytes(),
        setups_fingerprint: {
            closure_objects(exercise).unwrap_or_default().iter().fold(F128::new(1, 0), |fp, obj| match setup_object(obj) {
                Some(rho) => {
                    fp * pow(z + setup_element(al, &obj[10..10 + SETUP_BODY as usize], &rho), setup_multiplicity(&legs, &rho))
                }
                None => fp,
            })
        },
        dlv_folds: {
            let mut d = blake3::Hasher::new();
            for f in &pe.folds {
                d.update(&f.item());
            }
            *d.finalize().as_bytes()
        },
        balances: pe.balances,
        fp_op: fingerprint(z, &view.elements(al)),
        core_products: cells_digest(&view.core_products(z, al)),
        parent_in_closure,
        operation: Some(view),
        folds: pe.folds.clone(),
        conditional_list,
        legs,
    })
}

// ── the DLV folds (SoFi validation piece 6) ────────────────────────────────────────────────────────────────────

/// A vault relationship leaf's envelope (class 0x004C, schema 1).
pub const VAULT_RELATIONSHIP_LEAF_ENV: [u8; 4] = [0x00, 0x4C, 0x00, 0x01];

/// One DLV core's fold, as the exercise states it: an item of the DLV folds (`ex_ve`, EX_DS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DlvFold {
    pub vault_id: D32,
    pub pre_root: D32,
    /// The root after the core's entries; zero when they do not fold.
    pub post_root: D32,
    /// The relationship checks' state, as g's exponent: 0 no relationship entry; 1 one passed its checks and none
    /// failed; 2, 3 the first failure its identity, its base, before any passed; 4, 5 the same after one passed.
    pub relationships: u8,
    /// Every entry's own path folds its pre leaf to the core's pre-root (Core's batch fold accepts the entries).
    pub folds: bool,
}

/// What Core gives a core's fold (`dlv_fold_entries` then `fold_core`, as validation notes it per core).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DlvVerdict {
    /// The root after the entries (the vault's post root).
    Folds(D32),
    RelationshipIdentityMismatch,
    RelationshipBaseMismatch,
    /// `Incomplete(VaultLeaf)`: a relationship entry reached the vault leaf the verifier does not hold.
    VaultLeafMissing,
    CoreDoesNotFold,
}

impl DlvFold {
    /// The item's bytes: the vault id, the pre-root, the post root, then the relationship state's cell and the fold's
    /// (1 folds, g does not).
    pub fn item(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.pre_root);
        out.extend_from_slice(&self.post_root);
        out.extend_from_slice(&cell_bytes(&gp(u64::from(self.relationships))));
        out.extend_from_slice(&cell_bytes(&gp(u64::from(!self.folds))));
        out
    }

    /// THE READER'S RULE for one core: its verdict, `held` whether the verifier holds the vault's leaves (the vault's
    /// state at the core's pre-root, which `vault_leaves_from_core` turns into every relationship leaf's pre value).
    /// Core runs every relationship entry's identity, base and leaf checks in entry order before it folds, and stops
    /// at the first that fails.
    pub fn verdict(&self, held: bool) -> DlvVerdict {
        let passed_one = matches!(self.relationships, 1 | 4 | 5);
        let failure = match self.relationships {
            2 | 4 => Some(DlvVerdict::RelationshipIdentityMismatch),
            3 | 5 => Some(DlvVerdict::RelationshipBaseMismatch),
            _ => None,
        };
        match failure {
            Some(f) if !passed_one => f,
            _ if passed_one && !held => DlvVerdict::VaultLeafMissing,
            Some(f) => f,
            None if !self.folds => DlvVerdict::CoreDoesNotFold,
            None => DlvVerdict::Folds(self.post_root),
        }
    }
}

/// A DLV core's entry as the fold reads it (the hints): its class, its fold entry (key, the pre value Core folds, its
/// post value, its path), and for a relationship the pre value of the other reading (`None` absent), whether its
/// identity and its base differ from the core's, and whether its leaf is absent at the pre-root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DlvEntry {
    pub class: u8,
    pub entry: crate::reference::FoldEntry,
    pub other: Option<D32>,
    pub identity_differs: bool,
    pub base_differs: bool,
    pub absent: bool,
}

fn root_from(key: &D32, value: Option<&D32>, path: &[D32]) -> D32 {
    use crate::reference::{econ_node, get_bit, leaf_node};
    let mut node = leaf_node(key, value);
    for level in (0..crate::reference::HEIGHT).rev() {
        let sibling = path[crate::reference::HEIGHT - 1 - level];
        node = if get_bit(key, level) == 0 { econ_node(&node, &sibling) } else { econ_node(&sibling, &node) };
    }
    node
}

/// A DLV core's fold under `e` (P's E), as the exercise reads it: Core's `dlv_fold_entries` with the vault leaves
/// `vault_leaves_from_core` gives (the verifier's authenticated-root mode, SoFi Amendment S24: a relationship's leaf
/// absent exactly when the absent leaf folds to the pre-root by the entry's path, else the core's trader's leaf at
/// the entry's base), then `fold_core`. A relationship entry's values are over its own genesis and device (the
/// core's when its identity check passes, which is all Core reads). The bytes are a DLV core P(E)'s reader accepted.
pub fn dlv_core(core: &[u8], e: &D32) -> Result<(DlvFold, Vec<DlvEntry>), Refused> {
    use crate::reference::{FoldEntry, relationship_key, relationship_leaf_next, vault_relationship_leaf_value};
    let present = |v: D32| (v != [0; 32]).then_some(v);
    let mut c = Cursor { b: core, i: 0 };
    c.env(0x0052)?;
    let vault_id = c.d32()?;
    let pre_root = c.d32()?;
    let (g, dev, base) = (c.d32()?, c.d32()?, c.d32()?);
    let n = c.count(1, MAX_CORE_ENTRIES)?;
    let mut entries = Vec::new();
    let mut rel: u8 = 0;
    for _ in 0..n {
        let env = c.take(4)?;
        let class = env[1].wrapping_sub(0x4E);
        let (key, pre, post, other, im, bm) = match class {
            0 => {
                let key = c.d32()?;
                (key, present(c.d32()?), present(c.d32()?), None, false, false)
            }
            1 => {
                let key = c.d32()?;
                let v = present(c.d32()?);
                (key, v, v, None, false, false)
            }
            _ => {
                let (g1, d1, v1, b1) = (c.d32()?, c.d32()?, c.d32()?, c.d32()?);
                let key = relationship_key(&g1, &d1, &v1);
                let value = vault_relationship_leaf_value(&g1, &d1, &b1);
                let post = vault_relationship_leaf_value(&g1, &d1, &relationship_leaf_next(&b1, e));
                (key, Some(value), Some(post), None, (g1, d1) != (g, dev), b1 != base)
            }
        };
        if c.take(4)? != [0, 0, 1, 0] {
            return Err("a path of another length");
        }
        let path = (0..crate::reference::HEIGHT).map(|_| c.d32()).collect::<Result<Vec<_>, _>>()?;
        let (pre, other, absent) = if class == 2 {
            let absent = root_from(&key, None, &path) == pre_root;
            if absent { (None, pre, true) } else { (pre, None, false) }
        } else {
            (pre, other, false)
        };
        if class == 2 && rel <= 1 {
            rel = if im { 2 + 2 * rel } else if bm { 3 + 2 * rel } else { 1 };
        }
        entries.push(DlvEntry {
            class,
            entry: FoldEntry { key, pre, post, path },
            other,
            identity_differs: im,
            base_differs: bm,
            absent,
        });
    }
    if c.i != core.len() {
        return Err("trailing bytes in a DLV core");
    }
    let refs: Vec<FoldEntry> = entries.iter().map(|d| d.entry.clone()).collect();
    let folds = refs.iter().all(|f| root_from(&f.key, f.pre.as_ref(), &f.path) == pre_root);
    let post_root = if folds {
        let (pre, post) = crate::reference::batch_fold(&refs)?;
        debug_assert_eq!(pre, pre_root);
        post
    } else {
        [0; 32]
    };
    Ok((DlvFold { vault_id, pre_root, post_root, relationships: rel, folds }, entries))
}

/// The exercise's closure objects, as `SofiExercise::decode` reads them (for the tests and the carry's producer).
pub fn closure_objects(exercise: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut c = Cursor { b: exercise, i: 4 };
    for _ in 0..3 {
        c.part(1, claim::MAX_PART_BYTES).ok()?;
    }
    let n = c.u32().ok()?;
    for _ in 0..n {
        c.part(1, claim::MAX_PART_BYTES).ok()?;
    }
    let m = c.u32().ok()?;
    (0..m).map(|_| c.part(1, claim::MAX_PART_BYTES).ok().map(<[u8]>::to_vec)).collect()
}

/// A conditional reference's content: G, DevID, position, fulfillment id.
fn conditional_fields(content: &[u8]) -> (D32, D32, u64, D32) {
    (
        content[..32].try_into().expect("32"),
        content[32..64].try_into().expect("32"),
        u64::from_be_bytes(content[64..72].try_into().expect("8")),
        content[72..104].try_into().expect("32"),
    )
}

/// A conditional claim's item of the conditional claims' stream: its id's, G's, DevID's, position's and fulfillment
/// id's cells.
fn conditional_cells(id: &D32, g: &D32, d: &D32, pos: u64, fid: &D32) -> Vec<F128> {
    let mut c = cells(id).to_vec();
    c.extend(cells(g));
    c.extend(cells(d));
    c.push(F128::new(pos, 0));
    c.extend(cells(fid));
    c
}

/// `recognize_setup`: a signed SoFi object (0x005c) of a setup body (0x0036, 242 bytes: the key SPX256f's), its
/// signature SPX256f's over m_setup by the body's key; its rho.
pub fn setup_object(obj: &[u8]) -> Option<D32> {
    if obj.len() as u64 != SETUP_OBJECT || obj[..6] != [0x00, 0x5C, 0x00, 0x01, 0x00, 0x36] {
        return None;
    }
    if u32::from_be_bytes(obj[6..10].try_into().ok()?) as u64 != SETUP_BODY {
        return None;
    }
    let body = &obj[10..10 + SETUP_BODY as usize];
    if body[..4] != [0x00, 0x36, 0x00, 0x01] || body[172..178] != [0x00, 0x02, 0x00, 0x00, 0x00, 0x40] {
        return None;
    }
    let tail = &obj[10 + SETUP_BODY as usize..];
    if tail[..6] != [0x00, 0x02, 0x00, 0x00, 0xC2, 0xC0] {
        return None;
    }
    let key: [u8; PK_BYTES] = body[178..242].try_into().ok()?;
    let m = h(TAG_SETUP_SIGN, &[body]);
    crate::spx::verifies(&key, &m, &tail[6..]).then(|| h(TAG_SETUP_REF, &[body]))
}

/// How many of P's legs name the setup `rho` (Core lets a closure carry a setup no leg names, and two legs name one).
pub fn setup_multiplicity(legs: &[claim::Leg], rho: &D32) -> u64 {
    legs.iter().filter(|l| l.setup_ref == *rho).count() as u64
}

/// x^m.
pub fn pow(x: F128, m: u64) -> F128 {
    (0..64).rev().fold(F128::new(1, 0), |acc, i| if (m >> i) & 1 == 1 { acc * acc * x } else { acc * acc })
}

/// A setup's element in the closure setups' fingerprint, over its body (242 bytes) and rho: rho's cells, the key's
/// four, then the body's fields' ([`setup_fields_element`]) weighted al^6.
pub fn setup_element(al: F128, body: &[u8], rho: &D32) -> F128 {
    let [r0, r1] = cells(rho);
    let k = byte_cells(&body[178..242]);
    let a2 = al * al;
    horner(al, &[r0, r1, k[0], k[1], k[2], k[3]]) + a2 * a2 * a2 * setup_fields_element(al, body)
}

/// A setup body's fields as a partial element: G's cells, DevID's, its position's cell, its vault's, its claim
/// reference's.
pub fn setup_fields_element(al: F128, body: &[u8]) -> F128 {
    let d = |a: usize| -> [F128; 2] { cells(&body[a..a + 32].try_into().expect("32")) };
    let (g, dv, v, c) = (d(4), d(36), d(76), d(108));
    let pos = F128::new(u64::from_be_bytes(body[68..76].try_into().expect("8")), 0);
    horner(al, &[g[0], g[1], dv[0], dv[1], pos, v[0], v[1], c[0], c[1]])
}

/// The fingerprints' challenge and weight: F's identity's two cells (zero when the exercise has no F body to read).
pub fn challenge(e: &[u8]) -> (F128, F128) {
    let body = || -> Option<&[u8]> {
        let lf = u32_at_opt(e, 4)? as usize;
        let f_env = e.get(8..8 + lf)?;
        let lb = u32::from_be_bytes(f_env.get(6..10)?.try_into().ok()?) as usize;
        f_env.get(10..10 + lb)
    };
    body().map_or((F128::new(0, 0), F128::new(0, 0)), |b| {
        let [z, al] = cells(&h(claim::TAG_FULFILLMENT_ID, &[b]));
        (z, al)
    })
}

fn u32_at_opt(e: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u32::from_be_bytes(e.get(at..at + 4)?.try_into().ok()?)))
}

/// `x0 + al x1 + .. + al^(n-1) x(n-1)`.
fn horner(al: F128, c: &[F128]) -> F128 {
    c.iter().rev().fold(F128::new(0, 0), |acc, &x| acc * al + x)
}

// ── the program's side ─────────────────────────────────────────────────────────────────────────────────────────

/// What the next step reads (XT_*), as the program numbers its arms (`ex_steps`).
pub mod arm {
    pub const HEAD: u8 = 0;
    pub const SKIP: u8 = 1;
    pub const F_TAIL: u8 = 2;
    pub const F_SIGNATURE: u8 = 3;
    pub const P_HEAD: u8 = 4;
    pub const P_END: u8 = 5;
    pub const WITNESSES_HEAD: u8 = 6;
    pub const WITNESS: u8 = 7;
    pub const CLOSURE_HEAD: u8 = 8;
    pub const CLOSURE: u8 = 9;
    pub const RECORDS_HEAD: u8 = 10;
    pub const RECORD: u8 = 11;
    pub const RECORD_END: u8 = 12;
    pub const PROOF_HEAD: u8 = 13;
    pub const CHAIN: u8 = 14;
    pub const PROOF_TAIL: u8 = 15;
    pub const F_SET: u8 = 16;
    pub const PREIMAGE: u8 = 17;
    pub const HOP: u8 = 18;
    pub const SWAP_TAIL: u8 = 19;
    pub const CLOSURE_INDEX: u8 = 20;
    pub const TRADER: u8 = 21;
    pub const CORES: u8 = 22;
    pub const CORE: u8 = 23;
    pub const ENTRY: u8 = 24;
    pub const OBJECT_END: u8 = 25;
    pub const SETUP_TAIL: u8 = 26;
    pub const SETUP_END: u8 = 27;
    pub const CORE_REFS: u8 = 28;
    pub const DONE: u8 = 29;
}

/// The lazy streams, in the state's order.
const ID: usize = 0;
const FID: usize = 1;
const MF: usize = 2;
const PID: usize = 3;
const REC: usize = 4;
const B: usize = 5;
const X: usize = 6;
const V: usize = 7;
const OBJ: usize = 8;
/// The value streams, in the state's order.
const LW: usize = 0;
const SH: usize = 1;
const LR: usize = 2;
const AR: usize = 3;
const RL: usize = 4;
const CH: usize = 5;
const GM: usize = 6;
const LC: usize = 7;
const SC: usize = 8;
const CQ: usize = 9;
const DS: usize = 10;
/// The fingerprints, in the state's order.
const FPH: usize = 0;
const FPC: usize = 1;
const FPW: usize = 2;
const FPF: usize = 3;
const FPR: usize = 4;
const FPO: usize = 5;

/// A flag cell: zero, one, or g.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    Zero,
    One,
    Gen,
}

impl Flag {
    fn cell(self) -> F128 {
        match self {
            Flag::Zero => F128::new(0, 0),
            Flag::One => gp(0),
            Flag::Gen => gp(1),
        }
    }
}

/// The trader fold inside the read: T°'s first byte, the fold's own state over T°'s bytes, whether its c_T° stream
/// still takes bytes, and the fold's reference reading (for its hints).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trader {
    pub at: u64,
    pub image: fold::Image,
    pub taking: bool,
    pub reading: Option<fold::Resolved>,
}

/// The state between two steps (`guests/sofi_exercise.py`, EX_*), as the program holds it at a segment's end: every
/// lazy stream taking bytes has taken them to the position. Offsets are the exercise's; `None` for one not yet set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub p: u64,
    pub at: u8,
    pub run: u64,
    pub end: Option<u64>,
    pub then: Option<u8>,
    pub streams: [Hash; 9],
    pub taking: [bool; 9],
    pub values: [Hash; 11],
    pub f_end: Option<u64>,
    pub body_end: Option<u64>,
    pub p_end: Option<u64>,
    pub key: [u8; PK_BYTES],
    pub m_f: D32,
    pub fid: D32,
    pub pid: D32,
    pub e: D32,
    pub witnesses: Option<u64>,
    pub records: Option<u64>,
    pub op: D32,
    pub first_attempt: u64,
    pub pre: Option<(u64, u64)>,
    pub closure: Option<u64>,
    pub x_end: Option<u64>,
    pub claims_end: Option<u64>,
    pub nh: Option<u64>,
    pub leg: [D32; 3],
    pub vph: Flag,
    pub vpv: D32,
    pub kp: D32,
    pub kh: Flag,
    pub vrun: Option<u64>,
    pub cv: D32,
    pub xr: D32,
    pub bb: D32,
    pub fp: [F128; 6],
    pub z: F128,
    pub al: F128,
    pub nr: Option<u64>,
    pub pref: D32,
    pub ops: D32,
    pub ok: Option<u64>,
    pub ocl: Option<u64>,
    pub ct: D32,
    pub trader: Option<Trader>,
    pub rho: D32,
    /// A closure setup's partial element over its body's fields, and the closure setups' fingerprint.
    pub sph: F128,
    pub fps: F128,
    /// The current DLV core's fold (EX_DP on): its pre-root, its trader's and its base's elements, the running root,
    /// the relationship checks' state (g's exponent, [`DlvFold::relationships`]), whether every entry so far folds;
    /// and for the hints its entries as the reference reads them and the next one's index.
    pub dp: D32,
    pub di: F128,
    pub db: F128,
    pub dr: D32,
    pub dv: Option<u8>,
    pub dok: Option<bool>,
    pub dlv: Vec<DlvEntry>,
    pub dent: usize,
    /// For the hints: where P begins, B's hops (where they begin and how many), the closure's references.
    pub p_at: u64,
    pub hops: Option<(u64, u64)>,
    pub refs: Vec<Reference>,
    /// The trader balances' digest once T° ends (`ex_vn`): it is then in the fold's position and arm cells.
    pub bal: Option<D32>,
    /// The F key's cells while FP_op's work holds them (from P(E)'s first step to a closure setup's tail, where they
    /// are dead): before T°'s end FP_op, then B's head's partial element (a swap's, to its tail), g^|core references|
    /// or g^|T° entries|, g^|named pre-balances|, the membership bit; in each DLV core g^|its entries|, its element
    /// without c_V, its product so far.
    pub kx: Option<[F128; 4]>,
    /// Once T° ends (`ex_vn`): FP_op and the membership bit, in the fold's entries-left and has-previous cells; after
    /// the last core the cores' products' digest, in its previous-key cells.
    pub fpop: F128,
    pub mbit: F128,
    pub products: Option<D32>,
    /// For the steps: a swap's core references, T°'s entries, the current core's entries.
    pub ncr: u64,
    pub t_entries: u64,
    pub ne: u64,
}

/// One step of a plan: its arm, and of a skip its count of bytes (0 otherwise).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u8,
    pub take: u64,
}

fn byte(e: &[u8], i: u64) -> u8 {
    e.get(i as usize).copied().unwrap_or(0)
}

fn span(e: &[u8], from: u64, n: u64) -> Vec<u8> {
    (from..from + n).map(|i| byte(e, i)).collect()
}

fn d32_at(e: &[u8], at: u64) -> D32 {
    span(e, at, 32).try_into().expect("32 bytes")
}

fn u32_at(e: &[u8], at: u64) -> u64 {
    u64::from(u32::from_be_bytes(span(e, at, 4).try_into().expect("4")))
}

/// The first byte at which `a` and `b` differ (their length when they do not).
fn first_difference(a: &[u8], b: &[u8]) -> u64 {
    (0..a.len().min(b.len())).find(|&j| a[j] != b[j]).unwrap_or(a.len().min(b.len())) as u64
}

fn tagged_with(tag: &[u8], more: &[u8]) -> Hash {
    let mut s = Hash::tagged(tag);
    s.absorb(more);
    s
}

/// The fold's state cells as the exercise holds them (`EX_SFB` on): its positions the exercise's.
fn trader_cells(t: Option<&Trader>, bal: Option<&D32>) -> Vec<F128> {
    let z = F128::new(0, 0);
    match t {
        None => {
            let mut c = vec![z; fold::STATE_CELLS];
            c[3] = gp(0);
            c
        }
        Some(t) => {
            let mut c = t.image.cells();
            c[0] = gp(M_OFF + t.at + t.image.p);
            c[3] = if t.taking { gp(M_OFF + t.at + t.image.p) } else { gp(0) };
            if let Some(b) = bal {
                let [b0, b1] = cells(b);
                c[0] = b0;
                c[1] = b1;
            }
            c
        }
    }
}

impl Image {
    /// The state before the exercise's first byte, the fingerprints' challenge and weight zero: what a first segment
    /// states it starts from (`EX_START`). The challenge and weight are hinted there and carried in every later state;
    /// F's tail checks them against F's identity.
    pub fn start() -> Self {
        Self::start_with(F128::new(0, 0), F128::new(0, 0))
    }

    /// The state before the exercise's first byte: its id taking from it, the other streams after their tags (a
    /// record's a plain BLAKE3), not taking; the value streams plain BLAKE3s (Gamma's after its envelope); the
    /// fingerprints one; the challenge and weight `z`, `al`.
    pub fn start_with(z: F128, al: F128) -> Self {
        let mut values: [Hash; 11] = Default::default();
        values[GM] = tagged_with(TAG_ROUTE_LEG_SET, &[0x00, 0x4A, 0x00, 0x01]);
        Image {
            p: 0,
            at: arm::HEAD,
            run: 0,
            end: None,
            then: None,
            streams: start_streams(),
            taking: [true, false, false, false, false, false, false, false, false],
            values,
            f_end: None,
            body_end: None,
            p_end: None,
            key: [0; PK_BYTES],
            m_f: [0; 32],
            fid: [0; 32],
            pid: [0; 32],
            e: [0; 32],
            witnesses: None,
            records: None,
            op: [0; 32],
            first_attempt: 0,
            pre: None,
            closure: None,
            x_end: None,
            claims_end: None,
            nh: None,
            leg: [[0; 32]; 3],
            vph: Flag::Zero,
            vpv: [0; 32],
            kp: [0; 32],
            kh: Flag::Zero,
            vrun: None,
            cv: [0; 32],
            xr: [0; 32],
            bb: [0; 32],
            fp: [gp(0); 6],
            z,
            al,
            nr: None,
            pref: [0; 32],
            ops: [0; 32],
            ok: None,
            ocl: None,
            ct: [0; 32],
            trader: None,
            rho: [0; 32],
            sph: F128::new(0, 0),
            fps: F128::new(1, 0),
            dp: [0; 32],
            di: F128::new(0, 0),
            db: F128::new(0, 0),
            dr: [0; 32],
            dv: None,
            dok: None,
            dlv: Vec::new(),
            dent: 0,
            p_at: 0,
            hops: None,
            refs: Vec::new(),
            bal: None,
            kx: None,
            fpop: F128::new(0, 0),
            mbit: F128::new(0, 0),
            products: None,
            ncr: 0,
            t_entries: 0,
            ne: 0,
        }
    }

    /// The state's cells (EX_*), its stream pointers as zero.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let m = |x: u64| gp(M_OFF + x);
        let pos = |x: Option<u64>| x.map_or(z, m);
        let exp = |x: Option<u64>| x.map_or(z, gp);
        let from = |k: usize| if self.taking[k] { m(self.p) } else { gp(0) };
        let mut out = vec![m(self.p), gp(u64::from(self.at)), gp(self.run), pos(self.end), self.then.map_or(z, |t| gp(u64::from(t)))];
        for k in 0..5 {
            out.push(from(k));
            out.push(z);
        }
        out.extend([z; 6]);
        out.extend([pos(self.f_end), pos(self.body_end), pos(self.p_end)]);
        match self.kx {
            Some(k) => out.extend(k),
            None => out.extend(byte_cells(&self.key)),
        }
        for d in [&self.m_f, &self.fid, &self.pid, &self.e] {
            out.extend(cells(d));
        }
        out.push(exp(self.witnesses));
        out.push(exp(self.records));
        out.extend(cells(&self.op));
        out.push(F128::new(self.first_attempt, 0));
        out.push(pos(self.pre.map(|p| p.0)));
        out.push(pos(self.pre.map(|p| p.1)));
        out.push(exp(self.closure));
        out.push(pos(self.x_end));
        out.push(pos(self.claims_end));
        debug_assert_eq!(out.len(), 46);
        for k in 5..9 {
            out.push(from(k));
            out.push(z);
        }
        out.extend([z; 3]);
        out.push(exp(self.nh));
        for d in &self.leg {
            out.extend(cells(d));
        }
        out.push(self.vph.cell());
        out.extend(cells(&self.vpv));
        out.extend(cells(&self.kp));
        out.push(self.kh.cell());
        out.push(exp(self.vrun));
        for d in [&self.cv, &self.xr, &self.bb] {
            out.extend(cells(d));
        }
        out.extend(self.fp);
        out.push(self.z);
        out.push(self.al);
        out.push(exp(self.nr));
        out.extend(cells(&self.pref));
        out.extend(cells(&self.ops));
        out.push(exp(self.ok));
        out.push(exp(self.ocl));
        out.extend(cells(&self.ct));
        debug_assert_eq!(out.len(), 94);
        let mut tc = trader_cells(self.trader.as_ref(), self.bal.as_ref());
        tc[4] = z;
        if self.bal.is_some() {
            tc[2] = self.fpop;
            tc[7] = self.mbit;
            if let Some(d) = &self.products {
                let [d0, d1] = cells(d);
                tc[5] = d0;
                tc[6] = d1;
            }
        }
        out.extend(tc);
        out.extend(cells(&self.rho));
        out.push(z);
        out.push(self.sph);
        out.push(self.fps);
        out.extend(cells(&self.dp));
        out.push(self.di);
        out.push(self.db);
        out.extend(cells(&self.dr));
        out.push(self.dv.map_or(z, |v| gp(u64::from(v))));
        out.push(self.dok.map_or(z, |ok| gp(u64::from(!ok))));
        out.push(z);
        debug_assert_eq!(out.len(), STATE_CELLS);
        out
    }

    /// What the program states at the read's end, were every check to hold. `None` before the end.
    pub fn resolved(&self) -> Option<Resolved> {
        let t = self.trader.as_ref()?;
        (self.at == arm::DONE).then(|| Resolved {
            exercise_id: self.streams[ID].finalize(),
            fulfillment_id: self.fid,
            precommit_id: self.pid,
            external_commitment: self.e,
            witness_legs: self.values[LW].finalize(),
            record_legs: self.values[LR].finalize(),
            record_attempts: self.values[AR].finalize(),
            record_digests: self.values[RL].finalize(),
            chains: self.values[CH].finalize(),
            op_digest: self.op,
            first_attempt: self.first_attempt,
            records: self.records.unwrap_or(0),
            witnesses: self.witnesses.unwrap_or(0),
            trader_genesis: t.image.genesis,
            trader_device: t.image.device,
            trader_position: t.image.position,
            trader_pre_root: t.image.pre_root,
            realize_root: t.image.running,
            parent_reference: self.pref,
            conditional_claims: self.values[CQ].finalize(),
            setups_fingerprint: self.fps,
            dlv_folds: self.values[DS].finalize(),
            balances: self.bal.unwrap_or([0; 32]),
            fp_op: self.fpop,
            core_products: self.products.unwrap_or([0; 32]),
            parent_in_closure: self.mbit == gp(0),
            operation: None,
            folds: vec![],
            conditional_list: vec![],
            legs: vec![],
        })
    }

    /// The twenty streams' cells (`ex_sw`): the exercise's head's five lazy streams, P(E)'s four, the trader fold's
    /// c_T°, the exercise's six value streams, P(E)'s three, the conditional claims'.
    pub fn stream_cells(&self) -> Vec<F128> {
        let fold_stream = self.trader.as_ref().map_or_else(|| Hash::tagged(fold::TAG_TRADER_CORE), |t| t.image.stream.clone());
        self.streams
            .iter()
            .chain(std::iter::once(&fold_stream))
            .chain(self.values.iter())
            .flat_map(stream_cells)
            .collect()
    }

    /// The state's digest, as `ex_digest` hashes it.
    pub fn digest(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_STATE, &[]));
        for c in self.cells().iter().chain(self.stream_cells().iter()) {
            hasher.update(&cell_bytes(c));
        }
        *hasher.finalize().as_bytes()
    }

    /// The bytes [from, to) taken by every lazy stream taking bytes (the trader fold's takes its own).
    fn take(&mut self, e: &[u8], from: u64, to: u64) {
        if to > from {
            let bytes = span(e, from, to - from);
            for k in 0..9 {
                if self.taking[k] {
                    self.streams[k].absorb(&bytes);
                }
            }
        }
    }

    fn skip_to(&mut self, p: u64, end: u64, then: u8) {
        self.p = p;
        self.at = arm::SKIP;
        self.end = Some(end);
        self.then = Some(then);
    }

    fn fingerprint(&mut self, k: usize, element: F128) {
        self.fp[k] = self.fp[k] * (self.z + element);
    }

    fn digest_element(&self, d: &D32) -> F128 {
        let [a, b] = cells(d);
        a + self.al * b
    }

    /// A DLV core entry's leaves and fold (`ex_dleaf`, `ex_dfold`) at `from` of class `class`, its path's count at
    /// `pc`: the hints they pop, and the fold's state after it.
    fn dlv_entry(&mut self, e: &[u8], from: u64, class: u8, pc: u64, push: &mut dyn FnMut(&str, Vec<F128>)) {
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let stated = |push: &mut dyn FnMut(&str, Vec<F128>), v: D32| {
            let absent = v == [0; 32];
            push("sf_absent", vec![bit(absent)]);
            if !absent {
                push("sf_nz", vec![bit(v[..16] == [0; 16])]);
            }
        };
        let d = self.dlv.get(self.dent).cloned();
        self.dent += 1;
        match class {
            0 => {
                stated(push, d32_at(e, from + 36));
                stated(push, d32_at(e, from + 68));
            }
            1 => stated(push, d32_at(e, from + 36)),
            _ => {
                let (im, bm, za) = d.as_ref().map_or((false, false, false), |d| (d.identity_differs, d.base_differs, d.absent));
                push("ex_dim", vec![bit(im)]);
                push("ex_dbm", vec![bit(bm)]);
                push("ex_dza", vec![bit(za)]);
                let rv = self.dv.unwrap_or(0);
                if rv <= 1 {
                    self.dv = Some(if im { 2 + 2 * rv } else if bm { 3 + 2 * rv } else { 1 });
                }
            }
        }
        let _ = pc;
        if self.dok != Some(true) {
            return;
        }
        let Some(d) = d else {
            push("ex_dok", vec![bit(true)]);
            push("ex_dup", vec![F128::new(0, 0); 512]);
            return;
        };
        let f = &d.entry;
        let r = root_from(&f.key, f.pre.as_ref(), &f.path);
        let ok = r == self.dp;
        push("ex_dok", vec![bit(ok)]);
        if ok {
            let refs: Vec<crate::reference::FoldEntry> = self.dlv.iter().map(|d| d.entry.clone()).collect();
            let up = fold::updated_path(&refs, self.dent - 1);
            push("ex_dup", up.iter().flat_map(cells).collect());
            self.dr = root_from(&f.key, f.post.as_ref(), &up);
        } else {
            push("ex_dsl", vec![bit(r[..16] == self.dp[..16])]);
            if class == 2 {
                let q = root_from(&f.key, d.other.as_ref(), &f.path);
                push("ex_dsl", vec![bit(q[..16] == self.dp[..16])]);
            }
            self.dok = Some(false);
        }
    }

    /// The program's next step of the exercise `e`, with `r` the reference's reading (the setup refs the hints name);
    /// a skip stops at `until` (one byte at least). With `hints`, the step's hints as the program pops them. `None` at
    /// the exercise's end. It checks nothing.
    pub fn step(&mut self, e: &[u8], r: Option<&Resolved>, until: Option<u64>, mut hints: Option<&mut Streams>) -> Option<Step> {
        let from = self.p;
        let want = hints.is_some();
        let mut out: Vec<(String, Vec<F128>)> = Vec::new();
        let mut push = |name: &str, v: Vec<F128>| out.push((name.to_string(), v));
        let setup = |j: u64| r.and_then(|r| r.legs.get(j as usize)).map_or([0; 32], |l| l.setup_ref);
        let mut take = 0;
        let at = self.at;
        match at {
            arm::DONE => return None,
            arm::HEAD => {
                let lf = u32_at(e, from + 4);
                let lb = u32_at(e, from + 14);
                let b = from + 18;
                self.take(e, from, b);
                self.taking[FID] = true;
                self.taking[MF] = true;
                self.take(e, b, b + 40);
                self.f_end = Some(from + 8 + lf);
                self.body_end = Some(b + lb);
                self.run = u32_at(e, b + 36);
                self.p = b + 40;
                self.at = arm::F_SET;
            }
            arm::F_SET => {
                let d = d32_at(e, from);
                let el = self.digest_element(&d);
                self.fingerprint(FPF, el);
                self.take(e, from, from + 32);
                self.run = self.run.saturating_sub(1);
                if self.run == 0 {
                    self.skip_to(from + 32, self.body_end.unwrap_or(0).saturating_sub(110), arm::F_TAIL);
                } else {
                    self.p = from + 32;
                }
            }
            arm::SKIP => {
                let end = self.end.unwrap_or(from);
                let mut np = end;
                if let Some(u) = until {
                    np = np.min(u.max(from + 1));
                }
                take = np - from;
                push("ex_take", vec![gp(take)]);
                self.take(e, from, np);
                self.p = np;
                if np == end {
                    self.at = self.then.unwrap_or(arm::DONE);
                }
            }
            arm::F_TAIL => {
                self.key = span(e, from + 14, PK_BYTES as u64).try_into().expect("64");
                let x = from + 110;
                self.take(e, from, x);
                self.fid = self.streams[FID].finalize();
                self.m_f = self.streams[MF].finalize();
                self.taking[FID] = false;
                self.taking[MF] = false;
                self.take(e, x, x + 6);
                self.p = x + 6;
                self.then = Some(arm::P_HEAD);
                self.at = arm::F_SIGNATURE;
            }
            arm::F_SIGNATURE => {
                let sig = span(e, from, SIG_BYTES as u64);
                if want {
                    signature_hints(&self.key, &self.m_f, &sig, &mut push);
                }
                self.take(e, from, from + SIG_BYTES as u64);
                self.p = from + SIG_BYTES as u64;
                self.at = self.then.unwrap_or(arm::P_HEAD);
            }
            arm::P_HEAD => {
                let lp = u32_at(e, from);
                let q = from + 4;
                self.e = d32_at(e, q + 112);
                self.take(e, from, q);
                self.taking[PID] = true;
                self.p_end = Some(q + lp);
                self.p_at = q;
                self.skip_to(q, q + lp, arm::P_END);
            }
            arm::P_END => {
                self.pid = self.streams[PID].finalize();
                self.taking[PID] = false;
                let lx = u32_at(e, from);
                let r0 = from + 4;
                self.take(e, from, r0);
                self.pre = Some((r0, r0 + lx));
                self.p = r0;
                self.run = 0;
                self.at = arm::PREIMAGE;
            }
            arm::PREIMAGE => {
                // EX_RL is dead here: the records' digests stream it holds after T° has not begun (it is emptied
                // again at CORES, before the first record).
                assert_eq!(self.values[RL], Hash::default(), "EX_RL is empty when P(E) begins");
                let b0 = from + 4;
                for c in balance_head(e, b0 as usize) {
                    self.values[RL].absorb(&cell_bytes(&c));
                }
                self.take(e, from, b0);
                self.streams[B] = Hash::tagged(TAG_SETTLEMENT_CORE);
                self.taking[B] = true;
                match byte(e, b0 + 1) {
                    0x65 => {
                        push("ex_bk", vec![gp(2)]);
                        let ol = u32_at(e, b0 + 132);
                        let mut x = tagged_with(TAG_ROUTE_DIGEST, &[0x00, 0x66, 0x00, 0x01]);
                        x.absorb(&span(e, b0 + 4, 140 + ol));
                        self.xr = x.finalize();
                        self.streams[X] = x;
                        self.ops = tagged_with(crate::reference::TAG_RELEASE_OP, &span(e, b0 + 100, 36 + ol)).finalize();
                        self.leg = [d32_at(e, b0 + 4), d32_at(e, b0 + 36), d32_at(e, b0 + 68)];
                        self.nh = Some(1);
                        // B's head (tag 3): the outcome's bits, one a byte of it among the first 64.
                        push("ex_ob", (0..64u64).map(|i| F128::new(u64::from(i < ol), 0)).collect());
                        let mut c = vec![F128::new(3, 0), gp(2)];
                        for at in [b0 + 4, b0 + 36, b0 + 68, b0 + 100] {
                            c.extend(cells(&d32_at(e, at)));
                        }
                        c.extend(outcome_cells(&span(e, b0 + 136, ol.min(64))));
                        c.push(F128::new(u64::from_be_bytes(span(e, b0 + 136 + ol, 8).try_into().expect("8")), 0));
                        c.extend(cells(&d32_at(e, b0 + 144 + ol)));
                        c.extend(cells(&d32_at(e, b0 + 176 + ol)));
                        let z0 = F128::new(0, 0);
                        self.kx = Some([self.z + horner(self.al, &c), z0, z0, z0]);
                        let cl = b0 + 208 + ol;
                        self.take(e, b0, cl);
                        self.p = cl;
                        self.at = arm::CLOSURE_INDEX;
                    }
                    0x54 => {
                        push("ex_bk", vec![gp(1)]);
                        let succ = byte(e, b0 + 101) == 0x56;
                        push("ex_oa", vec![F128::new(u64::from(succ), 0)]);
                        let q = if succ { b0 + 138 } else { b0 + 104 };
                        let mut x = tagged_with(TAG_ROUTE_DIGEST, &[0x00, 0x58, 0x00, 0x01]);
                        x.absorb(&span(e, b0 + 4, 96));
                        x.absorb(&span(e, q, 16));
                        self.xr = x.finalize();
                        self.streams[X] = x;
                        self.ops = [0; 32];
                        self.leg = [d32_at(e, b0 + 4), d32_at(e, b0 + 36), d32_at(e, b0 + 68)];
                        self.nh = Some(1);
                        // B's head (tag 3).
                        let mut c = vec![F128::new(3, 0), gp(1)];
                        for at in [b0 + 4, b0 + 36, b0 + 68] {
                            c.extend(cells(&d32_at(e, at)));
                        }
                        c.push(F128::new(u64::from(!succ), 0));
                        c.push(F128::new(u64::from_be_bytes(span(e, q, 8).try_into().expect("8")), 0));
                        c.push(F128::new(u64::from_be_bytes(span(e, q + 8, 8).try_into().expect("8")), 0));
                        c.extend(cells(&d32_at(e, q + 16)));
                        c.extend(cells(&d32_at(e, q + 48)));
                        let z0 = F128::new(0, 0);
                        self.kx = Some([self.z + horner(self.al, &c), z0, z0, z0]);
                        let cl = q + 80;
                        self.take(e, b0, cl);
                        self.p = cl;
                        self.at = arm::CLOSURE_INDEX;
                    }
                    _ => {
                        push("ex_bk", vec![gp(0)]);
                        let nh = u32_at(e, b0 + 84);
                        self.take(e, b0, b0 + 84);
                        self.streams[X] = tagged_with(TAG_ROUTE_DIGEST, &[0x00, 0x57, 0x00, 0x01]);
                        self.taking[X] = true;
                        self.take(e, b0 + 84, b0 + 88);
                        self.nh = Some(nh);
                        self.hops = Some((b0 + 88, nh));
                        self.leg = [[0; 32]; 3];
                        self.xr = [0; 32];
                        self.ops = [0; 32];
                        self.run = nh;
                        self.p = b0 + 88;
                        self.at = arm::HOP;
                        // B's head (tag 3): its first nine cells; the rest at the swap's tail.
                        let mut c = vec![F128::new(3, 0), gp(0)];
                        c.extend(cells(&d32_at(e, b0 + 4)));
                        c.push(F128::new(u64::from_be_bytes(span(e, b0 + 36, 8).try_into().expect("8")), 0));
                        c.extend(cells(&d32_at(e, b0 + 44)));
                        c.push(F128::new(u64::from_be_bytes(span(e, b0 + 76, 8).try_into().expect("8")), 0));
                        c.push(gp(nh));
                        let z0 = F128::new(0, 0);
                        self.kx = Some([gp(0), horner(self.al, &c), z0, z0]);
                    }
                }
            }
            arm::HOP => {
                let lg = [d32_at(e, from), d32_at(e, from + 32), d32_at(e, from + 64)];
                let i = self.nh.unwrap_or(0) - self.run;
                let el = hop_element(self.al, i as usize, &hop_at(e, from));
                self.fingerprint(FPH, el);
                if Some(self.run) == self.nh {
                    self.leg = lg;
                }
                self.take(e, from, from + HOP_BYTES);
                self.p = from + HOP_BYTES;
                self.run = self.run.saturating_sub(1);
                self.at = if self.run == 0 { arm::SWAP_TAIL } else { arm::HOP };
            }
            arm::SWAP_TAIL => {
                self.taking[X] = false;
                self.xr = self.streams[X].finalize();
                let nd = u32_at(e, from + 32);
                let q = from + 36;
                self.take(e, from, q);
                let [t0, t1] = cells(&d32_at(e, from));
                let al = self.al;
                let a9 = al * al * al * al * al * al * al * al * al;
                let mut k = self.kx.unwrap_or_default();
                let e3 = k[1] + a9 * (t0 + al * (t1 + al * gp(nd)));
                k[0] = k[0] * (self.z + e3) * self.fp[FPH];
                k[1] = gp(nd);
                self.kx = Some(k);
                self.ncr = nd;
                self.run = nd;
                self.p = q;
                self.at = arm::CORE_REFS;
            }
            arm::CORE_REFS => {
                let c = self.run.min(64);
                push("ex_nb", vec![gp(c)]);
                let mut k = self.kx.unwrap_or_default();
                for j in 0..c {
                    let i = self.ncr - self.run + j;
                    let [d0, d1] = cells(&d32_at(e, from + 32 * j));
                    k[0] = k[0] * (self.z + horner(self.al, &[F128::new(5, 0), gp(i), d0, d1]));
                }
                self.kx = Some(k);
                self.take(e, from, from + 32 * c);
                self.p = from + 32 * c;
                self.run -= c;
                self.at = if self.run == 0 { arm::CLOSURE_INDEX } else { arm::CORE_REFS };
            }
            arm::CLOSURE_INDEX => {
                let nr = u32_at(e, from + 4);
                let mut c = Cursor { b: e, i: (from + 8) as usize };
                let mut refs: Vec<Reference> = Vec::new();
                let mut k = self.kx.unwrap_or_default();
                let mut named = 0;
                for i in 0..nr {
                    let Ok(rf) = reference_at(&mut c) else { break };
                    push("ex_rk", vec![gp(u64::from(rf.kind))]);
                    if rf.kind == 0 {
                        push("ex_ci", vec![gp(u64::from(rf.class))]);
                    }
                    let el = rf.element(self.al, gp(nr - i));
                    self.fingerprint(FPR, el);
                    if rf.kind == 0 && rf.class == 3 {
                        let [a0, a1] = cells(&rf.content[2..34].try_into().expect("32"));
                        k[0] = k[0] * (self.z + horner(self.al, &[F128::new(9, 0), gp(named), a0, a1]));
                        named += 1;
                    }
                    if let Some(prev) = refs.last() {
                        if prev.kind == rf.kind {
                            let j = first_difference(&prev.content, &rf.content);
                            push("ex_jc", vec![gp(j / 16)]);
                            push("ex_jb", vec![gp(j % 16)]);
                        }
                    }
                    refs.push(rf);
                }
                let qe = c.i as u64;
                self.take(e, from, qe);
                self.taking[B] = false;
                self.bb = self.streams[B].finalize();
                // P's parent reference, as P names it.
                let pa = self.p_at;
                let mut pref = vec![0x00, 0x00, 0x00, 0x01];
                if byte(e, pa + 77) == 0x3C {
                    pref[1] = 0x3F;
                    pref.extend(span(e, pa + 4, 72));
                } else {
                    pref[1] = 0x3E;
                }
                pref.extend(span(e, pa + 80, 32));
                let jp = refs.iter().position(|rf| rf.encoding == pref);
                push("ex_mb", vec![F128::new(u64::from(jp.is_some()), 0)]);
                match jp {
                    Some(jp) => push("ex_jp", vec![gp(jp as u64)]),
                    None => {
                        // Not in the closure: the encoding in a buffer of its own (byte 16 on), its kind, where it
                        // would go among the references, and the two comparisons' first differences.
                        let mut pb = vec![F128::new(0, 0)];
                        pb.extend(byte_cells(&pref));
                        pb.resize(10, F128::new(0, 0));
                        push("ex_pb", pb);
                        let pk = u64::from(pref[1] - 0x3D);
                        push("ex_pk", vec![gp(pk)]);
                        let ix = refs.iter().filter(|rf| rf.encoding < pref).count();
                        push("ex_ix", vec![gp(ix as u64)]);
                        let pc = &pref[4..];
                        let mut cmp = |rf: &Reference| {
                            if u64::from(rf.kind) == pk {
                                let j = first_difference(&rf.content, pc);
                                push("ex_jc", vec![gp(j / 16)]);
                                push("ex_jb", vec![gp(j % 16)]);
                            }
                        };
                        if ix > 0 {
                            cmp(&refs[ix - 1]);
                        }
                        if ix < refs.len() {
                            cmp(&refs[ix]);
                        }
                    }
                }
                k[2] = gp(named);
                k[3] = F128::new(u64::from(jp.is_some()), 0);
                self.kx = Some(k);
                self.mbit = k[3];
                self.pref = *blake3::hash(&pref).as_bytes();
                self.refs = refs;
                self.nr = Some(nr);
                let reading = core_len(e, qe as usize, 112).ok().and_then(|tl| fold::read(&e[qe as usize..qe as usize + tl], &self.e).ok()).map(|(r, _)| r);
                self.trader = Some(Trader { at: qe, image: fold::Image::start(&self.e), taking: true, reading });
                self.p = qe;
                self.run = 0;
                self.at = arm::TRADER;
            }
            arm::TRADER => {
                // SF_P and SF_AT carry the balances' digest once it is set (CORES): no trader step follows.
                assert!(self.bal.is_none(), "no trader step after the balances' digest takes SF_P and SF_AT");
                let mut t = self.trader.take().expect("the trader fold");
                let mut k = self.kx.unwrap_or_default();
                let head = t.image.at == 0;
                if t.image.at == 1 {
                    for c in balance_entry(e, from as usize).unwrap_or_default() {
                        self.values[RL].absorb(&cell_bytes(&c));
                    }
                    // The entry's element (tag 7), a factor of FP_op.
                    let ki = self.t_entries.saturating_sub(t.image.run);
                    let en = op_entries(e, from as usize, 1);
                    let (kind, vals) = entry_cells(&en[0]);
                    let mut c = vec![F128::new(7, 0), gp(ki), gp(kind)];
                    for d in &vals {
                        c.extend(cells(d));
                    }
                    k[0] = k[0] * (self.z + horner(self.al, &c));
                }
                let core = &e[(t.at as usize).min(e.len())..];
                // The fold's hints are its own names (sf_*, es_meet) and its fold's (ex_dok, ex_dsl), popped by its arms
                // in this order. Whether every entry so far folds is EX_DO's (dead until the first DLV core).
                if head {
                    self.dok = Some(true);
                }
                t.image.step_folding(core, t.reading.as_ref(), hints.as_deref_mut(), &mut self.dok);
                if head {
                    self.t_entries = t.image.run;
                    k[1] = gp(t.image.run);
                }
                self.kx = Some(k);
                let np = t.at + t.image.p;
                let done = t.image.at == fold::AT_DONE;
                self.trader = Some(t);
                self.take(e, from, np);
                self.p = np;
                self.at = if done { arm::CORES } else { arm::TRADER };
            }
            arm::CORES => {
                if let Some(t) = self.trader.as_mut() {
                    t.taking = false;
                    self.ct = t.image.stream.finalize();
                }
                let n = u32_at(e, from);
                self.bal = Some(self.values[RL].finalize());
                self.values[RL] = Hash::default();
                // T°'s head element (tag 6), a factor of FP_op; FP_op and the membership bit move to the fold's cells.
                // T° that does not fold states the fold bit 0 and the realize root zero.
                let t_folds = self.dok == Some(true);
                if let Some(t) = self.trader.as_mut().filter(|_| !t_folds) {
                    t.image.running = [0; 32];
                }
                if let Some(t) = self.trader.as_ref() {
                    let k = self.kx.unwrap_or_default();
                    let im = &t.image;
                    let mut c = vec![F128::new(6, 0)];
                    c.extend(cells(&im.genesis));
                    c.extend(cells(&im.device));
                    c.push(F128::new(im.position, 0));
                    c.extend(cells(&im.pre_root));
                    c.extend(cells(&self.ct));
                    c.push(F128::new(u64::from(t_folds), 0));
                    c.extend(cells(&im.running));
                    c.extend([k[1], gp(n), k[2]]);
                    self.fpop = k[0] * (self.z + horner(self.al, &c));
                    self.mbit = k[3];
                }
                self.values[GM].absorb(&span(e, from, 4));
                self.take(e, from, from + 4);
                self.vph = Flag::One;
                self.vpv = [0; 32];
                self.run = n;
                self.p = from + 4;
                self.at = arm::CORE;
            }
            arm::CORE => {
                let v = d32_at(e, from + 4);
                if self.vph == Flag::Gen {
                    push("sc_j", vec![gp(first_difference(&self.vpv, &v).min(31))]);
                }
                let ne = u32_at(e, from + 164);
                let mut k = self.kx.unwrap_or_default();
                if self.nh != Some(1) {
                    let hop = self.hops.and_then(|(h0, nh)| (0..nh).find(|&i| d32_at(e, h0 + HOP_BYTES * i) == v).map(|i| (i, hop_at(e, h0 + HOP_BYTES * i))));
                    let (i, hp) = hop.unwrap_or((0, OpHop { leg: OpLeg { vault: v, parent: [0; 32], setup: [0; 32] }, token_in: [0; 32], amount_in: 0, token_out: [0; 32], amount_out: 0 }));
                    let mut rr = vec![gp(i)];
                    for d in [&hp.leg.parent, &hp.leg.setup, &hp.token_in] {
                        rr.extend(cells(d));
                    }
                    rr.push(F128::new(hp.amount_in, 0));
                    rr.extend(cells(&hp.token_out));
                    rr.push(F128::new(hp.amount_out, 0));
                    push("ex_rr", rr);
                    self.leg = [v, hp.leg.parent, hp.leg.setup];
                    let hp = OpHop { leg: OpLeg { vault: v, ..hp.leg }, ..hp };
                    let el = hop_element(self.al, i as usize, &hp);
                    self.fingerprint(FPC, el);
                    k[2] = self.z + el;
                } else {
                    k[2] = self.fp[FPH];
                }
                // The core's element without c_V (tag 8), g^|its entries|.
                let j = self.nh.unwrap_or(1) - self.run;
                let mut c = vec![F128::new(8, 0), gp(j)];
                for at in [from + 4, from + 36, from + 68, from + 100, from + 132] {
                    c.extend(cells(&d32_at(e, at)));
                }
                k[0] = gp(ne);
                k[1] = horner(self.al, &c);
                self.kx = Some(k);
                self.ne = ne;
                self.dp = d32_at(e, from + 36);
                let gd: Vec<F128> = [d32_at(e, from + 68), d32_at(e, from + 100)].iter().flat_map(cells).collect();
                self.di = horner(self.al, &gd);
                self.db = self.digest_element(&d32_at(e, from + 132));
                self.dr = self.dp;
                self.dv = Some(0);
                self.dok = Some(true);
                let end = core_len(e, from as usize, 168).map(|l| from as usize + l).ok();
                self.dlv = end.and_then(|end| dlv_core(&e[from as usize..end], &self.e).ok()).map_or_else(Vec::new, |(_, d)| d);
                self.dent = 0;
                self.streams[V] = Hash::tagged(TAG_DLV_CORE);
                self.taking[V] = true;
                self.take(e, from, from + 168);
                self.vph = Flag::Gen;
                self.vpv = v;
                self.kp = [0; 32];
                self.kh = Flag::One;
                self.vrun = Some(ne);
                self.p = from + 168;
                self.at = arm::ENTRY;
            }
            arm::ENTRY => {
                let class = byte(e, from + 1).wrapping_sub(0x4E);
                push("ex_ec", vec![gp(u64::from(class))]);
                let (key, pc) = match class {
                    2 => (crate::reference::relationship_key(&d32_at(e, from + 4), &d32_at(e, from + 36), &d32_at(e, from + 68)), from + 132),
                    1 => (d32_at(e, from + 4), from + 68),
                    _ => (d32_at(e, from + 4), from + 100),
                };
                if self.kh == Flag::Gen {
                    push("sc_j", vec![gp(first_difference(&self.kp, &key).min(31))]);
                }
                self.dlv_entry(e, from, class, pc, &mut push);
                // The entry's element (tag 10), a factor of the core's product.
                let j = self.nh.unwrap_or(1) - self.run;
                let ki = self.ne - self.vrun.unwrap_or(1);
                let en = op_entries(e, from as usize, 1);
                let (kind, vals) = entry_cells(&en[0]);
                let mut c = vec![F128::new(10, 0), gp(j), gp(ki), gp(kind)];
                for d in &vals {
                    c.extend(cells(d));
                }
                let mut k = self.kx.unwrap_or_default();
                k[2] = k[2] * (self.z + horner(self.al, &c));
                let np = pc + PATH_BYTES;
                self.take(e, from, np);
                self.kp = key;
                self.kh = Flag::Gen;
                let vr = self.vrun.unwrap_or(1).saturating_sub(1);
                self.vrun = Some(vr);
                self.p = np;
                if vr == 0 {
                    self.taking[V] = false;
                    self.cv = self.streams[V].finalize();
                    let mut legb = Vec::with_capacity(96);
                    for d in &self.leg {
                        legb.extend_from_slice(d);
                    }
                    self.values[LC].absorb(&legb);
                    self.values[SC].absorb(&self.cv);
                    self.values[GM].absorb(&legb);
                    self.values[GM].absorb(&self.cv);
                    let ok = self.dok == Some(true);
                    let item = DlvFold {
                        vault_id: self.vpv,
                        pre_root: self.dp,
                        post_root: if ok { self.dr } else { [0; 32] },
                        relationships: self.dv.unwrap_or(0),
                        folds: ok,
                    };
                    self.values[DS].absorb(&item.item());
                    // The core's element completed (al^12 c_V), a factor of FP_op and of its product; [g^j, product]
                    // an item of the cores' products, whose digest the last core sets.
                    let [c0, c1] = cells(&self.cv);
                    let a4 = self.al * self.al * self.al * self.al;
                    let e8 = k[1] + a4 * a4 * a4 * (c0 + self.al * c1);
                    k[2] = k[2] * (self.z + e8);
                    self.fpop = self.fpop * (self.z + e8);
                    self.values[RL].absorb(&cell_bytes(&gp(j)));
                    self.values[RL].absorb(&cell_bytes(&k[2]));
                    self.run = self.run.saturating_sub(1);
                    if self.run == 0 {
                        self.products = Some(self.values[RL].finalize());
                        self.values[RL] = Hash::default();
                    }
                    self.at = if self.run == 0 { arm::WITNESSES_HEAD } else { arm::CORE };
                } else {
                    self.at = arm::ENTRY;
                }
                self.kx = Some(k);
            }
            arm::WITNESSES_HEAD => {
                let n = u32_at(e, from);
                self.witnesses = Some(n);
                self.take(e, from, from + 4);
                self.p = from + 4;
                self.run = n;
                self.at = arm::WITNESS;
            }
            arm::WITNESS => {
                let j = self.witnesses.unwrap_or(0) - self.run;
                let s = setup(j);
                push("ex_setup", cells(&s).to_vec());
                self.values[LW].absorb(&span(e, from + 72, 64));
                self.values[LW].absorb(&s);
                self.values[SH].absorb(&span(e, from + 136, 32));
                let wid = h(TAG_DLV_POLICY_FULFILLMENT, &[&span(e, from + 4, WITNESS_BYTES)]);
                let el = self.digest_element(&wid);
                self.fingerprint(FPW, el);
                self.take(e, from, from + 168);
                self.p = from + 168;
                self.run -= 1;
                self.at = if self.run == 0 { arm::CLOSURE_HEAD } else { arm::WITNESS };
            }
            arm::CLOSURE_HEAD => {
                let m = u32_at(e, from);
                self.closure = Some(m);
                self.take(e, from, from + 4);
                self.p = from + 4;
                self.run = m;
                self.at = if m == 0 { arm::RECORDS_HEAD } else { arm::CLOSURE };
            }
            arm::CLOSURE => {
                let ln = u32_at(e, from);
                let np = from + 4;
                self.take(e, from, np);
                let j = self.closure.unwrap_or(0).saturating_sub(self.run) as usize;
                let (kind, class) = self.refs.get(j).map_or((0, 0), |rf| (rf.kind, rf.class));
                push("ex_ok", vec![gp(u64::from(kind))]);
                push("ex_oc", vec![gp(u64::from(class))]);
                self.ok = Some(u64::from(kind));
                self.ocl = Some(u64::from(class));
                if kind == 3 {
                    let b0 = np + 10;
                    self.sph = setup_fields_element(self.al, &span(e, b0, SETUP_BODY));
                    self.take(e, np, b0);
                    self.streams[OBJ] = Hash::tagged(TAG_SETUP_REF);
                    self.streams[MF] = Hash::tagged(TAG_SETUP_SIGN);
                    self.taking[OBJ] = true;
                    self.taking[MF] = true;
                    self.f_end = Some(np + ln);
                    self.skip_to(b0, b0 + 172, arm::SETUP_TAIL);
                } else {
                    self.streams[OBJ] = match kind {
                        0 => Hash::tagged(CONTENT_CLASSES[class as usize].1),
                        1 => Hash::tagged(TAG_ROOT_CLAIM_ENVELOPE),
                        _ => Hash::tagged(TAG_CELL_ENTRY),
                    };
                    self.taking[OBJ] = true;
                    self.skip_to(np, np + ln, arm::OBJECT_END);
                }
            }
            arm::OBJECT_END => {
                self.taking[OBJ] = false;
                let d = self.streams[OBJ].finalize();
                let (kind, class) = (self.ok.unwrap_or(0), self.ocl.unwrap_or(0));
                let mut c = vec![gp(self.run), gp(kind)];
                if kind == 0 {
                    let ns = CONTENT_CLASSES[class as usize].1;
                    c.push(gp(class));
                    c.extend(cells(&h(TAG_STORAGE_OBJECT, &[ns, &d])));
                } else if kind == 1 {
                    c.extend(cells(&d));
                } else {
                    let j = self.closure.unwrap_or(0).saturating_sub(self.run) as usize;
                    let (g, dv, pos, fid) = self.refs.get(j).map_or(([0; 32], [0; 32], 0, [0; 32]), |rf| conditional_fields(&rf.content));
                    let q = conditional_cells(&d, &g, &dv, pos, &fid);
                    push("ex_cq", q[2..].to_vec());
                    c.extend_from_slice(&q[2..]);
                    for x in &q {
                        self.values[CQ].absorb(&cell_bytes(x));
                    }
                }
                let el = horner(self.al, &c);
                self.fingerprint(FPO, el);
                self.run = self.run.saturating_sub(1);
                self.at = if self.run == 0 { arm::RECORDS_HEAD } else { arm::CLOSURE };
            }
            arm::SETUP_TAIL => {
                self.kx = None;
                self.key = span(e, from + 6, PK_BYTES as u64).try_into().expect("64");
                let x = from + 70;
                self.take(e, from, x);
                self.rho = self.streams[OBJ].finalize();
                self.m_f = self.streams[MF].finalize();
                self.taking[OBJ] = false;
                self.taking[MF] = false;
                self.take(e, x, x + 6);
                self.p = x + 6;
                self.then = Some(arm::SETUP_END);
                self.at = arm::F_SIGNATURE;
            }
            arm::SETUP_END => {
                let el = horner(self.al, &[gp(self.run), gp(3), cells(&self.rho)[0], cells(&self.rho)[1]]);
                self.fingerprint(FPO, el);
                let [r0, r1] = cells(&self.rho);
                let k = byte_cells(&self.key);
                let a2 = self.al * self.al;
                let el = horner(self.al, &[r0, r1, k[0], k[1], k[2], k[3]]) + a2 * a2 * a2 * self.sph;
                let m = r.map_or(0, |r| setup_multiplicity(&r.legs, &self.rho));
                push("ex_sm", (0..12).map(|i| F128::new((m >> i) & 1, 0)).collect());
                self.fps = self.fps * pow(self.z + el, m);
                self.run = self.run.saturating_sub(1);
                self.at = if self.run == 0 { arm::RECORDS_HEAD } else { arm::CLOSURE };
            }
            arm::RECORDS_HEAD => {
                let k = u32_at(e, from);
                self.records = Some(k);
                self.take(e, from, from + 4);
                self.p = from + 4;
                self.run = k;
                self.at = if k == 0 { arm::PROOF_HEAD } else { arm::RECORD };
            }
            arm::RECORD => {
                let ln = u32_at(e, from);
                let r0 = from + 4;
                let k = self.records.unwrap_or(0);
                let j = k - self.run;
                let s = setup(j);
                push("ex_setup", cells(&s).to_vec());
                self.values[LR].absorb(&span(e, r0 + 2, 32));
                self.values[LR].absorb(&span(e, r0 + 42, 32));
                self.values[LR].absorb(&s);
                self.values[AR].absorb(&span(e, r0 + 2, 32));
                self.values[AR].absorb(&span(e, r0 + 74, 8));
                if self.run == k {
                    self.first_attempt = u64::from_be_bytes(span(e, r0 + 74, 8).try_into().expect("8"));
                }
                self.take(e, from, r0);
                self.streams[REC] = Hash::default();
                self.taking[REC] = true;
                self.skip_to(r0, r0 + ln, arm::RECORD_END);
            }
            arm::RECORD_END => {
                let dg = self.streams[REC].finalize();
                self.taking[REC] = false;
                self.values[RL].absorb(&dg);
                self.run -= 1;
                self.at = if self.run == 0 { arm::PROOF_HEAD } else { arm::RECORD };
            }
            arm::PROOF_HEAD => {
                let ql = u32_at(e, from);
                let x = from + 4;
                self.x_end = Some(x + ql);
                if self.records.unwrap_or(0) == 0 {
                    self.take(e, from, x);
                    self.p = x;
                    self.run = 0;
                    self.claims_end = None;
                    self.at = arm::DONE;
                } else {
                    let cl = u32_at(e, x + 2);
                    let c = x + 6;
                    self.claims_end = Some(c + cl);
                    self.take(e, from, c + 18);
                    self.p = c + 18;
                    self.run = self.records.unwrap_or(0);
                    self.at = arm::CHAIN;
                }
            }
            arm::CHAIN => {
                self.op = d32_at(e, from + 168);
                self.values[CH].absorb(&span(e, from, CHAIN_BYTES));
                self.take(e, from, from + CHAIN_BYTES);
                self.p = from + CHAIN_BYTES;
                self.run -= 1;
                self.at = if self.run == 0 { arm::PROOF_TAIL } else { arm::CHAIN };
            }
            _ => {
                let il = u32_at(e, from);
                let np = from + 4;
                self.take(e, from, np);
                self.run = 0;
                if il == 0 {
                    self.p = np;
                    self.at = arm::DONE;
                } else {
                    self.skip_to(np, self.x_end.unwrap_or(np), arm::DONE);
                }
            }
        }
        drop(push);
        if let Some(h) = hints {
            for (name, v) in out {
                h.push(&name, v);
            }
        }
        Some(Step { arm: at, take })
    }
}

/// The SPX256f check's hints for the signature `sig` by `key` over `digest`, as `sx_verify` pops them.
fn signature_hints(key: &[u8; PK_BYTES], digest: &D32, sig: &[u8], push: &mut dyn FnMut(&str, Vec<F128>)) {
    for (name, entries) in crate::spx::hints(key, digest, sig).0 {
        if matches!(name.as_str(), "sx_r" | "sx_fors_sk" | "sx_kids" | "sx_wots") {
            for entry in entries {
                push(&name, entry);
            }
        }
    }
}

// ── plans ───────────────────────────────────────────────────────────────────────────────────────────────────────

/// One segment of a plan: the state it starts from, its steps, the state after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The exercise's read in segments.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
}

impl Plan {
    /// The read of `e` cut at the exercise offsets `cuts` (ascending): a cut inside a skip falls where it says (one
    /// byte at least), any other at the end of the step it falls in.
    pub fn new(e: &[u8], r: &Resolved, cuts: &[u64]) -> Plan {
        Self::new_with(e, Some(r), cuts)
    }

    /// [`Self::new`] with or without the reference's reading (without it, every setup ref hinted zero): the plan of an
    /// exercise the reference refuses, to show the program refuses it too.
    pub fn new_with(e: &[u8], r: Option<&Resolved>, cuts: &[u64]) -> Plan {
        let (z, al) = challenge(e);
        let mut s = Image::start_with(z, al);
        let mut segments = Vec::new();
        for &cut in cuts {
            if s.at == arm::DONE || cut <= s.p {
                continue;
            }
            let from = s.clone();
            let mut steps = Vec::new();
            while s.p < cut {
                match s.step(e, r, Some(cut), None) {
                    Some(step) => steps.push(step),
                    None => break,
                }
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        if s.at != arm::DONE {
            let from = s.clone();
            let mut steps = Vec::new();
            while let Some(step) = s.step(e, r, None, None) {
                steps.push(step);
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { segments }
    }

    /// The digests segment `k` starts from and ends at: the start state's for the first, a state's digest between two
    /// segments, and the fact for the last.
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { Image::start().digest() } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() { *fact } else { seg.to.digest() };
        (from, to)
    }

    /// Whether segment `k` verifies a signature.
    pub fn signs(&self, k: usize) -> bool {
        self.segments[k].steps.iter().any(|t| t.arm == arm::F_SIGNATURE)
    }

    /// The hints of segment `k`, as `ex_segment` pops them.
    pub fn hints(&self, e: &[u8], r: Option<&Resolved>, k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mut m = TAG_CELL_ENTRY.to_vec();
        m.push(0);
        m.extend_from_slice(e);
        let c0 = (M_OFF + seg.from.p) / 16 - 1;
        let c1 = (M_OFF + seg.to.p + 256) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < m.len() {
            let hi = m.len().min(lo + 16 * src.len());
            for (c, v) in byte_cells(&m[lo..hi]).into_iter().enumerate() {
                src[c] = v;
            }
        }
        w.push("ex_first", one(bit(first)));
        w.push("ex_last", one(bit(last)));
        w.push("ex_c0", one(gp(c0)));
        w.push("ex_nch", one(gp(nch)));
        w.push("ex_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("ex_src", sixteen.to_vec());
        }
        if first {
            w.push("ex_z", vec![seg.from.z, seg.from.al]);
        } else {
            w.push("ex_s0", seg.from.cells());
            w.push("ex_sw", seg.from.stream_cells());
        }
        let mut s = seg.from.clone();
        for step in &seg.steps {
            w.push("ex_op", one(gp(u64::from(step.arm))));
            let until = (step.arm == arm::SKIP).then(|| s.p + step.take);
            s.step(e, r, until, Some(w));
        }
        debug_assert_eq!(s, seg.to);
    }
}

/// A segment's statement cells (`ex_statement`): 20, 0, the digest it starts from, the digest it ends at or, the
/// last, the fact, first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(20, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}

// ── the planner ─────────────────────────────────────────────────────────────────────────────────────────────────

/// What a proof may hold, in the planner's units (bytes hashed by each stream taking them, a step's fixed work
/// counted as the bytes it is worth): a segment that verifies the signature holds that and `sig` units; any other
/// `plain` units. The claim program's measured budgets (`claim::BUDGET`) to start from.
///
/// `plain` 210,000 (was 250,000): a setup or conditional claim in the closure put a 250,000-unit segment at 679,903
/// memory cells (past 2^19), 16,326,656 committed words; at 210,000 the worst segment is 14,385,152 (margin 2,392,064).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub sig: u64,
    pub plain: u64,
}

pub const BUDGET: Budget = Budget { sig: 120_000, plain: 210_000 };

const PER_BYTE_NUM: u64 = 31;
const PER_BYTE_DEN: u64 = 100;
/// A segment's skip at most: the bytes one skip step takes.
const SKIP_MAX: u64 = 1 << 20;

fn byte_units(bytes: u64) -> u64 {
    (bytes * PER_BYTE_NUM).div_ceil(PER_BYTE_DEN)
}

fn streams_taking(s: &Image) -> u64 {
    s.taking.iter().filter(|&&t| t).count() as u64 + u64::from(s.trader.as_ref().is_some_and(|t| t.taking))
}

/// A trader fold entry's fixed work (its two folds of 256 levels, its key's order), every entry counted as a
/// relationship's, the heaviest, at the costliest placement of its bytes in the exercise's cells: one a segment beside
/// little else (two cost 318,536 cycles and 700,822 memory cells inside the third program at one placement, past the
/// 2^19 memory the gate allows).
const TRADER_ENTRY: u64 = 130_000;

/// A step's units: its bytes, once for each lazy stream taking them, the value streams' bytes, and its fixed work.
/// FP_op's and the cores' products' elements add to the arms that state them: B's head (`PREIMAGE`, a release's
/// outcome bits the most), a hop, a swap's tail and each core reference, each closure reference (a named pre-balance)
/// and the parent's non-membership, T°'s head (`CORES`) and each entry, each core and each core entry.
pub fn units(before: &Image, after: &Image, step: &Step) -> u64 {
    let n = after.p - before.p;
    let lazy = byte_units(streams_taking(before).max(streams_taking(after)) * n);
    lazy + match step.arm {
        arm::HEAD => 6_000,
        arm::SKIP => 1_500,
        arm::F_TAIL => 6_000,
        arm::F_SIGNATURE => 0,
        arm::P_HEAD | arm::P_END => 4_000,
        arm::WITNESS => 5_000 + byte_units(96 + 32 + WITNESS_BYTES),
        arm::F_SET => 2_500,
        arm::PREIMAGE => 13_000,
        arm::HOP => 4_500,
        arm::SWAP_TAIL => 4_500,
        arm::CORE_REFS => 2_000 + 500 * (n / 32),
        arm::CLOSURE_INDEX => 24_000 + 5_500 * after.nr.unwrap_or(0),
        arm::TRADER => {
            if before.trader.as_ref().is_some_and(|t| t.image.at == 0) {
                6_000
            } else {
                TRADER_ENTRY + 1_500
            }
        }
        arm::CORES => 6_000,
        arm::CORE => 8_000,
        // A DLV core's entry folds as a trader fold entry does (`ex_dfold`), while every entry before it folds; the one
        // that does not fold folds once more for a relationship's other reading.
        arm::ENTRY => {
            let fold = match (before.dok, after.dok) {
                (Some(true), Some(true)) => TRADER_ENTRY,
                (Some(true), _) => TRADER_ENTRY + TRADER_ENTRY / 2,
                _ => 0,
            };
            6_500 + fold + if after.at != arm::ENTRY { 15_000 } else { 0 }
        }
        arm::CLOSURE => 3_000,
        arm::OBJECT_END => 9_000,
        arm::SETUP_TAIL => 8_000,
        arm::SETUP_END => 3_000,
        arm::RECORD => 5_000 + byte_units(96 + 40),
        arm::RECORD_END => 3_000 + byte_units(32),
        arm::PROOF_HEAD => 4_000,
        arm::CHAIN => 3_000 + byte_units(CHAIN_BYTES),
        _ => 2_000,
    }
}

/// THE PLANNER'S RULE: segments are filled from the exercise's first byte, a step never split but a skip (cut where
/// the budget is reached, one byte at least); a segment holds at most one signature, and the segment that holds it
/// holds no more than `budget.sig` other units.
pub fn planned_cuts(e: &[u8], r: &Resolved, budget: &Budget) -> Vec<u64> {
    let (z, al) = challenge(e);
    let mut s = Image::start_with(z, al);
    let mut cuts = Vec::new();
    let (mut used, mut has_sig) = (0u64, false);
    loop {
        let before = s.clone();
        let room = if has_sig { budget.sig } else { budget.plain };
        let until = (before.at == arm::SKIP).then(|| {
            let left = room.saturating_sub(used).saturating_sub(1_500);
            let bytes = (left * PER_BYTE_DEN / (PER_BYTE_NUM * streams_taking(&before).max(1))).clamp(1, SKIP_MAX);
            before.p + bytes
        });
        let Some(step) = s.step(e, Some(r), until, None) else { break };
        let u = units(&before, &s, &step);
        let sig = step.arm == arm::F_SIGNATURE;
        let fits = if sig { !has_sig && used + u <= budget.sig } else { used + u <= room };
        if !fits && used != 0 {
            cuts.push(before.p);
            s = before;
            used = 0;
            has_sig = false;
            continue;
        }
        used += u;
        has_sig |= sig;
    }
    cuts
}

impl Plan {
    /// The planner's plan of `e`.
    pub fn planned(e: &[u8], r: &Resolved) -> Plan {
        Plan::new(e, r, &planned_cuts(e, r, &BUDGET))
    }
}
