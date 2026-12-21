//! The merge program (`guests/econ_final.py`, after `guests/fact_open.py`'s functions) and its hints, from the claim
//! registered for a step. The merge proves the claim's validity against the step and names it; it takes no storage
//! evidence. Which claim DSM accepted is the endpoint's own reading ([`crate::econ_final::reading`]).
use crate::econ::Claim;
use crate::econ_final::{NAMESPACE, TAG_ROOT_KEY};
use crate::fact;
use crate::program::{Witness, cell, cells, gp};
use crate::reference::D32;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/econ_final.py");
const TAG_DEVID: &[u8] = b"DSM/devid";
/// The cells of an economic statement (the node's slot): the mark, the position, seventeen digests of two cells.
pub const SLOT_CELLS: usize = 38;
pub type Slot = [F128; SLOT_CELLS];
/// The claim's length the program is written for: a single-root claim with a SPHINCS+-256f signature.
pub const CLAIM_BYTES: usize = 50_169;
/// The member id length the program is written for (the tail's lengths are fixed for it).
pub const MEMBER_LEN: usize = 10;
const PREFIX: usize = 326;

fn list<T: ToString>(v: impl IntoIterator<Item = T>) -> String {
    let v: Vec<String> = v.into_iter().map(|x| x.to_string()).collect();
    format!("[{}]", v.join(", "))
}

fn tagged(tag: &[u8]) -> Vec<u8> {
    [tag, &[0]].concat()
}

fn part(bytes: &[u8]) -> F128 {
    let mut padded = [0u8; 16];
    padded[..bytes.len()].copy_from_slice(bytes);
    cell(&padded)
}

pub fn source() -> String {
    let functions = "# ======================================================================== fact opening: functions";
    let main = "# ======================================================================== fact opening: main";
    let (fact_consts, rest) = fact::SOURCE.split_once(functions).expect("the fact-opening program's functions");
    let (fact_defs, _) = rest.split_once(main).expect("the fact-opening program's main");
    let own = "# ======================================================================== finality: functions";
    let (consts, defs) = SOURCE.split_once(own).expect("the finality program's functions");
    let sx_functions = "# ======================================================================== spx256f: functions";
    let sx_main = "# ======================================================================== spx256f: main";
    let (sx_consts, sx_rest) = crate::spx::SOURCE.split_once(sx_functions).expect("the SPX256f program's functions");
    let (sx_defs, _) = sx_rest.split_once(sx_main).expect("the SPX256f program's main");
    let hx_functions = "# ======================================================================== history: functions";
    let hx_bench = "# ======================================================================== history: benchmark";
    let (hx_consts, hx_rest) = crate::history::SOURCE.split_once(hx_functions).expect("the history program's functions");
    let (hx_defs, _) = hx_rest.split_once(hx_bench).expect("the history program's benchmark");
    // The fact-opening program's constants come first, so its `TAB` (the window tables' cells) is the one kept.
    let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 =", "TAB ="];
    let keep = |c: &str| -> String {
        c.lines().filter(|l| !shared.iter().any(|x| l.starts_with(x))).map(|l| format!("{l}\n")).collect()
    };
    let (sx_consts, hx_consts) = (keep(sx_consts), keep(hx_consts));
    // The stream functions (guests/bundle_seg.py): BLAKE3 streams with their state explicit, and the byte
    // realignment with which a leaf moves a signature's bytes from where its evidence holds them into the cells the
    // SPX check reads (bs_realign).
    let (bs_consts, bs_defs) = crate::bundle_seg_program::parts();
    // The successor segment program's, after them (it reads the stream functions and the SPX256f check): the facts
    // node reads successor evidence with it.
    let (ss_consts, ss_defs) = crate::successor_seg_program::parts();
    // The authority segment program's, after those (it reads the stream functions, the successor program's stream
    // feed and the SPX256f check): a node reads authority evidence of any layout Core accepts with it.
    let (as_consts, as_defs) = crate::authority_seg_program::parts();
    // The release segment program's, after those (it reads the authority program's as_take and as_at too): a node
    // reads a reserve release of any layout Core accepts with it.
    let (rs_consts, rs_defs) = crate::release_seg_program::parts();
    format!(
        "{fact_consts}\n{consts}\n{sx_consts}\n{hx_consts}\n{bs_consts}\n{ss_consts}\n{as_consts}\n{rs_consts}\n{functions}{fact_defs}\n\
         {sx_functions}{sx_defs}\n{hx_functions}{hx_defs}\n{bs_defs}\n{ss_defs}\n{as_defs}\n{rs_defs}\n{own}{defs}"
    )
}

/// The merge's constants and functions for the node program: the fact-opening program's and this one's, without the
/// constants the node already defines and without the standalone main.
pub fn parts() -> (String, String) {
    let all = source();
    let functions = "# ======================================================================== fact opening: functions";
    let (consts, defs) = all.split_once(functions).expect("the functions");
    let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 ="];
    let consts: String =
        consts.lines().filter(|l| !shared.iter().any(|x| l.starts_with(x))).map(|l| format!("{l}\n")).collect();
    let (defs, _) = defs.split_once("\ndef main():").expect("the standalone main");
    (consts, format!("{functions}{defs}"))
}

/// A statement's slot from its mark, position and eighteen digests (the node's `EconomicStatement`).
pub fn slot_of(mark: u8, position: u64, digests: [&D32; 18]) -> Slot {
    slot(mark, position, &digests.map(|d| *d))
}

/// What a step's owed statement holds besides the step's own cells (Core's `debit_statement` fields), and the
/// authority values its authority fact names: what the merge is hinted to open the statement and list the facts.
#[derive(Clone, Debug)]
pub struct Owed {
    pub c_dsm_plus: D32,
    pub sign_digest: D32,
    pub successor_addr: D32,
    pub authority_addr: D32,
    pub witness_addr: D32,
    /// The token a debit debits or a credit credits.
    pub policy_commit: D32,
    pub to_device: D32,
    pub to_genesis: D32,
    pub amount: u64,
    /// A debit's kind (`facts::KIND_*`, its statement's last byte).
    pub kind: u8,
    pub root_key: [u8; crate::spx::PK_BYTES],
    pub delegated_key: [u8; crate::spx::PK_BYTES],
    pub delegation_sign_digest: D32,
    pub transition_sign_digest: D32,
    /// Research build: a faucet claim's, in place of a debit's token, recipient and amount.
    pub faucet: Option<FaucetOwed>,
    /// Research build: a peer credit's, in place of a debit's token, recipient and amount.
    pub credit: Option<CreditOwed>,
    /// Research build: a token creation's (`policy_commit` the token created, `amount` its supply).
    pub create: bool,
    /// Research build: a SoFi setup's or vault creation's (`policy_commit` the digest of the operation's head,
    /// which its statement and its successor fact name).
    pub sofi: bool,
}

/// What a credit's statement and owed facts name beyond the common fields: the payer's terms (its debit's statement),
/// the payer's register at its debit (genesis, device, position), the amount, and the embedded parent of the payee's
/// own successor evidence, which its successor fact names as the evidence holds it.
#[derive(Clone, Debug)]
pub struct CreditOwed {
    pub terms: D32,
    pub payer: crate::credit_facts::PayerCarry,
    pub amount: u64,
    pub b_parent: D32,
}

impl CreditOwed {
    /// The source fact: the payer's carry at its debit, owing nothing, on the register's network, holding the terms.
    pub fn source(&self, network: &D32) -> D32 {
        crate::credit_facts::source(network, &self.payer.genesis, &self.payer.device, self.payer.position, &self.terms)
    }
}

/// What a faucet claim's statement and owed facts name beyond a transfer's common fields: the release funding it and
/// the reserve's generation it claims. The digests its claimant signed are the release leaf's (its fact names them,
/// under the reserve-lineage carry that proves the release): the merge's faucet arm reads neither, and the prover
/// writes zeros to the owed cells after the release's address, which only the transfer arm reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaucetOwed {
    pub release_addr: D32,
    pub generation: u64,
}

impl Owed {
    /// A faucet claim's (position 1, its entry's authority the step's, as `faucet_step_unsigned` requires for no
    /// second authority).
    pub fn of_faucet(step: &crate::econ::FaucetStep<'_>) -> Self {
        let s = &step.successor;
        let a = &step.authority;
        Self {
            c_dsm_plus: s.c_dsm_plus,
            sign_digest: s.sign_digest,
            successor_addr: s.addr,
            authority_addr: step.manifest.authority_addr,
            witness_addr: step.manifest.witness_addr,
            policy_commit: [0; 32],
            to_device: [0; 32],
            to_genesis: [0; 32],
            amount: 0,
            kind: 0,
            root_key: a.root_key,
            delegated_key: a.delegated_key,
            delegation_sign_digest: a.delegation_sign_digest,
            transition_sign_digest: a.transition_sign_digest,
            faucet: Some(FaucetOwed {
                release_addr: step.release.addr,
                generation: step.witness.source.generation,
            }),
            credit: None,
            create: false,
            sofi: false,
        }
    }

    /// A peer credit's: its own successor, authority and manifest, the payer's terms and register, and the
    /// embedded parent of its own successor evidence.
    /// Refused, as Core refuses it (`provenance.rs` 956-972), when the payer's transfer carries an authority policy.
    pub fn of_credit(c: &crate::econ_program::CreditInputs<'_>) -> Result<Self, crate::econ::Refused> {
        if c.payer.successor.authority_policy.is_some() {
            return Err(crate::econ::Refused("a credit of a transfer that carries an authority policy"));
        }
        let a = &c.authority;
        Ok(Self {
            c_dsm_plus: c.c_dsm_plus,
            sign_digest: crate::econ_program::credit_sign_digest(c),
            successor_addr: c.manifest.successor_addr,
            authority_addr: c.manifest.authority_addr,
            witness_addr: c.manifest.witness_addr,
            policy_commit: c.payer.successor.policy_commit,
            to_device: [0; 32],
            to_genesis: [0; 32],
            amount: 0,
            kind: 0,
            root_key: a.root_key,
            delegated_key: a.delegated_key,
            delegation_sign_digest: a.delegation_sign_digest,
            transition_sign_digest: a.transition_sign_digest,
            faucet: None,
            credit: Some(CreditOwed {
                terms: crate::econ_program::credit_terms(c.payer, c.payer_position_prev, &c.payer_root_prev),
                payer: crate::econ_program::payer_carry(c),
                amount: c.amount,
                b_parent: c.embedded_parent,
            }),
            create: false,
            sofi: false,
        })
    }

    /// A debit's or a burn's: merged only in its payment's one proof (`ec_payment`, pay mode); the standalone merge
    /// refuses a debit slot.
    pub fn of(step: &crate::econ::DebitStep<'_>) -> Self {
        let s = &step.successor;
        let a = &step.authority;
        Self {
            c_dsm_plus: s.c_dsm_plus,
            sign_digest: s.sign_digest,
            successor_addr: s.addr,
            authority_addr: step.manifest.authority_addr,
            witness_addr: step.manifest.witness_addr,
            policy_commit: s.policy_commit,
            to_device: s.to_device,
            to_genesis: s.to_genesis,
            amount: s.amount,
            kind: s.kind,
            root_key: a.root_key,
            delegated_key: a.delegated_key,
            delegation_sign_digest: a.delegation_sign_digest,
            transition_sign_digest: a.transition_sign_digest,
            faucet: None,
            credit: None,
            create: false,
            sofi: false,
        }
    }
}

impl Owed {
    /// Research build: a token creation's: the token it creates and its supply, which its successor fact and its
    /// anchored policy's fact name.
    pub fn of_create(step: &crate::econ::CreateStep<'_>) -> Self {
        let a = &step.authority;
        Self {
            c_dsm_plus: step.successor.c_dsm_plus,
            sign_digest: step.sign_digest,
            successor_addr: step.successor.addr,
            authority_addr: step.manifest.authority_addr,
            witness_addr: step.manifest.witness_addr,
            policy_commit: step.witness.policy_commit,
            to_device: [0; 32],
            to_genesis: [0; 32],
            amount: step.supply,
            kind: 0,
            root_key: a.root_key,
            delegated_key: a.delegated_key,
            delegation_sign_digest: a.delegation_sign_digest,
            transition_sign_digest: a.transition_sign_digest,
            faucet: None,
            credit: None,
            create: true,
            sofi: false,
        }
    }
}

impl Owed {
    /// Research build: a SoFi setup's, market vault creation's or escrow vault creation's: the values digest X
    /// (`econ::sofi_step_values`), which its statement and its successor fact name.
    pub fn of_sofi(step: &crate::econ::SofiStep<'_>) -> Self {
        let a = &step.authority;
        Self {
            c_dsm_plus: step.successor.c_dsm_plus,
            sign_digest: step.sign_digest,
            successor_addr: step.successor.addr,
            authority_addr: step.manifest.authority_addr,
            witness_addr: step.manifest.witness_addr,
            policy_commit: step.step_values,
            to_device: [0; 32],
            to_genesis: [0; 32],
            amount: 0,
            kind: 0,
            root_key: a.root_key,
            delegated_key: a.delegated_key,
            delegation_sign_digest: a.delegation_sign_digest,
            transition_sign_digest: a.transition_sign_digest,
            faucet: None,
            credit: None,
            create: false,
            sofi: true,
        }
    }
}

/// The authority fact of the step's authority evidence for the claim's key: what the carry names as its authority.
pub fn authority_fact(step: &Slot, owed: &Owed, claim: &Claim) -> D32 {
    use crate::facts as fx;
    fx::authority(
        &owed.authority_addr,
        &digest_at(step, 4),
        &digest_at(step, 6),
        &digest_at(step, 24),
        &fx::network(fx::NETWORK),
        &claim.key,
        &owed.root_key,
        &owed.delegated_key,
        &owed.delegation_sign_digest,
        &owed.transition_sign_digest,
    )
}

/// Whether the step inherits its authority: its parent carry's authority fact (the step's cells 20-21) is this one.
pub fn inherits(step: &Slot, owed: &Owed, claim: &Claim) -> bool {
    digest_at(step, 20) == authority_fact(step, owed, claim)
}

/// The native token's policy commit (`H(DSM/policy, ERA's policy)`): the asset of a faucet claim (`ES_COMMIT` in
/// `guests/econ_step.py`). A debit's and a credit's asset is the operation's own commit.
pub fn native_policy_commit() -> D32 {
    crate::reference::h(crate::econ::TAG_POLICY, &[&crate::econ::ERA_POLICY])
}

/// The facts a transition's one proof closes in its own trace, in the merge's order: the successor evidence's (a
/// faucet claim's, then its reserve fact; a credit's, then the payer's carry). No authority fact (stated at the first
/// step, inherited after), no token policy's fact and no signature: Core checks the current claim's authority, its
/// policies and the device's own signatures natively. `key` is the claim's.
pub fn owed_facts(step: &Slot, owed: &Owed, claim: &Claim) -> Vec<D32> {
    use crate::facts as fx;
    let key = &claim.key;
    let mut facts = Vec::with_capacity(2);
    if owed.sofi {
        // Research build: a SoFi step's: its successor (the operation's head, whose values the step proved, and
        // what only the evidence holds: the funding policies, an escrow's terms).
        facts.push(fx::sofi_successor(
            &owed.successor_addr,
            &owed.c_dsm_plus,
            &digest_at(step, 16),
            key,
            &owed.sign_digest,
            &owed.policy_commit,
        ));
        return facts;
    }
    if owed.create {
        // Research build: a creation's: its successor (the token and supply the operation carries, its fee the
        // protocol's).
        facts.push(fx::create_successor(
            &owed.successor_addr,
            &owed.c_dsm_plus,
            &digest_at(step, 16),
            key,
            &owed.sign_digest,
            &owed.policy_commit,
            owed.amount,
        ));
        return facts;
    }
    if let Some(c) = &owed.credit {
        // A credit's: its successor (with the evidence's own embedded parent), the payer's carry. Of the payee's own
        // operation the successor fact names what Core holds of it: a transfer to the register's own device (the
        // step's), of the credit's token (the step's statement's, the payer's terms' and the balance's asset) and
        // the credit's amount (the step's statement's, the balance's delta and the payer's terms' amount).
        facts.push(fx::credit_successor(
            &owed.successor_addr,
            &owed.c_dsm_plus,
            &digest_at(step, 16),
            &c.b_parent,
            key,
            &owed.sign_digest,
            &digest_at(step, 6),
            &owed.policy_commit,
            c.amount,
        ));
        facts.push(c.source(&digest_at(step, 2)));
        return facts;
    }
    match &owed.faucet {
        None => facts.push(fx::successor(
            &owed.successor_addr,
            &owed.c_dsm_plus,
            &digest_at(step, 16),
            key,
            &owed.sign_digest,
            &fx::Debit {
                to_device: owed.to_device,
                to_genesis: owed.to_genesis,
                policy_commit: owed.policy_commit,
                amount: owed.amount,
                kind: owed.kind,
            },
        )),
        // A faucet claim's: its successor, then F_res, the release at the address the step names being the reserve's
        // step at the step's generation, releasing to this register at this position for its operation, its
        // claimant the claim's key (proven from the reserve-lineage carry RC_n, `crate::reserve::claim_fact`).
        Some(f) => facts.extend([
            fx::faucet_successor(&owed.successor_addr, &owed.c_dsm_plus, &digest_at(step, 16), f.generation, key, &owed.sign_digest),
            fx::reserve_claim(
                &f.release_addr,
                f.generation,
                &digest_at(step, 2),
                &digest_at(step, 4),
                &digest_at(step, 6),
                slot_position(step),
                &digest_at(step, 16),
                key,
            ),
        ]),
    }
    facts
}

/// The position a slot's cell 1 holds (its integer bits, the position cell).
pub fn slot_position(step: &Slot) -> u64 {
    let [lo, hi] = step[1].to_limbs();
    assert_eq!(hi, 0, "a position cell");
    lo
}

/// The digest of the list [`owed_facts`] gives: what a transition's one proof closes.
pub fn carry_owed(step: &Slot, owed: &Owed, claim: &Claim) -> D32 {
    owed_facts(step, owed, claim).iter().fold(crate::facts::empty(), |l, f| crate::facts::append(&l, f))
}

/// The authority evidence the facts node opens: Core's encoding (`dsm/src/economic/authority.rs`) of one delegation
/// and one transition, the device alone in its tree, on [`crate::facts::NETWORK`], with SPX256f signatures.
pub const AUTHORITY_BYTES: usize = 100_294;
/// Where the three structure regions of its message (tag, zero byte, the evidence) begin, and their lengths.
pub const AUTHORITY_REGIONS: [(usize, usize); 3] = [(0, 368), (50_208, 160), (100_208, 128)];

fn varint(mut v: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

/// The evidence's message as Core's constants fix it: `Some` where a byte is the encoding's, `None` where it is the
/// device's (keys, nonce, version, roots, signatures) or a value the program checks by hash. Its length is the
/// message's, padded to whole cells with zeros.
pub fn authority_template() -> Vec<Option<u8>> {
    use crate::econ::*;
    let free = |n: usize| vec![None; n];
    let fixed = |b: &[u8]| b.iter().map(|&x| Some(x)).collect::<Vec<_>>();
    let sig = crate::spx::SIG_BYTES;
    let spx_key_head = [&SPX256F.to_be_bytes()[..], &(crate::spx::PK_BYTES as u32).to_be_bytes()].concat();
    let network = crate::facts::NETWORK;
    let params: Vec<Option<u8>> = [
        fixed(&[CLASS_GENESIS_PARAMS.to_be_bytes(), 1u16.to_be_bytes()].concat()),
        free(32),
        fixed(&(network.len() as u32).to_be_bytes()),
        fixed(network),
        free(4),
        fixed(&spx_key_head),
        free(crate::spx::PK_BYTES),
    ]
    .concat();
    let delegation: Vec<Option<u8>> = [
        fixed(&[CLASS_DELEGATION.to_be_bytes(), 1u16.to_be_bytes()].concat()),
        free(32),
        fixed(&[ROLE_ROOT_PROGRESSION.0.to_be_bytes(), ROLE_ROOT_PROGRESSION.1.to_be_bytes()].concat()),
        fixed(&spx_key_head),
        free(crate::spx::PK_BYTES),
        fixed(&0u64.to_be_bytes()),
        fixed(&crate::reference::h(TAG_DELEGATION_SENTINEL, &[])),
        fixed(&crate::reference::h(TAG_TRANSITION_SENTINEL, &[])),
    ]
    .concat();
    let transition: Vec<Option<u8>> = [
        fixed(&[CLASS_TRANSITION.to_be_bytes(), 1u16.to_be_bytes()].concat()),
        free(32),
        fixed(&crate::reference::h(TAG_TRANSITION_SENTINEL, &[])),
        free(32),
        free(8),
        free(32),
    ]
    .concat();
    let field = |number: u8, body: Vec<Option<u8>>| -> Vec<Option<u8>> {
        [fixed(&[number << 3 | 2]), fixed(&varint(body.len())), body].concat()
    };
    let signed = |object: Vec<Option<u8>>| [field(1, object), field(2, free(sig))].concat();
    let inclusion = [fixed(&[0; 4]), free(1), fixed(&[0; 4])].concat();
    let evidence = [
        field(1, params),
        field(2, signed(delegation)),
        field(3, signed(transition)),
        field(4, inclusion),
        field(5, free(crate::spx::PK_BYTES)),
        field(6, free(32)),
    ]
    .concat();
    assert_eq!(evidence.len(), AUTHORITY_BYTES, "the evidence length the program is written for");
    let mut m = [fixed(TAG_AUTHORITY_EVIDENCE), fixed(&[0]), evidence].concat();
    m.resize(m.len().next_multiple_of(16), Some(0));
    m
}

/// The authority evidence's message, its tag, zero byte and bytes, padded to whole cells.
fn authority_message(evidence: &[u8]) -> Vec<u8> {
    let mut m = [crate::econ::TAG_AUTHORITY_EVIDENCE, &[0], evidence].concat();
    m.resize(m.len().next_multiple_of(16), 0);
    m
}

/// What the facts node pops to open authority evidence: its three regions' bytes (in the exponent) and the SPX256f
/// check's streams for each of its two signatures (the root key's over the delegation, the delegated key's over the
/// transition).
pub fn authority_hints(evidence: &[u8]) -> Witness {
    assert_eq!(evidence.len(), AUTHORITY_BYTES, "the evidence length the program is written for");
    let m = authority_message(evidence);
    let mut s = Streams::default();
    for ((at, n), name) in AUTHORITY_REGIONS.into_iter().zip(["au_a", "au_b", "au_c"]) {
        s.push(name, m[at..at + n].iter().map(|&b| gp(u64::from(b))).collect());
    }
    let (root, delegated, dd, td) = authority_signed(evidence);
    s.spx(&root, &dd, at_sig(evidence, AUTHORITY_SIG_AT[0]));
    s.spx(&delegated, &td, at_sig(evidence, AUTHORITY_SIG_AT[1]));
    s.witness()
}

/// The authority evidence's two signers and what each signs: the root key the delegation, the delegated key the
/// transition.
fn authority_signed(evidence: &[u8]) -> ([u8; crate::spx::PK_BYTES], [u8; crate::spx::PK_BYTES], D32, D32) {
    use crate::econ::*;
    use crate::reference::h;
    let key = |a: usize| -> [u8; crate::spx::PK_BYTES] { evidence[a..a + crate::spx::PK_BYTES].try_into().expect("a key") };
    (key(63), key(180), h(TAG_DELEGATION_SIGN, &[&evidence[134..316]]), h(TAG_TRANSITION_SIGN, &[&evidence[50_183..50_323]]))
}

/// Where each signature a program verifies in place sits in its evidence (tests/sig_offsets.rs pins them against
/// Core's vectors): the authority evidence's delegation and transition signatures, the successor evidence's device
/// signature (a transfer's, a faucet claim's), the release's own and its entry's (in the release's layout of one-byte
/// varints: [`ReleaseLayout::sig_at`] and [`ReleaseLayout::entry_sig_at`] give every layout's), and the claim's.
pub const AUTHORITY_SIG_AT: [usize; 2] = [320, 50_327];
pub const SUCCESSOR_SIG_AT: usize = 50_247;
pub const FAUCET_SUCCESSOR_SIG_AT: usize = 221;
pub const RELEASE_SIG_AT: usize = 152_012;
pub const RELEASE_ENTRY_SIG_AT: usize = 102_152;
pub const CLAIM_SIG_AT: usize = 313;

/// The signature at `at` of `bytes`.
fn at_sig(bytes: &[u8], at: usize) -> &[u8] {
    &bytes[at..at + crate::spx::SIG_BYTES]
}

/// The fact the facts node states for authority evidence, computed from its bytes without Core's checks: what a
/// forged run states, for a refusal test.
pub fn authority_fact_unchecked(evidence: &[u8]) -> D32 {
    use crate::econ::*;
    use crate::reference::h;
    let at = |a: usize, n: usize| &evidence[a..a + n];
    let key = |a: usize| -> [u8; crate::spx::PK_BYTES] { at(a, crate::spx::PK_BYTES).try_into().expect("a key") };
    let (params, delegation, transition) = (at(2, 125), at(134, 182), at(50_183, 140));
    crate::facts::authority(
        &h(TAG_AUTHORITY_EVIDENCE, &[evidence]),
        &h(TAG_GENESIS, &[params]),
        &h(TAG_DEVID, &[at(100_196, 64), at(100_262, 32)]),
        &h(TAG_TRANSITION, &[transition]),
        &crate::facts::network(crate::facts::NETWORK),
        &key(100_196),
        &key(63),
        &key(180),
        &h(TAG_DELEGATION_SIGN, &[delegation]),
        &h(TAG_TRANSITION_SIGN, &[transition]),
    )
}

/// The fact for authority evidence Core accepts for its own genesis, device and position: `None` when Core refuses.
pub fn authority_fact_of(evidence: &[u8]) -> Option<D32> {
    use crate::econ::*;
    use crate::reference::h;
    if evidence.len() != AUTHORITY_BYTES {
        return None;
    }
    let genesis = h(TAG_GENESIS, &[&evidence[2..127]]);
    let device = h(TAG_DEVID, &[&evidence[100_196..100_260], &evidence[100_262..100_294]]);
    let position = h(TAG_TRANSITION, &[&evidence[50_183..50_323]]);
    let (a, [ds, ts]) = authority(evidence, &genesis, &device, &position).ok()?;
    (a.network == crate::facts::NETWORK).then_some(())?;
    (crate::spx::verifies(&a.root_key, &a.delegation_sign_digest, ds)
        && crate::spx::verifies(&a.delegated_key, &a.transition_sign_digest, ts))
    .then_some(())?;
    Some(crate::facts::authority(
        &a.addr,
        &genesis,
        &device,
        &position,
        &crate::facts::network(&a.network),
        &a.key,
        &a.root_key,
        &a.delegated_key,
        &a.delegation_sign_digest,
        &a.transition_sign_digest,
    ))
}

/// The wallet's ordinary successor evidence, the one layout the fact functions below read by offset: Core's encoding
/// (`DsmSuccessorEvidence`) of a native transfer whose operation carries a 49,856-byte signature and then nothing,
/// or an `OnlineChecked` authority policy (74 bytes), 32 bytes of entropy, no encapsulated part, and the device's
/// SPX256f signature. `SUCCESSOR_BYTES` is the length with no policy; a policy adds its tail.
///
/// The facts node no longer reads this layout: it reads successor evidence as Core does, whatever its layout
/// (`guests/succ_seg.py`, [`crate::successor_seg_program`]; the reference is [`crate::successor_stream`]). These
/// functions stay as a second reading of the one layout, by fixed offsets and by the readers of `crate::econ`,
/// which tests hold the stream's facts equal to.
pub const SUCCESSOR_BYTES: usize = 100_103;
const OP_BYTES: usize = 50_069;
/// Where a transfer's operation holds its recipient device, its amount (the value, eight bytes little-endian; the
/// locked half after it) and its policy commit: Core's `Operation::to_bytes`, each field after its four length bytes.
const OP_TO_DEVICE_AT: usize = 5;
const OP_AMOUNT_AT: usize = 77;
const OP_POLICY_COMMIT_AT: usize = 97;
/// The lengths after the operation's signature the offset readers are written for: none, and an `OnlineChecked`
/// policy's.
pub const SUCCESSOR_TAILS: [usize; 2] = [0, crate::econ::AUTHORITY_TAIL_BYTES];

/// The length after the operation's signature of successor evidence of the ordinary layout, if it has that layout.
pub fn successor_tail(evidence: &[u8]) -> Option<usize> {
    let t = evidence.len().checked_sub(SUCCESSOR_BYTES)?;
    SUCCESSOR_TAILS.contains(&t).then_some(t)
}

/// The three messages, padded, and their lengths before the padding.
fn successor_messages(evidence: &[u8]) -> ([Vec<u8>; 3], [usize; 3]) {
    use crate::econ::*;
    let t = successor_tail(evidence).expect("the evidence length the program is written for");
    let op = &evidence[106..106 + OP_BYTES + t];
    let le = |n: usize| (n as u32).to_le_bytes();
    let entropy = &evidence[50_177 + t..50_209 + t];
    let m = [
        [TAG_OPERATION_DIGEST, &[0], op].concat(),
        [TAG_CHAIN_TIP, &[0], &evidence[2..34], &evidence[36..68], &evidence[70..102], &le(op.len()), op, &le(32), entropy, &[0]].concat(),
        [TAG_SUCCESSOR_EVIDENCE, &[0], evidence].concat(),
    ];
    let lens = [m[0].len(), m[1].len(), m[2].len()];
    let pad = |mut m: Vec<u8>| {
        m.resize(m.len().next_multiple_of(16), 0);
        m
    };
    let [a, b, c] = m;
    ([pad(a), pad(b), pad(c)], lens)
}

/// The fact the facts node states for successor evidence, from its bytes without Core's checks, its device's
/// signature by `key` over `signed`.
pub fn successor_fact_unchecked(evidence: &[u8], key: &[u8; crate::spx::PK_BYTES], signed: &D32) -> D32 {
    use crate::econ::*;
    use crate::reference::h;
    let t = successor_tail(evidence).expect("the evidence length the program is written for");
    let ([digest, tip, _], [nd, nt, _]) = successor_messages(evidence);
    let op = &evidence[106..106 + OP_BYTES + t];
    let unpad = |m: &[u8], n: usize| *blake3::hash(&m[..n]).as_bytes();
    let v = |o: usize| -> D32 { op[o..o + 32].try_into().expect("32 bytes") };
    let amount = u64::from_le_bytes(op[77..85].try_into().expect("8 bytes"));
    let kind = if t == 0 { crate::facts::KIND_TRANSFER } else { crate::facts::KIND_ONLINE_CHECKED };
    crate::facts::successor(
        &h(TAG_SUCCESSOR_EVIDENCE, &[evidence]),
        &unpad(&tip, nt),
        &unpad(&digest, nd),
        key,
        signed,
        &crate::facts::Debit { to_device: v(5), to_genesis: v(41), policy_commit: v(97), amount, kind },
    )
}

/// The fact the facts node states for a credit's own successor evidence, from its bytes without Core's checks: the
/// address, the chain tip, the operation digest, the evidence's embedded parent (its field 2), the device's signature
/// by `key` over `signed`, and of the operation the recipient device, the policy commit and the amount (the value
/// half of its 16 amount bytes) as its bytes hold them.
pub fn credit_successor_fact_unchecked(evidence: &[u8], key: &[u8; crate::spx::PK_BYTES], signed: &D32) -> D32 {
    use crate::econ::*;
    use crate::reference::h;
    let t = successor_tail(evidence).expect("the evidence length the program is written for");
    let ([digest, tip, _], [nd, nt, _]) = successor_messages(evidence);
    let op = &evidence[106..106 + OP_BYTES + t];
    let unpad = |m: &[u8], n: usize| *blake3::hash(&m[..n]).as_bytes();
    let d = |at: usize| -> D32 { op[at..at + 32].try_into().expect("32 bytes") };
    let parent: D32 = evidence[36..68].try_into().expect("32 bytes");
    let amount = u64::from_le_bytes(op[OP_AMOUNT_AT..OP_AMOUNT_AT + 8].try_into().expect("8 bytes"));
    crate::facts::credit_successor(
        &h(TAG_SUCCESSOR_EVIDENCE, &[evidence]),
        &unpad(&tip, nt),
        &unpad(&digest, nd),
        &parent,
        key,
        signed,
        &d(OP_TO_DEVICE_AT),
        &d(OP_POLICY_COMMIT_AT),
        amount,
    )
}

/// The credit's successor fact for the payee's own successor evidence, when Core takes it as a credit's to the
/// register (`genesis`, `device`) whose authority key is `key`: `None` otherwise. Core's
/// `verify_dsm_successor_evidence` holds (the chain tip over its fields, its embedded parent among them, is the C it
/// carries; its operation decodes and is its own encoding; the device's signature in it, by `key`, is over the
/// substrate signing digest of (`genesis`, `device`, C, the operation's digest)), and `semantic_write_set` makes its
/// write set a credit: a transfer whose carried policy is the token's and lets it move, with no authority policy or
/// an `OnlineChecked` one, addressed to `device` itself. The fact names that device, the operation's policy commit
/// and its amount: whether they are the funded source's is the carry's to say (`owed_facts`), as it is
/// `verify_credit_source`'s in Core.
pub fn credit_successor_fact_of(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; crate::spx::PK_BYTES]) -> Option<D32> {
    successor_tail(evidence)?;
    // The reference reads a transfer as a debit's (`crate::econ::successor`) and refuses one addressed to the device
    // it is read for. It reads that device for nothing else but the signing digest, so the evidence is read here for
    // a device that is not `device`, and the role and the signing digest are then taken for `device`.
    let mut another = *device;
    another[0] ^= 1;
    let (s, signature) = crate::econ::successor(evidence, genesis, &another).ok()?;
    (s.to_device == *device).then_some(())?;
    let (parent, c) = crate::econ::successor_pair(evidence).ok()?;
    let signed = crate::econ::substrate_sign_digest(genesis, device, &c, &s.operation_digest);
    crate::spx::verifies(key, &signed, signature).then_some(())?;
    Some(crate::facts::credit_successor(
        &s.addr,
        &c,
        &s.operation_digest,
        &parent,
        key,
        &signed,
        &s.to_device,
        &s.policy_commit,
        s.amount,
    ))
}

/// The fact for successor evidence Core accepts for the register `genesis`, `device` whose authority key is `key`:
/// `None` when Core refuses.
pub fn successor_fact_of(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; crate::spx::PK_BYTES]) -> Option<D32> {
    successor_tail(evidence)?;
    let (s, sig) = crate::econ::successor(evidence, genesis, device).ok()?;
    crate::spx::verifies(key, &s.sign_digest, sig).then_some(())?;
    let d = crate::facts::Debit {
        to_device: s.to_device,
        to_genesis: s.to_genesis,
        policy_commit: s.policy_commit,
        amount: s.amount,
        kind: s.kind,
    };
    Some(crate::facts::successor(&s.addr, &s.c_dsm_plus, &s.operation_digest, key, &s.sign_digest, &d))
}

/// Research build: the ordinary successor evidence of a faucet claim, the one layout the two fact functions below
/// read by offset (the facts node reads any layout, as it does a transfer's): Core's encoding of
/// `FaucetClaim(era_reserve_id(network), generation)`, 32 bytes of entropy, no encapsulated part, and the device's
/// SPX256f signature.
pub const FAUCET_SUCCESSOR_BYTES: usize = 50_077;

/// The fact the facts node states for a faucet claim's successor evidence, from its bytes without Core's checks, its
/// device's signature by `key` over `signed`.
pub fn faucet_successor_fact_unchecked(evidence: &[u8], key: &[u8; crate::spx::PK_BYTES], signed: &D32) -> D32 {
    use crate::econ::*;
    use crate::reference::h;
    let op = &evidence[104..149];
    let generation = u64::from_le_bytes(op[37..45].try_into().expect("8 bytes"));
    let c: D32 = evidence[185..217].try_into().expect("32 bytes");
    crate::facts::faucet_successor(
        &h(TAG_SUCCESSOR_EVIDENCE, &[evidence]),
        &c,
        &h(TAG_OPERATION_DIGEST, &[op]),
        generation,
        key,
        signed,
    )
}

/// The fact for a faucet claim's successor evidence Core accepts for the register whose authority key is `key`:
/// `None` when Core refuses it.
pub fn faucet_successor_fact_of(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; crate::spx::PK_BYTES]) -> Option<D32> {
    if evidence.len() != FAUCET_SUCCESSOR_BYTES {
        return None;
    }
    let (s, sig) = crate::econ::faucet_successor(evidence, genesis, device).ok()?;
    require_reserve(&s)?;
    crate::spx::verifies(key, &s.sign_digest, sig).then_some(())?;
    Some(crate::facts::faucet_successor(&s.addr, &s.c_dsm_plus, &s.operation_digest, s.generation, key, &s.sign_digest))
}

/// The faucet claim names the network's reserve (`verify_credit_source`'s canonical-id rule).
fn require_reserve(s: &crate::econ::FaucetSuccessor) -> Option<()> {
    (s.reserve_id == crate::econ::era_reserve_id(crate::facts::NETWORK)).then_some(())
}

/// Research build: the reserve release a facts node opens: Core's encoding of a faucet claimant's release
/// (`NativeReserveReleaseEnvelope`) of the network's reserve, the payout of ERA, its claimant's directory entry
/// carrying authority evidence of the length the program is written for. Its generation (body field 3) and its
/// recipient position (field 7) are `uint64` fields, which Core's encoding writes as minimal varints of one to ten
/// bytes: the release has a layout for each pair of widths, and the leaf reads every one. A byte after the generation
/// sits `generation_width - 1` bytes later than in the layout of one-byte varints, a byte after the position
/// [`ReleaseLayout::shift`] bytes later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseLayout {
    /// The generation's varint's bytes, 1 to [`VARINT_WIDTH_MAX`].
    pub generation_width: usize,
    /// The recipient position's varint's bytes, 1 to [`VARINT_WIDTH_MAX`].
    pub position_width: usize,
}

/// The bytes of the widest varint of a `uint64`: ten, the last holding the value's bit 63 alone (`prost` refuses a
/// tenth byte above 1, and Core re-encodes what it decodes).
pub const VARINT_WIDTH_MAX: usize = 10;

/// Where the release's generation begins in the envelope, in every layout.
pub const RELEASE_GENERATION_AT: usize = 73;

/// The cells of the release's address message between its two windows ([`ReleaseLayout::cells`]).
pub const RELEASE_CELLS: usize = 6265;

/// Where the recipient position begins in the envelope of a one-byte generation.
const RELEASE_POSITION_AT_NARROWEST: usize = 146;

/// The release's length in the layout of one-byte varints.
const RELEASE_BYTES_NARROWEST: usize = 201_868;

impl ReleaseLayout {
    /// The layout of one-byte varints: a generation and a position from 1 to 127.
    pub const NARROWEST: Self = Self { generation_width: 1, position_width: 1 };
    /// The number of layouts: one for each pair of widths.
    pub const COUNT: usize = VARINT_WIDTH_MAX * VARINT_WIDTH_MAX;
    /// The most bytes a layout moves its last fields by.
    pub const SHIFT_MAX: usize = 2 * (VARINT_WIDTH_MAX - 1);

    /// Every layout, in the order of [`Self::index`].
    pub fn all() -> impl Iterator<Item = Self> {
        (0..Self::COUNT).map(|i| Self { generation_width: i / VARINT_WIDTH_MAX + 1, position_width: i % VARINT_WIDTH_MAX + 1 })
    }

    /// The layout of a release whose generation and position are these values, as Core's encoding writes them.
    pub fn of_values(generation: u64, position: u64) -> Self {
        Self { generation_width: varint64(generation).len(), position_width: varint64(position).len() }
    }

    /// The layout the bytes are in: the widths their generation's and position's continuation bits give (at most
    /// [`VARINT_WIDTH_MAX`] bytes each), when the envelope has that layout's length. Nothing else is checked: whether a
    /// release is in its layout is [`release_fact`]'s to say, and the program's.
    pub fn of(envelope: &[u8]) -> Option<Self> {
        let width = |from: usize| -> Option<usize> {
            envelope.get(from..)?.iter().take(VARINT_WIDTH_MAX).position(|b| b & 0x80 == 0).map(|i| i + 1)
        };
        let narrow = Self { generation_width: width(RELEASE_GENERATION_AT)?, position_width: 1 };
        let layout = Self { position_width: width(narrow.position_at())?, ..narrow };
        (envelope.len() == layout.bytes()).then_some(layout)
    }

    /// Its place among the layouts: the program dispatches on g to this power.
    pub fn index(self) -> usize {
        VARINT_WIDTH_MAX * (self.generation_width - 1) + self.position_width - 1
    }

    /// How many bytes later than in the layout of one-byte varints the fields after the position sit.
    pub fn shift(self) -> usize {
        self.generation_width + self.position_width - 2
    }

    /// The release's length.
    pub fn bytes(self) -> usize {
        RELEASE_BYTES_NARROWEST + self.shift()
    }

    /// Where the recipient position begins in the envelope.
    pub fn position_at(self) -> usize {
        RELEASE_POSITION_AT_NARROWEST + self.generation_width - 1
    }

    /// Where the release's signature begins in the envelope.
    pub fn sig_at(self) -> usize {
        RELEASE_SIG_AT + self.shift()
    }

    /// Where its entry's signature begins in the envelope.
    pub fn entry_sig_at(self) -> usize {
        RELEASE_ENTRY_SIG_AT + self.shift()
    }

    /// The byte windows of the release's address message the facts node takes as bytes: (first byte, length,
    /// stream). The first holds every field before the entry's evidence and the evidence's first 24 bytes; the second
    /// the evidence's last 30 bytes, the two lock keys and the entry signature's header, and ends where that
    /// signature begins.
    pub fn windows(self) -> [(usize, usize, &'static str); 2] {
        let k = self.shift();
        [(0, 1776 + k, "rl_w1"), (102_016 + k, 166, "rl_w2")]
    }

    /// The bytes of that message between the windows, hinted once as cells and read in place by all four hashes:
    /// their first byte, and [`RELEASE_CELLS`] cells from it.
    pub fn cells(self) -> (usize, usize) {
        (1776 + self.shift(), RELEASE_CELLS)
    }

    /// Where the release signature's four header bytes sit in that message: after the entry's signature, before the
    /// release's own. The template fixes all four, and the program hashes them as constants.
    fn head_at(self) -> usize {
        152_038 + self.shift()
    }
}

/// Core's varint of a `uint64` (`prost`'s): seven bits a byte, least significant first, the continuation bit on all
/// but the last.
fn varint64(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

/// The value of the varint `bytes`, read as the program reads it: each byte's low seven bits, least significant
/// first, nothing checked.
fn varint_value(bytes: &[u8]) -> u64 {
    bytes.iter().enumerate().fold(0, |v, (i, &b)| v | u64::from(b & 0x7f) << (7 * i))
}

/// The release's address message in `layout` as Core's encoding fixes it (`None` where it varies).
pub fn release_template(layout: ReleaseLayout) -> Vec<Option<u8>> {
    use crate::econ::*;
    let free = |n: usize| vec![None; n];
    let fixed = |b: &[u8]| b.iter().map(|&x| Some(x)).collect::<Vec<_>>();
    let field = |number: u8, body: Vec<Option<u8>>| -> Vec<Option<u8>> {
        [fixed(&[number << 3 | 2]), fixed(&varint(body.len())), body].concat()
    };
    let int = |number: u8, v: usize| -> Vec<Option<u8>> { [fixed(&[number << 3]), fixed(&varint(v))].concat() };
    // The generation and the recipient position: varints of the layout's widths, read as values.
    let free_int = |number: u8, width: usize| -> Vec<Option<u8>> { [fixed(&[number << 3]), free(width)].concat() };
    let entry_body = [
        field(1, free(32)),
        field(2, free(32)),
        field(3, free(crate::spx::PK_BYTES)),
        field(4, free(32)),
        field(5, free(KYBER_KEY_BYTES)),
        int(6, 1),
        field(7, free(32)),
        field(8, free(AUTHORITY_EVIDENCE_BYTES)),
        field(9, free(LOCK_KEY_BYTES)),
        field(10, free(LOCK_KEY_BYTES)),
    ]
    .concat();
    let entry = [field(1, entry_body), field(2, free(crate::spx::SIG_BYTES))].concat();
    let claimant = [field(1, free(crate::spx::PK_BYTES)), field(2, free(32)), field(3, entry)].concat();
    let body = [
        field(1, fixed(&era_reserve_id(crate::facts::NETWORK))),
        field(2, free(32)),
        free_int(3, layout.generation_width),
        int(4, ERA_FAUCET_PAYOUT as usize),
        field(5, free(32)),
        field(6, free(32)),
        free_int(7, layout.position_width),
        field(8, free(32)),
        field(9, free(32)),
        field(10, claimant),
    ]
    .concat();
    let envelope = [field(1, body), field(2, free(crate::spx::SIG_BYTES))].concat();
    assert_eq!(envelope.len(), layout.bytes(), "the release length of the layout");
    [fixed(TAG_RELEASE), fixed(&[0]), envelope].concat()
}

/// The authority evidence's length the programs are written for (the vector's).
pub const AUTHORITY_EVIDENCE_BYTES: usize = 100_294;

fn release_message(envelope: &[u8]) -> Vec<u8> {
    [crate::econ::TAG_RELEASE, &[0], envelope].concat()
}

/// The two 64-byte keys differ: the first of their four cells that differs, as four bits, and the inverse of the two
/// cells' difference there. Equal keys get the first cell and no inverse (zero): a lie the program refuses.
fn differ(a: &[u8], b: &[u8]) -> (Vec<F128>, F128) {
    let zero = F128::from(0u128);
    let (j, inv) = match (0..4).find(|&j| a[16 * j..16 * j + 16] != b[16 * j..16 * j + 16]) {
        Some(j) => (j, (cell(&a[16 * j..16 * j + 16]) + cell(&b[16 * j..16 * j + 16])).inv()),
        None => (0, zero),
    };
    let bits = (0..4).map(|k| F128::from(u128::from(k == j))).collect();
    (bits, inv)
}

/// What the release's head and leaf pop together ([`release_head_hints`], then [`release_leaf_hints`]): the two in one
/// program (`fx_release`, the review's harness), in the layout the bytes are in.
///
/// # Panics
///
/// If the bytes are in no layout of the leaf's ([`ReleaseLayout::of`]).
pub fn release_hints(envelope: &[u8]) -> Witness {
    release_hints_as(envelope, ReleaseLayout::of(envelope).expect("a release in one of the leaf's layouts"))
}

/// [`release_hints`] laid out as `layout`, whatever its bytes say: the honest hints in the release's own layout, a lie
/// in any other, which the program refuses.
///
/// # Panics
///
/// If the release is not `layout`'s length.
pub fn release_hints_as(envelope: &[u8], layout: ReleaseLayout) -> Witness {
    let mut s = release_streams(envelope, layout);
    release_leaf_streams(envelope, layout, &mut s);
    s.witness()
}

/// What the release's head pops (`fx_release_head`, mark 9): every hint but the release's signature's parts.
///
/// # Panics
///
/// If the bytes are in no layout of the leaf's ([`ReleaseLayout::of`]).
pub fn release_head_hints(envelope: &[u8]) -> Witness {
    let layout = ReleaseLayout::of(envelope).expect("a release in one of the leaf's layouts");
    release_streams(envelope, layout).witness()
}

/// What the release leaf pops over its head (`fx_release_tail`): the release's signature's parts.
///
/// # Panics
///
/// If the bytes are in no layout of the leaf's ([`ReleaseLayout::of`]).
pub fn release_leaf_hints(envelope: &[u8]) -> Witness {
    let layout = ReleaseLayout::of(envelope).expect("a release in one of the leaf's layouts");
    let mut s = Streams::default();
    release_leaf_streams(envelope, layout, &mut s);
    s.witness()
}

fn release_leaf_streams(envelope: &[u8], layout: ReleaseLayout, s: &mut Streams) {
    let k = layout.shift();
    let key: [u8; crate::spx::PK_BYTES] = envelope[221 + k..285 + k].try_into().expect("the key");
    let (rs, _) = release_signed(envelope, layout);
    s.spx(&key, &rs, at_sig(envelope, layout.sig_at()));
}

fn release_streams(envelope: &[u8], layout: ReleaseLayout) -> Streams {
    assert_eq!(envelope.len(), layout.bytes(), "the release length of the layout");
    let k = layout.shift();
    let m = release_message(envelope);
    let mut s = Streams::default();
    s.one("rl_layout", gp(layout.index() as u64));
    for (at, n, name) in layout.windows() {
        s.push(name, m[at..at + n].iter().map(|&b| gp(u64::from(b))).collect());
    }
    let (at, n) = layout.cells();
    s.push("rl_cells", m[at..at + 16 * n].chunks(16).map(cell).collect());
    // The last byte of the generation and of the position is not zero (Core's decoding refuses a zero written out,
    // and a longer varint ending in zero is not minimal): each one's inverse; none (zero) for a zero, a lie the
    // program refuses.
    let inv = |b: u8| if b == 0 { F128::from(0u128) } else { F128::from(u128::from(b)).inv() };
    let last = |at: usize, width: usize| envelope[at + width - 1];
    s.push(
        "rl_nz",
        vec![inv(last(RELEASE_GENERATION_AT, layout.generation_width)), inv(last(layout.position_at(), layout.position_width))],
    );
    // The keys of the entry: the AK, the first-inbox lock, the cell lock; Core's three distinct.
    let (ak, inbox, lock) = (&envelope[397 + k..461 + k], &envelope[102_018 + k..102_082 + k], &envelope[102_084 + k..102_148 + k]);
    for (a, b) in [(inbox, ak), (lock, ak), (lock, inbox)] {
        let (bits, inv) = differ(a, b);
        s.push("rl_sel", bits);
        s.push("rl_inv", vec![inv]);
    }
    // The claimant's key signed the entry's body: the head checks it, and the body's signing digest reads the entry's
    // signature from the cells that check wrote. The release's signature's first two cells, whose bytes the head
    // hashes in the header's block; the leaf verifies the signature and that it begins with them.
    let key: [u8; crate::spx::PK_BYTES] = envelope[221 + k..285 + k].try_into().expect("the key");
    let (_, es) = release_signed(envelope, layout);
    s.spx(&key, &es, at_sig(envelope, layout.entry_sig_at()));
    let sr = at_sig(envelope, layout.sig_at());
    s.push("rl_sr", vec![cell(&sr[..16]), cell(&sr[16..32])]);
    s
}

/// Where the release head cuts the release's address message: the chunk the header's block is in, and how many of
/// its blocks the head hashes (through that block). Every byte after the cut is the release's signature's.
pub const RELEASE_CUT_CHUNK: usize = 148;
pub const RELEASE_CUT_BLOCKS: usize = 8;

/// The BLAKE3 chaining value of chunk `c` of `m` (not the root: `m` is longer than a chunk), or after its first
/// `blocks` blocks.
fn chunk_cv(m: &[u8], c: usize, blocks: usize) -> [u32; 8] {
    use crate::bundle_stream::{CHUNK_END, CHUNK_START, IV, compress};
    let chunk = &m[1024 * c..m.len().min(1024 * (c + 1))];
    let n = chunk.len().div_ceil(64);
    let mut cv = IV;
    for (b, block) in chunk.chunks(64).enumerate().take(blocks) {
        let mut buf = [0u8; 64];
        buf[..block.len()].copy_from_slice(block);
        let flags = if b == 0 { CHUNK_START } else { 0 } | if b + 1 == n { CHUNK_END } else { 0 };
        cv = compress(&cv, &buf, c as u64, block.len() as u32, flags);
    }
    cv
}

/// The BLAKE3 subtree (not the root) over the chaining values of chunks `from .. from + n` of `m`, n a power of two.
fn subtree_cv(m: &[u8], from: usize, n: usize) -> [u32; 8] {
    use crate::bundle_stream::{IV, PARENT, compress, cv_bytes};
    if n == 1 {
        return chunk_cv(m, from, 16);
    }
    let (l, r) = (subtree_cv(m, from, n / 2), subtree_cv(m, from + n / 2, n / 2));
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(&cv_bytes(&l));
    block[32..].copy_from_slice(&cv_bytes(&r));
    compress(&IV, &block, 0, 64, PARENT)
}

/// The statement of the release's head (mark 9, `fx_release_head`) as its eighteen digests in the slot's order: the
/// release signature's first 32 bytes; F_rel's cells 4 .. 27 (the parent root, the generation and the position as
/// two cells, the recipient's genesis and device, its operation digest, the set, the key, the entry's evidence address
/// and authority position, the two signing digests); the address message's chaining values at the cut (chunks
/// 0 .. 127, 128 .. 143 and 144 .. 147, and chunk 148 after its block 7); g to the layout's shift.
///
/// # Panics
///
/// If the bytes are in no layout of the leaf's ([`ReleaseLayout::of`]).
pub fn release_head_digests(envelope: &[u8]) -> [D32; 18] {
    use crate::bundle_stream::cv_bytes;
    use crate::econ::*;
    use crate::reference::h;
    let layout = ReleaseLayout::of(envelope).expect("a release in one of the leaf's layouts");
    let (j, k) = (layout.generation_width - 1, layout.shift());
    let d = |at: usize| -> D32 { envelope[at..at + 32].try_into().expect("32 bytes") };
    let (sign_digest, entry_sign_digest) = release_signed(envelope, layout);
    let value = |at: usize, width: usize| varint_value(&envelope[at..at + width]);
    let mut values = [0u8; 32];
    values[..8].copy_from_slice(&value(RELEASE_GENERATION_AT, layout.generation_width).to_le_bytes());
    values[16..24].copy_from_slice(&value(layout.position_at(), layout.position_width).to_le_bytes());
    let m = release_message(envelope);
    let mut shift = [0u8; 32];
    shift[..16].copy_from_slice(&cell_bytes(gp(k as u64)));
    let c = RELEASE_CUT_CHUNK;
    [
        d(layout.sig_at()),
        d(40),
        values,
        d(79 + j),
        d(113 + j),
        d(149 + k),
        d(183 + k),
        d(221 + k),
        d(253 + k),
        h(TAG_AUTHORITY_EVIDENCE, &[&envelope[1722 + k..1722 + k + AUTHORITY_EVIDENCE_BYTES]]),
        d(1686 + k),
        sign_digest,
        entry_sign_digest,
        cv_bytes(&subtree_cv(&m, 0, 128)),
        cv_bytes(&subtree_cv(&m, 128, 16)),
        cv_bytes(&subtree_cv(&m, 144, 4)),
        cv_bytes(&chunk_cv(&m, c, RELEASE_CUT_BLOCKS)),
        shift,
    ]
}

/// What a release's two signatures sign: its body, and its entry's body.
fn release_signed(envelope: &[u8], layout: ReleaseLayout) -> (D32, D32) {
    use crate::econ::*;
    use crate::reference::h;
    let k = layout.shift();
    (h(TAG_RELEASE_SIGN, &[&envelope[4..152_008 + k]]), h(TAG_DIRECTORY_ENTRY, &[&envelope[327 + k..102_148 + k]]))
}

/// The fact the facts node states for a release, from its bytes without Core's checks, in the layout its bytes are
/// in.
///
/// # Panics
///
/// If the bytes are in no layout of the leaf's ([`ReleaseLayout::of`]).
pub fn release_fact_unchecked(envelope: &[u8]) -> D32 {
    use crate::econ::*;
    use crate::reference::h;
    let layout = ReleaseLayout::of(envelope).expect("a release in one of the leaf's layouts");
    let (j, k) = (layout.generation_width - 1, layout.shift());
    let d = |at: usize| -> D32 { envelope[at..at + 32].try_into().expect("32 bytes") };
    let key: [u8; crate::spx::PK_BYTES] = envelope[221 + k..285 + k].try_into().expect("the key");
    let (sign_digest, entry_sign_digest) = release_signed(envelope, layout);
    let value = |at: usize, width: usize| varint_value(&envelope[at..at + width]);
    crate::facts::release(&crate::facts::Release {
        addr: immutable_addr(TAG_RELEASE, envelope),
        parent_root: d(40),
        generation: value(RELEASE_GENERATION_AT, layout.generation_width),
        position: value(layout.position_at(), layout.position_width),
        genesis: d(79 + j),
        device: d(113 + j),
        operation_digest: d(149 + k),
        storage_set_id: d(183 + k),
        key,
        entry_evidence_addr: h(TAG_AUTHORITY_EVIDENCE, &[&envelope[1722 + k..1722 + k + AUTHORITY_EVIDENCE_BYTES]]),
        entry_authority_position: d(1686 + k),
        sign_digest,
        entry_sign_digest,
    })
}

/// Why a release has no fact ([`release_fact`]): each check its own reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseRefused {
    /// Core's decoding refuses it (`econ::release`).
    NotARelease,
    /// It releases from another reserve than the network's era reserve.
    NotTheEra,
    /// Core's `release_entitled` refuses it, for the reason given.
    NotEntitled(&'static str),
    /// It is in no layout of the release leaf's: its generation or position is zero, or its bytes there are not
    /// Core's varint of the value it decodes to, or its length is not the layout's, or its entry's evidence is of
    /// another length.
    NotTheLayout,
    /// The release's signature, or its entry's, does not verify.
    SignatureInvalid,
}

/// The fact for a release of the network's reserve in a layout of the program's, every check of Core's that is not
/// about the state it succeeds (`release_entitled`), its two signatures included, but the entry's authority (owed as
/// its fact); refused when Core refuses it or it is in no layout of the program's, with the reason. Which state it
/// succeeds is the reserve step's (`crate::reserve::reserve_step`), from the parent root, generation and set the
/// fact names.
pub fn release_fact(envelope: &[u8]) -> Result<D32, ReleaseRefused> {
    use crate::econ::*;
    let (r, parts) = release(envelope).map_err(|_| ReleaseRefused::NotARelease)?;
    if r.reserve_id != era_reserve_id(crate::facts::NETWORK) {
        return Err(ReleaseRefused::NotTheEra);
    }
    release_entitled(&r).map_err(|e| ReleaseRefused::NotEntitled(e.0))?;
    // The layout Core's encoding gives the two values: the bytes at the generation and at the position are exactly
    // their varints (so each width and value is the bytes', minimal, below 2^64), and nothing else moves.
    let layout = ReleaseLayout::of_values(r.generation, r.recipient_position);
    let varint_at = |at: usize, v: u64| envelope[at..].starts_with(&varint64(v));
    if !(r.generation != 0
        && r.recipient_position != 0
        && envelope.len() == layout.bytes()
        && varint_at(RELEASE_GENERATION_AT, r.generation)
        && varint_at(layout.position_at(), r.recipient_position)
        && parts.entry_evidence.len() == AUTHORITY_EVIDENCE_BYTES)
    {
        return Err(ReleaseRefused::NotTheLayout);
    }
    if !(crate::spx::verifies(&r.claimant_key, &r.sign_digest, parts.signature)
        && crate::spx::verifies(&r.entry.key, &r.entry.sign_digest, parts.entry_signature))
    {
        return Err(ReleaseRefused::SignatureInvalid);
    }
    Ok(crate::facts::release(&crate::facts::Release {
        addr: r.addr,
        parent_root: r.parent_root,
        generation: r.generation,
        position: r.recipient_position,
        genesis: r.recipient_genesis,
        device: r.recipient_device,
        operation_digest: r.recipient_operation_digest,
        storage_set_id: r.storage_set_id,
        key: r.claimant_key,
        entry_evidence_addr: crate::reference::h(TAG_AUTHORITY_EVIDENCE, &[parts.entry_evidence]),
        entry_authority_position: r.entry.authority_position,
        sign_digest: r.sign_digest,
        entry_sign_digest: r.entry.sign_digest,
    }))
}

/// [`release_fact`], its reason dropped: `None` when the release has no fact.
pub fn release_fact_of(envelope: &[u8]) -> Option<D32> {
    release_fact(envelope).ok()
}

/// The release leaf's constants: where its fields sit, what Core's encoding fixes in each layout, and the places in
/// every layout's four messages the program is written for, asserted here for every layout.
fn release_placeholders() -> BTreeMap<String, String> {
    let mut p = BTreeMap::new();
    let pre = crate::econ::TAG_RELEASE.len() + 1;
    let sig = crate::spx::SIG_BYTES;
    let narrow = ReleaseLayout::NARROWEST;
    // In the address message: the generation's first byte, the position's in the narrowest layout, and where the
    // fields after the position begin in a layout (its tail).
    let gen_at = pre + RELEASE_GENERATION_AT;
    let pos_at = pre + RELEASE_POSITION_AT_NARROWEST;
    let tail = |l: ReleaseLayout| pre + l.position_at() + l.position_width;
    // The 64-byte block in which the entry's signature ends and the release's begins: its end.
    let head_block_end = 64 * (narrow.head_at() / 64 + 1);
    let templates: Vec<(ReleaseLayout, Vec<Option<u8>>)> = ReleaseLayout::all().map(|l| (l, release_template(l))).collect();
    // A message's chunk boundaries at its sources, and its chunks: the program's small buffers and the chunks each
    // hash reads in place are the narrowest layout's in every layout.
    let chunks = |ln: usize, srcs: &[(usize, usize)]| -> Vec<usize> {
        let mut v: Vec<usize> = srcs.iter().flat_map(|&(a, n)| [(a + 1023) / 1024, (a + 16 * n) / 1024]).collect();
        v.push(ln.div_ceil(1024));
        v
    };
    let shapes = |l: ReleaseLayout, ln: usize| -> [Vec<usize>; 2] {
        let (cells_at, cells) = l.cells();
        let (entry_sig, release_sig) = (pre + l.entry_sig_at(), pre + l.sig_at());
        let body_len = l.head_at() + 1;
        assert_eq!(entry_sig + sig + 1, body_len, "the entry's signature ends the body's message");
        [
            chunks(ln, &[(cells_at, cells), (entry_sig, sig / 16), (release_sig, sig / 16)]),
            chunks(body_len, &[(cells_at + 1, cells), (entry_sig + 1, sig / 16)]),
        ]
    };
    let narrow_shapes = shapes(narrow, templates[0].1.len());
    for (l, t) in &templates {
        let k = l.shift();
        let [(w1, n1, _), (w2, n2, _)] = l.windows();
        let (cells_at, cells) = l.cells();
        let (entry_sig, release_sig) = (pre + l.entry_sig_at(), pre + l.sig_at());
        assert_eq!((w1, n1), (0, cells_at), "the cells follow the first window");
        assert_eq!(cells_at + 16 * cells, w2, "the second window follows the cells");
        assert_eq!(w2 + n2, entry_sig, "the entry's signature follows the second window");
        assert_eq!(entry_sig + sig, l.head_at(), "the header follows the entry's signature");
        assert_eq!(l.head_at() + 4, release_sig, "the release's signature follows its header");
        assert_eq!(release_sig + sig, t.len(), "and ends the message");
        assert_eq!(pre + l.position_at(), gen_at + l.generation_width + (pos_at - gen_at - 1), "the position after the fields between");
        assert_eq!(tail(*l), tail(narrow) + k, "the tail moves by the shift");
        assert!(t[gen_at..gen_at + l.generation_width].iter().all(Option::is_none), "the generation is free");
        assert!(t[pre + l.position_at()..tail(*l)].iter().all(Option::is_none), "the position is free");
        assert_eq!(shapes(*l, t.len()), narrow_shapes, "the chunks of the address and of the body's message");
        assert_eq!(l.head_at() / 64, head_block_end / 64 - 1, "the entry's signature ends in the header's block");
        assert_eq!(release_sig / 64, head_block_end / 64 - 1, "the release's signature begins in it");
        assert!(head_block_end - release_sig <= 32, "its bytes there are in the release signature's first two cells");
        assert_eq!(
            (head_block_end / 1024, head_block_end % 1024 / 64),
            (RELEASE_CUT_CHUNK, RELEASE_CUT_BLOCKS),
            "the head cuts the address after the header's block"
        );
        assert_eq!(
            (pre + l.entry_sig_at() + sig) / 1024,
            RELEASE_CUT_CHUNK,
            "the cut chunk is the one the entry's signature ends in"
        );
        assert_eq!(t.len().div_ceil(1024), 198, "the address's message has 198 chunks");
    }
    // The fixed bytes of every layout's message from the position's tail on to the cells, and of the second window,
    // and the header: the same in every layout, read from the tail and from the window.
    let fixed_from = |t: &[Option<u8>], at: usize, n: usize| -> Vec<(usize, u8)> {
        (0..n).filter_map(|i| t[at + i].map(|b| (i, b))).collect()
    };
    let narrow_t = &templates[0].1;
    let w1 = fixed_from(narrow_t, tail(narrow), narrow.cells().0 - tail(narrow));
    let w2 = fixed_from(narrow_t, narrow.windows()[1].0, narrow.windows()[1].1);
    let head = fixed_from(narrow_t, narrow.head_at(), 4);
    assert_eq!(head.len(), 4, "the template fixes the header");
    for (l, t) in &templates {
        assert_eq!(fixed_from(t, tail(*l), l.cells().0 - tail(*l)), w1, "the first window from the tail");
        assert_eq!(fixed_from(t, l.windows()[1].0, l.windows()[1].1), w2, "the second window");
        assert_eq!(fixed_from(t, l.head_at(), 4), head, "the header");
    }
    // The fixed bytes before the tail: those before the generation that every layout fixes alike, once; the rest
    // for each layout (the fields between the two varints, the body's length), in the order of the layouts.
    let common: Vec<(usize, u8)> = (0..gen_at)
        .filter_map(|q| {
            let b = narrow_t[q]?;
            templates.iter().all(|(_, t)| t[q] == Some(b)).then_some((q, b))
        })
        .collect();
    let (mut at, mut is, mut off) = (Vec::new(), Vec::new(), vec![0usize]);
    for (l, t) in &templates {
        for (q, b) in fixed_from(t, 0, tail(*l)) {
            if !common.iter().any(|&(c, _)| c == q) {
                at.push(q);
                is.push(b);
            }
        }
        off.push(at.len());
    }
    let pairs = |v: &[(usize, u8)]| -> (String, String) { (list(v.iter().map(|x| x.0)), list(v.iter().map(|x| x.1))) };
    for (name, v) in [("W1", &w1), ("W2", &w2), ("H0", &common)] {
        let (a, b) = pairs(v);
        p.insert(format!("RL_{name}_AT_PLACEHOLDER"), a);
        p.insert(format!("RL_{name}_IS_PLACEHOLDER"), b);
    }
    p.insert("RL_HL_AT_PLACEHOLDER".to_string(), list(at));
    p.insert("RL_HL_IS_PLACEHOLDER".to_string(), list(is));
    p.insert("RL_HL_OFF_PLACEHOLDER".to_string(), list(off));
    p.insert("RL_HEAD_PLACEHOLDER".to_string(), list(head.iter().map(|x| x.1)));
    for (k, v) in [
        ("RL_GEN_AT", gen_at),
        ("RL_POS_AT", pos_at),
        ("RL_CELLS_AT", narrow.cells().0),
        ("RL_HEAD_END", head_block_end),
        ("RL_WMAX", VARINT_WIDTH_MAX),
        ("RL_LAYOUTS", ReleaseLayout::COUNT),
        ("RL_SHIFTS", ReleaseLayout::SHIFT_MAX + 1),
        ("RL_CUT_C", RELEASE_CUT_CHUNK),
        ("RL_CUT_B", RELEASE_CUT_BLOCKS),
    ] {
        p.insert(format!("{k}_PLACEHOLDER"), v.to_string());
    }
    p
}

pub fn placeholders() -> BTreeMap<String, String> {
    let mut p = fact::placeholders(NAMESPACE, MEMBER_LEN);
    p.extend(crate::history::placeholders(crate::history::Kind::Fixed));
    p.extend(crate::successor_seg_program::own_placeholders());
    p.extend(crate::authority_seg_program::placeholders());
    p.extend(crate::release_seg_program::placeholders());
    // Where the programs read each signature: its offset in the message each holds (the tag, a zero byte, then the
    // evidence; the merge's claim copy puts the claim at byte 106).
    let prefix = |tag: &[u8]| tag.len() + 1;
    for (k, v) in [
        ("AU_SIG1_AT", prefix(crate::econ::TAG_AUTHORITY_EVIDENCE) + AUTHORITY_SIG_AT[0]),
        ("AU_SIG2_AT", prefix(crate::econ::TAG_AUTHORITY_EVIDENCE) + AUTHORITY_SIG_AT[1]),
        ("RL_SIG_AT", prefix(crate::econ::TAG_RELEASE) + RELEASE_SIG_AT),
        ("RL_ESIG_AT", prefix(crate::econ::TAG_RELEASE) + RELEASE_ENTRY_SIG_AT),
        ("EF_S1_AT", 106 + CLAIM_SIG_AT),
    ] {
        p.insert(format!("{k}_PLACEHOLDER"), v.to_string());
    }
    p.extend(release_placeholders());
    {
        use crate::econ::*;
        p.insert("RL_TAG_B_PLACEHOLDER".to_string(), list(tagged(TAG_RELEASE_SIGN)));
        p.insert("RL_TAG_C_PLACEHOLDER".to_string(), list(tagged(TAG_DIRECTORY_ENTRY)));
        p.insert("RL_TAG_D_PLACEHOLDER".to_string(), list(tagged(TAG_AUTHORITY_EVIDENCE)));
        p.insert("RL_TAG_OUT_PLACEHOLDER".to_string(), list([TAG_STORAGE_OBJECT, &[0], TAG_RELEASE].concat()));
    }
    p.extend(crate::reserve::placeholders());
    let template = authority_template();
    for ((at, n), name) in AUTHORITY_REGIONS.into_iter().zip(["A", "B", "C"]) {
        let fixed: Vec<(usize, u8)> =
            (0..n).filter_map(|i| template[at + i].map(|b| (i, b))).collect();
        p.insert(format!("AU_{name}_AT_PLACEHOLDER"), list(fixed.iter().map(|(i, _)| *i)));
        p.insert(format!("AU_{name}_IS_PLACEHOLDER"), list(fixed.iter().map(|(_, b)| *b)));
    }
    for (k, tag) in [
        ("AU_TAG_GEN", crate::econ::TAG_GENESIS),
        ("AU_TAG_DLG", crate::econ::TAG_DELEGATION),
        ("AU_TAG_DLGS", crate::econ::TAG_DELEGATION_SIGN),
        ("AU_TAG_TRN", crate::econ::TAG_TRANSITION),
        ("AU_TAG_TRNS", crate::econ::TAG_TRANSITION_SIGN),
        ("AU_TAG_DEVID", crate::econ::TAG_DEVID),
        ("AU_TAG_LEAF", crate::econ::TAG_DEV_LEAF),
    ] {
        p.insert(format!("{k}_PLACEHOLDER"), list(tagged(tag)));
    }
    for (k, v) in [
        ("EF_TAG_ENTRY_PLACEHOLDER", list(tagged(crate::econ::TAG_CELL_ENTRY))),
        ("EF_TAG_ROOT_KEY_PLACEHOLDER", list(tagged(TAG_ROOT_KEY))),
        ("EF_TAG_DEVID_PLACEHOLDER", list(tagged(TAG_DEVID))),
        ("EF_TAG_SIGN_PLACEHOLDER", list(tagged(crate::econ::TAG_ROOT_CLAIM_SIGN))),
    ] {
        p.insert(k.to_string(), v);
    }
    let [l0, l1] = cells(&crate::facts::empty());
    let [a0, a1] = cells(&crate::reference::h(crate::facts::TAG_AUTHORITY, &[]));
    let [u0, u1] = cells(&crate::reference::h(crate::facts::TAG_SUCCESSOR, &[]));
    let [f0, f1] = cells(&crate::reference::h(crate::facts::TAG_FAUCET_SUCCESSOR, &[]));
    let [r0, r1] = cells(&crate::reference::h(crate::facts::TAG_RELEASE_FACT, &[]));
    let [n0, n1] = cells(&crate::facts::network(crate::facts::NETWORK));
    let [ap0, ap1] = cells(&crate::econ::activation_parent());
    let [cs0, cs1] = cells(&crate::reference::h(crate::facts::TAG_CREDIT_SUCCESSOR, &[]));
    let [so0, so1] = cells(&crate::reference::h(crate::credit_facts::TAG_SOURCE_FACT, &[]));
    let [cr0, cr1] = cells(&crate::reference::h(crate::facts::TAG_CREATE_SUCCESSOR, &[]));
    let [po0, po1] = cells(&crate::reference::h(crate::facts::TAG_POLICY_FACT, &[]));
    let [sf0, sf1] = cells(&crate::reference::h(crate::facts::TAG_SOFI_SUCCESSOR, &[]));
    p.insert("EF_TAG_SOFI_PLACEHOLDER".to_string(), list(tagged(crate::econ_sofi_program::TAG_SOFI_STATEMENT)));
    p.insert(
        "EF_TAG_CREATE_PLACEHOLDER".to_string(),
        list(tagged(crate::econ_create_program::TAG_CREATE_STATEMENT)),
    );
    p.insert("EF_TAG_CREDIT_PLACEHOLDER".to_string(), list(tagged(crate::econ_program::TAG_CREDIT_STATEMENT)));
    p.insert("EF_TAG_DEBIT_PLACEHOLDER".to_string(), list(tagged(crate::econ_program::TAG_DEBIT_STATEMENT)));
    p.insert("EF_TAG_FAUCET_PLACEHOLDER".to_string(), list(tagged(crate::econ_program::TAG_FAUCET_STATEMENT)));
    for (k, v) in [
        ("FX_L0_0", l0),
        ("FX_L0_1", l1),
        ("FX_KAUTH0", a0),
        ("FX_KAUTH1", a1),
        ("FX_KSUCC0", u0),
        ("FX_KSUCC1", u1),
        ("FX_KFSUCC0", f0),
        ("FX_KFSUCC1", f1),
        ("FX_KREL0", r0),
        ("FX_KREL1", r1),
        ("FX_NET0", n0),
        ("FX_NET1", n1),
        ("EF_ACT_PARENT0", ap0),
        ("EF_ACT_PARENT1", ap1),
        ("FX_KCSUCC0", cs0),
        ("FX_KCSUCC1", cs1),
        ("FX_KSRC0", so0),
        ("FX_KSRC1", so1),
        ("FX_KCREATE0", cr0),
        ("FX_KCREATE1", cr1),
        ("FX_KPOLICY0", po0),
        ("FX_KPOLICY1", po1),
        ("FX_KSOFI0", sf0),
        ("FX_KSOFI1", sf1),
    ] {
        p.insert(format!("{k}_PLACEHOLDER"), crate::program::literal(v));
    }
    for (k, v) in crate::spx::placeholders() {
        p.entry(k).or_insert(v);
    }
    p
}

pub fn program() -> Program {
    let ast = zkdsl_compiler::parse_with_replacements(&source(), &placeholders()).expect("the finality program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// The position as the node's statement holds it: its sixteen hex digits, the k-th times g^(4k).
pub fn position_cell(position: u64) -> F128 {
    (0..16).fold(F128::new(0, 0), |acc, k| {
        acc + F128::from(u128::from((position >> (4 * k)) & 15)) * gp(4 * k)
    })
}

/// A slot's cells: the mark, the position, then the eighteen digests in the node's order (network, genesis, device,
/// root before, root, claim before, proof before, operation, witness, anchors, manifest, authority, parent, proof,
/// claim, owed, history, keys).
pub fn slot(mark: u8, position: u64, digests: &[D32; 18]) -> Slot {
    let mut out = [F128::new(0, 0); SLOT_CELLS];
    out[0] = F128::from(u128::from(mark));
    out[1] = position_cell(position);
    for (i, d) in digests.iter().enumerate() {
        out[2 + 2 * i..4 + 2 * i].copy_from_slice(&cells(d));
    }
    out
}

fn cell_bytes(c: F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

pub fn digest_at(s: &Slot, at: usize) -> D32 {
    [cell_bytes(s[at]), cell_bytes(s[at + 1])].concat().try_into().expect("32 bytes")
}

/// The history entry the merge writes for a step slot and the claim registered for it: the step's register, its
/// position (the claim's), the claim's entry digest and the step's root after.
pub fn history_entry(step: &Slot, claim: &Claim) -> crate::history::Entry {
    crate::history::Entry {
        network: digest_at(step, 2),
        genesis: digest_at(step, 4),
        device: digest_at(step, 6),
        position: claim.position,
        claim: claim.entry_digest,
        root: digest_at(step, 10),
    }
}

/// The carry's history root: the step's entry written into leaf q by `siblings`, the siblings of leaf q under the
/// step's history root before (32 below 2^32, 64 from 2^32 on: `crate::history::height`). The program checks the leaf was empty under that root; this does not.
pub fn carry_history(step: &Slot, claim: &Claim, siblings: &[D32]) -> D32 {
    crate::history::fold(crate::history::leaf(&history_entry(step, claim)), claim.position, siblings)
}

/// The carry the merge makes of a step slot whose statement digest is `step_digest`, with the claim registered for
/// it: kind 3, the step's fields, the step's terms (cells 20-21), the step's digest as its proof, the claim id, owing
/// nothing (its one proof closes the facts), the history root with this position written, and cells 36-37 zero.
pub fn carry(step: &Slot, step_digest: &D32, owed: &Owed, claim: &Claim, siblings: &[D32]) -> Slot {
    let mut out = *step;
    out[0] = F128::from(3u128);
    // The step's terms (its owed statement, which the merge opens), for a payee to open from the carry.
    out[20..22].copy_from_slice(&step[32..34]);
    out[24..26].copy_from_slice(&cells(&authority_fact(step, owed, claim)));
    out[28..30].copy_from_slice(&cells(step_digest));
    out[30..32].copy_from_slice(&cells(&claim.entry_digest));
    out[32..34].copy_from_slice(&[F128::from(0u128); 2]);
    out[34..36].copy_from_slice(&cells(&carry_history(step, claim, siblings)));
    // Cells 36-37: unused (zero) since the carry holds no EK keys.
    out[36..38].copy_from_slice(&[F128::from(0u128); 2]);
    out
}

/// The standalone program's statement: BLAKE3 of the carry's 38 cells.
pub fn statement(carry: &Slot) -> [F128; 2] {
    let bytes: Vec<u8> = carry.iter().flat_map(|c| cell_bytes(*c)).collect();
    cells(blake3::hash(&bytes).as_bytes())
}

/// Research build: BLAKE3 of a slot's 38 cells (`statement`'s digest as bytes): a payment's one proof names its step's
/// statement digest, there being no step proof, as its carry's proof (`ec_payment`).
pub fn slot_digest(slot: &Slot) -> D32 {
    let bytes: Vec<u8> = slot.iter().flat_map(|c| cell_bytes(*c)).collect();
    *blake3::hash(&bytes).as_bytes()
}

/// The streams the program pops, each in the order it pops them.
#[derive(Default)]
struct Streams(BTreeMap<&'static str, Vec<Vec<F128>>>);

impl Streams {
    fn push(&mut self, name: &'static str, entry: Vec<F128>) {
        self.0.entry(name).or_default().push(entry);
    }
    fn one(&mut self, name: &'static str, v: F128) {
        self.push(name, vec![v]);
    }
    fn witness(self) -> Witness {
        self.0.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
    }
    /// The SPX256f check's streams for a signature verified where its bytes are: its key and message are the
    /// program's own cells, so only the signature's parts are popped.
    fn spx(&mut self, pk: &[u8; crate::spx::PK_BYTES], m: &D32, sig: &[u8]) {
        for (name, entries) in crate::spx::hints(pk, m, sig).0 {
            let name = match name.as_str() {
                "sx_r" => "sx_r",
                "sx_fors_sk" => "sx_fors_sk",
                "sx_kids" => "sx_kids",
                "sx_wots" => "sx_wots",
                _ => continue,
            };
            for e in entries {
                self.push(name, e);
            }
        }
    }
}

/// The hints for merging `step` (statement digest `step_digest`) with the claim registered for it, and the carry's
/// statement. The standalone merge takes a faucet claim's, a credit's, a creation's or a SoFi step's slot; a debit's
/// owed values are the payment node's (its hints are these streams, merged in pay mode).
///
/// `siblings` are the siblings of leaf q in the register's history before (`crate::history::Fixed::siblings`: 32
/// below 2^32, 64 from 2^32 on).
/// Without them the merge has no witness and fails.
pub fn hints(claim: &[u8], step: &Slot, step_digest: &D32, owed: &Owed, siblings: &[D32]) -> (Witness, [F128; 2]) {
    let (decoded, _) = crate::econ::claim(claim).expect("a single-root claim");
    (
        witness(claim, step, step_digest, owed, siblings),
        statement(&carry(step, step_digest, owed, &decoded, siblings)),
    )
}

/// The chaining values of the claim id's chunks that lie wholly in the claim's signature S1 (`guests/econ_final.py`,
/// ef_carry_of, `ef_s1cv`), as the aligned subtrees of BLAKE3's tree over them: chunk 1, chunks 2-3, 4-7, 8-15, 16-31
/// and 32-47, chunk 48. The id I is the entry tag and the claim, 50,195 bytes; S1 runs from its byte 339 to its end.
fn s1_subtrees(claim: &[u8]) -> Vec<F128> {
    let mut id = tagged(crate::econ::TAG_CELL_ENTRY);
    id.extend_from_slice(claim);
    assert_eq!(id.len(), 50_195, "the claim id's length the program is written for");
    assert!(id.len() - claim.len() + CLAIM_SIG_AT <= 1024, "S1 begins in chunk 0");
    [(1usize, 1usize), (2, 2), (4, 4), (8, 8), (16, 16), (32, 16), (48, 1)]
        .into_iter()
        .flat_map(|(c, n)| {
            let cv = crate::successor_stream::subtree_cv(&id[1024 * c..1024 * (c + n)], c as u64);
            cells(&crate::bundle_stream::cv_bytes(&cv))
        })
        .collect()
}

/// The hint streams an honest prover gives for a claim, whether or not it names the step.
pub fn witness(claim: &[u8], step: &Slot, step_digest: &D32, owed: &Owed, siblings: &[D32]) -> Witness {
    assert_eq!(claim.len(), CLAIM_BYTES, "the claim length the program is written for");
    let mut s = Streams::default();
    let q = crate::econ::claim(claim).map_or(0, |(decoded, _)| decoded.position);
    for (name, entries) in crate::history::fixed_hints(q, siblings) {
        for e in entries {
            s.push(name, e);
        }
    }
    s.push("ef_step", step.to_vec());
    s.push("ef_step_digest", cells(step_digest).to_vec());
    let common = [&owed.c_dsm_plus, &owed.sign_digest, &owed.successor_addr, &owed.authority_addr, &owed.witness_addr];
    s.one("ef_create", F128::from(u128::from(owed.create)));
    s.one("ef_sofi", F128::from(u128::from(owed.sofi)));
    match (&owed.faucet, &owed.credit) {
        (None, None) if owed.sofi => {
            let rest = [&owed.policy_commit, &[0u8; 32], &[0u8; 32]];
            s.push("ef_owed", common.into_iter().chain(rest).flat_map(cells).collect());
            s.one("ef_kind", F128::from(0u128));
            s.one("ef_credit", F128::from(0u128));
        }
        (None, None) if owed.create => {
            let rest = [&owed.policy_commit, &[0u8; 32], &[0u8; 32]];
            s.push("ef_owed", common.into_iter().chain(rest).flat_map(cells).collect());
            s.one("ef_kind", F128::from(0u128));
            s.one("ef_credit", F128::from(0u128));
            s.one("ef_amount", part(&owed.amount.to_be_bytes()));
        }
        (None, Some(c)) => {
            let rest = [&owed.policy_commit, &[0u8; 32], &[0u8; 32]];
            s.push("ef_owed", common.into_iter().chain(rest).flat_map(cells).collect());
            s.one("ef_kind", F128::from(0u128));
            s.one("ef_credit", F128::from(1u128));
            s.push("ef_credit_owed", [&c.terms, &c.payer.genesis, &c.payer.device].into_iter().flat_map(cells).collect());
            s.one("ef_payer_position", part(&c.payer.position.to_le_bytes()));
            s.one("ef_amount", part(&c.amount.to_be_bytes()));
            s.push("ef_credit_parent", cells(&c.b_parent).to_vec());
        }
        (None, None) => {
            let rest = [&owed.policy_commit, &owed.to_device, &owed.to_genesis];
            s.push("ef_owed", common.into_iter().chain(rest).flat_map(cells).collect());
            s.one("ef_kind", F128::from(0u128));
            s.one("ef_credit", F128::from(0u128));
            s.one("ef_amount", part(&owed.amount.to_be_bytes()));
            s.one("ef_opkind", F128::from(u128::from(owed.kind)));
        }
        (Some(f), _) => {
            let rest = [&f.release_addr, &[0u8; 32], &[0u8; 32]];
            s.push("ef_owed", common.into_iter().chain(rest).flat_map(cells).collect());
            s.one("ef_kind", F128::from(1u128));
            s.one("ef_credit", F128::from(0u128));
            s.one("ef_generation", part(&f.generation.to_be_bytes()));
        }
    }
    let key_cells = |k: &[u8; crate::spx::PK_BYTES]| -> Vec<F128> { k.chunks(16).map(part).collect() };
    s.push(
        "ef_authority",
        [
            key_cells(&owed.root_key),
            key_cells(&owed.delegated_key),
            cells(&owed.delegation_sign_digest).to_vec(),
            cells(&owed.transition_sign_digest).to_vec(),
        ]
        .concat(),
    );
    // S1 is not verified (Core checks the current claim's signature natively): its cells are hinted where the
    // claim's id reads them in place. The standalone program's first-step flag.
    s.push("ss_sig", at_sig(claim, CLAIM_SIG_AT).chunks(16).map(part).collect());
    s.push("ef_s1cv", s1_subtrees(claim));
    s.one("ef_act", F128::from(u128::from(slot_position(step) == 1)));
    for c in claim[..PREFIX].chunks(16) {
        s.one("ef_bytes", part(c));
    }
    s.witness()
}
