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
pub const CLAIM_BYTES: usize = 50_137;
/// The member id length the program is written for (the tail's lengths are fixed for it).
pub const MEMBER_LEN: usize = 10;
const PREFIX: usize = 294;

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
    // The bundle segment program's constants and functions: its segments (which verify the signatures whose bytes
    // they hold), and its byte realignment, with which a leaf moves a signature's bytes from where its evidence holds
    // them into the cells the SPX check reads (bs_realign).
    let (bs_consts, bs_defs) = crate::bundle_seg_program::parts();
    format!(
        "{fact_consts}\n{consts}\n{sx_consts}\n{hx_consts}\n{bs_consts}\n{functions}{fact_defs}\n{sx_functions}{sx_defs}\n\
         {hx_functions}{hx_defs}\n{bs_defs}\n{own}{defs}"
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
    pub cleared: D32,
    pub to_device: D32,
    pub to_genesis: D32,
    pub amount: u64,
    pub root_key: [u8; crate::spx::PK_BYTES],
    pub delegated_key: [u8; crate::spx::PK_BYTES],
    pub delegation_sign_digest: D32,
    pub transition_sign_digest: D32,
    /// Research build: a faucet claim's, in place of a transfer's cleared digest, recipient and amount.
    pub faucet: Option<FaucetOwed>,
    /// Research build: a peer credit's, in place of a transfer's cleared digest, recipient and amount.
    pub credit: Option<CreditOwed>,
}

/// What a credit's statement and owed facts name beyond the common fields: the payer's terms, cleared digest and C,
/// the acceptance evidence's address, the amount, the acceptance part the step states (its preimage: the owed list
/// the step started, the payer's keys, both AKs, B's successor's embedded parent, the payer's register at its
/// debit), and the payer's authority fact's other values.
#[derive(Clone, Debug)]
pub struct CreditOwed {
    pub terms: D32,
    pub cleared: D32,
    pub payer_c: D32,
    pub acceptance_addr: D32,
    pub amount: u64,
    pub part: D32,
    pub list: D32,
    pub payer_keys: D32,
    pub ak_a: [u8; crate::spx::PK_BYTES],
    pub ak_b: [u8; crate::spx::PK_BYTES],
    pub b_parent: D32,
    pub payer: crate::credit_facts::PayerCarry,
    pub payer_authority_addr: D32,
    pub payer_authority_position: D32,
    pub payer_root_key: [u8; crate::spx::PK_BYTES],
    pub payer_delegated_key: [u8; crate::spx::PK_BYTES],
    pub payer_delegation_sign_digest: D32,
    pub payer_transition_sign_digest: D32,
}

impl CreditOwed {
    /// The payer's authority fact: what its carry names (cells 24-25), for the AK the credit checks.
    pub fn payer_authority(&self) -> D32 {
        use crate::facts as fx;
        fx::authority(
            &self.payer_authority_addr,
            &self.payer.genesis,
            &self.payer.device,
            &self.payer_authority_position,
            &fx::network(fx::NETWORK),
            &self.ak_a,
            &self.payer_root_key,
            &self.payer_delegated_key,
            &self.payer_delegation_sign_digest,
            &self.payer_transition_sign_digest,
        )
    }

    /// The source fact: the payer's carry at its debit, owing nothing, on the register's network.
    pub fn source(&self, network: &D32) -> D32 {
        crate::credit_facts::source(
            network,
            &self.payer.genesis,
            &self.payer.device,
            self.payer.position,
            &self.terms,
            &self.payer_authority(),
            &self.payer_keys,
        )
    }

    /// The part's preimage as cells: list, payer's keys, AK_A, AK_B, B's embedded parent, payer's genesis, device,
    /// position.
    pub fn part_cells(&self) -> Vec<F128> {
        let q = crate::credit_facts::position_value(self.payer.position);
        [&self.list[..], &self.payer_keys, &self.ak_a, &self.ak_b, &self.b_parent, &self.payer.genesis, &self.payer.device, &q]
            .concat()
            .chunks(16)
            .map(part)
            .collect()
    }
}

/// What a faucet claim's statement and owed facts name beyond a transfer's common fields: the release funding it, the
/// digests its claimant signed, and the reserve's generation it claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaucetOwed {
    pub release_addr: D32,
    pub release_sign_digest: D32,
    pub entry_sign_digest: D32,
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
            cleared: [0; 32],
            to_device: [0; 32],
            to_genesis: [0; 32],
            amount: 0,
            root_key: a.root_key,
            delegated_key: a.delegated_key,
            delegation_sign_digest: a.delegation_sign_digest,
            transition_sign_digest: a.transition_sign_digest,
            faucet: Some(FaucetOwed {
                release_addr: step.release.addr,
                release_sign_digest: step.release.sign_digest,
                entry_sign_digest: step.release.entry.sign_digest,
                generation: step.witness.source.generation,
            }),
            credit: None,
        }
    }

    /// A peer credit's: its own successor, authority and manifest, and the payer's terms and authority.
    pub fn of_credit(c: &crate::econ_program::CreditInputs<'_>) -> Result<Self, crate::econ::Refused> {
        let a = &c.authority;
        let p = c.payer;
        let part = crate::econ_program::credit_part(c)?;
        Ok(Self {
            c_dsm_plus: c.c_dsm_plus,
            sign_digest: crate::econ_program::credit_sign_digest(c),
            successor_addr: c.manifest.successor_addr,
            authority_addr: c.manifest.authority_addr,
            witness_addr: c.manifest.witness_addr,
            cleared: [0; 32],
            to_device: [0; 32],
            to_genesis: [0; 32],
            amount: 0,
            root_key: a.root_key,
            delegated_key: a.delegated_key,
            delegation_sign_digest: a.delegation_sign_digest,
            transition_sign_digest: a.transition_sign_digest,
            faucet: None,
            credit: Some(CreditOwed {
                terms: crate::econ_program::debit_statement(p, c.payer_position_prev, &c.payer_root_prev),
                cleared: p.successor.cleared_operation_digest,
                payer_c: p.successor.c_dsm_plus,
                acceptance_addr: c.acceptance_addr,
                amount: c.amount,
                part: part.digest,
                list: part.list,
                payer_keys: c.keys.payer,
                ak_a: c.keys.ak_a,
                ak_b: c.keys.ak_b,
                b_parent: c.keys.fact.b_parent,
                payer: crate::econ_program::payer_carry(c),
                payer_authority_addr: p.manifest.authority_addr,
                payer_authority_position: p.manifest.authority_position,
                payer_root_key: p.authority.root_key,
                payer_delegated_key: p.authority.delegated_key,
                payer_delegation_sign_digest: p.authority.delegation_sign_digest,
                payer_transition_sign_digest: p.authority.transition_sign_digest,
            }),
        })
    }

    pub fn of(step: &crate::econ::DebitStep<'_>) -> Self {
        let s = &step.successor;
        let a = &step.authority;
        Self {
            c_dsm_plus: s.c_dsm_plus,
            sign_digest: s.sign_digest,
            successor_addr: s.addr,
            authority_addr: step.manifest.authority_addr,
            witness_addr: step.manifest.witness_addr,
            cleared: s.cleared_operation_digest,
            to_device: s.to_device,
            to_genesis: s.to_genesis,
            amount: s.amount,
            root_key: a.root_key,
            delegated_key: a.delegated_key,
            delegation_sign_digest: a.delegation_sign_digest,
            transition_sign_digest: a.transition_sign_digest,
            faucet: None,
            credit: None,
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

/// The native token's policy commit (`H(DSM/policy, ERA's policy)`): the one asset the step program debits and
/// credits (`ES_COMMIT` in `guests/econ_step.py`), and so the asset of every credit a carry is made of.
pub fn native_policy_commit() -> D32 {
    crate::reference::h(crate::econ::TAG_POLICY, &[&crate::econ::ERA_POLICY])
}

/// The facts a carry owes, in the merge's order: the authority fact unless the step inherits it, then the successor
/// evidence's (a faucet claim's, then its release's; a credit's, then the payer's carry). No signature is owed: the
/// merge verifies the claim's, and each leaf the signatures in the evidence it opens, its fact naming the key and
/// the digest signed. `key` is the claim's.
pub fn owed_facts(step: &Slot, owed: &Owed, claim: &Claim) -> Vec<D32> {
    use crate::facts as fx;
    let key = &claim.key;
    let mut facts = Vec::with_capacity(3);
    if !inherits(step, owed, claim) {
        facts.push(authority_fact(step, owed, claim));
    }
    if let Some(c) = &owed.credit {
        // A credit's, after the list its step started: its successor (with the embedded parent its acceptance names),
        // the payer's carry. Of the payee's own operation the successor fact names what Core holds of it: a transfer
        // to the register's own device (the step's), of the credit's asset (the step program's one token) and the
        // credit's amount (the step's statement's, the balance's delta and the payer's terms' amount). The payer's
        // cleared digest is not in it: Core compares the payer's operation with the bundle's request (the acceptance
        // fact), never with the payee's own operation.
        facts.push(fx::credit_successor(
            &owed.successor_addr,
            &owed.c_dsm_plus,
            &digest_at(step, 16),
            &c.b_parent,
            key,
            &owed.sign_digest,
            &digest_at(step, 6),
            &native_policy_commit(),
            c.amount,
        ));
        facts.push(c.source(&digest_at(step, 2)));
        return facts;
    }
    match &owed.faucet {
        None => facts.push(fx::successor(&owed.successor_addr, &owed.c_dsm_plus, &digest_at(step, 16), &owed.cleared, key, &owed.sign_digest)),
        Some(f) => facts.extend([
            fx::faucet_successor(&owed.successor_addr, &owed.c_dsm_plus, &digest_at(step, 16), f.generation, key, &owed.sign_digest),
            fx::release(&fx::Release {
                addr: f.release_addr,
                genesis: digest_at(step, 4),
                device: digest_at(step, 6),
                operation_digest: digest_at(step, 16),
                storage_set_id: digest_at(step, 2),
                key: *key,
                entry_evidence_addr: owed.authority_addr,
                entry_authority_position: digest_at(step, 24),
                sign_digest: f.release_sign_digest,
                entry_sign_digest: f.entry_sign_digest,
            }),
        ]),
    }
    facts
}

/// What a carry owes: the digest of [`owed_facts`].
pub fn carry_owed(step: &Slot, owed: &Owed, claim: &Claim) -> D32 {
    let start = owed.credit.as_ref().map_or_else(crate::facts::empty, |c| c.list);
    owed_facts(step, owed, claim).iter().fold(start, |l, f| crate::facts::append(&l, f))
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
/// signature (a transfer's, a faucet claim's), the release's own and its entry's, and the claim's.
pub const AUTHORITY_SIG_AT: [usize; 2] = [320, 50_327];
pub const SUCCESSOR_SIG_AT: usize = 50_247;
pub const FAUCET_SUCCESSOR_SIG_AT: usize = 221;
pub const RELEASE_SIG_AT: usize = 152_012;
pub const RELEASE_ENTRY_SIG_AT: usize = 102_152;
pub const CLAIM_SIG_AT: usize = 281;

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

/// The successor evidence the facts node opens: Core's encoding (`DsmSuccessorEvidence`) of a native transfer whose
/// operation carries a 49,856-byte signature and then nothing, or an `OnlineChecked` authority policy (74 bytes), 32
/// bytes of entropy, no encapsulated part, and the device's SPX256f signature. `SUCCESSOR_BYTES` is the length with
/// no policy; a policy adds its tail.
pub const SUCCESSOR_BYTES: usize = 100_103;
const OP_BYTES: usize = 50_069;
/// Where a transfer's operation holds its recipient device, its amount (the value, eight bytes little-endian; the
/// locked half after it) and its policy commit: Core's `Operation::to_bytes`, each field after its four length bytes.
const OP_TO_DEVICE_AT: usize = 5;
const OP_AMOUNT_AT: usize = 77;
const OP_POLICY_COMMIT_AT: usize = 97;
/// The lengths after the operation's signature the program is written for: none, and an `OnlineChecked` policy's.
pub const SUCCESSOR_TAILS: [usize; 2] = [0, crate::econ::AUTHORITY_TAIL_BYTES];

/// The length after the operation's signature of successor evidence the program opens, if it opens it.
pub fn successor_tail(evidence: &[u8]) -> Option<usize> {
    let t = evidence.len().checked_sub(SUCCESSOR_BYTES)?;
    SUCCESSOR_TAILS.contains(&t).then_some(t)
}

/// The three messages the successor evidence with `t` bytes after its operation's signature is hashed in (the
/// operation digest's, the chain tip's, the address's), as Core's constants fix them, each padded to whole cells
/// with zeros.
pub fn successor_templates(t: usize) -> [Vec<Option<u8>>; 3] {
    use crate::econ::*;
    assert!(SUCCESSOR_TAILS.contains(&t), "a tail the program is written for");
    let free = |n: usize| vec![None; n];
    let fixed = |b: &[u8]| b.iter().map(|&x| Some(x)).collect::<Vec<_>>();
    let le = |n: usize| (n as u32).to_le_bytes();
    let sig = OPERATION_SIGNATURE_LEN;
    let tail: Vec<Option<u8>> = if t == 0 {
        Vec::new()
    } else {
        [fixed(&[AUTHORITY_POLICY_TAG_V1, AUTHORITY_MODE_ONLINE_CHECKED]), fixed(&le(32)), free(32), fixed(&le(32)), free(32)].concat()
    };
    let op: Vec<Option<u8>> = [
        fixed(&[OP_TRANSFER]),
        fixed(&le(32)),
        free(32),
        fixed(&le(32)),
        free(32),
        fixed(&le(16)),
        free(16),
        fixed(&le(32)),
        fixed(&crate::reference::h(TAG_POLICY, &[&ERA_POLICY])),
        fixed(&le(32)),
        free(32),
        fixed(&le(ERA_POLICY.len())),
        fixed(&ERA_POLICY),
        fixed(&le(sig)),
        free(sig),
        tail,
    ]
    .concat();
    assert_eq!(op.len(), OP_BYTES + t, "the operation length the program is written for");
    let field = |number: u8, body: Vec<Option<u8>>| -> Vec<Option<u8>> {
        [fixed(&[number << 3 | 2]), fixed(&varint(body.len())), body].concat()
    };
    let pad = |mut m: Vec<Option<u8>>| {
        m.resize(m.len().next_multiple_of(16), Some(0));
        m
    };
    let digest = pad([fixed(TAG_OPERATION_DIGEST), fixed(&[0]), op.clone()].concat());
    let tip = pad(
        [fixed(TAG_CHAIN_TIP), fixed(&[0]), free(96), fixed(&le(OP_BYTES + t)), op.clone(), fixed(&le(32)), free(32), fixed(&[0])]
            .concat(),
    );
    let evidence = [
        field(1, free(32)),
        field(2, free(32)),
        field(3, free(32)),
        field(4, op),
        field(5, free(32)),
        field(7, free(32)),
        field(8, free(crate::spx::SIG_BYTES)),
    ]
    .concat();
    assert_eq!(evidence.len(), SUCCESSOR_BYTES + t, "the evidence length the program is written for");
    let addr = pad([fixed(TAG_SUCCESSOR_EVIDENCE), fixed(&[0]), evidence].concat());
    assert_eq!((digest.len(), tip.len(), addr.len()), ((50_121 + t) / 16 * 16, (50_251 + t) / 16 * 16, (100_157 + t) / 16 * 16));
    [digest, tip, addr]
}

/// The pattern regions of the three messages the facts node takes as bytes, with `t` bytes after the operation's
/// signature: (message, first byte, length, stream). The tails end the last 10 + t bytes of the operation.
fn successor_regions(t: usize) -> [(usize, usize, usize, &'static str); 6] {
    let cells = |n: usize| n.div_ceil(16) * 16;
    [
        (0, 0, 256, "su_od_head"),
        (0, 50_096, cells(10 + t), "su_od_tail"),
        (1, 0, 352, "su_tip_head"),
        (1, 50_176, cells(60 + t), "su_tip_tail"),
        (2, 0, 368, "su_addr_head"),
        (2, 50_192, cells(94 + t), "su_addr_tail"),
    ]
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

/// What the facts node pops to open successor evidence.
pub fn successor_hints(evidence: &[u8], key: &[u8; crate::spx::PK_BYTES], signed: &D32) -> Witness {
    let t = successor_tail(evidence).expect("the evidence length the program is written for");
    let (m, _) = successor_messages(evidence);
    let mut s = Streams::default();
    for (which, at, n, name) in successor_regions(t) {
        s.push(name, m[which][at..at + n].iter().map(|&b| gp(u64::from(b))).collect());
    }
    let cells_of = |which: usize, from: usize, to: usize| -> Vec<F128> {
        m[which][16 * from..16 * to].chunks(16).map(cell).collect()
    };
    s.push("su_unit", cells_of(0, 16, 3131));
    s.push("su_signer", [&key[..], signed].concat().chunks(16).map(cell).collect());
    s.spx(key, signed, at_sig(evidence, SUCCESSOR_SIG_AT + t));
    s.witness()
}

/// The fact the facts node states for successor evidence, from its bytes without Core's checks, its device's
/// signature by `key` over `signed`.
pub fn successor_fact_unchecked(evidence: &[u8], key: &[u8; crate::spx::PK_BYTES], signed: &D32) -> D32 {
    use crate::econ::*;
    use crate::reference::h;
    let t = successor_tail(evidence).expect("the evidence length the program is written for");
    let ([digest, tip, _], [nd, nt, _]) = successor_messages(evidence);
    let op = &evidence[106..106 + OP_BYTES + t];
    let cleared = h(TAG_OPERATION_DIGEST, &[&op[..209], &[0; 4], &op[OP_BYTES..]]);
    let unpad = |m: &[u8], n: usize| *blake3::hash(&m[..n]).as_bytes();
    crate::facts::successor(
        &h(TAG_SUCCESSOR_EVIDENCE, &[evidence]),
        &unpad(&tip, nt),
        &unpad(&digest, nd),
        &cleared,
        key,
        signed,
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
    Some(crate::facts::successor(&s.addr, &s.c_dsm_plus, &s.operation_digest, &s.cleared_operation_digest, key, &s.sign_digest))
}

/// Research build: the successor evidence of a faucet claim the facts node opens: Core's encoding of
/// `FaucetClaim(era_reserve_id(network), generation)`, 32 bytes of entropy, no encapsulated part, and the device's
/// SPX256f signature.
pub const FAUCET_SUCCESSOR_BYTES: usize = 50_077;

/// The address's message of a faucet claim's successor evidence, as Core's constants fix it, padded to whole cells.
pub fn faucet_successor_template() -> Vec<Option<u8>> {
    use crate::econ::*;
    let free = |n: usize| vec![None; n];
    let fixed = |b: &[u8]| b.iter().map(|&x| Some(x)).collect::<Vec<_>>();
    let op = [
        fixed(&[OP_FAUCET_CLAIM]),
        fixed(&32u32.to_le_bytes()),
        fixed(&era_reserve_id(crate::facts::NETWORK)),
        free(8),
    ]
    .concat();
    let field = |number: u8, body: Vec<Option<u8>>| -> Vec<Option<u8>> {
        [fixed(&[number << 3 | 2]), fixed(&varint(body.len())), body].concat()
    };
    let evidence = [
        field(1, free(32)),
        field(2, free(32)),
        field(3, free(32)),
        field(4, op),
        field(5, free(32)),
        field(7, free(32)),
        field(8, free(crate::spx::SIG_BYTES)),
    ]
    .concat();
    assert_eq!(evidence.len(), FAUCET_SUCCESSOR_BYTES, "the evidence length the program is written for");
    let mut m = [fixed(TAG_SUCCESSOR_EVIDENCE), fixed(&[0]), evidence].concat();
    m.resize(m.len().next_multiple_of(16), Some(0));
    assert_eq!(m.len(), 3133 * 16);
    m
}

/// The pattern regions of that message the facts node takes as bytes: (first byte, length, stream).
const FAUCET_SUCCESSOR_REGIONS: [(usize, usize, &str); 2] = [(0, 272, "sf_head"), (50_112, 16, "sf_tail")];

/// What the facts node pops to open a faucet claim's successor evidence.
pub fn faucet_successor_hints(evidence: &[u8], key: &[u8; crate::spx::PK_BYTES], signed: &D32) -> Witness {
    assert_eq!(evidence.len(), FAUCET_SUCCESSOR_BYTES, "the evidence length the program is written for");
    let mut m = [crate::econ::TAG_SUCCESSOR_EVIDENCE, &[0], evidence].concat();
    m.resize(m.len().next_multiple_of(16), 0);
    let mut s = Streams::default();
    for (at, n, name) in FAUCET_SUCCESSOR_REGIONS {
        s.push(name, m[at..at + n].iter().map(|&b| gp(u64::from(b))).collect());
    }
    s.push("sf_sig", m[16 * 17..16 * 3132].chunks(16).map(cell).collect());
    s.push("sf_signer", [&key[..], signed].concat().chunks(16).map(cell).collect());
    s.spx(key, signed, at_sig(evidence, FAUCET_SUCCESSOR_SIG_AT));
    s.witness()
}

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

/// Research build: the reserve release a facts node opens at position 1: Core's encoding of a faucet claimant's
/// release (`NativeReserveReleaseEnvelope`) of the network's reserve at generation 1, the payout of ERA, to position
/// 1, its claimant's directory entry carrying authority evidence of the length the program is written for.
pub const RELEASE_BYTES: usize = 201_868;
/// The release's message for its address, `H(DSM/native-reserve-release/v1 || 0 || envelope)`, in cells: its first
/// byte is the envelope's at 30.
const RL_CELLS: usize = 12_619;

/// The release's address message as Core's encoding fixes it (`None` where it varies), padded to whole cells.
pub fn release_template() -> Vec<Option<u8>> {
    use crate::econ::*;
    let free = |n: usize| vec![None; n];
    let fixed = |b: &[u8]| b.iter().map(|&x| Some(x)).collect::<Vec<_>>();
    let field = |number: u8, body: Vec<Option<u8>>| -> Vec<Option<u8>> {
        [fixed(&[number << 3 | 2]), fixed(&varint(body.len())), body].concat()
    };
    let int = |number: u8, v: usize| -> Vec<Option<u8>> { [fixed(&[number << 3]), fixed(&varint(v))].concat() };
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
        int(3, 1),
        int(4, ERA_FAUCET_PAYOUT as usize),
        field(5, free(32)),
        field(6, free(32)),
        int(7, 1),
        field(8, free(32)),
        field(9, free(32)),
        field(10, claimant),
    ]
    .concat();
    let envelope = [field(1, body), field(2, free(crate::spx::SIG_BYTES))].concat();
    assert_eq!(envelope.len(), RELEASE_BYTES, "the release length the program is written for");
    let mut m = [fixed(TAG_RELEASE), fixed(&[0]), envelope].concat();
    m.resize(RL_CELLS * 16, Some(0));
    m
}

/// The authority evidence's length the programs are written for (the vector's).
pub const AUTHORITY_EVIDENCE_BYTES: usize = 100_294;

/// The byte windows of the release's address message the facts node takes as bytes: (first byte, length, stream).
/// The first holds every field before the entry's evidence and the evidence's first 24 bytes; the second the
/// evidence's last 30 bytes, the two lock keys and the entry signature's header, and ends where that signature begins.
pub const RELEASE_WINDOWS: [(usize, usize, &str); 2] = [(0, 1776, "rl_w1"), (102_016, 166, "rl_w2")];

/// The cells of that message between the windows, hinted once as cells and read in place by all four hashes.
pub const RELEASE_CELLS: (usize, usize) = (111, 6376);

/// Where the release signature's four header bytes sit in that message: after the entry's signature, before the
/// release's own. The template fixes all four, and the program hashes them as constants.
const RELEASE_HEAD_AT: usize = 152_038;

fn release_message(envelope: &[u8]) -> Vec<u8> {
    let mut m = [crate::econ::TAG_RELEASE, &[0], envelope].concat();
    m.resize(RL_CELLS * 16, 0);
    m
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

/// What the facts node pops to open a reserve release.
pub fn release_hints(envelope: &[u8]) -> Witness {
    assert_eq!(envelope.len(), RELEASE_BYTES, "the release length the program is written for");
    let m = release_message(envelope);
    let mut s = Streams::default();
    for (at, n, name) in RELEASE_WINDOWS {
        s.push(name, m[at..at + n].iter().map(|&b| gp(u64::from(b))).collect());
    }
    let (a, b) = RELEASE_CELLS;
    s.push("rl_cells", m[16 * a..16 * b].chunks(16).map(cell).collect());
    // The keys of the entry: the AK, the first-inbox lock, the cell lock; Core's three distinct.
    let (ak, inbox, lock) = (&envelope[397..461], &envelope[102_018..102_082], &envelope[102_084..102_148]);
    for (a, b) in [(inbox, ak), (lock, ak), (lock, inbox)] {
        let (bits, inv) = differ(a, b);
        s.push("rl_sel", bits);
        s.push("rl_inv", vec![inv]);
    }
    // The claimant's key signed the entry's body and the release's. The program checks the entry's first: the
    // release's signing digest reads the entry's signature from the cells that check wrote.
    let key: [u8; crate::spx::PK_BYTES] = envelope[221..285].try_into().expect("the key");
    let (rs, es) = release_signed(envelope);
    s.spx(&key, &es, at_sig(envelope, RELEASE_ENTRY_SIG_AT));
    s.spx(&key, &rs, at_sig(envelope, RELEASE_SIG_AT));
    s.witness()
}

/// What a release's two signatures sign: its body, and its entry's body.
fn release_signed(envelope: &[u8]) -> (D32, D32) {
    use crate::econ::*;
    use crate::reference::h;
    (h(TAG_RELEASE_SIGN, &[&envelope[4..152_008]]), h(TAG_DIRECTORY_ENTRY, &[&envelope[327..102_148]]))
}

/// The fact the facts node states for a release, from its bytes without Core's checks.
pub fn release_fact_unchecked(envelope: &[u8]) -> D32 {
    use crate::econ::*;
    use crate::reference::h;
    let d = |at: usize| -> D32 { envelope[at..at + 32].try_into().expect("32 bytes") };
    let key: [u8; crate::spx::PK_BYTES] = envelope[221..285].try_into().expect("the key");
    crate::facts::release(&crate::facts::Release {
        addr: immutable_addr(TAG_RELEASE, envelope),
        genesis: d(79),
        device: d(113),
        operation_digest: d(149),
        storage_set_id: d(183),
        key,
        entry_evidence_addr: h(TAG_AUTHORITY_EVIDENCE, &[&envelope[1722..1722 + AUTHORITY_EVIDENCE_BYTES]]),
        entry_authority_position: d(1686),
        sign_digest: release_signed(envelope).0,
        entry_sign_digest: release_signed(envelope).1,
    })
}

/// The fact for a release Core's checks accept from `R_0` of the network's reserve under `storage_set_id`, its two
/// signatures included, every check but the entry's authority (owed as its fact): `None` when Core refuses it.
pub fn release_fact_of(envelope: &[u8], storage_set_id: &D32) -> Option<D32> {
    use crate::econ::*;
    if envelope.len() != RELEASE_BYTES {
        return None;
    }
    let (r, parts) = release(envelope).ok()?;
    release_succeeds(&ReserveState::genesis(crate::facts::NETWORK, storage_set_id), &r).ok()?;
    (r.generation == 1 && r.recipient_position == 1 && parts.entry_evidence.len() == AUTHORITY_EVIDENCE_BYTES).then_some(())?;
    (crate::spx::verifies(&r.claimant_key, &r.sign_digest, parts.signature)
        && crate::spx::verifies(&r.entry.key, &r.entry.sign_digest, parts.entry_signature))
    .then_some(())?;
    Some(crate::facts::release(&crate::facts::Release {
        addr: r.addr,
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

pub fn placeholders() -> BTreeMap<String, String> {
    let mut p = fact::placeholders(NAMESPACE, MEMBER_LEN);
    p.extend(crate::history::placeholders(crate::history::Kind::Fixed));
    p.extend(crate::bundle_seg_program::own_placeholders());
    // Where the programs read each signature: its offset in the message each holds (the tag, a zero byte, then the
    // evidence; the merge's claim copy puts the claim at byte 106).
    let prefix = |tag: &[u8]| tag.len() + 1;
    for (k, v) in [
        ("AU_SIG1_AT", prefix(crate::econ::TAG_AUTHORITY_EVIDENCE) + AUTHORITY_SIG_AT[0]),
        ("AU_SIG2_AT", prefix(crate::econ::TAG_AUTHORITY_EVIDENCE) + AUTHORITY_SIG_AT[1]),
        ("SU_S2_AT", prefix(crate::econ::TAG_SUCCESSOR_EVIDENCE) + SUCCESSOR_SIG_AT),
        ("SF_S2_AT", prefix(crate::econ::TAG_SUCCESSOR_EVIDENCE) + FAUCET_SUCCESSOR_SIG_AT),
        ("RL_SIG_AT", prefix(crate::econ::TAG_RELEASE) + RELEASE_SIG_AT),
        ("RL_ESIG_AT", prefix(crate::econ::TAG_RELEASE) + RELEASE_ENTRY_SIG_AT),
        ("EF_S1_AT", 106 + CLAIM_SIG_AT),
    ] {
        p.insert(format!("{k}_PLACEHOLDER"), v.to_string());
    }
    let rt = release_template();
    for ((at, n, _), name) in RELEASE_WINDOWS.into_iter().zip(["W1", "W2"]) {
        let fixed: Vec<(usize, u8)> = (0..n).filter_map(|i| rt[at + i].map(|b| (i, b))).collect();
        p.insert(format!("RL_{name}_AT_PLACEHOLDER"), list(fixed.iter().map(|(i, _)| *i)));
        p.insert(format!("RL_{name}_IS_PLACEHOLDER"), list(fixed.iter().map(|(_, b)| *b)));
    }
    {
        // What the windows and the cells do not hold is the two signatures and the release signature's header.
        let release_sig = prefix(crate::econ::TAG_RELEASE) + RELEASE_SIG_AT;
        let entry_sig = prefix(crate::econ::TAG_RELEASE) + RELEASE_ENTRY_SIG_AT;
        assert_eq!(RELEASE_WINDOWS[0].1, 16 * RELEASE_CELLS.0, "the cells follow the first window");
        assert_eq!(RELEASE_WINDOWS[1].0, 16 * RELEASE_CELLS.1, "the second window follows the cells");
        assert_eq!(RELEASE_WINDOWS[1].0 + RELEASE_WINDOWS[1].1, entry_sig, "the entry's signature follows the second window");
        assert_eq!(entry_sig + crate::spx::SIG_BYTES, RELEASE_HEAD_AT, "the header follows the entry's signature");
        assert_eq!(RELEASE_HEAD_AT + 4, release_sig, "the release's signature follows its header");
        assert_eq!(release_sig + crate::spx::SIG_BYTES, prefix(crate::econ::TAG_RELEASE) + RELEASE_BYTES, "and ends the message");
        let head: Vec<u8> = rt[RELEASE_HEAD_AT..release_sig].iter().map(|b| b.expect("the template fixes the header")).collect();
        p.insert("RL_HEAD_PLACEHOLDER".to_string(), list(head));
    }
    {
        use crate::econ::*;
        p.insert("RL_TAG_B_PLACEHOLDER".to_string(), list(tagged(TAG_RELEASE_SIGN)));
        p.insert("RL_TAG_C_PLACEHOLDER".to_string(), list(tagged(TAG_DIRECTORY_ENTRY)));
        p.insert("RL_TAG_D_PLACEHOLDER".to_string(), list(tagged(TAG_AUTHORITY_EVIDENCE)));
        p.insert("RL_TAG_OUT_PLACEHOLDER".to_string(), list([TAG_STORAGE_OBJECT, &[0], TAG_RELEASE].concat()));
        // R_0 of the network's reserve, its storage set (at 101 of the message) free.
        let r0 = ReserveState::genesis(crate::facts::NETWORK, &[0; 32]);
        let msg = [
            &tagged(TAG_RESERVE_STATE)[..],
            &r0.reserve_id,
            &r0.policy_commit,
            &r0.remaining.to_be_bytes(),
            &r0.generation.to_be_bytes(),
            &[0; 32],
            &r0.predecessor,
        ]
        .concat();
        assert_eq!(msg.len(), 172);
        let at_set = msg.len() - 64;
        assert_eq!(at_set, 108);
        p.insert("RL_R0_PLACEHOLDER".to_string(), list(msg));
    }
    let fs = faucet_successor_template();
    for ((at, n, _), name) in FAUCET_SUCCESSOR_REGIONS.into_iter().zip(["H", "T"]) {
        let fixed: Vec<(usize, u8)> = (0..n).filter_map(|i| fs[at + i].map(|b| (i, b))).collect();
        p.insert(format!("SF_{name}_AT_PLACEHOLDER"), list(fixed.iter().map(|(i, _)| *i)));
        p.insert(format!("SF_{name}_IS_PLACEHOLDER"), list(fixed.iter().map(|(_, b)| *b)));
    }
    p.insert("SF_TAG_TIP_PLACEHOLDER".to_string(), list(tagged(crate::econ::TAG_CHAIN_TIP)));
    for (t, k) in SUCCESSOR_TAILS.into_iter().zip(["SU", "SV"]) {
        let su = successor_templates(t);
        for ((which, at, n, _), name) in successor_regions(t).into_iter().zip(["OH", "OT", "TH", "TT", "AH", "AT"]) {
            let fixed: Vec<(usize, u8)> = (0..n).filter_map(|i| su[which][at + i].map(|b| (i, b))).collect();
            p.insert(format!("{k}_{name}_AT_PLACEHOLDER"), list(fixed.iter().map(|(i, _)| *i)));
            p.insert(format!("{k}_{name}_IS_PLACEHOLDER"), list(fixed.iter().map(|(_, b)| *b)));
        }
    }
    p.insert("SU_TAG_OP_PLACEHOLDER".to_string(), list(tagged(crate::econ::TAG_OPERATION_DIGEST)));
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
    let [cs0, cs1] = cells(&crate::reference::h(crate::facts::TAG_CREDIT_SUCCESSOR, &[]));
    let [so0, so1] = cells(&crate::reference::h(crate::credit_facts::TAG_SOURCE_FACT, &[]));
    let [era0, era1] = cells(&native_policy_commit());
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
        ("FX_KCSUCC0", cs0),
        ("FX_KCSUCC1", cs1),
        ("FX_KSRC0", so0),
        ("FX_KSRC1", so1),
        ("FX_ERA0", era0),
        ("FX_ERA1", era1),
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

/// The carry's history root: the step's entry written into leaf q by `siblings`, the 32 siblings of leaf q under
/// the step's history root before. The program checks the leaf was empty under that root; this does not.
pub fn carry_history(step: &Slot, claim: &Claim, siblings: &[D32]) -> D32 {
    crate::history::fold(crate::history::leaf(&history_entry(step, claim)), claim.position, siblings)
}

/// The carry the merge makes of a step slot whose statement digest is `step_digest`, with the claim registered for
/// it: kind 3, the step's fields, no storage evidence (cells 20-21 zero), the step's digest as its proof, the claim
/// id, what stays owed, and the history root with this position written.
pub fn carry(step: &Slot, step_digest: &D32, owed: &Owed, claim: &Claim, siblings: &[D32]) -> Slot {
    let owes = carry_owed(step, owed, claim);
    let mut out = *step;
    out[0] = F128::from(3u128);
    // The step's terms (its owed statement, which the merge opens), for a payee to open from the carry.
    out[20..22].copy_from_slice(&step[32..34]);
    out[24..26].copy_from_slice(&cells(&authority_fact(step, owed, claim)));
    out[28..30].copy_from_slice(&cells(step_digest));
    out[30..32].copy_from_slice(&cells(&claim.entry_digest));
    out[32..34].copy_from_slice(&cells(&owes));
    out[34..36].copy_from_slice(&cells(&carry_history(step, claim, siblings)));
    out
}

/// The standalone program's statement: BLAKE3 of the carry's 38 cells.
pub fn statement(carry: &Slot) -> [F128; 2] {
    let bytes: Vec<u8> = carry.iter().flat_map(|c| cell_bytes(*c)).collect();
    cells(blake3::hash(&bytes).as_bytes())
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
/// statement.
///
/// `siblings` are the 32 siblings of leaf q in the register's history before (`crate::history::Fixed::siblings`).
/// Without them the merge has no witness and fails.
pub fn hints(claim: &[u8], step: &Slot, step_digest: &D32, owed: &Owed, siblings: &[D32]) -> (Witness, [F128; 2]) {
    let (decoded, _) = crate::econ::claim(claim).expect("a single-root claim");
    (
        witness(claim, step, step_digest, owed, siblings),
        statement(&carry(step, step_digest, owed, &decoded, siblings)),
    )
}

/// The hint streams an honest prover gives for a claim, whether or not it names the step.
pub fn witness(claim: &[u8], step: &Slot, step_digest: &D32, owed: &Owed, siblings: &[D32]) -> Witness {
    assert_eq!(claim.len(), CLAIM_BYTES, "the claim length the program is written for");
    let mut s = Streams::default();
    if let Ok((decoded, _)) = crate::econ::claim(claim) {
        let bits = (0..32).map(|l| F128::from(u128::from((decoded.position >> l) & 1))).collect();
        s.push("hx_bits", bits);
    }
    s.push("hx_sib", siblings.iter().flat_map(cells).collect());
    s.push("ef_step", step.to_vec());
    s.push("ef_step_digest", cells(step_digest).to_vec());
    let common = [&owed.c_dsm_plus, &owed.sign_digest, &owed.successor_addr, &owed.authority_addr, &owed.witness_addr];
    match (&owed.faucet, &owed.credit) {
        (None, Some(c)) => {
            let rest = [&[0u8; 32], &[0u8; 32], &[0u8; 32]];
            s.push("ef_owed", common.into_iter().chain(rest).flat_map(cells).collect());
            s.one("ef_kind", F128::from(0u128));
            s.one("ef_credit", F128::from(1u128));
            s.one("ef_amount", part(&c.amount.to_be_bytes()));
            s.push("ef_credit_owed", [&c.terms, &c.cleared, &c.payer_c, &c.acceptance_addr, &c.part].into_iter().flat_map(cells).collect());
            s.push("ef_credit_part", c.part_cells());
            let key_cells = |k: &[u8; crate::spx::PK_BYTES]| -> Vec<F128> { k.chunks(16).map(part).collect() };
            s.push(
                "ef_payer_authority",
                [
                    cells(&c.payer_authority_addr).to_vec(),
                    cells(&c.payer_authority_position).to_vec(),
                    key_cells(&c.payer_root_key),
                    key_cells(&c.payer_delegated_key),
                    cells(&c.payer_delegation_sign_digest).to_vec(),
                    cells(&c.payer_transition_sign_digest).to_vec(),
                ]
                .concat(),
            );
        }
        (None, None) => {
            let rest = [&owed.cleared, &owed.to_device, &owed.to_genesis];
            s.push("ef_owed", common.into_iter().chain(rest).flat_map(cells).collect());
            s.one("ef_kind", F128::from(0u128));
            s.one("ef_credit", F128::from(0u128));
            s.one("ef_amount", part(&owed.amount.to_be_bytes()));
        }
        (Some(f), _) => {
            let rest = [&f.release_addr, &f.release_sign_digest, &f.entry_sign_digest];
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
    // S1, verified in the claim's own bytes: the key and the signing digest of the body as the program reads them.
    let key: [u8; crate::spx::PK_BYTES] = claim[181..245].try_into().expect("the claim's key");
    s.spx(&key, &crate::reference::h(crate::econ::TAG_ROOT_CLAIM_SIGN, &[&claim[3..277]]), at_sig(claim, CLAIM_SIG_AT));
    let inherit = match crate::econ::claim(claim) {
        Ok((decoded, _)) => inherits(step, owed, &decoded),
        Err(_) => false,
    };
    s.one("ef_inherit", F128::from(u128::from(inherit)));
    for c in claim[..PREFIX].chunks(16) {
        s.one("ef_bytes", part(c));
    }
    s.witness()
}
