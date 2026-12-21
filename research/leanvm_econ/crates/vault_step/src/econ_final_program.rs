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
    let (fact_consts, fact_defs) = fact::SOURCE.split_once(functions).expect("the fact-opening helpers' functions");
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
    // The release segment program's, after those (it reads the stream functions, the successor program's stream feed
    // and the SPX256f check): the reserve step reads a reserve release with it.
    let (rs_consts, rs_defs) = crate::release_seg_program::parts();
    format!(
        "{fact_consts}\n{consts}\n{sx_consts}\n{hx_consts}\n{bs_consts}\n{ss_consts}\n{rs_consts}\n{functions}{fact_defs}\n\
         {sx_functions}{sx_defs}\n{hx_functions}{hx_defs}\n{bs_defs}\n{ss_defs}\n{rs_defs}\n{own}{defs}"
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

/// Where each signature sits in its evidence (tests/sig_offsets.rs pins them against Core's vectors): the successor
/// evidence's device signature (a transfer's, a faucet claim's), the release's own and its entry's (in the release's
/// layout of one-byte varints), and the claim's.
pub const SUCCESSOR_SIG_AT: usize = 50_247;
pub const FAUCET_SUCCESSOR_SIG_AT: usize = 221;
pub const RELEASE_SIG_AT: usize = 152_012;
pub const RELEASE_ENTRY_SIG_AT: usize = 102_152;
pub const CLAIM_SIG_AT: usize = 313;

/// The signature at `at` of `bytes`.
fn at_sig(bytes: &[u8], at: usize) -> &[u8] {
    &bytes[at..at + crate::spx::SIG_BYTES]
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

pub fn placeholders() -> BTreeMap<String, String> {
    let mut p = fact::placeholders(NAMESPACE);
    p.extend(crate::history::placeholders(crate::history::Kind::Fixed));
    p.extend(crate::successor_seg_program::own_placeholders());
    p.extend(crate::release_seg_program::placeholders());
    // Where the merge reads the claim's signature: its claim copy puts the claim at byte 106.
    p.insert("EF_S1_AT_PLACEHOLDER".to_string(), (106 + CLAIM_SIG_AT).to_string());
    p.extend(crate::reserve::placeholders());
    for (k, v) in [
        ("EF_TAG_ENTRY_PLACEHOLDER", list(tagged(crate::econ::TAG_CELL_ENTRY))),
        ("EF_TAG_ROOT_KEY_PLACEHOLDER", list(tagged(TAG_ROOT_KEY))),
        ("EF_TAG_DEVID_PLACEHOLDER", list(tagged(TAG_DEVID))),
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
