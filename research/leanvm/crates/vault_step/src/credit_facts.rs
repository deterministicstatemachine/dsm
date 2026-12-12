//! A peer credit's acceptance, split as the proofs prove it (research build). Core's
//! `verify_peer_transfer_acceptance` is one function over the bundle; here it is three parts whose conjunction is
//! the same predicate:
//! - the **acceptance fact**, proven by segment proofs over the bundle's bytes: the bundle decodes as Core decodes it
//!   ([`crate::acceptance::acceptance`]) to the values the fact names (the operation by its cleared digest, each
//!   side's new EK step by its address), and each of its five signatures verifies, in the segment holding its bytes,
//!   under the key and over the message the fact names (SIG A under the payer's AK over the whole operation, each EK
//!   certificate under its side's predecessor over `ek_pk ‖ h_n`, each receipt signature under its side's new key);
//! - the **step's obligations** ([`obligations`]), proven in the credit step from the fact's values: the request
//!   carries the payer's cleared operation, the receipt names both devices and the debit's successor, the
//!   countersign names B's successor pair, each EK predecessor is a key the register (or the payer's carry) has
//!   authenticated under its signer and relationship, or the signer's AK at a relationship's first step, and is the
//!   key the fact names for its certificate; the fact's messages are the ones Core's check derives; and the two new
//!   steps are taken into the register's keys.
//!
//! The operation is compared by digest: equal digests are equal bytes under BLAKE3's collision resistance, the
//! assumption every address here already rests on. A signature is verified in the very bytes the bundle's address
//! hashes, so a bundle whose signature does not verify is refused even by a prover holding another, valid signature.
use crate::acceptance::{Acceptance, Party, a_target, b_target};
use crate::ek::{self, cert_hash, key_appended, key_holds, key_leaf};
use crate::econ::{Refused, TAG_OPERATION_DIGEST};
use crate::reference::{D32, h};
use crate::spx::{self, PK_BYTES};

type Checked<T> = Result<T, Refused>;

fn require(holds: bool, what: &'static str) -> Checked<()> {
    if holds { Ok(()) } else { Err(Refused(what)) }
}

pub const TAG_ACCEPTANCE_FACT: &[u8] = b"DSM/economic-proof/fact/acceptance/v1";
pub const TAG_SOURCE_FACT: &[u8] = b"DSM/economic-proof/fact/source-carry/v1";

fn b3(parts: &[&[u8]]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    for p in parts {
        hasher.update(p);
    }
    *hasher.finalize().as_bytes()
}

/// A position as a fact names it: its cell (the carry's cell 1, `position_cell`), then a zero cell.
pub fn position_value(position: u64) -> D32 {
    let mut q = [0u8; 32];
    q[..8].copy_from_slice(&position.to_le_bytes());
    q
}

/// The payer's carry, owing nothing, on `network` for (`genesis`, `device`) at `position`, holds its step's terms
/// `terms` (cells 20-21), the authority fact `authority` (cells 24-25) and the EK keys `keys` (cells 36-37).
pub fn source(network: &D32, genesis: &D32, device: &D32, position: u64, terms: &D32, authority: &D32, keys: &D32) -> D32 {
    b3(&[&h(TAG_SOURCE_FACT, &[]), network, genesis, device, &position_value(position), terms, authority, keys])
}

/// Who signs the bundle's request and certificates: the payer's AK (SIG A), and each side's EK predecessor (its
/// certificate). The receipt signatures are by the new keys the bundle names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signers {
    pub sender_ak: [u8; PK_BYTES],
    pub prev_a: [u8; PK_BYTES],
    pub prev_b: [u8; PK_BYTES],
}

/// What the bundle at `addr` decodes to, as the acceptance fact names it, and the key and message each of its five
/// signatures verified under (SIG A's message is the operation itself, named by its cleared digest).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptanceFact {
    pub addr: D32,
    /// `H(DSM/economic-operation-digest/dsm/v1 ‖ operation)`.
    pub cleared: D32,
    pub devid_a: D32,
    pub devid_b: D32,
    pub child_tip: D32,
    pub parent_tip: D32,
    pub commitment: D32,
    pub ek_pk_a: [u8; PK_BYTES],
    pub ek_pk_b: [u8; PK_BYTES],
    pub sender_ak: [u8; PK_BYTES],
    pub prev_a: [u8; PK_BYTES],
    pub prev_b: [u8; PK_BYTES],
    /// The messages: each certificate's `cert_hash(ek_pk, parent_tip)`, SIG a's `a_target(commitment)`, sig b's
    /// `b_target(commitment, b_parent, b_child)`.
    pub m_cert_a: D32,
    pub m_sig_a: D32,
    pub m_cert_b: D32,
    pub m_sig_b: D32,
    pub b_parent: D32,
    pub b_child: D32,
    pub a_prior: Option<D32>,
    pub b_prior: Option<D32>,
    /// Each side's new EK step's address: `EkCertStepV1 { ek_pk, ek_cert, h_n = parent tip, prior }`.
    pub a_step: D32,
    pub b_step: D32,
}

impl AcceptanceFact {
    /// The fact of Core's decoded bundle `a` with the signers `s` (its signatures are not checked here: see
    /// [`signatures_hold`]).
    pub fn of(a: &Acceptance<'_>, s: &Signers) -> Self {
        let step = |pk: &[u8; PK_BYTES], cert: &[u8], prior: Option<&D32>| {
            ek::step_addr(&crate::acceptance::step_bytes(pk, cert, &a.parent_tip, prior))
        };
        Self {
            addr: a.addr,
            cleared: h(TAG_OPERATION_DIGEST, &[a.operation]),
            devid_a: a.devid_a,
            devid_b: a.devid_b,
            child_tip: a.child_tip,
            parent_tip: a.parent_tip,
            commitment: a.commitment,
            ek_pk_a: a.ek_pk_a,
            ek_pk_b: a.ek_pk_b,
            sender_ak: s.sender_ak,
            prev_a: s.prev_a,
            prev_b: s.prev_b,
            m_cert_a: cert_hash(&a.ek_pk_a, &a.parent_tip),
            m_sig_a: a_target(&a.commitment),
            m_cert_b: cert_hash(&a.ek_pk_b, &a.parent_tip),
            m_sig_b: b_target(&a.commitment, &a.b_parent, &a.b_child),
            b_parent: a.b_parent,
            b_child: a.b_child,
            a_prior: a.a_prior,
            b_prior: a.b_prior,
            a_step: step(&a.ek_pk_a, a.ek_cert_a, a.a_prior.as_ref()),
            b_step: step(&a.ek_pk_b, a.ek_cert_b, a.b_prior.as_ref()),
        }
    }

    /// The signers the fact names.
    pub fn signers(&self) -> Signers {
        Signers { sender_ak: self.sender_ak, prev_a: self.prev_a, prev_b: self.prev_b }
    }

    /// The fact's digest. An absent predecessor is a zero flag and 32 zero bytes.
    pub fn digest(&self) -> D32 {
        let mut flags = [0u8; 32];
        flags[0] = u8::from(self.a_prior.is_some());
        flags[1] = u8::from(self.b_prior.is_some());
        let (ap, bp) = (self.a_prior.unwrap_or_default(), self.b_prior.unwrap_or_default());
        b3(&[
            &h(TAG_ACCEPTANCE_FACT, &[]),
            &self.addr,
            &self.cleared,
            &self.devid_a,
            &self.devid_b,
            &self.child_tip,
            &self.parent_tip,
            &self.commitment,
            &self.ek_pk_a,
            &self.ek_pk_b,
            &self.sender_ak,
            &self.prev_a,
            &self.prev_b,
            &self.m_cert_a,
            &self.m_sig_a,
            &self.m_cert_b,
            &self.m_sig_b,
            &self.b_parent,
            &self.b_child,
            &flags,
            &ap,
            &bp,
            &self.a_step,
            &self.b_step,
        ])
    }
}

/// Which committed keys an EK predecessor is opened in: the register's own (its parent carry's) or the payer's
/// (the payer's carry's, named by the source fact). The latest step on a relationship was certified in the register
/// of whichever side received last, so one of the two holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keys {
    Own,
    Payer,
}

/// An EK predecessor's opening: the tree, its count, the entry's index, its key and its 32 siblings.
#[derive(Clone, Debug)]
pub struct Opened {
    pub keys: Keys,
    pub count: u64,
    pub index: u64,
    pub key: [u8; PK_BYTES],
    pub siblings: Vec<D32>,
}

/// The register's keys before the credit and the payer's, each `top(root, count)`.
pub struct KeyState<'s> {
    pub own: &'s D32,
    pub own_count: u64,
    pub payer: &'s D32,
}

/// Where the two new steps are written: the siblings of the empty leaf at the own count, then at the count plus one.
#[derive(Clone, Debug)]
pub struct Appends {
    pub a: Vec<D32>,
    pub b: Vec<D32>,
}

/// What the step states once its obligations hold: the register's keys after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Obligations {
    pub keys_after: D32,
}

fn predecessor(
    state: &KeyState<'_>,
    signer: &D32,
    relationship: &D32,
    ak: &[u8; PK_BYTES],
    prior: Option<&D32>,
    opened: Option<&Opened>,
) -> Checked<[u8; PK_BYTES]> {
    const NOT: &str = "the EK predecessor is not an authenticated key";
    match (prior, opened) {
        (None, None) => Ok(*ak),
        (None, Some(_)) => Err(Refused("a first step's certificate is checked under the AK")),
        (Some(_), None) => Err(Refused(NOT)),
        (Some(addr), Some(o)) => {
            let e = match o.keys {
                Keys::Own => state.own,
                Keys::Payer => state.payer,
            };
            require(key_holds(e, o.count, o.index, &key_leaf(signer, relationship, addr, &o.key), &o.siblings), NOT)?;
            Ok(o.key)
        }
    }
}

/// The step's part of Core's acceptance check, from the acceptance fact's values (see the module header).
#[allow(clippy::too_many_arguments)]
pub fn obligations(
    f: &AcceptanceFact,
    sender: &Party<'_>,
    recipient: &Party<'_>,
    expected_cleared: &D32,
    expected_sender_child: &D32,
    expected_b_pair: &(D32, D32),
    state: &KeyState<'_>,
    open_a: Option<&Opened>,
    open_b: Option<&Opened>,
    appends: &Appends,
) -> Checked<Obligations> {
    require(f.cleared == *expected_cleared, "the request does not carry the exact validated debit operation")?;
    require(f.devid_a == sender.device && f.devid_b == recipient.device, "the receipt names other parties")?;
    require(f.child_tip == *expected_sender_child, "the receipt is for another step than the debit's successor")?;
    require((f.b_parent, f.b_child) == *expected_b_pair, "the countersign's pair is not B's accepted successor pair")?;
    let relationship = ek::relationship(&sender.device, &recipient.device);
    let prev_a = predecessor(state, &sender.device, &relationship, sender.ak, f.a_prior.as_ref(), open_a)?;
    let prev_b = predecessor(state, &recipient.device, &relationship, recipient.ak, f.b_prior.as_ref(), open_b)?;
    // The keys and messages the fact's signatures verified under are Core's.
    require(f.sender_ak == *sender.ak, "SIG A is not under the payer's AK")?;
    require(f.prev_a == prev_a && f.prev_b == prev_b, "a certificate is not under its side's EK predecessor")?;
    require(
        f.m_cert_a == cert_hash(&f.ek_pk_a, &f.parent_tip)
            && f.m_cert_b == cert_hash(&f.ek_pk_b, &f.parent_tip)
            && f.m_sig_a == a_target(&f.commitment)
            && f.m_sig_b == b_target(&f.commitment, &f.b_parent, &f.b_child),
        "a signature is over another message than Core's check",
    )?;
    let leaf_a = key_leaf(&sender.device, &relationship, &f.a_step, &f.ek_pk_a);
    let leaf_b = key_leaf(&recipient.device, &relationship, &f.b_step, &f.ek_pk_b);
    let mid = key_appended(state.own, state.own_count, &leaf_a, &appends.a)?;
    let keys_after = key_appended(&mid, state.own_count + 1, &leaf_b, &appends.b)?;
    Ok(Obligations { keys_after })
}

/// The bundle's five signatures, each in its own bytes under the key and over the message the fact names (what the
/// segment proofs prove of each, in the segment holding its bytes).
pub fn signatures_hold(a: &Acceptance<'_>, f: &AcceptanceFact) -> bool {
    spx::verifies(&f.sender_ak, a.operation, a.request_sig)
        && spx::verifies(&f.prev_a, &f.m_cert_a, a.ek_cert_a)
        && spx::verifies(&f.ek_pk_a, &f.m_sig_a, a.sig_a)
        && spx::verifies(&f.prev_b, &f.m_cert_b, a.ek_cert_b)
        && spx::verifies(&f.ek_pk_b, &f.m_sig_b, a.sig_b)
}

// ------------------------------------------------------------------------------------------------- EK sync

pub const TAG_EK_SYNC_FACT: &[u8] = b"DSM/economic-proof/fact/ek-sync/v1";

/// One EK step taken in outside a credit (a relationship's ESTABLISH or TERMINATE step, A33), as one facts node
/// proves it: the step's bytes hash to its address and decode as Core decodes them; its predecessor is the key
/// opened in the keys as they stand (or the signer's AK when it names none); its certificate, whose bytes are the
/// step's own, verifies under that key over `ek_pk ‖ h_n`; and the step's key is appended at the count. The
/// verifications are Core's walk's (`resolve_expected_prev_pk`), made once here instead of at each acceptance.
pub struct SyncStep<'a> {
    pub bytes: &'a [u8],
    pub signer: D32,
    pub ak: [u8; PK_BYTES],
    pub opened: Option<Opened>,
    pub append: Vec<D32>,
}

/// The keys after one step is taken in, on the relationship of `signer` and `counterparty`.
pub fn ek_sync_step(e: &D32, count: u64, counterparty: &D32, s: &SyncStep<'_>) -> Checked<D32> {
    let st = ek::step(s.bytes)?;
    let relationship = ek::relationship(&s.signer, counterparty);
    let state = KeyState { own: e, own_count: count, payer: e };
    let opened = s.opened.as_ref().map(|o| Opened { keys: Keys::Own, count, ..o.clone() });
    let prev = predecessor(&state, &s.signer, &relationship, &s.ak, st.prior.as_ref(), opened.as_ref())?;
    require(
        spx::verifies(&prev, &cert_hash(&st.ek_pk, &st.h_n), st.cert),
        "the EK step's certificate does not verify under its predecessor",
    )?;
    key_appended(e, count, &key_leaf(&s.signer, &relationship, &st.addr, &st.ek_pk), &s.append)
}

/// The sync fact: the step at `addr`, signed by `signer` (AK `ak`) on its relationship with `counterparty`, taken
/// into the keys `e`, gives `after`. The count is not named: `e = top(root, count)` binds it, and the facts node that
/// proves the fact checks the empty leaf at that count under `e`.
pub fn ek_sync_fact(signer: &D32, ak: &[u8; PK_BYTES], counterparty: &D32, addr: &D32, e: &D32, after: &D32) -> D32 {
    b3(&[&h(TAG_EK_SYNC_FACT, &[]), signer, ak, counterparty, addr, e, after])
}

// ------------------------------------------------------------------------------------------------- the credit's part

/// One step taken in before the credit: the payer's (else the register's own device's) step at `addr`, after which
/// the keys are `after`.
#[derive(Clone, Debug)]
pub struct Sync {
    pub payer: bool,
    pub addr: D32,
    pub after: D32,
}

/// What a credit step proves of its acceptance from the acceptance fact's values: the steps it takes in first (each
/// owed as a sync fact), each EK predecessor's opening, and the two appends.
#[derive(Clone, Debug)]
pub struct CreditKeys {
    pub fact: AcceptanceFact,
    pub ak_a: [u8; PK_BYTES],
    pub ak_b: [u8; PK_BYTES],
    /// The register's keys before the credit (its parent carry's) and the payer's (the payer's carry's).
    pub own: D32,
    pub payer: D32,
    pub syncs: Vec<Sync>,
    /// The register's key count once the syncs are taken in.
    pub count: u64,
    pub open_a: Option<Opened>,
    pub open_b: Option<Opened>,
    pub appends: Appends,
}

/// The credit's acceptance part: the owed list it starts (sync facts, then the acceptance fact),
/// the keys after, and the digest the step's statement names, over the list, the payer's keys, both AKs, B's
/// successor's embedded parent and the payer's genesis, device and position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreditPart {
    pub list: D32,
    pub keys_after: D32,
    pub digest: D32,
}

impl CreditKeys {
    fn sync_facts(&self, payer_device: &D32, device: &D32) -> (Vec<D32>, D32) {
        let mut e = self.own;
        let mut facts = Vec::new();
        for s in &self.syncs {
            let (signer, ak, counterparty) =
                if s.payer { (payer_device, &self.ak_a, device) } else { (device, &self.ak_b, payer_device) };
            facts.push(ek_sync_fact(signer, ak, counterparty, &s.addr, &e, &s.after));
            e = s.after;
        }
        (facts, e)
    }

    fn digest(&self, list: &D32, payer: &PayerCarry) -> D32 {
        b3(&[list, &self.payer, &self.ak_a, &self.ak_b, &self.fact.b_parent, &payer.genesis, &payer.device, &position_value(payer.position)])
    }

    /// The step's part of Core's check (`obligations`) after the syncs, from the payer's device, the register's
    /// device, the payer's cleared operation and successor tip, and the register's own successor's C.
    pub fn part(&self, payer: &PayerCarry, device: &D32, cleared: &D32, payer_child: &D32, own_c: &D32) -> Checked<CreditPart> {
        let payer_device = &payer.device;
        let (mut facts, e) = self.sync_facts(payer_device, device);
        let state = KeyState { own: &e, own_count: self.count, payer: &self.payer };
        let ob = obligations(
            &self.fact,
            &Party { device: *payer_device, ak: &self.ak_a },
            &Party { device: *device, ak: &self.ak_b },
            cleared,
            payer_child,
            &(self.fact.b_parent, *own_c),
            &state,
            self.open_a.as_ref(),
            self.open_b.as_ref(),
            &self.appends,
        )?;
        facts.push(self.fact.digest());
        let list = crate::facts::list(&facts);
        Ok(CreditPart { list, keys_after: ob.keys_after, digest: self.digest(&list, payer) })
    }

    /// What the step states of these values, checked or not (what a run over them would state if it held): the
    /// digest over the owed list. A harness's lies are refused by the program, not here.
    pub fn stated(&self, payer: &PayerCarry, device: &D32) -> D32 {
        let (mut facts, _) = self.sync_facts(&payer.device, device);
        facts.push(self.fact.digest());
        self.digest(&crate::facts::list(&facts), payer)
    }
}

/// The payer's register at its debit's position: what names the carry the source fact is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayerCarry {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
}
