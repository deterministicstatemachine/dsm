//! A peer credit's facts (research build).
//!
//! The portable carry proves a credit without the acceptance bundle's five signatures (the payer's kept request
//! signature, the two receipt signatures by the one-time keys and the two key certificates): both parties verify them
//! natively when the payment is made, and the carry establishes, in proof, every economic fact Core's check takes
//! from outside the bundle (the payer's debit step, its recipient, asset and amount, no authority policy on the
//! payer's transfer, single consumption). What stays here for the carry is the **source fact** ([`source`]): the
//! payer's carry, owing nothing, at its debit, holding the payer's debit statement.
//!
//! The **acceptance fact** ([`AcceptanceFact`]) is the standalone bundle segment program's (`guests/bundle_seg.py`,
//! [`crate::bundle_seg_program`]): what Core's `verify_peer_transfer_acceptance` decodes the bundle to, and the key and
//! message each of its five signatures verifies under. No proof of the carry reads it.
use crate::acceptance::{Acceptance, a_target, b_target};
use crate::ek::{self, cert_hash};
use crate::econ::TAG_OPERATION_DIGEST;
use crate::reference::{D32, h};
use crate::spx::{self, PK_BYTES};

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
/// `terms` (cells 20-21: its debit's statement, which itself names that genesis, device and position).
pub fn source(network: &D32, genesis: &D32, device: &D32, position: u64, terms: &D32) -> D32 {
    b3(&[&h(TAG_SOURCE_FACT, &[]), network, genesis, device, &position_value(position), terms])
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

/// The bundle's five signatures, each in its own bytes under the key and over the message the fact names (what the
/// segment proofs prove of each, in the segment holding its bytes).
pub fn signatures_hold(a: &Acceptance<'_>, f: &AcceptanceFact) -> bool {
    spx::verifies(&f.sender_ak, a.operation, a.request_sig)
        && spx::verifies(&f.prev_a, &f.m_cert_a, a.ek_cert_a)
        && spx::verifies(&f.ek_pk_a, &f.m_sig_a, a.sig_a)
        && spx::verifies(&f.prev_b, &f.m_cert_b, a.ek_cert_b)
        && spx::verifies(&f.ek_pk_b, &f.m_sig_b, a.sig_b)
}

/// The payer's register at its debit's position: what names the carry the source fact is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayerCarry {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
}
