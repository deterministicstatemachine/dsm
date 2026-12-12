//! A peer transfer's acceptance bundle (`PeerTransferAcceptanceEvidenceV1`), as Core's
//! `verify_peer_transfer_acceptance` checks it (`economic/peer_acceptance.rs`), with each side's EK
//! predecessor taken from authenticated keys ([`crate::ek::Keys`]) in place of Core's walk.
//!
//! The decode is canonical throughout. Core enforces canonical form on the bundle, the receipt and the
//! countersign; it decodes the transfer request leniently (prost skips unknown fields). Here the request
//! is held to the one form the SDK writes (fields 5, 11, 13, 14, 15 ascending, minimal): a request Core
//! would also take in another encoding is refused, never the reverse.
//!
//! Not re-checked here: the receipt's step writes (field 22) beyond their canonical bytes. Core decodes
//! each write's leaf and device-tree path; the commitment both parties signed covers those bytes.

use crate::econ::Refused;
use crate::ek::{self, bytes_field, fields, known, plain_bytes, Field, Keys};
use crate::reference::{h, D32};
use crate::spx;

pub const TAG_PEER_TRANSFER_ACCEPTANCE: &[u8] = b"DSM/peer-transfer-acceptance/v1";
pub const TAG_RECEIPT_COMMIT: &[u8] = b"DSM/receipt-commit";
pub const TAG_RECEIPT_BIND_SESSION: &[u8] = b"DSM/receipt-bind-session";
pub const TAG_RECEIPT_B_CANONICAL: &[u8] = b"DSM/receipt-b-canonical/v1";

type Checked<T> = Result<T, Refused>;

fn require(holds: bool, what: &'static str) -> Checked<()> {
    if holds { Ok(()) } else { Err(Refused(what)) }
}

fn d32(bytes: &[u8], what: &'static str) -> Checked<D32> {
    bytes.try_into().map_err(|_| Refused(what))
}

fn at_most(bytes: &[u8], max: usize, what: &'static str) -> Checked<()> {
    require(bytes.len() <= max, what)
}

/// What the bundle states, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acceptance<'a> {
    /// `H(DSM/peer-transfer-acceptance/v1 ‖ bytes)`: the address the bundle is stored under.
    pub addr: D32,
    /// The exact unsigned operation SIG A signs, and SIG A.
    pub operation: &'a [u8],
    pub request_sig: &'a [u8],
    /// The receipt's commitment, `H(DSM/receipt-commit ‖ canonical receipt)`.
    pub commitment: D32,
    pub devid_a: D32,
    pub devid_b: D32,
    pub parent_tip: D32,
    pub child_tip: D32,
    pub ek_pk_a: [u8; spx::PK_BYTES],
    pub ek_cert_a: &'a [u8],
    pub sig_a: &'a [u8],
    pub ek_pk_b: [u8; spx::PK_BYTES],
    pub ek_cert_b: &'a [u8],
    pub sig_b: &'a [u8],
    pub b_parent: D32,
    pub b_child: D32,
    pub a_prior: Option<D32>,
    pub b_prior: Option<D32>,
}

/// The transfer request: SIG A and the operation bytes it signs.
fn request(bytes: &[u8]) -> Checked<(&[u8], &[u8])> {
    const WHAT: &str = "the transfer request is not in the form the SDK writes";
    let f = fields(bytes, WHAT)?;
    known(&f, &[5, 11, 13, 14, 15], WHAT)?;
    for (n, v) in &f {
        let length_delimited = matches!(v, Field::Bytes(_));
        require(length_delimited == matches!(n, 5 | 11 | 15), WHAT)?;
    }
    let signature = plain_bytes(&f, 5, WHAT)?;
    let operation = plain_bytes(&f, 11, WHAT)?;
    at_most(signature, 65_535, WHAT)?;
    at_most(operation, 65_535, WHAT)?;
    Ok((signature, operation))
}

/// The fields of `ReceiptCommit` that are in its commitment (§4.2.1): 1-7, 10, 21, 22.
const RECEIPT_COMMITTED: [u32; 10] = [1, 2, 3, 4, 5, 6, 7, 10, 21, 22];

/// Decode and re-encode the bundle as Core does, and take what its checks read.
pub fn acceptance(bytes: &[u8]) -> Checked<Acceptance<'_>> {
    const BUNDLE: &str = "the acceptance bundle is not canonical";
    let f = fields(bytes, BUNDLE)?;
    known(&f, &[1, 2, 3, 4, 5], BUNDLE)?;
    let request_bytes = plain_bytes(&f, 1, BUNDLE)?;
    let receipt_bytes = plain_bytes(&f, 2, BUNDLE)?;
    let countersign_bytes = plain_bytes(&f, 3, BUNDLE)?;
    for part in [request_bytes, receipt_bytes, countersign_bytes] {
        at_most(part, 262_144, BUNDLE)?;
    }
    let prior = |n| -> Checked<Option<D32>> {
        bytes_field(&f, n, BUNDLE)?.map(|p| d32(p, "a prior EK step address is not 32 bytes")).transpose()
    };
    let (a_prior, b_prior) = (prior(4)?, prior(5)?);

    let (request_sig, operation) = request(request_bytes)?;

    // The receipt: Core's strict wire check (known fields, fixed and capped lengths, 1-7, 21 and 22 present),
    // then prost's re-encoding equal to the bytes.
    const RECEIPT: &str = "the receipt is not a canonical ReceiptCommit";
    let r = fields(receipt_bytes, RECEIPT)?;
    known(&r, &[1, 2, 3, 4, 5, 6, 7, 10, 12, 13, 14, 15, 16, 17, 21, 22], RECEIPT)?;
    let mut committed = Vec::new();
    for (n, v) in &r {
        let Field::Bytes(value) = v else { return Err(Refused(RECEIPT)) };
        match n {
            1..=7 | 21 => require(value.len() == 32, RECEIPT)?,
            10 | 22 => at_most(value, 128 * 1024, RECEIPT)?,
            _ => at_most(value, 65_535, RECEIPT)?,
        }
        // proto3 omits an empty bytes field; field 22 is a message, written when present even if empty.
        require(!value.is_empty() || *n == 22, RECEIPT)?;
    }
    for n in [1, 2, 3, 4, 5, 6, 7, 21, 22] {
        require(bytes_field(&r, n, RECEIPT)?.is_some(), RECEIPT)?;
    }
    // The canonical receipt is the full one without the fields outside the commitment: fields ascend, so it is
    // the committed fields' own bytes, in order.
    let mut rest = receipt_bytes;
    while !rest.is_empty() {
        let (key, read) = varint(rest)?;
        let (length, read2) = varint(&rest[read..])?;
        let total = read + read2 + usize::try_from(length).map_err(|_| Refused(RECEIPT))?;
        let (field, tail) = rest.split_at(total);
        if RECEIPT_COMMITTED.contains(&u32::try_from(key >> 3).map_err(|_| Refused(RECEIPT))?) {
            committed.extend_from_slice(field);
        }
        rest = tail;
    }
    let commitment = h(TAG_RECEIPT_COMMIT, &[&committed]);
    let get32 = |n| -> Checked<D32> { d32(plain_bytes(&r, n, RECEIPT)?, RECEIPT) };
    let ek_pk_a = ek::key(plain_bytes(&r, 16, RECEIPT)?, "ek_pk_a is not an SPX256f key")?;

    // The countersign: Core's strict wire check (1-5, 7, 8 present, 9 optional, 6 refused) and re-encoding.
    const CS: &str = "the countersign is not a canonical ReceiptCountersignB";
    let c = fields(countersign_bytes, CS)?;
    known(&c, &[1, 2, 3, 4, 5, 7, 8, 9], CS)?;
    for (n, v) in &c {
        let Field::Bytes(value) = v else { return Err(Refused(CS)) };
        match n {
            1 | 2 | 7 | 8 | 9 => require(value.len() == 32, CS)?,
            _ => at_most(value, 65_535, CS)?,
        }
        require(!value.is_empty(), CS)?;
    }
    for n in [1, 2, 3, 4, 5, 7, 8] {
        require(bytes_field(&c, n, CS)?.is_some(), CS)?;
    }
    require(d32(plain_bytes(&c, 1, CS)?, CS)? == commitment, "the countersign is for another receipt commitment")?;

    Ok(Acceptance {
        addr: h(TAG_PEER_TRANSFER_ACCEPTANCE, &[bytes]),
        operation,
        request_sig,
        commitment,
        devid_a: get32(2)?,
        devid_b: get32(3)?,
        parent_tip: get32(4)?,
        child_tip: get32(5)?,
        ek_pk_a,
        ek_cert_a: plain_bytes(&r, 14, RECEIPT)?,
        sig_a: plain_bytes(&r, 12, RECEIPT)?,
        ek_pk_b: ek::key(plain_bytes(&c, 5, CS)?, "ek_pk_b is not an SPX256f key")?,
        ek_cert_b: plain_bytes(&c, 4, CS)?,
        sig_b: plain_bytes(&c, 3, CS)?,
        b_parent: d32(plain_bytes(&c, 7, CS)?, CS)?,
        b_child: d32(plain_bytes(&c, 8, CS)?, CS)?,
        a_prior,
        b_prior,
    })
}

fn varint(bytes: &[u8]) -> Checked<(u64, usize)> {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().enumerate().take(10) {
        value |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(Refused("a varint does not end"))
}

/// `compute_receipt_challenge_response_target(c, c)`: what `sig_a` signs, the session bound to the commitment.
pub fn a_target(commitment: &D32) -> D32 {
    h(TAG_RECEIPT_BIND_SESSION, &[commitment, commitment])
}

/// `compute_receipt_b_canonical_target(c, c, b_parent, b_child)`: what `sig_b` signs.
pub fn b_target(commitment: &D32, b_parent: &D32, b_child: &D32) -> D32 {
    h(TAG_RECEIPT_B_CANONICAL, &[&a_target(commitment), b_parent, b_child])
}

/// The `EkCertStepV1` bytes of a side's new key: its key, its certificate, `h_n` the receipt's parent tip, its
/// predecessor. The SDK records and publishes these as each side's next step (`ek_step_objects`).
pub fn step_bytes(ek_pk: &[u8], cert: &[u8], h_n: &D32, prior: Option<&D32>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut put = |number: u8, value: &[u8]| {
        out.push(number << 3 | 2);
        let mut n = value.len();
        while n >= 0x80 {
            out.push((n as u8 & 0x7F) | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
        out.extend_from_slice(value);
    };
    put(1, ek_pk);
    put(2, cert);
    put(3, h_n);
    if let Some(p) = prior {
        put(4, p);
    }
    out
}

/// One side of the check, as the caller knows it from proven state: the device and its proven AK.
pub struct Party<'k> {
    pub device: D32,
    pub ak: &'k [u8; spx::PK_BYTES],
}

/// Core's acceptance check over a decoded bundle, each EK predecessor from `keys`:
/// - SIG A verifies under A's AK over the exact validated debit operation;
/// - the receipt names A and B and the debit successor's tip;
/// - `ek_cert_a` verifies under A's predecessor key over `ek_pk_a ‖ parent tip`, and `sig_a` under `ek_pk_a`;
/// - the countersign's pair is B's accepted successor pair;
/// - `ek_cert_b` verifies under B's predecessor key over `ek_pk_b ‖ parent tip`, and `sig_b` under `ek_pk_b`.
pub fn check(
    a: &Acceptance<'_>,
    sender: &Party<'_>,
    recipient: &Party<'_>,
    keys: &Keys,
    expected_operation: &[u8],
    expected_sender_child: &D32,
    expected_b_pair: &(D32, D32),
) -> Checked<()> {
    require(a.operation == expected_operation, "the request does not carry the exact validated debit operation")?;
    require(spx::verifies(sender.ak, a.operation, a.request_sig), "SIG A does not verify under the sender's AK")?;
    require(a.devid_a == sender.device && a.devid_b == recipient.device, "the receipt names other parties")?;
    require(a.child_tip == *expected_sender_child, "the receipt is for another step than the debit's successor")?;
    let prev_a = keys.expected(&sender.device, sender.ak, a.a_prior.as_ref())?;
    require(
        spx::verifies(prev_a, &ek::cert_hash(&a.ek_pk_a, &a.parent_tip), a.ek_cert_a),
        "ek_cert_a does not verify under the sender's predecessor key",
    )?;
    require(spx::verifies(&a.ek_pk_a, &a_target(&a.commitment), a.sig_a), "sig_a does not verify")?;
    require((a.b_parent, a.b_child) == *expected_b_pair, "the countersign's pair is not B's accepted successor pair")?;
    let prev_b = keys.expected(&recipient.device, recipient.ak, a.b_prior.as_ref())?;
    require(
        spx::verifies(prev_b, &ek::cert_hash(&a.ek_pk_b, &a.parent_tip), a.ek_cert_b),
        "ek_cert_b does not verify under the recipient's predecessor key",
    )?;
    require(
        spx::verifies(&a.ek_pk_b, &b_target(&a.commitment, &a.b_parent, &a.b_child), a.sig_b),
        "sig_b does not verify",
    )
}
