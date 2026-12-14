//! One step of a device's economic register as DSM Core checks it, for the first operation the step proof covers: a
//! transfer the device pays (DSM Amendment A46). A port of what a peer runs on a payer's step, from the bytes a peer
//! reads: `economic::peer_lineage::Verifier::{authenticate, full_step}` and `economic::lineage::advance_validated`
//! with the constructors before them, at `origin/main` 0c675dacc. Every function names its Core original, and
//! `tests/econ.rs` holds the port to the bytes and digests Core's own test made
//! (`dsm/tests/vectors/economic_debit_step.bin`).
//!
//! The port accepts nothing Core refuses. It refuses more: it covers one shape of each object, and a step outside
//! them has no reference yet.
//! - The operation is a `Transfer` to another device, with no authority policy, of the native token (`ERA_POLICY`).
//! - The witness is one balance mutation and no credit source.
//! - The authority evidence is one delegation and one device tree transition, the shape of a device that has not
//!   rotated its tree.
//! - The claim is a single-root claim, schema 2.

use crate::reference::{ABSENT_LEAF, D32, HEIGHT, econ_leaf, econ_node, get_bit, h};
use crate::spx;

// ── common/domain_tags ──────────────────────────────────────────────────────

pub const TAG_ROOT_CLAIM_SIGN: &[u8] = b"DSM/economic-root-claim-sign/v1";
pub const TAG_ROOT_CLAIM_ENVELOPE: &[u8] = b"DSM/economic-root-claim-envelope/v1";
pub const TAG_CELL_ENTRY: &[u8] = b"DSM/storage/cell-entry/v1";
pub const TAG_ADMISSION_MANIFEST: &[u8] = b"DSM/economic-admission-manifest/v1";
pub const TAG_TRANSITION_WITNESS: &[u8] = b"DSM/economic-transition-witness/v1";
pub const TAG_AUTHORITY_EVIDENCE: &[u8] = b"DSM/economic-authority-evidence/v1";
pub const TAG_SUCCESSOR_EVIDENCE: &[u8] = b"DSM/economic-dsm-successor-evidence/v1";
pub const TAG_OPERATION_DIGEST: &[u8] = b"DSM/economic-operation-digest/dsm/v1";
pub const TAG_OPERATION_ID: &[u8] = b"DSM/economic-operation-id/dsm/v2";
pub const TAG_SUBSTRATE_SIGN: &[u8] = b"DSM/economic-substrate-sign/v1";
pub const TAG_CHAIN_TIP: &[u8] = b"DSM/relationship-chain-tip/v2";
pub const TAG_POLICY: &[u8] = b"DSM/policy";
pub const TAG_BALANCE_KEY: &[u8] = b"DSM/economic-balance-key/v1";
pub const TAG_LEAF_STATE: &[u8] = b"DSM/economic-leaf-state/v1";
pub const TAG_GENESIS: &[u8] = b"DSM/genesis/v3";
pub const TAG_DEVID: &[u8] = b"DSM/devid";
pub const TAG_DELEGATION: &[u8] = b"DSM/devtree-delegation";
pub const TAG_DELEGATION_SIGN: &[u8] = b"DSM/devtree-delegation-sign";
pub const TAG_TRANSITION: &[u8] = b"DSM/devtree-transition";
pub const TAG_TRANSITION_SIGN: &[u8] = b"DSM/devtree-transition-sign";
pub const TAG_DELEGATION_SENTINEL: &[u8] = b"DSM/devtree-delegation/genesis-sentinel/v1";
pub const TAG_TRANSITION_SENTINEL: &[u8] = b"DSM/devtree-transition/genesis-sentinel/v1";
pub const TAG_DEV_LEAF: &[u8] = b"DSM/dev-leaf";
pub const TAG_DEV_MERKLE: &[u8] = b"DSM/dev-merkle";
/// DSM Amendment A46 (not in force): the tag of the activation commitment `c_0`.
pub const TAG_ACTIVATION: &[u8] = b"DSM/economic-proof/activation/v1";

// ── ccb ─────────────────────────────────────────────────────────────────────

pub const CLASS_GENESIS_PARAMS: u16 = 0x0018;
pub const CLASS_DELEGATION: u16 = 0x0019;
pub const CLASS_TRANSITION: u16 = 0x001A;
pub const CLASS_CLAIM_BODY: u16 = 0x001B;
pub const CLASS_MANIFEST: u16 = 0x001C;
pub const CLASS_WITNESS: u16 = 0x001D;
pub const CLASS_MUTATION: u16 = 0x001E;
pub const CLASS_BALANCE: u16 = 0x001F;
/// `sigalg::SPHINCS_PLUS_SPX256F`, the one signature algorithm.
pub const SPX256F: u16 = 0x0002;
/// `role::DEVICE_TREE_ROOT_PROGRESSION` at `role::BETA_ROLE_VERSION`.
pub const ROLE_ROOT_PROGRESSION: (u16, u16) = (0x0001, 1);
/// `claim_envelope::MAX_KEY_OR_SIG_BYTES`.
pub const MAX_KEY_OR_SIG_BYTES: usize = 65_535;
/// `Operation::Transfer`'s tag.
pub const OP_TRANSFER: u8 = 39;
/// `core::token::era_policy::era_policy_bytes`: the native token's `TokenPolicyV3`. Its blob's flags byte is 3, burn
/// and transferable, so `parse_token_policy` reads it as transferable.
pub const ERA_POLICY: [u8; 40] = [
    0x0A, 0x26, 3, 0, 0, 3, 1, 3, b'E', b'R', b'A', 0, 3, b'E', b'R', b'A', 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07,
    0x46, 0xA5, 0x28, 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0,
];

/// Why a step is refused: the check, in Core's words where Core names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused(pub &'static str);

type Checked<T> = Result<T, Refused>;

fn require(holds: bool, what: &'static str) -> Checked<()> {
    if holds { Ok(()) } else { Err(Refused(what)) }
}

/// `ccb::decode::Cursor`: big-endian integers, no padding, every byte accounted for.
struct Cursor<'a> {
    bytes: &'a [u8],
    what: &'static str,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], what: &'static str) -> Self {
        Self { bytes, what }
    }
    fn take(&mut self, n: usize) -> Checked<&'a [u8]> {
        let (head, rest) = self.bytes.split_at_checked(n).ok_or(Refused(self.what))?;
        self.bytes = rest;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Checked<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Refused(self.what))
    }
    fn digest(&mut self) -> Checked<D32> {
        self.array()
    }
    fn u8(&mut self) -> Checked<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Checked<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u32(&mut self) -> Checked<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Checked<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn u32_le(&mut self) -> Checked<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    /// A length as four big-endian bytes, then that many bytes (`push_bytes`).
    fn bytes(&mut self) -> Checked<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    /// A length as four little-endian bytes, then that many bytes (`Operation::to_bytes`).
    fn bytes_le(&mut self) -> Checked<&'a [u8]> {
        let n = self.u32_le()? as usize;
        self.take(n)
    }
    fn envelope(&mut self, class: u16, schema: u16) -> Checked<()> {
        require(self.u16()? == class && self.u16()? == schema, self.what)
    }
    fn end(&self) -> Checked<()> {
        require(self.bytes.is_empty(), self.what)
    }
}

/// The fields of a protobuf message whose every field is length-delimited, in the one form `prost` writes: ascending
/// field numbers below 16, minimal lengths, nothing else. A message Core accepts decodes and re-encodes to its own
/// bytes, so it is in this form. `repeated` names the fields that may recur. An empty field that is written is
/// returned as written: whether it may be is its caller's check.
fn proto_fields<'a>(mut bytes: &'a [u8], repeated: &[u8], what: &'static str) -> Checked<Vec<(u8, &'a [u8])>> {
    let mut fields: Vec<(u8, &[u8])> = Vec::new();
    while let Some((&tag, rest)) = bytes.split_first() {
        require(tag & 7 == 2 && tag < 0x80 && tag >> 3 != 0, what)?;
        let number = tag >> 3;
        if let Some(&(last, _)) = fields.last() {
            require(number > last || (number == last && repeated.contains(&number)), what)?;
        }
        let mut length = 0u64;
        let mut read = 0;
        loop {
            let byte = *rest.get(read).ok_or(Refused(what))?;
            require(read < 5, what)?;
            length |= u64::from(byte & 0x7F) << (7 * read);
            read += 1;
            if byte & 0x80 == 0 {
                // A minimal length ends in a nonzero byte, unless it is the one byte of a zero.
                require(byte != 0 || read == 1, what)?;
                break;
            }
        }
        let length = usize::try_from(length).map_err(|_| Refused(what))?;
        let (value, rest) = rest[read..].split_at_checked(length).ok_or(Refused(what))?;
        fields.push((number, value));
        bytes = rest;
    }
    Ok(fields)
}

/// The one occurrence of a `bytes` field that is not optional: absent when empty, as `prost` leaves it out.
fn proto_bytes<'a>(fields: &[(u8, &'a [u8])], number: u8, what: &'static str) -> Checked<&'a [u8]> {
    match fields.iter().find(|(n, _)| *n == number) {
        None => Ok(&[]),
        Some((_, value)) => {
            require(!value.is_empty(), what)?;
            Ok(value)
        }
    }
}

fn known(fields: &[(u8, &[u8])], highest: u8, what: &'static str) -> Checked<()> {
    require(fields.iter().all(|(n, _)| *n <= highest), what)
}

fn d32(bytes: &[u8], what: &'static str) -> Checked<D32> {
    bytes.try_into().map_err(|_| Refused(what))
}

// ── economic/claim.rs, economic/claim_envelope.rs ───────────────────────────

/// `EconomicRootClaimBody`, with what `decode_and_verify_economic_root_claim` derives of its envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub root: D32,
    pub manifest_addr: D32,
    pub storage_set_id: D32,
    pub key: [u8; spx::PK_BYTES],
    pub att_a: D32,
    /// `signing_digest`: what the claimant signs.
    pub sign_digest: D32,
    /// `economic_root_claim_envelope_digest`, the claim's reference.
    pub claim_ref: D32,
    /// `storage_cell::entry_digest`: the digest a register member recognizes the claim by.
    pub entry_digest: D32,
}

/// `decode_registered_economic_claim` on a single-root claim, without its signature check: the claimant's signature
/// of `sign_digest` under `key` is returned as owed.
pub fn claim(envelope: &[u8]) -> Checked<(Claim, &[u8])> {
    const WHAT: &str = "the claim envelope does not decode";
    require(!envelope.is_empty(), WHAT)?;
    let fields = proto_fields(envelope, &[], WHAT)?;
    known(&fields, 2, WHAT)?;
    let (body, signature) = (proto_bytes(&fields, 1, WHAT)?, proto_bytes(&fields, 2, WHAT)?);
    require(!body.is_empty() && body.len() <= MAX_KEY_OR_SIG_BYTES, WHAT)?;
    require(!signature.is_empty() && signature.len() <= MAX_KEY_OR_SIG_BYTES, WHAT)?;
    let mut c = Cursor::new(body, "the claim body does not decode");
    c.envelope(CLASS_CLAIM_BODY, 2)?;
    let (genesis, device, position, root) = (c.digest()?, c.digest()?, c.u64()?, c.digest()?);
    let (manifest_addr, storage_set_id) = (c.digest()?, c.digest()?);
    require(c.u16()? == SPX256F, "the claim's signature algorithm is unknown")?;
    let key: [u8; spx::PK_BYTES] = c
        .bytes()?
        .try_into()
        .map_err(|_| Refused("the claim's key is not its algorithm's length"))?;
    let att_a = c.digest()?;
    c.end()?;
    require(h(TAG_DEVID, &[&key, &att_a]) == device, "KeyIsNotTheNamedDevices")?;
    let claim = Claim {
        genesis,
        device,
        position,
        root,
        manifest_addr,
        storage_set_id,
        key,
        att_a,
        sign_digest: h(TAG_ROOT_CLAIM_SIGN, &[body]),
        claim_ref: h(TAG_ROOT_CLAIM_ENVELOPE, &[envelope]),
        entry_digest: h(TAG_CELL_ENTRY, &[envelope]),
    };
    Ok((claim, signature))
}

/// `EconomicAdmissionManifest` over a DSM successor, with no provenance evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub authority_position: D32,
    pub witness_addr: D32,
    pub authority_addr: D32,
    pub successor_addr: D32,
    /// `addr`.
    pub addr: D32,
}

/// `decode_admission_manifest`, for the manifest of a step that credits nothing.
pub fn manifest(bytes: &[u8]) -> Checked<Manifest> {
    let mut c = Cursor::new(bytes, "the manifest does not decode");
    c.envelope(CLASS_MANIFEST, 1)?;
    let (authority_position, witness_addr, authority_addr) = (c.digest()?, c.digest()?, c.digest()?);
    require(c.u8()? == 1, "SubstrateKindMismatch")?;
    let successor_addr = c.digest()?;
    require(c.u8()? == 0, "the manifest names two substrates")?;
    require(c.u32()? == 0, "ManifestProvenanceIndexMismatch")?;
    c.end()?;
    Ok(Manifest {
        authority_position,
        witness_addr,
        authority_addr,
        successor_addr,
        addr: h(TAG_ADMISSION_MANIFEST, &[bytes]),
    })
}

/// A manifest's bytes, as `manifest` decodes them: what a test that changes an address rebuilds.
pub fn manifest_bytes(authority_position: &D32, witness_addr: &D32, authority_addr: &D32, successor_addr: &D32) -> Vec<u8> {
    let mut b = [CLASS_MANIFEST.to_be_bytes(), 1u16.to_be_bytes()].concat();
    b.extend([&authority_position[..], witness_addr, authority_addr, &[1], successor_addr, &[0], &[0; 4]].concat());
    b
}

// ── economic/witness.rs, economic/mutation.rs, economic/state.rs ────────────

/// `EconomicTransitionWitness` of one balance mutation: the asset, the amount before, the amount after (zero when
/// the leaf is removed) and the leaf's siblings, deepest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub root_prev: D32,
    pub root: D32,
    pub operation_id: D32,
    pub operation_digest: D32,
    pub policy_commit: D32,
    pub before: u64,
    pub after: u64,
    pub siblings: Vec<D32>,
    /// `immutable_inner` of the witness's bytes under its namespace.
    pub addr: D32,
}

fn balance(c: &mut Cursor<'_>) -> Checked<(D32, u64)> {
    c.envelope(CLASS_BALANCE, 1)?;
    let (policy_commit, amount) = (c.digest()?, c.u64()?);
    require(amount != 0, "ZeroBalanceLeafMustBeAbsent")?;
    Ok((policy_commit, amount))
}

/// `decode_transition_witness`, for a witness whose write set is a pure debit's (`verify_operation_write_set`: one
/// balance mutation from a balance, no consumed source, no credit source).
pub fn witness(bytes: &[u8]) -> Checked<Witness> {
    const WHAT: &str = "the witness does not decode";
    let mut c = Cursor::new(bytes, WHAT);
    c.envelope(CLASS_WITNESS, 2)?;
    let (root_prev, root, operation_id, operation_digest) = (c.digest()?, c.digest()?, c.digest()?, c.digest()?);
    require(c.u32()? == 1, "a pure debit is exactly one balance mutation")?;
    c.envelope(CLASS_MUTATION, 1)?;
    require(c.u8()? == 1, "mutation shape outside this operation's write set")?;
    let (policy_commit, before) = balance(&mut c)?;
    let after = match c.u8()? {
        0 => 0,
        1 => {
            let (asset, after) = balance(&mut c)?;
            require(asset == policy_commit, "MutationClassMismatch")?;
            after
        }
        _ => return Err(Refused(WHAT)),
    };
    let siblings = (0..HEIGHT).map(|_| c.digest()).collect::<Checked<Vec<D32>>>()?;
    require(c.u32()? == 0, "a pure debit has no credit to fund")?;
    c.end()?;
    Ok(Witness {
        root_prev,
        root,
        operation_id,
        operation_digest,
        policy_commit,
        before,
        after,
        siblings,
        addr: h(TAG_TRANSITION_WITNESS, &[bytes]),
    })
}

/// A witness's bytes, as `witness` decodes them.
pub fn witness_bytes(w: &Witness) -> Vec<u8> {
    let balance = |amount: u64| [&CLASS_BALANCE.to_be_bytes()[..], &1u16.to_be_bytes(), &w.policy_commit, &amount.to_be_bytes()].concat();
    let mut b = [CLASS_WITNESS.to_be_bytes(), 2u16.to_be_bytes()].concat();
    b.extend([&w.root_prev[..], &w.root, &w.operation_id, &w.operation_digest, &1u32.to_be_bytes()].concat());
    b.extend([&CLASS_MUTATION.to_be_bytes()[..], &1u16.to_be_bytes(), &[1]].concat());
    b.extend(balance(w.before));
    if w.after == 0 {
        b.push(0);
    } else {
        b.push(1);
        b.extend(balance(w.after));
    }
    w.siblings.iter().for_each(|s| b.extend(s));
    b.extend(0u32.to_be_bytes());
    b
}

/// `keys::balance_key`.
pub fn balance_key(genesis: &D32, device: &D32, policy_commit: &D32) -> D32 {
    h(TAG_BALANCE_KEY, &[genesis, device, policy_commit])
}

/// A balance leaf's node: `econ_leaf` of its key and `EconomicLeafState::leaf_value`, or the absent leaf at zero.
pub fn balance_leaf(key: &D32, policy_commit: &D32, amount: u64) -> D32 {
    if amount == 0 {
        return ABSENT_LEAF;
    }
    let mut state = Vec::with_capacity(44);
    state.extend(CLASS_BALANCE.to_be_bytes());
    state.extend(1u16.to_be_bytes());
    state.extend(policy_commit);
    state.extend(amount.to_be_bytes());
    econ_leaf(key, &h(TAG_LEAF_STATE, &[&state]))
}

/// `tree::empty_economic_root`: the empty tree's root, the activation root `ρ_0`.
pub fn empty_root() -> D32 {
    (0..HEIGHT).fold(ABSENT_LEAF, |node, _| econ_node(&node, &node))
}

/// DSM Amendment A46 (not in force): `c_0 = H(DSM/economic-proof/activation/v1 ‖ N ‖ G ‖ DevID ‖ ρ_0)`, what the
/// first position's proof names in place of a parent's commitment.
pub fn activation_commitment(network: &D32, genesis: &D32, device: &D32) -> D32 {
    h(TAG_ACTIVATION, &[network, genesis, device, &empty_root()])
}

/// `tree::root_from_path`: the root over `leaf` at `key`, its siblings deepest first.
pub fn root_from_path(key: &D32, leaf: D32, siblings: &[D32]) -> D32 {
    siblings.iter().enumerate().fold(leaf, |current, (i, sibling)| {
        if get_bit(key, HEIGHT - 1 - i) == 0 {
            econ_node(&current, sibling)
        } else {
            econ_node(sibling, &current)
        }
    })
}

// ── types/operations.rs, economic/successor_evidence.rs ─────────────────────

/// A transfer the successor evidence carries, and what `verify_dsm_successor_evidence` derives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Successor {
    pub to_device: D32,
    pub to_genesis: D32,
    pub amount: u64,
    /// The amount's second half, which Core carries and does not read.
    pub locked: u64,
    pub policy_commit: D32,
    pub terms_commitment: D32,
    /// `dsm_operation_digest` of the operation's bytes as carried, its own signature among them.
    pub operation_digest: D32,
    /// `dsm_operation_digest` of `with_cleared_signature().to_bytes()`: what a payee compares.
    pub cleared_operation_digest: D32,
    /// `relationship_chain_tip_v2`.
    pub c_dsm_plus: D32,
    /// `substrate_signing_digest`: what the device's key signs.
    pub sign_digest: D32,
    /// `successor_evidence_addr`.
    pub addr: D32,
    /// The operation's own signature, which the operation digest hashes.
    pub operation_signature: Vec<u8>,
    /// The `OnlineChecked` authority policy the transfer declares, if any: its policy id and anchor set id.
    pub authority_policy: Option<(D32, D32)>,
}

/// `AUTHORITY_POLICY_TAG_V1` and `AuthorityMode::OnlineChecked`'s tag (`types/operations.rs`).
pub const AUTHORITY_POLICY_TAG_V1: u8 = 1;
pub const AUTHORITY_MODE_ONLINE_CHECKED: u8 = 0;
/// The tail an authority policy appends after a transfer's signature: its tag, its mode, its two 32-byte ids.
pub const AUTHORITY_TAIL_BYTES: usize = 74;

/// `AuthorityPolicy::append_canonical` of an `OnlineChecked` policy, empty when none is declared.
pub fn authority_tail(policy: Option<&(D32, D32)>) -> Vec<u8> {
    match policy {
        None => Vec::new(),
        Some((id, anchors)) => {
            let mut out = vec![AUTHORITY_POLICY_TAG_V1, AUTHORITY_MODE_ONLINE_CHECKED];
            for v in [id, anchors] {
                out.extend(32u32.to_le_bytes());
                out.extend(v);
            }
            out
        }
    }
}

/// The length of one SPHINCS+-256f signature, which a wallet's transfer carries as the operation's own signature.
/// Core holds the field to no length, and neither does [`successor`].
pub const OPERATION_SIGNATURE_LEN: usize = 49_856;

/// `substrate_signing_digest`: what the device's key signs for its successor.
pub fn substrate_sign_digest(genesis: &D32, device: &D32, c_dsm_plus: &D32, operation_digest: &D32) -> D32 {
    h(TAG_SUBSTRATE_SIGN, &[genesis, device, c_dsm_plus, operation_digest])
}

/// The digest of a transfer of the native token with its signature empty, from its fields: `Operation::to_bytes` of
/// `Transfer` with the authority policy `policy` (none, or `OnlineChecked`), under the operation digest's tag. The
/// step program builds the same bytes.
pub fn cleared_transfer_digest(
    to_device: &D32,
    to_genesis: &D32,
    amount: u64,
    locked: u64,
    terms_commitment: &D32,
    policy: Option<&(D32, D32)>,
) -> D32 {
    transfer_digest(to_device, to_genesis, amount, locked, terms_commitment, &[], policy)
}

/// The digest of that transfer carrying `signature`: the operation digest the step program hashes in one pass.
pub fn transfer_digest(
    to_device: &D32,
    to_genesis: &D32,
    amount: u64,
    locked: u64,
    terms_commitment: &D32,
    signature: &[u8],
    policy: Option<&(D32, D32)>,
) -> D32 {
    let commit = h(TAG_POLICY, &[&ERA_POLICY]);
    let mut op = vec![OP_TRANSFER];
    for field in [
        &to_device[..],
        &to_genesis[..],
        &[amount.to_le_bytes(), locked.to_le_bytes()].concat(),
        &commit,
        terms_commitment,
        &ERA_POLICY,
        signature,
    ] {
        op.extend((field.len() as u32).to_le_bytes());
        op.extend(field);
    }
    op.extend(authority_tail(policy));
    h(TAG_OPERATION_DIGEST, &[&op])
}

/// `verify_dsm_successor_evidence` over a transfer, without its signature check: the signature of `sign_digest` is
/// returned as owed. The transfer is one `verify_operation_write_set` takes as a debit of the native token:
/// `moved_token_policy` holds, the recipient is 32 bytes, and it carries no authority policy or `OnlineChecked`
/// (Core's classifier: an online transfer with a debit write set; an `OfflineBearerRequired` one has no economic
/// write set and is refused).
pub fn successor<'a>(evidence: &'a [u8], genesis: &D32, device: &D32) -> Checked<(Successor, &'a [u8])> {
    const WHAT: &str = "the successor evidence does not decode";
    let fields = proto_fields(evidence, &[], WHAT)?;
    known(&fields, 8, WHAT)?;
    let rel_key = d32(proto_bytes(&fields, 1, WHAT)?, WHAT)?;
    let embedded_parent = d32(proto_bytes(&fields, 2, WHAT)?, WHAT)?;
    let counterparty = d32(proto_bytes(&fields, 3, WHAT)?, WHAT)?;
    let operation = proto_bytes(&fields, 4, WHAT)?;
    let entropy = proto_bytes(&fields, 5, WHAT)?;
    // An optional field is written even when empty, and the commitment tells the two apart.
    let encapsulated = fields.iter().find(|(n, _)| *n == 6).map(|(_, value)| *value);
    let c_dsm_plus = d32(proto_bytes(&fields, 7, WHAT)?, WHAT)?;
    let signature = proto_bytes(&fields, 8, WHAT)?;
    // Core holds the operation and the entropy to no length; the evidence is a storage object, and that is its one.
    require(evidence.len() as u64 <= crate::successor_stream::MAX_EVIDENCE_BYTES, WHAT)?;

    let length = |bytes: &[u8]| (bytes.len() as u32).to_le_bytes();
    let mut tip = blake3::Hasher::new();
    for part in [TAG_CHAIN_TIP, &[0], &rel_key, &embedded_parent, &counterparty] {
        tip.update(part);
    }
    tip.update(&length(operation)).update(operation);
    tip.update(&length(entropy)).update(entropy);
    match encapsulated {
        Some(enc) => tip.update(&[1]).update(&length(enc)).update(enc),
        None => tip.update(&[0]),
    };
    require(*tip.finalize().as_bytes() == c_dsm_plus, "CommitmentMismatch")?;

    // `Operation::from_bytes`, tag 39, and that the bytes are the operation's own encoding.
    let mut c = Cursor::new(operation, "the operation does not decode as a transfer");
    require(c.u8()? == OP_TRANSFER, "the operation is not a transfer")?;
    let to_device = d32(c.bytes_le()?, "MalformedRecipient")?;
    let to_genesis = d32(c.bytes_le()?, c.what)?;
    let amount: [u8; 16] = c.bytes_le()?.try_into().map_err(|_| Refused(c.what))?;
    let policy_commit = d32(c.bytes_le()?, c.what)?;
    let terms_commitment = d32(c.bytes_le()?, c.what)?;
    let token_policy = c.bytes_le()?;
    let cleared_len = operation.len() - c.bytes.len();
    // The operation's own signature field: Core reads it as bytes of any length on this path and checks no
    // signature in it, and so does the proof (guests/succ_seg.py reads the field as a run).
    let operation_signature = c.bytes_le()?;
    // `Operation::from_bytes`'s authority-policy tail: none, or tag 1, a mode, two 32-byte ids, and nothing after.
    let authority_policy = if c.bytes.is_empty() {
        None
    } else {
        require(c.u8()? == AUTHORITY_POLICY_TAG_V1, "unknown authority_policy tag")?;
        let mode = c.u8()?;
        require(mode <= 1, "bad authority_policy mode")?;
        let id = d32(c.bytes_le()?, "authority_policy policy_id must be 32 bytes")?;
        let anchors = d32(c.bytes_le()?, "authority_policy anchor_set_id must be 32 bytes")?;
        require(c.bytes.is_empty(), "the operation does not decode as a transfer")?;
        require(mode == AUTHORITY_MODE_ONLINE_CHECKED, "NoEconomicWriteSet")?;
        Some((id, anchors))
    };
    let tail = authority_tail(authority_policy.as_ref());
    let half = |b: &[u8]| b.try_into().map(u64::from_le_bytes).map_err(|_| Refused(c.what));
    let (amount, locked) = (half(&amount[..8])?, half(&amount[8..])?);

    // `moved_token_policy`: the policy carried is the token's, parses, and lets the token move.
    require(
        h(TAG_POLICY, &[token_policy]) == policy_commit,
        "TokenPolicyNotTheToken",
    )?;
    require(
        token_policy == ERA_POLICY,
        "a token other than the native one has no reference here",
    )?;
    require(
        to_device != *device,
        "a transfer to the device itself is a credit, with no reference here",
    )?;

    let operation_digest = h(TAG_OPERATION_DIGEST, &[operation]);
    let cleared_operation_digest = h(TAG_OPERATION_DIGEST, &[&operation[..cleared_len], &[0; 4], &tail]);
    require(
        cleared_operation_digest
            == cleared_transfer_digest(&to_device, &to_genesis, amount, locked, &terms_commitment, authority_policy.as_ref()),
        "the operation is not the transfer its fields encode",
    )?;
    require(
        operation_digest
            == transfer_digest(
                &to_device,
                &to_genesis,
                amount,
                locked,
                &terms_commitment,
                operation_signature,
                authority_policy.as_ref(),
            ),
        "the operation is not the transfer its fields encode",
    )?;
    let sign_digest = substrate_sign_digest(genesis, device, &c_dsm_plus, &operation_digest);
    let successor = Successor {
        to_device,
        to_genesis,
        amount,
        locked,
        policy_commit,
        terms_commitment,
        operation_digest,
        cleared_operation_digest,
        c_dsm_plus,
        sign_digest,
        addr: h(TAG_SUCCESSOR_EVIDENCE, &[evidence]),
        operation_signature: operation_signature.to_vec(),
        authority_policy,
    };
    Ok((successor, signature))
}

// ── economic/authority_evidence.rs, core/identity/authority_resolver.rs ─────

/// What `verify_authority_evidence` proves, with the two signing digests it checks signatures of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authority {
    /// The proven key: the device's, whose id is in the device tree at the position.
    pub key: [u8; spx::PK_BYTES],
    pub network: Vec<u8>,
    /// The genesis root key and the delegation it signs.
    pub root_key: [u8; spx::PK_BYTES],
    pub delegation_sign_digest: D32,
    /// The delegated key and the device tree transition it signs.
    pub delegated_key: [u8; spx::PK_BYTES],
    pub transition_sign_digest: D32,
    /// `authority_evidence_addr`.
    pub addr: D32,
}

fn signed_object<'a>(object: &'a [u8], what: &'static str) -> Checked<(&'a [u8], &'a [u8])> {
    let fields = proto_fields(object, &[], what)?;
    known(&fields, 2, what)?;
    Ok((proto_bytes(&fields, 1, what)?, proto_bytes(&fields, 2, what)?))
}

fn spx_key(c: &mut Cursor<'_>) -> Checked<[u8; spx::PK_BYTES]> {
    require(c.u16()? == SPX256F, "UnknownSignatureAlg")?;
    c.bytes()?.try_into().map_err(|_| Refused("KeyLengthMismatch"))
}

/// `DevTreeProof::from_bytes` and `verify`: the device id's leaf folds to `root`.
fn in_device_tree(proof: &[u8], device: &D32, root: &D32) -> Checked<()> {
    const WHAT: &str = "inclusion proof does not parse";
    let mut c = Cursor::new(proof, WHAT);
    let count = c.u32_le()? as usize;
    let leaf_to_root = match c.u8()? {
        0 => 0u8,
        1 => 1,
        _ => return Err(Refused(WHAT)),
    };
    require(c.u32_le()? as usize == count, WHAT)?;
    let packed = c.take(count.div_ceil(8))?;
    require(
        count.is_multiple_of(8) || packed[packed.len() - 1] >> (count % 8) == 0,
        WHAT,
    )?;
    require(c.bytes.len() as u64 == count as u64 * 32, WHAT)?;
    let mut siblings = (0..count).map(|_| c.digest()).collect::<Checked<Vec<D32>>>()?;
    if leaf_to_root == 0 {
        siblings.reverse();
    }
    let mut acc = h(TAG_DEV_LEAF, &[device]);
    for (i, sibling) in siblings.iter().enumerate() {
        acc = if packed[i / 8] >> (i % 8) & 1 == 1 {
            h(TAG_DEV_MERKLE, &[sibling, &acc])
        } else {
            h(TAG_DEV_MERKLE, &[&acc, sibling])
        };
    }
    require(acc == *root, "P4: the device is not in the tree at the position")
}

/// `verify_authority_evidence` at `position`, for evidence of one delegation and one transition, without its two
/// signature checks: the delegation's by the root key and the transition's by the delegated key are returned as
/// owed, in that order.
pub fn authority<'a>(
    evidence: &'a [u8],
    genesis: &D32,
    device: &D32,
    position: &D32,
) -> Checked<(Authority, [&'a [u8]; 2])> {
    const WHAT: &str = "the authority evidence does not decode";
    let fields = proto_fields(evidence, &[2, 3], WHAT)?;
    known(&fields, 6, WHAT)?;
    let params = proto_bytes(&fields, 1, WHAT)?;
    let one = |number: u8, what: &'static str| -> Checked<&'a [u8]> {
        let mut found = fields.iter().filter(|(n, _)| *n == number);
        match (found.next(), found.next()) {
            (Some((_, object)), None) => Ok(object),
            _ => Err(Refused(what)),
        }
    };
    let (delegation, delegation_signature) = signed_object(
        one(
            2,
            "authority evidence of other than one delegation has no reference here",
        )?,
        WHAT,
    )?;
    let (transition, transition_signature) = signed_object(
        one(
            3,
            "authority evidence of other than one transition has no reference here",
        )?,
        WHAT,
    )?;
    let inclusion = proto_bytes(&fields, 4, WHAT)?;
    let key = proto_bytes(&fields, 5, WHAT)?;
    let att_a = d32(proto_bytes(&fields, 6, WHAT)?, "atta is not 32 bytes")?;

    // P0: the genesis the parameters recompute to, and its root key.
    let mut c = Cursor::new(params, "genesis params do not decode");
    c.envelope(CLASS_GENESIS_PARAMS, 1)?;
    let _nonce = c.digest()?;
    let network = c.bytes()?.to_vec();
    let _genesis_version = c.u32()?;
    let root_key = spx_key(&mut c)?;
    c.end()?;
    require(
        h(TAG_GENESIS, &[params]) == *genesis,
        "P0: presented genesis parameters do not recompute to g_o",
    )?;

    // P1: delegation 0, the genesis's, chained from the sentinel and active from it.
    let mut c = Cursor::new(delegation, "delegation does not decode");
    c.envelope(CLASS_DELEGATION, 1)?;
    require(c.digest()? == *genesis, "P1: delegation bound to a different genesis")?;
    require(
        (c.u16()?, c.u16()?) == ROLE_ROOT_PROGRESSION,
        "P1: not a supported root-progression role",
    )?;
    let delegated_key = spx_key(&mut c)?;
    require(
        c.u64()? == 0,
        "P1: no delegation at number 0 with a genesis-sentinel activation",
    )?;
    require(
        c.digest()? == h(TAG_DELEGATION_SENTINEL, &[]),
        "P1: delegation 0 does not chain its predecessor",
    )?;
    require(
        c.digest()? == h(TAG_TRANSITION_SENTINEL, &[]),
        "P1: no delegation at number 0 with a genesis-sentinel activation",
    )?;
    c.end()?;

    // P2, P3: the transition extends the sentinel under that delegation, and is the position.
    let mut c = Cursor::new(transition, "transition does not decode");
    c.envelope(CLASS_TRANSITION, 1)?;
    require(c.digest()? == *genesis, "P2: transition bound to a different genesis")?;
    require(
        c.digest()? == h(TAG_TRANSITION_SENTINEL, &[]),
        "P2: no transition extends the genesis sentinel",
    )?;
    let new_root = c.digest()?;
    let _version_number = c.u64()?;
    require(
        c.digest()? == h(TAG_DELEGATION, &[delegation]),
        "P2: transition is not bound to the applicable delegation",
    )?;
    c.end()?;
    require(
        h(TAG_TRANSITION, &[transition]) == *position,
        "P3: the position is not on the chain",
    )?;

    // P5, P4: the key's device id, in the tree the transition installs, and the device asked about.
    let proven = h(TAG_DEVID, &[key, &att_a]);
    in_device_tree(inclusion, &proven, &new_root)?;
    require(proven == *device, "DeviceMismatch")?;
    let key = key
        .try_into()
        .map_err(|_| Refused("the proven key is not a claim's key length"))?;

    let authority = Authority {
        key,
        network,
        root_key,
        delegation_sign_digest: h(TAG_DELEGATION_SIGN, &[delegation]),
        delegated_key,
        transition_sign_digest: h(TAG_TRANSITION_SIGN, &[transition]),
        addr: h(TAG_AUTHORITY_EVIDENCE, &[evidence]),
    };
    Ok((authority, [delegation_signature, transition_signature]))
}

// ── economic/peer_lineage.rs, economic/lineage.rs ───────────────────────────

/// What a peer holds and reads of one step: the device and the register it asks about, the state it proved before
/// the step, and the step's five objects as their bytes.
#[derive(Clone, Copy, Debug)]
pub struct StepInputs<'a> {
    pub network: &'a [u8],
    /// The network's pinned register (`resolve_root_register_profile`).
    pub storage_set_id: D32,
    pub genesis: D32,
    pub device: D32,
    pub position_prev: u64,
    pub root_prev: D32,
    pub claim: &'a [u8],
    pub manifest: &'a [u8],
    pub witness: &'a [u8],
    pub successor: &'a [u8],
    pub authority: &'a [u8],
}

/// A signature a step rests on: a key, and the 32 bytes it signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed<'a> {
    pub key: [u8; spx::PK_BYTES],
    pub message: D32,
    pub signature: &'a [u8],
}

/// A debit step every check but the signatures holds of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebitStep<'a> {
    pub claim: Claim,
    pub manifest: Manifest,
    pub witness: Witness,
    pub successor: Successor,
    pub authority: Authority,
    /// The signatures owed, in Core's order of checking: the claim's, the delegation's, the transition's, the
    /// successor's.
    pub owed: [Signed<'a>; 4],
}

/// Every check of a peer on a payer's transfer step but its four signatures: `Verifier::authenticate` and
/// `full_step` on the bytes, then `advance_validated` (C1 to C16 of the inventory), with the two address bindings
/// the content-addressed fetch makes (the witness's and the authority evidence's).
pub fn debit_step_unsigned<'a>(i: &StepInputs<'a>) -> Checked<DebitStep<'a>> {
    let (claim, claim_signature) = claim(i.claim)?;
    let manifest = manifest(i.manifest)?;
    require(manifest.addr == claim.manifest_addr, "ManifestAddrMismatch")?;

    let (authority, [delegation_signature, transition_signature]) =
        authority(i.authority, &i.genesis, &i.device, &manifest.authority_position)?;
    require(
        authority.addr == manifest.authority_addr,
        "the authority evidence is not at the manifest's address",
    )?;
    require(authority.network == i.network, "RegisterNotResolvable")?;
    require(
        claim.storage_set_id == i.storage_set_id,
        "the claim names another register",
    )?;
    require(claim.key == authority.key, "the claim's key is not the proven key")?;

    let witness = witness(i.witness)?;
    require(
        witness.addr == manifest.witness_addr,
        "the witness is not at the manifest's address",
    )?;
    let (successor, successor_signature) = successor(i.successor, &i.genesis, &i.device)?;

    // advance_validated, in its order.
    require(
        claim.genesis == i.genesis && claim.device == i.device,
        "RegisteredClaimNamesAnotherTrader",
    )?;
    require(witness.root_prev == i.root_prev, "PreRootIsNotThePredecessor")?;
    let position = i
        .position_prev
        .checked_add(1)
        .ok_or(Refused("PositionIsNotSuccessor"))?;
    require(claim.position == position, "PositionIsNotSuccessor")?;
    require(claim.root == witness.root, "RegisteredRootDiffersFromWitness")?;
    require(
        successor.operation_digest == witness.operation_digest,
        "OperationDigestMismatch",
    )?;
    require(manifest.successor_addr == successor.addr, "SubstrateEvidenceMismatch")?;
    require(
        h(TAG_OPERATION_ID, &[&i.genesis, &i.device, &successor.c_dsm_plus]) == witness.operation_id,
        "EconomicOperationIdMismatch",
    )?;
    require(
        witness.policy_commit == successor.policy_commit,
        "debit touches a different asset than the operation names",
    )?;
    require(
        successor.amount != 0 && witness.before.checked_sub(witness.after) == Some(successor.amount),
        "debit delta is not exactly the operation amount",
    )?;
    let key = balance_key(&i.genesis, &i.device, &witness.policy_commit);
    let leaf = |amount| balance_leaf(&key, &witness.policy_commit, amount);
    require(
        root_from_path(&key, leaf(witness.before), &witness.siblings) == witness.root_prev,
        "PreStateNotInRoot",
    )?;
    require(
        root_from_path(&key, leaf(witness.after), &witness.siblings) == witness.root,
        "PostRootMismatch",
    )?;

    let signed = |key, message, signature| Signed {
        key,
        message,
        signature,
    };
    let owed = [
        signed(claim.key, claim.sign_digest, claim_signature),
        signed(
            authority.root_key,
            authority.delegation_sign_digest,
            delegation_signature,
        ),
        signed(
            authority.delegated_key,
            authority.transition_sign_digest,
            transition_signature,
        ),
        signed(authority.key, successor.sign_digest, successor_signature),
    ];
    Ok(DebitStep {
        claim,
        manifest,
        witness,
        successor,
        authority,
        owed,
    })
}

/// The step as a peer decides it: `debit_step_unsigned`, and each owed signature verifies (`sphincs_verify`).
pub fn debit_step<'a>(i: &StepInputs<'a>) -> Checked<DebitStep<'a>> {
    let step = debit_step_unsigned(i)?;
    for owed in &step.owed {
        require(
            spx::verifies(&owed.key, &owed.message, owed.signature),
            "SignatureInvalid",
        )?;
    }
    Ok(step)
}

/// A vector's fields, as `dsm/tests/economic_admission_lifecycle.rs` writes them: each a name's length, the name, a
/// length as four big-endian bytes, the bytes. `None` for bytes that are not that.
pub fn vector_fields(mut rest: &[u8]) -> Option<std::collections::BTreeMap<&str, &[u8]>> {
    let mut fields = std::collections::BTreeMap::new();
    while let Some((&n, after)) = rest.split_first() {
        let (name, after) = after.split_at_checked(n as usize)?;
        let (len, after) = after.split_first_chunk::<4>()?;
        let (value, after) = after.split_at_checked(u32::from_be_bytes(*len) as usize)?;
        fields.insert(std::str::from_utf8(name).ok()?, value);
        rest = after;
    }
    Some(fields)
}

/// The step at position `q` (2 or more) of a register vector, from the root position q − 1 leaves: the debit
/// vector's steps at 2 and 3, and from 4 on a longer register's (Core's `a_longer_register_extends_the_pinned_vector`),
/// whose fields are prefixed `p{q}_`.
pub fn vector_step_at<'a>(fields: &std::collections::BTreeMap<&str, &'a [u8]>, q: u64) -> Option<StepInputs<'a>> {
    let prefix = |q: u64| match q {
        1 => "first_".to_string(),
        2 => String::new(),
        3 => "next_".to_string(),
        _ => format!("p{q}_"),
    };
    if q < 2 {
        return None;
    }
    let [first, _] = vector_steps(fields)?;
    let p = prefix(q);
    let get = |name: &str| fields.get(format!("{p}{name}").as_str()).copied();
    Some(StepInputs {
        position_prev: q - 1,
        root_prev: fields.get(format!("{}root", prefix(q - 1)).as_str())?.to_vec().try_into().ok()?,
        claim: get("claim")?,
        manifest: get("manifest")?,
        witness: get("witness")?,
        successor: get("successor")?,
        ..first
    })
}

/// The vector's two consecutive steps, at positions 2 and 3, as a peer reads them: the second from the state the
/// first leaves.
pub fn vector_steps<'a>(fields: &std::collections::BTreeMap<&str, &'a [u8]>) -> Option<[StepInputs<'a>; 2]> {
    let d = |name: &str| -> Option<D32> { fields.get(name)?.to_vec().try_into().ok() };
    let first = StepInputs {
        network: fields.get("network")?,
        storage_set_id: d("storage_set_id")?,
        genesis: d("genesis")?,
        device: d("device")?,
        position_prev: u64::from_be_bytes(fields.get("position_prev")?.to_vec().try_into().ok()?),
        root_prev: d("root_prev")?,
        claim: fields.get("claim")?,
        manifest: fields.get("manifest")?,
        witness: fields.get("witness")?,
        successor: fields.get("successor")?,
        authority: fields.get("authority")?,
    };
    let next = StepInputs {
        position_prev: first.position_prev + 1,
        root_prev: d("root")?,
        claim: fields.get("next_claim")?,
        manifest: fields.get("next_manifest")?,
        witness: fields.get("next_witness")?,
        successor: fields.get("next_successor")?,
        ..first
    };
    Some([first, next])
}

// ── Position 1: the faucet claim from the activation root ───────────────────
//
// `advance_validated` from `activate(EconomicActivationSnapshot::fresh())` on a `FaucetClaim`, with
// `verify_operation_write_set`'s faucet arm (`write_set.rs` 506, 1464-1487) and `verify_credit_source`'s native
// reserve arm (`provenance.rs` 1190-1302), on the bytes of the vector's `first_*` fields. What this port does not
// check, because Core decides it by reading storage and a proof states it once elsewhere: that the release is the
// one established at the reserve's cell (`native_reserve_release`, provenance.rs 1210), and which reserve state the
// release succeeds: both are the reserve-lineage carry's (`crate::reserve`), from which the claim's F_res is proven.

pub const TAG_RESERVE_ID: &[u8] = b"DSM/native-reserve-id/v1";
pub const TAG_RESERVE_GENESIS_STEP: &[u8] = b"DSM/native-reserve-genesis-step/v1";
pub const TAG_RESERVE_STATE: &[u8] = b"DSM/native-reserve-state/v2";
pub const TAG_RELEASE_SIGN: &[u8] = b"DSM/native-reserve-release-sign/v1";
pub const TAG_RELEASE: &[u8] = b"DSM/native-reserve-release/v1";
pub const TAG_STORAGE_OBJECT: &[u8] = b"DSM/storage-object";
pub const TAG_DIRECTORY_ENTRY: &[u8] = b"DSM/device-directory-entry/v1";
/// `ERA_FAUCET_PAYOUT`: what one faucet claim releases.
pub const ERA_FAUCET_PAYOUT: u64 = 10_000;
/// ERA's committed genesis supply (`era_policy().genesis_supply`), the reserve's at `R_0`.
pub const RESERVE_GENESIS_SUPPLY: u64 = 8_000_000_000_000;
pub const OP_FAUCET_CLAIM: u8 = 31;
/// `CreditSource::NativeReserveRelease`'s envelope.
pub const CLASS_RESERVE_RELEASE_SOURCE: u16 = 0x005D;
/// `directory.rs`: the Kyber key's length; the AK's, the first-inbox lock's and the cell lock's are 64.
pub const KYBER_KEY_BYTES: usize = 1184;
pub const LOCK_KEY_BYTES: usize = 64;
const MAX_DIRECTORY_ENTRY_BYTES: usize = 262_144;

/// `immutable_addr`: `H(DSM/storage-object ‖ 0 ‖ N ‖ H(N ‖ 0 ‖ P))`.
pub fn immutable_addr(namespace: &[u8], payload: &[u8]) -> D32 {
    h(TAG_STORAGE_OBJECT, &[namespace, &h(namespace, &[payload])])
}

/// `era_reserve_id`: the network's one reserve.
pub fn era_reserve_id(network: &[u8]) -> D32 {
    h(TAG_RESERVE_ID, &[network, &h(TAG_POLICY, &[&ERA_POLICY])])
}

/// `NativeReserveState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReserveState {
    pub reserve_id: D32,
    pub policy_commit: D32,
    pub remaining: u64,
    pub generation: u64,
    pub storage_set_id: D32,
    pub predecessor: D32,
}

impl ReserveState {
    /// `NativeReserveState::genesis`: `R_0` of the network's reserve under its pinned set.
    pub fn genesis(network: &[u8], storage_set_id: &D32) -> Self {
        let reserve_id = era_reserve_id(network);
        Self {
            reserve_id,
            policy_commit: h(TAG_POLICY, &[&ERA_POLICY]),
            remaining: RESERVE_GENESIS_SUPPLY,
            generation: 0,
            storage_set_id: *storage_set_id,
            predecessor: h(TAG_RESERVE_GENESIS_STEP, &[&reserve_id]),
        }
    }
    /// `NativeReserveState::root`.
    pub fn root(&self) -> D32 {
        h(
            TAG_RESERVE_STATE,
            &[
                &self.reserve_id,
                &self.policy_commit,
                &self.remaining.to_be_bytes(),
                &self.generation.to_be_bytes(),
                &self.storage_set_id,
                &self.predecessor,
            ],
        )
    }
}

/// A protobuf field as `prost` writes it: a length-delimited value or a varint.
enum Pb<'a> {
    Bytes(&'a [u8]),
    Int(u64),
}

fn varint(bytes: &[u8], what: &'static str) -> Checked<(u64, usize)> {
    let mut value = 0u64;
    for (i, &byte) in bytes.iter().enumerate().take(10) {
        value |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 {
            // Minimal: a varint of more than one byte ends in a nonzero byte.
            require(byte != 0 || i == 0, what)?;
            return Ok((value, i + 1));
        }
    }
    Err(Refused(what))
}

/// The fields of a proto3 message as `prost` writes it: ascending numbers below 16, each once, minimal varints, and
/// no field at its default (an empty value or a zero). Core decodes and re-encodes a release and a directory entry
/// and refuses bytes that differ, so every message it accepts is in this form; absent fields are their defaults.
fn proto3<'a>(mut bytes: &'a [u8], ints: &[u8], highest: u8, what: &'static str) -> Checked<Vec<(u8, Pb<'a>)>> {
    let mut fields: Vec<(u8, Pb<'a>)> = Vec::new();
    while !bytes.is_empty() {
        let (tag, n) = varint(bytes, what)?;
        let number = u8::try_from(tag >> 3).map_err(|_| Refused(what))?;
        require(number != 0 && number <= highest, what)?;
        require(fields.last().is_none_or(|(last, _)| number > *last), what)?;
        bytes = &bytes[n..];
        let int = ints.contains(&number);
        require(tag & 7 == if int { 0 } else { 2 }, what)?;
        let (value, n) = varint(bytes, what)?;
        if int {
            require(value != 0, what)?;
            fields.push((number, Pb::Int(value)));
            bytes = &bytes[n..];
        } else {
            let length = usize::try_from(value).map_err(|_| Refused(what))?;
            let (v, rest) = bytes[n..].split_at_checked(length).ok_or(Refused(what))?;
            require(!v.is_empty(), what)?;
            fields.push((number, Pb::Bytes(v)));
            bytes = rest;
        }
    }
    Ok(fields)
}

/// A `bytes` field: absent is proto3's default, the empty value.
fn pb_bytes<'a>(fields: &[(u8, Pb<'a>)], number: u8) -> &'a [u8] {
    for (n, v) in fields {
        if let (true, Pb::Bytes(b)) = (*n == number, v) {
            return b;
        }
    }
    &[]
}

/// A varint field: absent is proto3's default, zero.
fn pb_int(fields: &[(u8, Pb<'_>)], number: u8) -> u64 {
    for (n, v) in fields {
        if let (true, Pb::Int(i)) = (*n == number, v) {
            return *i;
        }
    }
    0
}

/// `DirectoryEntry` as `claimant_entitled` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub genesis: D32,
    pub device: D32,
    pub key: [u8; spx::PK_BYTES],
    pub att_a: D32,
    pub counter: u64,
    pub authority_position: D32,
    /// `signing_digest`: what the AK signs.
    pub sign_digest: D32,
}

/// `NativeReserveReleaseBody`, a faucet claimant's, with what `decode_and_verify_release` derives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub reserve_id: D32,
    pub parent_root: D32,
    pub generation: u64,
    pub amount: u64,
    pub recipient_genesis: D32,
    pub recipient_device: D32,
    pub recipient_position: u64,
    pub recipient_operation_digest: D32,
    pub storage_set_id: D32,
    pub claimant_key: [u8; spx::PK_BYTES],
    pub claimant_att_a: D32,
    pub entry: Entry,
    /// `signing_digest`: what the claimant signs.
    pub sign_digest: D32,
    /// `release_evidence_addr`.
    pub addr: D32,
}

/// The release's parts a proof rests on beyond its fields: the entry's authority evidence, the entry's signature and
/// the release's.
pub struct ReleaseParts<'a> {
    pub entry_evidence: &'a [u8],
    pub entry_signature: &'a [u8],
    pub signature: &'a [u8],
}

/// `decode_and_verify_release` without its signature check, and `DirectoryEntry::decode` of the claimant's entry.
pub fn release(envelope: &[u8]) -> Checked<(Release, ReleaseParts<'_>)> {
    const WHAT: &str = "native reserve release malformed";
    let env = proto3(envelope, &[], 2, WHAT)?;
    let (body, signature) = (pb_bytes(&env, 1), pb_bytes(&env, 2));
    require(!body.is_empty(), WHAT)?;
    require(!signature.is_empty() && signature.len() <= MAX_KEY_OR_SIG_BYTES, WHAT)?;
    let b = proto3(body, &[3, 4, 7], 10, WHAT)?;
    // The source, a oneof whose one member is the faucet claimant (field 10).
    let claimant = proto3(pb_bytes(&b, 10), &[], 3, WHAT)?;
    let key = pb_bytes(&claimant, 1);
    let entry_bytes = pb_bytes(&claimant, 3);
    require(!key.is_empty() && key.len() <= MAX_KEY_OR_SIG_BYTES, WHAT)?;
    require(!entry_bytes.is_empty() && entry_bytes.len() <= MAX_DIRECTORY_ENTRY_BYTES, WHAT)?;
    let claimant_key: [u8; spx::PK_BYTES] =
        key.try_into().map_err(|_| Refused("a claimant key of another length has no reference here"))?;

    // The claimant's directory entry (`DirectoryEntry::decode`): its fields as `claimant_entitled` reads them.
    const ENTRY: &str = "the release's claimant directory entry is malformed";
    let e = proto3(entry_bytes, &[], 2, ENTRY)?;
    let (entry_body, entry_signature) = (pb_bytes(&e, 1), pb_bytes(&e, 2));
    let eb = proto3(entry_body, &[6], 10, ENTRY)?;
    let entry = Entry {
        genesis: d32(pb_bytes(&eb, 1), ENTRY)?,
        device: d32(pb_bytes(&eb, 2), ENTRY)?,
        key: pb_bytes(&eb, 3).try_into().map_err(|_| Refused("carries a key of the wrong length"))?,
        att_a: d32(pb_bytes(&eb, 4), ENTRY)?,
        counter: pb_int(&eb, 6),
        authority_position: d32(pb_bytes(&eb, 7), ENTRY)?,
        sign_digest: h(TAG_DIRECTORY_ENTRY, &[entry_body]),
    };
    // `DirectoryEntry::verify`'s lengths, and its three keys distinct.
    let (kyber, inbox, lock) = (pb_bytes(&eb, 5), pb_bytes(&eb, 9), pb_bytes(&eb, 10));
    require(
        kyber.len() == KYBER_KEY_BYTES
            && inbox.len() == LOCK_KEY_BYTES
            && lock.len() == LOCK_KEY_BYTES
            && inbox != entry.key
            && lock != entry.key
            && lock != inbox,
        "carries a key of the wrong length",
    )?;
    let parts = ReleaseParts {
        entry_evidence: pb_bytes(&eb, 8),
        entry_signature,
        signature,
    };
    let release = Release {
        reserve_id: d32(pb_bytes(&b, 1), WHAT)?,
        parent_root: d32(pb_bytes(&b, 2), WHAT)?,
        generation: pb_int(&b, 3),
        amount: pb_int(&b, 4),
        recipient_genesis: d32(pb_bytes(&b, 5), WHAT)?,
        recipient_device: d32(pb_bytes(&b, 6), WHAT)?,
        recipient_position: pb_int(&b, 7),
        recipient_operation_digest: d32(pb_bytes(&b, 8), WHAT)?,
        storage_set_id: d32(pb_bytes(&b, 9), WHAT)?,
        claimant_key,
        claimant_att_a: d32(pb_bytes(&claimant, 2), WHAT)?,
        entry,
        sign_digest: h(TAG_RELEASE_SIGN, &[body]),
        addr: immutable_addr(TAG_RELEASE, envelope),
    };
    Ok((release, parts))
}

/// `release_constructible` from `parent`, the claimant's entitlement (`claimant_entitled`) but the entry's evidence
/// and signature, which the caller owes: the state the release installs. In Core's order: the checks against the
/// parent, then [`release_entitled`].
pub fn release_succeeds(parent: &ReserveState, r: &Release) -> Checked<ReserveState> {
    require(r.reserve_id == parent.reserve_id, "release names another reserve")?;
    require(r.parent_root == parent.root(), "release does not succeed this reserve state")?;
    require(
        r.generation == parent.generation.wrapping_add(1) && r.generation != 0,
        "release generation is not the parent's successor",
    )?;
    require(r.storage_set_id == parent.storage_set_id, "release names a foreign storage set")?;
    require(r.amount != 0, "release of zero")?;
    require(r.amount <= parent.remaining, "release exceeds what remains")?;
    release_entitled(r)?;
    Ok(ReserveState {
        remaining: parent.remaining - r.amount,
        generation: r.generation,
        predecessor: r.addr,
        ..*parent
    })
}

/// Research build: what `release_constructible` checks of a release that is not about its parent: the claimant's
/// device id, its entry naming the recipient and its key (`claimant_entitled` but the entry's evidence and
/// signature), the payout. What the release leaf (`fx_release`) states a fact for, with the network's reserve id its
/// template fixes; which state it succeeds is the reserve step's (`crate::reserve::reserve_step`).
pub fn release_entitled(r: &Release) -> Checked<()> {
    require(r.amount != 0, "release of zero")?;
    require(
        h(TAG_DEVID, &[&r.claimant_key, &r.claimant_att_a]) == r.recipient_device,
        "release signed by a key that is not the recipient device's",
    )?;
    let e = &r.entry;
    require(
        e.genesis == r.recipient_genesis
            && e.device == r.recipient_device
            && e.key == r.claimant_key
            && e.att_a == r.claimant_att_a,
        "the claimant's entry does not name the release's recipient and key",
    )?;
    require(h(TAG_DEVID, &[&e.key, &e.att_a]) == e.device, "names an AK its device id does not commit")?;
    require(r.amount == ERA_FAUCET_PAYOUT, "release of another amount than the faucet's")?;
    Ok(())
}

/// `CreditSource::NativeReserveRelease`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseSource {
    pub credit_mutation_index: u32,
    pub reserve_id: D32,
    pub generation: u64,
    pub release_addr: D32,
}

/// `EconomicTransitionWitness` of a faucet claim: one balance credited, from absent or from a present balance, funded
/// by one release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaucetWitness {
    pub root_prev: D32,
    pub root: D32,
    pub operation_id: D32,
    pub operation_digest: D32,
    pub policy_commit: D32,
    /// The balance before: zero when the leaf was absent.
    pub before: u64,
    /// The balance after.
    pub after: u64,
    /// What the credit adds: `after - before` (Core's `post_amount.checked_sub(pre_amount)`).
    pub amount: u64,
    pub siblings: Vec<D32>,
    pub source: ReleaseSource,
    pub addr: D32,
}

/// `decode_transition_witness` for a faucet claim's write set (`verify_operation_write_set`, write_set.rs 1433-1487):
/// one mutation, a balance credited from absent or from a present balance (Core's `post_amount - pre_amount`, the
/// absent leaf's amount zero), and one reserve-release source funding it.
pub fn faucet_witness(bytes: &[u8]) -> Checked<FaucetWitness> {
    const WHAT: &str = "the witness does not decode";
    let mut c = Cursor::new(bytes, WHAT);
    c.envelope(CLASS_WITNESS, 2)?;
    let (root_prev, root, operation_id, operation_digest) = (c.digest()?, c.digest()?, c.digest()?, c.digest()?);
    require(c.u32()? == 1, "a faucet claim is exactly one balance credit")?;
    c.envelope(CLASS_MUTATION, 1)?;
    let (policy_commit, before) = match c.u8()? {
        0 => (None, 0),
        1 => {
            let (asset, before) = balance(&mut c)?;
            (Some(asset), before)
        }
        _ => return Err(Refused(WHAT)),
    };
    require(c.u8()? == 1, "a credit leaves its balance present")?;
    let (asset, after) = balance(&mut c)?;
    if let Some(pre) = policy_commit {
        require(pre == asset, "MutationClassMismatch")?;
    }
    let policy_commit = asset;
    let amount = after.checked_sub(before).ok_or(Refused("credit delta is not exactly the derived amount"))?;
    let siblings = (0..HEIGHT).map(|_| c.digest()).collect::<Checked<Vec<D32>>>()?;
    require(c.u32()? == 1, "exactly one credit source")?;
    c.envelope(CLASS_RESERVE_RELEASE_SOURCE, 1)?;
    let source = ReleaseSource {
        credit_mutation_index: c.u32()?,
        reserve_id: c.digest()?,
        generation: c.u64()?,
        release_addr: c.digest()?,
    };
    c.end()?;
    Ok(FaucetWitness {
        root_prev,
        root,
        operation_id,
        operation_digest,
        policy_commit,
        before,
        after,
        amount,
        siblings,
        source,
        addr: h(TAG_TRANSITION_WITNESS, &[bytes]),
    })
}

/// `decode_admission_manifest` for a manifest whose provenance index names one release: what a faucet claim's names.
pub fn faucet_manifest(bytes: &[u8]) -> Checked<(Manifest, D32)> {
    let mut c = Cursor::new(bytes, "the manifest does not decode");
    c.envelope(CLASS_MANIFEST, 1)?;
    let (authority_position, witness_addr, authority_addr) = (c.digest()?, c.digest()?, c.digest()?);
    require(c.u8()? == 1, "SubstrateKindMismatch")?;
    let successor_addr = c.digest()?;
    require(c.u8()? == 0, "the manifest names two substrates")?;
    require(c.u32()? == 1, "ManifestProvenanceIndexMismatch")?;
    let indexed = c.digest()?;
    c.end()?;
    let m = Manifest {
        authority_position,
        witness_addr,
        authority_addr,
        successor_addr,
        addr: h(TAG_ADMISSION_MANIFEST, &[bytes]),
    };
    Ok((m, indexed))
}

/// The faucet claim the successor evidence carries, and what `verify_dsm_successor_evidence` derives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaucetSuccessor {
    pub reserve_id: D32,
    pub generation: u64,
    pub operation_digest: D32,
    pub c_dsm_plus: D32,
    pub sign_digest: D32,
    pub addr: D32,
}

/// `verify_dsm_successor_evidence` over a faucet claim, without its signature check (owed).
pub fn faucet_successor<'a>(evidence: &'a [u8], genesis: &D32, device: &D32) -> Checked<(FaucetSuccessor, &'a [u8])> {
    const WHAT: &str = "the successor evidence does not decode";
    let fields = proto_fields(evidence, &[], WHAT)?;
    known(&fields, 8, WHAT)?;
    let rel_key = d32(proto_bytes(&fields, 1, WHAT)?, WHAT)?;
    let embedded_parent = d32(proto_bytes(&fields, 2, WHAT)?, WHAT)?;
    let counterparty = d32(proto_bytes(&fields, 3, WHAT)?, WHAT)?;
    let operation = proto_bytes(&fields, 4, WHAT)?;
    let entropy = proto_bytes(&fields, 5, WHAT)?;
    // An optional field is written even when empty, and the commitment tells the two apart.
    let encapsulated = fields.iter().find(|(n, _)| *n == 6).map(|(_, value)| *value);
    let c_dsm_plus = d32(proto_bytes(&fields, 7, WHAT)?, WHAT)?;
    let signature = proto_bytes(&fields, 8, WHAT)?;
    // Core holds the entropy and the encapsulated part to no length; the evidence is a storage object, and that is
    // its one.
    require(evidence.len() as u64 <= crate::successor_stream::MAX_EVIDENCE_BYTES, WHAT)?;
    let length = |bytes: &[u8]| (bytes.len() as u32).to_le_bytes();
    let mut tip = blake3::Hasher::new();
    for part in [TAG_CHAIN_TIP, &[0], &rel_key, &embedded_parent, &counterparty] {
        tip.update(part);
    }
    tip.update(&length(operation)).update(operation);
    tip.update(&length(entropy)).update(entropy);
    match encapsulated {
        Some(enc) => tip.update(&[1]).update(&length(enc)).update(enc),
        None => tip.update(&[0]),
    };
    require(*tip.finalize().as_bytes() == c_dsm_plus, "CommitmentMismatch")?;
    let mut c = Cursor::new(operation, "the operation does not decode as a faucet claim");
    require(c.u8()? == OP_FAUCET_CLAIM, "the operation is not a faucet claim")?;
    let reserve_id = d32(c.bytes_le()?, c.what)?;
    let generation = u64::from_le_bytes(c.array()?);
    c.end()?;
    let operation_digest = h(TAG_OPERATION_DIGEST, &[operation]);
    Ok((
        FaucetSuccessor {
            reserve_id,
            generation,
            operation_digest,
            c_dsm_plus,
            sign_digest: substrate_sign_digest(genesis, device, &c_dsm_plus, &operation_digest),
            addr: h(TAG_SUCCESSOR_EVIDENCE, &[evidence]),
        },
        signature,
    ))
}

/// A faucet claim at any position every check but its signatures, the release's finality and the reserve state it
/// succeeds holds of (the last is the reserve-lineage carry's: the claim owes F_res).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaucetStep<'a> {
    /// The state the claim advances: its position and root (position 0 is the activation state).
    pub position_prev: u64,
    pub root_prev: D32,
    pub claim: Claim,
    pub manifest: Manifest,
    pub witness: FaucetWitness,
    pub successor: FaucetSuccessor,
    pub authority: Authority,
    pub release: Release,
    /// The reserve state the release installs (its generation, its address as predecessor, under its set).
    pub reserve: ReserveState,
    /// The entry's authority evidence, when it is not the manifest's: proven on its own, its two signatures owed.
    pub entry_authority: Option<Authority>,
    /// Owed, in Core's order: the claim's, the delegation's, the transition's, the successor's, the release's, the
    /// entry's, then the entry authority's two when it is its own.
    pub owed: Vec<Signed<'a>>,
}

/// Every check of a peer on a faucet claim at any position but its signatures, the release's finality and which
/// reserve state the release succeeds: `advance_validated` from the state the peer proved before (the activation
/// state at position 0), the faucet write set and the reserve release's provenance. The last two are the
/// reserve-lineage carry RC_n's (`crate::reserve::claim_fact`), which the claim's F_res is proven from.
pub fn faucet_step_unsigned<'a>(i: &StepInputs<'a>, release_bytes: &'a [u8]) -> Checked<FaucetStep<'a>> {
    require(i.position_prev != 0 || i.root_prev == empty_root(), "not the activation state")?;
    let (claim, claim_signature) = claim(i.claim)?;
    let (manifest, indexed) = faucet_manifest(i.manifest)?;
    require(manifest.addr == claim.manifest_addr, "ManifestAddrMismatch")?;
    let (authority, [delegation_signature, transition_signature]) =
        authority(i.authority, &i.genesis, &i.device, &manifest.authority_position)?;
    require(authority.addr == manifest.authority_addr, "the authority evidence is not at the manifest's address")?;
    require(authority.network == i.network, "RegisterNotResolvable")?;
    require(claim.storage_set_id == i.storage_set_id, "the claim names another register")?;
    require(claim.key == authority.key, "the claim's key is not the proven key")?;
    let witness = faucet_witness(i.witness)?;
    require(witness.addr == manifest.witness_addr, "the witness is not at the manifest's address")?;
    let (successor, successor_signature) = faucet_successor(i.successor, &i.genesis, &i.device)?;

    // advance_validated.
    require(claim.genesis == i.genesis && claim.device == i.device, "RegisteredClaimNamesAnotherTrader")?;
    require(witness.root_prev == i.root_prev, "PreRootIsNotThePredecessor")?;
    require(i.position_prev.checked_add(1) == Some(claim.position), "PositionIsNotSuccessor")?;
    require(claim.root == witness.root, "RegisteredRootDiffersFromWitness")?;
    require(successor.operation_digest == witness.operation_digest, "OperationDigestMismatch")?;
    require(manifest.successor_addr == successor.addr, "SubstrateEvidenceMismatch")?;
    require(
        h(TAG_OPERATION_ID, &[&i.genesis, &i.device, &successor.c_dsm_plus]) == witness.operation_id,
        "EconomicOperationIdMismatch",
    )?;
    // The faucet's write set: one balance credit of exactly the payout of ERA, funded by the one source.
    require(
        witness.policy_commit == h(TAG_POLICY, &[&ERA_POLICY]) && witness.amount == ERA_FAUCET_PAYOUT,
        "a faucet claim credits exactly the payout of ERA",
    )?;
    let s = &witness.source;
    require(s.credit_mutation_index == 0, "reserve release does not fund the balance credit")?;
    require(
        s.reserve_id == successor.reserve_id && s.generation == successor.generation,
        "reserve release names a different generation than the operation",
    )?;
    require(indexed == s.release_addr, "ManifestProvenanceIndexMismatch")?;
    let key = balance_key(&i.genesis, &i.device, &witness.policy_commit);
    let pre = match witness.before {
        0 => ABSENT_LEAF,
        before => balance_leaf(&key, &witness.policy_commit, before),
    };
    require(root_from_path(&key, pre, &witness.siblings) == witness.root_prev, "PreStateNotInRoot")?;
    require(
        root_from_path(&key, balance_leaf(&key, &witness.policy_commit, witness.after), &witness.siblings) == witness.root,
        "PostRootMismatch",
    )?;

    // verify_credit_source, the native reserve arm.
    require(s.reserve_id == era_reserve_id(i.network), "NotTheCanonicalReserve")?;
    require(s.generation != 0, "GenerationIsGenesis")?;
    // Which state the release succeeds, and that it is the reserve's step at its generation, is the reserve-lineage
    // carry's (`crate::reserve`): the claim owes F_res, proven from RC_n. Here, every check of the release that is not
    // about its parent.
    let (release, parts) = release(release_bytes)?;
    require(release.reserve_id == era_reserve_id(i.network), "release names another reserve")?;
    require(release.storage_set_id == i.storage_set_id, "release names a foreign storage set")?;
    release_entitled(&release)?;
    let reserve = crate::reserve::state_at(&release.storage_set_id, release.generation, &release.addr)
        .ok_or(Refused("release exceeds what remains"))?;
    require(release.reserve_id == s.reserve_id && release.generation == s.generation, "release names different coordinates")?;
    require(
        release.recipient_genesis == i.genesis && release.recipient_device == i.device && release.claimant_key == authority.key,
        "ReleaseRecipientMismatch",
    )?;
    require(
        release.recipient_position == claim.position && release.recipient_operation_digest == witness.operation_digest,
        "ReleaseBindingMismatch",
    )?;
    require(release.addr == s.release_addr, "ReleaseEvidenceAddrMismatch")?;
    require(release.amount == witness.amount, "AmountMismatch")?;

    // The entry's evidence (`DirectoryEntry::verify`): the manifest's, already proven, or its own.
    let entry_authority = if parts.entry_evidence == i.authority && release.entry.authority_position == manifest.authority_position {
        None
    } else {
        let (a, sigs) = self::authority(parts.entry_evidence, &release.entry.genesis, &release.entry.device, &release.entry.authority_position)?;
        require(a.key == release.entry.key, "the evidence proves another key than the entry's AK")?;
        Some((a, sigs))
    };
    let signed = |key, message, signature| Signed { key, message, signature };
    let mut owed = vec![
        signed(claim.key, claim.sign_digest, claim_signature),
        signed(authority.root_key, authority.delegation_sign_digest, delegation_signature),
        signed(authority.delegated_key, authority.transition_sign_digest, transition_signature),
        signed(authority.key, successor.sign_digest, successor_signature),
        signed(release.claimant_key, release.sign_digest, parts.signature),
        signed(release.entry.key, release.entry.sign_digest, parts.entry_signature),
    ];
    if let Some((a, [d, t])) = &entry_authority {
        owed.push(signed(a.root_key, a.delegation_sign_digest, d));
        owed.push(signed(a.delegated_key, a.transition_sign_digest, t));
    }
    Ok(FaucetStep {
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        claim,
        manifest,
        witness,
        successor,
        authority,
        release,
        reserve,
        entry_authority: entry_authority.map(|(a, _)| a),
        owed,
    })
}

/// The faucet claim as a peer decides it, but the release's finality: `faucet_step_unsigned`, and each owed signature
/// verifies.
pub fn faucet_step<'a>(i: &StepInputs<'a>, release_bytes: &'a [u8]) -> Checked<FaucetStep<'a>> {
    let step = faucet_step_unsigned(i, release_bytes)?;
    for owed in &step.owed {
        require(spx::verifies(&owed.key, &owed.message, owed.signature), "SignatureInvalid")?;
    }
    Ok(step)
}

/// The vector's position 1, as a peer reads it from the activation state, and the release envelope.
pub fn vector_first<'a>(fields: &std::collections::BTreeMap<&str, &'a [u8]>) -> Option<(StepInputs<'a>, &'a [u8])> {
    let [step, _] = vector_steps(fields)?;
    Some((
        StepInputs {
            position_prev: 0,
            root_prev: empty_root(),
            claim: fields.get("first_claim")?,
            manifest: fields.get("first_manifest")?,
            witness: fields.get("first_witness")?,
            successor: fields.get("first_successor")?,
            ..step
        },
        fields.get("first_release")?,
    ))
}

// ── A peer credit's write set ────────────────────────────────────────────────
//
// `verify_operation_write_set`'s Transfer arm for a recipient (write_set.rs 421-458, 1433-1525) with
// `verify_transition_provenance`'s consumed-source rule (provenance.rs 1345-1393), on the bytes of a credit Core's
// own step check accepted (`dsm_sdk` test `a_credit_vector_is_what_cores_check_of_the_credit_reads`). Two mutations
// in ascending key order, the second's siblings taken after the first is applied: the consumed-source leaf written
// from absent naming this operation, and the balance raised by exactly the amount. What the source itself was, the
// payer's debit and the acceptance bundle, is the payer's carry and the bundle's facts, not this.

pub const TAG_SOURCE_PEER_DEBIT: &[u8] = b"DSM/econ-source/validated-peer-debit/v1";
pub const TAG_CONSUMED_SOURCE_KEY: &[u8] = b"DSM/economic-consumed-source-key/v1";
/// `class::ECONOMIC_CONSUMED_SOURCE_STATE`.
pub const CLASS_CONSUMED_SOURCE: u16 = 0x0022;
/// `class` of `CreditSourceValidatedPeerDebit`.
pub const CLASS_PEER_DEBIT_SOURCE: u16 = 0x0025;

/// `CreditSourceValidatedPeerDebit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerSource {
    pub credit_mutation_index: u32,
    pub peer_genesis: D32,
    pub peer_devid: D32,
    pub peer_position: u64,
    pub peer_debit_index: u32,
    pub acceptance_addr: D32,
}

/// One mutation of a credit's witness: its leaf before and after as nodes, and its siblings, deepest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreditLeaf {
    /// The consumed-source leaf, absent before: the source id and the operation that consumed it.
    Consumed { source_id: D32, consumer: D32 },
    /// The balance leaf, `before` (zero when absent) to `after`.
    Balance { policy_commit: D32, before: u64, after: u64 },
}

/// `EconomicTransitionWitness` of a peer credit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditWitness {
    pub root_prev: D32,
    pub root: D32,
    pub operation_id: D32,
    pub operation_digest: D32,
    /// The two mutations in the witness's order, each with its siblings.
    pub mutations: [(CreditLeaf, Vec<D32>); 2],
    pub source: PeerSource,
    pub addr: D32,
}

/// `validated_peer_debit_source_id`.
pub fn peer_debit_source_id(s: &PeerSource) -> D32 {
    h(
        TAG_SOURCE_PEER_DEBIT,
        &[&s.peer_genesis, &s.peer_devid, &s.peer_position.to_be_bytes(), &s.peer_debit_index.to_be_bytes()],
    )
}

/// `keys::consumed_source_key`.
pub fn consumed_source_key(genesis: &D32, device: &D32, source_id: &D32) -> D32 {
    h(TAG_CONSUMED_SOURCE_KEY, &[genesis, device, source_id])
}

/// A consumed-source leaf's node.
pub fn consumed_leaf(key: &D32, source_id: &D32, consumer: &D32) -> D32 {
    let state = [&CLASS_CONSUMED_SOURCE.to_be_bytes()[..], &1u16.to_be_bytes(), source_id, consumer].concat();
    econ_leaf(key, &h(TAG_LEAF_STATE, &[&state]))
}

fn credit_mutation(c: &mut Cursor<'_>) -> Checked<(CreditLeaf, Vec<D32>)> {
    const WHAT: &str = "the witness does not decode";
    c.envelope(CLASS_MUTATION, 1)?;
    let pre = c.u8()?;
    let leaf = match pre {
        0 => {
            require(c.u8()? == 1, "a credit's mutation writes a leaf")?;
            match c.u16()? {
                CLASS_CONSUMED_SOURCE => {
                    require(c.u16()? == 1, WHAT)?;
                    CreditLeaf::Consumed { source_id: c.digest()?, consumer: c.digest()? }
                }
                CLASS_BALANCE => {
                    require(c.u16()? == 1, WHAT)?;
                    let (policy_commit, after) = (c.digest()?, c.u64()?);
                    require(after != 0, "ZeroBalanceLeafMustBeAbsent")?;
                    CreditLeaf::Balance { policy_commit, before: 0, after }
                }
                _ => return Err(Refused("mutation shape outside this operation's write set")),
            }
        }
        1 => {
            let (policy_commit, before) = balance(c)?;
            require(c.u8()? == 1, "a credit leaves its balance present")?;
            let (asset, after) = balance(c)?;
            require(asset == policy_commit, "MutationClassMismatch")?;
            CreditLeaf::Balance { policy_commit, before, after }
        }
        _ => return Err(Refused(WHAT)),
    };
    let siblings = (0..HEIGHT).map(|_| c.digest()).collect::<Checked<Vec<D32>>>()?;
    Ok((leaf, siblings))
}

/// `decode_transition_witness` for a peer credit: two mutations, one peer-debit source.
pub fn credit_witness(bytes: &[u8]) -> Checked<CreditWitness> {
    const WHAT: &str = "the witness does not decode";
    let mut c = Cursor::new(bytes, WHAT);
    c.envelope(CLASS_WITNESS, 2)?;
    let (root_prev, root, operation_id, operation_digest) = (c.digest()?, c.digest()?, c.digest()?, c.digest()?);
    require(c.u32()? == 2, "a peer credit is its consumed source and its balance")?;
    let mutations = [credit_mutation(&mut c)?, credit_mutation(&mut c)?];
    require(c.u32()? == 1, "exactly one credit source")?;
    c.envelope(CLASS_PEER_DEBIT_SOURCE, 1)?;
    let source = PeerSource {
        credit_mutation_index: c.u32()?,
        peer_genesis: c.digest()?,
        peer_devid: c.digest()?,
        peer_position: c.u64()?,
        peer_debit_index: c.u32()?,
        acceptance_addr: c.digest()?,
    };
    c.end()?;
    Ok(CreditWitness { root_prev, root, operation_id, operation_digest, mutations, source, addr: h(TAG_TRANSITION_WITNESS, &[bytes]) })
}

/// A credit witness's bytes, as `credit_witness` decodes them.
pub fn credit_witness_bytes(w: &CreditWitness) -> Vec<u8> {
    let balance = |pc: &D32, amount: u64| [&CLASS_BALANCE.to_be_bytes()[..], &1u16.to_be_bytes(), pc, &amount.to_be_bytes()].concat();
    let mut b = [CLASS_WITNESS.to_be_bytes(), 2u16.to_be_bytes()].concat();
    b.extend([&w.root_prev[..], &w.root, &w.operation_id, &w.operation_digest, &2u32.to_be_bytes()].concat());
    for (leaf, siblings) in &w.mutations {
        b.extend([&CLASS_MUTATION.to_be_bytes()[..], &1u16.to_be_bytes()].concat());
        match leaf {
            CreditLeaf::Consumed { source_id, consumer } => {
                b.extend([&[0u8, 1][..], &CLASS_CONSUMED_SOURCE.to_be_bytes(), &1u16.to_be_bytes(), source_id, consumer].concat());
            }
            CreditLeaf::Balance { policy_commit, before: 0, after } => {
                b.extend([0u8, 1]);
                b.extend(balance(policy_commit, *after));
            }
            CreditLeaf::Balance { policy_commit, before, after } => {
                b.push(1);
                b.extend(balance(policy_commit, *before));
                b.push(1);
                b.extend(balance(policy_commit, *after));
            }
        }
        siblings.iter().for_each(|s| b.extend(s));
    }
    let s = &w.source;
    b.extend(1u32.to_be_bytes());
    b.extend([&CLASS_PEER_DEBIT_SOURCE.to_be_bytes()[..], &1u16.to_be_bytes(), &s.credit_mutation_index.to_be_bytes()].concat());
    b.extend([&s.peer_genesis[..], &s.peer_devid, &s.peer_position.to_be_bytes(), &s.peer_debit_index.to_be_bytes(), &s.acceptance_addr].concat());
    b
}

/// What a credit's write set establishes, for the step's statement and the facts it owes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditWriteSet {
    pub source: PeerSource,
    pub source_id: D32,
    pub policy_commit: D32,
    pub amount: u64,
}

/// `verify_operation_write_set` for a credit of `amount` of `policy_commit` to (`genesis`, `device`) by operation
/// `operation_id`, with the consumed-source rule: the root chain `root_prev` → r_1 → `root` over the two mutations
/// in ascending key order, the consumed leaf from absent naming this operation under this register's key for the
/// source the witness names, the balance up by exactly `amount`, the source funding the balance mutation.
pub fn credit_write_set(w: &CreditWitness, genesis: &D32, device: &D32, policy_commit: &D32, amount: u64) -> Checked<CreditWriteSet> {
    require(amount != 0, "a credit of nothing")?;
    let source_id = peer_debit_source_id(&w.source);
    let mut root = w.root_prev;
    let mut keys = Vec::with_capacity(2);
    let mut balance_at = None;
    let mut consumed = 0;
    for (i, (leaf, siblings)) in w.mutations.iter().enumerate() {
        let (key, pre, post) = match leaf {
            CreditLeaf::Consumed { source_id: s, consumer } => {
                require(*s == source_id, "SourceNotRecordedAsConsumed")?;
                require(*consumer == w.operation_id, "ConsumedByAnotherOperation")?;
                consumed += 1;
                let key = consumed_source_key(genesis, device, s);
                (key, ABSENT_LEAF, consumed_leaf(&key, s, consumer))
            }
            CreditLeaf::Balance { policy_commit: pc, before, after } => {
                require(pc == policy_commit, "AssetMismatch")?;
                require(before.checked_add(amount) == Some(*after), "AmountMismatch")?;
                balance_at = Some(i as u32);
                let key = balance_key(genesis, device, pc);
                (key, balance_leaf(&key, pc, *before), balance_leaf(&key, pc, *after))
            }
        };
        require(root_from_path(&key, pre, siblings) == root, "PreStateNotInRoot")?;
        root = root_from_path(&key, post, siblings);
        keys.push(key);
    }
    require(consumed == 1 && balance_at.is_some(), "a credit is one consumed source and one balance")?;
    require(keys[0] < keys[1], "mutations out of key order")?;
    require(root == w.root, "PostRootMismatch")?;
    require(balance_at == Some(w.source.credit_mutation_index), "the source does not fund the balance credit")?;
    Ok(CreditWriteSet { source: w.source.clone(), source_id, policy_commit: *policy_commit, amount })
}

/// The successor evidence's embedded parent and C, `relationship_chain_tip_v2` over its own fields
/// (`CommitmentMismatch` otherwise): what a credit's operation id and the acceptance's B side are bound to. The
/// operation it carries is the acceptance evidence's to compare, not read here.
pub fn successor_pair(evidence: &[u8]) -> Checked<(D32, D32)> {
    const WHAT: &str = "the successor evidence does not decode";
    let fields = proto_fields(evidence, &[], WHAT)?;
    known(&fields, 8, WHAT)?;
    let rel_key = d32(proto_bytes(&fields, 1, WHAT)?, WHAT)?;
    let embedded_parent = d32(proto_bytes(&fields, 2, WHAT)?, WHAT)?;
    let counterparty = d32(proto_bytes(&fields, 3, WHAT)?, WHAT)?;
    let operation = proto_bytes(&fields, 4, WHAT)?;
    let entropy = proto_bytes(&fields, 5, WHAT)?;
    let encapsulated = fields.iter().find(|(n, _)| *n == 6).map(|(_, value)| *value);
    let c_dsm_plus = d32(proto_bytes(&fields, 7, WHAT)?, WHAT)?;
    // Core holds the operation and the entropy to no length; the evidence is a storage object, and that is its one.
    require(evidence.len() as u64 <= crate::successor_stream::MAX_EVIDENCE_BYTES, WHAT)?;
    let length = |bytes: &[u8]| (bytes.len() as u32).to_le_bytes();
    let mut tip = blake3::Hasher::new();
    for part in [TAG_CHAIN_TIP, &[0], &rel_key, &embedded_parent, &counterparty] {
        tip.update(part);
    }
    tip.update(&length(operation)).update(operation);
    tip.update(&length(entropy)).update(entropy);
    match encapsulated {
        Some(enc) => tip.update(&[1]).update(&length(enc)).update(enc),
        None => tip.update(&[0]),
    };
    require(*tip.finalize().as_bytes() == c_dsm_plus, "CommitmentMismatch")?;
    Ok((embedded_parent, c_dsm_plus))
}

/// The successor's `C_dsm+`, checked as [`successor_pair`] checks it.
pub fn successor_commitment(evidence: &[u8]) -> Checked<D32> {
    successor_pair(evidence).map(|(_, c)| c)
}
