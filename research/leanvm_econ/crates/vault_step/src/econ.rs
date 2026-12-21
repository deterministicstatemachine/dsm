//! One step of a device's economic register as DSM Core checks it, for the first operation the step proof covers: a
//! transfer the device pays (DSM Amendment A46). A port of what a peer runs on a payer's step, from the bytes a peer
//! reads: `economic::peer_lineage::Verifier::{authenticate, full_step}` and `economic::lineage::advance_validated`
//! with the constructors before them, at `origin/main` 0c675dacc. Every function names its Core original, and
//! `tests/econ.rs` holds the port to the bytes and digests Core's own test made
//! (`dsm/tests/vectors/economic_debit_step.bin`).
//!
//! The port accepts nothing Core refuses. It refuses more: it covers one shape of each object, and a step outside
//! them has no reference yet.
//! - The operation is a `Transfer` to another device or a `Burn`, of any token whose carried policy Core's
//!   `moved_token_policy` takes (the policy re-hashes to the commit and parses; a transfer's is transferable, a burn's
//!   burnable), a transfer with or without an `OnlineChecked` authority policy.
//! - The witness is one balance mutation and no credit source.
//! - The authority evidence is one delegation and one device tree transition, the shape of a device that has not
//!   rotated its tree.
//! - The claim is a single-root claim, schema 3 (field 10 the parent claim's entry digest).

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
/// `Operation::Burn`'s tag (`types/operations.rs`).
pub const OP_BURN: u8 = 5;
/// `Operation::CreateToken`'s tag (`types/operations.rs`).
pub const OP_CREATE_TOKEN: u8 = 20;
/// `core::token::TOKEN_CREATION_FEE_ERA`: the ERA a creation pays (`write_set.rs` CreateToken arm).
pub const TOKEN_CREATION_FEE: u64 = 1_000;
/// `EconomicTokenCreationState`'s envelope, and `CreditSource::GenesisRelease`'s.
pub const CLASS_TOKEN_CREATION: u16 = 0x0060;
pub const CLASS_GENESIS_RELEASE_SOURCE: u16 = 0x005F;
/// `keys::token_creation_key`'s tag.
pub const TAG_TOKEN_CREATION_KEY: &[u8] = b"DSM/economic-token-creation-key/v1";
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
    /// Field 10, `parent_claim_ref`: the entry digest of the claim at the position before (at position 1,
    /// `lineage::activation_parent`).
    pub parent_claim_ref: D32,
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
    c.envelope(CLASS_CLAIM_BODY, 3)?;
    let (genesis, device, position, root) = (c.digest()?, c.digest()?, c.u64()?, c.digest()?);
    let (manifest_addr, storage_set_id) = (c.digest()?, c.digest()?);
    require(c.u16()? == SPX256F, "the claim's signature algorithm is unknown")?;
    let key: [u8; spx::PK_BYTES] = c
        .bytes()?
        .try_into()
        .map_err(|_| Refused("the claim's key is not its algorithm's length"))?;
    let (att_a, parent_claim_ref) = (c.digest()?, c.digest()?);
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
        parent_claim_ref,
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

/// `lineage::activation_parent`: the parent claim reference (field 10) of a claim at position 1, whose parent is the
/// activation root and no claim, `storage_cell::entry_digest(empty_economic_root())`.
pub fn activation_parent() -> D32 {
    h(TAG_CELL_ENTRY, &[&empty_root()])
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

/// A debit the successor evidence carries (a transfer to another device, or a burn), and what
/// `verify_dsm_successor_evidence` derives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Successor {
    /// A transfer's recipient device and genesis; zero for a burn.
    pub to_device: D32,
    pub to_genesis: D32,
    /// `amount.value()`.
    pub amount: u64,
    /// The token debited.
    pub policy_commit: D32,
    /// `facts::KIND_*`: a transfer, one declaring `OnlineChecked`, a burn.
    pub kind: u8,
    /// `dsm_operation_digest` of the operation's bytes as carried.
    pub operation_digest: D32,
    /// `relationship_chain_tip_v2`.
    pub c_dsm_plus: D32,
    /// `substrate_signing_digest`: what the device's key signs.
    pub sign_digest: D32,
    /// `successor_evidence_addr`.
    pub addr: D32,
    /// The `OnlineChecked` authority policy a transfer declares, if any: its policy id and anchor set id.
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

/// `verify_dsm_successor_evidence` over a debit, without its signature check: the signature of `sign_digest` is
/// returned as owed. The read is the stream reference's (`successor_stream::read`: the evidence's decode, the
/// operation's, `moved_token_policy`'s parse of the carried policy and the flag its arm reads); the operation is
/// one `verify_operation_write_set` takes as a debit (`successor_stream::debit_of`): a transfer to another device
/// with no authority policy or `OnlineChecked`, or a burn.
pub fn successor<'a>(evidence: &'a [u8], genesis: &D32, device: &D32) -> Checked<(Successor, &'a [u8])> {
    use crate::successor_stream as stream;
    let summary = stream::read(evidence)?;
    let d = stream::debit_of(&summary.operation, device)
        .ok_or(Refused("the operation is no debit of the device: a transfer to it is a credit"))?;
    let authority_policy = match summary.operation {
        stream::Operation::Transfer { tail: stream::Tail::OnlineChecked, authority_ids, .. } => Some(authority_ids),
        _ => None,
    };
    let sign_digest = substrate_sign_digest(genesis, device, &summary.c_dsm_plus, &summary.operation_digest);
    let successor = Successor {
        to_device: d.to_device,
        to_genesis: d.to_genesis,
        amount: d.amount,
        policy_commit: d.policy_commit,
        kind: d.kind,
        operation_digest: summary.operation_digest,
        c_dsm_plus: summary.c_dsm_plus,
        sign_digest,
        addr: summary.addr,
        authority_policy,
    };
    Ok((successor, stream::signature(evidence, &summary)))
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

/// `verify_authority_evidence` at `position`, for authority evidence of any layout Core accepts
/// (`authority_seg_program::resolve`: the bag of delegations consulted lazily, the transitions folded by predecessor
/// edge to the position, the inclusion proof in either order). Every signature the resolver checks is checked; the
/// two the fact names, the delegation's of the delegation the position's transition binds (by the root key) and
/// that transition's (by the delegated key), are also returned, in that order.
pub fn authority<'a>(
    evidence: &'a [u8],
    genesis: &D32,
    device: &D32,
    position: &D32,
) -> Checked<(Authority, [&'a [u8]; 2])> {
    let r = crate::authority_seg_program::resolve(evidence, genesis, device, position).map_err(Refused)?;
    let m = r.walk.transitions.last().expect("a transition");
    let d = &r.walk.delegations[m.delegation as usize];
    let at = |(o, n): (u64, u64)| &evidence[o as usize..(o + n) as usize];
    let authority = Authority {
        key: r.key,
        network: r.network.clone(),
        root_key: r.root_key,
        delegation_sign_digest: d.sign_digest,
        delegated_key: d.key,
        transition_sign_digest: m.sign_digest,
        addr: r.addr,
    };
    Ok((authority, [at(r.signatures[0]), at(r.signatures[1])]))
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
            // Minimal: a varint of more than one byte ends in a nonzero byte. The tenth holds bit 63 alone: prost
            // refuses a tenth byte above 1.
            require(byte != 0 || i == 0, what)?;
            require(i < 9 || byte < 2, what)?;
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

// ── research build: token creation (types/operations.rs CreateToken; economic/write_set.rs, provenance.rs) ──────

/// One of a creation's three mutations, by what it writes: the creator's ERA balance debited by the fee, the
/// creation record inserted, the creator's balance of the new token credited with the supply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateRole {
    Fee = 0,
    Record = 1,
    Credit = 2,
}

/// A creation's transition witness (`decode_transition_witness`, as Core's verifier of a creation takes it: three
/// mutations, two balances and one creation record, and one genesis-release source funding the credit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateWitness {
    pub root_prev: D32,
    pub root: D32,
    pub operation_id: D32,
    pub operation_digest: D32,
    /// The token created: the record's commit, the credited balance's asset.
    pub policy_commit: D32,
    /// The creator's ERA balance before and after (zero when its leaf is removed).
    pub fee_before: u64,
    pub fee_after: u64,
    /// The creator's balance of the token before (zero when absent) and after.
    pub credit_before: u64,
    pub credit_after: u64,
    /// The roles in the witness's order (Core's key order).
    pub order: [CreateRole; 3],
    /// Each role's siblings, deepest first, by role.
    pub siblings: [Vec<D32>; 3],
    /// The source's credit mutation index: the credit's place in the order.
    pub credit_index: u32,
    pub addr: D32,
}

/// What one mutation's leaves are, as decoded: a balance's asset and amounts, or a creation record's commit.
enum Leaves {
    Balance { asset: D32, before: Option<u64>, after: Option<u64> },
    /// Inserted from absent: a record before is refused as it is decoded.
    Record { after: Option<D32> },
}

fn create_leaf(c: &mut Cursor<'_>) -> Checked<(u16, D32, u64)> {
    let class = c.u16()?;
    require(c.u16()? == 1, "the leaf's schema is unknown")?;
    match class {
        CLASS_BALANCE => {
            let (asset, amount) = (c.digest()?, c.u64()?);
            require(amount != 0, "ZeroBalanceLeafMustBeAbsent")?;
            Ok((class, asset, amount))
        }
        CLASS_TOKEN_CREATION => Ok((class, c.digest()?, 0)),
        _ => Err(Refused("a creation writes balances and its record only")),
    }
}

/// `decode_transition_witness` and the shape `verify_operation_write_set` requires of a creation (write_set.rs, the
/// CreateToken arm): three mutations, exactly one a creation record inserted from absent ("a token-creation record is
/// insert-only"), two balances; one source, a genesis release, naming the credit's index.
pub fn create_witness(bytes: &[u8]) -> Checked<CreateWitness> {
    const WHAT: &str = "the witness does not decode";
    let mut c = Cursor::new(bytes, WHAT);
    c.envelope(CLASS_WITNESS, 2)?;
    let (root_prev, root, operation_id, operation_digest) = (c.digest()?, c.digest()?, c.digest()?, c.digest()?);
    require(c.u32()? == 3, "a creation is exactly three mutations")?;
    let mut decoded = Vec::with_capacity(3);
    for _ in 0..3 {
        c.envelope(CLASS_MUTATION, 1)?;
        let mut side = || -> Checked<Option<(u16, D32, u64)>> {
            match c.u8()? {
                0 => Ok(None),
                1 => create_leaf(&mut c).map(Some),
                _ => Err(Refused(WHAT)),
            }
        };
        let (pre, post) = (side()?, side()?);
        require(pre.is_some() || post.is_some(), "a mutation of nothing")?;
        let leaves = match (pre, post) {
            (Some((CLASS_TOKEN_CREATION, _, _)), _) => return Err(Refused("a token-creation record is insert-only")),
            (None, Some((CLASS_TOKEN_CREATION, commit, _))) => Leaves::Record { after: Some(commit) },
            (pre, post) => {
                let asset = pre.or(post).expect("one side").1;
                if let (Some(a), Some(b)) = (pre, post) {
                    require(a.1 == b.1, "MutationClassMismatch")?;
                }
                require(post.is_none_or(|p| p.0 == CLASS_BALANCE), "MutationClassMismatch")?;
                Leaves::Balance { asset, before: pre.map(|p| p.2), after: post.map(|p| p.2) }
            }
        };
        let siblings = (0..HEIGHT).map(|_| c.digest()).collect::<Checked<Vec<D32>>>()?;
        decoded.push((leaves, siblings));
    }
    require(c.u32()? == 1, "exactly one credit source")?;
    c.envelope(CLASS_GENESIS_RELEASE_SOURCE, 1)?;
    let credit_index = c.u32()?;
    c.end()?;

    let era = h(TAG_POLICY, &[&ERA_POLICY]);
    let records = decoded.iter().filter(|(l, _)| matches!(l, Leaves::Record { .. })).count();
    require(records == 1, "a creation inserts exactly one record")?;
    let mut order = [CreateRole::Fee; 3];
    let mut siblings: [Vec<D32>; 3] = Default::default();
    let (mut fee, mut credit, mut record) = (None, None, None);
    for (k, (leaves, path)) in decoded.into_iter().enumerate() {
        let role = match leaves {
            Leaves::Record { after } => {
                record = after;
                CreateRole::Record
            }
            Leaves::Balance { asset, before, after } if asset == era => {
                require(fee.is_none(), "duplicate balance mutation for one asset")?;
                fee = Some((before.unwrap_or(0), after.unwrap_or(0)));
                CreateRole::Fee
            }
            Leaves::Balance { asset, before, after } => {
                require(credit.is_none(), "duplicate balance mutation for one asset")?;
                credit = Some((asset, before.unwrap_or(0), after.unwrap_or(0)));
                CreateRole::Credit
            }
        };
        order[k] = role;
        siblings[role as usize] = path;
    }
    let (fee_before, fee_after) = fee.ok_or(Refused("a creation pays its fee in ERA"))?;
    let (asset, credit_before, credit_after) = credit.ok_or(Refused("a creation credits its supply"))?;
    let policy_commit = record.expect("one record");
    require(policy_commit == asset, "the record and the credit name different tokens")?;
    require(
        order.get(credit_index as usize) == Some(&CreateRole::Credit),
        "the genesis release does not fund the credit",
    )?;
    Ok(CreateWitness {
        root_prev,
        root,
        operation_id,
        operation_digest,
        policy_commit,
        fee_before,
        fee_after,
        credit_before,
        credit_after,
        order,
        siblings,
        credit_index,
        addr: h(TAG_TRANSITION_WITNESS, &[bytes]),
    })
}

/// `keys::token_creation_key`.
pub fn token_creation_key(genesis: &D32, device: &D32, policy_commit: &D32) -> D32 {
    h(TAG_TOKEN_CREATION_KEY, &[genesis, device, policy_commit])
}

/// A creation record's node: `econ_leaf` of its key and the leaf value of `0x0060 v1 ‖ commit`.
pub fn record_leaf(key: &D32, policy_commit: &D32) -> D32 {
    let mut state = Vec::with_capacity(36);
    state.extend(CLASS_TOKEN_CREATION.to_be_bytes());
    state.extend(1u16.to_be_bytes());
    state.extend(policy_commit);
    econ_leaf(key, &h(TAG_LEAF_STATE, &[&state]))
}

/// A creation step every check but the signatures and the anchored policy holds of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateStep<'a> {
    pub claim: Claim,
    pub manifest: Manifest,
    pub witness: CreateWitness,
    pub successor: crate::successor_stream::Summary,
    pub supply: u64,
    pub authority: Authority,
    /// The successor's signing digest.
    pub sign_digest: D32,
    pub owed: [Signed<'a>; 4],
}

/// Every check of a peer on a creator's `CreateToken` step but its four signatures and the anchored policy's
/// (`verify_genesis_release`, owed as the policy fact): `authenticate`, `full_step`, `advance_validated`, then the
/// CreateToken write set (fee 1,000 ERA debited, the record inserted, the supply credited) and the genesis-release
/// source's shape.
pub fn create_step_unsigned<'a>(i: &StepInputs<'a>) -> Checked<CreateStep<'a>> {
    let step = create_step_decoded(i)?;
    let (claim, manifest, witness, successor, authority) =
        (&step.claim, &step.manifest, &step.witness, &step.successor, &step.authority);
    let _ = authority;
    let (policy_commit, supply) = (witness.policy_commit, step.supply);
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
    let crate::successor_stream::Operation::CreateToken { policy_commit: created, .. } = successor.operation else {
        unreachable!("a creation's decode")
    };
    require(created == policy_commit, "the creation record names another token")?;
    require(
        witness.fee_before.checked_sub(witness.fee_after) == Some(TOKEN_CREATION_FEE),
        "a token creation pays the protocol's creation fee",
    )?;
    require(
        witness.credit_after.checked_sub(witness.credit_before) == Some(supply),
        "credit provenance: the source funds another amount",
    )?;

    // The write set, in Core's key order, each pre-state in the root standing before it.
    let era = h(TAG_POLICY, &[&ERA_POLICY]);
    let fee_key = balance_key(&i.genesis, &i.device, &era);
    let credit_key = balance_key(&i.genesis, &i.device, &policy_commit);
    let record_key = token_creation_key(&i.genesis, &i.device, &policy_commit);
    let leaf = |key: &D32, asset: &D32, amount: u64| balance_leaf(key, asset, amount);
    let mut standing = witness.root_prev;
    let mut previous: Option<D32> = None;
    for role in witness.order {
        let (key, pre, post) = match role {
            CreateRole::Fee => (fee_key, leaf(&fee_key, &era, witness.fee_before), leaf(&fee_key, &era, witness.fee_after)),
            CreateRole::Record => (record_key, ABSENT_LEAF, record_leaf(&record_key, &policy_commit)),
            CreateRole::Credit => (
                credit_key,
                leaf(&credit_key, &policy_commit, witness.credit_before),
                leaf(&credit_key, &policy_commit, witness.credit_after),
            ),
        };
        require(previous.is_none_or(|p| key > p), "KeysNotStrictlyAscending")?;
        previous = Some(key);
        let path = &witness.siblings[role as usize];
        require(root_from_path(&key, pre, path) == standing, "PreStateNotInRoot")?;
        standing = root_from_path(&key, post, path);
    }
    require(standing == witness.root, "PostRootMismatch")?;
    Ok(step)
}

/// A creation step's objects decoded and bound by address (the claim, manifest, authority evidence, witness and
/// successor evidence of one step), with none of `advance_validated`'s checks or the write set's: what a test builds a
/// refused creation's hints from, so that the refusal is the program's own.
pub fn create_step_decoded<'a>(i: &StepInputs<'a>) -> Checked<CreateStep<'a>> {
    let (claim, claim_signature) = claim(i.claim)?;
    let manifest = manifest(i.manifest)?;
    require(manifest.addr == claim.manifest_addr, "ManifestAddrMismatch")?;
    let (authority, [delegation_signature, transition_signature]) =
        authority(i.authority, &i.genesis, &i.device, &manifest.authority_position)?;
    require(authority.addr == manifest.authority_addr, "the authority evidence is not at the manifest's address")?;
    require(authority.network == i.network, "RegisterNotResolvable")?;
    require(claim.storage_set_id == i.storage_set_id, "the claim names another register")?;
    require(claim.key == authority.key, "the claim's key is not the proven key")?;
    let witness = create_witness(i.witness)?;
    require(witness.addr == manifest.witness_addr, "the witness is not at the manifest's address")?;
    let successor = crate::successor_stream::read(i.successor)?;
    let crate::successor_stream::Operation::CreateToken { supply, .. } = successor.operation else {
        return Err(Refused("not a creation"));
    };

    let sign_digest = crate::successor_stream::signed(&successor, &i.genesis, &i.device);
    let successor_signature = crate::successor_stream::signature(i.successor, &successor);
    let signed = |key, message, signature| Signed { key, message, signature };
    let owed = [
        signed(claim.key, claim.sign_digest, claim_signature),
        signed(authority.root_key, authority.delegation_sign_digest, delegation_signature),
        signed(authority.delegated_key, authority.transition_sign_digest, transition_signature),
        signed(authority.key, sign_digest, successor_signature),
    ];
    Ok(CreateStep { claim, manifest, witness, successor, supply, authority, sign_digest, owed })
}

/// The creation as a peer decides it: `create_step_unsigned`, each owed signature verifies, and the anchored policy
/// (`verify_genesis_release`) names this creator, admits its device and funds exactly the supply.
pub fn create_step<'a>(i: &StepInputs<'a>, policy: &[u8]) -> Checked<CreateStep<'a>> {
    let step = create_step_unsigned(i)?;
    for owed in &step.owed {
        require(spx::verifies(&owed.key, &owed.message, owed.signature), "SignatureInvalid")?;
    }
    let anchored = crate::successor_stream::anchored_policy(policy, &step.witness.policy_commit)?;
    require(
        (anchored.creator_genesis, anchored.creator_device) == (i.genesis, i.device),
        "the token's policy names another creator",
    )?;
    require(anchored.supply == step.supply, "the source funds another amount than the credit adds")?;
    Ok(step)
}

// ── research build: SoFi setup, market vault creation and escrow vault creation (types/operations.rs SofiSetup,
// SofiVaultCreate, EscrowVaultCreate; economic/write_set.rs semantic_write_set, verify_operation_write_set;
// economic/lineage.rs advance_validated) ──────────────────────────────────────────────────────────────────────────

/// The three operations' tags (`types/operations.rs`).
pub const OP_SOFI_SETUP: u8 = 34;
pub const OP_SOFI_VAULT_CREATE: u8 = 35;
pub const OP_ESCROW_VAULT_CREATE: u8 = 38;

/// Whether `tag` is one of the three SoFi operations proven here.
pub fn is_sofi(tag: u8) -> bool {
    matches!(tag, OP_SOFI_SETUP | OP_SOFI_VAULT_CREATE | OP_ESCROW_VAULT_CREATE)
}

pub const TAG_SOFI_SETUP_ID: &[u8] = b"DSM/sofi/setup-id/v1";
pub const TAG_SOFI_REL_GENESIS: &[u8] = b"DSM/sofi/rel-genesis/v1";
pub const TAG_SOFI_REL_KEY: &[u8] = b"DSM/sofi/rel-key/v1";
pub const TAG_SOFI_VAULT_ID: &[u8] = b"DSM/sofi/vault-id/v1";
pub const TAG_SOFI_VAULT_STATE_KEY: &[u8] = b"DSM/sofi/vault-state-key/v1";
pub const TAG_SOFI_VAULT_LEAF_STATE: &[u8] = b"DSM/sofi/vault-leaf-state/v1";
pub const TAG_SOFI_VAULT_CREATION_KEY: &[u8] = b"DSM/sofi/vault-creation-key/v1";
/// The namespaces of a market policy object and of escrow terms (`immutable_addr`).
pub const NS_MARKET_POLICY: &[u8] = b"DSM/market-policy-object/v1";
pub const NS_ESCROW_TERMS: &[u8] = b"DSM/escrow/terms-object/v1";
/// Research build: the tags of what the successor read states of a SoFi operation for the step, by kind (a setup,
/// a market vault's creation, an escrow vault's creation): [`sofi_values`]. No Core tag.
pub const TAG_SOFI_VALUES: [&[u8]; 3] =
    [b"DSM/economic-sofi-values/s/v1", b"DSM/economic-sofi-values/m/v1", b"DSM/economic-sofi-values/e/v1"];

pub const CLASS_SOFI_SETUP_BODY: u16 = 0x0036;
pub const CLASS_VAULT_GENESIS_PREIMAGE: u16 = 0x005A;
pub const CLASS_VAULT_STATE_LEAF: u16 = 0x004B;
pub const CLASS_VAULT_CREATION: u16 = 0x005B;
pub const CLASS_TRADER_RELATIONSHIP: u16 = 0x004D;
pub const CLASS_MARKET_POLICY: u16 = 0x0007;
pub const CLASS_ESCROW_TERMS: u16 = 0x0063;
pub const CLASS_COMPUTED_ESCROW_TERMS: u16 = 0x0067;
/// `sigalg::SPHINCS_PLUS_SPX256F`, the one algorithm `sigalg::public_key_len` knows (64-byte keys).
pub const SIGALG_SPX256F: u16 = 0x0002;
/// The market family and version a market policy must name (`ccb/decode.rs` `market_policy_at`).
pub const MARKET_FAMILY_CONSTANT_PRODUCT: u16 = 0x0001;
pub const MARKET_VERSION_BETA: u16 = 0x0001;
/// `VAULT_STATUS_ACTIVE`, `VAULT_STATUS_RETIRED`: the statuses a vault state decodes with.
pub const VAULT_STATUS_ACTIVE: u16 = 0x0001;
pub const VAULT_STATUS_RETIRED: u16 = 0x0002;
/// `ESCROW_MAX_BRANCHES`, `ESCROW_MAX_SIGNERS`, `ESCROW_MAX_OUTCOME_BYTES`, `COMPUTED_LABELS`.
pub const ESCROW_MAX_BRANCHES: u32 = 16;
pub const ESCROW_MAX_SIGNERS: u32 = 4;
pub const ESCROW_MAX_OUTCOME_BYTES: u32 = 64;
pub const COMPUTED_LABELS: [&[u8]; 3] = [b"a-wins", b"b-wins", b"void"];
/// The commits `builtin_token_id_for_policy_commit` knows (`core/token/token_state_manager.rs`): a funded token of
/// either consults no policy (`carried_policy_commits`). The first is the native token's.
pub const PRE_ROOTED: [D32; 2] = [
    [
        0xad, 0x60, 0x13, 0x9b, 0x1f, 0x32, 0x99, 0xae, 0x31, 0xb6, 0xc5, 0x7d, 0x1e, 0xfe, 0x62, 0x6b, 0x3e, 0x71, 0x66,
        0xca, 0x4d, 0xcd, 0xde, 0x43, 0x10, 0xba, 0x65, 0x09, 0xff, 0xda, 0x76, 0x60,
    ],
    [
        0x03, 0xa4, 0x2b, 0x67, 0x19, 0x17, 0xaf, 0x84, 0x2f, 0x07, 0x3d, 0x87, 0xcf, 0xa4, 0x59, 0xd8, 0x45, 0xb9, 0x68,
        0xfd, 0xb1, 0xab, 0xcb, 0x03, 0x31, 0x2d, 0x91, 0x4e, 0x35, 0x01, 0x62, 0x22,
    ],
];

/// Which of the three a SoFi step is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SofiKind {
    Setup = 0,
    Vault = 1,
    Escrow = 2,
}

/// A vault's genesis state (`VaultStateLeaf`, 0x004B v1) as its preimage carries it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaultState {
    pub owner_genesis: D32,
    pub owner_device: D32,
    pub create_position: u64,
    pub market_policy: D32,
    pub fee_policy: D32,
    pub release_policy: D32,
    pub storage_set_id: D32,
    pub generation: u64,
    pub reserve_a: u64,
    pub reserve_b: u64,
    pub status: u16,
}

impl VaultState {
    /// Its CCB bytes (230).
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(230);
        out.extend(CLASS_VAULT_STATE_LEAF.to_be_bytes());
        out.extend(1u16.to_be_bytes());
        out.extend(self.owner_genesis);
        out.extend(self.owner_device);
        out.extend(self.create_position.to_be_bytes());
        for d in [&self.market_policy, &self.fee_policy, &self.release_policy, &self.storage_set_id] {
            out.extend(d);
        }
        for v in [self.generation, self.reserve_a, self.reserve_b] {
            out.extend(v.to_be_bytes());
        }
        out.extend(self.status.to_be_bytes());
        out
    }
}

/// What a SoFi operation's head carries for the semantic write set (the inputs Core takes from the operation's
/// bytes), each value as the operation carries it:
///
/// - a setup: the body's genesis, device, position, vault and `R_T^setup` (`owner_*`, `position`, `vault_id`,
///   `root`); the rest zero;
/// - a market vault's creation: the preimage's owner and `p_create`, the creation record's vault, genesis root and
///   amounts, the genesis state's fields, the two funded commits (`token_a`, `token_b`, which the read holds to the
///   market policy's pair, its address the state's `market_policy`);
/// - an escrow vault's creation: the same, `token_a` the terms' token, `token_b` zero, and the terms' kind (1
///   signed, 2 computed), their address being all three of the state's policy slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SofiSemantic {
    pub kind: SofiKind,
    pub owner_genesis: D32,
    pub owner_device: D32,
    pub position: u64,
    pub vault_id: D32,
    pub root: D32,
    pub state: VaultState,
    pub amount_a: u64,
    pub amount_b: u64,
    pub token_a: D32,
    pub token_b: D32,
    pub terms_kind: u8,
}


/// `SofiSetupBody::decode` (0x0036 v1, strict): its genesis, device, position, vault and `R_T^setup`; `claim_ref`
/// and the key are read and nothing on a peer's path checks them (a key of a known algorithm at its width).
pub fn sofi_setup_body(bytes: &[u8]) -> Checked<SofiSemantic> {
    const WHAT: &str = "the DLV operation cannot state a write set: setup body";
    let mut c = Cursor::new(bytes, WHAT);
    c.envelope(CLASS_SOFI_SETUP_BODY, 1)?;
    let (owner_genesis, owner_device) = (c.digest()?, c.digest()?);
    let position = c.u64()?;
    let vault_id = c.digest()?;
    let _claim_ref = c.digest()?;
    let root = c.digest()?;
    require(c.u16()? == SIGALG_SPX256F, WHAT)?;
    require(c.u32()? == 64, WHAT)?;
    c.take(64)?;
    c.end()?;
    Ok(SofiSemantic {
        kind: SofiKind::Setup,
        owner_genesis,
        owner_device,
        position,
        vault_id,
        root,
        state: VaultState::default(),
        amount_a: 0,
        amount_b: 0,
        token_a: [0; 32],
        token_b: [0; 32],
        terms_kind: 0,
    })
}

/// `VaultGenesisPreimage::decode` (0x005A v1, strict, its state 0x004B v1 with a known status), and the state
/// agreeing with the preimage's owner and position (`semantic_write_set`, both creations).
pub fn vault_preimage(bytes: &[u8]) -> Checked<VaultState> {
    const WHAT: &str = "the DLV operation cannot state a write set: genesis preimage";
    let mut c = Cursor::new(bytes, WHAT);
    c.envelope(CLASS_VAULT_GENESIS_PREIMAGE, 1)?;
    let (g, d, p) = (c.digest()?, c.digest()?, c.u64()?);
    c.envelope(CLASS_VAULT_STATE_LEAF, 1)?;
    let s = VaultState {
        owner_genesis: c.digest()?,
        owner_device: c.digest()?,
        create_position: c.u64()?,
        market_policy: c.digest()?,
        fee_policy: c.digest()?,
        release_policy: c.digest()?,
        storage_set_id: c.digest()?,
        generation: c.u64()?,
        reserve_a: c.u64()?,
        reserve_b: c.u64()?,
        status: c.u16()?,
    };
    require(s.status == VAULT_STATUS_ACTIVE || s.status == VAULT_STATUS_RETIRED, WHAT)?;
    c.end()?;
    require(
        (s.owner_genesis, s.owner_device, s.create_position) == (g, d, p),
        "the genesis state disagrees with its preimage's owner or position",
    )?;
    Ok(s)
}

/// `VaultCreation::decode` (0x005B v1, strict): the vault, its genesis root, the two amounts.
pub fn vault_creation(bytes: &[u8]) -> Checked<(D32, D32, u64, u64)> {
    const WHAT: &str = "the DLV operation cannot state a write set: creation record";
    let mut c = Cursor::new(bytes, WHAT);
    c.envelope(CLASS_VAULT_CREATION, 1)?;
    let r = (c.digest()?, c.digest()?, c.u64()?, c.u64()?);
    c.end()?;
    Ok(r)
}

/// `decode_market_policy` (0x0007 v1, strict, the beta constant-product profile, its pair strictly ordered).
pub fn market_pair(bytes: &[u8]) -> Checked<(D32, D32)> {
    const WHAT: &str = "a market policy that is not canonical authorizes no pair";
    let mut c = Cursor::new(bytes, WHAT);
    c.envelope(CLASS_MARKET_POLICY, 1)?;
    require(c.u16()? == MARKET_FAMILY_CONSTANT_PRODUCT && c.u16()? == MARKET_VERSION_BETA, WHAT)?;
    let (a, b) = (c.digest()?, c.digest()?);
    c.end()?;
    require(a < b, WHAT)?;
    Ok((a, b))
}

/// A signer (`read_key`): a known algorithm, a key of its width. Answers its canonical bytes.
fn escrow_signer(c: &mut Cursor<'_>) -> Checked<Vec<u8>> {
    let alg = c.u16()?;
    let len = c.u32()?;
    require(alg == SIGALG_SPX256F && len == 64, "the escrow vault creation's terms is not canonical")?;
    let mut out = Vec::with_capacity(70);
    out.extend(alg.to_be_bytes());
    out.extend(len.to_be_bytes());
    out.extend(c.take(64)?);
    Ok(out)
}

/// `read_var_bytes(c, ESCROW_MAX_OUTCOME_BYTES)`.
fn escrow_label<'a>(c: &mut Cursor<'a>) -> Checked<&'a [u8]> {
    let n = c.u32()?;
    require((1..=ESCROW_MAX_OUTCOME_BYTES).contains(&n), "the escrow vault creation's terms is not canonical")?;
    c.take(n as usize)
}

/// `EscrowKind::decode` (signed 0x0063 v1 or computed 0x0067 v2, strict): the token, and 1 or 2 for the kind.
pub fn escrow_terms(bytes: &[u8]) -> Checked<(D32, u8)> {
    const WHAT: &str = "the escrow vault creation's terms is not canonical";
    let mut c = Cursor::new(bytes, WHAT);
    let class = c.u16()?;
    let schema = c.u16()?;
    let token = c.digest()?;
    let _external = c.digest()?;
    let kind = match (class, schema) {
        (CLASS_ESCROW_TERMS, 1) => {
            let n = c.u32()?;
            require((1..=ESCROW_MAX_BRANCHES).contains(&n), WHAT)?;
            let mut labels: Vec<&[u8]> = Vec::new();
            for _ in 0..n {
                labels.push(escrow_label(&mut c)?);
                let s = c.u32()?;
                require((1..=ESCROW_MAX_SIGNERS).contains(&s), WHAT)?;
                let mut signers = Vec::new();
                for _ in 0..s {
                    signers.push(escrow_signer(&mut c)?);
                }
                require(signers.windows(2).all(|w| w[0] < w[1]), WHAT)?;
                c.digest()?;
                c.digest()?;
            }
            require(labels.windows(2).all(|w| w[0] < w[1]), WHAT)?;
            1
        }
        (CLASS_COMPUTED_ESCROW_TERMS, 2) => {
            c.digest()?;
            c.digest()?;
            let a = escrow_signer(&mut c)?;
            let b = escrow_signer(&mut c)?;
            c.digest()?;
            c.digest()?;
            let n = c.u32()?;
            require(n == 3, WHAT)?;
            let mut labels: Vec<&[u8]> = Vec::new();
            for _ in 0..n {
                labels.push(escrow_label(&mut c)?);
                c.digest()?;
                c.digest()?;
            }
            require(a != b, WHAT)?;
            require(labels == COMPUTED_LABELS, WHAT)?;
            2
        }
        _ => return Err(Refused(WHAT)),
    };
    c.end()?;
    Ok((token, kind))
}

/// The funded commits that carry a policy (`carried_policy_commits`): those that are not pre-rooted, in order.
pub fn carried_policy_commits(funded: &[D32]) -> Vec<D32> {
    funded.iter().filter(|c| !PRE_ROOTED.contains(c)).copied().collect()
}

/// What the successor read states of a market vault's creation from its operation's fields up to its funding
/// policies (`semantic_write_set`'s SofiVaultCreate arm): the preimage and the record decode. The rest of the head's
/// checks are [`sofi_head_checks`]'s. Answers the semantic and the commits whose policies must follow.
pub fn sofi_vault_head(preimage: &[u8], creation: &[u8], _market: &[u8], fa: &D32, fb: &D32) -> Checked<(SofiSemantic, Vec<D32>)> {
    let state = vault_preimage(preimage)?;
    let (vault_id, root, amount_a, amount_b) = vault_creation(creation)?;
    let semantic = SofiSemantic {
        kind: SofiKind::Vault,
        owner_genesis: state.owner_genesis,
        owner_device: state.owner_device,
        position: state.create_position,
        vault_id,
        root,
        state,
        amount_a,
        amount_b,
        token_a: *fa,
        token_b: *fb,
        terms_kind: 0,
    };
    Ok((semantic, carried_policy_commits(&[*fa, *fb])))
}

/// A market vault creation's carried market policy (the head's bytes 403..475, behind their length at 399): the
/// object the genesis state's market slot commits, canonical, its pair the funded commits (`semantic_write_set`'s
/// SofiVaultCreate arm, `market_policy_at`).
pub fn sofi_market(s: &SofiSemantic, head: &[u8]) -> Checked<()> {
    let market = head.get(403..475).ok_or(Refused("the DLV operation cannot state a write set: market policy"))?;
    require(
        immutable_addr(NS_MARKET_POLICY, market) == s.state.market_policy,
        "the carried market policy is not the one the genesis state commits",
    )?;
    let (a, b) = market_pair(market)?;
    require((s.token_a, s.token_b) == (a, b), "the funded assets are not the pair the market policy authorizes")
}

/// The same for an escrow vault's creation (`escrow_creation_write_set`): the preimage, the record and the terms
/// decode; the state agrees with the preimage; an escrow funds a non-zero stake in `reserve_a` and nothing else;
/// the carried terms are the object all three of the state's slots name. Answers the semantic and the commits
/// whose policies must follow (the terms' token unless pre-rooted).
pub fn sofi_escrow_head(preimage: &[u8], creation: &[u8], terms: &[u8]) -> Checked<(SofiSemantic, Vec<D32>)> {
    let state = vault_preimage(preimage)?;
    let (vault_id, root, amount_a, amount_b) = vault_creation(creation)?;
    let (token, terms_kind) = escrow_terms(terms)?;
    let addr = immutable_addr(NS_ESCROW_TERMS, terms);
    require(
        (state.market_policy, state.fee_policy, state.release_policy) == (addr, addr, addr),
        "the carried terms are not the object all three of the genesis state's slots name",
    )?;
    let semantic = SofiSemantic {
        kind: SofiKind::Escrow,
        owner_genesis: state.owner_genesis,
        owner_device: state.owner_device,
        position: state.create_position,
        vault_id,
        root,
        state,
        amount_a,
        amount_b,
        token_a: token,
        token_b: [0; 32],
        terms_kind,
    };
    Ok((semantic, carried_policy_commits(&[token])))
}

/// Research build: what the successor read states of a SoFi operation for the step and for the program that later
/// reads the vault (V3), from the head's bytes as they lie, in the read (the one proof holding them). The address
/// stream is the one hash over the whole head; the read takes no second digest of it. It computes only the digests
/// Core defines over parts of it, and the values digest that states the fields:
/// - `leaf`: the record's leaf value, H(TAG_LEAF_STATE ‖ 0 ‖ its state's bytes): a creation's the record's own bytes
///   (head 315..399), a setup's `00 4D 00 01 ‖ v ‖ h0`;
/// - `aux`: a creation's state leaf value H(vault-leaf-state ‖ 0 ‖ head 81..311), a setup's `h0` =
///   H(rel-genesis ‖ 0 ‖ H(setup-id ‖ 0 ‖ head 9..113));
/// - `fields`: the head's fields the step does not otherwise hold, which V3 reads (a setup's claim reference and key,
///   head 113..145 and 183..247; an escrow's terms' class and schema and external commitment, head 403..407 and
///   439..471; zero past them);
/// - `x`: the one digest the read's fact names, every field as the head carries it:
///   - a market vault's: H(TAG_SOFI_VALUES[1] ‖ 0 ‖ G ‖ D ‖ p (head 9..81) ‖ v ‖ R_0 ‖ a ‖ b (319..399) ‖ the funded
///     commits (479, 515) ‖ the genesis state (81..311) ‖ leaf ‖ aux), 510 bytes after the tag;
///   - an escrow's: the same with the terms' token (407) and 32 zero bytes for the commits, and the terms' class and
///     schema (403..407) and external commitment (439..471) after the state, 546 bytes after the tag;
///   - a setup's: H(TAG_SOFI_VALUES[0] ‖ 0 ‖ G ‖ D ‖ p ‖ v ‖ claim_ref ‖ R_T^setup (head 9..177) ‖ the key (183..247)
///     ‖ leaf ‖ h0), 296 bytes after the tag.
///
///   The step builds the same digest from the values it checks ([`sofi_step_values`]); the merge holds the two equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SofiValues {
    pub x: D32,
    pub leaf: D32,
    pub aux: D32,
    pub fields: [u8; 96],
}

impl Default for SofiValues {
    fn default() -> Self {
        Self { x: [0; 32], leaf: [0; 32], aux: [0; 32], fields: [0; 96] }
    }
}

/// [`SofiValues`] of a SoFi operation's head (its tag first), as its bytes lie: nothing checked.
pub fn sofi_values(head: &[u8]) -> SofiValues {
    let mut padded = head.to_vec();
    padded.resize(SOFI_HEAD_MAX, 0);
    let at = |from: usize, n: usize| &padded[from..from + n];
    let mut fields = [0u8; 96];
    if head.first() == Some(&OP_SOFI_SETUP) {
        let h0 = sofi_rel_genesis(&h(TAG_SOFI_SETUP_ID, &[at(9, 104)]));
        let leaf = h(TAG_LEAF_STATE, &[&CLASS_TRADER_RELATIONSHIP.to_be_bytes(), &1u16.to_be_bytes(), at(81, 32), &h0]);
        let x = h(TAG_SOFI_VALUES[0], &[at(9, 168), at(183, 64), &leaf, &h0]);
        fields[..32].copy_from_slice(at(113, 32));
        fields[32..].copy_from_slice(at(183, 64));
        return SofiValues { x, leaf, aux: h0, fields };
    }
    let aux = h(TAG_SOFI_VAULT_LEAF_STATE, &[at(81, 230)]);
    let leaf = h(TAG_LEAF_STATE, &[at(315, 84)]);
    let x = if head.first() == Some(&OP_SOFI_VAULT_CREATE) {
        h(TAG_SOFI_VALUES[1], &[at(9, 72), at(319, 80), at(479, 32), at(515, 32), at(81, 230), &leaf, &aux])
    } else {
        fields[..4].copy_from_slice(at(403, 4));
        fields[4..36].copy_from_slice(at(439, 32));
        h(TAG_SOFI_VALUES[2], &[at(9, 72), at(319, 80), at(407, 32), &[0u8; 32], at(81, 230), at(403, 4), at(439, 32), &leaf, &aux])
    };
    SofiValues { x, leaf, aux, fields }
}

/// The longest SoFi head (a market vault's creation).
pub const SOFI_HEAD_MAX: usize = 551;

/// What the successor read checks of a creation's head beyond its decoding, every rule whose bytes the head holds
/// (`semantic_write_set`'s SofiVaultCreate and EscrowVaultCreate arms): the vault is H(vault-id ‖ 0 ‖ G ‖ D ‖ p) of
/// the head's own owner and position; the record's amounts are the genesis reserves; a market vault's carried policy
/// is the object the state's market slot names, canonical, its pair the funded commits ([`sofi_market`]). A setup's
/// head has none.
pub fn sofi_head_checks(s: &SofiSemantic, head: &[u8]) -> Checked<()> {
    if s.kind == SofiKind::Setup {
        return Ok(());
    }
    require(
        s.vault_id == sofi_vault_id(&s.owner_genesis, &s.owner_device, s.position),
        "the creation record names another vault",
    )?;
    require((s.amount_a, s.amount_b) == (s.state.reserve_a, s.state.reserve_b), "the funded amounts are not the genesis reserves")?;
    if s.kind == SofiKind::Vault {
        sofi_market(s, head)?;
    }
    Ok(())
}

/// `sofi::derive::setup_id`, `rel_genesis`, `rel_key`, `vault_id`, `vault_state_key`, `vault_creation_key`.
pub fn sofi_setup_id(genesis: &D32, device: &D32, position: u64, vault: &D32) -> D32 {
    h(TAG_SOFI_SETUP_ID, &[genesis, device, &position.to_be_bytes(), vault])
}
pub fn sofi_rel_genesis(setup_id: &D32) -> D32 {
    h(TAG_SOFI_REL_GENESIS, &[setup_id])
}
pub fn sofi_rel_key(genesis: &D32, device: &D32, vault: &D32) -> D32 {
    h(TAG_SOFI_REL_KEY, &[genesis, device, vault])
}
pub fn sofi_vault_id(genesis: &D32, device: &D32, create_position: u64) -> D32 {
    h(TAG_SOFI_VAULT_ID, &[genesis, device, &create_position.to_be_bytes()])
}
pub fn sofi_vault_creation_key(genesis: &D32, device: &D32, vault: &D32) -> D32 {
    h(TAG_SOFI_VAULT_CREATION_KEY, &[genesis, device, vault])
}

/// `sofi::lineage::genesis_root`: the root of the economic tree holding exactly the vault's state leaf.
pub fn sofi_genesis_root(vault: &D32, state: &VaultState) -> D32 {
    let key = h(TAG_SOFI_VAULT_STATE_KEY, &[vault]);
    let value = h(TAG_SOFI_VAULT_LEAF_STATE, &[&state.bytes()]);
    let mut defaults = Vec::with_capacity(HEIGHT);
    let mut node = ABSENT_LEAF;
    for _ in 0..HEIGHT {
        defaults.push(node);
        node = econ_node(&node, &node);
    }
    root_from_path(&key, econ_leaf(&key, &value), &defaults)
}

/// A relationship leaf's node (`TraderRelationshipLeaf`, 0x004D v1: the vault and `h⁰`).
pub fn sofi_relationship_leaf(key: &D32, vault: &D32, leaf: &D32) -> D32 {
    let mut state = Vec::with_capacity(68);
    state.extend(CLASS_TRADER_RELATIONSHIP.to_be_bytes());
    state.extend(1u16.to_be_bytes());
    state.extend(vault);
    state.extend(leaf);
    econ_leaf(key, &h(TAG_LEAF_STATE, &[&state]))
}

/// A creation record's node (`VaultCreation`, 0x005B v1).
pub fn sofi_creation_leaf(key: &D32, vault: &D32, root: &D32, a: u64, b: u64) -> D32 {
    let mut state = Vec::with_capacity(84);
    state.extend(CLASS_VAULT_CREATION.to_be_bytes());
    state.extend(1u16.to_be_bytes());
    state.extend(vault);
    state.extend(root);
    state.extend(a.to_be_bytes());
    state.extend(b.to_be_bytes());
    econ_leaf(key, &h(TAG_LEAF_STATE, &[&state]))
}

/// One of a SoFi step's mutations as decoded: a balance (its asset, the amounts before and after, zero when absent),
/// or a record inserted from absent (a relationship leaf's vault and `h⁰`, or a creation record's fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SofiLeaf {
    Balance { asset: D32, before: u64, after: u64 },
    Relationship { vault: D32, leaf: D32 },
    Creation { vault: D32, root: D32, a: u64, b: u64 },
}

/// A SoFi step's transition witness (`decode_transition_witness` and `verify_operation_write_set`'s classification
/// loop for the three operations): one to three mutations, balances and records inserted from absent, no source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SofiWitness {
    pub root_prev: D32,
    pub root: D32,
    pub operation_id: D32,
    pub operation_digest: D32,
    /// The mutations in the witness's order, each with its siblings.
    pub mutations: Vec<(SofiLeaf, Vec<D32>)>,
    pub addr: D32,
}

fn sofi_leaf(c: &mut Cursor<'_>) -> Checked<SofiLeaf> {
    const WHAT: &str = "UnexpectedLeafClass";
    let class = c.u16()?;
    require(c.u16()? == 1, "the leaf's schema is unknown")?;
    match class {
        CLASS_BALANCE => {
            let (asset, amount) = (c.digest()?, c.u64()?);
            require(amount != 0, "ZeroBalanceLeafMustBeAbsent")?;
            Ok(SofiLeaf::Balance { asset, before: amount, after: amount })
        }
        CLASS_TRADER_RELATIONSHIP => Ok(SofiLeaf::Relationship { vault: c.digest()?, leaf: c.digest()? }),
        CLASS_VAULT_CREATION => Ok(SofiLeaf::Creation { vault: c.digest()?, root: c.digest()?, a: c.u64()?, b: c.u64()? }),
        _ => Err(Refused(WHAT)),
    }
}

/// `decode_transition_witness`, then the shapes the three operations' classification admits: a balance before and
/// after or removed, a record (relationship or creation) inserted from absent ("a setup inserts a relationship leaf
/// from zero; it never replaces one", "a creation record is insert-only"), no credit source (the operations credit
/// nothing). A balance inserted from absent is a debit of nothing and is refused where the write set's amounts are
/// checked.
pub fn sofi_witness(bytes: &[u8]) -> Checked<SofiWitness> {
    const WHAT: &str = "the witness does not decode";
    let mut c = Cursor::new(bytes, WHAT);
    c.envelope(CLASS_WITNESS, 2)?;
    let (root_prev, root, operation_id, operation_digest) = (c.digest()?, c.digest()?, c.digest()?, c.digest()?);
    let n = c.u32()?;
    require((1..=3).contains(&n), "a SoFi step writes one to three leaves")?;
    let mut mutations = Vec::new();
    for _ in 0..n {
        c.envelope(CLASS_MUTATION, 1)?;
        let side = |c: &mut Cursor<'_>| -> Checked<Option<SofiLeaf>> {
            match c.u8()? {
                0 => Ok(None),
                1 => sofi_leaf(c).map(Some),
                _ => Err(Refused(WHAT)),
            }
        };
        let (pre, post) = (side(&mut c)?, side(&mut c)?);
        let leaf = match (pre, post) {
            (None, None) => return Err(Refused("a mutation of nothing")),
            (Some(SofiLeaf::Relationship { .. }), _) => {
                return Err(Refused("a setup inserts a relationship leaf from zero; it never replaces one"));
            }
            (Some(SofiLeaf::Creation { .. }), _) => return Err(Refused("a creation record is insert-only")),
            (None, Some(record @ (SofiLeaf::Relationship { .. } | SofiLeaf::Creation { .. }))) => record,
            (Some(SofiLeaf::Balance { asset, before, .. }), None) => SofiLeaf::Balance { asset, before, after: 0 },
            (Some(SofiLeaf::Balance { asset, before, .. }), Some(SofiLeaf::Balance { asset: a2, after, .. })) => {
                require(asset == a2, "MutationClassMismatch")?;
                SofiLeaf::Balance { asset, before, after }
            }
            (None, Some(SofiLeaf::Balance { asset, after, .. })) => SofiLeaf::Balance { asset, before: 0, after },
            (Some(SofiLeaf::Balance { .. }), Some(_)) => return Err(Refused("UnexpectedLeafClass")),
        };
        let siblings = (0..HEIGHT).map(|_| c.digest()).collect::<Checked<Vec<D32>>>()?;
        mutations.push((leaf, siblings));
    }
    require(c.u32()? == 0, "a SoFi step names no credit source")?;
    c.end()?;
    Ok(SofiWitness { root_prev, root, operation_id, operation_digest, mutations, addr: h(TAG_TRANSITION_WITNESS, &[bytes]) })
}

/// A SoFi step every check but the signatures holds of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SofiStep<'a> {
    pub claim: Claim,
    pub manifest: Manifest,
    pub witness: SofiWitness,
    pub successor: crate::successor_stream::Summary,
    pub semantic: SofiSemantic,
    /// What the successor read states of the operation's head ([`sofi_values`]).
    pub values: SofiValues,
    /// The values digest the step program builds from what it checks ([`sofi_step_values`]): its statement's and
    /// its owed successor fact's; equal to `values.x` exactly when the head is the step's.
    pub step_values: D32,
    pub authority: Authority,
    pub sign_digest: D32,
    pub owed: [Signed<'a>; 4],
}

/// A SoFi step's objects decoded and bound by address, with none of `advance_validated`'s checks or the write set's.
pub fn sofi_step_decoded<'a>(i: &StepInputs<'a>) -> Checked<SofiStep<'a>> {
    let (claim, claim_signature) = claim(i.claim)?;
    let manifest = manifest(i.manifest)?;
    require(manifest.addr == claim.manifest_addr, "ManifestAddrMismatch")?;
    let (authority, [delegation_signature, transition_signature]) =
        authority(i.authority, &i.genesis, &i.device, &manifest.authority_position)?;
    require(authority.addr == manifest.authority_addr, "the authority evidence is not at the manifest's address")?;
    require(authority.network == i.network, "RegisterNotResolvable")?;
    require(claim.storage_set_id == i.storage_set_id, "the claim names another register")?;
    require(claim.key == authority.key, "the claim's key is not the proven key")?;
    let witness = sofi_witness(i.witness)?;
    require(witness.addr == manifest.witness_addr, "the witness is not at the manifest's address")?;
    let successor = crate::successor_stream::read(i.successor)?;
    let crate::successor_stream::Operation::Sofi { semantic, values, .. } = successor.operation else {
        return Err(Refused("not a SoFi step"));
    };
    let sign_digest = crate::successor_stream::signed(&successor, &i.genesis, &i.device);
    let successor_signature = crate::successor_stream::signature(i.successor, &successor);
    let signed = |key, message, signature| Signed { key, message, signature };
    let owed = [
        signed(claim.key, claim.sign_digest, claim_signature),
        signed(authority.root_key, authority.delegation_sign_digest, delegation_signature),
        signed(authority.delegated_key, authority.transition_sign_digest, transition_signature),
        signed(authority.key, sign_digest, successor_signature),
    ];
    let mut step = SofiStep { claim, manifest, witness, successor, semantic, values, step_values: [0; 32], authority, sign_digest, owed };
    step.step_values = sofi_step_values(&step, i.position_prev);
    Ok(step)
}

/// The leaves the semantic write set writes, as (key, node before, node after) for each expected mutation, by role:
/// the debit of `token_a`, the debit of `token_b`, the record. A role a kind does not write is `None`. The balances
/// before are the witness's (the write set holds only their difference).
pub fn sofi_write_set(s: &SofiSemantic, genesis: &D32, device: &D32, w: &SofiWitness) -> Checked<Vec<(D32, D32, D32)>> {
    // Every mutation of the witness, matched to its role by what it writes (balances by asset, never by place).
    let mut out = Vec::new();
    let mut seen = [false; 3];
    let record_key = match s.kind {
        SofiKind::Setup => sofi_rel_key(genesis, device, &s.vault_id),
        _ => sofi_vault_creation_key(genesis, device, &s.vault_id),
    };
    for (leaf, _) in &w.mutations {
        match leaf {
            SofiLeaf::Balance { asset, before, after } => {
                let (role, amount) = if s.kind != SofiKind::Setup && *asset == s.token_a {
                    (0, s.amount_a)
                } else if s.kind == SofiKind::Vault && *asset == s.token_b {
                    (1, s.amount_b)
                } else {
                    return Err(Refused("a balance mutation outside the operation's legs"));
                };
                require(!seen[role], "duplicate balance mutation for one asset")?;
                seen[role] = true;
                require(before.checked_sub(amount) == Some(*after), "a leg's balance does not fall by its amount")?;
                let key = balance_key(genesis, device, asset);
                out.push((key, balance_leaf(&key, asset, *before), balance_leaf(&key, asset, *after)));
            }
            SofiLeaf::Relationship { vault, leaf } => {
                require(s.kind == SofiKind::Setup && !seen[2], "UnexpectedLeafClass")?;
                seen[2] = true;
                let h0 = sofi_rel_genesis(&sofi_setup_id(&s.owner_genesis, &s.owner_device, s.position, &s.vault_id));
                require(*vault == s.vault_id && *leaf == h0, "the relationship leaf is not the setup's")?;
                out.push((record_key, ABSENT_LEAF, sofi_relationship_leaf(&record_key, vault, leaf)));
            }
            SofiLeaf::Creation { vault, root, a, b } => {
                require(s.kind != SofiKind::Setup && !seen[2], "UnexpectedLeafClass")?;
                seen[2] = true;
                require(
                    (*vault, *root, *a, *b) == (s.vault_id, s.root, s.amount_a, s.amount_b),
                    "the inserted record is not the creation's",
                )?;
                out.push((record_key, ABSENT_LEAF, sofi_creation_leaf(&record_key, vault, root, *a, *b)));
            }
        }
    }
    let expected = match s.kind {
        SofiKind::Setup => [false, false, true],
        SofiKind::Vault => [true, true, true],
        SofiKind::Escrow => [true, false, true],
    };
    require(seen == expected, "the witness is not the exact economic effect of the operation")?;
    Ok(out)
}

/// Every check of a peer on a SoFi step but its four signatures: `authenticate`, `full_step`, `advance_validated`
/// (with a setup's position and `R_T^setup`), and the operation's semantic write set: the identity bindings, the
/// position the creation names, the derived vault and genesis root, the reserves, and the exact mutations, in
/// Core's strictly ascending key order, each pre-state in the root standing before it. What Core does not check on
/// this path is not checked: a setup's claim reference, its key against the device's, and its own signature; a
/// creation's generation, status and storage set, and its own signature.
pub fn sofi_step_unsigned<'a>(i: &StepInputs<'a>) -> Checked<SofiStep<'a>> {
    let step = sofi_step_decoded(i)?;
    let (claim, manifest, witness, successor, s) = (&step.claim, &step.manifest, &step.witness, &step.successor, &step.semantic);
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
    // The semantic write set's bindings.
    match s.kind {
        SofiKind::Setup => {
            require((s.owner_genesis, s.owner_device) == (i.genesis, i.device), "a setup writes into its own identity's tree")?;
        }
        SofiKind::Vault | SofiKind::Escrow => {
            require((s.owner_genesis, s.owner_device) == (i.genesis, i.device), "a creation debits its own owner's balances")?;
            // The vault id, the reserves and a market vault's policy are the read's ([`sofi_head_checks`]).
            if s.kind == SofiKind::Escrow {
                require(
                    s.amount_a != 0 && s.amount_b == 0,
                    "an escrow creation funds a non-zero stake in reserve_a and nothing else",
                )?;
            }
            require(s.position == claim.position, "the creation names a position other than the one it lands at")?;
            require(s.root == sofi_genesis_root(&s.vault_id, &s.state), "the creation record states a genesis root the state does not derive")?;
            if s.kind == SofiKind::Vault {
                require(s.amount_a != 0 && s.amount_b != 0, "a market vault's legs")?;
            }
        }
    }
    // The write set, in Core's key order.
    let leaves = sofi_write_set(s, &i.genesis, &i.device, witness)?;
    let mut standing = witness.root_prev;
    let mut previous: Option<D32> = None;
    for ((key, pre, post), (_, path)) in leaves.iter().zip(&witness.mutations) {
        require(previous.is_none_or(|p| *key > p), "KeysNotStrictlyAscending")?;
        previous = Some(*key);
        require(root_from_path(key, *pre, path) == standing, "PreStateNotInRoot")?;
        standing = root_from_path(key, *post, path);
    }
    require(standing == witness.root, "PostRootMismatch")?;
    if s.kind == SofiKind::Setup {
        require(s.position == i.position_prev, "SetupPositionIsNotThePredecessor")?;
        require(s.root == witness.root, "the setup's R_T^setup is not the root its own transition produces")?;
    }
    Ok(step)
}

/// Research build: the values digest the step program builds ([`sofi_values`]'s `x`) from what it checks: the
/// register's genesis and device, the position it advances from (a setup) or lands at (a creation), its own root
/// after (a setup's R_T^setup), and the read's vault, genesis root, amounts, funded commits, genesis state, leaf value,
/// aux and other fields, which it takes as hints. Equal to the read's `x` exactly when the head's owner, position and
/// setup root are the register's, the position's and the transition's: the merge holds the step's equal to the
/// read's fact.
pub fn sofi_step_values(step: &SofiStep<'_>, position_prev: u64) -> D32 {
    let s = &step.semantic;
    let v = &step.values;
    let (g, d) = (&step.claim.genesis, &step.claim.device);
    let ab = [s.amount_a.to_be_bytes(), s.amount_b.to_be_bytes()].concat();
    // The genesis state as the program lays it out: its owner and position the step's, its reserves the amounts (the
    // read holds the head's to the preimage's and the record's), its other fields the read's.
    let state = VaultState {
        owner_genesis: *g,
        owner_device: *d,
        create_position: step.claim.position,
        reserve_a: s.amount_a,
        reserve_b: s.amount_b,
        ..s.state
    }
    .bytes();
    match s.kind {
        SofiKind::Setup => h(
            TAG_SOFI_VALUES[0],
            &[g, d, &position_prev.to_be_bytes(), &s.vault_id, &v.fields[..32], &step.witness.root, &v.fields[32..], &v.leaf, &v.aux],
        ),
        SofiKind::Vault => h(
            TAG_SOFI_VALUES[1],
            &[g, d, &step.claim.position.to_be_bytes(), &s.vault_id, &s.root, &ab, &s.token_a, &s.token_b, &state, &v.leaf, &v.aux],
        ),
        SofiKind::Escrow => h(
            TAG_SOFI_VALUES[2],
            &[
                g,
                d,
                &step.claim.position.to_be_bytes(),
                &s.vault_id,
                &s.root,
                &ab,
                &s.token_a,
                &[0u8; 32],
                &state,
                &v.fields[..36],
                &v.leaf,
                &v.aux,
            ],
        ),
    }
}

/// The SoFi step as a peer decides it: `sofi_step_unsigned`, and each owed signature verifies (the device's over the
/// successor evidence, whose operation bytes hold the operation's own signature, which a peer does not verify).
pub fn sofi_step<'a>(i: &StepInputs<'a>) -> Checked<SofiStep<'a>> {
    let step = sofi_step_unsigned(i)?;
    for owed in &step.owed {
        require(spx::verifies(&owed.key, &owed.message, owed.signature), "SignatureInvalid")?;
    }
    Ok(step)
}
