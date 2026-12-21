//! Facts a carry may owe, and lists of them (research build). A fact is BLAKE3 over 32-byte values, the first a
//! constant key of its kind, `H(tag)`; a list's digest is a chain, `L_0 = H(list tag)`, `L_{i+1} = B3(L_i || f_i)`.
//! A facts node proves each fact of its list (evidence it opened, or a list a child proved), and a carry owes a list:
//! it is discharged by a facts proof of exactly that list. A signature is verified where its bytes are, by the proof
//! that opens the evidence holding them, and that evidence's fact names the key and the digest signed: no signature
//! is a fact of its own, so its bytes are hashed once, into its evidence's address.
use crate::reference::{D32, h};
use crate::spx::PK_BYTES;

pub const TAG_LIST: &[u8] = b"DSM/economic-proof/facts/v1";
pub const TAG_AUTHORITY: &[u8] = b"DSM/economic-proof/fact/authority/v1";
/// v2 names the debit's fields (recipient, token, amount, kind) in place of v1's cleared operation digest: a step names
/// the token it debits, whose policy the evidence may carry at any length.
pub const TAG_SUCCESSOR: &[u8] = b"DSM/economic-proof/fact/successor/v2";
pub const TAG_FAUCET_SUCCESSOR: &[u8] = b"DSM/economic-proof/fact/faucet-successor/v1";
/// The release leaf's fact (`release`): v2 names the parent root, the generation and the position it read.
pub const TAG_RELEASE_FACT: &[u8] = b"DSM/economic-proof/fact/reserve-release/v2";
/// A faucet claim's reserve fact (`reserve_claim`), proven from the reserve-lineage carry RC_n.
pub const TAG_RESERVE_CLAIM_FACT: &[u8] = b"DSM/economic-proof/fact/reserve-claim/v1";
pub const TAG_CREDIT_SUCCESSOR: &[u8] = b"DSM/economic-proof/fact/credit-successor/v1";
/// Research build: a creation's successor fact, and the anchored policy's fact a creation owes.
pub const TAG_CREATE_SUCCESSOR: &[u8] = b"DSM/economic-proof/fact/create-successor/v1";
pub const TAG_SOFI_SUCCESSOR: &[u8] = b"DSM/economic-proof/fact/sofi-successor/v1";
pub const TAG_POLICY_FACT: &[u8] = b"DSM/economic-proof/fact/anchored-policy/v1";
pub const TAG_NETWORK: &[u8] = b"DSM/economic-proof/network/v1";
/// The network the merge is built for (Core's vectors'): an authority fact names it by `network(NETWORK)`.
pub const NETWORK: &[u8] = b"dsm-testnet";

/// A network's name as an authority fact names it.
pub fn network(name: &[u8]) -> D32 {
    h(TAG_NETWORK, &[name])
}

fn b3(parts: &[&[u8]]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    for p in parts {
        hasher.update(p);
    }
    *hasher.finalize().as_bytes()
}

/// The empty list's digest.
pub fn empty() -> D32 {
    h(TAG_LIST, &[])
}

/// The digest of a list after appending `fact`.
pub fn append(list: &D32, fact: &D32) -> D32 {
    b3(&[list, fact])
}

pub fn list(facts: &[D32]) -> D32 {
    facts.iter().fold(empty(), |l, f| append(&l, f))
}

/// The authority evidence at `addr` proves, for genesis `g`, device `d` and authority position `position`, on the
/// network whose name hashes to `network`, the device key `key`, signed into place by the root key's delegation
/// (signing digest `dd`) and the delegated key's transition (`td`), both signatures verifying in the evidence.
#[allow(clippy::too_many_arguments)]
pub fn authority(
    addr: &D32,
    g: &D32,
    d: &D32,
    position: &D32,
    network: &D32,
    key: &[u8; PK_BYTES],
    root_key: &[u8; PK_BYTES],
    delegated_key: &[u8; PK_BYTES],
    dd: &D32,
    td: &D32,
) -> D32 {
    b3(&[&h(TAG_AUTHORITY, &[]), addr, g, d, position, network, key, root_key, delegated_key, dd, td])
}

/// A debit's kind, as its successor fact and its statement name it (the statement's last byte): a transfer with no
/// authority policy, one declaring `OnlineChecked`, a burn.
pub const KIND_TRANSFER: u8 = 0;
pub const KIND_ONLINE_CHECKED: u8 = 1;
pub const KIND_BURN: u8 = 2;

/// What a debit's operation is, as its successor fact states it: a transfer's recipient device and genesis (zero for a
/// burn), the token (`policy_commit`), `amount.value()`, and the kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Debit {
    pub to_device: D32,
    pub to_genesis: D32,
    pub policy_commit: D32,
    pub amount: u64,
    pub kind: u8,
}

/// The amount and the kind in one value: the amount's eight bytes big-endian, then zeros; the kind at byte 16 (each a
/// cell's integer bits, as the program writes them).
pub fn amount_kind(amount: u64, kind: u8) -> D32 {
    let mut v = [0u8; 32];
    v[..8].copy_from_slice(&amount.to_be_bytes());
    v[16] = kind;
    v
}

/// The successor evidence at `addr` carries the relationship commitment `c` its fields hash to, and an operation of
/// digest `od` that is the debit `d` (Core's `semantic_write_set`: a transfer to another device whose carried policy
/// parses and is transferable, or a burn whose carried policy parses and is burnable), and the device's signature in
/// it, by `key` over `signed`, verifies. The evidence names no genesis or device: the step's own fields do.
pub fn successor(addr: &D32, c: &D32, od: &D32, key: &[u8; PK_BYTES], signed: &D32, d: &Debit) -> D32 {
    b3(&[
        &h(TAG_SUCCESSOR, &[]),
        addr,
        c,
        od,
        key,
        signed,
        &d.to_device,
        &d.to_genesis,
        &d.policy_commit,
        &amount_kind(d.amount, d.kind),
    ])
}

/// Research build: a credit's successor evidence at `addr` carries the relationship commitment `c` its fields hash to,
/// over the embedded parent `parent` (the pair the acceptance's countersign names is `(parent, c)`), and an operation
/// of digest `od`, and the device's signature in it, by `key` over `signed`, verifies. Of that operation, the payee's
/// own, the fact states what Core holds of it and nothing else: it is a transfer to the device `to_device`, of
/// `amount` of the token `policy_commit`. Core's `semantic_write_set` makes the write set a credit when the recipient
/// is the register's own device, of the operation's `policy_commit` and `amount.value()`;
/// `verify_operation_write_set` holds the balance mutation to that asset and amount, and `verify_credit_source` holds
/// the funded source (the payer's debit) to the same. Core compares no other byte of the payee's operation with the
/// payer's: its recipient genesis, the locked half of its amount, its terms commitment, its own signature field and
/// its authority policy are not stated here. Nor is the payer's operation: the narrowed carry reads no acceptance
/// bundle, and ties the credit to the payer's debit by the source fact (`credit_facts::source`), the payer's carry,
/// owing nothing, holding the debit statement the credit step rebuilds from the payer's terms.
#[allow(clippy::too_many_arguments)]
pub fn credit_successor(
    addr: &D32,
    c: &D32,
    od: &D32,
    parent: &D32,
    key: &[u8; PK_BYTES],
    signed: &D32,
    to_device: &D32,
    policy_commit: &D32,
    amount: u64,
) -> D32 {
    let mut a = [0u8; 32];
    a[..8].copy_from_slice(&amount.to_be_bytes());
    b3(&[&h(TAG_CREDIT_SUCCESSOR, &[]), addr, c, od, parent, key, signed, to_device, policy_commit, &a])
}

/// Research build: the successor evidence at `addr` carries the relationship commitment `c` its fields hash to, and
/// the faucet claim of the network's reserve at `generation`, whose operation digest is `od`. The generation, the one
/// field of the operation that varies, is stated so the claim's descriptor is compared to it, not re-hashed. The
/// device's signature in it, by `key` over `signed`, verifies.
pub fn faucet_successor(addr: &D32, c: &D32, od: &D32, generation: u64, key: &[u8; PK_BYTES], signed: &D32) -> D32 {
    let mut g = [0u8; 32];
    g[..8].copy_from_slice(&generation.to_be_bytes());
    b3(&[&h(TAG_FAUCET_SUCCESSOR, &[]), addr, c, od, &g, key, signed])
}

/// Research build: the successor evidence at `addr` carries the relationship commitment `c` its fields hash to, and
/// an operation of digest `od` that is a `CreateToken` of the token `policy_commit` with the initial supply `supply`
/// (its value half), paying the protocol's fee, its strings UTF-8; the device's signature in it, by `key` over
/// `signed`, verifies. What `semantic_write_set`'s CreateToken arm reads of the operation: the fee (held to the
/// protocol's by the read itself), the token and the supply.
pub fn create_successor(addr: &D32, c: &D32, od: &D32, key: &[u8; PK_BYTES], signed: &D32, policy_commit: &D32, supply: u64) -> D32 {
    let mut a = [0u8; 32];
    a[..8].copy_from_slice(&supply.to_be_bytes());
    b3(&[&h(TAG_CREATE_SUCCESSOR, &[]), addr, c, od, key, signed, policy_commit, &a])
}

/// Research build: the successor evidence at `addr` carries the relationship commitment `c` its fields hash to, and
/// an operation of digest `od` that is a SoFi setup, market vault creation or escrow vault creation whose head meets
/// every rule whose bytes it holds (`econ::sofi_head_checks`) and states `values` (`econ::sofi_values`: the head's
/// owner, position, vault, root, amounts and tokens as they lie, its digest, the record's leaf value and the state
/// leaf value or h0), its funding policies those of the funded commits, each parsing and transferable, an escrow's
/// terms strict and at its slots' address; the device's signature in it, by `key` over `signed`, verifies.
pub fn sofi_successor(addr: &D32, c: &D32, od: &D32, key: &[u8; PK_BYTES], signed: &D32, values: &D32) -> D32 {
    b3(&[&h(TAG_SOFI_SUCCESSOR, &[]), addr, c, od, key, signed, values])
}

/// Research build: the anchored policy at the commit `policy_commit` (bytes that hash to it under `DSM/policy`) parses
/// (`parse_token_policy`), releases all of its supply at creation to the creator (`creator_genesis`,
/// `creator_device`), admits that device to issuance (its allowlist is empty or names it), and commits a genesis
/// supply of `supply`, which fits a `u64`: what `verify_genesis_release` reads of it.
pub fn anchored_policy(policy_commit: &D32, creator_genesis: &D32, creator_device: &D32, supply: u64) -> D32 {
    let mut a = [0u8; 32];
    a[..8].copy_from_slice(&supply.to_be_bytes());
    b3(&[&h(TAG_POLICY_FACT, &[]), policy_commit, creator_genesis, creator_device, &a])
}

/// A value a fact names in one cell, then a zero cell: its 8 bytes little-endian, then 24 zero bytes (the cell is the
/// value's integer bits, as `position_cell` writes a position).
pub fn value32(v: u64) -> D32 {
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&v.to_le_bytes());
    out
}

/// Research build: what a reserve release's fact states (the release read, `guests/rel_seg.py`). The release at `addr`
/// names `parent_root` as the reserve state it succeeds and `generation` as its own, and releases the payout of ERA
/// of the network's reserve under `storage_set_id` to (`genesis`, `device`) at `position` for the operation of digest
/// `operation_digest`, its claimant `key` (the device's: its device id is `key` and the AttA the release carries),
/// whose directory entry names that key, the device, and the authority evidence at `entry_evidence_addr` for
/// `entry_authority_position`. The key signs `sign_digest` (the release) and `entry_sign_digest` (the entry): both
/// signatures, in the release's own bytes, verify. Which reserve state the release succeeds is not the leaf's: the
/// reserve step (`reserve::reserve_step`, the guest's `rs_step`) compares `parent_root` and `generation` with the
/// carry it extends.
pub struct Release {
    pub addr: D32,
    pub parent_root: D32,
    pub generation: u64,
    pub position: u64,
    pub genesis: D32,
    pub device: D32,
    pub operation_digest: D32,
    pub storage_set_id: D32,
    pub key: [u8; PK_BYTES],
    pub entry_evidence_addr: D32,
    pub entry_authority_position: D32,
    pub sign_digest: D32,
    pub entry_sign_digest: D32,
}

pub fn release(r: &Release) -> D32 {
    // The generation and the position share one 32-byte value: each a cell of its integer bits.
    let mut nq = [0u8; 32];
    nq[..8].copy_from_slice(&r.generation.to_le_bytes());
    nq[16..24].copy_from_slice(&r.position.to_le_bytes());
    b3(&[
        &h(TAG_RELEASE_FACT, &[]),
        &r.addr,
        &r.parent_root,
        &nq,
        &r.genesis,
        &r.device,
        &r.operation_digest,
        &r.storage_set_id,
        &r.key,
        &r.entry_evidence_addr,
        &r.entry_authority_position,
        &r.sign_digest,
        &r.entry_sign_digest,
    ])
}

/// Research build: a faucet claim's reserve fact F_res. The reserve's lineage under `storage_set_id`, as a
/// reserve-lineage carry owing nothing states it, has at `generation` the release at `addr` as its step, which
/// releases the payout to (`genesis`, `device`) at `position` for the operation of digest `operation_digest`, its
/// claimant `key`. The merge owes it for a faucet claim; a facts node proves it from the carry RC_n
/// (`reserve::claim_fact` of the carry's cells).
#[allow(clippy::too_many_arguments)]
pub fn reserve_claim(
    addr: &D32,
    generation: u64,
    storage_set_id: &D32,
    genesis: &D32,
    device: &D32,
    position: u64,
    operation_digest: &D32,
    key: &[u8; PK_BYTES],
) -> D32 {
    b3(&[
        &h(TAG_RESERVE_CLAIM_FACT, &[]),
        addr,
        &value32(generation),
        storage_set_id,
        genesis,
        device,
        &value32(position),
        operation_digest,
        key,
    ])
}
