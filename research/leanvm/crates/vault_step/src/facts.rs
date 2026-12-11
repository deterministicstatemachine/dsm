//! Facts a carry may owe, and lists of them (research build). A fact is BLAKE3 over 32-byte values, the first a
//! constant key of its kind, `H(tag)`; a list's digest is a chain, `L_0 = H(list tag)`, `L_{i+1} = B3(L_i || f_i)`.
//! A facts node proves each fact of its list (a signature it verified, or a list a child proved), and a carry owes a
//! list: it is discharged by a facts proof of exactly that list.
use crate::reference::{D32, h};
use crate::spx::PK_BYTES;

pub const TAG_LIST: &[u8] = b"DSM/economic-proof/facts/v1";
pub const TAG_SPX: &[u8] = b"DSM/economic-proof/fact/spx256f/v1";
pub const TAG_AUTHORITY: &[u8] = b"DSM/economic-proof/fact/authority/v1";
pub const TAG_SUCCESSOR: &[u8] = b"DSM/economic-proof/fact/successor/v1";
pub const TAG_FAUCET_SUCCESSOR: &[u8] = b"DSM/economic-proof/fact/faucet-successor/v1";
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

/// `pk` signed `message` (SPX256f).
pub fn spx(pk: &[u8; PK_BYTES], message: &D32) -> D32 {
    b3(&[&h(TAG_SPX, &[]), pk, message])
}

/// The authority evidence at `addr` proves, for genesis `g`, device `d` and authority position `position`, on the
/// network whose name hashes to `network`, the device key `key`, signed into place by the root key's delegation
/// (signing digest `dd`) and the delegated key's transition (`td`).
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

/// The successor evidence at `addr` carries the relationship commitment `c` its fields hash to, and an operation
/// of digest `od` and cleared digest `cleared`. The evidence names no genesis or device: the step's own fields do.
pub fn successor(addr: &D32, c: &D32, od: &D32, cleared: &D32) -> D32 {
    b3(&[&h(TAG_SUCCESSOR, &[]), addr, c, od, cleared])
}

/// Research build: the successor evidence at `addr` carries the relationship commitment `c` its fields hash to, and
/// the faucet claim of the network's reserve at `generation`, whose operation digest is `od`. The generation, the one
/// field of the operation that varies, is stated so the claim's descriptor is compared to it, not re-hashed.
pub fn faucet_successor(addr: &D32, c: &D32, od: &D32, generation: u64) -> D32 {
    let mut g = [0u8; 32];
    g[..8].copy_from_slice(&generation.to_be_bytes());
    b3(&[&h(TAG_FAUCET_SUCCESSOR, &[]), addr, c, od, &g])
}
