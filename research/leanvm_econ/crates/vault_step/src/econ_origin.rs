//! Research build: where a trade's vaults came from (`guests/econ_origin.py`): a vault's creation as its owner's carry
//! states it, and the digest a trade's carry states of its vaults' creations.
//!
//! The owner's creation step states its vault's genesis root in its carry's cells 36-37. The first step of a vault's
//! chain is proven only over that carry; every later step takes the creation from the proof it extends. A trade's
//! carry states [`trade_digest`] of its vaults' creations in the same cells, which its opening ([`Origins`]) is checked
//! against. A creation names what finds the one cell its claim must be final at; whether it is final there is Core's
//! check, not the proof's.
use crate::history::position_bytes;
use crate::program::{cell, cells, literal};
use crate::reference::D32;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/econ_origin.py");

pub const TAG_CREATION: &[u8; 15] = b"DSM/vault-org/1";
pub const TAG_TRADE: &[u8; 15] = b"DSM/trade-org/1";

/// A vault's creation: its owner's register, the position it was made at, the claim registered there (its entry
/// digest) and the root before it. These are its carry's own fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Creation {
    pub network: D32,
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub claim: D32,
    pub root_prev: D32,
}

impl Creation {
    pub fn digest(&self) -> D32 {
        let mut m = [0u8; 192];
        m[..15].copy_from_slice(TAG_CREATION);
        m[16..48].copy_from_slice(&self.network);
        m[48..80].copy_from_slice(&self.genesis);
        m[80..112].copy_from_slice(&self.device);
        m[112..128].copy_from_slice(&position_bytes(self.position));
        m[128..160].copy_from_slice(&self.claim);
        m[160..192].copy_from_slice(&self.root_prev);
        *blake3::hash(&m).as_bytes()
    }
}

/// The creations' digests of a trade's vaults in its steps' order, the second zeros for a trade in one vault.
pub type Origins = [D32; 2];

/// What a trade's carry states of its vaults' creations.
pub fn trade_digest(origins: &Origins) -> D32 {
    let mut m = [0u8; 128];
    m[..15].copy_from_slice(TAG_TRADE);
    m[32..64].copy_from_slice(&origins[0]);
    m[64..96].copy_from_slice(&origins[1]);
    *blake3::hash(&m).as_bytes()
}

/// An opening as its four cells.
pub fn origins_cells(origins: &Origins) -> Vec<F128> {
    origins.iter().flat_map(cells).collect()
}

/// The program's constants (without its placeholders) and its functions, for the node program.
pub fn parts() -> (String, String) {
    let (head, defs) = SOURCE.split_once("# ---- body ----").expect("the origin program's body");
    (head.to_string(), defs.to_string())
}

pub fn placeholders() -> BTreeMap<String, String> {
    let tag = |t: &[u8; 15]| {
        let mut b = [0u8; 16];
        b[..15].copy_from_slice(t);
        literal(cell(&b))
    };
    BTreeMap::from([
        ("OR_TAG_CREATION_PLACEHOLDER".to_string(), tag(TAG_CREATION)),
        ("OR_TAG_TRADE_PLACEHOLDER".to_string(), tag(TAG_TRADE)),
    ])
}
