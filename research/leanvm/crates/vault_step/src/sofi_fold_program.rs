//! The SoFi trader fold program (`guests/sofi_fold.py`, research build): Core's `validation::realize_root(T°, E)`
//! read in segments over `CCB(T°)`, with `c_T° = H(trader-core/v3 || 0 || CCB(T°))` streamed over the same bytes.
//!
//! It runs inside the node program beside the economic step guest, whose tree functions it calls, and it reads a
//! count with the SoFi claim program's `sc_count`. This module holds its source, its placeholders and the digest of
//! its start state; the reference and the planner are not written yet (the size of the SoFi pieces is measured first:
//! `aggregation`'s `sofi_size`).

use crate::econ::TAG_LEAF_STATE;
use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
use crate::successor_seg_program::stream_cells;
use crate::successor_stream::Hash;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_fold.py");

/// `DSM/sofi/trader-core/v3`: `c_T° = H(tag || 0 || CCB(T°))`.
pub const TAG_TRADER_CORE: &[u8] = b"DSM/sofi/trader-core/v3";
/// `DSM/sofi/rel-key/v1`: `k_{T,v} = H(tag || 0 || G || DevID || v)`.
pub const TAG_REL_KEY: &[u8] = b"DSM/sofi/rel-key/v1";
/// `DSM/sofi/rel-leaf/v1`: `h^(j+1) = H(tag || 0 || h^j || E)`.
pub const TAG_REL_LEAF: &[u8] = b"DSM/sofi/rel-leaf/v1";
/// `TraderRelationshipLeaf`'s envelope: class 0x004D, schema 1.
pub const TRADER_RELATIONSHIP_LEAF_ENV: [u8; 4] = [0x00, 0x4D, 0x00, 0x01];
/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-fold-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-fold/v1";
/// T°'s first byte in M (its digest's tag and zero byte first).
pub const M_OFF: u64 = TAG_TRADER_CORE.len() as u64 + 1;
/// The state's cells (`guests/sofi_fold.py`, SF_STW).
pub const STATE_CELLS: usize = 19;

const CONSTANTS: &str =
    "# ======================================================================== sofi fold: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi fold: functions";

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The relationship leaf value's stream before the leaf's fields: `economic-leaf-state/v1`, its zero byte, the
/// leaf's envelope.
fn leaf_state_stream() -> Hash {
    let mut s = Hash::tagged(TAG_LEAF_STATE);
    s.absorb(&TRADER_RELATIONSHIP_LEAF_ENV);
    s
}

/// The digest of the start state with E `e`, as `sf_digest` hashes it. A first segment states the digest of the
/// start state with E zero as where its range starts (`SF_START`): E is hinted there, carried in every later state
/// and stated in the fact, which is what binds it.
pub fn start_digest(e: &D32) -> D32 {
    let z = F128::new(0, 0);
    let mut c = vec![z; STATE_CELLS];
    c[0] = gp(M_OFF);
    c[1] = gp(0);
    c[2] = gp(0);
    c[3] = gp(M_OFF);
    let [e0, e1] = cells(e);
    c[17] = e0;
    c[18] = e1;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_STATE, &[]));
    for x in c.iter() {
        hasher.update(&cell_bytes(x));
    }
    for x in stream_cells(&Hash::tagged(TAG_TRADER_CORE)).iter() {
        hasher.update(&cell_bytes(x));
    }
    *hasher.finalize().as_bytes()
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.insert("SF_CORE0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_TRADER_CORE))));
    out.insert("SF_RKEY0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_REL_KEY))));
    out.insert("SF_RLS0_PLACEHOLDER".into(), cell_list(&stream_cells(&leaf_state_stream())));
    out.insert("SF_RNX0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_REL_LEAF))));
    out.extend(pair("SF_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("SF_START", &start_digest(&[0; 32])));
    out.extend(pair("SF_KFACT", &h(TAG_FACT, &[])));
    out
}
