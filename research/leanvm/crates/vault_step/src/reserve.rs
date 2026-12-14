//! Research build: the faucet reserve's lineage carry RC_g (design `reserve-lineage-carry-design.md`, sections 2.1
//! to 2.3), as a reference: the reserve state at any generation, its root X_g and generation digest d_g as Core
//! computes them, the reserve step that extends RC_{g-1} by release g, the carry's cells and the claim fact F_res a
//! facts node states from RC_g.
//!
//! RC_g states: the state of root X_g, with generation digest d_g, is the state of the network's reserve under set S
//! after g releases from R_0, each of which verifies and succeeds the state before it as Core's `release_of` decides.
//! Which release holds a cell is not stated: the endpoint reads that from DSM
//! (`aggregation::endpoint::accept_reserve_head`), from the head's two cells.
//!
//! The guest's reserve step is `rs_step` in `guests/econ_final.py`; its hints are [`step_hints`].

use crate::econ::{self, ReserveState, ERA_FAUCET_PAYOUT, RESERVE_GENESIS_SUPPLY, TAG_RESERVE_STATE};
use crate::facts;
use crate::history;
use crate::program::{Witness, cells};
use crate::reference::{D32, h};
use crate::spx::PK_BYTES;
use primitives::field::F128;

/// `TAG_DSM_SHARED_LINEAGE_GENESIS`: `d_0 = H(tag ‖ CCB(SharedGenesisV1))`.
pub const TAG_SHARED_GENESIS: &[u8] = b"DSM/shared-lineage/genesis/v1";
/// `TAG_DSM_SHARED_LINEAGE_GENERATION`: `d_g = H(tag ‖ CCB(SharedGenerationV1))`.
pub const TAG_SHARED_GENERATION: &[u8] = b"DSM/shared-lineage/generation/v1";
/// `class::SHARED_LINEAGE_GENESIS`, `class::SHARED_LINEAGE_GENERATION`, `SCHEMA_V1`, `LineageKind::Reserve`.
pub const CLASS_SHARED_GENESIS: u16 = 0x006C;
pub const CLASS_SHARED_GENERATION: u16 = 0x006D;
pub const SHARED_SCHEMA: u16 = 1;
pub const KIND_RESERVE: u8 = 2;
/// The last generation the reserve has: the genesis supply released ten thousand at a time.
pub const LAST_GENERATION: u64 = RESERVE_GENESIS_SUPPLY / ERA_FAUCET_PAYOUT;
/// The economic statement's mark of a reserve-lineage carry.
pub const MARK: u8 = 8;

/// Why the reference refuses a reserve step or a claim against a carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused(pub &'static str);

/// `R_0` of the network's reserve under `storage_set_id` (`NativeReserveState::genesis`).
pub fn genesis(storage_set_id: &D32) -> ReserveState {
    ReserveState::genesis(facts::NETWORK, storage_set_id)
}

/// `NativeReserveState::at_generation`: the state at `generation` whose predecessor is `predecessor`. None where
/// Core's has no such generation: past the supply, or at 0 with another predecessor than the genesis step.
pub fn state_at(storage_set_id: &D32, generation: u64, predecessor: &D32) -> Option<ReserveState> {
    let r0 = genesis(storage_set_id);
    if generation == 0 && *predecessor != r0.predecessor {
        return None;
    }
    let released = generation.checked_mul(ERA_FAUCET_PAYOUT)?;
    Some(ReserveState {
        remaining: RESERVE_GENESIS_SUPPLY.checked_sub(released)?,
        generation,
        predecessor: *predecessor,
        ..r0
    })
}

/// X_g: the root of the state at `generation` whose predecessor is `predecessor`.
pub fn root_at(storage_set_id: &D32, generation: u64, predecessor: &D32) -> Option<D32> {
    state_at(storage_set_id, generation, predecessor).map(|s| s.root())
}

/// d_0: `SharedGenesisV1(kind 2, reserve id, X_0, policy commit)` (`reserve_lineage_genesis`).
pub fn genesis_digest(storage_set_id: &D32) -> D32 {
    let r0 = genesis(storage_set_id);
    h(
        TAG_SHARED_GENESIS,
        &[
            &CLASS_SHARED_GENESIS.to_be_bytes(),
            &SHARED_SCHEMA.to_be_bytes(),
            &[KIND_RESERVE],
            &r0.reserve_id,
            &r0.root(),
            &r0.policy_commit,
        ],
    )
}

/// d_g: `SharedGenerationV1(kind 2, reserve id, g, d_{g-1}, X_g, step_g)`, the step the release's address.
pub fn generation_digest(generation: u64, parent: &D32, root: &D32, step: &D32) -> D32 {
    h(
        TAG_SHARED_GENERATION,
        &[
            &CLASS_SHARED_GENERATION.to_be_bytes(),
            &SHARED_SCHEMA.to_be_bytes(),
            &[KIND_RESERVE],
            &econ::era_reserve_id(facts::NETWORK),
            &generation.to_be_bytes(),
            parent,
            root,
            step,
        ],
    )
}

/// The authority values of a release's entry the reserve step owes as the entry's authority fact: what the authority
/// leaf over the entry's evidence states besides what the release fact names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryAuthority {
    pub root_key: [u8; PK_BYTES],
    pub delegated_key: [u8; PK_BYTES],
    pub delegation_sign_digest: D32,
    pub transition_sign_digest: D32,
}

impl EntryAuthority {
    pub fn of(a: &econ::Authority) -> Self {
        Self {
            root_key: a.root_key,
            delegated_key: a.delegated_key,
            delegation_sign_digest: a.delegation_sign_digest,
            transition_sign_digest: a.transition_sign_digest,
        }
    }
}

/// RC_g, or the reserve step's statement before its entry's authority is discharged (`owed` nonzero).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carry {
    pub generation: u64,
    pub storage_set_id: D32,
    /// X_g.
    pub root: D32,
    /// d_g.
    pub digest: D32,
    /// step_g: release g's address, R_g's predecessor.
    pub step: D32,
    /// step_{g-1}: R_{g-1}'s predecessor (the genesis step at g = 1).
    pub step_prev: D32,
    pub recipient_genesis: D32,
    pub recipient_device: D32,
    pub operation_digest: D32,
    pub position: u64,
    pub key: [u8; PK_BYTES],
    /// The authority fact of release g's entry.
    pub authority: D32,
    /// The statement digest of the RC_{g-1} proof it extends; zeros at g = 1.
    pub parent: D32,
    pub owed: D32,
    /// The fixed history tree of the lineage: leaf g is [`history_entry`].
    pub history: D32,
}

/// Leaf g of a carry's history: the set (as the network), X_g (as the genesis), step_g (as the device), g, d_g (as
/// the claim) and the reserve id (as the root).
pub fn history_entry(storage_set_id: &D32, generation: u64, root: &D32, step: &D32, digest: &D32) -> history::Entry {
    history::Entry {
        network: *storage_set_id,
        genesis: *root,
        device: *step,
        position: generation,
        claim: *digest,
        root: econ::era_reserve_id(facts::NETWORK),
    }
}

impl Carry {
    /// Its own leaf of its history.
    pub fn entry(&self) -> history::Entry {
        history_entry(&self.storage_set_id, self.generation, &self.root, &self.step, &self.digest)
    }

    /// The statement's eighteen digests in the economic slot's order (network, genesis, device, root before, root,
    /// claim before, proof before, operation, witness, anchors, manifest, authority, parent, proof, claim, owed,
    /// history, keys): set, X_g, d_g, step_g, step_{g-1}, recipient genesis, recipient device, operation digest, the
    /// position (a value), the key's two halves, the entry's authority fact, the parent, zero, zero, owed, history,
    /// zero.
    pub fn digests(&self) -> [D32; 18] {
        let (k0, k1) = self.key.split_at(32);
        [
            self.storage_set_id,
            self.root,
            self.digest,
            self.step,
            self.step_prev,
            self.recipient_genesis,
            self.recipient_device,
            self.operation_digest,
            facts::value32(self.position),
            k0.try_into().expect("32 bytes"),
            k1.try_into().expect("32 bytes"),
            self.authority,
            self.parent,
            [0; 32],
            [0; 32],
            self.owed,
            self.history,
            [0; 32],
        ]
    }

    /// The slot's 38 cells.
    pub fn slot(&self) -> crate::econ_final_program::Slot {
        crate::econ_final_program::slot(MARK, self.generation, &self.digests())
    }

    /// The carry's cells read back from a slot of mark 8; None for another mark or cells no carry has.
    pub fn of_digests(generation: u64, d: &[D32; 18]) -> Option<Self> {
        let position = u64::from_le_bytes(d[8][..8].try_into().ok()?);
        if d[8] != facts::value32(position) || d[13] != [0; 32] || d[14] != [0; 32] || d[17] != [0; 32] {
            return None;
        }
        let mut key = [0u8; PK_BYTES];
        key[..32].copy_from_slice(&d[9]);
        key[32..].copy_from_slice(&d[10]);
        Some(Self {
            generation,
            storage_set_id: d[0],
            root: d[1],
            digest: d[2],
            step: d[3],
            step_prev: d[4],
            recipient_genesis: d[5],
            recipient_device: d[6],
            operation_digest: d[7],
            position,
            key,
            authority: d[11],
            parent: d[12],
            owed: d[15],
            history: d[16],
        })
    }
}

/// The entry's authority fact the reserve step owes, from the release fact's fields and the entry's authority values.
pub fn entry_authority_fact(r: &facts::Release, a: &EntryAuthority) -> D32 {
    facts::authority(
        &r.entry_evidence_addr,
        &r.genesis,
        &r.device,
        &r.entry_authority_position,
        &facts::network(facts::NETWORK),
        &r.key,
        &a.root_key,
        &a.delegated_key,
        &a.delegation_sign_digest,
        &a.transition_sign_digest,
    )
}

/// The reserve step RS_n: release n, whose fact the release leaf states (`r`), extends `parent` = (RC_{n-1}, the
/// digest of its proof's statement), or R_0 under the release's set when `parent` is None. What Core's
/// `release_constructible` checks against the parent: the parent owes nothing, n = g + 1 (n = 1 from R_0), n is a
/// generation the reserve has (`amount <= remaining`: n ≤ 800,000,000), the release's parent root is X_{n-1}, its set
/// the parent's. The state it installs: X_n of the remaining supply S − n·10,000 and predecessor the release's
/// address; d_n; the entry's authority fact owed; leaf n written by `siblings`, the 32 siblings of leaf n under the
/// parent's history root (the empty tree's at n = 1), which must hold no leaf there.
pub fn reserve_step(
    parent: Option<(&Carry, &D32)>,
    r: &facts::Release,
    authority: &EntryAuthority,
    siblings: &[D32],
) -> Result<Carry, Refused> {
    let n = r.generation;
    let set = r.storage_set_id;
    let (root_prev, history_prev) = match parent {
        None => {
            if n != 1 {
                return Err(Refused("a generation past 1 extends the carry of the generation before it"));
            }
            (genesis(&set).root(), history::empty(history::DEPTH))
        }
        Some((c, _)) => {
            if c.owed != [0; 32] {
                return Err(Refused("the carry it extends still owes facts"));
            }
            if n != c.generation.wrapping_add(1) || n == 0 {
                return Err(Refused("release generation is not the parent's successor"));
            }
            if set != c.storage_set_id {
                return Err(Refused("release names a foreign storage set"));
            }
            (c.root, c.history)
        }
    };
    if n > LAST_GENERATION {
        return Err(Refused("release exceeds what remains"));
    }
    if r.parent_root != root_prev {
        return Err(Refused("release does not succeed this reserve state"));
    }
    if siblings.len() != history::DEPTH || history::fold([0; 32], n, siblings) != history_prev {
        return Err(Refused("the history siblings do not show leaf n empty under the parent's history"));
    }
    Ok(reserve_step_unchecked(parent, r, authority, siblings))
}

/// The cells [`reserve_step`] states, without its checks: what a prover is given to state, which the program refuses
/// where the reference does.
pub fn reserve_step_unchecked(
    parent: Option<(&Carry, &D32)>,
    r: &facts::Release,
    authority: &EntryAuthority,
    siblings: &[D32],
) -> Carry {
    let n = r.generation;
    let set = r.storage_set_id;
    let (digest_prev, step_prev, parent_digest) = match parent {
        None => (genesis_digest(&set), genesis(&set).predecessor, [0; 32]),
        Some((c, digest)) => (c.digest, c.step, *digest),
    };
    let remaining = RESERVE_GENESIS_SUPPLY.wrapping_sub(n.wrapping_mul(ERA_FAUCET_PAYOUT));
    let root = ReserveState { remaining, generation: n, predecessor: r.addr, ..genesis(&set) }.root();
    let digest = generation_digest(n, &digest_prev, &root, &r.addr);
    let entry = history_entry(&set, n, &root, &r.addr, &digest);
    let authority_fact = entry_authority_fact(r, authority);
    Carry {
        generation: n,
        storage_set_id: set,
        root,
        digest,
        step: r.addr,
        step_prev,
        recipient_genesis: r.genesis,
        recipient_device: r.device,
        operation_digest: r.operation_digest,
        position: r.position,
        key: r.key,
        authority: authority_fact,
        parent: parent_digest,
        owed: facts::list(&[authority_fact]),
        history: history::fold(history::leaf(&entry), n, siblings),
    }
}

/// The reserve discharge: the step's carry owing nothing once a facts proof states its owed list.
pub fn discharge(step: &Carry, facts_list: &D32) -> Result<Carry, Refused> {
    if *facts_list != step.owed {
        return Err(Refused("the facts proven are not what the reserve step owes"));
    }
    Ok(Carry { owed: [0; 32], ..*step })
}

/// F_res of a faucet claim, from RC_n owing nothing: the release at step_n is the reserve's step at generation n under
/// the set, releasing to the recipient at its position for its operation, its claimant the key.
pub fn claim_fact(c: &Carry) -> Result<D32, Refused> {
    if c.owed != [0; 32] {
        return Err(Refused("the carry still owes facts"));
    }
    Ok(facts::reserve_claim(
        &c.step,
        c.generation,
        &c.storage_set_id,
        &c.recipient_genesis,
        &c.recipient_device,
        c.position,
        &c.operation_digest,
        &c.key,
    ))
}

/// The release fact's fields as the release leaf states them, from a release Core's decoding accepts.
pub fn release_read(envelope: &[u8]) -> Option<facts::Release> {
    let (r, parts) = econ::release(envelope).ok()?;
    Some(facts::Release {
        addr: r.addr,
        parent_root: r.parent_root,
        generation: r.generation,
        position: r.recipient_position,
        genesis: r.recipient_genesis,
        device: r.recipient_device,
        operation_digest: r.recipient_operation_digest,
        storage_set_id: r.storage_set_id,
        key: r.claimant_key,
        entry_evidence_addr: h(econ::TAG_AUTHORITY_EVIDENCE, &[parts.entry_evidence]),
        entry_authority_position: r.entry.authority_position,
        sign_digest: r.sign_digest,
        entry_sign_digest: r.entry.sign_digest,
    })
}

/// The reference's verdict on a release as the successor of the state at `parent_generation` whose predecessor is
/// `parent_predecessor`, under `storage_set_id`: Core's `release_constructible` but the entry's own verification
/// (its signature and its authority evidence, owed as the release leaf's signature check and the authority fact).
/// The state it installs, or the refusal.
pub fn release_verdict(
    storage_set_id: &D32,
    parent_generation: u64,
    parent_predecessor: &D32,
    envelope: &[u8],
) -> Result<ReserveState, Refused> {
    let parent = state_at(storage_set_id, parent_generation, parent_predecessor).ok_or(Refused("the reserve has no such generation"))?;
    let (r, _) = econ::release(envelope).map_err(|e| Refused(e.0))?;
    econ::release_succeeds(&parent, &r).map_err(|e| Refused(e.0))
}

/// The value of a u64 as the guest holds it: its integer bits in one cell.
fn value_cell(v: u64) -> F128 {
    F128::new(v, 0)
}

/// What the guest's reserve step (`rs_step`) pops: whether it starts at R_0, the release fact's values, the remaining
/// supply after n and 800,000,000 − n (each a value), the entry's authority values, then the history append's bits
/// and siblings. The children's indices (`rs_carry`, `rs_facts`) are the node's.
pub fn step_hints(first: bool, r: &facts::Release, authority: &EntryAuthority, siblings: &[D32]) -> Witness {
    let mut w: std::collections::BTreeMap<String, Vec<Vec<F128>>> = std::collections::BTreeMap::new();
    let mut push = |name: &str, v: Vec<F128>| w.entry(name.to_string()).or_default().push(v);
    push("rs_first", vec![F128::from(u128::from(first))]);
    let mut rel = Vec::with_capacity(26);
    rel.extend(cells(&r.addr));
    rel.extend(cells(&r.parent_root));
    rel.push(value_cell(r.generation));
    rel.push(value_cell(r.position));
    for d in [&r.genesis, &r.device, &r.operation_digest, &r.storage_set_id] {
        rel.extend(cells(d));
    }
    rel.extend(cells(&r.key[..32].try_into().expect("32 bytes")));
    rel.extend(cells(&r.key[32..].try_into().expect("32 bytes")));
    for d in [&r.entry_evidence_addr, &r.entry_authority_position, &r.sign_digest, &r.entry_sign_digest] {
        rel.extend(cells(d));
    }
    push("rs_rel", rel);
    let remaining = RESERVE_GENESIS_SUPPLY.wrapping_sub(r.generation.wrapping_mul(ERA_FAUCET_PAYOUT));
    push("rs_r", vec![value_cell(remaining)]);
    push("rs_t", vec![value_cell(LAST_GENERATION.wrapping_sub(r.generation))]);
    let mut au = Vec::with_capacity(12);
    for k in [&authority.root_key, &authority.delegated_key] {
        au.extend(cells(&k[..32].try_into().expect("32 bytes")));
        au.extend(cells(&k[32..].try_into().expect("32 bytes")));
    }
    au.extend(cells(&authority.delegation_sign_digest));
    au.extend(cells(&authority.transition_sign_digest));
    push("rs_au", au);
    push("hx_bits", (0..32).map(|l| F128::from(u128::from((r.generation >> l) & 1))).collect());
    push("hx_sib", siblings.iter().flat_map(cells).collect());
    w.into_iter().collect()
}

/// The placeholders of the reserve step's constants (`guests/econ_final.py`, `RS_*`).
pub fn placeholders() -> std::collections::BTreeMap<String, String> {
    use crate::program::{gp, literal};
    let list = |b: &[u8]| format!("[{}]", b.iter().map(u8::to_string).collect::<Vec<_>>().join(", "));
    let r0 = genesis(&[0; 32]);
    let tagged = |t: &[u8]| [t, &[0]].concat();
    // X's message before the remaining supply: the tag, the reserve id, the policy commit.
    let x_head = [&tagged(TAG_RESERVE_STATE)[..], &r0.reserve_id, &r0.policy_commit].concat();
    assert_eq!(x_head.len(), 92);
    // X_0's message before the set: that, the whole supply, generation 0.
    let x0_head = [&x_head[..], &RESERVE_GENESIS_SUPPLY.to_be_bytes(), &0u64.to_be_bytes()].concat();
    assert_eq!(x0_head.len(), 108);
    let env = |class: u16| [&class.to_be_bytes()[..], &SHARED_SCHEMA.to_be_bytes(), &[KIND_RESERVE]].concat();
    let d_head = [&tagged(TAG_SHARED_GENERATION)[..], &env(CLASS_SHARED_GENERATION), &r0.reserve_id].concat();
    assert_eq!(d_head.len(), 70);
    let d0_head = [&tagged(TAG_SHARED_GENESIS)[..], &env(CLASS_SHARED_GENESIS), &r0.reserve_id].concat();
    assert_eq!(d0_head.len(), 67);
    let [s0, s1] = cells(&r0.predecessor);
    let [i0, i1] = cells(&r0.reserve_id);
    let [k0, k1] = cells(&h(facts::TAG_RESERVE_CLAIM_FACT, &[]));
    [
        ("RS_XHEAD", list(&x_head)),
        ("RS_X0HEAD", list(&x0_head)),
        ("RS_DHEAD", list(&d_head)),
        ("RS_D0HEAD", list(&d0_head)),
        ("RS_GSTEP", list(&r0.predecessor)),
        ("RS_POLICY", list(&r0.policy_commit)),
        ("RS_GSTEP0", literal(s0)),
        ("RS_GSTEP1", literal(s1)),
        ("RS_RID0", literal(i0)),
        ("RS_RID1", literal(i1)),
        ("RS_G_LAST", literal(gp(LAST_GENERATION))),
        ("RS_G_SUPPLY", literal(gp(RESERVE_GENESIS_SUPPLY))),
        ("FX_KRES0", literal(k0)),
        ("FX_KRES1", literal(k1)),
    ]
    .into_iter()
    .map(|(k, v)| (format!("{k}_PLACEHOLDER"), v))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_cell_is_the_position_cell() {
        for v in [0u64, 1, 2, 127, 128, 800_000_000, u64::MAX] {
            assert_eq!(value_cell(v), crate::econ_final_program::position_cell(v));
            assert_eq!(cells(&facts::value32(v))[0], value_cell(v));
        }
    }

    #[test]
    fn the_supply_ends_at_generation_800_000_000() {
        let set = [7; 32];
        assert_eq!(LAST_GENERATION, 800_000_000);
        assert_eq!(state_at(&set, LAST_GENERATION, &[1; 32]).map(|s| s.remaining), Some(0));
        assert_eq!(state_at(&set, LAST_GENERATION + 1, &[1; 32]), None);
        assert_eq!(state_at(&set, 0, &[1; 32]), None);
        assert_eq!(state_at(&set, 0, &genesis(&set).predecessor), Some(genesis(&set)));
    }
}
