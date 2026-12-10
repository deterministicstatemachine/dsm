//! Claim-list digests and a node's public statement.

use super::cells::{cell_bytes, count, pack_16_bytes};
use super::deferred::DeferredClaim;
use super::guest::fs_seed;
use super::{AggregateClaims, LeanSphincsClaim, LeanXmssClaim};
use claims::{EconomicChain, GuestVersion};
use fiat_shamir_prover::merkle::hash_to_scalars;
use primitives::field::F128;

/// Claims the guest hashes a loop frame: 68 cells, four whole block pairs.
pub(super) const CLAIM_GROUP: usize = 17;
const _: () = assert!((CLAIM_GROUP * 64).is_multiple_of(2 * keccak256::RATE));
/// Groups of [`CLAIM_GROUP`] the guest's main list loop hashes a frame.
pub(super) const BIG_GROUPS: usize = 8;
const CLAIM_BIG: usize = CLAIM_GROUP * BIG_GROUPS;

/// How the guest splits a list of `n` claims: the whole frames of [`CLAIM_BIG`], then
/// the whole groups of [`CLAIM_GROUP`], then the claims after them. Its own product
/// identity and range checks pin all three, so this only has to agree with them
/// (`list_split` in the guest). A list is never empty here: both claim lists are
/// guarded at the call, since the guest hashes an empty one without a split at all.
pub(super) fn list_split(n: usize) -> Vec<F128> {
    assert!(n > 0, "an empty list has no split");
    let rest = n % CLAIM_BIG;
    vec![
        count(n / CLAIM_BIG),
        count(rest / CLAIM_GROUP),
        count(rest % CLAIM_GROUP),
    ]
}

/// One scheme's declared claims, hashed plainly: 64 bytes a claim, its pubkey then
/// the message it signed, and an empty list hashes the empty string. The guest
/// computes this same digest [`CLAIM_GROUP`] claims at a time (`claim_list_digest`).
pub(super) fn claim_list_digest(claims: impl IntoIterator<Item = [F128; 4]>) -> [F128; 2] {
    cell_hash(claims.into_iter().flatten())
}

/// A claim as the four cells the guest hashes and its verifier reads: the pubkey's
/// two halves (`to_bytes`), then the message that pubkey signed.
fn claim_cells(pk: &[u8; 32], message: &[u8; 32]) -> [F128; 4] {
    [
        pack_16_bytes(&pk[..16]),
        pack_16_bytes(&pk[16..]),
        pack_16_bytes(&message[..16]),
        pack_16_bytes(&message[16..]),
    ]
}

pub(super) fn lean_xmss_claim_cells((pk, message): &LeanXmssClaim) -> [F128; 4] {
    claim_cells(&pk.to_bytes(), message)
}

pub(super) fn lean_sphincs_claim_cells((pk, message): &LeanSphincsClaim) -> [F128; 4] {
    claim_cells(&pk.to_bytes(), message)
}

/// The statement's fixed header, ahead of the deferred cells: the seed, the two
/// claim-list digests (leanXMSS then leanSPHINCS), and the DA digest ([`verifier::da::digest`]).
/// Fed to the guest as `STMT_HEADER`, which pins where its deferred cells start;
/// the header cells themselves are written out again there, and only the
/// end-to-end statement check holds the two spellings together.
pub(super) fn statement_header(version: GuestVersion) -> usize {
    8 + claims::VAULT_SLOTS * VAULT_CELLS
        + match version {
            GuestVersion::V1 => 0,
            GuestVersion::V2 => ECON_CELLS,
        }
}

/// Research build: one vault chain's cells in the statement header. The header carries [`claims::VAULT_SLOTS`] of
/// them after the DA digest, a slot for each step the node proves, in the steps' order, the slots past the last
/// chain zeros. A slot's cells: the vault, the first and
/// last roots, the external commitment and the attempt key (two cells each, a value's little-endian limbs), the
/// generation as one cell (`vault_step.py`'s `int_limb` of its digits), 1 marking a chain, the op digest, and the
/// commitment of the proof the last step extended (the two cells of that proof's statement digest; zeros for a chain
/// that starts at this step); zeros for none.
pub(super) const VAULT_CELLS: usize = 16;

/// Every slot's cells, the chains' then zeros. A statement has no cell for a chain past [`claims::VAULT_SLOTS`]:
/// claims that list more are no node's (`proof::is_sorted` refuses them before anything is hashed, and
/// [`claims::AggregateClaims::from_bytes`] decodes none).
pub(super) fn vault_cells(vaults: &[claims::VaultChain]) -> Vec<F128> {
    let mut cells: Vec<F128> = vaults.iter().take(claims::VAULT_SLOTS).flat_map(chain_cells).collect();
    cells.resize(claims::VAULT_SLOTS * VAULT_CELLS, F128::from(0u128));
    cells
}

/// Research build: the economic chain's cells in the second program's statement header, after the vault slots; zeros
/// for none. A chain's cells: the network, the genesis and the device (two cells each, a value's little-endian
/// limbs), the position as one cell (`vault_step.py`'s `int_limb` of its digits), 2 marking an economic chain (a
/// vault chain's mark is 1), then two cells each for the root before, the root, the reference of the claim before,
/// the commitment of the proof before, the operation digest, the mutation commitment, the anchors' digest, the
/// digest of the signatures owed, the commitment and the claim this chain's head is final at, and one cell that is 1
/// once it is final.
pub(super) const ECON_CELLS: usize = 29;

fn econ_cells(e: &EconomicChain) -> Vec<F128> {
    use vault_step::program::cells;
    [cells(&e.network), cells(&e.genesis), cells(&e.device)]
        .into_iter()
        .flatten()
        .chain([digits_cell(e.position), F128::from(2u128)])
        .chain(
            [
                &e.root_prev,
                &e.root,
                &e.claim_prev,
                &e.proof_prev,
                &e.op_digest,
                &e.mutations,
                &e.anchors,
                &e.owed,
                &e.commitment,
                &e.claim,
            ]
            .into_iter()
            .flat_map(cells),
        )
        .chain([F128::from(u128::from(e.is_final))])
        .collect()
}

/// Every chain slot's cells of a statement of `version`, in the statement's order: the vault slots, then, in the
/// second program, the economic slot. What a node is hinted of each child (`child_vault`) and hashes of itself.
pub(super) fn slot_cells(
    version: GuestVersion,
    vaults: &[claims::VaultChain],
    economic: Option<&EconomicChain>,
) -> Vec<F128> {
    let mut cells = vault_cells(vaults);
    if version == GuestVersion::V2 {
        let at = cells.len();
        cells.extend(economic.map(econ_cells).unwrap_or_default());
        cells.resize(at + ECON_CELLS, F128::from(0u128));
    }
    cells
}

/// A `u64` as the one cell `vault_step.py`'s `int_limb` makes of its sixteen hex digits.
fn digits_cell(value: u64) -> F128 {
    (0..16).fold(F128::from(0u128), |acc, k| {
        let digit = (value >> (4 * k)) & 15;
        acc + F128::from(u128::from(digit)) * F128::from(primitives::field::g_pow(4 * k))
    })
}

fn chain_cells(v: &claims::VaultChain) -> Vec<F128> {
    use vault_step::program::cells;
    let generation = digits_cell(v.generation);
    [
        cells(&v.vault_id),
        cells(&v.r_first),
        cells(&v.r_last),
        cells(&v.external_commitment),
        cells(&v.attempt_key),
    ]
    .into_iter()
    .flatten()
    .chain([generation, F128::from(1u128)])
    .chain(cells(&v.op_digest))
    .chain(cells(&v.parent))
    .collect()
}

/// A statement digest's two cells as the 32 bytes [`vault_step::program::cells`] reads back to them: each cell's two
/// limbs, little-endian.
pub(super) fn digest_bytes(digest: &[F128; 2]) -> [u8; 32] {
    let mut out = [0; 32];
    for (cell, bytes) in digest.iter().zip(out.chunks_exact_mut(16)) {
        let [c0, c1] = cell.to_limbs();
        bytes[..8].copy_from_slice(&c0.to_le_bytes());
        bytes[8..].copy_from_slice(&c1.to_le_bytes());
    }
    out
}

/// A plain hash over cells: what the guest gets from `keccak_cells` over the same cells.
fn cell_hash(cells: impl IntoIterator<Item = F128>) -> [F128; 2] {
    hash_to_scalars(&keccak256::hash(&cell_bytes(cells)))
}

/// A node's public statement, hashed to the two words the VM publishes as its public input. The
/// guest's `statement_digest` computes exactly this, both for itself and when it
/// rebuilds a child's, which is what forces a whole tree onto one bytecode and
/// each child's claims, bound by the two list digests, onto its parent's lists.
///
/// Fixed-length preimage, so a plain hash, with no domain tag of its own: every
/// field has a fixed width, and the header leads with the environment digest, which
/// binds this bytecode and the proof system's version and so already separates the
/// preimage from every other use of the hash here. The header cells, then the
/// deferred cells, each hashed as its two lanes. Each claim list's digest binds its
/// own length through the hash's padding, so the pair binds both lists whole.
///
/// `economic` is the second program's economic chain; the first program's statement has no cells for one, and a
/// chain given with it is not stated (`proof::fits` refuses it before anything is hashed).
pub(super) fn statement_digest(
    version: GuestVersion,
    claims: &AggregateClaims,
    economic: Option<&EconomicChain>,
    defer: &DeferredClaim,
) -> [F128; 2] {
    let header: [[F128; 2]; 4] = [
        fs_seed(version),
        claim_list_digest(claims.lean_xmss.iter().map(lean_xmss_claim_cells)),
        claim_list_digest(claims.lean_sphincs.iter().map(lean_sphincs_claim_cells)),
        hash_to_scalars(&verifier::da::digest(claims.da_commitment)),
    ];
    cell_hash(
        header
            .into_iter()
            .flatten()
            .chain(slot_cells(version, &claims.vaults, economic))
            .chain(defer.cells()),
    )
}
