// SPDX-License-Identifier: Apache-2.0

//! Per-trade vault proofs (owner ruling, 2026-11-22: "Okay, good, then do
//! it." and "Do it. That's two.").
//!
//! Each trade leaves each of its vaults' new state in one record: the
//! vault's whole tree at the new root (its state leaf and every relationship
//! leaf). The trade's one leanVM proof folds, for every vault of the trade,
//! the proof of that vault's previous record with this step's checks
//! (`research/leanvm_econ`, the vault step: Core's swap, close and release
//! arithmetic, both leaves' writes against `R_prev`, the attempt key). A
//! one-vault trade's proof states one vault's chain; a route's states one
//! chain for each of its vaults, each step extending its own vault's proof
//! (SoFi Amendment S45). A reader checks the newest record's one proof, back
//! to the vault's accepted genesis, and the one consumption it names, never
//! the vault's history.
//!
//! The same proof is the trader's own position (owner, 2026-12-22: "Tie it
//! into the vault proof"). It folds the trader's proof at the position before,
//! opens the trade's `E` once, holds the settlement and the trader's write set
//! to the vault steps proven beside them, and states the trader's register at
//! `q` with the root `P` realizes. So a trade its trader could not pay for has
//! no proof, and neither has a realized position without its trade.
//!
//! What a record establishes, [`check_records`] checks: the proof's claims
//! name this vault, its accepted genesis root as the chain's first root, and
//! the record's root as its last; the attempt key is the one the record's
//! parent root and attempt derive; the leaves rebuild the record's root; the
//! proof verifies against the claims, once for all the records it is of.
//! [`CheckedRecord::proven_from`] then takes a record as its vault's head
//! from the genesis a reader accepted. The records and their proof travel in
//! the trade they prove (SoFi Amendment S36).

use std::sync::{Arc, Once};

use econ_aggregation::{
    AggregateProof, EconomicClaims, EconomicResolved, EconomicWork, GuestVersion, VaultChain,
    VAULT_SLOTS,
};
use econ_isa::Prover as _;
use econ_prover::StableProver;
use econ_vault_step::econ_origin::{trade_digest, Origins};
use econ_vault_step::econ_resolved_program::Resolved;
use econ_vault_step::econ_trade_program::Trade;
use econ_vault_step::reference::StepWitness;

use crate::common::domain_tags::TAG_DSM_SOFI_VAULT_HEADER;
use crate::crypto::blake3::dsm_domain_hasher;
use crate::economic::payer_carry::{self, CarriedState};

use super::derive;
use super::frontier::{vault_tree_at, VaultTree, VaultTreeError};
use super::validation::VaultPostState;
use super::wire::{
    AuthorizedSofiResolutionClaim, SettlementBody, SettlementPreimage, ValidationRef,
    VaultRelationshipLeaf, VaultStateLeaf,
};

type D32 = [u8; 32];

/// The record's encoding version: 3 since a record carries no proof of its
/// own (SoFi Amendment S45).
pub const RECORD_VERSION: u16 = 3;

/// The encoding version of a trade's proof ([`ExerciseProof`]): 2 since the
/// proof is the trader's position too; 3 since it names its vaults' creations.
pub const PROOF_VERSION: u16 = 3;

/// A trade proves at most one step in each vault of its route, and one proof
/// states a chain for each.
const _: () = assert!(super::wire::ROUTE_MAX_LEGS <= VAULT_SLOTS);

/// The proof's code rate, as its log: rate 1/2, what the phone measurements
/// are taken at.
pub const LOG_INV_RATE: usize = 1;

/// The largest record a reader decodes: what an exercise carries for a leg.
pub const MAX_RECORD_BYTES: usize = super::wire::MAX_EXERCISE_RECORD_BYTES;

/// The largest proof a reader decodes: what an exercise carries.
pub const MAX_PROOF_BYTES: usize = super::wire::MAX_EXERCISE_PROOF_BYTES;

/// The one proof of a trade's steps, as the trade's exercise carries it: the
/// claims it is verified against, which state the chain of each vault the
/// trade stepped, in its hops' order, and the trader's position the trade
/// realizes, and the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExerciseProof {
    /// The proof's claims (`EconomicClaims::to_bytes`).
    pub claims: Vec<u8>,
    /// The proof (`AggregateProof::to_bytes`).
    pub proof: Vec<u8>,
    /// The creation of each vault, in the claims' order of chains, zeros where
    /// there is no second (`econ_vault_step::econ_origin`): what the claims'
    /// digest of them opens to, which a later trade's proof needs.
    pub origins: Origins,
}

/// One trade's record of a vault: its tree after the trade. The proof of
/// every step from the genesis to it is the trade's ([`ExerciseProof`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofRecord {
    pub vault_id: D32,
    /// The generation after the step.
    pub generation: u64,
    /// The root the step was built on, which the step's attempt key derives
    /// from.
    pub r_prev: D32,
    /// The attempt the step's trade was written at.
    pub attempt: u64,
    /// The root after the step.
    pub root: D32,
    /// The canonical bytes of every leaf of the vault's tree at `root`: the
    /// state leaf first, then each relationship leaf, keys ascending.
    pub leaves: Vec<Vec<u8>>,
    /// The key of the relationship leaf the step wrote: the trader's, in
    /// this vault's tree.
    pub touched: D32,
    /// The canonical bytes of the vault's state leaf at `r_prev`.
    pub parent_state: Vec<u8>,
    /// The canonical bytes of the leaf at `touched` at `r_prev`; `None` when
    /// the tree held none there. With `parent_state` and the other leaves,
    /// which the step did not write, they rebuild `r_prev`: a reader holds
    /// the state the trade was priced on from the trade's own record, with
    /// no record of the generation before.
    pub parent_relationship: Option<Vec<u8>>,
    /// Where the trade that made `r_prev` was written: the root it was built
    /// on and its attempt, from which its key derives. `None` when `r_prev`
    /// is the root the chain starts at. An address only: what is read there
    /// is checked as any trade is, and a record that states another address
    /// than its parent's leaves its own trade's parent unread.
    pub parent_link: Option<(D32, u64)>,
}

/// The header of one generation of a vault: what a trade's record is the
/// record of. Every field is fixed-width, so the commitment's preimage has
/// one encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultHeader {
    pub vault_id: D32,
    /// `R_{g−1}`: the root the trade was built on.
    pub parent_root: D32,
    /// `R_g`: the root after the trade.
    pub root: D32,
    /// `g`.
    pub generation: u64,
    /// The successor key the trade is written at:
    /// `successor_attempt_key(v, R_{g−1}, a)`.
    pub cell_key: D32,
    /// `E`: the settlement the trade commits.
    pub settlement: D32,
}

impl VaultHeader {
    /// `H(DSM/sofi/vault-header/v1 ‖ v ‖ R_{g−1} ‖ R_g ‖ u64be(g) ‖ K ‖ E)`.
    /// It names no byte of the proof or of the trade that carries it, so
    /// neither depends on the other's encoding.
    pub fn commitment(&self) -> D32 {
        let mut hasher = dsm_domain_hasher(TAG_DSM_SOFI_VAULT_HEADER);
        hasher.update(&self.vault_id);
        hasher.update(&self.parent_root);
        hasher.update(&self.root);
        hasher.update(&self.generation.to_be_bytes());
        hasher.update(&self.cell_key);
        hasher.update(&self.settlement);
        *hasher.finalize().as_bytes()
    }
}

/// Why a record establishes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofRefused {
    /// The bytes are not one canonical record, or not one canonical proof.
    Encoding(&'static str),
    /// The record is another vault's.
    OtherVault,
    /// The claims do not decode, carry more than vault chains, or do not
    /// carry one chain for each record.
    Claims(&'static str),
    /// The claims do not state what the record says.
    ClaimsDisagree(&'static str),
    /// The leaves do not rebuild the record's root.
    Tree(VaultTreeError),
    /// A relationship leaf's bytes are not one.
    RelationshipLeaf(crate::ccb::decode::DecodeError),
    /// The leaves are not in their canonical order.
    LeafOrder,
    /// The proof does not decode.
    ProofEncoding,
    /// The proof does not verify against the claims.
    ProofInvalid,
    /// The claims state no position of the trader, or this build's engine is
    /// not the pinned one.
    Position(payer_carry::CarryRefusal),
    /// The leaves the record states for the parent do not rebuild its
    /// parent root one generation below.
    Parent(String),
}

impl core::fmt::Display for ProofRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Encoding(why) => write!(f, "the vault proof record does not decode: {why}"),
            Self::OtherVault => write!(f, "the vault proof record is another vault's"),
            Self::Claims(why) => write!(f, "the vault proof's claims {why}"),
            Self::ClaimsDisagree(why) => {
                write!(
                    f,
                    "the vault proof's claims disagree with the record: {why}"
                )
            }
            Self::Tree(why) => write!(f, "the vault proof record's leaves: {why}"),
            Self::RelationshipLeaf(why) => {
                write!(f, "a relationship leaf of the vault proof record: {why:?}")
            }
            Self::LeafOrder => write!(f, "the vault proof record's leaves are not in order"),
            Self::ProofEncoding => write!(f, "the vault proof does not decode"),
            Self::ProofInvalid => write!(f, "the vault proof does not verify"),
            Self::Position(why) => write!(f, "the trader's position: {why}"),
            Self::Parent(why) => write!(f, "the vault proof record's parent: {why}"),
        }
    }
}

impl std::error::Error for ProofRefused {}

/// Why a step was not proven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProveRefused {
    /// The generation is not one the vault step proves (its vault core
    /// writes more than the state leaf and the trader's relationship leaf).
    NotAProvableStep,
    /// The previous record is not this step's parent.
    NotTheParent,
    /// The tree the step is built on is not at the step's parent.
    TreeNotAtTheParent,
    /// What the trader's side of the proof reads is not in hand or does not
    /// decode.
    Trader(String),
    /// The prover refused (`econ_aggregation::AggregateError`).
    Prover(String),
    /// The leaves after the step have no canonical bytes.
    Leaf(String),
}

impl core::fmt::Display for ProveRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAProvableStep => {
                write!(f, "this generation is not a step the vault proof proves")
            }
            Self::NotTheParent => write!(f, "the previous vault proof is not this step's parent"),
            Self::TreeNotAtTheParent => write!(f, "the vault's tree is not at this step's parent"),
            Self::Trader(why) => write!(f, "the trader's side of the proof: {why}"),
            Self::Prover(why) => write!(f, "proving the trade: {why}"),
            Self::Leaf(why) => write!(f, "the vault's leaves: {why}"),
        }
    }
}

impl std::error::Error for ProveRefused {}

/// A proof Core verified against its claims, held once by every record it
/// is the proof of.
#[derive(Debug, PartialEq, Eq)]
struct VerifiedProof {
    /// The digest of the statement the proof was verified against
    /// (`AggregateProof::commitment_economic`).
    commitment: D32,
    claims: Vec<u8>,
    proof: Vec<u8>,
    origins: Origins,
}

/// A record Core verified: the vault at `generation`, its whole tree, and
/// what the next step's proof folds.
#[derive(Debug, Clone)]
pub struct ProvenVaultHead {
    vault_id: D32,
    generation: u64,
    root: D32,
    r_prev: D32,
    tree: VaultTree,
    created: D32,
    attempt: u64,
    parent_commitment: D32,
    proof: Arc<VerifiedProof>,
}

impl ProvenVaultHead {
    /// The commitment of this record's proof: what the next step's proof
    /// names as the proof it extends ([`CheckedRecord::commitment`]).
    pub fn commitment(&self) -> &D32 {
        &self.proof.commitment
    }
    /// The commitment of the proof this record's step extended
    /// ([`CheckedRecord::parent_commitment`]).
    pub fn parent_commitment(&self) -> &D32 {
        &self.parent_commitment
    }
    pub fn vault_id(&self) -> &D32 {
        &self.vault_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn root(&self) -> &D32 {
        &self.root
    }
    /// The root the proven step was built on.
    pub fn r_prev(&self) -> &D32 {
        &self.r_prev
    }
    /// The vault's whole tree at `root`.
    pub fn tree(&self) -> &VaultTree {
        &self.tree
    }
}

/// A record Core checked on its own bytes and its trade's proof: the proof
/// verifies against its claims, the claims state the header the record
/// names, its leaves rebuild its root and its parent's leaves rebuild its
/// parent root. What it leaves to its holder is where its chain starts
/// ([`CheckedRecord::proven_from`]) and whether its trade consumed its
/// parent.
#[derive(Debug, Clone)]
pub struct CheckedRecord {
    header: VaultHeader,
    attempt: u64,
    chain_start: D32,
    tree: VaultTree,
    parent_state: VaultStateLeaf,
    parent_link: Option<(D32, u64)>,
    parent_commitment: D32,
    op_digest: D32,
    created: D32,
    proof: Arc<VerifiedProof>,
}

/// Two checked records are one when their headers, attempts, chain starts,
/// claims and proofs are: the tree and the parent state are functions of the
/// leaves those commit.
impl PartialEq for CheckedRecord {
    fn eq(&self, other: &Self) -> bool {
        self.header == other.header
            && self.attempt == other.attempt
            && self.chain_start == other.chain_start
            && self.parent_link == other.parent_link
            && self.proof == other.proof
    }
}

impl Eq for CheckedRecord {}

impl CheckedRecord {
    /// The trader's carry its trade's proof is, as its register publishes one
    /// (`economic::payer_carry`): the same claims and the same proof.
    pub fn carry_record(&self) -> Vec<u8> {
        payer_carry::carry_record(&self.proof.claims, &self.proof.proof)
    }

    /// The header the proof's claims state.
    pub fn header(&self) -> &VaultHeader {
        &self.header
    }
    /// The root the proven chain starts at.
    pub fn chain_start(&self) -> &D32 {
        &self.chain_start
    }
    /// The vault's whole tree at the header's root.
    pub fn tree(&self) -> &VaultTree {
        &self.tree
    }
    /// The vault's state leaf at the header's parent root.
    pub fn parent_state(&self) -> &VaultStateLeaf {
        &self.parent_state
    }
    /// The commitment of this record's proof: the digest of the statement
    /// the proof is verified against, over its claims and the deferred claim
    /// the proof carries (`AggregateProof::commitment_economic`). The vault's state at
    /// the header's root is accepted with exactly this proof, and only a
    /// step whose proof names this commitment extends it. A route's records
    /// are of one proof and share its commitment.
    pub fn commitment(&self) -> &D32 {
        &self.proof.commitment
    }
    /// The commitment of the proof this record's step extended, as the
    /// proof's own claims state it: computed inside the step from the parent
    /// proof it verified, never a value the prover supplies. The root the
    /// chain starts at for a chain that starts at the header's parent root.
    pub fn parent_commitment(&self) -> &D32 {
        &self.parent_commitment
    }
    /// The op digest the proven step published: a release's digest of the
    /// verdict cell and the outcome it named, zeros for a swap or a close
    /// (`econ_vault_step::reference::op_digest`).
    pub fn op_digest(&self) -> &D32 {
        &self.op_digest
    }
    /// This record as `vault_id`'s head, its chain starting at
    /// `genesis_root` and descending from the creation `created` names: the
    /// root and the creation of the genesis this verifier accepted. A chain
    /// over another claim of the owner's for the same vault is refused, as
    /// nothing says that claim was registered.
    pub fn proven_from(
        self,
        vault_id: &D32,
        genesis_root: &D32,
        created: &D32,
    ) -> Result<ProvenVaultHead, ProofRefused> {
        if self.header.vault_id != *vault_id {
            return Err(ProofRefused::OtherVault);
        }
        if self.chain_start != *genesis_root {
            return Err(ProofRefused::ClaimsDisagree(
                "the chain does not start at the accepted genesis",
            ));
        }
        if self.created != *created {
            return Err(ProofRefused::ClaimsDisagree(
                "the chain does not descend from the accepted creation",
            ));
        }
        Ok(ProvenVaultHead {
            vault_id: self.header.vault_id,
            generation: self.header.generation,
            root: self.header.root,
            r_prev: self.header.parent_root,
            tree: self.tree,
            created: self.created,
            attempt: self.attempt,
            parent_commitment: self.parent_commitment,
            proof: self.proof,
        })
    }
}

/// `record` as the carry of the creation of `genesis`: it verifies as the
/// owner's at that position, and states the claim, the root before and the
/// genesis root acceptance bound; or why it is not.
pub fn creation_carry(
    record: Vec<u8>,
    genesis: &super::lineage::AcceptedVaultGenesis,
) -> Result<Vec<u8>, ProofRefused> {
    let creation = genesis.creation();
    let carried = payer_carry::verified_carry(
        &record,
        &creation.genesis,
        &creation.device,
        creation.position,
    )
    .map_err(ProofRefused::Position)?;
    let stated = (
        carried.register_set,
        carried.claim,
        carried.root_prev,
        carried.origin,
    );
    let accepted = (
        creation.network,
        creation.claim,
        creation.root_prev,
        *genesis.genesis_root(),
    );
    if stated != accepted {
        return Err(ProofRefused::ClaimsDisagree("the accepted creation"));
    }
    Ok(record)
}

/// The vault's tree at its accepted genesis: the state leaf alone (SoFi
/// §19.8), what the first step is proven from.
pub fn genesis_tree(
    genesis: &super::lineage::AcceptedVaultGenesis,
) -> Result<VaultTree, ProveRefused> {
    let state = genesis.state().clone();
    let bytes = state
        .encode()
        .map_err(|e| ProveRefused::Leaf(e.to_string()))?;
    let value =
        derive::vault_state_leaf_value(&state).map_err(|e| ProveRefused::Leaf(e.to_string()))?;
    let rows = [(derive::vault_state_key(genesis.vault_id()), value, bytes)];
    vault_tree_at(genesis.vault_id(), genesis.genesis_root(), &rows)
        .map_err(|e| ProveRefused::Leaf(e.to_string()))
}

// ── the record's bytes ──────────────────────────────────────────────────────

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProofRefused> {
        if n > self.0.len() {
            return Err(ProofRefused::Encoding("short"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ProofRefused> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
    fn u32(&mut self) -> Result<u32, ProofRefused> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, ProofRefused> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn bytes(&mut self) -> Result<&'a [u8], ProofRefused> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

impl ProofRecord {
    /// The record's canonical bytes: the version, the five fixed fields, the
    /// leaves, the touched key, the parent's state leaf, the parent's leaf at
    /// the touched key behind a presence byte (0 none, 1 one) and the parent
    /// link behind another, each variable part length-prefixed (u32,
    /// big-endian).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1024);
        out.extend(RECORD_VERSION.to_be_bytes());
        out.extend(self.vault_id);
        out.extend(self.generation.to_be_bytes());
        out.extend(self.r_prev);
        out.extend(self.attempt.to_be_bytes());
        out.extend(self.root);
        out.extend((self.leaves.len() as u32).to_be_bytes());
        for leaf in &self.leaves {
            push_bytes(&mut out, leaf);
        }
        out.extend(self.touched);
        push_bytes(&mut out, &self.parent_state);
        match &self.parent_relationship {
            None => out.push(0),
            Some(leaf) => {
                out.push(1);
                push_bytes(&mut out, leaf);
            }
        }
        match &self.parent_link {
            None => out.push(0),
            Some((root, attempt)) => {
                out.push(1);
                out.extend(root);
                out.extend(attempt.to_be_bytes());
            }
        }
        out
    }

    /// A record from its canonical bytes; nothing is verified.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProofRefused> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(ProofRefused::Encoding("too large"));
        }
        let mut r = Reader(bytes);
        if u16::from_be_bytes(r.array()?) != RECORD_VERSION {
            return Err(ProofRefused::Encoding("version"));
        }
        let vault_id = r.array()?;
        let generation = r.u64()?;
        let r_prev = r.array()?;
        let attempt = r.u64()?;
        let root = r.array()?;
        let count = r.u32()? as usize;
        // Each leaf takes at least its length prefix: a forged count
        // allocates nothing the bytes cannot fill.
        if count > r.0.len() / 4 {
            return Err(ProofRefused::Encoding("leaf count"));
        }
        let mut leaves = Vec::with_capacity(count);
        for _ in 0..count {
            leaves.push(r.bytes()?.to_vec());
        }
        let touched = r.array()?;
        let parent_state = r.bytes()?.to_vec();
        let parent_relationship = match r.array::<1>()? {
            [0] => None,
            [1] => Some(r.bytes()?.to_vec()),
            _ => return Err(ProofRefused::Encoding("parent leaf presence")),
        };
        let parent_link = match r.array::<1>()? {
            [0] => None,
            [1] => Some((r.array()?, r.u64()?)),
            _ => return Err(ProofRefused::Encoding("parent link presence")),
        };
        if !r.0.is_empty() {
            return Err(ProofRefused::Encoding("trailing bytes"));
        }
        Ok(Self {
            vault_id,
            generation,
            r_prev,
            attempt,
            root,
            leaves,
            touched,
            parent_state,
            parent_relationship,
            parent_link,
        })
    }
}

impl ExerciseProof {
    /// The proof's canonical bytes: the version, the claims and the proof,
    /// each length-prefixed (u32, big-endian), then the two creations.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.proof.len() + self.claims.len() + 80);
        out.extend(PROOF_VERSION.to_be_bytes());
        push_bytes(&mut out, &self.claims);
        push_bytes(&mut out, &self.proof);
        for origin in &self.origins {
            out.extend(origin);
        }
        out
    }

    /// A proof from its canonical bytes; nothing is verified.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProofRefused> {
        if bytes.len() > MAX_PROOF_BYTES {
            return Err(ProofRefused::Encoding("the proof is too large"));
        }
        let mut r = Reader(bytes);
        if u16::from_be_bytes(r.array()?) != PROOF_VERSION {
            return Err(ProofRefused::Encoding("the proof's version"));
        }
        let claims = r.bytes()?.to_vec();
        let proof = r.bytes()?.to_vec();
        let origins = [r.array()?, r.array()?];
        if !r.0.is_empty() {
            return Err(ProofRefused::Encoding("trailing bytes after the proof"));
        }
        Ok(Self {
            claims,
            proof,
            origins,
        })
    }
}

/// The canonical leaves of `tree`: the state leaf, then each relationship
/// leaf by key.
fn leaves_of(tree: &VaultTree) -> Result<Vec<Vec<u8>>, ProveRefused> {
    let mut leaves = vec![tree
        .state
        .encode()
        .map_err(|e| ProveRefused::Leaf(e.to_string()))?];
    leaves.extend(
        tree.relationships
            .values()
            .map(VaultRelationshipLeaf::encode),
    );
    Ok(leaves)
}

/// The rows `vault_tree_at` rebuilds a tree from, each leaf's key and value
/// derived from its own bytes, in the record's canonical order.
fn rows_of(vault_id: &D32, leaves: &[Vec<u8>]) -> Result<Vec<(D32, D32, Vec<u8>)>, ProofRefused> {
    let (state, relationships) = leaves
        .split_first()
        .ok_or(ProofRefused::Tree(VaultTreeError::NoStateLeaf))?;
    let state_leaf = VaultStateLeaf::decode(state)
        .map_err(|e| ProofRefused::Tree(VaultTreeError::StateDoesNotDecode(e)))?;
    let state_value = derive::vault_state_leaf_value(&state_leaf)
        .map_err(|e| ProofRefused::Tree(VaultTreeError::StateHasNoBytes(e)))?;
    let mut rows = vec![(
        derive::vault_state_key(vault_id),
        state_value,
        state.clone(),
    )];
    let mut last: Option<D32> = None;
    for bytes in relationships {
        let leaf = VaultRelationshipLeaf::decode(bytes).map_err(ProofRefused::RelationshipLeaf)?;
        let key = derive::relationship_key(&leaf.trader_genesis, &leaf.trader_device_id, vault_id);
        if last.is_some_and(|last| last >= key) {
            return Err(ProofRefused::LeafOrder);
        }
        last = Some(key);
        rows.push((
            key,
            derive::vault_relationship_leaf_value(&leaf),
            bytes.clone(),
        ));
    }
    Ok(rows)
}

/// A record with everything but its proof checked: what [`check_records`]
/// makes of each record before the one costly check.
struct Stated {
    header: VaultHeader,
    attempt: u64,
    chain_start: D32,
    tree: VaultTree,
    parent_state: VaultStateLeaf,
    parent_link: Option<(D32, u64)>,
    parent_commitment: D32,
    op_digest: D32,
    /// Which of the proof's chains the record is of.
    chain: usize,
}

/// What one trade's proof establishes, checked: the record of each vault the
/// trade stepped, and the trader's position the same proof is the carry of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedTrade {
    pub records: Vec<CheckedRecord>,
    /// The trader's register at `q` as the proof states it. Whose it is and
    /// which trade it settles is its holder's to check, against the `F` and
    /// `P` it holds (`sofi::exercise`).
    pub position: CarriedState,
}

/// Check `records` as the records of the one trade `proof` is the proof of:
/// everything [`CheckedRecord`] states, of each. The proof's claims carry the
/// trader's position, owing nothing, and one vault chain for each record, no
/// vault twice, and nothing else; each record is checked against its own
/// vault's chain. The costly check, the proof, is last and made once,
/// whatever the number of records.
pub fn check_records(records: &[Vec<u8>], proof: &[u8]) -> Result<CheckedTrade, ProofRefused> {
    let carried = ExerciseProof::decode(proof)?;
    let stated_claims =
        EconomicClaims::from_bytes(&carried.claims).ok_or(ProofRefused::Claims("do not decode"))?;
    let claims = &stated_claims.claims;
    if !claims.lean_xmss.is_empty()
        || !claims.lean_sphincs.is_empty()
        || claims.da_commitment.is_some()
    {
        return Err(ProofRefused::Claims(
            "carry more than vault chains and a position",
        ));
    }
    if claims.vaults.is_empty() || claims.vaults.len() != records.len() {
        return Err(ProofRefused::Claims(
            "do not carry one vault chain for each record",
        ));
    }
    for (at, chain) in claims.vaults.iter().enumerate() {
        if claims.vaults[..at]
            .iter()
            .any(|earlier| earlier.vault_id == chain.vault_id)
        {
            return Err(ProofRefused::Claims("carry two chains of one vault"));
        }
    }
    let position = payer_carry::stated_carry(&stated_claims).map_err(ProofRefused::Position)?;
    let named = stated_claims.economic.map(|s| s.origin);
    if named != Some(trade_digest(&carried.origins)) {
        return Err(ProofRefused::ClaimsDisagree("the vaults' creations"));
    }
    let stated = records
        .iter()
        .map(|bytes| stated_by(bytes, &claims.vaults))
        .collect::<Result<Vec<Stated>, ProofRefused>>()?;
    for (at, record) in stated.iter().enumerate() {
        if stated[..at]
            .iter()
            .any(|earlier| earlier.header.vault_id == record.header.vault_id)
        {
            return Err(ProofRefused::Claims("are of one vault's record twice"));
        }
    }
    // The costly check last.
    payer_carry::engine_pinned().map_err(ProofRefused::Position)?;
    let aggregate = AggregateProof::from_bytes_of(GuestVersion::V2, &carried.proof)
        .ok_or(ProofRefused::ProofEncoding)?;
    if !aggregate.verify_economic(&stated_claims) {
        return Err(ProofRefused::ProofInvalid);
    }
    let verified = Arc::new(VerifiedProof {
        commitment: aggregate.commitment_economic(&stated_claims),
        claims: carried.claims,
        proof: carried.proof,
        origins: carried.origins,
    });
    let records = stated
        .into_iter()
        .map(|record| CheckedRecord {
            header: record.header,
            attempt: record.attempt,
            chain_start: record.chain_start,
            tree: record.tree,
            parent_state: record.parent_state,
            parent_link: record.parent_link,
            parent_commitment: record.parent_commitment,
            op_digest: record.op_digest,
            created: carried.origins[record.chain],
            proof: Arc::clone(&verified),
        })
        .collect();
    Ok(CheckedTrade { records, position })
}

/// `bytes` as the record of its vault's chain among `chains`, the ones its
/// trade's proof states: every check of a record but the proof itself.
fn stated_by(bytes: &[u8], chains: &[VaultChain]) -> Result<Stated, ProofRefused> {
    let record = ProofRecord::decode(bytes)?;
    let vault_id = &record.vault_id;
    let (at, chain) = chains
        .iter()
        .enumerate()
        .find(|(_, chain)| chain.vault_id == *vault_id)
        .ok_or(ProofRefused::ClaimsDisagree("vault"))?;
    // The header the record names, and the header the claims state: the
    // cell key recomputed here from the record's parent root and attempt,
    // every other field the claims' own. One commitment, or the record is of
    // another header than its proof.
    let named = VaultHeader {
        vault_id: record.vault_id,
        parent_root: record.r_prev,
        root: record.root,
        generation: record.generation,
        cell_key: derive::successor_attempt_key(vault_id, &record.r_prev, record.attempt),
        settlement: chain.external_commitment,
    };
    let stated = VaultHeader {
        vault_id: chain.vault_id,
        parent_root: record.r_prev,
        root: chain.r_last,
        generation: chain.generation,
        cell_key: chain.attempt_key,
        settlement: chain.external_commitment,
    };
    let agree = |ok: bool, what: &'static str| {
        if ok {
            Ok(())
        } else {
            Err(ProofRefused::ClaimsDisagree(what))
        }
    };
    agree(stated.root == named.root, "root")?;
    agree(stated.generation == named.generation, "generation")?;
    agree(stated.cell_key == named.cell_key, "attempt key")?;
    agree(stated.commitment() == named.commitment(), "header")?;
    let rows = rows_of(vault_id, &record.leaves)?;
    let tree = vault_tree_at(vault_id, &record.root, &rows).map_err(ProofRefused::Tree)?;
    agree(
        tree.state.generation == record.generation,
        "the state leaf's generation",
    )?;
    let parent_state = parent_state_of(&record, &rows)?;
    // A chain that starts at the record's parent has no trade below it to
    // name, and any other names one.
    agree(
        record.parent_link.is_none() == (chain.r_first == record.r_prev),
        "the parent link",
    )?;
    // A chain that starts at the record's parent extended no proof and names
    // the root it starts at; any other names the proof it extended.
    agree(
        (chain.parent == chain.r_first) == (chain.r_first == record.r_prev),
        "the parent proof's commitment",
    )?;
    Ok(Stated {
        header: named,
        attempt: record.attempt,
        chain_start: chain.r_first,
        tree,
        parent_state,
        parent_link: record.parent_link,
        parent_commitment: chain.parent,
        op_digest: chain.op_digest,
        chain: at,
    })
}

/// The vault's state leaf at the record's parent root: the record's leaves
/// with the two the step wrote put back to what the record states they were,
/// refused unless they rebuild `r_prev` one generation below the record's.
fn parent_state_of(
    record: &ProofRecord,
    rows: &[(D32, D32, Vec<u8>)],
) -> Result<VaultStateLeaf, ProofRefused> {
    let vault_id = &record.vault_id;
    let state_key = derive::vault_state_key(vault_id);
    if record.touched == state_key || !rows.iter().any(|(key, _, _)| *key == record.touched) {
        return Err(ProofRefused::Parent(
            "the touched key is no relationship leaf of the record".into(),
        ));
    }
    let state = VaultStateLeaf::decode(&record.parent_state)
        .map_err(|e| ProofRefused::Parent(format!("the state leaf does not decode: {e:?}")))?;
    let state_value = derive::vault_state_leaf_value(&state)
        .map_err(|e| ProofRefused::Parent(format!("the state leaf has no canonical bytes: {e}")))?;
    let mut parent: Vec<(D32, D32, Vec<u8>)> = rows
        .iter()
        .filter(|(key, _, _)| *key != state_key && *key != record.touched)
        .cloned()
        .collect();
    parent.push((state_key, state_value, record.parent_state.clone()));
    if let Some(bytes) = &record.parent_relationship {
        let leaf = VaultRelationshipLeaf::decode(bytes).map_err(|e| {
            ProofRefused::Parent(format!("the relationship leaf does not decode: {e:?}"))
        })?;
        let key = derive::relationship_key(&leaf.trader_genesis, &leaf.trader_device_id, vault_id);
        if key != record.touched {
            return Err(ProofRefused::Parent(
                "the relationship leaf is not at the touched key".into(),
            ));
        }
        parent.push((
            key,
            derive::vault_relationship_leaf_value(&leaf),
            bytes.clone(),
        ));
    }
    let tree = vault_tree_at(vault_id, &record.r_prev, &parent).map_err(|e| {
        ProofRefused::Parent(format!("the leaves do not rebuild the parent root: {e}"))
    })?;
    if tree.state.generation.checked_add(1) != Some(record.generation) {
        return Err(ProofRefused::Parent(
            "the parent is not one generation below".into(),
        ));
    }
    Ok(tree.state)
}

/// What proving a trade's steps makes: the record of each, in the steps'
/// order, each in its canonical bytes, and the canonical bytes of the one
/// proof of them all ([`ExerciseProof`]). What the trade's exercise carries
/// (`sofi::exercise`); neither for a trade that steps no vault.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegRecords {
    pub records: Vec<Vec<u8>>,
    pub proof: Vec<u8>,
}

/// The trader's own proof at `P`'s position, and the siblings of the next
/// position in its register's history: what a trade's proof extends on the
/// trader's side. The trader holds both; a relay reads both where the trader
/// published them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraderParent {
    /// The carry record of the position before (`economic::payer_carry`).
    pub carry: Vec<u8>,
    pub history: Vec<D32>,
}

/// The trader's side of a trade, once `F` is signed: what its position states
/// and what it extends.
#[derive(Debug, Clone)]
pub struct TraderSide {
    /// `C_q` as `K_root(q)` holds it: `F` under its signature, and `P`.
    held: Vec<u8>,
    /// The exact envelope of a single-root parent's claim; none for a
    /// conditional parent.
    parent_claim: Option<Vec<u8>>,
}

impl TraderSide {
    /// The trader's side of `objects`. `closure` holds the parent claim `P`
    /// names, as the operation's closure carries it.
    pub fn of(
        objects: &super::resolve::ExerciseObjects<'_>,
        closure: &std::collections::BTreeMap<ValidationRef, Vec<u8>>,
    ) -> Result<Self, ProveRefused> {
        let fulfillment = super::publication::Publication::Fulfillment {
            body: objects.fulfillment,
            signature: objects.fulfillment_signature,
        }
        .object_bytes()
        .map_err(|e| ProveRefused::Trader(format!("F: {e}")))?;
        let held = AuthorizedSofiResolutionClaim::new(fulfillment, objects.precommit.encode())
            .map_err(|e| ProveRefused::Trader(format!("C_q: {e}")))?
            .encode();
        let reference = objects.precommit.parent_reference();
        let parent_claim = match reference {
            ValidationRef::SingleRootClaim { .. } => {
                Some(closure.get(&reference).cloned().ok_or_else(|| {
                    ProveRefused::Trader("the parent claim P names is not in hand".into())
                })?)
            }
            ValidationRef::ConditionalClaim { .. }
            | ValidationRef::ContentAddr { .. }
            | ValidationRef::Setup { .. } => None,
        };
        Ok(Self { held, parent_claim })
    }
}

/// The settlement a trade's proof opens: `P(E)`'s bytes, its vaults in its
/// hops' order, and the trader's balance before of each token it moves.
#[derive(Debug, Clone)]
struct Settled {
    preimage: Vec<u8>,
    hops: Vec<D32>,
    balances: Vec<(D32, u64)>,
}

impl Settled {
    fn of(
        preimage: &SettlementPreimage,
        evidence: &super::validation::Evidence,
    ) -> Result<Self, ProveRefused> {
        let refused = |why: super::validation::Refusal| {
            ProveRefused::Trader(format!("the balances before: {why:?}"))
        };
        let held =
            super::validation::trader_balances_before(preimage, evidence).map_err(refused)?;
        let balances = super::validation::trader_movements(preimage, evidence)
            .map_err(refused)?
            .into_iter()
            .map(|(token, _, _)| {
                // A token the trader held none of has no object: its leaf is
                // absent, which `T°` states and the proof checks.
                let before = held
                    .iter()
                    .find(|(named, _)| *named == token)
                    .map_or(0, |(_, amount)| *amount);
                (token, before)
            })
            .collect();
        Ok(Self {
            preimage: preimage
                .encode()
                .map_err(|e| ProveRefused::Trader(format!("P(E): {e}")))?,
            hops: match preimage.settlement() {
                SettlementBody::Swap { hops, .. } => hops.iter().map(|hop| hop.vault_id).collect(),
                SettlementBody::Close { vault_id, .. }
                | SettlementBody::Release { vault_id, .. } => vec![*vault_id],
            },
            balances,
        })
    }
}

/// The proofs a trade's proof extends, each once: one proof may be the
/// trader's parent and a vault's chain, or the chain of both its vaults, or the
/// trader's parent and the creation of a vault it made.
#[derive(Default)]
struct Extended(Vec<(D32, EconomicClaims, AggregateProof)>, Vec<Origins>);

impl Extended {
    fn take(&mut self, claims: EconomicClaims, proof: AggregateProof) {
        let commitment = proof.commitment_economic(&claims);
        if !self.0.iter().any(|(held, _, _)| *held == commitment) {
            self.0.push((commitment, claims, proof));
        }
    }
}

/// The step of one leg: the vault it starts from, and the generation it
/// makes.
type Step<'a> = (&'a LegParent, &'a VaultPostState);

/// What a leg's step makes: its record, in its canonical bytes, its witness and
/// root before, and the creation its vault's chain descends from.
type Made = (Vec<u8>, (StepWitness, D32), D32);

/// [`Made`] of one leg. The proof its vault's step is proven over, the vault's
/// own past its genesis and the creation's carry at it, is taken into
/// `extended`.
fn step_of((parent, post): Step<'_>, extended: &mut Extended) -> Result<Made, ProveRefused> {
    let witness = post.proof_witness().ok_or(ProveRefused::NotAProvableStep)?;
    let attempt = match post.step() {
        crate::shared_lineage::BundleStep::Vault { attempt, .. } => *attempt,
        crate::shared_lineage::BundleStep::Reserve { .. } => {
            return Err(ProveRefused::NotAProvableStep)
        }
    };
    let (tree, parent_link, created) = match parent {
        // The first step's chain starts at its own parent, the genesis, and is
        // proven over the carry of the vault's creation.
        LegParent::Genesis(vault) => {
            if post.pre_generation() != 0 {
                return Err(ProveRefused::NotTheParent);
            }
            let (claims, proof) = payer_carry::decode_carry_record(&vault.carry)
                .map_err(|e| ProveRefused::Prover(format!("the vault's creation: {e}")))?;
            let created = claims
                .economic
                .filter(|s| s.origin == *post.pre_root())
                .map(|s| econ_aggregation::creation_of(&s).digest())
                .ok_or(ProveRefused::NotTheParent)?;
            extended.take(claims, proof);
            (&vault.tree, None, created)
        }
        LegParent::Proven(head) => {
            if head.vault_id != *post.vault_id()
                || head.generation != post.pre_generation()
                || head.root != *post.pre_root()
            {
                return Err(ProveRefused::NotTheParent);
            }
            let claims = EconomicClaims::from_bytes(&head.proof.claims)
                .ok_or_else(|| ProveRefused::Prover("the previous claims do not decode".into()))?;
            let proof = AggregateProof::from_bytes_of(GuestVersion::V2, &head.proof.proof)
                .ok_or_else(|| ProveRefused::Prover("the previous proof does not decode".into()))?;
            extended.take(claims, proof);
            extended.1.push(head.proof.origins);
            (head.tree(), Some((head.r_prev, head.attempt)), head.created)
        }
    };
    if tree.tree.root() != *post.pre_root() || tree.state.generation != post.pre_generation() {
        return Err(ProveRefused::TreeNotAtTheParent);
    }
    let (touched, leaf) = post.relationship().ok_or(ProveRefused::NotAProvableStep)?;
    let parent_state = tree
        .state
        .encode()
        .map_err(|e| ProveRefused::Leaf(e.to_string()))?;
    let parent_relationship = tree
        .relationships
        .get(touched)
        .map(VaultRelationshipLeaf::encode);
    let mut after = tree.clone();
    after.state = post.state().clone();
    after.relationships.insert(*touched, *leaf);
    let record = ProofRecord {
        vault_id: *post.vault_id(),
        generation: post.generation(),
        r_prev: *post.pre_root(),
        attempt,
        root: *post.root(),
        leaves: leaves_of(&after)?,
        touched: *touched,
        parent_state,
        parent_relationship,
        parent_link,
    }
    .encode();
    Ok((record, (witness.clone(), *post.pre_root()), created))
}

/// A vault no trade has stepped yet: its tree at its accepted genesis
/// ([`genesis_tree`]), and the owner's carry of its creation
/// ([`creation_carry`]), which the first trade's proof is made over.
#[derive(Debug, Clone)]
pub struct GenesisVault {
    pub tree: VaultTree,
    pub carry: Vec<u8>,
}

/// Where a leg's proof starts from: the vault at the leg's parent root, as
/// the trader holds it.
#[derive(Debug, Clone)]
pub enum LegParent {
    /// The parent root is the vault's accepted genesis root.
    Genesis(Box<GenesisVault>),
    /// The parent root is the root of a record Core verified from the
    /// accepted genesis.
    Proven(Box<ProvenVaultHead>),
}

/// Every leg's step of an operation, in `P`'s leg order, with the vault it
/// starts from, and the settlement they are the steps of: all the operation's
/// proof needs but the trader's own side, and nothing borrowed. Proving reads
/// nothing more, so the holder may prove on a thread of its own while the
/// operation's other stages run ([`LegSteps::prove`]).
#[derive(Debug, Clone)]
pub struct LegSteps {
    steps: Vec<(LegParent, VaultPostState)>,
    settled: Settled,
}

/// The step of each leg of an operation, in `P`'s leg order, each with its
/// parent found: what [`LegSteps::prove`] makes the records and the one proof
/// of, which the operation's exercise carries (`sofi::exercise`). They come
/// from the operation's own objects before anything of it is written, so a
/// swap, a close or a release exists only with the proof of the generation
/// it makes. Nothing is proven here.
///
/// `parent` hands over the vault `(vault id, parent root)` names, as this
/// device holds it; a leg whose parent it does not hold is not proven.
pub fn leg_steps(
    precommit: &super::wire::TraderPrecommitBody,
    fulfillment: &super::wire::TraderFulfillmentBody,
    preimage: &super::wire::SettlementPreimage,
    evidence: &super::validation::Evidence,
    parent: &dyn Fn(&D32, &D32) -> Option<LegParent>,
) -> Result<LegSteps, ProveRefused> {
    let posts = super::validation::vault_post_states(precommit, fulfillment, preimage, evidence)
        .map_err(|why| ProveRefused::Prover(format!("the operation does not fold: {why:?}")))?;
    let mut steps = Vec::with_capacity(precommit.legs().len());
    for leg in precommit.legs() {
        let post = posts
            .iter()
            .find(|post| *post.vault_id() == leg.vault_id && *post.pre_root() == leg.parent_root)
            .ok_or(ProveRefused::NotAProvableStep)?;
        steps.push((
            parent(&leg.vault_id, &leg.parent_root).ok_or(ProveRefused::NotTheParent)?,
            post.clone(),
        ));
    }
    Ok(LegSteps {
        steps,
        settled: Settled::of(preimage, evidence)?,
    })
}

impl LegSteps {
    /// The record of each step, in the legs' order, and the one proof of them
    /// all and of `trader`'s position (SoFi Amendment S45): each step's checks
    /// folded onto its own vault's previous proof when the step is past the
    /// genesis, and the trader's onto `parent`, its own proof at the position
    /// before. A proof two of them extend is folded once. One proof, one at a
    /// time.
    pub fn prove(
        &self,
        trader: &TraderSide,
        parent: &TraderParent,
    ) -> Result<LegRecords, ProveRefused> {
        static INIT: Once = Once::new();
        if self.steps.is_empty() || self.steps.len() > VAULT_SLOTS {
            return Err(ProveRefused::NotAProvableStep);
        }
        let mut extended = Extended::default();
        let (claims, proof) = payer_carry::decode_carry_record(&parent.carry)
            .map_err(|e| ProveRefused::Trader(format!("its proof at the position before: {e}")))?;
        extended.take(claims, proof);
        let mut records = Vec::with_capacity(self.steps.len());
        let mut made = Vec::with_capacity(self.steps.len());
        for (vault, post) in &self.steps {
            let (record, step, created) = step_of((vault, post), &mut extended)?;
            records.push(record);
            made.push((*post.vault_id(), step, created));
        }
        // The proof takes the steps in the settlement's own order of vaults.
        let mut steps: Vec<(StepWitness, D32)> = Vec::with_capacity(made.len());
        let mut origins = Origins::default();
        for (vault_id, origin) in self.settled.hops.iter().zip(&mut origins) {
            let (_, step, created) = made
                .iter()
                .find(|(made_of, _, _)| made_of == vault_id)
                .ok_or(ProveRefused::NotAProvableStep)?;
            steps.push(step.clone());
            *origin = *created;
        }
        if steps.len() != made.len() {
            return Err(ProveRefused::NotAProvableStep);
        }
        let children: Vec<(EconomicClaims, AggregateProof)> = extended
            .0
            .into_iter()
            .map(|(_, claims, proof)| (claims, proof))
            .collect();
        let resolved = EconomicResolved {
            resolved: Resolved {
                held: &trader.held,
                parent_envelope: trader.parent_claim.as_deref(),
                trade: Some(Trade {
                    preimage: &self.settled.preimage,
                    steps: &steps,
                    balances: &self.settled.balances,
                }),
            },
            history: parent.history.clone(),
            opened: extended.1,
        };
        INIT.call_once(StableProver::init);
        let (claims, proof, _) = econ_aggregation::aggregate_economic_work::<StableProver>(
            &children,
            LOG_INV_RATE,
            EconomicWork::Resolved(&resolved),
        )
        .map_err(|e| ProveRefused::Prover(format!("{e:?}")))?;
        Ok(LegRecords {
            records,
            proof: ExerciseProof {
                claims: claims.to_bytes(),
                proof: proof.to_bytes(),
                origins,
            }
            .encode(),
        })
    }
}

#[cfg(test)]
mod tests {
    //! A trade's records and its one proof, made by a trader whose register is
    //! proven ([`proven_trader_tests`]): the honest record verifies, and every field
    //! a reader relies on, changed, is refused.

    use super::*;
    use crate::sofi::exercise::fixtures::{exercise_by, Built};
    use econ_aggregation::EconomicStatement;
    use crate::sofi::proven_trader_tests::{market, trader, Market, Pays};

    /// `bytes` checked as the one record `proof` is the proof of.
    fn check_record(bytes: &[u8], proof: &ExerciseProof) -> Result<CheckedRecord, ProofRefused> {
        let mut checked = check_records(&[bytes.to_vec()], &proof.encode())?;
        assert_eq!(checked.records.len(), 1, "one record, one checked record");
        Ok(checked.records.remove(0))
    }

    /// `bytes` checked as `vault_id`'s record and taken as its head from
    /// `genesis_root`: what a reader of the record does.
    fn verify_record(
        bytes: &[u8],
        proof: &ExerciseProof,
        vault_id: &D32,
        genesis_root: &D32,
    ) -> Result<ProvenVaultHead, ProofRefused> {
        check_record(bytes, proof)?.proven_from(vault_id, genesis_root, &trader().created(vault_id))
    }

    /// A trade through `route` by the trader at `at`: its claims, its proof,
    /// its records, and the trader after it.
    struct Traded {
        claims: EconomicClaims,
        proof: AggregateProof,
        carried: ExerciseProof,
        records: Vec<ProofRecord>,
        after: Market,
    }

    fn trades(at: &Market, route: &[(usize, Pays)], amount_in: u64) -> Traded {
        let f = at.swap(route, amount_in);
        let Built {
            exercise,
            fulfillment,
            ..
        } = exercise_by(at, &f, &vec![0; route.len()]);
        let made = LegRecords {
            records: exercise.records().to_vec(),
            proof: exercise.proof().to_vec(),
        };
        let carried = ExerciseProof::decode(&made.proof).expect("the trade's proof");
        Traded {
            claims: EconomicClaims::from_bytes(&carried.claims).expect("its claims"),
            proof: AggregateProof::from_bytes_of(GuestVersion::V2, &carried.proof)
                .expect("its proof"),
            carried,
            records: made
                .records
                .iter()
                .map(|bytes| ProofRecord::decode(bytes).expect("a record"))
                .collect(),
            after: at.after(&f, &fulfillment, &made),
        }
    }

    impl Traded {
        fn commitment(&self) -> D32 {
            self.proof.commitment_economic(&self.claims)
        }

        /// The claims with `chains` in place of the ones the proof states.
        fn with_chains(&self, chains: Vec<VaultChain>) -> EconomicClaims {
            let mut claims = self.claims.clone();
            claims.claims.vaults = chains;
            claims
        }
    }

    /// The trader's first trade, through one vault: the record, its proof,
    /// and the root its chain starts at.
    fn proven() -> (ProofRecord, ExerciseProof, D32) {
        let first = trades(market(), &[(0, Pays::First)], 1_000);
        let record = first.records[0].clone();
        let start = record.r_prev;
        (record, first.carried, start)
    }

    /// The honest record verifies, and Core's own leaf hashes rebuild the
    /// root the leanVM step reached: the step and Core agree. Each field a
    /// reader relies on, changed, is refused.
    #[test]
    fn a_proven_step_verifies_and_each_relied_on_field_changed_is_refused() {
        let (record, proof, start) = proven();
        let vault_id = record.vault_id;
        let head =
            verify_record(&record.encode(), &proof, &vault_id, &start).expect("the honest record");
        assert_eq!(
            (head.generation(), *head.root(), *head.r_prev()),
            (record.generation, record.root, record.r_prev)
        );
        assert_eq!(head.tree().tree.root(), record.root);
        // The header the record is of: recomputed from its own fields, it is
        // the one the proof's claims state.
        let checked = check_record(&record.encode(), &proof).expect("the honest record");
        assert_eq!(
            checked.parent_state().generation + 1,
            record.generation,
            "the state the step was priced on, one generation below"
        );
        assert_eq!(
            checked.header().commitment(),
            VaultHeader {
                vault_id,
                parent_root: record.r_prev,
                root: record.root,
                generation: record.generation,
                cell_key: derive::successor_attempt_key(&vault_id, &record.r_prev, record.attempt),
                settlement: checked.header().settlement,
            }
            .commitment()
        );
        assert_eq!(*checked.chain_start(), start);
        // Its chain starts at its parent: it extended no proof and names the
        // root it starts at. A record whose claims name anything else there
        // is refused.
        assert_eq!(*checked.parent_commitment(), start);
        let stated = EconomicClaims::from_bytes(&proof.claims).expect("the claims decode");
        let chain = stated.claims.vaults[0];
        let with_chains = |vaults: Vec<VaultChain>| {
            let mut claims = stated.clone();
            claims.claims.vaults = vaults;
            ExerciseProof {
                claims: claims.to_bytes(),
                proof: proof.proof.clone(),
                origins: proof.origins,
            }
        };
        let renamed = with_chains(vec![VaultChain {
            parent: *checked.commitment(),
            ..chain
        }]);
        assert!(matches!(
            check_record(&record.encode(), &renamed),
            Err(ProofRefused::ClaimsDisagree(..))
        ));
        // The proof's claims carry one chain for each record, no vault twice:
        // a second chain with one record, and one record given twice under
        // its chain given twice, are refused before the proof is looked at.
        let other_vault = VaultChain {
            vault_id: [0xCD; 32],
            ..chain
        };
        assert_eq!(
            check_record(&record.encode(), &with_chains(vec![chain, other_vault])),
            Err(ProofRefused::Claims(
                "do not carry one vault chain for each record"
            ))
        );
        assert_eq!(
            check_records(
                &[record.encode(), record.encode()],
                &with_chains(vec![chain, chain]).encode()
            ),
            Err(ProofRefused::Claims("carry two chains of one vault"))
        );
        assert_eq!(
            check_records(&[], &proof.encode()),
            Err(ProofRefused::Claims(
                "do not carry one vault chain for each record"
            ))
        );

        // The trader's position is the proof's too: claims stating a richer
        // root for it do not verify, and claims stating none, or one that
        // still owes a fact, are refused before the proof is looked at.
        let with_position = |change: &dyn Fn(&mut Option<EconomicStatement>)| {
            let mut claims = stated.clone();
            change(&mut claims.economic);
            let changed = ExerciseProof {
                claims: claims.to_bytes(),
                proof: proof.proof.clone(),
                origins: proof.origins,
            };
            check_record(&record.encode(), &changed).expect_err("refused")
        };
        assert_eq!(
            with_position(&|position| {
                if let Some(position) = position {
                    position.root[0] ^= 1;
                }
            }),
            ProofRefused::ProofInvalid
        );
        assert!(matches!(
            with_position(&|position| *position = None),
            ProofRefused::Position(payer_carry::CarryRefusal::NotACarry(..))
        ));
        assert_eq!(
            with_position(&|position| {
                if let Some(position) = position {
                    position.owed[0] ^= 1;
                }
            }),
            ProofRefused::Position(payer_carry::CarryRefusal::OwesFacts)
        );

        // The creation the chain descends from is the proof's too: a record
        // naming another is refused before the proof is looked at, claims
        // naming another do not verify, and a reader that accepted another
        // creation of the same vault takes no head from it.
        assert_eq!(
            proof.origins,
            [trader().created(&vault_id), Origins::default()[1]]
        );
        let mut elsewhere = proof.clone();
        elsewhere.origins[0][0] ^= 1;
        assert_eq!(
            check_record(&record.encode(), &elsewhere),
            Err(ProofRefused::ClaimsDisagree("the vaults' creations"))
        );
        let mut claims = stated.clone();
        claims.economic.as_mut().expect("the position").origin = trade_digest(&elsewhere.origins);
        elsewhere.claims = claims.to_bytes();
        assert_eq!(
            check_record(&record.encode(), &elsewhere),
            Err(ProofRefused::ProofInvalid)
        );
        assert!(matches!(
            check_record(&record.encode(), &proof)
                .expect("the honest record")
                .proven_from(&vault_id, &start, &elsewhere.origins[0]),
            Err(ProofRefused::ClaimsDisagree(..))
        ));

        let refused = |changed: &ProofRecord, start: &D32| {
            verify_record(&changed.encode(), &proof, &vault_id, start).expect_err("refused")
        };
        // Another genesis.
        let mut other_start = start;
        other_start[0] ^= 1;
        assert!(matches!(
            refused(&record, &other_start),
            ProofRefused::ClaimsDisagree(..)
        ));
        // Another root, generation or attempt than the proof's.
        let mut changed = record.clone();
        changed.root[3] ^= 1;
        assert!(matches!(
            refused(&changed, &start),
            ProofRefused::ClaimsDisagree(..)
        ));
        let mut changed = record.clone();
        changed.generation += 1;
        assert!(matches!(
            refused(&changed, &start),
            ProofRefused::ClaimsDisagree(..)
        ));
        let mut changed = record.clone();
        changed.attempt += 1;
        assert!(matches!(
            refused(&changed, &start),
            ProofRefused::ClaimsDisagree(..)
        ));
        // Leaves that are not the tree at the root.
        let mut changed = record.clone();
        changed.leaves.pop();
        assert!(matches!(refused(&changed, &start), ProofRefused::Tree(..)));
        let mut changed = record.clone();
        changed.leaves.reverse();
        assert!(matches!(refused(&changed, &start), ProofRefused::Tree(..)));
        // A parent state that is not the one at the parent root, a parent
        // leaf where the tree held none, no parent leaf where the tree held
        // one (the vault's next trade), and a touched key that is no leaf.
        let mut changed = record.clone();
        let at = changed.parent_state.len() - 1;
        changed.parent_state[at] ^= 1;
        assert!(matches!(
            refused(&changed, &start),
            ProofRefused::Parent(..)
        ));
        let mut changed = record.clone();
        changed.parent_relationship = Some(record.leaves[1].clone());
        assert!(matches!(
            refused(&changed, &start),
            ProofRefused::Parent(..)
        ));
        let first = trades(market(), &[(0, Pays::First)], 1_000);
        let second = trades(&first.after, &[(0, Pays::First)], 100);
        let mut changed = second.records[0].clone();
        verify_record(&changed.encode(), &second.carried, &vault_id, &start)
            .expect("the honest second record");
        assert!(changed.parent_relationship.take().is_some());
        assert!(matches!(
            verify_record(&changed.encode(), &second.carried, &vault_id, &start)
                .expect_err("refused"),
            ProofRefused::Parent(..)
        ));
        let mut changed = record.clone();
        changed.touched[0] ^= 1;
        assert!(matches!(
            refused(&changed, &start),
            ProofRefused::Parent(..)
        ));
        // Another vault's record.
        assert_eq!(
            check_record(&record.encode(), &proof)
                .expect("the honest record")
                .proven_from(&[0xAB; 32], &start, &trader().created(&vault_id))
                .expect_err("refused"),
            ProofRefused::OtherVault
        );
        // A trailing byte on the record or on the proof, and a proof with
        // one byte changed.
        let mut bytes = record.encode();
        bytes.push(0);
        assert!(matches!(
            verify_record(&bytes, &proof, &vault_id, &start).expect_err("refused"),
            ProofRefused::Encoding(..)
        ));
        let mut bytes = proof.encode();
        bytes.push(0);
        assert!(matches!(
            check_records(&[record.encode()], &bytes),
            Err(ProofRefused::Encoding(..))
        ));
        let mut changed = proof.clone();
        let at = changed.proof.len() / 2;
        changed.proof[at] ^= 0x10;
        assert!(matches!(
            verify_record(&record.encode(), &changed, &vault_id, &start).expect_err("refused"),
            ProofRefused::ProofInvalid | ProofRefused::ProofEncoding
        ));
    }

    /// Measurement: the proof's and the claims' bytes at each of eight
    /// consecutive trades of one vault, each folded onto the one before, and
    /// each verifying. What a trade adds to its bytes at any generation. Core
    /// reads no clock, so timing is measured outside it.
    #[test]
    fn recursive_step_sizes() {
        let mut at = market().clone();
        for step in 1..=8 {
            let trade = trades(&at, &[(0, Pays::First)], 100);
            assert!(trade.proof.verify_economic(&trade.claims), "step {step}");
            println!(
                "STEP-SIZE step={step} proof_bytes={} claims_bytes={}",
                trade.carried.proof.len(),
                trade.carried.claims.len(),
            );
            at = trade.after;
        }
    }

    /// Each trade's claims name the exact proof its vault's step extended: the
    /// commitment computed from that proof and its claims, not from its
    /// roots. The step its chain starts at names the root it starts at. The
    /// claims with any other parent do not verify: another byte, the
    /// commitment of the proof two below, or the commitment of a valid proof
    /// of another vault's chain.
    #[test]
    fn a_step_names_the_exact_proof_it_extended_and_no_other_verifies() {
        let mut at = market().clone();
        let mut made: Vec<Traded> = Vec::new();
        for _ in 0..3 {
            let trade = trades(&at, &[(0, Pays::First)], 100);
            at = trade.after.clone();
            made.push(trade);
        }
        // The same trader's trade through its first two vaults: a valid proof
        // that none of these extends.
        let other = trades(market(), &[(0, Pays::First), (1, Pays::First)], 1_000).commitment();
        let commitments: Vec<D32> = made.iter().map(Traded::commitment).collect();
        for (i, trade) in made.iter().enumerate() {
            let chain = trade.claims.claims.vaults[0];
            let extended = match i.checked_sub(1) {
                Some(below) => commitments[below],
                None => made[0].records[0].r_prev,
            };
            assert_eq!(chain.parent, extended, "step {i} names what it extended");
            assert!(trade.proof.verify_economic(&trade.claims), "step {i}");
            let verifies_naming = |parent: D32| {
                trade
                    .proof
                    .verify_economic(&trade.with_chains(vec![VaultChain { parent, ..chain }]))
            };
            let mut flipped = chain.parent;
            flipped[9] ^= 1;
            assert!(!verifies_naming(flipped), "step {i}: a changed parent");
            assert!(
                !verifies_naming(other),
                "step {i}: another trade's proof as the parent"
            );
            if let Some(two_below) = i.checked_sub(2) {
                assert!(
                    !verifies_naming(commitments[two_below]),
                    "step {i}: a stale proof as the parent"
                );
            }
        }
        // Two proofs of one chain never share a commitment: a commitment
        // names one proof.
        assert_ne!(commitments[0], commitments[1]);
        assert_ne!(commitments[1], commitments[2]);
    }

    /// SoFi Amendment S45: a route is one proof with a step in each of its
    /// vaults. Its claims carry one chain a vault, in the hops' order, each
    /// starting at its own vault's root. A later step in either vault
    /// extends that one proof and names its commitment, and a second route
    /// through both vaults verifies it once and names it in both chains.
    /// The claims with the chains in the other order do not verify.
    #[test]
    fn a_route_is_one_proof_and_each_of_its_vaults_goes_on_from_it() {
        let both = [(0, Pays::First), (1, Pays::First)];
        let route = trades(market(), &both, 1_000);
        assert!(route.proof.verify_economic(&route.claims));
        let chains = &route.claims.claims.vaults;
        assert_eq!(chains.len(), 2, "one chain for each vault");
        for chain in chains {
            let record = route
                .records
                .iter()
                .find(|record| record.vault_id == chain.vault_id)
                .expect("the vault's record");
            assert_eq!(chain.parent, record.r_prev, "the chain starts here");
        }
        assert_ne!(chains[0].vault_id, chains[1].vault_id);
        let mut swapped = chains.clone();
        swapped.reverse();
        assert!(
            !route.proof.verify_economic(&route.with_chains(swapped)),
            "the chains in the other order are not this proof's claims"
        );
        let commitment = route.commitment();

        // Either vault goes on alone from the route's proof.
        for (at, next) in [(0, (0, Pays::First)), (1, (1, Pays::Second))] {
            let alone = trades(&route.after, &[next], 100);
            let made = &alone.claims.claims.vaults;
            assert_eq!(made.len(), 1, "vault {at}: one step, one chain");
            assert_eq!(made[0].vault_id, chains[at].vault_id);
            assert_eq!(
                made[0].parent, commitment,
                "vault {at}'s next step names the route's proof"
            );
        }

        // A second route through both verifies the first once.
        let again = trades(&route.after, &both, 1_000);
        let made = &again.claims.claims.vaults;
        assert_eq!(made.len(), 2);
        assert_eq!(made[0].parent, commitment);
        assert_eq!(made[1].parent, commitment);
    }

    /// Where a route's two vaults were last traded apart, its proof extends a
    /// proof of each, the trader's own among them, and names each in its
    /// vault's chain.
    #[test]
    fn a_route_extends_each_of_its_vaults_own_proofs() {
        let first = trades(market(), &[(0, Pays::First)], 1_000);
        let second = trades(&first.after, &[(1, Pays::First)], 100);
        let route = trades(&second.after, &[(0, Pays::First), (1, Pays::First)], 1_000);
        assert!(route.proof.verify_economic(&route.claims));
        let named: Vec<D32> = route
            .claims
            .claims
            .vaults
            .iter()
            .map(|c| c.parent)
            .collect();
        assert_eq!(named, [first.commitment(), second.commitment()]);
    }

    /// A record's bytes decode to the record they encode, and a forged leaf
    /// count allocates nothing.
    #[test]
    fn a_record_round_trips_and_a_forged_count_is_refused() {
        let record = ProofRecord {
            vault_id: [1; 32],
            generation: 3,
            r_prev: [2; 32],
            attempt: 1,
            root: [3; 32],
            leaves: vec![vec![4; 10], vec![5; 20]],
            touched: [8; 32],
            parent_state: vec![9; 11],
            parent_relationship: Some(vec![10; 5]),
            parent_link: Some(([11; 32], 2)),
        };
        assert_eq!(ProofRecord::decode(&record.encode()), Ok(record.clone()));
        let mut bytes = record.encode();
        // The leaf count sits after the version and the five fixed fields.
        let count_at = 2 + 32 + 8 + 32 + 8 + 32;
        bytes[count_at..count_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            ProofRecord::decode(&bytes),
            Err(ProofRefused::Encoding("leaf count"))
        );
        let proof = ExerciseProof {
            claims: vec![6; 7],
            proof: vec![7; 9],
            origins: [[8; 32], [9; 32]],
        };
        assert_eq!(ExerciseProof::decode(&proof.encode()), Ok(proof.clone()));
        let mut bytes = proof.encode();
        bytes[1] ^= 1;
        assert_eq!(
            ExerciseProof::decode(&bytes),
            Err(ProofRefused::Encoding("the proof's version"))
        );
    }
}
