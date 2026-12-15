// SPDX-License-Identifier: Apache-2.0

//! SoFi validation of a swap, a close and a release (piece 4 of V3's port of `sofi::validation::validate`), each row
//! built with DSM Core's public API and given Core's verdict: `validate(P, P(E), evidence)` over evidence Core's own
//! types hold (every leg's setup valid, so no setup reason comes first).
//!
//! ## The vector (`vectors/sofi_val.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `rows` (the
//! row names, comma separated) once, then for each row: `{row}_in` (the operation's values, [`input`]),
//! `{row}_ev` (the evidence's facts, [`facts`]), `{row}_verdict` (Core's: `valid`, `invalid: {Invalid}` or
//! `incomplete: {Missing}`).
//!
//! `{row}_in`, big-endian throughout: P's G, DevID, position (8), void root, storage set, realize root, the legs (u32
//! count, each vault, parent root, setup ref); B's branch (one byte: 0 swap, 1 close, 2 release) and its fields (swap:
//! token in, amount in, token out, exact out, the hops (u32 count, each vault, parent, setup, token in, amount in,
//! token out, amount out), B's T° reference, B's core references (u32 count); close: vault, parent, setup, whether the
//! owner authority is the activated one (one byte), reserve a, reserve b, B's T° and V° references; release: vault,
//! parent, setup, verdict cell, the outcome (u32 length, bytes), amount, B's T° and V° references); T°'s G, DevID,
//! position, pre-root and entries (u32 count, each a byte 0 mutation (key, pre, post), 1 read (key, value), 2
//! relationship (G, DevID, vault, base)); c_T (T°'s digest) and the fold `realize_root(T°, E)` (a byte 1 and the root,
//! or a byte 0 when the core does not fold); the cores (u32 count, each vault, pre-root, G, DevID, relationship base,
//! c_V); the `TraderPreBalance` addresses the closure names (u32 count, each address).
//!
//! `{row}_ev`: the vault states (u32 count, each vault and a byte: 0 the state (owner G, owner DevID, create position,
//! market, fee and release slots, storage set, generation, reserve a, reserve b, status u16), 1 a leaf of another
//! class); the vaults' terms as `VaultTerms::resolve` reads them (u32 count, each vault and a byte: 0 a market (token
//! a, token b, fee u32), 1 escrow terms (token, the bound cell, whether the release's outcome has a branch (one byte),
//! its recipient G and DevID), 2 a policy that does not decode (its class u16), 3 terms that do not decode); the token
//! policies (u32 count, each commit and a byte: 0 permitted (built in, or parses and may be a market leg), 1 does not
//! parse, 2 not transferable); the pre-balances (u32 count, each address and a byte: 0 decodes (G, DevID, token,
//! amount), 1 does not decode); the write sets (u32 count, each vault, the post state's generation, reserve a, reserve
//! b, status, and a byte: the first Invalid's code of `swap_vault_post` (or `retire_vault_post`, the post state then
//! zeros) then of `check_vault_write_set` over the post state, or 0); the folds (u32
//! count, each vault and a byte: `dlv_fold_entries` then `fold_core`, 0 or the Invalid's code, or 255 when a vault leaf
//! it needs is not held).
//!
//! Invalid codes are the discriminants of `sofi::validation::Invalid` in declaration order.
//!
//! The write set and fold facts are reproduced here from Core's rules (`check_vault_write_set`, `dlv_fold_entries`,
//! `fold_core` are private to Core); each row's Core verdict checks them where they decide it.
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use std::collections::BTreeMap;
use std::sync::Mutex;

use dsm::ccb::decode::policy_object_address;
use dsm::ccb::{class, sigalg, FeePolicy, MarketPolicy, ReleasePolicy};
use dsm::common::domain_tags::TAG_DSM_POLICY;
use dsm::core::identity::genesis_v2::derive_devid;
use dsm::crypto::blake3::domain_hash_bytes;
use dsm::crypto::sphincs::{generate_keypair_from_seed, sphincs_sign, SphincsVariant};
use dsm::dlv::route_commit::constant_product_output_classified;
use dsm::economic::keys::balance_key;
use dsm::economic::lineage::{AcceptedClaim, AdmittedEconomicPosition};
use dsm::economic::register::resolve_root_register_profile;
use dsm::economic::state::{EconomicBalanceState, EconomicLeafState};
use dsm::economic::token_policy::{
    ReleaseRule, ALLOWLIST_KIND_NONE, POLICY_FLAG_TRANSFERABLE, SUPPLY_CLASS_NATIVE, TOKEN_KIND_FUNGIBLE,
    TOKEN_POLICY_VERSION,
};
use dsm::economic::tree::{EconomicSmt, ABSENT_LEAF};
use dsm::sofi::derive;
use dsm::sofi::escrow::{terms_address_of, verdict_cell_of};
use dsm::sofi::publication::Publication;
use dsm::sofi::smt::FoldEntry;
use dsm::sofi::validation::{realize_root, validate, Evidence, Refusal, SetupLineage, VaultLeafPre, VaultTerms};
use dsm::sofi::wire::{
    CoreEntry, DlvCore, EscrowBranch, EscrowOutcome, EscrowSigner, EscrowTerms, OwnerAuthority, ParentClaimRef,
    PreEClosureIndex, PrecommitLeg, SettlementBody, SettlementPreimage, SofiSetupBody, SwapHop, TraderCore,
    TraderPreBalance, TraderPrecommitBody, TraderRelationshipLeaf, ValidationRef, VaultRelationshipLeaf,
    VaultStateLeaf, VAULT_STATUS_ACTIVE, VAULT_STATUS_RETIRED,
};
use dsm::types::proto;

type D32 = [u8; 32];

const NETWORK: &[u8] = b"dsm-testnet";
const SIG_ALG: u16 = sigalg::SPHINCS_PLUS_SPX256F;
const G: D32 = [0x11; 32];
const OWNER_G: D32 = [0x0A; 32];
const OWNER_DEV: D32 = [0x0B; 32];
const P_CREATE: u64 = 7;
const SETUP_POS: u64 = 3;
const P_POS: u64 = 9;
const SETUP_CLAIM_REF: D32 = [0xA0; 32];
const PARENT_CLAIM_REF: D32 = [0x77; 32];
const FEE_BPS: u32 = 30;
const RESERVE_A: u64 = 10_000;
const RESERVE_B: u64 = 20_000;
const HELD: u64 = 50_000;
const ESCROWED: u64 = 4_000;
const OUTCOME: &[u8] = b"yes";
const Y: D32 = [0x59; 32];

fn why<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e:?}")
}

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    out.push(u8::try_from(name.len()).expect("a short name"));
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("a field under 4 GiB").to_be_bytes());
    out.extend_from_slice(bytes);
}

fn kept_vector(name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let found = match std::fs::read(&path) {
        Ok(kept) if kept == bytes => return Ok(()),
        Ok(kept) => format!("holds {} other bytes", kept.len()),
        Err(e) => format!("cannot be read ({e})"),
    };
    if std::env::var_os("DSM_WRITE_RESERVE_VECTORS").is_some() {
        return std::fs::write(&path, bytes).map_err(|e| format!("{path}: {e}"));
    }
    Err(format!("{path} {found}: run with DSM_WRITE_RESERVE_VECTORS=1 to keep this run's {} bytes", bytes.len()))
}

struct Trader {
    pk: Vec<u8>,
    sk: Vec<u8>,
    device: D32,
}

fn trader(seed: u8) -> Result<Trader, String> {
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).map_err(why("a key pair"))?;
    let att = [seed ^ 0x5a; 32];
    let device = derive_devid(&kp.public_key, &att);
    Ok(Trader { pk: kp.public_key.clone(), sk: kp.secret_key.clone(), device })
}

fn set_id() -> Result<D32, String> {
    Ok(resolve_root_register_profile(NETWORK).map_err(why("the beta profile"))?.storage_set_id)
}

/// A token's `TokenPolicyV3` bytes (the resolution vectors' fixture layout), transferable or not.
fn token_policy_bytes(t: &Trader, i: u8, transferable: bool) -> Vec<u8> {
    let ticker = format!("T{i:02}");
    let alias = format!("Token {i}");
    let flags = if transferable { POLICY_FLAG_TRANSFERABLE } else { 0 };
    let mut blob = vec![TOKEN_POLICY_VERSION, TOKEN_KIND_FUNGIBLE, SUPPLY_CLASS_NATIVE, flags, ReleaseRule::AllAtCreation.code()];
    blob.extend_from_slice(&G);
    blob.extend_from_slice(&t.device);
    blob.push(1);
    blob.push(1);
    blob.extend_from_slice(&(t.pk.len() as u16).to_be_bytes());
    blob.extend_from_slice(&t.pk);
    blob.push(ticker.len() as u8);
    blob.extend_from_slice(ticker.as_bytes());
    blob.extend_from_slice(&(alias.len() as u16).to_be_bytes());
    blob.extend_from_slice(alias.as_bytes());
    blob.push(6);
    blob.extend_from_slice(&1_000_000_000u128.to_be_bytes());
    blob.extend_from_slice(&0u16.to_be_bytes());
    blob.extend_from_slice(&0u16.to_be_bytes());
    blob.push(ALLOWLIST_KIND_NONE);
    blob.extend_from_slice(&0u16.to_be_bytes());
    prost::Message::encode_to_vec(&proto::TokenPolicyV3 { policy_bytes: blob })
}

fn balance_value(commit: D32, amount: u64) -> Result<D32, String> {
    if amount == 0 {
        return Ok(ABSENT_LEAF);
    }
    EconomicLeafState::Balance(EconomicBalanceState { policy_commit: commit, amount }).leaf_value().map_err(why("a balance leaf"))
}

fn policy_addr(class: u16, bytes: &[u8]) -> Result<D32, String> {
    policy_object_address(class, bytes).ok_or_else(|| format!("no address for class {class:#06x}"))
}

/// The operation's shape.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shape {
    Swap1,
    Chain2,
    Split2,
    Chain3,
    Close,
    Release,
}

/// What a row changes from the honest operation of its shape (each applied where Core's producer would make it).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mut {
    None,
    /// The trader already holds the output token (a second pre-balance).
    OutPresent,
    /// The trader spends the whole input balance (its leaf removed).
    Drain,
    /// A close in which the trader holds token a already.
    ClosePresent,
    Authority,
    CorePosition,
    VoidRoot,
    TraderRef,
    CoreRef,
    NonTransferable,
    ExactOut,
    SplitSum,
    LegParent,
    Price,
    Retired,
    Scope,
    WsPost,
    RelBase,
    PbAmount,
    PbMissing,
    PbTrader,
    TraderPost,
    Realize,
    CloseOwner,
    CloseReserves,
    CloseEscrow,
    RelOutcome,
    RelRecipient,
    RelCell,
    RelAmount,
    RelMarket,
    /// The evidence lacks the first vault's state (Incomplete).
    MissingState,
    /// The evidence lacks the pre-balance's bytes (Incomplete).
    MissingPb,
    // The vault side's own rows (piece 5, `sofi_ws.bin`), each on the first vault.
    /// The hop trades token b for token a.
    InIsB,
    /// The hop's input is a token outside the vault's pair.
    Pair,
    /// The second hop of a chain trades a token for itself.
    PairSame,
    /// The input is too small to move the pool: the price rounds to zero.
    PriceZeroOut,
    /// The price's product passes 2^128.
    PriceOverflow,
    /// The vault's output reserve is zero.
    ReserveZero,
    /// The hop's input is zero.
    AmountInZero,
    /// The input reserve plus the input passes 2^64.
    ReserveInOverflow,
    /// The vault's generation is the largest u64.
    GenMax,
    /// The core states another pre value for the vault's state leaf.
    WsPre,
    /// The core holds a third entry, a read of another key.
    WsExtra,
    /// The core holds the state mutation only.
    WsOne,
    /// The core reads the relationship key instead of advancing the relationship.
    WsRead,
    /// The core's relationship entry names another vault.
    WsOtherRel,
    /// The core's mutation is of another key.
    WsOtherKey,
    /// The core's relationship entry names another trader.
    RelId,
}

impl Mut {
    /// The first vault's reserves, the hop's input and whether the trader holds exactly what it spends.
    fn reserves(self) -> (u64, u64) {
        match self {
            Mut::PriceZeroOut => (1 << 40, RESERVE_B),
            Mut::PriceOverflow => (1 << 62, 1 << 63),
            Mut::ReserveZero => (RESERVE_A, 0),
            Mut::ReserveInOverflow => (u64::MAX - 10, RESERVE_B),
            _ => (RESERVE_A, RESERVE_B),
        }
    }
    fn amount_in(self) -> u64 {
        match self {
            Mut::PriceOverflow | Mut::ReserveInOverflow => 1 << 62,
            Mut::AmountInZero => 0,
            _ => 1_000,
        }
    }
}

struct Built {
    precommit: TraderPrecommitBody,
    preimage: SettlementPreimage,
    evidence: Evidence,
    fold: Option<D32>,
}

/// One vault as made: its id, R_0, its state, its tree, its policy objects (market's three or the terms).
struct Vault {
    id: D32,
    root: D32,
    state: VaultStateLeaf,
    tree: EconomicSmt,
    objects: Vec<(D32, Vec<u8>)>,
    tokens: Vec<D32>,
}

static SIGS: Mutex<BTreeMap<D32, Vec<u8>>> = Mutex::new(BTreeMap::new());

fn signed_setup(t: &Trader, body: &SofiSetupBody) -> Result<Vec<u8>, String> {
    let digest = derive::setup_signing_digest(body);
    let sig = {
        let mut kept = SIGS.lock().map_err(|_| "the signature cache".to_string())?;
        match kept.get(&digest) {
            Some(s) => s.clone(),
            None => {
                let s = sphincs_sign(&t.sk, &digest).map_err(why("m_setup"))?;
                kept.insert(digest, s.clone());
                s
            }
        }
    };
    Publication::Setup { body, signature: &sig }.object_bytes().map_err(why("a setup envelope"))
}

fn escrow_terms(token: D32, recipient: (D32, D32)) -> Result<EscrowTerms, String> {
    let signer = EscrowSigner::new(SIG_ALG, &[0x42; 64]).map_err(why("a signer"))?;
    let outcome = EscrowOutcome::new(OUTCOME, vec![signer]).map_err(why("an outcome"))?;
    EscrowTerms::new(token, Y, vec![EscrowBranch::new(outcome, recipient.0, recipient.1)]).map_err(why("terms"))
}

/// The first vault's core entries as a vault side row changes them (state mutation first, relationship second).
fn ws_entries(entries: &mut Vec<CoreEntry>, m: Mut, v: &Vault, other: &Trader) -> Result<(), String> {
    let path = |k: &D32| v.tree.siblings(k).to_vec();
    match m {
        Mut::WsPre => {
            if let CoreEntry::Mutation { pre, .. } = &mut entries[0] {
                *pre = [0xEE; 32];
            }
        }
        Mut::WsExtra => entries.push(CoreEntry::Read { key: [0x97; 32], value: ABSENT_LEAF, path: path(&[0x97; 32]) }),
        Mut::WsOne => {
            entries.pop();
        }
        Mut::WsRead => {
            let key = entries[1].key();
            entries[1] = CoreEntry::Read { key, value: ABSENT_LEAF, path: path(&key) };
        }
        Mut::WsOtherRel => {
            if let CoreEntry::Relationship { genesis, device_id, base, .. } = entries[1].clone() {
                let key = derive::relationship_key(&genesis, &device_id, &[0x99; 32]);
                entries[1] = CoreEntry::Relationship { genesis, device_id, vault_id: [0x99; 32], base, path: path(&key) };
            }
        }
        Mut::WsOtherKey => {
            if let CoreEntry::Mutation { pre, post, .. } = entries[0].clone() {
                entries[0] = CoreEntry::Mutation { key: [0x98; 32], pre, post, path: path(&[0x98; 32]) };
            }
        }
        Mut::RelId => {
            if let CoreEntry::Relationship { genesis, vault_id, base, .. } = entries[1].clone() {
                let key = derive::relationship_key(&genesis, &other.device, &vault_id);
                entries[1] = CoreEntry::Relationship { genesis, device_id: other.device, vault_id, base, path: path(&key) };
            }
        }
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn build(t: &Trader, other: &Trader, shape: Shape, m: Mut) -> Result<Built, String> {
    let set = set_id()?;
    // Four tokens, sorted by commit; for NonTransferable one of the first three (a chain of two touches tokens 0, 1
    // and 2) is the non-transferable one.
    let make = |nt: Option<u8>| -> Vec<(D32, Vec<u8>, u8)> {
        let mut v: Vec<(D32, Vec<u8>, u8)> = (0..4u8)
            .map(|i| {
                let b = token_policy_bytes(t, i, nt != Some(i));
                (domain_hash_bytes(TAG_DSM_POLICY, &b), b, i)
            })
            .collect();
        v.sort();
        v
    };
    let made = if m == Mut::NonTransferable {
        (0..4u8).map(|i| (i, make(Some(i)))).find(|(i, v)| v[..3].iter().any(|x| x.2 == *i)).map(|(_, v)| v).ok_or("a non-transferable token among the first three")?
    } else {
        make(None)
    };
    let tokens: Vec<(D32, Vec<u8>)> = made.into_iter().map(|(c, b, _)| (c, b)).collect();
    let token_policies: BTreeMap<D32, Vec<u8>> = tokens.iter().cloned().collect();
    let escrow_vault = matches!(shape, Shape::Release) && m != Mut::RelMarket || matches!(shape, Shape::Close) && m == Mut::CloseEscrow;
    let nv = match shape {
        Shape::Swap1 | Shape::Close | Shape::Release => 1,
        Shape::Chain2 | Shape::Split2 => 2,
        Shape::Chain3 => 3,
    };
    let owner = |_: usize| -> (D32, D32) {
        if shape == Shape::Close && m != Mut::CloseOwner {
            (G, t.device)
        } else {
            (OWNER_G, OWNER_DEV)
        }
    };

    // The vaults.
    let mut vaults = Vec::new();
    for j in 0..nv {
        let (a, b) = match shape {
            Shape::Split2 => (tokens[0].0, tokens[1].0),
            _ => (tokens[j].0, tokens[j + 1].0),
        };
        let (og, od) = owner(j);
        let create = P_CREATE + j as u64;
        let (objects, slots, toks, reserves) = if escrow_vault {
            let recipient = if m == Mut::RelRecipient { (OWNER_G, OWNER_DEV) } else { (G, t.device) };
            let terms = escrow_terms(a, recipient)?;
            let bytes = terms.encode();
            let addr = terms_address_of(&bytes);
            (vec![(addr, bytes)], [addr; 3], vec![a], (ESCROWED, 0))
        } else {
            let market = MarketPolicy::beta_constant_product(a, b).map_err(why("a market"))?;
            let fee = FeePolicy::new(FEE_BPS).map_err(why("a fee"))?;
            let release = ReleasePolicy::beta_owner_local_full_close();
            let ps = [(class::MARKET_POLICY, market.encode()), (class::FEE_POLICY, fee.encode()), (class::RELEASE_POLICY, release.encode())];
            let mut objs = vec![];
            let mut slots = [[0u8; 32]; 3];
            for (k, (c, bytes)) in ps.into_iter().enumerate() {
                let addr = policy_addr(c, &bytes)?;
                slots[k] = addr;
                objs.push((addr, bytes));
            }
            let reserves = if shape == Shape::Release { (ESCROWED, 0) } else { m.reserves() };
            (objs, slots, vec![a, b], reserves)
        };
        let state = VaultStateLeaf {
            owner_genesis: og,
            owner_device_id: od,
            create_position: create,
            market_policy: slots[0],
            fee_policy: slots[1],
            release_policy: slots[2],
            storage_set_id: if m == Mut::Scope { [0x5C; 32] } else { set },
            generation: if m == Mut::GenMax { u64::MAX } else { 3 },
            reserve_a: reserves.0,
            reserve_b: reserves.1,
            status: if m == Mut::Retired { VAULT_STATUS_RETIRED } else { VAULT_STATUS_ACTIVE },
        };
        let id = derive::vault_id(&og, &od, create);
        let mut tree = EconomicSmt::new();
        tree.insert(derive::vault_state_key(&id), derive::vault_state_leaf_value(&state).map_err(why("V"))?);
        vaults.push(Vault { id, root: tree.root(), state, tree, objects, tokens: toks });
    }
    vaults.sort_by_key(|v| v.id);
    // A chain's order is its tokens': re-sort by token for the hops, keep the vault order for cores.
    let mut hop_order: Vec<usize> = (0..nv).collect();
    if matches!(shape, Shape::Chain2 | Shape::Chain3) {
        hop_order.sort_by_key(|&j| vaults[j].tokens[0]);
    }

    // The setups and each vault's relationship base.
    let mut setups = BTreeMap::new();
    let mut lineages = BTreeMap::new();
    let mut refs = vec![];
    let mut bases = vec![];
    for (j, v) in vaults.iter().enumerate() {
        let pos = SETUP_POS + j as u64;
        let body = SofiSetupBody::new(G, t.device, pos, v.id, SETUP_CLAIM_REF, [0xB0; 32], SIG_ALG, &t.pk).map_err(why("a setup"))?;
        let rho = derive::setup_ref(&body);
        setups.insert(rho, signed_setup(t, &body)?);
        let accepted = AcceptedClaim::rehydrate_from_admitted_store(
            G,
            t.device,
            AdmittedEconomicPosition::SingleRoot { economic_position: pos, economic_root: [0x9A; 32], claim_ref: SETUP_CLAIM_REF },
        )
        .map_err(why("an accepted claim"))?;
        lineages.insert(pos, SetupLineage::Accepted(accepted));
        refs.push(rho);
        bases.push(derive::relationship_leaf_genesis(&derive::setup_id(&G, &t.device, pos, &v.id)));
    }

    // The movements: hops (swap), or the terminal credits.
    let mut hops = vec![];
    let mut posts = vec![];
    let mut amount = m.amount_in();
    let amount_in = amount;
    for (k, &j) in hop_order.iter().enumerate() {
        let v = &vaults[j];
        if matches!(shape, Shape::Close | Shape::Release) {
            let s = &v.state;
            let gen = s.generation.wrapping_add(1);
            posts.push(VaultStateLeaf { generation: gen, reserve_a: 0, reserve_b: 0, status: VAULT_STATUS_RETIRED, ..s.clone() });
            continue;
        }
        let a_in = if shape == Shape::Split2 { amount_in } else { amount };
        let s = &v.state;
        let in_b = m == Mut::InIsB;
        let (r_in, r_out) = if in_b { (s.reserve_b, s.reserve_a) } else { (s.reserve_a, s.reserve_b) };
        // A row whose price Core refuses states an output of 1.
        let mut out = constant_product_output_classified(a_in, r_in, r_out, FEE_BPS).unwrap_or(1);
        if m == Mut::Price && k == 0 {
            out += 1;
        }
        let (new_in, new_out) = (r_in.wrapping_add(a_in), r_out.wrapping_sub(out));
        let (reserve_a, reserve_b) = if in_b { (new_out, new_in) } else { (new_in, new_out) };
        posts.push(VaultStateLeaf { generation: s.generation.wrapping_add(1), reserve_a, reserve_b, ..s.clone() });
        let (token_in, token_out) = match m {
            Mut::InIsB => (v.tokens[1], v.tokens[0]),
            Mut::Pair if k == 0 => (tokens[2].0, v.tokens[1]),
            Mut::PairSame if k == 1 => (v.tokens[0], v.tokens[0]),
            _ => (v.tokens[0], v.tokens[1]),
        };
        hops.push(SwapHop { vault_id: v.id, parent_root: v.root, setup_ref: refs[j], token_in, amount_in: a_in, token_out, amount_out: out });
        amount = out;
    }
    // posts are in hop order; map back to vault order.
    let post_of = |j: usize| -> &VaultStateLeaf { &posts[hop_order.iter().position(|&x| x == j).expect("a vault")] };

    // The DLV cores, in vault order.
    let mut cores = vec![];
    for (j, v) in vaults.iter().enumerate() {
        let state_key = derive::vault_state_key(&v.id);
        let rel_key = derive::relationship_key(&G, &t.device, &v.id);
        let mut post_value = derive::vault_state_leaf_value(post_of(j)).map_err(why("V'"))?;
        if m == Mut::WsPost && j == 0 {
            post_value = [0xEE; 32];
        }
        let base = if m == Mut::RelBase && j == 0 { [0xBB; 32] } else { bases[j] };
        let mut entries = vec![
            CoreEntry::Mutation {
                key: state_key,
                pre: derive::vault_state_leaf_value(&v.state).map_err(why("V"))?,
                post: post_value,
                path: v.tree.siblings(&state_key).to_vec(),
            },
            CoreEntry::Relationship { genesis: G, device_id: t.device, vault_id: v.id, base, path: v.tree.siblings(&rel_key).to_vec() },
        ];
        if j == 0 {
            ws_entries(&mut entries, m, v, other)?;
        }
        entries.sort_by_key(|e| e.key());
        cores.push(DlvCore::new(v.id, v.root, G, t.device, base, entries).map_err(why("a DLV core"))?);
    }

    // The trader's side.
    let (token_in, token_out, exact_out) = match shape {
        Shape::Split2 => (tokens[0].0, tokens[1].0, hops.iter().map(|h| h.amount_out).sum::<u64>()),
        Shape::Close | Shape::Release => ([0; 32], [0; 32], 0),
        _ => (hops[0].token_in, hops[hops.len() - 1].token_out, amount),
    };
    let spent = match shape {
        Shape::Split2 => 2 * amount_in,
        _ => amount_in,
    };
    let held_in = if m == Mut::Drain || spent > HELD { spent } else { HELD };
    // (token, pre amount, post amount)
    let mut moves: Vec<(D32, u64, u64)> = match shape {
        Shape::Close if escrow_vault => vec![(vaults[0].tokens[0], 0, vaults[0].state.reserve_a)],
        Shape::Close => {
            let v = &vaults[0];
            let pre_a = if m == Mut::ClosePresent { 77 } else { 0 };
            vec![(v.tokens[0], pre_a, pre_a + v.state.reserve_a), (v.tokens[1], 0, v.state.reserve_b)]
        }
        Shape::Release => vec![(vaults[0].tokens[0], 0, ESCROWED)],
        _ => {
            let pre_out = if m == Mut::OutPresent { 5 } else { 0 };
            vec![(token_in, held_in, held_in - spent), (token_out, pre_out, pre_out + exact_out)]
        }
    };
    if m == Mut::TraderPost {
        moves[0].2 += 1;
    }
    let mut trader_tree = EconomicSmt::new();
    for (tok, pre, _) in &moves {
        if *pre > 0 {
            trader_tree.insert(balance_key(&G, &t.device, tok), balance_value(*tok, *pre)?);
        }
    }
    for (j, v) in vaults.iter().enumerate() {
        let rel_key = derive::relationship_key(&G, &t.device, &v.id);
        trader_tree.insert(rel_key, derive::trader_relationship_leaf_value(&TraderRelationshipLeaf { vault_id: v.id, leaf: bases[j] }));
    }
    let mut trader_entries = vec![];
    for (tok, pre, post) in &moves {
        let key = balance_key(&G, &t.device, tok);
        trader_entries.push(CoreEntry::Mutation {
            key,
            pre: balance_value(*tok, *pre)?,
            post: balance_value(*tok, *post)?,
            path: trader_tree.siblings(&key).to_vec(),
        });
    }
    for (j, v) in vaults.iter().enumerate() {
        let rel_key = derive::relationship_key(&G, &t.device, &v.id);
        trader_entries.push(CoreEntry::Relationship { genesis: G, device_id: t.device, vault_id: v.id, base: bases[j], path: trader_tree.siblings(&rel_key).to_vec() });
    }
    trader_entries.sort_by_key(|e| e.key());
    let q = if m == Mut::CorePosition { P_POS + 2 } else { P_POS + 1 };
    let trader_core = TraderCore::new(G, t.device, q, trader_tree.root(), trader_entries).map_err(why("T°"))?;

    // The pre-balances and the closure.
    let mut objects: BTreeMap<D32, Vec<u8>> = BTreeMap::new();
    let mut closure_refs = vec![ValidationRef::SingleRootClaim { claim_ref: PARENT_CLAIM_REF }];
    for (k, (tok, pre, _)) in moves.iter().enumerate() {
        if *pre == 0 {
            continue;
        }
        let (pg, pd) = if m == Mut::PbTrader { (G, other.device) } else { (G, t.device) };
        let amount = if m == Mut::PbAmount && k == 0 { pre + 1 } else { *pre };
        let pb = TraderPreBalance::new(pg, pd, *tok, amount).map_err(why("a pre-balance"))?;
        let addr = derive::trader_pre_balance_addr(&pb);
        if !(m == Mut::PbMissing && k == 0) {
            closure_refs.push(ValidationRef::ContentAddr { object_class: class::SOFI_TRADER_PRE_BALANCE, addr });
        }
        if m != Mut::MissingPb {
            objects.insert(addr, pb.encode());
        }
    }
    closure_refs.sort_by_key(ValidationRef::encode);
    let closure = PreEClosureIndex::new(closure_refs).map_err(why("the closure"))?;

    // B°, P(E), E, P.
    let t_ref = derive::trader_core_digest(&trader_core.encode().map_err(why("T°"))?);
    let t_ref = if m == Mut::TraderRef { [0x7E; 32] } else { t_ref };
    let mut core_refs = cores.iter().map(|c| Ok(derive::dlv_core_digest(&c.encode().map_err(why("V°"))?))).collect::<Result<Vec<D32>, String>>()?;
    if m == Mut::CoreRef {
        core_refs[0] = [0x7F; 32];
    }
    let v0 = &vaults[0];
    let settlement = match shape {
        Shape::Close => SettlementBody::Close {
            vault_id: v0.id,
            parent_root: v0.root,
            setup_ref: refs[0],
            owner_authority: if m == Mut::Authority {
                OwnerAuthority::DsmSuccessor { authority_class: 0x0042, authority_addr: [0x44; 32] }
            } else {
                OwnerAuthority::Origin
            },
            reserve_a: if m == Mut::CloseReserves { v0.state.reserve_a - 1 } else { v0.state.reserve_a },
            reserve_b: v0.state.reserve_b,
            trader_core: t_ref,
            dlv_core: core_refs[0],
            closure,
        },
        Shape::Release => {
            let cell = match v0.objects.first() {
                Some((_, bytes)) if escrow_vault => {
                    let terms = match dsm::sofi::wire::EscrowKind::decode(bytes).map_err(why("terms"))? {
                        dsm::sofi::wire::EscrowKind::Signed(t) => t,
                        dsm::sofi::wire::EscrowKind::Computed(_) => return Err("computed terms".into()),
                    };
                    verdict_cell_of(&terms)
                }
                _ => [0x0C; 32],
            };
            SettlementBody::Release {
                vault_id: v0.id,
                parent_root: v0.root,
                setup_ref: refs[0],
                verdict_cell: if m == Mut::RelCell { [0xCC; 32] } else { cell },
                outcome: if m == Mut::RelOutcome { b"no".to_vec() } else { OUTCOME.to_vec() },
                amount: if m == Mut::RelAmount { ESCROWED - 1 } else { ESCROWED },
                trader_core: t_ref,
                dlv_core: core_refs[0],
                closure,
            }
        }
        _ => SettlementBody::Swap {
            token_in,
            amount_in: if m == Mut::SplitSum { 2 * amount_in + 1 } else if shape == Shape::Split2 { 2 * amount_in } else { amount_in },
            token_out,
            exact_out: if m == Mut::ExactOut { exact_out + 1 } else { exact_out },
            hops: hops.clone(),
            trader_core: t_ref,
            dlv_cores: core_refs,
            closure,
        },
    };
    let preimage = SettlementPreimage::new(settlement, trader_core.clone(), cores).map_err(why("P(E)"))?;
    let e = derive::recompute_e(&preimage).map_err(why("E"))?;
    let fold = realize_root(&trader_core, &e).ok();
    let realize = if m == Mut::Realize { [0x5E; 32] } else { fold.unwrap_or([0; 32]) };
    let legs = vaults
        .iter()
        .enumerate()
        .map(|(j, v)| PrecommitLeg {
            vault_id: v.id,
            parent_root: if m == Mut::LegParent && j == 0 { [0x9F; 32] } else { v.root },
            setup_ref: refs[j],
        })
        .collect();
    let void_root = if m == Mut::VoidRoot { [0x70; 32] } else { trader_tree.root() };
    let precommit = TraderPrecommitBody::new(
        G,
        t.device,
        P_POS,
        ParentClaimRef::SingleRoot { claim_ref: PARENT_CLAIM_REF },
        e,
        legs,
        realize,
        void_root,
        set,
        SIG_ALG,
        &t.pk,
    )
    .map_err(why("P"))?;

    // The evidence.
    let mut vault_leaves = BTreeMap::new();
    for (j, v) in vaults.iter().enumerate() {
        for (a, b) in &v.objects {
            objects.insert(*a, b.clone());
        }
        if !(m == Mut::MissingState && j == 0) {
            vault_leaves.insert((v.id, derive::vault_state_key(&v.id)), VaultLeafPre::State(v.state.clone()));
        }
        vault_leaves.insert((v.id, derive::relationship_key(&G, &t.device, &v.id)), VaultLeafPre::Absent);
    }
    let evidence = Evidence { objects, vault_leaves, setups, token_policies, setup_lineages: lineages };
    Ok(Built { precommit, preimage, evidence, fold })
}

/// A byte writer, big-endian.
#[derive(Default)]
struct W(Vec<u8>);

impl W {
    fn d(&mut self, x: &D32) {
        self.0.extend_from_slice(x);
    }
    fn u64(&mut self, x: u64) {
        self.0.extend_from_slice(&x.to_be_bytes());
    }
    fn u32(&mut self, x: usize) {
        self.0.extend_from_slice(&(x as u32).to_be_bytes());
    }
    fn b(&mut self, x: u8) {
        self.0.push(x);
    }
}

/// The operation's values, as `{row}_in` lays them out.
fn input(b: &Built) -> Result<Vec<u8>, String> {
    let (p, pe) = (&b.precommit, &b.preimage);
    let mut w = W::default();
    w.d(p.genesis());
    w.d(p.device_id());
    w.u64(p.position());
    w.d(p.void_root());
    w.d(p.storage_set_id());
    w.d(p.realize_root());
    w.u32(p.legs().len());
    for l in p.legs() {
        w.d(&l.vault_id);
        w.d(&l.parent_root);
        w.d(&l.setup_ref);
    }
    match pe.settlement() {
        SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_core, dlv_cores, .. } => {
            w.b(0);
            w.d(token_in);
            w.u64(*amount_in);
            w.d(token_out);
            w.u64(*exact_out);
            w.u32(hops.len());
            for h in hops {
                for x in [&h.vault_id, &h.parent_root, &h.setup_ref, &h.token_in] {
                    w.d(x);
                }
                w.u64(h.amount_in);
                w.d(&h.token_out);
                w.u64(h.amount_out);
            }
            w.d(trader_core);
            w.u32(dlv_cores.len());
            for c in dlv_cores {
                w.d(c);
            }
        }
        SettlementBody::Close { vault_id, parent_root, setup_ref, owner_authority, reserve_a, reserve_b, trader_core, dlv_core, .. } => {
            w.b(1);
            w.d(vault_id);
            w.d(parent_root);
            w.d(setup_ref);
            w.b(u8::from(owner_authority.is_activated()));
            w.u64(*reserve_a);
            w.u64(*reserve_b);
            w.d(trader_core);
            w.d(dlv_core);
        }
        SettlementBody::Release { vault_id, parent_root, setup_ref, verdict_cell, outcome, amount, trader_core, dlv_core, .. } => {
            w.b(2);
            w.d(vault_id);
            w.d(parent_root);
            w.d(setup_ref);
            w.d(verdict_cell);
            w.u32(outcome.len());
            w.0.extend_from_slice(outcome);
            w.u64(*amount);
            w.d(trader_core);
            w.d(dlv_core);
        }
    }
    let tc = pe.trader_core();
    w.d(tc.genesis());
    w.d(tc.device_id());
    w.u64(tc.position());
    w.d(tc.pre_root());
    write_entries(&mut w, tc.entries());
    w.d(&derive::trader_core_digest(&tc.encode().map_err(why("T°"))?));
    match b.fold {
        Some(r) => {
            w.b(1);
            w.d(&r);
        }
        None => w.b(0),
    }
    w.u32(pe.dlv_cores().len());
    for c in pe.dlv_cores() {
        w.d(c.vault_id());
        w.d(c.pre_root());
        w.d(c.trader_genesis());
        w.d(c.trader_device_id());
        w.d(c.relationship_base());
        w.d(&derive::dlv_core_digest(&c.encode().map_err(why("V°"))?));
    }
    let named = dsm::sofi::validation::named_pre_balances(pe);
    w.u32(named.len());
    for a in &named {
        w.d(a);
    }
    Ok(w.0)
}

fn write_entries(w: &mut W, entries: &[CoreEntry]) {
    w.u32(entries.len());
    for e in entries {
        match e {
            CoreEntry::Mutation { key, pre, post, .. } => {
                w.b(0);
                w.d(key);
                w.d(pre);
                w.d(post);
            }
            CoreEntry::Read { key, value, .. } => {
                w.b(1);
                w.d(key);
                w.d(value);
            }
            CoreEntry::Relationship { genesis, device_id, vault_id, base, .. } => {
                w.b(2);
                w.d(genesis);
                w.d(device_id);
                w.d(vault_id);
                w.d(base);
            }
        }
    }
}

/// `Invalid`'s discriminant (its declaration order), by the variant's name.
fn invalid_code(name: &str) -> Result<u8, String> {
    const NAMES: [&str; 47] = [
        "PreimageTooLarge", "ExternalCommitmentMismatch", "LegsDoNotMatchPrecommit", "CoreIdentityMismatch",
        "VoidRootIsNotThePreRoot", "ParentReferenceNotInClosure", "RealizeRootIsNotTheFold", "CoreDoesNotFold",
        "WriteSetNotExact", "LeafPreValueMismatch", "LeafPostValueMismatch", "PriceIsNotTheConstantProduct",
        "RouteDoesNotChain", "SplitDoesNotSum", "TokenIsNotInTheVaultPair", "NetworkScopeMismatch",
        "PolicyDoesNotDecode", "CloseDoesNotRetireExactly", "NotTheVaultOwner", "VaultIdIsNotTheOwnersDerivation",
        "VaultIsNotActive", "OwnerAuthorityNotActivated", "TooManyLegs", "CheckedArithmetic",
        "RelationshipBaseMismatch", "VaultLeafIsNotItsClass", "SettlementCoreReferenceMismatch",
        "RelationshipIdentityMismatch", "SetupNotThisTrader", "SetupNotThisVault", "SetupSignature",
        "SetupClaimRefIsNotTheAcceptedClaim", "SetupLineageIsInvalid", "TokenPolicyDoesNotParse", "TokenNotTransferable",
        "TraderPreBalanceSetNotExact", "TraderPreBalanceDoesNotDecode", "TraderPreBalanceNotThisTrader",
        "TermsAreNotAMarket", "TermsAreNotEscrow", "EscrowTermsDoNotDecode", "VerdictCellIsNotTheTerms",
        "OutcomeHasNoBranch", "NotTheBranchRecipient", "ReleaseIsNotTheWholeAmount", "FulfillmentNamesAnotherPrecommit",
        "NoAttemptForLeg",
    ];
    NAMES.iter().position(|n| *n == name).map(|i| i as u8).ok_or_else(|| format!("no Invalid named {name}"))
}

fn variant(dbg: &str) -> &str {
    dbg.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or(dbg)
}

/// Core's `check_vault_write_set(core, post, pre)`, as the write set fact states it.
fn write_set_code(core: &DlvCore, post: &VaultStateLeaf, pre: &VaultStateLeaf) -> Result<u8, String> {
    let entries = core.entries();
    if entries.len() != 2 {
        return invalid_code("WriteSetNotExact");
    }
    let state_key = derive::vault_state_key(core.vault_id());
    let (mut saw_state, mut saw_rel) = (false, false);
    for e in entries {
        match e {
            CoreEntry::Mutation { key, pre: p, post: q, .. } if *key == state_key => {
                if *p != derive::vault_state_leaf_value(pre).map_err(why("V"))? {
                    return invalid_code("LeafPreValueMismatch");
                }
                if *q != derive::vault_state_leaf_value(post).map_err(why("V'"))? {
                    return invalid_code("LeafPostValueMismatch");
                }
                saw_state = true;
            }
            CoreEntry::Relationship { genesis, device_id, vault_id, .. } if vault_id == core.vault_id() => {
                if genesis != core.trader_genesis() || device_id != core.trader_device_id() {
                    return invalid_code("RelationshipIdentityMismatch");
                }
                saw_rel = true;
            }
            _ => return invalid_code("WriteSetNotExact"),
        }
    }
    if saw_state && saw_rel {
        Ok(0)
    } else {
        invalid_code("WriteSetNotExact")
    }
}

/// Core's `dlv_fold_entries` then `fold_core`, as the fold fact states it: 0, an Invalid's code, or 255 for a vault
/// leaf the evidence does not hold.
fn fold_code(core: &DlvCore, e: &D32, ev: &Evidence) -> Result<u8, String> {
    let mut out = vec![];
    for entry in core.entries() {
        let key = entry.key();
        let (pre, post) = match entry {
            CoreEntry::Mutation { pre, post, .. } => (absent_or(pre), absent_or(post)),
            CoreEntry::Read { value, .. } => (absent_or(value), absent_or(value)),
            CoreEntry::Relationship { genesis, device_id, base, .. } => {
                if genesis != core.trader_genesis() || device_id != core.trader_device_id() {
                    return invalid_code("RelationshipIdentityMismatch");
                }
                if base != core.relationship_base() {
                    return invalid_code("RelationshipBaseMismatch");
                }
                let pre = match ev.vault_leaves.get(&(*core.vault_id(), key)) {
                    None => return Ok(255),
                    Some(VaultLeafPre::Absent) => None,
                    Some(VaultLeafPre::Relationship(r)) => {
                        if r.leaf != *base {
                            return invalid_code("RelationshipBaseMismatch");
                        }
                        if r.trader_genesis != *core.trader_genesis() || r.trader_device_id != *core.trader_device_id() {
                            return invalid_code("RelationshipIdentityMismatch");
                        }
                        Some(derive::vault_relationship_leaf_value(r))
                    }
                    Some(VaultLeafPre::State(_)) => return invalid_code("LeafPreValueMismatch"),
                };
                let next = derive::relationship_leaf_next(base, e);
                let post = derive::vault_relationship_leaf_value(&VaultRelationshipLeaf {
                    trader_genesis: *core.trader_genesis(),
                    trader_device_id: *core.trader_device_id(),
                    leaf: next,
                });
                (pre, Some(post))
            }
        };
        let path: [D32; 256] = entry.path().try_into().map_err(|_| "a path".to_string())?;
        out.push(FoldEntry { key, pre, post, path: Box::new(path) });
    }
    match dsm::sofi::smt::verify_batch(core.pre_root(), &out) {
        Ok(_) => Ok(0),
        Err(_) => invalid_code("CoreDoesNotFold"),
    }
}

fn absent_or(v: &D32) -> Option<D32> {
    (*v != ABSENT_LEAF).then_some(*v)
}

/// The evidence's facts, as `{row}_ev` lays them out.
fn facts(b: &Built) -> Result<Vec<u8>, String> {
    let (pe, ev) = (&b.preimage, &b.evidence);
    let e = *b.precommit.external_commitment();
    let mut vaults: Vec<D32> = pe.dlv_cores().iter().map(|c| *c.vault_id()).collect();
    if let SettlementBody::Close { vault_id, .. } | SettlementBody::Release { vault_id, .. } = pe.settlement() {
        if !vaults.contains(vault_id) {
            vaults.push(*vault_id);
        }
    }
    let state_of = |v: &D32| ev.vault_leaves.get(&(*v, derive::vault_state_key(v)));
    let mut w = W::default();
    let held: Vec<&D32> = vaults.iter().filter(|v| state_of(v).is_some()).collect();
    w.u32(held.len());
    for v in &held {
        w.d(v);
        match state_of(v) {
            Some(VaultLeafPre::State(s)) => {
                w.b(0);
                w.d(&s.owner_genesis);
                w.d(&s.owner_device_id);
                w.u64(s.create_position);
                w.d(&s.market_policy);
                w.d(&s.fee_policy);
                w.d(&s.release_policy);
                w.d(&s.storage_set_id);
                w.u64(s.generation);
                w.u64(s.reserve_a);
                w.u64(s.reserve_b);
                w.0.extend_from_slice(&s.status.to_be_bytes());
            }
            _ => w.b(1),
        }
    }
    // Terms, for each held state.
    let mut terms = W::default();
    let mut tokens: BTreeMap<D32, u8> = BTreeMap::new();
    let mut nterms = 0;
    let outcome: Option<&[u8]> = match pe.settlement() {
        SettlementBody::Release { outcome, .. } => Some(outcome),
        _ => None,
    };
    for v in &held {
        let Some(VaultLeafPre::State(s)) = state_of(v) else { continue };
        let resolved = VaultTerms::resolve(ev, s);
        let toks: Vec<D32> = match &resolved {
            Ok(t) => t.tokens(),
            Err(_) => vec![],
        };
        match resolved {
            Ok(VaultTerms::Market(p)) => {
                terms.d(v);
                terms.b(0);
                terms.d(p.market.token_a());
                terms.d(p.market.token_b());
                terms.0.extend_from_slice(&p.fee.fee_bps().to_be_bytes());
            }
            Ok(VaultTerms::Escrow(t)) => {
                terms.d(v);
                terms.b(1);
                terms.d(t.token());
                terms.d(&verdict_cell_of(&t));
                let r = dsm::sofi::wire::EscrowKind::Signed(t.clone());
                let rec = outcome.and_then(|o| r.recipient(o).map(|(g, d)| (*g, *d)));
                terms.b(u8::from(rec.is_some()));
                let (g, d) = rec.unwrap_or(([0; 32], [0; 32]));
                terms.d(&g);
                terms.d(&d);
            }
            Ok(VaultTerms::Computed(_)) => return Err("computed terms are piece 1c's".into()),
            Err(Refusal::Invalid(dsm::sofi::validation::Invalid::PolicyDoesNotDecode { class })) => {
                terms.d(v);
                terms.b(2);
                terms.0.extend_from_slice(&class.to_be_bytes());
            }
            Err(Refusal::Invalid(dsm::sofi::validation::Invalid::EscrowTermsDoNotDecode(_))) => {
                terms.d(v);
                terms.b(3);
            }
            Err(Refusal::Invalid(other)) => return Err(format!("terms refused as {other:?}")),
            Err(Refusal::Incomplete(_)) => continue,
        }
        nterms += 1;
        for c in toks {
            let code = if dsm::core::token::builtin_token_id_for_policy_commit(&c).is_some() {
                0
            } else if let Some(bytes) = ev.token_policies.get(&c) {
                if domain_hash_bytes(TAG_DSM_POLICY, bytes) != c {
                    continue;
                }
                match dsm::economic::token_policy::parse_token_policy(bytes) {
                    Err(_) => 1,
                    Ok(pol) => u8::from(dsm::economic::issuance::check_market_leg_permitted(&pol).is_err()) * 2,
                }
            } else {
                continue;
            };
            tokens.insert(c, code);
        }
    }
    w.u32(nterms);
    w.0.extend_from_slice(&terms.0);
    w.u32(tokens.len());
    for (c, code) in &tokens {
        w.d(c);
        w.b(*code);
    }
    // Pre-balances.
    let named = dsm::sofi::validation::named_pre_balances(pe);
    let mut pbs = W::default();
    let mut npb = 0;
    for a in &named {
        let Some(bytes) = ev.objects.get(a) else { continue };
        if derive::closure_content_address(class::SOFI_TRADER_PRE_BALANCE, bytes) != Some(*a) {
            continue;
        }
        pbs.d(a);
        match TraderPreBalance::decode(bytes) {
            Ok(pb) => {
                pbs.b(0);
                pbs.d(pb.trader_genesis());
                pbs.d(pb.trader_device_id());
                pbs.d(pb.policy_commit());
                pbs.u64(pb.amount());
            }
            Err(_) => pbs.b(1),
        }
        npb += 1;
    }
    w.u32(npb);
    w.0.extend_from_slice(&pbs.0);
    // Write sets and folds, per core.
    let mut ws = W::default();
    let mut nws = 0;
    for c in pe.dlv_cores() {
        let Some(VaultLeafPre::State(s)) = state_of(c.vault_id()) else { continue };
        let post = match pe.settlement() {
            SettlementBody::Swap { hops, .. } => {
                let Some((i, hop)) = hops.iter().enumerate().find(|(_, h)| h.vault_id == *c.vault_id()) else { continue };
                let Ok(VaultTerms::Market(p)) = VaultTerms::resolve(ev, s) else { continue };
                dsm::sofi::validation::swap_vault_post(s, &p, hop, i)
            }
            _ => dsm::sofi::validation::retire_vault_post(s),
        };
        // The vault side: swap_vault_post's (or retire_vault_post's) refusal, else check_vault_write_set's.
        let post = match post {
            Ok(post) => post,
            Err(Refusal::Invalid(x)) => {
                ws.d(c.vault_id());
                ws.u64(0);
                ws.u64(0);
                ws.u64(0);
                ws.0.extend_from_slice(&0u16.to_be_bytes());
                ws.b(invalid_code(variant(&format!("{x:?}")))?);
                nws += 1;
                continue;
            }
            Err(Refusal::Incomplete(_)) => continue,
        };
        ws.d(c.vault_id());
        ws.u64(post.generation);
        ws.u64(post.reserve_a);
        ws.u64(post.reserve_b);
        ws.0.extend_from_slice(&post.status.to_be_bytes());
        ws.b(write_set_code(c, &post, s)?);
        nws += 1;
    }
    w.u32(nws);
    w.0.extend_from_slice(&ws.0);
    w.u32(pe.dlv_cores().len());
    for c in pe.dlv_cores() {
        w.d(c.vault_id());
        w.b(fold_code(c, &e, ev)?);
    }
    Ok(w.0)
}

fn verdict(b: &Built) -> String {
    match validate(&b.precommit, &b.preimage, &b.evidence) {
        Ok(()) => "valid".to_string(),
        Err(Refusal::Invalid(i)) => format!("invalid: {}", variant(&format!("{i:?}"))),
        Err(Refusal::Incomplete(m)) => format!("incomplete: {}", variant(&format!("{m:?}"))),
    }
}

/// Every row: its name, shape, change and the verdict Core must give it.
const ROWS: &[(&str, Shape, Mut, &str)] = &[
    ("v_swap1", Shape::Swap1, Mut::None, "valid"),
    ("v_swap1_out_present", Shape::Swap1, Mut::OutPresent, "valid"),
    ("v_swap1_drain", Shape::Swap1, Mut::Drain, "valid"),
    ("v_chain2", Shape::Chain2, Mut::None, "valid"),
    ("v_split2", Shape::Split2, Mut::None, "valid"),
    ("v_close", Shape::Close, Mut::None, "valid"),
    ("v_close_present", Shape::Close, Mut::ClosePresent, "valid"),
    ("v_release", Shape::Release, Mut::None, "valid"),
    ("i_too_many_legs", Shape::Chain3, Mut::None, "invalid: TooManyLegs"),
    ("i_authority", Shape::Close, Mut::Authority, "invalid: OwnerAuthorityNotActivated"),
    ("i_core_position", Shape::Swap1, Mut::CorePosition, "invalid: CoreIdentityMismatch"),
    ("i_void_root", Shape::Swap1, Mut::VoidRoot, "invalid: VoidRootIsNotThePreRoot"),
    ("i_trader_ref", Shape::Swap1, Mut::TraderRef, "invalid: SettlementCoreReferenceMismatch"),
    ("i_core_ref", Shape::Chain2, Mut::CoreRef, "invalid: SettlementCoreReferenceMismatch"),
    ("i_nontransferable", Shape::Chain2, Mut::NonTransferable, "invalid: TokenNotTransferable"),
    ("i_exact_out", Shape::Chain2, Mut::ExactOut, "invalid: RouteDoesNotChain"),
    ("i_split_sum", Shape::Split2, Mut::SplitSum, "invalid: SplitDoesNotSum"),
    ("i_leg_parent", Shape::Chain2, Mut::LegParent, "invalid: LegsDoNotMatchPrecommit"),
    ("i_price", Shape::Swap1, Mut::Price, "invalid: PriceIsNotTheConstantProduct"),
    ("i_retired", Shape::Swap1, Mut::Retired, "invalid: VaultIsNotActive"),
    ("i_scope", Shape::Swap1, Mut::Scope, "invalid: NetworkScopeMismatch"),
    ("i_ws_post", Shape::Swap1, Mut::WsPost, "invalid: LeafPostValueMismatch"),
    ("i_rel_base", Shape::Swap1, Mut::RelBase, "invalid: RelationshipBaseMismatch"),
    ("i_pb_amount", Shape::Swap1, Mut::PbAmount, "invalid: LeafPreValueMismatch"),
    ("i_pb_missing", Shape::Swap1, Mut::PbMissing, "invalid: TraderPreBalanceSetNotExact"),
    ("i_pb_trader", Shape::Swap1, Mut::PbTrader, "invalid: TraderPreBalanceNotThisTrader"),
    ("i_trader_post", Shape::Swap1, Mut::TraderPost, "invalid: LeafPostValueMismatch"),
    ("i_realize", Shape::Swap1, Mut::Realize, "invalid: RealizeRootIsNotTheFold"),
    ("i_close_owner", Shape::Close, Mut::CloseOwner, "invalid: NotTheVaultOwner"),
    ("i_close_reserves", Shape::Close, Mut::CloseReserves, "invalid: CloseDoesNotRetireExactly"),
    ("i_close_escrow", Shape::Close, Mut::CloseEscrow, "invalid: TermsAreNotAMarket"),
    ("i_rel_outcome", Shape::Release, Mut::RelOutcome, "invalid: OutcomeHasNoBranch"),
    ("i_rel_recipient", Shape::Release, Mut::RelRecipient, "invalid: NotTheBranchRecipient"),
    ("i_rel_cell", Shape::Release, Mut::RelCell, "invalid: VerdictCellIsNotTheTerms"),
    ("i_rel_amount", Shape::Release, Mut::RelAmount, "invalid: ReleaseIsNotTheWholeAmount"),
    ("i_rel_market", Shape::Release, Mut::RelMarket, "invalid: TermsAreNotEscrow"),
    ("r_missing_state", Shape::Swap1, Mut::MissingState, "incomplete: VaultLeaf"),
    ("r_missing_pb", Shape::Swap1, Mut::MissingPb, "incomplete: TraderPreBalance"),
];

#[test]
fn sofi_validation_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0x31)?;
    let other = trader(0x32)?;
    let mut out = vec![];
    let names: Vec<&str> = ROWS.iter().map(|r| r.0).collect();
    put(&mut out, "rows", names.join(",").as_bytes());
    let mut wrong = vec![];
    for (name, shape, m, want) in ROWS {
        let b = build(&t, &other, *shape, *m)?;
        let got = verdict(&b);
        if got != *want {
            wrong.push(format!("{name}: Core gives {got}, the row wants {want}"));
        }
        put(&mut out, &format!("{name}_in"), &input(&b)?);
        put(&mut out, &format!("{name}_ev"), &facts(&b)?);
        put(&mut out, &format!("{name}_verdict"), got.as_bytes());
    }
    if !wrong.is_empty() {
        return Err(wrong.join("\n"));
    }
    kept_vector("sofi_val.bin", &out)
}

// ── piece 5: the vault side (`vectors/sofi_ws.bin`) ─────────────────────────────────────────────────────────────
//
// `rows` once, then for each row `{row}_ws` (the vault side's inputs and Core's side, one record for each DLV core
// whose side Core computes: its vault's state is held and decodes, and in a swap the core's vault is a hop's and its
// terms are a market) and `{row}_verdict` (Core's `validate`). A record, big-endian: B's branch (one byte: 0 swap,
// 1 close, 2 release); a byte 1 and the hop (u32 index, vault, parent, setup, token in, amount in, token out, amount
// out) for a swap, else a byte 0; the core (u32 index, vault, pre-root, G, DevID, relationship base, c_V) and its
// entries (as `{row}_in`'s T° entries); the vault's state (as `{row}_ev`'s); a byte 1 and the market (token a,
// token b, fee u32) for a swap, else a byte 0; the side's code: 0, or the first Invalid's discriminant of
// `swap_vault_post` (or `retire_vault_post`) then of `check_vault_write_set` over the post state.

/// The vault side's records of a row.
fn ws_records(b: &Built) -> Result<Vec<u8>, String> {
    let (pe, ev) = (&b.preimage, &b.evidence);
    let (branch, hops) = match pe.settlement() {
        SettlementBody::Swap { hops, .. } => (0u8, Some(hops)),
        SettlementBody::Close { .. } => (1, None),
        SettlementBody::Release { .. } => (2, None),
    };
    let mut w = W::default();
    let mut n = 0;
    for (j, c) in pe.dlv_cores().iter().enumerate() {
        let Some(VaultLeafPre::State(s)) = ev.vault_leaves.get(&(*c.vault_id(), derive::vault_state_key(c.vault_id()))) else { continue };
        let mut r = W::default();
        r.b(branch);
        let post = match hops {
            Some(hops) => {
                let Some((i, hop)) = hops.iter().enumerate().find(|(_, h)| h.vault_id == *c.vault_id()) else { continue };
                let Ok(VaultTerms::Market(p)) = VaultTerms::resolve(ev, s) else { continue };
                r.b(1);
                r.u32(i);
                for x in [&hop.vault_id, &hop.parent_root, &hop.setup_ref, &hop.token_in] {
                    r.d(x);
                }
                r.u64(hop.amount_in);
                r.d(&hop.token_out);
                r.u64(hop.amount_out);
                (dsm::sofi::validation::swap_vault_post(s, &p, hop, i), Some(p))
            }
            None => {
                r.b(0);
                (dsm::sofi::validation::retire_vault_post(s), None)
            }
        };
        r.u32(j);
        for x in [c.vault_id(), c.pre_root(), c.trader_genesis(), c.trader_device_id(), c.relationship_base()] {
            r.d(x);
        }
        r.d(&derive::dlv_core_digest(&c.encode().map_err(why("V°"))?));
        write_entries(&mut r, c.entries());
        r.d(&s.owner_genesis);
        r.d(&s.owner_device_id);
        r.u64(s.create_position);
        for x in [&s.market_policy, &s.fee_policy, &s.release_policy, &s.storage_set_id] {
            r.d(x);
        }
        r.u64(s.generation);
        r.u64(s.reserve_a);
        r.u64(s.reserve_b);
        r.0.extend_from_slice(&s.status.to_be_bytes());
        match &post.1 {
            Some(p) => {
                r.b(1);
                r.d(p.market.token_a());
                r.d(p.market.token_b());
                r.0.extend_from_slice(&p.fee.fee_bps().to_be_bytes());
            }
            None => r.b(0),
        }
        let code = match post.0 {
            Ok(post) => write_set_code(c, &post, s)?,
            Err(Refusal::Invalid(x)) => invalid_code(variant(&format!("{x:?}")))?,
            Err(Refusal::Incomplete(m)) => return Err(format!("a side incomplete ({m:?})")),
        };
        r.b(code);
        w.0.extend_from_slice(&r.0);
        n += 1;
    }
    let mut out = W::default();
    out.u32(n);
    out.0.extend_from_slice(&w.0);
    Ok(out.0)
}

/// The vault side's own rows: each changes the first vault's side (or a chain's second hop) from the honest
/// operation, and Core's `validate` gives the side's reason first.
const WS_ROWS: &[(&str, Shape, Mut, &str)] = &[
    ("w_in_is_b", Shape::Swap1, Mut::InIsB, "valid"),
    ("w_pair", Shape::Swap1, Mut::Pair, "invalid: TokenIsNotInTheVaultPair"),
    ("w_pair_same", Shape::Chain2, Mut::PairSame, "invalid: TokenIsNotInTheVaultPair"),
    ("w_price_zero_out", Shape::Swap1, Mut::PriceZeroOut, "invalid: PriceIsNotTheConstantProduct"),
    ("w_price_overflow", Shape::Swap1, Mut::PriceOverflow, "invalid: PriceIsNotTheConstantProduct"),
    ("w_reserve_zero", Shape::Swap1, Mut::ReserveZero, "invalid: PriceIsNotTheConstantProduct"),
    ("w_amount_in_zero", Shape::Swap1, Mut::AmountInZero, "invalid: PriceIsNotTheConstantProduct"),
    ("w_reserve_in_overflow", Shape::Swap1, Mut::ReserveInOverflow, "invalid: CheckedArithmetic"),
    ("w_gen_max", Shape::Swap1, Mut::GenMax, "invalid: CheckedArithmetic"),
    ("w_pre", Shape::Swap1, Mut::WsPre, "invalid: LeafPreValueMismatch"),
    ("w_extra", Shape::Swap1, Mut::WsExtra, "invalid: WriteSetNotExact"),
    ("w_one", Shape::Swap1, Mut::WsOne, "invalid: WriteSetNotExact"),
    ("w_read", Shape::Swap1, Mut::WsRead, "invalid: WriteSetNotExact"),
    ("w_other_rel", Shape::Swap1, Mut::WsOtherRel, "invalid: WriteSetNotExact"),
    ("w_other_key", Shape::Swap1, Mut::WsOtherKey, "invalid: WriteSetNotExact"),
    ("w_rel_id", Shape::Swap1, Mut::RelId, "invalid: RelationshipIdentityMismatch"),
    ("w_chain2_post", Shape::Chain2, Mut::WsPost, "invalid: LeafPostValueMismatch"),
    ("w_split2_pre", Shape::Split2, Mut::WsPre, "invalid: LeafPreValueMismatch"),
    ("w_close_gen_max", Shape::Close, Mut::GenMax, "invalid: CheckedArithmetic"),
    ("w_close_pre", Shape::Close, Mut::WsPre, "invalid: LeafPreValueMismatch"),
    ("w_close_post", Shape::Close, Mut::WsPost, "invalid: LeafPostValueMismatch"),
    ("w_close_extra", Shape::Close, Mut::WsExtra, "invalid: WriteSetNotExact"),
    ("w_release_post", Shape::Release, Mut::WsPost, "invalid: LeafPostValueMismatch"),
    ("w_release_rel_id", Shape::Release, Mut::RelId, "invalid: RelationshipIdentityMismatch"),
];

#[test]
fn sofi_vault_sides_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0x31)?;
    let other = trader(0x32)?;
    let mut out = vec![];
    let all: Vec<&(&str, Shape, Mut, &str)> = ROWS.iter().chain(WS_ROWS).collect();
    let names: Vec<&str> = all.iter().map(|r| r.0).collect();
    put(&mut out, "rows", names.join(",").as_bytes());
    let mut wrong = vec![];
    for (name, shape, m, want) in all {
        let b = build(&t, &other, *shape, *m)?;
        let got = verdict(&b);
        if got != *want {
            wrong.push(format!("{name}: Core gives {got}, the row wants {want}"));
        }
        put(&mut out, &format!("{name}_ws"), &ws_records(&b)?);
        put(&mut out, &format!("{name}_verdict"), got.as_bytes());
    }
    if !wrong.is_empty() {
        return Err(wrong.join("\n"));
    }
    kept_vector("sofi_ws.bin", &out)
}
