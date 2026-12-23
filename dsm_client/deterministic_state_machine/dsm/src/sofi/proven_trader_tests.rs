// SPDX-License-Identifier: Apache-2.0

//! A trader whose register is proven, for the tests that carry a trade's
//! proof. A trade's proof extends its trader's own (`sofi::vault_proof`), so a
//! trader made of constants has none. This one is a device: its identity from
//! a wallet seed, its steps built by the producers a device uses, each proven
//! over the one before it.
//!
//! - 1: it claims the faucet;
//! - 2 to 5: it creates the tokens its vaults trade;
//! - 6, 7, 8: it creates the three vaults a fixture route can walk, funding
//!   them with all it holds of every token but the first;
//! - 9, 10, 11: its setups with them.
//!
//! [`swap_fixture_n`] is then its swap at 12, `P` at [`POSITION`].

use std::collections::BTreeMap;
use std::sync::OnceLock;

use econ_aggregation::{
    aggregate_economic_work, AggregateProof, EconomicClaims, EconomicStepKind, EconomicTransition,
    EconomicWork,
};
use econ_isa::Prover as _;
use econ_prover::StableProver;
use econ_vault_step::econ::{self, StepInputs};
use econ_vault_step::econ_final_program::Owed;
use econ_vault_step::history::{Entry, Fixed};
use prost::Message as _;

use super::derive;
use super::validation::fixtures as constants;
use super::validation::fixtures::{Fixture, AMOUNT_IN, FEE_BPS, RESERVE_A, RESERVE_B};
use super::validation::{Evidence, SetupLineage, VaultLeafPre};
use super::resolve::ExerciseObjects;
use super::vault_proof::{
    check_records, GenesisVault, LegParent, LegRecords, ProvenVaultHead, ProveRefused,
    TraderParent, TraderSide,
};
use super::wire::{
    CoreEntry, DlvCore, ParentClaimRef, PreEClosureIndex, PrecommitLeg, SettlementBody,
    SettlementPreimage, SofiSetupBody, SwapHop, TraderCore, TraderFulfillmentBody,
    TraderPreBalance, TraderPrecommitBody, TraderRelationshipLeaf, ValidationRef, VaultCreation,
    VaultGenesisPreimage, VaultRelationshipLeaf, VaultStateLeaf, VAULT_STATUS_ACTIVE,
};
use crate::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F as ALG;
use crate::ccb::{
    class, delegation_genesis_sentinel, role, transition_genesis_sentinel,
    DeviceTreeRootTransition, GenesisParamsV3, RootProgressionDelegation,
};
use crate::common::device_tree::DeviceTree;
use crate::common::domain_tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ;
use crate::core::identity::directory::{
    DirectoryEntry, DirectoryEntryBody, FIRST_INBOX_LOCK_LEN, KYBER_PUBLIC_KEY_LEN,
};
use crate::core::identity::genesis_v2::{derive_atta, genesis_authority_policy_hash};
use crate::core::identity::genesis_v3::derive_genesis_v3_self_attested;
use crate::crypto::sphincs::sphincs_sign;
use crate::economic::admission::{dsm_economic_operation_id, dsm_operation_digest};
use crate::economic::authority_evidence::authority_evidence_addr;
use crate::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest, EconomicRootClaimBody};
use crate::economic::claim_envelope::sign_economic_root_claim;
use crate::economic::keys::balance_key;
use crate::economic::lineage::{activation_parent, AcceptedClaim, AdmittedEconomicPosition};
use crate::economic::native_reserve::{
    release_evidence_addr, sign_release, NativeReserveReleaseBody, NativeReserveState,
    ReleaseSource, ERA_FAUCET_PAYOUT,
};
use crate::economic::payer_carry::carry_record;
use crate::economic::register::resolve_root_register_profile;
use crate::economic::state::EconomicLeafState;
use crate::economic::successor_evidence::{sign_dsm_successor_evidence, successor_evidence_addr};
use crate::economic::tree::{empty_economic_root, EconomicSmt, ABSENT_LEAF};
use crate::economic::witness::EconomicTransitionWitness;
use crate::economic::write_set::{build_write_set, CreditSourceFacts, EconomicPreState};
use crate::storage_cell::entry_digest;
use crate::storage_object::immutable_inner;
use crate::types::device_state::relationship_chain_tip_v2;
use crate::types::operations::Operation;
use crate::types::proto;
use crate::types::token_types::Balance;

type D32 = [u8; 32];
type Proven = (EconomicClaims, AggregateProof);

const NETWORK: &[u8] = b"dsm-testnet";
const SEED: u8 = 0xD7;
/// What the trader holds of its first token once its vaults are funded.
const SUPPLY: u64 = 1_000_000_000;
/// The vaults the trader has a setup with: as many as a fixture route walks.
const VAULTS: usize = 3;

/// `P`'s position: the register's last proven one.
pub(crate) const POSITION: u64 = 11;

/// The trader: its identity and what its register holds at [`POSITION`].
pub(crate) struct Trader {
    pub(crate) genesis: D32,
    pub(crate) device_id: D32,
    pub(crate) att_a: D32,
    pub(crate) pk: Vec<u8>,
    pub(crate) sk: Vec<u8>,
    entry: Vec<u8>,
    authority: Vec<u8>,
    authority_position: D32,
    tree: EconomicSmt,
    balances: BTreeMap<D32, u64>,
    position: u64,
    root: D32,
    /// The claim at `position`; none at the activation root.
    claim: Option<Vec<u8>>,
    carry: Option<Proven>,
    history: Fixed,
    tokens: Vec<(D32, Vec<u8>)>,
    vaults: Vec<Created>,
    setups: Vec<Setup>,
}

/// A vault the trader created: its state at generation zero, and the carry of
/// its creation as it is published.
struct Created {
    vault_id: D32,
    state: VaultStateLeaf,
    carry: Vec<u8>,
    /// The creation's digest (`econ_vault_step::econ_origin`).
    digest: D32,
}

/// One setup of the trader's: with which vault, from which position.
struct Setup {
    vault_id: D32,
    body: SofiSetupBody,
    base: D32,
    /// The claim the trader's register holds at the setup's position.
    accepted: AcceptedClaim,
}

/// What a step of the trader's register is, with what its proof reads beside
/// the step's own objects.
enum What<'a> {
    /// The faucet's payout under `release`, drawn on the reserve's proof.
    Faucet {
        release: &'a [u8],
        reserve: Box<Proven>,
    },
    /// The creation of the token of `policy`.
    Creation { policy: &'a [u8] },
    /// A setup, or the creation of a vault.
    Sofi,
}

/// Token `i`'s supply: what the vaults trading it are funded with, and
/// [`SUPPLY`] more of the first.
fn supply_of(i: usize) -> u64 {
    match i {
        0 => SUPPLY + RESERVE_A,
        last if last == VAULTS => RESERVE_B,
        _ => RESERVE_B + RESERVE_A,
    }
}

/// The register set of the network every step names.
pub(crate) fn storage_set_id() -> D32 {
    resolve_root_register_profile(NETWORK)
        .expect("the network's register")
        .storage_set_id
}

/// The trader, its register proven to [`POSITION`]. Made once a process.
pub(crate) fn trader() -> &'static Trader {
    static TRADER: OnceLock<Trader> = OnceLock::new();
    TRADER.get_or_init(|| {
        StableProver::init();
        let mut t = Trader::from_seed(SEED);
        t.claims_the_faucet();
        for i in 0..=VAULTS {
            t.creates_its_token(i);
        }
        for j in 0..VAULTS {
            t.creates_its_vault(j);
        }
        for j in 0..VAULTS {
            t.sets_up(j);
        }
        assert_eq!(t.position, POSITION);
        t
    })
}

impl Trader {
    /// The device of the wallet seed `[seed; 64]`: one delegation, one
    /// transition, alone in its tree, its directory entry carrying both.
    fn from_seed(seed: u8) -> Self {
        let wallet_seed = [seed; 64];
        let genesis = derive_genesis_v3_self_attested(
            &wallet_seed,
            NETWORK,
            0,
            0,
            3,
            &genesis_authority_policy_hash(),
        )
        .expect("a genesis");
        let params =
            GenesisParamsV3::new(genesis.genesis_nonce, NETWORK, 3, ALG, &genesis.grk_public)
                .expect("genesis params");
        let object = |ccb: Vec<u8>, sk: &[u8], digest: D32| proto::SignedAuthorityObjectV1 {
            ccb,
            signature: sphincs_sign(sk, &digest).expect("an authority signature"),
        };
        let delegation = RootProgressionDelegation {
            genesis_id: genesis.g,
            role: role::DEVICE_TREE_ROOT_PROGRESSION,
            role_version: role::BETA_ROLE_VERSION,
            delegated_alg_id: ALG,
            delegated_pk: genesis.ak_public.clone(),
            delegation_number: 0,
            parent_delegation_digest: delegation_genesis_sentinel(),
            activation_transition_digest: transition_genesis_sentinel(),
        };
        let tree = DeviceTree::single(genesis.devid);
        let transition = DeviceTreeRootTransition {
            genesis_id: genesis.g,
            predecessor_transition_digest: transition_genesis_sentinel(),
            new_root: tree.root(),
            version_number: 0,
            delegation_digest: delegation.digest().expect("the delegation"),
        };
        let att_a = derive_atta(&wallet_seed, &genesis.g, 0);
        let authority = proto::AuthorityEvidenceV1 {
            genesis_params_ccb: params.encode().expect("genesis params"),
            delegations: vec![object(
                delegation.encode().expect("the delegation"),
                &genesis.grk_secret,
                delegation.signing_digest().expect("the delegation"),
            )],
            transitions: vec![object(
                transition.encode(),
                &genesis.ak_secret,
                transition.signing_digest(),
            )],
            inclusion_proof: tree
                .proof(&genesis.devid)
                .expect("the device is in its own tree")
                .to_bytes(),
            ak_public_key: genesis.ak_public.clone(),
            atta: att_a.to_vec(),
        }
        .encode_to_vec();
        let entry = DirectoryEntry::sign(
            DirectoryEntryBody {
                genesis: genesis.g,
                device_id: genesis.devid,
                ak_public_key: genesis.ak_public.clone(),
                att_a,
                kyber_public_key: vec![seed; KYBER_PUBLIC_KEY_LEN],
                first_inbox_lock_public_key: vec![seed ^ 0xF1; FIRST_INBOX_LOCK_LEN],
                cell_lock_public_key: vec![seed ^ 0xC1; crate::owned_cell::CELL_LOCK_LEN],
                counter: 1,
                authority_position: transition.digest(),
                authority_evidence: authority.clone(),
            },
            &genesis.ak_secret,
        )
        .expect("the directory entry")
        .encode();
        // Vault `j` trades token `j` for token `j + 1`, in ascending commit
        // order as its market policy requires. A commit covers the token's
        // supply, so each token is the ticker whose commit comes next.
        let mut tokens: Vec<(D32, Vec<u8>)> = Vec::new();
        for i in 0..=VAULTS {
            let next = (0..100u8)
                .map(|ticker| {
                    constants::committed(constants::token_policy_bytes_of(
                        &genesis.g,
                        &genesis.devid,
                        &genesis.ak_public,
                        ticker,
                        crate::economic::token_policy::POLICY_FLAG_TRANSFERABLE,
                        supply_of(i),
                    ))
                })
                .filter(|(commit, _)| tokens.last().is_none_or(|(before, _)| before < commit))
                .min_by_key(|(commit, _)| *commit)
                .expect("a ticker whose commit comes next");
            tokens.push(next);
        }
        Self {
            genesis: genesis.g,
            device_id: genesis.devid,
            att_a,
            pk: genesis.ak_public.clone(),
            sk: genesis.ak_secret.clone(),
            entry,
            authority,
            authority_position: transition.digest(),
            tree: EconomicSmt::new(),
            balances: BTreeMap::new(),
            position: 0,
            root: empty_economic_root(),
            claim: None,
            carry: None,
            history: Fixed::default(),
            tokens,
            vaults: Vec::new(),
            setups: Vec::new(),
        }
    }

    /// The step at the next position carrying `operation`, admitted and proven
    /// over the register's proof before it, as the step `what` says it is.
    fn step(&mut self, operation: &Operation, facts: CreditSourceFacts, what: What<'_>) {
        let (g, d) = (self.genesis, self.device_id);
        let bytes = operation.to_bytes();
        let (rel_key, parent, counterparty, entropy) =
            ([0xC1; 32], [0xCE; 32], [0xC2; 32], [0xC3; 32]);
        let successor = sign_dsm_successor_evidence(
            &rel_key,
            &parent,
            &counterparty,
            &bytes,
            &entropy,
            None,
            &g,
            &d,
            &self.sk,
        )
        .expect("successor evidence");
        let tip =
            relationship_chain_tip_v2(&rel_key, &parent, &counterparty, &bytes, &entropy, None);
        let operation_id = dsm_economic_operation_id(&g, &d, &tip);
        let at = self.position + 1;
        let built = build_write_set(
            operation,
            &g,
            &d,
            &operation_id,
            &EconomicPreState::new(&self.balances, at),
            &mut self.tree,
            &facts,
        )
        .expect("the operation's write set");
        assert_eq!(built.pre_root, self.root);
        for mutation in &built.mutations {
            match (&mutation.pre_state, &mutation.post_state) {
                (_, Some(EconomicLeafState::Balance(after))) => {
                    self.balances.insert(after.policy_commit, after.amount);
                }
                // A balance spent whole leaves no leaf.
                (Some(EconomicLeafState::Balance(before)), None) => {
                    self.balances.remove(&before.policy_commit);
                }
                _ => {}
            }
        }
        let witness = EconomicTransitionWitness::new(
            built.pre_root,
            built.post_root,
            operation_id,
            dsm_operation_digest(&bytes),
            built.mutations,
            built.credit_sources,
        )
        .expect("the witness");
        let witness_bytes = witness.encode().expect("the witness");
        let manifest = EconomicAdmissionManifest::new(
            self.authority_position,
            immutable_inner(TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, &witness_bytes),
            authority_evidence_addr(&self.authority),
            AdmissionSubstrate::DsmSuccessor {
                evidence_addr: successor_evidence_addr(&successor),
            },
            witness.derived_provenance_index(),
        )
        .expect("the manifest");
        let body = EconomicRootClaimBody::new(
            g,
            d,
            at,
            built.post_root,
            manifest.addr().expect("the manifest's address"),
            storage_set_id(),
            ALG,
            &self.pk,
            self.att_a,
            self.claim_entry(),
        )
        .expect("the claim body");
        let claim = sign_economic_root_claim(&body, &self.sk).expect("the claim");
        let manifest_bytes = manifest.encode().expect("the manifest");
        let inputs = StepInputs {
            network: NETWORK,
            storage_set_id: storage_set_id(),
            genesis: g,
            device: d,
            position_prev: self.position,
            root_prev: self.root,
            claim: &claim,
            manifest: &manifest_bytes,
            witness: &witness_bytes,
            successor: &successor,
            authority: &self.authority,
        };
        let mut children: Vec<Proven> = self.carry.iter().cloned().collect();
        let mut source = None;
        let (owed, kind) = match what {
            What::Faucet { release, reserve } => {
                source = Some(children.len());
                children.push(*reserve);
                let step = econ::faucet_step(&inputs, release).expect("the faucet claim");
                (Owed::of_faucet(&step), EconomicStepKind::Faucet(step))
            }
            What::Creation { policy } => {
                let step = econ::create_step(&inputs, policy).expect("the creation");
                (
                    Owed::of_create(&step),
                    EconomicStepKind::Create(step, &witness_bytes),
                )
            }
            What::Sofi => {
                let step = econ::sofi_step(&inputs).expect("the SoFi step");
                (
                    Owed::of_sofi(&step),
                    EconomicStepKind::Sofi(step, &witness_bytes),
                )
            }
        };
        let proven = aggregate_economic_work::<StableProver>(
            &children,
            super::vault_proof::LOG_INV_RATE,
            EconomicWork::Transition(&EconomicTransition {
                owed,
                step: kind,
                position_prev: self.position,
                root_prev: self.root,
                claim: &claim,
                history: self.history.siblings(at),
                successor: &successor,
                source,
            }),
        )
        .expect("the step proves");
        let stated = proven.0.economic.expect("the step's carry");
        assert_eq!((stated.position, stated.root), (at, built.post_root));
        self.history.append(&Entry {
            network: stated.network,
            genesis: stated.genesis,
            device: stated.device,
            position: stated.position,
            claim: stated.claim,
            root: stated.root,
        });
        self.carry = Some((proven.0, proven.1));
        self.position = at;
        self.root = built.post_root;
        self.claim = Some(claim);
    }

    /// The entry digest of the claim at the register's position.
    fn claim_entry(&self) -> D32 {
        match &self.claim {
            Some(claim) => entry_digest(claim),
            None => activation_parent(),
        }
    }

    fn claims_the_faucet(&mut self) {
        let reserve =
            NativeReserveState::genesis(NETWORK, storage_set_id()).expect("the reserve's genesis");
        let operation = Operation::FaucetClaim {
            reserve_id: *reserve.reserve_id(),
            generation: 1,
        };
        let release = sign_release(
            &NativeReserveReleaseBody {
                reserve_id: *reserve.reserve_id(),
                parent_root: reserve.root(),
                generation: 1,
                amount: ERA_FAUCET_PAYOUT,
                recipient_genesis: self.genesis,
                recipient_devid: self.device_id,
                recipient_economic_position: self.position + 1,
                recipient_operation_digest: dsm_operation_digest(&operation.to_bytes()),
                storage_set_id: storage_set_id(),
                source: ReleaseSource::FaucetClaimant {
                    claimant_public_key: self.pk.clone(),
                    claimant_att_a: self.att_a,
                    claimant_directory_entry: self.entry.clone(),
                },
            },
            &self.sk,
        )
        .expect("the release");
        let (reserve_carry, _) = econ_aggregation::reserve::extend::<StableProver>(
            None,
            &release,
            &Fixed::default().siblings(1),
        )
        .expect("the reserve's first step proves");
        self.step(
            &operation,
            CreditSourceFacts::NativeReserveRelease {
                release_evidence_addr: release_evidence_addr(&release),
            },
            What::Faucet {
                release: &release,
                reserve: Box::new(reserve_carry),
            },
        );
    }

    /// Token `i`, created at [`supply_of`] it.
    fn creates_its_token(&mut self, i: usize) {
        let (commit, policy) = self.tokens[i].clone();
        let created =
            crate::economic::token_policy::parse_token_policy(&policy).expect("the token's policy");
        let unsigned = Operation::CreateToken {
            token_id: created.ticker.as_bytes().to_vec(),
            initial_supply: Balance::amount(supply_of(i)),
            policy_commit: commit,
            fee_amount: crate::core::token::TOKEN_CREATION_FEE_ERA,
            name: created.alias,
            symbol: created.ticker,
            decimals: u8::try_from(created.decimals).expect("the token's decimals"),
            metadata_uri: None,
            signature: Vec::new(),
        }
        .to_bytes();
        let operation = Operation::decode_and_bind_signed(
            &unsigned,
            &sphincs_sign(&self.sk, &unsigned).expect("the operation's signature"),
            &self.pk,
        )
        .expect("the creation, signed");
        self.step(
            &operation,
            CreditSourceFacts::GenesisRelease,
            What::Creation { policy: &policy },
        );
    }

    /// The vault `j` of the fixture routes, trading token `j` and token
    /// `j + 1`: the trader's own, created at its next position.
    fn creates_its_vault(&mut self, j: usize) {
        let pair = self.pair(j);
        let (market, fee, release) = constants::policies_over(pair);
        let state = VaultStateLeaf {
            owner_genesis: self.genesis,
            owner_device_id: self.device_id,
            create_position: self.position + 1,
            market_policy: constants::policy_addr(class::MARKET_POLICY, &market.encode()),
            fee_policy: constants::policy_addr(class::FEE_POLICY, &fee.encode()),
            release_policy: constants::policy_addr(class::RELEASE_POLICY, &release.encode()),
            storage_set_id: storage_set_id(),
            generation: 0,
            reserve_a: RESERVE_A,
            reserve_b: RESERVE_B,
            status: VAULT_STATUS_ACTIVE,
        };
        let preimage = VaultGenesisPreimage {
            owner_genesis: self.genesis,
            owner_device_id: self.device_id,
            create_position: self.position + 1,
            state: state.clone(),
        };
        let vault_id = preimage.vault_id();
        let creation = VaultCreation {
            vault_id,
            genesis_root: super::lineage::genesis_root(&vault_id, &state).expect("R_0"),
            amount_a: RESERVE_A,
            amount_b: RESERVE_B,
        };
        let build = |signature: Vec<u8>| Operation::SofiVaultCreate {
            genesis_preimage: preimage.encode().expect("the genesis preimage"),
            creation: creation.encode(),
            market_policy_preimage: market.encode(),
            funding_a_policy_commit: pair.0,
            funding_b_policy_commit: pair.1,
            funding_policies: vec![self.tokens[j].1.clone(), self.tokens[j + 1].1.clone()],
            signature,
        };
        let signature = sphincs_sign(&self.sk, &build(Vec::new()).signing_bytes())
            .expect("the creation's signature");
        let operation = build(signature);
        self.step(&operation, CreditSourceFacts::None, What::Sofi);
        let (claims, proof) = self.carry.as_ref().expect("the creation is proven");
        let stated = claims.economic.expect("the creation's carry");
        assert_eq!(stated.origin, creation.genesis_root);
        self.vaults.push(Created {
            vault_id,
            state,
            carry: carry_record(&claims.to_bytes(), &proof.to_bytes()),
            digest: econ_aggregation::creation_of(&stated).digest(),
        });
    }

    /// The digest of the creation of the trader's vault `vault_id`.
    pub(crate) fn created(&self, vault_id: &D32) -> D32 {
        self.vaults
            .iter()
            .find(|vault| vault.vault_id == *vault_id)
            .expect("one of the trader's vaults")
            .digest
    }

    fn sets_up(&mut self, j: usize) {
        let (g, d, p) = (self.genesis, self.device_id, self.position);
        let vault_id = self.vaults[j].vault_id;
        let base = derive::relationship_leaf_genesis(&derive::setup_id(&g, &d, p, &vault_id));
        let leaf = EconomicLeafState::Relationship(TraderRelationshipLeaf {
            vault_id,
            leaf: base,
        });
        let mut after = self.tree.clone();
        after.insert(
            leaf.leaf_key(&g, &d),
            leaf.leaf_value().expect("the relationship leaf"),
        );
        let claim = self.claim.clone().expect("a claim before the setup");
        let claim_ref = derive::claim_ref(&claim);
        let body = SofiSetupBody::new(g, d, p, vault_id, claim_ref, after.root(), ALG, &self.pk)
            .expect("the setup");
        let accepted = AcceptedClaim::rehydrate_from_admitted_store(
            g,
            d,
            AdmittedEconomicPosition::SingleRoot {
                economic_position: p,
                economic_root: self.root,
                claim_ref,
                claim_entry: self.claim_entry(),
            },
        )
        .expect("the position the setup names");
        let operation = Operation::SofiSetup {
            setup_body: body.encode(),
            signature: self.signs(&derive::setup_signing_digest(&body)),
        };
        self.step(&operation, CreditSourceFacts::None, What::Sofi);
        self.setups.push(Setup {
            vault_id,
            body,
            base,
            accepted,
        });
    }

    /// The trader's signature over `digest`.
    pub(crate) fn signs(&self, digest: &D32) -> Vec<u8> {
        sphincs_sign(&self.sk, digest).expect("the trader signs")
    }
}

/// Which token of its pair a hop pays in.
#[derive(Clone, Copy)]
pub(crate) enum Pays {
    /// The vault's first token, for its second.
    First,
    /// Its second, for its first.
    Second,
}

/// One of the trader's vaults as a trade finds it.
#[derive(Clone)]
struct VaultAt {
    state: VaultStateLeaf,
    /// The trader's relationship leaf in it.
    base: D32,
    /// The record of its last trade's proof; none before its first.
    head: Option<ProvenVaultHead>,
}

impl VaultAt {
    fn relationship(&self, t: &Trader) -> VaultRelationshipLeaf {
        VaultRelationshipLeaf {
            trader_genesis: t.genesis,
            trader_device_id: t.device_id,
            leaf: self.base,
        }
    }

    /// The vault's leaves: key, value and body. The trader's relationship leaf
    /// is there from its first trade in the vault on.
    fn rows(&self, t: &Trader, vault_id: &D32) -> Vec<(D32, D32, Vec<u8>)> {
        let mut rows = vec![(
            derive::vault_state_key(vault_id),
            derive::vault_state_leaf_value(&self.state).expect("a state leaf"),
            self.state.encode().expect("a state leaf"),
        )];
        if self.head.is_some() {
            let relationship = self.relationship(t);
            rows.push((
                derive::relationship_key(&t.genesis, &t.device_id, vault_id),
                derive::vault_relationship_leaf_value(&relationship),
                relationship.encode(),
            ));
        }
        rows
    }

    fn tree(&self, t: &Trader, vault_id: &D32) -> EconomicSmt {
        let mut tree = EconomicSmt::new();
        for (key, value, _) in self.rows(t, vault_id) {
            tree.insert(key, value);
        }
        tree
    }
}

/// The trader between two trades: its register proven to `position`, and its
/// vaults where its trades so far left them.
#[derive(Clone)]
pub(crate) struct Market {
    position: u64,
    root: D32,
    tree: EconomicSmt,
    balances: BTreeMap<D32, u64>,
    parent: ParentClaimRef,
    /// The register's proof at `position`, as it is published.
    carry: Vec<u8>,
    history: Fixed,
    vaults: Vec<VaultAt>,
}

/// The trader at [`POSITION`], with no trade made.
pub(crate) fn market() -> &'static Market {
    static MARKET: OnceLock<Market> = OnceLock::new();
    MARKET.get_or_init(|| {
        let t = trader();
        let (claims, proof) = t.carry.as_ref().expect("the register is proven");
        Market {
            position: t.position,
            root: t.root,
            tree: t.tree.clone(),
            balances: t.balances.clone(),
            parent: ParentClaimRef::SingleRoot {
                claim_ref: derive::claim_ref(t.claim.as_ref().expect("a claim")),
            },
            carry: carry_record(&claims.to_bytes(), &proof.to_bytes()),
            history: t.history.clone(),
            vaults: (0..VAULTS).map(|j| t.vault_at_genesis(j)).collect(),
        }
    })
}

/// The trader's swap at `POSITION + 1` over its first `hops` vaults, from the
/// token it created: a whole operation, whose trade has a proof when a proof
/// can hold its legs.
pub(crate) fn swap_fixture_n(hops: usize) -> Fixture {
    let route: Vec<(usize, Pays)> = (0..hops).map(|j| (j, Pays::First)).collect();
    market().swap(&route, AMOUNT_IN)
}

impl Trader {
    /// Vault `j` as its creation left it.
    fn vault_at_genesis(&self, j: usize) -> VaultAt {
        VaultAt {
            state: self.vaults[j].state.clone(),
            base: self.setups[j].base,
            head: None,
        }
    }

    fn pair(&self, j: usize) -> (D32, D32) {
        (self.tokens[j].0, self.tokens[j + 1].0)
    }
}

#[cfg(test)]
impl Market {
    /// The vault `j` after `amount_in` is paid into it, and the hop paying it.
    fn hop(&self, (j, pays): (usize, Pays), amount_in: u64) -> (SwapHop, VaultStateLeaf) {
        let t = trader();
        let vault_id = t.setups[j].vault_id;
        let before = &self.vaults[j].state;
        let (first, second) = t.pair(j);
        let (reserve_in, reserve_out) = match pays {
            Pays::First => (before.reserve_a, before.reserve_b),
            Pays::Second => (before.reserve_b, before.reserve_a),
        };
        let amount_out = crate::dlv::route_commit::constant_product_output_classified(
            amount_in,
            reserve_in,
            reserve_out,
            FEE_BPS,
        )
        .expect("the vault's price");
        let (paid, given) = (reserve_in + amount_in, reserve_out - amount_out);
        let ((token_in, token_out), (reserve_a, reserve_b)) = match pays {
            Pays::First => ((first, second), (paid, given)),
            Pays::Second => ((second, first), (given, paid)),
        };
        (
            SwapHop {
                vault_id,
                parent_root: self.vaults[j].tree(t, &vault_id).root(),
                setup_ref: derive::setup_ref(&t.setups[j].body),
                token_in,
                amount_in,
                token_out,
                amount_out,
            },
            VaultStateLeaf {
                generation: before.generation + 1,
                reserve_a,
                reserve_b,
                ..before.clone()
            },
        )
    }

    /// Vault `j`'s core of a trade that leaves it at `after`.
    fn dlv_core(&self, j: usize, after: &VaultStateLeaf) -> DlvCore {
        let t = trader();
        let (g, d, vault_id) = (t.genesis, t.device_id, t.setups[j].vault_id);
        let at = &self.vaults[j];
        let tree = at.tree(t, &vault_id);
        let value = |leaf| derive::vault_state_leaf_value(leaf).expect("a state leaf");
        let state_key = derive::vault_state_key(&vault_id);
        let mut entries = vec![
            CoreEntry::Mutation {
                key: state_key,
                pre: value(&at.state),
                post: value(after),
                path: tree.siblings(&state_key).to_vec(),
            },
            CoreEntry::Relationship {
                genesis: g,
                device_id: d,
                vault_id,
                base: at.base,
                path: tree
                    .siblings(&derive::relationship_key(&g, &d, &vault_id))
                    .to_vec(),
            },
        ];
        entries.sort_by_key(CoreEntry::key);
        DlvCore::new(vault_id, tree.root(), g, d, at.base, entries).expect("V°")
    }

    /// The trader's swap at the next position through `route`, `amount_in`
    /// paid in.
    pub(crate) fn swap(&self, route: &[(usize, Pays)], amount_in: u64) -> Fixture {
        let t = trader();
        let (g, d) = (t.genesis, t.device_id);
        let mut hops: Vec<SwapHop> = Vec::new();
        let mut cores: Vec<DlvCore> = Vec::new();
        let mut amount = amount_in;
        for step in route {
            let (hop, after) = self.hop(*step, amount);
            amount = hop.amount_out;
            hops.push(hop);
            cores.push(self.dlv_core(step.0, &after));
        }
        cores.sort_by_key(|core| *core.vault_id());
        let (token_in, token_out) = (hops[0].token_in, hops[hops.len() - 1].token_out);
        // A token the trader holds none of has no leaf.
        let held = |token: &D32| match self.balances.get(token) {
            Some(amount) => *amount,
            None => 0,
        };
        let value = |token: D32, amount: u64| match amount {
            0 => ABSENT_LEAF,
            held => constants::balance_leaf_value(token, held),
        };
        let path = |key: &D32| self.tree.siblings(key).to_vec();
        let mut entries: Vec<CoreEntry> = [
            (token_in, held(&token_in) - amount_in),
            (token_out, held(&token_out) + amount),
        ]
        .into_iter()
        .map(|(token, after)| {
            let key = balance_key(&g, &d, &token);
            CoreEntry::Mutation {
                key,
                pre: value(token, held(&token)),
                post: value(token, after),
                path: path(&key),
            }
        })
        .collect();
        for (j, _) in route {
            let vault_id = t.setups[*j].vault_id;
            entries.push(CoreEntry::Relationship {
                genesis: g,
                device_id: d,
                vault_id,
                base: self.vaults[*j].base,
                path: path(&derive::relationship_key(&g, &d, &vault_id)),
            });
        }
        entries.sort_by_key(CoreEntry::key);
        let trader_core = TraderCore::new(g, d, self.position + 1, self.root, entries).expect("T°");

        let pairs: Vec<(D32, D32)> = route.iter().map(|(j, _)| t.pair(*j)).collect();
        let mut objects = constants::policy_objects_over(&pairs);
        let mut closure = PreEClosureIndex::new(Vec::new())
            .and_then(|c| c.with(self.parent.validation_ref(&g, &d, self.position)))
            .expect("the closure");
        for token in [token_in, token_out] {
            if held(&token) == 0 {
                continue;
            }
            let before = TraderPreBalance::new(g, d, token, held(&token)).expect("a balance");
            let addr = derive::trader_pre_balance_addr(&before);
            objects.insert(addr, before.encode());
            closure = closure
                .with(ValidationRef::ContentAddr {
                    object_class: class::SOFI_TRADER_PRE_BALANCE,
                    addr,
                })
                .expect("the closure");
        }
        let settlement = SettlementBody::Swap {
            token_in,
            amount_in,
            token_out,
            exact_out: amount,
            hops: hops.clone(),
            trader_core: derive::trader_core_digest(&trader_core.encode().expect("T°")),
            dlv_cores: cores
                .iter()
                .map(|core| derive::dlv_core_digest(&core.encode().expect("V°")))
                .collect(),
            closure,
        };
        let preimage =
            SettlementPreimage::new(settlement, trader_core.clone(), cores).expect("P(E)");
        let e = derive::recompute_e(&preimage).expect("E");
        let mut legs: Vec<PrecommitLeg> = hops
            .iter()
            .map(|hop| PrecommitLeg {
                vault_id: hop.vault_id,
                parent_root: hop.parent_root,
                setup_ref: hop.setup_ref,
            })
            .collect();
        legs.sort_by_key(|leg| leg.vault_id);
        let precommit = TraderPrecommitBody::new(
            g,
            d,
            self.position,
            self.parent,
            e,
            legs,
            super::validation::realize_root(&trader_core, &e).expect("the root the trade gives"),
            self.root,
            storage_set_id(),
            ALG,
            &t.pk,
        )
        .expect("P");
        let tokens: std::collections::BTreeSet<D32> =
            pairs.iter().flat_map(|(a, b)| [*a, *b]).collect();
        Fixture {
            precommit,
            preimage,
            evidence: Evidence {
                objects,
                ..self.evidence(route, &tokens)
            },
            // The single-root parent's envelope; a trade over a trade names
            // its `F` instead.
            parent_claim: t.claim.clone().expect("the claim at P's position"),
        }
    }

    /// What `route`'s vaults, setups and tokens are, as a reader holds them.
    fn evidence(
        &self,
        route: &[(usize, Pays)],
        tokens: &std::collections::BTreeSet<D32>,
    ) -> Evidence {
        let t = trader();
        let mut out = Evidence::default();
        for (j, _) in route {
            let (setup, at) = (&t.setups[*j], &self.vaults[*j]);
            let vault_id = setup.vault_id;
            out.vault_leaves.insert(
                (vault_id, derive::vault_state_key(&vault_id)),
                VaultLeafPre::State(at.state.clone()),
            );
            out.vault_leaves.insert(
                (
                    vault_id,
                    derive::relationship_key(&t.genesis, &t.device_id, &vault_id),
                ),
                match at.head {
                    Some(_) => VaultLeafPre::Relationship(at.relationship(t)),
                    None => VaultLeafPre::Absent,
                },
            );
            let envelope = super::publication::Publication::Setup {
                body: &setup.body,
                signature: &t.signs(&derive::setup_signing_digest(&setup.body)),
            }
            .object_bytes()
            .expect("a setup envelope");
            out.setups.insert(derive::setup_ref(&setup.body), envelope);
            out.setup_lineages.insert(
                setup.accepted.economic_position(),
                SetupLineage::Accepted(setup.accepted),
            );
        }
        for (commit, policy) in t
            .tokens
            .iter()
            .filter(|(commit, _)| tokens.contains(commit))
        {
            out.token_policies.insert(*commit, policy.clone());
        }
        out
    }

    /// The trade `f` as the trader proves it, exercised by `fulfillment`: each
    /// leg's record, and the one proof of them and of the trader's position.
    pub(crate) fn prove(
        &self,
        f: &Fixture,
        fulfillment: &TraderFulfillmentBody,
    ) -> Result<LegRecords, ProveRefused> {
        let t = trader();
        let closure = f.closure_objects();
        let signature = t.signs(&derive::fulfillment_signing_digest(fulfillment));
        let side = TraderSide::of(
            &ExerciseObjects {
                precommit: &f.precommit,
                preimage: &f.preimage,
                fulfillment,
                fulfillment_signature: &signature,
                own_objects: &closure,
            },
            &closure,
        )?;
        let before = TraderParent {
            carry: self.carry.clone(),
            history: self.history.siblings(self.position + 1),
        };
        let parent = |vault_id: &D32, root: &D32| {
            let j = t.setups.iter().position(|s| s.vault_id == *vault_id)?;
            let at = &self.vaults[j];
            Some(match &at.head {
                Some(head) => LegParent::Proven(Box::new(head.clone())),
                None => LegParent::Genesis(Box::new(GenesisVault {
                    tree: super::frontier::vault_tree_at(vault_id, root, &at.rows(t, vault_id))
                        .expect("the vault's tree"),
                    carry: t.vaults[j].carry.clone(),
                })),
            })
        };
        super::vault_proof::leg_steps(&f.precommit, fulfillment, &f.preimage, &f.evidence, &parent)?
            .prove(&side, &before)
    }

    /// The trader after its trade `f`, exercised by `fulfillment` and proven
    /// as `made`, is realized.
    pub(crate) fn after(
        &self,
        f: &Fixture,
        fulfillment: &TraderFulfillmentBody,
        made: &LegRecords,
    ) -> Self {
        let t = trader();
        let checked = check_records(&made.records, &made.proof).expect("the trade's proof");
        let e = *f.precommit.external_commitment();
        let mut next = self.clone();
        next.carry = checked.records[0].carry_record();
        for entry in f.preimage.trader_core().entries() {
            match entry {
                CoreEntry::Mutation { key, post, .. } => {
                    next.tree.insert(*key, *post);
                }
                CoreEntry::Relationship { vault_id, base, .. } => {
                    let leaf = EconomicLeafState::Relationship(TraderRelationshipLeaf {
                        vault_id: *vault_id,
                        leaf: derive::relationship_leaf_next(base, &e),
                    });
                    next.tree.insert(
                        entry.key(),
                        leaf.leaf_value().expect("the relationship leaf"),
                    );
                }
                CoreEntry::Read { .. } => {}
            }
        }
        next.root = next.tree.root();
        assert_eq!(next.root, *f.precommit.realize_root());
        let SettlementBody::Swap {
            token_in,
            amount_in,
            token_out,
            exact_out,
            ..
        } = f.preimage.settlement()
        else {
            panic!("the trader's trades are swaps")
        };
        *next.balances.get_mut(token_in).expect("the token paid") -= amount_in;
        *next.balances.entry(*token_out).or_insert(0) += exact_out;
        for record in checked.records {
            let vault_id = record.header().vault_id;
            let j = t
                .setups
                .iter()
                .position(|s| s.vault_id == vault_id)
                .expect("one of the trader's vaults");
            let start = *record.chain_start();
            let head = record
                .proven_from(&vault_id, &start, &t.created(&vault_id))
                .expect("the vault's head");
            let key = derive::relationship_key(&t.genesis, &t.device_id, &vault_id);
            next.vaults[j] = VaultAt {
                state: head.tree().state.clone(),
                base: head.tree().relationships[&key].leaf,
                head: Some(head),
            };
        }
        let at = &checked.position;
        next.position = at.position;
        next.parent = ParentClaimRef::Conditional {
            fulfillment_id: derive::fulfillment_id(fulfillment),
            claim_entry: at.claim,
        };
        next.history.append(&Entry {
            network: at.register_set,
            genesis: at.genesis,
            device: at.device,
            position: at.position,
            claim: at.claim,
            root: at.root,
        });
        next
    }
}
