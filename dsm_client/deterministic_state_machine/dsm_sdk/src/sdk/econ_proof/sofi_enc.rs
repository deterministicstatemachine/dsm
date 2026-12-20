// SPDX-License-Identifier: MIT OR Apache-2.0

//! A resolved SoFi position's ladder objects as the third program's pieces read them, from Core's own objects (the
//! precommit P, the settlement preimage P(E) and the evidence Core established the facts over): piece 4's inputs
//! (`input`, `facts`), each core's side (`ws_records`), and the policy objects, pre-balances and token policies the
//! ladder ingests ([`ladder_objects`]). Ported byte for byte from the research producers that lay Core's rows out for
//! the same pieces (`reserve_vectors` `tests/common/sofi_val_enc.rs` and `sofi_resolution_vectors.rs` `ladder_put`),
//! so a wallet hands the prover what Core's vectors hand it.
//!
//! Pure: no storage, no network, no clock.

use std::collections::BTreeMap;

use dsm::ccb::class;
use dsm::common::domain_tags::TAG_DSM_POLICY;
use dsm::crypto::blake3::domain_hash_bytes;
use dsm::economic::tree::ABSENT_LEAF;
use dsm::sofi::derive;
use dsm::sofi::escrow::verdict_cell_of;
use dsm::sofi::smt::FoldEntry;
use dsm::sofi::validation::{Evidence, Refusal, VaultLeafPre, VaultTerms};
use dsm::sofi::wire::{
    CoreEntry, DlvCore, SettlementBody, SettlementPreimage, TraderPreBalance, TraderPrecommitBody, VaultRelationshipLeaf,
    VaultStateLeaf,
};

type D32 = [u8; 32];

fn why<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e:?}")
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

/// The operation's values, as `{row}_in` lays them out: P, P(E) and the fold `realize_root(T°, E)` (none when T°
/// does not fold).
pub fn input(p: &TraderPrecommitBody, pe: &SettlementPreimage, fold: Option<D32>) -> Result<Vec<u8>, String> {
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
    match fold {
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

/// A refusal's variant name: its debug form up to the first character that is not alphanumeric.
fn variant(dbg: &str) -> Result<&str, String> {
    dbg.split(|c: char| !c.is_ascii_alphanumeric()).next().ok_or_else(|| format!("no variant in {dbg}"))
}

/// Core's `check_vault_write_set(core, post, pre)`, as the write set fact states it.
fn write_set_code(core: &DlvCore, post: &VaultStateLeaf, pre: &VaultStateLeaf) -> Result<u8, String> {
    let entries = core.entries();
    if entries.len() != 2 {
        return invalid_code("WriteSetNotExact");
    }
    let state_key = derive::vault_state_key(core.vault_id());
    for e in entries {
        match e {
            CoreEntry::Mutation { key, pre: p, post: q, .. } if *key == state_key => {
                if *p != derive::vault_state_leaf_value(pre).map_err(why("V"))? {
                    return invalid_code("LeafPreValueMismatch");
                }
                if *q != derive::vault_state_leaf_value(post).map_err(why("V'"))? {
                    return invalid_code("LeafPostValueMismatch");
                }
            }
            CoreEntry::Relationship { genesis, device_id, vault_id, .. } if vault_id == core.vault_id() => {
                if genesis != core.trader_genesis() || device_id != core.trader_device_id() {
                    return invalid_code("RelationshipIdentityMismatch");
                }
            }
            _ => return invalid_code("WriteSetNotExact"),
        }
    }
    // Every entry is the state's mutation or the vault's relationship: the set is exact when both are there.
    let saw_state = entries.iter().any(|e| matches!(e, CoreEntry::Mutation { key, .. } if *key == state_key));
    let saw_rel = entries.iter().any(|e| matches!(e, CoreEntry::Relationship { vault_id, .. } if vault_id == core.vault_id()));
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
        let path: [D32; 256] = entry.path().try_into().map_err(|e: std::array::TryFromSliceError| format!("a path: {e}"))?;
        out.push(FoldEntry { key, pre, post, path: Box::new(path) });
    }
    // The fold's refusal, whatever it is, is Core's CoreDoesNotFold.
    dsm::sofi::smt::verify_batch(core.pre_root(), &out).map_or_else(|_refused| invalid_code("CoreDoesNotFold"), |_| Ok(0))
}

/// A release outcome's recipient as the terms element states it: a flag, then G and DevID (zeros without one).
fn recipient(w: &mut W, rec: Option<(D32, D32)>) {
    w.b(u8::from(rec.is_some()));
    let (g, d) = match rec {
        Some(gd) => gd,
        None => (D32::default(), D32::default()),
    };
    w.d(&g);
    w.d(&d);
}

fn absent_or(v: &D32) -> Option<D32> {
    (*v != ABSENT_LEAF).then_some(*v)
}

/// The evidence's facts, as `{row}_ev` lays them out.
pub fn facts(precommit: &TraderPrecommitBody, pe: &SettlementPreimage, ev: &Evidence) -> Result<Vec<u8>, String> {
    let e = *precommit.external_commitment();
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
        // Terms that do not resolve name no tokens.
        let toks: Vec<D32> = resolved.iter().flat_map(VaultTerms::tokens).collect();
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
                recipient(&mut terms, rec);
            }
            Ok(VaultTerms::Computed(t)) => {
                // Computed terms, as the conditional carry's binding states them (S1c, piece 4's terms element): the
                // token, the match cell, and the branch of the release's outcome.
                terms.d(v);
                terms.b(1);
                terms.d(t.token());
                terms.d(&dsm::sofi::computed::match_cell_of(&t));
                let r = dsm::sofi::wire::EscrowKind::Computed(t.clone());
                let rec = outcome.and_then(|o| r.recipient(o).map(|(g, d)| (*g, *d)));
                recipient(&mut terms, rec);
            }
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
                    Err(_unparsed) => 1,
                    // A token a market leg may not carry is code 2, as Core's transferable check refuses it.
                    Ok(pol) => match dsm::economic::issuance::check_market_leg_permitted(&pol) {
                        Ok(()) => 0,
                        Err(_refused) => 2,
                    },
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
            Err(_undecoded) => pbs.b(1),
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
                ws.b(invalid_code(variant(&format!("{x:?}"))?)?);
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

/// Each DLV core's vault side as piece 5 (mark 31) reads it (`sofi_ws_program::sides_of`): the branch, a swap's hop,
/// the core with its entries, the vault's state at the core's pre-root, a swap's market, and Core's side code.
pub fn ws_records(pe: &SettlementPreimage, ev: &Evidence) -> Result<Vec<u8>, String> {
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
            Err(Refusal::Invalid(x)) => invalid_code(variant(&format!("{x:?}"))?)?,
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

/// What the ladder takes beside piece 4's inputs, as the research producer lays it out (`ladder_put`): every market
/// vault's three policy objects in its slots' order (class 0 market, 2 fee, 1 release), then each pre-balance P(E)
/// names (class 3), each u16 class, the address, u32 length and the bytes; and each terms token's policy that is not
/// pre-rooted, each commit, u32 length and the bytes. Refused when Core's evidence does not hold what a row names.
pub fn ladder_objects(pe: &SettlementPreimage, ev: &Evidence) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut objs = W::default();
    let mut n = 0;
    let mut tpols = W::default();
    let mut nt = 0;
    for c in pe.dlv_cores() {
        let v = c.vault_id();
        let Some(VaultLeafPre::State(s)) = ev.vault_leaves.get(&(*v, derive::vault_state_key(v))) else {
            return Err("a core's vault state is not held".into());
        };
        let terms = VaultTerms::resolve(ev, s).map_err(why("a core's terms"))?;
        if let VaultTerms::Market(_) = terms {
            for (k, addr) in [(0u16, &s.market_policy), (2, &s.fee_policy), (1, &s.release_policy)] {
                let bytes = ev.objects.get(addr).ok_or("a policy object is not held")?;
                objs.0.extend_from_slice(&k.to_be_bytes());
                objs.d(addr);
                objs.u32(bytes.len());
                objs.0.extend_from_slice(bytes);
                n += 1;
            }
        }
        for tk in terms.tokens() {
            if dsm::core::token::builtin_token_id_for_policy_commit(&tk).is_some() {
                continue;
            }
            let bytes = ev.token_policies.get(&tk).ok_or("a token policy is not held")?;
            tpols.d(&tk);
            tpols.u32(bytes.len());
            tpols.0.extend_from_slice(bytes);
            nt += 1;
        }
    }
    for a in dsm::sofi::validation::named_pre_balances(pe) {
        let bytes = ev.objects.get(&a).ok_or("a named pre-balance is not held")?;
        objs.0.extend_from_slice(&3u16.to_be_bytes());
        objs.d(&a);
        objs.u32(bytes.len());
        objs.0.extend_from_slice(bytes);
        n += 1;
    }
    let mut on = W::default();
    on.u32(n);
    on.0.extend_from_slice(&objs.0);
    let mut tn = W::default();
    tn.u32(nt);
    tn.0.extend_from_slice(&tpols.0);
    Ok((on.0, tn.0))
}
