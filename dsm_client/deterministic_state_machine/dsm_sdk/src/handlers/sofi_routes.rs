// SPDX-License-Identifier: MIT OR Apache-2.0

//! SoFi routes (SoFi §27). The app reaches SoFi only through these. Each route
//! decodes the user's intent, checks its shape, and hands it to its
//! orchestration entry in `sdk::sofi_flow`; producers assemble, Core decides
//! (§26). A route never interprets a storage read.

use dsm::types::proto as generated;
use prost::Message;

use super::app_router_impl::AppRouterImpl;
use super::response_helpers::{err, pack_envelope_ok};
use crate::bridge::{AppInvoke, AppResult};
use super::wallet_routes::{
    format_base_units_for_display, parse_display_amount_to_base_units, token_of_commit,
};
use crate::sdk::sofi_flow::{
    CloseIntent, CreateVaultIntent, FindRouteIntent, PositionOutcome, PositionState, RelayIntent,
    Search, TradeIntent,
};
use dsm::sofi::validation::RouteShape;

/// The most hops a route may have (`ROUTE_MAX_LEGS`, SoFi §31).
const ROUTE_MAX_LEGS: usize = dsm::sofi::wire::ROUTE_MAX_LEGS;

pub(super) fn d32(bytes: &[u8], what: &str, route: &str) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(bytes).map_err(|_| format!("{route}: {what} must be 32 bytes"))
}

/// An amount the user entered for `token`, in token units, as base units: the
/// one parser, against the decimals of the token's committed policy.
pub(super) fn entered(
    text: &str,
    token: &[u8; 32],
    what: &str,
    route: &str,
) -> Result<u64, String> {
    let (ticker, decimals) = token_of_commit(token).map_err(|e| format!("{route}: {what}: {e}"))?;
    parse_display_amount_to_base_units(text, decimals)
        .map_err(|e| format!("{route}: {what} {text:?} in {ticker}: {e}"))
}

/// Base units of `token`, rendered for display.
pub(super) fn shown(amount: u64, token: &[u8; 32], route: &str) -> Result<String, String> {
    let (.., decimals) = token_of_commit(token).map_err(|e| format!("{route}: {e}"))?;
    Ok(format_base_units_for_display(amount, decimals))
}

pub(super) fn request<T: Message + Default>(i: &AppInvoke) -> Result<T, String> {
    let arg_pack = generated::ArgPack::decode(&*i.args)
        .map_err(|e| format!("{}: decode ArgPack failed: {e}", i.method))?;
    T::decode(&*arg_pack.body).map_err(|e| format!("{}: decode request failed: {e}", i.method))
}

pub(super) fn position_response(outcome: PositionOutcome) -> AppResult {
    let state = match outcome.state {
        PositionState::Realized => generated::SofiPositionState::Realized,
        PositionState::Void => generated::SofiPositionState::Void,
        PositionState::Invalid => generated::SofiPositionState::Invalid,
        PositionState::RetriesExhausted => generated::SofiPositionState::RetriesExhausted,
    };
    pack_envelope_ok(generated::envelope::Payload::SofiPositionResponse(
        generated::SofiPositionResponse {
            position: outcome.position,
            state: state as i32,
        },
    ))
}

/// A trade or route's intent: the tokens it names and the amounts the user
/// entered, parsed against each token's decimals.
fn trade_intent(
    vault_ids: Vec<[u8; 32]>,
    token_in: &[u8],
    token_out: &[u8],
    amount_in: &str,
    min_amount_out: &str,
    route: &str,
) -> Result<TradeIntent, String> {
    let token_in = d32(token_in, "token_in_policy_commit", route)?;
    let token_out = d32(token_out, "token_out_policy_commit", route)?;
    if token_in == token_out {
        return Err(format!("{route}: the two tokens must differ"));
    }
    let amount_in = entered(amount_in, &token_in, "amount in", route)?;
    if amount_in == 0 {
        return Err(format!("{route}: amount in must be positive"));
    }
    Ok(TradeIntent {
        vault_ids,
        token_in_policy_commit: token_in,
        token_out_policy_commit: token_out,
        amount_in,
        min_amount_out: entered(min_amount_out, &token_out, "minimum out", route)?,
    })
}

impl AppRouterImpl {
    pub(crate) async fn handle_sofi_invoke(&self, i: AppInvoke) -> AppResult {
        let network = match crate::sdk::economic_admission_flow::committed_network_id() {
            Ok(n) => n,
            Err(e) => return err(format!("{}: no committed network: {e}", i.method)),
        };
        // The network's pinned set (DSM Amendment A5): every SoFi cell and
        // object lives on it.
        let set = match crate::sdk::storage_set::canonical_set(&network) {
            Ok(s) => s,
            Err(e) => return err(format!("{}: no pinned storage set: {e}", i.method)),
        };
        // Every SoFi call is one operation: each mirror is asked once for a
        // member's cycle while it runs.
        let _operation = crate::sdk::route_seats::OperationReads::begin();
        // Header pointers owed for operations this trader settled are
        // published first. A header leader that does not answer leaves its
        // pointer owed and stops nothing; an error is this device's own
        // store or set.
        if let Err(e) = crate::sdk::sofi_exercise::publish_owed_headers(&set).await {
            return err(format!("{}: owed header pointers: {e}", i.method));
        }
        match i.method.as_str() {
            "sofi.createVault" => self.sofi_create_vault(&i, &set).await,
            "sofi.findRoute" => self.sofi_find_route(&i, &set).await,
            "sofi.trade" => self.sofi_trade(&i, &set).await,
            "sofi.route" => self.sofi_route(&i, &set).await,
            "sofi.close" => self.sofi_close(&i, &set).await,
            "sofi.relay" => self.sofi_relay(&i, &set).await,
            "sofi.resolve" => self.sofi_resolve(&set).await,
            "sofi.vaults" => self.sofi_vaults(&set).await,
            other => err(format!("unknown SoFi route: {other}")),
        }
    }

    async fn sofi_create_vault(
        &self,
        i: &AppInvoke,
        set: &crate::sdk::storage_set::StorageSet,
    ) -> AppResult {
        const ROUTE: &str = "sofi.createVault";
        let req: generated::SofiCreateVaultRequest = match request(i) {
            Ok(r) => r,
            Err(e) => return err(e),
        };
        let intent = match (|| -> Result<CreateVaultIntent, String> {
            // The two tokens in the order the user named them, each reserve
            // parsed against its own token. The pair a vault commits is ordered
            // bytewise (§28): the order put here, never asked of the caller.
            let first = d32(&req.token_a_policy_commit, "token_a_policy_commit", ROUTE)?;
            let second = d32(&req.token_b_policy_commit, "token_b_policy_commit", ROUTE)?;
            let first_reserve = entered(&req.reserve_a_entered, &first, "reserve A", ROUTE)?;
            let second_reserve = entered(&req.reserve_b_entered, &second, "reserve B", ROUTE)?;
            if first_reserve == 0 || second_reserve == 0 {
                return Err(format!("{ROUTE}: both reserves must be positive"));
            }
            let ((a, reserve_a), (b, reserve_b)) = match first.cmp(&second) {
                std::cmp::Ordering::Less => ((first, first_reserve), (second, second_reserve)),
                std::cmp::Ordering::Greater => ((second, second_reserve), (first, first_reserve)),
                std::cmp::Ordering::Equal => {
                    return Err(format!("{ROUTE}: a pair is two different tokens"))
                }
            };
            Ok(CreateVaultIntent {
                token_a_policy_commit: a,
                token_b_policy_commit: b,
                reserve_a,
                reserve_b,
                fee_bps: req.fee_bps,
            })
        })() {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        if req.label.len() > crate::storage::client_db::sofi_vault_head::LABEL_MAX {
            return err(format!(
                "{ROUTE}: a vault label is at most {} bytes",
                crate::storage::client_db::sofi_vault_head::LABEL_MAX
            ));
        }
        match crate::sdk::sofi_flow::create_vault(&self.core_sdk, set, &intent).await {
            Ok(done) => {
                // The account's own name for the vault, kept with the vault it
                // names; a vault created and not named is an error the caller
                // sees, with the vault it created.
                if !req.label.is_empty() {
                    if let Err(e) = crate::storage::client_db::sofi_vault_head::put_label(
                        &done.vault_id,
                        &req.label,
                    ) {
                        return err(format!(
                            "{ROUTE}: vault {} was created and its label was not kept: {e}",
                            crate::util::text_id::encode_base32_crockford(&done.vault_id)
                        ));
                    }
                }
                pack_envelope_ok(generated::envelope::Payload::SofiVaultCreatedResponse(
                    generated::SofiVaultCreatedResponse {
                        vault_id: done.vault_id.to_vec(),
                        position: done.position,
                    },
                ))
            }
            Err(e) => err(format!("{ROUTE}: {e}")),
        }
    }

    async fn sofi_find_route(
        &self,
        i: &AppInvoke,
        set: &crate::sdk::storage_set::StorageSet,
    ) -> AppResult {
        const ROUTE: &str = "sofi.findRoute";
        let req: generated::SofiFindRouteRequest = match request(i) {
            Ok(r) => r,
            Err(e) => return err(e),
        };
        match self.find_route_answer(&req, set).await {
            Ok(response) => pack_envelope_ok(generated::envelope::Payload::SofiFindRouteResponse(
                response,
            )),
            Err(e) => err(format!("{ROUTE}: {e}")),
        }
    }

    /// A token a route search names: its ticker and the decimals of its
    /// committed policy. A token this device holds is read from its registry;
    /// any other from its published policy, fetched and re-hashed to its
    /// commit as adding a token does, and adopted nowhere. A route search is
    /// a read: it needs a token's decimals, not its adoption, so one device
    /// can be asked about every token, two of which may share a ticker.
    async fn token_for_route(&self, commit: &[u8; 32]) -> Result<(String, u32), String> {
        if dsm::core::token::token_state_manager::builtin_token_id_for_policy_commit(commit)
            .is_some()
        {
            return token_of_commit(commit);
        }
        match crate::storage::client_db::token_registry::get_token_by_policy_commit(commit) {
            Ok(Some(row)) => return Ok((row.ticker, row.decimals)),
            Ok(None) => {}
            Err(e) => return Err(format!("token registry unreadable: {e}")),
        }
        let policy = self.verified_policy(*commit).await.map_err(|e| {
            format!(
                "token {}: {e}",
                crate::util::text_id::encode_base32_crockford(commit)
            )
        })?;
        Ok((policy.ticker, policy.decimals))
    }

    async fn find_route_answer(
        &self,
        req: &generated::SofiFindRouteRequest,
        set: &crate::sdk::storage_set::StorageSet,
    ) -> Result<generated::SofiFindRouteResponse, String> {
        let commit = |bytes: &[u8], what: &str| {
            <[u8; 32]>::try_from(bytes).map_err(|e| format!("{what} must be 32 bytes: {e}"))
        };
        let token_in = commit(&req.token_in_policy_commit, "token_in_policy_commit")?;
        let token_out = commit(&req.token_out_policy_commit, "token_out_policy_commit")?;
        if token_in == token_out {
            return Err("the two tokens must differ".into());
        }
        // Each token's decimals, asked once: the two ends, then any middle
        // token a chain crosses.
        let mut decimals: std::collections::BTreeMap<[u8; 32], u32> = Default::default();
        let (ticker_in, decimals_in) = self
            .token_for_route(&token_in)
            .await
            .map_err(|e| format!("amount in: {e}"))?;
        decimals.insert(token_in, decimals_in);
        let amount_in = parse_display_amount_to_base_units(&req.amount_in_entered, decimals_in)
            .map_err(|e| format!("amount in {:?} in {ticker_in}: {e}", req.amount_in_entered))?;
        if amount_in == 0 {
            return Err("amount in must be positive".into());
        }
        let (.., decimals_out) = self.token_for_route(&token_out).await?;
        decimals.insert(token_out, decimals_out);
        let intent = FindRouteIntent {
            token_in_policy_commit: token_in,
            token_out_policy_commit: token_out,
            amount_in,
        };
        let found = crate::sdk::sofi_flow::find_route(&self.core_sdk, set, &intent)
            .await
            .map_err(|e| e.to_string())?;
        for h in &found.hops {
            for commit in [h.token_in_policy_commit, h.token_out_policy_commit] {
                if let std::collections::btree_map::Entry::Vacant(unasked) = decimals.entry(commit)
                {
                    let (.., d) = self.token_for_route(&commit).await?;
                    unasked.insert(d);
                }
            }
        }
        let shown = |amount: u64, token: &[u8; 32]| -> String {
            format_base_units_for_display(amount, decimals[token])
        };
        let hops = found
            .hops
            .iter()
            .map(|h| generated::SofiHopV1 {
                vault_id: h.vault_id.to_vec(),
                parent_root: h.parent_root.to_vec(),
                token_in_policy_commit: h.token_in_policy_commit.to_vec(),
                token_out_policy_commit: h.token_out_policy_commit.to_vec(),
                amount_in: h.amount_in,
                amount_out: h.amount_out,
                amount_in_display: shown(h.amount_in, &h.token_in_policy_commit),
                amount_out_display: shown(h.amount_out, &h.token_out_policy_commit),
            })
            .collect();
        let search = match found.search {
            Search::Complete => generated::SofiSearch::Complete,
            Search::Partial => generated::SofiSearch::Partial,
        };
        let mut response = generated::SofiFindRouteResponse {
            hops,
            search: search as i32,
            ..Default::default()
        };
        if let Some(ends) = found.ends {
            response.shape = match ends.shape {
                RouteShape::Chain => generated::SofiRouteShape::Chain,
                RouteShape::Split => generated::SofiRouteShape::Split,
            } as i32;
            response.amount_in = ends.amount_in;
            response.amount_out = ends.amount_out;
            response.amount_in_display = shown(ends.amount_in, &token_in);
            response.amount_out_display = shown(ends.amount_out, &token_out);
        }
        Ok(response)
    }

    async fn sofi_trade(
        &self,
        i: &AppInvoke,
        set: &crate::sdk::storage_set::StorageSet,
    ) -> AppResult {
        const ROUTE: &str = "sofi.trade";
        let req: generated::SofiTradeRequest = match request(i) {
            Ok(r) => r,
            Err(e) => return err(e),
        };
        let intent = match (|| -> Result<TradeIntent, String> {
            let vault_id = d32(&req.vault_id, "vault_id", ROUTE)?;
            trade_intent(
                vec![vault_id],
                &req.token_in_policy_commit,
                &req.token_out_policy_commit,
                &req.amount_in_entered,
                &req.min_amount_out_entered,
                ROUTE,
            )
        })() {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        match crate::sdk::sofi_flow::trade(&self.core_sdk, set, &intent).await {
            Ok(outcome) => position_response(outcome),
            Err(e) => err(format!("{ROUTE}: {e}")),
        }
    }

    async fn sofi_route(
        &self,
        i: &AppInvoke,
        set: &crate::sdk::storage_set::StorageSet,
    ) -> AppResult {
        const ROUTE: &str = "sofi.route";
        let req: generated::SofiRouteRequest = match request(i) {
            Ok(r) => r,
            Err(e) => return err(e),
        };
        let intent = match (|| -> Result<TradeIntent, String> {
            if req.vault_ids.is_empty() || req.vault_ids.len() > ROUTE_MAX_LEGS {
                return Err(format!("{ROUTE}: a route has 1..={ROUTE_MAX_LEGS} hops"));
            }
            let mut vault_ids = Vec::with_capacity(req.vault_ids.len());
            for v in &req.vault_ids {
                let v = d32(v, "vault_id", ROUTE)?;
                if vault_ids.contains(&v) {
                    return Err(format!("{ROUTE}: a route's vaults must be distinct"));
                }
                vault_ids.push(v);
            }
            trade_intent(
                vault_ids,
                &req.token_in_policy_commit,
                &req.token_out_policy_commit,
                &req.amount_in_entered,
                &req.min_amount_out_entered,
                ROUTE,
            )
        })() {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        match crate::sdk::sofi_flow::trade(&self.core_sdk, set, &intent).await {
            Ok(outcome) => position_response(outcome),
            Err(e) => err(format!("{ROUTE}: {e}")),
        }
    }

    async fn sofi_close(
        &self,
        i: &AppInvoke,
        set: &crate::sdk::storage_set::StorageSet,
    ) -> AppResult {
        const ROUTE: &str = "sofi.close";
        let req: generated::SofiCloseRequest = match request(i) {
            Ok(r) => r,
            Err(e) => return err(e),
        };
        let vault_id = match d32(&req.vault_id, "vault_id", ROUTE) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        match crate::sdk::sofi_flow::close(&self.core_sdk, set, &CloseIntent { vault_id }).await {
            Ok(outcome) => position_response(outcome),
            Err(e) => err(format!("{ROUTE}: {e}")),
        }
    }

    async fn sofi_relay(
        &self,
        i: &AppInvoke,
        set: &crate::sdk::storage_set::StorageSet,
    ) -> AppResult {
        const ROUTE: &str = "sofi.relay";
        let req: generated::SofiRelayRequest = match request(i) {
            Ok(r) => r,
            Err(e) => return err(e),
        };
        let intent = match (|| -> Result<RelayIntent, String> {
            Ok(RelayIntent {
                trader_genesis: d32(&req.trader_genesis, "trader_genesis", ROUTE)?,
                trader_device_id: d32(&req.trader_device_id, "trader_device_id", ROUTE)?,
                position: req.position,
            })
        })() {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        match crate::sdk::sofi_flow::relay(set, &intent).await {
            Ok(done) => pack_envelope_ok(generated::envelope::Payload::SofiRelayResponse(
                generated::SofiRelayResponse {
                    cells_written: done.cells_written,
                },
            )),
            Err(e) => err(format!("{ROUTE}: {e}")),
        }
    }

    async fn sofi_vaults(&self, set: &crate::sdk::storage_set::StorageSet) -> AppResult {
        const ROUTE: &str = "sofi.vaults";
        let owned = match crate::sdk::sofi_flow::owned_vaults(&self.core_sdk, set).await {
            Ok(owned) => owned,
            Err(e) => return err(format!("{ROUTE}: {e}")),
        };
        let mut vaults = Vec::with_capacity(owned.len());
        for v in owned {
            let row = (|| -> Result<generated::SofiOwnedVaultV1, String> {
                let (token_a_symbol, ..) = token_of_commit(&v.token_a_policy_commit)
                    .map_err(|e| format!("{ROUTE}: {e}"))?;
                let (token_b_symbol, ..) = token_of_commit(&v.token_b_policy_commit)
                    .map_err(|e| format!("{ROUTE}: {e}"))?;
                let status = match v.status {
                    dsm::sofi::wire::VAULT_STATUS_ACTIVE => generated::SofiVaultStatus::Active,
                    dsm::sofi::wire::VAULT_STATUS_RETIRED => generated::SofiVaultStatus::Retired,
                    other => {
                        return Err(format!(
                            "{ROUTE}: vault status {other:#06x} is not declared"
                        ))
                    }
                };
                // The account's own name for the vault; a vault it never named
                // is the wire's empty label.
                let label: String = crate::storage::client_db::sofi_vault_head::label(&v.vault_id)
                    .map_err(|e| format!("{ROUTE}: {e}"))?
                    .into_iter()
                    .collect();
                Ok(generated::SofiOwnedVaultV1 {
                    vault_id: v.vault_id.to_vec(),
                    token_a_policy_commit: v.token_a_policy_commit.to_vec(),
                    token_b_policy_commit: v.token_b_policy_commit.to_vec(),
                    token_a_symbol,
                    token_b_symbol,
                    reserve_a: v.reserve_a,
                    reserve_b: v.reserve_b,
                    reserve_a_display: shown(v.reserve_a, &v.token_a_policy_commit, ROUTE)?,
                    reserve_b_display: shown(v.reserve_b, &v.token_b_policy_commit, ROUTE)?,
                    fee_bps: v.fee_bps,
                    generation: v.generation,
                    status: status as i32,
                    label,
                })
            })();
            match row {
                Ok(row) => vaults.push(row),
                Err(e) => return err(e),
            }
        }
        pack_envelope_ok(generated::envelope::Payload::SofiVaultsResponse(
            generated::SofiVaultsResponse { vaults },
        ))
    }

    async fn sofi_resolve(&self, set: &crate::sdk::storage_set::StorageSet) -> AppResult {
        match crate::sdk::sofi_flow::resolve(&self.core_sdk, set).await {
            Ok(outcome) => position_response(outcome),
            Err(e) => err(format!("sofi.resolve: {e}")),
        }
    }
}
