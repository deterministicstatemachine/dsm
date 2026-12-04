// SPDX-License-Identifier: MIT OR Apache-2.0

//! The wallet's side of DSM Connect (DSM Amendment A11), apart from the
//! routes: verifying an offer, rendering scopes and requests for the player,
//! and the background listener that keeps connected applications' requests
//! flowing while the wallet runs.
//!
//! The listener only asks the installed app router for `connect.sync`, the
//! same route a screen may call: every request is decided against its grant
//! and carried out by the router's own production routes, exactly as if the
//! player had started it by hand. While the wallet is locked nothing is
//! carried out; requests wait for it to open.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use dsm::types::proto as generated;
use prost::Message;

use super::d32;
use super::grant::{scopes_from_wire, Request, Scope, ScopeKind};
use super::signed::own_network;
use dsm::connect::{canonical, card_identity, offer_digest, verify, CardIdentity, Signed};
use crate::util::text_id::encode_base32_crockford;

/// The longest display name an offer may carry.
pub const MAX_DISPLAY_NAME: usize = 64;

/// An offer whose digest, encoding, card and signature checked.
#[derive(Debug, Clone)]
pub struct VerifiedOffer {
    pub digest: [u8; 32],
    pub body: generated::AppConnectOfferBodyV1,
    pub app: CardIdentity,
    pub scopes: Vec<Scope>,
    pub anchors: Vec<[u8; 32]>,
}

/// Check an offer served at `endpoint` as the one a code named by `digest`:
/// its bytes hash to the digest, are canonical, name the endpoint, carry a
/// card whose AK derives its device on this device's network, and are signed
/// under that AK as an offer.
pub fn verify_offer(
    offer: &generated::AppConnectOfferV1,
    endpoint: &str,
    digest: &[u8; 32],
) -> Result<VerifiedOffer, String> {
    if &offer_digest(&offer.body) != digest {
        return Err("the endpoint served another offer than the code names".into());
    }
    let body: generated::AppConnectOfferBodyV1 = canonical(&offer.body, "the offer")?;
    if body.endpoint != endpoint {
        return Err("the offer names another endpoint than the code".into());
    }
    let name = body.display_name.trim();
    if name.is_empty() || body.display_name.len() > MAX_DISPLAY_NAME {
        return Err(format!(
            "an application's name is 1 to {MAX_DISPLAY_NAME} bytes"
        ));
    }
    d32(&body.nonce, "the offer's nonce")?;
    let card = body
        .app_card
        .as_ref()
        .ok_or_else(|| "the offer carries no contact card".to_string())?;
    let app = card_identity(card, &body.app_att_a, &own_network()?)?;
    verify(Signed::Offer, &offer.body, &app.ak, &offer.signature)?;
    let scopes = scopes_from_wire(&body.scopes)?;
    let mut anchors = Vec::with_capacity(body.token_anchors.len());
    for a in &body.token_anchors {
        let a = d32(a, "an offered anchor")?;
        if anchors.contains(&a) {
            return Err("the offer names one anchor twice".into());
        }
        anchors.push(a);
    }
    Ok(VerifiedOffer {
        digest: *digest,
        body,
        app,
        scopes,
        anchors,
    })
}

/// The grant a session's signed accept body carries.
pub fn granted_scopes(accept_body: &[u8]) -> Result<Vec<Scope>, String> {
    let body: generated::AppConnectAcceptBodyV1 = canonical(accept_body, "the stored accept")?;
    scopes_from_wire(&body.granted)
}

/// How many requests that move nothing the signed grant allows over the
/// session's life (SA-78).
pub fn granted_free_requests(accept_body: &[u8]) -> Result<u32, String> {
    let body: generated::AppConnectAcceptBodyV1 = canonical(accept_body, "the stored accept")?;
    Ok(body.free_requests)
}

/// A token as the player reads it: its symbol and an amount in its decimals,
/// or its anchor's first characters while this device has not rooted it.
/// An amount as the player reads it, by what this device has rooted.
pub fn amount_text(policy_commit: &[u8; 32], amount: u64) -> String {
    amount_of(policy_commit, amount, &Names::new())
}

fn amount_of(policy_commit: &[u8; 32], amount: u64, names: &Names) -> String {
    match name_of(policy_commit, names) {
        Some((symbol, decimals)) => format!(
            "{} {symbol}",
            crate::handlers::wallet_routes::format_base_units_for_display(amount, decimals)
        ),
        None => format!("{amount} smallest units of {}", short(policy_commit)),
    }
}

/// Tokens the approval screen names before this device has rooted them:
/// each one's ticker and decimals from a policy fetched and re-hashed to its
/// anchor. For display only; nothing is adopted.
pub type Names = BTreeMap<[u8; 32], (String, u32)>;

/// A token's ticker and decimals: as this device has rooted it, or as
/// `names` carries it.
fn name_of(policy_commit: &[u8; 32], names: &Names) -> Option<(String, u32)> {
    match crate::handlers::wallet_routes::token_of_commit(policy_commit) {
        Ok(named) => Some(named),
        Err(..) => names.get(policy_commit).cloned(),
    }
}

fn symbol_of(policy_commit: &[u8; 32], names: &Names) -> String {
    match name_of(policy_commit, names) {
        Some((symbol, _)) => symbol,
        None => short(policy_commit),
    }
}

/// The first eight Base32 characters of a 32-byte id.
pub fn short(id: &[u8; 32]) -> String {
    encode_base32_crockford(id).chars().take(8).collect()
}

/// One scope, as the approval screen lists it.
pub fn describe_scope(scope: &Scope, names: &Names) -> String {
    let caps = |s: &Scope| {
        s.caps
            .iter()
            .map(|c| {
                format!(
                    "up to {} a time, {} in all",
                    amount_of(&c.policy_commit, c.per_request, names),
                    amount_of(&c.policy_commit, c.total, names)
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    match scope.kind {
        ScopeKind::AcceptIssued => "Receive objects this app issues".to_string(),
        ScopeKind::Contacts => {
            "See which of your contacts are here: their DSM IDs, not their names".to_string()
        }
        ScopeKind::Pay => format!("Send this app: {}", caps(scope)),
        ScopeKind::Swap => match scope.policy_commits.as_slice() {
            [a, b] => format!(
                "Trade between {} and {}: {}",
                symbol_of(a, names),
                symbol_of(b, names),
                caps(scope)
            ),
            other => format!("Trade among {} objects: {}", other.len(), caps(scope)),
        },
        ScopeKind::Escrow => format!("Lock stakes for matches: {}", caps(scope)),
        ScopeKind::AppCell => {
            "Sign and store changes to this app's shared state, as you".to_string()
        }
        ScopeKind::Contribute => format!(
            "Commit what you own to what this app names, yours to take back: {}",
            caps(scope)
        ),
        ScopeKind::Duel => {
            let programs: Vec<String> = scope
                .programs
                .iter()
                .map(crate::sdk::outcome_programs::program_text)
                .collect();
            format!(
                "Stake {}, in battles decided by program {}, and play your moves",
                caps(scope),
                programs.join(" or ")
            )
        }
        ScopeKind::Holdings => {
            let named: Vec<String> = scope
                .policy_commits
                .iter()
                .map(|c| symbol_of(c, names))
                .collect();
            if named.is_empty() {
                "Prove what you own of objects this app issued".to_string()
            } else {
                format!(
                    "Prove what you own of {} and of objects this app issued",
                    named.join(", ")
                )
            }
        }
    }
}

/// The most contacts one answer shares.
pub const MAX_SHARED_CONTACTS: usize = 1024;

/// What a CONTACTS request shares (DSM Amendment A16): each contact's device
/// id, once, in the order the wallet keeps them, without the accounts of the
/// applications this wallet connected to. Nothing else about a contact
/// leaves the wallet: no alias, key, chain tip or balance.
pub fn contacts_to_share(
    device_ids: impl IntoIterator<Item = Vec<u8>>,
    apps: &BTreeSet<[u8; 32]>,
) -> generated::ConnectContactsResultV1 {
    let mut shared: Vec<[u8; 32]> = Vec::new();
    for id in device_ids {
        let id: [u8; 32] = match id.as_slice().try_into() {
            Ok(id) => id,
            // Not a device id: no identity to share.
            Err(..) => continue,
        };
        if apps.contains(&id) || shared.contains(&id) {
            continue;
        }
        shared.push(id);
        if shared.len() == MAX_SHARED_CONTACTS {
            break;
        }
    }
    generated::ConnectContactsResultV1 {
        contacts: shared
            .into_iter()
            .map(|device_id| generated::ConnectContactV1 {
                device_id: device_id.to_vec(),
            })
            .collect(),
    }
}

/// One request, as the pending list and the log render it.
pub fn describe_request(request: &Request) -> String {
    // A request names tokens this device rooted when it approved the grant.
    let none = Names::new();
    match request {
        Request::AcceptIssued { anchor } => format!("Receive object {}", short(anchor)),
        Request::Pay {
            policy_commit,
            amount,
            memo,
        } => {
            let sent = amount_of(policy_commit, *amount, &none);
            match memo.trim() {
                "" => format!("Send {sent}"),
                memo => format!("Send {sent} for {memo}"),
            }
        }
        Request::Quote {
            token_in,
            token_out,
            amount_in,
            ..
        } => format!(
            "Price {} in {}",
            amount_of(token_in, *amount_in, &none),
            symbol_of(token_out, &none)
        ),
        Request::Swap {
            token_in,
            token_out,
            amount_in,
            min_amount_out,
            ..
        } => format!(
            "Trade {} for at least {}",
            amount_of(token_in, *amount_in, &none),
            amount_of(token_out, *min_amount_out, &none)
        ),
        Request::Holdings { policy_commits } => format!(
            "Prove what you own of {}",
            policy_commits
                .iter()
                .map(|c| symbol_of(c, &none))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Request::EscrowLock(lock) => {
            let staked = amount_of(&lock.policy_commit, lock.amount, &none);
            match lock.memo.trim() {
                "" => format!("Lock {staked} for a match"),
                memo => format!("Lock {staked} for a match ({memo})"),
            }
        }
        Request::EscrowRelease { vault_ids } => match vault_ids.len() {
            1 => "Collect a match result".to_string(),
            n => format!("Collect a match result ({n} stakes)"),
        },
        Request::Contribute(asked) => {
            let committed = amount_of(&asked.policy_commit, asked.amount, &none);
            match asked.memo.trim() {
                "" => format!("Commit {committed}, yours to take back"),
                memo => format!("Commit {committed}, yours to take back ({memo})"),
            }
        }
        Request::AppCellWrite(asked) => format!(
            "Sign a change to this app's shared state ({} bytes)",
            asked.payload.len()
        ),
        Request::ContributionRelease { vault_ids } => match vault_ids.len() {
            1 => "Take a contribution back".to_string(),
            n => format!("Take {n} contributions back"),
        },
        Request::DuelSessionKey { .. } => "Name your key for a battle".to_string(),
        Request::DuelLock(lock) => {
            let staked = amount_of(&lock.policy_commit, lock.amount, &none);
            let by = crate::sdk::outcome_programs::program_text(&lock.program);
            match lock.memo.trim() {
                "" => format!("Stake {staked} in a battle decided by program {by}"),
                memo => format!("Stake {staked} in a battle decided by program {by} ({memo})"),
            }
        }
        Request::DuelReady { match_cell, .. } => {
            format!("Ready for battle {}", short(match_cell))
        }
        Request::DuelWithdraw { match_cell } => {
            format!("Withdraw from battle {}", short(match_cell))
        }
        Request::DuelSign { match_cell, .. } => {
            format!("Play a move in battle {}", short(match_cell))
        }
        Request::DuelSettle { match_cell, .. } => {
            format!("Settle battle {}", short(match_cell))
        }
        Request::DuelCollect { vault_ids } => match vault_ids.len() {
            1 => "Collect a battle result".to_string(),
            n => format!("Collect a battle result ({n} stakes)"),
        },
        Request::Sign { statement } => format!("Sign this: \"{statement}\""),
        Request::Contacts => "Share your contacts' DSM IDs".to_string(),
        // The amount is the application's text: it is shown on the escrow
        // screen, where the wallet reads it, and not here.
        Request::EscrowTerms(terms) => format!(
            "Lock an escrow in {} with {} outcome{}: check every term on your escrow screen",
            symbol_of(&terms.policy_commit, &none),
            terms.outcomes.len(),
            if terms.outcomes.len() == 1 { "" } else { "s" }
        ),
        // A token is named by its ticker and its address's first characters:
        // two tokens can share a ticker.
        Request::VaultOpen(open) => {
            let token = |t: &[u8; 32]| format!("{} {}", symbol_of(t, &none), short(t));
            format!(
                "Open a liquidity vault of yours with {} {} and {} {}, at a fee of {}.{:02}%",
                open.reserve_a_entered,
                token(&open.token_a),
                open.reserve_b_entered,
                token(&open.token_b),
                open.fee_bps / 100,
                open.fee_bps % 100
            )
        }
        Request::VaultClose { vault_id } => format!(
            "Close your liquidity vault {}: everything in it comes back to you",
            short(vault_id)
        ),
        Request::EscrowDecide { vault_id, outcome } => {
            format!("Decide escrow {} as \"{outcome}\"", short(vault_id))
        }
        Request::EscrowCollect { vault_id } => format!(
            "Collect escrow {}: what it pays you comes to you",
            short(vault_id)
        ),
        // The whole address, so the person can compare it with the one the
        // application's page shows: two tokens can share a ticker.
        Request::TokenAdd { anchor } => format!(
            "Add token {} to your wallet, so it can hold and receive it",
            encode_base32_crockford(anchor)
        ),
    }
}

/// The tokens on this device whose committed policy names `app_device_id` as
/// its creating device.
pub fn issued_by(app_device_id: &[u8; 32]) -> Result<BTreeSet<[u8; 32]>, String> {
    let rows = crate::storage::client_db::token_registry::all_tokens()
        .map_err(|e| format!("the object registry: {e}"))?;
    let mut issued = BTreeSet::new();
    for row in rows {
        if &row.creator_device_id == app_device_id {
            issued.insert(row.policy_commit);
        }
    }
    Ok(issued)
}

/// The memo a payment to a connected application carries: the session and
/// request it answers, then what it is for. It rides inside the transfer's
/// terms, which the signed operation commits to, so the application reads it
/// from the transfer it accepted, never from the relay.
pub fn payment_memo(session_id: &[u8; 32], seq: u64, memo: &str) -> String {
    let what: String = memo.trim().chars().take(96).collect();
    format!("{} {what}", payment_ref(session_id, seq))
        .trim_end()
        .to_string()
}

/// The reference a payment memo starts with.
pub fn payment_ref(session_id: &[u8; 32], seq: u64) -> String {
    format!("dsm-connect:{}:{seq}", encode_base32_crockford(session_id))
}

// ------------------------------- the listener -------------------------------

/// The running listener, if one is.
static LISTENER: once_cell::sync::Lazy<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>> =
    once_cell::sync::Lazy::new(|| std::sync::Mutex::new(None));

/// How long to wait after a cycle that could not run before the next one.
const RETRY_AFTER: Duration = Duration::from_secs(3);

/// The least time from the start of one sync cycle to the start of the next.
/// The relay's long poll paces a cycle that waits on it; one that does not —
/// a request held for the player, which asks the relay nothing, or a relay
/// that answers at once — would otherwise run back to back (SA-82). A
/// transport pace, never a verdict.
const MIN_CYCLE: Duration = Duration::from_secs(1);

/// Start the listener unless one is running. It ends by itself once no
/// application is connected, and empties its slot as it does; approving one
/// starts it again.
pub fn start_listener() -> Result<(), String> {
    // The two-device harness drives `connect.sync` itself, one device at a
    // time, as it drives `storage.sync`: no background task runs behind it.
    #[cfg(test)]
    if crate::sdk::inbox_poller::background_held() {
        return Ok(());
    }
    let mut slot = LISTENER
        .lock()
        .map_err(|e| format!("the connect listener's slot: {e}"))?;
    if let Some(handle) = slot.as_ref() {
        if !handle.is_finished() {
            return Ok(());
        }
    }
    *slot = Some(crate::runtime::get_runtime().spawn(listen()));
    Ok(())
}

/// Whether any application is connected: its requests can arrive at any time.
pub fn any_connected() -> Result<bool, String> {
    Ok(crate::storage::client_db::connect::sessions()
        .map_err(|e| format!("the connected applications: {e}"))?
        .iter()
        .any(|s| s.connected == crate::storage::client_db::connect::SessionStatus::Connected))
}

/// Start the listener when the wallet starts again with an application still
/// connected: approving or answering one starts it otherwise.
pub fn resume_listener() -> Result<(), String> {
    if any_connected()? {
        start_listener()?;
    }
    Ok(())
}

/// What one sync cycle came to.
enum Cycle {
    /// The cycle ran and answered every connected application's session.
    Sessions(Vec<generated::ConnectSessionV1>),
    /// No cycle ran: why.
    NotRun(String),
}

/// Whether no session's sync completed in a cycle that answered `sessions`:
/// every relay down or refusing. The listener then waits [`RETRY_AFTER`].
fn none_completed(sessions: &[generated::ConnectSessionV1]) -> bool {
    sessions
        .iter()
        .all(|session| !session.last_error.is_empty())
}

async fn listen() {
    log::info!("[connect] listener started");
    loop {
        listen_with(sync_cycle).await;
        match stop_unless_connected() {
            Ok(Ending::Stopped) => break,
            Ok(Ending::RunsOn) => {
                log::info!(
                    "[connect] an application connected as the listener stopped: it runs on"
                );
            }
            Err(e) => {
                log::warn!("[connect] listener stopped: {e}");
                return;
            }
        }
    }
    log::info!("[connect] listener stopped: no application is connected");
}

/// What the listener came to once its cycles found no application connected.
enum Ending {
    /// No application is connected: the slot is empty and the listener ends.
    Stopped,
    /// An application connected meanwhile: the listener runs on.
    RunsOn,
}

/// Decide, under the slot's lock, whether the listener stops: it stops, and
/// empties the slot, only while no application is connected. A cycle that read
/// no session can end after an approval stored one and called
/// [`start_listener`], which found this listener still running and started
/// none; the decision is read again here so that approval is never left with
/// nothing listening. An approval that comes after finds the slot empty and
/// starts a new listener.
fn stop_unless_connected() -> Result<Ending, String> {
    let mut slot = LISTENER
        .lock()
        .map_err(|e| format!("the connect listener's slot: {e}"))?;
    if any_connected()? {
        return Ok(Ending::RunsOn);
    }
    *slot = None;
    Ok(Ending::Stopped)
}

/// Run `cycle` over and over until one answers that no application is
/// connected. Each cycle runs beside a [`MIN_CYCLE`] pause and the next
/// starts once both have ended, so no two cycles start closer together; a
/// cycle in which no session's sync completed waits [`RETRY_AFTER`] more.
async fn listen_with<F, C>(cycle: F)
where
    F: Fn() -> C,
    C: core::future::Future<Output = Cycle>,
{
    loop {
        let (answered, ()) = tokio::join!(cycle(), tokio::time::sleep(MIN_CYCLE));
        match answered {
            Cycle::Sessions(sessions) if sessions.is_empty() => break,
            Cycle::Sessions(sessions) if none_completed(&sessions) => {
                tokio::time::sleep(RETRY_AFTER).await;
            }
            Cycle::Sessions(_) => {}
            Cycle::NotRun(why) => {
                log::warn!("[connect] a sync cycle did not run: {why}");
                tokio::time::sleep(RETRY_AFTER).await;
            }
        }
    }
}

/// One sync cycle: `connect.sync` through the router, unless the wallet is
/// locked.
async fn sync_cycle() -> Cycle {
    // The router is invoked here, not through the ingress, so the lock is
    // read here: while the wallet is locked no request is fetched or run
    // (SA-18). `connect.sync` holds every request back while it is locked
    // too; this keeps the listener from cycling the relay meanwhile.
    match crate::sdk::session_manager::lock_holds() {
        Ok(None) => {}
        Ok(Some(..)) => return Cycle::NotRun("the wallet is locked".into()),
        Err(e) => return Cycle::NotRun(format!("the session lock could not be read: {e}")),
    }
    let Some(router) = crate::bridge::app_router() else {
        return Cycle::NotRun("no router yet".into());
    };
    let result = router
        .invoke(crate::bridge::AppInvoke {
            method: "connect.sync".into(),
            args: Vec::new(),
        })
        .await;
    if !result.success {
        return Cycle::NotRun(format!("{:?}", result.error_message));
    }
    match crate::handlers::response_helpers::decode_local_envelope(&result.data) {
        Ok(generated::Envelope {
            payload:
                Some(generated::envelope::Payload::ConnectReply(generated::ConnectReplyV1 {
                    reply: Some(generated::connect_reply_v1::Reply::Sessions(s)),
                })),
            ..
        }) => Cycle::Sessions(s.sessions),
        other => Cycle::NotRun(format!("it answered {other:?}, not the sessions")),
    }
}

/// Encode an `AppResponseV1` the wallet signed over `body`.
pub fn signed_response(body: &generated::AppResponseBodyV1) -> Result<Vec<u8>, String> {
    let bytes = body.encode_to_vec();
    let signature = super::signed::sign_own(Signed::Response, &bytes)?;
    Ok(generated::AppResponseV1 {
        body: bytes,
        signature,
    }
    .encode_to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payment_memo_names_its_session_and_request() {
        let session = [3u8; 32];
        let memo = payment_memo(&session, 7, "1 capsule");
        assert!(memo.starts_with(&payment_ref(&session, 7)));
        assert!(memo.ends_with("1 capsule"));
        assert_ne!(payment_ref(&session, 7), payment_ref(&session, 8));
        assert_eq!(payment_memo(&session, 7, "  "), payment_ref(&session, 7));
    }

    /// SA-82. The listener never starts cycles faster than one a
    /// `MIN_CYCLE`: cycles that answer at once — a request held for the
    /// player asks the relay nothing — are paced, not run back to back, and
    /// cycles in which every session failed wait `RETRY_AFTER` more. Two and
    /// a half intervals of cycles that each answer at once run three, where
    /// unpaced they ran without end.
    /// MUTATION CONTROL: dropping the pause beside each cycle turns this red.
    #[tokio::test]
    async fn the_listener_never_cycles_faster_than_its_minimum_interval() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let healthy = generated::ConnectSessionV1::default();
        let failing = generated::ConnectSessionV1 {
            last_error: "the relay did not answer".into(),
            ..Default::default()
        };
        assert!(none_completed(std::slice::from_ref(&failing)));
        assert!(!none_completed(std::slice::from_ref(&healthy)));
        assert!(!none_completed(&[failing, healthy.clone()]));

        let cycles = std::sync::Arc::new(AtomicUsize::new(0));
        let counted = cycles.clone();
        let listener = tokio::spawn(async move {
            listen_with(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                let sessions = vec![healthy.clone()];
                async move { Cycle::Sessions(sessions) }
            })
            .await
        });
        tokio::time::sleep(MIN_CYCLE * 5 / 2).await;
        listener.abort();
        let ran = cycles.load(Ordering::SeqCst);
        assert!(ran <= 3, "{ran} cycles ran in two and a half intervals");
        assert!(ran >= 1, "the listener ran no cycle");
    }

    /// DSM Amendment A16: a contacts answer is each contact's device id,
    /// once, without the connected applications' accounts, never anything
    /// that is not a device id, and never more than MAX_SHARED_CONTACTS.
    #[test]
    fn a_contacts_answer_shares_device_ids_only_and_never_an_application() {
        let ann = vec![0xA1; 32];
        let bob = vec![0xB2; 32];
        let game = [0x9A; 32];
        let apps: BTreeSet<[u8; 32]> = [game].into_iter().collect();
        let shared = contacts_to_share(
            [
                ann.clone(),
                game.to_vec(),
                vec![0xC3; 5],
                bob.clone(),
                ann.clone(),
            ],
            &apps,
        );
        let ids: Vec<Vec<u8>> = shared.contacts.into_iter().map(|c| c.device_id).collect();
        assert_eq!(ids, vec![ann, bob]);

        let many = (0..MAX_SHARED_CONTACTS + 5).map(|i| {
            let mut id = vec![0; 30];
            id.extend_from_slice(&(i as u16).to_be_bytes());
            id
        });
        assert_eq!(
            contacts_to_share(many, &BTreeSet::new()).contacts.len(),
            MAX_SHARED_CONTACTS
        );
    }
}
