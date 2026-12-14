// SPDX-License-Identifier: MIT OR Apache-2.0
//! System, state, and sys route handlers.

use dsm::types::proto as generated;
use prost::Message;

use crate::bridge::{AppInvoke, AppQuery, AppResult};
use super::app_router_impl::AppRouterImpl;
use super::response_helpers::{pack_envelope_ok, pack_bytes_ok, err};

/// system.generateMnemonic — return a fresh BIP39 mnemonic for display/backup at wallet creation.
/// Stateless: the wallet seed is derived + cached at `system.createGenesisV2` time.
pub(crate) fn handle_generate_mnemonic_query() -> AppResult {
    match crate::sdk::recovery_sdk::RecoverySDK::generate_mnemonic() {
        Ok(m) => pack_bytes_ok(m.into_bytes()),
        Err(e) => err(format!("system.generateMnemonic: {e}")),
    }
}

/// system.createGenesisV2 — canonical mnemonic-rooted wallet creation
/// (GenesisEntropyProfile::MnemonicV3). The BIP39 mnemonic is the sole root: derive `wallet_seed`,
/// cache it in the unlocked session, then run `create_genesis_v3_self_attested` and install the
/// resulting GenesisState. Nothing is persisted but public values (no s0, no Smaster). Fails
/// closed if the wallet seed cannot be derived/cached.
pub(crate) fn handle_create_genesis_v2(args: &[u8]) -> AppResult {
    let pack = match generated::ArgPack::decode(args) {
        Ok(p) => p,
        Err(e) => return err(format!("decode ArgPack failed: {e}")),
    };
    if pack.codec != generated::Codec::Proto as i32 {
        return err("system.createGenesisV2: ArgPack.codec must be PROTO".into());
    }
    let req = match generated::WalletCreateGenesisV2Request::decode(&*pack.body) {
        Ok(r) => r,
        Err(e) => return err(format!("decode WalletCreateGenesisV2Request failed: {e}")),
    };
    if req.mnemonic.trim().is_empty() {
        return err("system.createGenesisV2: mnemonic is required".into());
    }
    // A new identity is rooted only in a phrase this process generated from the OS CSPRNG
    // (24 words, 256 bits). A typed-in phrase proves nothing about its entropy; restoring an
    // existing identity is `system.restoreFromPhrase`.
    let generated_here =
        match crate::sdk::recovery_sdk::RecoverySDK::is_generated_mnemonic(&req.mnemonic) {
            Ok(here) => here,
            Err(e) => return err(format!("system.createGenesisV2: {e}")),
        };
    if !generated_here {
        return err(
            "system.createGenesisV2: a new wallet's phrase must be the one system.generateMnemonic \
             produced in this session; generate a phrase and create the wallet from it"
                .into(),
        );
    }
    // The network this build's root register is pinned for. The caller does
    // not choose which network a wallet joins.
    let network_id = match std::str::from_utf8(dsm::economic::register::BETA_NETWORK_ID) {
        Ok(network) => network.to_string(),
        Err(e) => {
            return err(format!(
                "system.createGenesisV2: the network id is not text: {e}"
            ))
        }
    };

    // FAIL CLOSED on re-genesis: one wallet identity per process/app-data. The full router,
    // ContactManager, and SDK context all snapshot the identity when they are built — a second
    // successful genesis in the same process would rewrite AppState/persisted genesis to a NEW
    // identity while those keep serving the OLD one (silent split-brain, and the user's newly
    // backed-up mnemonic would not recover the chain actually being advanced). This guard sits
    // BEFORE derive_and_cache_key so a rejected retry can't clobber the cached wallet seed either.
    // (A retry after a genuine mid-genesis failure is still possible: the error paths below roll
    // has_identity back.)
    if crate::sdk::app_state::AppState::get_has_identity() {
        return err(
            "system.createGenesisV2: an identity already exists on this device; wipe app data or \
             restore instead of re-running genesis (fail closed)"
                .into(),
        );
    }

    // Genesis v2 lifecycle rail: drive the frontend securing screen through the SAME native
    // events as the legacy bootstrap path (EventBridge maps these to `genesis.securing-device*`
    // topics the useGenesisFlow hook already renders). The frontend is pure rendering — progress
    // truth lives here. Emission is best-effort: a failed WebView dispatch must never fail the
    // wallet creation itself.
    use crate::generated::genesis_lifecycle_event::Kind as LifecycleKind;
    let emit = |kind: LifecycleKind, progress: u32| {
        emit_lifecycle("system.createGenesisV2", kind, progress)
    };
    let _securing = Securing::begin();
    emit(LifecycleKind::GenesisKindStarted, 0);
    emit(LifecycleKind::GenesisKindSecuringDevice, 0);

    // 1. Derive + cache the wallet seed from the mnemonic (the unlocked-session secret).
    if let Err(e) = crate::sdk::recovery_sdk::RecoverySDK::derive_and_cache_key(&req.mnemonic) {
        return err(format!(
            "system.createGenesisV2: wallet seed derivation failed: {e}"
        ));
    }
    let wallet_seed = match crate::sdk::recovery_sdk::RecoverySDK::get_cached_wallet_seed() {
        Some(s) => s,
        None => {
            return err(
                "system.createGenesisV2: wallet seed unavailable after unlock (fail closed)".into(),
            )
        }
    };
    emit(LifecycleKind::GenesisKindSecuringProgress, 30);

    // 2. Canonical mnemonic-rooted Genesis v3 (self-attested AttA; G commits the GRK).
    let aph = dsm::core::identity::genesis_v2::genesis_authority_policy_hash();
    let inputs =
        crate::sdk::identity_presentation::OwnerIdentityInputs::beta(network_id.as_bytes());
    let outcome = match dsm::core::identity::genesis::create_genesis_v3_self_attested(
        &wallet_seed,
        inputs.network_id,
        inputs.wallet_index,
        inputs.device_slot,
        inputs.genesis_version,
        &aph,
    ) {
        Ok(o) => o,
        Err(e) => {
            return err(format!(
                "system.createGenesisV2: genesis derivation failed: {e}"
            ))
        }
    };
    emit(LifecycleKind::GenesisKindSecuringProgress, 60);

    // 3–5. Install the genesis state, persist the public record and install the identity.
    let installed = match install_wallet_genesis(&outcome, &wallet_seed, &network_id) {
        Ok(installed) => installed,
        Err(e) => return err(format!("system.createGenesisV2: {e}")),
    };
    let devid = installed.device_id;
    let g = installed.genesis;
    let ak_pk = installed.ak_public_key;
    let smt_root = installed.smt_root;
    let device_id_b32 = crate::util::text_id::encode_base32_crockford(&devid);
    // Any failure from here on must roll the identity mark back before returning the error
    // envelope: Kotlin publishes a session snapshot after EVERY createGenesisV2 response, and
    // with has_identity left true a failed genesis would compute phase=wallet_ready — landing the
    // user on a wallet screen whose router never came up (fail-open). Rolled back, the snapshot
    // honestly reports needs_genesis and the user can retry.
    emit(LifecycleKind::GenesisKindSecuringProgress, 85);

    if let Err(e) = bring_up_wallet("system.createGenesisV2", &device_id_b32, &g) {
        return rolled_back_error(e);
    }

    // Success rail (mirrors finalize_bootstrap_core): complete → ok. The wallet_ready screen
    // transition itself rides the fresh session snapshot Kotlin publishes after this response.
    emit(LifecycleKind::GenesisKindSecuringComplete, 0);
    emit(LifecycleKind::GenesisKindOk, 0);

    // 6. Return the genesis envelope.
    let resp = generated::GenesisCreated {
        device_id: devid.to_vec(),
        genesis_hash: Some(generated::Hash32 { v: g.to_vec() }),
        public_key: ak_pk,
        smt_root: Some(generated::Hash32 {
            v: smt_root.to_vec(),
        }),
        genesis_nonce: outcome.genesis_nonce.to_vec(),
        network_id,
    };
    pack_envelope_ok(generated::envelope::Payload::GenesisCreatedResponse(resp))
}

/// system.restoreFromPhrase — a wallet that exists on the network, restored on this device from
/// its 24 words (owner, 2026-11-19: "It needs to come back from the network then."). The SAME
/// identity: the phrase re-derives the wallet's genesis, device id and keys exactly as
/// `system.createGenesisV2` derived them. Before anything is installed, the network must hold this
/// wallet's directory entry naming exactly that identity. Then its own register is re-verified from
/// its activation root to its head and its leaves folded from every step's witness, so the wallet
/// comes back at its last online balance; a register that does not reach its head rolls the
/// identity back. Its contacts come back from the latest backup taken at exactly the register's
/// head, and each offline account from that backup advanced through its origin cells; Connect
/// sessions, local history and anything since the last backup do not.
pub(crate) async fn handle_restore_from_phrase(args: &[u8]) -> AppResult {
    const ROUTE: &str = "system.restoreFromPhrase";
    let pack = match generated::ArgPack::decode(args) {
        Ok(p) => p,
        Err(e) => return err(format!("decode ArgPack failed: {e}")),
    };
    if pack.codec != generated::Codec::Proto as i32 {
        return err(format!("{ROUTE}: ArgPack.codec must be PROTO"));
    }
    let req = match generated::WalletCreateGenesisV2Request::decode(&*pack.body) {
        Ok(r) => r,
        Err(e) => return err(format!("decode the phrase request failed: {e}")),
    };
    if req.mnemonic.trim().is_empty() {
        return err(format!("{ROUTE}: the 24 words are required"));
    }
    let network_id = match std::str::from_utf8(dsm::economic::register::BETA_NETWORK_ID) {
        Ok(network) => network.to_string(),
        Err(e) => return err(format!("{ROUTE}: the network id is not text: {e}")),
    };
    // One wallet identity per app data, as for a new wallet: a restore never replaces one.
    if crate::sdk::app_state::AppState::get_has_identity() {
        return err(format!(
            "{ROUTE}: a wallet already exists on this device; wipe the app data before restoring"
        ));
    }

    // 1. The identity the phrase derives, held in memory only until the network confirms it.
    let wallet_seed = match crate::sdk::recovery_sdk::wallet_seed_from_mnemonic(&req.mnemonic) {
        Ok(seed) => zeroize::Zeroizing::new(seed),
        Err(e) => return err(format!("{ROUTE}: {e}")),
    };
    let aph = dsm::core::identity::genesis_v2::genesis_authority_policy_hash();
    let inputs =
        crate::sdk::identity_presentation::OwnerIdentityInputs::beta(network_id.as_bytes());
    let outcome = match dsm::core::identity::genesis::create_genesis_v3_self_attested(
        &*wallet_seed,
        inputs.network_id,
        inputs.wallet_index,
        inputs.device_slot,
        inputs.genesis_version,
        &aph,
    ) {
        Ok(o) => o,
        Err(e) => return err(format!("{ROUTE}: the identity the phrase derives: {e}")),
    };
    let g = outcome.state.hash;
    let devid = outcome.state.device_id;
    let ak_pk = outcome.state.signing_key.public_key.clone();

    // 2. The network holds this wallet: its directory entry, proving itself, names exactly the
    //    identity the phrase derived.
    let set = match crate::sdk::storage_set::canonical_set(network_id.as_bytes()) {
        Ok(set) => set,
        Err(e) => return err(format!("{ROUTE}: the network's storage set: {e}")),
    };
    let published = match crate::sdk::device_directory::read_entry(&set, &g, &devid).await {
        Ok(Some(read)) => read.entry,
        Ok(None) => {
            return err(format!(
                "{ROUTE}: no wallet made from these words is on the network; check the words, \
                 or create a new wallet"
            ))
        }
        Err(e) => {
            return err(format!(
                "{ROUTE}: reading this wallet's directory entry: {e}"
            ))
        }
    };
    if published.body.genesis != g
        || published.body.device_id != devid
        || published.body.ak_public_key != ak_pk
    {
        return err(format!(
            "{ROUTE}: the network's directory entry for this wallet names another key; nothing \
             was restored"
        ));
    }

    // 3. Install: the seed cached and sealed, the identity, and the published directory entry as
    //    this device's own. The register's walk below keeps what it reads under this identity.
    use crate::generated::genesis_lifecycle_event::Kind as LifecycleKind;
    let emit = |kind: LifecycleKind, progress: u32| emit_lifecycle(ROUTE, kind, progress);
    let _securing = Securing::begin();
    emit(LifecycleKind::GenesisKindStarted, 0);
    emit(LifecycleKind::GenesisKindSecuringDevice, 0);
    if let Err(e) = crate::sdk::recovery_sdk::RecoverySDK::derive_and_cache_key(&req.mnemonic) {
        return err(format!("{ROUTE}: wallet seed derivation failed: {e}"));
    }
    emit(LifecycleKind::GenesisKindSecuringProgress, 30);
    let installed = match install_wallet_genesis(&outcome, &*wallet_seed, &network_id) {
        Ok(installed) => installed,
        Err(e) => return err(format!("{ROUTE}: {e}")),
    };
    if let Err(e) = crate::storage::client_db::own_directory_entry::store(&published.encode()) {
        return rolled_back_error(format!(
            "{ROUTE}: keeping this wallet's directory entry: {e}"
        ));
    }
    // 4. Its last online balance: its own register re-verified to its head, its leaves folded.
    let lineage = match crate::sdk::economic_registers::replay_own_register(
        network_id.as_bytes().to_vec(),
        g,
        devid,
    )
    .await
    {
        Ok(lineage) => lineage,
        Err(e) => return rolled_back_error(format!("{ROUTE}: this wallet's register: {e}")),
    };
    match lineage.stop() {
        dsm::economic::peer_lineage::HeadStop::Head => {}
        dsm::economic::peer_lineage::HeadStop::Short(why) => {
            return rolled_back_error(format!(
                "{ROUTE}: this wallet's register is not decided past position {}: {why}; try \
                 again shortly",
                lineage.reached()
            ))
        }
    }

    // 5. Its contacts: the backup its device keeps in its one slot on the nodes (DSM Amendment
    //    A40), installed only when it is the wallet as it stood at the register's head. A slot the
    //    reads do not decide yet rolls the restore back, so contacts that are there are never
    //    given up.
    let keys = match crate::sdk::wallet_backup_flow::keys() {
        Ok(keys) => keys,
        Err(e) => return rolled_back_error(format!("{ROUTE}: the backup keys: {e}")),
    };
    let latest = match crate::sdk::wallet_backup_flow::latest(&set, (g, devid), &keys).await {
        Ok(latest) => latest,
        Err(e) => {
            return rolled_back_error(format!(
                "{ROUTE}: this wallet's backup: {e}; try again shortly"
            ))
        }
    };
    let installed_backup = match latest {
        Some((n, body)) => {
            if let Err(e) = crate::sdk::wallet_backup_flow::record_latest(n) {
                return rolled_back_error(format!("{ROUTE}: {e}"));
            }
            match installed.core.restore_from_backup(&lineage, &body) {
                Ok(()) => Some(n),
                Err(e) => {
                    log::warn!("{ROUTE}: backup {n} not installed, contacts stay off: {e}");
                    None
                }
            }
        }
        None => {
            log::info!("{ROUTE}: this wallet kept no backup on the nodes");
            None
        }
    };
    if installed_backup.is_none() {
        if let Err(e) = installed.core.restore_admitted_head(&lineage) {
            return rolled_back_error(format!("{ROUTE}: installing the register's head: {e}"));
        }
    }

    // 6. Its offline accounts: each the backup kept, advanced through the steps final at its
    //    origin cells since (DSM Amendment A40). Each is used only when its counter and frontier
    //    are exactly its board's; a board past what the network holds leaves it frozen.
    let restored_root = installed.smt_root;
    let core = std::sync::Arc::new(installed.core);
    let Some(head) = core.device_head() else {
        return rolled_back_error(format!("{ROUTE}: no head after the install"));
    };
    let accounts: Vec<([u8; 32], [u8; 32])> = head
        .offline_accounts()
        .iter()
        .map(|(bundle, account)| (*bundle, account.root()))
        .collect();
    for (bundle, root) in accounts {
        let walked = {
            let (core, set) = (core.clone(), set.clone());
            tokio::task::spawn_blocking(move || {
                crate::sdk::wallet_backup_flow::own_steps_after(&core, &set, &bundle, &root, &devid)
            })
            .await
        };
        let (hops, anchor) = match walked {
            Ok(Ok(found)) => found,
            Ok(Err(e)) => {
                return rolled_back_error(format!(
                    "{ROUTE}: the offline account's cells: {e}; try again shortly"
                ))
            }
            Err(e) => return rolled_back_error(format!("{ROUTE}: reading the cells stopped: {e}")),
        };
        if let Some(anchor) = anchor {
            if let Err(e) = core.advance_offline_from_cells(&bundle, &anchor, &hops) {
                return rolled_back_error(format!("{ROUTE}: the offline account: {e}"));
            }
            log::info!(
                "{ROUTE}: offline account advanced through {} steps on the network",
                hops.len()
            );
        }
    }
    // 7. Its prover: the carry at its register's head and the history witness for its next position, recovered from
    //    the carries it published on the storage nodes and verified before they are kept (DSM Amendment A47). The
    //    wallet is restored either way; a recovery that fails is the reason its next carry names.
    #[cfg(feature = "econ-proof")]
    match crate::sdk::econ_proof::recover::after_restore(&set, g, devid, lineage.admitted()).await {
        Ok(Some(recovered)) => {
            log::info!(
                "{ROUTE}: the carry at position {} recovered",
                recovered.head
            )
        }
        Ok(None) => log::info!("{ROUTE}: the register is at its activation; no carry to recover"),
        Err(e) => log::error!("{ROUTE}: the carries were not recovered: {e}"),
    }
    emit(LifecycleKind::GenesisKindSecuringProgress, 85);
    let device_id_b32 = crate::util::text_id::encode_base32_crockford(&devid);
    if let Err(e) = bring_up_wallet(ROUTE, &device_id_b32, &g) {
        return rolled_back_error(e);
    }
    log::info!(
        "{ROUTE}: wallet {} restored at register position {}, contacts from backup {:?}",
        &device_id_b32[..8.min(device_id_b32.len())],
        lineage.reached(),
        installed_backup
    );
    emit(LifecycleKind::GenesisKindSecuringComplete, 0);
    emit(LifecycleKind::GenesisKindOk, 0);
    let resp = generated::GenesisCreated {
        device_id: devid.to_vec(),
        genesis_hash: Some(generated::Hash32 { v: g.to_vec() }),
        public_key: ak_pk,
        smt_root: Some(generated::Hash32 {
            v: restored_root.to_vec(),
        }),
        genesis_nonce: outcome.genesis_nonce.to_vec(),
        network_id,
    };
    pack_envelope_ok(generated::envelope::Payload::GenesisCreatedResponse(resp))
}

/// The genesis lifecycle rail, for one wallet install: drives the frontend securing screen through
/// the SAME native events as the legacy bootstrap path (EventBridge maps these to
/// `genesis.securing-device*` topics the useGenesisFlow hook already renders). The frontend is pure
/// rendering — progress truth lives here. A dispatch that does not reach the WebView is logged and
/// the install goes on: the screen only renders what the install reports.
fn emit_lifecycle(
    route: &str,
    kind: crate::generated::genesis_lifecycle_event::Kind,
    progress: u32,
) {
    if let Err(e) = crate::ingress::push_genesis_lifecycle_event(kind as i32, progress) {
        log::warn!(
            "{route}: the lifecycle event did not reach the WebView; the install goes on: {:?}",
            e
        );
    }
}

/// Phase=securing_device held for any concurrent session-state read while a wallet is installed,
/// until the route exits (success OR error), mirroring the finalize_bootstrap_core scope-guard
/// discipline — otherwise a mid-install snapshot would report needs_genesis and flash the start
/// screen.
struct Securing;

impl Securing {
    fn begin() -> Self {
        crate::sdk::session_manager::BOOTSTRAP_SECURING
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Self
    }
}

impl Drop for Securing {
    fn drop(&mut self) {
        crate::sdk::session_manager::BOOTSTRAP_SECURING
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// `msg` as the route's error, the identity mark rolled back first. Any failure after a wallet's
/// identity is installed must roll the mark back before returning the error envelope: Kotlin
/// publishes a session snapshot after EVERY wallet-install response, and with has_identity left
/// set a failed install would compute phase=wallet_ready — landing the user on a wallet screen
/// whose router never came up (fail-open). Rolled back, the snapshot honestly reports
/// needs_genesis and the user can retry.
fn rolled_back_error(msg: String) -> AppResult {
    let fail_rolled_back =
        |msg: String| match crate::sdk::app_state::AppState::set_has_identity(false) {
            Ok(()) => err(msg),
            Err(rollback) => err(format!(
                "{msg}; the identity mark was not rolled back: {rollback}"
            )),
        };
    fail_rolled_back(msg)
}

/// A wallet identity just installed on this device brought up in this session
/// (`system.createGenesisV2`, `system.restoreFromPhrase`): the full router, the
/// Bluetooth transfer stack, the connect listener and inbox poller, and the
/// identity's directory entry published from it.
fn bring_up_wallet(route: &str, device_id_b32: &str, g: &[u8; 32]) -> Result<(), String> {
    // 5b. Hot-swap the MinimalBootstrapRouter for the full AppRouter now that the canonical identity
    //     exists (device_id set + wallet seed cached above). Without this the bootstrap router stays
    //     installed for the rest of the session and every post-genesis route (identity.pairingQR,
    //     wallet.*, contacts.*) fails with "requires genesis". The core adapter reads the router slot
    //     live, so the swap takes effect on the very next query.
    match crate::init::install_full_app_router_self_config() {
        Ok(true) => {}
        Ok(false) => {
            return Err(format!(
                "{route}: canonical identity not ready after genesis (fail closed)"
            ))
        }
        Err(e) => return Err(format!("{route}: full AppRouter install failed: {e}")),
    }

    //     THE BLUETOOTH TRANSFER STACK for the new identity, once its router is up. Startup builds it only when an
    //     identity already exists, so without this a wallet created in this session paired over
    //     Bluetooth but refused every offline send ("the BLE stack is not live yet") until the
    //     app restarted.
    #[cfg(feature = "bluetooth")]
    if let Err(e) = crate::init::build_ble_stack_for_identity() {
        return Err(format!(
            "{route}: the Bluetooth transfer stack could not be built: {e}"
        ));
    }

    //     LISTENING for the new identity, as `inbox.startPoller` starts it when the app starts
    //     with an identity: the connect listener while an application is connected (DSM
    //     Amendment A11), then the inbox poller. Startup starts them only when an identity
    //     already exists, so without this a wallet created in this session took in nothing sent
    //     to it until the app was backgrounded and reopened, and the sender's next transfer
    //     waited on the first one to settle.
    if let Err(e) = crate::sdk::connect::wallet::resume_listener() {
        return Err(format!("{route}: the connect listener: {e}"));
    }
    crate::sdk::inbox_poller::start_poller();
    crate::sdk::wallet_backup_flow::start();

    // 5c. IDENTITY PUBLICATION, driven in THIS session: this device's own
    //     directory entry, read back from the network's pinned set
    //     (`identity_publication`). The row FIRST, so a crash between here and
    //     the publish still leaves something for the startup retry to find;
    //     then the publish itself, SPAWNED — genesis never blocks on the
    //     network. Failure is non-fatal: local genesis stays durable, the row
    //     stays unpublished, and the startup retry resumes it.
    {
        let dev_b32 = device_id_b32.to_string();
        let g_b32 = crate::util::text_id::encode_base32_crockford(g);
        let route = route.to_string();
        if let Err(e) = crate::storage::client_db::publication::upsert_publication_state(
            &dev_b32,
            &g_b32,
            crate::storage::client_db::publication::PublicationState::LocalGenesisCommitted,
            0,
            "",
        ) {
            log::warn!("{route}: failed to record local-genesis publication state: {e}");
        }
        crate::runtime::get_runtime().spawn(async move {
            let short = &dev_b32[..8.min(dev_b32.len())];
            match crate::sdk::identity_publication::publish_identity_now(&dev_b32, &g_b32).await {
                Ok(report) if report.is_published() => log::info!(
                    "{route}: identity PUBLISHED for device={short} ({}/{} \
                     members hold the entry)",
                    report.holders,
                    report.members
                ),
                Ok(report) => log::warn!(
                    "{route}: identity NOT published for device={short} ({}/{} \
                     members hold the entry, {} needed) — local genesis is durable and startup \
                     will retry",
                    report.holders,
                    report.members,
                    report.required
                ),
                Err(e) => log::warn!(
                    "{route}: identity publication failed for device={short}: {e} \
                     — local genesis is durable and startup will retry"
                ),
            }
        });
    }
    Ok(())
}

/// A wallet identity installed on this device by [`install_wallet_genesis`].
pub(crate) struct InstalledGenesis {
    /// The device's Core, holding the head just installed.
    pub(crate) core: crate::sdk::core_sdk::CoreSDK,
    pub(crate) device_id: [u8; 32],
    pub(crate) genesis: [u8; 32],
    pub(crate) ak_public_key: Vec<u8>,
    pub(crate) smt_root: [u8; 32],
}

/// `[device_id 32][genesis_hash 32]` from the genesis route's local answer:
/// its `GenesisCreatedResponse`, nothing else.
#[cfg(test)]
fn genesis_identity_from_answer(framed: &[u8]) -> Result<Vec<u8>, String> {
    let envelope = super::response_helpers::decode_local_envelope(framed)?;
    let Some(generated::envelope::Payload::GenesisCreatedResponse(created)) = envelope.payload
    else {
        return Err(format!(
            "the answer is not a GenesisCreatedResponse: {:?}",
            envelope.payload
        ));
    };
    let genesis = created
        .genesis_hash
        .ok_or_else(|| "the genesis answer carries no genesis hash".to_string())?
        .v;
    if created.device_id.len() != 32 || genesis.len() != 32 {
        return Err(format!(
            "device id {} bytes, genesis hash {} bytes; both must be 32",
            created.device_id.len(),
            genesis.len()
        ));
    }
    let mut identity = created.device_id;
    identity.extend_from_slice(&genesis);
    Ok(identity)
}

/// Wallet creation's local install (`system.createGenesisV2` steps 3–5): the
/// genesis state and device head under the canonical identity, the public
/// genesis record and wallet state, and the identity in `AppState` and the SDK
/// context (entropy rooted in `wallet_seed`). A failure after the identity is
/// marked present rolls the mark back.
pub(crate) fn install_wallet_genesis(
    outcome: &dsm::core::identity::genesis::GenesisCreationOutcome,
    wallet_seed: &[u8],
    network_id: &str,
) -> Result<InstalledGenesis, String> {
    let genesis_state = &outcome.state;
    let devid = genesis_state.device_id;
    let g = genesis_state.hash;
    let ak_pk = genesis_state.signing_key.public_key.clone();

    // 3. Install the genesis state + device head under the canonical v2 identity.
    let device_info = dsm::types::state_types::DeviceInfo::new(devid, ak_pk.clone());
    let core = crate::sdk::core_sdk::CoreSDK::new_with_device(device_info)
        .map_err(|e| format!("CoreSDK init failed: {e}"))?;
    core.install_v2_genesis(genesis_state)
        .map_err(|e| format!("genesis install failed: {e}"))?;
    // The device's SMT root at genesis is the root of the head just installed.
    let smt_root = core
        .device_head()
        .ok_or_else(|| "genesis install left no device head".to_string())?
        .root();

    // 4. Persist the public Genesis v2 record (genesis_nonce + profile + version).
    let device_id_b32 = crate::util::text_id::encode_base32_crockford(&devid);
    let genesis_id_b32 = crate::util::text_id::encode_base32_crockford(&g);
    let nonce_b32 = crate::util::text_id::encode_base32_crockford(&outcome.genesis_nonce);
    let record = crate::storage::client_db::GenesisRecord {
        genesis_id: genesis_id_b32.clone(),
        device_id: device_id_b32.clone(),
        device_birth_binding: String::new(),
        merkle_root: crate::util::text_id::encode_base32_crockford(&smt_root),
        progress_marker: "genesis".to_string(),
        publication_hash: genesis_id_b32,
        entropy_hash: nonce_b32.clone(),
        protocol_version: "genesis-v3".to_string(),
        hash_chain_proof: None,
        smt_proof: None,
        verification_step: None,
        genesis_nonce: nonce_b32,
        genesis_profile: "MnemonicV3-KS1".to_string(),
        network_id: network_id.to_string(),
    };
    crate::storage::client_db::store_genesis_record_with_verification(&record)
        .map_err(|e| format!("store genesis record failed: {e}"))?;

    // 5. Install identity into AppState + SDK context (entropy rooted in the wallet seed).
    crate::sdk::app_state::AppState::set_identity_info(
        devid.to_vec(),
        ak_pk.clone(),
        g.to_vec(),
        smt_root.to_vec(),
    )
    .map_err(|e| format!("persist the identity: {e}"))?;
    crate::sdk::app_state::AppState::set_has_identity(true)
        .map_err(|e| format!("persist the identity mark: {e}"))?;
    let entropy = crate::derive_production_entropy(&devid, &g, wallet_seed);
    if let Err(e) = crate::initialize_sdk_context(devid.to_vec(), g.to_vec(), entropy) {
        return Err(
            match crate::sdk::app_state::AppState::set_has_identity(false) {
                Ok(()) => format!("SDK context init failed: {e}"),
                Err(rollback) => format!(
                "SDK context init failed: {e}; the identity mark was not rolled back: {rollback}"
            ),
            },
        );
    }

    Ok(InstalledGenesis {
        core,
        device_id: devid,
        genesis: g,
        ak_public_key: ak_pk,
        smt_root,
    })
}

impl AppRouterImpl {
    /// Dispatch handler for the `system.generateMnemonic` query route.
    pub(crate) async fn handle_system_query(&self, q: AppQuery) -> AppResult {
        match q.path.as_str() {
            "system.generateMnemonic" => handle_generate_mnemonic_query(),
            _ => err(format!("unknown system query: {}", q.path)),
        }
    }

    /// Dispatch handler for the `system.createGenesisV2` invoke route: it
    /// creates and installs this device's identity.
    pub(crate) async fn handle_system_invoke(&self, i: AppInvoke) -> AppResult {
        match i.method.as_str() {
            "system.createGenesisV2" => handle_create_genesis_v2(&i.args),
            "system.restoreFromPhrase" => handle_restore_from_phrase(&i.args).await,
            _ => err(format!("unknown system invoke: {}", i.method)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdk::app_state::AppState;

    /// The inbox poller wallet creation starts, for one test: none runs when
    /// the test begins, and the one the wallet started is stopped and waited
    /// out when it ends, however it ends, so no test leaves a poller syncing
    /// behind it.
    struct PollerOfThisTest {
        stopping_before: bool,
    }

    impl PollerOfThisTest {
        fn none_running() -> Self {
            let stopping_before = crate::sdk::inbox_poller::poller_stopping();
            crate::sdk::inbox_poller::stop_poller_and_wait().expect("a poller left running");
            Self { stopping_before }
        }
    }

    impl Drop for PollerOfThisTest {
        fn drop(&mut self) {
            match crate::sdk::inbox_poller::stop_poller_and_wait() {
                Ok(()) => crate::sdk::inbox_poller::put_back_the_stop(self.stopping_before),
                Err(e) if std::thread::panicking() => {
                    eprintln!("{e}; later tests run beside it")
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    fn create_wallet(body: Vec<u8>) -> AppResult {
        handle_create_genesis_v2(
            &generated::ArgPack {
                codec: generated::Codec::Proto as i32,
                body,
                ..Default::default()
            }
            .encode_to_vec(),
        )
    }

    /// A wallet created in the running app listens at once: wallet creation
    /// starts the inbox poller, as the app's start does for an identity that
    /// already exists. Without it, an online transfer to a new wallet was
    /// never taken in until the app was backgrounded and reopened (A16 rig,
    /// 2026-10-04).
    ///
    /// MUTATION CONTROL: without the poller start in
    /// `handle_create_genesis_v2` no poller runs after the wallet is
    /// created, and this test goes red.
    #[test]
    #[serial_test::serial]
    fn a_wallet_created_in_the_running_app_starts_its_inbox_poller() {
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        crate::storage::client_db::init_database().expect("init db");
        crate::reset_sdk_context_for_testing();
        AppState::reset_for_testing();
        let _poller = PollerOfThisTest::none_running();

        let answer = create_wallet(
            generated::WalletCreateGenesisV2Request {
                mnemonic: crate::sdk::recovery_sdk::RecoverySDK::generate_mnemonic()
                    .expect("the phrase system.generateMnemonic produced"),
            }
            .encode_to_vec(),
        );
        assert!(answer.success, "{:?}", answer.error_message);
        assert!(
            crate::sdk::inbox_poller::poller_running(),
            "no inbox poller runs after the wallet was created"
        );
    }

    /// Wallet creation through `system.createGenesisV2`, on a device with no
    /// identity: the answer names exactly the identity the wallet installed.
    #[test]
    #[serial_test::serial]
    fn the_genesis_answer_names_the_identity_the_wallet_installed() {
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        crate::storage::client_db::init_database().expect("init db");
        crate::reset_sdk_context_for_testing();
        AppState::reset_for_testing();
        let _poller = PollerOfThisTest::none_running();

        let answer = create_wallet(
            generated::WalletCreateGenesisV2Request {
                mnemonic: crate::sdk::recovery_sdk::RecoverySDK::generate_mnemonic()
                    .expect("the phrase system.generateMnemonic produced"),
            }
            .encode_to_vec(),
        );
        assert!(answer.success, "{:?}", answer.error_message);

        let identity = genesis_identity_from_answer(&answer.data).expect("the genesis answer");
        assert_eq!(
            Some(identity[..32].to_vec()),
            AppState::get_device_id(),
            "the device id the wallet installed"
        );
        assert_eq!(
            Some(identity[32..].to_vec()),
            AppState::get_genesis_hash(),
            "the genesis the wallet installed"
        );
    }

    /// A new wallet is created only from the phrase `system.generateMnemonic`
    /// produced in this session: a valid 24-word phrase typed in instead says
    /// nothing about its entropy, and creates nothing.
    #[test]
    #[serial_test::serial]
    fn a_typed_in_phrase_creates_no_wallet() {
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        crate::storage::client_db::init_database().expect("init db");
        crate::reset_sdk_context_for_testing();
        AppState::reset_for_testing();
        let _poller = PollerOfThisTest::none_running();
        crate::sdk::recovery_sdk::RecoverySDK::generate_mnemonic()
            .expect("the phrase system.generateMnemonic produced");

        let answer = create_wallet(
            generated::WalletCreateGenesisV2Request {
                mnemonic: crate::economic_fixtures::test_mnemonic(0x5E),
            }
            .encode_to_vec(),
        );
        assert!(!answer.success, "a typed-in phrase created a wallet");
        assert_eq!(AppState::get_device_id(), None, "no identity was installed");
    }

    /// The network a wallet joins is the one this build's root register is
    /// pinned for, never the caller's choice. A request that still names a
    /// network in the field the wire retired (3) creates the wallet on the
    /// pinned network: the answer names it, and it is the network the device
    /// then resolves its storage set for.
    #[test]
    #[serial_test::serial]
    fn a_new_wallet_joins_the_pinned_network_whatever_the_request_names() {
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        crate::storage::client_db::init_database().expect("init db");
        crate::reset_sdk_context_for_testing();
        AppState::reset_for_testing();
        let _poller = PollerOfThisTest::none_running();

        let mut body = generated::WalletCreateGenesisV2Request {
            mnemonic: crate::sdk::recovery_sdk::RecoverySDK::generate_mnemonic()
                .expect("the phrase system.generateMnemonic produced"),
        }
        .encode_to_vec();
        // Field 3, length-delimited: the network id a caller used to choose.
        body.extend_from_slice(&[0x1A, 8]);
        body.extend_from_slice(b"dsm-main");

        let answer = create_wallet(body);
        assert!(answer.success, "{:?}", answer.error_message);

        let env = crate::handlers::response_helpers::decode_local_envelope(&answer.data)
            .expect("a local envelope");
        let Some(generated::envelope::Payload::GenesisCreatedResponse(created)) = env.payload
        else {
            panic!("createGenesisV2 answered {:?}", env.payload);
        };
        assert_eq!(
            created.network_id.as_bytes(),
            dsm::economic::register::BETA_NETWORK_ID,
            "the wallet is on the pinned network"
        );
        assert_eq!(
            crate::sdk::economic_admission_flow::committed_network_id().expect("committed"),
            dsm::economic::register::BETA_NETWORK_ID,
            "the device's committed network is the pinned one"
        );
    }
}
