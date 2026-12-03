# DSM — Deterministic State Machine

[![codecov](https://codecov.io/gh/deterministicstatemachine/dsm/graph/badge.svg?branch=main)](https://app.codecov.io/gh/deterministicstatemachine/dsm)

DSM is a state and identity layer in which every participant verifies state transitions directly, at the edge, with no global consensus, no validator ordering, no sequencer, and no wall clock. State lives in relationship-local hash chains anchored in a per-device sparse Merkle tree. Identity is device-bound and mnemonic-rooted. Every hash is domain-separated BLAKE3 and every signature is SPHINCS+. A transition is accepted because it is hash-adjacent to the state it consumes and satisfies the committed rules, not because anyone voted on it.

DSM is not a blockchain, a rollup, or a payment-channel network. Storage nodes hold bytes and decide nothing about what is valid; the one check they run is that a write to a cell one party owns carries that owner's signature. Applications plug into DSM: an app keeps its own server and logic, gets a DSM account of its own, and its users connect their wallets to it ([Apps plugged into DSM](#apps-plugged-into-dsm)). DSM's own three product surfaces are **Sovereign Finance (SoFi)**, an on-device AMM market with no counterparty and no operator; the **offline anchor appliance**, a hardware identity for offline bearer transfer of any DSM asset, built on an RP2350 and a TROPIC01 secure element; and **native Bitcoin on DSM**, with offline finality, being built to replace the earlier dBTC design, which is not functional in this release ([dBTC](#dbtc)).

This README is the map for release `v0.1.1-beta.5`. Every claim below carries one of four status tags: **proven on real devices** (exercised end to end on real Android phones, and for the offline protocol on the anchor appliance, against the live fleet), **checked in CI** (models and proofs that run in the pipeline), **fenced** (code present, refused by a named guard), or **core-only** (implemented in the core crate, not wired to a route).

## Contents

1. [Apps plugged into DSM](#apps-plugged-into-dsm)
2. [Plug your app into DSM](#plug-your-app-into-dsm)
3. [Beta testers](#beta-testers)
4. [Who this README is for](#who-this-readme-is-for)
5. [Status board](#status-board)
6. [Workspace map](#workspace-map)
7. [Protocol pillars](#protocol-pillars)
8. [Sovereign Finance (SoFi)](#sovereign-finance-sofi)
9. [dBTC](#dbtc)
10. [Offline protocol](#offline-protocol)
11. [Wallet apps and frontend](#wallet-apps-and-frontend)
12. [Storage nodes and the beta fleet](#storage-nodes-and-the-beta-fleet)
13. [Formal verification](#formal-verification)
14. [Development workflow](#development-workflow)
15. [Documentation index](#documentation-index)
16. [License](#license)

## Apps plugged into DSM

These apps are already plugged into DSM: [Irrefutable Labs' repositories](https://github.com/orgs/Irrefutable-Labs/repositories). The two games are demos, built to showcase DSM rather than as finished games; OpenBoxes for DSM is a working app; CBFpy for DSM is an experiment. The two games and OpenBoxes for DSM each keep their own server and their own logic, have a DSM account of their own, and let their users connect their DSM wallets; CBFpy for DSM runs DSM in-process, as a library, and connects to no wallet. [The guide's page on them](https://deterministicstatemachine.github.io/dsm/apps.html) has more screenshots and how each one uses DSM.

<table>
<tr>
<td width="290"><a href="https://github.com/Irrefutable-Labs/wildstate-dsm"><img src="guide/src/images/apps/wildstate.webp" alt="Wildstate's camp: the bar shows the capsules and the WILD the wallet proved it owns" width="280"></a></td>
<td><b><a href="https://github.com/Irrefutable-Labs/wildstate-dsm">Wildstate</a></b> (demo game): a creature-collecting game for Android. Its coin, WILD, and every creature a player catches are objects in the player's own wallet, not rows in the game's database. The shop is paid through the wallet, the market trades through a vault, and a staked arena match is decided by a pinned program, not a referee: each wallet locks its own stake and the winner takes both. <a href="https://github.com/Irrefutable-Labs/wildstate-dsm/releases/download/v0.1.1-beta.5/wildstate-v0.1.1-beta.5.apk">Download Android APK</a>.</td>
</tr>
<tr>
<td width="290"><a href="https://github.com/Irrefutable-Labs/openboxes-dsm"><img src="guide/src/images/apps/openboxes.webp" alt="OpenBoxes for DSM's door screen: a shipment of 120 boxes with the carrier" width="280"></a></td>
<td><b><a href="https://github.com/Irrefutable-Labs/openboxes-dsm">OpenBoxes for DSM</a></b> (working app): OpenBoxes, the open-source warehouse and inventory system healthcare facilities run, with DSM holding authority over custody. Each warehouse is a DSM account; a stock change stands only when DSM has recorded it; staff sign in by approving on their wallet, not with a password; and a carrier takes custody of a shipment, and hands it over at the door, on a phone.</td>
</tr>
<tr>
<td width="290"><a href="https://github.com/Irrefutable-Labs/cbfpy-dsm/tree/main/dsm"><img src="guide/src/images/apps/cbfpy-console.webp" alt="CBFpy for DSM: the console after the recorded night shift in the simulated care home" width="280"></a></td>
<td><b><a href="https://github.com/Irrefutable-Labs/cbfpy-dsm/tree/main/dsm">CBFpy for DSM</a></b> (experimental): a local AI runs a small care home's control system on the night shift (heating, doors, medication, the garden), and deterministic rules decide which act it proposes may become a real step on a DSM chain: it may not harm any animal bigger than a baby mouse, or any honeybee; anything it has not established counts as possibly affecting anyone; and when its data feeds fail, it changes nothing. Every candidate it puts forward is committed with its outcome, refused ones included, and anyone can audit the chain from public material alone. It runs against a simulated care home and enforces the rules and facts it is given; it does not understand ethics.</td>
</tr>
<tr>
<td width="290"><a href="https://github.com/Irrefutable-Labs/sennite-factions"><img src="guide/src/images/apps/sennite.webp" alt="Sennite: Factions title screen" width="280"></a></td>
<td><b><a href="https://github.com/Irrefutable-Labs/sennite-factions">Sennite: Factions</a></b> (demo game): a battle royale for Android phones, built in Unreal Engine, where factions build a base together from their members' own materials. Members invite new players in and vote to remove a member; every invitation, removal vote and change to the base is DSM state, so building materials are finite. D-bucks buy heroes, skins and weapons from the host's store, players trade with each other peer to peer, and a match's prize is locked before it starts and collected in the winners' own wallets. <a href="https://github.com/Irrefutable-Labs/sennite-factions/releases/download/v0.1.0/sennite-factions-v0.1.0-release.apk">Download Android APK</a>.</td>
</tr>
</table>

## Plug your app into DSM

Your app stays what it is, in the language you already use. It gets its own DSM account; your users connect their DSM wallets to it, and your app asks a wallet for what it needs: a payment, a proof of what it owns, a sign-in, an item. You write no Kotlin, Swift or Rust, and you hold no user's keys, passwords or card numbers.

- **[The guide](https://deterministicstatemachine.github.io/dsm/)**: the whole path as written pages, with screenshots and every command in a block you can copy. Its source is [guide/](guide/).
- [BUILDING_APPS.md](BUILDING_APPS.md): the same path on one page.
- The [TypeScript](clients/typescript/) and [Python](clients/python/) clients, and the [Connect starter](examples/connect-starter/): a page where you build an app from pieces, with the code under each.

To start, install DSM's tools from the release (Linux x86-64 and ARM64, macOS Apple silicon and Intel; Windows through WSL2). The script checks every download against the release's `SHA256SUMS` before it unpacks anything:

```bash
curl -fsSLO https://github.com/deterministicstatemachine/dsm/releases/download/v0.1.1-beta.5/install.sh
sh install.sh
```

It installs `dsm-app-host`, `dsm-app`, `dsm-dev-wallet` and `dsm-connect-starter` into `~/.local/bin`, and the two clients' packages under `~/.local/share/dsm/clients`. Then, in your app's folder, `dsm-app up` gives your app its own account on the beta network, funded from the faucet. From a checkout of this repository, `make app-dev` does the same. You need Node.js 20 or later, and Python 3.10 or later for the Python client; no Rust and no protobuf compiler ([Set up your machine](https://deterministicstatemachine.github.io/dsm/setup.html)).

## Beta testers

The Android wallet is `dsm-wallet-v0.1.1-beta.5.apk` on the [`v0.1.1-beta.5` release page](https://github.com/deterministicstatemachine/dsm/releases/tag/v0.1.1-beta.5).

1. **Uninstall any previous beta.** Beta releases are clean cuts; there is no state migration between them.
2. Download the APK from the release page to your Android device.
3. Enable **Install from unknown sources** if prompted.
4. Open the file to install, then launch the DSM Wallet.

To check the download, its SHA-256 is `28c7935845528bcf1a4f8ee867b43941a94a8553d8ab1502d08d1b9cf32182fe`.

CI publishes the storage-node binary, the app-host binaries, the frontend bundle, and the SBOM; the APK is signed and uploaded by the maintainer.

> **Early beta.** This release exists for developer onboarding and community feedback. It contains novel cryptographic protocols and is not ready for production use or for holding value. The app talks to a beta storage fleet on the `dsm-testnet` network id; any wallet or app account may join it, and the faucet funds each new account. If you want to test with real devices, open a [support](SUPPORT.md) thread first.

## Who this README is for

- **Wallet and beta tester:** [Beta testers](#beta-testers), then [Wallet apps](#wallet-apps-and-frontend).
- **App developer:** [Plug your app into DSM](#plug-your-app-into-dsm), then [the guide](https://deterministicstatemachine.github.io/dsm/).
- **Protocol reader (SoFi, dBTC, identity):** [Protocol pillars](#protocol-pillars), [Sovereign Finance](#sovereign-finance-sofi), [dBTC](#dbtc).
- **Firmware and hardware:** [Offline protocol](#offline-protocol) and `crates/`.
- **Contributor:** [Development workflow](#development-workflow), then [CONTRIBUTING.md](CONTRIBUTING.md).

## Status board

| Surface | Status | Evidence |
|---|---|---|
| Identity and genesis (mnemonic-rooted, self-attested, published to the fleet) | proven on real devices | 4 Android phones wiped and re-created against the live fleet 2026-09-13, each identity accepted by all 5 nodes |
| Online sends (unilateral); offline load/unload with the board | proven on real devices | two Android phones end to end 2026-08-24, on an earlier build; byte-identical state on both sides |
| A token is sent only to a contact that has added it | checked in CI | each wallet keeps the list of tokens it has added, signed by its AK, in its own directory cell; a wallet reads its contacts' lists when it opens, the Send screen offers a contact only those, and any other send is refused before anything is debited (owner, 2026-11-21) |
| SoFi: vaults, route finding, trades, resolve, close; escrow vaults | proven on real devices | a vault created, traded against in one hop and closed, and an escrow locked and released, on 2 Android phones 2026-11-13, see [Sovereign Finance](#sovereign-finance-sofi) |
| Token surface: create, burn, adopt, policy; faucet | proven on real devices | a token created, adopted by its anchor on a second phone and sent, same run; the supply set at creation is the whole supply |
| DSM Connect: an app's own account; wallets connect under a grant; send, owns, login, accept and give, trade, match | checked in CI | the `Developer path` job runs each of these end to end on a local storage set; [the guide](https://deterministicstatemachine.github.io/dsm/) shows each command's output from a run on the beta fleet with terminal wallets, 2026-11-11 |
| Storage fleet: 5 pinned members; a value is final once its route chain has the leader's link and two more | proven on real devices | the live fleet every run above wrote to; `BETA_ROOT_REGISTER_MEMBERS` pins the 5 members |
| Offline protocol: appliance core, verifier, SPHINCS+, RP2350 firmware, TrustZone monitor, TROPIC01 | proven on real devices | the three-signature release produced on the RP2350 + TROPIC01 appliance and accepted on an Android phone; silicon proof log in [docs/bench-proofs/](docs/bench-proofs/) |
| dBTC: origin admission, burn-gated withdrawal, successor vaults | being replaced; not functional | the code stays in the tree as material for its replacement, and nothing in this release runs it; see [dBTC](#dbtc) |
| ERA emissions | core-only | the current design (draft of 2026-11-01) releases the Source DLV's ERA in bursts as the storage network reaches new highs in active nodes, to enrolled appliances; it is not built. `dsm/src/emissions` holds the earlier join-triggered design's winner selection and emission trees, and nothing calls them. The faucet is a release of the native ERA reserve |
| Formal models: TLA+, Lean 4, vertical validation | checked in CI | `formal-validation` and `lean` CI jobs; see [Formal verification](#formal-verification) |

## Workspace map

```
dsm/
├── dsm_client/deterministic_state_machine/
│   ├── dsm/            core: state machine, crypto, bilateral, sofi, dlv, economic, ccb, vault, emissions, connect   (member)
│   └── dsm_sdk/        SDK and route handlers: identity, tokens, sofi.*, escrow.*, connect.*, storage, faucet, bitcoin   (member)
├── dsm_storage_node/   index-only persistence over PostgreSQL; write-once registers; Terraform + deploy   (member, excluded from the Rust board)
├── dsm_client/android/ Kotlin container: WebView + JNI bridge, BLE, USB anchor transport
├── dsm_client/ios/     Swift container for the same SDK and screens
├── dsm_client/frontend/ React wallet UI, pure rendering over the Envelope v3 bridge
├── clients/            TypeScript and Python clients for an app's own DSM account
├── examples/connect-starter/   the Connect starter: build an app from pieces, with the code under each
├── guide/              the developer guide (mdBook), published at deterministicstatemachine.github.io/dsm
├── research/leanvm/    leanVM fork with a BLAKE3 instruction and the vault step, for per-trade vault proofs (SoFi Amendment S36); its own workspace, which core depends on by path
├── crates/
│   ├── dsm-app-host/             an app's own DSM account: the Connect relay a wallet reaches, and a local protobuf ingress   (member)
│   ├── dsm-dev-net/              a developer's own storage set on one machine   (member)
│   ├── dsm-receipt-service/      emails a plain receipt that a wallet's device signed   (member)
│   ├── wildstate-duel/           Wildstate's duel program, the rules a staked match is decided by; its WebAssembly build is wildstate-duel-wasm/   (member)
│   ├── dsm-anchor-core/          hardware-free appliance core: root-advance message, three-signature release, prepare/commit/emit/finalize   (member)
│   ├── dsm-sphincs/              no_std BLAKE3-keyed SPHINCS+, byte-compatible with the core, shared with firmware   (member)
│   ├── dsm-anchor-chip/          the anchor's TROPIC01 session and bring-up, free of the RP2350   (excluded: its tests need Tropic Square's chip model)
│   ├── dsm-anchor-secure-monitor/ TrustZone-M Secure world: TROPIC01, partition key, counter, seal, the single NSC gateway   (excluded: thumbv8m-only)
│   ├── dsm-anchor-nonsecure-app/ TrustZone-M Non-secure world: USB-CDC, protobuf, transport   (excluded: thumbv8m-only)
│   ├── dsm-anchor-bench/         host bench tool: read-only check, try-run, the owner's stamping and seal command, the used-chip phases   (excluded: native serial dependency)
│   ├── dsm-anchor-lock-pages/    a one-shot lock image: sets the two OTP page locks the burn procedure needs   (excluded: thumbv8m-only)
│   ├── dsm-board-stamp/          the owner's board stamp: his stamp key, and signing and checking a board's identity (A38)   (member)
│   ├── dsm-android-anchor/       on-device glue that installs the USB appliance into the SDK bridge   (excluded: built only by cargo-ndk)
│   └── hardware/offline-anchor/  the appliance's assembly blueprint: wiring, enclosure, 3D-printed case
├── tools/vertical_validation/    implementation traces, adversarial runs, KATs, formal report   (member)
├── tools/requirement_map/        the call graph and the seals that lock each requirement finding to it   (member)
├── tools/storage_economics/      an offline commercial retention budget for storage operators; it enters no protocol decision, checked in CI
├── tla/                TLA+ specs and TLC configs
├── lean4/              Lean 4 proofs
├── proto/              dsm_app.proto, the only wire format
├── ci/ scripts/ Makefile   gates, deploy helpers, the maintained entry points
└── docs/               bench proofs and plans
```

Membership is declared in the root [Cargo.toml](Cargo.toml). The default workspace is tropic01-free by construction; the excluded crates are built from their own directories or by the Android pipeline.

## Protocol pillars

- **Hash-adjacent bilateral state.** Each relationship is its own chain; a transition consumes its identified parent, and conflicting successors to one consumed state are excluded by the Tripwire. There is no global ordering to wait for. Code: [dsm/src/core/](dsm_client/deterministic_state_machine/dsm/src/core/) and [dsm/src/bilateral/](dsm_client/deterministic_state_machine/dsm/src/bilateral/).
- **Device state and the SMT.** A device's head commits every relationship tip, its balance projections, and adoption leaves into one sparse Merkle tree. The tree keeps every leaf it commits, and a write rehashes at most two leaf-to-root paths.
- **Canonical commit bytes (CCB).** Everything that is hashed or signed is a domain-separated canonical encoding produced by the core; protobuf bytes are transport and are never signed. Code: [dsm/src/ccb/](dsm_client/deterministic_state_machine/dsm/src/ccb/).
- **Economic root register.** Admitted economic state is rooted in a register kept on the storage fleet: one cell per `(genesis, device, position)`, whose value is the first claim at the cell's leader, final once its route chain has the leader's link and two more (storage spec §9). A member keeps a claim there only when the trader's key signed it, and anyone may deliver it; it never interprets it.
- **Genesis v3, mnemonic-rooted.** Genesis is derived from the BIP39 mnemonic and self-attested on the device (the route keeps the name `createGenesisV2`), then the device's self-proving directory entry is published to the fleet.
- **Determinism bans.** No wall-clock markers in protocol or core logic. No JSON in protocol paths; Envelope v3 protobuf only, strict-fail on any other version. Hex is banned; Base32 Crockford is the only string form and only at UI, QR, and log boundaries. No `unsafe` in core protocol paths without review. Enforced by [ci/production_safety_checks.sh](ci/production_safety_checks.sh).
- **Post-quantum primitives by default.** BLAKE3 everywhere, always with a domain tag; SPHINCS+ (BLAKE3-keyed, byte-compatible with `dsm-sphincs`) for every signature. These are hash-based primitives chosen for post-quantum security; DSM's BLAKE3 instantiation of SPHINCS+ is not a standardized parameter set, and what its security proof still owes is in [specs/requirements/SPHINCS_BLAKE3_ROLE_MAP.md](specs/requirements/SPHINCS_BLAKE3_ROLE_MAP.md). Code: [dsm/src/crypto/](dsm_client/deterministic_state_machine/dsm/src/crypto/).

## Sovereign Finance (SoFi)

SoFi is an AMM market that runs on the participants' own devices. A liquidity provider owns a **vault**: a constant-product market over two adopted tokens with a fee in basis points, created from the owner's own balances and found by other devices through the storage fleet. A trader finds a route through one or two vaults, each hop is priced at its vault's current head, and the trade settles through the Core transition. There is no order book and no operator, and nothing is pooled: the vault is its owner's state. The routes assemble what a trade needs; Core decides.

**Lifecycle, by route name.**

1. `token.create` registers a token under a policy and adopts it for the creator; creation charges a fee in ERA (the builtin asset), read from `tokens.getFeeSchedule`. The supply entered at creation is the whole supply: nothing is minted afterwards. `token.burn` removes supply. `token.adoptionQr` and `tokens.addByAnchor` let another device adopt the token, and an adoption is permanent. **Adoption precedes receipt** is the rule the whole surface follows: a device is never credited a token it has not adopted.
2. `faucet.claim` credits 100 ERA to a fresh account so it can pay fees.
3. `sofi.createVault` creates a vault over two tokens with its reserves and its fee. Both reserves leave the owner's balances in one step. `sofi.vaults` lists the owner's vaults with their live reserves, fee, generation and status.
4. `sofi.findRoute` finds the routes for a pair among the vaults the fleet holds. It ranks each candidate vault by its newest proof record, then walks to their heads and prices only the vaults of the route it tries (SoFi Amendment S37). A vault whose head cannot be established is left out, and the search says it was partial.
5. `sofi.trade` and `sofi.route` carry a trade out through the vaults it names, in hop order, at most two hops (`ROUTE_MAX_LEGS`).
6. `sofi.resolve` finishes this device's pending trade from what storage holds, and may be repeated. `sofi.relay` lets another device carry a trader's pending trade forward; it needs nothing from the trader.
7. `sofi.close` is the owner's full close: both reserves return to the owner and the vault is retired.

**Escrow vaults** (`escrow.*`, SoFi Amendment S21). An amount is locked under named outcomes, each naming who decides it and whom it pays. Once an outcome is decided, the vault is released by that verdict. A computed escrow is decided by a pinned program over a signed transcript instead of by signers; Wildstate's staked arena match is settled this way.

Every trade also leaves its vault's state and a proof of the vault step (SoFi Amendment S36), proved on the trader's phone with the leanVM fork in [research/leanvm/](research/leanvm/); the [CHANGELOG](CHANGELOG.md)'s 0.1.1-beta.5 entry says what a reader of a vault checks.

The objects a trade writes and the predicates Core checks before it accepts one are in [specs/SoFi_Settlement_Specification.md](specs/SoFi_Settlement_Specification.md).

**Run on real Android devices, 2026-11-13.** On the five-node beta fleet with two phones: one created a token and an ERA/token vault at 30 bps; the other adopted the token, was quoted a one-hop route and traded; the owner's vault list showed the new reserves; the owner closed the vault and both reserves came back. In the same run one phone locked 2 ERA in an escrow under two outcomes and decided one, and the phone that outcome pays released it.

Code: the vault, route, resolution and escrow objects live in [dsm/src/sofi/](dsm_client/deterministic_state_machine/dsm/src/sofi/); the routes in [sofi_routes.rs](dsm_client/deterministic_state_machine/dsm_sdk/src/handlers/sofi_routes.rs), [escrow_routes.rs](dsm_client/deterministic_state_machine/dsm_sdk/src/handlers/escrow_routes.rs), [token_routes.rs](dsm_client/deterministic_state_machine/dsm_sdk/src/handlers/token_routes.rs), and [faucet_routes.rs](dsm_client/deterministic_state_machine/dsm_sdk/src/handlers/faucet_routes.rs).

## dBTC

**Being replaced, and not functional in this release.** The design below is kept for reference, and its code stays in the tree unused; [Status in this release](#status-in-this-release-being-replaced-not-functional) says what does not work.

dBTC is Bitcoin-backed economic state native to DSM. A real Bitcoin output is funded under a vault profile and verified at the required depth; exactly that quantity is admitted as dBTC into DSM state. From then on dBTC moves the way every other DSM asset moves: as ordinary bilateral transitions, online or offline, with no Bitcoin transaction, no confirmation, no depositor, no custodian, and no ledger.

**The one rule everything follows from:** holding Bitcoin-related bytes is not holding dBTC. A party may hold the vault identifier, the lineage, every public receipt, the encrypted execution capsule, the fulfillment hash, and a copy of every storage replica, and still have no withdrawal authority. Release requires, conjunctively: live dBTC state, valid authority over it, a valid consumption of it, and DLV fulfillment derived from that consumption.

**The chain, top to bottom.**

1. A funded Bitcoin output under a dBTC vault profile.
2. Origin admission: the verifier checks the funding transaction, the outpoint, the amount, the script against the committed profile, chain inclusion, confirmation depth, the recomputed origin identifier, the binding to one canonical DSM issuance position, and the policy commitment. Supply can rise only under a valid origin.
3. Exactly that quantity enters DSM, bound to its origin lineage. A holder's dBTC is a set of origin allocations; the wallet shows one balance, the protocol keeps the provenance.
4. dBTC circulates inside DSM. A transfer is a DSM transition and nothing else: consumed parent, exact credit, provenance preserved. No per-hop fee, no dust floor, no relay, no chain of pre-signed spends.
5. Withdrawal is a consumption first. The holder constructs an exact intent (amount, destination, fee treatment, backing generation and outpoint, successor rule) and burns live dBTC bound to that intent. The burn is a completed DSM transition; the consumed dBTC is not spendable afterwards.
6. Completion evidence exists only for that burn. The vault's unlock secret is derived from the lock, the parameter commitment, and that evidence (`BLAKE3("DSM/dlv-unlock" ‖ L ‖ C ‖ σ)`); its SHA-256 must equal the vault's committed fulfillment hash. The equality is the last check, never the first.
7. Sealed execution authority opens only inside the constrained vault path, bound to the committed transaction. What opens cannot sign anything else.
8. Exactly the committed transaction is signed: a full withdrawal, or a payout plus a **successor vault** holding the remainder under fresh authority, same origin, new generation, new outpoint. A spent parent generation and its successor are never both live backing, and the successor floor is checked at the burn, so a vault can never be drained into dust.

**Four consequences.**

- *No second double-spend system.* DSM already answers whether the state exists and whether it may be consumed; the vault only makes Bitcoin release conditional on that answer. No federation, no signing quorum, no validator set, no global dBTC ledger.
- *Knowledge is not possession.* Copied lineage, copied ciphertext, copied preimage commitment, stale state, a completion proof from another burn, a preimage from another generation: all inert.
- *Storage nodes are librarians.* They hold descriptors, capsules, proofs, and indexes so a future holder can retrieve them. They cannot decide ownership, validate a burn, mint, sign, or pick a successor. Their compromise degrades availability and creates no authority.
- *The depositor never comes back.* After admission the funding party has no role. A later bearer withdraws on the strength of their own dBTC state.

**No offline exception.** dBTC has no separate offline domain. Offline it moves exactly as every other DSM asset moves offline, and it is withdrawn only one way: the burn described above.

| | Bearer | Offline pay | Sub-dust transfer | Third party in a payment | A compromise costs |
|---|---|---|---|---|---|
| eCash, Cashu, Fedimint | yes | yes | yes | the mint | every coin at the mint |
| Lightning | no | no | yes | counterparty, watchtower | the channel |
| Statechain | yes | no | no | the entity | every coin it touched |
| Ark | no | no | no | the operator | the tree |
| Wrapped / federated | no | no | yes | custodian | everything |
| DSM-native dBTC | yes | yes | yes | none | the holder's own state |

**Not introduced:** a Bitcoin threshold-signing federation, a vault custodian committee, a dBTC validator set, a global dBTC ledger, a mint that approves withdrawals, storage-node economic voting, a second double-spend database, a depositor liveness requirement, wall-clock settlement validity, a dBTC-only ownership model, a dBTC-only hardware appliance, or any rule that knowing a preimage constitutes ownership. **Not claimed:** that DSM prevents a Bitcoin reorganization deeper than the chosen confirmation depth; that dBTC survives compromise of the DSM authority needed to produce a valid burn; that storage unavailability cannot delay retrieval; that testnet or signet shortcuts imply mainnet security.

### Status in this release: being replaced, not functional

dBTC as described above is being replaced. Its code stays in the tree because parts of it may be built on, but nothing in this release uses it, and its presence is not a capability:

- every dBTC storage call in `bitcoin_tap_sdk.rs` returns `NotImplemented` and stores, reads, lists or deletes nothing;
- the token operations that served it (lock, unlock, create, receive) wrap their operation in a zero-effect step, which Core refuses;
- new BTC→dBTC taps and partial withdrawal are refused by `DBTC_PUBLIC_WITNESS_FENCE` in `dsm_sdk/src/handlers/bitcoin_invoke_routes.rs`;
- the dBTC requirements are deferred ([CONFORMANCE_GAPS.md](specs/requirements/CONFORMANCE_GAPS.md) §5).

An earlier build exercised origin admission, transfer and withdrawal against real signet outputs; that run says nothing about this release. The TLA+ models under `tla/DSM_dBTC_*.tla` model the design being replaced. Code, kept unused: origin verification in [dsm/src/bitcoin/](dsm_client/deterministic_state_machine/dsm/src/bitcoin/) (header chain, SPV, script, trust profile), the vault and fulfillment derivation in [dsm/src/vault/](dsm_client/deterministic_state_machine/dsm/src/vault/), and the routes in [bitcoin_invoke_routes.rs](dsm_client/deterministic_state_machine/dsm_sdk/src/handlers/bitcoin_invoke_routes.rs) and [bitcoin_query_routes.rs](dsm_client/deterministic_state_machine/dsm_sdk/src/handlers/bitcoin_query_routes.rs); Rust correspondence: [tla/DBTC_RUST_CORRESPONDENCE.md](tla/DBTC_RUST_CORRESPONDENCE.md).

## Offline protocol

Offline bearer transfer needs one thing software cannot provide: a way to tell a physical device from a byte-for-byte clone of it. Everything else, including transfer uniqueness, is already a software property of DSM (the device state is one resource, consumed as a whole; one parent admits exactly one accepted successor). The appliance therefore gives hardware exactly one job, device identity, and keeps it out of every other decision. Code: the appliance core is [crates/dsm-anchor-core/](crates/dsm-anchor-core/) (`root_advance.rs`, `appliance.rs`, `accept.rs`, `receive.rs`, `stamp.rs`, `seal.rs`, `try_run.rs`, `enrollment.rs`, `tropic.rs`, `proto.rs`), the firmware is [crates/dsm-anchor-secure-monitor/](crates/dsm-anchor-secure-monitor/), and [crates/dsm-anchor-nonsecure-app/](crates/dsm-anchor-nonsecure-app/), the signatures are [crates/dsm-sphincs/](crates/dsm-sphincs/), and the phone glue is [crates/dsm-android-anchor/](crates/dsm-android-anchor/) with its SDK routes in [anchor_routes.rs](dsm_client/deterministic_state_machine/dsm_sdk/src/handlers/anchor_routes.rs).

**Two identity domains on one phone.** The online domain is the BIP39 seed alone: no hardware, all online DSM operation. The offline domain is a fusion of three factors, and every offline release must be witnessed by all three over the same root-advance message:

| Witness | Where it lives | What it proves |
|---|---|---|
| σ^DSM | the BIP39 seed key on the phone | the holder's DSM authority |
| σ^chip | a PUF-rooted, non-exportable Ed25519 key resident in the TROPIC01 secure element | this physical chip |
| σ^host | a BLAKE3-SPHINCS+ key sealed inside the RP2350 Secure partition, unsealed only under the enrolled firmware measurement | this firmware on this board |

**The appliance.** `dsm-anchor-core` implements the compact three-state machine (prepare, commit, emit, finalize), power-loss recovery, the software-only receiver acceptance predicate, and the protobuf wire protocol. The chip and host witnesses are minted at commit, after a one-way physical counter decrement that is kept 1:1 with the SMT counter, so no valid release witness exists for an origin while that origin is still spendable. A birth fuse and a slot-0 birth cage make first provisioning one-way. The receiver reads no live chip state, no relay session, and no raw counter: it checks signatures over the message, and the owner's stamp on the payer's board on every payment.

**TrustZone-M split on the RP2350.** The Secure monitor (`dsm-anchor-secure-monitor`) owns OTP, the host key, the TROPIC01 SPI bus, the physical counter, the prepare/commit/recovery state, and the exact-measurement seal, and exposes exactly one Non-secure-callable gateway with a fixed-slot mailbox. The Non-secure application (`dsm-anchor-nonsecure-app`) owns USB-CDC, protobuf, and host transport, and has no path to any Secure resource. The monitor runs from Secure SRAM after a bootrom load map and locks SAU and ACCESSCTRL before launching the app.

**The owner's stamp (Amendment A38).** Every board is set up by the owner before it ships: it seals its own secret on his command, and he signs its public identity with his stamp key (`dsm-board-stamp`). A board pays or is paid offline only under that stamp: the wallet refuses to install an unstamped board, and every receiver checks the payer's stamp on every payment.

**The phone's link.** `dsm-android-anchor` installs the USB appliance into the SDK bridge seam on the phone. Connecting a board makes nothing permanent (Amendment A32): the wallet runs its try-run first, shows what an install makes permanent, and installs only when its holder says so. The install sends the device's identity once, the monitor binds the anchor to it and closes the chip to a second birth, and no raw SPI reaches the chip from the phone.

**Both sides hold a board.** The receiver's board takes part in an offline payment too. It draws a challenge for the payment from its own random sources, checks the payer's transition and both of the payer's hardware signatures against it, and commits the receive, which uses the challenge up, so a payment is received once. What arrives offline is kept in the receiver's offline account apart from what it loaded. Every step an offline account's board signs, a load and an unload included, is final at its origin cell on the storage nodes (Amendment A39), so the receiver settles a payment by writing the payer's steps there and reading them final, without the payer coming back online; it goes online when the receiver unloads it. This runs on Android; the iOS app has no board link yet and refuses offline transfers.

**Proven on hardware.** The appliance runs on the RP2350 Pico 2 W with the TROPIC01 secure element: the Secure monitor boots from Secure SRAM, the chip signature and the partition-sealed host signature are produced on the board, and the release is accepted on the phone. The used-chip bench harness (`dsm-anchor-bench`) reruns the non-mutating adoption and prepare/cancel proofs against an already-used chip without moving the counter; the silicon proof log is in [docs/bench-proofs/](docs/bench-proofs/). The TLA+ model `DSM_OfflineAnchorSingleAppliance.tla` covers the single-appliance case.

## Wallet apps and frontend

The Android wallet is a four-layer stack and no layer skips another: **React frontend → Kotlin container → JNI/SDK (Rust) → core (Rust)**. The frontend is pure rendering; every rule lives in Rust, and the Kotlin layer carries bytes. The container loads `libdsm_sdk.so` (built with cargo-ndk for every ABI and staged by the Gradle `refreshDsmJniLibs` task), serves the React bundle from the APK's assets through a WebView asset loader, and bridges UI and SDK over a binary MessagePort channel carrying Envelope v3 protobuf bytes. The USB anchor appliance is attached through the same bridge seam.

| Command | What it does |
|---|---|
| `make android` | Rebuilds the JNI libraries, rebuilds and copies in the frontend bundle, then runs a clean Gradle assemble |
| `make android-libs` | Refreshes only the native libraries |
| `make install` | Builds a debug APK and installs it on a connected device |

Release APKs are signed by the maintainer; CI does not sign or upload them. Code: [dsm_client/android/](dsm_client/android/), the bridge in [SinglePathWebViewBridge.kt](dsm_client/android/app/src/main/java/com/dsm/wallet/bridge/SinglePathWebViewBridge.kt), and [dsm_client/frontend/](dsm_client/frontend/).

**iOS.** The iOS app runs the same Rust SDK and the same React screens in a Swift container, [dsm_client/ios/](dsm_client/ios/). On macOS with Xcode, `make ios-libs`, `make ios-frontend`, `make ios-simulator` and `make ios-simulator-run` build it and run it in the Simulator; `make ios-device IOS_TEAM=<your Apple team id>` builds it for an iPhone or iPad. It has no board link yet, so offline transfers are Android's for now.

## Storage nodes and the beta fleet

A storage node keeps bytes and hands them back: every value it takes at a key, in arrival order. It never signs, validates, or interprets protocol rules. It runs one check, the same on every node: a write to an inbox, an owned cell or a directory cell is kept only when the key that address is bound to signed it (Amendments A34, A37, A41). The beta fleet is five nodes on OVHcloud (Beauharnois). The client pins the five members and their register incarnations in `dsm/src/economic/register.rs` under the `dsm-testnet` network id; a value is final once its route chain has the leader's link and two more (storage spec §9). The app ships configured for this fleet.

- Local development nodes: `make nodes-up`, `make nodes-down`, `make nodes-status`, `make nodes-reset` (PostgreSQL required): the pinned members as five local nodes, prepared by [crates/dsm-dev-net/](crates/dsm-dev-net/). Code: [dsm_storage_node/](dsm_storage_node/).
- Plugging an app into DSM: your app's own account on the beta fleet (`make app-dev`; nothing of the network runs on your machine) or on a local set (`make app-dev-local`), the TypeScript and Python clients, a starter app and terminal wallets. See [the guide](https://deterministicstatemachine.github.io/dsm/) and [BUILDING_APPS.md](BUILDING_APPS.md).
- Operators: Terraform and deployment scripts under `dsm_storage_node/`; the release workflow ships a Linux x86_64 binary with its SHA-256.
- Beta admission: none. A new account publishes its directory entry and claims the faucet on its own (`make app-dev` does exactly that, 2026-11-09: a fresh account funded on the fleet in seconds); the fleet keeps no per-device allowance.

## Formal verification

- **TLA+** (`tla/`): `DSM.tla` and the protocol core, bilateral liveness, Tripwire, non-interference, offline finality, the single-appliance offline anchor, offline origin cells, route chains, the inbox write lock, the receipt write set, the native reserve release, SoFi v8 successor cells and fulfillment (with falsification and non-vacuity configs), and the dBTC abstract, concrete, and trust-reduction models, each with TLC configs. Claims are indexed in [PROOF_CLAIMS.md](tla/PROOF_CLAIMS.md); run with `tla/run_tlc.sh`.
- **Lean 4** (`lean4/`, toolchain `v4.23.0`): 22 modules covering the core theorem set, and the SPHINCS+ refinement in `lean4/Sphincs/`, with no `sorry`. Whenever a change touches the formal layer, the `Lean 4 proofs` job kernel-checks them, audits every theorem's axioms against a committed ledger, and cross-checks the SPHINCS+ construction and DSM's signing wrappers against the Rust. A sorry-free build is a build, not a witness; the frame theorems carry their own witnesses and mutation checks.
- **Vertical validation** (`tools/vertical_validation`): `tla-check`, `proof-check`, `property-tests`, `implementation-traces` (transfer chain, signature rejection, fork divergence against the real state machine), `adversarial`, `crypto-kat`, `bilateral-throughput`, `benchmark`, `formal-report`, and `full`. The `Formal Validation` job runs it when CI is started by hand.
- **Production safety scan** (`ci/production_safety_checks.sh`): the ban list (wall clock, JSON in protocol paths, hex, envelope version) enforced as a CI gate.

## Development workflow

| Command | What it does |
|---|---|
| `make help` | Lists the documented targets |
| `make menu` | An interactive menu of the common targets |
| `make doctor` | Checks the toolchain |
| `make build` | Builds the Rust workspace |
| `make frontend` | Builds the React bundle |
| `make typecheck` | The onboarding smoke check |
| `make lint` | `fmt --check` and `clippy --all-targets`: the second half of any green claim |

On Windows use `.\scripts\dev.ps1` for the Rust workspace and frontend, and WSL2 for Android builds and the shell helpers.

| Workflow | macOS | Linux | Windows |
|---|---|---|---|
| Rust core / SDK | yes | yes | yes |
| Frontend | yes | yes | yes (Node.js 24, as `.nvmrc` pins) |
| Local storage node | yes | yes | yes (PostgreSQL) |
| Android APK build / install | yes | yes | WSL2 |
| Anchor firmware (`crates/dsm-anchor-secure-monitor` + `crates/dsm-anchor-nonsecure-app`, TrustZone images) | yes | yes | WSL2 |

**The board.** The full test command a release runs ([release.yml](.github/workflows/release.yml)), from the repository root, before the storage node's own suite:

```bash
cargo test --locked --workspace --exclude dsm_storage_node --release -- --nocapture --test-threads=1
```

It runs in `--release` because the shipped profile is what is gated and the crypto property tests scale their case counts up outside debug. `cargo test --lib` is not a board: it never compiles the integration suites. Locally, run the targeted suites for the module you changed, mutation-test any gate you touched, and let CI run the rest.

**CI shape.** A pull request runs only the layers its change touches: [ci/select_layers.py](ci/select_layers.py) maps each changed file through [ci/layers.toml](ci/layers.toml). A change to CI itself, or to a path the map does not know, runs everything; Markdown alone runs no layer. The jobs: `Rust gates` (fmt, clippy, the safety scan), `Rust tests` for `dsm` and `workspace-rest`, the `dsm_sdk` suite in up to eight shards, `Storage Node (Postgres)`, `Developer path` (an app on DSM, end to end), `Frontend`, `Android Unit Tests`, `Phone anchor glue`, `Android Instrumented Tests`, `Embedded` (the firmware crates), `Lean 4 proofs`, `SBOM` and `Docker`; `Real-code guard`, `Acceptance lock`, `SPDX headers` and `Commercial retention accounting` run every time. A push to `main` runs the layers its own diff touches, never the whole set. `Conformance evidence` and `Formal Validation` run when CI is started by hand, and a release runs the board. CodeQL runs on every push and pull request; the guide is checked and published by its own workflow; Coverage and the code map run by hand. Workflows: [.github/workflows/](.github/workflows/).

**Repository rules.** One branch, one topic, descriptive names (`fix/`, `feat/`, `docs/`, `chore/`). No `TODO` markers. No legacy fallbacks beside new code. Every security gate ships with a mutation test that turns a named test red when the gate is removed. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for reporting vulnerabilities privately.

## Documentation index

- [The developer guide](https://deterministicstatemachine.github.io/dsm/) — plug your app into DSM, page by page, with screenshots and copy-paste commands; source in [guide/](guide/)
- [Apps plugged into DSM](https://deterministicstatemachine.github.io/dsm/apps.html) — Wildstate, OpenBoxes for DSM, CBFpy for DSM, Sennite: Factions; their code is in [Irrefutable Labs' repositories](https://github.com/orgs/Irrefutable-Labs/repositories)
- Where the code lives — core [dsm/src/](dsm_client/deterministic_state_machine/dsm/src/) (`core`, `bilateral`, `sofi`, `dlv`, `economic`, `ccb`, `vault`, `bitcoin`, `emissions`, `crypto`), SDK routes [dsm_sdk/src/handlers/](dsm_client/deterministic_state_machine/dsm_sdk/src/handlers/), storage node [dsm_storage_node/](dsm_storage_node/), appliance [crates/](crates/), Android [dsm_client/android/](dsm_client/android/), frontend [dsm_client/frontend/](dsm_client/frontend/)
- [Bench proofs](docs/bench-proofs/) — the silicon proof log
- [Quickstart](QUICKSTART.md), [Plug your app into DSM](BUILDING_APPS.md), [Beta roadmap](BETA_ROADMAP.md), [Contributing](CONTRIBUTING.md), [Code of Conduct](CODE_OF_CONDUCT.md), [Security](SECURITY.md), [Support](SUPPORT.md), [Changelog](CHANGELOG.md)
- [Proto schema](proto/dsm_app.proto) — the wire format

## License

Licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
