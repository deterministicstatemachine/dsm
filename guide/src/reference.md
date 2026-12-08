# Grants, commands and routes

## Grants

What an offer asks the player to let your app do without asking again:

| `grant.` | Lets your app | Asked with |
|---|---|---|
| `send(object, perRequest, total)` | be sent an object, within caps per request and in total | `ask.send` |
| `owns(objects)` | be shown a proof of what the wallet owns of these objects, and of any you issued | `ask.owns` |
| `accept()` | hand the player objects your account issued | `ask.accept`, then `give` |
| `contacts()` | read the DSM identities of the wallet's contacts, and nothing more | `ask.contacts` |
| `trade(a, b, caps)` | trade between two objects through your vaults, within caps | `ask.price`, `ask.trade`; a wallet receives only an object it added, so `ask.accept` your coin first |
| `match(caps)` | take stakes in matches your app referees, within caps | `ask.match.stake`, `decide`, `ask.match.collect` |
| `duel(programs, caps)` | take stakes in matches a pinned program decides | `ask.duel.*` |
| `state()` | have the wallet sign and store a write at a cell your app names, as one of that cell's writers; spends nothing | `ask.state.write` |
| `contribute(caps)` | have the wallet commit an amount to what your app names, the wallet's to take back at any time, within caps | `ask.contribution.commit`, `returnContribution`, `ask.contribution.takeBack` |

`ask.login` and `ask.sign` are never in a grant: each waits for the player on the device. Requests that move nothing run without asking, up to the offer's `freeRequests` (64 unless the offer says otherwise); past that, each waits for the player. An offer may also name objects to `adopt`: the wallet takes them up when it connects, so it can hold them. A payment inside the grant's caps keeps running past that count until one fails; from then on, every request waits for the player.

The wallet answers a connection's requests in order: a request that waits for the player holds up every later one on that connection. On the beta network a request settles in a few seconds to about half a minute; `wait` (in the clients) holds one read on the host's record until it has: the host records the wallet's answer, then establishes the fact itself and records that, and each entry ends the read.

## Outcomes and facts

| Outcome, the wallet's word | |
|---|---|
| `unanswered` | the wallet has not answered yet |
| `carried_out` | the wallet did it |
| `awaiting_approval` | it waits for the player |
| `declined` | the player said no |
| `failed` | it could not be done |

| Fact, your account's evidence | |
|---|---|
| `received` | your account took up a transfer the wallet sent |
| `owns` | a proof of what the wallet owns verified |
| `signed` | a signature over the asked words checked |
| `staked` | the wallet's stake is held under the match's terms |
| `collected` | the match's verdict paid the wallet |
| `contributed` | the wallet's contribution is held under the contribution's terms |
| `taken_back` | a contribution went back to the wallet |
| `written` | the wallet's write is the final occupant of the cell your app named |
| `duel_staked`, `duel_started`, `duel_withdrawn`, `duel_settled` | where a match a pinned program decides stands |
| `none` | nothing to establish: a price, a trade's notification, contacts |

## The app's command line

`dsm-app <command>` drives your app's account; `dsm-app help` lists the commands. From the repo, `make app ARGS="<command>"` runs the same. Amounts are in the object's own units.

| Command | What it does |
|---|---|
| `up` | start your app's account on the beta network (a new one the first time, in `.dsm-dev` in this folder) and fund it; it keeps running in the background |
| `down` | stop it |
| `status` | whether it is running, and where |
| `id` | this account's identity |
| `fund` | ERA from the faucet, unless the account holds some |
| `owned` | what it owns |
| `issue <SYMBOL> <name> <supply> [decimals]` | issue a new object; this account holds the supply |
| `give <wallet> <object> <amount>` | give a connected wallet some of an object |
| `offer <name> <object> <per-request> <total> [coin]` | a connect code: be sent `<object>` within those caps, be shown what the wallet owns, hand it objects this account issues, read its contacts, referee matches it stakes `<object>` in (1.00 a match, 2.00 in all); with `[coin]`, sell it `<coin>` for `<object>` through this account's vault (1.00 a trade, 5.00 in all) |
| `connections` | every connected wallet |
| `send <connection> <object> <amount>` | ask a wallet to send this account some of an object |
| `owns <connection> <object>` | ask a wallet to prove what it owns of an object |
| `accept <connection> <object>` | ask a wallet to accept an object this account issued |
| `login <connection>` | ask a wallet to sign in (the player approves on the device) |
| `contacts <connection>` | ask a wallet who its contacts are |
| `vault <a> <reserve-a> <b> <reserve-b>` | open a vault that trades between two objects, funded from what this account owns (the fee is 0.30%) |
| `vaults` | this account's vaults and their reserves |
| `price <connection> <from> <to> <amount>` | ask what `<amount>` of `<from>` would get in `<to>` through this account's vaults (information, never a fact) |
| `trade <connection> <from> <to> <amount> [percent]` | the wallet accepts `<to>`, this account prices the trade, then asks for it at no less than `[percent]` (95) of the price |
| `stake <connection> <opponent> <match> <object> <amount> <A\|B> [against]` | ask a wallet to stake on a match this account referees, against the wallet of `<opponent>` (its connection); side B passes side A's stake id as `[against]` |
| `decide <stake> <A\|B\|void>` | decide a match: who the stakes pay |
| `collect <connection> <stake>...` | ask the winner's wallet to collect the stakes |
| `result <connection> <seq>` | what became of a request |
| `wait <connection> <seq> [answered]` | wait until a request settles (its fact established, or declined or failed), then show it as `result` does; with `answered`, until the wallet answers instead. A trade establishes no fact here (it shows in `vaults`), so wait for its answer, which follows its proof |
| `activity [after]` | what calls and wallets did to this account |

## The terminal wallets

`dsm-dev-wallet <command>` drives a player's wallet in the terminal: `up`, `down`, `status`, `id`, `fund`, `owned`, `connect`, `connections`, `sync`, `pending`, `approve`, `decline`, `log`, `disconnect`. With `DSM_WALLET_NAME=wallet2` in front, it drives a second one, for matches. `dsm-dev-wallet help` lists them. From the repo, `make wallet ARGS="..."` and `make wallet2 ARGS="..."` run the same.

## What the install puts on your machine

| | What it is |
|---|---|
| `dsm-app-host` | your app's own DSM account; `--help` lists its flags, `--network beta` joins the beta network |
| `dsm-app`, `dsm-dev-wallet` | the commands above |
| `dsm-connect-starter` | the starter app, on http://127.0.0.1:3000; run it in your app's folder |
| `~/.local/share/dsm/clients/` | the TypeScript client's package (`npm install` it) and the Python client's wheel (`pip install` it) |
| `~/.local/share/dsm/examples/` | `first_payment.py` and `account_status.py` |

`install.sh` checks every download against the release's `SHA256SUMS` before it unpacks anything. `DSM_PREFIX` installs somewhere other than `~/.local`.

## The make targets, from the repo

| Target | What it does |
|---|---|
| `make doctor` | check the machine's prerequisites, changing nothing |
| `make clients` | build the TypeScript client (both clients' protobuf types are committed) |
| `make client-types` | regenerate both clients' protobuf types after a change to `proto/dsm_app.proto` |
| `make app-dev` | your app's own DSM account on the beta network, funded |
| `make app-dev-local` | the same, on a storage set of your own |
| `make app-dev-down` | stop your app's account |
| `make starter` | the starter app, on http://127.0.0.1:3000 |
| `make dev-wallet`, `make dev-wallet2` | a player's wallet in the terminal, and a second one for matches, funded |
| `make dev-wallet-connect CODE=...` | connect the terminal wallet to an app |
| `make dev-wallet-pending` | requests waiting for the terminal wallet's approval |
| `make phones-connect CODE=...` | open a connect code in the wallet on every phone |
| `make phones-local` | point the phones' wallets at your local set |
| `make dev-down` | stop the terminal wallets, your app's account and the local nodes |
| `make dev-reset` | forget the accounts made on this machine, and your local set if they were on it |
| `make developer-path` | the whole developer path end to end, as CI runs it |
| `make first-run` | a newcomer's first run on a clean Ubuntu with no clone and no Rust: the release's files installed with `install.sh`, the docs alone, to a payment received |

## Routes

The routes your app's account uses:

| Route | Kind | Request | Answer | Client |
|---|---|---|---|---|
| `connect.app.offer` | invoke | `ConnectAppOfferRequestV1` | `ConnectAppOfferV1` | `offer` |
| `connect.app.offerOf` | query | `ConnectOfferRefV1` | `ConnectAppOfferV1` | `offerOf` |
| `connect.app.sessions` | query | none | `ConnectSessionsV1` | `connections` |
| `connect.app.request` | invoke | `ConnectAppRequestIntentV1` | `ConnectRequestRefV1` | `request` |
| `connect.app.status` | invoke | `ConnectRequestRefV1` | `ConnectAppStatusV1` | `result`, `wait` |
| `balance.list` | query | none | `BalancesListResponse` | `owned`, `owns` |
| `wallet.amount` | query | `WalletAmountRequest` | `WalletAmountResponse` | amounts, both ways |
| `token.create` | invoke | `TokenCreateRequest` | `TokenCreateResponse` | `issue` |
| `wallet.sendSmart` | invoke | `OnlineTransferSmartRequest` | `OnlineTransferResponse` | `give` |
| `sofi.createVault`, `sofi.vaults`, `sofi.close` | invoke | `SofiCreateVaultRequest`, none, `SofiCloseRequest` | `SofiVaultCreatedResponse`, `SofiVaultsResponse` | `openVault`, `vaults`, `closeVault` |
| `escrow.adjudicate` | invoke | `EscrowOutcomeRequest` | `EscrowVerdictResponse` | `decide`, `returnContribution` |
| `faucet.claim` | invoke | `FaucetClaimRequest` | `FaucetClaimResponse` | `fund` |

And a wallet's: `connect.preview` (query), `connect.approve`, `connect.sync`, `connect.list` (query), `connect.connectedBy` (query), `connect.pending` (query), `connect.respond`, `connect.log` (query), `connect.disconnect`, and for matches a pinned program decides `connect.duelWithdraw`, `connect.duelSettle`, `connect.duelCollect`.

`GET /activity/{after}` returns `AppHostActivityV1`: your account's identity, and a record of each call and each wallet's visit to the relay. `GET /activity/{after}/wait` returns the same once the record has an entry after `after`, or empty after twenty seconds. Every plain result keeps the wire's message as `raw`, and `pb` exports every generated message, for anything the plain fields leave out.

## Offline

Your app's own calls are all online. Offline transfers are the wallet's feature, between two wallets: a bearer transfer carries any object whose policy lets it move, from one wallet's offline account to another's. Today that needs a hardware board on both sides, each set up and stamped by DSM's owner (a board without the owner's stamp is refused), it is available on Android (the iOS app has no board link yet, and refuses), and a trade offline is two one-way transfers.

## More

- [BUILDING_APPS.md](https://github.com/deterministicstatemachine/dsm/blob/main/BUILDING_APPS.md): this guide's material on one page.
- [QUICKSTART.md](https://github.com/deterministicstatemachine/dsm/blob/main/QUICKSTART.md): the machine set-up, and the rest of the repo's build.
- [`clients/typescript`](https://github.com/deterministicstatemachine/dsm/tree/main/clients/typescript) and [`clients/python`](https://github.com/deterministicstatemachine/dsm/tree/main/clients/python): the clients, each with its README.
