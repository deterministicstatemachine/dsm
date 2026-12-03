# dsm-app-client (TypeScript)

Plug your app into DSM: a client for a `dsm-app-host`'s local ingress, which is your app's own DSM account. Node.js 20+.

Its protobuf types (`src/generated/dsm_app_pb.ts`) are committed, so it builds with `tsc` alone and no protoc. Install it into your app from npm, at the version of the `dsm-app-host` you run:

```bash
npm install dsm-app-client@0.1.1-beta.5
```

Your app's account is a `dsm-app-host`, which comes prebuilt from a release, with no Rust and no clone. The release's `install.sh` checks every download against the release's `SHA256SUMS`, installs `dsm-app-host` and the commands below into `~/.local/bin`, and puts this package in `~/.local/share/dsm/clients`:

```bash
curl -fsSLO https://github.com/deterministicstatemachine/dsm/releases/download/v0.1.1-beta.5/install.sh
sh install.sh
npm install ~/.local/share/dsm/clients/dsm-app-client-0.1.1-beta.5.tgz
```

If it says `~/.local/bin` is not on your PATH, add it: `export PATH="$HOME/.local/bin:$PATH"`. Then, in your app's folder, `dsm-app up` runs your app's account on the beta network, funded from the network's faucet ([Your app's own DSM account](https://deterministicstatemachine.github.io/dsm/account.html)).

From the repo root, `make clients` runs `npm ci` and `tsc`; after a change to `proto/dsm_app.proto`, `make client-types` regenerates the types, and CI fails when they differ (`ci/client_types_check.sh`).

- `AppAccount`: `offer`, `connections`, `request`, `result`, `wait`; `issue`, `give`; `openVault`, `vaults`, `closeVault`; `decide`, `returnContribution`; `owned`, `owns`, `identity`, `fund`; and `ingress.activity`.
- `WalletAccount`: `preview`, `approve`, `connections`, `sync`, `pending`, `respond`, `log`, `disconnect`.
- `grant.*` builds what an offer asks for; `ask.*` builds requests (`send`, `owns`, `accept`, `contacts`, `login`, `sign`, `price`, `trade`, `match.*`, `duel.*`, `state.write`, `contribution.*`).
- Objects are named by symbol (`"ERA"`, `"SWORD"`) or id; amounts in the object's own units (`"0.10"`). Results are plain: `outcome`, `fact`, `owns`, `signed`, with the wire's message as `raw`. `pb` is every generated message.
- `localAccount("app" | "wallet" | "wallet2")` finds the accounts `dsm-app up` and `dsm-dev-wallet up` run (from the repo, `make app-dev`, `make dev-wallet` and `make dev-wallet2`), in the `.dsm-dev` folder above the working directory, or the one `DSM_DEV_DIR` names. Elsewhere, `new AppAccount(await Ingress.fromSecretFile(url, secretFile))`.

Two command-line tools come with it: `dsm-app` (your app's account: `dsm-app up` starts it with the `dsm-app-host` on PATH, or the one `DSM_APP_HOST` names) and `dsm-dev-wallet` (a terminal wallet; `DSM_WALLET_NAME=wallet2` for the second). `install.sh` puts both in `~/.local/bin`. From the repo root, `make app ARGS=...`, `make wallet ARGS=...` and `make wallet2 ARGS=...` run them.

The guide: [https://deterministicstatemachine.github.io/dsm/](https://deterministicstatemachine.github.io/dsm/), and on one page, [BUILDING_APPS.md](https://github.com/deterministicstatemachine/dsm/blob/main/BUILDING_APPS.md).
