# dsm-app-client (Python)

Plug your app into DSM: a client for a `dsm-app-host`'s local ingress, which is your app's own DSM account. Python 3.10+, standard library plus `protobuf`.

Its protobuf types (`dsm_app_client/generated/dsm_app_pb2.py`) are committed, so it installs with no protoc. Install it into your app's virtual environment from PyPI, at the version of the `dsm-app-host` you run:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install dsm-app-client==0.1.1b5
```

Your app's account is a `dsm-app-host`, which comes prebuilt from a release, with no Rust and no clone. The release's `install.sh` checks every download against the release's `SHA256SUMS`, installs `dsm-app-host`, `dsm-app` and `dsm-dev-wallet` into `~/.local/bin` (the commands need Node.js 20+), and puts this wheel in `~/.local/share/dsm/clients`, with the examples beside it. If it says `~/.local/bin` is not on your PATH, add it: `export PATH="$HOME/.local/bin:$PATH"`. Then `dsm-app up`, in your app's folder, runs your app's account on the beta network, funded from the network's faucet ([Your app's own DSM account](https://deterministicstatemachine.github.io/dsm/account.html)):

```bash
curl -fsSLO https://github.com/deterministicstatemachine/dsm/releases/download/v0.1.1-beta.5/install.sh
sh install.sh
dsm-app up
python3 -m venv .venv && . .venv/bin/activate
pip install ~/.local/share/dsm/clients/dsm_app_client-0.1.1b5-py3-none-any.whl
python3 ~/.local/share/dsm/examples/account_status.py
```

From the repo root, `pip install -e clients/python` instead, and the examples are in `clients/python/examples`: `account_status.py` (your account at a glance) and `first_payment.py` (a connect code, a wallet, 0.05 ERA received). After a change to `proto/dsm_app.proto`, `make client-types` regenerates the types; CI fails when they differ (`ci/client_types_check.sh`).

- `AppAccount`: `offer`, `connections`, `request`, `result`, `wait`; `issue`, `give`; `open_vault`, `vaults`, `close_vault`; `decide`, `return_contribution`; `owned`, `owns`, `identity`, `fund`; and `ingress.activity`.
- `WalletAccount`: `preview`, `approve`, `connections`, `sync`, `pending`, `respond`, `log`, `disconnect`.
- `grant.*` builds what an offer asks for; `ask.*` builds requests (`send`, `owns`, `accept`, `contacts`, `login`, `sign`, `price`, `trade`, `match.*`, `duel.*`, `state.write`, `contribution.*`).
- Objects are named by symbol (`"ERA"`, `"SWORD"`) or id; amounts in the object's own units (`"0.10"`). Results are plain dataclasses: `outcome`, `fact`, `owns`, `signed`, with the wire's message as `raw`. `pb` is every generated message.
- `local_app()` and `local_wallet("wallet" | "wallet2")` find the accounts `dsm-app up` and `dsm-dev-wallet up` (or, from the repo, `make app-dev` and `make dev-wallet`) run, in the `.dsm-dev` folder above the working directory, or the one `DSM_DEV_DIR` names. Elsewhere, `AppAccount(Ingress.from_secret_file(url, secret_file))`.

The guide: [https://deterministicstatemachine.github.io/dsm/](https://deterministicstatemachine.github.io/dsm/), and on one page, [BUILDING_APPS.md](https://github.com/deterministicstatemachine/dsm/blob/main/BUILDING_APPS.md).
