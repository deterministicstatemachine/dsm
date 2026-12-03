# Connect starter

An ordinary web app plugged into DSM, and the place to build one from pieces.

With DSM's tools installed from a release ([Set up your machine](https://deterministicstatemachine.github.io/dsm/setup.html)), it is the `dsm-connect-starter` command. In your app's folder, your app's account on the beta network, funded, then the starter, on http://127.0.0.1:3000, in a terminal of its own:

```bash
dsm-app up
dsm-connect-starter
```

From the repo root instead, your app's account on the beta network, funded (`make app-dev-local` puts it on a storage set of your own instead):

```bash
make app-dev
```

Then the starter, on http://127.0.0.1:3000:

```bash
make starter
```

The page has three kinds of pieces: objects your app issues (and a shop that sells one), what the wallet lets your app do (the offer and its grants), and what your app asks a connected wallet (send, owns, contacts, sign in, sign, accept, give, price, trade, stake, decide, collect). Under each piece is the code it is, in TypeScript or Python; the button makes the same call. Nothing on the page is a mock-up: every call reaches your account, and the facts it establishes show in the tables below.

- [src/server.ts](src/server.ts) is the server: the only thing that talks to the account, and the only thing that holds its secret. Its routes take pieces.
- [src/pieces.ts](src/pieces.ts) is the one mapping from a piece to its client calls. Each call carries the value the server hands the client and the same call written in TypeScript and in Python, made side by side; the server runs the value, the page shows the text.
- [src/shown-code.test.ts](src/shown-code.test.ts) proves they are the same: it evaluates every shown call with the real TypeScript client and (through [shown_python.py](shown_python.py)) the real Python client and checks it makes what the server runs, type-checks every shown TypeScript program against the client, and binds every call in every shown Python program to the client's signatures. `npm test` after `npm run build`; `make developer-path` runs it first.
- [src/own-page.ts](src/own-page.ts) is who the server answers: its own page and nothing else on the machine (by `Host`, `Origin`, and a JSON body on a POST). Your own server needs the same checks, or a sign-in of its own; [src/own-page.test.ts](src/own-page.test.ts) tests them.
- [page.html](page.html) is the page: it composes pieces and talks to the server, never to the account.
- [src/check.ts](src/check.ts) drives every piece once through the server's API and two terminal wallets; `make developer-path` runs it.

Settings, as environment variables: `STARTER_NAME` (the app's name in the offer; default `Connect Starter`), `STARTER_PER_REQUEST` and `STARTER_TOTAL` (the send grant the page starts from, in ERA; default 0.10 and 1.00), `STARTER_STAKE` (the match cap, in ERA; default 1.00), `STARTER_PORT` (default 3000).

The guide: [Make an offer, connect a wallet](https://deterministicstatemachine.github.io/dsm/connect.html) walks the page, and on one page, [BUILDING_APPS.md](../../BUILDING_APPS.md).
