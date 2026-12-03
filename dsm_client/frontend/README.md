# DSM Wallet Frontend

The React wallet UI. The Android and iOS apps load the same bundle. It is wired for deterministic,
protobuf-only integration with the DSM core: it renders, and every rule lives in Rust.

- Screens call Rust through `dsmClient`, defined in `src/dsm/index.ts` and imported through its
  re-export `src/services/dsmClient.ts`. SoFi, escrow, Connect and the anchor are their own modules
  in `src/dsm/`, imported by name.
- Never call the bridge directly from screens; only `dsmClient` talks to the binary bridge, through
  the bridge modules in `src/dsm/` (`WebViewBridge/`, `NativeHostBridge.ts`,
  `NativeBoundaryBridge.ts`).
- No JSON/hex/Base32 at the transport boundary—protobuf bytes only.

## Skins

The wallet has two looks, picked on first launch (`src/components/LookPicker.tsx`) and changed
later in Settings: DGen, the Game Boy, which a phone starts in, and Modern
(`src/components/modern/`), which also has a dark scheme and Simple mode. The choice is kept as a
native preference (`src/runtime/skinPreferences.ts`).

## Build and test

Requirements: Node.js 24 and npm 11 or later (`.nvmrc` at the repository root, `engines` in
`package.json`), and Python 3: `start`, `build`, `test` and `type-check` first run
`scripts/real_code_guard.py`.

```bash
# from dsm_client/frontend, in the order CI's Frontend job runs them
npm ci
npm run lint
npm run type-check
npm test
npm run build       # the Android bundle, copied into ../android/app/src/main/assets and checked
npm run build:ios   # the iOS bundle, copied into ../ios/DsmWallet/www
```

From the repository root, `make frontend` and `make ios-frontend` run the two builds, and
`make android` and the `make ios-*` targets build the apps around them (root README, "Wallet apps
and frontend").

## Start here

The bridge contract is `../android/app/src/main/java/com/dsm/wallet/bridge/SinglePathWebViewBridge.kt`
on Android, and `../ios/DsmWallet/Web/WalletWebView.swift` with `../ios/DsmWallet/Bridge/` on iOS.
The wire format is `../../proto/dsm_app.proto`; its TypeScript bindings are in `src/proto/`.
