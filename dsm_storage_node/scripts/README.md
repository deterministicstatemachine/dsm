# dsm_storage_node/scripts/

This directory holds two client binding-chain checks, not storage-node
scripts:

- **`tests/`**
  - `test_hashchain_binding_chain.sh`
  - `test_protocol_metrics_binding_chain.sh`

Both name their files by paths relative to the repository root, so they run
from there. They are out of date: most of the client files they check
(`jni_bindings.rs`, `DsmWallet.kt`, `JsWalletBridge.kt`, `dsm-bridge.js`,
`dsm-bridge.ts`, `useBridge.ts`, the HashChain, ProtocolMetrics and Home
screens) no longer exist, so both fail as they stand. Nothing in CI or the
Makefile runs them.

For storage nodes:

- A local storage set is `make nodes-up` (and `nodes-down`, `nodes-status`,
  `nodes-reset`) from the repository root, which runs `scripts/dev_net.sh` and
  `crates/dsm-dev-net`. See [the storage node README](../README.md).
- Deployment is [`dsm_storage_node/deploy/`](../deploy/): `provision_ovh.sh`
  or `provision_aws.sh`, then `assemble_storage_set.sh`.
