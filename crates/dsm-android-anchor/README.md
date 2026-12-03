<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# dsm-android-anchor — on-device glue for the v2 anchor (Software-Authority / Hardware-Identity)

The phone's USB link to its own RP2350/TROPIC01 board, plus gated device-setup ops. An offline
payment needs a board on **both sides** (owner, 2026-11-07): the payer's makes the release, the
receiver's draws the challenge, checks the release and commits the receive. One appliance factory
serves both sides, and a phone without its own stamped board neither pays nor receives offline.

Workspace-EXCLUDED (its own workspace root); built via cargo-ndk for Android. Its host tests (the board
setup against a model of the RP2350 bootloader, the USB appliance client) run from this directory
with `cargo test --release --locked --lib`, as CI's `phone-anchor` job runs them.

## Build flavors

The Android build needs `cargo-ndk`, the `aarch64-linux-android` Rust target, `protoc` on `PATH`,
and the NDK the app's Gradle build pins (`ndkVersion` in `dsm_client/android/app/build.gradle.kts`,
27.0.12077973). `.cargo/config.toml` builds arm64 with the ARMv8 crypto extension (`+aes`), so the
library does not run on a phone whose CPU lacks it.

Default (no installs: the glue's one JNI export, `installAnchorTransport`, is left out, so the `.so`
can neither pay nor receive offline):

```sh
export ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/27.0.12077973
cargo ndk -t arm64-v8a --platform 23 build --release --locked
```

Bench (adds `installAnchorTransport`: the board's appliance for paying and receiving offline, and the
board setup). CI's `phone-anchor` job builds this one:

```sh
cargo ndk -t arm64-v8a --platform 23 build --release --locked --features on_device_installs
```

## Packaging

This crate's cdylib links `dsm_sdk` statically, so its `.so` carries ALL of `dsm_sdk`'s JNI exports
plus the glue's. The app's Gradle build (`refreshDsmJniLibs`) takes it from
`target/<triple>/release/` (or `debug/`), renames it `libdsm_sdk.so` and copies it into
`dsm_client/android/app/src/main/jniLibs/<abi>/`; nothing needs copying by hand. Only when no
cdylib has been built here does Gradle package the staged `libdsm_sdk.so` that `make android-libs`
builds from `dsm_sdk` alone, which has none of the glue.

## Device setup order

1. A new board is set up from this phone, plugged in with BOOTSEL held (Appliance → Production
   setup): a test part's chip prepared, its try-run on the trial image, then the one-time burns, each
   step read back (`crates/dsm-anchor-secure-monitor/scripts/anchor-secure-boot/RUNBOOK.md`, "From the
   phone").
2. Attach the appliance over USB-OTG. Android asks to allow it. Attaching changes nothing: a status
   read of a new anchor reports it as awaiting its install.
3. In the wallet's Appliance screen, try the install, read what it makes permanent, and install it.
   The anchor goes through the try-run again itself and refuses, with nothing written, unless it passes.
   The wallet installs for good only a board carrying the owner's stamp (DSM Amendment A38,
   `crates/dsm-board-stamp`), which the board takes before its install.

Every path fails closed: absent factory ⇒ offline-bearer sends error ("offline = chips"); any
USB/chip failure inside an op ⇒ `DsmError` ⇒ no release.
