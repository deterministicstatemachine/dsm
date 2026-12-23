
# ---------------------------------------------------------------------------
# DSM Protocol — Makefile
# All developer tasks run through here. Bash scripts in scripts/ are
# implementation details; this file is the only documented entrypoint.
#
# Usage:
#   make help         — list all targets
#   make menu         — interactive launcher for common tasks
#   make doctor       — check local prerequisites without changing files
#   make setup        — first-time onboarding
#   make build        — Rust workspace build
#   make nodes-up     — start your own local storage set
#   make app-dev      — your app's own DSM account on it (BUILDING_APPS.md)
#   make android      — build debug APK (includes native libs)
#   make install      — build + install APK on all connected adb devices
#   make test         — Rust + frontend tests
#   make clean        — wipe all build artifacts
#
# Windows developers: use scripts/dev.ps1 instead of this Makefile.
#   .\scripts\dev.ps1 help
# Android builds on Windows require WSL2 — see QUICKSTART.md.
# ---------------------------------------------------------------------------

# Prefer homebrew bash (4+) for associative arrays used by SBOM scripts.
# Fall back to system bash if homebrew isn't installed.
SHELL := $(shell command -v /opt/homebrew/bin/bash 2>/dev/null || echo /bin/bash)
REPO_ROOT := $(shell cd "$(dir $(abspath $(lastword $(MAKEFILE_LIST))))" && pwd)
ANDROID_DIR := $(REPO_ROOT)/dsm_client/android
NDK_DIR := $(REPO_ROOT)/dsm_client/deterministic_state_machine
FRONTEND_DIR := $(REPO_ROOT)/dsm_client/frontend
STORAGE_NODE_DIR := $(REPO_ROOT)/dsm_storage_node
JNILIBS_DIR := $(ANDROID_DIR)/app/src/main/jniLibs
REPO_JNILIBS_DIR := $(NDK_DIR)/jniLibs
CARGO_CONFIG := $(NDK_DIR)/dsm_sdk/.cargo/config.toml
CARGO_CONFIG_TEMPLATE := $(NDK_DIR)/dsm_sdk/.cargo/config.toml.template
ANDROID_LOCAL_PROPERTIES := $(ANDROID_DIR)/local.properties
RUST_TOOLCHAIN_FILE := $(REPO_ROOT)/rust-toolchain.toml
ANDROID_APP_GRADLE := $(ANDROID_DIR)/app/build.gradle.kts

.DEFAULT_GOAL := help

.PHONY: menu
menu: ## Interactive launcher for common developer tasks
	@bash -lc 'set -e; \
		options=(setup doctor build frontend android install test lint nodes-up nodes-down nodes-status app-dev dev-wallet starter phones-local dev-down clean quit); \
		PS3="Select DSM task: "; \
		select opt in "$${options[@]}"; do \
			case "$$opt" in \
				quit) exit 0 ;; \
				"") echo "Invalid selection" ;; \
				*) $(MAKE) "$$opt"; break ;; \
			esac; \
		done'

.PHONY: help
help: ## Show this help
	@echo ""
	@echo "DSM Protocol — available targets:"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'
	@echo ""

# ---------------------------------------------------------------------------
# SETUP
# ---------------------------------------------------------------------------

.PHONY: doctor
doctor: ## Check local prerequisites and repo state without changing files; fails when a prerequisite is missing
	@echo "==> DSM doctor"
	@PINNED_RUST="$$(sed -n 's/^channel = \"\([^\"]*\)\".*/\1/p' "$(RUST_TOOLCHAIN_FILE)" | head -1)"; \
	command -v cargo >/dev/null 2>&1 && echo "    cargo: $$(cargo --version)" || echo "    MISSING: cargo (install from https://rustup.rs)"; \
	command -v rustc >/dev/null 2>&1 && echo "    rustc: $$(rustc --version)" || echo "    MISSING: rustc (install from https://rustup.rs)"; \
	[ -n "$$PINNED_RUST" ] && echo "    rust toolchain pin: $$PINNED_RUST ($(notdir $(RUST_TOOLCHAIN_FILE)))" || true
	@command -v rustfmt >/dev/null 2>&1 && echo "    rustfmt: installed" || echo "    MISSING: rustfmt (run: rustup component add rustfmt)"
	@command -v cargo-clippy >/dev/null 2>&1 && echo "    clippy: installed" || echo "    MISSING: clippy (run: rustup component add clippy)"
	@command -v protoc >/dev/null 2>&1 && echo "    protoc: $$(protoc --version)" || echo "    MISSING: protoc"
	@command -v node >/dev/null 2>&1 && echo "    node: $$(node --version)" || echo "    MISSING: node"
	@command -v npm >/dev/null 2>&1 && echo "    npm: $$(npm --version)" || echo "    MISSING: npm"
	@BASH_VER=$$(bash --version | head -1 | sed 's/.*version \([0-9]*\).*/\1/'); \
	if [ "$$BASH_VER" -ge 4 ] 2>/dev/null; then \
		echo "    bash: version $$BASH_VER (OK)"; \
	else \
		echo "    bash: version $$BASH_VER (SBOM scripts need bash 4+; brew install bash)"; \
	fi
	@command -v adb >/dev/null 2>&1 && echo "    adb: available" || echo "    adb: optional (needed only for device install/debug)"
	@command -v psql >/dev/null 2>&1 && echo "    psql: available" || echo "    psql: optional until you run local storage nodes"
	@command -v java >/dev/null 2>&1 && echo "    java: $$(java -version 2>&1 | head -1)" || echo "    java: optional until Android builds"
	@command -v cargo-ndk >/dev/null 2>&1 && echo "    cargo-ndk: $$(cargo ndk --version)" || echo "    cargo-ndk: optional until Android builds (install via cargo install cargo-ndk)"
	@GRADLE_NDK_VERSION="$$(sed -n 's/.*ndkVersion = \"\([^\"]*\)\".*/\1/p' "$(ANDROID_APP_GRADLE)" | head -1)"; \
	NDK=""; \
	NDK_SOURCE=""; \
	NDK_VERSION=""; \
	HOST_TAG=""; \
	if [ -n "$$ANDROID_NDK_HOME" ]; then \
		NDK="$$ANDROID_NDK_HOME"; \
		NDK_SOURCE="ANDROID_NDK_HOME"; \
	elif [ -n "$$ANDROID_NDK_ROOT" ]; then \
		NDK="$$ANDROID_NDK_ROOT"; \
		NDK_SOURCE="ANDROID_NDK_ROOT"; \
	elif [ -f "$(CARGO_CONFIG)" ]; then \
		NDK="$$(sed -n 's/^ANDROID_NDK_ROOT = { value = \"\([^\"]*\)\",.*/\1/p' "$(CARGO_CONFIG)" | head -1)"; \
		NDK_SOURCE="make setup ($(notdir $(CARGO_CONFIG)))"; \
	fi; \
	if [ -n "$$NDK" ]; then \
		if [ -d "$$NDK" ]; then \
			NDK_VERSION="$$(basename "$$NDK")"; \
			HOST_TAG="$$(ls "$$NDK/toolchains/llvm/prebuilt" 2>/dev/null | head -1)"; \
			echo "    android ndk: $$NDK_SOURCE -> $$NDK"; \
			echo "    android ndk version: $$NDK_VERSION"; \
			[ -n "$$HOST_TAG" ] && echo "    android ndk host tag: $$HOST_TAG" || echo "    android ndk host tag: unresolved"; \
		else \
			echo "    android ndk: $$NDK_SOURCE points to missing directory ($$NDK)"; \
		fi; \
	else \
		echo "    android ndk: not configured (run make setup before Android builds)"; \
	fi; \
	[ -n "$$GRADLE_NDK_VERSION" ] && echo "    gradle ndkVersion: $$GRADLE_NDK_VERSION" || true; \
	if [ -n "$$NDK_VERSION" ] && [ -n "$$GRADLE_NDK_VERSION" ] && [ "$$NDK_VERSION" != "$$GRADLE_NDK_VERSION" ]; then \
		echo "    WARNING: configured NDK version ($$NDK_VERSION) does not match Gradle ndkVersion ($$GRADLE_NDK_VERSION)"; \
	fi
	@SDK=""; \
	SDK_SOURCE=""; \
	if [ -n "$$ANDROID_HOME" ] && [ -d "$$ANDROID_HOME" ]; then \
		SDK="$$ANDROID_HOME"; \
		SDK_SOURCE="ANDROID_HOME"; \
	elif [ -n "$$ANDROID_SDK_ROOT" ] && [ -d "$$ANDROID_SDK_ROOT" ]; then \
		SDK="$$ANDROID_SDK_ROOT"; \
		SDK_SOURCE="ANDROID_SDK_ROOT"; \
	elif [ -f "$(ANDROID_LOCAL_PROPERTIES)" ]; then \
		SDK="$$(sed -n 's/^sdk.dir=//p' "$(ANDROID_LOCAL_PROPERTIES)" | tail -1 | sed 's/\\\\/\\/g; s/\\:/:/g; s/\\ / /g')"; \
		SDK_SOURCE="local.properties"; \
	fi; \
	if [ -n "$$SDK" ] && [ -d "$$SDK" ]; then \
		echo "    android sdk: configured via $$SDK_SOURCE"; \
	else \
		echo "    android sdk: not configured (make setup will try to detect it)"; \
	fi
	@if [ ! -d "$(FRONTEND_DIR)/node_modules" ]; then \
		echo "    frontend deps: missing (run make setup)"; \
	elif [ "$(FRONTEND_DIR)/package-lock.json" -nt "$(FRONTEND_DIR)/node_modules/.package-lock.json" ]; then \
		echo "    frontend deps: stale (package-lock.json changed since they were installed; run make setup)"; \
	else \
		echo "    frontend deps: present"; \
	fi
	@CURRENT_NDK="$${ANDROID_NDK_HOME:-$$ANDROID_NDK_ROOT}"; \
	if [ -f "$(CARGO_CONFIG)" ]; then \
		CFG_NDK="$$(sed -n 's/^ANDROID_NDK_ROOT = { value = \"\([^\"]*\)\",.*/\1/p' "$(CARGO_CONFIG)" | head -1)"; \
		CFG_VERSION=""; \
		CFG_HOST_TAG="$$(sed -n 's|.*toolchains/llvm/prebuilt/\([^/]*\)/bin/.*|\1|p' "$(CARGO_CONFIG)" | head -1)"; \
		[ -n "$$CFG_NDK" ] && CFG_VERSION="$$(basename "$$CFG_NDK")"; \
		echo "    android cargo config: present"; \
		[ -n "$$CFG_NDK" ] && echo "      ndk root: $$CFG_NDK" || true; \
		[ -n "$$CFG_VERSION" ] && echo "      ndk version: $$CFG_VERSION" || true; \
		[ -n "$$CFG_HOST_TAG" ] && echo "      host tag: $$CFG_HOST_TAG" || true; \
		if [ -n "$$CURRENT_NDK" ] && [ -n "$$CFG_NDK" ] && [ "$$CFG_NDK" != "$$CURRENT_NDK" ]; then \
			echo "    WARNING: .cargo/config.toml NDK root differs from the current environment"; \
		fi; \
	else \
		echo "    android cargo config: missing (run make setup)"; \
	fi
	@missing=""; \
	for tool in cargo rustc rustfmt cargo-clippy protoc node npm; do \
		command -v "$$tool" >/dev/null 2>&1 || missing="$$missing $$tool"; \
	done; \
	if [ -n "$$missing" ]; then \
		echo "==> MISSING:$$missing (QUICKSTART.md, Prerequisites)"; \
		exit 1; \
	fi; \
	echo "==> every prerequisite is here"

.PHONY: android-sdk-config
android-sdk-config: ## Detect Android SDK and write ignored local.properties for Gradle
	@SDK=""; \
	if [ -n "$$ANDROID_HOME" ] && [ -d "$$ANDROID_HOME" ]; then \
		SDK="$$ANDROID_HOME"; \
	elif [ -n "$$ANDROID_SDK_ROOT" ] && [ -d "$$ANDROID_SDK_ROOT" ]; then \
		SDK="$$ANDROID_SDK_ROOT"; \
	elif [ -d "$$HOME/Library/Android/sdk" ]; then \
		SDK="$$HOME/Library/Android/sdk"; \
	elif [ -d "$$HOME/Android/sdk" ]; then \
		SDK="$$HOME/Android/sdk"; \
	fi; \
	if [ -z "$$SDK" ]; then \
		echo "WARNING: Android SDK not found. Set ANDROID_HOME or ANDROID_SDK_ROOT, or install the SDK in a standard location."; \
		exit 0; \
	fi; \
	ESCAPED_SDK="$$SDK"; \
	ESCAPED_SDK="$${ESCAPED_SDK//\\/\\\\}"; \
	ESCAPED_SDK="$${ESCAPED_SDK//:/\\:}"; \
	ESCAPED_SDK="$${ESCAPED_SDK// /\\ }"; \
	mkdir -p "$(ANDROID_DIR)"; \
	printf 'sdk.dir=%s\n' "$$ESCAPED_SDK" > "$(ANDROID_LOCAL_PROPERTIES)"; \
	echo "    Android SDK configured for Gradle (local.properties updated)"

.PHONY: setup
setup: ## First-time developer setup: check deps, auto-configure Android, install frontend deps
	@echo "==> Checking prerequisites..."
	@PINNED_RUST="$$(sed -n 's/^channel = \"\([^\"]*\)\".*/\1/p' "$(RUST_TOOLCHAIN_FILE)" | head -1)"; \
	[ -n "$$PINNED_RUST" ] && echo "==> Rust toolchain pin: $$PINNED_RUST ($(notdir $(RUST_TOOLCHAIN_FILE)))" || true
	@command -v cargo >/dev/null 2>&1 || { echo "ERROR: Rust/cargo not found. Install from https://rustup.rs"; exit 1; }
	@command -v rustc >/dev/null 2>&1 || { echo "ERROR: rustc not found. Install from https://rustup.rs"; exit 1; }
	@echo "    cargo: $$(cargo --version)"
	@echo "    rustc: $$(rustc --version)"
	@command -v npm >/dev/null 2>&1 || { echo "ERROR: npm not found. Install Node.js 20+"; exit 1; }
	@command -v protoc >/dev/null 2>&1 || { echo "ERROR: protoc not found. Install protobuf compiler"; exit 1; }
	@command -v adb >/dev/null 2>&1 || echo "WARNING: adb not found — install Android Platform Tools for device installs"
	@$(MAKE) android-sdk-config
	@GRADLE_NDK_VERSION="$$(sed -n 's/.*ndkVersion = \"\([^\"]*\)\".*/\1/p' "$(ANDROID_APP_GRADLE)" | head -1)"; \
	if [ -z "$$ANDROID_NDK_HOME" ] && [ -z "$$ANDROID_NDK_ROOT" ]; then \
		echo "WARNING: ANDROID_NDK_HOME is not set — skipping Android cargo config generation."; \
		echo "  Set it later and re-run 'make setup' before Android builds."; \
	else \
		NDK="$${ANDROID_NDK_HOME:-$$ANDROID_NDK_ROOT}"; \
		[ -d "$$NDK" ] || { echo "ERROR: configured Android NDK path does not exist: $$NDK"; exit 1; }; \
		HOST_TAG="$$(ls "$$NDK/toolchains/llvm/prebuilt" 2>/dev/null | head -1)"; \
		[ -n "$$HOST_TAG" ] || { echo "ERROR: could not detect Android NDK host tag under $$NDK/toolchains/llvm/prebuilt"; exit 1; }; \
		NDK_VERSION="$$(basename "$$NDK")"; \
		echo "==> Android NDK resolved: $$NDK"; \
		echo "    version: $$NDK_VERSION"; \
		echo "    host tag: $$HOST_TAG"; \
		[ -n "$$GRADLE_NDK_VERSION" ] && echo "    gradle ndkVersion: $$GRADLE_NDK_VERSION" || true; \
		if [ -n "$$GRADLE_NDK_VERSION" ] && [ "$$NDK_VERSION" != "$$GRADLE_NDK_VERSION" ]; then \
			echo "WARNING: configured NDK version ($$NDK_VERSION) does not match Gradle ndkVersion ($$GRADLE_NDK_VERSION)."; \
		fi; \
		command -v cargo-ndk >/dev/null 2>&1 || { echo "Installing cargo-ndk..."; cargo install cargo-ndk; }; \
		echo "    cargo-ndk: $$(cargo ndk --version)"; \
		mkdir -p "$$(dirname "$(CARGO_CONFIG)")"; \
		echo "==> Refreshing dsm_client/deterministic_state_machine/dsm_sdk/.cargo/config.toml from template..."; \
		sed \
			-e "s|__NDK_ROOT__|$$NDK|g" \
			-e "s|__NDK_HOST_TAG__|$$HOST_TAG|g" \
			$(CARGO_CONFIG_TEMPLATE) > "$(CARGO_CONFIG).tmp"; \
		mv "$(CARGO_CONFIG).tmp" "$(CARGO_CONFIG)"; \
		echo "    Refreshed: dsm_client/deterministic_state_machine/dsm_sdk/.cargo/config.toml"; \
		echo "    Configured NDK root: $$NDK"; \
		echo "    Configured NDK host tag: $$HOST_TAG"; \
	fi
	@if [ ! -d "$(FRONTEND_DIR)/node_modules" ] || [ "$(FRONTEND_DIR)/package-lock.json" -nt "$(FRONTEND_DIR)/node_modules/.package-lock.json" ]; then \
		echo "==> Installing frontend dependencies (npm ci: the lockfile is newer than what is installed, or nothing is)..."; \
		cd $(FRONTEND_DIR) && \
			[ -s $$HOME/.nvm/nvm.sh ] && . $$HOME/.nvm/nvm.sh; \
			nvm use --silent 2>/dev/null || true; \
			npm ci; \
	else \
		echo "    Frontend dependencies match package-lock.json — skipping npm ci"; \
	fi
	@echo "==> Setup complete."

# ---------------------------------------------------------------------------
# BUILD
# ---------------------------------------------------------------------------

.PHONY: build
build: ## Build the full Rust workspace
	cargo build --locked --workspace --all-features

.PHONY: build-release
build-release: ## Build Rust workspace in release mode
	cargo build --locked --workspace --all-features --release

# The pinned toolchain's cargo ahead of any other on PATH, for the Android
# builds (RUST_PIN_BIN is defined with `lint`, below). A Homebrew cargo ahead of
# rustup's builds with a rustc that has no Android or thumbv8m target, and the
# build stops at "can't find crate for `core`". Empty where rustup is absent.
PINNED_CARGO_PATH = $(if $(RUST_PIN_BIN),PATH="$(RUST_PIN_BIN):$$PATH",)

.PHONY: android-libs
android-libs: ## Build native .so libs for all Android ABIs (requires NDK)
	@echo "==> Building Android native libs..."
	@rm -f $(JNILIBS_DIR)/arm64-v8a/libdsm_sdk.so \
	        $(JNILIBS_DIR)/armeabi-v7a/libdsm_sdk.so \
	        $(JNILIBS_DIR)/x86_64/libdsm_sdk.so \
	        $(REPO_JNILIBS_DIR)/arm64-v8a/libdsm_sdk.so \
	        $(REPO_JNILIBS_DIR)/armeabi-v7a/libdsm_sdk.so \
	        $(REPO_JNILIBS_DIR)/x86_64/libdsm_sdk.so
	@mkdir -p $(REPO_JNILIBS_DIR)/arm64-v8a \
	          $(REPO_JNILIBS_DIR)/armeabi-v7a \
	          $(REPO_JNILIBS_DIR)/x86_64
	cd $(NDK_DIR) && \
		$(PINNED_CARGO_PATH) DSM_PROTO_ROOT=$(REPO_ROOT)/proto \
		cargo ndk \
			-t arm64-v8a -t armeabi-v7a -t x86_64 \
			-o $(JNILIBS_DIR) \
			--platform 23 \
			build --release --package dsm_sdk --features=jni,bluetooth
	@cp $(NDK_DIR)/target/aarch64-linux-android/release/libdsm_sdk.so $(REPO_JNILIBS_DIR)/arm64-v8a/
	@cp $(NDK_DIR)/target/armv7-linux-androideabi/release/libdsm_sdk.so $(REPO_JNILIBS_DIR)/armeabi-v7a/
	@cp $(NDK_DIR)/target/x86_64-linux-android/release/libdsm_sdk.so $(REPO_JNILIBS_DIR)/x86_64/
	@echo "==> Native libs built."

# ---------------------------------------------------------------------------
# iOS: the Rust SDK as an XCFramework the Xcode project links (dsm_client/ios).
# IOS_TARGETS and IOS_PROFILE narrow a developer build (the simulator alone, debug);
# the default is both slices in release.
# ---------------------------------------------------------------------------
IOS_DIR := $(REPO_ROOT)/dsm_client/ios
IOS_NATIVE := $(IOS_DIR)/Native
IOS_TARGETS ?= aarch64-apple-ios aarch64-apple-ios-sim
IOS_PROFILE ?= release
# The app's deployment target (DsmWallet.xcodeproj sets the same): the Rust
# objects and the link agree on it, or the C objects built for the SDK's own
# iOS version reference stack probes the 10.0 default link has no library for.
IOS_DEPLOYMENT_TARGET ?= 17.0
IOS_PROFILE_FLAG := $(if $(filter release,$(IOS_PROFILE)),--release,)

.PHONY: ios-libs
ios-libs: ## Build the Rust SDK for iOS (device + simulator) into Native/DsmSdk.xcframework
	@echo "==> Building the Rust SDK for iOS ($(IOS_PROFILE): $(IOS_TARGETS))..."
	cd $(NDK_DIR) && \
		DSM_PROTO_ROOT=$(REPO_ROOT)/proto IPHONEOS_DEPLOYMENT_TARGET=$(IOS_DEPLOYMENT_TARGET) \
		cargo build $(IOS_PROFILE_FLAG) --locked --package dsm_sdk --lib --features ffi,bluetooth \
			$(foreach t,$(IOS_TARGETS),--target $(t))
	cd $(NDK_DIR)/dsm_sdk && cbindgen --config cbindgen.toml --crate dsm_sdk --output include/dsm_sdk.h
	@rm -rf $(IOS_NATIVE)/DsmSdk.xcframework $(IOS_NATIVE)/headers
	@mkdir -p $(IOS_NATIVE)/headers
	@cp $(NDK_DIR)/dsm_sdk/include/dsm_sdk.h $(IOS_NATIVE)/module.modulemap $(IOS_NATIVE)/headers/
	xcodebuild -create-xcframework \
		$(foreach t,$(IOS_TARGETS),-library $(NDK_DIR)/target/$(t)/$(IOS_PROFILE)/libdsm_sdk.a -headers $(IOS_NATIVE)/headers) \
		-output $(IOS_NATIVE)/DsmSdk.xcframework
	@echo "==> $(IOS_NATIVE)/DsmSdk.xcframework built."

.PHONY: ios-frontend
ios-frontend: ## Build the React frontend for iOS (copies the bundle into DsmWallet/www)
	cd $(FRONTEND_DIR) && npm run build:ios

.PHONY: ios-project
ios-project: ## Regenerate DsmWallet.xcodeproj from the files on disk
	python3 $(IOS_DIR)/scripts/generate_xcodeproj.py

.PHONY: ios-simulator
ios-simulator: ios-project ## Build the app for the arm64 iOS Simulator (needs ios-libs and ios-frontend)
	cd $(IOS_DIR) && xcodebuild -project DsmWallet.xcodeproj -scheme DsmWallet -configuration Debug \
		-destination 'generic/platform=iOS Simulator' -derivedDataPath DerivedData \
		ARCHS=arm64 build

.PHONY: ios-simulator-run
ios-simulator-run: ## Install and launch the wallet on the booted iOS Simulator, or SIM=<udid> (after make ios-simulator)
	xcrun simctl install $(or $(SIM),booted) $(IOS_DIR)/DerivedData/Build/Products/Debug-iphonesimulator/DsmWallet.app
	xcrun simctl launch $(or $(SIM),booted) com.dsm.wallet

.PHONY: ios-device
ios-device: ios-project ## Build the app for a connected iPhone/iPad, signed by Xcode's automatic provisioning (IOS_TEAM=<Apple team id>)
	cd $(IOS_DIR) && xcodebuild -project DsmWallet.xcodeproj -scheme DsmWallet -configuration Debug \
		-destination 'generic/platform=iOS' -derivedDataPath DerivedData \
		DEVELOPMENT_TEAM=$(IOS_TEAM) -allowProvisioningUpdates build

.PHONY: frontend
frontend: ## Build the React frontend (copies assets into Android)
	@echo "==> Building fresh frontend bundle and deploying assets into Android..."
	cd $(FRONTEND_DIR) && \
		[ -s $$HOME/.nvm/nvm.sh ] && . $$HOME/.nvm/nvm.sh; \
		nvm use --silent 2>/dev/null || true; \
		npm run build:full-deploy
	@echo "==> Frontend built."

.PHONY: android
android: android-sdk-config android-libs frontend ## Build fresh debug APK (native libs + frontend + clean gradle)
	@echo "==> Assembling fresh Android debug APK..."
	cd $(ANDROID_DIR) && ./gradlew clean :app:assembleDebug --no-daemon --console=plain
	@echo "==> APK: $(ANDROID_DIR)/app/build/outputs/apk/debug/app-debug.apk"

.PHONY: android-release
android-release: android-sdk-config android-libs frontend ## Build fresh release APK, with the board firmware a phone sets a board up from
	@# After `frontend`, never before: the frontend build regenerates the assets
	@# folder, and an APK assembled between the two is signed with no board firmware.
	@echo "==> Staging the board firmware into the app's assets..."
	$(PINNED_CARGO_PATH) bash scripts/anchor-release-into-app.sh
	@echo "==> Assembling fresh Android release APK..."
	bash scripts/fast_deploy_android_release.sh --build-only
	@echo "==> APK: $(ANDROID_DIR)/app/build/outputs/apk/release/app-release.apk"

# ---------------------------------------------------------------------------
# INSTALL
# ---------------------------------------------------------------------------

.PHONY: install
install: android ## Build debug APK and install on all connected adb devices
	@echo "==> Installing on connected devices..."
	@bash $(REPO_ROOT)/scripts/install_apk_connected_devices.sh

.PHONY: install-only
install-only: ## Install existing APK without rebuilding (fast iteration)
	@bash $(REPO_ROOT)/scripts/install_apk_connected_devices.sh

# ---------------------------------------------------------------------------
# TEST
# ---------------------------------------------------------------------------

.PHONY: test
test: ## Run Rust workspace tests + frontend jest tests
	@echo "==> Running Rust tests..."
	# --test-threads=1: dsm_sdk/storage suites share process-global singletons; a
	# non-serial test racing a #[serial] one flakes nondeterministically. Match CI.
	cargo test --workspace --exclude dsm_storage_node -- --nocapture --test-threads=1
	cargo test -p dsm_storage_node -- --nocapture --test-threads=1
	@echo "==> Running frontend tests..."
	cd $(FRONTEND_DIR) && \
		[ -s $$HOME/.nvm/nvm.sh ] && . $$HOME/.nvm/nvm.sh; \
		nvm use --silent 2>/dev/null || true; \
		npm test -- --passWithNoTests

.PHONY: test-rust
test-rust: ## Run Rust tests only
	# Node-backed tests run on Postgres: set DSM_TEST_DATABASE_URL to a
	# database on a running server (they refuse to run without one).
	cargo test --workspace --exclude dsm_storage_node -- --nocapture --test-threads=1
	cargo test -p dsm_storage_node -- --nocapture --test-threads=1

.PHONY: test-frontend
test-frontend: ## Run frontend jest tests only
	cd $(FRONTEND_DIR) && \
		[ -s $$HOME/.nvm/nvm.sh ] && . $$HOME/.nvm/nvm.sh; \
		nvm use --silent 2>/dev/null || true; \
		npm test -- --passWithNoTests

.PHONY: typecheck
typecheck: ## Run frontend TypeScript type-check
	cd $(FRONTEND_DIR) && \
		[ -s $$HOME/.nvm/nvm.sh ] && . $$HOME/.nvm/nvm.sh; \
		nvm use --silent 2>/dev/null || true; \
		npm run type-check

# ---------------------------------------------------------------------------
# LINT / QUALITY
# ---------------------------------------------------------------------------

.PHONY: requirement-map
MAP ?= target/requirement-map
SOURCES := '*.rs' '*.kt' '*.kts' '*.java' '*.ts' '*.tsx' '*.js' '*.mjs' '*.proto'
# What the indexes depend on besides the sources: each is hashed into the tree
# fingerprint, so a map is refused against any other configuration.
MAP_INPUTS := ci/requirement_map.android.rust-analyzer.json ci/requirement_map.node.rust-analyzer.json ci/requirement_map.tests.rust-analyzer.json Cargo.lock rust-toolchain.toml
# The NDK Gradle pins; the Android index is built for the real target with it.
NDK_PIN := $(shell sed -n 's/.*ndkVersion = "\([^"]*\)".*/\1/p' dsm_client/android/app/build.gradle.kts | head -1)
NDK_BIN = $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/$(shell uname -s | tr A-Z a-z)-x86_64/bin
requirement-map: requirement-map-indexes requirement-map-tables ## Code map (MAP=dir): every source file hashed; each shipped build's call graph (Android: aarch64-linux-android; storage node: Linux, built on Linux only) and the host test build, each definition reached, dead or indeterminate with a reason code; MAP/code-map.html

.PHONY: requirement-map-indexes requirement-map-tables
# The map in two halves. The indexes read code and configuration only, never
# specs/; they are the expensive half, and CI keeps them between commits whose
# code and configuration are the same (.github/workflows/code-map.yml). The
# tables read the indexes and the intent manifest's root questions, and run
# every time.
requirement-map-indexes: ## The code map's indexes (MAP=dir): each build's features and packages, and a rust-analyzer index of each build
	@test -n "$(ANDROID_NDK_HOME)" || { echo "requirement-map: set ANDROID_NDK_HOME to the NDK Gradle pins ($(NDK_PIN)): the Android index is built for the real aarch64-linux-android target"; exit 1; }
	@test -x "$(NDK_BIN)/aarch64-linux-android23-clang" || { echo "requirement-map: no aarch64-linux-android23-clang in $(NDK_BIN)"; exit 1; }
	rustup component add rust-analyzer --toolchain $(RUST_PIN)
	rustup target add aarch64-linux-android --toolchain $(RUST_PIN)
	mkdir -p $(MAP)
	rm -f $(MAP)/node.scip $(MAP)/node.log $(MAP)/node-features.txt $(MAP)/node-features-indexed.txt
	# Each build's features, and the ones the index resolves (cargo metadata
	# unifies dev-dependencies): the difference is what the index compiles that
	# the build does not.
	rustup run $(RUST_PIN) cargo tree --locked --color never -p dsm_sdk --features jni,bluetooth --target aarch64-linux-android -e normal,build --prefix none -f '{p} {f}' > $(MAP)/android-features.txt
	rustup run $(RUST_PIN) cargo tree --locked --color never --workspace --features dsm_sdk/jni,dsm_sdk/bluetooth --target aarch64-linux-android -e normal,build,dev --prefix none -f '{p} {f}' > $(MAP)/android-features-indexed.txt
	# Each build's linked packages (normal dependencies: what the artifact
	# holds) are its crates; resolution only, so the node's reads on any host.
	rustup run $(RUST_PIN) cargo tree --locked --color never -p dsm_sdk --features jni,bluetooth --target aarch64-linux-android -e normal --prefix none -f '{p}' > $(MAP)/android-packages.txt
	rustup run $(RUST_PIN) cargo tree --locked --color never -p dsm_storage_node --target x86_64-unknown-linux-gnu -e normal --prefix none -f '{p}' > $(MAP)/node-packages.txt
	env CC_aarch64_linux_android=$(NDK_BIN)/aarch64-linux-android23-clang AR_aarch64_linux_android=$(NDK_BIN)/llvm-ar \
		rustup run $(RUST_PIN) rust-analyzer scip . --config-path ci/requirement_map.android.rust-analyzer.json --output $(MAP)/android.scip > $(MAP)/android.log 2>&1
	if [ "$$(uname -s)" = Linux ]; then \
		rustup target add x86_64-unknown-linux-gnu --toolchain $(RUST_PIN) && \
		rustup run $(RUST_PIN) cargo tree --locked --color never -p dsm_storage_node --target x86_64-unknown-linux-gnu -e normal,build --prefix none -f '{p} {f}' > $(MAP)/node-features.txt && \
		rustup run $(RUST_PIN) cargo tree --locked --color never --workspace --target x86_64-unknown-linux-gnu -e normal,build,dev --prefix none -f '{p} {f}' > $(MAP)/node-features-indexed.txt && \
		rustup run $(RUST_PIN) rust-analyzer scip . --config-path ci/requirement_map.node.rust-analyzer.json --output $(MAP)/node.scip > $(MAP)/node.log 2>&1; \
	fi
	rustup run $(RUST_PIN) rust-analyzer scip . --config-path ci/requirement_map.tests.rust-analyzer.json --output $(MAP)/tests.scip > $(MAP)/tests.log 2>&1

requirement-map-tables: ## The code map's tables from its indexes (after make requirement-map-indexes): the tree's fingerprint, the intent manifest's root questions, every definition's reading; MAP/code-map.html
	rustup component add rust-analyzer --toolchain $(RUST_PIN)
	mkdir -p $(MAP)
	git ls-files --cached --others --exclude-standard -- $(SOURCES) > $(MAP)/sources.txt
	rustup run $(RUST_PIN) rust-analyzer --version > $(MAP)/analyzer.txt
	printf '%s\n' $(MAP_INPUTS) $(MAP)/analyzer.txt > $(MAP)/inputs.txt
	rustup run $(RUST_PIN) cargo build --locked --release -p requirement_map
	target/release/requirement_map fingerprint --root . --files $(MAP)/sources.txt --inputs $(MAP)/inputs.txt --out $(MAP)/tree
	# The intent manifest's root questions, answered by the map itself.
	python3 ci/intent_comparator.py root-queries --manifest specs/requirements/INTENT_MANIFEST.tsv > $(MAP)/root-queries.txt
	target/release/requirement_map index --root . --files $(MAP)/sources.txt --inputs $(MAP)/inputs.txt --fingerprint $(MAP)/tree \
		--root-queries $(MAP)/root-queries.txt \
		--android $(MAP)/android.scip --android-log $(MAP)/android.log \
		--android-features $(MAP)/android-features.txt --android-features-indexed $(MAP)/android-features-indexed.txt \
		--android-packages $(MAP)/android-packages.txt --node-packages $(MAP)/node-packages.txt \
		$$(if [ -f $(MAP)/node.scip ]; then echo --node $(MAP)/node.scip --node-log $(MAP)/node.log --node-features $(MAP)/node-features.txt --node-features-indexed $(MAP)/node-features-indexed.txt; fi) \
		--tests $(MAP)/tests.scip --tests-log $(MAP)/tests.log \
		--jni-declarations dsm_client/android/app/src/main --unindexed-consumer crates/dsm-android-anchor/src \
		--out $(MAP)
	python3 ci/requirement_map.py --map $(MAP) --report $(MAP)/code-map.html

.PHONY: requirement-map-fixture
requirement-map-fixture: ## The map's adversarial fixture read through the real pipeline: dispatch, receivers, paths, trait objects, scopes, macros, entry points and gates (tools/requirement_map/fixture/expected.tsv)
	rustup component add rust-analyzer --toolchain $(RUST_PIN)
	mkdir -p $(MAP)/fixture
	rustup run $(RUST_PIN) cargo build --locked --release -p requirement_map
	# The fixture is a real program: it builds as shipped, and its test build
	# (with the feature its dev-dependency turns on) passes its test.
	rustup run $(RUST_PIN) cargo build --locked --manifest-path tools/requirement_map/fixture/Cargo.toml
	rustup run $(RUST_PIN) cargo test --locked --manifest-path tools/requirement_map/fixture/Cargo.toml
	rustup run $(RUST_PIN) cargo tree --locked --color never --manifest-path tools/requirement_map/fixture/Cargo.toml -p probe -e normal,build --prefix none -f '{p} {f}' > $(MAP)/fixture/features.txt
	rustup run $(RUST_PIN) cargo tree --locked --color never --manifest-path tools/requirement_map/fixture/Cargo.toml --workspace -e normal,build,dev --prefix none -f '{p} {f}' > $(MAP)/fixture/features-indexed.txt
	rustup run $(RUST_PIN) rust-analyzer scip tools/requirement_map/fixture --config-path ci/requirement_map.fixture.rust-analyzer.json --output $(MAP)/fixture/index.scip > $(MAP)/fixture/index.log 2>&1
	python3 ci/intent_comparator.py root-queries --manifest tools/requirement_map/fixture/intent.tsv > $(MAP)/fixture/root-queries.txt
	target/release/requirement_map fixture --root tools/requirement_map/fixture --scip $(MAP)/fixture/index.scip --log $(MAP)/fixture/index.log \
		--jni-declarations kotlin --crate probe/src/ --package probe \
		--features $(MAP)/fixture/features.txt --features-indexed $(MAP)/fixture/features-indexed.txt \
		--root-queries $(MAP)/fixture/root-queries.txt \
		--expect tools/requirement_map/fixture/expected.tsv --out $(MAP)/fixture/map
	# Every comparator outcome, from the fixture's manifest against its map.
	python3 ci/intent_comparator.py --map $(MAP)/fixture/map --manifest tools/requirement_map/fixture/intent.tsv \
		--requirements tools/requirement_map/fixture/requirements.tsv --expect tools/requirement_map/fixture/intent-expected.tsv

.PHONY: requirement-map-intent
INTENT_BUILT ?=
requirement-map-intent: ## The intent manifest (specs/requirements/INTENT_MANIFEST.tsv) against the map (after make requirement-map): each row's outcome, the action it asks for, and a failure for every gap whose requirement is Met in CONFORMANCE §8; then every requirement row's pin (specs/requirements/INTENT_PINS.tsv), read only over a map of every build; MAP/intent.tsv, MAP/unspecified.tsv, MAP/pins.tsv. INTENT_BUILT=android,node requires both builds indexed (CI)
	python3 ci/intent_comparator.py --map $(MAP) $(if $(INTENT_BUILT),--built $(INTENT_BUILT)) \
		--pins specs/requirements/INTENT_PINS.tsv --tool target/release/requirement_map

.PHONY: requirement-map-pin-tests
requirement-map-pin-tests: ## The evidence pins' own tests (ci/test_intent_pins.py), after make requirement-map-fixture and make requirement-map (MAP=dir): each pin state planted in copies of the fixture's manifest, requirements and pins, the repin and bootstrap rules, board evidence and test names
	MAP=$(MAP) python3 ci/test_intent_pins.py

.PHONY: requirement-map-check requirement-map-mutations
requirement-map-check: ## The map against itself and the committed facts (after make requirement-map): no contradiction, every sentinel, entry point and count as ci/requirement_map.*.tsv hold them; MAP/committed.tsv is what this map reads, for review
	python3 ci/requirement_map.py --map $(MAP) print-committed > $(MAP)/committed.tsv
	python3 ci/requirement_map.py --map $(MAP) check --sentinels ci/requirement_map.sentinels.tsv --roots ci/requirement_map.roots.tsv --counts ci/requirement_map.counts.tsv

requirement-map-mutations: ## Every case in tools/requirement_map/fixture/mutations.toml, each in a temporary copy (after make requirement-map-fixture and requirement-map; the re-index case needs ANDROID_NDK_HOME)
	@test -n "$(ANDROID_NDK_HOME)" || { echo "requirement-map-mutations: set ANDROID_NDK_HOME (the re-index case builds the Android index again)"; exit 1; }
	python3 ci/requirement_map_mutations.py --cases tools/requirement_map/fixture/mutations.toml --map $(MAP)

.PHONY: lint
# THE canonical toolchain, read from rust-toolchain.toml — never hardcoded here.
# A second copy of the version in this file would be exactly the drift that made
# `make lint` and CI disagree in the first place.
RUST_PIN := $(shell awk -F'"' '/^channel/{print $$2}' rust-toolchain.toml)
# The pinned toolchain's bin directory, resolved through rustup.
#
# `rustup run $(RUST_PIN) bash ...` is NOT sufficient: the nested shell
# re-sources profile files, which can put another cargo (e.g. Homebrew's) back
# ahead of the toolchain on PATH. Prepending the real bin directory is what
# actually guarantees the pinned cargo wins.
RUST_PIN_BIN := $(shell rustup which --toolchain $(RUST_PIN) cargo 2>/dev/null | xargs dirname 2>/dev/null)

lint: ## Run all linters (cargo fmt, clippy, frontend) on the PINNED toolchain
	@if ! rustup toolchain list 2>/dev/null | grep -q '^$(RUST_PIN)'; then \
		echo "ERROR: pinned toolchain $(RUST_PIN) is not installed."; \
		echo "  rustup toolchain install $(RUST_PIN) --profile minimal --component rustfmt --component clippy"; \
		exit 1; \
	fi
	@echo "==> Linting with pinned toolchain $(RUST_PIN)"
	@PATH="$(RUST_PIN_BIN):$$PATH" bash ci/check_toolchain_consistency.sh
	@# The workspace's own packages, then the vault engine's workspace. `--all` would also reach
	@# research/leanvm_econ, a vendored copy kept byte for byte as its source is (VENDORED_FROM).
	rustup run $(RUST_PIN) cargo fmt -- --check
	cd research/leanvm && rustup run $(RUST_PIN) cargo fmt -- --check
	rustup run $(RUST_PIN) cargo clippy --all-targets -- -D warnings
	cd $(FRONTEND_DIR) && \
		[ -s $$HOME/.nvm/nvm.sh ] && . $$HOME/.nvm/nvm.sh; \
		nvm use --silent 2>/dev/null || true; \
		npm run lint
	@echo "==> Lint passed."

.PHONY: fmt
fmt: ## Auto-format Rust code
	cargo fmt
	cd research/leanvm && cargo fmt

.PHONY: audit
audit: ## Security audit (cargo-audit on every tracked Cargo.lock + cargo-deny)
	cargo install cargo-audit --quiet || true
	bash ci/audit_every_lockfile.sh
	cargo install cargo-deny --quiet || true
	cargo deny check

.PHONY: deny
deny: ## Run cargo-deny license and advisory checks
	cargo install cargo-deny --quiet || true
	cargo deny check

# ---------------------------------------------------------------------------
# STORAGE NODES (local dev): the network's pinned members on this machine
# ---------------------------------------------------------------------------

.PHONY: nodes-up
nodes-up: ## Start your own storage set: 5 local nodes, TLS under its own CA (needs PostgreSQL)
	@bash scripts/dev_net.sh up

.PHONY: nodes-down
nodes-down: ## Stop the local storage nodes
	@bash scripts/dev_net.sh down

.PHONY: nodes-status
nodes-status: ## Health of every local storage node, over verified TLS
	@bash scripts/dev_net.sh status

.PHONY: nodes-reset
nodes-reset: ## Stop the local nodes, drop their databases, forget the set and the accounts made on it
	@bash scripts/dev_net.sh reset

# ---------------------------------------------------------------------------
# PLUG AN APP INTO DSM (BUILDING_APPS.md)
# ---------------------------------------------------------------------------

TS_CLIENT_DIR := $(REPO_ROOT)/clients/typescript
PY_CLIENT_DIR := $(REPO_ROOT)/clients/python
STARTER_DIR := $(REPO_ROOT)/examples/connect-starter
DSM_APP := node $(TS_CLIENT_DIR)/dist/app-cli.js
DSM_WALLET := node $(TS_CLIENT_DIR)/dist/dev-wallet.js

.PHONY: clients
clients: ## Build the TypeScript client (both clients' protobuf types are committed: make client-types after a proto change)
	cd $(TS_CLIENT_DIR) && npm ci --no-audit --no-fund && npm run build

.PHONY: client-types
client-types: ## Regenerate both clients' protobuf types from proto/dsm_app.proto (needs protoc and Python 3.10-3.13)
	@bash ci/client_types_check.sh --write

.PHONY: app-dev
app-dev: clients ## Your app's own DSM account on the beta network, funded: nothing to run but it (on your local set, if you made one)
	@bash scripts/app_dev.sh up app
	@$(DSM_APP) fund

.PHONY: app-dev-local
app-dev-local: clients ## The same, on a storage set of your own: five local nodes (needs PostgreSQL; make dev-reset first if accounts exist)
	@bash scripts/app_dev.sh up app local
	@$(DSM_APP) fund

.PHONY: app-dev-down
app-dev-down: ## Stop your app's account
	@bash scripts/app_dev.sh down app

.PHONY: dev-wallet
dev-wallet: clients ## A player's wallet in the terminal (a second account, on your app's set), funded
	@bash scripts/app_dev.sh up wallet
	@$(DSM_WALLET) fund

.PHONY: dev-wallet-down
dev-wallet-down: ## Stop the terminal wallet
	@bash scripts/app_dev.sh down wallet

.PHONY: dev-wallet2
dev-wallet2: clients ## A second player's wallet in the terminal (for matches), funded
	@bash scripts/app_dev.sh up wallet2
	@DSM_WALLET_NAME=wallet2 $(DSM_WALLET) fund

.PHONY: wallet2
wallet2: ## Any command on the second terminal wallet: ARGS="connect <code>"
	@DSM_WALLET_NAME=wallet2 $(DSM_WALLET) $(ARGS)

.PHONY: dev-wallet-connect
dev-wallet-connect: ## Connect the terminal wallet to an app: CODE=dsm:connect/v1:...
	@test -n "$(CODE)" || (echo "usage: make dev-wallet-connect CODE=dsm:connect/v1:..." && exit 2)
	@$(DSM_WALLET) connect "$(CODE)"

.PHONY: dev-wallet-pending
dev-wallet-pending: ## Requests waiting for the terminal wallet's approval
	@$(DSM_WALLET) pending

.PHONY: wallet
wallet: ## Any terminal-wallet command: ARGS="approve <session> <seq>" (ARGS=help lists them)
	@$(DSM_WALLET) $(ARGS)

.PHONY: app
app: ## Any command on your app's account: ARGS="connections" (ARGS=help lists them)
	@$(DSM_APP) $(ARGS)

.PHONY: starter
starter: clients ## Run the Connect starter app on http://127.0.0.1:3000 (after make app-dev)
	cd $(STARTER_DIR) && npm ci --no-audit --no-fund && npm run build && npm start

.PHONY: phones-local
phones-local: ## Point the wallet on every adb device and booted iOS Simulator at your local set (app-dev-local only)
	@bash scripts/phones_local.sh point

.PHONY: phones-connect
phones-connect: ## Open a connect code in the wallet on every phone: CODE=dsm:connect/v1:...
	@bash scripts/phones_local.sh open "$(CODE)"

.PHONY: developer-path
developer-path: ## The whole developer path end to end, as CI runs it (scripts/developer_path_check.sh)
	@bash scripts/developer_path_check.sh

.PHONY: first-run
first-run: ## A newcomer's first run, proven: clean Ubuntu in Docker, the docs' commands alone, TypeScript and Python each to a payment received (scripts/first_run_check.sh)
	@bash scripts/first_run_check.sh

.PHONY: dev-down
dev-down: ## Stop the terminal wallets, your app's account and the local nodes
	@bash scripts/app_dev.sh down wallet2
	@bash scripts/app_dev.sh down wallet
	@bash scripts/app_dev.sh down app
	@bash scripts/dev_net.sh down

.PHONY: dev-reset
dev-reset: ## Forget the accounts made on this machine (and your local set, if they were on it); the next app-dev starts fresh
	@bash scripts/app_dev.sh reset

# ---------------------------------------------------------------------------
# PROTO / CODEGEN
# ---------------------------------------------------------------------------

.PHONY: proto-guard
proto-guard: ## Verify protobuf sources are in sync
	@bash scripts/guard_protos.sh

.PHONY: ci-scan
ci-scan: ## Run all CI gate scripts (flow assertions, symbol checks)
	bash scripts/ci_scan.sh
	bash scripts/flow_assertions.sh
	bash scripts/flow_mapping_assertions.sh

.PHONY: flow-assertions
flow-assertions: ## Run flow assertion checks
	bash scripts/flow_assertions.sh
	bash scripts/flow_mapping_assertions.sh

.PHONY: flow-mapping-assertions
flow-mapping-assertions: ## Run flow mapping assertion checks
	bash scripts/flow_mapping_assertions.sh

# ---------------------------------------------------------------------------
# RELEASE PREFLIGHT
# ---------------------------------------------------------------------------

.PHONY: release-preflight
release-preflight: ## Run the full pre-tag release gate (lint, test, audit, CI scan, PII scan, formal verification, frontend, SBOM)
	@echo ""
	@echo "╔══════════════════════════════════════════════════════════╗"
	@echo "║              DSM Release Preflight                      ║"
	@echo "╚══════════════════════════════════════════════════════════╝"
	@echo ""
	@echo "── [1/8] Lint ──────────────────────────────────────────────"
	cargo fmt -- --check
	cd research/leanvm && cargo fmt -- --check
	cargo clippy --all-targets -- -D warnings
	@echo ""
	@echo "── [2/8] Rust tests ────────────────────────────────────────"
	cargo test --workspace --exclude dsm_storage_node -- --nocapture --test-threads=1
	cargo test -p dsm_storage_node -- --nocapture --test-threads=1
	@echo ""
	@echo "── [3/8] Security audit ────────────────────────────────────"
	cargo deny check
	bash ci/audit_every_lockfile.sh
	@echo ""
	@echo "── [4/8] Protocol purity (CI scan) ─────────────────────────"
	bash scripts/ci_scan.sh
	bash scripts/flow_assertions.sh
	bash scripts/flow_mapping_assertions.sh
	bash scripts/check_forbidden_symbols.sh
	@echo ""
	@echo "── [5/8] PII / personal info scan ──────────────────────────"
	@PII_FOUND=0; \
	echo "  Checking for local file paths in source..."; \
	PATH_HITS=$$(git grep -lE '/Users/[a-zA-Z]+/(Desktop|Documents|Downloads)' -- ':(exclude).claude/' ':(exclude)*.lock' 2>/dev/null | head -5); \
	if [ -n "$$PATH_HITS" ]; then \
		echo "FAIL: Local file paths found:"; echo "$$PATH_HITS"; PII_FOUND=1; \
	fi; \
	echo "  Checking for hardcoded credentials..."; \
	CRED_HITS=$$(git grep -lEi '(password|secret|api_key)\s*=\s*"[^"]{4,}"' -- ':(exclude).claude/' ':(exclude)*.lock' ':(exclude)*.md' ':(exclude)*.sh' 2>/dev/null | head -5); \
	if [ -n "$$CRED_HITS" ]; then \
		echo "FAIL: Hardcoded credentials found:"; echo "$$CRED_HITS"; PII_FOUND=1; \
	fi; \
	echo "  Checking for SBOM scatter files..."; \
	SCATTER=$$(find . -name 'dsm-*-beta*.json' -o -name 'dsm-*-preflight*.json' 2>/dev/null | grep -v node_modules | grep -v target | head -5); \
	if [ -n "$$SCATTER" ]; then \
		echo "FAIL: SBOM scatter files with local paths found:"; echo "$$SCATTER"; PII_FOUND=1; \
	fi; \
	if [ $$PII_FOUND -eq 0 ]; then echo "PII scan PASS: no personal info in tracked files"; \
	else echo ""; echo "FAIL: Personal information detected. Clean before release."; exit 1; fi
	@echo ""
	@echo "── [6/8] Frontend (typecheck + test + build) ───────────────"
	cd $(FRONTEND_DIR) && \
		[ -s $$HOME/.nvm/nvm.sh ] && . $$HOME/.nvm/nvm.sh; \
		nvm use --silent 2>/dev/null || true; \
		npm run type-check && npm test -- --passWithNoTests && npm run build
	@echo ""
	@echo "── [7/8] Formal verification (TLA+ vertical validation) ────"
	cargo run -p dsm_vertical_validation -- tla-check
	@echo ""
	@echo "── [8/8] SBOM generation ───────────────────────────────────"
	bash scripts/generate-sbom.sh --run-id preflight-$$(date +%Y%m%d)
	@echo ""
	@echo "╔══════════════════════════════════════════════════════════╗"
	@echo "║  ✓ All gates passed — ready to tag                      ║"
	@echo "╚══════════════════════════════════════════════════════════╝"

# ---------------------------------------------------------------------------
# CLEAN
# ---------------------------------------------------------------------------

.PHONY: clean
clean: ## Remove all build artifacts
	cargo clean
	rm -rf $(FRONTEND_DIR)/dist $(FRONTEND_DIR)/build
	cd $(ANDROID_DIR) && ./gradlew clean --no-daemon --console=plain
	@echo "==> Clean complete."
