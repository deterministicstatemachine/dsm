# DSM Storage Node

Clockless storage node for the DSM network. The normative contract is
`specs/DSM_Storage_Node_Specification.md`.

## What Storage Nodes Do

A storage node keeps bytes and hands them back. It:

- **never establishes validity** — Core's construction predicates do, on the
  device, from the bytes;
- **refuses no value** at a key and deduplicates nothing; which value counts is
  the reader's question (storage spec §6, §9). It refuses only a write a cell's
  owner did not sign, and any write to the retired backup cells
  (`DSM/wallet-backup/v1`);
- **writes over one thing only**: each device's backup slot, which holds one
  whole wallet backup and at most one being written, takes writes only as the
  device's cell lock signed them, and deletes a backup once the next one is
  whole (storage spec §6 rule 7, §19 rule 5). Everything else is kept for good;
- **never opens** a spool envelope (storage spec §8);
- **holds no protocol key and signs no protocol object**; its TLS key
  authenticates its endpoint only, and its ByteCommits are unsigned evidence a
  verifier checks (storage spec §1, §14).

```
Client (Android / iOS wallet, app host)
  │  HTTPS + protobuf
  ▼
Storage Node (Rust / Axum)
  ├── Keyed cells and indexes           (§6, §7)
  ├── Backup slots, one per device      (§6 rule 7)
  ├── Immutable content-addressed store (§5)
  ├── ByteCommits and the set-mate mirror (§14)
  ├── b0x inbox spool                   (§8)
  └── Inbox doorbells, when configured  (push to FCM / APNs)
       │
       ▼
  PostgreSQL (per-node persistence)
```

There is no consensus, no leader election and no vote between nodes. A node
reaches a set-mate for two things, both state synchronisation: to mirror its
ByteCommits (§14), and to copy it an object the node took (§5 rule 7). Both go
to the endpoint its own configuration names, over a client pinned to that
set-mate's own CA.

The environment config the app ships (`dsm_env_config.toml`) names the fleet
it connects to, and the CA each member is known by.

A node that is configured to push also sends one empty push to a phone when
an entry lands on one of its spools, so a wallet off screen is woken instead of
holding a connection: Firebase Cloud Messaging for Android, APNs for an iPhone.
The push names no amount, sender, address or spool; the device reads and
verifies its spools as before.
See [PUSH_DOORBELL.md](deploy/operator/PUSH_DOORBELL.md).

## The beta fleet

The app talks to the beta fleet: five nodes, `dsm-node-1` to `dsm-node-5`, on
OVHcloud Public Cloud (region BHS5), under the `dsm-testnet` network id. The
client pins each member and its register incarnation in
[`dsm/src/economic/register.rs`](../dsm_client/deterministic_state_machine/dsm/src/economic/register.rs)
(`BETA_ROOT_REGISTER_MEMBERS`), and the app's bundled
[`dsm_env_config.toml`](../dsm_client/frontend/public/dsm_env_config.toml)
names their endpoints and CAs. A node you start yourself is not one of them: it
serves only the clients whose env config names it.

A public storage set, five independent operators each running one node on
Google Cloud, has its own bring-up steps
([OWNER_STEPS.md](deploy/operator/OWNER_STEPS.md)); it is not the set pinned
above. **Running a public node?** Follow
[RUN_A_NODE.md](RUN_A_NODE.md).

## Local Multi-Node Development (Optional)

For offline development or testing against local nodes (not required for normal use).

### Prerequisites

- Rust through `rustup`: the repository pins its toolchain in
  `rust-toolchain.toml` (1.98.0), and `rustup` installs it on first build
- PostgreSQL installed and running, with `fsync=on` and `full_page_writes=on`
  (the defaults); a node refuses a server without them. The guide's
  [A storage set of your own](../guide/src/own-storage-set.md) shows the
  install on macOS and Linux

### Setup and Run

From the repository root:

```bash
# Your own storage set: the network's pinned members (dsm-node-1..5) as five
# local nodes, each the production binary on its own database
# (dsm_dev_node_1..5), serving TLS from a CA of the set's own. The first run
# prepares the set with crates/dsm-dev-net, as the SDK's test harness does:
# each database already holds its member's pinned register incarnation.
make nodes-up

# Health over verified TLS
make nodes-status
```

`make nodes-up` builds the storage node and `dsm-dev-net` in release, and
serves the nodes on ports 8080 to 8084. Everything lives in `.dsm-dev/net/`:
each node's config, certificate, its own CA, log and pid, and the client config
wallets and app hosts use (`dsm_env_config.toml`, naming each member's CA as
its `ca_cert`). Postgres is reached at `DSM_DEV_PG_URL`. The default is your
login's role (`id -un`) on the local server: over the Debian/Ubuntu socket
(`/var/run/postgresql`) where there is one, else
`postgresql://<login>@localhost:5432/postgres?sslmode=disable`.

### Stop

```bash
make nodes-down
```

### Connect Phones to Local Nodes

```bash
make phones-local   # every adb device (via adb reverse) and every booted iOS Simulator
```

It pushes the local set's client config and CA as a developer override (debug
builds only). To go back to the bundled beta set:

```bash
adb shell run-as com.dsm.wallet rm files/dsm_env_config.override.toml   # Android
```

On the iOS Simulator, delete `Documents/dsm_env_config.toml` from the wallet's
data container (`xcrun simctl get_app_container booted com.dsm.wallet data`).

## API Endpoints

Every route is protobuf or raw bytes; `/api/v2/health` answers plain `ok`.
Every response carries the node's own `node.id` in `x-dsm-node-id`.

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/v2/health` | GET | Liveness: `ok` when the database answers, `503` otherwise |
| `/api/v2/cell/{key}` | POST, GET | Keep a value at an open cell (a cell one party owns is written through `/cells`, which carries its owner's proof); what is held at a key, in arrival order, a page at a time (`?from=<arrival index>`; each page names the next, and states where the cell ends: this node's latest closed cycle, the cell's last entry that cycle commits, and the last entry held) |
| `/api/v2/cells` | POST | Keep values at several keys in one transaction, each entry with its owner's proof where the cell is owned; an entry that fails the owner check is refused (403). A value may be given in parts, each bytes or the address of an object this node holds; a part it does not hold keeps nothing (424) |
| `/api/v2/index/{locator}` | POST, GET | Append a content address; read the index in append order |
| `/api/v2/backup/{slot}` | POST, GET | Start a write of a device's backup slot (`BackupSlotStartV1`, signed by its cell lock; `409` when the generation is not higher than one taken); the slot's state (`BackupSlotV1`) |
| `/api/v2/backup/{slot}/{generation}/{part}` | POST, GET | One sealed part, taken only as the digest the start names; a part of the whole backup (empty body when not held) |
| `/api/v2/immutable/put` | POST | Write-once object; the node computes the address |
| `/api/v2/immutable/{addr}` | GET | Read an object by content address |
| `/api/v2/bytecommit/close` | POST | Close a ByteCommit cycle |
| `/api/v2/bytecommit/latest` | GET | This node's latest ByteCommit |
| `/api/v2/bytecommit/cycle/{cycle}` | GET | This node's ByteCommit at a cycle |
| `/api/v2/bytecommit/proof/{key}` | GET | Proof that a ByteCommit commits a cell's entries |
| `/api/v2/bytecommit/mirror/sync` | POST | Mirror every set-mate's new ByteCommits |
| `/api/v2/bytecommit/mirror/{member}/{cycle}` | GET | Every ByteCommit mirrored for a member at a cycle |
| `/api/v2/b0x/submit` | POST | Append a write to an inbox spool; stored only when the key the inbox address is bound to granted and signed it (403 otherwise) |
| `/api/v2/b0x/retrieve/{from_seq}` | GET | A spool's entries from a position |
| `/api/v2/b0x/wait` | POST | Long-poll: held until one of the named spools or indexes has an entry at or after the position given for it, or the node's bound passes with none |
| `/api/v2/b0x/doorbell` | POST | Put up a device's doorbell (`B0xDoorbell`) in place of the one its key had; served only by a node configured to push (`404` otherwise) |
| `/api/v2/b0x/doorbell/remove` | POST | Take a doorbell down (`B0xDoorbellRemove`); likewise |

## Source Layout

```
src/
├── main.rs            # config, TLS listener, startup checks
├── lib.rs             # AppState, NodeStorageSet, the served app (build_app)
├── set_client.rs      # the client a node reaches one set-mate with, pinned to that set-mate's own CA
├── liveness.rs        # transport liveness bounds on connections and request bodies
├── push.rs            # the one outbound push: FCM and APNs senders
├── api/
│   ├── backup.rs      # each device's one backup slot
│   ├── cells.rs       # keyed cells and indexes
│   ├── objects/       # immutable store, ByteCommits and mirror
│   └── transport/     # b0x spool and inbox doorbells
└── db/                # Postgres schema, durable writes, queries
```

## Configuration

A node starts from its TOML config (`--config`, required). It refuses to start
without `node.id`, `network.listen_addr`, `network.port`, `database.url`, and
`tls.cert_path` / `tls.key_path`, or in a set without each set-mate's `endpoint`
and `ca_cert` (the CA that member's operator holds, which mirror sync pins that
set-mate to). Seven keys default when absent and are refused when of the wrong
type: `network.max_connections` (256), `network.max_open_connections` (4096),
`network.max_open_connections_per_peer` (128), `http.body_limit_bytes`
(2,097,152), `http.request_timeout_secs` (60), `http.header_read_timeout_secs`
(10) and `database.max_connections` (32, the pool's size; it must be more than
the connections waits on spools may hold). The database connection requires TLS
unless its URL says
`sslmode=disable`. It serves TLS only. See `config/production.toml`, and the
configs `make nodes-up` writes to `.dsm-dev/net/`.

The node also refuses to start on a Postgres server that does not report
`fsync=on` and `full_page_writes=on`. `--verbose` logs at debug level;
otherwise `RUST_LOG` sets the level.

Push is optional. `[push.fcm]` (Android) and `[push.apns]` (iPhone) each turn
on one service; with neither, the node rings no doorbell, answers the doorbell
routes `404`, and devices keep their waits. A table that is present but
incomplete, or that names a file the node cannot read, refuses startup. The
keys are in `config/production.toml` and
[PUSH_DOORBELL.md](deploy/operator/PUSH_DOORBELL.md).

The database carries an explicit schema version: an empty database is created
at the version this build serves (5), a database at that version must hold
exactly its layout, and anything else is refused. One version is brought up in
place: a database at 4 gains the two backup slot tables and nothing else, so
every cell it holds stays as it was (owner, 2026-11-23). Any other old database
is reprovisioned.

## Build

The node is a member of the repository's Cargo workspace. From the repository
root:

```bash
cargo build --release --locked -p dsm_storage_node
# Binary: target/release/storage_node
```

Each release also ships the binary for Linux x86_64 with its SHA-256, built by
the release workflow under the pinned toolchain. For `v0.1.1-beta.5`:

```bash
curl -fsSLO https://github.com/deterministicstatemachine/dsm/releases/download/v0.1.1-beta.5/dsm_storage_node-0.1.1-beta.5-linux-x86_64
curl -fsSLO https://github.com/deterministicstatemachine/dsm/releases/download/v0.1.1-beta.5/dsm_storage_node-0.1.1-beta.5-linux-x86_64.sha256
sha256sum -c dsm_storage_node-0.1.1-beta.5-linux-x86_64.sha256
```

## Run

A node needs its config, a TLS certificate and key, and a Postgres database:

```bash
target/release/storage_node --config node.toml
```

Start it first with no `[storage_set]`. On every start it logs
`register incarnation for node <id>: <Base32-Crockford>`, the value its own
database minted on first boot. A set is written into every member's config
from those values (the two-phase bring-up in `config/production.toml`; the
cloud scripts below do it). A node in no set serves the storage contract and
mirrors no set-mate.

The Docker image is built from the repository root with
`docker build -f dsm_storage_node/Dockerfile.cloud -t dsm-storage-node:latest .`;
`deploy/docker-compose.node.yml` runs it beside its own PostgreSQL.

## Test

The node's tests need a Postgres database, named by `DSM_TEST_DATABASE_URL`;
without it they fail rather than skip. They share one database, so they run on
one thread, as CI runs them:

```bash
DSM_TEST_DATABASE_URL='postgresql://<user>@127.0.0.1:5432/<db>?sslmode=disable' \
  cargo test --locked -p dsm_storage_node --release -- --test-threads=1
```

## Cryptographic Stack

| Primitive | Algorithm | Usage |
| --- | --- | --- |
| Hashing | BLAKE3-256 | Domain-separated: addresses, running hashes, ByteCommits |
| Signatures | SPHINCS+ (BLAKE3), verification only | The two write checks every node runs: a cell's owner proof (§6 rule 6) and an inbox write's grant and signature (§8) |
| Transport | TLS (rustls) | The node's endpoint, its client to each set-mate, and, when push is configured, its client-certificate connections to Google and Apple |

A storage node holds no protocol key, signs nothing and encrypts nothing. Spool
payloads reach it already sealed by the sending device (ML-KEM-768 and
XChaCha20-Poly1305, storage spec §8), and the node never opens them.

## Troubleshooting

**"Database connection failed"**

```bash
# Check PostgreSQL is running
brew services list | grep postgresql   # macOS
sudo systemctl status postgresql       # Linux

# Re-run it; a set that was never prepared is prepared now
make nodes-up
```

**"Port already in use"**

```bash
make nodes-down
```

**"the storage database is at schema version …" / "holds tables but no schema version"**

```bash
# The dev databases predate this build's schema: drop them and start fresh
make nodes-reset
make nodes-up
```

## Cloud Deployment

A storage set is five members (storage spec §10). The beta fleet is five nodes
on OVHcloud; [its bring-up](#the-beta-fleet-on-ovhcloud) is below. The AWS
configuration provisions six instances across three regions (us-east-1,
eu-west-1, ap-southeast-1) from a single machine. On either cloud the nodes
come up in no set: phase 2, `assemble_storage_set.sh`, writes the five-member
set into each node's config.

### Cloud Prerequisites

| Tool      | Version           | Install                                                       |
| --------- | ----------------- | ------------------------------------------------------------- |
| Terraform | >= 1.5            | `brew install terraform`                                      |
| AWS CLI   | v2                | `brew install awscli`                                         |
| Docker    | Desktop or Engine | [docker.com](https://www.docker.com/products/docker-desktop/) |

### AWS Account Setup

1. Create an AWS account at [aws.amazon.com](https://aws.amazon.com)
2. Create an IAM user with **AmazonEC2FullAccess** policy:
   - AWS Console > IAM > Users > Create user
   - Attach policy: `AmazonEC2FullAccess`
   - Create access key (CLI use case)
3. Configure credentials locally:
   ```bash
   aws configure
   # Enter: Access Key ID, Secret Access Key, default region (us-east-1), output format (json)
   ```

### SSH Key

Generate a dedicated SSH key pair:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/dsm-deploy -N ""
```

### Deploy

```bash
cd dsm_storage_node

# Full deploy (Terraform + Docker build + push to 6 nodes). --ssh-cidr is the
# one CIDR block allowed SSH; there is no default and 0.0.0.0/0 is refused.
bash deploy/provision_aws.sh --ssh-key ~/.ssh/dsm-deploy --ssh-cidr <your IP>/32
```

Terraform shows its plan and asks before it applies anything: each node's
database lives on its instance.

This single command:

1. Provisions 6 EC2 instances across 3 AWS regions via Terraform
2. Waits for all instances to be SSH-ready (~2-3 minutes)
3. Generates per-node TLS certificates and configs
4. Builds the Docker image (cross-compiled for x86_64 if on Apple Silicon)
5. Uploads and starts services on all 6 nodes
6. Runs a health check

Total time: ~30-45 minutes (bulk is the Rust release build).

### The beta fleet on OVHcloud

The beta fleet runs on OVHcloud Public Cloud (OpenStack, region BHS5). It is
provisioned the same way, from the project's OpenStack RC file (the OVHcloud
panel offers it per OpenStack user) and a password file it reads instead of
asking; the project's security-group quota is zero on a fresh project, so each
node's bootstrap installs a host firewall (SSH from `--ssh-cidr` only, 8080 from
anywhere). Then the two-phase bring-up assembles the set:

```bash
bash deploy/provision_ovh.sh --ssh-key ~/.ssh/dsm-deploy --ssh-cidr <your IP>/32 \
    --ca-dir deploy/nodes/ca      # reuse the CA the app's env config carries
bash deploy/assemble_storage_set.sh --ssh-key ~/.ssh/dsm-deploy --ca-file deploy/nodes/ca/ca.crt \
    <IP1> <IP2> <IP3> <IP4> <IP5>
```

`assemble_storage_set.sh` prints the five `(member, incarnation)` pairs and
the set id every member logged; pin them in `dsm::economic::register`,
`dsm_sdk::sdk::storage_set` and the bundled client env config.

### Cloud Architecture (AWS)

```
┌──────────────────────────────────────────────────────────┐
│                   Your Local Machine                      │
│  provision_aws.sh                                         │
│    ├── terraform apply (creates 6 EC2 across 3 regions)   │
│    ├── generate_node_configs.sh (TLS certs + configs)      │
│    └── push_and_start.sh (docker build + scp + start)     │
└──────────────────────────────────────────────────────────┘
         │              │              │
    ┌────▼────┐   ┌────▼────┐   ┌────▼────┐
    │us-east-1│   │eu-west-1│   │ap-se-1  │
    │ node-1  │   │ node-3  │   │ node-5  │
    │ node-2  │   │ node-4  │   │ node-6  │
    └─────────┘   └─────────┘   └─────────┘

Each node runs:
  ┌─────────────────────────────┐
  │  Docker Compose             │
  │  ├── storage-node (Rust)    │  port 8080 (API)
  │  └── postgres:15-alpine     │  internal only
  └─────────────────────────────┘
```

### Cost (AWS)

| Resource        | Spec                | Monthly Cost   |
| --------------- | ------------------- | -------------- |
| 6x EC2 t3.small | 2 vCPU, 2GB RAM     | ~$75           |
| 6x 20GB gp3 EBS | SSD storage         | ~$10           |
| **Total**       |                     | **~$90/month** |

### Cloud Commands

```bash
# Skip Terraform (re-deploy to existing instances)
bash deploy/provision_aws.sh --ssh-key ~/.ssh/dsm-deploy --skip-terraform

# Skip Docker build (use previously built image)
bash deploy/provision_aws.sh --ssh-key ~/.ssh/dsm-deploy --skip-terraform --skip-build

# Health check all nodes
bash deploy/check_nodes.sh <IP1> <IP2> <IP3> <IP4> <IP5> <IP6>

# SSH into a node
ssh -i ~/.ssh/dsm-deploy ubuntu@<NODE_IP>

# View logs on a node
ssh -i ~/.ssh/dsm-deploy ubuntu@<NODE_IP> \
  "cd /opt/dsm-storage && docker compose -f docker-compose.node.yml logs -f storage-node"

# Tear down (stop billing). Refused while the node instances carry
# prevent_destroy (terraform/aws/modules/region/main.tf): hand over or back up
# every node's database, remove that line deliberately, then run it.
bash deploy/teardown_aws.sh --ssh-key ~/.ssh/dsm-deploy
```

### Changing Regions

The 3 regions and node counts are configured in `terraform/aws/main.tf`:

```hcl
module "us_east_1"      { ... node_count = 2; global_node_offset = 0; }
module "eu_west_1"      { ... node_count = 2; global_node_offset = 2; }
module "ap_southeast_1" { ... node_count = 2; global_node_offset = 4; }
```

Edit these module blocks to change regions or distribution.

### Terraform Variables

| Variable           | Default       | Description                               |
| ------------------ | ------------- | ----------------------------------------- |
| `instance_type`    | `t3.small`    | EC2 instance type                         |
| `volume_size_gb`   | `20`          | Root EBS volume (GB)                      |
| `ssh_public_key`   | _(required)_  | SSH public key content                    |
| `allowed_ssh_cidr` | _(required)_  | The one CIDR allowed SSH; 0.0.0.0/0 refused |
| `project_tag`      | `dsm-storage` | AWS resource tag for cost tracking        |

### Cloud File Structure

```
dsm_storage_node/
├── Dockerfile.cloud              # Multi-stage build (Rust builder + Debian runtime)
├── config/
│   └── production.toml           # Node config template
├── deploy/
│   ├── provision_aws.sh          # Main deploy orchestrator (AWS)
│   ├── provision_ovh.sh          # The beta fleet on OVHcloud (OpenStack)
│   ├── provision_gcp.sh, reprovision_gcp.sh, teardown_gcp.sh   # The former GCP set
│   ├── assemble_storage_set.sh   # Phase 2: collect incarnations, write the set, restart
│   ├── verify_storage_set_alignment.sh   # Read-only: env config names vs. each node's certificate
│   ├── generate_node_configs.sh   # Per-node TLS certs + configs (--ca-dir reuses a CA)
│   ├── push_and_start.sh         # Docker build + push + start
│   ├── check_nodes.sh            # Health check all nodes
│   ├── teardown_aws.sh           # Destroy all AWS resources
│   ├── docker-compose.node.yml   # Per-node compose file
│   ├── operator/                 # Public-set operators (RUN_A_NODE.md) and push (PUSH_DOORBELL.md)
│   └── nodes/                    # Generated bundles (gitignored)
└── terraform/
    ├── aws/                      # 3 region providers + module calls
    │   ├── main.tf, variables.tf, outputs.tf
    │   └── modules/region/       # Per-region Terraform module
    ├── gcp/                      # The former beta fleet: 5 nodes in us-central1 (down 2026-11-07)
    │   ├── main.tf, variables.tf, outputs.tf
    │   ├── user_data.sh          # Node bootstrap (Docker CE), used by every cloud
    │   └── modules/region/
    └── ovh/                      # The beta fleet: 5 nodes in BHS5; a private fleet at count 0
        ├── main.tf, variables.tf, outputs.tf
        ├── firewall.sh.tftpl     # Host firewall appended to the bootstrap
        └── modules/fleet/
```

### Cloud Troubleshooting

**Docker platform mismatch** — If you see `platform (linux/arm64) does not match the detected host platform (linux/amd64)`, the image was built for the wrong architecture. The deploy script uses `--platform linux/amd64` to cross-compile for x86_64 EC2 instances.

**SSH timeout** — Instances take 1-3 minutes to bootstrap. The script waits up to 300 seconds. If it times out, SSH in and check `/var/log/cloud-init-output.log`.

**Health check fails** — Nodes take 10-30 seconds to start after deploy. Wait and retry:

```bash
sleep 30 && bash deploy/check_nodes.sh <IPs>
```

**IAM permissions** — If Terraform fails with authorization errors, ensure your IAM user has the `AmazonEC2FullAccess` managed policy attached.

### Security Notes

- TLS certificates chain to an operator's own CA, generated fresh per deployment
- SSH is key-based only, from the one `allowed_ssh_cidr` block (required, never 0.0.0.0/0)
- Security groups and firewall rules allow only ports 8080 (API) and 22 (SSH)
- Node instances carry `prevent_destroy` and keep their disks if deleted; AWS root volumes are encrypted and instance metadata takes IMDSv2 tokens only
- PostgreSQL is internal-only (Docker bridge network), with a random password of up to 32 characters, one per deployment, written at mode 0600 and never printed
- No secrets are committed to the repository

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT License](../LICENSE-MIT) at your option.

---

(c) 2025 Irrefutable Labs
