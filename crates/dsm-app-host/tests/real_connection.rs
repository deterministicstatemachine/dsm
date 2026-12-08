// SPDX-License-Identifier: MIT OR Apache-2.0

//! DSM Connect over the real connection (DSM Amendment A11).
//!
//! Two `dsm-app-host` processes, the binary this crate builds: one is a game's
//! own DSM account, the other a player's wallet. Both run against the storage
//! node's own code on Postgres (the SDK suites' harness, shared by `#[path]`),
//! as the fleet runs it. The wallet reaches the game's relay over TLS bound to
//! the pin in the game's code. The test speaks to each process only through
//! its ingress, the boundary the game server and the phone's bridge use;
//! between the two, everything is carried by the wallet's own listener and
//! each side's inbox poller. Nothing here forwards, forges or replays a
//! message.

/// The SDK suites' node harness, whole: its API is theirs as much as this
/// test's, and this test uses part of it.
#[path = "../../../dsm_client/deterministic_state_machine/dsm_sdk/src/test_support/nodes.rs"]
pub mod nodes;

#[path = "../../../dsm_storage_node/tests/common/apple_push.rs"]
pub mod apple_push;
/// The Google and Apple endpoints the harness's nodes push through, included
/// beside the harness as the SDK suites include them.
#[path = "../../../dsm_storage_node/tests/common/google_push.rs"]
pub mod google_push;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use dsm_sdk::generated as pb;
use dsm_sdk::handlers::wallet_routes::format_base_units_for_display;
use pb::connect_app_request_intent_v1::Kind;
use pb::connect_reply_v1::Reply;
use pb::envelope::Payload;
use prost::Message;
use serial_test::serial;

/// How long one step may take before the test names the step that did not
/// happen.
const STEP: Duration = Duration::from_secs(240);

fn era() -> [u8; 32] {
    let Some(commit) = dsm::core::token::builtin_policy_commit_for_token("ERA") else {
        panic!("ERA's policy is not built in");
    };
    commit
}

fn era_decimals() -> u32 {
    match dsm::core::token::era_policy::era_policy() {
        Ok(era) => era.decimals,
        Err(e) => panic!("ERA's policy: {e}"),
    }
}

/// Two free ports, both held until both are known: two probes made one after
/// the other can be handed the same port, and a host given one port for its
/// ingress and its relay exits as it starts.
fn free_ports() -> (u16, u16) {
    let probe = || match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(probe) => probe,
        Err(e) => panic!("a free port: {e}"),
    };
    let port = |probe: &std::net::TcpListener| match probe.local_addr() {
        Ok(address) => address.port(),
        Err(e) => panic!("its address: {e}"),
    };
    let (first, second) = (probe(), probe());
    (port(&first), port(&second))
}

/// What a host's process wrote to its log, for a failure to say why.
fn said(log: &Path) -> String {
    match std::fs::read_to_string(log) {
        Ok(text) => text,
        Err(e) => format!("(its log {}: {e})", log.display()),
    }
}

/// `bytes` as the 32-byte id they must be.
fn id32(bytes: &[u8], what: &str) -> [u8; 32] {
    match bytes.try_into() {
        Ok(id) => id,
        Err(e) => panic!("{what} of {} bytes: {e}", bytes.len()),
    }
}

/// A fresh directory for one test's processes.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dsm-app-host-real-{}-{name}", std::process::id()));
    if dir.exists() {
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            panic!("clear the last run: {e}");
        }
    }
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("the test directory: {e}");
    }
    dir
}

/// The env config a host reads to reach `fleet`: every member, its endpoint
/// incarnation and CA, as the bundled config names the fleet's.
fn env_config(dir: &Path, fleet: &nodes::NodeSet) -> PathBuf {
    let ca_pem = match std::str::from_utf8(fleet.ca_pem()) {
        Ok(ca_pem) => ca_pem,
        Err(e) => panic!("the fleet's CA is PEM: {e}"),
    };
    // The config admits loopback endpoints exactly when the fleet serves at one.
    let loopback = fleet.endpoints().iter().any(|endpoint| {
        let url = match reqwest::Url::parse(endpoint) {
            Ok(url) => url,
            Err(e) => panic!("the node endpoint {endpoint}: {e}"),
        };
        let Some(host) = url.host_str() else {
            panic!("the node endpoint {endpoint} names no host");
        };
        match host.parse::<std::net::IpAddr>() {
            Ok(address) => address.is_loopback(),
            Err(e) => panic!("the node endpoint {endpoint} is not at an IP address: {e}"),
        }
    });
    let mut cfg = format!("allow_localhost = {loopback}\nbitcoin_network = \"signet\"\n");
    for (member_id, endpoint, incarnation) in fleet.members() {
        cfg.push_str(&format!(
            "\n[[nodes]]\nname = \"{member_id}\"\nendpoint = \"{endpoint}\"\n\
             register_incarnation = \"{}\"\nca_cert = \"\"\"\n{ca_pem}\"\"\"\n",
            dsm_sdk::util::text_id::encode_base32_crockford(&incarnation)
        ));
    }
    let path = dir.join("dsm_env_config.toml");
    if let Err(e) = std::fs::write(&path, cfg) {
        panic!("the env config: {e}");
    }
    path
}

/// Whether a router method reads or writes: the ingress carries each as its
/// own operation.
enum Route {
    Query,
    Invoke,
}

/// One `dsm-app-host` process and its ingress.
struct Host {
    name: &'static str,
    args: Vec<String>,
    dir: PathBuf,
    starts: u32,
    ingress: String,
    /// `Bearer <secret>` for the running process: the secret its launch wrote
    /// to its data directory, read as the application reads it.
    authorization: String,
    child: Option<tokio::process::Child>,
    http: reqwest::Client,
}

impl Host {
    fn new(name: &'static str, root: &Path, config: &Path) -> Self {
        let (game, relay) = free_ports();
        let args = vec![
            "--data-dir".to_string(),
            root.join(name).display().to_string(),
            "--ingress-secret-dir".to_string(),
            root.join(format!("{name}-ingress")).display().to_string(),
            "--env-config".to_string(),
            config.display().to_string(),
            "--game-bind".to_string(),
            format!("127.0.0.1:{game}"),
            "--relay-bind".to_string(),
            format!("127.0.0.1:{relay}"),
            "--relay-endpoint".to_string(),
            format!("https://127.0.0.1:{relay}"),
            "--relay-name".to_string(),
            "127.0.0.1".to_string(),
        ];
        Self {
            name,
            args,
            dir: root.to_path_buf(),
            starts: 0,
            ingress: format!("http://127.0.0.1:{game}"),
            authorization: String::new(),
            child: None,
            http: reqwest::Client::new(),
        }
    }

    /// Everything this host's processes logged, every start's log in order.
    fn logged(&self) -> String {
        (1..=self.starts)
            .map(|start| {
                let path = self.dir.join(format!("{}-{start}.log", self.name));
                match std::fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(e) => panic!("the process log {}: {e}", path.display()),
                }
            })
            .collect()
    }

    /// Start the process (again, on the same account, after `stop`) and wait
    /// until its ingress answers. Each start logs to a file of its own.
    async fn start(&mut self) {
        self.starts += 1;
        let path = self.dir.join(format!("{}-{}.log", self.name, self.starts));
        let (log, also) = match std::fs::File::create(&path) {
            Ok(log) => match log.try_clone() {
                Ok(also) => (log, also),
                Err(e) => panic!("the process log: {e}"),
            },
            Err(e) => panic!("the process log: {e}"),
        };
        let child = match tokio::process::Command::new(env!("CARGO_BIN_EXE_dsm-app-host"))
            .args(&self.args)
            .env("RUST_LOG", "info")
            .stdout(log)
            .stderr(also)
            .spawn()
        {
            Ok(child) => child,
            Err(e) => panic!("start dsm-app-host: {e}"),
        };
        self.child = Some(child);
        let probe = format!("{}/activity/0", self.ingress);
        let token = self
            .dir
            .join(format!("{}-ingress", self.name))
            .join("ingress-token");
        let deadline = tokio::time::Instant::now() + STEP;
        loop {
            let Some(child) = self.child.as_mut() else {
                panic!("{}: no process", self.name);
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    panic!(
                        "{} exited ({status}) as it started; it logged:\n{}",
                        self.name,
                        said(&path)
                    )
                }
                Ok(None) => {}
                Err(e) => panic!("{}: the process's state: {e}", self.name),
            }
            // The secret is this launch's once the ingress answers: the
            // process writes it before it listens.
            let why = match std::fs::read_to_string(&token) {
                Err(e) => format!("its ingress secret {}: {e}", token.display()),
                Ok(secret) => {
                    let authorization = format!("Bearer {secret}");
                    match self
                        .http
                        .get(&probe)
                        .header("authorization", &authorization)
                        .send()
                        .await
                    {
                        Ok(answer) if answer.status().is_success() => {
                            self.authorization = authorization;
                            self.a_call_without_the_secret_is_refused().await;
                            return;
                        }
                        Ok(answer) => format!("its ingress answered {}", answer.status()),
                        Err(e) => format!("its ingress: {e}"),
                    }
                }
            };
            assert!(
                tokio::time::Instant::now() < deadline,
                "{} did not come up within {} s ({why}); it logged:\n{}",
                self.name,
                STEP.as_secs(),
                said(&path)
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// The running process's ingress refuses a call that does not carry its
    /// secret, and one that does but names another host, before any route.
    async fn a_call_without_the_secret_is_refused(&self) {
        let probe = format!("{}/activity/0", self.ingress);
        for (authorization, host, refused) in [
            (None, None, reqwest::StatusCode::UNAUTHORIZED),
            (
                Some(self.authorization.as_str()),
                Some("rebound.example"),
                reqwest::StatusCode::FORBIDDEN,
            ),
        ] {
            let mut call = self.http.get(&probe);
            if let Some(authorization) = authorization {
                call = call.header("authorization", authorization);
            }
            if let Some(host) = host {
                call = call.header("host", host);
            }
            match call.send().await {
                Ok(answer) => assert_eq!(
                    answer.status(),
                    refused,
                    "{}: a call without its secret, or to another host",
                    self.name
                ),
                Err(e) => panic!("{}: its ingress: {e}", self.name),
            }
        }
    }

    /// Kill the process, as a phone kills an app: nothing is shut down for it.
    async fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            panic!("{}: no process to stop", self.name);
        };
        if let Err(e) = child.kill().await {
            panic!("{}: stopping the process: {e}", self.name);
        }
    }

    /// This account's device id, from its own record.
    async fn device_id(&self) -> [u8; 32] {
        let answer = match self
            .http
            .get(format!("{}/activity/0", self.ingress))
            .header("authorization", &self.authorization)
            .send()
            .await
        {
            Ok(answer) => answer,
            Err(e) => panic!("{}: the activity record: {e}", self.name),
        };
        let bytes = match answer.bytes().await {
            Ok(bytes) => bytes,
            Err(e) => panic!("{}: the activity record: {e}", self.name),
        };
        match pb::AppHostActivityV1::decode(bytes.as_ref()) {
            Ok(record) => id32(&record.device_id, "a device id"),
            Err(e) => panic!("{}: the activity record: {e}", self.name),
        }
    }

    /// One router call through the ingress; the envelope's payload, or the
    /// refusal the SDK answered.
    async fn call(&self, route: Route, method: &str, body: Vec<u8>) -> Result<Payload, String> {
        let args = pb::ArgPack {
            schema_hash: None,
            codec: pb::Codec::Proto as i32,
            body,
        }
        .encode_to_vec();
        let operation = match route {
            Route::Query => pb::ingress_request::Operation::RouterQuery(pb::RouterQueryOp {
                method: method.to_string(),
                args,
            }),
            Route::Invoke => pb::ingress_request::Operation::RouterInvoke(pb::RouterInvokeOp {
                method: method.to_string(),
                args,
            }),
        };
        let request = pb::IngressRequest {
            operation: Some(operation),
        };
        let answer = self
            .http
            .post(format!("{}/ingress", self.ingress))
            .header("authorization", &self.authorization)
            .header("content-type", "application/x-protobuf")
            .body(request.encode_to_vec())
            .send()
            .await
            .map_err(|e| format!("{} {method}: the ingress: {e}", self.name))?;
        let status = answer.status();
        let bytes = answer
            .bytes()
            .await
            .map_err(|e| format!("{} {method}: the answer: {e}", self.name))?;
        if !status.is_success() {
            return Err(format!(
                "{} {method}: {status}: {}",
                self.name,
                String::from_utf8_lossy(&bytes)
            ));
        }
        let response = pb::IngressResponse::decode(bytes.as_ref())
            .map_err(|e| format!("{} {method}: the answer: {e}", self.name))?;
        match response.result {
            Some(pb::ingress_response::Result::OkBytes(framed)) => {
                let body = framed
                    .strip_prefix(&[0x03])
                    .ok_or_else(|| format!("{} {method}: an answer not framed 0x03", self.name))?;
                let envelope = pb::Envelope::decode(body)
                    .map_err(|e| format!("{} {method}: the envelope: {e}", self.name))?;
                match envelope.payload {
                    Some(Payload::Error(e)) => {
                        Err(format!("{} {method}: {}", self.name, e.message))
                    }
                    Some(payload) => Ok(payload),
                    None => Err(format!("{} {method}: an empty envelope", self.name)),
                }
            }
            Some(pb::ingress_response::Result::Error(e)) => {
                Err(format!("{} {method}: {}", self.name, e.message))
            }
            None => Err(format!(
                "{} {method}: the ingress answered nothing",
                self.name
            )),
        }
    }

    /// A DSM Connect call; the reply, or the refusal.
    async fn connect(&self, route: Route, method: &str, body: Vec<u8>) -> Result<Reply, String> {
        match self.call(route, method, body).await? {
            Payload::ConnectReply(pb::ConnectReplyV1 { reply: Some(reply) }) => Ok(reply),
            other => Err(format!("{} {method} answered {other:?}", self.name)),
        }
    }

    /// ERA from the faucet for this account. A claim whose admission is held
    /// (its evidence not yet final at every member a verifier reads) is
    /// finished by the next claim, which then claims again, as a player
    /// claiming again finishes it: the account may hold more than one payout.
    async fn claim_faucet(&self) {
        let request = pb::FaucetClaimRequest {
            device_id: self.device_id().await.to_vec(),
        }
        .encode_to_vec();
        until(&format!("{} claims ERA", self.name), || {
            let request = request.clone();
            async move {
                match self.call(Route::Invoke, "faucet.claim", request).await? {
                    Payload::FaucetClaimResponse(r) if r.success => Ok(()),
                    Payload::FaucetClaimResponse(r) => Err(r.message),
                    other => Err(format!("faucet.claim answered {other:?}")),
                }
            }
        })
        .await;
    }

    /// What this account's `balance.list` reports it can spend of `ticker`:
    /// the view the wallet renders. Refused when it names no such token.
    async fn balance(&self, ticker: &str) -> Result<u64, String> {
        match self.call(Route::Query, "balance.list", Vec::new()).await? {
            Payload::BalancesListResponse(list) => list
                .balances
                .iter()
                .find(|b| b.token_id == ticker)
                .map(|b| b.available)
                .ok_or_else(|| format!("{} holds no {ticker}", self.name)),
            other => Err(format!("{} balance.list answered {other:?}", self.name)),
        }
    }

    async fn holds(&self, ticker: &str) -> u64 {
        match self.balance(ticker).await {
            Ok(held) => held,
            Err(e) => panic!("{e}"),
        }
    }
}

/// How much of each host's log a failing test prints: all of it, as long as
/// a run logs (about 3,000 lines): a step can fail on what a host did steps
/// before, and the tail of retries alone does not say what that was.
const LOG_TAIL: usize = 8000;

impl Drop for Host {
    /// A test that fails part-way still stops its processes, and says what
    /// they logged: a step that times out names only its last answer, and
    /// the cause is in the hosts' logs.
    fn drop(&mut self) {
        if std::thread::panicking() {
            for start in 1..=self.starts {
                let path = self.dir.join(format!("{}-{start}.log", self.name));
                let text = said(&path);
                let lines: Vec<&str> = text.lines().collect();
                let from = lines.len().saturating_sub(LOG_TAIL);
                eprintln!(
                    "---- {} (start {start}): the last {} of {} lines it logged ----",
                    self.name,
                    lines.len() - from,
                    lines.len()
                );
                for line in &lines[from..] {
                    eprintln!("{line}");
                }
            }
        }
        if let Some(child) = self.child.as_mut() {
            if let Err(e) = child.start_kill() {
                eprintln!("{}: stopping the process: {e}", self.name);
            }
        }
    }
}

/// Wait for `probe` to answer, or fail naming `what` and the last reason it
/// gave for not answering yet.
async fn until<T, F, Fut>(what: &str, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    let deadline = tokio::time::Instant::now() + STEP;
    loop {
        let why = match probe().await {
            Ok(value) => return value,
            Err(why) => why,
        };
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: not within {} s; last: {why}",
            STEP.as_secs()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// What a token's policy lets its holders do (SoFi §49, §54). A token is
/// created with exactly the rules named for it.
#[derive(PartialEq)]
enum Rule {
    /// Holders send it on: the game delivers what it issues.
    Moves,
    /// Holders may burn it.
    Burns,
}

/// `game` creates a token of 0 decimals; its policy commit.
async fn create_token(game: &Host, ticker: &str, supply: u128, rules: &[Rule]) -> [u8; 32] {
    let request = pb::TokenCreateRequest {
        ticker: ticker.to_string(),
        alias: format!("{ticker} token"),
        decimals: 0,
        genesis_supply_entered: supply.to_string(),
        burn_enabled: rules.contains(&Rule::Burns),
        transferable: rules.contains(&Rule::Moves),
        threshold: 1,
        description: String::new(),
        icon_url: String::new(),
        allowlist_device_ids: Vec::new(),
    };
    match game
        .call(Route::Invoke, "token.create", request.encode_to_vec())
        .await
    {
        Ok(Payload::TokenCreateResponse(r)) => id32(&r.policy_anchor, "a policy anchor"),
        other => panic!("token.create {ticker} answered {other:?}"),
    }
}

/// The game's vault: WILD against ERA, both reserves from its account. Its id.
async fn create_vault(
    game: &Host,
    wild: &[u8; 32],
    wild_reserve: u64,
    era_reserve: u64,
) -> [u8; 32] {
    let wild_side = (*wild, format_base_units_for_display(wild_reserve, 0));
    let era_side = (
        era(),
        format_base_units_for_display(era_reserve, era_decimals()),
    );
    let (a, b) = if wild_side.0 < era_side.0 {
        (wild_side, era_side)
    } else {
        (era_side, wild_side)
    };
    let request = pb::SofiCreateVaultRequest {
        token_a_policy_commit: a.0.to_vec(),
        token_b_policy_commit: b.0.to_vec(),
        reserve_a_entered: a.1,
        reserve_b_entered: b.1,
        fee_bps: 30,
        label: String::new(),
    };
    match game
        .call(Route::Invoke, "sofi.createVault", request.encode_to_vec())
        .await
    {
        Ok(Payload::SofiVaultCreatedResponse(v)) => id32(&v.vault_id, "a vault id"),
        other => panic!("sofi.createVault answered {other:?}"),
    }
}

/// An online transfer of `amount` (of a token of 0 decimals) from `from` to
/// `to`, the request the frontend builds. Tried again while the pair's last
/// transfer settles, which each side's inbox poller carries; the step ends
/// when the recipient holds it.
async fn send(from: &Host, to: &Host, ticker: &str, amount: u64) {
    let before = match to.balance(ticker).await {
        Ok(held) => held,
        Err(why) => panic!("{} cannot receive {ticker}: {why}", to.name),
    };
    let request = pb::OnlineTransferSmartRequest {
        recipient_device_id: to.device_id().await.to_vec(),
        amount: format_base_units_for_display(amount, 0),
        token_id: ticker.to_string(),
        memo: format!("{} to {}", from.name, to.name),
    }
    .encode_to_vec();
    until(&format!("{} sends {amount} {ticker}", from.name), || {
        let request = request.clone();
        async move {
            match from
                .call(Route::Invoke, "wallet.sendSmart", request)
                .await?
            {
                Payload::OnlineTransferResponse(r) if r.success => Ok(()),
                Payload::OnlineTransferResponse(r) => Err(r.message),
                other => Err(format!("wallet.sendSmart answered {other:?}")),
            }
        }
    })
    .await;
    until(
        &format!("{} receives {amount} {ticker}", to.name),
        || async move {
            let held = to.balance(ticker).await?;
            if held == before + amount {
                Ok(())
            } else {
                Err(format!("{} holds {held} {ticker}", to.name))
            }
        },
    )
    .await;
}

fn cap(token: &[u8; 32], per_request: u64, total: u64) -> pb::ConnectCapV1 {
    pb::ConnectCapV1 {
        policy_commit: token.to_vec(),
        per_request,
        total,
    }
}

/// What a game asks for: accept the objects it issues, take payment in its
/// coin, swap the coin against ERA spending ERA, see the coin.
fn game_scopes(wild: &[u8; 32]) -> Vec<pb::ConnectScopeV1> {
    vec![
        pb::ConnectScopeV1 {
            kind: pb::ConnectScopeKind::AcceptIssued as i32,
            ..Default::default()
        },
        pb::ConnectScopeV1 {
            kind: pb::ConnectScopeKind::Pay as i32,
            caps: vec![cap(wild, 10, 30)],
            ..Default::default()
        },
        pb::ConnectScopeV1 {
            kind: pb::ConnectScopeKind::Swap as i32,
            policy_commits: vec![wild.to_vec(), era().to_vec()],
            caps: vec![cap(&era(), 1_000, 2_000)],
            programs: Vec::new(),
        },
        pb::ConnectScopeV1 {
            kind: pb::ConnectScopeKind::Holdings as i32,
            policy_commits: vec![wild.to_vec()],
            ..Default::default()
        },
    ]
}

/// The game asks the wallet for `kind`; the request's sequence number.
async fn ask(game: &Host, session: &[u8; 32], kind: Kind) -> u64 {
    let intent = pb::ConnectAppRequestIntentV1 {
        session_id: session.to_vec(),
        kind: Some(kind),
    };
    match game
        .connect(Route::Invoke, "connect.app.request", intent.encode_to_vec())
        .await
    {
        Ok(Reply::Request(made)) => made.seq,
        other => panic!("connect.app.request answered {other:?}"),
    }
}

/// What the game's account has established about request `seq`.
async fn status(
    game: &Host,
    session: &[u8; 32],
    seq: u64,
) -> Result<pb::ConnectAppStatusV1, String> {
    let request = pb::ConnectRequestRefV1 {
        session_id: session.to_vec(),
        seq,
    };
    match game
        .connect(Route::Invoke, "connect.app.status", request.encode_to_vec())
        .await?
    {
        Reply::Status(s) => Ok(s),
        other => Err(format!("connect.app.status answered {other:?}")),
    }
}

/// Request `seq`'s status once the wallet has answered it and the answer has
/// reached the game's account over the relay.
async fn answered(game: &Host, session: &[u8; 32], seq: u64, what: &str) -> pb::ConnectAppStatusV1 {
    until(what, || async move {
        let s = status(game, session, seq).await?;
        if s.answered {
            Ok(s)
        } else {
            Err(format!("request {seq} is unanswered"))
        }
    })
    .await
}

/// Request `seq`'s status once the game's account holds `want` as its fact.
async fn established(
    game: &Host,
    session: &[u8; 32],
    seq: u64,
    want: pb::ConnectFact,
    what: &str,
) -> pb::ConnectAppStatusV1 {
    until(what, || async move {
        let s = status(game, session, seq).await?;
        if fact(&s) == want {
            Ok(s)
        } else {
            Err(format!(
                "request {seq}: {:?} ({:?}: {}; {})",
                fact(&s),
                outcome(&s),
                s.reason,
                s.fact_detail
            ))
        }
    })
    .await
}

fn outcome(s: &pb::ConnectAppStatusV1) -> pb::ConnectOutcome {
    match pb::ConnectOutcome::try_from(s.outcome) {
        Ok(outcome) => outcome,
        Err(e) => panic!("an outcome this test does not know: {e}"),
    }
}

fn fact(s: &pb::ConnectAppStatusV1) -> pb::ConnectFact {
    match pb::ConnectFact::try_from(s.fact) {
        Ok(fact) => fact,
        Err(e) => panic!("a fact this test does not know: {e}"),
    }
}

fn held(s: &pb::ConnectAppStatusV1) -> BTreeMap<Vec<u8>, u64> {
    s.holdings
        .iter()
        .map(|h| (h.policy_commit.clone(), h.amount))
        .collect()
}

/// The game makes an offer, the wallet reads its code and approves it, and the
/// game's account holds the session. The session id.
async fn connect(game: &Host, wallet: &Host, wild: &[u8; 32]) -> [u8; 32] {
    // The host names its own relay and pin in the offer, whatever the game
    // sends for them.
    let request = pb::ConnectAppOfferRequestV1 {
        display_name: "Wildstate".into(),
        endpoint: String::new(),
        cert_pin: Vec::new(),
        scopes: game_scopes(wild),
        token_anchors: vec![wild.to_vec()],
        free_requests: 512,
    };
    let offer = match game
        .connect(Route::Invoke, "connect.app.offer", request.encode_to_vec())
        .await
    {
        Ok(Reply::Offer(offer)) => offer,
        other => panic!("connect.app.offer answered {other:?}"),
    };
    // The wallet reads the code: it fetches the signed offer from the game's
    // relay over TLS bound to the code's pin, and names the coin it has never
    // held from the policy its anchor commits to.
    let read = pb::ConnectPreviewRequestV1 {
        code: offer.code.clone(),
    };
    let preview = match wallet
        .connect(Route::Query, "connect.preview", read.encode_to_vec())
        .await
    {
        Ok(Reply::Preview(preview)) => preview,
        other => panic!("connect.preview answered {other:?}"),
    };
    assert_eq!(preview.display_name, "Wildstate");
    assert_eq!(preview.app_device_id, game.device_id().await.to_vec());
    assert!(
        preview
            .scope_lines
            .iter()
            .any(|l| l.contains("10 WILD a time")),
        "{:?}",
        preview.scope_lines
    );
    let approve = pb::ConnectApproveRequestV1 {
        offer_digest: preview.offer_digest.clone(),
        granted: Vec::new(),
    };
    let session: [u8; 32] = match wallet
        .connect(Route::Invoke, "connect.approve", approve.encode_to_vec())
        .await
    {
        Ok(Reply::Session(view)) => id32(&view.session_id, "a session id"),
        other => panic!("connect.approve answered {other:?}"),
    };
    // The wallet posted its accept to the game's relay; the game's account
    // verified it, added the wallet as a contact and holds the session.
    let wallet_id = wallet.device_id().await.to_vec();
    let found = until("the game's account holds the session", || async {
        match game
            .connect(Route::Query, "connect.app.sessions", Vec::new())
            .await?
        {
            Reply::Sessions(list) => list
                .sessions
                .into_iter()
                .find(|s| s.session_id == session.to_vec())
                .ok_or_else(|| "no session yet".to_string()),
            other => Err(format!("connect.app.sessions answered {other:?}")),
        }
    })
    .await;
    assert_eq!(found.peer_device_id, wallet_id, "the session's wallet");
    assert_eq!(
        found.offer_digest, offer.offer_digest,
        "the session's offer"
    );
    session
}

/// The wallet disconnects the application of `session`.
async fn disconnect(wallet: &Host, session: &[u8; 32]) {
    let end = pb::ConnectSessionRefV1 {
        session_id: session.to_vec(),
    };
    match wallet
        .connect(Route::Invoke, "connect.disconnect", end.encode_to_vec())
        .await
    {
        Ok(Reply::Session(view)) => assert_eq!(
            pb::ConnectSessionStatus::try_from(view.status),
            Ok(pb::ConnectSessionStatus::Disconnected)
        ),
        other => panic!("connect.disconnect answered {other:?}"),
    }
}

/// A game and a wallet, each its own process, connect over the game's relay,
/// and the game drives the wallet within its grant:
///
/// - an object the game issued is accepted under the grant, then delivered;
/// - a payment counts only once the transfer is accepted onto the game's own
///   relationship, and runs once with two syncs racing the listener for it;
/// - holdings are proven, verified by the game against the wallet's root;
/// - a swap is an ordinary SoFi trade through the game's vault;
/// - a request outside the grant waits for the player, who declines it;
/// - an object the game did not issue, asked for as if it had, is refused;
/// - the wallet killed and started again picks the connection up and runs
///   nothing twice;
/// - after a disconnect, nothing the game asks is carried out; connected
///   again, a request waiting for the player when the wallet disconnects can
///   no longer be approved.
#[test]
#[serial]
fn a_game_and_a_wallet_connect_over_the_real_relay() {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => panic!("the test's runtime: {e}"),
    };
    runtime.block_on(connect_over_the_real_relay());
}

async fn connect_over_the_real_relay() {
    let fleet = nodes::NodeSet::start().await;
    let root = scratch("connect");
    let config = env_config(&root, &fleet);
    let mut game = Host::new("game", &root, &config);
    let mut wallet = Host::new("wallet", &root, &config);
    game.start().await;
    wallet.start().await;
    game.claim_faucet().await;
    wallet.claim_faucet().await;

    let wild = create_token(&game, "WILD", 1_000_000, &[Rule::Moves, Rule::Burns]).await;
    let vault = create_vault(&game, &wild, 5_000, 5_000).await;
    let session = connect(&game, &wallet, &wild).await;

    // The coin: the game's account pays it like any transfer. The wallet
    // rooted WILD when it approved the offer naming it.
    send(&game, &wallet, "WILD", 20).await;

    // A creature: an object of supply one the game issues. The wallet roots
    // it under the grant (its policy names the game as creator), and only
    // then can it be delivered.
    let creature = create_token(&game, "EM0001", 1, &[Rule::Moves]).await;
    let accept = ask(
        &game,
        &session,
        Kind::AcceptIssued(pb::ConnectAcceptIssuedV1 {
            anchor: creature.to_vec(),
        }),
    )
    .await;
    let accepted = answered(&game, &session, accept, "the wallet accepts the creature").await;
    assert_eq!(
        outcome(&accepted),
        pb::ConnectOutcome::CarriedOut,
        "{}",
        accepted.reason
    );
    assert_eq!(
        fact(&accepted),
        pb::ConnectFact::None,
        "accepting establishes nothing the game may grant on"
    );
    send(&game, &wallet, "EM0001", 1).await;

    // A payment: counted only from the transfer the game's account accepted.
    // Two syncs on the wallet race its listener for it; it runs once.
    let pay = ask(
        &game,
        &session,
        Kind::Pay(pb::ConnectPayV1 {
            policy_commit: wild.to_vec(),
            amount: 3,
            memo: "a capsule".into(),
        }),
    )
    .await;
    let (first, second) = futures::future::join(
        wallet.connect(Route::Invoke, "connect.sync", Vec::new()),
        wallet.connect(Route::Invoke, "connect.sync", Vec::new()),
    )
    .await;
    for synced in [first, second] {
        match synced {
            Ok(Reply::Sessions(..)) => {}
            other => panic!("connect.sync answered {other:?}"),
        }
    }
    established(
        &game,
        &session,
        pay,
        pb::ConnectFact::Paid,
        "the payment lands",
    )
    .await;
    // The game's account holds the payment from the transfer it accepted; the
    // wallet's answer reaches it separately over the relay, and either may
    // arrive first. The outcome is the answer's, so it is read once that has.
    let paid = answered(&game, &session, pay, "the wallet answers the payment").await;
    assert_eq!(fact(&paid), pb::ConnectFact::Paid);
    assert_eq!(outcome(&paid), pb::ConnectOutcome::CarriedOut);
    assert_eq!(wallet.holds("WILD").await, 17, "the payment ran once");

    // Holdings: a proof the game's account verifies against the wallet's root.
    let both = vec![wild.to_vec(), creature.to_vec()];
    let holdings = ask(
        &game,
        &session,
        Kind::Holdings(pb::ConnectHoldingsV1 {
            policy_commits: both.clone(),
        }),
    )
    .await;
    let proven = established(
        &game,
        &session,
        holdings,
        pb::ConnectFact::Holdings,
        "the holdings are proven",
    )
    .await;
    assert_eq!(
        held(&proven),
        BTreeMap::from([(wild.to_vec(), 17), (creature.to_vec(), 1)])
    );

    // A swap: an ordinary SoFi trade through the game's vault, no tap.
    let era_before = wallet.holds("ERA").await;
    let swap = ask(
        &game,
        &session,
        Kind::Swap(pb::ConnectSwapV1 {
            token_in: era().to_vec(),
            token_out: wild.to_vec(),
            amount_in: 500,
            min_amount_out: 1,
        }),
    )
    .await;
    let swapped = answered(&game, &session, swap, "the swap runs").await;
    assert_eq!(
        outcome(&swapped),
        pb::ConnectOutcome::CarriedOut,
        "{}",
        swapped.reason
    );
    assert_eq!(wallet.holds("ERA").await, era_before - 500);
    assert!(
        wallet.holds("WILD").await > 17,
        "the trade gave the wallet WILD"
    );
    let game_ref = &game;
    until(
        "the trade shows through the game's own vault",
        || async move {
            match game_ref
                .call(
                    Route::Invoke,
                    "sofi.vaults",
                    pb::SofiVaultsRequest {}.encode_to_vec(),
                )
                .await?
            {
                Payload::SofiVaultsResponse(owned) => {
                    let ours = owned
                        .vaults
                        .iter()
                        .find(|v| v.vault_id == vault.to_vec())
                        .ok_or_else(|| "the game's vault is not listed".to_string())?;
                    if ours.generation >= 1 {
                        Ok(())
                    } else {
                        Err(format!("the vault is at generation {}", ours.generation))
                    }
                }
                other => Err(format!("sofi.vaults answered {other:?}")),
            }
        },
    )
    .await;

    // A second swap, now that the vault has moved: the wallet starts at the
    // vault's newest proof record, its own first swap's, and its trade
    // carries the next record (SoFi Amendment S36: the proof is made before
    // the swap is written, so nothing is published after it).
    let era_before = wallet.holds("ERA").await;
    let again = ask(
        &game,
        &session,
        Kind::Swap(pb::ConnectSwapV1 {
            token_in: era().to_vec(),
            token_out: wild.to_vec(),
            amount_in: 100,
            min_amount_out: 1,
        }),
    )
    .await;
    let swapped = answered(&game, &session, again, "the second swap runs").await;
    assert_eq!(
        outcome(&swapped),
        pb::ConnectOutcome::CarriedOut,
        "{}",
        swapped.reason
    );
    assert_eq!(wallet.holds("ERA").await, era_before - 100);
    // The record the second swap carried is the vault's newest, Core
    // verified: the game reads its vault at generation 2 from it.
    until(
        "the second swap's proof record is the vault's head",
        || async move {
            match game_ref
                .call(
                    Route::Invoke,
                    "sofi.vaults",
                    pb::SofiVaultsRequest {}.encode_to_vec(),
                )
                .await?
            {
                Payload::SofiVaultsResponse(owned) => {
                    let ours = owned
                        .vaults
                        .iter()
                        .find(|v| v.vault_id == vault.to_vec())
                        .ok_or_else(|| "the game's vault is not listed".to_string())?;
                    if ours.generation >= 2 {
                        Ok(())
                    } else {
                        Err(format!("the vault is at generation {}", ours.generation))
                    }
                }
                other => Err(format!("sofi.vaults answered {other:?}")),
            }
        },
    )
    .await;

    // Two wallets swap through the one vault at once. Both read its head and
    // can race for its next key: the loser's position resolves Void, provable
    // by anyone (SoFi Amendment S25), and its wallet quotes and trades again,
    // so both swaps are carried out and neither wallet is left pending.
    let mut rival = Host::new("rival", &root, &config);
    rival.start().await;
    rival.claim_faucet().await;
    let rival_session = connect(&game, &rival, &wild).await;
    let swap_kind = || {
        Kind::Swap(pb::ConnectSwapV1 {
            token_in: era().to_vec(),
            token_out: wild.to_vec(),
            amount_in: 100,
            min_amount_out: 1,
        })
    };
    let (mine, theirs) = futures::future::join(
        ask(&game, &session, swap_kind()),
        ask(&game, &rival_session, swap_kind()),
    )
    .await;
    let (mine, theirs) = futures::future::join(
        answered(&game, &session, mine, "the wallet's racing swap runs"),
        answered(
            &game,
            &rival_session,
            theirs,
            "the rival's racing swap runs",
        ),
    )
    .await;
    for (who, swapped) in [("wallet", &mine), ("rival", &theirs)] {
        assert_eq!(
            outcome(swapped),
            pb::ConnectOutcome::CarriedOut,
            "{who}: {}",
            swapped.reason
        );
    }
    let raced = [&wallet, &rival]
        .iter()
        .any(|host| host.logged().contains("lost its vault's key"));
    println!("the two swaps raced for one key: {raced}");

    // Outside the grant: ERA was never payable to the game. It waits for the
    // player, who declines it on the wallet.
    let era_held = wallet.holds("ERA").await;
    let outside = ask(
        &game,
        &session,
        Kind::Pay(pb::ConnectPayV1 {
            policy_commit: era().to_vec(),
            amount: 1,
            memo: String::new(),
        }),
    )
    .await;
    let waiting = answered(&game, &session, outside, "the request reaches the phone").await;
    assert_eq!(
        wallet.holds("ERA").await,
        era_held,
        "nothing is paid without the player"
    );
    assert_eq!(outcome(&waiting), pb::ConnectOutcome::AwaitingApproval);
    match wallet
        .connect(Route::Query, "connect.pending", Vec::new())
        .await
    {
        Ok(Reply::Pending(list)) => assert_eq!(
            list.pending.iter().map(|p| p.seq).collect::<Vec<_>>(),
            vec![outside]
        ),
        other => panic!("connect.pending answered {other:?}"),
    }
    let decline = pb::ConnectRespondRequestV1 {
        session_id: session.to_vec(),
        seq: outside,
        decision: pb::ConnectDecision::Decline as i32,
        escrow_terms: None,
    };
    match wallet
        .connect(Route::Invoke, "connect.respond", decline.encode_to_vec())
        .await
    {
        Ok(Reply::Decided(decided)) => assert_eq!(
            pb::ConnectOutcome::try_from(decided.outcome),
            Ok(pb::ConnectOutcome::Declined),
            "{}",
            decided.line
        ),
        other => panic!("connect.respond answered {other:?}"),
    }
    until("the decline reaches the game", || async move {
        let s = status(game_ref, &session, outside).await?;
        match outcome(&s) {
            pb::ConnectOutcome::Declined => Ok(()),
            other => Err(format!("request {outside} is {other:?}")),
        }
    })
    .await;
    assert_eq!(wallet.holds("ERA").await, era_held, "nothing was paid");

    // An object the game did not issue, asked for as if it had: the wallet
    // reads its committed policy and finds another creator.
    let foreign = create_token(&wallet, "OTHER", 5, &[Rule::Moves]).await;
    let posing = ask(
        &game,
        &session,
        Kind::AcceptIssued(pb::ConnectAcceptIssuedV1 {
            anchor: foreign.to_vec(),
        }),
    )
    .await;
    let refused = answered(&game, &session, posing, "the wallet refuses the object").await;
    assert_eq!(
        outcome(&refused),
        pb::ConnectOutcome::Failed,
        "{}",
        refused.reason
    );
    assert!(
        refused.reason.contains("names another creator"),
        "{}",
        refused.reason
    );

    // The wallet killed and started again: it picks the connection up where
    // it stood. Nothing it carried out runs again.
    let wild_held = wallet.holds("WILD").await;
    wallet.stop().await;
    wallet.start().await;
    let again = ask(
        &game,
        &session,
        Kind::Holdings(pb::ConnectHoldingsV1 {
            policy_commits: both,
        }),
    )
    .await;
    let proven_again = established(
        &game,
        &session,
        again,
        pb::ConnectFact::Holdings,
        "the restarted wallet proves its holdings",
    )
    .await;
    assert_eq!(
        held(&proven_again),
        BTreeMap::from([(wild.to_vec(), wild_held), (creature.to_vec(), 1)])
    );
    assert_eq!(
        wallet.holds("WILD").await,
        wild_held,
        "no payment ran again"
    );

    // Disconnected: the wallet's signed notice reaches the game's account over
    // the relay, which then holds the session as disconnected and lets the
    // game ask nothing more over it. A sync on the wallet reaches no session.
    disconnect(&wallet, &session).await;
    let ended = until(
        "the game's account holds the session as disconnected",
        || async {
            match game
                .connect(Route::Query, "connect.app.sessions", Vec::new())
                .await?
            {
                Reply::Sessions(list) => list
                    .sessions
                    .into_iter()
                    .find(|s| s.session_id == session.to_vec())
                    .filter(|s| s.status == pb::ConnectSessionStatus::Disconnected as i32)
                    .ok_or_else(|| "still connected".to_string()),
                other => Err(format!("connect.app.sessions answered {other:?}")),
            }
        },
    )
    .await;
    assert_eq!(ended.session_id, session.to_vec());
    let intent = pb::ConnectAppRequestIntentV1 {
        session_id: session.to_vec(),
        kind: Some(Kind::Pay(pb::ConnectPayV1 {
            policy_commit: wild.to_vec(),
            amount: 3,
            memo: String::new(),
        })),
    };
    match game
        .connect(Route::Invoke, "connect.app.request", intent.encode_to_vec())
        .await
    {
        Err(why) => assert!(why.contains("disconnected"), "{why}"),
        Ok(reply) => panic!("a request went over an ended session: {reply:?}"),
    }
    let synced = wallet
        .connect(Route::Invoke, "connect.sync", Vec::new())
        .await;
    assert_eq!(wallet.holds("WILD").await, wild_held, "nothing was paid");
    match synced {
        Ok(Reply::Sessions(list)) => assert!(list.sessions.is_empty(), "{:?}", list.sessions),
        other => panic!("connect.sync answered {other:?}"),
    }

    // Connected again from a new code: a request outside the grant waits for
    // the player, and goes with the grant when the wallet disconnects.
    // Approved afterwards, it pays nothing.
    let again = connect(&game, &wallet, &wild).await;
    let waiting_then = ask(
        &game,
        &again,
        Kind::Pay(pb::ConnectPayV1 {
            policy_commit: era().to_vec(),
            amount: 1,
            memo: String::new(),
        }),
    )
    .await;
    let parked = answered(&game, &again, waiting_then, "the request reaches the phone").await;
    assert_eq!(outcome(&parked), pb::ConnectOutcome::AwaitingApproval);
    disconnect(&wallet, &again).await;
    let era_held = wallet.holds("ERA").await;
    let approve = pb::ConnectRespondRequestV1 {
        session_id: again.to_vec(),
        seq: waiting_then,
        decision: pb::ConnectDecision::Approve as i32,
        escrow_terms: None,
    };
    let approved = wallet
        .connect(Route::Invoke, "connect.respond", approve.encode_to_vec())
        .await;
    assert_eq!(wallet.holds("ERA").await, era_held, "nothing was paid");
    match approved {
        Err(why) => assert!(why.contains("no such connected application"), "{why}"),
        Ok(reply) => panic!("a disconnected grant approved a request: {reply:?}"),
    }
    match wallet
        .connect(Route::Query, "connect.pending", Vec::new())
        .await
    {
        Ok(Reply::Pending(list)) => assert!(list.pending.is_empty(), "{:?}", list.pending),
        other => panic!("connect.pending answered {other:?}"),
    }

    // Every process is stopped before its directory goes: a connected
    // account's listener keeps writing to its store while it runs.
    rival.stop().await;
    game.stop().await;
    wallet.stop().await;
    if let Err(e) = std::fs::remove_dir_all(&root) {
        panic!("remove the test's directory: {e}");
    }
}
