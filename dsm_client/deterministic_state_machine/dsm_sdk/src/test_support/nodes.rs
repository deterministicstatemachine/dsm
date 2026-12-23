// SPDX-License-Identifier: MIT OR Apache-2.0

//! Storage nodes, in process, for SDK tests (owner, 2026-09-23: no fake nodes;
//! 2026-09-24: Postgres only).
//!
//! Each node is the storage node's own code on a Postgres database of its own
//! — the store the fleet runs — on the server `DSM_TEST_DATABASE_URL` names. A
//! test with no server named refuses rather than skips. The node's storage set
//! is checked at start-up against the register incarnation its database holds,
//! and it serves exactly the app the binary serves
//! (`dsm_storage_node::build_app`, with the deployed fleet's limits), bound to
//! a local port over TLS, as the binary serves it. Each node set has a CA of
//! its own, and each node a certificate from it naming its member and the
//! loopback address it is served at, as the fleet's certificates name their
//! member and IP (`dsm_storage_node/deploy/generate_node_configs.sh`). A
//! device trusts that CA and nothing else ([`NodeSet::ca_pem`]).
//!
//! The nodes are the network's pinned register members, one node each. A node
//! draws its incarnation when it first starts on an empty database; these
//! nodes start on a database that already holds the member's pinned
//! incarnation, as a node restored from its database does (owner,
//! 2026-09-24). Nothing else is put in a node's database, and nothing here
//! answers for a node.
//!
//! An outage is a node that stops serving ([`NodeSet::take_down`]): its
//! listener closes and its connections are shut, so a client meets exactly
//! what it meets when a deployed node goes away. [`NodeSet::bring_up`]
//! restarts the same node, on the same database and address. A node whose
//! spool storage fails while its cells still serve is
//! [`NodeSet::fail_spools`].
//!
//! Every node set uses the same database names, recreated at start, so node
//! sets run one at a time; the SDK suites run serially.
//!
//! A deployed node has a Postgres server of its own; these nodes share one.
//! Each node's pool holds at most its share of the connections that server
//! admits ([`pool_share`]), so no node is refused a connection the deployed
//! node would have been granted.
//!
//! This file names no SDK path, so the SDK's unit tests (`test_support`) and
//! its integration tests (by `#[path]`) run the same harness. Pointing the SDK
//! at the nodes is `economic_fixtures::point_sdk_at`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use dsm_storage_node::{db, AppLimits, AppState, NodeStorageSet};

/// The network whose pinned register the nodes are.
const NETWORK: &[u8] = b"dsm-testnet";

/// The deployed fleet's limits (`dsm_storage_node/config/production.toml`).
fn deployed_limits() -> AppLimits {
    AppLimits {
        body_limit_bytes: 2_097_152,
        concurrency_limit: 256,
        request_timeout: std::time::Duration::from_secs(60),
        wait_bound: dsm_storage_node::api::transport::b0x::MAX_WAIT,
    }
}

/// The Postgres server the nodes' databases live on.
fn server_url() -> String {
    match std::env::var("DSM_TEST_DATABASE_URL") {
        Ok(url) => url,
        Err(e) => panic!(
            "DSM_TEST_DATABASE_URL must name a Postgres database: the SDK's tests run storage \
             nodes on the store the fleet runs, and skipping them would report a green board \
             that never executed it ({e})"
        ),
    }
}

/// `url` with its database path replaced by `database`.
fn with_database(url: &str, database: &str) -> String {
    let (head, query) = match url.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (url, None),
    };
    let Some(slash) = head.rfind('/') else {
        panic!("the database URL names no database");
    };
    match query {
        Some(query) => format!("{}/{database}?{query}", &head[..slash]),
        None => format!("{}/{database}", &head[..slash]),
    }
}

/// The database of node `index`: the one `DSM_TEST_DATABASE_URL` names,
/// suffixed. Each node's database is dropped and created when a set boots,
/// so a fixed name let two test runs on one server (two worktrees, two
/// sessions) drop each other's nodes mid-test; runs whose URLs name
/// different databases now never share a node database.
fn node_database(index: usize) -> String {
    let server = server_url();
    let head = match server.split_once('?') {
        Some((head, _)) => head,
        None => server.as_str(),
    };
    let Some(slash) = head.rfind('/') else {
        panic!("the database URL names no database");
    };
    let base = &head[slash + 1..];
    assert!(
        !base.is_empty()
            && base
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
        "the database DSM_TEST_DATABASE_URL names ({base:?}) is not a lowercase SQL identifier, \
         and every node's database is named after it"
    );
    format!("{base}_node_{index}")
}

/// An empty database named `database` on the server, dropped (with any
/// connection an earlier node set left) and created, and a pool of at most
/// `connections` on it.
async fn fresh_database(database: &str, connections: usize) -> db::DBPool {
    let server = server_url();
    let admin = match db::create_pool(&server, 1) {
        Ok(pool) => pool,
        Err(e) => panic!("admin pool: {e}"),
    };
    let client = match admin.get().await {
        Ok(client) => client,
        Err(e) => panic!("admin connection: {e}"),
    };
    if let Err(e) = client
        .batch_execute(&format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)"))
        .await
    {
        panic!("drop the node database: {e}");
    }
    if let Err(e) = client
        .batch_execute(&format!("CREATE DATABASE {database}"))
        .await
    {
        panic!("create the node database: {e}");
    }
    match db::create_pool(&with_database(&server, database), connections) {
        Ok(pool) => pool,
        Err(e) => panic!("node pool: {e}"),
    }
}

/// The connections each node's pool may hold, when the nodes run on the
/// databases `databases` names: every node of a set runs on the one server
/// `DSM_TEST_DATABASE_URL` names, so each takes its share of what that server
/// admits ([`db::pool_share`]).
async fn pool_share(databases: &[String]) -> usize {
    let admin = match db::create_pool(&server_url(), 1) {
        Ok(pool) => pool,
        Err(e) => panic!("admin pool: {e}"),
    };
    match db::pool_share(&admin, databases).await {
        Ok(share) => share,
        Err(e) => panic!("each node's share of the server's connections: {e:#}"),
    }
}

/// Put the member's pinned incarnation in the node's register before the node
/// first establishes one, as a restored database holds it. A database that
/// already holds an incarnation refuses the insert.
async fn restore_incarnation(pool: &db::DBPool, incarnation: &[u8; 32]) {
    let client = match pool.get().await {
        Ok(client) => client,
        Err(e) => panic!("node db connection: {e}"),
    };
    if let Err(e) = client
        .execute(
            "INSERT INTO register_incarnation (only_row, incarnation) VALUES (1, $1)",
            &[&incarnation.to_vec()],
        )
        .await
    {
        panic!("restore the register incarnation: {e}");
    }
}

/// A node's serving task and the signal that stops it.
struct Serving {
    handle: axum_server::Handle<SocketAddr>,
    task: tokio::task::JoinHandle<()>,
}

/// A node set's CA: it issues every node's certificate, every set-mate is
/// pinned to it, and a device trusts it and nothing else. A test that stands
/// a member up on its own trusts one of these the same way.
pub(crate) struct TestCa {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pub(crate) pem: Vec<u8>,
}

impl TestCa {
    pub(crate) fn new() -> Self {
        let key = match rcgen::KeyPair::generate() {
            Ok(key) => key,
            Err(e) => panic!("the CA's key: {e}"),
        };
        let mut params = match rcgen::CertificateParams::new(Vec::<String>::new()) {
            Ok(params) => params,
            Err(e) => panic!("the CA's parameters: {e}"),
        };
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "DSM-Storage-CA (test node set)");
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let pem = match params.self_signed(&key) {
            Ok(cert) => cert.pem(),
            Err(e) => panic!("the CA's certificate: {e}"),
        };
        Self {
            issuer: rcgen::Issuer::new(params, key),
            pem: pem.into_bytes(),
        }
    }

    /// The TLS a node serves `member_id` with: a certificate from this CA
    /// naming the member, as a DNS name, and the loopback address.
    pub(crate) async fn tls_for(&self, member_id: &str) -> axum_server::tls_rustls::RustlsConfig {
        let key = match rcgen::KeyPair::generate() {
            Ok(key) => key,
            Err(e) => panic!("the node's key: {e}"),
        };
        let mut params = match rcgen::CertificateParams::new(vec![
            member_id.to_string(),
            "127.0.0.1".to_string(),
        ]) {
            Ok(params) => params,
            Err(e) => panic!("the node's parameters: {e}"),
        };
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, member_id);
        let cert = match params.signed_by(&key, &self.issuer) {
            Ok(cert) => cert,
            Err(e) => panic!("the node's certificate: {e}"),
        };
        match axum_server::tls_rustls::RustlsConfig::from_pem(
            cert.pem().into_bytes(),
            key.serialize_pem().into_bytes(),
        )
        .await
        {
            Ok(tls) => tls,
            Err(e) => panic!("the node's TLS: {e}"),
        }
    }
}

/// Another writer's put at a member, made just before the member takes the
/// next cell put that `names` says names the rival's cell: the other writer
/// got there between a flow's read of the cell and its write. `put` makes it
/// over the member's own put route, as any writer's is.
pub struct RivalPut {
    pub names: NamesCell,
    pub put: PutOnce,
}

/// Whether a cell put's body names the rival's cell.
pub type NamesCell = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// The rival's put, made once.
pub type PutOnce = Box<dyn FnOnce() -> PutFuture + Send>;

/// What making the rival's put waits on.
pub type PutFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Each member's armed rival put, if any.
type Rival = Arc<Mutex<Option<RivalPut>>>;

/// Whether `body`, a cell put a member was handed, names the cell of the
/// rival armed there.
fn names_the_rival(body: &[u8], rival: &Rival) -> bool {
    match rival.lock() {
        Ok(armed) => armed.as_ref().is_some_and(|r| (r.names)(body)),
        Err(e) => panic!("rival put: {e}"),
    }
}

/// Make the rival put armed at a member, once: it is disarmed first, so its
/// own put passes as any other.
async fn put_the_rival(rival: &Rival) {
    let taken = match rival.lock() {
        Ok(mut armed) => armed.take(),
        Err(e) => panic!("rival put: {e}"),
    };
    if let Some(r) = taken {
        (r.put)().await;
    }
}

/// Serve the binary's app for `state` on `listener` until stopped. Every
/// request the app is handed is recorded in `requests` first, as the method
/// and the path: what an operator of this node can see the node was asked.
/// A cell put naming the cell of the rival armed in `rival` is taken only
/// after that rival's put.
fn serve(
    listener: tokio::net::TcpListener,
    tls: axum_server::tls_rustls::RustlsConfig,
    state: Arc<AppState>,
    requests: Arc<Mutex<Vec<String>>>,
    rival: Rival,
) -> Serving {
    let app =
        dsm_storage_node::build_app(state, deployed_limits()).layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let requests = requests.clone();
                let rival = rival.clone();
                async move {
                    match requests.lock() {
                        Ok(mut log) => {
                            log.push(format!("{} {}", request.method(), request.uri().path()))
                        }
                        Err(e) => panic!("request log: {e}"),
                    }
                    if request.method() != axum::http::Method::POST
                        || request.uri().path() != "/api/v2/cells"
                    {
                        return next.run(request).await;
                    }
                    let (parts, body) = request.into_parts();
                    let body = match axum::body::to_bytes(body, usize::MAX).await {
                        Ok(body) => body,
                        Err(e) => panic!("a cell put's body: {e}"),
                    };
                    if names_the_rival(&body, &rival) {
                        put_the_rival(&rival).await;
                    }
                    next.run(axum::extract::Request::from_parts(
                        parts,
                        axum::body::Body::from(body),
                    ))
                    .await
                }
            },
        ));
    let handle = axum_server::Handle::new();
    let listener = match listener.into_std() {
        Ok(listener) => listener,
        Err(e) => panic!("the node's listener: {e}"),
    };
    let server = match axum_server::from_tcp_rustls(listener, tls) {
        Ok(server) => server.handle(handle.clone()),
        Err(e) => panic!("the node's TLS server: {e}"),
    };
    let task = tokio::spawn(async move {
        if let Err(e) = server.serve(app.into_make_service()).await {
            panic!("serve node: {e}");
        }
    });
    Serving { handle, task }
}

/// One node.
pub struct Node {
    pub member_id: String,
    pub endpoint: String,
    pub incarnation: [u8; 32],
    address: SocketAddr,
    tls: axum_server::tls_rustls::RustlsConfig,
    state: Arc<AppState>,
    serving: Option<Serving>,
    requests: Arc<Mutex<Vec<String>>>,
    rival: Rival,
}

/// One entry a node holds in its spool, exactly as the node stored it: the
/// b0x address it was submitted under and the bytes. The node never opens
/// them; `message_id` is what a reader decodes from them, when they are an
/// envelope.
pub struct Spooled {
    pub address: String,
    pub message_id: Option<String>,
    pub envelope: Vec<u8>,
}

impl Node {
    /// The doorbell `key` names on this node, if it stands: its push token
    /// and the spools it watches.
    pub fn doorbell(&self, key: &[u8; 32]) -> Option<(String, Vec<String>)> {
        match &self.state.doorbells {
            Some(doorbells) => doorbells.registered(key),
            None => panic!("every node of a set pushes"),
        }
    }

    /// The service the doorbell `key` names on this node rings through, if
    /// it stands.
    pub fn doorbell_service(&self, key: &[u8; 32]) -> Option<dsm::types::proto::PushService> {
        match &self.state.doorbells {
            Some(doorbells) => doorbells.service(key),
            None => panic!("every node of a set pushes"),
        }
    }

    /// The pool the node draws its database connections from.
    pub fn pool(&self) -> &db::DBPool {
        &self.state.db_pool
    }

    /// Every request this node was asked since it started or was last told
    /// to forget them, in arrival order, as `METHOD /path`.
    pub fn requests(&self) -> Vec<String> {
        match self.requests.lock() {
            Ok(log) => log.clone(),
            Err(e) => panic!("request log: {e}"),
        }
    }

    /// Forget the requests recorded so far.
    pub fn forget_requests(&self) {
        match self.requests.lock() {
            Ok(mut log) => log.clear(),
            Err(e) => panic!("request log: {e}"),
        }
    }

    /// Every envelope this node holds in its spool, in arrival order, read
    /// from the node's own database: what an operator of this node can see.
    pub async fn spool(&self) -> Vec<Spooled> {
        let client = match self.state.db_pool.get().await {
            Ok(client) => client,
            Err(e) => panic!("node db connection: {e}"),
        };
        let rows = match client
            .query(
                "SELECT device_id, envelope FROM inbox_spool ORDER BY id",
                &[],
            )
            .await
        {
            Ok(rows) => rows,
            Err(e) => panic!("the spool: {e}"),
        };
        rows.iter()
            .map(|row| {
                let envelope: Vec<u8> = row.get(1);
                Spooled {
                    address: row.get(0),
                    message_id: dsm::envelope::from_canonical_bytes(&envelope)
                        .ok()
                        .map(|e| dsm::utils::text_id::encode_base32_crockford(&e.message_id)),
                    envelope,
                }
            })
            .collect()
    }
}

impl Node {
    /// Every row of every table in this node's own database, each as the
    /// text Postgres renders it (`row_to_json`: byte columns as `\\x` and
    /// lowercase hex): everything an operator of this node can read.
    pub async fn stored_rows(&self) -> Vec<String> {
        let client = match self.state.db_pool.get().await {
            Ok(client) => client,
            Err(e) => panic!("node db connection: {e}"),
        };
        let listed = match client
            .query(
                "SELECT table_name::text FROM information_schema.tables
                 WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
                &[],
            )
            .await
        {
            Ok(listed) => listed,
            Err(e) => panic!("the node's tables: {e}"),
        };
        let tables: Vec<String> = listed.iter().map(|row| row.get(0)).collect();
        assert!(!tables.is_empty(), "{} holds no tables", self.member_id);
        let mut rows = Vec::new();
        for table in tables {
            let held = match client
                .query(
                    &format!("SELECT row_to_json(t)::text FROM \"{table}\" t"),
                    &[],
                )
                .await
            {
                Ok(held) => held,
                Err(e) => panic!("the table's rows: {e}"),
            };
            for row in held {
                rows.push(format!("{table}: {}", row.get::<_, String>(0)));
            }
        }
        rows
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(serving) = self.serving.take() {
            serving.handle.shutdown();
        }
    }
}

/// The network's pinned register members, one node each, each pushing
/// devices' phones through [`NodeSet::google`] and [`NodeSet::apple`] as the
/// fleet pushes them through Firebase and APNs.
pub struct NodeSet {
    pub nodes: Vec<Node>,
    /// Google's push endpoints every node's Android doorbells ring through:
    /// what Firebase took is read here.
    pub google: super::google_push::GooglePush,
    /// Apple's push endpoint every node's iPhone doorbells ring through: what
    /// APNs took is read here.
    pub apple: super::apple_push::ApplePush,
    ca: TestCa,
}

/// The process's rustls provider, installed as the node binary's `main`
/// installs it before its Postgres pool connects: nodes served in-process have
/// no `main`, so without this a test's nodes start only if some earlier test
/// in the process happened to install one.
fn tls_provider_installed() {
    use rustls::crypto::{ring, CryptoProvider};
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        if CryptoProvider::get_default().is_none() {
            if let Err(e) = CryptoProvider::install_default(ring::default_provider()) {
                // Refused only because another install won the race.
                assert!(
                    CryptoProvider::get_default().is_some(),
                    "no rustls provider is installed: {e:?}"
                );
            }
        }
    });
}

impl NodeSet {
    /// Start one node per pinned register member of the network. Panics if
    /// any node cannot start: a test on a partial set would be testing
    /// something else. Must run inside a Tokio runtime, which serves the
    /// nodes for as long as it runs.
    pub async fn start() -> Self {
        tls_provider_installed();
        let pinned = match dsm::economic::register::pinned_root_register_members(NETWORK) {
            Ok(pinned) => pinned,
            Err(e) => panic!("the beta network is pinned: {e}"),
        };
        let members: Vec<(String, [u8; 32])> = pinned
            .iter()
            .map(|(id, incarnation)| match String::from_utf8(id.to_vec()) {
                Ok(id) => (id, *incarnation),
                Err(e) => panic!("pinned member ids are UTF-8: {e}"),
            })
            .collect();

        // Phase 1: every node's database, holding its member's incarnation,
        // its pool within its share of the server, and its address. The set
        // names every member's endpoint, so every address must be bound
        // before any node is configured.
        let databases: Vec<String> = (0..members.len()).map(node_database).collect();
        let share = pool_share(&databases).await;
        let mut prepared = Vec::with_capacity(members.len());
        for ((member_id, pinned_incarnation), database) in members.iter().zip(&databases) {
            let pool = fresh_database(database, share).await;
            if let Err(e) = db::init_db(&pool).await {
                panic!("init node db: {e}");
            }
            restore_incarnation(&pool, pinned_incarnation).await;
            let incarnation = match db::register_incarnation(&pool).await {
                Ok(incarnation) => incarnation,
                Err(e) => panic!("incarnation: {e}"),
            };
            assert_eq!(
                &incarnation, pinned_incarnation,
                "node {member_id} serves the incarnation its database holds"
            );
            let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
                Ok(listener) => listener,
                Err(e) => panic!("bind: {e}"),
            };
            let address = match listener.local_addr() {
                Ok(address) => address,
                Err(e) => panic!("addr: {e}"),
            };
            prepared.push(Prepared {
                member_id: member_id.clone(),
                pool: Arc::new(pool),
                incarnation,
                listener,
                address,
            });
        }
        let endpoints: Vec<(String, String)> = prepared
            .iter()
            .map(|p| (p.member_id.clone(), endpoint_of(&p.address)))
            .collect();

        // The CA that issues every node's certificate here, named for each
        // member in turn: one operator running a whole set.
        let ca = TestCa::new();
        let ca_pem = match std::str::from_utf8(&ca.pem) {
            Ok(ca_pem) => ca_pem.to_string(),
            Err(e) => panic!("the CA is PEM: {e}"),
        };
        let set_mates: Vec<(String, String, Option<String>)> = endpoints
            .iter()
            .map(|(member, endpoint)| (member.clone(), endpoint.clone(), Some(ca_pem.clone())))
            .collect();

        // Phase 2: each node, with the set checked against its own register,
        // serving the binary's app and pushing through Google's endpoints and
        // Apple's.
        let google = super::google_push::GooglePush::start().await;
        let apple = super::apple_push::ApplePush::start().await;
        let mut nodes = Vec::with_capacity(prepared.len());
        for p in prepared {
            let endpoint = endpoint_of(&p.address);
            let own = match NodeStorageSet::new(members.clone(), &p.member_id, p.incarnation) {
                Ok(own) => own,
                Err(e) => panic!("set against own register: {e}"),
            };
            let set = match own.with_set_mates(&p.member_id, set_mates.clone()) {
                Ok(set) => set,
                Err(e) => panic!("set-mates: {e}"),
            };
            let fcm = match dsm_storage_node::push::FcmSender::new(google.config()) {
                Ok(sender) => sender,
                Err(e) => panic!("the node's FCM sender: {e}"),
            };
            let apns = match dsm_storage_node::push::ApnsSender::new(apple.config()) {
                Ok(sender) => sender,
                Err(e) => panic!("the node's APNs sender: {e}"),
            };
            let doorbells = dsm_storage_node::api::transport::doorbell::Doorbells::start(
                dsm_storage_node::push::Pusher {
                    fcm: Some(fcm),
                    apns: Some(apns),
                },
            );
            let state = match AppState::new(p.member_id.clone(), p.pool) {
                Ok(state) => Arc::new(state.with_storage_set(set).with_doorbells(doorbells)),
                Err(e) => panic!("app state: {e}"),
            };
            let requests = Arc::new(Mutex::new(Vec::new()));
            let rival = Arc::new(Mutex::new(None));
            let tls = ca.tls_for(&p.member_id).await;
            let serving = serve(
                p.listener,
                tls.clone(),
                state.clone(),
                requests.clone(),
                Arc::clone(&rival),
            );
            nodes.push(Node {
                member_id: p.member_id,
                endpoint,
                incarnation: p.incarnation,
                address: p.address,
                tls,
                state,
                serving: Some(serving),
                requests,
                rival,
            });
        }
        Self {
            nodes,
            google,
            apple,
            ca,
        }
    }

    /// The TLS a member serves, from this node set's CA: a certificate naming
    /// `member_id` and the loopback address. For a test that stands a member
    /// up at another address, as an operator moving its node would: a device
    /// that reaches it there knows it by this certificate, as it knows the
    /// node.
    pub async fn tls_for(&self, member_id: &str) -> axum_server::tls_rustls::RustlsConfig {
        self.ca.tls_for(member_id).await
    }

    /// The PEM of this node set's CA: what a device's env config names as each
    /// member's `ca_cert` to reach these nodes, as the bundled config names the
    /// fleet's.
    pub fn ca_pem(&self) -> &[u8] {
        &self.ca.pem
    }

    /// Every node as `(member id, endpoint, register incarnation)`, in pin
    /// order: what a device's environment config states about its fleet.
    pub fn members(&self) -> Vec<(String, String, [u8; 32])> {
        self.nodes
            .iter()
            .map(|n| (n.member_id.clone(), n.endpoint.clone(), n.incarnation))
            .collect()
    }

    pub fn endpoints(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.endpoint.clone()).collect()
    }

    /// Arm `rival` at `member_id`: the next cell put naming the rival's cell
    /// that the member is handed is taken only after the rival's own put.
    pub fn race_next_put(&self, member_id: &str, rival: RivalPut) {
        let node = self.node(member_id);
        match node.rival.lock() {
            Ok(mut armed) => *armed = Some(rival),
            Err(e) => panic!("rival put: {e}"),
        }
    }

    /// Whether a rival put is still armed at `member_id`: it is not once its
    /// put was made.
    pub fn rival_armed(&self, member_id: &str) -> bool {
        match self.node(member_id).rival.lock() {
            Ok(armed) => armed.is_some(),
            Err(e) => panic!("rival put: {e}"),
        }
    }

    /// Stop serving on each named member: its listener closes and its
    /// connections are shut. Returns once every one has stopped.
    pub async fn take_down(&mut self, member_ids: &[String]) {
        for member_id in member_ids {
            let node = self.node_mut(member_id);
            let serving = node
                .serving
                .take()
                .unwrap_or_else(|| panic!("node {member_id} is already down"));
            serving.handle.shutdown();
            if let Err(e) = serving.task.await {
                panic!("node task: {e}");
            }
        }
    }

    /// Restart each named member: the same node on the same database and
    /// address. What its process kept of its closed cycles went with it.
    pub async fn bring_up(&mut self, member_ids: &[String]) {
        for member_id in member_ids {
            let node = self.node_mut(member_id);
            assert!(node.serving.is_none(), "node {member_id} is already up");
            let listener = match tokio::net::TcpListener::bind(node.address).await {
                Ok(listener) => listener,
                Err(e) => panic!("rebind node address: {e}"),
            };
            let mut restarted = AppState::clone(&node.state);
            restarted.committed = Arc::new(db::CommittedCells::default());
            node.state = Arc::new(restarted);
            node.serving = Some(serve(
                listener,
                node.tls.clone(),
                node.state.clone(),
                node.requests.clone(),
                node.rival.clone(),
            ));
        }
    }

    /// Fail each named member's spool: its spool table is gone from its
    /// database, so every b0x submit to it and read from it fails while its
    /// cells still serve — a node whose spool storage failed.
    pub async fn fail_spools(&self, member_ids: &[String]) {
        for member_id in member_ids {
            self.spool_ddl(
                member_id,
                "ALTER TABLE inbox_spool RENAME TO inbox_spool_failed",
            )
            .await;
        }
    }

    /// Restore each named member's spool, with everything it held.
    pub async fn restore_spools(&self, member_ids: &[String]) {
        for member_id in member_ids {
            self.spool_ddl(
                member_id,
                "ALTER TABLE inbox_spool_failed RENAME TO inbox_spool",
            )
            .await;
        }
    }

    /// Refuse every new entry at each named member's spool while it still
    /// serves what it holds: a sender's preflight reads its inboxes, and its
    /// delivery fails.
    pub async fn refuse_spool_writes(&self, member_ids: &[String]) {
        self.refuse_inserts(member_ids, "inbox_spool").await;
    }

    /// Take new entries again at each named member's spool.
    pub async fn take_spool_writes(&self, member_ids: &[String]) {
        self.take_inserts(member_ids, "inbox_spool").await;
    }

    /// Refuse every new cell entry at each named member while it still serves
    /// what it holds: a payment's preflight reads its inboxes, and its
    /// register position cannot be written, so its admission is held.
    pub async fn refuse_all_cell_writes(&self, member_ids: &[String]) {
        self.refuse_inserts(member_ids, "cells").await;
    }

    /// Take new cell entries again at each named member.
    pub async fn take_all_cell_writes(&self, member_ids: &[String]) {
        self.take_inserts(member_ids, "cells").await;
    }

    async fn refuse_inserts(&self, member_ids: &[String], table: &str) {
        for member_id in member_ids {
            self.ddl(
                member_id,
                &format!(
                    "CREATE FUNCTION refuse_{table}() RETURNS trigger LANGUAGE plpgsql AS \
                     $$ BEGIN RAISE EXCEPTION 'writes refused'; END $$; \
                     CREATE TRIGGER refuse_{table} BEFORE INSERT ON {table} \
                     FOR EACH ROW EXECUTE FUNCTION refuse_{table}()"
                ),
            )
            .await;
        }
    }

    async fn take_inserts(&self, member_ids: &[String], table: &str) {
        for member_id in member_ids {
            self.ddl(
                member_id,
                &format!("DROP TRIGGER refuse_{table} ON {table}; DROP FUNCTION refuse_{table}()"),
            )
            .await;
        }
    }

    async fn spool_ddl(&self, member_id: &str, statement: &str) {
        self.ddl(member_id, statement).await;
    }

    /// List `addr` under `locator` in member `member_id`'s index of
    /// `namespace`, whether or not it holds the object: a hostile member's
    /// index, written into its store past the append the node refuses for an
    /// address it holds no object at (storage spec §7).
    pub async fn list_unheld(
        &self,
        member_id: &str,
        namespace: &[u8],
        locator: &[u8; 32],
        addr: &[u8; 32],
    ) {
        let mut scoped = namespace.to_vec();
        scoped.push(0);
        scoped.extend_from_slice(locator);
        if let Err(e) = db::append_index(&self.node(member_id).state.db_pool, &scoped, addr).await {
            panic!("the hostile member's listing: {e}");
        }
    }

    /// Refuse every write of `keys` at member `member_id`: the member's store
    /// raises on the insert, so the put fails whole (§6) and the member
    /// answers an error — a member whose storage failed the write. Every
    /// read, and every other write, serves as before.
    pub async fn refuse_cell_writes(&self, member_id: &str, keys: &[[u8; 32]]) {
        self.ddl(
            member_id,
            "CREATE TABLE IF NOT EXISTS refused_cell_key (cell_key BYTEA PRIMARY KEY);
             CREATE OR REPLACE FUNCTION refuse_cell_write() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF EXISTS (SELECT 1 FROM refused_cell_key WHERE cell_key = NEW.cell_key) THEN
                     RAISE EXCEPTION 'the store refused the write';
                 END IF;
                 RETURN NEW;
             END $$;
             DROP TRIGGER IF EXISTS refuse_cell_write ON cells;
             CREATE TRIGGER refuse_cell_write BEFORE INSERT ON cells
                 FOR EACH ROW EXECUTE FUNCTION refuse_cell_write();",
        )
        .await;
        let client = match self.node(member_id).state.db_pool.get().await {
            Ok(client) => client,
            Err(e) => panic!("node db connection: {e}"),
        };
        for key in keys {
            client
                .execute(
                    "INSERT INTO refused_cell_key (cell_key) VALUES ($1) ON CONFLICT DO NOTHING",
                    &[&key.to_vec()],
                )
                .await
                .unwrap_or_else(|e| panic!("{member_id}: refuse a cell key: {e}"));
        }
    }

    /// Member `member_id` stores `value` at `(namespace, key)` straight in
    /// its store, past the check every honest member makes on a put
    /// (`dsm::owned_cell::admit_cell_write`): what a hostile or broken member
    /// holds. Readers must still count it as nothing it is not.
    pub async fn plant_cell(
        &self,
        member_id: &str,
        namespace: &[u8],
        key: &[u8; 32],
        value: &[u8],
    ) {
        // A hostile member runs no check of its own as it appends.
        let keeps_anything = |_: &[u8], _: &[u8; 32], _: Option<&[u8]>, _: &[u8]| Ok(());
        if let Err(e) = db::put_cell(
            self.node(member_id).pool(),
            namespace,
            key,
            value,
            &keeps_anything,
        )
        .await
        {
            panic!("{member_id}: plant a cell value: {e}");
        }
    }

    /// Every member loses every entry of the cell `key`: what a set whose
    /// stores all lost the cell holds. Nothing else is touched.
    pub async fn erase_cell(&self, key: &[u8; 32]) {
        for node in &self.nodes {
            let client = match node.state.db_pool.get().await {
                Ok(client) => client,
                Err(e) => panic!("node db connection: {e}"),
            };
            if let Err(e) = client
                .execute("DELETE FROM cells WHERE cell_key = $1", &[&key.to_vec()])
                .await
            {
                panic!("{}: erase a cell: {e}", node.member_id);
            }
        }
    }

    /// Refuse every immutable object write at each named member: its store
    /// raises on the insert and the member answers an error — a member whose
    /// object storage failed. Every read, and every cell write, serves as
    /// before.
    pub async fn refuse_object_writes(&self, member_ids: &[String]) {
        for member_id in member_ids {
            self.ddl(
                member_id,
                "CREATE OR REPLACE FUNCTION refuse_object_write() RETURNS trigger \
                 LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the store refused the write'; END $$;
                 DROP TRIGGER IF EXISTS refuse_object_write ON immutable_objects;
                 CREATE TRIGGER refuse_object_write BEFORE INSERT ON immutable_objects
                     FOR EACH ROW EXECUTE FUNCTION refuse_object_write();",
            )
            .await;
        }
    }

    /// The named member's object store refuses its next object write and
    /// takes every one after it. The count is a sequence, which a refused
    /// write's rollback does not undo.
    pub async fn refuse_next_object_write(&self, member_id: &str) {
        self.ddl(
            member_id,
            "DROP SEQUENCE IF EXISTS object_writes_seen;
             CREATE SEQUENCE object_writes_seen;
             CREATE OR REPLACE FUNCTION refuse_object_write() RETURNS trigger \
             LANGUAGE plpgsql AS $$ BEGIN \
               IF nextval('object_writes_seen') = 1 THEN \
                 RAISE EXCEPTION 'the store refused the write'; \
               END IF; \
               RETURN NEW; \
             END $$;
             DROP TRIGGER IF EXISTS refuse_object_write ON immutable_objects;
             CREATE TRIGGER refuse_object_write BEFORE INSERT ON immutable_objects
                 FOR EACH ROW EXECUTE FUNCTION refuse_object_write();",
        )
        .await;
    }

    /// Each named member loses the immutable object whose payload is
    /// `payload`, after it answered that it took it: what a member that
    /// answered untruly, or dropped the object later, serves from then on.
    pub async fn lose_object(&self, member_ids: &[String], payload: &[u8]) {
        let hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
        for member_id in member_ids {
            self.ddl(
                member_id,
                &format!("DELETE FROM immutable_objects WHERE payload = decode('{hex}', 'hex')"),
            )
            .await;
        }
    }

    /// Each named member's object store takes writes again.
    pub async fn accept_object_writes(&self, member_ids: &[String]) {
        for member_id in member_ids {
            self.ddl(
                member_id,
                "DROP TRIGGER IF EXISTS refuse_object_write ON immutable_objects",
            )
            .await;
        }
    }

    /// The member's store takes every write again.
    pub async fn accept_cell_writes(&self, member_id: &str) {
        self.ddl(
            member_id,
            "DROP TRIGGER IF EXISTS refuse_cell_write ON cells;
             DROP TABLE IF EXISTS refused_cell_key",
        )
        .await;
    }

    async fn ddl(&self, member_id: &str, statement: &str) {
        let client = match self.node(member_id).state.db_pool.get().await {
            Ok(client) => client,
            Err(e) => panic!("node db connection: {e}"),
        };
        client
            .batch_execute(statement)
            .await
            .unwrap_or_else(|e| panic!("{member_id}: {statement}: {e}"));
    }

    fn node(&self, member_id: &str) -> &Node {
        self.nodes
            .iter()
            .find(|n| n.member_id == member_id)
            .unwrap_or_else(|| panic!("no node for member {member_id}"))
    }

    fn node_mut(&mut self, member_id: &str) -> &mut Node {
        self.nodes
            .iter_mut()
            .find(|n| n.member_id == member_id)
            .unwrap_or_else(|| panic!("no node for member {member_id}"))
    }
}

/// A node between its database and its app.
struct Prepared {
    member_id: String,
    pool: Arc<db::DBPool>,
    incarnation: [u8; 32],
    listener: tokio::net::TcpListener,
    address: SocketAddr,
}

fn endpoint_of(address: &SocketAddr) -> String {
    format!("https://{address}")
}
