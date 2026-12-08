// SPDX-License-Identifier: Apache-2.0
//! Shared helpers for storage-node integration tests.
//!
//! Cargo treats `tests/common/` specially: files inside it are NOT compiled
//! as standalone integration test binaries, so we can safely keep helpers
//! here without spawning a phantom test target.

#![allow(dead_code)]

pub mod apple_push;
pub mod google_push;

/// What the node suites make Apple do beyond taking pushes.
impl apple_push::ApplePush {
    /// From now on the app is gone from `device` (hex, as Apple's path names
    /// it): Apple answers `410`.
    pub fn uninstall(&self, device: &str) {
        google_push::held(&self.taken.gone).insert(device.to_string());
    }
}

/// What the node suites make Google do beyond taking pushes.
impl google_push::GooglePush {
    /// The tokens of every push taken, in order.
    pub fn pushed_tokens(&self) -> Vec<String> {
        self.pushes().into_iter().map(|p| p.push_token).collect()
    }

    /// Certificates exchanged for a federated token so far.
    pub fn exchanges(&self) -> u32 {
        *google_push::held(&self.seen.exchanges)
    }

    /// From now on Firebase refuses the access token it last handed out, as
    /// it refuses one that has expired.
    pub fn expire_access(&self) {
        if let Some(access) = google_push::held(&self.seen.access).last().cloned() {
            google_push::held(&self.seen.refused).insert(access);
        }
    }

    /// From now on `push_token` is no app's: Firebase answers `404`.
    pub fn uninstall(&self, push_token: &str) {
        google_push::held(&self.seen.gone).insert(push_token.to_string());
    }
}

pub fn ok_or_panic<T, E: std::fmt::Debug>(result: Result<T, E>, context: &str) -> T {
    match result {
        Ok(value) => value,
        Err(err) => panic!("{context}: {err:?}"),
    }
}

pub fn some_or_panic<T>(value: Option<T>, context: &str) -> T {
    match value {
        Some(value) => value,
        None => panic!("{context}"),
    }
}

/// A fresh, empty store for one node of one test: a Postgres database of its
/// own on the server `DSM_TEST_DATABASE_URL` names, dropped and recreated so a
/// rerun starts empty. `name` must be unique per node per test (letters,
/// digits, `_`).
pub async fn fresh_store(name: &str) -> std::sync::Arc<dsm_storage_node::db::DBPool> {
    let server = std::env::var("DSM_TEST_DATABASE_URL").unwrap_or_else(|_| {
        panic!(
            "DSM_TEST_DATABASE_URL must name a Postgres server: these suites run on the \
             shipped backend, and skipping them would report a board that never executed it"
        )
    });
    let database = format!("dsm_test_{name}");
    let admin = ok_or_panic(
        dsm_storage_node::db::create_pool(&server, dsm_storage_node::db::POOL_MAX_SIZE),
        "admin pool",
    );
    let client = ok_or_panic(admin.get().await, "admin connection");
    ok_or_panic(
        client
            .batch_execute(&format!("DROP DATABASE IF EXISTS {database}"))
            .await,
        "drop the test database",
    );
    ok_or_panic(
        client
            .batch_execute(&format!("CREATE DATABASE {database}"))
            .await,
        "create the test database",
    );
    drop(client);
    let url = with_database(&server, &database);
    let pool = std::sync::Arc::new(ok_or_panic(
        dsm_storage_node::db::create_pool(&url, dsm_storage_node::db::POOL_MAX_SIZE),
        "pool",
    ));
    ok_or_panic(dsm_storage_node::db::init_db(&pool).await, "init db");
    pool
}

/// The store `fresh_store(name)` made, opened again as a restarting node
/// opens its store: a new pool on the same database, then `init_db`.
pub async fn reopened_store(name: &str) -> std::sync::Arc<dsm_storage_node::db::DBPool> {
    let server = ok_or_panic(
        std::env::var("DSM_TEST_DATABASE_URL"),
        "DSM_TEST_DATABASE_URL must name a Postgres server",
    );
    let url = with_database(&server, &format!("dsm_test_{name}"));
    let pool = std::sync::Arc::new(ok_or_panic(
        dsm_storage_node::db::create_pool(&url, dsm_storage_node::db::POOL_MAX_SIZE),
        "pool",
    ));
    ok_or_panic(dsm_storage_node::db::init_db(&pool).await, "init db");
    pool
}

/// `url` with its database path replaced by `database`.
fn with_database(url: &str, database: &str) -> String {
    let (head, query) = match url.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (url, None),
    };
    let slash = some_or_panic(head.rfind('/'), "the database URL names no database");
    match query {
        Some(query) => format!("{}/{database}?{query}", &head[..slash]),
        None => format!("{}/{database}", &head[..slash]),
    }
}

/// The CA every test node is served under, made once per test binary: its
/// certificate, and one certificate it issued for the loopback address with
/// that certificate's key, as an operator's CA issues its node a certificate
/// naming its IP.
struct TestCa {
    ca_pem: String,
    node_cert_pem: String,
    node_key_pem: String,
}

fn test_ca() -> &'static TestCa {
    static CA: std::sync::OnceLock<TestCa> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let ca_key = ok_or_panic(rcgen::KeyPair::generate(), "the CA's key");
        let mut ca_params = ok_or_panic(
            rcgen::CertificateParams::new(Vec::<String>::new()),
            "the CA's parameters",
        );
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "DSM-Storage-CA (node tests)");
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_pem = ok_or_panic(ca_params.self_signed(&ca_key), "the CA's certificate").pem();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let node_key = ok_or_panic(rcgen::KeyPair::generate(), "the node's key");
        let node_params = ok_or_panic(
            rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]),
            "the node's parameters",
        );
        let node_cert = ok_or_panic(
            node_params.signed_by(&node_key, &issuer),
            "the node's certificate",
        );
        TestCa {
            ca_pem,
            node_cert_pem: node_cert.pem(),
            node_key_pem: node_key.serialize_pem(),
        }
    })
}

/// The CA certificate every test node's certificate chains to, as a node's
/// configuration names each set-mate's.
pub fn node_ca_pem() -> String {
    test_ca().ca_pem.clone()
}

/// A CA certificate that issued none of the test nodes' certificates: another
/// member's, as a node's configuration could name it by mistake or be pointed
/// at by a member standing in for another.
pub fn another_members_ca_pem() -> String {
    ok_or_panic(
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]),
        "another member's CA",
    )
    .cert
    .pem()
}

/// The process's TLS provider, as the node binary installs it before it
/// serves (`main.rs`): the TLS server takes the process default.
fn install_tls_provider() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        match rustls::crypto::ring::default_provider().install_default() {
            Ok(()) => {}
            // Refused only because a provider is installed already, which is
            // all a server here needs.
            Err(installed_first) => assert!(
                rustls::crypto::CryptoProvider::get_default().is_some(),
                "no TLS provider installed: {installed_first:?}"
            ),
        }
    });
}

/// The TLS a test node serves: the certificate the test CA issued for the
/// loopback address.
pub async fn node_tls() -> axum_server::tls_rustls::RustlsConfig {
    install_tls_provider();
    let ca = test_ca();
    ok_or_panic(
        axum_server::tls_rustls::RustlsConfig::from_pem(
            ca.node_cert_pem.clone().into_bytes(),
            ca.node_key_pem.clone().into_bytes(),
        )
        .await,
        "the node's TLS",
    )
}

/// A loopback listener and the `https://` endpoint a set-mate's
/// configuration names for it.
pub async fn tls_listener() -> (tokio::net::TcpListener, String) {
    let listener = ok_or_panic(
        tokio::net::TcpListener::bind("127.0.0.1:0").await,
        "bind a listener",
    );
    let address = ok_or_panic(listener.local_addr(), "the listener's address");
    (listener, format!("https://{address}"))
}

/// Serve `app` on `listener` over the test node TLS, as a node serves its
/// set-mates, until the test ends.
pub async fn serve_tls(listener: tokio::net::TcpListener, app: axum::Router) {
    let tls = node_tls().await;
    let listener = ok_or_panic(listener.into_std(), "the listener");
    let server = ok_or_panic(axum_server::from_tcp_rustls(listener, tls), "a TLS server");
    tokio::spawn(async move {
        if let Err(e) = server.serve(app.into_make_service()).await {
            panic!("serve over TLS: {e}");
        }
    });
}

/// A Tokio runtime for a test that drives the served app. `#[tokio::test]`
/// builds its runtime with `expect`, which this crate's lints refuse.
pub fn runtime() -> tokio::runtime::Runtime {
    ok_or_panic(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build(),
        "a Tokio runtime",
    )
}

/// The member the binary serves on `pool`, as member id `id`.
pub fn member(id: &str, pool: std::sync::Arc<dsm_storage_node::db::DBPool>) -> axum::Router {
    let state = std::sync::Arc::new(ok_or_panic(
        dsm_storage_node::AppState::new(id.to_string(), pool),
        "app state",
    ));
    served(state)
}

/// `app`'s answer to `method uri` with `headers` and `body`: its status and
/// its body.
pub async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (axum::http::StatusCode, Vec<u8>) {
    use tower::ServiceExt;
    let mut req = axum::http::Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let req = ok_or_panic(req.body(axum::body::Body::from(body)), "request");
    let resp = ok_or_panic(app.clone().oneshot(req).await, "the router answers");
    let status = resp.status();
    let bytes = ok_or_panic(
        axum::body::to_bytes(resp.into_body(), usize::MAX).await,
        "body",
    );
    (status, bytes.to_vec())
}

/// The app the binary serves for `state`, with the deployed fleet's limits.
pub fn served(state: std::sync::Arc<dsm_storage_node::AppState>) -> axum::Router {
    dsm_storage_node::build_app(
        state,
        dsm_storage_node::AppLimits {
            body_limit_bytes: 2_097_152,
            concurrency_limit: 256,
            request_timeout: std::time::Duration::from_secs(60),
            wait_bound: dsm_storage_node::api::transport::b0x::MAX_WAIT,
        },
    )
}

/// The key these tests write under: each test address is its route bound to
/// this key (DSM Amendments A34, A37).
pub fn write_key() -> &'static dsm::crypto::sphincs::SphincsKeyPair {
    static KEY: std::sync::OnceLock<dsm::crypto::sphincs::SphincsKeyPair> =
        std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        ok_or_panic(
            dsm::crypto::sphincs::generate_keypair(dsm::crypto::sphincs::SphincsVariant::SPX256f),
            "a test write key",
        )
    })
}

/// The route each address [`locked_spool`] made was derived from.
fn routes() -> std::sync::MutexGuard<'static, std::collections::HashMap<String, [u8; 32]>> {
    static ROUTES: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, [u8; 32]>>,
    > = std::sync::OnceLock::new();
    ok_or_panic(
        ROUTES.get_or_init(Default::default).lock(),
        "the test routes",
    )
}

/// The locked inbox address of the route `[byte; 32]` under [`write_key`]:
/// an address a write under that key can prove (DSM Amendment A34).
pub fn locked_spool(byte: u8) -> String {
    let route = [byte; 32];
    let address = dsm::crypto::spool_address::locked_inbox_address(&route, &write_key().public_key);
    routes().insert(address.clone(), route);
    address
}

/// `envelope` as a write to `key`, an address [`locked_spool`] made, under
/// [`write_key`], with a fresh message id: the request body and the
/// `x-dsm-message-id` value.
pub fn signed_write(key: &str, envelope: &[u8]) -> (Vec<u8>, String) {
    let route = *some_or_panic(routes().get(key), "an address locked_spool made");
    let bytes = some_or_panic(
        dsm::utils::text_id::decode_base32_crockford(key),
        "a test spool key decodes",
    );
    let address: [u8; 32] = ok_or_panic(<[u8; 32]>::try_from(bytes.as_slice()), "32 bytes");
    let message_id: [u8; 16] = rand::random();
    let body = ok_or_panic(
        dsm::core::relationship_write_grant::self_granted_spool_write(
            write_key(),
            &[0x5A; 32],
            &route,
            &address,
            &message_id,
            envelope,
        ),
        "a signed write",
    );
    (
        body,
        dsm::utils::text_id::encode_base32_crockford(&message_id),
    )
}
