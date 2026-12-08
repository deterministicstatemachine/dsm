// SPDX-License-Identifier: MIT OR Apache-2.0
//! ByteCommits on the served assembly (storage spec §14): a node's own chain,
//! proofs that it commits a cell's entries, and a mirror filled only by
//! fetching from the set-mate itself — two real nodes over real HTTPS, each
//! serving a certificate from its CA and pinned to the other's.

#![allow(clippy::disallowed_methods)]

mod common;

use std::sync::Arc;

use axum::{body::Body, http::Request, http::StatusCode, Router};
use dsm::storage_cell::{ArrivalRecord, ByteCommit, CellCommitProof};
use dsm::utils::text_id;
use dsm_storage_node::{db, AppState, NodeStorageSet};
use prost::Message;
use tower::ServiceExt;

/// The append check a member runs (`dsm::owned_cell::admit_cell_append`).
fn admit(ns: &[u8], key: &[u8; 32], last: Option<&[u8]>, value: &[u8]) -> Result<(), String> {
    dsm::owned_cell::admit_cell_append(ns, key, last, value).map_err(|why| why.to_string())
}

const NS: &str = "DSM/bytecommit-contract";

/// A node over `pool`, a member of `set`, knowing its set-mates only at the
/// `endpoints` its own configuration names.
fn node_state_on(
    pool: Arc<db::DBPool>,
    id: &str,
    set: &[&str],
    endpoints: &[(&str, &str)],
    ca_pem: &str,
) -> Arc<AppState> {
    let state = AppState::new(id.to_string(), pool).expect("app state");
    let members: Vec<(String, [u8; 32])> = set.iter().map(|m| (m.to_string(), [7u8; 32])).collect();
    let configured = endpoints
        .iter()
        .map(|(m, e)| (m.to_string(), e.to_string(), Some(ca_pem.to_string())))
        .collect();
    let set = NodeStorageSet::new(members, id, [7u8; 32])
        .expect("set")
        .with_set_mates(id, configured)
        .expect("set-mates");
    Arc::new(state.with_storage_set(set))
}

/// A node over a fresh store of its own, named `store`.
async fn node_state(
    store: &str,
    id: &str,
    set: &[&str],
    endpoints: &[(&str, &str)],
) -> Arc<AppState> {
    node_state_on(
        common::fresh_store(store).await,
        id,
        set,
        endpoints,
        &common::node_ca_pem(),
    )
}

/// A loopback listener and the `https://` endpoint a set-mate's
/// configuration names for it.
async fn listener() -> (tokio::net::TcpListener, String) {
    common::tls_listener().await
}

/// What the node answers when asked to sync its mirror.
async fn sync(app: &Router) -> StatusCode {
    let req = Request::post("/api/v2/bytecommit/mirror/sync")
        .body(Body::empty())
        .unwrap();
    let (s, body) = call(app, req).await;
    assert!(body.is_empty(), "a mirror sync answers with a status alone");
    s
}

async fn mirrored(app: &Router, member: &[u8], cycle: u64) -> Vec<ByteCommit> {
    let member = text_id::encode_base32_crockford(member);
    let req = Request::get(format!("/api/v2/bytecommit/mirror/{member}/{cycle}"))
        .body(Body::empty())
        .unwrap();
    let (s, body) = call(app, req).await;
    assert_eq!(s, StatusCode::OK);
    dsm::types::proto::ByteCommitsV4::decode(body.as_slice())
        .unwrap()
        .commits
        .iter()
        .map(|p| ByteCommit::from_proto(p).unwrap())
        .collect()
}

fn app(state: Arc<AppState>) -> Router {
    common::served(state)
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body")
        .to_vec();
    (status, body)
}

async fn put(app: &Router, key: [u8; 32], v: &[u8]) -> ArrivalRecord {
    let req = Request::post(format!(
        "/api/v2/cell/{}",
        text_id::encode_base32_crockford(&key)
    ))
    .header("x-namespace", NS)
    .body(Body::from(v.to_vec()))
    .expect("request");
    let (s, b) = call(app, req).await;
    assert_eq!(s, StatusCode::OK);
    ArrivalRecord::from_proto(&dsm::types::proto::ArrivalRecordV1::decode(b.as_slice()).unwrap())
        .unwrap()
}

async fn values(app: &Router, key: [u8; 32]) -> Vec<Vec<u8>> {
    let req = Request::get(format!(
        "/api/v2/cell/{}",
        text_id::encode_base32_crockford(&key)
    ))
    .header("x-namespace", NS)
    .body(Body::empty())
    .expect("request");
    let (_, b) = call(app, req).await;
    dsm::types::proto::CellValuesV1::decode(b.as_slice())
        .unwrap()
        .values
}

async fn close(app: &Router) -> Option<ByteCommit> {
    let (s, b) = call(
        app,
        Request::post("/api/v2/bytecommit/close")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    match s {
        StatusCode::NO_CONTENT => None,
        StatusCode::OK => {
            ByteCommit::from_proto(&dsm::types::proto::ByteCommitV4::decode(b.as_slice()).unwrap())
        }
        other => panic!("close answered {other}"),
    }
}

async fn proof(app: &Router, key: [u8; 32], cycle: u64) -> Option<CellCommitProof> {
    let req = Request::get(format!(
        "/api/v2/bytecommit/proof/{}",
        text_id::encode_base32_crockford(&key)
    ))
    .header("x-namespace", NS)
    .header("x-cycle", cycle.to_string())
    .body(Body::empty())
    .unwrap();
    let (s, b) = call(app, req).await;
    if s == StatusCode::NOT_FOUND {
        return None;
    }
    assert_eq!(s, StatusCode::OK);
    CellCommitProof::from_proto(
        &dsm::types::proto::CellCommitProofV1::decode(b.as_slice()).unwrap(),
    )
}

/// A quiet node emits nothing; a cycle closes only over new entries; each
/// ByteCommit links to the one before; a record verifies against the first
/// ByteCommit that covers it, and not against one that closed before it.
#[tokio::test]
async fn cycles_close_over_new_entries_and_commit_their_records() {
    let a = app(node_state("bc_close_a", "dsm-node-a", &["dsm-node-a"], &[]).await);
    assert_eq!(close(&a).await, None, "nothing held, nothing to commit");

    let key = [0x11; 32];
    let r1 = put(&a, key, b"first").await;
    let c1 = close(&a).await.expect("cycle 1");
    assert_eq!((c1.cycle_index, c1.parent_digest), (1, [0u8; 32]));
    assert_eq!(c1.member_id, b"dsm-node-a");
    assert_eq!(
        close(&a).await,
        Some(c1.clone()),
        "no new entry, no new cycle"
    );

    let r2 = put(&a, key, b"second").await;
    let c2 = close(&a).await.expect("cycle 2");
    assert!(c2.follows(&c1), "cycle 2 links to cycle 1");

    let held = values(&a, key).await;
    let held = dsm::storage_cell::replay(NS.as_bytes(), &key, &held);
    let p1 = proof(&a, key, 1).await.expect("proof at cycle 1");
    let p2 = proof(&a, key, 2).await.expect("proof at cycle 2");
    assert!(dsm::storage_cell::record_is_committed(&r1, &held, &c1, &p1));
    assert!(
        !dsm::storage_cell::record_is_committed(&r2, &held, &c1, &p1),
        "r2 arrived after cycle 1 closed"
    );
    assert!(dsm::storage_cell::record_is_committed(&r1, &held, &c2, &p2));
    assert!(dsm::storage_cell::record_is_committed(&r2, &held, &c2, &p2));
    assert!(
        proof(&a, [0x12; 32], 2).await.is_none(),
        "a cell with nothing committed has no proof"
    );
    assert!(
        proof(&a, key, 3).await.is_none(),
        "a cycle that never closed has no proof"
    );
}

/// The old open publish path is gone: nobody can post a ByteCommit to a node.
#[tokio::test]
async fn there_is_no_path_to_post_a_bytecommit() {
    let a = app(node_state("bc_nopost_a", "dsm-node-a", &["dsm-node-a"], &[]).await);
    let (s, _) = call(
        &a,
        Request::post("/api/v2/bytecommit/publish")
            .body(Body::from(vec![1u8, 2, 3]))
            .unwrap(),
    )
    .await;
    assert!(
        s == StatusCode::NOT_FOUND || s == StatusCode::METHOD_NOT_ALLOWED,
        "got {s}"
    );
}

/// Two real nodes over HTTP. B mirrors A only by fetching from A at the
/// endpoint B's own configuration names for A; the mirrored ByteCommit is
/// byte-for-byte A's, and a verifier can check A's record using B's mirror
/// and A's proof.
#[tokio::test]
async fn a_set_mate_mirrors_by_fetching_from_the_member_itself() {
    let ((la, ua), (lb, ub)) = (listener().await, listener().await);
    let set = ["dsm-node-a", "dsm-node-b"];
    let sa = node_state("bc_mirror_a", "dsm-node-a", &set, &[("dsm-node-b", &ub)]).await;
    let sb = node_state("bc_mirror_b", "dsm-node-b", &set, &[("dsm-node-a", &ua)]).await;
    let (a, b) = (app(sa), app(sb));
    common::serve_tls(la, a.clone()).await;
    common::serve_tls(lb, b.clone()).await;

    let key = [0x21; 32];
    let rec = put(&a, key, b"at a").await;
    let c1 = close(&a).await.expect("A closes cycle 1");

    assert_eq!(
        sync(&b).await,
        StatusCode::NO_CONTENT,
        "every set-mate answered"
    );
    let held_by_b = mirrored(&b, b"dsm-node-a", 1).await;
    assert_eq!(
        held_by_b,
        vec![c1.clone()],
        "B holds exactly A's ByteCommit"
    );

    // The verifier's check: A's record, A's values, B's mirror of A, A's proof.
    let held = values(&a, key).await;
    let held = dsm::storage_cell::replay(NS.as_bytes(), &key, &held);
    let p = proof(&a, key, 1).await.unwrap();
    assert!(dsm::storage_cell::record_is_committed(
        &rec,
        &held,
        &held_by_b[0],
        &p
    ));

    // A second sync with nothing new keeps what is mirrored.
    assert_eq!(sync(&b).await, StatusCode::NO_CONTENT);
    assert_eq!(mirrored(&b, b"dsm-node-a", 1).await, vec![c1]);
}

/// A node answering at the endpoint B's configuration names for set-mate A,
/// but which is not A, fills no mirror: neither under A's id nor its own.
#[tokio::test]
async fn an_impostor_at_a_set_mates_endpoint_is_not_mirrored() {
    let ((lc, uc), lb) = (listener().await, listener().await.0);
    let sc = node_state("bc_impostor_c", "dsm-node-c", &["dsm-node-c"], &[]).await;
    let sb = node_state(
        "bc_impostor_b",
        "dsm-node-b",
        &["dsm-node-a", "dsm-node-b"],
        &[("dsm-node-a", &uc)],
    )
    .await;
    let (c, b) = (app(sc), app(sb));
    common::serve_tls(lc, c.clone()).await;
    common::serve_tls(lb, b.clone()).await;

    put(&c, [0x31; 32], b"at c").await;
    close(&c).await.expect("C closes cycle 1");

    assert_eq!(
        sync(&b).await,
        StatusCode::BAD_GATEWAY,
        "a set-mate that is not who the configuration names fails the sync"
    );
    assert!(mirrored(&b, b"dsm-node-a", 1).await.is_empty());
    assert!(mirrored(&b, b"dsm-node-c", 1).await.is_empty());
}

/// A member that later serves a different ByteCommit for a cycle already
/// mirrored (a rewritten history) shows as two ByteCommits at that cycle.
#[tokio::test]
async fn a_rewritten_cycle_is_kept_beside_the_first() {
    let ((la, ua), (la2, ua2)) = (listener().await, listener().await);
    let set = ["dsm-node-a", "dsm-node-b"];
    // A, and a rebuilt A: two stores answering as dsm-node-a.
    let a = app(node_state("bc_rewrite_a", "dsm-node-a", &["dsm-node-a"], &[]).await);
    let a2 = app(node_state("bc_rewrite_a2", "dsm-node-a", &["dsm-node-a"], &[]).await);
    common::serve_tls(la, a.clone()).await;
    common::serve_tls(la2, a2.clone()).await;
    // B, then B again over the same store with its configuration pointing at
    // the rebuilt A.
    let b_db = common::fresh_store("bc_rewrite_b").await;
    let b = app(node_state_on(
        b_db.clone(),
        "dsm-node-b",
        &set,
        &[("dsm-node-a", &ua)],
        &common::node_ca_pem(),
    ));
    let b2 = app(node_state_on(
        b_db,
        "dsm-node-b",
        &set,
        &[("dsm-node-a", &ua2)],
        &common::node_ca_pem(),
    ));

    let key = [0x41; 32];
    put(&a, key, b"original").await;
    let c1 = close(&a).await.expect("A closes cycle 1");
    put(&a2, key, b"rewritten").await;
    let c1_rewritten = close(&a2).await.expect("rebuilt A closes cycle 1");
    assert_ne!(c1, c1_rewritten);

    assert_eq!(sync(&b).await, StatusCode::NO_CONTENT);
    assert_eq!(sync(&b2).await, StatusCode::NO_CONTENT);
    let held = mirrored(&b, b"dsm-node-a", 1).await;
    assert_eq!(held.len(), 2, "both ByteCommits for cycle 1 are kept");
    assert!(held.contains(&c1) && held.contains(&c1_rewritten));
}

/// A node in no storage set has no set-mate to mirror: a sync is refused,
/// never answered as though it found nothing new.
#[tokio::test]
async fn a_node_in_no_set_refuses_a_mirror_sync() {
    let pool = common::fresh_store("bc_no_set").await;
    let state = Arc::new(AppState::new("dsm-node-z".to_string(), pool).expect("app state"));
    assert_eq!(sync(&app(state)).await, StatusCode::CONFLICT);
}

/// A set-mate that accepts the connection and never answers fails the sync
/// within the set client's bounds, instead of holding the sync, and the
/// node's one-at-a-time sync lock, open. The node answers BAD_GATEWAY, and
/// the next sync is answered too: the lock was released.
#[tokio::test]
async fn a_set_mate_that_never_answers_fails_the_sync_and_frees_it() {
    let (silent, silent_url) = listener().await;
    // Accepts every connection and answers none of them.
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = silent.accept().await {
            held.push(socket);
        }
    });
    let b = app(node_state(
        "bc_silent_b",
        "dsm-node-b",
        &["dsm-node-a", "dsm-node-b"],
        &[("dsm-node-a", &silent_url)],
    )
    .await);
    let within = dsm_storage_node::set_client::SET_MATE_REQUEST_TIMEOUT * 3;
    for attempt in 0..2 {
        let answered = match tokio::time::timeout(within, sync(&b)).await {
            Ok(status) => status,
            Err(elapsed) => {
                panic!("sync {attempt} hung on a set-mate that never answers: {elapsed}")
            }
        };
        assert_eq!(answered, StatusCode::BAD_GATEWAY, "sync {attempt}");
    }
}

/// A set-mate whose answer outgrows any ByteCommit fails the sync, and the
/// node reads no further than a ByteCommit could reach instead of taking in
/// whatever it is sent (storage spec §14, mirror sync: what a node keeps is a
/// ByteCommit). The set-mate names itself correctly and then streams without
/// end, counting what it gets to send before the node hangs up on it.
#[tokio::test]
async fn a_set_mate_whose_answer_never_ends_is_read_no_further_than_a_byte_commit() {
    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicUsize, Ordering};
    /// Where the set-mate stops on its own, for a node that never hangs up.
    const FLOOD: usize = 128 << 20;
    static CHUNK: [u8; 64 * 1024] = [0xA5; 64 * 1024];
    /// The set-mate's endless answer: counts every chunk it hands over, and
    /// counts its own end, which comes when the node hangs up on it.
    struct Flood {
        sent: Arc<AtomicUsize>,
        ended: Arc<AtomicUsize>,
    }
    impl Drop for Flood {
        fn drop(&mut self) {
            self.ended.fetch_add(1, Ordering::SeqCst);
        }
    }
    let (flood, flood_url) = listener().await;
    let (sent, ended) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let set_mate = {
        let (sent, ended) = (sent.clone(), ended.clone());
        Router::new().fallback(move || {
            let answer = Flood {
                sent: sent.clone(),
                ended: ended.clone(),
            };
            async move {
                let chunks = futures::stream::unfold(answer, |answer| async move {
                    if answer.sent.load(Ordering::SeqCst) >= FLOOD {
                        return None;
                    }
                    answer.sent.fetch_add(CHUNK.len(), Ordering::SeqCst);
                    Some((
                        Ok::<_, std::io::Error>(axum::body::Bytes::from_static(&CHUNK)),
                        answer,
                    ))
                });
                (
                    [
                        ("x-dsm-node-id", "dsm-node-a"),
                        ("content-type", "application/octet-stream"),
                    ],
                    Body::from_stream(chunks),
                )
                    .into_response()
            }
        })
    };
    common::serve_tls(flood, set_mate).await;
    let b = app(node_state(
        "bc_flood_b",
        "dsm-node-b",
        &["dsm-node-a", "dsm-node-b"],
        &[("dsm-node-a", &flood_url)],
    )
    .await);
    assert_eq!(sync(&b).await, StatusCode::BAD_GATEWAY);
    // The set-mate's answer ends once the node has hung up on it.
    for _ in 0..50 {
        if ended.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let read = sent.load(Ordering::SeqCst);
    assert!(
        ended.load(Ordering::SeqCst) > 0,
        "the node never hung up on an answer that kept coming ({read} bytes sent)"
    );
    assert!(
        read < 16 << 20,
        "the node took in {read} bytes of one answer, where a ByteCommit is a few hundred"
    );
}

/// A redirect from a set-mate's endpoint is an answer, never followed: the
/// node fetches a set-mate's ByteCommits at the endpoint its configuration
/// names and nowhere else (storage spec §14, mirror provenance 1). Here the
/// endpoint B names for A redirects every request to A itself, which would
/// answer truly; B still mirrors nothing, because the answer did not come
/// from the endpoint it fetched.
#[tokio::test]
async fn a_set_mates_redirect_is_not_followed() {
    use axum::response::IntoResponse;
    let ((la, ua), (lr, ur)) = (listener().await, listener().await);
    let a = app(node_state("bc_redirect_a", "dsm-node-a", &["dsm-node-a"], &[]).await);
    common::serve_tls(la, a.clone()).await;
    let redirector = Router::new().fallback(move |uri: axum::http::Uri| {
        let to = format!("{ua}{uri}");
        async move {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(axum::http::header::LOCATION, to)],
            )
                .into_response()
        }
    });
    common::serve_tls(lr, redirector).await;
    let b = app(node_state(
        "bc_redirect_b",
        "dsm-node-b",
        &["dsm-node-a", "dsm-node-b"],
        &[("dsm-node-a", &ur)],
    )
    .await);

    put(&a, [0x51; 32], b"at a").await;
    close(&a).await.expect("A closes cycle 1");

    assert_eq!(
        sync(&b).await,
        StatusCode::BAD_GATEWAY,
        "a redirect is not a set-mate's answer"
    );
    assert!(mirrored(&b, b"dsm-node-a", 1).await.is_empty());
}

/// A set-mate is known only by a certificate from the CA configured for it. A
/// node serving at that endpoint under any other member's CA is not it: the
/// connection is refused, the sync fails, and nothing enters the mirror. The
/// same node under the configured CA is mirrored, so the refusal is the CA.
#[tokio::test]
async fn a_set_mate_certified_by_another_members_ca_is_not_mirrored() {
    let a = app(node_state("bc_other_ca_a", "dsm-node-a", &["dsm-node-a"], &[]).await);
    put(&a, [0x71; 32], b"held by a").await;
    let (a_listener, a_url) = listener().await;
    common::serve_tls(a_listener, a.clone()).await;
    close(&a).await;

    let set = ["dsm-node-a", "dsm-node-b"];
    let endpoints = [("dsm-node-a", a_url.as_str())];
    let refusing = app(node_state_on(
        common::fresh_store("bc_other_ca_b").await,
        "dsm-node-b",
        &set,
        &endpoints,
        &common::another_members_ca_pem(),
    ));
    assert_eq!(sync(&refusing).await, StatusCode::BAD_GATEWAY);
    assert!(mirrored(&refusing, b"dsm-node-a", 1).await.is_empty());

    let taking = app(node_state("bc_own_ca_b", "dsm-node-b", &set, &endpoints).await);
    assert_eq!(sync(&taking).await, StatusCode::NO_CONTENT);
    assert_eq!(mirrored(&taking, b"dsm-node-a", 1).await.len(), 1);
}

/// A set-mate that does not answer at its configured endpoint fails the
/// sync; the node does not report the sync as done.
#[tokio::test]
async fn an_unreachable_set_mate_fails_the_sync() {
    let (dead, dead_url) = listener().await;
    drop(dead);
    let b = app(node_state(
        "bc_unreachable_b",
        "dsm-node-b",
        &["dsm-node-a", "dsm-node-b"],
        &[("dsm-node-a", &dead_url)],
    )
    .await);
    assert_eq!(sync(&b).await, StatusCode::BAD_GATEWAY);
}

/// A set-mate many cycles ahead is mirrored cycle by cycle, byte for byte
/// what it serves, with its cycles fetched several at a time; a cycle it
/// fails to answer ends the sync with every cycle before it kept and none
/// after it, exactly as fetching one cycle after another did, and the next
/// sync continues from there.
#[tokio::test]
async fn a_sync_keeps_cycles_in_order_and_stops_at_the_first_it_cannot_fetch() {
    use axum::extract::Path;
    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicU64, Ordering};
    const CYCLES: u64 = 40;
    const UNANSWERED: u64 = 23;

    let (lr, ur) = listener().await;
    let a = app(node_state("bc_many_a", "dsm-node-a", &["dsm-node-a"], &[]).await);
    // A as B reaches it, except that while `failing` names a cycle, A's
    // answer for that cycle is a server error, at once.
    let failing = Arc::new(AtomicU64::new(UNANSWERED));
    let relay = {
        let (a, rest_of_a, failing) = (a.clone(), a.clone(), failing.clone());
        Router::new()
            .route(
                "/api/v2/bytecommit/cycle/{cycle}",
                axum::routing::get(move |Path(cycle): Path<u64>| {
                    let (a, failing) = (a.clone(), failing.clone());
                    async move {
                        if cycle == failing.load(Ordering::SeqCst) {
                            StatusCode::INTERNAL_SERVER_ERROR.into_response()
                        } else {
                            // Earlier cycles answer later, so answers come
                            // back out of cycle order.
                            tokio::time::sleep(std::time::Duration::from_millis(
                                3 * (CYCLES - cycle),
                            ))
                            .await;
                            let req = Request::get(format!("/api/v2/bytecommit/cycle/{cycle}"))
                                .body(Body::empty())
                                .unwrap();
                            a.oneshot(req).await.into_response()
                        }
                    }
                }),
            )
            .fallback_service(rest_of_a)
    };
    common::serve_tls(lr, relay).await;
    let b = app(node_state(
        "bc_many_b",
        "dsm-node-b",
        &["dsm-node-a", "dsm-node-b"],
        &[("dsm-node-a", &ur)],
    )
    .await);

    let mut commits = Vec::new();
    for t in 1..=CYCLES {
        put(&a, [t as u8; 32], format!("cycle {t}").as_bytes()).await;
        commits.push(close(&a).await.expect("A closes a cycle"));
    }

    assert_eq!(sync(&b).await, StatusCode::BAD_GATEWAY);
    for (t, commit) in (1..=CYCLES).zip(&commits) {
        let held = mirrored(&b, b"dsm-node-a", t).await;
        if t < UNANSWERED {
            assert_eq!(held, vec![commit.clone()], "cycle {t} is kept");
        } else {
            assert!(held.is_empty(), "nothing from cycle {UNANSWERED} on: {t}");
        }
    }

    failing.store(0, Ordering::SeqCst);
    assert_eq!(sync(&b).await, StatusCode::NO_CONTENT);
    for (t, commit) in (1..=CYCLES).zip(&commits) {
        assert_eq!(
            mirrored(&b, b"dsm-node-a", t).await,
            vec![commit.clone()],
            "cycle {t}"
        );
    }
}

/// The distinct cycles from `from` through `through` that `node`'s store
/// mirrors for `member`, counted by the store itself.
async fn mirrored_count(node: &AppState, member: &[u8], from: u64, through: u64) -> i64 {
    node.db_pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT COUNT(DISTINCT cycle_index) FROM bytecommit_mirror
             WHERE member_id = $1 AND cycle_index BETWEEN $2 AND $3",
            &[
                &member,
                &i64::try_from(from).unwrap(),
                &i64::try_from(through).unwrap(),
            ],
        )
        .await
        .unwrap()
        .get(0)
}

/// A member that closed far more cycles than one sync fetches (anyone can
/// close a cycle once one entry has arrived) is mirrored at its newest
/// cycles by the first sync: the cycle a reader verifies at and its parent
/// are mirrored byte for byte, with the oldest cycles beside them and the
/// gap between left for the next sync, which fills it, so the mirror holds
/// every cycle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_inflated_past_one_sync_is_mirrored_at_its_newest_cycles_at_once() {
    use dsm_storage_node::api::objects::bytecommit::{BACKFILL_CYCLES, NEWEST_CYCLES};
    let ((la, ua), (lb, ub)) = (listener().await, listener().await);
    let set = ["dsm-node-a", "dsm-node-b"];
    let sa = node_state("bc_inflated_a", "dsm-node-a", &set, &[("dsm-node-b", &ub)]).await;
    let sb = node_state("bc_inflated_b", "dsm-node-b", &set, &[("dsm-node-a", &ua)]).await;
    let (a, b) = (app(sa.clone()), app(sb.clone()));
    common::serve_tls(la, a).await;
    common::serve_tls(lb, b.clone()).await;

    let backfill = u64::try_from(BACKFILL_CYCLES).unwrap();
    let cycles = backfill + NEWEST_CYCLES + 300;
    let mut commits = Vec::new();
    for t in 1..=cycles {
        db::put_cell(
            &sa.db_pool,
            NS.as_bytes(),
            &[0x5A; 32],
            &t.to_be_bytes(),
            &admit,
        )
        .await
        .unwrap();
        let commit = db::close_cycle(&sa.db_pool, &sa.committed, b"dsm-node-a")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(commit.cycle_index, t);
        commits.push(commit);
    }

    assert_eq!(sync(&b).await, StatusCode::NO_CONTENT);
    for t in [cycles, cycles - 1] {
        assert_eq!(
            mirrored(&b, b"dsm-node-a", t).await,
            vec![commits[usize::try_from(t - 1).unwrap()].clone()],
            "one sync mirrors A's cycle {t}, of {cycles}"
        );
    }
    let newest = cycles - NEWEST_CYCLES;
    let member = b"dsm-node-a".as_slice();
    assert_eq!(
        mirrored_count(&sb, member, newest, cycles).await,
        i64::try_from(NEWEST_CYCLES + 1).unwrap(),
        "the newest cycles"
    );
    assert_eq!(
        mirrored_count(&sb, member, 1, backfill).await,
        i64::try_from(backfill).unwrap(),
        "the oldest cycles"
    );
    assert_eq!(
        mirrored_count(&sb, member, backfill + 1, newest - 1).await,
        0,
        "the gap between, for the next sync"
    );

    assert_eq!(sync(&b).await, StatusCode::NO_CONTENT);
    assert_eq!(
        mirrored_count(&sb, member, 1, cycles).await,
        i64::try_from(cycles).unwrap(),
        "the next sync fills the gap"
    );
    for t in [1, backfill + 1, newest - 1, cycles] {
        assert_eq!(
            mirrored(&b, member, t).await,
            vec![commits[usize::try_from(t - 1).unwrap()].clone()],
            "cycle {t} byte for byte"
        );
    }
}
