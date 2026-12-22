// SPDX-License-Identifier: Apache-2.0
//! A device's wait on its spools (storage spec §8, long-poll), on the app the
//! binary serves: answered at once when an entry is already past its mark,
//! answered when one lands, never by an entry in a spool it does not name,
//! answered `204` once its bound passes with nothing landed, and refused when
//! it is not a wait.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use dsm_storage_node::{build_app, AppLimits, AppState};
use prost::Message;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

/// The node's app over a fresh store named `store`, its waits held for at
/// most `wait_bound`.
async fn node(store: &str, wait_bound: Duration) -> axum::Router {
    let pool = common::fresh_store(store).await;
    let state = Arc::new(common::ok_or_panic(
        AppState::new("member".to_string(), pool),
        "app state",
    ));
    build_app(
        state,
        AppLimits {
            body_limit_bytes: 1_048_576,
            concurrency_limit: 256,
            request_timeout: Duration::from_secs(60),
            wait_bound,
        },
    )
}

fn spool_key(byte: u8) -> String {
    common::locked_spool(byte)
}

/// Submit `body` to the spool at `key`.
async fn submit(app: &axum::Router, key: &str, body: &[u8]) {
    let (write, message_id) = common::signed_write(key, body);
    let request = common::ok_or_panic(
        Request::builder()
            .method("POST")
            .uri("/api/v2/b0x/submit")
            .header("content-type", "application/octet-stream")
            .header("x-dsm-recipient", key)
            .header("x-dsm-message-id", message_id)
            .body(Body::from(write)),
        "request",
    );
    let answer = common::ok_or_panic(app.clone().oneshot(request).await, "the app answers");
    assert_eq!(answer.status(), StatusCode::NO_CONTENT);
}

/// The answer to a wait on `marks`, sent as `content_type`: its status, and
/// the spools it names when it names any.
async fn wait_on(
    app: &axum::Router,
    marks: &[(&str, u64)],
    content_type: &str,
) -> (StatusCode, Vec<String>) {
    let request = dsm::types::proto::B0xWaitRequest {
        marks: marks
            .iter()
            .map(|(address, from_seq)| dsm::types::proto::B0xWaitMark {
                address: address.to_string(),
                from_seq: *from_seq,
            })
            .collect(),
        index_marks: Vec::new(),
    };
    let request = common::ok_or_panic(
        Request::builder()
            .method("POST")
            .uri("/api/v2/b0x/wait")
            .header("content-type", content_type)
            .body(Body::from(request.encode_to_vec())),
        "request",
    );
    let answer = common::ok_or_panic(app.clone().oneshot(request).await, "the app answers");
    let status = answer.status();
    let body = common::ok_or_panic(
        axum::body::to_bytes(answer.into_body(), usize::MAX).await,
        "body",
    );
    if status != StatusCode::OK {
        return (status, Vec::new());
    }
    let ready = common::ok_or_panic(
        dsm::types::proto::B0xWaitResponse::decode(body.as_ref()),
        "a wait answer",
    );
    (status, ready.ready)
}

/// A wait on a spool that already holds an entry at or after its mark is
/// answered at once with that spool. A mark past the last entry is not met:
/// that wait is held to its bound and answered `204`.
#[test]
fn a_wait_is_answered_at_once_for_an_entry_already_past_its_mark() {
    common::runtime().block_on(async {
        let app = node("wait_at_once", Duration::from_millis(600)).await;
        let key = spool_key(0x71);
        submit(&app, &key, &[0x0A, 0x01]).await;

        let started = std::time::Instant::now();
        assert_eq!(
            wait_on(&app, &[(key.as_str(), 1)], "application/octet-stream").await,
            (StatusCode::OK, vec![key.clone()])
        );
        assert!(
            started.elapsed() < Duration::from_millis(600),
            "a wait whose spool already held an entry was held"
        );

        let started = std::time::Instant::now();
        assert_eq!(
            wait_on(&app, &[(key.as_str(), 2)], "application/octet-stream").await,
            (StatusCode::NO_CONTENT, Vec::new())
        );
        assert!(
            started.elapsed() >= Duration::from_millis(600),
            "a wait whose mark was past every entry ended before its bound"
        );
    });
}

/// A wait held on an empty spool is answered when an entry lands there, with
/// that spool, long before its bound. An entry landing in a spool the wait
/// does not name wakes nothing.
#[test]
fn a_held_wait_is_answered_when_an_entry_lands_in_its_spool() {
    common::runtime().block_on(async {
        let app = node("wait_wakes", Duration::from_secs(20)).await;
        let watched = spool_key(0x72);
        let elsewhere = spool_key(0x73);
        let started = std::time::Instant::now();
        let waiting = {
            let (app, watched) = (app.clone(), watched.clone());
            tokio::spawn(async move {
                wait_on(&app, &[(watched.as_str(), 1)], "application/octet-stream").await
            })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        submit(&app, &elsewhere, &[0x0A, 0x02]).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !waiting.is_finished(),
            "an entry in a spool the wait does not name answered it"
        );

        submit(&app, &watched, &[0x0A, 0x03]).await;
        let answer = match tokio::time::timeout(Duration::from_secs(10), waiting).await {
            Ok(joined) => common::ok_or_panic(joined, "the waiting task"),
            Err(elapsed) => {
                panic!("the wait was not answered when its spool took an entry: {elapsed}")
            }
        };
        assert_eq!(answer, (StatusCode::OK, vec![watched]));
        assert!(started.elapsed() < Duration::from_secs(10));
    });
}

/// A wait names one spool or more, each under a key a spool can have, at a
/// position a spool can hold, and no more spools than the node holds a wait
/// for; it is protobuf. Anything else is refused before it is held.
#[test]
fn a_wait_that_is_not_one_is_refused() {
    common::runtime().block_on(async {
        let app = node("wait_refused", Duration::from_secs(20)).await;
        let key = spool_key(0x74);
        let protobuf = "application/octet-stream";
        assert_eq!(
            wait_on(&app, &[], protobuf).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            wait_on(&app, &[("b0x[TEST]", 1)], protobuf).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            wait_on(&app, &[(key.as_str(), u64::MAX)], protobuf).await.0,
            StatusCode::BAD_REQUEST
        );
        let too_many: Vec<(&str, u64)> = (0
            ..=dsm_storage_node::api::transport::b0x::MAX_WAIT_MARKS)
            .map(|_| (key.as_str(), 1))
            .collect();
        assert_eq!(
            wait_on(&app, &too_many, protobuf).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            wait_on(&app, &[(key.as_str(), 1)], "text/plain").await.0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
    });
}

/// Waits starting together read the store a few at a time, and leave the
/// rest of the node's connections to everyone else. With the spool table
/// locked, so every wait reading the store holds its connection, more waits
/// start at once than the node has connections; a request on another route
/// still gets a connection and is answered at once. Once the lock is let go,
/// every wait reads its spools and is answered as always.
#[test]
fn waits_starting_together_leave_the_pool_to_everyone_else() {
    use dsm_storage_node::db::POOL_MAX_SIZE;
    common::runtime().block_on(async {
        let app = node("wait_looks", Duration::from_secs(1)).await;
        let locker_pool = common::reopened_store("wait_looks").await;
        let mut locker = common::ok_or_panic(locker_pool.get().await, "a connection");
        let lock = common::ok_or_panic(locker.transaction().await, "a transaction");
        common::ok_or_panic(
            lock.batch_execute("LOCK TABLE inbox_spool IN ACCESS EXCLUSIVE MODE")
                .await,
            "lock the spool table",
        );

        let keys: Vec<String> = (0..POOL_MAX_SIZE + 16)
            .map(|i| spool_key(0x80 + common::ok_or_panic(u8::try_from(i), "a key byte")))
            .collect();
        let waits: Vec<_> = keys
            .iter()
            .map(|key| {
                let (app, key) = (app.clone(), key.clone());
                tokio::spawn(async move {
                    wait_on(&app, &[(key.as_str(), 1)], "application/octet-stream").await
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(500)).await;

        let health = common::ok_or_panic(
            Request::builder()
                .method("GET")
                .uri("/api/v2/health")
                .body(Body::empty()),
            "request",
        );
        match tokio::time::timeout(Duration::from_secs(3), app.clone().oneshot(health)).await {
            Ok(answer) => assert_eq!(
                common::ok_or_panic(answer, "the app answers").status(),
                StatusCode::OK,
                "a request beside the waits was not served"
            ),
            Err(elapsed) => panic!("the waits held every connection of the node: {elapsed}"),
        }

        common::ok_or_panic(lock.rollback().await, "let the spool table go");
        for wait in waits {
            assert_eq!(
                common::ok_or_panic(wait.await, "the wait's task"),
                (StatusCode::NO_CONTENT, Vec::new()),
                "a wait on an empty spool is answered once its bound passes"
            );
        }
    });
}

/// A wait on an index, held until an address is appended there, is answered
/// with the locator; an append under another locator, or under the same one in
/// another namespace, wakes nothing. An append already past the mark answers
/// at once, and one before it does not.
#[test]
fn a_wait_on_an_index_is_answered_when_an_address_is_appended_there() {
    common::runtime().block_on(async {
        let app = node("wait_index", Duration::from_secs(2)).await;
        let send = |request: Request<Body>| {
            let app = app.clone();
            async move { common::ok_or_panic(app.oneshot(request).await, "the app answers") }
        };
        let object = b"an object".to_vec();
        let namespace = "DSM/economic-proof/carry-record/v2";
        let domain = common::ok_or_panic(
            dsm::crypto::domain::TaggedHashDomain::try_new(namespace.as_bytes()),
            "a namespace",
        );
        let address = dsm::storage_object::immutable_addr(domain, &object);
        let put = send(common::ok_or_panic(
            Request::builder()
                .method("POST")
                .uri("/api/v2/immutable/put")
                .header("content-type", "application/octet-stream")
                .header("x-namespace", namespace)
                .body(Body::from(object)),
            "request",
        ))
        .await;
        assert!(put.status().is_success(), "{}", put.status());
        let append = |index: &'static str, locator: [u8; 32]| {
            send(common::ok_or_panic(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/api/v2/index/{}",
                        dsm::utils::text_id::encode_base32_crockford(&locator)
                    ))
                    .header("x-namespace", index)
                    .body(Body::from(address.to_vec())),
                "request",
            ))
        };
        let wait = |from_seq: u64| {
            let asked = dsm::types::proto::B0xWaitRequest {
                marks: Vec::new(),
                index_marks: vec![dsm::types::proto::IndexWaitMark {
                    namespace: b"DSM/one".to_vec(),
                    locator: vec![0x81; 32],
                    from_seq,
                }],
            };
            let answered = send(common::ok_or_panic(
                Request::builder()
                    .method("POST")
                    .uri("/api/v2/b0x/wait")
                    .header("content-type", "application/octet-stream")
                    .body(Body::from(asked.encode_to_vec())),
                "request",
            ));
            async move {
                let answer = answered.await;
                let status = answer.status();
                let body = common::ok_or_panic(
                    axum::body::to_bytes(answer.into_body(), usize::MAX).await,
                    "body",
                );
                let ready = common::ok_or_panic(
                    dsm::types::proto::B0xWaitResponse::decode(body.as_ref()),
                    "a wait answer",
                );
                (status, ready.ready_indexes)
            }
        };

        let waiting = tokio::spawn(wait(1));
        tokio::time::sleep(Duration::from_millis(200)).await;
        for elsewhere in [append("DSM/one", [0x82; 32]), append("DSM/two", [0x81; 32])] {
            assert_eq!(elsewhere.await.status(), StatusCode::NO_CONTENT);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!waiting.is_finished(), "an append elsewhere answered it");
        assert_eq!(
            append("DSM/one", [0x81; 32]).await.status(),
            StatusCode::NO_CONTENT
        );
        let named = (StatusCode::OK, vec![vec![0x81u8; 32]]);
        assert_eq!(common::ok_or_panic(waiting.await, "the wait"), named);

        assert_eq!(wait(1).await, named, "an append past the mark answers");
        assert_eq!(
            wait(1_000).await,
            (StatusCode::NO_CONTENT, Vec::new()),
            "one before it does not"
        );
    });
}
