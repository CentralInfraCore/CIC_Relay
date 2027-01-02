//! Live-path integration tests for [`HttpExecutor`] against a mocked HTTP server
//! (`wiremock`), mirroring `vault-adapter/tests/live_mock.rs`. They drive the
//! real `reqwest` transport end to end without a real upstream, and pin the two
//! load-bearing guarantees: the opened credential is delivered as a Bearer
//! `Authorization` header, and a *reached* endpoint is an `Ok` outcome for any
//! status.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use executor::{ExecRequest, ExecuteError, Method};
use http_executor::{AuditDecision, AuditRecord, AuditSink, EgressPolicy, HttpExecutor, Limits};
use secrecy::SecretString;
use wiremock::matchers::{body_bytes, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn secret(value: &str) -> SecretString {
    SecretString::from(value.to_owned())
}

/// An audit sink that records everything, for assertions.
#[derive(Default)]
struct CapturingSink(Mutex<Vec<AuditRecord>>);

impl AuditSink for CapturingSink {
    fn record(&self, record: &AuditRecord) {
        self.0.lock().expect("audit lock").push(record.clone());
    }
}

/// Builds an executor allowing plain http to the loopback host the mock server
/// listens on (`reqwest` dials the absolute URL, so no base is needed here).
fn loopback_executor() -> HttpExecutor {
    HttpExecutor::new(EgressPolicy::insecure_allowing(["127.0.0.1"])).expect("client builds")
}

#[tokio::test]
async fn delivers_bearer_credential_and_returns_ok_outcome() {
    let server = MockServer::start().await;
    // The matcher *requires* the Authorization header, so a 200 match proves the
    // opened credential was applied as a Bearer token.
    Mock::given(method("GET"))
        .and(path("/ping"))
        .and(header("authorization", "Bearer s3cr3t"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"pong".to_vec()))
        .mount(&server)
        .await;

    let exec = loopback_executor();
    let req = ExecRequest::new(Method::Get, format!("{}/ping", server.uri()));

    let out = exec
        .execute(&req, &secret("s3cr3t"))
        .await
        .expect("reaches endpoint");

    assert_eq!(out.status, 200);
    assert_eq!(out.body, b"pong");
    // The secret never rides along in the outcome.
    assert!(!format!("{out:?}").contains("s3cr3t"));
}

#[tokio::test]
async fn reached_endpoint_returning_401_is_an_ok_outcome_not_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/guarded"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let exec = loopback_executor();
    let req = ExecRequest::new(Method::Get, format!("{}/guarded", server.uri()));

    let out = exec
        .execute(&req, &secret("whatever"))
        .await
        .expect("a 401 is a reached outcome");
    assert_eq!(out.status, 401);
}

#[tokio::test]
async fn redirects_are_returned_not_followed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/moved"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "https://elsewhere.example/"),
        )
        .mount(&server)
        .await;

    let exec = loopback_executor();
    let req = ExecRequest::new(Method::Get, format!("{}/moved", server.uri()));

    let out = exec.execute(&req, &secret("x")).await.expect("reaches");
    // Auto-follow is disabled (M43): the 3xx comes back to the caller.
    assert_eq!(out.status, 302);
    assert_eq!(
        out.headers.get("location").map(String::as_str),
        Some("https://elsewhere.example/")
    );
}

#[tokio::test]
async fn forwards_method_and_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/submit"))
        .and(body_bytes(b"payload".to_vec()))
        .respond_with(ResponseTemplate::new(201))
        .mount(&server)
        .await;

    let exec = loopback_executor();
    let req = ExecRequest::new(Method::Post, format!("{}/submit", server.uri()))
        .with_body(b"payload".to_vec());

    let out = exec.execute(&req, &secret("x")).await.expect("reaches");
    assert_eq!(out.status, 201);
}

#[tokio::test]
async fn unreachable_endpoint_maps_to_unavailable_without_leaking() {
    // Allowlisted loopback host, but a port with nothing listening → connect
    // refused → Unavailable (never carries the secret).
    let exec = HttpExecutor::new(EgressPolicy::insecure_allowing(["127.0.0.1"])).expect("builds");
    let req = ExecRequest::new(Method::Get, "http://127.0.0.1:1/x");

    let err = exec
        .execute(&req, &secret("s3cr3t"))
        .await
        .expect_err("connection refused");
    assert!(matches!(err, ExecuteError::Unavailable(_)));
    assert!(!format!("{err:?}").contains("s3cr3t"));
}

#[tokio::test]
async fn oversized_response_body_is_refused_with_limit_exceeded() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/big"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 4096]))
        .mount(&server)
        .await;

    let exec = HttpExecutor::with_limits(
        EgressPolicy::insecure_allowing(["127.0.0.1"]),
        Limits {
            max_response_bytes: 64,
            ..Limits::default()
        },
    )
    .expect("builds");
    let req = ExecRequest::new(Method::Get, format!("{}/big", server.uri()));

    let err = exec
        .execute(&req, &secret("x"))
        .await
        .expect_err("body over cap");
    assert!(matches!(err, ExecuteError::LimitExceeded(_)));
}

#[tokio::test]
async fn slow_endpoint_times_out_as_unavailable() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/slow"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(600)))
        .mount(&server)
        .await;

    let exec = HttpExecutor::with_limits(
        EgressPolicy::insecure_allowing(["127.0.0.1"]),
        Limits {
            request_timeout: Duration::from_millis(60),
            ..Limits::default()
        },
    )
    .expect("builds");
    let req = ExecRequest::new(Method::Get, format!("{}/slow", server.uri()));

    let err = exec
        .execute(&req, &secret("x"))
        .await
        .expect_err("times out");
    assert!(matches!(err, ExecuteError::Unavailable(_)));
}

#[tokio::test]
async fn hostname_target_resolves_through_the_guarded_resolver() {
    // Uses a *name* (localhost) rather than an IP literal, so reqwest exercises
    // the custom SSRF-guarding resolver; the insecure policy permits loopback, so
    // it resolves and the request reaches the mock.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/via-name"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".to_vec()))
        .mount(&server)
        .await;

    let exec = HttpExecutor::new(EgressPolicy::insecure_allowing(["localhost"])).expect("builds");
    let target = format!("{}/via-name", server.uri()).replace("127.0.0.1", "localhost");
    let req = ExecRequest::new(Method::Get, target);

    let out = exec
        .execute(&req, &secret("x"))
        .await
        .expect("reaches via name");
    assert_eq!(out.status, 200);
    assert_eq!(out.body, b"ok");
}

#[tokio::test]
async fn hostname_resolving_to_private_ip_is_blocked_by_resolver() {
    // Production policy: the name is allowlisted, but it resolves to loopback, so
    // the guarded resolver refuses every address and the dial never happens.
    let exec = HttpExecutor::new(EgressPolicy::allowing(["localhost"])).expect("builds");
    let req = ExecRequest::new(Method::Get, "https://localhost:1/x");

    let err = exec
        .execute(&req, &secret("x"))
        .await
        .expect_err("resolver blocks loopback");
    assert!(matches!(err, ExecuteError::Unavailable(_)));
}

#[tokio::test]
async fn method_outside_the_allowlist_is_denied_before_any_call() {
    let exec = HttpExecutor::new(
        EgressPolicy::insecure_allowing(["127.0.0.1"]).with_allowed_methods([Method::Get]),
    )
    .expect("builds");
    let req = ExecRequest::new(Method::Delete, "http://127.0.0.1:1/x");

    let err = exec.execute(&req, &secret("x")).await.expect_err("denied");
    assert!(matches!(err, ExecuteError::Denied(m) if m.contains("method not allowed")));
}

#[tokio::test]
async fn oversized_request_body_is_refused_before_any_call() {
    let exec = HttpExecutor::with_limits(
        EgressPolicy::insecure_allowing(["127.0.0.1"]),
        Limits {
            max_request_bytes: 8,
            ..Limits::default()
        },
    )
    .expect("builds");
    let req = ExecRequest::new(Method::Post, "http://127.0.0.1:1/x").with_body(vec![b'x'; 100]);

    let err = exec
        .execute(&req, &secret("x"))
        .await
        .expect_err("body over cap");
    assert!(matches!(err, ExecuteError::LimitExceeded(_)));
}

#[tokio::test]
async fn mismatched_host_header_is_denied() {
    let exec = loopback_executor();
    let req = ExecRequest::new(Method::Get, "http://127.0.0.1:8080/x")
        .with_header("host", "evil.example");

    let err = exec.execute(&req, &secret("x")).await.expect_err("denied");
    assert!(matches!(err, ExecuteError::Denied(m) if m.contains("host header")));
}

#[tokio::test]
async fn emits_a_non_secret_audit_record_on_success() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/a"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"pong".to_vec()))
        .mount(&server)
        .await;

    let sink = Arc::new(CapturingSink::default());
    let exec = loopback_executor().with_audit_sink(sink.clone());
    let req = ExecRequest::new(Method::Get, format!("{}/a", server.uri())).with_trace_id("trace-9");

    exec.execute(&req, &secret("s3cr3t"))
        .await
        .expect("reaches");

    let records = sink.0.lock().expect("lock");
    assert_eq!(records.len(), 1);
    let r = &records[0];
    assert_eq!(r.trace_id.as_deref(), Some("trace-9"));
    assert_eq!(r.decision, AuditDecision::Allowed);
    assert_eq!(r.status, Some(200));
    assert!(!r.request_body_sha256.is_empty());
    assert!(r.response_body_sha256.is_some());
    // The audit record never carries the secret.
    assert!(!format!("{r:?}").contains("s3cr3t"));
}

#[tokio::test]
async fn emits_a_denied_audit_record() {
    let sink = Arc::new(CapturingSink::default());
    let exec = HttpExecutor::new(
        EgressPolicy::insecure_allowing(["127.0.0.1"]).with_allowed_methods([Method::Get]),
    )
    .expect("builds")
    .with_audit_sink(sink.clone());
    let req = ExecRequest::new(Method::Delete, "http://127.0.0.1:1/x");

    let _ = exec.execute(&req, &secret("x")).await;

    let records = sink.0.lock().expect("lock");
    assert_eq!(records.len(), 1);
    assert!(matches!(
        &records[0].decision,
        AuditDecision::Denied(m) if m.contains("method not allowed")
    ));
    assert_eq!(records[0].status, None);
}

#[tokio::test]
async fn strips_hop_by_hop_and_proxy_headers_and_overrides_authorization() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/h"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let exec = loopback_executor();
    let req = ExecRequest::new(Method::Get, format!("{}/h", server.uri()))
        .with_header("x-custom", "keep")
        .with_header("host", "127.0.0.1") // matches the target → dropped, not an error
        .with_header("connection", "keep-alive")
        .with_header("x-forwarded-for", "9.9.9.9")
        .with_header("proxy-authorization", "Basic zzz")
        .with_header("authorization", "Bearer caller-supplied");

    exec.execute(&req, &secret("real")).await.expect("reaches");

    let received = server.received_requests().await.expect("recorded requests");
    let sent = &received[0].headers;
    // The allowed custom header is forwarded.
    assert!(sent.contains_key("x-custom"));
    // Hop-by-hop / proxy headers are stripped.
    assert!(!sent.contains_key("connection"));
    assert!(!sent.contains_key("x-forwarded-for"));
    assert!(!sent.contains_key("proxy-authorization"));
    // The executor's credential overrides any caller-supplied Authorization.
    assert_eq!(
        sent.get("authorization").expect("authorization"),
        "Bearer real"
    );
}

/// Accepts one connection, or fails after five seconds: a client that never connects must turn the test red, not hang it.
fn accept_within(listener: &std::net::TcpListener) -> std::net::TcpStream {
    listener.set_nonblocking(true).expect("nonblocking");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).expect("blocking");
                return stream;
            }
            Err(e) => assert!(std::time::Instant::now() < deadline, "no connection: {e}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// A one-shot server on the loopback address: reads the request, answers with `response` as it is and closes. The returned handle
/// yields the request that arrived.
fn raw_server(response: Vec<u8>) -> (String, std::thread::JoinHandle<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/", listener.local_addr().expect("addr"));
    let handle = std::thread::spawn(move || {
        let mut stream = accept_within(&listener);
        let mut seen = Vec::new();
        let mut buf = [0_u8; 1024];
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buf).expect("read");
            if n == 0 {
                break;
            }
            seen.extend_from_slice(&buf[..n]);
        }
        stream.write_all(&response).expect("write");
        String::from_utf8_lossy(&seen).into_owned()
    });
    (url, handle)
}

/// A chunked response of the given chunk sizes, so no length is declared up front.
fn chunked(sizes: &[usize]) -> Vec<u8> {
    let mut out =
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n".to_vec();
    for &size in sizes {
        out.extend_from_slice(format!("{size:x}\r\n").as_bytes());
        out.extend(std::iter::repeat_n(b'a', size));
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// A loopback executor with both body caps at `cap` bytes.
fn capped_executor(cap: usize) -> HttpExecutor {
    let limits = Limits {
        max_request_bytes: cap,
        max_response_bytes: cap,
        ..Limits::default()
    };
    HttpExecutor::with_limits(EgressPolicy::insecure_allowing(["127.0.0.1"]), limits)
        .expect("client builds")
}

/// The request cap admits exactly the cap and refuses one byte more.
#[tokio::test]
async fn the_request_cap_is_exact() {
    let (url, server) = raw_server(chunked(&[1]));
    let mut req = ExecRequest::new(Method::Post, url.clone());
    req.body = vec![b'x'; 8];
    capped_executor(8)
        .execute(&req, &secret("s"))
        .await
        .expect("a body of exactly the cap is sent");
    server.join().expect("server");

    req.body = vec![b'x'; 9];
    let refused = capped_executor(8).execute(&req, &secret("s")).await;
    assert!(
        matches!(refused, Err(ExecuteError::LimitExceeded(_))),
        "{refused:?}"
    );
}

/// A streamed response of exactly the cap is read whole, in one chunk or several, and one byte more is refused.
#[tokio::test]
async fn the_streamed_response_cap_is_exact() {
    for sizes in [&[8][..], &[5, 3][..], &[1, 7][..]] {
        let (url, server) = raw_server(chunked(sizes));
        let out = capped_executor(8)
            .execute(&ExecRequest::new(Method::Get, url), &secret("s"))
            .await
            .expect("exactly the cap");
        assert_eq!(out.body.len(), 8);
        server.join().expect("server");
    }
    for sizes in [&[9][..], &[5, 4][..], &[8, 1][..]] {
        let (url, server) = raw_server(chunked(sizes));
        let refused = capped_executor(8)
            .execute(&ExecRequest::new(Method::Get, url), &secret("s"))
            .await;
        assert!(
            matches!(refused, Err(ExecuteError::LimitExceeded(_))),
            "{sizes:?}: {refused:?}"
        );
        server.join().expect("server");
    }
}

/// A declared length over the cap is refused before the body is read: the server never sends it.
#[tokio::test]
async fn a_declared_length_over_the_cap_is_refused_up_front() {
    let head = |n: usize| {
        format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\nconnection: close\r\n\r\n").into_bytes()
    };
    let (url, server) = raw_server(head(9));
    let refused = capped_executor(8)
        .execute(&ExecRequest::new(Method::Get, url), &secret("s"))
        .await;
    assert!(
        matches!(refused, Err(ExecuteError::LimitExceeded(_))),
        "{refused:?}"
    );
    server.join().expect("server");

    let mut exact = head(8);
    exact.extend_from_slice(b"12345678");
    let (url, server) = raw_server(exact);
    let out = capped_executor(8)
        .execute(&ExecRequest::new(Method::Get, url), &secret("s"))
        .await
        .expect("a declared length of exactly the cap");
    assert_eq!(out.body, b"12345678");
    server.join().expect("server");
}

/// A request without a body does not announce one.
#[tokio::test]
async fn an_empty_body_is_not_attached() {
    let (url, server) = raw_server(chunked(&[1]));
    capped_executor(8)
        .execute(&ExecRequest::new(Method::Get, url), &secret("s"))
        .await
        .expect("reached");
    let seen = server.join().expect("server").to_ascii_lowercase();
    assert!(!seen.contains("content-length"), "{seen}");
}

/// A name that resolves only to loopback addresses is never dialled under the production policy.
#[tokio::test]
async fn a_name_resolving_to_blocked_addresses_is_not_dialled() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    let exec = HttpExecutor::new(EgressPolicy::allowing(["localhost"])).expect("client builds");
    let refused = exec
        .execute(
            &ExecRequest::new(Method::Get, format!("https://localhost:{port}/")),
            &secret("s"),
        )
        .await;
    assert!(
        matches!(refused, Err(ExecuteError::Unavailable(_))),
        "{refused:?}"
    );
    assert!(
        listener.accept().is_err(),
        "the blocked address was dialled"
    );
}
