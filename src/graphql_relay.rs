//! Relay of GraphQL queries and subscriptions to the bmcweb of the machine the shell is connected
//! to, the same `/graphql` and `/graphql/subscribe` endpoints the Java bmcshell serves for the
//! mobile application.
//!
//! The client talks to the shell as it would talk to bmcweb. The query string (including
//! `remoteIp`) is forwarded verbatim; of the request headers only the authentication ones are.
//! The BMC certificate is checked unless the shell runs with `-k`.

use std::time::Duration;

use reqwest::{Client, Method};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::sse_server::Request;
use crate::state::SharedState;

const GRAPHQL_PATH: &str = "/graphql";
const SUBSCRIBE_PATH: &str = "/graphql/subscribe";

/// Only these request headers (lower case) are forwarded to the BMC.
const FORWARDED_HEADERS: [&str; 2] = ["x-auth-token", "authorization"];

const UPSTREAM_ERROR_BODY: &str = r#"{"errors":[{"message":"Upstream BMC unavailable"}]}"#;
const PERMISSION_ERROR_BODY: &str = r#"{"errors":[{"message":"Permission denied"}]}"#;
const GENERIC_ERROR_BODY: &str = r#"{"errors":[{"message":"Upstream error"}]}"#;

/// Answers `GET|POST /graphql` or `GET /graphql/subscribe`; `false` when the request is neither.
pub async fn handle<S>(stream: &mut S, state: &SharedState, req: &Request) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match (req.method.as_str(), req.path.as_str()) {
        ("GET" | "POST", GRAPHQL_PATH) => query(stream, state, req).await,
        ("GET", SUBSCRIBE_PATH) => subscribe(stream, state, req).await,
        _ => return false,
    }
    true
}

/// URL on the BMC and whether its certificate is accepted without a check.
async fn upstream(state: &SharedState, path: &str, req: &Request) -> Option<(String, bool)> {
    let s = state.read().await;
    let base = s.base_url().ok()?;
    let query = req.query.as_deref().map(|q| format!("?{}", q)).unwrap_or_default();
    Some((format!("{}{}{}", base, path, query), s.insecure_tls))
}

fn client(insecure_tls: bool, timeout: Option<Duration>) -> Option<Client> {
    let mut builder = Client::builder().connect_timeout(Duration::from_secs(10));
    if let Some(t) = timeout {
        builder = builder.timeout(t);
    }
    if insecure_tls {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder.build().ok()
}

fn request_to_bmc(client: &Client, method: Method, url: &str, accept: &str, req: &Request) -> reqwest::RequestBuilder {
    let mut builder = client.request(method, url).header("Accept", accept);
    for (name, value) in &req.headers {
        if FORWARDED_HEADERS.contains(&name.as_str()) {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    builder
}

/// Server-side log text only: what went wrong, never sent to the client.
fn log_failure(what: &str, err: &reqwest::Error) {
    let kind = if err.is_timeout() {
        "timed out"
    } else if err.is_connect() {
        "connection failed"
    } else {
        "failed"
    };
    eprintln!("GraphQL relay {} {}", what, kind);
}

async fn json_response<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, body: &[u8]) {
    let reason = reqwest::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("");
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if stream.write_all(head.as_bytes()).await.is_ok() && stream.write_all(body).await.is_ok() {
        let _ = stream.flush().await;
    }
}

/// One-shot GraphQL query or mutation.
async fn query<S: AsyncWrite + Unpin>(stream: &mut S, state: &SharedState, req: &Request) {
    let Some((url, insecure)) = upstream(state, GRAPHQL_PATH, req).await else {
        return json_response(stream, 502, UPSTREAM_ERROR_BODY.as_bytes()).await;
    };
    let Some(client) = client(insecure, Some(Duration::from_secs(30))) else {
        return json_response(stream, 502, UPSTREAM_ERROR_BODY.as_bytes()).await;
    };
    let method = if req.method == "POST" { Method::POST } else { Method::GET };
    let mut builder =
        request_to_bmc(&client, method, &url, "application/json", req).header("Content-Type", "application/json");
    if !req.body.is_empty() {
        builder = builder.body(req.body.clone());
    }

    let result = async {
        let resp = builder.send().await?;
        let status = resp.status().as_u16();
        Ok::<_, reqwest::Error>((status, resp.bytes().await?))
    }
    .await;
    match result {
        Ok((status, body)) => json_response(stream, status, &body).await,
        Err(e) => {
            log_failure("request", &e);
            json_response(stream, 502, UPSTREAM_ERROR_BODY.as_bytes()).await;
        }
    }
}

fn error_event(json: &str) -> String {
    format!("data: {}\n\n", json)
}

/// GraphQL subscription over SSE: the event stream of the BMC is passed on as it arrives. The
/// response is committed once streaming starts, so failures are reported in-band as a GraphQL
/// `errors` event, after which the stream ends.
async fn subscribe<S>(stream: &mut S, state: &SharedState, req: &Request)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
    if stream.write_all(head.as_bytes()).await.is_err() {
        return;
    }

    let response = async {
        let (url, insecure) = upstream(state, SUBSCRIBE_PATH, req).await?;
        // A subscription is idle for long stretches, so no total timeout.
        let client = client(insecure, None)?;
        match request_to_bmc(&client, Method::GET, &url, "text/event-stream", req).send().await {
            Ok(resp) => Some(Ok(resp)),
            Err(e) => Some(Err(e)),
        }
    }
    .await;

    let mut resp = match response {
        Some(Ok(resp)) if resp.status().is_success() => resp,
        Some(Ok(resp)) => {
            let body = if resp.status().as_u16() == 403 { PERMISSION_ERROR_BODY } else { GENERIC_ERROR_BODY };
            let _ = stream.write_all(error_event(body).as_bytes()).await;
            return;
        }
        other => {
            if let Some(Err(e)) = &other {
                log_failure("stream", e);
            }
            let _ = stream.write_all(error_event(UPSTREAM_ERROR_BODY).as_bytes()).await;
            return;
        }
    };

    let mut discard = [0u8; 256];
    loop {
        tokio::select! {
            chunk = resp.chunk() => match chunk {
                Ok(Some(bytes)) => {
                    if stream.write_all(&bytes).await.is_err() || stream.flush().await.is_err() {
                        return;
                    }
                }
                Ok(None) => return,
                Err(e) => {
                    log_failure("stream", &e);
                    let _ = stream.write_all(error_event(UPSTREAM_ERROR_BODY).as_bytes()).await;
                    return;
                }
            },
            // The client sends nothing more; a read ending means it went away.
            read = stream.read(&mut discard) => match read {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{new_shared_state, AppState};
    use tokio::net::TcpListener;

    /// A plain-HTTP "BMC" that answers one request with `reply` and returns the request it got.
    async fn fake_bmc(reply: &'static str) -> (u16, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            while !String::from_utf8_lossy(&got).contains("\r\n\r\n") {
                let n = conn.read(&mut buf).await.unwrap();
                got.extend_from_slice(&buf[..n]);
            }
            // a POST body follows the head in the same segment for these small requests
            tokio::time::sleep(Duration::from_millis(50)).await;
            conn.write_all(reply.as_bytes()).await.unwrap();
            let _ = conn.shutdown().await;
            String::from_utf8_lossy(&got).into_owned()
        });
        (port, task)
    }

    fn state_for(port: u16) -> SharedState {
        new_shared_state(AppState {
            machine: Some("127.0.0.1".to_string()),
            scheme: "http".to_string(),
            port_override: Some(port),
            ..Default::default()
        })
    }

    fn request(method: &str, path: &str, query: Option<&str>, body: &str) -> Request {
        Request {
            method: method.to_string(),
            path: path.to_string(),
            query: query.map(str::to_string),
            headers: vec![
                ("x-auth-token".to_string(), "tok".to_string()),
                ("cookie".to_string(), "secret".to_string()),
            ],
            body: body.as_bytes().to_vec(),
        }
    }

    async fn relayed(state: &SharedState, req: &Request) -> String {
        let (mut client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let state = state.clone();
        let req = req.clone();
        let task = tokio::spawn(async move {
            handle(&mut server_side, &state, &req).await;
            drop(server_side);
        });
        let mut out = String::new();
        client_side.read_to_string(&mut out).await.unwrap();
        task.await.unwrap();
        out
    }

    #[tokio::test]
    async fn query_is_forwarded_with_the_auth_headers_only() {
        let reply = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"data\":null}";
        let (port, bmc) = fake_bmc(reply).await;
        let req = request("POST", "/graphql", Some("remoteIp=1.2.3.4"), "{\"query\":\"{a}\"}");

        let out = relayed(&state_for(port), &req).await;

        assert!(out.starts_with("HTTP/1.1 200 OK"));
        assert!(out.contains("application/json"));
        assert!(out.ends_with("{\"data\":null}"));
        let seen = bmc.await.unwrap().to_lowercase();
        assert!(seen.starts_with("post /graphql?remoteip=1.2.3.4 http/1.1"));
        assert!(seen.contains("x-auth-token: tok"));
        assert!(!seen.contains("cookie"));
    }

    #[tokio::test]
    async fn query_reports_an_unreachable_bmc_without_details() {
        let free = TcpListener::bind(("127.0.0.1", 0)).await.unwrap().local_addr().unwrap().port();
        let out = relayed(&state_for(free), &request("GET", "/graphql", None, "")).await;
        assert!(out.starts_with("HTTP/1.1 502"));
        assert!(out.ends_with(UPSTREAM_ERROR_BODY));
    }

    #[tokio::test]
    async fn subscription_events_are_passed_on() {
        let reply = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: one\n\ndata: two\n\n";
        let (port, bmc) = fake_bmc(reply).await;
        let req = request("GET", "/graphql/subscribe", Some("query=x&trigger=event"), "");

        let out = relayed(&state_for(port), &req).await;

        assert!(out.starts_with("HTTP/1.1 200 OK"));
        assert!(out.contains("text/event-stream"));
        assert!(out.ends_with("data: one\n\ndata: two\n\n"));
        assert!(bmc.await.unwrap().starts_with("GET /graphql/subscribe?query=x&trigger=event "));
    }

    #[tokio::test]
    async fn subscription_failures_are_reported_in_band() {
        let (port, _bmc) = fake_bmc("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        let req = request("GET", "/graphql/subscribe", Some("query=x"), "");
        let out = relayed(&state_for(port), &req).await;
        assert!(out.starts_with("HTTP/1.1 200 OK"));
        assert!(out.ends_with(&error_event(PERMISSION_ERROR_BODY)));

        let free = TcpListener::bind(("127.0.0.1", 0)).await.unwrap().local_addr().unwrap().port();
        let out = relayed(&state_for(free), &req).await;
        assert!(out.ends_with(&error_event(UPSTREAM_ERROR_BODY)));
    }

    #[tokio::test]
    async fn other_requests_are_not_handled() {
        let (mut a, _b) = tokio::io::duplex(64);
        let state = state_for(1);
        assert!(!handle(&mut a, &state, &request("DELETE", "/graphql", None, "")).await);
        assert!(!handle(&mut a, &state, &request("POST", "/graphql/subscribe", None, "")).await);
    }
}
