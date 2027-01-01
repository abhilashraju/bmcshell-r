//! HTTPS server the Java bmcshell also runs:
//! - `GET /sse/journal`, a server-sent-events stream of the journal lines captured by
//!   `journal.start` and `journal.subscribe`, for the VS Code bmcshell extension;
//! - `GET|POST /graphql` and `GET /graphql/subscribe`, relayed to the BMC (see [`crate::graphql_relay`]).
//!
//! The listener binds to one address (127.0.0.1 unless told otherwise, never 0.0.0.0) and uses a
//! self-signed certificate generated at start-up.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::graphql_relay;
use crate::state::SharedState;

/// First port tried when none is given; the next ones are tried when it is taken, so a second
/// shell lands on 8444 like the extension expects.
pub const DEFAULT_PORT: u16 = 8443;
const PORT_ATTEMPTS: u16 = 10;
const BUFFERED_LINES: usize = 1024;
const MAX_CLIENTS: usize = 64;
const MAX_REQUEST_BYTES: usize = 8 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const KEEP_ALIVE: Duration = Duration::from_secs(15);

struct Hub {
    lines: broadcast::Sender<String>,
    filters: RwLock<Vec<String>>,
    enabled: AtomicBool,
    clients: AtomicUsize,
    port: AtomicU16,
}

fn hub() -> &'static Hub {
    static HUB: OnceLock<Hub> = OnceLock::new();
    HUB.get_or_init(|| Hub {
        lines: broadcast::channel(BUFFERED_LINES).0,
        filters: RwLock::new(vec!["*".to_string()]),
        enabled: AtomicBool::new(true),
        clients: AtomicUsize::new(0),
        port: AtomicU16::new(0),
    })
}

/// Sends a journal line to every connected client, if streaming is on and a filter matches.
pub fn broadcast_line(line: &str) {
    let hub = hub();
    if !hub.enabled.load(Ordering::Relaxed) {
        return;
    }
    let line = line.replace(['\r', '\n'], "");
    let pass = hub.filters.read().map(|f| matches_any(&f, &line)).unwrap_or(true);
    if pass {
        // Errors only mean that nobody is listening.
        let _ = hub.lines.send(line);
    }
}

/// Only lines containing one of `patterns` (case-insensitive, `*` at either end ignored) are
/// streamed; `*` alone lets everything through.
pub fn set_filters(patterns: Vec<String>) {
    if let Ok(mut f) = hub().filters.write() {
        *f = if patterns.is_empty() { vec!["*".to_string()] } else { patterns };
    }
}

pub fn filters() -> Vec<String> {
    hub().filters.read().map(|f| f.clone()).unwrap_or_default()
}

pub fn set_enabled(enabled: bool) {
    hub().enabled.store(enabled, Ordering::Relaxed);
}

pub fn is_enabled() -> bool {
    hub().enabled.load(Ordering::Relaxed)
}

pub fn client_count() -> usize {
    hub().clients.load(Ordering::Relaxed)
}

/// The port the endpoint listens on, or `None` when it is not running.
pub fn port() -> Option<u16> {
    match hub().port.load(Ordering::Relaxed) {
        0 => None,
        p => Some(p),
    }
}

fn matches_any(filters: &[String], line: &str) -> bool {
    let lower = line.to_lowercase();
    filters.iter().any(|f| {
        let needle = f.trim_matches('*');
        needle.is_empty() || lower.contains(&needle.to_lowercase())
    })
}

/// Starts the endpoint on `bind`:`port`, or on the first free port from [`DEFAULT_PORT`] when none
/// is given. GraphQL requests are relayed to the machine in `state`. Returns the port, or the
/// reason it could not start.
pub async fn start(port: Option<u16>, bind: Ipv4Addr, state: SharedState) -> Result<u16, String> {
    if bind.is_unspecified() {
        return Err("refusing to listen on all interfaces (0.0.0.0)".to_string());
    }
    let candidates: Vec<u16> = match port {
        Some(p) => vec![p],
        None => (DEFAULT_PORT..DEFAULT_PORT + PORT_ATTEMPTS).collect(),
    };
    let mut listener = None;
    for p in candidates {
        if let Ok(l) = TcpListener::bind((bind, p)).await {
            listener = Some((l, p));
            break;
        }
    }
    let Some((listener, port)) = listener else {
        return Err("no free port to listen on".to_string());
    };
    let acceptor = TlsAcceptor::from(Arc::new(tls_config(bind)?));

    hub().port.store(port, Ordering::Relaxed);
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                continue; // too many clients: drop the connection
            };
            let acceptor = acceptor.clone();
            let state = state.clone();
            tokio::spawn(async move {
                serve(stream, acceptor, state).await;
                drop(permit);
            });
        }
    });
    Ok(port)
}

/// The `ring` provider has no post-quantum key exchange, which is what its deprecation is
/// about; it is enough for a local, self-signed endpoint.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls_config(bind: Ipv4Addr) -> Result<rustls::ServerConfig, String> {
    let mut names = vec!["localhost".to_string(), Ipv4Addr::LOCALHOST.to_string()];
    if !bind.is_loopback() {
        names.push(bind.to_string());
    }
    let key_pair = rcgen::generate_simple_self_signed(names).map_err(|_| "cannot create a TLS certificate")?;
    let cert = key_pair.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.signing_key.serialize_der());
    rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| "TLS 1.2/1.3 is not available")?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .map_err(|_| "cannot use the TLS certificate".to_string())
}

async fn serve(stream: TcpStream, acceptor: TlsAcceptor, state: SharedState) {
    let Ok(Ok(mut tls)) = tokio::time::timeout(REQUEST_TIMEOUT, acceptor.accept(stream)).await else {
        return;
    };
    let req = match tokio::time::timeout(REQUEST_TIMEOUT, read_request(&mut tls)).await {
        Ok(Ok(req)) => req,
        Ok(Err((code, reason))) => {
            let _ = tls.write_all(response(code, reason).as_bytes()).await;
            return;
        }
        Err(_) => return,
    };
    if req.method == "GET" && req.path == "/sse/journal" {
        stream_journal(tls).await;
    } else if !graphql_relay::handle(&mut tls, &state, &req).await {
        let _ = tls.write_all(response(404, "Not Found").as_bytes()).await;
    }
}

/// A request as far as the server cares: the path and query string are split, header names are
/// lower case.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Reads a request with a `Content-Length` body of at most [`MAX_BODY_BYTES`]. The error is the
/// status to answer with.
async fn read_request<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Request, (u16, &'static str)> {
    const BAD: (u16, &str) = (400, "Bad Request");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = stream.read(&mut chunk).await.map_err(|_| BAD)?;
        if n == 0 || buf.len() + n > MAX_REQUEST_BYTES {
            return Err(BAD);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let mut req = parse_head(&String::from_utf8_lossy(&buf[..head_end])).ok_or(BAD)?;
    let header = |name: &str| req.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
    if header("transfer-encoding").is_some() {
        return Err((501, "Not Implemented"));
    }
    let length: usize = match header("content-length") {
        Some(v) => v.parse().map_err(|_| BAD)?,
        None => 0,
    };
    if length > MAX_BODY_BYTES {
        return Err((413, "Payload Too Large"));
    }
    let mut body = buf.split_off(head_end);
    body.truncate(length);
    while body.len() < length {
        let n = stream.read(&mut chunk).await.map_err(|_| BAD)?;
        if n == 0 {
            return Err(BAD);
        }
        body.extend_from_slice(&chunk[..n.min(length - body.len())]);
    }
    req.body = body;
    Ok(req)
}

/// Parses the request line and the headers of a request head.
fn parse_head(head: &str) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split_whitespace();
    let (method, target) = (parts.next()?, parts.next()?);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (target, None),
    };
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_lowercase(), v.trim().to_string()))
        .collect();
    Some(Request {
        method: method.to_string(),
        path: path.to_string(),
        query,
        headers,
        body: Vec::new(),
    })
}

fn response(code: u16, reason: &str) -> String {
    format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reason}",
        reason.len()
    )
}

async fn stream_journal<S: AsyncReadExt + AsyncWriteExt + Unpin>(mut stream: S) {
    let hub = hub();
    // Subscribed first so no line is missed between the greeting and the loop.
    let mut lines = hub.lines.subscribe();
    hub.clients.fetch_add(1, Ordering::Relaxed);

    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
    let mut alive = stream.write_all(head.as_bytes()).await.is_ok()
        && stream.write_all(event("Connected to journal stream").as_bytes()).await.is_ok()
        && stream.flush().await.is_ok();

    let mut tick = tokio::time::interval(KEEP_ALIVE);
    let mut discard = [0u8; 256];
    while alive {
        let out = tokio::select! {
            recv = lines.recv() => match recv {
                Ok(line) => event(&line),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = tick.tick() => ": keep-alive\n\n".to_string(),
            // The client sends nothing more; a read ending means it went away.
            read = stream.read(&mut discard) => match read {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            },
        };
        alive = stream.write_all(out.as_bytes()).await.is_ok() && stream.flush().await.is_ok();
    }
    hub.clients.fetch_sub(1, Ordering::Relaxed);
}

fn event(data: &str) -> String {
    format!("data: {}\n\n", data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_match_case_insensitively_and_ignore_edge_stars() {
        let f = |p: &[&str]| p.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(matches_any(&f(&["*"]), "anything"));
        assert!(matches_any(&f(&["*error*"]), "A Fatal ERROR here"));
        assert!(!matches_any(&f(&["*error*"]), "all fine"));
        assert!(matches_any(&f(&["warn", "error"]), "an error"));
    }

    #[test]
    fn request_head_is_split_into_path_query_and_headers() {
        let req = parse_head("POST /graphql?a=1&b=2 HTTP/1.1\r\nHost: a\r\nX-Auth-Token: t\r\n\r\n").unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/graphql");
        assert_eq!(req.query.as_deref(), Some("a=1&b=2"));
        assert!(req.headers.contains(&("x-auth-token".to_string(), "t".to_string())));
        assert!(parse_head("GET /sse/journal HTTP/1.1\r\n\r\n").unwrap().query.is_none());
        assert!(parse_head("").is_none());
    }

    #[tokio::test]
    async fn request_body_follows_the_content_length() {
        let raw = b"POST /graphql HTTP/1.1\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        let req = read_request(&mut &raw[..]).await.unwrap();
        assert_eq!(req.body, b"hello");

        let raw = b"POST /graphql HTTP/1.1\r\nContent-Length: 9999999\r\n\r\n";
        assert_eq!(read_request(&mut &raw[..]).await.unwrap_err().0, 413);
        let raw = b"POST /graphql HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(read_request(&mut &raw[..]).await.unwrap_err().0, 501);
        let raw = b"POST /graphql HTTP/1.1\r\nContent-Length: 5\r\n\r\nhe";
        assert_eq!(read_request(&mut &raw[..]).await.unwrap_err().0, 400);
    }

    #[tokio::test]
    async fn streams_lines_over_tls_to_a_client() {
        let free = {
            let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let state = crate::state::new_shared_state(crate::state::AppState::default());
        let port = start(Some(free), Ipv4Addr::LOCALHOST, state.clone()).await.unwrap();
        assert!(start(Some(free), Ipv4Addr::UNSPECIFIED, state).await.is_err());
        assert_eq!(super::port(), Some(port));

        let verifier = Arc::new(AcceptAnyCert);
        let config = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(b"GET /sse/journal HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();

        let mut seen = String::new();
        let mut buf = [0u8; 512];
        while !seen.contains("Connected to journal stream") {
            let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await.unwrap().unwrap();
            seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        assert!(seen.starts_with("HTTP/1.1 200 OK"));
        assert!(seen.contains("text/event-stream"));

        broadcast_line("hello\nworld");
        while !seen.contains("data: helloworld\n\n") {
            let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await.unwrap().unwrap();
            seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    }

    #[derive(Debug)]
    struct AcceptAnyCert;

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}
