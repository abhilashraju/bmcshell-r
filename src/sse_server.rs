//! HTTPS server-sent-events endpoint (`GET /sse/journal`), the same one the Java bmcshell serves,
//! so the VS Code bmcshell extension can show the journal lines captured by `journal.start` and
//! `journal.subscribe`.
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

/// First port tried when none is given; the next ones are tried when it is taken, so a second
/// shell lands on 8444 like the extension expects.
pub const DEFAULT_PORT: u16 = 8443;
const PORT_ATTEMPTS: u16 = 10;
const BUFFERED_LINES: usize = 1024;
const MAX_CLIENTS: usize = 64;
const MAX_REQUEST_BYTES: usize = 8 * 1024;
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
/// is given. Returns the port, or the reason it could not start.
pub async fn start(port: Option<u16>, bind: Ipv4Addr) -> Result<u16, String> {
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
    let acceptor = TlsAcceptor::from(Arc::new(tls_config()?));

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
            tokio::spawn(async move {
                serve(stream, acceptor).await;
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

fn tls_config() -> Result<rustls::ServerConfig, String> {
    let names = vec!["localhost".to_string(), Ipv4Addr::LOCALHOST.to_string()];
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

async fn serve(stream: TcpStream, acceptor: TlsAcceptor) {
    let Ok(Ok(mut tls)) = tokio::time::timeout(REQUEST_TIMEOUT, acceptor.accept(stream)).await else {
        return;
    };
    let Some(target) = tokio::time::timeout(REQUEST_TIMEOUT, read_request_target(&mut tls))
        .await
        .ok()
        .flatten()
    else {
        let _ = tls.write_all(response(400, "Bad Request").as_bytes()).await;
        return;
    };
    if target != "/sse/journal" {
        let _ = tls.write_all(response(404, "Not Found").as_bytes()).await;
        return;
    }
    stream_journal(tls).await;
}

/// Reads the request head and returns the path of a `GET` request (without the query string).
async fn read_request_target<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<String> {
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 || head.len() + n > MAX_REQUEST_BYTES {
            return None;
        }
        head.extend_from_slice(&chunk[..n]);
    }
    parse_request_target(&String::from_utf8_lossy(&head))
}

fn parse_request_target(head: &str) -> Option<String> {
    let mut parts = head.lines().next()?.split_whitespace();
    let (method, target) = (parts.next()?, parts.next()?);
    (method == "GET").then(|| target.split('?').next().unwrap_or(target).to_string())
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
    fn request_target_needs_a_get() {
        assert_eq!(
            parse_request_target("GET /sse/journal?x=1 HTTP/1.1\r\nHost: a\r\n\r\n").as_deref(),
            Some("/sse/journal")
        );
        assert_eq!(parse_request_target("POST /sse/journal HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_request_target(""), None);
    }

    #[tokio::test]
    async fn streams_lines_over_tls_to_a_client() {
        let free = {
            let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let port = start(Some(free), Ipv4Addr::LOCALHOST).await.unwrap();
        assert!(start(Some(free), Ipv4Addr::UNSPECIFIED).await.is_err());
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
