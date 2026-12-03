//! DNS-over-HTTPS client (RFC 8484, POST, HTTP/1.1 keep-alive) over rustls.
//! Connections go either DIRECT (bypass-marked, to the server's bootstrap addresses) or THROUGH a proxy, in which
//! case the proxy receives the server NAME and does the resolving (no plain DNS is needed to reach the resolver).
//! Failure is reported, never downgraded: there is no plain-DNS code in this module.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::model::{DnsSettings, Proxy};
use crate::net::connect_marked;
use crate::upstream::{connect_via, Target, CONNECT_TIMEOUT};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohServer {
    pub host: String,
    pub port: u16,
    pub path: String,
    /// Used for direct connections; empty when `host` is an IP literal.
    pub bootstrap: Vec<IpAddr>,
}

impl DohServer {
    pub fn label(&self) -> String {
        format!("https://{}:{}{}", self.host, self.port, self.path)
    }
}

pub struct Preset {
    pub id: &'static str,
    pub host: &'static str,
    pub path: &'static str,
    pub ips: &'static [&'static str],
}

pub const PRESETS: &[Preset] = &[
    Preset {
        id: "cloudflare",
        host: "cloudflare-dns.com",
        path: "/dns-query",
        ips: &["1.1.1.1", "1.0.0.1"],
    },
    Preset {
        id: "google",
        host: "dns.google",
        path: "/dns-query",
        ips: &["8.8.8.8", "8.8.4.4"],
    },
    Preset {
        id: "quad9",
        host: "dns.quad9.net",
        path: "/dns-query",
        ips: &["9.9.9.9", "149.112.112.112"],
    },
    Preset {
        id: "adguard",
        host: "dns.adguard-dns.com",
        path: "/dns-query",
        ips: &["94.140.14.14", "94.140.15.15"],
    },
];

/// Addresses of well-known public resolvers, for the optional "block known DoH" leak guard.
pub const KNOWN_DOH_IPS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "94.140.14.14",
    "94.140.15.15",
    "208.67.222.222",
    "208.67.220.220",
    "185.228.168.9",
    "185.228.169.9",
    "76.76.2.0",
    "76.76.10.0",
    "45.90.28.0",
    "45.90.30.0",
];

pub fn parse_url(url: &str, bootstrap: &[IpAddr]) -> Result<DohServer, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("DoH URL must start with https://")?;
    let (hostport, path) = rest
        .split_once('/')
        .map(|(h, p)| (h, format!("/{p}")))
        .unwrap_or((rest, "/dns-query".into()));
    if hostport.is_empty()
        || hostport.contains(char::is_whitespace)
        || path.contains(char::is_whitespace)
        || path.contains("..")
    {
        return Err("bad DoH URL".into());
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(':') && !h.is_empty() => (
            h.trim_matches(|c| c == '[' || c == ']'),
            p.parse::<u16>().map_err(|_| "bad port in DoH URL")?,
        ),
        _ => (hostport.trim_matches(|c| c == '[' || c == ']'), 443),
    };
    if host.is_empty() {
        return Err("empty host in DoH URL".into());
    }
    let mut bs = bootstrap.to_vec();
    if let Ok(ip) = host.parse::<IpAddr>() {
        bs = vec![ip];
    }
    Ok(DohServer {
        host: host.to_string(),
        port,
        path,
        bootstrap: bs,
    })
}

/// The server selected by the settings, or a human-readable reason it is invalid.
pub fn server_for(d: &DnsSettings) -> Result<DohServer, String> {
    if d.provider == "custom" {
        let url = d
            .custom_url
            .as_deref()
            .ok_or("provider is custom but dns.custom_url is not set")?;
        let s = parse_url(url, &d.custom_bootstrap)?;
        if s.bootstrap.is_empty() {
            // fine through a proxy; direct needs addresses (checked at connect time with a clear error)
        }
        return Ok(s);
    }
    PRESETS
        .iter()
        .find(|p| p.id == d.provider)
        .map(|p| DohServer {
            host: p.host.into(),
            port: 443,
            path: p.path.into(),
            bootstrap: p.ips.iter().filter_map(|i| i.parse().ok()).collect(),
        })
        .ok_or_else(|| {
            format!(
                "unknown DNS provider {:?} (use cloudflare, google, quad9, adguard or custom)",
                d.provider
            )
        })
}

// ------------------------------------------------------------------ TLS config

fn tls_config(ca_file: Option<&str>) -> io::Result<Arc<rustls::ClientConfig>> {
    type Entry = (Option<String>, Arc<rustls::ClientConfig>);
    static CACHE: OnceLock<Mutex<Vec<Entry>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let key = ca_file.map(str::to_string);
    if let Some((_, c)) = cache.lock().unwrap().iter().find(|(k, _)| *k == key) {
        return Ok(c.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    let mut loaded = 0usize;
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(iter) = CertificateDer::pem_file_iter(path) {
            for c in iter.flatten() {
                if roots.add(c).is_ok() {
                    loaded += 1;
                }
            }
            if loaded > 0 {
                break;
            }
        }
    }
    if let Some(p) = ca_file {
        let iter = CertificateDer::pem_file_iter(p)
            .map_err(|e| io::Error::other(format!("cannot read dns.ca_file {p}: {e}")))?;
        let before = loaded;
        for c in iter.flatten() {
            if roots.add(c).is_ok() {
                loaded += 1;
            }
        }
        if loaded == before {
            return Err(io::Error::other(format!(
                "dns.ca_file {p} contains no usable certificate"
            )));
        }
    }
    if loaded == 0 {
        return Err(io::Error::other("no trusted CA certificates found (system store missing); refusing to use DoH without verification"));
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| io::Error::other(e.to_string()))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let cfg = Arc::new(cfg);
    cache.lock().unwrap().push((key, cfg.clone()));
    Ok(cfg)
}

// ------------------------------------------------------------------ client

#[derive(Debug, Clone)]
pub enum Route {
    Direct,
    Proxy(Proxy),
}

impl Route {
    pub fn key(&self) -> String {
        match self {
            Route::Direct => "direct".into(),
            Route::Proxy(p) => format!("proxy:{}", p.id),
        }
    }
}

struct Idle {
    key: String,
    stream: TlsStream<TcpStream>,
    at: Instant,
}

const IDLE_MAX: usize = 4;
const IDLE_TTL: Duration = Duration::from_secs(30);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_BODY: usize = 65_535;

#[derive(Default)]
pub struct DohClient {
    idle: Mutex<Vec<Idle>>,
}

impl DohClient {
    pub fn new() -> Self {
        Self::default()
    }

    fn take(&self, key: &str) -> Option<TlsStream<TcpStream>> {
        let mut g = self.idle.lock().unwrap();
        g.retain(|i| i.at.elapsed() < IDLE_TTL);
        g.iter()
            .position(|i| i.key == key)
            .map(|p| g.remove(p).stream)
    }

    fn give(&self, key: String, stream: TlsStream<TcpStream>) {
        let mut g = self.idle.lock().unwrap();
        if g.len() >= IDLE_MAX {
            g.remove(0);
        }
        g.push(Idle {
            key,
            stream,
            at: Instant::now(),
        });
    }

    pub fn drop_idle(&self) {
        self.idle.lock().unwrap().clear();
    }

    async fn dial(
        &self,
        server: &DohServer,
        route: &Route,
        ca_file: Option<&str>,
    ) -> io::Result<TlsStream<TcpStream>> {
        let tcp = match route {
            Route::Proxy(p) => {
                connect_via(p, &Target::Domain(server.host.clone(), server.port)).await?
            }
            Route::Direct => {
                if server.bootstrap.is_empty() {
                    return Err(io::Error::other(format!("no bootstrap address for {}: set dns.custom_bootstrap or route DNS through a proxy", server.host)));
                }
                let mut last = None;
                let mut got = None;
                for ip in &server.bootstrap {
                    match connect_marked(SocketAddr::new(*ip, server.port), CONNECT_TIMEOUT).await {
                        Ok(s) => {
                            got = Some(s);
                            break;
                        }
                        Err(e) => last = Some(e),
                    }
                }
                got.ok_or_else(|| {
                    last.unwrap_or_else(|| io::Error::other("no address to connect to"))
                })?
            }
        };
        tcp.set_nodelay(true).ok();
        let name = match server.host.parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => ServerName::try_from(server.host.clone())
                .map_err(|e| io::Error::other(format!("bad server name: {e}")))?,
        };
        let conn = TlsConnector::from(tls_config(ca_file)?);
        tokio::time::timeout(EXCHANGE_TIMEOUT, conn.connect(name, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))?
    }

    /// One DNS exchange. `wire` is sent with ID 0 (RFC 8484) and the caller's ID is put back on the reply.
    pub async fn query(
        &self,
        server: &DohServer,
        route: &Route,
        ca_file: Option<&str>,
        wire: &[u8],
    ) -> io::Result<Vec<u8>> {
        let key = format!("{}|{}:{}", route.key(), server.host, server.port);
        let id = [
            wire.first().copied().unwrap_or(0),
            wire.get(1).copied().unwrap_or(0),
        ];
        let mut body = wire.to_vec();
        if body.len() >= 2 {
            body[0] = 0;
            body[1] = 0;
        }
        // a pooled connection may have been closed by the server: retry exactly once on a fresh one
        for attempt in 0..2 {
            let (mut s, reused) = match (attempt, self.take(&key)) {
                (0, Some(s)) => (s, true),
                _ => (self.dial(server, route, ca_file).await?, false),
            };
            match tokio::time::timeout(EXCHANGE_TIMEOUT, exchange(&mut s, server, &body)).await {
                Ok(Ok((mut reply, keep))) => {
                    if keep {
                        self.give(key, s);
                    }
                    if reply.len() >= 2 {
                        reply[0] = id[0];
                        reply[1] = id[1];
                    }
                    return Ok(reply);
                }
                Ok(Err(e)) if reused => {
                    tracing::debug!("pooled DoH connection failed ({e}); retrying on a new one");
                }
                Ok(Err(e)) => return Err(e),
                Err(_) if reused => {}
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "DoH request timed out",
                    ))
                }
            }
        }
        Err(io::Error::other("DoH request failed twice"))
    }
}

async fn exchange(
    s: &mut TlsStream<TcpStream>,
    server: &DohServer,
    body: &[u8],
) -> io::Result<(Vec<u8>, bool)> {
    let host_hdr = if server.port == 443 {
        server.host.clone()
    } else {
        format!("{}:{}", server.host, server.port)
    };
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        server.path,
        body.len()
    );
    s.write_all(head.as_bytes()).await?;
    s.write_all(body).await?;
    s.flush().await?;
    read_response(s).await
}

/// Parse one HTTP/1.1 response (Content-Length or chunked). Returns (body, connection can be reused).
async fn read_response<R: AsyncReadExt + Unpin>(r: &mut R) -> io::Result<(Vec<u8>, bool)> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 16 * 1024 {
            return Err(io::Error::other("DoH response header too large"));
        }
        let n = r.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "DoH server closed the connection",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let code: u16 = status
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| io::Error::other(format!("bad HTTP status line: {status}")))?;
    let mut clen: Option<usize> = None;
    let mut chunked = false;
    let mut close = status.starts_with("HTTP/1.0");
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase());
            match k.as_str() {
                "content-length" => clen = v.parse().ok(),
                "transfer-encoding" => chunked = v.contains("chunked"),
                "connection" => close |= v.contains("close"),
                _ => {}
            }
        }
    }
    if code != 200 {
        return Err(io::Error::other(format!("DoH server answered HTTP {code}")));
    }
    let mut body: Vec<u8> = buf[hdr_end..].to_vec();
    if chunked {
        let out = read_chunked(r, &mut body).await?;
        return Ok((out, !close));
    }
    match clen {
        Some(n) if n <= MAX_BODY => {
            while body.len() < n {
                let k = r.read(&mut tmp).await?;
                if k == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "DoH body truncated",
                    ));
                }
                body.extend_from_slice(&tmp[..k]);
            }
            body.truncate(n);
            Ok((body, !close))
        }
        Some(_) => Err(io::Error::other("DoH response too large")),
        None => {
            // no length: read to EOF, connection cannot be reused
            loop {
                let k = r.read(&mut tmp).await?;
                if k == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..k]);
                if body.len() > MAX_BODY {
                    return Err(io::Error::other("DoH response too large"));
                }
            }
            Ok((body, false))
        }
    }
}

async fn read_chunked<R: AsyncReadExt + Unpin>(
    r: &mut R,
    pending: &mut Vec<u8>,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        // find the size line
        let line_end = loop {
            if let Some(p) = pending.windows(2).position(|w| w == b"\r\n") {
                break p;
            }
            let k = r.read(&mut tmp).await?;
            if k == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "chunked body truncated",
                ));
            }
            pending.extend_from_slice(&tmp[..k]);
        };
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&pending[..line_end])
                .split(';')
                .next()
                .unwrap_or("")
                .trim(),
            16,
        )
        .map_err(|_| io::Error::other("bad chunk size"))?;
        pending.drain(..line_end + 2);
        if size == 0 {
            // trailing CRLF (and optional trailers, which we do not support): consume what has arrived
            return Ok(out);
        }
        if out.len() + size > MAX_BODY {
            return Err(io::Error::other("DoH response too large"));
        }
        while pending.len() < size + 2 {
            let k = r.read(&mut tmp).await?;
            if k == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "chunked body truncated",
                ));
            }
            pending.extend_from_slice(&tmp[..k]);
        }
        out.extend_from_slice(&pending[..size]);
        pending.drain(..size + 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_valid_and_unique() {
        let mut ids = std::collections::HashSet::new();
        for p in PRESETS {
            assert!(ids.insert(p.id));
            let d = DnsSettings {
                provider: p.id.into(),
                ..Default::default()
            };
            let s = server_for(&d).unwrap();
            assert_eq!(
                (s.host.as_str(), s.port, s.path.as_str()),
                (p.host, 443, p.path)
            );
            assert_eq!(s.bootstrap.len(), p.ips.len());
        }
        for ip in KNOWN_DOH_IPS {
            assert!(ip.parse::<IpAddr>().is_ok(), "{ip}");
        }
    }

    #[test]
    fn url_parsing() {
        let s = parse_url(
            "https://doh.example.org:8443/dns-query",
            &["10.0.0.1".parse().unwrap()],
        )
        .unwrap();
        assert_eq!(
            (s.host.as_str(), s.port, s.path.as_str(), s.bootstrap.len()),
            ("doh.example.org", 8443, "/dns-query", 1)
        );
        assert_eq!(
            parse_url("https://doh.example.org", &[]).unwrap().path,
            "/dns-query"
        );
        let ip = parse_url("https://1.1.1.1/dns-query", &[]).unwrap();
        assert_eq!(ip.bootstrap, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            parse_url("https://[2606:4700::1111]:443/dns-query", &[])
                .unwrap()
                .host,
            "2606:4700::1111"
        );
        for bad in [
            "http://x/dns-query",
            "https://",
            "https://a b/c",
            "https://h:99999/",
            "ftp://h",
            "https://h/../x",
        ] {
            assert!(parse_url(bad, &[]).is_err(), "{bad}");
        }
    }

    #[test]
    fn server_selection_errors_are_actionable() {
        let mut d = DnsSettings {
            provider: "nope".into(),
            ..Default::default()
        };
        assert!(server_for(&d).unwrap_err().contains("unknown DNS provider"));
        d.provider = "custom".into();
        assert!(server_for(&d).unwrap_err().contains("custom_url"));
        d.custom_url = Some("https://dns.example/q".into());
        assert_eq!(server_for(&d).unwrap().path, "/q");
    }

    async fn parse(raw: &[u8]) -> io::Result<(Vec<u8>, bool)> {
        let mut c = std::io::Cursor::new(raw.to_vec());
        struct R<'a>(&'a mut std::io::Cursor<Vec<u8>>);
        impl tokio::io::AsyncRead for R<'_> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                b: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                let mut tmp = vec![0u8; b.remaining().min(7)]; // tiny reads exercise reassembly
                let n = std::io::Read::read(&mut *self.0, &mut tmp)?;
                b.put_slice(&tmp[..n]);
                std::task::Poll::Ready(Ok(()))
            }
        }
        read_response(&mut R(&mut c)).await
    }

    #[tokio::test]
    async fn http_response_parsing() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 5\r\n\r\nHELLO";
        assert_eq!(parse(ok).await.unwrap(), (b"HELLO".to_vec(), true));
        let close = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi";
        assert_eq!(parse(close).await.unwrap(), (b"hi".to_vec(), false));
        let http10 = b"HTTP/1.0 200 OK\r\n\r\nbody";
        assert_eq!(parse(http10).await.unwrap(), (b"body".to_vec(), false));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n4;ext=1\r\ndefg\r\n0\r\n\r\n";
        assert_eq!(parse(chunked).await.unwrap(), (b"abcdefg".to_vec(), true));
        assert!(
            parse(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap_err()
                .to_string()
                .contains("502")
        );
        assert!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
            .await
            .is_err());
        assert!(
            parse(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n")
                .await
                .is_err()
        );
        assert!(parse(b"garbage").await.is_err());
        assert!(
            parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n")
                .await
                .is_err()
        );
    }

    #[test]
    fn missing_custom_ca_is_a_clear_error_not_a_silent_skip() {
        let e = tls_config(Some("/nonexistent/ca.pem")).unwrap_err();
        assert!(e.to_string().contains("dns.ca_file"), "{e}");
    }
}
