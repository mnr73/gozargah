//! A tiny HTTP/1.1 client over the daemon's Unix socket.
//!
//! The socket needs no login (the kernel decides who may connect: mode 0660, group `gozargah`), so the desktop shell
//! talks to it directly and the web UI inside the window never sees a cookie. One request per connection
//! (`Connection: close`), read until EOF; chunked bodies are decoded.

use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE: usize = 8 * 1024 * 1024;

#[derive(Debug, PartialEq)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

#[derive(Debug)]
pub enum Error {
    /// The socket is missing or refuses connections: the service is not running.
    Unreachable(String),
    Io(String),
    Bad(String),
}

impl Error {
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Error::Unreachable(_))
    }
    pub fn message(&self) -> &str {
        match self {
            Error::Unreachable(m) | Error::Io(m) | Error::Bad(m) => m,
        }
    }
}

/// Only plain absolute paths: no spaces or control characters (they would let a caller smuggle in headers).
pub fn valid_path(path: &str) -> bool {
    path.starts_with('/') && path.len() < 2048 && path.bytes().all(|b| b > 0x20 && b != 0x7f)
}

pub fn valid_method(m: &str) -> bool {
    matches!(m, "GET" | "POST" | "PUT" | "PATCH" | "DELETE")
}

pub async fn request(
    sock: &Path,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<Response, Error> {
    if !valid_method(method) || !valid_path(path) {
        return Err(Error::Bad(format!("refused request: {method} {path}")));
    }
    let mut s = UnixStream::connect(sock)
        .await
        .map_err(|e| Error::Unreachable(format!("{}: {e}", sock.display())))?;
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept: application/json\r\n");
    let payload = body.unwrap_or("");
    if method != "GET" && method != "DELETE" {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    head.push_str("\r\n");
    let work = async {
        s.write_all(head.as_bytes()).await?;
        s.write_all(payload.as_bytes()).await?;
        s.flush().await?;
        let mut buf = Vec::new();
        (&mut s)
            .take(MAX_RESPONSE as u64)
            .read_to_end(&mut buf)
            .await?;
        Ok::<_, std::io::Error>(buf)
    };
    let buf = tokio::time::timeout(TIMEOUT, work)
        .await
        .map_err(|_| Error::Io("the service did not answer in time".into()))?
        .map_err(|e| Error::Io(e.to_string()))?;
    parse(&buf)
}

pub fn parse(buf: &[u8]) -> Result<Response, Error> {
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::Bad("incomplete response".into()))?;
    let head = std::str::from_utf8(&buf[..split]).map_err(|_| Error::Bad("bad header".into()))?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| Error::Bad("bad status line".into()))?;
    let chunked = lines.any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    let raw = &buf[split + 4..];
    let bytes = if chunked { dechunk(raw)? } else { raw.to_vec() };
    Ok(Response {
        status,
        body: String::from_utf8(bytes).map_err(|_| Error::Bad("body is not UTF-8".into()))?,
    })
}

fn dechunk(mut raw: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    loop {
        let eol = raw
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| Error::Bad("bad chunk".into()))?;
        let size_text =
            std::str::from_utf8(&raw[..eol]).map_err(|_| Error::Bad("bad chunk".into()))?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| Error::Bad("bad chunk size".into()))?;
        raw = &raw[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if raw.len() < size + 2 {
            return Err(Error::Bad("truncated chunk".into()));
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[test]
    fn parses_plain_and_chunked_bodies() {
        let r = parse(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}").unwrap();
        assert_eq!((r.status, r.body.as_str()), (200, "{}"));
        let c = parse(b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=1\r\n world\r\n0\r\n\r\n").unwrap();
        assert_eq!((c.status, c.body.as_str()), (201, "hello world"));
        assert_eq!(parse(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap().body, "");
        assert!(parse(b"HTTP/1.1 200").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").is_err());
    }

    #[test]
    fn refuses_header_injection_and_odd_methods() {
        assert!(valid_path("/api/v1/status?limit=5"));
        assert!(!valid_path("api/v1/status"));
        assert!(!valid_path("/a b"));
        assert!(!valid_path("/a\r\nX: 1"));
        assert!(valid_method("PATCH"));
        assert!(!valid_method("CONNECT"));
        assert!(!valid_method("get"));
    }

    #[tokio::test]
    async fn talks_to_a_unix_server_and_reports_an_absent_one() {
        let dir = std::env::temp_dir().join(format!("gzg-desktop-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("api.sock");
        let missing = request(&sock, "GET", "/api/v1/status", None)
            .await
            .unwrap_err();
        assert!(missing.is_unreachable(), "{missing:?}");

        let l = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut got = vec![0u8; 4096];
            let n = c.read(&mut got).await.unwrap();
            let req = String::from_utf8_lossy(&got[..n]).to_string();
            let reply = format!("{{\"saw\":{}}}", serde_json::to_string(&req).unwrap());
            let _ = c
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{reply}",
                        reply.len()
                    )
                    .as_bytes(),
                )
                .await;
        });
        let r = request(&sock, "POST", "/api/v1/rules", Some("{\"a\":1}"))
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(r.status, 200);
        let saw: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        let saw = saw["saw"].as_str().unwrap();
        assert!(saw.starts_with("POST /api/v1/rules HTTP/1.1\r\n"), "{saw}");
        assert!(
            saw.contains("Content-Length: 7\r\n") && saw.ends_with("{\"a\":1}"),
            "{saw}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
