//! Test harness: a real App on a temp dir, the real router, real sockets. No mocks.
#![allow(dead_code)]
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use gozargah_api::{ApiState, Options};
use gozargah_core::app::App;
use gozargah_core::auth::AuthStore;
use gozargah_core::store::Store;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener, UnixStream};

static N: AtomicU32 = AtomicU32::new(0);

pub struct Env {
    pub dir: PathBuf,
    pub state: ApiState,
}

pub fn env() -> Env {
    let dir = std::env::temp_dir().join(format!(
        "gzg-api-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let app = App::open(Store::new(dir.join("config.json"))).unwrap();
    let auth = Arc::new(AuthStore::open(dir.join("auth.json")).unwrap());
    let state = ApiState::new(app, auth, Options::default());
    Env { dir, state }
}

pub async fn unix(e: &Env) -> PathBuf {
    let p = e.dir.join("api.sock");
    let l = UnixListener::bind(&p).unwrap();
    tokio::spawn(gozargah_api::serve::serve_unix(e.state.clone(), l));
    p
}

pub async fn tcp(e: &Env) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(gozargah_api::serve::serve_tcp_listener(e.state.clone(), l));
    a
}

pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("not json ({e}): {}", self.body))
    }
    pub fn header(&self, n: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
    }
    pub fn error_code(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }
}

/// Minimal HTTP/1.1 client (Connection: close) over any stream.
pub async fn raw<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut s: S,
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> Resp {
    let b = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(&b);
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    // decode chunked bodies
    let body = if head.to_lowercase().contains("transfer-encoding: chunked") {
        dechunk(body)
    } else {
        body.to_string()
    };
    Resp {
        status,
        headers,
        body,
    }
}

fn dechunk(mut b: &str) -> String {
    let mut out = String::new();
    while let Some((len, rest)) = b.split_once("\r\n") {
        let n = usize::from_str_radix(len.trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        out.push_str(&rest[..n]);
        b = &rest[n + 2..];
    }
    out
}

pub async fn over_unix(p: &PathBuf, method: &str, path: &str, body: Option<Value>) -> Resp {
    raw(
        UnixStream::connect(p).await.unwrap(),
        method,
        path,
        "localhost",
        &[],
        body.as_ref(),
    )
    .await
}

pub async fn over_tcp(
    a: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Resp {
    let host = a.to_string();
    raw(
        tokio::net::TcpStream::connect(a).await.unwrap(),
        method,
        path,
        &host,
        headers,
        body.as_ref(),
    )
    .await
}

pub async fn login(a: SocketAddr, password: &str) -> String {
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"password": password})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    r.json()["token"].as_str().unwrap().to_string()
}

pub fn bearer(t: &str) -> String {
    format!("Bearer {t}")
}
