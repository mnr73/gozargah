//! The three listeners. Each accepted connection gets a `ConnInfo` so the guard knows how the request arrived.
//!
//! * `serve_unix`    : `/run/gozargah/api.sock`, mode 0660, group `gozargah`; the kernel decides who may connect.
//! * `serve_tcp`     : plain TCP, refused unless the address is loopback.
//! * `serve_tls`     : rustls, for a remote address. Plain remote TCP does not exist.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::auth::ConnInfo;
use crate::{ApiState, Transport};

const MAX_CONNECTIONS: usize = 256;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

async fn handle<IO>(io: IO, app: Router, info: ConnInfo)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
        req.extensions_mut().insert(info.clone());
        let app = app.clone();
        async move { app.oneshot(req).await }
    });
    let mut b = Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    // WebSocket needs the upgrade-aware variant
    if let Err(e) = b
        .serve_connection_with_upgrades(TokioIo::new(io), svc)
        .await
    {
        tracing::debug!("api connection ended: {e}");
    }
}

pub async fn serve_unix(st: ApiState, listener: UnixListener) {
    let app = crate::router(st);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((s, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(p) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let uid = s.peer_cred().ok().map(|c| c.uid());
        let info = ConnInfo {
            transport: Transport::Unix,
            peer: None,
            uid,
        };
        let app = app.clone();
        tokio::spawn(async move {
            handle(s, app, info).await;
            drop(p);
        });
    }
}

pub async fn bind_unix(path: &Path, group: Option<u32>) -> std::io::Result<UnixListener> {
    gozargah_core::control::bind(path, group).await
}

/// Plain HTTP on loopback only.
pub async fn serve_tcp(st: ApiState, addr: SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!("plain HTTP is only allowed on a loopback address, not {addr}; use TLS for remote access");
    }
    let l = TcpListener::bind(addr).await?;
    serve_tcp_listener(st, l).await;
    Ok(())
}

pub async fn serve_tcp_listener(st: ApiState, l: TcpListener) {
    let app = crate::router(st);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((s, peer)) = l.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(p) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let info = ConnInfo {
            transport: Transport::Loopback,
            peer: Some(peer.ip()),
            uid: None,
        };
        let app = app.clone();
        tokio::spawn(async move {
            handle(s, app, info).await;
            drop(p);
        });
    }
}

pub async fn serve_tls(
    st: ApiState,
    addr: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
) -> Result<()> {
    let l = TcpListener::bind(addr).await?;
    serve_tls_listener(st, l, tls).await;
    Ok(())
}

pub async fn serve_tls_listener(st: ApiState, l: TcpListener, tls: Arc<rustls::ServerConfig>) {
    let app = crate::router(st);
    let acceptor = TlsAcceptor::from(tls);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((s, peer)) = l.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(p) = permits.clone().try_acquire_owned() else {
            continue;
        };
        // a loopback peer on the remote listener is still "remote": it arrived over the TLS door
        let info = ConnInfo {
            transport: Transport::Remote,
            peer: Some(peer.ip()),
            uid: None,
        };
        let (app, acceptor) = (app.clone(), acceptor.clone());
        tokio::spawn(async move {
            match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(s)).await {
                Ok(Ok(tls)) => handle(tls, app, info).await,
                Ok(Err(e)) => tracing::debug!("tls handshake from {peer} failed: {e}"),
                Err(_) => tracing::debug!("tls handshake from {peer} timed out"),
            }
            drop(p);
        });
    }
}
