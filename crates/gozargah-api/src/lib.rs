//! HTTP/WebSocket API of gozargahd (`/api/v1`). A thin shell over `gozargah_core::app::App`: every request is parsed
//! into typed values, validated by the same code the CLI uses, and answered with JSON. No endpoint takes a raw
//! system command; nothing here touches nftables or routes.
//!
//! Transports (see `serve.rs`): Unix socket (no password; file permissions + SO_PEERCRED), loopback TCP and a
//! remote TLS listener. Both TCP kinds require a session (password, and TOTP once enrolled).

pub mod auth;
pub mod error;
pub mod events_ws;
pub mod network;
pub mod ratelimit;
pub mod routes;
pub mod serve;
pub mod tls;

use std::sync::Arc;

use gozargah_core::app::App;
use gozargah_core::auth::AuthStore;

pub use routes::router;

/// How a request reached us. Decides whether a session is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Unix socket: the kernel already vouched for the caller (group `gozargah` or root).
    Unix,
    Loopback,
    Remote,
}

#[derive(Clone)]
pub struct ApiState {
    pub app: Arc<App>,
    pub auth: Arc<AuthStore>,
    pub sessions: Arc<auth::Sessions>,
    pub limiter: Arc<ratelimit::Limiter>,
    pub options: Arc<Options>,
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Directory with the built web UI; served at `/` when set.
    pub static_dir: Option<std::path::PathBuf>,
    /// Origins allowed for WebSocket and state-changing browser requests, besides the request's own host.
    pub allowed_origins: Vec<String>,
    /// Set `Secure` on the session cookie (always true behind TLS).
    pub secure_cookie: bool,
}

impl ApiState {
    pub fn new(app: Arc<App>, auth: Arc<AuthStore>, options: Options) -> Self {
        Self {
            app,
            auth,
            sessions: Arc::new(auth::Sessions::new()),
            limiter: Arc::new(ratelimit::Limiter::new()),
            options: Arc::new(options),
        }
    }
}
