//! Sessions, the request guard and the `/auth/*` endpoints.
//!
//! * Unix socket: trusted (file mode 0660 + group `gozargah` decide who can connect), no session.
//! * Loopback / remote TCP: a session is required for everything except `/auth/login`, `/auth/info`, the OpenAPI
//!   document and the static UI. Until a password exists every protected call answers `setup_required`; the
//!   password can only be set through the Unix socket (`gzg auth set-password`), never over the network.
//! * Remote additionally requires TOTP to be enrolled before anybody can log in.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use gozargah_core::auth::random_token;
use ring::digest;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::error::{ApiError, ApiResult};
use crate::routes::ApiJson;
use crate::{ApiState, Transport};

pub const COOKIE: &str = "gzg_session";
pub const IDLE: Duration = Duration::from_secs(2 * 3600);
pub const ABSOLUTE: Duration = Duration::from_secs(24 * 3600);
const MAX_SESSIONS: usize = 64;

/// Per connection, put into request extensions by the accept loop.
#[derive(Debug, Clone)]
pub struct ConnInfo {
    pub transport: Transport,
    pub peer: Option<IpAddr>,
    /// Unix peer uid (SO_PEERCRED), for the log.
    pub uid: Option<u32>,
}

/// Who is calling; attached by the guard for handlers and the WebSocket.
#[derive(Debug, Clone)]
pub struct Principal {
    pub transport: Transport,
    pub peer: Option<IpAddr>,
    /// The session token when the caller logged in.
    pub token: Option<String>,
}

struct Session {
    created: Instant,
    last: Instant,
}

#[derive(Default)]
pub struct Sessions {
    inner: Mutex<HashMap<[u8; 32], Session>>,
}

fn digest_of(token: &str) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

impl Sessions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Only a hash of the token is kept in memory.
    pub fn create(&self, now: Instant) -> String {
        let token = random_token();
        let mut m = self.inner.lock().unwrap();
        m.retain(|_, s| live(s, now));
        if m.len() >= MAX_SESSIONS {
            if let Some(oldest) = m.iter().min_by_key(|(_, s)| s.last).map(|(k, _)| *k) {
                m.remove(&oldest);
            }
        }
        m.insert(
            digest_of(&token),
            Session {
                created: now,
                last: now,
            },
        );
        token
    }

    /// Valid and not expired; counts as activity.
    pub fn check(&self, token: &str, now: Instant) -> bool {
        let mut m = self.inner.lock().unwrap();
        let k = digest_of(token);
        match m.get_mut(&k) {
            Some(s) if live(s, now) => {
                s.last = now;
                true
            }
            Some(_) => {
                m.remove(&k);
                false
            }
            None => false,
        }
    }

    pub fn revoke(&self, token: &str) {
        self.inner.lock().unwrap().remove(&digest_of(token));
    }

    pub fn revoke_all(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn live(s: &Session, now: Instant) -> bool {
    now.duration_since(s.last) < IDLE && now.duration_since(s.created) < ABSOLUTE
}

/// `Authorization: Bearer <token>` wins over the cookie. The bool says the token came from the cookie.
pub fn token_from(h: &HeaderMap) -> Option<(String, bool)> {
    if let Some(v) = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(t) = v.strip_prefix("Bearer ") {
            return Some((t.trim().to_string(), false));
        }
    }
    let c = h.get(header::COOKIE)?.to_str().ok()?;
    c.split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| (v.to_string(), true))
}

/// Same-origin test for browsers: the Origin header must name the host the request was sent to, or be listed.
pub fn origin_ok(origin: &str, host: Option<&str>, allowed: &[String]) -> bool {
    if allowed.iter().any(|a| a.eq_ignore_ascii_case(origin)) {
        return true;
    }
    let authority = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"));
    match (authority, host) {
        (Some(a), Some(h)) => !a.is_empty() && a.eq_ignore_ascii_case(h),
        _ => false,
    }
}

pub fn set_cookie(token: &str, secure: bool) -> String {
    format!(
        "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/api; Max-Age={}{}",
        ABSOLUTE.as_secs(),
        if secure { "; Secure" } else { "" }
    )
}

pub fn clear_cookie(secure: bool) -> String {
    format!(
        "{COOKIE}=; HttpOnly; SameSite=Strict; Path=/api; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}

fn is_public(path: &str) -> bool {
    !path.starts_with("/api/")
        || matches!(
            path,
            "/api/v1/auth/login" | "/api/v1/auth/info" | "/api/v1/openapi.yaml"
        )
}

fn is_safe(m: &Method) -> bool {
    matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// The guard in front of every route.
pub async fn guard(State(st): State<ApiState>, mut req: Request, next: Next) -> Response {
    let info = req
        .extensions()
        .get::<ConnInfo>()
        .cloned()
        .unwrap_or(ConnInfo {
            transport: Transport::Remote, // no info = treat as the least trusted
            peer: None,
            uid: None,
        });
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    let mut principal = Principal {
        transport: info.transport,
        peer: info.peer,
        token: None,
    };

    if info.transport != Transport::Unix {
        // a browser always sends Origin on WebSocket and cross-site requests; a foreign one is refused outright
        if let Some(o) = &origin {
            if !origin_ok(o, host.as_deref(), &st.options.allowed_origins) {
                return ApiError::forbidden("cross-origin request refused").into_response();
            }
        }
        if !is_public(&path) {
            let info_a = st.auth.info();
            if !info_a.password_set {
                return ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "setup_required",
                    "no password is set: run `gzg auth set-password` on this machine first",
                )
                .into_response();
            }
            let Some((token, from_cookie)) = token_from(req.headers()) else {
                return ApiError::unauthorized("login required").into_response();
            };
            if !st.sessions.check(&token, Instant::now()) {
                return ApiError::unauthorized("session expired or invalid").into_response();
            }
            // CSRF: a cookie-authenticated change must come from our own page
            if from_cookie && !is_safe(&method) && origin.is_none() {
                return ApiError::forbidden("state-changing requests need an Origin header")
                    .into_response();
            }
            principal.token = Some(token);
        }
    }
    req.extensions_mut().insert(principal);

    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    if path.starts_with("/api/") {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    } else {
        h.entry(header::CONTENT_SECURITY_POLICY).or_insert(HeaderValue::from_static(
            "default-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
        ));
    }
    resp
}

// ------------------------------------------------------------------ endpoints

fn principal_of(parts: &axum::http::Extensions) -> Principal {
    parts.get::<Principal>().cloned().unwrap_or(Principal {
        transport: Transport::Remote,
        peer: None,
        token: None,
    })
}

#[derive(Deserialize)]
pub struct Login {
    pub password: String,
    #[serde(default)]
    pub totp: Option<String>,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Public. What a login form needs to know, and whether the caller already has a valid session.
pub async fn info(State(st): State<ApiState>, req: Request) -> Json<Value> {
    let a = st.auth.info();
    let transport = req.extensions().get::<ConnInfo>().map(|c| c.transport);
    let authenticated = match transport {
        Some(Transport::Unix) => true,
        _ => token_from(req.headers()).is_some_and(|(t, _)| st.sessions.check(&t, Instant::now())),
    };
    Json(json!({
        "password_set": a.password_set,
        "totp_enabled": a.totp_enabled,
        "authenticated": authenticated,
        "transport": match transport { Some(Transport::Unix) => "unix", Some(Transport::Loopback) => "loopback", _ => "remote" },
        "api_version": 1,
    }))
}

pub async fn login(State(st): State<ApiState>, req: Request) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    let info = parts.extensions.get::<ConnInfo>().cloned();
    let transport = info.as_ref().map_or(Transport::Remote, |i| i.transport);
    let peer = info
        .as_ref()
        .and_then(|i| i.peer)
        .unwrap_or(IpAddr::from([0, 0, 0, 0]));
    let ApiJson(l): ApiJson<Login> = ApiJson::extract(Request::from_parts(parts, body)).await?;
    if transport == Transport::Unix {
        return Err(ApiError::invalid("the Unix socket needs no login"));
    }
    let a = st.auth.info();
    if !a.password_set {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "setup_required",
            "no password is set: run `gzg auth set-password` on this machine first",
        ));
    }
    if transport == Transport::Remote && !a.totp_enabled {
        return Err(ApiError::forbidden(
            "remote access requires TOTP: enrol it first (`gzg auth totp-enroll`)",
        ));
    }
    let now = Instant::now();
    if let Err(wait) = st.limiter.check(peer, now) {
        let mut e = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("too many failed attempts; try again in {wait} s"),
        );
        e.retry_after = Some(wait);
        return Err(e);
    }
    // both factors are always evaluated, and one generic answer is given, so the reply never says which part was wrong
    let pw_ok = st.auth.verify_password(&l.password);
    let totp_ok = st.auth.verify_totp(l.totp.as_deref(), now_secs());
    if !(pw_ok && totp_ok) {
        st.limiter.failure(peer, now);
        tracing::warn!("api login failed from {peer}");
        return Err(ApiError::unauthorized("invalid credentials"));
    }
    st.limiter.success(peer);
    let token = st.sessions.create(now);
    tracing::info!("api login from {peer} ({transport:?})");
    let mut resp = Json(json!({"token": token, "expires_in": ABSOLUTE.as_secs()})).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&set_cookie(&token, st.options.secure_cookie)).unwrap(),
    );
    Ok(resp)
}

pub async fn logout(State(st): State<ApiState>, req: Request) -> Response {
    if let Some(t) = principal_of(req.extensions()).token {
        st.sessions.revoke(&t);
    }
    let mut resp = Json(json!({"ok": true})).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&clear_cookie(st.options.secure_cookie)).unwrap(),
    );
    resp
}

#[derive(Deserialize)]
pub struct PasswordChange {
    #[serde(default)]
    pub current_password: Option<String>,
    pub new_password: String,
}

/// Over the network the current password is required again (a stolen session cannot lock the owner out).
async fn require_current(
    st: &ApiState,
    p: &Principal,
    current: Option<&str>,
) -> Result<(), ApiError> {
    if p.transport == Transport::Unix {
        return Ok(());
    }
    let ip = p.peer.unwrap_or(IpAddr::from([0, 0, 0, 0]));
    let now = Instant::now();
    if let Err(wait) = st.limiter.check(ip, now) {
        let mut e = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many failed attempts",
        );
        e.retry_after = Some(wait);
        return Err(e);
    }
    if current.is_some_and(|c| st.auth.verify_password(c)) {
        st.limiter.success(ip);
        Ok(())
    } else {
        st.limiter.failure(ip, now);
        Err(ApiError::forbidden("current_password is missing or wrong"))
    }
}

pub async fn set_password(State(st): State<ApiState>, req: Request) -> ApiResult<Value> {
    let p = principal_of(req.extensions());
    let ApiJson(b): ApiJson<PasswordChange> = ApiJson::extract(req).await?;
    if st.auth.info().password_set {
        require_current(&st, &p, b.current_password.as_deref()).await?;
    } else if p.transport != Transport::Unix {
        return Err(ApiError::forbidden(
            "the first password can only be set on this machine (Unix socket)",
        ));
    }
    st.auth
        .set_password(&b.new_password)
        .map_err(|e| ApiError::invalid(e.to_string()))?;
    st.sessions.revoke_all();
    Ok(Json(json!({"ok": true, "sessions_revoked": true})))
}

pub async fn totp_enroll(State(st): State<ApiState>) -> ApiResult<Value> {
    let (secret, uri) = st
        .auth
        .totp_enroll("admin")
        .map_err(|e| ApiError::invalid(e.to_string()))?;
    Ok(Json(
        json!({"secret": secret, "otpauth_uri": uri, "enforced": false,
        "next": "POST /auth/totp/confirm with a code from your app; it is not required until then"}),
    ))
}

#[derive(Deserialize)]
pub struct CodeBody {
    pub code: String,
}

pub async fn totp_confirm(
    State(st): State<ApiState>,
    ApiJson(b): ApiJson<CodeBody>,
) -> ApiResult<Value> {
    st.auth
        .totp_confirm(&b.code, now_secs())
        .map_err(|e| ApiError::invalid(e.to_string()))?;
    Ok(Json(json!({"totp_enabled": true})))
}

#[derive(Deserialize)]
pub struct DisableBody {
    #[serde(default)]
    pub current_password: Option<String>,
}

pub async fn totp_disable(State(st): State<ApiState>, req: Request) -> ApiResult<Value> {
    let p = principal_of(req.extensions());
    let ApiJson(b): ApiJson<DisableBody> = ApiJson::extract(req).await?;
    require_current(&st, &p, b.current_password.as_deref()).await?;
    st.auth
        .totp_disable()
        .map_err(|e| ApiError::invalid(e.to_string()))?;
    Ok(Json(json!({"totp_enabled": false})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_expire_idle_and_absolute_and_can_be_revoked() {
        let s = Sessions::new();
        let t0 = Instant::now();
        let a = s.create(t0);
        assert!(s.check(&a, t0 + Duration::from_secs(60)));
        assert!(!s.check("not-a-token", t0));
        // idle: 2 h without use
        let b = s.create(t0);
        assert!(!s.check(&b, t0 + IDLE + Duration::from_secs(1)));
        // absolute: kept alive by use, still ends after 24 h
        let c = s.create(t0);
        let mut t = t0;
        while t < t0 + ABSOLUTE - Duration::from_secs(3600) {
            t += Duration::from_secs(3600);
            assert!(s.check(&c, t));
        }
        assert!(!s.check(&c, t0 + ABSOLUTE + Duration::from_secs(1)));
        let d = s.create(t0);
        s.revoke(&d);
        assert!(!s.check(&d, t0));
    }

    #[test]
    fn only_a_hash_is_stored_and_the_table_is_bounded() {
        let s = Sessions::new();
        let t0 = Instant::now();
        let first = s.create(t0);
        for i in 0..MAX_SESSIONS + 10 {
            s.create(t0 + Duration::from_millis(i as u64 + 1));
        }
        assert!(s.len() <= MAX_SESSIONS);
        assert!(
            !s.check(&first, t0 + Duration::from_secs(1)),
            "oldest is evicted first"
        );
        assert!(!format!("{:?}", s.inner.lock().unwrap().keys().next()).contains(&first));
    }

    #[test]
    fn origin_must_match_host_or_be_listed() {
        assert!(origin_ok(
            "http://127.0.0.1:7878",
            Some("127.0.0.1:7878"),
            &[]
        ));
        assert!(origin_ok(
            "https://gz.example:8443",
            Some("GZ.example:8443"),
            &[]
        ));
        assert!(!origin_ok("http://evil.test", Some("127.0.0.1:7878"), &[]));
        assert!(!origin_ok(
            "http://127.0.0.1:7878.evil.test",
            Some("127.0.0.1:7878"),
            &[]
        ));
        assert!(!origin_ok("null", Some("127.0.0.1:7878"), &[]));
        assert!(!origin_ok("http://127.0.0.1:7878", None, &[]));
        assert!(origin_ok(
            "http://localhost:5173",
            Some("127.0.0.1:7878"),
            &["http://localhost:5173".into()]
        ));
    }

    #[test]
    fn token_comes_from_bearer_or_cookie() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "a=1; gzg_session=abc; b=2".parse().unwrap());
        assert_eq!(token_from(&h), Some(("abc".into(), true)));
        h.insert(header::AUTHORIZATION, "Bearer xyz".parse().unwrap());
        assert_eq!(token_from(&h), Some(("xyz".into(), false)));
        assert_eq!(token_from(&HeaderMap::new()), None);
    }

    #[test]
    fn cookie_is_httponly_strict_and_secure_when_asked() {
        let c = set_cookie("t", true);
        assert!(
            c.contains("HttpOnly")
                && c.contains("SameSite=Strict")
                && c.contains("Secure")
                && c.contains("Path=/api")
        );
        assert!(!set_cookie("t", false).contains("Secure"));
        assert!(clear_cookie(false).contains("Max-Age=0"));
    }
}
