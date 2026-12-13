//! REST routes under `/api/v1`. Handlers only translate JSON <-> `App` calls.

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{middleware, Json, Router};
use gozargah_core::app::SettingsPatch;
use gozargah_core::conntable::ConnRecord;
use gozargah_core::control::describe_trace;
use gozargah_core::events::Event;
use gozargah_core::model::{
    Action, Matcher, Profile, ProfileKind, Proto, Proxy, ProxyKind, Rule, UdpMode,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{ApiError, ApiResult};
use crate::{auth, events_ws, network, ApiState};

pub const OPENAPI: &str = include_str!("../../../api/openapi.yaml");
const MAX_BODY: usize = 256 * 1024;

/// `Json` with the API's own error shape for malformed bodies.
pub struct ApiJson<T>(pub T);

impl<T: DeserializeOwned> ApiJson<T> {
    pub async fn extract(req: Request) -> Result<Self, ApiError> {
        let bytes = axum::body::to_bytes(req.into_body(), MAX_BODY)
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "too_large",
                    "body is larger than 256 KiB",
                )
            })?;
        // an empty body is an empty object, so `POST /enable` style calls need no payload
        let bytes = if bytes.is_empty() { "{}".into() } else { bytes };
        serde_json::from_slice(&bytes)
            .map(ApiJson)
            .map_err(|e| ApiError::invalid(format!("bad request body: {e}")))
    }
}

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;
    async fn from_request(req: Request, _: &S) -> Result<Self, Self::Rejection> {
        Self::extract(req).await
    }
}

impl From<JsonRejection> for ApiError {
    fn from(r: JsonRejection) -> Self {
        ApiError::invalid(r.body_text())
    }
}

// ------------------------------------------------------------------ view types (secrets never leave)

/// A proxy as the API returns it: the password is replaced by `has_password`.
#[derive(Serialize)]
struct ProxyView {
    id: String,
    name: String,
    kind: ProxyKind,
    host: String,
    port: u16,
    username: Option<String>,
    has_password: bool,
    udp: UdpMode,
    color: Option<String>,
}

impl From<&Proxy> for ProxyView {
    fn from(p: &Proxy) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
            kind: p.kind,
            host: p.host.clone(),
            port: p.port,
            username: p.auth.as_ref().map(|a| a.user.clone()),
            has_password: p.auth.as_ref().is_some_and(|a| !a.pass.is_empty()),
            udp: p.udp,
            color: p.color.clone(),
        }
    }
}

#[derive(Deserialize)]
struct ProxyInput {
    #[serde(default)]
    id: Option<String>,
    name: String,
    kind: ProxyKind,
    host: String,
    port: u16,
    #[serde(default)]
    username: Option<String>,
    /// Write-only. On update, omit it to keep the stored password.
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    udp: UdpMode,
    #[serde(default)]
    color: Option<String>,
}

impl ProxyInput {
    fn into_proxy(self) -> Proxy {
        Proxy {
            id: self.id.unwrap_or_default(),
            name: self.name,
            kind: self.kind,
            host: self.host,
            port: self.port,
            auth: self
                .username
                .filter(|u| !u.is_empty())
                .map(|user| gozargah_core::model::Auth {
                    user,
                    pass: self.password.unwrap_or_default(),
                }),
            udp: self.udp,
            color: self.color,
        }
    }
}

/// Status and config with proxy passwords removed.
fn redact_status(v: &mut Value) {
    if let Some(list) = v.get_mut("proxies").and_then(Value::as_array_mut) {
        for p in list {
            if let Some(px) = p.get_mut("proxy") {
                let view: Option<ProxyView> = serde_json::from_value::<Proxy>(px.clone())
                    .ok()
                    .map(|p| (&p).into());
                if let Some(view) = view {
                    *px = serde_json::to_value(view).unwrap();
                }
            }
        }
    }
}

pub(crate) fn status_json(st: &ApiState) -> Value {
    let mut v = serde_json::to_value(st.app.status()).unwrap_or(Value::Null);
    redact_status(&mut v);
    v
}

fn config_json(st: &ApiState) -> Value {
    let cfg = st.app.cfg();
    let mut v = serde_json::to_value(&*cfg).unwrap_or(Value::Null);
    if let Some(list) = v.get_mut("proxies").and_then(Value::as_array_mut) {
        for p in list {
            if let Ok(px) = serde_json::from_value::<Proxy>(p.clone()) {
                *p = serde_json::to_value(ProxyView::from(&px)).unwrap();
            }
        }
    }
    v
}

// ------------------------------------------------------------------ handlers

async fn status(State(st): State<ApiState>) -> Json<Value> {
    Json(status_json(&st))
}

async fn enable(State(st): State<ApiState>) -> ApiResult<Value> {
    st.app.enable().await?;
    Ok(Json(status_json(&st)))
}

async fn disable(State(st): State<ApiState>) -> ApiResult<Value> {
    st.app.disable().await?;
    Ok(Json(status_json(&st)))
}

async fn config(State(st): State<ApiState>) -> Json<Value> {
    Json(config_json(&st))
}

async fn proxies_list(State(st): State<ApiState>) -> Json<Value> {
    let s = status_json(&st);
    Json(s["proxies"].clone())
}

async fn proxies_add(
    State(st): State<ApiState>,
    ApiJson(b): ApiJson<ProxyInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let id = st.app.proxy_add(b.into_proxy())?;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

async fn proxies_get(State(st): State<ApiState>, Path(id): Path<String>) -> ApiResult<Value> {
    let cfg = st.app.cfg();
    let p = cfg
        .proxy(&id)
        .ok_or_else(|| ApiError::not_found(format!("proxy {id}")))?;
    let health = st
        .app
        .status()
        .proxies
        .into_iter()
        .find(|x| x.proxy.id == id)
        .map(|x| x.health);
    Ok(Json(json!({"proxy": ProxyView::from(p), "health": health})))
}

async fn proxies_put(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    ApiJson(b): ApiJson<ProxyInput>,
) -> ApiResult<Value> {
    st.app.proxy_update(&id, b.into_proxy())?;
    Ok(Json(json!({"id": id})))
}

async fn proxies_delete(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    st.app.proxy_rm(&id)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn proxies_test(State(st): State<ApiState>, Path(id): Path<String>) -> ApiResult<Value> {
    Ok(Json(
        serde_json::to_value(st.app.probe_one(&id).await?).unwrap(),
    ))
}

#[derive(Deserialize)]
struct ProfileQuery {
    profile: Option<String>,
}

fn rules_of(st: &ApiState, profile: Option<&str>) -> Result<Value, ApiError> {
    let cfg = st.app.cfg();
    let p = match profile {
        Some(id) => cfg
            .profile(id)
            .ok_or_else(|| ApiError::not_found(format!("profile {id}")))?,
        None => cfg.active(),
    };
    let mut rules: Vec<&Rule> = p.rules.iter().collect();
    rules.sort_by_key(|r| r.priority);
    Ok(json!({"profile": p.id, "default_action": p.default_action, "rules": rules}))
}

async fn rules_list(State(st): State<ApiState>, Query(q): Query<ProfileQuery>) -> ApiResult<Value> {
    Ok(Json(rules_of(&st, q.profile.as_deref())?))
}

#[derive(Deserialize)]
struct RuleInput {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    matchers: Vec<Matcher>,
    action: Action,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    priority: Option<i32>,
    /// Create: the profile to add to (default: the active one).
    #[serde(default)]
    profile: Option<String>,
}

fn yes() -> bool {
    true
}

impl RuleInput {
    fn rule(&self) -> Rule {
        Rule {
            id: self.id.clone().unwrap_or_default(),
            priority: 0,
            group: self.group.clone(),
            enabled: self.enabled,
            matchers: self.matchers.clone(),
            action: self.action.clone(),
            expires_at: self.expires_at,
            note: self.note.clone(),
        }
    }
}

/// The API stores nothing it did not validate: a bad matcher or action reference is refused here, like in the CLI.
fn validate_rule(st: &ApiState, r: &Rule) -> Result<(), ApiError> {
    let mut probe = (*st.app.cfg()).clone();
    let mut r = r.clone();
    if r.id.is_empty() {
        r.id = "probe".into();
    }
    probe.profiles[0].rules.retain(|x| x.id != r.id);
    probe.profiles[0].rules.push(r);
    probe
        .validate()
        .map_err(|e| ApiError::invalid(e.to_string()))
}

async fn rules_add(
    State(st): State<ApiState>,
    ApiJson(b): ApiJson<RuleInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let r = b.rule();
    validate_rule(&st, &r)?;
    let id = st.app.rule_add(b.profile.as_deref(), r, b.priority)?;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

async fn rules_put(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    ApiJson(b): ApiJson<RuleInput>,
) -> ApiResult<Value> {
    let r = b.rule();
    validate_rule(&st, &r)?;
    st.app.rule_update(&id, r, b.priority)?;
    Ok(Json(json!({"id": id})))
}

async fn rules_delete(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    st.app.rule_rm(&id)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MoveBody {
    priority: i32,
}

async fn rules_move(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    ApiJson(b): ApiJson<MoveBody>,
) -> ApiResult<Value> {
    st.app.rule_set_priority(&id, b.priority)?;
    Ok(Json(json!({"id": id, "priority": b.priority})))
}

#[derive(Deserialize)]
struct EnabledBody {
    enabled: bool,
}

async fn rules_enabled(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    ApiJson(b): ApiJson<EnabledBody>,
) -> ApiResult<Value> {
    st.app.rule_set_enabled(&id, b.enabled)?;
    Ok(Json(json!({"id": id, "enabled": b.enabled})))
}

#[derive(Deserialize)]
struct FromConn {
    action: Action,
    /// Which parts of the connection the rule should match: `app`, `domain`, `ip`, `port`, `proto`.
    /// Default: the application and the destination (domain when known, otherwise the address).
    #[serde(default)]
    match_on: Option<Vec<String>>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    priority: Option<i32>,
}

/// Build the matchers for a rule created from a connection. Pure so it is testable.
/// `a1b2.dns4.browserleaks.net` -> `browserleaks.net`: the name that covers every sub-domain. Two-label names are their
/// own parent; `co.uk`-style suffixes keep three labels. A heuristic, not the public-suffix list; the UI shows the
/// resulting rule before it is created. The UI has the same function (`parentDomain`) with the same test vectors.
pub fn parent_domain(name: &str) -> String {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() <= 2 {
        return lower;
    }
    let tld = labels[labels.len() - 1];
    let second = labels[labels.len() - 2];
    let two_part =
        ["co", "com", "org", "net", "gov", "ac", "edu"].contains(&second) && tld.len() == 2;
    labels[labels.len() - if two_part { 3 } else { 2 }..].join(".")
}

pub fn matchers_from(c: &ConnRecord, on: Option<&[String]>) -> Result<Vec<Matcher>, ApiError> {
    let default = ["app".to_string(), "domain".to_string()];
    // Only the DEFAULT may fall back to the address when no name was recorded. A caller that asks for "domain" by name
    // gets an error instead: a silent IP rule looks like a domain rule and does not cover the next address of the site.
    let explicit = on.is_some();
    let on = on.unwrap_or(&default);
    let mut out = Vec::new();
    for k in on {
        match k.as_str() {
            "app" => match c.exe.as_deref().filter(|e| !e.is_empty()) {
                Some(e) => out.push(Matcher::App { exe: e.to_string() }),
                None => {
                    return Err(ApiError::invalid(
                        "this connection has no known application to match",
                    ))
                }
            },
            "domain" => match c.dst_domain.as_deref() {
                Some(d) => out.push(Matcher::DomainExact {
                    domain: d.to_string(),
                }),
                None if explicit => {
                    return Err(ApiError::invalid(
                        "no name was recorded for this connection, so a domain rule is impossible; use \"ip\"",
                    ))
                }
                None => out.push(Matcher::Ip { ip: c.dst_ip }),
            },
            "suffix" => match c.dst_domain.as_deref() {
                Some(d) => out.push(Matcher::DomainSuffix {
                    suffix: parent_domain(d),
                }),
                None => {
                    return Err(ApiError::invalid(
                        "no name was recorded for this connection, so a domain rule is impossible; use \"ip\"",
                    ))
                }
            },
            "ip" => out.push(Matcher::Ip { ip: c.dst_ip }),
            "port" => out.push(Matcher::Port {
                from: c.dst_port,
                to: c.dst_port,
            }),
            "proto" => out.push(Matcher::Protocol { proto: c.proto }),
            o => return Err(ApiError::invalid(format!("match_on: unknown part {o:?}"))),
        }
    }
    if out.is_empty() {
        return Err(ApiError::invalid("match_on must name at least one part"));
    }
    Ok(out)
}

async fn rules_from_connection(
    State(st): State<ApiState>,
    Path(id): Path<u64>,
    ApiJson(b): ApiJson<FromConn>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let c = st.app.conns.get(id).ok_or_else(|| {
        ApiError::not_found(format!("connection {id} is not in the table (too old?)"))
    })?;
    let matchers = matchers_from(&c, b.match_on.as_deref())?;
    let r = Rule {
        id: String::new(),
        priority: 0,
        group: None,
        enabled: true,
        matchers,
        action: b.action,
        expires_at: None,
        note: b.note.or_else(|| Some(format!("from connection {id}"))),
    };
    validate_rule(&st, &r)?;
    let rid = st.app.rule_add(None, r, b.priority)?;
    Ok((StatusCode::CREATED, Json(json!({"id": rid}))))
}

async fn profiles_list(State(st): State<ApiState>) -> Json<Value> {
    let cfg = st.app.cfg();
    Json(
        json!({"active": cfg.active_profile, "profiles": cfg.profiles.iter().map(|p| json!({
        "id": p.id, "name": p.name, "color": p.color, "rules": p.rules.len(), "default_action": p.default_action,
        "kind": p.kind, "used_by": cfg.profile_references(&p.id),
    })).collect::<Vec<_>>()}),
    )
}

#[derive(Deserialize)]
struct ProfileInput {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    kind: ProfileKind,
    name: String,
    #[serde(default)]
    color: Option<String>,
    default_action: Action,
}

async fn profiles_add(
    State(st): State<ApiState>,
    ApiJson(b): ApiJson<ProfileInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let id = st.app.profile_add(Profile {
        id: b.id.unwrap_or_default(),
        kind: b.kind,
        name: b.name,
        color: b.color,
        rules: vec![],
        default_action: b.default_action,
    })?;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

#[derive(Deserialize)]
struct ProfilePatch {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    color: Option<Option<String>>,
    #[serde(default)]
    default_action: Option<Action>,
}

/// `{"color": null}` clears the colour, an absent key leaves it alone.
fn double_option<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

async fn profiles_patch(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    ApiJson(b): ApiJson<ProfilePatch>,
) -> ApiResult<Value> {
    st.app
        .profile_update(&id, b.name, b.color, b.default_action)?;
    Ok(Json(json!({"id": id})))
}

async fn profiles_delete(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    st.app.profile_rm(&id)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ImportBody {
    /// One entry per line, see `rulelist`.
    text: String,
    /// Destination for lines that do not name one.
    #[serde(default)]
    default: Option<Action>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    /// Check only: the same validation runs, nothing is stored.
    #[serde(default)]
    dry_run: bool,
}

/// `POST /rules/import`: add a pasted list as rules, all or nothing.
async fn rules_import(
    State(st): State<ApiState>,
    ApiJson(b): ApiJson<ImportBody>,
) -> ApiResult<Value> {
    let added =
        st.app
            .rules_import(b.profile.as_deref(), &b.text, b.default, b.group, b.dry_run)?;
    Ok(Json(json!({"added": added, "dry_run": b.dry_run})))
}

/// `GET /profiles/{id}/export`: the profile as a portable file (names instead of ids, no passwords).
async fn profiles_export(State(st): State<ApiState>, Path(id): Path<String>) -> ApiResult<Value> {
    let b = st.app.profile_export(&id)?;
    Ok(Json(serde_json::to_value(b).map_err(|e| {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
    })?))
}

#[derive(Deserialize)]
struct ProfileImportBody {
    /// The file exactly as exported.
    bundle: gozargah_core::profile_io::Bundle,
    /// Which local proxy stands for a proxy of the file, by the file's name. Missing ones are found by name and
    /// address, or created.
    #[serde(default)]
    mapping: std::collections::BTreeMap<String, gozargah_core::profile_io::Mapping>,
    /// Add the rules to this existing profile instead of creating one.
    #[serde(default)]
    into: Option<String>,
    /// Check only: the same work runs on a copy.
    #[serde(default)]
    dry_run: bool,
}

/// `POST /profiles/import`: bring a profile file in, all or nothing.
async fn profiles_import(
    State(st): State<ApiState>,
    ApiJson(b): ApiJson<ProfileImportBody>,
) -> ApiResult<Value> {
    let r = st
        .app
        .profile_import(&b.bundle, &b.mapping, b.into.as_deref(), b.dry_run)?;
    Ok(Json(serde_json::to_value(r).map_err(|e| {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
    })?))
}

/// `POST /profiles/{id}/point`: repoint a VIRTUAL profile at a proxy, direct or block. Every rule that points at it
/// follows, in one step.
async fn profiles_point(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    ApiJson(to): ApiJson<Action>,
) -> ApiResult<Value> {
    st.app.virtual_set(&id, to.clone())?;
    Ok(Json(json!({"id": id, "points_at": to})))
}

async fn profiles_activate(State(st): State<ApiState>, Path(id): Path<String>) -> ApiResult<Value> {
    st.app.profile_use(&id)?;
    Ok(Json(json!({"active": id})))
}

#[derive(Deserialize)]
struct ConnQuery {
    #[serde(default)]
    limit: Option<usize>,
    /// Only connections with an id lower than this (cursor for the next page, newest first).
    #[serde(default)]
    before: Option<u64>,
    #[serde(default)]
    exe: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    proxy: Option<String>,
    #[serde(default)]
    proto: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    open: Option<bool>,
}

pub fn conn_matches(c: &ConnRecord, q: &ConnQueryView<'_>) -> bool {
    let has = |hay: &Option<String>, n: &Option<String>| match n {
        Some(n) => hay
            .as_deref()
            .is_some_and(|h| h.to_lowercase().contains(&n.to_lowercase())),
        None => true,
    };
    if let Some(b) = q.before {
        if c.id >= b {
            return false;
        }
    }
    if !has(&c.exe, &q.exe.map(str::to_string))
        || !has(&c.dst_domain, &q.domain.map(str::to_string))
    {
        return false;
    }
    if let Some(a) = q.action {
        let label = match &c.action {
            Action::Direct => "direct",
            Action::Block => "block",
            Action::Proxy { .. } => "proxy",
            // a recorded connection always has the FINAL action; a link is resolved before it is stored
            Action::Profile { .. } => "profile",
        };
        if label != a {
            return false;
        }
    }
    if q.proxy.is_some_and(|p| c.proxy_id.as_deref() != Some(p)) {
        return false;
    }
    if let Some(p) = q.proto {
        if (p == "tcp") != (c.proto == Proto::Tcp) {
            return false;
        }
    }
    if q.port.is_some_and(|p| c.dst_port != p) {
        return false;
    }
    if let Some(o) = q.open {
        if o != c.ended_ms.is_none() {
            return false;
        }
    }
    true
}

pub struct ConnQueryView<'a> {
    pub before: Option<u64>,
    pub exe: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub action: Option<&'a str>,
    pub proxy: Option<&'a str>,
    pub proto: Option<&'a str>,
    pub port: Option<u16>,
    pub open: Option<bool>,
}

async fn connections(State(st): State<ApiState>, Query(q): Query<ConnQuery>) -> ApiResult<Value> {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    if let Some(p) = q.proto.as_deref() {
        if p != "tcp" && p != "udp" {
            return Err(ApiError::invalid("proto must be tcp or udp"));
        }
    }
    if let Some(a) = q.action.as_deref() {
        if !["direct", "block", "proxy"].contains(&a) {
            return Err(ApiError::invalid("action must be direct, block or proxy"));
        }
    }
    let view = ConnQueryView {
        before: q.before,
        exe: q.exe.as_deref(),
        domain: q.domain.as_deref(),
        action: q.action.as_deref(),
        proxy: q.proxy.as_deref(),
        proto: q.proto.as_deref(),
        port: q.port,
        open: q.open,
    };
    let all = st.app.conns.recent(usize::MAX);
    let matching: Vec<ConnRecord> = all.into_iter().filter(|c| conn_matches(c, &view)).collect();
    let more = matching.len() > limit;
    let page: Vec<ConnRecord> = matching.into_iter().take(limit).collect();
    let next = if more {
        page.last().map(|c| c.id)
    } else {
        None
    };
    Ok(Json(json!({"items": page, "next_before": next})))
}

/// `DELETE /connections`: forget the finished connections. Open ones stay, because they are still happening.
async fn connections_clear(State(st): State<ApiState>) -> ApiResult<Value> {
    let removed = st.app.conns.clear_closed();
    st.app.bus.emit(Event::ConnectionsCleared);
    Ok(Json(json!({ "removed": removed })))
}

async fn connection_get(State(st): State<ApiState>, Path(id): Path<u64>) -> ApiResult<Value> {
    let c = st.app.conns.get(id).ok_or_else(|| {
        ApiError::not_found(format!("connection {id} is not in the table (too old?)"))
    })?;
    Ok(Json(
        json!({"connection": &c, "explanation": describe_trace(&c.trace)}),
    ))
}

async fn dns_settings(State(st): State<ApiState>) -> Json<Value> {
    let cfg = st.app.cfg();
    let s = st.app.status();
    Json(json!({"settings": cfg.settings.dns, "status": s.dns, "features": s.features}))
}

#[derive(Deserialize)]
struct DnsQueries {
    #[serde(default)]
    limit: Option<usize>,
    /// Only entries newer than this `seq` (oldest first), for polling or catching up after a reconnect.
    #[serde(default)]
    since: Option<u64>,
}

async fn dns_queries(State(st): State<ApiState>, Query(q): Query<DnsQueries>) -> Json<Value> {
    match q.since {
        Some(s) => Json(json!(st.app.resolver.log_since(s))),
        None => Json(json!(st
            .app
            .resolver
            .log(q.limit.unwrap_or(100).clamp(1, 2000)))),
    }
}

#[derive(Deserialize)]
struct DnsResolve {
    name: String,
    #[serde(default)]
    qtype: Option<String>,
}

async fn dns_resolve(
    State(st): State<ApiState>,
    ApiJson(b): ApiJson<DnsResolve>,
) -> ApiResult<Value> {
    let r = gozargah_core::control::handle(
        &st.app,
        gozargah_core::control::Request::DnsQuery {
            name: b.name,
            qtype: b.qtype,
        },
    )
    .await;
    reply(r)
}

#[derive(Deserialize)]
struct DnsImportBody {
    /// A dnsmasq configuration (or any part of one).
    text: String,
    /// Replace what is there; otherwise the file's entries are added.
    #[serde(default)]
    replace: bool,
    #[serde(default)]
    dry_run: bool,
}

/// `POST /dns/import`: read `address=` and `server=` lines of a dnsmasq file; say which lines were not used.
async fn dns_import(
    State(st): State<ApiState>,
    ApiJson(b): ApiJson<DnsImportBody>,
) -> ApiResult<Value> {
    let r = st.app.dns_import(&b.text, b.replace, b.dry_run).await?;
    Ok(Json(json!(r)))
}

/// `GET /dns/export`: the same lists as dnsmasq lines.
async fn dns_export(State(st): State<ApiState>) -> Json<Value> {
    Json(json!({"text": st.app.dns_export()}))
}

async fn leak_test(State(st): State<ApiState>) -> Json<Value> {
    Json(json!(st.app.run_leak_tests().await))
}

async fn leak_results(State(st): State<ApiState>) -> Json<Value> {
    Json(json!(st.app.leak_results()))
}

fn reply(r: gozargah_core::control::Reply) -> ApiResult<Value> {
    if r.ok {
        Ok(Json(r.data.unwrap_or(Value::Null)))
    } else {
        let msg = r.error.unwrap_or_default();
        Err(match r.kind.as_deref() {
            Some("not_found") => ApiError::not_found(msg),
            Some("system") => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "system", msg),
            _ => ApiError::invalid(msg),
        })
    }
}

async fn security_get(State(st): State<ApiState>) -> Json<Value> {
    let s = status_json(&st);
    let cfg = st.app.cfg();
    Json(json!({
        "verified": s["security"], "features": s["features"], "leak_tests": s["leak_tests"],
        "settings": {
            "ipv6": cfg.settings.ipv6, "kill_switch": cfg.settings.kill_switch, "lan_bypass": cfg.settings.lan_bypass, "capture_containers": cfg.settings.capture_containers, "container_mode": cfg.settings.container_mode,
            "bypass_exes": cfg.settings.bypass_exes,
            "dns": {"block_dot": cfg.settings.dns.block_dot, "block_known_doh": cfg.settings.dns.block_known_doh, "fallback_plain": cfg.settings.dns.fallback_plain},
        },
    }))
}

async fn security_verify(State(st): State<ApiState>) -> ApiResult<Value> {
    st.app.verify_and_heal().await;
    Ok(Json(security_get(State(st)).await.0))
}

async fn settings_get(State(st): State<ApiState>) -> Json<Value> {
    Json(json!(st.app.cfg().settings))
}

async fn settings_patch(
    State(st): State<ApiState>,
    ApiJson(b): ApiJson<SettingsPatch>,
) -> ApiResult<Value> {
    st.app.settings_set(b).await?;
    Ok(Json(json!(st.app.cfg().settings)))
}

#[derive(Deserialize)]
struct BypassBody {
    exes: Vec<String>,
}

async fn bypass_put(
    State(st): State<ApiState>,
    ApiJson(b): ApiJson<BypassBody>,
) -> ApiResult<Value> {
    st.app.set_bypass_exes(b.exes.clone())?;
    st.app.reapply().await?;
    Ok(Json(json!({"exes": b.exes})))
}

async fn network_get() -> Json<Value> {
    Json(network::snapshot())
}

async fn openapi() -> Response {
    (
        [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
        OPENAPI,
    )
        .into_response()
}

async fn not_found_api() -> ApiError {
    ApiError::not_found("no such endpoint")
}

pub fn router(st: ApiState) -> Router {
    use axum::routing::put;
    let v1 = Router::new()
        .route("/auth/info", get(auth::info))
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/password", post(auth::set_password))
        .route("/auth/totp/enroll", post(auth::totp_enroll))
        .route("/auth/totp/confirm", post(auth::totp_confirm))
        .route("/auth/totp/disable", post(auth::totp_disable))
        .route("/openapi.yaml", get(openapi))
        .route("/status", get(status))
        .route("/capture/enable", post(enable))
        .route("/capture/disable", post(disable))
        .route("/config", get(config))
        .route("/proxies", get(proxies_list).post(proxies_add))
        .route(
            "/proxies/{id}",
            get(proxies_get).put(proxies_put).delete(proxies_delete),
        )
        .route("/proxies/{id}/test", post(proxies_test))
        .route("/rules", get(rules_list).post(rules_add))
        .route("/rules/import", post(rules_import))
        .route("/rules/{id}", put(rules_put).delete(rules_delete))
        .route("/rules/{id}/move", post(rules_move))
        .route("/rules/{id}/enabled", post(rules_enabled))
        .route(
            "/rules/from-connection/{conn_id}",
            post(rules_from_connection),
        )
        .route("/profiles", get(profiles_list).post(profiles_add))
        .route(
            "/profiles/{id}",
            axum::routing::patch(profiles_patch).delete(profiles_delete),
        )
        .route("/profiles/import", post(profiles_import))
        .route("/profiles/{id}/export", get(profiles_export))
        .route("/profiles/{id}/activate", post(profiles_activate))
        .route("/profiles/{id}/point", post(profiles_point))
        .route("/connections", get(connections).delete(connections_clear))
        .route("/connections/{id}", get(connection_get))
        .route("/dns/settings", get(dns_settings))
        .route("/dns/queries", get(dns_queries))
        .route("/dns/resolve", post(dns_resolve))
        .route("/dns/import", post(dns_import))
        .route("/dns/export", get(dns_export))
        .route("/dns/leak-test", post(leak_test).get(leak_results))
        .route("/security", get(security_get))
        .route("/security/verify", post(security_verify))
        .route("/settings", get(settings_get).patch(settings_patch))
        .route("/bypass", put(bypass_put))
        .route("/network", get(network_get))
        .route("/events", get(events_ws::upgrade))
        .fallback(not_found_api);
    let mut app = Router::new().nest("/api/v1", v1);
    if let Some(dir) = &st.options.static_dir {
        use tower_http::services::{ServeDir, ServeFile};
        let index = dir.join("index.html");
        app = app.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)));
    }
    app.layer(middleware::from_fn_with_state(st.clone(), auth::guard))
        .with_state(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first string literal after every `.route(`, whether rustfmt put it on the same line or the next.
    fn route_paths(text: &str) -> Vec<String> {
        text.match_indices(".route(")
            .filter_map(|(i, m)| {
                let rest = text[i + m.len()..].trim_start();
                let rest = rest.strip_prefix('"')?;
                rest.split('"').next().map(str::to_string)
            })
            .collect()
    }

    /// Every route registered in `router()` is documented in `api/openapi.yaml`, and the other way round.
    #[test]
    fn router_and_openapi_list_the_same_paths() {
        let src = include_str!("routes.rs");
        let body = &src[src.find("pub fn router").unwrap()..src.find("#[cfg(test)]").unwrap()];
        let mut code = route_paths(body);
        code.sort();
        let mut spec: Vec<String> = OPENAPI
            .lines()
            .filter(|l| l.starts_with("  /") && l.trim_end().ends_with(':'))
            .map(|l| l.trim().trim_end_matches(':').to_string())
            .collect();
        spec.sort();
        assert!(!code.is_empty() && !spec.is_empty());
        assert_eq!(
            code, spec,
            "router and api/openapi.yaml must list the same paths"
        );
    }

    /// The same cases as `parentDomain` in ui/src/modules/traffic.test.ts.
    #[test]
    fn parent_domain_vectors() {
        for (name, want) in [
            ("example.com", "example.com"),
            ("www.example.com", "example.com"),
            ("a1b2.dns4.browserleaks.net", "browserleaks.net"),
            ("shop.example.co.uk", "example.co.uk"),
            ("example.co.uk", "example.co.uk"),
            ("localhost", "localhost"),
            ("WWW.Example.COM.", "example.com"),
        ] {
            assert_eq!(parent_domain(name), want, "{name}");
        }
    }

    #[test]
    fn domain_parts_need_a_recorded_name() {
        use gozargah_core::engine::Decision;
        let mk = |dom: Option<&str>| ConnRecord {
            id: 1,
            pid: None,
            uid: None,
            exe: Some("/usr/bin/firefox".into()),
            src: "10.0.0.1:1".into(),
            dst_ip: "203.0.113.5".parse().unwrap(),
            dst_domain: dom.map(str::to_string),
            dst_port: 443,
            proto: Proto::Tcp,
            action: Decision {
                action: Action::Block,
                rule_id: None,
                trace: vec![],
            }
            .action,
            rule_id: None,
            proxy_id: None,
            bytes_up: 0,
            bytes_down: 0,
            started_ms: 0,
            ended_ms: None,
            trace: vec![],
            error: None,
        };
        let named = mk(Some("a1.dns4.browserleaks.net"));
        let none = mk(None);
        let on = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(matches!(
            matchers_from(&named, Some(&on(&["suffix"]))).unwrap()[0],
            Matcher::DomainSuffix { ref suffix } if suffix == "browserleaks.net"
        ));
        // no name: the default may fall back to the address, an explicit request may not
        assert!(matches!(
            matchers_from(&none, None).unwrap()[1],
            Matcher::Ip { .. }
        ));
        assert!(matchers_from(&none, Some(&on(&["domain"]))).is_err());
        assert!(matchers_from(&none, Some(&on(&["suffix"]))).is_err());
        assert!(matchers_from(&none, Some(&on(&["app", "ip"]))).is_ok());
    }

    #[test]
    fn matchers_from_a_connection() {
        use gozargah_core::engine::Decision;
        let mk = |exe: Option<&str>, dom: Option<&str>| ConnRecord {
            id: 1,
            pid: None,
            uid: None,
            exe: exe.map(str::to_string),
            src: "10.0.0.1:1".into(),
            dst_ip: "203.0.113.5".parse().unwrap(),
            dst_domain: dom.map(str::to_string),
            dst_port: 8443,
            proto: Proto::Udp,
            action: Decision {
                action: Action::Direct,
                rule_id: None,
                trace: vec![],
            }
            .action,
            rule_id: None,
            proxy_id: None,
            bytes_up: 0,
            bytes_down: 0,
            started_ms: 0,
            ended_ms: None,
            trace: vec![],
            error: None,
        };
        let c = mk(Some("/bin/x"), Some("a.test"));
        assert_eq!(matchers_from(&c, None).unwrap().len(), 2);
        let ip_only = matchers_from(&mk(Some("/bin/x"), None), None).unwrap();
        assert!(
            matches!(ip_only[1], Matcher::Ip { .. }),
            "no domain: falls back to the address"
        );
        assert!(matches!(
            matchers_from(&c, Some(&["port".into(), "proto".into()])).unwrap()[..],
            [
                Matcher::Port {
                    from: 8443,
                    to: 8443
                },
                Matcher::Protocol { proto: Proto::Udp }
            ]
        ));
        assert!(
            matchers_from(&mk(None, None), Some(&["app".into()])).is_err(),
            "no known app to match"
        );
        assert!(matchers_from(&c, Some(&[])).is_err());
        assert!(matchers_from(&c, Some(&["bogus".into()])).is_err());
    }

    #[test]
    fn proxy_view_hides_the_password() {
        let p = Proxy {
            id: "a".into(),
            name: "n".into(),
            kind: ProxyKind::Socks5,
            host: "h".into(),
            port: 1,
            auth: Some(gozargah_core::model::Auth {
                user: "u".into(),
                pass: "topsecret".into(),
            }),
            udp: UdpMode::Auto,
            color: None,
        };
        let j = serde_json::to_string(&ProxyView::from(&p)).unwrap();
        assert!(
            !j.contains("topsecret")
                && j.contains("\"has_password\":true")
                && j.contains("\"username\":\"u\"")
        );
    }
}
