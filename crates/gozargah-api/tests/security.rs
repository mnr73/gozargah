mod common;
use common::*;
use serde_json::json;

const PW: &str = "correct horse battery";

fn with_password(e: &Env) {
    e.state.auth.set_password(PW).unwrap();
}

#[tokio::test]
async fn tcp_needs_a_session_for_everything_but_the_public_endpoints() {
    let e = env();
    let a = tcp(&e).await;
    // no password yet: protected calls say so, public ones work, and nothing can be set over the network
    let r = over_tcp(a, "GET", "/api/v1/status", &[], None).await;
    assert_eq!((r.status, r.error_code().as_str()), (401, "setup_required"));
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"password": PW})),
    )
    .await;
    assert_eq!((r.status, r.error_code().as_str()), (401, "setup_required"));
    let info = over_tcp(a, "GET", "/api/v1/auth/info", &[], None)
        .await
        .json();
    assert_eq!(
        (
            info["password_set"].as_bool(),
            info["authenticated"].as_bool(),
            info["transport"].as_str()
        ),
        (Some(false), Some(false), Some("loopback"))
    );
    assert_eq!(
        over_tcp(a, "GET", "/api/v1/openapi.yaml", &[], None)
            .await
            .status,
        200
    );
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/password",
        &[],
        Some(json!({"new_password": "attacker-chosen-pw"})),
    )
    .await;
    assert_eq!(
        r.status, 401,
        "the first password cannot be set without a session: {}",
        r.body
    );
    assert!(!e.state.auth.info().password_set);

    with_password(&e);
    for (m, p) in [
        ("GET", "/api/v1/status"),
        ("GET", "/api/v1/config"),
        ("POST", "/api/v1/capture/enable"),
        ("GET", "/api/v1/events"),
        ("PUT", "/api/v1/bypass"),
        ("GET", "/api/v1/network"),
    ] {
        let r = over_tcp(a, m, p, &[], None).await;
        assert_eq!(
            (r.status, r.error_code().as_str()),
            (401, "unauthorized"),
            "{m} {p}"
        );
    }
    let r = over_tcp(
        a,
        "GET",
        "/api/v1/status",
        &[("Authorization", "Bearer made-up-token")],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    let t = login(a, PW).await;
    let h = bearer(&t);
    assert_eq!(
        over_tcp(a, "GET", "/api/v1/status", &[("Authorization", &h)], None)
            .await
            .status,
        200
    );
    let info = over_tcp(
        a,
        "GET",
        "/api/v1/auth/info",
        &[("Authorization", &h)],
        None,
    )
    .await
    .json();
    assert_eq!(info["authenticated"], true);
    // logout kills the token
    assert_eq!(
        over_tcp(
            a,
            "POST",
            "/api/v1/auth/logout",
            &[("Authorization", &h)],
            None
        )
        .await
        .status,
        200
    );
    assert_eq!(
        over_tcp(a, "GET", "/api/v1/status", &[("Authorization", &h)], None)
            .await
            .status,
        401
    );
}

#[tokio::test]
async fn login_failures_look_identical_and_get_rate_limited() {
    let e = env();
    with_password(&e);
    let a = tcp(&e).await;
    let wrong = over_tcp(
        a,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"password": "nope-nope-nope"})),
    )
    .await;
    assert_eq!(
        (
            wrong.status,
            wrong.error_code().as_str(),
            wrong.json()["error"]["message"].as_str()
        ),
        (401, "unauthorized", Some("invalid credentials"))
    );
    for _ in 0..3 {
        over_tcp(
            a,
            "POST",
            "/api/v1/auth/login",
            &[],
            Some(json!({"password": "nope-nope-nope"})),
        )
        .await;
    }
    // 5th failure arms the lock; the correct password is refused while locked, with Retry-After
    over_tcp(
        a,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"password": "nope-nope-nope"})),
    )
    .await;
    let locked = over_tcp(
        a,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"password": PW})),
    )
    .await;
    assert_eq!(
        (locked.status, locked.error_code().as_str()),
        (429, "rate_limited")
    );
    assert!(locked
        .header("retry-after")
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|s| s >= 1));
}

#[tokio::test]
async fn cookie_sessions_need_a_same_origin_header_for_changes_and_foreign_origins_are_refused() {
    let e = env();
    with_password(&e);
    let a = tcp(&e).await;
    let host = a.to_string();
    let origin = format!("http://{host}");
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/login",
        &[("Origin", &origin)],
        Some(json!({"password": PW})),
    )
    .await;
    assert_eq!(r.status, 200);
    let c = r.header("set-cookie").unwrap().to_string();
    for attr in ["HttpOnly", "SameSite=Strict", "Path=/api"] {
        assert!(c.contains(attr), "{c}");
    }
    let cookie = c.split(';').next().unwrap().to_string();
    // reading with the cookie works
    assert_eq!(
        over_tcp(a, "GET", "/api/v1/status", &[("Cookie", &cookie)], None)
            .await
            .status,
        200
    );
    // a change with the cookie but no Origin is refused (CSRF), with the right Origin it works
    let body = json!({"enabled": true});
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/rules/none/enabled",
        &[("Cookie", &cookie)],
        Some(body.clone()),
    )
    .await;
    assert_eq!((r.status, r.error_code().as_str()), (403, "forbidden"));
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/rules/none/enabled",
        &[("Cookie", &cookie), ("Origin", &origin)],
        Some(body.clone()),
    )
    .await;
    assert_eq!(
        r.status, 404,
        "same origin passes the guard and reaches the handler: {}",
        r.body
    );
    // a foreign origin is refused even for a GET with a valid cookie
    let r = over_tcp(
        a,
        "GET",
        "/api/v1/status",
        &[("Cookie", &cookie), ("Origin", "http://evil.example")],
        None,
    )
    .await;
    assert_eq!((r.status, r.error_code().as_str()), (403, "forbidden"));
    // a Bearer token is not ambient, so it needs no Origin
    let t = login(a, PW).await;
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/rules/none/enabled",
        &[("Authorization", &bearer(&t))],
        Some(body),
    )
    .await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn password_change_requires_the_old_one_over_the_network_and_revokes_sessions() {
    let e = env();
    with_password(&e);
    let a = tcp(&e).await;
    let t = login(a, PW).await;
    let h = bearer(&t);
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/password",
        &[("Authorization", &h)],
        Some(json!({"new_password": "another long password"})),
    )
    .await;
    assert_eq!(
        (r.status, r.error_code().as_str()),
        (403, "forbidden"),
        "{}",
        r.body
    );
    let r = over_tcp(a, "POST", "/api/v1/auth/password", &[("Authorization", &h)], Some(json!({"current_password": "wrong wrong wrong", "new_password": "another long password"}))).await;
    assert_eq!(r.status, 403);
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/password",
        &[("Authorization", &h)],
        Some(json!({"current_password": PW, "new_password": "short"})),
    )
    .await;
    assert_eq!(r.status, 422);
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/password",
        &[("Authorization", &h)],
        Some(json!({"current_password": PW, "new_password": "another long password"})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        over_tcp(a, "GET", "/api/v1/status", &[("Authorization", &h)], None)
            .await
            .status,
        401,
        "old sessions are gone"
    );
    assert_eq!(
        over_tcp(
            a,
            "POST",
            "/api/v1/auth/login",
            &[],
            Some(json!({"password": PW}))
        )
        .await
        .status,
        401
    );
    assert_eq!(
        over_tcp(
            a,
            "POST",
            "/api/v1/auth/login",
            &[],
            Some(json!({"password": "another long password"}))
        )
        .await
        .status,
        200
    );
}

#[tokio::test]
async fn the_first_password_is_set_through_the_unix_socket_only() {
    let e = env();
    let s = unix(&e).await;
    let a = tcp(&e).await;
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/auth/password",
        Some(json!({"new_password": "short"})),
    )
    .await;
    assert_eq!(r.status, 422);
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/auth/password",
        Some(json!({"new_password": PW})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(login(a, PW).await.len(), 43);
    // the unix socket has no login at all
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"password": PW})),
    )
    .await;
    assert_eq!(r.status, 422);
    let info = over_unix(&s, "GET", "/api/v1/auth/info", None).await.json();
    assert_eq!(
        (info["transport"].as_str(), info["authenticated"].as_bool()),
        (Some("unix"), Some(true))
    );
}

#[tokio::test]
async fn totp_over_loopback_is_enforced_once_confirmed_and_codes_cannot_be_replayed() {
    let e = env();
    with_password(&e);
    let s = unix(&e).await;
    let a = tcp(&e).await;
    let en = over_unix(&s, "POST", "/api/v1/auth/totp/enroll", None)
        .await
        .json();
    let secret = en["secret"].as_str().unwrap().to_string();
    assert!(en["otpauth_uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));
    assert_eq!(en["enforced"], false);
    assert_eq!(login(a, PW).await.len(), 43, "not enforced until confirmed");
    let key = data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = |step: u64| gozargah_core::auth::totp_at(&key, step);
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/auth/totp/confirm",
        Some(json!({"code": "000000"})),
    )
    .await;
    assert_eq!(r.status, 422);
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/auth/totp/confirm",
        Some(json!({"code": code(now / 30)})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    // password alone no longer works; a stale-step code is refused (the confirmation code is burnt)
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"password": PW})),
    )
    .await;
    assert_eq!(r.status, 401);
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"password": PW, "totp": code(now / 30)})),
    )
    .await;
    assert_eq!(r.status, 401, "a used code cannot be used again");
    let fresh = code(now / 30 + 1);
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"password": PW, "totp": fresh})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = over_tcp(
        a,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"password": PW, "totp": fresh})),
    )
    .await;
    assert_eq!(r.status, 401, "replay refused");
    // the TOTP secret is never part of any other response
    let all = over_unix(&s, "GET", "/api/v1/config", None).await.body
        + &over_unix(&s, "GET", "/api/v1/status", None).await.body;
    assert!(!all.contains(&secret));
}

#[tokio::test]
async fn static_ui_is_served_publicly_with_a_csp_and_api_paths_stay_json() {
    let mut e = env();
    let ui = e.dir.join("ui");
    std::fs::create_dir_all(&ui).unwrap();
    std::fs::write(ui.join("index.html"), "<html>gozargah-ui</html>").unwrap();
    std::fs::write(ui.join("app.js"), "console.log(1)").unwrap();
    e.state.options = std::sync::Arc::new(gozargah_api::Options {
        static_dir: Some(ui),
        ..Default::default()
    });
    with_password(&e);
    let a = tcp(&e).await;
    let r = over_tcp(a, "GET", "/", &[], None).await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("gozargah-ui"));
    assert!(r
        .header("content-security-policy")
        .is_some_and(|c| c.contains("default-src 'self'")));
    assert_eq!(over_tcp(a, "GET", "/app.js", &[], None).await.status, 200);
    assert!(
        over_tcp(a, "GET", "/some/client/route", &[], None)
            .await
            .body
            .contains("gozargah-ui"),
        "SPA fallback"
    );
    let r = over_tcp(a, "GET", "/api/v1/missing", &[], None).await;
    assert_eq!(r.status, 401, "api paths are never answered with the UI");
    let r = over_tcp(a, "GET", "/..%2f..%2fetc/passwd", &[], None).await;
    assert!(!r.body.contains("root:"), "no path traversal");
}
