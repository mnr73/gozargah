mod common;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use gozargah_core::conntable::NewConn;
use gozargah_core::engine::Decision;
use gozargah_core::events::Event;
use gozargah_core::model::{Action, Proto};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

const PW: &str = "correct horse battery";

fn open_conn(e: &Env, exe: &str, domain: Option<&str>, ip: &str, port: u16, action: Action) -> u64 {
    let rec = e.state.app.conns.open(NewConn {
        pid: Some(1),
        uid: Some(1000),
        exe: Some(exe.into()),
        src: "10.0.0.1:5000".into(),
        dst_ip: ip.parse::<IpAddr>().unwrap(),
        dst_domain: domain.map(str::to_string),
        dst_port: port,
        proto: Proto::Tcp,
        decision: Decision {
            action,
            rule_id: None,
            trace: vec![],
        },
        now_ms: 1000,
    });
    e.state.app.bus.emit(Event::ConnectionOpened {
        conn: Box::new(rec.clone()),
    });
    rec.id
}

#[tokio::test]
async fn connections_filter_paginate_and_explain() {
    let e = env();
    let s = unix(&e).await;
    let mut ids = vec![];
    for i in 0..7u16 {
        let (exe, dom, act) = if i % 2 == 0 {
            ("/usr/bin/curl", Some("example.com"), Action::Direct)
        } else {
            ("/usr/bin/firefox", Some("mozilla.org"), Action::Block)
        };
        ids.push(open_conn(&e, exe, dom, "93.184.216.34", 443 + i, act));
    }
    let r = over_unix(&s, "GET", "/api/v1/connections?limit=3", None)
        .await
        .json();
    let got: Vec<u64> = r["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_u64().unwrap())
        .collect();
    assert_eq!(got, [ids[6], ids[5], ids[4]], "newest first");
    let cursor = r["next_before"].as_u64().unwrap();
    let r2 = over_unix(
        &s,
        "GET",
        &format!("/api/v1/connections?limit=10&before={cursor}"),
        None,
    )
    .await
    .json();
    assert_eq!(r2["items"].as_array().unwrap().len(), 4);
    assert!(r2["next_before"].is_null(), "last page has no cursor");
    let f = over_unix(&s, "GET", "/api/v1/connections?exe=FIREFOX", None)
        .await
        .json();
    assert_eq!(
        f["items"].as_array().unwrap().len(),
        3,
        "case-insensitive substring"
    );
    let f = over_unix(
        &s,
        "GET",
        "/api/v1/connections?action=block&domain=mozilla",
        None,
    )
    .await
    .json();
    assert_eq!(f["items"].as_array().unwrap().len(), 3);
    let f = over_unix(&s, "GET", "/api/v1/connections?port=443", None)
        .await
        .json();
    assert_eq!(f["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        over_unix(&s, "GET", "/api/v1/connections?proto=icmp", None)
            .await
            .status,
        422
    );
    assert_eq!(
        over_unix(&s, "GET", "/api/v1/connections?action=maybe", None)
            .await
            .status,
        422
    );
    let d = over_unix(&s, "GET", &format!("/api/v1/connections/{}", ids[0]), None)
        .await
        .json();
    assert_eq!(d["connection"]["exe"], "/usr/bin/curl");
    assert!(d["explanation"].is_array());
    assert_eq!(
        over_unix(&s, "GET", "/api/v1/connections/99999", None)
            .await
            .status,
        404
    );
}

#[tokio::test]
async fn a_rule_can_be_created_from_a_connection() {
    let e = env();
    let s = unix(&e).await;
    let named = open_conn(
        &e,
        "/usr/bin/curl",
        Some("example.com"),
        "93.184.216.34",
        443,
        Action::Direct,
    );
    let bare = open_conn(
        &e,
        "/usr/bin/curl",
        None,
        "203.0.113.9",
        8080,
        Action::Direct,
    );
    let r = over_unix(
        &s,
        "POST",
        &format!("/api/v1/rules/from-connection/{named}"),
        Some(json!({"action": {"type": "block"}})),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = over_unix(
        &s,
        "POST",
        &format!("/api/v1/rules/from-connection/{bare}"),
        Some(json!({"action": {"type": "block"}, "match_on": ["ip", "port", "proto"]})),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let rules = over_unix(&s, "GET", "/api/v1/rules", None).await.json();
    let m0 = &rules["rules"][0]["matchers"];
    assert_eq!(
        (
            m0[0]["type"].as_str(),
            m0[0]["exe"].as_str(),
            m0[1]["type"].as_str(),
            m0[1]["domain"].as_str()
        ),
        (
            Some("app"),
            Some("/usr/bin/curl"),
            Some("domain_exact"),
            Some("example.com")
        )
    );
    let m1 = &rules["rules"][1]["matchers"];
    assert_eq!(
        (
            m1[0]["ip"].as_str(),
            m1[1]["from"].as_u64(),
            m1[2]["proto"].as_str()
        ),
        (Some("203.0.113.9"), Some(8080), Some("tcp"))
    );
    // default match on a connection with no domain falls back to its address
    let r = over_unix(
        &s,
        "POST",
        &format!("/api/v1/rules/from-connection/{bare}"),
        Some(json!({"action": {"type": "direct"}})),
    )
    .await;
    assert_eq!(r.status, 201);
    let rules = over_unix(&s, "GET", "/api/v1/rules", None).await.json();
    assert_eq!(rules["rules"][2]["matchers"][1]["ip"], "203.0.113.9");
    assert_eq!(
        over_unix(
            &s,
            "POST",
            "/api/v1/rules/from-connection/424242",
            Some(json!({"action": {"type": "block"}}))
        )
        .await
        .status,
        404
    );
    let r = over_unix(
        &s,
        "POST",
        &format!("/api/v1/rules/from-connection/{named}"),
        Some(json!({"action": {"type": "block"}, "match_on": ["colour"]})),
    )
    .await;
    assert_eq!(r.status, 422);
    let r = over_unix(
        &s,
        "POST",
        &format!("/api/v1/rules/from-connection/{named}"),
        Some(json!({"action": {"type": "proxy", "proxy_id": "ghost"}})),
    )
    .await;
    assert_eq!(r.status, 422, "an unknown proxy is refused");
}

async fn next_json<S>(ws: &mut S) -> Value
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timed out waiting for a websocket message")
        {
            Some(Ok(Message::Text(t))) => return serde_json::from_str(&t).unwrap(),
            Some(Ok(_)) => continue,
            other => panic!("socket ended: {other:?}"),
        }
    }
}

async fn next_of<S>(ws: &mut S, ty: &str) -> Value
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    for _ in 0..20 {
        let m = next_json(ws).await;
        if m["type"] == ty {
            return m;
        }
    }
    panic!("no {ty} message arrived");
}

#[tokio::test]
async fn websocket_requires_login_checks_origin_and_streams_batched_typed_messages() {
    let e = env();
    e.state.auth.set_password(PW).unwrap();
    let a = tcp(&e).await;
    let url = format!("ws://{a}/api/v1/events");
    // no session: the upgrade is refused
    assert!(tokio_tungstenite::connect_async(url.clone()).await.is_err());
    let t = login(a, PW).await;
    // foreign Origin: refused even with a valid token
    let mut req = url.clone().into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", bearer(&t).parse().unwrap());
    req.headers_mut()
        .insert("Origin", "http://evil.example".parse().unwrap());
    assert!(
        tokio_tungstenite::connect_async(req).await.is_err(),
        "cross-origin websocket must be refused"
    );
    // good connection
    let mut req = url.into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", bearer(&t).parse().unwrap());
    req.headers_mut()
        .insert("Origin", format!("http://{a}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req)
        .await
        .expect("upgrade");
    let hello = next_json(&mut ws).await;
    assert_eq!(
        (hello["type"].as_str(), hello["api_version"].as_u64()),
        (Some("hello"), Some(1))
    );
    assert_eq!(
        next_json(&mut ws).await["type"],
        "status",
        "the current status follows hello"
    );
    // a burst of 40 connections arrives as a few batches, not 40 messages
    for i in 0..40u16 {
        open_conn(
            &e,
            "/usr/bin/curl",
            Some("example.com"),
            "93.184.216.34",
            1000 + i,
            Action::Direct,
        );
    }
    let mut seen = 0usize;
    let mut messages = 0usize;
    while seen < 40 {
        let m = next_of(&mut ws, "connections").await;
        messages += 1;
        seen += m["opened"].as_array().unwrap().len();
        assert_eq!(m["opened"][0]["exe"], "/usr/bin/curl");
    }
    assert_eq!(seen, 40);
    assert!(
        messages <= 3,
        "batched: {messages} messages for 40 connections"
    );
    // events and status follow config changes
    e.state.app.bus.emit(Event::NetworkChanged);
    let ev = next_of(&mut ws, "events").await;
    assert_eq!(ev["items"][0]["event"], "network_changed");
    let st = next_of(&mut ws, "status").await;
    assert!(st["data"]["proxies"].is_array());
    // subscribe narrows the channels; ping/pong; garbage is answered, not fatal
    ws.send(Message::text(
        json!({"op": "subscribe", "channels": ["status", "bogus"]}).to_string(),
    ))
    .await
    .unwrap();
    let sub = next_of(&mut ws, "subscribed").await;
    assert_eq!(sub["channels"], json!(["status"]));
    ws.send(Message::text("not json")).await.unwrap();
    assert_eq!(next_of(&mut ws, "error").await["type"], "error");
    ws.send(Message::text(json!({"op": "ping"}).to_string()))
        .await
        .unwrap();
    assert_eq!(next_of(&mut ws, "pong").await["type"], "pong");
    open_conn(&e, "/usr/bin/curl", None, "203.0.113.1", 9, Action::Direct);
    ws.send(Message::text(json!({"op": "ping"}).to_string()))
        .await
        .unwrap();
    let mut got_conn = false;
    for _ in 0..4 {
        let m = next_json(&mut ws).await;
        if m["type"] == "connections" {
            got_conn = true;
        }
        if m["type"] == "pong" {
            break;
        }
    }
    assert!(!got_conn, "an unsubscribed channel stays silent");
}

#[tokio::test]
async fn websocket_over_the_unix_socket_and_dns_entries_by_sequence() {
    let e = env();
    let s = unix(&e).await;
    let stream = tokio::net::UnixStream::connect(&s).await.unwrap();
    let (mut ws, _) =
        tokio_tungstenite::client_async("ws://localhost/api/v1/events?channels=dns", stream)
            .await
            .expect("upgrade over unix");
    let hello = next_json(&mut ws).await;
    assert_eq!(hello["subscribed"], json!(["dns"]));
    // resolve through the daemon's own resolver: it fails (no network in the sandbox) but is logged either way
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/dns/resolve",
        Some(json!({"name": "nonexistent.invalid"})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let m = next_of(&mut ws, "dns").await;
    let first = &m["entries"][0];
    assert_eq!(first["name"], "nonexistent.invalid");
    let seq = first["seq"].as_u64().unwrap();
    assert!(seq >= 1);
    let since = over_unix(&s, "GET", &format!("/api/v1/dns/queries?since={seq}"), None)
        .await
        .json();
    assert!(
        since.as_array().unwrap().is_empty(),
        "nothing newer than the last seq"
    );
    let all = over_unix(&s, "GET", "/api/v1/dns/queries?since=0", None)
        .await
        .json();
    assert!(all.as_array().unwrap().iter().any(|x| x["seq"] == seq));
}

#[tokio::test]
async fn tls_listener_serves_the_api_and_refuses_plain_http() {
    let e = env();
    e.state.auth.set_password(PW).unwrap();
    // remote access needs TOTP before anybody can log in
    let tls = gozargah_api::tls::load(None, None, &e.dir, &["gz.test".into()]).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(gozargah_api::serve::serve_tls_listener(
        e.state.clone(),
        l,
        tls.config.clone(),
    ));
    // a client that trusts exactly the generated certificate
    let mut roots = rustls::RootCertStore::empty();
    let pem = std::fs::read(e.dir.join("cert.pem")).unwrap();
    for c in rustls_pemfile_certs(&pem) {
        roots.add(c).unwrap();
    }
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls_stream = connector
        .connect(
            rustls_pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .expect("handshake with the generated certificate");
    let r = raw(
        tls_stream,
        "GET",
        "/api/v1/auth/info",
        "localhost",
        &[],
        None,
    )
    .await;
    let j = r.json();
    assert_eq!(
        (
            r.status,
            j["transport"].as_str(),
            j["totp_enabled"].as_bool()
        ),
        (200, Some("remote"), Some(false))
    );
    // password alone is refused on the remote door until TOTP is enrolled
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let ts = connector
        .connect(
            rustls_pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let r = raw(
        ts,
        "POST",
        "/api/v1/auth/login",
        "localhost",
        &[],
        Some(&json!({"password": PW})),
    )
    .await;
    assert_eq!(
        (r.status, r.error_code().as_str()),
        (403, "forbidden"),
        "{}",
        r.body
    );
    // and a protected call without a session is 401 here too
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let ts = connector
        .connect(
            rustls_pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    assert_eq!(
        raw(ts, "GET", "/api/v1/status", "localhost", &[], None)
            .await
            .status,
        401
    );
    // plain HTTP to the TLS port never gets an API answer
    let mut plain = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    plain
        .write_all(b"GET /api/v1/status HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(12), plain.read(&mut buf))
        .await
        .unwrap_or(Ok(0))
        .unwrap_or(0);
    assert!(
        !String::from_utf8_lossy(&buf[..n]).contains("HTTP/1.1 200"),
        "plain HTTP must not be served on the TLS port"
    );
    // with TOTP enrolled the same login works over TLS
    let (secret, _) = e.state.auth.totp_enroll("admin").unwrap();
    let key = data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    e.state
        .auth
        .totp_confirm(&gozargah_core::auth::totp_at(&key, now / 30), now)
        .unwrap();
    let code = gozargah_core::auth::totp_at(&key, now / 30 + 1);
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let ts = connector
        .connect(
            rustls_pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let r = raw(
        ts,
        "POST",
        "/api/v1/auth/login",
        "localhost",
        &[],
        Some(&json!({"password": PW, "totp": code})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.header("set-cookie").is_some());
}

fn rustls_pemfile_certs(pem: &[u8]) -> Vec<rustls_pki_types::CertificateDer<'static>> {
    use rustls_pki_types::pem::PemObject;
    rustls_pki_types::CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .unwrap()
}

#[tokio::test]
async fn plain_http_is_refused_on_a_non_loopback_address() {
    let e = env();
    let r = gozargah_api::serve::serve_tcp(e.state.clone(), "0.0.0.0:0".parse().unwrap()).await;
    assert!(r.unwrap_err().to_string().contains("loopback"));
}
