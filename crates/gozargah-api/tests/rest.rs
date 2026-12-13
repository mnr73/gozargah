mod common;
use common::*;
use serde_json::json;

#[tokio::test]
async fn status_and_openapi_over_the_unix_socket_need_no_login() {
    let e = env();
    let s = unix(&e).await;
    let r = over_unix(&s, "GET", "/api/v1/status", None).await;
    assert_eq!(r.status, 200);
    let j = r.json();
    assert_eq!(j["enabled"], false);
    assert_eq!(j["security"]["state"], "off");
    assert!(j["proxies"].as_array().unwrap().is_empty());
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    let y = over_unix(&s, "GET", "/api/v1/openapi.yaml", None).await;
    assert!(y.body.starts_with("openapi: 3.0.3"));
    let r = over_unix(&s, "GET", "/api/v1/nope", None).await;
    assert_eq!((r.status, r.error_code().as_str()), (404, "not_found"));
}

#[tokio::test]
async fn proxy_crud_never_returns_the_password_and_update_keeps_it() {
    let e = env();
    let s = unix(&e).await;
    let r = over_unix(&s, "POST", "/api/v1/proxies", Some(json!({"id":"v2","name":"v2rayN","kind":"socks5","host":"127.0.0.1","port":10808,"username":"u","password":"s3cret-pass"}))).await;
    assert_eq!(r.status, 201, "{}", r.body);
    for path in [
        "/api/v1/proxies",
        "/api/v1/proxies/v2",
        "/api/v1/status",
        "/api/v1/config",
    ] {
        let r = over_unix(&s, "GET", path, None).await;
        assert!(
            !r.body.contains("s3cret-pass"),
            "{path} leaked the password: {}",
            r.body
        );
    }
    let p = over_unix(&s, "GET", "/api/v1/proxies/v2", None)
        .await
        .json();
    assert_eq!(p["proxy"]["has_password"], true);
    assert_eq!(p["proxy"]["username"], "u");
    // update without a password keeps the stored one (checked in the real config)
    let r = over_unix(&s, "PUT", "/api/v1/proxies/v2", Some(json!({"name":"renamed","kind":"socks5","host":"127.0.0.1","port":10809,"username":"u"}))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let cfg = e.state.app.cfg();
    assert_eq!(
        cfg.proxy("v2").unwrap().auth.as_ref().unwrap().pass,
        "s3cret-pass"
    );
    assert_eq!(
        (
            cfg.proxy("v2").unwrap().name.as_str(),
            cfg.proxy("v2").unwrap().port
        ),
        ("renamed", 10809)
    );
    // validation and error mapping
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/proxies",
        Some(json!({"name":"x","kind":"socks5","host":"","port":0})),
    )
    .await;
    assert_eq!((r.status, r.error_code().as_str()), (422, "invalid"));
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/proxies",
        Some(json!({"kind":"socks5"})),
    )
    .await;
    assert_eq!((r.status, r.error_code().as_str()), (422, "invalid"));
    assert_eq!(
        over_unix(&s, "GET", "/api/v1/proxies/zzz", None)
            .await
            .status,
        404
    );
    assert_eq!(
        over_unix(&s, "DELETE", "/api/v1/proxies/v2", None)
            .await
            .status,
        204
    );
    assert_eq!(
        over_unix(&s, "DELETE", "/api/v1/proxies/v2", None)
            .await
            .status,
        404
    );
}

#[tokio::test]
async fn a_proxy_in_use_cannot_be_deleted() {
    let e = env();
    let s = unix(&e).await;
    over_unix(
        &s,
        "POST",
        "/api/v1/proxies",
        Some(json!({"id":"p1","name":"p","kind":"socks5","host":"127.0.0.1","port":1080})),
    )
    .await;
    let r = over_unix(&s, "POST", "/api/v1/rules", Some(json!({"matchers":[{"type":"app_name","name":"curl"}],"action":{"type":"proxy","proxy_id":"p1"}}))).await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = over_unix(&s, "DELETE", "/api/v1/proxies/p1", None).await;
    assert_eq!((r.status, r.error_code().as_str()), (422, "invalid"));
}

#[tokio::test]
async fn rules_crud_move_enable_and_validation() {
    let e = env();
    let s = unix(&e).await;
    over_unix(
        &s,
        "POST",
        "/api/v1/proxies",
        Some(json!({"id":"p1","name":"p","kind":"socks5","host":"127.0.0.1","port":1080})),
    )
    .await;
    let mk = |name: &str| json!({"matchers":[{"type":"app_name","name":name}],"action":{"type":"proxy","proxy_id":"p1"},"note":name});
    let a = over_unix(&s, "POST", "/api/v1/rules", Some(mk("a")))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let b = over_unix(&s, "POST", "/api/v1/rules", Some(mk("b")))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let list = over_unix(&s, "GET", "/api/v1/rules", None).await.json();
    let ids: Vec<_> = list["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, [a.clone(), b.clone()], "added rules keep their order");
    assert_eq!(
        over_unix(
            &s,
            "POST",
            &format!("/api/v1/rules/{b}/move"),
            Some(json!({"priority": -5}))
        )
        .await
        .status,
        200
    );
    let list = over_unix(&s, "GET", "/api/v1/rules", None).await.json();
    assert_eq!(
        list["rules"][0]["id"],
        b.as_str(),
        "lower priority is first"
    );
    assert_eq!(
        over_unix(
            &s,
            "POST",
            &format!("/api/v1/rules/{a}/enabled"),
            Some(json!({"enabled": false}))
        )
        .await
        .status,
        200
    );
    assert_eq!(
        over_unix(&s, "GET", "/api/v1/rules", None).await.json()["rules"][1]["enabled"],
        false
    );
    // update keeps id and priority unless given
    let r = over_unix(&s, "PUT", &format!("/api/v1/rules/{a}"), Some(json!({"matchers":[{"type":"domain_suffix","suffix":"example.com"}],"action":{"type":"direct"}}))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let list = over_unix(&s, "GET", "/api/v1/rules", None).await.json();
    let ra = list["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == a.as_str())
        .unwrap();
    assert_eq!(ra["matchers"][0]["suffix"], "example.com");
    // invalid: bad regex, port range, unknown proxy, unknown matcher type, missing action
    for bad in [
        json!({"matchers":[{"type":"domain_regex","regex":"("}],"action":{"type":"direct"}}),
        json!({"matchers":[{"type":"port","from":9,"to":1}],"action":{"type":"direct"}}),
        json!({"matchers":[],"action":{"type":"proxy","proxy_id":"ghost"}}),
        json!({"matchers":[{"type":"shell","cmd":"rm -rf /"}],"action":{"type":"direct"}}),
        json!({"matchers":[]}),
    ] {
        let r = over_unix(&s, "POST", "/api/v1/rules", Some(bad.clone())).await;
        assert_eq!(
            (r.status, r.error_code().as_str()),
            (422, "invalid"),
            "{bad} -> {}",
            r.body
        );
    }
    assert_eq!(
        over_unix(&s, "DELETE", &format!("/api/v1/rules/{a}"), None)
            .await
            .status,
        204
    );
    assert_eq!(
        over_unix(&s, "DELETE", &format!("/api/v1/rules/{a}"), None)
            .await
            .status,
        404
    );
    assert_eq!(
        over_unix(&s, "GET", "/api/v1/rules?profile=ghost", None)
            .await
            .status,
        404
    );
}

#[tokio::test]
async fn profiles_lifecycle() {
    let e = env();
    let s = unix(&e).await;
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/profiles",
        Some(
            json!({"id":"work","name":"Work","default_action":{"type":"direct"},"color":"#112233"}),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(
        over_unix(
            &s,
            "PATCH",
            "/api/v1/profiles/work",
            Some(json!({"name":"Work 2","default_action":{"type":"block"}}))
        )
        .await
        .status,
        200
    );
    let l = over_unix(&s, "GET", "/api/v1/profiles", None).await.json();
    let w = l["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "work")
        .unwrap()
        .clone();
    assert_eq!(
        (
            w["name"].as_str(),
            w["default_action"]["type"].as_str(),
            w["color"].as_str()
        ),
        (Some("Work 2"), Some("block"), Some("#112233")),
        "color untouched when absent"
    );
    over_unix(
        &s,
        "PATCH",
        "/api/v1/profiles/work",
        Some(json!({"color": null})),
    )
    .await;
    let l = over_unix(&s, "GET", "/api/v1/profiles", None).await.json();
    assert!(
        l["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "work")
            .unwrap()["color"]
            .is_null(),
        "null clears"
    );
    assert_eq!(
        over_unix(&s, "POST", "/api/v1/profiles/work/activate", None)
            .await
            .status,
        200
    );
    assert_eq!(
        over_unix(&s, "GET", "/api/v1/profiles", None).await.json()["active"],
        "work"
    );
    let r = over_unix(&s, "DELETE", "/api/v1/profiles/work", None).await;
    assert_eq!(
        (r.status, r.error_code().as_str()),
        (422, "invalid"),
        "the active profile cannot be deleted"
    );
    assert_eq!(
        over_unix(&s, "POST", "/api/v1/profiles/ghost/activate", None)
            .await
            .status,
        404
    );
    over_unix(&s, "POST", "/api/v1/profiles/direct/activate", None).await;
    assert_eq!(
        over_unix(&s, "DELETE", "/api/v1/profiles/work", None)
            .await
            .status,
        204
    );
}

#[tokio::test]
async fn settings_security_dns_and_network_endpoints() {
    let e = env();
    let s = unix(&e).await;
    let r = over_unix(
        &s,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"lan_bypass": false, "ipv6": "pass", "dns_block_known_doh": true})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(
        (
            j["lan_bypass"].as_bool(),
            j["ipv6"].as_str(),
            j["dns"]["block_known_doh"].as_bool()
        ),
        (Some(false), Some("pass"), Some(true))
    );
    assert_eq!(
        over_unix(
            &s,
            "PATCH",
            "/api/v1/settings",
            Some(json!({"ipv6": "sideways"}))
        )
        .await
        .status,
        422
    );
    assert_eq!(
        over_unix(
            &s,
            "PATCH",
            "/api/v1/settings",
            Some(json!({"unknown_field_is_ignored": 1}))
        )
        .await
        .status,
        200
    );
    let sec = over_unix(&s, "GET", "/api/v1/security", None).await.json();
    assert_eq!(sec["verified"]["state"], "off");
    assert_eq!(sec["settings"]["ipv6"], "pass");
    let n = over_unix(&s, "GET", "/api/v1/network", None).await.json();
    assert!(n["interfaces"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["name"] == "lo"));
    assert!(n["routes"].is_array() && n["resolvers"].is_array());
    let d = over_unix(&s, "GET", "/api/v1/dns/settings", None)
        .await
        .json();
    assert_eq!(d["settings"]["provider"], "cloudflare");
    let q = over_unix(&s, "GET", "/api/v1/dns/queries?limit=5", None).await;
    assert!(q.json().is_array());
    assert_eq!(
        over_unix(
            &s,
            "POST",
            "/api/v1/dns/resolve",
            Some(json!({"name":"example.com","qtype":"MX"}))
        )
        .await
        .status,
        422
    );
    let b = over_unix(
        &s,
        "PUT",
        "/api/v1/bypass",
        Some(json!({"exes":["*/sing-box"]})),
    )
    .await;
    assert_eq!(b.status, 200, "{}", b.body);
    assert_eq!(e.state.app.cfg().settings.bypass_exes, ["*/sing-box"]);
}

#[tokio::test]
async fn bodies_are_bounded_and_malformed_json_gets_the_api_error_shape() {
    let e = env();
    let s = unix(&e).await;
    let big = json!({"name": "x".repeat(300_000), "kind":"socks5","host":"h","port":1});
    let r = over_unix(&s, "POST", "/api/v1/proxies", Some(big)).await;
    assert_eq!((r.status, r.error_code().as_str()), (413, "too_large"));
    let mut st = tokio::net::UnixStream::connect(&s).await.unwrap();
    let r = raw(&mut st, "POST", "/api/v1/proxies", "localhost", &[], None).await; // empty body = {} = missing fields
    assert_eq!((r.status, r.error_code().as_str()), (422, "invalid"));
}

#[tokio::test]
async fn dns_records_servers_and_a_dnsmasq_file_over_the_api() {
    let e = env();
    let s = unix(&e).await;
    let file = "cache-size=100000\ndnssec\naddress=/api.kavenegar.com/46.102.138.125\nserver=8.8.8.8\nserver=/corp.test/10.0.0.53\n";

    // a dry run changes nothing but tells what would happen, and names the lines it does not use
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/dns/import",
        Some(json!({"text": file, "dry_run": true})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(
        (
            j["upstreams"].as_u64(),
            j["records"].as_u64(),
            j["server_rules"].as_u64()
        ),
        (Some(1), Some(1), Some(1))
    );
    assert_eq!(j["skipped"].as_array().unwrap().len(), 2);
    assert_eq!(j["skipped"][0]["line"], 1);
    let st = over_unix(&s, "GET", "/api/v1/status", None).await.json();
    assert_eq!(st["dns"]["records"], 0, "dry run stored nothing");

    // the real import
    let r = over_unix(
        &s,
        "POST",
        "/api/v1/dns/import",
        Some(json!({"text": file})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let st = over_unix(&s, "GET", "/api/v1/status", None).await.json();
    assert_eq!(
        (
            st["dns"]["records"].as_u64(),
            st["dns"]["server_rules"].as_u64()
        ),
        (Some(1), Some(1))
    );
    assert_eq!(st["dns"]["upstreams"], json!(["8.8.8.8"]));
    let set = over_unix(&s, "GET", "/api/v1/dns/settings", None)
        .await
        .json();
    assert_eq!(set["settings"]["records"][0]["name"], "api.kavenegar.com");
    assert_eq!(
        set["settings"]["encrypt"], true,
        "importing never changes whether DNS is encrypted"
    );

    // adding again keeps one entry per name; the new answer wins
    over_unix(
        &s,
        "POST",
        "/api/v1/dns/import",
        Some(json!({"text": "address=/api.kavenegar.com/46.102.138.126\nserver=1.1.1.1\n"})),
    )
    .await;
    let set = over_unix(&s, "GET", "/api/v1/dns/settings", None)
        .await
        .json();
    assert_eq!(set["settings"]["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        set["settings"]["records"][0]["ips"],
        json!(["46.102.138.126"])
    );
    assert_eq!(set["settings"]["upstreams"], json!(["8.8.8.8", "1.1.1.1"]));

    // export is dnsmasq text again
    let x = over_unix(&s, "GET", "/api/v1/dns/export", None)
        .await
        .json();
    let text = x["text"].as_str().unwrap();
    assert!(
        text.contains("address=/api.kavenegar.com/46.102.138.126\n")
            && text.contains("server=/corp.test/10.0.0.53\n"),
        "{text}"
    );

    // replace swaps everything; a bad file is refused whole
    over_unix(
        &s,
        "POST",
        "/api/v1/dns/import",
        Some(json!({"text": "server=9.9.9.9\n", "replace": true})),
    )
    .await;
    let set = over_unix(&s, "GET", "/api/v1/dns/settings", None)
        .await
        .json();
    assert_eq!(set["settings"]["upstreams"], json!(["9.9.9.9"]));
    assert!(set["settings"]["records"].as_array().unwrap().is_empty());
    let r = over_unix(&s, "POST", "/api/v1/dns/import", Some(json!({"text": "address=/a.test/1.1.1.1\naddress=/x.test/1.1.1.1\naddress=/a.test/2.2.2.2\nserver=/y.test/not-ip\n"}))).await;
    assert_eq!(
        r.status, 200,
        "lines that are wrong are reported, not fatal: {}",
        r.body
    );
    assert_eq!(r.json()["skipped"].as_array().unwrap().len(), 1);

    // the patch refuses what the import would never produce
    let r = over_unix(
        &s,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"dns_upstreams": ["dns.google"]})),
    )
    .await;
    assert_eq!(
        (r.status, r.error_code().as_str()),
        (422, "invalid"),
        "{}",
        r.body
    );
    let r = over_unix(
        &s,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"dns_encrypt": false})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let st = over_unix(&s, "GET", "/api/v1/status", None).await.json();
    assert_eq!(st["dns"]["encrypt"], false);
}
