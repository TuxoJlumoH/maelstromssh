//! Router tests: access control, security headers, assets and the profile
//! API, run against the real router without a network socket.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use clap::Parser;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::api::Ticket;
use crate::{App, Args, router};

const PORT: u16 = 18999;
const HOST: &str = "127.0.0.1:18999";
const ORIGIN: &str = "http://127.0.0.1:18999";

fn app() -> Arc<App> {
    App::new(PORT, "a".repeat(64), false, None)
}

fn bearer() -> String {
    format!("Bearer {}", "a".repeat(64))
}

/// The headers of a WebSocket upgrade, offering `protocols`.
fn ws_headers(protocols: &str) -> Vec<(&str, &str)> {
    vec![
        ("upgrade", "websocket"),
        ("connection", "upgrade"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ("sec-websocket-protocol", protocols),
    ]
}

/// A request with the right Host, plus the given headers.
fn request(method: Method, uri: &str, headers: &[(&str, &str)], body: Body) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, HOST);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(body).unwrap()
}

async fn send(req: Request<Body>) -> Response {
    router(app()).oneshot(req).await.unwrap()
}

async fn text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 1 << 22).await.unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
async fn the_page_is_public_and_sets_no_cookie() {
    let r = send(request(Method::GET, "/", &[], Body::empty())).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(!r.headers().contains_key(header::SET_COOKIE));
    assert!(text(r).await.contains("/assets/app.js"));

    for uri in ["/login", "/login?token=x"] {
        let r = send(request(Method::GET, uri, &[], Body::empty())).await;
        assert!(r.status().is_client_error(), "{uri}");
        assert!(!r.headers().contains_key(header::SET_COOKIE), "{uri}");
    }
}

#[tokio::test]
async fn api_routes_need_the_token() {
    let routes = [
        (Method::GET, "/api/hosts"),
        (Method::GET, "/api/serial-ports"),
        (Method::GET, "/api/known-hosts"),
        (Method::DELETE, "/api/known-hosts/1"),
        (Method::GET, "/api/keys"),
        (Method::POST, "/api/keys"),
        (Method::GET, "/api/snippets"),
        (Method::POST, "/api/snippets"),
        (Method::DELETE, "/api/snippets/x"),
        (Method::POST, "/api/profiles"),
        (Method::DELETE, "/api/profiles/x"),
        (Method::POST, "/api/conn/1/download"),
        (Method::PUT, "/api/conn/1/upload?path=/tmp/x"),
        (Method::GET, "/ws"),
    ];
    let wrong = format!("Bearer {}", "b".repeat(64));
    let short = format!("Bearer {}", "a".repeat(63));
    let bare = "a".repeat(64);
    // A cookie is not enough any more, whatever its name.
    let cookie = format!("maelstromssh_{PORT}={}", "a".repeat(64));
    for (method, uri) in routes {
        for auth in [
            None,
            Some(wrong.as_str()),
            Some(short.as_str()),
            Some(bare.as_str()),
        ] {
            let mut headers = vec![("origin", ORIGIN), ("cookie", cookie.as_str())];
            if let Some(a) = auth {
                headers.push(("authorization", a));
            }
            let r = send(request(method.clone(), uri, &headers, Body::empty())).await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {uri} {auth:?}"
            );
        }
    }
    let b = bearer();
    let r = send(request(
        Method::GET,
        "/api/hosts",
        &[("authorization", &b), ("origin", "http://evil.example")],
        Body::empty(),
    ))
    .await;
    // GETs change nothing, so they don't need an Origin; this one only
    // fails if the token check let it through and the handler errored.
    assert_ne!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn websockets_take_the_token_as_a_subprotocol() {
    let token = format!("token-{}", "a".repeat(64));
    let good = format!("maelstromssh, {token}");
    let wrong = format!("maelstromssh, token-{}", "b".repeat(64));
    // Without a real connection to upgrade, a request that passes the
    // checks gets 426 from the WebSocket handler.
    for (protocols, expected) in [
        (good.as_str(), StatusCode::UPGRADE_REQUIRED),
        (wrong.as_str(), StatusCode::UNAUTHORIZED),
        ("maelstromssh", StatusCode::UNAUTHORIZED),
    ] {
        let mut headers = ws_headers(protocols);
        headers.push(("origin", ORIGIN));
        let r = send(request(Method::GET, "/ws", &headers, Body::empty())).await;
        assert_eq!(r.status(), expected, "{protocols}");
    }
}

#[tokio::test]
async fn foreign_hosts_are_refused() {
    // DNS rebinding: a page on evil.example resolving to 127.0.0.1.
    for host in ["evil.example:18999", "127.0.0.1:8022", "127.0.0.1", ""] {
        for uri in ["/", "/api/hosts", "/download/x"] {
            let req = Request::builder()
                .uri(uri)
                .header(header::HOST, host)
                .header(header::AUTHORIZATION, bearer())
                .body(Body::empty())
                .unwrap();
            let r = send(req).await;
            assert_eq!(
                r.status(),
                StatusCode::MISDIRECTED_REQUEST,
                "{host:?} {uri}"
            );
        }
    }
    let req = Request::builder()
        .uri("/")
        .header(header::HOST, "localhost:18999")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(req).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn changes_and_websockets_need_this_origin() {
    let b = bearer();
    let token = format!("maelstromssh, token-{}", "a".repeat(64));
    for origin in [
        None,
        Some("http://evil.example"),
        Some("http://127.0.0.1:8022"),
        Some("null"),
    ] {
        let mut headers = ws_headers(&token);
        if let Some(o) = origin {
            headers.push(("origin", o));
        }
        let r = send(request(Method::GET, "/ws", &headers, Body::empty())).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "ws from {origin:?}");

        let mut headers = vec![("authorization", b.as_str())];
        if let Some(o) = origin {
            headers.push(("origin", o));
        }
        let r = send(request(
            Method::DELETE,
            "/api/profiles/x",
            &headers,
            Body::empty(),
        ))
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "delete from {origin:?}");
    }
    // The real page gets through the checks (to the 404 for a missing
    // connection).
    let r = send(request(
        Method::PUT,
        "/api/conn/99/upload?path=/tmp/x",
        &[("authorization", &b), ("origin", ORIGIN)],
        Body::from("x"),
    ))
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = send(request(
        Method::POST,
        "/api/conn/99/download",
        &[
            ("authorization", &b),
            ("origin", ORIGIN),
            ("content-type", "application/json"),
        ],
        Body::from(r#"{"path":"/tmp/x"}"#),
    ))
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn download_tickets_are_one_time_and_expire() {
    let app = app();
    let get = |ticket: &str| {
        router(app.clone()).oneshot(request(
            Method::GET,
            &format!("/download/{ticket}"),
            &[],
            Body::empty(),
        ))
    };
    let now = Instant::now();
    {
        let mut tickets = app.tickets.lock().unwrap();
        for (name, expires) in [("fresh", now + Duration::from_secs(60)), ("old", now)] {
            tickets.insert(
                name.to_string(),
                Ticket {
                    conn: 99,
                    path: "/tmp/x".into(),
                    expires,
                },
            );
        }
    }
    // The ticket is accepted (connection 99 doesn't exist) and used up.
    let r = get("fresh").await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(text(r).await.contains("connection closed"));
    for ticket in ["fresh", "old", "unknown"] {
        let r = get(ticket).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{ticket}");
        assert!(text(r).await.contains("expired"), "{ticket}");
    }
}

#[tokio::test]
async fn security_headers_on_every_response() {
    let b = bearer();
    let requests = [
        request(Method::GET, "/", &[], Body::empty()),
        request(Method::GET, "/assets/app.js", &[], Body::empty()),
        request(Method::GET, "/api/hosts", &[], Body::empty()),
        request(
            Method::GET,
            "/api/hosts",
            &[("authorization", &b)],
            Body::empty(),
        ),
        request(Method::GET, "/download/x", &[], Body::empty()),
    ];
    for req in requests {
        let uri = req.uri().to_string();
        let r = send(req).await;
        let h = r.headers();
        let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(
            csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"),
            "{uri}"
        );
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY", "{uri}");
        assert_eq!(h[header::REFERRER_POLICY], "no-referrer", "{uri}");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{uri}");
        assert_eq!(h[header::CACHE_CONTROL], "no-store", "{uri}");
    }
}

#[tokio::test]
async fn assets_are_served_and_nothing_else() {
    for (file, mime) in [
        ("app.js", "text/javascript"),
        ("app.css", "text/css"),
        ("xterm.js", "text/javascript"),
        ("icon.svg", "image/svg+xml"),
    ] {
        let r = send(request(
            Method::GET,
            &format!("/assets/{file}"),
            &[],
            Body::empty(),
        ))
        .await;
        assert_eq!(r.status(), StatusCode::OK, "{file}");
        assert!(
            r.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with(mime)
        );
    }
    for file in ["index.html", "..%2FCargo.toml", "%2E%2E", "missing.js"] {
        let r = send(request(
            Method::GET,
            &format!("/assets/{file}"),
            &[],
            Body::empty(),
        ))
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{file}");
    }
}

/// Every test that touches `$HOME` / `$XDG_CONFIG_HOME` lives here, so no
/// other test sees the changed environment.
#[tokio::test]
async fn profiles_and_hosts() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".ssh")).unwrap();
    std::fs::write(
        home.path().join(".ssh/config"),
        "Host alpha\n  HostName 10.0.0.1\nHost *.wild\n  User x\nHost beta gamma\n  Port 2200\n",
    )
    .unwrap();
    // SAFETY: In Rust 2024 / newer rustc, modifying environment variables is marked unsafe.
    // This integration test runs isolated within this process.
    unsafe {
        std::env::set_var("HOME", home.path());
        std::env::set_var("XDG_CONFIG_HOME", home.path().join(".config"));
    }
    let profiles_dir = home.path().join(".config/maelstromssh/profiles");

    let app = app();
    let b = bearer();
    let call = |method: Method, uri: &str, body: Option<Value>| {
        let mut headers = vec![("authorization", b.as_str()), ("origin", ORIGIN)];
        let body = match body {
            Some(v) => {
                headers.push(("content-type", "application/json"));
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        router(app.clone()).oneshot(request(method, uri, &headers, body))
    };
    let json_of = |r: Response| async move {
        let status = r.status();
        let body = text(r).await;
        (
            status,
            serde_json::from_str::<Value>(&body).unwrap_or(Value::String(body)),
        )
    };

    // Empty store; aliases without wildcards.
    let (status, hosts) = json_of(call(Method::GET, "/api/hosts", None).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{hosts}");
    assert_eq!(hosts["profiles"], json!([]));
    assert_eq!(hosts["aliases"], json!(["alpha", "beta", "gamma"]));
    assert_eq!(hosts["errors"], json!([]));

    // Create.
    let form = json!({
        "name": "box", "target": "me@example.com", "port": 2222,
        "identity": "~/.ssh/id_test",
        "forwards": [{ "kind": "local", "spec": "8080:localhost:80" },
                     { "kind": "dynamic", "spec": "1080" }],
    });
    let (status, saved) = json_of(
        call(Method::POST, "/api/profiles", Some(form))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["user"], "me");
    assert_eq!(saved["host"], "example.com");
    assert_eq!(saved["port"], 2222);
    assert_eq!(saved["identity"], "~/.ssh/id_test");
    assert_eq!(saved["forwards"].as_array().unwrap().len(), 2);
    assert!(profiles_dir.join("box.toml").exists());

    // Invalid input is refused and nothing is written.
    let bad = [
        json!({ "name": "../evil", "target": "h" }),
        json!({ "name": "", "target": "h" }),
        json!({ "name": "ok2", "target": "" }),
        json!({ "name": "ok3", "target": "h", "forwards": [{ "kind": "local", "spec": "bogus" }] }),
        json!({ "name": "box", "target": "h" }), // already exists
    ];
    for form in bad {
        let (status, body) = json_of(
            call(Method::POST, "/api/profiles", Some(form.clone()))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{form} -> {body}");
    }
    let mut files: Vec<_> = std::fs::read_dir(&profiles_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(files, ["box.toml"]);
    assert!(!home.path().join(".config/maelstromssh/evil.toml").exists());

    // Rename keeps the settings and removes the old file.
    let form = json!({ "name": "box2", "target": "me@example.com", "port": 2222,
                       "forwards": [], "original": "box" });
    let (status, body) = json_of(
        call(Method::POST, "/api/profiles", Some(form))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!profiles_dir.join("box.toml").exists());
    let (_, hosts) = json_of(call(Method::GET, "/api/hosts", None).await.unwrap()).await;
    let names: Vec<_> = hosts["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].clone())
        .collect();
    assert_eq!(names, [json!("box2")]);

    // Delete, then deleting again or a bad name fails.
    let r = call(Method::DELETE, "/api/profiles/box2", None)
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert!(!profiles_dir.join("box2.toml").exists());
    for name in ["box2", "..%2Fx", "a%2Fb"] {
        let r = call(Method::DELETE, &format!("/api/profiles/{name}"), None)
            .await
            .unwrap();
        assert!(r.status().is_client_error(), "{name}: {}", r.status());
    }

    // Serial profiles: saved with their line settings, listed with them,
    // and refused with bad settings.
    let form = json!({ "name": "console", "target": "/dev/ttyUSB0",
                       "serial": { "baud": 115200, "parity": "even" } });
    let (status, saved) = json_of(
        call(Method::POST, "/api/profiles", Some(form))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["protocol"], "serial");
    assert_eq!(saved["device"], "/dev/ttyUSB0");
    assert_eq!(saved["line"], "115200 8E1");
    assert_eq!(saved["serial"]["flow_control"], "none");
    for form in [
        json!({ "name": "s2", "target": "", "serial": {} }),
        json!({ "name": "s3", "target": "/dev/ttyS0", "serial": { "data_bits": 9 } }),
        json!({ "name": "s4", "target": "/dev/ttyS0", "serial": { "parity": "mark" } }),
    ] {
        let (status, body) = json_of(
            call(Method::POST, "/api/profiles", Some(form.clone()))
                .await
                .unwrap(),
        )
        .await;
        assert!(status.is_client_error(), "{form} -> {status} {body}");
    }
    let (_, hosts) = json_of(call(Method::GET, "/api/hosts", None).await.unwrap()).await;
    assert_eq!(hosts["profiles"][0]["protocol"], "serial", "{hosts}");
    let r = call(Method::DELETE, "/api/profiles/console", None)
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);

    // Telnet and raw profiles: Telnet defaults to port 23, raw needs one.
    let form = json!({ "name": "sw", "protocol": "telnet", "target": "switch.lan" });
    let (status, saved) = json_of(
        call(Method::POST, "/api/profiles", Some(form))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(
        saved,
        json!({ "name": "sw", "protocol": "telnet", "host": "switch.lan", "port": 23 })
    );
    let form = json!({ "name": "sw", "original": "sw", "protocol": "raw", "target": "10.0.0.2", "port": 4001 });
    let (status, saved) = json_of(
        call(Method::POST, "/api/profiles", Some(form))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["protocol"], "raw");
    assert_eq!(saved["port"], 4001);
    for form in [
        json!({ "name": "r2", "protocol": "raw", "target": "10.0.0.2" }),
        json!({ "name": "r3", "protocol": "telnet", "target": "" }),
        json!({ "name": "r4", "protocol": "telnet", "target": "root@box" }),
        json!({ "name": "r5", "protocol": "gopher", "target": "box" }),
    ] {
        let (status, body) = json_of(
            call(Method::POST, "/api/profiles", Some(form.clone()))
                .await
                .unwrap(),
        )
        .await;
        assert!(status.is_client_error(), "{form} -> {status} {body}");
    }
    let r = call(Method::DELETE, "/api/profiles/sw", None)
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);

    let (status, ports) =
        json_of(call(Method::GET, "/api/serial-ports", None).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{ports}");
    assert!(ports.is_array());

    // A broken profile file is reported, not fatal.
    std::fs::write(profiles_dir.join("broken.toml"), "not = [valid").unwrap();
    let (status, hosts) = json_of(call(Method::GET, "/api/hosts", None).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hosts["errors"].as_array().unwrap().len(), 1, "{hosts}");
    let _ = std::fs::remove_file(profiles_dir.join("broken.toml"));

    // Explicit auth method selection in POST /api/profiles.
    for (auth_in, auth_out) in [
        ("password", "password"),
        ("agent", "agent"),
        ("keyboard_interactive", "keyboard-interactive"),
        ("keyboard-interactive", "keyboard-interactive"),
    ] {
        let form = json!({
            "name": "authbox",
            "target": "me@example.com",
            "auth": auth_in,
            "original": "authbox",
        });
        let (status, saved) = json_of(
            call(Method::POST, "/api/profiles", Some(form))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{auth_in}: {saved}");
        assert_eq!(saved["auth"], auth_out, "{auth_in}");
    }
    // `key` requires an identity file.
    let (status, err) = json_of(
        call(
            Method::POST,
            "/api/profiles",
            Some(json!({
                "name": "authbox",
                "target": "me@example.com",
                "auth": "key",
                "original": "authbox",
            })),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");

    let (status, saved) = json_of(
        call(
            Method::POST,
            "/api/profiles",
            Some(json!({
                "name": "authbox",
                "target": "me@example.com",
                "auth": "key",
                "identity": "~/.ssh/id_test",
                "original": "authbox",
            })),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["auth"], "key");
    assert_eq!(saved["identity"], "~/.ssh/id_test");
    let (_, hosts) = json_of(call(Method::GET, "/api/hosts", None).await.unwrap()).await;
    assert_eq!(hosts["profiles"][0]["auth"], "key", "{hosts}");
    let r = call(Method::DELETE, "/api/profiles/authbox", None)
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn default_config_disables_idle_and_reuse() {
    let args = Args::try_parse_from(["maelstromssh-web"]).unwrap();
    assert!(!args.app);
    assert!(!args.no_browser);
    assert!(args.port.is_none());

    let app = App::new(PORT, "a".repeat(64), args.app, None);
    assert!(!app.app_mode);
    assert!(app.idle.is_none());
    assert!(app.runtime_dir.is_none());
    assert!(!app.try_begin_idle_drain());

    // Redacting Debug never prints the token.
    let debug = format!("{app:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(&"a".repeat(64)));

    // Default mode creates no runtime dir, socket, or lock, and has no app routes.
    let b = bearer();
    let ws_proto = format!("maelstromssh, token-{}", "a".repeat(64));
    for (method, uri) in [
        (Method::GET, "/api/ping"),
        (Method::POST, "/api/heartbeat"),
        (Method::POST, "/api/app/redirect"),
        (Method::POST, "/api/app/launch"),
        (Method::GET, "/api/presence"),
    ] {
        let mut headers = ws_headers(&ws_proto);
        headers.push(("authorization", &b));
        headers.push(("origin", ORIGIN));
        let r = router(app.clone())
            .oneshot(request(method, uri, &headers, Body::empty()))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{uri}");
    }

    // Default mode URL does not set &app=1; app mode URL does.
    assert_eq!(
        crate::build_url(8022, "tok", false, None),
        "http://127.0.0.1:8022/#token=tok"
    );
    assert_eq!(
        crate::build_url(8022, "tok", true, Some("id123")),
        "http://127.0.0.1:8022/#token=tok&app=1&launch=id123"
    );
}

#[tokio::test]
async fn presence_ws_checks_token_origin_and_draining() {
    let dir = tempfile::tempdir().unwrap();
    let app = App::new(PORT, "a".repeat(64), true, Some(dir.path().to_path_buf()));
    let good = format!("maelstromssh, token-{}", "a".repeat(64));
    let wrong = format!("maelstromssh, token-{}", "b".repeat(64));

    // Missing or wrong token -> 401.
    for protocols in ["maelstromssh", wrong.as_str()] {
        let mut headers = ws_headers(protocols);
        headers.push(("origin", ORIGIN));
        let r = router(app.clone())
            .oneshot(request(
                Method::GET,
                "/api/presence",
                &headers,
                Body::empty(),
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{protocols}");
    }

    // Missing or wrong Origin -> 403.
    for origin in [None, Some("http://evil.example")] {
        let mut headers = ws_headers(&good);
        if let Some(o) = origin {
            headers.push(("origin", o));
        }
        let r = router(app.clone())
            .oneshot(request(
                Method::GET,
                "/api/presence",
                &headers,
                Body::empty(),
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{origin:?}");
    }

    // Valid token and origin passes auth (426 without a real upgrade stream).
    let mut headers = ws_headers(&good);
    headers.push(("origin", ORIGIN));
    let r = router(app.clone())
        .oneshot(request(
            Method::GET,
            "/api/presence",
            &headers,
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UPGRADE_REQUIRED);

    // Once draining, both /ws and /api/presence refuse new admissions (503).
    app.begin_shutdown();
    for uri in ["/ws", "/api/presence"] {
        let mut headers = ws_headers(&good);
        headers.push(("origin", ORIGIN));
        let r = router(app.clone())
            .oneshot(request(Method::GET, uri, &headers, Body::empty()))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
    }
}

#[tokio::test]
async fn launch_ids_are_one_time_expire_and_cap_at_16() {
    let app = app();
    let b = bearer();
    let sample_spec = || {
        crate::launch::LaunchSpec::from_target(
            maelstromssh_core::target::Target::tcp(
                maelstromssh_core::config::Protocol::Telnet,
                "switch.lan",
                23,
            ),
            Some(std::path::PathBuf::from("/tmp/session.log")),
        )
    };
    let (id, title) = app.register_launch(sample_spec()).unwrap();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(title, "telnet switch.lan:23");

    let r = router(app.clone())
        .oneshot(request(
            Method::GET,
            &format!("/api/launch/{id}"),
            &[("authorization", &b)],
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let info: Value = serde_json::from_str(&text(r).await).unwrap();
    assert_eq!(info["title"], "telnet switch.lan:23");

    // Consuming the launch works once and removes it.
    let taken = app.take_launch(&id).unwrap();
    assert_eq!(taken.host, "switch.lan");
    assert_eq!(
        taken.log.as_deref(),
        Some(std::path::Path::new("/tmp/session.log"))
    );
    assert!(app.take_launch(&id).is_none());

    let r = router(app.clone())
        .oneshot(request(
            Method::GET,
            &format!("/api/launch/{id}"),
            &[("authorization", &b)],
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Expired launch entry is rejected and pruned.
    {
        let mut launches = app.launches.lock().unwrap();
        launches.insert(
            "expired123".into(),
            crate::launch::LaunchEntry {
                spec: sample_spec(),
                title: "expired".into(),
                expires: Instant::now() - Duration::from_secs(1),
            },
        );
    }
    assert!(app.peek_launch_title("expired123").is_none());
    assert!(app.take_launch("expired123").is_none());

    // Cap of 16 pending launches: 17th fails until one is consumed.
    let mut ids = Vec::new();
    for _ in 0..crate::MAX_PENDING_LAUNCHES {
        ids.push(app.register_launch(sample_spec()).unwrap().0);
    }
    assert!(app.register_launch(sample_spec()).is_err());

    assert!(app.take_launch(&ids[0]).is_some());
    let replacement = app.register_launch(sample_spec()).unwrap().0;
    assert_eq!(replacement.len(), 32);
}

#[test]
fn launch_and_reconnect_preserve_auth_and_jump_credentials_without_exposing_paths() {
    use maelstromssh_core::config::{AuthMethod, ForwardKind, ProfileStore, Protocol, SshConfig};

    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let ssh_cfg_path = dir.path().join("ssh_config");
    std::fs::write(
        &ssh_cfg_path,
        "Host bastion\n  User jumpuser\n  Port 2222\n  IdentityFile ~/.ssh/jump_key\n",
    )
    .unwrap();
    let ssh_config = SshConfig::from_file(&ssh_cfg_path, dir.path()).unwrap();
    let cwd = dir.path().join("work");
    std::fs::create_dir(&cwd).unwrap();

    let args = Args::try_parse_from([
        "maelstromssh-web",
        "alice@example.com",
        "--auth",
        "key",
        "-i",
        "keys/id_test",
        "--log",
        "logs/out.log",
        "-J",
        "bastion",
        "-L",
        "8080:localhost:80",
    ])
    .unwrap();
    let spec = crate::launch::resolve_launch_spec_in(&args, &store, &ssh_config, Some(&cwd))
        .unwrap()
        .unwrap();

    // Relative identity and log paths were resolved against `cwd`.
    let expected_key = cwd.join("keys/id_test").display().to_string();
    assert_eq!(
        spec.auth,
        AuthMethod::PublicKey {
            key_path: expected_key.clone()
        }
    );
    assert_eq!(spec.jump.len(), 1);
    assert_eq!(spec.jump[0].host, "bastion");
    assert_eq!(spec.jump[0].port, 2222);
    assert_eq!(spec.jump[0].user, "jumpuser");
    let jump_auth = spec.jump[0].auth.clone();
    assert!(matches!(jump_auth, AuthMethod::Auto { ref identities } if !identities.is_empty()));
    assert_eq!(
        spec.log.as_deref(),
        Some(cwd.join("logs/out.log").as_path())
    );

    // Server-side reconnect reference preserves exact auth, jump credentials,
    // forwards, and custom log path without returning paths to the browser.
    let app = app();
    let reconnect_id = app.register_reconnect(spec.clone()).unwrap();
    assert_eq!(reconnect_id.len(), 32);
    assert!(reconnect_id.bytes().all(|c| c.is_ascii_hexdigit()));

    let restored = app.take_reconnect(&reconnect_id).unwrap();
    assert!(app.take_reconnect(&reconnect_id).is_none());
    assert_eq!(restored.protocol, Protocol::Ssh);
    assert_eq!(
        restored.auth,
        AuthMethod::PublicKey {
            key_path: expected_key
        }
    );
    assert_eq!(restored.jump.len(), 1);
    assert_eq!(restored.jump[0].auth, jump_auth);
    assert_eq!(restored.forwards.len(), 1);
    assert_eq!(restored.forwards[0].kind, ForwardKind::Local);
    assert_eq!(
        restored.log.as_deref(),
        Some(cwd.join("logs/out.log").as_path())
    );

    // Reconnect store is bounded at MAX_RECONNECTS (evicts oldest).
    let mut ids = Vec::new();
    for _ in 0..=crate::MAX_RECONNECTS {
        ids.push(app.register_reconnect(spec.clone()).unwrap());
    }
    assert_eq!(app.reconnects.lock().unwrap().len(), crate::MAX_RECONNECTS);
    assert!(app.take_reconnect(&ids[0]).is_none());
    assert!(app.take_reconnect(ids.last().unwrap()).is_some());
}

#[test]
fn cli_resolve_launch_spec() {
    use maelstromssh_core::config::{
        AuthMethod, ForwardKind, Parity, Profile, ProfileStore, Protocol, SshConfig,
    };

    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    store
        .save(&Profile {
            name: "prod".into(),
            host: "10.0.0.9".into(),
            port: 2222,
            user: "deploy".into(),
            ..Profile::new("prod")
        })
        .unwrap();
    let ssh_config = SshConfig::default();

    // No connection args -> None (preserves default welcome-screen startup).
    let args = Args::try_parse_from(["maelstromssh-web"]).unwrap();
    assert!(
        crate::launch::resolve_launch_spec_with(&args, &store, &ssh_config)
            .unwrap()
            .is_none()
    );

    // SSH target with remote port, jump host, auth, forwards, and custom log.
    let args = Args::try_parse_from([
        "maelstromssh-web",
        "alice@example.com",
        "--target-port",
        "2200",
        "-J",
        "bastion",
        "--auth",
        "password",
        "-L",
        "8080:localhost:80",
        "-D",
        "1080",
        "--log",
        "/tmp/out.log",
    ])
    .unwrap();
    let spec = crate::launch::resolve_launch_spec_with(&args, &store, &ssh_config)
        .unwrap()
        .unwrap();
    assert_eq!(spec.protocol, Protocol::Ssh);
    assert_eq!(spec.user, "alice");
    assert_eq!(spec.host, "example.com");
    assert_eq!(spec.port, 2200);
    assert!(matches!(spec.auth, AuthMethod::Password));
    assert_eq!(spec.jump.len(), 1);
    assert_eq!(spec.jump[0].host, "bastion");
    assert_eq!(spec.forwards.len(), 2);
    assert_eq!(spec.forwards[0].kind, ForwardKind::Local);
    assert_eq!(spec.forwards[1].kind, ForwardKind::Dynamic);
    assert_eq!(
        spec.log.as_deref(),
        Some(std::path::Path::new("/tmp/out.log"))
    );

    // Profile launch.
    let args = Args::try_parse_from(["maelstromssh-web", "--profile", "prod"]).unwrap();
    let spec = crate::launch::resolve_launch_spec_with(&args, &store, &ssh_config)
        .unwrap()
        .unwrap();
    assert_eq!(spec.host, "10.0.0.9");
    assert_eq!(spec.port, 2222);

    // Serial launch.
    let args = Args::try_parse_from([
        "maelstromssh-web",
        "/dev/ttyUSB0",
        "--serial",
        "-b",
        "115200",
        "--parity",
        "even",
    ])
    .unwrap();
    let spec = crate::launch::resolve_launch_spec_with(&args, &store, &ssh_config)
        .unwrap()
        .unwrap();
    assert_eq!(spec.protocol, Protocol::Serial);
    assert_eq!(spec.host, "/dev/ttyUSB0");
    let serial = spec.serial.unwrap();
    assert_eq!(serial.baud, 115_200);
    assert_eq!(serial.parity, Parity::Even);

    // Telnet defaults to 23; raw requires --target-port.
    let args = Args::try_parse_from(["maelstromssh-web", "switch.lan", "--telnet"]).unwrap();
    let spec = crate::launch::resolve_launch_spec_with(&args, &store, &ssh_config)
        .unwrap()
        .unwrap();
    assert_eq!(spec.protocol, Protocol::Telnet);
    assert_eq!(spec.port, 23);

    assert!(Args::try_parse_from(["maelstromssh-web", "10.0.0.2", "--raw"]).is_err());
    let args = Args::try_parse_from([
        "maelstromssh-web",
        "10.0.0.2",
        "--raw",
        "--target-port",
        "4001",
    ])
    .unwrap();
    let spec = crate::launch::resolve_launch_spec_with(&args, &store, &ssh_config)
        .unwrap()
        .unwrap();
    assert_eq!(spec.protocol, Protocol::Raw);
    assert_eq!(spec.port, 4001);

    // Rejects `-L` with `--serial` at CLI parse, and rejects bad `-L` spec on resolve.
    assert!(
        Args::try_parse_from([
            "maelstromssh-web",
            "/dev/ttyUSB0",
            "--serial",
            "-L",
            "8080:localhost:80"
        ])
        .is_err()
    );
    let args = Args::try_parse_from(["maelstromssh-web", "example.com", "-L", "bogus"]).unwrap();
    assert!(crate::launch::resolve_launch_spec_with(&args, &store, &ssh_config).is_err());

    // Rejects `--log` or `--serial` without a target.
    for argv in [
        vec!["maelstromssh-web", "--log", "/tmp/x.log"],
        vec!["maelstromssh-web", "--serial"],
    ] {
        let args = Args::try_parse_from(argv).unwrap();
        assert!(crate::launch::resolve_launch_spec_with(&args, &store, &ssh_config).is_err());
    }
}

#[test]
fn web_auth_choice_and_connect_deserialization() {
    use crate::api::WebAuthChoice;
    use crate::conn::In;
    use maelstromssh_core::target::AuthChoice;

    let a: WebAuthChoice = serde_json::from_str("\"keyboard_interactive\"").unwrap();
    assert_eq!(AuthChoice::from(a), AuthChoice::KeyboardInteractive);
    let b: WebAuthChoice = serde_json::from_str("\"keyboard-interactive\"").unwrap();
    assert_eq!(AuthChoice::from(b), AuthChoice::KeyboardInteractive);
    let c: WebAuthChoice = serde_json::from_str("\"password\"").unwrap();
    assert_eq!(AuthChoice::from(c), AuthChoice::Password);

    // Full connect messages deserialize cleanly.
    let ssh: In = serde_json::from_value(json!({
        "type": "connect",
        "target": "alice@example.com",
        "port": 2222,
        "auth": "key",
        "identity": "~/.ssh/id_ed25519",
        "jump": "bastion:22",
        "forwards": [{ "kind": "local", "spec": "8080:localhost:80" }],
        "log": true,
        "cols": 80,
        "rows": 24,
    }))
    .unwrap();
    assert!(matches!(ssh, In::Connect { log: true, .. }));

    let serial: In = serde_json::from_value(json!({
        "type": "connect",
        "serial": {
            "device": "/dev/ttyUSB0",
            "baud": 115200,
            "data_bits": 8,
            "parity": "none",
            "stop_bits": 1,
            "flow_control": "none",
        },
        "cols": 80,
        "rows": 24,
    }))
    .unwrap();
    assert!(matches!(
        serial,
        In::Connect {
            serial: Some(_),
            ..
        }
    ));

    let launch: In = serde_json::from_value(json!({
        "type": "connect_launch",
        "launch": "0123456789abcdef0123456789abcdef",
        "cols": 100,
        "rows": 30,
    }))
    .unwrap();
    assert!(matches!(launch, In::ConnectLaunch { .. }));

    let reconnect: In = serde_json::from_value(json!({
        "type": "connect_reconnect",
        "reconnect": "fedcba9876543210fedcba9876543210",
        "cols": 100,
        "rows": 30,
    }))
    .unwrap();
    assert!(matches!(reconnect, In::ConnectReconnect { .. }));

    // Injected filesystem path in `log` is rejected by strict boolean typing.
    assert!(
        serde_json::from_value::<In>(json!({
            "type": "connect",
            "target": "alice@example.com",
            "log": "/tmp/evil.log",
            "cols": 80,
            "rows": 24,
        }))
        .is_err()
    );
}

struct TestWs {
    stream: tokio::net::TcpStream,
    buf: Vec<u8>,
}

impl TestWs {
    async fn connect(port: u16, path: &str, token: &str) -> Result<Self, StatusCode> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: maelstromssh, token-{token}\r\n\
             \r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF during WebSocket handshake");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]);
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        buf.drain(..header_end);
        if status != 101 {
            return Err(StatusCode::from_u16(status).unwrap());
        }
        Ok(Self { stream, buf })
    }

    async fn send_json(&mut self, value: &Value) {
        use tokio::io::AsyncWriteExt;

        let payload = value.to_string().into_bytes();
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = vec![0x81u8];
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).await.unwrap();
    }

    async fn ensure_len(&mut self, need: usize) -> Option<()> {
        use tokio::io::AsyncReadExt;

        let mut tmp = [0u8; 4096];
        while self.buf.len() < need {
            let n = self.stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Some(())
    }

    async fn recv_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        self.ensure_len(2).await?;
        let opcode = self.buf[0] & 0x0f;
        let len_byte = self.buf[1] & 0x7f;
        let mut offset = 2;
        let len = if len_byte == 126 {
            self.ensure_len(4).await?;
            offset = 4;
            u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize
        } else if len_byte == 127 {
            self.ensure_len(10).await?;
            offset = 10;
            u64::from_be_bytes(self.buf[2..10].try_into().unwrap()) as usize
        } else {
            len_byte as usize
        };
        self.ensure_len(offset + len).await?;
        let payload = self.buf[offset..offset + len].to_vec();
        self.buf.drain(..offset + len);
        Some((opcode, payload))
    }

    async fn recv_json(&mut self) -> Value {
        loop {
            let (opcode, payload) = self.recv_frame().await.expect("expected JSON ws frame");
            if opcode == 0x1 {
                return serde_json::from_slice(&payload).unwrap();
            }
        }
    }
}

#[tokio::test]
async fn ws_connect_malformed_forwards_injected_log_launch_replay_and_reconnect() {
    use std::os::unix::fs::MetadataExt;
    use tokio::io::AsyncWriteExt;

    let token = "a".repeat(64);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = App::new(port, token.clone(), false, None);
    let server = tokio::spawn(axum::serve(listener, router(app.clone())).into_future());

    // Local raw TCP target that sends a banner and closes.
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let tcp_server = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"HELLO-BANNER\r\n").await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            });
        }
    });

    // 1. Injected log path in `connect` is rejected with `closed`.
    let mut ws = TestWs::connect(port, "/ws", &token).await.unwrap();
    ws.send_json(&json!({
        "type": "connect",
        "target": "alice@127.0.0.1",
        "log": "/tmp/evil.log",
        "cols": 80,
        "rows": 24,
    }))
    .await;
    let msg = ws.recv_json().await;
    assert_eq!(msg["type"], "closed");
    assert!(msg["reason"].as_str().unwrap().contains("bad request"));

    // 2. Malformed forward in `connect` returns `closed`.
    let mut ws = TestWs::connect(port, "/ws", &token).await.unwrap();
    ws.send_json(&json!({
        "type": "connect",
        "target": "alice@127.0.0.1",
        "forwards": [{ "kind": "local", "spec": "bogus" }],
        "cols": 80,
        "rows": 24,
    }))
    .await;
    let msg = ws.recv_json().await;
    assert_eq!(msg["type"], "closed");

    // 3. Valid `connect_launch` consumes launch once, returns opaque `reconnect`
    // without paths, streams output, and writes the custom log file.
    let log_dir = tempfile::tempdir().unwrap();
    let log_path = log_dir.path().join("custom-session.log");
    let spec = crate::launch::LaunchSpec::from_target(
        maelstromssh_core::target::Target::tcp(
            maelstromssh_core::config::Protocol::Raw,
            "127.0.0.1",
            tcp_port,
        ),
        Some(log_path.clone()),
    );
    let (launch_id, _) = app.register_launch(spec).unwrap();

    let mut ws = TestWs::connect(port, "/ws", &token).await.unwrap();
    ws.send_json(&json!({
        "type": "connect_launch",
        "launch": launch_id,
        "cols": 80,
        "rows": 24,
    }))
    .await;
    let params_msg = ws.recv_json().await;
    assert_eq!(params_msg["type"], "launch_params");
    assert!(!params_msg.to_string().contains("custom-session.log"));
    let reconnect_1 = params_msg["reconnect"].as_str().unwrap().to_string();
    assert_eq!(reconnect_1.len(), 32);

    let ready_msg = ws.recv_json().await;
    assert_eq!(ready_msg["type"], "ready");

    let mut saw_banner = false;
    while let Some((opcode, payload)) = ws.recv_frame().await {
        if opcode == 0x2 && String::from_utf8_lossy(&payload).contains("HELLO-BANNER") {
            saw_banner = true;
        }
        if opcode == 0x1 {
            let v: Value = serde_json::from_slice(&payload).unwrap();
            if v["type"] == "closed" {
                break;
            }
        }
    }
    assert!(saw_banner);

    // 4. Replaying the same `launch` id fails.
    let mut replay_ws = TestWs::connect(port, "/ws", &token).await.unwrap();
    replay_ws
        .send_json(&json!({
            "type": "connect_launch",
            "launch": launch_id,
            "cols": 80,
            "rows": 24,
        }))
        .await;
    let msg = replay_ws.recv_json().await;
    assert_eq!(msg["type"], "closed");
    assert!(msg["reason"].as_str().unwrap().contains("expired"));

    // 5. `connect_reconnect` succeeds with rotated reconnect id, and replaying
    // the consumed reconnect id fails.
    let mut reconn_ws = TestWs::connect(port, "/ws", &token).await.unwrap();
    reconn_ws
        .send_json(&json!({
            "type": "connect_reconnect",
            "reconnect": reconnect_1,
            "cols": 80,
            "rows": 24,
        }))
        .await;
    let params_2 = reconn_ws.recv_json().await;
    assert_eq!(params_2["type"], "launch_params");
    let reconnect_2 = params_2["reconnect"].as_str().unwrap().to_string();
    assert_ne!(reconnect_2, reconnect_1);
    let ready_2 = reconn_ws.recv_json().await;
    assert_eq!(ready_2["type"], "ready");
    drop(reconn_ws);

    let mut stale_ws = TestWs::connect(port, "/ws", &token).await.unwrap();
    stale_ws
        .send_json(&json!({
            "type": "connect_reconnect",
            "reconnect": reconnect_1,
            "cols": 80,
            "rows": 24,
        }))
        .await;
    let msg = stale_ws.recv_json().await;
    assert_eq!(msg["type"], "closed");
    assert!(
        msg["reason"]
            .as_str()
            .unwrap()
            .contains("no longer available")
    );

    app.wait_for_sessions(Duration::from_secs(2)).await;
    let log_text = std::fs::read_to_string(&log_path).unwrap();
    assert!(log_text.contains("HELLO-BANNER"));
    let meta = std::fs::symlink_metadata(&log_path).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);

    tcp_server.abort();
    server.abort();
}

#[tokio::test]
async fn presence_ws_unexpected_disconnect_recovery_and_shutdown_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let token = "b".repeat(64);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = App::new(port, token.clone(), true, Some(dir.path().to_path_buf()));
    let redirect = app
        .create_and_track_redirect(dir.path(), &crate::build_url(port, &token, true, None))
        .unwrap();
    assert!(redirect.exists());

    let shutdown = app.shutdown.clone();
    let server = tokio::spawn(
        axum::serve(listener, router(app.clone()))
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .into_future(),
    );

    let active_ws = || app.idle.as_ref().unwrap().lock().unwrap().active_ws();

    // 1. Real upgraded presence socket keeps active_ws == 1.
    let ws1 = TestWs::connect(port, "/api/presence", &token)
        .await
        .unwrap();
    assert_eq!(active_ws(), 1);
    assert!(!app.try_begin_idle_drain());

    // 2. Unexpected TCP drop clears active_ws back to 0.
    drop(ws1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while active_ws() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // 3. Recovery opens a new presence socket (active_ws == 1), then closing
    // the last tab drops active_ws to 0.
    let ws2 = TestWs::connect(port, "/api/presence", &token)
        .await
        .unwrap();
    assert_eq!(active_ws(), 1);
    drop(ws2);
    tokio::time::timeout(Duration::from_secs(2), async {
        while active_ws() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // 4. Live session + shutdown waits for session completion and cleans up redirect files.
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let _tcp_task = tokio::spawn(async move {
        if let Ok((_s, _)) = tcp_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let log_path = dir.path().join("app-session.log");
    let spec = crate::launch::LaunchSpec::from_target(
        maelstromssh_core::target::Target::tcp(
            maelstromssh_core::config::Protocol::Raw,
            "127.0.0.1",
            tcp_port,
        ),
        Some(log_path.clone()),
    );
    let (launch_id, _) = app.register_launch(spec).unwrap();
    let mut tab_ws = TestWs::connect(port, "/ws", &token).await.unwrap();
    tab_ws
        .send_json(&json!({
            "type": "connect_launch",
            "launch": launch_id,
            "cols": 80,
            "rows": 24,
        }))
        .await;
    assert_eq!(tab_ws.recv_json().await["type"], "launch_params");
    assert_eq!(tab_ws.recv_json().await["type"], "ready");
    assert_eq!(*app.active_sessions.borrow(), 1);

    app.begin_shutdown();
    app.wait_for_sessions(Duration::from_secs(2)).await;
    assert_eq!(*app.active_sessions.borrow(), 0);
    assert!(log_path.exists());

    app.cleanup_redirects();
    assert!(!redirect.exists());

    let _ = server.await;
}
