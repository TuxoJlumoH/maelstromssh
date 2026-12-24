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
    assert!(!app.should_idle_exit());

    let b = bearer();
    let r = router(app.clone())
        .oneshot(request(
            Method::GET,
            "/api/ping",
            &[("authorization", &b)],
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&text(r).await).unwrap();
    assert_eq!(body["app_mode"], false);

    let r = router(app)
        .oneshot(request(
            Method::POST,
            "/api/app/redirect",
            &[
                ("authorization", &b),
                ("origin", ORIGIN),
                ("content-type", "application/json"),
            ],
            Body::from(r#"{"file":"maelstromssh-web-8022-1.html"}"#),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn ping_and_heartbeat_require_token_and_origin() {
    let dir = tempfile::tempdir().unwrap();
    let app = App::new(PORT, "a".repeat(64), true, Some(dir.path().to_path_buf()));
    let wrong = format!("Bearer {}", "b".repeat(64));
    let b = bearer();

    for (method, uri) in [
        (Method::GET, "/api/ping"),
        (Method::GET, "/api/launch/some-id"),
        (Method::POST, "/api/heartbeat"),
        (Method::POST, "/api/app/redirect"),
        (Method::POST, "/api/app/launch"),
    ] {
        for auth in [None, Some(wrong.as_str())] {
            let mut headers = vec![("origin", ORIGIN)];
            if let Some(a) = auth {
                headers.push(("authorization", a));
            }
            let r = router(app.clone())
                .oneshot(request(method.clone(), uri, &headers, Body::empty()))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
    }

    for (uri, body) in [
        ("/api/heartbeat", ""),
        (
            "/api/app/redirect",
            r#"{"file":"maelstromssh-web-8022-1.html"}"#,
        ),
        (
            "/api/app/launch",
            r#"{"file":"maelstromssh-web-launch-1-abc.json"}"#,
        ),
    ] {
        for origin in [None, Some("http://evil.example")] {
            let mut headers = vec![
                ("authorization", b.as_str()),
                ("content-type", "application/json"),
            ];
            if let Some(o) = origin {
                headers.push(("origin", o));
            }
            let r = router(app.clone())
                .oneshot(request(Method::POST, uri, &headers, Body::from(body)))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{uri} {origin:?}");
        }
    }
}

#[tokio::test]
async fn app_redirect_cleanup_rejects_path_traversal() {
    let dir = tempfile::tempdir().unwrap();
    let app = App::new(PORT, "a".repeat(64), true, Some(dir.path().to_path_buf()));
    let b = bearer();

    for bad in [
        "../foo.html",
        "foo.html",
        "maelstromssh-web-1/2.html",
        "maelstromssh-web-..html",
        "maelstromssh-web-1.txt",
        r"maelstromssh-web-1\2.html",
    ] {
        let body = json!({ "file": bad }).to_string();
        let r = router(app.clone())
            .oneshot(request(
                Method::POST,
                "/api/app/redirect",
                &[
                    ("authorization", &b),
                    ("origin", ORIGIN),
                    ("content-type", "application/json"),
                ],
                Body::from(body),
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad}");
    }

    let r = router(app.clone())
        .oneshot(request(
            Method::POST,
            "/api/app/redirect",
            &[
                ("authorization", &b),
                ("origin", ORIGIN),
                ("content-type", "application/json"),
            ],
            Body::from(r#"{"file":"maelstromssh-web-18999-42.html"}"#),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        app.redirect_files.lock().unwrap().as_slice(),
        &[dir.path().join("maelstromssh-web-18999-42.html")]
    );
}

#[tokio::test]
async fn app_mode_ping_and_heartbeat_work() {
    let dir = tempfile::tempdir().unwrap();
    let app = App::new(PORT, "a".repeat(64), true, Some(dir.path().to_path_buf()));
    let b = bearer();

    let r = router(app.clone())
        .oneshot(request(
            Method::GET,
            "/api/ping",
            &[("authorization", &b)],
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&text(r).await).unwrap();
    assert_eq!(body["app"], "maelstromssh");
    assert_eq!(body["pid"], std::process::id());
    assert_eq!(body["app_mode"], true);

    let r = router(app)
        .oneshot(request(
            Method::POST,
            "/api/heartbeat",
            &[("authorization", &b), ("origin", ORIGIN)],
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn pending_launch_is_one_time_and_exposed_via_api() {
    let app = app();
    let b = bearer();
    let spec = crate::launch::LaunchSpec::from_target(
        maelstromssh_core::target::Target::tcp(
            maelstromssh_core::config::Protocol::Telnet,
            "switch.lan",
            23,
        ),
        Some(std::path::PathBuf::from("/tmp/session.log")),
    );
    let (id, title) = app.register_launch(spec).unwrap();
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

    let r = router(app)
        .oneshot(request(
            Method::GET,
            &format!("/api/launch/{id}"),
            &[("authorization", &b)],
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn app_launch_validates_file_and_registers_launch() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let app = App::new(PORT, "a".repeat(64), true, Some(dir.path().to_path_buf()));
    let b = bearer();

    for bad in [
        "../foo.json",
        "foo.json",
        "maelstromssh-web-launch-1/2.json",
        "maelstromssh-web-1.html",
    ] {
        let r = router(app.clone())
            .oneshot(request(
                Method::POST,
                "/api/app/launch",
                &[
                    ("authorization", &b),
                    ("origin", ORIGIN),
                    ("content-type", "application/json"),
                ],
                Body::from(json!({ "file": bad }).to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad}");
    }

    // Reject 0644 files.
    let spec = crate::launch::LaunchSpec::from_target(
        maelstromssh_core::target::Target::tcp(
            maelstromssh_core::config::Protocol::Raw,
            "10.0.0.2",
            4001,
        ),
        None,
    );
    let bad_file = dir.path().join("maelstromssh-web-launch-bad.json");
    std::fs::write(&bad_file, serde_json::to_vec(&spec).unwrap()).unwrap();
    std::fs::set_permissions(&bad_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let r = router(app.clone())
        .oneshot(request(
            Method::POST,
            "/api/app/launch",
            &[
                ("authorization", &b),
                ("origin", ORIGIN),
                ("content-type", "application/json"),
            ],
            Body::from(r#"{"file":"maelstromssh-web-launch-bad.json"}"#),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // Valid 0600 file succeeds and is deleted after registration.
    let good_file = dir.path().join("maelstromssh-web-launch-good.json");
    std::fs::write(&good_file, serde_json::to_vec(&spec).unwrap()).unwrap();
    std::fs::set_permissions(&good_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let r = router(app.clone())
        .oneshot(request(
            Method::POST,
            "/api/app/launch",
            &[
                ("authorization", &b),
                ("origin", ORIGIN),
                ("content-type", "application/json"),
            ],
            Body::from(r#"{"file":"maelstromssh-web-launch-good.json"}"#),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&text(r).await).unwrap();
    let id = body["launch"].as_str().unwrap();
    assert_eq!(body["title"], "raw 10.0.0.2:4001");
    assert!(!good_file.exists());
    assert!(app.take_launch(id).is_some());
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
    use maelstromssh_core::target::AuthChoice;

    let a: WebAuthChoice = serde_json::from_str("\"keyboard_interactive\"").unwrap();
    assert_eq!(AuthChoice::from(a), AuthChoice::KeyboardInteractive);
    let b: WebAuthChoice = serde_json::from_str("\"keyboard-interactive\"").unwrap();
    assert_eq!(AuthChoice::from(b), AuthChoice::KeyboardInteractive);
    let c: WebAuthChoice = serde_json::from_str("\"password\"").unwrap();
    assert_eq!(AuthChoice::from(c), AuthChoice::Password);
}
