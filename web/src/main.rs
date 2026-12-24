//! maelstromssh-web: SSH in the browser. Serves a terminal, a file browser and
//! port-forward management on 127.0.0.1, driven by the same core engine as
//! the CLI and GUI.
//!
//! Only this machine can connect, and every request needs the random token
//! from the printed link (see `auth`).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::routing::{delete, get, post, put};
use axum::{Router, middleware};
use clap::Parser;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

mod api;
mod assets;
mod auth;
mod conn;
mod idle;
mod instance;
#[cfg(test)]
mod tests;

/// How long the browser has to read the redirect file before it is deleted.
pub const REDIRECT_FILE_LIFETIME: Duration = Duration::from_secs(30);

/// Tried first when `--port` is not given; a free port is used if that is taken.
const DEFAULT_PORT: u16 = 8022;

/// Maximum time waited for graceful server shutdown after cancellation.
const GRACEFUL_SHUTDOWN_WAIT: Duration = Duration::from_secs(6);

#[derive(Parser, Debug, Clone)]
#[command(
    name = "maelstromssh-web",
    version,
    about = "SSH in the browser: terminal, file browser and port forwards"
)]
struct Args {
    /// Port on 127.0.0.1 (default: 8022, or any free port if that is taken).
    #[arg(short, long)]
    port: Option<u16>,
    /// Only print the link; do not open a browser.
    #[arg(long)]
    no_browser: bool,
    /// Launch as a desktop app: reuse a running instance and exit automatically
    /// after the browser closes.
    #[arg(long)]
    app: bool,
}

/// State shared by every request.
pub struct App {
    pub token: String,
    pub port: u16,
    pub app_mode: bool,
    pub idle: Option<Mutex<idle::IdleState>>,
    pub shutdown: CancellationToken,
    pub runtime_dir: Option<PathBuf>,
    pub redirect_files: Mutex<Vec<PathBuf>>,
    /// Live connections, so file transfers (plain HTTP) can find the SSH
    /// session that a terminal tab opened.
    pub conns: Mutex<HashMap<u64, Arc<conn::Conn>>>,
    pub next_id: AtomicU64,
    /// One-time download tickets (see `api::download_ticket`).
    pub tickets: Mutex<HashMap<String, api::Ticket>>,
}

impl App {
    pub fn new(
        port: u16,
        token: String,
        app_mode: bool,
        runtime_dir: Option<PathBuf>,
    ) -> Arc<Self> {
        let idle = app_mode
            .then(|| Mutex::new(idle::IdleState::new(Instant::now(), idle::APP_IDLE_GRACE)));
        Arc::new(Self {
            token,
            port,
            app_mode,
            idle,
            shutdown: CancellationToken::new(),
            runtime_dir,
            redirect_files: Mutex::default(),
            conns: Mutex::default(),
            next_id: AtomicU64::new(1),
            tickets: Mutex::default(),
        })
    }

    pub fn conn(&self, id: u64) -> Option<Arc<conn::Conn>> {
        self.conns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&id)
            .cloned()
    }

    pub fn ws_open(&self) {
        if let Some(idle) = &self.idle {
            idle.lock()
                .unwrap_or_else(|p| p.into_inner())
                .on_ws_open(Instant::now());
        }
    }

    pub fn ws_close(&self) {
        if let Some(idle) = &self.idle {
            idle.lock()
                .unwrap_or_else(|p| p.into_inner())
                .on_ws_close(Instant::now());
        }
    }

    pub fn touch_idle(&self) {
        if let Some(idle) = &self.idle {
            idle.lock()
                .unwrap_or_else(|p| p.into_inner())
                .on_activity(Instant::now());
        }
    }

    pub fn should_idle_exit(&self) -> bool {
        self.idle.as_ref().is_some_and(|m| {
            m.lock()
                .unwrap_or_else(|p| p.into_inner())
                .should_exit(Instant::now())
        })
    }

    pub fn track_redirect(&self, path: PathBuf) {
        self.redirect_files
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(path);
    }

    pub fn remove_redirect(&self, path: &Path) {
        let _ = std::fs::remove_file(path);
        let mut files = self
            .redirect_files
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        files.retain(|p| p != path);
    }

    pub fn cleanup_redirects(&self) {
        let files = std::mem::take(
            &mut *self
                .redirect_files
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
        );
        for path in files {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();

    if args.app {
        run_app_mode(&args).await
    } else {
        run_default_mode(&args).await
    }
}

async fn bind_port(port: Option<u16>) -> Result<TcpListener> {
    match port {
        Some(port) => TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .with_context(|| format!("listening on 127.0.0.1:{port}")),
        None => match TcpListener::bind((Ipv4Addr::LOCALHOST, DEFAULT_PORT)).await {
            Ok(l) => Ok(l),
            Err(_) => Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?),
        },
    }
}

async fn run_default_mode(args: &Args) -> Result<()> {
    let listener = bind_port(args.port).await?;
    let port = listener.local_addr()?.port();
    let app = App::new(port, auth::new_token()?, false, None);

    // The token goes in the fragment, which the browser never sends anywhere.
    let url = format!("http://127.0.0.1:{port}/#token={}", app.token);
    println!("MaelstromSSH web UI: {url}");
    println!("Only this machine can connect. Keep the link private; Ctrl-C stops the server.");
    let opener = if args.no_browser {
        None
    } else {
        let dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        open_browser_in(&dir, &format!("maelstromssh-web-{port}.html"), &url)
    };
    if let Some(path) = opener.clone() {
        // The browser reads the file right away; don't leave the token on
        // disk for the whole session.
        tokio::spawn(async move {
            tokio::time::sleep(REDIRECT_FILE_LIFETIME).await;
            let _ = std::fs::remove_file(path);
        });
    }

    let mut terminate = signal(SignalKind::terminate()).context("SIGTERM handler")?;
    let mut hangup = signal(SignalKind::hangup()).context("SIGHUP handler")?;
    let result = tokio::select! {
        r = axum::serve(listener, router(app)) => r.context("web server"),
        _ = tokio::signal::ctrl_c() => Ok(()),
        _ = terminate.recv() => Ok(()),
        _ = hangup.recv() => Ok(()),
    };
    if let Some(path) = opener {
        let _ = std::fs::remove_file(path);
    }
    result
}

async fn run_app_mode(args: &Args) -> Result<()> {
    let runtime_dir = instance::runtime_dir(None)?;
    let uid = instance::current_uid();
    let lock = instance::acquire_lock(&runtime_dir)?;
    let existing = tokio::task::spawn_blocking({
        let dir = runtime_dir.clone();
        move || instance::discover_or_cleanup(&dir, uid)
    })
    .await?;

    if let Some(ref record) = existing
        && args.port.is_none_or(|p| p == record.port)
    {
        let record = record.clone();
        drop(lock);
        return handoff_existing_instance(&runtime_dir, &record, args.no_browser).await;
    }

    let listener = bind_port(args.port).await?;
    let port = listener.local_addr()?.port();
    let token = auth::new_token()?;

    // If `--port` was explicitly requested and differs from a live primary
    // instance, leave the primary instance file untouched.
    let instance_guard = if existing.is_none() {
        Some(instance::write_instance_record(
            &runtime_dir,
            &instance::InstanceRecord {
                pid: std::process::id(),
                port,
                token: token.clone(),
            },
        )?)
    } else {
        None
    };
    drop(lock);

    let app = App::new(port, token, true, Some(runtime_dir.clone()));
    let url = format!("http://127.0.0.1:{port}/#token={}", app.token);
    println!("MaelstromSSH web UI: {url}");
    println!(
        "Only this machine can connect. Keep the link private; exits automatically after the browser closes."
    );

    if !args.no_browser {
        let filename = format!("maelstromssh-web-{port}-{}.html", std::process::id());
        if let Some(path) = open_browser_in(&runtime_dir, &filename, &url) {
            app.track_redirect(path.clone());
            let app_cleanup = app.clone();
            tokio::spawn(async move {
                tokio::time::sleep(REDIRECT_FILE_LIFETIME).await;
                app_cleanup.remove_redirect(&path);
            });
        }
    }

    let mut terminate = signal(SignalKind::terminate()).context("SIGTERM handler")?;
    let mut hangup = signal(SignalKind::hangup()).context("SIGHUP handler")?;
    tokio::spawn({
        let shutdown = app.shutdown.clone();
        async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
                _ = hangup.recv() => {}
            }
            shutdown.cancel();
        }
    });
    tokio::spawn({
        let app = app.clone();
        async move {
            loop {
                tokio::time::sleep(idle::IDLE_CHECK_INTERVAL).await;
                if app.should_idle_exit() {
                    app.shutdown.cancel();
                    break;
                }
            }
        }
    });

    let shutdown = app.shutdown.clone();
    let mut serve = std::pin::pin!(std::future::IntoFuture::into_future(
        axum::serve(listener, router(app.clone()))
            .with_graceful_shutdown(shutdown.clone().cancelled_owned())
    ));
    let result = tokio::select! {
        r = &mut serve => r.context("web server"),
        _ = shutdown.cancelled() => {
            match tokio::time::timeout(GRACEFUL_SHUTDOWN_WAIT, &mut serve).await {
                Ok(r) => r.context("web server"),
                Err(_) => Ok(()),
            }
        }
    };

    app.cleanup_redirects();
    drop(instance_guard);
    result
}

async fn handoff_existing_instance(
    runtime_dir: &Path,
    record: &instance::InstanceRecord,
    no_browser: bool,
) -> Result<()> {
    let url = format!("http://127.0.0.1:{}/#token={}", record.port, record.token);
    if no_browser {
        println!("MaelstromSSH web UI: {url}");
        return Ok(());
    }

    let filename = format!(
        "maelstromssh-web-{}-{}.html",
        record.port,
        std::process::id()
    );
    if let Some(path) = open_browser_in(runtime_dir, &filename, &url) {
        let port = record.port;
        let token = record.token.clone();
        let reg = tokio::task::spawn_blocking(move || {
            instance::register_redirect(port, &token, &filename)
        })
        .await?;
        if let Err(e) = reg {
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
    }
    Ok(())
}

fn router(app: Arc<App>) -> Router {
    let api = Router::new()
        .route("/ws", get(conn::ws))
        .route("/api/ping", get(api::ping))
        .route("/api/heartbeat", post(api::heartbeat))
        .route("/api/app/redirect", post(api::app_redirect))
        .route("/api/hosts", get(api::hosts))
        .route("/api/serial-ports", get(api::serial_ports))
        .route("/api/profiles", post(api::save_profile))
        .route("/api/profiles/{name}", delete(api::delete_profile))
        .route("/api/known-hosts", get(api::known_hosts))
        .route("/api/known-hosts/{line}", delete(api::delete_known_host))
        .route("/api/keys", get(api::ssh_keys).post(api::generate_ssh_key))
        .route("/api/snippets", get(api::snippets).post(api::save_snippet))
        .route("/api/snippets/{name}", delete(api::delete_snippet))
        .route("/api/conn/{id}/download", post(api::download_ticket))
        .route(
            "/api/conn/{id}/upload",
            put(api::upload).layer(axum::extract::DefaultBodyLimit::disable()),
        )
        .layer(middleware::from_fn_with_state(
            app.clone(),
            auth::require_token,
        ));

    Router::new()
        .route("/", get(assets::index))
        .route("/download/{ticket}", get(api::download))
        .route("/assets/{file}", get(assets::serve))
        .merge(api)
        .layer(middleware::from_fn_with_state(
            app.clone(),
            auth::check_host,
        ))
        .layer(middleware::from_fn(auth::security_headers))
        .with_state(app)
}

/// Opens the browser through a private redirect file rather than the URL
/// itself, so the token never shows up in another process's command line
/// (which every local user can read). Returns the file to delete on exit.
fn open_browser_in(dir: &Path, filename: &str, url: &str) -> Option<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let path = dir.join(filename);
    let _ = std::fs::remove_file(&path);
    let page = format!(
        "<!doctype html><meta http-equiv=\"refresh\" content=\"0;url={url}\">\
         <title>MaelstromSSH</title><a href=\"{url}\">Open MaelstromSSH</a>\n"
    );
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .and_then(|mut f| f.write_all(page.as_bytes()));
    if let Err(e) = written {
        eprintln!("Could not open a browser ({e}); open the link above.");
        return None;
    }
    let spawned = std::process::Command::new("xdg-open")
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if spawned.is_err() {
        eprintln!("xdg-open is not available; open the link above.");
        let _ = std::fs::remove_file(&path);
        return None;
    }
    Some(path)
}
