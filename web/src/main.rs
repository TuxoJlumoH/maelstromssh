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
mod launch;
#[cfg(test)]
mod tests;

/// How long the browser has to read the redirect file before it is deleted.
pub const REDIRECT_FILE_LIFETIME: Duration = Duration::from_secs(30);

/// How long a one-time CLI launch spec stays valid waiting for the browser tab.
const LAUNCH_LIFETIME: Duration = Duration::from_secs(300);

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
pub struct Args {
    /// Port on 127.0.0.1 (default: 8022, or any free port if that is taken).
    #[arg(short, long)]
    pub port: Option<u16>,
    /// Only print the link; do not open a browser.
    #[arg(long)]
    pub no_browser: bool,
    /// Launch as a desktop app: reuse a running instance and exit automatically
    /// after the browser closes.
    #[arg(long)]
    pub app: bool,
    /// user@host, or just host (defaults to $USER). Host aliases from
    /// ~/.ssh/config work. Omit if using --profile.
    pub target: Option<String>,
    /// Load connection settings from a saved profile.
    #[arg(long, conflicts_with = "target")]
    pub profile: Option<String>,
    /// Remote SSH, Telnet or raw TCP port (default 22 for SSH, 23 for Telnet).
    #[arg(long = "target-port", value_name = "PORT")]
    pub target_port: Option<u16>,
    /// Private key to try first.
    #[arg(short = 'i', long)]
    pub identity: Option<PathBuf>,
    /// Authentication method (default: auto).
    #[arg(long, value_enum)]
    pub auth: Option<maelstromssh_core::target::AuthChoice>,
    /// Connect through one or more jump hosts (`[user@]host[:port][,...]`).
    #[arg(short = 'J', long = "jump", value_name = "JUMP")]
    pub jump: Option<String>,
    /// Open <target> as a serial (COM) port (e.g. /dev/ttyUSB0).
    #[arg(long, conflicts_with_all = ["target_port", "auth", "identity", "jump", "profile", "telnet", "raw"])]
    pub serial: bool,
    /// Connect over Telnet (port 23 unless --target-port is given).
    #[arg(long, conflicts_with_all = ["auth", "identity", "jump", "profile", "raw"])]
    pub telnet: bool,
    /// Open a raw TCP connection (needs --target-port).
    #[arg(long, requires = "target_port", conflicts_with_all = ["auth", "identity", "jump", "profile"])]
    pub raw: bool,
    #[command(flatten)]
    pub line: launch::LineArgs,
    /// Local forward: [bind:]port:host:hostport (repeatable).
    #[arg(short = 'L', long = "local-forward", value_name = "SPEC", conflicts_with_all = ["serial", "telnet", "raw"])]
    pub local: Vec<String>,
    /// Remote forward: [bind:]port:host:hostport (repeatable).
    #[arg(short = 'R', long = "remote-forward", value_name = "SPEC", conflicts_with_all = ["serial", "telnet", "raw"])]
    pub remote: Vec<String>,
    /// Dynamic (SOCKS5) forward: [bind:]port (repeatable).
    #[arg(short = 'D', long = "dynamic-forward", value_name = "SPEC", conflicts_with_all = ["serial", "telnet", "raw"])]
    pub dynamic: Vec<String>,
    /// Save everything the session prints to FILE (appended). A folder gets a
    /// dated file; &H, &P, &Y, &M, &D, &T in the name become the host, port,
    /// date and time.
    #[arg(long, value_name = "FILE")]
    pub log: Option<PathBuf>,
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
    /// One-time CLI startup launch specs (see `launch`).
    pub launches: Mutex<HashMap<String, launch::LaunchEntry>>,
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
            launches: Mutex::default(),
        })
    }

    pub fn register_launch(&self, spec: launch::LaunchSpec) -> Result<(String, String)> {
        let id = auth::new_token()?;
        let title = spec.label();
        let now = Instant::now();
        let mut launches = self.launches.lock().unwrap_or_else(|p| p.into_inner());
        launches.retain(|_, entry| entry.expires > now);
        launches.insert(
            id.clone(),
            launch::LaunchEntry {
                spec,
                title: title.clone(),
                expires: now + LAUNCH_LIFETIME,
            },
        );
        Ok((id, title))
    }

    pub fn peek_launch_title(&self, id: &str) -> Option<String> {
        let now = Instant::now();
        let launches = self.launches.lock().unwrap_or_else(|p| p.into_inner());
        launches
            .get(id)
            .filter(|entry| entry.expires > now)
            .map(|entry| entry.title.clone())
    }

    pub fn take_launch(&self, id: &str) -> Option<launch::LaunchSpec> {
        let now = Instant::now();
        let mut launches = self.launches.lock().unwrap_or_else(|p| p.into_inner());
        launches
            .remove(id)
            .filter(|entry| entry.expires > now)
            .map(|entry| entry.spec)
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
    let launch_spec = launch::resolve_launch_spec(&args)?;

    if args.app {
        run_app_mode(&args, launch_spec).await
    } else {
        run_default_mode(&args, launch_spec).await
    }
}

fn build_url(port: u16, token: &str, launch_id: Option<&str>) -> String {
    match launch_id {
        Some(id) => format!("http://127.0.0.1:{port}/#token={token}&launch={id}"),
        None => format!("http://127.0.0.1:{port}/#token={token}"),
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

async fn run_default_mode(args: &Args, launch_spec: Option<launch::LaunchSpec>) -> Result<()> {
    let listener = bind_port(args.port).await?;
    let port = listener.local_addr()?.port();
    let app = App::new(port, auth::new_token()?, false, None);
    let launch_id = match launch_spec {
        Some(spec) => Some(app.register_launch(spec)?.0),
        None => None,
    };

    // The token (and optional one-time launch id) goes in the fragment, which
    // the browser never sends anywhere.
    let url = build_url(port, &app.token, launch_id.as_deref());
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

async fn run_app_mode(args: &Args, launch_spec: Option<launch::LaunchSpec>) -> Result<()> {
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
        return handoff_existing_instance(&runtime_dir, &record, args.no_browser, launch_spec)
            .await;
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
    let launch_id = match launch_spec {
        Some(spec) => Some(app.register_launch(spec)?.0),
        None => None,
    };
    let url = build_url(port, &app.token, launch_id.as_deref());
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
    launch_spec: Option<launch::LaunchSpec>,
) -> Result<()> {
    let launch_id = match launch_spec {
        Some(spec) => {
            let dir = runtime_dir.to_path_buf();
            let port = record.port;
            let token = record.token.clone();
            Some(
                tokio::task::spawn_blocking(move || {
                    instance::register_launch(&dir, port, &token, &spec)
                })
                .await??,
            )
        }
        None => None,
    };
    let url = build_url(record.port, &record.token, launch_id.as_deref());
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
        .route("/api/app/launch", post(api::app_launch))
        .route("/api/launch/{id}", get(api::launch_info))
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
