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

/// Maximum number of unconsumed launch specs queued on the server.
pub const MAX_PENDING_LAUNCHES: usize = 16;

/// Maximum number of opaque reconnect references kept on the server.
pub const MAX_RECONNECTS: usize = 64;

/// Tried first when `--port` is not given; a free port is used if that is taken.
const DEFAULT_PORT: u16 = 8022;

/// Maximum time waited for graceful HTTP server shutdown after cancellation.
pub(crate) const GRACEFUL_SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// Maximum time waited for active session tasks to finish and close logs.
pub(crate) const SESSION_SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// Maximum time waited for the control socket accept task to stop on shutdown.
pub(crate) const CONTROL_SHUTDOWN_WAIT: Duration = Duration::from_secs(1);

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
    #[arg(long, conflicts_with = "app")]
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
    /// Opaque reconnect references preserving CLI-resolved auth/jump/log specs.
    pub reconnects: Mutex<HashMap<String, launch::ReconnectEntry>>,
    /// Count of active spawned session tasks so shutdown can wait for logs to close.
    pub active_sessions: tokio::sync::watch::Sender<usize>,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("port", &self.port)
            .field("app_mode", &self.app_mode)
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// RAII guard for an admitted WebSocket (terminal or presence).
pub struct WsGuard(Option<Arc<App>>);

impl Drop for WsGuard {
    fn drop(&mut self) {
        if let Some(app) = self.0.take() {
            app.ws_close();
        }
    }
}

/// RAII guard for a running session task so shutdown waits for log close.
pub struct SessionGuard(Arc<App>);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.active_sessions.send_modify(|n| {
            *n = n.saturating_sub(1);
        });
    }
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
        let (active_sessions, _) = tokio::sync::watch::channel(0usize);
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
            reconnects: Mutex::default(),
            active_sessions,
        })
    }

    pub fn register_launch(&self, spec: launch::LaunchSpec) -> Result<(String, String)> {
        let id = auth::new_launch_id()?;
        let title = spec.label();
        let now = Instant::now();
        let mut launches = self.launches.lock().unwrap_or_else(|p| p.into_inner());
        launches.retain(|_, entry| entry.expires > now);
        if launches.len() >= MAX_PENDING_LAUNCHES {
            anyhow::bail!("too many pending launches (limit {MAX_PENDING_LAUNCHES})");
        }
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

    /// Stores a resolved launch spec under a fresh opaque reconnect id so the
    /// browser's Reconnect button can reproduce exact credentials without
    /// receiving local filesystem paths.
    pub fn register_reconnect(&self, spec: launch::LaunchSpec) -> Result<String> {
        let id = auth::new_launch_id()?;
        let now = Instant::now();
        let mut reconnects = self.reconnects.lock().unwrap_or_else(|p| p.into_inner());
        if reconnects.len() >= MAX_RECONNECTS
            && let Some(oldest) = reconnects
                .iter()
                .min_by_key(|(_, e)| e.created)
                .map(|(k, _)| k.clone())
        {
            reconnects.remove(&oldest);
        }
        reconnects.insert(id.clone(), launch::ReconnectEntry { spec, created: now });
        Ok(id)
    }

    /// Consumes a reconnect reference once; callers rotate to a fresh id.
    pub fn take_reconnect(&self, id: &str) -> Option<launch::LaunchSpec> {
        self.reconnects
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id)
            .map(|entry| entry.spec)
    }

    pub fn conn(&self, id: u64) -> Option<Arc<conn::Conn>> {
        self.conns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&id)
            .cloned()
    }

    pub fn try_acquire_ws_guard(self: &Arc<Self>) -> Option<WsGuard> {
        let Some(idle) = &self.idle else {
            return Some(WsGuard(None));
        };
        let admitted = idle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .try_admit_ws(Instant::now());
        admitted.then(|| WsGuard(Some(self.clone())))
    }

    fn ws_close(&self) {
        if let Some(idle) = &self.idle {
            idle.lock()
                .unwrap_or_else(|p| p.into_inner())
                .on_ws_close(Instant::now());
        }
    }

    pub fn try_admit_control(&self) -> bool {
        let Some(idle) = &self.idle else {
            return true;
        };
        idle.lock()
            .unwrap_or_else(|p| p.into_inner())
            .try_admit_control(Instant::now())
    }

    pub fn is_draining(&self) -> bool {
        self.idle
            .as_ref()
            .is_some_and(|m| m.lock().unwrap_or_else(|p| p.into_inner()).is_draining())
    }

    pub fn try_begin_idle_drain(&self) -> bool {
        self.idle.as_ref().is_some_and(|m| {
            m.lock()
                .unwrap_or_else(|p| p.into_inner())
                .try_begin_drain(Instant::now())
        })
    }

    pub fn begin_shutdown(&self) {
        if let Some(idle) = &self.idle {
            idle.lock().unwrap_or_else(|p| p.into_inner()).begin_drain();
        }
        self.shutdown.cancel();
    }

    pub fn enter_session(self: &Arc<Self>) -> SessionGuard {
        self.active_sessions.send_modify(|n| *n += 1);
        SessionGuard(self.clone())
    }

    pub async fn wait_for_sessions(&self, timeout: Duration) {
        let mut rx = self.active_sessions.subscribe();
        let _ = tokio::time::timeout(timeout, rx.wait_for(|&count| count == 0)).await;
    }

    pub fn create_and_track_redirect(self: &Arc<Self>, dir: &Path, url: &str) -> Result<PathBuf> {
        let path = instance::create_redirect_file(dir, url)?;
        self.track_redirect(path.clone());
        let app_cleanup = self.clone();
        let cleanup_path = path.clone();
        tokio::spawn(async move {
            tokio::time::sleep(REDIRECT_FILE_LIFETIME).await;
            app_cleanup.remove_redirect(&cleanup_path);
        });
        Ok(path)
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

pub fn build_url(port: u16, token: &str, app_mode: bool, launch_id: Option<&str>) -> String {
    let mut url = format!("http://127.0.0.1:{port}/#token={token}");
    if app_mode {
        url.push_str("&app=1");
    }
    if let Some(id) = launch_id {
        url.push_str("&launch=");
        url.push_str(id);
    }
    url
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
    let url = build_url(port, &app.token, false, launch_id.as_deref());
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
    if args.no_browser {
        anyhow::bail!("--no-browser cannot be used with --app");
    }
    let runtime_dir = instance::runtime_dir()?;
    let mut req = instance::ControlRequest {
        launch: launch_spec,
        port: args.port,
        no_browser: false,
    };

    let lock = match instance::acquire_or_handoff(&runtime_dir, &req).await? {
        instance::AcquireOrHandoff::Server(lock) => lock,
        instance::AcquireOrHandoff::HandedOff { redirect } => {
            if let Some(path) = redirect {
                spawn_xdg_open(&path);
            }
            return Ok(());
        }
    };

    let listener = bind_port(args.port).await?;
    let port = listener.local_addr()?.port();
    let sock_listener = instance::bind_control_socket(&runtime_dir, &lock)?;
    let app = App::new(port, auth::new_token()?, true, Some(runtime_dir.clone()));
    let launch_id = match req.launch.take() {
        Some(spec) => Some(app.register_launch(spec)?.0),
        None => None,
    };

    println!("MaelstromSSH web UI running on 127.0.0.1:{port}");
    println!("Only this machine can connect; exits automatically after the browser closes.");

    let url = build_url(port, &app.token, true, launch_id.as_deref());
    match app.create_and_track_redirect(&runtime_dir, &url) {
        Ok(path) => spawn_xdg_open(&path),
        Err(e) => eprintln!("Could not open a browser ({e})."),
    }

    let mut terminate = signal(SignalKind::terminate()).context("SIGTERM handler")?;
    let mut hangup = signal(SignalKind::hangup()).context("SIGHUP handler")?;
    tokio::spawn({
        let app = app.clone();
        async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
                _ = hangup.recv() => {}
            }
            app.begin_shutdown();
        }
    });
    tokio::spawn({
        let app = app.clone();
        async move {
            loop {
                tokio::time::sleep(idle::IDLE_CHECK_INTERVAL).await;
                if app.try_begin_idle_drain() {
                    app.shutdown.cancel();
                    break;
                }
            }
        }
    });

    let sock_cancel = CancellationToken::new();
    let sock_task = tokio::spawn(instance::serve_control_socket(
        app.clone(),
        sock_listener,
        sock_cancel.clone(),
    ));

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

    app.begin_shutdown();
    app.wait_for_sessions(SESSION_SHUTDOWN_WAIT).await;
    sock_cancel.cancel();
    let _ = tokio::time::timeout(CONTROL_SHUTDOWN_WAIT, sock_task).await;
    let _ = std::fs::remove_file(instance::socket_path(&runtime_dir));
    app.cleanup_redirects();
    drop(lock);
    result
}

fn spawn_xdg_open(path: &Path) {
    let spawned = std::process::Command::new("xdg-open")
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if let Err(e) = spawned {
        eprintln!("xdg-open is not available ({e}).");
    }
}

fn router(app: Arc<App>) -> Router {
    let mut api = Router::new()
        .route("/ws", get(conn::ws))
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
        );
    if app.app_mode {
        api = api.route("/api/presence", get(conn::presence_ws));
    }
    let api = api.layer(middleware::from_fn_with_state(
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
