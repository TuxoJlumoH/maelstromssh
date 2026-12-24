//! Single-instance discovery and hand-off for `--app` mode over a private
//! Unix control socket.
//!
//! Only used when `--app` is passed. Never writes the bearer token to a
//! persistent JSON file, never probes TCP listeners, and never accepts file
//! paths from clients.

use std::ffi::OsStr;
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

use crate::App;

const LOCK_FILE: &str = "web-app.lock";
const SOCK_FILE: &str = "web-app.sock";
const MAX_CONTROL_LINE_BYTES: usize = 64 * 1024;
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(2);
const LAUNCHER_STARTUP_WAIT: Duration = Duration::from_secs(3);
/// Must cover the full `--app` server shutdown budget (HTTP graceful drain +
/// session shutdown + control socket teardown + margin).
pub(crate) const LAUNCHER_DRAIN_WAIT: Duration = Duration::from_secs(
    crate::GRACEFUL_SHUTDOWN_WAIT.as_secs()
        + crate::SESSION_SHUTDOWN_WAIT.as_secs()
        + crate::CONTROL_SHUTDOWN_WAIT.as_secs()
        + 2,
);
const RETRY_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Exclusive `flock` guard on `web-app.lock` held for the entire server
/// lifetime. The lock file itself is never unlinked.
pub struct LockGuard(std::fs::File);

impl Drop for LockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open file descriptor owned by this guard.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Request sent by a `--app` launcher over `web-app.sock`.
#[derive(Serialize, Deserialize)]
pub struct ControlRequest {
    #[serde(default)]
    pub launch: Option<crate::launch::LaunchSpec>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub no_browser: bool,
}

/// Reply sent by the `--app` server over `web-app.sock`.
#[derive(Serialize, Deserialize)]
pub struct ControlResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub draining: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl ControlResponse {
    fn error(msg: impl Into<String>) -> Self {
        Self {
            redirect: None,
            port: None,
            error: Some(msg.into()),
            draining: false,
        }
    }

    fn draining() -> Self {
        Self {
            redirect: None,
            port: None,
            error: Some("server is shutting down".into()),
            draining: true,
        }
    }
}

/// Outcome of trying to become the `--app` server or hand off to a running one.
pub enum AcquireOrHandoff {
    Server(LockGuard),
    HandedOff { redirect: Option<PathBuf> },
}

/// Effective UID of the current process.
pub fn current_uid() -> u32 {
    // SAFETY: `geteuid` is thread-safe and always succeeds.
    unsafe { libc::geteuid() }
}

/// Resolves and validates the private `0700` runtime directory
/// (`$XDG_RUNTIME_DIR/maelstromssh` or `<temp_dir>/maelstromssh-<uid>`).
pub fn runtime_dir() -> Result<PathBuf> {
    let xdg = std::env::var_os("XDG_RUNTIME_DIR");
    let temp = std::env::temp_dir();
    runtime_dir_from(xdg.as_deref(), &temp)
}

/// Resolves and validates the private `0700` runtime directory from explicit
/// `XDG_RUNTIME_DIR` and `temp_dir` values.
pub fn runtime_dir_from(xdg_runtime_dir: Option<&OsStr>, temp_dir: &Path) -> Result<PathBuf> {
    let uid = current_uid();
    let dir = match xdg_runtime_dir.filter(|v| !v.is_empty()) {
        Some(xdg) => {
            let xdg_path = Path::new(xdg);
            if !xdg_path.is_absolute() {
                bail!(
                    "XDG_RUNTIME_DIR {} must be an absolute path",
                    xdg_path.display()
                );
            }
            let meta = std::fs::symlink_metadata(xdg_path)
                .with_context(|| format!("inspecting XDG_RUNTIME_DIR {}", xdg_path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!(
                    "XDG_RUNTIME_DIR {} is not a real directory",
                    xdg_path.display()
                );
            }
            if meta.uid() != uid {
                bail!(
                    "XDG_RUNTIME_DIR {} is not owned by current user",
                    xdg_path.display()
                );
            }
            if (meta.mode() & 0o077) != 0 {
                bail!(
                    "XDG_RUNTIME_DIR {} has unsafe permissions ({:04o})",
                    xdg_path.display(),
                    meta.mode() & 0o7777
                );
            }
            xdg_path.join("maelstromssh")
        }
        None => temp_dir.join(format!("maelstromssh-{uid}")),
    };
    ensure_private_dir(&dir, uid)
}

/// Creates `dir` with mode `0700` if missing, or verifies that the existing
/// object is a real directory owned by `expected_uid` with `mode & 0o077 == 0`.
/// Unsafe existing objects are rejected without deleting them.
pub fn ensure_private_dir(dir: &Path, expected_uid: u32) -> Result<PathBuf> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("creating {}", dir.display())),
    }
    let meta =
        std::fs::symlink_metadata(dir).with_context(|| format!("inspecting {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!(
            "runtime directory {} is not a real directory",
            dir.display()
        );
    }
    if meta.uid() != expected_uid {
        bail!("runtime directory {} is not owned by user", dir.display());
    }
    if (meta.mode() & 0o077) != 0 {
        bail!(
            "runtime directory {} has unsafe permissions ({:04o})",
            dir.display(),
            meta.mode() & 0o7777
        );
    }
    Ok(dir.to_path_buf())
}

/// Path to the Unix control socket inside `dir`.
pub fn socket_path(dir: &Path) -> PathBuf {
    dir.join(SOCK_FILE)
}

/// Tries to acquire a non-blocking exclusive `flock` on `dir/web-app.lock`.
/// Returns `Ok(None)` if another process currently holds the lock.
/// Never unlinks `web-app.lock`.
pub fn try_acquire_lock(dir: &Path) -> Result<Option<LockGuard>> {
    let lock_path = dir.join(LOCK_FILE);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != current_uid() || (meta.mode() & 0o077) != 0 {
        bail!(
            "lock file {} has unsafe type, ownership, or mode",
            lock_path.display()
        );
    }
    loop {
        // SAFETY: `file` is a valid open descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(Some(LockGuard(file)));
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EWOULDBLOCK) => return Ok(None),
            _ => return Err(err).context("locking web-app.lock"),
        }
    }
}

/// Removes a stale `web-app.sock` (only when held by the lock holder) and
/// binds a new Unix control socket listener. Refuses unsafe non-socket objects
/// instead of deleting them.
pub fn bind_control_socket(dir: &Path, _lock: &LockGuard) -> Result<UnixListener> {
    let sock_path = socket_path(dir);
    match std::fs::symlink_metadata(&sock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.file_type().is_socket()
                || meta.uid() != current_uid()
            {
                bail!(
                    "control socket {} is unsafe; refusing to remove",
                    sock_path.display()
                );
            }
            std::fs::remove_file(&sock_path)
                .with_context(|| format!("removing stale {}", sock_path.display()))?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", sock_path.display())),
    }
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("binding control socket {}", sock_path.display()))?;
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting permissions on {}", sock_path.display()))?;
    Ok(listener)
}

/// Creates a fresh random-named `0600` redirect file (`O_EXCL | O_NOFOLLOW`)
/// inside `dir` containing a meta-refresh redirect to `url`.
pub fn create_redirect_file(dir: &Path, url: &str) -> Result<PathBuf> {
    let suffix = random_hex_16()?;
    let path = dir.join(format!("maelstromssh-web-redirect-{suffix}.html"));
    let page = format!(
        "<!doctype html><meta http-equiv=\"refresh\" content=\"0;url={url}\">\
         <title>MaelstromSSH</title><a href=\"{url}\">Open MaelstromSSH</a>\n"
    );
    let write_res = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .and_then(|mut f| {
            f.write_all(page.as_bytes())?;
            f.flush()
        });
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&path);
        return Err(e).with_context(|| format!("writing redirect file {}", path.display()));
    }
    Ok(path)
}

fn random_hex_16() -> Result<String> {
    let mut rand = [0u8; 16];
    getrandom::fill(&mut rand).map_err(|e| anyhow::anyhow!("random suffix: {e}"))?;
    Ok(rand.iter().map(|b| format!("{b:02x}")).collect())
}

/// Runs the control socket accept loop until `cancel` fires.
pub async fn serve_control_socket(
    app: Arc<App>,
    listener: UnixListener,
    cancel: CancellationToken,
) {
    loop {
        let stream = tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _addr)) => stream,
                Err(e) => {
                    tracing::warn!("control socket accept error: {e}");
                    continue;
                }
            }
        };
        let app = app.clone();
        tokio::spawn(async move {
            handle_control_connection(app, stream).await;
        });
    }
}

fn is_peer_authorized(peer_uid: u32, expected_uid: u32) -> bool {
    peer_uid == expected_uid
}

async fn handle_control_connection(app: Arc<App>, mut stream: UnixStream) {
    let Ok(cred) = stream.peer_cred() else {
        return;
    };
    if !is_peer_authorized(cred.uid(), current_uid()) {
        return;
    }

    let mut line_buf = Vec::new();
    let read_res = tokio::time::timeout(CONTROL_IO_TIMEOUT, async {
        let mut reader = BufReader::new(&mut stream).take(MAX_CONTROL_LINE_BYTES as u64 + 1);
        reader.read_until(b'\n', &mut line_buf).await
    })
    .await;

    match read_res {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
        Ok(Ok(_)) => {}
    }

    if line_buf.len() > MAX_CONTROL_LINE_BYTES {
        let _ = write_control_response(
            &mut stream,
            &ControlResponse::error("control request too large"),
        )
        .await;
        return;
    }

    let req: ControlRequest = match serde_json::from_slice(&line_buf) {
        Ok(req) => req,
        Err(e) => {
            let _ = write_control_response(
                &mut stream,
                &ControlResponse::error(format!("invalid control request: {e}")),
            )
            .await;
            return;
        }
    };

    let response = process_control_request(&app, req);
    let _ = write_control_response(&mut stream, &response).await;
}

fn process_control_request(app: &Arc<App>, req: ControlRequest) -> ControlResponse {
    if !app.try_admit_control() {
        return ControlResponse::draining();
    }
    if req.no_browser {
        return ControlResponse::error("--no-browser cannot be used with --app");
    }
    if let Some(req_port) = req.port
        && req_port != app.port
    {
        return ControlResponse::error(format!(
            "an app instance is already running on port {} (requested port {req_port})",
            app.port
        ));
    }
    let launch_id = match req.launch {
        Some(spec) => match app.register_launch(spec) {
            Ok((id, _title)) => Some(id),
            Err(e) => return ControlResponse::error(e.to_string()),
        },
        None => None,
    };
    let Some(dir) = app.runtime_dir.as_deref() else {
        return ControlResponse::error("runtime directory is not configured");
    };
    let url = crate::build_url(app.port, &app.token, true, launch_id.as_deref());
    match app.create_and_track_redirect(dir, &url) {
        Ok(path) => ControlResponse {
            redirect: Some(path.to_string_lossy().into_owned()),
            port: Some(app.port),
            error: None,
            draining: false,
        },
        Err(e) => ControlResponse::error(e.to_string()),
    }
}

async fn write_control_response(stream: &mut UnixStream, resp: &ControlResponse) -> Result<()> {
    let mut line = serde_json::to_vec(resp)?;
    line.push(b'\n');
    tokio::time::timeout(CONTROL_IO_TIMEOUT, async {
        stream.write_all(&line).await?;
        stream.flush().await
    })
    .await
    .context("control socket write timed out")??;
    Ok(())
}

enum ControlConnectError {
    Transient(anyhow::Error),
    Fatal(anyhow::Error),
}

async fn send_control_request(
    sock_path: &Path,
    req: &ControlRequest,
) -> std::result::Result<ControlResponse, ControlConnectError> {
    let mut stream = match UnixStream::connect(sock_path).await {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
            ) =>
        {
            return Err(ControlConnectError::Transient(e.into()));
        }
        Err(e) => return Err(ControlConnectError::Fatal(e.into())),
    };

    let cred = stream
        .peer_cred()
        .map_err(|e| ControlConnectError::Fatal(e.into()))?;
    if cred.uid() != current_uid() {
        return Err(ControlConnectError::Fatal(anyhow::anyhow!(
            "control socket owner mismatch"
        )));
    }

    let mut payload = serde_json::to_vec(req).map_err(|e| ControlConnectError::Fatal(e.into()))?;
    payload.push(b'\n');

    let io_res = tokio::time::timeout(CONTROL_IO_TIMEOUT, async {
        stream.write_all(&payload).await?;
        stream.flush().await?;
        let mut resp_line = Vec::new();
        let mut reader = BufReader::new(&mut stream).take(MAX_CONTROL_LINE_BYTES as u64 + 1);
        let n = reader.read_until(b'\n', &mut resp_line).await?;
        Ok::<_, std::io::Error>((n, resp_line))
    })
    .await;

    let (n, resp_line) = match io_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(e))
            if matches!(
                e.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionAborted
            ) =>
        {
            return Err(ControlConnectError::Transient(e.into()));
        }
        Ok(Err(e)) => return Err(ControlConnectError::Fatal(e.into())),
        Err(_) => {
            return Err(ControlConnectError::Transient(anyhow::anyhow!(
                "control socket timed out"
            )));
        }
    };

    if n == 0 {
        return Err(ControlConnectError::Transient(anyhow::anyhow!(
            "control socket closed without reply"
        )));
    }
    if resp_line.len() > MAX_CONTROL_LINE_BYTES {
        return Err(ControlConnectError::Fatal(anyhow::anyhow!(
            "control reply too large"
        )));
    }
    serde_json::from_slice(&resp_line).map_err(|e| ControlConnectError::Fatal(e.into()))
}

/// Acquires the `--app` lifetime lock to become the server, or hands off the
/// request to an already-running `--app` instance over `web-app.sock`.
///
/// Retries briefly while another launcher is starting up, and waits up to
/// [`LAUNCHER_DRAIN_WAIT`] if the running server is currently draining.
pub async fn acquire_or_handoff(dir: &Path, req: &ControlRequest) -> Result<AcquireOrHandoff> {
    let sock_path = socket_path(dir);
    let start = Instant::now();
    let mut deadline = start + LAUNCHER_STARTUP_WAIT;

    loop {
        if let Some(lock) = try_acquire_lock(dir)? {
            return Ok(AcquireOrHandoff::Server(lock));
        }
        let last_err = match send_control_request(&sock_path, req).await {
            Ok(resp) => {
                if resp.draining {
                    deadline = deadline.max(start + LAUNCHER_DRAIN_WAIT);
                    anyhow::anyhow!("running instance is shutting down")
                } else if let Some(err) = resp.error {
                    bail!("{err}");
                } else {
                    return Ok(AcquireOrHandoff::HandedOff {
                        redirect: resp.redirect.map(PathBuf::from),
                    });
                }
            }
            Err(ControlConnectError::Transient(e)) => e,
            Err(ControlConnectError::Fatal(e)) => return Err(e),
        };
        if Instant::now() >= deadline {
            bail!("timed out waiting for running maelstromssh-web --app instance: {last_err}");
        }
        tokio::time::sleep(RETRY_POLL_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_dir_rejects_symlinks_wrong_mode_and_non_dirs() {
        let base = tempfile::tempdir().unwrap();
        let uid = current_uid();

        // Symlink as runtime dir -> rejected without deleting.
        let target = base.path().join("real-target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        let symlink_dir = base.path().join("sym-dir");
        std::os::unix::fs::symlink(&target, &symlink_dir).unwrap();
        assert!(ensure_private_dir(&symlink_dir, uid).is_err());
        assert!(std::fs::symlink_metadata(&symlink_dir).is_ok());

        // Wrong mode (0755) -> rejected without deleting.
        let open_dir = base.path().join("open-dir");
        std::fs::create_dir(&open_dir).unwrap();
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_private_dir(&open_dir, uid).is_err());
        assert!(open_dir.is_dir());

        // Regular file (not a dir) -> rejected without deleting.
        let file_obj = base.path().join("not-a-dir");
        std::fs::write(&file_obj, b"keep").unwrap();
        std::fs::set_permissions(&file_obj, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ensure_private_dir(&file_obj, uid).is_err());
        assert_eq!(std::fs::read(&file_obj).unwrap(), b"keep");

        // Wrong expected UID -> rejected.
        let ok_dir = base.path().join("ok-dir");
        assert!(ensure_private_dir(&ok_dir, uid).is_ok());
        assert!(ensure_private_dir(&ok_dir, uid.wrapping_add(1)).is_err());
    }

    #[test]
    fn runtime_dir_from_validates_xdg_and_falls_back_to_temp() {
        let xdg = tempfile::tempdir().unwrap();
        std::fs::set_permissions(xdg.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let uid = current_uid();

        // Relative XDG_RUNTIME_DIR -> rejected.
        assert!(runtime_dir_from(Some(OsStr::new("relative/dir")), temp.path()).is_err());

        // Symlink as XDG_RUNTIME_DIR -> rejected.
        let sym_xdg = temp.path().join("sym-xdg");
        std::os::unix::fs::symlink(xdg.path(), &sym_xdg).unwrap();
        assert!(runtime_dir_from(Some(sym_xdg.as_os_str()), temp.path()).is_err());

        // Valid XDG_RUNTIME_DIR -> creates <xdg>/maelstromssh with 0700.
        let resolved = runtime_dir_from(Some(xdg.path().as_os_str()), temp.path()).unwrap();
        assert_eq!(resolved, xdg.path().join("maelstromssh"));
        let meta = std::fs::symlink_metadata(&resolved).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o700);

        // Unset XDG_RUNTIME_DIR -> creates <temp>/maelstromssh-<uid> with 0700.
        let fallback = runtime_dir_from(None, temp.path()).unwrap();
        assert_eq!(fallback, temp.path().join(format!("maelstromssh-{uid}")));
        let meta = std::fs::symlink_metadata(&fallback).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o700);
    }

    #[test]
    fn second_lock_attempt_fails_while_first_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let first = try_acquire_lock(dir.path()).unwrap();
        assert!(first.is_some());

        // While first is held, second non-blocking attempt returns None.
        let second = try_acquire_lock(dir.path()).unwrap();
        assert!(second.is_none());

        // Lock file remains on disk after drop (never unlinked), and a new
        // attempt succeeds once dropped.
        drop(first);
        assert!(dir.path().join(LOCK_FILE).exists());
        let third = try_acquire_lock(dir.path()).unwrap();
        assert!(third.is_some());
    }

    #[test]
    fn bind_control_socket_refuses_unsafe_objects() {
        let dir = tempfile::tempdir().unwrap();
        let lock = try_acquire_lock(dir.path()).unwrap().unwrap();
        let sock = socket_path(dir.path());
        std::fs::write(&sock, b"not a socket").unwrap();

        assert!(bind_control_socket(dir.path(), &lock).is_err());
        // Must not delete unsafe existing object.
        assert_eq!(std::fs::read(&sock).unwrap(), b"not a socket");
    }

    #[tokio::test]
    async fn control_socket_round_trip_and_invalid_json() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = ensure_private_dir(&dir.path().join("rt"), current_uid()).unwrap();
        let lock = try_acquire_lock(&runtime).unwrap().unwrap();
        let listener = bind_control_socket(&runtime, &lock).unwrap();

        let token = "a".repeat(64);
        let app = App::new(18022, token.clone(), true, Some(runtime.clone()));
        let cancel = CancellationToken::new();
        let server_task = tokio::spawn(serve_control_socket(app.clone(), listener, cancel.clone()));

        // 1. Valid request creates a 0600 redirect file containing token + &app=1.
        let req = ControlRequest {
            launch: None,
            port: None,
            no_browser: false,
        };
        let resp = match send_control_request(&socket_path(&runtime), &req).await {
            Ok(r) => r,
            Err(ControlConnectError::Transient(e) | ControlConnectError::Fatal(e)) => {
                panic!("control request failed: {e}");
            }
        };
        assert!(resp.error.is_none());
        let redirect_path = PathBuf::from(resp.redirect.unwrap());
        let meta = std::fs::symlink_metadata(&redirect_path).unwrap();
        assert!(meta.is_file());
        assert!(!meta.file_type().is_symlink());
        assert_eq!(meta.mode() & 0o777, 0o600);
        let html = std::fs::read_to_string(&redirect_path).unwrap();
        assert!(html.contains(&format!("http://127.0.0.1:18022/#token={token}&app=1")));

        // 2. Invalid JSON line receives an error reply.
        let mut raw_stream = UnixStream::connect(socket_path(&runtime)).await.unwrap();
        raw_stream.write_all(b"{not-json\n").await.unwrap();
        raw_stream.flush().await.unwrap();
        let mut line = String::new();
        let mut reader = BufReader::new(&mut raw_stream);
        reader.read_line(&mut line).await.unwrap();
        let err_resp: ControlResponse = serde_json::from_str(&line).unwrap();
        assert!(err_resp.error.is_some());
        assert!(err_resp.redirect.is_none());

        // 3. Port mismatch gets a clear error reply without creating a redirect file.
        let bad_port = ControlRequest {
            launch: None,
            port: Some(19999),
            no_browser: false,
        };
        let resp = match send_control_request(&socket_path(&runtime), &bad_port).await {
            Ok(r) => r,
            Err(ControlConnectError::Transient(e) | ControlConnectError::Fatal(e)) => {
                panic!("control request failed: {e}");
            }
        };
        assert!(resp.error.unwrap().contains("18022"));
        assert!(resp.redirect.is_none());

        // 4. Request with a LaunchSpec registers a 128-bit launch id in the fragment.
        let spec = crate::launch::LaunchSpec::from_target(
            maelstromssh_core::target::Target::tcp(
                maelstromssh_core::config::Protocol::Telnet,
                "switch.lan",
                23,
            ),
            None,
        );
        let launch_req = ControlRequest {
            launch: Some(spec),
            port: Some(18022),
            no_browser: false,
        };
        let resp = match send_control_request(&socket_path(&runtime), &launch_req).await {
            Ok(r) => r,
            Err(ControlConnectError::Transient(e) | ControlConnectError::Fatal(e)) => {
                panic!("control request failed: {e}");
            }
        };
        assert!(resp.error.is_none());
        let launch_html = std::fs::read_to_string(resp.redirect.unwrap()).unwrap();
        assert!(launch_html.contains(&format!("#token={token}&app=1&launch=")));

        // 5. While draining, control socket refuses requests with draining=true.
        app.begin_shutdown();
        let resp = match send_control_request(&socket_path(&runtime), &req).await {
            Ok(r) => r,
            Err(ControlConnectError::Transient(e) | ControlConnectError::Fatal(e)) => {
                panic!("control request failed: {e}");
            }
        };
        assert!(resp.draining);
        assert!(resp.error.is_some());
        assert!(resp.redirect.is_none());

        cancel.cancel();
        let _ = server_task.await;
        app.cleanup_redirects();
    }

    #[test]
    fn runtime_dir_from_rejects_insecure_parent_permissions() {
        let temp = tempfile::tempdir().unwrap();
        for mode in [0o777, 0o775, 0o755, 0o770] {
            let xdg = tempfile::tempdir().unwrap();
            std::fs::set_permissions(xdg.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                runtime_dir_from(Some(xdg.path().as_os_str()), temp.path()).is_err(),
                "expected mode {mode:04o} to be rejected"
            );
        }

        let private_xdg = tempfile::tempdir().unwrap();
        std::fs::set_permissions(private_xdg.path(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        assert!(runtime_dir_from(Some(private_xdg.path().as_os_str()), temp.path()).is_ok());
    }

    #[tokio::test]
    async fn control_socket_rejects_no_browser_and_oversized_requests() {
        use clap::Parser;

        assert!(
            crate::Args::try_parse_from(["maelstromssh-web", "--app", "--no-browser"]).is_err()
        );

        let dir = tempfile::tempdir().unwrap();
        let runtime = ensure_private_dir(&dir.path().join("rt"), current_uid()).unwrap();
        let lock = try_acquire_lock(&runtime).unwrap().unwrap();
        let listener = bind_control_socket(&runtime, &lock).unwrap();

        let token = "a".repeat(64);
        let app = App::new(18023, token, true, Some(runtime.clone()));
        let cancel = CancellationToken::new();
        let server_task = tokio::spawn(serve_control_socket(app.clone(), listener, cancel.clone()));

        // Control request with no_browser=true is rejected without registering launch or redirect.
        let spec = crate::launch::LaunchSpec::from_target(
            maelstromssh_core::target::Target::tcp(
                maelstromssh_core::config::Protocol::Telnet,
                "switch.lan",
                23,
            ),
            None,
        );
        let resp = match send_control_request(
            &socket_path(&runtime),
            &ControlRequest {
                launch: Some(spec),
                port: None,
                no_browser: true,
            },
        )
        .await
        {
            Ok(r) => r,
            Err(ControlConnectError::Transient(e) | ControlConnectError::Fatal(e)) => {
                panic!("control request failed: {e}");
            }
        };
        assert!(resp.error.unwrap().contains("--no-browser"));
        assert!(resp.redirect.is_none());
        assert!(app.launches.lock().unwrap().is_empty());

        // Oversized request (> MAX_CONTROL_LINE_BYTES) is rejected cleanly.
        let mut raw_stream = UnixStream::connect(socket_path(&runtime)).await.unwrap();
        let mut big = vec![b'x'; MAX_CONTROL_LINE_BYTES + 128];
        big.push(b'\n');
        raw_stream.write_all(&big).await.unwrap();
        raw_stream.flush().await.unwrap();
        let mut line = String::new();
        let mut reader = BufReader::new(&mut raw_stream);
        reader.read_line(&mut line).await.unwrap();
        let err_resp: ControlResponse = serde_json::from_str(&line).unwrap();
        assert!(err_resp.error.unwrap().contains("too large"));

        cancel.cancel();
        let _ = server_task.await;
        app.cleanup_redirects();
    }

    #[tokio::test]
    async fn concurrent_launchers_one_becomes_server_others_hand_off() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = ensure_private_dir(&dir.path().join("rt"), current_uid()).unwrap();
        let cancel = CancellationToken::new();
        let token = "b".repeat(64);
        let mut handles = Vec::new();

        for _ in 0..6 {
            let rt = runtime.clone();
            let tok = token.clone();
            let cancel = cancel.clone();
            handles.push(tokio::spawn(async move {
                let req = ControlRequest {
                    launch: None,
                    port: None,
                    no_browser: false,
                };
                match acquire_or_handoff(&rt, &req).await.unwrap() {
                    AcquireOrHandoff::Server(lock) => {
                        let listener = bind_control_socket(&rt, &lock).unwrap();
                        let app = App::new(18024, tok, true, Some(rt));
                        let task =
                            tokio::spawn(serve_control_socket(app.clone(), listener, cancel));
                        Ok((app, lock, task))
                    }
                    AcquireOrHandoff::HandedOff { redirect } => Err(redirect.unwrap()),
                }
            }));
        }

        let mut servers = Vec::new();
        let mut handoffs = Vec::new();
        for h in handles {
            match h.await.unwrap() {
                Ok(server) => servers.push(server),
                Err(path) => handoffs.push(path),
            }
        }
        assert_eq!(servers.len(), 1);
        assert_eq!(handoffs.len(), 5);
        for path in &handoffs {
            assert!(path.exists());
        }

        cancel.cancel();
        for (app, lock, task) in servers {
            let _ = task.await;
            app.cleanup_redirects();
            drop(lock);
        }
    }

    #[tokio::test]
    async fn draining_server_lets_relaunch_acquire_lock_after_shutdown() {
        assert!(
            LAUNCHER_DRAIN_WAIT
                > crate::GRACEFUL_SHUTDOWN_WAIT
                    + crate::SESSION_SHUTDOWN_WAIT
                    + crate::CONTROL_SHUTDOWN_WAIT
        );

        let dir = tempfile::tempdir().unwrap();
        let runtime = ensure_private_dir(&dir.path().join("rt"), current_uid()).unwrap();
        let lock = try_acquire_lock(&runtime).unwrap().unwrap();
        let listener = bind_control_socket(&runtime, &lock).unwrap();
        let app = App::new(18025, "c".repeat(64), true, Some(runtime.clone()));
        let cancel = CancellationToken::new();
        let server_task = tokio::spawn(serve_control_socket(app.clone(), listener, cancel.clone()));

        app.begin_shutdown();

        let rt = runtime.clone();
        let relaunch = tokio::spawn(async move {
            let req = ControlRequest {
                launch: None,
                port: None,
                no_browser: false,
            };
            acquire_or_handoff(&rt, &req).await
        });

        // Give the relauncher time to observe `draining: true` and wait.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!relaunch.is_finished());

        cancel.cancel();
        let _ = server_task.await;
        let _ = std::fs::remove_file(socket_path(&runtime));
        drop(lock);

        let outcome = tokio::time::timeout(Duration::from_secs(3), relaunch)
            .await
            .expect("relaunch should succeed once draining server releases lock")
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, AcquireOrHandoff::Server(_)));
    }

    #[test]
    fn peer_credential_check_rejects_foreign_uid() {
        let uid = current_uid();
        assert!(is_peer_authorized(uid, uid));
        assert!(!is_peer_authorized(uid.wrapping_add(1), uid));
    }
}
