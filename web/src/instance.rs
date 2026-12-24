//! Single-instance discovery and safe token sharing for `--app` mode.
//!
//! Only used when `--app` is passed. Stores `{ pid, port, token }` in a `0600`
//! file inside `$XDG_RUNTIME_DIR` (or a `0700` per-UID temp subdirectory),
//! serialized under an exclusive `flock` and verified via ownership, mode,
//! PID liveness, and an authenticated `/api/ping` HTTP probe.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const LOCK_FILE: &str = "maelstromssh-web-app.lock";
const INSTANCE_FILE: &str = "maelstromssh-web-app.json";
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_INSTANCE_BYTES: usize = 4096;
const MAX_HTTP_BYTES: usize = 16 * 1024;

/// Coordinates and bearer token of a running `--app` server.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct InstanceRecord {
    pub pid: u32,
    pub port: u16,
    pub token: String,
}

/// Exclusive `flock` guard held across instance discovery, port bind, and
/// instance-file write so rapid desktop launches do not race.
pub struct LockGuard(std::fs::File);

impl Drop for LockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open file descriptor owned by this guard.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Removes `maelstromssh-web-app.json` on drop only if its `pid` still matches
/// this process.
pub struct InstanceGuard {
    path: PathBuf,
    pid: u32,
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        let Ok(meta) = std::fs::symlink_metadata(&self.path) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return;
        }
        let Ok(text) = std::fs::read_to_string(&self.path) else {
            return;
        };
        if let Ok(record) = serde_json::from_str::<InstanceRecord>(&text)
            && record.pid == self.pid
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Effective UID of the current process.
pub fn current_uid() -> u32 {
    // SAFETY: `geteuid` is thread-safe and always succeeds.
    unsafe { libc::geteuid() }
}

/// Resolves and validates the private `0700` runtime directory.
///
/// Prefers `$XDG_RUNTIME_DIR` when `override_dir` is `None`; otherwise creates a
/// `0700` per-UID subdirectory in `std::env::temp_dir()`.
pub fn runtime_dir(override_dir: Option<&Path>) -> Result<PathBuf> {
    let uid = current_uid();
    let dir = match override_dir {
        Some(dir) => dir.to_path_buf(),
        None => match std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            Some(xdg) => PathBuf::from(xdg),
            None => std::env::temp_dir().join(format!("maelstromssh-{uid}")),
        },
    };
    ensure_private_dir(&dir, uid)
}

fn ensure_private_dir(dir: &Path, expected_uid: u32) -> Result<PathBuf> {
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

/// Path to the single-instance metadata file inside `dir`.
pub fn instance_path(dir: &Path) -> PathBuf {
    dir.join(INSTANCE_FILE)
}

/// Acquires an exclusive advisory `flock` on `dir/maelstromssh-web-app.lock`.
pub fn acquire_lock(dir: &Path) -> Result<LockGuard> {
    let lock_path = dir.join(LOCK_FILE);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    let meta = file.metadata()?;
    if meta.uid() != current_uid() || (meta.mode() & 0o077) != 0 {
        bail!(
            "lock file {} has unsafe ownership or mode",
            lock_path.display()
        );
    }
    loop {
        // SAFETY: `file` is a valid open descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(LockGuard(file));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err).context("locking instance file");
        }
    }
}

/// Validates file metadata before trusting an instance record.
pub fn check_metadata(
    uid: u32,
    mode: u32,
    is_symlink: bool,
    is_file: bool,
    expected_uid: u32,
) -> Result<()> {
    if is_symlink {
        bail!("instance file must not be a symlink");
    }
    if !is_file {
        bail!("instance file must be a regular file");
    }
    if uid != expected_uid {
        bail!("instance file has unexpected owner");
    }
    if (mode & 0o077) != 0 {
        bail!(
            "instance file permissions ({:04o}) are too open",
            mode & 0o7777
        );
    }
    Ok(())
}

/// Reads and validates an existing instance record without probing the socket.
pub fn read_valid_record(path: &Path, expected_uid: u32) -> Result<InstanceRecord> {
    let meta = std::fs::symlink_metadata(path)?;
    check_metadata(
        meta.uid(),
        meta.mode(),
        meta.file_type().is_symlink(),
        meta.is_file(),
        expected_uid,
    )?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_INSTANCE_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_INSTANCE_BYTES {
        bail!("instance file is unexpectedly large");
    }
    let record: InstanceRecord = serde_json::from_slice(&buf)?;
    if record.port == 0 {
        bail!("instance port is zero");
    }
    if record.pid == 0 || i32::try_from(record.pid).is_err() {
        bail!("instance pid is invalid");
    }
    if record.token.len() != 64 || !record.token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("instance token is invalid");
    }
    Ok(record)
}

/// Returns `true` if `pid` refers to a live process.
pub fn is_pid_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` only checks existence and permission without sending a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    )
}

/// Probes `127.0.0.1:{port}/api/ping` with `token` and checks that it answers
/// as MaelstromSSH with `expected_pid`.
pub fn probe_instance(port: u16, token: &str, expected_pid: u32) -> Result<()> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT)?;
    stream.set_read_timeout(Some(PROBE_TIMEOUT))?;
    stream.set_write_timeout(Some(PROBE_TIMEOUT))?;

    let req = format!(
        "GET /api/ping HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Authorization: Bearer {token}\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;

    let (status, body) = read_http_response(&mut stream)?;
    if status != 200 {
        bail!("ping returned HTTP {status}");
    }
    let v: Value = serde_json::from_slice(&body)?;
    if v.get("app").and_then(Value::as_str) != Some("maelstromssh") {
        bail!("ping response is not maelstromssh");
    }
    if v.get("pid").and_then(Value::as_u64) != Some(u64::from(expected_pid)) {
        bail!("ping pid mismatch");
    }
    Ok(())
}

/// Notifies a running `--app` server to schedule cleanup for `filename`.
pub fn register_redirect(port: u16, token: &str, filename: &str) -> Result<()> {
    let body = serde_json::json!({ "file": filename });
    let (status, _) = post_local_json(port, token, "/api/app/redirect", &body)?;
    if status != 200 && status != 204 {
        bail!("redirect registration returned HTTP {status}");
    }
    Ok(())
}

/// Hands a CLI launch spec to a running `--app` server through a private
/// `0600` file inside `dir`, returning the one-time launch id.
pub fn register_launch(
    dir: &Path,
    port: u16,
    token: &str,
    spec: &crate::launch::LaunchSpec,
) -> Result<String> {
    let suffix = random_hex_suffix()?;
    let filename = format!(
        "maelstromssh-web-launch-{}-{suffix}.json",
        std::process::id()
    );
    let path = dir.join(&filename);
    let json = serde_json::to_vec(spec)?;
    write_private_file(&path, &json)?;

    let body = serde_json::json!({ "file": filename });
    let res = post_local_json(port, token, "/api/app/launch", &body);
    let (status, resp) = match res {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
    };
    if status != 200 {
        let _ = std::fs::remove_file(&path);
        bail!("launch registration returned HTTP {status}");
    }
    let v: Value = serde_json::from_slice(&resp)?;
    let id = v
        .get("launch")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .context("missing launch id in response")?;
    Ok(id.to_string())
}

fn post_local_json(port: u16, token: &str, path: &str, body: &Value) -> Result<(u16, Vec<u8>)> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT)?;
    stream.set_read_timeout(Some(PROBE_TIMEOUT))?;
    stream.set_write_timeout(Some(PROBE_TIMEOUT))?;

    let body = body.to_string();
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Origin: http://127.0.0.1:{port}\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    read_http_response(&mut stream)
}

fn random_hex_suffix() -> Result<String> {
    let mut rand = [0u8; 6];
    getrandom::fill(&mut rand).map_err(|e| anyhow::anyhow!("random suffix: {e}"))?;
    Ok(rand.iter().map(|b| format!("{b:02x}")).collect())
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    let write_res = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .and_then(|mut f| {
            f.write_all(data)?;
            f.flush()
        });
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(path);
        return Err(e).with_context(|| format!("writing {}", path.display()));
    }
    Ok(())
}

fn read_http_response(stream: &mut TcpStream) -> Result<(u16, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut header_end = None;
    let mut content_length: Option<usize> = None;

    while buf.len() < MAX_HTTP_BYTES {
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        let take = n.min(MAX_HTTP_BYTES - buf.len());
        buf.extend_from_slice(&chunk[..take]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let head = String::from_utf8_lossy(&buf[..pos]);
            for line in head.lines().skip(1) {
                if let Some((name, val)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                    && let Ok(len) = val.trim().parse::<usize>()
                {
                    content_length = Some(len);
                }
            }
        }
        if let (Some(end), Some(len)) = (header_end, content_length)
            && buf.len() >= end + len
        {
            break;
        }
    }

    let Some(end) = header_end else {
        bail!("incomplete HTTP response");
    };
    let head = std::str::from_utf8(&buf[..end]).context("non-UTF-8 HTTP headers")?;
    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .context("invalid HTTP status line")?;
    let body = match content_length {
        Some(len) => {
            let avail = buf.len().saturating_sub(end).min(len);
            buf[end..end + avail].to_vec()
        }
        None => buf[end..].to_vec(),
    };
    Ok((status, body))
}

/// Checks for a live `--app` instance in `dir`; removes stale files and returns
/// `None` if validation, PID liveness, or `/api/ping` fails.
pub fn discover_or_cleanup(dir: &Path, expected_uid: u32) -> Option<InstanceRecord> {
    let path = instance_path(dir);
    if let Err(e) = std::fs::symlink_metadata(&path)
        && e.kind() == ErrorKind::NotFound
    {
        return None;
    }
    let valid = read_valid_record(&path, expected_uid)
        .ok()
        .filter(|rec| is_pid_alive(rec.pid))
        .filter(|rec| probe_instance(rec.port, &rec.token, rec.pid).is_ok());
    if valid.is_none() {
        let _ = std::fs::remove_file(&path);
    }
    valid
}

/// Atomically writes `record` to `dir/maelstromssh-web-app.json` with `0600`
/// permissions and returns a guard that removes it on drop.
pub fn write_instance_record(dir: &Path, record: &InstanceRecord) -> Result<InstanceGuard> {
    let suffix = random_hex_suffix()?;
    let tmp = dir.join(format!("maelstromssh-web-app.{}.{suffix}.tmp", record.pid));
    let json = serde_json::to_vec(record)?;
    write_private_file(&tmp, &json)?;
    let dest = instance_path(dir);
    if let Err(e) = std::fs::rename(&tmp, &dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("renaming to {}", dest.display()));
    }
    Ok(InstanceGuard {
        path: dest,
        pid: record.pid,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn sample_record(pid: u32, port: u16) -> InstanceRecord {
        InstanceRecord {
            pid,
            port,
            token: "a".repeat(64),
        }
    }

    #[test]
    fn writes_0600_instance_file_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let rec = sample_record(std::process::id(), 8022);
        let _guard = write_instance_record(dir.path(), &rec).unwrap();

        let path = instance_path(dir.path());
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_file());
        assert!(!meta.file_type().is_symlink());
        assert_eq!(meta.mode() & 0o777, 0o600);

        let read = read_valid_record(&path, current_uid()).unwrap();
        assert_eq!(read, rec);
    }

    #[test]
    fn rejects_unsafe_permissions_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let uid = current_uid();

        // 0644 permissions must be rejected.
        let path = instance_path(dir.path());
        let json = serde_json::to_vec(&sample_record(std::process::id(), 8022)).unwrap();
        std::fs::write(&path, &json).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_valid_record(&path, uid).is_err());

        // Symlink must be rejected even if target is 0600.
        let real = dir.path().join("real.json");
        std::fs::write(&real, &json).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        assert!(read_valid_record(&path, uid).is_err());
    }

    #[test]
    fn rejects_wrong_uid_if_differing() {
        let uid = current_uid();
        assert!(check_metadata(uid, 0o100_600, false, true, uid).is_ok());
        assert!(check_metadata(uid.wrapping_add(1), 0o100_600, false, true, uid).is_err());
        assert!(check_metadata(uid, 0o100_640, false, true, uid).is_err());
        assert!(check_metadata(uid, 0o100_604, false, true, uid).is_err());
        assert!(check_metadata(uid, 0o100_600, true, false, uid).is_err());
        assert!(check_metadata(uid, 0o040_700, false, false, uid).is_err());
    }

    #[test]
    fn stale_dead_pid_is_detected_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        // Spawn a short-lived child and wait for it so its PID is guaranteed dead.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = child.id();
        let _ = child.wait();

        let guard = write_instance_record(dir.path(), &sample_record(dead_pid, 8022)).unwrap();
        std::mem::forget(guard);
        let path = instance_path(dir.path());
        assert!(path.exists());

        assert!(discover_or_cleanup(dir.path(), current_uid()).is_none());
        assert!(!path.exists());
    }

    #[test]
    fn stale_unresponsive_or_foreign_port_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let uid = current_uid();

        // Listener that closes immediately.
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let guard =
            write_instance_record(dir.path(), &sample_record(std::process::id(), port)).unwrap();
        std::mem::forget(guard);
        assert!(discover_or_cleanup(dir.path(), uid).is_none());
        assert!(!instance_path(dir.path()).exists());
        handle.join().unwrap();

        // Foreign HTTP server returning 200 OK without `"app":"maelstromssh"`.
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"app\":\"bad\"}",
                );
            }
        });
        let guard =
            write_instance_record(dir.path(), &sample_record(std::process::id(), port)).unwrap();
        std::mem::forget(guard);
        assert!(discover_or_cleanup(dir.path(), uid).is_none());
        assert!(!instance_path(dir.path()).exists());
        handle.join().unwrap();
    }

    #[tokio::test]
    async fn live_maelstromssh_instance_is_reused() {
        let dir = tempfile::tempdir().unwrap();
        let uid = current_uid();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = "a".repeat(64);
        let app = crate::App::new(port, token.clone(), true, Some(dir.path().to_path_buf()));
        let server = tokio::spawn({
            let app = app.clone();
            async move {
                let _ = axum::serve(listener, crate::router(app)).await;
            }
        });

        // Matching token succeeds and is reused.
        let rec = InstanceRecord {
            pid: std::process::id(),
            port,
            token: token.clone(),
        };
        let guard = write_instance_record(dir.path(), &rec).unwrap();
        let found = tokio::task::spawn_blocking({
            let path = dir.path().to_path_buf();
            move || discover_or_cleanup(&path, uid)
        })
        .await
        .unwrap();
        assert_eq!(found, Some(rec));
        drop(guard);

        // Wrong token fails with 401 and is cleaned up as stale.
        let bad = InstanceRecord {
            pid: std::process::id(),
            port,
            token: "b".repeat(64),
        };
        let guard = write_instance_record(dir.path(), &bad).unwrap();
        std::mem::forget(guard);
        let found = tokio::task::spawn_blocking({
            let path = dir.path().to_path_buf();
            move || discover_or_cleanup(&path, uid)
        })
        .await
        .unwrap();
        assert!(found.is_none());
        assert!(!instance_path(dir.path()).exists());

        server.abort();
    }

    #[test]
    fn instance_guard_only_removes_own_pid_file() {
        let dir = tempfile::tempdir().unwrap();
        let my_pid = std::process::id();
        let guard = write_instance_record(dir.path(), &sample_record(my_pid, 8022)).unwrap();

        // Overwrite with another PID: dropping the first guard must preserve the file.
        let other_guard =
            write_instance_record(dir.path(), &sample_record(my_pid + 1, 8023)).unwrap();
        std::mem::forget(other_guard);
        drop(guard);
        let path = instance_path(dir.path());
        assert!(path.exists());

        // Guard matching the current PID in the file removes it on drop.
        let matching = InstanceGuard {
            path: path.clone(),
            pid: my_pid + 1,
        };
        drop(matching);
        assert!(!path.exists());
    }
}
