//! Plain HTTP endpoints: the host list, saving and deleting profiles, and
//! streaming file downloads and uploads over an open connection.

use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::TryStreamExt;
use maelstromssh_core::config::{
    AuthMethod, ForwardKind, Profile, ProfileStore, Protocol, SerialSettings, Snippet,
    SnippetStore, SshConfig, check_profile_name, parse_forward,
};
use maelstromssh_core::sftp;
use maelstromssh_core::target::{AuthChoice, local_user, split_target};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio_util::io::{ReaderStream, StreamReader};

use crate::App;

type ApiResult<T> = Result<T, (StatusCode, String)>;

fn bad_request(e: impl ToString) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, e.to_string())
}

fn server_error(e: impl ToString) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

fn store() -> ApiResult<ProfileStore> {
    ProfileStore::default_location().map_err(server_error)
}

/// Runs blocking file work (profiles, ssh_config) off the async workers.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    tokio::task::spawn_blocking(f).await.map_err(server_error)?
}

/// `GET /api/hosts`: saved profiles and `~/.ssh/config` aliases.
pub async fn hosts(State(app): State<Arc<App>>) -> ApiResult<Json<Value>> {
    let app_mode = app.app_mode;
    blocking(move || {
        let store = store()?;
        let mut profiles = Vec::new();
        let mut errors = Vec::new();
        for name in store.list().map_err(server_error)? {
            match store.load(&name) {
                Ok(p) => profiles.push(profile_json(&p)),
                Err(e) => errors.push(e.to_string()),
            }
        }
        let aliases = match SshConfig::load_user() {
            Ok(c) => c.host_aliases(),
            Err(e) => {
                errors.push(e.to_string());
                Vec::new()
            }
        };
        Ok(Json(json!({
            "profiles": profiles,
            "aliases": aliases,
            "user": local_user(),
            "errors": errors,
            "app_mode": app_mode,
        })))
    })
    .await
}

/// `GET /api/ping`: verifies a running server's identity and PID.
pub async fn ping(State(app): State<Arc<App>>) -> Json<Value> {
    app.touch_idle();
    Json(json!({
        "app": "maelstromssh",
        "pid": std::process::id(),
        "app_mode": app.app_mode,
    }))
}

/// `POST /api/heartbeat`: keeps an idle `--app` server alive while a tab is open.
pub async fn heartbeat(State(app): State<Arc<App>>) -> StatusCode {
    app.touch_idle();
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
pub struct FileForm {
    file: String,
}

/// `POST /api/app/redirect`: schedules cleanup of a handoff redirect file
/// created by a second `--app` launcher process.
pub async fn app_redirect(
    State(app): State<Arc<App>>,
    Json(form): Json<FileForm>,
) -> ApiResult<StatusCode> {
    if !app.app_mode {
        return Err(bad_request("app mode is not active"));
    }
    let Some(dir) = &app.runtime_dir else {
        return Err(server_error("runtime directory is not configured"));
    };
    let path = validate_runtime_file(dir, &form.file, "maelstromssh-web-", ".html")
        .map_err(bad_request)?;
    app.touch_idle();
    app.track_redirect(path.clone());
    let app_cleanup = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(crate::REDIRECT_FILE_LIFETIME).await;
        app_cleanup.remove_redirect(&path);
    });
    Ok(StatusCode::NO_CONTENT)
}

const MAX_LAUNCH_FILE_BYTES: usize = 64 * 1024;

/// `POST /api/app/launch`: reads a private `0600` launch-spec file created by a
/// second `--app` launcher process and registers it as a one-time launch id.
pub async fn app_launch(
    State(app): State<Arc<App>>,
    Json(form): Json<FileForm>,
) -> ApiResult<Json<Value>> {
    if !app.app_mode {
        return Err(bad_request("app mode is not active"));
    }
    let Some(dir) = &app.runtime_dir else {
        return Err(server_error("runtime directory is not configured"));
    };
    let path = validate_runtime_file(dir, &form.file, "maelstromssh-web-launch-", ".json")
        .map_err(bad_request)?;
    let spec: crate::launch::LaunchSpec = blocking(move || {
        let meta = std::fs::symlink_metadata(&path).map_err(bad_request)?;
        crate::instance::check_metadata(
            meta.uid(),
            meta.mode(),
            meta.file_type().is_symlink(),
            meta.is_file(),
            crate::instance::current_uid(),
        )
        .map_err(bad_request)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(bad_request)?;
        let mut buf = Vec::new();
        let read_res = file
            .take(MAX_LAUNCH_FILE_BYTES as u64 + 1)
            .read_to_end(&mut buf);
        let _ = std::fs::remove_file(&path);
        read_res.map_err(bad_request)?;
        if buf.len() > MAX_LAUNCH_FILE_BYTES {
            return Err(bad_request("launch file is too large"));
        }
        serde_json::from_slice(&buf).map_err(bad_request)
    })
    .await?;
    app.touch_idle();
    let (launch, title) = app.register_launch(spec).map_err(server_error)?;
    Ok(Json(json!({ "launch": launch, "title": title })))
}

/// `GET /api/launch/{id}`: returns the display title for a pending one-time
/// CLI launch id without consuming it (the WebSocket `connect_launch` consumes it).
pub async fn launch_info(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let Some(title) = app.peek_launch_title(&id) else {
        return Err((
            StatusCode::NOT_FOUND,
            "launch link has expired or was already used".into(),
        ));
    };
    Ok(Json(json!({ "title": title })))
}

fn validate_runtime_file(
    dir: &std::path::Path,
    file: &str,
    prefix: &str,
    suffix: &str,
) -> Result<std::path::PathBuf, &'static str> {
    if file.len() > 128
        || !file.starts_with(prefix)
        || !file.ends_with(suffix)
        || file.contains("..")
        || !file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("invalid runtime file name");
    }
    let mut comps = std::path::Path::new(file).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(dir.join(file)),
        _ => Err("invalid runtime file path"),
    }
}

/// `GET /api/serial-ports`: the serial ports on this machine.
pub async fn serial_ports() -> ApiResult<Json<Value>> {
    blocking(|| {
        let ports = maelstromssh_core::serial::list_ports().map_err(server_error)?;
        let list: Vec<Value> = ports
            .into_iter()
            .map(|p| json!({ "path": p.path, "description": p.description }))
            .collect();
        Ok(Json(Value::Array(list)))
    })
    .await
}

fn profile_json(p: &Profile) -> Value {
    if p.protocol == Protocol::Serial {
        let settings = p.serial.unwrap_or_default();
        return json!({
            "name": p.name, "protocol": "serial", "device": p.host,
            "serial": settings, "line": settings.to_string(),
        });
    }
    if p.protocol.is_tcp() {
        return json!({
            "name": p.name, "protocol": p.protocol.name(), "host": p.host, "port": p.port,
        });
    }
    let identity = match &p.auth {
        AuthMethod::Auto { identities } => identities.first().cloned(),
        AuthMethod::PublicKey { key_path } => Some(key_path.clone()),
        _ => None,
    };
    let auth = match &p.auth {
        AuthMethod::Auto { .. } => "auto",
        AuthMethod::Password => "password",
        AuthMethod::PublicKey { .. } => "key",
        AuthMethod::Agent => "agent",
        AuthMethod::KeyboardInteractive => "keyboard-interactive",
    };
    let forwards: Vec<Value> = p
        .forwards
        .iter()
        .map(|f| json!({ "kind": f.kind, "spec": maelstromssh_core::config::forward_spec(f) }))
        .collect();
    json!({
        "name": p.name, "protocol": "ssh", "host": p.host, "port": p.port, "user": p.user,
        "auth": auth, "identity": identity, "jump": p.proxy_jump, "forwards": forwards,
    })
}

/// Authentication method choice accepted by the web JSON API and WebSocket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WebAuthChoice {
    Auto,
    Password,
    Key,
    Agent,
    #[serde(alias = "keyboard_interactive")]
    KeyboardInteractive,
}

impl From<WebAuthChoice> for AuthChoice {
    fn from(choice: WebAuthChoice) -> Self {
        match choice {
            WebAuthChoice::Auto => AuthChoice::Auto,
            WebAuthChoice::Password => AuthChoice::Password,
            WebAuthChoice::Key => AuthChoice::Key,
            WebAuthChoice::Agent => AuthChoice::Agent,
            WebAuthChoice::KeyboardInteractive => AuthChoice::KeyboardInteractive,
        }
    }
}

#[derive(Deserialize)]
pub struct ProfileForm {
    name: String,
    /// `user@host` or `host`; the device for serial.
    target: String,
    /// "ssh" (the default), "serial", "telnet" or "raw".
    #[serde(default)]
    protocol: Protocol,
    /// Line settings for a serial profile.
    #[serde(default)]
    serial: Option<SerialSettings>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    auth: Option<WebAuthChoice>,
    #[serde(default)]
    identity: Option<String>,
    #[serde(default)]
    jump: Option<String>,
    #[serde(default)]
    forwards: Vec<ForwardForm>,
    /// The name being edited, when renaming.
    #[serde(default)]
    original: Option<String>,
}

#[derive(Deserialize)]
pub struct ForwardForm {
    pub kind: ForwardKind,
    pub spec: String,
}

/// `POST /api/profiles`: create or update a profile.
pub async fn save_profile(Json(form): Json<ProfileForm>) -> ApiResult<Json<Value>> {
    blocking(move || {
        let name = form.name.trim().to_string();
        check_profile_name(&name).map_err(bad_request)?;
        if form.protocol != Protocol::Ssh || form.serial.is_some() {
            return save_other_profile(name, form);
        }
        let (user, host) = split_target(form.target.trim());
        if host.is_empty() {
            return Err(bad_request("enter a host"));
        }
        let forwards = form
            .forwards
            .iter()
            .filter(|f| !f.spec.trim().is_empty())
            .map(|f| parse_forward(f.spec.trim(), f.kind))
            .collect::<Result<Vec<_>, _>>()
            .map_err(bad_request)?;
        let identities: Vec<String> = form
            .identity
            .map(|i| i.trim().to_string())
            .filter(|i| !i.is_empty())
            .into_iter()
            .collect();

        let store = store()?;
        let source = form.original.as_deref().unwrap_or(&name);
        let existing = store.load(source).ok();
        let auth = match form.auth {
            Some(choice) => {
                let choice: AuthChoice = choice.into();
                let id_path = identities.first().map(std::path::PathBuf::from);
                match choice {
                    AuthChoice::Auto => AuthMethod::Auto { identities },
                    other => other.into_method(id_path).map_err(bad_request)?,
                }
            }
            None => match existing.as_ref().map(|p| &p.auth) {
                Some(AuthMethod::Auto { .. }) | None => AuthMethod::Auto { identities },
                Some(AuthMethod::PublicKey { .. }) if !identities.is_empty() => {
                    AuthMethod::PublicKey {
                        key_path: identities[0].clone(),
                    }
                }
                Some(other) => other.clone(),
            },
        };
        if form.original.as_deref() != Some(name.as_str()) && store.load(&name).is_ok() {
            return Err(bad_request(format!(
                "a profile named '{name}' already exists"
            )));
        }
        let proxy_jump = form
            .jump
            .map(|j| j.trim().to_string())
            .filter(|j| !j.is_empty());
        let profile = Profile {
            host,
            port: form.port.unwrap_or(22),
            user: user.unwrap_or_else(local_user),
            auth,
            proxy_jump,
            forwards,
            terminal: existing.map(|p| p.terminal).unwrap_or_default(),
            ..Profile::new(name.clone())
        };
        store.save(&profile).map_err(server_error)?;
        if let Some(original) = form.original.filter(|o| *o != name) {
            let _ = store.delete(&original);
        }
        Ok(Json(profile_json(&profile)))
    })
    .await
}

/// Saves a serial, Telnet or raw profile.
fn save_other_profile(name: String, form: ProfileForm) -> ApiResult<Json<Value>> {
    let target = form.target.trim();
    let mut profile = Profile::new(name.clone());
    if form.serial.is_some() || form.protocol == Protocol::Serial {
        if target.is_empty() {
            return Err(bad_request("enter a serial device, e.g. /dev/ttyUSB0"));
        }
        let settings = form.serial.unwrap_or_default();
        settings.check().map_err(bad_request)?;
        profile.protocol = Protocol::Serial;
        profile.serial = Some(settings);
    } else {
        if target.is_empty() || target.contains('@') || target.contains(char::is_whitespace) {
            return Err(bad_request("enter a host name or address"));
        }
        let port = form
            .port
            .or(form.protocol.default_port())
            .filter(|&p| p > 0);
        let Some(port) = port else {
            return Err(bad_request("enter a port"));
        };
        profile.protocol = form.protocol;
        profile.port = port;
    }
    profile.host = target.to_string();

    let store = store()?;
    let original = form.original;
    if original.as_deref() != Some(name.as_str()) && store.load(&name).is_ok() {
        return Err(bad_request(format!(
            "a profile named '{name}' already exists"
        )));
    }
    if let Ok(existing) = store.load(original.as_deref().unwrap_or(&name)) {
        profile.terminal = existing.terminal;
    }
    store.save(&profile).map_err(server_error)?;
    if let Some(original) = original.filter(|o| *o != name) {
        let _ = store.delete(&original);
    }
    Ok(Json(profile_json(&profile)))
}

/// `DELETE /api/profiles/{name}`.
pub async fn delete_profile(Path(name): Path<String>) -> ApiResult<StatusCode> {
    blocking(move || {
        check_profile_name(&name).map_err(bad_request)?;
        store()?.delete(&name).map_err(bad_request)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// `GET /api/known-hosts`: trusted server fingerprints in `~/.ssh/known_hosts`.
pub async fn known_hosts() -> ApiResult<Json<Value>> {
    blocking(|| {
        let path = maelstromssh_core::ssh::default_known_hosts_path().map_err(server_error)?;
        let entries = maelstromssh_core::ssh::list_known_hosts(&path).map_err(server_error)?;
        Ok(Json(json!({
            "path": maelstromssh_core::paths::collapse_home(&path),
            "entries": entries,
        })))
    })
    .await
}

/// `DELETE /api/known-hosts/{line}`: removes one 1-based line from `~/.ssh/known_hosts`.
pub async fn delete_known_host(Path(line): Path<usize>) -> ApiResult<StatusCode> {
    blocking(move || {
        let path = maelstromssh_core::ssh::default_known_hosts_path().map_err(server_error)?;
        let removed =
            maelstromssh_core::ssh::remove_known_host_line(&path, line).map_err(server_error)?;
        if removed {
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err((StatusCode::NOT_FOUND, "entry not found".into()))
        }
    })
    .await
}

/// `GET /api/keys`: public keys in `~/.ssh`.
pub async fn ssh_keys() -> ApiResult<Json<Value>> {
    blocking(|| {
        let dir = maelstromssh_core::keys::default_ssh_dir().map_err(server_error)?;
        let keys = maelstromssh_core::keys::list_ssh_keys(&dir).map_err(server_error)?;
        Ok(Json(json!({
            "dir": maelstromssh_core::paths::collapse_home(&dir),
            "keys": keys,
        })))
    })
    .await
}

#[derive(Deserialize)]
pub struct GenerateKeyForm {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub bits: Option<usize>,
    #[serde(default)]
    pub comment: String,
}

/// `POST /api/keys`: generates a new keypair in `~/.ssh`.
pub async fn generate_ssh_key(Json(form): Json<GenerateKeyForm>) -> ApiResult<Json<Value>> {
    blocking(move || {
        use maelstromssh_core::keys::{KeyKind, default_ssh_dir, generate_in_dir};
        let dir = default_ssh_dir().map_err(server_error)?;
        let kind = match form.kind.as_str() {
            "" | "ed25519" => KeyKind::Ed25519,
            "rsa" => KeyKind::Rsa {
                bits: form.bits.unwrap_or(3072),
            },
            other => return Err(bad_request(format!("unsupported key type '{other}'"))),
        };
        let info =
            generate_in_dir(&dir, &form.name, kind, form.comment.trim()).map_err(bad_request)?;
        Ok(Json(json!(info)))
    })
    .await
}

/// `GET /api/snippets`: saved command snippets.
pub async fn snippets() -> ApiResult<Json<Value>> {
    blocking(|| {
        let store = SnippetStore::default_location().map_err(server_error)?;
        let list = store.list().map_err(server_error)?;
        Ok(Json(json!(list)))
    })
    .await
}

#[derive(Deserialize)]
pub struct SnippetForm {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub run: bool,
    pub original: Option<String>,
}

/// `POST /api/snippets`: creates or updates a command snippet.
pub async fn save_snippet(Json(form): Json<SnippetForm>) -> ApiResult<Json<Value>> {
    blocking(move || {
        let store = SnippetStore::default_location().map_err(server_error)?;
        let list = store
            .save(
                Snippet {
                    name: form.name,
                    command: form.command,
                    run: form.run,
                },
                form.original.as_deref(),
            )
            .map_err(bad_request)?;
        Ok(Json(json!(list)))
    })
    .await
}

/// `DELETE /api/snippets/{name}`: deletes a saved snippet.
pub async fn delete_snippet(Path(name): Path<String>) -> ApiResult<Json<Value>> {
    blocking(move || {
        let store = SnippetStore::default_location().map_err(server_error)?;
        let list = store.delete(&name).map_err(bad_request)?;
        Ok(Json(json!(list)))
    })
    .await
}

#[derive(Deserialize)]
pub struct FilePath {
    path: String,
}

/// How long a download ticket can wait for the browser to use it.
const TICKET_LIFETIME: Duration = Duration::from_secs(60);

/// A one-time permission to download `path` over connection `conn`.
pub struct Ticket {
    pub(crate) conn: u64,
    pub(crate) path: String,
    pub(crate) expires: Instant,
}

#[derive(Deserialize)]
pub struct TicketRequest {
    path: String,
}

/// `POST /api/conn/{id}/download`: checks that `path` is a readable file
/// and returns a one-time ticket for `GET /download/{ticket}`. Downloads are
/// started by the browser itself (so they stream to disk), and it can't add
/// the token header to those requests.
pub async fn download_ticket(
    State(app): State<Arc<App>>,
    Path(id): Path<u64>,
    Json(q): Json<TicketRequest>,
) -> ApiResult<Json<Value>> {
    let conn = app
        .conn(id)
        .ok_or((StatusCode::NOT_FOUND, "connection closed".into()))?;
    let sftp = conn.sftp().await.map_err(server_error)?;
    // Catch errors here, where the page can show them; the browser's
    // download list would only say "failed".
    drop(sftp::open_read(sftp, &q.path).await.map_err(bad_request)?);
    let ticket = crate::auth::new_token().map_err(server_error)?;
    let now = Instant::now();
    let mut tickets = app.tickets.lock().unwrap_or_else(|p| p.into_inner());
    tickets.retain(|_, t| t.expires > now);
    tickets.insert(
        ticket.clone(),
        Ticket {
            conn: id,
            path: q.path,
            expires: now + TICKET_LIFETIME,
        },
    );
    Ok(Json(json!({ "ticket": ticket })))
}

/// `GET /download/{ticket}`: streams the remote file a ticket allows.
pub async fn download(
    State(app): State<Arc<App>>,
    Path(ticket): Path<String>,
) -> ApiResult<Response> {
    let gone = || {
        (
            StatusCode::NOT_FOUND,
            "this download link has expired".to_string(),
        )
    };
    let ticket = app
        .tickets
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&ticket)
        .filter(|t| t.expires > Instant::now())
        .ok_or_else(gone)?;
    let conn = app
        .conn(ticket.conn)
        .ok_or((StatusCode::NOT_FOUND, "connection closed".into()))?;
    let path = ticket.path;
    let sftp = conn.sftp().await.map_err(server_error)?;
    let size = sftp::file_size(sftp, &path).await.map_err(bad_request)?;
    let file = sftp::open_read(sftp, &path).await.map_err(bad_request)?;

    let name = path.rsplit('/').next().unwrap_or("download");
    let mut response =
        Body::from_stream(ReaderStream::with_capacity(file, 64 * 1024)).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&content_disposition(name)) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Some(size) = size {
        headers.insert(header::CONTENT_LENGTH, size.into());
    }
    Ok(response)
}

/// `attachment` with an ASCII fallback and the exact UTF-8 name (RFC 6266).
fn content_disposition(name: &str) -> String {
    let fallback: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let encoded: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

/// `PUT /api/conn/{id}/upload?path=…`: streams the request body into a
/// remote file (created or replaced).
///
/// The data goes to a temporary file next to the target, which replaces the
/// target only once the whole body has arrived, so a cancelled or failed
/// upload never leaves a truncated file behind.
pub async fn upload(
    State(app): State<Arc<App>>,
    Path(id): Path<u64>,
    Query(q): Query<FilePath>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let conn = app
        .conn(id)
        .ok_or((StatusCode::NOT_FOUND, "connection closed".into()))?;
    let sftp = conn.sftp().await.map_err(server_error)?;
    // Write next to the file a symlink points to, so the final rename stays
    // in one folder and file system.
    let dest = sftp::resolve_link(sftp, &q.path)
        .await
        .map_err(bad_request)?;
    let temp = temp_upload_path(&dest).map_err(bad_request)?;
    let mut file = sftp::open_write(sftp, &temp).await.map_err(bad_request)?;
    // Removes the temporary file unless the upload completes, also when the
    // browser goes away and this handler is dropped mid-upload.
    let mut guard = TempGuard {
        conn: Some(conn.clone()),
        path: temp.clone(),
    };
    let stream = body.into_data_stream().map_err(std::io::Error::other);
    let mut reader = StreamReader::new(stream);
    let copied = async {
        let written = tokio::io::copy(&mut reader, &mut file).await?;
        file.shutdown().await?;
        Ok::<_, std::io::Error>(written)
    }
    .await;
    drop(file);
    let written = match copied {
        Ok(written) => written,
        Err(e) => return Err(server_error(format!("upload interrupted: {e}"))),
    };
    sftp::replace(sftp, &temp, &dest)
        .await
        .map_err(bad_request)?;
    guard.conn = None;
    Ok(Json(json!({ "written": written })))
}

struct TempGuard {
    conn: Option<Arc<crate::conn::Conn>>,
    path: String,
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        let path = std::mem::take(&mut self.path);
        tokio::spawn(async move {
            if let Ok(sftp) = conn.sftp().await {
                let _ = sftp::remove_file(sftp, &path).await;
            }
        });
    }
}

/// The longest part of the original name kept in a temporary name.
const MAX_TEMP_STEM: usize = 200;

/// A hidden, unique name in the same folder as `path` (so the final rename
/// stays on one file system).
fn temp_upload_path(path: &str) -> Result<String, String> {
    let (dir, name) = match path.rsplit_once('/') {
        Some((dir, name)) => (dir, name),
        None => ("", path),
    };
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!("'{path}' is not a file name"));
    }
    let mut suffix = [0u8; 6];
    getrandom::fill(&mut suffix).map_err(|e| e.to_string())?;
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    // Keep the temporary name (and its ".old" backup) under the usual
    // 255-byte limit for file names.
    let mut end = name.len().min(MAX_TEMP_STEM);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    let temp = format!(".{}.maelstromssh-{suffix}.part", &name[..end]);
    Ok(if path.contains('/') {
        format!("{dir}/{temp}")
    } else {
        temp
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_disposition_escapes_names() {
        assert_eq!(
            content_disposition("a b\".txt"),
            "attachment; filename=\"a_b_.txt\"; filename*=UTF-8''a%20b%22.txt"
        );
        assert!(content_disposition("файл.txt").contains("filename*=UTF-8''%D1%84"));
    }

    #[test]
    fn temp_upload_paths_stay_in_the_folder() {
        let temp = temp_upload_path("/home/me/a.txt").unwrap();
        assert!(temp.starts_with("/home/me/.a.txt.maelstromssh-"), "{temp}");
        assert!(temp.ends_with(".part"));
        assert_ne!(temp, temp_upload_path("/home/me/a.txt").unwrap());
        assert!(temp_upload_path("a.txt").unwrap().starts_with(".a.txt."));
        assert!(temp_upload_path("/top").unwrap().starts_with("/.top."));
        let long = format!("/d/{}", "ü".repeat(127)); // 254 bytes
        let temp = temp_upload_path(&long).unwrap();
        let name = temp.rsplit_once('/').unwrap().1;
        assert!(name.len() + ".old".len() <= 255, "{}", name.len());
        assert!(name.starts_with(".üü"));
        for bad in ["/home/me/", "", "/x/..", "."] {
            assert!(temp_upload_path(bad).is_err(), "{bad:?}");
        }
    }
}
