//! Client authentication. Each method has its own step; `auto` chains them
//! the way OpenSSH does: agent keys, then key files, then
//! keyboard-interactive or password, whichever the server offers.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::signature::Signer as _;
use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{HashAlg, PrivateKey, PublicKey};
use russh::{MethodKind, MethodSet};

use crate::config::AuthMethod;
use crate::error::{Error, Result};
use crate::keys;
use crate::paths::{collapse_home, expand_tilde};
use crate::prompt::{KiPrompt, Prompter};

use super::client::ClientHandler;

/// How many times to re-ask for a mistyped password, passphrase or
/// keyboard-interactive answer.
const SECRET_ATTEMPTS: usize = 3;

/// Keys tried by `auto` when no identity files are given, in `~/.ssh`.
const DEFAULT_IDENTITIES: [&str; 3] = ["id_ed25519", "id_ecdsa", "id_rsa"];

/// A private key read from disk. It may still be encrypted: the passphrase
/// is only asked for once the server has accepted the public key.
pub(super) struct KeyFile {
    path: PathBuf,
    key: PrivateKey,
}

impl KeyFile {
    pub(super) fn load(path: &Path) -> Result<Self> {
        let shown = collapse_home(path);
        let text = std::fs::read_to_string(path).map_err(|e| {
            Error::Config(match e.kind() {
                ErrorKind::NotFound => format!("key file {shown} not found"),
                _ => format!("cannot read key {shown}: {e}"),
            })
        })?;
        let key = match PrivateKey::from_openssh(&text) {
            Ok(key) => key,
            // Older PEM/PKCS#8 formats.
            Err(_) => match russh::keys::decode_secret_key(&text, None) {
                Ok(key) => key,
                Err(russh::keys::Error::KeyIsEncrypted) => {
                    return Err(Error::Config(format!(
                        "{shown} is an encrypted key in the old PEM format, which is not \
                         supported. Convert it with: ssh-keygen -p -f {shown}"
                    )));
                }
                Err(e) => return Err(Error::Config(format!("cannot load key {shown}: {e}"))),
            },
        };
        Ok(Self {
            path: path.to_path_buf(),
            key,
        })
    }

    /// The key files an auth method will offer, loaded up front so a bad
    /// path is reported before connecting.
    pub(super) fn for_method(auth: &AuthMethod) -> Result<Vec<Self>> {
        match auth {
            AuthMethod::PublicKey { key_path } => Ok(vec![Self::load(&expand_tilde(key_path))?]),
            AuthMethod::Auto { identities } if identities.is_empty() => Ok(default_identities()),
            AuthMethod::Auto { identities } => identities
                .iter()
                .map(|p| Self::load(&expand_tilde(p)))
                .collect(),
            _ => Ok(Vec::new()),
        }
    }

    fn public_key(&self) -> &PublicKey {
        self.key.public_key()
    }

    /// Decrypts the key if needed. Returns `false` when the user skips it
    /// (an empty passphrase, as in OpenSSH) or gets it wrong too often.
    async fn unlock(&mut self, prompter: &Arc<dyn Prompter>) -> Result<bool> {
        if !self.key.is_encrypted() {
            return Ok(true);
        }
        let shown = collapse_home(&self.path);
        let label = format!("Passphrase for {shown} (empty to skip): ");
        for _ in 0..SECRET_ATTEMPTS {
            let label = label.clone();
            let passphrase = ask(prompter, move |p| p.secret(&label)).await?;
            if passphrase.is_empty() {
                return Ok(false);
            }
            if let Ok(key) = self.key.decrypt(passphrase) {
                self.key = key;
                return Ok(true);
            }
        }
        tracing::warn!("wrong passphrase for {shown}, skipping the key");
        Ok(false)
    }
}

/// The default `~/.ssh` keys that exist and can be read.
fn default_identities() -> Vec<KeyFile> {
    let Some(ssh_dir) = dirs::home_dir().map(|h| h.join(".ssh")) else {
        return Vec::new();
    };
    DEFAULT_IDENTITIES
        .iter()
        .map(|name| ssh_dir.join(name))
        .filter(|path| path.exists())
        .filter_map(|path| match KeyFile::load(&path) {
            Ok(key) => Some(key),
            Err(e) => {
                tracing::debug!("skipping {}: {e}", path.display());
                None
            }
        })
        .collect()
}

/// Legacy `ssh-rsa` (SHA-1) user authentication policy. Disabled by default
/// to prevent silent SHA-1 downgrades (matching OpenSSH 8.8+).
const ALLOW_LEGACY_RSA_SHA1: bool = false;

/// Negotiated signing hash policy for an authentication key.
enum SigningHash {
    Use(Option<HashAlg>),
    SkipSha1,
}

/// Error returned by [`FileSigner`] so an intentionally skipped encrypted key
/// is distinguished from prompt cancellation or transport failure.
enum FileSignError {
    Skipped,
    Core(Error),
}

impl From<russh::SendError> for FileSignError {
    fn from(e: russh::SendError) -> Self {
        Self::Core(Error::from(e))
    }
}

impl From<Error> for FileSignError {
    fn from(e: Error) -> Self {
        Self::Core(e)
    }
}

/// Signs the auth challenge with a key file, unlocking it on first use.
struct FileSigner<'a> {
    key: &'a mut KeyFile,
    prompter: &'a Arc<dyn Prompter>,
}

impl russh::Signer for FileSigner<'_> {
    type Error = FileSignError;

    async fn auth_sign(
        &mut self,
        _identity: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        mut to_sign: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, FileSignError> {
        let encoding =
            |e: russh::keys::ssh_encoding::Error| FileSignError::Core(Error::Other(e.to_string()));
        if !self.key.unlock(self.prompter).await? {
            return Err(FileSignError::Skipped);
        }
        let signature = match self.key.key.key_data() {
            KeypairData::Rsa(keypair) => (keypair, hash_alg).try_sign(&to_sign),
            other => other.try_sign(&to_sign),
        }
        .map_err(|e| {
            FileSignError::Core(Error::Other(format!(
                "signing with {}: {e}",
                self.key.path.display()
            )))
        })?;
        let blob = signature.encode_vec().map_err(encoding)?;
        blob.encode(&mut to_sign).map_err(encoding)?;
        Ok(to_sign)
    }
}

/// Runs a (possibly blocking) prompt without stalling the async executor.
async fn ask<T, F>(prompter: &Arc<dyn Prompter>, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&dyn Prompter) -> Option<T> + Send + 'static,
{
    let prompter = prompter.clone();
    tokio::task::spawn_blocking(move || f(prompter.as_ref()))
        .await
        .map_err(|e| Error::Other(format!("prompt task failed: {e}")))?
        .ok_or(Error::Cancelled)
}

/// One authentication attempt, which may chain several methods.
pub(super) struct Authenticator<'a> {
    pub handle: &'a mut Handle<ClientHandler>,
    pub user: &'a str,
    pub host: &'a str,
    pub prompter: &'a Arc<dyn Prompter>,
    /// Methods the server said it still accepts; unknown until the first
    /// failure.
    remaining: Option<MethodSet>,
    /// Whether the last server failure carried `partial_success = true`.
    partial_success: bool,
    /// What was tried, for the error message.
    tried: Vec<String>,
    #[cfg(test)]
    agent_socket: Option<PathBuf>,
}

impl<'a> Authenticator<'a> {
    pub fn new(
        handle: &'a mut Handle<ClientHandler>,
        user: &'a str,
        host: &'a str,
        prompter: &'a Arc<dyn Prompter>,
    ) -> Self {
        Self {
            handle,
            user,
            host,
            prompter,
            remaining: None,
            partial_success: false,
            tried: Vec::new(),
            #[cfg(test)]
            agent_socket: None,
        }
    }

    /// Returns `Ok(true)` on success; on failure, a description of what was
    /// tried and what the server accepts (for the error message).
    pub async fn run(
        mut self,
        auth: &AuthMethod,
        keys: Vec<KeyFile>,
    ) -> Result<std::result::Result<(), String>> {
        let ok = match auth {
            AuthMethod::Auto { identities } => self.auto(keys, !identities.is_empty()).await?,
            AuthMethod::Password => self.password().await?,
            AuthMethod::PublicKey { .. } => {
                let mut ok = false;
                for key in keys {
                    ok = self.key(key).await?;
                    if ok {
                        break;
                    }
                }
                ok
            }
            AuthMethod::Agent => self.agent(&mut Vec::new()).await?,
            AuthMethod::KeyboardInteractive => self.keyboard_interactive().await?,
        };
        Ok(if ok { Ok(()) } else { Err(self.summary()) })
    }

    fn summary(&self) -> String {
        let mut out = String::new();
        if self.tried.is_empty() {
            out.push_str(" (no ssh-agent keys or ~/.ssh/id_* keys to try)");
        } else {
            out.push_str(&format!(" (tried {})", self.tried.join(", ")));
        }
        if let Some(remaining) = &self.remaining {
            let names: Vec<&str> = remaining.iter().map(<&str>::from).collect();
            out.push_str(&format!("; the server accepts: {}", names.join(", ")));
        }
        out
    }

    /// Records the outcome of one attempt; `true` means authenticated.
    fn record(&mut self, result: AuthResult) -> bool {
        match result {
            AuthResult::Success => {
                self.partial_success = false;
                true
            }
            AuthResult::Failure {
                remaining_methods,
                partial_success,
            } => {
                self.remaining = Some(remaining_methods);
                self.partial_success = partial_success;
                false
            }
        }
    }

    fn allows(&self, method: MethodKind) -> bool {
        self.remaining.as_ref().is_none_or(|r| r.contains(&method))
    }

    /// Explicit key files go first (the user asked for them); otherwise the
    /// agent goes first, as in OpenSSH. A key is never offered twice.
    async fn auto(&mut self, keys: Vec<KeyFile>, explicit: bool) -> Result<bool> {
        let mut offered = Vec::new();
        if !explicit && self.agent(&mut offered).await? {
            return Ok(true);
        }
        for key in keys {
            if !self.allows(MethodKind::PublicKey) {
                break;
            }
            if offered.contains(key.public_key().key_data()) {
                continue;
            }
            offered.push(key.public_key().key_data().clone());
            if self.key(key).await? {
                return Ok(true);
            }
        }
        if explicit && self.allows(MethodKind::PublicKey) && self.agent(&mut offered).await? {
            return Ok(true);
        }

        // Nothing tried yet: ask the server which methods it accepts.
        if self.remaining.is_none() {
            let result = self.handle.authenticate_none(self.user).await?;
            if self.record(result) {
                return Ok(true);
            }
        }

        if self.allows(MethodKind::KeyboardInteractive) {
            let (ok, prompted) = self.keyboard_interactive_rounds().await?;
            // A server may advertise keyboard-interactive without having
            // anything to ask; fall back to a plain password then. Also
            // continue if keyboard-interactive achieved partial_success and
            // another method (e.g. password) is still required.
            if ok || (prompted && !self.partial_success) {
                return Ok(ok);
            }
        }
        if self.allows(MethodKind::Password) {
            return self.password().await;
        }
        Ok(false)
    }

    async fn password(&mut self) -> Result<bool> {
        self.tried.push("password".into());
        let label = format!("{}@{}'s password: ", self.user, self.host);
        for _ in 0..SECRET_ATTEMPTS {
            let label = label.clone();
            let password = ask(self.prompter, move |p| p.secret(&label)).await?;
            let result = self
                .handle
                .authenticate_password(self.user, password)
                .await?;
            if self.record(result) {
                return Ok(true);
            }
            if self.partial_success && !self.allows(MethodKind::Password) {
                break;
            }
        }
        Ok(false)
    }

    async fn key(&mut self, mut key: KeyFile) -> Result<bool> {
        self.tried.push(collapse_home(&key.path));
        let public = key.public_key().clone();
        let hash_alg = match self.rsa_hash(&public).await? {
            SigningHash::Use(alg) => alg,
            SigningHash::SkipSha1 => {
                if let Some(entry) = self.tried.last_mut() {
                    entry.push_str(" (skipped: SHA-1 RSA disabled)");
                }
                return Ok(false);
            }
        };
        let mut signer = FileSigner {
            key: &mut key,
            prompter: self.prompter,
        };
        match self
            .handle
            .authenticate_publickey_with(self.user, public, hash_alg, &mut signer)
            .await
        {
            Ok(result) => Ok(self.record(result)),
            Err(FileSignError::Skipped) => {
                if let Some(entry) = self.tried.last_mut() {
                    entry.push_str(" (skipped)");
                }
                Ok(false)
            }
            Err(FileSignError::Core(e)) => Err(e),
        }
    }

    /// Tries every agent identity not already in `offered`, adding each one
    /// it tries. A missing agent is not an error.
    async fn agent(&mut self, offered: &mut Vec<KeyData>) -> Result<bool> {
        #[cfg(test)]
        let conn = match &self.agent_socket {
            Some(path) => keys::agent::connect_uds(path).await,
            None => keys::agent::connect_env().await,
        };
        #[cfg(not(test))]
        let conn = keys::agent::connect_env().await;
        let mut agent = match conn {
            Ok(agent) => agent,
            Err(e) => {
                tracing::debug!("ssh-agent unavailable: {e}");
                return Ok(false);
            }
        };
        let identities = keys::agent::list_identities(&mut agent).await?;
        if identities.is_empty() {
            return Ok(false);
        }
        self.tried
            .push(format!("ssh-agent ({} keys)", identities.len()));
        for identity in &identities {
            if !self.allows(MethodKind::PublicKey) {
                break;
            }
            let public = identity.public_key().into_owned();
            if offered.contains(public.key_data()) {
                continue;
            }
            tracing::debug!("trying agent identity: {}", identity.comment());
            let hash_alg = match self.rsa_hash(&public).await? {
                SigningHash::Use(alg) => alg,
                SigningHash::SkipSha1 => continue,
            };
            let key_data = public.key_data().clone();
            match self
                .handle
                .authenticate_publickey_with(self.user, public, hash_alg, &mut agent)
                .await
            {
                Ok(result) => {
                    offered.push(key_data);
                    if self.record(result) {
                        return Ok(true);
                    }
                }
                Err(russh::AgentAuthError::Send(e)) => return Err(Error::from(e)),
                Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure)) => {
                    tracing::debug!("ssh-agent refused to sign with {}", identity.comment());
                }
                Err(russh::AgentAuthError::Key(e)) => {
                    return Err(Error::AgentAuth(russh::AgentAuthError::Key(e)));
                }
            }
        }
        Ok(false)
    }

    /// RSA keys need a SHA-2 hash the server supports; other key types
    /// ignore it. Absent `server-sig-algs` defaults to SHA-512 rather than
    /// downgrading to SHA-1, and explicit SHA-1-only negotiation is skipped
    /// unless legacy SHA-1 RSA is enabled.
    async fn rsa_hash(&self, key: &PublicKey) -> Result<SigningHash> {
        if !key.algorithm().is_rsa() {
            return Ok(SigningHash::Use(None));
        }
        match self.handle.best_supported_rsa_hash().await? {
            Some(Some(alg)) => Ok(SigningHash::Use(Some(alg))),
            Some(None) => {
                if ALLOW_LEGACY_RSA_SHA1 {
                    Ok(SigningHash::Use(None))
                } else {
                    Ok(SigningHash::SkipSha1)
                }
            }
            None => Ok(SigningHash::Use(Some(HashAlg::Sha512))),
        }
    }

    async fn keyboard_interactive(&mut self) -> Result<bool> {
        Ok(self.keyboard_interactive_rounds().await?.0)
    }

    /// Runs keyboard-interactive exchanges, retrying after a failure that
    /// followed user input (a mistyped password or code). Returns whether
    /// it succeeded and whether the user was asked anything.
    async fn keyboard_interactive_rounds(&mut self) -> Result<(bool, bool)> {
        self.tried.push("keyboard-interactive".into());
        let mut prompted = false;
        for _ in 0..SECRET_ATTEMPTS {
            let (ok, asked) = self.keyboard_interactive_once().await?;
            prompted |= asked;
            if ok || !asked || !self.allows(MethodKind::KeyboardInteractive) {
                return Ok((ok, prompted));
            }
        }
        Ok((false, prompted))
    }

    /// One exchange: the server may send any number of challenge rounds
    /// (e.g. password, then an OTP code) before deciding.
    async fn keyboard_interactive_once(&mut self) -> Result<(bool, bool)> {
        let mut asked = false;
        let mut response = self
            .handle
            .authenticate_keyboard_interactive_start(self.user, None)
            .await?;
        loop {
            match response {
                KeyboardInteractiveAuthResponse::Success => return Ok((true, asked)),
                KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                } => {
                    let ok = self.record(AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    });
                    return Ok((ok, asked));
                }
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    let answers = if prompts.is_empty() {
                        Vec::new()
                    } else {
                        asked = true;
                        let prompts: Vec<KiPrompt> = prompts
                            .into_iter()
                            .map(|p| KiPrompt {
                                text: p.prompt,
                                echo: p.echo,
                            })
                            .collect();
                        ask(self.prompter, move |p| {
                            p.keyboard_interactive(&name, &instructions, &prompts)
                        })
                        .await?
                    };
                    response = self
                        .handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use russh::keys::ssh_encoding::Decode;
    use russh::keys::ssh_key::Algorithm;
    use russh::server::{self, Auth, PublicKeyOffer, VerifiedPublicKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UnixListener};

    use super::*;
    use crate::keys::{KeyKind, generate};
    use crate::ssh::AcceptAll;

    struct ScriptedPrompter(Mutex<std::collections::VecDeque<Option<String>>>);

    impl ScriptedPrompter {
        fn new(answers: &[Option<&str>]) -> Arc<Self> {
            Arc::new(Self(Mutex::new(
                answers.iter().map(|a| a.map(String::from)).collect(),
            )))
        }
    }

    impl Prompter for ScriptedPrompter {
        fn secret(&self, _: &str) -> Option<String> {
            self.0.lock().unwrap().pop_front().flatten()
        }

        fn confirm_host_key(&self, _: &str, _: u16, _: &str) -> bool {
            false
        }

        fn keyboard_interactive(&self, _: &str, _: &str, _: &[KiPrompt]) -> Option<Vec<String>> {
            None
        }
    }

    struct AgentTestServer {
        authorized: Option<PublicKey>,
        offered_algs: Arc<Mutex<Vec<Algorithm>>>,
        verified_algs: Arc<Mutex<Vec<Algorithm>>>,
        allow_password: bool,
    }

    impl server::Handler for AgentTestServer {
        type Error = russh::Error;

        async fn auth_publickey_offered(
            &mut self,
            _user: &str,
            offer: PublicKeyOffer<'_>,
        ) -> std::result::Result<Auth, Self::Error> {
            self.offered_algs
                .lock()
                .unwrap()
                .push(offer.algorithm.clone());
            Ok(match &self.authorized {
                Some(k) if k.key_data() == offer.public_key.key_data() => Auth::Accept,
                _ => Auth::reject(),
            })
        }

        async fn auth_publickey(
            &mut self,
            _user: &str,
            key: VerifiedPublicKey<'_>,
        ) -> std::result::Result<Auth, Self::Error> {
            self.verified_algs
                .lock()
                .unwrap()
                .push(key.algorithm.clone());
            Ok(match &self.authorized {
                Some(k) if k.key_data() == key.public_key.key_data() => Auth::Accept,
                _ => Auth::reject(),
            })
        }

        async fn auth_password(
            &mut self,
            _user: &str,
            password: &str,
        ) -> std::result::Result<Auth, Self::Error> {
            Ok(if self.allow_password && password == "pw" {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }
    }

    async fn spawn_server(
        preferred_kex: Option<Vec<russh::kex::Name>>,
        preferred_keys: Option<Vec<Algorithm>>,
        methods: &[MethodKind],
        authorized: Option<PublicKey>,
        allow_password: bool,
    ) -> (u16, Arc<Mutex<Vec<Algorithm>>>, Arc<Mutex<Vec<Algorithm>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut config = server::Config::default();
        config.keys = vec![generate(KeyKind::Ed25519, "").unwrap()];
        config.methods = MethodSet::from(methods);
        config.auth_rejection_time = Duration::ZERO;
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        if let Some(kex) = preferred_kex {
            config.preferred.kex = std::borrow::Cow::Owned(kex);
        }
        if let Some(keys) = preferred_keys {
            config.preferred.key = std::borrow::Cow::Owned(keys);
        }
        let config = Arc::new(config);
        let offered_algs = Arc::new(Mutex::new(Vec::new()));
        let verified_algs = Arc::new(Mutex::new(Vec::new()));
        let offered_c = offered_algs.clone();
        let verified_c = verified_algs.clone();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let handler = AgentTestServer {
                authorized,
                offered_algs: offered_c,
                verified_algs: verified_c,
                allow_password,
            };
            if let Ok(session) = server::run_stream(config, socket, handler).await {
                let _ = session.await;
            }
        });
        (port, offered_algs, verified_algs)
    }

    async fn spawn_mock_agent(
        keys: Vec<(PrivateKey, bool)>,
    ) -> (PathBuf, PathBuf, tokio::task::JoinHandle<()>) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("maelstromssh-agent-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("agent.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let keys = keys.clone();
                tokio::spawn(async move {
                    loop {
                        let mut len_buf = [0u8; 4];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u32::from_be_bytes(len_buf) as usize;
                        let mut msg = vec![0u8; len];
                        if stream.read_exact(&mut msg).await.is_err() {
                            break;
                        }
                        let resp = match msg.split_first() {
                            Some((&11, _)) => {
                                // REQUEST_IDENTITIES -> IDENTITIES_ANSWER (12)
                                let mut body = vec![12u8];
                                (keys.len() as u32).encode(&mut body).unwrap();
                                for (k, _) in &keys {
                                    let blob = k.public_key().to_bytes().unwrap();
                                    blob.encode(&mut body).unwrap();
                                    "mock".encode(&mut body).unwrap();
                                }
                                body
                            }
                            Some((&13, rest)) => {
                                // SIGN_REQUEST
                                let mut dec =
                                    russh::keys::ssh_encoding::Decoder::new(rest).unwrap();
                                let key_blob = Vec::<u8>::decode(&mut dec).unwrap();
                                let data = Vec::<u8>::decode(&mut dec).unwrap();
                                let flags = u32::decode(&mut dec).unwrap();
                                let matched = keys
                                    .iter()
                                    .find(|(k, _)| k.public_key().to_bytes().unwrap() == key_blob);
                                match matched {
                                    Some((k, true)) => {
                                        let hash_alg = match flags {
                                            2 => Some(HashAlg::Sha256),
                                            4 => Some(HashAlg::Sha512),
                                            _ => None,
                                        };
                                        let sig = match k.key_data() {
                                            KeypairData::Rsa(kp) => {
                                                (kp, hash_alg).try_sign(&data).unwrap()
                                            }
                                            other => other.try_sign(&data).unwrap(),
                                        };
                                        let mut body = vec![14u8]; // SIGN_RESPONSE
                                        sig.encode_vec().unwrap().encode(&mut body).unwrap();
                                        body
                                    }
                                    _ => vec![5u8], // FAILURE
                                }
                            }
                            _ => vec![5u8],
                        };
                        let mut frame = (resp.len() as u32).to_be_bytes().to_vec();
                        frame.extend_from_slice(&resp);
                        if stream.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (dir, sock_path, task)
    }

    async fn connect_raw(port: u16) -> Handle<ClientHandler> {
        let mut config = russh::client::Config::default();
        config.keepalive_interval = Some(Duration::from_secs(30));
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let handler = ClientHandler {
            host: "127.0.0.1".into(),
            port,
            verifier: Arc::new(AcceptAll),
            events: tx,
            rejection: Arc::new(Mutex::new(None)),
            remote_ports: Arc::new(Mutex::new(crate::ssh::client::RemotePorts::default())),
        };
        russh::client::connect(Arc::new(config), ("127.0.0.1", port), handler)
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn agent_rsa_negotiates_sha512_sha256_absent_and_skips_sha1_only() {
        let rsa_key = generate(KeyKind::Rsa { bits: 2048 }, "agent-rsa").unwrap();
        let rsa_pub = rsa_key.public_key().clone();
        let (dir, sock, agent_task) = spawn_mock_agent(vec![(rsa_key, true)]).await;
        let prompter: Arc<dyn Prompter> = ScriptedPrompter::new(&[]);

        // 1. SHA-512 advertised
        let (port, _offered, verified) = spawn_server(
            None,
            Some(vec![
                Algorithm::Ed25519,
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                },
            ]),
            &[MethodKind::PublicKey],
            Some(rsa_pub.clone()),
            false,
        )
        .await;
        let mut handle = connect_raw(port).await;
        let mut auth = Authenticator::new(&mut handle, "alice", "127.0.0.1", &prompter);
        auth.agent_socket = Some(sock.clone());
        assert!(
            auth.run(&AuthMethod::Agent, Vec::new())
                .await
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            *verified.lock().unwrap(),
            vec![Algorithm::Rsa {
                hash: Some(HashAlg::Sha512)
            }]
        );

        // 2. SHA-256 only advertised
        let (port, _offered, verified) = spawn_server(
            None,
            Some(vec![
                Algorithm::Ed25519,
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                },
            ]),
            &[MethodKind::PublicKey],
            Some(rsa_pub.clone()),
            false,
        )
        .await;
        let mut handle = connect_raw(port).await;
        let mut auth = Authenticator::new(&mut handle, "alice", "127.0.0.1", &prompter);
        auth.agent_socket = Some(sock.clone());
        assert!(
            auth.run(&AuthMethod::Agent, Vec::new())
                .await
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            *verified.lock().unwrap(),
            vec![Algorithm::Rsa {
                hash: Some(HashAlg::Sha256)
            }]
        );

        // 3. Absent server-sig-algs (no ext-info-c/ext-info-s): defaults to SHA-512, not SHA-1
        let (port, _offered, verified) = spawn_server(
            Some(vec![russh::kex::CURVE25519]),
            Some(vec![
                Algorithm::Ed25519,
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                Algorithm::Rsa { hash: None },
            ]),
            &[MethodKind::PublicKey],
            Some(rsa_pub.clone()),
            false,
        )
        .await;
        let mut handle = connect_raw(port).await;
        let mut auth = Authenticator::new(&mut handle, "alice", "127.0.0.1", &prompter);
        auth.agent_socket = Some(sock.clone());
        assert!(
            auth.run(&AuthMethod::Agent, Vec::new())
                .await
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            *verified.lock().unwrap(),
            vec![Algorithm::Rsa {
                hash: Some(HashAlg::Sha512)
            }]
        );

        // 4. Explicit SHA-1-only server-sig-algs: skipped without offering ssh-rsa, falls back to password
        let (port, offered, verified) = spawn_server(
            None,
            Some(vec![Algorithm::Ed25519, Algorithm::Rsa { hash: None }]),
            &[MethodKind::PublicKey, MethodKind::Password],
            Some(rsa_pub),
            true,
        )
        .await;
        let pw_prompter: Arc<dyn Prompter> = ScriptedPrompter::new(&[Some("pw")]);
        let mut handle = connect_raw(port).await;
        let mut auth = Authenticator::new(&mut handle, "alice", "127.0.0.1", &pw_prompter);
        auth.agent_socket = Some(sock);
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            auth.run(
                &AuthMethod::Auto {
                    identities: Vec::new(),
                },
                Vec::new(),
            ),
        )
        .await
        .expect("timed out")
        .unwrap();
        assert!(outcome.is_ok());
        assert!(offered.lock().unwrap().is_empty());
        assert!(verified.lock().unwrap().is_empty());

        agent_task.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn agent_refusal_skips_identity_and_falls_back_to_password() {
        let refused_key = generate(KeyKind::Ed25519, "refused").unwrap();
        let refused_pub = refused_key.public_key().clone();
        let (dir, sock, agent_task) = spawn_mock_agent(vec![(refused_key, false)]).await;

        let (port, offered, verified) = spawn_server(
            None,
            None,
            &[MethodKind::PublicKey, MethodKind::Password],
            Some(refused_pub),
            true,
        )
        .await;
        let pw_prompter: Arc<dyn Prompter> = ScriptedPrompter::new(&[Some("pw")]);
        let mut handle = connect_raw(port).await;
        let mut auth = Authenticator::new(&mut handle, "alice", "127.0.0.1", &pw_prompter);
        auth.agent_socket = Some(sock);
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            auth.run(
                &AuthMethod::Auto {
                    identities: Vec::new(),
                },
                Vec::new(),
            ),
        )
        .await
        .expect("timed out after agent refusal")
        .unwrap();
        assert!(outcome.is_ok());
        assert_eq!(offered.lock().unwrap().len(), 1);
        assert!(verified.lock().unwrap().is_empty());

        agent_task.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn agent_refusal_does_not_suppress_corresponding_local_key() {
        let key = generate(KeyKind::Ed25519, "shared").unwrap();
        let pub_key = key.public_key().clone();
        let (dir, sock, agent_task) = spawn_mock_agent(vec![(key.clone(), false)]).await;
        let local_path = dir.join("id_ed25519");
        crate::keys::save_openssh(&key, &local_path).unwrap();
        let local_key = KeyFile::load(&local_path).unwrap();

        let (port, offered, verified) =
            spawn_server(None, None, &[MethodKind::PublicKey], Some(pub_key), false).await;
        let prompter: Arc<dyn Prompter> = ScriptedPrompter::new(&[]);
        let mut handle = connect_raw(port).await;
        let mut auth = Authenticator::new(&mut handle, "alice", "127.0.0.1", &prompter);
        auth.agent_socket = Some(sock);
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            auth.run(
                &AuthMethod::Auto {
                    identities: Vec::new(),
                },
                vec![local_key],
            ),
        )
        .await
        .expect("timed out")
        .unwrap();
        assert!(outcome.is_ok(), "{outcome:?}");
        // Offered once by agent (PK_OK -> AgentFailure), then offered again and signed by local key.
        assert_eq!(offered.lock().unwrap().len(), 2);
        assert_eq!(verified.lock().unwrap().len(), 1);

        agent_task.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn agent_server_rejection_still_deduplicates_local_key() {
        let rejected_key = generate(KeyKind::Ed25519, "rejected").unwrap();
        let allowed_key = generate(KeyKind::Ed25519, "allowed").unwrap();
        let (dir, sock, agent_task) = spawn_mock_agent(vec![(rejected_key.clone(), true)]).await;
        let local_path = dir.join("id_ed25519");
        crate::keys::save_openssh(&rejected_key, &local_path).unwrap();
        let local_key = KeyFile::load(&local_path).unwrap();

        let (port, offered, verified) = spawn_server(
            None,
            None,
            &[MethodKind::PublicKey],
            Some(allowed_key.public_key().clone()),
            false,
        )
        .await;
        let prompter: Arc<dyn Prompter> = ScriptedPrompter::new(&[]);
        let mut handle = connect_raw(port).await;
        let mut auth = Authenticator::new(&mut handle, "alice", "127.0.0.1", &prompter);
        auth.agent_socket = Some(sock);
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            auth.run(
                &AuthMethod::Auto {
                    identities: Vec::new(),
                },
                vec![local_key],
            ),
        )
        .await
        .expect("timed out")
        .unwrap();
        assert!(outcome.is_err());
        // Offered once by agent, rejected by server, NOT offered a second time from local file.
        assert_eq!(offered.lock().unwrap().len(), 1);
        assert!(verified.lock().unwrap().is_empty());

        agent_task.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
