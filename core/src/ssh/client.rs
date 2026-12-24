use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Arc, Mutex};

use russh::Channel;
use russh::client::Msg;
use russh::keys::known_hosts::{
    check_known_hosts_path, known_host_keys_path, learn_known_hosts_path,
};
use russh::keys::{HashAlg, PublicKeyOrCertificate};

use tokio::sync::mpsc;

use crate::error::{Error, Result};
use crate::prompt::Prompter;

use super::known_hosts::default_known_hosts_path;
use super::session::host_label;

/// Pluggable host key verification, checked once per connection before any
/// authentication happens.
pub trait HostKeyVerifier: Send + Sync {
    /// Returns `Ok(true)` to proceed with the connection, `Ok(false)` to
    /// abort. Returning `Err` (e.g. on a changed/mismatched key) always
    /// aborts and should be surfaced to the user as a security warning.
    fn verify(&self, host: &str, port: u16, key: &PublicKeyOrCertificate) -> Result<bool>;
}

/// Insecure: accepts any host key unconditionally. Only intended for
/// integration tests against a throwaway local sshd — never wire this up as
/// a default in the CLI/GUI/web front-ends.
pub struct AcceptAll;

impl HostKeyVerifier for AcceptAll {
    fn verify(&self, _host: &str, _port: u16, _key: &PublicKeyOrCertificate) -> Result<bool> {
        Ok(true)
    }
}

/// Trust-on-first-use verifier backed by the standard OpenSSH `known_hosts`
/// file. Unknown keys are confirmed through the prompter and then saved; a
/// *changed* key (potential MITM) is always rejected without asking.
pub struct KnownHosts {
    pub prompter: Arc<dyn Prompter>,
}

impl HostKeyVerifier for KnownHosts {
    fn verify(&self, host: &str, port: u16, key: &PublicKeyOrCertificate) -> Result<bool> {
        let path = default_known_hosts_path().map_err(|e| Error::HostKeyVerification {
            host: host_label(host, port),
            reason: e.to_string(),
        })?;
        verify_known_hosts_at(&path, self.prompter.as_ref(), host, port, key)
    }
}

pub(crate) fn verify_known_hosts_at(
    path: &Path,
    prompter: &dyn Prompter,
    host: &str,
    port: u16,
    key: &PublicKeyOrCertificate,
) -> Result<bool> {
    let PublicKeyOrCertificate::PublicKey { key: pubkey, .. } = key else {
        return Err(Error::HostKeyVerification {
            host: host_label(host, port),
            reason: "the server presented a host certificate, which is not supported".into(),
        });
    };

    match std::fs::File::open(path) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::HostKeyVerification {
                host: host_label(host, port),
                reason: format!("cannot read known_hosts ({}): {e}", path.display()),
            });
        }
    }

    let key_changed_err = |line: usize| Error::HostKeyVerification {
        host: host_label(host, port),
        reason: format!(
            "the host key has CHANGED since it was saved in known_hosts (line {line}).\n\
             Someone could be intercepting the connection, or the server was reinstalled.\n\
             If you trust the new key, remove the old one with:\n\
             maelstromssh known-hosts remove '{}'",
            host_label(host, port)
        ),
    };

    match check_known_hosts_path(host, port, pubkey, path) {
        Ok(true) => Ok(true),
        Ok(false) => {
            let existing =
                known_host_keys_path(host, port, path).map_err(|e| Error::HostKeyVerification {
                    host: host_label(host, port),
                    reason: e.to_string(),
                })?;
            if let Some((line, _)) = existing.first() {
                return Err(key_changed_err(*line));
            }
            let fingerprint = pubkey.fingerprint(HashAlg::Sha256).to_string();
            if prompter.confirm_host_key(host, port, &fingerprint) {
                learn_known_hosts_path(host, port, pubkey, path)
                    .map_err(|e| Error::Other(format!("saving known_hosts entry: {e}")))?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
        Err(russh::keys::Error::KeyChanged { line }) => Err(key_changed_err(line)),
        Err(e) => Err(Error::HostKeyVerification {
            host: host_label(host, port),
            reason: e.to_string(),
        }),
    }
}

/// Messages pushed from server-initiated channels (e.g. remote forwarding)
/// up to session consumers. Extended in the tunnel module.
pub enum ServerEvent {
    ForwardedTcpIp {
        channel: Channel<Msg>,
        originator_addr: String,
        originator_port: u32,
        /// The server-side port the connection came *to* (identifies which
        /// remote forward was hit).
        forwarded_port: u32,
    },
}

pub struct ClientHandler {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) verifier: Arc<dyn HostKeyVerifier>,
    pub(crate) events: mpsc::UnboundedSender<ServerEvent>,
    /// Why the host key was rejected, so `connect` can report it instead of
    /// russh's generic error.
    pub(crate) rejection: Arc<std::sync::Mutex<Option<Error>>>,
    /// Registered remote forwards (`server_port -> (dest_host, dest_port)`).
    pub(crate) remote_forwards: Arc<Mutex<HashMap<u16, (String, u16)>>>,
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // Verification may block on a user prompt, so keep it off the
        // async executor.
        let outcome = tokio::task::block_in_place(|| {
            self.verifier
                .verify(&self.host, self.port, server_public_key)
        });
        match outcome {
            Ok(ok) => Ok(ok),
            Err(e) => {
                tracing::debug!("host key check failed: {e}");
                *self.rejection.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
                Ok(false)
            }
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let Ok(port) = u16::try_from(connected_port) else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let registered = self
            .remote_forwards
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&port);
        if !registered || self.events.is_closed() {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        reply.accept().await;
        let _ = self.events.send(ServerEvent::ForwardedTcpIp {
            channel,
            originator_addr: originator_address.to_string(),
            originator_port,
            forwarded_port: connected_port,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use russh::keys::PublicKeyOrCertificate;
    use russh::keys::ssh_key::{Certificate, PrivateKey, PublicKey};

    use super::*;
    use crate::keys::{KeyKind, generate};
    use crate::prompt::KiPrompt;

    struct MockPrompter {
        accept: bool,
        called: AtomicBool,
    }

    impl MockPrompter {
        fn new(accept: bool) -> Self {
            Self {
                accept,
                called: AtomicBool::new(false),
            }
        }

        fn was_called(&self) -> bool {
            self.called.load(Ordering::SeqCst)
        }
    }

    impl Prompter for MockPrompter {
        fn secret(&self, _: &str) -> Option<String> {
            None
        }

        fn confirm_host_key(&self, _: &str, _: u16, _: &str) -> bool {
            self.called.store(true, Ordering::SeqCst);
            self.accept
        }

        fn keyboard_interactive(&self, _: &str, _: &str, _: &[KiPrompt]) -> Option<Vec<String>> {
            None
        }
    }

    fn temp_kh_path(tag: &str) -> (PathBuf, PathBuf) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "maelstromssh-client-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known_hosts");
        (dir, path)
    }

    fn as_host_key(key: &PrivateKey) -> PublicKeyOrCertificate {
        PublicKeyOrCertificate::from(key.public_key().clone())
    }

    #[test]
    fn known_hosts_tofu_same_changed_diff_algo_and_port() {
        let (dir, kh) = temp_kh_path("matrix");
        let k_ed = generate(KeyKind::Ed25519, "").unwrap();
        let k_ed_other = generate(KeyKind::Ed25519, "").unwrap();
        let k_rsa = generate(KeyKind::Rsa { bits: 2048 }, "").unwrap();

        // 1. Genuinely new host -> TOFU prompts and learns.
        let p = MockPrompter::new(true);
        assert!(verify_known_hosts_at(&kh, &p, "example.com", 22, &as_host_key(&k_ed)).unwrap());
        assert!(p.was_called());

        // 2. Same key -> Ok(true) without prompting.
        let p2 = MockPrompter::new(false);
        assert!(verify_known_hosts_at(&kh, &p2, "example.com", 22, &as_host_key(&k_ed)).unwrap());
        assert!(!p2.was_called());

        // 3. Changed key (same algorithm) -> Err(HostKeyVerification) with CHANGED.
        let p3 = MockPrompter::new(true);
        let err = verify_known_hosts_at(&kh, &p3, "example.com", 22, &as_host_key(&k_ed_other))
            .unwrap_err();
        assert!(!p3.was_called());
        assert!(
            matches!(err, Error::HostKeyVerification { ref reason, .. } if reason.contains("CHANGED")),
            "{err}"
        );

        // 4. Different algorithm for already-known host -> Err(HostKeyVerification), NOT TOFU!
        let p4 = MockPrompter::new(true);
        let err =
            verify_known_hosts_at(&kh, &p4, "example.com", 22, &as_host_key(&k_rsa)).unwrap_err();
        assert!(!p4.was_called());
        assert!(
            matches!(err, Error::HostKeyVerification { ref reason, .. } if reason.contains("CHANGED")),
            "{err}"
        );

        // 5. Non-standard port is distinct from port 22.
        let p5 = MockPrompter::new(true);
        assert!(
            verify_known_hosts_at(&kh, &p5, "example.com", 2222, &as_host_key(&k_rsa)).unwrap()
        );
        assert!(p5.was_called());
        let p6 = MockPrompter::new(false);
        assert!(
            verify_known_hosts_at(&kh, &p6, "example.com", 2222, &as_host_key(&k_rsa)).unwrap()
        );
        assert!(!p6.was_called());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn known_hosts_hashed_host_standalone() {
        let (dir, kh) = temp_kh_path("hashed");
        let pub_ed = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF",
        )
        .unwrap();
        // |1| hash for "example.com"
        std::fs::write(
            &kh,
            format!(
                "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= {}\n",
                pub_ed.to_openssh().unwrap()
            ),
        )
        .unwrap();

        let p = MockPrompter::new(false);
        assert!(
            verify_known_hosts_at(
                &kh,
                &p,
                "example.com",
                22,
                &PublicKeyOrCertificate::from(pub_ed),
            )
            .unwrap()
        );
        assert!(!p.was_called());

        let other_rsa = generate(KeyKind::Rsa { bits: 2048 }, "").unwrap();
        let err = verify_known_hosts_at(&kh, &p, "example.com", 22, &as_host_key(&other_rsa))
            .unwrap_err();
        assert!(
            matches!(err, Error::HostKeyVerification { ref reason, .. } if reason.contains("CHANGED")),
            "{err}"
        );
        assert!(!p.was_called());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn known_hosts_rejects_certificates_and_unreadable_file() {
        let (dir, kh) = temp_kh_path("errors");
        let ca = generate(KeyKind::Ed25519, "").unwrap();
        let subject = generate(KeyKind::Ed25519, "").unwrap();
        let mut builder = russh::keys::ssh_key::certificate::Builder::new_with_random_nonce(
            &mut russh::keys::ssh_key::rand_core::UnwrapErr(
                russh::keys::ssh_key::getrandom::SysRng,
            ),
            subject.public_key().clone(),
            1,
            u64::MAX,
        )
        .unwrap();
        builder
            .cert_type(russh::keys::ssh_key::certificate::CertType::Host)
            .unwrap();
        builder.valid_principal("example.com").unwrap();
        let cert: Certificate = builder.sign(&ca).unwrap();
        let p = MockPrompter::new(true);
        let err = verify_known_hosts_at(
            &kh,
            &p,
            "example.com",
            22,
            &PublicKeyOrCertificate::Certificate(cert),
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::HostKeyVerification { ref reason, .. } if reason.contains("certificate")),
            "{err}"
        );
        assert!(!p.was_called());

        // Passing a directory as known_hosts triggers a non-NotFound open error (EISDIR).
        let err =
            verify_known_hosts_at(&dir, &p, "example.com", 22, &as_host_key(&subject)).unwrap_err();
        assert!(matches!(err, Error::HostKeyVerification { .. }), "{err}");
        assert!(!p.was_called());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&kh, "example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n").unwrap();
            std::fs::set_permissions(&kh, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::File::open(&kh).is_err() {
                let err = verify_known_hosts_at(&kh, &p, "example.com", 22, &as_host_key(&subject))
                    .unwrap_err();
                assert!(matches!(err, Error::HostKeyVerification { .. }), "{err}");
                assert!(!p.was_called());
            }
            let _ = std::fs::set_permissions(&kh, std::fs::Permissions::from_mode(0o600));
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    struct RekeyTestServer;
    impl russh::server::Handler for RekeyTestServer {
        type Error = russh::Error;

        async fn auth_none(
            &mut self,
            _user: &str,
        ) -> std::result::Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> std::result::Result<(), Self::Error> {
            reply.accept().await;
            let mut stream = channel.into_stream();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
            });
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn client_handler_allows_normal_rekey_with_unchanged_host_key() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut srv_cfg = russh::server::Config::default();
        srv_cfg.keys = vec![generate(KeyKind::Ed25519, "").unwrap()];
        srv_cfg.methods = russh::MethodSet::from(&[russh::MethodKind::None][..]);
        let srv_cfg = Arc::new(srv_cfg);
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            if let Ok(session) = russh::server::run_stream(srv_cfg, socket, RekeyTestServer).await {
                let _ = session.await;
            }
        });

        let mut cli_cfg = russh::client::Config::default();
        cli_cfg.limits.rekey_write_limit = 2048;
        let (tx, _rx) = mpsc::unbounded_channel();
        let handler = ClientHandler {
            host: "127.0.0.1".into(),
            port,
            verifier: Arc::new(AcceptAll),
            events: tx,
            rejection: Arc::new(Mutex::new(None)),
            remote_forwards: Arc::new(Mutex::new(HashMap::new())),
        };
        let mut handle = russh::client::connect(Arc::new(cli_cfg), ("127.0.0.1", port), handler)
            .await
            .unwrap();
        assert!(matches!(
            handle.authenticate_none("alice").await.unwrap(),
            russh::client::AuthResult::Success
        ));
        let ch = handle.channel_open_session().await.unwrap();
        let payload = vec![0xABu8; 8192];
        ch.data(&payload[..]).await.unwrap();
        ch.eof().await.unwrap();
        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
    }
}
