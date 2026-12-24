use std::collections::HashSet;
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

/// Ports authorized for server-initiated `forwarded-tcpip` channels.
#[derive(Default)]
pub(crate) struct RemotePorts {
    active: HashSet<u16>,
    pending: HashSet<u16>,
}

impl RemotePorts {
    pub(crate) fn is_active(&self, port: u16) -> bool {
        self.active.contains(&port)
    }

    pub(crate) fn begin_pending(&mut self, port: u16) -> Result<()> {
        if self.active.contains(&port) || self.pending.contains(&port) {
            return Err(Error::Other(format!(
                "remote forward on port {port} is already registered"
            )));
        }
        self.pending.insert(port);
        Ok(())
    }

    pub(crate) fn finish_pending(&mut self, requested_port: u16, active_port: u16) -> Result<()> {
        if requested_port != 0 {
            self.pending.remove(&requested_port);
        }
        if self.active.contains(&active_port) || self.pending.contains(&active_port) {
            return Err(Error::Other(format!(
                "remote forward on port {active_port} is already registered"
            )));
        }
        self.active.insert(active_port);
        Ok(())
    }

    pub(crate) fn cancel_pending(&mut self, port: u16) {
        self.pending.remove(&port);
    }

    pub(crate) fn remove_active(&mut self, port: u16) {
        self.active.remove(&port);
    }
}

pub struct ClientHandler {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) verifier: Arc<dyn HostKeyVerifier>,
    pub(crate) events: mpsc::UnboundedSender<ServerEvent>,
    /// Why the host key was rejected, so `connect` can report it instead of
    /// russh's generic error.
    pub(crate) rejection: Arc<std::sync::Mutex<Option<Error>>>,
    /// Authorized remote-forward server ports, updated only after server
    /// confirmation.
    pub(crate) remote_ports: Arc<Mutex<RemotePorts>>,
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
        let authorized = self
            .remote_ports
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_active(port);
        if !authorized || self.events.is_closed() {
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
            let (mut rd, mut wr) = tokio::io::split(channel.into_stream());
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            });
            Ok(())
        }
    }

    struct RekeyTestHandler {
        inner: ClientHandler,
        kex_count: Arc<std::sync::atomic::AtomicUsize>,
        kex_notify: Arc<tokio::sync::Notify>,
        unknown_key_disconnect: Arc<AtomicBool>,
        disc_notify: Arc<tokio::sync::Notify>,
    }

    impl russh::client::Handler for RekeyTestHandler {
        type Error = russh::Error;

        fn check_server_key(
            &mut self,
            server_public_key: &PublicKeyOrCertificate,
        ) -> impl Future<Output = std::result::Result<bool, Self::Error>> + Send {
            self.inner.check_server_key(server_public_key)
        }

        fn check_server_key_rekey(
            &mut self,
            server_key: russh::client::RekeyServerKey<'_>,
        ) -> impl Future<Output = std::result::Result<bool, Self::Error>> + Send {
            self.inner.check_server_key_rekey(server_key)
        }

        fn server_channel_open_forwarded_tcpip(
            &mut self,
            channel: Channel<Msg>,
            connected_address: &str,
            connected_port: u32,
            originator_address: &str,
            originator_port: u32,
            reply: russh::client::ChannelOpenHandle,
            session: &mut russh::client::Session,
        ) -> impl Future<Output = std::result::Result<(), Self::Error>> + Send {
            self.inner.server_channel_open_forwarded_tcpip(
                channel,
                connected_address,
                connected_port,
                originator_address,
                originator_port,
                reply,
                session,
            )
        }

        async fn kex_done(
            &mut self,
            _shared_secret: Option<&[u8]>,
            _names: &russh::Names,
            _session: &mut russh::client::Session,
        ) -> std::result::Result<(), Self::Error> {
            self.kex_count.fetch_add(1, Ordering::SeqCst);
            self.kex_notify.notify_waiters();
            Ok(())
        }

        async fn disconnected(
            &mut self,
            reason: russh::client::DisconnectReason<Self::Error>,
        ) -> std::result::Result<(), Self::Error> {
            if matches!(
                reason,
                russh::client::DisconnectReason::Error(russh::Error::UnknownKey)
            ) {
                self.unknown_key_disconnect.store(true, Ordering::SeqCst);
            }
            self.disc_notify.notify_waiters();
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn client_handler_allows_normal_rekey_with_unchanged_host_key() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
        let kex_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let kex_notify = Arc::new(tokio::sync::Notify::new());
        let handler = RekeyTestHandler {
            inner: ClientHandler {
                host: "127.0.0.1".into(),
                port,
                verifier: Arc::new(AcceptAll),
                events: tx,
                rejection: Arc::new(Mutex::new(None)),
                remote_ports: Arc::new(Mutex::new(RemotePorts::default())),
            },
            kex_count: kex_count.clone(),
            kex_notify: kex_notify.clone(),
            unknown_key_disconnect: Arc::new(AtomicBool::new(false)),
            disc_notify: Arc::new(tokio::sync::Notify::new()),
        };
        let mut handle = russh::client::connect(Arc::new(cli_cfg), ("127.0.0.1", port), handler)
            .await
            .unwrap();
        assert_eq!(kex_count.load(Ordering::SeqCst), 1);
        assert!(matches!(
            handle.authenticate_none("alice").await.unwrap(),
            russh::client::AuthResult::Success
        ));

        let ch = handle.channel_open_session().await.unwrap();
        let mut stream = ch.into_stream();
        let payload = vec![0xABu8; 8192];
        stream.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);

        // Wait until the second key exchange actually completes.
        wait_notified(
            &kex_notify,
            std::time::Duration::from_secs(10),
            "rekey did not complete",
            || kex_count.load(Ordering::SeqCst) >= 2,
        )
        .await;

        // Verify post-rekey communication works on the session.
        stream.write_all(b"post-rekey").await.unwrap();
        let mut post_buf = [0u8; 10];
        stream.read_exact(&mut post_buf).await.unwrap();
        assert_eq!(&post_buf, b"post-rekey");

        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
    }

    async fn read_clear_packet(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;

        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.unwrap();
        let packet_len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; packet_len];
        stream.read_exact(&mut body).await.unwrap();
        let pad_len = body[0] as usize;
        body[1..packet_len - pad_len].to_vec()
    }

    async fn write_clear_packet(stream: &mut tokio::net::TcpStream, payload: &[u8]) {
        use tokio::io::AsyncWriteExt;

        let block_size = 8;
        let mut pad_len = block_size - ((5 + payload.len()) % block_size);
        if pad_len < 4 {
            pad_len += block_size;
        }
        let packet_len = 1 + payload.len() + pad_len;
        let mut out = Vec::with_capacity(4 + packet_len);
        out.extend_from_slice(&(packet_len as u32).to_be_bytes());
        out.push(pad_len as u8);
        out.extend_from_slice(payload);
        out.resize(4 + packet_len, 0);
        stream.write_all(&out).await.unwrap();
    }

    fn build_test_kexinit() -> Vec<u8> {
        use russh::keys::ssh_encoding::Encode;

        let mut buf = vec![20u8]; // SSH_MSG_KEXINIT
        buf.extend_from_slice(&[0x11u8; 16]);
        "diffie-hellman-group14-sha256".encode(&mut buf).unwrap();
        "ssh-ed25519".encode(&mut buf).unwrap();
        for _ in 0..6 {
            "none".encode(&mut buf).unwrap();
        }
        "".encode(&mut buf).unwrap();
        "".encode(&mut buf).unwrap();
        buf.push(0); // first_kex_packet_follows = false
        0u32.encode(&mut buf).unwrap();
        buf
    }

    async fn run_server_dh_exchange(
        stream: &mut tokio::net::TcpStream,
        client_id: &[u8],
        server_id: &[u8],
        client_kexinit: &[u8],
        server_kexinit: &[u8],
        host_key: &PrivateKey,
    ) {
        use russh::keys::signature::Signer as _;
        use russh::keys::ssh_encoding::{Decode, Encode};
        use russh::keys::ssh_key::sha2::{Digest, Sha256};

        let kex_init = read_clear_packet(stream).await;
        assert_eq!(kex_init.first(), Some(&30)); // SSH_MSG_KEX_ECDH_INIT
        let mut dec = russh::keys::ssh_encoding::Decoder::new(&kex_init[1..]).unwrap();
        let client_e = Vec::<u8>::decode(&mut dec).unwrap();

        // Pick y = 1 so f = g^1 mod p = 2 and shared secret K = e^1 mod p = e.
        let server_f = vec![2u8];
        let pub_bytes = host_key.public_key().to_bytes().unwrap();

        let mut hash_input = Vec::new();
        client_id.encode(&mut hash_input).unwrap();
        server_id.encode(&mut hash_input).unwrap();
        client_kexinit.encode(&mut hash_input).unwrap();
        server_kexinit.encode(&mut hash_input).unwrap();
        pub_bytes.encode(&mut hash_input).unwrap();
        client_e.encode(&mut hash_input).unwrap();
        server_f.encode(&mut hash_input).unwrap();
        client_e.encode(&mut hash_input).unwrap();
        let exchange_hash = Sha256::digest(&hash_input);

        let sig = host_key.key_data().try_sign(&exchange_hash).unwrap();
        let sig_bytes = sig.encode_vec().unwrap();

        let mut reply = vec![31u8]; // SSH_MSG_KEX_ECDH_REPLY
        pub_bytes.encode(&mut reply).unwrap();
        server_f.encode(&mut reply).unwrap();
        sig_bytes.encode(&mut reply).unwrap();
        write_clear_packet(stream, &reply).await;
        write_clear_packet(stream, &[21u8]).await; // SSH_MSG_NEWKEYS
    }

    struct KnownHostsTestVerifier {
        path: PathBuf,
        prompter: Arc<dyn Prompter>,
    }

    impl HostKeyVerifier for KnownHostsTestVerifier {
        fn verify(&self, host: &str, port: u16, key: &PublicKeyOrCertificate) -> Result<bool> {
            verify_known_hosts_at(&self.path, self.prompter.as_ref(), host, port, key)
        }
    }

    struct CountingTofuPrompter {
        calls: AtomicU64,
    }

    impl Prompter for CountingTofuPrompter {
        fn secret(&self, _: &str) -> Option<String> {
            None
        }
        fn confirm_host_key(&self, _: &str, _: u16, _: &str) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            true
        }
        fn keyboard_interactive(&self, _: &str, _: &str, _: &[KiPrompt]) -> Option<Vec<String>> {
            None
        }
    }

    async fn wait_notified(
        notify: &tokio::sync::Notify,
        timeout: std::time::Duration,
        msg: &str,
        mut done: impl FnMut() -> bool,
    ) {
        tokio::time::timeout(timeout, async {
            loop {
                let n = notify.notified();
                tokio::pin!(n);
                n.as_mut().enable();
                if done() {
                    break;
                }
                n.await;
            }
        })
        .await
        .expect(msg);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn client_handler_rejects_changed_host_key_on_rekey_without_tofu_prompt() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (dir, kh) = temp_kh_path("rekey-changed");
        let host_key_1 = generate(KeyKind::Ed25519, "").unwrap();
        let host_key_2 = generate(KeyKind::Ed25519, "").unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let server_id = b"SSH-2.0-MaelstromRekeyTest";
            stream
                .write_all(b"SSH-2.0-MaelstromRekeyTest\r\n")
                .await
                .unwrap();

            // Read the identification line byte-by-byte so any following KEXINIT
            // bytes that arrived in the same TCP segment remain in `stream`.
            let mut client_id = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                stream.read_exact(&mut byte).await.unwrap();
                if byte[0] == b'\n' {
                    break;
                }
                client_id.push(byte[0]);
            }
            while client_id.last() == Some(&b'\r') {
                client_id.pop();
            }

            let client_kex1 = read_clear_packet(&mut stream).await;
            let server_kex1 = build_test_kexinit();
            write_clear_packet(&mut stream, &server_kex1).await;
            run_server_dh_exchange(
                &mut stream,
                &client_id,
                server_id,
                &client_kex1,
                &server_kex1,
                &host_key_1,
            )
            .await;
            let newkeys1 = read_clear_packet(&mut stream).await;
            assert_eq!(newkeys1, vec![21u8]);

            // Service request ("ssh-userauth") -> accept (6)
            let svc_req = read_clear_packet(&mut stream).await;
            assert_eq!(svc_req.first(), Some(&5));
            let mut svc_acc = vec![6u8];
            russh::keys::ssh_encoding::Encode::encode(&"ssh-userauth", &mut svc_acc).unwrap();
            write_clear_packet(&mut stream, &svc_acc).await;

            // Userauth request ("none") -> success (52)
            let auth_req = read_clear_packet(&mut stream).await;
            assert_eq!(auth_req.first(), Some(&50));
            write_clear_packet(&mut stream, &[52u8]).await;

            // Initiate rekey presenting a DIFFERENT host key (host_key_2).
            let server_kex2 = build_test_kexinit();
            write_clear_packet(&mut stream, &server_kex2).await;
            let client_kex2 = read_clear_packet(&mut stream).await;
            assert_eq!(client_kex2.first(), Some(&20));
            run_server_dh_exchange(
                &mut stream,
                &client_id,
                server_id,
                &client_kex2,
                &server_kex2,
                &host_key_2,
            )
            .await;
        });

        let mut cli_cfg = russh::client::Config::default();
        cli_cfg.preferred.kex = std::borrow::Cow::Borrowed(&[russh::kex::DH_G14_SHA256]);
        cli_cfg.preferred.key = std::borrow::Cow::Borrowed(&[russh::keys::Algorithm::Ed25519]);
        cli_cfg.preferred.cipher = std::borrow::Cow::Borrowed(&[russh::cipher::NONE]);
        cli_cfg.preferred.mac = std::borrow::Cow::Borrowed(&[russh::mac::NONE]);

        let prompter = Arc::new(CountingTofuPrompter {
            calls: AtomicU64::new(0),
        });
        let (tx, _rx) = mpsc::unbounded_channel();
        let kex_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let kex_notify = Arc::new(tokio::sync::Notify::new());
        let unknown_key_disconnect = Arc::new(AtomicBool::new(false));
        let disc_notify = Arc::new(tokio::sync::Notify::new());
        let handler = RekeyTestHandler {
            inner: ClientHandler {
                host: "127.0.0.1".into(),
                port,
                verifier: Arc::new(KnownHostsTestVerifier {
                    path: kh,
                    prompter: prompter.clone(),
                }),
                events: tx,
                rejection: Arc::new(Mutex::new(None)),
                remote_ports: Arc::new(Mutex::new(RemotePorts::default())),
            },
            kex_count: kex_count.clone(),
            kex_notify,
            unknown_key_disconnect: unknown_key_disconnect.clone(),
            disc_notify: disc_notify.clone(),
        };

        let timeout = std::time::Duration::from_secs(10);
        let mut handle = tokio::time::timeout(
            timeout,
            russh::client::connect(Arc::new(cli_cfg), ("127.0.0.1", port), handler),
        )
        .await
        .expect("client connect timed out")
        .unwrap();
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 1);
        assert_eq!(kex_count.load(Ordering::SeqCst), 1);
        assert!(matches!(
            tokio::time::timeout(timeout, handle.authenticate_none("alice"))
                .await
                .expect("authenticate_none timed out")
                .unwrap(),
            russh::client::AuthResult::Success
        ));

        wait_notified(
            &disc_notify,
            timeout,
            "client did not disconnect with UnknownKey on changed rekey host key",
            || unknown_key_disconnect.load(Ordering::SeqCst),
        )
        .await;

        // Rekey must have been rejected before kex_done and without another TOFU prompt.
        assert_eq!(kex_count.load(Ordering::SeqCst), 1);
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 1);

        tokio::time::timeout(timeout, server_task)
            .await
            .expect("rekey server task timed out")
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
