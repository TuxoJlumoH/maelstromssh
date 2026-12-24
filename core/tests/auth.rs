//! Authentication flows against an in-process russh server.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use maelstromssh_core::Error;
use maelstromssh_core::config::AuthMethod;
use maelstromssh_core::keys::{KeyKind, generate, save_openssh};
use maelstromssh_core::prompt::{KiPrompt, Prompter};
use maelstromssh_core::ssh::{AcceptAll, HostKeyVerifier, Session};
use russh::MethodKind;
use russh::keys::ssh_key::{Algorithm, EcdsaCurve, PrivateKey};
use russh::keys::{HashAlg, PublicKey, PublicKeyOrCertificate};
use russh::server::{self, Auth, PublicKeyOffer, Response, VerifiedPublicKey};
use tokio::net::TcpListener;

const PASSWORD: &str = "hunter2";
const OTP: &str = "123456";

/// Password, then OTP: the shape of a typical 2FA keyboard-interactive login.
/// Also accepts one public key, when configured.
#[derive(Default)]
struct TwoFactorServer {
    password_ok: bool,
    authorized: Option<PublicKey>,
    partial_after_key: Option<Vec<MethodKind>>,
    partial_after_ki: bool,
    offered_algs: Arc<Mutex<Vec<Algorithm>>>,
    verified_algs: Arc<Mutex<Vec<Algorithm>>>,
}

impl TwoFactorServer {
    fn check_key(&self, key: &PublicKey, verified: bool) -> Auth {
        match &self.authorized {
            Some(k) if k.key_data() == key.key_data() => {
                if verified && let Some(next) = &self.partial_after_key {
                    return Auth::Reject {
                        proceed_with_methods: Some(russh::MethodSet::from(&next[..])),
                        partial_success: true,
                    };
                }
                Auth::Accept
            }
            _ => Auth::reject(),
        }
    }
}

impl server::Handler for TwoFactorServer {
    type Error = russh::Error;

    // Like sshd, only acknowledge (PK_OK) keys that are authorized.
    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.offered_algs
            .lock()
            .unwrap()
            .push(offer.algorithm.clone());
        Ok(self.check_key(offer.public_key, false))
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.verified_algs
            .lock()
            .unwrap()
            .push(key.algorithm.clone());
        Ok(self.check_key(key.public_key, true))
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let answer = response.and_then(|mut r| r.next());
        let partial = |prompt: &'static str, echo: bool| Auth::Partial {
            name: Cow::Borrowed("2FA"),
            instructions: Cow::Borrowed(""),
            prompts: Cow::Owned(vec![(Cow::Borrowed(prompt), echo)]),
        };
        Ok(match (self.password_ok, answer) {
            (false, None) => partial("Password: ", false),
            (false, Some(a)) if &a[..] == PASSWORD.as_bytes() => {
                self.password_ok = true;
                partial("Verification code: ", true)
            }
            (true, Some(a)) if &a[..] == OTP.as_bytes() => {
                if self.partial_after_ki {
                    Auth::Reject {
                        proceed_with_methods: Some(russh::MethodSet::from(
                            &[MethodKind::Password][..],
                        )),
                        partial_success: true,
                    }
                } else {
                    Auth::Accept
                }
            }
            _ => Auth::reject(),
        })
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let addr = format!("{host_to_connect}:{port_to_connect}");
        let Ok(mut tcp) = tokio::net::TcpStream::connect(&addr).await else {
            return Ok(());
        };
        reply.accept().await;
        let mut ch_stream = channel.into_stream();
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut ch_stream, &mut tcp).await;
        });
        Ok(())
    }
}

/// Starts a one-connection server and returns its port.
async fn serve_once() -> u16 {
    serve(
        &[MethodKind::Password, MethodKind::KeyboardInteractive],
        None,
    )
    .await
}

async fn serve(offered: &[MethodKind], authorized: Option<PublicKey>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let methods = russh::MethodSet::from(offered);
    let mut config = server::Config::default();
    config.keys = vec![generate(KeyKind::Ed25519, "").unwrap()];
    config.methods = methods;
    config.auth_rejection_time = std::time::Duration::ZERO;
    config.auth_rejection_time_initial = Some(std::time::Duration::ZERO);
    let config = Arc::new(config);
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let handler = TwoFactorServer {
            authorized,
            ..Default::default()
        };
        if let Ok(session) = server::run_stream(config, socket, handler).await {
            let _ = session.await;
        }
    });
    port
}

/// Answers prompts from a script and records what it was asked.
#[derive(Default)]
struct Scripted {
    answers: Mutex<VecDeque<Option<String>>>,
    asked: Mutex<Vec<(String, bool)>>,
}

impl Scripted {
    fn new(answers: &[Option<&str>]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.iter().map(|a| a.map(String::from)).collect()),
            asked: Mutex::default(),
        })
    }

    fn next(&self) -> Option<String> {
        self.answers.lock().unwrap().pop_front().flatten()
    }

    fn asked(&self) -> Vec<(String, bool)> {
        self.asked.lock().unwrap().clone()
    }
}

impl Prompter for Scripted {
    fn secret(&self, prompt: &str) -> Option<String> {
        self.asked.lock().unwrap().push((prompt.to_string(), false));
        self.next()
    }

    fn confirm_host_key(&self, _: &str, _: u16, _: &str) -> bool {
        unreachable!("tests use AcceptAll")
    }

    fn keyboard_interactive(&self, _: &str, _: &str, prompts: &[KiPrompt]) -> Option<Vec<String>> {
        let mut asked = self.asked.lock().unwrap();
        prompts
            .iter()
            .map(|p| {
                asked.push((p.text.clone(), p.echo));
                self.next()
            })
            .collect()
    }
}

async fn connect(auth: AuthMethod, prompter: Arc<Scripted>) -> maelstromssh_core::Result<Session> {
    let port = serve_once().await;
    Session::connect(
        "127.0.0.1",
        port,
        "alice",
        &auth,
        prompter,
        Arc::new(AcceptAll),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn keyboard_interactive_two_rounds() {
    let p = Scripted::new(&[Some(PASSWORD), Some(OTP)]);
    connect(AuthMethod::KeyboardInteractive, p.clone())
        .await
        .unwrap();
    assert_eq!(
        p.asked(),
        vec![
            ("Password: ".to_string(), false),
            ("Verification code: ".to_string(), true)
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn keyboard_interactive_wrong_code_fails() {
    let p = Scripted::new(&[Some(PASSWORD), Some("000000")]);
    let err = connect(AuthMethod::KeyboardInteractive, p)
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::AuthFailed { .. }), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn password_retries_after_typo() {
    let p = Scripted::new(&[Some("typo"), Some(PASSWORD)]);
    connect(AuthMethod::Password, p.clone()).await.unwrap();
    assert_eq!(p.asked().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn password_gives_up_after_three_attempts() {
    let p = Scripted::new(&[Some("a"), Some("b"), Some("c"), Some(PASSWORD)]);
    let err = connect(AuthMethod::Password, p.clone())
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::AuthFailed { .. }), "{err}");
    assert_eq!(p.asked().len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_a_prompt_aborts() {
    let p = Scripted::new(&[None]);
    let err = connect(AuthMethod::Password, p).await.err().unwrap();
    assert!(matches!(err, Error::Cancelled), "{err}");
}

/// Writes a fresh key to a temp file; returns its path and public key.
fn key_file(name: &str, passphrase: Option<&str>) -> (std::path::PathBuf, PublicKey) {
    let dir = std::env::temp_dir().join(format!("maelstromssh-auth-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    let key = generate(KeyKind::Ed25519, "").unwrap();
    let public = key.public_key().clone();
    let key = match passphrase {
        Some(p) => key
            .encrypt(
                &mut russh::keys::ssh_key::rand_core::UnwrapErr(
                    russh::keys::ssh_key::getrandom::SysRng,
                ),
                p,
            )
            .unwrap(),
        None => key,
    };
    save_openssh(&key, &path).unwrap();
    (path, public)
}

fn auto(identities: &[&std::path::Path]) -> AuthMethod {
    AuthMethod::Auto {
        identities: identities.iter().map(|p| p.display().to_string()).collect(),
    }
}

async fn connect_to(
    port: u16,
    auth: AuthMethod,
    prompter: Arc<Scripted>,
) -> maelstromssh_core::Result<Session> {
    Session::connect(
        "127.0.0.1",
        port,
        "alice",
        &auth,
        prompter,
        Arc::new(AcceptAll),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_uses_key_without_prompting() {
    let (path, public) = key_file("plain", None);
    let port = serve(&[MethodKind::PublicKey, MethodKind::Password], Some(public)).await;
    let p = Scripted::new(&[]);
    connect_to(port, auto(&[&path]), p.clone()).await.unwrap();
    assert!(p.asked().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_asks_passphrase_only_for_accepted_key() {
    let (rejected, _) = key_file("other_enc", Some("nope"));
    let (accepted, public) = key_file("enc", Some("pw"));
    let port = serve(&[MethodKind::PublicKey], Some(public)).await;
    let p = Scripted::new(&[Some("typo"), Some("pw")]);
    connect_to(port, auto(&[&rejected, &accepted]), p.clone())
        .await
        .unwrap();
    let asked: Vec<String> = p.asked().into_iter().map(|(q, _)| q).collect();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(
        asked
            .iter()
            .all(|q| q.contains("enc") && !q.contains("other")),
        "{asked:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_falls_back_to_password() {
    let (path, _) = key_file("unauthorized", None);
    let port = serve(&[MethodKind::PublicKey, MethodKind::Password], None).await;
    let p = Scripted::new(&[Some(PASSWORD)]);
    connect_to(port, auto(&[&path]), p.clone()).await.unwrap();
    assert_eq!(p.asked().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_prefers_keyboard_interactive_when_offered() {
    let p = Scripted::new(&[Some(PASSWORD), Some(OTP)]);
    let port = serve_once().await;
    connect_to(port, auto(&[]), p.clone()).await.unwrap();
    assert_eq!(p.asked()[1].0, "Verification code: ");
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_failure_lists_what_was_tried() {
    let (path, _) = key_file("nobody", None);
    let port = serve(&[MethodKind::PublicKey], None).await;
    let err = connect_to(port, auto(&[&path]), Scripted::new(&[]))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("nobody") && err.contains("server accepts: publickey"),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_key_file_fails_before_connecting() {
    let err = connect_to(
        1,
        auto(&[std::path::Path::new("/no/such/key")]),
        Scripted::new(&[]),
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("/no/such/key not found"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn empty_passphrase_skips_key_and_falls_back() {
    let (path, public) = key_file("enc_skip", Some("pw"));
    let port = serve(&[MethodKind::PublicKey, MethodKind::Password], Some(public)).await;
    let p = Scripted::new(&[Some(""), Some(PASSWORD)]);
    connect_to(port, auto(&[&path]), p.clone()).await.unwrap();
    let asked: Vec<String> = p.asked().into_iter().map(|(q, _)| q).collect();
    assert!(
        asked[0].starts_with("Passphrase for") && asked[1].contains("password"),
        "{asked:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_passphrases_skip_key_and_fall_back() {
    let (path, public) = key_file("enc_wrong", Some("pw"));
    let port = serve(&[MethodKind::PublicKey, MethodKind::Password], Some(public)).await;
    let p = Scripted::new(&[Some("a"), Some("b"), Some("c"), Some(PASSWORD)]);
    connect_to(port, auto(&[&path]), p.clone()).await.unwrap();
    assert_eq!(p.asked().len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_via_jump_host() {
    use maelstromssh_core::target::JumpHost;

    let (jump_key_path, jump_pub) = key_file("jump_key", None);
    let (target_key_path, target_pub) = key_file("target_key", None);
    let jump_port = serve(&[MethodKind::PublicKey], Some(jump_pub)).await;
    let target_port = serve(&[MethodKind::PublicKey], Some(target_pub)).await;

    let jumps = vec![JumpHost {
        host: "127.0.0.1".into(),
        port: jump_port,
        user: "bastion".into(),
        auth: auto(&[&jump_key_path]),
    }];
    let p = Scripted::new(&[]);
    let session = Session::connect_via(
        &jumps,
        "127.0.0.1",
        target_port,
        "alice",
        &auto(&[&target_key_path]),
        p.clone(),
        Arc::new(AcceptAll),
    )
    .await
    .unwrap();
    assert!(p.asked().is_empty());
    session.disconnect().await.unwrap();
}

fn save_private_key_file(
    name: &str,
    key: PrivateKey,
    passphrase: Option<&str>,
) -> (std::path::PathBuf, PublicKey) {
    let dir = std::env::temp_dir().join(format!("maelstromssh-auth-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    let public = key.public_key().clone();
    let key = match passphrase {
        Some(p) => key
            .encrypt(
                &mut russh::keys::ssh_key::rand_core::UnwrapErr(
                    russh::keys::ssh_key::getrandom::SysRng,
                ),
                p,
            )
            .unwrap(),
        None => key,
    };
    save_openssh(&key, &path).unwrap();
    (path, public)
}

struct ServerTrace {
    port: u16,
    offered: Arc<Mutex<Vec<Algorithm>>>,
    verified: Arc<Mutex<Vec<Algorithm>>>,
}

async fn serve_configured(
    offered_methods: &[MethodKind],
    authorized: Option<PublicKey>,
    preferred_kex: Option<Vec<russh::kex::Name>>,
    preferred_keys: Option<Vec<Algorithm>>,
    partial_after_key: Option<Vec<MethodKind>>,
    partial_after_ki: bool,
) -> ServerTrace {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = server::Config::default();
    config.keys = vec![generate(KeyKind::Ed25519, "").unwrap()];
    config.methods = russh::MethodSet::from(offered_methods);
    config.auth_rejection_time = std::time::Duration::ZERO;
    config.auth_rejection_time_initial = Some(std::time::Duration::ZERO);
    if let Some(kex) = preferred_kex {
        config.preferred.kex = Cow::Owned(kex);
    }
    if let Some(keys) = preferred_keys {
        config.preferred.key = Cow::Owned(keys);
    }
    let config = Arc::new(config);
    let offered = Arc::new(Mutex::new(Vec::new()));
    let verified = Arc::new(Mutex::new(Vec::new()));
    let offered_c = offered.clone();
    let verified_c = verified.clone();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let handler = TwoFactorServer {
            authorized,
            partial_after_key,
            partial_after_ki,
            offered_algs: offered_c,
            verified_algs: verified_c,
            ..Default::default()
        };
        if let Ok(session) = server::run_stream(config, socket, handler).await {
            let _ = session.await;
        }
    });
    ServerTrace {
        port,
        offered,
        verified,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_uses_rsa_key_without_prompting() {
    let (path, public) = save_private_key_file(
        "plain_rsa",
        generate(KeyKind::Rsa { bits: 2048 }, "").unwrap(),
        None,
    );
    let port = serve(&[MethodKind::PublicKey, MethodKind::Password], Some(public)).await;
    let p = Scripted::new(&[]);
    connect_to(port, auto(&[&path]), p.clone()).await.unwrap();
    assert!(p.asked().is_empty());
}

fn run_without_ssh_agent(test_name: &str) -> bool {
    const SENTINEL: &str = "MAELSTROMSSH_TEST_NO_AGENT";
    if std::env::var_os(SENTINEL).is_some() || std::env::var_os("SSH_AUTH_SOCK").is_none() {
        return true;
    }
    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new(exe)
        .args(["--exact", test_name])
        .env_remove("SSH_AUTH_SOCK")
        .env(SENTINEL, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "isolated test {test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn rsa_file_negotiates_sha512_sha256_absent_and_skips_sha1_only() {
    if !run_without_ssh_agent("rsa_file_negotiates_sha512_sha256_absent_and_skips_sha1_only") {
        return;
    }
    let (path, public) = save_private_key_file(
        "rsa_algs",
        generate(KeyKind::Rsa { bits: 2048 }, "").unwrap(),
        None,
    );

    // 1. SHA-512
    let srv = serve_configured(
        &[MethodKind::PublicKey],
        Some(public.clone()),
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
        None,
        false,
    )
    .await;
    connect_to(srv.port, auto(&[&path]), Scripted::new(&[]))
        .await
        .unwrap();
    assert_eq!(
        *srv.verified.lock().unwrap(),
        vec![Algorithm::Rsa {
            hash: Some(HashAlg::Sha512)
        }]
    );

    // 2. SHA-256
    let srv = serve_configured(
        &[MethodKind::PublicKey],
        Some(public.clone()),
        None,
        Some(vec![
            Algorithm::Ed25519,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
        ]),
        None,
        false,
    )
    .await;
    connect_to(srv.port, auto(&[&path]), Scripted::new(&[]))
        .await
        .unwrap();
    assert_eq!(
        *srv.verified.lock().unwrap(),
        vec![Algorithm::Rsa {
            hash: Some(HashAlg::Sha256)
        }]
    );

    // 3. Absent server-sig-algs (no ext-info): defaults to SHA-512, never SHA-1
    let srv = serve_configured(
        &[MethodKind::PublicKey],
        Some(public.clone()),
        Some(vec![russh::kex::CURVE25519]),
        Some(vec![
            Algorithm::Ed25519,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::Rsa { hash: None },
        ]),
        None,
        false,
    )
    .await;
    connect_to(srv.port, auto(&[&path]), Scripted::new(&[]))
        .await
        .unwrap();
    assert_eq!(
        *srv.verified.lock().unwrap(),
        vec![Algorithm::Rsa {
            hash: Some(HashAlg::Sha512)
        }]
    );

    // 4. Explicit SHA-1-only server-sig-algs: skips RSA without offering ssh-rsa, falls back to password
    let srv = serve_configured(
        &[MethodKind::PublicKey, MethodKind::Password],
        Some(public),
        None,
        Some(vec![Algorithm::Ed25519, Algorithm::Rsa { hash: None }]),
        None,
        false,
    )
    .await;
    let p = Scripted::new(&[Some(PASSWORD)]);
    connect_to(srv.port, auto(&[&path]), p.clone())
        .await
        .unwrap();
    assert!(srv.offered.lock().unwrap().is_empty());
    assert!(srv.verified.lock().unwrap().is_empty());
    assert_eq!(p.asked().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn empty_passphrase_skips_rsa_and_ecdsa_keys_without_fabricated_signature() {
    if !run_without_ssh_agent(
        "empty_passphrase_skips_rsa_and_ecdsa_keys_without_fabricated_signature",
    ) {
        return;
    }
    let ecdsa = PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::UnwrapErr(russh::keys::ssh_key::getrandom::SysRng),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    )
    .unwrap();
    let rsa = generate(KeyKind::Rsa { bits: 2048 }, "").unwrap();

    for (name, key) in [("enc_rsa_skip", rsa), ("enc_ecdsa_skip", ecdsa)] {
        let (path, public) = save_private_key_file(name, key, Some("pw"));
        let srv = serve_configured(
            &[MethodKind::PublicKey, MethodKind::Password],
            Some(public),
            None,
            None,
            None,
            false,
        )
        .await;
        let p = Scripted::new(&[Some(""), Some(PASSWORD)]);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connect_to(srv.port, auto(&[&path]), p.clone()),
        )
        .await
        .expect("auth timed out after skipped key")
        .unwrap();
        let asked: Vec<String> = p.asked().into_iter().map(|(q, _)| q).collect();
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert!(asked[0].starts_with("Passphrase for"), "{asked:?}");
        assert!(asked[1].contains("password"), "{asked:?}");
        // PK_OK was sent, then sign request was abandoned cleanly: no signature sent to server.
        assert_eq!(srv.offered.lock().unwrap().len(), 1);
        assert!(srv.verified.lock().unwrap().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_key_passphrase_does_not_fall_back_to_password() {
    let (path, public) = save_private_key_file(
        "enc_cancel",
        generate(KeyKind::Ed25519, "").unwrap(),
        Some("pw"),
    );
    let port = serve(&[MethodKind::PublicKey, MethodKind::Password], Some(public)).await;
    let p = Scripted::new(&[None, Some(PASSWORD)]);
    let err = connect_to(port, auto(&[&path]), p.clone())
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::Cancelled), "{err}");
    assert_eq!(p.asked().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn publickey_plus_password_partial_success() {
    let (path, public) =
        save_private_key_file("partial_pk", generate(KeyKind::Ed25519, "").unwrap(), None);
    let srv = serve_configured(
        &[MethodKind::PublicKey],
        Some(public),
        None,
        None,
        Some(vec![MethodKind::Password]),
        false,
    )
    .await;
    let p = Scripted::new(&[Some(PASSWORD)]);
    connect_to(srv.port, auto(&[&path]), p.clone())
        .await
        .unwrap();
    assert_eq!(p.asked().len(), 1);
    assert_eq!(srv.verified.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn explicit_publickey_partial_success_does_not_broaden_to_password() {
    let (path, public) = save_private_key_file(
        "explicit_partial_pk",
        generate(KeyKind::Ed25519, "").unwrap(),
        None,
    );
    let srv = serve_configured(
        &[MethodKind::PublicKey],
        Some(public),
        None,
        None,
        Some(vec![MethodKind::Password]),
        false,
    )
    .await;
    let p = Scripted::new(&[Some(PASSWORD)]);
    let err = connect_to(
        srv.port,
        AuthMethod::PublicKey {
            key_path: path.display().to_string(),
        },
        p.clone(),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, Error::AuthFailed { .. }), "{err}");
    assert!(p.asked().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn keyboard_interactive_plus_password_partial_success() {
    let srv = serve_configured(
        &[MethodKind::KeyboardInteractive],
        None,
        None,
        None,
        None,
        true,
    )
    .await;
    let p = Scripted::new(&[Some(PASSWORD), Some(OTP), Some(PASSWORD)]);
    connect_to(srv.port, auto(&[]), p.clone()).await.unwrap();
    assert_eq!(p.asked().len(), 3);
}

struct RejectingVerifier {
    err_reason: Option<String>,
}

impl HostKeyVerifier for RejectingVerifier {
    fn verify(
        &self,
        host: &str,
        port: u16,
        _key: &PublicKeyOrCertificate,
    ) -> maelstromssh_core::Result<bool> {
        match &self.err_reason {
            Some(reason) => Err(Error::HostKeyVerification {
                host: format!("[{host}]:{port}"),
                reason: reason.clone(),
            }),
            None => Ok(false),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn host_key_rejection_surfaces_rejected_and_verification_errors() {
    let port1 = serve_once().await;
    let err1 = Session::connect(
        "127.0.0.1",
        port1,
        "alice",
        &AuthMethod::Password,
        Scripted::new(&[]),
        Arc::new(RejectingVerifier { err_reason: None }),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err1, Error::HostKeyRejected { .. }), "{err1}");

    let port2 = serve_once().await;
    let err2 = Session::connect(
        "127.0.0.1",
        port2,
        "alice",
        &AuthMethod::Password,
        Scripted::new(&[]),
        Arc::new(RejectingVerifier {
            err_reason: Some("mismatch!".into()),
        }),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(err2, Error::HostKeyVerification { ref reason, .. } if reason == "mismatch!"),
        "{err2}"
    );
}
