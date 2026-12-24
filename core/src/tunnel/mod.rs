//! Local / remote / dynamic (SOCKS5) port forwarding.
//!
//! Local and dynamic forwards bind a local listener and open `direct-tcpip`
//! channels for each connection; remote forwards ask the server to listen and
//! bridge the channels the server pushes back via [`ServerEvent`]s. Bridging
//! streams two endpoints (a TCP stream and an SSH channel) in both directions.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::AbortHandle;

use crate::config::{ForwardKind, ForwardRule};
use crate::error::{Error, Result};
use crate::ssh::{Channel, ChannelMsg, ClientHandle, Msg, ServerEvent, Session};

const BUF_SIZE: usize = 64 * 1024;

/// A summary of one started forward, reported back to the front-end.
pub enum ForwardInfo {
    Local { local: SocketAddr, dest: String },
    Remote { port: u16, dest: String },
    Dynamic { local: SocketAddr },
}

impl fmt::Display for ForwardInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ForwardInfo::Local { local, dest } => {
                write!(f, "Local forward: {local} -> {dest}")
            }
            ForwardInfo::Remote { port, dest } => {
                write!(f, "Remote forward: :{port} -> {dest}")
            }
            ForwardInfo::Dynamic { local } => {
                write!(f, "SOCKS5 proxy: {local}")
            }
        }
    }
}

/// Starts every forward in `rules` against the session, returning a summary
/// line per forward. Detached background tasks carry a cloned [`ClientHandle`]
/// and keep running for the life of the session.
pub async fn start_all(session: &mut Session, rules: &[ForwardRule]) -> Result<Vec<ForwardInfo>> {
    let forwarder = Forwarder::new(session);
    let mut infos = Vec::new();
    for rule in rules {
        infos.push(forwarder.start(rule).await?.info);
    }
    Ok(infos)
}

/// Remote-forward destinations, keyed by the port the server listens on.
type RemoteMap = Arc<Mutex<HashMap<u16, (String, u16)>>>;

/// Starts and stops individual forwards on one session, for front-ends that
/// manage forwards while connected.
pub struct Forwarder {
    handle: ClientHandle,
    /// `None` when the session's server events were already taken, so
    /// remote forwards cannot be dispatched.
    remote: Option<RemoteMap>,
}

/// A running forward. Dropping it leaves the forward running; call
/// [`ActiveForward::stop`] to end it.
pub struct ActiveForward {
    pub info: ForwardInfo,
    stop: Stop,
}

enum Stop {
    Listener(AbortHandle),
    Remote {
        handle: ClientHandle,
        bind_host: String,
        port: u16,
        map: RemoteMap,
    },
}

impl Forwarder {
    /// Takes the session's server-event stream to dispatch remote forwards.
    pub fn new(session: &mut Session) -> Self {
        let remote = session.take_events().map(|rx| {
            let map = RemoteMap::default();
            tokio::spawn(remote_dispatcher(rx, map.clone()));
            map
        });
        Self {
            handle: session.handle(),
            remote,
        }
    }

    pub async fn start(&self, rule: &ForwardRule) -> Result<ActiveForward> {
        let dest_host = rule.dest_host.clone().unwrap_or_else(|| "127.0.0.1".into());
        let dest_port = rule.dest_port.unwrap_or(0);
        let dest = format!("{dest_host}:{dest_port}");
        Ok(match rule.kind {
            ForwardKind::Local => {
                let listener = bind(&rule.bind_host, rule.bind_port).await?;
                let local = listener.local_addr()?;
                let task = tokio::spawn(serve_local(
                    listener,
                    self.handle.clone(),
                    dest_host,
                    dest_port,
                ));
                ActiveForward {
                    info: ForwardInfo::Local { local, dest },
                    stop: Stop::Listener(task.abort_handle()),
                }
            }
            ForwardKind::Dynamic => {
                let listener = bind(&rule.bind_host, rule.bind_port).await?;
                let local = listener.local_addr()?;
                let task = tokio::spawn(serve_dynamic(listener, self.handle.clone()));
                ActiveForward {
                    info: ForwardInfo::Dynamic { local },
                    stop: Stop::Listener(task.abort_handle()),
                }
            }
            ForwardKind::Remote => {
                let map = self.remote.clone().ok_or_else(|| {
                    Error::Other("remote forwarding is not available on this session".into())
                })?;
                let bind_host = remote_bind_host(&rule.bind_host).to_string();
                let bound = self
                    .handle
                    .tcpip_forward(&bind_host, rule.bind_port)
                    .await?;
                let port = if rule.bind_port == 0 {
                    bound
                } else {
                    rule.bind_port
                };
                map.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(port, (dest_host, dest_port));
                ActiveForward {
                    info: ForwardInfo::Remote { port, dest },
                    stop: Stop::Remote {
                        handle: self.handle.clone(),
                        bind_host,
                        port,
                        map,
                    },
                }
            }
        })
    }
}

impl ActiveForward {
    /// Stops accepting new connections; connections already open keep
    /// running until they close.
    pub async fn stop(self) -> Result<()> {
        match self.stop {
            Stop::Listener(task) => task.abort(),
            Stop::Remote {
                handle,
                bind_host,
                port,
                map,
            } => {
                map.lock().unwrap_or_else(|p| p.into_inner()).remove(&port);
                handle.cancel_tcpip_forward(&bind_host, port).await?;
            }
        }
        Ok(())
    }
}

/// Binds a local listener and forwards each connection to `dest_host:dest_port`
/// over a `direct-tcpip` channel. Returns the actual bound address.
pub async fn forward_local(
    handle: ClientHandle,
    bind_host: &str,
    bind_port: u16,
    dest_host: String,
    dest_port: u16,
) -> Result<SocketAddr> {
    let listener = bind(bind_host, bind_port).await?;
    let local = listener.local_addr()?;
    tokio::spawn(serve_local(listener, handle, dest_host, dest_port));
    Ok(local)
}

/// Binds a local SOCKS5 proxy; each `CONNECT` request is relayed through a
/// `direct-tcpip` channel. Returns the actual bound address.
pub async fn forward_dynamic(
    handle: ClientHandle,
    bind_host: &str,
    bind_port: u16,
) -> Result<SocketAddr> {
    let listener = bind(bind_host, bind_port).await?;
    let local = listener.local_addr()?;
    tokio::spawn(serve_dynamic(listener, handle));
    Ok(local)
}

async fn serve_local(
    listener: TcpListener,
    handle: ClientHandle,
    dest_host: String,
    dest_port: u16,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let h = handle.clone();
        let dhost = dest_host.clone();
        tokio::spawn(async move {
            let channel = match h.open_direct_tcpip(&dhost, dest_port, "127.0.0.1", 0).await {
                Ok(c) => c,
                Err(_) => return,
            };
            bridge(stream, channel).await;
        });
    }
}

async fn serve_dynamic(listener: TcpListener, handle: ClientHandle) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let h = handle.clone();
        tokio::spawn(async move {
            let _ = handle_socks(stream, h).await;
        });
    }
}

async fn bind(bind_host: &str, bind_port: u16) -> Result<TcpListener> {
    let host = local_bind_host(bind_host);
    TcpListener::bind((host, bind_port))
        .await
        .map_err(|e| Error::Other(format!("listening on {host}:{bind_port}: {e}")))
}

/// A local listener with no bind address listens on loopback only, as
/// OpenSSH does by default (`GatewayPorts no`).
fn local_bind_host(bind_host: &str) -> &str {
    if bind_host.is_empty() {
        "127.0.0.1"
    } else {
        bind_host
    }
}

/// A remote forward with no bind address asks for loopback, as OpenSSH
/// does: an empty address means "all interfaces" (RFC 4254), which a server
/// with `GatewayPorts clientspecified` would expose to the network.
fn remote_bind_host(bind_host: &str) -> &str {
    if bind_host.is_empty() {
        "localhost"
    } else {
        bind_host
    }
}

/// Consumes server-initiated `forwarded-tcpip` channels and bridges each to
/// the local destination it maps to (by the port the server bound).
async fn remote_dispatcher(mut rx: UnboundedReceiver<ServerEvent>, map: RemoteMap) {
    while let Some(evt) = rx.recv().await {
        let ServerEvent::ForwardedTcpIp {
            channel,
            forwarded_port,
            ..
        } = evt;
        let Ok(port) = u16::try_from(forwarded_port) else {
            continue;
        };
        let dest = map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&port)
            .cloned();
        if let Some((host, port)) = dest {
            tokio::spawn(async move {
                let Ok(stream) = TcpStream::connect((host.as_str(), port)).await else {
                    return;
                };
                bridge(stream, channel).await;
            });
        }
    }
}

/// Relays bytes between a local TCP stream and an SSH channel in both
/// directions until either side closes.
async fn bridge(stream: TcpStream, mut channel: Channel<Msg>) {
    let (mut rd, mut wr) = stream.into_split();
    let mut buf = vec![0u8; BUF_SIZE];
    loop {
        tokio::select! {
            r = rd.read(&mut buf) => {
                match r {
                    Ok(0) => { let _ = channel.eof().await; break; }
                    Ok(n) => { if channel.data(&buf[..n]).await.is_err() { break; } }
                    Err(_) => break,
                }
            }
            msg = channel.wait() => {
                match msg {
                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        if wr.write_all(&data).await.is_err() { break; }
                    }
                    Some(ChannelMsg::Close) | None => break,
                    _ => {}
                }
            }
        }
    }
    let _ = wr.shutdown().await;
}

/// Performs the SOCKS5 handshake for one connection and, on `CONNECT`,
/// bridges the stream to a `direct-tcpip` channel.
async fn handle_socks(mut stream: TcpStream, handle: ClientHandle) -> std::io::Result<()> {
    // Greeting: VER, NMETHODS, METHODS…
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xff]).await?; // no acceptable method
        return Ok(());
    }
    stream.write_all(&[0x05, 0x00]).await?; // no authentication

    // Request: VER, CMD, RSV, ATYP, addr…, port(2)
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Ok(());
    }
    let Some((host, port)) = read_socks_addr(&mut stream, req[3]).await? else {
        return Ok(());
    };

    if req[1] != 0x01 {
        // Only CONNECT is supported (no BIND / UDP ASSOCIATE).
        stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    match handle.open_direct_tcpip(&host, port, "127.0.0.1", 0).await {
        Ok(channel) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            bridge(stream, channel).await;
        }
        Err(_) => {
            stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
        }
    }
    Ok(())
}

/// Reads a SOCKS5 address (ATYP already consumed) plus its 2-byte port.
async fn read_socks_addr(
    stream: &mut TcpStream,
    atyp: u8,
) -> std::io::Result<Option<(String, u16)>> {
    let addr_bytes = match atyp {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            1 + len[0] as usize // length byte + name
        }
        _ => return Ok(None),
    };
    let mut buf = vec![0u8; 1 + addr_bytes + 2];
    buf[0] = atyp;
    stream.read_exact(&mut buf[1..1 + addr_bytes]).await?;
    stream.read_exact(&mut buf[1 + addr_bytes..]).await?; // port
    Ok(parse_socks_addr(&buf).map(|(h, p, _)| (h, p)))
}

/// Parses a SOCKS5 address from a buffer whose first byte is the ATYP.
/// Returns `(host, port, bytes_consumed)` or `None` on truncation/unknown
/// ATYP. Pure so it is unit-testable.
pub fn parse_socks_addr(buf: &[u8]) -> Option<(String, u16, usize)> {
    let atyp = *buf.first()?;
    let (host, consumed) = match atyp {
        0x01 => {
            let b = buf.get(1..5)?;
            (format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]), 5)
        }
        0x03 => {
            let len = *buf.get(1)? as usize;
            let name = buf.get(2..2 + len)?;
            (String::from_utf8_lossy(name).into_owned(), 2 + len)
        }
        0x04 => {
            let b = buf.get(1..17)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(b);
            (std::net::Ipv6Addr::from(octets).to_string(), 17)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([*buf.get(consumed)?, *buf.get(consumed + 1)?]);
    Some((host, port, consumed + 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_bind_addresses_stay_on_loopback() {
        assert_eq!(local_bind_host(""), "127.0.0.1");
        assert_eq!(remote_bind_host(""), "localhost");
        assert_eq!(remote_bind_host("0.0.0.0"), "0.0.0.0");
    }

    #[test]
    fn parses_ipv4_address() {
        let buf = [0x01, 127, 0, 0, 1, 0x1f, 0x90]; // 127.0.0.1:8080
        assert_eq!(parse_socks_addr(&buf), Some(("127.0.0.1".into(), 8080, 7)));
    }

    #[test]
    fn parses_domain_address() {
        let mut buf = vec![0x03, 9];
        buf.extend_from_slice(b"localhost");
        buf.extend_from_slice(&[0x00, 0x50]); // :80
        assert_eq!(
            parse_socks_addr(&buf),
            Some(("localhost".into(), 80, 2 + 9 + 2))
        );
    }

    #[test]
    fn parses_ipv6_address() {
        let mut buf = vec![0x04];
        buf.extend_from_slice(&[0; 15]);
        buf.push(1); // ::1
        buf.extend_from_slice(&[0x1b, 0x58]); // :7000
        assert_eq!(parse_socks_addr(&buf), Some(("::1".into(), 7000, 19)));
    }

    #[test]
    fn rejects_truncated_and_unknown() {
        assert_eq!(parse_socks_addr(&[0x01, 1, 2]), None);
        assert_eq!(parse_socks_addr(&[0x09]), None);
        assert_eq!(parse_socks_addr(&[]), None);
    }

    #[derive(Default, Clone)]
    struct TunnelServerControl {
        stream_payload: Option<Vec<u8>>,
        reject_forward: Arc<std::sync::atomic::AtomicBool>,
        open_before_confirm: Arc<std::sync::atomic::AtomicBool>,
        confirm_count: Arc<std::sync::atomic::AtomicUsize>,
        forward_gate: Option<Arc<(tokio::sync::Notify, tokio::sync::Notify)>>,
        stalled_notify: Option<Arc<tokio::sync::Notify>>,
    }

    struct TunnelTestServer {
        control: TunnelServerControl,
    }

    impl russh::server::Handler for TunnelTestServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            _user: &str,
            password: &str,
        ) -> std::result::Result<russh::server::Auth, Self::Error> {
            Ok(if password == "pw" {
                russh::server::Auth::Accept
            } else {
                russh::server::Auth::reject()
            })
        }

        async fn tcpip_forward(
            &mut self,
            _address: &str,
            port: &mut u32,
            session: &mut russh::server::Session,
        ) -> std::result::Result<bool, Self::Error> {
            if let Some(gate) = &self.control.forward_gate {
                gate.0.notify_one();
                gate.1.notified().await;
            }
            if self
                .control
                .open_before_confirm
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                let target_port = if *port == 0 { 4464 } else { *port };
                session.channel_open_forwarded_tcpip(
                    "127.0.0.1",
                    target_port,
                    "127.0.0.1",
                    1000,
                )?;
            }
            if self
                .control
                .reject_forward
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Ok(false);
            }
            if *port == 0 {
                *port = 4464;
            }
            Ok(true)
        }

        async fn channel_open_confirmation(
            &mut self,
            _id: russh::ChannelId,
            _max_packet_size: u32,
            _maximum_window_size: u32,
            _session: &mut russh::server::Session,
        ) -> std::result::Result<(), Self::Error> {
            self.control
                .confirm_count
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        async fn cancel_tcpip_forward(
            &mut self,
            _address: &str,
            _port: u32,
            _session: &mut russh::server::Session,
        ) -> std::result::Result<bool, Self::Error> {
            Ok(true)
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<russh::server::Msg>,
            host_to_connect: &str,
            _port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> std::result::Result<(), Self::Error> {
            let Some(payload) = self.control.stream_payload.clone() else {
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return Ok(());
            };
            reply.accept().await;
            let mut stream = channel.into_stream();
            if host_to_connect == "stalled" {
                let stalled_notify = self.control.stalled_notify.clone();
                tokio::spawn(async move {
                    let mut offset = 0;
                    while offset < payload.len() {
                        let end = (offset + 64 * 1024).min(payload.len());
                        match tokio::time::timeout(
                            std::time::Duration::from_millis(50),
                            stream.write(&payload[offset..end]),
                        )
                        .await
                        {
                            Ok(Ok(0)) | Ok(Err(_)) => return,
                            Ok(Ok(n)) => offset += n,
                            Err(_) => {
                                if let Some(n) = &stalled_notify {
                                    n.notify_one();
                                }
                                let _ = stream.write_all(&payload[offset..]).await;
                                return;
                            }
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            } else {
                tokio::spawn(async move {
                    let _ = stream.write_all(&payload).await;
                    let _ = stream.shutdown().await;
                });
            }
            Ok(())
        }
    }

    struct TunnelPrompter;
    impl crate::prompt::Prompter for TunnelPrompter {
        fn secret(&self, _: &str) -> Option<String> {
            Some("pw".into())
        }
        fn confirm_host_key(&self, _: &str, _: u16, _: &str) -> bool {
            false
        }
        fn keyboard_interactive(
            &self,
            _: &str,
            _: &str,
            _: &[crate::prompt::KiPrompt],
        ) -> Option<Vec<String>> {
            None
        }
    }

    async fn spawn_tunnel_server(
        control: TunnelServerControl,
    ) -> (u16, tokio::sync::oneshot::Receiver<russh::server::Handle>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut config = russh::server::Config::default();
        config.keys = vec![crate::keys::generate(crate::keys::KeyKind::Ed25519, "").unwrap()];
        config.methods = russh::MethodSet::from(&[russh::MethodKind::Password][..]);
        let config = Arc::new(config);
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let handler = TunnelTestServer { control };
            if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                let _ = tx.send(session.handle());
                let _ = session.await;
            }
        });
        (port, rx)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_forwarding_rejects_unregistered_and_out_of_range_and_accepts_registered() {
        let (port, handle_rx) = spawn_tunnel_server(TunnelServerControl::default()).await;
        let mut session = Session::connect(
            "127.0.0.1",
            port,
            "alice",
            &crate::config::AuthMethod::Password,
            Arc::new(TunnelPrompter),
            Arc::new(crate::ssh::AcceptAll),
        )
        .await
        .unwrap();
        let server_handle = handle_rx.await.unwrap();

        // Start a local echo server for the registered remote forward target.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let forwarder = Forwarder::new(&mut session);

        // Unregistered port must be rejected before acceptance.
        assert!(
            server_handle
                .channel_open_forwarded_tcpip("127.0.0.1", 9999, "127.0.0.1", 1000)
                .await
                .is_err()
        );

        // Register port 4464 (== 70_000 as u16) via Forwarder.
        let rule = ForwardRule {
            kind: ForwardKind::Remote,
            bind_host: "127.0.0.1".into(),
            bind_port: 4464,
            dest_host: Some("127.0.0.1".into()),
            dest_port: Some(echo_port),
        };
        let active = forwarder.start(&rule).await.unwrap();
        assert!(matches!(
            active.info,
            ForwardInfo::Remote { port: 4464, .. }
        ));

        // Out-of-range u32 port whose low 16 bits match 4464 (70_000 == 65536 + 4464)
        // must STILL be rejected instead of truncating to 4464.
        assert!(
            server_handle
                .channel_open_forwarded_tcpip("127.0.0.1", 70_000, "127.0.0.1", 1000)
                .await
                .is_err()
        );

        // Registered port 4464 succeeds and bridges traffic to the local echo server.
        let ch = server_handle
            .channel_open_forwarded_tcpip("127.0.0.1", 4464, "127.0.0.1", 1000)
            .await
            .unwrap();
        let mut ch_stream = ch.into_stream();
        ch_stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        ch_stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");

        active.stop().await.unwrap();
        // Stopped forward is unregistered and rejected again.
        assert!(
            server_handle
                .channel_open_forwarded_tcpip("127.0.0.1", 4464, "127.0.0.1", 1000)
                .await
                .is_err()
        );
        session.disconnect().await.unwrap();
    }

    async fn spawn_tagged_echo(tag: &'static [u8]) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_c = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                hits_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(tag).await;
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });
        (port, hits)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_forwarding_rejects_pre_confirmation_cancellation_rejection_and_duplicates() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let gate = Arc::new((tokio::sync::Notify::new(), tokio::sync::Notify::new()));
        let reject_forward = Arc::new(AtomicBool::new(false));
        let open_before_confirm = Arc::new(AtomicBool::new(false));
        let confirm_count = Arc::new(AtomicUsize::new(0));
        let (port, handle_rx) = spawn_tunnel_server(TunnelServerControl {
            forward_gate: Some(gate.clone()),
            reject_forward: reject_forward.clone(),
            open_before_confirm: open_before_confirm.clone(),
            confirm_count: confirm_count.clone(),
            ..Default::default()
        })
        .await;
        let mut session = Session::connect(
            "127.0.0.1",
            port,
            "alice",
            &crate::config::AuthMethod::Password,
            Arc::new(TunnelPrompter),
            Arc::new(crate::ssh::AcceptAll),
        )
        .await
        .unwrap();
        let server_handle = handle_rx.await.unwrap();
        let forwarder = Forwarder::new(&mut session);

        let (echo1_port, echo1_hits) = spawn_tagged_echo(b"1:").await;
        let (echo2_port, echo2_hits) = spawn_tagged_echo(b"2:").await;

        let rule1 = ForwardRule {
            kind: ForwardKind::Remote,
            bind_host: "127.0.0.1".into(),
            bind_port: 4464,
            dest_host: Some("127.0.0.1".into()),
            dest_port: Some(echo1_port),
        };
        let rule_dup = ForwardRule {
            kind: ForwardKind::Remote,
            bind_host: "127.0.0.1".into(),
            bind_port: 4464,
            dest_host: Some("127.0.0.1".into()),
            dest_port: Some(echo2_port),
        };

        // 1. Start forward on 4464 and pause before server confirmation.
        let mut start_fut = Box::pin(forwarder.start(&rule1));
        tokio::select! {
            res = &mut start_fut => panic!("start finished before gate was released: {:?}", res.map(|_| ())),
            () = gate.0.notified() => {}
        }

        // Concurrent duplicate registration while pending must be rejected immediately.
        assert!(forwarder.start(&rule_dup).await.is_err());

        // 2. Drop/cancel the pending start() future and release the server gate.
        drop(start_fut);
        gate.1.notify_one();

        // Cancelled forward must NOT remain authorized.
        assert!(
            server_handle
                .channel_open_forwarded_tcpip("127.0.0.1", 4464, "127.0.0.1", 1000)
                .await
                .is_err()
        );

        // 3. Server rejection leaves port unauthorized and does not wedge future attempts.
        reject_forward.store(true, Ordering::SeqCst);
        gate.1.notify_one();
        assert!(forwarder.start(&rule1).await.is_err());
        assert!(
            server_handle
                .channel_open_forwarded_tcpip("127.0.0.1", 4464, "127.0.0.1", 1000)
                .await
                .is_err()
        );

        // 4. Server sends CHANNEL_OPEN forwarded-tcpip BEFORE confirming tcpip-forward:
        //    the pre-confirmation channel must be rejected while the forward itself
        //    becomes active only after confirmation.
        reject_forward.store(false, Ordering::SeqCst);
        open_before_confirm.store(true, Ordering::SeqCst);
        gate.1.notify_one();
        let active = forwarder.start(&rule1).await.unwrap();
        // Round-trip barrier to ensure server processed any client channel-open reply.
        assert!(
            server_handle
                .channel_open_forwarded_tcpip("127.0.0.1", 9999, "127.0.0.1", 1000)
                .await
                .is_err()
        );
        assert_eq!(confirm_count.load(Ordering::SeqCst), 0);
        assert_eq!(echo1_hits.load(Ordering::SeqCst), 0);

        // 5. Duplicate registration on already-active port must fail without overwriting echo1.
        assert!(forwarder.start(&rule_dup).await.is_err());
        let ch = server_handle
            .channel_open_forwarded_tcpip("127.0.0.1", 4464, "127.0.0.1", 1000)
            .await
            .unwrap();
        let mut ch_stream = ch.into_stream();
        ch_stream.write_all(b"hi").await.unwrap();
        let mut reply = [0u8; 4];
        ch_stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"1:hi");
        assert_eq!(echo2_hits.load(Ordering::SeqCst), 0);

        active.stop().await.unwrap();
        session.disconnect().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_forwarding_public_api_works_without_forwarder() {
        let (port, handle_rx) = spawn_tunnel_server(TunnelServerControl::default()).await;
        let mut session = Session::connect(
            "127.0.0.1",
            port,
            "alice",
            &crate::config::AuthMethod::Password,
            Arc::new(TunnelPrompter),
            Arc::new(crate::ssh::AcceptAll),
        )
        .await
        .unwrap();
        let server_handle = handle_rx.await.unwrap();

        let mut events = session.take_events().unwrap();
        let handle = session.handle();

        // Unregistered port is rejected before tcpip_forward.
        assert!(
            server_handle
                .channel_open_forwarded_tcpip("127.0.0.1", 4464, "127.0.0.1", 1000)
                .await
                .is_err()
        );

        let bound = handle.tcpip_forward("127.0.0.1", 0).await.unwrap();
        assert_eq!(bound, 4464);

        let server_ch = server_handle
            .channel_open_forwarded_tcpip("127.0.0.1", bound as u32, "127.0.0.1", 1000)
            .await
            .unwrap();
        let ServerEvent::ForwardedTcpIp {
            channel: client_ch,
            forwarded_port,
            ..
        } = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv())
            .await
            .expect("timed out waiting for ForwardedTcpIp")
            .unwrap();
        assert_eq!(forwarded_port, bound as u32);

        let mut s_stream = server_ch.into_stream();
        let mut c_stream = client_ch.into_stream();
        s_stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        c_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        c_stream.write_all(b"pong").await.unwrap();
        s_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");

        handle
            .cancel_tcpip_forward("127.0.0.1", bound)
            .await
            .unwrap();
        assert!(
            server_handle
                .channel_open_forwarded_tcpip("127.0.0.1", bound as u32, "127.0.0.1", 1000)
                .await
                .is_err()
        );

        session.disconnect().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_transfers_exceeding_window_do_not_stall_active_reader() {
        // 3 MiB exceeds russh's default 2 MiB initial channel window.
        let payload = vec![0x5Au8; 3 * 1024 * 1024];
        let stalled_notify = Arc::new(tokio::sync::Notify::new());
        let (port, _rx) = spawn_tunnel_server(TunnelServerControl {
            stream_payload: Some(payload.clone()),
            stalled_notify: Some(stalled_notify.clone()),
            ..Default::default()
        })
        .await;
        let session = Session::connect(
            "127.0.0.1",
            port,
            "alice",
            &crate::config::AuthMethod::Password,
            Arc::new(TunnelPrompter),
            Arc::new(crate::ssh::AcceptAll),
        )
        .await
        .unwrap();

        let local_addr = forward_local(session.handle(), "127.0.0.1", 0, "dest".into(), 1234)
            .await
            .unwrap();

        // Hold an unread SSH channel directly and wait until the server confirms
        // its send path is blocked by the exhausted 2 MiB SSH receive window.
        let _stalled = session
            .handle()
            .open_direct_tcpip("stalled", 1234, "127.0.0.1", 0)
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), stalled_notify.notified())
            .await
            .expect("first channel did not hit SSH receive-window backpressure");

        // Connection 2 reads the full 3 MiB payload concurrently without stalling.
        let mut active = TcpStream::connect(local_addr).await.unwrap();
        let mut received = Vec::with_capacity(payload.len());
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            active.read_to_end(&mut received),
        )
        .await
        .expect("active reader timed out behind stalled channel")
        .unwrap();
        assert_eq!(received.len(), payload.len());
        assert!(received.iter().all(|&b| b == 0x5A));

        session.disconnect().await.unwrap();
    }
}
