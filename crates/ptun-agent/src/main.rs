//! ptun-agent — local endpoint of the ptun relay tunnel.
//!
//! mode=always   : persistent TCP+TLS connection, heartbeats, auto-reconnect.
//! mode=ondemand : low-frequency poll; on `wake` the poll connection is upgraded
//!                 into the tunnel (poll-as-connect); idle -> back to polling.

use anyhow::{anyhow, Result};
use clap::Parser;
use ptun_proto::{
    read_frame, write_frame, ControlMsg, Frame, FrameType, Mode, OpenInfo, WakeEntry,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{
    rustls::{self, pki_types::ServerName},
    TlsConnector,
};

/* ------------------------------- config ------------------------------ */

#[derive(Debug, Deserialize)]
struct Config {
    server: String,
    device: String,
    token: String,
    #[serde(default = "d_mode")]
    mode: Mode,
    #[serde(default = "d_pi")]
    /// ondemand: the quiet-period poll ceiling. Cadence starts at 5s after
    /// any activity (wake or failed attempt) and ladder-backs (5/10/20/40/
    /// 80/160/300s, capped by this value) while the relay keeps answering
    /// Idle. Default 5 = plain fixed 5s polling.
    poll_interval_s: u64,
    /// ondemand only: how long the tunnel stays up after the last frame before
    /// dropping back to polling. Keep it well above any real request duration,
    /// otherwise the agent leaves the tunnel mid-request and the peer sees a
    /// truncated stream.
    #[serde(default = "d_idle")]
    idle_exit_s: u64,
    #[serde(default = "d_hb")]
    heartbeat_s: u64,
    #[serde(default)]
    tls: bool,
    #[serde(default)]
    mapping: Vec<MappingCfg>,
    #[serde(default)]
    allow: Vec<AllowCfg>,
    /// Path to the relay's certificate (DER). When set, the agent pins it and
    /// rejects any other TLS endpoint; unset = skip verification (M1 behaviour).
    #[serde(default)]
    tls_ca_cert: Option<String>,
}
fn d_mode() -> Mode {
    Mode::Always
}
fn d_pi() -> u64 {
    60
}
fn d_idle() -> u64 {
    300
}
fn d_hb() -> u64 {
    30
}

#[derive(Debug, Deserialize, Clone)]
struct MappingCfg {
    id: String,
    peer: String,
    listen: String,
    peer_target: String,
}
#[derive(Debug, Deserialize)]
struct AllowCfg {
    port: String,
    from: String,
}

#[derive(Parser)]
#[command(name = "ptun-agent")]
struct Cli {
    #[arg(long)]
    config: PathBuf,
}

/* --------------------------- transport glue -------------------------- */

/// M1: self-signed relay cert, client skips chain validation (TOFU later).
#[derive(Debug)]
struct NoVerifier;
impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end: &rustls::pki_types::CertificateDer<'_>,
        _ints: &[rustls::pki_types::CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _msg: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _msg: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384, ED25519, RSA_PSS_SHA256, RSA_PKCS1_SHA256]
    }
}

/// Build the TLS client config, cached per `tls_ca_cert` value.
///
/// With `tls_ca_cert` set, the relay's self-signed certificate is installed as
/// the ONLY trust anchor, so rustls performs full verification (handshake
/// signature + validity window + SAN against `ptun.local`). An attacker without
/// that certificate can no longer impersonate the relay and harvest the token.
/// Unset keeps the M1 behaviour (skip verification).
#[allow(deprecated)] // builder()/default_provider(): fine without post-quantum X25519
fn tls_connector(ca_cert: Option<&str>) -> Result<Arc<TlsConnector>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Arc<TlsConnector>>>> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let slot = || cache.lock().unwrap_or_else(|e| e.into_inner());
    let key = ca_cert.unwrap_or("").to_string();
    if let Some(tc) = slot().get(&key) {
        return Ok(tc.clone());
    }
    let cc = match ca_cert {
        None => rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth(),
        Some(path) => {
            let der = std::fs::read(path).map_err(|e| anyhow!("read tls_ca_cert {path}: {e}"))?;
            let mut store = rustls::RootCertStore::empty();
            store
                .add(rustls::pki_types::CertificateDer::from(der))
                .map_err(|e| anyhow!("tls_ca_cert {path}: {e}"))?;
            rustls::ClientConfig::builder().with_root_certificates(store).with_no_client_auth()
        }
    };
    let tc = Arc::new(TlsConnector::from(Arc::new(cc)));
    slot().insert(key, tc.clone());
    Ok(tc)
}

/// Explicit connect timeout: the OS default (~16-21s on Windows) would
/// overrun a 5s poll cadence and make the fast-poll regime meaningless.
async fn connect_plain(cfg: &Config) -> Result<TcpStream> {
    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&cfg.server))
        .await
        .map_err(|_| anyhow!("connect {} timed out", cfg.server))??;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

/// Wrap a fresh TCP connection in TLS. When `tls_ca_cert` is set the relay's
/// certificate is the only trust anchor, so rustls verifies it fully.
async fn connect_tls(cfg: &Config) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = connect_plain(cfg).await?;
    let name = ServerName::try_from("ptun.local").map_err(|e| anyhow!("sni: {e}"))?;
    let tls = tls_connector(cfg.tls_ca_cert.as_deref())?.connect(name, tcp).await?;
    Ok(tls)
}

/* ------------------------------ session ------------------------------ */

type Router = Arc<std::sync::Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;

/// Frames coming off one connection's read half.
type FramRx = mpsc::Receiver<Result<Frame>>;

/// Aborts the reader task when dropped, so an idle-but-open TLS connection is
/// released as soon as the tunnel that owned it returns.
struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

/// Pump frames off the read half in a dedicated task and hand them to consumers
/// through a channel.
///
/// `read_frame` must NEVER be cancelled: it is built on `read_exact`, and
/// dropping that future after it has swallowed part of a 9-byte header loses
/// those bytes for good. The next read then starts in the middle of a payload,
/// which shows up as `unknown frame type NN` and kills the whole tunnel —
/// every stream on it dies, and an HTTP server reports exactly
/// "the request body ended before Content-Length bytes arrived".
///
/// So timers live on the consumer side, waiting on `recv` (which IS cancel
/// safe), never on the read itself.
fn spawn_reader<IO>(io: IO) -> (FramRx, AbortOnDrop)
where
    IO: AsyncRead + Unpin + Send + 'static,
{
    let mut r = io;
    let (tx, rx) = mpsc::channel::<Result<Frame>>(64);
    let h = tokio::spawn(async move {
        loop {
            let f = read_frame(&mut r).await;
            let failed = f.is_err();
            if tx.send(f).await.is_err() || failed {
                break; // consumer gone, or the link is broken
            }
        }
    });
    (rx, AbortOnDrop(Some(h)))
}

/// Next frame, or an error once the link died / the reader stopped.
async fn next_frame(rx: &mut FramRx) -> Result<Frame> {
    match rx.recv().await {
        Some(r) => r,
        None => Err(anyhow!("tunnel reader stopped")),
    }
}

/// Write frames received for one session leg into the local socket.
async fn sock_writer_task(mut sock: tokio::net::tcp::OwnedWriteHalf, mut rx: mpsc::Receiver<Vec<u8>>) {
    while let Some(b) = rx.recv().await {
        tracing::debug!(n = b.len(), "relay->sock");
        if sock.write_all(&b).await.is_err() {
            break;
        }
    }
    let _ = sock.shutdown().await;
}

/// Tunnel runtime state shared by reader loop + spawn helpers.
#[derive(Clone)]
struct Tunnel {
    cfg: Arc<Config>,
    tx: mpsc::Sender<Frame>,
    router: Router,
    next_sid: Arc<AtomicU32>,
    active: Arc<AtomicUsize>,
}

impl Tunnel {
    fn alloc_sid(&self) -> u32 {
        self.next_sid.fetch_add(2, Ordering::Relaxed) // odd ids: 1,3,5...
    }

    /// Put one local socket on the tunnel as `sid` (relay -> local direction)
    /// and hand back its read half.
    ///
    /// Registration happens BEFORE the leg's `Open` frame is queued, so data the
    /// relay sends back right after pairing the session always finds a live
    /// router entry.
    fn attach(&self, sid: u32, sock: TcpStream) -> OwnedReadHalf {
        let (rh, wh) = sock.into_split();
        let (stx, srx) = mpsc::channel::<Vec<u8>>(64);
        tokio::spawn(sock_writer_task(wh, srx));
        self.active.fetch_add(1, Ordering::Relaxed);
        self.router.lock().unwrap().insert(sid, stx);
        rh
    }

    /// Pump a local socket onto the tunnel: `Open`, then `Data`, then `Close` —
    /// all queued onto the same frame channel by one task, hence strictly in
    /// order.
    ///
    /// `Open` used to be sent from a separate task, so on the wake path (socket
    /// already sitting in the accept queue with a whole request buffered) the
    /// first `Data` frames could overtake it. The relay has no session for them
    /// yet: it silently drops those frames and closes the leg — the peer service
    /// then sees headers + a short body + EOF.
    fn pump(&self, sid: u32, mut rh: OwnedReadHalf, info: OpenInfo) {
        let tx = self.tx.clone();
        tokio::spawn(async move {
            if tx.send(Frame::open(sid, &info)).await.is_err() {
                return;
            }
            let mut buf = vec![0u8; 8 * 1024];
            loop {
                match rh.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        tracing::debug!(sid, n, "sock->relay");
                        if tx.send(Frame::data(sid, buf[..n].to_vec())).await.is_err() {
                            return;
                        }
                    }
                }
            }
            // awaited, not try_send: a dropped Close leaves the other leg hanging
            let _ = tx.send(Frame::close(sid)).await;
        });
    }

    /// Local client connected to one of our listen ports -> open an initiator leg.
    fn open_out(&self, mapping_id: &str, sock: TcpStream) {
        let sid = self.alloc_sid();
        let rh = self.attach(sid, sock);
        let info = OpenInfo { mapping: mapping_id.to_string(), sid: None, from: self.cfg.device.clone() };
        self.pump(sid, rh, info);
    }

    /// Relay says a peer wants our local target (OpenIn / Wake entry).
    fn open_in(&self, sid64: u64, mapping: &str, target: &str) {
        let t = self.clone();
        let mapping = mapping.to_string();
        let target = target.to_string();
        tokio::spawn(async move {
            let sock = match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&target)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    s
                }
                Ok(Err(e)) => {
                    let _ = t.tx.try_send(Frame::ctrl(&ControlMsg::OpenErr { sid: sid64, reason: e.to_string() }));
                    return;
                }
                Err(_) => {
                    let _ = t.tx.try_send(Frame::ctrl(&ControlMsg::OpenErr { sid: sid64, reason: "connect timeout".into() }));
                    return;
                }
            };
            let sid = t.alloc_sid();
            let info = OpenInfo { mapping, sid: Some(sid64), from: t.cfg.device.clone() };
            // attach registers the router entry first; pump then queues Open -> Data -> Close
            let rh = t.attach(sid, sock);
            t.pump(sid, rh, info);
            let _ = t.tx.try_send(Frame::ctrl(&ControlMsg::Ping)); // refresh relay activity clock
        });
    }
}

/* ------------------------------- tunnel ------------------------------ */

/// Spawn the frame writer task for one connection.
fn spawn_writer<IO>(mut w: IO) -> mpsc::Sender<Frame>
where
    IO: AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rxq) = mpsc::channel::<Frame>(256);
    tokio::spawn(async move {
        while let Some(f) = rxq.recv().await {
            if write_frame(&mut w, &f).await.is_err() {
                break;
            }
        }
    });
    tx
}

/// Pump one tunnel over the frame stream `rx`; frames leave through `tx`
/// (fed by `spawn_writer`). Returns when the link dies, the ondemand idle
/// window expires, or the heartbeat is lost.
async fn tunnel_run(
    cfg: Arc<Config>,
    mut rx: FramRx,
    tx: mpsc::Sender<Frame>,
    wake: Vec<WakeEntry>,
    slots: &[ListenerSlot],
) -> Result<()> {
    let t = Tunnel {
        cfg,
        tx: tx.clone(),
        router: Arc::new(std::sync::Mutex::new(HashMap::new())),
        next_sid: Arc::new(AtomicU32::new(1)),
        active: Arc::new(AtomicUsize::new(0)),
    };

    // forward locally queued clients as legs while this tunnel lives; the
    // task stops once this tunnel's frame channel closes. Sockets accepted
    // after that stay queued and are served by the next tunnel.
    // forward queued clients while this tunnel lives; drain tasks end when
    // the tunnel returns (sd_tx dropped -> changed() resolves with Err)
    let sd_tx = tokio::sync::watch::Sender::new(false);
    for s in slots {
        let q = s.q.clone();
        let notify = s.notify.clone();
        let mut sd = sd_tx.subscribe();
        let t = t.clone();
        let id = s.id.clone();
        tokio::spawn(async move {
            loop {
                while let Some(sock) = q.lock().unwrap().pop_front() {
                    t.open_out(&id, sock);
                }
                tokio::select! {
                    _ = sd.changed() => break,
                    _ = notify.notified() => {}
                }
            }
        });
    }

    // answer wake entries immediately
    for e in wake {
        tracing::info!(sid = e.sid, target = %e.target, "open_in (wake)");
        t.open_in(e.sid, &e.mapping, &e.target);
    }


    let hb_send = Duration::from_secs(t.cfg.heartbeat_s);
    let hb_dead = Duration::from_secs(t.cfg.heartbeat_s * 3 + 10);
    let idle_exit = Duration::from_secs(t.cfg.idle_exit_s);

    let mut last_frame = Instant::now();
    let mut next_ping = Instant::now() + hb_send;
    loop {
        let now = Instant::now();
        let idle_deadline = if t.active.load(Ordering::Relaxed) == 0 && t.cfg.mode == Mode::Ondemand {
            last_frame + idle_exit
        } else {
            last_frame + hb_dead
        };
        let deadline = next_ping.min(idle_deadline);
        let wait = deadline.saturating_duration_since(now);
        // cancelling `recv` loses nothing, unlike cancelling a read in flight
        match tokio::time::timeout(wait, next_frame(&mut rx)).await {
            Err(_) => {
                // timeout: ping tick, or tunnel deadline (idle exit / heartbeat loss)
                if next_ping <= Instant::now() && idle_deadline > Instant::now() {
                    if tx.send(Frame::ctrl(&ControlMsg::Ping)).await.is_err() {
                        return Err(anyhow!("tunnel write closed"));
                    }
                    next_ping = Instant::now() + hb_send;
                    continue;
                }
                if t.active.load(Ordering::Relaxed) == 0 && t.cfg.mode == Mode::Ondemand {
                    tracing::info!("idle: exiting tunnel, back to polling");
                    return Ok(());
                }
                return Err(anyhow!("heartbeat lost"));
            }
            Ok(Err(e)) => return Err(anyhow!("tunnel read: {e}")),
            Ok(Ok(f)) => {
                last_frame = Instant::now();
                match f.ftype {
                    FrameType::Ctrl => match f.msg().unwrap_or(ControlMsg::Pong) {
                        ControlMsg::OpenIn { sid, mapping, from, target } => {
                            tracing::info!(sid, %from, %target, %mapping, "open_in (peer request)");
                            t.open_in(sid, &mapping, &target);
                        }
                        ControlMsg::Error { code, msg } => tracing::warn!(%code, %msg, "relay error"),
                        ControlMsg::Ok | ControlMsg::Pong => {}
                        other => tracing::debug!("unexpected ctrl: {other:?}"),
                    },
                    FrameType::Data => {
                        let stx = t.router.lock().unwrap().get(&f.stream).cloned();
                        match stx {
                            Some(stx) => {
                                if stx.send(f.payload).await.is_err() {
                                    t.router.lock().unwrap().remove(&f.stream);
                                    t.active.fetch_sub(1, Ordering::Relaxed);
                                }
                            }
                            None => {
                                tracing::warn!(stream = f.stream, "data for unknown stream");
                                let _ = tx.send(Frame::close(f.stream)).await;
                            }
                        }
                    }
                    FrameType::Close => {
                        let mut router = t.router.lock().unwrap();
                        if router.remove(&f.stream).is_some() {
                            t.active.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                    FrameType::Open => tracing::warn!("unexpected Open frame from relay"),
                    // E2E key exchange: only meaningful once e2e_secret is set on
                    // both ends; without E2E support here the frame is inert.
                    FrameType::Kx => tracing::warn!(stream = f.stream, "Kx frame but e2e not enabled, ignoring"),
                }
            }
        }
    }
}

/* ------------------------------ main loop ---------------------------- */

/// Handshake + map/allow replay on a fresh (or poll-upgraded) connection.
async fn hello_and_replay(cfg: &Config, rx: &mut FramRx, tx: &mpsc::Sender<Frame>) -> Result<()> {
    let hello = ControlMsg::Hello {
        device: cfg.device.clone(),
        token: cfg.token.clone(),
        mode: cfg.mode,
        poll_interval_s: cfg.poll_interval_s.min(5),
        ver: ptun_proto::PROTO_VER,
    };
    tx.send(Frame::ctrl(&hello)).await?;
    // expect Ok
    match next_frame(rx).await? {
        f if f.ftype == FrameType::Ctrl => match f.msg()? {
            ControlMsg::Ok => {}
            ControlMsg::Error { code, msg } => return Err(anyhow!("hello rejected: {code} {msg}")),
            other => return Err(anyhow!("unexpected reply {other:?}")),
        },
        _ => return Err(anyhow!("unexpected reply frame")),
    }
    // replay registrations
    for m in &cfg.mapping {
        tx.send(Frame::ctrl(&ControlMsg::MapAdd {
            id: m.id.clone(),
            peer: m.peer.clone(),
            listen: m.listen.clone(),
            peer_target: m.peer_target.clone(),
        }))
        .await?;
    }
    for a in &cfg.allow {
        tx.send(Frame::ctrl(&ControlMsg::Allow { port: a.port.clone(), from: a.from.clone() })).await?;
    }
    Ok(())
}

/// One local listen port: accepted sockets wait in a bounded queue while the
/// tunnel is down and are opened as legs as soon as a tunnel is live.
#[derive(Clone)]
struct ListenerSlot {
    id: String,
    q: Arc<std::sync::Mutex<std::collections::VecDeque<TcpStream>>>,
    notify: Arc<tokio::sync::Notify>,
}
#[allow(deprecated)] // ring::default_provider(): fine without post-quantum
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    rustls::crypto::ring::default_provider().install_default().ok();

    let cli = Cli::parse();
    let cfg: Arc<Config> = Arc::new(toml::from_str(&std::fs::read_to_string(&cli.config)?)?);

    // bind local listeners once; sockets queue (<=16) while tunnel is down
    let mut slots = Vec::new();
    for m in &cfg.mapping {
        let l = TcpListener::bind(&m.listen)
            .await
            .map_err(|e| anyhow!("bind {} failed: {e}", m.listen))?;
        let q: Arc<std::sync::Mutex<std::collections::VecDeque<TcpStream>>> = Default::default();
        let notify = Arc::new(tokio::sync::Notify::new());
        slots.push(ListenerSlot { id: m.id.clone(), q: q.clone(), notify: notify.clone() });
        tokio::spawn(async move {
            loop {
                match l.accept().await {
                    Ok((sock, _)) => {
                        let _ = sock.set_nodelay(true);
                        let mut g = q.lock().unwrap();
                        if g.len() < 16 {
                            g.push_back(sock);
                            drop(g);
                            notify.notify_one();
                        } else {
                            drop(g);
                            tracing::warn!("accept queue full, dropping client");
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        tracing::info!(listen = %m.listen, peer = %m.peer, target = %m.peer_target, "local listener up");
    }

    if cfg.mode == Mode::Ondemand {
        // Adaptive poll cadence: 5s fast polling right after any activity
        // (wake, or a failed attempt that might succeed on retry), then a
        // ladder back to the configured quiet interval. The quiet window is
        // where the remote is statistically silent, so cheap slow polls rule.
        const LADDER: [u64; 7] = [5, 10, 20, 40, 80, 160, 300];
        let quiet = cfg.poll_interval_s.max(5); // idle ceiling (config)
        let mut rung = 0usize; // index into LADDER, clamped by quiet
        let mut prev_err = false; // so only the FIRST failure snaps to 5s
        loop {
            let started = Instant::now();
            let outcome = poll_and_serve(cfg.clone(), slots.clone()).await;
            if let Err(e) = &outcome {
                tracing::warn!("poll cycle failed: {e}");
            }
            let woke = matches!(outcome, Ok(true));
            let is_err = outcome.is_err();
            if woke {
                rung = 0; // woken: remote was here, resume fast polling
            } else if is_err && !prev_err {
                rung = 0; // first failure after a good link: retry at 5s
            } else {
                // idle, or a repeat failure during an outage: climb the ladder
                rung = (rung + 1).min(LADDER.len() - 1);
            }
            prev_err = is_err;
            let pause = LADDER[rung].min(quiet);
            tracing::debug!(pause, rung, "next poll");
            // measured from poll start so a long-lived woken tunnel does not
            // delay the next cycle; saturating so suspend cannot burst-fire
            let sleep = Duration::from_secs(pause).saturating_sub(started.elapsed());
            tokio::time::sleep(sleep).await;
        }
    } else {
        let mut backoff = 1u64;
        loop {
            match serve_always(cfg.clone(), slots.clone()).await {
                Ok(()) => {
                    tracing::info!("tunnel ended");
                    backoff = 1;
                }
                Err(e) => tracing::warn!("tunnel failed: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(backoff)).await;
            backoff = (backoff * 2).min(30);
        }
    }
}

/// always-mode: connect, handshake, run the tunnel until it dies.
async fn serve_always(cfg: Arc<Config>, slots: Vec<ListenerSlot>) -> Result<()> {
    if cfg.tls {
        // tokio-rustls 0.26 TlsStream cannot be split by reference; tokio::io::split
        // owns it in a BiLock and hands out 'static halves.
        let (r, w) = tokio::io::split(connect_tls(&cfg).await?);
        run_tunnel_on(cfg.clone(), r, w, Vec::new(), &slots).await
    } else {
        let (r, w) = connect_plain(&cfg).await?.into_split();
        run_tunnel_on(cfg.clone(), r, w, Vec::new(), &slots).await
    }
}

/// handshake + tunnel_run over one owned (read, write) half pair.
async fn run_tunnel_on<R, W>(cfg: Arc<Config>, r: R, w: W, wake: Vec<WakeEntry>, slots: &[ListenerSlot]) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let tx = spawn_writer(w);
    // the reader task owns the read half; it is never cancelled mid-frame
    let (mut rx, _reader) = spawn_reader(r);
    hello_and_replay(&cfg, &mut rx, &tx).await?;
    tunnel_run(cfg, rx, tx, wake, slots).await
}

/// ondemand: poll; if woken, reuse this connection as the tunnel.
async fn poll_and_serve(cfg: Arc<Config>, slots: Vec<ListenerSlot>) -> Result<bool> {
    if cfg.tls {
        let (r, w) = tokio::io::split(connect_tls(&cfg).await?);
        poll_and_maybe_serve(cfg, r, w, &slots).await
    } else {
        let (r, w) = connect_plain(&cfg).await?.into_split();
        poll_and_maybe_serve(cfg, r, w, &slots).await
    }
}

/// poll phase on a fresh connection; on wake, reuse it as the tunnel.
async fn poll_and_maybe_serve<R, W>(cfg: Arc<Config>, r: R, w: W, slots: &[ListenerSlot]) -> Result<bool>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let tx = spawn_writer(w);
    let (mut rx, _reader) = spawn_reader(r);
    let wake = poll_phase(&cfg, &mut rx, &tx).await?;
    match wake {
        None => Ok(false),
        Some(wake) => {
            tunnel_run(cfg, rx, tx, wake, slots).await?;
            Ok(true)
        }
    }
}

/// Hello + registrations + Poll on an already-connected stream.
/// Returns Some(entries) on wake, None on idle.
async fn poll_phase(cfg: &Config, rx: &mut FramRx, tx: &mpsc::Sender<Frame>) -> Result<Option<Vec<WakeEntry>>> {
    tx.send(Frame::ctrl(&ControlMsg::Hello {
        device: cfg.device.clone(),
        token: cfg.token.clone(),
        mode: cfg.mode,
        poll_interval_s: cfg.poll_interval_s.min(5),
        ver: ptun_proto::PROTO_VER,
    }))
    .await?;
    let mut acks = 1 + cfg.mapping.len(); // Ok for hello + Ok per MapAdd
    tx.send(Frame::ctrl(&ControlMsg::Poll)).await?;
    for a in &cfg.allow {
        tx.send(Frame::ctrl(&ControlMsg::Allow { port: a.port.clone(), from: a.from.clone() })).await?;
    }
    // wait for Wake/Idle, skipping registration acks
    loop {
        let f = tokio::time::timeout(Duration::from_secs(15), next_frame(rx)).await??;
        if f.ftype != FrameType::Ctrl {
            continue;
        }
        match f.msg()? {
            ControlMsg::Ok if acks > 0 => acks -= 1,
            ControlMsg::Idle => return Ok(None),
            ControlMsg::Wake { sessions } => {
                tracing::info!(sessions = sessions.len(), "woke by pending sessions");
                return Ok(Some(sessions));
            }
            ControlMsg::Error { code, msg } => return Err(anyhow!("poll rejected: {code} {msg}")),
            _ => {}
        }
    }
}
