//! relayd — the VPS relay/signaling daemon for ptun (M1: always + ondemand).
//!
//! One TCP port. Agents connect outward, authenticate, register mappings and
//! allow-lists; sessions are switched in-memory between two agent legs.
//! Ondemand devices poll; inbound sessions queue (pending) until the next poll.
//!
//! Concurrency rule: the global `State` lock is held ONLY for bookkeeping —
//! every channel send / drain runs as a `Job` after the lock is dropped.

use anyhow::Result;
use clap::Parser;
use ptun_proto::{
    read_frame, write_frame, ControlMsg, Frame, FrameType, Mode, OpenInfo, WakeEntry,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex};

/* ------------------------------ config ------------------------------ */

#[derive(Debug, Deserialize)]
struct Config {
    listen: String,
    #[serde(default)]
    tls: bool,
    #[serde(default = "d_pending")]
    pending_timeout_s: u64,
    #[serde(default = "d_hb")]
    heartbeat_s: u64,
    #[serde(default)]
    device: Vec<DeviceCfg>,
    /// Inclusive peer_target port range auto-whitelisted for every registered
    /// device. Defaults to 8000-8999; set both to 0 to disable.
    #[serde(default = "d_auto_from")]
    auto_allow_from: u16,
    #[serde(default = "d_auto_to")]
    auto_allow_to: u16,
    /// TLS material; default = `relayd.crt` / `relayd.key` next to the config file.
    #[serde(default)]
    tls_cert: Option<String>,
    #[serde(default)]
    tls_key: Option<String>,
}
fn d_pending() -> u64 {
    90
}
fn d_hb() -> u64 {
    30
}
fn d_auto_from() -> u16 {
    8000
}
fn d_auto_to() -> u16 {
    8999
}

#[derive(Debug, Deserialize)]
struct DeviceCfg {
    id: String,
    token: String,
    #[serde(default = "d_mode")]
    mode: Mode,
    #[serde(default = "d_pi")]
    poll_interval_s: u64,
}
fn d_mode() -> Mode {
    Mode::Always
}
fn d_pi() -> u64 {
    60
}

#[derive(Parser)]
#[command(name = "relayd")]
struct Cli {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    listen: Option<String>,
    #[arg(long)]
    no_tls: bool,
}

/* ------------------------------- state ------------------------------ */

#[derive(Clone)]
struct Online {
    conn_id: u64,
    tx: mpsc::Sender<Frame>,
}

#[derive(Clone)]
struct Mapping {
    peer: String,
    listen: String,
    peer_target: String,
}

struct Dev {
    token_hash: String,
    mode: Mode,
    poll_interval_s: u64,
    last_poll: Option<Instant>,
    mappings: HashMap<String, Mapping>,
    allows: HashSet<(String, String)>, // (from_device, port)
    online: Option<Online>,
}

#[derive(Clone)]
struct Leg {
    dev: String,
    stream: u32,
}

struct Session {
    sid: u64,
    from_dev: String,
    mapping_id: String,
    target_dev: String,
    leg_a: Leg,
    leg_b: Option<Leg>,
    buf_a2b: VecDeque<Frame>,
    buf_b2a: VecDeque<Frame>,
    bytes_a2b: usize,
    bytes_b2a: usize,
    delivered: bool, // OpenIn/Wake already pushed to target
    created: Instant,
}

struct State {
    devices: HashMap<String, Dev>,
    sessions: HashMap<u64, Session>,
    by_leg: HashMap<(String, u32), u64>,
    next_sid: u64,
    next_conn: u64,
    auto_allow_from: u16,
    auto_allow_to: u16,
}

type Sh = Arc<Mutex<State>>;

const BUF_CAP: usize = 4096; // buffered frames per direction while awaiting peer
const BUF_BYTES_CAP: usize = 32 * 1024 * 1024; // ... and the byte ceiling behind it
const STALE_FACTOR: u64 = 3;
/// Extract the port from a `host:port` peer_target and test it against the
/// auto-allow range. Bracketed IPv6 (`[::1]:8080`) parses correctly too.
fn port_in_range(target: &str, from: u16, to: u16) -> bool {
    target
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .map(|p| (from..=to).contains(&p))
        .unwrap_or(false)
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}
fn sha256_hex_bytes(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex::encode(h.finalize())
}

/// Load the TLS certificate/key pair (DER) from disk, generating and persisting
/// a self-signed pair when either file is missing. Agents pin this certificate,
/// so it must stay byte-stable across restarts.
fn load_or_create_cert(cert_path: &std::path::Path, key_path: &std::path::Path) -> Result<(Vec<u8>, Vec<u8>)> {
    if let (Ok(cert), Ok(key)) = (std::fs::read(cert_path), std::fs::read(key_path)) {
        tracing::info!(cert_sha256 = %sha256_hex_bytes(&cert), "reusing persisted TLS identity");
        return Ok((cert, key));
    }
    let key = rcgen::KeyPair::generate()?; // PKCS#8 DER
    let mut params = rcgen::CertificateParams::new(vec!["ptun.local".to_string()])?;
    // Anchor the validity window on the current time (not the UNIX epoch) with a
    // day of backward skew, otherwise a pinned client rejects the cert as expired.
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(24);
    params.not_after = now + time::Duration::days(3650);
    let cert = params.self_signed(&key)?; // DER
    let cert_der = cert.der().to_vec();
    let key_der = key.serialize_der();
    std::fs::write(cert_path, &cert_der)
        .map_err(|e| anyhow::anyhow!("write {}: {e}", cert_path.display()))?;
    std::fs::write(key_path, &key_der)
        .map_err(|e| anyhow::anyhow!("write {}: {e}", key_path.display()))?;
    chmod600(key_path);
    tracing::info!(cert = %cert_path.display(), key = %key_path.display(), "generated new self-signed TLS identity");
    Ok((cert_der, key_der))
}

#[cfg(unix)]
fn chmod600(p: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn chmod600(_p: &std::path::Path) {}

fn tx_of(st: &State, dev: &str) -> Option<mpsc::Sender<Frame>> {
    st.devices.get(dev).and_then(|d| d.online.as_ref()).map(|o| o.tx.clone())
}

fn drop_session(st: &mut State, sid: u64) -> Option<Session> {
    let s = st.sessions.remove(&sid)?;
    if st.by_leg.get(&(s.leg_a.dev.clone(), s.leg_a.stream)) == Some(&sid) {
        st.by_leg.remove(&(s.leg_a.dev.clone(), s.leg_a.stream));
    }
    if let Some(b) = &s.leg_b {
        if st.by_leg.get(&(b.dev.clone(), b.stream)) == Some(&sid) {
            st.by_leg.remove(&(b.dev.clone(), b.stream));
        }
    }
    Some(s)
}

/// Deferred side effects, executed with the state lock released.
enum Job {
    Send(mpsc::Sender<Frame>, Frame),
    Drain { sid: u64, a2b: bool, tx: mpsc::Sender<Frame> },
}

async fn run_jobs(sh: &Sh, jobs: Vec<Job>) {
    for j in jobs {
        match j {
            Job::Send(t, f) => {
                let _ = t.send(f).await;
            }
            Job::Drain { sid, a2b, tx } => drain(sh, sid, a2b, tx).await,
        }
    }
}

/// Drain buffered frames of one session direction into `tx`, preserving order.
async fn drain(sh: &Sh, sid: u64, a2b: bool, tx: mpsc::Sender<Frame>) {
    loop {
        let mut batch = Vec::new();
        {
            let mut st = sh.lock().await;
            match st.sessions.get_mut(&sid) {
                Some(s) if s.leg_b.is_some() => {
                    // Rewrite stream to the peer's stream id before sending.
                    // a2b: frames buffered from A carry A's stream; B expects B's stream.
                    let peer_stream = if a2b {
                        match s.leg_b.as_ref() { Some(l) => l.stream, None => break }
                    } else {
                        s.leg_a.stream
                    };
                    let (buf, bytes) = if a2b { (&mut s.buf_a2b, &mut s.bytes_a2b) } else { (&mut s.buf_b2a, &mut s.bytes_b2a) };
                    while let Some(mut f) = buf.pop_front() {
                        *bytes -= f.payload.len();
                        f.stream = peer_stream;
                        batch.push(f);
                        if batch.len() >= 64 {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        if batch.is_empty() {
            break;
        }
        tracing::debug!(sid, a2b, n = batch.len(), "drain batch");
        for f in batch {
            if tx.send(f).await.is_err() {
                return;
            }
        }
    }
}

/* ---------------------------- connection ---------------------------- */

async fn writer_task<W: AsyncWriteExt + Unpin + Send + 'static>(mut w: W, mut rx: mpsc::Receiver<Frame>) {
    while let Some(f) = rx.recv().await {
        if write_frame(&mut w, &f).await.is_err() {
            break;
        }
    }
}

async fn handle_conn<R, W>(mut r: R, w: W, sh: Sh, cfg: Arc<Config>)
where
    R: AsyncReadExt + Unpin + Send,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    let (tx, rxq) = mpsc::channel::<Frame>(256);
    tokio::spawn(writer_task(w, rxq));

    // ---- hello ----
    let f = match tokio::time::timeout(Duration::from_secs(10), read_frame(&mut r)).await {
        Ok(Ok(f)) if f.ftype == FrameType::Ctrl => f,
        _ => return,
    };
    let (device, token) = match f.msg() {
        Ok(ControlMsg::Hello { device, token, .. }) => (device, token),
        _ => return,
    };
    let (mode, conn_id, poll_interval) = {
        let mut st = sh.lock().await;
        let conn_id = st.next_conn;
        st.next_conn += 1;
        let mode = {
            let d = match st.devices.get_mut(&device) {
                Some(d) if d.token_hash == sha256_hex(&token) => d,
                _ => {
                    drop(st);
                    let _ = tx.send(Frame::ctrl(&ControlMsg::Error { code: "auth".into(), msg: "bad device/token".into() })).await;
                    return;
                }
            };
            d.last_poll = Some(Instant::now());
            d.online = Some(Online { conn_id, tx: tx.clone() });
            d.mode
        };
        (mode, conn_id, st.devices.get(&device).map(|d| d.poll_interval_s).unwrap_or(60))
    };
    let _ = tx.send(Frame::ctrl(&ControlMsg::Ok)).await;
    tracing::info!(device = %device, mode = ?mode, conn = conn_id, "agent online");

    let hb = Duration::from_secs(cfg.heartbeat_s * 3 + 10);
    // An ondemand agent keeps serving the woken tunnel on this very connection,
    // so the read timeout must tolerate its heartbeat period: 30s of slack
    // against a 30s heartbeat was a coin flip on every ping tick, and a dropped
    // connection kills every stream on it (truncated request bodies downstream).
    let idle_ondemand = Duration::from_secs(
        poll_interval
            .saturating_mul(3)
            .saturating_add(10)
            .max(cfg.heartbeat_s.saturating_mul(2).saturating_add(10)),
    );
    loop {
        let idle_to = if mode == Mode::Always { hb } else { idle_ondemand };
        let f = match tokio::time::timeout(idle_to, read_frame(&mut r)).await {
            Ok(Ok(f)) => f,
            Ok(Err(_)) | Err(_) => break,
        };

        let mut jobs: Vec<Job> = Vec::new();
        {
            let mut st = sh.lock().await;

            match f.ftype {
                FrameType::Ctrl => match f.msg().unwrap_or(ControlMsg::Pong) {
                    ControlMsg::Ping => jobs.push(Job::Send(tx.clone(), Frame::ctrl(&ControlMsg::Pong))),
                    ControlMsg::Poll => {
                        let entries = if mode == Mode::Ondemand {
                            st.devices.get_mut(&device).unwrap().last_poll = Some(Instant::now());
                            let sids: Vec<u64> = st
                                .sessions
                                .iter()
                                .filter(|(_, s)| s.target_dev == device && !s.delivered)
                                .map(|(k, _)| *k)
                                .collect();
                            let mut es = Vec::new();
                            for sid in sids {
                                let entry = {
                                    let s = &st.sessions[&sid];
                                    st.devices
                                        .get(&s.from_dev)
                                        .and_then(|d| d.mappings.get(&s.mapping_id))
                                        .map(|m| WakeEntry {
                                            sid,
                                            mapping: s.mapping_id.clone(),
                                            from: s.from_dev.clone(),
                                            target: m.peer_target.clone(),
                                        })
                                };
                                if let Some(e) = entry {
                                    st.sessions.get_mut(&sid).unwrap().delivered = true;
                                    es.push(e);
                                }
                            }
                            es
                        } else {
                            Vec::new()
                        };
                        let msg = if entries.is_empty() { ControlMsg::Idle } else { ControlMsg::Wake { sessions: entries } };
                        jobs.push(Job::Send(tx.clone(), Frame::ctrl(&msg)));
                    }
                    ControlMsg::MapAdd { id, peer, listen, peer_target } => {
                        st.devices.get_mut(&device).unwrap().mappings.insert(id, Mapping { peer, listen, peer_target });
                        jobs.push(Job::Send(tx.clone(), Frame::ctrl(&ControlMsg::Ok)));
                    }
                    ControlMsg::MapDel { id } => {
                        st.devices.get_mut(&device).unwrap().mappings.remove(&id);
                    }
                    ControlMsg::Allow { port, from } => {
                        st.devices.get_mut(&device).unwrap().allows.insert((from, port));
                    }
                    ControlMsg::OpenErr { sid, reason } => {
                        tracing::warn!(device = %device, sid, %reason, "target open failed");
                        if let Some(s) = drop_session(&mut st, sid) {
                            if let Some(t) = tx_of(&st, &s.leg_a.dev) {
                                jobs.push(Job::Send(t, Frame::close(s.leg_a.stream)));
                            }
                        }
                    }
                    ControlMsg::Hello { .. }
                    | ControlMsg::Pong
                    | ControlMsg::Idle
                    | ControlMsg::Wake { .. }
                    | ControlMsg::OpenIn { .. }
                    | ControlMsg::Error { .. }
                    | ControlMsg::Ok => {}
                },
                FrameType::Open => {
                    let info = match f.info() {
                        Ok(i) => i,
                        Err(_) => continue,
                    };
                    match info.sid {
                        None => open_initiator(&mut st, &device, f.stream, info, &tx, &mut jobs),
                        Some(rsid) => open_responder(&mut st, &device, f.stream, rsid, &tx, &mut jobs),
                    }
                }
                // Kx frames are end-to-end key exchange between the agents;
                // the relay only routes them, exactly like Data.
                FrameType::Data | FrameType::Kx => {
                    if let Some((sid, a2b, ptx)) = route_data(&mut st, &device, &f) {
                        match ptx {
                            Some(t) => jobs.push(Job::Drain { sid, a2b, tx: t }),
                            None => {} // stays buffered while awaiting peer
                        }
                    } else {
                        // No session for this stream yet: the leg's Open has not
                        // arrived (or the session is gone) and the data is lost.
                        tracing::warn!(%device, stream = f.stream, "data/kx before open or for dead leg, dropping leg");
                        jobs.push(Job::Send(tx.clone(), Frame::close(f.stream)));
                    }
                }
                FrameType::Close => {
                    for (d, strm) in close_stream(&mut st, &device, f.stream) {
                        if let Some(t) = tx_of(&st, &d) {
                            jobs.push(Job::Send(t, Frame::close(strm)));
                        }
                    }
                }
            }
            drop(st);
        }
        run_jobs(&sh, jobs).await;
    }

    // ---- connection died: deregister + session cleanup ----
    let mut jobs: Vec<Job> = Vec::new();
    {
        let mut st = sh.lock().await;
        if let Some(d) = st.devices.get_mut(&device) {
            if d.online.as_ref().map(|o| o.conn_id) == Some(conn_id) {
                d.online = None;
            }
        }
        let doomed: Vec<u64> = st
            .sessions
            .iter()
            .filter(|(_, s)| s.leg_a.dev == device || s.leg_b.as_ref().map(|l| l.dev == device).unwrap_or(false))
            .map(|(k, _)| *k)
            .collect();
        for sid in doomed {
            if let Some(s) = drop_session(&mut st, sid) {
                let peers: Vec<(String, u32)> = vec![(s.leg_a.dev.clone(), s.leg_a.stream)]
                    .into_iter()
                    .chain(s.leg_b.as_ref().map(|l| (l.dev.clone(), l.stream)))
                    .filter(|(d, _)| *d != device)
                    .collect();
                for (d, strm) in peers {
                    if let Some(t) = tx_of(&st, &d) {
                        jobs.push(Job::Send(t, Frame::close(strm)));
                    }
                }
            }
        }
        // pending sessions delivered to this conn but never paired: arm again
        for (_, s) in st.sessions.iter_mut() {
            if s.target_dev == device && s.delivered && s.leg_b.is_none() {
                s.delivered = false;
            }
        }
        tracing::info!(device = %device, conn = conn_id, "agent offline");
    }
    run_jobs(&sh, jobs).await;
}

/// A-side opened a leg (a local client connected to owner's listen port).
fn open_initiator(
    st: &mut State,
    dev: &str,
    stream: u32,
    info: OpenInfo,
    tx: &mpsc::Sender<Frame>,
    jobs: &mut Vec<Job>,
) {
    let m = match st.devices.get(dev).and_then(|d| d.mappings.get(&info.mapping)) {
        Some(m) => m.clone(),
        None => {
            jobs.push(Job::Send(tx.clone(), Frame::close(stream)));
            return;
        }
    };
    let target = m.peer.clone();
    let (aa_from, aa_to) = (st.auto_allow_from, st.auto_allow_to);
    // Any peer_target whose port falls in the auto-allow range (default
    // 8000-8999) is whitelisted for every registered device, with no [[allow]]
    // entry required on either side.
    let auto_ok = port_in_range(&m.peer_target, aa_from, aa_to);
    let deny = match st.devices.get(&target) {
        None => Some("unknown_peer"),
        Some(t) => {
            if !auto_ok && !t.allows.contains(&(dev.to_string(), m.peer_target.clone())) {
                Some("denied")
            } else if t.online.is_none() {
                let stale = t
                    .last_poll
                    .map(|p| p.elapsed() > Duration::from_secs(t.poll_interval_s * STALE_FACTOR))
                    .unwrap_or(true);
                if t.mode == Mode::Ondemand && !stale {
                    None // reachable at the next poll
                } else {
                    Some("peer_unreachable")
                }
            } else {
                None
            }
        }
    };
    if let Some(code) = deny {
        tracing::warn!(%dev, %target, mapping = %info.mapping, %code, "open denied");
        jobs.push(Job::Send(tx.clone(), Frame::close(stream)));
        jobs.push(Job::Send(
            tx.clone(),
            Frame::ctrl(&ControlMsg::Error { code: code.into(), msg: format!("mapping {}", info.mapping) }),
        ));
        return;
    }
    let sid = st.next_sid;
    st.next_sid += 1;
    st.sessions.insert(
        sid,
        Session {
            sid,
            from_dev: dev.to_string(),
            mapping_id: info.mapping.clone(),
            target_dev: target.clone(),
            leg_a: Leg { dev: dev.to_string(), stream },
            leg_b: None,
            buf_a2b: VecDeque::new(),
            buf_b2a: VecDeque::new(),
            bytes_a2b: 0,
            bytes_b2a: 0,
            delivered: false,
            created: Instant::now(),
        },
    );
    st.by_leg.insert((dev.to_string(), stream), sid);
    if let Some(t) = tx_of(st, &target) {
        st.sessions.get_mut(&sid).unwrap().delivered = true;
        jobs.push(Job::Send(
            t,
            Frame::ctrl(&ControlMsg::OpenIn { sid, mapping: info.mapping.clone(), from: dev.to_string(), target: m.peer_target.clone() }),
        ));
    }
    tracing::info!(sid, from = %dev, target = %target, mapping = %info.mapping, "session opened");
}

/// B-side answered an OpenIn/Wake: complete the pair, schedule buffer flush.
fn open_responder(
    st: &mut State,
    dev: &str,
    stream: u32,
    rsid: u64,
    tx: &mpsc::Sender<Frame>,
    jobs: &mut Vec<Job>,
) {
    let ok = match st.sessions.get_mut(&rsid) {
        Some(s) if s.target_dev == dev && s.leg_b.is_none() => {
            s.leg_b = Some(Leg { dev: dev.to_string(), stream });
            s.delivered = true;
            st.by_leg.insert((dev.to_string(), stream), rsid);
            true
        }
        _ => false,
    };
    if !ok {
        tracing::warn!(sid = rsid, device = %dev, "answer to unknown/complete session");
        jobs.push(Job::Send(
            tx.clone(),
            Frame::ctrl(&ControlMsg::Error { code: "session_gone".into(), msg: rsid.to_string() }),
        ));
        return;
    }
    tracing::info!(sid = rsid, device = %dev, stream, "session paired");
    if let Some(t) = tx_of(st, dev) {
        jobs.push(Job::Drain { sid: rsid, a2b: true, tx: t });
    }
}

fn route_data(st: &mut State, dev: &str, f: &Frame) -> Option<(u64, bool, Option<mpsc::Sender<Frame>>)> {
    let sid = *st.by_leg.get(&(dev.to_string(), f.stream))?;
    let s = st.sessions.get_mut(&sid)?;
    let a2b = s.leg_a.dev == dev && s.leg_a.stream == f.stream;
    let b2a = s.leg_b.as_ref().map(|l| l.dev == dev && l.stream == f.stream).unwrap_or(false);
    if a2b {
        if s.buf_a2b.len() >= BUF_CAP || s.bytes_a2b + f.payload.len() > BUF_BYTES_CAP {
            tracing::warn!(sid, dev, dir = "a2b", frames = s.buf_a2b.len(), bytes = s.bytes_a2b, "relay buffer overflow, dropping leg");
            return None; // overflow -> caller closes the leg
        }
        s.bytes_a2b += f.payload.len();
        s.buf_a2b.push_back(f.clone());
    } else if b2a {
        if s.buf_b2a.len() >= BUF_CAP || s.bytes_b2a + f.payload.len() > BUF_BYTES_CAP {
            tracing::warn!(sid, dev, dir = "b2a", frames = s.buf_b2a.len(), bytes = s.bytes_b2a, "relay buffer overflow, dropping leg");
            return None;
        }
        s.bytes_b2a += f.payload.len();
        s.buf_b2a.push_back(f.clone());
    } else {
        return None;
    }
    let tx = if a2b { s.leg_b.as_ref().map(|l| l.dev.clone()) } else { Some(s.leg_a.dev.clone()) }.and_then(|d| tx_of(st, &d));
    Some((sid, a2b, tx))
}

/// Close one leg; returns the other leg(s) of the same session to close too.
fn close_stream(st: &mut State, dev: &str, stream: u32) -> Vec<(String, u32)> {
    let sid = match st.by_leg.get(&(dev.to_string(), stream)) {
        Some(k) => *k,
        None => return Vec::new(),
    };
    let s = match drop_session(st, sid) {
        Some(s) => s,
        None => return Vec::new(),
    };
    vec![(s.leg_a.dev.clone(), s.leg_a.stream)]
        .into_iter()
        .chain(s.leg_b.as_ref().map(|l| (l.dev.clone(), l.stream)))
        .filter(|(d, sm)| !(d == dev && *sm == stream))
        .collect()
}

/* ------------------------------ sweeper ------------------------------ */

async fn sweeper(sh: Sh, cfg: Arc<Config>) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut jobs: Vec<Job> = Vec::new();
        {
            let mut st = sh.lock().await;
            let timeout = Duration::from_secs(cfg.pending_timeout_s);
            let expired: Vec<u64> = st
                .sessions
                .iter()
                .filter(|(_, s)| s.leg_b.is_none() && s.created.elapsed() > timeout)
                .map(|(k, _)| *k)
                .collect();
            for sid in expired {
                if let Some(s) = drop_session(&mut st, sid) {
                    tracing::warn!(sid, from = %s.from_dev, target = %s.target_dev, "pending timeout");
                    if let Some(t) = tx_of(&st, &s.from_dev) {
                        jobs.push(Job::Send(t.clone(), Frame::close(s.leg_a.stream)));
                        jobs.push(Job::Send(
                            t,
                            Frame::ctrl(&ControlMsg::Error { code: "peer_unreachable".into(), msg: "target did not wake in time".into() }),
                        ));
                    }
                }
            }
        }
        run_jobs(&sh, jobs).await;
    }
}

/* -------------------------------- main ------------------------------- */

#[allow(deprecated)] // ring::default_provider()/ServerConfig::builder(): fine without post-quantum
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    rustls::crypto::ring::default_provider().install_default().ok();

    let cli = Cli::parse();
    let mut cfg: Config = toml::from_str(&std::fs::read_to_string(&cli.config)?)?;
    if let Some(l) = cli.listen {
        cfg.listen = l;
    }
    if cli.no_tls {
        cfg.tls = false;
    }
    let acceptor = if cfg.tls {
        // Persisted self-signed identity: agents pin this cert, so the key/cert
        // pair must survive restarts (regenerating it breaks every pinned agent).
        let (cert_path, key_path) = match (&cfg.tls_cert, &cfg.tls_key) {
            (Some(c), Some(k)) => (PathBuf::from(c), PathBuf::from(k)),
            _ => {
                let dir = cli.config.parent().unwrap_or(std::path::Path::new(".")).to_path_buf();
                (dir.join("relayd.crt"), dir.join("relayd.key"))
            }
        };
        let (cert_der, key_der) = load_or_create_cert(&cert_path, &key_path)?;
        tracing::info!(
            cert = %cert_path.display(),
            key = %key_path.display(),
            cert_sha256 = %sha256_hex_bytes(&cert_der),
            "TLS identity loaded (agents pin this certificate)"
        );
        let sc = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der)],
                rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                    key_der,
                )),
            )?;
        Some(tokio_rustls::TlsAcceptor::from(Arc::new(sc)))
    } else {
        None
    };

    let mut devices = HashMap::new();
    for d in &cfg.device {
        devices.insert(
            d.id.clone(),
            Dev {
                token_hash: sha256_hex(&d.token),
                mode: d.mode,
                poll_interval_s: d.poll_interval_s,
                last_poll: None,
                mappings: HashMap::new(),
                allows: HashSet::new(),
                online: None,
            },
        );
    }
    let cfg = Arc::new(cfg);
    let sh: Sh = Arc::new(Mutex::new(State {
        devices,
        sessions: HashMap::new(),
        by_leg: HashMap::new(),
        next_sid: 1,
        next_conn: 1,
        auto_allow_from: cfg.auto_allow_from,
        auto_allow_to: cfg.auto_allow_to,
    }));
    tokio::spawn(sweeper(sh.clone(), cfg.clone()));

    let listener = TcpListener::bind(&cfg.listen).await?;
    tracing::info!(listen = %cfg.listen, tls = cfg.tls, "relayd listening");
    loop {
        let (tcp, peer) = listener.accept().await?;
        let sh = sh.clone();
        let cfg = cfg.clone();
        let acc = acceptor.clone();
        tokio::spawn(async move {
            match acc {
                Some(acc) => match acc.accept(tcp).await {
                    Ok(tls) => {
                        // TlsStream cannot be split by reference; tokio::io::split
                        // owns it in a BiLock, giving 'static halves we can spawn on.
                        let (r, w) = tokio::io::split(tls);
                        handle_conn(r, w, sh, cfg).await;
                    }
                    Err(e) => tracing::debug!(%peer, "tls accept failed: {e}"),
                },
                None => {
                    let (r, w) = tcp.into_split();
                    handle_conn(r, w, sh, cfg).await;
                }
            };
        });
    }
}
