//! ptun wire protocol: framed multiplexing over one byte stream (TCP or TLS).
//!
//! Frame layout: `[type:u8][stream:u32 BE][len:u32 BE][payload]`
//! - stream 0 carries `Ctrl` JSON messages.
//! - `Open` frames introduce a new session leg on the sender's connection;
//!   the stream id in the frame belongs to the sender's namespace.
//! - `Data`/`Close` reference the stream id on *that* leg's connection.
//! Flow control = bounded mpsc queues per connection + TCP backpressure.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const HDR_LEN: usize = 9;
pub const MAX_PAYLOAD: usize = 16 * 1024;
pub const PROTO_VER: u32 = 1;
/// Size of a `Kx` frame payload (one X25519 public key).
pub const KX_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Ctrl = 1,
    Open = 2,
    Data = 3,
    Close = 4,
    /// End-to-end key-exchange frame between the two agents (relay merely
    /// routes it like Data). Payload is exactly `KX_LEN` bytes: an X25519
    /// public key. It is opaque to the relay and never carries app data.
    Kx = 5,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(FrameType::Ctrl),
            2 => Ok(FrameType::Open),
            3 => Ok(FrameType::Data),
            4 => Ok(FrameType::Close),
            5 => Ok(FrameType::Kx),
            other => Err(anyhow!("unknown frame type {other}")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Frame {
    pub ftype: FrameType,
    pub stream: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn ctrl(msg: &ControlMsg) -> Self {
        Self { ftype: FrameType::Ctrl, stream: 0, payload: serde_json::to_vec(msg).expect("serialize ctrl") }
    }
    pub fn open(stream: u32, info: &OpenInfo) -> Self {
        Self { ftype: FrameType::Open, stream, payload: serde_json::to_vec(info).expect("serialize open") }
    }
    pub fn data(stream: u32, buf: Vec<u8>) -> Self {
        Self { ftype: FrameType::Data, stream, payload: buf }
    }
    pub fn close(stream: u32) -> Self {
        Self { ftype: FrameType::Close, stream, payload: Vec::new() }
    }
    pub fn kx(stream: u32, pub_key: &[u8]) -> Self {
        Self { ftype: FrameType::Kx, stream, payload: pub_key.to_vec() }
    }
    pub fn msg(&self) -> Result<ControlMsg> {
        Ok(serde_json::from_slice(&self.payload)?)
    }
    pub fn info(&self) -> Result<OpenInfo> {
        Ok(serde_json::from_slice(&self.payload)?)
    }
}

pub async fn write_frame<W>(w: &mut W, f: &Frame) -> Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    if f.payload.len() > MAX_PAYLOAD {
        return Err(anyhow!("payload too large: {}", f.payload.len()));
    }
    let mut hdr = [0u8; HDR_LEN];
    hdr[0] = f.ftype as u8;
    hdr[1..5].copy_from_slice(&f.stream.to_be_bytes());
    hdr[5..9].copy_from_slice(&(f.payload.len() as u32).to_be_bytes());
    w.write_all(&hdr).await?;
    if !f.payload.is_empty() {
        w.write_all(&f.payload).await?;
    }
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R>(r: &mut R) -> Result<Frame>
where
    R: AsyncReadExt + Unpin,
{
    let mut hdr = [0u8; HDR_LEN];
    r.read_exact(&mut hdr).await?;
    let ftype = FrameType::from_u8(hdr[0])?;
    let stream = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(anyhow!("frame length {len} exceeds cap"));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(Frame { ftype, stream, payload })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Always,
    Ondemand,
}

/// Payload of an `Open` frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenInfo {
    pub mapping: String,
    /// Set on the responder (target-side) leg: relay session being answered.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sid: Option<u64>,
    pub from: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeEntry {
    pub sid: u64,
    pub mapping: String,
    pub from: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ControlMsg {
    // agent -> relay
    Hello {
        device: String,
        token: String,
        mode: Mode,
        poll_interval_s: u64,
        ver: u32,
    },
    Poll,
    MapAdd {
        id: String,
        peer: String,
        listen: String,
        peer_target: String,
    },
    MapDel {
        id: String,
    },
    Allow {
        port: String,
        from: String,
    },
    Ping,
    /// Target side failed to connect its local service (answer to OpenIn).
    OpenErr {
        sid: u64,
        reason: String,
    },
    // relay -> agent
    Ok,
    Error {
        code: String,
        msg: String,
    },
    Pong,
    Idle,
    Wake {
        sessions: Vec<WakeEntry>,
    },
    /// Notify target-side agent to dial its local target and open a leg.
    OpenIn {
        sid: u64,
        mapping: String,
        from: String,
        target: String,
    },
}
