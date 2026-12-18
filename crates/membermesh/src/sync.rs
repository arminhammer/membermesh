use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use crate::core::{
    ControlMessage, DEFAULT_MAX_CONTROL_BYTES, PeerId, decode_control, encode_control,
};
use iroh::{
    Endpoint, EndpointAddr, EndpointId,
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};
use tracing::{Instrument as _, debug, info_span};

use crate::{
    RpcError,
    signer::{endpoint_id_from_peer, peer_id_from_endpoint},
    telemetry::{MeshMetrics, control_method_label},
};

/// ALPN identifier for `membermesh` direct QUIC probes and Push/Pull anti-entropy sync.
pub const SYNC_ALPN: &[u8] = b"/membermesh/1";

/// Boxed future returned by an inbound [`ControlHandler`].
pub type ControlFuture = Pin<Box<dyn Future<Output = Option<ControlMessage>> + Send>>;

/// Async callback handling inbound [`ControlMessage`] RPCs received over `/membermesh/1`.
pub trait ControlHandler: Send + Sync + std::fmt::Debug + 'static {
    /// Handles a single decoded request from `from`, returning an optional response frame.
    fn handle(&self, from: PeerId, msg: ControlMessage) -> ControlFuture;
}

#[derive(Clone, Debug)]
enum HandlerSlot {
    Bound(Arc<dyn ControlHandler>),
    Deferred(Arc<OnceLock<Arc<dyn ControlHandler>>>),
}

impl HandlerSlot {
    fn get(&self) -> Option<&Arc<dyn ControlHandler>> {
        match self {
            Self::Bound(h) => Some(h),
            Self::Deferred(cell) => cell.get(),
        }
    }
}

/// [`iroh::protocol::ProtocolHandler`] serving `/membermesh/1` direct SWIM probes and Push/Pull sync.
#[derive(Clone, Debug)]
pub struct ControlProtocol {
    handler: HandlerSlot,
    max_control_bytes: usize,
    metrics: MeshMetrics,
}

impl ControlProtocol {
    /// Creates a new [`ControlProtocol`] delegating inbound requests to `handler`.
    #[must_use]
    pub fn new(handler: Arc<dyn ControlHandler>) -> Self {
        Self {
            handler: HandlerSlot::Bound(handler),
            max_control_bytes: DEFAULT_MAX_CONTROL_BYTES,
            metrics: MeshMetrics::noop(),
        }
    }

    pub(crate) fn deferred_with_metrics(
        metrics: MeshMetrics,
    ) -> (Self, Arc<OnceLock<Arc<dyn ControlHandler>>>) {
        let cell = Arc::new(OnceLock::new());
        let proto = Self {
            handler: HandlerSlot::Deferred(Arc::clone(&cell)),
            max_control_bytes: DEFAULT_MAX_CONTROL_BYTES,
            metrics,
        };
        (proto, cell)
    }

    /// Overrides the maximum accepted control/sync frame size in bytes.
    #[must_use]
    pub const fn with_max_control_bytes(mut self, max_control_bytes: usize) -> Self {
        self.max_control_bytes = max_control_bytes;
        self
    }

    /// Reads one length-prefixed frame, dispatches to `handler`, and writes any reply frame.
    async fn serve_connection(&self, conn: Connection) -> Result<(), RpcError> {
        let Some(handler) = self.handler.get() else {
            return Err(RpcError::closed());
        };
        let from = peer_id_from_endpoint(conn.remote_id());
        let (mut send, mut recv) = conn.accept_bi().await.map_err(RpcError::transport)?;

        let frame = read_bounded_frame(&mut recv, self.max_control_bytes).await?;
        let msg = decode_control(&frame, self.max_control_bytes)?;
        let method = control_method_label(&msg);
        self.metrics.record_rpc_received(method);
        if let Some(reply) = handler.handle(from, msg).await {
            let encoded = encode_control(&reply, self.max_control_bytes)?;
            write_bounded_frame(&mut send, &encoded).await?;
        }
        send.finish().map_err(RpcError::transport)?;
        let _ = conn.closed().await;
        Ok(())
    }
}

impl ProtocolHandler for ControlProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote_short = peer_id_from_endpoint(connection.remote_id()).fmt_short();
        let span = info_span!("membermesh.rpc.accept", remote = %remote_short);
        async move {
            if let Err(err) = self.serve_connection(connection).await {
                debug!("control stream rejected/closed: {err}");
            }
            Ok(())
        }
        .instrument(span)
        .await
    }
}

/// Direct QUIC RPC client for `/membermesh/1` control messages and Push/Pull sync.
#[derive(Clone, Debug)]
pub struct ControlClient {
    endpoint: Endpoint,
    max_control_bytes: usize,
    rpc_timeout: Duration,
    metrics: MeshMetrics,
}

impl ControlClient {
    /// Creates a new [`ControlClient`] bound to `endpoint`.
    #[must_use]
    pub fn new(endpoint: Endpoint, rpc_timeout: Duration) -> Self {
        Self {
            endpoint,
            max_control_bytes: DEFAULT_MAX_CONTROL_BYTES,
            rpc_timeout,
            metrics: MeshMetrics::noop(),
        }
    }

    pub(crate) fn with_metrics(mut self, metrics: MeshMetrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// Overrides the maximum encoded frame size in bytes.
    #[must_use]
    pub const fn with_max_control_bytes(mut self, max_control_bytes: usize) -> Self {
        self.max_control_bytes = max_control_bytes;
        self
    }

    /// Sends a one-way [`ControlMessage`] (such as `Ping`, `Ack`, `Nack`) to `to`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError`] on key conversion, timeout, encoding, or QUIC error.
    pub async fn send_one_way(&self, to: PeerId, msg: &ControlMessage) -> Result<(), RpcError> {
        let target = endpoint_id_from_peer(to)?;
        self.send_one_way_addr(EndpointAddr::new(target), msg).await
    }

    /// Sends a one-way [`ControlMessage`] to an explicit [`EndpointAddr`].
    ///
    /// # Errors
    ///
    /// Returns [`RpcError`] on timeout, encoding, or QUIC error.
    pub async fn send_one_way_addr(
        &self,
        addr: impl Into<EndpointAddr>,
        msg: &ControlMessage,
    ) -> Result<(), RpcError> {
        let method = control_method_label(msg);
        let addr = addr.into();
        let target_short = peer_id_from_endpoint(addr.id).fmt_short();
        let span = info_span!("membermesh.rpc.request", method, target = %target_short);
        let started = Instant::now();
        let encoded = encode_control(msg, self.max_control_bytes)?;
        let res = async {
            let fut = async {
                let conn = self
                    .endpoint
                    .connect(addr, SYNC_ALPN)
                    .await
                    .map_err(RpcError::transport)?;
                let (mut send, _recv) = conn.open_bi().await.map_err(RpcError::transport)?;
                write_bounded_frame(&mut send, &encoded).await?;
                send.finish().map_err(RpcError::transport)?;
                Ok::<(), RpcError>(())
            };
            tokio::time::timeout(self.rpc_timeout, fut)
                .await
                .map_err(RpcError::timeout)?
        }
        .instrument(span)
        .await;
        let outcome = rpc_outcome_label(&res);
        self.metrics
            .record_rpc_sent(method, outcome, started.elapsed());
        res
    }

    /// Sends raw pre-framed bytes (used in tests for malformed/oversized frame checks) and awaits a reply.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError`] on transport failure or timeout.
    pub async fn request_raw(
        &self,
        to: EndpointId,
        raw_frame_body: &[u8],
    ) -> Result<Vec<u8>, RpcError> {
        let fut = async {
            let conn = self
                .endpoint
                .connect(to, SYNC_ALPN)
                .await
                .map_err(RpcError::transport)?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(RpcError::transport)?;
            write_bounded_frame(&mut send, raw_frame_body).await?;
            send.finish().map_err(RpcError::transport)?;
            read_bounded_frame(&mut recv, self.max_control_bytes).await
        };
        tokio::time::timeout(self.rpc_timeout, fut)
            .await
            .map_err(RpcError::timeout)?
    }

    /// Executes a request/response [`ControlMessage`] exchange (such as `Ping` -> `Ack` or `PushPullSync`).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError`] on key conversion, timeout, encoding/decoding, or QUIC error.
    pub async fn request(
        &self,
        to: PeerId,
        msg: &ControlMessage,
    ) -> Result<ControlMessage, RpcError> {
        let target = endpoint_id_from_peer(to)?;
        self.request_addr(EndpointAddr::new(target), msg).await
    }

    /// Executes a request/response [`ControlMessage`] exchange against an explicit [`EndpointAddr`].
    ///
    /// # Errors
    ///
    /// Returns [`RpcError`] on timeout, encoding/decoding, or QUIC error.
    pub async fn request_addr(
        &self,
        addr: impl Into<EndpointAddr>,
        msg: &ControlMessage,
    ) -> Result<ControlMessage, RpcError> {
        let method = control_method_label(msg);
        let addr = addr.into();
        let target_short = peer_id_from_endpoint(addr.id).fmt_short();
        let span = info_span!("membermesh.rpc.request", method, target = %target_short);
        let started = Instant::now();
        let encoded = encode_control(msg, self.max_control_bytes)?;
        let res = async {
            let fut = async {
                let conn = self
                    .endpoint
                    .connect(addr, SYNC_ALPN)
                    .await
                    .map_err(RpcError::transport)?;
                let (mut send, mut recv) = conn.open_bi().await.map_err(RpcError::transport)?;
                write_bounded_frame(&mut send, &encoded).await?;
                send.finish().map_err(RpcError::transport)?;
                let reply_bytes = read_bounded_frame(&mut recv, self.max_control_bytes).await?;
                let reply = decode_control(&reply_bytes, self.max_control_bytes)?;
                Ok::<ControlMessage, RpcError>(reply)
            };
            tokio::time::timeout(self.rpc_timeout, fut)
                .await
                .map_err(RpcError::timeout)?
        }
        .instrument(span)
        .await;
        let outcome = rpc_outcome_label(&res);
        self.metrics
            .record_rpc_sent(method, outcome, started.elapsed());
        res
    }
}

const fn rpc_outcome_label<T>(res: &Result<T, RpcError>) -> &'static str {
    match res {
        Ok(_) => "ok",
        Err(err) if err.is_timeout() => "timeout",
        Err(_) => "err",
    }
}

async fn read_bounded_frame(
    recv: &mut iroh::endpoint::RecvStream,
    max_bytes: usize,
) -> Result<Vec<u8>, RpcError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(RpcError::transport)?;
    // A length that does not fit `usize` is over any limit.
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len > max_bytes {
        return Err(crate::core::WireError::frame_too_large(len, max_bytes).into());
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(RpcError::transport)?;
    Ok(buf)
}

async fn write_bounded_frame(
    send: &mut iroh::endpoint::SendStream,
    payload: &[u8],
) -> Result<(), RpcError> {
    let len_u32 = u32::try_from(payload.len()).map_err(|err| {
        crate::core::WireError::frame_too_large(
            payload.len(),
            usize::try_from(u32::MAX).unwrap_or(usize::MAX),
        )
        .caused_by(err)
    })?;
    send.write_all(&len_u32.to_be_bytes())
        .await
        .map_err(RpcError::transport)?;
    send.write_all(payload).await.map_err(RpcError::transport)?;
    Ok(())
}
