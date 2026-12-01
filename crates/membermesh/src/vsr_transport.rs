use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr,
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};
use membermesh_core::PeerId;
use membermesh_vsr::{
    ClientId, DEFAULT_MAX_VSR_FRAME_BYTES, FencingToken, OpNumber, RequestId, SignedVsrEnvelope,
    VsrError,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tracing::{Instrument as _, debug, info_span};

use crate::{
    MemberMeshError,
    error::ExternalError,
    signer::{IrohVerifier, endpoint_id_from_peer, peer_id_from_endpoint},
    sync::{read_bounded_frame, write_bounded_frame},
    telemetry::VsrMetrics,
};

/// ALPN identifier for direct `/membermesh/vsr/1` consensus envelopes and write forwarding.
pub const VSR_ALPN: &[u8] = b"/membermesh/vsr/1";

const MAX_INFLIGHT_VSR_RPCS: usize = 32;
const RPC_ENVELOPE_OVERHEAD: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum VsrRpcFrame {
    Protocol(Vec<u8>),
    ForwardPropose {
        client_id: ClientId,
        request_id: RequestId,
        payload: Vec<u8>,
    },
    ForwardRead {
        linearizable: bool,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum ForwardProposeReply {
    Committed { op: OpNumber, token: FencingToken },
    Redirect { primary: Option<PeerId> },
    Rejected(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum ForwardReadReply {
    Ready(FencingToken),
    Redirect { primary: Option<PeerId> },
    Failed(String),
}

pub(crate) type ForwardProposeFuture = Pin<Box<dyn Future<Output = ForwardProposeReply> + Send>>;
pub(crate) type ForwardReadFuture = Pin<Box<dyn Future<Output = ForwardReadReply> + Send>>;

pub(crate) trait VsrRpcHandler: Send + Sync + std::fmt::Debug + 'static {
    fn on_envelope(&self, from: PeerId, envelope: SignedVsrEnvelope);

    fn on_forward_propose(
        &self,
        from: PeerId,
        client_id: ClientId,
        request_id: RequestId,
        payload: Vec<u8>,
    ) -> ForwardProposeFuture;

    fn on_forward_read(&self, from: PeerId, linearizable: bool) -> ForwardReadFuture;
}

/// [`iroh::protocol::ProtocolHandler`] serving `/membermesh/vsr/1` VSR replication and client forwarding.
#[derive(Clone, Debug)]
pub struct VsrProtocol {
    handler: Arc<OnceLock<Arc<dyn VsrRpcHandler>>>,
    max_frame_bytes: usize,
    metrics: VsrMetrics,
}

impl VsrProtocol {
    pub(crate) fn deferred_with_metrics(
        max_frame_bytes: usize,
        metrics: VsrMetrics,
    ) -> (Self, Arc<OnceLock<Arc<dyn VsrRpcHandler>>>) {
        let cell = Arc::new(OnceLock::new());
        let proto = Self {
            handler: Arc::clone(&cell),
            max_frame_bytes: max_frame_bytes.max(DEFAULT_MAX_VSR_FRAME_BYTES),
            metrics,
        };
        (proto, cell)
    }

    async fn serve_connection(&self, conn: Connection) -> Result<(), MemberMeshError> {
        let Some(handler) = self.handler.get() else {
            return Err(MemberMeshError::Closed);
        };
        let remote_peer = peer_id_from_endpoint(conn.remote_id());
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|err| MemberMeshError::Transport(ExternalError::from_display(err)))?;

        let raw = read_bounded_frame(
            &mut recv,
            self.max_frame_bytes.saturating_add(RPC_ENVELOPE_OVERHEAD),
        )
        .await?;
        let rpc: VsrRpcFrame = postcard::from_bytes(&raw)
            .map_err(|err| MemberMeshError::Vsr(VsrError::Decode(err.to_string())))?;

        match rpc {
            VsrRpcFrame::Protocol(env_bytes) => {
                self.metrics.record_rpc_received("protocol");
                let env = SignedVsrEnvelope::decode_and_verify(
                    &env_bytes,
                    self.max_frame_bytes,
                    &IrohVerifier,
                )?;
                if env.sender != remote_peer {
                    return Err(MemberMeshError::Vsr(VsrError::InvalidSignature {
                        sender_short: remote_peer.fmt_short(),
                    }));
                }
                handler.on_envelope(remote_peer, env);
                send.finish()
                    .map_err(|err| MemberMeshError::Transport(ExternalError::from_display(err)))?;
            }
            VsrRpcFrame::ForwardPropose {
                client_id,
                request_id,
                payload,
            } => {
                self.metrics.record_rpc_received("forward_propose");
                let reply = handler
                    .on_forward_propose(remote_peer, client_id, request_id, payload)
                    .await;
                let encoded = encode_rpc_value(&reply)?;
                write_bounded_frame(&mut send, &encoded).await?;
                send.finish()
                    .map_err(|err| MemberMeshError::Transport(ExternalError::from_display(err)))?;
            }
            VsrRpcFrame::ForwardRead { linearizable } => {
                self.metrics.record_rpc_received("forward_read");
                let reply = handler.on_forward_read(remote_peer, linearizable).await;
                let encoded = encode_rpc_value(&reply)?;
                write_bounded_frame(&mut send, &encoded).await?;
                send.finish()
                    .map_err(|err| MemberMeshError::Transport(ExternalError::from_display(err)))?;
            }
        }
        let _ = conn.closed().await;
        Ok(())
    }
}

impl ProtocolHandler for VsrProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote_short = peer_id_from_endpoint(connection.remote_id()).fmt_short();
        let span = info_span!("membermesh.vsr.rpc.accept", remote = %remote_short);
        async move {
            if let Err(err) = self.serve_connection(connection).await {
                debug!("vsr stream rejected/closed: {err}");
            }
            Ok(())
        }
        .instrument(span)
        .await
    }
}

/// Direct QUIC RPC client for `/membermesh/vsr/1` consensus frames and write/read forwarding.
#[derive(Clone, Debug)]
pub struct VsrTransportClient {
    endpoint: Endpoint,
    max_frame_bytes: usize,
    rpc_timeout: Duration,
    inflight: Arc<Semaphore>,
    metrics: VsrMetrics,
}

impl VsrTransportClient {
    /// Creates a new VSR QUIC transport client bound to `endpoint`.
    #[must_use]
    pub fn new(endpoint: Endpoint, max_frame_bytes: usize, rpc_timeout: Duration) -> Self {
        Self {
            endpoint,
            max_frame_bytes,
            rpc_timeout,
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_VSR_RPCS)),
            metrics: VsrMetrics::lazy(),
        }
    }

    pub(crate) fn with_metrics(mut self, metrics: VsrMetrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// Sends a signed [`SignedVsrEnvelope`] directly to peer `to` over `/membermesh/vsr/1`.
    ///
    /// # Errors
    ///
    /// Returns [`MemberMeshError`] if encoding fails, the RPC times out, or QUIC transport fails.
    pub async fn send_envelope(
        &self,
        to: PeerId,
        envelope: &SignedVsrEnvelope,
    ) -> Result<(), MemberMeshError> {
        let env_bytes = envelope.encode(self.max_frame_bytes)?;
        let rpc_bytes = encode_rpc_value(&VsrRpcFrame::Protocol(env_bytes))?;
        let target = endpoint_id_from_peer(to)?;
        let target_short = to.fmt_short();
        let span = info_span!("membermesh.vsr.rpc.send", kind = "protocol", target = %target_short);

        let res = async {
            let fut = async {
                let _permit = self
                    .inflight
                    .acquire()
                    .await
                    .map_err(|_| MemberMeshError::Closed)?;
                let conn = self
                    .endpoint
                    .connect(EndpointAddr::new(target), VSR_ALPN)
                    .await
                    .map_err(|err| MemberMeshError::Transport(ExternalError::from_display(err)))?;
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|err| MemberMeshError::Transport(ExternalError::from_display(err)))?;
                write_bounded_frame(&mut send, &rpc_bytes).await?;
                send.finish()
                    .map_err(|err| MemberMeshError::Transport(ExternalError::from_display(err)))?;
                // Wait for peer FIN so the connection isn't torn down before the frame is read.
                let _ = recv.read_to_end(16).await;
                Ok::<(), MemberMeshError>(())
            };
            tokio::time::timeout(self.rpc_timeout, fut)
                .await
                .map_err(|_| MemberMeshError::RpcTimeout)?
        }
        .instrument(span)
        .await;

        let outcome = match &res {
            Ok(()) => "ok",
            Err(MemberMeshError::RpcTimeout) => "timeout",
            Err(_) => "err",
        };
        self.metrics.record_rpc_sent("protocol", outcome);
        res
    }

    pub(crate) async fn forward_propose(
        &self,
        to: PeerId,
        client_id: ClientId,
        request_id: RequestId,
        payload: Vec<u8>,
    ) -> Result<ForwardProposeReply, MemberMeshError> {
        let frame = VsrRpcFrame::ForwardPropose {
            client_id,
            request_id,
            payload,
        };
        self.request_rpc(to, "forward_propose", &frame).await
    }

    pub(crate) async fn forward_read(
        &self,
        to: PeerId,
        linearizable: bool,
    ) -> Result<ForwardReadReply, MemberMeshError> {
        let frame = VsrRpcFrame::ForwardRead { linearizable };
        self.request_rpc(to, "forward_read", &frame).await
    }

    async fn request_rpc<R: serde::de::DeserializeOwned>(
        &self,
        to: PeerId,
        kind: &'static str,
        frame: &VsrRpcFrame,
    ) -> Result<R, MemberMeshError> {
        let encoded = encode_rpc_value(frame)?;
        let target = endpoint_id_from_peer(to)?;
        let target_short = to.fmt_short();
        let span = info_span!("membermesh.vsr.rpc.send", kind, target = %target_short);

        let res = async {
            let fut = async {
                let _permit = self
                    .inflight
                    .acquire()
                    .await
                    .map_err(|_| MemberMeshError::Closed)?;
                let conn = self
                    .endpoint
                    .connect(EndpointAddr::new(target), VSR_ALPN)
                    .await
                    .map_err(|err| MemberMeshError::Transport(ExternalError::from_display(err)))?;
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|err| MemberMeshError::Transport(ExternalError::from_display(err)))?;
                write_bounded_frame(&mut send, &encoded).await?;
                send.finish()
                    .map_err(|err| MemberMeshError::Transport(ExternalError::from_display(err)))?;
                let reply_bytes = read_bounded_frame(
                    &mut recv,
                    self.max_frame_bytes.saturating_add(RPC_ENVELOPE_OVERHEAD),
                )
                .await?;
                let reply: R = postcard::from_bytes(&reply_bytes)
                    .map_err(|err| MemberMeshError::Vsr(VsrError::Decode(err.to_string())))?;
                Ok::<R, MemberMeshError>(reply)
            };
            tokio::time::timeout(self.rpc_timeout, fut)
                .await
                .map_err(|_| MemberMeshError::RpcTimeout)?
        }
        .instrument(span)
        .await;

        let outcome = match &res {
            Ok(_) => "ok",
            Err(MemberMeshError::RpcTimeout) => "timeout",
            Err(_) => "err",
        };
        self.metrics.record_rpc_sent(kind, outcome);
        res
    }
}

fn encode_rpc_value<T: Serialize>(value: &T) -> Result<Vec<u8>, MemberMeshError> {
    postcard::to_allocvec(value)
        .map_err(|err| MemberMeshError::Vsr(VsrError::Encode(err.to_string())))
}
