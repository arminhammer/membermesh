use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use iroh::{
    Endpoint, EndpointAddr,
    endpoint::{Connection, RecvStream, SendStream},
    protocol::{AcceptError, ProtocolHandler},
};
use membermesh::core::PeerId;
use membermesh::{IrohVerifier, endpoint_id_from_peer, peer_id_from_endpoint};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tracing::{Instrument as _, debug, info_span};

use crate::{
    ClientId, DEFAULT_MAX_VSR_FRAME_BYTES, FencingToken, GroupId, OpNumber, RequestId,
    SignedVsrEnvelope, SnapshotDescriptor, VsrError, snapshot::SnapshotAssembler,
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
    StreamSnapshot {
        group_id: GroupId,
        snapshot_op: OpNumber,
        blake3_hash: [u8; 32],
        start_chunk: u32,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum StreamSnapshotHeader {
    Ready(SnapshotDescriptor),
    NotFound(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StreamSnapshotChunk {
    pub(crate) chunk_index: u32,
    pub(crate) chunk_blake3: [u8; 32],
    pub(crate) data: Vec<u8>,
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
pub(crate) type StreamSnapshotFuture =
    Pin<Box<dyn Future<Output = Option<(SnapshotDescriptor, Arc<[u8]>)>> + Send>>;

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

    fn on_stream_snapshot(
        &self,
        from: PeerId,
        group_id: GroupId,
        snapshot_op: OpNumber,
        blake3_hash: [u8; 32],
    ) -> StreamSnapshotFuture;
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

    async fn serve_connection(&self, conn: Connection) -> Result<(), VsrError> {
        let Some(handler) = self.handler.get() else {
            return Err(VsrError::Closed);
        };
        let remote_peer = peer_id_from_endpoint(conn.remote_id());
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|err| VsrError::Transport(err.to_string()))?;

        let raw = read_bounded_frame(
            &mut recv,
            self.max_frame_bytes.saturating_add(RPC_ENVELOPE_OVERHEAD),
        )
        .await?;
        let rpc: VsrRpcFrame =
            postcard::from_bytes(&raw).map_err(|err| VsrError::Decode(err.to_string()))?;

        match rpc {
            VsrRpcFrame::Protocol(env_bytes) => {
                self.metrics.record_rpc_received("protocol");
                let env = SignedVsrEnvelope::decode_and_verify(
                    &env_bytes,
                    self.max_frame_bytes,
                    &IrohVerifier,
                )?;
                if env.sender != remote_peer {
                    return Err(VsrError::InvalidSignature {
                        sender_short: remote_peer.fmt_short(),
                    });
                }
                handler.on_envelope(remote_peer, env);
                send.finish()
                    .map_err(|err| VsrError::Transport(err.to_string()))?;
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
                    .map_err(|err| VsrError::Transport(err.to_string()))?;
            }
            VsrRpcFrame::ForwardRead { linearizable } => {
                self.metrics.record_rpc_received("forward_read");
                let reply = handler.on_forward_read(remote_peer, linearizable).await;
                let encoded = encode_rpc_value(&reply)?;
                write_bounded_frame(&mut send, &encoded).await?;
                send.finish()
                    .map_err(|err| VsrError::Transport(err.to_string()))?;
            }
            VsrRpcFrame::StreamSnapshot {
                group_id,
                snapshot_op,
                blake3_hash,
                start_chunk,
            } => {
                self.metrics.record_rpc_received("stream_snapshot");
                self.handle_stream_snapshot_rpc(
                    handler.as_ref(),
                    remote_peer,
                    group_id,
                    snapshot_op,
                    blake3_hash,
                    start_chunk,
                    &mut send,
                )
                .await?;
                send.finish()
                    .map_err(|err| VsrError::Transport(err.to_string()))?;
            }
        }
        let _ = conn.closed().await;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "streams content-addressed snapshot chunks over an accepted QUIC bidirectional stream"
    )]
    async fn handle_stream_snapshot_rpc(
        &self,
        handler: &dyn VsrRpcHandler,
        remote_peer: PeerId,
        group_id: GroupId,
        snapshot_op: OpNumber,
        blake3_hash: [u8; 32],
        start_chunk: u32,
        send: &mut SendStream,
    ) -> Result<(), VsrError> {
        let Some((desc, bytes)) = handler
            .on_stream_snapshot(remote_peer, group_id, snapshot_op, blake3_hash)
            .await
        else {
            let header = encode_rpc_value(&StreamSnapshotHeader::NotFound(
                "snapshot not found or peer unauthorized".to_owned(),
            ))?;
            write_bounded_frame(send, &header).await?;
            self.metrics
                .record_snapshot_transfer("send", "not_found", 0, Duration::ZERO);
            return Ok(());
        };

        let remote_short = remote_peer.fmt_short();
        let span = info_span!(
            "membermesh.vsr.snapshot.stream",
            direction = "send",
            peer = %remote_short,
            op = desc.snapshot_op.0,
            total_bytes = desc.total_bytes,
            start_chunk
        );
        let started = Instant::now();
        let mut sent_bytes = 0_u64;

        let res: Result<(), VsrError> = async {
            let header = encode_rpc_value(&StreamSnapshotHeader::Ready(desc.clone()))?;
            write_bounded_frame(send, &header).await?;

            let total_chunks = desc.chunk_count().ok_or_else(|| {
                VsrError::CorruptSnapshot("invalid snapshot chunk count".to_owned())
            })?;
            for chunk_index in start_chunk..total_chunks {
                let expected_len = desc.expected_chunk_len(chunk_index).ok_or_else(|| {
                    VsrError::CorruptSnapshot(format!("invalid chunk index {chunk_index}"))
                })?;
                let start = usize::try_from(
                    u64::from(chunk_index)
                        .checked_mul(u64::from(desc.chunk_size))
                        .ok_or_else(|| {
                            VsrError::CorruptSnapshot("chunk offset overflow".to_owned())
                        })?,
                )
                .map_err(|_| VsrError::CorruptSnapshot("chunk offset exceeds usize".to_owned()))?;
                let end = start
                    .checked_add(expected_len)
                    .ok_or_else(|| VsrError::CorruptSnapshot("chunk end overflow".to_owned()))?;
                let slice = bytes.get(start..end).ok_or_else(|| {
                    VsrError::CorruptSnapshot("snapshot slice out of bounds".to_owned())
                })?;
                let chunk_blake3 = *blake3::hash(slice).as_bytes();
                let frame = encode_rpc_value(&StreamSnapshotChunk {
                    chunk_index,
                    chunk_blake3,
                    data: slice.to_vec(),
                })?;
                write_bounded_frame(send, &frame).await?;
                sent_bytes = sent_bytes.saturating_add(u64::try_from(slice.len()).unwrap_or(0));
            }
            Ok(())
        }
        .instrument(span)
        .await;

        let outcome = if res.is_ok() { "ok" } else { "err" };
        self.metrics
            .record_snapshot_transfer("send", outcome, sent_bytes, started.elapsed());
        res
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
    /// Returns [`VsrError`] if encoding fails, the RPC times out, or QUIC transport fails.
    pub async fn send_envelope(
        &self,
        to: PeerId,
        envelope: &SignedVsrEnvelope,
    ) -> Result<(), VsrError> {
        let env_bytes = envelope.encode(self.max_frame_bytes)?;
        let rpc_bytes = encode_rpc_value(&VsrRpcFrame::Protocol(env_bytes))?;
        let target =
            endpoint_id_from_peer(to).map_err(|err| VsrError::Transport(err.to_string()))?;
        let target_short = to.fmt_short();
        let span = info_span!("membermesh.vsr.rpc.send", kind = "protocol", target = %target_short);

        let res = async {
            let fut = async {
                let _permit = self
                    .inflight
                    .acquire()
                    .await
                    .map_err(|_| VsrError::Closed)?;
                let conn = self
                    .endpoint
                    .connect(EndpointAddr::new(target), VSR_ALPN)
                    .await
                    .map_err(|err| VsrError::Transport(err.to_string()))?;
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|err| VsrError::Transport(err.to_string()))?;
                write_bounded_frame(&mut send, &rpc_bytes).await?;
                send.finish()
                    .map_err(|err| VsrError::Transport(err.to_string()))?;
                // Wait for peer FIN so the connection isn't torn down before the frame is read.
                let _ = recv.read_to_end(16).await;
                Ok::<(), VsrError>(())
            };
            tokio::time::timeout(self.rpc_timeout, fut)
                .await
                .map_err(|_| VsrError::RpcTimeout)?
        }
        .instrument(span)
        .await;

        let outcome = match &res {
            Ok(()) => "ok",
            Err(VsrError::RpcTimeout) => "timeout",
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
    ) -> Result<ForwardProposeReply, VsrError> {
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
    ) -> Result<ForwardReadReply, VsrError> {
        let frame = VsrRpcFrame::ForwardRead { linearizable };
        self.request_rpc(to, "forward_read", &frame).await
    }

    /// Streams and verifies an out-of-band snapshot directly into an initialized [`SnapshotAssembler`],
    /// resuming from `assembler.first_missing_chunk()`.
    pub(crate) async fn pull_snapshot_stream_into(
        &self,
        to: PeerId,
        group_id: GroupId,
        assembler: &mut SnapshotAssembler,
    ) -> Result<(), VsrError> {
        let desc = assembler.descriptor().clone();
        let total_chunks = desc
            .chunk_count()
            .filter(|&c| c > 0)
            .ok_or_else(|| VsrError::CorruptSnapshot("invalid snapshot descriptor".to_owned()))?;
        let start_chunk = assembler.first_missing_chunk();
        if start_chunk >= total_chunks {
            return Ok(());
        }

        let target =
            endpoint_id_from_peer(to).map_err(|err| VsrError::Transport(err.to_string()))?;
        let target_short = to.fmt_short();
        let req_bytes = encode_rpc_value(&VsrRpcFrame::StreamSnapshot {
            group_id,
            snapshot_op: desc.snapshot_op,
            blake3_hash: desc.blake3_hash,
            start_chunk,
        })?;
        let chunk_frame_limit = usize::try_from(desc.chunk_size)
            .unwrap_or(self.max_frame_bytes)
            .max(self.max_frame_bytes)
            .saturating_add(RPC_ENVELOPE_OVERHEAD);

        let span = info_span!(
            "membermesh.vsr.snapshot.stream",
            direction = "recv",
            target = %target_short,
            op = desc.snapshot_op.0,
            total_bytes = desc.total_bytes,
            start_chunk
        );
        let started = Instant::now();
        let mut recv_bytes = 0_u64;

        let res: Result<(), VsrError> = async {
            let _permit = self
                .inflight
                .acquire()
                .await
                .map_err(|_| VsrError::Closed)?;
            let conn = tokio::time::timeout(
                self.rpc_timeout,
                self.endpoint.connect(EndpointAddr::new(target), VSR_ALPN),
            )
            .await
            .map_err(|_| VsrError::RpcTimeout)?
            .map_err(|err| VsrError::Transport(err.to_string()))?;

            let remote_peer = peer_id_from_endpoint(conn.remote_id());
            if remote_peer != to {
                return Err(VsrError::InvalidSignature {
                    sender_short: remote_peer.fmt_short(),
                });
            }

            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|err| VsrError::Transport(err.to_string()))?;
            write_bounded_frame(&mut send, &req_bytes).await?;
            send.finish()
                .map_err(|err| VsrError::Transport(err.to_string()))?;

            let header_bytes = tokio::time::timeout(
                self.rpc_timeout,
                read_bounded_frame(
                    &mut recv,
                    self.max_frame_bytes.saturating_add(RPC_ENVELOPE_OVERHEAD),
                ),
            )
            .await
            .map_err(|_| VsrError::RpcTimeout)??;
            let header: StreamSnapshotHeader = postcard::from_bytes(&header_bytes)
                .map_err(|err| VsrError::Decode(err.to_string()))?;
            let server_desc = match header {
                StreamSnapshotHeader::Ready(d) => d,
                StreamSnapshotHeader::NotFound(reason) => return Err(VsrError::Storage(reason)),
            };
            if server_desc != desc {
                return Err(VsrError::CorruptSnapshot(
                    "peer returned mismatched snapshot descriptor".to_owned(),
                ));
            }

            for _ in start_chunk..total_chunks {
                let chunk_bytes = tokio::time::timeout(
                    self.rpc_timeout,
                    read_bounded_frame(&mut recv, chunk_frame_limit),
                )
                .await
                .map_err(|_| VsrError::RpcTimeout)??;
                let chunk: StreamSnapshotChunk = postcard::from_bytes(&chunk_bytes)
                    .map_err(|err| VsrError::Decode(err.to_string()))?;
                let payload_len = u64::try_from(chunk.data.len()).unwrap_or(0);
                assembler.insert_chunk(chunk.chunk_index, chunk.chunk_blake3, chunk.data)?;
                recv_bytes = recv_bytes.saturating_add(payload_len);
            }
            Ok(())
        }
        .instrument(span)
        .await;

        let outcome = match &res {
            Ok(()) => "ok",
            Err(VsrError::RpcTimeout) => "timeout",
            Err(_) => "err",
        };
        self.metrics.record_rpc_sent("stream_snapshot", outcome);
        self.metrics
            .record_snapshot_transfer("recv", outcome, recv_bytes, started.elapsed());
        res
    }

    /// Streams, verifies, and reassembles a full snapshot matching `descriptor` over `/membermesh/vsr/1`.
    ///
    /// # Errors
    ///
    /// Returns [`VsrError`] on size limit violation, corruption, timeout, or transport failure.
    pub async fn pull_snapshot_stream(
        &self,
        to: PeerId,
        group_id: GroupId,
        descriptor: &SnapshotDescriptor,
        max_snapshot_bytes: u64,
    ) -> Result<Vec<u8>, VsrError> {
        let mut assembler =
            SnapshotAssembler::new(descriptor.clone(), max_snapshot_bytes, self.max_frame_bytes)?;
        self.pull_snapshot_stream_into(to, group_id, &mut assembler)
            .await?;
        assembler.finish()
    }

    async fn request_rpc<R: serde::de::DeserializeOwned>(
        &self,
        to: PeerId,
        kind: &'static str,
        frame: &VsrRpcFrame,
    ) -> Result<R, VsrError> {
        let encoded = encode_rpc_value(frame)?;
        let target =
            endpoint_id_from_peer(to).map_err(|err| VsrError::Transport(err.to_string()))?;
        let target_short = to.fmt_short();
        let span = info_span!("membermesh.vsr.rpc.send", kind, target = %target_short);

        let res = async {
            let fut = async {
                let _permit = self
                    .inflight
                    .acquire()
                    .await
                    .map_err(|_| VsrError::Closed)?;
                let conn = self
                    .endpoint
                    .connect(EndpointAddr::new(target), VSR_ALPN)
                    .await
                    .map_err(|err| VsrError::Transport(err.to_string()))?;
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|err| VsrError::Transport(err.to_string()))?;
                write_bounded_frame(&mut send, &encoded).await?;
                send.finish()
                    .map_err(|err| VsrError::Transport(err.to_string()))?;
                let reply_bytes = read_bounded_frame(
                    &mut recv,
                    self.max_frame_bytes.saturating_add(RPC_ENVELOPE_OVERHEAD),
                )
                .await?;
                let reply: R = postcard::from_bytes(&reply_bytes)
                    .map_err(|err| VsrError::Decode(err.to_string()))?;
                Ok::<R, VsrError>(reply)
            };
            tokio::time::timeout(self.rpc_timeout, fut)
                .await
                .map_err(|_| VsrError::RpcTimeout)?
        }
        .instrument(span)
        .await;

        let outcome = match &res {
            Ok(_) => "ok",
            Err(VsrError::RpcTimeout) => "timeout",
            Err(_) => "err",
        };
        self.metrics.record_rpc_sent(kind, outcome);
        res
    }
}

fn encode_rpc_value<T: Serialize>(value: &T) -> Result<Vec<u8>, VsrError> {
    postcard::to_allocvec(value).map_err(|err| VsrError::Encode(err.to_string()))
}

async fn read_bounded_frame(recv: &mut RecvStream, max_bytes: usize) -> Result<Vec<u8>, VsrError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|err| VsrError::Transport(err.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_bytes {
        return Err(VsrError::FrameTooLarge {
            len,
            max: max_bytes,
        });
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|err| VsrError::Transport(err.to_string()))?;
    Ok(buf)
}

async fn write_bounded_frame(send: &mut SendStream, payload: &[u8]) -> Result<(), VsrError> {
    let len_u32 = u32::try_from(payload.len()).map_err(|_| VsrError::FrameTooLarge {
        len: payload.len(),
        max: u32::MAX as usize,
    })?;
    send.write_all(&len_u32.to_be_bytes())
        .await
        .map_err(|err| VsrError::Transport(err.to_string()))?;
    send.write_all(payload)
        .await
        .map_err(|err| VsrError::Transport(err.to_string()))?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use iroh::{RelayMode, address_lookup::memory::MemoryLookup, protocol::Router};

    use super::*;
    use crate::EpochNumber;

    #[derive(Debug)]
    struct MockSnapshotHandler {
        expected_group: GroupId,
        descriptor: SnapshotDescriptor,
        bytes: Arc<[u8]>,
        serve_count: AtomicU32,
    }

    impl VsrRpcHandler for MockSnapshotHandler {
        fn on_envelope(&self, _from: PeerId, _envelope: SignedVsrEnvelope) {}

        fn on_forward_propose(
            &self,
            _from: PeerId,
            _client_id: ClientId,
            _request_id: RequestId,
            _payload: Vec<u8>,
        ) -> ForwardProposeFuture {
            Box::pin(async { ForwardProposeReply::Rejected("unused".to_owned()) })
        }

        fn on_forward_read(&self, _from: PeerId, _linearizable: bool) -> ForwardReadFuture {
            Box::pin(async { ForwardReadReply::Failed("unused".to_owned()) })
        }

        fn on_stream_snapshot(
            &self,
            _from: PeerId,
            group_id: GroupId,
            snapshot_op: OpNumber,
            blake3_hash: [u8; 32],
        ) -> StreamSnapshotFuture {
            let matched = group_id == self.expected_group
                && snapshot_op == self.descriptor.snapshot_op
                && blake3_hash == self.descriptor.blake3_hash;
            let res = if matched {
                self.serve_count.fetch_add(1, Ordering::Relaxed);
                Some((self.descriptor.clone(), Arc::clone(&self.bytes)))
            } else {
                None
            };
            Box::pin(async move { res })
        }
    }

    #[tokio::test]
    async fn resumable_snapshot_stream_resumes_from_first_missing_chunk_over_iroh() {
        let lookup = MemoryLookup::new();
        let server_ep = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .address_lookup(lookup.clone())
            .bind()
            .await
            .expect("bind server");
        let client_ep = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .address_lookup(lookup.clone())
            .bind()
            .await
            .expect("bind client");
        lookup.add_endpoint_info(server_ep.addr());
        lookup.add_endpoint_info(client_ep.addr());

        let total_len = 512 * 1024;
        let payload: Vec<u8> = (0..total_len)
            .map(|i| u8::try_from((i * 31 + 7) % 253).unwrap())
            .collect();
        let group_id = GroupId::from_label(b"resume-stream-test");
        let chunk_size = 64 * 1024;
        let desc = SnapshotDescriptor::from_bytes(
            OpNumber(12),
            EpochNumber(1),
            &payload,
            u32::try_from(chunk_size).unwrap(),
        );
        assert_eq!(desc.chunk_count(), Some(8));

        let metrics = VsrMetrics::lazy();
        let (proto, slot) =
            VsrProtocol::deferred_with_metrics(DEFAULT_MAX_VSR_FRAME_BYTES, metrics);
        let handler = Arc::new(MockSnapshotHandler {
            expected_group: group_id,
            descriptor: desc.clone(),
            bytes: Arc::from(payload.clone()),
            serve_count: AtomicU32::new(0),
        });
        let _ = slot.set(handler.clone());

        let router = Router::builder(server_ep.clone())
            .accept(VSR_ALPN, proto)
            .spawn();
        let client = VsrTransportClient::new(
            client_ep.clone(),
            DEFAULT_MAX_VSR_FRAME_BYTES,
            Duration::from_secs(5),
        );
        let server_peer = peer_id_from_endpoint(server_ep.id());

        // Pre-seed chunks 0..5 so streaming resumes starting at chunk 5 (3 remaining chunks).
        let mut assembler =
            SnapshotAssembler::new(desc.clone(), 64 * 1024 * 1024, chunk_size).expect("assembler");
        for idx in 0..5_u32 {
            let start = usize::try_from(idx).unwrap() * chunk_size;
            let end = start + chunk_size;
            let slice = payload.get(start..end).unwrap().to_vec();
            let hash = *blake3::hash(&slice).as_bytes();
            assert!(
                assembler
                    .insert_chunk(idx, hash, slice)
                    .expect("seed chunk")
            );
        }
        assert_eq!(assembler.first_missing_chunk(), 5);

        client
            .pull_snapshot_stream_into(server_peer, group_id, &mut assembler)
            .await
            .expect("resumable stream");
        assert!(assembler.is_complete());
        assert_eq!(assembler.finish().expect("verified full snapshot"), payload);
        assert_eq!(handler.serve_count.load(Ordering::Relaxed), 1);

        // Missing snapshot hash cleanly returns Err(VsrError::Storage(_)).
        let mut missing_desc = desc;
        missing_desc.blake3_hash[0] ^= 0xFF;
        let err = client
            .pull_snapshot_stream(server_peer, group_id, &missing_desc, 64 * 1024 * 1024)
            .await
            .expect_err("missing snapshot should fail");
        assert!(matches!(err, VsrError::Storage(_)));

        let _ = router.shutdown().await;
        client_ep.close().await;
    }
}
