use std::sync::Arc;

use iroh_metrics::{Counter, MetricsGroup, MetricsGroupSet};

/// Metrics tracked for the relay server
#[derive(Debug, Default, MetricsGroup)]
#[metrics(name = "relayserver")]
#[non_exhaustive]
pub struct Metrics {
    /*
     * Metrics about packets
     */
    /// Bytes sent to a client in [`RelayToClientDatagram`] or [`RelayToClientDatagramBatch`] frames.
    ///
    /// [`RelayToClientDatagram`]: crate::protos::common::FrameType::RelayToClientDatagram
    /// [`RelayToClientDatagramBatch`]: crate::protos::common::FrameType::RelayToClientDatagramBatch
    #[metrics(help = "Number of bytes sent.")]
    pub bytes_sent: Counter,
    /// Bytes received from a client in [`ClientToRelayDatagram`] or [`ClientToRelayDatagramBatch`] frames.
    ///
    /// [`ClientToRelayDatagram`]: crate::protos::common::FrameType::ClientToRelayDatagram
    /// [`ClientToRelayDatagramBatch`]: crate::protos::common::FrameType::ClientToRelayDatagramBatch
    #[metrics(help = "Number of bytes received.")]
    pub bytes_recv: Counter,

    /// [`RelayToClientDatagram`] or [`RelayToClientDatagramBatch`] frames successfully fed
    /// to a WebSocket before the batch flush, or individual segments sent over UDP.
    ///
    /// [`RelayToClientDatagram`]: crate::protos::common::FrameType::RelayToClientDatagram
    /// [`RelayToClientDatagramBatch`]: crate::protos::common::FrameType::RelayToClientDatagramBatch
    #[metrics(help = "Number of 'send' packets relayed.")]
    pub send_packets_sent: Counter,
    /// [`ClientToRelayDatagram`] or [`ClientToRelayDatagramBatch`] frames received from a client.
    ///
    /// [`ClientToRelayDatagram`]: crate::protos::common::FrameType::ClientToRelayDatagram
    /// [`ClientToRelayDatagramBatch`]: crate::protos::common::FrameType::ClientToRelayDatagramBatch
    #[metrics(help = "Number of 'send' packets received.")]
    pub send_packets_recv: Counter,
    /// ember: forwarding drops, split by reason below. Count one per frame until UDP
    /// segmentation, then one per segment. Closed queues and failed batch flushes
    /// are tracked separately and excluded from this total.
    #[metrics(help = "Number of 'send' packets dropped.")]
    pub send_packets_dropped: Counter,
    /// Frames dropped because the destination is not connected.
    pub send_packets_dropped_no_client: Counter,
    /// Frames dropped because the destination's queue is full.
    pub send_packets_dropped_queue_full: Counter,
    /// Frames dropped after waiting too long in the destination's queue.
    pub send_packets_dropped_queue_expired: Counter,
    /// Frames dropped because feeding the WebSocket sink failed.
    pub send_packets_dropped_write_failed: Counter,
    /// Frames dropped before segmentation because the UDP peer has no known address.
    pub send_packets_dropped_udp_no_addr: Counter,
    /// UDP segments dropped because they exceed the relay's datagram size limit.
    pub send_packets_dropped_udp_too_large: Counter,
    /// UDP segments dropped because sending to the peer failed.
    pub send_packets_dropped_udp_send_failed: Counter,

    /// Forwarding attempts rejected by a closed destination queue.
    pub send_queue_closed: Counter,
    /// Failed WebSocket batch flushes. Frames fed to the sink already count as sent.
    pub send_flush_failed: Counter,

    /// Intended to count sent frames other than datagrams, but currently unused (never incremented).
    #[metrics(help = "Number of packets sent that were not 'send' packets")]
    pub other_packets_sent: Counter,
    /// Intended to count received frames other than datagrams, but currently unused (never incremented).
    #[metrics(help = "Number of packets received that were not 'send' packets")]
    pub other_packets_recv: Counter,
    /// Intended to count dropped frames other than datagrams, but currently unused (never incremented).
    #[metrics(help = "Number of times, non-send packet was dropped.")]
    pub other_packets_dropped: Counter,

    /// Number of [`FrameType::Ping`](crate::protos::common::FrameType::Ping) frames received from a client.
    #[metrics(help = "Number of times the server has received a Ping from a client.")]
    pub got_ping: Counter,
    /// Number of [`FrameType::Pong`](crate::protos::common::FrameType::Pong) frames sent to a client.
    #[metrics(help = "Number of times the server has sent a Pong to a client.")]
    pub sent_pong: Counter,
    /// Intended to count received frames with an unrecognized [`FrameType`](crate::protos::common::FrameType),
    /// but currently unused (never incremented).
    #[metrics(help = "Number of unknown frames sent to this server.")]
    pub unknown_frames: Counter,

    /// Number of bytes received from client connection which have been rate-limited.
    pub bytes_rx_ratelimited_total: Counter,
    /// Number of client connections which have had any frames rate-limited.
    pub conns_rx_ratelimited_total: Counter,

    /*
     * Metrics about peers
     */
    /// Number of times this server has accepted a connection.
    pub accepts: Counter,
    /// Number of times a client connection was disconnected.
    ///
    /// Incremented once per connection, paired with [`Self::accepts`].
    #[metrics(help = "Number of clients that have then disconnected.")]
    pub disconnects: Counter,

    /// Number of unique client keys per day
    pub unique_client_keys: Counter,

    /// Number of times a client was moved into the inactive state.
    ///
    /// A client becomes inactive when a new client connects with the same endpoint id. An inactive
    /// client can still send messages, but won't receive anything. If the currently-active client
    /// disconnects, and if there are inactive clients, the most-recent inactive client becomes
    /// active again.
    ///
    /// The number of inactive clients at any time is `clients_inactive_added` - `clients_inactive_removed`.
    pub clients_inactive_added: Counter,

    /// Number of times a client was removed from the inactive state.
    ///
    /// This is increased whenever a client disconnects while being inactive, or if a client is upgraded to be
    /// active again (happens only when the currently-active client for that endpoint id disconnects).
    ///
    /// See [`Self::clients_inactive_added`] for details on when a client becomes inactive.
    pub clients_inactive_removed: Counter,

    // TODO: only important stat that we cannot track right now
    // pub average_queue_duration:
    //
    /// ember: bytes of datagrams received over the relay's UDP way (also counted in `bytes_recv`).
    pub udp_bytes_recv: Counter,

    /// ember: bytes of datagrams sent over the relay's UDP way (also counted in `bytes_sent`).
    pub udp_bytes_sent: Counter,

    /// Number of incoming QAD connections.
    ///
    /// After completion, each is counted in either `qad_incoming_error` or `qad_connections`.
    ///
    /// Thus the number of inflight incomings is `qad_incoming` - `qad_incoming_error` - `qad_connections`.
    pub qad_incoming: Counter,

    /// Number of QAD QUIC connections that aborted before completing the handshake.
    pub qad_incoming_error: Counter,

    /// Number of accepted QAD QUIC connections.
    ///
    /// The number of active connections is `qad_connections` - `qad_connections_closed`.
    pub qad_connections: Counter,

    /// Number of QAD QUIC connections that disconnected after being accepted.
    pub qad_connections_closed: Counter,

    /// Number of QAD QUIC connections that disconnected after being accepted, with an error.
    ///
    /// The number is *included* in `qad_connections_closed` (not in addition to).
    pub qad_connections_errored: Counter,

    /// Number of accepted HTTP(S) connections.
    ///
    /// The number of active connections at any time is `http_connections` - `http_connections_closed`
    pub http_connections: Counter,

    /// Number of terminated HTTP(S) connections.
    pub http_connections_closed: Counter,

    /// Number of HTTP(S) connections that terminated with an error.
    ///
    /// The number is *included* in `http_connections_closed` (not in addition to).
    pub http_connections_errored: Counter,

    /*
     * Metrics about signed access tokens (the relay binary's `access.signed_token`)
     */
    /// Connections that presented a valid signed access token.
    pub access_token_valid: Counter,
    /// Connections that presented no access token.
    pub access_token_missing: Counter,
    /// Connections that presented an access token that did not verify (bad signature, expired,
    /// issued for another endpoint, malformed).
    pub access_token_invalid: Counter,
    /// Connections denied for want of a valid access token (only while it is enforced).
    pub access_token_denied: Counter,

    /*
     * ember: what the relay's traffic is made of, for attributing it (observation only).
     *
     * Each closed client connection is counted once, in one of eight: how long it lived (`lt1s`, `1s_10s`,
     * `10s_60s`, `ge60s`) and whether it relayed any datagram either way (`fwd`) or none (`idle`: a probe, a
     * handshake that went nowhere, a connection kept alive with pings only). Their sum is `disconnects`.
     */
    /// Closed connections that lived less than a second and relayed datagrams.
    pub conns_closed_lt1s_fwd: Counter,
    /// Closed connections that lived less than a second and relayed nothing.
    pub conns_closed_lt1s_idle: Counter,
    /// Closed connections that lived 1 to 10 seconds and relayed datagrams.
    pub conns_closed_1s_10s_fwd: Counter,
    /// Closed connections that lived 1 to 10 seconds and relayed nothing.
    pub conns_closed_1s_10s_idle: Counter,
    /// Closed connections that lived 10 to 60 seconds and relayed datagrams.
    pub conns_closed_10s_60s_fwd: Counter,
    /// Closed connections that lived 10 to 60 seconds and relayed nothing.
    pub conns_closed_10s_60s_idle: Counter,
    /// Closed connections that lived a minute or more and relayed datagrams.
    pub conns_closed_ge60s_fwd: Counter,
    /// Closed connections that lived a minute or more and relayed nothing.
    pub conns_closed_ge60s_idle: Counter,

    /*
     * ember: datagram frames received from clients to be relayed (`send_packets_recv`), by the size of one datagram
     * in them (the segment size of a batch): keep-alives, ACKs and other control below 128 bytes, full QUIC packets
     * above 1200. Each frame counts once in `recv_frames_*`, its bytes in `recv_bytes_*`.
     */
    /// Datagram frames received whose datagrams are at most 128 bytes.
    pub recv_frames_le128: Counter,
    /// Datagram frames received whose datagrams are 129 to 512 bytes.
    pub recv_frames_le512: Counter,
    /// Datagram frames received whose datagrams are 513 to 1200 bytes.
    pub recv_frames_le1200: Counter,
    /// Datagram frames received whose datagrams are over 1200 bytes.
    pub recv_frames_gt1200: Counter,
    /// Bytes of the datagram frames received whose datagrams are at most 128 bytes.
    pub recv_bytes_le128: Counter,
    /// Bytes of the datagram frames received whose datagrams are 129 to 512 bytes.
    pub recv_bytes_le512: Counter,
    /// Bytes of the datagram frames received whose datagrams are 513 to 1200 bytes.
    pub recv_bytes_le1200: Counter,
    /// Bytes of the datagram frames received whose datagrams are over 1200 bytes.
    pub recv_bytes_gt1200: Counter,
}

/// ember: each forwarding drop counted in the original total has exactly one reason.
#[derive(Debug)]
pub(super) enum DropReason {
    NoClient,
    QueueFull,
    QueueExpired,
    WriteFailed,
    UdpNoAddr,
    UdpTooLarge,
    UdpSendFailed,
}

impl Metrics {
    #[inline]
    pub(super) fn record_send_drop(&self, reason: DropReason) {
        let counter = match reason {
            DropReason::NoClient => &self.send_packets_dropped_no_client,
            DropReason::QueueFull => &self.send_packets_dropped_queue_full,
            DropReason::QueueExpired => &self.send_packets_dropped_queue_expired,
            DropReason::WriteFailed => &self.send_packets_dropped_write_failed,
            DropReason::UdpNoAddr => &self.send_packets_dropped_udp_no_addr,
            DropReason::UdpTooLarge => &self.send_packets_dropped_udp_too_large,
            DropReason::UdpSendFailed => &self.send_packets_dropped_udp_send_failed,
        };
        self.send_packets_dropped.inc();
        counter.inc();
    }

    #[cfg(test)]
    pub(super) fn assert_send_drops(&self, expected: u64) {
        assert_eq!(self.send_packets_dropped.get(), expected);
        let reasons = self.send_packets_dropped_no_client.get()
            + self.send_packets_dropped_queue_full.get()
            + self.send_packets_dropped_queue_expired.get()
            + self.send_packets_dropped_write_failed.get()
            + self.send_packets_dropped_udp_no_addr.get()
            + self.send_packets_dropped_udp_too_large.get()
            + self.send_packets_dropped_udp_send_failed.get();
        assert_eq!(reasons, expected);
    }

    /// ember: counts a datagram frame received from a client by the size of one datagram in it.
    pub(crate) fn record_recv_datagrams(&self, datagrams: &crate::protos::relay::Datagrams) {
        let len = datagrams.contents.len();
        let one = datagrams
            .segment_size
            .map_or(len, |size| usize::from(size.get()).min(len));
        let (frames, bytes) = match one {
            0..=128 => (&self.recv_frames_le128, &self.recv_bytes_le128),
            129..=512 => (&self.recv_frames_le512, &self.recv_bytes_le512),
            513..=1200 => (&self.recv_frames_le1200, &self.recv_bytes_le1200),
            _ => (&self.recv_frames_gt1200, &self.recv_bytes_gt1200),
        };
        frames.inc();
        bytes.inc_by(len as u64);
    }

    /// ember: counts a closed client connection by how long it lived and whether it relayed datagrams.
    pub(crate) fn record_conn_closed(&self, lived: std::time::Duration, forwarded: bool) {
        let secs = lived.as_secs_f64();
        let counter = match (secs, forwarded) {
            (s, true) if s < 1.0 => &self.conns_closed_lt1s_fwd,
            (s, false) if s < 1.0 => &self.conns_closed_lt1s_idle,
            (s, true) if s < 10.0 => &self.conns_closed_1s_10s_fwd,
            (s, false) if s < 10.0 => &self.conns_closed_1s_10s_idle,
            (s, true) if s < 60.0 => &self.conns_closed_10s_60s_fwd,
            (s, false) if s < 60.0 => &self.conns_closed_10s_60s_idle,
            (_, true) => &self.conns_closed_ge60s_fwd,
            (_, false) => &self.conns_closed_ge60s_idle,
        };
        counter.inc();
    }
}

/// All metrics tracked in the relay server.
#[derive(Debug, Default, Clone, MetricsGroupSet)]
#[metrics(name = "relay")]
#[non_exhaustive]
pub struct RelayMetrics {
    /// Metrics tracked for the relay server.
    pub server: Arc<Metrics>,
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroU16, time::Duration};

    use bytes::Bytes;

    use super::Metrics;
    use crate::protos::relay::Datagrams;

    fn datagrams(len: usize, segment: Option<u16>) -> Datagrams {
        Datagrams {
            ecn: None,
            segment_size: segment.and_then(NonZeroU16::new),
            contents: Bytes::from(vec![0u8; len]),
        }
    }

    #[test]
    fn recv_datagrams_are_bucketed_by_one_datagram_size() {
        let m = Metrics::default();
        for len in [0, 1, 128] {
            m.record_recv_datagrams(&datagrams(len, None));
        }
        m.record_recv_datagrams(&datagrams(129, None));
        m.record_recv_datagrams(&datagrams(512, None));
        m.record_recv_datagrams(&datagrams(513, None));
        m.record_recv_datagrams(&datagrams(1200, None));
        m.record_recv_datagrams(&datagrams(1201, None));
        // A batch of three 100-byte datagrams is control-sized, its bytes all counted there.
        m.record_recv_datagrams(&datagrams(300, Some(100)));
        // A batch of 1200-byte datagrams whose last is short still counts by its segment size.
        m.record_recv_datagrams(&datagrams(2000, Some(1200)));
        assert_eq!(m.recv_frames_le128.get(), 4);
        assert_eq!(m.recv_bytes_le128.get(), 1 + 128 + 300);
        assert_eq!(m.recv_frames_le512.get(), 2);
        assert_eq!(m.recv_bytes_le512.get(), 129 + 512);
        assert_eq!(m.recv_frames_le1200.get(), 3);
        assert_eq!(m.recv_bytes_le1200.get(), 513 + 1200 + 2000);
        assert_eq!(m.recv_frames_gt1200.get(), 1);
        assert_eq!(m.recv_bytes_gt1200.get(), 1201);
    }

    #[test]
    fn closed_connections_are_bucketed_by_life_and_forwarding() {
        let m = Metrics::default();
        let ms = Duration::from_millis;
        m.record_conn_closed(ms(0), false);
        m.record_conn_closed(ms(999), false);
        m.record_conn_closed(ms(999), true);
        m.record_conn_closed(ms(1000), false);
        m.record_conn_closed(ms(9_999), true);
        m.record_conn_closed(ms(10_000), true);
        m.record_conn_closed(ms(59_999), false);
        m.record_conn_closed(ms(60_000), true);
        m.record_conn_closed(Duration::from_secs(86_400), false);
        assert_eq!(m.conns_closed_lt1s_idle.get(), 2);
        assert_eq!(m.conns_closed_lt1s_fwd.get(), 1);
        assert_eq!(m.conns_closed_1s_10s_idle.get(), 1);
        assert_eq!(m.conns_closed_1s_10s_fwd.get(), 1);
        assert_eq!(m.conns_closed_10s_60s_fwd.get(), 1);
        assert_eq!(m.conns_closed_10s_60s_idle.get(), 1);
        assert_eq!(m.conns_closed_ge60s_fwd.get(), 1);
        assert_eq!(m.conns_closed_ge60s_idle.get(), 1);
    }
}
