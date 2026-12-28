//! The relay actor.
//!
//! The [`RelayActor`] handles all the relay connections.  It is helped by the
//! [`ActiveRelayActor`] which handles a single relay connection.
//!
//! - The [`RelayActor`] manages all connections to relay servers.
//!   - It starts a new [`ActiveRelayActor`] for each relay server needed.
//!   - The [`ActiveRelayActor`] will exit when unused.
//!     - Unless it is for the home relay, this one never exits.
//!   - Each [`ActiveRelayActor`] uses a relay [`Client`].
//!     - The relay [`Client`] is a `Stream` and `Sink` directly connected to the
//!       `TcpStream` connected to the relay server.
//!   - Each [`ActiveRelayActor`] will try and maintain a connection with the relay server.
//!     - If connections fail, exponential backoff is used for reconnections.
//! - When `AsyncUdpSocket` needs to send datagrams:
//!   - It puts them on a queue to the [`RelayActor`].
//!   - The [`RelayActor`] ensures the correct [`ActiveRelayActor`] is running and
//!     forwards datagrams to it.
//!   - The ActiveRelayActor sends datagrams directly to the relay server.
//! - The relay receive path is:
//!   - Whenever [`ActiveRelayActor`] is connected it reads from the underlying `TcpStream`.
//!   - Received datagrams are placed on an mpsc channel that now bypasses the
//!     [`RelayActor`] and goes straight to the `AsyncUpdSocket` interface.
//!
//! [`Client`]: iroh_relay::client::Client

#[cfg(test)]
use std::net::SocketAddr;
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::IpAddr,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use backon::{Backoff, BackoffBuilder, ExponentialBuilder};
use iroh_base::{EndpointId, RelayUrl, SecretKey};
use iroh_relay::{
    self as relay, PingTracker, RelayConfig, RelayMap,
    client::{Client, ConnectError, RecvError, SendError},
    protos::relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg, Status},
};
use n0_error::{AnyError, e, stack_error};
use n0_future::{
    FuturesUnorderedBounded, MaybeFuture, SinkExt, StreamExt,
    task::{self, AbortOnDropHandle, JoinSet},
    time::{self, Duration, Instant, MissedTickBehavior},
};
use n0_watcher::Watchable;
use netwatch::interfaces;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, Level, debug, error, event, info, info_span, instrument, trace, warn};
use url::Url;

#[cfg(not(wasm_browser))]
use crate::dns::DnsResolver;
use crate::{endpoint::RelayStatus, net_report::Report, socket::Metrics as SocketMetrics};

/// How long a non-home relay connection needs to be idle (last written to) before we close it.
const RELAY_INACTIVE_CLEANUP_TIME: Duration = Duration::from_secs(60);

/// Interval in which we ping the relay server to ensure the connection is alive.
///
/// The default QUIC max_idle_timeout is 30s, so setting that to half this time gives some
/// chance of recovering.
const PING_INTERVAL: Duration = Duration::from_secs(15);

/// ember: bounds for the health-check ping sent on [`crate::Endpoint::wake`] with
/// `reconnect_relays = false`. Keeps healthy links alive across mobile wake jitter while
/// failing dead half-open sockets well below the 5 s default `PING_TIMEOUT`.
const WAKE_PING_MIN_TIMEOUT: Duration = Duration::from_millis(250);
const WAKE_PING_MAX_TIMEOUT: Duration = Duration::from_millis(1500);
const WAKE_PING_UNMEASURED_TIMEOUT: Duration = Duration::from_secs(1);

/// Number of datagrams which can be sent to the relay server in one batch.
///
/// This means while this batch is sending to the server no other relay protocol frames can
/// be sent to the server, e.g. no Ping frames or so.  While the maximum packet size is
/// rather large, each item can typically be expected to up to 1500 or the max GSO size.
const SEND_DATAGRAM_BATCH_SIZE: usize = 64;

/// ember: the longest a datagram waits to be sent to the relay server before it is dropped instead.
///
/// The relay server drops what waits longer than its `MAX_PACKET_WAIT` for a slow client; this is the same on the
/// client's side. Queued behind a slow uplink or a relay connection being dialed again, a datagram sent seconds late is
/// no use to QUIC and makes its round trip seconds long (2.5–3.9 s seen, still.fail's devices on one self-hosted relay).
/// Dropped, the sender's congestion control slows to what the link takes.
const MAX_SEND_DATAGRAM_WAIT: Duration = Duration::from_millis(500);

/// Timeout for establishing the relay connection.
///
/// This includes DNS, dialing the server, upgrading the connection, and completing the
/// handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Recheck alternate entrances to one relay without registering the endpoint's key on it twice.
const ENTRY_PROBE_INTERVAL: Duration = Duration::from_secs(30);

/// ember: ceiling for adaptive entry-probe backoff while the current entrance stays optimal. Stable rounds above
/// `ENTRY_PROBE_INTERVAL` are shortened by a random fraction of at most 1/`ENTRY_PROBE_JITTER_DIVISOR`, so endpoints
/// started together do not keep probing in step, and never wait longer than this ceiling.
const ENTRY_PROBE_INTERVAL_MAX: Duration = Duration::from_secs(30 * 60);

/// ember: see [`ENTRY_PROBE_INTERVAL_MAX`].
const ENTRY_PROBE_JITTER_DIVISOR: u32 = 10;

/// ember: how long a periodic probe round waits for the live connection's own ping/pong before it measures the
/// current entrance with an authenticated probe connection instead.
const ENTRY_CURRENT_RTT_TIMEOUT: Duration = Duration::from_secs(5);

/// ember: while the current entrance answers in less than `ENTRY_MIN_GAIN` no alternate can win a comparison, so a
/// round dials an alternate only once its last probe is at least this old; samples kept for failover
/// (`ActiveRelayActor::last_samples`) are dropped at twice this age.
const ENTRY_SAMPLE_MAX_AGE: Duration = ENTRY_PROBE_INTERVAL_MAX;

/// ember: minimum absolute RTT reduction required before considering an alternate entrance (`choose_entry`),
/// preventing sub-millisecond loopback timer jitter or routine Wi-Fi/worker scheduling noise from creating
/// candidates, resetting adaptive backoff, or churning live relay connections.
const ENTRY_MIN_GAIN: Duration = Duration::from_millis(10);

/// ember: how long closing a relay connection gracefully may take; a dead one would otherwise hold its actor.
const CLIENT_SINK_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Time after which the [`ActiveRelayActor`] will drop undeliverable datagrams.
///
/// When the [`ActiveRelayActor`] is not connected it can not deliver datagrams.  However it
/// will still receive datagrams to send from the [`RelayActor`].  If connecting takes
/// longer than this timeout datagrams will be dropped.
///
/// This value is set to 3 times the QUIC initial Probe Timeout (PTO).
const UNDELIVERABLE_DATAGRAM_TIMEOUT: Duration = Duration::from_secs(3);

/// An actor which handles the connection to a single relay server.
///
/// It is responsible for maintaining the connection to the relay server and handling all
/// communication with it.
///
/// The actor shuts down itself on inactivity: inactivity is determined when no more
/// datagrams are being queued to send.
///
/// This actor has 3 main states it can be in, each has it's dedicated run loop:
///
/// - Dialing the relay server.
///
///   This will continuously dial the server until connected, using exponential backoff if
///   it can not connect.  See [`ActiveRelayActor::run_dialing`].
///
/// - Connected to the relay server.
///
///   This state allows receiving from the relay server, though sending is idle in this
///   state.  See [`ActiveRelayActor::run_connected`].
///
/// - Sending to the relay server.
///
///   This is a sub-state of `connected` so the actor can still be receiving from the relay
///   server at this time.  However it is actively sending data to the server so can not
///   consume any further items from inboxes which will result in sending more data to the
///   server until the actor goes back to the `connected` state.
///
/// All these are driven from the top-level [`ActiveRelayActor::run`] loop.
#[derive(Debug)]
struct ActiveRelayActor {
    // The inboxes and channels this actor communicates over.
    /// ember: the endpoints reachable through this relay while connected, read by the [`RelayActor`] without asking
    /// this actor (`ActiveRelayHandle::endpoints_present`).
    endpoints_present: EndpointsPresent,
    /// Inbox for messages which involve sending to the relay server.
    inbox: mpsc::Receiver<ActiveRelayMessage>,
    /// Queue for received relay datagrams.
    relay_datagrams_recv: mpsc::Sender<RelayRecvDatagram>,
    /// Channel on which we queue packets to send to the relay.
    relay_datagrams_send: mpsc::Receiver<RelaySendItem>,

    // Other actor state.
    /// The relay server for this actor.
    url: RelayUrl,
    /// Builder which can repeatedly build a relay client.
    relay_client_builder: relay::client::ClientBuilder,
    /// The address the existing relay connection uses, and the options for dialing another entrance.
    access: RelayUrl,
    connection_opts: RelayConnectionOptions,
    entries: Vec<RelayUrl>,
    candidate: Option<(RelayUrl, u8)>,
    has_compared: bool,
    /// ember: the last sample of each entrance and when it was taken. A round replaces the samples of the entrances
    /// it measured (one that did not answer loses its sample) and keeps the others up to `2 * ENTRY_SAMPLE_MAX_AGE`.
    last_samples: Vec<(RelayUrl, Duration, Instant)>,
    /// ember: whether entrances are compared periodically (`RelayConfig::entry_probes`). Without it, a failed
    /// connection still moves on to the next configured entrance (`fallback_order`).
    entry_probes: bool,
    /// ember: whether stable probe delays get [`ENTRY_PROBE_JITTER_DIVISOR`] jitter (off in schedule tests).
    probe_jitter: bool,
    /// ember: whether the current fault cycle (failures since the connection was last established) already asked
    /// for a probe round; one is enough while the dial keeps failing.
    fault_probed: bool,
    /// ember: the entrances dialed in the current fault cycle; an untried one is dialed at once, without backoff.
    fault_tried: Vec<RelayUrl>,
    /// ember: sleep duration after the next stable entry-probe round (`ENTRY_PROBE_INTERVAL`..=`ENTRY_PROBE_INTERVAL_MAX`).
    probe_interval: Duration,
    /// ember: bumped on `update_entries` so stale samples from an aborted probe loop are ignored.
    entries_gen: u64,
    /// ember: bumped and broadcast to wake the entry-probe loop immediately (`trigger_probe_now`).
    probe_epoch: u64,
    probe_now_tx: watch::Sender<u64>,
    _entry_probes: Option<AbortOnDropHandle<()>>,
    #[cfg(test)]
    fixed_probe_rtts: Arc<BTreeMap<RelayUrl, Duration>>,
    /// ember: answers `MeasureCurrent` with none, as a connection that does not answer the ping in time.
    #[cfg(test)]
    live_rtt_off: Arc<AtomicBool>,
    /// ember: added to the live connection's round trip, as its ping queued behind traffic.
    #[cfg(test)]
    live_rtt_extra_ms: Arc<std::sync::atomic::AtomicU64>,
    /// ember: whether the relay's UDP way is asked for, read at each dial.
    udp: Arc<AtomicBool>,
    /// Whether or not this is the home relay server.
    ///
    /// The home relay server needs to maintain it's connection to the relay server, even if
    /// the relay actor is otherwise idle.
    is_home_relay: bool,
    /// Deadline corresponding to [`Self::inactive_timeout`], extended only by real outgoing datagrams.
    inactive_deadline: Instant,
    /// When this expires the actor has been idle and should shut down.
    ///
    /// Unless it is managing the home relay connection.  Inactivity is only tracked on the
    /// last datagram sent to the relay, received datagrams will trigger QUIC ACKs which is
    /// sufficient to keep active connections open.
    inactive_timeout: Pin<Box<time::Sleep>>,
    /// Token indicating the [`ActiveRelayActor`] should stop.
    stop_token: CancellationToken,
    /// ember: out-of-band wake signal so a blocked `run_sending` can immediately break on
    /// `wake(true)` or tighten its send timeout on `wake(false)` instead of stalling for
    /// `PING_INTERVAL` (15 s).
    wake_signal: watch::Receiver<(u64, bool)>,
    /// ember: highest wake generation already handled by this actor, preventing duplicate work
    /// when both `wake_signal` and `ActiveRelayMessage::Wake` observe the same wake.
    last_wake_gen: u64,
    /// ember: completed once `wake(true)` has dropped the previous socket and entered dialing.
    pending_wake_ack: Option<oneshot::Sender<()>>,
    /// ember: in which wake its connection was dialed (`Endpoint::reconnect_relays_from_before_wake`).
    dialed: DialedInWake,
    metrics: Arc<SocketMetrics>,
    my_relay: HomeRelayWatch,
}

#[derive(Debug)]
enum ActiveRelayMessage {
    /// Triggers a connection check to the relay server.
    ///
    /// Sometimes it is known the local network interfaces have changed in which case it
    /// might be prudent to check if the relay connection is still working.  `Vec<IpAddr>`
    /// should contain the current local IP addresses.  If the connection uses a local
    /// socket with an IP address in this list the relay server will be pinged.  If the
    /// connection uses a local socket with an IP address not in this list the server will
    /// always re-connect.
    CheckConnection { local_ips: Vec<IpAddr> },
    /// ember: wake after process suspension / foreground transition (`Endpoint::wake`).
    Wake {
        wake_gen: u64,
        reconnect: bool,
        local_ips: Vec<IpAddr>,
        ack: Option<oneshot::Sender<()>>,
    },
    /// Sets this relay as the home relay, or not.
    SetHomeRelay(bool),
    /// Recent round trips to this relay over each of its possible entrances.
    EntrySamples(Vec<(RelayUrl, Duration)>, Option<EntryProbeRound>),
    /// Entrances changed while the relay connection is already running.
    UpdateEntries(Vec<RelayUrl>, mpsc::Sender<ActiveRelayMessage>),
    /// ember: the link dialed again (`Endpoint::set_relay_udp`); none is dialed while not connected.
    Reconnect,
    /// stillfail: the relay's config was inserted again with another `auth_token` (a token renewed): every dial from
    /// now on presents it. A connection already up is kept; the relay checked the token it came with.
    UpdateAuthToken(Option<String>),
    /// ember: the round trip of the live connection, measured with one ping of its own, and the entrance it uses;
    /// none while not connected. Asked by periodic probe rounds instead of dialing the current entrance again.
    MeasureCurrent(oneshot::Sender<Option<(RelayUrl, Duration)>>),
    #[cfg(test)]
    GetLocalAddr(oneshot::Sender<Option<SocketAddr>>),
    #[cfg(test)]
    PingServer(oneshot::Sender<()>),
}

/// ember: the endpoints reachable through one relay connection, written by its [`ActiveRelayActor`] and read by the
/// [`RelayActor`] when it looks for a relay that reaches an endpoint. Upstream the [`RelayActor`] asked each actor
/// (`HasEndpointRoute`) and waited for every answer; one actor dialing again, backing off or closing a dead connection
/// held every datagram of the transport, to every relay, until it answered.
type EndpointsPresent = Arc<std::sync::RwLock<BTreeSet<EndpointId>>>;

/// ember: empties [`EndpointsPresent`] as a connection ends, however it ends (returned, failed, or cancelled).
struct ClearOnDrop(EndpointsPresent);

impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        self.0.write().expect("poisoned").clear();
    }
}

/// Configuration needed to start an [`ActiveRelayActor`].
#[derive(Debug)]
struct ActiveRelayActorOptions {
    url: RelayUrl,
    endpoints_present: EndpointsPresent,
    inbox: mpsc::Receiver<ActiveRelayMessage>,
    relay_datagrams_send: mpsc::Receiver<RelaySendItem>,
    relay_datagrams_recv: mpsc::Sender<RelayRecvDatagram>,
    connection_opts: RelayConnectionOptions,
    entries: Vec<RelayUrl>,
    /// ember: `RelayConfig::entry_probes`.
    entry_probes: bool,
    stop_token: CancellationToken,
    metrics: Arc<SocketMetrics>,
    my_relay: HomeRelayWatch,
}

/// Configuration needed to create a connection to a relay server.
#[derive(Debug, Clone)]
struct RelayConnectionOptions {
    secret_key: SecretKey,
    #[cfg(not(wasm_browser))]
    dns_resolver: DnsResolver,
    proxy_url: Option<Url>,
    prefer_ipv6: Arc<AtomicBool>,
    tls_config: rustls::ClientConfig,
    auth_token: Option<String>,
    /// ember: whether to ask the relay for its UDP way, read at each dial.
    udp: Arc<AtomicBool>,
}

/// Possible reasons for a failed relay connection.
#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
enum RelayConnectionError {
    #[error("Failed to connect to relay server")]
    Dial { source: DialError },
    #[error("Failed to handshake with relay server")]
    Handshake { source: RunError },
    #[error("Lost connection to relay server")]
    Established { source: RunError },
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
enum RunError {
    #[error("Send timeout")]
    SendTimeout,
    #[error("Ping timeout")]
    PingTimeout,
    #[error("Local IP no longer valid")]
    LocalIpInvalid,
    #[error("No local address")]
    LocalAddrMissing,
    #[error("Stream closed by server.")]
    StreamClosedServer,
    #[error("Dialed again, as asked")]
    Reconnect,
    #[error("Client stream read failed")]
    ClientStreamRead {
        #[error(std_err)]
        source: RecvError,
    },
    #[error("Client stream write failed")]
    ClientStreamWrite {
        #[error(std_err)]
        source: SendError,
    },
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
enum DialError {
    #[error("timeout (>{timeout:?}) trying to establish a connection")]
    Timeout { timeout: Duration },
    #[error("unable to connect")]
    Connect { source: ConnectError },
}

/// ember: the token a probe of an entrance gives the relay. A relay admitting endpoints by a token issued for their id
/// would refuse the probe's distinct identity the endpoint's own token, so a token issued for the endpoint is handed on
/// to it ([`iroh_relay::delegate`]); a shared token goes as it is. A token already handed on (this endpoint is itself
/// another's) gives the probe none: only a token's owner hands it on, and the relay refuses a delegation of a
/// delegation, so the probe goes without one rather than with one bound to be refused.
fn probe_token(owner: &SecretKey, token: String, probe: EndpointId) -> Option<String> {
    if iroh_relay::delegate::is_issued_token(&token) {
        Some(iroh_relay::delegate::delegate(owner, &token, probe))
    } else if iroh_relay::delegate::split(&token).is_some() {
        None
    } else {
        Some(token)
    }
}

/// ember: round metadata and next-delay reply channel for [`ActiveRelayActor::start_entry_probes`], keeping all
/// adaptive-backoff state inside [`ActiveRelayActor`].
#[derive(Debug)]
struct EntryProbeRound {
    entries_gen: u64,
    round_epoch: u64,
    /// The entrances this round measured, answered or not.
    attempted: Vec<RelayUrl>,
    next_tx: oneshot::Sender<NextProbeRound>,
}

/// ember: what [`ActiveRelayActor::on_entry_samples`] asks of the probe loop next.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NextProbeRound {
    delay: Duration,
    /// Only these entrances (the current one and a candidate to confirm), else all of them.
    only: Option<Vec<RelayUrl>>,
}

/// ember: outcome of [`ActiveRelayActor::sleep_backoff`].
#[derive(Debug, PartialEq, Eq)]
enum BackoffOutcome {
    Stop,
    Elapsed,
    Wake,
}

impl ActiveRelayActor {
    fn new(opts: ActiveRelayActorOptions) -> Self {
        let ActiveRelayActorOptions {
            url,
            endpoints_present,
            inbox,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts,
            entries,
            entry_probes,
            stop_token,
            metrics,
            my_relay,
        } = opts;
        let udp = connection_opts.udp.clone();
        let relay_client_builder = Self::create_relay_builder(url.clone(), connection_opts.clone());
        let (probe_now_tx, _probe_now_rx) = watch::channel(0u64);
        let (_wake_tx, wake_signal) = watch::channel((0u64, false));
        let inactive_deadline = Instant::now() + RELAY_INACTIVE_CLEANUP_TIME;
        ActiveRelayActor {
            endpoints_present,
            inbox,
            relay_datagrams_recv,
            relay_datagrams_send,
            access: url.clone(),
            url,
            relay_client_builder,
            connection_opts,
            entries,
            candidate: None,
            has_compared: false,
            last_samples: Vec::new(),
            entry_probes,
            probe_jitter: true,
            fault_probed: false,
            fault_tried: Vec::new(),
            probe_interval: ENTRY_PROBE_INTERVAL,
            entries_gen: 0,
            probe_epoch: 0,
            probe_now_tx,
            _entry_probes: None,
            #[cfg(test)]
            fixed_probe_rtts: Default::default(),
            #[cfg(test)]
            live_rtt_off: Default::default(),
            #[cfg(test)]
            live_rtt_extra_ms: Default::default(),
            udp,
            is_home_relay: false,
            inactive_deadline,
            inactive_timeout: Box::pin(time::sleep_until(inactive_deadline)),
            stop_token,
            wake_signal,
            last_wake_gen: 0,
            pending_wake_ack: None,
            dialed: DialedInWake::default(),
            metrics,
            my_relay,
        }
    }

    fn set_wake_signal(&mut self, wake_signal: watch::Receiver<(u64, bool)>) {
        self.wake_signal = wake_signal;
    }

    /// ember: shares with the [`RelayActor`] in which wake this relay's connection was dialed.
    fn set_dialed(&mut self, dialed: DialedInWake) {
        self.dialed = dialed;
    }

    fn take_wake_gen(&mut self, wake_gen: u64) -> bool {
        if wake_gen <= self.last_wake_gen {
            return false;
        }
        self.last_wake_gen = wake_gen;
        let _ = self.wake_signal.borrow_and_update();
        true
    }

    fn create_relay_builder(
        url: RelayUrl,
        opts: RelayConnectionOptions,
    ) -> relay::client::ClientBuilder {
        let RelayConnectionOptions {
            secret_key,
            #[cfg(not(wasm_browser))]
            dns_resolver,
            proxy_url,
            prefer_ipv6,
            tls_config,
            auth_token,
            udp,
        } = opts;

        let mut builder = relay::client::ClientBuilder::new(
            url,
            secret_key,
            #[cfg(not(wasm_browser))]
            dns_resolver,
        )
        .tls_client_config(tls_config)
        .address_family_selector(move || prefer_ipv6.load(Ordering::Relaxed));
        let _ = udp;
        if let Some(proxy_url) = proxy_url {
            builder = builder.proxy_url(proxy_url);
        }

        if let Some(token) = auth_token {
            builder = builder.auth_token(token);
        }
        builder
    }

    /// Compare entrances using short-lived, distinct identities. A probe using our endpoint's identity would make the
    /// relay deactivate its live connection, even though the entrance and the relay have different URLs.
    ///
    /// ember: a round right after start, `update_entries` or `trigger_probe_now` (a new network generation) dials
    /// every entrance. Later discovery rounds take the current entrance's round trip from the live connection
    /// (`ActiveRelayMessage::MeasureCurrent`) and dial only the others, falling back to dialing it when that gives
    /// none. A round that can switch entrances compares like with like: the round confirming a candidate dials both
    /// the current entrance and the candidate on fresh probe connections, since a live ping queues behind the
    /// connection's own traffic and would make a loaded current entrance look slower than an idle probe (the first
    /// comparison, after start or `update_entries`, is a new generation and probes every entrance anyway). While the
    /// current entrance answers within `ENTRY_MIN_GAIN`, an alternate is dialed only once its last probe is
    /// `ENTRY_SAMPLE_MAX_AGE` old.
    fn start_entry_probes(&mut self, sender: mpsc::Sender<ActiveRelayMessage>) {
        self._entry_probes = None;
        if self.entries.is_empty() || !self.entry_probes {
            return;
        }
        let mut urls = vec![self.url.clone()];
        for entry in &self.entries {
            if !urls.contains(entry) {
                urls.push(entry.clone());
            }
        }
        let opts = self.connection_opts.clone();
        let entries_gen = self.entries_gen;
        let mut probe_now_rx = self.probe_now_tx.subscribe();
        #[cfg(test)]
        let fixed_probe_rtts = self.fixed_probe_rtts.clone();
        #[cfg(test)]
        let live_rtt_extra_ms = self.live_rtt_extra_ms.clone();
        self._entry_probes = Some(AbortOnDropHandle::new(task::spawn(async move {
            let mut last_epoch: Option<u64> = None;
            let mut only: Option<Vec<RelayUrl>> = None;
            let mut probed_at: BTreeMap<RelayUrl, Instant> = BTreeMap::new();
            loop {
                let round_epoch = *probe_now_rx.borrow_and_update();
                let new_generation = last_epoch != Some(round_epoch);
                last_epoch = Some(round_epoch);
                let confirm = only.take().filter(|_| !new_generation);
                let full = confirm.is_none();
                let targets = confirm.unwrap_or_else(|| urls.clone());
                let current = if new_generation || !full {
                    None
                } else {
                    Self::measure_current(&sender)
                        .await
                        .filter(|(url, _)| targets.contains(url))
                };
                #[cfg(test)]
                let current = current.map(|(url, rtt)| {
                    let rtt = fixed_probe_rtts.get(&url).copied().unwrap_or(rtt)
                        + Duration::from_millis(live_rtt_extra_ms.load(Ordering::Relaxed));
                    (url, rtt)
                });
                let quiet =
                    full && current.as_ref().is_some_and(|(_, rtt)| *rtt < ENTRY_MIN_GAIN);
                let now = Instant::now();
                let dial: Vec<RelayUrl> = targets
                    .iter()
                    .filter(|url| current.as_ref().is_none_or(|(cur, _)| cur != *url))
                    .filter(|url| {
                        !quiet
                            || probed_at
                                .get(*url)
                                .is_none_or(|at| now.duration_since(*at) >= ENTRY_SAMPLE_MAX_AGE)
                    })
                    .cloned()
                    .collect();
                for url in &dial {
                    probed_at.insert(url.clone(), now);
                }
                let attempts = dial.iter().cloned().map(|url| {
                    let opts = opts.clone();
                    #[cfg(test)]
                    let fixed_rtt = fixed_probe_rtts.get(&url).copied();
                    async move {
                        let sample = Self::probe_entry(url, opts).await;
                        #[cfg(test)]
                        if let (Some((url, _)), Some(rtt)) = (&sample, fixed_rtt) {
                            return Some((url.clone(), rtt));
                        }
                        sample
                    }
                });
                let mut pending = FuturesUnorderedBounded::from_iter(attempts);
                let mut samples = Vec::new();
                while let Some(sample) = pending.next().await {
                    if let Some(sample) = sample {
                        samples.push(sample);
                    }
                }
                let mut attempted = dial;
                if let Some((url, rtt)) = current {
                    attempted.push(url.clone());
                    samples.push((url, rtt));
                }
                let (next_tx, next_rx) = oneshot::channel();
                let round = EntryProbeRound {
                    entries_gen,
                    round_epoch,
                    attempted,
                    next_tx,
                };
                if sender
                    .send(ActiveRelayMessage::EntrySamples(samples, Some(round)))
                    .await
                    .is_err()
                {
                    break;
                }
                let Ok(next) = next_rx.await else {
                    break;
                };
                only = next.only;
                tokio::select! {
                    _ = time::sleep(next.delay) => {},
                    res = probe_now_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                    }
                }
            }
        })));
    }

    /// ember: the live connection's round trip ([`ActiveRelayMessage::MeasureCurrent`]), none when it is not
    /// connected or does not answer within `ENTRY_CURRENT_RTT_TIMEOUT`.
    async fn measure_current(
        sender: &mpsc::Sender<ActiveRelayMessage>,
    ) -> Option<(RelayUrl, Duration)> {
        let (tx, rx) = oneshot::channel();
        sender
            .send(ActiveRelayMessage::MeasureCurrent(tx))
            .await
            .ok()?;
        time::timeout(ENTRY_CURRENT_RTT_TIMEOUT, rx)
            .await
            .ok()?
            .ok()?
    }

    async fn probe_entry(
        url: RelayUrl,
        mut opts: RelayConnectionOptions,
    ) -> Option<(RelayUrl, Duration)> {
        let owner = std::mem::replace(&mut opts.secret_key, SecretKey::generate());
        opts.auth_token = opts
            .auth_token
            .and_then(|token| probe_token(&owner, token, opts.secret_key.public()));
        let builder = Self::create_relay_builder(url.clone(), opts);
        time::timeout(CONNECT_TIMEOUT, async move {
            let client = builder.connect().await.ok()?;
            let (mut stream, mut sink) = client.split();
            let mut samples = Vec::new();
            for _ in 0..3 {
                let ping: [u8; 8] = rand::random();
                let started = Instant::now();
                sink.send(ClientToRelayMsg::Ping(ping)).await.ok()?;
                loop {
                    match stream.next().await? {
                        Ok(RelayToClientMsg::Pong(got)) if got == ping => {
                            samples.push(started.elapsed());
                            break;
                        }
                        Ok(_) => {}
                        Err(_) => return None,
                    }
                }
            }
            samples.sort();
            let _ = sink.close().await;
            Some((url, samples[1]))
        })
        .await
        .ok()
        .flatten()
    }

    /// Keep a working entrance unless another is consistently better. A missing probe is not evidence that the
    /// existing connection has failed; `run` chooses a measured alternate if the connection itself fails.
    /// This is per relay, not per station: both entrances arrive at the same relay and share its station leg.
    fn choose_entry(&mut self, samples: &[(RelayUrl, Duration)]) -> Option<RelayUrl> {
        let Some(current) = samples
            .iter()
            .find(|(url, _)| *url == self.access)
            .map(|(_, rtt)| *rtt)
        else {
            self.candidate = None;
            return None;
        };
        let (best, best_rtt) = samples
            .iter()
            .filter(|(url, _)| *url == self.url || self.entries.contains(url))
            .min_by_key(|(_, rtt)| *rtt)?;
        let first_comparison = !self.has_compared;
        self.has_compared = true;
        if *best == self.access {
            self.candidate = None;
            return None;
        }
        if current.saturating_sub(*best_rtt) < ENTRY_MIN_GAIN || *best_rtt * 5 >= current * 4 {
            self.candidate = None;
            return None;
        }
        let count = match &self.candidate {
            Some((url, count)) if url == best => count.saturating_add(1),
            _ => 1,
        };
        self.candidate = Some((best.clone(), count));
        if count < 2 && !first_comparison {
            return None;
        }
        self.candidate = None;
        Some(best.clone())
    }

    /// Whether the token changed.
    fn set_auth_token(&mut self, token: Option<String>) -> bool {
        if self.connection_opts.auth_token == token {
            return false;
        }
        self.connection_opts.auth_token = token;
        self.relay_client_builder =
            Self::create_relay_builder(self.access.clone(), self.connection_opts.clone());
        true
    }

    fn set_access(&mut self, access: RelayUrl) {
        self.relay_client_builder =
            Self::create_relay_builder(access.clone(), self.connection_opts.clone());
        self.my_relay.set_access(&self.url, access.clone());
        self.access = access;
    }

    /// ember: wakes the entrance-probe loop immediately and resets its backoff interval to `ENTRY_PROBE_INTERVAL`.
    fn trigger_probe_now(&mut self) {
        self.probe_interval = ENTRY_PROBE_INTERVAL;
        self.probe_epoch = self.probe_epoch.wrapping_add(1);
        self.probe_now_tx.send_replace(self.probe_epoch);
    }

    /// ember: applies one round of entrance probe samples and answers what the probe loop should do next.
    ///
    /// Stale samples from a loop replaced by `update_entries` are ignored, and so are those of a round begun before
    /// `trigger_probe_now` (an older network generation): the round it asked for follows at once. A round that finds
    /// a candidate asks for one more round `ENTRY_PROBE_INTERVAL` later that measures only the current entrance and
    /// the candidate, leaving the backoff where it was. When no candidate is under observation and no entrance switch
    /// occurs, the sleep doubles up to `ENTRY_PROBE_INTERVAL_MAX` (with jitter); a switch, `update_entries`, or
    /// `trigger_probe_now` resets the interval to `ENTRY_PROBE_INTERVAL`.
    fn on_entry_samples(
        &mut self,
        samples: Vec<(RelayUrl, Duration)>,
        mut round: Option<EntryProbeRound>,
        allow_choose: bool,
    ) -> Option<RelayUrl> {
        if let Some(ref r) = round
            && r.entries_gen != self.entries_gen
        {
            return None;
        }
        if let Some(r) = round.take_if(|r| r.round_epoch != self.probe_epoch) {
            let _ = r.next_tx.send(NextProbeRound {
                delay: ENTRY_PROBE_INTERVAL,
                only: None,
            });
            return None;
        }
        let attempted: Vec<RelayUrl> = match &round {
            Some(r) => r.attempted.clone(),
            None => samples.iter().map(|(url, _)| url.clone()).collect(),
        };
        let now = Instant::now();
        let url = self.url.clone();
        let entries = self.entries.clone();
        self.last_samples.retain(|(sampled, _, at)| {
            !attempted.contains(sampled)
                && now.duration_since(*at) <= ENTRY_SAMPLE_MAX_AGE * 2
                && (*sampled == url || entries.contains(sampled))
        });
        self.last_samples
            .extend(samples.iter().map(|(url, rtt)| (url.clone(), *rtt, now)));
        let chosen = if allow_choose {
            self.choose_entry(&samples)
        } else {
            None
        };
        let next = if !allow_choose || chosen.is_some() {
            self.probe_interval = ENTRY_PROBE_INTERVAL;
            NextProbeRound {
                delay: ENTRY_PROBE_INTERVAL,
                only: None,
            }
        } else if let Some((candidate, _)) = &self.candidate {
            NextProbeRound {
                delay: ENTRY_PROBE_INTERVAL,
                only: Some(vec![self.access.clone(), candidate.clone()]),
            }
        } else {
            let delay = self.jitter(self.probe_interval);
            self.probe_interval = self
                .probe_interval
                .saturating_mul(2)
                .min(ENTRY_PROBE_INTERVAL_MAX);
            NextProbeRound { delay, only: None }
        };
        if let Some(r) = round {
            let _ = r.next_tx.send(next);
        }
        chosen
    }

    /// ember: `delay` shortened by a random fraction of at most 1/`ENTRY_PROBE_JITTER_DIVISOR` when above
    /// `ENTRY_PROBE_INTERVAL`, so it stays within `[0.9 * delay, delay]`.
    fn jitter(&self, delay: Duration) -> Duration {
        if !self.probe_jitter || delay <= ENTRY_PROBE_INTERVAL {
            return delay;
        }
        let spread = delay / ENTRY_PROBE_JITTER_DIVISOR;
        delay - spread.mul_f64(rand::random::<f64>())
    }

    /// ember: where a failed connection goes next: the alternates measured (fastest first), then the configured
    /// entrances in order after the current one. Without any sample (entrance probes off, or none answered yet), a
    /// canonical URL that does not answer is thereby left for an explicit entrance.
    fn fallback_order(&self) -> Vec<RelayUrl> {
        let now = Instant::now();
        let allowed = |url: &RelayUrl| *url == self.url || self.entries.contains(url);
        let mut measured: Vec<&(RelayUrl, Duration, Instant)> = self
            .last_samples
            .iter()
            .filter(|(url, _, at)| {
                *url != self.access
                    && allowed(url)
                    && now.duration_since(*at) <= ENTRY_SAMPLE_MAX_AGE * 2
            })
            .collect();
        measured.sort_by_key(|(_, rtt, _)| *rtt);
        let mut order: Vec<RelayUrl> = Vec::new();
        for (url, _, _) in measured {
            if !order.contains(url) {
                order.push(url.clone());
            }
        }
        let mut all = vec![self.url.clone()];
        for entry in &self.entries {
            if !all.contains(entry) {
                all.push(entry.clone());
            }
        }
        let start = all
            .iter()
            .position(|url| *url == self.access)
            .map_or(0, |i| i + 1);
        for i in 0..all.len() {
            let url = &all[(start + i) % all.len()];
            if *url != self.access && !order.contains(url) {
                order.push(url.clone());
            }
        }
        order
    }

    fn update_entries(
        &mut self,
        entries: Vec<RelayUrl>,
        sender: mpsc::Sender<ActiveRelayMessage>,
    ) -> bool {
        self.entries = entries;
        self.candidate = None;
        self.has_compared = false;
        self.probe_interval = ENTRY_PROBE_INTERVAL;
        self.entries_gen = self.entries_gen.wrapping_add(1);
        self.last_samples
            .retain(|(url, _, _)| *url == self.url || self.entries.contains(url));
        self.fault_tried
            .retain(|url| *url == self.url || self.entries.contains(url));
        self.start_entry_probes(sender);
        self.access != self.url && !self.entries.contains(&self.access)
    }

    /// The main actor run loop.
    ///
    /// Primarily switches between the dialing and connected states.
    async fn run(mut self) {
        let mut backoff = Self::build_backoff();

        while let Err(err) = self.run_once().await {
            self.dialed.ended();
            warn!("{err:#}");
            let was_established = matches!(err, RelayConnectionError::Established { .. });
            let is_reconnect = matches!(
                &err,
                RelayConnectionError::Established { source, .. }
                    | RelayConnectionError::Handshake { source, .. }
                    if matches!(source, RunError::Reconnect { .. })
            );
            let last_error = Some(Arc::new(AnyError::from(err)));
            self.my_relay
                .set_status(&self.url, RelayConnectionState::Disconnected { last_error });
            // ember: a failure after an established connection (or an asked-for reconnect) starts a new fault cycle.
            if was_established || is_reconnect {
                self.fault_probed = false;
                self.fault_tried.clear();
            }
            if !self.fault_tried.contains(&self.access) {
                self.fault_tried.push(self.access.clone());
            }
            // A dead entrance should not hold the connection until the next periodic measurement. Dial at once an
            // entrance not yet tried in this fault cycle, the fastest measured first, then the configured ones in
            // order (`fallback_order`); once every one was tried, start over after the backoff. On an intentional
            // reconnect (`wake(true)` / `set_relay_udp`), keep the current entrance unless it was removed from
            // `entries`.
            let mut untried_alternate = false;
            let alternate = if self.access != self.url && !self.entries.contains(&self.access) {
                Some(self.url.clone())
            } else if is_reconnect {
                None
            } else {
                let order = self.fallback_order();
                match order.iter().find(|url| !self.fault_tried.contains(*url)) {
                    Some(url) => {
                        untried_alternate = true;
                        Some(url.clone())
                    }
                    None => {
                        self.fault_tried.clear();
                        self.fault_tried.push(self.access.clone());
                        order.into_iter().next()
                    }
                }
            };
            if let Some(access) = alternate {
                self.set_access(access);
            }
            // ember: one fresh comparison per fault cycle, not one per failed dial while backing off.
            if !self.fault_probed {
                self.fault_probed = true;
                self.trigger_probe_now();
            }
            if !was_established && !is_reconnect && !untried_alternate {
                // If dialing failed, or if the relay connection failed before we received a pong,
                // we wait an exponentially increasing time until we attempt to reconnect again.
                let Some(delay) = backoff.next() else {
                    warn!("retries exceeded");
                    break;
                };
                debug!("retry in {delay:?}");
                match self.sleep_backoff(delay).await {
                    BackoffOutcome::Stop => break,
                    BackoffOutcome::Elapsed => {}
                    BackoffOutcome::Wake => {
                        backoff = Self::build_backoff();
                    }
                }
            } else if was_established || is_reconnect {
                // If the relay connection remained established long enough so that we received a pong
                // from the relay server (or reconnect was explicitly requested), reset the backoff
                // and attempt to reconnect immediately.
                backoff = Self::build_backoff();
            }
            // ember: else an entrance untried in this fault cycle is dialed at once, the backoff left as it was.
        }
        debug!("exiting");
    }

    /// ember: waits `delay` before dialing again, while still taking its inbox and stopping when told. Upstream slept
    /// through it (up to 16 s): it neither stopped nor took a message meanwhile.
    async fn sleep_backoff(&mut self, delay: Duration) -> BackoffOutcome {
        let mut send_datagram_flush = time::interval(UNDELIVERABLE_DATAGRAM_TIMEOUT);
        send_datagram_flush.set_missed_tick_behavior(MissedTickBehavior::Delay);
        send_datagram_flush.reset();
        let sleep = time::sleep(delay);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    debug!("Shutdown.");
                    return BackoffOutcome::Stop;
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    if !self.flush_undeliverable_datagrams(false) {
                        debug!(?RELAY_INACTIVE_CLEANUP_TIME, "Inactive while backing off, exiting.");
                        return BackoffOutcome::Stop;
                    }
                }
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        debug!("Inbox closed, shutdown.");
                        return BackoffOutcome::Stop;
                    };
                    // As `run_dialing` takes them; the next dial uses the entrance chosen.
                    match msg {
                        ActiveRelayMessage::SetHomeRelay(is_home) => {
                            self.set_home_relay(is_home);
                        }
                        ActiveRelayMessage::EntrySamples(samples, round) => {
                            if let Some(access) = self.on_entry_samples(samples, round, true) {
                                self.set_access(access);
                            }
                        }
                        ActiveRelayMessage::UpdateEntries(entries, sender) => {
                            if self.update_entries(entries, sender) {
                                self.set_access(self.url.clone());
                            }
                        }
                        ActiveRelayMessage::CheckConnection { .. } => {
                            // ember: major network change triggers an immediate entrance probe and resets backoff.
                            self.trigger_probe_now();
                        }
                        ActiveRelayMessage::Wake { wake_gen, ack, .. } => {
                            if self.take_wake_gen(wake_gen) {
                                self.trigger_probe_now();
                            }
                            self.pending_wake_ack = ack;
                            return BackoffOutcome::Wake;
                        }
                        ActiveRelayMessage::Reconnect => {
                            return BackoffOutcome::Wake;
                        }
                        // stillfail: a dial refused for want of this token is tried again at once, not after the
                        // backoff's sleep (up to 16 s).
                        ActiveRelayMessage::UpdateAuthToken(token) => {
                            if self.set_auth_token(token) {
                                return BackoffOutcome::Wake;
                            }
                        }
                        ActiveRelayMessage::MeasureCurrent(reply) => {
                            reply.send(None).ok();
                        }
                        #[cfg(test)]
                        ActiveRelayMessage::GetLocalAddr(sender) => {
                            sender.send(None).ok();
                        }
                        #[cfg(test)]
                        ActiveRelayMessage::PingServer(sender) => {
                            drop(sender);
                        }
                    }
                }
                _ = send_datagram_flush.tick() => {
                    self.flush_undeliverable_datagrams(true);
                }
                _ = &mut sleep => return BackoffOutcome::Elapsed,
            }
        }
    }

    fn build_backoff() -> impl Backoff {
        ExponentialBuilder::new()
            .with_min_delay(Duration::from_millis(10))
            .with_max_delay(Duration::from_secs(16))
            .with_jitter()
            .without_max_times()
            .build()
    }

    /// Attempt to connect to the relay, and run the connected actor loop.
    ///
    /// Returns `Ok(())` if the actor loop should shut down. Returns an error if dialing failed,
    /// or if the relay connection failed while connected. In both cases, the connection should
    /// be retried with a backoff.
    async fn run_once(&mut self) -> Result<(), RelayConnectionError> {
        self.my_relay
            .set_status(&self.url, RelayConnectionState::Connecting);
        let mut client = match self.run_dialing().instrument(info_span!("dialing")).await {
            Some(client_res) => client_res.map_err(|err| e!(RelayConnectionError::Dial, err))?,
            None => return Ok(()),
        };
        self.my_relay
            .set_status(&self.url, RelayConnectionState::Connected);
        loop {
            match self
                .run_connected(client)
                .instrument(info_span!("connected"))
                .await?
            {
                Some(next) => {
                    // A connection made anew (another entrance): the relay takes it as the active one.
                    self.my_relay.set_same_endpoint_id_connected(&self.url, false);
                    client = next
                }
                None => return Ok(()),
            }
        }
    }

    fn reset_inactive_timeout(&mut self) {
        self.extend_inactive_timeout(Instant::now());
    }

    fn extend_inactive_timeout(&mut self, active_at: Instant) {
        let deadline = active_at + RELAY_INACTIVE_CLEANUP_TIME;
        if deadline > self.inactive_deadline {
            self.inactive_deadline = deadline;
            self.inactive_timeout.as_mut().reset(deadline);
        }
    }

    /// ember: drains queued outgoing datagrams that cannot be delivered while disconnected, extending
    /// `inactive_timeout` only when datagrams were actually queued to send. Returns `true` if the actor is still
    /// within its active window (or is a home relay), or `false` if its non-home inactivity deadline has elapsed with
    /// nothing new queued.
    fn flush_undeliverable_datagrams(&mut self, log_drop: bool) -> bool {
        let now = Instant::now();
        let mut latest_active: Option<Instant> = None;
        let mut dropped = false;
        while let Ok(item) = self.relay_datagrams_send.try_recv() {
            dropped = true;
            let active_at = item.queued.unwrap_or(now);
            latest_active = Some(match latest_active {
                Some(prev) => prev.max(active_at),
                None => active_at,
            });
        }
        if dropped && log_drop {
            debug!(?UNDELIVERABLE_DATAGRAM_TIMEOUT, "Dropping datagrams to send.");
        }
        if let Some(active_at) = latest_active {
            self.extend_inactive_timeout(active_at);
        }
        self.is_home_relay || Instant::now() < self.inactive_deadline
    }

    fn set_home_relay(&mut self, is_home: bool) {
        let prev = std::mem::replace(&mut self.is_home_relay, is_home);
        if self.is_home_relay != prev {
            event!(
                target: "iroh::_events::relay::home_changed",
                Level::DEBUG,
                url = %self.url,
                home_relay = self.is_home_relay,
            );
        }
    }

    /// Actor loop when connecting to the relay server.
    ///
    /// Returns `None` if the actor needs to shut down.  Returns `Some(Ok(client))` when the
    /// connection is established, and `Some(Err(err))` if dialing the relay failed.
    async fn run_dialing(&mut self) -> Option<Result<iroh_relay::client::Client, DialError>> {
        trace!("Actor loop: connecting to relay.");

        // We regularly flush the relay_datagrams_send queue so it is not full of stale
        // packets while reconnecting.  Those datagrams are dropped and the QUIC congestion
        // controller will have to handle this (DISCO packets do not yet have retry).  This
        // is not an ideal mechanism, an alternative approach would be to use
        // e.g. ConcurrentQueue with force_push, though now you might still send very stale
        // packets when eventually connected.  So perhaps this is a reasonable compromise.
        let mut send_datagram_flush = time::interval(UNDELIVERABLE_DATAGRAM_TIMEOUT);
        send_datagram_flush.set_missed_tick_behavior(MissedTickBehavior::Delay);
        send_datagram_flush.reset(); // Skip the immediate interval

        let dialing_fut = self.dial_relay();
        tokio::pin!(dialing_fut);
        // ember: if a wake triggered this dial, signal completion now that any old socket is dropped,
        // `my_relay` is `Connecting`, and incoming datagrams are being buffered for this dial.
        if let Some(ack) = self.pending_wake_ack.take() {
            let _ = ack.send(());
        }
        loop {
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    debug!("Shutdown.");
                    break None;
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    if !self.flush_undeliverable_datagrams(false) {
                        debug!(?RELAY_INACTIVE_CLEANUP_TIME, "Inactive, exiting.");
                        break None;
                    }
                }
                res = &mut dialing_fut => {
                    match res {
                        Ok(client) => {
                            break Some(Ok(client));
                        }
                        Err(err) => {
                            break Some(Err(err));
                        }
                    }
                }
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        debug!("Inbox closed, shutdown.");
                        break None;
                    };
                    match msg {
                        ActiveRelayMessage::SetHomeRelay(is_home) => {
                            self.set_home_relay(is_home);
                        }
                        ActiveRelayMessage::EntrySamples(samples, round) => {
                            if let Some(access) = self.on_entry_samples(samples, round, true) {
                                self.set_access(access);
                                dialing_fut.set(self.dial_relay());
                            }
                        }
                        ActiveRelayMessage::UpdateEntries(entries, sender) => {
                            if self.update_entries(entries, sender) {
                                self.set_access(self.url.clone());
                                dialing_fut.set(self.dial_relay());
                            }
                        }
                        ActiveRelayMessage::CheckConnection { .. } => {
                            // ember: major network change triggers an immediate entrance probe and resets backoff.
                            self.trigger_probe_now();
                        }
                        ActiveRelayMessage::Wake { wake_gen, ack, .. } => {
                            if self.take_wake_gen(wake_gen) {
                                self.trigger_probe_now();
                                dialing_fut.set(self.dial_relay());
                            }
                            if let Some(ack) = ack {
                                let _ = ack.send(());
                            }
                        }
                        ActiveRelayMessage::Reconnect => {}
                        ActiveRelayMessage::UpdateAuthToken(token) => {
                            if self.set_auth_token(token) {
                                // (a dial on its way with the old token is made again with the new)
                                dialing_fut.set(self.dial_relay());
                            }
                        }
                        ActiveRelayMessage::MeasureCurrent(reply) => {
                            reply.send(None).ok();
                        }
                        #[cfg(test)]
                        ActiveRelayMessage::GetLocalAddr(sender) => {
                            sender.send(None).ok();
                        }
                        #[cfg(test)]
                        ActiveRelayMessage::PingServer(sender) => {
                            drop(sender);
                        }
                    }
                }
                _ = send_datagram_flush.tick() => {
                    self.flush_undeliverable_datagrams(true);
                }
            }
        }
    }

    /// Returns a future which will complete once connected to the relay server.
    ///
    /// The future only completes once the connection is established and retries
    /// connections.  It currently does not ever return `Err` as the retries continue
    /// forever.
    // This is using `impl Future` to return a future without a reference to self.
    fn dial_relay(&self) -> impl Future<Output = Result<Client, DialError>> + use<> {
        self.dialed.begun();
        let client_builder = self.relay_client_builder.clone();
        // ember: the UDP way asked for as the endpoint says now (`Endpoint::set_relay_udp`).
        #[cfg(not(wasm_browser))]
        let client_builder = client_builder.udp(self.udp.load(Ordering::Relaxed));
        async move {
            match time::timeout(CONNECT_TIMEOUT, client_builder.connect()).await {
                Ok(Ok(client)) => Ok(client),
                Ok(Err(err)) => Err(e!(DialError::Connect, err)),
                Err(_) => Err(e!(DialError::Timeout {
                    timeout: CONNECT_TIMEOUT
                })),
            }
        }
    }

    /// Connect another entrance before releasing the current socket. The relay makes the new socket active only once
    /// it authenticates; the old one is then closed, so the same identity does not keep displacing itself.
    fn dial_entry(
        &self,
        access: RelayUrl,
    ) -> impl Future<Output = Result<Client, DialError>> + use<> {
        let builder = Self::create_relay_builder(access, self.connection_opts.clone());
        #[cfg(not(wasm_browser))]
        let builder = builder.udp(self.udp.load(Ordering::Relaxed));
        async move {
            match time::timeout(CONNECT_TIMEOUT, builder.connect()).await {
                Ok(Ok(client)) => Ok(client),
                Ok(Err(err)) => Err(e!(DialError::Connect, err)),
                Err(_) => Err(e!(DialError::Timeout {
                    timeout: CONNECT_TIMEOUT
                })),
            }
        }
    }

    /// Runs the actor loop when connected to a relay server.
    ///
    /// Returns `Ok` if the actor needs to shut down.  `Err` is returned if the connection
    /// to the relay server is lost.
    async fn run_connected(
        &mut self,
        client: iroh_relay::client::Client,
    ) -> Result<Option<Client>, RelayConnectionError> {
        trace!("Actor loop: connected to relay");
        event!(
            target: "iroh::_events::relay::connected",
            Level::DEBUG,
            url = %self.url,
            home_relay = self.is_home_relay,
        );

        let (mut client_stream, client_sink) = client.split();
        let mut client_sink = client_sink.sink_map_err(|e| e!(RunError::ClientStreamWrite, e));

        let _endpoints_present = ClearOnDrop(self.endpoints_present.clone());
        let mut state = ConnectedRelayState {
            ping_tracker: PingTracker::default(),
            last_packet_src: None,
            pong_pending: None,
            established: false,
            same_endpoint_id_connected: false,
            measure: None,
            #[cfg(test)]
            test_pong: None,
        };

        // A buffer to pass through multiple datagrams at once as an optimisation.
        let mut send_datagrams_buf = Vec::with_capacity(SEND_DATAGRAM_BATCH_SIZE);

        // Regularly send pings so we know the connection is healthy.
        // The first ping will be sent immediately.
        let mut ping_interval = time::interval(PING_INTERVAL);
        ping_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut replacement = std::pin::pin!(MaybeFuture::None);
        let mut replacement_access: Option<RelayUrl> = None;

        let res = loop {
            if let Some(data) = state.pong_pending.take() {
                let fut = client_sink.send(ClientToRelayMsg::Pong(data));
                self.run_sending(fut, &mut state, &mut client_stream)
                    .await?;
            }
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    debug!("Shutdown.");
                    break Ok(None);
                }
                _ = state.ping_tracker.timeout() => {
                    break Err(e!(RunError::PingTimeout));
                }
                _ = ping_interval.tick() => {
                    if let Some(ping) = regular_ping(&mut state.ping_tracker) {
                        let fut = client_sink.send(ping);
                        self.run_sending(fut, &mut state, &mut client_stream).await?;
                    }
                }
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Inbox closed, shutdown.");
                        break Ok(None);
                    };
                    match msg {
                        ActiveRelayMessage::SetHomeRelay(is_home) => {
                            self.set_home_relay(is_home);
                            // We are in `run_connected`, so if we just became the home
                            // relay, publish `Connected` (the `RelayActor` only sets
                            // `Connecting` on the URL change since it cannot know our
                            // actual state).
                            if is_home {
                                self.my_relay
                                    .set_status(&self.url, RelayConnectionState::Connected);
                                self.my_relay.set_access(&self.url, self.access.clone());
                                // What the relay said of this connection before it was home.
                                self.my_relay.set_same_endpoint_id_connected(
                                    &self.url,
                                    state.same_endpoint_id_connected,
                                );
                            }
                        }
                        ActiveRelayMessage::EntrySamples(samples, round) => {
                            let allow_choose = replacement.is_none();
                            if let Some(access) =
                                self.on_entry_samples(samples, round, allow_choose)
                            {
                                replacement
                                    .as_mut()
                                    .set_future(self.dial_entry(access.clone()));
                                replacement_access = Some(access);
                            }
                        }
                        ActiveRelayMessage::UpdateEntries(entries, sender) => {
                            let needs_default = self.update_entries(entries, sender);
                            if replacement_access.as_ref().is_some_and(|access| *access != self.url && !self.entries.contains(access)) {
                                replacement.as_mut().set_none();
                                replacement_access = None;
                            }
                            if needs_default && replacement.is_none() {
                                let access = self.url.clone();
                                replacement.as_mut().set_future(self.dial_entry(access.clone()));
                                replacement_access = Some(access);
                            }
                        }
                        ActiveRelayMessage::Reconnect => break Err(e!(RunError::Reconnect)),
                        ActiveRelayMessage::UpdateAuthToken(token) => {
                            self.set_auth_token(token);
                        }
                        #[cfg(test)]
                        ActiveRelayMessage::MeasureCurrent(reply)
                            if self.live_rtt_off.load(Ordering::Relaxed) =>
                        {
                            reply.send(None).ok();
                        }
                        ActiveRelayMessage::MeasureCurrent(reply) => {
                            // A ping unanswered past `ENTRY_CURRENT_RTT_TIMEOUT` (its asker gave up) is dropped
                            // with its replies, and a new one sent.
                            if let Some(measure) = state
                                .measure
                                .as_mut()
                                .filter(|m| m.sent_at.elapsed() < ENTRY_CURRENT_RTT_TIMEOUT)
                            {
                                measure.replies.push(reply);
                            } else {
                                let data: [u8; 8] = rand::random();
                                state.measure = Some(CurrentRttMeasure {
                                    data,
                                    sent_at: Instant::now(),
                                    access: self.access.clone(),
                                    replies: vec![reply],
                                });
                                let fut = client_sink.send(ClientToRelayMsg::Ping(data));
                                self.run_sending(fut, &mut state, &mut client_stream).await?;
                            }
                        }
                        ActiveRelayMessage::CheckConnection { local_ips } => {
                            match client_stream.local_addr() {
                                Some(addr) if local_ips.contains(&addr.ip()) => {
                                    // ember: major network change keeps this socket when its local IP is still valid,
                                    // so notify `probe_now` here as well (`Err` branches reach `run` -> `trigger_probe_now`).
                                    self.trigger_probe_now();
                                    if let Some(ping) = regular_ping(&mut state.ping_tracker) {
                                        let fut = client_sink.send(ping);
                                        self.run_sending(fut, &mut state, &mut client_stream).await?;
                                    }
                                }
                                Some(_) => break Err(e!(RunError::LocalIpInvalid)),
                                None => break Err(e!(RunError::LocalAddrMissing)),
                            }
                        }
                        ActiveRelayMessage::Wake {
                            wake_gen,
                            reconnect,
                            local_ips,
                            ack,
                        } => {
                            if !self.take_wake_gen(wake_gen) {
                                if let Some(ack) = ack {
                                    let _ = ack.send(());
                                }
                                continue;
                            }
                            if reconnect {
                                self.pending_wake_ack = ack;
                                break Err(e!(RunError::Reconnect));
                            }
                            let addr_valid = match client_stream.local_addr() {
                                Some(addr) => Some(local_ips.contains(&addr.ip())),
                                #[cfg(wasm_browser)]
                                None => Some(true),
                                #[cfg(not(wasm_browser))]
                                None => None,
                            };
                            match addr_valid {
                                Some(true) => {
                                    if let Some(ack) = ack {
                                        let _ = ack.send(());
                                    }
                                    // Cancel any pre-sleep entrance replacement dial and run a
                                    // bounded health-check ping so dead half-open sockets fail fast.
                                    replacement.as_mut().set_none();
                                    replacement_access = None;
                                    self.trigger_probe_now();
                                    let data = state.ping_tracker.new_ping_bounded(
                                        WAKE_PING_MIN_TIMEOUT,
                                        WAKE_PING_MAX_TIMEOUT,
                                        WAKE_PING_UNMEASURED_TIMEOUT,
                                    );
                                    let fut = client_sink.send(ClientToRelayMsg::Ping(data));
                                    self.run_sending(fut, &mut state, &mut client_stream).await?;
                                }
                                Some(false) => {
                                    self.pending_wake_ack = ack;
                                    break Err(e!(RunError::LocalIpInvalid));
                                }
                                None => {
                                    self.pending_wake_ack = ack;
                                    break Err(e!(RunError::LocalAddrMissing));
                                }
                            }
                        }
                        #[cfg(test)]
                        ActiveRelayMessage::GetLocalAddr(sender) => {
                            let addr = client_stream.local_addr();
                            sender.send(addr).ok();
                        }
                        #[cfg(test)]
                        ActiveRelayMessage::PingServer(sender) => {
                            let data = rand::random();
                            state.test_pong = Some((data, sender));
                            let fut = client_sink.send(ClientToRelayMsg::Ping(data));
                            self.run_sending(fut, &mut state, &mut client_stream).await?;
                        }
                    }
                }
                result = &mut replacement, if replacement.is_some() => {
                    replacement.as_mut().set_none();
                    match result {
                        Ok(client) => {
                            self.set_access(replacement_access.take().expect("entry dial has an address"));
                            self.probe_interval = ENTRY_PROBE_INTERVAL;
                            break Ok(Some(client));
                        }
                        Err(err) => {
                            debug!("alternate relay entrance failed: {err:#}");
                            replacement_access = None;
                        }
                    }
                }
                count = self.relay_datagrams_send.recv_many(
                    &mut send_datagrams_buf,
                    SEND_DATAGRAM_BATCH_SIZE,
                ) => {
                    if count == 0 {
                        warn!("Datagram inbox closed, shutdown");
                        break Ok(None);
                    };
                    self.reset_inactive_timeout();
                    // ember: what waited too long is dropped, not sent late (`MAX_SEND_DATAGRAM_WAIT`).
                    let now = Instant::now();
                    send_datagrams_buf.retain(|item| {
                        let stale = item
                            .queued
                            .is_some_and(|queued| now.duration_since(queued) > MAX_SEND_DATAGRAM_WAIT);
                        if stale {
                            trace!(?MAX_SEND_DATAGRAM_WAIT, "datagram waited too long, dropping");
                        }
                        !stale
                    });
                    if send_datagrams_buf.is_empty() {
                        continue;
                    }
                    // TODO(frando): can we avoid the clone here?
                    let metrics = self.metrics.clone();
                    let packet_iter = send_datagrams_buf.drain(..).map(|item| {
                        metrics.send_relay.inc_by(item.datagrams.contents.len() as _);
                        Ok(ClientToRelayMsg::Datagrams {
                            dst_endpoint_id: item.remote_endpoint,
                            datagrams: item.datagrams,
                        })
                    });
                    let mut packet_stream = n0_future::stream::iter(packet_iter);
                    let fut = client_sink.send_all(&mut packet_stream);
                    self.run_sending(fut, &mut state, &mut client_stream).await?;
                }
                msg = client_stream.next() => {
                    let Some(msg) = msg else {
                        break Err(e!(RunError::StreamClosedServer));
                    };
                    match msg {
                        Ok(msg) => {
                            self.handle_relay_msg(msg, &mut state);
                            // reset the ping timer, we have just received a message
                            ping_interval.reset();
                        },
                        Err(err) => break Err(e!(RunError::ClientStreamRead, err)),
                    }
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    debug!("Inactive for {RELAY_INACTIVE_CLEANUP_TIME:?}, exiting (running).");
                    break Ok(None);
                }
            }
        };

        // ember: bounded, a dead connection does not hold the actor (and its inboxes) up.
        if matches!(res, Ok(None)) {
            match time::timeout(CLIENT_SINK_CLOSE_TIMEOUT, client_sink.close()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => debug!("Failed to close client sink gracefully: {err:#}"),
                Err(_) => debug!(?CLIENT_SINK_CLOSE_TIMEOUT, "Timed out closing client sink"),
            }
        }

        res.map_err(|err| state.map_err(err))
    }

    fn handle_relay_msg(&mut self, msg: RelayToClientMsg, state: &mut ConnectedRelayState) {
        match msg {
            RelayToClientMsg::Datagrams {
                remote_endpoint_id,
                datagrams,
            } => {
                trace!(len = datagrams.contents.len(), "received msg");
                // If this is a new sender, register a route for this peer.
                if state
                    .last_packet_src
                    .as_ref()
                    .map(|p| *p != remote_endpoint_id)
                    .unwrap_or(true)
                {
                    // Avoid map lookup (and its lock) with high throughput single peer.
                    state.last_packet_src = Some(remote_endpoint_id);
                    self.endpoints_present
                        .write()
                        .expect("poisoned")
                        .insert(remote_endpoint_id);
                }

                if let Err(err) = self.relay_datagrams_recv.try_send(RelayRecvDatagram {
                    url: self.url.clone(),
                    src: remote_endpoint_id,
                    datagrams,
                }) {
                    warn!("Dropping received relay packet: {err:#}");
                }
            }
            RelayToClientMsg::EndpointGone(endpoint_id) => {
                self.endpoints_present
                    .write()
                    .expect("poisoned")
                    .remove(&endpoint_id);
                // The next datagram from it registers it again.
                if state.last_packet_src == Some(endpoint_id) {
                    state.last_packet_src = None;
                }
            }
            RelayToClientMsg::Ping(data) => state.pong_pending = Some(data),
            RelayToClientMsg::Pong(data) => {
                if state.measure.as_ref().is_some_and(|m| m.data == data)
                    && let Some(measure) = state.measure.take()
                {
                    let rtt = measure.sent_at.elapsed();
                    for reply in measure.replies {
                        reply.send(Some((measure.access.clone(), rtt))).ok();
                    }
                }
                #[cfg(test)]
                {
                    if let Some((expected_data, sender)) = state.test_pong.take() {
                        if data == expected_data {
                            sender.send(()).ok();
                        } else {
                            state.test_pong = Some((expected_data, sender));
                        }
                    }
                }
                state.ping_tracker.pong_received(data);
                state.established = true;
            }
            RelayToClientMsg::Status(status) => match status {
                Status::Healthy => {
                    info!("Relay server reports: {status}");
                    state.same_endpoint_id_connected = false;
                    self.my_relay.set_same_endpoint_id_connected(&self.url, false);
                }
                Status::SameEndpointIdConnected => {
                    warn!(
                        relay = %self.url,
                        "Relay server reports problem: {status}: another endpoint with this endpoint's id (its secret key) connected; this connection is inactive"
                    );
                    state.same_endpoint_id_connected = true;
                    self.my_relay.set_same_endpoint_id_connected(&self.url, true);
                }
                _ => warn!("Relay server reports problem: {status}"),
            },
            RelayToClientMsg::Restarting { .. } => {
                trace!("Ignoring {msg:?}")
            }
            // Deprecated variants, kept for backwards compatibility with older relay protocol versions.
            RelayToClientMsg::Health { problem } => {
                warn!("Relay server reports problem: {problem}");
            }
            _ => unreachable!(
                "got unknown RelayToClientMsg but iroh is released in sync with iroh-relay"
            ),
        }
    }

    /// Run the actor main loop while sending to the relay server.
    ///
    /// While sending the actor should not read any inboxes which will give it more things
    /// to send to the relay server.
    ///
    /// # Returns
    ///
    /// On `Err` the relay connection should be disconnected.  An `Ok` return means either
    /// the actor should shut down, consult the [`ActiveRelayActor::stop_token`] and
    /// [`ActiveRelayActor::inactive_timeout`] for this, or the send was successful.
    #[instrument(name = "tx", skip_all)]
    async fn run_sending<T>(
        &mut self,
        sending_fut: impl Future<Output = Result<T, RunError>>,
        state: &mut ConnectedRelayState,
        client_stream: &mut iroh_relay::client::ClientStream,
    ) -> Result<(), RelayConnectionError> {
        // we use the same time as for our ping interval
        let send_timeout = PING_INTERVAL;

        let mut send_deadline = Instant::now() + send_timeout;
        let mut timeout = pin!(time::sleep_until(send_deadline));
        let mut sending_fut = pin!(sending_fut);
        let res = loop {
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    break Ok(());
                }
                Ok(()) = self.wake_signal.changed() => {
                    let (wake_gen, reconnect) = *self.wake_signal.borrow_and_update();
                    if wake_gen > self.last_wake_gen {
                        if reconnect {
                            self.last_wake_gen = wake_gen;
                            break Err(e!(RunError::Reconnect));
                        }
                        let bounded = Instant::now()
                            + state.ping_tracker.bounded_timeout(
                                WAKE_PING_MIN_TIMEOUT,
                                WAKE_PING_MAX_TIMEOUT,
                                WAKE_PING_UNMEASURED_TIMEOUT,
                            );
                        if bounded < send_deadline {
                            send_deadline = bounded;
                            timeout.as_mut().reset(send_deadline);
                        }
                    }
                }
                _ = &mut timeout => {
                    break Err(e!(RunError::SendTimeout));
                }
                res = &mut sending_fut => {
                    match res {
                        Ok(_) => break Ok(()),
                        Err(err) => break Err(err),
                    }
                }
                _ = state.ping_tracker.timeout() => {
                    break Err(e!(RunError::PingTimeout));
                }
                // No need to read the inbox or datagrams to send.
                msg = client_stream.next() => {
                    let Some(msg) = msg else {
                        break Err(e!(RunError::StreamClosedServer));
                    };
                    match msg {
                        Ok(msg) => self.handle_relay_msg(msg, state),
                        Err(err) => break Err(e!(RunError::ClientStreamRead, err)),
                    }
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    debug!("Inactive for {RELAY_INACTIVE_CLEANUP_TIME:?}, exiting (sending).");
                    break Ok(());
                }
            }
        };
        res.map_err(|err| state.map_err(err))
    }
}

/// ember: periodic ticks and network changes share a pending wake probe and its deadline.
fn regular_ping(tracker: &mut PingTracker) -> Option<ClientToRelayMsg> {
    tracker.new_ping_unless_bounded().map(ClientToRelayMsg::Ping)
}

/// Shared state when the [`ActiveRelayActor`] is connected to a relay server.
///
/// Common state between [`ActiveRelayActor::run_connected`] and
/// [`ActiveRelayActor::run_sending`].
#[derive(Debug)]
struct ConnectedRelayState {
    /// Tracks pings we have sent, awaits pong replies.
    ping_tracker: PingTracker,
    /// The [`EndpointId`] from whom we received the last packet.
    ///
    /// This is to avoid a slower lookup in [`ActiveRelayActor::endpoints_present`]
    /// when we are only communicating to a single remote endpoint.
    last_packet_src: Option<EndpointId>,
    /// A pong we need to send ASAP.
    pong_pending: Option<[u8; 8]>,
    /// Whether the connection is to be considered established.
    ///
    /// This is set to `true` once a pong was received from the server.
    established: bool,
    /// ember: the relay said it holds this connection inactive for another of the same endpoint id
    /// (`Status::SameEndpointIdConnected`), until it said `Healthy`. Kept here as well as in the home relay status,
    /// which takes it only while this relay is home: one that becomes home later says it then (`SetHomeRelay`).
    same_endpoint_id_connected: bool,
    /// ember: a ping of this connection's own measuring its round trip for entrance probes
    /// (`ActiveRelayMessage::MeasureCurrent`), apart from the health pings of `ping_tracker`.
    measure: Option<CurrentRttMeasure>,
    #[cfg(test)]
    test_pong: Option<([u8; 8], oneshot::Sender<()>)>,
}

/// ember: see [`ConnectedRelayState::measure`].
#[derive(Debug)]
struct CurrentRttMeasure {
    data: [u8; 8],
    sent_at: Instant,
    access: RelayUrl,
    replies: Vec<oneshot::Sender<Option<(RelayUrl, Duration)>>>,
}

impl ConnectedRelayState {
    fn map_err(&self, error: RunError) -> RelayConnectionError {
        if self.established {
            e!(RelayConnectionError::Established, error)
        } else {
            e!(RelayConnectionError::Handshake, error)
        }
    }
}

pub(super) enum RelayActorMessage {
    MaybeCloseRelaysOnRebind,
    /// ember: every active relay's link dialed again.
    Reconnect,
    SetEntries(Vec<(RelayUrl, Vec<RelayUrl>)>),
    NetworkChange {
        report: Report,
    },
    /// ember: the relay removed from the endpoint (`Endpoint::remove_relay`): out of this actor's map and its excludes,
    /// its connection to it ended at once, and its home chosen again where it was that relay.
    RemoveRelay(RelayUrl, oneshot::Sender<()>),
    /// ember: a relay inserted into the endpoint (`Endpoint::insert_relay`): the one this actor was bound to be home on
    /// is its again (or another transport's excluded again), and an actor with no home takes it as its home. Replies
    /// `true` if this actor is now connecting to `RelayUrl` as its home relay.
    InsertRelay(RelayUrl, Arc<RelayConfig>, oneshot::Sender<bool>),
    /// Trigger an immediate health check on all relay connections.
    ///
    /// Sent after a major network change to detect broken connections faster
    /// using RTT-based timeouts instead of the default 5s ping timeout.
    CheckConnectionAfterNetworkChange,
    /// ember: wake all active relay links after process suspension / foreground transition
    /// (`Endpoint::wake`). Replies on `done` with the relays reconnected, once each has dropped its previous socket and
    /// entered dialing.
    Wake {
        kind: WakeKind,
        done: oneshot::Sender<Vec<RelayUrl>>,
    },
    #[cfg(test)]
    HasActiveRelay(RelayUrl, oneshot::Sender<bool>),
}

#[derive(Debug, Clone)]
pub(crate) struct RelaySendItem {
    /// The destination for the datagrams.
    pub(crate) remote_endpoint: EndpointId,
    /// The home relay of the remote endpoint.
    pub(crate) url: RelayUrl,
    /// One or more datagrams to send.
    pub(crate) datagrams: Datagrams,
    /// ember: when it was queued to be sent, if it is to be dropped after waiting `MAX_SEND_DATAGRAM_WAIT`.
    pub(crate) queued: Option<Instant>,
}

/// ember: what a wake asks of the relay connections (`Endpoint::wake`, `Endpoint::reconnect_relays_from_before_wake`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeKind {
    /// Each is pinged at once and given a short time to answer.
    Check,
    /// A connection of before the wake did not answer: each dialed before the wake is dialed again, those dialed since
    /// are left as they are.
    Unanswered,
    /// Each is dialed again, whenever it was dialed: the network changed, a person retries, or the process slept long.
    Reconnect,
}

impl WakeKind {
    pub(crate) fn reconnects(self) -> bool {
        !matches!(self, Self::Check)
    }
}

/// ember: how often the endpoint woke, shared by its relay transports.
#[derive(Debug, Clone, Default)]
pub(crate) struct WakeCount(Arc<AtomicU64>);

impl WakeCount {
    /// The process woke: connections dialed until now may have died while it slept.
    pub(crate) fn note(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn get(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// ember: during which wake (`WakeCount`) a relay's connection, or the dial for it on its way, was begun.
///
/// Counted in wakes, not measured in time: a clock stands still or jumps while the process sleeps, and a dial's age says
/// nothing of whether the process slept since.
#[derive(Debug, Clone, Default)]
struct DialedInWake {
    wakes: WakeCount,
    /// The count as the dial began; 0 with neither a connection nor a dial, or one from before the first wake.
    begun_in: Arc<AtomicU64>,
}

impl DialedInWake {
    fn new(wakes: WakeCount) -> Self {
        Self {
            wakes,
            begun_in: Default::default(),
        }
    }

    /// A dial begins, in place of any connection or dial before it.
    fn begun(&self) {
        self.begun_in.store(self.wakes.get(), Ordering::SeqCst);
    }

    /// The connection ended or its dial failed.
    fn ended(&self) {
        self.begun_in.store(0, Ordering::SeqCst);
    }

    /// Whether there is a connection or a dial, and it was begun since the endpoint last woke.
    fn since_last_wake(&self) -> bool {
        let begun_in = self.begun_in.load(Ordering::SeqCst);
        begun_in != 0 && begun_in == self.wakes.get()
    }
}

pub(super) struct RelayActor {
    config: Config,
    /// Queue on which to put received datagrams.
    relay_datagram_recv_queue: mpsc::Sender<RelayRecvDatagram>,
    /// The actors managing each currently used relay server.
    ///
    /// These actors will exit when they have any inactivity.  Otherwise they will keep
    /// trying to maintain a connection to the relay server as needed.
    active_relays: BTreeMap<RelayUrl, ActiveRelayHandle>,
    /// The tasks for the [`ActiveRelayActor`]s in `active_relays` above.
    active_relay_tasks: JoinSet<()>,
    entry_overrides: Option<BTreeMap<RelayUrl, Vec<RelayUrl>>>,
    /// ember: monotonically increasing wake generation for [`RelayActorMessage::Wake`].
    wake_gen: u64,
    cancel_token: CancellationToken,
}

#[derive(Debug, Clone)]
pub(crate) struct Config {
    pub my_relay: HomeRelayWatch,
    pub secret_key: SecretKey,
    #[cfg(not(wasm_browser))]
    pub dns_resolver: DnsResolver,
    /// Proxy
    pub proxy_url: Option<Url>,
    /// ember: whether relays are asked for their UDP way, read at each dial.
    pub relay_udp: Arc<AtomicBool>,
    /// ember: how often the endpoint woke (`Endpoint::wake`, `Endpoint::note_wake`).
    pub wakes: WakeCount,
    /// If the last net_report report, reports IPv6 to be available.
    pub ipv6_reported: Arc<AtomicBool>,
    pub tls_config: rustls::ClientConfig,
    pub metrics: Arc<SocketMetrics>,
    /// Per-relay configuration. Consulted when starting a connection to
    /// look up the auth token and any future per-relay options.
    pub relay_map: RelayMap,
    pub relay_allowlist: crate::socket::relay_policy::RelayAllowlist,
    pub relay_policies: crate::socket::relay_policy::RelayPolicies,
    /// ember: relays of `relay_map` this actor is not home on, another relay transport's
    /// (`Builder::home_on_every_relay`: the first transport has the endpoint's whole map, relays inserted later with it,
    /// the others one relay each). Shared with the transport's sender (`RelaySender::owns`): a relay removed from the
    /// endpoint is taken out of it, and put back as it is inserted again (`RelayActorMessage::InsertRelay`).
    pub excludes: Excludes,
    /// ember: the relay this actor was bound to be home on, where it is one of `Builder::home_on_every_relay`'s
    /// transports but the first: inserted again after it was removed, it is this actor's again.
    pub own: Option<RelayUrl>,
    /// ember: the relays the other transports were bound to be home on (the first transport's): inserted again after
    /// they were removed, they are excluded here again.
    pub others: Vec<RelayUrl>,
    /// ember: whether the endpoint was built with `Builder::home_on_every_relay`, so each relay path dials its own URL
    /// rather than borrowing another relay's connection via `endpoints_present`.
    pub home_on_every_relay: bool,
}

/// ember: the relays a relay transport is not home on (`Config::excludes`), as its actor and its sender share them.
pub(crate) type Excludes = Arc<std::sync::RwLock<Vec<RelayUrl>>>;

/// Connection state of the home relay.
///
/// Published via [`HomeRelayWatch`] so that [`Endpoint::online`] and the public
/// [`Endpoint::home_relay_status`] watcher can observe the connection state.
/// This type is `pub(crate)`; the public surface lives on
/// [`crate::endpoint::RelayStatus`], and this enum is intentionally free to
/// evolve without affecting the public API.
///
/// [`Endpoint::online`]: crate::Endpoint::online
/// [`Endpoint::home_relay_status`]: crate::Endpoint::home_relay_status
#[derive(Debug, Clone)]
pub(crate) enum RelayConnectionState {
    /// Dialing or performing the relay handshake.
    Connecting,
    /// Connected and handshaked.
    Connected,
    /// Not connected. Either the connection was lost after having been
    /// established, or an attempt to connect failed.
    ///
    /// `last_error` carries the most recent connection error, if any. The
    /// initial transition into this state (before any attempt has produced
    /// an error) carries `None`.
    ///
    /// The `Arc` is compared by pointer identity: each new failure produces
    /// a fresh allocation, so the watcher fires on every new error.
    Disconnected { last_error: Option<Arc<AnyError>> },
}

impl RelayConnectionState {
    pub(crate) fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    pub(crate) fn last_error(&self) -> Option<&Arc<AnyError>> {
        match self {
            Self::Disconnected { last_error } => last_error.as_ref(),
            _ => None,
        }
    }
}

impl PartialEq for RelayConnectionState {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Connecting, Self::Connecting) | (Self::Connected, Self::Connected) => true,
            (Self::Disconnected { last_error: a }, Self::Disconnected { last_error: b }) => {
                match (a, b) {
                    (None, None) => true,
                    (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

impl Eq for RelayConnectionState {}

/// Shared watchable for the home relay URL and connection status.
///
/// Owned by [`RelayActor`] and cloned into each [`ActiveRelayActor`].
///
/// # Write discipline
///
/// The [`RelayActor`] writes the URL (via [`Self::set`] and [`Self::clear`]).
/// Each [`ActiveRelayActor`] updates only the status (via [`Self::set_status`]),
/// which guards against stale writes: if another relay has become home since this actor
/// was designated, the write is silently dropped.
#[derive(Debug, Clone)]
pub(crate) struct HomeRelayWatch {
    inner: Watchable<Option<RelayStatus>>,
}

impl Default for HomeRelayWatch {
    fn default() -> Self {
        Self {
            inner: Watchable::new(None),
        }
    }
}

impl HomeRelayWatch {
    /// Set the home relay URL and status. Used by [`RelayActor`] on relay changes.
    fn set(&self, url: RelayUrl, state: RelayConnectionState) {
        let _ = self.inner.set(Some(RelayStatus::new(url, state)));
    }

    /// Clear the home relay (no preferred relay). Used by [`RelayActor`].
    fn clear(&self) {
        let _ = self.inner.set(None);
    }

    /// Update the status, but only if `url` is still the current home relay.
    ///
    /// This is the only write method [`ActiveRelayActor`] should use. It prevents a
    /// demoted actor from overwriting a newer home relay's status: the [`RelayActor`]
    /// updates the URL in the watchable *before* sending `SetHomeRelay(false)`, so by
    /// the time the old actor tries to write, the URL no longer matches.
    fn set_status(&self, url: &RelayUrl, state: RelayConnectionState) {
        if let Some(current) = self.inner.get().filter(|s| s.url() == url) {
            let _ = self.inner.set(Some(
                RelayStatus::new(url.clone(), state).with_access(current.access_url().clone()),
            ));
        }
    }

    /// The address carrying this relay connection, while this relay is still the home one.
    fn set_access(&self, url: &RelayUrl, access: RelayUrl) {
        if let Some(current) = self.inner.get().filter(|s| s.url() == url) {
            let _ = self.inner.set(Some(current.with_access(access)));
        }
    }

    /// ember: whether the relay holds this connection inactive for another of the same endpoint id, while `url` is
    /// still the home relay (as `set_status`).
    fn set_same_endpoint_id_connected(&self, url: &RelayUrl, same: bool) {
        if let Some(current) = self
            .inner
            .get()
            .filter(|s| s.url() == url && s.same_endpoint_id_connected() != same)
        {
            let _ = self
                .inner
                .set(Some(current.with_same_endpoint_id_connected(same)));
        }
    }

    fn get(&self) -> Option<RelayStatus> {
        self.inner.get()
    }

    pub(crate) fn watch(&self) -> n0_watcher::Direct<Option<RelayStatus>> {
        self.inner.watch()
    }
}

impl RelayActor {
    pub(super) fn new(
        config: Config,
        relay_datagram_recv_queue: mpsc::Sender<RelayRecvDatagram>,
        cancel_token: CancellationToken,
    ) -> Self {
        Self {
            config,
            relay_datagram_recv_queue,
            active_relays: Default::default(),
            active_relay_tasks: JoinSet::new(),
            entry_overrides: None,
            wake_gen: 0,
            cancel_token,
        }
    }

    pub(super) async fn run(
        mut self,
        mut receiver: mpsc::Receiver<RelayActorMessage>,
        mut datagram_send_channel: mpsc::Receiver<RelaySendItem>,
    ) {
        // ember: home on its one relay at once, not after net_report's first report.
        if let Some(url) = self.only_relay() {
            self.config
                .my_relay
                .set(url.clone(), RelayConnectionState::Connecting);
            self.set_home_relay(url).await;
        }

        loop {
            tokio::select! {
                biased;
                _ = self.cancel_token.cancelled() => {
                    debug!("shutting down");
                    break;
                }
                Some(res) = self.active_relay_tasks.join_next() => {
                    match res {
                        Ok(()) => (),
                        Err(err) if err.is_panic() => {
                            error!("ActiveRelayActor task panicked: {err:#?}");
                        }
                        Err(err) if err.is_cancelled() => {
                            error!("ActiveRelayActor cancelled: {err:#?}");
                        }
                        Err(err) => error!("ActiveRelayActor failed: {err:#?}"),
                    }
                    self.reap_active_relays();
                }
                msg = receiver.recv() => {
                    let Some(msg) = msg else {
                        debug!("Inbox dropped, shutting down.");
                        break;
                    };
                    let cancel_token = self.cancel_token.child_token();
                    cancel_token.run_until_cancelled(self.handle_msg(msg)).await;
                }
                item = datagram_send_channel.recv() => {
                    let Some(item) = item else {
                        debug!("Datagram send channel dropped, shutting down.");
                        break;
                    };
                    let token = self.cancel_token.child_token();
                    token.run_until_cancelled(self.try_send_datagram(item)).await;
                }
            }
        }

        // try shutdown
        if time::timeout(Duration::from_secs(3), self.close_all_active_relays())
            .await
            .is_err()
        {
            warn!("Failed to shut down all ActiveRelayActors");
        }
    }

    async fn handle_msg(&mut self, msg: RelayActorMessage) {
        match msg {
            RelayActorMessage::NetworkChange { report } => {
                self.on_network_change(report).await;
            }
            RelayActorMessage::MaybeCloseRelaysOnRebind => {
                self.maybe_close_relays_on_rebind().await;
            }
            RelayActorMessage::Reconnect => {
                for handle in self.active_relays.values() {
                    handle
                        .inbox_addr
                        .send(ActiveRelayMessage::Reconnect)
                        .await
                        .ok();
                }
            }
            RelayActorMessage::SetEntries(entries) => {
                let entries: BTreeMap<_, _> = entries.into_iter()
                    .filter(|(url, _)| self.config.relay_allowlist.allows(url))
                    .map(|(url, list)| (url, list.into_iter().filter(|entry| self.config.relay_allowlist.allows(entry)).collect::<Vec<_>>()))
                    .collect();
                for (url, handle) in &self.active_relays {
                    let list = entries.get(url).cloned().unwrap_or_default();
                    handle
                        .inbox_addr
                        .send(ActiveRelayMessage::UpdateEntries(
                            list,
                            handle.inbox_addr.clone(),
                        ))
                        .await
                        .ok();
                }
                self.entry_overrides = Some(entries);
            }
            RelayActorMessage::CheckConnectionAfterNetworkChange => {
                self.check_connection_after_network_change().await;
            }
            RelayActorMessage::Wake { kind, done } => {
                let reconnected = self.wake_active_relays(kind).await;
                done.send(reconnected).ok();
            }
            RelayActorMessage::RemoveRelay(url, done) => {
                self.remove_relay(url).await;
                done.send(()).ok();
            }
            RelayActorMessage::InsertRelay(url, config, done) => {
                let connecting_home = self.insert_relay(url, config).await;
                done.send(connecting_home).ok();
            }
            #[cfg(test)]
            RelayActorMessage::HasActiveRelay(url, done) => {
                let active = self
                    .active_relays
                    .get(&url)
                    .is_some_and(|handle| !handle.inbox_addr.is_closed());
                done.send(active).ok();
            }
        }
    }

    /// ember: `url` removed from the endpoint. Upstream only took it out of the endpoint's map, which the relay
    /// transports of `Builder::home_on_every_relay` but the first do not share: they stayed connected to it, home on
    /// it, and the endpoint's address went on naming it. Here every actor takes it out of its map and its excludes,
    /// ends its connection to it at once, and chooses its home again where it was that relay.
    async fn remove_relay(&mut self, url: RelayUrl) {
        self.config.relay_map.remove(&url);
        self.config
            .excludes
            .write()
            .expect("poisoned")
            .retain(|u| u != &url);
        if let Some(handle) = self.active_relays.remove(&url) {
            info!(%url, "relay removed: its connection ended");
            handle.stop.cancel();
        }
        let was_home = self
            .config
            .my_relay
            .get()
            .is_some_and(|status| status.url() == &url);
        if was_home {
            self.config.my_relay.clear();
            if let Some(next) = self.homes().into_iter().next() {
                info!(home = %next, removed = %url, "home relay removed: home is now another");
                self.config
                    .my_relay
                    .set(next.clone(), RelayConnectionState::Connecting);
                self.set_home_relay(next).await;
            }
        }
        self.log_active_relay();
    }

    /// ember: `url` inserted into the endpoint (its map has it already, the first transport's being the endpoint's):
    /// the relay this actor was bound to be home on is its again, one another transport was is excluded again, and an
    /// actor home on none takes one it may be home on. Returns `true` if `url` is now this actor's connecting home.
    async fn insert_relay(&mut self, url: RelayUrl, config: Arc<RelayConfig>) -> bool {
        // stillfail: a token renewed reaches the actor already running for it, whose dials read their options once
        // as it started (`start_active_relay`). (One for another transport ends below.)
        if let Some(handle) = self.active_relays.get(&url) {
            handle
                .inbox_addr
                .send(ActiveRelayMessage::UpdateAuthToken(config.auth_token.clone()))
                .await
                .ok();
        }
        if self.config.own.as_ref() == Some(&url) {
            self.config.relay_map.insert(url.clone(), config);
        } else if self.config.others.contains(&url) {
            {
                let mut excludes = self.config.excludes.write().expect("poisoned");
                if !excludes.contains(&url) {
                    excludes.push(url.clone());
                }
            }
            // ember: the first transport's map had `url` before this message, so it may have connected to it, even be
            // home on it; another transport is home on it now, and two connections of one endpoint id to one relay
            // displace each other (`SameEndpointIdConnected`). As `remove_relay`: its connection here ends, and home is
            // chosen again below.
            if let Some(handle) = self.active_relays.remove(&url) {
                info!(%url, "relay inserted for another transport: its connection here ended");
                handle.stop.cancel();
                self.log_active_relay();
            }
            if self
                .config
                .my_relay
                .get()
                .is_some_and(|status| status.url() == &url)
            {
                info!(%url, "relay inserted for another transport: home here is chosen again");
                self.config.my_relay.clear();
            }
        }
        if self.config.my_relay.get().is_none()
            && let Some(home) = self.homes().into_iter().next()
        {
            info!(%home, "relay inserted: home on it");
            self.config
                .my_relay
                .set(home.clone(), RelayConnectionState::Connecting);
            self.set_home_relay(home).await;
        }
        self.config
            .my_relay
            .get()
            .is_some_and(|status| status.url() == &url && !status.is_connected())
    }

    /// Sends datagrams to the correct [`ActiveRelayActor`].
    ///
    /// ember: if that actor's queue is full the datagrams are dropped, as a socket drops what it has no room for.
    /// Upstream waited for room, and while it waited no datagram went to any other relay: one relay being dialed (or
    /// not answering) held every relay of this transport up to `UNDELIVERABLE_DATAGRAM_TIMEOUT`, 3 s, at a time.
    async fn try_send_datagram(&mut self, item: RelaySendItem) {
        let url = item.url.clone();
        let handle = self.active_relay_handle_for_endpoint(&item.url, &item.remote_endpoint);
        let Some(handle) = handle else { return; };
        match handle.datagrams_send_queue.try_send(item) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                warn!(?url, "Dropped datagram(s): ActiveRelayActor closed.");
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                trace!(?url, "Dropped datagram(s): ActiveRelayActor's queue is full.");
            }
        }
    }

    /// ember: the relays this actor may be home on: its map's, but those another relay transport is home on
    /// (`Config::excludes`).
    fn homes(&self) -> Vec<RelayUrl> {
        let mut urls = self.config.relay_map.urls::<Vec<RelayUrl>>();
        let excludes = self.config.excludes.read().expect("poisoned");
        urls.retain(|u| !excludes.contains(u) && self.config.relay_allowlist.allows(u));
        urls
    }

    /// ember: the one relay this actor may be home on, if it is one alone.
    fn only_relay(&self) -> Option<RelayUrl> {
        let mut urls = self.homes();
        if urls.len() == 1 { urls.pop() } else { None }
    }

    async fn on_network_change(&mut self, report: Report) {
        let prev = self.config.my_relay.get();
        let prev_url = prev.as_ref().map(RelayStatus::url);
        // ember: net_report's choice if this actor may be home on it, else the nearest of those it may be (its one
        // relay, as a relay transport of `Builder::home_on_every_relay` has). When net_report has no latency samples
        // for any of `homes` (for example `NetReportConfig::minimal()` on relays without QAD, after a dynamic
        // `insert_relay` puts more than one relay on transport 0), keep the current home if still allowed or fall back
        // to the first home instead of dropping `my_relay`.
        let homes = self.homes();
        let preferred = match report.preferred_relay {
            Some(url) if homes.contains(&url) => Some(url),
            _ if homes.len() == 1 => homes.first().cloned(),
            _ => report
                .relay_latency
                .iter()
                .filter(|(_, url, _)| homes.contains(url))
                .min_by_key(|(_, _, latency)| *latency)
                .map(|(_, url, _)| url.clone())
                .or_else(|| prev_url.filter(|url| homes.contains(url)).cloned())
                .or_else(|| homes.first().cloned()),
        };
        if preferred.as_ref() == prev_url {
            // No change.
            return;
        }

        if let Some(relay_url) = preferred {
            self.config.metrics.relay_home_change.inc();

            // On change, notify all currently connected relay servers and
            // start connecting to our home relay if we are not already.
            info!("home is now relay {}, was {:?}", relay_url, prev_url);
            // Publish `Connecting` initially. If an `ActiveRelayActor` already
            // exists for this URL it will republish its actual status (e.g.
            // `Connected`) when it receives the `SetHomeRelay(true)` message
            // sent below.
            self.config
                .my_relay
                .set(relay_url.clone(), RelayConnectionState::Connecting);
            self.set_home_relay(relay_url).await;
        } else {
            self.config.my_relay.clear();
        }
    }

    async fn set_home_relay(&mut self, home_url: RelayUrl) {
        let home_url_ref = &home_url;
        n0_future::join_all(self.active_relays.iter().map(|(url, handle)| async move {
            let is_preferred = url == home_url_ref;
            handle
                .inbox_addr
                .send(ActiveRelayMessage::SetHomeRelay(is_preferred))
                .await
                .ok()
        }))
        .await;
        // Ensure we have an ActiveRelayActor for the current home relay.
        let _ = self.active_relay_handle(home_url);
    }

    /// Returns the handle for the [`ActiveRelayActor`] to reach `remote_endpoint`.
    ///
    /// The endpoint is expected to be reachable on `url`, but if no [`ActiveRelayActor`] for
    /// `url` exists but another existing [`ActiveRelayActor`] already knows about the endpoint,
    /// that other endpoint is used.
    fn active_relay_handle_for_endpoint(
        &mut self,
        url: &RelayUrl,
        remote_endpoint: &EndpointId,
    ) -> Option<ActiveRelayHandle> {
        if !self.config.relay_allowlist.allows(url)
            || !self.config.relay_policies.usable(remote_endpoint, url)
        {
            return None;
        }
        if let Some(handle) = self.active_relays.get(url) {
            return Some(handle.clone());
        }
        // ember: on `Builder::home_on_every_relay`, each multipath relay path names its own relay; sending `url`'s
        // packets through another relay's connection opens a path named `url` whose RTT, per-remote policy, and
        // lifecycle belong to the other relay. Dial `url` itself so a reachable extra relay opens genuinely and an
        // unreachable one never opens a misnamed path.
        if self.config.home_on_every_relay {
            return self.active_relay_handle(url.clone());
        }

        // If we don't have an open connection to the remote endpoint's home relay, see if
        // we have an open connection to a relay endpoint where we'd heard from that peer
        // already.  E.g. maybe they dialed our home relay recently.
        // ember: read from each connection's `endpoints_present`, asking no actor and waiting for none.
        let found_relay = self
            .active_relays
            .iter()
            .find(|(candidate, handle)| {
                self.config.relay_policies.usable(remote_endpoint, candidate)
                    && handle
                        .endpoints_present
                        .read()
                        .expect("poisoned")
                        .contains(remote_endpoint)
            })
            .map(|(url, _)| url.clone());
        let url = found_relay.unwrap_or(url.clone());
        self.active_relay_handle(url)
    }

    /// Returns the handle of the [`ActiveRelayActor`].
    fn active_relay_handle(&mut self, url: RelayUrl) -> Option<ActiveRelayHandle> {
        if !self.config.relay_allowlist.allows(&url) { return None; }
        Some(match self.active_relays.get(&url) {
            Some(e) => e.clone(),
            None => {
                let handle = self.start_active_relay(url.clone());
                if Some(&url) == self.config.my_relay.get().as_ref().map(RelayStatus::url)
                    && let Err(err) = handle
                        .inbox_addr
                        .try_send(ActiveRelayMessage::SetHomeRelay(true))
                {
                    error!("Home relay not set, send to new actor failed: {err:#}.");
                }
                self.active_relays.insert(url, handle.clone());
                self.log_active_relay();
                handle
            }
        })
    }

    fn start_active_relay(&mut self, url: RelayUrl) -> ActiveRelayHandle {
        debug!(?url, "Adding relay connection");

        let relay_config = self.config.relay_map.get(&url);
        let auth_token = relay_config.as_ref().and_then(|cfg| cfg.auth_token.clone());
        let entry_probes = relay_config.as_ref().is_none_or(|cfg| cfg.entry_probes);
        let entries = match &self.entry_overrides {
            Some(overrides) => overrides.get(&url).cloned().unwrap_or_default(),
            None => relay_config
                .as_ref()
                .map(|cfg| cfg.entries.clone())
                .unwrap_or_default(),
        };
        let connection_opts = RelayConnectionOptions {
            secret_key: self.config.secret_key.clone(),
            #[cfg(not(wasm_browser))]
            dns_resolver: self.config.dns_resolver.clone(),
            proxy_url: self.config.proxy_url.clone(),
            prefer_ipv6: self.config.ipv6_reported.clone(),
            tls_config: self.config.tls_config.clone(),
            auth_token,
            udp: self.config.relay_udp.clone(),
        };

        // ember: as many as the transport's queue holds, all of them maybe for this relay.
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(super::RELAY_DATAGRAM_QUEUE);
        let endpoints_present = EndpointsPresent::default();
        let (inbox_tx, inbox_rx) = mpsc::channel(64);
        let span = info_span!("active-relay", %url);
        let stop = self.cancel_token.child_token();
        let opts = ActiveRelayActorOptions {
            url,
            endpoints_present: endpoints_present.clone(),
            inbox: inbox_rx,
            relay_datagrams_send: send_datagram_rx,
            relay_datagrams_recv: self.relay_datagram_recv_queue.clone(),
            connection_opts,
            entries,
            entry_probes,
            stop_token: stop.clone(),
            metrics: self.config.metrics.clone(),
            my_relay: self.config.my_relay.clone(),
        };
        let mut actor = ActiveRelayActor::new(opts);
        let (wake_tx, wake_rx) = watch::channel((0u64, false));
        actor.set_wake_signal(wake_rx);
        let dialed = DialedInWake::new(self.config.wakes.clone());
        actor.set_dialed(dialed.clone());
        actor.start_entry_probes(inbox_tx.clone());
        self.active_relay_tasks.spawn(
            async move {
                actor.run().await;
            }
            .instrument(span),
        );
        let handle = ActiveRelayHandle {
            stop,
            endpoints_present,
            wake_signal: wake_tx,
            dialed,
            inbox_addr: inbox_tx,
            datagrams_send_queue: send_datagram_tx,
        };
        self.log_active_relay();
        handle
    }

    /// Triggers an immediate health check on all relay connections after a network change.
    async fn check_connection_after_network_change(&mut self) {
        self.send_check_connection().await;
    }

    /// ember: wakes all active relay actors after process suspension / foreground transition.
    ///
    /// Returns the relays reconnected. [`WakeKind::Unanswered`] leaves out those dialing or connected since the last
    /// wake: their connection cannot have died while the process slept, and dialing it again only costs whatever waits
    /// for it another round of handshakes. One in its backoff has no connection and is dialed at once.
    async fn wake_active_relays(&mut self, kind: WakeKind) -> Vec<RelayUrl> {
        self.reap_active_relays();
        let reconnect = kind.reconnects();
        let relays: Vec<(RelayUrl, ActiveRelayHandle)> = self
            .active_relays
            .iter()
            .filter(|(url, handle)| {
                let kept = kind == WakeKind::Unanswered && handle.dialed.since_last_wake();
                if kept {
                    debug!(%url, "dialed since the last wake, left as it is");
                }
                !kept
            })
            .map(|(url, handle)| (url.clone(), handle.clone()))
            .collect();
        if relays.is_empty() {
            return Vec::new();
        }
        self.wake_gen = self.wake_gen.wrapping_add(1);
        let wake_gen = self.wake_gen;

        #[cfg(not(wasm_browser))]
        let local_ips: Vec<_> = if reconnect {
            Vec::new()
        } else {
            let ifs = interfaces::State::new().await;
            ifs.interfaces
                .values()
                .flat_map(|netif| netif.addrs())
                .map(|ipnet| ipnet.addr())
                .collect()
        };
        #[cfg(wasm_browser)]
        let local_ips = Vec::new();

        // Interrupt any actor blocked in `run_sending` first (non-blocking).
        for (_, handle) in &relays {
            handle.wake_signal.send_replace((wake_gen, reconnect));
        }

        let send_futs = relays.iter().map(|(_, handle)| {
            let local_ips = local_ips.clone();
            async move {
                let (ack, rx) = if reconnect {
                    let (tx, rx) = oneshot::channel();
                    (Some(tx), Some(rx))
                } else {
                    (None, None)
                };
                if handle
                    .inbox_addr
                    .send(ActiveRelayMessage::Wake {
                        wake_gen,
                        reconnect,
                        local_ips,
                        ack,
                    })
                    .await
                    .is_ok()
                    && let Some(rx) = rx
                {
                    rx.await.ok();
                }
            }
        });
        n0_future::join_all(send_futs).await;
        if reconnect {
            relays.into_iter().map(|(url, _)| url).collect()
        } else {
            Vec::new()
        }
    }

    /// Closes the relay connections not originating from a local IP address.
    ///
    /// Called in response to a rebind, any relay connection originating from an address
    /// that's not known to be currently a local IP address should be closed.  All the other
    /// relay connections are pinged.
    async fn maybe_close_relays_on_rebind(&mut self) {
        self.send_check_connection().await;
        self.log_active_relay();
    }

    /// Sends a [`ActiveRelayMessage::CheckConnection`] to all active relays with current
    /// local IPs.
    async fn send_check_connection(&self) {
        #[cfg(not(wasm_browser))]
        let ifs = interfaces::State::new().await;
        #[cfg(not(wasm_browser))]
        let local_ips: Vec<_> = ifs
            .interfaces
            .values()
            .flat_map(|netif| netif.addrs())
            .map(|ipnet| ipnet.addr())
            .collect();
        // In browsers, we don't have this information. This will do the right thing
        // in the ActiveRelayActor, though.
        #[cfg(wasm_browser)]
        let local_ips = Vec::new();
        let send_futs = self.active_relays.values().map(|handle| {
            let local_ips = local_ips.clone();
            async move {
                handle
                    .inbox_addr
                    .send(ActiveRelayMessage::CheckConnection { local_ips })
                    .await
                    .ok();
            }
        });
        n0_future::join_all(send_futs).await;
    }

    /// Cleans up [`ActiveRelayActor`]s which have stopped running.
    fn reap_active_relays(&mut self) {
        self.active_relays
            .retain(|_url, handle| !handle.inbox_addr.is_closed());

        // Make sure home relay exists
        if let Some(status) = self.config.my_relay.get() {
            let _ = self.active_relay_handle(status.url().clone());
        }
        self.log_active_relay();
    }

    /// Stops all [`ActiveRelayActor`]s and awaits for them to finish.
    async fn close_all_active_relays(&mut self) {
        self.cancel_token.cancel();
        let tasks = std::mem::take(&mut self.active_relay_tasks);
        tasks.join_all().await;

        self.log_active_relay();
    }

    fn log_active_relay(&self) {
        debug!("{} active relay conns{}", self.active_relays.len(), {
            let mut s = String::new();
            if !self.active_relays.is_empty() {
                s += ":";
                for endpoint in self.active_relay_sorted() {
                    s += &format!(" relay-{endpoint}");
                }
            }
            s
        });
    }

    fn active_relay_sorted(&self) -> impl Iterator<Item = RelayUrl> + use<> {
        let mut ids: Vec<_> = self.active_relays.keys().cloned().collect();
        ids.sort();

        ids.into_iter()
    }
}

/// Handle to one [`ActiveRelayActor`].
#[derive(Debug, Clone)]
struct ActiveRelayHandle {
    /// ember: ends its actor (its relay removed: `RelayActor::remove_relay`).
    stop: CancellationToken,
    /// ember: the endpoints its connection reaches (`EndpointsPresent`).
    endpoints_present: EndpointsPresent,
    /// ember: out-of-band wake signal interrupting `ActiveRelayActor::run_sending`.
    wake_signal: watch::Sender<(u64, bool)>,
    /// ember: in which wake its connection was dialed, read without asking the actor.
    dialed: DialedInWake,
    inbox_addr: mpsc::Sender<ActiveRelayMessage>,
    datagrams_send_queue: mpsc::Sender<RelaySendItem>,
}

/// A single datagram received from a relay server.
///
/// This could be either a QUIC or DISCO packet.
#[derive(Debug)]
pub(crate) struct RelayRecvDatagram {
    pub(crate) url: RelayUrl,
    pub(crate) src: EndpointId,
    pub(crate) datagrams: Datagrams,
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };

    use iroh_base::{EndpointId, RelayUrl, SecretKey};
    use iroh_relay::{
        PingTracker,
        protos::relay::Datagrams,
        tls::{CaTlsConfig, default_provider},
    };
    use n0_error::{AnyError as Error, Result, StackResultExt, StdResultExt};
    use n0_tracing_test::traced_test;
    use n0_watcher::Watcher;
    use tokio::sync::{mpsc, oneshot, watch};
    use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
    use tracing::{Instrument, info, info_span};

    use super::{
        ActiveRelayActor, ActiveRelayActorOptions, ActiveRelayHandle, ActiveRelayMessage, Config,
        DialedInWake, HomeRelayWatch, MAX_SEND_DATAGRAM_WAIT, RELAY_INACTIVE_CLEANUP_TIME,
        RelayActor, RelayConnectionOptions, RelayConnectionState, RelayRecvDatagram, RelaySendItem,
        UNDELIVERABLE_DATAGRAM_TIMEOUT, WakeCount, WakeKind,
    };

    /// ember: a probe of an entrance hands the endpoint's issued token on to its own identity, leaves a shared token as
    /// it is, and goes with none where the endpoint's token is itself handed on.
    #[test]
    fn entry_probes_hand_an_issued_token_on() {
        let owner = SecretKey::from_bytes(&[1; 32]);
        let probe = SecretKey::from_bytes(&[2; 32]).public();
        let handed = super::probe_token(&owner, "h.p.s".into(), probe).unwrap();
        let (token, signature) = iroh_relay::delegate::split(&handed).unwrap();
        assert_eq!(token, "h.p.s");
        assert!(
            owner
                .public()
                .verify(&iroh_relay::delegate::message(probe, token), &signature)
                .is_ok()
        );
        assert_eq!(super::probe_token(&owner, "shared".into(), probe).as_deref(), Some("shared"));
        // One already handed on (this endpoint is another's): the probe goes with none.
        assert_eq!(super::probe_token(&owner, handed.clone(), probe), None);
    }
    use crate::socket::transports::relay::RELAY_DATAGRAM_QUEUE;
    use crate::{dns::DnsResolver, test_utils};

    #[tokio::test]
    async fn relay_allowlist_prevents_unlisted_actor_and_home_connections() {
        let allowed: RelayUrl = "http://127.0.0.1:12340".parse().unwrap();
        let forbidden: RelayUrl = "http://127.0.0.1:12341".parse().unwrap();
        let allowlist = crate::socket::relay_policy::RelayAllowlist::new(Some([allowed.clone()].into()));
        let original: iroh_relay::RelayMap = [allowed.clone(), forbidden.clone()].into_iter().collect();
        let config = Config {
            my_relay: HomeRelayWatch::default(), secret_key: SecretKey::generate(),
            dns_resolver: DnsResolver::new(), proxy_url: None, relay_udp: Default::default(), wakes: Default::default(),
            ipv6_reported: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify().client_config(default_provider()).unwrap(),
            metrics: Default::default(), relay_map: original,
            relay_allowlist: allowlist.clone(),
            relay_policies: crate::socket::relay_policy::RelayPolicies::with_allowlist(allowlist),
            excludes: Default::default(), own: None, others: vec![], home_on_every_relay: false,
        };
        let (received, _rx) = mpsc::channel(8);
        let mut actor = RelayActor::new(config, received, CancellationToken::new());
        assert!(actor.active_relay_handle(forbidden.clone()).is_none());
        assert!(actor.active_relay_handle_for_endpoint(&forbidden, &SecretKey::generate().public()).is_none());
        assert!(actor.active_relays.is_empty(), "unlisted URL created a relay connection actor");
        assert!(actor.active_relay_tasks.is_empty());
        assert_eq!(actor.homes(), vec![allowed]);
    }

    /// Starts a new [`ActiveRelayActor`].
    #[allow(clippy::too_many_arguments)]
    fn start_active_relay_actor(
        secret_key: SecretKey,
        stop_token: CancellationToken,
        url: RelayUrl,
        inbox_rx: mpsc::Receiver<ActiveRelayMessage>,
        relay_datagrams_send: mpsc::Receiver<RelaySendItem>,
        relay_datagrams_recv: mpsc::Sender<RelayRecvDatagram>,
        span: tracing::Span,
    ) -> AbortOnDropHandle<()> {
        start_active_relay_actor_watched(
            secret_key,
            stop_token,
            url,
            inbox_rx,
            relay_datagrams_send,
            relay_datagrams_recv,
            span,
            Default::default(),
        )
    }

    /// One whose home relay status is `my_relay`'s.
    #[allow(clippy::too_many_arguments)]
    fn start_active_relay_actor_watched(
        secret_key: SecretKey,
        stop_token: CancellationToken,
        url: RelayUrl,
        inbox_rx: mpsc::Receiver<ActiveRelayMessage>,
        relay_datagrams_send: mpsc::Receiver<RelaySendItem>,
        relay_datagrams_recv: mpsc::Sender<RelayRecvDatagram>,
        span: tracing::Span,
        my_relay: HomeRelayWatch,
    ) -> AbortOnDropHandle<()> {
        let opts = ActiveRelayActorOptions {
            url,
            entries: Vec::new(),
            entry_probes: true,
            endpoints_present: Default::default(),
            inbox: inbox_rx,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts: RelayConnectionOptions {
                secret_key,
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                prefer_ipv6: Arc::new(AtomicBool::new(true)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                auth_token: None,
                udp: Default::default(),
            },
            stop_token,
            metrics: Default::default(),
            my_relay,
        };
        let task = tokio::spawn(ActiveRelayActor::new(opts).run().instrument(span));
        AbortOnDropHandle::new(task)
    }

    /// Starts an [`ActiveRelayActor`] as an "iroh echo endpoint".
    ///
    /// This actor will connect to the relay server, pretending to be an iroh endpoint, and echo
    /// back any datagram it receives from the relay.  This is used by the
    /// [`ActiveRelayActor`] under test to check connectivity works.
    fn start_echo_endpoint(relay_url: RelayUrl) -> (EndpointId, AbortOnDropHandle<()>) {
        let secret_key = SecretKey::from_bytes(&[8u8; 32]);
        let (recv_datagram_tx, mut recv_datagram_rx) = mpsc::channel(16);
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let actor_task = start_active_relay_actor(
            secret_key.clone(),
            cancel_token.clone(),
            relay_url.clone(),
            inbox_rx,
            send_datagram_rx,
            recv_datagram_tx,
            info_span!("echo-endpoint"),
        );
        let echo_task = tokio::spawn({
            let relay_url = relay_url.clone();
            async move {
                loop {
                    let datagram = recv_datagram_rx.recv().await;
                    if let Some(recv) = datagram {
                        let RelayRecvDatagram {
                            url: _,
                            src,
                            datagrams,
                        } = recv;
                        info!(from = %src.fmt_short(), "Received datagram");
                        let send = RelaySendItem {
                            remote_endpoint: src,
                            url: relay_url.clone(),
                            datagrams,
                            queued: None,
                        };
                        send_datagram_tx.send(send).await.ok();
                    }
                }
            }
            .instrument(info_span!("echo-task"))
        });
        let echo_task = AbortOnDropHandle::new(echo_task);
        let supervisor_task = tokio::spawn(async move {
            let _guard = cancel_token.drop_guard();
            // move the inboxes here so it is not dropped, as this stops the actor.
            let _inbox_tx = inbox_tx;
            tokio::select! {
                biased;
                _ = actor_task => (),
                _ = echo_task => (),
            };
        });
        let supervisor_task = AbortOnDropHandle::new(supervisor_task);
        (secret_key.public(), supervisor_task)
    }

    /// Sends a message to the echo endpoint, receives the response.
    ///
    /// This takes care of retry and timeout.  Because we don't know when both the
    /// endpoint-under-test and the echo endpoint will be ready and datagrams aren't queued to send
    /// forever, we have to retry a few times.
    async fn send_recv_echo(
        item: RelaySendItem,
        tx: &mpsc::Sender<RelaySendItem>,
        rx: &mut mpsc::Receiver<RelayRecvDatagram>,
    ) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(10), async move {
            loop {
                let res = tokio::time::timeout(UNDELIVERABLE_DATAGRAM_TIMEOUT, async {
                    tx.send(item.clone()).await.std_context("send item")?;
                    let RelayRecvDatagram {
                        url: _,
                        src: _,
                        datagrams,
                    } = rx.recv().await.unwrap();

                    assert_eq!(datagrams, item.datagrams);

                    Ok::<_, Error>(())
                })
                .await;
                if res.is_ok() {
                    break;
                }
            }
        })
        .await
        .expect("overall timeout exceeded");
        Ok(())
    }

    /// A separate probe can fail even while the relay connection still carries traffic.  A measurement of only the
    /// alternate entrance does not show that it is faster than the connection already in use.
    #[tokio::test]
    async fn missing_current_entry_sample_does_not_replace_it() {
        let relay: RelayUrl = "https://relay.example.com".parse().unwrap();
        let entry: RelayUrl = "https://entry.example.com".parse().unwrap();
        let (_inbox_tx, inbox) = mpsc::channel(1);
        let (_send_tx, relay_datagrams_send) = mpsc::channel(1);
        let (relay_datagrams_recv, _recv_rx) = mpsc::channel(1);
        let mut actor = ActiveRelayActor::new(ActiveRelayActorOptions {
            url: relay.clone(),
            entries: vec![entry.clone()],
            entry_probes: true,
            endpoints_present: Default::default(),
            inbox,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts: RelayConnectionOptions {
                secret_key: SecretKey::generate(),
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                prefer_ipv6: Arc::new(AtomicBool::new(false)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                auth_token: None,
                udp: Default::default(),
            },
            stop_token: CancellationToken::new(),
            metrics: Default::default(),
            my_relay: Default::default(),
        });

        assert_eq!(
            actor.choose_entry(&[(entry.clone(), Duration::from_millis(200))]),
            None,
            "a failed probe of the current entrance must not make the alternate win"
        );
        assert_eq!(actor.access, relay);
        assert_eq!(
            actor.choose_entry(&[
                (relay.clone(), Duration::from_millis(50)),
                (entry, Duration::from_millis(200))
            ]),
            None,
            "a later comparison must keep the faster current entrance"
        );
    }

    /// Two addresses really do lead to the same relay. Changing the entrance must preserve packet delivery, and
    /// closing the superseded socket must not leave it fighting the replacement for the endpoint's identity.
    #[tokio::test]
    #[traced_test]
    async fn relay_entry_handover_keeps_forwarding() -> Result {
        let (_map, relay, _server) = test_utils::run_relay_server().await?;
        let target = format!(
            "{}:{}",
            relay.host_str().unwrap(),
            relay.port_or_known_default().unwrap()
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .std_context("bind forwarding entry")?;
        let entry: RelayUrl = format!(
            "https://{}",
            listener.local_addr().std_context("entry address")?
        )
        .parse()
        .std_context("entry URL")?;
        let proxy = tokio::spawn(async move {
            while let Ok((mut incoming, _)) = listener.accept().await {
                let target = target.clone();
                tokio::spawn(async move {
                    if let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut incoming, &mut upstream).await;
                    }
                });
            }
        });
        let _proxy = AbortOnDropHandle::new(proxy);
        let (peer, _echo) = start_echo_endpoint(relay.clone());
        let (recv_tx, mut recv_rx) = mpsc::channel(16);
        let (send_tx, send_rx) = mpsc::channel(16);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let watch = HomeRelayWatch::default();
        watch.set(relay.clone(), RelayConnectionState::Connecting);
        let opts = ActiveRelayActorOptions {
            url: relay.clone(),
            entries: vec![entry.clone()],
            entry_probes: true,
            endpoints_present: Default::default(),
            inbox: inbox_rx,
            relay_datagrams_send: send_rx,
            relay_datagrams_recv: recv_tx,
            connection_opts: RelayConnectionOptions {
                secret_key: SecretKey::generate(),
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                prefer_ipv6: Arc::new(AtomicBool::new(false)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                auth_token: None,
                udp: Default::default(),
            },
            stop_token: CancellationToken::new(),
            metrics: Default::default(),
            my_relay: watch.clone(),
        };
        let _actor = AbortOnDropHandle::new(tokio::spawn(ActiveRelayActor::new(opts).run()));
        let packet = RelaySendItem {
            remote_endpoint: peer,
            url: relay.clone(),
            datagrams: Datagrams::from(b"still connected"),
            queued: None,
        };
        send_recv_echo(packet.clone(), &send_tx, &mut recv_rx).await?;
        let mut updates = watch.watch();
        inbox_tx
            .send(ActiveRelayMessage::EntrySamples(
                vec![
                    (relay.clone(), Duration::from_millis(200)),
                    (entry.clone(), Duration::from_millis(20)),
                ],
                None,
            ))
            .await
            .std_context("send entry measurements")?;
        tokio::time::timeout(Duration::from_secs(10), async {
            while updates.get().as_ref().map(|s| s.access_url()) != Some(&entry) {
                updates.updated().await.expect("watch remains open");
            }
        })
        .await
        .std_context("entry was selected")?;
        for _ in 0..3 {
            send_recv_echo(packet.clone(), &send_tx, &mut recv_rx).await?;
        }
        for _ in 0..2 {
            inbox_tx
                .send(ActiveRelayMessage::EntrySamples(
                    vec![
                        (relay.clone(), Duration::from_millis(20)),
                        (entry.clone(), Duration::from_millis(200)),
                    ],
                    None,
                ))
                .await
                .std_context("send direct measurements")?;
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while updates.get().as_ref().map(|s| s.access_url()) != Some(&relay) {
                updates.updated().await.expect("watch remains open");
            }
        })
        .await
        .std_context("direct entrance was selected")?;
        for _ in 0..3 {
            send_recv_echo(packet.clone(), &send_tx, &mut recv_rx).await?;
        }
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_active_relay_reconnect() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;
        let (peer_endpoint, _echo_endpoint_task) = start_echo_endpoint(relay_url.clone());

        let secret_key = SecretKey::from_bytes(&[1u8; 32]);
        let (datagram_recv_tx, mut datagram_recv_rx) = mpsc::channel(16);
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let task = start_active_relay_actor(
            secret_key,
            cancel_token.clone(),
            relay_url.clone(),
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx.clone(),
            info_span!("actor-under-test"),
        );

        // Send a datagram to our echo endpoint.
        info!("first echo");
        let hello_send_item = RelaySendItem {
            remote_endpoint: peer_endpoint,
            url: relay_url.clone(),
            datagrams: Datagrams::from(b"hello"),
            queued: None,
        };
        send_recv_echo(
            hello_send_item.clone(),
            &send_datagram_tx,
            &mut datagram_recv_rx,
        )
        .await?;

        // Now ask to check the connection, triggering a ping but no reconnect.
        let (tx, rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::GetLocalAddr(tx))
            .await
            .std_context("send get local addr msg")?;

        let local_addr = rx
            .await
            .std_context("wait for local addr msg")?
            .context("no local addr")?;
        info!(?local_addr, "check connection with addr");
        inbox_tx
            .send(ActiveRelayMessage::CheckConnection {
                local_ips: vec![local_addr.ip()],
            })
            .await
            .std_context("send check connection message")?;

        // Sync the ActiveRelayActor. Ping blocks it and we want to be sure it has handled
        // another inbox message before continuing.
        let (tx, rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::GetLocalAddr(tx))
            .await
            .std_context("send get local addr msg")?;
        rx.await.std_context("recv send local addr msg")?;

        // Echo should still work.
        info!("second echo");
        send_recv_echo(
            hello_send_item.clone(),
            &send_datagram_tx,
            &mut datagram_recv_rx,
        )
        .await?;

        // Now ask to check the connection, this will reconnect without pinging because we
        // do not supply any "valid" local IP addresses.
        info!("check connection");
        inbox_tx
            .send(ActiveRelayMessage::CheckConnection {
                local_ips: Vec::new(),
            })
            .await
            .std_context("send check connection msg")?;

        // Give some time to reconnect, mostly to sort logs rather than functional.
        tokio::time::sleep(Duration::from_millis(10)).await;

        // Echo should still work.
        info!("third echo");
        send_recv_echo(
            hello_send_item.clone(),
            &send_datagram_tx,
            &mut datagram_recv_rx,
        )
        .await?;

        // Shut down the actor.
        cancel_token.cancel();
        task.await.std_context("wait for task to finish")?;

        Ok(())
    }

    /// ember: the relay says this connection is inactive (another of its endpoint id connected) before it is the home
    /// relay (with several relays, home is chosen after the net report): said in the home relay status once it is
    /// home, not lost with the write the URL guard dropped. The relay says it once.
    #[tokio::test]
    #[traced_test]
    async fn test_same_endpoint_id_connected_before_home_is_said_once_home() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;
        let secret_key = SecretKey::from_bytes(&[3u8; 32]);
        let watch = HomeRelayWatch::default();
        let (datagram_recv_tx, _datagram_recv_rx) = mpsc::channel(16);
        let (_send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let _task = start_active_relay_actor_watched(
            secret_key.clone(),
            cancel_token.clone(),
            relay_url.clone(),
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            info_span!("first"),
            watch.clone(),
        );
        // Connected: it has a local address.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let (tx, rx) = oneshot::channel();
                inbox_tx
                    .send(ActiveRelayMessage::GetLocalAddr(tx))
                    .await
                    .unwrap();
                if rx.await.unwrap().is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .std_context("first connected")?;

        // Another of the same endpoint id: the relay holds the first inactive and tells it, while it is no home relay.
        let (other_recv_tx, _other_recv_rx) = mpsc::channel(16);
        let (_other_send_tx, other_send_rx) = mpsc::channel(16);
        let (_other_inbox_tx, other_inbox_rx) = mpsc::channel(16);
        let _other = start_active_relay_actor(
            secret_key,
            cancel_token.clone(),
            relay_url.clone(),
            other_inbox_rx,
            other_send_rx,
            other_recv_tx,
            info_span!("second"),
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            while !logs_contain("this connection is inactive") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .std_context("the relay said the first is inactive")?;
        assert_eq!(watch.get(), None);

        // Made home now, as the RelayActor does: the URL first, then the actor told.
        watch.set(relay_url.clone(), RelayConnectionState::Connecting);
        inbox_tx
            .send(ActiveRelayMessage::SetHomeRelay(true))
            .await
            .std_context("set home")?;
        tokio::time::timeout(Duration::from_secs(10), async {
            while !watch
                .get()
                .is_some_and(|s| s.is_connected() && s.same_endpoint_id_connected())
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .std_context("said in the home relay status once home")?;
        cancel_token.cancel();
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_active_relay_inactive() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;

        let secret_key = SecretKey::from_bytes(&[1u8; 32]);
        let (datagram_recv_tx, _datagram_recv_rx) = mpsc::channel(16);
        let (_send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let mut task = start_active_relay_actor(
            secret_key,
            cancel_token.clone(),
            relay_url,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            info_span!("actor-under-test"),
        );

        // Wait until the actor is connected to the relay server.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (tx, rx) = oneshot::channel();
                inbox_tx.send(ActiveRelayMessage::PingServer(tx)).await.ok();
                if tokio::time::timeout(Duration::from_millis(200), rx)
                    .await
                    .map(|resp| resp.is_ok())
                    .unwrap_or_default()
                {
                    break;
                }
            }
        })
        .await
        .std_context("timeout")?;

        // We now have an idling ActiveRelayActor.  If we advance time just a little it
        // should stay alive.
        info!("Stepping time forwards by RELAY_INACTIVE_CLEANUP_TIME / 2");
        tokio::time::pause();
        tokio::time::advance(RELAY_INACTIVE_CLEANUP_TIME / 2).await;
        tokio::time::resume();

        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut task)
                .await
                .is_err(),
            "actor task terminated"
        );

        // If we advance time a lot it should finish.
        info!("Stepping time forwards by RELAY_INACTIVE_CLEANUP_TIME");
        tokio::time::pause();
        tokio::time::advance(RELAY_INACTIVE_CLEANUP_TIME).await;
        tokio::time::resume();

        // We resume time for these timeouts, as there's actual I/O happening,
        // for example closing the TCP stream, so we actually need the tokio
        // runtime to idle a bit while the kernel is doing its thing.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .is_ok(),
            "actor task still running"
        );

        cancel_token.cancel();
        Ok(())
    }

    /// ember: a relay that does not answer (here one that takes the TCP connection and never its handshake: dialed
    /// for seconds) holds no datagram for another relay of the same transport. Upstream the transport's actor waited
    /// for room in the unanswering relay's queue, and while it waited sent nothing to any relay, until that queue was
    /// emptied as undeliverable (`UNDELIVERABLE_DATAGRAM_TIMEOUT`, 3 s): one unreachable self-hosted relay held the
    /// devices' connections to every station through a healthy one for seconds. The bound is that timeout: an echo
    /// through the local relay takes milliseconds, and upstream could not answer before it.
    #[tokio::test]
    #[traced_test]
    async fn test_unreachable_relay_does_not_hold_up_another() -> Result {
        let (relay_map, relay_url, _server) = test_utils::run_relay_server().await?;
        let (peer, _echo) = start_echo_endpoint(relay_url.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .std_context("bind unanswering relay")?;
        let unanswering: RelayUrl = format!(
            "https://{}",
            listener.local_addr().std_context("unanswering relay address")?
        )
        .parse()
        .std_context("unanswering relay URL")?;
        let _unanswering = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        }));

        let config = Config {
            my_relay: HomeRelayWatch::default(),
            secret_key: SecretKey::generate(),
            dns_resolver: DnsResolver::new(),
            proxy_url: None,
            relay_udp: Default::default(),
            wakes: Default::default(),
            ipv6_reported: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify()
                .client_config(default_provider())
                .expect("infallible"),
            metrics: Default::default(),
            relay_map,
            relay_allowlist: Default::default(),
            relay_policies: Default::default(),
            excludes: Default::default(),
            own: None,
            others: Vec::new(),
            home_on_every_relay: false,
        };
        let (recv_tx, mut recv_rx) = mpsc::channel(RELAY_DATAGRAM_QUEUE);
        // Room for all this test sends: it never waits on the actor.
        let (send_tx, send_rx) = mpsc::channel(2 * RELAY_DATAGRAM_QUEUE);
        let (_msg_tx, msg_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let actor = RelayActor::new(config, recv_tx, cancel.clone());
        let _actor = AbortOnDropHandle::new(tokio::spawn(
            actor.run(msg_rx, send_rx).instrument(info_span!("relay-actor")),
        ));

        let packet = RelaySendItem {
            remote_endpoint: peer,
            url: relay_url.clone(),
            datagrams: Datagrams::from(b"through the healthy relay"),
            queued: None,
        };
        // Connected to the healthy relay, its echo answering.
        send_recv_echo(packet.clone(), &send_tx, &mut recv_rx).await?;
        while tokio::time::timeout(Duration::from_millis(100), recv_rx.recv())
            .await
            .is_ok()
        {}

        // More than any relay's queue holds for the unanswering relay, then one for the healthy relay.
        let nobody = SecretKey::generate().public();
        let start = tokio::time::Instant::now();
        for i in 0..RELAY_DATAGRAM_QUEUE + 200 {
            send_tx
                .try_send(RelaySendItem {
                    remote_endpoint: nobody,
                    url: unanswering.clone(),
                    datagrams: Datagrams::from(&(i as u64).to_le_bytes()),
                    queued: None,
                })
                .expect("room in the transport's queue");
        }
        send_tx
            .try_send(packet.clone())
            .expect("room in the transport's queue");
        let echoed = tokio::time::timeout(UNDELIVERABLE_DATAGRAM_TIMEOUT, recv_rx.recv()).await;
        let took = start.elapsed();
        info!(?took, "echo through the healthy relay");
        let echoed = echoed.unwrap_or_else(|_| {
            panic!("the healthy relay's datagram was held behind the unanswering relay's ({took:?})")
        });
        assert_eq!(echoed.expect("receive queue open").datagrams, packet.datagrams);

        cancel.cancel();
        Ok(())
    }

    /// ember: a datagram that waited longer than `MAX_SEND_DATAGRAM_WAIT` to be sent is dropped, not sent late; one
    /// that did not is sent. Upstream sent both: behind a slow uplink or a relay connection dialed again, datagrams
    /// seconds old reached the peer and made the connection's round trip seconds long.
    #[tokio::test]
    #[traced_test]
    async fn test_stale_send_datagrams_are_dropped() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;
        let (peer, _echo) = start_echo_endpoint(relay_url.clone());

        let (datagram_recv_tx, mut datagram_recv_rx) = mpsc::channel(16);
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (_inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let _task = start_active_relay_actor(
            SecretKey::from_bytes(&[5u8; 32]),
            cancel_token.clone(),
            relay_url.clone(),
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            info_span!("actor-under-test"),
        );
        let item = |data: &'static [u8], queued| RelaySendItem {
            remote_endpoint: peer,
            url: relay_url.clone(),
            datagrams: Datagrams::from(data),
            queued,
        };

        // Connected, the echo answering; no echo left over.
        send_recv_echo(item(b"connected", None), &send_datagram_tx, &mut datagram_recv_rx).await?;
        while tokio::time::timeout(Duration::from_millis(100), datagram_recv_rx.recv())
            .await
            .is_ok()
        {}

        let now = n0_future::time::Instant::now();
        let stale = now
            .checked_sub(MAX_SEND_DATAGRAM_WAIT * 2)
            .expect("an instant a second ago");
        send_datagram_tx
            .send(item(b"stale", Some(stale)))
            .await
            .std_context("send stale")?;
        send_datagram_tx
            .send(item(b"fresh", Some(now)))
            .await
            .std_context("send fresh")?;
        let first = tokio::time::timeout(Duration::from_secs(10), datagram_recv_rx.recv())
            .await
            .std_context("an echo")?
            .expect("receive queue open");
        assert_eq!(
            first.datagrams,
            Datagrams::from(b"fresh"),
            "the stale datagram was sent"
        );
        // Nor sent later: the next echo is of what is sent next.
        send_datagram_tx
            .send(item(b"after", Some(n0_future::time::Instant::now())))
            .await
            .std_context("send after")?;
        let next = tokio::time::timeout(Duration::from_secs(10), datagram_recv_rx.recv())
            .await
            .std_context("an echo")?
            .expect("receive queue open");
        assert_eq!(next.datagrams, Datagrams::from(b"after"));

        cancel_token.cancel();
        Ok(())
    }

    fn test_config(relay_map: iroh_relay::RelayMap, others: Vec<RelayUrl>) -> Config {
        Config {
            my_relay: HomeRelayWatch::default(),
            secret_key: SecretKey::generate(),
            dns_resolver: DnsResolver::new(),
            proxy_url: None,
            relay_udp: Default::default(),
            wakes: Default::default(),
            ipv6_reported: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify()
                .client_config(default_provider())
                .expect("infallible"),
            metrics: Default::default(),
            relay_map,
            relay_allowlist: Default::default(),
            relay_policies: Default::default(),
            excludes: Default::default(),
            own: None,
            others,
            home_on_every_relay: false,
        }
    }

    /// A handle whose actor never reads its inboxes, as one held up would not; the receivers are returned to be kept
    /// open.
    fn silent_handle() -> (
        ActiveRelayHandle,
        mpsc::Receiver<ActiveRelayMessage>,
        mpsc::Receiver<RelaySendItem>,
    ) {
        let (inbox_addr, inbox_rx) = mpsc::channel(8);
        let (datagrams_send_queue, send_rx) = mpsc::channel(8);
        let (wake_signal, _wake_rx) = watch::channel((0u64, false));
        let handle = ActiveRelayHandle {
            stop: CancellationToken::new(),
            endpoints_present: Default::default(),
            wake_signal,
            dialed: Default::default(),
            inbox_addr,
            datagrams_send_queue,
        };
        (handle, inbox_rx, send_rx)
    }

    /// ember: with `Builder::home_on_every_relay` the first transport shares the endpoint's map, which has an inserted
    /// relay before this actor is told of it (`RelayActorMessage::InsertRelay`); in between this transport may have
    /// connected to it, even be home on it. Once it is another transport's relay again, this transport's connection to
    /// it ends and its home is another, as on `remove_relay`: two connections of one endpoint id to one relay displace
    /// each other (`SameEndpointIdConnected`).
    #[tokio::test]
    #[traced_test]
    async fn inserted_relay_of_another_transport_ends_connection_and_home_here() {
        let excluded: RelayUrl = "http://127.0.0.1:1".parse().unwrap();
        let other: RelayUrl = "http://127.0.0.1:2".parse().unwrap();
        let map: iroh_relay::RelayMap = [excluded.clone(), other.clone()].into_iter().collect();
        let (received, _rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let mut actor = RelayActor::new(
            test_config(map, vec![excluded.clone()]),
            received,
            cancel.clone(),
        );
        let (handle, _inbox, _send) = silent_handle();
        let stop = handle.stop.clone();
        actor.active_relays.insert(excluded.clone(), handle);
        actor
            .config
            .my_relay
            .set(excluded.clone(), RelayConnectionState::Connected);

        let relay_config = actor.config.relay_map.get(&excluded).expect("in the map");
        actor.insert_relay(excluded.clone(), relay_config).await;

        assert!(
            actor.config.excludes.read().unwrap().contains(&excluded),
            "the relay is excluded again"
        );
        assert!(
            !actor.active_relays.contains_key(&excluded),
            "the excluded relay's actor is still active"
        );
        assert!(stop.is_cancelled(), "the excluded relay's actor was not stopped");
        assert_eq!(
            actor.config.my_relay.get().map(|status| status.url().clone()),
            Some(other.clone()),
            "home is still the excluded relay"
        );
        assert!(actor.active_relays.contains_key(&other), "no actor for the new home");
        cancel.cancel();
    }

    /// Backing off before dialing again (up to 16 s) the actor still takes its messages and stops when told. Upstream
    /// it slept through them.
    #[tokio::test]
    #[traced_test]
    async fn backing_off_takes_its_inbox_and_stops() {
        let (inbox_tx, inbox) = mpsc::channel(8);
        let (_send_tx, relay_datagrams_send) = mpsc::channel(1);
        let (relay_datagrams_recv, _recv_rx) = mpsc::channel(1);
        let stop = CancellationToken::new();
        let mut actor = ActiveRelayActor::new(ActiveRelayActorOptions {
            url: "http://127.0.0.1:1".parse().unwrap(),
            entries: Vec::new(),
            entry_probes: true,
            endpoints_present: Default::default(),
            inbox,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts: RelayConnectionOptions {
                secret_key: SecretKey::generate(),
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                prefer_ipv6: Arc::new(AtomicBool::new(false)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                auth_token: None,
                udp: Default::default(),
            },
            stop_token: stop.clone(),
            metrics: Default::default(),
            my_relay: Default::default(),
        });
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let go_on = actor.sleep_backoff(Duration::from_secs(10)).await;
            (go_on, actor)
        }));

        inbox_tx
            .send(ActiveRelayMessage::SetHomeRelay(true))
            .await
            .unwrap();
        // The inbox is read in order: once this is answered, `SetHomeRelay` was taken.
        let (tx, rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::GetLocalAddr(tx))
            .await
            .unwrap();
        let local = tokio::time::timeout(Duration::from_millis(200), rx)
            .await
            .expect("inbox not read within 200 ms while backing off");
        assert_eq!(local.expect("answered"), None);

        stop.cancel();
        let (go_on, actor) = tokio::time::timeout(Duration::from_millis(200), task)
            .await
            .expect("did not stop within 200 ms while backing off")
            .expect("task");
        assert_eq!(go_on, super::BackoffOutcome::Stop, "stopped, the actor must exit");
        assert!(actor.is_home_relay, "SetHomeRelay taken while backing off");
    }

    /// ember: finding the relay that reaches an endpoint reads each connection's `endpoints_present` and asks no actor,
    /// so an actor that does not answer (backing off, closing a dead connection, its inbox full) holds up no datagram.
    /// Upstream it asked each actor and waited for every answer, sending no datagram meanwhile.
    #[tokio::test]
    #[traced_test]
    async fn route_lookup_reads_endpoints_present_and_asks_no_actor() {
        let silent: RelayUrl = "http://127.0.0.1:1".parse().unwrap();
        let knows: RelayUrl = "http://127.0.0.1:2".parse().unwrap();
        let home: RelayUrl = "http://127.0.0.1:3".parse().unwrap();
        let map: iroh_relay::RelayMap = [silent.clone(), knows.clone(), home.clone()]
            .into_iter()
            .collect();
        let (received, _rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let mut actor = RelayActor::new(test_config(map.clone(), Vec::new()), received, cancel.clone());
        let peer = SecretKey::generate().public();
        // Neither actor reads its inbox; one's connection has heard from `peer`.
        let (silent_handle_, _i1, _s1) = silent_handle();
        let (knows_handle, _i2, _s2) = silent_handle();
        knows_handle.endpoints_present.write().unwrap().insert(peer);
        actor.active_relays.insert(silent.clone(), silent_handle_);
        actor.active_relays.insert(knows.clone(), knows_handle.clone());

        let found = actor
            .active_relay_handle_for_endpoint(&home, &peer)
            .expect("a handle");
        assert!(
            Arc::ptr_eq(&found.endpoints_present, &knows_handle.endpoints_present),
            "not the relay whose connection reaches the endpoint"
        );
        assert!(!actor.active_relays.contains_key(&home), "dialed the remote's relay instead");

        // An endpoint no connection has heard from: its own relay.
        let other = SecretKey::generate().public();
        let found = actor
            .active_relay_handle_for_endpoint(&home, &other)
            .expect("a handle");
        assert!(actor.active_relays.contains_key(&home));
        assert!(Arc::ptr_eq(
            &found.endpoints_present,
            &actor.active_relays[&home].endpoints_present
        ));

        // On `Builder::home_on_every_relay`, `home` is never aliased onto `knows` even when `knows` has heard from `peer`.
        let cancel_multi = CancellationToken::new();
        let mut multi_cfg = test_config(map, Vec::new());
        multi_cfg.home_on_every_relay = true;
        let (received_multi, _rx_multi) = mpsc::channel(8);
        let mut multi_actor = RelayActor::new(multi_cfg, received_multi, cancel_multi.clone());
        multi_actor.active_relays.insert(knows.clone(), knows_handle.clone());
        let found_multi = multi_actor
            .active_relay_handle_for_endpoint(&home, &peer)
            .expect("a handle for home");
        assert!(
            multi_actor.active_relays.contains_key(&home),
            "home_on_every_relay must dial the addressed relay rather than borrowing another"
        );
        assert!(!Arc::ptr_eq(
            &found_multi.endpoints_present,
            &knows_handle.endpoints_present
        ));
        cancel_multi.cancel();
        cancel.cancel();
    }

    /// ember: a connection's `endpoints_present` has each endpoint a datagram came from, loses one the relay says is
    /// gone (and takes it again from its next datagram, its last-sender shortcut reset), and is emptied as the
    /// connection ends.
    #[tokio::test]
    async fn endpoints_present_follows_the_connection() {
        let (_inbox_tx, inbox) = mpsc::channel(1);
        let (_send_tx, relay_datagrams_send) = mpsc::channel(1);
        let (relay_datagrams_recv, _recv_rx) = mpsc::channel(8);
        let endpoints_present = super::EndpointsPresent::default();
        let mut actor = ActiveRelayActor::new(ActiveRelayActorOptions {
            url: "http://127.0.0.1:1".parse().unwrap(),
            entries: Vec::new(),
            entry_probes: true,
            endpoints_present: endpoints_present.clone(),
            inbox,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts: RelayConnectionOptions {
                secret_key: SecretKey::generate(),
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                prefer_ipv6: Arc::new(AtomicBool::new(false)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                auth_token: None,
                udp: Default::default(),
            },
            stop_token: CancellationToken::new(),
            metrics: Default::default(),
            my_relay: Default::default(),
        });
        let mut state = super::ConnectedRelayState {
            ping_tracker: PingTracker::default(),
            last_packet_src: None,
            pong_pending: None,
            established: false,
            same_endpoint_id_connected: false,
            measure: None,
            test_pong: None,
        };
        let (a, b) = (SecretKey::generate().public(), SecretKey::generate().public());
        let datagram = |from| super::RelayToClientMsg::Datagrams {
            remote_endpoint_id: from,
            datagrams: Datagrams::from(b"hi"),
        };
        let present = || endpoints_present.read().unwrap().clone();
        let guard = super::ClearOnDrop(endpoints_present.clone());

        actor.handle_relay_msg(datagram(a), &mut state);
        actor.handle_relay_msg(datagram(b), &mut state);
        actor.handle_relay_msg(datagram(b), &mut state);
        assert_eq!(present(), [a, b].into_iter().collect());

        actor.handle_relay_msg(super::RelayToClientMsg::EndpointGone(b), &mut state);
        assert_eq!(present(), [a].into_iter().collect());
        actor.handle_relay_msg(datagram(b), &mut state);
        assert_eq!(present(), [a, b].into_iter().collect(), "b back with its next datagram");

        drop(guard);
        assert!(present().is_empty(), "the connection ended");
    }

    #[tokio::test]
    async fn test_ping_tracker() {
        tokio::time::pause();
        let mut tracker = PingTracker::default();

        let ping0 = tracker.new_ping();

        let res = tokio::time::timeout(Duration::from_secs(1), tracker.timeout()).await;
        assert!(res.is_err(), "no ping timeout has elapsed yet");

        tracker.pong_received(ping0);
        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(res.is_err(), "ping completed before timeout");

        let _ping1 = tracker.new_ping();

        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(res.is_ok(), "ping timeout should have happened");

        let _ping2 = tracker.new_ping();

        tokio::time::sleep(Duration::from_secs(10)).await;
        let res = tokio::time::timeout(Duration::from_millis(1), tracker.timeout()).await;
        assert!(res.is_ok(), "ping timeout happened in the past");

        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(res.is_err(), "ping timeout should only happen once");
    }

    #[tokio::test(start_paused = true)]
    async fn regular_ping_preserves_wake_deadline() {
        use super::{
            ClientToRelayMsg, WAKE_PING_MAX_TIMEOUT, WAKE_PING_MIN_TIMEOUT,
            WAKE_PING_UNMEASURED_TIMEOUT, regular_ping,
        };

        let mut tracker = PingTracker::default();
        let wake = |tracker: &mut PingTracker| {
            tracker.new_ping_bounded(
                WAKE_PING_MIN_TIMEOUT,
                WAKE_PING_MAX_TIMEOUT,
                WAKE_PING_UNMEASURED_TIMEOUT,
            )
        };
        assert!(matches!(
            regular_ping(&mut tracker),
            Some(ClientToRelayMsg::Ping(_))
        ));
        let nonce = wake(&mut tracker);
        let mut wrong = nonce;
        wrong[0] ^= 1;
        tracker.pong_received(wrong);
        assert!(
            regular_ping(&mut tracker).is_none(),
            "wrong pong must not release the wake ping"
        );

        // A tick may be ready before the actor polls the expired timeout.
        let margin = Duration::from_millis(1);
        tokio::time::advance(WAKE_PING_UNMEASURED_TIMEOUT - margin).await;
        assert!(n0_future::future::now_or_never(tracker.timeout()).is_none());
        assert!(regular_ping(&mut tracker).is_none());
        tokio::time::advance(2 * margin).await;
        assert!(
            regular_ping(&mut tracker).is_none(),
            "expired ping still owns its timeout"
        );
        let now = tokio::time::Instant::now();
        tokio::time::timeout(margin, tracker.timeout())
            .await
            .expect("wake timeout must fire without another advance");
        assert_eq!(
            tokio::time::Instant::now(),
            now,
            "original deadline must have elapsed"
        );
        assert!(regular_ping(&mut tracker).is_some());

        let nonce = wake(&mut tracker);
        assert!(regular_ping(&mut tracker).is_none());
        tracker.pong_received(nonce);
        assert!(
            regular_ping(&mut tracker).is_some(),
            "matching pong releases the wake ping"
        );
    }

    #[test]
    fn test_home_relay_watch_url_guard() {
        use super::{HomeRelayWatch, RelayConnectionState};
        use crate::endpoint::RelayStatus;

        let watch = HomeRelayWatch::default();
        let a: RelayUrl = "https://a.example.com".parse().unwrap();
        let b: RelayUrl = "https://b.example.com".parse().unwrap();

        // Actor A becomes home and connects
        watch.set(a.clone(), RelayConnectionState::Connecting);
        watch.set_status(&a, RelayConnectionState::Connected);
        assert_eq!(
            watch.get(),
            Some(RelayStatus::new(a.clone(), RelayConnectionState::Connected)),
        );

        // RelayActor migrates home to B
        watch.set(b.clone(), RelayConnectionState::Connecting);

        // Old actor A tries to write -- rejected because URL changed
        watch.set_status(&a, RelayConnectionState::Disconnected { last_error: None });
        assert_eq!(
            watch.get(),
            Some(RelayStatus::new(
                b.clone(),
                RelayConnectionState::Connecting
            )),
        );

        // Actor B writes normally
        watch.set_status(&b, RelayConnectionState::Connected);
        assert_eq!(
            watch.get(),
            Some(RelayStatus::new(b, RelayConnectionState::Connected)),
        );
    }

    #[test]
    fn test_home_relay_watch_same_endpoint_id_connected() {
        use super::{HomeRelayWatch, RelayConnectionState};

        let watch = HomeRelayWatch::default();
        let a: RelayUrl = "https://a.example.com".parse().unwrap();
        let b: RelayUrl = "https://b.example.com".parse().unwrap();
        watch.set(a.clone(), RelayConnectionState::Connecting);
        watch.set_status(&a, RelayConnectionState::Connected);
        assert!(!watch.get().unwrap().same_endpoint_id_connected());

        // The relay holds this connection inactive: said, the state kept.
        watch.set_same_endpoint_id_connected(&a, true);
        let status = watch.get().unwrap();
        assert!(status.same_endpoint_id_connected());
        assert!(status.is_connected());
        // Not for a relay that is no longer home.
        watch.set_same_endpoint_id_connected(&b, false);
        assert!(watch.get().unwrap().same_endpoint_id_connected());
        // Healthy again: cleared.
        watch.set_same_endpoint_id_connected(&a, false);
        assert!(!watch.get().unwrap().same_endpoint_id_connected());
        // A connection made anew clears it too.
        watch.set_same_endpoint_id_connected(&a, true);
        watch.set_status(&a, RelayConnectionState::Disconnected { last_error: None });
        assert!(!watch.get().unwrap().same_endpoint_id_connected());
    }

    struct CountingEntrance {
        url: RelayUrl,
        accepted: Arc<std::sync::atomic::AtomicUsize>,
        closed: Arc<std::sync::atomic::AtomicUsize>,
        delay_ms: Arc<std::sync::atomic::AtomicU64>,
        changed: Arc<tokio::sync::Notify>,
        _task: AbortOnDropHandle<()>,
    }

    impl CountingEntrance {
        async fn bind(target: String, initial_delay_ms: u64) -> Result<Self> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .std_context("bind counting entrance")?;
            let url: RelayUrl = format!(
                "https://{}",
                listener.local_addr().std_context("entrance addr")?
            )
            .parse()
            .std_context("entrance url")?;
            let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(initial_delay_ms));
            let changed = Arc::new(tokio::sync::Notify::new());
            let accepted_task = accepted.clone();
            let closed_task = closed.clone();
            let delay_task = delay_ms.clone();
            let changed_task = changed.clone();
            let task = tokio::spawn(async move {
                while let Ok((incoming, _)) = listener.accept().await {
                    let _ = incoming.set_nodelay(true);
                    accepted_task.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    changed_task.notify_waiters();
                    let target = target.clone();
                    let closed = closed_task.clone();
                    let delay_ms = delay_task.clone();
                    let changed = changed_task.clone();
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        if let Ok(upstream) = tokio::net::TcpStream::connect(target).await {
                            let _ = upstream.set_nodelay(true);
                            let (mut in_r, mut in_w) = incoming.into_split();
                            let (mut up_r, mut up_w) = upstream.into_split();
                            let c2s = async {
                                let mut buf = [0u8; 8192];
                                loop {
                                    let Ok(n) = in_r.read(&mut buf).await else {
                                        break;
                                    };
                                    if n == 0 {
                                        break;
                                    }
                                    let d = delay_ms.load(std::sync::atomic::Ordering::Relaxed);
                                    if d > 0 {
                                        tokio::time::sleep(Duration::from_millis(d)).await;
                                    }
                                    if up_w.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = up_w.shutdown().await;
                            };
                            let s2c = async {
                                let _ = tokio::io::copy(&mut up_r, &mut in_w).await;
                                let _ = in_w.shutdown().await;
                            };
                            tokio::join!(c2s, s2c);
                        }
                        closed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        changed.notify_waiters();
                    });
                }
            });
            Ok(Self {
                url,
                accepted,
                closed,
                delay_ms,
                changed,
                _task: AbortOnDropHandle::new(task),
            })
        }

        fn accepted(&self) -> usize {
            self.accepted.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn closed(&self) -> usize {
            self.closed.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn set_delay_ms(&self, ms: u64) {
            self.delay_ms.store(ms, std::sync::atomic::Ordering::Relaxed);
        }
    }

    async fn wait_for_cond<F: Fn() -> bool>(
        notify: &tokio::sync::Notify,
        cond: F,
        what: &'static str,
    ) -> Result {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let fut = notify.notified();
                tokio::pin!(fut);
                fut.as_mut().enable();
                if cond() {
                    break;
                }
                fut.await;
            }
        })
        .await
        .std_context(what)
    }

    fn start_home_echo_endpoint(relay_url: RelayUrl) -> (EndpointId, AbortOnDropHandle<()>) {
        let secret_key = SecretKey::from_bytes(&[8u8; 32]);
        let (recv_datagram_tx, mut recv_datagram_rx) = mpsc::channel(16);
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        inbox_tx
            .try_send(ActiveRelayMessage::SetHomeRelay(true))
            .expect("inbox open");
        let cancel_token = CancellationToken::new();
        let actor_task = start_active_relay_actor(
            secret_key.clone(),
            cancel_token.clone(),
            relay_url.clone(),
            inbox_rx,
            send_datagram_rx,
            recv_datagram_tx,
            info_span!("home-echo-endpoint"),
        );
        let echo_task = AbortOnDropHandle::new(tokio::spawn(async move {
            while let Some(recv) = recv_datagram_rx.recv().await {
                let send = RelaySendItem {
                    remote_endpoint: recv.src,
                    url: relay_url.clone(),
                    datagrams: recv.datagrams,
                    queued: None,
                };
                send_datagram_tx.send(send).await.ok();
            }
        }));
        let supervisor = AbortOnDropHandle::new(tokio::spawn(async move {
            let _guard = cancel_token.drop_guard();
            let _inbox_tx = inbox_tx;
            tokio::select! {
                biased;
                _ = actor_task => (),
                _ = echo_task => (),
            }
        }));
        (secret_key.public(), supervisor)
    }

    struct EntryProbeRig {
        _server: iroh_relay::server::Server,
        target: String,
        peer: EndpointId,
        _echo: AbortOnDropHandle<()>,
        relay: CountingEntrance,
        entry: CountingEntrance,
        inbox_tx: mpsc::Sender<ActiveRelayMessage>,
        send_tx: mpsc::Sender<RelaySendItem>,
        recv_rx: mpsc::Receiver<RelayRecvDatagram>,
        watch: HomeRelayWatch,
        live_rtt_off: Arc<AtomicBool>,
        live_rtt_extra_ms: Arc<std::sync::atomic::AtomicU64>,
        cancel: CancellationToken,
        _actor: AbortOnDropHandle<()>,
    }

    /// ember: one periodic round with the current entrance measured on the live connection: only the other
    /// entrance is dialed.
    const PERIODIC: (usize, usize) = (0, 1);
    /// ember: a round of a new network generation (start, `trigger_probe_now`, `update_entries`), or one without a
    /// live sample: both entrances are dialed.
    const FULL: (usize, usize) = (1, 1);
    /// ember: the stable backoff (`ENTRY_PROBE_INTERVAL` doubling up to `ENTRY_PROBE_INTERVAL_MAX`, no jitter).
    const SCHEDULE: [(u64, u64); 8] = [
        (30, 30),
        (60, 90),
        (120, 210),
        (240, 450),
        (480, 930),
        (960, 1890),
        (1800, 3690),
        (1800, 5490),
    ];

    impl EntryProbeRig {
        /// `relay_delay_ms` is kept at or above `ENTRY_MIN_GAIN`, so periodic rounds measure the alternate.
        async fn start(relay_delay_ms: u64, entry_delay_ms: u64) -> Result<Self> {
            Self::start_inner(relay_delay_ms, entry_delay_ms, None).await
        }

        async fn start_with_fixed_rtts(relay_rtt: Duration, entry_rtt: Duration) -> Result<Self> {
            Self::start_inner(0, 0, Some((relay_rtt, entry_rtt))).await
        }

        async fn start_inner(
            relay_delay_ms: u64,
            entry_delay_ms: u64,
            fixed_rtts: Option<(Duration, Duration)>,
        ) -> Result<Self> {
            let (_map, upstream_relay, server) = test_utils::run_relay_server().await?;
            let (peer, echo) = start_home_echo_endpoint(upstream_relay.clone());
            let target = format!(
                "{}:{}",
                upstream_relay.host_str().unwrap(),
                upstream_relay.port_or_known_default().unwrap()
            );
            let relay = CountingEntrance::bind(target.clone(), relay_delay_ms).await?;
            let entry = CountingEntrance::bind(target.clone(), entry_delay_ms).await?;
            let (recv_tx, recv_rx) = mpsc::channel(64);
            let (send_tx, send_rx) = mpsc::channel(64);
            let (inbox_tx, inbox_rx) = mpsc::channel(64);
            let watch = HomeRelayWatch::default();
            watch.set(relay.url.clone(), RelayConnectionState::Connecting);
            let cancel = CancellationToken::new();
            let opts = ActiveRelayActorOptions {
                url: relay.url.clone(),
                entries: vec![entry.url.clone()],
                entry_probes: true,
                endpoints_present: Default::default(),
                inbox: inbox_rx,
                relay_datagrams_send: send_rx,
                relay_datagrams_recv: recv_tx,
                connection_opts: test_connection_opts(),
                stop_token: cancel.clone(),
                metrics: Default::default(),
                my_relay: watch.clone(),
            };
            inbox_tx
                .send(ActiveRelayMessage::SetHomeRelay(true))
                .await
                .std_context("set home relay")?;
            let mut actor = ActiveRelayActor::new(opts);
            actor.probe_jitter = false;
            let live_rtt_off = actor.live_rtt_off.clone();
            let live_rtt_extra_ms = actor.live_rtt_extra_ms.clone();
            if let Some((relay_rtt, entry_rtt)) = fixed_rtts {
                actor.fixed_probe_rtts = Arc::new(std::collections::BTreeMap::from([
                    (relay.url.clone(), relay_rtt),
                    (entry.url.clone(), entry_rtt),
                ]));
            }
            actor.start_entry_probes(inbox_tx.clone());
            let actor_task = AbortOnDropHandle::new(tokio::spawn(
                actor.run().instrument(info_span!("entry-probe-rig")),
            ));
            let mut updates = watch.watch();
            tokio::time::timeout(Duration::from_secs(5), async {
                while !updates.get().as_ref().is_some_and(|s| s.is_connected()) {
                    updates.updated().await.expect("watch open");
                }
            })
            .await
            .std_context("initial relay connected")?;
            // Wait for initial probe round (t = 0): 1 formal + 1 probe on relay (1 closed), 1 probe on entry (1 closed).
            wait_for_cond(
                &relay.changed,
                || relay.accepted() == 2 && relay.closed() == 1,
                "initial relay probe",
            )
            .await?;
            wait_for_cond(
                &entry.changed,
                || entry.accepted() == 1 && entry.closed() == 1,
                "initial entry probe",
            )
            .await?;
            let rig = Self {
                _server: server,
                target,
                peer,
                _echo: echo,
                relay,
                entry,
                inbox_tx,
                send_tx,
                recv_rx,
                watch,
                live_rtt_off,
                live_rtt_extra_ms,
                cancel,
                _actor: actor_task,
            };
            rig.sync_actor().await?;
            Ok(rig)
        }

        async fn sync_actor(&self) -> Result {
            for _ in 0..2 {
                let (tx, rx) = oneshot::channel();
                self.inbox_tx
                    .send(ActiveRelayMessage::PingServer(tx))
                    .await
                    .std_context("send ping server")?;
                tokio::time::timeout(Duration::from_secs(5), rx)
                    .await
                    .std_context("ping server timeout")?
                    .std_context("ping server dropped")?;
            }
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            Ok(())
        }

        async fn advance_clock(dt: Duration) {
            tokio::time::pause();
            tokio::time::advance(dt).await;
            tokio::time::resume();
            tokio::task::yield_now().await;
        }

        async fn assert_silent_for(&self, dt: Duration, ctx: &str) -> Result {
            let r0 = self.relay.accepted();
            let e0 = self.entry.accepted();
            Self::advance_clock(dt).await;
            self.sync_actor().await?;
            assert_eq!(
                (self.relay.accepted() - r0, self.entry.accepted() - e0),
                (0, 0),
                "unexpected probe connections during {ctx}"
            );
            Ok(())
        }

        /// Advances `dt` and waits for a round dialing `(relay, entry)` probe connections, each closed again.
        async fn advance_expect(&self, dt: Duration, dials: (usize, usize), ctx: &str) -> Result {
            let (r_acc, r_cls) = (self.relay.accepted(), self.relay.closed());
            let (e_acc, e_cls) = (self.entry.accepted(), self.entry.closed());
            Self::advance_clock(dt).await;
            wait_for_cond(
                &self.relay.changed,
                || self.relay.accepted() == r_acc + dials.0 && self.relay.closed() == r_cls + dials.0,
                "relay probe round",
            )
            .await
            .std_context(ctx)?;
            wait_for_cond(
                &self.entry.changed,
                || self.entry.accepted() == e_acc + dials.1 && self.entry.closed() == e_cls + dials.1,
                "entry probe round",
            )
            .await
            .std_context(ctx)?;
            self.sync_actor().await?;
            assert_eq!(
                (self.relay.accepted() - r_acc, self.entry.accepted() - e_acc),
                dials,
                "probe connections (relay, entry) at {ctx}"
            );
            Ok(())
        }

        /// Steps through the schedule's first `rounds` rounds, each dialing `dials`.
        async fn follow_schedule(&self, rounds: usize, dials: (usize, usize), offset: u64) -> Result {
            for (gap_secs, total_secs) in SCHEDULE.iter().take(rounds) {
                let total_secs = total_secs + offset;
                self.assert_silent_for(
                    Duration::from_secs(gap_secs - 2),
                    &format!("before t={total_secs}s"),
                )
                .await?;
                self.advance_expect(Duration::from_secs(2), dials, &format!("t={total_secs}s"))
                    .await?;
            }
            Ok(())
        }

        /// Backs off to the round at t = 450s, the next one 480s later.
        async fn back_off(&self) -> Result {
            self.follow_schedule(4, PERIODIC, 0).await
        }

        fn access(&self) -> Option<RelayUrl> {
            self.watch.get().map(|s| s.access_url().clone())
        }
    }

    fn test_connection_opts() -> RelayConnectionOptions {
        RelayConnectionOptions {
            secret_key: SecretKey::generate(),
            dns_resolver: DnsResolver::new(),
            proxy_url: None,
            prefer_ipv6: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify()
                .client_config(default_provider())
                .expect("infallible"),
            auth_token: None,
            udp: Default::default(),
        }
    }

    /// ember: with one alternate entrance (U = 2), a periodic round takes the current entrance's round trip from the
    /// live connection and dials only the alternate (2 -> 1 authenticated probe connections), backing off 30 s -> 30 min.
    #[tokio::test]
    #[traced_test]
    async fn entry_probe_backoff_schedule() -> Result {
        // `relay` (current) consistently faster than `entry`, so no candidate is ever observed.
        let rig = EntryProbeRig::start(15, 45).await?;
        // Round 0 (t = 0s, a new generation) dialed both: 1 formal + 1 probe on relay, 1 probe on entry.
        assert_eq!((rig.relay.accepted(), rig.entry.accepted()), (2, 1));
        rig.follow_schedule(SCHEDULE.len(), PERIODIC, 0).await?;
        // No more connections to the current entrance than the formal one and round 0's probe.
        assert_eq!(
            (rig.relay.accepted(), rig.entry.accepted()),
            (2, 1 + SCHEDULE.len())
        );
        assert_eq!(rig.access(), Some(rig.relay.url.clone()));
        rig.cancel.cancel();
        Ok(())
    }

    /// ember: a periodic round that gets no live round trip (`MeasureCurrent` answered with none) measures the
    /// current entrance with an authenticated probe connection, as before.
    #[tokio::test]
    #[traced_test]
    async fn entry_probe_without_live_rtt_dials_current_entrance() -> Result {
        let rig = EntryProbeRig::start(15, 45).await?;
        rig.live_rtt_off.store(true, std::sync::atomic::Ordering::Relaxed);
        rig.assert_silent_for(Duration::from_secs(28), "before t=30s").await?;
        rig.advance_expect(Duration::from_secs(2), FULL, "t=30s without live RTT").await?;
        rig.live_rtt_off.store(false, std::sync::atomic::Ordering::Relaxed);
        rig.assert_silent_for(Duration::from_secs(58), "before t=90s").await?;
        rig.advance_expect(Duration::from_secs(2), PERIODIC, "t=90s with live RTT").await?;
        rig.cancel.cancel();
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn entry_probe_now_resets_backoff() -> Result {
        let rig = EntryProbeRig::start(15, 45).await?;
        rig.back_off().await?;

        // Backed off to 480s after t = 450s; advance +50s to t = 500s (no probe yet).
        rig.assert_silent_for(Duration::from_secs(50), "t=500s while backed off to 480s")
            .await?;

        // 1) Major network change (`CheckConnection` with valid local IP): a full round at once (a new network
        // generation measures every entrance by probe) and the interval back to 30s.
        let (tx, rx) = oneshot::channel();
        rig.inbox_tx
            .send(ActiveRelayMessage::GetLocalAddr(tx))
            .await
            .std_context("get local addr")?;
        let local_ip = rx
            .await
            .std_context("recv local addr")?
            .context("missing local addr")?
            .ip();
        rig.inbox_tx
            .send(ActiveRelayMessage::CheckConnection {
                local_ips: vec![local_ip],
            })
            .await
            .std_context("send major network change CheckConnection")?;
        rig.advance_expect(Duration::ZERO, FULL, "immediate round on network change")
            .await?;

        // Next round is back to 30s (t = 530s), then doubles to 60s (t = 590s).
        rig.assert_silent_for(Duration::from_secs(28), "before t=530s after probe_now")
            .await?;
        rig.advance_expect(Duration::from_secs(2), PERIODIC, "t=530s (30s after probe_now)")
            .await?;
        rig.assert_silent_for(Duration::from_secs(58), "before t=590s")
            .await?;
        rig.advance_expect(Duration::from_secs(2), PERIODIC, "t=590s")
            .await?;
        for (gap_secs, label) in [(120u64, "t=710s"), (240, "t=950s")] {
            rig.assert_silent_for(Duration::from_secs(gap_secs - 2), label)
                .await?;
            rig.advance_expect(Duration::from_secs(2), PERIODIC, label)
                .await?;
        }
        rig.assert_silent_for(Duration::from_secs(50), "t=1000s while backed off to 480s")
            .await?;

        // 2) Connection failure (`CheckConnection` with empty local_ips forces reconnect -> `run` switches to the
        // measured alternate `entry` at once and asks for one probe round): interval resets to 30s.
        rig.relay.set_delay_ms(45);
        rig.entry.set_delay_ms(15);
        let (r_acc, r_cls) = (rig.relay.accepted(), rig.relay.closed());
        let (e_acc, e_cls) = (rig.entry.accepted(), rig.entry.closed());
        rig.inbox_tx
            .send(ActiveRelayMessage::CheckConnection {
                local_ips: Vec::new(),
            })
            .await
            .std_context("force reconnect")?;
        wait_for_cond(
            &rig.relay.changed,
            || rig.relay.accepted() == r_acc + 1 && rig.relay.closed() == r_cls + 2,
            "old relay closed + immediate relay probe",
        )
        .await?;
        wait_for_cond(
            &rig.entry.changed,
            || rig.entry.accepted() == e_acc + 2 && rig.entry.closed() == e_cls + 1,
            "alternate reconnect + immediate entry probe",
        )
        .await?;
        rig.sync_actor().await?;
        assert_eq!(rig.access(), Some(rig.entry.url.clone()));
        // Now `entry` is current: periodic rounds dial only `relay`.
        rig.assert_silent_for(Duration::from_secs(28), "before t=1030s after reconnect")
            .await?;
        rig.advance_expect(Duration::from_secs(2), (1, 0), "t=1030s (30s after reconnect)")
            .await?;
        rig.assert_silent_for(Duration::from_secs(58), "before t=1090s")
            .await?;
        rig.advance_expect(Duration::from_secs(2), (1, 0), "t=1090s")
            .await?;

        rig.cancel.cancel();
        Ok(())
    }

    /// ember: a candidate found after backing off is confirmed 30 s later by a round probing only the current
    /// entrance and the candidate (both on probe connections), and then switched to.
    #[tokio::test]
    #[traced_test]
    async fn entry_probe_switches_within_two_30s_rounds_after_backoff() -> Result {
        let mut rig = EntryProbeRig::start(15, 60).await?;
        let packet = RelaySendItem {
            remote_endpoint: rig.peer,
            url: rig.relay.url.clone(),
            datagrams: Datagrams::from(b"echo over active entrance"),
            queued: None,
        };

        // Back off to 480s (t = 450s) while `relay` stays optimal.
        rig.back_off().await?;
        send_recv_echo(packet.clone(), &rig.send_tx, &mut rig.recv_rx).await?;
        assert_eq!(rig.access(), Some(rig.relay.url.clone()));

        // Now `entry` becomes >20% and >10ms faster than `relay`.
        rig.relay.set_delay_ms(60);
        rig.entry.set_delay_ms(15);

        // First round after backoff fires at t = 930s (+480s): observes `entry` as candidate (count = 1) and does NOT
        // switch yet.
        rig.assert_silent_for(Duration::from_secs(478), "before t=930s")
            .await?;
        rig.advance_expect(Duration::from_secs(2), PERIODIC, "t=930s candidate round 1")
            .await?;
        assert_eq!(
            rig.access(),
            Some(rig.relay.url.clone()),
            "must require two consecutive rounds before switching"
        );

        // Confirming round 30s later at t = 960s (not 480s!), probing only the two: switches to `entry`.
        rig.assert_silent_for(Duration::from_secs(28), "before t=960s candidate round 2")
            .await?;
        let mut updates = rig.watch.watch();
        let (r_acc, r_cls) = (rig.relay.accepted(), rig.relay.closed());
        let (e_acc, e_cls) = (rig.entry.accepted(), rig.entry.closed());
        EntryProbeRig::advance_clock(Duration::from_secs(2)).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while updates.get().as_ref().map(|s| s.access_url()) != Some(&rig.entry.url) {
                updates.updated().await.expect("watch open");
            }
        })
        .await
        .std_context("switched to faster entry on second 30s round")?;
        // `relay` gets its probe and its superseded socket closes; `entry` gets its probe and the handover dial.
        wait_for_cond(
            &rig.relay.changed,
            || rig.relay.accepted() == r_acc + 1 && rig.relay.closed() == r_cls + 2,
            "relay probe + old relay socket closed at t=960s",
        )
        .await?;
        wait_for_cond(
            &rig.entry.changed,
            || rig.entry.accepted() == e_acc + 2 && rig.entry.closed() == e_cls + 1,
            "entry probe closed + handover dial open at t=960s",
        )
        .await?;
        rig.sync_actor().await?;
        send_recv_echo(packet, &rig.send_tx, &mut rig.recv_rx).await?;

        // Interval after switch is reset to 30s (next round at t = 990s), dialing only `relay` now.
        rig.assert_silent_for(Duration::from_secs(28), "before t=990s after switch")
            .await?;
        rig.advance_expect(Duration::from_secs(2), (1, 0), "t=990s after switch")
            .await?;

        rig.cancel.cancel();
        Ok(())
    }

    /// ember: a candidate that the confirming round does not bear out leaves the backoff where it was instead of
    /// resetting it to 30 s.
    #[tokio::test]
    #[traced_test]
    async fn entry_probe_unconfirmed_candidate_keeps_backoff() -> Result {
        let rig = EntryProbeRig::start(15, 60).await?;
        rig.back_off().await?;
        // Faster for one round only.
        rig.relay.set_delay_ms(60);
        rig.entry.set_delay_ms(15);
        rig.assert_silent_for(Duration::from_secs(478), "before t=930s").await?;
        rig.advance_expect(Duration::from_secs(2), PERIODIC, "t=930s candidate").await?;
        rig.relay.set_delay_ms(15);
        rig.entry.set_delay_ms(60);
        rig.assert_silent_for(Duration::from_secs(28), "before t=960s").await?;
        rig.advance_expect(Duration::from_secs(2), FULL, "t=960s not confirmed").await?;
        assert_eq!(rig.access(), Some(rig.relay.url.clone()));
        // The backoff goes on where it was (960s, as the round after t = 450s would have: t = 1920s), not 30s.
        rig.assert_silent_for(Duration::from_secs(958), "before t=1920s").await?;
        rig.advance_expect(Duration::from_secs(2), PERIODIC, "t=1920s").await?;
        rig.cancel.cancel();
        Ok(())
    }

    /// ember: a live round trip inflated by the connection's own traffic (here +50 ms over probes that measure both
    /// entrances alike) may raise a candidate, but the confirming round probes both entrances afresh and keeps the
    /// current one: a loaded connection does not flap between entrances.
    #[tokio::test]
    #[traced_test]
    async fn entry_probe_loaded_live_rtt_does_not_switch() -> Result {
        let rig =
            EntryProbeRig::start_with_fixed_rtts(Duration::from_millis(20), Duration::from_millis(20))
                .await?;
        rig.live_rtt_extra_ms.store(50, std::sync::atomic::Ordering::Relaxed);
        let mut t = 0;
        let mut gap = 30;
        for cycle in 0..3 {
            // Discovery round: live 70 ms vs probed 20 ms, a candidate.
            rig.assert_silent_for(Duration::from_secs(gap - 2), "before discovery").await?;
            t += gap;
            rig.advance_expect(Duration::from_secs(2), PERIODIC, &format!("t={t}s discovery {cycle}"))
                .await?;
            // Confirming round 30 s later: both probed at 20 ms, no switch.
            rig.assert_silent_for(Duration::from_secs(28), "before confirm").await?;
            t += 30;
            rig.advance_expect(Duration::from_secs(2), FULL, &format!("t={t}s confirm {cycle}"))
                .await?;
            assert_eq!(rig.access(), Some(rig.relay.url.clone()), "switched at t={t}s");
            gap *= 2;
        }
        rig.cancel.cancel();
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn entry_probe_update_entries_resets_backoff() -> Result {
        let rig = EntryProbeRig::start(15, 45).await?;
        rig.back_off().await?;
        rig.assert_silent_for(Duration::from_secs(50), "t=500s while backed off to 480s")
            .await?;

        let entry2 = CountingEntrance::bind(rig.target.clone(), 55).await?;
        let (r_acc, r_cls) = (rig.relay.accepted(), rig.relay.closed());
        let (e1_acc, e1_cls) = (rig.entry.accepted(), rig.entry.closed());

        rig.inbox_tx
            .send(ActiveRelayMessage::UpdateEntries(
                vec![rig.entry.url.clone(), entry2.url.clone()],
                rig.inbox_tx.clone(),
            ))
            .await
            .std_context("send UpdateEntries")?;

        // `update_entries` restarts probes immediately (1 connection on each of relay, entry, entry2)
        // and resets the interval back to 30s.
        wait_for_cond(
            &rig.relay.changed,
            || rig.relay.accepted() == r_acc + 1 && rig.relay.closed() == r_cls + 1,
            "immediate relay probe on update_entries",
        )
        .await?;
        wait_for_cond(
            &rig.entry.changed,
            || rig.entry.accepted() == e1_acc + 1 && rig.entry.closed() == e1_cls + 1,
            "immediate entry1 probe on update_entries",
        )
        .await?;
        wait_for_cond(
            &entry2.changed,
            || entry2.accepted() == 1 && entry2.closed() == 1,
            "immediate entry2 probe on update_entries",
        )
        .await?;
        rig.sync_actor().await?;

        // Next round occurs 30s later (t = 530s), not 480s later, and dials only the alternates.
        let (r0, e1_0, e2_0) = (rig.relay.accepted(), rig.entry.accepted(), entry2.accepted());
        EntryProbeRig::advance_clock(Duration::from_secs(28)).await;
        rig.sync_actor().await?;
        assert_eq!(
            (
                rig.relay.accepted() - r0,
                rig.entry.accepted() - e1_0,
                entry2.accepted() - e2_0,
            ),
            (0, 0, 0),
            "silent for 28s after update_entries"
        );

        EntryProbeRig::advance_clock(Duration::from_secs(2)).await;
        wait_for_cond(
            &entry2.changed,
            || entry2.accepted() == e2_0 + 1 && entry2.closed() == 2,
            "entry2 probe 30s after update_entries",
        )
        .await?;
        wait_for_cond(
            &rig.entry.changed,
            || rig.entry.accepted() == e1_0 + 1 && rig.entry.closed() == e1_cls + 2,
            "entry1 probe 30s after update_entries",
        )
        .await?;
        rig.sync_actor().await?;
        assert_eq!(rig.relay.accepted(), r0, "current entrance measured on the live connection");

        // And then backs off to 60s again (silent at +58s, fires at +60s).
        let (r1, e1_1, e2_1) = (rig.relay.accepted(), rig.entry.accepted(), entry2.accepted());
        EntryProbeRig::advance_clock(Duration::from_secs(58)).await;
        rig.sync_actor().await?;
        assert_eq!(
            (
                rig.relay.accepted() - r1,
                rig.entry.accepted() - e1_1,
                entry2.accepted() - e2_1,
            ),
            (0, 0, 0),
            "silent for 58s on second round after update_entries"
        );
        EntryProbeRig::advance_clock(Duration::from_secs(2)).await;
        wait_for_cond(
            &entry2.changed,
            || entry2.accepted() == e2_1 + 1 && entry2.closed() == 3,
            "entry2 probe 60s later",
        )
        .await?;

        rig.cancel.cancel();
        Ok(())
    }

    /// ember: when the current entrance answers within `ENTRY_MIN_GAIN` no alternate can win a comparison
    /// (sub-10ms noise, even >20% relative, never creates a candidate), so periodic rounds measure the current
    /// entrance on the live connection only and dial an alternate only once its sample is `ENTRY_SAMPLE_MAX_AGE`
    /// old; the backoff still reaches 30 min and the alternate's sample is kept for failover.
    #[tokio::test]
    #[traced_test]
    async fn entry_probe_quiet_below_min_gain_keeps_bounded_backup_samples() -> Result {
        // Pinned samples: 5 ms (`relay`, also its live RTT) vs 500 us (`entry`): 90% (>20%) faster relatively,
        // 4.5 ms (< `ENTRY_MIN_GAIN` = 10 ms) absolute difference.
        let mut rig =
            EntryProbeRig::start_with_fixed_rtts(Duration::from_millis(5), Duration::from_micros(500))
                .await?;
        let packet = RelaySendItem {
            remote_endpoint: rig.peer,
            url: rig.relay.url.clone(),
            datagrams: Datagrams::from(b"stays on current entrance"),
            queued: None,
        };
        assert_eq!(rig.access(), Some(rig.relay.url.clone()));
        assert_eq!((rig.relay.accepted(), rig.entry.accepted()), (2, 1));

        // t = 30 .. 930s: the entry's sample (t = 0) is younger than 30 min, nothing is dialed.
        rig.follow_schedule(5, (0, 0), 0).await?;
        // t = 1890s: it is older, so the entry is measured again; then quiet again for 30 min.
        rig.assert_silent_for(Duration::from_secs(958), "before t=1890s").await?;
        rig.advance_expect(Duration::from_secs(2), PERIODIC, "t=1890s backup sample refresh")
            .await?;
        rig.assert_silent_for(Duration::from_secs(1798), "before t=3690s").await?;
        rig.advance_expect(Duration::from_secs(2), PERIODIC, "t=3690s backup sample refresh")
            .await?;
        assert_eq!(rig.access(), Some(rig.relay.url.clone()));
        send_recv_echo(packet, &rig.send_tx, &mut rig.recv_rx).await?;
        rig.cancel.cancel();
        Ok(())
    }

    /// ember: an endpoint with periodic entrance probes off (`RelayConfig::without_entry_probes`, as still.fail's
    /// keepers and probes) and no sample at all still reaches the relay through its explicit entrance when the
    /// canonical URL does not answer, and dials nothing more while healthy.
    #[tokio::test]
    #[traced_test]
    async fn entry_probes_off_fails_over_to_explicit_entry_without_samples() -> Result {
        let (_map, upstream_relay, _server) = test_utils::run_relay_server().await?;
        let target = format!(
            "{}:{}",
            upstream_relay.host_str().unwrap(),
            upstream_relay.port_or_known_default().unwrap()
        );
        let entry = CountingEntrance::bind(target, 0).await?;
        let dead = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .std_context("bind dead canonical")?;
            listener.local_addr().std_context("dead addr")?
        };
        let canonical: RelayUrl = format!("https://{dead}").parse().std_context("canonical url")?;
        let (recv_tx, _recv_rx) = mpsc::channel(8);
        let (_send_tx, send_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(64);
        let watch = HomeRelayWatch::default();
        watch.set(canonical.clone(), RelayConnectionState::Connecting);
        let cancel = CancellationToken::new();
        let mut actor = ActiveRelayActor::new(ActiveRelayActorOptions {
            url: canonical.clone(),
            entries: vec![entry.url.clone()],
            entry_probes: false,
            endpoints_present: Default::default(),
            inbox: inbox_rx,
            relay_datagrams_send: send_rx,
            relay_datagrams_recv: recv_tx,
            connection_opts: test_connection_opts(),
            stop_token: cancel.clone(),
            metrics: Default::default(),
            my_relay: watch.clone(),
        });
        inbox_tx
            .send(ActiveRelayMessage::SetHomeRelay(true))
            .await
            .std_context("set home relay")?;
        actor.start_entry_probes(inbox_tx.clone());
        assert!(actor._entry_probes.is_none(), "no probe loop while probes are off");
        assert!(actor.last_samples.is_empty());
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let mut updates = watch.watch();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !updates.get().as_ref().is_some_and(|s| s.is_connected()) {
                updates.updated().await.expect("watch open");
            }
        })
        .await
        .std_context("connected through the explicit entrance")?;
        assert_eq!(
            watch.get().map(|s| s.access_url().clone()),
            Some(entry.url.clone())
        );
        assert_eq!(entry.accepted(), 1, "only the formal connection");
        // Healthy for an hour of virtual time: no probe dial at all.
        for _ in 0..12 {
            EntryProbeRig::advance_clock(Duration::from_secs(300)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
        }
        let (tx, rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::PingServer(tx))
            .await
            .std_context("ping")?;
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .std_context("ping timeout")?
            .std_context("ping dropped")?;
        assert_eq!(entry.accepted(), 1, "periodic probe dials with probes off");
        cancel.cancel();
        Ok(())
    }

    fn unit_actor(relay: &RelayUrl, entries: Vec<RelayUrl>) -> (ActiveRelayActor, mpsc::Sender<ActiveRelayMessage>) {
        let (inbox_tx, inbox) = mpsc::channel(64);
        let (_send_tx, relay_datagrams_send) = mpsc::channel(1);
        let (relay_datagrams_recv, _recv_rx) = mpsc::channel(1);
        let actor = ActiveRelayActor::new(ActiveRelayActorOptions {
            url: relay.clone(),
            entries,
            entry_probes: true,
            endpoints_present: Default::default(),
            inbox,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts: test_connection_opts(),
            stop_token: CancellationToken::new(),
            metrics: Default::default(),
            my_relay: Default::default(),
        });
        (actor, inbox_tx)
    }

    /// ember: without samples a failed connection goes through the configured entrances in order after the current
    /// one; measured alternates come first, fastest first.
    #[tokio::test]
    async fn fallback_order_without_samples_uses_explicit_entries() {
        let relay: RelayUrl = "https://relay.example.com".parse().unwrap();
        let a: RelayUrl = "https://a.example.com".parse().unwrap();
        let b: RelayUrl = "https://b.example.com".parse().unwrap();
        let (mut actor, _inbox) = unit_actor(&relay, vec![a.clone(), b.clone()]);
        assert_eq!(actor.fallback_order(), vec![a.clone(), b.clone()]);
        actor.access = a.clone();
        assert_eq!(actor.fallback_order(), vec![b.clone(), relay.clone()]);
        actor.access = relay.clone();
        actor.last_samples = vec![(b.clone(), Duration::from_millis(10), n0_future::time::Instant::now())];
        assert_eq!(actor.fallback_order(), vec![b, a]);
    }

    /// ember: samples of a round begun before `trigger_probe_now` (an older network generation) arrive late: they
    /// neither replace the samples kept nor pick an entrance, and the round asked for follows.
    #[tokio::test]
    async fn late_round_of_older_generation_is_ignored() {
        let relay: RelayUrl = "https://relay.example.com".parse().unwrap();
        let entry: RelayUrl = "https://entry.example.com".parse().unwrap();
        let (mut actor, _inbox) = unit_actor(&relay, vec![entry.clone()]);
        let kept = vec![(entry.clone(), Duration::from_millis(80), n0_future::time::Instant::now())];
        actor.last_samples = kept.clone();
        actor.has_compared = false;
        let old_epoch = actor.probe_epoch;
        actor.trigger_probe_now();
        let (next_tx, mut next_rx) = oneshot::channel();
        let chosen = actor.on_entry_samples(
            vec![
                (relay.clone(), Duration::from_millis(200)),
                (entry.clone(), Duration::from_millis(20)),
            ],
            Some(super::EntryProbeRound {
                entries_gen: actor.entries_gen,
                round_epoch: old_epoch,
                attempted: vec![relay.clone(), entry.clone()],
                next_tx,
            }),
            true,
        );
        assert_eq!(chosen, None, "a late round must not switch entrances");
        assert_eq!(actor.last_samples, kept, "a late round must not overwrite samples");
        assert_eq!(actor.candidate, None);
        assert_eq!(
            next_rx.try_recv().unwrap(),
            super::NextProbeRound {
                delay: super::ENTRY_PROBE_INTERVAL,
                only: None
            }
        );
    }

    /// ember: dials that keep failing within one fault cycle ask for one probe round, not one per failure, and
    /// each untried entrance is dialed at once before the backoff applies.
    #[tokio::test(start_paused = true)]
    async fn repeated_dial_failures_ask_for_one_probe_round() {
        let dead = |port| -> RelayUrl { format!("http://127.0.0.1:{port}").parse().unwrap() };
        // Ports nothing listens on.
        let mut ports = Vec::new();
        for _ in 0..2 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            ports.push(listener.local_addr().unwrap().port());
        }
        let relay = dead(ports[0]);
        let entry = dead(ports[1]);
        let (mut actor, _inbox) = unit_actor(&relay, vec![entry.clone()]);
        actor.entry_probes = false;
        actor.is_home_relay = true;
        let mut probe_now = actor.probe_now_tx.subscribe();
        let stop = actor.stop_token.clone();
        let task = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let mut rounds = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        while tokio::time::Instant::now() < deadline {
            tokio::select! {
                res = probe_now.changed() => {
                    res.expect("actor alive");
                    rounds += 1;
                }
                _ = tokio::time::sleep_until(deadline) => {}
            }
        }
        assert_eq!(rounds, 1, "one probe round per fault cycle");
        stop.cancel();
        drop(task);
    }

    #[tokio::test]
    async fn choose_entry_requires_both_min_gain_and_relative_margin() {
        let relay: RelayUrl = "https://relay.example.com".parse().unwrap();
        let entry: RelayUrl = "https://entry.example.com".parse().unwrap();
        let (_inbox_tx, inbox) = mpsc::channel(1);
        let (_send_tx, relay_datagrams_send) = mpsc::channel(1);
        let (relay_datagrams_recv, _recv_rx) = mpsc::channel(1);
        let mut actor = ActiveRelayActor::new(ActiveRelayActorOptions {
            url: relay.clone(),
            entries: vec![entry.clone()],
            entry_probes: true,
            endpoints_present: Default::default(),
            inbox,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts: RelayConnectionOptions {
                secret_key: SecretKey::generate(),
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                prefer_ipv6: Arc::new(AtomicBool::new(false)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                auth_token: None,
                udp: Default::default(),
            },
            stop_token: CancellationToken::new(),
            metrics: Default::default(),
            my_relay: Default::default(),
        });

        actor.probe_jitter = false;
        let step = |actor: &mut ActiveRelayActor, r_us: u64, e_us: u64| -> (Option<RelayUrl>, Duration) {
            let (next_tx, mut next_rx) = oneshot::channel();
            let round = super::EntryProbeRound {
                entries_gen: actor.entries_gen,
                round_epoch: actor.probe_epoch,
                attempted: vec![relay.clone(), entry.clone()],
                next_tx,
            };
            let chosen = actor.on_entry_samples(
                vec![
                    (relay.clone(), Duration::from_micros(r_us)),
                    (entry.clone(), Duration::from_micros(e_us)),
                ],
                Some(round),
                true,
            );
            (chosen, next_rx.try_recv().unwrap().delay)
        };

        // Exact 20% boundary (`50 ms -> 40 ms`: 10 ms == `ENTRY_MIN_GAIN`, `40 * 5 == 50 * 4`) is rejected even on the
        // very first comparison (`!has_compared`), because strictly better than 20% is required.
        assert_eq!(step(&mut actor, 50_000, 40_000), (None, Duration::from_secs(30)));
        assert_eq!(actor.candidate, None);

        // Sub-ms loopback noise (500us vs 200us: 60% faster, 0.3ms < 10ms) and 30ms vs 22ms (26.7% faster, 8ms < 10ms)
        // never create a candidate and back off towards the 30 min ceiling.
        assert_eq!(step(&mut actor, 500, 200), (None, Duration::from_secs(60)));
        assert_eq!(actor.candidate, None);
        assert_eq!(step(&mut actor, 30_000, 22_000), (None, Duration::from_secs(120)));
        assert_eq!(actor.candidate, None);
        // 60ms vs 49ms: 11ms >= 10ms, but < 20% faster (`49 * 5 >= 60 * 4`), still no candidate.
        assert_eq!(step(&mut actor, 60_000, 49_000), (None, Duration::from_secs(240)));
        assert_eq!(actor.candidate, None);
        // 1us short of 10ms (`30_000us -> 20_001us`: 9.999ms < 10ms) stays rejected, backing off up to 30 min.
        assert_eq!(step(&mut actor, 30_000, 20_001), (None, Duration::from_secs(480)));
        assert_eq!(step(&mut actor, 30_000, 21_000), (None, Duration::from_secs(960)));
        assert_eq!(step(&mut actor, 30_000, 21_000), (None, Duration::from_secs(1800)));
        assert_eq!(step(&mut actor, 30_000, 21_000), (None, Duration::from_secs(1800)));

        // Exact 10ms boundary (`30 ms -> 20 ms`: 10 ms == `ENTRY_MIN_GAIN` and `20 * 5 < 30 * 4`) passes: subsequent
        // comparison records candidate on round 1 (a confirming round 30s later, the backoff itself kept at 30 min)
        // and confirms switch on round 2.
        assert_eq!(step(&mut actor, 30_000, 20_000), (None, Duration::from_secs(30)));
        assert_eq!(actor.candidate, Some((entry.clone(), 1)));
        assert_eq!(actor.probe_interval, Duration::from_secs(1800));
        assert_eq!(step(&mut actor, 30_000, 20_000), (Some(entry.clone()), Duration::from_secs(30)));
        assert_eq!(actor.candidate, None);

        // First comparison after `has_compared = false` (startup / `update_entries`) at exact 10ms boundary
        // (`30 ms -> 20 ms`) switches immediately on round 1.
        actor.has_compared = false;
        assert_eq!(step(&mut actor, 30_000, 20_000), (Some(entry), Duration::from_secs(30)));
        assert_eq!(actor.candidate, None);
    }

    /// ember: on `Builder::home_on_every_relay`, an extra non-home relay whose handshake stays pending across 10 s
    /// `CONNECT_TIMEOUT` failures and reconnect backoffs must exit and be reaped after `RELAY_INACTIVE_CLEANUP_TIME`
    /// (60 s) once no new datagrams are queued (empty 3 s undeliverable flushes must not push its idle deadline back),
    /// while an established extra non-home relay carrying periodic outgoing datagrams remains active until idle.
    #[tokio::test]
    #[traced_test]
    async fn non_home_blackhole_relay_exits_after_inactive_cleanup_time() -> Result {
        use std::sync::atomic::Ordering;

        use n0_future::time::Instant;

        use super::RelayActorMessage;

        let (home_map, home_url, _home_server) = test_utils::run_relay_server().await?;
        let (_extra_map, extra_url, _extra_server) = test_utils::run_relay_server().await?;
        let (peer_home, _echo_home) = start_echo_endpoint(home_url.clone());
        let (peer_extra, _echo_extra) = start_echo_endpoint(extra_url.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .std_context("bind blackhole relay")?;
        let blackhole_url: RelayUrl = format!(
            "https://{}",
            listener.local_addr().std_context("blackhole addr")?
        )
        .parse()
        .std_context("blackhole relay url")?;
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_notify = Arc::new(tokio::sync::Notify::new());
        let _blackhole = {
            let accepted = accepted.clone();
            let accepted_notify = accepted_notify.clone();
            AbortOnDropHandle::new(tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((stream, _)) = listener.accept().await {
                    held.push(stream);
                    accepted.fetch_add(1, Ordering::SeqCst);
                    accepted_notify.notify_waiters();
                }
            }))
        };

        let mut cfg = test_config(home_map, Vec::new());
        cfg.home_on_every_relay = true;
        let (recv_tx, mut recv_rx) = mpsc::channel(RELAY_DATAGRAM_QUEUE);
        let (send_tx, send_rx) = mpsc::channel(RELAY_DATAGRAM_QUEUE);
        let (msg_tx, msg_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let actor = RelayActor::new(cfg, recv_tx, cancel.clone());
        let _actor = AbortOnDropHandle::new(tokio::spawn(
            actor.run(msg_rx, send_rx).instrument(info_span!("relay-actor")),
        ));

        let has_active = |url: &RelayUrl| {
            let msg_tx = msg_tx.clone();
            let url = url.clone();
            async move {
                let (tx, rx) = oneshot::channel();
                msg_tx
                    .send(RelayActorMessage::HasActiveRelay(url, tx))
                    .await
                    .std_context("query HasActiveRelay")?;
                rx.await.std_context("recv HasActiveRelay")
            }
        };

        // Warm `home_url` so `peer_home` is in `home_url`'s `endpoints_present`: `home_on_every_relay` must still dial
        // `blackhole_url` directly instead of borrowing `home_url`.
        send_recv_echo(
            RelaySendItem {
                remote_endpoint: peer_home,
                url: home_url.clone(),
                datagrams: Datagrams::from(b"warm-home"),
                queued: Some(Instant::now()),
            },
            &send_tx,
            &mut recv_rx,
        )
        .await?;
        while tokio::time::timeout(Duration::from_millis(50), recv_rx.recv())
            .await
            .is_ok()
        {}

        // Establish a live non-home extra relay (`extra_url`) and trigger one dial to `blackhole_url` at t = 0s.
        let extra_echo = |tag: &'static [u8]| RelaySendItem {
            remote_endpoint: peer_extra,
            url: extra_url.clone(),
            datagrams: Datagrams::from(tag),
            queued: Some(Instant::now()),
        };
        send_recv_echo(extra_echo(b"extra-0"), &send_tx, &mut recv_rx).await?;

        send_tx
            .send(RelaySendItem {
                remote_endpoint: peer_home,
                url: blackhole_url.clone(),
                datagrams: Datagrams::from(b"blackhole-once"),
                queued: Some(Instant::now()),
            })
            .await
            .std_context("send to blackhole")?;

        wait_for_cond(
            &accepted_notify,
            || accepted.load(Ordering::SeqCst) == 1,
            "initial blackhole dial",
        )
        .await?;
        assert!(has_active(&blackhole_url).await?, "blackhole actor active at t=0s");
        assert!(has_active(&extra_url).await?, "extra actor active at t=0s");

        // Step through empty 3 s flushes (`t=4s`, `t=8s`) and multiple 10 s `CONNECT_TIMEOUT` failures + backoffs up
        // to `t=45s`, keeping `extra_url` active with outgoing traffic at `t=20s` and `t=40s`.
        EntryProbeRig::advance_clock(Duration::from_secs(4)).await;
        EntryProbeRig::advance_clock(Duration::from_secs(4)).await;
        EntryProbeRig::advance_clock(Duration::from_secs(4)).await;
        wait_for_cond(
            &accepted_notify,
            || accepted.load(Ordering::SeqCst) >= 2,
            "second blackhole dial after first 10s timeout",
        )
        .await?;

        EntryProbeRig::advance_clock(Duration::from_secs(8)).await;
        send_recv_echo(extra_echo(b"extra-20"), &send_tx, &mut recv_rx).await?;

        EntryProbeRig::advance_clock(Duration::from_secs(3)).await;
        wait_for_cond(
            &accepted_notify,
            || accepted.load(Ordering::SeqCst) >= 3,
            "third blackhole dial",
        )
        .await?;

        EntryProbeRig::advance_clock(Duration::from_secs(11)).await;
        wait_for_cond(
            &accepted_notify,
            || accepted.load(Ordering::SeqCst) >= 4,
            "fourth blackhole dial",
        )
        .await?;

        EntryProbeRig::advance_clock(Duration::from_secs(6)).await;
        send_recv_echo(extra_echo(b"extra-40"), &send_tx, &mut recv_rx).await?;

        EntryProbeRig::advance_clock(Duration::from_secs(5)).await;
        wait_for_cond(
            &accepted_notify,
            || accepted.load(Ordering::SeqCst) >= 5,
            "fifth blackhole dial at t=45s",
        )
        .await?;
        assert!(
            has_active(&blackhole_url).await?,
            "blackhole actor must remain active before RELAY_INACTIVE_CLEANUP_TIME"
        );

        // Advance +17 s (`t=62s > 60s`): `blackhole_url` had no new datagrams since `t=0s` and must exit and be reaped,
        // while `extra_url` (active at `t=40s`) stays connected.
        EntryProbeRig::advance_clock(Duration::from_secs(9)).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        EntryProbeRig::advance_clock(Duration::from_secs(8)).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while has_active(&blackhole_url).await.unwrap_or(true) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .std_context("blackhole non-home actor must exit and be reaped by t=62s")?;

        let accepted_at_exit = accepted.load(Ordering::SeqCst);
        assert!(
            has_active(&extra_url).await?,
            "connected extra relay with traffic at t=40s must still be active at t=62s"
        );
        send_recv_echo(extra_echo(b"extra-62"), &send_tx, &mut recv_rx).await?;

        // Step another 40 s (`t=102s`, well past the initial 60 s): `extra_url` is still alive and echoing, while
        // `blackhole_url` makes zero further dial attempts.
        for _ in 0..4 {
            EntryProbeRig::advance_clock(Duration::from_secs(10)).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            accepted_at_exit,
            "exited blackhole relay must not dial again after cleanup"
        );
        assert!(
            has_active(&extra_url).await?,
            "extra relay refreshed at t=62s must stay active at t=102s"
        );
        send_recv_echo(extra_echo(b"extra-102"), &send_tx, &mut recv_rx).await?;

        // Stop sending to `extra_url` and advance 65 s (`t=167s`): `extra_url` also exits on inactivity, and
        // `blackhole_url` still has zero new dials across 105 s after exit.
        for _ in 0..6 {
            EntryProbeRig::advance_clock(Duration::from_secs(10)).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        EntryProbeRig::advance_clock(Duration::from_secs(5)).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while has_active(&extra_url).await.unwrap_or(true) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .std_context("idle extra non-home relay must exit after 60s without outgoing datagrams")?;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            accepted_at_exit,
            "blackhole relay must perform zero dials across 105s after exit"
        );

        cancel.cancel();
        Ok(())
    }

    /// ember: `ActiveRelayMessage::Wake` breaks out of a multi-second `sleep_backoff` immediately
    /// and resets backoff instead of sleeping up to 16 s.
    #[tokio::test]
    async fn wake_breaks_backoff_immediately() -> Result {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let (_relay_map, real_url, _server) = test_utils::run_relay_server().await?;
        let upstream = format!(
            "{}:{}",
            real_url.host_str().expect("host"),
            real_url.port().expect("port")
        );
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .std_context("bind switchable proxy")?;
        let proxy_url: RelayUrl = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().std_context("local addr")?.port()
        )
        .parse()
        .expect("url");
        let allow_forward = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let changed = Arc::new(tokio::sync::Notify::new());
        let _proxy = AbortOnDropHandle::new(tokio::spawn({
            let allow_forward = allow_forward.clone();
            let accepted = accepted.clone();
            let changed = changed.clone();
            async move {
                while let Ok((mut down, _)) = listener.accept().await {
                    accepted.fetch_add(1, Ordering::SeqCst);
                    changed.notify_waiters();
                    if !allow_forward.load(Ordering::SeqCst) {
                        drop(down);
                        continue;
                    }
                    let Ok(mut up) = tokio::net::TcpStream::connect(&upstream).await else {
                        continue;
                    };
                    tokio::spawn(async move {
                        let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
                    });
                }
            }
        }));

        let watch = HomeRelayWatch::default();
        watch.set(proxy_url.clone(), RelayConnectionState::Connecting);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let (_send_tx, send_rx) = mpsc::channel(16);
        let (recv_tx, _recv_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let _actor = AbortOnDropHandle::new(tokio::spawn(
            ActiveRelayActor::new(ActiveRelayActorOptions {
                url: proxy_url.clone(),
                entries: Vec::new(),
                entry_probes: true,
                endpoints_present: Default::default(),
                inbox: inbox_rx,
                relay_datagrams_send: send_rx,
                relay_datagrams_recv: recv_tx,
                connection_opts: RelayConnectionOptions {
                    secret_key: SecretKey::from_bytes(&[91u8; 32]),
                    dns_resolver: DnsResolver::new(),
                    proxy_url: None,
                    prefer_ipv6: Arc::new(AtomicBool::new(false)),
                    tls_config: CaTlsConfig::insecure_skip_verify()
                        .client_config(default_provider())
                        .expect("infallible"),
                    auth_token: None,
                    udp: Default::default(),
                },
                stop_token: cancel.clone(),
                metrics: Default::default(),
                my_relay: watch.clone(),
            })
            .run(),
        ));

        // Drive several failed dials so exponential backoff grows past 2 s.
        for target in 1..=8 {
            wait_for_cond(&changed, || accepted.load(Ordering::SeqCst) >= target, "failed dial")
                .await?;
            EntryProbeRig::advance_clock(Duration::from_secs(2)).await;
        }
        // Actor is now backing off for several seconds. Enable forwarding and send Wake without
        // advancing the paused clock by seconds.
        allow_forward.store(true, Ordering::SeqCst);
        let (ack_tx, ack_rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::Wake {
                wake_gen: 1,
                reconnect: true,
                local_ips: Vec::new(),
                ack: Some(ack_tx),
            })
            .await
            .std_context("send Wake")?;

        ack_rx.await.std_context("wake ack during backoff")?;
        let mut updates = watch.watch();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !updates.get().is_some_and(|s| s.is_connected()) {
                updates.updated().await.expect("watch open");
            }
        })
        .await
        .std_context("actor must connect immediately after waking from backoff")?;

        cancel.cancel();
        Ok(())
    }

    /// ember: `ActiveRelayMessage::Wake` cancels an in-flight stalled `run_dialing` attempt
    /// instead of waiting for `CONNECT_TIMEOUT` (10 s).
    #[tokio::test]
    async fn wake_cancels_stalled_dial_immediately() -> Result {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (_relay_map, real_url, _server) = test_utils::run_relay_server().await?;
        let upstream = format!(
            "{}:{}",
            real_url.host_str().expect("host"),
            real_url.port().expect("port")
        );
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .std_context("bind stall proxy")?;
        let proxy_url: RelayUrl = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().std_context("local addr")?.port()
        )
        .parse()
        .expect("url");
        let accepted = Arc::new(AtomicUsize::new(0));
        let changed = Arc::new(tokio::sync::Notify::new());
        let _proxy = AbortOnDropHandle::new(tokio::spawn({
            let accepted = accepted.clone();
            let changed = changed.clone();
            async move {
                while let Ok((mut down, _)) = listener.accept().await {
                    let idx = accepted.fetch_add(1, Ordering::SeqCst);
                    changed.notify_waiters();
                    if idx == 0 {
                        // First dial stalls TLS handshake silently (would wait 10 s CONNECT_TIMEOUT).
                        tokio::spawn(async move {
                            let _hold = down;
                            std::future::pending::<()>().await;
                        });
                        continue;
                    }
                    let Ok(mut up) = tokio::net::TcpStream::connect(&upstream).await else {
                        continue;
                    };
                    tokio::spawn(async move {
                        let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
                    });
                }
            }
        }));

        let watch = HomeRelayWatch::default();
        watch.set(proxy_url.clone(), RelayConnectionState::Connecting);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let (_send_tx, send_rx) = mpsc::channel(16);
        let (recv_tx, _recv_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let _actor = AbortOnDropHandle::new(tokio::spawn(
            ActiveRelayActor::new(ActiveRelayActorOptions {
                url: proxy_url.clone(),
                entries: Vec::new(),
                entry_probes: true,
                endpoints_present: Default::default(),
                inbox: inbox_rx,
                relay_datagrams_send: send_rx,
                relay_datagrams_recv: recv_tx,
                connection_opts: RelayConnectionOptions {
                    secret_key: SecretKey::from_bytes(&[92u8; 32]),
                    dns_resolver: DnsResolver::new(),
                    proxy_url: None,
                    prefer_ipv6: Arc::new(AtomicBool::new(false)),
                    tls_config: CaTlsConfig::insecure_skip_verify()
                        .client_config(default_provider())
                        .expect("infallible"),
                    auth_token: None,
                    udp: Default::default(),
                },
                stop_token: cancel.clone(),
                metrics: Default::default(),
                my_relay: watch.clone(),
            })
            .run(),
        ));

        wait_for_cond(&changed, || accepted.load(Ordering::SeqCst) >= 1, "first stalled dial")
            .await?;

        let started = tokio::time::Instant::now();
        let (ack_tx, ack_rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::Wake {
                wake_gen: 1,
                reconnect: true,
                local_ips: Vec::new(),
                ack: Some(ack_tx),
            })
            .await
            .std_context("send Wake during stalled dial")?;
        ack_rx.await.std_context("wake ack during dial")?;

        let mut updates = watch.watch();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !updates.get().is_some_and(|s| s.is_connected()) {
                updates.updated().await.expect("watch open");
            }
        })
        .await
        .std_context("stalled dial must be cancelled and reconnect well below 10s CONNECT_TIMEOUT")?;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "expected fast dial cancellation, took {:?}",
            started.elapsed()
        );

        cancel.cancel();
        Ok(())
    }

    /// ember: `wake_signal` immediately interrupts a blocked `run_sending` call on `reconnect = true`
    /// (`RunError::Reconnect`) and tightens the send deadline on `reconnect = false` (`SendTimeout`
    /// at bounded wake timeout instead of `PING_INTERVAL = 15s`).
    #[tokio::test]
    async fn wake_signal_interrupts_blocked_run_sending() -> Result {
        use super::{ConnectedRelayState, RelayConnectionError, RunError, WAKE_PING_UNMEASURED_TIMEOUT};

        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;
        let client_builder = ActiveRelayActor::create_relay_builder(
            relay_url.clone(),
            RelayConnectionOptions {
                secret_key: SecretKey::from_bytes(&[93u8; 32]),
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                prefer_ipv6: Arc::new(AtomicBool::new(false)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                auth_token: None,
                udp: Default::default(),
            },
        );
        let client = client_builder.connect().await.std_context("connect relay")?;
        let (mut client_stream, _client_sink) = client.split();

        let (_inbox_tx, inbox_rx) = mpsc::channel(8);
        let (_send_tx, send_rx) = mpsc::channel(8);
        let (recv_tx, _recv_rx) = mpsc::channel(8);
        let mut actor = ActiveRelayActor::new(ActiveRelayActorOptions {
            url: relay_url.clone(),
            entries: Vec::new(),
            entry_probes: true,
            endpoints_present: Default::default(),
            inbox: inbox_rx,
            relay_datagrams_send: send_rx,
            relay_datagrams_recv: recv_tx,
            connection_opts: RelayConnectionOptions {
                secret_key: SecretKey::from_bytes(&[93u8; 32]),
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                prefer_ipv6: Arc::new(AtomicBool::new(false)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                auth_token: None,
                udp: Default::default(),
            },
            stop_token: CancellationToken::new(),
            metrics: Default::default(),
            my_relay: HomeRelayWatch::default(),
        });
        let (wake_tx, wake_rx) = tokio::sync::watch::channel((0u64, false));
        actor.set_wake_signal(wake_rx);

        let mut state = ConnectedRelayState {
            ping_tracker: PingTracker::default(),
            last_packet_src: None,
            pong_pending: None,
            established: true,
            same_endpoint_id_connected: false,
            measure: None,
            test_pong: None,
        };

        // ember: complete the real relay handshake before virtual time can advance its timeout.
        tokio::time::pause();

        // 1) `reconnect = false` tightens the 15s send timeout to WAKE_PING_UNMEASURED_TIMEOUT (1s).
        let started = tokio::time::Instant::now();
        wake_tx.send_replace((1, false));
        let err = actor
            .run_sending(
                std::future::pending::<std::result::Result<(), RunError>>(),
                &mut state,
                &mut client_stream,
            )
            .await
            .expect_err("blocked send must time out at bounded wake timeout");
        assert!(
            matches!(
                err,
                RelayConnectionError::Established {
                    source: RunError::SendTimeout { .. },
                    ..
                }
            ),
            "expected SendTimeout, got {err:?}"
        );
        assert!(
            started.elapsed() <= WAKE_PING_UNMEASURED_TIMEOUT + Duration::from_millis(50),
            "expected bounded send timeout ~1s instead of 15s, got {:?}",
            started.elapsed()
        );

        // 2) `reconnect = true` aborts the blocked send immediately with RunError::Reconnect.
        let started = tokio::time::Instant::now();
        wake_tx.send_replace((2, true));
        let err = actor
            .run_sending(
                std::future::pending::<std::result::Result<(), RunError>>(),
                &mut state,
                &mut client_stream,
            )
            .await
            .expect_err("wake(true) must immediately abort blocked send");
        assert!(
            matches!(
                err,
                RelayConnectionError::Established {
                    source: RunError::Reconnect { .. },
                    ..
                }
            ),
            "expected Reconnect, got {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "expected immediate abort on wake(true), took {:?}",
            started.elapsed()
        );

        Ok(())
    }

    /// ember: `wake(false)` on a blackholed socket whose RTT has not been measured yet uses
    /// `WAKE_PING_UNMEASURED_TIMEOUT` (1 s) instead of waiting 5 s (`PING_TIMEOUT`).
    #[tokio::test]
    async fn wake_false_unmeasured_rtt_uses_bounded_timeout() -> Result {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (_relay_map, real_url, _server) = test_utils::run_relay_server().await?;
        let upstream = format!(
            "{}:{}",
            real_url.host_str().expect("host"),
            real_url.port().expect("port")
        );
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .std_context("bind blackhole proxy")?;
        let proxy_url: RelayUrl = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().std_context("local addr")?.port()
        )
        .parse()
        .expect("url");
        let blackhole_first = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let changed = Arc::new(tokio::sync::Notify::new());
        let _proxy = AbortOnDropHandle::new(tokio::spawn({
            let blackhole_first = blackhole_first.clone();
            let accepted = accepted.clone();
            let changed = changed.clone();
            async move {
                while let Ok((down, _)) = listener.accept().await {
                    let idx = accepted.fetch_add(1, Ordering::SeqCst);
                    changed.notify_waiters();
                    let Ok(up) = tokio::net::TcpStream::connect(&upstream).await else {
                        continue;
                    };
                    let (dr, dw) = down.into_split();
                    let (ur, uw) = up.into_split();
                    for (mut reader, mut writer) in [
                        (
                            Box::new(dr) as Box<dyn tokio::io::AsyncRead + Unpin + Send>,
                            Box::new(uw) as Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
                        ),
                        (Box::new(ur), Box::new(dw)),
                    ] {
                        let blackhole_first = blackhole_first.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 64 * 1024];
                            while let Ok(n) = reader.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if idx == 0 && blackhole_first.load(Ordering::SeqCst) {
                                    continue;
                                }
                                if writer.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            if idx == 0 && blackhole_first.load(Ordering::SeqCst) {
                                std::future::pending::<()>().await;
                            }
                        });
                    }
                }
            }
        }));

        let watch = HomeRelayWatch::default();
        watch.set(proxy_url.clone(), RelayConnectionState::Connecting);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let (_send_tx, send_rx) = mpsc::channel(16);
        let (recv_tx, _recv_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let _actor = AbortOnDropHandle::new(tokio::spawn(
            ActiveRelayActor::new(ActiveRelayActorOptions {
                url: proxy_url.clone(),
                entries: Vec::new(),
                entry_probes: true,
                endpoints_present: Default::default(),
                inbox: inbox_rx,
                relay_datagrams_send: send_rx,
                relay_datagrams_recv: recv_tx,
                connection_opts: RelayConnectionOptions {
                    secret_key: SecretKey::from_bytes(&[94u8; 32]),
                    dns_resolver: DnsResolver::new(),
                    proxy_url: None,
                    prefer_ipv6: Arc::new(AtomicBool::new(false)),
                    tls_config: CaTlsConfig::insecure_skip_verify()
                        .client_config(default_provider())
                        .expect("infallible"),
                    auth_token: None,
                    udp: Default::default(),
                },
                stop_token: cancel.clone(),
                metrics: Default::default(),
                my_relay: watch.clone(),
            })
            .run(),
        ));

        let mut updates = watch.watch();
        while !updates.get().is_some_and(|s| s.is_connected()) {
            updates.updated().await.expect("watch open");
        }
        let (addr_tx, addr_rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::GetLocalAddr(addr_tx))
            .await
            .std_context("get local addr")?;
        let local_ip = addr_rx
            .await
            .std_context("local addr reply")?
            .expect("connected local addr")
            .ip();

        // Blackhole first socket and trigger Wake(false) with valid local IP.
        blackhole_first.store(true, Ordering::SeqCst);
        inbox_tx
            .send(ActiveRelayMessage::Wake {
                wake_gen: 1,
                reconnect: false,
                local_ips: vec![local_ip],
                ack: None,
            })
            .await
            .std_context("send Wake(false)")?;

        // Sync with the actor before advancing the paused clock so the bounded ping deadline
        // is guaranteed to be armed even under heavy parallel test scheduling load.
        let (sync_tx, sync_rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::GetLocalAddr(sync_tx))
            .await
            .std_context("sync after Wake(false)")?;
        sync_rx.await.std_context("sync reply after Wake(false)")?;

        // Advance paused clock by 1.2s (well under 5s PING_TIMEOUT): actor must time out and
        // redial a second connection!
        EntryProbeRig::advance_clock(Duration::from_millis(1200)).await;
        wait_for_cond(
            &changed,
            || accepted.load(Ordering::SeqCst) >= 2,
            "redial within bounded wake timeout (< 1.2s, not 5s)",
        )
        .await?;

        cancel.cancel();
        Ok(())
    }

    /// ember: an empty net_report (e.g. `NetReportConfig::minimal()` on relays without QAD) must not clear
    /// `my_relay` when a dynamic `insert_relay` gives transport 0 more than one eligible home; it must keep
    /// the current home if still eligible, fall back to the first eligible home when unset/removed, and clear
    /// `my_relay` only when no eligible home remains.
    #[tokio::test]
    async fn empty_net_report_preserves_or_selects_home_with_multiple_homes() {
        use crate::net_report::Report;
        let r1: RelayUrl = "http://127.0.0.1:1".parse().unwrap();
        let r2: RelayUrl = "http://127.0.0.1:2".parse().unwrap();
        let r3: RelayUrl = "http://127.0.0.1:3".parse().unwrap();
        let map: iroh_relay::RelayMap = [r1.clone(), r2.clone(), r3.clone()].into_iter().collect();
        let (received, _rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let mut actor = RelayActor::new(test_config(map.clone(), vec![]), received, cancel.clone());
        let (h1, _in1, _send1) = silent_handle();
        let (h2, _in2, _send2) = silent_handle();
        let (h3, _in3, _send3) = silent_handle();
        actor.active_relays.insert(r1.clone(), h1);
        actor.active_relays.insert(r2.clone(), h2);
        actor.active_relays.insert(r3.clone(), h3);

        // 1. Existing home (`r2`) is preserved on an empty report even when `homes.len() == 3`.
        actor
            .config
            .my_relay
            .set(r2.clone(), RelayConnectionState::Connected);
        actor.on_network_change(Report::default()).await;
        assert_eq!(
            actor.config.my_relay.get().map(|s| s.url().clone()),
            Some(r2.clone()),
            "empty report must keep existing home relay"
        );

        // 2. When `my_relay` is unset and report is empty, picks first eligible home (`r1`).
        actor.config.my_relay.clear();
        actor.on_network_change(Report::default()).await;
        assert_eq!(
            actor.config.my_relay.get().map(|s| s.url().clone()),
            Some(r1.clone()),
            "empty report must fall back to first eligible home when unset"
        );

        // 3. When `preferred_relay` names an eligible home, that choice wins over fallback.
        let measured = Report {
            preferred_relay: Some(r2.clone()),
            ..Default::default()
        };
        actor.on_network_change(measured).await;
        assert_eq!(
            actor.config.my_relay.get().map(|s| s.url().clone()),
            Some(r2.clone()),
            "measured preferred_relay must still win over fallback"
        );

        // 4. When current home (`r2`) is excluded while two homes (`r1`, `r3`) remain, falls back to first eligible (`r1`).
        actor.config.excludes.write().unwrap().push(r2.clone());
        actor.on_network_change(Report::default()).await;
        assert_eq!(
            actor.config.my_relay.get().map(|s| s.url().clone()),
            Some(r1.clone()),
            "empty report after excluding current home with >=2 remaining homes must fall back to first eligible home"
        );

        // 5. When no eligible homes remain, `my_relay` is cleared.
        map.remove(&r1);
        map.remove(&r2);
        map.remove(&r3);
        actor.on_network_change(Report::default()).await;
        assert!(
            actor.config.my_relay.get().is_none(),
            "empty homes must clear my_relay"
        );

        cancel.cancel();
    }

    /// ember: a relay reached through a TCP proxy that counts the connections made to it and can hold or drop them.
    struct GatedRelay {
        url: RelayUrl,
        gate: Arc<std::sync::atomic::AtomicU8>,
        accepted: Arc<std::sync::atomic::AtomicUsize>,
        _proxy: AbortOnDropHandle<()>,
        _server: iroh_relay::server::Server,
    }

    const FORWARD: u8 = 0;
    /// The connection is taken and never answered: a dial takes until it times out.
    const HOLD: u8 = 1;
    /// The connection is taken and closed: a dial fails at once.
    const DROP: u8 = 2;

    impl GatedRelay {
        async fn start(gate: u8) -> Result<Self> {
            use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

            let (_map, real_url, server) = test_utils::run_relay_server().await?;
            let upstream = format!(
                "{}:{}",
                real_url.host_str().expect("host"),
                real_url.port().expect("port")
            );
            let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .std_context("bind gated relay")?;
            let url = format!(
                "https://127.0.0.1:{}",
                listener.local_addr().std_context("local addr")?.port()
            )
            .parse()
            .expect("url");
            let gate = Arc::new(AtomicU8::new(gate));
            let accepted = Arc::new(AtomicUsize::new(0));
            let proxy = tokio::spawn({
                let gate = gate.clone();
                let accepted = accepted.clone();
                async move {
                    let mut held = Vec::new();
                    while let Ok((mut down, _)) = listener.accept().await {
                        accepted.fetch_add(1, Ordering::SeqCst);
                        match gate.load(Ordering::SeqCst) {
                            HOLD => held.push(down),
                            DROP => drop(down),
                            _ => {
                                let Ok(mut up) = tokio::net::TcpStream::connect(&upstream).await
                                else {
                                    continue;
                                };
                                tokio::spawn(async move {
                                    tokio::io::copy_bidirectional(&mut down, &mut up).await.ok();
                                });
                            }
                        }
                    }
                }
            });
            Ok(Self {
                url,
                gate,
                accepted,
                _proxy: AbortOnDropHandle::new(proxy),
                _server: server,
            })
        }

        fn set(&self, gate: u8) {
            self.gate.store(gate, std::sync::atomic::Ordering::SeqCst);
        }

        fn accepted(&self) -> usize {
            self.accepted.load(std::sync::atomic::Ordering::SeqCst)
        }

        async fn wait_accepted(&self, count: usize) {
            tokio::time::timeout(Duration::from_secs(5), async {
                while self.accepted() < count {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{} of {count} dials", self.accepted()));
        }
    }

    /// ember: a [`RelayActor`] with a connection actor for each of `relays`, which do not probe entrances.
    fn relay_actor_to(relays: &[&GatedRelay]) -> (RelayActor, mpsc::Receiver<RelayRecvDatagram>) {
        let urls = relays.iter().map(|relay| {
            iroh_relay::RelayConfig::new(relay.url.clone(), None).without_entry_probes()
        });
        let config = test_config(iroh_relay::RelayMap::from_iter(urls), Vec::new());
        let (received, rx) = mpsc::channel(64);
        let mut actor = RelayActor::new(config, received, CancellationToken::new());
        for relay in relays {
            actor
                .active_relay_handle(relay.url.clone())
                .expect("relay allowed");
        }
        (actor, rx)
    }

    /// Whether the relay's actor answers from a live connection.
    async fn wait_connected(actor: &RelayActor, relay: &GatedRelay) {
        let handle = &actor.active_relays[&relay.url];
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (tx, rx) = oneshot::channel();
                handle
                    .inbox_addr
                    .send(ActiveRelayMessage::GetLocalAddr(tx))
                    .await
                    .ok();
                if matches!(rx.await, Ok(Some(_))) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("relay connects");
    }

    /// As `Endpoint::wake` and `Endpoint::reconnect_relays_from_before_wake` ask it. Bounded well below a dial's own
    /// timeout, so that none of them waits for one.
    async fn wake(actor: &mut RelayActor, kind: WakeKind) -> Vec<RelayUrl> {
        if kind != WakeKind::Unanswered {
            actor.config.wakes.note();
        }
        tokio::time::timeout(Duration::from_secs(2), actor.wake_active_relays(kind))
            .await
            .expect("wake answered")
    }

    /// Long enough for a dial that should not be made to reach the local proxy.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    #[test]
    fn dialed_in_wake_counts_wakes() {
        let wakes = WakeCount::default();
        let dialed = DialedInWake::new(wakes.clone());
        assert!(!dialed.since_last_wake(), "neither a connection nor a dial");
        dialed.begun();
        assert!(
            !dialed.since_last_wake(),
            "never woke: not known to be of after a wake"
        );
        wakes.note();
        assert!(!dialed.since_last_wake(), "of before the wake");
        dialed.begun();
        assert!(dialed.since_last_wake());
        dialed.ended();
        assert!(!dialed.since_last_wake(), "failed or lost since");
        dialed.begun();
        wakes.note();
        assert!(!dialed.since_last_wake(), "of the wake before this one");
    }

    /// ember: an unanswered link has the connections of before the wake dialed again, and leaves the one of another
    /// relay dialed since; a wake that asks for all spares neither.
    #[tokio::test]
    #[traced_test]
    async fn unanswered_wake_spares_only_relays_dialed_since() -> Result {
        let died = GatedRelay::start(FORWARD).await?;
        let slow = GatedRelay::start(FORWARD).await?;
        let (mut actor, _rx) = relay_actor_to(&[&died, &slow]);
        wait_connected(&actor, &died).await;
        wait_connected(&actor, &slow).await;
        assert_eq!((died.accepted(), slow.accepted()), (1, 1));

        // The process wakes; one relay is found dead and dialed again, the other's connection stays.
        actor.config.wakes.note();
        actor.active_relays[&died.url]
            .inbox_addr
            .send(ActiveRelayMessage::Reconnect)
            .await
            .std_context("reconnect")?;
        died.wait_accepted(2).await;
        wait_connected(&actor, &died).await;

        assert_eq!(
            wake(&mut actor, WakeKind::Unanswered).await,
            vec![slow.url.clone()]
        );
        slow.wait_accepted(2).await;
        wait_connected(&actor, &slow).await;
        settle().await;
        assert_eq!((died.accepted(), slow.accepted()), (2, 2));

        // Both are of this wake now.
        assert!(wake(&mut actor, WakeKind::Unanswered).await.is_empty());
        settle().await;
        assert_eq!((died.accepted(), slow.accepted()), (2, 2));

        // The network changed, a retry, a long sleep: each is dialed again whenever it was dialed.
        let mut all = vec![died.url.clone(), slow.url.clone()];
        all.sort();
        assert_eq!(wake(&mut actor, WakeKind::Reconnect).await, all);
        died.wait_accepted(3).await;
        slow.wait_accepted(3).await;

        // Also one dialed after that wake was noted and before it reached this actor.
        assert!(
            actor
                .active_relays
                .values()
                .all(|handle| handle.dialed.since_last_wake())
        );
        assert_eq!(actor.wake_active_relays(WakeKind::Reconnect).await, all);
        died.wait_accepted(4).await;
        slow.wait_accepted(4).await;
        Ok(())
    }

    /// ember: without a wake noted there is nothing to tell old from new by: all are dialed again.
    #[tokio::test]
    #[traced_test]
    async fn unanswered_without_wake_reconnects_all() -> Result {
        let relay = GatedRelay::start(FORWARD).await?;
        let (mut actor, _rx) = relay_actor_to(&[&relay]);
        wait_connected(&actor, &relay).await;
        assert_eq!(
            wake(&mut actor, WakeKind::Unanswered).await,
            vec![relay.url.clone()]
        );
        relay.wait_accepted(2).await;
        Ok(())
    }

    /// ember: the relay was found dead and its dial begun before the wake reached this actor. The wake begins the dial
    /// anew (one of before the sleep may be stuck), and from then on it is this wake's: an unanswered link leaves it.
    #[tokio::test]
    #[traced_test]
    async fn unanswered_wake_spares_dial_begun_before_wake_arrived() -> Result {
        let relay = GatedRelay::start(HOLD).await?;
        let (mut actor, _rx) = relay_actor_to(&[&relay]);
        relay.wait_accepted(1).await;

        wake(&mut actor, WakeKind::Check).await;
        relay.wait_accepted(2).await;

        assert!(wake(&mut actor, WakeKind::Unanswered).await.is_empty());
        settle().await;
        assert_eq!(relay.accepted(), 2, "the dial on its way was begun again");

        // A wake that asks for all does begin it again.
        relay.set(FORWARD);
        assert_eq!(
            wake(&mut actor, WakeKind::Reconnect).await,
            vec![relay.url.clone()]
        );
        relay.wait_accepted(3).await;
        wait_connected(&actor, &relay).await;
        Ok(())
    }

    /// ember: a dial begun before a wake only noted (`Endpoint::note_wake`) may be from before the sleep: it is begun
    /// again. One begun after the note is not.
    #[tokio::test]
    #[traced_test]
    async fn noted_wake_tells_dials_apart() -> Result {
        let relay = GatedRelay::start(HOLD).await?;
        let (mut actor, _rx) = relay_actor_to(&[&relay]);
        relay.wait_accepted(1).await;
        actor.config.wakes.note();
        settle().await;
        assert_eq!(relay.accepted(), 1, "a note alone does nothing");

        assert_eq!(
            wake(&mut actor, WakeKind::Unanswered).await,
            vec![relay.url.clone()]
        );
        relay.wait_accepted(2).await;
        assert!(wake(&mut actor, WakeKind::Unanswered).await.is_empty());
        settle().await;
        assert_eq!(relay.accepted(), 2);
        Ok(())
    }

    /// ember: a relay whose dial of this wake failed has no connection to spare: its backoff ends at once.
    #[tokio::test]
    #[traced_test]
    async fn unanswered_wake_ends_backoff() -> Result {
        let relay = GatedRelay::start(DROP).await?;
        let (mut actor, _rx) = relay_actor_to(&[&relay]);
        relay.wait_accepted(1).await;
        wake(&mut actor, WakeKind::Check).await;
        relay.wait_accepted(2).await;
        // Until the backoff is over a second, long enough to be told from a dial made at once.
        relay.wait_accepted(10).await;
        settle().await;
        let failed = relay.accepted();
        relay.set(FORWARD);
        assert_eq!(
            wake(&mut actor, WakeKind::Unanswered).await,
            vec![relay.url.clone()]
        );
        tokio::time::timeout(Duration::from_millis(500), relay.wait_accepted(failed + 1))
            .await
            .std_context("dialed at once")?;
        wait_connected(&actor, &relay).await;
        Ok(())
    }
}
