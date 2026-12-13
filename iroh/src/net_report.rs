//! Checks the network conditions from the current host.
//!
//! NetReport is responsible for finding out the network conditions of the current host, like
//! whether it is connected to the internet via IPv4 and/or IPv6, what the NAT situation is
//! etc and reachability to the configured relays.
// Based on <https://github.com/tailscale/tailscale/blob/main/net/netcheck/netcheck.go>

#![cfg_attr(wasm_browser, allow(unused))]

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Debug,
    net::SocketAddr,
    sync::Arc,
};

use defaults::timeouts::PROBES_TIMEOUT;
use iroh_base::RelayUrl;
#[cfg(not(wasm_browser))]
use iroh_dns::dns::DnsResolver;
#[cfg(not(wasm_browser))]
use iroh_relay::{RelayConfig, quic::QuicClient};
use iroh_relay::{
    RelayMap,
    quic::{QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON},
};
use n0_error::e;
#[cfg(not(wasm_browser))]
use n0_error::stack_error;
#[cfg(not(wasm_browser))]
use n0_future::task;
use n0_future::{
    StreamExt,
    task::AbortOnDropHandle,
    time::{self, Duration, Instant},
};
use n0_watcher::{Watchable, Watcher};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

use self::reportgen::{ProbeFinished, ProbeReport};
#[cfg(not(wasm_browser))]
use self::reportgen::{QadProbeReport, SocketState};
#[cfg_attr(not(feature = "unstable-net-report"), allow(unreachable_pub))]
pub use self::{
    // exported primarily for use in documentation
    defaults::timeouts::TIMEOUT,
    metrics::Metrics,
    probes::Probe,
    report::{RelayLatencies, Report},
};
pub(crate) use self::{
    options::Options,
    reportgen::{IfStateDetails, QuicConfig},
};

mod defaults;
mod metrics;
mod options;
mod probes;
mod report;
mod reportgen;

#[cfg(not(wasm_browser))]
#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
#[non_exhaustive]
enum QadProbeError {
    #[error("Failed to resolve relay address")]
    GetRelayAddr {
        source: self::reportgen::GetRelayAddrError,
    },
    #[error("Missing host in relay URL")]
    MissingHost,
    #[error("QUIC connection failed")]
    Quic { source: iroh_relay::quic::Error },
    #[error("Receiver dropped")]
    ReceiverDropped,
}

/// Configuration for the net report component.
///
/// Controls which probes and checks are performed when generating network reports.
/// All options default to `true`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NetReportConfig {
    /// Run HTTPS latency probes against relay servers.
    ///
    /// HTTPS latency probes perform an empty HTTPS GET request to each configured
    /// relay server and measure latency.
    ///
    /// They are performed in addition to the QUIC address discovery (QAD) probes.
    /// In networks that do not allow QUIC traffic, they are the only way to detect
    /// relay latencies and thus the preferred relay.
    ///
    /// Disabling them is harmless on networks that do allow QUIC traffic, but will
    /// completely prevent finding the home relay on networks that do block QUIC.
    pub https_probes: bool,

    /// Check for captive portals when generating the first report.
    ///
    /// This is done by accessing a well-known URL that is available on each relay
    /// server, `/generate_204`. If a GET request to this URL returns anything else
    /// but a 204 No Content response, we assume we are behind a captive portal.
    ///
    /// When we have detected that we are behind a captive portal, we try to contact
    /// the relay servers more frequently in case the captive portal status changes.
    pub captive_portal_check: bool,
}

impl NetReportConfig {
    /// Creates a minimal configuration that disables all optional probes and checks.
    pub fn minimal() -> Self {
        Self {
            https_probes: false,
            captive_portal_check: false,
        }
    }
}

impl Default for NetReportConfig {
    fn default() -> Self {
        Self {
            https_probes: true,
            captive_portal_check: true,
        }
    }
}

const FULL_REPORT_INTERVAL: Duration = Duration::from_secs(5 * 60);
const ENOUGH_ENDPOINTS: usize = 3;
#[cfg(not(wasm_browser))]
const QAD_FAIL_BACKOFF_INITIAL: Duration = Duration::from_secs(30);
#[cfg(not(wasm_browser))]
const QAD_FAIL_BACKOFF_MAX: Duration = Duration::from_secs(30 * 60);

#[cfg(not(wasm_browser))]
#[derive(Debug, Clone, Copy)]
struct QadBackoff {
    delay: Duration,
    next_at: Instant,
}

#[cfg(not(wasm_browser))]
fn relay_quic_snapshot(relay_map: &RelayMap) -> BTreeMap<RelayUrl, Option<u16>> {
    relay_map
        .relays::<Vec<_>>()
        .into_iter()
        .map(|r| (r.url.clone(), r.quic.as_ref().map(|q| q.port)))
        .collect()
}

/// Client to run net_reports.
#[derive(Debug)]
pub(crate) struct Client {
    #[cfg(not(wasm_browser))]
    socket_state: SocketState,
    metrics: Arc<Metrics>,
    probes: BTreeSet<Probe>,
    relay_map: RelayMap,
    #[cfg(not(wasm_browser))]
    qad_conns: QadConns,
    #[cfg(not(wasm_browser))]
    qad_backoff: BTreeMap<(RelayUrl, bool), QadBackoff>,
    #[cfg(not(wasm_browser))]
    last_relay_quic: BTreeMap<RelayUrl, Option<u16>>,
    #[cfg(not(wasm_browser))]
    tls_config: rustls::ClientConfig,
    /// Whether to check for captive portals.
    captive_portal_check: bool,
    /// A collection of previously generated reports.
    ///
    /// Sometimes it is useful to look at past reports to decide what to do.
    reports: Reports,
}

#[cfg(not(wasm_browser))]
#[derive(Debug, Default)]
struct QadConns {
    v4: Option<(RelayUrl, QadConn)>,
    v6: Option<(RelayUrl, QadConn)>,
}

#[cfg(not(wasm_browser))]
impl QadConns {
    fn clear(&mut self) {
        if let Some((_, conn)) = self.v4.take() {
            conn.conn
                .close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
        }
        if let Some((_, conn)) = self.v6.take() {
            conn.conn
                .close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
        }
    }

    fn current_v4(&self) -> Option<ProbeReport> {
        if let Some((_, ref conn)) = self.v4
            && let Some(mut r) = conn.observer.get()
        {
            // grab latest rtt

            use noq_proto::PathId;
            if let Some(latency) = conn.conn.rtt(PathId::ZERO) {
                r.latency = latency;
            }
            return Some(ProbeReport::QadIpv4(r));
        }
        None
    }

    fn current_v6(&self) -> Option<ProbeReport> {
        if let Some((_, ref conn)) = self.v6
            && let Some(mut r) = conn.observer.get()
        {
            // grab latest rtt

            use noq_proto::PathId;
            if let Some(latency) = conn.conn.rtt(PathId::ZERO) {
                r.latency = latency;
            }
            return Some(ProbeReport::QadIpv6(r));
        }
        None
    }

    fn watch_v4(&self) -> impl n0_future::Stream<Item = Option<QadProbeReport>> + Unpin + use<> {
        let watcher = self.v4.as_ref().map(|(_url, conn)| conn.observer.watch());

        if let Some(watcher) = watcher {
            watcher.stream_updates_only().boxed()
        } else {
            n0_future::stream::empty().boxed()
        }
    }

    fn watch_v6(&self) -> impl n0_future::Stream<Item = Option<QadProbeReport>> + Unpin + use<> {
        let watcher = self.v6.as_ref().map(|(_url, conn)| conn.observer.watch());
        if let Some(watcher) = watcher {
            watcher.stream_updates_only().boxed()
        } else {
            n0_future::stream::empty().boxed()
        }
    }
}

#[cfg(not(wasm_browser))]
#[derive(Debug)]
struct QadConn {
    conn: noq::Connection,
    observer: Watchable<Option<QadProbeReport>>,
    _handle: AbortOnDropHandle<Option<()>>,
}

#[derive(Debug)]
struct Reports {
    /// Do a full relay scan, even if last is `Some`.
    next_full: bool,
    /// Some previous reports.
    prev: BTreeMap<Instant, Report>,
    /// Most recent report.
    last: Option<Report>,
    /// Time of last full (non-incremental) report.
    last_full: Instant,
}

impl Default for Reports {
    fn default() -> Self {
        Self {
            next_full: true,
            prev: Default::default(),
            last: Default::default(),
            last_full: Instant::now(),
        }
    }
}

impl Client {
    /// Creates a new net_report client.
    pub(crate) fn new(
        #[cfg(not(wasm_browser))] dns_resolver: DnsResolver,
        relay_map: RelayMap,
        opts: Options,
        metrics: Arc<Metrics>,
    ) -> Self {
        let probes = opts.as_protocols();

        #[cfg(not(wasm_browser))]
        let quic_client = opts
            .quic_config
            .map(|c| iroh_relay::quic::QuicClient::new(c.ep, c.client_config));

        #[cfg(not(wasm_browser))]
        let socket_state = SocketState {
            quic_client,
            dns_resolver,
        };

        #[cfg(not(wasm_browser))]
        let last_relay_quic = relay_quic_snapshot(&relay_map);

        Client {
            #[cfg(not(wasm_browser))]
            socket_state,
            metrics,
            reports: Reports::default(),
            probes,
            relay_map,
            #[cfg(not(wasm_browser))]
            qad_conns: QadConns::default(),
            #[cfg(not(wasm_browser))]
            qad_backoff: BTreeMap::new(),
            #[cfg(not(wasm_browser))]
            last_relay_quic,
            #[cfg(not(wasm_browser))]
            tls_config: opts.tls_config,
            captive_portal_check: opts.user_config.captive_portal_check,
        }
    }

    /// Generates a [`Report`].
    ///
    /// Look at [`Options`] for the different configuration options.
    pub(crate) async fn get_report(
        &mut self,
        if_state: IfStateDetails,
        is_major: bool,
        shutdown_token: CancellationToken,
    ) -> Report {
        let now = Instant::now();

        let mut do_full = is_major
            || self.reports.next_full
            || now.duration_since(self.reports.last_full) > FULL_REPORT_INTERVAL;

        debug!(%do_full, "net_report starting");

        // If the last report had a captive portal and reported no UDP access,
        // it's possible that we didn't get a useful net_report due to the
        // captive portal blocking us. If so, make this report a full (non-incremental) one.
        if !do_full
            && let Some(ref last) = self.reports.last
            && !last.has_udp()
            && last.captive_portal == Some(true)
        {
            do_full = true;
        }
        if do_full {
            self.reports.last = None; // causes ProbePlan::new below to do a full (initial) plan
            self.reports.next_full = false;
            self.reports.last_full = now;
            self.metrics.reports_full.inc();
        }
        self.metrics.reports.inc();

        let num_relays = self.relay_map.len();
        let enough_relays = std::cmp::min(num_relays, ENOUGH_ENDPOINTS);
        #[cfg(wasm_browser)]
        let if_state = IfStateDetails::default();
        #[cfg(not(wasm_browser))]
        let if_state = IfStateDetails {
            have_v4: if_state.have_v4,
            have_v6: if_state.have_v6,
        };

        let mut report = Report::default();

        // Start the reportgen client to start any needed probes
        let (actor, mut probe_rx) = reportgen::Client::new(
            self.reports.last.clone(),
            self.relay_map.clone(),
            self.probes.clone(),
            self.captive_portal_check,
            if_state.clone(),
            shutdown_token.child_token(),
            #[cfg(not(wasm_browser))]
            self.socket_state.clone(),
            #[cfg(not(wasm_browser))]
            self.tls_config.clone(),
        );

        #[cfg(not(wasm_browser))]
        let reports = self
            .spawn_qad_probes(
                &if_state,
                enough_relays,
                is_major,
                shutdown_token.child_token(),
            )
            .await;

        #[cfg(not(wasm_browser))]
        for r in reports {
            report.update(&r);
        }

        if self.have_enough_reports(&if_state, do_full, num_relays, &report) {
            // check if we already have enough probes immediately after QAD returns
            trace!("have enough probe reports, aborting further probes");
            // shuts down the probes
            drop(actor);
        } else {
            #[cfg(not(wasm_browser))]
            let mut qad_v4_stream = self.qad_conns.watch_v4();
            #[cfg(wasm_browser)]
            let mut qad_v4_stream = n0_future::stream::empty::<Option<()>>();
            #[cfg(not(wasm_browser))]
            let mut qad_v6_stream = self.qad_conns.watch_v6();
            #[cfg(wasm_browser)]
            let mut qad_v6_stream = n0_future::stream::empty::<Option<()>>();

            loop {
                tokio::select! {
                    biased;

                    Some(Some(r)) = qad_v4_stream.next() => {
                        #[cfg(not(wasm_browser))]
                        {
                            trace!(?r, "new report from QAD V4");
                            report.update(&ProbeReport::QadIpv4(r));
                        }
                    }

                    Some(Some(r)) = qad_v6_stream.next() => {
                        #[cfg(not(wasm_browser))]
                        {
                            trace!(?r, "new report from QAD V6");
                            report.update(&ProbeReport::QadIpv6(r));
                        }
                    }

                    maybe_probe = probe_rx.recv() => {
                        let Some(probe_res) = maybe_probe else {
                            break;
                        };
                        match probe_res {
                            ProbeFinished::Regular(probe) => match probe {
                                Ok(probe) => {
                                    report.update(&probe);
                                    if self.have_enough_reports(&if_state, do_full, num_relays, &report) {
                                        trace!("have enough probe reports, aborting further probes");
                                        // shuts down the probes
                                        drop(actor);
                                        break;
                                    }
                                }
                                Err(err) => {
                                    trace!("probe failed: {:?}", err);
                                }
                            },
                            #[cfg(not(wasm_browser))]
                            ProbeFinished::CaptivePortal(portal) => {
                                report.captive_portal = portal;
                            }
                        }
                    }
                }
            }
        }
        self.add_report_history_and_set_preferred_relay(&mut report);
        debug!(
            ?report,
            duration = ?now.elapsed(),
            "net_report generated",
        );

        report
    }

    #[cfg(not(wasm_browser))]
    fn qad_backoff_active(&self, url: &RelayUrl, is_v6: bool, now: Instant) -> bool {
        self.qad_backoff
            .get(&(url.clone(), is_v6))
            .is_some_and(|b| now < b.next_at)
    }

    #[cfg(not(wasm_browser))]
    fn record_qad_success(&mut self, url: &RelayUrl, is_v6: bool) {
        self.qad_backoff.remove(&(url.clone(), is_v6));
    }

    #[cfg(not(wasm_browser))]
    fn record_qad_failure(&mut self, url: RelayUrl, is_v6: bool, now: Instant) {
        let delay = match self.qad_backoff.get(&(url.clone(), is_v6)) {
            Some(prev) => prev.delay.saturating_mul(2).min(QAD_FAIL_BACKOFF_MAX),
            None => QAD_FAIL_BACKOFF_INITIAL,
        };
        trace!(%url, is_v6, ?delay, "backing off QAD probe");
        self.qad_backoff.insert(
            (url, is_v6),
            QadBackoff {
                delay,
                next_at: now + delay,
            },
        );
    }

    #[cfg(not(wasm_browser))]
    async fn spawn_qad_probes(
        &mut self,
        if_state: &IfStateDetails,
        enough_relays: usize,
        is_major: bool,
        shutdown_token: CancellationToken,
    ) -> Vec<ProbeReport> {
        use tracing::{Instrument, info_span};

        let Some(ref quic_client) = self.socket_state.quic_client else {
            return Vec::new();
        };

        let current_relay_quic = relay_quic_snapshot(&self.relay_map);
        let relay_map_changed = current_relay_quic != self.last_relay_quic;
        if relay_map_changed {
            // ember: reset QAD failure backoff when the relay map or QUIC ports change.
            let prev_relay_quic = std::mem::replace(&mut self.last_relay_quic, current_relay_quic);
            self.qad_backoff.clear();
            if let Some((url, _)) = &self.qad_conns.v4
                && self.last_relay_quic.get(url) != prev_relay_quic.get(url)
                && let Some((_, conn)) = self.qad_conns.v4.take()
            {
                conn.conn
                    .close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
            }
            if let Some((url, _)) = &self.qad_conns.v6
                && self.last_relay_quic.get(url) != prev_relay_quic.get(url)
                && let Some((_, conn)) = self.qad_conns.v6.take()
            {
                conn.conn
                    .close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
            }
        }

        if is_major {
            // ember: only tear down live QAD connections and reset backoff on a major network
            // or relay-map change; periodic full reports reuse healthy keep-alive connections.
            self.qad_conns.clear();
            self.qad_backoff.clear();
        }

        if let Some((url, conn)) = &self.qad_conns.v4 {
            // verify conn is still around
            if let Some(reason) = conn.conn.close_reason() {
                trace!(?url, "QAD v4 conn closed: {}", reason);
                self.qad_conns.v4.take();
            }
        }
        if let Some((url, conn)) = &self.qad_conns.v6 {
            // verify conn is still around
            if let Some(reason) = conn.conn.close_reason() {
                trace!(?url, "QAD v6 conn closed: {}", reason);
                self.qad_conns.v6.take();
            }
        }

        let v4_report = self.qad_conns.current_v4();
        let v6_report = self.qad_conns.current_v6();
        let needs_v4_probe = if_state.have_v4 && v4_report.is_none();
        let needs_v6_probe = if_state.have_v6 && v6_report.is_none();

        let mut reports = Vec::new();

        if let Some(report) = v4_report {
            reports.push(report);
        }
        if let Some(report) = v6_report {
            reports.push(report);
        }

        if !needs_v4_probe && !needs_v6_probe {
            return reports;
        }

        trace!("spawning QAD probes");

        // TODO: randomize choice?
        const MAX_RELAYS: usize = 5;

        let now = Instant::now();
        let mut v4_buf = JoinSet::new();
        let cancel_v4 = shutdown_token.child_token();
        let mut v6_buf = JoinSet::new();
        let cancel_v6 = shutdown_token.child_token();

        let relays = self.relay_map.relays::<Vec<_>>();
        // ember: filter out relays without QAD (`quic.is_none()`) and those currently in
        // failure backoff *before* taking `MAX_RELAYS` so non-QAD or unreachable relays cannot
        // starve reachable QAD relays further down the map.
        if needs_v4_probe {
            for relay in relays
                .iter()
                .filter(|r| r.quic.is_some() && !self.qad_backoff_active(&r.url, false, now))
                .take(MAX_RELAYS)
            {
                trace!(?relay.url, "v4 QAD probe starting");
                let relay = relay.clone();
                let dns_resolver = self.socket_state.dns_resolver.clone();
                let quic_client = quic_client.clone();
                let relay_url = relay.url.clone();
                let url_for_res = relay_url.clone();
                let task_token = cancel_v4.child_token();
                let inner_token = cancel_v4.child_token();
                v4_buf.spawn(
                    async move {
                        let res = task_token
                            .run_until_cancelled_owned(time::timeout(
                                PROBES_TIMEOUT,
                                run_probe_v4(relay, quic_client, dns_resolver, inner_token),
                            ))
                            .await;
                        (url_for_res, res)
                    }
                    .instrument(info_span!("QADv4", %relay_url)),
                );
            }
        }
        if needs_v6_probe {
            for relay in relays
                .iter()
                .filter(|r| r.quic.is_some() && !self.qad_backoff_active(&r.url, true, now))
                .take(MAX_RELAYS)
            {
                trace!(?relay.url, "v6 QAD probe starting");
                let relay = relay.clone();
                let dns_resolver = self.socket_state.dns_resolver.clone();
                let quic_client = quic_client.clone();
                let relay_url = relay.url.clone();
                let url_for_res = relay_url.clone();
                let task_token = cancel_v6.child_token();
                let inner_token = cancel_v6.child_token();
                v6_buf.spawn(
                    async move {
                        let res = task_token
                            .run_until_cancelled_owned(time::timeout(
                                PROBES_TIMEOUT,
                                run_probe_v6(relay, quic_client, dns_resolver, inner_token),
                            ))
                            .await;
                        (url_for_res, res)
                    }
                    .instrument(info_span!("QADv6", %relay_url)),
                );
            }
        }

        // We set _pending to true if at least one report was started for each category.
        // If we did not start any report for either category, _pending is set to false right away
        // (it "completed" in the sense that nothing will ever run). If we did start at least one report,
        // _pending is set to true, and will be set to false further down once the first task
        // completed.
        let mut ipv4_pending = !v4_buf.is_empty();
        let mut ipv6_pending = !v6_buf.is_empty();

        while !v4_buf.is_empty() || !v6_buf.is_empty() {
            // We early-abort the tasks once we have at least `enough_relays` reports,
            // and at least one ipv4 and one ipv6 report completed (if they were started, see comment above).

            if reports.len() >= enough_relays && !ipv4_pending && !ipv6_pending {
                debug!("enough probes: {}", reports.len());
                cancel_v4.cancel();
                cancel_v6.cancel();
                break;
            }

            tokio::select! {
                biased;

                _ = shutdown_token.cancelled() => {
                    trace!("qad report cancelled");
                    break;
                }

                val = v4_buf.join_next(), if !v4_buf.is_empty() => {
                    let span = info_span!("QADv4");
                    let _guard = span.enter();
                    ipv4_pending = false;
                    match val {
                        Some(Ok((url, Some(Ok(res))))) => {
                            match res {
                                Ok((r, conn)) => {
                                    debug!(?r, "probe report");
                                    self.record_qad_success(&url, false);
                                    reports.push(ProbeReport::QadIpv4(r));
                                    if self.qad_conns.v4.is_none() {
                                        self.qad_conns.v4.replace((url, conn));
                                    } else {
                                        conn.conn.close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
                                    }
                                }
                                Err(err) => {
                                    debug!(%url, "probe failed: {err:#}");
                                    self.record_qad_failure(url, false, Instant::now());
                                }
                            }
                        }
                        Some(Err(err)) => {
                            if err.is_panic() {
                                panic!("probe panicked: {err:#}");
                            }
                            warn!("probe failed: {err:#}");
                        }
                        Some(Ok((_url, None))) => {
                            debug!("probe canceled");
                        }
                        Some(Ok((url, Some(Err(time::Elapsed { .. }))))) => {
                            debug!(%url, "probe timed out");
                            self.record_qad_failure(url, false, Instant::now());
                        }
                        None => {
                            trace!("report canceled");
                        }
                    }
                }
                val = v6_buf.join_next(), if !v6_buf.is_empty() => {
                    let span = info_span!("QADv6");
                    let _guard = span.enter();
                    ipv6_pending = false;
                    match val {
                        Some(Ok((url, Some(Ok(res))))) => {
                            match res {
                                Ok((r, conn)) => {
                                    debug!(?r, "probe report");
                                    self.record_qad_success(&url, true);
                                    reports.push(ProbeReport::QadIpv6(r));
                                    if self.qad_conns.v6.is_none() {
                                        self.qad_conns.v6.replace((url, conn));
                                    } else {
                                        conn.conn.close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
                                    }
                                }
                                Err(err) => {
                                    debug!(%url, "probe failed: {err:#}");
                                    self.record_qad_failure(url, true, Instant::now());
                                }
                            }
                        }
                        Some(Err(err)) => {
                            if err.is_panic() {
                                panic!("probe panicked: {err:#}");
                            }
                            warn!("probe failed: {err:#}");
                        }
                        Some(Ok((_url, None))) => {
                            debug!("probe canceled");
                        }
                        Some(Ok((url, Some(Err(time::Elapsed { .. }))))) => {
                            debug!(%url, "probe timed out");
                            self.record_qad_failure(url, true, Instant::now());
                        }
                        None => {
                            trace!("report canceled");
                        }
                    }
                }
                else => {
                    break;
                }
            }
        }

        // make sure to cancel all outstanding reports
        v4_buf.abort_all();
        v6_buf.abort_all();

        reports
    }

    /// Check if we have enough information to consider the current report "good enough".
    fn have_enough_reports(
        &self,
        state: &IfStateDetails,
        do_full: bool,
        num_relays: usize,
        report: &Report,
    ) -> bool {
        #[cfg_attr(wasm_browser, allow(unused_mut))]
        let mut num_ipv4 = 0;
        #[cfg_attr(wasm_browser, allow(unused_mut))]
        let mut num_ipv6 = 0;
        let mut num_https = 0;
        for (typ, _, _) in report.relay_latency.iter() {
            match typ {
                #[cfg(not(wasm_browser))]
                Probe::QadIpv4 => {
                    num_ipv4 += 1;
                }
                #[cfg(not(wasm_browser))]
                Probe::QadIpv6 => {
                    num_ipv6 += 1;
                }
                Probe::Https => {
                    num_https += 1;
                }
            }
        }

        if do_full {
            // Full report, require more probes
            match (state.have_v4, state.have_v6) {
                (true, true) => {
                    // Both IPv4 and IPv6 are expected to be available
                    if num_ipv4 >= 2 && num_ipv6 >= 1 || num_ipv6 >= 2 && num_ipv4 >= 1 {
                        return true;
                    }
                }
                (true, false) => {
                    // Just Ipv4 is expected
                    if num_ipv4 >= 2 {
                        return true;
                    }
                }
                (false, true) => {
                    // Just Ipv6 is expected
                    if num_ipv6 >= 2 {
                        return true;
                    }
                }
                (false, false) => {}
            }
            if num_https >= num_relays {
                // If we have at least one https probe per relay, we are happy
                return true;
            }
            false
        } else {
            // Incremental reports, here the requirements are reduced further
            match (state.have_v4, state.have_v6) {
                (true, true) => {
                    // Both IPv4 and IPv6 are expected to be available
                    if num_ipv4 >= 1 && num_ipv6 >= 1 {
                        return true;
                    }
                }
                (true, false) => {
                    // Just Ipv4 is expected
                    if num_ipv4 >= 1 {
                        return true;
                    }
                }
                (false, true) => {
                    // Just Ipv6 is expected
                    if num_ipv6 >= 1 {
                        return true;
                    }
                }
                (false, false) => {}
            }
            if num_https >= num_relays {
                // If we have at least one https probe per relay, we are happy
                return true;
            }
            false
        }
    }

    /// Adds `r` to the set of recent Reports and mutates `r.preferred_relay` to contain the best recent one.
    fn add_report_history_and_set_preferred_relay(&mut self, r: &mut Report) {
        let mut prev_relay = None;
        if let Some(ref last) = self.reports.last {
            prev_relay.clone_from(&last.preferred_relay);

            // If we don't have new information, copy this from the last report
            if r.mapping_varies_by_dest_ipv4.is_none() {
                r.mapping_varies_by_dest_ipv4 = last.mapping_varies_by_dest_ipv4;
            }
            if r.mapping_varies_by_dest_ipv6.is_none() {
                r.mapping_varies_by_dest_ipv6 = last.mapping_varies_by_dest_ipv6;
            }
        }

        let now = Instant::now();
        const MAX_AGE: Duration = Duration::from_secs(5 * 60);

        // relay ID => its best recent latency in last MAX_AGE
        let mut best_recent = RelayLatencies::default();

        // chain the current report as we are still mutating it
        let prevs_iter = self
            .reports
            .prev
            .iter()
            .map(|(a, b)| -> (&Instant, &Report) { (a, b) });

        let mut to_remove = Vec::new();
        for (t, pr) in prevs_iter {
            if now.duration_since(*t) > MAX_AGE {
                to_remove.push(*t);
                continue;
            }
            best_recent.merge(&pr.relay_latency);
        }
        // merge in current run
        best_recent.merge(&r.relay_latency);

        for t in to_remove {
            self.reports.prev.remove(&t);
        }

        // Then, pick which currently-alive relay server from the
        // current report has the best latency over the past MAX_AGE.
        let mut best_any = Duration::default();
        let mut old_relay_cur_latency = Duration::default();
        {
            for (_, url, duration) in r.relay_latency.iter() {
                if Some(url) == prev_relay.as_ref() {
                    old_relay_cur_latency = duration;
                }
                if let Some(best) = best_recent.get(url)
                    && (r.preferred_relay.is_none() || best < best_any)
                {
                    best_any = best;
                    r.preferred_relay.replace(url.clone());
                }
            }

            // If we're changing our preferred relay but the old one's still
            // accessible and the new one's not much better, just stick with
            // where we are.
            if prev_relay.is_some()
                && r.preferred_relay != prev_relay
                && !old_relay_cur_latency.is_zero()
                && best_any > old_relay_cur_latency / 3 * 2
            {
                r.preferred_relay = prev_relay;
            }
        }

        self.reports.prev.insert(now, r.clone());
        self.reports.last = Some(r.clone());
    }
}

#[cfg(not(wasm_browser))]
async fn run_probe_v4(
    relay: Arc<RelayConfig>,
    quic_client: QuicClient,
    dns_resolver: DnsResolver,
    shutdown_token: CancellationToken,
) -> n0_error::Result<(QadProbeReport, QadConn), QadProbeError> {
    use noq_proto::PathId;

    let relay_addr = reportgen::get_relay_addr_ipv4(&dns_resolver, &relay)
        .await
        .map_err(|source| e!(QadProbeError::GetRelayAddr { source }))?;

    trace!(?relay_addr, "resolved relay server address");
    let host = relay
        .url
        .host_str()
        .ok_or_else(|| e!(QadProbeError::MissingHost))?;
    let conn = quic_client
        .create_conn(relay_addr.into(), host)
        .await
        .map_err(|source| e!(QadProbeError::Quic { source }))?;

    let mut watcher = conn.observed_external_addr();

    // wait for an addr
    let addr = watcher
        .next()
        .await
        .ok_or_else(|| e!(QadProbeError::ReceiverDropped))?;
    let report = QadProbeReport {
        relay: relay.url.clone(),
        addr: SocketAddr::new(addr.ip().to_canonical(), addr.port()),
        latency: conn.rtt(PathId::ZERO).unwrap_or_default(),
    };

    // ember: seed the observer with the initial report so stable NAT mappings keep returning
    // `Some` from `QadConns::current_v4()` instead of re-probing every timer tick.
    let observer = Watchable::new(Some(report.clone()));
    let endpoint = relay.url.clone();
    let handle = task::spawn(shutdown_token.run_until_cancelled_owned({
        let conn = conn.clone();
        let observer = observer.clone();
        async move {
            while let Some(val) = watcher.next().await {
                // if we've sent to an ipv4 address, but received an observed address
                // that is ivp6 then the address is an [IPv4-Mapped IPv6 Addresses](https://doc.rust-lang.org/beta/std/net/struct.Ipv6Addr.html#ipv4-mapped-ipv6-addresses)
                let val = SocketAddr::new(val.ip().to_canonical(), val.port());
                let latency = conn.rtt(PathId::ZERO).unwrap_or_default();
                observer
                    .set(Some(QadProbeReport {
                        relay: endpoint.clone(),
                        addr: val,
                        latency,
                    }))
                    .ok();
            }
        }
    }));
    let handle = AbortOnDropHandle::new(handle);

    Ok((
        report,
        QadConn {
            conn,
            observer,
            _handle: handle,
        },
    ))
}

#[cfg(not(wasm_browser))]
async fn run_probe_v6(
    relay: Arc<RelayConfig>,
    quic_client: QuicClient,
    dns_resolver: DnsResolver,
    shutdown_token: CancellationToken,
) -> n0_error::Result<(QadProbeReport, QadConn), QadProbeError> {
    use noq_proto::PathId;

    let relay_addr = reportgen::get_relay_addr_ipv6(&dns_resolver, &relay)
        .await
        .map_err(|source| e!(QadProbeError::GetRelayAddr { source }))?;

    trace!(?relay_addr, "resolved relay server address");
    let host = relay
        .url
        .host_str()
        .ok_or_else(|| e!(QadProbeError::MissingHost))?;
    let conn = quic_client
        .create_conn(relay_addr.into(), host)
        .await
        .map_err(|source| e!(QadProbeError::Quic { source }))?;

    let mut watcher = conn.observed_external_addr();

    // wait for an addr
    let addr = watcher
        .next()
        .await
        .ok_or_else(|| e!(QadProbeError::ReceiverDropped))?;
    let report = QadProbeReport {
        relay: relay.url.clone(),
        addr: SocketAddr::new(addr.ip().to_canonical(), addr.port()),
        latency: conn.rtt(PathId::ZERO).unwrap_or_default(),
    };

    // ember: seed the observer with the initial report so stable NAT mappings keep returning
    // `Some` from `QadConns::current_v6()` instead of re-probing every timer tick.
    let observer = Watchable::new(Some(report.clone()));
    let endpoint = relay.url.clone();
    let handle = task::spawn(shutdown_token.run_until_cancelled_owned({
        let observer = observer.clone();
        let conn = conn.clone();
        async move {
            while let Some(val) = watcher.next().await {
                // if we've sent to an ipv4 address, but received an observed address
                // that is ivp6 then the address is an [IPv4-Mapped IPv6 Addresses](https://doc.rust-lang.org/beta/std/net/struct.Ipv6Addr.html#ipv4-mapped-ipv6-addresses)
                let val = SocketAddr::new(val.ip().to_canonical(), val.port());
                let latency = conn.rtt(PathId::ZERO).unwrap_or_default();
                observer
                    .set(Some(QadProbeReport {
                        relay: endpoint.clone(),
                        addr: val,
                        latency,
                    }))
                    .ok();
            }
        }
    }));
    let handle = AbortOnDropHandle::new(handle);

    Ok((
        report,
        QadConn {
            conn,
            observer,
            _handle: handle,
        },
    ))
}

#[cfg(test)]
mod test_utils {
    //! Creates a relay server against which to perform tests

    use iroh_relay::{RelayConfig, RelayQuicConfig, server};

    pub(crate) async fn relay() -> (server::Server, RelayConfig) {
        let server = server::Server::spawn(server::testing::server_config())
            .await
            .expect("should serve relay");
        let quic = Some(RelayQuicConfig::new(
            server.quic_addr().expect("server should run quic").port(),
        ));
        let endpoint_desc =
            RelayConfig::new(server.https_url().expect("should work as relay"), quic);

        (server, endpoint_desc)
    }

    /// Create a [`crate::RelayMap`] of the given size.
    ///
    /// This function uses [`relay`]. Note that the returned map uses internal order that will
    /// often _not_ match the order of the servers.
    pub(crate) async fn relay_map(relays: usize) -> (Vec<server::Server>, crate::RelayMap) {
        let mut servers = Vec::with_capacity(relays);
        let mut endpoints = Vec::with_capacity(relays);
        for _ in 0..relays {
            let (relay_server, endpoint) = relay().await;
            servers.push(relay_server);
            endpoints.push(endpoint);
        }
        (servers, crate::RelayMap::from_iter(endpoints))
    }
}

#[cfg(all(test, with_crypto_provider))]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use iroh_base::RelayUrl;
    use iroh_dns::dns::DnsResolver;
    use iroh_relay::tls::{CaTlsConfig, default_provider};
    use n0_error::{Result, StdResultExt};
    use n0_tracing_test::traced_test;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::net_report::probes::Probe;

    #[tokio::test(flavor = "multi_thread")]
    #[traced_test]
    async fn test_basic() -> Result<()> {
        let (server, relay) = test_utils::relay().await;
        let client_config = iroh_relay::tls::make_dangerous_client_config();
        let ep = noq::Endpoint::client(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).anyerr()?;
        let quic_addr_disc = QuicConfig {
            ep: ep.clone(),
            client_config,
            ipv4: true,
            ipv6: true,
        };
        let relay_map = RelayMap::from(relay);

        let resolver = DnsResolver::new();
        let tls_config = CaTlsConfig::insecure_skip_verify()
            .client_config(default_provider())
            .expect("infallible");
        let opts = Options::new(tls_config).quic_config(Some(quic_addr_disc.clone()));
        let mut client = Client::new(
            resolver.clone(),
            relay_map.clone(),
            opts.clone(),
            Default::default(),
        );
        let if_state = IfStateDetails::fake();

        // Note that the ProbePlan will change with each iteration.
        for i in 0..5 {
            let cancel = CancellationToken::new();
            println!("--round {i}");
            let r = client
                .get_report(if_state.clone(), false, cancel.child_token())
                .await;

            assert!(r.has_udp(), "want UDP");
            dbg!(&r);
            assert!(
                !r.relay_latency.is_empty(),
                "expected at least 1 key in RelayLatency; got none",
            );
            assert!(
                r.relay_latency.iter().next().is_some(),
                "expected key 1 in RelayLatency; got {:?}",
                r.relay_latency
            );
            assert!(r.global_v4.is_some(), "expected globalV4 set");
            assert!(r.preferred_relay.is_some(),);
            cancel.cancel();
        }

        drop(client);
        ep.wait_idle().await;
        server.shutdown().await?;

        Ok(())
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_add_report_history_set_preferred_relay() -> Result {
        fn relay_url(i: u16) -> RelayUrl {
            format!("http://{i}.com").parse().unwrap()
        }

        // report returns a *Report from (relay host, Duration)+ pairs.
        fn report(a: impl IntoIterator<Item = (&'static str, u64)>) -> Option<Report> {
            let mut report = Report::default();
            for (s, d) in a {
                assert!(s.starts_with('d'), "invalid relay server key");
                let id: u16 = s[1..].parse().unwrap();
                report.relay_latency.update_relay(
                    relay_url(id),
                    Duration::from_secs(d),
                    Probe::QadIpv4,
                );
            }

            Some(report)
        }
        struct Step {
            /// Delay in seconds
            after: u64,
            r: Option<Report>,
        }
        struct Test {
            name: &'static str,
            steps: Vec<Step>,
            /// want PreferredRelay on final step
            want_relay: Option<RelayUrl>,
            // wanted len(c.prev)
            want_prev_len: usize,
        }

        let tests = [
            Test {
                name: "first_reading",
                steps: vec![Step {
                    after: 0,
                    r: report([("d1", 2), ("d2", 3)]),
                }],
                want_prev_len: 1,
                want_relay: Some(relay_url(1)),
            },
            Test {
                name: "with_two",
                steps: vec![
                    Step {
                        after: 0,
                        r: report([("d1", 2), ("d2", 3)]),
                    },
                    Step {
                        after: 1,
                        r: report([("d1", 4), ("d2", 3)]),
                    },
                ],
                want_prev_len: 2,
                want_relay: Some(relay_url(1)), // t0's d1 of 2 is still best
            },
            Test {
                name: "but_now_d1_gone",
                steps: vec![
                    Step {
                        after: 0,
                        r: report([("d1", 2), ("d2", 3)]),
                    },
                    Step {
                        after: 1,
                        r: report([("d1", 4), ("d2", 3)]),
                    },
                    Step {
                        after: 2,
                        r: report([("d2", 3)]),
                    },
                ],
                want_prev_len: 3,
                want_relay: Some(relay_url(2)), // only option
            },
            Test {
                name: "d1_is_back",
                steps: vec![
                    Step {
                        after: 0,
                        r: report([("d1", 2), ("d2", 3)]),
                    },
                    Step {
                        after: 1,
                        r: report([("d1", 4), ("d2", 3)]),
                    },
                    Step {
                        after: 2,
                        r: report([("d2", 3)]),
                    },
                    Step {
                        after: 3,
                        r: report([("d1", 4), ("d2", 3)]),
                    }, // same as 2 seconds ago
                ],
                want_prev_len: 4,
                want_relay: Some(relay_url(1)), // t0's d1 of 2 is still best
            },
            Test {
                name: "things_clean_up",
                steps: vec![
                    Step {
                        after: 0,
                        r: report([("d1", 1), ("d2", 2)]),
                    },
                    Step {
                        after: 1,
                        r: report([("d1", 1), ("d2", 2)]),
                    },
                    Step {
                        after: 2,
                        r: report([("d1", 1), ("d2", 2)]),
                    },
                    Step {
                        after: 3,
                        r: report([("d1", 1), ("d2", 2)]),
                    },
                    Step {
                        after: 10 * 60,
                        r: report([("d3", 3)]),
                    },
                ],
                want_prev_len: 1, // t=[0123]s all gone. (too old, older than 10 min)
                want_relay: Some(relay_url(3)), // only option
            },
            Test {
                name: "preferred_relay_hysteresis_no_switch",
                steps: vec![
                    Step {
                        after: 0,
                        r: report([("d1", 4), ("d2", 5)]),
                    },
                    Step {
                        after: 1,
                        r: report([("d1", 4), ("d2", 3)]),
                    },
                ],
                want_prev_len: 2,
                want_relay: Some(relay_url(1)), // 2 didn't get fast enough
            },
            Test {
                name: "preferred_relay_hysteresis_do_switch",
                steps: vec![
                    Step {
                        after: 0,
                        r: report([("d1", 4), ("d2", 5)]),
                    },
                    Step {
                        after: 1,
                        r: report([("d1", 4), ("d2", 1)]),
                    },
                ],
                want_prev_len: 2,
                want_relay: Some(relay_url(2)), // 2 got fast enough
            },
        ];
        let resolver = DnsResolver::new();
        let tls_config = CaTlsConfig::insecure_skip_verify()
            .client_config(default_provider())
            .expect("infallible");
        for mut tt in tests {
            println!("test: {}", tt.name);
            let relay_map = RelayMap::empty();
            let opts = Options::new(tls_config.clone());
            let mut client = Client::new(resolver.clone(), relay_map, opts, Default::default());
            for s in &mut tt.steps {
                // trigger the timer
                tokio::time::advance(Duration::from_secs(s.after)).await;
                client.add_report_history_and_set_preferred_relay(s.r.as_mut().unwrap());
            }
            let last_report = tt.steps.last().unwrap().r.clone().unwrap();
            let got = client.reports.prev.len();
            let want = tt.want_prev_len;
            assert_eq!(got, want, "prev length");
            let got = &last_report.preferred_relay;
            let want = &tt.want_relay;
            assert_eq!(got, want, "preferred_relay");
        }

        Ok(())
    }

    fn make_qad_client(
        relay_map: RelayMap,
        ep: noq::Endpoint,
    ) -> (Client, Arc<Metrics>) {
        let client_config = iroh_relay::tls::make_dangerous_client_config();
        let quic_addr_disc = QuicConfig {
            ep,
            client_config,
            ipv4: true,
            ipv6: false,
        };
        let tls_config = CaTlsConfig::insecure_skip_verify()
            .client_config(default_provider())
            .expect("infallible");
        let opts = Options::new(tls_config)
            .quic_config(Some(quic_addr_disc))
            .net_report_config(NetReportConfig::minimal());
        let metrics = Arc::new(Metrics::default());
        let client = Client::new(DnsResolver::new(), relay_map, opts, metrics.clone());
        (client, metrics)
    }

    async fn spawn_udp_blackhole() -> Result<(SocketAddr, Arc<std::sync::atomic::AtomicUsize>, AbortOnDropHandle<()>)> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sock = tokio::net::UdpSocket::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0))
            .await
            .anyerr()?;
        let addr = sock.local_addr().anyerr()?;
        let packets = Arc::new(AtomicUsize::new(0));
        let packets_task = packets.clone();
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while sock.recv_from(&mut buf).await.is_ok() {
                packets_task.fetch_add(1, Ordering::Relaxed);
            }
        }));
        Ok((addr, packets, task))
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[traced_test]
    async fn test_qad_reuses_live_conn_across_periodic_and_full_interval() -> Result<()> {
        let (server, relay) = test_utils::relay().await;
        let ep = noq::Endpoint::client(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).anyerr()?;
        let (mut client, metrics) = make_qad_client(RelayMap::from(relay), ep.clone());
        let if_state = IfStateDetails {
            have_v4: true,
            have_v6: false,
        };

        // Initial report establishes the QAD connection.
        let r0 = client
            .get_report(if_state.clone(), false, CancellationToken::new())
            .await;
        assert!(r0.global_v4.is_some(), "expected global_v4 on initial report");
        assert_eq!(server.metrics().server.qad_incoming.get(), 1);
        assert_eq!(metrics.reports_full.get(), 1);

        // Helper: advance paused time in 3s steps (< the 5s gap between the client's 25s
        // keep-alive and the server's 30s default idle timeout) so loopback keep-alive
        // datagrams are always delivered before the server idle timer can fire.
        async fn advance_with_keepalive(total_secs: u64) {
            let mut remaining = total_secs;
            while remaining > 0 {
                let step = remaining.min(3);
                tokio::time::sleep(Duration::from_secs(step)).await;
                std::thread::sleep(Duration::from_millis(1));
                tokio::task::yield_now().await;
                remaining -= step;
            }
        }

        // Periodic reports every 23s reuse the live connection (zero new handshakes).
        for _ in 0..3 {
            advance_with_keepalive(23).await;
            let r = client
                .get_report(if_state.clone(), false, CancellationToken::new())
                .await;
            assert!(r.global_v4.is_some());
            assert_eq!(
                server.metrics().server.qad_incoming.get(),
                1,
                "periodic report must reuse live QAD conn"
            );
        }

        // Advance past FULL_REPORT_INTERVAL (5 min) in keep-alive-friendly steps so the
        // existing connection stays healthy while `do_full` triggers on the next report.
        advance_with_keepalive(FULL_REPORT_INTERVAL.as_secs() + 10).await;
        let r_full = client
            .get_report(if_state, false, CancellationToken::new())
            .await;
        assert!(r_full.global_v4.is_some());
        assert!(
            metrics.reports_full.get() >= 2,
            "expected periodic FULL_REPORT_INTERVAL to trigger a full report"
        );
        assert_eq!(
            server.metrics().server.qad_incoming.get(),
            1,
            "non-major full report must preserve healthy QAD conn"
        );

        drop(client);
        ep.wait_idle().await;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[traced_test]
    async fn test_qad_is_major_clears_conn_and_resets_backoff() -> Result<()> {
        use std::sync::atomic::Ordering;

        let (server, relay) = test_utils::relay().await;
        let (blackhole_addr, blackhole_pkts, _blackhole_task) = spawn_udp_blackhole().await?;
        let blackhole_url: RelayUrl = "https://127.0.0.1:1".parse().unwrap();
        let blackhole_cfg = RelayConfig::new(
            blackhole_url.clone(),
            Some(iroh_relay::RelayQuicConfig::new(blackhole_addr.port())),
        );

        let ep = noq::Endpoint::client(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).anyerr()?;
        let relay_map = RelayMap::from_iter([blackhole_cfg, relay]);
        let (mut client, _) = make_qad_client(relay_map, ep.clone());
        let if_state = IfStateDetails {
            have_v4: true,
            have_v6: false,
        };

        // Initial report: real server connects, blackhole times out and enters backoff.
        let r0 = client
            .get_report(if_state.clone(), false, CancellationToken::new())
            .await;
        assert!(r0.global_v4.is_some());
        assert_eq!(server.metrics().server.qad_incoming.get(), 1);
        assert!(
            client.qad_backoff.contains_key(&(blackhole_url.clone(), false)),
            "blackhole should enter backoff after timeout"
        );
        let pkts_after_first = blackhole_pkts.load(Ordering::Relaxed);
        assert!(pkts_after_first > 0);

        // `is_major = true` tears down the existing QAD conn, clears backoff, and probes both again.
        let r1 = client
            .get_report(if_state, true, CancellationToken::new())
            .await;
        assert!(r1.global_v4.is_some());
        assert_eq!(
            server.metrics().server.qad_incoming.get(),
            2,
            "is_major=true must clear and re-establish QAD conn"
        );
        assert!(
            blackhole_pkts.load(Ordering::Relaxed) > pkts_after_first,
            "is_major=true must clear backoff and re-probe the blackhole relay"
        );

        drop(client);
        ep.wait_idle().await;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[traced_test]
    async fn test_qad_backoff_unresponsive_and_promotes_sixth_relay() -> Result<()> {
        use std::sync::atomic::Ordering;

        // Part 1: single unresponsive UDP blackhole verifies 30s -> 60s -> ... -> 30min backoff
        // and 0 packets sent during the 23s periodic timer window.
        let (bh_addr, bh_pkts, _bh_task) = spawn_udp_blackhole().await?;
        let bh_url: RelayUrl = "https://127.0.0.1:1".parse().unwrap();
        let bh_cfg = RelayConfig::new(
            bh_url.clone(),
            Some(iroh_relay::RelayQuicConfig::new(bh_addr.port())),
        );
        let ep1 = noq::Endpoint::client(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).anyerr()?;
        let (mut client1, _) = make_qad_client(RelayMap::from(bh_cfg), ep1.clone());
        let if_state = IfStateDetails {
            have_v4: true,
            have_v6: false,
        };

        let r0 = client1
            .get_report(if_state.clone(), false, CancellationToken::new())
            .await;
        assert!(r0.global_v4.is_none());
        // Drain any in-flight packet from the timed-out attempt's teardown.
        tokio::time::sleep(Duration::from_secs(1)).await;
        std::thread::sleep(Duration::from_millis(2));
        tokio::task::yield_now().await;
        let pkts_after_round0 = bh_pkts.load(Ordering::Relaxed);
        assert!(pkts_after_round0 > 0, "expected initial probe packets");
        assert_eq!(
            client1.qad_backoff.get(&(bh_url.clone(), false)).unwrap().delay,
            Duration::from_secs(30)
        );

        // 23s later (still inside 30s backoff): 0 probe packets must be sent.
        tokio::time::sleep(Duration::from_secs(22)).await;
        let pkts_before_backoff_report = bh_pkts.load(Ordering::Relaxed);
        assert_eq!(pkts_before_backoff_report, pkts_after_round0);
        let _ = client1
            .get_report(if_state.clone(), false, CancellationToken::new())
            .await;
        std::thread::sleep(Duration::from_millis(2));
        tokio::task::yield_now().await;
        assert_eq!(
            bh_pkts.load(Ordering::Relaxed),
            pkts_before_backoff_report,
            "must send 0 QAD probes while relay is in backoff"
        );

        // Advance past 30s -> retries and doubles backoff to 60s, then 120s .. capped at 30 min.
        let expected_delays = [60, 120, 240, 480, 960, 1800, 1800];
        let mut prev_delay = 30u64;
        let mut prev_pkts = pkts_after_round0;
        for want_delay in expected_delays {
            // Advance past the remaining backoff window (first step already slept 23s).
            let step = if prev_delay == 30 { 8 } else { prev_delay + 1 };
            tokio::time::sleep(Duration::from_secs(step)).await;
            let _ = client1
                .get_report(if_state.clone(), false, CancellationToken::new())
                .await;
            let now_pkts = bh_pkts.load(Ordering::Relaxed);
            assert!(
                now_pkts > prev_pkts,
                "expected retry after {prev_delay}s backoff expired"
            );
            assert_eq!(
                client1.qad_backoff.get(&(bh_url.clone(), false)).unwrap().delay,
                Duration::from_secs(want_delay)
            );
            prev_delay = want_delay;
            prev_pkts = now_pkts;
        }
        drop(client1);
        ep1.wait_idle().await;

        // Part 2: 5 blackholes sorted ahead of a 6th healthy QAD relay. Once the first 5 enter
        // backoff, the 6th relay is promoted into the MAX_RELAYS=5 window and succeeds.
        let mut configs = Vec::new();
        let mut _bh_tasks = Vec::new();
        for i in 1..=5u16 {
            let (addr, _pkts, task) = spawn_udp_blackhole().await?;
            let url: RelayUrl = format!("https://127.0.0.1:{i}").parse().unwrap();
            configs.push(RelayConfig::new(
                url,
                Some(iroh_relay::RelayQuicConfig::new(addr.port())),
            ));
            _bh_tasks.push(task);
        }
        let (server, _relay_cfg) = test_utils::relay().await;
        let sixth_url: RelayUrl = "https://127.0.0.1:65535".parse().unwrap();
        configs.push(RelayConfig::new(
            sixth_url.clone(),
            Some(iroh_relay::RelayQuicConfig::new(
                server.quic_addr().unwrap().port(),
            )),
        ));

        let ep2 = noq::Endpoint::client(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).anyerr()?;
        let (mut client2, _) = make_qad_client(RelayMap::from_iter(configs), ep2.clone());

        // Round 1 probes only the first 5 (blackholes); all 5 time out and enter 30s backoff.
        let r1 = client2
            .get_report(if_state.clone(), false, CancellationToken::new())
            .await;
        assert!(r1.global_v4.is_none());
        assert_eq!(server.metrics().server.qad_incoming.get(), 0);

        // Round 2 (23s later): first 5 are skipped, 6th healthy relay is selected and succeeds!
        tokio::time::sleep(Duration::from_secs(23)).await;
        let r2 = client2
            .get_report(if_state, false, CancellationToken::new())
            .await;
        assert!(
            r2.global_v4.is_some(),
            "6th healthy relay should be promoted once first 5 are backed off"
        );
        assert_eq!(server.metrics().server.qad_incoming.get(), 1);

        drop(client2);
        ep2.wait_idle().await;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[traced_test]
    async fn test_qad_skips_relays_without_quic_config() -> Result<()> {
        let mut configs = Vec::new();
        for i in 1..=5u16 {
            let url: RelayUrl = format!("https://127.0.0.1:{i}").parse().unwrap();
            configs.push(RelayConfig::new(url, None));
        }
        let (server, _relay_cfg) = test_utils::relay().await;
        let sixth_url: RelayUrl = "https://127.0.0.1:65535".parse().unwrap();
        configs.push(RelayConfig::new(
            sixth_url,
            Some(iroh_relay::RelayQuicConfig::new(
                server.quic_addr().unwrap().port(),
            )),
        ));

        let ep = noq::Endpoint::client(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).anyerr()?;
        let (mut client, _) = make_qad_client(RelayMap::from_iter(configs), ep.clone());
        let if_state = IfStateDetails {
            have_v4: true,
            have_v6: false,
        };

        // The 5 `quic: None` relays are skipped before `.take(MAX_RELAYS)` with no backoff,
        // so the 6th relay succeeds on the very first report.
        let r = client
            .get_report(if_state, false, CancellationToken::new())
            .await;
        assert!(r.global_v4.is_some());
        assert_eq!(server.metrics().server.qad_incoming.get(), 1);
        assert!(
            client.qad_backoff.is_empty(),
            "relays with quic: None must not record failure backoff"
        );

        drop(client);
        ep.wait_idle().await;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[traced_test]
    async fn test_qad_cancelled_by_enough_relays_does_not_backoff() -> Result<()> {
        let mut servers = Vec::new();
        let mut configs = Vec::new();
        for i in 1..=3u16 {
            let (server, _cfg) = test_utils::relay().await;
            let url: RelayUrl = format!("https://127.0.0.1:{i}").parse().unwrap();
            configs.push(RelayConfig::new(
                url,
                Some(iroh_relay::RelayQuicConfig::new(
                    server.quic_addr().unwrap().port(),
                )),
            ));
            servers.push(server);
        }
        let (bh_addr, _bh_pkts, _bh_task) = spawn_udp_blackhole().await?;
        let bh_url: RelayUrl = "https://127.0.0.1:65535".parse().unwrap();
        configs.push(RelayConfig::new(
            bh_url.clone(),
            Some(iroh_relay::RelayQuicConfig::new(bh_addr.port())),
        ));

        let ep = noq::Endpoint::client(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).anyerr()?;
        let (mut client, _) = make_qad_client(RelayMap::from_iter(configs), ep.clone());
        let if_state = IfStateDetails {
            have_v4: true,
            have_v6: false,
        };

        // 3 fast QAD servers reach `enough_relays = 3` and cancel the 4th (blackhole) early.
        let r = client
            .get_report(if_state, false, CancellationToken::new())
            .await;
        assert!(r.global_v4.is_some());
        assert!(
            !client.qad_backoff.contains_key(&(bh_url, false)),
            "probe cancelled early by enough_relays must not trigger failure backoff"
        );

        drop(client);
        ep.wait_idle().await;
        for server in servers {
            server.shutdown().await?;
        }
        Ok(())
    }
}
