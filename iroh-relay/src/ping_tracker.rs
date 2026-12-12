use n0_future::time::{self, Duration, Instant};
use tracing::debug;

/// Maximum time for a ping response in the relay protocol.
const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// Minimum timeout for an RTT-based health check ping.
const MIN_HEALTH_CHECK_TIMEOUT: Duration = Duration::from_millis(500);

/// Tracks pings on a single relay connection.
///
/// Only the last ping is tracked. Starting a new ping replaces the previous one.
#[derive(Debug)]
pub struct PingTracker {
    inner: Option<PingInner>,
    max_timeout: Duration,
    /// Last measured round-trip time to the relay server.
    last_rtt: Option<Duration>,
}

#[derive(Debug)]
struct PingInner {
    data: [u8; 8],
    deadline: Instant,
    sent_at: Instant,
    bounded: bool,
}

impl Default for PingTracker {
    fn default() -> Self {
        Self::new(PING_TIMEOUT)
    }
}

impl PingTracker {
    /// Creates a new ping tracker with the given maximum ping timeout.
    pub fn new(max_timeout: Duration) -> Self {
        Self {
            inner: None,
            max_timeout,
            last_rtt: None,
        }
    }

    /// Returns the maximum ping timeout.
    pub fn max_timeout(&self) -> Duration {
        self.max_timeout
    }

    /// Starts a new ping with an RTT-based timeout.
    pub fn new_ping(&mut self) -> [u8; 8] {
        let timeout = self.ping_timeout();
        self.new_ping_with_timeout(timeout)
    }

    /// ember: starts a regular ping unless a bounded ping is still pending.
    ///
    /// Even an expired ping stays pending until its timeout is polled or its pong arrives.
    pub fn new_ping_unless_bounded(&mut self) -> Option<[u8; 8]> {
        if self.inner.as_ref().is_some_and(|ping| ping.bounded) {
            return None;
        }
        Some(self.new_ping())
    }

    /// ember: starts a new ping with an RTT-based timeout bounded to `[min_timeout, max_timeout]`,
    /// falling back to `unmeasured_timeout` when no RTT has been observed yet.
    pub fn new_ping_bounded(
        &mut self,
        min_timeout: Duration,
        max_timeout: Duration,
        unmeasured_timeout: Duration,
    ) -> [u8; 8] {
        let timeout = self.bounded_timeout(min_timeout, max_timeout, unmeasured_timeout);
        self.start_ping(timeout, true)
    }

    /// Starts a new ping with a custom timeout.
    pub fn new_ping_with_timeout(&mut self, timeout: Duration) -> [u8; 8] {
        self.start_ping(timeout, false)
    }

    fn start_ping(&mut self, timeout: Duration, bounded: bool) -> [u8; 8] {
        let ping_data = rand::random();
        let now = Instant::now();
        debug!(data = ?ping_data, "Sending ping to relay server.");
        self.inner = Some(PingInner {
            data: ping_data,
            deadline: now + timeout,
            sent_at: now,
            bounded,
        });
        ping_data
    }

    /// Updates the ping tracker with a received pong.
    ///
    /// Only the pong of the most recent ping will do anything.  There is no harm feeding
    /// any pong however.
    pub fn pong_received(&mut self, data: [u8; 8]) {
        if let Some(inner) = &self.inner
            && inner.data == data
        {
            let rtt = inner.sent_at.elapsed();
            debug!(?data, ?rtt, "Pong received from relay server");
            self.last_rtt = Some(rtt);
            self.inner = None;
        }
    }

    /// Returns the timeout for the next ping.
    ///
    /// Uses 3x the last measured RTT (to account for jitter), falling back to
    /// the default timeout if no RTT has been measured yet.
    pub fn ping_timeout(&self) -> Duration {
        self.last_rtt
            .map(|rtt| (rtt * 3).clamp(MIN_HEALTH_CHECK_TIMEOUT, self.max_timeout))
            .unwrap_or(self.max_timeout)
    }

    /// ember: computes a bounded RTT-based timeout in `[min_timeout, max_timeout]`, falling back to
    /// `unmeasured_timeout` (also capped to `max_timeout`) when no RTT has been measured yet.
    pub fn bounded_timeout(
        &self,
        min_timeout: Duration,
        max_timeout: Duration,
        unmeasured_timeout: Duration,
    ) -> Duration {
        let cap = self.max_timeout.min(max_timeout);
        let floor = min_timeout.min(cap);
        self.last_rtt
            .map(|rtt| rtt.saturating_mul(3).clamp(floor, cap))
            .unwrap_or_else(|| unmeasured_timeout.clamp(floor, cap))
    }

    /// Cancel-safe waiting for a ping timeout.
    ///
    /// Unless the most recent sent ping times out, this will never return.
    pub async fn timeout(&mut self) {
        match self.inner {
            Some(PingInner { deadline, data, .. }) => {
                time::sleep_until(deadline).await;
                debug!(?data, "Ping timeout.");
                self.inner = None;
            }
            None => std::future::pending().await,
        }
    }
}

#[cfg(all(test, not(wasm_browser)))]
mod tests {
    use super::*;

    #[test]
    fn bounded_timeout_uses_unmeasured_and_clamps_rtt() {
        let mut tracker = PingTracker::default();
        let min = Duration::from_millis(250);
        let max = Duration::from_millis(1500);
        let unmeasured = Duration::from_secs(1);

        assert_eq!(tracker.ping_timeout(), PING_TIMEOUT);
        assert_eq!(tracker.bounded_timeout(min, max, unmeasured), unmeasured);

        // Low RTT clamps to floor.
        tracker.last_rtt = Some(Duration::from_millis(10));
        assert_eq!(tracker.bounded_timeout(min, max, unmeasured), min);

        // Mid RTT uses 3x RTT.
        tracker.last_rtt = Some(Duration::from_millis(200));
        assert_eq!(
            tracker.bounded_timeout(min, max, unmeasured),
            Duration::from_millis(600)
        );

        // High RTT clamps to ceiling rather than 5s PING_TIMEOUT.
        tracker.last_rtt = Some(Duration::from_secs(2));
        assert_eq!(tracker.ping_timeout(), PING_TIMEOUT);
        assert_eq!(tracker.bounded_timeout(min, max, unmeasured), max);
    }
}
