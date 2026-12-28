# still.fail's iroh

The `stillfail` branch is iroh as still.fail ([AFK-surf/still.fail](https://github.com/AFK-surf/still.fail)) builds it:
upstream's release (`v1.0.3` now) and one commit for each change of ours on top, each marked `ember:` in the source.
still.fail takes the `iroh` crate from here by commit (`[patch.crates-io]` in its `client/Cargo.toml` and
`station/native/mesh/Cargo.toml`).

- A change: a commit here, its tests green (`.github/workflows/stillfail.yml`), then still.fail's pin moved to it.
- A new upstream release: this branch rebased onto its tag.
- A change upstream takes in a release: its commit dropped at the rebase.

macOS guests identified by Apple's `VirtualMac` hardware model bound the relay TCP carrier's unsent data to one
segment. In a bridged guest, all 35 captured multi-segment offloaded sends were lost, while 223 normal segments
arrived; disabling system TSO confirmed the dependency. The client workaround changes only its own socket:
`TCP_NOTSENT_LOWAT=1`, current MSS minus one byte per write, and a real writability check before each send. The
one-byte reserve includes the unsent byte macOS permits at the low-water mark. The flight window is
not restricted. TLS and HTTP proxies use this carrier too; a local proxy's loopback hop uses ordinary Tokio I/O.

This does not diagnose every virtual Mac as broken. It is a conservative compatibility path for this virtual hardware
class, with extra per-segment syscall cost. Physical Macs and other platforms keep ordinary batching and vectored I/O.
Removing the guest guard made a healthy Mac's 384 MiB loopback transfer take 393–407 ms instead of 264–282 ms, so
it is deliberately not a general macOS default. No system settings are written, no administrator privilege is used,
and no hardware identity is sent anywhere. The guest workaround should be reconsidered when the underlying
virtual-network offload defect can be reliably distinguished from a working path.

`Builder::relay_allowlist` optionally fixes the relay URLs an endpoint may use for its lifetime. The default is
unrestricted, as before; an empty allowlist leaves IP and custom transports available. A relay learned from a
peer, address lookup or cached path cannot expand this ceiling, nor can `insert_relay` or forwarding-entrance
updates. The send boundary and relay-actor connection boundary enforce it; home selection and net-report use
filtered maps detached from caller mutations. Per-remote disabled sets can further restrict the ceiling.
Changing the ceiling requires a new endpoint, so a policy-scoped underlay cannot silently widen after binding.

Selectors may request `PathSelection::close` only for explicitly withdrawn custom paths.
Retirement waits until every connection using that remote address has a different selected,
open path with a same-path RTT, then closes and forgets the withdrawn address to prevent
automatic reopening. This is not RTT tuning: IP/relay paths and merely slower alternatives
are unaffected, and noq retains its last-open-path guard.

Custom selectors can compare `PathSelectionData::connection()` weak identities together
with noq's path generation, same-path RTT epoch and actual ACK sample sequence. Snapshot
reads and initial PATH_RESPONSE estimates are not sustained quality evidence.

Alternate relay-entrance probes (`ActiveRelayActor::start_entry_probes`) back off exponentially from 30 s up to
30 min (`30 -> 60 -> ... -> 960 -> 1800` s, each stable delay above 30 s shortened by up to 10% of random jitter)
whenever a round finds no candidate. A round right after start, `update_entries`, a connection failure or a major
network-change connection check (`ActiveRelayMessage::CheckConnection`) — a new network generation — dials every
entrance and resets the interval to 30 s; samples of a round begun before that are dropped. Later rounds take the current
entrance's round trip from one ping of the live connection (`ActiveRelayMessage::MeasureCurrent`) and dial only the
others (one alternate: 2 authenticated probe connections per round become 1), dialing the current one too when the live
connection gives no sample within 5 s. A round finding a candidate asks for one more 30 s later that measures only the
current entrance and the candidate, both on fresh probe connections (a live ping queues behind the connection's own
traffic, so only a probe is compared with a probe before switching), without resetting the backoff; switching resets it. While the current entrance
answers within 10 ms no alternate can win, so a round dials an alternate only once its last sample is 30 min old; a
round replaces only the samples of the entrances it measured. Probes keep ephemeral identities, require an alternate
entrance to be strictly more than 20% faster and at least 10 ms faster (`ENTRY_MIN_GAIN`) — switching immediately on
the first comparison after startup or `update_entries` and requiring two consecutive rounds thereafter — and stay
within the configured `[url, ...entries]` ceiling. A failed connection dials at once an entrance not yet tried in that
fault cycle (the failures since it was last established): the measured ones fastest first, then the configured ones in
order after the current one, so an endpoint without any sample still leaves an unreachable canonical URL for an
explicit entrance; once every one was tried the reconnect backoff applies. A fault cycle asks for one probe round, not
one per failed dial. `RelayConfig::without_entry_probes` turns the periodic probes off for a relay (keepers and probes
of still.fail's mesh) while keeping that failover.

`Builder::backup_path_timing(keep_alive_interval, max_idle_timeout)` (off by default) gives each `Backup` path a slower
keep-alive and idle timeout while its connection has another, `Available` path open; a path selected again gets its
previous timing back and one PING at once. Entering `Backup` only records `pending_slow` with the path's
`udp_rx.datagrams` and never touches the idle timer immediately (noq's `set_max_idle_timeout` re-arms the path's idle
timer from now, which would extend a blackholed path demoted before its idle timeout); on selection passes, a pending
`Backup` path is slowed only once another `Available` path exists and `udp_rx.datagrams` strictly increases, proving
the path is alive. Relay paths of an endpoint on one relay keep their own 30 s idle timeout and are not slowed.
`max_idle_timeout` is raised to at least twice `keep_alive_interval`.

Per-remote disabled relay addresses (`Endpoint::set_disabled_relays`, `ConnectOptions::with_disabled_relays`) are
shelved inside `RemotePathState` instead of erased: while disabled, no further datagrams are handed to relay transports
and active or opening paths through disabled relays are closed; when `set_disabled_relays` allows a shelved relay again,
its address returns to `paths`, its per-relay `relay_lost` counter is cleared (within `RELAY_CONN_LOST_MAX`), and
existing client connections immediately reopen paths through it without redialing or address lookup. Likewise,
`Endpoint::remove_relay` and `Endpoint::insert_relay` serialize map, tombstone, transport, and remote-actor updates
through the socket actor: `remove_relay` closes established paths at once without falling back to another transport,
canceling unestablished opening paths accounts toward `RELAY_CONN_LOST_MAX`, and `insert_relay` reopens client paths
once that inserted relay connects while leaving ordinary home-relay reconnects unchanged. `Builder::relay_allowlist`
remains an immutable ceiling, and per-remote `disabled_relays` continues to override `insert_relay`.

On `Builder::home_on_every_relay` endpoints, `RelayActor::active_relay_handle_for_endpoint` never substitutes another
open relay via `endpoints_present` when addressing a relay URL that has no active connection yet: `relay[0]` dials that
URL itself (opening a genuine path when the peer is on that relay, such as a workspace relay or emergency public relay,
and opening no misnamed path when the peer is absent), while single-home endpoints keep upstream's `endpoints_present`
shortcut. Non-home `ActiveRelayActor`s extend their 60 s `RELAY_INACTIVE_CLEANUP_TIME` deadline only when outgoing
datagrams are actually queued and honor that idle deadline across both pending handshakes and reconnect backoffs, so an
unreachable or idle extra relay is reclaimed instead of retrying until endpoint shutdown.

Selectors may also call `PathSelection::ping` to request one single-path QUIC `PING` (`noq::Path::ping`) on a
specific open path incarnation after `select_path` applies the selection. `iroh` forwards each distinct request
at most once per pass without adding probe timers, budgets, or transport restrictions of its own, and ignores
closed connections, closed paths, generation mismatches, and disabled relays without error.

`Endpoint::wake(&self, reconnect_relays: bool)` recovers an endpoint after process suspension or an OS foreground
transition even when local network interfaces appear unchanged (where `Endpoint::network_change` is swallowed by
`netwatch`'s 250 ms debounce and interface-diff check, leaving half-open relay TCP sockets stalled until the 15 s
`PING_INTERVAL` + up to 5 s `PING_TIMEOUT`). It wakes every relay transport (including all single-relay transports under `home_on_every_relay`), refreshes
netmon, and notifies QUIC paths (`notify_quic_network_change(reconnect_relays)`). When `reconnect_relays` is
`true`, it also rebinds IP sockets, resets DNS, runs a major STUN refresh, and drops active relay sockets into
dialing before QUIC path pings are sent (buffering those probes for the fresh relay socket and avoiding
`SameEndpointIdConnected` races). When `false`, existing UDP sockets/ports stay intact (preserving healthy LAN
and hole-punched direct paths without extra DNS/STUN churn; if OS interfaces actually changed, netmon triggers
full `handle_network_change`), and connected relay sockets (including WebSocket relays on `wasm_browser`) run a
bounded RTT health check
(`250 ms`–`1500 ms`, `1 s` if unmeasured) so healthy links are preserved without disruption while dead links fail
fast. Periodic and network-change checks reuse a pending wake ping without replacing its nonce or deadline.
Across both modes, `wake` breaks actors out of `sleep_backoff` (up to 16 s), cancels stalled `run_dialing`
handshakes (up to 10 s), interrupts blocked `run_sending` writes (up to 15 s) via an out-of-band watch signal, and
pings already-open QUIC paths over any wake-recovering home relay once it finishes reconnecting (without altering
`relay_lost` or reopening closed paths).

A relay back after a wake (`Endpoint::wake`) has every connection still in its handshake send what it has unanswered at
once (`HandshakeOnly` in `socket.rs`, `NetworkChangeHint::handshake_only` in noq-proto). Its Initial was lost in the dead
relay connection, and it belongs to no remote yet that `ping_relay_paths` could reach, so it waited for its backed-off
PTO: up to 2 s more. It is not `notify_quic_network_change`, which closes, reopens or migrates the paths of every
connection. A resend is what one PTO sends, two probes; relays back in one status update cause one, and each relay causes
at most one for a wake.

`Endpoint::reconnect_relays_from_before_wake` is `wake(true)` for an old connection that did not answer after a wake: it
leaves alone each relay whose connection, or dial on its way, was begun since the last wake, as it cannot have died in
the sleep. That is counted in wakes (`WakeCount`, noted by `Endpoint::wake` and `Endpoint::note_wake`; `DialedInWake` for
each relay), not in time, which stands still or jumps over a sleep. A dial that was under way as `wake` arrives is begun
again by it, and is of that wake from then on. A connection completed between the process running again and the caller's
`wake` or `note_wake` counts as of before the wake and is dialed again. `wake(true)` (the network changed, a retry, a long
sleep) spares none.
