//! ember: wake after process suspension / foreground transition on unchanged local interfaces.
//!
//! Uses real local `iroh-relay` servers behind a silent half-open TCP blackhole proxy to compare
//! existing `Endpoint::network_change()` (swallowed by `netwatch` when local interfaces are
//! unchanged) against `Endpoint::wake(reconnect_relays)`.
#![cfg(not(wasm_browser))]

use std::{
    ops::Range,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use iroh::{
    Endpoint, RelayMap, RelayMode, RelayUrl, SecretKey, Watcher,
    endpoint::presets,
    test_utils::run_relay_server_with,
    tls::CaTlsConfig,
};
use n0_error::{Result, StdResultExt};
use n0_future::time;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Notify,
};

const TEST_ALPN: &[u8] = b"n0/iroh/wake-test";

/// Local TCP proxy in front of a real `iroh-relay` that can turn selected existing TCP
/// connections into silent half-open blackholes (no FIN, no RST, writes accepted and
/// discarded, reads silent) while new TCP connections continue forwarding normally.
struct BlackholeRelay {
    url: RelayUrl,
    accepted: Arc<AtomicU64>,
    blackholed_ranges: Arc<Mutex<Vec<Range<u64>>>>,
    notify: Arc<Notify>,
}

impl BlackholeRelay {
    async fn start(upstream_url: &RelayUrl) -> Result<Self> {
        let upstream = format!(
            "{}:{}",
            upstream_url.host_str().expect("host"),
            upstream_url.port().expect("port")
        );
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .anyerr()?;
        let port = listener.local_addr().anyerr()?.port();
        let accepted = Arc::new(AtomicU64::new(0));
        let blackholed_ranges: Arc<Mutex<Vec<Range<u64>>>> = Arc::new(Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());

        let accepted_bg = accepted.clone();
        let ranges_bg = blackholed_ranges.clone();
        let notify_bg = notify.clone();

        tokio::spawn(async move {
            while let Ok((down, _)) = listener.accept().await {
                let conn_id = accepted_bg.fetch_add(1, Ordering::SeqCst);
                let _ = down.set_nodelay(true);
                let Ok(up) = tokio::net::TcpStream::connect(&upstream).await else {
                    continue;
                };
                let _ = up.set_nodelay(true);
                let (dr, dw) = down.into_split();
                let (ur, uw) = up.into_split();

                for (mut reader, mut writer) in [
                    (
                        Box::new(dr) as Box<dyn tokio::io::AsyncRead + Unpin + Send>,
                        Box::new(uw) as Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
                    ),
                    (Box::new(ur), Box::new(dw)),
                ] {
                    let ranges = ranges_bg.clone();
                    let notify = notify_bg.clone();
                    tokio::spawn(async move {
                        let is_blackholed = || {
                            ranges
                                .lock()
                                .expect("poisoned")
                                .iter()
                                .any(|r| r.contains(&conn_id))
                        };
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            let notified = notify.notified();
                            tokio::pin!(notified);
                            if is_blackholed() {
                                // Keep socket open (no FIN/RST), drain & silently discard all bytes.
                                match reader.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => continue,
                                }
                            }
                            tokio::select! {
                                biased;
                                _ = &mut notified => {
                                    continue;
                                }
                                res = reader.read(&mut buf) => {
                                    match res {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if is_blackholed() {
                                                continue;
                                            }
                                            if writer.write_all(&buf[..n]).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if is_blackholed() {
                            std::future::pending::<()>().await;
                        }
                        drop(writer);
                    });
                }
            }
        });

        Ok(Self {
            url: format!("https://127.0.0.1:{port}").parse().expect("url"),
            accepted,
            blackholed_ranges,
            notify,
        })
    }

    fn accepted(&self) -> u64 {
        self.accepted.load(Ordering::SeqCst)
    }

    fn blackhole_range(&self, range: Range<u64>) {
        self.blackholed_ranges
            .lock()
            .expect("poisoned")
            .push(range);
        self.notify.notify_waiters();
    }
}

async fn bind_relay_only_endpoint(
    seed: u8,
    relays: RelayMap,
    home_on_every: bool,
) -> Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&[seed; 32]))
        .alpns(vec![TEST_ALPN.to_vec()])
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .relay_mode(RelayMode::Custom(relays))
        .transport_config(
            iroh::endpoint::QuicTransportConfig::builder()
                .max_idle_timeout(Some(Duration::from_secs(60).try_into().anyerr()?))
                .build(),
        )
        .clear_ip_transports();
    if home_on_every {
        builder = builder.home_on_every_relay();
    }
    builder.bind().await.anyerr()
}

async fn wait_home_connected(ep: &Endpoint, expected: &[RelayUrl]) -> Result<()> {
    time::timeout(Duration::from_secs(10), async {
        loop {
            let statuses = ep.home_relay_status().get();
            if expected
                .iter()
                .all(|url| statuses.iter().any(|s| s.url() == url && s.is_connected()))
            {
                return;
            }
            time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .anyerr()?;
    Ok(())
}

async fn echo_round(
    send: &mut iroh::endpoint::SendStream,
    recv: &mut iroh::endpoint::RecvStream,
    seq: u64,
) -> Result<()> {
    send.write_all(&seq.to_be_bytes()).await.anyerr()?;
    let mut buf = [0u8; 8];
    recv.read_exact(&mut buf).await.anyerr()?;
    assert_eq!(u64::from_be_bytes(buf), seq);
    Ok(())
}

async fn echo_on_new_stream(conn: &iroh::endpoint::Connection, seq: u64) -> Result<()> {
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    echo_round(&mut send, &mut recv, seq).await?;
    send.finish().anyerr()?;
    Ok(())
}

fn spawn_echo_server(server: Endpoint) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let conn = server.accept().await.anyerr()?.await.anyerr()?;
        loop {
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8];
                while recv.read_exact(&mut buf).await.is_ok() {
                    if send.write_all(&buf).await.is_err() {
                        break;
                    }
                }
            });
        }
        server.close().await;
        Ok(())
    })
}

/// Counts how many times any home relay status leaves `Connected` on `ep` while the returned
/// watcher task runs.
fn track_home_disconnects(ep: &Endpoint) -> (Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
    let disconnects = Arc::new(AtomicU64::new(0));
    let disconnects_bg = disconnects.clone();
    let mut watch = ep.home_relay_status();
    let handle = tokio::spawn(async move {
        let mut was_connected = watch.get().iter().all(|s| s.is_connected());
        while let Ok(statuses) = watch.updated().await {
            let all_connected = statuses.iter().all(|s| s.is_connected());
            if was_connected && !all_connected {
                disconnects_bg.fetch_add(1, Ordering::SeqCst);
            }
            was_connected = all_connected;
        }
    });
    (disconnects, handle)
}

#[tokio::test]
async fn before_network_change_stalls_on_half_open_relay_same_interface() -> Result {
    let (_map, real_url, _relay) = run_relay_server_with(false).await?;
    let proxy = BlackholeRelay::start(&real_url).await?;
    let relays = RelayMap::from_iter([proxy.url.clone()]);

    let server = bind_relay_only_endpoint(11, relays.clone(), false).await?;
    wait_home_connected(&server, std::slice::from_ref(&proxy.url)).await?;

    let client_conn_start = proxy.accepted();
    let client = bind_relay_only_endpoint(12, relays, false).await?;
    wait_home_connected(&client, std::slice::from_ref(&proxy.url)).await?;
    let client_conn_end = proxy.accepted();
    assert!(client_conn_end > client_conn_start);

    let server_addr = server.addr();
    let server_task = spawn_echo_server(server);

    let conn = client.connect(server_addr, TEST_ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    echo_round(&mut send, &mut recv, 1).await?;
    time::sleep(Duration::from_millis(100)).await;

    let (disconnects, watch_task) = track_home_disconnects(&client);
    proxy.blackhole_range(client_conn_start..client_conn_end);

    // Existing `network_change()` is swallowed by netwatch when interfaces did not change.
    let start = time::Instant::now();
    client.network_change().await;

    let bounded = time::timeout(Duration::from_secs(5), echo_round(&mut send, &mut recv, 2)).await;
    let elapsed = start.elapsed();
    let home_disconnects = disconnects.load(Ordering::SeqCst);
    println!(
        "WAKE-BENCH before_network_change_5s recovered={} elapsed_ms={} home_disconnects={}",
        bounded.is_ok(),
        elapsed.as_millis(),
        home_disconnects
    );
    assert!(
        bounded.is_err(),
        "expected network_change() to stall > 5s on unchanged interface, recovered in {elapsed:?}"
    );
    assert_eq!(
        home_disconnects, 0,
        "home relay never left Connected during 5s because netwatch swallowed network_change()"
    );

    watch_task.abort();
    conn.close(0u8.into(), b"done");
    client.close().await;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn wake_reconnect_true_recovers_half_open_relay_quickly() -> Result {
    let (_map, real_url, _relay) = run_relay_server_with(false).await?;
    let proxy = BlackholeRelay::start(&real_url).await?;
    let relays = RelayMap::from_iter([proxy.url.clone()]);

    let server = bind_relay_only_endpoint(21, relays.clone(), false).await?;
    wait_home_connected(&server, std::slice::from_ref(&proxy.url)).await?;

    let client_conn_start = proxy.accepted();
    let client = bind_relay_only_endpoint(22, relays, false).await?;
    wait_home_connected(&client, std::slice::from_ref(&proxy.url)).await?;
    let client_conn_end = proxy.accepted();

    let server_addr = server.addr();
    let server_task = spawn_echo_server(server);

    let conn = client.connect(server_addr, TEST_ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    echo_round(&mut send, &mut recv, 1).await?;
    time::sleep(Duration::from_millis(100)).await;

    proxy.blackhole_range(client_conn_start..client_conn_end);

    let start = time::Instant::now();
    client.wake(true).await;

    // Recover both the pre-existing stream and a newly opened bidirectional stream.
    time::timeout(Duration::from_secs(2), echo_round(&mut send, &mut recv, 2))
        .await
        .anyerr()??;
    let existing_stream_ms = start.elapsed().as_millis();

    time::timeout(Duration::from_secs(2), echo_on_new_stream(&conn, 3))
        .await
        .anyerr()??;
    let new_stream_ms = start.elapsed().as_millis();

    let statuses = client.home_relay_status().get();
    println!(
        "WAKE-BENCH after_wake_true_dead_relay existing_stream_ms={existing_stream_ms} new_stream_ms={new_stream_ms} same_id={}",
        statuses.iter().any(|s| s.same_endpoint_id_connected())
    );
    assert!(
        existing_stream_ms < 500,
        "expected wake(true) recovery < 500ms, got {existing_stream_ms}ms"
    );
    assert!(
        statuses.iter().all(|s| s.is_connected() && !s.same_endpoint_id_connected()),
        "reconnected home relay must be Connected without SameEndpointIdConnected: {statuses:?}"
    );

    conn.close(0u8.into(), b"done");
    client.close().await;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn wake_reconnect_false_recovers_half_open_relay_via_bounded_ping() -> Result {
    let (_map, real_url, _relay) = run_relay_server_with(false).await?;
    let proxy = BlackholeRelay::start(&real_url).await?;
    let relays = RelayMap::from_iter([proxy.url.clone()]);

    let server = bind_relay_only_endpoint(31, relays.clone(), false).await?;
    wait_home_connected(&server, std::slice::from_ref(&proxy.url)).await?;

    let client_conn_start = proxy.accepted();
    let client = bind_relay_only_endpoint(32, relays, false).await?;
    wait_home_connected(&client, std::slice::from_ref(&proxy.url)).await?;
    let client_conn_end = proxy.accepted();

    let server_addr = server.addr();
    let server_task = spawn_echo_server(server);

    let conn = client.connect(server_addr, TEST_ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    echo_round(&mut send, &mut recv, 1).await?;
    // Allow initial ping/pong to measure local RTT so bounded wake ping uses WAKE_PING_MIN_TIMEOUT (250ms).
    time::sleep(Duration::from_millis(100)).await;

    proxy.blackhole_range(client_conn_start..client_conn_end);

    let start = time::Instant::now();
    client.wake(false).await;

    time::timeout(Duration::from_secs(2), echo_round(&mut send, &mut recv, 2))
        .await
        .anyerr()??;
    let existing_stream_ms = start.elapsed().as_millis();

    time::timeout(Duration::from_secs(2), echo_on_new_stream(&conn, 3))
        .await
        .anyerr()??;
    let new_stream_ms = start.elapsed().as_millis();

    println!(
        "WAKE-BENCH after_wake_false_dead_relay existing_stream_ms={existing_stream_ms} new_stream_ms={new_stream_ms}"
    );
    assert!(
        existing_stream_ms < 500,
        "expected wake(false) bounded ping recovery < 500ms on localhost, got {existing_stream_ms}ms"
    );

    conn.close(0u8.into(), b"done");
    client.close().await;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn wake_reconnect_false_keeps_healthy_relay_connected_without_disruption() -> Result {
    let (_map, real_url, _relay) = run_relay_server_with(false).await?;
    let proxy = BlackholeRelay::start(&real_url).await?;
    let relays = RelayMap::from_iter([proxy.url.clone()]);

    let server = bind_relay_only_endpoint(41, relays.clone(), false).await?;
    wait_home_connected(&server, std::slice::from_ref(&proxy.url)).await?;

    let client = bind_relay_only_endpoint(42, relays, false).await?;
    wait_home_connected(&client, std::slice::from_ref(&proxy.url)).await?;

    let server_addr = server.addr();
    let server_task = spawn_echo_server(server);

    let conn = client.connect(server_addr, TEST_ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    echo_round(&mut send, &mut recv, 1).await?;
    time::sleep(Duration::from_millis(100)).await;

    let (disconnects, watch_task) = track_home_disconnects(&client);

    let start = time::Instant::now();
    client.wake(false).await;
    for seq in 2..=5 {
        time::timeout(Duration::from_secs(2), echo_round(&mut send, &mut recv, seq))
            .await
            .anyerr()??;
    }
    let elapsed_ms = start.elapsed().as_millis();
    let home_disconnects = disconnects.load(Ordering::SeqCst);
    println!(
        "WAKE-BENCH after_wake_false_healthy_relay elapsed_ms={elapsed_ms} home_disconnects={home_disconnects}"
    );
    assert_eq!(
        home_disconnects, 0,
        "wake(false) on a healthy relay must not tear down or flap the TCP connection"
    );
    assert!(elapsed_ms < 250, "healthy wake(false) took {elapsed_ms}ms");

    watch_task.abort();
    conn.close(0u8.into(), b"done");
    client.close().await;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn wake_reconnect_true_on_healthy_relay_reconnects_cleanly() -> Result {
    let (_map, real_url, _relay) = run_relay_server_with(false).await?;
    let proxy = BlackholeRelay::start(&real_url).await?;
    let relays = RelayMap::from_iter([proxy.url.clone()]);

    let server = bind_relay_only_endpoint(51, relays.clone(), false).await?;
    wait_home_connected(&server, std::slice::from_ref(&proxy.url)).await?;

    let client = bind_relay_only_endpoint(52, relays, false).await?;
    wait_home_connected(&client, std::slice::from_ref(&proxy.url)).await?;

    let server_addr = server.addr();
    let server_task = spawn_echo_server(server);

    let conn = client.connect(server_addr, TEST_ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    echo_round(&mut send, &mut recv, 1).await?;
    time::sleep(Duration::from_millis(100)).await;

    let start = time::Instant::now();
    client.wake(true).await;
    time::timeout(Duration::from_secs(2), echo_round(&mut send, &mut recv, 2))
        .await
        .anyerr()??;
    let elapsed_ms = start.elapsed().as_millis();
    wait_home_connected(&client, std::slice::from_ref(&proxy.url)).await?;

    let statuses = client.home_relay_status().get();
    println!(
        "WAKE-BENCH after_wake_true_healthy_relay elapsed_ms={elapsed_ms} same_id={}",
        statuses.iter().any(|s| s.same_endpoint_id_connected())
    );
    assert!(elapsed_ms < 500, "healthy wake(true) took {elapsed_ms}ms");
    assert!(
        statuses.iter().all(|s| s.is_connected() && !s.same_endpoint_id_connected()),
        "wake(true) on healthy relay must not leave SameEndpointIdConnected set: {statuses:?}"
    );

    conn.close(0u8.into(), b"done");
    client.close().await;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn wake_home_on_every_relay_recovers_all_transports() -> Result {
    let (_map_a, real_a, _relay_a) = run_relay_server_with(false).await?;
    let (_map_b, real_b, _relay_b) = run_relay_server_with(false).await?;
    let proxy_a = BlackholeRelay::start(&real_a).await?;
    let proxy_b = BlackholeRelay::start(&real_b).await?;
    let relays = RelayMap::from_iter([proxy_a.url.clone(), proxy_b.url.clone()]);
    let expected = [proxy_a.url.clone(), proxy_b.url.clone()];

    let server = bind_relay_only_endpoint(61, relays.clone(), true).await?;
    wait_home_connected(&server, &expected).await?;

    let a_start = proxy_a.accepted();
    let b_start = proxy_b.accepted();
    let client = bind_relay_only_endpoint(62, relays, true).await?;
    wait_home_connected(&client, &expected).await?;
    let a_end = proxy_a.accepted();
    let b_end = proxy_b.accepted();
    assert!(a_end > a_start && b_end > b_start);

    let server_addr = server.addr();
    let server_task = spawn_echo_server(server);

    let conn = client.connect(server_addr, TEST_ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    echo_round(&mut send, &mut recv, 1).await?;
    time::sleep(Duration::from_millis(100)).await;

    let a_before = proxy_a.accepted();
    let b_before = proxy_b.accepted();
    // Blackhole client's TCP links on BOTH relays simultaneously.
    proxy_a.blackhole_range(a_start..a_end);
    proxy_b.blackhole_range(b_start..b_end);

    let start = time::Instant::now();
    client.wake(true).await;

    time::timeout(Duration::from_secs(2), echo_round(&mut send, &mut recv, 2))
        .await
        .anyerr()??;
    let echo_ms = start.elapsed().as_millis();
    wait_home_connected(&client, &expected).await?;
    let both_connected_ms = start.elapsed().as_millis();

    println!(
        "WAKE-BENCH after_wake_true_home_on_every_relay echo_ms={echo_ms} both_connected_ms={both_connected_ms} a_dials={} b_dials={}",
        proxy_a.accepted() - a_before,
        proxy_b.accepted() - b_before
    );
    assert!(
        echo_ms < 500,
        "expected home_on_every_relay wake(true) echo < 500ms, got {echo_ms}ms"
    );
    assert!(proxy_a.accepted() > a_before, "relay A did not reconnect");
    assert!(proxy_b.accepted() > b_before, "relay B did not reconnect");

    conn.close(0u8.into(), b"done");
    client.close().await;
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn wake_concurrent_and_after_close_is_safe() -> Result {
    let (_map, real_url, _relay) = run_relay_server_with(false).await?;
    let proxy = BlackholeRelay::start(&real_url).await?;
    let relays = RelayMap::from_iter([proxy.url.clone()]);

    let server = bind_relay_only_endpoint(71, relays.clone(), false).await?;
    wait_home_connected(&server, std::slice::from_ref(&proxy.url)).await?;
    let client = bind_relay_only_endpoint(72, relays, false).await?;
    wait_home_connected(&client, std::slice::from_ref(&proxy.url)).await?;

    let server_addr = server.addr();
    let server_task = spawn_echo_server(server);

    let conn = client.connect(server_addr, TEST_ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    echo_round(&mut send, &mut recv, 1).await?;

    // Fire 8 concurrent wake calls mixing `true` and `false`.
    let futs = (0..8).map(|i| {
        let ep = client.clone();
        async move {
            ep.wake(i % 2 == 0).await;
        }
    });
    time::timeout(Duration::from_secs(5), n0_future::join_all(futs))
        .await
        .anyerr()?;

    // Connection must remain healthy after concurrent wakes.
    time::timeout(Duration::from_secs(2), echo_round(&mut send, &mut recv, 2))
        .await
        .anyerr()??;

    // Closing endpoint then calling wake must return immediately without blocking.
    conn.close(0u8.into(), b"done");
    client.close().await;
    time::timeout(Duration::from_secs(1), client.wake(true))
        .await
        .anyerr()?;
    time::timeout(Duration::from_secs(1), client.wake(false))
        .await
        .anyerr()?;

    server_task.abort();
    Ok(())
}


#[tokio::test]
async fn wake_false_preserves_direct_udp_port() -> Result {
    let ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await?;

    let before: Vec<_> = ep.bound_sockets().into_iter().collect();
    assert!(!before.is_empty(), "endpoint should have at least one bound UDP socket");

    ep.wake(false).await;

    let after: Vec<_> = ep.bound_sockets().into_iter().collect();
    assert_eq!(
        before, after,
        "wake(false) must preserve bound UDP sockets/ports so healthy direct paths are not broken"
    );

    ep.close().await;
    Ok(())
}
