//! Active, fail-open Windows ICS Gateway v2 for Xbox (`WinDivertLayer::Forward`).
//!
//! Improvements in v2:
//! - Uses per-relay `path_token(relay_addr)` + `set_current_proxy(relay_addr)`.
//! - Sends periodic 5-second UDP keepalives on the tunnel socket to keep the
//!   relay session alive and continuously measure live `relay_rtt_ms`.
//! - Windowed 10-second starvation guard (`window_out >= 50 && window_in == 0`)
//!   that triggers immediate fail-open even mid-match, and resets on Match 2.
//! - Fast primary game lock (30 packets at >= 15 pps) to minimize server-side
//!   IP migration.
//! - 512 KB UDP send/recv socket buffers for burst fluidity.
//! - Full 10-second `NetTelemetryLogger` windows in `logs/network/net-*.jsonl`.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::forward_sniff::XBOX_INFRA_DENYLIST_PORTS;
use super::process_scanner::is_public_ipv4;

/// Configuration for the active Xbox/ICS gateway engine.
#[derive(Debug, Clone)]
pub struct XboxGatewayConfig {
    /// Console IPv4 behind Windows ICS (e.g. `192.168.137.32`).
    pub host_ip: Ipv4Addr,
    /// Windows Ethernet interface index facing the Xbox (proven `11` on reference PC).
    pub xbox_if_idx: u32,
    /// Local Wi-Fi router IP (e.g. `192.168.1.1`) for Wi-Fi vs ISP diagnostics.
    pub gateway_ip: Ipv4Addr,
    /// Explicit relay address (`--proxy`), or `None` to auto-select best scored relay.
    pub proxy_addr: Option<SocketAddrV4>,
    /// Control plane QUIC port (default 4435).
    pub control_port: u16,
    /// Optional explicit game server to lock onto immediately.
    pub forced_server: Option<SocketAddrV4>,
    /// Base directory for dual-stream `logs/application/` and `logs/network/`.
    pub logs_base: PathBuf,
}

/// Per-packet routing decision for the Xbox gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayDecision {
    /// Drop original forwarded packet and send payload through the LightSpeed relay.
    Tunnel(SocketAddrV4),
    /// Re-inject original packet unchanged on native Windows ICS (fail-open).
    ReinjectDirect,
}

/// Pure, unit-testable state machine controlling which Xbox flow is tunneled.
pub struct XboxGatewayState {
    locked_server: Option<SocketAddrV4>,
    last_locked_activity: Option<Instant>,
    tunneled_out: u64,
    tunneled_in: u64,
    window_out: u64,
    window_in: u64,
    starved_bypass: bool,
    idle_unlock: Duration,
}

impl XboxGatewayState {
    pub fn new(forced_server: Option<SocketAddrV4>) -> Self {
        Self {
            locked_server: forced_server,
            last_locked_activity: forced_server.map(|_| Instant::now()),
            tunneled_out: 0,
            tunneled_in: 0,
            window_out: 0,
            window_in: 0,
            starved_bypass: false,
            idle_unlock: Duration::from_secs(15),
        }
    }

    pub fn locked_server(&self) -> Option<SocketAddrV4> {
        self.locked_server
    }

    pub fn is_starved_bypass(&self) -> bool {
        self.starved_bypass
    }

    pub fn record_relay_reply(&mut self) {
        self.tunneled_in += 1;
        self.window_in += 1;
        self.starved_bypass = false;
    }

    /// Evaluate the 10-second window for mid-match relay starvation and reset window counters.
    /// Returns `(window_out, window_in, triggered_bypass)`.
    pub fn evaluate_window(&mut self) -> (u64, u64, bool) {
        let w_out = self.window_out;
        let w_in = self.window_in;
        self.window_out = 0;
        self.window_in = 0;
        if w_out >= 50 && w_in == 0 {
            self.starved_bypass = true;
            return (w_out, w_in, true);
        }
        (w_out, w_in, false)
    }

    pub fn update_lock(&mut self, candidate: Option<SocketAddrV4>, now: Instant) {
        if let Some(last) = self.last_locked_activity {
            if now.saturating_duration_since(last) > self.idle_unlock {
                self.locked_server = None;
                self.last_locked_activity = None;
                self.tunneled_out = 0;
                self.tunneled_in = 0;
                self.window_out = 0;
                self.window_in = 0;
                self.starved_bypass = false;
            }
        }
        if self.locked_server.is_none() {
            if let Some(srv) = candidate {
                self.locked_server = Some(srv);
                self.last_locked_activity = Some(now);
            }
        }
    }

    /// Decide whether an outbound UDP packet from the Xbox should be tunneled or sent direct.
    pub fn decide_outbound(
        &mut self,
        dst: SocketAddrV4,
        relay_addrs: &[Ipv4Addr],
        now: Instant,
    ) -> GatewayDecision {
        if XBOX_INFRA_DENYLIST_PORTS.contains(&dst.port())
            || relay_addrs.contains(dst.ip())
            || !is_public_ipv4(*dst.ip())
        {
            return GatewayDecision::ReinjectDirect;
        }

        if self.starved_bypass {
            return GatewayDecision::ReinjectDirect;
        }

        if let Some(locked) = self.locked_server {
            if dst == locked {
                self.last_locked_activity = Some(now);
                self.tunneled_out += 1;
                self.window_out += 1;
                if self.tunneled_out >= 40 && self.tunneled_in == 0 {
                    self.starved_bypass = true;
                    return GatewayDecision::ReinjectDirect;
                }
                return GatewayDecision::Tunnel(locked);
            }
        }

        GatewayDecision::ReinjectDirect
    }
}

/// Run the active fail-open Xbox/ICS gateway v2 on Windows (`WinDivertLayer::Forward`).
#[cfg(all(target_os = "windows", feature = "windivert-redirect"))]
pub fn run_xbox_gateway(config: &XboxGatewayConfig) -> anyhow::Result<()> {
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use windivert_sys::address::WINDIVERT_ADDRESS;
    use windivert_sys::{WinDivertFlags, WinDivertLayer, WinDivertShutdownMode};

    use lightspeed_protocol::TunnelHeader;

    use super::forward_sniff::{parse_ipv4_packet_meta, FlowAggregator, IpProto};
    use super::windivert_handle::OwnedHandle;
    use super::windows::build_capture_filter;
    use super::CapturePolicy;
    use crate::capture::windivert_redirect::{build_ipv4_udp_with_checksum, parse_ipv4_udp};
    use crate::logging::{
        generate_session_id, AppEventKind, AppLogger, NetTelemetryLogger, NetworkEventKind,
        NetworkTelemetryRecord, RouteStatusLabel, RttSummary, SCHEMA_VERSION,
    };
    use crate::modes::proxy_probe::probe_single_proxy_stats;
    use crate::route::scoring::{score_route, ScoringWeights};

    let session_id = generate_session_id();
    let app_logger = AppLogger::new(
        &config.logs_base,
        session_id.clone(),
        true,
        true,
        5 * 1024 * 1024,
        10,
    );
    let net_logger =
        NetTelemetryLogger::new(&config.logs_base, session_id, true, 5 * 1024 * 1024, 10);

    // 1. Resolve relay (explicit --proxy or best scored community relay across all 8 relays)
    let relay_addr = if let Some(explicit) = config.proxy_addr {
        explicit
    } else {
        let rt = tokio::runtime::Handle::try_current()
            .map_err(|_| anyhow::anyhow!("tokio runtime required for relay discovery"))?;
        let relays = crate::registry::discover_relays(
            crate::registry::DEFAULT_REGISTRY_URL,
            crate::registry::DEFAULT_OPERATOR_PUBKEY_B64,
            config.control_port,
        )
        .unwrap_or_default();
        let weights = ScoringWeights::default();
        let mut best: Option<(SocketAddrV4, f64)> = None;
        for r in relays {
            if let Ok(addr) = r.addr.parse::<SocketAddrV4>() {
                let stats = rt.block_on(probe_single_proxy_stats(addr, 5, 1000));
                let sc = score_route(&stats, 0.0, &weights, None);
                if best.map(|(_, b)| sc.composite_score > b).unwrap_or(true) {
                    best = Some((addr, sc.composite_score));
                }
            }
        }
        best.map(|(a, _)| a)
            .ok_or_else(|| anyhow::anyhow!("No reachable LightSpeed relay found; pass --proxy"))?
    };

    // Set active proxy and start QUIC control-plane session registration
    crate::session::set_current_proxy(relay_addr);
    #[cfg(feature = "quic")]
    crate::quic::ensure_registration(relay_addr, config.control_port, 1492);

    let relay_addrs = vec![*relay_addr.ip()];
    let policy = CapturePolicy::ForwardHost {
        host_ip: config.host_ip,
        port_lo: 1024,
        port_hi: 65535,
    };
    let filter = build_capture_filter(policy, &relay_addrs, None);

    println!("Xbox/ICS Active Gateway v2 (WinDivertLayer::Forward — fail-open on Ctrl+C)");
    println!("  Console IP  : {}", config.host_ip);
    println!("  Xbox IfIdx  : {} (Ethernet)", config.xbox_if_idx);
    println!("  Relay       : {relay_addr}");
    println!("  Filter      : {filter}");

    app_logger.record(
        AppEventKind::AppStart,
        Some(&format!(
            "xbox_gateway_v2 host={} relay={} if_idx={}",
            config.host_ip, relay_addr, config.xbox_if_idx
        )),
        None,
    );

    let wd_divert = Arc::new(
        OwnedHandle::open(&filter, WinDivertLayer::Forward, 0, WinDivertFlags::new())
            .map_err(|e| anyhow::anyhow!("Failed to open WinDivert Forward divert handle: {e}"))?,
    );
    let wd_inject = Arc::new(
        OwnedHandle::open("false", WinDivertLayer::Forward, 0, WinDivertFlags::new())
            .map_err(|e| anyhow::anyhow!("Failed to open WinDivert Forward inject handle: {e}"))?,
    );

    let udp_sock = UdpSocket::bind("0.0.0.0:0")?;
    udp_sock.set_read_timeout(Some(Duration::from_millis(100)))?;
    // 512 KB socket buffers prevent burst drops on high-action Fortnite moments
    let sock_ref = socket2::SockRef::from(&udp_sock);
    let _ = sock_ref.set_recv_buffer_size(512 * 1024);
    let _ = sock_ref.set_send_buffer_size(512 * 1024);

    let udp_recv = udp_sock.try_clone()?;

    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        let stop_sig = Arc::clone(&stop);
        let h1 = Arc::clone(&wd_divert);
        let h2 = Arc::clone(&wd_inject);
        rt.spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop_sig.store(true, Ordering::Relaxed);
                let _ = h1.shutdown(WinDivertShutdownMode::Both);
                let _ = h2.shutdown(WinDivertShutdownMode::Both);
            }
        });
    }

    let state = Arc::new(Mutex::new(XboxGatewayState::new(config.forced_server)));
    let tunneled_in_count = Arc::new(AtomicU64::new(0));
    let relay_rtt_us = Arc::new(AtomicU64::new(0));
    let keepalive_sent_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));

    // Inbound relay -> Xbox Ethernet injection thread
    let stop_in = Arc::clone(&stop);
    let wd_inj_in = Arc::clone(&wd_inject);
    let state_in = Arc::clone(&state);
    let in_count_bg = Arc::clone(&tunneled_in_count);
    let rtt_bg = Arc::clone(&relay_rtt_us);
    let ka_sent_bg = Arc::clone(&keepalive_sent_at);
    let xbox_if = config.xbox_if_idx;
    let host_ip = config.host_ip;

    let inbound_thread = std::thread::spawn(move || {
        let mut rbuf = [0u8; 2048];
        while !stop_in.load(Ordering::Relaxed) {
            if let Ok((n, _from)) = udp_recv.recv_from(&mut rbuf) {
                if let Ok((hdr, payload)) = TunnelHeader::decode_with_payload(&rbuf[..n]) {
                    if hdr.is_keepalive() {
                        if let Ok(guard) = ka_sent_bg.lock() {
                            if let Some(sent_at) = *guard {
                                rtt_bg
                                    .store(sent_at.elapsed().as_micros() as u64, Ordering::Relaxed);
                            }
                        }
                        continue;
                    }
                    let src_srv = hdr.orig_src_addr();
                    let dst_console = SocketAddrV4::new(host_ip, hdr.orig_dst_addr().port());
                    let raw_pkt = build_ipv4_udp_with_checksum(src_srv, dst_console, payload);
                    let mut addr = WINDIVERT_ADDRESS::default();
                    addr.union_field.Network.interface_id = xbox_if;
                    if wd_inj_in.send(&raw_pkt, &addr).is_ok() {
                        in_count_bg.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut st) = state_in.lock() {
                            st.record_relay_reply();
                        }
                    }
                }
            }
        }
    });

    let mut agg = FlowAggregator::new(config.host_ip);
    let mut buf = vec![0u8; 65535];
    let mut seq: u16 = 0;
    let mut last_log = Instant::now();
    let mut last_keepalive = Instant::now() - Duration::from_secs(5);
    let mut tunneled_out: u64 = 0;
    let mut reinjected_direct: u64 = 0;

    while !stop.load(Ordering::Relaxed) {
        // Periodic 5-second UDP keepalive on the tunnel socket (keeps NAT + relay session alive + measures RTT)
        let now_ka = Instant::now();
        if now_ka.saturating_duration_since(last_keepalive) >= Duration::from_secs(5) {
            last_keepalive = now_ka;
            let token = active_relay_token(relay_addr);
            let ts_us = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros() as u32;
            let ka = TunnelHeader::keepalive(seq, ts_us)
                .with_session_token(token)
                .encode_to_array();
            if let Ok(mut guard) = keepalive_sent_at.lock() {
                *guard = Some(now_ka);
            }
            let _ = udp_sock.send_to(&ka, relay_addr);
        }

        match wd_divert.recv(&mut buf) {
            Ok((len, addr)) => {
                let now = Instant::now();
                if let Some(mut meta) = parse_ipv4_packet_meta(&buf[..len]) {
                    let net_data = unsafe { addr.union_field.Network };
                    meta.if_idx = net_data.interface_id;
                    meta.sub_if_idx = net_data.subinterface_id;
                    agg.observe(meta, now);
                }

                // Fast lock: 30+ packets at >= 15 pps on public UDP high port
                let candidate = agg
                    .summarize()
                    .into_iter()
                    .find(|s| {
                        s.proto == IpProto::Udp
                            && s.packets >= 30
                            && s.pps >= 15.0
                            && (60.0..=1200.0).contains(&s.avg_payload)
                            && s.dst
                                .parse::<SocketAddrV4>()
                                .map(|d| {
                                    is_public_ipv4(*d.ip())
                                        && !XBOX_INFRA_DENYLIST_PORTS.contains(&d.port())
                                        && !relay_addrs.contains(d.ip())
                                })
                                .unwrap_or(false)
                    })
                    .and_then(|s| s.dst.parse::<SocketAddrV4>().ok());

                let decision = if let Some((src, dst, payload)) = parse_ipv4_udp(&buf[..len]) {
                    let dec = {
                        let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
                        st.update_lock(candidate, now);
                        st.decide_outbound(dst, &relay_addrs, now)
                    };
                    if matches!(dec, GatewayDecision::Tunnel(_)) {
                        seq = seq.wrapping_add(1);
                        let ts_us = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_micros() as u32;
                        let token = active_relay_token(relay_addr);
                        let pkt = TunnelHeader::new(seq, ts_us, src, dst)
                            .with_session_token(token)
                            .encode_with_payload(payload);
                        if udp_sock.send_to(&pkt, relay_addr).is_ok() {
                            tunneled_out += 1;
                            GatewayDecision::Tunnel(dst)
                        } else {
                            GatewayDecision::ReinjectDirect
                        }
                    } else {
                        GatewayDecision::ReinjectDirect
                    }
                } else {
                    GatewayDecision::ReinjectDirect
                };

                if matches!(decision, GatewayDecision::ReinjectDirect) {
                    let _ = wd_divert.send(&buf[..len], &addr);
                    reinjected_direct += 1;
                }

                if now.saturating_duration_since(last_log) >= Duration::from_secs(10) {
                    last_log = now;
                    let (locked, starved, w_out, w_in) = {
                        let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
                        let (wo, wi, _) = st.evaluate_window();
                        (st.locked_server(), st.is_starved_bypass(), wo, wi)
                    };
                    let w_ratio = if w_out > 0 {
                        w_in as f64 / w_out as f64
                    } else {
                        0.0
                    };
                    let ka_rtt_ms = relay_rtt_us.load(Ordering::Relaxed) as f64 / 1000.0;
                    let token_ok = active_relay_token(relay_addr) != 0;

                    println!(
                        "[gateway] locked={:?} | wOut={} wIn={} ratio={:.0}% | kaRtt={:.1}ms token={} starved={} | total_out={} total_in={} direct={}",
                        locked,
                        w_out,
                        w_in,
                        w_ratio * 100.0,
                        ka_rtt_ms,
                        token_ok,
                        starved,
                        tunneled_out,
                        tunneled_in_count.load(Ordering::Relaxed),
                        reinjected_direct
                    );

                    app_logger.record(
                        AppEventKind::ResourceSample,
                        Some("xbox_gateway_tick"),
                        None,
                    );
                    net_logger.record(NetworkTelemetryRecord {
                        schema_version: SCHEMA_VERSION,
                        timestamp: String::new(),
                        session_id: String::new(),
                        event: NetworkEventKind::RouteTest,
                        destination: locked
                            .map(|l| l.to_string())
                            .unwrap_or_else(|| "none".to_string()),
                        server_tested: locked
                            .map(|l| l.ip().to_string())
                            .unwrap_or_else(|| "none".to_string()),
                        route_used: format!(
                            "gateway-v2(relay={},wOut={},wIn={},ratio={:.2},token={},starved={},direct={})",
                            relay_addr, w_out, w_in, w_ratio, token_ok, starved, reinjected_direct
                        ),
                        protocol: "UDP".into(),
                        rtt: if ka_rtt_ms > 0.0 {
                            Some(RttSummary {
                                min_ms: ka_rtt_ms,
                                avg_ms: ka_rtt_ms,
                                median_ms: ka_rtt_ms,
                                p90_ms: ka_rtt_ms,
                                p95_ms: ka_rtt_ms,
                                max_ms: ka_rtt_ms,
                            })
                        } else {
                            None
                        },
                        jitter_ms: 0.0,
                        packet_loss_percent: 0.0,
                        test_duration_ms: 10_000,
                        packets_sent: w_out,
                        packets_received: w_in,
                        connect_time_ms: None,
                        route_status: if starved {
                            RouteStatusLabel::Unstable
                        } else if w_out > 0 && w_ratio >= 0.4 {
                            RouteStatusLabel::Optimal
                        } else if w_out > 0 && w_in > 0 {
                            RouteStatusLabel::Stable
                        } else {
                            RouteStatusLabel::Degraded
                        },
                        comparison: None,
                    });
                }
            }
            Err(_) => break,
        }
    }

    let _ = wd_divert.close();
    let _ = wd_inject.close();
    let _ = inbound_thread.join();

    app_logger.record(
        AppEventKind::AppStop,
        Some(&format!(
            "xbox_gateway_v2_stop tunneled_out={tunneled_out} tunneled_in={} direct={reinjected_direct}",
            tunneled_in_count.load(Ordering::Relaxed)
        )),
        None,
    );
    Ok(())
}

#[cfg(all(target_os = "windows", feature = "windivert-redirect"))]
fn active_relay_token(relay_addr: SocketAddrV4) -> u32 {
    let t = crate::session::path_token(relay_addr);
    if t != 0 {
        t
    } else {
        crate::session::session_token()
    }
}

#[cfg(not(all(target_os = "windows", feature = "windivert-redirect")))]
pub fn run_xbox_gateway(_config: &XboxGatewayConfig) -> anyhow::Result<()> {
    anyhow::bail!("Active Xbox/ICS gateway requires Windows with `--features windivert-redirect`")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_xbox_live_teredo_dns_and_private_ips() {
        let mut st = XboxGatewayState::new(Some(SocketAddrV4::new(
            Ipv4Addr::new(18, 168, 53, 149),
            9039,
        )));
        let now = Instant::now();
        let relays = [Ipv4Addr::new(95, 179, 164, 138)];

        assert_eq!(
            st.decide_outbound(
                SocketAddrV4::new(Ipv4Addr::new(20, 201, 216, 6), 3544),
                &relays,
                now
            ),
            GatewayDecision::ReinjectDirect
        );
        assert_eq!(
            st.decide_outbound(
                SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53),
                &relays,
                now
            ),
            GatewayDecision::ReinjectDirect
        );
        assert_eq!(
            st.decide_outbound(
                SocketAddrV4::new(Ipv4Addr::new(18, 168, 53, 149), 9039),
                &relays,
                now
            ),
            GatewayDecision::Tunnel(SocketAddrV4::new(Ipv4Addr::new(18, 168, 53, 149), 9039))
        );
    }

    #[test]
    fn starvation_guard_triggers_fail_open_after_40_unanswered() {
        let srv = SocketAddrV4::new(Ipv4Addr::new(18, 168, 53, 149), 9039);
        let mut st = XboxGatewayState::new(Some(srv));
        let now = Instant::now();
        for _ in 0..39 {
            assert_eq!(
                st.decide_outbound(srv, &[], now),
                GatewayDecision::Tunnel(srv)
            );
        }
        assert_eq!(
            st.decide_outbound(srv, &[], now),
            GatewayDecision::ReinjectDirect
        );
        assert!(st.is_starved_bypass());
    }

    #[test]
    fn windowed_starvation_triggers_mid_match_and_resets_on_new_match() {
        let srv1 = SocketAddrV4::new(Ipv4Addr::new(18, 168, 53, 149), 9039);
        let srv2 = SocketAddrV4::new(Ipv4Addr::new(18, 168, 42, 133), 9032);
        let mut st = XboxGatewayState::new(Some(srv1));
        let t0 = Instant::now();

        // Healthy start: 10 packets out, 10 replies in
        for _ in 0..10 {
            assert_eq!(
                st.decide_outbound(srv1, &[], t0),
                GatewayDecision::Tunnel(srv1)
            );
            st.record_relay_reply();
        }
        let (_, _, triggered) = st.evaluate_window();
        assert!(!triggered);

        // Mid-match blackout: 55 packets out, 0 replies in -> windowed fail-open triggers!
        for _ in 0..55 {
            assert_eq!(
                st.decide_outbound(srv1, &[], t0),
                GatewayDecision::Tunnel(srv1)
            );
        }
        let (wo, wi, triggered) = st.evaluate_window();
        assert_eq!((wo, wi, triggered), (55, 0, true));
        assert!(st.is_starved_bypass());

        // Match 2 after > 15s idle -> lock rotates cleanly and bypass resets
        let t_next = t0 + Duration::from_secs(20);
        st.update_lock(Some(srv2), t_next);
        assert_eq!(st.locked_server(), Some(srv2));
        assert!(!st.is_starved_bypass());
    }
}
