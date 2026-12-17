//! Active, fail-open Windows ICS Gateway v4 for Xbox (`WinDivertLayer::Forward`).
//!
//! Improvements in v4 (from live v3 telemetry analysis):
//! - **Hot-Standby 2-Relay Failover** (replaces simultaneous dual-IP multipath,
//!   which caused 2x replies and anti-spoof rejection on Fortnite Match 2).
//!   Only ONE relay carries gameplay traffic at a time; the standby relay stays
//!   warm via QUIC + 5s keepalives for instant failover.
//! - **5-minute `(relay, server)` starvation blacklist** prevents `40/0` re-lock loops.
//! - **Per-sequence `KeepaliveTracker`** measures exact `pri_rtt_ms` and `sec_rtt_ms`
//!   separately without cross-relay timestamp collisions.
//! - **Clean Adaptive XOR FEC** (only fed when `w_in > 0 && !starved`).
//! - **Inbound IAT P95 & Stall tracking** (`in_iat_p95_ms`, `in_wStalls`) on
//!   tunneled replies injected to the Xbox.

use std::collections::{HashMap, VecDeque};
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
    /// Explicit primary relay (`--proxy`), or `None` to auto-select best scored relay.
    pub proxy_addr: Option<SocketAddrV4>,
    /// Control plane QUIC port (default 4435).
    pub control_port: u16,
    /// Optional explicit game server to lock onto immediately.
    pub forced_server: Option<SocketAddrV4>,
    /// Base directory for dual-stream `logs/application/` and `logs/network/`.
    pub logs_base: PathBuf,
    /// Keep a 2nd warm standby relay ready for instant hot-failover.
    pub multipath: bool,
    /// Enable adaptive XOR FEC (0% overhead when clean, parity K=4 on real loss).
    pub adaptive_fec: bool,
    /// Stamp DSCP EF (46) on tunnel UDP socket for Wi-Fi WMM priority.
    pub dscp_ef: bool,
}

/// Per-packet routing decision for the Xbox gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayDecision {
    /// Drop original forwarded packet and send payload through the active relay.
    Tunnel(SocketAddrV4),
    /// Re-inject original packet unchanged on native Windows ICS (fail-open).
    ReinjectDirect,
}

/// Tracks in-flight keepalive timestamps keyed by `(seq, relay_addr)` for exact per-relay RTT.
pub struct KeepaliveTracker {
    slots: VecDeque<(u16, SocketAddrV4, Instant)>,
}

impl KeepaliveTracker {
    pub fn new() -> Self {
        Self {
            slots: VecDeque::with_capacity(16),
        }
    }

    pub fn record_sent(&mut self, seq: u16, relay: SocketAddrV4, now: Instant) {
        if self.slots.len() >= 16 {
            self.slots.pop_front();
        }
        self.slots.push_back((seq, relay, now));
    }

    /// Match an inbound keepalive reply by sequence number, returning `(relay, rtt_us)`.
    pub fn match_reply(&mut self, seq: u16, now: Instant) -> Option<(SocketAddrV4, u64)> {
        let pos = self.slots.iter().position(|&(s, _, _)| s == seq)?;
        let (_, relay, sent_at) = self.slots.remove(pos)?;
        Some((
            relay,
            now.saturating_duration_since(sent_at).as_micros() as u64,
        ))
    }
}

impl Default for KeepaliveTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure, unit-testable state machine controlling which Xbox flow is tunneled,
/// with a 5-minute `(relay, server)` starvation blacklist to prevent re-lock loops.
pub struct XboxGatewayState {
    active_relay: SocketAddrV4,
    standby_relay: Option<SocketAddrV4>,
    locked_server: Option<SocketAddrV4>,
    last_locked_activity: Option<Instant>,
    tunneled_out: u64,
    tunneled_in: u64,
    window_out: u64,
    window_in: u64,
    starved_bypass: bool,
    idle_unlock: Duration,
    blacklist_ttl: Duration,
    starved_pairs: HashMap<(SocketAddrV4, SocketAddrV4), Instant>,
}

impl XboxGatewayState {
    pub fn new(
        active_relay: SocketAddrV4,
        standby_relay: Option<SocketAddrV4>,
        forced_server: Option<SocketAddrV4>,
    ) -> Self {
        Self {
            active_relay,
            standby_relay,
            locked_server: forced_server,
            last_locked_activity: forced_server.map(|_| Instant::now()),
            tunneled_out: 0,
            tunneled_in: 0,
            window_out: 0,
            window_in: 0,
            starved_bypass: false,
            idle_unlock: Duration::from_secs(15),
            blacklist_ttl: Duration::from_secs(300),
            starved_pairs: HashMap::new(),
        }
    }

    pub fn active_relay(&self) -> SocketAddrV4 {
        self.active_relay
    }

    pub fn locked_server(&self) -> Option<SocketAddrV4> {
        self.locked_server
    }

    pub fn is_starved_bypass(&self) -> bool {
        self.starved_bypass
    }

    pub fn is_pair_starved(&self, relay: SocketAddrV4, server: SocketAddrV4, now: Instant) -> bool {
        self.starved_pairs
            .get(&(relay, server))
            .map(|&t| now.saturating_duration_since(t) < self.blacklist_ttl)
            .unwrap_or(false)
    }

    pub fn record_relay_reply(&mut self) {
        self.tunneled_in += 1;
        self.window_in += 1;
        self.starved_bypass = false;
    }

    /// Blacklist `(active_relay, server)` and hot-failover to `standby_relay` if available and clean.
    fn trigger_starvation_or_failover(&mut self, server: SocketAddrV4, now: Instant) {
        self.starved_pairs.insert((self.active_relay, server), now);
        if let Some(sec) = self.standby_relay {
            if !self.is_pair_starved(sec, server, now) {
                let prev = self.active_relay;
                self.active_relay = sec;
                self.standby_relay = Some(prev);
                self.tunneled_out = 0;
                self.tunneled_in = 0;
                self.window_out = 0;
                self.window_in = 0;
                self.starved_bypass = false;
                return;
            }
        }
        self.starved_bypass = true;
    }

    /// Evaluate the 10-second window for mid-match relay starvation and reset window counters.
    pub fn evaluate_window(&mut self, now: Instant) -> (u64, u64, bool) {
        let w_out = self.window_out;
        let w_in = self.window_in;
        self.window_out = 0;
        self.window_in = 0;
        if w_out >= 50 && w_in == 0 {
            if let Some(srv) = self.locked_server {
                self.trigger_starvation_or_failover(srv, now);
            } else {
                self.starved_bypass = true;
            }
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
                if !self.is_pair_starved(self.active_relay, srv, now) {
                    self.locked_server = Some(srv);
                    self.last_locked_activity = Some(now);
                    self.starved_bypass = false;
                } else if let Some(sec) = self.standby_relay {
                    if !self.is_pair_starved(sec, srv, now) {
                        let prev = self.active_relay;
                        self.active_relay = sec;
                        self.standby_relay = Some(prev);
                        self.locked_server = Some(srv);
                        self.last_locked_activity = Some(now);
                        self.starved_bypass = false;
                    }
                }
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

        if self.starved_bypass || self.is_pair_starved(self.active_relay, dst, now) {
            return GatewayDecision::ReinjectDirect;
        }

        if let Some(locked) = self.locked_server {
            if dst == locked {
                self.last_locked_activity = Some(now);
                self.tunneled_out += 1;
                self.window_out += 1;
                if self.tunneled_out >= 40 && self.tunneled_in == 0 {
                    self.trigger_starvation_or_failover(locked, now);
                    if self.starved_bypass {
                        return GatewayDecision::ReinjectDirect;
                    }
                }
                return GatewayDecision::Tunnel(locked);
            }
        }

        GatewayDecision::ReinjectDirect
    }
}

/// Run the active fail-open Xbox/ICS gateway v4 on Windows (`WinDivertLayer::Forward`).
#[cfg(all(target_os = "windows", feature = "windivert-redirect"))]
pub fn run_xbox_gateway(config: &XboxGatewayConfig) -> anyhow::Result<()> {
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use windivert_sys::address::WINDIVERT_ADDRESS;
    use windivert_sys::{WinDivertFlags, WinDivertLayer, WinDivertShutdownMode};

    use lightspeed_protocol::fec::{FecEncoder, FecHeader};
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
    use crate::tunnel::adaptive::{AdaptiveConfig, AdaptiveFec};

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

    // 1. Discover & rank all 8 relays concurrently (primary + warm standby)
    let rt = tokio::runtime::Handle::try_current()
        .map_err(|_| anyhow::anyhow!("tokio runtime required for relay discovery"))?;
    let mut ranked_relays: Vec<(SocketAddrV4, f64)> = Vec::new();
    if config.proxy_addr.is_none() || config.multipath {
        let relays = crate::registry::discover_relays(
            crate::registry::DEFAULT_REGISTRY_URL,
            crate::registry::DEFAULT_OPERATOR_PUBKEY_B64,
            config.control_port,
        )
        .unwrap_or_default();
        let weights = ScoringWeights::default();
        tokio::task::block_in_place(|| {
            rt.block_on(async {
                let mut handles = Vec::new();
                for r in relays {
                    if let Ok(addr) = r.addr.parse::<SocketAddrV4>() {
                        let w = weights.clone();
                        handles.push(tokio::spawn(async move {
                            let stats = probe_single_proxy_stats(addr, 5, 1000).await;
                            let sc = score_route(&stats, 0.0, &w, None);
                            (addr, sc.composite_score)
                        }));
                    }
                }
                for h in handles {
                    if let Ok((addr, score)) = h.await {
                        if score > 0.0 {
                            ranked_relays.push((addr, score));
                        }
                    }
                }
            });
        });
        ranked_relays.sort_by(|a, b| b.1.total_cmp(&a.1));
    }

    let primary_relay = if let Some(explicit) = config.proxy_addr {
        explicit
    } else {
        ranked_relays
            .first()
            .map(|(a, _)| *a)
            .ok_or_else(|| anyhow::anyhow!("No reachable LightSpeed relay found; pass --proxy"))?
    };

    let standby_relay: Option<SocketAddrV4> = ranked_relays
        .iter()
        .map(|(a, _)| *a)
        .find(|&a| a != primary_relay);

    crate::session::set_current_proxy(primary_relay);
    #[cfg(feature = "quic")]
    {
        crate::quic::ensure_registration(primary_relay, config.control_port, 1492);
        if let Some(sec) = standby_relay {
            crate::quic::ensure_registration(sec, config.control_port, 1492);
        }
    }

    let mut relay_addrs = vec![*primary_relay.ip()];
    if let Some(sec) = standby_relay {
        relay_addrs.push(*sec.ip());
    }

    let policy = CapturePolicy::ForwardHost {
        host_ip: config.host_ip,
        port_lo: 1024,
        port_hi: 65535,
    };
    let filter = build_capture_filter(policy, &relay_addrs, None);

    println!("Xbox/ICS Active Gateway v4 (Hot-Standby — fail-open on Ctrl+C)");
    println!("  Console IP    : {}", config.host_ip);
    println!("  Xbox IfIdx    : {} (Ethernet)", config.xbox_if_idx);
    println!("  Active Relay  : {primary_relay}");
    if let Some(sec) = standby_relay {
        println!("  Hot-Standby #2: {sec} (warm QUIC + keepalive failover)");
    }
    println!(
        "  Features      : adaptive_fec={} | dscp_ef={} | blacklist_ttl=300s",
        config.adaptive_fec, config.dscp_ef
    );

    app_logger.record(
        AppEventKind::AppStart,
        Some(&format!(
            "xbox_gateway_v4 host={} active={} standby={:?} fec={} dscp={}",
            config.host_ip, primary_relay, standby_relay, config.adaptive_fec, config.dscp_ef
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
    let sock_ref = socket2::SockRef::from(&udp_sock);
    let _ = sock_ref.set_recv_buffer_size(512 * 1024);
    let _ = sock_ref.set_send_buffer_size(512 * 1024);
    if config.dscp_ef {
        let _ = sock_ref.set_tos_v4(46 << 2);
    }

    let udp_recv = udp_sock.try_clone()?;

    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(rt_h) = tokio::runtime::Handle::try_current() {
        let stop_sig = Arc::clone(&stop);
        let h1 = Arc::clone(&wd_divert);
        let h2 = Arc::clone(&wd_inject);
        rt_h.spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop_sig.store(true, Ordering::Relaxed);
                let _ = h1.shutdown(WinDivertShutdownMode::Both);
                let _ = h2.shutdown(WinDivertShutdownMode::Both);
            }
        });
    }

    let state = Arc::new(Mutex::new(XboxGatewayState::new(
        primary_relay,
        standby_relay,
        config.forced_server,
    )));
    let ka_tracker = Arc::new(Mutex::new(KeepaliveTracker::new()));
    let tunneled_in_count = Arc::new(AtomicU64::new(0));
    let pri_rtt_us = Arc::new(AtomicU64::new(0));
    let sec_rtt_us = Arc::new(AtomicU64::new(0));
    let in_window_stalls = Arc::new(AtomicU64::new(0));
    let in_iat_ring: Arc<Mutex<VecDeque<f64>>> = Arc::new(Mutex::new(VecDeque::with_capacity(256)));

    // Inbound relay -> Xbox Ethernet injection thread
    let stop_in = Arc::clone(&stop);
    let wd_inj_in = Arc::clone(&wd_inject);
    let state_in = Arc::clone(&state);
    let ka_in = Arc::clone(&ka_tracker);
    let in_count_bg = Arc::clone(&tunneled_in_count);
    let pri_rtt_bg = Arc::clone(&pri_rtt_us);
    let sec_rtt_bg = Arc::clone(&sec_rtt_us);
    let stalls_bg = Arc::clone(&in_window_stalls);
    let iat_bg = Arc::clone(&in_iat_ring);
    let xbox_if = config.xbox_if_idx;
    let host_ip = config.host_ip;

    let inbound_thread = std::thread::spawn(move || {
        let mut rbuf = [0u8; 2048];
        let mut last_game_pkt: Option<Instant> = None;
        while !stop_in.load(Ordering::Relaxed) {
            if let Ok((n, _from)) = udp_recv.recv_from(&mut rbuf) {
                let now = Instant::now();
                if let Ok((hdr, payload)) = TunnelHeader::decode_with_payload(&rbuf[..n]) {
                    if hdr.is_keepalive() {
                        if let Ok(mut tr) = ka_in.lock() {
                            if let Some((relay, rtt_us)) = tr.match_reply(hdr.sequence, now) {
                                if relay == primary_relay {
                                    pri_rtt_bg.store(rtt_us, Ordering::Relaxed);
                                } else {
                                    sec_rtt_bg.store(rtt_us, Ordering::Relaxed);
                                }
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
                        if let Some(prev) = last_game_pkt {
                            let gap_ms = now.saturating_duration_since(prev).as_secs_f64() * 1000.0;
                            if gap_ms > 150.0 {
                                stalls_bg.fetch_add(1, Ordering::Relaxed);
                            }
                            if let Ok(mut ring) = iat_bg.lock() {
                                if ring.len() >= 256 {
                                    ring.pop_front();
                                }
                                ring.push_back(gap_ms);
                            }
                        }
                        last_game_pkt = Some(now);
                        if let Ok(mut st) = state_in.lock() {
                            st.record_relay_reply();
                        }
                    }
                }
            }
        }
    });

    let mut agg = FlowAggregator::new(config.host_ip);
    let mut fec_enc = FecEncoder::new(4);
    let mut adaptive_fec = AdaptiveFec::new(AdaptiveConfig {
        enabled: config.adaptive_fec,
        ..AdaptiveConfig::default()
    });
    let mut buf = vec![0u8; 65535];
    let mut seq: u16 = 0;
    let mut ka_seq: u16 = 1000;
    let mut last_log = Instant::now();
    let mut last_keepalive = Instant::now() - Duration::from_secs(5);
    let mut tunneled_out: u64 = 0;
    let mut fec_parity_sent: u64 = 0;
    let mut reinjected_direct: u64 = 0;

    while !stop.load(Ordering::Relaxed) {
        let now_ka = Instant::now();
        if now_ka.saturating_duration_since(last_keepalive) >= Duration::from_secs(5) {
            last_keepalive = now_ka;
            let ts_us = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros() as u32;

            ka_seq = ka_seq.wrapping_add(1);
            let ka_pri = TunnelHeader::keepalive(ka_seq, ts_us)
                .with_session_token(active_relay_token(primary_relay))
                .encode_to_array();
            if let Ok(mut tr) = ka_tracker.lock() {
                tr.record_sent(ka_seq, primary_relay, now_ka);
            }
            let _ = udp_sock.send_to(&ka_pri, primary_relay);

            if let Some(sec) = standby_relay {
                ka_seq = ka_seq.wrapping_add(1);
                let ka_sec = TunnelHeader::keepalive(ka_seq, ts_us)
                    .with_session_token(active_relay_token(sec))
                    .encode_to_array();
                if let Ok(mut tr) = ka_tracker.lock() {
                    tr.record_sent(ka_seq, sec, now_ka);
                }
                let _ = udp_sock.send_to(&ka_sec, sec);
            }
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
                    let (dec, current_relay) = {
                        let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
                        st.update_lock(candidate, now);
                        let d = st.decide_outbound(dst, &relay_addrs, now);
                        (d, st.active_relay())
                    };
                    if matches!(dec, GatewayDecision::Tunnel(_)) {
                        seq = seq.wrapping_add(1);
                        let ts_us = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_micros() as u32;
                        let token = active_relay_token(current_relay);

                        let sent_ok = if adaptive_fec.parity_ratio() > 0.0 {
                            let block_id = fec_enc.block_id();
                            let idx = fec_enc.current_index();
                            let fec_hdr =
                                FecHeader::data(block_id, idx, fec_enc.k_size()).encode_to_array();
                            let mut body = Vec::with_capacity(fec_hdr.len() + payload.len());
                            body.extend_from_slice(&fec_hdr);
                            body.extend_from_slice(payload);
                            let pkt = TunnelHeader::new_fec(seq, ts_us, src, dst)
                                .with_session_token(token)
                                .encode_with_payload(&body);
                            let ok = udp_sock.send_to(&pkt, current_relay).is_ok();
                            if let Some(parity) = fec_enc.add_packet(payload) {
                                seq = seq.wrapping_add(1);
                                let p_hdr =
                                    FecHeader::parity(block_id, fec_enc.k_size()).encode_to_array();
                                let mut p_body = Vec::with_capacity(p_hdr.len() + parity.len());
                                p_body.extend_from_slice(&p_hdr);
                                p_body.extend_from_slice(&parity);
                                let p_pkt = TunnelHeader::new_fec(seq, ts_us, src, dst)
                                    .with_session_token(token)
                                    .encode_with_payload(&p_body);
                                if udp_sock.send_to(&p_pkt, current_relay).is_ok() {
                                    fec_parity_sent += 1;
                                }
                            }
                            ok
                        } else {
                            let pkt = TunnelHeader::new(seq, ts_us, src, dst)
                                .with_session_token(token)
                                .encode_with_payload(payload);
                            udp_sock.send_to(&pkt, current_relay).is_ok()
                        };

                        if sent_ok {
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
                    let (locked, active_r, starved, w_out, w_in) = {
                        let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
                        let (wo, wi, _) = st.evaluate_window(now);
                        (
                            st.locked_server(),
                            st.active_relay(),
                            st.is_starved_bypass(),
                            wo,
                            wi,
                        )
                    };
                    let w_ratio = if w_out > 0 {
                        w_in as f64 / w_out as f64
                    } else {
                        0.0
                    };
                    let w_stalls = in_window_stalls.swap(0, Ordering::Relaxed);
                    let in_iat_p95 = {
                        let ring = in_iat_ring.lock().unwrap_or_else(|p| p.into_inner());
                        if ring.is_empty() {
                            0.0
                        } else {
                            let mut s: Vec<f64> = ring.iter().copied().collect();
                            s.sort_by(|a, b| a.total_cmp(b));
                            let idx = ((0.95) * (s.len() - 1) as f64).round() as usize;
                            s[idx.min(s.len() - 1)]
                        }
                    };

                    // Feed AdaptiveFec ONLY on active bidirectional flows (never on starved bypass)
                    if w_out >= 30 && w_in > 0 && !starved {
                        let est_loss_pct = ((1.0 - w_ratio).max(0.0) * 100.0).min(100.0);
                        adaptive_fec.observe_sample(est_loss_pct, in_iat_p95 as f32);
                    }

                    let pri_ms = pri_rtt_us.load(Ordering::Relaxed) as f64 / 1000.0;
                    let sec_ms = sec_rtt_us.load(Ordering::Relaxed) as f64 / 1000.0;
                    let active_rtt_ms = if active_r == primary_relay {
                        pri_ms
                    } else {
                        sec_ms
                    };
                    let token_ok = active_relay_token(active_r) != 0;

                    println!(
                        "[gateway-v4] relay={active_r} locked={:?} | wOut={w_out} wIn={w_in} ratio={:.0}% | priRtt={pri_ms:.1}ms secRtt={sec_ms:.1}ms | inP95={in_iat_p95:.1}ms wStalls={w_stalls} fec={fec_parity_sent} starved={starved}",
                        locked,
                        w_ratio * 100.0
                    );

                    app_logger.record(
                        AppEventKind::ResourceSample,
                        Some("xbox_gateway_v4_tick"),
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
                            "gateway-v4(active={},priRtt={:.1},secRtt={:.1},wOut={},wIn={},ratio={:.2},inP95={:.1},wStalls={},fec={},token={},starved={})",
                            active_r, pri_ms, sec_ms, w_out, w_in, w_ratio, in_iat_p95, w_stalls, fec_parity_sent, token_ok, starved
                        ),
                        protocol: "UDP".into(),
                        rtt: if active_rtt_ms > 0.0 {
                            Some(RttSummary {
                                min_ms: active_rtt_ms,
                                avg_ms: active_rtt_ms,
                                median_ms: active_rtt_ms,
                                p90_ms: active_rtt_ms,
                                p95_ms: active_rtt_ms,
                                max_ms: active_rtt_ms,
                            })
                        } else {
                            None
                        },
                        jitter_ms: in_iat_p95,
                        packet_loss_percent: 0.0,
                        test_duration_ms: 10_000,
                        packets_sent: w_out,
                        packets_received: w_in,
                        connect_time_ms: None,
                        route_status: if starved {
                            RouteStatusLabel::Unstable
                        } else if w_out == 0 {
                            RouteStatusLabel::Stable
                        } else if w_ratio >= 0.6 && w_stalls == 0 {
                            RouteStatusLabel::Optimal
                        } else if w_in > 0 {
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
            "xbox_gateway_v4_stop tunneled_out={tunneled_out} tunneled_in={} fec_parity={fec_parity_sent} direct={reinjected_direct}",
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
        let pri = SocketAddrV4::new(Ipv4Addr::new(65, 20, 99, 61), 4434);
        let srv = SocketAddrV4::new(Ipv4Addr::new(18, 168, 53, 149), 9039);
        let mut st = XboxGatewayState::new(pri, None, Some(srv));
        let now = Instant::now();
        let relays = [*pri.ip()];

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
            st.decide_outbound(srv, &relays, now),
            GatewayDecision::Tunnel(srv)
        );
    }

    #[test]
    fn starvation_blacklists_pair_and_fails_over_to_standby_without_relock_loop() {
        let pri = SocketAddrV4::new(Ipv4Addr::new(65, 20, 99, 61), 4434);
        let sec = SocketAddrV4::new(Ipv4Addr::new(95, 179, 164, 138), 4434);
        let srv = SocketAddrV4::new(Ipv4Addr::new(18, 170, 211, 115), 9033);
        let mut st = XboxGatewayState::new(pri, Some(sec), Some(srv));
        let t0 = Instant::now();

        // 40 unanswered packets on primary -> blacklists (pri, srv) and hot-switches to sec!
        for _ in 0..40 {
            let _ = st.decide_outbound(srv, &[], t0);
        }
        assert!(st.is_pair_starved(pri, srv, t0));
        assert_eq!(st.active_relay(), sec);
        assert!(!st.is_starved_bypass());

        // 40 unanswered packets on standby too -> both blacklisted -> clean direct ICS bypass!
        for _ in 0..40 {
            let _ = st.decide_outbound(srv, &[], t0);
        }
        assert!(st.is_pair_starved(sec, srv, t0));
        assert!(st.is_starved_bypass());

        // 20 seconds later: idle unlock runs, but MUST NOT re-lock the blacklisted server!
        let t_later = t0 + Duration::from_secs(20);
        st.update_lock(Some(srv), t_later);
        assert_eq!(st.locked_server(), None);
    }

    #[test]
    fn keepalive_tracker_matches_exact_seq_per_relay() {
        let pri = SocketAddrV4::new(Ipv4Addr::new(65, 20, 99, 61), 4434);
        let sec = SocketAddrV4::new(Ipv4Addr::new(95, 179, 164, 138), 4434);
        let mut tr = KeepaliveTracker::new();
        let t0 = Instant::now();

        tr.record_sent(1001, pri, t0);
        tr.record_sent(1002, sec, t0 + Duration::from_millis(5));

        let (r2, rtt2) = tr
            .match_reply(1002, t0 + Duration::from_millis(125))
            .unwrap();
        assert_eq!(r2, sec);
        assert!(rtt2 >= 119_000 && rtt2 <= 125_000);

        let (r1, rtt1) = tr
            .match_reply(1001, t0 + Duration::from_millis(95))
            .unwrap();
        assert_eq!(r1, pri);
        assert!(rtt1 >= 94_000 && rtt1 <= 96_000);
    }
}
