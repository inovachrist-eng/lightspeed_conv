//! Passive read-only capture on `WinDivertLayer::Forward` for Xbox / ICS
//! with expert network diagnostics and dual-stream JSONL telemetry.
//!
//! Observes forwarded traffic (e.g. Xbox at `192.168.137.32` traversing Windows
//! ICS) **without dropping or modifying any packet** (`WinDivertFlags::SNIFF`).
//! Collects:
//! - WinDivert `if_idx` / `sub_if_idx` (NIC indices for active injection planning)
//! - IPv4 `ttl`, `ttl_changes` (detects mid-match ISP BGP route shifts) and `dscp`
//! - Bounded per-flow Inter-Arrival Time (IAT) distribution (`iat_avg_ms`,
//!   `iat_p95_ms`, `iat_max_ms`) and `stalls_gt_150ms` (micro-freeze / loss proxy)
//! - `PrimaryGameUdp` vs `SecondaryGameUdp` vs `XboxInfra` vs `Other`
//! - Bidirectional flow pairing (`return_ratio`)
//! - Live 10-second time-series windows to `logs/network/` + `logs/application/`
//! - Non-blocking Direct vs LightSpeed relay comparison on the detected game server.

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::Serialize;

use super::process_scanner::is_public_ipv4;
use crate::logging::rotation::utc_timestamp_rfc3339;

/// Infrastructure ports that must NEVER be redirected for an Xbox behind ICS:
/// DNS (53), DHCP (67/68), NetBIOS (137-139), SSDP (1900), Xbox Live (3074),
/// Teredo (3544), mDNS (5353).
pub const XBOX_INFRA_DENYLIST_PORTS: [u16; 10] =
    [53, 67, 68, 137, 138, 139, 1900, 3074, 3544, 5353];

/// Bounded IAT ring capacity per flow (keeps memory O(1) per flow).
const IAT_RING_CAPACITY: usize = 256;

/// Inter-packet gap threshold (ms) counted as a micro-freeze / stall on a game flow.
const STALL_THRESHOLD_MS: f64 = 150.0;

/// Configuration for a passive `Forward` sniff session.
#[derive(Debug, Clone)]
pub struct ForwardSniffConfig {
    /// IPv4 address of the console behind Windows ICS (e.g. `192.168.137.32`).
    pub host_ip: Ipv4Addr,
    /// Local Wi-Fi router / uplink gateway IP (e.g. `192.168.1.1`) for isolating Wi-Fi vs ISP spikes.
    pub gateway_ip: Ipv4Addr,
    /// Capture duration in seconds (`0` = indefinite until `Ctrl+C`).
    pub duration_secs: u64,
    /// Optional Windows interface index (`ifIdx`) to narrow the filter.
    pub if_idx: Option<u32>,
    /// Optional JSONL file to append final flow summaries (`xbox-sniff.jsonl`).
    pub output_jsonl: Option<PathBuf>,
}

impl Default for ForwardSniffConfig {
    fn default() -> Self {
        Self {
            host_ip: Ipv4Addr::new(192, 168, 137, 32),
            gateway_ip: Ipv4Addr::new(192, 168, 1, 1),
            duration_secs: 0,
            if_idx: None,
            output_jsonl: None,
        }
    }
}

/// Build a read-only WinDivert filter for `WinDivertLayer::Forward`.
pub fn build_forward_sniff_filter(host_ip: Ipv4Addr, if_idx: Option<u32>) -> String {
    let base = format!("(ip.SrcAddr == {host_ip} or ip.DstAddr == {host_ip})");
    match if_idx {
        Some(idx) => format!("{base} and ifIdx == {idx}"),
        None => base,
    }
}

/// Transport protocol parsed from an IPv4 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum IpProto {
    Udp,
    Tcp,
}

/// Metadata extracted from a raw IPv4 packet (+ WinDivert interface indices).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    pub proto: IpProto,
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
    pub payload_len: usize,
    pub ip_ttl: u8,
    pub ip_dscp: u8,
    pub if_idx: u32,
    pub sub_if_idx: u32,
}

/// Parse IPv4 + UDP/TCP header metadata from a raw IPv4 packet.
///
/// Validates IHL >= 20 and transport header bounds; returns `None` for
/// non-IPv4, unsupported protocols, or truncated packets.
pub fn parse_ipv4_packet_meta(raw: &[u8]) -> Option<PacketMeta> {
    if raw.len() < 20 || (raw[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(raw[0] & 0x0f) * 4;
    if ihl < 20 || raw.len() < ihl {
        return None;
    }
    let ip_dscp = raw[1] >> 2;
    let ip_ttl = raw[8];
    let src_ip = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
    let dst_ip = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);

    match raw[9] {
        17 => {
            if raw.len() < ihl + 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([raw[ihl], raw[ihl + 1]]);
            let dst_port = u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]);
            Some(PacketMeta {
                proto: IpProto::Udp,
                src: SocketAddrV4::new(src_ip, src_port),
                dst: SocketAddrV4::new(dst_ip, dst_port),
                payload_len: raw.len() - (ihl + 8),
                ip_ttl,
                ip_dscp,
                if_idx: 0,
                sub_if_idx: 0,
            })
        }
        6 => {
            if raw.len() < ihl + 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([raw[ihl], raw[ihl + 1]]);
            let dst_port = u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]);
            let data_offset = usize::from(raw[ihl + 12] >> 4) * 4;
            if data_offset < 20 || raw.len() < ihl + data_offset {
                return None;
            }
            Some(PacketMeta {
                proto: IpProto::Tcp,
                src: SocketAddrV4::new(src_ip, src_port),
                dst: SocketAddrV4::new(dst_ip, dst_port),
                payload_len: raw.len() - (ihl + data_offset),
                ip_ttl,
                ip_dscp,
                if_idx: 0,
                sub_if_idx: 0,
            })
        }
        _ => None,
    }
}

/// Classification of an observed Xbox flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowClass {
    /// Xbox Live / Teredo / DNS / DHCP / LAN infrastructure — never tunnel.
    XboxInfra,
    /// Primary real-time gameplay UDP flow (e.g. Fortnite 30–60 Hz, >= 15 pps, >= 100 pkts).
    PrimaryGameUdp,
    /// Secondary game UDP flow (e.g. beacon/voice ~5–15 pps).
    SecondaryGameUdp,
    /// Other traffic (TCP downloads/HTTPS, low-rate UDP, etc.).
    Other,
}

/// Detailed expert summary of one aggregated flow.
#[derive(Debug, Clone, Serialize)]
pub struct FlowSummary {
    pub proto: IpProto,
    pub src: String,
    pub dst: String,
    pub packets: u64,
    pub bytes: u64,
    pub min_payload: usize,
    pub max_payload: usize,
    pub avg_payload: f64,
    pub pps: f64,
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub ttl: u8,
    pub ttl_changes: u32,
    pub dscp: u8,
    pub iat_avg_ms: f64,
    pub iat_p95_ms: f64,
    pub iat_max_ms: f64,
    pub stalls_gt_150ms: u64,
    /// Packets arriving < 2 ms right after a > 150 ms stall (bufferbloat queueing signature).
    pub burst_after_stall: u64,
    /// Packets with payload >= 1350 bytes (MTU headroom warning).
    pub near_mtu_packets: u64,
    pub first_seen_utc: String,
    pub last_seen_utc: String,
    pub class: FlowClass,
}

/// Bidirectional pairing of a primary game UDP flow (outbound + inbound).
#[derive(Debug, Clone, Serialize)]
pub struct PairedGameFlow {
    pub console_port: u16,
    pub remote: SocketAddrV4,
    pub out_packets: u64,
    pub in_packets: u64,
    pub return_ratio: f64,
    pub out_if_idx: u32,
    pub in_if_idx: u32,
    pub in_iat_p95_ms: f64,
    pub in_max_gap_ms: f64,
    pub in_stalls_gt_150ms: u64,
    pub in_window_stalls_gt_150ms: u64,
    pub in_window_burst_after_stall: u64,
    pub in_ttl: u8,
    pub in_ttl_changes: u32,
    pub active_recently: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowId {
    proto: IpProto,
    src: SocketAddrV4,
    dst: SocketAddrV4,
}

struct FlowAcc {
    packets: u64,
    bytes: u64,
    min_payload: usize,
    max_payload: usize,
    if_idx: u32,
    sub_if_idx: u32,
    last_ttl: u8,
    ttl_changes: u32,
    dscp: u8,
    iat_ms: VecDeque<f64>,
    iat_max_ms: f64,
    stalls_gt_150ms: u64,
    window_stalls_gt_150ms: u64,
    last_was_stall: bool,
    burst_after_stall: u64,
    window_burst_after_stall: u64,
    near_mtu_packets: u64,
    first_seen: Instant,
    last_seen: Instant,
    first_seen_utc: String,
    last_seen_utc: String,
}

/// Aggregates passive packet observations into per-flow expert summaries.
pub struct FlowAggregator {
    host_ip: Ipv4Addr,
    flows: HashMap<FlowId, FlowAcc>,
}

impl FlowAggregator {
    pub fn new(host_ip: Ipv4Addr) -> Self {
        Self {
            host_ip,
            flows: HashMap::new(),
        }
    }

    pub fn observe(&mut self, meta: PacketMeta, now: Instant) {
        let key = FlowId {
            proto: meta.proto,
            src: meta.src,
            dst: meta.dst,
        };
        let entry = self.flows.entry(key).or_insert_with(|| {
            let utc = utc_timestamp_rfc3339();
            FlowAcc {
                packets: 0,
                bytes: 0,
                min_payload: meta.payload_len,
                max_payload: meta.payload_len,
                if_idx: meta.if_idx,
                sub_if_idx: meta.sub_if_idx,
                last_ttl: meta.ip_ttl,
                ttl_changes: 0,
                dscp: meta.ip_dscp,
                iat_ms: VecDeque::with_capacity(IAT_RING_CAPACITY),
                iat_max_ms: 0.0,
                stalls_gt_150ms: 0,
                window_stalls_gt_150ms: 0,
                last_was_stall: false,
                burst_after_stall: 0,
                window_burst_after_stall: 0,
                near_mtu_packets: 0,
                first_seen: now,
                last_seen: now,
                first_seen_utc: utc.clone(),
                last_seen_utc: utc,
            }
        });

        if entry.packets > 0 {
            let gap_ms = now.saturating_duration_since(entry.last_seen).as_secs_f64() * 1000.0;
            if entry.iat_ms.len() >= IAT_RING_CAPACITY {
                entry.iat_ms.pop_front();
            }
            entry.iat_ms.push_back(gap_ms);
            if gap_ms > entry.iat_max_ms {
                entry.iat_max_ms = gap_ms;
            }
            if gap_ms > STALL_THRESHOLD_MS {
                entry.stalls_gt_150ms += 1;
                entry.window_stalls_gt_150ms += 1;
                entry.last_was_stall = true;
            } else {
                if entry.last_was_stall && gap_ms < 2.0 {
                    entry.burst_after_stall += 1;
                    entry.window_burst_after_stall += 1;
                }
                entry.last_was_stall = false;
            }
            if meta.ip_ttl != entry.last_ttl {
                entry.ttl_changes += 1;
                entry.last_ttl = meta.ip_ttl;
            }
        }

        if meta.payload_len >= 1350 {
            entry.near_mtu_packets += 1;
        }

        entry.packets += 1;
        entry.bytes += meta.payload_len as u64;
        entry.min_payload = entry.min_payload.min(meta.payload_len);
        entry.max_payload = entry.max_payload.max(meta.payload_len);
        if meta.if_idx != 0 {
            entry.if_idx = meta.if_idx;
            entry.sub_if_idx = meta.sub_if_idx;
        }
        entry.dscp = meta.ip_dscp;
        entry.last_seen = now;
        entry.last_seen_utc = utc_timestamp_rfc3339();
    }

    /// Classify flows and return all flows sorted by packet count descending.
    pub fn summarize(&self) -> Vec<FlowSummary> {
        let mut out: Vec<FlowSummary> = self
            .flows
            .iter()
            .map(|(id, acc)| {
                let elapsed = acc
                    .last_seen
                    .saturating_duration_since(acc.first_seen)
                    .as_secs_f64()
                    .max(1.0);
                let pps = acc.packets as f64 / elapsed;
                let avg_payload = if acc.packets > 0 {
                    acc.bytes as f64 / acc.packets as f64
                } else {
                    0.0
                };
                let remote = if *id.src.ip() == self.host_ip {
                    id.dst
                } else {
                    id.src
                };
                let class = classify_flow(id.proto, remote, acc.packets, pps, avg_payload);
                let (iat_avg_ms, iat_p95_ms) = iat_stats(&acc.iat_ms);
                FlowSummary {
                    proto: id.proto,
                    src: id.src.to_string(),
                    dst: id.dst.to_string(),
                    packets: acc.packets,
                    bytes: acc.bytes,
                    min_payload: acc.min_payload,
                    max_payload: acc.max_payload,
                    avg_payload,
                    pps,
                    if_idx: acc.if_idx,
                    sub_if_idx: acc.sub_if_idx,
                    ttl: acc.last_ttl,
                    ttl_changes: acc.ttl_changes,
                    dscp: acc.dscp,
                    iat_avg_ms,
                    iat_p95_ms,
                    iat_max_ms: acc.iat_max_ms,
                    stalls_gt_150ms: acc.stalls_gt_150ms,
                    burst_after_stall: acc.burst_after_stall,
                    near_mtu_packets: acc.near_mtu_packets,
                    first_seen_utc: acc.first_seen_utc.clone(),
                    last_seen_utc: acc.last_seen_utc.clone(),
                    class,
                }
            })
            .collect();
        out.sort_by(|a, b| b.packets.cmp(&a.packets));
        out
    }

    /// Reset per-10s window counters after logging a tick.
    pub fn reset_window_counters(&mut self) {
        for acc in self.flows.values_mut() {
            acc.window_stalls_gt_150ms = 0;
            acc.window_burst_after_stall = 0;
        }
    }

    /// Pair outbound & inbound directions of `PrimaryGameUdp` flows, sorting
    /// **recently active** flows (< 15 s) first so Match 2 replaces Match 1 automatically.
    pub fn pair_primary_flows(&self) -> Vec<PairedGameFlow> {
        let now = Instant::now();
        let active_cutoff = Duration::from_secs(15);
        let mut pairs: HashMap<(u16, SocketAddrV4), PairedGameFlow> = HashMap::new();
        for (id, acc) in &self.flows {
            if id.proto != IpProto::Udp {
                continue;
            }
            let elapsed = acc
                .last_seen
                .saturating_duration_since(acc.first_seen)
                .as_secs_f64()
                .max(1.0);
            let pps = acc.packets as f64 / elapsed;
            let avg_payload = acc.bytes as f64 / acc.packets.max(1) as f64;
            let is_outbound = *id.src.ip() == self.host_ip;
            let (console_port, remote) = if is_outbound {
                (id.src.port(), id.dst)
            } else {
                (id.dst.port(), id.src)
            };
            if classify_flow(id.proto, remote, acc.packets, pps, avg_payload)
                != FlowClass::PrimaryGameUdp
            {
                continue;
            }
            let is_recent = now.saturating_duration_since(acc.last_seen) <= active_cutoff;
            let entry = pairs
                .entry((console_port, remote))
                .or_insert(PairedGameFlow {
                    console_port,
                    remote,
                    out_packets: 0,
                    in_packets: 0,
                    return_ratio: 0.0,
                    out_if_idx: 0,
                    in_if_idx: 0,
                    in_iat_p95_ms: 0.0,
                    in_max_gap_ms: 0.0,
                    in_stalls_gt_150ms: 0,
                    in_window_stalls_gt_150ms: 0,
                    in_window_burst_after_stall: 0,
                    in_ttl: 0,
                    in_ttl_changes: 0,
                    active_recently: false,
                });
            entry.active_recently |= is_recent;
            if is_outbound {
                entry.out_packets = acc.packets;
                entry.out_if_idx = acc.if_idx;
            } else {
                let (_, p95) = iat_stats(&acc.iat_ms);
                entry.in_packets = acc.packets;
                entry.in_if_idx = acc.if_idx;
                entry.in_iat_p95_ms = p95;
                entry.in_max_gap_ms = acc.iat_max_ms;
                entry.in_stalls_gt_150ms = acc.stalls_gt_150ms;
                entry.in_window_stalls_gt_150ms = acc.window_stalls_gt_150ms;
                entry.in_window_burst_after_stall = acc.window_burst_after_stall;
                entry.in_ttl = acc.last_ttl;
                entry.in_ttl_changes = acc.ttl_changes;
            }
        }
        let mut out: Vec<PairedGameFlow> = pairs
            .into_values()
            .map(|mut p| {
                p.return_ratio = if p.out_packets > 0 {
                    p.in_packets as f64 / p.out_packets as f64
                } else {
                    0.0
                };
                p
            })
            .collect();
        out.sort_by(|a, b| {
            b.active_recently
                .cmp(&a.active_recently)
                .then_with(|| b.out_packets.cmp(&a.out_packets))
        });
        out
    }
}

fn iat_stats(ring: &VecDeque<f64>) -> (f64, f64) {
    if ring.is_empty() {
        return (0.0, 0.0);
    }
    let sum: f64 = ring.iter().sum();
    let avg = sum / ring.len() as f64;
    let mut sorted: Vec<f64> = ring.iter().copied().collect();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = ((0.95) * (sorted.len() - 1) as f64).round() as usize;
    (avg, sorted[idx.min(sorted.len() - 1)])
}

/// Classify a flow based on remote endpoint, protocol, packet count, rate, and size.
pub fn classify_flow(
    proto: IpProto,
    remote: SocketAddrV4,
    packets: u64,
    pps: f64,
    avg_payload: f64,
) -> FlowClass {
    if !is_public_ipv4(*remote.ip()) || XBOX_INFRA_DENYLIST_PORTS.contains(&remote.port()) {
        return FlowClass::XboxInfra;
    }
    if proto == IpProto::Udp && remote.port() >= 1024 {
        if pps >= 15.0 && packets >= 100 && (60.0..=1200.0).contains(&avg_payload) {
            return FlowClass::PrimaryGameUdp;
        }
        if pps >= 5.0 && (30.0..=1400.0).contains(&avg_payload) {
            return FlowClass::SecondaryGameUdp;
        }
    }
    FlowClass::Other
}

/// Run a passive read-only `Forward` sniff session on Windows with dual-stream
/// JSONL logging (`logs/application/` + `logs/network/`) and live Direct vs Relay
/// comparison on the detected primary game server.
#[cfg(all(target_os = "windows", feature = "windivert-redirect"))]
pub fn run_forward_sniff(config: &ForwardSniffConfig) -> anyhow::Result<Vec<FlowSummary>> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use windivert_sys::{WinDivertFlags, WinDivertLayer, WinDivertShutdownMode};

    use super::windivert_handle::OwnedHandle;
    use crate::logging::{
        generate_session_id, AppEventKind, AppLogger, NetTelemetryLogger, NetworkEventKind,
        NetworkTelemetryRecord, RouteStatusLabel, RttSummary, SCHEMA_VERSION,
    };

    let logs_base = config
        .output_jsonl
        .as_ref()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("logs"));

    let session_id = generate_session_id();
    let app_logger = AppLogger::new(
        &logs_base,
        session_id.clone(),
        true,
        true,
        5 * 1024 * 1024,
        10,
    );
    let net_logger = Arc::new(NetTelemetryLogger::new(
        &logs_base,
        session_id.clone(),
        true,
        5 * 1024 * 1024,
        10,
    ));

    let filter = build_forward_sniff_filter(config.host_ip, config.if_idx);
    app_logger.record(
        AppEventKind::AppStart,
        Some(&format!(
            "xbox_sniff host={} filter={}",
            config.host_ip, filter
        )),
        None,
    );

    let handle = Arc::new(
        OwnedHandle::open(
            &filter,
            WinDivertLayer::Forward,
            0,
            WinDivertFlags::new().set_sniff(),
        )
        .map_err(|e| {
            app_logger.record(
                AppEventKind::OperationError,
                Some(&format!("WinDivert Forward open failed: {e}")),
                None,
            );
            anyhow::anyhow!("Failed to open WinDivert Forward sniff handle: {e}")
        })?,
    );

    let stop = Arc::new(AtomicBool::new(false));
    let rt_handle = tokio::runtime::Handle::try_current().ok();

    if let Some(ref rt) = rt_handle {
        let stop_sig = Arc::clone(&stop);
        let handle_sig = Arc::clone(&handle);
        rt.spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop_sig.store(true, Ordering::Relaxed);
                let _ = handle_sig.shutdown(WinDivertShutdownMode::Recv);
            }
        });
    }

    let timer_thread = if config.duration_secs > 0 {
        let stop_timer = Arc::clone(&stop);
        let handle_timer = Arc::clone(&handle);
        let duration = Duration::from_secs(config.duration_secs);
        Some(std::thread::spawn(move || {
            std::thread::sleep(duration);
            stop_timer.store(true, Ordering::Relaxed);
            let _ = handle_timer.shutdown(WinDivertShutdownMode::Recv);
        }))
    } else {
        None
    };

    let mut agg = FlowAggregator::new(config.host_ip);
    let mut buf = vec![0u8; 65535];
    let mut last_report = Instant::now();
    let mut last_probe_at: Option<Instant> = None;

    while !stop.load(Ordering::Relaxed) {
        match handle.recv(&mut buf) {
            Ok((len, addr)) => {
                let now = Instant::now();
                if let Some(mut meta) = parse_ipv4_packet_meta(&buf[..len]) {
                    let net_data = unsafe { addr.union_field.Network };
                    meta.if_idx = net_data.interface_id;
                    meta.sub_if_idx = net_data.subinterface_id;
                    agg.observe(meta, now);
                }
                if now.saturating_duration_since(last_report) >= Duration::from_secs(10) {
                    last_report = now;
                    app_logger.record(AppEventKind::ResourceSample, Some("xbox_sniff_tick"), None);

                    let top = agg.summarize();
                    let paired = agg.pair_primary_flows();
                    println!("[live] {} flows observed (top 5):", top.len());
                    for s in top.iter().take(5) {
                        println!(
                            "  {:?} {} -> {} | pkts={} pps={:.1} avg={}B if={} ttl={}(Δ{}) iatP95={:.1}ms stalls={} class={:?}",
                            s.proto,
                            s.src,
                            s.dst,
                            s.packets,
                            s.pps,
                            s.avg_payload as u64,
                            s.if_idx,
                            s.ttl,
                            s.ttl_changes,
                            s.iat_p95_ms,
                            s.stalls_gt_150ms,
                            s.class
                        );
                    }

                    if let Some(primary) = paired.first() {
                        let status = if primary.in_window_stalls_gt_150ms >= 3
                            || primary.in_iat_p95_ms > 80.0
                        {
                            RouteStatusLabel::Unstable
                        } else if primary.in_window_stalls_gt_150ms >= 1
                            || primary.in_iat_p95_ms > 50.0
                        {
                            RouteStatusLabel::Degraded
                        } else {
                            RouteStatusLabel::Stable
                        };
                        net_logger.record(NetworkTelemetryRecord {
                            schema_version: SCHEMA_VERSION,
                            timestamp: String::new(),
                            session_id: String::new(),
                            event: NetworkEventKind::RouteTest,
                            destination: primary.remote.to_string(),
                            server_tested: primary.remote.ip().to_string(),
                            route_used: format!(
                                "direct-ics(out_if={},in_if={},ttl={},dTTL={},ratio={:.2},wStalls={},wBurst={})",
                                primary.out_if_idx,
                                primary.in_if_idx,
                                primary.in_ttl,
                                primary.in_ttl_changes,
                                primary.return_ratio,
                                primary.in_window_stalls_gt_150ms,
                                primary.in_window_burst_after_stall
                            ),
                            protocol: "UDP".into(),
                            rtt: Some(RttSummary {
                                min_ms: 0.0,
                                avg_ms: primary.in_iat_p95_ms,
                                median_ms: primary.in_iat_p95_ms,
                                p90_ms: primary.in_iat_p95_ms,
                                p95_ms: primary.in_iat_p95_ms,
                                max_ms: primary.in_max_gap_ms,
                            }),
                            jitter_ms: primary.in_iat_p95_ms,
                            packet_loss_percent: 0.0,
                            test_duration_ms: 10_000,
                            packets_sent: primary.out_packets,
                            packets_received: primary.in_packets,
                            connect_time_ms: None,
                            route_status: status,
                            comparison: None,
                        });
                        agg.reset_window_counters();

                        let should_probe = last_probe_at
                            .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(60))
                            .unwrap_or(true);
                        if should_probe {
                            last_probe_at = Some(now);
                            if let Some(ref rt) = rt_handle {
                                let server_ip = *primary.remote.ip();
                                let gw_ip = config.gateway_ip;
                                let net_log_bg = Arc::clone(&net_logger);
                                rt.spawn(async move {
                                    probe_and_log_direct_vs_relays(server_ip, gw_ip, net_log_bg)
                                        .await;
                                });
                            }
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }

    let _ = handle.close();
    if let Some(t) = timer_thread {
        let _ = t.join();
    }

    let summaries = agg.summarize();
    if let Some(ref path) = config.output_jsonl {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        for s in &summaries {
            writeln!(file, "{}", serde_json::to_string(s)?)?;
        }
    }

    app_logger.record(
        AppEventKind::AppStop,
        Some(&format!("xbox_sniff_done flows={}", summaries.len())),
        None,
    );

    Ok(summaries)
}

#[cfg(all(target_os = "windows", feature = "windivert-redirect"))]
async fn ping_median_ms(ip: Ipv4Addr) -> Option<f64> {
    tokio::task::spawn_blocking(move || {
        let output = crate::process::silent_command("ping")
            .args(["-n", "5", "-w", "1000", &ip.to_string()])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        let mut rtts = Vec::new();
        for token in text.split_whitespace() {
            if let Some(num) = token.strip_suffix("ms") {
                if let Ok(val) = num
                    .trim_start_matches(['=', '<', 't', 'i', 'm', 'e', 'p', 's'])
                    .parse::<f64>()
                {
                    rtts.push(val);
                }
            }
        }
        if rtts.is_empty() {
            None
        } else {
            rtts.sort_by(|a, b| a.total_cmp(b));
            Some(rtts[rtts.len() / 2])
        }
    })
    .await
    .ok()
    .flatten()
}

#[cfg(all(target_os = "windows", feature = "windivert-redirect"))]
async fn probe_and_log_direct_vs_relays(
    server_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    net_logger: std::sync::Arc<crate::logging::NetTelemetryLogger>,
) {
    use crate::logging::{
        BeforeAfterComparison, NetworkEventKind, NetworkTelemetryRecord, RouteStatusLabel,
        RttSummary, SCHEMA_VERSION,
    };
    use crate::modes::proxy_probe::probe_single_proxy_stats;
    use crate::route::scoring::{score_route, ScoringWeights};

    let (wifi_gw_ms, direct_rtt_ms) =
        tokio::join!(ping_median_ms(gateway_ip), ping_median_ms(server_ip),);

    let relays = tokio::task::spawn_blocking(|| {
        crate::registry::discover_relays(
            crate::registry::DEFAULT_REGISTRY_URL,
            crate::registry::DEFAULT_OPERATOR_PUBKEY_B64,
            4435,
        )
        .unwrap_or_default()
    })
    .await
    .unwrap_or_default();

    let weights = ScoringWeights::default();
    let mut handles = Vec::new();
    for relay in relays {
        if let Ok(addr) = relay.addr.parse::<SocketAddrV4>() {
            let label = format!("{} ({})", relay.node_id, relay.addr);
            let w = weights.clone();
            handles.push(tokio::spawn(async move {
                let stats = probe_single_proxy_stats(addr, 5, 1000).await;
                let score = score_route(&stats, 0.0, &w, direct_rtt_ms);
                (label, stats, score)
            }));
        }
    }

    let mut ranked = Vec::new();
    for h in handles {
        if let Ok(item) = h.await {
            ranked.push(item);
        }
    }
    ranked.sort_by(|a, b| b.2.composite_score.total_cmp(&a.2.composite_score));

    if let Some((relay_label, stats, score)) = ranked.first() {
        let relay_med_ms = stats.median_us as f64 / 1000.0;
        let relay_jitter_ms = stats.jitter_us as f64 / 1000.0;
        let top3_summary: Vec<String> = ranked
            .iter()
            .take(3)
            .map(|(l, st, sc)| {
                format!(
                    "{}={:.1}ms(loss={:.0}%,sc={:.0})",
                    l,
                    st.median_us as f64 / 1000.0,
                    st.packet_loss_pct,
                    sc.composite_score
                )
            })
            .collect();
        println!(
            "[probe] Server {server_ip} | wifi_gw({gateway_ip})={:?}ms | direct={:?}ms | top3: {}",
            wifi_gw_ms,
            direct_rtt_ms,
            top3_summary.join(" ; ")
        );
        net_logger.record(NetworkTelemetryRecord {
            schema_version: SCHEMA_VERSION,
            timestamp: String::new(),
            session_id: String::new(),
            event: NetworkEventKind::BeforeAfterComparison,
            destination: server_ip.to_string(),
            server_tested: server_ip.to_string(),
            route_used: format!(
                "{relay_label} [wifi_gw={:?}ms; top3={}]",
                wifi_gw_ms,
                top3_summary.join(" | ")
            ),
            protocol: "UDP".into(),
            rtt: Some(RttSummary {
                min_ms: stats.min_us as f64 / 1000.0,
                avg_ms: stats.avg_us as f64 / 1000.0,
                median_ms: relay_med_ms,
                p90_ms: stats.p90_us as f64 / 1000.0,
                p95_ms: stats.p95_us as f64 / 1000.0,
                max_ms: stats.max_us as f64 / 1000.0,
            }),
            jitter_ms: relay_jitter_ms,
            packet_loss_percent: stats.packet_loss_pct,
            test_duration_ms: stats.duration_ms,
            packets_sent: stats.sent as u64,
            packets_received: stats.received as u64,
            connect_time_ms: None,
            route_status: RouteStatusLabel::Stable,
            comparison: direct_rtt_ms.map(|d| BeforeAfterComparison {
                direct_rtt_ms: d,
                optimized_rtt_ms: relay_med_ms,
                direct_jitter_ms: 0.0,
                optimized_jitter_ms: relay_jitter_ms,
                direct_loss_pct: 0.0,
                optimized_loss_pct: stats.packet_loss_pct,
                verified_improvement: score.verified_better_than_direct,
            }),
        });
    }
}

/// Non-Windows / non-WinDivert stub so callers compile cleanly on all targets.
#[cfg(not(all(target_os = "windows", feature = "windivert-redirect")))]
pub fn run_forward_sniff(_config: &ForwardSniffConfig) -> anyhow::Result<Vec<FlowSummary>> {
    anyhow::bail!("Passive Forward capture requires Windows with `--features windivert-redirect`")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_udp(
        src: SocketAddrV4,
        dst: SocketAddrV4,
        ttl: u8,
        dscp: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = Vec::with_capacity(total_len as usize);
        pkt.push(0x45);
        pkt.push(dscp << 2);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0x40, 0]);
        pkt.push(ttl);
        pkt.push(17);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&src.ip().octets());
        pkt.extend_from_slice(&dst.ip().octets());
        pkt.extend_from_slice(&src.port().to_be_bytes());
        pkt.extend_from_slice(&dst.port().to_be_bytes());
        pkt.extend_from_slice(&udp_len.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(payload);
        pkt
    }

    #[test]
    fn filter_includes_host_and_optional_if_idx() {
        let ip = Ipv4Addr::new(192, 168, 137, 32);
        assert_eq!(
            build_forward_sniff_filter(ip, None),
            "(ip.SrcAddr == 192.168.137.32 or ip.DstAddr == 192.168.137.32)"
        );
        assert_eq!(
            build_forward_sniff_filter(ip, Some(11)),
            "(ip.SrcAddr == 192.168.137.32 or ip.DstAddr == 192.168.137.32) and ifIdx == 11"
        );
    }

    #[test]
    fn parse_valid_udp_extracts_ttl_and_dscp() {
        let src = SocketAddrV4::new(Ipv4Addr::new(192, 168, 137, 32), 51000);
        let dst = SocketAddrV4::new(Ipv4Addr::new(18, 168, 42, 133), 9092);
        let raw = make_ipv4_udp(src, dst, 54, 46, &[1, 2, 3, 4, 5]);
        let meta = parse_ipv4_packet_meta(&raw).expect("valid udp");
        assert_eq!(meta.proto, IpProto::Udp);
        assert_eq!(meta.ip_ttl, 54);
        assert_eq!(meta.ip_dscp, 46);
        assert_eq!(meta.payload_len, 5);
        assert!(parse_ipv4_packet_meta(&raw[..10]).is_none());
    }

    #[test]
    fn classifies_primary_vs_secondary_vs_xbox_infra_and_tracks_stalls_and_ttl() {
        let xbox = Ipv4Addr::new(192, 168, 137, 32);
        let mut agg = FlowAggregator::new(xbox);
        let t0 = Instant::now();

        let aws_primary = SocketAddrV4::new(Ipv4Addr::new(18, 168, 42, 133), 9092);
        // 120 packets over ~3s (~40 pps), with one 220ms stall and 1 TTL change
        let mut cursor = t0;
        for i in 0..120u64 {
            let gap = if i == 60 { 220 } else { 25 };
            cursor += Duration::from_millis(gap);
            agg.observe(
                PacketMeta {
                    proto: IpProto::Udp,
                    src: SocketAddrV4::new(xbox, 58784),
                    dst: aws_primary,
                    payload_len: 110,
                    ip_ttl: if i >= 80 { 52 } else { 54 },
                    ip_dscp: 0,
                    if_idx: 11,
                    sub_if_idx: 0,
                },
                cursor,
            );
        }

        // Secondary flow: 10 packets in 1.2s (~8 pps, 44B)
        let aws_sec = SocketAddrV4::new(Ipv4Addr::new(18, 168, 42, 133), 15092);
        for i in 0..10u64 {
            agg.observe(
                PacketMeta {
                    proto: IpProto::Udp,
                    src: SocketAddrV4::new(xbox, 58788),
                    dst: aws_sec,
                    payload_len: 44,
                    ip_ttl: 54,
                    ip_dscp: 0,
                    if_idx: 11,
                    sub_if_idx: 0,
                },
                t0 + Duration::from_millis(i * 120),
            );
        }

        // Xbox Live / Teredo => XboxInfra
        let xbl = SocketAddrV4::new(Ipv4Addr::new(20, 201, 216, 6), 3544);
        agg.observe(
            PacketMeta {
                proto: IpProto::Udp,
                src: SocketAddrV4::new(xbox, 3074),
                dst: xbl,
                payload_len: 61,
                ip_ttl: 64,
                ip_dscp: 0,
                if_idx: 11,
                sub_if_idx: 0,
            },
            t0,
        );

        let rows = agg.summarize();
        assert_eq!(rows[0].class, FlowClass::PrimaryGameUdp);
        assert_eq!(rows[0].stalls_gt_150ms, 1);
        assert_eq!(rows[0].ttl_changes, 1);
        assert_eq!(rows[0].if_idx, 11);
        assert_eq!(rows[1].class, FlowClass::SecondaryGameUdp);
        assert_eq!(rows[2].class, FlowClass::XboxInfra);

        let paired = agg.pair_primary_flows();
        assert_eq!(paired.len(), 1);
        assert_eq!(paired[0].out_packets, 120);
    }
}
