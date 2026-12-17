//! Passive read-only capture on `WinDivertLayer::NetworkForward` for Xbox / ICS.
//!
//! This module observes forwarded traffic (such as an Xbox at `192.168.137.32`
//! traversing Windows Internet Connection Sharing) **without dropping or
//! modifying any packet** (`WinDivertFlags::SNIFF`). Its purpose is to verify
//! empirically where ICS NAT rewrites addresses and to distinguish Fortnite
//! match UDP flows from Xbox Live infrastructure traffic before any active
//! redirection is enabled.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::Serialize;

use super::process_scanner::is_public_ipv4;

/// Infrastructure ports that must NEVER be redirected for an Xbox behind ICS:
/// DNS (53), DHCP (67/68), NetBIOS (137-139), SSDP (1900), Xbox Live (3074),
/// Teredo (3544), mDNS (5353).
pub const XBOX_INFRA_DENYLIST_PORTS: [u16; 10] =
    [53, 67, 68, 137, 138, 139, 1900, 3074, 3544, 5353];

/// Configuration for a passive `NetworkForward` sniff session.
#[derive(Debug, Clone)]
pub struct ForwardSniffConfig {
    /// IPv4 address of the console behind Windows ICS (e.g. `192.168.137.32`).
    pub host_ip: Ipv4Addr,
    /// Capture duration in seconds.
    pub duration_secs: u64,
    /// Optional Windows interface index (`ifIdx`) to narrow the filter.
    pub if_idx: Option<u32>,
    /// Optional JSONL file to append observed flow summaries.
    pub output_jsonl: Option<PathBuf>,
}

impl Default for ForwardSniffConfig {
    fn default() -> Self {
        Self {
            host_ip: Ipv4Addr::new(192, 168, 137, 32),
            duration_secs: 30,
            if_idx: None,
            output_jsonl: None,
        }
    }
}

/// Build a read-only WinDivert filter for `WinDivertLayer::NetworkForward`.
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

/// Minimal metadata extracted from a raw IPv4 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    pub proto: IpProto,
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
    pub payload_len: usize,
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
    let src_ip = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
    let dst_ip = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);

    match raw[9] {
        17 => {
            // UDP: 8-byte header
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
            })
        }
        6 => {
            // TCP: minimum 20-byte header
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
            })
        }
        _ => None,
    }
}

/// Heuristic classification of an observed Xbox flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowClass {
    /// Xbox Live / Teredo / DNS / DHCP / LAN infrastructure — never tunnel.
    XboxInfra,
    /// Public UDP high-port flow with game-like cadence & packet size.
    CandidateGameUdp,
    /// Other traffic (TCP downloads, low-rate UDP, etc.).
    Other,
}

/// Summary of one aggregated flow.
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
    pub class: FlowClass,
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
    first_seen: Instant,
    last_seen: Instant,
}

/// Aggregates passive packet observations into per-flow summaries.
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
        let entry = self.flows.entry(key).or_insert_with(|| FlowAcc {
            packets: 0,
            bytes: 0,
            min_payload: meta.payload_len,
            max_payload: meta.payload_len,
            first_seen: now,
            last_seen: now,
        });
        entry.packets += 1;
        entry.bytes += meta.payload_len as u64;
        entry.min_payload = entry.min_payload.min(meta.payload_len);
        entry.max_payload = entry.max_payload.max(meta.payload_len);
        entry.last_seen = now;
    }

    /// Classify a flow and return all flows sorted by packet count descending.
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
                let class = classify_flow(id.proto, remote, pps, avg_payload);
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
                    class,
                }
            })
            .collect();
        out.sort_by(|a, b| b.packets.cmp(&a.packets));
        out
    }
}

/// Classify a flow based on remote endpoint, protocol, packet rate, and size.
pub fn classify_flow(
    proto: IpProto,
    remote: SocketAddrV4,
    pps: f64,
    avg_payload: f64,
) -> FlowClass {
    if !is_public_ipv4(*remote.ip()) || XBOX_INFRA_DENYLIST_PORTS.contains(&remote.port()) {
        return FlowClass::XboxInfra;
    }
    if proto == IpProto::Udp
        && remote.port() >= 1024
        && pps >= 5.0
        && (40.0..=1400.0).contains(&avg_payload)
    {
        return FlowClass::CandidateGameUdp;
    }
    FlowClass::Other
}

/// Run a passive read-only `NetworkForward` sniff session on Windows.
#[cfg(all(target_os = "windows", feature = "windivert-redirect"))]
pub fn run_forward_sniff(config: &ForwardSniffConfig) -> anyhow::Result<Vec<FlowSummary>> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use windivert_sys::{WinDivertFlags, WinDivertLayer, WinDivertShutdownMode};

    use super::windivert_handle::OwnedHandle;

    let filter = build_forward_sniff_filter(config.host_ip, config.if_idx);
    let handle = Arc::new(
        OwnedHandle::open(
            &filter,
            WinDivertLayer::Forward,
            0,
            WinDivertFlags::new().set_sniff(),
        )
        .map_err(|e| anyhow::anyhow!("Failed to open WinDivert Forward sniff handle: {e}"))?,
    );

    let stop = Arc::new(AtomicBool::new(false));

    // Graceful Ctrl+C shutdown so indefinite mode flushes JSONL cleanly.
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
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

    while !stop.load(Ordering::Relaxed) {
        match handle.recv(&mut buf) {
            Ok((len, _addr)) => {
                let now = Instant::now();
                if let Some(meta) = parse_ipv4_packet_meta(&buf[..len]) {
                    agg.observe(meta, now);
                }
                if now.saturating_duration_since(last_report) >= Duration::from_secs(10) {
                    last_report = now;
                    let top = agg.summarize();
                    println!("[live] {} flows observed (top 5):", top.len());
                    for s in top.iter().take(5) {
                        println!(
                            "  {:?} {} -> {} | pkts={} pps={:.1} avg={}B class={:?}",
                            s.proto, s.src, s.dst, s.packets, s.pps, s.avg_payload as u64, s.class
                        );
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

    Ok(summaries)
}

/// Non-Windows / non-WinDivert stub so callers compile cleanly on all targets.
#[cfg(not(all(target_os = "windows", feature = "windivert-redirect")))]
pub fn run_forward_sniff(_config: &ForwardSniffConfig) -> anyhow::Result<Vec<FlowSummary>> {
    anyhow::bail!(
        "Passive NetworkForward capture requires Windows with `--features windivert-redirect`"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_udp(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = Vec::with_capacity(total_len as usize);
        pkt.push(0x45);
        pkt.push(0);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0x40, 0]);
        pkt.push(64);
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
    fn parse_valid_udp_and_reject_truncated() {
        let src = SocketAddrV4::new(Ipv4Addr::new(192, 168, 137, 32), 51000);
        let dst = SocketAddrV4::new(Ipv4Addr::new(52, 94, 17, 10), 9001);
        let raw = make_ipv4_udp(src, dst, &[1, 2, 3, 4, 5]);
        let meta = parse_ipv4_packet_meta(&raw).expect("valid udp");
        assert_eq!(meta.proto, IpProto::Udp);
        assert_eq!(meta.src, src);
        assert_eq!(meta.dst, dst);
        assert_eq!(meta.payload_len, 5);

        assert!(parse_ipv4_packet_meta(&raw[..10]).is_none());
    }

    #[test]
    fn classifies_xbox_infra_vs_fortnite_candidate() {
        let xbox = Ipv4Addr::new(192, 168, 137, 32);
        let mut agg = FlowAggregator::new(xbox);
        let t0 = Instant::now();

        // 30 packets in 1s to public AWS UDP port 9001 (200 bytes) => CandidateGameUdp
        let aws = SocketAddrV4::new(Ipv4Addr::new(52, 94, 17, 10), 9001);
        for i in 0..30 {
            agg.observe(
                PacketMeta {
                    proto: IpProto::Udp,
                    src: SocketAddrV4::new(xbox, 55000),
                    dst: aws,
                    payload_len: 200,
                },
                t0 + Duration::from_millis(i * 33),
            );
        }

        // Xbox Live port 3074 => XboxInfra
        let xbl = SocketAddrV4::new(Ipv4Addr::new(20, 42, 65, 92), 3074);
        agg.observe(
            PacketMeta {
                proto: IpProto::Udp,
                src: SocketAddrV4::new(xbox, 3074),
                dst: xbl,
                payload_len: 120,
            },
            t0,
        );

        let rows = agg.summarize();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].class, FlowClass::CandidateGameUdp);
        assert_eq!(rows[1].class, FlowClass::XboxInfra);
    }
}
