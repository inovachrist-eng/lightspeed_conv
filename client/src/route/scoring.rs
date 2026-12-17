//! Multi-metric route scoring and anti-flapping controller for unstable networks.
//!
//! Never selects a route on average ping alone, and never marks a route as
//! "optimized" (`verified_better_than_direct`) without a real comparative
//! direct-path baseline.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Complete statistical result of probing one route/relay.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProbeStats {
    pub sent: usize,
    pub received: usize,
    pub min_us: u64,
    pub avg_us: u64,
    pub median_us: u64,
    pub p90_us: u64,
    pub p95_us: u64,
    pub max_us: u64,
    /// Mean absolute consecutive RTT difference (RFC 3550-style jitter) in microseconds.
    pub jitter_us: u64,
    /// Packet loss percentage (0.0..=100.0).
    pub packet_loss_pct: f64,
    pub duration_ms: u64,
}

impl ProbeStats {
    /// Compute full statistics from raw RTT samples (microseconds).
    pub fn from_rtts(sent: usize, rtts_us: &[u64], duration_ms: u64) -> Self {
        let received = rtts_us.len();
        if sent == 0 || received == 0 {
            return Self {
                sent,
                received: 0,
                packet_loss_pct: if sent > 0 { 100.0 } else { 0.0 },
                duration_ms,
                ..Self::default()
            };
        }

        // Jitter: mean absolute difference between consecutive samples (in arrival order).
        let jitter_us = if rtts_us.len() >= 2 {
            let sum_diff: u64 = rtts_us.windows(2).map(|w| w[0].abs_diff(w[1])).sum();
            sum_diff / (rtts_us.len() - 1) as u64
        } else {
            0
        };

        let mut sorted = rtts_us.to_vec();
        sorted.sort_unstable();
        let sum: u128 = sorted.iter().map(|&v| u128::from(v)).sum();
        let avg_us = (sum / sorted.len() as u128) as u64;
        let loss_pct = ((sent.saturating_sub(received)) as f64 / sent as f64) * 100.0;

        Self {
            sent,
            received,
            min_us: sorted[0],
            avg_us,
            median_us: pct_u64(&sorted, 50.0),
            p90_us: pct_u64(&sorted, 90.0),
            p95_us: pct_u64(&sorted, 95.0),
            max_us: *sorted.last().unwrap_or(&0),
            jitter_us,
            packet_loss_pct: loss_pct.clamp(0.0, 100.0),
            duration_ms,
        }
    }
}

fn pct_u64(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((pct / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Configurable weights for multi-metric route scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringWeights {
    pub rtt_median: f64,
    pub rtt_p95: f64,
    pub jitter: f64,
    pub packet_loss: f64,
    pub stability: f64,
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            rtt_median: 0.25,
            rtt_p95: 0.15,
            jitter: 0.25,
            packet_loss: 0.25,
            stability: 0.10,
        }
    }
}

/// Qualitative health classification of a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteStatus {
    Optimal,
    Stable,
    Degraded,
    Unstable,
    Unreachable,
}

/// Detailed score for one candidate route (0.0 = worst, 100.0 = best).
#[derive(Debug, Clone, Serialize)]
pub struct RouteQualityScore {
    pub composite_score: f64,
    pub rtt_score: f64,
    pub p95_score: f64,
    pub jitter_score: f64,
    pub loss_score: f64,
    pub stability_score: f64,
    pub status: RouteStatus,
    /// Strictly `true` ONLY when a measured direct baseline exists and this route beats it.
    pub verified_better_than_direct: bool,
}

/// Score a route from its probe statistics, historical variance, and optional direct baseline.
pub fn score_route(
    stats: &ProbeStats,
    historical_variance_ms: f64,
    weights: &ScoringWeights,
    direct_baseline_ms: Option<f64>,
) -> RouteQualityScore {
    if stats.received == 0 || stats.packet_loss_pct >= 99.9 {
        return RouteQualityScore {
            composite_score: 0.0,
            rtt_score: 0.0,
            p95_score: 0.0,
            jitter_score: 0.0,
            loss_score: 0.0,
            stability_score: 0.0,
            status: RouteStatus::Unreachable,
            verified_better_than_direct: false,
        };
    }

    let med_ms = stats.median_us as f64 / 1000.0;
    let p95_ms = stats.p95_us as f64 / 1000.0;
    let jitter_ms = stats.jitter_us as f64 / 1000.0;

    // Normalize each metric to 0..=100 (higher is better).
    let rtt_score = (100.0 - (med_ms / 2.5)).clamp(0.0, 100.0);
    let p95_score = (100.0 - (p95_ms / 3.0)).clamp(0.0, 100.0);
    let jitter_score = (100.0 - (jitter_ms * 2.5)).clamp(0.0, 100.0);
    // Packet loss is heavily penalized for real-time gaming (10% loss => 0 score).
    let loss_score = (100.0 - (stats.packet_loss_pct * 10.0)).clamp(0.0, 100.0);
    let stability_score = (100.0 - (historical_variance_ms * 2.0)).clamp(0.0, 100.0);

    let total_w = (weights.rtt_median
        + weights.rtt_p95
        + weights.jitter
        + weights.packet_loss
        + weights.stability)
        .max(f64::EPSILON);

    let composite_score = ((rtt_score * weights.rtt_median
        + p95_score * weights.rtt_p95
        + jitter_score * weights.jitter
        + loss_score * weights.packet_loss
        + stability_score * weights.stability)
        / total_w)
        .clamp(0.0, 100.0);

    let status = if stats.packet_loss_pct >= 5.0 || jitter_ms >= 30.0 {
        RouteStatus::Unstable
    } else if composite_score >= 80.0 && stats.packet_loss_pct < 0.5 {
        RouteStatus::Optimal
    } else if composite_score >= 60.0 && stats.packet_loss_pct < 2.0 {
        RouteStatus::Stable
    } else {
        RouteStatus::Degraded
    };

    let verified_better_than_direct = direct_baseline_ms
        .map(|direct_ms| med_ms + 2.0 < direct_ms && stats.packet_loss_pct < 2.0)
        .unwrap_or(false);

    RouteQualityScore {
        composite_score,
        rtt_score,
        p95_score,
        jitter_score,
        loss_score,
        stability_score,
        status,
        verified_better_than_direct,
    }
}

/// Configuration for the anti-flapping hysteresis controller.
#[derive(Debug, Clone)]
pub struct AntiFlapConfig {
    /// Minimum time to stay on a route after switching.
    pub min_dwell: Duration,
    /// Minimum composite score advantage required to switch when current route is healthy.
    pub min_score_improvement: f64,
    /// Number of consecutive degraded windows before declaring persistent degradation.
    pub degraded_windows_required: u32,
    /// Score threshold below which a window counts as degraded.
    pub degraded_score_threshold: f64,
}

impl Default for AntiFlapConfig {
    fn default() -> Self {
        Self {
            min_dwell: Duration::from_secs(60),
            min_score_improvement: 10.0,
            degraded_windows_required: 3,
            degraded_score_threshold: 55.0,
        }
    }
}

/// Decision produced by [`AntiFlapController::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchDecision {
    Stay,
    SwitchTo(SocketAddrV4),
}

/// Tracks per-route score history and prevents rapid oscillation on unstable links.
pub struct AntiFlapController {
    config: AntiFlapConfig,
    current: Option<SocketAddrV4>,
    last_switch: Option<Instant>,
    consecutive_degraded: u32,
    history: HashMap<SocketAddrV4, VecDeque<f64>>,
}

impl AntiFlapController {
    pub fn new(config: AntiFlapConfig) -> Self {
        Self {
            config,
            current: None,
            last_switch: None,
            consecutive_degraded: 0,
            history: HashMap::new(),
        }
    }

    pub fn current_route(&self) -> Option<SocketAddrV4> {
        self.current
    }

    /// Record a composite score sample for `route` (rolling window of 16 samples).
    pub fn record_score(&mut self, route: SocketAddrV4, score: f64) {
        let q = self.history.entry(route).or_default();
        if q.len() >= 16 {
            q.pop_front();
        }
        q.push_back(score);
    }

    /// Evaluate whether to stay on the current route or switch to `best_candidate`.
    pub fn evaluate(
        &mut self,
        current_score: f64,
        best_candidate: SocketAddrV4,
        best_score: f64,
        now: Instant,
    ) -> SwitchDecision {
        let Some(cur) = self.current else {
            self.current = Some(best_candidate);
            self.last_switch = Some(now);
            self.consecutive_degraded = 0;
            return SwitchDecision::SwitchTo(best_candidate);
        };

        if cur == best_candidate {
            if current_score >= self.config.degraded_score_threshold {
                self.consecutive_degraded = 0;
            }
            return SwitchDecision::Stay;
        }

        if current_score < self.config.degraded_score_threshold {
            self.consecutive_degraded += 1;
        } else {
            self.consecutive_degraded = 0;
        }

        let persistent_degradation =
            self.consecutive_degraded >= self.config.degraded_windows_required;

        // Enforce dwell time unless degradation is persistent and severe.
        if let Some(last) = self.last_switch {
            if now.saturating_duration_since(last) < self.config.min_dwell
                && !persistent_degradation
            {
                return SwitchDecision::Stay;
            }
        }

        let improvement = best_score - current_score;
        if persistent_degradation && improvement > 3.0
            || improvement >= self.config.min_score_improvement
        {
            self.current = Some(best_candidate);
            self.last_switch = Some(now);
            self.consecutive_degraded = 0;
            return SwitchDecision::SwitchTo(best_candidate);
        }

        SwitchDecision::Stay
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn stable_route_beats_low_ping_high_loss_route() {
        let weights = ScoringWeights::default();
        // Route A: low 25ms RTT but 10% packet loss and 20ms jitter
        let lossy = ProbeStats::from_rtts(
            10,
            &[
                25_000, 45_000, 22_000, 50_000, 24_000, 48_000, 25_000, 40_000, 26_000,
            ],
            500,
        );
        // Route B: 38ms RTT, 0% loss, ~1ms jitter
        let stable = ProbeStats::from_rtts(
            10,
            &[
                38_000, 39_000, 38_000, 37_000, 38_000, 39_000, 38_000, 38_000, 39_000, 38_000,
            ],
            500,
        );

        let score_a = score_route(&lossy, 12.0, &weights, None);
        let score_b = score_route(&stable, 1.0, &weights, None);

        assert!(
            score_b.composite_score > score_a.composite_score,
            "stable ({}) should beat lossy ({})",
            score_b.composite_score,
            score_a.composite_score
        );
        assert!(!score_b.verified_better_than_direct);
    }

    #[test]
    fn verified_better_requires_real_baseline() {
        let weights = ScoringWeights::default();
        let stats = ProbeStats::from_rtts(10, &[30_000; 10], 500);
        assert!(!score_route(&stats, 0.0, &weights, None).verified_better_than_direct);
        assert!(score_route(&stats, 0.0, &weights, Some(50.0)).verified_better_than_direct);
        assert!(!score_route(&stats, 0.0, &weights, Some(28.0)).verified_better_than_direct);
    }

    #[test]
    fn anti_flap_ignores_single_spike_but_switches_on_persistent_degradation() {
        let mut ctrl = AntiFlapController::new(AntiFlapConfig::default());
        let r1 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 4434);
        let r2 = SocketAddrV4::new(Ipv4Addr::new(2, 2, 2, 2), 4434);
        let t0 = Instant::now();

        // Initial pick
        assert_eq!(
            ctrl.evaluate(0.0, r1, 85.0, t0),
            SwitchDecision::SwitchTo(r1)
        );

        // 1 transient spike within dwell time -> Stay
        assert_eq!(
            ctrl.evaluate(40.0, r2, 82.0, t0 + Duration::from_secs(10)),
            SwitchDecision::Stay
        );
        // 2nd degraded window -> Stay
        assert_eq!(
            ctrl.evaluate(40.0, r2, 82.0, t0 + Duration::from_secs(20)),
            SwitchDecision::Stay
        );
        // 3rd consecutive degraded window -> Switch
        assert_eq!(
            ctrl.evaluate(40.0, r2, 82.0, t0 + Duration::from_secs(30)),
            SwitchDecision::SwitchTo(r2)
        );
    }
}
