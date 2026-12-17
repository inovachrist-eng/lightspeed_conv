# Routage Intelligent, Scoring Multi-Métriques & Anti-Flapping

## 1. Sonde multi-pings (`client/src/modes/proxy_probe.rs`)
`probe_single_proxy_stats(addr, num_pings, timeout_ms)` collecte la distribution complète (`ProbeStats`) :
- `min_us`, `avg_us`, `median_us`, `p90_us`, `p95_us`, `max_us`
- `jitter_us` (différence absolue moyenne entre échantillons consécutifs, style RFC 3550)
- `packet_loss_pct` (0–100 %)
- `sent`, `received`, `duration_ms`

## 2. Scoring multi-métriques (`client/src/route/scoring.rs`)
`score_route()` calcule un score composite `0..=100` à partir de poids configurables (`ScoringWeights`) :
- **RTT médian** (0.25) & **RTT P95** (0.15)
- **Jitter** (0.25)
- **Packet Loss** (0.25 — forte pénalité, 10 % de perte → score perte = 0)
- **Stabilité historique** (0.10)

**Garantie d'honnêteté** : `verified_better_than_direct` est strictement `false` en l'absence d'une mesure comparative réelle (`direct_baseline_ms`).

## 3. Résilience réseau instable & Anti-Flapping
- **`AntiFlapController`** : impose un `min_dwell` (60 s par défaut), un gain minimal de score (`10.0` points) et `degraded_windows_required = 3` fenêtres consécutives dégradées avant de basculer pour dégradation persistante (un pic isolé de 1–2 fenêtres ne provoque pas de basculement).
- **`FailoverState` (`client/src/route/failover.rs`)** : `should_failover()` évalue désormais les `keepalive_misses` **et** `degraded_windows >= min_degraded_windows` (seuils `latency_threshold_us` et `loss_threshold_pct`).
- **Re-routage continu (`client/src/app/live/reroute.rs`)** : `spawn_managed()` corrige le bug `AUD-02` (`drop(shutdown_tx)` immédiat) en retournant un handle d'arrêt propre.
