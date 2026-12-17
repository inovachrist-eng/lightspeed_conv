# Télémétrie & Journalisation Bi-Flux (`client/src/logging/`)

## 1. Séparation stricte en deux flux JSONL v1 (`schema_version: 1`)
1. **Logs applicatifs & système (`logs/application/app-YYYY-MM-DD.jsonl`)** :
   - `session_id` (UUID v4), `timestamp` (UTC RFC 3339), `system` (OS, arch, version, commit, PID), `resources` (uptime, métriques désactivables), `event` (`app_start`, `app_stop`, `connect`, `disconnect`, `config_change`, `route_select`, `server_switch`, `operation_error`, `operation_latency`).
2. **Télémétrie réseau (`logs/network/net-YYYY-MM-DD.jsonl` + `xbox-sniff.jsonl`)** :
   - `session_id`, `event` (`route_test`, `connect_failure`, `route_switch`, `disconnect`, `before_after_comparison`), `destination`, `server_tested`, `route_used`, `protocol`, `rtt` (`min_ms`, `avg_ms`, `median_ms`, `p90_ms`, `p95_ms`, `max_ms`), `jitter_ms`, `packet_loss_percent`, `test_duration_ms`, `packets_sent`, `packets_received`, `connect_time_ms`, `route_status`, `comparison`.
   - **Métriques expertes capture Xbox (`xbox-sniff.jsonl`)** : `if_idx`, `sub_if_idx` (indices NIC WinDivert), `ttl` & `ttl_changes` (détection changement de route BGP opérateur), `dscp`, distribution IAT (`iat_avg_ms`, `iat_p95_ms`, `iat_max_ms`), `stalls_gt_150ms` (micro-freezes / pertes > 150 ms), `first_seen_utc`/`last_seen_utc`, et classification `PrimaryGameUdp` vs `SecondaryGameUdp` vs `XboxInfra`.

## 2. Rotation, confidentialité & configuration
- Rotation automatique (`RotatingJsonlWriter`) : taille max par fichier `5 MiB` (`max_file_bytes`), conservation bornée à `10` fichiers (`max_files`).
- Confidentialité : `sanitize_secret_text()` masque automatiquement `token=`, `password=`, `secret=`, `authorization:`.
- Désactivation granulaire dans `lightspeed.toml` sous `[logging]` (`app_logs_enabled`, `network_logs_enabled`, `collect_resources`, `base_dir`).

## 3. Export comparatif
```powershell
.\lightspeed.exe --export-logs .\export-session.json
```
