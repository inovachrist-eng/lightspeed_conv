# Guide de Développement & Reprise du Projet

Ce guide permet à toute IA ou développeur de reprendre le projet immédiatement.

## 1. Remotes Git
- `origin` → `https://github.com/inovachrist-eng/lightspeed_conv.git` (dépôt personnel)
- `upstream` → `https://github.com/ShibbityShwab/lightspeed` (référence amont)

## 2. Point d'attention architecture (`client/`)
`client/src/lib.rs` et `client/src/main.rs` déclarent tous deux des modules. Les nouveaux modules partagés (ex. `client/src/logging/`) sont exposés `pub mod` dans `lib.rs` et consommés via `lightspeed_client::logging` dans `main.rs` pour éviter toute duplication.

## 3. Documents clés
- [`PLAN_DEVELOPPEMENT.md`](../PLAN_DEVELOPPEMENT.md) : roadmap complète et checklist de progression.
- [`docs/AUDIT.md`](AUDIT.md) : audit initial et matrice P0–P3.
- [`docs/NETWORK.md`](NETWORK.md), [`docs/ROUTING.md`](ROUTING.md), [`docs/TELEMETRY.md`](TELEMETRY.md).
- [`docs/WINDOWS_BUILD.md`](WINDOWS_BUILD.md), [`docs/CI_CD.md`](CI_CD.md), [`docs/TESTING.md`](TESTING.md).
