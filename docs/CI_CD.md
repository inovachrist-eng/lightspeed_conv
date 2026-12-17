# Workflow CI/CD & Releases Automatiques

Le workflow `.github/workflows/windows-release.yml` automatise la chaîne complète sur `inovachrist-eng/lightspeed_conv` :

1. **Déclencheurs** :
   - `push` sur `master`/`main` et `pull_request` → vérifications + build + artefact ZIP (pas de release publique).
   - `push` d'un tag `v*.*.*` → vérifications + build + packaging + **publication automatique GitHub Release**.
   - `workflow_dispatch` → déclenchement manuel.
2. **Job `verify` (`windows-latest`)** :
   - `cargo fmt --all --check`
   - `cargo clippy -p lightspeed-protocol -p lightspeed-client --features quic,windivert-redirect --all-targets`
   - `cargo test -p lightspeed-protocol`
   - `cargo test -p lightspeed-client --features quic,windivert-redirect --lib`
   - `cargo test -p lightspeed-gui`
3. **Job `package-windows`** : compile `lightspeed` (`quic,windivert-redirect`) et `lightspeed-gui`, exécute `scripts/package-windows.ps1`, publie l'artefact ZIP + `SHA256SUMS.txt`.
4. **Job `release`** (tags `v*.*.*` uniquement) : crée la GitHub Release avec le ZIP Windows et `SHA256SUMS.txt`.
