# Audit Technique Approfondi — LightSpeed

> **Date de l'audit** : 2026-12-17  
> **Projet audité** : `D:\CODAGE\lightspeed_perso\lightspeed\`  
> **Référence upstream** : `https://github.com/ShibbityShwab/lightspeed` (`master`, commit `c5a3ac4`, tag `geoip-2026-12`, version `1.12.5` + PRs #225–#229)  
> **Dépôt personnel cible** : `https://github.com/inovachrist-eng/lightspeed_conv` (vérifié via `git ls-remote` : actuellement vide — 0 commit, 0 branche)  
> **Contexte personnel analysé** : `D:\CODAGE\lightspeed_perso\docs_perso\context.txt`

---

## 1. Synthèse exécutive & Environnement

LightSpeed est un optimiseur réseau open-source (licence non-commerciale) écrit intégralement en **Rust**. Il intercepte le trafic UDP (et optionnellement TCP) d'un jeu vidéo, l'encapsule dans un tunnel léger (`TunnelHeader` v5, non chiffré par compatibilité anti-cheat) avec correction d'erreurs (FEC XOR adaptatif) et le relaie via une flotte de serveurs relais communautaires ou auto-hébergés.

### 1.1 Comparaison dépôt local vs dépôt GitHub personnel

| Élément | État vérifié |
|---|---|
| Dépôt local (`D:\CODAGE\lightspeed_perso\lightspeed\`) | Clone propre d'upstream `ShibbityShwab/lightspeed` sur `master` au commit `c5a3ac4` (version `1.12.5` + durcissement P0 WinDivert #228, arbre UIA #226, registre v2 signé). |
| Dépôt personnel (`inovachrist-eng/lightspeed_conv`) | **Vide** (`git ls-remote` retourne 0 référence). Aucune divergence de code à fusionner à ce stade. |
| Remotes Git locaux | Uniquement `origin` pointant vers `ShibbityShwab/lightspeed`. À reconfigurer après validation (`origin` → `lightspeed_conv`, `upstream` → `ShibbityShwab/lightspeed`). |
| Chaîne d'outils locale | Windows 11 x64, `rustc 1.100.1`, `cargo 1.100.1`, `git 2.53.0.windows.2`. |

### 1.2 Environnement matériel et topologie réseau cible

Issu de `docs_perso/context.txt` et du cahier des charges :

- **PC passerelle** : Windows 11 64 bits, Intel Core i5-7300U, 8 Go RAM, Intel HD Graphics 620.
- **Interface Internet (Wi-Fi)** : `Intel Dual Band Wireless-AC 8265` (`IfIdx=2`, IPv4 `192.168.1.16`, passerelle `192.168.1.1`, DNS `1.1.1.1` / `1.0.0.1`), connexion parfois instable.
- **Interface Xbox (Ethernet)** : `Intel I219-V` (`IfIdx=11`, IPv4 `192.168.137.1`, pas de passerelle par défaut).
- **Partage de connexion** : Windows ICS (`SharedAccess`, état `Running`).
- **Console Xbox** : IPv4 `192.168.137.32`, DNS `192.168.137.1`, connectée en Ethernet au PC. Ping local PC ↔ Xbox mesuré à **1 ms** (max 2 ms, 0 % perte) — ce ping valide la liaison locale et ne reflète pas la latence vers les serveurs Fortnite.

### 1.3 Analyse de la licence (`LICENSE`)

- **Licence** : `LightSpeed Software License v1.1` (`LicenseRef-LightSpeed-NC-1.1`).
- **Droits** : Usage, copie, modification et distribution **gratuits pour un usage non-commercial** (jeu personnel, recherche, éducation).
- **Obligations** : Conserver la notice de copyright et de licence dans toute copie/dérivé, et afficher l'attribution :
  `Powered by LightSpeed (https://github.com/ShibbityShwab/lightspeed)`.
- **Compatibilité** : Totalement compatible avec un fork personnel non-commercial.

---

## 2. Audit d'architecture (Phase 1 — §2.1)

### 2.1 Langages, workspace et dépendances

Le projet est un workspace Cargo (`Cargo.toml`, Rust edition 2021) composé de **4 crates** :

| Crate | Rôle | Dépendances majeures |
|---|---|---|
| `protocol/` (`lightspeed-protocol`) | Protocole filaire partagé : en-tête binaire v5 (`header.rs`), FEC XOR (`fec.rs`), framing TCP (`framing.rs`), messages de contrôle QUIC (`control.rs`), schémas de télémétrie (`telemetry.rs`). | `bytes`, `serde`, `thiserror`, `quinn` (opt.), `tokio` (opt.) |
| `client/` (`lightspeed-client`, binaire `lightspeed`) | Moteur réseau complet : interception noyau, tunnel UDP/TCP, FEC adaptatif, plan de contrôle QUIC, sélection de routes, ML optionnel, 23+ profils de jeux, couche applicative (`app/`), CLI (`clap`). | `tokio`, `quinn` + `rustls`/`ring` (`quic`), `windivert-sys 0.11.0-beta.2` vendored (`windivert-redirect`), `pcap` (`pcap-capture`, opt.), `linfa` (`ml`, opt.), `socket2`, `ureq`, `tracing` |
| `client-gui/` (`lightspeed-gui`) | Application desktop Windows/Linux/macOS (icône systray + fenêtre `egui`) qui embarque directement `lightspeed-client` en bibliothèque (features `quic`, `windivert-redirect`, `server-location`, `geo-ip`). | `eframe 0.37` (`glow` OpenGL), `tray-icon`, `reqwest` (`native-tls`), `axoupdater`, `sha2` |
| `proxy/` (`lightspeed-proxy`) | Serveur relais Linux (~500 Ko RAM) : authentification par token, rate limiting, anti-amplification, métriques Prometheus, géolocalisation `maxminddb`. | `tokio`, `quinn`, `rustls`, `maxminddb`, `sha2` |

### 2.2 Modules principaux de `client/src/`

- **Interception Windows** :
  - `interceptor/windows.rs` (`WinDivertInterceptor`) : ouvre un handle statique `WinDivertLayer::Network` + un handle d'injection (`filter = "false"`).
  - `interceptor/windivert_handle.rs` (`OwnedHandle`) : FFI brut vers `windivert-sys` (sans dépendance `windows-rs`), `pin_driver` permanent, instrumentation du cycle de vie, récupération bornée R1 (6 tentatives backoff exponentiel 50–400 ms, budget 5 s) et R2 (1 cycle de pin) face à `FWP_E_IN_USE` (`0x8032000A`).
  - `interceptor/flows.rs` (`FlowMap`) & `interceptor/socket_owners.rs` (`OwnerCache`) : attribution des flux UDP aux processus locaux Windows.
  - `interceptor/bypass.rs` (`BypassMode`) : porte "do no harm" (en `DryRun` par défaut).
- **Tunnel & transport** :
  - `capture/windivert_redirect.rs` : parseurs/constructeurs IPv4+UDP (`parse_ipv4_udp`, `build_ipv4_udp`) et terminateur TCP (`capture/tcp.rs`).
  - `tunnel/` : `adaptive.rs` (FEC XOR adaptatif `K=2..16`, plafond 25 %, duplication sur perte ≥ 4 % ou jitter ≥ 15 ms), `pacer.rs`, `pmtud.rs`, `breaker.rs`, `qos.rs`, `transport.rs`.
- **Routage & découverte** :
  - `registry.rs` : découverte des 8 relais communautaires via registre signé (`registry.json`).
  - `route/relay_choice.rs` : classement canonique par trajet total estimé (`client_leg + dest_leg + incertitude`).
  - `route/selector.rs` : stratégies `DestinationAwareSelector`, `NearestSelector`, `MlSelector`.
  - `route/failover.rs`, `route/destination.rs`, `route/multipath.rs`, `modes/proxy_probe.rs`, `app/live/reroute.rs`.
- **Mesure, historique & diagnostic** :
  - `latency.rs` : mesure ICMP directe (`direct_p50_ms`), mesure relayée validée "quiet-flow" (`relayed_p50_ms`) et échantillonnage shadow-direct (`direct_app_p50_ms`).
  - `app/history.rs` (`RelayHistory`) : mémorisation par paire `(relay, server)` du ratio de réponses et détection de starvation.
  - `app/lifecycle.rs` : journal d'événements typés `lifecycle.jsonl` (P0-1).
  - `app/trace.rs` : exécution bornée de `tracert` / `traceroute` (cache 30 min, local uniquement).
  - `telemetry.rs` : agrégation anonyme envoyée au proxy toutes les 15 min (opt-out `--no-telemetry`).

### 2.3 Gestion des ressources et arbitrage GUI

- **Moteur CLI (`lightspeed`)** : léger en RAM et CPU (Rust natif async `tokio`), bien adapté à un i5-7300U / 8 Go RAM.
- **GUI existante (`client-gui`)** : utilise `eframe`/`egui` avec rendu OpenGL (`glow`) et un globe 3D (`client-gui/src/globe.rs`). Sur un GPU intégré **Intel HD Graphics 620** et 8 Go de RAM, les repaints fréquents / animations peuvent générer une charge CPU/GPU non négligeable.
- **Arbitrage langage GUI** : `docs_perso/context.txt` (§6) mentionne C#/.NET tout en recommandant explicitement d'« éviter de multiplier inutilement les langages dans le produit final ». Puisque `client-gui` existe déjà en Rust et partage directement le moteur sans IPC ni runtime .NET supplémentaire, l'architecture cible privilégie **l'évolution et l'allègement de `client-gui` (Rust)** (mode basse consommation / désactivation du globe 3D). Une interface C#/.NET reste une option secondaire documentée si un besoin UI Windows spécifique l'exigeait ultérieurement.

---

## 3. Inventaire des fonctionnalités existantes (Phase 1 — §2.2)

| Catégorie | État | Détails vérifiés dans le code |
|---|---|---|
| Interception WinDivert PC local | **Fonctionne bien** | Handle statique `Network`, récupération R1/R2 contre `FWP_E_IN_USE`, attribution par processus (`ProcessAll`) ou plage de ports (`PortRange`), exclusions DNS/DHCP/mDNS/SSDP/NetBIOS/RFC1918. |
| Tunnel UDP + FEC adaptatif + QUIC | **Fonctionne bien** | En-tête v5, FEC XOR adaptatif (`tunnel/adaptive.rs`), fallback TCP (`--tcp`), authentification QUIC, 8 relais communautaires auto-découverts. |
| Mesure de latence locale (`latency.rs`) | **Fonctionne bien** | Mesure ICMP directe, quiet-flow relayé validé, shadow-direct borné, `--diagnose` comparatif. |
| Re-routage continu CLI (`app/live/reroute.rs`) | **Cassé (code mort)** | `spawn()` crée `(shutdown_tx, shutdown)` puis appelle `drop(shutdown_tx)` immédiatement : la boucle quitte dès le 1er tick `select!`. |
| Failover automatique (`route/failover.rs`) | **Partiel** | `FailoverConfig` déclare `latency_threshold_us` (200 ms) et `loss_threshold_pct` (5 %), mais `should_failover()` ne vérifie **que** `keepalive_misses >= max_keepalive_misses`. |
| Scoring multi-métriques des routes | **Partiel / Insuffisant** | `proxy_probe.rs` n'envoie que 3 pings et ne retourne que la médiane `Option<u64>`. `relay_choice.rs` ne pondère ni le jitter (tie-breaker uniquement, souvent `0`) ni la perte de paquets ni la stabilité. |
| Porte "do no harm" (`interceptor/bypass.rs`) | **Partiel** | Implémentée avec hystérésis et cap de basculements, mais configurée en `BypassMode::DryRun` par défaut (journalise sans agir). |
| Compatibilité Xbox via Windows ICS | **Manquant** | Aucune utilisation de `WinDivertLayer::NetworkForward`, aucune politique par IP/sous-réseau source (`192.168.137.32`), profil Fortnite limité au processus Windows `FortniteClient-Win64-Shipping.exe`. |
| Télémétrie locale bi-flux (App/Système + Réseau) | **Manquant** | `lifecycle.jsonl` ne collecte ni CPU/RAM/threads/interfaces ni métriques réseau détaillées (min/avg/max/p50/p90/p95/jitter/loss/avant-après), sans rotation automatique ni export structuré. |
| Capture passive `pcap` sur Windows | **Désactivé par défaut** | `--list-interfaces` vide sans `--features pcap-capture` (dépendance Npcap SDK). Contournable nativement via WinDivert en mode `SNIFF`. |
| Packaging ZIP Windows portable & CI fork | **Partiel / Inadapté** | `release.yml` (881 lignes, `cargo-dist`) cible 5 plateformes et les canaux d'upstream (`ShibbityShwab`), sans arborescence portable `config/`, `logs/application/`, `logs/network/`, `data/`. |

### Commandes CLI existantes à préserver (`docs_perso/context.txt` §8)

Toutes les commandes existantes doivent être maintenues fonctionnelles : `--help`, `--status`, `--check`, `--list-games`, `--scan-processes`, `--list-interfaces`, `--intercept`, `--start-interceptor`, `--game`, `--proxy`, `--dry-run`, `--test-tunnel`, `--test-control`, `--game-server`, `--local-port`, `--probe-proxies`, `--live-test`, `--echo-server`, `--capture`, `--interface`, `--write-config`, `--watch`, `--benchmark`, `--target`, `--diagnose`, `--server-addr`, `--verify-game`, `--verify-seconds`, `--verify-report`, `--no-telemetry`.

---

## 4. Analyse réseau approfondie & Compatibilité Xbox / ICS (Phase 1 — §2.3)

### 4.1 Pourquoi la sélection de routes actuelle échoue sur réseau instable

1. **Sondage trop pauvre (`client/src/modes/proxy_probe.rs`)** : `probe_single_proxy(addr, 3, 2000)` n'envoie que 3 paquets keepalive espacés de 50 ms et renvoie uniquement la médiane `Option<u64>`. Un relais perdant 1 paquet sur 3 (33 % de perte) ou présentant 60 ms de jitter peut être classé `Healthy` si sa médiane est < 500 ms.
2. **Classement mono-critère (`client/src/route/relay_choice.rs`)** : `sort_scored()` trie sur `total_leg_us`, puis `dest_leg_prior_us`, puis `client_leg_us`, puis `jitter_us`, puis adresse IP. En pratique, `jitter_us` n'intervient jamais (égalité stricte à la microseconde requise) et `route/selector.rs` ligne 49 passe `client_jitter_us: 0`. La perte de paquets et la variance (P90/P95) sont totalement absentes du scoring.
3. **Failover aveugle aux dégradations (`client/src/route/failover.rs`)** : `should_failover()` ne teste que les keepalives manqués consécutifs ; une congestion sévère (latence > 200 ms ou perte > 5 % sans coupure franche) ne déclenche aucun basculement.
4. **Re-routage continu inactif (`client/src/app/live/reroute.rs`)** : le `drop(shutdown_tx)` immédiat empêche toute réévaluation périodique en mode CLI.

### 4.2 Analyse technique de l'interception Xbox via Windows ICS

Le trafic d'une Xbox derrière Windows ICS suit le trajet :
`Xbox (192.168.137.32) → Ethernet PC (IfIdx=11, 192.168.137.1) → Stack IP + NAT SharedAccess → Wi-Fi PC (IfIdx=2, 192.168.1.16) → Routeur (192.168.1.1) → Internet`.

**Obstacles techniques identifiés dans LightSpeed :**
- **Mauvaise couche WinDivert** : `WinDivertInterceptor` ouvre `WinDivertLayer::Network`, qui ne voit que les paquets générés ou reçus par le PC lui-même. Les paquets routés depuis la Xbox traversent `WinDivertLayer::NetworkForward`.
- **Interaction NAT ICS (`SharedAccess`)** : il ne faut **pas supposer** que WinDivert observe l'IP source `192.168.137.32` à la même étape avant et après NAT. Une **capture passive (`WinDivertFlags::SNIFF`)** sur `NetworkForward` (puis comparaison avec `Network`) est indispensable avant toute redirection pour vérifier exactement l'adresse source, l'index d'interface (`IfIdx`), et le comportement du retour.
- **Injection des réponses vers la Xbox** : `capture/windivert_redirect.rs::build_ipv4_udp` construit un paquet IPv4+UDP avec checksum UDP à `0x0000` et l'injecte en inbound local sur `Network`. Pour délivrer une réponse tunnelée à la Xbox (`192.168.137.32`), il faut réinjecter sur la couche adaptée (`NetworkForward` ou outbound `IfIdx=11`) avec un checksum IP+UDP valide.
- **Contraintes spécifiques Xbox & NAT Type** :
  - Ne jamais confondre changement de DNS et optimisation du routage (le DNS ne modifie pas le chemin IP des paquets de jeu).
  - Ne jamais détourner le trafic d'infrastructure Xbox Live / Teredo / UDP 3074 / DNS (53) / DHCP (67-68), sous peine de dégrader le NAT Type (Strict) ou de couper la partie/le chat vocal.
  - Seuls les flux UDP de session de match Fortnite (serveurs AWS dynamiques, identifiés empiriquement en phase de capture passive) doivent être éligibles au tunneling.

---

## 5. Matrice des problèmes classés par priorité et difficulté

| ID | Priorité | Difficulté | Problème identifié | Fichiers concernés | Piste de résolution |
|---|---|---|---|---|---|
| **AUD-01** | **P0 — Critique** | **Élevée** | Aucune interception du trafic routé Xbox/ICS (`Network` uniquement, pas de `NetworkForward`, ciblage par processus PC uniquement). | `client/src/interceptor/windows.rs`, `client/src/interceptor/mod.rs`, `client/src/capture/windivert_redirect.rs` | Étape 1 : capture passive `SNIFF` sur `NetworkForward` ; Étape 2 : `CapturePolicy::ForwardHost(Ipv4Addr)` + injection retour avec checksum UDP. |
| **AUD-02** | **P0 — Critique** | **Faible** | Boucle de re-routage continu CLI morte dès le 1er tick (`drop(shutdown_tx)` dans `spawn()`). | `client/src/app/live/reroute.rs` | Conserver et exposer le `watch::Sender<bool>` dans le cycle de vie du moteur/CLI pour un arrêt propre. |
| **AUD-03** | **P1 — Haute** | **Moyenne** | Sondage et scoring de routes mono-critère (3 pings, médiane seule, pas de jitter pondéré, pas de packet loss ni stabilité). | `client/src/modes/proxy_probe.rs`, `client/src/route/relay_choice.rs`, `client/src/route/selector.rs` | Sonde multi-pings complète (min/avg/med/p90/p95/max/jitter/loss) + moteur de scoring configurable multi-métriques + hystérésis anti-flapping. |
| **AUD-04** | **P1 — Haute** | **Faible** | `FailoverState::should_failover()` ignore les seuils de latence et de perte de paquets définis dans `FailoverConfig`. | `client/src/route/failover.rs` | Évaluer les fenêtres glissantes de latence et perte avec distinction dégradation temporaire vs persistante. |
| **AUD-05** | **P1 — Haute** | **Moyenne** | Absence de télémétrie locale bi-flux (App/Système + Réseau) avec schéma versionné, rotation et export. | `client/src/app/lifecycle.rs`, `client/src/telemetry.rs`, `client/src/paths.rs` | Créer deux flux indépendants JSONL v1 (`logs/application/` et `logs/network/`) + rotation bornée + export JSONL/SQLite, zéro secret. |
| **AUD-06** | **P2 — Moyenne** | **Moyenne** | Empreinte CPU/GPU de `client-gui` (OpenGL `glow` + globe 3D) non mesurée/optimisée pour i5-7300U / 8 Go RAM / HD 620. | `client-gui/src/app.rs`, `client-gui/src/globe.rs` | Profiler RAM/CPU, ajouter un mode basse consommation (limitation FPS / désactivation globe 3D). |
| **AUD-07** | **P2 — Moyenne** | **Faible** | CI/CD (`ci.yml`, `release.yml`) calibré pour upstream multi-OS/multi-canaux, pas pour un ZIP Windows autonome sur `lightspeed_conv`. | `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `dist-workspace.toml` | Adapter CI et release Windows x64 sur tags `v*.*.*` générant `LightSpeed-Windows.zip` + `SHA256SUMS.txt` + métadonnées version/commit. |
| **AUD-08** | **P3 — Basse** | **Faible** | `BypassMode` en `DryRun` par défaut et absence de commande de capture passive sans Npcap. | `client/src/interceptor/bypass.rs`, `client/src/cli.rs` | Rendre `BypassMode` configurable clairement et s'appuyer sur WinDivert `SNIFF` plutôt que Npcap sous Windows. |
