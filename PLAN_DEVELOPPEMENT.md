# Plan de Développement Autonome — LightSpeed (Édition Personnelle Xbox / PC)

> **Statut** : En attente de validation utilisateur avant démarrage de l'implémentation (Phases 0 à 8).  
> **Dernière mise à jour** : 2026-12-17  
> **Rapport d'audit associé** : [`docs/AUDIT.md`](docs/AUDIT.md)  
> **Contexte matériel et réseau** : `D:\CODAGE\lightspeed_perso\docs_perso\context.txt`  
> **Dépôt GitHub cible** : `https://github.com/inovachrist-eng/lightspeed_conv` (upstream : `https://github.com/ShibbityShwab/lightspeed`)

Ce document est conçu pour permettre à toute IA ou développeur de reprendre intégralement le projet sans consulter l'historique de conversation.

---

## A. Présentation du projet

### A.1 Objectifs
Construire une version personnelle, maintenable, mesurable et industrialisée de **LightSpeed** capable de :
1. **Sélectionner intelligemment les routes réseau** via un scoring multi-métriques configurable (RTT, jitter, perte de paquets, stabilité, disponibilité) adapté aux connexions instables.
2. **Servir de passerelle réseau Windows (via ICS)** pour optimiser le trafic de jeu d'une **Xbox** connectée en Ethernet au PC (cible prioritaire : Fortnite), sans logiciel sur la console et sans perturber les services Xbox Live ni le NAT.
3. **Collecter une télémétrie locale bi-flux exploitable** (logs applicatifs/système séparés de la télémétrie réseau structurée JSONL/SQLite) afin de diagnostiquer précisément tout incident et mesurer objectivement les gains avant/après.
4. **S'exécuter légèrement** sur le PC de référence (Windows 11 x64, Intel Core i5-7300U, 8 Go RAM, Intel HD Graphics 620).
5. **Être compilée, testée et livrée automatiquement** sous forme d'archive ZIP Windows autonome via GitHub Actions et GitHub Releases.

**Principe directeur** : *mesurer avant d'optimiser, vérifier avant de modifier, documenter avant de livrer. Aucune réduction de ping n'est promise sans mesures comparatives réelles.*

### A.2 Architecture actuelle

```mermaid
flowchart LR
    GamePC["Jeu Windows local (PID)"] -->|"WinDivertLayer::Network"| Engine["lightspeed-client (Rust)"]
    Engine -->|"Tunnel UDP v5 + FEC / QUIC"| Relay["Relais LightSpeed (8 communautaires / VPS)"]
    Relay --> GameServer["Serveur de jeu"]
    GUI["client-gui (egui / glow)"] --> Engine
```

- **Limitation majeure** : l'interception ne couvre que `WinDivertLayer::Network` (trafic local PC) et le profil Fortnite dépend du processus `FortniteClient-Win64-Shipping.exe`. Le trafic Xbox traversant Windows ICS (`WinDivertLayer::NetworkForward`) n'est ni vu ni redirigé.

### A.3 Architecture cible

```mermaid
flowchart LR
    Xbox["Xbox (192.168.137.32)"] -->|"Ethernet IfIdx=11"| ICS["Windows ICS / SharedAccess (192.168.137.1)"]
    ICS -->|"WinDivertLayer::NetworkForward (SNIFF / Filter)"| Engine["Moteur LightSpeed (Rust)"]
    Engine -->|"Scoring multi-métriques + Hystérésis"| Router["Sélecteur de routes & Failover"]
    Router -->|"Tunnel UDP v5 + FEC adaptatif"| Relay["Meilleur relais validé"]
    Router -->|"Fail-open / Direct (Xbox Live, DNS, hors-jeu)"| WiFi["Wi-Fi PC (192.168.1.16, IfIdx=2)"]
    Relay --> GameServer["Serveur Fortnite (AWS)"]
    Engine --> LogApp["logs/application/*.jsonl (CPU, RAM, OS, events)"]
    Engine --> LogNet["logs/network/*.jsonl (RTT, P95, jitter, loss)"]
```

### A.4 Technologies retenues
- **Moteur & CLI** : Rust (edition 2021, workspace existant `protocol/`, `client/`, `proxy/`), `tokio`, `quinn`/`rustls`, `windivert-sys` (vendored).
- **Interface graphique** : évolution et allègement de `client-gui` (Rust `eframe`/`egui`), afin de ne pas multiplier les langages ni embarquer un runtime .NET (conformément à `docs_perso/context.txt` §6).
- **Télémétrie locale** : JSON Lines (`.jsonl`) avec schéma versionné (`schema_version: 1`) + outil d'export/analyse SQLite optionnel.
- **CI/CD** : GitHub Actions (Windows x64 natif + checks Linux), publication GitHub Releases avec ZIP autonome et empreintes SHA-256.

---

## B. Résultats de l'audit

Les résultats détaillés figurent dans [`docs/AUDIT.md`](docs/AUDIT.md). Synthèse des points structurants :

- **Acquis solides à conserver** : protocole tunnel v5, FEC XOR adaptatif, plan de contrôle QUIC, registre signé des 8 relais, `OwnedHandle` WinDivert avec récupération R1/R2 contre `FWP_E_IN_USE`, mesures `latency.rs`, et l'ensemble des 30 commandes CLI existantes.
- **Problèmes critiques (P0)** :
  - `AUD-01` : Incompatibilité totale avec le trafic routé Xbox/ICS (`WinDivertLayer::Network` uniquement, ciblage par processus PC).
  - `AUD-02` : Boucle de re-routage continu CLI morte dès le 1er tick (`drop(shutdown_tx)` dans `client/src/app/live/reroute.rs`).
- **Problèmes haute priorité (P1)** :
  - `AUD-03` : Sondage 3 pings / médiane seule (`proxy_probe.rs`) et classement mono-critère sans jitter pondéré ni perte de paquets (`relay_choice.rs`).
  - `AUD-04` : `FailoverState::should_failover()` ignore `latency_threshold_us` et `loss_threshold_pct`.
  - `AUD-05` : Absence de télémétrie locale bi-flux (App/Système vs Réseau) avec rotation et export.
- **Problèmes moyenne/basse priorité (P2/P3)** :
  - `AUD-06` : Empreinte CPU/GPU de `client-gui` (OpenGL `glow` / globe 3D) à optimiser pour Intel HD 620 / 8 Go RAM.
  - `AUD-07` : Workflows CI/CD orientés upstream multi-OS, à adapter pour un ZIP Windows autonome sur `lightspeed_conv`.
  - `AUD-08` : `BypassMode::DryRun` par défaut et dépendance Npcap évitable sous Windows via WinDivert `SNIFF`.

---

## C. Roadmap (phases indépendantes)

### Phase 0 — Initialisation du fork & baseline locale
- **Objectif** : Connecter le dépôt local au dépôt personnel `inovachrist-eng/lightspeed_conv`, préserver le lien `upstream`, et établir une baseline de compilation/tests locale.
- **Fichiers concernés** : Configuration Git locale (aucun fichier source modifié).
- **Modifications attendues** : Renommer `origin` → `upstream`, ajouter `origin` → `https://github.com/inovachrist-eng/lightspeed_conv.git`, exécuter `cargo fmt --check`, `cargo clippy`, `cargo test` sur Windows.
- **Dépendances** : Validation utilisateur du présent plan.
- **Risques** : Aucun risque réseau ; vérifier l'authentification GitHub avant le premier push.
- **Critères de validation** : `git remote -v` propre ; compteurs de tests baseline documentés par crate.
- **Tests nécessaires** : Automatisés (`cargo test --workspace --exclude lightspeed-gui` + `cargo test -p lightspeed-gui`).

### Phase 1 — Étude ICS & Capture passive Xbox (`SNIFF` sans modification)
- **Objectif** : Prouver empiriquement la visibilité du trafic Xbox (`192.168.137.32`) à travers Windows ICS avec WinDivert **sans aucune redirection ni modification de paquets**.
- **Fichiers concernés** : `client/src/cli.rs`, `client/src/modes/capture_mode.rs`, `client/src/interceptor/windivert_handle.rs`, nouveau module `client/src/interceptor/forward_sniff.rs`.
- **Modifications attendues** :
  - Ajouter une commande CLI de capture passive sur `WinDivertLayer::NetworkForward` (flag `WinDivertFlags::SNIFF`) filtrable par IP source/destination (`--xbox-ip 192.168.137.32`).
  - Journaliser pour chaque flux observé : `IfIdx`, `SubIfIdx`, IP/port source et destination, protocole (UDP/TCP), volume (paquets/octets), fréquence (pps), taille moyenne des paquets.
  - Identifier où le NAT ICS (`SharedAccess`) réécrit les adresses IP/ports et distinguer les flux Fortnite (serveurs AWS dynamiques) des services Xbox Live (UDP 3074, DNS, Teredo).
- **Dépendances** : Phase 0.
- **Risques** : Aucun impact sur le trafic (mode `SNIFF` lecture seule). Retour arrière : arrêt du processus (`Ctrl+C`).
- **Critères de validation** : Capture réussie des flux Xbox pendant une partie Fortnite réelle ; rapport de cartographie des flux (IP, ports, pps, NAT) produit.
- **Tests nécessaires** : Tests unitaires de parsing/filtrage (automatisés) + test physique sur PC Windows + ICS + Xbox.

### Phase 2 — Système de télémétrie et de journalisation bi-flux
- **Objectif** : Mettre en place deux systèmes de journalisation locaux indépendants, structurés, versionnés (`schema_version: 1`), bornés et exploitables.
- **Fichiers concernés** : `client/src/paths.rs`, `client/src/config.rs`, nouveaux modules `client/src/logging/app_metrics.rs`, `client/src/logging/net_telemetry.rs`, `client/src/logging/rotation.rs`.
- **Modifications attendues** :
  - **Flux 1 (`logs/application/app-YYYY-MM-DD.jsonl`)** : version OS Windows, architecture, version app + commit, uptime, interfaces réseau, RAM/CPU/threads du processus, latence d'opérations internes, démarrages/arrêts, erreurs, changements de config/route.
  - **Flux 2 (`logs/network/net-YYYY-MM-DD.jsonl`)** : `session_id` (UUID), destination, serveur testé, route, protocole, RTT (min, avg, médiane, P90, P95, max), jitter, packet loss (%), paquets envoyés/reçus, durée test, événements de connexion/déconnexion/basculement, comparaison avant/après optimisation.
  - Rotation automatique par taille/nombre de fichiers, désactivation granulaire par configuration, filtrage strict garantissant zéro mot de passe/token/secret, commande d'export (`--export-logs` JSONL / SQLite).
- **Dépendances** : Phase 0 (indépendante de Phase 1).
- **Risques** : Surconsommation disque/CPU si écriture synchrone par paquet → utiliser un buffer borné + flush asynchrone périodique.
- **Critères de validation** : Les deux flux écrivent séparément, respectent le schéma v1, pivotent automatiquement au seuil configuré, et consomment < 1 % CPU / < 5 Mo RAM.
- **Tests nécessaires** : Tests unitaires (schéma, rotation, absence de secrets, percentiles P90/P95) + test d'endurance local.

### Phase 3 — Optimisation intelligente des routes & résilience réseau instable
- **Objectif** : Remplacer le classement mono-critère par un moteur de scoring multi-métriques configurable, corriger le re-routage continu et gérer les réseaux instables sans flapping.
- **Fichiers concernés** : `client/src/modes/proxy_probe.rs`, `client/src/route/relay_choice.rs`, `client/src/route/selector.rs`, `client/src/route/failover.rs`, `client/src/app/live/reroute.rs`, `client/src/app/history.rs`, `client/src/config.rs`.
- **Modifications attendues** :
  - Enrichir `probe_single_proxy` (nombre de pings configurable, ex. 10–20) pour retourner `ProbeStats { min, avg, median, p90, p95, max, jitter_ms, packet_loss_pct, sent, received }`.
  - Implémenter un `RouteScorer` configurable pondérant : **RTT** (médiane + P95), **Jitter**, **Packet Loss**, **Stability** (variance historique), **Route Quality** (score composite 0–100) et **Availability**.
  - Corriger `app/live/reroute.rs::spawn` (ne plus `drop(shutdown_tx)` immédiatement).
  - Activer l'évaluation effective de `latency_threshold_us` et `loss_threshold_pct` dans `route/failover.rs`.
  - Ajouter une machine à états anti-flapping : hystérésis configurable, *dwell time* minimum, distinction dégradation temporaire (pic isolé) vs persistante (N fenêtres consécutives), conservation de l'historique des performances par route.
  - Ne jamais qualifier une route d'« optimisée » sans comparaison directe mesurée.
- **Dépendances** : Phase 2 (pour journaliser chaque test et décision dans `logs/network/`).
- **Risques** : Sur-sollicitation des relais par des sondes trop fréquentes → borner l'intervalle de sondage et le nombre de paquets.
- **Critères de validation** : Sur profils simulés (perte 5 %, jitter 40 ms, pic transitoire 2 s vs congestion 60 s), le sélecteur choisit la route la plus stable sans osciller.
- **Tests nécessaires** : Tests unitaires déterministes (scoring, hystérésis, failover, non-flapping) + tests réseau réels avant/après.

### Phase 4 — Passerelle Xbox & Redirection contrôlée via ICS
- **Objectif** : Permettre le tunneling ciblé du trafic Fortnite de la Xbox (`192.168.137.32`) à travers le PC Windows sans dégrader le NAT Xbox ni les autres flux.
- **Fichiers concernés** : `client/src/interceptor/mod.rs`, `client/src/interceptor/windows.rs`, `client/src/capture/windivert_redirect.rs`, `client/src/config.rs`, `client/src/cli.rs`.
- **Modifications attendues** :
  - Ajouter `CapturePolicy::ForwardHost { host_ip: Ipv4Addr, if_idx: Option<u32>, port_range: (u16, u16) }` opérant sur `WinDivertLayer::NetworkForward`.
  - Appliquer une liste d'exclusions stricte (DNS 53, DHCP 67/68, Xbox Live 3074, Teredo 3544, mDNS/SSDP/NetBIOS, RFC1918, relais eux-mêmes).
  - Implémenter l'injection retour vers l'IP de la Xbox sur l'interface Ethernet avec calcul complet des checksums IPv4 + UDP (`WinDivertHelperCalcChecksums` ou calcul logiciel vérifié).
  - Prévoir un mécanisme **fail-open** immédiat (arrêt d'urgence qui ferme le handle divert et rend instantanément la main à ICS).
- **Dépendances** : Validation complète de Phase 1 (cartographie NAT ICS) et Phase 3 (scoring).
- **Risques** : Coupure temporaire de la session Xbox en cas de mauvaise injection ou d'erreur NAT → mitigué par mode `--dry-run`, filtrage strict, et arrêt d'urgence `Ctrl+C` / kill-switch.
- **Critères de validation** : Partie Fortnite complète sur Xbox routée via le PC sans déconnexion ; NAT Type Xbox préservé ; comparaison mesurée direct ICS vs relais LightSpeed consignée dans `logs/network/`.
- **Tests nécessaires** : Tests unitaires de construction/checksum de paquets et règles d'exclusion + tests physiques sur PC + ICS + Xbox.

### Phase 5 — Optimisation ressources PC & Interface Windows
- **Objectif** : Garantir une empreinte minimale sur Intel Core i5-7300U / 8 Go RAM / Intel HD 620 et exposer les fonctionnalités Xbox/scoring dans l'interface.
- **Fichiers concernés** : `client-gui/src/app.rs`, `client-gui/src/globe.rs`, `client-gui/src/config.rs`.
- **Modifications attendues** :
  - Ajouter un mode léger par défaut (réduction de la fréquence de rafraîchissement en arrière-plan, option de désactivation du globe 3D OpenGL).
  - Afficher dans l'UI : état passerelle Xbox/ICS, flux détectés, score détaillé des routes (RTT, P95, jitter, perte), comparaison directe vs tunnel.
- **Dépendances** : Phases 2, 3, 4.
- **Risques** : Régression d'accessibilité ou de rendu `egui` → exécuter `cargo test -p lightspeed-gui`.
- **Critères de validation** : Consommation mesurée < 100 Mo RAM et < 3 % CPU en veille/actif sur le PC cible.
- **Tests nécessaires** : Tests `client-gui` + mesures de ressources physiques sur plusieurs heures.

### Phase 6 — Workflow CI/CD & Releases automatiques ZIP Windows
- **Objectif** : Automatiser vérification, tests, compilation Windows x64 et publication d'un ZIP autonome sur GitHub Releases (`inovachrist-eng/lightspeed_conv`).
- **Fichiers concernés** : `.github/workflows/ci.yml`, `.github/workflows/release-windows.yml` (ou adaptation de `release.yml`), script d'empaquetage `scripts/package-windows.ps1`.
- **Modifications attendues** :
  - **CI (push sur branche principale + PR)** : `cargo fmt --all --check`, `cargo clippy`, `cargo test` (client, protocol, proxy, gui), `cargo audit` / `cargo deny`, compilation release Windows x64 (`--features quic,windivert-redirect`).
  - **Release (tags `v*.*.*` uniquement)** : génération d'une archive autonome `LightSpeed-Windows-vX.Y.Z-x86_64.zip` contenant :
    ```text
    LightSpeed-Windows/
    ├── lightspeed.exe
    ├── lightspeed-gui.exe
    ├── WinDivert.dll
    ├── WinDivert64.sys
    ├── LICENSE.windivert
    ├── config/
    ├── logs/
    │   ├── application/
    │   └── network/
    ├── data/
    ├── VERSION.txt (version + commit SHA)
    ├── README.md
    ├── CHANGELOG.md
    └── LICENSE
    ```
  - Génération automatique de `SHA256SUMS.txt` et publication sur GitHub Releases (aucun secret embarqué ; préservation de `config/` et `logs/` lors des mises à jour).
- **Dépendances** : Phases 0 à 5 (peut être testé dès la Phase 0 sur un tag pré-release `v0.1.0-alpha.1`).
- **Risques** : Oubli d'un binaire WinDivert dans le ZIP → vérifié par un test d'intégrité de l'archive dans le workflow.
- **Critères de validation** : Push d'un tag de test génère une GitHub Release contenant le ZIP téléchargeable et `SHA256SUMS.txt` valides.
- **Tests nécessaires** : Exécution réelle sur GitHub Actions + test d'extraction et premier démarrage sur le PC Windows 11.

### Phase 7 — Tests complets & validation
- **Objectif** : Valider fonctionnellement, en réseau, en ressources et en distribution l'ensemble de la solution, en distinguant systématiquement tests **automatisés**, **simulés** et **physiques**.
- **Fichiers concernés** : `client/tests/*`, `docs/TESTING.md`.
- **Modifications attendues** : Exécution de la matrice complète (fonctionnel, réseau instable/avant-après, endurance RAM/CPU sur plusieurs heures, cycle de vie ZIP installation/mise à jour/conservation des données, connectivité Xbox).
- **Dépendances** : Phases 1 à 6.
- **Risques** : Confondre résultat simulé et mesure réelle → interdiction stricte ; chaque rapport de test précise son type.
- **Critères de validation** : Zéro régression sur les tests existants ; stabilité confirmée sur session longue ; preuves chiffrées archivées.

### Phase 8 — Documentation et transmission
- **Objectif** : Produire une documentation complète permettant à toute autre IA de reprendre le projet immédiatement.
- **Fichiers concernés** : `docs/ARCHITECTURE.md`, `docs/AUDIT.md`, `docs/NETWORK.md`, `docs/ROUTING.md`, `docs/TELEMETRY.md`, `docs/WINDOWS_BUILD.md`, `docs/CI_CD.md`, `docs/TESTING.md`, `docs/DEVELOPMENT.md`, `PLAN_DEVELOPPEMENT.md`, `CHANGELOG.md`, `README.md`.
- **Dépendances** : Mise à jour continue à chaque phase, finalisation en Phase 8.
- **Critères de validation** : Tous les choix techniques, commandes utiles, schémas de données et points ouverts sont à jour.

---

## D. Checklist de progression

- [x] Audit du projet existant (`docs/AUDIT.md`)
- [x] Analyse des fonctionnalités réseau (`docs/AUDIT.md` §4)
- [x] Définition de l'architecture cible (`PLAN_DEVELOPPEMENT.md` §A.3)
- [x] Mise en place de la télémétrie (Phase 2 — `client/src/logging/`, tests automatisés OK)
- [x] Optimisation de la sélection des routes (Phase 3 — `scoring.rs`, `failover.rs`, `reroute.rs`, tests automatisés OK)
- [x] Tests de stabilité (simulations unitaires anti-flapping / failover / 991 tests client + 100 tests protocol OK)
- [x] Configuration du workflow CI/CD (Phase 6 — `.github/workflows/windows-release.yml`)
- [x] Génération automatique des releases (Phase 6 — job `release` sur tags `v*.*.*`)
- [x] Génération du ZIP Windows (Phase 6 — `scripts/package-windows.ps1` + `SHA256SUMS.txt`)
- [x] Tests sur PC (build release Windows x64, `--status`, `--xbox-gateway --dry-run` vérifiés localement)
- [ ] Tests de connectivité avec Xbox (test physique à exécuter en Administrateur sur PC + ICS + Xbox : `lightspeed.exe --xbox-sniff --xbox-ip 192.168.137.32 --sniff-seconds 60`)
