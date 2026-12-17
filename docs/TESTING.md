# Stratégie de Tests & Validation

Chaque résultat de test distingue strictement :
- **Tests automatisés (`cargo test`)** : déterministes, exécutés en local et en CI.
- **Tests simulés** : profils de perte/jitter/congestion unitaires dans `scoring.rs`, `failover.rs`, `forward_sniff.rs`.
- **Tests physiques** : exécutés sur le PC Windows 11 (i5-7300U / 8 Go RAM) + ICS + Xbox (`192.168.137.32`).

## Commandes de vérification automatisée
```powershell
cargo fmt --all --check
cargo clippy -p lightspeed-protocol -p lightspeed-client --features quic,windivert-redirect --all-targets
cargo test -p lightspeed-protocol
cargo test -p lightspeed-client --features quic,windivert-redirect --lib
cargo test -p lightspeed-gui
```

## Protocole de test physique Xbox (à exécuter en Administrateur)
1. Vérifier le statut : `.\lightspeed.exe --status`
2. Vérifier le filtre passerelle sans interception : `.\lightspeed.exe --xbox-gateway 192.168.137.32 --dry-run`
3. Lancer une partie Fortnite sur Xbox et exécuter la capture passive lecture seule :
   `.\lightspeed.exe --xbox-sniff --xbox-ip 192.168.137.32 --sniff-seconds 60`
4. Exporter les logs pour analyse : `.\lightspeed.exe --export-logs .\session-xbox.json`
