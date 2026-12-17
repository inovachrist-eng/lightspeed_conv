# Architecture Réseau & Passerelle Xbox / Windows ICS

## 1. Topologie physique de référence
```text
Internet / Routeur (192.168.1.1)
    │
Wi-Fi PC : Intel Dual Band Wireless-AC 8265 (IfIdx=2, 192.168.1.16)
    │
Windows ICS (Service SharedAccess)
    │
Ethernet PC : Intel I219-V (IfIdx=11, 192.168.137.1)
    │
Xbox : 192.168.137.32 (DNS 192.168.137.1, ping local PC↔Xbox ~1 ms)
```

## 2. Pourquoi `WinDivertLayer::NetworkForward` est indispensable
- `WinDivertLayer::Network` ne voit que les paquets locaux au PC Windows.
- Le trafic de la Xbox routé par ICS traverse `WinDivertLayer::NetworkForward`.
- **Règle d'or** : un changement de DNS ne constitue **pas** une optimisation du routage IP.

## 3. Étape 1 obligatoire : Capture passive (`--xbox-sniff`)
Avant toute redirection active, lancer une capture **lecture seule** (`WinDivertFlags::SNIFF`, aucune modification ni perte de paquet) pendant une partie Fortnite sur Xbox (en tant qu'Administrateur) :
```powershell
.\lightspeed.exe --xbox-sniff --xbox-ip 192.168.137.32 --sniff-seconds 60
```
Les flux observés sont classés (`XboxInfra`, `CandidateGameUdp`, `Other`) et enregistrés dans `logs/network/xbox-sniff.jsonl`.

## 4. Mode passerelle & exclusions NAT Xbox (`--xbox-gateway`)
Pour inspecter le filtre `NetworkForward` sans ouvrir de handle divert :
```powershell
.\lightspeed.exe --xbox-gateway 192.168.137.32 --dry-run
```
**Ports exclus en dur (`XBOX_INFRA_DENYLIST_PORTS`)** : DNS (53), DHCP (67/68), NetBIOS (137-139), SSDP (1900), **Xbox Live (3074)**, **Teredo (3544)**, mDNS (5353), adresses RFC 1918 et relais LightSpeed.

**Checksums retour** : `build_ipv4_udp_with_checksum()` calcule le checksum IPv4 **et** le checksum UDP complet (RFC 768 avec pseudo-en-tête) pour l'injection vers l'interface Ethernet.

**Fail-open** : l'arrêt du processus ferme immédiatement le handle WinDivert et restitue le routage Windows ICS natif.
