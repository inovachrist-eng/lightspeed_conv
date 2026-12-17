# Plan d'Ouverture de NAT Xbox (Strict → Modéré / Ouvert) & Fluidité

> **Important** : Aucun paramètre réseau Windows ou routeur n'est modifié automatiquement par LightSpeed. Ce guide documente le diagnostic exact et les 3 solutions applicables par l'utilisateur.

---

## 1. Pourquoi votre Xbox est en **NAT Strict**

Votre topologie actuelle crée un **Double NAT** :
```text
Internet → [NAT #1 : Routeur FAI 192.168.1.1] → Wi-Fi PC (192.168.1.16)
         → [NAT #2 : Windows ICS 192.168.137.1] → Xbox (192.168.137.32)
```
Windows ICS (`SharedAccess`) ne transmet pas les requêtes UPnP de la Xbox vers le routeur et ne mappe pas automatiquement le port entrant **UDP 3074** (Xbox Live) vers `192.168.137.32`. La Xbox bascule alors en **NAT Strict** (et passe par Teredo `UDP 3544`, observé dans vos logs).

---

## 2. Étape 0 — Vérifier l'absence de CGNAT FAI (lecture seule)

Connectez-vous à l'interface web de votre routeur (`http://192.168.1.1`) et regardez l'**adresse IP WAN (Internet)** :
- Si elle commence par **`100.64.x.x` à `100.127.x.x`** (ou `10.x.x.x`) → votre FAI fait du **CGNAT** (voir Option C).
- Sinon → vous avez une **IPv4 publique** et les Options A ou B fonctionnent immédiatement.

---

## 3. Les 3 solutions pour passer en NAT Modéré ou Ouvert

### Option A (Recommandée) — Garder ICS + `--xbox-gateway` et ouvrir UDP 3074
**Avantage** : conserve **100 % de compatibilité** avec `--xbox-gateway` sur `WinDivertLayer::Forward`.  
**Résultat attendu** : **NAT Modéré** (voire **Ouvert**).

1. **Sur votre routeur (`http://192.168.1.1`)** :
   - Fixer l'IP du PC en DHCP statique : MAC `50-E0-85-CE-87-86` → **`192.168.1.16`**.
   - Ouvrir / rediriger vers **`192.168.1.16`** (ou activer DMZ sur `192.168.1.16`) :
     - **UDP** : `3074`, `88`, `500`, `3544`, `4500`
     - **TCP** : `3074`
2. **Sur votre PC Windows 11 (uniquement si vous validez cette modification)** :
   - Ouvrir le port UDP 3074 dans le pare-feu Windows :
     ```powershell
     New-NetFirewallRule -DisplayName "Xbox Live UDP 3074" -Direction Inbound -Protocol UDP -LocalPort 3074 -Action Allow
     ```
   - Dans *Connexions réseau* (`ncpa.cpl`) → Propriétés de la carte **Wi-Fi** → onglet **Partage** → bouton **Paramètres...** → **Ajouter** un service :
     - Nom : `Xbox Live 3074`
     - IP du réseau : `192.168.137.32`
     - Port externe / interne : `3074` (**UDP**)
3. Redémarrer la Xbox et tester **Paramètres → Général → Paramètres réseau → Tester le type de NAT**.

### Option B — Pont Réseau Windows (L2 Bridge Wi-Fi ↔ Ethernet)
- Supprime complètement le Double NAT : la Xbox reçoit une IP directe `192.168.1.x` du routeur, et l'UPnP du routeur la passe directement en **NAT Ouvert**.
- **Limite technique** : certaines cartes Wi-Fi (dont Intel AC 8265) restreignent le pontage L2 (mode 3-adresses 802.11) et le trafic ponté L2 ne traverse plus `WinDivertLayer::Forward` de la même manière qu'ICS. À n'utiliser que si vous privilégiez le NAT Ouvert natif sans tunneling ICS.

### Option C — Si votre FAI applique du CGNAT (`100.64.x.x`)
- Aucune redirection sur le routeur ne peut ouvrir le NAT derrière un CGNAT.
- Solutions : demander une IPv4 publique dédiée (souvent gratuite sur demande chez de nombreux FAI) ou router l'ensemble de la Xbox via un VPS dédié.

---

## 4. Leviers concrets pour la fluidité et la latence face aux ennemis

1. **`--xbox-gateway` v2 sur Madrid (`65.20.99.61:4434`)** : stabilisation des routes FAI (`dTTL=5` éliminé), buffers UDP 512 Ko anti-rafales, keepalive 5 s + verrouillage rapide 30 paquets.
2. **NAT Modéré/Ouvert (Option A ci-dessus)** : réduit les délais de matchmaking et évite le fallback Teredo.
3. **Priorité physique** : votre Wi-Fi local est déjà excellent (`1,0 ms` vers `192.168.1.1`) ; si un câble Ethernet PC ↔ Routeur est envisageable, il éliminera définitivement tout risque d'interférence radio.
