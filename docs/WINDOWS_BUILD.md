# Build Windows & Packaging ZIP Autonome

## 1. Prérequis locaux (vérifiés sur Windows 11 x64)
- Rust toolchain `1.100.0` / `1.100.1` (`rust-toolchain.toml`)
- Outils MSVC (Visual Studio Build Tools)
- Pilote signé WinDivert déjà présent dans `client/windivert/` (`WinDivert.dll`, `WinDivert64.sys`, `LICENSE.windivert`).

## 2. Compilation locale
```powershell
cargo build --release -p lightspeed-client --features quic,windivert-redirect
# Optionnel : GUI
cargo build --release -p lightspeed-gui
```

## 3. Génération du ZIP Windows portable & SHA-256
```powershell
.\scripts\package-windows.ps1
```
Produit `dist-windows\LightSpeed-Windows-v<version>-x86_64.zip` et `dist-windows\SHA256SUMS.txt` contenant :
- `lightspeed.exe` (+ `lightspeed-gui.exe` si compilé)
- `WinDivert.dll`, `WinDivert64.sys`, `LICENSE.windivert`
- `config/lightspeed.example.toml`, `logs/application/`, `logs/network/`, `data/`
- `VERSION.txt` (version + commit SHA + date UTC), `README.md`, `CHANGELOG.md`, `LICENSE`

**Mises à jour** : décompresser la nouvelle archive en conservant vos dossiers `config/` et `logs/` existants.
