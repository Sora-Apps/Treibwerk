# Treibwerk — WHQL-Treibermanager, Treiberprüfer & Sicherheits-Tresor

[![Release](https://img.shields.io/github/v/release/Sora-Apps/Treibwerk?label=Release&color=3B82F6)](https://github.com/Sora-Apps/Treibwerk/releases/latest)
[![Platform](https://img.shields.io/badge/Windows%2011-x64-0F172A?logo=windows)](https://github.com/Sora-Apps/Treibwerk/releases)
[![Python](https://img.shields.io/badge/Python-3.15%20%7C%20PyQt6-1D4ED8)](https://github.com/Sora-Apps/Treibwerk)
[![License: MIT](https://img.shields.io/badge/Lizenz-MIT-2563EB)](LICENSE)

**Treibwerk** ist ein moderner, portabler Windows-11-WHQL-Treibermanager im eigenständigen **Obsidian-&-Saphirblau**-Design (Dunkel + Porzellan & Saphir Hell mit nahtloser Windows-11-DWM-Titelleiste) — **komplett ohne Bloatware, ohne Auto-Scan beim Start und ohne unsignierte Drittanbieter-Mirrors**.

---

## Download, Installation & Portabel-Modus

### 1. Offizieller Download & SHA-256-Prüfung
Lade **`Treibwerk-Setup.exe`** und **`Treibwerk-Setup.exe.sha256`** über die [GitHub Releases](https://github.com/Sora-Apps/Treibwerk/releases/latest) herunter und prüfe die Signatur-/Hash-Integrität optional vor dem Start per PowerShell:

```powershell
Get-FileHash .\Treibwerk-Setup.exe -Algorithm SHA256
Get-Content .\Treibwerk-Setup.exe.sha256
```

### 2. Zwei Betriebsmodi in `Treibwerk-Setup.exe`
Beim Start von `Treibwerk-Setup.exe` stehen zwei vollwertige Modi zur Wahl:

- **Reguläre Installation:** Installiert Treibwerk standardmäßig nach `C:\Program Files\Treibwerk` inkl. Windows-Deinstaller (`Treibwerk.exe --uninstall`) sowie optionalen Startmenü- und Desktop-Verknüpfungen (die bei einer Deinstallation automatisch sauber entfernt werden).
- **Portabel-Modus (*Nur Portabel*):** Entpackt sofort einen eigenständigen portablen Ordner (`Treibwerk.exe` + `_internal\` + `Daten\{backups,reports,staging}`) — **ohne** Registry-Einträge und **strikt ohne** Verknüpfungen.

---

## Die 4 Bereiche der Oberfläche

Über die 212 px breite Fluent-Seitenleiste erreichst du alle Funktionen direkt in vier klar strukturierten Bereichen:

1. **Updates**
   - **Sofort-Start ohne Auto-Scan:** Kein automatischer Scan und kein Hintergrund-Traffic beim Programmstart.
   - **Hersteller-WHQL direkt:**
     - **NVIDIA GeForce** (`*.download.nvidia.com`) inkl. umschaltbarem **Game-Ready- / Studio-Zweig**, integriertem deutschen **NVIDIA Clean-Install & Tweaker** und merkfähigem Profil nach dem Download.
     - **AMD Radeon & AM4/AM5-Chipsatz** (`drivers.amd.com`) mit **Adrenalin- & Chipsatz-Direkt-Installation** und merkfähigem Profil.
     - **Intel DSA** (`dsadata.intel.com` / `downloadmirror.intel.com`) für Grafik, WLAN, LAN, Bluetooth & Systemtreiber — strikt ohne Intel-Bloatware.
   - **Paralleler Alle-Geräte-HWID-Tiefenscan:** Prüft übrige Geräte über **Microsoft Update Catalog & Windows Update (WUA)**, filtert Hersteller-Dubletten sauber aus und prüft strikt nur auf **neuere** Versionen (kein Downgrade, keine Doppelangebote).
   - **2-Phasen-Ablauf, Neustart-Erkennung & Übersicht:** Erst alle gewählten Pakete mit Live-Geschwindigkeit herunterladen & signaturprüfen, erst danach transaktional installieren. Erkennt ausstehende Treiber-Neustarts automatisch per Hinweis-Banner; die Pop-Out-Ansicht ***Aktuelle Geräte*** zeigt alle aktuellen OEM-/Inbox-Treiber nach Kategorie.

2. **Bereinigung**
   - **Direkte OEM-DriverStore-Bereinigung:** Entfernt bereinigbare OEM-Pakete via `pnputil /delete-driver /uninstall /force` inkl. Dry-Run-Simulation und Sicherheits-Bestätigungsdialog.
   - **Konsequenter Geräteschutz:** Monitore, Drucker, Tastatur, Maus und Windows-Inbox-Treiber sowie aktive Boot-/Systemdienste, TPM-/Sicherheitsgeräte, Antivirus-/Security-Filter (`AntiVirus`, `ActivityMonitor`, `SecurityEnhancer`), Firmware, aktive/onboard Chipsatz-/Speichercontroller und aktive Netzwerk-/WLAN-Treiber bleiben geschützt.

3. **Werkzeuge**
   - Symmetrisches **3×3-Werkzeuge-Raster** in zwei Gruppen:
     - **System-Diagnose & Reparatur (6 Kacheln):** *Geräte-Diagnose* (inkl. Offline-Klartext-Erkennung für unbekannte Code-28-Geräte), *Inkompatible Treiber*, *Audiodienst neu starten*, *Netzwerk & DNS leeren*, *Anzeige & Skalierung*, *Systeminformationen*-Dashboard (Hardware, HVCI, Secure Boot, Resizable BAR, HAGS, WDDM, TPM & Berichte).
     - **Treiber- & Gaming-Werkzeuge (3 Kacheln):** *Spiel-Laufzeiten & DLLs* (Visual C++, DirectX, .NET, Vulkan & OpenAL), *Offline-Treiberpaket* (Netzwerktreiber exportieren & lokale `.inf` installieren), *DriverStore bereinigen*.

4. **Protokoll**
   - **100 % Deutsch** mit zwei Reitern:
     - **Export & Berichte:** Interaktiver **Treiber-Rollback & Sicherungs-Tresor** (fehlerhafte Treiber deinstallieren & vorherige Version direkt wiederherstellen, manuelle OEM-Treiber-Sicherung, SHA-256-Prüfung & Inbox-Rückfall), Offline-Netzwerktreiber-Export sowie HTML- und JSON-Systemberichte.
     - **Sicherheitsprotokoll:** Durchsuchbare SQLite-WAL-Datenbank (`Daten\treibwerk_audit.db`) mit Kategoriefilter, CSV-Export und Detail-Vorschau.

---

## Sicherheitsarchitektur & WHQL-Garantie

### 1. Reiner User-Mode & native Win32-APIs
- **Kein eigener Kernel-Treiber (`.sys`):** Treibwerk läuft zu 100 % im sicheren User-Mode, kann dadurch selbst keinen Bluescreen (BSOD) auslösen und nutzt ausschließlich signierte Windows-APIs (`wintrust.dll`, `crypt32.dll`, `setupapi.dll`, `imagehlp.dll`, `dwmapi.dll`, `pnputil.exe`, WUA COM).
- **Strikte WHQL- & Signaturprüfung:** Jedes Paket wird per `WinVerifyTrust` (inkl. `WTD_REVOKE_WHOLECHAIN`), Microsoft-WHQL-EKU-OIDs, X.509-Herstellerprüfung sowie einer **TOCTOU-Re-Verifizierung** unmittelbar vor der Installation geprüft.

### 2. 10-Punkte-Treiberprüfer (Pre-Flight Sandbox)
Jede `.inf`-, `.cab`-, `.zip`-Datei und jeder Treiberordner wird isoliert geprüft, bevor ein Byte an Windows geändert wird:
1. **INF-Struktur & Syntax** (UTF-16/UTF-8/CP1252, `[Version]`, `[Manufacturer]`, `[Models]`)
2. **Architektur & Windows-Version** (blockiert u. a. x86-/ARM64-Fremdtreiber auf Windows 11 x64)
3. **Hardware-ID-Abgleich** mit exakt diesem PC
4. **Paket-Vollständigkeit** (alle deklarierten `[SourceDisksFiles]`-Dateien vorhanden)
5. **Digitale Katalog-Signatur (`.cat`)** via `WinVerifyTrust`
6. **Strikte Microsoft-WHQL-Zertifizierung** (Subject CN, Microsoft CA & WHQL-EKU-OIDs)
7. **Katalog-Integrität (Einzeldatei-Hashes)** via `CryptCATOpen` & `CryptCATAdminCalcHashFromFileHandle2`
8. **PE-Binär- & HVCI-Kernisolierungsprüfung** (`.sys` x64 inkl. Multi-Arch-Filter, gültige PE-Prüfsumme, keine `W+X`-Sektionen, `SectionAlignment >= 4096 B`, `NX_COMPAT`)
9. **Versions- & Downgrade-Schutz** gegen die aktuell laufende Treiberversion
10. **Boot- & Systemschutz-Einstufung** (Speicher/NVMe, Chipsatz, GPU, Netzwerk)

### 3. Transaktionaler Schutzschild, 25-Sekunden-Watchdog & Jederzeit-Rollback
Vor jeder Treiberinstallation erstellt Treibwerk automatisch einen **Windows-Systemwiederherstellungspunkt** sowie ein **SHA-256-verifiziertes Treiber-Backup** (bzw. einen **Inbox-Rückfallpunkt** bei Windows-Standardtreibern) inkl. **`EmergencyRollback.ps1`** (funktioniert auch im Abgesicherten Modus). Nach der Installation prüft der **Post-Install-Gesundheitstest** (`ConfigManagerErrorCode == 0`), und der **25-Sekunden-Rollback-Watchdog** stellt bei ausbleibender Bestätigung automatisch die Vorversion wieder her. Über **Protokoll → Treiber-Rollback & Sicherungs-Tresor** lässt sich zudem jederzeit ein fehlerhafter neuer Treiber deinstallieren und direkt durch die gesicherte Vorversion ersetzen.

---

## Sicherer In-App-Updater (`Einstellungen → App-Update`)

- Prüft [GitHub Releases](https://github.com/Sora-Apps/Treibwerk/releases) über eine strikte **HTTPS-Host-Whitelist** (inkl. Redirect-Prüfung).
- Zeigt den Update-Typ (*Patch-Update*, *Funktionsupdate* oder *Hauptversion*) samt Release-Notes direkt in den Einstellungen an.
- Verifiziert den PE-`MZ`-Header und den SHA-256-Hash (`hmac.compare_digest`, Fail-Closed) gegen `Treibwerk-Setup.exe.sha256`.
- Führt über `Treibwerk-Setup.exe --update-target ...` ein nahtloses **In-Place-Update** für installierte und portable Instanzen durch — unter vollständigem Erhalt von `Daten\` und bestehenden Verknüpfungen.

---

## Entwicklung, Tests & Build

### Abhängigkeiten installieren & direkt aus dem Quellcode starten
```powershell
pip install -r .\Quellcode\requirements.txt
cd Quellcode
python run.py
```

### Automatisierte Test-Suite (schreibgeschützt fürs OS)
```powershell
cd Quellcode
python -B -m unittest discover -s tests -v
```

### Installer (`Treibwerk-Setup.exe` + `.sha256`) neu bauen
```powershell
powershell -ExecutionPolicy Bypass -File .\Quellcode\build_installer.ps1
```
Erstellt die vollständige `--onedir`-App (`Treibwerk.exe` + `_internal\`), verpackt sie in **`Treibwerk-Setup.exe`** inkl. **`Treibwerk-Setup.exe.sha256`** im Hauptordner und bereinigt temporäre Build-Artefakte automatisch.

### Portabler Speicherort (`Daten\`)
Alle Backups, Berichte, Staging-Dateien und das Audit-Protokoll (`treibwerk_audit.db`) liegen portabel in `Daten\` direkt neben `Treibwerk.exe` — es wird **nichts** in `AppData` abgelegt.

---

## Lizenz

Dieses Projekt steht unter der [MIT-Lizenz](LICENSE).
