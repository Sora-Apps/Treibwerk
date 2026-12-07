# Treibwerk — WHQL-Treibermanager, Treiberprüfer & Sicherheits-Tresor

**Treibwerk** ist ein modernes Windows-Treiberverwaltungs-, Prüf- und Sicherungsprogramm im Obsidian-&-Saphirblau-Design — **komplett ohne Bloatware, ohne unsignierte Drittanbieter-Mirrors und mit maximalem Betriebssystemschutz**.

---

## Design, Geschwindigkeit & Direkte NVIDIA-/AMD-Treiber

- **Entschlackte 3-Bereiche-Oberfläche:** Nur noch 3 klare Bereiche (`Updates & Scan`, `Sichere Bereinigung`, `Export & Protokoll`) — die kryptografische WHQL-/Signatur- & HVCI-Prüfung läuft automatisch bei jedem Download im Hintergrund mit.
- **NVIDIA & AMD direkt vom Hersteller (WHQL):**
  - **NVIDIA GeForce** wird direkt über NVIDIAs offizielle API (`de.download.nvidia.com`) als WHQL-Paket bezogen — keine veralteten Microsoft-GPU-Treiber mehr.
  - **AMD Chipsatz (AM5/AM4, z. B. X670E/B650/X870E) & AMD Radeon** werden direkt von `drivers.amd.com` als offizielle WHQL-Pakete geladen.
  - Jede heruntergeladene Hersteller-`.exe` wird vor der Installation kryptografisch per Windows `WinVerifyTrust` & X.509-Signaturgeber (`NVIDIA Corporation` / `Advanced Micro Devices`) verifiziert.
  - Optional können übrige Geräte (LAN, WLAN, Audio, Bluetooth) über Windows Update geprüft werden (NVIDIA-/AMD-Einträge von Microsoft werden dabei automatisch ausgefiltert).
- **Ruhiges Windows-11-Design (Matt-Dunkel & Klassisch Hell):** Fast monochromes Anthrazit-Dunkel — über den **Design-Umschalter** links unten jederzeit umschaltbar.
- **Sofort-Start ohne Bremsen:** Kein automatischer Scan und kein Speedtest beim Programmstart.
- **Live-Downloadgeschwindigkeit & 2-Phasen-Ablauf:** Zeigt live **Downloadgeschwindigkeit** (`MB/s` / `KB/s`), **`Heruntergeladen: X / Y Dateien`**, Fortschrittsbalken, Restzeit und **`Installiert: X / Y`**. Erst alle gewählten Pakete herunterladen & signaturprüfen, erst **hinterher** mit Wiederherstellungspunkt, Treiber-Backup und automatischer Geräte-Gesundheitsprüfung installieren.

---

## Sicherheitsarchitektur & WHQL-Garantie

### 1. Was bedeutet WHQL-Zertifizierung technisch?
- **WHQL (Windows Hardware Quality Labs)** ist das offizielle Microsoft-Prüf- und Signaturprogramm für **Windows-Gerätetreiber** (`.cat`/`.sys`/`.inf`), signiert vom *Microsoft Windows Hardware Compatibility Publisher* mit offiziellen Microsoft-EKU-OIDs (`1.3.6.1.4.1.311.10.3.5`, `1.3.6.1.4.1.311.10.3.5.1`, `1.3.6.1.4.1.311.10.3.39`, `1.3.6.1.4.1.311.10.3.6`).
- **Treibwerk selbst läuft zu 100 % im sicheren User-Mode**: Es installiert **keinen** eigenen Kernel-Treiber (`.sys`), kann dadurch selbst keinen Bluescreen (BSOD) auslösen und nutzt ausschließlich offizielle, von Microsoft signierte Windows-APIs (`wintrust.dll`, `crypt32.dll`, `setupapi.dll`, `pnputil.exe`, `dism.exe`, Windows Update Agent COM).
- **Strikte WHQL-Pflicht für Treiber**: Jeder Treiber wird vor einer Installation kryptografisch gegen Microsoft WHQL, Zertifikatskette, Zeitstempel und Katalog-Einzeldatei-Hashes geprüft. Unsignierte, manipulierte oder nicht-WHQL-zertifizierte Pakete werden hart blockiert.

### 2. Der 10-Punkte-Treiberprüfer (Pre-Flight Sandbox — OHNE OS-Eingriff!)
Prüft jede `.inf`-, `.cab`-, `.zip`-Datei oder jeden Treiberordner **vollständig isoliert**, bevor ein einziges Byte an Windows geändert wird:
1. **INF-Struktur & Syntax** (UTF-16/UTF-8/CP1252, `[Version]`, `[Manufacturer]`, `[Models]`)
2. **Architektur & Windows-Version** (blockiert z. B. 32-Bit-Treiber auf 64-Bit-Windows)
3. **Hardware-ID-Abgleich mit genau DIESEM PC** (verhindert unpassende Treiber)
4. **Paket-Vollständigkeit** (alle in `[SourceDisksFiles]` deklarierten Dateien vorhanden?)
5. **Digitale Katalog-Signatur (`.cat`)** via nativem `WinVerifyTrust`
6. **Strikte Microsoft-WHQL-Zertifizierung** (Subject CN, Microsoft CA & WHQL EKU-OIDs — **BLOCKIEREND**)
7. **Katalog-Integrität (Einzeldatei-Hashes)** via `CryptCATOpen` & `CryptCATAdminCalcHashFromFileHandle2` (erkennt bereits 1 manipuliertes Byte!)
8. **PE-Binär- & HVCI-Kernisolierungsprüfung** (`.sys` x64, gültige PE-Prüfsumme, keine `W+X`-Sektionen, `SectionAlignment >= 4096 B`, `NX_COMPAT`)
9. **Versions- & Downgrade-Schutz** (vergleicht gegen aktuell laufende Treiberversion)
10. **Boot- & Systemschutz-Einstufung** (Speicher/NVMe, Chipsatz, GPU, Netzwerk)

### 3. Transaktionaler Schutzschild & 25-Sekunden Rollback-Watchdog
Vor jeder Treiberinstallation:
1. Harte WHQL- & Pre-Flight-Sperre
2. Automatischer **Windows-Systemwiederherstellungspunkt**
3. Automatisches **SHA-256-verifiziertes Backup** des aktuell aktiven Treibers + eigenständiges **`EmergencyRollback.ps1`** (funktioniert sogar im Windows Abgesicherten Modus!)
4. Installation via offiziellem `pnputil /add-driver ... /install` oder Windows Update Agent (WUA COM)
5. Sofortiger **Post-Install-Gesundheitstest** (`ConfigManagerErrorCode == 0`?)
6. **25-Sekunden Rollback-Watchdog**: Bestätigen Sie nicht innerhalb von 25 Sekunden (z. B. schwarzer Bildschirm nach GPU-Update), rollt Treibwerk automatisch auf die gesicherte Vorversion zurück!

### 4. Ultra-Sichere 6-Schichten-Treiberbereinigung
Nichts kann versehentlich oder „einfach so“ bereinigt werden:
1. **Schicht 1 — Mathematische Schutz-Klassifizierung (Windows PnP-Ranking)**:
   - Aktive verbundene Geräte (`LOCKED_ACTIVE`) -> **HART GESPERRT**
   - Getrennte / abgesteckte USB-/Peripheriegeräte (`LOCKED_DISCONNECTED`) -> **HART GESPERRT**
   - Boot-Start / System-Start Kerneldienste aus der Registry (`LOCKED_BOOT_SERVICE`) -> **HART GESPERRT**
   - Boot-kritische / einzige sensible Klassenpakete (`LOCKED_CRITICAL_ONLY`) -> **HART GESPERRT**
   - Windows-Systemtreiber (`LOCKED_INBOX`) -> **NIEMALS LÖSCHBAR**
   - Nur nachweislich veraltete (`SAFE_SUPERSEDED`) oder vollständig verwaiste Standard-Pakete (`SAFE_ORPHANED`) sind überhaupt auswählbar.
2. **Schicht 2 — Backend-Durchsetzung**: Gesperrte Pakete werden selbst bei direktem Funktionsaufruf kategorisch verweigert.
3. **Schicht 3 — Schreibgeschützter Standard & Bestätigungswort**: Startet immer verriegelt (`0 ausgewählt`), bietet **Dry-Run-Simulation**, erfordert bewusstes Entsperren + Eintippen von **`BEREINIGEN`**.
4. **Schicht 4 — Zwingende SHA-256-Quarantäne-Sicherung**: Vor jedem Löschen wird das Paket vollständig exportiert und verifiziert. Schlägt die Sicherung fehl, wird **sofort abgebrochen**!
5. **Schicht 5 — Niemals `/force`**: Nutzt ausschließlich `pnputil /delete-driver oemXX.inf` ohne `/force` — Windows selbst bleibt als letzte Kernel-Schutzbarriere aktiv.
6. **Schicht 6 — 1-Klick-Wiederherstellung**: Jedes bereinigte Paket bleibt im Quarantäne-Tresor mit sofortiger Wiederherstellung.

---

## Starten & Installer (`Treibwerk-Setup.exe`) neu bauen

### Per Setup installieren oder portabel einrichten
Einfach **`Treibwerk-Setup.exe`** im Hauptordner ausführen — dort stehen sowohl die reguläre Windows-Installation (inkl. optionaler Verknüpfungen & Deinstaller) als auch die sofortige Erstellung eines eigenständigen Portabel-Ordners (ohne Verknüpfungen & ohne Registry-Einträge) zur Wahl.

### Direkt mit Python aus dem Quellcode starten
```powershell
cd Quellcode
python run.py
```

### Tests ausführen (100 % schreibgeschützt fürs OS)
```powershell
cd Quellcode
python -B -m unittest discover -s tests -v
```

### Installer (`Treibwerk-Setup.exe`) neu erstellen
```powershell
powershell -ExecutionPolicy Bypass -File .\Quellcode\build_installer.ps1
```
Das Skript erstellt die vollständige `--onedir`-App (`Treibwerk.exe` + `_internal\`), verpackt sie in **`Treibwerk-Setup.exe`** direkt im Hauptordner und löscht temporäre Build-Reste automatisch.

### Speicherort der Daten (100 % Portabel)
Alle automatischen Backups, Quarantäne-Archive, Berichte und das Audit-Protokoll (`treibwerk_audit.db`) liegen portabel im Unterordner `Daten\` direkt neben `Treibwerk.exe` (es wird kein Ordner in `AppData\Local` auf `C:\` angelegt).
