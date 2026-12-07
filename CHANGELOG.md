# Änderungsprotokoll (Changelog)

Alle wesentlichen Änderungen an **Treibwerk** werden hier nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/) und [Semantic Versioning](https://semver.org/lang/de/) dokumentiert.

## [1.1.0] - 2026-12-07

### Neu
- **CHANGELOG.md & formatiertes In-App-Changelog:** Versionshinweise werden beim Release direkt aus `CHANGELOG.md` übernommen und in **Einstellungen → App-Update** sauber formatiert mit anklickbaren Links dargestellt (ohne doppeltes `vX.Y.Z (vX.Y.Z)` oder rohes Markdown).
- **NVIDIA Game Ready ↔ Studio umschaltbar:** In **Einstellungen → Treiber & Sicherung** lässt sich zwischen **Game Ready** (`upCRD=0`) und **Studio** (`upCRD=1`) wählen — inkl. automatischem Fallback für GPUs ohne eigenen Studio-Zweig.
- **NVIDIA- & AMD-Installationsprofile dauerhaft merken:** Gewählte Komponenten, Tweaks und Installationsmodi (*Nur Treiber / Minimal / Vollständig*) werden gespeichert und beim nächsten Treiberupdate automatisch vorausgewählt.
- **Klartext-Erkennung für „Unbekannte Geräte“ (Code 28):** Kryptische `PCI\VEN_…&DEV_…`-, `USB\VID_…`- und `ACPI\`-IDs werden offline nach Hersteller und Gerätetyp aufgelöst und in der Geräte-Diagnose sowie in den Gerätedetails verständlich angezeigt.
- **GPU-, Gaming- & Plattform-Status im Dashboard:** *Systeminformationen* zeigt nun zusätzlich **Resizable BAR (rBAR / SAM)**, **GPU-Planung (HAGS)**, **WDDM-Treiberversion** und **TPM-Status** als klare Badges (inkl. HTML-/JSON-Berichtsexport).
- **Kluge Neustart-Erkennung:** Erkennt ausstehende Treiber-Neustarts (`Code 14` / `Code 38` sowie Windows-Update-/CBS-Reboot-Flags) und zeigt ein dezentes Hinweis-Banner mit betroffenen Geräten und direkter Neustart-Option.

### Behoben & Verbessert
- **Sicherheitsprotokoll:** App-Update-Einträge (`APP_UPDATE`) sind nun im *Sicherheitsprotokoll* sauber auf Deutsch benannt und filterbar.
- **In-App-Updater-Bereinigung:** Veraltete temporäre `Treibwerk-Setup-*.exe`-Dateien im Update-Staging werden beim Herunterladen neuer Versionen automatisch aufgeräumt.
- **UI- & Dialog-Feinschliff:** Dialoggrößen, Tabellenbreiten und Textumbrüche in allen Pop-Outs und Assistenten geprüft, damit keine Texte abgeschnitten werden.

## [1.0.1] - 2026-12-07

### Behoben
- `APP_VERSION` auf `1.0.1` erhöht und `treibwerk.__version__` direkt daran gekoppelt.
- Subprocess-`ResourceWarning` bei der Deinstallations-Selbstbereinigung (`spawn_uninstall_self_cleanup`) und den Integrationstests behoben (`82/82` Tests warnungsfrei).

## [1.0.0] - 2026-12-07

### Neu
- Erste öffentliche Veröffentlichung von **Treibwerk** mit Obsidian-&-Saphirblau-Design (Dunkel & Hell).
- Direkte WHQL-Treiberabfrage für **NVIDIA**, **AMD** (inkl. Adrenalin & AM4/AM5-Chipsatz) und **Intel DSA** sowie paralleler Alle-Geräte-HWID-Scan über Microsoft Update Catalog & Windows Update (WUA).
- 10-Punkte-Treiberprüfer (WHQL, Catalog-Hashes, PE/HVCI-Analyse), transaktionale Installation mit Backup-Tresor, Systemwiederherstellungspunkt & 25-Sekunden-Rollback-Watchdog.
- Sichere OEM-DriverStore-Bereinigung mit konsequentem Schutz für Peripherie, Boot-/Systemdienste, Sicherheitstreiber, Chipsatz und aktive Netzwerkkarten.
- Eigenständiger Installer (`Treibwerk-Setup.exe`) für reguläre Installation oder Portabel-Modus sowie SHA-256-verifizierter In-App-Updater über GitHub Releases.
