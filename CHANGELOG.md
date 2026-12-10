# Änderungsprotokoll (Changelog)

Alle wesentlichen Änderungen an **Treibwerk** werden hier nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/) und [Semantic Versioning](https://semver.org/lang/de/) dokumentiert.

## [1.5.3] - 2026-12-10

### Behoben
- **In-App-Updater SSL-Fehler nach GitHub-Weiterleitung (`release-assets.githubusercontent.com`) behoben:** Beim Herunterladen von `Treibwerk-Setup.exe.sha256` / `Treibwerk-Setup.exe` leitet `github.com` (Sectigo) per `302 Redirect` auf `release-assets.githubusercontent.com` (Let’s Encrypt / `ISRG Root X1`) weiter. In `_open_safe_https` (`app_updater.py`) ging die erfasste Weiterleitungs-URL bei einem SSL-Fehler verloren, sodass der Windows-Stammzertifikatsabgleich nur für `github.com` und nicht für den Download-Host ausgelöst wurde. Alle Weiterleitungsziele werden nun zuverlässig erfasst und über mehrere Redirect-Hops hinweg synchronisiert (inkl. neuer Regressionstests).
- **`AttributeError` bei „← Übersicht“ (`UpdatesView.returned_to_start`) behoben:** Das fehlende `pyqtSignal()` in `UpdatesView` (`updates_view.py`) wurde ergänzt; ein neuer statischer AST-Audit prüft ab sofort alle Klassenattribute und View-Zugriffe im gesamten Projekt.
- **Endlos-Vorschläge durch OEM-Bloatware-Wrapper & HWID-Teilstring-Fehlmatches (z. B. MSI `mdh0010.inf` / `USB-Eingabegerät`) behoben:** Check 3 (`preflight_verifier.py`) blockiert nun nicht passende PnP-Pakete hart (außer Drucker-Spooler-Pakete), der Begleitsoftware-Schutz blockiert auch reine `AddSoftware` + `.exe`-Wrapper ohne `.sys`-Treiber (z. B. `MSI_Driver_Utility_Installer.exe`), und als Bloatware/HWID-Fehlmatch blockierte Katalogpakete werden dauerhaft in `treibwerk_audit.db` gemerkt (Anti-Endlos-Scan, bis eine neuere Version erscheint).

## [1.5.2] - 2026-12-10

### Behoben
- **Absturz nach EDID-Farbprofil-Aktivierung (`KeyError: 'accent_light'`) behoben:** In *Werkzeuge → Anzeige & Farbprofile* (`tools_view.py`) nutzte die Hervorhebung für aktive *Treibwerk EDID*-Farbprofile einen nicht vorhandenen Palettenschlüssel (`accent_light` statt `accent_hover`). Zusätzlich prüft ein automatisierter Test nun alle Farbpaletten-Zugriffe der gesamten UI gegen Hell- und Dunkelmodus.

## [1.5.1] - 2026-12-10

### Behoben
- **Absturz im App-Updater (`BackgroundWorker` deleted) behoben:** `SettingsDialog` bereinigt abgeschlossene und fehlgeschlagene Update-Worker nun sauber (`self._update_worker = None` inkl. `sip.isdeleted`-Schutz), sodass wiederholtes Klicken auf *„Nach Updates suchen“* oder das Schließen der Einstellungen nach einem Fehler keinen `RuntimeError` mehr auslöst.
- **Windows-11-SSL-Stammzertifikate (`AuthRoot` & Auto-Sync):** `win_ssl.py` lädt zusätzlich den Windows-`AuthRoot`-Zertifikatsspeicher und stößt bei fehlenden Stammzertifikaten auf frisch installierten Windows-11-Systemen (z. B. Sectigo für `api.github.com`) automatisch den nativen Windows-WinHTTP-Zertifikatsabgleich an — bei weiterhin strikter TLS-Prüfung.

## [1.5.0] - 2026-12-10

### Neu
- **Smart-Extract für WHQL-Monitor-Farbprofile (alle Hersteller, ohne Bloatware):** Offizielle Microsoft-WHQL-Monitorpakete (`Class=Monitor`), die neben gültigen `.icm`/`.icc`-Farbprofilen auch Hersteller-Begleitsoftware (`.exe` / `AddSoftware` wie z. B. *DisplayWidget Center*) mitbringen, werden automatisch gefiltert: Treibwerk prüft Signatur & Hashes, installiert ausschließlich die offiziellen Farbprofile über `mscms.dll` (inkl. automatischer P3-/Wide-Gamut- vs. sRGB-Standardwahl nach EDID) und lässt Begleitsoftware komplett außen vor.
- **Intelligente Batch-Installationsreihenfolge & Post-Chipsatz-Check:** Bei Sammelinstallationen installiert Treibwerk Chipsatz-/Systempakete automatisch vor Netzwerk/USB, Grafikkarten und Peripherie; bereits durch ein Chipsatz-Update versorgte Code-28-Systemgeräte werden live erkannt und sauber übersprungen.
- **Anti-Endlos-Scan für Smart-Extract-Farbprofile:** Einmal per Smart-Extract installierte Monitor-Farbprofile werden dauerhaft je PnP-ID in `treibwerk_audit.db` gespeichert, sodass dasselbe Monitorpaket nicht endlos erneut angeboten wird (erscheint automatisch wieder bei neuerer Version oder gelöschtem Profil).

### Behoben & Verbessert
- **AMD-Signaturprüfung (Chipsatz & Adrenalin):** Offizielle AMD-Pakete mit dem Zertifikats-Signaturgeber `Advanced Micro Devices` (ohne `Inc.`) werden nun in `verify_vendor_installer_exe` korrekt akzeptiert, während gefälschte oder fremde Zertifikate weiterhin strikt blockiert bleiben.
- **Check 9 (Multi-Geräte- & Code-28-Abgleich) + `PCI 1022:14DE`:** Gemeinsame Treiberpakete wie `AMDInterface.inf` werden nicht mehr fälschlich als Downgrade blockiert, wenn das Zielgerät (z. B. Code 28 ohne installierten Treiber) ein echtes Upgrade erhält und lediglich ein weiteres passendes Systemgerät bereits eine neuere Version nutzt; zusätzlich wird `PCI\VEN_1022&DEV_14DE` offline als *AMD PCIe-Systemgerät (AMD Interface / Chipsatz)* erkannt.
- **Blockier-Gründe direkt sichtbar:** Das rote `BLOCKIERT`-Badge zeigt den konkreten Grund nun direkt im Tooltip, im `•••`-Menü (*„Blockier-Grund anzeigen“*, auch für Hersteller-`.exe`-Pakete), im Sicherheitsprotokoll sowie im Batch-Abschlussdialog an; Smart-Extract-Pakete zeigen das grüne Badge **`Bereit (Nur Farbprofile)`**.

## [1.4.1] - 2026-12-08

### Behoben & Verbessert
- **Kritischer `.cab`-Hotfix (Microsoft Update Catalog):** Falsch-positive Blockade (`Unsicherer CAB-Eintrag mit Laufwerkspfad`) beim Entpacken von Microsoft-Update-Catalog-`.cab`-Treiberpaketen behoben, die durch den `<cab_pfad>:`-Prefix von `expand.exe -D` verursacht wurde — echter Path-Traversal- und Laufwerkspfad-Schutz bleibt vollständig aktiv.
- **Grafiktreiber-Erkennung ohne installierten Treiber (NVIDIA, AMD & Intel):** Grafikkarten, die nach einer Deinstallation als *Microsoft Basic Display Adapter* oder unbekannter VGA-Controller (Code 28, `CC_0300`/`CC_0302`) laufen, werden nun über ihre PCI-Hardware-ID (`VEN_10DE` / `VEN_1002` / `VEN_8086`) eindeutig identifiziert, mit dem echten GPU-Modellnamen angezeigt und direkt vom Hersteller (NVIDIA Game Ready/Studio, AMD Adrenalin, Intel DSA) wieder angeboten — auch bei verbliebenen Registry-Resten oder getrennten Geistergeräten.
- **Portabel-Standardordner auf dem Desktop:** Im Setup-Assistenten (`Treibwerk-Setup.exe`) verwendet der Modus *Nur Portabel* nun standardmäßig `<Desktop>\Treibwerk` (inkl. OneDrive-Desktop-Unterstützung) als Zielordner.

## [1.4.0] - 2026-12-08

### Neu
- **Monitor-Farbprofile (*Werkzeuge → Anzeige & Farbprofile*):** Offizielle WHQL-Monitorpakete im Katalogscan (`MONITOR\`/`DISPLAY\`-HWIDs ab 2012, ohne generische Platzhalter und mit aktivem Companion-Bloatware-Schutz), Offline-EDID→ICC-v2.4-Farbprofilgenerator (Bradford-D50-Adaption, sRGB-/DCI-P3-Abdeckung, `mscms.dll`-Validierung & WCS-Zuordnung), Import eigener `.icm`/`.icc`-Profile, Standardprofil-Reset, Direktstart der Windows-Farbverwaltung (`colorcpl.exe`) sowie Audit-Protokollierung (`COLOR_PROFILE`).
- **Druckertreiber- & Print-Spooler-Unterstützung:** Erkennung von `SWD\PRINTENUM\`-, `USBPRINT\`- und `WSDPRINT\`-HWIDs, OEM-über-Inbox-Upgrades ab 2012, Entpacken komprimierter `MSCF`/`SZDD`-Dateien (`*.??_` via `expand.exe`) in Check 7, Microsoft-Redistributable-Co-Installer-Erkennung (`dpinst*.exe`, `WdfCoInstaller*.dll`, `WinUSBCoInstaller*.dll`), Live-Spooler-Versionsabgleich beim Scan sowie automatische Spooler-Bindung (`Add-PrinterDriver` + `Set-Printer` weg vom `Microsoft IPP Class Driver`).
- **Treiber Export & Import (*Protokoll → Treiber Export & Import*):** Neuer 4. Reiter mit tabellarischer OEM-Treiber-Auswahl (*Nur wichtige Treiber* / *Alle OEM-Treiber* / Kategorien), SHA-256-Manifest (`treibwerk_export.json`), `Install_Exported_Drivers.bat` sowie WHQL-geprüftem Import.
- **Erweiterter Runtimes- & Codecs-Katalog (25 Einträge):** VC++ 2005–2022/2026 (x64/x86), DirectX Legacy, .NET Desktop 6/8/9/10, Java 21 LTS (Eclipse Temurin JRE) & Java 8 JRE, Edge WebView2, XNA 4.0 (`.msi`-Fallback), OpenAL, NVIDIA PhysX, **K-Lite Codec Pack (Basic)** (inkl. Erkennung aller K-Lite-Editionen) & Vulkan sowie neuer 1-Klick-Button **Alle fehlenden installieren**.

### Behoben & Verbessert
- **Multi-INF/Multi-CAT WHQL-Prüfung & OEM-Bloatware-Filter:** Falsch-positiven `MANIPULATIONSWARNUNG`-Block bei Multi-INF/Multi-CAT-Paketen (z. B. Intel Wi-Fi 6E AX210) über OS-Build-Tiebreak und Geschwister-INF/-CAT-Scoping behoben; OEM-Companion-Bloatware (`SoftwareComponent`/`Extension`, ASUS DisplayWidget/Armoury Crate, Gigabyte Control Center, LG Monitor App sowie Monitor-INFs mit `AddSoftware`/`.exe`) wird gezielt blockiert, während reine Monitor-`.icm`-Profile und echte Hardwarekomponenten erhalten bleiben.
- **UI-Verschlankung & Tiefenprüfung:** Tab 1 unter *Protokoll* auf **Treiber-Rollback** verschlankt, redundante Pop-Out-Geräteliste (`btn_toggle_uptodate`) und Schnellkachel *DriverStore-Bereinigung* aus *Updates* entfernt sowie weitere Fehler aus dem 4-Winkel-Tiefenaudit bereinigt (132 automatisierte Tests).

## [1.3.0] - 2026-12-07

### Neu
- **Windows-Update-Treiber-Schutz (`ExcludeWUDriversInQualityUpdate`):** Neuer Schalter unter *Einstellungen → Treiber & Sicherung*, um Windows Update daran zu hindern, zurückgesetzte oder manuell gewählte Treiber automatisch wieder zu überschreiben — inkl. Live-Status-Badge **WU-Treiber-Schutz** unter *Werkzeuge → Systeminformationen*.
- **Treiber-Verlauf (Snapshot-Vergleich):** Neuer Reiter *Protokoll → Treiber-Verlauf* speichert beim Systemscan automatisch Geräte-Snapshots (bis zu 12) in SQLite und zeigt alle Treiberänderungen (Aktualisiert, Downgrade, Gewechselt, Neu, Entfernt) inkl. Herkunft (**Treibwerk** vs. **Extern / Windows Update**) und Filter.
- **Direkt-Aktionen in „Aktuelle Gerätetreiber“:** Das Pop-Out-Fenster bietet für ausgewählte Geräte nun direkte Schaltflächen für **DriverStore-Ordner** (öffnet den lokalen `FileRepository`-Ordner) und **Treiber sichern** (SHA-256-verifizierte Sicherung für OEM-Treiber).
- **Download-/Staging-Cache-Verwaltung:** Heruntergeladene und entpackte Treiberpakete werden nach erfolgreicher Installation standardmäßig automatisch bereinigt (`auto_delete_packages = True`); unter *Einstellungen → Treiber & Sicherung* zeigt eine Live-Anzeige die aktuelle Cache-Größe inkl. **Cache leeren**.

### Behoben & Verbessert
- **Absturz beim Treiber-Rollback behoben:** Fehlende Initialisierung von `_scan_busy` in `MainWindow` behoben, die beim Klick auf *Treiber zurücksetzen*, *Löschen* oder *Aktiven Treiber sichern...* zu einem sofortigen Absturz führte; zusätzlich zeigt der Sicherungs-Tresor nun Live-Fortschrittsmeldungen beim Rollback an.
- **Sicherungs-Tresor & Rollback-Dialog verfeinert:** Spalte *Gerät* im Sicherungs-Tresor übersichtlich dimensioniert (kein Abschneiden mehr), Doppelklick startet direkt den Rollback-Dialog, Tooltips & Dialog zeigen das genaue Rücksetz-Datum und ein Hinweis-Banner informiert klar, wenn die gesicherte Vorgängerversion bereits aktiv ist.
- **Stabilerer Fehlerfang in der Oberfläche:** Globaler PyQt6-Exception-Hook (`run.py`) verhindert stilles Beenden bei unerwarteten UI-Fehlern und zeigt stattdessen eine klare Fehlermeldung.

## [1.2.1] - 2026-12-07

### Behoben
- **Transfer-Banner bei neuem Scan zurücksetzen:** Beim Start eines neuen Treiber-Scans wird das vorherige `Abgeschlossen · 100 %`-Transfer-Banner (`UpdatesView`) nun vollständig zurückgesetzt und ausgeblendet, sodass alter Installationsstatus und neue Scan-Ergebnisse nicht mehr vermischt angezeigt werden.
- **Keine Endlos-Schleife für abgezogene USB-Geräte (WUA):** Windows-Update-Treiberangebote (`IsInstalled=0`), deren Hardware-ID nur zu aktuell nicht angeschlossenen/abgezogenen Geräten gehört (z. B. `USB-SERIAL CH340`, `SAMSUNG_Android`), werden im Scan herausgefiltert, statt nach erfolgreicher Installation beim nächsten Scan sofort wieder zu erscheinen.

## [1.2.0] - 2026-12-07

### Neu
- **Jederzeit-Treiber-Rollback:** Fehlerhafte neu installierte Treiber (z. B. ein problematischer WLAN-Treiber) lassen sich jederzeit über den Sicherungs-Tresor deinstallieren (`pnputil /delete-driver ... /uninstall /force`), während zuvor das gesicherte Vorgängerpaket SHA-256-verifiziert im DriverStore bereitgestellt und direkt wieder installiert wird (inkl. `/scan-devices`, Peel-Off-Retry bei Code `259`, Unterstützung älterer Backups sowie Windows-Inbox-Rückfallpunkten `INBOX_FALLBACK`).
- **Interaktiver Sicherungs-Tresor (*Protokoll → Treiber-Rollback & Sicherungs-Tresor*):** Zeigt nun *Vorheriger Treiber*, *Ersetzt durch* und *Status* an und bietet direkte Schaltflächen für **Treiber zurücksetzen**, **SHA-256** (Integritätsprüfung), **Ordner**, **Löschen** sowie **Aktiven Treiber sichern...** (`ManualDriverBackupDialog`). Der Rollback-Bestätigungsdialog (`RollbackConfirmDialog`) ermöglicht zudem das direkte **Ignorieren künftiger Updates für dieses Gerät**.
- **Sicherheitsprotokoll CSV-Export:** Gefilterte Einträge im *Sicherheitsprotokoll* können direkt als UTF-8-SIG-CSV-Datei exportiert werden.

### Behoben & Verbessert
- **Treiber-Verknüpfung bei WUA- & Hersteller-Updates:** Fehlender `scan_oem_driver_packages`-Import in `safe_installer.py` behoben, sodass neu installierte OEM-Pakete zuverlässig erfasst und mit dem vorherigen Backup (`replaced_by_infs`, `replaced_by_version`, `replaced_by_title`, aktualisiertes `EmergencyRollback.ps1`) verknüpft werden.
- **Abwärtskompatible Datenbank-Migration:** Bestehende `treibwerk_audit.db`-Datenbanken werden beim Start automatisch um die neuen Rollback-Spalten erweitert.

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
