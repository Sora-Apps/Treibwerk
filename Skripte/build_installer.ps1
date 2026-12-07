# Erzeugt den eigenständigen Treibwerk-Installer (Release\Treibwerk-Setup.exe).
# Schritt 1: Multi-Resolution-Icon erzeugen
# Schritt 2: Vollständige --onedir-Anwendung (Treibwerk.exe + _internal\ mit allen DLLs) bauen
# Schritt 3: --onedir-Ausgabe als assets\treibwerk_payload.zip verpacken
# Schritt 4: --onefile-Installer Treibwerk-Setup.exe bauen und nach Release\ verschieben
# Schritt 5: Temporäre Build-Reste sauber aufräumen
$ErrorActionPreference = 'Stop'
$appRoot = Split-Path -Parent $PSScriptRoot
$srcRoot = Join-Path $appRoot 'Quellcode'
$releaseRoot = Join-Path $appRoot 'Release'
Set-Location $srcRoot

$oldQpa = $env:QT_QPA_PLATFORM
try {
    Write-Host "[1/5] Generiere Multi-Resolution-Icon (assets\treibwerk.ico)..." -ForegroundColor Cyan
    $env:QT_QPA_PLATFORM = "offscreen"
    python -B -c "
from pathlib import Path
from PyQt6.QtWidgets import QApplication
from treibwerk.ui.theme import save_app_icon_ico
app = QApplication([])
out = save_app_icon_ico(Path('assets/treibwerk.ico'))
print('Icon gespeichert:', out.resolve())
"
    if ($LASTEXITCODE -ne 0) { throw "Icon-Generierung fehlgeschlagen (Exit-Code $LASTEXITCODE)." }

    Write-Host "[2/5] Baue vollständige --onedir-App (Treibwerk.exe + _internal\ DLLs)..." -ForegroundColor Cyan
    python -B -m PyInstaller `
        --noconfirm `
        --clean `
        --onedir `
        --windowed `
        --uac-admin `
        --name Treibwerk `
        --icon assets/treibwerk.ico `
        --hidden-import pefile `
        --collect-submodules treibwerk `
        run.py
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller --onedir Build fehlgeschlagen (Exit-Code $LASTEXITCODE)." }

    $onedirRoot = Join-Path $srcRoot 'dist\Treibwerk'
    $onedirExe = Join-Path $onedirRoot 'Treibwerk.exe'
    $onedirInternal = Join-Path $onedirRoot '_internal'
    if (-not (Test-Path $onedirExe) -or -not (Test-Path $onedirInternal)) {
        throw "Erwartete --onedir-Ausgabe unvollständig unter: $onedirRoot"
    }

    Write-Host "[3/5] Verpacke --onedir-Ordner in assets\treibwerk_payload.zip..." -ForegroundColor Cyan
    $payloadZip = Join-Path $srcRoot 'assets\treibwerk_payload.zip'
    if (Test-Path $payloadZip) { Remove-Item -LiteralPath $payloadZip -Force }
    python -B -c "
import zipfile
from pathlib import Path

root = Path('dist/Treibwerk').resolve()
out_zip = Path('assets/treibwerk_payload.zip').resolve()
count = 0
dlls = 0
with zipfile.ZipFile(out_zip, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for p in sorted(root.rglob('*')):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            zf.write(p, rel)
            count += 1
            if p.suffix.lower() == '.dll':
                dlls += 1
print(f'Payload ZIP erstellt: {out_zip} ({count} Dateien, {dlls} DLLs, {out_zip.stat().st_size} Bytes)')
"
    if ($LASTEXITCODE -ne 0) { throw "Payload-ZIP-Erstellung fehlgeschlagen (Exit-Code $LASTEXITCODE)." }
    if (-not (Test-Path $payloadZip)) { throw "Payload-ZIP fehlt: $payloadZip" }

    Write-Host "[4/5] Baue eigenständigen Installer (Treibwerk-Setup.exe)..." -ForegroundColor Cyan
    python -B -m PyInstaller `
        --noconfirm `
        --clean `
        --onefile `
        --windowed `
        --uac-admin `
        --name Treibwerk-Setup `
        --icon assets/treibwerk.ico `
        --add-data "assets/treibwerk_payload.zip;assets" `
        setup_run.py
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller Treibwerk-Setup Build fehlgeschlagen (Exit-Code $LASTEXITCODE)." }

    $distSetup = Join-Path $srcRoot 'dist\Treibwerk-Setup.exe'
    if (-not (Test-Path $distSetup)) { throw "Erwartete Setup-Ausgabe fehlt: $distSetup" }

    if (-not (Test-Path $releaseRoot)) { New-Item -ItemType Directory -Path $releaseRoot -Force | Out-Null }
    $targetSetup = Join-Path $releaseRoot 'Treibwerk-Setup.exe'
    if (Test-Path $targetSetup) { Remove-Item -LiteralPath $targetSetup -Force }
    Move-Item -LiteralPath $distSetup -Destination $targetSetup -Force

    $hash = (Get-FileHash -LiteralPath $targetSetup -Algorithm SHA256).Hash.ToLowerInvariant()
    $targetSha256 = "$targetSetup.sha256"
    $shaLine = "$hash  Treibwerk-Setup.exe`n"
    [System.IO.File]::WriteAllText($targetSha256, $shaLine, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "[5/5] Räume temporäre Build-Reste auf..." -ForegroundColor Cyan
    foreach ($tmp in @('build', 'dist', 'Treibwerk.spec', 'Treibwerk-Setup.spec', 'assets')) {
        $tp = Join-Path $srcRoot $tmp
        if (Test-Path $tp) { Remove-Item -LiteralPath $tp -Recurse -Force }
    }

    Write-Host "Fertig! Eigenständiger Installer: $targetSetup" -ForegroundColor Green
    Write-Host "SHA-256-Prüfsumme: $targetSha256 ($hash)" -ForegroundColor Green
}
finally {
    if ($null -eq $oldQpa) {
        Remove-Item Env:\QT_QPA_PLATFORM -ErrorAction SilentlyContinue
    } else {
        $env:QT_QPA_PLATFORM = $oldQpa
    }
}
