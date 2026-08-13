#Requires -Version 5.1
<#
.SYNOPSIS
  Build Protector release binaries and Windows installers (NSIS .exe + optional MSI + portable ZIP).

.EXAMPLE
  .\installer\build.ps1
  .\installer\build.ps1 -SkipBuild
  .\installer\build.ps1 -DownloadNsis
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$DownloadNsis,
    [switch]$Msi,
    # Authenticode. Pass one of these and the build signs its own output, so a
    # release cannot be published unsigned by forgetting a separate step.
    [string]$SignThumbprint,
    [string]$SignPfx,
    [switch]$SignSelfSigned
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $Root "Cargo.toml"))) {
    # when script lives in installer/, parent is repo root
    $Root = Split-Path -Parent $PSScriptRoot
}
$InstallerDir = Join-Path $Root "installer"
$Staging = Join-Path $InstallerDir "staging"
$Dist = Join-Path $InstallerDir "dist"
$Version = "0.1.0"

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }

Write-Step "Protector installer build v$Version"
Write-Host "Root: $Root"

# --- 1. Compile release ---
if (-not $SkipBuild) {
    Write-Step "cargo build --release"
    Push-Location $Root
    try {
        cargo build --release -p protector-cli -p protector-gui
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
} else {
    Write-Host "Skipping cargo build (-SkipBuild)"
}

$GuiExe = Join-Path $Root "target\release\protector-gui.exe"
$CliExe = Join-Path $Root "target\release\protector.exe"
if (-not (Test-Path $GuiExe) -or -not (Test-Path $CliExe)) {
    throw "Missing release binaries. Run without -SkipBuild first."
}

# --- 2. Stage files ---
Write-Step "Staging install payload"
New-Item -ItemType Directory -Force -Path $Staging, $Dist | Out-Null
Copy-Item $GuiExe (Join-Path $Staging "protector-gui.exe") -Force
Copy-Item $CliExe (Join-Path $Staging "protector.exe") -Force
Copy-Item (Join-Path $InstallerDir "LICENSE.txt") (Join-Path $Staging "LICENSE.txt") -Force

$readme = @"
Protector $Version
==================

Quantum-resistant encrypted secret vault.

Installed files
---------------
  protector-gui.exe  Desktop application
  protector.exe      Command-line tool

Your vault
----------
  Secrets live in a .protector file YOU choose (not only under Program Files).
  Before uninstall: Export / copy your .protector backup.
  Without master password (or Shamir shares), the file cannot be opened.

Security
--------
  AES-256-GCM + Argon2id
  Optional Shamir recovery
  Clipboard auto-clears after copy
  Live TOTP 6-digit codes

CLI examples
------------
  protector create -p %USERPROFILE%\Protector\vault.protector
  protector totp --secret JBSWY3DPEHPK3PXP
  protector export -p vault.protector -d D:\backup\vault.protector
"@
Set-Content -Path (Join-Path $Staging "README.txt") -Value $readme -Encoding UTF8
Copy-Item (Join-Path $Staging "LICENSE.txt") (Join-Path $InstallerDir "LICENSE.txt") -Force -ErrorAction SilentlyContinue

# --- 3. Portable ZIP (always) ---
Write-Step "Portable ZIP package"
$ZipPath = Join-Path $Dist "Protector-Portable-$Version.zip"
if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
Compress-Archive -Path (Join-Path $Staging "*") -DestinationPath $ZipPath -Force
Write-Host "Created $ZipPath"

# --- 4. NSIS setup.exe ---
function Find-MakeNsis {
    $candidates = @(
        (Get-Command makensis -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
        "${env:ProgramFiles(x86)}\NSIS\makensis.exe",
        "$env:ProgramFiles\NSIS\makensis.exe",
        (Join-Path $InstallerDir "tools\nsis\makensis.exe")
    ) | Where-Object { $_ -and (Test-Path $_) }
    return $candidates | Select-Object -First 1
}

$makensis = Find-MakeNsis

if (-not $makensis -and $DownloadNsis) {
    Write-Step "Downloading portable NSIS 3.10"
    $tools = Join-Path $InstallerDir "tools"
    $zip = Join-Path $tools "nsis-3.10.zip"
    $dest = Join-Path $tools "nsis"
    New-Item -ItemType Directory -Force -Path $tools | Out-Null
    $urls = @(
        "https://sourceforge.net/projects/nsis/files/NSIS%203/3.10/nsis-3.10.zip/download",
        "https://downloads.sourceforge.net/project/nsis/NSIS%203/3.10/nsis-3.10.zip"
    )
    $ok = $false
    foreach ($u in $urls) {
        try {
            Write-Host "GET $u"
            Invoke-WebRequest -Uri $u -OutFile $zip -UseBasicParsing -MaximumRedirection 5
            if ((Get-Item $zip).Length -gt 1MB) { $ok = $true; break }
        } catch {
            Write-Warning "Download failed: $_"
        }
    }
    if (-not $ok) {
        Write-Warning "Could not download NSIS. Install from https://nsis.sourceforge.io/ and re-run."
    } else {
        if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
        Expand-Archive -Path $zip -DestinationPath $tools -Force
        # zip extracts as nsis-3.10
        $extracted = Get-ChildItem $tools -Directory | Where-Object { $_.Name -like "nsis*" } | Select-Object -First 1
        if ($extracted -and $extracted.FullName -ne $dest) {
            Rename-Item $extracted.FullName $dest -ErrorAction SilentlyContinue
            if (-not (Test-Path $dest)) { $dest = $extracted.FullName }
        }
        $makensis = Join-Path $dest "makensis.exe"
        if (-not (Test-Path $makensis)) {
            $makensis = Get-ChildItem $tools -Recurse -Filter makensis.exe | Select-Object -First 1 -ExpandProperty FullName
        }
    }
}

if ($makensis) {
    Write-Step "Building NSIS installer with $makensis"
    # NSIS paths: run from installer dir so File "staging\..." works
    Push-Location $InstallerDir
    try {
        & $makensis /V2 "protector.nsi"
        if ($LASTEXITCODE -ne 0) { throw "makensis failed ($LASTEXITCODE)" }
        $setup = Join-Path $Dist "Protector-Setup-$Version.exe"
        if (Test-Path $setup) {
            Write-Host "Created $setup" -ForegroundColor Green
        } else {
            Write-Warning "makensis finished but $setup not found"
        }
    } finally {
        Pop-Location
    }
} else {
    Write-Warning @"
NSIS (makensis) not found — skipped Setup.exe.
Options:
  1) Install NSIS: https://nsis.sourceforge.io/Download
  2) Re-run:  .\installer\build.ps1 -DownloadNsis
  3) Use portable zip: $ZipPath
"@
}

# --- 5. Optional MSI (WiX) ---
if ($Msi) {
    Write-Step "Building MSI (WiX)"
    $wix = Get-Command wix -ErrorAction SilentlyContinue
    if (-not $wix) {
        # refresh PATH (winget installs often need a new shell)
        $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" +
                    [System.Environment]::GetEnvironmentVariable("Path","User")
        $wix = Get-Command wix -ErrorAction SilentlyContinue
    }
    if (-not $wix) {
        Write-Warning "WiX CLI 'wix' not found. Install: winget install WiXToolset.WiXCLI"
    } else {
        # WiX v7 OSMF EULA (idempotent)
        & wix eula accept wix7 2>$null
        $msiOut = Join-Path $Dist "Protector-$Version.msi"
        $wxs = Join-Path $InstallerDir "wix\Product.wxs"
        & wix build $wxs -o $msiOut -d "StagingDir=$Staging"
        if ($LASTEXITCODE -eq 0 -and (Test-Path $msiOut)) {
            Write-Host "Created $msiOut" -ForegroundColor Green
        } else {
            Write-Warning "WiX build failed. Check wix\Product.wxs and StagingDir."
        }
    }
}

# --- 6. PowerShell silent install helper (no NSIS required) ---
Write-Step "Writing install-portable.ps1 helper"
$helper = @'
# Install Protector from portable staging (run as Administrator for Program Files)
param(
  [string]$InstallDir = "$env:ProgramFiles\Protector"
)
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Staging = Join-Path $Here "staging"
if (-not (Test-Path (Join-Path $Staging "protector-gui.exe"))) {
  throw "staging\protector-gui.exe missing — run build.ps1 first"
}
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item "$Staging\*" $InstallDir -Force
$gui = Join-Path $InstallDir "protector-gui.exe"
$wsh = New-Object -ComObject WScript.Shell
$desktop = [Environment]::GetFolderPath("Desktop")
$sc = $wsh.CreateShortcut((Join-Path $desktop "Protector.lnk"))
$sc.TargetPath = $gui
$sc.WorkingDirectory = $InstallDir
$sc.Save()
$start = Join-Path ([Environment]::GetFolderPath("StartMenu")) "Programs\Protector"
New-Item -ItemType Directory -Force -Path $start | Out-Null
$sc2 = $wsh.CreateShortcut((Join-Path $start "Protector.lnk"))
$sc2.TargetPath = $gui
$sc2.WorkingDirectory = $InstallDir
$sc2.Save()
Write-Host "Installed to $InstallDir"
Write-Host "Remember: keep your .protector vault file when uninstalling."
'@
Set-Content -Path (Join-Path $InstallerDir "install-portable.ps1") -Value $helper -Encoding UTF8

# --- Authenticode ---
#
# Signing happens after packaging, and the helper signs the loose binaries as
# well as the installers, so both the thing the user runs and the thing they
# download carry a signature.
$signArgs = @{}
if ($SignThumbprint)      { $signArgs['Thumbprint'] = $SignThumbprint }
elseif ($SignPfx)         { $signArgs['PfxPath']    = $SignPfx }
elseif ($SignSelfSigned)  { $signArgs['SelfSigned'] = $true }

if ($signArgs.Count -gt 0) {
    Write-Step "Authenticode signing"
    & (Join-Path $Root "scripts\sign-windows.ps1") @signArgs
    if ($LASTEXITCODE -ne 0) { throw "signing failed" }
} else {
    Write-Step "NOT signed"
    Write-Host "  These artifacts are unsigned, so Windows will show an unknown-publisher"
    Write-Host "  warning and a tampered copy is indistinguishable from a genuine one."
    Write-Host "  Sign with:  .\installer\build.ps1 -SkipBuild -SignThumbprint <thumbprint>"
    Write-Host "  Rehearse:   .\installer\build.ps1 -SkipBuild -SignSelfSigned"
}

Write-Step "Done"
Get-ChildItem $Dist -ErrorAction SilentlyContinue | Format-Table Name, Length, LastWriteTime
Write-Host @"

Outputs in: $Dist
  - Protector-Portable-$Version.zip   (always)
  - Protector-Setup-$Version.exe      (if NSIS available)
  - Protector-$Version.msi            (if -Msi and WiX available)

Install portable without NSIS:
  powershell -ExecutionPolicy Bypass -File installer\install-portable.ps1
"@
