# Install Protector from portable staging (run as Administrator for Program Files)
param(
  [string]$InstallDir = "$env:ProgramFiles\Protector"
)
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Staging = Join-Path $Here "staging"
if (-not (Test-Path (Join-Path $Staging "protector-gui.exe"))) {
  throw "staging\protector-gui.exe missing â€” run build.ps1 first"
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
