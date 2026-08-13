#Requires -Version 5.1
<#
.SYNOPSIS
  Authenticode-sign Protector's Windows binaries and installers.

.DESCRIPTION
  Authenticode is the signature Windows itself checks. It is what removes the
  "unknown publisher" wall from SmartScreen, and it is enforced by the operating
  system rather than by anything Protector does. For an ordinary user it is
  worth far more than the SLH-DSA manifest signature, which protects updates and
  independent verification but which almost nobody runs by hand.

  The two are complementary, not alternatives:
    Authenticode   -> the OS refuses or warns on a tampered binary, automatically
    protector-sign -> anyone can verify a release against a published key

.PARAMETER Thumbprint
  SHA-1 thumbprint of a certificate in the current user's store. This is the
  form to use for an EV or OV certificate held on a hardware token, because the
  private key never leaves the token and cannot be exported to a .pfx.

.PARAMETER PfxPath
  Path to a .pfx file. Simpler, and the only option for a self-signed test.

.PARAMETER SelfSigned
  Create (or reuse) a throwaway self-signed certificate and sign with it.
  For rehearsing the pipeline only. Windows will still warn, because the
  certificate chains to nothing anyone trusts. Never ship with this.

.EXAMPLE
  # Rehearse the whole thing before spending money on a certificate
  .\scripts\sign-windows.ps1 -SelfSigned

.EXAMPLE
  # Real certificate on a hardware token
  .\scripts\sign-windows.ps1 -Thumbprint A1B2C3...

.EXAMPLE
  .\scripts\sign-windows.ps1 -PfxPath C:\keys\protector.pfx
#>
[CmdletBinding(DefaultParameterSetName = 'Thumbprint')]
param(
    [Parameter(ParameterSetName = 'Thumbprint')][string]$Thumbprint,
    [Parameter(ParameterSetName = 'Pfx')][string]$PfxPath,
    [Parameter(ParameterSetName = 'Pfx')][securestring]$PfxPassword,
    [Parameter(ParameterSetName = 'SelfSigned')][switch]$SelfSigned,
    [string[]]$Files,
    [switch]$VerifyOnly
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot

function Write-Step($m) { Write-Host "`n==> $m" -ForegroundColor Cyan }
function Write-Warn($m) { Write-Host "    $m" -ForegroundColor Yellow }

# --- signtool ---------------------------------------------------------------

function Find-SignTool {
    $candidates = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } |
        Sort-Object FullName -Descending
    if (-not $candidates) {
        throw "signtool.exe not found. Install the Windows SDK (the 'Windows SDK Signing Tools' component is enough)."
    }
    $candidates[0].FullName
}

# RFC 3161 timestamp servers, tried in order.
#
# Timestamping is NOT optional and this script will not sign without it. An
# untimestamped signature stops validating the day the certificate expires,
# which for a one-year certificate means every release you ever shipped turns
# into an "unknown publisher" warning on that date. With a timestamp, the
# signature stays valid for the lifetime of the timestamp authority's own
# certificate, long after yours has expired.
$TimestampServers = @(
    'http://timestamp.digicert.com',
    'http://timestamp.sectigo.com',
    'http://rfc3161timestamp.globalsign.com/advanced',
    'http://timestamp.acs.microsoft.com'
)

function Invoke-SignOne {
    param([string]$SignTool, [string]$File, [string[]]$IdentityArgs)

    # Signing rewrites the file in place, so a running copy blocks it. Worth
    # catching by name: "The file is being used by another process" during a
    # release build almost always means the app is still open.
    try {
        [IO.File]::Open($File, 'Open', 'ReadWrite', 'None').Dispose()
    } catch {
        throw "$(Split-Path -Leaf $File) is locked, most likely still running. Close it and re-run."
    }

    foreach ($ts in $TimestampServers) {
        # /fd SHA256  digest algorithm for the signature itself
        # /td SHA256  digest algorithm for the timestamp
        # /tr         RFC 3161 timestamp (NOT /t, which is the legacy Authenticode
        #             timestamp and is SHA-1 based)
        $args = @('sign') + $IdentityArgs + @('/fd', 'SHA256', '/tr', $ts, '/td', 'SHA256', '/v', $File)
        & $SignTool @args 2>&1 | Out-String -OutVariable out | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "    signed  $(Split-Path -Leaf $File)  (timestamped by $ts)"
            return
        }
        Write-Warn "timestamp server $ts failed, trying the next one"
    }
    throw "Could not sign $File. Last output:`n$out"
}

# Verification distinguishes three outcomes that matter differently:
#
#   NotSigned / HashMismatch  the file is unsigned or has been altered since
#                             signing. Always fatal.
#   UntrustedRoot             the signature and hash are fine, but the issuer is
#                             not trusted. Expected and acceptable for a
#                             self-signed rehearsal; fatal for a real release.
#   Valid                     Windows will accept it silently.
#
# Missing timestamp is also fatal: the signature would expire with the
# certificate and turn every past release into an unknown-publisher warning.
function Test-Signature {
    param([string]$File, [switch]$AllowUntrustedRoot)

    $name = Split-Path -Leaf $File
    $sig = Get-AuthenticodeSignature -FilePath $File

    if ($sig.Status -eq 'NotSigned') {
        Write-Warn "UNSIGNED       $name"
        return $false
    }
    if ($sig.Status -eq 'HashMismatch') {
        Write-Warn "ALTERED        $name  (content changed after signing)"
        return $false
    }

    $timestamped = $null -ne $sig.TimeStamperCertificate
    if (-not $timestamped) {
        Write-Warn "NO TIMESTAMP   $name  (signature dies when the certificate expires)"
        return $false
    }

    if ($sig.Status -eq 'Valid') {
        Write-Host "    valid          $name" -ForegroundColor Green
        return $true
    }

    # Anything else is a chain problem: right signature, wrong or unknown issuer.
    if ($AllowUntrustedRoot) {
        Write-Host "    signed         $name  (issuer not trusted, expected for a test certificate)" -ForegroundColor DarkYellow
        return $true
    }
    Write-Warn "UNTRUSTED      $name  ($($sig.StatusMessage))"
    return $false
}

# --- what to sign -----------------------------------------------------------
#
# Order matters. The binaries go inside the installer, so they are signed first;
# signing the installer afterwards covers the package itself. Signing the
# installer first and the binaries second would leave the installer's signature
# describing content that no longer matches.

function Get-DefaultTargets {
    $targets = @()
    foreach ($rel in @(
            'target\release\protector.exe',
            'target\release\protector-gui.exe',
            'target\release\protector-sign.exe',
            'installer\staging\protector.exe',
            'installer\staging\protector-gui.exe',
            'installer\dist\Protector-Setup-0.1.0.exe',
            'installer\dist\Protector-0.1.0.msi'
        )) {
        $p = Join-Path $Root $rel
        if (Test-Path $p) { $targets += $p }
    }
    $targets
}

# --- identity ---------------------------------------------------------------

function Resolve-Identity {
    switch ($PSCmdlet.ParameterSetName) {
        'Thumbprint' {
            if (-not $Thumbprint) {
                throw "Give -Thumbprint, -PfxPath, or -SelfSigned. Run with -? for guidance."
            }
            $clean = $Thumbprint -replace '[^0-9A-Fa-f]', ''
            $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
                Where-Object { $_.Thumbprint -eq $clean }
            if (-not $cert) { throw "No certificate with thumbprint $clean in CurrentUser\My or LocalMachine\My." }
            Write-Host "    using  $($cert[0].Subject)"
            Write-Host "    expires $($cert[0].NotAfter.ToString('yyyy-MM-dd'))"
            return @('/sha1', $clean)
        }
        'Pfx' {
            if (-not (Test-Path $PfxPath)) { throw "No such file: $PfxPath" }
            $args = @('/f', $PfxPath)
            if ($PfxPassword) {
                $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
                    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword))
                $args += @('/p', $plain)
            }
            return $args
        }
        'SelfSigned' {
            $subject = 'CN=Protector Test Signing (DO NOT SHIP)'
            $existing = Get-ChildItem Cert:\CurrentUser\My |
                Where-Object { $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date) } |
                Select-Object -First 1
            if ($existing) {
                Write-Host "    reusing test certificate $($existing.Thumbprint)"
            } else {
                Write-Warn "Creating a THROWAWAY self-signed certificate. This proves the"
                Write-Warn "pipeline works. It does NOT make Windows trust the build: the"
                Write-Warn "certificate chains to nothing, so SmartScreen will still warn."
                $existing = New-SelfSignedCertificate `
                    -Subject $subject `
                    -Type CodeSigningCert `
                    -KeyUsage DigitalSignature `
                    -KeyAlgorithm RSA -KeyLength 3072 `
                    -HashAlgorithm SHA256 `
                    -CertStoreLocation Cert:\CurrentUser\My `
                    -NotAfter (Get-Date).AddYears(1)
                Write-Host "    created $($existing.Thumbprint)"
            }
            return @('/sha1', $existing.Thumbprint)
        }
    }
}

# --- run --------------------------------------------------------------------

Write-Step "Authenticode signing"
$signTool = Find-SignTool
Write-Host "    signtool: $signTool"

$targets = if ($Files) { $Files | ForEach-Object { (Resolve-Path $_).Path } } else { Get-DefaultTargets }
if (-not $targets) {
    throw "Nothing to sign. Build first: cargo build --release --workspace"
}

if ($VerifyOnly) {
    Write-Step "Verifying $($targets.Count) file(s)"
    $bad = 0
    foreach ($t in $targets) { if (-not (Test-Signature -File $t)) { $bad++ } }
    if ($bad -gt 0) {
        throw "$bad file(s) are unsigned, altered, untimestamped, or signed by an untrusted issuer. Do not publish them."
    }
    Write-Host "`nAll signatures valid." -ForegroundColor Green
    return
}

$identity = Resolve-Identity

Write-Step "Signing $($targets.Count) file(s)"
foreach ($t in $targets) { Invoke-SignOne -SignTool $signTool -File $t -IdentityArgs $identity }

Write-Step "Verifying"
$isTest = $PSCmdlet.ParameterSetName -eq 'SelfSigned'
$bad = 0
foreach ($t in $targets) {
    if (-not (Test-Signature -File $t -AllowUntrustedRoot:$isTest)) { $bad++ }
}

if ($bad -gt 0) {
    throw "$bad file(s) failed verification after signing. Do not publish them."
}

Write-Host "`nDone. $($targets.Count) file(s) signed and verified." -ForegroundColor Green

if ($PSCmdlet.ParameterSetName -eq 'SelfSigned') {
    Write-Host ""
    Write-Warn "These are TEST signatures. Users will still see an unknown-publisher"
    Write-Warn "warning. Replace with a real certificate before publishing."
}

Write-Host ""
Write-Host "Next: hash and sign the manifest so the release is verifiable two ways:"
Write-Host "  target\release\protector-sign.exe manifest --dir installer\dist"
Write-Host "  target\release\protector-sign.exe sign --key <key> --manifest installer\dist\SHA256SUMS"
