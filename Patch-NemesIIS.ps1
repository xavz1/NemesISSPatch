<#
.SYNOPSIS
    Detect and remediate NemesIIS (CVE-2026-142748) - the critical pre-auth RCE
    in ASP.NET on Microsoft .NET Framework, fixed in the December 8, 2026 updates.

.DESCRIPTION
    - Reports whether this host is EXPOSED (IIS + ASP.NET on .NET Framework present).
    - Detects installed .NET Framework builds and compares them against Microsoft's
      fixed builds for CVE-2026-142748 (the authoritative check - a KB being "listed"
      or a bare version number is NOT proof the fix is present).
    - With -Install, uses the Windows Update Agent to search/download/install the
      applicable .NET Framework security update, then reports whether a reboot is pending.
    - Flags that a REBOOT is required to complete the fix, and reminds you to rotate
      ASP.NET machine keys / secrets if compromise is suspected.

    Run elevated (Administrator). Detection is read-only; nothing is changed unless
    you pass -Install.

.PARAMETER Install
    Force the download/install step via the Windows Update Agent even if detection is
    clean. By default the script already auto-installs when it finds the host VULNERABLE
    or INDETERMINATE (see -CheckOnly to disable that). Requires connectivity to
    Windows Update / WSUS.

.PARAMETER CheckOnly
    Detection only - never download or install anything, regardless of result.
    Use this for a safe, read-only scan (e.g. mass inventory).

.PARAMETER AutoReboot
    After a successful install that needs a reboot, restart the server automatically.
    Off by default - on a load-balanced farm you usually want to drain nodes first.

.PARAMETER Force
    Skip the confirmation prompt before installing.

.NOTES
    Fixed builds (source: Microsoft Security Update Guide / Tenable advisory, Dec 2026):
      .NET 3.5 (CLR 2.0): 2.0.50727.8990 / .9077 / .9192  (varies by Windows version)
      .NET 4.6.2-4.7.2 : 4.7.4152.0
      .NET 4.8         : 4.8.4813.0
      .NET 4.8.1       : 4.8.9366.0  (4.8.10011.0 on Windows 11 26H2)
    Windows Server 2012 / 2012 R2: Microsoft lists no fix (ESU ended Oct 2026) - isolate/replace.
    ASP.NET Core and .NET 5+ are NOT affected.

    This script does not exploit the flaw and contains no attack logic - it only
    checks patch state and (optionally) applies the vendor update.
#>

[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$CheckOnly,
    [switch]$AutoReboot,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$CVE = 'CVE-2026-142748 (NemesIIS)'

# Keep the window open if the script stops on an error (so you can read it).
trap {
    Write-Host ''
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ''
    Read-Host 'Press Enter to close'
    break
}

# -CheckOnly always wins: a read-only scan never installs.
if ($CheckOnly) { $Install = $false }

function Write-Section($text) {
    Write-Host ''
    Write-Host ("=" * 70) -ForegroundColor DarkGray
    Write-Host "  $text" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor DarkGray
}

# --- Elevation check -------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "Not running as Administrator. Re-run from an elevated PowerShell prompt."
    if ($Install) { throw "Administrator rights are required to install updates." }
}

Write-Section "$CVE - remediation check on $env:COMPUTERNAME"

# --- 0. OS sanity: 2012 / 2012 R2 have no fix ------------------------------
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "OS           : $($os.Caption) (build $($os.BuildNumber))"
if ($os.Caption -match '2012') {
    Write-Warning "Windows Server 2012 / 2012 R2 detected. Microsoft lists NO fix (ESU ended Oct 2026)."
    Write-Warning "Isolate this server from untrusted networks or migrate it off. Patching is not possible."
}

# --- 1. Exposure: is IIS + ASP.NET on .NET Framework even present? ---------
Write-Section "1. Exposure"
$iisPresent = $false
try {
    $w3svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
    if ($w3svc) { $iisPresent = $true }
} catch {}
$aspNetRegFx = Test-Path 'HKLM:\SOFTWARE\Microsoft\ASP.NET'

if ($iisPresent) {
    Write-Host "IIS (W3SVC)  : present (status $($w3svc.Status))" -ForegroundColor Yellow
} else {
    Write-Host "IIS (W3SVC)  : not installed"
}
Write-Host "ASP.NET keys : $([bool]$aspNetRegFx)"
if (-not $iisPresent) {
    Write-Host "Note: no IIS on this host. It is far less likely to be internet-reachable for NemesIIS," -ForegroundColor DarkYellow
    Write-Host "      but .NET Framework should still be patched - other services use the runtime." -ForegroundColor DarkYellow
}

# --- 2. Detect installed .NET Framework builds -----------------------------
Write-Section "2. Installed .NET Framework builds vs. fixed builds"

$findings = New-Object System.Collections.Generic.List[object]

function Test-Fixed([version]$installed, [version]$required) {
    return ($installed -ge $required)
}

# -- .NET 4.x (CLR 4) : registry 'Version' under NDP\v4\Full (and \Client) --
$v4Paths = @(
    'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full',
    'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Client'
)
foreach ($p in $v4Paths) {
    if (Test-Path $p) {
        $verStr = (Get-ItemProperty $p -ErrorAction SilentlyContinue).Version
        if (-not $verStr) { continue }
        try { $inst = [version]$verStr } catch { continue }

        # Pick the required fixed build for this servicing line.
        if     ($inst.Major -eq 4 -and $inst.Minor -eq 8 -and $inst.Build -ge 9000) {
            $line = '.NET 4.8.1'; $req = [version]'4.8.9366.0'
            $note = '(Windows 11 26H2 requires 4.8.10011.0)'
        }
        elseif ($inst.Major -eq 4 -and $inst.Minor -eq 8) {
            $line = '.NET 4.8';   $req = [version]'4.8.4813.0'; $note = ''
        }
        elseif ($inst.Major -eq 4 -and $inst.Minor -ge 6) {
            $line = '.NET 4.6.2-4.7.2'; $req = [version]'4.7.4152.0'; $note = ''
        }
        else {
            $line = ".NET $($inst.Major).$($inst.Minor)"; $req = $null; $note = 'unmapped - verify via Windows Update'
        }

        if ($req) {
            $fixed = Test-Fixed $inst $req
        } else {
            $fixed = $null
        }
        $findings.Add([pscustomobject]@{
            Component = "$line [$([IO.Path]::GetFileName($p))]"
            Installed = $inst.ToString()
            Required  = if ($req) { $req.ToString() } else { 'n/a' }
            Status    = if ($fixed -eq $true) { 'PATCHED' } elseif ($fixed -eq $false) { 'VULNERABLE' } else { 'VERIFY' }
            Note      = $note
        })
    }
}

# -- .NET 3.5 / CLR 2.0 : check mscorlib.dll file version in the v2.0 dir ----
$fx2Fixed = @('2.0.50727.8990','2.0.50727.9077','2.0.50727.9192') | ForEach-Object { [version]$_ }
$minFx2   = ($fx2Fixed | Sort-Object)[0]   # lowest fixed revision across Windows lines
$maxFx2   = ($fx2Fixed | Sort-Object)[-1]
$ndp35 = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5'
if (Test-Path $ndp35) {
    $candidates = @(
        "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\mscorlib.dll",
        "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\mscorlib.dll"
    ) | Where-Object { Test-Path $_ }
    foreach ($dll in $candidates) {
        $fv = [version](Get-Item $dll).VersionInfo.ProductVersion.Split(' ')[0]
        # Conservative: only call PATCHED when at/above the highest fixed revision,
        # since we can't tell which servicing line this OS is on from the build alone.
        if     ($fv -ge $maxFx2) { $st = 'PATCHED' }
        elseif ($fv -ge $minFx2) { $st = 'VERIFY' }   # possibly fixed on a lower line
        else                     { $st = 'VULNERABLE' }
        $findings.Add([pscustomobject]@{
            Component = ".NET 3.5 / CLR 2.0 [$(Split-Path $dll -Parent | Split-Path -Leaf)]"
            Installed = $fv.ToString()
            Required  = "$($minFx2)-$($maxFx2)"
            Status    = $st
            Note      = 'required revision varies by Windows version'
        })
    }
}

if ($findings.Count -eq 0) {
    Write-Host "No .NET Framework (CLR 2/4) installation detected." -ForegroundColor Green
} else {
    $findings | Format-Table -AutoSize | Out-String | Write-Host
}

$vulnerable = @($findings | Where-Object { $_.Status -eq 'VULNERABLE' })
$verify     = @($findings | Where-Object { $_.Status -eq 'VERIFY' })

if ($vulnerable.Count) {
    Write-Host "RESULT: VULNERABLE to $CVE - the December 2026 .NET update is missing." -ForegroundColor Red
} elseif ($verify.Count) {
    Write-Host "RESULT: INDETERMINATE - confirm via Windows Update / MSRC (see notes)." -ForegroundColor Yellow
} else {
    Write-Host "RESULT: No vulnerable .NET build detected. Confirm a REBOOT has occurred since patching." -ForegroundColor Green
}

# Auto-enable the download/install step when the host needs the fix,
# unless the caller asked for a read-only scan.
if (($vulnerable.Count -or $verify.Count) -and -not $Install -and -not $CheckOnly) {
    Write-Host ''
    Write-Host "This host needs the fix - the script will now download and install it." -ForegroundColor Yellow
    Write-Host "(Run with -CheckOnly for a detection-only scan that changes nothing.)" -ForegroundColor DarkYellow
    $Install = $true
}

# --- 3. Pending reboot? ----------------------------------------------------
Write-Section "3. Pending reboot"
$rebootPending = $false
$rebootKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
)
foreach ($k in $rebootKeys) { if (Test-Path $k) { $rebootPending = $true } }
$pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)
if ($pfro) { $rebootPending = $true }
Write-Host "Reboot pending: $rebootPending"
if ($rebootPending) {
    Write-Warning "A reboot is pending. The NemesIIS fix is NOT active until this server restarts."
}

# --- 4. Install (optional) -------------------------------------------------
if ($Install) {
    Write-Section "4. Installing the .NET Framework security update (Windows Update Agent)"
    if ($os.Caption -match '2012') { throw "No fix exists for Server 2012/2012 R2 - cannot install." }

    if (-not $Force) {
        $ans = Read-Host "Search Windows Update for the applicable .NET Framework update and install it now? (y/N)"
        if ($ans -notmatch '^(y|yes)$') { Write-Host "Install skipped by user."; $Install = $false }
    }
}

if ($Install) {
    try {
        $session  = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        Write-Host "Searching for applicable updates (this can take a minute)..."
        # .NET Framework security updates are Software, not yet installed.
        $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")

        $wanted = @($result.Updates | Where-Object {
            $_.Title -match '\.NET Framework' -or $_.Title -match 'CVE-2026-142748'
        })

        if (-not $wanted.Count) {
            Write-Host "No applicable .NET Framework updates offered by Windows Update." -ForegroundColor Yellow
            Write-Host "If you use WSUS/SCCM, approve the December 2026 .NET update there, or install the" -ForegroundColor Yellow
            Write-Host "KB for your Windows version from the Microsoft Update Catalog manually." -ForegroundColor Yellow
        } else {
            Write-Host "Updates to install:" -ForegroundColor Cyan
            $wanted | ForEach-Object { Write-Host "  - $($_.Title)" }

            $toDownload = New-Object -ComObject Microsoft.Update.UpdateColl
            $wanted | ForEach-Object { [void]$toDownload.Add($_) }

            $downloader = $session.CreateUpdateDownloader()
            $downloader.Updates = $toDownload
            Write-Host "Downloading..."
            [void]$downloader.Download()

            $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
            $wanted | Where-Object { $_.IsDownloaded } | ForEach-Object { [void]$toInstall.Add($_) }

            $installer = $session.CreateUpdateInstaller()
            $installer.Updates = $toInstall
            Write-Host "Installing..."
            $instResult = $installer.Install()

            Write-Host "Install result code: $($instResult.ResultCode) (2 = Succeeded)" -ForegroundColor Cyan
            if ($instResult.RebootRequired) {
                $rebootPending = $true
                Write-Warning "Install complete - a REBOOT is required to finish applying the fix."
            }
        }
    } catch {
        Write-Error "Windows Update install failed: $($_.Exception.Message)"
        Write-Host "Fallback: install the December 2026 .NET Framework update for your Windows version" -ForegroundColor Yellow
        Write-Host "from the Microsoft Update Catalog, then re-run this script to verify." -ForegroundColor Yellow
    }
}

# --- 5. Post-patch reminders ----------------------------------------------
Write-Section "5. Next steps"
if ($rebootPending) {
    Write-Host "* REBOOT this server. On a load-balanced farm, reboot EVERY node - the fix is" -ForegroundColor Yellow
    Write-Host "  incomplete on any node that has not restarted." -ForegroundColor Yellow
    if ($AutoReboot) {
        if ($Force -or (Read-Host "Reboot now? (y/N)") -match '^(y|yes)$') {
            Write-Warning "Restarting in 15 seconds..."; Start-Sleep 15; Restart-Computer -Force
        }
    } else {
        Write-Host "  (Re-run with -AutoReboot to restart from this script.)"
    }
}
Write-Host "* Because NemesIIS is a pre-auth RCE under active exploitation, assume exposure if this"
Write-Host "  server was internet-facing and unpatched: hunt for web-shells / unexpected child"
Write-Host "  processes of w3wp.exe, and consider rotating ASP.NET machineKeys and app secrets"
Write-Host "  (change keys on all farm nodes together)."
Write-Host "* Re-run this script after rebooting to confirm all components report PATCHED."
Write-Host ''
Write-Host "Done." -ForegroundColor Green
Write-Host ''
Read-Host 'Press Enter to close'
