# SPDX-License-Identifier: MIT
# Does GRT Sentry find what was planted on a real Windows, and nothing before?
#
#   ./scripts/windows-integration.ps1 [path\to\grt-sentry.exe]
#
# Made for the CI's Windows runner, which runs as administrator. The program
# works in a profile of its own under the temporary folder, so the runner's
# user is never scanned as itself. A runner is not a clean machine, Defender
# is often passive there, so the scans before planting are printed rather than
# held to zero, and must only name none of the samples. Then EICAR, a zip with EICAR inside, a Run value with spaces
# in its name, a scheduled task from the profile and an unsigned copy of a
# program running from it are planted, and each must be named.

param([string]$Exe = "src-tauri\target\release\grt-sentry.exe")
$ErrorActionPreference = "Stop"

$Exe = (Resolve-Path $Exe).Path
$Profile = Join-Path $env:RUNNER_TEMP "grt-profile"
Remove-Item -Recurse -Force $Profile -ErrorAction SilentlyContinue
foreach ($dir in "AppData\Local", "AppData\Roaming", "Downloads", "Desktop") {
    New-Item -ItemType Directory -Force (Join-Path $Profile $dir) | Out-Null
}
$env:USERPROFILE = $Profile
$env:LOCALAPPDATA = Join-Path $Profile "AppData\Local"
$env:APPDATA = Join-Path $Profile "AppData\Roaming"

function Scan([string]$label) {
    & $Exe --scan --quiet | Out-Null
    $code = $LASTEXITCODE
    $report = (& $Exe --report) -join "`n"
    Set-Content -Path (Join-Path $env:RUNNER_TEMP "$label.txt") -Value $report
    Write-Host "== $label, exit $code"
    return @{ Code = $code; Report = $report }
}

# --- clean --------------------------------------------------------------
Scan "clean-1" | Out-Null
$clean = Scan "clean-2"
$failed = @()
Write-Host "--- report before planting ---`n$($clean.Report)"

# --- planting -----------------------------------------------------------
# EICAR, kept reversed so this script is not itself the test file.
$reversed = '*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X'
$eicar = -join $reversed[($reversed.Length - 1)..0]
$downloads = Join-Path $Profile "Downloads"
Set-Content -NoNewline -Path (Join-Path $downloads "eicar.com") -Value $eicar
$inner = Join-Path $env:RUNNER_TEMP "inner"
New-Item -ItemType Directory -Force $inner | Out-Null
Set-Content -NoNewline -Path (Join-Path $inner "invoice.com") -Value $eicar
Compress-Archive -Force -Path (Join-Path $inner "invoice.com") -DestinationPath (Join-Path $downloads "parcel.zip")

$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$planted = Join-Path $env:APPDATA "Updater Service\update helper.exe"
New-Item -ItemType Directory -Force (Split-Path $planted) | Out-Null
Copy-Item $Exe $planted
New-ItemProperty -Force -Path $runKey -Name "Updater Service Helper" -Value "`"$planted`" --quiet" | Out-Null
schtasks /create /f /tn "GRT Planted Task" /tr "`"$planted`" --status" /sc onlogon | Out-Null

# An unsigned program running from the profile, kept alive by its own wait.
$running = Start-Process -PassThru -WindowStyle Hidden -FilePath $planted -ArgumentList "--decoy"

try {
    $after = Scan "planted"
} finally {
    Stop-Process -Id $running.Id -Force -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $runKey -Name "Updater Service Helper" -ErrorAction SilentlyContinue
    schtasks /delete /f /tn "GRT Planted Task" | Out-Null
}

$expected = @(
    @("EICAR on its own", "Antivirus test file (EICAR)"),
    @("EICAR in a zip", "inside the archive"),
    @("Run value with spaces", "New startup entry: Updater Service Helper"),
    @("scheduled task", "GRT Planted Task"),
    @("unsigned program from the profile", "update helper.exe")
)
foreach ($item in $expected) {
    if ($clean.Report -like "*$($item[1])*") {
        $failed += "named before it was planted: $($item[0])"
    }
    if ($after.Report -notlike "*$($item[1])*") {
        $failed += "not found: $($item[0]) ($($item[1]))"
    } else {
        Write-Host "found: $($item[0])"
    }
}
if ($after.Code -ne 1) {
    $failed += "the planted scan should exit 1, it exited $($after.Code)"
}

if ($failed.Count -gt 0) {
    $failed | ForEach-Object { Write-Host "FAIL: $_" }
    Write-Host "`n--- report of the planted scan ---`n$($after.Report)"
    exit 1
}
Write-Host "Everything planted was found, and the clean profile raised nothing."
