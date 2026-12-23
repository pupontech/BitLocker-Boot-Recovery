# SPDX-License-Identifier: MIT
# Invoke-HardwarePreflight.ps1 - 100% READ-ONLY hardware compatibility check for
# spare Dell, HP, Lenovo, or other x64 UEFI PCs BEFORE any BIOS reset test.
# Writes NOTHING to firmware, TPM, or disk partitions.
# Pure ASCII, Windows PowerShell 5.1.

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$scriptDir = $PSScriptRoot
$toolRoot = Split-Path -Parent $scriptDir
$sbxExe = Join-Path $toolRoot 'bin\sbx.exe'

if (-not (Test-Path -LiteralPath $sbxExe -PathType Leaf)) {
    Write-Host "ERROR: bin\sbx.exe not found at: $sbxExe" -ForegroundColor Red
    Write-Host "Make sure you extracted the ENTIRE ZIP folder before running this script."
    exit 1
}

function Clean-Tag {
    param([string]$Text)
    if (-not $Text) { return 'Unknown' }
    $t = ($Text -replace '[^A-Za-z0-9._-]+', '-').Trim('-')
    if (-not $t) { return 'Unknown' }
    if ($t.Length -gt 32) { $t = $t.Substring(0, 32).Trim('-') }
    return $t
}

Write-Host '======================================================================'
Write-Host ' BitLocker Boot Recovery 0.2.0 - READ-ONLY Hardware Compatibility Test'
Write-Host '======================================================================'
Write-Host 'This check is 100% READ-ONLY. It does NOT modify BIOS, TPM, or disks.'
Write-Host ''

$cs = Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
$bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue
$vendor = if ($cs -and $cs.Vendor) { $cs.Vendor.Trim() } else { 'UnknownVendor' }
$model = if ($cs -and $cs.Name) { $cs.Name.Trim() } else { 'UnknownModel' }
$biosVer = if ($bios -and $bios.SMBIOSBIOSVersion) { $bios.SMBIOSBIOSVersion.Trim() } else { 'Unknown' }

$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$runName = (Clean-Tag $vendor) + '-' + (Clean-Tag $model) + '-' + $stamp
$resultsRoot = Join-Path $toolRoot 'hardware-test-results'
$runDir = Join-Path $resultsRoot $runName
$privateDir = Join-Path $runDir 'PRIVATE-BACKUP-DO-NOT-SHARE'
$snapDir = Join-Path $privateDir 'snapshot'
$shareDir = Join-Path $runDir 'SHAREABLE-REPORT'
$null = New-Item -ItemType Directory -Path $privateDir, $shareDir -Force

Write-Host "Detected PC : $vendor / $model (BIOS $biosVer)"
Write-Host "Output dir  : $runDir"
Write-Host ''
Write-Host '[1/3] Running sbx.exe snapshot (read-only)...'

$savedPref = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$sbxOut = & $sbxExe snapshot --out $snapDir 2>&1
$sbxRc = $LASTEXITCODE
$ErrorActionPreference = $savedPref
foreach ($line in @($sbxOut)) { Write-Host ('  ' + [string]$line) }

Write-Host ''
Write-Host '[2/3] Backing up BitLocker status & recovery key to PRIVATE folder...'
$bdeStatus = ''
$bdeProtectors = ''
$keyIds = @()
$hasRecoveryPassword = $false
$hasTpmProtector = $false
$protectionOn = $false
try {
    $savedPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $bdeStatus = ((& manage-bde.exe -status C: 2>&1) -join "`r`n")
    $bdeProtectors = ((& manage-bde.exe -protectors -get C: 2>&1) -join "`r`n")
    $ErrorActionPreference = $savedPref
    [IO.File]::WriteAllText((Join-Path $privateDir 'bitlocker-status.txt'), $bdeStatus, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $privateDir 'recovery-key-BACKUP-DO-NOT-SHARE.txt'), $bdeProtectors, (New-Object System.Text.UTF8Encoding($false)))
    if ($bdeStatus -match 'Protection Status:\s+Protection On') { $protectionOn = $true }
    if ($bdeProtectors -match 'Numerical Password:') { $hasRecoveryPassword = $true }
    if ($bdeProtectors -match 'TPM:') { $hasTpmProtector = $true }
    foreach ($m in [regex]::Matches($bdeProtectors, 'ID:\s*(\{[0-9A-Fa-f\-]+\})')) {
        $keyIds += $m.Groups[1].Value
    }
} catch {
    Write-Host ('  WARNING: manage-bde failed: ' + $_.Exception.Message) -ForegroundColor Yellow
}

Write-Host ''
Write-Host '[3/3] Evaluating Dell / HP hardware readiness...'

$collectPath = Join-Path $snapDir 'collect.json'
$blPath = Join-Path $snapDir 'bitlocker.json'
$collectLog = Join-Path $snapDir 'collect.log'

# Copy ONLY recovery-key-free diagnostic files into SHAREABLE-REPORT
foreach ($f in @('collect.log', 'collect.json', 'bitlocker.json')) {
    $src = Join-Path $snapDir $f
    if (Test-Path -LiteralPath $src -PathType Leaf) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $shareDir $f) -Force
    }
}
$curBootLog = Join-Path $snapDir 'boot\current.log'
if (Test-Path -LiteralPath $curBootLog -PathType Leaf) {
    $null = New-Item -ItemType Directory -Path (Join-Path $shareDir 'boot') -Force
    Copy-Item -LiteralPath $curBootLog -Destination (Join-Path $shareDir 'boot\current.log') -Force
}

$checks = New-Object System.Collections.ArrayList
$blockers = New-Object System.Collections.ArrayList
$warnings = New-Object System.Collections.ArrayList

function Add-Check {
    param([string]$Status, [string]$Label, [string]$Detail)
    [void]$checks.Add([pscustomobject]@{ Status = $Status; Label = $Label; Detail = $Detail })
    if ($Status -eq 'FAIL') { [void]$blockers.Add("$Label - $Detail") }
    elseif ($Status -eq 'WARN') { [void]$warnings.Add("$Label - $Detail") }
}

if ($sbxRc -ne 0 -or -not (Test-Path -LiteralPath $collectPath -PathType Leaf)) {
    Add-Check 'FAIL' 'sbx snapshot' ("sbx exited with code $sbxRc or collect.json missing; check collect.log")
} else {
    $c = (Get-Content -LiteralPath $collectPath -Raw) | ConvertFrom-Json
    Add-Check 'PASS' 'Architecture' ($c.architecture + ' (UEFI variables readable)')

    if ($c.secureBootEnabled -and $c.setupModeValue -eq 0) {
        Add-Check 'PASS' 'Secure Boot' 'Enabled (SetupMode = 0)'
    } else {
        Add-Check 'FAIL' 'Secure Boot' ("secureBootEnabled=$($c.secureBootEnabled) setupMode=$($c.setupModeValue) - must be ON with SetupMode=0")
    }

    foreach ($vname in @('PK', 'KEK', 'db', 'dbx')) {
        $vo = $c.variables.$vname
        if ($vo -and $vo.present) {
            Add-Check 'PASS' ("UEFI $vname") ("$($vo.bytes) bytes, $($vo.totalEntries) entries, sha256=$($vo.sha256.Substring(0,16))...")
        } else {
            Add-Check 'FAIL' ("UEFI $vname") 'Missing or unreadable'
        }
    }

    # Check live TBS boot log / PCR 7 model match
    if ($c.PSObject.Properties.Name -contains 'bootLog' -and $null -ne $c.bootLog -and $c.bootLog.present) {
        if ($c.bootLog.model -eq 'match') {
            Add-Check 'PASS' 'Live TPM PCR 7 model' ("EXACT MATCH (pcr7=$($c.bootLog.pcr7.Substring(0,16))...)")
        } else {
            Add-Check 'FAIL' 'Live TPM PCR 7 model' ("MISMATCH (model=$($c.bootLog.model), note=$($c.bootLog.note)) - DO NOT run BIOS reset test until investigated")
        }
    } else {
        $note = if ($c.PSObject.Properties.Name -contains 'bootLog' -and $c.bootLog) { $c.bootLog.note } else { 'unavailable' }
        Add-Check 'WARN' 'Live TPM PCR 7 model' ("TBS boot log not read: $note")
    }

    # Historical boot logs summary
    if ($c.PSObject.Properties.Name -contains 'bootLogs' -and $null -ne $c.bootLogs -and $c.bootLogs.count -gt 0) {
        $m = [string]$c.bootLogs.modelAll
        if ($m -eq 'match') {
            Add-Check 'PASS' 'Windows MeasuredBoot logs' ("All $($c.bootLogs.count) boot logs match the PCR 7 model")
        } else {
            Add-Check 'WARN' 'Windows MeasuredBoot logs' ("$($c.bootLogs.count) logs found, modelAll=$m")
        }
    }

    # BitLocker protector & PCR binding check
    if (Test-Path -LiteralPath $blPath -PathType Leaf) {
        $bl = (Get-Content -LiteralPath $blPath -Raw) | ConvertFrom-Json
        $foundGoodPolicy = $false
        $foundAnyPolicy = $false
        foreach ($vol in @($bl.volumes)) {
            foreach ($p in @($vol.protectors)) {
                if ($p.hasTpm -and $null -ne $p.policy) {
                    $foundAnyPolicy = $true
                    $pcrs = (@($p.policy.pcrs) -join ',')
                    $shapeOk = [bool]$p.policy.policyShapeOk
                    if ($shapeOk -and ($pcrs -eq '7' -or $pcrs -eq '7,11')) {
                        $foundGoodPolicy = $true
                        Add-Check 'PASS' 'BitLocker TPM protector' ("Disk $($vol.disk) Part $($vol.partition): PCRs [$pcrs], policyShapeOk=true, sealedDigest=$($p.policy.pcrDigest.Substring(0,16))...")
                    } else {
                        Add-Check 'FAIL' 'BitLocker TPM protector' ("Disk $($vol.disk) Part $($vol.partition): PCRs [$pcrs], policyShapeOk=$shapeOk (tool only supports PCR 7 or 7+11)")
                    }
                }
            }
        }
        if (-not $foundAnyPolicy) {
            Add-Check 'WARN' 'BitLocker TPM protector' 'No active BitLocker TPM protector found yet. Enable BitLocker (TPM + Recovery Password) before running Phase B.'
        }
    } else {
        Add-Check 'WARN' 'BitLocker metadata' 'bitlocker.json was not written.'
    }

    # Recovery key backup check
    if ($hasRecoveryPassword) {
        Add-Check 'PASS' 'Recovery key backup' ("Numerical Password protector present (IDs: $($keyIds -join ', ')). Saved in PRIVATE folder - copy OFF this PC before Phase B!")
    } else {
        Add-Check 'WARN' 'Recovery key backup' 'No Numerical Password (48-digit recovery key) found on C:. Add one and save it OFF this PC before Phase B!'
    }

    # Machine identity check
    $mid = $c.machineId
    if ($mid -and ($mid.uuid -or $mid.serial)) {
        Add-Check 'PASS' 'SMBIOS Machine ID' ("UUID=$($mid.uuid) Serial=$($mid.serial) Vendor=$($mid.manufacturer) Product=$($mid.product)")
    } else {
        Add-Check 'WARN' 'SMBIOS Machine ID' 'SMBIOS UUID and serial are both empty or placeholders.'
    }
}

$verdict = 'GO FOR PHASE B (controlled lockout test on a SPARE machine)'
$verdictColor = 'Green'
if ($blockers.Count -gt 0) {
    $verdict = 'STOP - DO NOT RESET BIOS YET (see FAIL items above)'
    $verdictColor = 'Red'
} elseif ($warnings.Count -gt 0) {
    $verdict = 'READY WITH NOTES - review WARN items before Phase B'
    $verdictColor = 'Yellow'
}

# Build clean, recovery-key-free report
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('BitLocker Boot Recovery 0.2.0 - Hardware Read-Only Preflight Report')
[void]$sb.AppendLine('Generated   : ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz'))
[void]$sb.AppendLine("PC          : $vendor / $model")
[void]$sb.AppendLine("BIOS        : $biosVer")
[void]$sb.AppendLine("Verdict     : $verdict")
[void]$sb.AppendLine('')
[void]$sb.AppendLine('Checks:')
foreach ($chk in $checks) {
    [void]$sb.AppendLine(('  [{0,-4}] {1}: {2}' -f $chk.Status, $chk.Label, $chk.Detail))
}
[void]$sb.AppendLine('')
[void]$sb.AppendLine('Next steps:')
[void]$sb.AppendLine('  1. Keep PRIVATE-BACKUP-DO-NOT-SHARE\ on a separate USB/share (it holds the 48-digit recovery key).')
[void]$sb.AppendLine('  2. SHAREABLE-REPORT\ has NO recovery keys and is safe to review or send if a check fails.')
[void]$sb.AppendLine('  3. Only proceed to Phase B (START-HERE-Dell-HP-Test-Guide.txt) on a SPARE test PC after confirming the recovery key works.')

$reportPath = Join-Path $shareDir 'hardware-test-report.txt'
$reportText = $sb.ToString()
# Safety guard: ensure no 48-digit key ever enters SHAREABLE-REPORT
$reportText = [regex]::Replace($reportText, '\d{6}(-\d{6}){7}', 'REDACTED-RECOVERY-KEY')
[IO.File]::WriteAllText($reportPath, $reportText, (New-Object System.Text.UTF8Encoding($false)))

Write-Host ''
Write-Host '==================== HARDWARE CHECK RESULTS ===================='
foreach ($chk in $checks) {
    $col = if ($chk.Status -eq 'PASS') { 'Green' } elseif ($chk.Status -eq 'WARN') { 'Yellow' } else { 'Red' }
    Write-Host ('  [{0,-4}] {1}: {2}' -f $chk.Status, $chk.Label, $chk.Detail) -ForegroundColor $col
}
Write-Host '================================================================'
Write-Host ("VERDICT: $verdict") -ForegroundColor $verdictColor
Write-Host ''
Write-Host "Shareable report (NO recovery keys): $reportPath"
Write-Host "PRIVATE backup (COPY OFF THIS PC!) : $privateDir"
if ($blockers.Count -gt 0) { exit 2 }
exit 0
