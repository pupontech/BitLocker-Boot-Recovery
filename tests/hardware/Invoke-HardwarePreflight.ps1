# SPDX-License-Identifier: MIT
# Invoke-HardwarePreflight.ps1 - 100% READ-ONLY hardware compatibility check for
# spare Dell, HP, Lenovo, or other x64 UEFI PCs BEFORE any BIOS reset test.
# Writes NOTHING to firmware, TPM, or disk partitions.
# Pure ASCII, Windows PowerShell 5.1.

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$scriptDir = $PSScriptRoot
# Release kit: hardware-test\ sits next to bin\. Repository: tests\hardware\.
$kitRoot = Split-Path -Parent $scriptDir
$repoRoot = Split-Path -Parent $kitRoot
$toolRoot = $kitRoot
$sbxExe = Join-Path $kitRoot 'bin\sbx.exe'
$repoExe = Join-Path $repoRoot 'bin\sbx.exe'
if (-not (Test-Path -LiteralPath $sbxExe -PathType Leaf) -and (Test-Path -LiteralPath $repoExe -PathType Leaf)) {
    $toolRoot = $repoRoot
    $sbxExe = $repoExe
}

if (-not (Test-Path -LiteralPath $sbxExe -PathType Leaf)) {
    Write-Host "ERROR: sbx.exe not found at: $sbxExe" -ForegroundColor Red
    Write-Host "                   nor at: $repoExe" -ForegroundColor Red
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

# Reads a JSON property without tripping strict mode: the Go engine omits empty fields.
function Get-Prop {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

# First 16 characters of a hash, or '(none)' when the field is absent.
function Get-ShortHash {
    param([string]$Hex)
    if (-not $Hex) { return '(none)' }
    return ($Hex.Substring(0, [Math]::Min(16, $Hex.Length)) + '...')
}

# Removes known identifier values, recovery keys and drive paths from free text.
function Protect-Text {
    param([string]$Text, [string[]]$Secrets = @())
    $t = [regex]::Replace($Text, '\d{6}(-\d{6}){7}', 'REDACTED-RECOVERY-KEY')
    $t = [regex]::Replace($t, '[A-Za-z]:\\[^"''\r\n:]*', 'REDACTED-PATH')
    foreach ($s in $Secrets) {
        if ($s -and $s.Length -ge 4) { $t = [regex]::Replace($t, [regex]::Escape($s), 'REDACTED', 'IgnoreCase') }
    }
    return $t
}

$identifierNames = @('host', 'serial', 'uuid', 'volumeId', 'description')

# Collects the identifier values of a parsed JSON document into $Found.
function Find-Identifiers {
    param($Node, [System.Collections.ArrayList]$Found)
    if ($Node -is [System.Array]) {
        foreach ($item in $Node) { Find-Identifiers $item $Found }
    } elseif ($Node -is [System.Management.Automation.PSCustomObject]) {
        foreach ($prop in @($Node.PSObject.Properties)) {
            if ($identifierNames -contains $prop.Name -and $prop.Value) { [void]$Found.Add([string]$prop.Value) }
            else { Find-Identifiers $prop.Value $Found }
        }
    }
}

# Redacts a parsed JSON document in place for the shareable copy.
function Protect-Node {
    param($Node, [string[]]$Secrets)
    if ($Node -is [System.Array]) {
        for ($i = 0; $i -lt $Node.Length; $i++) {
            if ($Node[$i] -is [string]) { $Node[$i] = Protect-Text $Node[$i] $Secrets }
            else { Protect-Node $Node[$i] $Secrets }
        }
    } elseif ($Node -is [System.Management.Automation.PSCustomObject]) {
        foreach ($prop in @($Node.PSObject.Properties)) {
            if ($identifierNames -contains $prop.Name -and $prop.Value) { $prop.Value = 'REDACTED' }
            elseif ($prop.Name -eq 'path' -and $prop.Value) { $prop.Value = ([string]$prop.Value -split '[\\/]')[-1] }
            elseif ($prop.Value -is [string]) { $prop.Value = Protect-Text $prop.Value $Secrets }
            else { Protect-Node $prop.Value $Secrets }
        }
    }
}

# $false for a UNC path or a mapped network drive (or a drive that cannot be checked).
function Test-LocalFolder {
    param([string]$Path)
    if ($Path.StartsWith('\\')) { return $false }
    try {
        $type = [string](New-Object System.IO.DriveInfo([IO.Path]::GetPathRoot($Path))).DriveType
        return (@('Fixed', 'Removable', 'Ram') -contains $type)
    } catch { return $false }
}

Write-Host '======================================================================'
Write-Host ' BitLocker Boot Recovery 0.2.1 - READ-ONLY Hardware Compatibility Test'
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

# The private folder will hold the recovery key: restrict it before anything is written.
# A failure only warns, because this is a spare test PC and the tester needs the key.
$restricted = $false
if (Test-LocalFolder $privateDir) {
    try {
        $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
        $null = & $icacls $privateDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1
        $restricted = ($LASTEXITCODE -eq 0)
    } catch { $restricted = $false }
}
if (-not $restricted) {
    Write-Host '!!! WARNING: the PRIVATE folder permissions could NOT be restricted.' -ForegroundColor Red
    Write-Host "!!! Other users may be able to read the recovery key in $privateDir" -ForegroundColor Red
}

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
try {
    $savedPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $bdeStatus = ((& manage-bde.exe -status C: 2>&1) -join "`r`n")
    $bdeProtectors = ((& manage-bde.exe -protectors -get C: 2>&1) -join "`r`n")
    $ErrorActionPreference = $savedPref
    [IO.File]::WriteAllText((Join-Path $privateDir 'bitlocker-status.txt'), $bdeStatus, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $privateDir 'recovery-key-BACKUP-DO-NOT-SHARE.txt'), $bdeProtectors, (New-Object System.Text.UTF8Encoding($false)))
    # manage-bde output is localized: match only the key and GUID shapes, not labels.
    if ($bdeProtectors -match '\d{6}(-\d{6}){7}') { $hasRecoveryPassword = $true }
    foreach ($m in [regex]::Matches($bdeProtectors, '\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}')) {
        if ($keyIds -notcontains $m.Value) { $keyIds += $m.Value }
    }
} catch {
    Write-Host ('  WARNING: manage-bde failed: ' + $_.Exception.Message) -ForegroundColor Yellow
}

Write-Host ''
Write-Host '[3/3] Evaluating Dell / HP hardware readiness...'

$collectPath = Join-Path $snapDir 'collect.json'
$blPath = Join-Path $snapDir 'bitlocker.json'
$collectLog = Join-Path $snapDir 'collect.log'

# SHAREABLE-REPORT gets redacted copies only. The raw collect.log and boot logs hold the
# same identifiers, so they stay in the private folder (collect.json has the boot log summary).
$secrets = New-Object System.Collections.ArrayList
if ($env:COMPUTERNAME) { [void]$secrets.Add($env:COMPUTERNAME) }
foreach ($id in $keyIds) { [void]$secrets.Add($id) }
$shareDocs = @{}
foreach ($f in @('collect.json', 'bitlocker.json')) {
    $src = Join-Path $snapDir $f
    if (Test-Path -LiteralPath $src -PathType Leaf) {
        $shareDocs[$f] = (Get-Content -LiteralPath $src -Raw) | ConvertFrom-Json
        Find-Identifiers $shareDocs[$f] $secrets
    }
}
foreach ($f in @($shareDocs.Keys)) {
    Protect-Node $shareDocs[$f] $secrets.ToArray()
    $json = ConvertTo-Json -InputObject $shareDocs[$f] -Depth 20
    [IO.File]::WriteAllText((Join-Path $shareDir $f), $json, (New-Object System.Text.UTF8Encoding($false)))
}

$checks = New-Object System.Collections.ArrayList
$blockers = New-Object System.Collections.ArrayList
$warnings = New-Object System.Collections.ArrayList

function Add-Check {
    # -ShareDetail replaces Detail in the shareable report when Detail holds identifiers.
    param([string]$Status, [string]$Label, [string]$Detail, [string]$ShareDetail = '')
    if (-not $ShareDetail) { $ShareDetail = $Detail }
    [void]$checks.Add([pscustomobject]@{ Status = $Status; Label = $Label; Detail = $Detail; ShareDetail = $ShareDetail })
    if ($Status -eq 'FAIL') { [void]$blockers.Add("$Label - $Detail") }
    elseif ($Status -eq 'WARN') { [void]$warnings.Add("$Label - $Detail") }
}

if ($sbxRc -ne 0 -or -not (Test-Path -LiteralPath $collectPath -PathType Leaf)) {
    Add-Check 'FAIL' 'sbx snapshot' ("sbx exited with code $sbxRc or collect.json missing; check collect.log")
} else {
    $c = (Get-Content -LiteralPath $collectPath -Raw) | ConvertFrom-Json
    Add-Check 'PASS' 'Architecture' ([string](Get-Prop $c 'architecture') + ' (UEFI variables readable)')

    $sbOn = Get-Prop $c 'secureBootEnabled' $false
    $setupMode = Get-Prop $c 'setupModeValue'
    if ($sbOn -and $setupMode -eq 0) {
        Add-Check 'PASS' 'Secure Boot' 'Enabled (SetupMode = 0)'
    } else {
        Add-Check 'FAIL' 'Secure Boot' ("secureBootEnabled=$sbOn setupMode=$setupMode - must be ON with SetupMode=0")
    }

    $variables = Get-Prop $c 'variables'
    foreach ($vname in @('PK', 'KEK', 'db', 'dbx')) {
        $vo = Get-Prop $variables $vname
        if ($vo -and (Get-Prop $vo 'present' $false)) {
            Add-Check 'PASS' ("UEFI $vname") ("$(Get-Prop $vo 'bytes' 0) bytes, $(Get-Prop $vo 'totalEntries' 0) entries, sha256=$(Get-ShortHash (Get-Prop $vo 'sha256'))")
        } else {
            Add-Check 'FAIL' ("UEFI $vname") 'Missing or unreadable'
        }
    }

    # Check live TBS boot log / PCR 7 model match
    $bootLog = Get-Prop $c 'bootLog'
    if ($bootLog -and (Get-Prop $bootLog 'present' $false)) {
        $bootModel = Get-Prop $bootLog 'model' 'unknown'
        if ($bootModel -eq 'match') {
            Add-Check 'PASS' 'Live TPM PCR 7 model' ("EXACT MATCH (pcr7=$(Get-ShortHash (Get-Prop $bootLog 'pcr7')))")
        } else {
            Add-Check 'FAIL' 'Live TPM PCR 7 model' ("MISMATCH (model=$bootModel, note=$(Get-Prop $bootLog 'note' '')) - DO NOT run BIOS reset test until investigated")
        }
    } else {
        $note = Get-Prop $bootLog 'note' 'unavailable'
        Add-Check 'WARN' 'Live TPM PCR 7 model' ("TBS boot log not read: $note")
    }

    # Historical boot logs summary
    $bootLogs = Get-Prop $c 'bootLogs'
    $logCount = Get-Prop $bootLogs 'count' 0
    if ($logCount -gt 0) {
        $m = [string](Get-Prop $bootLogs 'modelAll')
        if ($m -eq 'match') {
            Add-Check 'PASS' 'Windows MeasuredBoot logs' ("All $logCount boot logs match the PCR 7 model")
        } else {
            Add-Check 'WARN' 'Windows MeasuredBoot logs' ("$logCount logs found, modelAll=$m")
        }
    }

    # BitLocker protector & PCR binding check
    if (Test-Path -LiteralPath $blPath -PathType Leaf) {
        $bl = (Get-Content -LiteralPath $blPath -Raw) | ConvertFrom-Json
        $foundGoodPolicy = $false
        $foundAnyPolicy = $false
        foreach ($vol in @(Get-Prop $bl 'volumes')) {
            foreach ($p in @(Get-Prop $vol 'protectors')) {
                $policy = Get-Prop $p 'policy'
                if ((Get-Prop $p 'hasTpm' $false) -and $null -ne $policy) {
                    $foundAnyPolicy = $true
                    $pcrs = (@(Get-Prop $policy 'pcrs') -join ',')
                    $shapeOk = [bool](Get-Prop $policy 'policyShapeOk' $false)
                    $where = "Disk $(Get-Prop $vol 'disk') Part $(Get-Prop $vol 'partition')"
                    if ($shapeOk -and ($pcrs -eq '7' -or $pcrs -eq '7,11')) {
                        $foundGoodPolicy = $true
                        Add-Check 'PASS' 'BitLocker TPM protector' ("${where}: PCRs [$pcrs], policyShapeOk=true, sealedDigest=$(Get-ShortHash (Get-Prop $policy 'pcrDigest'))")
                    } else {
                        Add-Check 'FAIL' 'BitLocker TPM protector' ("${where}: PCRs [$pcrs], policyShapeOk=$shapeOk (tool only supports PCR 7 or 7+11)")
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
        Add-Check 'PASS' 'Recovery key backup' ("Numerical Password protector present (IDs: $($keyIds -join ', ')). Saved in PRIVATE folder - copy OFF this PC before Phase B!") -ShareDetail 'Numerical Password protector present (IDs: REDACTED). Saved in PRIVATE folder - copy OFF this PC before Phase B!'
    } else {
        Add-Check 'WARN' 'Recovery key backup' 'No Numerical Password (48-digit recovery key) found on C:. Add one and save it OFF this PC before Phase B!'
    }

    # Machine identity check
    $mid = Get-Prop $c 'machineId'
    $midUuid = Get-Prop $mid 'uuid' ''
    $midSerial = Get-Prop $mid 'serial' ''
    if ($midUuid -or $midSerial) {
        $midRest = "Vendor=$(Get-Prop $mid 'manufacturer' '') Product=$(Get-Prop $mid 'product' '')"
        Add-Check 'PASS' 'SMBIOS Machine ID' "UUID=$midUuid Serial=$midSerial $midRest" -ShareDetail "UUID=REDACTED Serial=REDACTED $midRest"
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
[void]$sb.AppendLine('BitLocker Boot Recovery 0.2.1 - Hardware Read-Only Preflight Report')
[void]$sb.AppendLine('Generated   : ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz'))
[void]$sb.AppendLine("PC          : $vendor / $model")
[void]$sb.AppendLine("BIOS        : $biosVer")
[void]$sb.AppendLine("Verdict     : $verdict")
[void]$sb.AppendLine('')
[void]$sb.AppendLine('Checks:')
foreach ($chk in $checks) {
    [void]$sb.AppendLine(('  [{0,-4}] {1}: {2}' -f $chk.Status, $chk.Label, $chk.ShareDetail))
}
[void]$sb.AppendLine('')
[void]$sb.AppendLine('Next steps:')
[void]$sb.AppendLine('  1. Keep PRIVATE-BACKUP-DO-NOT-SHARE\ on a separate USB/share (it holds the 48-digit recovery key).')
[void]$sb.AppendLine('  2. SHAREABLE-REPORT\ has NO recovery keys; serial, UUID, computer name and BitLocker IDs are redacted. Send it if a check fails.')
[void]$sb.AppendLine('  3. Only proceed to Phase B (START-HERE-Dell-HP-Test-Guide.txt) on a SPARE test PC after confirming the recovery key works.')

$reportPath = Join-Path $shareDir 'hardware-test-report.txt'
$reportText = $sb.ToString()
# Safety guard: no 48-digit key, identifier or local path enters SHAREABLE-REPORT
$reportText = Protect-Text $reportText $secrets.ToArray()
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
