# SPDX-License-Identifier: MIT
# Get-EvidenceSummary.ps1 - bench PC: say in a few lines what an evidence folder from the
# recovery USB holds, before the analysis asks anything else.
# Reads <Evidence>\collect.json and <Evidence>\bitlocker.json (both optional to parse) and
# writes two marker files into -OutDir for the window:
#   has-sealed.flag    at least one TPM protector has a readable sealed policy over PCR 7
#                      or PCRs 7+11, so the analysis can test candidates against it
#   needs-hashes.flag  no such policy: the hashes shown on the BitLocker screen help
# Exactly one flag is written for a readable evidence folder; none for an invalid one.
# Changes nothing outside -OutDir.
# Exit codes: 0 summary written (either flag); 2 the folder is not an evidence folder
# (missing or no collect.json); 1 unexpected error (needs-hashes.flag is written so the
# operator can still type the screen hashes).
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$Evidence = ''
)
. (Join-Path $PSScriptRoot 'Sbx.Common.ps1')
$ErrorActionPreference = 'Stop'

$sealedFlag = Join-Path $OutDir 'has-sealed.flag'
$hashesFlag = Join-Path $OutDir 'needs-hashes.flag'

function Clear-SummaryFlags {
    foreach ($f in @($sealedFlag, $hashesFlag)) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }
}

function Write-SummaryFlag {
    param([string]$Path, [string]$Text)
    [IO.File]::WriteAllText($Path, $Text + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
}

trap {
    $msg = 'The evidence summary failed: ' + $_.Exception.Message
    Write-Host ('ERROR: ' + $msg)
    try {
        Clear-SummaryFlags
        Write-SummaryFlag -Path $hashesFlag -Text 'summary failed'
        Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    } catch { }
    exit 1
}

if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $OutDir -Force
}
Clear-SummaryFlags

$ev = ConvertTo-SbxPath $Evidence
$collectPath = ''
if ($ev) { $collectPath = Join-Path $ev 'collect.json' }
if (-not $ev -or -not (Test-Path -LiteralPath $ev -PathType Container) -or -not (Test-Path -LiteralPath $collectPath -PathType Leaf)) {
    if (-not $ev) {
        $msg = 'No evidence folder was given.'
    } elseif (-not (Test-Path -LiteralPath $ev -PathType Container)) {
        $msg = 'The evidence folder does not exist: ' + $ev
    } else {
        $msg = 'That folder has no collect.json, so it is not an evidence folder made by the recovery USB: ' + $ev
    }
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg -Items @(
        @{ label = 'Evidence'; value = $msg; tone = 'WarningFg' },
        @{ label = 'Next step'; value = 'Copy the whole evidence-... folder from the recovery USB to this PC and start Analyze again with its full path.' }
    )
    exit 2
}

$collect = Read-SbxJsonFile $collectPath
$bitlockerPath = Join-Path $ev 'bitlocker.json'
$bitlocker = Read-SbxJsonFile $bitlockerPath
$items = @()
$lines = @()

# --- the evidence folder itself
$evNote = $ev
if ($null -eq $collect) { $evNote = $ev + ' (collect.json could not be read)' }
$items += @{ label = 'Evidence'; value = $evNote; path = $ev }
$lines += ('Evidence folder: ' + $evNote)
$collectedAt = [string](Get-SbxProp $collect 'collectedAt' '')
if ($collectedAt) { $lines += ('Collected at:    ' + $collectedAt) }

# --- which PC. In WinRE the host name is a temporary MININT-... name, so model and
# serial come first.
$sys = Get-SbxProp $collect 'system' $null
$maker = ([string](Get-SbxProp $sys 'manufacturer' '')).Trim()
$model = ([string](Get-SbxProp $sys 'product' '')).Trim()
$serial = ([string](Get-SbxProp $sys 'serial' '')).Trim()
$hostName = ([string](Get-SbxProp $collect 'host' '')).Trim()
$winre = [bool](Get-SbxProp $collect 'winre' $false)
$pcParts = @()
$mm = (@($maker, $model) | Where-Object { $_ }) -join ' '
if ($mm) { $pcParts += $mm }
if ($serial) { $pcParts += ('serial ' + $serial) }
if ($hostName) {
    if ($winre) { $pcParts += ('collected in WinRE as ' + $hostName) } else { $pcParts += ('host ' + $hostName) }
}
$pcText = $(if ($pcParts.Count -gt 0) { $pcParts -join ', ' } else { 'not recorded' })
$items += @{ label = 'Locked PC'; value = $pcText }
$lines += ('Locked PC:       ' + $pcText)
$win = Get-SbxProp $collect 'windows' $null
if ($null -ne $win) {
    $winText = (@([string](Get-SbxProp $win 'productName' ''), [string](Get-SbxProp $win 'displayVersion' '')) | Where-Object { $_ }) -join ' '
    $build = [string](Get-SbxProp $win 'build' '')
    if ($build) { $winText = ($winText + ' build ' + $build).Trim() }
    if ($winText) { $lines += ('Windows:         ' + $winText) }
}

# --- Secure Boot and the variables that were read
$sbText = 'unknown'
if ($null -ne $collect) {
    if (-not [bool](Get-SbxProp $collect 'secureBootPresent' $false)) { $sbText = 'unknown (the SecureBoot variable was not readable)' }
    elseif ([bool](Get-SbxProp $collect 'secureBootEnabled' $false)) { $sbText = 'on' }
    else { $sbText = 'off' }
}
$items += @{ label = 'Secure Boot'; value = $sbText }
$lines += ('Secure Boot:     ' + $sbText)
$vars = Get-SbxProp $collect 'variables' $null
$varParts = @()
foreach ($vn in @('PK', 'KEK', 'db', 'dbx')) {
    $v = Get-SbxProp $vars $vn $null
    if ($null -eq $v) { continue }
    if ([bool](Get-SbxProp $v 'present' $false)) { $varParts += ($vn + ' ' + [string](Get-SbxProp $v 'bytes' 0) + ' bytes') }
    else { $varParts += ($vn + ' absent') }
}
if ($varParts.Count -gt 0) { $lines += ('Variables read:  ' + ($varParts -join ', ')) }
$logs = Get-SbxProp $collect 'bootLogs' $null
if ($null -ne $logs) {
    $logText = [string](Get-SbxProp $logs 'count' 0) + ' measured boot log(s)'
    $logModel = [string](Get-SbxProp $logs 'modelAll' '')
    if ($logModel) { $logText += ', boot log model: ' + $logModel }
    $lines += ('Boot logs:       ' + $logText)
}

# --- BitLocker volumes and TPM protectors
$testable = 0
$tpmCount = 0
$volLines = @()
$volumes = @()
if ($null -ne $bitlocker) { $volumes = @(Get-SbxProp $bitlocker 'volumes' @() | Where-Object { $null -ne $_ }) }
$vi = 0
foreach ($vol in $volumes) {
    $vi++
    $letters = @(Get-SbxProp $vol 'driveLetters' @()) -join ' '
    $where = 'disk ' + [string](Get-SbxProp $vol 'disk' '?') + ' partition ' + [string](Get-SbxProp $vol 'partition' '?')
    if ($letters) { $where += ' (' + $letters + ')' }
    $pDesc = @()
    foreach ($p in @(Get-SbxProp $vol 'protectors' @())) {
        if ($null -eq $p) { continue }
        $name = [string](Get-SbxProp $p 'typeName' '')
        if (-not $name) { $name = 'type ' + [string](Get-SbxProp $p 'type' '?') }
        $pol = Get-SbxProp $p 'policy' $null
        if ([bool](Get-SbxProp $p 'hasTpm' $false)) { $tpmCount++ }
        if ($null -ne $pol) {
            $pcrs = @(Get-SbxProp $pol 'pcrs' @())
            $pcrText = $pcrs -join ','
            $shapeOk = [bool](Get-SbxProp $pol 'policyShapeOk' $false)
            $polErr = [string](Get-SbxProp $pol 'error' '')
            $d = $name + ' [TPM policy, PCRs ' + $(if ($pcrText) { $pcrText } else { 'none' })
            if (-not $shapeOk) { $d += ', policy shape not understood' }
            if ($polErr) { $d += ', ' + $polErr }
            # Same rule as the solver: any parseable policy selecting PCR 7 or 7+11 is
            # testable, whether or not the policy shape check understood it.
            if (-not $polErr -and ($pcrText -eq '7' -or $pcrText -eq '7,11')) {
                $testable++
                $d += ', testable'
            }
            $d += ']'
            $pDesc += $d
        } else {
            $pDesc += $name
        }
    }
    $volErr = [string](Get-SbxProp $vol 'error' '')
    $vl = 'Volume ' + $vi + ' on ' + $where + ': ' + $(if ($pDesc.Count -gt 0) { $pDesc -join '; ' } else { 'no protectors read' })
    if ($volErr) { $vl += ' (' + $volErr + ')' }
    $volLines += $vl
}

if ($null -eq $bitlocker) {
    if (Test-Path -LiteralPath $bitlockerPath -PathType Leaf) { $tpmText = 'bitlocker.json could not be read' }
    else { $tpmText = 'no bitlocker.json in the evidence folder' }
} elseif ($volumes.Count -eq 0) {
    $tpmText = 'no BitLocker volume was found on the disks'
} else {
    $tpmText = [string]$volumes.Count + ' BitLocker volume(s), ' + [string]$tpmCount + ' TPM protector(s), ' + [string]$testable + ' with a readable PCR 7 policy'
}
$items += @{ label = 'TPM protectors'; value = $tpmText }
$lines += ('TPM protectors:  ' + $tpmText)
foreach ($l in $volLines) { $lines += ('  ' + $l) }

if ($testable -gt 0) {
    $next = 'The sealed TPM policy is readable, so the hashes from the BitLocker screen are not needed. Add a prevention snapshot if you have one.'
    Write-SummaryFlag -Path $sealedFlag -Text ([string]$testable + ' testable TPM policy')
    $tone = 'SuccessFg'
} else {
    $next = 'No readable PCR 7 policy: have the expected and observed dbx hashes from the BitLocker recovery screen ready (or a prevention snapshot).'
    Write-SummaryFlag -Path $hashesFlag -Text 'no testable TPM policy'
    $tone = 'WarningFg'
}
$items += @{ label = 'Next step'; value = $next; tone = $tone }

foreach ($l in $lines) { Write-Host $l }
Write-Host ('NEXT: ' + $next)
Write-SbxResult -OutDir $OutDir -Ok $true -Summary ('Evidence read: ' + $tpmText + '.') -Items $items
Write-Host ('RESULT: ' + $(if ($testable -gt 0) { 'has-sealed' } else { 'needs-hashes' }) + ' - ' + $tpmText)
exit 0
