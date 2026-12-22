# SPDX-License-Identifier: MIT
# Show-RecentRuns.ps1 - lists the last 20 run folders of this tool and points at the report of
# the one you choose. Read-only: it reads gui-session.json and result.json in each run folder,
# writes only <OutDir>\result.json, and never opens a browser or starts any program. The
# window's finish panel shows the chosen report's path.
#
#   -OutDir    this run's folder (the window passes {RunRoot}); left out of the list.
#   -RunsRoot  the folder that holds the run folders. Default: the parent of OutDir, which is
#              where the window creates every run folder (Tool.RunRootBase in gui\steps.json).
#   -Pick      1 = newest. Empty, not a number or out of range: the newest run.
#   -ListOnly  print the numbered list and stop (no choice, no REPORT line).
#
# Prints "REPORT: <path>" for the chosen run (report.html, else result.json, else the folder).
# Exit codes: 0 listed (and chosen); 1 no earlier run was found.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$RunsRoot = '',
    [string]$Pick = '',
    [switch]$ListOnly
)
. (Join-Path $PSScriptRoot 'Sbx.Common.ps1')
$ErrorActionPreference = 'Stop'

$OutDir = ConvertTo-SbxPath $OutDir
$RunsRoot = ConvertTo-SbxPath $RunsRoot
if (-not $RunsRoot) {
    $parent = Split-Path -Parent $OutDir
    if ($parent -and (Test-Path -LiteralPath $parent -PathType Container)) {
        $RunsRoot = $parent
    } else {
        $RunsRoot = [Environment]::ExpandEnvironmentVariables('%ProgramData%\BitLockerBootRecovery\runs')
    }
}
$maxRuns = 20

# Mode labels from the catalog, so the list says "Analyze a locked PC..." and not "Analyze".
$modeLabels = @{}
$catalog = Read-SbxJsonFile (Join-Path (Get-SbxToolRoot) 'gui\steps.json')
$catModes = Get-SbxProp $catalog 'Modes' $null
if ($null -ne $catModes) {
    foreach ($p in $catModes.PSObject.Properties) { $modeLabels[$p.Name] = [string](Get-SbxProp $p.Value 'Label' $p.Name) }
}

function Get-ShortText {
    param([string]$Text, [int]$Max = 90)
    if ($null -eq $Text) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -le $Max) { return $t }
    return ($t.Substring(0, $Max - 3) + '...')
}

$outFull = ''
try { $outFull = [IO.Path]::GetFullPath($OutDir).TrimEnd('\') } catch { $outFull = $OutDir }
$folders = @()
if (Test-Path -LiteralPath $RunsRoot -PathType Container) {
    $folders = @(Get-ChildItem -LiteralPath $RunsRoot -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName.TrimEnd('\') -ne $outFull } |
            Sort-Object -Property @{ Expression = { $_.CreationTimeUtc } ; Descending = $true }, @{ Expression = { $_.Name } ; Descending = $true })
}

$runs = New-Object System.Collections.ArrayList
foreach ($f in $folders) {
    if ($runs.Count -ge $maxRuns) { break }
    $sessionDoc = Read-SbxJsonFile (Join-Path $f.FullName 'gui-session.json')
    $mode = [string](Get-SbxProp $sessionDoc 'Mode' '')
    # Earlier visits to this list are not runs worth listing.
    if ($mode -eq 'RecentRuns') { continue }
    $modeText = 'unknown mode'
    if ($mode) { $modeText = $mode; if ($modeLabels.ContainsKey($mode)) { $modeText = $modeLabels[$mode] } }
    $lastStep = ''
    $steps = @(Get-SbxProp $sessionDoc 'Steps' @())
    if ($steps.Count -gt 0) { $lastStep = [string](Get-SbxProp $steps[$steps.Count - 1] 'Title' '') }

    $resultPath = Join-Path $f.FullName 'result.json'
    $result = Read-SbxJsonFile $resultPath
    $status = 'no result'
    $summary = ''
    if ($null -ne $result) {
        $okVal = Get-SbxProp $result 'ok' $null
        if ($null -eq $okVal) { $status = 'unknown' } elseif ([bool]$okVal) { $status = 'ok' } else { $status = 'problem' }
        $summary = [string](Get-SbxProp $result 'summary' '')
    }
    if ($null -ne $sessionDoc -and [bool](Get-SbxProp $sessionDoc 'Stopped' $false)) { $status += ', stopped' }

    $reportPath = Join-Path $f.FullName 'report.html'
    $target = $f.FullName
    if (Test-Path -LiteralPath $reportPath -PathType Leaf) { $target = $reportPath }
    elseif ($null -ne $result) { $target = $resultPath }

    [void]$runs.Add([pscustomobject]@{
            Number = $runs.Count + 1; Name = $f.Name; Folder = $f.FullName
            When = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
            Mode = $modeText; LastStep = $lastStep; Status = $status; Summary = $summary
            Target = $target; HasReport = ($target -eq $reportPath)
        })
}

if ($runs.Count -eq 0) {
    $msg = 'No earlier run was found in ' + $RunsRoot + '. Run a mode first (for example Analyze or Save a snapshot).'
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg -Items @(
        @{ label = 'Runs folder'; value = $RunsRoot; path = $RunsRoot }
    )
    exit 1
}

Write-Host ('The last ' + $runs.Count + ' run(s) in ' + $RunsRoot + ' (1 = newest):')
foreach ($r in $runs) {
    $line = ('{0,3}. {1}  {2}  [{3}]' -f $r.Number, $r.When, $r.Mode, $r.Status)
    if ($r.Summary) { $line += ('  ' + (Get-ShortText $r.Summary 80)) }
    Write-Host $line
}

$listItems = @()
foreach ($r in $runs) {
    $listItems += @{ label = ('Run ' + $r.Number); value = ($r.When + ' | ' + $r.Mode + ' | ' + $r.Status + ' | ' + $r.Name); path = $r.Folder }
}

if ($ListOnly) {
    Write-SbxResult -OutDir $OutDir -Ok $true -Summary ('Listed ' + $runs.Count + ' recent run(s).') -Items $listItems
    exit 0
}

$items = @()
$n = 0
$pickText = ''
if ($null -ne $Pick) { $pickText = $Pick.Trim() }
if (-not [int]::TryParse($pickText, [ref]$n) -or $n -lt 1 -or $n -gt $runs.Count) {
    if ($pickText) {
        $note = 'Run number "' + $pickText + '" is not between 1 and ' + $runs.Count + '; showing the newest run.'
        Write-Host ('NOTE: ' + $note)
        $items += @{ label = 'Note'; value = $note; tone = 'WarningFg' }
    }
    $n = 1
}
$chosen = $runs[$n - 1]

Write-Host ''
Write-Host ('Run ' + $chosen.Number + ': ' + $chosen.Name)
Write-Host ('  Mode:   ' + $chosen.Mode)
if ($chosen.LastStep) { Write-Host ('  Last step: ' + $chosen.LastStep) }
Write-Host ('  Status: ' + $chosen.Status)
if ($chosen.Summary) { Write-Host ('  Result: ' + (Get-ShortText $chosen.Summary 300)) }
Write-Host ('REPORT: ' + $chosen.Target)

$what = 'report'
if (-not $chosen.HasReport) { if ($chosen.Target -eq $chosen.Folder) { $what = 'run folder (no report or result was written)' } else { $what = 'result.json (this run wrote no report)' } }
$items = @(@{ label = 'Chosen report'; value = ('Run ' + $chosen.Number + ', ' + $what + ': ' + $chosen.Target); path = $chosen.Target }) + $items
$items += @{ label = 'Chosen run'; value = ($chosen.When + ' | ' + $chosen.Mode + ' | ' + $chosen.Status) }
if ($chosen.Summary) { $items += @{ label = 'Its result'; value = (Get-ShortText $chosen.Summary 300) } }
$items += $listItems

$summaryText = 'Run ' + $chosen.Number + ' of ' + $runs.Count + ': ' + $chosen.Target
Write-SbxResult -OutDir $OutDir -Ok $true -Summary $summaryText -Items $items
Write-Host ('SUMMARY: ' + $summaryText)
exit 0
