# SPDX-License-Identifier: MIT
# Invoke-RecoveryAnalysis.ps1 - bench PC: analyze evidence from a locked PC and
# build a recovery kit (ordered signed updates + start/target bytes + apply.cmd).
# Read-only for this PC. Writes solve.json, report.html and the kit folder.
# Exit codes: 0 kit built; 1 bad input or failed to run; 2 a lead was found but no
# kit was built (inferred historical update, more than one match, or the kit step
# failed); 3 the analysis could not start or the evidence is inconsistent;
# 4 no match / search incomplete.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$Evidence = '',
    [string]$Snapshot = '',
    [string]$ExpectedDbx = '',
    [string]$ObservedDbx = '',
    [string]$DbHashes = '',
    [string]$MaxStates = '50000',
    [string]$Hypotheses = '',
    [string]$Archive = ''
)
. (Join-Path $PSScriptRoot 'Sbx.Common.ps1')
$ErrorActionPreference = 'Stop'

$toolRoot = Get-SbxToolRoot
if (-not $Archive -or -not $Archive.Trim()) { $Archive = Join-Path $toolRoot 'archive' }
$Archive = ConvertTo-SbxPath $Archive
$ev = ConvertTo-SbxPath $Evidence
$snap = ConvertTo-SbxPath $Snapshot

function Stop-WithInputError {
    param([string]$Message)
    Write-Host ('ERROR: ' + $Message)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $Message
    Write-Host ('RESULT: input error - ' + $Message)
    exit 1
}

# Anything unexpected (disk full, sbx.exe missing, ...) still leaves a result.json.
trap { Stop-WithInputError $_.Exception.Message }

$maxStatesText = $MaxStates.Trim()
if (-not $maxStatesText) { $maxStatesText = '50000' }
if ($maxStatesText -notmatch '^[0-9]+$') {
    Stop-WithInputError ('The search limit must be a whole number such as 50000, not "' + $maxStatesText + '".')
}
if (-not $ev) {
    Stop-WithInputError 'No evidence folder was given. Copy the evidence-... folder from the recovery USB to this PC and enter its full path.'
}
if (-not (Test-Path -LiteralPath $ev -PathType Container)) {
    Stop-WithInputError ('The evidence folder does not exist: ' + $ev)
}
if (-not (Test-Path -LiteralPath (Join-Path $ev 'collect.json') -PathType Leaf)) {
    Stop-WithInputError ('That folder has no collect.json, so it is not an evidence folder made by the recovery USB: ' + $ev)
}
# Describe the locked PC from the evidence's own SMBIOS fields; the WinRE host
# name is usually a throwaway like MININT-XXXX.
$lockedPcText = ''
try {
    $evInfo = Read-SbxJsonFile (Join-Path $ev 'collect.json')
    $sys = Get-SbxProp $evInfo 'system' $null
    if ($null -ne $sys) {
        $prod = [string](Get-SbxProp $sys 'product' '')
        $ser = [string](Get-SbxProp $sys 'serial' '')
        $maker = [string](Get-SbxProp $sys 'manufacturer' '')
        $pcParts = @()
        if ($prod -and $maker -and -not $prod.StartsWith($maker)) { $pcParts += ($maker + ' ' + $prod) }
        elseif ($prod) { $pcParts += $prod }
        elseif ($maker) { $pcParts += $maker }
        if ($ser) { $pcParts += ('serial ' + $ser) }
        $lockedPcText = ($pcParts -join ', ')
    }
} catch { $lockedPcText = '' }
if ($snap -and -not (Test-Path -LiteralPath $snap -PathType Container)) {
    Stop-WithInputError ('The snapshot folder does not exist: ' + $snap)
}
$dbxArchive = Join-Path $Archive 'dbx'
if (-not (Test-Path -LiteralPath $dbxArchive -PathType Container) -or @(Get-ChildItem -LiteralPath $dbxArchive -File -Filter '*.bin' -ErrorAction SilentlyContinue).Count -eq 0) {
    Stop-WithInputError ('The update archive is empty (' + $Archive + '). Run the "Build update archive" mode once on this PC first.')
}

$caseDir = Join-Path $OutDir 'case'
if (Test-Path -LiteralPath $caseDir) { Remove-Item -LiteralPath $caseDir -Recurse -Force }
$null = New-Item -ItemType Directory -Path $caseDir -Force

$solveArgs = @('solve', '--evidence', $ev, '--archive', $Archive, '--out', $caseDir)
if ($snap) { $solveArgs += @('--reference', $snap) }
if ($ExpectedDbx.Trim()) { $solveArgs += @('--expected-dbx', $ExpectedDbx.Trim()) }
if ($ObservedDbx.Trim()) { $solveArgs += @('--observed-dbx', $ObservedDbx.Trim()) }
# A single hash may be pasted with spaces inside it; it is the expected db hash.
$dbSquashed = $DbHashes -replace '\s', ''
if ($dbSquashed -match '^([0-9A-Fa-f]{4}\.\.\.[0-9A-Fa-f]{4}|[0-9A-Fa-f]{64})$') {
    $dbTokens = @($dbSquashed)
} else {
    $dbTokens = @($DbHashes.Trim() -split '[\s,]+' | Where-Object { $_ })
}
if ($dbTokens.Count -ge 1) { $solveArgs += @('--expected-db', [string]$dbTokens[0]) }
if ($dbTokens.Count -ge 2) { $solveArgs += @('--observed-db', [string]$dbTokens[1]) }
$solveArgs += @('--max-states', $maxStatesText)
if ($Hypotheses.Trim()) {
    foreach ($h in ($Hypotheses -split '[;,]')) {
        if ($h.Trim()) { $solveArgs += @('--hypothesis', $h.Trim()) }
    }
}

Write-Host 'Analyzing the evidence against the update archive...'
$solveRun = Invoke-Sbx -Arguments $solveArgs -LogPath (Join-Path $OutDir 'solve.log')
$solveFile = Join-Path $caseDir 'solve.json'
$res = Read-SbxJsonFile $solveFile

$status = ''
$message = ''
if ($null -ne $res) {
    $status = [string]$res.status
    $message = [string]$res.message
} else {
    $errLine = ''
    foreach ($l in @($solveRun.Lines)) { if (([string]$l).StartsWith('ERROR:')) { $errLine = ([string]$l).Substring(6).Trim() } }
    if (-not $errLine) { $errLine = 'The analysis did not produce a result (sbx exit code ' + $solveRun.ExitCode + ').' }
    $message = $errLine
}

# --- report.html ------------------------------------------------------------------------
function New-AnalysisReport {
    param($Res, [string]$Status, [string]$Message, [string]$EvidenceDir, [string]$SnapshotDir, [string]$KitFolder, [int]$Rc)
    $e = { param($t) Write-SbxHtmlEncoded ([string]$t) }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html>')
    [void]$sb.AppendLine('<html lang="en"><head><meta charset="utf-8"><title>BitLocker Boot Recovery - analysis report</title>')
    [void]$sb.AppendLine('<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b1f24;line-height:1.45}h1{font-size:22px}h2{font-size:16px;margin-top:22px;border-bottom:1px solid #d0d7de;padding-bottom:3px}table{border-collapse:collapse;margin:8px 0}td,th{border:1px solid #d0d7de;padding:4px 8px;text-align:left;font-size:13px}th{background:#f6f8fa}code{background:#f6f8fa;padding:1px 4px;border-radius:3px}.bad{color:#b42318}.ok{color:#1a7f37}.muted{color:#57606a}</style></head><body>')
    [void]$sb.AppendLine('<h1>BitLocker Boot Recovery - analysis report</h1>')
    [void]$sb.AppendLine('<p class="muted">Generated ' + (& $e ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))) + ' by BitLocker Boot Recovery ' + (& $e (Get-SbxVersionText)) + '</p>')
    $cls = 'bad'
    if ($Status -eq 'exact' -or $Status -eq 'partial') { $cls = 'ok' }
    [void]$sb.AppendLine('<h2>Result</h2><p><b class="' + $cls + '">' + (& $e $Status) + '</b> &mdash; ' + (& $e $Message) + '</p>')
    [void]$sb.AppendLine('<table><tr><th>Evidence folder</th><td>' + (& $e $EvidenceDir) + '</td></tr>')
    if ($SnapshotDir) { [void]$sb.AppendLine('<tr><th>Prevention snapshot</th><td>' + (& $e $SnapshotDir) + '</td></tr>') }
    if ($KitFolder) { [void]$sb.AppendLine('<tr><th>Recovery kit</th><td>' + (& $e $KitFolder) + '</td></tr>') }
    if ($null -ne $Res) {
        $arch = [string](Get-SbxProp $Res 'architecture' '')
        $pcShow = $lockedPcText
        if (-not $pcShow) { $pcShow = [string](Get-SbxProp $Res 'host' '') }
        $pcLine = $pcShow
        if ($arch) { $pcLine = ($pcLine + ' (' + $arch + ')').Trim() }
        if ($pcLine) { [void]$sb.AppendLine('<tr><th>Locked PC</th><td>' + (& $e $pcLine) + '</td></tr>') }
        [void]$sb.AppendLine('<tr><th>States explored</th><td>' + (& $e ([string]$Res.exploredStates)) + ' of ' + (& $e ([string]$Res.stateLimit)) + '</td></tr>')
    }
    [void]$sb.AppendLine('</table>')
    if ($null -ne $Res) {
        [void]$sb.AppendLine('<h2>Target evidence used</h2><table><tr><th>Kind</th><th>Variable</th><th>Detail</th><th>Value</th></tr>')
        foreach ($t in @($Res.targets)) {
            if ($null -eq $t) { continue }
            $vv = ''
            if ($t.PSObject.Properties.Name -contains 'value') { $vv = [string]$t.value }
            [void]$sb.AppendLine('<tr><td>' + (& $e $t.kind) + '</td><td>' + (& $e (Get-SbxProp $t 'variable' '')) + '</td><td>' + (& $e $t.detail) + '</td><td><code>' + (& $e $vv) + '</code></td></tr>')
        }
        [void]$sb.AppendLine('</table>')
        [void]$sb.AppendLine('<h2>Matches</h2>')
        $mi = 0
        foreach ($m in @($Res.matches)) {
            if ($null -eq $m) { continue }
            $mi++
            [void]$sb.AppendLine('<h3>Match ' + $mi + '</h3>')
            $evText = ''
            if ($m.PSObject.Properties.Name -contains 'evidence') { $evText = (@($m.evidence) -join ', ') }
            [void]$sb.AppendLine('<p>Evidence: <b>' + (& $e $evText) + '</b>')
            if ($m.PSObject.Properties.Name -contains 'appendMode' -and $m.appendMode) { [void]$sb.AppendLine('<br>Firmware append layout: <code>' + (& $e ([string]$m.appendMode)) + '</code>') }
            if ($m.PSObject.Properties.Name -contains 'computedPcr7' -and $m.computedPcr7) { [void]$sb.AppendLine('<br>Predicted PCR 7: <code>' + (& $e $m.computedPcr7) + '</code>') }
            if ($m.PSObject.Properties.Name -contains 'authorities' -and @($m.authorities).Count -gt 0) { [void]$sb.AppendLine('<br>Boot authority db entries: <code>' + (& $e ((@($m.authorities) -join ', '))) + '</code>') }
            [void]$sb.AppendLine('</p>')
            if ($m.PSObject.Properties.Name -contains 'note' -and $m.note) { [void]$sb.AppendLine('<p>' + (& $e $m.note) + '</p>') }
            if ($m.PSObject.Properties.Name -contains 'variables' -and $null -ne $m.variables) {
                foreach ($prop in @($m.variables.PSObject.Properties)) {
                    $sol = $prop.Value
                    [void]$sb.AppendLine('<h4>' + (& $e $prop.Name) + ': ' + (& $e ([string]$sol.startSize)) + ' bytes &rarr; ' + (& $e ([string]$sol.endSize)) + ' bytes, sha256 <code>' + (& $e ([string]$sol.endSha256)) + '</code></h4>')
                    if (@($sol.steps).Count -eq 0) {
                        [void]$sb.AppendLine('<p class="muted">Already at the target state; no update needed.</p>')
                    } else {
                        [void]$sb.AppendLine('<table><tr><th>#</th><th>Update file</th><th>Size after</th><th>New entries</th><th>Date</th></tr>')
                        $n = 0
                        foreach ($st in @($sol.steps)) {
                            $n++
                            $hyp = ''
                            if ($st.PSObject.Properties.Name -contains 'hypothesis' -and $st.hypothesis) { $hyp = '<br><span class="bad">INFERRED, not signed: ' + (& $e $st.hypothesisOf) + '</span>' }
                            [void]$sb.AppendLine('<tr><td>' + $n + '</td><td><code>' + (& $e $st.file) + '</code>' + $hyp + '</td><td>' + (& $e ([string]$st.sizeAfter)) + '</td><td>' + (& $e ([string]$st.addedEntries)) + '</td><td>' + (& $e ([string](Get-SbxProp $st 'stamp' ''))) + '</td></tr>')
                        }
                        [void]$sb.AppendLine('</table>')
                    }
                }
            }
        }
        if ($Res.PSObject.Properties.Name -contains 'warnings' -and @($Res.warnings).Count -gt 0) {
            [void]$sb.AppendLine('<h2>Warnings</h2><ul>')
            foreach ($w in @($Res.warnings)) { [void]$sb.AppendLine('<li>' + (& $e $w) + '</li>') }
            [void]$sb.AppendLine('</ul>')
        }
    } else {
        [void]$sb.AppendLine('<h2>Analysis output</h2><p>' + (& $e $Message) + '</p>')
    }
    [void]$sb.AppendLine('<h2>What next</h2><ul>')
    [void]$sb.AppendLine('<li>If a kit was built: copy it to the recovery USB (Copy a kit to USB mode), boot the locked PC into WinRE Command Prompt, run <code>apply.cmd</code> from the kit folder, reboot, then run <code>verify.cmd</code>.</li>')
    [void]$sb.AppendLine('<li>Never clear the TPM and never use a firmware option that resets security settings.</li>')
    [void]$sb.AppendLine('<li>The 48-digit BitLocker recovery key still works at any time.</li>')
    [void]$sb.AppendLine('</ul></body></html>')
    return $sb.ToString()
}

# The historical (inferred) update files a hypothesis match needs, as solve.json names them.
function Get-NeededHistoricalFiles {
    param($Res)
    $seen = New-Object System.Collections.ArrayList
    foreach ($m in @(Get-SbxProp $Res 'matches' @())) {
        if ($null -eq $m) { continue }
        $vars = Get-SbxProp $m 'variables' $null
        if ($null -eq $vars) { continue }
        foreach ($prop in @($vars.PSObject.Properties)) {
            $sol = $prop.Value
            $names = @(Get-SbxProp $sol 'hypotheses' @() | Where-Object { $_ })
            if ($names.Count -eq 0) {
                $names = @(@(Get-SbxProp $sol 'steps' @()) | Where-Object { $null -ne $_ -and [bool](Get-SbxProp $_ 'hypothesis' $false) } | ForEach-Object { [string](Get-SbxProp $_ 'hypothesisOf' '') } | Where-Object { $_ })
            }
            foreach ($n in $names) { if (-not $seen.Contains([string]$n)) { [void]$seen.Add([string]$n) } }
        }
    }
    return @($seen.ToArray())
}

$reportPath = Join-Path $OutDir 'report.html'
$kitDir = ''
$kitOk = $false
$kitNote = ''
$exitCode = 1

# The status in solve.json decides; the sbx exit code only matters without one
# (sbx uses the same code for ambiguous and no_match, and for incomplete and error).
if ($solveRun.ExitCode -eq 0 -and ($status -eq 'exact' -or $status -eq 'partial')) {
    $kitDir = Join-Path $OutDir 'kit'
    if (Test-Path -LiteralPath $kitDir) { Remove-Item -LiteralPath $kitDir -Recurse -Force }
    Write-Host 'Building the recovery kit...'
    $kitRun = Invoke-Sbx -Arguments @('kit', '--solve', $solveFile, '--evidence', $ev, '--archive', $Archive, '--out', $kitDir) -LogPath (Join-Path $OutDir 'kit.log')
    if ($kitRun.ExitCode -eq 0) {
        $kitOk = $true
        $exitCode = 0
        if ($status -eq 'partial') {
            $kitNote = 'Recovery kit built from a 32-bit screen-fragment match (a lead, not proof). apply.cmd will ask you to type PARTIAL before it writes anything.'
        } else {
            $kitNote = 'Recovery kit built.'
        }
    } else {
        $exitCode = 2
        foreach ($l in @($kitRun.Lines)) { if (([string]$l).StartsWith('ERROR:')) { $kitNote = ([string]$l).Substring(6).Trim() } }
        if (-not $kitNote) { $kitNote = 'The kit could not be built (sbx exit code ' + $kitRun.ExitCode + ').' }
        $kitNote = 'A match was found but the kit could not be built: ' + $kitNote.TrimEnd('.') + '. Read kit.log in the run folder, fix the cause and run Analyze again.'
        $kitDir = ''
    }
} elseif ($status -eq 'hypothesis' -or $status -eq 'ambiguous') {
    $exitCode = 2
    if ($status -eq 'hypothesis') {
        $needed = @(Get-NeededHistoricalFiles $res)
        $what = 'an older, shorter version of a signed update that is not in the archive'
        if ($needed.Count -gt 0) { $what += ' (' + ($needed -join '; ') + ')' }
        $kitNote = 'The match needs ' + $what + ', so no kit was written. Get the original signed file, add it with bin\sbx.exe archive refresh --out archive --from-dir <folder> and run Analyze again.'
    } else {
        $kitNote = 'More than one update sequence matches the evidence, so no kit was written. Run Analyze again with a prevention snapshot of this PC, or with evidence that has a readable TPM protector, to tell them apart.'
    }
} elseif ($status -eq 'no_match' -or $status -eq 'incomplete') {
    $exitCode = 4
    if ($status -eq 'incomplete') {
        $limitText = [string](Get-SbxProp $res 'stateLimit' $maxStatesText)
        $kitNote = 'The search stopped at its limit of ' + $limitText + ' states before it found a match. Run "Analyze with advanced options" (in More) with a higher search limit.'
    } else {
        $kitNote = 'No sequence of archived updates rebuilds the state the TPM expects, so the archive is probably missing an update this PC received. Copy the signed update files from PCs at other patch levels (C:\Windows\System32\SecureBootUpdates) into one folder, add them with bin\sbx.exe archive refresh --out archive --from-dir <folder> and run Analyze again.'
    }
} elseif ($status -eq 'error' -or $solveRun.ExitCode -eq 3) {
    $exitCode = 3
    $kitNote = $message
    if ($kitNote -and -not $kitNote.TrimEnd().EndsWith('.')) { $kitNote = $kitNote.TrimEnd() + '.' }
    $kitNote = ($kitNote + ' Check that the evidence folder was copied whole, then read solve.log in the run folder.').Trim()
} else {
    $exitCode = 1
    $kitNote = $message
}

$report = New-AnalysisReport -Res $res -Status $(if ($status) { $status } else { 'error' }) -Message $(if ($message) { $message } else { $kitNote }) -EvidenceDir $ev -SnapshotDir $snap -KitFolder $kitDir -Rc $solveRun.ExitCode
[IO.File]::WriteAllText($reportPath, $report, (New-Object System.Text.UTF8Encoding($false)))

$items = @()
$items += @{ label = 'Result'; value = ($(if ($status) { $status } else { 'error' }) + ': ' + $(if ($message) { $message } else { $kitNote })); tone = $(if ($kitOk) { 'SuccessFg' } else { 'WarningFg' }) }
$items += @{ label = 'Report'; value = $reportPath; path = $reportPath }
if ($kitOk) {
    $items += @{ label = 'Recovery kit'; value = $kitDir; path = $kitDir }
}
if (-not $kitOk -and $kitNote) {
    $items += @{ label = 'What this means'; value = $kitNote; tone = 'WarningFg' }
}
if ($kitOk -and $status -eq 'partial' -and $kitNote) {
    $items += @{ label = 'What this means'; value = $kitNote; tone = 'WarningFg' }
}
foreach ($w in @(Get-SbxProp $res 'warnings' @())) {
    if ($w) { $items += @{ label = 'Warning'; value = [string]$w; tone = 'Muted' } }
}

$summary = $(if ($kitOk) { 'Recovery kit built in ' + $kitDir } else { $kitNote })
Write-SbxResult -OutDir $OutDir -Ok $kitOk -Summary $summary -Items $items
Write-Host ('REPORT: ' + $reportPath)
Write-Host ('RESULT: ' + $(if ($status) { $status } else { 'error' }) + ' - ' + $(if ($kitOk) { 'recovery kit built' } else { $kitNote }))
if ($kitOk) { Write-Host ('KIT: ' + $kitDir) }
exit $exitCode
