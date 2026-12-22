# SPDX-License-Identifier: MIT
<#
  Test-Scripts.ps1 - runs the REAL step scripts against the REAL sbx.exe, no stubs. Needs no
  admin rights and touches nothing outside a temp folder:

      powershell -NoProfile -ExecutionPolicy Bypass -File tests\scripts\Test-Scripts.ps1

  It makes a synthetic fixture with the hidden command "sbx testdata --out DIR" (evidence
  folders and an update archive built from made-up bytes; no Microsoft file), copies
  scripts\, VERSION and sbx.exe into a temp tool folder whose archive\ is the fixture's
  archive, then checks:
    A  Test-ToolReadiness         exit 0, preflight.json says ok
    B  Get-EvidenceSummary        needs-hashes.flag without bitlocker.json, has-sealed.flag with it
    C  Invoke-RecoveryAnalysis    fragment -> partial kit; sealed -> exact kit; kit-check passes;
                                  wrong hash -> exit 4 + result.json; malformed hash -> exit 3
    D  awkward paths              spaces, parentheses, a non-ASCII letter, trailing backslashes
  The version check in Test-ToolReadiness runs as it is (sbx.exe is copied, never changed).

  -Exe tests another build instead of bin\sbx.exe (it must have the testdata command).
  Exit 0 = all checks passed. Windows PowerShell 5.1, pure ASCII, no BOM.
#>
param(
    [string]$ToolRoot = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)),
    [string]$Exe = '',
    [switch]$KeepWork
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Failures = New-Object System.Collections.ArrayList
$script:Passes = 0
function Check {
    param([bool]$Condition, [string]$Message)
    if ($Condition) { $script:Passes++; Write-Host ('  [pass] ' + $Message) -ForegroundColor Green }
    else { [void]$script:Failures.Add($Message); Write-Host ('  [FAIL] ' + $Message) -ForegroundColor Red }
}
$psExe = Join-Path $PSHOME 'powershell.exe'
if (-not $Exe) { $Exe = Join-Path $ToolRoot 'bin\sbx.exe' }
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$work = Join-Path $env:TEMP ('sbx-script-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work -Force

# One argument quoted the way CommandLineToArgvW reads it back (the same rule the window
# uses): backslashes before a quote, and at the end, are doubled.
function ConvertTo-TestArg {
    param([string]$Text)
    if ($Text -ne '' -and $Text -notmatch '[\s"]') { return $Text }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $slashes = 0
    foreach ($c in $Text.ToCharArray()) {
        if ($c -eq '\') { $slashes++; continue }
        if ($c -eq '"') {
            [void]$sb.Append([char]92, 2 * $slashes + 1)
            [void]$sb.Append('"')
        } else {
            if ($slashes -gt 0) { [void]$sb.Append([char]92, $slashes) }
            [void]$sb.Append($c)
        }
        $slashes = 0
    }
    if ($slashes -gt 0) { [void]$sb.Append([char]92, 2 * $slashes) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

# Runs a program as a child process with exact arguments; returns its exit code and output.
# The output is also saved to <work>\logs so a failure can be read afterwards.
$script:RunNo = 0
function Invoke-Child {
    param([string]$FilePath, [string[]]$Arguments, [int]$TimeoutSeconds = 120)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (@($Arguments | ForEach-Object { ConvertTo-TestArg ([string]$_) }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        $p.StandardInput.Close()
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
            try { $p.Kill() } catch { }
            $code = -1
        } else {
            $p.WaitForExit()
            $code = $p.ExitCode
        }
        $text = $outTask.Result + $errTask.Result
    } finally {
        $p.Dispose()
    }
    $script:RunNo++
    $logDir = Join-Path $work 'logs'
    if (-not (Test-Path -LiteralPath $logDir)) { $null = New-Item -ItemType Directory -Path $logDir -Force }
    $log = Join-Path $logDir (('{0:D2}-' -f $script:RunNo) + [IO.Path]::GetFileNameWithoutExtension($FilePath) + '.log')
    [IO.File]::WriteAllText($log, ('# ' + $psi.FileName + ' ' + $psi.Arguments + "`r`n# exit " + $code + "`r`n" + $text), (New-Object System.Text.UTF8Encoding($false)))
    return [pscustomobject]@{ ExitCode = $code; Text = $text; Log = $log }
}

function Invoke-StepScript {
    param([string]$Name, [string[]]$Arguments)
    $path = Join-Path $toolDir ('scripts\' + $Name + '.ps1')
    return (Invoke-Child -FilePath $psExe -Arguments (@('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $path) + $Arguments))
}

function Read-TestJson {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { return ([IO.File]::ReadAllText($Path) | ConvertFrom-Json) } catch { return $null }
}

function Get-TestProp {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object.PSObject.Properties.Name -contains $Name) { return $Object.$Name }
    return $null
}

function New-RunDir {
    param([string]$Name, [string]$Parent = $work)
    $d = Join-Path $Parent $Name
    $null = New-Item -ItemType Directory -Path $d -Force
    return $d
}

$started = Get-Date
try {
    # ---- setup -------------------------------------------------------------------------------------
    Write-Host 'Setup'
    $fixture = Join-Path $work 'fixture'
    $gen = Invoke-Child -FilePath $Exe -Arguments @('testdata', '--out', $fixture)
    Check ($gen.ExitCode -eq 0) ('sbx testdata writes the fixture (exit ' + $gen.ExitCode + '; a build without the testdata command needs a rebuild of bin\sbx.exe)')
    $fx = Read-TestJson (Join-Path $fixture 'fixture.json')
    Check ($null -ne $fx) 'fixture.json is readable'
    if ($gen.ExitCode -ne 0 -or $null -eq $fx) { throw ('no fixture; see ' + $gen.Log) }
    $evidence = Join-Path $fixture ([string]$fx.evidence)
    $sealedEvidence = Join-Path $fixture ([string]$fx.sealedEvidence)
    $fragment = [string]$fx.dbxFragment
    Check ($fragment -match '^[0-9a-f]{4}\.\.\.[0-9a-f]{4}$') ('the fixture names a screen fragment (' + $fragment + ')')

    # A tool folder made of the real scripts, the real VERSION and the engine under test.
    $toolDir = Join-Path $work 'tool'
    $null = New-Item -ItemType Directory -Path (Join-Path $toolDir 'bin') -Force
    Copy-Item -LiteralPath (Join-Path $ToolRoot 'scripts') -Destination (Join-Path $toolDir 'scripts') -Recurse
    Copy-Item -LiteralPath (Join-Path $ToolRoot 'VERSION') -Destination (Join-Path $toolDir 'VERSION')
    Copy-Item -LiteralPath $Exe -Destination (Join-Path $toolDir 'bin\sbx.exe')
    Copy-Item -LiteralPath (Join-Path $fixture ([string]$fx.archive)) -Destination (Join-Path $toolDir 'archive') -Recurse
    $archive = Join-Path $toolDir 'archive'

    # ---- A: readiness ------------------------------------------------------------------------------
    Write-Host 'A. Test-ToolReadiness'
    $run = New-RunDir 'run-ready'
    $r = Invoke-StepScript 'Test-ToolReadiness' @('-OutDir', $run, '-NeedArchive')
    Check ($r.ExitCode -eq 0) ('readiness with -NeedArchive exits 0 (exit ' + $r.ExitCode + ', ' + $r.Log + ')')
    $pre = Read-TestJson (Join-Path $run 'preflight.json')
    Check ($null -ne $pre -and [bool](Get-TestProp $pre 'ok') -and [int](Get-TestProp $pre 'archiveDbx') -eq 2) 'preflight.json says ok with 2 dbx updates'
    $res = Read-TestJson (Join-Path $run 'result.json')
    Check ($null -ne $res -and [bool](Get-TestProp $res 'ok')) 'readiness writes result.json with ok = true'

    # ---- B: evidence summary -----------------------------------------------------------------------
    Write-Host 'B. Get-EvidenceSummary'
    $run = New-RunDir 'run-summary'
    $r = Invoke-StepScript 'Get-EvidenceSummary' @('-OutDir', $run, '-Evidence', $evidence)
    Check ($r.ExitCode -eq 0) ('summary of the plain evidence exits 0 (exit ' + $r.ExitCode + ')')
    Check ((Test-Path -LiteralPath (Join-Path $run 'needs-hashes.flag')) -and -not (Test-Path -LiteralPath (Join-Path $run 'has-sealed.flag'))) 'no bitlocker.json: only needs-hashes.flag is written'
    $run = New-RunDir 'run-summary-sealed'
    $r = Invoke-StepScript 'Get-EvidenceSummary' @('-OutDir', $run, '-Evidence', $sealedEvidence)
    Check ($r.ExitCode -eq 0) ('summary of the sealed evidence exits 0 (exit ' + $r.ExitCode + ')')
    Check ((Test-Path -LiteralPath (Join-Path $run 'has-sealed.flag')) -and -not (Test-Path -LiteralPath (Join-Path $run 'needs-hashes.flag'))) 'a sealed PCR 7+11 policy: only has-sealed.flag is written'
    $run = New-RunDir 'run-summary-missing'
    $r = Invoke-StepScript 'Get-EvidenceSummary' @('-OutDir', $run, '-Evidence', (Join-Path $work 'no such folder'))
    Check ($r.ExitCode -eq 2) ('a folder that does not exist exits 2 (exit ' + $r.ExitCode + ')')

    # ---- C: analysis -------------------------------------------------------------------------------
    Write-Host 'C. Invoke-RecoveryAnalysis'
    $run = New-RunDir 'run-partial'
    $r = Invoke-StepScript 'Invoke-RecoveryAnalysis' @('-OutDir', $run, '-Evidence', $evidence, '-Archive', $archive, '-ExpectedDbx', $fragment)
    Check ($r.ExitCode -eq 0) ('fragment analysis exits 0 (exit ' + $r.ExitCode + ', ' + $r.Log + ')')
    $solve = Read-TestJson (Join-Path $run 'case\solve.json')
    Check ($null -ne $solve -and [string]$solve.status -eq 'partial') 'fragment analysis: solve.json status is partial'
    Check (Test-Path -LiteralPath (Join-Path $run 'kit\plan.json') -PathType Leaf) 'fragment analysis: the kit folder has plan.json'
    Check (Test-Path -LiteralPath (Join-Path $run 'report.html') -PathType Leaf) 'fragment analysis: report.html is written'
    $res = Read-TestJson (Join-Path $run 'result.json')
    Check ($null -ne $res -and [bool](Get-TestProp $res 'ok')) 'fragment analysis: result.json says ok'
    $kc = Invoke-Child -FilePath (Join-Path $toolDir 'bin\sbx.exe') -Arguments @('kit-check', '--kit', (Join-Path $run 'kit'))
    Check ($kc.ExitCode -eq 0) ('sbx kit-check passes the partial kit (exit ' + $kc.ExitCode + ')')
    Check ($kc.Text -match 'not checkable') 'kit-check names the placeholder signatures as not checkable'

    $run = New-RunDir 'run-exact'
    $r = Invoke-StepScript 'Invoke-RecoveryAnalysis' @('-OutDir', $run, '-Evidence', $sealedEvidence, '-Archive', $archive)
    Check ($r.ExitCode -eq 0) ('sealed analysis exits 0 (exit ' + $r.ExitCode + ')')
    $solve = Read-TestJson (Join-Path $run 'case\solve.json')
    Check ($null -ne $solve -and [string]$solve.status -eq 'exact') 'sealed analysis: solve.json status is exact'
    $kc = Invoke-Child -FilePath (Join-Path $toolDir 'bin\sbx.exe') -Arguments @('kit-check', '--kit', (Join-Path $run 'kit'))
    Check ($kc.ExitCode -eq 0) ('sbx kit-check passes the exact kit (exit ' + $kc.ExitCode + ')')

    $run = New-RunDir 'run-default-archive'
    $r = Invoke-StepScript 'Invoke-RecoveryAnalysis' @('-OutDir', $run, '-Evidence', $evidence, '-ExpectedDbx', $fragment)
    Check ($r.ExitCode -eq 0) ('without -Archive the tool folder archive is used (exit ' + $r.ExitCode + ')')

    $run = New-RunDir 'run-wrong'
    $r = Invoke-StepScript 'Invoke-RecoveryAnalysis' @('-OutDir', $run, '-Evidence', $evidence, '-Archive', $archive, '-ExpectedDbx', 'dead...beef')
    Check ($r.ExitCode -eq 4) ('a hash no update sequence reaches exits 4 (exit ' + $r.ExitCode + ')')
    $solve = Read-TestJson (Join-Path $run 'case\solve.json')
    Check ($null -ne $solve -and [string]$solve.status -eq 'no_match') 'wrong hash: solve.json status is no_match'
    $res = Read-TestJson (Join-Path $run 'result.json')
    Check ($null -ne $res -and -not [bool](Get-TestProp $res 'ok')) 'wrong hash: result.json exists with ok = false'
    Check (-not (Test-Path -LiteralPath (Join-Path $run 'kit'))) 'wrong hash: no kit folder'

    $run = New-RunDir 'run-malformed'
    $r = Invoke-StepScript 'Invoke-RecoveryAnalysis' @('-OutDir', $run, '-Evidence', $evidence, '-Archive', $archive, '-ExpectedDbx', 'xyz...12')
    Check ($r.ExitCode -eq 3) ('a malformed hash exits 3 (exit ' + $r.ExitCode + ')')
    Check (Test-Path -LiteralPath (Join-Path $run 'result.json') -PathType Leaf) 'malformed hash: result.json is written'

    $run = New-RunDir 'run-noevidence'
    $r = Invoke-StepScript 'Invoke-RecoveryAnalysis' @('-OutDir', $run, '-Evidence', (Join-Path $work 'no such folder'), '-Archive', $archive)
    Check ($r.ExitCode -eq 1) ('a missing evidence folder exits 1 (exit ' + $r.ExitCode + ')')

    # ---- D: awkward paths --------------------------------------------------------------------------
    Write-Host 'D. Paths with spaces, parentheses, non-ASCII letters and trailing backslashes'
    $odd = New-RunDir ('Test dir (x) ' + [char]0x00FC)
    $oddFixture = Join-Path $odd ('fixture ' + [char]0x00E9)
    Copy-Item -LiteralPath $fixture -Destination $oddFixture -Recurse
    $oddEvidence = Join-Path $oddFixture ([string]$fx.evidence)
    $oddArchive = Join-Path $oddFixture ([string]$fx.archive)
    $run = New-RunDir 'run (1)' $odd
    $r = Invoke-StepScript 'Get-EvidenceSummary' @('-OutDir', $run, '-Evidence', ($oddEvidence + '\'))
    Check ($r.ExitCode -eq 0 -and (Test-Path -LiteralPath (Join-Path $run 'needs-hashes.flag'))) ('summary with an odd path and a trailing backslash (exit ' + $r.ExitCode + ')')
    $run = New-RunDir 'run (2)' $odd
    $r = Invoke-StepScript 'Invoke-RecoveryAnalysis' @('-OutDir', $run, '-Evidence', ($oddEvidence + '\'), '-Archive', ($oddArchive + '\'), '-ExpectedDbx', $fragment)
    Check ($r.ExitCode -eq 0) ('analysis with odd paths and trailing backslashes exits 0 (exit ' + $r.ExitCode + ', ' + $r.Log + ')')
    $solve = Read-TestJson (Join-Path $run 'case\solve.json')
    Check ($null -ne $solve -and [string]$solve.status -eq 'partial') 'odd paths: solve.json status is partial'
    $kitPlan = Read-TestJson (Join-Path $run 'kit\plan.json')
    Check ($null -ne $kitPlan -and @($kitPlan.variables).Count -eq 1 -and @($kitPlan.variables[0].steps).Count -eq [int]$fx.dbxSteps) 'odd paths: the kit has the two dbx steps'
    $kc = Invoke-Child -FilePath (Join-Path $toolDir 'bin\sbx.exe') -Arguments @('kit-check', '--kit', (Join-Path $run 'kit\'))
    Check ($kc.ExitCode -eq 0) ('kit-check of the odd-path kit with a trailing backslash (exit ' + $kc.ExitCode + ')')
} catch {
    [void]$script:Failures.Add('unexpected error: ' + $_.Exception.Message)
    Write-Host ('  [FAIL] unexpected error: ' + $_.Exception.Message) -ForegroundColor Red
}

$elapsed = [int]((Get-Date) - $started).TotalSeconds
if (-not $KeepWork -and $script:Failures.Count -eq 0) {
    try { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction Stop } catch { }
} else {
    Write-Host ('Work folder kept: ' + $work)
}
Write-Host ''
if ($script:Failures.Count -eq 0) { Write-Host ('ALL PASSED: ' + $script:Passes + ' checks in ' + $elapsed + ' s') -ForegroundColor Green; exit 0 }
Write-Host ($script:Failures.Count.ToString() + ' FAILED of ' + ($script:Passes + $script:Failures.Count)) -ForegroundColor Red
exit 1
