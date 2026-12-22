# SPDX-License-Identifier: MIT
<#
  Test-Gui.ps1 - checks for a script-gui window. Needs no admin and touches nothing outside a temp
  folder. Run it after ANY change to gui\ or to a script that asks a question:

      powershell -NoProfile -ExecutionPolicy Bypass -File tests\gui\Test-Gui.ps1

  Parts:
    A  house rules     every gui file parses, is pure ASCII, has no BOM; the launcher is CRLF
    B  catalog         every script, Ask, hook and prompt the catalog names exists; each prompt's
                       text is printed by the script itself (Write-Host -NoNewline), because
                       Read-Host's own prompt is invisible when stdin is redirected
    C  headless core   a no-newline prompt is seen and answered over stdin; closing a dialog
                       refuses; a typed word is required
    D  window          the XAML loads with every named control; the typed-word gate, the colour
                       tokens, the power warning, the help button, the More section, the pinned
                       Start button and every credit-line choice hold (-SelfTest)
    E  demo run        runs only the bundled demo against the headless core with stub answers
  Parts A-D are generic and stay valid after the catalog points at the real tool. Replace part E
  with runs of the real catalog against STUB copies of the tool's scripts (stubs that record
  "script|arguments" and write the one file the next step needs), never the real scripts.

  Exit 0 = all checks passed. Windows PowerShell 5.1, pure ASCII, no BOM.
#>
param(
    [string]$ToolRoot = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)),
    [switch]$KeepWork
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$gui = Join-Path $ToolRoot 'gui'
$script:Failures = New-Object System.Collections.ArrayList
$script:Passes = 0
function Check {
    param([bool]$Condition, [string]$Message)
    if ($Condition) { $script:Passes++; Write-Host ('  [pass] ' + $Message) -ForegroundColor Green }
    else { [void]$script:Failures.Add($Message); Write-Host ('  [FAIL] ' + $Message) -ForegroundColor Red }
}
$psExe = Join-Path $PSHOME 'powershell.exe'
$work = Join-Path $env:TEMP ('script-gui-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work -Force

# ---- A: house rules --------------------------------------------------------------------------------
Write-Host 'A. House rules'
$files = @(Get-ChildItem -LiteralPath $gui -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.xaml', '.json' })
$files += @(Get-ChildItem -LiteralPath $ToolRoot -File -Filter 'Run-*Gui.bat')
foreach ($f in $files) {
    $bytes = [IO.File]::ReadAllBytes($f.FullName)
    $rel = $f.FullName.Substring($ToolRoot.TrimEnd('\').Length + 1)
    # (A foreach statement, not the pipeline: one pipeline pass per byte took seconds.)
    $ascii = $true
    foreach ($b in $bytes) { if ($b -gt 127) { $ascii = $false; break } }
    Check $ascii ($rel + ' is pure ASCII')
    Check (-not ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)) ($rel + ' has no BOM')
    if ($f.Extension -in '.ps1', '.psm1') {
        $e = $null; $t = $null
        [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$t, [ref]$e) | Out-Null
        Check (@($e).Count -eq 0) ($rel + ' parses')
    }
    if ($f.Extension -eq '.bat') {
        $text = [Text.Encoding]::ASCII.GetString($bytes)
        Check (($text -replace "`r`n", '') -notmatch "`n") ($rel + ' has CRLF line ends only')
    }
}

# ---- B: catalog ------------------------------------------------------------------------------------
Write-Host 'B. Catalog'
Import-Module (Join-Path $gui 'Gui.Core.psm1') -Force
$toolModule = Join-Path $gui 'Gui.Tool.psm1'
if (Test-Path -LiteralPath $toolModule -PathType Leaf) { Import-Module $toolModule -Force }
$catalog = Get-GuiCatalog
$modes = @(Get-GuiModes $catalog)
Check ($modes.Count -ge 1) 'the catalog has at least one mode'
$toolDef = Get-GuiProp $catalog 'Tool' $null
$credit = [string](Get-GuiProp $toolDef 'Credit' '')
Check (@('both', 'rubinit', 'pupontech', 'none') -contains $credit) ('the catalog states its credit line (Tool.Credit = "' + $credit + '"; chosen by the owner when scaffolding)')
Check (@($modes | Where-Object { -not $_.Group }).Count -ge 1) 'at least one mode is a main choice (not only in the More section)'
$help = [string](Get-GuiProp $toolDef 'HelpFile' '')
if ($help) { Check (Test-Path -LiteralPath (Join-Path $ToolRoot $help) -PathType Leaf) ('the help page Tool.HelpFile names exists - ' + $help) }
$askNames = @()
$asks = Get-GuiProp $catalog 'Asks' $null
if ($asks) { $askNames = @($asks.PSObject.Properties | ForEach-Object { $_.Name }) }
$stepIds = @{}
foreach ($step in @($catalog.Steps)) {
    $stepIds[[string]$step.Id] = $true
    foreach ($call in @($step.Calls)) {
        $s = [string](Get-GuiProp $call 'Script' '')
        Check ($s -and (Test-Path -LiteralPath (Join-Path $ToolRoot $s) -PathType Leaf)) ('step ' + $step.Id + ': script exists - ' + $s)
        $a = [string](Get-GuiProp $call 'Ask' '')
        if ($a) { Check ($askNames -contains $a) ('step ' + $step.Id + ': Ask "' + $a + '" is defined') }
        foreach ($h in 'After', 'Before') {
            $n = [string](Get-GuiProp $call $h '')
            if ($n) { Check ($null -ne (Get-GuiHook ($h + ':' + $n))) ('step ' + $step.Id + ': ' + $h + ' hook "' + $n + '" is registered (gui\Gui.Tool.psm1)') }
        }
    }
}
foreach ($m in $modes) {
    $sess = New-GuiSession -Mode $m.Name -ToolRoot $ToolRoot -RunRootBase $work
    Check ($sess.Plan.Count -ge 1) ('mode ' + $m.Name + ' runs at least one call')
}
foreach ($row in (Get-GuiPromptTable $catalog)) {
    $id = [string]$row.Id
    $buttons = @(ConvertTo-GuiItems $row.Buttons)
    Check ($buttons.Count -ge 1) ('prompt ' + $id + ' has buttons')
    $word = [string](Get-GuiProp $row 'TypeWord' '')
    if ($word) { Check (@($buttons | Where-Object { [bool](Get-GuiProp $_ 'NeedsWord' $false) }).Count -ge 1) ('prompt ' + $id + ': a button needs the typed word') }
    # Closing the dialog must never approve: Refuse may not equal what an approving button sends.
    $approving = @($buttons | Where-Object { [bool](Get-GuiProp $_ 'NeedsWord' $false) } | ForEach-Object { [string](Get-GuiProp $_ 'Send' '') })
    Check ($approving -notcontains [string](Get-GuiProp $row 'Refuse' '')) ('prompt ' + $id + ': closing the dialog does not send the approving answer')
    foreach ($needle in @(ConvertTo-GuiItems $row.Needles)) {
        foreach ($s in @(ConvertTo-GuiItems (Get-GuiProp $row 'Scripts' $null))) {
            $p = Join-Path $ToolRoot ([string]$s)
            $src = $(if (Test-Path -LiteralPath $p -PathType Leaf) { [IO.File]::ReadAllText($p) } else { '' })
            Check ($src.Contains([string]$needle)) ('prompt ' + $id + ': ' + $s + ' still contains its text')
            # The text must be printed by Write-Host (not only handed to Read-Host, which stays silent
            # when stdin is redirected).
            $printed = $false
            foreach ($line in ($src -split "`r?`n")) { if ($line.Contains([string]$needle) -and $line -match 'Write-Host' -and $line -match '-NoNewline') { $printed = $true } }
            Check $printed ('prompt ' + $id + ': ' + $s + ' prints it with Write-Host -NoNewline')
        }
    }
}

# ---- C: headless core ------------------------------------------------------------------------------
Write-Host 'C. Headless core (a prompt without a line end, answered over stdin)'
$probe = Join-Path $work 'probe.ps1'
@'
Write-Host 'working...'
Write-Host 'Really do it? [y/N]' -NoNewline
$a = Read-Host
Write-Host ('GOT=[' + $a + ']')
if ($a -eq 'y') { exit 0 } else { exit 3 }
'@ | Set-Content -LiteralPath $probe -Encoding ASCII
$probeCatalog = [pscustomobject]@{ Prompts = @([pscustomobject]@{ Id = 'P'; Needles = @('Really do it? [y/N]'); TypeWord = 'GO'; Refuse = 'n'
            Buttons = @([pscustomobject]@{ Text = 'Do it'; Send = 'y'; NeedsWord = $true }, [pscustomobject]@{ Text = 'No'; Send = 'n' }) }) }
function Invoke-Probe {
    param($ButtonIndex, [string]$Typed)
    $saved = Set-GuiConsoleEncoding
    $child = $null
    try {
        $child = Start-GuiChild -ScriptPath $probe
        $lines = @(); $seen = $false; $deadline = (Get-Date).AddSeconds(30)
        while ((Get-Date) -lt $deadline) {
            $u = Update-GuiChild -Child $child
            $lines += @($u.Lines)
            if ($u.Exited) { return [pscustomobject]@{ ExitCode = $u.ExitCode; Lines = $lines; Seen = $seen } }
            $pp = Get-GuiPendingPrompt -Child $child -Catalog $probeCatalog -Call @{ Prompts = @('P') }
            if ($pp -and $pp.Kind -eq 'Known') {
                $seen = $true
                Send-GuiAnswer -Child $child -Text (Resolve-GuiPromptSend -Row $pp.Row -ButtonIndex $ButtonIndex -Typed $Typed).Send
            }
            Start-Sleep -Milliseconds 100
        }
        Stop-GuiChild $child
        return [pscustomobject]@{ ExitCode = -1; Lines = $lines; Seen = $seen }
    } finally {
        if ($child) { $child.Process.Dispose() }
        Restore-GuiConsoleEncoding $saved
    }
}
$r = Invoke-Probe -ButtonIndex 0 -Typed 'GO'
Check ($r.Seen) 'the prompt printed without a line end is recognised'
Check ($r.ExitCode -eq 0 -and (@($r.Lines) -contains 'GOT=[y]')) 'approve + the typed word sends y, received clean (no byte order mark)'
$r = Invoke-Probe -ButtonIndex 0 -Typed 'go'
Check ($r.ExitCode -eq 3) 'approve with the wrong word sends the refusing answer'
$r = Invoke-Probe -ButtonIndex $null -Typed 'GO'
Check ($r.ExitCode -eq 3) 'closing the dialog sends the refusing answer'
$r = Invoke-Probe -ButtonIndex 1 -Typed ''
Check ($r.ExitCode -eq 3) 'the refusing button sends the refusing answer'
Check ((ConvertTo-GuiArg 'C:\a b\c (1)\') -eq '"C:\a b\c (1)\\"') 'a path with spaces, parentheses and a trailing backslash is quoted correctly'

$pending = [pscustomobject]@{
    Finished = $false; Tail = 'Really do it? [y/N]'; LastOutputUtc = (Get-Date).ToUniversalTime().AddSeconds(-10)
}
$unlisted = Get-GuiPendingPrompt -Child $pending -Catalog $probeCatalog -Call @{}
Check ($unlisted.Kind -eq 'Unknown' -and $null -eq $unlisted.Row) 'a prompt on the wrong call offers no response'
$pending.Tail = 'Different wording? [Y/n]'
$unknown = Get-GuiPendingPrompt -Child $pending -Catalog $probeCatalog -Call @{ Prompts = @('P') }
Check ($unknown.Kind -eq 'Unknown' -and $null -eq $unknown.Row) 'a reworded prompt offers no response'
$row = $probeCatalog.Prompts[0]
$row.TypeWord = ''
$noWord = Resolve-GuiPromptSend -Row $row -ButtonIndex 0 -Typed ''
Check (-not $noWord.Approved -and $noWord.Send -eq 'n') 'a gated button with no word fails closed'
$badCatalog = Join-Path $work 'bad-catalog.json'
$probeCatalog | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $badCatalog -Encoding ASCII
$validationError = ''
try { $null = Get-GuiCatalog -Path $badCatalog } catch { $validationError = $_.Exception.Message }
Check ($validationError -match 'TypeWord') 'the catalog rejects a gated button with no word'
$typedRow = @{ Refuse = 'n'; Buttons = @(@{ Send = '{Typed}' }) }
$multi = Resolve-GuiPromptSend -Row $typedRow -ButtonIndex 0 -Typed "one`r`ntwo"
Check ($multi.Send -eq 'n') 'a multiline input cannot answer more than one prompt'
$session = New-GuiSession -Mode $modes[0].Name -ToolRoot $ToolRoot
$fakeCall = @{ Script = 'sample.ps1'; ExitCodes = @{ '1' = @{ Status = 'Done'; Counts = $false } } }
$fakeEntry = @{ StepId = 'launch-test'; StepTitle = 'Launch test'; Call = $fakeCall }
$fake = @{ Entry = $fakeEntry; Call = $fakeCall; ScriptPath = (Join-Path $work 'sample.ps1'); Index = 0 }
Complete-GuiLaunchFailure -Session $session -Action $fake -Message 'Could not create process'
Check ($session.Stopped -and $session.Results[0].Status -eq 'Failed' -and $null -eq $session.Results[0].ExitCode) 'a launch failure stops without impersonating a script exit code'

# ---- D: window -------------------------------------------------------------------------------------
Write-Host 'D. Window'
$start = Join-Path $gui 'Start-Gui.ps1'
# The three window checks are separate processes that share nothing, so they run side by side.
function Start-WindowCheck {
    param([string[]]$Switches)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = '-NoProfile -STA -ExecutionPolicy Bypass -File ' + (ConvertTo-GuiArg $start) + ' ' + (ConvertTo-GuiArgString $Switches)
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    return [pscustomobject]@{ Process = $p; Out = $p.StandardOutput.ReadToEndAsync(); Err = $p.StandardError.ReadToEndAsync() }
}
function Wait-WindowCheck {
    param($Run)
    try {
        if (-not $Run.Process.WaitForExit(120000)) {
            try { $Run.Process.Kill() } catch { }
            return [pscustomobject]@{ ExitCode = -1; Text = 'did not finish within 2 minutes' }
        }
        $Run.Process.WaitForExit()
        return [pscustomobject]@{ ExitCode = $Run.Process.ExitCode; Text = ([string]$Run.Out.Result + [string]$Run.Err.Result) }
    } finally { $Run.Process.Dispose() }
}
$loadRun = Start-WindowCheck @('-LoadOnly')
$themeRuns = @(foreach ($theme in 'Light', 'Dark') { [pscustomobject]@{ Theme = $theme; Run = (Start-WindowCheck @('-SelfTest', '-Theme', $theme)) } })
$r = Wait-WindowCheck $loadRun
Check ($r.ExitCode -eq 0 -and $r.Text -match 'LOAD_OK') ('the XAML loads with every named control' + $(if ($r.Text -notmatch 'LOAD_OK') { ' :: ' + $r.Text.Trim() } else { '' }))
foreach ($t in $themeRuns) {
    $r = Wait-WindowCheck $t.Run
    Check ($r.ExitCode -eq 0 -and $r.Text -match 'SELFTEST_OK') ('typed-word gate and colour tokens hold (' + $t.Theme + ')' + $(if ($r.Text -notmatch 'SELFTEST_OK') { ' :: ' + $r.Text.Trim() } else { '' }))
}

# ---- E: the real catalog against stub copies of the tool's scripts --------------------------------
# The window and catalog are real; every script it starts is a stub in a temp tool folder that
# records its name and arguments and writes result.json. The real tool scripts are never run here.
Write-Host 'E. Real catalog through the headless core (stub scripts)'
$stubRoot = Join-Path $work 'tool'
$stubScripts = Join-Path $stubRoot 'scripts'
$null = New-Item -ItemType Directory -Path $stubScripts -Force
$scriptNames = @('Test-ToolReadiness', 'Save-BootSnapshot', 'Update-UpdateArchive', 'New-RecoveryUsb', 'Copy-KitToUsb', 'Invoke-RecoveryAnalysis', 'Use-Answer', 'Get-EvidenceSummary', 'Show-RecentRuns')
$stubBody = @'
$name = [IO.Path]::GetFileNameWithoutExtension($MyInvocation.MyCommand.Path)
$dir = $env:STUB_DIR
Add-Content -LiteralPath (Join-Path $dir 'calls.log') -Value ($name + '|' + ($args -join '|'))
if ($name -eq 'New-RecoveryUsb' -or $name -eq 'Copy-KitToUsb') {
    $needle = 'Type WRITE to write the recovery USB files:'
    if ($name -eq 'Copy-KitToUsb') { $needle = 'Type WRITE to copy the recovery kit to the USB drive:' }
    if (Test-Path -LiteralPath (Join-Path $dir 'drift.txt')) { $needle = 'A different question? [y/N]' }
    Write-Host $needle -NoNewline
    $typed = Read-Host
    Add-Content -LiteralPath (Join-Path $dir 'calls.log') -Value ('answer|' + $typed)
    if ($typed -cne 'WRITE') { exit 3 }
    exit 0
}
if ($name -eq 'Get-EvidenceSummary') {
    # The real script writes exactly one marker; stub-needs-hashes.txt picks which.
    $flagOut = ''
    for ($i = 0; $i -lt $args.Count - 1; $i++) { if ($args[$i] -eq '-OutDir') { $flagOut = $args[$i + 1] } }
    $flag = 'has-sealed.flag'
    if (Test-Path -LiteralPath (Join-Path $dir 'stub-needs-hashes.txt')) { $flag = 'needs-hashes.flag' }
    if ($flagOut -and (Test-Path -LiteralPath $flagOut -PathType Container)) { [IO.File]::WriteAllText((Join-Path $flagOut $flag), 'stub') }
}
$rcFile = Join-Path $dir ('rc-' + $name + '.txt')
if (Test-Path -LiteralPath $rcFile) { exit [int]([IO.File]::ReadAllText($rcFile).Trim()) }
if (-not (Test-Path -LiteralPath (Join-Path $dir 'noresult.txt'))) {
    $out = ''
    for ($i = 0; $i -lt $args.Count - 1; $i++) { if ($args[$i] -eq '-OutDir') { $out = $args[$i + 1] } }
    if ($out -and (Test-Path -LiteralPath $out -PathType Container)) {
        [IO.File]::WriteAllText((Join-Path $out 'result.json'), '{"ok":true,"summary":"stub","items":[{"label":"Stub","value":"done"}]}')
    }
}
exit 0
'@
foreach ($sn in $scriptNames) {
    [IO.File]::WriteAllText((Join-Path $stubScripts ($sn + '.ps1')), $stubBody, (New-Object System.Text.UTF8Encoding($false)))
}
$script:StubDir = Join-Path $work 'stub-state'
function Reset-Stub {
    if (Test-Path -LiteralPath $script:StubDir) { Remove-Item -LiteralPath $script:StubDir -Recurse -Force }
    $null = New-Item -ItemType Directory -Path $script:StubDir -Force
    $env:STUB_DIR = $script:StubDir
}
function Set-StubExit {
    param([string]$Name, [int]$Code)
    [IO.File]::WriteAllText((Join-Path $script:StubDir ('rc-' + $Name + '.txt')), [string]$Code)
}
function Set-StubNeedsHashes {
    [IO.File]::WriteAllText((Join-Path $script:StubDir 'stub-needs-hashes.txt'), 'x')
}
function Get-StubCalls {
    $log = Join-Path $script:StubDir 'calls.log'
    if (Test-Path -LiteralPath $log) { return @(Get-Content -LiteralPath $log) }
    return @()
}
function Invoke-CatalogMode {
    param([string]$ModeName, [hashtable]$Answers = @{}, $ButtonIndex = 0, [string]$Typed = '')
    $sess = New-GuiSession -Mode $ModeName -ToolRoot $stubRoot -RunRootBase (Join-Path $work 'runs') -Interactive
    $sess.RunRoot = Initialize-GuiRunRoot -Session $sess
    $saved = Set-GuiConsoleEncoding
    try {
        while ($a = Get-GuiNextAction -Session $sess) {
            if ($a.Kind -eq 'Ask') {
                $def = Get-GuiAsk -Session $sess -Name $a.Ask
                $vals = @{}
                foreach ($c in @(ConvertTo-GuiItems (Get-GuiProp $def 'Checks' $null))) { $k = [string]$c.Key; $vals[$k] = $(if ($Answers.ContainsKey($k)) { $Answers[$k] } else { [bool](Get-GuiProp $c 'Checked' $false) }) }
                $inp = Get-GuiProp $def 'Input' $null
                if ($inp) { $k = [string]$inp.Key; $vals[$k] = $(if ($Answers.ContainsKey($k)) { [string]$Answers[$k] } else { [string](Get-GuiProp $inp 'Default' '') }) }
                $sets = [string](Get-GuiProp $def 'Sets' '')
                if ($sets) { $vals[$sets] = $(if ($Answers.ContainsKey($sets)) { $Answers[$sets] } else { [bool](Get-GuiProp $def 'Default' $false) }) }
                Set-GuiAnswer -Session $sess -Ask $a.Ask -Values $vals
                continue
            }
            $deadline = (Get-Date).AddSeconds(30)
            $child = Start-GuiChild -ScriptPath $a.ScriptPath -ArgumentList $a.Args -WorkingDirectory $stubRoot
            try {
                do {
                    $u = Update-GuiChild -Child $child
                    Update-GuiCapture -Session $sess -Action $a -Lines $u.Lines
                    if ($u.Exited) { break }
                    $prompt = Get-GuiPendingPrompt -Child $child -Catalog $sess.Catalog -Call $a.Call
                    if ($prompt -and $prompt.Kind -eq 'Known') {
                        $answer = Resolve-GuiPromptSend -Row $prompt.Row -ButtonIndex $ButtonIndex -Typed $Typed
                        Send-GuiAnswer -Child $child -Text $answer.Send
                    }
                    Start-Sleep -Milliseconds 100
                } while ((Get-Date) -lt $deadline)
                if (-not $u.Exited) { throw ('the stub did not finish: ' + $a.Title) }
                [void](Complete-GuiAction -Session $sess -Action $a -ExitCode $u.ExitCode)
            } finally {
                if (-not $child.Finished) { Stop-GuiChild $child }
                $child.Process.Dispose()
            }
        }
    } finally { Restore-GuiConsoleEncoding $saved }
    return $sess
}
function Get-StepResult {
    param($Sess, [string]$StepId)
    $hits = @($Sess.Results | Where-Object { $_.StepId -eq $StepId })
    if ($hits.Count -eq 0) { return $null }
    return $hits[$hits.Count - 1]
}

# Snapshot mode: preflight, then the snapshot script; no dialogs.
Reset-Stub
$r = Invoke-CatalogMode -ModeName Snapshot
$calls = Get-StubCalls
Check ($calls.Count -eq 2) 'Snapshot: exactly the preflight and snapshot calls ran'
Check ($calls[0] -eq ('Test-ToolReadiness|-OutDir|' + $r.RunRoot)) 'Snapshot: preflight got the run folder'
Check ($calls[1] -eq ('Save-BootSnapshot|-OutDir|' + $r.RunRoot)) 'Snapshot: snapshot script got the run folder'
Check (-not $r.Stopped -and (Get-GuiFinalStatus $r) -eq 0) 'Snapshot: finishes cleanly'
Check (@(Get-GuiResultItems -Session $r | Where-Object { $_.Label -eq 'Stub' -and $_.Value -eq 'done' }).Count -eq 1) 'Snapshot: the run result.json reaches the finish panel'
Check (@($r.Asked.Keys) -contains 'SnapshotCopy') 'Snapshot: the optional copy dialog is asked'
$copySkip = @($r.Results | Where-Object { $_.Status -eq 'Skipped' -and $_.Message -eq 'Skipped - snapshot stays on this PC only' })
Check ($copySkip.Count -eq 1 -and $calls[1] -notmatch 'CopyTo') 'Snapshot (copy skipped): no -CopyTo and the row says the snapshot stays on this PC'

# Snapshot mode with a copy folder: the answer is recorded and passed as -CopyTo.
Reset-Stub
$copyPath = 'E:\snapshots\pc one'
$r = Invoke-CatalogMode -ModeName Snapshot -Answers @{ SnapshotCopy = $copyPath }
$calls = Get-StubCalls
Check ($calls.Count -eq 3) ('Snapshot (copy): preflight, the copy answer and the snapshot ran (' + $calls.Count + ' calls)')
Check ($calls[1] -eq ('Use-Answer|-OutDir|' + $r.RunRoot + '|-Name|SnapshotCopy|-Value|' + $copyPath)) 'Snapshot (copy): the copy folder answer reaches the recorder'
Check ($calls[2] -eq ('Save-BootSnapshot|-OutDir|' + $r.RunRoot + '|-CopyTo|' + $copyPath)) 'Snapshot (copy): the snapshot script gets -CopyTo with the folder'
Check (-not $r.Stopped -and (Get-GuiFinalStatus $r) -eq 0) 'Snapshot (copy): finishes cleanly'
Reset-Stub
Set-StubExit -Name 'Save-BootSnapshot' -Code 2
$r = Invoke-CatalogMode -ModeName Snapshot -Answers @{ SnapshotCopy = $copyPath }
Check (-not $r.Stopped -and (Get-StepResult $r '2').Status -eq 'Warn') 'Snapshot (copy): exit 2 (copy failed or snapshot incomplete) is a warning, not a stop'

# Archive mode: preflight (no -NeedArchive), then the archive script.
Reset-Stub
$r = Invoke-CatalogMode -ModeName Archive
$calls = Get-StubCalls
Check ($calls.Count -eq 2 -and $calls[0] -eq ('Test-ToolReadiness|-OutDir|' + $r.RunRoot)) 'Archive: preflight ran without -NeedArchive'
Check ($calls[1] -eq ('Update-UpdateArchive|-OutDir|' + $r.RunRoot)) 'Archive: archive script got the run folder'
Check ((Get-GuiFinalStatus $r) -eq 0) 'Archive: finishes cleanly'

# Both Analyze modes are offered: the normal one as a main choice, the advanced one under More.
$catModes = @(Get-GuiModes (Get-GuiCatalog))
$advMode = @($catModes | Where-Object { $_.Name -eq 'AnalyzeAdv' })
Check ($advMode.Count -eq 1 -and $advMode[0].Group -eq 'More' -and $advMode[0].Phase -eq 'ANALYZE_ADV') 'modes: "Analyze with advanced options" is in the More section'
Check (@($catModes | Where-Object { $_.Name -eq 'Analyze' -and -not $_.Group }).Count -eq 1) 'modes: the normal Analyze mode stays a main choice'
$recentMode = @($catModes | Where-Object { $_.Name -eq 'RecentRuns' })
Check ($recentMode.Count -eq 1 -and $recentMode[0].Group -eq 'More' -and $recentMode[0].Phase -eq 'RECENT' -and $recentMode[0].Label -eq 'Show recent runs') 'modes: "Show recent runs" is in the More section'

# Show recent runs: the list prints first, then the run number dialog, then the chosen run.
Reset-Stub
$r = Invoke-CatalogMode -ModeName RecentRuns -Answers @{ RunPick = '3' }
$calls = Get-StubCalls
Check ($calls.Count -eq 3) ('RecentRuns: preflight, the list and the chosen run ran (' + $calls.Count + ' calls)')
Check ($calls[1] -eq ('Show-RecentRuns|-OutDir|' + $r.RunRoot + '|-ListOnly')) 'RecentRuns: the list is printed before the run number is asked'
Check ($calls[2] -eq ('Show-RecentRuns|-OutDir|' + $r.RunRoot + '|-Pick|3')) 'RecentRuns: the run number answer reaches -Pick'
Check (@($r.Asked.Keys) -contains 'RunPick' -and -not $r.Stopped -and (Get-GuiFinalStatus $r) -eq 0) 'RecentRuns: the run number is asked and the run finishes cleanly'
Reset-Stub
$r = Invoke-CatalogMode -ModeName RecentRuns -Answers @{ RunPick = '' }
$calls = Get-StubCalls
Check ($calls.Count -eq 3 -and $calls[2] -eq ('Show-RecentRuns|-OutDir|' + $r.RunRoot + '|-Pick|')) 'RecentRuns (skipped answer): -Pick is empty, so the script shows the newest run'
Reset-Stub
$r = Invoke-CatalogMode -ModeName RecentRuns
$calls = Get-StubCalls
Check ($calls.Count -eq 3 -and $calls[2] -eq ('Show-RecentRuns|-OutDir|' + $r.RunRoot + '|-Pick|1')) 'RecentRuns (default answer): -Pick 1 (the newest run)'
Reset-Stub
Set-StubExit -Name 'Show-RecentRuns' -Code 1
$r = Invoke-CatalogMode -ModeName RecentRuns -Answers @{ RunPick = '2' }
$calls = Get-StubCalls
Check ($r.Stopped -and $calls.Count -eq 2 -and @($r.Asked.Keys) -notcontains 'RunPick' -and (Get-StepResult $r '2').Status -eq 'Warn') 'RecentRuns: no earlier run (exit 1) stops with a warning before the run number is asked'

# Analyze, evidence without a readable TPM protector (needs-hashes.flag): evidence, summary,
# snapshot, then the three screen-hash dialogs; no search limit or prefix dialog.
$evPath = 'C:\cases\evidence dir'
$answers = @{ Evidence = $evPath; Snapshot = 'C:\cases\snap'; ExpectedDbx = 'abcd...ef01'; ObservedDbx = '1111...2222'; DbHashes = ''; MaxStates = '30000'; Hypotheses = 'DBXUpdate-20220812.x64.bin:33' }
Reset-Stub
Set-StubNeedsHashes
$r = Invoke-CatalogMode -ModeName Analyze -Answers $answers
$calls = Get-StubCalls
Check ($calls.Count -eq 8) ('Analyze (needs hashes): preflight, evidence, summary, snapshot, three hash answers and the analysis ran (' + $calls.Count + ' calls)')
Check ($calls[0] -eq ('Test-ToolReadiness|-OutDir|' + $r.RunRoot + '|-NeedArchive')) 'Analyze: preflight asked for the archive'
Check ($calls[1] -eq ('Use-Answer|-OutDir|' + $r.RunRoot + '|-Name|Evidence|-Value|' + $evPath)) 'Analyze: the evidence answer reaches the recorder'
Check ($calls[2] -eq ('Get-EvidenceSummary|-OutDir|' + $r.RunRoot + '|-Evidence|' + $evPath)) 'Analyze: the evidence summary runs right after the evidence answer'
Check ($calls[3] -eq ('Use-Answer|-OutDir|' + $r.RunRoot + '|-Name|Snapshot|-Value|C:\cases\snap')) 'Analyze: the snapshot answer reaches the recorder'
Check ($calls[4] -eq ('Use-Answer|-OutDir|' + $r.RunRoot + '|-Name|ExpectedDbx|-Value|abcd...ef01') -and $calls[5] -eq ('Use-Answer|-OutDir|' + $r.RunRoot + '|-Name|ObservedDbx|-Value|1111...2222') -and $calls[6] -eq ('Use-Answer|-OutDir|' + $r.RunRoot + '|-Name|DbHashes|-Value|')) 'Analyze (needs hashes): the three screen-hash dialogs are asked'
Check (@($r.Asked.Keys) -notcontains 'SearchLimit' -and @($r.Asked.Keys) -notcontains 'HypothesesAsk') 'Analyze: the search limit and prefix dialogs are not asked in the normal mode'
Check ($calls[7] -eq ('Invoke-RecoveryAnalysis|-OutDir|' + $r.RunRoot + '|-Evidence|' + $evPath + '|-Snapshot|C:\cases\snap|-ExpectedDbx|abcd...ef01|-ObservedDbx|1111...2222|-MaxStates|50000')) 'Analyze (needs hashes): the analysis gets evidence, snapshot, screen hashes and the default limit 50000'
Check ((Get-GuiFinalStatus $r) -eq 0 -and (Get-StepResult $r '3').Status -eq 'Done') 'Analyze: a match with a kit finishes cleanly'

# Analyze, evidence with a readable TPM protector (has-sealed.flag): two dialogs only.
Reset-Stub
$r = Invoke-CatalogMode -ModeName Analyze -Answers $answers
$calls = Get-StubCalls
Check ($calls.Count -eq 5) ('Analyze (sealed): preflight, evidence, summary, snapshot and the analysis ran (' + $calls.Count + ' calls)')
Check ($calls[2] -eq ('Get-EvidenceSummary|-OutDir|' + $r.RunRoot + '|-Evidence|' + $evPath) -and $calls[3] -eq ('Use-Answer|-OutDir|' + $r.RunRoot + '|-Name|Snapshot|-Value|C:\cases\snap')) 'Analyze (sealed): summary then snapshot'
Check (@($r.Asked.Keys) -notcontains 'ExpectedDbx' -and @($r.Asked.Keys) -notcontains 'ObservedDbx' -and @($r.Asked.Keys) -notcontains 'DbHashes') 'Analyze (sealed): no screen-hash dialog is shown'
$hashSkips = @($r.Results | Where-Object { $_.Status -eq 'Skipped' -and $_.Message -eq 'Not needed - the evidence has a readable TPM protector.' })
Check ($hashSkips.Count -eq 3) ('Analyze (sealed): the three hash rows say why they were skipped (' + $hashSkips.Count + ')')
Check ($calls[4] -eq ('Invoke-RecoveryAnalysis|-OutDir|' + $r.RunRoot + '|-Evidence|' + $evPath + '|-Snapshot|C:\cases\snap|-MaxStates|50000')) 'Analyze (sealed): the analysis gets evidence, snapshot and the default limit only'
Check ((Get-GuiFinalStatus $r) -eq 0) 'Analyze (sealed): finishes cleanly'

# Analyze: an invalid evidence folder (summary exit 2) stops before any other dialog.
Reset-Stub
Set-StubExit -Name 'Get-EvidenceSummary' -Code 2
$r = Invoke-CatalogMode -ModeName Analyze -Answers @{ Evidence = 'C:\not-evidence' }
$calls = Get-StubCalls
Check ($r.Stopped -and $calls.Count -eq 3 -and (Get-StepResult $r '2').Status -eq 'Failed') 'Analyze: summary exit 2 (not an evidence folder) stops the run'

# Analyze with advanced options, needs hashes: every dialog, all given answers are passed.
Reset-Stub
Set-StubNeedsHashes
$r = Invoke-CatalogMode -ModeName AnalyzeAdv -Answers @{ Evidence = 'C:\ev'; Snapshot = ''; ExpectedDbx = ''; ObservedDbx = ''; DbHashes = 'aaaa...bbbb cccc...dddd'; MaxStates = '30000'; Hypotheses = 'DBXUpdate-20220812.x64.bin:33' }
$calls = Get-StubCalls
Check ($calls.Count -eq 10) ('AnalyzeAdv (needs hashes): preflight, evidence, summary, snapshot, three hashes, limit, prefixes and the analysis ran (' + $calls.Count + ' calls)')
Check ($calls[0] -eq ('Test-ToolReadiness|-OutDir|' + $r.RunRoot + '|-NeedArchive')) 'AnalyzeAdv: preflight asked for the archive'
Check ($calls[7] -eq ('Use-Answer|-OutDir|' + $r.RunRoot + '|-Name|SearchLimit|-Value|30000') -and $calls[8] -eq ('Use-Answer|-OutDir|' + $r.RunRoot + '|-Name|Hypotheses|-Value|DBXUpdate-20220812.x64.bin:33')) 'AnalyzeAdv: the search limit and prefix dialogs are asked'
Check ($calls[9] -eq ('Invoke-RecoveryAnalysis|-OutDir|' + $r.RunRoot + '|-Evidence|C:\ev|-DbHashes|aaaa...bbbb cccc...dddd|-MaxStates|30000|-Hypotheses|DBXUpdate-20220812.x64.bin:33')) 'AnalyzeAdv: db hashes, limit and historical prefixes are passed only when given'
Check ($calls[9] -notmatch 'Snapshot' -and $calls[9] -notmatch 'ExpectedDbx') 'AnalyzeAdv: skipped optional answers reach no argument'

# Analyze with advanced options, sealed: no hash dialogs, but limit and prefixes still asked.
Reset-Stub
$r = Invoke-CatalogMode -ModeName AnalyzeAdv -Answers @{ Evidence = 'C:\ev'; MaxStates = '120000'; Hypotheses = '' }
$calls = Get-StubCalls
Check ($calls.Count -eq 7 -and $calls[6] -eq ('Invoke-RecoveryAnalysis|-OutDir|' + $r.RunRoot + '|-Evidence|C:\ev|-MaxStates|120000')) ('AnalyzeAdv (sealed): no hash dialogs, the raised limit is passed (' + $calls.Count + ' calls)')
Check ((Get-GuiFinalStatus $r) -eq 0 -and (Get-StepResult $r '3').Status -eq 'Done') 'AnalyzeAdv: finishes cleanly'

# Analyze mode: exit code 4 is a finding (Warn), not a crash; exit 2 is an Alert; exit 1 stops.
Reset-Stub
Set-StubExit -Name 'Invoke-RecoveryAnalysis' -Code 4
$r = Invoke-CatalogMode -ModeName Analyze -Answers @{ Evidence = 'C:\ev' }
Check (-not $r.Stopped -and (Get-StepResult $r '3').Status -eq 'Warn' -and (Get-GuiFinalStatus $r) -eq 4) 'Analyze: exit 4 (no match) is recorded as a finding and the run completes'
Reset-Stub
Set-StubExit -Name 'Invoke-RecoveryAnalysis' -Code 2
$r = Invoke-CatalogMode -ModeName Analyze -Answers @{ Evidence = 'C:\ev' }
Check (-not $r.Stopped -and (Get-StepResult $r '3').Status -eq 'Alert') 'Analyze: exit 2 (lead but no kit) is recorded as an Alert'
Reset-Stub
Set-StubExit -Name 'Invoke-RecoveryAnalysis' -Code 1
$r = Invoke-CatalogMode -ModeName Analyze -Answers @{ Evidence = 'C:\ev' }
Check ($r.Stopped -and (Get-StepResult $r '3').Status -eq 'Failed') 'Analyze: exit 1 (cannot run) stops the run'

# Missing result.json after exit 0 stops the run (RequireOutput).
Reset-Stub
[IO.File]::WriteAllText((Join-Path $script:StubDir 'noresult.txt'), 'x')
$r = Invoke-CatalogMode -ModeName Snapshot
Check ($r.Stopped -and (Get-StepResult $r '2').Status -eq 'Failed') 'a step that exits 0 without writing result.json fails RequireOutput'

# A missing script stops the run before it starts.
Reset-Stub
$hidden = Join-Path $stubScripts 'Save-BootSnapshot.ps1.bak'
Move-Item -LiteralPath (Join-Path $stubScripts 'Save-BootSnapshot.ps1') -Destination $hidden
try {
    $r = Invoke-CatalogMode -ModeName Snapshot
    Check ($r.Stopped -and (Get-StepResult $r '2').Status -eq 'Failed' -and $null -eq (Get-StepResult $r '2').ExitCode) 'a missing script fails without impersonating an exit code'
} finally {
    Move-Item -LiteralPath $hidden -Destination (Join-Path $stubScripts 'Save-BootSnapshot.ps1')
}

# USB mode: typed-word gate; approve with WRITE; decline; wrong word; wording drift.
Reset-Stub
$r = Invoke-CatalogMode -ModeName USB -Answers @{ Drive = 'e' } -ButtonIndex 0 -Typed 'WRITE'
$calls = Get-StubCalls
Check ($calls -contains ('New-RecoveryUsb|-OutDir|' + $r.RunRoot + '|-Drive|e')) 'USB: the drive answer reaches the writer'
Check ($calls -contains 'answer|WRITE') 'USB: typing WRITE sends the word to the script'
Check ((Get-GuiFinalStatus $r) -eq 0 -and (Get-StepResult $r '3').Status -eq 'Done') 'USB: approved write finishes cleanly'
Reset-Stub
$r = Invoke-CatalogMode -ModeName USB -Answers @{ Drive = 'e' } -ButtonIndex 1 -Typed ''
$calls = Get-StubCalls
Check ($calls -contains 'answer|n' -and (Get-StepResult $r '3').Status -eq 'Done' -and (Get-GuiFinalStatus $r) -eq 0) 'USB: the refusing button sends the refusal and is recorded as declined'
Reset-Stub
$r = Invoke-CatalogMode -ModeName USB -Answers @{ Drive = 'e' } -ButtonIndex 0 -Typed 'write'
$calls = Get-StubCalls
Check ($calls -contains 'answer|n' -and $calls -notcontains 'answer|write') 'USB: the wrong typed word fails closed to the refusal'
Reset-Stub
$r = Invoke-CatalogMode -ModeName USB -Answers @{ Drive = 'e' } -ButtonIndex 0 -Typed ''
$calls = Get-StubCalls
Check ($calls -contains 'answer|n') 'USB: an empty typed word cannot approve the write'
# Wording drift: with the catalog's real prompt table, a script that prints another question is not answered.
$driftCatalog = Get-GuiCatalog
$driftPending = [pscustomobject]@{ Finished = $false; Tail = 'Type WRITE to do something else:'; LastOutputUtc = (Get-Date).ToUniversalTime().AddSeconds(-10) }
$driftCall = @{ Prompts = @('WriteUsb') }
$driftSeen = Get-GuiPendingPrompt -Child $driftPending -Catalog $driftCatalog -Call $driftCall
Check ($driftSeen.Kind -eq 'Unknown' -and $null -eq $driftSeen.Row) 'USB: a reworded confirmation is offered no answer'

# CopyKit mode: kit folder and drive answers, typed-word gate, args.
Reset-Stub
$r = Invoke-CatalogMode -ModeName CopyKit -Answers @{ KitDir = 'C:\runs\kit one'; Drive = 'F' } -ButtonIndex 0 -Typed 'WRITE'
$calls = Get-StubCalls
Check ($calls -contains ('Copy-KitToUsb|-OutDir|' + $r.RunRoot + '|-KitDir|C:\runs\kit one|-Drive|F')) 'CopyKit: the kit folder and drive reach the copier'
Check ($calls -contains 'answer|WRITE') 'CopyKit: typing WRITE sends the word to the script'
Check ((Get-GuiFinalStatus $r) -eq 0 -and (Get-StepResult $r '3').Status -eq 'Done') 'CopyKit: approved copy finishes cleanly'
Reset-Stub
$r = Invoke-CatalogMode -ModeName CopyKit -Answers @{ KitDir = 'C:\k'; Drive = 'F' } -ButtonIndex 1 -Typed ''
Check ((Get-StubCalls) -contains 'answer|n' -and (Get-GuiFinalStatus $r) -eq 0) 'CopyKit: the refusing button declines without failing the run'

if (-not $KeepWork) { try { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction Stop } catch { } } else { Write-Host ('Work folder kept: ' + $work) }
Write-Host ''
if ($script:Failures.Count -eq 0) { Write-Host ('ALL PASSED: ' + $script:Passes + ' checks') -ForegroundColor Green; exit 0 }
Write-Host ($script:Failures.Count.ToString() + ' FAILED of ' + ($script:Passes + $script:Failures.Count)) -ForegroundColor Red
exit 1
