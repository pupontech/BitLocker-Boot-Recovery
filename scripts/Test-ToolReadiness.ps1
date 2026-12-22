# SPDX-License-Identifier: MIT
# Test-ToolReadiness.ps1 - step 1 of every mode. Read-only.
# Checks that sbx.exe runs, reads the archive size and writes preflight.json.
# Exit codes: 0 ready; 2 something the mode needs is missing (nothing else should run).
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [switch]$NeedArchive
)
. (Join-Path $PSScriptRoot 'Sbx.Common.ps1')
$ErrorActionPreference = 'Stop'

$toolRoot = Get-SbxToolRoot
$sbx = Get-SbxExePath
$version = Get-SbxVersionText
$items = @()
$warnings = @()

if (-not (Test-Path -LiteralPath $sbx -PathType Leaf)) {
    $msg = 'bin\sbx.exe is missing from the tool folder (' + $toolRoot + '). Restore it and run again.'
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 2
}

$ver = Invoke-Sbx -Arguments @('version')
if ($ver.ExitCode -ne 0) {
    $msg = 'bin\sbx.exe could not run: ' + $ver.Text
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 2
}
$sbxVersion = ($ver.Text.Trim() -replace '^.*?([0-9]+\.[0-9]+\.[0-9]+).*$', '$1')
# A stale bin\sbx.exe next to newer scripts is a finding, not a detail.
if (Test-Path -LiteralPath (Join-Path $toolRoot 'VERSION') -PathType Leaf) {
    if ($sbxVersion -ne $version) {
        $msg = 'The engine version (' + $sbxVersion + ') does not match VERSION (' + $version + '). Rebuild bin\sbx.exe.'
        Write-Host ('ERROR: ' + $msg)
        Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
        exit 2
    }
}
$items += @{ label = 'Engine'; value = ('sbx ' + $sbxVersion + ' at ' + $sbx) }

$archive = Join-Path $toolRoot 'archive'
$dbxCount = 0
$dbCount = 0
if (Test-Path -LiteralPath (Join-Path $archive 'dbx') -PathType Container) {
    $dbxCount = @(Get-ChildItem -LiteralPath (Join-Path $archive 'dbx') -File -Filter '*.bin' -ErrorAction SilentlyContinue).Count
}
if (Test-Path -LiteralPath (Join-Path $archive 'db') -PathType Container) {
    $dbCount = @(Get-ChildItem -LiteralPath (Join-Path $archive 'db') -File -Filter '*.bin' -ErrorAction SilentlyContinue).Count
}
$items += @{ label = 'Update archive'; value = ('' + $dbxCount + ' dbx and ' + $dbCount + ' db updates in ' + $archive); path = $archive }

$state = 'ok'
$msg = 'Tool folder, engine and update archive are ready.'
if ($dbxCount -eq 0) {
    $msg = 'The update archive is empty. Run the "Build update archive" mode once on this PC (needs internet), then try again.'
    $state = 'no-archive'
}

$pre = [ordered]@{
    schema      = 1
    ok          = ($state -eq 'ok')
    state       = $state
    message     = $msg
    toolVersion = $version
    sbxVersion  = $sbxVersion
    archive     = $archive
    archiveDbx  = $dbxCount
    archiveDb   = $dbCount
    at          = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}
[IO.File]::WriteAllText((Join-Path $OutDir 'preflight.json'), ($pre | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))

if ($state -ne 'ok' -and $NeedArchive) {
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg -Items $items
    exit 2
}
if ($state -ne 'ok') {
    Write-Host ('WARNING: ' + $msg)
    $items += @{ label = 'Note'; value = $msg; tone = 'WarningFg' }
}
Write-SbxResult -OutDir $OutDir -Ok $true -Summary $msg -Items $items
Write-Host ('PREFLIGHT: ' + $state)
exit 0
