# SPDX-License-Identifier: MIT
# Update-UpdateArchive.ps1 - build or refresh the local archive of Microsoft-signed
# Secure Boot updates. Downloads only public update files whose SHA-256 is pinned
# in sbx.exe (github.com/fwupd/dbx-firmware), plus what this PC's own
# Windows\System32\SecureBootUpdates folder carries. Nothing here is installed.
# Exit codes: 0 archive ready; 2 archive incomplete or empty; 1 failed.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$Archive = '',
    [string]$ExtraDir = '',
    [switch]$Offline
)
. (Join-Path $PSScriptRoot 'Sbx.Common.ps1')
$ErrorActionPreference = 'Stop'

$toolRoot = Get-SbxToolRoot
if (-not $Archive -or -not $Archive.Trim()) { $Archive = Join-Path $toolRoot 'archive' }
$Archive = ConvertTo-SbxPath $Archive
if (-not (Test-Path -LiteralPath $Archive -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $Archive -Force
}

$sbxArgs = @('archive', 'refresh', '--out', $Archive)
if ($ExtraDir -and $ExtraDir.Trim()) {
    $extra = ConvertTo-SbxPath $ExtraDir
    if (-not (Test-Path -LiteralPath $extra -PathType Container)) {
        $msg = 'The extra updates folder does not exist: ' + $extra
        Write-Host ('ERROR: ' + $msg)
        Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
        exit 1
    }
    $sbxArgs += @('--from-dir', $extra)
}
if ($Offline) { $sbxArgs += '--offline' }

Write-Host 'Refreshing the update archive...'
$r = Invoke-Sbx -Arguments $sbxArgs -LogPath (Join-Path $OutDir 'archive.log')
$summaryLine = Get-SbxTaggedValue -Lines $r.Lines -Key 'ARCHIVE_SUMMARY'
if (-not $summaryLine) { $summaryLine = 'No summary was produced.' }

$warns = @()
foreach ($l in @($r.Lines)) { if (([string]$l).StartsWith('WARNING:')) { $warns += ([string]$l).Substring(8).Trim() } }

$items = @()
$items += @{ label = 'Archive folder'; value = $Archive; path = $Archive }
$items += @{ label = 'Contents'; value = $summaryLine }
$manifest = Join-Path $Archive 'manifest.json'
if (Test-Path -LiteralPath $manifest -PathType Leaf) {
    $items += @{ label = 'Manifest'; value = $manifest; path = $manifest }
}
foreach ($w in $warns) { $items += @{ label = 'Note'; value = $w; tone = 'Muted' } }

if ($r.ExitCode -eq 0) {
    $summary = 'Update archive ready: ' + $summaryLine
    Write-SbxResult -OutDir $OutDir -Ok $true -Summary $summary -Items $items
    Write-Host ('SUMMARY: ' + $summary)
    exit 0
}
$summary = 'The update archive could not be completed: ' + $summaryLine + ' ' + ($warns -join ' ')
Write-SbxResult -OutDir $OutDir -Ok $false -Summary $summary -Items $items
Write-Host ('ERROR: ' + $summary)
exit 2
