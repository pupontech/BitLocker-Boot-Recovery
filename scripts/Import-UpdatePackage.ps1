# SPDX-License-Identifier: MIT
# Import-UpdatePackage.ps1 - add the Secure Boot update files inside a Windows
# update package (.msu or .cab) to the local update archive. The package is
# expanded with the built-in expand.exe into the run folder (nested cabinets
# included), then Update-UpdateArchive.ps1 runs `sbx archive refresh
# --from-dir` on the expanded folder. sbx searches it recursively and files
# each update by the variable its signature names, whatever the file is called.
# Nothing is installed and the package itself is not changed.
# Exit codes: 0 archive refreshed; 1 failed (bad package, expand failed, or the
# refresh did not complete).
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$Package,
    [string]$Archive = '',
    [switch]$Offline
)
. (Join-Path $PSScriptRoot 'Sbx.Common.ps1')
$ErrorActionPreference = 'Stop'

$maxDepth = 3

function Stop-Import {
    param([string]$Message, [object[]]$Items = @())
    Write-Host ('ERROR: ' + $Message)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $Message -Items $Items
    exit 1
}

# True when the file starts with the cabinet signature "MSCF". expand.exe also
# names a single extracted file after its cabinet, so a .cab name proves nothing.
function Test-CabinetFile {
    param([string]$Path)
    $fs = $null
    try {
        $fs = [IO.File]::OpenRead($Path)
        $buf = New-Object byte[] 4
        if ($fs.Read($buf, 0, 4) -ne 4) { return $false }
        return ([Text.Encoding]::ASCII.GetString($buf) -eq 'MSCF')
    } catch {
        return $false
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

# Runs expand.exe on one cabinet or .msu into a new folder; returns the exit code.
function Invoke-Expand {
    param([string]$Source, [string]$Dest, [string]$LogPath)
    if (-not (Test-Path -LiteralPath $Dest -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $Dest -Force
    }
    $expandExe = Join-Path $env:SystemRoot 'System32\expand.exe'
    $out = & $expandExe $Source '-F:*' $Dest 2>&1
    $code = $LASTEXITCODE
    $text = @($out | ForEach-Object { [string]$_ })
    Add-Content -LiteralPath $LogPath -Value ('> expand.exe "' + $Source + '" -F:* "' + $Dest + '" (exit ' + $code + ')') -Encoding UTF8
    if ($text.Count -gt 0) { Add-Content -LiteralPath $LogPath -Value $text -Encoding UTF8 }
    return $code
}

$OutDir = ConvertTo-SbxPath $OutDir
if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $OutDir -Force
}
$Package = ConvertTo-SbxPath $Package
if (-not $Package) { Stop-Import 'No update package was given.' }
if (-not (Test-Path -LiteralPath $Package -PathType Leaf)) {
    Stop-Import ('The update package does not exist: ' + $Package)
}
$Package = (Resolve-Path -LiteralPath $Package).ProviderPath
$ext = [IO.Path]::GetExtension($Package).ToLowerInvariant()
if ($ext -ne '.msu' -and $ext -ne '.cab') {
    Stop-Import ('Not an .msu or .cab file: ' + $Package)
}
$expandPath = Join-Path $env:SystemRoot 'System32\expand.exe'
if (-not (Test-Path -LiteralPath $expandPath -PathType Leaf)) {
    Stop-Import ('expand.exe was not found at ' + $expandPath)
}

# A fresh work folder in the run folder, named after the package.
$stem = [IO.Path]::GetFileNameWithoutExtension($Package) -replace '[^A-Za-z0-9._-]', '_'
$work = Join-Path $OutDir ('package-' + $stem)
if (Test-Path -LiteralPath $work) {
    Remove-Item -LiteralPath $work -Recurse -Force
}
$null = New-Item -ItemType Directory -Path $work -Force
$log = Join-Path $OutDir 'import-package.log'
Set-Content -LiteralPath $log -Value ('Import of ' + $Package + ' at ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) -Encoding UTF8

Write-Host ('Expanding ' + $Package + ' ...')
$code = Invoke-Expand -Source $Package -Dest $work -LogPath $log
if ($code -ne 0) {
    Stop-Import ('expand.exe could not expand the package (exit ' + $code + '). See ' + $log) @(
        @{ label = 'Log'; value = $log; path = $log })
}

# Nested cabinets: expand each into "<name>.cab.d" next to it, a few levels deep.
$done = @{}
$nestedFailed = 0
for ($depth = 1; $depth -le $maxDepth; $depth++) {
    $cabs = @(Get-ChildItem -LiteralPath $work -Recurse -File -Filter '*.cab' -ErrorAction SilentlyContinue |
        Where-Object { -not $done.ContainsKey($_.FullName) })
    if ($cabs.Count -eq 0) { break }
    foreach ($cab in $cabs) {
        $done[$cab.FullName] = $true
        if (-not (Test-CabinetFile -Path $cab.FullName)) { continue }
        Write-Host ('  expanding nested ' + $cab.Name)
        $c = Invoke-Expand -Source $cab.FullName -Dest ($cab.FullName + '.d') -LogPath $log
        if ($c -ne 0) { $nestedFailed++ }
    }
}
$fileCount = @(Get-ChildItem -LiteralPath $work -Recurse -File -ErrorAction SilentlyContinue).Count
Write-Host ('Expanded ' + $fileCount + ' files into ' + $work)

$refreshArgs = @{ OutDir = $OutDir; ExtraDir = $work }
if ($Archive -and $Archive.Trim()) { $refreshArgs['Archive'] = $Archive }
if ($Offline) { $refreshArgs['Offline'] = $true }
& (Join-Path $PSScriptRoot 'Update-UpdateArchive.ps1') @refreshArgs
$refreshCode = $LASTEXITCODE

# Update-UpdateArchive wrote result.json; add the package lines to it.
$prev = Read-SbxJsonFile -Path (Join-Path $OutDir 'result.json')
$items = @()
$items += @{ label = 'Package'; value = $Package; path = $Package }
$items += @{ label = 'Expanded to'; value = ($work + ' (' + $fileCount + ' files)'); path = $work }
$items += @{ label = 'Expand log'; value = $log; path = $log }
if ($nestedFailed -gt 0) {
    $items += @{ label = 'Note'; value = ([string]$nestedFailed + ' nested cabinet(s) could not be expanded; see the expand log.'); tone = 'Muted' }
}
$prevSummary = ''
if ($null -ne $prev) {
    $prevSummary = [string](Get-SbxProp $prev 'summary')
    foreach ($it in @(Get-SbxProp $prev 'items')) {
        if ($null -eq $it) { continue }
        $rec = @{ label = [string](Get-SbxProp $it 'label'); value = [string](Get-SbxProp $it 'value') }
        $p = Get-SbxProp $it 'path'
        if ($p) { $rec['path'] = [string]$p }
        $tone = Get-SbxProp $it 'tone'
        if ($tone) { $rec['tone'] = [string]$tone }
        $items += $rec
    }
}

if ($refreshCode -eq 0) {
    $summary = 'Package imported. ' + $prevSummary
    Write-SbxResult -OutDir $OutDir -Ok $true -Summary $summary -Items $items
    Write-Host ('SUMMARY: ' + $summary)
    exit 0
}
$summary = 'The package was expanded but the archive refresh did not complete (exit ' + $refreshCode + '). ' + $prevSummary
Write-SbxResult -OutDir $OutDir -Ok $false -Summary $summary -Items $items
Write-Host ('ERROR: ' + $summary)
exit 1
