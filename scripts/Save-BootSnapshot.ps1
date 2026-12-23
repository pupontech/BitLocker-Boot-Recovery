# SPDX-License-Identifier: MIT
# Save-BootSnapshot.ps1 - prevention snapshot of a healthy, unlocked PC.
# Captures the Secure Boot variables, the BitLocker recovery keys, the measured
# boot logs and a BitLocker metadata summary into <OutDir>\snapshot. Read-only
# for firmware, TPM and disks; writes only inside the snapshot folder and, with
# -CopyTo, the second destination.
#
# -CopyTo <dir>: optional second copy (a folder on a USB drive or a share), because a
# snapshot left only on the PC it describes is unreadable once that PC is locked.
# Empty = off. When the folder is missing or empty the snapshot files go straight into
# it; when it already holds files they go into a new subfolder
# <CopyTo>\BootRecoverySnapshot-<yyyyMMdd-HHmmss>. Every copied file is checked
# against the original with SHA-256; any mismatch or copy error is a failed copy.
#
# Exit codes: 0 snapshot saved (and copied, when asked); 2 snapshot incomplete, or the
# copy to -CopyTo failed (the snapshot on this PC is still saved); 1 failed.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$CopyTo = ''
)
. (Join-Path $PSScriptRoot 'Sbx.Common.ps1')
$ErrorActionPreference = 'Stop'

$snapDir = Join-Path $OutDir 'snapshot'
if (Test-Path -LiteralPath $snapDir) { $snapDir = Join-Path $OutDir ('snapshot-' + (Get-Date).ToString('HHmmss')) }
$null = New-Item -ItemType Directory -Path $snapDir -Force
$ok = $true
$warnings = @()
$items = @()

# SYSTEM and local Administrators only. Returns $false when icacls fails.
function Set-AdminOnlyAcl {
    param([string]$Path)
    try {
        $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
        $null = & $icacls $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1
        return ($LASTEXITCODE -eq 0)
    } catch { return $false }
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

# The folder will hold recovery keys: restrict it before anything is written into it.
if (-not (Set-AdminOnlyAcl $snapDir)) {
    $msg = 'Could not restrict the permissions of ' + $snapDir + ' (icacls failed), so no snapshot or recovery key was written.'
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 1
}

Write-Host ('Saving the Secure Boot and BitLocker snapshot to ' + $snapDir)
$snap = Invoke-Sbx -Arguments @('snapshot', '--out', $snapDir) -LogPath (Join-Path $OutDir 'snapshot.log')
$info = Read-SbxJsonFile (Join-Path $snapDir 'collect.json')
if ($snap.ExitCode -ne 0 -or $null -eq $info) {
    $msg = 'The snapshot could not be taken. ' + (Get-SbxTaggedValue -Lines $snap.Lines -Key 'ERROR')
    if (-not $msg.Trim()) { $msg = 'The snapshot could not be taken (sbx exit code ' + $snap.ExitCode + ').' }
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 2
}

# --- BitLocker recovery information -----------------------------------------------------
$mde = Join-Path $env:SystemRoot 'System32\manage-bde.exe'
$statusText = ''
$protText = ''
$keys = New-Object System.Collections.ArrayList
if (Test-Path -LiteralPath $mde -PathType Leaf) {
    try {
        $statusText = ((& $mde -status 2>&1) | Out-String)
        $drives = @()
        try {
            $drives = @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue | Where-Object { $_.Root -match '^[A-Za-z]:\\$' } | ForEach-Object { $_.Root.Substring(0, 2) })
        } catch { $drives = @() }
        if ($drives -notcontains 'C:') { $drives = @('C:') + $drives }
        $seen = @{}
        foreach ($d in $drives) {
            if ($seen.ContainsKey($d)) { continue }
            $seen[$d] = $true
            $one = ((& $mde -protectors -get $d 2>&1) | Out-String)
            $protText += ('==== ' + $d + ' ' + ('=' * 60) + "`r`n" + $one + "`r`n")
            foreach ($m in [regex]::Matches($one, '(?:\d{6}[-\s]){7}\d{6}')) {
                $val = ($m.Value -replace '\s', '-')
                if (-not $keys.Contains($val)) { [void]$keys.Add($val) }
            }
        }
    } catch {
        $warnings += ('manage-bde failed: ' + $_.Exception.Message)
    }
} else {
    $warnings += 'manage-bde.exe was not found; BitLocker recovery keys were not saved.'
}
[IO.File]::WriteAllText((Join-Path $snapDir 'bitlocker-status.txt'), $statusText, (New-Object System.Text.UTF8Encoding($false)))
[IO.File]::WriteAllText((Join-Path $snapDir 'bitlocker-protectors.txt'), $protText, (New-Object System.Text.UTF8Encoding($false)))
if ($keys.Count -gt 0) {
    $lines = @(
        'BitLocker recovery passwords saved by BitLocker Boot Recovery on ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'),
        'KEEP THIS FILE SECRET. Anyone with these numbers can unlock the drive.',
        ''
    ) + @($keys.ToArray())
    [IO.File]::WriteAllText((Join-Path $snapDir 'recovery-keys.txt'), ($lines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
} else {
    [IO.File]::WriteAllText((Join-Path $snapDir 'recovery-keys.txt'), "No 48-digit BitLocker recovery password was found on this PC (BitLocker may be off or use another protector type).`r`n", (New-Object System.Text.UTF8Encoding($false)))
}

# --- optional second copy (USB drive or share) ------------------------------------------
$copyDest = ''
$copyError = ''
$copyCount = 0
$CopyTo = ConvertTo-SbxPath $CopyTo
if ($CopyTo) {
    try {
        $snapFull = [IO.Path]::GetFullPath($snapDir).TrimEnd('\')
        $copyFull = [IO.Path]::GetFullPath($CopyTo).TrimEnd('\')
        if ($copyFull -match '^[A-Za-z]:$') { $copyFull += '\' }
        $runFull = [IO.Path]::GetFullPath($OutDir).TrimEnd('\')
        if ($copyFull -eq $snapFull -or $copyFull -eq $runFull -or $copyFull.StartsWith($snapFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw ('The copy folder ' + $CopyTo + ' is the snapshot folder or the run folder itself. Choose a folder on a USB drive or a share.')
        }
        if (Test-Path -LiteralPath $copyFull -PathType Leaf) { throw ('The copy destination ' + $CopyTo + ' is a file, not a folder.') }
        $copyDest = $copyFull
        if (Test-Path -LiteralPath $copyFull -PathType Container) {
            if (@(Get-ChildItem -LiteralPath $copyFull -Force -ErrorAction Stop).Count -gt 0) {
                $copyDest = Join-Path $copyFull ('BootRecoverySnapshot-' + (Get-Date).ToString('yyyyMMdd-HHmmss'))
            }
        }
        Write-Host ('Copying the snapshot to ' + $copyDest)
        $null = New-Item -ItemType Directory -Path $copyDest -Force -ErrorAction Stop
        # Best effort: the copy holds the recovery keys too. Only a local folder (not a
        # drive root) is restricted; on a share the ACL could lock the technician out.
        $copyRestricted = $false
        if ($copyDest -notmatch '^[A-Za-z]:\\?$' -and (Test-LocalFolder $copyDest)) { $copyRestricted = Set-AdminOnlyAcl $copyDest }
        if (-not $copyRestricted) {
            Write-Host 'NOTE: a share or USB copy is not access-restricted by the tool. It holds the recovery keys: keep it safe.'
        }
        $bad = @()
        foreach ($f in @(Get-ChildItem -LiteralPath $snapFull -Recurse -File -Force -ErrorAction Stop)) {
            $rel = $f.FullName.Substring($snapFull.Length + 1)
            $dst = Join-Path $copyDest $rel
            $dstDir = Split-Path -Parent $dst
            if (-not (Test-Path -LiteralPath $dstDir -PathType Container)) { $null = New-Item -ItemType Directory -Path $dstDir -Force -ErrorAction Stop }
            Copy-Item -LiteralPath $f.FullName -Destination $dst -Force -ErrorAction Stop
            $h1 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
            $h2 = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
            if ($h1 -ne $h2) { $bad += $rel } else { $copyCount++ }
        }
        if ($bad.Count -gt 0) {
            throw ('The copy of ' + $bad.Count + ' file(s) does not match the original (SHA-256): ' + ($bad -join ', ') + '. The drive may be failing; use another one.')
        }
        Write-Host ('Copied and verified ' + $copyCount + ' file(s) in ' + $copyDest)
    } catch {
        $copyError = 'The snapshot was saved on this PC but the copy to ' + $CopyTo + ' failed: ' + $_.Exception.Message
        Write-Host ('ERROR: ' + $copyError)
    }
}

# --- result ----------------------------------------------------------------------------
$parts = @()
foreach ($name in @('PK', 'KEK', 'db', 'dbx')) {
    if ($info.variables -and $info.variables.PSObject.Properties.Name -contains $name) {
        $v = $info.variables.$name
        if ($v.present) { $parts += ($name + ' ' + [string]$v.bytes + ' B') }
    }
}
$sbText = 'off'
if ($info.secureBootEnabled) { $sbText = 'on' }
if (-not $info.secureBootPresent) { $sbText = 'not readable' }
$items += @{ label = 'Snapshot folder'; value = $snapDir; path = $snapDir }
$items += @{ label = 'Secure Boot'; value = ($sbText + '; ' + ($parts -join ', ')) }
if ($info.bootLogs) {
    $items += @{ label = 'Boot logs saved'; value = ([string]$info.bootLogs.count + ' log(s); PCR 7 model: ' + [string]$info.bootLogs.modelAll) }
    if ([string]$info.bootLogs.modelAll -eq 'mismatch') {
        $warnings += 'The PCR 7 event model did not reproduce every saved boot log; the recovery screen hashes remain usable but the snapshot is worth a second look.'
    }
}
if ($info.bitlocker) {
    $items += @{ label = 'BitLocker'; value = ([string]$info.bitlocker.volumes + ' volume(s), ' + [string]$info.bitlocker.tpmProtectors + ' TPM protector(s), ' + [string]$info.bitlocker.withSealedPolicy + ' with a readable sealed digest') }
}
if ($keys.Count -gt 0) {
    $items += @{ label = 'Recovery key'; value = ($keys[0].Substring(0, 6) + '-... (saved in recovery-keys.txt)'); path = (Join-Path $snapDir 'recovery-keys.txt') }
} else {
    $items += @{ label = 'Recovery key'; value = 'no 48-digit recovery password found on this PC'; tone = 'Muted' }
}
if ($CopyTo) {
    if ($copyError) {
        $items += @{ label = 'Snapshot copy'; value = $copyError; tone = 'DangerFg' }
    } else {
        $items += @{ label = 'Snapshot copy'; value = ($copyDest + ' (' + $copyCount + ' file(s), SHA-256 verified). It holds the recovery keys: keep that drive or share safe.'); path = $copyDest }
    }
}
if ($warnings.Count -gt 0) {
    $ok = $false
    $items += @{ label = 'Warning'; value = ($warnings -join ' '); tone = 'WarningFg' }
}

$summary = 'Snapshot saved: ' + $snapDir
if ($CopyTo -and -not $copyError) { $summary += '; copied to ' + $copyDest }
if ($copyError) { $ok = $false; $summary += '. ' + $copyError }
Write-SbxResult -OutDir $OutDir -Ok $ok -Summary $summary -Items $items
Write-Host ('SNAPSHOT: ' + $snapDir)
if ($CopyTo -and -not $copyError) { Write-Host ('SNAPSHOT COPY: ' + $copyDest) }
Write-Host ('SUMMARY: ' + $summary)
if ($ok) { exit 0 }
exit 2
