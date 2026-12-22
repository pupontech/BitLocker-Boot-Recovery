# SPDX-License-Identifier: MIT
# Sbx.Common.ps1 - shared helpers for the BitLocker Boot Recovery step scripts.
# Dot-source from a script in this folder:  . (Join-Path $PSScriptRoot 'Sbx.Common.ps1')
# Pure ASCII, Windows PowerShell 5.1.

Set-StrictMode -Version 2.0

function Get-SbxToolRoot {
    return (Split-Path -Parent $PSScriptRoot)
}

function Get-SbxExePath {
    return (Join-Path (Get-SbxToolRoot) 'bin\sbx.exe')
}

function Get-SbxVersionText {
    $p = Join-Path (Get-SbxToolRoot) 'VERSION'
    if (Test-Path -LiteralPath $p -PathType Leaf) {
        return ([IO.File]::ReadAllText($p).Trim())
    }
    return '0.0.0'
}

function ConvertTo-SbxLines {
    param($Object)
    $s = [string]$Object
    return $s
}

# Runs sbx.exe with the given arguments; prints every output line as it arrives,
# keeps the lines, and appends them to -LogPath when given. Never throws on a
# non-zero exit code: the caller decides what the code means.
function Invoke-Sbx {
    param(
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [string]$LogPath = ''
    )
    $exe = Get-SbxExePath
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw ('sbx.exe is missing from ' + $exe + '. Restore the bin folder of the tool.')
    }
    $lines = New-Object System.Collections.ArrayList
    # With 'Stop', Windows PowerShell 5.1 turns the first redirected stderr line of
    # a native program into a terminating error, so use 'Continue' for this call.
    $savedPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $exe @Arguments 2>&1 | ForEach-Object {
            # TargetObject holds the raw stderr text; an empty line would otherwise
            # be shown as the exception type name.
            if ($_ -is [System.Management.Automation.ErrorRecord] -and $_.TargetObject -is [string]) {
                $line = [string]$_.TargetObject
            } else {
                $line = [string]$_
            }
            [void]$lines.Add($line)
            Write-Host $line
        }
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $savedPreference
    }
    if ($LogPath) {
        try {
            $header = '# sbx ' + ($Arguments -join ' ') + '  (exit ' + $rc + ')'
            [IO.File]::AppendAllLines($LogPath, [string[]]@($header), (New-Object System.Text.UTF8Encoding($false)))
            if ($lines.Count -gt 0) {
                [IO.File]::AppendAllLines($LogPath, [string[]]$lines.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
            }
        } catch {
            Write-Host ('WARNING: could not write the log ' + $LogPath + ': ' + $_.Exception.Message)
        }
    }
    return [pscustomobject]@{ ExitCode = $rc; Lines = $lines.ToArray(); Text = ($lines -join "`n") }
}

# Finds "KEY: value" in captured sbx output; returns the value or ''.
function Get-SbxTaggedValue {
    param([string[]]$Lines, [string]$Key)
    $prefix = $Key + ':'
    foreach ($l in @($Lines)) {
        $s = [string]$l
        if ($s.StartsWith($prefix)) {
            return $s.Substring($prefix.Length).Trim()
        }
    }
    return ''
}

function Read-SbxJsonFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try {
        $text = [IO.File]::ReadAllText($Path)
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        return ($text | ConvertFrom-Json)
    } catch {
        return $null
    }
}

# Writes <OutDir>\result.json. Items are hashtables with label, value and optional path.
function Write-SbxResult {
    param(
        [Parameter(Mandatory = $true)][string]$OutDir,
        [bool]$Ok,
        [string]$Summary,
        [object[]]$Items = @()
    )
    if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $OutDir -Force
    }
    $list = New-Object System.Collections.ArrayList
    foreach ($it in @($Items)) {
        if ($null -eq $it) { continue }
        $rec = [ordered]@{ label = [string]$it['label']; value = [string]$it['value'] }
        if ($it.ContainsKey('path') -and $it['path']) { $rec['path'] = [string]$it['path'] }
        if ($it.ContainsKey('tone') -and $it['tone']) { $rec['tone'] = [string]$it['tone'] }
        [void]$list.Add($rec)
    }
    $doc = [ordered]@{
        ok      = $Ok
        summary = $Summary
        items   = @($list.ToArray())
        at      = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    $json = $doc | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText((Join-Path $OutDir 'result.json'), $json, (New-Object System.Text.UTF8Encoding($false)))
}

# Cleans a typed or pasted folder path: trims whitespace and surrounding quotes and
# strips trailing slashes. Windows PowerShell 5.1 does not escape a trailing
# backslash when it quotes a native argument, so 'C:\my case\' would swallow the
# arguments after it. A drive root stays 'C:\'. Returns '' for empty input.
function ConvertTo-SbxPath {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $t = $Text.Trim().Trim('"').Trim()
    $p = $t.TrimEnd('\', '/')
    if ($p -match '^[A-Za-z]:$') { return ($p + '\') }
    if (-not $p -and $t) { return '\' }
    return $p
}

# Normalises "e", "E:", "e:\" to "E". Returns '' for anything that is not a drive letter.
function ConvertTo-SbxDriveLetter {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $t = $Text.Trim().Trim('"').TrimEnd('\', '/')
    if ($t -match '^([A-Za-z]):?$') { return $Matches[1].ToUpperInvariant() }
    return ''
}

# Reads a property of a JSON object without tripping strict mode when Go
# omitted an empty optional field.
function Get-SbxProp {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

function Write-SbxHtmlEncoded {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

# Decides whether a drive letter may receive the recovery files: never the Windows system
# drive; a removable drive (Windows drive type 2) is accepted; a fixed-type drive only when
# Storage reports its disk on the USB bus and not as a system or boot disk (large flash
# drives and USB SSDs report as fixed). Without the Storage cmdlets only type 2 passes.
# Returns Ok, Message, VolumeName, FreeBytes and How (removable or usb-bus).
function Test-SbxUsbDrive {
    param([Parameter(Mandatory = $true)][string]$Letter)
    $r = [ordered]@{ Ok = $false; Message = ''; VolumeName = ''; FreeBytes = [int64]-1; How = '' }
    $systemLetter = ([string]$env:SystemDrive).TrimEnd(':').ToUpperInvariant()
    if ($Letter -eq $systemLetter) {
        $r.Message = 'Refusing to write to the Windows system drive (' + $Letter + ':). Choose the USB drive letter.'
        return [pscustomobject]$r
    }
    try {
        $ld = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='" + $Letter + ":'") -ErrorAction Stop
    } catch { $ld = $null }
    if ($null -eq $ld) {
        $r.Message = 'Windows does not report drive ' + $Letter + ': as a local disk.'
        return [pscustomobject]$r
    }
    $r.VolumeName = [string]$ld.VolumeName
    if ($null -ne $ld.FreeSpace) { $r.FreeBytes = [int64]$ld.FreeSpace }
    try {
        $psd = Get-PSDrive -Name $Letter -PSProvider FileSystem -ErrorAction Stop
        if ($null -ne $psd.Free) { $r.FreeBytes = [int64]$psd.Free }
    } catch { }
    $driveType = [int]$ld.DriveType
    if ($driveType -eq 2) {
        $r.Ok = $true; $r.How = 'removable'
        return [pscustomobject]$r
    }
    $bus = ''
    $disk = $null
    try {
        $part = Get-Partition -DriveLetter $Letter -ErrorAction Stop
        $disk = $part | Get-Disk -ErrorAction Stop
        $bus = [string]$disk.BusType
    } catch { $disk = $null }
    if ($null -eq $disk) {
        $r.Message = 'Drive ' + $Letter + ': is not a removable USB or SD drive (Windows drive type ' + $driveType + ') and its bus type could not be read. Use a USB flash drive or SD card.'
        return [pscustomobject]$r
    }
    if ($bus -ne 'USB') {
        $r.Message = 'Drive ' + $Letter + ': is an internal disk (bus type ' + $bus + ', Windows drive type ' + $driveType + '), not a USB drive. Use a USB flash drive, USB SSD or SD card.'
        return [pscustomobject]$r
    }
    if ([bool]$disk.IsSystem -or [bool]$disk.IsBoot) {
        $r.Message = 'Drive ' + $Letter + ': is on the disk Windows is running from. Choose another USB drive.'
        return [pscustomobject]$r
    }
    $r.Ok = $true; $r.How = 'usb-bus'
    return [pscustomobject]$r
}

# Refusal text when a drive has less free space than NeedBytes, '' when it has enough or the
# free space is unknown (FreeBytes below 0).
function Get-SbxSpaceProblem {
    param([string]$Letter, [int64]$FreeBytes, [int64]$NeedBytes)
    if ($FreeBytes -lt 0 -or $FreeBytes -ge $NeedBytes) { return '' }
    $mb = { param($b) ([math]::Round(([double]$b) / 1MB, 1)).ToString([Globalization.CultureInfo]::InvariantCulture) + ' MB' }
    return ('Drive ' + $Letter + ': has ' + (& $mb $FreeBytes) + ' free but the files need ' + (& $mb $NeedBytes) + '. Free some space on the USB drive or use a larger one.')
}
