# SPDX-License-Identifier: MIT
# New-RecoveryUsb.ps1 - write the collector payload onto a removable USB drive.
# The USB then boots nothing: on the locked PC the technician opens WinRE's
# command prompt, runs collect.cmd from this drive, and the evidence folder
# lands back on the same drive.
# Exit codes: 0 written and verified; 3 declined; 1 error.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$Drive
)
. (Join-Path $PSScriptRoot 'Sbx.Common.ps1')
$ErrorActionPreference = 'Stop'

$letter = ConvertTo-SbxDriveLetter $Drive
if (-not $letter) {
    $msg = 'Enter the USB drive letter as a single letter, for example E.'
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 1
}
$root = $letter + ':\'
if (-not (Test-Path -LiteralPath $root -PathType Container)) {
    $msg = 'Drive ' + $letter + ': is not mounted. Plug the USB drive in and check the letter in File Explorer.'
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 1
}
$drv = Test-SbxUsbDrive -Letter $letter
if (-not $drv.Ok) {
    $msg = $drv.Message
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 1
}
if ($drv.How -eq 'usb-bus') { Write-Host ('Drive ' + $letter + ': reports as a fixed disk on the USB bus (large flash drive or USB SSD); accepted.') }

$toolRoot = Get-SbxToolRoot
$files = @(
    @{ src = (Join-Path $toolRoot 'bin\sbx.exe'); dst = 'sbx.exe' },
    @{ src = (Join-Path $toolRoot 'usb\collect.cmd'); dst = 'collect.cmd' },
    @{ src = (Join-Path $toolRoot 'usb\README.txt'); dst = 'README.txt' },
    @{ src = (Join-Path $toolRoot 'VERSION'); dst = 'VERSION.txt' }
)
foreach ($f in $files) {
    if (-not (Test-Path -LiteralPath $f.src -PathType Leaf)) {
        $msg = 'A tool file is missing: ' + $f.src
        Write-Host ('ERROR: ' + $msg)
        Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
        exit 1
    }
}

[int64]$needBytes = 1MB
foreach ($f in $files) { $needBytes += (Get-Item -LiteralPath $f.src).Length }
$spaceMsg = Get-SbxSpaceProblem -Letter $letter -FreeBytes $drv.FreeBytes -NeedBytes $needBytes
if ($spaceMsg) {
    Write-Host ('ERROR: ' + $spaceMsg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $spaceMsg
    exit 1
}

$target = Join-Path $root 'BitLockerBootRecovery'
Write-Host ('About to write the recovery USB files to drive ' + $letter + ': (' + ($drv.VolumeName) + ') folder ' + $target)
Write-Host 'Type WRITE to write the recovery USB files:' -NoNewline
$typed = Read-Host
if ($typed -cne 'WRITE') {
    Write-Host 'Not written.'
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary 'Declined - nothing was written to the USB drive.'
    exit 3
}

$null = New-Item -ItemType Directory -Path $target -Force
$written = @()
foreach ($f in $files) {
    $dstPath = Join-Path $target $f.dst
    Copy-Item -LiteralPath $f.src -Destination $dstPath -Force
    $h1 = (Get-FileHash -LiteralPath $f.src -Algorithm SHA256).Hash
    $h2 = (Get-FileHash -LiteralPath $dstPath -Algorithm SHA256).Hash
    if ($h1 -ne $h2) {
        $msg = 'The copy of ' + $f.dst + ' on the USB drive does not match the source file.'
        Write-Host ('ERROR: ' + $msg)
        Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
        exit 1
    }
    $written += $f.dst
}

$items = @(
    @{ label = 'Recovery USB'; value = $target; path = $target },
    @{ label = 'Files written'; value = ($written -join ', ') },
    @{ label = 'How to use it'; value = 'Boot the locked PC into WinRE (Troubleshoot > Command Prompt, or Shift+F10 on a Windows install USB), then run ' + $letter + ':\BitLockerBootRecovery\collect.cmd' }
)
$summary = 'Recovery USB ready at ' + $target
Write-SbxResult -OutDir $OutDir -Ok $true -Summary $summary -Items $items
Write-Host ('USB: ' + $target)
exit 0
