# SPDX-License-Identifier: MIT
# Copy-KitToUsb.ps1 - copy a built recovery kit folder onto a removable USB drive.
# The kit (numbered update files, plan.json, start/target bytes, sbx.exe,
# apply.cmd and verify.cmd) is self-contained, so the locked PC needs only this
# one folder on the USB drive.
# Exit codes: 0 copied and verified; 3 declined; 1 error.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$KitDir,
    [Parameter(Mandatory = $true)][string]$Drive
)
. (Join-Path $PSScriptRoot 'Sbx.Common.ps1')
$ErrorActionPreference = 'Stop'

$kit = ConvertTo-SbxPath $KitDir
if (-not (Test-Path -LiteralPath $kit -PathType Container)) {
    $msg = 'The kit folder does not exist: ' + $kit
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 1
}
if (-not (Test-Path -LiteralPath (Join-Path $kit 'plan.json') -PathType Leaf)) {
    $msg = 'That folder has no plan.json, so it is not a recovery kit. Run the Analyze mode first and use its kit folder.'
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 1
}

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

$kitFiles = @(Get-ChildItem -LiteralPath $kit -File)
[int64]$needBytes = 1MB
foreach ($f in $kitFiles) { $needBytes += $f.Length }
$spaceMsg = Get-SbxSpaceProblem -Letter $letter -FreeBytes $drv.FreeBytes -NeedBytes $needBytes
if ($spaceMsg) {
    Write-Host ('ERROR: ' + $spaceMsg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $spaceMsg
    exit 1
}

$destName = 'BitLockerRecoveryKit'
if (Test-Path -LiteralPath (Join-Path $root $destName)) {
    $destName = 'BitLockerRecoveryKit-' + (Get-Date).ToString('yyyyMMdd-HHmmss')
}
$dest = Join-Path $root $destName

# Refuse a kit whose steps fail the signature / integrity check before writing anything.
Write-Host 'Checking the kit (kit-check)...'
$pre = Invoke-Sbx -Arguments @('kit-check', '--kit', $kit)
if ($pre.ExitCode -ne 0) {
    $msg = 'kit-check refused this kit; nothing was copied to the USB drive. ' + (($pre.Text -replace '\s+', ' ').Trim())
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 1
}

Write-Host ('About to copy the recovery kit from ' + $kit + ' to drive ' + $letter + ': folder ' + $dest)
Write-Host 'Type WRITE to copy the recovery kit to the USB drive:' -NoNewline
$typed = Read-Host
if ($typed -cne 'WRITE') {
    Write-Host 'Not copied.'
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary 'Declined - nothing was written to the USB drive.'
    exit 3
}

$null = New-Item -ItemType Directory -Path $dest -Force
$copied = 0
foreach ($f in $kitFiles) {
    $dstPath = Join-Path $dest $f.Name
    Copy-Item -LiteralPath $f.FullName -Destination $dstPath -Force
    $h1 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    $h2 = (Get-FileHash -LiteralPath $dstPath -Algorithm SHA256).Hash
    if ($h1 -ne $h2) {
        $msg = 'The copy of ' + $f.Name + ' on the USB drive does not match the kit file.'
        Write-Host ('ERROR: ' + $msg)
        Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
        exit 1
    }
    $copied++
}

# Check the copy on the USB drive itself before reporting success.
Write-Host 'Checking the copied kit on the USB drive (kit-check)...'
$post = Invoke-Sbx -Arguments @('kit-check', '--kit', $dest)
if ($post.ExitCode -ne 0) {
    $msg = 'kit-check failed on the copied kit on the USB drive; do not use it. ' + (($post.Text -replace '\s+', ' ').Trim())
    Write-Host ('ERROR: ' + $msg)
    Write-SbxResult -OutDir $OutDir -Ok $false -Summary $msg
    exit 1
}

$items = @(
    @{ label = 'Recovery kit on USB'; value = $dest; path = $dest },
    @{ label = 'Files copied'; value = ([string]$copied + ' files, hashes verified') },
    @{ label = 'How to use it'; value = 'On the locked PC open WinRE Command Prompt and run ' + $dest + '\apply.cmd, reboot, then run verify.cmd' }
)
$summary = 'Recovery kit copied to ' + $dest + ' (' + $copied + ' files)'
Write-SbxResult -OutDir $OutDir -Ok $true -Summary $summary -Items $items
Write-Host ('USB: ' + $dest)
exit 0
