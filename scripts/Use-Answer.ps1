# SPDX-License-Identifier: MIT
# Use-Answer.ps1 - a tiny partner for Asks in gui\steps.json.
# The window collects each answer in a dialog before the call that names the
# Ask; this call only records the answer in the console and the run log so the
# operator sees what was entered. It changes nothing and writes no result.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$Name,
    [string]$Value = ''
)
if ([string]::IsNullOrWhiteSpace($Value)) {
    Write-Host ($Name + ': (left empty)')
} else {
    Write-Host ($Name + ': ' + $Value)
}
exit 0
