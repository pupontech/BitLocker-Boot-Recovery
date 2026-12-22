# SPDX-License-Identifier: MIT
Set-StrictMode -Version 2.0

# Summary hook: the finish panel reads {RunRoot}\result.json written by the step
# script (label / value / optional path / optional tone) and turns it into rows.
Register-GuiHook -Name 'Summary' -Script {
    param($Session)
    $out = @()
    if (-not $Session.RunRoot) {
        return @(@{ Label = 'Result'; Value = 'This mode keeps no run folder.'; Tone = 'Muted' })
    }
    $path = Join-Path $Session.RunRoot 'result.json'
    $r = Read-GuiJson -Path $path
    if (-not $r.Ok) {
        return @(@{ Label = 'Result'; Value = 'no result was written (' + $r.Error + ')'; Tone = 'Muted' })
    }
    foreach ($it in @(ConvertTo-GuiItems (Get-GuiProp $r.Data 'items' $null))) {
        if ($null -eq $it) { continue }
        $label = [string](Get-GuiProp $it 'label' '')
        $value = [string](Get-GuiProp $it 'value' '')
        $p = [string](Get-GuiProp $it 'path' '')
        $tone = [string](Get-GuiProp $it 'tone' 'Foreground')
        $exists = ($p -and (Test-Path -LiteralPath $p))
        if ($exists) {
            $out += @{ Label = $label; Value = $value; Path = $p; Tone = $tone }
        } else {
            $out += @{ Label = $label; Value = $value; Tone = $tone }
        }
    }
    if ($out.Count -eq 0) {
        $out += @{ Label = 'Summary'; Value = [string](Get-GuiProp $r.Data 'summary' 'The step finished.') }
    }
    return $out
}
