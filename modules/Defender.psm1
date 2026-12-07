$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
function Get-TevaObservation($Context) {
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {New-TevaObservation 'defender.signatures' 'Absent' 'Defender cmdlets unavailable';return}
    $s=Get-MpComputerStatus
    if (-not $s.AntivirusEnabled -or $s.AMRunningMode -ne 'Normal') {New-TevaObservation 'defender.signatures' 'Preserved' 'Not active normal-mode Defender; preserve security provider';return}
    if ([uint32]$s.AntivirusSignatureAge -le 2) {New-TevaObservation 'defender.signatures' 'Healthy' 'Active Defender signatures at most two days old' '' @() 'Configuration';return}
    if ($s.AntivirusSignatureAge -eq 65535) {New-TevaObservation 'defender.signatures' 'Unknown' 'Signature timestamp unavailable';return}
    $methods=@('defender.update')
    $pref=Get-MpPreference
    # Explicit MMPC fallback only if policy/configuration already permits that source.
    if ([string]$pref.SignatureFallbackOrder -match '(?i)(^|\|)\s*MMPC\s*($|\|)') {$methods+='defender.fallback'}
    New-TevaObservation 'defender.signatures' 'Fault' 'Active Defender signatures older than two days' "$($s.AntivirusSignatureVersion)|$($pref.SignatureFallbackOrder)" $methods 'Configuration'
}
function Invoke-TevaAction($Context,$Observation,[string]$Method) {
    try {
        if ($Method -eq 'defender.update') {Update-MpSignature -ErrorAction Stop | Out-Null}
        elseif ($Method -eq 'defender.fallback') {Update-MpSignature -UpdateSource MMPC -ErrorAction Stop | Out-Null}
        else {throw 'Unknown method'}
    } catch {return New-TevaActionResult 'Failed' ('Signature update API error '+$_.Exception.HResult)}
    New-TevaActionResult 'Executed' 'Signature update invoked; age independently checked'
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction
