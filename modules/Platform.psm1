$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
Import-Module "$PSScriptRoot/../core/DiagnosticDepth.psm1" -ErrorAction Stop
function Get-TevaObservation($Context){
    try{$t=Get-Tpm;Get-TevaTpmRestartRow $t;New-TevaObservation 'platform.tpm' $(if($t.TpmPresent -and $t.TpmReady -and -not $t.LockedOut){'Healthy'}else{'Preserved'}) 'TPM readiness sampled; no protector or firmware changes' '' @() 'Configuration'}catch{New-TevaObservation 'platform.tpm' 'Unknown' 'TPM state unavailable';Get-TevaTpmRestartRow $null}
    try{$r=Invoke-TevaProcess (Join-Path $env:SystemRoot 'System32\reagentc.exe') @('/info') -TimeoutSeconds 15;New-TevaObservation 'platform.winre' $(if($r.Code -eq 0){'Healthy'}else{'Unknown'}) 'Recovery configuration query only; enabled status and boot behavior not established' '' @() 'Observation'}catch{New-TevaObservation 'platform.winre' 'Unknown' 'Recovery query unavailable'}
    try{$p=@(Get-PnpDevice -PresentOnly|Where-Object Status -ne 'OK');foreach($d in $p){$id='platform.device.'+(Get-TevaHash $d.InstanceId).Substring(0,16);$code=(Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName DEVPKEY_Device_ProblemCode -ErrorAction Stop).Data;New-TevaObservation $id $(if($code -eq 22){'Preserved'}else{'Blocked'}) "Current PnP problem code $code; no arbitrary driver or device enabling"}}catch{New-TevaObservation 'platform.pnp' 'Unknown' 'Device status unavailable'}
    foreach($name in @('vmcompute','hns','LxssManager','WslService','tailscaled')){try{$s=Get-TevaService $name;if($s){New-TevaObservation "platform.$name" 'Preserved' "Service $($s.Status); feature intent and owned network topology not established"}}catch{}}
}
Export-ModuleMember -Function Get-TevaObservation
