$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
Import-Module "$PSScriptRoot/../core/DiagnosticDepth.psm1" -ErrorAction Stop
function Get-TevaObservation($Context){
    $t=$null
    try{$t=Get-Tpm -ErrorAction Stop}catch{}
    if($t){
        $evidence=$null
        if($t.TpmPresent -eq $true){
            $cim=$null
            try{$instances=@(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftTpm' -ClassName Win32_Tpm -OperationTimeoutSec 5 -ErrorAction Stop);if($instances.Count -eq 1){$cim=$instances[0]}}catch{}
            $query={param($method) if(-not $cim){throw 'TPM CIM instance unavailable'};Invoke-CimMethod -InputObject $cim -MethodName $method -OperationTimeoutSec 5 -ErrorAction Stop}.GetNewClosure()
            $tool={Invoke-TevaProcess (Join-Path $env:SystemRoot 'System32/tpmtool.exe') @('getdeviceinformation') -TimeoutSeconds 8}
            try{$evidence=Get-TevaTpmEvidence $query $tool}catch{}
        }
        Get-TevaTpmRestartRow $t $evidence
        New-TevaObservation 'platform.tpm' $(if($t.TpmPresent -and $t.TpmReady -and -not $t.LockedOut){'Healthy'}else{'Preserved'}) 'Basic TPM readiness sampled separately; no protector or firmware changes; see TPM restart evidence' '' @() 'Configuration'
    }else{New-TevaObservation 'platform.tpm' 'Unknown' 'TPM state unavailable';Get-TevaTpmRestartRow $null}
    try{$r=Invoke-TevaProcess (Join-Path $env:SystemRoot 'System32\reagentc.exe') @('/info') -TimeoutSeconds 15;New-TevaObservation 'platform.winre' $(if($r.Code -eq 0){'Healthy'}else{'Unknown'}) 'Recovery configuration query only; enabled status and boot behavior not established' '' @() 'Observation'}catch{New-TevaObservation 'platform.winre' 'Unknown' 'Recovery query unavailable'}
    try{$p=@(Get-PnpDevice -PresentOnly|Where-Object Status -ne 'OK');foreach($d in $p){$id='platform.device.'+(Get-TevaHash $d.InstanceId).Substring(0,16);$code=(Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName DEVPKEY_Device_ProblemCode -ErrorAction Stop).Data;New-TevaObservation $id $(if($code -eq 22){'Preserved'}else{'Blocked'}) "Current PnP problem code $code; no arbitrary driver or device enabling"}}catch{New-TevaObservation 'platform.pnp' 'Unknown' 'Device status unavailable'}
    foreach($name in @('vmcompute','hns','LxssManager','WslService','tailscaled')){try{$s=Get-TevaService $name;if($s){New-TevaObservation "platform.$name" 'Preserved' "Service $($s.Status); feature intent and owned network topology not established"}}catch{}}
}
Export-ModuleMember -Function Get-TevaObservation
