$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
function Get-TevaObservation($Context) {
    $baseOk=$false
    try{$baseOk=@(Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10).Count -gt 0}catch{}
    $exe=Join-Path $env:SystemRoot 'System32\wbem\winmgmt.exe'
    $verify=Invoke-TevaProcess $exe @('/verifyrepository') -TimeoutSeconds 25
    $code=$verify.Code
    if($code -eq 0 -and $baseOk){New-TevaObservation 'wmi.repository' 'Healthy' 'Native consistency check and base CIM query passed' '' @() 'Functional'}
    elseif($code -in @(1358,-2147023538)){
        New-TevaObservation 'wmi.repository' 'Fault' 'Native verification returned ERROR_INTERNAL_DB_CORRUPTION (1358); backup and supported salvage qualify' 'native-db-corrupt' @('wmi.salvage') 'Functional'
    }else{New-TevaObservation 'wmi.repository' 'Unknown' "Native repository check code $code; base query $baseOk; no reset"}
    if($baseOk){New-TevaObservation 'wmi.base' 'Healthy' 'Base CIM query returned' '' @() 'Functional'}else{New-TevaObservation 'wmi.base' 'Unknown' 'Base CIM failed; see native repository verification';return}
    $missing=@();$other=$false
    foreach($class in @('Win32_PerfRawData_PerfOS_Memory','Win32_PerfRawData_PerfOS_System')){
        try{$r=@(Get-CimInstance -ClassName $class -OperationTimeoutSec 10);if(-not $r.Count){$other=$true}}catch{if($_.Exception -is [Microsoft.Management.Infrastructure.CimException] -and [string]$_.Exception.StatusCode -eq 'InvalidClass'){$missing+=$class}else{$other=$true}}
    }
    if($other){New-TevaObservation 'wmi.perf' 'Unknown' 'Performance query failure not isolated to missing class';return}
    if(-not $missing.Count){New-TevaObservation 'wmi.perf' 'Healthy' 'Two raw performance classes returned instances' '' @() 'Functional';return}
    New-TevaObservation 'wmi.perf' 'Fault' 'Base CIM works but raw performance class absent' ($missing -join '|') @('wmi.resync') 'Functional'
}
function Invoke-TevaAction($Context,$Observation,[string]$Method) {
    if($Method -eq 'wmi.salvage'){
        $exe=Join-Path $env:SystemRoot 'System32\wbem\winmgmt.exe'
        $backup=Join-Path $Context.RunDirectory ('wmi-before-'+[guid]::NewGuid().ToString('N')+'.bak')
        $b=Invoke-TevaProcess $exe @('/backup',$backup) -Mutation
        if($b.Code -ne 0 -or -not (Test-Path -LiteralPath $backup -PathType Leaf) -or (Get-Item -LiteralPath $backup).Length -le 0){return New-TevaActionResult 'Skipped' 'Native WMI backup failed; salvage not started'}
        Write-TevaJson "$backup.json" @{Schema=1;Machine=$Context.Host.Machine;Hash=(Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash;AutomaticRollback=$false}
        $r=Invoke-TevaProcess $exe @('/salvagerepository') -Mutation
        if($r.Code -ne 0){return New-TevaActionResult 'Failed' "Repository salvage exit $($r.Code)"}
        return New-TevaActionResult 'Executed' 'Supported salvage returned zero; fresh consistency and CIM tests required'
    }
    if($Method -ne 'wmi.resync'){throw 'Unknown method'}
    $s=Get-TevaScmStatus Winmgmt
    if($s.State -ne 4 -or $s.Pid -le 0){return New-TevaActionResult 'Skipped' 'WMI service PID unavailable'}
    $r=Invoke-TevaProcess (Join-Path $env:SystemRoot 'System32\wbem\winmgmt.exe') @('/resyncperf',[string]$s.Pid) -Mutation
    if($r.Code -ne 0){return New-TevaActionResult 'Failed' "WMI performance registration exit $($r.Code)"}
    New-TevaActionResult 'Executed' 'WMI performance registration requested'
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction
