$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
function Get-PdhResults {
    if(-not ('TevaPdhV1' -as [type])){Add-Type -Path "$PSScriptRoot/Pdh.cs"}
    foreach($path in @('\Memory\Available Bytes','\System\Processes','\Processor(_Total)\% Processor Time')){[TevaPdhV1]::Probe($path)}
}
function Get-TevaObservation($Context) {
    $codes=@(Get-PdhResults)
    if(@($codes|Where-Object {$_ -notin @('00000000','00000001')}).Count -eq 0){New-TevaObservation 'counters.base' 'Healthy' 'Three native English PDH counters returned valid data' '' @() 'Functional';return}
    $bad=@($codes|Where-Object {$_ -in @('C0000BB8','C0000BB9')})
    if($bad.Count -lt 2){New-TevaObservation 'counters.base' 'Unknown' 'PDH failure not reproduced as broad missing counters' ($codes -join '|');return}
    foreach($n in @('PerfOS','PerfProc')){$p=Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n\Performance";if($p.PSObject.Properties['Disable Performance Counters'] -and $p.'Disable Performance Counters' -ne 0){New-TevaObservation 'counters.base' 'Preserved' 'Explicitly disabled performance counters';return}}
    $source=Join-Path $env:SystemRoot 'System32\PerfStringBackup.INI'
    if(-not (Test-TevaNormalPath $source)){New-TevaObservation 'counters.base' 'Blocked' 'Local counter backup source unavailable';return}
    $hash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    New-TevaObservation 'counters.base' 'Fault' 'Multiple base PDH objects/counters missing; supported rebuild candidate' "$(($codes -join '|'))|$hash" @('counters.rebuild') 'Functional'
}
function Invoke-TevaAction($Context,$Observation,[string]$Method) {
    if($Method -ne 'counters.rebuild'){throw 'Unknown method'}
    $exe=Join-Path $env:SystemRoot 'System32\lodctr.exe';$backup=Join-Path $Context.RunDirectory ('perflib-before-'+[guid]::NewGuid().ToString('N')+'.txt')
    $r=Invoke-TevaProcess $exe @("/s:$backup") -Mutation
    if($r.Code -ne 0 -or -not (Test-Path -LiteralPath $backup -PathType Leaf) -or (Get-Item -LiteralPath $backup).Length -eq 0){return New-TevaActionResult 'Skipped' 'Counter configuration backup failed; no rebuild'}
    Write-TevaJson "$backup.json" @{Schema=1;Machine=$Context.Host.Machine;Hash=(Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash;Operation='lodctr backup';AutomaticRollback=$false}
    $r=Invoke-TevaProcess $exe @('/R') -Mutation -WorkingDirectory (Join-Path $env:SystemRoot 'System32')
    if($r.Code -ne 0){return New-TevaActionResult 'Failed' "Native counter rebuild exit $($r.Code)"}
    New-TevaActionResult 'Executed' 'Counter rebuild returned zero; independent PDH probe required'
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction
