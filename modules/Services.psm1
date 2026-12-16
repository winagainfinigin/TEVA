$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1" -ErrorAction Stop
$names=@('RpcSs','DcomLaunch','RpcEptMapper','EventLog','Winmgmt','Schedule','BFE','MpsSvc','Dnscache','WSearch','CryptSvc','Dhcp','BITS','wuauserv','LanmanWorkstation','LanmanServer','XboxService','GameInputSvc','MapsBroker')
function Get-QualifiedServiceDependencies($Service){
    $result=@()
    foreach($name in @($Service.Dependencies)){
        if($name -notin $names -or $name -in @('XboxService','GameInputSvc','MapsBroker')){return @()}
        $d=Get-TevaService $name
        if(-not $d -or $d.Status -ne 'Stopped' -or $d.Start -notin @(2,3) -or $d.Trigger -or (Test-TevaPerUserType $d.Type) -or $d.Dependencies.Count -or -not (Test-TevaServiceImage $d) -or -not (Test-TevaTrustedDirectory ([IO.Path]::GetDirectoryName($d.Exe)))){return @()}
        $result+=$d
    }
    return $result
}
Import-Module "$PSScriptRoot/../core/DiagnosticDepth.psm1" -ErrorAction Stop
function Get-TevaObservation($Context) {
    if($Context.PSObject.Properties['ObserveTransitions'] -and $Context.ObserveTransitions){try{Get-TevaServiceTransitionRows}catch{New-TevaObservation 'service-transition.coverage' 'Unknown' 'Transition inventory unavailable'}}
    foreach ($name in @($names+@(Get-Service|Where-Object {$_.StartType -eq 'Automatic' -and $_.Name -match '^[A-Za-z0-9_.-]+$'}|ForEach-Object Name)|Sort-Object -Unique)) {
        $id="service.$name"
        try {
            # Per-user instances are lifecycle managed; the SCM type is authoritative, not a suffix guess.
            $native=$null;try{$native=Get-TevaScmStatus $name}catch{}
            if(-not $native){
                try{$regType=Get-ItemPropertyValue -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Type -ErrorAction Stop;if(Test-TevaPerUserType $regType){New-TevaObservation $id 'Unknown' 'Per-user lifecycle instance: SCM access unavailable; not an automatic-service repair target';continue}}catch{}
            }
            if($native -and (Test-TevaPerUserType $native.Type)){
                New-TevaObservation $id $(if($native.State -eq 4){'Healthy'}else{'Preserved'}) "Per-user service instance; SCM state $($native.State), exit $($native.ExitCode); session lifecycle preserved" '' @() 'Runtime';continue
            }
            $s=Get-TevaService $name
            if (-not $s) {New-TevaObservation $id 'Absent' 'Service absent or inaccessible; no installation guessed';continue}
            $fp=$s.Identity; $data=[pscustomobject]@{Dependencies=$s.Dependencies;AllDependencies=$s.AllDependencies;Start=$s.Start;Status=$s.Status;ConfigIdentity=$s.ConfigIdentity}
            if ($s.Status -eq 'Running') {New-TevaObservation $id 'Healthy' 'SCM runtime running' $fp @() 'Runtime' $data;continue}
            if ($s.Start -ne 2 -or $s.Trigger) {New-TevaObservation $id 'Preserved' 'Not unconditional automatic service; preserve start intent' $fp @() 'Configuration' $data;continue}
            if ($s.Status -ne 'Stopped') {New-TevaObservation $id 'Unknown' 'Pending or paused service; no forced restart' $fp @() 'Runtime' $data;continue}
            $err=0;$specific=0
            try {$c=Get-TevaScmStatus $name;$err=[uint32]$c.ExitCode;$specific=[uint32]$c.Specific}catch{New-TevaObservation $id 'Unknown' 'SCM exit status unavailable';continue}
            if ($s.Delayed -ne 0 -and ($err -eq 0 -or ([DateTime]::UtcNow - [datetime]$Context.Host.BootEstimateUtc).TotalMinutes -lt 5)) {New-TevaObservation $id 'Preserved' 'Delayed automatic service without confirmed failure or still in boot grace period' $fp @() 'Configuration' $data;continue}
            $specificCode=Get-TevaCodeInfo $specific 'HRESULT'
            if ($name -eq 'MapsBroker') {
                $data|Add-Member NoteProperty RetirementCandidate ([bool]($Context.Host.Build -ge 26100 -and $err -eq 50))
                $svc=Get-Service -Name MapsBroker
                if ($Context.Options.AllowRetiredMapsMitigation -and $Context.Host.Build -ge 26100 -and (Test-TevaOperationPolicy $Context.Host 'Services') -and $err -eq 50 -and $s.Delayed -eq 0 -and -not @($svc.DependentServices).Count -and (Test-TevaServiceImage $s)) {
                    New-TevaObservation $id 'Fault' 'Retired Maps service mitigation explicitly authorized; preserve demand start' "$fp|50" @('maps.manual') 'Configuration' $data
                } else {New-TevaObservation $id 'Blocked' "Stopped automatic MapsBroker; code $err; build $($Context.Host.Build); platform deprecation documented; service-specific retirement and cause not established" $fp @() 'Runtime' $data}
                continue
            }
            if ($name -in @('XboxService','GameInputSvc') -and $err) {New-TevaObservation $id 'Blocked' "Stopped automatic input service; codes $err/$specific ($($specificCode.Hex), $($specificCode.Category)); exact owner recovery assessed by Installer" $fp @() 'Runtime' $data;continue}
            if ($name -notin $names -or $name -in @('XboxService','GameInputSvc')){New-TevaObservation $id $(if($err){'Blocked'}else{'Preserved'}) "Unconditional automatic service stopped; SCM codes $err/$specific; generic installed owner recovery assessed separately" $fp @() 'Runtime' $data;continue}
            if (-not (Test-TevaServiceImage $s)) {New-TevaObservation $id 'Blocked' 'Service executable or DLL could not be verified as Microsoft signed' $fp @() 'Runtime' $data;continue}
            if ($s.Dependencies.Count) {
                $qualified=@()
                if($err -eq 1068){$qualified=@(Get-QualifiedServiceDependencies $s)}
                if($qualified.Count -eq $s.Dependencies.Count){
                    $data|Add-Member NoteProperty QualifiedDependencies @($qualified|ForEach-Object Name)
                    $dependencyIdentity=@($qualified|ForEach-Object Identity|Sort-Object) -join '|'
                    New-TevaObservation $id 'Fault' 'SCM dependency failure 1068; all stopped direct dependencies are enabled, signed inbox services with their own dependencies running' "$fp|1068|$dependencyIdentity|$(@($s.AllDependencies|Sort-Object) -join ',')" @('service.dependency-start') 'Runtime' $data
                }else{New-TevaObservation $id 'Blocked' 'Required service not running; complete safe dependency chain not established' $fp @() 'Runtime' $data}
                continue
            }
            New-TevaObservation $id 'Fault' 'Signed inbox unconditional automatic service stopped' $fp @('service.start') 'Runtime' $data
        } catch {New-TevaObservation $id 'Unknown' ('Service probe error '+$_.Exception.HResult)}
    }
}
function Invoke-TevaAction($Context,$Observation,[string]$Method) {
    if ($Method -eq 'maps.manual' -and $Observation.Id -eq 'service.MapsBroker') {
        Set-Service -Name MapsBroker -StartupType Manual -ErrorAction Stop
        return New-TevaActionResult 'MitigationExecuted' 'MapsBroker changed to demand start; not functionality repair'
    }
    if ($Method -notin @('service.start','service.dependency-start') -or $Observation.Id -notlike 'service.*') {throw 'Unknown method'}
    $name=$Observation.Id.Substring(8)
    if ($name -notin $names -or $name -in @('XboxService','GameInputSvc')) {throw 'Unknown service'}
    try {
        if($Method -eq 'service.dependency-start'){
            $parent=Get-TevaService $name
            if(-not $parent -or $parent.Start -ne 2 -or $parent.Trigger -or $parent.Status -ne 'Stopped' -or -not (Test-TevaServiceImage $parent) -or (Get-TevaScmStatus $name).ExitCode -ne 1068){return New-TevaActionResult 'Skipped' 'Parent service conditions changed'}
            $deps=@(Get-QualifiedServiceDependencies $parent)
            if(-not $deps.Count -or $deps.Count -ne $parent.Dependencies.Count -or (@($deps|ForEach-Object Name|Sort-Object) -join '|') -ne (@($Observation.Data.QualifiedDependencies|Sort-Object) -join '|')){return New-TevaActionResult 'Skipped' 'Dependency chain changed'}
            foreach($d in $deps){Start-Service -Name $d.Name -ErrorAction Stop;$controller=Get-Service -Name $d.Name;$controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(20))}
            $parent=Get-TevaService $name
            if($parent.Dependencies.Count -or $parent.Start -ne 2 -or -not (Test-TevaServiceImage $parent)){return New-TevaActionResult 'Failed' 'Dependency starts attempted; parent prerequisites not established'}
        }
        Start-Service -Name $name -ErrorAction Stop
        $svc=Get-Service -Name $name;$svc.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(25))
        Start-Sleep -Seconds 5
    }catch{return New-TevaActionResult 'Failed' ('Service start or wait error '+$_.Exception.HResult)}
    New-TevaActionResult 'Executed' 'Start requested; independent SCM probe follows'
}
function Undo-TevaMapsMitigation($Entry){
    if($Entry.Method -ne 'maps.manual' -or $Entry.Issue -ne 'service.MapsBroker' -or $Entry.State -ne 'Mitigated'){throw 'Not a verified framework-owned mitigation'}
    $s=Get-TevaService 'MapsBroker'
    if(-not $s -or $s.Start -ne 3 -or $s.Status -ne 'Stopped' -or $s.ConfigIdentity -ne $Entry.Data.ConfigIdentity -or -not (Test-TevaServiceImage $s)){return New-TevaActionResult 'Skipped' 'Rollback conflict: current service configuration or runtime differs'}
    Set-Service -Name MapsBroker -StartupType Automatic -ErrorAction Stop
    return New-TevaActionResult 'Executed' 'Restored original automatic startup configuration; independent readback follows'
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction,Undo-TevaMapsMitigation
