$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
function Get-TevaModuleOrder($Modules){
    $done=@{};$ordered=@();$names=@($Modules|ForEach-Object Name)
    if(@($names|Sort-Object -Unique).Count -ne $names.Count){throw 'Duplicate module'}
    foreach($m in $Modules){if($m.Name -notmatch '^[A-Za-z]+$'){throw 'Invalid module name'};foreach($d in @($m.Depends)){if($d -notin $names){throw 'Unknown dependency'}}}
    while($ordered.Count -lt $Modules.Count){
        $ready=@($Modules|Where-Object {$m=$_;-not $done.ContainsKey($m.Name) -and @($m.Depends|Where-Object {-not $done.ContainsKey($_)}).Count -eq 0})
        if(-not $ready.Count){throw 'Module dependency cycle'}
        foreach($m in $ready){$ordered+=$m;$done[$m.Name]=$true}
    }
    return $ordered
}
function Get-TevaAttemptKey($HostState,$Row,$Definition,$DependencyFingerprint=''){
    Get-TevaHash "schema1|$($Definition.Version)|$($HostState.Machine)|$($HostState.Build)|$($HostState.UBR)|$($Row.Id)|$($Definition.Id)|$($Row.Fingerprint)|$DependencyFingerprint"
}
function Get-TevaPlan($HostState,$Rows,$Definitions,$Options,$Ledger,$Used){
    $map=@{};foreach($r in $Rows){$map[$r.Id]=$r}
    foreach($r in $Rows){
        if($r.State -notin @('Fault','Blocked','Unknown')){continue}
        if($Options.Target -and $r.Module -notin @($Options.Target)){continue}
        $pending=@($Ledger.Values|Where-Object {$_.Issue -eq $r.Id -and $_.State -in @('Pending','Interrupted','RebootPending','VerificationUnknown','RollbackPending','RollbackConflict')})
        if($pending.Count){[pscustomobject]@{Issue=$r.Id;Module=$r.Module;Method='';Disposition='ReconcileRequired';Key='';Observation=$r};continue}
        if($r.State -ne 'Fault' -or -not @($r.Methods).Count){[pscustomobject]@{Issue=$r.Id;Module=$r.Module;Method='';Disposition='Unresolved_NoEligibleMethod';Key='';Observation=$r};continue}
        foreach($method in @($r.Methods)){
            $d=@($Definitions|Where-Object {$_.Id -eq $method -and $_.Module -eq $r.Module})
            if($d.Count -ne 1){throw "Unknown or duplicate method $method"}
            $d=$d[0];$disposition='Ready';$depFp=@()
            foreach($req in @($d.Requires)){
                if(-not $map.ContainsKey($req) -or $map[$req].State -ne 'Healthy'){$disposition='DependencyUnverified'}else{$depFp+="$req=$($map[$req].Fingerprint)"}
            }
            $key=Get-TevaAttemptKey $HostState $r $d ($depFp -join '|')
            if($d.Risk -eq 'nontransactional' -and @($Ledger.Values|Where-Object {$_.Module -in @('Installer','WindowsUpdate','Drivers','Tasks') -and $_.State -in @('Pending','Interrupted','RebootPending','VerificationUnknown','RollbackPending','RollbackConflict')}).Count){$disposition='ServicingReconcileRequired'}
            if($d.Deep -and -not $Options.Deep){$disposition='DeepAuthorizationRequired'}
            if($d.Online -and $Options.Offline){$disposition='Offline'}
            if($Options.ReadOnly){$disposition='ReadOnly'}
            if(-not (Test-TevaMethodPolicy $HostState $d)){$disposition='OperationPolicyNotCleared'}
            if($Ledger.ContainsKey($key) -and $Ledger[$key].State -ne 'Skipped'){$disposition='PreviouslyAttempted'}
            # Cached and online acquisition routes are not different repair operations.
            foreach($e in @($Ledger.Values|Where-Object {$_.Issue -eq $r.Id -and $_.State -ne 'Skipped'})){
                if($method -in @('driver.cached','driver.online') -and $e.Method -in @('driver.cached','driver.online') -and $e.Fingerprint -eq $r.Fingerprint){$disposition='PreviouslyAttemptedEquivalentPayload'}
                if($method -in @('msi.exact-source','msi.online-source') -and $e.Method -in @('msi.exact-source','msi.online-source') -and $r.Data.Condition -and $e.Data.Condition -eq $r.Data.Condition -and $e.Data.Package -eq $r.Data.Package){$disposition='PreviouslyAttemptedEquivalentPayload'}
            }
            if($method -in @('msi.exact-source','msi.online-source','task.msi-restore') -and $r.Data -and $r.Data.Package){
                foreach($e in @($Ledger.Values|Where-Object {$_.Method -in @('msi.exact-source','msi.online-source','task.msi-restore') -and $_.State -ne 'Skipped'})){
                    if($e.Data -and $e.Data.Package -eq $r.Data.Package -and $e.Fingerprint -eq $r.Fingerprint){$disposition='PreviouslyAttemptedEquivalentPayload'}
                }
            }
            if($Used.ContainsKey("$($r.Id)|$method")){$disposition='AlreadyAttemptedThisRun'}
            [pscustomobject]@{Issue=$r.Id;Module=$r.Module;Method=$method;Disposition=$disposition;Key=$key;Observation=$r}
        }
    }
}
function Resolve-TevaAttempt($Entry,$Observed,[bool]$NewBoot){
    if($Entry.PSObject.Properties['Method'] -and $Entry.Method -eq 'wu.datastore-rebuild' -and $Entry.State -in @('Pending','Interrupted','VerificationUnknown')){return 'RollbackConflict'}
    if($Entry.State -eq 'RebootPending' -and -not $NewBoot){return 'RebootPending'}
    if($Observed -and $Observed.State -eq 'Healthy'){return 'ObservedHealthy'}
    if($Entry.State -eq 'Pending'){return 'Interrupted'}
    if($Entry.State -eq 'RebootPending' -and $NewBoot){return 'VerificationUnknown'}
    if($Entry.State -in @('Interrupted','VerificationUnknown')){return $Entry.State}
    return 'Failed'
}
Export-ModuleMember -Function Get-TevaModuleOrder,Get-TevaAttemptKey,Get-TevaPlan,Resolve-TevaAttempt
