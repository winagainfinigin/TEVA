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
function Get-TevaDisposition($Blockers){
    # Explicit fixed precedence; no condition can turn a blocked method Ready.
    foreach($name in @('ReconcileRequired','ServicingReconcileRequired','UnknownOrDuplicateMethod','ConfigurationPreserved','ReadOnly','OperationPolicyNotCleared','DeepAuthorizationRequired','Offline','DependencyUnverified','PreviouslyAttemptedEquivalentPayload','PreviouslyAttempted','AlreadyAttemptedThisRun')){
        if($name -in @($Blockers)){return $name}
    }
    if(@($Blockers).Count){throw 'Unrecognized planner blocker'}
    return 'Ready'
}
function Get-TevaPlan($HostState,$Rows,$Definitions,$Options,$Ledger,$Used){
    $map=@{};$duplicate=@{};foreach($r in $Rows){if($map.ContainsKey($r.Id)){$duplicate[$r.Id]=$true};$map[$r.Id]=$r}
    foreach($r in $Rows){
        if($r.State -notin @('Fault','Blocked','Unknown')){continue}
        if($Options.Target -and $r.Module -notin @($Options.Target)){continue}
        $pending=@($Ledger.Values|Where-Object {$_.Issue -eq $r.Id -and $_.State -in @('Pending','Interrupted','RebootPending','VerificationUnknown','RollbackPending','RollbackConflict')})
        if($pending.Count){[pscustomobject]@{Issue=$r.Id;Module=$r.Module;Method='';Disposition='ReconcileRequired';Key='';Observation=$r};continue}
        if($r.State -ne 'Fault' -or -not @($r.Methods).Count){[pscustomobject]@{Issue=$r.Id;Module=$r.Module;Method='';Disposition='Unresolved_NoEligibleMethod';Key='';Observation=$r};continue}
        $invalid=@($r.Methods|Where-Object {$methodName=$_;@($Definitions|Where-Object {$_.Id -eq $methodName -and $_.Module -eq $r.Module}).Count -ne 1})
        if($invalid.Count){[pscustomobject]@{Issue=$r.Id;Module=$r.Module;Method='';Disposition='UnknownOrDuplicateMethod';Blockers=@('UnknownOrDuplicateMethod');Key='';Observation=$r};continue}
        foreach($method in @($r.Methods)){
            $d=@($Definitions|Where-Object {$_.Id -eq $method -and $_.Module -eq $r.Module})
            $d=$d[0];$blockers=@();$depFp=@();$depEvidence=@()
            foreach($req in @($d.Requires)){
                if(-not $map.ContainsKey($req) -or $duplicate.ContainsKey($req) -or $map[$req].State -ne 'Healthy'){$blockers+='DependencyUnverified'}else{$depFp+="$req=$($map[$req].Fingerprint)";$depEvidence+=[pscustomobject]@{Id=$req;Module=$map[$req].Module;Fingerprint=$map[$req].Fingerprint}}
            }
            $key=Get-TevaAttemptKey $HostState $r $d ($depFp -join '|')
            if($d.Risk -eq 'nontransactional' -and @($Ledger.Values|Where-Object {$_.Module -in @('Installer','WindowsUpdate','Drivers','Tasks') -and $_.State -in @('Pending','Interrupted','RebootPending','VerificationUnknown','RollbackPending','RollbackConflict')}).Count){$blockers+='ServicingReconcileRequired'}
            if($d.Deep -and -not $Options.Deep){$blockers+='DeepAuthorizationRequired'}
            if($d.Online -and $Options.Offline){$blockers+='Offline'}
            if($Options.PSObject.Properties['PreserveIssue'] -and $r.Id -in @($Options.PreserveIssue)){$blockers+='ConfigurationPreserved'}
            if($Options.ReadOnly){$blockers+='ReadOnly'}
            if(-not (Test-TevaMethodPolicy $HostState $d)){$blockers+='OperationPolicyNotCleared'}
            if($Ledger.ContainsKey($key) -and $Ledger[$key].State -ne 'Skipped'){$blockers+='PreviouslyAttempted'}
            # Cached and online acquisition routes are not different repair operations.
            foreach($e in @($Ledger.Values|Where-Object {$_.Issue -eq $r.Id -and $_.State -ne 'Skipped'})){
                if($method -in @('driver.cached','driver.online') -and $e.Method -in @('driver.cached','driver.online') -and $e.Fingerprint -eq $r.Fingerprint){$blockers+='PreviouslyAttemptedEquivalentPayload'}
                if($method -in @('msi.exact-source','msi.online-source') -and $e.Method -in @('msi.exact-source','msi.online-source') -and $r.Data.Condition -and $e.Data.Condition -eq $r.Data.Condition -and $e.Data.Package -eq $r.Data.Package){$blockers+='PreviouslyAttemptedEquivalentPayload'}
            }
            if($method -in @('msi.exact-source','msi.online-source','task.msi-restore') -and $r.Data -and $r.Data.Package){
                foreach($e in @($Ledger.Values|Where-Object {$_.Method -in @('msi.exact-source','msi.online-source','task.msi-restore') -and $_.State -ne 'Skipped'})){
                    if($e.Data -and $e.Data.Package -eq $r.Data.Package -and $e.Fingerprint -eq $r.Fingerprint){$blockers+='PreviouslyAttemptedEquivalentPayload'}
                }
            }
            if($Used.ContainsKey("$($r.Id)|$method")){$blockers+='AlreadyAttemptedThisRun'}
            [pscustomobject]@{Issue=$r.Id;Module=$r.Module;Method=$method;Disposition=(Get-TevaDisposition $blockers);Blockers=@($blockers|Sort-Object -Unique);DependencyEvidence=$depEvidence;Key=$key;Observation=$r}
        }
    }
}
function Test-TevaDependencyEvidence($Expected,$Current,[string]$Id,[string]$Module){
    $e=@($Expected|Where-Object {$_.Id -eq $Id -and $_.Module -eq $Module})
    $r=@($Current|Where-Object Id -eq $Id)
    return ($e.Count -eq 1 -and $r.Count -eq 1 -and $r[0].State -eq 'Healthy' -and $e[0].Fingerprint -match '^[a-f0-9]{64}$' -and $e[0].Fingerprint -eq $r[0].Fingerprint)
}
function Get-TevaTargetIdentity($Row,$HostState){
    if(-not $Row -or -not $Row.Id){return ''}
    $data=$Row.Data
    $identity=$null
    switch($Row.Module){
        'AppxStore' {if($HostState.User -and $data -and $data.FullName){$identity="$($HostState.User)|$($data.FullName)"}}
        'Storage' {if($data -and $data.VolumeIdentity){$identity=$data.VolumeIdentity}}
        'Installer' {if($data -and $data.ServiceIdentity){$identity=$data.ServiceIdentity}}
        'Services' {if($data -and $data.ConfigIdentity){$identity=$data.ConfigIdentity}}
        'Tasks' {if($data -and $data.TargetHash -and $data.TaskPathHash){$identity="$($data.TaskPathHash)|$($data.TargetHash)"}}
        'Drivers' {if($data -and $data.DeviceIdentity){$identity=$data.DeviceIdentity}}
        'KnownFolders' {if($data -and $data.FolderIdentity){$identity=$data.FolderIdentity}}
        'DNS' {if($data -and $data.ResolverIdentity){$identity=$data.ResolverIdentity}}
        default {$identity=$Row.Id} # machine-scoped fixed component or exact update ID/revision
    }
    if(-not $identity){return ''}
    Get-TevaHash "$($Row.Module)|$($Row.Id)|$identity"
}
function Test-TevaSameAttemptTarget($Entry,$Row,$HostState){
    if(-not $Row -or $Row.Id -ne $Entry.Issue -or $Row.Module -ne $Entry.Module -or $Entry.Machine -ne $HostState.Machine -or $Entry.Build -ne $HostState.Build){return $false}
    if(-not $Entry.PSObject.Properties['UBR'] -or $Entry.UBR -ne $HostState.UBR){return $false}
    if(-not $Entry.PSObject.Properties['TargetIdentity'] -or -not $Entry.TargetIdentity){return $false}
    return ($Entry.TargetIdentity -eq (Get-TevaTargetIdentity $Row $HostState))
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
Export-ModuleMember -Function Get-TevaModuleOrder,Get-TevaAttemptKey,Get-TevaPlan,Get-TevaDisposition,Test-TevaDependencyEvidence,Get-TevaTargetIdentity,Test-TevaSameAttemptTarget,Resolve-TevaAttempt
