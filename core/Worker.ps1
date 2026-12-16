param([Parameter(Mandatory=$true)][string]$RequestPath,[Parameter(Mandatory=$true)][string]$ResponsePath)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$WarningPreference='SilentlyContinue';$VerbosePreference='SilentlyContinue'
# Prevent user module paths from supplying inbox cmdlets to an elevated worker.
$mutationLock=$null;$stage='Bootstrap'
try{
    $env:PSModulePath=(Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules')+';'+(Join-Path $PSHOME 'Modules')
    Import-Module "$PSScriptRoot/Common.psm1" -Force
    $stage='Request';$q=Read-TevaJson $RequestPath
    if($q.Operation -in @('Repair','Rollback','ConflictReview')){
        $stage='Lease';$mutationLock=[IO.File]::Open((Join-Path $q.Context.StateRoot 'mutation.lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        if([IO.File]::ReadAllText((Join-Path $q.Context.StateRoot 'lease.txt')) -ne $q.Context.Lease){throw 'Stale mutation lease'}
    }
    $stage='Host';if($q.Operation -eq 'Host'){$value=Get-TevaHost}
    elseif($q.Operation -eq 'ConflictReview'){
        $stage='ConflictReview'
        Import-Module "$PSScriptRoot/Recovery.psm1" -Force
        $freshHost=Get-TevaHost
        if(-not (Test-TevaHistoricalIdentity $q.Observation $q.Context.Host $freshHost)){throw 'Conflict review host changed'}
        $q.Context.Host=$freshHost
        $value=Invoke-TevaConflictReview $q.Context $q.Observation.Key
    }
    elseif($q.Operation -eq 'Events'){$stage='Events';Import-Module "$PSScriptRoot/Evidence.psm1" -Force;$cursor=0;if($q.Context.PSObject.Properties['EventChannelCursor']){$cursor=[int]$q.Context.EventChannelCursor};$value=Get-TevaEventEvidence ([bool]$q.Context.Options.SkipEventHistory) -ChannelCursor $cursor -RunId $(if($q.Context.PSObject.Properties['RunId']){[string]$q.Context.RunId}else{''})}
    elseif($q.Operation -eq 'Advisory'){$stage='Investigate';Import-Module "$PSScriptRoot/Investigation.psm1" -Force;$value=@(Get-TevaSupplementalInvestigation $q.Context $q.Module $q.Observation)}
    else{
        $stage='Module';$mods=@(Read-TevaJson "$PSScriptRoot/../policy/modules.json")
        if($q.Module -notin @($mods|ForEach-Object Name)){throw 'Invalid module'}
        Import-Module "$PSScriptRoot/../modules/$($q.Module).psm1" -Force
        if($q.Operation -eq 'Probe'){$stage='Probe';$q.Context|Add-Member NoteProperty ObserveTransitions $true -Force;$value=@(Get-TevaObservation $q.Context)}
        elseif($q.Operation -eq 'Investigate'){$stage='Investigate';
            if(-not (Get-Command Get-TevaInvestigation -ErrorAction SilentlyContinue)){throw 'Investigation adapter unavailable'}
            $value=@(Get-TevaInvestigation $q.Context)
        }
        elseif($q.Operation -eq 'Repair'){$stage='Authorization';
            if($q.Context.Options.ReadOnly -or $q.Context.Options.Mode -notin @('Repair','DeepRepair','TargetedRepair','Resume')){throw 'Read-only or unauthorized mode cannot mutate'}
            if($q.Context.Options.PSObject.Properties['PreserveIssue'] -and $q.Observation.Id -in @($q.Context.Options.PreserveIssue)){throw 'Declared configuration preservation blocks ordinary repair'}
            $defs=(Read-TevaJson "$PSScriptRoot/../policy/repair-definitions.json").Methods
            $d=@($defs|Where-Object {$_.Id -eq $q.Method -and $_.Module -eq $q.Module})
            if($d.Count -ne 1 -or ($d[0].Deep -and -not $q.Context.Options.Deep) -or ($d[0].Online -and $q.Context.Options.Offline)){throw 'Method authorization mismatch'}
            if($q.Operation -eq 'Repair'){
                $stage='Host';$freshHost=Get-TevaHost
                if($freshHost.Machine -ne $q.Context.Host.Machine -or $freshHost.Build -ne $q.Context.Host.Build -or $freshHost.UBR -ne $q.Context.Host.UBR -or $freshHost.User -ne $q.Context.Host.User -or -not (Test-TevaMethodPolicy $freshHost $d[0])){throw 'Host identity, build or operation policy precondition changed'}
                $q.Context.Host=$freshHost
            }
            $stage='Dependencies';$dependenciesHealthy=$true
            Import-Module "$PSScriptRoot/Planner.psm1" -Force
            # Reprobe declared cross-module requirements in the same locked worker.
            # Unknown ownership or duplicate/unhealthy observations fail closed.
            foreach($req in @($d[0].Requires)){
                $depModule=switch -Regex ($req){'^service\.'{'Services';break}'^counters\.'{'Counters';break}default{throw 'Unknown dependency owner'}}
                $dep=Import-Module "$PSScriptRoot/../modules/$depModule.psm1" -Prefix TevaDependency -Force -PassThru
                $dependencyRows=@(& $dep {param($ctx,$id) Get-TevaObservation $ctx|Where-Object Id -eq $id} $q.Context $req)
                if(-not (Test-TevaDependencyEvidence $q.Observation.RequiredEvidence $dependencyRows $req $depModule)){$dependenciesHealthy=$false;break}
            }
            # Restore selected adapter after importing dependency modules.
            Import-Module "$PSScriptRoot/../modules/$($q.Module).psm1" -Force
            $stage='Precondition'
            # Independent precondition reprobe in the same worker that will act.
            $fresh=@(Get-TevaObservation $q.Context|Where-Object {$_.Id -eq $q.Observation.Id -and $_.State -eq 'Fault' -and $_.Fingerprint -eq $q.Observation.Fingerprint -and $q.Method -in @($_.Methods)})
            if($fresh.Count -eq 1){$fresh[0]|Add-Member NoteProperty Module $q.Module -Force}
            if(-not $dependenciesHealthy){$value=New-TevaActionResult 'Skipped' 'Live dependency identity or health changed; no mutation'}
            elseif($fresh.Count -ne 1 -or -not (Get-TevaTargetIdentity $q.Observation $q.Context.Host) -or (Get-TevaTargetIdentity $q.Observation $q.Context.Host) -ne (Get-TevaTargetIdentity $fresh[0] $q.Context.Host)){$value=New-TevaActionResult 'Skipped' 'Live preconditions changed; no mutation'}
            else{$fresh[0]|Add-Member NoteProperty AttemptKey $q.Observation.AttemptKey -Force;$stage='Mutation';$value=Invoke-TevaAction $q.Context $fresh[0] $q.Method}
        }elseif($q.Operation -eq 'Rollback' -and $q.Module -eq 'Services' -and $q.Method -eq 'maps.manual' -and $q.Context.Options.Mode -eq 'Recovery' -and $q.Context.Options.UndoMapsAttempt -match '^[a-f0-9]{64}$' -and $q.Context.Options.UndoMapsAttempt -eq $q.Observation.Key -and (Test-TevaOperationPolicy $q.Context.Host 'Services')){
            $stage='RollbackHost';$freshHost=Get-TevaHost
            if(-not (Test-TevaRollbackHost $q.Context.Host $freshHost)){throw 'Rollback host identity, build or operation policy precondition changed'}
            Import-Module "$PSScriptRoot/Recovery.psm1" -Force
            if(-not (Test-TevaHistoricalHost $q.Context $q.Observation)){throw 'Historical rollback host not established'}
            $stage='Rollback';$value=Undo-TevaMapsMitigation $q.Observation
        }else{throw 'Invalid operation'}
    }
    $stage='Response';Write-TevaJson $ResponsePath @{Ok=$true;Value=$value}
}catch{
    # Do not persist exception text, native output, command lines, raw event messages or secrets.
    $failure=@{Ok=$false;Stage=$stage;ErrorCode=$_.Exception.HResult;Category=[string]$_.CategoryInfo.Category}
    try{if(Get-Command Write-TevaJson -ErrorAction SilentlyContinue){Write-TevaJson $ResponsePath $failure}}catch{}
    # A bootstrap/response failure may still produce no response; do not print exception text.
    exit 2
}finally{if($mutationLock){$mutationLock.Dispose()}}
