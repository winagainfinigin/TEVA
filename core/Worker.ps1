param([Parameter(Mandatory=$true)][string]$RequestPath,[Parameter(Mandatory=$true)][string]$ResponsePath)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$WarningPreference='SilentlyContinue';$VerbosePreference='SilentlyContinue'
# Prevent user module paths from supplying inbox cmdlets to an elevated worker.
$env:PSModulePath=(Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules')+';'+(Join-Path $PSHOME 'Modules')
Import-Module "$PSScriptRoot/Common.psm1" -Force
 $mutationLock=$null
try{
    $q=Read-TevaJson $RequestPath
    if($q.Operation -in @('Repair','Rollback')){
        $mutationLock=[IO.File]::Open((Join-Path $q.Context.StateRoot 'mutation.lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        if([IO.File]::ReadAllText((Join-Path $q.Context.StateRoot 'lease.txt')) -ne $q.Context.Lease){throw 'Stale mutation lease'}
    }
    if($q.Operation -eq 'Host'){$value=Get-TevaHost}
    elseif($q.Operation -eq 'Events'){Import-Module "$PSScriptRoot/Evidence.psm1" -Force;$cursor=0;if($q.Context.PSObject.Properties['EventChannelCursor']){$cursor=[int]$q.Context.EventChannelCursor};$value=Get-TevaEventEvidence ([bool]$q.Context.Options.SkipEventHistory) -ChannelCursor $cursor -RunId $(if($q.Context.PSObject.Properties['RunId']){[string]$q.Context.RunId}else{''})}
    else{
        $mods=@(Read-TevaJson "$PSScriptRoot/../policy/modules.json")
        if($q.Module -notin @($mods|ForEach-Object Name)){throw 'Invalid module'}
        Import-Module "$PSScriptRoot/../modules/$($q.Module).psm1" -Force
        if($q.Operation -eq 'Probe'){$value=@(Get-TevaObservation $q.Context)}
        elseif($q.Operation -eq 'Investigate'){
            if(-not (Get-Command Get-TevaInvestigation -ErrorAction SilentlyContinue)){throw 'Investigation adapter unavailable'}
            $value=@(Get-TevaInvestigation $q.Context)
        }
        elseif($q.Operation -eq 'Repair'){
            if($q.Context.Options.ReadOnly -or $q.Context.Options.Mode -notin @('Repair','DeepRepair','TargetedRepair','Resume')){throw 'Read-only or unauthorized mode cannot mutate'}
            $defs=(Read-TevaJson "$PSScriptRoot/../policy/repair-definitions.json").Methods
            $d=@($defs|Where-Object {$_.Id -eq $q.Method -and $_.Module -eq $q.Module})
            if($d.Count -ne 1 -or ($d[0].Deep -and -not $q.Context.Options.Deep) -or ($d[0].Online -and $q.Context.Options.Offline)){throw 'Method authorization mismatch'}
            if($q.Operation -eq 'Repair'){
                $freshHost=Get-TevaHost
                if($freshHost.Machine -ne $q.Context.Host.Machine -or $freshHost.Build -ne $q.Context.Host.Build -or $freshHost.UBR -ne $q.Context.Host.UBR -or $freshHost.User -ne $q.Context.Host.User -or -not (Test-TevaMethodPolicy $freshHost $d[0])){throw 'Host identity, build or operation policy precondition changed'}
                $q.Context.Host=$freshHost
            }
            # Independent precondition reprobe in the same worker that will act.
            $fresh=@(Get-TevaObservation $q.Context|Where-Object {$_.Id -eq $q.Observation.Id -and $_.State -eq 'Fault' -and $_.Fingerprint -eq $q.Observation.Fingerprint -and $q.Method -in @($_.Methods)})
            if($fresh.Count -ne 1){$value=New-TevaActionResult 'Skipped' 'Live preconditions changed; no mutation'}
            else{$value=Invoke-TevaAction $q.Context $fresh[0] $q.Method}
        }elseif($q.Operation -eq 'Rollback' -and $q.Module -eq 'Services' -and $q.Method -eq 'maps.manual' -and $q.Context.Options.Mode -eq 'Recovery' -and $q.Context.Options.UndoMapsAttempt -match '^[a-f0-9]{64}$' -and $q.Context.Options.UndoMapsAttempt -eq $q.Observation.Key -and (Test-TevaOperationPolicy $q.Context.Host 'Services')){
            $freshHost=Get-TevaHost
            if(-not (Test-TevaRollbackHost $q.Context.Host $freshHost)){throw 'Rollback host identity, build or operation policy precondition changed'}
            $value=Undo-TevaMapsMitigation $q.Observation
        }else{throw 'Invalid operation'}
    }
    Write-TevaJson $ResponsePath @{Ok=$true;Value=$value}
}catch{
    # Do not persist exception text, native output, command lines, raw event messages or secrets.
    Write-TevaJson $ResponsePath @{Ok=$false;ErrorCode=$_.Exception.HResult;Category=[string]$_.CategoryInfo.Category}
    exit 2
}finally{if($mutationLock){$mutationLock.Dispose()}}
