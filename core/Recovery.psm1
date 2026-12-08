$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
function Test-TevaHistoricalIdentity($Entry,$Historical,$Current){
    if(-not $Historical -or -not $Current -or -not $Entry){return $false}
    if(-not $Historical.Machine -or -not $Historical.User -or -not $Historical.Build -or $null -eq $Historical.UBR){return $false}
    if($Entry.Machine -ne $Historical.Machine -or $Entry.Build -ne $Historical.Build){return $false}
    if($Entry.PSObject.Properties['UBR'] -and $Entry.UBR -ne $Historical.UBR){return $false}
    if($Entry.PSObject.Properties['User'] -and $Entry.User -ne $Historical.User){return $false}
    return ($Historical.Machine -eq $Current.Machine -and $Historical.Build -eq $Current.Build -and $Historical.UBR -eq $Current.UBR -and $Historical.User -eq $Current.User)
}
function Test-TevaHistoricalHost($Context,$Entry){
    # The original run's private configuration is required even for legacy records.
    try{
        if($Entry.Run -notmatch '^\d{8}-\d{6}-[a-f0-9]{8}$' -or $Entry.ReleaseHash -notmatch '^[a-fA-F0-9]{64}$'){return $false}
        $runs=Join-Path $Context.StateRoot 'runs';$run=Join-Path $runs $Entry.Run
        if(-not (Test-TevaTrustedDirectory $Context.StateRoot) -or -not (Test-TevaTrustedDirectory $runs) -or -not (Test-TevaTrustedDirectory $run)){return $false}
        $path=Join-Path $run 'configuration.json'
        if(-not (Test-TevaTrustedDirectory $path) -or (Get-Item -LiteralPath $path -Force).Length -gt 1048576){return $false}
        $cfg=Read-TevaJson $path
        return ($cfg.Schema -eq 1 -and $cfg.ReleaseHash -eq $Entry.ReleaseHash -and (Test-TevaHistoricalIdentity $Entry $cfg.Host $Context.Host))
    }catch{return $false}
}
function Test-TevaResolutionAnnotation($Entry,$Annotation,[string]$RecordHash){
    if(-not $Entry -or -not $Annotation -or $Annotation.Schema -ne 1 -or $Annotation.Key -ne $Entry.Key -or $Annotation.Machine -ne $Entry.Machine -or $Annotation.Build -ne $Entry.Build -or $Annotation.RecordHash -ne $RecordHash -or $Annotation.FromState -ne $Entry.State -or $Entry.State -notin @('RollbackConflict','RollbackPending') -or $Annotation.Method -ne $Entry.Method){return $false}
    if($RecordHash -notmatch '^[a-f0-9]{64}$' -or $null -eq $Annotation.UBR -or -not $Annotation.User -or $Annotation.ReviewRun -notmatch '^\d{8}-\d{6}-[a-f0-9]{8}$' -or -not (Get-TevaUtc $Annotation.ReviewedUtc)){return $false}
    if($Entry.PSObject.Properties['UBR'] -and $Entry.UBR -ne $Annotation.UBR){return $false}
    if($Entry.PSObject.Properties['User'] -and $Entry.User -ne $Annotation.User){return $false}
    if($Annotation.Outcome -eq 'MapsOriginalStartRestored'){return ($Entry.Method -eq 'maps.manual' -and $Entry.Module -eq 'Services' -and $Entry.Issue -eq 'service.MapsBroker')}
    if($Annotation.Outcome -eq 'DatastoreHealthyOriginalPreserved'){return ($Entry.Method -eq 'wu.datastore-rebuild' -and $Entry.Module -eq 'WindowsUpdate' -and $Entry.Issue -eq 'wu.store')}
    return $false
}
function Invoke-TevaConflictReview($Context,[string]$Key){
    # Called only by the worker holding the mutation lock and current lease.
    # No Windows mutation, journal replacement, directory removal or transaction replay.
    if($Context.Options.Mode -ne 'Recovery' -or -not $Context.Options.ReadOnly -or $Context.Options.ResolveConflictAttempt -ne $Key -or $Key -notmatch '^[a-f0-9]{64}$'){throw 'Explicit keyed conflict review required'}
    $dir=Join-Path $Context.StateRoot 'ledger';$path=Join-Path $dir ($Key+'.json');$annotationPath=Join-Path $dir ($Key+'.resolution')
    if(-not (Test-TevaTrustedDirectory $dir) -or -not (Test-TevaTrustedDirectory $path) -or (Test-Path -LiteralPath $annotationPath)){throw 'Missing, untrusted or previously reviewed attempt'}
    $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    $e=Read-TevaJson $path
    if($e.Schema -ne 1 -or $e.Key -ne $Key -or $e.State -notin @('RollbackConflict','RollbackPending') -or -not (Test-TevaHistoricalHost $Context $e)){throw 'Original attempt identity or historical host not established'}
    $outcome=''
    if($e.Method -eq 'maps.manual' -and $e.Module -eq 'Services' -and $e.Issue -eq 'service.MapsBroker' -and (Test-TevaOperationPolicy $Context.Host 'Services')){
        $s=Get-TevaService 'MapsBroker'
        if($s -and $s.Start -eq 2 -and $e.Data.Start -eq 2 -and $e.Data.ConfigIdentity -and $s.ConfigIdentity -eq $e.Data.ConfigIdentity -and (Test-TevaServiceImage $s)){$outcome='MapsOriginalStartRestored'}
    }elseif($e.Method -eq 'wu.datastore-rebuild' -and $e.Module -eq 'WindowsUpdate' -and $e.Issue -eq 'wu.store' -and (Test-TevaOperationPolicy $Context.Host 'WindowsUpdate')){
        $module=Import-Module "$PSScriptRoot/../modules/WindowsUpdate.psm1" -Prefix Conflict -Force -PassThru
        if(& $module {param($c,$entry) Test-TevaWuaConflictEvidence $c $entry} $Context $e){$outcome='DatastoreHealthyOriginalPreserved'}
    }
    if(-not $outcome){throw 'Conflict review could not establish a supported terminal state; original record retained and gate unchanged'}
    # Check current host and original journal bytes again before append-only commit.
    $now=Get-TevaHost
    if(-not (Test-TevaHistoricalIdentity $e $Context.Host $now) -or -not (Test-TevaOperationPolicy $now $e.Module) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $hash){throw 'Host, policy or original journal changed during review'}
    if([IO.File]::ReadAllText((Join-Path $Context.StateRoot 'lease.txt')) -ne $Context.Lease){throw 'Stale conflict review lease'}
    $a=@{Schema=1;Key=$Key;Machine=$e.Machine;Build=$e.Build;UBR=$now.UBR;User=$now.User;RecordHash=$hash;FromState=$e.State;Method=$e.Method;Outcome=$outcome;ReviewedUtc=[datetime]::UtcNow.ToString('o');ReviewRun=$Context.RunId}
    Write-TevaJson $annotationPath $a -PrivateFile -CreateOnly
    return $outcome
}
Export-ModuleMember -Function Test-TevaHistoricalIdentity,Test-TevaHistoricalHost,Test-TevaResolutionAnnotation,Invoke-TevaConflictReview
