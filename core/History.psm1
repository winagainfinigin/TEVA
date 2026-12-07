$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
function Get-TevaEventKey($Row){
    # Case-insensitive provider/channel names, with no separator ambiguity.
    Get-TevaHash (ConvertTo-Json -InputObject @(([string]$Row.Channel).ToLowerInvariant(),([string]$Row.Provider).ToLowerInvariant(),[int]$Row.Id,[int]$Row.Version,[int]$Row.Level) -Compress)
}
function Compare-TevaEventHistory($Previous,$Current){
    $prior=@{};$priorChannels=@{};$channelChanges=@{};$channels=[Collections.Generic.List[object]]::new();$rows=[Collections.Generic.List[object]]::new()
    if($Previous){
        foreach($p in @($Previous.Counts)){if($p){$prior[(Get-TevaEventKey $p)]=$p}}
        foreach($p in @($Previous.Channels)){if($p){$priorChannels[[string]$p.Channel]=$p}}
    }
    foreach($c in @($Current.Channels)){
        if(-not $c){continue}
        $change='NoComparableMetadata';$name=[string]$c.Channel
        if($priorChannels.ContainsKey($name)){
            $p=$priorChannels[$name]
            if($c.State -notin @('Read','Empty','Capped') -or $p.State -notin @('Read','Empty','Capped')){$change='CoverageGap'}
            elseif($null -ne $c.OldestRecord -and $null -ne $p.OldestRecord){
                $ct=Get-TevaUtc $c.CreationUtc;$pt=Get-TevaUtc $p.CreationUtc
                if(($ct -and $pt -and $ct -ne $pt) -or [long]$c.OldestRecord -lt [long]$p.OldestRecord){$change='PossibleResetOrReplacement'}
                elseif([long]$c.OldestRecord -gt [long]$p.OldestRecord){$change='RetentionAdvanced'}
                else{$change='NoObservedBoundaryChange'}
            }
        }
        $channelChanges[$name]=$change
        $channels.Add([pscustomobject]@{Channel=$name;CurrentCoverage=$c.State;Boundary=$change})
    }
    foreach($c in @($Current.Counts)){
        if(-not $c){continue};$key=Get-TevaEventKey $c;$state='NotPreviouslySampled';$boundary=$channelChanges[[string]$c.Channel]
        $p=$prior[$key]
        if($boundary -eq 'PossibleResetOrReplacement'){$state='PossibleLogResetOrReplacement'}
        elseif($p){
            $ct=Get-TevaUtc $c.NewestUtc;$pt=Get-TevaUtc $p.NewestUtc
            if(-not $ct -or -not $pt -or $null -eq $c.NewestRecord -or $null -eq $p.NewestRecord){$state='IdentityIncomplete'}
            elseif($ct -eq $pt -and [long]$c.NewestRecord -eq [long]$p.NewestRecord){$state='SameNewestSample'}
            elseif($ct -gt $pt -and [long]$c.NewestRecord -gt [long]$p.NewestRecord){$state='NewerSampleCandidate'}
            elseif($ct -gt $pt -and [long]$c.NewestRecord -le [long]$p.NewestRecord){$state='PossibleRecordReuseOrReset'}
            else{$state='NonMonotonicSample'}
        }
        $rows.Add([pscustomobject]@{Channel=$c.Channel;Provider=$c.Provider;Id=$c.Id;Version=$c.Version;Level=$c.Level;State=$state;Boundary=$boundary;NewestRecord=$c.NewestRecord;NewestUtc=$c.NewestUtc;SampledCount=$c.Count;Structured=$c.Structured;Execution=$(if($c.PSObject.Properties['Execution']){$c.Execution}else{$null})})
    }
    # No inference from missing groups: partial/rolling samples cannot establish disappearance.
    [pscustomobject]@{PreviousStatus=$(if($Previous){$Previous.Status}else{'NoBaseline'});CurrentStatus=$Current.Status;Rows=$rows.ToArray();Channels=$channels.ToArray();Meaning='Sample comparison only; no repair eligibility, causality or permanent recurrence claim'}
}
function Get-TevaPreviousEventHistory($Context){
    # No executable input, no old runtime imports, and no raw messages. Bound directory search.
    $root=Join-Path $Context.StateRoot 'runs'
    foreach($d in @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop|Where-Object {$_.Name -match '^\d{8}-\d{6}-[a-f0-9]{8}$' -and $_.Name -lt $Context.RunId}|Sort-Object Name -Descending|Select-Object -First 12)){
        try{
            if(-not (Test-TevaTrustedDirectory $d.FullName)){continue}
            $cfg=Join-Path $d.FullName 'configuration.json';$event=Join-Path $d.FullName 'events-after.json'
            if(-not (Test-TevaTrustedDirectory $cfg) -or -not (Test-TevaTrustedDirectory $event)){continue}
            if((Get-Item -LiteralPath $cfg).Length -gt 1048576 -or (Get-Item -LiteralPath $event).Length -gt 33554432){continue}
            $h=Read-TevaJson $cfg;if($h.Host.Machine -ne $Context.Host.Machine){continue}
            $e=Read-TevaJson $event;if($e.Status -notin @('Sampled','Partial','Empty')){continue}
            return [pscustomobject]@{Run=$d.Name;Evidence=$e}
        }catch{}
    }
    return $null
}
function Find-TevaEventComponentCorrelation($Evidence,$Observations){
    $tasks=@{};$families=@{};$fullNames=@{}
    foreach($o in @($Observations)){
        if(-not $o){continue}
        if($o.Module -eq 'Tasks' -and $o.Data -and $o.Data.TaskPathHash){$tasks[$o.Data.TaskPathHash]=$o}
        if($o.Module -eq 'AppxStore' -and $o.Id -match '^appx\.[A-Za-z0-9.-]+_[a-z0-9]+$'){
            $families[(Get-TevaHash ($o.Id.Substring(5).ToLowerInvariant()))]=$o
            if($o.Data -and $o.Data.FullName){$fullNames[(Get-TevaHash (([string]$o.Data.FullName).ToLowerInvariant()))]=$o}
        }
    }
    foreach($e in @($Evidence.Counts)){
        if(-not $e){continue}
        # Backward compatible: old samples only retained the newest group member.
        $samples=if($e.PSObject.Properties['Subjects']){@($e.Subjects)}else{@([pscustomobject]@{Structured=$e.Structured;NewestRecord=$e.NewestRecord;Count=1})}
        foreach($sample in @($samples)){
            if(-not $sample.Structured -or -not $sample.Structured.SubjectHash){continue}
            $s=$sample.Structured;$subject=$s.SubjectHash;$o=$null
            if($s.SubjectKind -eq 'TaskPath'){$o=$tasks[$subject]}
            elseif($s.SubjectKind -eq 'PackageFamilyName'){$o=$families[$subject]}
            elseif($s.SubjectKind -eq 'PackageFullName'){$o=$fullNames[$subject]}
            if($o){[pscustomobject]@{Provider=$e.Provider;EventId=$e.Id;Record=$sample.NewestRecord;Issue=$o.Id;CurrentState=$o.State;EventCode=$s.Code;SubjectSampleCount=$sample.Count;CodeMatchesCurrent=($s.Code -and $o.Data -and $s.Code -eq $o.Data.LastResult);Meaning='Same observed identity candidate, not proof of cause or repair authorization'}}
        }
    }
}
Export-ModuleMember -Function Compare-TevaEventHistory,Get-TevaPreviousEventHistory,Find-TevaEventComponentCorrelation
