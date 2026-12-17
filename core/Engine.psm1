$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
Import-Module "$PSScriptRoot/Planner.psm1" -ErrorAction Stop
Import-Module "$PSScriptRoot/History.psm1" -ErrorAction Stop
Import-Module "$PSScriptRoot/Reporting.psm1" -ErrorAction Stop
Import-Module "$PSScriptRoot/Retention.psm1" -ErrorAction Stop
Import-Module "$PSScriptRoot/Guidance.psm1" -ErrorAction Stop
Import-Module "$PSScriptRoot/Recovery.psm1" -ErrorAction Stop
Import-Module "$PSScriptRoot/IncidentEvidence.psm1" -ErrorAction Stop
Import-Module "$PSScriptRoot/Investigation.psm1" -ErrorAction Stop
Import-Module "$PSScriptRoot/DiagnosticDepth.psm1" -ErrorAction Stop
function Invoke-TevaWorker($Context,[string]$Operation,[string]$Module='',[int]$Timeout=60,$Observation=$null,[string]$Method=''){
    Write-Host ('[{0:HH:mm:ss}] {1} {2} {3}' -f (Get-Date),$Operation,$Module,$Method)
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $id=[guid]::NewGuid().ToString('N');$request=Join-Path $Context.RunDirectory "$id.request.json";$response=Join-Path $Context.RunDirectory "$id.response.json"
    $life=@{};$workerOutcome='Failed'
    # Presentation-only metadata is not sent to repair workers or included in attempt identities.
    $workerContext=$Context|Select-Object -Property * -ExcludeProperty WorkerLifetimes
    Write-TevaJson $request @{Operation=$Operation;Module=$Module;Context=$workerContext;Observation=$Observation;Method=$Method}
    try{
        # Do not inherit an unelevated user's compiler temp location. Retain the directory
        # for review; a timed-out probe can still have living descendants.
        $privateTemp=Join-Path $Context.RunDirectory ($id+'.temp');New-TevaRuntimeDirectory $privateTemp
        $exe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $r=Invoke-TevaProcess $exe @('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',"$PSScriptRoot/Worker.ps1",'-RequestPath',$request,'-ResponsePath',$response) -TimeoutSeconds $Timeout -Mutation:($Operation -in @('Repair','Rollback','ConflictReview')) -WorkingDirectory $Context.RunDirectory -PrivateTempDirectory $privateTemp -Lifecycle $life
        if($r.Timeout){$workerOutcome='Timeout';return [pscustomobject]@{Ok=$false;Reason='ProbeTimeout';Value=$null}}
        if(-not (Test-Path -LiteralPath $response -PathType Leaf)){return [pscustomobject]@{Ok=$false;Reason="WorkerNoResponse:$($r.Code)";Value=$null}}
        $v=Read-TevaJson $response
        if(-not $v.Ok -or $r.Code -ne 0){$reason="WorkerFailure:$($r.Code)";if(-not $v.Ok){$reason+="/$($v.ErrorCode)/$($v.Category)";if($v.Stage -in @('Bootstrap','Request','Lease','Host','Events','Module','Probe','Investigate','Authorization','Dependencies','Precondition','Mutation','RollbackHost','Rollback','Response','ConflictReview')){$reason+="/$($v.Stage)"}};return [pscustomobject]@{Ok=$false;Reason=$reason;Value=$null}}
        $workerOutcome='Completed';return [pscustomobject]@{Ok=$true;Reason='Completed';Value=$v.Value}
    }catch{return [pscustomobject]@{Ok=$false;Reason='WorkerTransportError';Value=$null}}
    finally{
        try{if($Context.PSObject.Properties['WorkerLifetimes'] -and $life.Pid -and $life.StartUtc -and $life.EndUtc -and $Context.WorkerLifetimes.Count -lt 512){
            $Context.WorkerLifetimes.Add([pscustomobject]@{ProcessHash=(Get-TevaHash "$($Context.RunId)|$($life.Pid)");StartUtc=$life.StartUtc;EndUtc=$life.EndUtc;Operation=$Operation;Module=$Module;Outcome=$workerOutcome})
        }}catch{} # Optional telemetry must not alter worker results or journal handling.
        Write-Host ('  finished in {0:N1}s' -f $timer.Elapsed.TotalSeconds);Remove-Item -LiteralPath $request,$response -Force -ErrorAction SilentlyContinue}
}
function Resolve-TevaEventResult($Result){
    if($Result.Ok -and $Result.Value -and $Result.Value.Status -in @('Skipped','Empty','Sampled','Partial','Unavailable') -and $Result.Value.PSObject.Properties['FolderHints'] -and $Result.Value.PSObject.Properties['SearchCorrupt'] -and $Result.Value.PSObject.Properties['Counts']){return $Result.Value}
    [pscustomobject]@{Status='Unavailable';Reason=$Result.Reason;Discovery='Unknown';Counts=@();FolderHints=@();Channels=@();SearchCorrupt=$false;Sampled=0;Unexamined=$null}
}
function Get-TevaOptionalEvents($Context,[scriptblock]$Transport){
    if($Context.Options.SkipEventHistory){return [pscustomobject]@{Status='Skipped';Discovery='NotAttempted';Counts=@();FolderHints=@();Channels=@();SearchCorrupt=$false;Sampled=0;Unexamined=0}}
    try{$r=& $Transport $Context 'Events' '' 90 $null '';return (Resolve-TevaEventResult $r)}catch{return (Resolve-TevaEventResult ([pscustomobject]@{Ok=$false;Reason='EventTransportException';Value=$null}))}
}
function Get-TevaEventHints($Evidence){
    # Never transport the full event inventory to every repair worker. Only fixed, validated hints.
    [pscustomobject]@{Status=$Evidence.Status;FolderHints=@($Evidence.FolderHints|Where-Object {$_ -in @('Desktop','Documents','Favorites','Downloads')}|Sort-Object -Unique);SearchCorrupt=($Evidence.SearchCorrupt -eq $true)}
}
function Get-TevaModuleRows($Context,$Module,[scriptblock]$Transport){
    $r=& $Transport $Context 'Probe' $Module.Name $Module.Timeout $null ''
    if(-not $r.Ok){$o=New-TevaObservation "module.$($Module.Name)" 'Unknown' $r.Reason;$o|Add-Member NoteProperty Module $Module.Name;return $o}
    $seen=@{};$rows=@()
    foreach($o in @($r.Value)){
        if(-not $o -or $o.Id -notmatch '^[A-Za-z0-9_.-]{1,180}$' -or $o.State -notin @('Healthy','Fault','Blocked','Unknown','Preserved','Absent','Historical') -or $o.Fingerprint -notmatch '^[a-f0-9]{64}$') {throw 'Invalid observation schema'}
        # WUA explicit installed-state verifier may supersede a historical observation.
        if($seen.ContainsKey($o.Id)){if($o.State -eq 'Healthy'){$rows=@($rows|Where-Object Id -ne $o.Id)}else{continue}}
        $seen[$o.Id]=$true;$o|Add-Member NoteProperty Module $Module.Name -Force;$o|Add-Member NoteProperty ObservedUtc ([datetime]::UtcNow.ToString('o')) -Force;$rows+=$o
    }
    if(-not $rows.Count){$o=New-TevaObservation "module.$($Module.Name)" 'Unknown' 'No observations returned';$o|Add-Member NoteProperty Module $Module.Name;$rows+=$o}
    return $rows
}
function Get-TevaSnapshot($Context,$Modules,[scriptblock]$Transport){
    $rows=@();foreach($m in $Modules){
        try{$rows+=@(Get-TevaModuleRows $Context $m $Transport)}catch{$o=New-TevaObservation "module.$($m.Name)" 'Unknown' 'Invalid module output';$o|Add-Member NoteProperty Module $m.Name;$rows+=$o}
    }
    return $rows
}
function Read-TevaLedger([string]$Directory,[string]$Machine){
    $ledger=@{}
    # Hidden/system records count too; filter actual extensions, not filesystem aliases.
    foreach($f in @(Get-ChildItem -LiteralPath $Directory -File -Force -ErrorAction Stop | Where-Object { $_.Extension -ieq '.json' })){
        if($f.BaseName -notmatch '^[a-f0-9]{64}$' -or $f.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid journal file'}
        $e=Read-TevaJson $f.FullName
        if($e.Schema -ne 1 -or $e.Key -ne $f.BaseName -or $e.Machine -ne $Machine -or $e.State -notin @('Pending','Interrupted','RebootPending','VerificationUnknown','Verified','ObservedHealthy','Mitigated','RolledBack','RollbackPending','RollbackConflict','Failed','Skipped')){throw 'Journal identity or schema mismatch'}
        $ledger[$e.Key]=$e
    }
    foreach($f in @(Get-ChildItem -LiteralPath $Directory -File -Force -ErrorAction Stop|Where-Object Extension -ieq '.resolution')){
        if($f.BaseName -notmatch '^[a-f0-9]{64}$' -or $f.Attributes -band [IO.FileAttributes]::ReparsePoint -or -not $ledger.ContainsKey($f.BaseName)){throw 'Invalid conflict resolution annotation'}
        $e=$ledger[$f.BaseName];$a=Read-TevaJson $f.FullName
        $hash=(Get-FileHash -LiteralPath (Join-Path $Directory ($e.Key+'.json')) -Algorithm SHA256).Hash.ToLowerInvariant()
        if(-not (Test-TevaResolutionAnnotation $e $a $hash)){throw 'Conflict resolution annotation does not match original record'}
        $e|Add-Member NoteProperty OriginalState $e.State -Force
        $e|Add-Member NoteProperty Resolution $a.Outcome -Force
        $e.State=if($a.Outcome -eq 'MapsOriginalStartRestored'){'RolledBack'}else{'ObservedHealthy'}
        $e.Reason='Explicit conflict review: '+$a.Outcome+'; original journal retained; no repair attribution'
    }
    return $ledger
}
function Save-TevaEntry($Ledger,[string]$Directory,$Entry){
    if(Test-Path -LiteralPath (Join-Path $Directory "$($Entry.Key).resolution")){throw 'Resolved original attempt is immutable'}
    Write-TevaJson (Join-Path $Directory "$($Entry.Key).json") $Entry -PrivateFile;$Ledger[$Entry.Key]=$Entry
}
function Test-TevaCurrentAttemptTarget($Context,$Entry,$Row){
    if(Test-TevaSameAttemptTarget $Entry $Row $Context.Host){return $true}
    if($Entry.PSObject.Properties['TargetIdentity'] -or -not $Row -or $Row.Id -ne $Entry.Issue -or $Row.Module -ne $Entry.Module -or -not (Test-TevaHistoricalHost $Context $Entry)){return $false}
    # Legacy entries cannot establish identities that were never recorded. Do not guess.
    switch($Entry.Module){
        'AppxStore' {return [bool]($Entry.Data -and $Row.Data -and $Entry.Data.FullName -and $Entry.Data.FullName -eq $Row.Data.FullName)}
        'Services' {return [bool]($Entry.Data -and $Row.Data -and $Entry.Data.ConfigIdentity -and $Entry.Data.ConfigIdentity -eq $Row.Data.ConfigIdentity)}
        'Tasks' {return $false} # legacy record lacks full task path identity
        'Storage' {return [bool]($Row.Data -and $Row.Data.LegacyFaultFingerprint -and $Entry.Fingerprint -eq $Row.Data.LegacyFaultFingerprint)}
        'Drivers' {return $false} # legacy truncated ID cannot establish full device identity
        'Installer' {return $false} # no historical service identity in RC5
        'DNS' {return $false} # no stable historical resolver/test-name identity
        'KnownFolders' {return $false} # legacy record lacks original resolved path identity
        default {return $true} # fixed machine-scoped observation with matching historical host
    }
}
function Invoke-TevaReconcile($Context,$Rows,$Ledger,[string]$LedgerDir){
    foreach($e in @($Ledger.Values|Where-Object State -in @('Pending','Interrupted','RebootPending','VerificationUnknown'))){
        $row=@($Rows|Where-Object {$_.Id -eq $e.Issue -and $_.Module -eq $e.Module});$newBoot=$false
        # Only an available, later CIM boot timestamp can satisfy manual reboot verification.
        try{$bootNow=Get-TevaUtc $Context.Host.BootIdentity;$bootThen=Get-TevaUtc $e.BootIdentity;$newBoot=($bootNow -and $bootThen -and $bootNow -gt $bootThen)}catch{}
        $after=Resolve-TevaAttempt $e $(if($row.Count -eq 1 -and (Test-TevaCurrentAttemptTarget $Context $e $row[0])){$row[0]}else{$null}) $newBoot
        if($after -ne $e.State){
            $e.State=$after;$e.UpdatedUtc=[datetime]::UtcNow.ToString('o')
            if($after -eq 'ObservedHealthy'){$e.Reason='Interrupted attempt reconciled by fresh healthy observation; original repair result not established'}
            Save-TevaEntry $Ledger $LedgerDir $e
            Write-Host "Reconciled: $($e.Issue) / $($e.Method) -> $after"
        }
    }
}
function Invoke-TevaConvergence($Context,$Modules,$Definitions,[string]$LedgerDir,[scriptblock]$Transport,$SupplementalEvidence=$null){
    $advisory=$null
    $ledger=Read-TevaLedger $LedgerDir $Context.Host.Machine;$used=@{};$investigatedKeys=@{};$investigations=@();$Context|Add-Member NoteProperty InvestigatedModules @() -Force;$Context|Add-Member NoteProperty DeferredAccess @() -Force;$attempts=@();$rows=@();$plans=@();$initial=@();$stopReason='NoApplicableMethod';$lastPassDispatched=$false
    # Add exact identities to installed-state verifier from durable WUA records.
    $Context | Add-Member -NotePropertyName VerifyServices -NotePropertyValue @($ledger.Values|Where-Object {$_.Module -eq 'Installer' -and $_.Issue -like 'installer.*'}|ForEach-Object {$_.Issue.Substring(10)}|Sort-Object -Unique) -Force
    $Context | Add-Member -NotePropertyName VerifyDrivers -NotePropertyValue @($ledger.Values|Where-Object Module -eq 'Drivers'|ForEach-Object Issue|Sort-Object -Unique) -Force
    $Context | Add-Member -NotePropertyName VerifyAppx -NotePropertyValue @($ledger.Values|Where-Object Module -eq AppxStore|ForEach-Object Issue|Sort-Object -Unique) -Force
    $Context|Add-Member NoteProperty VerifyTasks @($ledger.Values|Where-Object Module -eq 'Tasks'|Select-Object Issue,Data) -Force
    $Context.VerifyUpdates=@(foreach($e in $ledger.Values){if($e.Method -eq 'wu.retry' -and $e.Data){$e.Data}})
    for($pass=1;$pass -le $Context.Options.MaxPasses;$pass++){
        $lastPassDispatched=$false
        $rows=@(Get-TevaSnapshot $Context $Modules $Transport)
        if($pass -eq 1){$initial=$rows;Write-TevaJson (Join-Path $Context.RunDirectory 'initial-snapshot.json') @{Schema=1;Host=$Context.Host;Rows=$rows}}
        Write-TevaJson (Join-Path $Context.RunDirectory "pass-$pass.json") @{Schema=1;Host=$Context.Host;Rows=$rows}
        if(-not $Context.Options.ReadOnly -or $Context.Options.Reconcile){Invoke-TevaReconcile $Context $rows $ledger $LedgerDir}
        foreach($m in $Modules){
            if(-not $m.PSObject.Properties['Investigate'] -or -not $m.Investigate){continue}
            if($Context.Options.Target -and $m.Name -notin @($Context.Options.Target)){continue}
            if(-not @($rows|Where-Object {$_.Module -eq $m.Name -and $_.State -in @('Blocked','Unknown') -and ($m.Name -ne 'Tasks' -or $_.Reason -eq 'Missing program executable; exact MSI ownership investigation pending')}).Count){continue}
            $unresolved=@($rows|Where-Object {$_.Module -eq $m.Name -and $_.State -in @('Blocked','Unknown')}|Sort-Object Id)
            # A protected-token denial cannot qualify repair; no repeated same-run escalation of that denial.
            if($m.Name -eq 'Firewall' -and $Context.DeferredAccess.Count -and -not @($unresolved|Where-Object {$_.Reason -notlike 'Earlier this run; not retested*'}).Count){continue}
            $investKey=Get-TevaHash ($m.Name+'|'+(@($unresolved|ForEach-Object {"$($_.Id)|$($_.State)|$($_.Fingerprint)|$($_.Reason)"}) -join ';'))
            if($investigatedKeys.ContainsKey($investKey) -or @($investigations|Where-Object Module -eq $m.Name).Count -ge 2){continue}
            $investigatedKeys[$investKey]=$true
            if($m.Name -eq 'Firewall'){$Context.DeferredAccess=@($unresolved|Where-Object {$_.State -eq 'Unknown' -and $_.Data -and $_.Id -match '^access\.' -and $_.Reason -match 'stage (?:ScopedPrivilege/)?(?:OpenProcess|OpenProcessToken), Win32 5,'})}
            $Context.InvestigatedModules=@(@($Context.InvestigatedModules)+@($m.Name)|Sort-Object -Unique)
            try{$iv=& $Transport $Context 'Investigate' $m.Name ([int]$m.Timeout) $null ''}catch{$iv=[pscustomobject]@{Ok=$false;Reason='InvestigationTransportException'}}
            $beforeCount=@($rows|Where-Object {$_.Module -eq $m.Name -and $_.State -eq 'Fault' -and @($_.Methods).Count}).Count
            $investigations+=[pscustomobject]@{Pass=$pass;Module=$m.Name;Completed=[bool]$iv.Ok;Reason=$iv.Reason;QualifiedBefore=$beforeCount;QualifiedAfter=$beforeCount}
            if($iv.Ok){
                $fresh=@($iv.Value);$valid=$fresh.Count -gt 0
                foreach($o in $fresh){if(-not $o -or $o.Id -notmatch '^[A-Za-z0-9_.-]{1,180}$' -or $o.State -notin @('Healthy','Fault','Blocked','Unknown','Preserved','Absent','Historical') -or $o.Fingerprint -notmatch '^[a-f0-9]{64}$'){$valid=$false;break}}
                if($valid){
                    if($m.Name -eq 'Firewall'){$fresh=@($rows|Where-Object Id -eq 'firewall.policy-read')+$fresh;$Context.DeferredAccess=@($fresh|Where-Object {$_.State -eq 'Unknown' -and $_.Data -and $_.Id -match '^access\.' -and $_.Reason -match 'stage (?:ScopedPrivilege/)?(?:OpenProcess|OpenProcessToken), Win32 5,'})}
                    foreach($o in $fresh){$o|Add-Member NoteProperty Module $m.Name -Force;$o|Add-Member NoteProperty ObservedUtc ([datetime]::UtcNow.ToString('o')) -Force};$rows=@($rows|Where-Object Module -ne $m.Name)+$fresh;$investigations[-1].QualifiedAfter=@($fresh|Where-Object {$_.State -eq 'Fault' -and @($_.Methods).Count}).Count}
            }
        }
        if($pass -eq 1 -and $SupplementalEvidence){
            try{$advisory=Invoke-TevaAdvisoryInvestigations $Context $SupplementalEvidence $rows $Transport}catch{Write-Warning 'Supplemental evidence unavailable; existing repair gates unchanged'}
        }
        $plans=@(Get-TevaPlan $Context.Host $rows $Definitions $Context.Options $ledger $used)
        $ready=@($plans|Where-Object Disposition -eq 'Ready')
        Write-Host ('Pass {0}: {1} observations; {2} eligible methods' -f $pass,$rows.Count,$ready.Count)
        if(-not $ready.Count){$stopReason='NoApplicableMethod';break}
        $attemptedThisPass=$false
        foreach($candidate in $ready){
            if($attempts.Count -ge $Context.Options.MaxActions){$stopReason='ActionBudget';break}
            $current=@(Get-TevaPlan $Context.Host $rows $Definitions $Context.Options $ledger $used|Where-Object {$_.Key -eq $candidate.Key -and $_.Disposition -eq 'Ready'})
            if($current.Count -ne 1){continue}
            # Only one method per issue per pass. Next pass re-evaluates distinct alternatives.
            if(@($attempts|Where-Object {$_.Pass -eq $pass -and $_.Issue -eq $candidate.Issue}).Count){continue}
            $c=$current[0];$used["$($c.Issue)|$($c.Method)"]=$true
            $entry=[pscustomobject]@{Schema=1;Key=$c.Key;Machine=$Context.Host.Machine;Build=$Context.Host.Build;UBR=$Context.Host.UBR;User=$Context.Host.User;TargetIdentity=(Get-TevaTargetIdentity $c.Observation $Context.Host);Issue=$c.Issue;Module=$c.Module;Method=$c.Method;Fingerprint=$c.Observation.Fingerprint;BootEstimateUtc=$Context.Host.BootEstimateUtc;BootIdentity=$Context.Host.BootIdentity;Run=$Context.RunId;ReleaseHash=$Context.ReleaseHash;State='Pending';UpdatedUtc=[datetime]::UtcNow.ToString('o');Data=$c.Observation.Data;BeforeLevel=$c.Observation.Level;Reason='Durable intent before mutation'}
            Save-TevaEntry $ledger $LedgerDir $entry
            Write-Host "Repair: $($c.Issue) / $($c.Method)"
            $attemptedThisPass=$true;$lastPassDispatched=$true
            $requestObservation=$c.Observation|Select-Object -Property *
            $requestObservation|Add-Member NoteProperty AttemptKey $entry.Key -Force
            $requestObservation|Add-Member NoteProperty RequiredEvidence @($c.DependencyEvidence) -Force
            try{$r=& $Transport $Context 'Repair' $c.Module 0 $requestObservation $c.Method}catch{$r=[pscustomobject]@{Ok=$false;Reason='TransportException';Value=$null}}
            if($c.Module -eq 'AppxStore'){$Context.VerifyAppx=@($Context.VerifyAppx)+@($c.Issue)}
            if($c.Module -eq 'Drivers'){$Context.VerifyDrivers=@($Context.VerifyDrivers)+@($c.Issue)}
            if($c.Module -eq 'Installer'){$Context.VerifyServices=@($Context.VerifyServices)+@($c.Issue.Substring(10))}
            if($c.Module -eq 'Tasks'){$Context.VerifyTasks=@($Context.VerifyTasks)+@([pscustomobject]@{Issue=$entry.Issue;Data=$entry.Data})}
            if($c.Method -eq 'wu.retry'){$Context.VerifyUpdates=@($Context.VerifyUpdates)+@($entry.Data)}
            if($c.Module -in @('Drivers','WindowsUpdate') -or $c.Issue -match '^(service|installer)\.(BFE|MpsSvc|Dnscache)$'){$Context.DeferredAccess=@()} # Service changes invalidate the run-local denial evidence.
            # The mutation response is not the verifier. New worker and new component observation.
            $mod=@($Modules|Where-Object Name -eq $c.Module)[0]
            try{$post=@(Get-TevaModuleRows $Context $mod $Transport)}catch{$post=@()}
            $observed=@($post|Where-Object {$_.Id -eq $c.Issue -and $_.Module -eq $c.Module})
            if($c.Module -in @('AppxStore','Storage','Installer','Services','Drivers','Tasks','KnownFolders','DNS')){$observed=@($observed|Where-Object {Test-TevaSameAttemptTarget $entry $_ $Context.Host})}
            if($post.Count){$rows=@($rows|Where-Object Module -ne $c.Module)+$post}
            # Refresh dependent modules in graph order before selecting their actions.
            $affected=@($c.Module)
            foreach($dependent in $Modules){if($dependent.Name -notin $affected -and @($dependent.Depends|Where-Object {$_ -in $affected}).Count){$affected+=$dependent.Name;try{$freshRows=@(Get-TevaModuleRows $Context $dependent $Transport);$rows=@($rows|Where-Object Module -ne $dependent.Name)+$freshRows}catch{}}}
            $state='VerificationUnknown';$reason=$r.Reason;$level='None'
            if($r.Ok){
                $reason=$r.Value.Reason
                if($r.Value.State -eq 'Uncertain'){$state='RollbackConflict'}
                elseif($r.Value.Reboot){$state='RebootPending'}
                elseif($r.Value.State -eq 'MitigationExecuted' -and $observed.Count -eq 1 -and $observed[0].Data.Start -eq 3 -and $observed[0].Data.ConfigIdentity -eq $entry.Data.ConfigIdentity){$state='Mitigated';$level='Configuration'}
                elseif($observed.Count -eq 1 -and $observed[0].State -eq 'Healthy'){$state='ObservedHealthy';if($r.Value.State -eq 'Executed'){$state='Verified'};$level=$observed[0].Level}
                elseif($r.Value.State -eq 'Skipped'){$state='Skipped'}
                elseif($observed.Count -eq 1 -and $observed[0].State -in @('Fault','Blocked','Preserved')){$state='Failed'}
            }elseif($c.Method -eq 'wu.datastore-rebuild'){$state='RollbackConflict';$reason='Interrupted datastore transaction requires review of retained directories and journal; '+$r.Reason}elseif($observed.Count -eq 1 -and $observed[0].State -eq 'Healthy'){$state='ObservedHealthy';$level=$observed[0].Level}
            $entry.State=$state;$entry.Reason=$reason;$entry.UpdatedUtc=[datetime]::UtcNow.ToString('o')
            try{Save-TevaEntry $ledger $LedgerDir $entry}catch{
                # Mutation may have happened. Stop rather than make additional unjournaled changes.
                throw "TEVA could not commit the outcome of $($c.Issue) / $($c.Method). Fresh observation: $state. Keep the existing ledger; reconcile before retrying. $($_.Exception.Message)"
            }
            $attempts+=[pscustomobject]@{Pass=$pass;Issue=$c.Issue;Method=$c.Method;Key=$entry.Key;State=$state;Verification=$level;Reason=$reason}
        }
        if($attempts.Count -ge $Context.Options.MaxActions){$stopReason='ActionBudget';break}
        if(-not $attemptedThisPass){$stopReason='NoApplicableMethod';break}
        $stopReason='PassBudget'
    }
    # Final audit: no mutation results are fed to probe functions except exact WUA identities.
    $final=$rows;if($lastPassDispatched){$final=@(Get-TevaSnapshot $Context $Modules $Transport)} # A later mutation-free full pass already supplies fresh final observations.
    $plan=@(Get-TevaPlan $Context.Host $final $Definitions $Context.Options $ledger $used)
    if(-not @($plan|Where-Object Disposition -eq Ready).Count){
        if(@($plan|Where-Object Disposition -match 'ReconcileRequired').Count){$stopReason='PendingReconciliation'}
        elseif(@($final|Where-Object State -in @('Fault','Blocked')).Count){$stopReason='Unresolved_NoEligibleImplementedMethod'}
        elseif(@($final|Where-Object State -eq 'Unknown').Count){$stopReason='NoConfirmedRepairableFault_EvidenceIncomplete'}
        else{$stopReason='NoLiveRepairRequired'}
    }
    if(-not @($plan|Where-Object Disposition -eq Ready).Count -and @($ledger.Values|Where-Object State -in @('Pending','Interrupted','RebootPending','VerificationUnknown','RollbackPending','RollbackConflict')).Count){$stopReason='PendingReconciliation'}
    if($Context.Options.Mode -eq 'Diagnostics' -and $Context.Options.ReadOnly -and $stopReason -ne 'PendingReconciliation'){$stopReason='DiagnosticsComplete'}
    $report=[pscustomobject]@{Schema=1;Run=$Context.RunId;Host=$Context.Host;Mode=$Context.Options.Mode;DeepAuthorized=[bool]$Context.Options.Deep;ReadOnly=[bool]$Context.Options.ReadOnly;TaskCoverage=(Get-TevaTaskCoverage $final);StopReason=$stopReason;Attempts=$attempts;Investigations=$investigations;Initial=$initial;Final=$final;RemainingPlan=$plan;Pending=@($ledger.Values|Where-Object State -in @('Pending','Interrupted','RebootPending','VerificationUnknown','RollbackPending','RollbackConflict')|Select-Object Key,Issue,Method,State,Reason);Coverage='Bounded; no permanent recurrence or end-to-end claim';Incidents=@(Get-TevaIncidentSummary $final);PassingChecks=@(Get-TevaPassingChecks $final)}
    if($advisory){$report|Add-Member NoteProperty AdvisoryInvestigations $advisory -Force}
    Write-TevaJson (Join-Path $Context.RunDirectory 'report.json') $report
    return $report
}
function Get-TevaHistoricalAssessment($Context,$Entries,$Rows){
    foreach($entry in @($Entries|Sort-Object Module,Issue,Method,Key)){
        $current=@($Rows|Where-Object {$_.Module -eq $entry.Module -and $_.Id -eq $entry.Issue});$state='CoverageOrTargetUnavailable';$grade='None'
        if($entry.Build -ne $Context.Host.Build -or ($entry.PSObject.Properties['UBR'] -and $entry.UBR -ne $Context.Host.UBR)){$state='HistoricalBuildChanged'}
        elseif($current.Count -gt 1){$state='AmbiguousCurrentIdentity'}
        elseif($current.Count -eq 1){
            $row=$current[0];$grade=$row.Level
            if(Test-TevaCurrentAttemptTarget $Context $entry $row){
                $state=switch($row.State){'Healthy'{'MatchingTargetScopedHealthy'} 'Fault'{'MatchingTargetCurrentFault'} 'Preserved'{'MatchingTargetPreserved'} 'Absent'{'MatchingTargetAbsent'} default{'MatchingTargetEvidenceIncomplete'}}
            }elseif($entry.PSObject.Properties['TargetIdentity'] -and $entry.TargetIdentity -and (Get-TevaTargetIdentity $row $Context.Host)){$state='TargetIdentityChangedOrDifferentContext'}
            elseif($row.State -eq 'Absent'){$state='CurrentObservationAbsent_IdentityUnproven'}
            elseif($row.State -eq 'Preserved'){$state='CurrentObservationPreserved_IdentityUnproven'}
            else{$state='HistoricalIdentityUnproven'}
        }
        [pscustomobject]@{Module=$entry.Module;Issue=$entry.Issue;Method=$entry.Method;HistoricalState=$entry.State;RecordedBuild=$entry.Build;RecordedUBR=$entry.UBR;CurrentAssessment=$state;CurrentGrade=$grade}
    }
}
function Invoke-TevaAdvisoryInvestigations($Context,$Evidence,$Rows,[scriptblock]$Transport){
    $results=@();$timer=[Diagnostics.Stopwatch]::StartNew();$started=0
    $cursor=if($Context.PSObject.Properties['AdvisoryCursor']){[int]$Context.AdvisoryCursor}else{0}
    $requests=@(Get-TevaAdvisoryRequests $Evidence $Rows $cursor @($Context.Options.Target))
    $eligible=@($requests|Where-Object {-not $Context.Options.Target -or $_.Module -in @($Context.Options.Target)})
    $queue=[Collections.Generic.List[object]]::new();foreach($request in $requests){$queue.Add($request)}
    $seen=@{}
    for($index=0;$index -lt $queue.Count;$index++){
        $req=$queue[$index];if($seen.ContainsKey($req.Family)){continue};$seen[$req.Family]=$true
        $result='DeferredBudget';$facts=@();$reason='Bounded advisory provider budget reached'
        if($Context.Options.Target -and $req.Module -notin @($Context.Options.Target)){$result='OutsideTarget';$reason='Targeted run excluded this provider'}
        elseif($started -lt 8 -and $timer.Elapsed.TotalSeconds -lt 119){
            $timeout=[Math]::Min(30,[int][Math]::Floor(120-$timer.Elapsed.TotalSeconds));$started++;try{$r=& $Transport $Context 'Advisory' $req.Family $timeout $req.InputRows ''
                if($r.Ok){$result='Completed';$reason='Provider returned; inspect individual facts; no repair authorization';$facts=@($r.Value|Where-Object {$_ -and $_.Check -match '^[a-z0-9.-]{1,80}$' -and $_.Outcome -in @('Observed','Unavailable','Preserved') -and ([string]$_.Fact).Length -le 1500 -and ([string]$_.Limit).Length -le 500}|Select-Object -First 16)}else{$result='Unavailable';$reason=$r.Reason}
            }catch{$result='Unavailable';$reason='AdvisoryTransportException'}
        }
        # A completed snapshot inventory selects a distinct follow-up, never repeats the same provider.
        if($req.Family -eq 'Backup' -and $result -in @('Completed','Unavailable')){
            if(-not $seen.ContainsKey('BackupIntent')){$queue.Insert($index+1,[pscustomobject]@{Family='BackupIntent';Module='Storage';InputRows=@();Priority=$req.Priority;EvidenceGap=$req.EvidenceGap;Scheduling='DistinctBackupFollowup'})}
        }
        if($req.Family -eq 'BackupIntent' -and $result -in @('Completed','Unavailable') -and -not $seen.ContainsKey('BackupWriters')){$queue.Insert($index+1,[pscustomobject]@{Family='BackupWriters';Module='Storage';InputRows=@();Priority=$req.Priority;EvidenceGap=$req.EvidenceGap;Scheduling='DistinctBackupFollowup'})}
        if($req.Family -eq 'BackupWriters' -and ($result -eq 'Unavailable' -or @($facts|Where-Object {$_.Check -eq 'backup.writers' -and $_.Outcome -eq 'Unavailable'}).Count) -and -not $seen.ContainsKey('BackupWriterFallback')){
            $queue.Insert($index+1,[pscustomobject]@{Family='BackupWriterFallback';Module='Storage';InputRows=@();Priority=$req.Priority;EvidenceGap=$req.EvidenceGap;Scheduling='PrimaryWriterQueryUnavailable'})
        }
        $results+=[pscustomobject]@{Family=$req.Family;Module=$req.Module;State=$result;Reason=$reason;Facts=$facts;Priority=$req.Priority;EvidenceGap=$req.EvidenceGap;Scheduling=$req.Scheduling;Utc=[datetime]::UtcNow.ToString('o')}
    }
    # Advance even if a provider timed out; do not retry it in this run.
    $next=$cursor;if($eligible.Count){$next=($cursor%$eligible.Count+1)%$eligible.Count}
    [pscustomobject]@{Results=$results;NextCursor=$next;Started=$started;Eligible=$eligible.Count;ElapsedSeconds=[math]::Round($timer.Elapsed.TotalSeconds,1)}
}
function Invoke-TevaFramework($Options,[string]$StateRoot,[string]$ReleaseHash,[string]$Lease,$ReleaseIdentity=$null){
    $engineVersion='1.5.0-rc10'
    if($ReleaseIdentity -and ($ReleaseIdentity.Version -cne $engineVersion -or $ReleaseIdentity.ManifestHash -ine $ReleaseHash -or $ReleaseIdentity.StageRoot -ine (Split-Path -Parent $PSScriptRoot))){throw 'Executing engine release identity mismatch'}
    $id=[datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)
    $run=Join-Path $StateRoot "runs\$id";New-TevaRuntimeDirectory $run
    $ledgerDir=Join-Path $StateRoot 'ledger';[IO.Directory]::CreateDirectory($ledgerDir)|Out-Null
    Write-Host "TEVA run $id"
    Write-Host 'TEVA: testing durable journal creation and replacement...'
    Test-TevaJournalPersistence $ledgerDir
    Write-Host 'TEVA: journal persistence check passed.'
    $ctx=[pscustomobject]@{RunId=$id;RunDirectory=$run;StateRoot=$StateRoot;Lease=$Lease;Options=$Options;Host=$null;Events=$null;VerifyUpdates=@();ReleaseHash=$ReleaseHash;WorkerLifetimes=[Collections.Generic.List[object]]::new()}
    $transport={param($c,$op,$m,$t,$o,$method) Invoke-TevaWorker $c $op $m $t $o $method}
    $h=& $transport $ctx 'Host' '' 45 $null ''
    if(-not $h.Ok){throw "Canonical host preflight failed: $($h.Reason)"}
    $ctx.Host=$h.Value
    if($ctx.Host.Build -lt 10240 -or $ctx.Host.InstallationType -ne 'Client' -or $ctx.Host.Architecture -notin @('AMD64','ARM64','x86')){throw 'Windows 10/11 native client architecture required'}
    $requested=@();if($Options.PSObject.Properties['PreserveIssue']){$requested=@($Options.PreserveIssue)};$save=($Options.PSObject.Properties['SavePreserveIntent'] -and $Options.SavePreserveIntent)
    $Options|Add-Member NoteProperty PreserveIssue @(Get-TevaPreserveIntent $StateRoot $ctx.Host.Machine $requested -Save:$save) -Force
    if($Options.PreserveIssue.Count){Write-Host ('Declared preservation (ordinary repairs blocked): '+($Options.PreserveIssue -join ', '))}
    else{Write-Host 'No declared preservation issue IDs; normal evidence and preservation gates remain.'}
    Write-Host ('Host: Windows build {0}.{1}, {2}, {3}; management: {4} (join: {5}; MDM: {6})' -f $ctx.Host.Build,$ctx.Host.UBR,$ctx.Host.Architecture,$ctx.Host.Edition,$ctx.Host.Managed,$ctx.Host.JoinState,$ctx.Host.MdmState)
    Write-Host ('Policy scopes: '+(@($ctx.Host.PolicyScopes.PSObject.Properties|ForEach-Object {"$($_.Name)=$($_.Value)"}) -join '; '))
    if($ctx.Host.Build -lt 19041 -or $ctx.Host.Architecture -ne 'AMD64'){Write-Warning 'Expanded compatibility target; this architecture/build has not been live qualified.'}
    $previous=$null
    $ctx|Add-Member NoteProperty EventChannelCursor 0 -Force
    $ctx|Add-Member NoteProperty AdvisoryCursor 0 -Force
    if(-not $Options.SkipEventHistory){try{
        $previous=Get-TevaPreviousEventHistory $ctx
        if($previous -and $previous.Evidence.PSObject.Properties['NextChannelCursor']){$ctx.EventChannelCursor=[Math]::Max(0,[int]$previous.Evidence.NextChannelCursor)}
        if($previous -and $previous.Evidence.PSObject.Properties['NextAdvisoryCursor']){$ctx.AdvisoryCursor=[Math]::Max(0,[int]$previous.Evidence.NextAdvisoryCursor)}
    }catch{Write-Warning 'Prior event history unavailable; repairs remain independent'}}
    $beforeEvents=Get-TevaOptionalEvents $ctx $transport
    Write-TevaJson (Join-Path $run 'events-before.json') $beforeEvents
    $ctx.Events=Get-TevaEventHints $beforeEvents
    try{
        $baselineEvidence=if($previous){$previous.Evidence}else{$null}
        $comparison=Compare-TevaEventHistory $baselineEvidence $beforeEvents
        Write-TevaJson (Join-Path $run 'event-history-comparison.json') @{Schema=1;PriorRun=$(if($previous){$previous.Run}else{$null});Comparison=$comparison}
    }catch{Write-Warning 'Event comparison unavailable; repairs remain independent'}
    Write-TevaJson (Join-Path $run 'configuration.json') @{Schema=1;ReleaseHash=$ReleaseHash;ReleaseIdentity=$ReleaseIdentity;Host=$ctx.Host;Options=$Options}
    $modules=@(Get-TevaModuleOrder @(Read-TevaJson "$PSScriptRoot/../policy/modules.json"));$defs=(Read-TevaJson "$PSScriptRoot/../policy/repair-definitions.json").Methods
    if($Options.PSObject.Properties['ResolveConflictAttempt'] -and $Options.ResolveConflictAttempt){
        $ledger=Read-TevaLedger $ledgerDir $ctx.Host.Machine
        $key=$Options.ResolveConflictAttempt
        if(-not $ledger.ContainsKey($key) -or $ledger[$key].State -notin @('RollbackConflict','RollbackPending')){throw 'No unresolved matching conflict'}
        $entry=$ledger[$key]
        $resolution=& $transport $ctx 'ConflictReview' $entry.Module 90 $entry $entry.Method
        if(-not $resolution.Ok){Write-Warning ("Conflict review refused: "+$resolution.Reason)}else{Write-Host "Conflict reviewed: $($resolution.Value); original journal retained"}
    }
    if($Options.UndoMapsAttempt){
        $ledger=Read-TevaLedger $ledgerDir $ctx.Host.Machine
        if(-not $ledger.ContainsKey($Options.UndoMapsAttempt)){throw 'Attempt key not found'}
        $entry=$ledger[$Options.UndoMapsAttempt]
        if($entry.State -ne 'Mitigated' -or $entry.Method -ne 'maps.manual' -or (-not (Test-TevaOperationPolicy $ctx.Host 'Services'))){throw 'Rollback requires a verified mitigation and no detected management markers'}
        if(-not (Test-TevaHistoricalHost $ctx $entry)){throw 'Rollback historical machine/build/user identity not established'}
        $original=Read-TevaJson (Join-Path $ledgerDir "$($entry.Key).json")
        $entry.State='RollbackPending';$entry.UpdatedUtc=[datetime]::UtcNow.ToString('o');Save-TevaEntry $ledger $ledgerDir $entry
        $r=& $transport $ctx 'Rollback' 'Services' 0 $original 'maps.manual'
        $svcModule=@($modules|Where-Object Name -eq Services)[0]
        $after=@(Get-TevaModuleRows $ctx $svcModule $transport|Where-Object Id -eq 'service.MapsBroker')
        if($r.Ok -and $r.Value.State -eq 'Executed' -and $after.Count -eq 1 -and $after[0].Data.Start -eq 2 -and $after[0].Data.ConfigIdentity -eq $original.Data.ConfigIdentity){$entry.State='RolledBack'}
        elseif($r.Ok -and $r.Value.State -eq 'Skipped'){$entry.State='RollbackConflict'}
        $entry.Reason="Rollback outcome: $($entry.State)";Save-TevaEntry $ledger $ledgerDir $entry
        Write-TevaJson (Join-Path $run 'rollback.json') @{Attempt=$entry.Key;State=$entry.State;Observation=$after}
        Write-Host "Rollback: $($entry.State)"
    }
    $report=Invoke-TevaConvergence $ctx $modules $defs $ledgerDir $transport $beforeEvents
    $report|Add-Member NoteProperty ReleaseIdentity $ReleaseIdentity -Force
    Write-TevaJson (Join-Path $run 'report.json') $report
    $advisory=$report.AdvisoryInvestigations
    if($advisory){try{Write-TevaJson (Join-Path $run 'advisory-investigations.json') $advisory}catch{Write-Warning 'Supplemental evidence persistence unavailable'}}
    # Retain identical priority channels, but rotate remaining channels when coverage was partial.
    if($beforeEvents.Unexamined -gt 0 -and $beforeEvents.PSObject.Properties['NextChannelCursor']){$ctx.EventChannelCursor=[int]$beforeEvents.NextChannelCursor}
    $afterEvents=Get-TevaOptionalEvents $ctx $transport
    if($advisory){$afterEvents|Add-Member NoteProperty NextAdvisoryCursor $advisory.NextCursor -Force}
    Write-TevaJson (Join-Path $run 'events-after.json') $afterEvents
    try{Write-TevaJson (Join-Path $run 'worker-lifetimes.json') @{Schema=1;Scope='Run-scoped PID hashes and observed worker lifetimes, not proof of causal attribution';Rows=@($ctx.WorkerLifetimes.ToArray())}}catch{Write-Warning 'Worker provenance persistence unavailable'}
    $during=$null
    try{$during=Compare-TevaEventHistory $beforeEvents $afterEvents;Write-TevaJson (Join-Path $run 'event-run-comparison.json') $during}catch{Write-Warning 'During-run event comparison unavailable'}
    $correlations=@();try{$correlations=@(Find-TevaEventComponentCorrelation $afterEvents $report.Final);Write-TevaJson (Join-Path $run 'event-component-correlation.json') @{Schema=1;Matches=$correlations}}catch{Write-Warning 'Event-component correlation unavailable'}
    $ledgerSummary=Read-TevaLedger $ledgerDir $ctx.Host.Machine
    $retention=$null
    try{
        $prune=($Options.PSObject.Properties['PruneInactiveWorkerTemps'] -and $Options.PruneInactiveWorkerTemps -and -not $Options.ReadOnly -and -not $report.Pending.Count)
        $retention=Get-TevaRetention $ctx $prune
        Write-TevaJson (Join-Path $run 'retention.json') $retention
    }catch{Write-Warning 'Retention assessment unavailable; history and releases preserved'}
    $priorVerified=@($ledgerSummary.Values|Where-Object State -in @('Verified','ObservedHealthy')|Where-Object {$_.Issue -notin @($report.Attempts|ForEach-Object Issue)})
    $historical=@();try{$historical=@(Get-TevaHistoricalAssessment $ctx $priorVerified $report.Final)}catch{Write-Warning 'Additional historical assessment unavailable; original ledger unchanged'}
    $priorHealthy=@(foreach($e in $priorVerified){if(@($report.Final|Where-Object {$_.State -eq 'Healthy' -and (Test-TevaCurrentAttemptTarget $ctx $e $_)}).Count -eq 1){$e}})
    $priorGroups=@($priorHealthy|Group-Object Module,Issue,@{Expression={if($_.PSObject.Properties['TargetIdentity'] -and $_.TargetIdentity){$_.TargetIdentity}else{$_.Key}}})
    $tpmLifecycle='CoverageUnavailable'
    try{
        $currentTpm=@($report.Final|Where-Object Id -eq 'platform.tpm-restart')
        foreach($d in @(Get-ChildItem -LiteralPath (Join-Path $StateRoot 'runs') -Directory -Force|Where-Object {$_.Name -match '^\d{8}-\d{6}-[a-f0-9]{8}$' -and $_.Name -lt $id}|Sort-Object Name -Descending|Select-Object -First 12)){
            $path=Join-Path $d.FullName 'report.json'
            if(-not (Test-TevaTrustedDirectory $d.FullName) -or -not (Test-TevaTrustedDirectory $path) -or (Get-Item -LiteralPath $path).Length -gt 33554432){continue}
            $old=Read-TevaJson $path;$oldTpm=@($old.Final|Where-Object Id -eq 'platform.tpm-restart')
            if($old.Host.Machine -ne $ctx.Host.Machine -or $oldTpm.Count -ne 1 -or $currentTpm.Count -ne 1){continue}
            $tpmLifecycle=Get-TevaTpmBootAssessment $old.Host $ctx.Host $oldTpm[0] $currentTpm[0];break
        }
    }catch{}
    $report|Add-Member NoteProperty TpmBootAssessment $tpmLifecycle -Force
    $outcome=if($report.Pending.Count){'PendingJournalReconciliation'}elseif($report.StopReason -in @('ActionBudget','PassBudget')){$report.StopReason}elseif(@($report.Incidents|Where-Object Classification -match '^Confirmed' | Where-Object Classification -ne 'ConfirmedRestartRequirement').Count){'Unresolved_ConfirmedScopedIssue'}elseif(@($report.Incidents|Where-Object Classification -eq 'PendingPhysicalPresenceOperation').Count){'PendingPhysicalPresenceOperation'}elseif(@($report.Incidents|Where-Object Classification -eq 'PhysicalPresencePrerequisite').Count){'PhysicalPresencePrerequisite'}elseif(@($report.Incidents|Where-Object Classification -eq 'ConfirmedRestartRequirement').Count){'AwaitingRestartVerification'}elseif($report.Incidents.Count){'Completed_WithDiagnosticLimitations'}else{'Completed_NoConfirmedFaults'}
    $report|Add-Member NoteProperty OutcomeClassification $outcome -Force
    $lines=@("TEVA $engineVersion PARTIAL $($Options.Mode)","Run: $id","Event history: $($ctx.Events.Status); after: $($afterEvents.Status) (optional, bounded)","Stop: $($report.StopReason)","Investigations attempted: $($report.Investigations.Count)","Methods attempted: $($report.Attempts.Count)","Verified scoped observations: $(@($report.Attempts|Where-Object State -eq Verified).Count)","Pending reconciliation: $($report.Pending.Count)",'No reboot initiated; no permanent repair claim.','')
    if($ReleaseIdentity){$lines+="Runtime release: $($ReleaseIdentity.Version); stage $($ReleaseIdentity.StageId); manifest $($ReleaseIdentity.ManifestHash); source $($ReleaseIdentity.SourceVerification); stage $($ReleaseIdentity.StageVerification); $($ReleaseIdentity.Qualification)";$lines+='Exact source and stage paths are recorded in the private report.json, not the shareable summary.'}
    else{$lines+='Runtime identity unavailable (direct engine invocation).'}
    $lines+="Outcome classification (scoped): $outcome"
    $lines+="Declared preservation (exact ordinary repair issue IDs): $($Options.PreserveIssue -join ', ')"
    $lines+="TPM cross-boot assessment: $tpmLifecycle; no repair or authentication success inferred."
    if($retention){$lines+="Retention: $($retention.Status); prior-boot empty worker directories eligible $($retention.EligibleEmptyTemps), removed $($retention.Removed); staged releases retained $($retention.StagedReleaseCount)"}
    foreach($resolved in @($ledgerSummary.Values|Where-Object {$_.PSObject.Properties['Resolution']}|Sort-Object Issue,Method)){$lines+="Reviewed conflict: $($resolved.Issue) / $($resolved.Method): $($resolved.OriginalState) -> $($resolved.State) ($($resolved.Resolution)); original journal retained"}
    $lines+="Component repair authorized: $(-not $Options.ReadOnly); deep methods authorized: $($Options.Deep); explicit Maps rollback requested: $([bool]$Options.UndoMapsAttempt)"
    $taskCoverage=$report.TaskCoverage
    if($taskCoverage.Status -eq 'Unavailable'){$lines+='Task inventory coverage: unavailable; no completeness claim.'}
    else{$lines+="Task inventory coverage: $($taskCoverage.Status); enumerated $($taskCoverage.Enumerated); cap $($taskCoverage.Limit); task execution not tested."}
    $lines+='Observation totals (not component counts):' 
    foreach($g in @($report.Final|Group-Object State)){$lines+="  $($g.Name): $($g.Count)"}
    $lines+='Passing checks by evidence level (not whole-component health):'
    foreach($g in @($report.PassingChecks|Group-Object Grade)){$lines+="  $($g.Name): $($g.Count)"}
    $lines+="Distinct unresolved incidents or evidence gaps: $($report.Incidents.Count)"
    $lines+=''
    $lines+="Prior verified/observed repairs currently passing scoped checks: $($priorGroups.Count)"
    foreach($g in $priorGroups){$e=$g.Group[0];$lines+="  $($e.Module) / $($e.Issue) (matching target; $($g.Count) historical records)"}
    $lines+="Prior verified/observed records without matching current healthy target: $($priorVerified.Count-$priorHealthy.Count)"
    $lines+='Historical target assessment (no journal change):'
    foreach($hrow in @($historical|Select-Object -First 100)){$lines+="  $($hrow.Module) / $($hrow.Issue) / $($hrow.Method): $($hrow.HistoricalState); $($hrow.CurrentAssessment); current grade $($hrow.CurrentGrade); recorded build $($hrow.RecordedBuild).$($hrow.RecordedUBR)"}
    if($historical.Count -gt 100){$lines+="  Omitted $($historical.Count-100) historical assessments; private report retains them."}
    if($advisory){foreach($decision in @($advisory.Results)){$lines+="Supplemental scheduling: $($decision.Family); $($decision.State); priority $($decision.Priority); evidence gap $($decision.EvidenceGap); $($decision.Scheduling)"}}
    if($during){$lines+='During-run sampled event comparison (not all events):';foreach($g in @($during.Rows|Group-Object State)){$lines+="  $($g.Name): $($g.Count)"}}
    if(-not $report.Attempts.Count){
        if($report.StopReason -eq 'DiagnosticsComplete'){$lines+='Diagnostics completed; component repair was not authorized. Review findings before selecting an explicit repair mode.'}
        elseif($report.StopReason -eq 'NoLiveRepairRequired'){$lines+='No qualifying live fault identified by implemented checks; no repair needed within that scope.'}
        elseif($report.StopReason -eq 'NoConfirmedRepairableFault_EvidenceIncomplete'){$lines+='No confirmed repairable fault; some evidence remains unavailable.'}
        else{$lines+='No repair dispatched; inspect remaining plan and component blockers. This is not an all-clear.'}
    }
    $lines+='';foreach($iv in $report.Investigations){$lines+="Investigation $($iv.Module): $($iv.Reason); qualified observations $($iv.QualifiedBefore) -> $($iv.QualifiedAfter)"}
    $currentIssues=@($report.Final|Where-Object State -in @('Fault','Blocked','Unknown')|ForEach-Object Id)
    foreach($old in @($ledgerSummary.Values|Where-Object {$_.State -eq 'Failed' -and $_.Run -ne $id -and $_.Issue -in $currentIssues}|Sort-Object Issue,Method)){
        $lines+="Prior failed method (historical; current target not necessarily matched): $($old.Issue) / $($old.Method): $($old.Reason)"
        if($old.Reason -match '^MSI exit 1603(?:;|$)'){$lines+='  Fatal installer result is not a cause diagnosis; no automatic retry merely to obtain a log.'}
    }
    $lines+='';foreach($a in $report.Attempts){$lines+="$($a.Issue) / $($a.Method): $($a.State) [$($a.Verification)] - $($a.Reason)"}
    $lines+='';foreach($incident in @($report.Incidents)){
        $lines+="$($incident.Id): $($incident.Classification)"
        if($incident.Classification -eq 'DiagnosticLimitation'){$lines+="  $($incident.Observations.Count) inconclusive access checks; not evidence of a Windows fault. Details in report.json."}
        else{foreach($o in $incident.Observations){$lines+="  $($o.Id): $($o.Reason)"}}
    }
    $lines+=@(Get-TevaPendingText $report.Pending)
    foreach($p in @($report.RemainingPlan|Where-Object {$_.Disposition -ne 'Ready'})){
        $line="$($p.Issue) / $($p.Method): $($p.Disposition)"
        if($p.PSObject.Properties['Blockers'] -and $p.Blockers.Count -gt 1){$line+=" (all blockers: $($p.Blockers -join ', '))"}
        if($p.Disposition -eq 'OperationPolicyNotCleared'){
            $scope=if($p.Method -eq 'task.msi-restore'){'Installer'}else{$p.Module}
            $line+=" (scope $scope = $($ctx.Host.PolicyScopes.$scope); management $($ctx.Host.Managed); policy not overridden)"
        }
        $lines+=$line
    }
    $lines+='';$lines+='Suggested next steps (recommendations only; no repair authorized by advice):'
    try{
        $guidance=@(Get-TevaRecommendations $report $ledgerSummary $ctx.Host.Build|Sort-Object @{Expression={switch($_.Priority){'ReconcileFirst'{0} 'InvestigateIfAffected'{1} 'EvidenceNeeded'{2} 'Low_IfUnused'{3} default{4}}}},Issue)
        $eventAdvice=@(Get-TevaEventAdvice $during $afterEvents $ctx.WorkerLifetimes)
        $leads=@(Get-TevaEventLeads $afterEvents $ctx.WorkerLifetimes $report.Final $advisory)
        $detailRows=@(Get-TevaIncidentDetails $report $correlations $advisory $guidance)
        $report|Add-Member NoteProperty HistoricalAssessment $historical -Force
        $report|Add-Member NoteProperty AdvisoryInvestigations $advisory -Force
        $report|Add-Member NoteProperty EventLeads $leads -Force
        $report|Add-Member NoteProperty IncidentDetails $detailRows -Force
        Write-TevaJson (Join-Path $run 'report.json') $report
        $lines+=@(Get-TevaIncidentDetailText $detailRows)
        if($advisory){$lines+='Supplemental investigations (pre-plan evidence; no independent repair authorization):';foreach($iv in @($advisory.Results)){$lines+="  $($iv.Family): $($iv.State) - $($iv.Reason)";foreach($fact in @($iv.Facts)){$lines+="    $($fact.Check): $($fact.Outcome) - $($fact.Fact). Limit: $($fact.Limit)"}}}
        if($afterEvents.PSObject.Properties['Details']){$lines+="Structured event detail records: $(@($afterEvents.Details).Count); omitted by detail sampling: $($afterEvents.DetailOmitted); correlated leads: $($leads.Count); event enumeration stop: $($afterEvents.BudgetStop) (not fault counts)."}
        $lines+=@(Get-TevaEventLeadText $leads)
        try{Write-TevaJson (Join-Path $run 'recommendations.json') @{Schema=1;Run=$ctx.RunId;Incidents=$guidance;Events=$eventAdvice;Scope='Report-only; no repair authorization; no raw event text'}}catch{$lines+='  Could not save recommendations.json; terminal guidance follows.'}
        if(-not $guidance.Count){$lines+='  No unresolved incident requiring advice within the implemented checks.'}
        foreach($a in $guidance){
            $lines+="  [$($a.Priority)] $($a.Issue)"
            $lines+="    Next: $($a.NextStep)";$lines+="    Research: $($a.Research)"
            if($a.Reference){$lines+="    Official reference: $($a.Reference)"}
            if($a.Avoid){$lines+="    Avoid: $($a.Avoid)"}
        }
        if($eventAdvice.Count){$lines+='Newer sampled event candidates (maximum 12, not every event):';foreach($a in $eventAdvice){$lines+="  $($a.Provider) / $($a.EventId) (level $($a.Level)): $($a.NextStep)";if($a.Reference){$lines+="    Official reference: $($a.Reference)"}}}
        elseif($during){$lines+='No advancing event group selected for advice; this is not proof that no events occurred.'}
        if($afterEvents.Status -eq 'Partial'){$lines+="Event coverage partial: $($afterEvents.Unexamined) channels unexamined; supplemental rotation continues on subsequent runs. Do not enable or clear logs to improve coverage."}
        elseif($afterEvents.Status -in @('Skipped','Unavailable')){$lines+='Event evidence skipped or unavailable; component guidance remains independent.'}
    }catch{$lines+='  Advisory generation unavailable; repair outcome and journal are unchanged.'}
    $lines|Set-Content -LiteralPath (Join-Path $run 'SUMMARY.txt') -Encoding UTF8
    $lines|Write-Host;Write-Host "Private report directory: $run"
    if(-not ($Options.PSObject.Properties['NoDesktopReport'] -and $Options.NoDesktopReport)){
        try{
            $desktop=[Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory)
            $noRedaction=($Options.PSObject.Properties['NoReportRedaction'] -and $Options.NoReportRedaction)
            $share=@(ConvertTo-TevaShareText $lines $report $afterEvents $during -NoRedaction:$noRedaction)
            $sharePath=Write-TevaDesktopReport $desktop $id $share
            Write-Host "Desktop TXT report: $sharePath"
            Write-Host 'RECOMMENDED NEXT STEP: Review and redact the Desktop TXT report, then upload it to your favorite AI assistant.'
            Write-Host 'Describe your symptoms and ask for step-by-step instructions to fix remaining confirmed issues. Use the suggested prompt inside the report.'
            Write-Host 'Verify AI advice before running commands. Upload only reviewed text, never private TEVA-State. TEVA does not send anything automatically.'
        }catch{Write-Warning 'Desktop export unavailable or incomplete. Private report retained. Paste reviewed terminal output or selected SUMMARY.txt text into your favorite AI assistant and ask for a safe step-by-step repair plan. No repair outcome changed.'}
    }else{Write-Host 'Desktop report disabled by request. Optionally paste reviewed terminal output into your favorite AI assistant and ask how to fix remaining confirmed issues.'}
    return $report
}
Export-ModuleMember -Function Resolve-TevaEventResult,Get-TevaOptionalEvents,Get-TevaEventHints,Invoke-TevaFramework,Invoke-TevaConvergence,Get-TevaSnapshot,Read-TevaLedger,Save-TevaEntry,Test-TevaCurrentAttemptTarget,Get-TevaHistoricalAssessment,Invoke-TevaAdvisoryInvestigations
