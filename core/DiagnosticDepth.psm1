$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
# Read-only evidence helpers. Never produce a method ID or execute a repair.
function Get-TevaTransitionAssessment($First,$Last,[long]$ElapsedMs){
    if(-not $First -or -not $Last -or $First.State -notin @(2,3,5,6)){return 'TransitionEvidenceUnavailable'}
    if($Last.State -ne $First.State){return 'TransitionStateChanged'}
    if($Last.Checkpoint -gt $First.Checkpoint){return 'ServiceTransitionProgressing'}
    if($Last.Checkpoint -ne $First.Checkpoint -or $Last.WaitHint -ne $First.WaitHint -or $First.WaitHint -le 0){return 'TransitionEvidenceIncomplete'}
    if($ElapsedMs -ge [long]$First.WaitHint){return 'ServiceTransitionStalled'}
    return 'TransitionWaitHintNotElapsed'
}
function Get-TevaServiceTransitionRows([scriptblock]$Enumerate={Get-Service -ErrorAction Stop},[scriptblock]$Query={param($n) Get-TevaScmStatus $n},[int]$BudgetMs=8000){
    $pending=@(& $Enumerate|Where-Object {$_.Status -in @('StartPending','StopPending','ContinuePending','PausePending') -and $_.Name -match '^[A-Za-z0-9_.-]{1,140}$'}|Sort-Object Name)
    $timer=[Diagnostics.Stopwatch]::StartNew();$samples=@()
    foreach($svc in @($pending|Select-Object -First 16)){
        try{$s=& $Query $svc.Name;if($s.State -in @(2,3,5,6)){$samples+=[pscustomobject]@{Name=$svc.Name;First=$s;Start=$timer.ElapsedMilliseconds}}}catch{New-TevaObservation ('service-transition.'+$svc.Name) 'Unknown' 'Native transition status unavailable; no service mutation'}
    }
    if($samples.Count -and $timer.ElapsedMilliseconds -lt $BudgetMs){Start-Sleep -Milliseconds ([int]($BudgetMs-$timer.ElapsedMilliseconds))}
    foreach($sample in $samples){
        try{$last=& $Query $sample.Name;$elapsed=$timer.ElapsedMilliseconds-$sample.Start;$assessment=Get-TevaTransitionAssessment $sample.First $last $elapsed
            $state=switch($assessment){'ServiceTransitionStalled'{'Fault'} 'TransitionStateChanged'{'Preserved'} 'ServiceTransitionProgressing'{'Preserved'} default{'Unknown'}}
            New-TevaObservation ('service-transition.'+$sample.Name) $state "$assessment; SCM state $($sample.First.State) -> $($last.State); checkpoint $($sample.First.Checkpoint) -> $($last.Checkpoint); wait hint $($sample.First.WaitHint) ms; observed $elapsed ms; exit $($last.ExitCode); no termination or start authorized" '' @() 'Runtime'
        }catch{New-TevaObservation ('service-transition.'+$sample.Name) 'Unknown' 'Second SCM transition status unavailable'}
    }
    if($pending.Count -gt 16){New-TevaObservation 'service-transition.coverage' 'Unknown' 'Transition candidate cap reached; remaining services untested'}
}
# Only bounded, read-only TPM methods are permitted here. No raw native output or owner authorization is retained.
function ConvertTo-TevaTpmUInt32($Value){
    if($null -eq $Value -or $Value -is [bool] -or $Value -is [string] -or $Value -is [array]){return $null}
    if($Value -isnot [byte] -and $Value -isnot [uint16] -and $Value -isnot [uint32] -and $Value -isnot [uint64] -and $Value -isnot [int16] -and $Value -isnot [int32] -and $Value -isnot [int64]){return $null}
    if($Value -lt 0 -or $Value -gt [uint32]::MaxValue){return $null}
    return [uint32]$Value
}
function Get-TevaTpmInformationFlags([uint32]$Information){
    $names=@('SHUTDOWN','REBOOT','TPM_FORCE_CLEAR','PHYSICAL_PRESENCE','TPM_ACTIVATE','TPM_TAKE_OWNERSHIP','TPM_CREATE_EK','TPM_OWNERAUTH','TPM_SRK_AUTH','TPM_DISABLE_OWNER_CLEAR','TPM_SRKPUB','TPM_READ_SRKPUB','TPM_BOOT_COUNTER','TPM_AD_BACKUP','TPM_AD_BACKUP_PHASE_I','TPM_AD_BACKUP_PHASE_II','LEGACY_CONFIGURATION','EK_CERTIFICATE','TCG_EVENT_LOG','NOT_REDUCED','GENERIC_ERROR','DEVICE_LOCK_COUNTER','DEVICEID','ATTESTATION_VULNERABILITY')
    for($i=0;$i -lt $names.Count;$i++){if($Information -band (1 -shl ($i+1))){'INFORMATION_'+$names[$i]}}
    if(($Information -band [uint32]4261412865) -ne 0){'UNKNOWN_INFORMATION_BITS'}
}
function Get-TevaTpmRequestName([uint32]$Request){
    switch($Request){0{'None'} 1{'Enable'} 2{'Disable'} 3{'Activate'} 4{'Deactivate'} 5{'Clear'} 6{'EnableActivate'} 7{'DeactivateDisable'} 8{'AllowOwner'} 9{'PreventOwner'} 10{'EnableActivateAllowOwner'} 11{'DeactivateDisablePreventOwner'} 12{'DeferredFieldUpgrade'} 14{'ClearEnableActivate'} 15{'RequireProvisionPresence'} 16{'RemoveProvisionPresenceRequirement'} 17{'RequireClearPresence'} 18{'RemoveClearPresenceRequirement'} 19{'RequireMaintenancePresence'} 20{'RemoveMaintenancePresenceRequirement'} 21{'EnableActivateClear'} 22{'EnableActivateClearEnableActivate'} default{'UnknownOperation'}}
}
function ConvertTo-TevaTpmAttestation($Result){
    $record=[ordered]@{Status='Unavailable';ReturnCode=$null;Ready=$null;Capable=$null}
    if(-not $Result){return [pscustomobject]$record}
    $record.ReturnCode=$Result.Code
    if($Result.Timeout){$record.Status='Timeout';return [pscustomobject]$record}
    if($null -eq $Result.Code -or $Result.Code -ne 0){$record.Status='Failed';return [pscustomobject]$record}
    if($Result.Output -isnot [string] -or $Result.Output.Length -gt 65536){$record.Status='UnavailableOrLocalized';return [pscustomobject]$record}
    foreach($entry in @(@{Key='Ready';Label='Ready For Attestation'},@{Key='Capable';Label='Is Capable For Attestation'})){
        $pattern='(?im)^[ \t]*-?[ \t]*'+[regex]::Escape($entry.Label)+'[ \t]*:[ \t]*(True|False)[ \t]*\r?$'
        $matchesFound=[regex]::Matches($Result.Output,$pattern)
        if($matchesFound.Count -eq 1){$record[$entry.Key]=($matchesFound[0].Groups[1].Value -ieq 'True')}
    }
    if($record.Ready -is [bool] -and $record.Capable -is [bool]){$record.Status='Sampled'}else{$record.Status='UnavailableOrLocalized'}
    [pscustomobject]$record
}
function Get-TevaTpmMethodSample([string]$Method,[scriptblock]$Query){
    $fields=switch($Method){'IsReady'{@('IsReady')} 'IsReadyInformation'{@('IsReady','Information')} 'GetPhysicalPresenceRequest'{@('Request')} 'GetPhysicalPresenceResponse'{@('Request','Response')} 'GetPhysicalPresenceTransition'{@('Transition')} default{throw 'Unsupported read-only TPM probe'}}
    $record=[ordered]@{Status='Unavailable';ReturnCode=$null;ErrorCode=$null}
    foreach($field in $fields){$record[$field]=$null}
    try{
        $result=& $Query $Method
        $record.ReturnCode=ConvertTo-TevaTpmUInt32 $result.ReturnValue
        if($null -eq $record.ReturnCode){$record.Status='InvalidResult'}
        elseif($record.ReturnCode -ne 0){$record.Status='Failed'}
        else{
            $record.Status='Sampled'
            foreach($field in $fields){
                if($field -eq 'IsReady'){if($result.IsReady -is [bool]){$record[$field]=$result.IsReady}}else{$record[$field]=ConvertTo-TevaTpmUInt32 $result.$field}
                if($null -eq $record[$field]){$record.Status='InvalidResult'}
            }
        }
    }catch{$record.Status='QueryUnavailable';$record.ErrorCode=$_.Exception.HResult}
    [pscustomobject]$record
}
function Get-TevaTpmEvidence([scriptblock]$Query,[scriptblock]$Tool){
    $ready=Get-TevaTpmMethodSample 'IsReady' $Query
    $info=Get-TevaTpmMethodSample 'IsReadyInformation' $Query
    $request=Get-TevaTpmMethodSample 'GetPhysicalPresenceRequest' $Query
    $response=Get-TevaTpmMethodSample 'GetPhysicalPresenceResponse' $Query
    $transition=[pscustomobject]@{Status='NotApplicable';ReturnCode=$null;Transition=$null}
    if($request.Status -eq 'Sampled' -and $request.Request -ne 0){$transition=Get-TevaTpmMethodSample 'GetPhysicalPresenceTransition' $Query}
    try{$attestation=ConvertTo-TevaTpmAttestation (& $Tool)}catch{$attestation=[pscustomobject]@{Status='QueryUnavailable';ReturnCode=$null;ErrorCode=$_.Exception.HResult;Ready=$null;Capable=$null}}
    $flags=@();if($info.Status -eq 'Sampled'){$flags=@(Get-TevaTpmInformationFlags $info.Information)}
    $name='Unavailable';if($request.Status -eq 'Sampled'){$name=Get-TevaTpmRequestName $request.Request}
    [pscustomobject]@{Ready=$ready;Information=$info;Flags=$flags;Request=$request;RequestName=$name;Response=$response;Transition=$transition;Attestation=$attestation}
}
function Get-TevaTpmRestartRow($Tpm,$Evidence=$null){
    if(-not $Tpm -or $Tpm.TpmPresent -isnot [bool]){return (New-TevaObservation 'platform.tpm-restart' 'Unknown' 'TPM presence unavailable')}
    if(-not $Tpm.TpmPresent){return (New-TevaObservation 'platform.tpm-restart' 'Preserved' 'TPM absent; restart applicability not established' '' @() 'Configuration' @{Classification='NotApplicable'})}
    $marker=$null;if($Tpm.RestartPending -is [bool]){$marker=$Tpm.RestartPending}
    $data=@{RestartPending=$marker;Classification='InsufficientDiagnosticEvidence';Evidence=$Evidence;TpmReady=$Tpm.TpmReady;TpmOwned=$Tpm.TpmOwned;LockedOut=$Tpm.LockedOut}
    $state='Unknown';$reason='Required TPM evidence unavailable; no actionable provisioning defect established'
    $requestKnown=($Evidence -and $Evidence.Request.Status -eq 'Sampled')
    $infoKnown=($Evidence -and $Evidence.Information.Status -eq 'Sampled')
    $readyKnown=($Evidence -and $Evidence.Ready.Status -eq 'Sampled')
    $attKnown=($Evidence -and $Evidence.Attestation.Status -eq 'Sampled')
    if($requestKnown -and $Evidence.Request.Request -ne 0){
        $state='Blocked';$data.Classification='PendingPhysicalPresenceOperation';$reason="Pending firmware operation $($Evidence.Request.Request) ($($Evidence.RequestName)); transition $($Evidence.Transition.Transition) [$($Evidence.Transition.Status)]; do not restart or approve firmware prompts until operation and recovery prerequisites are reviewed"
    }elseif($infoKnown -and ($Evidence.Information.Information -band 24)){
        $state='Blocked';$data.Classification='PhysicalPresencePrerequisite';$reason='Detailed readiness flags indicate a clear/physical-presence prerequisite; exact operation and safe recovery not established; withhold restart guidance'
    }elseif($infoKnown -and ($Evidence.Information.Information -band 6)){
        $state='Blocked';$data.Classification='ConfirmedRestartRequirement';$reason='Detailed readiness information independently reports reboot/shutdown; review pending-operation evidence before any transition'
    }elseif($readyKnown -and $infoKnown -and $Evidence.Ready.IsReady -eq $false -and $Evidence.Information.IsReady -eq $false -and $Tpm.TpmReady -eq $false){
        $state='Fault';$data.Classification='ConfirmedScopedReadinessFailure';$reason='Basic and detailed TPM readiness queries report not ready; functional failure, cause and repair applicability not established'
    }elseif($marker -eq $false){
        $state='Healthy';$data.Classification='NoRestartRequirementReported';$reason='TPM reports RestartPending=False; marker only; no authentication or functional recovery inferred'
    }elseif($marker -eq $true -and $readyKnown -and $infoKnown -and $requestKnown -and $attKnown -and $Evidence.Response.Status -eq 'Sampled' -and $Tpm.TpmReady -eq $true -and $Tpm.LockedOut -is [bool] -and -not $Tpm.LockedOut -and $Evidence.Ready.IsReady -eq $true -and $Evidence.Information.IsReady -eq $true -and $Evidence.Information.Information -eq 0 -and $Evidence.Request.Request -eq 0){
        if($Evidence.Attestation.Ready -eq $true -and $Evidence.Attestation.Capable -eq $true){$data.Classification='InconclusiveStatusDiscrepancy';$reason='TPM provisioning and attestation readiness passed; no pending physical-presence operation or independent restart requirement detected; RestartPending=True remains unexplained; no actionable TPM defect established'}
        else{$data.Classification='AttestationReadinessLimitation';$reason='Attestation readiness or capability is not established; no end-to-end attestation test or actionable provisioning defect established'}
    }
    $reason+='; preserve TPM keys, credentials and protectors'
    if($Evidence){$reason+="; marker=$marker; basic ready=$($Tpm.TpmReady); locked out=$($Tpm.LockedOut); IsReady=$($Evidence.Ready.IsReady) [$($Evidence.Ready.Status), rc=$($Evidence.Ready.ReturnCode)]; IsReadyInformation=$($Evidence.Information.IsReady) mask=$($Evidence.Information.Information) [$($Evidence.Information.Status), rc=$($Evidence.Information.ReturnCode)]; flags=$($Evidence.Flags -join ','); request=$($Evidence.Request.Request) ($($Evidence.RequestName)) [$($Evidence.Request.Status), rc=$($Evidence.Request.ReturnCode)]; prior response request=$($Evidence.Response.Request) response=$($Evidence.Response.Response) [$($Evidence.Response.Status), rc=$($Evidence.Response.ReturnCode)]; transition=$($Evidence.Transition.Transition) [$($Evidence.Transition.Status), rc=$($Evidence.Transition.ReturnCode)]; attestation ready=$($Evidence.Attestation.Ready) capable=$($Evidence.Attestation.Capable) [$($Evidence.Attestation.Status), rc=$($Evidence.Attestation.ReturnCode)]"}
    New-TevaObservation 'platform.tpm-restart' $state $reason '' @() 'Configuration' $data
}
function Get-TevaHostsStructure([byte[]]$Bytes){
    $encoding='UTF8OrASCII';$offset=0;$decoder=[Text.UTF8Encoding]::new($false,$true)
    if($Bytes.Length -gt 1048576){return [pscustomobject]@{Encoding='Unexamined';Outcome='Budget';Entries=0;Malformed=0;RepeatedNames=0}}
    if($Bytes.Length -ge 4 -and (($Bytes[0] -eq 255 -and $Bytes[1] -eq 254 -and $Bytes[2] -eq 0 -and $Bytes[3] -eq 0) -or ($Bytes[0] -eq 0 -and $Bytes[1] -eq 0 -and $Bytes[2] -eq 254 -and $Bytes[3] -eq 255))){return [pscustomobject]@{Encoding='UTF32';Outcome='UnsupportedEncoding';Entries=0;Malformed=0;RepeatedNames=0}}
    if($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191){$offset=3;$encoding='UTF8BOM'}
    elseif($Bytes.Length -ge 2 -and $Bytes[0] -eq 255 -and $Bytes[1] -eq 254){$offset=2;$encoding='UTF16LE';$decoder=[Text.UnicodeEncoding]::new($false,$true,$true)}
    elseif($Bytes.Length -ge 2 -and $Bytes[0] -eq 254 -and $Bytes[1] -eq 255){$offset=2;$encoding='UTF16BE';$decoder=[Text.UnicodeEncoding]::new($true,$true,$true)}
    try{$content=$decoder.GetString($Bytes,$offset,$Bytes.Length-$offset)}catch{return [pscustomobject]@{Encoding='UnknownOrLegacy';Outcome='DecodeUnavailable';Entries=0;Malformed=0;RepeatedNames=0}}
    if($content.IndexOf([char]0) -ge 0){return [pscustomobject]@{Encoding=$encoding;Outcome='EmbeddedNul';Entries=0;Malformed=0;RepeatedNames=0}}
    $entries=0;$malformed=0;$repeat=0;$names=@{}
    foreach($line in ($content -split '\r\n|\n|\r')){
        $body=($line -split '#',2)[0].Trim();if(-not $body){continue}
        $parts=@($body -split '\s+');$ip=$null
        if($parts.Count -lt 2 -or -not [Net.IPAddress]::TryParse($parts[0],[ref]$ip)){$malformed++;continue}
        $entries++;foreach($name in @($parts|Select-Object -Skip 1)){if($name -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,253}$'){$malformed++;continue};if($names.ContainsKey($name)){$repeat++}else{$names[$name]=$true}}
    }
    [pscustomobject]@{Encoding=$encoding;Outcome='Parsed';Entries=$entries;Malformed=$malformed;RepeatedNames=$repeat}
}
function Get-TevaTpmBootAssessment($PreviousHost,$CurrentHost,$PreviousRow,$CurrentRow){
    if(-not $PreviousHost -or -not $CurrentHost -or -not $PreviousRow -or -not $CurrentRow){return 'CoverageUnavailable'}
    if(-not $PreviousHost.Machine -or $PreviousHost.Machine -ne $CurrentHost.Machine -or $PreviousHost.Build -ne $CurrentHost.Build -or $PreviousHost.UBR -ne $CurrentHost.UBR){return 'HistoricalIdentityChanged'}
    if(-not $PreviousHost.BootIdentity -or -not $CurrentHost.BootIdentity){return 'BootIdentityUnavailable'}
    if($PreviousRow.Id -ne 'platform.tpm-restart' -or $CurrentRow.Id -ne $PreviousRow.Id -or -not $PreviousRow.Data -or ($PreviousRow.Data.RestartPending -ne $true -and -not ($PreviousRow.Data.Evidence -and $PreviousRow.Data.Evidence.Request.Status -eq 'Sampled' -and $PreviousRow.Data.Evidence.Request.Request -ne 0))){return 'NoPriorPendingMarker'}
    $priorBoot=Get-TevaUtc $PreviousHost.BootIdentity;$currentBoot=Get-TevaUtc $CurrentHost.BootIdentity
    if(-not $priorBoot -or -not $currentBoot){return 'BootIdentityUnavailable'}
    if($priorBoot -eq $currentBoot){return 'SameBoot_NoRestartVerification'}
    if($currentBoot -lt $priorBoot){return 'BootIdentityDiscontinuity'}
    $parts=@()
    if($CurrentRow.Data -and $CurrentRow.Data.RestartPending -is [bool]){
        if($CurrentRow.Data.RestartPending){$parts+='RestartMarkerStillPresent_AfterBoot'}else{$parts+='RestartMarkerCleared_FunctionNotVerified'}
    }else{$parts+='PostBootEvidenceIncomplete'}
    $before=$PreviousRow.Data.Evidence;$after=$CurrentRow.Data.Evidence
    if($before -and $after){
        if($before.Request.Status -eq 'Sampled' -and $before.Request.Request -ne 0 -and $after.Request.Status -eq 'Sampled'){
            if($after.Request.Request -eq 0){
                $parts+='PendingOperationNoLongerReported'
                if($after.Response.Status -eq 'Sampled' -and $after.Response.Request -eq $before.Request.Request -and $after.Response.Response -eq 0 -and $before.Response.Status -eq 'Sampled' -and ($before.Response.Request -ne $after.Response.Request -or $before.Response.Response -ne $after.Response.Response)){$parts+='MatchingNewSuccessfulResponse_CompletionCandidate'}
            }elseif($after.Request.Request -eq $before.Request.Request){$parts+='PendingOperationStillReported'}else{$parts+='PendingOperationChanged'}
        }
        if($before.Ready.Status -eq 'Sampled' -and $after.Ready.Status -eq 'Sampled' -and $before.Ready.IsReady -ne $after.Ready.IsReady){$parts+='ReadinessChanged'}
        if($PreviousRow.Data.Classification -eq 'InconclusiveStatusDiscrepancy' -and $CurrentRow.Data.Classification -eq 'InconclusiveStatusDiscrepancy'){$parts+='InconclusiveDiscrepancyPersisted'}
    }
    return ($parts -join '; ')
}
function Get-TevaPreserveIntent([string]$StateRoot,[string]$Machine,[string[]]$Requested=@(),[switch]$Save){
    if(-not $Machine -or @($Requested).Count -gt 128 -or @($Requested|Where-Object {$_ -notmatch '^[A-Za-z0-9_.-]{1,180}$'}).Count){throw 'Invalid preservation declaration'}
    $path=Join-Path $StateRoot 'preservation-intent.json';$stored=@()
    if(Test-Path -LiteralPath $path){
        if(-not (Test-TevaTrustedDirectory $path) -or (Get-Item -LiteralPath $path -ErrorAction Stop).Length -gt 65536){throw 'Untrusted preservation policy; no automatic override'}
        $old=Read-TevaJson $path
        if($old.Schema -ne 1 -or $old.Machine -ne $Machine -or -not $old.PSObject.Properties['Issues'] -or @($old.Issues).Count -gt 128 -or @($old.Issues|Where-Object {$_ -isnot [string] -or $_ -notmatch '^[A-Za-z0-9_.-]{1,180}$'}).Count){throw 'Invalid or foreign preservation policy; no automatic override'}
        $stored=@($old.Issues)
    }
    if($Save){
        $stored=@($Requested|Sort-Object -Unique)
        Write-TevaJson $path @{Schema=1;Machine=$Machine;Issues=$stored} -PrivateFile
        $check=Read-TevaJson $path
        if($check.Machine -ne $Machine -or (@($check.Issues) -join '|') -cne ($stored -join '|')){throw 'Preservation policy readback failed'}
    }
    $combined=@(@($stored)+@($Requested)|Sort-Object -Unique)
    if($combined.Count -gt 128){throw 'Combined preservation declarations exceed 128 entries'}
    return $combined
}
Export-ModuleMember -Function Get-TevaPreserveIntent, Get-TevaTransitionAssessment,Get-TevaServiceTransitionRows,Get-TevaTpmRestartRow,Get-TevaHostsStructure,Get-TevaTpmBootAssessment,Get-TevaTpmEvidence,ConvertTo-TevaTpmAttestation
