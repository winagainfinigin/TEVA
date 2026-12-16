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
function Get-TevaTpmRestartRow($Tpm){
    if(-not $Tpm -or -not $Tpm.PSObject.Properties['TpmPresent']){return (New-TevaObservation 'platform.tpm-restart' 'Unknown' 'TPM presence unavailable')}
    if($Tpm.TpmPresent -eq $false){return (New-TevaObservation 'platform.tpm-restart' 'Preserved' 'TPM absent; restart applicability not established')}
    if($Tpm.TpmPresent -ne $true -or -not $Tpm.PSObject.Properties['RestartPending'] -or $Tpm.RestartPending -isnot [bool]){return (New-TevaObservation 'platform.tpm-restart' 'Unknown' 'TPM restart marker unavailable')}
    if($Tpm.RestartPending){return (New-TevaObservation 'platform.tpm-restart' 'Blocked' 'TPM reports RestartPending=True independently of readiness; verify after an authorized restart; preserve keys and protectors' '' @() 'Configuration' @{RestartPending=$true})}
    New-TevaObservation 'platform.tpm-restart' 'Healthy' 'TPM reports RestartPending=False; no authentication or functional recovery inferred' '' @() 'Configuration' @{RestartPending=$false}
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
    if($PreviousRow.Id -ne 'platform.tpm-restart' -or $CurrentRow.Id -ne $PreviousRow.Id -or -not $PreviousRow.Data -or $PreviousRow.Data.RestartPending -ne $true){return 'NoPriorPendingMarker'}
    $priorBoot=Get-TevaUtc $PreviousHost.BootIdentity;$currentBoot=Get-TevaUtc $CurrentHost.BootIdentity
    if(-not $priorBoot -or -not $currentBoot){return 'BootIdentityUnavailable'}
    if($priorBoot -eq $currentBoot){return 'SameBoot_NoRestartVerification'}
    if($currentBoot -lt $priorBoot){return 'BootIdentityDiscontinuity'}
    if($CurrentRow.State -eq 'Healthy' -and $CurrentRow.Data -and $CurrentRow.Data.RestartPending -eq $false){return 'RestartMarkerCleared_FunctionNotVerified'}
    if($CurrentRow.State -eq 'Blocked' -and $CurrentRow.Data -and $CurrentRow.Data.RestartPending -eq $true){return 'RestartMarkerStillPresent_AfterBoot'}
    return 'PostBootEvidenceIncomplete'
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
Export-ModuleMember -Function Get-TevaPreserveIntent, Get-TevaTransitionAssessment,Get-TevaServiceTransitionRows,Get-TevaTpmRestartRow,Get-TevaHostsStructure,Get-TevaTpmBootAssessment
