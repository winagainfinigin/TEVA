$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
Import-Module "$PSScriptRoot/IncidentEvidence.psm1" -ErrorAction Stop
function Get-TevaEventRoute($Policy,[string]$Provider,[int]$Id){
    $exact=@($Policy.Rules|Where-Object {$_.Provider -eq $Provider -and $_.EventId -eq $Id})
    if($exact.Count -eq 1){return [pscustomobject]@{Category=$exact[0].Category;Classification='ExactSignatureCandidate';Reference=$exact[0].Reference;Requirement=$exact[0].Required}}
    foreach($family in $Policy.Families){
        if($Provider -in @($family.Providers)){return [pscustomobject]@{Category=$family.Category;Classification='ProviderFamilyOnly';Reference=$family.Reference;Requirement=$family.Required}}
    }
    return [pscustomobject]@{Category='Unmapped';Classification='UnknownProviderOrEvent';Reference='';Requirement='Provider-owned documentation and live component evidence required'}
}
function Get-TevaStructuredEvent($Event){
    if(-not (($Event.ProviderName -eq 'Microsoft-Windows-TaskScheduler' -and $Event.Id -in @(101,203)) -or ($Event.ProviderName -eq 'Microsoft-Windows-Install-Agent' -and $Event.Id -in @(2007,2008)) -or ($Event.ProviderName -eq 'Microsoft-Windows-Store' -and $Event.Id -eq 8002))){return $null}
    $result=[pscustomobject]@{SubjectHash='';SubjectKind='';Code='';CodeField=''}
    try{
        $raw=$Event.ToXml();if(-not $raw -or $raw.Length -gt 65536){return $result}
        $xml=Read-TevaBoundedXml $raw
        foreach($d in @($xml.Event.EventData.Data|Select-Object -First 64)){
            if($d -isnot [System.Xml.XmlElement]){continue}
            $name=$d.GetAttribute('Name');$value=$d.InnerText
            if(-not $value -or $value.Length -gt 512){continue}
            if(-not $result.SubjectHash -and $Event.ProviderName -eq 'Microsoft-Windows-TaskScheduler' -and $name -in @('TaskName','TaskPath') -and $value.StartsWith('\')){$result.SubjectHash=Get-TevaHash $value.ToLowerInvariant();$result.SubjectKind='TaskPath'}
            elseif(-not $result.SubjectHash -and $name -in @('PackageFullName','PackageFamilyName') -and $value -match '^[A-Za-z0-9_.-]{1,255}$'){$result.SubjectHash=Get-TevaHash $value.ToLowerInvariant();$result.SubjectKind=$name}
            if(-not $result.Code -and $name -in @('ResultCode','ErrorCode','HResult','HRESULT','Result')){
                if($value -match '^0[xX][0-9a-fA-F]{1,8}$'){$result.Code=('0x{0:X8}' -f [Convert]::ToUInt32($value.Substring(2),16));$result.CodeField=$name}
                elseif($value -match '^-?\d{1,10}$'){$n=[long]$value;if($n -ge -2147483648L -and $n -le 4294967295L){$result.Code=('0x{0:X8}' -f ($n -band 4294967295L));$result.CodeField=$name}}
            }
        }
    }catch{} # Unknown fields/schema remain unknown; never retain raw XML or event text.
    return $result
}
# Only numeric process identity; no script text, XML, command line, or message.
function Get-TevaPowerShellExecution($Event,[string]$RunId){
    if(-not $RunId -or $Event.ProviderName -notin @('Microsoft-Windows-PowerShell','PowerShellCore') -or $Event.Id -notin @(4100,4104)){return}
    try{if($Event.ProcessId -gt 0){[pscustomobject]@{ProcessHash=(Get-TevaHash "$RunId|$([int64]$Event.ProcessId)")}}}catch{}
}
function Get-TevaRotatedChannels($Priority,$Discovered,[int]$Cursor){
    $extra=@($Discovered|Where-Object {$_ -and $_ -notin $Priority -and $_ -ne 'Security'}|Sort-Object -Unique)
    $ordered=@();$offset=0
    if($extra.Count){$offset=[Math]::Max(0,$Cursor)%$extra.Count;for($i=0;$i -lt $extra.Count;$i++){$ordered+=$extra[($offset+$i)%$extra.Count]}}
    [pscustomobject]@{Logs=@($Priority)+$ordered;ExtraCount=$extra.Count;Offset=$offset}
}
function Add-TevaStructuredSample($Group,$Event,$Structured){
    if(-not $Structured -or -not $Structured.SubjectHash){return}
    $key="$($Structured.SubjectKind)|$($Structured.SubjectHash)|$($Structured.Code)"
    if(-not $Group.SubjectMap.ContainsKey($key)){
        if($Group.SubjectMap.Count -ge 24){$Group.SubjectCoverageLimited=$true;return}
        $Group.SubjectMap[$key]=[pscustomobject]@{Structured=$Structured;Count=0;NewestRecord=$null;NewestUtc=''}
    }
    $row=$Group.SubjectMap[$key];$row.Count++
    if($Event.TimeCreated){$utc=$Event.TimeCreated.ToUniversalTime().ToString('o');if(-not $row.NewestUtc -or $utc -gt $row.NewestUtc -or ($utc -eq $row.NewestUtc -and [long]$Event.RecordId -gt [long]$row.NewestRecord)){$row.NewestUtc=$utc;$row.NewestRecord=$Event.RecordId}}
}
function Get-TevaEventEvidence {
    param([bool]$Skip,
        [scriptblock]$Discover={ [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames() },
        [scriptblock]$Metadata={param($name) Get-WinEvent -ListLog $name -ErrorAction Stop},
        [scriptblock]$Read={param($name,$since,$limit) Get-WinEvent -FilterHashtable @{LogName=$name;StartTime=$since;Level=1,2,3} -MaxEvents $limit -ErrorAction Stop},
        [ValidateRange(1,5000)][int]$PerChannel=1500,[ValidateRange(1,100000)][int]$TotalLimit=24000,
        [ValidateRange(0,2000)][int]$DetailLimit=1200,[ValidateRange(1,5000)][int]$ChannelLimit=400,[ValidateRange(1,75)][int]$Seconds=65,[ValidateRange(0,2147483647)][int]$ChannelCursor=0,[string]$RunId='')
    $details=[Collections.Generic.List[object]]::new();$detailsOmitted=0;$counts=[Collections.Generic.List[object]]::new();$hints=@();$channels=[Collections.Generic.List[object]]::new();$searchCorrupt=$false
    $timer=[Diagnostics.Stopwatch]::StartNew();$since=(Get-Date).AddHours(-48);$sampled=0;$readable=0;$incomplete=$false;$discovery='NotAttempted'
    if($Skip){return [pscustomobject]@{Status='Skipped';Discovery=$discovery;SearchCorrupt=$false;Counts=@();FolderHints=@();Channels=@();Sampled=0;Unexamined=0}}
    # The policy enriches reports only. A route never authorizes a mutation.
    $policy=Get-Content -LiteralPath "$PSScriptRoot/../policy/event-signatures.json" -Raw -Encoding UTF8|ConvertFrom-Json
    $catalog=@{'Desktop'='b4bfcc3a-db2c-424c-b029-7fe99a87c641';'Documents'='fdd39ad0-238f-46af-adb4-6c85480369c7';'Favorites'='1777f761-68ad-4d8a-87bd-30b759fa33dd';'Downloads'='374de290-123f-4565-9164-39c4925e467b'}
    $priority=@('System','Application','Microsoft-Windows-Known Folders/Operational','Microsoft-Windows-KnownFolders/Operational','Microsoft-Windows-Known Folders API Service','Microsoft-Windows-WinRM/Operational','Microsoft-Windows-Store/Operational','Microsoft-Windows-StateRepository/Operational','Microsoft-Windows-DNS-Client/Operational','Microsoft-Windows-WMI-Activity/Operational','Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-Hyper-V-VmSwitch-Operational','Microsoft-Windows-PowerShell/Operational','PowerShellCore/Operational')
    $discovered=@();try{$discovered=@(& $Discover|Where-Object {$_});$discovery='Enumerated'}catch{$discovery='Unavailable';$incomplete=$true}
    $rotation=Get-TevaRotatedChannels $priority $discovered $ChannelCursor
    $logs=@($rotation.Logs)
    # Metadata is required to determine channel type. Excluded/disabled channels do
    # not consume the enabled-channel read budget; the wall clock still bounds all metadata.
    $processed=0;$readAttempts=0;$extraVisited=0;$routeCache=@{}
    $budgetStop='EnumerationCompleted'
    foreach($log in $logs){
        if($readAttempts -ge $ChannelLimit -or $sampled -ge $TotalLimit -or $timer.Elapsed.TotalSeconds -ge $Seconds){$incomplete=$true;$budgetStop=if($timer.Elapsed.TotalSeconds -ge $Seconds){'TimeBudget'}elseif($sampled -ge $TotalLimit){'RecordBudget'}else{'ChannelReadBudget'};break}
        $processed++;if($log -notin $priority){$extraVisited++};$events=@();$state='Unavailable';$n=0;$errorCode=0;$omitted=0;$oldest=$null;$creation=$null;$recordCount=$null
        try{
            $meta=& $Metadata $log
            if(-not $meta){throw 'No channel metadata'}
            if($meta.PSObject.Properties['OldestRecordNumber']){$oldest=$meta.OldestRecordNumber}
            if($meta.PSObject.Properties['RecordCount']){$recordCount=$meta.RecordCount}
            if($meta.PSObject.Properties['CreationTime'] -and $meta.CreationTime){$creation=$meta.CreationTime.ToUniversalTime().ToString('o')}
            if([string]$meta.LogType -in @('Analytical','Debug')){$state='Excluded';continue}
            if(-not $meta.IsEnabled){$state='Disabled';continue}
            $readAttempts++
            $limit=[Math]::Min($PerChannel,$TotalLimit-$sampled)
            try{$events=@(& $Read $log $since $limit)}catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
            $n=$events.Count;$sampled+=$n;$readable++
            $state=if($n -ge $limit){$incomplete=$true;'Capped'}elseif($n){'Read'}else{'Empty'}
            # Group by provider, ID, version and severity. Do not persist raw XML or messages.
            $grouped=@{};$detailCounts=@{};$channelDetails=0
            foreach($e in $events){
                try{
                    if($null -eq $e.Level -or [int]$e.Level -notin @(1,2,3) -or -not $e.ProviderName){$omitted++;continue}
                    $provider=[string]$e.ProviderName;$id=[int]$e.Id;$version=[int]$e.Version;$level=[int]$e.Level
                    $key="$provider|$id|$version|$level"
                    if($details.Count -lt $DetailLimit -and $channelDetails -lt 64 -and [int]$detailCounts[$key] -lt 8 -and $timer.Elapsed.TotalSeconds -lt ($Seconds-2)){
                        try{$details.Add((Get-TevaEventRecordDetail $e $log $RunId));$channelDetails++;$detailCounts[$key]=1+[int]$detailCounts[$key]}catch{$detailsOmitted++}
                    }else{$detailsOmitted++}
                    $structured=Get-TevaStructuredEvent $e;$execution=Get-TevaPowerShellExecution $e $RunId
                    if(-not $grouped.ContainsKey($key)){
                        $routeKey="$provider|$id"
                        if(-not $routeCache.ContainsKey($routeKey)){$routeCache[$routeKey]=Get-TevaEventRoute $policy $provider $id}
                        $route=$routeCache[$routeKey]
                        $grouped[$key]=[pscustomobject]@{Channel=$log;Provider=$provider;Id=$id;Version=$version;Level=$level;Count=0;NewestRecord=$e.RecordId;NewestUtc=$(if($e.TimeCreated){$e.TimeCreated.ToUniversalTime().ToString('o')}else{''});Category=$route.Category;Classification=$route.Classification;Reference=$route.Reference;Requirement=$route.Requirement;Structured=$structured;Execution=$execution;SubjectMap=@{};SubjectCoverageLimited=$false}
                    }
                    $g=$grouped[$key];$g.Count++;Add-TevaStructuredSample $g $e $structured
                    if($e.TimeCreated){
                        $utc=$e.TimeCreated.ToUniversalTime().ToString('o')
                        if(-not $g.NewestUtc -or $utc -gt $g.NewestUtc -or ($utc -eq $g.NewestUtc -and [long]$e.RecordId -gt [long]$g.NewestRecord)){$g.NewestUtc=$utc;$g.NewestRecord=$e.RecordId;$g.Structured=$structured;$g.Execution=$execution}
                    }
                    if($provider -eq 'Microsoft-Windows-Search' -and $id -eq 7042 -and $e.TimeCreated -ge (Get-Date).AddHours(-12)){
                        try{if(($e.ToXml()+' '+$e.FormatDescription()) -match '(?i)0xc0041801'){$searchCorrupt=$true}}catch{}
                    }
                    if($provider -match '^Microsoft-Windows-Known[ -]?Folders$' -and $id -eq 1002){
                        try{
                            $xml=$e.ToXml();$msg='';try{$msg=$e.FormatDescription()}catch{}
                            foreach($leaf in $catalog.Keys){$path=Join-Path $env:SystemRoot "System32\config\systemprofile\$leaf";if(($xml+' '+$msg) -match [regex]::Escape($catalog[$leaf]) -and ($xml+' '+$msg) -match [regex]::Escape($path) -and ($xml+' '+$msg) -match '(?i)0x80070002|2147942402|\-2147024894'){$hints+=$leaf}}
                        }catch{}
                    }
                }catch{$omitted++}
            }
            foreach($g in $grouped.Values){
                $g|Add-Member NoteProperty Subjects @($g.SubjectMap.Values|Sort-Object {$_.Structured.SubjectKind},{$_.Structured.SubjectHash},{$_.Structured.Code})
                $g.PSObject.Properties.Remove('SubjectMap')
                $counts.Add($g)
            }
            if($omitted){$incomplete=$true}
        }catch{$state='Unavailable';$errorCode=$_.Exception.HResult;if($log -in $discovered -or $log -in @('System','Application')){$incomplete=$true}}
        finally{
            foreach($e in $events){if($e -is [IDisposable]){try{$e.Dispose()}catch{}}}
            $channels.Add([pscustomobject]@{Channel=$log;State=$state;Sampled=$n;Omitted=$omitted;ErrorCode=$errorCode;OldestRecord=$oldest;CreationUtc=$creation;RecordCount=$recordCount})
        }
    }
    $status=if(-not $readable){'Unavailable'}elseif($incomplete){'Partial'}elseif(-not $sampled){'Empty'}else{'Sampled'}
    $nextCursor=0
    if($rotation.ExtraCount){$nextCursor=($rotation.Offset+$extraVisited)%$rotation.ExtraCount}
    [pscustomobject]@{Details=@($details.ToArray());DetailOmitted=$detailsOmitted;DetailLimit=$DetailLimit;BudgetStop=$budgetStop;ChannelCursor=$rotation.Offset;NextChannelCursor=$nextCursor;EnabledChannelReadAttempts=$readAttempts;MetadataExamined=$processed;Status=$status;Discovery=$discovery;SearchCorrupt=$searchCorrupt;Counts=@($counts.ToArray());FolderHints=@($hints|Sort-Object -Unique);Channels=@($channels.ToArray());Sampled=$sampled;Unexamined=($logs.Count-$processed);WindowStartUtc=$since.ToUniversalTime().ToString('o');Excluded=@('Security','Analytical','Debug','Nonstandard severity');ElapsedSeconds=[math]::Round($timer.Elapsed.TotalSeconds,1)}
}
Export-ModuleMember -Function Get-TevaEventEvidence,Get-TevaEventRoute,Get-TevaStructuredEvent,Get-TevaRotatedChannels,Get-TevaPowerShellExecution
