$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
# Advisory evidence only. No raw XML, rendered message, command, account, or query is retained.
function ConvertTo-TevaEventCode([string]$Value){
    if($Value -match '^0[xX][0-9a-fA-F]{1,8}$'){return ('0x{0:X8}' -f [Convert]::ToUInt32($Value.Substring(2),16))}
    if($Value -match '^-?\d{1,10}$'){$n=[long]$Value;if($n -ge -2147483648L -and $n -le 4294967295L){return ('0x{0:X8}' -f ($n -band 4294967295L))}}
    return ''
}
function Read-TevaBoundedXml([string]$Text){
    if(-not $Text -or $Text.Length -gt 65536){throw 'XML length unavailable or exceeds bound'}
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=65536
    $source=[IO.StringReader]::new($Text);$reader=$null
    try{$reader=[Xml.XmlReader]::Create($source,$settings);$doc=[xml]::new();$doc.XmlResolver=$null;$doc.Load($reader);return ,$doc}finally{if($reader){$reader.Dispose()};$source.Dispose()}
}
function Get-TevaSafeGuid($Value){
    $g=[guid]::Empty;if([guid]::TryParse([string]$Value,[ref]$g) -and $g -ne [guid]::Empty){return $g.ToString('D')};return ''
}
function Get-TevaEventCodeDomain([string]$Provider,[int]$Id,[string]$Field,[string]$Code,$Fields){
    if($Provider -eq 'Microsoft-Windows-StateRepository' -and $Id -eq 100 -and $Field -eq 'ErrorCode' -and $Code -eq '0x00000015' -and $Fields.SQL -match '^misuse\b'){return 'SQLiteCandidate'}
    if($Field -match '^Win32Error'){return 'Win32'}
    if($Field -eq 'NTStatus'){return 'NTSTATUS'}
    if($Field -eq 'BugcheckCode'){return 'Bugcheck'}
    if($Provider -eq 'Microsoft-Windows-WMI-Activity' -and $Code -match '^0x800410[0-9A-F]{2}$'){return 'WBEM_HRESULT'}
    if($Provider -eq 'Microsoft-Windows-Crypto-NCrypt' -and $Code -match '^0x800900[0-9A-F]{2}$'){return 'NTE_HRESULT'}
    if($Provider -in @('Microsoft-Windows-AppXDeployment-Server','Microsoft-Windows-AppXDeploymentServer','Microsoft-Windows-AppXDeployment','Microsoft-Windows-AppModel-Runtime') -and $Code -eq '0x80073D02'){return 'HRESULT'}
    if($Field -eq 'HResult'){return 'HRESULT'}
    return 'ProviderSpecific'
}
function Get-TevaProviderInterpretation([string]$Provider,[int]$Id,$Fields,[string]$RunId=''){
    $notes=@();$numbers=@();$subjects=@();$codes=@()
    if($Provider -eq 'Microsoft-Windows-StorPort'){
        foreach($n in @('Command','SrbStatus','ScsiStatus','SenseKey','AddSense','AddSenseQ','RequestDuration_ms','QueueDepth')){
            if($Fields.ContainsKey($n) -and $Fields[$n] -match '^\d{1,10}$'){$numbers+=[pscustomobject]@{Field=$n;Value=[long]$Fields[$n]}}
        }
        if($Fields.SenseKey -eq '2' -and $Fields.AddSense -eq '58'){$notes+='SCSI Not Ready / Medium Not Present; device condition only; not proof of disk failure or optical ownership'}
        elseif($Fields.SenseKey -eq '3'){$notes+='SCSI Medium Error; resolve exact device and corroborate current health'}
        if($Fields.BootDevice -in @('true','false')){$notes+='BootDevice field: '+$Fields.BootDevice}
        foreach($n in @('VendorId','ProductId','MiniportName')){if($Fields[$n]){$subjects+=[pscustomobject]@{Kind=$n;Hash=(Get-TevaHash $Fields[$n].Trim().ToLowerInvariant())}}}
        if($Fields.VendorId -match '^[A-Za-z0-9 _.-]{1,32}$' -and $Fields.ProductId -match '^[A-Za-z0-9 _.-]{1,64}$'){$notes+='Reported hardware model: '+$Fields.VendorId.Trim()+' '+$Fields.ProductId.Trim()}
    }
    elseif($Provider -eq 'Application Error' -and $Id -eq 1000){
        foreach($n in @('AppName','ModuleName')){if($Fields[$n] -match '^[A-Za-z0-9_.-]{1,100}\.(exe|dll)$'){$notes+="$n $($Fields[$n])"}}
        foreach($n in @('AppVersion','ModuleVersion')){if($Fields[$n] -match '^\d{1,6}(\.\d{1,6}){1,4}$'){$notes+="$n $($Fields[$n])"}}
        if($Fields.ExceptionCode -match '^(?:0x)?[a-fA-F0-9]{1,8}$'){$codes+=[pscustomobject]@{Field='ExceptionCode';Code=('0x{0:X8}' -f [Convert]::ToUInt32(($Fields.ExceptionCode -replace '^0x',''),16));Semantics='NTSTATUSException'}}
        if($Fields.FaultingOffset -match '^(?:0x)?[a-fA-F0-9]{1,16}$'){$notes+='FaultingOffset 0x'+($Fields.FaultingOffset -replace '^0x','')}
        if($Fields.AppPath -match '^[A-Za-z]:\\[^\r\n]+\.exe$'){$subjects+=[pscustomobject]@{Kind='AppPath';Hash=(Get-TevaHash $Fields.AppPath.ToLowerInvariant())}}
        $notes+='Crash event alone does not establish runtime corruption or vendor defect'
    }
    elseif($Provider -in @('Microsoft-Windows-Crypto-NCrypt','Microsoft-Windows-Crypto-DPAPI','Microsoft-Windows-LiveId','Microsoft-Windows-WebAuthN','Microsoft-Windows-TPM-WMI','TPM')){
        $notes+='Historical provider record; current key, credential, authentication or TPM function must be established independently'
        if($Provider -eq 'Microsoft-Windows-Crypto-NCrypt'){
            foreach($n in @('ErrorCode','HResult','Result','ResultCode','Status')){
                $code=ConvertTo-TevaEventCode $Fields[$n]
                if($code -eq '0x80090016'){$notes+='NCrypt NTE_BAD_KEYSET: keyset missing in reported operation; cause and present key availability unverified'}
                elseif($code -eq '0x80090030'){$notes+='NCrypt NTE_DEVICE_NOT_READY: device not ready in reported operation; current TPM readiness unverified'}
            }
        }
        if($Provider -eq 'Microsoft-Windows-WebAuthN'){
            foreach($n in @('ErrorCode','HResult','Result','ResultCode')){
                $code=ConvertTo-TevaEventCode $Fields[$n]
                if($code -eq '0x80090030'){$notes+='WebAuthN device-not-ready HRESULT candidate; authenticator and operation not identified'}
                elseif($code -eq '0x80090036'){$notes+='WebAuthN user-cancelled HRESULT candidate; not proof of credential corruption'}
            }
        }
        if($Provider -eq 'Microsoft-Windows-Crypto-DPAPI'){$notes+='Correlate original protect/unprotect operation and security context; a different account or test blob cannot establish original secret availability'}
        if($Provider -eq 'Microsoft-Windows-LiveId'){$notes+='Correlate original account/application and token operation; service status is not sign-in success'}
        foreach($n in @('KeyName','KeyContainer','ContainerName','ApplicationId','UserSid','CredentialId','AuthenticatorId','KeyStorageProvider')){
            if($RunId -and $Fields[$n]){$subjects+=[pscustomobject]@{Kind=$n;Hash=(Get-TevaHash ("$RunId|$n|"+[string]$Fields[$n]))}}
        }
        $notes=@($notes|Select-Object -Unique)
    }
    elseif($Provider -eq 'Microsoft-Windows-StateRepository' -and $Id -eq 100 -and $Fields.ErrorCode -in @('0x15','21') -and $Fields.SQL -match '^misuse\b'){$notes+='SQLite misuse indication (21); not Win32 error 21 or proof of database corruption'}
    elseif($Provider -in @('Microsoft-Windows-AppXDeployment-Server','Microsoft-Windows-AppXDeploymentServer','Microsoft-Windows-AppXDeployment','Microsoft-Windows-AppModel-Runtime')){
        foreach($n in @('ErrorCode','HResult','Result','ResultCode')){if((ConvertTo-TevaEventCode $Fields[$n]) -eq '0x80073D02'){$notes+='Deployment resources in use (0x80073D02); not proof of a damaged installation';break}}
    }
    elseif($Provider -eq 'Microsoft-Windows-NDIS' -and $Id -eq 10400){
        foreach($n in @('ResetReason','ResetCount','IfIndex')){if($Fields[$n] -match '^\d{1,10}$'){$numbers+=[pscustomobject]@{Field=$n;Value=[long]$Fields[$n]}}}
        if($Fields.IfGuid){$subjects+=[pscustomobject]@{Kind='InterfaceGuid';Hash=(Get-TevaHash $Fields.IfGuid.ToLowerInvariant())}}
        $notes+='Adapter reset event; verify exact current adapter and boot; driver failure versus intentional change unresolved'
    }
    elseif($Provider -eq 'Microsoft-Windows-Diagnostics-Performance'){
        foreach($n in @('Name','Path')){if($Fields[$n]){$subjects+=[pscustomobject]@{Kind=('Performance'+$n);Hash=(Get-TevaHash $Fields[$n].ToLowerInvariant())}}}
        if($Fields.Name -match '^[A-Za-z0-9_.-]{1,100}\.exe$'){$notes+='Reported executable '+$Fields.Name}
        $notes+='Historical timing sample; current performance not established'
    }
    [pscustomobject]@{Notes=$notes;Metrics=$numbers;Subjects=$subjects;Codes=$codes}
}
function Get-TevaEventRecordDetail($Event,[string]$Channel,[string]$RunId){
    $r=[ordered]@{Channel=$Channel;Provider=[string]$Event.ProviderName;Id=[int]$Event.Id;Version=[int]$Event.Version;Level=[int]$Event.Level;Record=$Event.RecordId;Utc=$(if($Event.TimeCreated){$Event.TimeCreated.ToUniversalTime().ToString('o')}else{''});ProviderGuid='';Activity='';RelatedActivity='';ProcessHash='';ThreadId=$null;Task=$null;Opcode=$null;XmlStatus='Unavailable';Codes=@();Subjects=@();Metrics=@();ClientPid=$null;ClientLocal=$false;ClientProcessHash='';WmiOperation='';Interpretations=@()}
    # Record properties are independent of localized rendering. XML adds missing metadata.
    try{$r.ProviderGuid=Get-TevaSafeGuid $Event.ProviderId;$r.Activity=Get-TevaSafeGuid $Event.ActivityId;$r.RelatedActivity=Get-TevaSafeGuid $Event.RelatedActivityId;$r.Task=$Event.Task;$r.Opcode=$Event.Opcode;$r.ThreadId=$Event.ThreadId;if($RunId -and $Event.ProcessId -gt 0){$r.ProcessHash=Get-TevaHash "$RunId|$([long]$Event.ProcessId)"}}catch{}
    try{
        $xml=Read-TevaBoundedXml ($Event.ToXml());$root=$xml.SelectSingleNode('/*[local-name()="Event"]');if(-not $root){throw 'Not an event document'}
        $sys=$root.SelectSingleNode('./*[local-name()="System"]');if(-not $sys){throw 'No system metadata'}
        $p=$sys.SelectSingleNode('./*[local-name()="Provider"]');if($p -and -not $r.ProviderGuid){$r.ProviderGuid=Get-TevaSafeGuid ($p.GetAttribute('Guid'))}
        $c=$sys.SelectSingleNode('./*[local-name()="Correlation"]');if($c){if(-not $r.Activity){$r.Activity=Get-TevaSafeGuid ($c.GetAttribute('ActivityID'))};if(-not $r.RelatedActivity){$r.RelatedActivity=Get-TevaSafeGuid ($c.GetAttribute('RelatedActivityID'))}}
        $x=$sys.SelectSingleNode('./*[local-name()="Execution"]');if($x){$pidText=$x.GetAttribute('ProcessID');if(-not $r.ProcessHash -and $RunId -and $pidText -match '^\d{1,10}$' -and [long]$pidText -gt 0){$r.ProcessHash=Get-TevaHash "$RunId|$([long]$pidText)"};$tid=$x.GetAttribute('ThreadID');if($tid -match '^\d{1,10}$'){$r.ThreadId=[long]$tid}}
        $r.XmlStatus='Parsed'
        $seen=@{};$providerFields=@{};$fields=@($root.SelectNodes('./*[local-name()="EventData"]/*[local-name()="Data"] | ./*[local-name()="UserData"]//*[not(*)]')|Select-Object -First 64)
        foreach($node in $fields){
            $name=if($node.LocalName -eq 'Data'){$node.GetAttribute('Name')}else{$node.LocalName};$value=[string]$node.InnerText
            if(-not $value -or $value.Length -gt 512){continue}
            if($name -and -not $providerFields.ContainsKey($name)){$providerFields[$name]=$value}
            if($name -in @('ResultCode','ErrorCode','HResult','Result','Status','NTStatus','Win32Error','Win32ErrorCode','BugcheckCode','ExitCode','FailureCode')){
                $code=ConvertTo-TevaEventCode $value;$key="$name|$code"
                if($code -and $r.Codes.Count -lt 8 -and -not $seen.ContainsKey($key)){$seen[$key]=$true;$semantics=switch -Regex ($name){'^HRESULT$'{'HRESULT';break}'^NTStatus$'{'NTSTATUS';break}'^Win32Error'{'Win32';break}'^BugcheckCode$'{'Bugcheck';break}default{'ProviderSpecific'}};$r.Codes+=[pscustomobject]@{Field=$name;Code=$code;Semantics=$semantics}}
            }
            elseif($name -in @('TaskName','TaskPath','PackageFullName','PackageFamilyName','DeviceInstanceId','DeviceInstanceID','ServiceName','ComponentName','ResourceId','CLSID','AppID','NamespaceName','ProviderName','InterfaceGuid','AdapterGuid','VolumeName','FolderId')){
                # Identity hashes are private correlation keys, never raw text or arbitrary field values.
                $kind=if($name -eq 'TaskName'){'TaskPath'}else{$name};$hash=Get-TevaHash $value.ToLowerInvariant();$key="$kind|$hash"
                if($r.Subjects.Count -lt 8 -and -not $seen.ContainsKey($key)){$seen[$key]=$true;$r.Subjects+=[pscustomobject]@{Kind=$kind;Hash=$hash}}
            }
            elseif($r.Provider -eq 'Microsoft-Windows-Diagnostics-Performance' -and $name -in @('BootTime','MainPathBootTime','BootPostBootTime','TotalTime','DegradationTime','ShutdownTime') -and $value -match '^\d{1,10}$' -and $r.Metrics.Count -lt 8){$r.Metrics+=[pscustomobject]@{Field=$name;Value=[long]$value}}
            elseif($r.Provider -eq 'Microsoft-Windows-WMI-Activity' -and $name -eq 'ClientMachine'){$r.ClientLocal=($env:COMPUTERNAME -and $value -ieq $env:COMPUTERNAME)}
            elseif($r.Provider -eq 'Microsoft-Windows-WMI-Activity' -and $name -eq 'Operation' -and $value -match '(?i)^(?:Start |End )?IWbemServices::(ExecQuery|ExecMethod|GetObject|CreateInstanceEnum|ExecNotificationQuery)\b'){$r.WmiOperation=$Matches[1]}
            elseif($name -eq 'ClientProcessId' -and $r.Provider -eq 'Microsoft-Windows-WMI-Activity' -and $value -match '^\d{1,10}$'){$r.ClientPid=[long]$value}
        }
        if($RunId -and $r.ClientLocal -and $r.ClientPid -gt 0){$r.ClientProcessHash=Get-TevaHash "$RunId|$($r.ClientPid)"}
        foreach($code in $r.Codes){$code.Semantics=Get-TevaEventCodeDomain $r.Provider $r.Id $code.Field $code.Code $providerFields}
        $interpret=Get-TevaProviderInterpretation $r.Provider $r.Id $providerFields $RunId
        $r.Interpretations=@($interpret.Notes);$r.Metrics=@($r.Metrics)+@($interpret.Metrics);$r.Subjects=@($r.Subjects)+@($interpret.Subjects);$r.Codes=@($r.Codes)+@($interpret.Codes)
    }catch{$r.XmlStatus='UnavailableOrRejected'}
    [pscustomobject]$r
}
function Get-TevaEventProvenance($Record,$Lifetimes){
    $utc=Get-TevaUtc $Record.Utc
    if($Record.Provider -eq 'Microsoft-Windows-WMI-Activity' -and $Record.Id -eq 5858 -and $Record.ClientLocal -and $Record.ClientProcessHash -and $utc){
        $clients=@(foreach($life in @($Lifetimes)){if($life.ProcessHash -ne $Record.ClientProcessHash){continue};$start=Get-TevaUtc $life.StartUtc;$end=Get-TevaUtc $life.EndUtc;if($start -and $end -and $start -le $utc -and $utc -le $end){$life}})
        if($clients.Count -eq 1){return 'WorkerWmiClientCandidate_NotProofOfCause'}
    }
    if(-not $Record.ProcessHash){return 'NoEmitterIdentity'}
    if(-not $utc){return 'NoTimestamp'}
    $matches=@(foreach($life in @($Lifetimes)){if($life.ProcessHash -ne $Record.ProcessHash){continue};$start=Get-TevaUtc $life.StartUtc;$end=Get-TevaUtc $life.EndUtc;if($start -and $end -and $start -le $utc -and $utc -le $end){$life}})
    if($matches.Count -ne 1){return 'UnresolvedEmitter'}
    if($matches[0].Outcome -eq 'Failed' -or $matches[0].Outcome -eq 'Timeout'){return 'WorkerEmissionCandidate_FailedWorker'}
    if($Record.Provider -in @('Microsoft-Windows-PowerShell','PowerShellCore') -and $Record.Id -in @(4103,4104)){return 'WorkerScriptLoggingCandidate_NotProofOfFault'}
    return 'WorkerEmissionCandidate_NotProofOfCause'
}
function Get-TevaCryptoCurrentContext($Records,$CurrentRows,$Advisory){
    $providers=@($Records|ForEach-Object Provider|Sort-Object -Unique)
    $crypto=@($providers|Where-Object {$_ -in @('Microsoft-Windows-Crypto-NCrypt','Microsoft-Windows-Crypto-DPAPI','Microsoft-Windows-LiveId','Microsoft-Windows-WebAuthN','Microsoft-Windows-TPM-WMI','TPM')})
    if(-not $crypto.Count){return}
    foreach($provider in $crypto){
        if($provider -in @('Microsoft-Windows-TPM-WMI','TPM')){
            $current=@($CurrentRows|Where-Object Id -eq 'platform.tpm')
            if($current.Count -eq 1){"$provider current basic TPM readiness classification: $($current[0].State); not the original operation"}else{"$provider current TPM readiness not uniquely sampled"}
        }elseif($provider -eq 'Microsoft-Windows-Crypto-NCrypt'){
            $facts=@($Advisory.Results|Where-Object Family -eq 'Identity'|ForEach-Object {$_.Facts}|Where-Object Check -eq 'crypto.providers')
            if($facts.Count -eq 1 -and $facts[0].Outcome -eq 'Observed' -and $facts[0].Fact -match '^Software KSP status 0x[0-9A-F]{8}; platform KSP status 0x[0-9A-F]{8}$'){"$provider current provider-open sample: $($facts[0].Fact); original key operation not tested"}else{"$provider current provider-open sample unavailable"}
        }else{"$provider original user/application operation not tested; service inventory cannot corroborate authentication or secret access"}
    }
}
function Get-TevaEventLeads($Evidence,$Lifetimes,$CurrentRows=$null,$Advisory=$null){
    # Same activity is correlation evidence, not causality. No temporal-only merging.
    $records=@($Evidence.Details|Where-Object {$_});$seen=@{};$groups=@{};$activityIndex=@{}
    foreach($r in $records){
        $recordKey="$($r.Channel)|$($r.Record)|$($r.Utc)";if($null -ne $r.Record -and $r.Utc){if($seen.ContainsKey($recordKey)){continue};$seen[$recordKey]=$true}
        $codeKey=@($r.Codes|ForEach-Object {"$($_.Field)=$($_.Code)"}|Sort-Object) -join ';'
        $interpretationKey=@($r.Interpretations|Sort-Object) -join ';'
        $subjectKey=@($r.Subjects|ForEach-Object {"$($_.Kind)=$($_.Hash)"}|Sort-Object) -join ';'
        $kind='ProviderSignatureOnly';$key="signature|$($r.Channel)|$($r.Provider)|$($r.Id)|$($r.Version)|$codeKey|$subjectKey|$interpretationKey"
        if($subjectKey){$kind='ExactFieldCandidate'}
        if($r.Activity){$kind='SharedActivityCandidate';$key='activity|'+$r.Activity;$activityIndex[$r.Activity]=$true}
        if(-not $groups.ContainsKey($key)){$groups[$key]=[pscustomobject]@{Kind=$kind;Rows=[Collections.Generic.List[object]]::new()}}
        $groups[$key].Rows.Add($r)
    }
    foreach($key in @($groups.Keys|Sort-Object)){
        $g=$groups[$key];$rows=@($g.Rows.ToArray());$labels=@($rows|ForEach-Object {"$($_.Provider)/$($_.Id)"}|Sort-Object -Unique);$codes=@($rows|ForEach-Object {$_.Codes}|ForEach-Object {"$($_.Field)[$($_.Semantics)]=$($_.Code)"}|Sort-Object -Unique)
        $linked=@($rows|Where-Object {$_.RelatedActivity -and $_.RelatedActivity -ne $_.Activity -and $activityIndex.ContainsKey($_.RelatedActivity)}|ForEach-Object RelatedActivity|Sort-Object -Unique)
        $metrics=@($rows|ForEach-Object {$_.Metrics}|Where-Object {$_}|Group-Object Field|ForEach-Object {"$($_.Name) max sampled $((($_.Group|Measure-Object Value -Maximum).Maximum))"})
        $provenance=@($rows|ForEach-Object {Get-TevaEventProvenance $_ $Lifetimes}|Group-Object|ForEach-Object {"$($_.Name):$($_.Count)"}|Sort-Object)
        [pscustomobject]@{Id=('event-'+(Get-TevaHash $key).Substring(0,20));Correlation=$g.Kind;Signatures=$labels;SampleRecords=$rows.Count;Codes=$codes;Metrics=$metrics;Interpretations=@($rows|ForEach-Object {$_.Interpretations}|Where-Object {$_}|Sort-Object -Unique|Select-Object -First 12);RelatedActivityMatches=$linked.Count;NewestUtc=@($rows|ForEach-Object Utc|Sort-Object -Descending)[0];Provenance=$provenance;CurrentContext=@(Get-TevaCryptoCurrentContext $rows $CurrentRows $Advisory);Classification='UnconfirmedEventLead';Meaning='Structured sample only; no functional fault, root cause, or repair authorization established'}
    }
}
Export-ModuleMember -Function Get-TevaEventCodeDomain,Get-TevaProviderInterpretation,ConvertTo-TevaEventCode,Read-TevaBoundedXml,Get-TevaEventRecordDetail,Get-TevaEventProvenance,Get-TevaEventLeads
