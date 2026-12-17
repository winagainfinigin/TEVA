$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
# Additional read-only providers. Results are separate from observations and never authorize repairs.
function Get-TevaAdvisoryRequests($Evidence,$Rows,[int]$Cursor=0,[string[]]$Target=@()){
    $wanted=@{};$priority=@{};$gaps=@{};$modules=@{Identity='Platform';VirtualNetwork='Platform';WmiClients='WMI';Backup='Storage';Network='Platform';WinRM='Platform';Settings='KnownFolders';Update='WindowsUpdate';Application='Installer';DnsPolicy='DNS';BackupIntent='Storage'}
    foreach($g in @($Evidence.Counts)){
        if(-not $g){continue}
        $family=switch([string]$g.Category){'IdentityCrypto'{'Identity'} 'Encryption'{'Identity'} 'Virtualization'{'VirtualNetwork'} 'WMI'{'WmiClients'} 'Storage'{'Backup'} 'Backup'{'Backup'} 'BootPower'{'Backup'} 'Network'{'Network'} 'Devices'{'Network'} 'CloudAndSettings'{'Settings'} 'Profiles'{'Settings'} 'Updates'{'Update'} default{''}}
        if($g.Provider -eq 'Microsoft-Windows-WinRM'){$family='WinRM'}
        if($g.Provider -eq 'Application Error' -and $g.Id -eq 1000){$wanted['Application']=$true}
        if($g.Provider -eq 'Microsoft-Windows-DNS-Client'){$wanted['DnsPolicy']=$true}
        if($family){$wanted[$family]=$true;if(-not $priority.ContainsKey($family)){$priority[$family]=0}}
    }
    foreach($row in @($Rows|Where-Object State -in @('Fault','Blocked','Unknown'))){
        $relevant=switch -Wildcard ($row.Id){
            'task.USO_UxBroker' {'Update'}
            'folder.SYSTEM.*' {'Settings'}
            'dns.nrpt' {'DnsPolicy'}
            'dns.hosts-structure' {'DnsPolicy'}
            'access.Dnscache.hosts' {'DnsPolicy'}
            'platform.tpm' {'Identity'}
            'platform.tpm-restart' {'Identity'}
            'platform.vmcompute' {'VirtualNetwork'}
            'platform.hns' {'VirtualNetwork'}
            'service.WinRM' {'WinRM'}
            'service.Winmgmt' {'WmiClients'}
            'wmi.*' {'WmiClients'}
            'wu.*' {'Update'}
            'storage.*' {'Backup'}
            default {''}
        }
        if($relevant){$wanted[$relevant]=$true;$score=if($row.State -eq 'Fault'){3}elseif($row.State -eq 'Blocked'){2}else{1};$priority[$relevant]=[Math]::Max([int]$priority[$relevant],$score);$gap=if($row.State -eq 'Blocked' -and -not @($row.Methods|Where-Object {$_}).Count){2}elseif($row.State -eq 'Unknown'){1}else{0};$gaps[$relevant]=[Math]::Max([int]$gaps[$relevant],$gap)}
    }
    $order=@('Update','Identity','Application','DnsPolicy','VirtualNetwork','WmiClients','WinRM','Settings','Backup','Network')
    $ordered=@($order|Where-Object {$wanted.ContainsKey($_)})
    if(-not $ordered.Count){return}
    $excluded=@();if($Target){$excluded=@($ordered|Where-Object {$modules[$_] -notin $Target});$ordered=@($ordered|Where-Object {$modules[$_] -in $Target})}
    if(-not $ordered.Count){foreach($family in $excluded){[pscustomobject]@{Family=$family;Module=$modules[$family];InputRows=@();Priority=0;EvidenceGap=0;Scheduling='OutsideTarget'}};return}
    $offset=[Math]::Max(0,$Cursor)%$ordered.Count
    $rotated=@(for($i=0;$i -lt $ordered.Count;$i++){$ordered[($offset+$i)%$ordered.Count]})
    # Reserve the first eligible rotation slot; prioritize the remainder by current scoped evidence.
    $ranked=@($rotated[0]);$ranked+=@($rotated|Select-Object -Skip 1|Sort-Object -Property @{Expression={-[int]$priority[$_]}},@{Expression={-[int]$gaps[$_]}},@{Expression={[array]::IndexOf($rotated,$_ )}})
    foreach($family in @($ranked)+@($excluded)){
        $inputRows=@()
        if($family -eq 'WmiClients'){$inputRows=@($Evidence.Details|Where-Object {$_.Provider -eq 'Microsoft-Windows-WMI-Activity' -and $_.Id -eq 5858 -and $_.ClientLocal -and $_.ClientPid -gt 0}|Sort-Object Utc -Descending|Select-Object -First 12 ClientPid,Utc)}
        if($family -eq 'Application'){$inputRows=@($Evidence.Details|Where-Object {$_.Provider -eq 'Application Error' -and $_.Id -eq 1000}|ForEach-Object {$_.Subjects}|Where-Object {$_.Kind -eq 'AppPath' -and $_.Hash -match '^[a-f0-9]{64}$'}|Select-Object -ExpandProperty Hash -Unique -First 16)}
        [pscustomobject]@{Family=$family;Module=$modules[$family];InputRows=$inputRows;Priority=[int]$priority[$family];EvidenceGap=[int]$gaps[$family];Scheduling=$(if($family -in $excluded){'OutsideTarget'}elseif($family -eq $rotated[0]){'RotationReservation'}else{'CurrentEvidencePriority'})}
    }
}
function New-TevaAdvisoryFact([string]$Check,[string]$Outcome,[string]$Fact,[string]$Limit){
    [pscustomobject]@{Check=$Check;Outcome=$Outcome;Fact=$Fact;Limit=$Limit}
}
function Invoke-TevaAdvisoryRead([string]$Check,[string]$Limit,[scriptblock]$Read){
    try{$fact=& $Read;New-TevaAdvisoryFact $Check 'Observed' (@($fact) -join '; ') $Limit}catch{New-TevaAdvisoryFact $Check 'Unavailable' ('Query HRESULT '+$_.Exception.HResult) $Limit}
}
function Get-TevaWmiClientEvidence($Rows,[scriptblock]$Lookup={param($number) Get-Process -Id $number -ErrorAction Stop}){
    $matched=0;$reused=0;$unknown=0;$invalid=0
    foreach($r in @($Rows|Select-Object -First 12)){
        $utc=Get-TevaUtc $r.Utc
        if(-not $utc -or $utc -gt [datetime]::UtcNow -or $r.ClientPid -le 0 -or $r.ClientPid -gt [int]::MaxValue){$invalid++;continue}
        try{$p=& $Lookup ([int]$r.ClientPid);$started=Get-TevaUtc $p.StartTime;if(-not $started){$unknown++}elseif($started -gt $utc){$reused++}else{$matched++}}catch{$unknown++}
    }
    [pscustomobject]@{LifetimeCandidates=$matched;Reused=$reused;Unavailable=$unknown;Invalid=$invalid}
}
function Get-TevaVssWriterSummary([string]$Text){
    # Match one state per writer block, not independent global counts. Unknown locale stays unknown.
    $bad=[pscustomobject]@{Outcome='UnavailableOrLocalized';Writers=0;Stable=0;Other=0;ReportedErrors=0;LastErrorUnknown=0}
    if(-not $Text -or $Text.Length -gt 1048576){return $bad}
    $ids=@([regex]::Matches($Text,'(?im)^[ \t]*Writer Id:[ \t]*\{([a-f0-9-]{36})\}[ \t]*\r?$'))
    if(-not $ids.Count){return $bad}
    $stable=0;$errors=0;$unknown=0;$seen=@{}
    for($i=0;$i -lt $ids.Count;$i++){
        $id=[guid]::Empty;if(-not [guid]::TryParse($ids[$i].Groups[1].Value,[ref]$id) -or $seen.ContainsKey($id)){return $bad};$seen[$id]=$true
        $start=$ids[$i].Index+$ids[$i].Length;$end=if($i+1 -lt $ids.Count){$ids[$i+1].Index}else{$Text.Length}
        $block=$Text.Substring($start,$end-$start)
        $states=@([regex]::Matches($block,'(?im)^[ \t]*State:[ \t]*\[(\d{1,2})\][ \t]*[^\r\n]*\r?$'))
        if($states.Count -ne 1 -or [int]$states[0].Groups[1].Value -gt 15){return $bad}
        if($states[0].Groups[1].Value -eq '1'){$stable++}
        $last=@([regex]::Matches($block,'(?im)^[ \t]*Last error:[ \t]*([^\r\n]+)\r?$'))
        if($last.Count -ne 1){$unknown++}elseif($last[0].Groups[1].Value.Trim() -ine 'No error'){$errors++}
    }
    [pscustomobject]@{Outcome='Sampled';Writers=$ids.Count;Stable=$stable;Other=$ids.Count-$stable;ReportedErrors=$errors;LastErrorUnknown=$unknown}
}
function Get-TevaVssWriterFact([scriptblock]$Query){
    $limit='Writer status sample only; no backup, restore or root-cause claim; no configuration changed'
    try{$r=& $Query}catch{return New-TevaAdvisoryFact 'backup.writers' 'Unavailable' ('Invocation exception HRESULT 0x{0:X8}; {1}' -f $_.Exception.HResult,$_.CategoryInfo.Category) $limit}
    if($r.Timeout){return New-TevaAdvisoryFact 'backup.writers' 'Unavailable' 'Native writer enumeration timed out' $limit}
    if($r.Code -ne 0){return New-TevaAdvisoryFact 'backup.writers' 'Unavailable' ('Native writer enumeration exit code '+$r.Code) $limit}
    $summary=Get-TevaVssWriterSummary $r.Output
    if($summary.Outcome -ne 'Sampled'){return New-TevaAdvisoryFact 'backup.writers' 'Unavailable' 'Exit zero but writer output empty, partial, unsupported or localized' $limit}
    New-TevaAdvisoryFact 'backup.writers' 'Observed' "Writer states sampled $($summary.Writers); stable $($summary.Stable); other $($summary.Other); last error not No error $($summary.ReportedErrors); last error unavailable $($summary.LastErrorUnknown)" $limit
}
function Get-TevaDiskshadowWriterSummary([string]$Text){
    $bad=[pscustomobject]@{Outcome='UnavailableOrLocalized';Writers=0;Stable=0;ReportedErrors=0}
    if(-not $Text -or $Text.Length -gt 1048576){return $bad}
    $total=@([regex]::Matches($Text,'(?im)^[ \t]*(\d{1,4}) writers? listed\.[ \t]*\r?$'))
    if($total.Count -ne 1){return $bad}
    $blocks=@([regex]::Matches($Text,'(?im)^[ \t]*\* WRITER [^\r\n]+\r?$'))
    if($blocks.Count -ne [int]$total[0].Groups[1].Value){return $bad}
    $stable=0;$errors=0;$seen=@{}
    for($i=0;$i -lt $blocks.Count;$i++){
        $start=$blocks[$i].Index+$blocks[$i].Length;$end=if($i+1 -lt $blocks.Count){$blocks[$i+1].Index}else{$total[0].Index}
        if($end -lt $start){return $bad};$block=$Text.Substring($start,$end-$start)
        $state=@([regex]::Matches($block,'(?im)^[ \t]*- Status:[ \t]*(\d{1,2})[ \t]+\(VSS_WS_[A-Z_]+\)[ \t]*\r?$'))
        $code=@([regex]::Matches($block,'(?im)^[ \t]*- Writer Failure code:[ \t]*(0x[0-9a-f]{8})[^\r\n]*\r?$'))
        $id=@([regex]::Matches($block,'(?im)^[ \t]*- Instance ID:[ \t]*\{([a-f0-9-]{36})\}[ \t]*\r?$'))
        if($state.Count -ne 1 -or $code.Count -ne 1 -or $id.Count -ne 1){return $bad}
        $guid=[guid]::Empty;if(-not [guid]::TryParse($id[0].Groups[1].Value,[ref]$guid) -or $seen.ContainsKey($guid)){return $bad};$seen[$guid]=$true
        if($state[0].Groups[1].Value -eq '1'){$stable++};if($code[0].Groups[1].Value -ine '0x00000000'){$errors++}
    }
    [pscustomobject]@{Outcome='Sampled';Writers=$blocks.Count;Stable=$stable;ReportedErrors=$errors}
}
function Get-TevaDiskshadowWriterFact($Context){
    $limit='Read-only writer status fallback; no snapshots, backup or restore actions; not proof of functional health'
    try{
        $exe=Join-Path $env:SystemRoot 'System32\diskshadow.exe'
        if(-not (Test-Path -LiteralPath $exe -PathType Leaf)){return New-TevaAdvisoryFact 'backup.writers-fallback' 'Unavailable' 'Diskshadow not installed' $limit}
        if(-not (Test-TevaTrustedDirectory $exe)){return New-TevaAdvisoryFact 'backup.writers-fallback' 'Unavailable' 'Diskshadow path not trusted' $limit}
        $temp=[IO.Path]::GetFullPath($env:TEMP)
        if((Split-Path -Parent $temp) -ine $Context.RunDirectory -or (Split-Path -Leaf $temp) -notmatch '^[a-f0-9]{32}\.temp$' -or -not (Test-TevaTrustedDirectory $temp)){return New-TevaAdvisoryFact 'backup.writers-fallback' 'Unavailable' 'Private worker directory not established' $limit}
        $file=Join-Path $temp ('vss-status-'+[guid]::NewGuid().ToString('N')+'.txt')
        $bytes=[Text.Encoding]::ASCII.GetBytes("list writers status`r`nexit`r`n")
        $stream=[IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
        $r=Invoke-TevaProcess $exe @('/s',$file) -TimeoutSeconds 15 -WorkingDirectory $temp
        if($r.Timeout){return New-TevaAdvisoryFact 'backup.writers-fallback' 'Unavailable' 'Diskshadow writer status timed out' $limit}
        if($r.Code -ne 0){return New-TevaAdvisoryFact 'backup.writers-fallback' 'Unavailable' ('Diskshadow exit code '+$r.Code) $limit}
        $s=Get-TevaDiskshadowWriterSummary $r.Output
        if($s.Outcome -ne 'Sampled'){return New-TevaAdvisoryFact 'backup.writers-fallback' 'Unavailable' 'Diskshadow output partial, unsupported or localized' $limit}
        New-TevaAdvisoryFact 'backup.writers-fallback' 'Observed' "Writer states sampled $($s.Writers); stable $($s.Stable); nonzero writer status codes $($s.ReportedErrors)" $limit
    }catch{New-TevaAdvisoryFact 'backup.writers-fallback' 'Unavailable' ('Fallback exception HRESULT 0x{0:X8}; {1}' -f $_.Exception.HResult,$_.CategoryInfo.Category) $limit}
}
function Get-TevaSupplementalInvestigation($Context,[string]$Family,$InputRows){
    switch($Family){
        'Identity' {
            Invoke-TevaAdvisoryRead 'crypto.providers' 'Provider open only, no key or credential operation; TPM/user authentication not tested' {
                if(-not ('Teva.CryptoNative' -as [type])){Add-Type -Path "$PSScriptRoot/../modules/CryptoNative.cs"}
                'Software KSP status 0x{0:X8}; platform KSP status 0x{1:X8}' -f [Teva.CryptoNative]::Probe($false),[Teva.CryptoNative]::Probe($true)
            }
            Invoke-TevaAdvisoryRead 'identity.services' 'Stopped trigger/optional services are not faults; no user logon, enrollment or token tested' {
                foreach($n in @('CryptSvc','TokenBroker','wlidsvc','NgcSvc','NgcCtnrSvc','VaultSvc')){
                    try{$s=Get-TevaService $n;if($s){"$n state $($s.Status), start $($s.Start), trigger $($s.Trigger)"}else{"$n absent"}}catch{"$n query unavailable"}
                }
            }
        }
        'VirtualNetwork' {
            Invoke-TevaAdvisoryRead 'virtual.features' 'InstallState 1 enabled, 2 disabled, 3 absent, 4 unknown; no feature intent or workload function inferred' {
                $names=@('VirtualMachinePlatform','Microsoft-Windows-Subsystem-Linux','Microsoft-Hyper-V-All','HypervisorPlatform')
                $filter=(@($names|ForEach-Object {"Name='$_'"}) -join ' OR ')
                $f=@(Get-CimInstance Win32_OptionalFeature -Filter $filter -OperationTimeoutSec 8 -ErrorAction Stop)
                foreach($name in $names){$m=@($f|Where-Object Name -eq $name);if($m.Count -eq 1){"$name InstallState $($m[0].InstallState)"}else{"$name not returned"}}
            }
            Invoke-TevaAdvisoryRead 'virtual.hypervisor' 'Current hypervisor presence only; disabled features may be intentional' { $c=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 8;"HypervisorPresent $($c.HypervisorPresent)" }
            Invoke-TevaAdvisoryRead 'virtual.topology' 'Only object counts, not workload ownership or end-to-end connectivity; no topology changes' {
                foreach($name in @('Get-NetCompartment','Get-NetNat','Get-VMSwitch','Get-HnsNetwork')){
                    try{if($name -in @('Get-VMSwitch','Get-HnsNetwork')){$owner=if($name -eq 'Get-VMSwitch'){'vmms'}else{'hns'};$service=Get-TevaService $owner;if(-not $service -or $service.Status -ne 'Running'){"$name omitted: owning service not running or absent";continue}};if(Get-Command $name -ErrorAction SilentlyContinue){$items=@(& $name -ErrorAction Stop);"$name objects $($items.Count)"}else{"$name unavailable"}}catch{"$name query unavailable"}
                }
            }
            Invoke-TevaAdvisoryRead 'virtual.wsl-registration' 'Current-user registry inventory only; does not launch a distribution or inspect disks, mode or config content' {
                $path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss';if(Test-Path -LiteralPath $path){$count=@(Get-ChildItem -LiteralPath $path -ErrorAction Stop|Where-Object PSChildName -match '^\{[0-9a-fA-F-]{36}\}$').Count;"Registered distribution keys $count"}else{'Registration root not present in this user context'}
            }
        }
        'WmiClients' {
            Invoke-TevaAdvisoryRead 'wmi.client-lifetime' 'Local client-name match and PID lifetime only; historical process identity, query and provider cause not proven; never replay event query' {
                $r=Get-TevaWmiClientEvidence $InputRows;"Lifetime candidates $($r.LifetimeCandidates); reused PID $($r.Reused); unavailable $($r.Unavailable); invalid $($r.Invalid)"
            }
            New-TevaAdvisoryFact 'wmi.network-provider' 'Preserved' 'Unrelated class probe omitted; historical client operation not replayed' 'Provider-specific current functional evidence still required'
        }
        'Application' {
            Invoke-TevaAdvisoryRead 'application.service-owner' 'Exact normalized executable-path hash match to current service registration only; no vendor defect or repair source inferred' {
                $matched=@();$products=@();$targets=@($InputRows|Where-Object {$_ -match '^[a-f0-9]{64}$'}|Select-Object -Unique -First 16)
                if(-not $targets.Count){'No structured executable identity available'}else{
                    $services=@(Get-CimInstance Win32_Service -OperationTimeoutSec 8 -ErrorAction Stop|Select-Object -First 2000)
                    foreach($s in $services){$image=[Environment]::ExpandEnvironmentVariables([string]$s.PathName);$exe='';if($image -match '^"([^"\r\n]+\.exe)"'){$exe=$Matches[1]}elseif($image -match '^(.+?\.exe)(?:\s|$)'){$exe=$Matches[1]}
                        if($exe -and (Get-TevaHash $exe.ToLowerInvariant()) -in $targets -and $s.Name -match '^[A-Za-z0-9_.-]{1,100}$'){$matched+=$s.Name;if((Test-TevaNormalPath $exe) -and (Get-Item -LiteralPath $exe -ErrorAction Stop).Length -le 134217728){try{$v=[Diagnostics.FileVersionInfo]::GetVersionInfo($exe);if($v.ProductName -match '^[A-Za-z0-9 ._()&-]{1,100}$'){$products+=$v.ProductName}}catch{}}}}
                    "Sampled service registrations $($services.Count); exact crash executable matches $($matched.Count); service identities $(@($matched|Sort-Object -Unique) -join ', '); product metadata candidates $(@($products|Sort-Object -Unique) -join ', ')"
                }
            }
        }
        'DnsPolicy' {
            Invoke-TevaAdvisoryRead 'dns.policy-inventory' 'Effective policy only; namespace values and server addresses omitted; ownership not established by count; no policy mutation' {
                $effective=@(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop);$rules=@(Get-DnsClientNrptRule -ErrorAction Stop);$named=@($rules|Where-Object {$_.DisplayName -match '(?i)\bTailscale\b' -or $_.Comment -match '(?i)\bTailscale\b'}).Count
                "Effective policy objects $($effective.Count); local rules $($rules.Count); Tailscale-labelled local rule candidates $named"
            }
        }
        'BackupWriters' {
            Get-TevaVssWriterFact {Invoke-TevaProcess (Join-Path $env:SystemRoot 'System32\vssadmin.exe') @('list','writers') -TimeoutSeconds 15}
        }
        'BackupWriterFallback' {Get-TevaDiskshadowWriterFact $Context}
        'BackupIntent' {
            Invoke-TevaAdvisoryRead 'backup.restore-intent' 'Explicit disable marker only; missing marker or restore point does not prove enablement; never change allocation or snapshots' {
                $markers=@();foreach($key in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore','HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore')){
                    if(Test-Path -LiteralPath $key){$v=Get-ItemProperty -LiteralPath $key -ErrorAction Stop;if($v.PSObject.Properties['DisableSR']){$markers+=($v.DisableSR -eq 1)}}
                }
                if($true -in $markers){'Explicit System Restore disable marker observed; preserve'}else{'No explicit disable marker established; intent unknown; preserve'}
            }
            Invoke-TevaAdvisoryRead 'backup.installed-candidates' 'Known backup-product name matches only; no current ownership, install health or backup functionality established' {
                $names=@();foreach($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){
                    if(Test-Path -LiteralPath $key){foreach($entry in @(Get-ChildItem -LiteralPath $key -ErrorAction Stop|Select-Object -First 1000)){$v=Get-ItemProperty -LiteralPath $entry.PSPath -ErrorAction Stop;if($v.DisplayName -match '(?i)\b(Macrium Reflect|Veeam Agent|Acronis|EaseUS Todo Backup|AOMEI Backupper)\b' -and $v.DisplayName -match '^[A-Za-z0-9 ._()&-]{1,100}$'){$names+=$v.DisplayName}}}
                }
                "Known backup-product registration candidates: $(@($names|Sort-Object -Unique) -join ', ')"
            }
            Invoke-TevaAdvisoryRead 'backup.providers'  'VSS provider inventory only; no requesting application attribution or writer health established' {
                $providers=@(Get-CimInstance Win32_ShadowProvider -OperationTimeoutSec 8 -ErrorAction Stop);"VSS providers $($providers.Count); third-party ownership and writer health not established"
            }
        }
        'Backup' {
            Invoke-TevaAdvisoryRead 'backup.shadow-storage' 'Aggregate current allocations; no writer health, backup ownership or historical deletion attribution; allocation unchanged' {
                $s=@(Get-CimInstance Win32_ShadowStorage -OperationTimeoutSec 8 -ErrorAction Stop);$near=@($s|Where-Object {$_.MaxSpace -gt 0 -and $_.UsedSpace -ge ($_.MaxSpace*0.9)}).Count;"Shadow-storage associations $($s.Count); at least 90 percent of reported finite max $near"
            }
            Invoke-TevaAdvisoryRead 'backup.snapshot-inventory' 'Snapshot inventory only; writer health and restorable backup not established' {$s=@(Get-CimInstance Win32_ShadowCopy -OperationTimeoutSec 8 -ErrorAction Stop);"Shadow copies returned $($s.Count); persistent $(@($s|Where-Object Persistent -eq $true).Count); no-auto-release $(@($s|Where-Object NoAutoRelease -eq $true).Count); requester ownership not established"}
        }
        'Network' {
            Invoke-TevaAdvisoryRead 'network.adapter-counters' 'Aggregate counters from currently up physical adapters; no sampled counter delta, exact reset attribution or workload health inferred' {
                $adapters=@(Get-NetAdapter -Physical -ErrorAction Stop|Where-Object Status -eq Up|Select-Object -First 32);$stats=@($adapters|Get-NetAdapterStatistics -ErrorAction Stop);$err=0L;$discard=0L
                foreach($s in $stats){foreach($property in @('ReceivedPacketErrors','OutboundPacketErrors','ReceivedDiscardedPackets','OutboundDiscardedPackets')){if(-not $s.PSObject.Properties[$property] -or $null -eq $s.$property){throw 'Adapter counter unavailable'}};$err+=[long]$s.ReceivedPacketErrors+[long]$s.OutboundPacketErrors;$discard+=[long]$s.ReceivedDiscardedPackets+[long]$s.OutboundDiscardedPackets}
                "Up physical adapters $($adapters.Count); statistics rows $($stats.Count); reported errors $err; discards $discard"
            }
            Invoke-TevaAdvisoryRead 'network.adapter-state' 'Adapter inventory and link state only; no reset, route or driver changes; inactive can be intentional' {
                $a=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop);"Adapters $($a.Count); Up $(@($a|Where-Object Status -eq Up).Count); other state $(@($a|Where-Object Status -ne Up).Count)"
            }
            Invoke-TevaAdvisoryRead 'network.profile-association' 'Current network categories only; no rule enforcement or endpoint failure inferred' {
                $p=@(Get-NetConnectionProfile -ErrorAction Stop);"Profiles $($p.Count); public $(@($p|Where-Object NetworkCategory -eq Public).Count); private $(@($p|Where-Object NetworkCategory -eq Private).Count); domain $(@($p|Where-Object NetworkCategory -eq DomainAuthenticated).Count)"
            }
        }
        'WinRM' {
            try{$s=Get-TevaService WinRM;if(-not $s -or $s.Status -ne 'Running'){New-TevaAdvisoryFact 'winrm.local' 'Preserved' 'Service not currently running or absent; no listener started' 'Feature intent unknown; historical WinRM event is not a confirmed fault'}else{
                New-TevaAdvisoryFact 'winrm.local' 'Observed' 'Service running; active loopback Identify omitted to avoid creating diagnostic events' 'Listener and authentication functionality not tested'
            }}catch{New-TevaAdvisoryFact 'winrm.local' 'Unavailable' ('Service query HRESULT '+$_.Exception.HResult) 'No service or listener modification'}
        }
        'Settings' {
            Invoke-TevaAdvisoryRead 'settings.cloudstore-key' 'Current-user key existence only; sync, contents and settings persistence not tested' {"CloudStore root present $(Test-Path -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CloudStore' -ErrorAction Stop)"}
        }
        'Update' {
            Invoke-TevaAdvisoryRead 'updates.services' 'SCM snapshot only; current update success, task ownership and component health not established' {
                foreach($n in @('wuauserv','UsoSvc','BITS','WaaSMedicSvc')){try{$s=Get-TevaService $n;if($s){"$n state $($s.Status), start $($s.Start), trigger $($s.Trigger)"}else{"$n absent"}}catch{"$n query unavailable"}}
            }
            Invoke-TevaAdvisoryRead 'updates.pending' 'Registry markers only; no repair install, update dispatch, or restart authorized' {
                $cbs=Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' -ErrorAction Stop;$wu=Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -ErrorAction Stop;"CBS reboot marker $cbs; WUA reboot marker $wu"
            }
        }
        default {throw 'Unknown advisory provider'}
    }
}
Export-ModuleMember -Function Get-TevaDiskshadowWriterSummary,Get-TevaVssWriterFact,Get-TevaVssWriterSummary,Get-TevaAdvisoryRequests,Get-TevaSupplementalInvestigation,Get-TevaWmiClientEvidence
