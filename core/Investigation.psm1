$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
# Additional read-only providers. Results are separate from observations and never authorize repairs.
function Get-TevaAdvisoryRequests($Evidence,$Rows,[int]$Cursor=0){
    $wanted=@{};$modules=@{Identity='Platform';VirtualNetwork='Platform';WmiClients='WMI';Backup='Storage';Network='Platform';WinRM='Platform';Settings='KnownFolders';Update='WindowsUpdate';Application='Installer';DnsPolicy='DNS';BackupIntent='Storage'}
    foreach($g in @($Evidence.Counts)){
        if(-not $g){continue}
        $family=switch([string]$g.Category){'IdentityCrypto'{'Identity'} 'Encryption'{'Identity'} 'Virtualization'{'VirtualNetwork'} 'WMI'{'WmiClients'} 'Storage'{'Backup'} 'Backup'{'Backup'} 'BootPower'{'Backup'} 'Network'{'Network'} 'Devices'{'Network'} 'CloudAndSettings'{'Settings'} 'Profiles'{'Settings'} 'Updates'{'Update'} default{''}}
        if($g.Provider -eq 'Microsoft-Windows-WinRM'){$family='WinRM'}
        if($g.Provider -eq 'Application Error' -and $g.Id -eq 1000){$wanted['Application']=$true}
        if($g.Provider -eq 'Microsoft-Windows-DNS-Client'){$wanted['DnsPolicy']=$true}
        if($family){$wanted[$family]=$true}
    }
    foreach($row in @($Rows|Where-Object State -in @('Fault','Blocked','Unknown'))){
        if($row.Id -eq 'task.USO_UxBroker'){$wanted['Update']=$true}
        if($row.Id -like 'folder.SYSTEM.*'){$wanted['Settings']=$true}
        if($row.Id -in @('dns.nrpt','dns.hosts-structure','access.Dnscache.hosts')){$wanted['DnsPolicy']=$true}
        if($row.Id -in @('platform.tpm','platform.tpm-restart')){$wanted['Identity']=$true}
    }
    $order=@('Update','Identity','Application','DnsPolicy','VirtualNetwork','WmiClients','WinRM','Settings','Backup','Network')
    $ordered=@($order|Where-Object {$wanted.ContainsKey($_)})
    if(-not $ordered.Count){return}
    $offset=[Math]::Max(0,$Cursor)%$ordered.Count
    for($i=0;$i -lt $ordered.Count;$i++){
        $family=$ordered[($offset+$i)%$ordered.Count];$inputRows=@()
        if($family -eq 'WmiClients'){$inputRows=@($Evidence.Details|Where-Object {$_.Provider -eq 'Microsoft-Windows-WMI-Activity' -and $_.Id -eq 5858 -and $_.ClientLocal -and $_.ClientPid -gt 0}|Sort-Object Utc -Descending|Select-Object -First 12 ClientPid,Utc)}
        if($family -eq 'Application'){$inputRows=@($Evidence.Details|Where-Object {$_.Provider -eq 'Application Error' -and $_.Id -eq 1000}|ForEach-Object {$_.Subjects}|Where-Object {$_.Kind -eq 'AppPath' -and $_.Hash -match '^[a-f0-9]{64}$'}|Select-Object -ExpandProperty Hash -Unique -First 16)}
        [pscustomobject]@{Family=$family;Module=$modules[$family];InputRows=$inputRows}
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
    # vssadmin is localized. Recognize only complete English-labelled blocks; never treat unknown format as zero writers.
    $ids=@([regex]::Matches($Text,'(?im)^\s*Writer Id:\s*\{[a-f0-9-]{36}\}\s*$'))
    $states=@([regex]::Matches($Text,'(?im)^\s*State:\s*\[(\d{1,2})\]\s*[^\r\n]*$'))
    if(-not $ids.Count -or $states.Count -ne $ids.Count){return [pscustomobject]@{Outcome='UnavailableOrLocalized';Writers=0;Stable=0;Other=0}}
    $stable=@($states|Where-Object {$_.Groups[1].Value -eq '1'}).Count
    [pscustomobject]@{Outcome='Sampled';Writers=$ids.Count;Stable=$stable;Other=$ids.Count-$stable}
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
                    try{if(Get-Command $name -ErrorAction SilentlyContinue){$items=@(& $name -ErrorAction Stop);"$name objects $($items.Count)"}else{"$name unavailable"}}catch{"$name query unavailable"}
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
            Invoke-TevaAdvisoryRead 'wmi.network-provider' 'Class metadata query only; not proof that historical client operation or repository failed' { $m=@(Get-CimClass -Namespace 'root\StandardCimv2' -ClassName MSFT_NetAdapter -OperationTimeoutSec 8 -ErrorAction Stop);"MSFT_NetAdapter class matches $($m.Count)" }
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
            Invoke-TevaAdvisoryRead 'backup.writers' 'Read-only vssadmin writer status at one instant; English-format only, other locales unavailable; no backup operation or restore test' {
                $r=Invoke-TevaProcess (Join-Path $env:SystemRoot 'System32\vssadmin.exe') @('list','writers') -TimeoutSeconds 15
                if($r.Timeout -or $r.Code -ne 0){throw 'Writer query unavailable'}
                $summary=Get-TevaVssWriterSummary $r.Output
                if($summary.Outcome -ne 'Sampled'){throw 'Writer output unavailable or localized'}
                "Writer states sampled $($summary.Writers); stable $($summary.Stable); other $($summary.Other); no causal or restorable backup claim"
            }
        }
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
                Invoke-TevaAdvisoryRead 'winrm.local' 'Loopback Identify operation only; no remote connection, credentials or policy changes; this query may generate events' {$null=Test-WSMan -ComputerName localhost -ErrorAction Stop;'Loopback WS-Management Identify returned'}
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
Export-ModuleMember -Function Get-TevaVssWriterSummary,Get-TevaAdvisoryRequests,Get-TevaSupplementalInvestigation,Get-TevaWmiClientEvidence
