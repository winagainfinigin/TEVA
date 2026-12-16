$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
# Additional read-only providers. Results are separate from observations and never authorize repairs.
function Get-TevaAdvisoryRequests($Evidence,$Rows,[int]$Cursor=0){
    $wanted=@{};$modules=@{Identity='Platform';VirtualNetwork='Platform';WmiClients='WMI';Backup='Storage';Network='Platform';WinRM='Platform';Settings='KnownFolders';Update='WindowsUpdate'}
    foreach($g in @($Evidence.Counts)){
        if(-not $g){continue}
        $family=switch([string]$g.Category){'IdentityCrypto'{'Identity'} 'Encryption'{'Identity'} 'Virtualization'{'VirtualNetwork'} 'WMI'{'WmiClients'} 'Storage'{'Backup'} 'Backup'{'Backup'} 'BootPower'{'Backup'} 'Network'{'Network'} 'Devices'{'Network'} 'CloudAndSettings'{'Settings'} 'Profiles'{'Settings'} 'Updates'{'Update'} default{''}}
        if($g.Provider -eq 'Microsoft-Windows-WinRM'){$family='WinRM'}
        if($family){$wanted[$family]=$true}
    }
    foreach($row in @($Rows|Where-Object State -in @('Fault','Blocked','Unknown'))){
        if($row.Id -eq 'task.USO_UxBroker'){$wanted['Update']=$true}
        if($row.Id -like 'folder.SYSTEM.*'){$wanted['Settings']=$true}
        if($row.Id -eq 'platform.tpm'){$wanted['Identity']=$true}
    }
    $order=@('Update','Identity','VirtualNetwork','WmiClients','WinRM','Settings','Backup','Network')
    $ordered=@($order|Where-Object {$wanted.ContainsKey($_)})
    if(-not $ordered.Count){return}
    $offset=[Math]::Max(0,$Cursor)%$ordered.Count
    for($i=0;$i -lt $ordered.Count;$i++){
        $family=$ordered[($offset+$i)%$ordered.Count];$inputRows=@()
        if($family -eq 'WmiClients'){$inputRows=@($Evidence.Details|Where-Object {$_.Provider -eq 'Microsoft-Windows-WMI-Activity' -and $_.Id -eq 5858 -and $_.ClientLocal -and $_.ClientPid -gt 0}|Sort-Object Utc -Descending|Select-Object -First 12 ClientPid,Utc)}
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
        'Backup' {
            Invoke-TevaAdvisoryRead 'backup.shadow-storage' 'Aggregate current allocations; no writer health, backup ownership or historical deletion attribution; allocation unchanged' {
                $s=@(Get-CimInstance Win32_ShadowStorage -OperationTimeoutSec 8 -ErrorAction Stop);$near=@($s|Where-Object {$_.MaxSpace -gt 0 -and $_.UsedSpace -ge ($_.MaxSpace*0.9)}).Count;"Shadow-storage associations $($s.Count); at least 90 percent of reported finite max $near"
            }
            Invoke-TevaAdvisoryRead 'backup.snapshot-inventory' 'Snapshot inventory only; writer health and restorable backup not established' {$s=@(Get-CimInstance Win32_ShadowCopy -OperationTimeoutSec 8 -ErrorAction Stop);"Shadow copies returned $($s.Count)"}
        }
        'Network' {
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
Export-ModuleMember -Function Get-TevaAdvisoryRequests,Get-TevaSupplementalInvestigation,Get-TevaWmiClientEvidence
