$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
$script:DeniedTokenQueries=@{}
function Test-ServiceToken([string]$Service,[string]$Path,[bool]$Registry,[bool]$TryExistingPrivilege=$false){
    if(-not ('Teva.TokenAccess' -as [type])){Add-Type -Path "$PSScriptRoot/TokenAccess.cs"}
    try{$s=Get-TevaScmStatus $Service}catch{return [Teva.TokenAccess]::Failure('SCMQuery',($_.Exception.HResult -band 0xffff))}
    if($s.State -ne 4 -or $s.Pid -le 0){return [Teva.TokenAccess]::Failure('ServiceRuntime',0)}
    try{
        if($Registry){
            $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Path.Substring(6),[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree,[Security.AccessControl.RegistryRights]::ReadPermissions)
            if(-not $key){return [Teva.TokenAccess]::Failure('RegistryKeyAbsent',2)}
            try{$acl=$key.GetAccessControl([Security.AccessControl.AccessControlSections]'Owner,Group,Access')}finally{$key.Dispose()}
        }else{$acl=Get-Acl -LiteralPath $Path -ErrorAction Stop}
        $sd=$acl.GetSecurityDescriptorBinaryForm()
    }catch{$e=$_.Exception;while($e.InnerException){$e=$e.InnerException};return [Teva.TokenAccess]::Failure('ReadDescriptor',($e.HResult -band 0xffff))}
    try{$sid=([Security.Principal.NTAccount]::new('NT SERVICE',$Service)).Translate([Security.Principal.SecurityIdentifier]);$bytes=New-Object byte[] $sid.BinaryLength;$sid.GetBinaryForm($bytes,0)}catch{return [Teva.TokenAccess]::Failure('ResolveServiceSid',($_.Exception.HResult -band 0xffff))}
    # Reuse only an inconclusive token-open denial in this short-lived worker.
    # Each descriptor and SID was still read separately; no positive access result is cached.
    $queryKey="$Service|$($s.Pid)|$TryExistingPrivilege"
    if($script:DeniedTokenQueries.ContainsKey($queryKey)){return $script:DeniedTokenQueries[$queryKey]}
    $result=[Teva.TokenAccess]::Check([uint32]$s.Pid,$sd,$bytes,$Registry)
    if($TryExistingPrivilege -and $result.State -eq 'UNKNOWN' -and $result.Win32 -eq 5 -and $result.Stage -in @('OpenProcess','OpenProcessToken')){
        $result=[Teva.TokenAccess]::CheckWithExistingPrivilege([uint32]$s.Pid,$sd,$bytes,$Registry)
    }
    if($result.State -eq 'UNKNOWN'){
        if($result.Win32 -eq 5 -and $result.Stage -match '(^|/)(OpenProcess|OpenProcessToken)$'){$script:DeniedTokenQueries[$queryKey]=$result}
        return $result
    }
    try{$s2=Get-TevaScmStatus $Service;if($s2.Pid -ne $s.Pid -or $s2.State -ne 4){return [Teva.TokenAccess]::Failure('ServiceProcessChanged',0)}}catch{return [Teva.TokenAccess]::Failure('ServiceIdentityAfter',0)}
    $confirm=[Teva.TokenAccess]::ConfirmProcess([uint32]$s2.Pid,$result.Creation)
    if($confirm.State -ne 'MATCH'){return $confirm}
    return $result
}
function Get-TevaAclHint([string]$Service,[string]$Path,[bool]$Registry){
    try{
        if($Registry){
            $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Path.Substring(6),[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree,[Security.AccessControl.RegistryRights]::ReadPermissions)
            if(-not $key){return 'Registry key unavailable'}
            try{$acl=$key.GetAccessControl([Security.AccessControl.AccessControlSections]'Owner,Group,Access')}finally{$key.Dispose()}
        }else{$acl=Get-Acl -LiteralPath $Path -ErrorAction Stop}
        $sid=([Security.Principal.NTAccount]::new('NT SERVICE',$Service)).Translate([Security.Principal.SecurityIdentifier]).Value
        $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.IdentityReference.Value -eq $sid -and -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)})
        $allow=@($rules|Where-Object AccessControlType -eq Allow).Count;$deny=@($rules|Where-Object AccessControlType -eq Deny).Count
        return "Direct service SID ACEs: allow $allow, deny $deny; group membership, restricted SID and effective rights unverified"
    }catch{return ('Descriptor/SID fallback unavailable: '+$_.Exception.HResult)}
}
function Get-TevaAccessRow([string]$Id,[string]$Service,[string]$Path,[bool]$Registry,[bool]$Escalate){
    $t=Test-ServiceToken $Service $Path $Registry $Escalate
    $membership=if($t.State -eq 'UNKNOWN'){'Unknown'}else{[string]$t.ServiceSidMember}
    $reason="DACL simulation $($t.State), stage $($t.Stage), Win32 $($t.Win32), SID member $membership; actual service operation not established"
    if($t.State -eq 'UNKNOWN' -and $Escalate){$reason+='; '+(Get-TevaAclHint $Service $Path $Registry)}
    # The observed process token is only a scoped simulation; never authorize a DACL write from this alone.
    $data=$null
    if($t.State -eq 'UNKNOWN' -and $t.Win32 -eq 5 -and $t.Stage -match '(^|/)(OpenProcess|OpenProcessToken)$'){
        try{$scm=Get-TevaScmStatus $Service;if($scm.State -eq 4 -and $scm.Pid -gt 0){$data=[pscustomobject]@{Service=$Service;Pid=$scm.Pid}}}catch{}
    }
    New-TevaObservation $Id $(if($t.State -eq 'ALLOW' -and $t.ServiceSidMember){'Healthy'}else{'Unknown'}) $reason '' @() 'Simulation' $data
}
function Get-TevaDeferredAccess($Context,[string]$Id){
    if(-not $Context.PSObject.Properties['DeferredAccess']){return}
    $prior=@($Context.DeferredAccess|Where-Object {$_.Id -eq $Id -and $_.State -eq 'Unknown'})
    if($prior.Count -eq 1 -and $prior[0].Data){
        $data=$prior[0].Data
        try{$s=Get-TevaScmStatus $data.Service;if($s.State -ne 4 -or $s.Pid -ne $data.Pid){return}}catch{return}
        $reason=$prior[0].Reason;if($reason -notlike 'Earlier this run;*'){$reason='Earlier this run; not retested (same SCM PID, not proof of same token): '+$reason}
        New-TevaObservation $Id 'Unknown' $reason '' @() 'Simulation' $data
    }
}
function Get-TevaInvestigation($Context){
    $paths=@('HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy','HKLM:\SYSTEM\CurrentControlSet\Services\BFE','HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc')
    try{
        $com=New-Object -ComObject HNetCfg.FwPolicy2
        try{$count=$com.Rules.Count;$null=$com.CurrentProfileTypes;foreach($profile in @(1,2,4)){$null=$com.FirewallEnabled($profile)}
            New-TevaObservation 'firewall.policy-com' 'Healthy' "Independent firewall COM enumeration returned $count rules; not enforcement or write verification" '' @() 'Configuration'
        }finally{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($com)}
    }catch{New-TevaObservation 'firewall.policy-com' 'Unknown' ('Firewall COM policy fallback failed: '+$_.Exception.HResult)}
    foreach($name in @('BFE','MpsSvc')){for($i=0;$i -lt $paths.Count;$i++){
        $prior=Get-TevaDeferredAccess $Context "access.$name.$i";if($prior){$prior}else{Get-TevaAccessRow "access.$name.$i" $name $paths[$i] $true $false}
    }}
    try{$prior=Get-TevaDeferredAccess $Context 'access.Dnscache.hosts';if($prior){$prior}else{$db=[Environment]::ExpandEnvironmentVariables([string](Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name DataBasePath));$hosts=Join-Path $db 'hosts';Get-TevaAccessRow 'access.Dnscache.hosts' 'Dnscache' $hosts $false $false}}catch{New-TevaObservation 'access.Dnscache.hosts' 'Unknown' 'Configured hosts path unavailable'}
}
function Get-TevaObservation($Context){
    try{$profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore);$a=@(Get-NetFirewallRule -PolicyStore ActiveStore);$b=@(Get-NetFirewallRule -PolicyStore PersistentStore);if($profiles.Count -ne 3){throw 'Incomplete profiles'};New-TevaObservation 'firewall.policy-read' 'Healthy' "Read $($a.Count) active and $($b.Count) persistent rules; enabled profiles $(@($profiles|Where-Object {[string]$_.Enabled -eq 'True'}).Count); GroupPolicy-sourced active rules $(@($a|Where-Object PolicyStoreSourceType -eq GroupPolicy).Count); writes and enforcement not tested" '' @() 'Configuration'}catch{New-TevaObservation 'firewall.policy-read' 'Unknown' 'Policy-store read failed; no blanket firewall reset'}
    $paths=@('HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy','HKLM:\SYSTEM\CurrentControlSet\Services\BFE','HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc')
    foreach($name in @('BFE','MpsSvc')){
        for($i=0;$i -lt $paths.Count;$i++){
            $prior=Get-TevaDeferredAccess $Context "access.$name.$i"
            if($prior){$prior;continue}
            Get-TevaAccessRow "access.$name.$i" $name $paths[$i] $true $false
        }
    }
    $db=[Environment]::ExpandEnvironmentVariables([string](Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name DataBasePath))
    $prior=Get-TevaDeferredAccess $Context 'access.Dnscache.hosts'
    if($prior){$prior}else{$hosts=Join-Path $db 'hosts';Get-TevaAccessRow 'access.Dnscache.hosts' 'Dnscache' $hosts $false $false}
}
Export-ModuleMember -Function Get-TevaObservation,Get-TevaInvestigation
