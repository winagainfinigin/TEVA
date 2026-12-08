Set-StrictMode -Version 2
$ErrorActionPreference='Stop'
function Get-TevaHash([string]$Text) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant() } finally {$sha.Dispose()}
}
function Get-TevaUtc($Value){
    if($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)){return $null}
    try{
        if($Value -is [datetimeoffset]){return $Value.UtcDateTime}
        if($Value -is [datetime]){return $Value.ToUniversalTime()}
        return [datetimeoffset]::Parse([string]$Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
    }catch{return $null}
}
function Get-TevaCodeInfo([long]$Code,[ValidateSet('WinGet','HRESULT','Win32','MSI','NTSTATUS')][string]$Domain){
    $hex='{0:X8}' -f ($Code -band 4294967295L)
    $key="$Domain/$hex"
    $known=@{
        'WinGet/8A150010'='NoApplicableInstaller';'WinGet/8A150011'='InstallerHashMismatch';'WinGet/8A150012'='SourceNotFound';'WinGet/8A150014'='NoPackagesFound';'WinGet/8A150015'='NoSourcesDefined';'WinGet/8A150016'='MultiplePackagesFound';'WinGet/8A150017'='NoManifestFound';'WinGet/8A15001A'='SourceNotSecure';'WinGet/8A15001B'='StoreBlockedByPolicy';'WinGet/8A15001C'='AppBlockedByPolicy';'WinGet/80072EE7'='NameResolutionFailure';'WinGet/80072EFD'='ConnectionFailure';'WinGet/80072EE2'='NetworkTimeout';
        'HRESULT/80004002'='E_NOINTERFACE';'HRESULT/80070002'='FileNotFound';'HRESULT/80070005'='AccessDenied';'HRESULT/80041032'='WmiCallCancelled';'HRESULT/80070057'='InvalidArgument';'HRESULT/80070520'='NoSuchLogonSession';
        'Win32/00000005'='AccessDenied';'Win32/00000032'='NotSupported';'Win32/0000042A'='ServiceSpecificError';'Win32/0000042C'='ServiceDependencyFailure';
        'MSI/00000643'='FatalInstallError';'MSI/00000652'='InstallAlreadyRunning';'MSI/0000064C'='InstallSourceAbsent';'MSI/00000BC2'='SuccessRebootRequired';'MSI/00000669'='SuccessRebootInitiated';
        'NTSTATUS/C0000005'='AccessViolation';'NTSTATUS/C0000135'='DllNotFound';'NTSTATUS/C000007B'='InvalidImageFormat'
    }
    $category='UnmappedCode';if($known.ContainsKey($key)){$category=$known[$key]}
    [pscustomobject]@{Domain=$Domain;Hex=('0x'+$hex);Category=$category}
}
function Write-TevaJson([string]$Path,$Value,[switch]$PrivateFile,[switch]$CreateOnly) {
    $tmp="$Path.$([guid]::NewGuid().ToString('N')).tmp"
    $phase='serialize'
    try {
        $bytes=[Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $Value -Depth 30))
        $phase='create temporary file'
        if($env:OS -eq 'Windows_NT' -and ($PrivateFile -or ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))){
            $acl=[Security.AccessControl.FileSecurity]::new();$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
            if($PSVersionTable.PSEdition -eq 'Core'){$fs=[IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($tmp),[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)}
            else{$fs=[IO.FileStream]::new($tmp,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)}
        }else{$fs=[IO.FileStream]::new($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)}
        $phase='write and flush temporary file'
        try {$fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)} finally {$fs.Dispose()}
        $phase='commit JSON'
        if ($CreateOnly) {[IO.File]::Move($tmp,$Path)}
        elseif ([IO.File]::Exists($Path)) {
            # PowerShell can convert $null to an empty string for a .NET string parameter.
            # File.Replace requires a real null backup path when no backup is requested.
            # Preserve atomic replacement and the existing ACL; never delete then move.
            [IO.File]::Replace($tmp,$Path,[System.Management.Automation.Language.NullString]::Value)
        } else {[IO.File]::Move($tmp,$Path)}
    } catch {
        throw "TEVA JSON persistence failed ($phase) at '$Path': $($_.Exception.Message)"
    } finally {
        # Cleanup failure must not hide the original commit failure.
        try {if ([IO.File]::Exists($tmp)) {[IO.File]::Delete($tmp)}} catch {Write-Warning "TEVA could not remove its temporary JSON file: $tmp"}
    }
}
function Test-TevaJournalPersistence([string]$Directory){
    # Exercise the real writer twice in the real ledger directory BEFORE any repair.
    # Non-journal extension: a crash during this self-test cannot create a fake attempt.
    $path=Join-Path $Directory ('persistence-check-'+[guid]::NewGuid().ToString('N')+'.probe')
    try {
        Write-TevaJson $path @{Sequence=1} -PrivateFile
        if((Read-TevaJson $path).Sequence -ne 1){throw 'Initial journal readback mismatch'}
        Write-TevaJson $path @{Sequence=2} -PrivateFile
        if((Read-TevaJson $path).Sequence -ne 2){throw 'Journal replacement readback mismatch'}
    } catch {throw "TEVA journal persistence self-test failed; no new repair started: $($_.Exception.Message)"}
    finally {if([IO.File]::Exists($path)){[IO.File]::Delete($path)}}
}
function New-TevaRuntimeDirectory([string]$Path){
    if([IO.Directory]::Exists($Path)){throw 'Runtime directory already exists'}
    if($env:OS -eq 'Windows_NT'){
        $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        if($PSVersionTable.PSEdition -eq 'Core'){[IO.FileSystemAclExtensions]::CreateDirectory($acl,$Path)|Out-Null}
        else{[IO.Directory]::CreateDirectory($Path,$acl)|Out-Null}
    }else{[IO.Directory]::CreateDirectory($Path)|Out-Null}
}
function Read-TevaJson([string]$Path) {
    $value=Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($value -is [array]) {foreach($item in $value){$item}} else {$value}
}
function New-TevaObservation([string]$Id,[string]$State,[string]$Reason,[string]$Fingerprint='', [string[]]$Methods=@(),[string]$Level='Observation',$Data=$null) {
    [pscustomobject]@{Id=$Id;State=$State;Reason=$Reason;Fingerprint=(Get-TevaHash "$Id|$Fingerprint");Methods=@($Methods);Level=$Level;Data=$Data}
}
function New-TevaActionResult([string]$State,[string]$Reason,[bool]$Reboot=$false) { [pscustomobject]@{State=$State;Reason=$Reason;Reboot=$Reboot} }
function Test-TevaNormalPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':')) {return $false}
    try {
        $full=[IO.Path]::GetFullPath($Path)
        if ($full.TrimEnd('\') -ine $Path.TrimEnd('\')) {return $false}
        $p=$full
        while ($p) {
            $item=Get-Item -LiteralPath $p -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {return $false}
            $p=[IO.Path]::GetDirectoryName($p)
        }
        return $true
    } catch {return $false}
}
function Test-TevaTrustedDirectory([string]$Path) {
    if (-not (Test-TevaNormalPath $Path)) {return $false}
    $acl=Get-Acl -LiteralPath $Path
    # A null/absent DACL grants unrestricted access; it is not an empty DACL.
    $raw=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
    if($null -eq $raw.DiscretionaryAcl){return $false}
    $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {return $false}
    # Generic write, create, delete, permission/ownership changes; ignore inherit-only ACEs.
    $writeMask=0x500D0156
    foreach ($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($r.AccessControlType -eq 'Allow' -and -not ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and $r.IdentityReference.Value -notin $trusted -and ([long]$r.FileSystemRights -band $writeMask)) {return $false}
    }
    return $true
}
function Test-TevaMicrosoftFile([string]$Path) {
    if (-not (Test-TevaNormalPath $Path)) {return $false}
    $sig=Get-AuthenticodeSignature -LiteralPath $Path
    return ($sig.Status -eq 'Valid' -and $null -ne $sig.SignerCertificate -and $sig.SignerCertificate.Subject -match '(?i)(^|,\s*)O=Microsoft Corporation(,|$)')
}
function Get-TevaScmStatus([string]$Name) {
    if(-not ('Teva.ServiceNative' -as [type])){Add-Type -Path "$PSScriptRoot/../modules/ServiceNative.cs"}
    [Teva.ServiceNative]::Query($Name)
}
function Get-TevaService([string]$Name) {
    if ($Name -notmatch '^[A-Za-z0-9_.-]+$') {throw 'Invalid service identity'}
    try {$s=Get-TevaScmStatus $Name}
    catch {$e=$_.Exception;while($e.InnerException){$e=$e.InnerException};if($e -is [ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 1060){return $null};throw}
    $status=switch([int]$s.State){1{'Stopped'}2{'StartPending'}3{'StopPending'}4{'Running'}5{'ContinuePending'}6{'PausePending'}7{'Paused'}default{'Unknown'}}
    $key="HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $r=Get-ItemProperty -LiteralPath $key
    $image='';if($r.PSObject.Properties['ImagePath']){$image=[Environment]::ExpandEnvironmentVariables([string]$r.ImagePath)}
    $exe=''
    if ($image -match '^"([^"]+)"') {$exe=$Matches[1]}
    if (-not $exe -and $image -match '^(.+?\.exe)(?:\s|$)') {$exe=$Matches[1]}
    if ($exe -match '^\\SystemRoot\\') {$exe=Join-Path $env:SystemRoot $exe.Substring(12)}
    $dll=''; $dr=Get-ItemProperty -LiteralPath "$key\Parameters" -Name ServiceDll -ErrorAction SilentlyContinue
    if ($dr) {$dll=[Environment]::ExpandEnvironmentVariables([string]$dr.ServiceDll)}
    $delayed=0; if ($r.PSObject.Properties['DelayedAutoStart']) {$delayed=[int]$r.DelayedAutoStart}
    $trigger=Test-Path -LiteralPath "$key\TriggerInfo"
    $allDeps=@();$dep=@()
    if($r.PSObject.Properties['DependOnService']){foreach($d in @($r.DependOnService|Where-Object {$_})){
        $allDeps+=$d
        if($d -notmatch '^[A-Za-z0-9_.-]+$'){$dep+=$d;continue}
        try{if((Get-TevaScmStatus $d).State -ne 4){$dep+=$d}}catch{$dep+=$d}
    }}
    if($r.PSObject.Properties['DependOnGroup']){foreach($g in @($r.DependOnGroup|Where-Object {$_})){$allDeps+="group:$g";$dep+="group:$g"}}
    [pscustomobject]@{Name=$Name;Status=$status;Type=[uint32]$s.Type;Start=[int]$r.Start;Delayed=$delayed;Trigger=$trigger;Exe=$exe;Dll=$dll;Dependencies=$dep;AllDependencies=$allDeps;ConfigIdentity=(Get-TevaHash "$Name|$image|$dll|$(if($r.PSObject.Properties['ObjectName']){$r.ObjectName})|$delayed|$trigger");Image=$image;Identity=(Get-TevaHash "$Name|$image|$dll|$(if($r.PSObject.Properties['ObjectName']){$r.ObjectName})|$($r.Start)|$delayed|$trigger")}
}
function Test-TevaServiceImage($S) {
    $base=Join-Path $env:SystemRoot 'System32'
    if ($S.Name -eq 'WSearch') {
        $exe=Join-Path $base 'SearchIndexer.exe'
        return ($S.Exe -ieq $exe -and $S.Image -match ('^(?:"?'+[regex]::Escape($exe)+'"?)\s+/Embedding\s*$') -and (Test-TevaMicrosoftFile $exe))
    }
    $dlls=@{EventLog='wevtsvc.dll';Winmgmt='wbem\WMIsvc.dll';Schedule='schedsvc.dll';BFE='bfe.dll';MpsSvc='mpssvc.dll';Dnscache='dnsrslvr.dll';MapsBroker='mapsbroker.dll';CryptSvc='cryptsvc.dll';Dhcp='dhcpcore.dll';BITS='qmgr.dll';wuauserv='wuaueng.dll';LanmanWorkstation='wkssvc.dll';LanmanServer='srvsvc.dll'}
    if (-not $dlls.ContainsKey($S.Name)) {return $false}
    $exe=Join-Path $base 'svchost.exe';$dll=Join-Path $base $dlls[$S.Name]
    if ($S.Exe -ine $exe -or $S.Dll -ine $dll -or $S.Image -notmatch ('^"?'+[regex]::Escape($exe)+'"?\s+-k\s+[A-Za-z0-9_-]+(?:\s+-p)?(?:\s+-s\s+'+[regex]::Escape($S.Name)+')?\s*$')) {return $false}
    return ((Test-TevaMicrosoftFile $exe) -and (Test-TevaMicrosoftFile $dll))
}
function ConvertTo-TevaArg([string]$Arg) {
    # Windows CRT quoting: double backslashes before quote and closing quote.
    if ($Arg.Length -gt 0 -and $Arg -notmatch '[\s"]') {return $Arg}
    return '"'+([regex]::Replace($Arg,'(\\*)"','$1$1\"') -replace '(\\+)$','$1$1')+'"'
}
function Invoke-TevaProcess([string]$File,[string[]]$Arguments,[int]$TimeoutSeconds=60,[switch]$Mutation,[string]$WorkingDirectory='',[string]$PrivateTempDirectory='',[hashtable]$Lifecycle=$null) {
    $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$File
    $psi.Arguments=(@($Arguments | ForEach-Object {ConvertTo-TevaArg $_}) -join ' ')
    $psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
    if ($WorkingDirectory) {$psi.WorkingDirectory=$WorkingDirectory}
    # Override only this child process; descendants inherit its private temp directory.
    if ($PrivateTempDirectory) {$psi.EnvironmentVariables['TEMP']=$PrivateTempDirectory;$psi.EnvironmentVariables['TMP']=$PrivateTempDirectory}
    $p=[Diagnostics.Process]::new();$p.StartInfo=$psi
    try {
        if (-not $p.Start()) {throw 'Process did not start'}
        if($null -ne $Lifecycle){try{$Lifecycle.Pid=$p.Id;$Lifecycle.StartUtc=$p.StartTime.ToUniversalTime().ToString('o')}catch{}}
        $started=Get-Date;$out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync()
        if ($Mutation) {while(-not $p.WaitForExit(15000)){
            Write-Host ("  active mutation still running: {0}s (not safe to terminate automatically)" -f [int]((Get-Date)-$started).TotalSeconds)
        }} # Do not kill an in-flight mutation.
        if (-not $Mutation) {
            $deadline=[DateTime]::UtcNow.AddSeconds($TimeoutSeconds);$exited=$false
            do{$remaining=[Math]::Max(1,[int]($deadline-[DateTime]::UtcNow).TotalMilliseconds);$exited=$p.WaitForExit([Math]::Min(15000,$remaining));if(-not $exited -and [DateTime]::UtcNow -lt $deadline){Write-Host ('  probe running: '+[int]((Get-Date)-$started).TotalSeconds+'s')}}while(-not $exited -and [DateTime]::UtcNow -lt $deadline)
        }
        if (-not $Mutation -and -not $exited) {
            try {$p.Kill();$p.WaitForExit(5000)|Out-Null} catch {}
            return [pscustomobject]@{Code=-1;Timeout=$true;Output='';Error=''}
        }
        if (-not $out.Wait(5000) -or -not $err.Wait(5000)) {return [pscustomobject]@{Code=-2;Timeout=$false;Output='';Error='stream incomplete'}}
        return [pscustomobject]@{Code=$p.ExitCode;Timeout=$false;Output=$out.Result;Error=$err.Result}
    } finally {
        if($null -ne $Lifecycle){try{if($p.HasExited){$Lifecycle.EndUtc=$p.ExitTime.ToUniversalTime().ToString('o')}}catch{}}
        $p.Dispose()
    }
}
function Resolve-TevaManagement([string]$Join,[string]$Mdm){
    if($Join -eq 'Managed' -or $Mdm -eq 'Managed'){return 'Managed'}
    if($Join -eq 'NoMarkersDetected' -and $Mdm -eq 'NoMarkersDetected'){return 'NoMarkersDetected'}
    return 'Unknown'
}
function Get-TevaPolicyScope([string]$Scope){
    $keys=switch($Scope){
        'Installer' {@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer','HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer')}
        'PackageDiscovery' {@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller','HKCU:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller')}
        'Drivers' {@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions','HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate','HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU')}
        'WindowsUpdate' {@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate','HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU')}
        'AppxStore' {@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx','HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore','HKCU:\SOFTWARE\Policies\Microsoft\WindowsStore')}
        'Search' {@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search','HKCU:\SOFTWARE\Policies\Microsoft\Windows\Windows Search')}
        'Services' {@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Maps')}
        default {@()}
    }
    try{
        $review=$false
        foreach($path in $keys){
            if(-not (Test-Path -LiteralPath $path -ErrorAction Stop)){continue}
            $k=Get-Item -LiteralPath $path -ErrorAction Stop
            try{
                if($Scope -eq 'Installer'){
                    # DisableMSI 1/2 and unusual values require explicit policy/managed-product evaluation.
                    $v=$k.GetValue('DisableMSI',0);if($v -ne 0){return 'Restricted'}
                    # Unknown source restrictions are not silently bypassed.
                    if(@($k.GetValueNames()|Where-Object {$_ -in @('DisableBrowse','DisableMedia','AllowLockdownBrowse','AllowLockdownMedia','AllowLockdownPatch')}).Count){$review=$true}
                }else{
                    # Explicitly restrictive policies are distinct from unclassified local settings.
                    # Other populated keys still need review; no new policy bypass is introduced.
                    $restrictive=switch($Scope){
                        'PackageDiscovery' {@('EnableAppInstaller','EnableWindowsPackageManagerCommandLineInterfaces','EnableDefaultSource')}
                        default {@()}
                    }
                    foreach($value in @($restrictive)){
                        if($value -notin @($k.GetValueNames())){continue}
                        $actual=$k.GetValue($value,$null)
                        if($actual -is [int] -and $actual -eq 0){return 'Restricted'}
                    }
                    if($k.ValueCount -gt 0 -or $k.SubKeyCount -gt 0){$review=$true}
                }
            }finally{$k.Close()}
        }
        if($review){return 'Review'}
        return 'Clear'
    }catch{return 'Unknown'}
}
function Test-TevaOperationPolicy($HostState,[string]$Scope){
    # Unavailable enrollment information is not affirmative policy. Never override a relevant restriction.
    if($HostState.PSObject.Properties['Managed'] -and $HostState.Managed -eq 'Managed'){return $false}
    if($HostState.PSObject.Properties['PolicyScopes'] -and $HostState.PolicyScopes.PSObject.Properties[$Scope]){return ($HostState.PolicyScopes.$Scope -eq 'Clear')}
    # Old fixture/ledger host snapshots may not contain scope information; real workers recheck current host.
    return (-not $HostState.PSObject.Properties['Managed'])
}
function Test-TevaRollbackHost($Expected,$Current){
    # Apply the same identity/build check as ordinary repair plus the existing Services policy.
    return ($Current.Machine -eq $Expected.Machine -and $Current.Build -eq $Expected.Build -and $Current.UBR -eq $Expected.UBR -and $Current.User -eq $Expected.User -and (Test-TevaOperationPolicy $Current 'Services'))
}
function Test-TevaMethodPolicy($HostState,$Definition){
    if($Definition.Id -eq 'task.msi-restore'){return (Test-TevaOperationPolicy $HostState 'Installer')}
    if($Definition.Module -in @('Installer','Drivers','WindowsUpdate','AppxStore','Search')){return (Test-TevaOperationPolicy $HostState $Definition.Module)}
    if($Definition.Risk -in @('nontransactional','online-filesystem-repair','explicit-mitigation')){return (Test-TevaOperationPolicy $HostState $Definition.Module)}
    return $true
}
function Test-TevaPerUserType([uint32]$Type){return (($Type -band 0x40) -ne 0 -or ($Type -band 0x80) -ne 0)}
function Get-TevaRawRegistryValue([string]$Path,[string]$Name){
    $key=Get-Item -LiteralPath $Path -ErrorAction Stop
    try{if($Name -notin @($key.GetValueNames())){return $null};$key.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}finally{$key.Close()}
}
function Resolve-TevaJoinFallback([string]$Native,[string]$DsregText){
    if($Native -eq 'Managed'){return 'Managed'}
    $ad=[regex]::Matches($DsregText,'(?im)^\s*AzureAdJoined\s*:\s*(YES|NO)\s*$')
    $domain=[regex]::Matches($DsregText,'(?im)^\s*DomainJoined\s*:\s*(YES|NO)\s*$')
    $enterprise=[regex]::Matches($DsregText,'(?im)^\s*EnterpriseJoined\s*:\s*(YES|NO)\s*$')
    if(@((@($ad)+@($domain)+@($enterprise))|Where-Object {$_.Groups[1].Value -eq 'YES'}).Count){return 'Managed'}
    if($ad.Count -eq 1 -and $domain.Count -eq 1 -and $enterprise.Count -eq 1 -and $ad[0].Groups[1].Value -eq 'NO' -and $domain[0].Groups[1].Value -eq 'NO' -and $enterprise[0].Groups[1].Value -eq 'NO'){return 'NoMarkersDetected'}
    return $Native
}
function Get-TevaHost {
    $r=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $m=Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid
    if (-not ('Teva.HostNative' -as [type])) {Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;namespace Teva {public static class HostNative {[DllImport("kernel32.dll")]public static extern ulong GetTickCount64();}}'}
    $boot=[DateTime]::UtcNow.AddMilliseconds(-[double][Teva.HostNative]::GetTickCount64())
    $bootIdentity='';try{$os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 8;$bootIdentity=$os.LastBootUpTime.ToUniversalTime().ToString('o')}catch{}
    $managed='Unknown';$join='Unknown';$mdm='Unknown'
    try{
        if(-not ('Teva.HostManagement' -as [type])){Add-Type -Path "$PSScriptRoot/../modules/HostManagement.cs"}
        try{$join=[Teva.HostManagement]::Join()}catch{};try{$mdm=[Teva.HostManagement]::Mdm()}catch{}
        if($join -eq 'Unknown'){
            try{$ds=Join-Path $env:SystemRoot 'System32\dsregcmd.exe';if(Test-TevaMicrosoftFile $ds){$jr=Invoke-TevaProcess $ds @('/status') -TimeoutSeconds 8;if(-not $jr.Timeout -and $jr.Code -eq 0){$join=Resolve-TevaJoinFallback $join $jr.Output}}}catch{}
        }
        $managed=Resolve-TevaManagement $join $mdm
    }catch{if($managed -ne 'Managed'){$managed='Unknown'}}
    $scopes=[pscustomobject]@{};foreach($scope in @('Installer','PackageDiscovery','Drivers','WindowsUpdate','AppxStore','Search','Services','Counters','WMI','Storage')){$scopes|Add-Member NoteProperty $scope (Get-TevaPolicyScope $scope)}
    $tools=@(foreach ($n in @('wevtutil.exe','msiexec.exe','lodctr.exe','winmgmt.exe','fsutil.exe','reagentc.exe')) {if (Test-Path -LiteralPath (Join-Path $env:SystemRoot "System32\$n") -PathType Leaf) {$n}})
    $ubr=0;if($r.PSObject.Properties['UBR']){$ubr=[int]$r.UBR}
    [pscustomobject]@{Schema=1;Machine=(Get-TevaHash ([string]$m));Build=[int]$r.CurrentBuildNumber;UBR=$ubr;Edition=[string]$r.EditionID;InstallationType=[string]$r.InstallationType;Architecture=$env:PROCESSOR_ARCHITECTURE;Language=[Globalization.CultureInfo]::InstalledUICulture.Name;Managed=$managed;JoinState=$join;MdmState=$mdm;PolicyScopes=$scopes;BootEstimateUtc=$boot.ToString('o');BootIdentity=$bootIdentity;Tools=$tools;User=(Get-TevaHash ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value));ObservedUtc=[DateTime]::UtcNow.ToString('o')}
}
Export-ModuleMember -Function *-Teva*
