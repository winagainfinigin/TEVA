#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Repair','DeepRepair','TargetedRepair','Diagnostics','Verify','Resume','Recovery','VerifyRelease')][string]$Mode='Diagnostics',
    [ValidateSet('Services','EventLog','KnownFolders','Installer','Defender','DNS','Counters','WMI','AppxStore','WindowsUpdate','Firewall','Search','Tasks','Storage','Platform','Drivers')][string[]]$Target=@(),
    [switch]$NoDesktopReport,[switch]$NoReportRedaction,[switch]$Offline,[switch]$RefreshPackageDiscovery,[switch]$KeepPrivateMsiLog,[switch]$PruneInactiveWorkerTemps,[switch]$Conservative,[switch]$SkipEventHistory,[switch]$AuthorizeDeepRepairs,[switch]$AllowRetiredMapsMitigation,[switch]$AllowSearchCatalogReset,
    [ValidatePattern('^[A-Za-z0-9_.-]{1,180}$')][string[]]$PreserveIssue=@(),[switch]$SavePreserveIntent,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$UndoMapsAttempt='',
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ResolveConflictAttempt='',
    [ValidatePattern('^[A-Za-z0-9.-]{1,100}$')][string]$AppxPackageName='',
    [string]$MsiSourceDirectory='',
    [ValidatePattern('^[A-Za-z0-9.-]{1,253}$')][string]$DnsTestName='www.microsoft.com',
    [ValidateRange(1,5)][int]$MaxPasses=5,[ValidateRange(1,30)][int]$MaxActions=30,
    [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedManifestHash=''
)
$ErrorActionPreference='Stop'
function Resolve-TevaRunAuthorization([string]$SelectedMode,[bool]$Conservative,[bool]$AuthorizeDeep,[string]$UndoKey){
    $active=$SelectedMode -in @('Repair','DeepRepair','TargetedRepair','Resume')
    if(-not $active -and $SelectedMode -notin @('Diagnostics','Verify','Recovery','VerifyRelease')){throw 'Unsupported execution mode'}
    if($Conservative -and ($SelectedMode -eq 'DeepRepair' -or $AuthorizeDeep)){throw 'Conservative conflicts with DeepRepair or AuthorizeDeepRepairs'}
    if($AuthorizeDeep -and -not $active){throw 'AuthorizeDeepRepairs requires an active repair mode'}
    if($UndoKey -and ($SelectedMode -ne 'Recovery' -or $UndoKey -notmatch '^[a-f0-9]{64}$')){throw 'UndoMapsAttempt requires Recovery mode and a valid attempt key'}
    [pscustomobject]@{Active=$active;Deep=($active -and -not $Conservative -and ($SelectedMode -eq 'DeepRepair' -or $AuthorizeDeep));ReadOnly=(-not $active);Reconcile=($SelectedMode -in @('Verify','Recovery','Resume'));RollbackAuthorized=($SelectedMode -eq 'Recovery' -and [bool]$UndoKey)}
}
function Assert-PlainPath([string]$Path){
    $p=[IO.Path]::GetFullPath($Path)
    if($p -notmatch '^[A-Za-z]:\\' -or $p.Substring(2).Contains(':')){throw 'Nonlocal or alternate-stream path'}
    while($p){$i=Get-Item -LiteralPath $p -Force -ErrorAction Stop;if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse path refused'};$p=[IO.Path]::GetDirectoryName($p)}
}
function Get-TevaAclViolation([string]$Path,[switch]$Private,[switch]$StateObject){
    Assert-PlainPath $Path
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $raw=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
    if($null -eq $raw.DiscretionaryAcl){return "Null DACL: $Path"}
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if($owner -notin $trusted){return "Unexpected owner $owner at $Path"}
    if($Private -and -not $acl.AreAccessRulesProtected){return "State ACL must be inheritance-protected: $Path"}
    foreach($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin $trusted){
            # Inherit-only entries are not effective on the current object, but can be dangerous on children.
            $inheritOnly=($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)
            if(($Private -or $StateObject -or -not $inheritOnly) -and ($Private -or $StateObject -or ([long]$r.FileSystemRights -band 0x500D0156))){
                return "Untrusted state directory ACL: $Path; SID=$($r.IdentityReference.Value); Rights=$($r.FileSystemRights); Inherited=$($r.IsInherited)"
            }
        }
    }
    return $null
}
function Assert-TrustedParent([string]$Path,[switch]$Private,[switch]$StateObject){
    $violation=Get-TevaAclViolation $Path -Private:$Private -StateObject:$StateObject
    if($violation){throw $violation}
}
function New-TevaPrivateRoot([string]$Path){
    if(Test-Path -LiteralPath $Path){throw "State directory already exists: $Path"}
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    # Create with the final DACL in a single operation; never create a permissive directory and tighten it later.
    if($PSVersionTable.PSEdition -eq 'Core'){
        [System.IO.FileSystemAclExtensions]::CreateDirectory($acl,$Path)|Out-Null
    }else{
        [IO.Directory]::CreateDirectory($Path,$acl)|Out-Null
    }
    Assert-TrustedParent $Path -Private
}
function Open-TevaStateFile([string]$Path){
    if(Test-Path -LiteralPath $Path){
        Assert-TrustedParent $Path -StateObject
        return [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    }
    $acl=[Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $rights=[Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Write
    if($PSVersionTable.PSEdition -eq 'Core'){
        return [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($Path),[IO.FileMode]::CreateNew,$rights,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)
    }
    return [IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,$rights,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)
}
function Get-TevaStateViolation([string]$Path){
    if(-not (Test-Path -LiteralPath $Path -PathType Container)){throw "State root is not a directory: $Path"}
    $v=Get-TevaAclViolation $Path -Private
    if($v){return $v}
    foreach($name in @('runs','ledger','releases','engine.lock','mutation.lock','lease.txt')){
        $d=Join-Path $Path $name
        if(Test-Path -LiteralPath $d){
            Assert-PlainPath $d
            $isDir=(Get-Item -LiteralPath $d -Force).PSIsContainer
            if($isDir -ne ($name -in @('runs','ledger','releases'))){throw "Unexpected state object type: $d"}
            $v=Get-TevaAclViolation $d -StateObject
            if($v){return $v}
        }
    }
    $ledger=Join-Path $Path 'ledger'
    if(Test-Path -LiteralPath $ledger){
        foreach($entry in @(Get-ChildItem -LiteralPath $ledger -Force -ErrorAction Stop)){
            Assert-PlainPath $entry.FullName
            if($entry.PSIsContainer){throw "Unexpected ledger directory: $($entry.FullName)"}
            $v=Get-TevaAclViolation $entry.FullName -StateObject
            if($v){return $v}
        }
    }
    return $null
}
function Initialize-TevaState([string]$Path){
    if(-not (Test-Path -LiteralPath $Path)){New-TevaPrivateRoot $Path;return}
    $violation=Get-TevaStateViolation $Path
    if(-not $violation){return}
    Write-Warning $violation
    # Never trust an insecure prior runtime or journal. Only automatically quarantine a state
    # with an existing empty ledger (or a completely empty state). Nonempty/ambiguous history
    # requires reconciliation, not a silent retry reset. Do not modify the old ACL or parent ACL.
    Assert-PlainPath $Path
    if(-not (Get-Item -LiteralPath $Path -Force).PSIsContainer){throw "Not a state directory: $Path"}
    $handles=@()
    try{
        foreach($name in @('engine.lock','mutation.lock')){
            $lockFile=Join-Path $Path $name
            if(Test-Path -LiteralPath $lockFile){
                Assert-PlainPath $lockFile
                if((Get-Item -LiteralPath $lockFile -Force).PSIsContainer){throw "Unexpected lock object: $lockFile"}
                try{$handles+=,[IO.File]::Open($lockFile,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)}catch{throw "Unsafe state recovery deferred: prior worker active or lock inaccessible: $lockFile"}
            }
        }
        $ledger=Join-Path $Path 'ledger'
        if(Test-Path -LiteralPath $ledger){
            Assert-PlainPath $ledger
            if(-not (Get-Item -LiteralPath $ledger -Force).PSIsContainer){throw 'Unsafe state recovery deferred: invalid ledger object'}
            if(@(Get-ChildItem -LiteralPath $ledger -Force -ErrorAction Stop).Count){throw 'Unsafe state recovery deferred: nonempty prior ledger requires reconciliation; no journal discarded'}
        }elseif(@(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop).Count){throw 'Unsafe state recovery deferred: prior ledger missing; history cannot be reconciled'}
    }finally{foreach($h in $handles){$h.Dispose()}}
    # Previous launchers reject this insecure state; new launchers hold a common bootstrap mutex.
    # Closing the checked locks is required for directory rename on Windows. No old file is executed.
    $archive=$Path+'-Archived-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N')
    [IO.Directory]::Move($Path,$archive)
    Write-Host "TEVA: preserved untrusted previous state at $archive"
    New-TevaPrivateRoot $Path
    Write-Host 'TEVA: secure state directory recreated; previous empty ledger was not imported.'
}
function Assert-TevaDataParent([string]$Path){
    # ProgramData permits creation of unrelated children on normal Windows installs.
    # Never inherit those ACLs. Refuse parent/ancestor deletion, ownership or DACL rights.
    Assert-PlainPath $Path
    if(-not (Test-Path -LiteralPath $Path -PathType Container)){throw 'ProgramData is not a directory'}
    $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path))
    if($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -ne 'NTFS'){throw 'TEVA state requires a fixed local NTFS volume'}
    $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $p=$Path
    while($p){
        $acl=Get-Acl -LiteralPath $p -ErrorAction Stop
        $raw=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
        if($null -eq $raw.DiscretionaryAcl -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw "Untrusted ProgramData ancestor: $p"}
        foreach($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($r.AccessControlType -eq 'Allow' -and -not ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and $r.IdentityReference.Value -notin $trusted -and ([long]$r.FileSystemRights -band 0x500D0040)){throw "Unsafe deletion or security rights at ProgramData ancestor: $p"}
        }
        $p=[IO.Path]::GetDirectoryName($p)
    }
}
function Get-TevaLegacyStamp([string]$Legacy){
    if(-not (Test-Path -LiteralPath $Legacy)){return 'absent'}
    $v=Get-TevaStateViolation $Legacy;if($v){throw "Previous state cannot be trusted: $v"}
    $ledger=Join-Path $Legacy 'ledger'
    if(-not (Test-Path -LiteralPath $ledger -PathType Container)){throw 'Previous ledger missing; no new history created'}
    $parts=@($Legacy.ToLowerInvariant())
    foreach($f in @(Get-ChildItem -LiteralPath $ledger -Force -ErrorAction Stop|Sort-Object Name)){
        if($f.PSIsContainer){throw 'Unexpected previous ledger directory'}
        if($f.Extension -ieq '.json'){
            $e=Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8|ConvertFrom-Json -ErrorAction Stop
            if($e.Schema -ne 1 -or $f.BaseName -notmatch '^[a-f0-9]{64}$' -or $e.Key -ne $f.BaseName -or $e.State -notin @('Verified','ObservedHealthy','Mitigated','RolledBack','Failed','Skipped')){throw 'Previous journal has unresolved or invalid state; reconcile using the prior release first'}
        }
        $parts+=($f.Name+'='+ (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash)
    }
    $lease=Join-Path $Legacy 'lease.txt'
    if(Test-Path -LiteralPath $lease){$parts+=('lease='+ (Get-FileHash -LiteralPath $lease -Algorithm SHA256).Hash)}
    $bytes=[Text.Encoding]::UTF8.GetBytes(($parts -join "`n"))
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant())}finally{$sha.Dispose()}
}
function Copy-TevaPrivateHistory([string]$Source,[string]$Destination,[switch]$ReportsOnly){
    Assert-TrustedParent $Source -StateObject
    New-TevaPrivateRoot $Destination
    foreach($item in @(Get-ChildItem -LiteralPath $Source -Force -ErrorAction Stop)){
        if($ReportsOnly -and $item.PSIsContainer -and $item.Name -notmatch '^\d{8}-\d{6}-[a-f0-9]{8}$'){continue}
        if($ReportsOnly -and -not $item.PSIsContainer -and $item.Name -notmatch '^(SUMMARY\.txt|(?:configuration|report|initial-snapshot|pass-[1-5]|events-before|events-after|event-run-comparison|event-component-correlation|event-history-comparison|recommendations|retention|rollback)\.json)$'){continue}
        Assert-TrustedParent $item.FullName -StateObject
        $dest=Join-Path $Destination $item.Name
        if($item.PSIsContainer){Copy-TevaPrivateHistory $item.FullName $dest -ReportsOnly:$ReportsOnly;continue}
        $before=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
        $inputFile=[IO.File]::OpenRead($item.FullName)
        try{$outputFile=Open-TevaStateFile $dest;try{$inputFile.CopyTo($outputFile);$outputFile.Flush($true)}finally{$outputFile.Dispose()}}finally{$inputFile.Dispose()}
        Assert-TrustedParent $dest -StateObject
        if((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ine $before){throw 'Previous history copy hash mismatch'}
        [IO.File]::SetLastWriteTimeUtc($dest,$item.LastWriteTimeUtc)
    }
    [IO.Directory]::SetLastWriteTimeUtc($Destination,(Get-Item -LiteralPath $Source -Force).LastWriteTimeUtc)
}
function Initialize-TevaMigration([string]$Legacy,[string]$Destination){
    # RC5: never write to the old Program Files tree. Shared bootstrap mutex is held.
    # Keep old history untouched; a source stamp detects later use of an older launcher.
    $handles=@()
    try{
        if(Test-Path -LiteralPath $Legacy){
            $v=Get-TevaStateViolation $Legacy;if($v){throw "Previous state cannot be trusted: $v"}
            foreach($name in @('engine.lock','mutation.lock')){
                $f=Join-Path $Legacy $name
                if(Test-Path -LiteralPath $f){try{$handles+=,[IO.File]::Open($f,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)}catch{throw 'Previous lock active or inaccessible; migration or new run refused'}}
            }
        }
        $stamp=Get-TevaLegacyStamp $Legacy
        $markerName='programdata-origin.txt'
        if(Test-Path -LiteralPath $Destination){
            $v=Get-TevaStateViolation $Destination;if($v){throw "Current state cannot be trusted: $v"}
            $marker=Join-Path $Destination $markerName
            Assert-TrustedParent $marker -StateObject
            if([IO.File]::ReadAllText($marker) -cne $stamp){throw 'Previous state changed or disappeared after migration; preserve both histories and reconcile before proceeding'}
            if(-not (Test-Path -LiteralPath (Join-Path $Destination 'ledger') -PathType Container)){throw 'Current ledger missing; no history recreated'}
            return
        }
        # A crash before publication leaves only a uniquely named private staging tree.
        # The prior state remains untouched; no partially copied ledger can become active.
        $stage=$Destination+'-Migration-'+[guid]::NewGuid().ToString('N')
        New-TevaPrivateRoot $stage
        foreach($name in @('ledger','runs')){
            $source=Join-Path $Legacy $name;$target=Join-Path $stage $name
            if($stamp -ne 'absent' -and (Test-Path -LiteralPath $source)){Copy-TevaPrivateHistory $source $target -ReportsOnly:($name -eq 'runs')}else{New-TevaPrivateRoot $target}
        }
        New-TevaPrivateRoot (Join-Path $stage 'releases')
        if((Get-TevaLegacyStamp $Legacy) -cne $stamp){throw 'Previous state changed during migration; destination not published'}
        $h=Open-TevaStateFile (Join-Path $stage $markerName)
        try{$bytes=[Text.Encoding]::UTF8.GetBytes($stamp);$h.Write($bytes,0,$bytes.Length);$h.Flush($true)}finally{$h.Dispose()}
        $v=Get-TevaStateViolation $stage;if($v){throw "Migrated state cannot be trusted: $v"}
        [IO.Directory]::Move($stage,$Destination)
        if($stamp -ne 'absent'){Write-Host 'TEVA: copied and verified previous journal and reports; old Program Files state left untouched. Do not run older releases.'}
    }finally{foreach($h in $handles){$h.Dispose()}}
}
function Read-Manifest([string]$Root){
    Assert-PlainPath $Root
    $path=Join-Path $Root 'SOURCE-SHA256SUMS.txt';Assert-PlainPath $path
    $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    if($ExpectedManifestHash -and $hash -ine $ExpectedManifestHash){throw 'Manifest hash differs from independently supplied expected hash'}
    $map=@{}
    foreach($line in Get-Content -LiteralPath $path -Encoding UTF8){
        if($line -notmatch '^([a-fA-F0-9]{64})  ([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)$'){throw 'Malformed manifest entry'}
        $h=$Matches[1];$rel=$Matches[2]
        if(@($rel.Split('/')|Where-Object {$_ -in @('.','..') -or $_.EndsWith('.')}).Count -or $map.ContainsKey($rel)){throw 'Invalid or duplicate manifest path'}
        $file=Join-Path $Root $rel;Assert-PlainPath $file
        if((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ine $h){throw "Hash mismatch: $rel"}
        $map[$rel]=$h
    }
    foreach($required in @('VERSION.txt','policy/compatibility.json','Invoke-TEVA.ps1','core/Engine.psm1','core/Worker.ps1','core/Common.psm1','core/Planner.psm1','core/Evidence.psm1','core/History.psm1','core/Reporting.psm1','core/Retention.psm1','core/Guidance.psm1','core/Recovery.psm1','core/IncidentEvidence.psm1','core/Investigation.psm1','core/DiagnosticDepth.psm1','policy/modules.json','policy/repair-definitions.json')){if(-not $map.ContainsKey($required)){throw "Required manifest entry absent: $required"}}
    [pscustomobject]@{Hash=$hash;Files=$map}
}
$priorModulePath=$env:PSModulePath
try{
if($env:OS -eq 'Windows_NT'){$env:PSModulePath=(Join-Path $PSHOME 'Modules')+';'+(Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules')}
if($env:OS -ne 'Windows_NT'){throw 'Windows client required'}
if($env:PROCESSOR_ARCHITEW6432){throw 'Use the native OS architecture PowerShell (Sysnative on WOW64); redirected system paths are not safe for repairs'}
$authorization=Resolve-TevaRunAuthorization $Mode ([bool]$Conservative) ([bool]$AuthorizeDeepRepairs) $UndoMapsAttempt
if($ResolveConflictAttempt -and ($Mode -ne 'Recovery' -or $UndoMapsAttempt)){throw 'ResolveConflictAttempt requires Recovery mode, without UndoMapsAttempt'}
if($Mode -eq 'TargetedRepair' -and -not $Target.Count){throw 'TargetedRepair requires -Target'}
Write-Host 'TEVA: checking release integrity...'
$manifest=Read-Manifest $PSScriptRoot
$version=([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'VERSION.txt'))).Trim()
$compat=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'policy/compatibility.json') -Raw -Encoding UTF8|ConvertFrom-Json
if($version -notmatch '^\d+\.\d+\.\d+-rc\d+$' -or $version -cne $compat.Release){throw 'Release metadata version mismatch'}
if($SavePreserveIntent -and $Mode -ne 'Diagnostics'){throw 'Saving preservation intent requires Diagnostics mode'}
if(@($PreserveIssue).Count -gt 128){throw 'Preservation list exceeds 128 entries'}
if($Mode -eq 'VerifyRelease'){Write-Host "Release $version; manifest verified: $($manifest.Hash); files $($manifest.Files.Count). Hash consistency is not publisher authentication. PARTIAL RC10; native testing and implementation scope incomplete.";return}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run PowerShell as Administrator'}
Write-Host "TEVA: Mode=$Mode; component repair authorized=$($authorization.Active); deep methods authorized=$($authorization.Deep); explicit rollback authorized=$($authorization.RollbackAuthorized)"
if($authorization.Active -or $authorization.RollbackAuthorized){Write-Warning 'Experimental utility: authorized operations may modify Windows. Maintain a recoverable backup and review the repair scope.'}
else{Write-Host 'TEVA: no component repair authorized. Private state, reports and ordinary probe side effects remain.'}
if($MsiSourceDirectory){$MsiSourceDirectory=[IO.Path]::GetFullPath($MsiSourceDirectory);Assert-PlainPath $MsiSourceDirectory}
# Private machine-wide state under ProgramData; never stage or write framework state in Program Files.
$programFiles=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$programData=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
if(-not $programData -or -not $programFiles){throw 'Windows known folder unavailable'}
if($programData.TrimEnd('\') -ieq $programFiles.TrimEnd('\') -or $programData.StartsWith($programFiles.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'ProgramData must not be inside Program Files'}
Assert-TevaDataParent $programData
$root=Join-Path $programData 'TEVA-State'
$bootstrap=$null;$bootstrapHeld=$false;$lock=$null
try{
    # Serialize creation/recovery before any state file is opened, independent of Event Viewer.
    $bootstrap=[Threading.Mutex]::new($false,'Global\EventViewerFixerFramework-StateBootstrap')
    try{$bootstrapHeld=$bootstrap.WaitOne(0)}catch [Threading.AbandonedMutexException]{$bootstrapHeld=$true}
    if(-not $bootstrapHeld){throw 'Another framework bootstrap or run is active'}
    $legacy=Join-Path $programFiles 'TEVA-State'
    $evf=Join-Path $programFiles 'EventViewerFixerFramework-State'
    # Do not silently bypass a legacy journal or create a second active history.
    if(Test-Path -LiteralPath $evf){
        Assert-TrustedParent $programFiles
        Assert-PlainPath $evf
        if(Test-Path -LiteralPath $evf -PathType Container){
            if(Test-Path -LiteralPath $legacy){throw 'Both legacy EVF and TEVA state exist; reconcile before proceeding'}
            $legacy=$evf
        }else{
            Assert-TrustedParent $evf -StateObject
            if([IO.File]::ReadAllText($evf) -cne 'TEVA migration guard v1; state is in TEVA-State. Do not remove.' -or -not (Test-Path -LiteralPath $legacy -PathType Container)){throw 'Old migration guard is invalid or its state is missing; preserve history'}
        }
    }
    if(Test-Path -LiteralPath $legacy){Assert-TrustedParent $programFiles}
    Initialize-TevaMigration $legacy $root
    Assert-TrustedParent $root -Private
    $lockPath=Join-Path $root 'engine.lock'
    if(Test-Path -LiteralPath $lockPath){Assert-TrustedParent $lockPath -StateObject}
    try{$lock=Open-TevaStateFile $lockPath}catch{throw 'Another framework run is active or the lock is inaccessible'}
    # Recheck every existing child for junctions. State contents are private to administrators/SYSTEM.
    foreach($name in @('runs','ledger','releases')){$d=Join-Path $root $name;if(Test-Path -LiteralPath $d){Assert-TrustedParent $d -StateObject}else{New-TevaPrivateRoot $d}}
    $mutationPath=Join-Path $root 'mutation.lock'
    if(Test-Path -LiteralPath $mutationPath){Assert-TrustedParent $mutationPath -StateObject}
    try{$mutationLock=Open-TevaStateFile $mutationPath}catch{throw 'A prior mutation worker is still active; no new run or reconciliation'}
    $lease=[guid]::NewGuid().ToString('N')
    try{$leasePath=Join-Path $root 'lease.txt';$leaseFile=Open-TevaStateFile $leasePath;try{$bytes=[Text.Encoding]::UTF8.GetBytes($lease);$leaseFile.SetLength(0);$leaseFile.Write($bytes,0,$bytes.Length);$leaseFile.Flush($true)}finally{$leaseFile.Dispose()}}finally{$mutationLock.Dispose()}
    Write-Host 'TEVA: preparing private state and verified runtime...'
    $stage=Join-Path $root ('releases\'+[guid]::NewGuid().ToString('N'));New-TevaPrivateRoot $stage
    foreach($rel in $manifest.Files.Keys){
        if($rel -notmatch '^(core|modules|policy)/'){continue}
        $src=Join-Path $PSScriptRoot $rel;Assert-PlainPath $src
        $dest=Join-Path $stage $rel
        $parent=$stage;$segments=$rel.Split('/')
        for($i=0;$i -lt $segments.Count-1;$i++){
            $parent=Join-Path $parent $segments[$i]
            if(-not (Test-Path -LiteralPath $parent)){New-TevaPrivateRoot $parent}else{Assert-TrustedParent $parent -StateObject}
        }
        $sourceStream=[IO.File]::OpenRead($src)
        try{$output=Open-TevaStateFile $dest;try{$sourceStream.CopyTo($output);$output.Flush($true)}finally{$output.Dispose()}}finally{$sourceStream.Dispose()}
        Assert-TrustedParent $dest -StateObject
        if((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ine $manifest.Files[$rel]){throw 'Staged file hash mismatch'}
    }
    # No unmanifested module is staged. Runtime does not execute from the download folder.
    Import-Module (Join-Path $stage 'core/Engine.psm1') -Force -ErrorAction Stop
    $opts=[pscustomobject]@{Mode=$Mode;Target=@($Target);PreserveIssue=@($PreserveIssue);SavePreserveIntent=[bool]$SavePreserveIntent;NoDesktopReport=[bool]$NoDesktopReport;NoReportRedaction=[bool]$NoReportRedaction;ResolveConflictAttempt=$ResolveConflictAttempt;Offline=[bool]$Offline;RefreshPackageDiscovery=[bool]$RefreshPackageDiscovery;KeepPrivateMsiLog=[bool]$KeepPrivateMsiLog;PruneInactiveWorkerTemps=[bool]$PruneInactiveWorkerTemps;SkipEventHistory=[bool]$SkipEventHistory;Deep=$authorization.Deep;ReadOnly=$authorization.ReadOnly;Reconcile=($authorization.Reconcile -and -not $ResolveConflictAttempt);AllowRetiredMapsMitigation=[bool]$AllowRetiredMapsMitigation;AllowSearchCatalogReset=[bool]$AllowSearchCatalogReset;UndoMapsAttempt=$UndoMapsAttempt;AppxPackageName=$AppxPackageName;MsiSourceDirectory=$MsiSourceDirectory;DnsTestName=$DnsTestName;MaxPasses=$MaxPasses;MaxActions=$MaxActions}
    $identity=[pscustomobject]@{Version=$version;SourceRoot=[IO.Path]::GetFullPath($PSScriptRoot);StageRoot=$stage;StageId=[IO.Path]::GetFileName($stage);ManifestHash=$manifest.Hash;ManifestFileCount=$manifest.Files.Count;SourceVerification='VerifiedAtLaunch';StageVerification='CopiedFilesHashVerified';Qualification='PartialRC10_NativeTestsPending'}
    Invoke-TevaFramework $opts $root $manifest.Hash $lease $identity | Out-Null
}finally{
    if($lock){$lock.Dispose()}
    if($bootstrapHeld){$bootstrap.ReleaseMutex()}
    if($bootstrap){$bootstrap.Dispose()}
}

}finally{$env:PSModulePath=$priorModulePath}
