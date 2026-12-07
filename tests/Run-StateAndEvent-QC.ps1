#requires -Version 5.1
[CmdletBinding()]
param([switch]$NativeAcl)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root/core/Evidence.psm1" -Force
Import-Module "$root/core/Engine.psm1" -Force
$script:passed=0
function Assert-QC($ok,[string]$name){if(-not $ok){throw "QC failed: $name"};$script:passed++;Write-Host "PASS $name"}
function Assert-QCThrows([scriptblock]$code,[string]$pattern,[string]$name){$msg='';try{& $code|Out-Null}catch{$msg=$_.Exception.Message};Assert-QC ($msg -match $pattern) "$name (expected refusal)"}
$enabled={param($n) [pscustomobject]@{IsEnabled=$true;LogType='Operational'}}
$disabled={param($n) [pscustomobject]@{IsEnabled=$false;LogType='Operational'}}
$discover={ 'Vendor/New-Operational';'Security';'Vendor/Debug' }
$readNone={param($n,$since,$limit) return}
$callTracker=[pscustomobject]@{Calls=0}
$never={$callTracker.Calls++;throw 'Unexpected provider call'}.GetNewClosure()
$r=Get-TevaEventEvidence $true -Discover $never -Metadata $never -Read $never
Assert-QC ($r.Status -eq 'Skipped' -and $r.Counts.Count -eq 0 -and $callTracker.Calls -eq 0) 'skip does not query event service'
$r=Get-TevaEventEvidence $false -Discover $discover -Metadata $enabled -Read $readNone
Assert-QC ($r.Status -eq 'Empty' -and $r.Counts.Count -eq 0) 'empty history valid'
Assert-QC ('Security' -notin @($r.Channels|ForEach-Object Channel)) 'security audit channel not queried'
$r=Get-TevaEventEvidence $false -Discover $discover -Metadata $disabled -Read $never
Assert-QC ($r.Status -eq 'Unavailable' -and @($r.Channels|Where-Object State -ne Disabled).Count -eq 0 -and $callTracker.Calls -eq 0) 'disabled channels distinguished, not enabled'
$r=Get-TevaEventEvidence $false -Discover {throw 'service unavailable'} -Metadata {throw 'access denied'} -Read $never
Assert-QC ($r.Status -eq 'Unavailable' -and $r.Discovery -eq 'Unavailable') 'stopped or inaccessible log service'
$r=Get-TevaEventEvidence $false -Discover $discover -Metadata $enabled -Read {throw 'corrupt event file'}
Assert-QC ($r.Status -eq 'Unavailable' -and @($r.Channels|Where-Object State -eq Unavailable).Count -gt 0) 'corrupt or unreadable logs'
$r=Get-TevaEventEvidence $false -Discover $discover -Metadata $enabled -Read {param($n,$s,$l) if($n -eq 'System'){throw 'read denied'}}
Assert-QC ($r.Status -eq 'Partial' -and @($r.Channels|Where-Object State -eq Empty).Count -gt 0) 'single denied channel does not discard others'
$sample={param($n,$s,$l)
    if($n -eq 'Vendor/New-Operational'){
        [pscustomobject]@{ProviderName='Unknown.Vendor';Id=10016;Version=1;Level=2;RecordId=3;TimeCreated=[datetime]::Now}
        [pscustomobject]@{ProviderName='Unknown.Vendor';Id=10016;Version=2;Level=3;RecordId=2;TimeCreated=[datetime]::Now}
        [pscustomobject]@{ProviderName='Microsoft-Windows-DistributedCOM';Id=10016;Version=0;Level=3;RecordId=1;TimeCreated=[datetime]::Now}
    }
}
$r=Get-TevaEventEvidence $false -Discover $discover -Metadata $enabled -Read $sample
Assert-QC ($r.Counts.Count -eq 3 -and @($r.Counts|Where-Object Category -eq 'Unmapped').Count -eq 2) 'dynamic channel, unknown provider, version and severity grouped distinctly'
Assert-QC (@($r.Counts|Where-Object Classification -eq 'ExactSignatureCandidate').Count -eq 1) 'same event ID under another provider never borrows rule'
$r=Get-TevaEventEvidence $false -Discover $discover -Metadata $enabled -Read $readNone -ChannelLimit 1
Assert-QC ($r.Status -eq 'Partial' -and $r.Unexamined -gt 0) 'channel budget reported, not full coverage'
$r=Get-TevaEventEvidence $false -Discover $discover -Metadata $enabled -Read {param($n,$s,$l) [pscustomobject]@{ProviderName='Vendor';Id=1;Version=0;Level=1;RecordId=1;TimeCreated=[datetime]::Now}} -TotalLimit 1 -PerChannel 1
Assert-QC ($r.Status -eq 'Partial' -and $r.Sampled -eq 1 -and $r.Channels[0].State -eq 'Capped') 'record budget honored'
$r=Resolve-TevaEventResult ([pscustomobject]@{Ok=$false;Reason='ProbeTimeout';Value=$null})
Assert-QC ($r.Status -eq 'Unavailable' -and $r.Reason -eq 'ProbeTimeout' -and -not $r.SearchCorrupt -and $r.FolderHints.Count -eq 0) 'event worker timeout normalized into safe optional input'
$r=Resolve-TevaEventResult ([pscustomobject]@{Ok=$false;Reason='WorkerFailure';Value=$null})
Assert-QC ($r.Status -eq 'Unavailable' -and $r.Counts.Count -eq 0) 'worker failure isolated'
$eventCtx=[pscustomobject]@{Options=[pscustomobject]@{SkipEventHistory=$true}}
$skipTracker=[pscustomobject]@{Calls=0}
$skipTransport={$skipTracker.Calls++;throw 'must not start worker'}.GetNewClosure()
$r=Get-TevaOptionalEvents $eventCtx $skipTransport
Assert-QC ($r.Status -eq 'Skipped' -and $skipTracker.Calls -eq 0) 'engine skip bypasses event worker entirely'
$eventCtx.Options.SkipEventHistory=$false
$r=Get-TevaOptionalEvents $eventCtx {throw 'injected event transport error'}
Assert-QC ($r.Status -eq 'Unavailable') 'engine catches event transport exception'
$r=Get-TevaEventHints ([pscustomobject]@{Status='Sampled';FolderHints=@('Desktop','arbitrary-untrusted');SearchCorrupt=$false;Counts=@('large event inventory')})
Assert-QC ($r.FolderHints.Count -eq 1 -and $r.FolderHints[0] -eq 'Desktop' -and -not $r.PSObject.Properties['Counts']) 'only bounded allowlisted hints passed to repair workers'
# Test actual convergence path with simulated unrelated repair under each history state.
Import-Module "$root/core/Common.psm1" -Force
$testParent=Join-Path ([IO.Path]::GetTempPath()) ('teva-event-qc-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($testParent)|Out-Null
try{
    foreach($history in @('Skipped','Empty','Unavailable','Partial','Sampled')){
        $run=Join-Path $testParent $history;$ledger=Join-Path $run 'ledger';[IO.Directory]::CreateDirectory($ledger)|Out-Null
        $hostState=[pscustomobject]@{Machine='fixture';Build=19045;UBR=1;BootEstimateUtc='2026-12-01T00:00:00Z';BootIdentity='2026-12-01T00:00:00Z'}
        $ctx=[pscustomobject]@{RunId=$history;RunDirectory=$run;Host=$hostState;ReleaseHash='fixture';Options=[pscustomobject]@{Mode='Repair';Target=@();ReadOnly=$false;Reconcile=$false;Offline=$true;Deep=$false;MaxPasses=2;MaxActions=2};Events=[pscustomobject]@{Status=$history;Counts=@();FolderHints=@();SearchCorrupt=$false};VerifyUpdates=@()}
        $state=[pscustomobject]@{Repaired=$false;Calls=0}
        $transport={param($c,$op,$m,$t,$o,$method)
            if($op -eq 'Repair'){$state.Repaired=$true;$state.Calls++;return [pscustomobject]@{Ok=$true;Reason='fixture';Value=(New-TevaActionResult 'Executed' 'fixture action')}}
            $obs=if($state.Repaired){New-TevaObservation 'fixture.repair' 'Healthy' 'independent verification' 'healthy' @() 'Functional'}else{New-TevaObservation 'fixture.repair' 'Fault' 'fixture fault' 'bad' @('fixture.repair') 'Functional'}
            return [pscustomobject]@{Ok=$true;Reason='fixture';Value=@($obs)}
        }.GetNewClosure()
        $mods=@([pscustomobject]@{Name='Fixture';Depends=@();Timeout=1})
        $defs=@([pscustomobject]@{Id='fixture.repair';Module='Fixture';Version=1;Risk='runtime';Deep=$false;Online=$false;Requires=@()})
        $result=Invoke-TevaConvergence $ctx $mods $defs $ledger $transport
        Assert-QC ($state.Calls -eq 1 -and $result.Attempts[0].State -eq 'Verified') "independent simulated repair with history $history"
        # Reproduce the 1.4.0 interruption: the mutation completed, but the durable
        # result was not committed. Restart with Pending and a fresh healthy probe.
        $record=@(Get-ChildItem -LiteralPath $ledger -Filter '*.json' -File)[0]
        $entry=Read-TevaJson $record.FullName
        $entry.State='Pending';$entry.Reason='Durable intent before mutation'
        Write-TevaJson $record.FullName $entry
        $again=Invoke-TevaConvergence $ctx $mods $defs $ledger $transport
        $saved=Read-TevaJson $record.FullName
        Assert-QC ($state.Calls -eq 1 -and $again.Attempts.Count -eq 0 -and $saved.State -eq 'ObservedHealthy' -and $again.Pending.Count -eq 0) "pending record reconciled without replay with history $history"

    }
}finally{Remove-Item -LiteralPath $testParent -Recurse -Force -ErrorAction SilentlyContinue}
if($NativeAcl){
    if($env:OS -ne 'Windows_NT'){throw 'Native ACL test requires Windows'}
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent());if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Native ACL fixture requires elevation'}
    # Extract actual launcher function definitions without executing its entry point.
    $tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Invoke-TEVA.ps1'),[ref]$tokens,[ref]$errors)
    Assert-QC ($errors.Count -eq 0) 'launcher native parse'
    $names=@('Assert-PlainPath','Get-TevaAclViolation','Assert-TrustedParent','New-TevaPrivateRoot','Open-TevaStateFile','Get-TevaStateViolation','Initialize-TevaState','Assert-TevaDataParent')
    $functions=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $names},$false))
    Assert-QC ($functions.Count -eq $names.Count) 'actual bootstrap functions found'
    . ([scriptblock]::Create(($functions|ForEach-Object {$_.Extent.Text}) -join "`n"))
    $pf=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    Assert-TevaDataParent $pf
    $fixture=Join-Path $pf ('TEVA-QC-'+[guid]::NewGuid().ToString('N'))
    New-TevaPrivateRoot $fixture
    function Add-ExtraFixtureAce([string]$p){
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
        if($sid.Value -in @('S-1-5-18','S-1-5-32-544')){$sid=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')}
        $acl=Get-Acl -LiteralPath $p
        $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule);Set-Acl -LiteralPath $p -AclObject $acl
    }
    try{
        $p=Join-Path $fixture 'state';Initialize-TevaState $p
        Assert-QC (-not (Get-TevaStateViolation $p)) 'fresh root has restricted ACL'
        foreach($name in @('runs','ledger','releases')){[IO.Directory]::CreateDirectory((Join-Path $p $name))|Out-Null}
        $lockPath=Join-Path $p 'engine.lock';$lock=Open-TevaStateFile $lockPath;$lock.Dispose()
        [IO.File]::WriteAllText((Join-Path $p 'runs\history.txt'),'historical fixture')
        Add-ExtraFixtureAce $p
        Assert-QC ((Get-TevaStateViolation $p) -match 'Untrusted state directory ACL') 'reproduces observed explicit account FullControl failure'
        $lock=[IO.File]::Open($lockPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try{Assert-QCThrows {Initialize-TevaState $p} 'prior worker active or lock inaccessible' 'active lock preserves prior state'}finally{$lock.Dispose()}
        [IO.File]::WriteAllText((Join-Path $p 'ledger\pending.json'),'fixture pending')
        Assert-QCThrows {Initialize-TevaState $p} 'nonempty prior ledger' 'untrusted nonempty ledger is not discarded'
        Remove-Item -LiteralPath (Join-Path $p 'ledger\pending.json') -Force
        Initialize-TevaState $p
        Assert-QC (-not (Get-TevaStateViolation $p)) 'insecure empty-ledger root automatically replaced with secure root'
        $archives=@(Get-ChildItem -LiteralPath $fixture -Directory -Filter 'state-Archived-*')
        Assert-QC ($archives.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $archives[0].FullName 'runs\history.txt'))) 'old reports archived intact'
        Initialize-TevaState $p
        Assert-QC (@(Get-ChildItem -LiteralPath $fixture -Directory -Filter 'state-Archived-*').Count -eq 1) 'second bootstrap does not rearchive secure root'
        $f=Open-TevaStateFile (Join-Path $p 'lease.txt');$f.Dispose();Assert-QC (-not (Get-TevaStateViolation $p)) 'explicit owner on new state file'
        # A junction in a trusted state root must be refused, not traversed or sanitized.
        $target=Join-Path $fixture 'junction-target';New-TevaPrivateRoot $target
        $junction=Join-Path $p 'runs';New-Item -ItemType Junction -Path $junction -Target $target|Out-Null
        try{Assert-QCThrows {Initialize-TevaState $p} 'Reparse path refused' 'junction in state refused'}finally{[IO.Directory]::Delete($junction)}
        Assert-QC (Test-Path -LiteralPath $target) 'junction target untouched'
    }finally{Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue}
}
Write-Host "PASS $script:passed QC assertions; NativeAcl=$NativeAcl"
