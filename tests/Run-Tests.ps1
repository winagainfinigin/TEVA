#requires -Version 5.1
[CmdletBinding()]param([switch]$NativeSmoke)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root/core/Common.psm1" -Force
Import-Module "$root/core/Planner.psm1" -Force
Import-Module "$root/core/Engine.psm1" -Force
$script:passed=0
function Assert($Condition,[string]$Message){if(-not $Condition){throw "Assertion failed: $Message"};$script:passed++}
function Assert-Throws([scriptblock]$Code,[string]$Message){$threw=$false;try{& $Code|Out-Null}catch{$threw=$true};Assert $threw $Message}
foreach($f in @(Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object Extension -in @('.ps1','.psm1','.psd1'))){
    $tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$tokens,[ref]$errors)
    if($errors.Count){
        foreach($e in $errors){Write-Host ('{0}:{1}:{2} [{3}] {4}' -f $f.FullName,$e.Extent.StartLineNumber,$e.Extent.StartColumnNumber,$e.ErrorId,$e.Message)}
        throw "Parse error $($f.FullName)"
    }
    Assert ($null -ne $ast) "parse $($f.Name)"
}
$modules=@(Read-TevaJson "$root/policy/modules.json");$ordered=@(Get-TevaModuleOrder $modules)
Assert ($ordered.Count -eq $modules.Count) 'all module nodes sorted'
$names=@($ordered|ForEach-Object Name)
foreach($m in $ordered){foreach($d in @($m.Depends)){Assert ([array]::IndexOf($names,$d) -lt [array]::IndexOf($names,$m.Name)) 'dependency ordered before consumer'}}
Assert-Throws {Get-TevaModuleOrder @([pscustomobject]@{Name='A';Depends=@('B')},[pscustomobject]@{Name='B';Depends=@('A')})} 'cycle rejected'
Assert-Throws {Get-TevaModuleOrder @([pscustomobject]@{Name='A';Depends=@('Missing')})} 'unknown dependency rejected'
$hostState=[pscustomobject]@{Machine='test-machine';Build=26100;UBR=100;BootEstimateUtc='2026-12-01T00:00:00Z';BootIdentity='2026-12-01T00:00:00Z'}
$opt=[pscustomobject]@{Mode='Repair';Target=@();Deep=$false;Offline=$false;ReadOnly=$false;Reconcile=$false;MaxPasses=3;MaxActions=5}
$defs=@([pscustomobject]@{Id='one';Module='Fixture';Version=1;Risk='runtime';Deep=$false;Online=$false;Requires=@()},[pscustomobject]@{Id='two';Module='Fixture';Version=1;Risk='runtime';Deep=$false;Online=$false;Requires=@()})
$row=New-TevaObservation 'fixture.one' 'Fault' 'fixture' 'broken' @('one','two') 'Functional';$row|Add-Member NoteProperty Module Fixture
$ledger=@{};$used=@{}
Assert (@(Get-TevaPlan $hostState @($row) $defs $opt $ledger $used|Where-Object Disposition -eq Ready).Count -eq 2) 'both distinct methods initially ready'
$opt.ReadOnly=$true;Assert (@(Get-TevaPlan $hostState @($row) $defs $opt $ledger $used|Where-Object Disposition -eq Ready).Count -eq 0) 'diagnostics cannot mutate';$opt.ReadOnly=$false
$defs[0].Online=$true;$opt.Offline=$true;Assert ((@(Get-TevaPlan $hostState @($row) $defs $opt $ledger $used|Where-Object Method -eq one)[0]).Disposition -eq 'Offline') 'offline blocks online';$defs[0].Online=$false;$opt.Offline=$false
$defs[0].Deep=$true;Assert ((@(Get-TevaPlan $hostState @($row) $defs $opt $ledger $used|Where-Object Method -eq one)[0]).Disposition -eq 'DeepAuthorizationRequired') 'deep authorization';$defs[0].Deep=$false
$defs[0].Requires=@('dependency.healthy');Assert ((@(Get-TevaPlan $hostState @($row) $defs $opt $ledger $used|Where-Object Method -eq one)[0]).Disposition -eq 'DependencyUnverified') 'unknown dependency blocks only method';$defs[0].Requires=@()
$key=Get-TevaAttemptKey $hostState $row $defs[0];$ledger[$key]=[pscustomobject]@{State='Failed';Issue=$row.Id}
Assert ((@(Get-TevaPlan $hostState @($row) $defs $opt $ledger $used|Where-Object Method -eq one)[0]).Disposition -eq 'PreviouslyAttempted') 'failed unchanged attempt not repeated'
$new=New-TevaObservation 'fixture.one' 'Fault' 'fixture' 'changed' @('one','two') 'Functional';$new|Add-Member NoteProperty Module Fixture
Assert ((@(Get-TevaPlan $hostState @($new) $defs $opt $ledger $used|Where-Object Method -eq one)[0]).Disposition -eq 'Ready') 'changed fingerprint admits new attempt'
$ledger[$key].State='Skipped';Assert ((@(Get-TevaPlan $hostState @($row) $defs $opt $ledger $used|Where-Object Method -eq one)[0]).Disposition -eq 'Ready') 'skipped preconditions may qualify later'
$unknown=New-TevaObservation 'fixture.unknown' 'Unknown' 'evidence missing';$unknown|Add-Member NoteProperty Module Fixture
Assert ((@(Get-TevaPlan $hostState @($unknown) $defs $opt @{} @{})[0]).Disposition -eq 'Unresolved_NoEligibleMethod') 'unknown remains explicit, not successful completion'
$ledger[$key].State='Pending';Assert ((@(Get-TevaPlan $hostState @($row) $defs $opt $ledger $used)[0]).Disposition -eq 'ReconcileRequired') 'pending prevents alternative replay'
Assert ((Resolve-TevaAttempt $ledger[$key] $row $false) -eq 'Interrupted') 'pending observed fault not blindly rerun'
$healthy=New-TevaObservation 'fixture.one' 'Healthy' 'independent healthy' 'ok' @() 'Functional'
Assert ((Resolve-TevaAttempt $ledger[$key] $healthy $false) -eq 'ObservedHealthy') 'interruption recovery does not falsely attribute cause'
$ledger[$key].State='RebootPending';Assert ((Resolve-TevaAttempt $ledger[$key] $healthy $false) -eq 'RebootPending') 'same boot pending remains'
Assert ((Resolve-TevaAttempt $ledger[$key] $healthy $true) -eq 'ObservedHealthy') 'new boot observation reconciles pending'
Assert ((ConvertTo-TevaArg 'a b') -eq '"a b"') 'native arg quoting spaces'
Assert ((ConvertTo-TevaArg 'C:\a b\') -eq '"C:\a b\\"') 'native trailing slash quoting'
# Regression: local WU policy does not make a workgroup PC enterprise managed or block unrelated MSI recovery.
Assert ((Resolve-TevaManagement 'NoMarkersDetected' 'NoMarkersDetected') -eq 'NoMarkersDetected') 'workgroup and MDM absence'
Assert ((Resolve-TevaManagement 'Managed' 'NoMarkersDetected') -eq 'Managed') 'domain/device join preserved'
Assert ((Resolve-TevaManagement 'NoMarkersDetected' 'Managed') -eq 'Managed') 'MDM enrollment preserved'
Assert ((Resolve-TevaManagement 'NoMarkersDetected' 'Unknown') -eq 'Unknown') 'unavailable MDM evidence not treated as clear'
$policyHost=[pscustomobject]@{Managed='NoMarkersDetected';PolicyScopes=[pscustomobject]@{Installer='Clear';WindowsUpdate='Review';Drivers='Review';Services='Clear'}}
Assert (Test-TevaOperationPolicy $policyHost 'Installer') 'unrelated local update policy does not block MSI'
Assert (-not (Test-TevaOperationPolicy $policyHost 'WindowsUpdate')) 'relevant local update policy retained'
$policyHost.PolicyScopes.Installer='Restricted';Assert (-not (Test-TevaOperationPolicy $policyHost 'Installer')) 'explicit MSI policy still blocks'
$policyHost.PolicyScopes.Installer='Clear';$policyHost.Managed='Managed';Assert (-not (Test-TevaOperationPolicy $policyHost 'Installer')) 'managed product authorization remains required'
$policyHost.Managed='Unknown';Assert (Test-TevaOperationPolicy $policyHost 'Installer') 'unknown enrollment alone does not block clear MSI scope'
Assert (-not (Test-TevaOperationPolicy $policyHost 'WindowsUpdate')) 'unknown enrollment cannot override actual review scope'
Assert ((Resolve-TevaJoinFallback 'Unknown' "AzureAdJoined : NO`nDomainJoined : NO`nEnterpriseJoined : NO") -eq 'NoMarkersDetected') 'complete device-state labels'
Assert ((Resolve-TevaJoinFallback 'Unknown' 'DomainJoined : YES') -eq 'Managed') 'positive join evidence retained'
Assert ((Resolve-TevaJoinFallback 'Unknown' 'DomainJoined : NO') -eq 'Unknown') 'incomplete join data stays unknown'
Assert ((Resolve-TevaAttempt ([pscustomobject]@{Method='wu.datastore-rebuild';State='Pending'}) $healthy $false) -eq 'RollbackConflict') 'healthy probe cannot resolve interrupted datastore transaction'
Assert (Test-TevaPerUserType 0xE0) 'per-user instance flags detected'
Assert (Test-TevaPerUserType 0x60) 'per-user template flags detected'
Assert (-not (Test-TevaPerUserType 0x20)) 'ordinary shared service not misclassified'
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('teva-test-'+[guid]::NewGuid().ToString('N'));[IO.Directory]::CreateDirectory($tmp)|Out-Null
try{
    $file=Join-Path $tmp 'atomic.json';Write-TevaJson $file @{value=1};Write-TevaJson $file @{value=2};Assert ((Read-TevaJson $file).value -eq 2) 'atomic replacement'
    $ledgerDir=Join-Path $tmp 'ledger';[IO.Directory]::CreateDirectory($ledgerDir)|Out-Null
    Test-TevaJournalPersistence $ledgerDir
    Assert (@(Get-ChildItem -LiteralPath $ledgerDir -Force).Count -eq 0) 'journal self-test leaves no attempt or temporary file'
    if($env:OS -eq 'Windows_NT'){
        # A blocked commit must preserve the prior record and surface the destination.
        $handle=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
        try{Assert-Throws {Write-TevaJson $file @{value=3}} 'locked journal replacement refused'}finally{$handle.Dispose()}
        Assert ((Read-TevaJson $file).value -eq 2) 'failed replacement preserves original record'
        Assert (@(Get-ChildItem -LiteralPath $tmp -Filter '*.tmp' -Force).Count -eq 0) 'failed replacement cleans its temporary file'
    }
    $run=Join-Path $tmp 'run';[IO.Directory]::CreateDirectory($run)|Out-Null
    $ctx=[pscustomobject]@{RunId='test';RunDirectory=$run;Host=$hostState;Events=[pscustomobject]@{Status='Unavailable';FolderHints=@()};Options=$opt;VerifyUpdates=@();ReleaseHash='test-release'}
    $fixture=[pscustomobject]@{Healthy=$false;Calls=[Collections.Generic.List[string]]::new();PendingSeen=$false;FailMode='normal'}
    $transport={param($c,$op,$m,$t,$o,$method)
        if($m -eq 'BrokenProbe'){return [pscustomobject]@{Ok=$false;Reason='ProbeTimeout';Value=$null}}
        if($op -eq 'Probe'){
            if($fixture.Healthy){$v=New-TevaObservation 'fixture.one' 'Healthy' 'independent verified state' 'healthy' @() 'Functional'}else{$v=New-TevaObservation 'fixture.one' 'Fault' 'fixture' 'broken' @('one','two') 'Functional'}
            return [pscustomobject]@{Ok=$true;Reason='ok';Value=@($v)}
        }
        $fixture.Calls.Add($method)
        $pending=@(Get-ChildItem -LiteralPath $ledgerDir -Filter '*.json'|ForEach-Object {Read-TevaJson $_.FullName}|Where-Object State -eq Pending)
        if($pending.Count){$fixture.PendingSeen=$true}
        if($fixture.FailMode -eq 'transport'){return [pscustomobject]@{Ok=$false;Reason='WorkerNoResponse';Value=$null}}
        if($method -eq 'two' -and $fixture.FailMode -eq 'normal'){$fixture.Healthy=$true}
        # Method one returns apparent success without recovery. Only a separate probe can verify.
        return [pscustomobject]@{Ok=$true;Reason='ok';Value=(New-TevaActionResult 'Executed' 'fixture exit zero')}
    }.GetNewClosure()
    $mods=@([pscustomobject]@{Name='BrokenProbe';Depends=@();Timeout=1},[pscustomobject]@{Name='Fixture';Depends=@();Timeout=1})
    $report=Invoke-TevaConvergence $ctx $mods $defs $ledgerDir $transport
    Assert $fixture.PendingSeen 'durable pending recorded before action'
    Assert (($fixture.Calls -join ',') -eq 'one,two') 'distinct escalation despite unavailable event history and unrelated probe timeout'
    Assert ($report.Attempts[0].State -eq 'Failed') 'exit zero without healthy postcondition is failed'
    Assert ($report.Attempts[1].State -eq 'Verified') 'independent functional verifier passes second method'
    Assert (@($report.Final|Where-Object {$_.Id -eq 'module.BrokenProbe' -and $_.State -eq 'Unknown'}).Count -eq 1) 'unrelated timeout isolated'
    $report2=Invoke-TevaConvergence $ctx $mods $defs $ledgerDir $transport
    Assert ($report2.Attempts.Count -eq 0 -and $fixture.Calls.Count -eq 2) 'second run healthy idempotence'
    $fixture.Healthy=$false;$report3=Invoke-TevaConvergence $ctx $mods $defs $ledgerDir $transport
    Assert ($report3.Attempts.Count -eq 0) 'unchanged failed methods not replayed'
    # Separate fixture: transport interruption must prevent alternative mutation under uncertain state.
    Get-ChildItem -LiteralPath $ledgerDir -File|Remove-Item -Force
    $fixture.Calls.Clear();$fixture.FailMode='transport'
    $report4=Invoke-TevaConvergence $ctx $mods $defs $ledgerDir $transport
    Assert ($fixture.Calls.Count -eq 1 -and $report4.Attempts[0].State -eq 'VerificationUnknown') 'interrupted result blocks unverified replay'
    Assert (@($report4.Pending|Where-Object Issue -eq 'fixture.one').Count -eq 1) 'pending recovery surfaced'
    # Actual engine dispatch: unknown -> separate investigative worker -> qualified repair -> independent probe.
    Get-ChildItem -LiteralPath $ledgerDir -File|Remove-Item -Force
    $investFixture=[pscustomobject]@{State='Unknown';Investigations=0;Repairs=0}
    $investTransport={param($c,$op,$m,$t,$o,$method)
        if($op -eq 'Investigate'){$investFixture.Investigations++;$investFixture.State='Fault'}
        if($op -eq 'Repair'){$investFixture.Repairs++;$investFixture.State='Healthy';return [pscustomobject]@{Ok=$true;Reason='ok';Value=(New-TevaActionResult 'Executed' 'fixture action')}}
        $methods=@();if($investFixture.State -eq 'Fault'){$methods=@('one')}
        $v=New-TevaObservation 'fixture.one' $investFixture.State 'fixture investigation' $investFixture.State $methods 'Functional'
        return [pscustomobject]@{Ok=$true;Reason='ok';Value=@($v)}
    }.GetNewClosure()
    $investMods=@([pscustomobject]@{Name='Fixture';Depends=@();Timeout=1;Investigate=$true})
    $report5=Invoke-TevaConvergence $ctx $investMods $defs $ledgerDir $investTransport
    Assert ($investFixture.Investigations -eq 1 -and $investFixture.Repairs -eq 1) 'unknown triggers distinct investigation and executable repair'
    Assert ($report5.Attempts[0].State -eq 'Verified' -and $report5.Investigations.Count -eq 1) 'investigation and mutation independently accounted'
    $report6=Invoke-TevaConvergence $ctx $investMods $defs $ledgerDir $investTransport
    Assert ($investFixture.Investigations -eq 1 -and $investFixture.Repairs -eq 1 -and $report6.Attempts.Count -eq 0) 'healthy second run unchanged'
    # Failed investigation must not promote unknown to fault or call a mutation.
    $investFixture.State='Unknown';$failedTransport={param($c,$op,$m,$t,$o,$method)
        if($op -eq 'Investigate'){return [pscustomobject]@{Ok=$false;Reason='ProbeTimeout';Value=$null}}
        if($op -eq 'Repair'){throw 'Unexpected mutation'}
        return [pscustomobject]@{Ok=$true;Reason='ok';Value=@(New-TevaObservation 'fixture.one' 'Unknown' 'unknown')}
    }
    $report7=Invoke-TevaConvergence $ctx $investMods $defs $ledgerDir $failedTransport
    Assert ($report7.Attempts.Count -eq 0 -and $report7.Final[0].State -eq 'Unknown' -and -not $report7.Investigations[0].Completed) 'failed investigation preserves uncertainty'
    # Corrupt journal must fail closed.
    $bad=Join-Path $ledgerDir (('f'*64)+'.json');[IO.File]::WriteAllText($bad,'{bad')
    Assert-Throws {Read-TevaLedger $ledgerDir $hostState.Machine} 'malformed durable journal rejected'
    Import-Module "$root/modules/Installer.psm1" -Force
    Assert (Test-OfficialMsiUri ([uri]'https://download.microsoft.com/example.msi')) 'official HTTPS source allowlist'
    foreach($url in @('http://download.microsoft.com/example.msi','https://download.microsoft.com.evil.test/example.msi','https://evil.test/example.msi','https://download.microsoft.com/example.msi?x=1')){Assert (-not (Test-OfficialMsiUri ([uri]$url))) 'untrusted source rejected'}
    $src='{"Arg":"https://cdn.winget.microsoft.com/cache","Identifier":"Microsoft.Winget.Source_8wekyb3d8bbwe","Name":"winget","TrustLevel":["Trusted","StoreOrigin"],"Type":"Microsoft.PreIndexed.Package"}'|ConvertFrom-Json
    Assert (Test-TevaWingetSource $src) 'approved documented source identity'
    $src.Arg='https://example.invalid/cache';Assert (-not (Test-TevaWingetSource $src)) 'altered source rejected'
    $id=[pscustomobject]@{Product='p';Package='q';Version='1.0';Upgrade='u';Template='x64;1033';Manufacturer='Example';HasService=$true;EmbeddedMedia=$true;Components=@('c')}
    $payload=$id|ConvertTo-Json|ConvertFrom-Json
    Assert (Test-TevaMsiIdentityMatch $payload $id) 'exact installed package identity matches'
    $payload.Package='wrong';Assert (-not (Test-TevaMsiIdentityMatch $payload $id)) 'same product wrong package rejected'
    $payload.Package='q';$payload.EmbeddedMedia=$false;Assert (-not (Test-TevaMsiIdentityMatch $payload $id)) 'external media rejected'
    $payload.EmbeddedMedia=$true;$payload.HasService=$false;Assert (Test-TevaMsiIdentityMatch $payload $id 'fixture.exe') 'matching file-component identity without service table'
    Import-Module "$root/modules/WindowsUpdate.psm1" -Force
    Assert (Test-TevaStoreError '80248003') 'missing datastore table qualifies for additional independent checks'
    foreach($code in @('80070005','80072EFD','80248000','8024800F')){Assert (-not (Test-TevaStoreError $code)) 'access network shutdown and lock failures are not structural corruption'}
    Import-Module "$root/modules/KnownFolders.psm1" -Force
    if($env:OS -eq 'Windows_NT'){
        $base=Join-Path $env:SystemRoot 'System32\config\systemprofile'
        Assert ((Expand-SystemFolder '%USERPROFILE%\Desktop' $base) -eq (Join-Path $base 'Desktop')) 'SYSTEM mapping expanded for owner rather than caller'
        Assert ((Expand-SystemFolder '%LOCALAPPDATA%\Microsoft\Windows\INetCache' $base) -eq (Join-Path $base 'AppData\Local\Microsoft\Windows\INetCache')) 'SYSTEM cache mapping'
        Assert ((Expand-SystemFolder '%UNSUPPORTED%\Desktop' $base) -match '%UNSUPPORTED%') 'unknown expansion preserved'
    }
    Import-Module "$root/modules/Drivers.psm1" -Force
    $dev=[pscustomobject]@{PNPDeviceID='fixture1';HardwareID=@('USB\VID_1234&PID_5678')}
    $offer=[pscustomobject]@{DriverHardwareID=$dev.HardwareID[0];DriverClass='HIDClass';IsInstalled=$false;IsHidden=$false;IsBeta=$false;EulaAccepted=$true;InstallationBehavior=[pscustomobject]@{CanRequestUserInput=$false}}
    Assert (Test-DriverOffer $offer $dev @($dev)) 'unique exact peripheral driver'
    $second=[pscustomobject]@{PNPDeviceID='fixture2';HardwareID=$dev.HardwareID}
    Assert (-not (Test-DriverOffer $offer $dev @($dev,$second))) 'shared hardware match rejected'
    $offer.DriverClass='System';Assert (-not (Test-DriverOffer $offer $dev @($dev))) 'critical class excluded'
    if($NativeSmoke){
        if($env:OS -ne 'Windows_NT'){throw 'NativeSmoke requires Windows'}
        foreach($name in @('Pdh','TokenAccess','ServiceNative','HostManagement','MsiNative','SearchCatalog')){Add-Type -Path "$root/modules/$name.cs"}
        $scm=[Teva.ServiceNative]::Query('EventLog');Assert ($scm.State -ge 1 -and $scm.State -le 7) 'native SCM status'
        Assert ([Teva.HostManagement]::Join() -in @('Managed','NoMarkersDetected','Unknown')) 'native management query'
        if((Get-Service WSearch -ErrorAction SilentlyContinue).Status -eq 'Running'){try{$catalog=[TevaSearch.Search]::Run($false);Assert ($catalog -match '^TEVA_SEARCH_STATUS:[0-6]:') 'native Search read-only status'}catch{throw 'Search status native qualification failed'}}
        Assert ([Teva.TokenAccess]::Failure('OpenProcessToken',5).State -eq 'UNKNOWN') 'native access error is unknown, not deny'
        Assert ([Teva.TokenAccess]::Decision($false,$true,0).State -eq 'DENY') 'actual denial distinguished'
        Assert ([Teva.TokenAccess]::Decision($true,$true,1).State -eq 'ALLOW') 'allow distinguished'
        $testfile=Join-Path $tmp 'native-access.txt';[IO.File]::WriteAllText($testfile,'fixture')
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;$b=New-Object byte[] $sid.BinaryLength;$sid.GetBinaryForm($b,0)
        $sd=(Get-Acl -LiteralPath $testfile).GetSecurityDescriptorBinaryForm()
        $r=[Teva.TokenAccess]::Check([uint32]$PID,$sd,$b,$false)
        Assert ($r.State -eq 'ALLOW') "native own-process descriptor test ($($r.Stage), $($r.Win32))"
        Assert ([Teva.TokenAccess]::ConfirmProcess([uint32]$PID,$r.Creation).State -eq 'MATCH') 'native process creation identity'
        Assert ([Teva.TokenAccess]::ConfirmProcess([uint32]$PID,$r.Creation+1).State -eq 'UNKNOWN') 'native reused process identity rejected'
        $pdh=[TevaPdhV1]::Probe('\Memory\Available Bytes');Assert ($pdh -match '^[0-9A-F]{8}$') 'PDH API returned normalized status'
    }
}finally{Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue}
Write-Host "PASS: $script:passed assertions on PowerShell $($PSVersionTable.PSVersion); NativeSmoke=$NativeSmoke"
