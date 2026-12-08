#requires -Version 5.1
# Pure fixtures for actual shipped helpers; no Windows component mutation.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root/core/Common.psm1" -Force
Import-Module "$root/core/Reporting.psm1" -Force
Import-Module "$root/core/Retention.psm1" -Force
Import-Module "$root/core/Evidence.psm1" -Force
Import-Module "$root/core/History.psm1" -Force
Import-Module "$root/modules/Installer.psm1" -Force
Import-Module "$root/core/Planner.psm1" -Force
$script:passed=0
function Assert-RC2([bool]$Ok,[string]$Name){if(-not $Ok){throw "FAIL $Name"};$script:passed++;Write-Host "PASS $Name"}
function New-Row($Id,$State,$Reason,$Module,$Level,$Data=$null){if($Data -is [hashtable]){$Data=[pscustomobject]$Data};$r=New-TevaObservation $Id $State $Reason '' @() $Level $Data;$r|Add-Member NoteProperty Module $Module;return $r}
$rows=@(
    (New-Row 'service.ExampleSvc' 'Blocked' 'SCM codes 1066/1' 'Services' 'Runtime' @{Start=2;Status='Stopped'}),
    (New-Row 'installer.ExampleSvc' 'Fault' 'Exact source validated' 'Installer' 'Runtime'),
    (New-Row 'access.BFE.0' 'Unknown' 'Token unavailable' 'Firewall' 'Simulation'),
    (New-Row 'access.MpsSvc.0' 'Unknown' 'Token unavailable' 'Firewall' 'Simulation'),
    (New-Row 'access.Dnscache.hosts' 'Unknown' 'Token unavailable' 'Firewall' 'Simulation'),
    (New-Row 'service.MapsBroker' 'Blocked' 'Stopped automatic MapsBroker; code 50' 'Services' 'Runtime' @{RetirementCandidate=$true;Start=2;Status='Stopped'}),
    (New-Row 'task.example' 'Blocked' 'Current target missing' 'Tasks' 'Configuration'),
    (New-Row 'appx.fixture' 'Unknown' 'Dependent failure not established' 'AppxStore' 'Observation'),
    (New-Row 'platform.winre' 'Healthy' 'Query only' 'Platform' 'Configuration'),
    (New-Row 'dns.resolution' 'Healthy' 'Resolver test passed' 'DNS' 'Functional')
)
$inc=@(Get-TevaIncidentSummary $rows)
Assert-RC2 ($inc.Count -eq 6) 'service/installer and firewall access deduplicated; other incident identities retained'
Assert-RC2 (@($inc|Where-Object {$_.Id -eq 'service.ExampleSvc' -and $_.Classification -eq 'ConfirmedScopedFault' -and $_.Observations.Count -eq 2}).Count -eq 1) 'one service incident with both evidence rows'
Assert-RC2 (@($inc|Where-Object Classification -eq 'DiagnosticLimitation').Count -eq 2) 'firewall and DNS uncertainty not Windows faults'
Assert-RC2 (@($inc|Where-Object Classification -eq 'RetirementCandidate').Count -eq 1) 'retirement candidate, not asserted cause'
Assert-RC2 (@($inc|Where-Object Classification -eq 'ConfirmedConfigurationDefect').Count -eq 1) 'missing task target classified separately'
$grades=@(Get-TevaPassingChecks $rows)
Assert-RC2 (@($grades|Where-Object Grade -eq 'QueryOrInventory').Count -eq 1 -and @($grades|Where-Object Grade -eq 'ScopedFunction').Count -eq 1) 'successful inventory not conflated with functional check'
$reader=[IO.StringReader]::new("Action ended 12:34:56: InstallServices. Return value 3.`nAction ended 12:34:57: ConfidentialAction123. Return value 3.`nError 1920. username=private secret=do-not-export`nAction ended 12:34:58: InstallFinalize. Return value 1.")
try{$msi=Get-TevaMsiLogMarkers $reader}finally{$reader.Dispose()}
Assert-RC2 ($msi.FatalMarkers -eq 2 -and $msi.Actions[0].StandardAction -eq 'InstallServices' -and $msi.Actions[1].StandardAction -eq 'CustomOrUnmapped' -and '1920' -in $msi.ErrorCandidates) 'MSI action and error marker parsing'
Assert-RC2 ((ConvertTo-Json $msi -Depth 10) -notmatch 'ConfidentialAction123|username|do-not-export') 'no raw log text or custom action name exported'
$rotation=Get-TevaRotatedChannels @('System') @('System','Security','A','B','C') 1
Assert-RC2 (($rotation.Logs -join ',') -eq 'System,B,C,A') 'priority first; supplemental rotation; Security excluded'
$meta={param($n) if($n -eq 'Vendor/Trace'){[pscustomobject]@{LogType='Analytical';IsEnabled=$true}}elseif($n -in @('Vendor/A','Vendor/B')){[pscustomobject]@{LogType='Operational';IsEnabled=$true}}else{[pscustomobject]@{LogType='Operational';IsEnabled=$false}}}
$tracker=[pscustomobject]@{Read=@()}
$read={param($n,$s,$l) $tracker.Read+=@($n)}.GetNewClosure()
$r=Get-TevaEventEvidence $false -Discover {'Vendor/Trace';'Vendor/A';'Vendor/B'} -Metadata $meta -Read $read -ChannelLimit 1 -ChannelCursor 2
Assert-RC2 ($r.EnabledChannelReadAttempts -eq 1 -and 'Vendor/Trace' -notin $tracker.Read -and $r.Channels.Count -gt 1 -and $r.NextChannelCursor -ne $r.ChannelCursor) 'excluded and disabled metadata does not consume read budget'
function New-TaskEvent([long]$Record,[string]$Path){
    $ev=[pscustomobject]@{ProviderName='Microsoft-Windows-TaskScheduler';Id=203;Version=0;Level=2;RecordId=$Record;TimeCreated=[datetime]::UtcNow.AddSeconds($Record);TaskPath=$Path}
    $ev|Add-Member ScriptMethod ToXml {return ('<Event><EventData><Data Name="TaskName">'+$this.TaskPath+'</Data><Data Name="ResultCode">2147942402</Data></EventData></Event>')}
    return $ev
}
$readTasks={param($n,$s,$l) if($n -eq 'Microsoft-Windows-TaskScheduler/Operational'){New-TaskEvent 2 '\Fixture\First';New-TaskEvent 1 '\Fixture\Second'}}
$r=Get-TevaEventEvidence $false -Discover {'Microsoft-Windows-TaskScheduler/Operational'} -Metadata {param($n) [pscustomobject]@{LogType='Operational';IsEnabled=$true}} -Read $readTasks
Assert-RC2 ($r.Counts.Count -eq 1 -and $r.Counts[0].Subjects.Count -eq 2 -and $r.Counts[0].Count -eq 2) 'same provider and ID retain separate subject identities without double counting'
$taskRows=@((New-Row 'task.first' 'Blocked' 'Current target missing' 'Tasks' 'Configuration' @{TaskPathHash=(Get-TevaHash '\fixture\first');LastResult='0x80070002'}),(New-Row 'task.second' 'Blocked' 'Current target missing' 'Tasks' 'Configuration' @{TaskPathHash=(Get-TevaHash '\fixture\second');LastResult='0x80070002'}))
$correlations=@(Find-TevaEventComponentCorrelation $r $taskRows)
Assert-RC2 ($correlations.Count -eq 2 -and @($correlations|Where-Object CodeMatchesCurrent).Count -eq 2) 'both affected task identities correlated'
$boot=[datetime]::Parse('2026-12-07T12:00:00Z').ToUniversalTime();$config=[pscustomobject]@{Host=[pscustomobject]@{Machine='fixture';BootIdentity='2026-12-06T12:00:00Z'}}
Assert-RC2 (Test-TevaPreviousBoot $boot $config 'fixture' $boot.AddDays(-1)) 'prior-boot empty-temp eligibility predicate'
Assert-RC2 (-not (Test-TevaPreviousBoot $boot $config 'other' $boot.AddDays(-1))) 'foreign machine retention refused'
Assert-RC2 (-not (Test-TevaPreviousBoot $boot $config 'fixture' $boot.AddSeconds(1))) 'same boot or newer write refused'
# Existing method identity remains stable and prior failed payload remains ineligible.
$h=[pscustomobject]@{Machine='fixture';Build=19045;UBR=1};$row=New-TevaObservation 'installer.ExampleSvc' 'Fault' 'Exact source' 'condition' @('msi.exact-source') 'Runtime' @{Condition='c';Package='p'};$row|Add-Member NoteProperty Module 'Installer'
$d=@([pscustomobject]@{Id='msi.exact-source';Module='Installer';Version=2;Risk='nontransactional';Online=$false;Deep=$true;Requires=@()});$options=[pscustomobject]@{Target=@();Deep=$true;Offline=$false;ReadOnly=$false};$key=Get-TevaAttemptKey $h $row $d[0];$ledger=@{};$ledger[$key]=[pscustomobject]@{Issue=$row.Id;Method=$d[0].Id;State='Failed';Module='Installer';Fingerprint=$row.Fingerprint;Data=$row.Data}
$plan=@(Get-TevaPlan $h @($row) $d $options $ledger @{})
Assert-RC2 ($plan.Count -eq 1 -and $plan[0].Disposition -ne 'Ready') 'prior 1603 equivalent payload does not become eligible just because logging added'
# Real convergence with mocked component transport: no extra third scan after a mutation-free pass.
Import-Module "$root/core/Engine.psm1" -Force
$fixtureRoot=Join-Path ([IO.Path]::GetTempPath()) ('teva-rc2-qc-'+[guid]::NewGuid().ToString('N'));[IO.Directory]::CreateDirectory($fixtureRoot)|Out-Null
try{
    $fixtureLedger=Join-Path $fixtureRoot 'ledger';[IO.Directory]::CreateDirectory($fixtureLedger)|Out-Null
    $ctx=[pscustomobject]@{RunId='fixture';RunDirectory=$fixtureRoot;Host=[pscustomobject]@{Machine='fixture';Build=19045;UBR=1;BootEstimateUtc='2026-12-01T00:00:00Z';BootIdentity='2026-12-01T00:00:00Z'};ReleaseHash='fixture';Options=[pscustomobject]@{Mode='Repair';Target=@();ReadOnly=$false;Reconcile=$false;Offline=$true;Deep=$false;MaxPasses=2;MaxActions=2};VerifyUpdates=@()}
    $calls=[pscustomobject]@{Probe=0;Repair=0;Healthy=$false}
    $transport={param($c,$op,$m,$t,$o,$method)
        if($op -eq 'Repair'){$calls.Repair++;$calls.Healthy=$true;return [pscustomobject]@{Ok=$true;Reason='fixture';Value=(New-TevaActionResult 'Executed' 'fixture only')}}
        $calls.Probe++
        $obs=if($calls.Healthy){New-TevaObservation 'fixture.repair' 'Healthy' 'fresh check' 'healthy' @() 'Functional'}else{New-TevaObservation 'fixture.repair' 'Fault' 'fixture fault' 'fault' @('fixture.repair') 'Functional'}
        return [pscustomobject]@{Ok=$true;Reason='fixture';Value=@($obs)}
    }.GetNewClosure()
    $mods=@([pscustomobject]@{Name='Fixture';Depends=@();Timeout=1})
    $defs=@([pscustomobject]@{Id='fixture.repair';Module='Fixture';Version=1;Risk='runtime';Deep=$false;Online=$false;Requires=@()})
    $result=Invoke-TevaConvergence $ctx $mods $defs $fixtureLedger $transport
    Assert-RC2 ($calls.Probe -eq 3 -and $calls.Repair -eq 1 -and $result.Attempts[0].State -eq 'Verified') 'last fresh mutation-free pass replaces redundant final scan; independent postcondition retained'
    $again=Invoke-TevaConvergence $ctx $mods $defs $fixtureLedger $transport
    Assert-RC2 ($calls.Probe -eq 4 -and $calls.Repair -eq 1 -and $again.Attempts.Count -eq 0) 'healthy second run remains unchanged'
}finally{Remove-Item -LiteralPath $fixtureRoot -Recurse -Force -ErrorAction SilentlyContinue}
Write-Host "PASS $script:passed RC2 assertions; no real component mutations"
