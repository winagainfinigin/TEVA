#requires -Version 5.1
# Pure advisory, event metadata and process lifetime fixtures. No Windows repair actions.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root/core/Common.psm1" -Force
Import-Module "$root/core/Reporting.psm1" -Force
Import-Module "$root/core/Guidance.psm1" -Force
Import-Module "$root/core/Evidence.psm1" -Force
Import-Module "$root/core/History.psm1" -Force
$script:passed=0
function Assert-RC3([bool]$Ok,[string]$Name){if(-not $Ok){throw "FAIL $Name"};$script:passed++;Write-Host "PASS $Name"}
function New-Row($Id,$State,$Reason,$Module,$Level='Observation',$Data=$null){
    if($Data -is [hashtable]){$Data=[pscustomobject]$Data}
    $r=New-TevaObservation $Id $State $Reason '' @() $Level $Data
    $r|Add-Member NoteProperty Module $Module;return $r
}
$rows=@(
    (New-Row 'service.XboxService' 'Blocked' 'Stopped; codes 1066/2147500034' 'Services' 'Runtime' @{Start=2;Status='Stopped'}),
    (New-Row 'installer.XboxService' 'Fault' 'Exact signed original source validated' 'Installer' 'Runtime' @{Version='4.0.305.0'}),
    (New-Row 'service.MapsBroker' 'Blocked' 'Stopped automatic MapsBroker; code 50' 'Services' 'Runtime' @{RetirementCandidate=$true;Start=2;Status='Stopped'}),
    (New-Row 'task.USO_UxBroker' 'Blocked' 'current target missing; Windows-directory target' 'Tasks' 'Configuration'),
    (New-Row 'appx.fixture' 'Unknown' 'Framework status unavailable' 'AppxStore'),
    (New-Row 'access.Dnscache.hosts' 'Unknown' 'Token unavailable' 'Firewall' 'Simulation'),
    (New-Row 'access.BFE.0' 'Unknown' 'Token unavailable' 'Firewall' 'Simulation'),
    (New-Row 'access.MpsSvc.1' 'Unknown' 'Token unavailable' 'Firewall' 'Simulation'),
    (New-Row 'folder.SYSTEM.Downloads' 'Healthy' 'Existing' 'KnownFolders' 'Configuration')
)
$report=[pscustomobject]@{Incidents=@(Get-TevaIncidentSummary $rows);Final=$rows;RemainingPlan=@([pscustomobject]@{Issue='installer.XboxService';Method='msi.exact-source';Disposition='PreviouslyAttemptedEquivalentPayload'});Pending=@()}
$ledger=@{'old'=[pscustomobject]@{Issue='installer.XboxService';Method='msi.exact-source';State='Failed';Reason='MSI exit 1603'}}
$advice=@(Get-TevaRecommendations $report $ledger 26300)
Assert-RC3 ($advice.Count -eq 6) 'one advisory per consolidated unresolved incident'
$x=@($advice|Where-Object Issue -eq 'service.XboxService')[0]
Assert-RC3 ($x.NextStep -match 'controller' -and $x.Research -match '1603' -and $x.Research -match '4\.0\.305\.0' -and $x.Avoid -match 'Do not rerun') 'MSI evidence and no equivalent retry'
$t=@($advice|Where-Object Issue -eq 'task.USO_UxBroker')[0]
Assert-RC3 ($t.NextStep -match 'if the feature is broken' -and $t.NextStep -match 'offered' -and $t.Avoid -match 'another build') 'optional authorized supported Windows 11 recovery only'
$t10=@(Get-TevaRecommendations $report $ledger 19045|Where-Object Issue -eq 'task.USO_UxBroker')[0]
Assert-RC3 ($t10.NextStep -notmatch 'Settings > System > Recovery') 'Windows 10 not promised Windows 11 recovery setting'
Assert-RC3 (@($advice|Where-Object Priority -eq 'NoFaultEstablished').Count -eq 3) 'permission uncertainty and unavailable framework not faults'
Assert-RC3 (@($advice|Where-Object {$_.Issue -eq 'service.MapsBroker' -and $_.Priority -eq 'Low_IfUnused' -and $_.Avoid -match 'not proof'}).Count -eq 1) 'retirement caution'
$report.Pending=@([pscustomobject]@{Issue='installer.XboxService'},[pscustomobject]@{Issue='fixture.pending'},[pscustomobject]@{Issue='fixture.pending'})
$pending=@(Get-TevaRecommendations $report $ledger 26300|Where-Object Priority -eq 'ReconcileFirst')
Assert-RC3 ($pending.Count -eq 2 -and 'service.XboxService' -in $pending.Issue -and 'fixture.pending' -in $pending.Issue) 'pending precedence and deduplicated orphan pending'
$report.Pending=@()
$clean=[pscustomobject]@{Incidents=@();Final=@();RemainingPlan=@();Pending=@()}
Assert-RC3 (@(Get-TevaRecommendations $clean @{} 19045).Count -eq 0) 'healthy/empty no invented advice'
$event=[pscustomobject]@{ProviderName='Microsoft-Windows-PowerShell';Id=4104;ProcessId=42;Message='private-script-fixture'}
$execution=Get-TevaPowerShellExecution $event 'fixture-run'
Assert-RC3 ($execution.ProcessHash -eq (Get-TevaHash 'fixture-run|42')) 'run-scoped process metadata'
Assert-RC3 ((ConvertTo-Json $execution -Compress) -notmatch 'private-script-fixture|ProcessId') 'no raw PID or event text in execution metadata'
Assert-RC3 ((Get-TevaPowerShellExecution $event 'another-run').ProcessHash -ne $execution.ProcessHash) 'different run hash'
$event.ProviderName='Vendor';Assert-RC3 ($null -eq (Get-TevaPowerShellExecution $event 'fixture-run')) 'unrelated provider ignored'
$sample=[pscustomobject]@{Provider='Microsoft-Windows-PowerShell';Channel='Microsoft-Windows-PowerShell/Operational';Id=4104;Level=3;Version=1;State='NewerSampleCandidate';NewestRecord=11;NewestUtc='2026-12-07T20:00:04Z';Execution=$execution}
$life=[pscustomobject]@{ProcessHash=$execution.ProcessHash;StartUtc='2026-12-07T20:00:00Z';EndUtc='2026-12-07T20:00:08Z';Operation='Probe';Module='Installer'}
Assert-RC3 ((Get-TevaWorkerEventMatch $sample @($life)).State -eq 'WorkerLifetimeMatch') 'same-run unique lifetime candidate'
Assert-RC3 ($null -eq (Get-TevaWorkerEventMatch $sample @($life,$life))) 'ambiguous lifetime refused'
$sample.NewestUtc='2026-12-07T20:00:09Z';Assert-RC3 ($null -eq (Get-TevaWorkerEventMatch $sample @($life))) 'PID reuse outside lifetime refused'
$sample.NewestUtc='2026-12-07T20:00:04Z'
$eventAdvice=@(Get-TevaEventAdvice ([pscustomobject]@{Rows=@($sample)}) ([pscustomobject]@{Counts=@()}) @($life))
Assert-RC3 ($eventAdvice.Count -eq 1 -and $eventAdvice[0].Attribution -eq 'WorkerLifetimeMatch' -and $eventAdvice[0].NextStep -match 'not itself a Windows fault') 'sample correlation is not fault diagnosis'
$sample.Execution=$null;$eventAdvice=@(Get-TevaEventAdvice ([pscustomobject]@{Rows=@($sample)}) ([pscustomobject]@{Counts=@()}) @($life))
Assert-RC3 ($eventAdvice[0].Attribution -eq 'Unverified') 'missing metadata does not imply attribution'
$sample.State='SameNewestSample';Assert-RC3 (@(Get-TevaEventAdvice ([pscustomobject]@{Rows=@($sample)}) ([pscustomobject]@{Counts=@()}) @($life)).Count -eq 0) 'unchanged historical sample not re-advised'
foreach($status in @('Skipped','Empty','Partial','Unavailable')){
    $comp=Compare-TevaEventHistory $null ([pscustomobject]@{Status=$status;Counts=@();Channels=@()})
    Assert-RC3 (@(Get-TevaEventAdvice $comp ([pscustomobject]@{Counts=@()}) @()).Count -eq 0 -and @(Get-TevaRecommendations $report $ledger 26300).Count -eq 6) "component advice independent of $status event evidence"
}
Write-Host "PASS $script:passed RC3 assertions; no live repair or Windows qualification claim"
