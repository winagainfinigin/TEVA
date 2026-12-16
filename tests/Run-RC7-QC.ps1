$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module "$root/core/Common.psm1" -Force
Import-Module "$root/core/IncidentEvidence.psm1" -Force
Import-Module "$root/core/Investigation.psm1" -Force
Import-Module "$root/core/Reporting.psm1" -Force
Import-Module "$root/core/Engine.psm1" -Force
$script:passed=0
function Assert-RC7($Condition,[string]$Name){if(-not $Condition){throw "FAIL $Name"};$script:passed++;Write-Host "PASS $Name"}
function New-FixtureEvent([string]$Provider,[int]$Record,[string]$Xml){
    $e=[pscustomobject]@{ProviderName=$Provider;Id=5858;Version=1;Level=2;RecordId=$Record;TimeCreated=[datetime]'2024-05-01T10:00:00Z';ProcessId=123;RawXml=$Xml}
    $e|Add-Member ScriptMethod ToXml {$this.RawXml};$e
}
$activity='11111111-2222-3333-4444-555555555555'
$xml='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Correlation ActivityID="'+$activity+'"/><Execution ProcessID="123" ThreadID="10"/></System><EventData><Data Name="ResultCode">-2147024894</Data><Data Name="Password">fixture-secret</Data><Data Name="NamespaceName">root\cimv2</Data></EventData><UserData><Operation><NTStatus>0xC0000022</NTStatus><Query>private-query</Query></Operation></UserData></Event>'
$a=Get-TevaEventRecordDetail (New-FixtureEvent 'Microsoft-Windows-WMI-Activity' 1 $xml) 'Fixture/A' 'fixture-run'
Assert-RC7 ($a.XmlStatus -eq 'Parsed' -and $a.Activity -eq $activity -and $a.ThreadId -eq 10) 'XML and activity without rendered message'
Assert-RC7 ('0x80070002' -in @($a.Codes.Code) -and '0xC0000022' -in @($a.Codes.Code)) 'signed and NTSTATUS fields normalized'
Assert-RC7 (($a|ConvertTo-Json -Depth 8) -notmatch 'fixture-secret|private-query|root\\\\cimv2|RawXml') 'raw text and identity omitted'
$b=Get-TevaEventRecordDetail (New-FixtureEvent 'Microsoft-Windows-AppXDeployment-Server' 2 $xml) 'Fixture/B' 'fixture-run'
$c=Get-TevaEventRecordDetail (New-FixtureEvent 'OtherProvider' 3 '<Event><System/></Event>') 'Fixture/C' 'fixture-run'
$leads=@(Get-TevaEventLeads ([pscustomobject]@{Details=@($a,$a,$b,$c)}) @())
Assert-RC7 ($leads.Count -eq 2 -and @($leads|Where-Object {$_.SampleRecords -eq 2 -and $_.Correlation -eq 'SharedActivityCandidate'}).Count -eq 1) 'deduplicate records, shared activity, no temporal-only correlation'
$life=[pscustomobject]@{ProcessHash=$a.ProcessHash;StartUtc='2024-05-01T09:59:00Z';EndUtc='2024-05-01T10:01:00Z';Outcome='Completed'}
Assert-RC7 ((Get-TevaEventProvenance $a @($life)) -eq 'WorkerEmissionCandidate_NotProofOfCause') 'unique lifetime candidate not proof'
Assert-RC7 ((Get-TevaEventProvenance $a @($life,$life)) -eq 'UnresolvedEmitter') 'ambiguous PID lifetime refused'
$life.Outcome='Timeout';Assert-RC7 ((Get-TevaEventProvenance $a @($life)) -eq 'WorkerEmissionCandidate_FailedWorker') 'failed worker retained'
$bad=Get-TevaEventRecordDetail (New-FixtureEvent 'OtherProvider' 4 '<!DOCTYPE Event [<!ENTITY x SYSTEM "file:///private">]><Event><System/>&x;</Event>') 'Fixture/D' 'fixture-run'
Assert-RC7 ($bad.XmlStatus -eq 'UnavailableOrRejected') 'DTD refused'
$clients=Get-TevaWmiClientEvidence @([pscustomobject]@{ClientPid=123;Utc='2024-05-01T10:00:00Z'}) {param($number) [pscustomobject]@{StartTime=[datetime]'2024-05-01T10:01:00Z'}}
Assert-RC7 ($clients.Reused -eq 1 -and $clients.LifetimeCandidates -eq 0) 'WMI reused PID not attributed'
$eventEvidence=[pscustomobject]@{Counts=@([pscustomobject]@{Category='IdentityCrypto';Provider='Fixture'},[pscustomobject]@{Category='Virtualization';Provider='Fixture'});Details=@()}
$requests=@(Get-TevaAdvisoryRequests $eventEvidence @() 0)
Assert-RC7 ($requests.Count -eq 2 -and $requests[0].Family -eq 'Identity' -and $requests[1].Family -eq 'VirtualNetwork') 'event-family advisory routing'
$ctx=[pscustomobject]@{Options=[pscustomobject]@{Target=@('Storage')};AdvisoryCursor=0}
$r=Invoke-TevaAdvisoryInvestigations $ctx $eventEvidence @() {throw 'Unexpected transport'}
Assert-RC7 ($r.Started -eq 0 -and @($r.Results|Where-Object State -eq 'OutsideTarget').Count -eq 2) 'target boundaries respected'
$ctx.Options.Target=@();$r=Invoke-TevaAdvisoryInvestigations $ctx $eventEvidence @() {param($c,$op,$module,$timeout,$inputRows,$method) if($op -ne 'Advisory' -or $timeout -ne 30 -or $method){throw 'Invalid dispatch'};[pscustomobject]@{Ok=$true;Value=@([pscustomobject]@{Check='fixture.read';Outcome='Observed';Fact='one';Limit='No repair authorization'})}}
Assert-RC7 ($r.Started -eq 2 -and @($r.Results|Where-Object State -eq 'Completed').Count -eq 2) 'mock transport advisory only'
$rows=@([pscustomobject]@{Id='task.USO_UxBroker';Module='Tasks';State='Blocked';Level='Configuration';Reason='current target missing';Data=@{}},[pscustomobject]@{Id='access.Dnscache.hosts';Module='DNS';State='Unknown';Level='Simulation';Reason='token unavailable';Data=@{}})
$report=[pscustomobject]@{Final=$rows;Incidents=@(Get-TevaIncidentSummary $rows);RemainingPlan=@([pscustomobject]@{Issue='task.USO_UxBroker';Method='';Disposition='Unresolved_NoEligibleMethod'});Investigations=@()}
$detail=@(Get-TevaIncidentDetails $report @() $null @())
Assert-RC7 (@($detail|Where-Object {$_.Id -eq 'task.USO_UxBroker' -and $_.Eligibility -eq 'NoEligibleImplementedMethod'}).Count -eq 1) 'missing task no speculative method'
Assert-RC7 (@($detail|Where-Object {$_.Id -eq 'dns.hosts-access' -and $_.Confidence -eq 'NoFaultEstablished_AccessLimitation'}).Count -eq 1) 'token limitation not confirmed fault'
$history=@(Get-TevaHistoricalAssessment ([pscustomobject]@{Host=[pscustomobject]@{Build=26300;UBR=2}}) @([pscustomobject]@{Module='Tasks';Issue='task.old';Method='fixture';Build=26300;UBR=1;State='Verified';Key='test'}) @())
Assert-RC7 ($history[0].CurrentAssessment -eq 'HistoricalBuildChanged') 'old build remains historical, not recurrence'
Import-Module "$root/core/Evidence.psm1" -Force
$sample=Get-TevaEventEvidence $false -Discover {'System'} -Metadata {param($n) [pscustomobject]@{IsEnabled=$true;LogType='Administrative'}} -Read {param($n,$since,$limit) if($n -eq 'System'){New-FixtureEvent 'Fixture.Provider' 1 '<Event><System/></Event>';New-FixtureEvent 'Fixture.Provider' 2 '<Event><System/></Event>'}} -DetailLimit 1 -RunId 'fixture-run'
Assert-RC7 ($sample.Sampled -eq 2 -and $sample.Details.Count -eq 1 -and $sample.DetailOmitted -eq 1) 'structured detail cap independent of sample totals'
Import-Module "$root/modules/AppxStore.psm1" -Force
$framework=[pscustomobject]@{IsFramework=$true;Name='Fixture';PackageFullName='Fixture_1.0_x64';PackageFamilyName='Fixture_pub';Architecture='X64';Version=[version]'1.0';Status='NotAvailable'}
$newer=[pscustomobject]@{IsFramework=$true;Name='Fixture';PackageFullName='Fixture_2.0_x64';PackageFamilyName='Fixture_pub';Architecture='X64';Version=[version]'2.0';Status='Ok'}
$dependent=[pscustomobject]@{IsFramework=$false;Dependencies=@($framework);Status='Ok'}
$fe=Get-TevaFrameworkEvidence $framework @($framework,$newer,$dependent)
Assert-RC7 ($fe.ExactCurrentDependents -eq 1 -and $fe.AbnormalCurrentDependents -eq 0 -and $fe.NewerHealthySameIdentity -eq 1) 'healthy exact dependent and newer framework are separate evidence'
Write-Host "RC7 assertions: $script:passed passed; fixture-only, no live Windows repair qualification."
