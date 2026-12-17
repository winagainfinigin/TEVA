#requires -Version 5.1
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module "$root/core/Investigation.psm1" -Force
Import-Module "$root/core/IncidentEvidence.psm1" -Force
function Assert-RC10($Condition,[string]$Name){if(-not $Condition){throw "FAIL $Name"};Write-Host "PASS $Name"}
$one="Writer Id: {11111111-2222-3333-4444-555555555555}`nState: [1] Stable`nLast error: No error`n"
$two="Writer Id: {22222222-2222-3333-4444-555555555555}`nState: [9] Failed`nLast error: Retryable error`n"
$s=Get-TevaVssWriterSummary ($one+$two)
Assert-RC10 ($s.Writers -eq 2 -and $s.Stable -eq 1 -and $s.ReportedErrors -eq 1) 'writer states and errors separate'
$crlf=($one+$two).Replace("`n","`r`n")
$s=Get-TevaVssWriterSummary $crlf
Assert-RC10 ($s.Writers -eq 2 -and $s.ReportedErrors -eq 1) 'native CRLF writer output'
$disk="* WRITER System Writer`r`n - Status: 1 (VSS_WS_STABLE)`r`n - Writer Failure code: 0x00000000 (S_OK)`r`n - Writer ID: {11111111-2222-3333-4444-555555555555}`r`n - Instance ID: {22222222-2222-3333-4444-555555555555}`r`n1 writer listed.`r`n"
$s=Get-TevaDiskshadowWriterSummary $disk
Assert-RC10 ($s.Outcome -eq 'Sampled' -and $s.Writers -eq 1 -and $s.Stable -eq 1) 'fallback complete numeric result'
Assert-RC10 ((Get-TevaDiskshadowWriterSummary ($disk.Replace('1 writer listed.','2 writers listed.'))).Outcome -eq 'UnavailableOrLocalized') 'fallback total mismatch rejected' 
Assert-RC10 ((Get-TevaVssWriterSummary ($one+$one)).Outcome -eq 'UnavailableOrLocalized') 'duplicate blocks not trusted'
Assert-RC10 ((Get-TevaVssWriterSummary ($one+"Writer Id: {22222222-2222-3333-4444-555555555555}`n")).Outcome -eq 'UnavailableOrLocalized') 'partial blocks not trusted'
$f=Get-TevaVssWriterFact {[pscustomobject]@{Timeout=$true;Code=-1;Output=''}}
Assert-RC10 ($f.Outcome -eq 'Unavailable' -and $f.Fact -match 'timed out') 'timeout not a writer failure'
$f=Get-TevaVssWriterFact {[pscustomobject]@{Timeout=$false;Code=5;Output=''}}
Assert-RC10 ($f.Outcome -eq 'Unavailable' -and $f.Fact -match 'exit code 5') 'exit code retained'
$f=Get-TevaVssWriterFact {throw 'fixture'}
Assert-RC10 ($f.Outcome -eq 'Unavailable' -and $f.Fact -match 'Invocation exception') 'exception distinct'
$e=[pscustomobject]@{Counts=@([pscustomobject]@{Category='IdentityCrypto';Provider='Fixture'},[pscustomobject]@{Category='Virtualization';Provider='Fixture'},[pscustomobject]@{Category='Storage';Provider='Fixture'});Details=@()}
$rows=@([pscustomobject]@{Id='dns.nrpt';State='Fault'})
$r=@(Get-TevaAdvisoryRequests $e $rows 0)
Assert-RC10 ($r.Count -eq 4 -and $r[0].Scheduling -eq 'RotationReservation' -and $r[1].Family -eq 'DnsPolicy') 'rotation then current evidence priority'
$reservations=@(0..3|ForEach-Object {(@(Get-TevaAdvisoryRequests $e $rows $_))[0].Family}|Sort-Object -Unique)
Assert-RC10 ($reservations.Count -eq 4) 'rotation reaches all stable families'
$n=Get-TevaProviderInterpretation 'Microsoft-Windows-Crypto-NCrypt' 1 @{ErrorCode='0x80090016'}
Assert-RC10 (($n.Notes -join ' ') -match 'NTE_BAD_KEYSET') 'NCrypt-specific error note'
$n=Get-TevaProviderInterpretation 'Microsoft-Windows-LiveId' 1 @{ErrorCode='0x80090016'}
Assert-RC10 (($n.Notes -join ' ') -notmatch 'NTE_BAD_KEYSET') 'no cross-provider inference'
$r=[pscustomobject]@{Provider='Microsoft-Windows-WMI-Activity';Id=5858;Utc='2024-01-01T00:00:05Z';ClientLocal=$true;ClientProcessHash='client';ProcessHash='emitter'}
$l=[pscustomobject]@{ProcessHash='client';StartUtc='2024-01-01T00:00:00Z';EndUtc='2024-01-01T00:00:10Z';Outcome='Completed'}
Assert-RC10 ((Get-TevaEventProvenance $r @($l)) -eq 'WorkerWmiClientCandidate_NotProofOfCause') 'local WMI client lifetime distinct from emitter'
$r.ClientLocal=$false
Assert-RC10 ((Get-TevaEventProvenance $r @($l)) -eq 'UnresolvedEmitter') 'remote client not attributed'
$taskModule=Import-Module "$root/modules/Tasks.psm1" -Force -PassThru
$keys=& $taskModule {
    $xml=[xml]'<assemblyIdentity name="Microsoft-Windows-Fixture" version="10.0.1.2" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral"/>'
    $a=Get-TevaAssemblyKey $xml.DocumentElement
    $xml.DocumentElement.SetAttribute('version','10.0.1.3');$b=Get-TevaAssemblyKey $xml.DocumentElement
    $xml.DocumentElement.RemoveAttribute('publicKeyToken');$c=Get-TevaAssemblyKey $xml.DocumentElement
    [pscustomobject]@{First=$a;Second=$b;Missing=$c}
}
Assert-RC10 ($keys.First -and $keys.Second -and $keys.First -ne $keys.Second -and -not $keys.Missing) 'assembly version and token are decisive identity fields'
$r=@(Get-TevaAdvisoryRequests $e $rows 0 @('DNS'))
Assert-RC10 ($r[0].Family -eq 'DnsPolicy' -and $r[0].Scheduling -eq 'RotationReservation' -and $r.Count -eq 4) 'target scope reserves only eligible rotation'
$r=[pscustomobject]@{Provider='Microsoft-Windows-PowerShell';Id=4104;Utc='2024-01-01T00:00:05Z';ProcessHash='client'}
Assert-RC10 ((Get-TevaEventProvenance $r @($l)) -eq 'WorkerScriptLoggingCandidate_NotProofOfFault') 'script logging separate from functional failure'
Assert-RC10 ((Get-TevaEventProvenance $r @($l,$l)) -eq 'UnresolvedEmitter') 'overlapping attribution not claimed'
$l.Outcome='Timeout'
Assert-RC10 ((Get-TevaEventProvenance $r @($l)) -eq 'WorkerEmissionCandidate_FailedWorker') 'failed worker not obscured by logging classification'
$n=Get-TevaProviderInterpretation 'Microsoft-Windows-Crypto-DPAPI' 1 @{KeyName='private-fixture'} 'run-a'
$m=Get-TevaProviderInterpretation 'Microsoft-Windows-Crypto-DPAPI' 1 @{KeyName='private-fixture'} 'run-b'
Assert-RC10 ($n.Subjects.Count -eq 1 -and $n.Subjects[0].Hash -ne $m.Subjects[0].Hash -and ($n|ConvertTo-Json -Depth 5) -notmatch 'private-fixture') 'crypto identifiers run-scoped and not retained raw'
$badState=$one.Replace('[1]','[99]')
Assert-RC10 ((Get-TevaVssWriterSummary $badState).Outcome -eq 'UnavailableOrLocalized') 'invalid numeric writer state rejected'
Write-Host 'RC10 partial fixtures only; no live Windows qualification.' 
