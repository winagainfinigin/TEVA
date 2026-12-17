#requires -Version 5.1
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module "$root/core/Common.psm1" -Force
Import-Module "$root/core/DiagnosticDepth.psm1" -Force
Import-Module "$root/core/IncidentEvidence.psm1" -Force
Import-Module "$root/core/Investigation.psm1" -Force
Import-Module "$root/core/Planner.psm1" -Force
Import-Module "$root/core/Engine.psm1" -Force
$script:passed=0
function Assert-RC8($Condition,[string]$Name){if(-not $Condition){throw "FAIL $Name"};$script:passed++;Write-Host "PASS $Name"}
$first=[pscustomobject]@{State=3;Checkpoint=4;WaitHint=1000;ExitCode=0}
$last=[pscustomobject]@{State=3;Checkpoint=4;WaitHint=1000;ExitCode=0}
Assert-RC8 ((Get-TevaTransitionAssessment $first $last 999) -eq 'TransitionWaitHintNotElapsed') 'no early stall claim'
Assert-RC8 ((Get-TevaTransitionAssessment $first $last 1000) -eq 'ServiceTransitionStalled') 'same checkpoint after wait hint'
$last.Checkpoint=5;Assert-RC8 ((Get-TevaTransitionAssessment $first $last 1000) -eq 'ServiceTransitionProgressing') 'checkpoint progress'
$last.State=1;Assert-RC8 ((Get-TevaTransitionAssessment $first $last 1000) -eq 'TransitionStateChanged') 'state change not failure'
$last.State=3;$last.Checkpoint=4;$last.WaitHint=0;Assert-RC8 ((Get-TevaTransitionAssessment $first $last 1000) -eq 'TransitionEvidenceIncomplete') 'changed or zero hint inconclusive'
$first.WaitHint=0;Assert-RC8 ((Get-TevaTransitionAssessment $first $last 10000) -eq 'TransitionEvidenceIncomplete') 'zero hint not confirmed stall'
$native=@(Get-TevaServiceTransitionRows {[pscustomobject]@{Name='FixtureService';Status='StopPending'}} {param($name) [pscustomobject]@{State=3;Checkpoint=4;WaitHint=0;ExitCode=0}} 0)
Assert-RC8 ($native.Count -eq 1 -and $native[0].State -eq 'Unknown' -and -not $native[0].Methods.Count) 'bounded transition fixture no method'
$tpm=Get-TevaTpmRestartRow ([pscustomobject]@{TpmPresent=$true;TpmReady=$true;RestartPending=$true})
Assert-RC8 ($tpm.State -eq 'Unknown' -and $tpm.Data.RestartPending -and -not $tpm.Methods.Count) 'ready TPM with incomplete evidence is inconclusive'
$clear=Get-TevaTpmRestartRow ([pscustomobject]@{TpmPresent=$true;TpmReady=$true;RestartPending=$false})
$old=[pscustomobject]@{Machine='fixture';Build=26100;UBR=1;BootIdentity='2024-01-01T01:00:00Z'}
$new=[pscustomobject]@{Machine='fixture';Build=26100;UBR=1;BootIdentity='2024-01-01T02:00:00Z'}
Assert-RC8 ((Get-TevaTpmBootAssessment $old $old $tpm $clear) -eq 'SameBoot_NoRestartVerification') 'same boot marker not restart evidence'
Assert-RC8 ((Get-TevaTpmBootAssessment $old $new $tpm $clear) -eq 'RestartMarkerCleared_FunctionNotVerified') 'postboot scoped marker only'
Assert-RC8 ((Get-TevaTpmBootAssessment $old $new $tpm $tpm) -eq 'RestartMarkerStillPresent_AfterBoot') 'persistent marker after boot'
$new.UBR=2;Assert-RC8 ((Get-TevaTpmBootAssessment $old $new $tpm $clear) -eq 'HistoricalIdentityChanged') 'changed build does not qualify restart reconciliation'
$bytes=[Text.Encoding]::UTF8.GetBytes("# comment`n127.0.0.1 fixture.test`n::1 fixture.test`nnot-an-ip bad.test`n")
$hosts=Get-TevaHostsStructure $bytes
Assert-RC8 ($hosts.Outcome -eq 'Parsed' -and $hosts.Entries -eq 2 -and $hosts.Malformed -eq 1 -and $hosts.RepeatedNames -eq 1) 'hosts structure without exporting names'
Assert-RC8 (($hosts|ConvertTo-Json) -notmatch 'fixture.test|127.0.0.1') 'hosts data omitted'
$utf16=[byte[]](@(255,254)+@([Text.Encoding]::Unicode.GetBytes('127.0.0.1 fixture.test')))
Assert-RC8 ((Get-TevaHostsStructure $utf16).Encoding -eq 'UTF16LE') 'BOM detection separate from resolver compatibility'
Assert-RC8 ((Get-TevaHostsStructure ([byte[]]@(255,0))).Outcome -ne 'Parsed') 'unsupported encoding not silently accepted'
$storage=Get-TevaProviderInterpretation 'Microsoft-Windows-StorPort' 549 @{SenseKey='2';AddSense='58';AddSenseQ='1';ProductId='Optical Fixture';VendorId='Fixture';SerialNumber='private-serial'}
Assert-RC8 (($storage.Notes -join ' ') -match 'Medium Not Present') 'structured no-media condition'
Assert-RC8 (($storage|ConvertTo-Json -Depth 6) -notmatch 'private-serial') 'serial omitted'
$media=Get-TevaProviderInterpretation 'Microsoft-Windows-StorPort' 549 @{SenseKey='3';AddSense='17'}
Assert-RC8 (($media.Notes -join ' ') -match 'Medium Error' -and ($media.Notes -join ' ') -notmatch 'Medium Not Present') 'medium error distinguished'
$crash=Get-TevaProviderInterpretation 'Application Error' 1000 @{AppName='Fixture.exe';ModuleName='MSVCR90.dll';AppVersion='6.1.0.15';ExceptionCode='c0000417';FaultingOffset='00000000000552d4';AppPath='C:\Private\Fixture.exe'}
Assert-RC8 ($crash.Codes[0].Code -eq '0xC0000417' -and $crash.Subjects[0].Kind -eq 'AppPath') 'crash exception hexadecimal and exact path hash'
Assert-RC8 (($crash|ConvertTo-Json -Depth 6) -notmatch 'Private') 'no crash path disclosed'
Assert-RC8 ((Get-TevaEventCodeDomain 'Microsoft-Windows-StateRepository' 100 'ErrorCode' '0x00000015' @{SQL='misuse at line 42'}) -eq 'SQLiteCandidate') 'provider-specific code domain'
Assert-RC8 ((Get-TevaEventCodeDomain 'Other' 100 'ErrorCode' '0x00000015' @{}) -eq 'ProviderSpecific') 'identical code not assumed Win32 or SQLite'
$appx=Get-TevaProviderInterpretation 'Microsoft-Windows-AppXDeployment-Server' 401 @{ErrorCode='0x80073D02'}
Assert-RC8 (($appx.Notes -join ' ') -match 'resources in use') 'AppX deployment code not corruption'
$writer=Get-TevaVssWriterSummary "Writer Id: {11111111-2222-3333-4444-555555555555}`nState: [1] Stable`nWriter Id: {22222222-2222-3333-4444-555555555555}`nState: [9] Failed`n"
Assert-RC8 ($writer.Outcome -eq 'Sampled' -and $writer.Writers -eq 2 -and $writer.Stable -eq 1 -and $writer.Other -eq 1) 'writer state sample'
Assert-RC8 ((Get-TevaVssWriterSummary 'Localized or truncated output').Outcome -eq 'UnavailableOrLocalized') 'unparsed writer output not healthy'
$hostState=[pscustomobject]@{Machine='fixture';Build=26100;UBR=1;Managed='NoMarkersDetected';PolicyScopes=[pscustomobject]@{Services='Clear'}}
$opts=[pscustomobject]@{Mode='Repair';Target=@();Deep=$false;Offline=$false;ReadOnly=$false;PreserveIssue=@('service.Fixture')}
$definition=[pscustomobject]@{Id='fixture.start';Module='Services';Version=1;Risk='runtime';Deep=$false;Online=$false;Requires=@()}
$row=New-TevaObservation 'service.Fixture' 'Fault' 'fixture' 'broken' @('fixture.start') 'Runtime';$row|Add-Member NoteProperty Module Services
$plan=@(Get-TevaPlan $hostState @($row) @($definition) $opts @{} @{})
Assert-RC8 ($plan.Count -eq 1 -and $plan[0].Disposition -eq 'ConfigurationPreserved' -and $row.State -eq 'Fault') 'declaration blocks ordinary repair without hiding fault'
$opts.PreserveIssue=@();$plan=@(Get-TevaPlan $hostState @($row) @($definition) $opts @{} @{})
Assert-RC8 ($plan[0].Disposition -eq 'Ready') 'no declaration does not add a blocker'
$ctx=[pscustomobject]@{Options=[pscustomobject]@{Target=@('Storage')};AdvisoryCursor=0}
$evidence=[pscustomobject]@{Counts=@([pscustomobject]@{Category='Storage';Provider='Fixture';Id=1});Details=@()}
$advisory=Invoke-TevaAdvisoryInvestigations $ctx $evidence @() {param($c,$op,$family,$timeout,$inputRows,$method) if($op -ne 'Advisory' -or $method){throw 'Not read-only'};[pscustomobject]@{Ok=$true;Value=@([pscustomobject]@{Check='backup.fixture';Outcome='Observed';Fact='fixture';Limit='not a repair'})}}
Assert-RC8 ($advisory.Started -eq 3 -and ($advisory.Results.Family -join '|') -eq 'Backup|BackupIntent|BackupWriters') 'adaptive distinct backup follow-ups'
$ctx.Options.Target=@('DNS');$excluded=Invoke-TevaAdvisoryInvestigations $ctx $evidence @() {throw 'Unexpected transport'}
Assert-RC8 ($excluded.Started -eq 0 -and $excluded.Results[0].State -eq 'OutsideTarget') 'adaptive scope preserved'
Write-Host "RC8 assertions: $script:passed passed; fixture-only, not live Windows qualification."
