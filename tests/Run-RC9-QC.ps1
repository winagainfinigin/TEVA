#requires -Version 5.1
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module "$root/core/Common.psm1" -Force
Import-Module "$root/core/DiagnosticDepth.psm1" -Force
Import-Module "$root/core/Reporting.psm1" -Force
Import-Module "$root/core/Guidance.psm1" -Force
Import-Module "$root/core/Planner.psm1" -Force
$script:passed=0
function Assert-RC9($Condition,[string]$Name){if(-not $Condition){throw "FAIL $Name"};$script:passed++;Write-Host "PASS $Name"}
function New-RC9Fixture([uint32]$Mask=0,[uint32]$Request=0,[bool]$Ready=$true,[bool]$Attestation=$true,[string]$FailMethod='', [uint32]$PreviousRequest=0,[uint32]$PreviousResponse=0){
    $query={param($method)
        if($method -eq $FailMethod){throw 'fixture access denied'}
        switch($method){
            'IsReady'{[pscustomobject]@{ReturnValue=0;IsReady=$Ready}}
            'IsReadyInformation'{[pscustomobject]@{ReturnValue=0;IsReady=$Ready;Information=$Mask}}
            'GetPhysicalPresenceRequest'{[pscustomobject]@{ReturnValue=0;Request=$Request}}
            'GetPhysicalPresenceResponse'{[pscustomobject]@{ReturnValue=0;Request=$PreviousRequest;Response=$PreviousResponse}}
            'GetPhysicalPresenceTransition'{[pscustomobject]@{ReturnValue=0;Transition=2}}
            default{throw 'Unexpected TPM method'}
        }
    }.GetNewClosure()
    $tool={ [pscustomobject]@{Code=0;Timeout=$false;Output="-Ready For Attestation: $Attestation`r`n-Is Capable For Attestation: $Attestation"} }.GetNewClosure()
    Get-TevaTpmEvidence $query $tool
}
$tpm=[pscustomobject]@{TpmPresent=$true;TpmReady=$true;TpmOwned=$true;LockedOut=$false;RestartPending=$true}
$e=New-RC9Fixture
$discrepancy=Get-TevaTpmRestartRow $tpm $e
Assert-RC9 ($discrepancy.State -eq 'Unknown' -and $discrepancy.Data.Classification -eq 'InconclusiveStatusDiscrepancy') 'all required evidence passes; marker inconclusive'
Assert-RC9 ($e.Request.Request -eq 0 -and $e.Transition.Status -eq 'NotApplicable' -and $e.Attestation.Ready -eq $true) 'zero request is explicit, transition unnecessary'
$tpm.RestartPending=$false;$clear=Get-TevaTpmRestartRow $tpm $e
Assert-RC9 ($clear.State -eq 'Healthy' -and $clear.Data.Classification -eq 'NoRestartRequirementReported') 'clear marker only'
$tpm.RestartPending=$true
$restart=Get-TevaTpmRestartRow $tpm (New-RC9Fixture -Mask 4)
Assert-RC9 ($restart.State -eq 'Blocked' -and $restart.Data.Classification -eq 'ConfirmedRestartRequirement' -and 'INFORMATION_REBOOT' -in $restart.Data.Evidence.Flags) 'independent reboot bit'
$shutdown=Get-TevaTpmRestartRow $tpm (New-RC9Fixture -Mask 2)
Assert-RC9 ($shutdown.Data.Classification -eq 'ConfirmedRestartRequirement' -and 'INFORMATION_SHUTDOWN' -in $shutdown.Data.Evidence.Flags) 'independent shutdown bit'
$pending=Get-TevaTpmRestartRow $tpm (New-RC9Fixture -Mask 4 -Request 5)
Assert-RC9 ($pending.State -eq 'Blocked' -and $pending.Data.Classification -eq 'PendingPhysicalPresenceOperation' -and $pending.Data.Evidence.RequestName -eq 'Clear') 'clear request takes precedence over restart'
$unknown=Get-TevaTpmRestartRow $tpm (New-RC9Fixture -Request 999)
Assert-RC9 ($unknown.State -eq 'Blocked' -and $unknown.Data.Evidence.RequestName -eq 'UnknownOperation') 'unknown operation cannot be treated as absent'
$force=Get-TevaTpmRestartRow $tpm (New-RC9Fixture -Mask 12)
Assert-RC9 ($force.Data.Classification -eq 'PhysicalPresencePrerequisite') 'force-clear readiness flag takes precedence'
$oldResponse=Get-TevaTpmRestartRow $tpm (New-RC9Fixture -PreviousRequest 5 -PreviousResponse 0)
Assert-RC9 ($oldResponse.Data.Classification -eq 'InconclusiveStatusDiscrepancy') 'historical response never implies pending request'
$tpm.TpmReady=$false;$fault=Get-TevaTpmRestartRow $tpm (New-RC9Fixture -Ready $false)
Assert-RC9 ($fault.State -eq 'Fault' -and $fault.Data.Classification -eq 'ConfirmedScopedReadinessFailure' -and -not $fault.Methods.Count) 'corroborated scoped not-ready, no repair method'
$tpm.TpmReady=$true
$att=Get-TevaTpmRestartRow $tpm (New-RC9Fixture -Attestation $false)
Assert-RC9 ($att.State -eq 'Unknown' -and $att.Data.Classification -eq 'AttestationReadinessLimitation') 'attestation capability/readiness limitation'
$missing=Get-TevaTpmRestartRow $tpm (New-RC9Fixture -FailMethod 'GetPhysicalPresenceRequest')
Assert-RC9 ($missing.State -eq 'Unknown' -and $missing.Data.Classification -eq 'InsufficientDiagnosticEvidence' -and $missing.Data.Evidence.Ready.Status -eq 'Sampled') 'access error does not discard other evidence or mean no request'
$bad=Get-TevaTpmEvidence {param($m) [pscustomobject]@{ReturnValue=7;IsReady=$true;Information=0;Request=0}} { [pscustomobject]@{Code=-1;Timeout=$true;Output=''} }
Assert-RC9 ($bad.Request.Status -eq 'Failed' -and $null -eq $bad.Request.Request -and $bad.Attestation.Status -eq 'Timeout') 'nonzero method return and timeout fail closed'
$bad=Get-TevaTpmEvidence {param($m) [pscustomobject]@{ReturnValue=0;IsReady=$true}} {throw 'fixture missing executable'}
Assert-RC9 ($bad.Request.Status -eq 'InvalidResult' -and $null -eq $bad.Request.Request -and $bad.Attestation.Status -eq 'QueryUnavailable') 'missing fields are not converted to zero; missing tool limited'
$localized=ConvertTo-TevaTpmAttestation ([pscustomobject]@{Code=0;Timeout=$false;Output='Localized diagnostic output'})
Assert-RC9 ($localized.Status -eq 'UnavailableOrLocalized' -and $null -eq $localized.Ready) 'localized output not guessed'
$duplicate=ConvertTo-TevaTpmAttestation ([pscustomobject]@{Code=0;Timeout=$false;Output="Ready For Attestation: True`nReady For Attestation: False`nIs Capable For Attestation: True"})
Assert-RC9 ($duplicate.Status -eq 'UnavailableOrLocalized') 'duplicate attestation values not trusted'
$unknownMask=Get-TevaTpmRestartRow $tpm (New-RC9Fixture -Mask 1)
Assert-RC9 ($unknownMask.Data.Classification -eq 'InsufficientDiagnosticEvidence' -and 'UNKNOWN_INFORMATION_BITS' -in $unknownMask.Data.Evidence.Flags) 'unknown information bits prevent discrepancy qualification'
$absent=Get-TevaTpmRestartRow ([pscustomobject]@{TpmPresent=$false})
Assert-RC9 ($absent.State -eq 'Preserved') 'absent TPM is not a fault'
$old=[pscustomobject]@{Machine='fixture';Build=26100;UBR=1;BootIdentity='2024-01-01T01:00:00Z'}
$new=[pscustomobject]@{Machine='fixture';Build=26100;UBR=1;BootIdentity='2024-01-01T02:00:00Z'}
Assert-RC9 ((Get-TevaTpmBootAssessment $old $new $discrepancy $discrepancy) -match 'InconclusiveDiscrepancyPersisted') 'discrepancy survives boot without fault promotion'
Assert-RC9 ((Get-TevaTpmBootAssessment $old $new $pending $pending) -match 'PendingOperationStillReported') 'same request after boot'
Assert-RC9 ((Get-TevaTpmBootAssessment $old $new $pending $oldResponse) -match 'MatchingNewSuccessfulResponse_CompletionCandidate') 'new response matches disappearing pending request, candidate only'
Assert-RC9 ((Get-TevaTpmBootAssessment $old $new $discrepancy $fault) -match 'ReadinessChanged') 'readiness change across boot'
Assert-RC9 ((Get-TevaTpmBootAssessment $old $old $pending $clear) -eq 'SameBoot_NoRestartVerification') 'same boot not reconciliation'
$new.UBR=2;Assert-RC9 ((Get-TevaTpmBootAssessment $old $new $pending $clear) -eq 'HistoricalIdentityChanged') 'changed build revision rejected'
$new.UBR=1;$new.Machine='other';Assert-RC9 ((Get-TevaTpmBootAssessment $old $new $pending $clear) -eq 'HistoricalIdentityChanged') 'different machine rejected'
foreach($row in @($discrepancy,$restart,$shutdown,$pending,$unknown,$force,$fault,$att,$missing,$unknownMask)){
    $row|Add-Member NoteProperty Module Platform -Force
    $incident=@(Get-TevaIncidentSummary @($row))
    Assert-RC9 ($incident.Count -eq 1 -and $incident[0].Classification -eq $row.Data.Classification) "report classification $($row.Data.Classification)"
    $report=[pscustomobject]@{Incidents=$incident;Final=@($row);RemainingPlan=@();Pending=@()}
    $guidance=@(Get-TevaRecommendations $report @{} 26100)
    Assert-RC9 ($guidance.Count -eq 1 -and $guidance[0].Avoid -match 'clear TPM') "safe guidance $($row.Data.Classification)"
    if($row.Data.Classification -in @('PendingPhysicalPresenceOperation','PhysicalPresencePrerequisite','InsufficientDiagnosticEvidence')){Assert-RC9 ($guidance[0].NextStep -notmatch 'perform a normal restart') 'no routine restart instruction'}
    $opts=[pscustomobject]@{Target=@();Mode='Repair';ReadOnly=$false;Deep=$true;Offline=$false}
    $plan=@(Get-TevaPlan $old @($row) @() $opts @{} @{})
    Assert-RC9 ($plan.Count -eq 1 -and $plan[0].Disposition -ne 'Ready' -and -not $plan[0].Method) "no eligible repair $($row.Data.Classification)"
}
Write-Host "RC9 assertions: $script:passed passed; fixture-only, not live Windows qualification."
