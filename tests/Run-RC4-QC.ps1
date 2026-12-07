#requires -Version 5.1
# Pure fixtures: load actual helper definitions without executing the launcher or COM enumeration.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root/core/Common.psm1" -Force
Import-Module "$root/core/Planner.psm1" -Force
Import-Module "$root/core/Reporting.psm1" -Force
Import-Module "$root/core/Guidance.psm1" -Force
$script:passed=0
function Assert-RC4([bool]$Condition,[string]$Name){if(-not $Condition){throw "FAIL $Name"};$script:passed++;Write-Host "PASS $Name"}
function Assert-RC4Throws([scriptblock]$Body,[string]$Name){$caught=$false;try{& $Body|Out-Null}catch{$caught=$true};Assert-RC4 $caught $Name}
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Invoke-TEVA.ps1'),[ref]$tokens,[ref]$errors)
Assert-RC4 ($errors.Count -eq 0) 'launcher native parse'
$mode=@($ast.ParamBlock.Parameters|Where-Object {$_.Name.VariablePath.UserPath -eq 'Mode'})
Assert-RC4 ($mode.Count -eq 1 -and $mode[0].DefaultValue.Value -eq 'Diagnostics') 'actual launcher default is Diagnostics'
$fn=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Resolve-TevaRunAuthorization'},$false))
Assert-RC4 ($fn.Count -eq 1) 'actual authorization function found'
. ([scriptblock]::Create($fn[0].Extent.Text))
foreach($m in @('Diagnostics','Verify','Recovery','VerifyRelease')){
    $a=Resolve-TevaRunAuthorization $m $false $false ''
    Assert-RC4 ($a.ReadOnly -and -not $a.Active -and -not $a.Deep -and -not $a.RollbackAuthorized) "$m has no ordinary repair authorization"
    Assert-RC4Throws {Resolve-TevaRunAuthorization $m $false $true ''} "$m cannot authorize deep methods"
}
foreach($m in @('Repair','TargetedRepair','Resume')){
    $a=Resolve-TevaRunAuthorization $m $false $false ''
    Assert-RC4 ($a.Active -and -not $a.ReadOnly -and -not $a.Deep) "$m standard by default"
    $a=Resolve-TevaRunAuthorization $m $false $true ''
    Assert-RC4 ($a.Active -and $a.Deep) "$m explicit deep opt-in"
    $a=Resolve-TevaRunAuthorization $m $true $false ''
    Assert-RC4 ($a.Active -and -not $a.Deep) "$m conservative"
    Assert-RC4Throws {Resolve-TevaRunAuthorization $m $true $true ''} "$m rejects conflicting flags"
}
$a=Resolve-TevaRunAuthorization 'DeepRepair' $false $false ''
Assert-RC4 ($a.Active -and $a.Deep -and -not $a.ReadOnly) 'DeepRepair explicitly enables deep'
Assert-RC4Throws {Resolve-TevaRunAuthorization 'DeepRepair' $true $false ''} 'DeepRepair conflicts with Conservative'
Assert-RC4Throws {Resolve-TevaRunAuthorization 'Diagnostics' $false $false ('a'*64)} 'diagnostics rejects rollback key'
Assert-RC4Throws {Resolve-TevaRunAuthorization 'Recovery' $false $false 'invalid'} 'invalid rollback key rejected'
$a=Resolve-TevaRunAuthorization 'Recovery' $false $false ('a'*64)
Assert-RC4 ($a.RollbackAuthorized -and $a.ReadOnly -and -not $a.Deep -and $a.Reconcile) 'Recovery allows only explicit keyed rollback'
Assert-RC4 (-not (Resolve-TevaRunAuthorization 'Diagnostics' $false $false '').Reconcile) 'default diagnostics does not reconcile journal'
Assert-RC4 ((Resolve-TevaRunAuthorization 'Verify' $false $false '').Reconcile) 'Verify reconciles journal'
# Exercise actual planner with derived authorization, including durable retry suppression.
$h=[pscustomobject]@{Machine='fixture';Build=26100;UBR=1}
$row=New-TevaObservation 'fixture.one' 'Fault' 'fixture' 'stable' @('one','two');$row|Add-Member NoteProperty Module Fixture
$defs=@([pscustomobject]@{Id='one';Module='Fixture';Version=1;Risk='runtime';Deep=$false;Online=$false;Requires=@()},[pscustomobject]@{Id='two';Module='Fixture';Version=1;Risk='runtime';Deep=$true;Online=$false;Requires=@()})
foreach($m in @('Diagnostics','Repair','DeepRepair')){
    $a=Resolve-TevaRunAuthorization $m $false $false ''
    $opt=[pscustomobject]@{Mode=$m;Target=@();ReadOnly=$a.ReadOnly;Deep=$a.Deep;Offline=$true}
    $plan=@(Get-TevaPlan $h @($row) $defs $opt @{} @{})
    $expected=@{Diagnostics=0;Repair=1;DeepRepair=2}[$m]
    Assert-RC4 (@($plan|Where-Object Disposition -eq 'Ready').Count -eq $expected) "$m planner eligibility"
}
$key=Get-TevaAttemptKey $h $row $defs[1];$ledger=@{};$ledger[$key]=[pscustomobject]@{Issue=$row.Id;Method='two';State='Failed'}
$plan=@(Get-TevaPlan $h @($row) $defs $opt $ledger @{})
Assert-RC4 ((@($plan|Where-Object Method -eq 'two')[0]).Disposition -eq 'PreviouslyAttempted') 'deep authorization does not override failed-attempt journal'
# Parse and execute the actual task observation helper, not real scheduled tasks.
$tokens=$null;$errors=$null
$taskAst=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'modules/Tasks.psm1'),[ref]$tokens,[ref]$errors)
Assert-RC4 ($errors.Count -eq 0) 'task module native parse'
$fn=@($taskAst.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-TevaTaskInventoryObservation'},$false))
Assert-RC4 ($fn.Count -eq 1) 'actual inventory helper found'
. ([scriptblock]::Create($fn[0].Extent.Text))
foreach($count in @(0,1,1999,2000,2001)){
    $o=New-TevaTaskInventoryObservation $count 2000;$o|Add-Member NoteProperty Module Tasks
    $cov=Get-TevaTaskCoverage @($o)
    $state=if($count -ge 2000){'Unknown'}else{'Healthy'}
    $status=if($count -ge 2000){'Capped'}else{'CompleteWithinBound'}
    Assert-RC4 ($o.State -eq $state -and $o.Methods.Count -eq 0 -and $o.Fingerprint -match '^[a-f0-9]{64}$') "task inventory classification $count"
    Assert-RC4 ($cov.Status -eq $status -and $cov.Enumerated -eq $count -and $cov.Limit -eq 2000) "task coverage $count"
    Assert-RC4 (@(Get-TevaPassingChecks @($o)).Count -eq [int]($count -lt 2000)) "capped inventory not counted as passing $count"
    if($count -ge 2000){
        $report=[pscustomobject]@{Incidents=@(Get-TevaIncidentSummary @($o));Final=@($o);RemainingPlan=@();Pending=@()}
        $advice=@(Get-TevaRecommendations $report @{} 26100)
        Assert-RC4 ($advice.Count -eq 1 -and $advice[0].Priority -eq 'EvidenceNeeded' -and $advice[0].NextStep -match 'incomplete') 'capped inventory gets evidence-only advice'
    }
}
Assert-RC4 ((Get-TevaTaskCoverage @()).Status -eq 'Unavailable') 'unavailable inventory not complete'
Write-Host "RC4 fixtures: $script:passed passed; no Windows repair performed."
