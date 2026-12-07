#requires -Version 5.1
# Development fixtures, not executed in the release generation environment.
# No Windows repairs. Only unique temporary files and simulated observations.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root/core/Common.psm1" -Force
Import-Module "$root/core/Planner.psm1" -Force
Import-Module "$root/core/Engine.psm1" -Force
function Assert-Review($Condition,[string]$Name){if(-not $Condition){throw "Review fixture failed: $Name"};Write-Host "PASS $Name"}
$hostFixture=[pscustomobject]@{Machine='fixture';Build=19045;UBR=1}
$row=New-TevaObservation 'fixture.test' 'Fault' 'fixture' 'stable' @('fixture.action');$row|Add-Member NoteProperty Module Fixture
$d=[pscustomobject]@{Id='fixture.action';Module='Fixture';Version=1;Risk='runtime';Online=$false;Deep=$false;Requires=@()}
$options=[pscustomobject]@{Target=@();ReadOnly=$false;Offline=$false;Deep=$true}
$key=Get-TevaAttemptKey $hostFixture $row $d
foreach($status in @('Verified','ObservedHealthy','Mitigated','RolledBack','Failed','Skipped')){
    $entry=[pscustomobject]@{Issue=$row.Id;State=$status;Method=$d.Id;Fingerprint=$row.Fingerprint}
    $ledger=@{};$ledger[$key]=$entry
    $actual=@(Get-TevaPlan $hostFixture @($row) @($d) $options $ledger @{})
    $expected=if($status -eq 'Skipped'){'Ready'}else{'PreviouslyAttempted'}
    Assert-Review ($actual.Count -eq 1 -and $actual[0].Disposition -eq $expected) "exact key: $status"
}
$hostFixture.UBR=2
Assert-Review ((Get-TevaAttemptKey $hostFixture $row $d) -ne $key) 'UBR changes attempt key'
foreach($status in @('Pending','Interrupted','RebootPending','VerificationUnknown','RollbackPending','RollbackConflict')){
    $ledger=@{};$ledger[$key]=[pscustomobject]@{Issue=$row.Id;State=$status;Method=$d.Id}
    $actual=@(Get-TevaPlan $hostFixture @($row) @($d) $options $ledger @{})
    Assert-Review ($actual.Count -eq 1 -and $actual[0].Disposition -eq 'ReconcileRequired') "unresolved state: $status"
}
Assert-Review ((ConvertTo-TevaArg '') -ceq '""') 'empty native argument'
Assert-Review ((ConvertTo-TevaArg 'a"b') -ceq '"a\"b"') 'embedded quote'
Assert-Review ((ConvertTo-TevaArg 'C:\a b\') -ceq '"C:\a b\\"') 'trailing backslash'
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('teva-review-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($tmp)|Out-Null
try{
    $path=Join-Path $tmp 'fixture.json'
    foreach($n in @(0,1,3)){
        $items=@(for($i=0;$i -lt $n;$i++){[pscustomobject]@{Index=$i}})
        Write-TevaJson $path $items
        $read=@(Read-TevaJson $path)
        Assert-Review ($read.Count -eq $n) "top-level JSON array cardinality $n"
    }
    Write-TevaJson $path @{When='2026-12-07T00:00:00Z'}
    $value=Read-TevaJson $path
    Assert-Review (([datetime]$value.When).ToUniversalTime() -eq [datetime]::new(2026,12,7,0,0,0,[DateTimeKind]::Utc)) 'ISO timestamp comparison'
    $ledgerFixture=Join-Path $tmp 'ledger';[IO.Directory]::CreateDirectory($ledgerFixture)|Out-Null
    $bad=Join-Path $ledgerFixture (('a'*64)+'.json')
    [IO.File]::WriteAllText($bad,'{invalid')
    $failed=$false;try{Read-TevaLedger $ledgerFixture 'fixture'|Out-Null}catch{$failed=$true}
    Assert-Review $failed 'invalid journal refuses to proceed'
}finally{Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue}
# Characterize the documented report-only hint filtering, without querying event logs.
$hint=Get-TevaEventHints ([pscustomobject]@{Status='Sampled';FolderHints=@('Desktop','Other','Desktop');SearchCorrupt=$false})
Assert-Review ($hint.FolderHints.Count -eq 1 -and $hint.FolderHints[0] -eq 'Desktop') 'hint allowlist and deduplication'
Write-Host 'Review fixtures passed; no Windows repair tested.'
