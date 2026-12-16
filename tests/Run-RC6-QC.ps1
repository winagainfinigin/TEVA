#requires -Version 5.1
[CmdletBinding()]param()
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
foreach($name in @('Common','Planner','Engine','Recovery','Reporting','Retention','History')){Import-Module "$root/core/$name.psm1" -Force}
$script:passed=0
function Assert-RC6($Condition,[string]$Name){if(-not $Condition){throw "FAIL $Name"};$script:passed++;Write-Host "PASS $Name"}
function Assert-RC6Throws([scriptblock]$Code,[string]$Name){$failed=$false;try{& $Code|Out-Null}catch{$failed=$true};Assert-RC6 $failed $Name}
function Read-RC6Source([string]$Relative){[IO.File]::ReadAllText((Join-Path $root $Relative))}
function Get-RC6Function([string]$Relative,[string]$Name){
    $tokens=$null;$errors=$null
    $ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $Relative),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'Fixture source does not parse'}
    $fn=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name},$false))
    if($fn.Count -ne 1){throw 'Fixture helper not found uniquely'}
    [scriptblock]::Create($fn[0].Extent.Text)
}
$h=[pscustomobject]@{Machine='fixture-machine';Build=26100;UBR=100;User='fixture-user';Managed='NoMarkersDetected';PolicyScopes=[pscustomobject]@{WMI='Clear';WindowsUpdate='Clear';Services='Clear'}}
$opts=[pscustomobject]@{Mode='DeepRepair';Target=@();ReadOnly=$false;Offline=$false;Deep=$true}
$row=New-TevaObservation 'fixture.one' 'Fault' 'fixture' 'broken' @('fixture.repair');$row|Add-Member NoteProperty Module Fixture
$def=[pscustomobject]@{Id='fixture.repair';Module='Fixture';Version=1;Risk='runtime';Online=$false;Deep=$false;Requires=@()}
# F01: append-only effective journal state and conservative servicing gate (simulated records only).
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('teva-rc6-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($tmp)|Out-Null
try{
    $key='a'*64;$journal=Join-Path $tmp ($key+'.json');$annotation=Join-Path $tmp ($key+'.resolution')
    $entry=[pscustomobject]@{Schema=1;Key=$key;Machine=$h.Machine;Build=$h.Build;UBR=$h.UBR;User=$h.User;Issue='wu.store';Module='WindowsUpdate';Method='wu.datastore-rebuild';State='RollbackConflict';Reason='fixture';Fingerprint=('b'*64)}
    Write-TevaJson $journal $entry
    $digest=(Get-FileHash -LiteralPath $journal -Algorithm SHA256).Hash.ToLowerInvariant()
    $riskRow=New-TevaObservation 'wmi.repository' 'Fault' 'fixture' 'broken' @('wmi.salvage');$riskRow|Add-Member NoteProperty Module WMI
    $riskDef=[pscustomobject]@{Id='wmi.salvage';Module='WMI';Version=1;Risk='nontransactional';Online=$false;Deep=$true;Requires=@()}
    $ledger=Read-TevaLedger $tmp $h.Machine
    Assert-RC6 ((@(Get-TevaPlan $h @($riskRow) @($riskDef) $opts $ledger @{}))[0].Disposition -eq 'ServicingReconcileRequired') 'F01 unresolved servicing record gates nontransactional method'
    $a=[pscustomobject]@{Schema=1;Key=$key;Machine=$h.Machine;Build=$h.Build;UBR=$h.UBR;User=$h.User;RecordHash=$digest;FromState='RollbackConflict';Method=$entry.Method;Outcome='DatastoreHealthyOriginalPreserved';ReviewedUtc='2026-12-08T00:00:00Z';ReviewRun='20261208-000000-abcdef12'}
    Assert-RC6 (Test-TevaResolutionAnnotation $entry $a $digest) 'F01 matching annotation contract'
    Assert-RC6 (-not (Test-TevaResolutionAnnotation $entry $a ('c'*64))) 'F01 original byte change refused'
    $a.Outcome='Arbitrary';Assert-RC6 (-not (Test-TevaResolutionAnnotation $entry $a $digest)) 'F01 arbitrary outcome refused';$a.Outcome='DatastoreHealthyOriginalPreserved'
    Write-TevaJson $annotation $a -CreateOnly
    Assert-RC6Throws {Write-TevaJson $annotation $a -CreateOnly} 'F01 annotation cannot overwrite'
    $resolved=Read-TevaLedger $tmp $h.Machine
    Assert-RC6 ($resolved[$key].State -eq 'ObservedHealthy' -and $resolved[$key].OriginalState -eq 'RollbackConflict' -and (Get-FileHash -LiteralPath $journal -Algorithm SHA256).Hash -ieq $digest) 'F01 effective state without rewriting original'
    Assert-RC6 ((@(Get-TevaPlan $h @($riskRow) @($riskDef) $opts $resolved @{}))[0].Disposition -eq 'Ready') 'F01 only reviewed conflict no longer gates independent method'
    Assert-RC6Throws {Save-TevaEntry $resolved $tmp $entry} 'F01 annotated original immutable'
    $a.UBR=999;Write-TevaJson $annotation $a
    Assert-RC6Throws {Read-TevaLedger $tmp $h.Machine} 'F01 annotation build revision mismatch refused'
    # F04: actual isolated worker malformed-request path, not a repair operation.
    if($env:OS -eq 'Windows_NT'){
        $exe=(Get-Process -Id $PID).Path;$request=Join-Path $tmp 'bad-request.json';$response=Join-Path $tmp 'failure.json'
        [IO.File]::WriteAllText($request,'{invalid-json-fixture-secret')
        & $exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'core/Worker.ps1') -RequestPath $request -ResponsePath $response
        Assert-RC6 ($LASTEXITCODE -eq 2) 'F04 malformed worker request fails'
        $failure=Read-TevaJson $response
        Assert-RC6 (-not $failure.Ok -and $failure.Stage -eq 'Request' -and [IO.File]::ReadAllText($response) -notmatch 'invalid-json-fixture-secret') 'F04 fixed stage without request contents'
    }
}finally{Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue}
$worker=Read-RC6Source 'core/Worker.ps1';$engine=Read-RC6Source 'core/Engine.psm1'
Assert-RC6 ($worker.Contains('Stage=$stage;ErrorCode=') -and $engine.Contains('$v.Stage -in @(')) 'F04 stage allowlist source contract'
# F02: primary ordering independent of input order; all applicable reasons retained.
Assert-RC6 ((Get-TevaDisposition @('AlreadyAttemptedThisRun','ReadOnly','DependencyUnverified')) -eq 'ReadOnly' -and (Get-TevaDisposition @('DependencyUnverified','ReadOnly','AlreadyAttemptedThisRun')) -eq 'ReadOnly') 'F02 explicit order independent precedence'
$opts.ReadOnly=$true;$opts.Offline=$true;$def.Online=$true;$def.Requires=@('dependency.missing');$used=@{'fixture.one|fixture.repair'=$true}
$p=@(Get-TevaPlan $h @($row) @($def) $opts @{} $used)[0]
Assert-RC6 ($p.Disposition -eq 'ReadOnly' -and $p.Blockers.Count -eq 4 -and 'Offline' -in $p.Blockers -and 'DependencyUnverified' -in $p.Blockers -and 'AlreadyAttemptedThisRun' -in $p.Blockers) 'F02 preserve all reasons'
$opts.ReadOnly=$false;$opts.Offline=$false;$def.Online=$false;$def.Requires=@()
# F03: invalid issue does not suppress independent valid candidate.
$bad=New-TevaObservation 'fixture.bad' 'Fault' 'fixture' 'bad' @('fixture.unknown','fixture.repair');$bad|Add-Member NoteProperty Module Fixture
$p=@(Get-TevaPlan $h @($bad,$row) @($def) $opts @{} @{})
Assert-RC6 ($p.Count -eq 2 -and $p[0].Disposition -eq 'UnknownOrDuplicateMethod' -and $p[1].Disposition -eq 'Ready') 'F03 unknown method isolated'
Assert-RC6 ((@(Get-TevaPlan $h @($row) @($def,$def) $opts @{} @{}))[0].Disposition -eq 'UnknownOrDuplicateMethod') 'F03 duplicate definition blocked'
# F05/F12: same issue is not the same target (including different user or volume).
$app=New-TevaObservation 'appx.fixture' 'Healthy' 'fixture' '' @() 'Configuration' @{FullName='Fixture_1.0_x64'};$app|Add-Member NoteProperty Module AppxStore
$e=[pscustomobject]@{Issue=$app.Id;Module=$app.Module;Machine=$h.Machine;Build=$h.Build;UBR=$h.UBR;TargetIdentity=(Get-TevaTargetIdentity $app $h)}
Assert-RC6 (Test-TevaSameAttemptTarget $e $app $h) 'F05 F12 same AppX target matches'
$h.User='different-user';Assert-RC6 (-not (Test-TevaSameAttemptTarget $e $app $h)) 'F05 F12 changed user rejected';$h.User='fixture-user'
$app.Data.FullName='Fixture_2.0_x64';Assert-RC6 (-not (Test-TevaSameAttemptTarget $e $app $h)) 'F05 F12 changed package rejected'
$vol=New-TevaObservation 'storage.volume.F' 'Healthy' 'fixture' '' @() 'Configuration' @{VolumeIdentity='volume-one'};$vol|Add-Member NoteProperty Module Storage
$e.Module=$vol.Module;$e.Issue=$vol.Id;$e.TargetIdentity=Get-TevaTargetIdentity $vol $h
$vol.Data.VolumeIdentity='volume-two';Assert-RC6 (-not (Test-TevaSameAttemptTarget $e $vol $h)) 'F05 F12 reused drive letter rejected'
$vol.Data.VolumeIdentity='volume-one';$h.UBR=101;Assert-RC6 (-not (Test-TevaSameAttemptTarget $e $vol $h)) 'F05 F12 changed OS revision rejected';$h.UBR=100
Assert-RC6 ($engine.Contains('Test-TevaCurrentAttemptTarget') -and $engine.Contains('matching target;')) 'F05 F12 reconciliation and history source contracts'
# F06: original host identity is separate from current-worker identity.
$historical=[pscustomobject]@{Machine=$h.Machine;Build=$h.Build;UBR=$h.UBR;User=$h.User}
$e=[pscustomobject]@{Machine=$h.Machine;Build=$h.Build;UBR=$h.UBR;User=$h.User}
Assert-RC6 (Test-TevaHistoricalIdentity $e $historical $h) 'F06 matching historical host'
$h.Build=26200;Assert-RC6 (-not (Test-TevaHistoricalIdentity $e $historical $h)) 'F06 build change refuses historical rollback';$h.Build=26100
Assert-RC6 ($worker.Contains('Test-TevaHistoricalHost $q.Context $q.Observation') -and $engine.Contains('Test-TevaHistoricalHost $ctx $entry')) 'F06 historical rollback gates in both caller and worker'
# F07: dependency health, unique identity and exact fingerprint required.
$dep=New-TevaObservation 'service.Winmgmt' 'Healthy' 'fixture' 'identity';$dep|Add-Member NoteProperty Module Services
$expected=@([pscustomobject]@{Id=$dep.Id;Module='Services';Fingerprint=$dep.Fingerprint})
Assert-RC6 (Test-TevaDependencyEvidence $expected @($dep) $dep.Id 'Services') 'F07 unchanged live dependency accepted'
Assert-RC6 (-not (Test-TevaDependencyEvidence $expected @($dep,$dep) $dep.Id 'Services')) 'F07 duplicate dependency rejected'
$dep.State='Fault';Assert-RC6 (-not (Test-TevaDependencyEvidence $expected @($dep) $dep.Id 'Services')) 'F07 unhealthy dependency rejected';$dep.State='Healthy'
$dep.Fingerprint='d'*64;Assert-RC6 (-not (Test-TevaDependencyEvidence $expected @($dep) $dep.Id 'Services')) 'F07 changed dependency rejected'
Assert-RC6 ($worker.Contains('Test-TevaDependencyEvidence $q.Observation.RequiredEvidence') -and $worker.IndexOf("`$stage='Dependencies'") -lt $worker.IndexOf("`$stage='Mutation'")) 'F07 live worker source gate precedes mutation'
# F08: exercise service predicate with module-local stubs, never touch Windows services.
$wuaFn=Get-RC6Function 'modules/WindowsUpdate.psm1' 'Test-TevaWuaServiceIdentity'
$checks=& {
    . $wuaFn
    function Get-TevaService {param($Name) [pscustomobject]@{Identity='fixture-service'}}
    function Test-TevaServiceImage {param($Service) $true}
    @((Test-TevaWuaServiceIdentity 'fixture-service'),(Test-TevaWuaServiceIdentity 'wrong-service'),(Test-TevaWuaServiceIdentity ''))
}
Assert-RC6 ($checks.Count -eq 3 -and $checks[0] -and -not $checks[1] -and -not $checks[2]) 'F08 identity predicate accepts only matching service'
$wus=Read-RC6Source 'modules/WindowsUpdate.psm1'
Assert-RC6 ([regex]::Matches($wus,'Test-TevaWuaServiceIdentity \$record\.ServiceIdentity').Count -ge 7) 'F08 service rechecks at mutation boundaries (source contract)'
# F09: historical signal cannot qualify a reset alone (stubbed queries, no index access).
$searchFn=Get-RC6Function 'modules/Search.psm1' 'Get-TevaObservation'
$result=@(& {
    . $searchFn
    function Get-TevaService {param($Name) [pscustomobject]@{Status='Running'}}
    function Test-SearchQuery {[pscustomobject]@{Ok=$false;Corrupt=$false;Code=5}}
    function Start-Sleep {param($Seconds)}
    Get-TevaObservation ([pscustomobject]@{Events=[pscustomobject]@{SearchCorrupt=$true};Options=[pscustomobject]@{AllowSearchCatalogReset=$true}})
})
Assert-RC6 ($result.Count -eq 1 -and $result[0].State -eq 'Unknown' -and -not $result[0].Methods.Count) 'F09 historical corruption alone cannot qualify reset'
# F10/F11: deterministic redaction and default-on report including pending details.
$privateLine='fixture-person | C:\Users\fixture-person\data.txt | \\fixture-host\share\data | fixture@example.test | S-1-5-21-1-2-3-4 | password=fixture-secret | 192.0.2.1 | 2001:db8::1 | code 0x80070005'
$masked=@(Protect-TevaShareText @($privateLine) @('fixture-person','fixture-host')) -join "`n"
Assert-RC6 ($masked -notmatch 'fixture-person|fixture-host|fixture@example|S-1-5-21|fixture-secret|192\.0\.2\.1|2001:db8' -and $masked -match '0x80070005') 'F10 representative private fields masked; code retained'
Assert-RC6 ($masked -ceq (@(Protect-TevaShareText @($privateLine) @('fixture-person','fixture-host')) -join "`n")) 'F10 repeatable redaction'
$report=[pscustomobject]@{Host=$h;Final=@();Pending=@([pscustomobject]@{Key=('e'*64);Issue='wu.store';Method='wu.datastore-rebuild';State='RollbackConflict';Reason='fixture-person requires review'})}
$events=[pscustomobject]@{Status='Skipped';Sampled=0;Unexamined=0;Counts=@()}
$share=@(ConvertTo-TevaShareText @($privateLine) $report $events $null -PrivateValues @('fixture-person','fixture-host')) -join "`n"
Assert-RC6 ($share -match 'Automatic best-effort redaction' -and $share -notmatch 'fixture-person|fixture-secret' -and $share -match 'wu\.store / wu\.datastore-rebuild: RollbackConflict' -and $share -notmatch ('e'*64)) 'F10 F11 default redacted pending method and state without key'
$unredacted=@(ConvertTo-TevaShareText @($privateLine) $report $events $null -NoRedaction) -join "`n"
Assert-RC6 ($unredacted -match 'redaction disabled' -and $unredacted.Contains($privateLine)) 'F10 explicit opt-out preserves selected text'
# F13: cursor rotation for both bounded windows.
$runs=@(1..35|ForEach-Object {[pscustomobject]@{Name=('run-{0:D3}' -f $_)}})
$first=@(Select-TevaRetentionWindow $runs '' 30);$next=@(Select-TevaRetentionWindow $runs $first[-1].Name 30)
Assert-RC6 ($first.Count -eq 30 -and $next[0].Name -eq 'run-031' -and $next[4].Name -eq 'run-035' -and $next[5].Name -eq 'run-001') 'F13 run window visits later directories and wraps'
$temps=@(1..205|ForEach-Object {[pscustomobject]@{Name=('temp-{0:D3}' -f $_)}})
$first=@(Select-TevaRetentionWindow $temps '' 200);$next=@(Select-TevaRetentionWindow $temps $first[-1].Name 200)
Assert-RC6 ($next[0].Name -eq 'temp-201' -and $next[4].Name -eq 'temp-205') 'F13 temp window visits later directories'
$ret=Read-RC6Source 'core/Retention.psm1';Assert-RC6 ($ret.Contains("if(`$all.Count -gt 30){`$r.Status='Partial'}") -and $ret.Contains("if(`$temps.Count -gt 200){`$r.Status='Partial'}")) 'F13 enumeration caps report partial (source contract)'
# F14: qualified MSI candidate projection supplies correlation fields (source contract).
$tasks=Read-RC6Source 'modules/Tasks.psm1';$line=@($tasks -split "`n"|Where-Object {$_ -match '\$data=\[pscustomobject\]@\{TargetHash='})
Assert-RC6 ($line.Count -eq 1 -and $line[0].Contains('TaskPathHash=') -and $line[0].Contains('LastResult=$lastCode.Hex')) 'F14 qualified MSI branch has task event keys'
$taskHash=Get-TevaHash 'fixture-task';$task=New-TevaObservation 'task.fixture' 'Fault' 'fixture' 'identity' @('task.msi-restore') 'Configuration' @{TaskPathHash=$taskHash;LastResult='0x80070002'};$task|Add-Member NoteProperty Module Tasks
$event=[pscustomobject]@{Counts=@([pscustomobject]@{Provider='Microsoft-Windows-TaskScheduler';Id=101;NewestRecord=1;Structured=[pscustomobject]@{SubjectKind='TaskPath';SubjectHash=$taskHash;Code='0x80070002'}})}
$correlation=@(Find-TevaEventComponentCorrelation $event @($task))
Assert-RC6 ($correlation.Count -eq 1 -and $correlation[0].Issue -eq $task.Id -and $correlation[0].CodeMatchesCurrent) 'F14 MSI-qualified row participates in event correlation'
# F15-F19: source/document contracts.
$coverage=Read-RC6Source 'docs/COVERAGE.md';$architecture=Read-RC6Source 'docs/ARCHITECTURE.md';$testing=Read-RC6Source 'docs/TESTING.md'
Assert-RC6 ($coverage -match [regex]::Escape((Read-RC6Source 'VERSION.txt').Trim()) -and $coverage -notmatch 'latest 1\.2\.0-dev run') 'F15 current coverage'
Assert-RC6 ($coverage -notmatch 'narrow CAS rollback' -and $coverage -match 'non-atomic') 'F16 no atomic rollback claim'
Assert-RC6 ($architecture -notmatch 'LatticeVale|GitHub connector') 'F17 no external project or process artifact'
Assert-RC6 ($testing -notmatch "user's AMD64|No successful hosted run" -and $testing -match 'does not establish RC6 success') 'F18 hosted qualification scope'
$sources=Read-TevaJson (Join-Path $root 'policy/sources.json');$source=@($sources.Sources|Where-Object Id -eq 'exact-original-msi')
Assert-RC6 ($source.Count -eq 1 -and $source[0].Discovery -match 'official HTTPS' -and $source[0].Discovery -match 'catalog') 'F19 source registry describes supported online discovery'
Write-Host "RC6 assertions: $script:passed passed; no Windows repair performed. Live conflict review, datastore and Windows mutation behavior not qualified."
