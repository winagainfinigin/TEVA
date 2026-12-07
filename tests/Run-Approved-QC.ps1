#requires -Version 5.1
# Disposable fixture only. No OS repair operations; not yet executed on Windows.
$ErrorActionPreference='Stop'
if($env:OS -ne 'Windows_NT'){throw 'Approved QC requires native Windows'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Approved QC requires elevation'}
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root/core/Common.psm1" -Force
Import-Module "$root/core/Planner.psm1" -Force
Import-Module "$root/core/Engine.psm1" -Force
function Assert-Approved($Condition,[string]$Name){if(-not $Condition){throw "Approved QC failed: $Name"};Write-Host "PASS $Name"}
$fixture=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) ('TEVA-Approved-QC-'+[guid]::NewGuid().ToString('N'))
New-TevaRuntimeDirectory $fixture
$complete=$false
try{
    # P01: actual process helper and actual worker dispatch (skipped event worker, no log queries).
    $engine=Get-Module Engine | Select-Object -First 1
    $common=Get-Module Common | Select-Object -First 1
    $private=Join-Path $fixture 'temp';New-TevaRuntimeDirectory $private
    $beforeTemp=$env:TEMP;$beforeTmp=$env:TMP
    $exe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $body='[pscustomobject]@{Temp=$env:TEMP;Tmp=$env:TMP}|ConvertTo-Json -Compress'
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
    $result=Invoke-TevaProcess $exe @('-NoProfile','-NonInteractive','-EncodedCommand',$encoded) -TimeoutSeconds 30 -PrivateTempDirectory $private
    Assert-Approved ($result.Code -eq 0 -and -not $result.Timeout) 'child process launched'
    $received=$result.Output|ConvertFrom-Json
    Assert-Approved ($received.Temp -eq $private -and $received.Tmp -eq $private) 'child receives both private temp variables'
    Assert-Approved ($env:TEMP -eq $beforeTemp -and $env:TMP -eq $beforeTmp) 'parent environment unchanged'
    $run=Join-Path $fixture 'run';New-TevaRuntimeDirectory $run
    $ctx=[pscustomobject]@{RunDirectory=$run;Options=[pscustomobject]@{SkipEventHistory=$true}}
    $result=& $engine {param($c) Invoke-TevaWorker $c 'Events' '' 30 $null ''} $ctx
    Assert-Approved ($result.Ok -and $result.Value.Status -eq 'Skipped') 'shipped worker runs with private temp and no event queries'
    $temps=@(Get-ChildItem -LiteralPath $run -Directory -Force|Where-Object Name -like '*.temp')
    Assert-Approved ($temps.Count -eq 1) 'worker creates unique private directory'
    $acl=Get-Acl -LiteralPath $temps[0].FullName
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Assert-Approved ($acl.AreAccessRulesProtected -and $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544' -and $rules.Count -eq 2 -and @($rules|Where-Object {$_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')}).Count -eq 0) 'worker temp owner and ACL restricted'
    # P02: in-memory descriptor fixture. Never install a null DACL on a real directory.
    Assert-Approved (Test-TevaTrustedDirectory $private) 'real restricted directory accepted'
    $owner=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $flags=[Security.AccessControl.ControlFlags]::DiscretionaryAclPresent
    $empty=[Security.AccessControl.RawAcl]::new(2,0)
    foreach($case in @('Null','Absent','Empty')){
        $dacl=$null;$control=$flags
        if($case -eq 'Empty'){$dacl=$empty}
        if($case -eq 'Absent'){$control=[Security.AccessControl.ControlFlags]::None}
        $descriptor=[Security.AccessControl.RawSecurityDescriptor]::new($control,$owner,$owner,$null,$dacl)
        $bytes=New-Object byte[] $descriptor.BinaryLength;$descriptor.GetBinaryForm($bytes,0)
        $mockAcl=[pscustomobject]@{Bytes=$bytes;OwnerSid=$owner}
        $mockAcl|Add-Member ScriptMethod GetSecurityDescriptorBinaryForm {return ,$this.Bytes}
        $mockAcl|Add-Member ScriptMethod GetOwner {param($type) $this.OwnerSid}
        $mockAcl|Add-Member ScriptMethod GetAccessRules {param($explicit,$inherited,$type) @()}
        $actual=& $common {param($p,$aclFixture) function Get-Acl {param($LiteralPath) $aclFixture}; Test-TevaTrustedDirectory $p} $private $mockAcl
        Assert-Approved ($actual -eq ($case -eq 'Empty')) "shared trust helper: $case DACL"
    }
    # P03: actual ledger reader; valid hidden/system entries must participate in dedupe.
    $ledgerDir=Join-Path $fixture 'ledger';New-TevaRuntimeDirectory $ledgerDir
    $hostState=[pscustomobject]@{Machine='fixture';Build=19045;UBR=1;User='fixture-user';Managed='NoMarkersDetected';PolicyScopes=[pscustomobject]@{Services='Clear'};BootEstimateUtc='2026-12-01T00:00:00Z';BootIdentity='2026-12-01T00:00:00Z'}
    $row=New-TevaObservation 'fixture.one' 'Fault' 'fixture' 'stable' @('fixture.action');$row|Add-Member NoteProperty Module Fixture
    $definition=[pscustomobject]@{Id='fixture.action';Module='Fixture';Version=1;Risk='runtime';Deep=$false;Online=$false;Requires=@()}
    $key=Get-TevaAttemptKey $hostState $row $definition
    $entry=[pscustomobject]@{Schema=1;Key=$key;Machine=$hostState.Machine;Issue=$row.Id;Module='Fixture';Method=$definition.Id;Fingerprint=$row.Fingerprint;State='Failed';Reason='fixture';Data=$null;BootIdentity=$hostState.BootIdentity}
    $file=Join-Path $ledgerDir "$key.json";Write-TevaJson $file $entry -PrivateFile
    [IO.File]::SetAttributes($file,([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System))
    $ledger=Read-TevaLedger $ledgerDir $hostState.Machine
    Assert-Approved ($ledger.Count -eq 1 -and $ledger.ContainsKey($key)) 'hidden/system record read'
    $options=[pscustomobject]@{Mode='Verify';Target=@();ReadOnly=$false;Reconcile=$false;Offline=$true;Deep=$false;MaxPasses=1;MaxActions=1}
    $plan=@(Get-TevaPlan $hostState @($row) @($definition) $options $ledger @{})
    Assert-Approved ($plan.Count -eq 1 -and $plan[0].Disposition -eq 'PreviouslyAttempted') 'hidden failed record prevents replay'
    $bad=Join-Path $ledgerDir (('f'*64)+'.json');Write-TevaJson $bad @{Bad='schema'} -PrivateFile
    [IO.File]::SetAttributes($bad,[IO.FileAttributes]::Hidden)
    $rejected=$false;try{Read-TevaLedger $ledgerDir $hostState.Machine|Out-Null}catch{$rejected=$true}
    Assert-Approved $rejected 'malformed hidden journal refused'
    # Only clean up the artificial malformed record, never a real journal.
    Remove-Item -LiteralPath $bad -Force
    [IO.File]::SetAttributes($file,[IO.FileAttributes]::Normal)
    # P04: real convergence, simulated probes, no mutation or reconciliation during diagnostics.
    $options.ReadOnly=$true
    $ctx=[pscustomobject]@{RunId='fixture';RunDirectory=$run;Host=$hostState;Options=$options;Events=$null;VerifyUpdates=@();ReleaseHash='fixture'}
    $mods=@([pscustomobject]@{Name='Fixture';Depends=@();Timeout=1})
    foreach($history in @('Skipped','Empty','Unavailable','Partial','Sampled')){
        $ctx.Events=[pscustomobject]@{Status=$history;FolderHints=@();SearchCorrupt=$false}
        foreach($state in @('Pending','Interrupted','RebootPending','VerificationUnknown','RollbackPending','RollbackConflict','Verified')){
            $entry.State=$state;Write-TevaJson $file $entry -PrivateFile
            foreach($health in @('Healthy','Unknown')){
                # A different observation ID exposes unresolved entries absent from the planner.
                $transport={param($c,$op,$m,$t,$o,$method) if($op -ne 'Probe'){throw 'Unexpected action in report fixture'};[pscustomobject]@{Ok=$true;Value=@(New-TevaObservation 'fixture.other' $health 'fixture');Reason='fixture'}}.GetNewClosure()
                $report=Invoke-TevaConvergence $ctx $mods @($definition) $ledgerDir $transport
                $expected=if($state -ne 'Verified'){'PendingReconciliation'}elseif($health -eq 'Healthy'){'NoLiveRepairRequired'}else{'NoConfirmedRepairableFault_EvidenceIncomplete'}
                Assert-Approved ($report.StopReason -eq $expected -and $report.Attempts.Count -eq 0) "stop reason $history/$state/$health"
                Assert-Approved ((Read-TevaJson $file).State -eq $state) 'report-only fixture does not mutate ledger state'
            }
        }
    }
    # P05: exact shared predicate used immediately before the real rollback call.
    $fresh=$hostState|ConvertTo-Json -Depth 5|ConvertFrom-Json
    Assert-Approved (Test-TevaRollbackHost $hostState $fresh) 'matching fresh authorized host accepted'
    foreach($field in @('Machine','Build','UBR','User','Managed')){
        $fresh=$hostState|ConvertTo-Json -Depth 5|ConvertFrom-Json
        $fresh.$field=if($field -eq 'Managed'){'Managed'}else{'changed'}
        Assert-Approved (-not (Test-TevaRollbackHost $hostState $fresh)) "rollback rejects changed $field"
    }
    foreach($scope in @('Review','Unknown')){
        $fresh=$hostState|ConvertTo-Json -Depth 5|ConvertFrom-Json;$fresh.PolicyScopes.Services=$scope
        Assert-Approved (-not (Test-TevaRollbackHost $hostState $fresh)) "rollback rejects Services policy $scope"
    }
    $complete=$true
}finally{
    if($complete){Remove-Item -LiteralPath $fixture -Recurse -Force}
    else{Write-Warning "Fixture retained for inspection: $fixture"}
}
Write-Host 'Approved QC passed; no Windows repair or real rollback tested.'
