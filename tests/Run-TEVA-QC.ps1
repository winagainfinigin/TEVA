# Pure fixtures plus optional real ACL and migration operations in disposable ProgramData directories.
# Does not mutate real Windows components or production journal.
param([switch]$NativeMigration)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root/core/Common.psm1" -Force
Import-Module "$root/core/History.psm1" -Force
Import-Module "$root/core/Evidence.psm1" -Force
$script:passed=0
function Assert-TevaQC([bool]$Condition,[string]$Name){if(-not $Condition){throw "FAIL $Name"};$script:passed++;Write-Host "PASS $Name"}
function Assert-TevaThrows([scriptblock]$Body,[string]$Expected){$caught=$false;try{& $Body}catch{$caught=$_.Exception.Message -match $Expected};Assert-TevaQC $caught $Expected}
Assert-TevaQC ((Get-TevaCodeInfo -1978335212 'WinGet').Category -eq 'NoPackagesFound') 'signed WinGet no-match code'
Assert-TevaQC ((Get-TevaCodeInfo 2147500034 'HRESULT').Category -eq 'E_NOINTERFACE') 'unsigned HRESULT'
Assert-TevaQC ((Get-TevaCodeInfo 50 'Win32').Category -eq 'NotSupported') 'Win32 code is not HRESULT'
Assert-TevaQC ((Get-TevaCodeInfo 1618 'MSI').Category -eq 'InstallAlreadyRunning') 'MSI code domain'
Assert-TevaQC ((Get-TevaCodeInfo -1073741819 'NTSTATUS').Category -eq 'AccessViolation') 'signed NTSTATUS'
Assert-TevaQC ((Get-TevaUtc '2026-12-07T10:00:00-08:00') -eq (Get-TevaUtc '2026-12-07T18:00:00Z')) 'timezone-neutral ISO comparison'
function New-EventFixture([long]$Record,[string]$Utc,[long]$Oldest=1,[string]$Coverage='Read',[string]$Provider='ProviderA'){
    [pscustomobject]@{Status='Partial';Counts=@([pscustomobject]@{Channel='Application';Provider=$Provider;Id=42;Version=0;Level=2;NewestRecord=$Record;NewestUtc=$Utc;Count=5});Channels=@([pscustomobject]@{Channel='Application';State=$Coverage;OldestRecord=$Oldest;CreationUtc='2026-12-06T00:00:00Z'})}
}
$a=New-EventFixture 100 '2026-12-07T10:00:00Z'
$b=New-EventFixture 100 '2026-12-07T02:00:00-08:00'
Assert-TevaQC ((Compare-TevaEventHistory $a $b).Rows[0].State -eq 'SameNewestSample') 'same sample across timezone representations'
$b=New-EventFixture 101 '2026-12-07T11:00:00Z' 2
$c=Compare-TevaEventHistory $a $b
Assert-TevaQC ($c.Rows[0].State -eq 'NewerSampleCandidate' -and $c.Channels[0].Boundary -eq 'RetentionAdvanced') 'new sample and retention advance are distinct'
$b=New-EventFixture 1 '2026-12-07T11:00:00Z'
Assert-TevaQC ((Compare-TevaEventHistory $a $b).Rows[0].State -eq 'PossibleRecordReuseOrReset') 'record ID reuse detected, no certainty claim'
$b=New-EventFixture 100 '2026-12-07T10:00:00Z' 1 'Capped' 'ProviderB'
Assert-TevaQC ((Compare-TevaEventHistory $a $b).Rows[0].State -eq 'NotPreviouslySampled') 'same ID across providers is distinct'
foreach($status in @('Skipped','Empty','Unavailable','Partial')){
    $b=[pscustomobject]@{Status=$status;Counts=@();Channels=@()}
    $c=Compare-TevaEventHistory $a $b
    Assert-TevaQC ($c.Rows.Count -eq 0 -and $c.CurrentStatus -eq $status) "absence of sampled events not disappearance: $status"
}
$e=[pscustomobject]@{ProviderName='Microsoft-Windows-TaskScheduler';Id=203}
$e|Add-Member ScriptMethod ToXml {return '<Event><EventData><Data Name="TaskName">\Fixture\Task</Data><Data Name="ResultCode">2147942402</Data><Data Name="UserContext">private-account</Data></EventData></Event>'}
$v=Get-TevaStructuredEvent $e
Assert-TevaQC ($v.SubjectHash -eq (Get-TevaHash '\fixture\task') -and $v.Code -eq '0x80070002' -and (ConvertTo-Json $v) -notmatch 'private-account|Fixture') 'structured task evidence is hashed and allowlisted'
if($NativeMigration){
    if($env:OS -ne 'Windows_NT'){throw 'Native migration fixture requires Windows'}
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent());if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run native fixture elevated on a disposable host'}
    $tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Invoke-TEVA.ps1'),[ref]$tokens,[ref]$errors)
    Assert-TevaQC ($errors.Count -eq 0) 'native launcher parse'
    $names=@('Assert-PlainPath','Get-TevaAclViolation','Assert-TrustedParent','New-TevaPrivateRoot','Open-TevaStateFile','Get-TevaStateViolation','Assert-TevaDataParent','Get-TevaLegacyStamp','Copy-TevaPrivateHistory','Initialize-TevaMigration')
    $funcs=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $names},$false))
    Assert-TevaQC ($funcs.Count -eq $names.Count) 'actual migration functions found'
    . ([scriptblock]::Create(($funcs|ForEach-Object {$_.Extent.Text}) -join "`n"))
    $data=[Environment]::GetFolderPath('CommonApplicationData');Assert-TevaDataParent $data
    $fixture=Join-Path $data ('TEVA-migration-QC-'+[guid]::NewGuid().ToString('N'));New-TevaPrivateRoot $fixture
    try{
        $old=Join-Path $fixture 'legacy';$new=Join-Path $fixture 'new';New-TevaPrivateRoot $old;New-TevaPrivateRoot (Join-Path $old 'ledger');New-TevaPrivateRoot (Join-Path $old 'runs')
        $key='a'*64;$journal=Join-Path $old "ledger\$key.json"
        Write-TevaJson $journal @{Schema=1;Key=$key;State='Pending';Machine='fixture'} -PrivateFile
        Assert-TevaThrows {Initialize-TevaMigration $old $new} 'unresolved or invalid state'
        Assert-TevaQC ((Test-Path -LiteralPath $old -PathType Container) -and -not (Test-Path -LiteralPath $new)) 'pending history remains intact'
        Write-TevaJson $journal @{Schema=1;Key=$key;State='Verified';Machine='fixture'} -PrivateFile
        $original=(Get-FileHash -LiteralPath $journal).Hash
        $h=Open-TevaStateFile (Join-Path $old 'engine.lock')
        try{Assert-TevaThrows {Initialize-TevaMigration $old $new} 'Previous lock active or inaccessible'}finally{$h.Dispose()}
        Initialize-TevaMigration $old $new
        Assert-TevaQC ((Test-Path -LiteralPath $old -PathType Container) -and (Test-Path -LiteralPath $new -PathType Container)) 'original state retained, new root published'
        Assert-TevaQC ((Get-FileHash -LiteralPath (Join-Path $new "ledger\$key.json")).Hash -eq $original) 'journal bytes preserved exactly'
        Initialize-TevaMigration $old $new
        Assert-TevaQC ((Get-FileHash -LiteralPath (Join-Path $new "ledger\$key.json")).Hash -eq $original) 'second migration is idempotent'
        Assert-TevaQC ((Get-FileHash -LiteralPath $journal).Hash -eq $original) 'old journal remains byte-identical'
        Write-TevaJson $journal @{Schema=1;Key=$key;State='Failed';Machine='fixture'} -PrivateFile
        Assert-TevaThrows {Initialize-TevaMigration $old $new} 'Previous state changed'
        $old3=Join-Path $fixture 'old3';$new3=Join-Path $fixture 'new3'
        Initialize-TevaMigration $old3 $new3
        Assert-TevaQC (-not (Test-Path -LiteralPath $old3)) 'fresh initialization does not write old path'
        Initialize-TevaMigration $old3 $new3
        New-TevaPrivateRoot $old3;New-TevaPrivateRoot (Join-Path $old3 'ledger')
        Assert-TevaThrows {Initialize-TevaMigration $old3 $new3} 'Previous state changed'
    }finally{Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue}
}
Write-Host "PASS $script:passed TEVA QC assertions; NativeMigration=$NativeMigration"
