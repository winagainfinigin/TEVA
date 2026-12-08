#requires -Version 5.1
[CmdletBinding()]param([switch]$NativeExport)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root/core/Reporting.psm1" -Force
function Assert-RC5([bool]$Condition,[string]$Name){if(-not $Condition){throw "FAIL $Name"};Write-Host "PASS $Name"}
$report=[pscustomobject]@{Host=[pscustomobject]@{Build=26100;UBR=1;Edition='Professional';Architecture='AMD64';Managed='Unknown';Machine='private-machine-marker';User='private-user-marker'};Final=@([pscustomobject]@{Module='DNS';Id='dns.fixture';State='Unknown';Level='Simulation';Reason='Evidence incomplete';Data='private-data-marker'})}
$events=[pscustomobject]@{Status='Partial';Sampled=501;Unexamined=2;Counts=@(1..501|ForEach-Object {[pscustomobject]@{Channel='Fixture';Provider='Example';Id=$_;Level=2;Count=1;NewestUtc='2026-12-07T00:00:00Z';Message='private-event-marker'}})}
$comparison=[pscustomobject]@{Rows=@([pscustomobject]@{Channel='Fixture';Provider='Example';Id=1;State='NewerSampleCandidate';NewestUtc='2026-12-07T00:00:00Z'})}
$lines=@(ConvertTo-TevaShareText @('TEVA fixture summary','Suggested next steps') $report $events $comparison)
$text=$lines -join "`n"
Assert-RC5 ($text -match 'fixture summary' -and $text -match 'dns.fixture' -and $text -match 'NewerSampleCandidate') 'summary, observation and event candidate included'
Assert-RC5 ($text -notmatch 'private-(machine|user|data|event)-marker') 'raw payload and identifiers omitted'
Assert-RC5 ($text -match 'Omitted 1 event groups' -and @($lines|Where-Object {$_ -match 'sampled 1 \| newest UTC'}).Count -eq 500) 'bounded event export'
Assert-RC5 ($text -match 'upload it to your favorite AI assistant' -and $text -match 'step-by-step instructions to fix remaining confirmed issues' -and $text -match 'Suggested AI prompt:' -and $text -match 'Verify its advice before executing commands' -and $text -match 'No data was submitted to any AI service by TEVA') 'explicit optional AI upload and repair guidance with privacy boundary'
$empty=@(ConvertTo-TevaShareText @('summary') $report ([pscustomobject]@{Status='Skipped';Sampled=0;Unexamined=0;Counts=@()}) $null) -join "`n"
Assert-RC5 ($empty -match 'Coverage: Skipped' -and $empty -match 'dns.fixture') 'event-independent share report'
if($NativeExport){
    if($env:OS -ne 'Windows_NT'){throw 'Native export fixture requires Windows'}
    $parent=[Environment]::GetFolderPath('LocalApplicationData')
    $fixture=Join-Path $parent ('TEVA-export-QC-'+[guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($fixture)|Out-Null
    try{
        $id='20261207-123456-abcdef12'
        $first=Write-TevaDesktopReport $fixture $id $lines
        Assert-RC5 (@(Get-ChildItem -LiteralPath $fixture -File).Count -eq 1 -and [IO.File]::ReadAllText($first) -match 'fixture summary') 'one readable text file'
        $second=Write-TevaDesktopReport $fixture $id @('second')
        Assert-RC5 ($first -ne $second -and [IO.File]::ReadAllText($first) -match 'fixture summary') 'no overwrite'
        $refused=$false;try{Write-TevaDesktopReport (Join-Path $fixture 'missing') $id $lines|Out-Null}catch{$refused=$true}
        Assert-RC5 $refused 'missing desktop refused'
    }finally{Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue}
}
Write-Host 'RC5 fixture checks complete; no Windows repair performed.'
