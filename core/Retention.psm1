$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
function Test-TevaPreviousBoot([datetime]$Boot,$Configuration,$Machine,[datetime]$LastWrite){
    if(-not $Configuration -or -not $Configuration.Host -or $Configuration.Host.Machine -ne $Machine){return $false}
    $prior=Get-TevaUtc $Configuration.Host.BootIdentity
    return [bool]($prior -and $prior -lt $Boot.AddMinutes(-1) -and $LastWrite -lt $Boot.AddMinutes(-1))
}
function Select-TevaRetentionWindow($Items,[string]$After,[int]$Limit){
    $ordered=@($Items|Sort-Object Name)
    $start=@($ordered|Where-Object {$_.Name -gt $After})+@($ordered|Where-Object {$_.Name -le $After})
    @($start|Select-Object -First $Limit)
}
function Get-TevaRetention($Context,[bool]$Prune=$false){
    # Only empty, protected worker directories from completed earlier-boot runs
    # may be removed. No recursive delete, journal modification or release deletion.
    $r=[pscustomobject]@{Status='Completed';ExaminedRuns=0;EligibleEmptyTemps=0;Removed=0;Refused=0;StagedReleaseCount=0;Prune=$Prune;ReleaseRemoval='Deferred: historical stage-to-run reference mapping not established'}
    $timer=[Diagnostics.Stopwatch]::StartNew()
    try{
        $root=Join-Path $Context.StateRoot 'runs';$releaseRoot=Join-Path $Context.StateRoot 'releases'
        if(-not (Test-TevaTrustedDirectory $root) -or -not (Test-TevaTrustedDirectory $releaseRoot)){throw 'Unsafe retention root'}
        $r.StagedReleaseCount=@(Get-ChildItem -LiteralPath $releaseRoot -Directory -Force -ErrorAction Stop|Where-Object Name -match '^[a-f0-9]{32}$').Count
        $boot=Get-TevaUtc $Context.Host.BootIdentity
        if(-not $boot){$r.Status='BootIdentityUnavailable';return $r}
        $all=@(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop|Where-Object {$_.Name -match '^\d{8}-\d{6}-[a-f0-9]{8}$' -and $_.Name -ne $Context.RunId})
        $cursorPath=Join-Path $root 'retention-cursor.json';$cursor='';$tempCursors=@{}
        if(Test-Path -LiteralPath $cursorPath){
            if(-not (Test-TevaTrustedDirectory $cursorPath)){throw 'Unsafe retention cursor'}
            $prior=Read-TevaJson $cursorPath
            if($prior.Machine -eq $Context.Host.Machine -and $prior.After -match '^\d{8}-\d{6}-[a-f0-9]{8}$'){$cursor=$prior.After}
            foreach($prop in @($prior.Temps.PSObject.Properties)){if($prop.Name -match '^\d{8}-\d{6}-[a-f0-9]{8}$' -and $prop.Value -match '^[a-f0-9]{32}\.temp$'){$tempCursors[$prop.Name]=[string]$prop.Value}}
        }
        if($all.Count -gt 30){$r.Status='Partial'}
        foreach($d in @(Select-TevaRetentionWindow $all $cursor 30)){
            if($timer.Elapsed.TotalSeconds -ge 5){$r.Status='Partial';break}
            $r.ExaminedRuns++;$cursor=$d.Name
            try{
                if(-not (Test-TevaTrustedDirectory $d.FullName)){continue}
                $cfg=Join-Path $d.FullName 'configuration.json';$report=Join-Path $d.FullName 'report.json';$summary=Join-Path $d.FullName 'SUMMARY.txt'
                if(-not (Test-TevaTrustedDirectory $cfg) -or -not (Test-TevaTrustedDirectory $report) -or -not (Test-TevaTrustedDirectory $summary)){continue}
                $cfgInfo=Get-Item -LiteralPath $cfg -Force;$reportInfo=Get-Item -LiteralPath $report -Force;$summaryInfo=Get-Item -LiteralPath $summary -Force
                if($cfgInfo.Length -gt 1048576 -or $reportInfo.Length -gt 33554432 -or $summaryInfo.Length -gt 1048576 -or $reportInfo.LastWriteTimeUtc -ge $boot -or $summaryInfo.LastWriteTimeUtc -ge $boot){continue}
                $c=Read-TevaJson $cfg
                if(-not (Test-TevaPreviousBoot $boot $c $Context.Host.Machine $summaryInfo.LastWriteTimeUtc)){continue}
                $completed=Read-TevaJson $report
                if($completed.Run -ne $d.Name -or $completed.Host.Machine -ne $Context.Host.Machine -or @($completed.Pending|Where-Object {$_}).Count){continue}
                $temps=@(Get-ChildItem -LiteralPath $d.FullName -Directory -Force -ErrorAction Stop|Where-Object Name -match '^[a-f0-9]{32}\.temp$')
                if($temps.Count -gt 200){$r.Status='Partial'}
                $examinedTemps=0
                foreach($temp in @(Select-TevaRetentionWindow $temps ([string]$tempCursors[$d.Name]) 200)){
                    if($timer.Elapsed.TotalSeconds -ge 5){$r.Status='Partial';break}
                    $tempCursors[$d.Name]=$temp.Name;$examinedTemps++
                    if($temp.LastWriteTimeUtc -ge $boot.AddMinutes(-1) -or -not (Test-TevaTrustedDirectory $temp.FullName)){continue}
                    if(@(Get-ChildItem -LiteralPath $temp.FullName -Force -ErrorAction Stop).Count){continue}
                    $r.EligibleEmptyTemps++
                    if($Prune){try{[IO.Directory]::Delete($temp.FullName,$false);$r.Removed++}catch{$r.Refused++;$r.Status='Partial'}}
                }
                if($examinedTemps -eq $temps.Count){$tempCursors.Remove($d.Name)}
            }catch{$r.Refused++;$r.Status='Partial'}
        }
        if($cursor){Write-TevaJson $cursorPath @{Machine=$Context.Host.Machine;After=$cursor;Temps=$tempCursors} -PrivateFile}
    }catch{$r.Status='Incomplete';$r.Refused++}
    return $r
}
Export-ModuleMember -Function Get-TevaRetention,Test-TevaPreviousBoot,Select-TevaRetentionWindow
