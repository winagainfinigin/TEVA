$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
# Presentation only: never feed incident grouping or evidence grades into the planner.
function Get-TevaCheckGrade($Row){
    if($Row.Id -in @('installer.inventory','appx.inventory','tasks.inventory','platform.winre','firewall.policy-read','dns.nrpt')){return 'QueryOrInventory'}
    switch([string]$Row.Level){'Functional'{return 'ScopedFunction'} 'Runtime'{return 'Runtime'} 'Configuration'{return 'Configuration'} 'Simulation'{return 'Simulation'} default{return 'Observation'}}
}
function Get-TevaIncidentKey($Row){
    if($Row.Id -match '^access\.(BFE|MpsSvc)\.[0-9]+$'){return 'firewall.effective-access'}
    if($Row.Id -eq 'access.Dnscache.hosts'){return 'dns.hosts-access'}
    if($Row.Module -eq 'Installer' -and $Row.Id -match '^installer\.(?!inventory$)([A-Za-z0-9_.-]+)$'){return 'service.'+$Matches[1]}
    return [string]$Row.Id
}
function Get-TevaIncidentSummary($Rows){
    $groups=@{}
    foreach($r in @($Rows)){
        if(-not $r -or $r.State -notin @('Fault','Blocked','Unknown')){continue}
        $key=Get-TevaIncidentKey $r
        if(-not $groups.ContainsKey($key)){$groups[$key]=@()}
        $groups[$key]+=$r
    }
    foreach($key in @($groups.Keys|Sort-Object)){
        $rows=@($groups[$key]);$classification='EvidenceIncomplete'
        if($key -in @('firewall.effective-access','dns.hosts-access')){$classification='DiagnosticLimitation'}
        elseif($key -eq 'service.MapsBroker' -and @($rows|Where-Object {$_.Data -and $_.Data.PSObject.Properties['RetirementCandidate'] -and $_.Data.RetirementCandidate}).Count){$classification='RetirementCandidate'}
        elseif(@($rows|Where-Object State -eq 'Fault').Count){$classification='ConfirmedScopedFault'}
        elseif(@($rows|Where-Object {$_.Module -eq 'Services' -and $_.Data -and $_.Data.Status -eq 'Stopped' -and $_.Data.Start -eq 2 -and $_.Reason -match 'codes? [1-9][0-9]*'}).Count){$classification='ConfirmedRuntimeFault'}
        elseif(@($rows|Where-Object {$_.Module -eq 'Tasks' -and $_.Reason -match 'current target missing|Missing (?:program|task) executable|contains missing executable'}).Count){$classification='ConfirmedConfigurationDefect'}
        elseif(@($rows|Where-Object State -eq 'Blocked').Count){$classification='BlockedAssessment'}
        [pscustomobject]@{Id=$key;Classification=$classification;Observations=@($rows|Select-Object Id,Module,State,Level,Reason)}
    }
}
function Get-TevaPassingChecks($Rows){
    foreach($r in @($Rows|Where-Object State -eq 'Healthy')){[pscustomobject]@{Id=$r.Id;Grade=(Get-TevaCheckGrade $r)}}
}
function Get-TevaTaskCoverage($Rows){
    $row=@($Rows|Where-Object Id -eq 'tasks.inventory'|Select-Object -First 1)
    if($row.Count -and $row[0].Data -and $row[0].Data.Coverage -in @('Capped','CompleteWithinBound')){
        return [pscustomobject]@{Status=$row[0].Data.Coverage;Enumerated=$row[0].Data.Enumerated;Limit=$row[0].Data.Limit}
    }
    [pscustomobject]@{Status='Unavailable';Enumerated=$null;Limit=$null}
}
function Get-TevaPendingText($Pending){
    foreach($p in @($Pending|Where-Object {$_}|Sort-Object Issue,Method,State)){
        "Pending attempt: $($p.Issue) / $($p.Method): $($p.State) - $($p.Reason)"
    }
}
function Protect-TevaShareText([string[]]$Lines,[string[]]$PrivateValues=@()){
    # Deterministic best-effort redaction, not a secret detector. Preserve error codes and package identities.
    $values=@($PrivateValues|Where-Object {$_ -and $_.Length -ge 3}|Sort-Object -Unique|Sort-Object @{Expression={$_.Length};Descending=$true},@{Expression={$_}})
    foreach($line in $Lines){
        $s=[string]$line
        $s=[regex]::Replace($s,'(?i)\b[A-Z]:\\[^\r\n|;"<>]+','[LOCAL-PATH]')
        $s=[regex]::Replace($s,'(?i)\\\\[^\s\\|;"<>]+\\[^\r\n|;"<>]+','[UNC-PATH]')
        $s=[regex]::Replace($s,'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b','[EMAIL]')
        $s=[regex]::Replace($s,'(?i)\bS-1-5-21(?:-\d+){3,4}\b','[USER-SID]')
        $s=[regex]::Replace($s,'(?i)\b(?:password|passwd|pwd|token|secret|api[_-]?key|authorization)\s*[:=]\s*[^\r\n|;]+','[CREDENTIAL]')
        $s=[regex]::Replace($s,'(?i)\b(?:ip(?:v[46])?\s*(?:address)?|server|resolver)\s*[:=]\s*(?:[0-9a-f:.]+)','[NETWORK-ADDRESS]')
        $s=[regex]::Replace($s,'(?i)(?<![A-Za-z0-9:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![A-Za-z0-9:])',[Text.RegularExpressions.MatchEvaluator]{param($m) $ip=$null;if([Net.IPAddress]::TryParse($m.Value,[ref]$ip) -and $ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6){return '[IPV6]'};return $m.Value})
        $s=[regex]::Replace($s,'(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)(?![\d.])','[IP-OR-VERSION]')
        foreach($value in $values){$s=[regex]::Replace($s,('(?i)(?<![A-Za-z0-9])'+[regex]::Escape($value)+'(?![A-Za-z0-9])'),'[REDACTED]')}
        $s
    }
}
function Get-TevaShareLines([string[]]$Summary,$Report,$Events,$Comparison){
    # Explicit field selection; no raw Data, full host snapshot, journal, tokens or event text.
    'TEVA troubleshooting report - review before sharing'
    'Experimental utility. Evidence is bounded; a passing check is not a whole-system health certificate.'
    'RECOMMENDED NEXT STEP: Review and redact this Desktop TXT file, then upload it to your favorite AI assistant and describe your actual symptoms.'
    'Ask the AI for step-by-step instructions to fix remaining confirmed issues. Verify its advice before executing commands. Never upload private TEVA-State, raw logs, credentials or recovery keys.'
    'Suggested AI prompt: Analyze this TEVA report and my actual symptoms. Tell me which problems are confirmed, which are historical or inconclusive, which have already been repaired, and which still need attention. Give me a prioritized, step-by-step plan for fixing the remaining confirmed problems on my Windows version. Start with read-only checks where evidence is missing. Explain each proposed command, its risks and prerequisites, how to verify the result, and how to recover if it fails. Do not recommend repeating a failed repair without new evidence, bypassing TEVA safeguards, or making changes to healthy components. Say when no repair is needed.'
    ''
    "Windows build $($Report.Host.Build).$($Report.Host.UBR); edition $($Report.Host.Edition); architecture $($Report.Host.Architecture); management $($Report.Host.Managed)"
    $Summary
    if($Report.PSObject.Properties['Pending']){foreach($line in @(Get-TevaPendingText $Report.Pending)){if($line -notin $Summary){$line}}}
    ''
    'Final component observations (reason text may contain private contextual details):'
    foreach($row in @($Report.Final|Sort-Object Module,Id)){
        if($row){"$($row.Module) | $($row.Id) | $($row.State) | $($row.Level) | $($row.Reason)"}
    }
    ''
    'Sampled event groups (no event messages; maximum 500 groups):'
    "Coverage: $($Events.Status); sampled records: $($Events.Sampled); unexamined channels: $($Events.Unexamined)"
    $groups=@($Events.Counts|Where-Object {$_}|Sort-Object Level,Channel,Provider,Id)
    foreach($e in @($groups|Select-Object -First 500)){
        "$($e.Channel) | $($e.Provider) | ID $($e.Id) | level $($e.Level) | sampled $($e.Count) | newest UTC $($e.NewestUtc)"
    }
    if($groups.Count -gt 500){"Omitted $($groups.Count-500) event groups from this export; private evidence remains available."}
    if($Comparison){
        ''
        'Newer/reset/previously unsampled event candidates (maximum 100; not proof of cause):'
        $changed=@($Comparison.Rows|Where-Object {$_.State -ne 'SameNewestSample'})
        foreach($e in @($changed|Select-Object -First 100)){"$($e.Channel) | $($e.Provider) | ID $($e.Id) | $($e.State) | newest UTC $($e.NewestUtc)"}
        if($changed.Count -gt 100){"Omitted $($changed.Count-100) comparison candidates."}
    }
    ''
    'No data was submitted to any AI service by TEVA. Upload is optional. After an appropriate change, run TEVA again and compare the new reviewed report with the previous one; verify the original symptom independently.'
}
function ConvertTo-TevaShareText([string[]]$Summary,$Report,$Events,$Comparison,[switch]$NoRedaction,[string[]]$PrivateValues=@()){
    $lines=@(Get-TevaShareLines $Summary $Report $Events $Comparison)
    if($NoRedaction){'WARNING: Automatic report redaction disabled. Review carefully before sharing.';$lines;return}
    'Automatic best-effort redaction applied. Review and redact remaining private information before sharing.'
    $keys=@();if($Report.PSObject.Properties['Pending']){$keys+=@($Report.Pending|ForEach-Object Key)};if($Report.PSObject.Properties['Attempts']){$keys+=@($Report.Attempts|ForEach-Object Key)}
    Protect-TevaShareText $lines (@($PrivateValues)+@($Report.Host.Machine,$Report.Host.User,$env:COMPUTERNAME,$env:USERNAME,$env:USERDOMAIN,$env:USERPROFILE)+$keys)
}
function Write-TevaDesktopReport([string]$Desktop,[string]$RunId,[string[]]$Lines){
    # Desktop is user-controlled, never trusted for execution. Create a unique text file only;
    # no overwrite, no reopening or deletion of arbitrary user files, no privileged code here.
    if($RunId -notmatch '^\d{8}-\d{6}-[a-f0-9]{8}$'){throw 'Invalid run identity for desktop export'}
    if(-not $Desktop -or -not (Test-Path -LiteralPath $Desktop -PathType Container) -or -not (Test-TevaNormalPath $Desktop)){throw 'Desktop unavailable or redirected through a nonlocal/reparse path'}
    $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($Desktop))
    if($drive.DriveType -ne [IO.DriveType]::Fixed){throw 'Desktop must be on a fixed local volume'}
    foreach($folder in @('ProgramFiles','ProgramFilesX86','CommonApplicationData','Windows')){
        $protected=[Environment]::GetFolderPath($folder)
        if($protected -and ($Desktop.TrimEnd('\') -ieq $protected.TrimEnd('\') -or $Desktop.StartsWith($protected.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase))){throw 'Desktop overlaps protected application storage'}
    }
    $path=Join-Path $Desktop ("TEVA-Report-$RunId-"+[guid]::NewGuid().ToString('N').Substring(0,8)+'.txt')
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Lines -join "`r`n")+"`r`n")
    $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    return $path
}
Export-ModuleMember -Function Get-TevaIncidentSummary,Get-TevaPassingChecks,Get-TevaTaskCoverage,ConvertTo-TevaShareText,Get-TevaPendingText,Protect-TevaShareText,Write-TevaDesktopReport
