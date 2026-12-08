$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
function Get-WuaFailures($Searcher){
    $n=[Math]::Min(200,[int]$Searcher.GetTotalHistoryCount());if($n -le 0){return}
    $seen=@{}
    foreach($h in $Searcher.QueryHistory(0,$n)){
        $id=[string]$h.UpdateIdentity.UpdateID;$rev=[int]$h.UpdateIdentity.RevisionNumber;$key=$id
        if($seen.ContainsKey($key)){continue};$seen[$key]=$true
        if($h.Operation -ne 1 -or $h.Date -lt (Get-Date).AddDays(-14) -or $h.ResultCode -notin @(4,5)){continue}
        [pscustomobject]@{Id=$id;Revision=$rev;HResult=$h.HResult}
    }
}
function Test-WuaCandidate($U){
    # Exclude feature upgrades, drivers, previews, optional updates, user-interactive installs.
    $cats=@(foreach($c in $U.Categories){[string]$c.CategoryID})
    $security='0fa1201d-4330-4fa8-8ae9-b877473b6441';$critical='e6cf1350-c01b-414d-a61f-263d14d133b4'
    return ($U.Type -eq 1 -and -not $U.IsInstalled -and -not $U.IsHidden -and $U.AutoSelectOnWebSites -and -not $U.IsBeta -and -not $U.InstallationBehavior.CanRequestUserInput -and $U.EulaAccepted -and ($security -in $cats -or $critical -in $cats) -and '3689bdc8-b205-4af4-8d4a-a63924c5e9d5' -notin $cats)
}
function Get-TevaWuaError($Record){
    $e=$Record.Exception
    while($e.InnerException){$e=$e.InnerException}
    return ('{0:X8}' -f $e.HResult)
}
function Test-TevaStoreError([string]$Code){return ($Code -in @('80248002','80248003','80248004','80248006','80248008','80248009'))}
function Test-TevaWuaIdle {
    try{
        $s=New-Object -ComObject Microsoft.Update.Session;$i=$s.CreateUpdateInstaller();$sys=New-Object -ComObject Microsoft.Update.SystemInfo
        if($i.IsBusy -or $i.RebootRequiredBeforeInstallation -or $sys.RebootRequired){return $false}
        if(Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'){return $false}
        if(@(Get-Process -Name TiWorker,TrustedInstaller,MoUsoCoreWorker -ErrorAction SilentlyContinue).Count){return $false}
        if(-not (Get-Command Get-BitsTransfer -ErrorAction SilentlyContinue)){return $false}
        if(@(Get-BitsTransfer -AllUsers -ErrorAction Stop|Where-Object JobState -in @('Connecting','Transferring','Queued','TransientError')).Count){return $false}
        return $true
    }catch{return $false}
}
function Get-TevaWuaStoreCandidate($Context,[string]$Code){
    if(-not (Test-TevaStoreError $Code)){return New-TevaObservation 'wu.store' 'Unknown' "Cached WUA search error $Code; structural datastore damage not established"}
    try{$s=New-Object -ComObject Microsoft.Update.Session;$q=$s.CreateUpdateSearcher();$q.Online=$false;$null=$q.GetTotalHistoryCount();return New-TevaObservation 'wu.store' 'Unknown' "WUA search error $Code but independent history access succeeds; not resetting store"}catch{$second=Get-TevaWuaError $_}
    if(-not (Test-TevaStoreError $second)){return New-TevaObservation 'wu.store' 'Unknown' "WUA search error $Code; independent history error $second does not establish structural damage"}
    $path=Join-Path $env:SystemRoot 'SoftwareDistribution\DataStore';$parent=[IO.Path]::GetDirectoryName($path)
    if($Context.Options.Offline -or -not (Test-TevaOperationPolicy $Context.Host 'WindowsUpdate')){return New-TevaObservation 'wu.store' 'Blocked' "Confirmed structural WUA errors $Code/$second; online configured update policy required to rebuild"}
    if(-not (Test-TevaTrustedDirectory $parent) -or -not (Test-TevaTrustedDirectory $path) -or -not (Test-TevaWuaIdle)){return New-TevaObservation 'wu.store' 'Blocked' "Confirmed structural WUA errors $Code/$second; secure datastore and idle servicing preconditions not established"}
    $svc=Get-TevaService 'wuauserv';if(-not $svc -or $svc.Start -notin @(2,3) -or $svc.Status -notin @('Running','Stopped') -or -not (Test-TevaServiceImage $svc)){return New-TevaObservation 'wu.store' 'Blocked' 'Windows Update service intent/image not verified'}
    $acl=Get-TevaHash (Get-Acl -LiteralPath $path).Sddl
    New-TevaObservation 'wu.store' 'Fault' "Independent WUA search and history fail with structural datastore errors $Code/$second; preserve original datastore, rebuild and verify configured online search" "$Code|$second|$acl|$($svc.Identity)" @('wu.datastore-rebuild') 'Functional' @{Error=$Code;HistoryError=$second;Acl=$acl}
}
function Get-TevaObservation($Context){
    $session=New-Object -ComObject Microsoft.Update.Session;$searcher=$session.CreateUpdateSearcher();$searcher.Online=$false
    try{$r=$searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")}catch{Get-TevaWuaStoreCandidate $Context (Get-TevaWuaError $_);return}
    if($r.ResultCode -ne 2){New-TevaObservation 'wu.store' 'Unknown' "Cached applicability search result $($r.ResultCode)";return}
    try{$fail=@(Get-WuaFailures $searcher)}catch{New-TevaObservation 'wu.store' 'Unknown' ('Cached search passed; history read failed '+(Get-TevaWuaError $_));return}
    New-TevaObservation 'wu.store' 'Healthy' 'Cached WUA applicability search and history read succeeded; online install not tested' '' @() 'Functional'
    foreach($f in $fail){
        if($f.Id -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'){continue}
        $id="wu.$($f.Id).$($f.Revision)"
        $match=@(foreach($u in $r.Updates){if($u.Identity.UpdateID -eq $f.Id -and $u.Identity.RevisionNumber -eq $f.Revision){$u}})
        if($match.Count -ne 1){New-TevaObservation $id 'Historical' 'Failed exact revision no longer in cached applicable set; not proof of installed state';continue}
        if(-not (Test-WuaCandidate $match[0])){New-TevaObservation $id 'Blocked' 'Update class, acceptance, or unattended applicability is not permitted';continue}
        if((-not (Test-TevaOperationPolicy $Context.Host 'WindowsUpdate')) -or $Context.Options.Offline){New-TevaObservation $id 'Blocked' 'Relevant operation policy not cleared or offline mode';continue}
        $sys=New-Object -ComObject Microsoft.Update.SystemInfo;$installer=$session.CreateUpdateInstaller()
        if($sys.RebootRequired -or $installer.IsBusy -or $installer.RebootRequiredBeforeInstallation){New-TevaObservation $id 'Blocked' 'WUA busy or reboot pending';continue}
        New-TevaObservation $id 'Fault' 'Most recent install failed; same revision remains cached applicable; online eligibility rechecked before install' "$($f.Id)|$($f.Revision)|$($f.HResult)" @('wu.retry') 'Functional' $f
    }
    # Explicit installed-state verifier for previously attempted revisions, even if no longer in failed history.
    foreach($t in @($Context.VerifyUpdates)){
        if(-not $t -or $t.Id -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'){continue}
        $id="wu.$($t.Id).$($t.Revision)"
        $installed=$searcher.Search("IsInstalled=1 and UpdateID='$($t.Id)' and RevisionNumber=$([int]$t.Revision)")
        if($installed.ResultCode -eq 2 -and $installed.Updates.Count -eq 1){New-TevaObservation $id 'Healthy' 'Exact revision independently found installed by WUA' '' @() 'Configuration'}
    }
}
function Test-TevaWuaServiceIdentity([string]$Expected){
    $current=Get-TevaService 'wuauserv'
    return [bool]($Expected -and $current -and $current.Identity -eq $Expected -and (Test-TevaServiceImage $current))
}
function Test-TevaWuaConflictEvidence($Context,$Entry){
    try{
        if($Entry.Run -notmatch '^\d{8}-\d{6}-[a-f0-9]{8}$' -or -not $Entry.Data.Acl -or -not $Entry.Data.Error -or -not $Entry.Data.HistoryError){return $false}
        $run=Join-Path (Join-Path $Context.StateRoot 'runs') $Entry.Run
        if(-not (Test-TevaTrustedDirectory $run)){return $false}
        $transactions=@(Get-ChildItem -LiteralPath $run -File -Force -ErrorAction Stop|Where-Object Name -match '^wu-store-[a-f0-9]{32}\.json$')
        if($transactions.Count -ne 1 -or -not (Test-TevaTrustedDirectory $transactions[0].FullName) -or $transactions[0].Length -gt 1048576){return $false}
        $tx=Read-TevaJson $transactions[0].FullName
        $path=Join-Path $env:SystemRoot 'SoftwareDistribution\DataStore';$parent=[IO.Path]::GetDirectoryName($path)
        if($tx.Original -ne $path -or $tx.Backup -notmatch ('^'+[regex]::Escape($path)+'\.TEVA-[a-f0-9]{32}$') -or $tx.OriginalAcl -ne $Entry.Data.Acl -or $tx.Phase -notin @('OriginalPreserved','OnlineSearchVerified','RollbackRequired')){return $false}
        if($tx.PSObject.Properties['AttemptKey'] -and $tx.AttemptKey -ne $Entry.Key){return $false}
        $expectedFp=Get-TevaHash "$($Entry.Issue)|$($Entry.Data.Error)|$($Entry.Data.HistoryError)|$($Entry.Data.Acl)|$($tx.ServiceIdentity)"
        if($tx.OriginalRunning -isnot [bool] -or $expectedFp -ne $Entry.Fingerprint -or -not (Test-TevaWuaServiceIdentity $tx.ServiceIdentity) -or -not (Test-TevaWuaIdle)){return $false}
        if(-not (Test-TevaTrustedDirectory $parent) -or -not (Test-TevaTrustedDirectory $path) -or -not (Test-TevaTrustedDirectory $tx.Backup) -or (Get-TevaHash (Get-Acl -LiteralPath $tx.Backup).Sddl) -ne $tx.OriginalAcl){return $false}
        # Both distinct trusted directories must exist; original preserved, never moved/deleted here.
        if(-not (Test-Path -LiteralPath $path -PathType Container) -or -not (Test-Path -LiteralPath $tx.Backup -PathType Container)){return $false}
        if($tx.PSObject.Properties['FailedCandidate'] -and $tx.FailedCandidate){if($tx.FailedCandidate -notmatch ('^'+[regex]::Escape($path)+'\.TEVA-failed-[a-f0-9]{32}$') -or -not (Test-TevaTrustedDirectory $tx.FailedCandidate)){return $false}}
        $session=New-Object -ComObject Microsoft.Update.Session;$search=$session.CreateUpdateSearcher();$search.Online=$false;$search.CanAutomaticallyUpgradeService=$false
        $result=$search.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        if($result.ResultCode -ne 2){return $false}
        $null=$search.GetTotalHistoryCount()
        $service=Get-TevaService 'wuauserv'
        if(-not $service -or $service.Status -notin @('Running','Stopped') -or ($tx.OriginalRunning -and $service.Status -ne 'Running')){return $false}
        return ((Test-TevaWuaServiceIdentity $tx.ServiceIdentity) -and (Test-TevaWuaIdle) -and (Test-TevaTrustedDirectory $path) -and (Test-TevaTrustedDirectory $tx.Backup) -and (Get-TevaHash (Get-Acl -LiteralPath $tx.Backup).Sddl) -eq $tx.OriginalAcl)
    }catch{return $false}
}
function Invoke-TevaWuaStoreRebuild($Context,$Observation){
    # Keep the original datastore and its ACL by same-volume rename. No history/event deletion.
    if($Context.Options.Offline -or -not (Test-TevaOperationPolicy $Context.Host 'WindowsUpdate') -or -not (Test-TevaWuaIdle)){return New-TevaActionResult 'Skipped' 'WUA policy or idle state changed'}
    $path=Join-Path $env:SystemRoot 'SoftwareDistribution\DataStore';$parent=[IO.Path]::GetDirectoryName($path)
    if(-not (Test-TevaTrustedDirectory $parent) -or -not (Test-TevaTrustedDirectory $path) -or (Get-TevaHash (Get-Acl -LiteralPath $path).Sddl) -ne $Observation.Data.Acl){return New-TevaActionResult 'Skipped' 'Datastore identity/security changed'}
    $s=Get-TevaService 'wuauserv';if(-not $s -or $s.Start -notin @(2,3) -or $s.Status -notin @('Running','Stopped') -or -not (Test-TevaServiceImage $s)){return New-TevaActionResult 'Skipped' 'Service preconditions changed'}
    if((Get-TevaHash "$($Observation.Id)|$($Observation.Data.Error)|$($Observation.Data.HistoryError)|$($Observation.Data.Acl)|$($s.Identity)") -ne $Observation.Fingerprint){return New-TevaActionResult 'Skipped' 'Datastore service identity differs from fresh observation'}
    $wasRunning=$s.Status -eq 'Running' ;$backup=$path+'.TEVA-'+[guid]::NewGuid().ToString('N');$tx=Join-Path $Context.RunDirectory ('wu-store-'+[guid]::NewGuid().ToString('N')+'.json')
    $record=@{Original=$path;Backup=$backup;ServiceIdentity=$s.Identity;OriginalRunning=$wasRunning;OriginalAcl=$Observation.Data.Acl;AttemptKey=$Observation.AttemptKey;Phase='Prepared'};Write-TevaJson $tx $record
    $moved=$false;$success=$false;$reason='Datastore rebuild did not complete'
    try{
        if(-not (Test-TevaWuaServiceIdentity $record.ServiceIdentity)){throw 'Service identity changed before stop'}
        $controller=Get-Service wuauserv -ErrorAction Stop
        if($controller.Status -ne 'Stopped'){Stop-Service wuauserv -ErrorAction Stop;$controller.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(25))}
        if(-not (Test-TevaWuaServiceIdentity $record.ServiceIdentity) -or (Get-TevaScmStatus 'wuauserv').State -ne 1 -or -not (Test-TevaTrustedDirectory $path) -or (Get-TevaHash (Get-Acl -LiteralPath $path).Sddl) -ne $record.OriginalAcl){throw 'Stop or identity recheck failed'}
        [IO.Directory]::Move($path,$backup);$moved=$true;$record.Phase='OriginalPreserved';Write-TevaJson $tx $record
        if(-not (Test-TevaWuaServiceIdentity $record.ServiceIdentity)){throw 'Service identity changed before start'}
        Start-Service wuauserv -ErrorAction Stop
        $session=New-Object -ComObject Microsoft.Update.Session;$search=$session.CreateUpdateSearcher();$search.Online=$true;$search.CanAutomaticallyUpgradeService=$false
        $r=$search.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        if($r.ResultCode -ne 2 -or -not (Test-TevaWuaServiceIdentity $record.ServiceIdentity) -or -not (Test-TevaTrustedDirectory $path)){throw 'Configured online search or datastore recreation failed'}
        $null=$search.GetTotalHistoryCount();$record.Phase='OnlineSearchVerified';Write-TevaJson $tx $record;$success=$true
    }catch{$reason='Datastore rebuild error '+$_.Exception.HResult}
    finally{
        # Failed rebuild: keep both directories, restore original only if new path is a trusted directory and no servicing started.
        if($moved -and -not $success){
            try{
                if(-not (Test-TevaWuaServiceIdentity $record.ServiceIdentity) -or -not (Test-TevaWuaIdle)){throw 'Service identity changed or servicing became active'}
                $ctrl=Get-Service wuauserv -ErrorAction Stop;if($ctrl.Status -ne 'Stopped'){Stop-Service wuauserv -ErrorAction Stop;$ctrl.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(25))}
                if(-not (Test-TevaWuaServiceIdentity $record.ServiceIdentity) -or (Get-TevaScmStatus 'wuauserv').State -ne 1 -or -not (Test-TevaTrustedDirectory $backup) -or (Get-TevaHash (Get-Acl -LiteralPath $backup).Sddl) -ne $record.OriginalAcl){throw 'Backup or service state changed'}
                if(Test-Path -LiteralPath $path){if(-not (Test-TevaWuaServiceIdentity $record.ServiceIdentity) -or -not (Test-TevaTrustedDirectory $path)){throw 'New datastore or service identity not trusted'};$failed=$path+'.TEVA-failed-'+[guid]::NewGuid().ToString('N');[IO.Directory]::Move($path,$failed);$record.FailedCandidate=$failed;Write-TevaJson $tx $record}
                if(-not (Test-TevaWuaServiceIdentity $record.ServiceIdentity) -or (Get-TevaScmStatus 'wuauserv').State -ne 1 -or -not (Test-TevaTrustedDirectory $backup) -or (Get-TevaHash (Get-Acl -LiteralPath $backup).Sddl) -ne $record.OriginalAcl -or (Test-Path -LiteralPath $path)){throw 'Service, original backup or destination changed before restoration'}
                [IO.Directory]::Move($backup,$path);$record.Phase='OriginalRestored';Write-TevaJson $tx $record
            }catch{$record.Phase='RollbackRequired';Write-TevaJson $tx $record;$reason+='; original datastore retained or rollback requires review'}
        }
        try{if(-not (Test-TevaWuaServiceIdentity $record.ServiceIdentity)){throw 'Service identity changed before runtime restoration'};if($wasRunning -and (Get-TevaScmStatus 'wuauserv').State -eq 1){Start-Service wuauserv -ErrorAction Stop}}catch{$reason+='; original service runtime not restored';$record.Phase='RollbackRequired';Write-TevaJson $tx $record}
    }
    if($record.Phase -eq 'RollbackRequired'){return New-TevaActionResult 'Uncertain' $reason}
    if($success){return New-TevaActionResult 'Executed' 'Original datastore retained; rebuilt datastore completed configured online search and history read; independent local probe follows'}
    if($record.Phase -eq 'RollbackRequired'){return New-TevaActionResult 'Uncertain' $reason}
    return New-TevaActionResult 'Failed' $reason
}
function Invoke-TevaAction($Context,$Observation,[string]$Method){
    if($Method -eq 'wu.datastore-rebuild'){return Invoke-TevaWuaStoreRebuild $Context $Observation}
    if($Method -ne 'wu.retry' -or $Context.Options.Offline -or (-not (Test-TevaOperationPolicy $Context.Host 'WindowsUpdate'))){throw 'Update not authorized'}
    $f=$Observation.Data;if($f.Id -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'){throw 'Invalid update identity'}
    $session=New-Object -ComObject Microsoft.Update.Session;$searcher=$session.CreateUpdateSearcher();$searcher.Online=$true;$searcher.CanAutomaticallyUpgradeService=$false
    $r=$searcher.Search("IsInstalled=0 and IsHidden=0 and UpdateID='$($f.Id)' and RevisionNumber=$([int]$f.Revision)")
    if($r.ResultCode -ne 2 -or $r.Updates.Count -ne 1 -or -not (Test-WuaCandidate $r.Updates.Item(0))){return New-TevaActionResult 'Skipped' 'Exact approved revision unavailable or no longer applicable online'}
    $u=$r.Updates.Item(0);$coll=New-Object -ComObject Microsoft.Update.UpdateColl;[void]$coll.Add($u)
    $d=$session.CreateUpdateDownloader();$d.Updates=$coll;$dr=$d.Download()
    if($dr.ResultCode -ne 2 -or $dr.GetUpdateResult(0).ResultCode -ne 2 -or -not $u.IsDownloaded){return New-TevaActionResult 'Failed' 'Exact update download not successful'}
    $inst=$session.CreateUpdateInstaller();$sys=New-Object -ComObject Microsoft.Update.SystemInfo
    if($inst.IsBusy -or $sys.RebootRequired -or $inst.RebootRequiredBeforeInstallation){return New-TevaActionResult 'Skipped' 'Installer busy or reboot pending after download'}
    $inst.Updates=$coll;$inst.ForceQuiet=$true;$inst.AllowSourcePrompts=$false;$ir=$inst.Install();$ur=$ir.GetUpdateResult(0)
    if($ir.ResultCode -ne 2 -or $ur.ResultCode -ne 2){return New-TevaActionResult 'Failed' "WUA result $($ir.ResultCode), update result $($ur.ResultCode), HRESULT $($ur.HResult)" ([bool]($ir.RebootRequired -or $ur.RebootRequired))}
    New-TevaActionResult 'Executed' 'WUA reports exact update installed; independent search required' ([bool]($ir.RebootRequired -or $ur.RebootRequired))
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction,Test-TevaStoreError
