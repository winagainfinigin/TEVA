$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
Import-Module "$PSScriptRoot/../core/IncidentEvidence.psm1"
Import-Module "$PSScriptRoot/Installer.psm1" -Prefix TaskMsi
function Get-TevaTaskId($Task){
    if($Task.Path -eq '\Microsoft\Windows\UpdateOrchestrator\USO_UxBroker'){return 'task.USO_UxBroker'}
    return 'task.'+(Get-TevaHash ([string]$Task.Path)).Substring(0,20)
}
function Get-TevaTaskTargets($Task){
    $x=Read-TevaBoundedXml ([string]$Task.Xml)
    foreach($a in @($x.Task.Actions.ChildNodes|Where-Object NodeType -eq Element)){
        if($a.LocalName -ne 'Exec'){[pscustomobject]@{State='OtherAction';Path=''};continue}
        # Only machine-independent environment variables. User-profile and relative commands are not expanded as administrator.
        $path=[string]$a.Command;$path=$path.Trim('"')
        $path=[regex]::Replace($path,'(?i)%SystemRoot%|%windir%',{param($m) $env:SystemRoot})
        $path=[regex]::Replace($path,'(?i)%SystemDrive%',{param($m) [IO.Path]::GetPathRoot($env:SystemRoot).TrimEnd('\')})
        if($path -notmatch '^[A-Za-z]:\\' -or $path -match '%' -or $path.Substring(2).Contains(':')){[pscustomobject]@{State='UnresolvedPath';Path=''};continue}
        try{$item=Get-Item -LiteralPath $path -Force -ErrorAction Stop;$state=if($item.PSIsContainer){'UnexpectedType'}else{'Present'}}catch{$state=if($_.CategoryInfo.Category -eq 'ObjectNotFound'){'Missing'}else{'Inaccessible'}}
        [pscustomobject]@{State=$state;Path=$path;HasArguments=[bool]([string]$a.Arguments);HasWorkingDirectory=[bool]([string]$a.WorkingDirectory)}
    }
}
function Get-TevaTaskDefinitionEvidence($Task,$Targets){
    $x=Read-TevaBoundedXml ([string]$Task.Xml);$principals=@($x.SelectNodes('//*[local-name()="Principals"]/*[local-name()="Principal"]'))
    $logon=@(foreach($principal in $principals){$v=[string]$principal.LogonType;if($v -in @('Password','S4U','InteractiveToken','Group','ServiceAccount','InteractiveTokenOrPassword','None')){$v}else{'Unspecified'}})
    $runLevel=@(foreach($principal in $principals){$v=[string]$principal.RunLevel;if($v -in @('HighestAvailable','LeastPrivilege')){$v}else{'Unspecified'}})
    [pscustomobject]@{Actions=@($Targets).Count;PrincipalCount=$principals.Count;LogonTypes=($logon -join ',');RunLevels=($runLevel -join ',');ArgumentsPresent=@($Targets|Where-Object {$_.HasArguments}).Count;WorkingDirectoryPresent=@($Targets|Where-Object {$_.HasWorkingDirectory}).Count}
}
function Get-TevaWindowsTargetHints([string]$Path,[string]$TaskId){
    $root=Join-Path $env:SystemRoot 'WinSxS\Manifests';$leaf=[IO.Path]::GetFileName($Path);$stem=[IO.Path]::GetFileNameWithoutExtension($leaf)
    if($stem -notmatch '^[A-Za-z0-9_-]{3,80}$' -or -not (Test-TevaTrustedDirectory $root)){return 'No trusted bounded component-manifest lookup available'}
    $filters=@("*$stem*.manifest");if($TaskId -eq 'task.USO_UxBroker'){$filters+=@('*updateorchestrator*.manifest','*usocore*.manifest')}
    $found=0;$destinationMatches=0;$scanned=0;$seen=@{};$settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=2097152
    try{
        foreach($filter in $filters){foreach($m in @(Get-ChildItem -LiteralPath $root -Filter $filter -File -ErrorAction Stop|Select-Object -First 32)){
            if($seen.ContainsKey($m.FullName) -or $m.Length -gt 2097152 -or -not (Test-TevaTrustedDirectory $m.FullName)){continue};$seen[$m.FullName]=$true;$scanned++
            $reader=$null
            try{$reader=[Xml.XmlReader]::Create($m.FullName,$settings);$xml=[xml]::new();$xml.XmlResolver=$null;$xml.Load($reader)
                foreach($node in @($xml.SelectNodes('//*[local-name()="file"]'))){
                    if($node.GetAttribute('name') -ine $leaf){continue};$found++
                    $dest=$node.GetAttribute('destinationPath');$expanded=''
                    if($dest -match '^\$\(runtime\.system32\)(\\[A-Za-z0-9_.-]+)*\\?$'){$expanded=(Join-Path $env:SystemRoot ('System32'+$dest.Substring(19)))}
                    elseif($dest -match '^\$\(runtime\.windows\)(\\[A-Za-z0-9_.-]+)*\\?$'){$expanded=$env:SystemRoot+$dest.Substring(18)}
                    if($expanded -and (Join-Path $expanded $leaf) -ieq $Path){$destinationMatches++}
                }
            }catch{}finally{if($reader){$reader.Dispose()}}
        }}
    }catch{return 'Component-manifest lookup unavailable'}
    return "Bounded manifests inspected $scanned; filename declarations $found; exact declared destination candidates $destinationMatches; installed package ownership, protection and applicability not established"
}
$script:TaskInventoryLimit=2000
function New-TevaTaskInventoryObservation([int]$Count,[int]$Limit){
    $capped=$Count -ge $Limit
    $state=if($capped){'Unknown'}else{'Healthy'}
    $coverage=if($capped){'Capped'}else{'CompleteWithinBound'}
    $reason=if($capped){"Task COM enumeration reached cap $Limit; returned $Count entries; remaining coverage unverified; task execution not tested"}else{"Task COM enumeration returned $Count entries (cap $Limit); task execution not tested"}
    New-TevaObservation 'tasks.inventory' $state $reason '' @() 'Observation' @{Coverage=$coverage;Enumerated=$Count;Limit=$Limit}
}
function Get-TevaTaskInventory {
    $scheduler=New-Object -ComObject Schedule.Service;$scheduler.Connect();$q=New-Object 'System.Collections.Generic.Queue[object]';$q.Enqueue($scheduler.GetFolder('\'));$count=0
    while($q.Count -gt 0 -and $count -lt $script:TaskInventoryLimit){
        $folder=$q.Dequeue();foreach($sub in $folder.GetFolders(0)){$q.Enqueue($sub)}
        foreach($task in $folder.GetTasks(1)){if($count -ge $script:TaskInventoryLimit){break};$count++;$task}
    }
}
function Get-TevaObservation($Context){
    $count=0;$investigate=$Context.PSObject.Properties['InvestigatedModules'] -and 'Tasks' -in @($Context.InvestigatedModules);$scans=0;$osScans=0
    foreach($task in (Get-TevaTaskInventory)){
        $count++;$id=Get-TevaTaskId $task
        $verify=@();if($Context.PSObject.Properties['VerifyTasks']){$verify=@($Context.VerifyTasks|Where-Object Issue -eq $id)}
        if(-not $task.Enabled){continue}
        try{$lastCode=Get-TevaCodeInfo ([long]$task.LastTaskResult) 'HRESULT'}catch{New-TevaObservation $id 'Unknown' 'Task last result unavailable';continue}
        if($lastCode.Hex -notmatch '^0x(80070002|80070003|80070005|800413)' -and -not $verify.Count){continue}
        try{
            $targets=@(Get-TevaTaskTargets $task);$states=@($targets|ForEach-Object State)
            if($verify.Count -and $targets.Count -eq 1 -and $targets[0].State -eq 'Present'){
                $v=$verify[-1].Data;$path=$targets[0].Path
                if($v -and (Get-TevaHash $path.ToLowerInvariant()) -eq $v.TargetHash -and (Test-TaskMsiTevaProgramFileTarget $path) -and (Test-TevaNormalPath $path)){
                    $sig=Get-AuthenticodeSignature -LiteralPath $path
                    if($sig.Status -eq 'Valid' -and (($v.Microsoft -and (Test-TevaMicrosoftFile $path)) -or (-not $v.Microsoft -and $sig.SignerCertificate.Thumbprint -eq $v.Thumbprint))){New-TevaObservation $id 'Healthy' 'Exact task action target present and authenticated; task runtime not tested' $v.TargetHash @() 'Configuration' @{TargetHash=$v.TargetHash;TaskPathHash=(Get-TevaHash (([string]$task.Path).ToLowerInvariant()));LastResult=$lastCode.Hex};continue}
                }
                New-TevaObservation $id 'Unknown' 'Target exists but same restored target/signer not verified';continue
            }
            if($targets.Count -eq 1 -and $targets[0].State -eq 'Missing'){
                $path=$targets[0].Path
                if(-not (Test-TaskMsiTevaProgramFileTarget $path)){
                    $recovery='Exact OS/vendor owner and compatible source required'
                    if($path.StartsWith($env:SystemRoot.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){
                        if($Context.Host.Build -ge 22621){$recovery='Windows-directory target; Windows Update repair reinstall may be available in Settings > System > Recovery; requires authorization and restart; protection and ownership not established'}
                        else{$recovery='Windows-directory target; compatible Windows repair installation requires authorization; protection and ownership not established'}
                        if($osScans -lt 2){$osScans++;try{$recovery+='; '+(Get-TevaWindowsTargetHints $path $id)}catch{$recovery+='; manifest inquiry unavailable'}}else{$recovery+='; OS manifest inquiry budget exhausted'}
                    }
                    $code=$lastCode;$definition=Get-TevaTaskDefinitionEvidence $task $targets
                    $recovery+="; registered actions $($definition.Actions), principals $($definition.PrincipalCount), logon $($definition.LogonTypes), run level $($definition.RunLevels), argument-bearing actions $($definition.ArgumentsPresent), working-directory actions $($definition.WorkingDirectoryPresent); task was not executed"
                    New-TevaObservation $id 'Blocked' "Task last result $($code.Hex) ($($code.Category)); current target missing; $recovery" '' @() 'Configuration' @{TaskPathHash=(Get-TevaHash (([string]$task.Path).ToLowerInvariant()));TargetHash=(Get-TevaHash $path.ToLowerInvariant());LastResult=$code.Hex;Definition=$definition};continue
                }
                if(-not $investigate){New-TevaObservation $id 'Blocked' 'Missing program executable; exact MSI ownership investigation pending';continue}
                if($scans -ge 2){New-TevaObservation $id 'Blocked' 'Missing program executable; bounded MSI ownership investigation budget exhausted';continue};$scans++
                $c=Get-TaskMsiTevaMissingMsiCandidate $Context $path
                if(-not $c){New-TevaObservation $id 'Blocked' 'Missing task executable; unique exact installed MSI file-component ownership not established';continue}
                if(-not $c.Path -or -not (Test-TevaOperationPolicy $Context.Host 'Installer')){New-TevaObservation $id 'Blocked' ('Missing task executable; exact owner found; '+$c.Reason);continue}
                $data=[pscustomobject]@{TargetHash=(Get-TevaHash $path.ToLowerInvariant());Product=$c.Owner.Id.Product;Package=$c.Owner.Id.Package;Version=$c.Owner.Id.Version;Microsoft=$c.Owner.Microsoft;Thumbprint=$c.Owner.Thumbprint;Hash=$c.Hash;Condition=$c.Condition;TaskPathHash=(Get-TevaHash (([string]$task.Path).ToLowerInvariant()));LastResult=$lastCode.Hex}
                New-TevaObservation $id 'Fault' 'Missing task executable; unique MSI key-path owner and authenticated original payload established' $c.Fingerprint @('task.msi-restore') 'Configuration' $data;continue
            }
            if($states -contains 'Missing'){New-TevaObservation $id 'Blocked' 'Multi-action task contains missing executable; automatic ownership recovery not qualified'}
            elseif($states.Count -gt 0 -and @($states|Where-Object {$_ -ne 'Present'}).Count -eq 0){New-TevaObservation $id 'Historical' 'Historical task result; all executable targets currently present, runtime not established'}
            else{New-TevaObservation $id 'Unknown' "Historical task error; current action checks: $($states -join ','); no task execution or rewrite"}
        }catch{New-TevaObservation $id 'Unknown' ('Task ownership or definition probe error '+$_.Exception.HResult)}
    }
    New-TevaTaskInventoryObservation $count $script:TaskInventoryLimit
}
function Get-TevaInvestigation($Context){Get-TevaObservation $Context}
function Invoke-TevaAction($Context,$Observation,[string]$Method){
    if($Method -ne 'task.msi-restore' -or -not (Test-TevaOperationPolicy $Context.Host 'Installer')){throw 'Unauthorized task source repair'}
    $matches=@(Get-TevaTaskInventory|Where-Object {(Get-TevaTaskId $_) -eq $Observation.Id})
    if($matches.Count -ne 1 -or -not $matches[0].Enabled){return New-TevaActionResult 'Skipped' 'Task identity or enabled state changed'}
    $targets=@(Get-TevaTaskTargets $matches[0]);if($targets.Count -ne 1 -or $targets[0].State -ne 'Missing'){return New-TevaActionResult 'Skipped' 'Task target changed'}
    $path=$targets[0].Path;if((Get-TevaHash $path.ToLowerInvariant()) -ne $Observation.Data.TargetHash){return New-TevaActionResult 'Skipped' 'Target identity changed'}
    $c=Get-TaskMsiTevaMissingMsiCandidate $Context $path
    if(-not $c -or -not $c.Path -or (Get-TevaHash "$($Observation.Id)|$($c.Fingerprint)") -ne $Observation.Fingerprint){return New-TevaActionResult 'Skipped' 'MSI source or ownership changed'}
    Invoke-TaskMsiTevaMissingMsiRestore $Context $c $path
}
Export-ModuleMember -Function Get-TevaObservation,Get-TevaInvestigation,Invoke-TevaAction
