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
        try{if([IO.Path]::GetFullPath($path) -ine $path -or $path -match '[\x00-\x1f*?]'){[pscustomobject]@{State='UnresolvedPath';Path=''};continue};$item=Get-Item -LiteralPath $path -Force -ErrorAction Stop;$state=if($item.PSIsContainer){'UnexpectedType'}else{'Present'}}catch{$state=if($_.CategoryInfo.Category -eq 'ObjectNotFound'){'Missing'}else{'Inaccessible'}}
        [pscustomobject]@{State=$state;Path=$path;HasArguments=[bool]([string]$a.Arguments);HasWorkingDirectory=[bool]([string]$a.WorkingDirectory)}
    }
}
function Get-TevaTaskDefinitionEvidence($Task,$Targets){
    $x=Read-TevaBoundedXml ([string]$Task.Xml);$principals=@($x.SelectNodes('//*[local-name()="Principals"]/*[local-name()="Principal"]'))
    $logon=@(foreach($principal in $principals){$v=[string]$principal.LogonType;if($v -in @('Password','S4U','InteractiveToken','Group','ServiceAccount','InteractiveTokenOrPassword','None')){$v}else{'Unspecified'}})
    $runLevel=@(foreach($principal in $principals){$v=[string]$principal.RunLevel;if($v -in @('HighestAvailable','LeastPrivilege')){$v}else{'Unspecified'}})
    [pscustomobject]@{Actions=@($Targets).Count;PrincipalCount=$principals.Count;LogonTypes=($logon -join ',');RunLevels=($runLevel -join ',');ArgumentsPresent=@($Targets|Where-Object {$_.HasArguments}).Count;WorkingDirectoryPresent=@($Targets|Where-Object {$_.HasWorkingDirectory}).Count}
}
# Exact identity comparison: missing identity fields do not establish a match.
function Get-TevaAssemblyKey($Node){
    if(-not $Node){return ''}
    $values=@(foreach($field in @('name','version','processorArchitecture','publicKeyToken','language')){[string]$Node.GetAttribute($field)})
    if($values[0] -notmatch '^[A-Za-z0-9_.-]{1,160}$' -or $values[1] -notmatch '^\d+(\.\d+){3}$' -or $values[2] -notmatch '^[A-Za-z0-9_-]{1,16}$' -or $values[3] -notmatch '^[a-fA-F0-9]{16}$'){return ''}
    if($values[4] -notmatch '^[A-Za-z0-9_-]{1,32}$'){return ''}
    return ($values -join '|').ToLowerInvariant()
}
function Get-TevaPackageReferenceEvidence($AssemblyKeys,[string]$Stem,$Settings){
    $result=[ordered]@{Scanned=0;ExactReferences=0;InstalledReferences=0;StateUnavailable=0;OtherStates=0;ReadFailures=0;Capped=$false}
    if(-not @($AssemblyKeys).Count){return [pscustomobject]$result}
    $root=Join-Path $env:SystemRoot 'servicing\Packages'
    if(-not (Test-TevaTrustedDirectory $root)){$result.ReadFailures++;return [pscustomobject]$result}
    $seen=@{};$budget=[Diagnostics.Stopwatch]::StartNew()
    $filters=@("*$Stem*.mum")
    foreach($key in @($AssemblyKeys|Select-Object -Unique -First 4)){
        $name=($key -split '\|')[0];if($name -match '^[a-z0-9_.-]{3,160}$'){$filters+="*$name*.mum"}
    }
    foreach($filter in @($filters|Select-Object -Unique)){
        if($result.Scanned -ge 32 -or $budget.Elapsed.TotalSeconds -ge 8){$result.Capped=$true;break}
        try{$files=@(Get-ChildItem -LiteralPath $root -Filter $filter -File -ErrorAction Stop|Select-Object -First 33)}catch{$result.ReadFailures++;continue}
        foreach($file in $files){
            if($result.Scanned -ge 32 -or $budget.Elapsed.TotalSeconds -ge 8){$result.Capped=$true;break}
            if($seen.ContainsKey($file.FullName)){continue};$seen[$file.FullName]=$true;$result.Scanned++
            if($file.Length -gt 2097152 -or $file.BaseName -notmatch '^[A-Za-z0-9_.~-]{1,240}$' -or -not (Test-TevaTrustedDirectory $file.FullName)){continue}
            $reader=$null
            try{
                $reader=[Xml.XmlReader]::Create($file.FullName,$Settings);$doc=[xml]::new();$doc.XmlResolver=$null;$doc.Load($reader)
                # Only component declarations, not package dependencies or arbitrary same-name strings.
                $match=$false
                foreach($node in @($doc.SelectNodes('//*[local-name()="component"]/*[local-name()="assemblyIdentity"]'))){$key=Get-TevaAssemblyKey $node;if($key -and $key -in $AssemblyKeys){$match=$true;break}}
                if(-not $match){continue};$result.ExactReferences++
                if($result.ExactReferences -gt 3 -or $budget.Elapsed.TotalSeconds -ge 8){$result.StateUnavailable++;continue}
                try{
                    $modulePath=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\Dism\Dism.psd1'
                    if(-not (Test-TevaTrustedDirectory $modulePath)){throw 'Servicing inventory module not trusted'}
                    $servicingModule=Import-Module -Name $modulePath -PassThru -ErrorAction Stop
                    $command=$servicingModule.ExportedCommands['Get-WindowsPackage'];if(-not $command){throw 'Servicing inventory command unavailable'}
                    $package=@(& $command -Online -PackageName $file.BaseName -ErrorAction Stop)
                    if($package.Count -eq 1 -and $package[0].PackageName -ieq $file.BaseName){if([string]$package[0].PackageState -eq 'Installed'){$result.InstalledReferences++}else{$result.OtherStates++}}else{$result.StateUnavailable++}
                }catch{$result.StateUnavailable++}
            }catch{$result.ReadFailures++}finally{if($reader){$reader.Dispose()}}
        }
    }
    [pscustomobject]$result
}
function Get-TevaWindowsTargetHints([string]$Path,[string]$TaskId){
    $root=Join-Path $env:SystemRoot 'WinSxS\Manifests';$leaf=[IO.Path]::GetFileName($Path);$stem=[IO.Path]::GetFileNameWithoutExtension($leaf)
    if($stem -notmatch '^[A-Za-z0-9_-]{3,80}$' -or -not (Test-TevaTrustedDirectory $root)){return 'No trusted bounded component-manifest lookup available'}
    $filters=@("*$stem*.manifest");if($TaskId -eq 'task.USO_UxBroker'){$filters+=@('*updateorchestrator*.manifest','*usocore*.manifest')}
    $found=0;$destinationMatches=0;$scanned=0;$parseFailures=0;$payloadChecks=0;$payloadPresent=0;$signedPayloads=0;$identities=@();$assemblyKeys=@();$seen=@{};$settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=2097152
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
                    if($expanded -and (Join-Path $expanded $leaf) -ieq $Path){
                        $destinationMatches++
                        $identity=$xml.SelectSingleNode('/*[local-name()="assembly"]/*[local-name()="assemblyIdentity"]')
                        if($identity){$key=Get-TevaAssemblyKey $identity;if($key){$assemblyKeys+= $key};$name=$identity.GetAttribute('name');$version=$identity.GetAttribute('version');$arch=$identity.GetAttribute('processorArchitecture');if($name -match '^[A-Za-z0-9_.-]{1,160}$' -and $version -match '^\d+(\.\d+){3}$' -and $arch -match '^[A-Za-z0-9_-]{1,16}$'){$identities+= "$name/$version/$arch"}}
                        # Exact manifest-derived store directory only; no arbitrary filename search or copying.
                        if($payloadChecks -lt 3 -and $m.BaseName -match '^[A-Za-z0-9_.-]{1,240}$' -and $leaf -match '^[A-Za-z0-9_.-]{1,100}$'){
                            $payloadChecks++;$candidate=Join-Path (Join-Path (Split-Path -Parent $root) $m.BaseName) $leaf
                            try{if((Test-TevaTrustedDirectory $candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf)){$payloadPresent++;if(Test-TevaMicrosoftFile $candidate){$signedPayloads++}}}catch{}
                        }
                    }
                }
            }catch{$parseFailures++}finally{if($reader){$reader.Dispose()}}
        }}
    }catch{return 'Component-manifest lookup unavailable'}
    try{$packages=Get-TevaPackageReferenceEvidence @($assemblyKeys|Sort-Object -Unique) $stem $settings}catch{$packages=[pscustomobject]@{Scanned=0;ExactReferences=0;InstalledReferences=0;OtherStates=0;StateUnavailable=1;ReadFailures=1;Capped=$false}}
    $protection='Unavailable'
    try{if(-not ('Teva.ResourceProtection' -as [type])){Add-Type -Path "$PSScriptRoot/ResourceProtection.cs"};$protection=if([Teva.ResourceProtection]::IsProtected($Path)){'Protected'}else{'NotReportedProtected'}}catch{}
    return "Bounded manifests inspected $scanned; parse failures $parseFailures; filename declarations $found; exact declared destination candidates $destinationMatches; component identities $(@($identities|Sort-Object -Unique|Select-Object -First 4) -join ', '); store payload candidates $payloadPresent of $payloadChecks checked; Microsoft signature candidates $signedPayloads; package manifests scanned $($packages.Scanned); exact component references $($packages.ExactReferences); installed package references $($packages.InstalledReferences); other package states $($packages.OtherStates); state unavailable $($packages.StateUnavailable); read failures $($packages.ReadFailures); cap reached $($packages.Capped); resource protection $protection; active winning component and recovery applicability not established; see RC10 review for supported operator recovery"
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
