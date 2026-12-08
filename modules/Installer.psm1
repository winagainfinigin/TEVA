$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
function Invoke-MsiMember($Object,[string]$Name,[string]$Mode,[object[]]$Parameters) {
    $Object.GetType().InvokeMember($Name,[Reflection.BindingFlags]$Mode,$null,$Object,$Parameters)
}
function Get-MsiRows($Installer,[string]$Path,[string]$Sql,[int]$Columns) {
    $db=$null;$view=$null
    try {
        $db=Invoke-MsiMember $Installer OpenDatabase InvokeMethod @($Path,0)
        $view=Invoke-MsiMember $db OpenView InvokeMethod @($Sql)
        $null=Invoke-MsiMember $view Execute InvokeMethod @($null)
        while ($rec=Invoke-MsiMember $view Fetch InvokeMethod @()) {
            try {$values=@(for($i=1;$i -le $Columns;$i++){[string](Invoke-MsiMember $rec StringData GetProperty @($i))});[pscustomobject]@{Values=$values}}
            finally {[void][Runtime.InteropServices.Marshal]::ReleaseComObject($rec)}
        }
    } finally {if($view){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($view)};if($db){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)}}
}
function Test-MsiOwnershipHint($Installer,[string]$Path,[string]$Service,[string]$FileLeaf){
    # Skip costly full metadata/media scans for packages with no exact candidate row.
    # Absence of a table is ordinary; the full identity and component-path gates still run for matches.
    try{
        $tables=@(Get-MsiRows $Installer $Path 'SELECT `Name` FROM `_Tables`' 1|ForEach-Object {$_.Values[0]})
        if($FileLeaf){
            if('File' -notin $tables -or 'Component' -notin $tables){return $false}
            $rows=@(Get-MsiRows $Installer $Path 'SELECT `Component`.`ComponentId`, `File`.`FileName`, `Component`.`Attributes` FROM `Component`, `File` WHERE `Component`.`KeyPath` = `File`.`File` AND `Component`.`Component` = `File`.`Component_`' 3)
            return (@($rows|Where-Object {($_.Values[1] -split '\|')[-1] -ieq $FileLeaf -and -not ([int]$_.Values[2] -band 4)}).Count -gt 0)
        }
        if('ServiceInstall' -notin $tables){return $false}
        $rows=@(Get-MsiRows $Installer $Path 'SELECT `Name` FROM `ServiceInstall`' 1)
        return (@($rows|Where-Object {$_.Values[0] -ieq $Service}).Count -gt 0)
    }catch{return $true} # On ambiguous COM failure, preserve original full discovery path.
}
function Get-MsiIdentity($Installer,[string]$Path,[string]$Service,[string]$FileLeaf="") {
    $props=@{};foreach($r in @(Get-MsiRows $Installer $Path 'SELECT `Property`, `Value` FROM `Property`' 2)){$props[$r.Values[0]]=$r.Values[1]}
    $components=@();$hasService=$false
    $tables=@(Get-MsiRows $Installer $Path 'SELECT `Name` FROM `_Tables`' 1 | ForEach-Object {$_.Values[0]})
    if ('ServiceInstall' -in $tables) {
        foreach ($r in @(Get-MsiRows $Installer $Path 'SELECT `ServiceInstall`.`Name`, `Component`.`ComponentId` FROM `ServiceInstall`, `Component` WHERE `ServiceInstall`.`Component_` = `Component`.`Component`' 2)) {
            if($r.Values[0] -ieq $Service){$hasService=$true;$components+=$r.Values[1]}
        }
    }
    if($FileLeaf -and 'File' -in $tables -and 'Component' -in $tables){
        foreach($r in @(Get-MsiRows $Installer $Path 'SELECT `Component`.`ComponentId`, `File`.`FileName`, `Component`.`Attributes` FROM `Component`, `File` WHERE `Component`.`KeyPath` = `File`.`File` AND `Component`.`Component` = `File`.`Component_`' 3)){
            if(($r.Values[1] -split '\|')[-1] -ieq $FileLeaf -and -not ([int]$r.Values[2] -band 4)){$components+=$r.Values[0]}
        }
    }
    $summary=Invoke-MsiMember $Installer SummaryInformation GetProperty @($Path,0)
    try {$pkg=[string](Invoke-MsiMember $summary Property GetProperty @(9));$template=[string](Invoke-MsiMember $summary Property GetProperty @(7));$word=[int](Invoke-MsiMember $summary Property GetProperty @(15))}finally{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($summary)}
    $media=@();if('Media' -in $tables){$media=@(Get-MsiRows $Installer $Path 'SELECT `Cabinet` FROM `Media`' 1|ForEach-Object {$_.Values[0]})}
    $external=$true
    if('File' -in $tables){$external=@(Get-MsiRows $Installer $Path 'SELECT `Attributes` FROM `File`' 1|Where-Object { $a=[int]$_.Values[0]; ($a -band 0x2000) -or (-not ($word -band 2) -and -not ($a -band 0x4000)) }).Count -gt 0}
    [pscustomobject]@{Product=$props['ProductCode'];Version=$props['ProductVersion'];Upgrade=$props['UpgradeCode'];Manufacturer=$props['Manufacturer'];Name=$props['ProductName'];Package=$pkg;Template=$template;HasService=$hasService;Components=$components;EmbeddedMedia=(-not $external -and $media.Count -gt 0 -and @($media|Where-Object {$_ -notlike '#*'}).Count -eq 0)}
}
function Test-OfficialMsiUri([uri]$Uri){
    if(-not $Uri.IsAbsoluteUri -or $Uri.Scheme -ne 'https' -or $Uri.Port -ne 443 -or $Uri.UserInfo -or $Uri.Query -or $Uri.Fragment){return $false}
    $h=$Uri.DnsSafeHost.ToLowerInvariant()
    return ($h -in @('download.microsoft.com','download.windowsupdate.com','catalog.s.download.windowsupdate.com','delivery.mp.microsoft.com') -or $h.EndsWith('.download.windowsupdate.com') -or $h.EndsWith('.delivery.mp.microsoft.com'))
}
function Test-TevaWingetSource($Source){
    return ($Source -and $Source.Name -ceq 'winget' -and $Source.Arg -eq 'https://cdn.winget.microsoft.com/cache' -and $Source.Identifier -eq 'Microsoft.Winget.Source_8wekyb3d8bbwe' -and $Source.Type -eq 'Microsoft.PreIndexed.Package' -and 'Trusted' -in @($Source.TrustLevel) -and 'StoreOrigin' -in @($Source.TrustLevel))
}
function Get-TevaWingetExecutable {
    try{
        $packages=@(Get-AppxPackage -Name Microsoft.DesktopAppInstaller -ErrorAction Stop|Where-Object {$_.PackageFamilyName -ceq 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe' -and [string]$_.Status -eq 'Ok' -and [string]$_.SignatureKind -eq 'Store'})
        if($packages.Count -ne 1){return $null}
        $dir=[string]$packages[0].InstallLocation;$root=Join-Path $env:ProgramFiles 'WindowsApps'
        if(-not $dir.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase) -or -not (Test-TevaTrustedDirectory $dir)){return $null}
        $exe=Join-Path $dir 'winget.exe';if(-not (Test-TevaMicrosoftFile $exe) -or -not (Test-TevaTrustedDirectory $exe)){return $null}
        return $exe
    }catch{return $null}
}
function Find-TevaCatalogMsi($Installer,$Owner,[string]$Service,$Context){
    # Acquisition only; no installer execution. Name is a search hint, never proof of identity.
    if($Context.Options.Offline -or $Context.Options.ReadOnly -or -not (Test-TevaOperationPolicy $Context.Host 'Installer') -or -not (Test-TevaOperationPolicy $Context.Host 'PackageDiscovery')){return [pscustomobject]@{Paths=@();Reason='Package discovery policy, offline or read-only mode'}}
    if(-not $Owner.Id.Name -or $Owner.Id.Name -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,119}$' -or $Owner.Id.Version -notmatch '^\d+(?:\.\d+){1,3}$'){return [pscustomobject]@{Paths=@();Reason='Exact product search name/version not supported'}}
    $exe=Get-TevaWingetExecutable;if(-not $exe){return [pscustomobject]@{Paths=@();Reason='Trusted App Installer executable unavailable'}}
    try{
        $r=Invoke-TevaProcess $exe @('source','export','winget','--disable-interactivity') -TimeoutSeconds 20
        if($r.Code -ne 0 -or $r.Timeout){return [pscustomobject]@{Paths=@();Reason='WinGet source identity query failed'}}
        $source=$r.Output.Trim()|ConvertFrom-Json -ErrorAction Stop
        if(-not (Test-TevaWingetSource $source)){return [pscustomobject]@{Paths=@();Reason='Configured WinGet source is not the approved Microsoft catalog'}}
        # Cache only the documented negative search result, never trust a cached payload.
        # The source identity has just been checked; product, version, tool hash, user and OS are in the key.
        $key=Get-TevaHash "catalog-v2|$($Context.Host.Machine)|$($Context.Host.User)|$($Context.Host.Build)|$($Context.Host.UBR)|$($Owner.Id.Product)|$($Owner.Id.Package)|$($Owner.Id.Name)|$($Owner.Id.Version)|$($source.Identifier)|$((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash)"
        $missName="catalog-miss-$key.json"
        if(-not ($Context.Options.PSObject.Properties['RefreshPackageDiscovery'] -and $Context.Options.RefreshPackageDiscovery)){
            try{
                $runs=Join-Path $Context.StateRoot 'runs'
                foreach($prior in @(Get-ChildItem -LiteralPath $runs -Directory -Force|Where-Object {$_.Name -match '^\d{8}-\d{6}-[a-f0-9]{8}$' -and $_.FullName -ine $Context.RunDirectory}|Sort-Object Name -Descending|Select-Object -First 8)){
                    $file=Join-Path $prior.FullName $missName
                    if(-not (Test-TevaTrustedDirectory $prior.FullName) -or -not (Test-TevaTrustedDirectory $file)){continue}
                    if((Get-Item -LiteralPath $file).Length -gt 8192){continue}
                    $record=Read-TevaJson $file
                    $when=[datetimeoffset]::Parse([string]$record.Utc,[Globalization.CultureInfo]::InvariantCulture)
                    $age=([datetimeoffset]::UtcNow-$when).TotalHours
                    if($record.Schema -eq 1 -and $record.Key -eq $key -and $record.Result -eq 'NoPackagesFoundBothQueries' -and $age -ge 0 -and $age -lt 24){return [pscustomobject]@{Paths=@();Reason='Both catalog queries previously returned no packages; 24-hour negative discovery cache; use -RefreshPackageDiscovery to recheck. Local and registered sources still checked.'}}
                }
            }catch{} # Unavailable cache cannot prevent discovery.
        }
        foreach($queryMode in @('ExactName','SubstringQuery')){
            $dir=Join-Path $Context.RunDirectory ('catalog-'+[guid]::NewGuid().ToString('N'));New-TevaRuntimeDirectory $dir
            $selector=if($queryMode -eq 'ExactName'){@('--name',$Owner.Id.Name,'--exact')}else{@('--query',$Owner.Id.Name)}
            # The second search is deliberately different. Only download, never install a search result.
            # Exact product/package/version/language/architecture/publisher/ownership gates still apply.
            $arguments=@('download')+@($selector)+@('--version',$Owner.Id.Version,'--source','winget','--installer-type','msi','--skip-dependencies','--download-directory',$dir,'--disable-interactivity')
            $r=Invoke-TevaProcess $exe $arguments -TimeoutSeconds 80 -WorkingDirectory $dir
            $code=Get-TevaCodeInfo $r.Code 'WinGet'
            if($r.Timeout){return [pscustomobject]@{Paths=@();Reason="Catalog $queryMode timed out; source availability unknown"}}
            if($r.Code -ne 0){
                if($queryMode -eq 'ExactName' -and $code.Category -eq 'NoPackagesFound'){continue}
                if($queryMode -eq 'SubstringQuery' -and $code.Category -eq 'NoPackagesFound'){
                    try{Write-TevaJson (Join-Path $Context.RunDirectory $missName) @{Schema=1;Key=$key;Result='NoPackagesFoundBothQueries';Utc=[datetimeoffset]::UtcNow.ToString('o')}}catch{}
                }
                return [pscustomobject]@{Paths=@();Reason="Catalog $queryMode returned $($code.Hex) ($($code.Category)); no package accepted"}
            }
            $accepted=@(foreach($f in @(Get-ChildItem -LiteralPath $dir -File -Filter '*.msi'|Select-Object -First 8)){if($f.Length -le 536870912 -and (Test-OriginalMsi $Installer $Owner $f.FullName $Service)){$f.FullName}})
            if(-not $accepted.Count){return [pscustomobject]@{Paths=@();Reason='Catalog payload absent or exact installed package/publisher verification failed'}}
            return [pscustomobject]@{Paths=$accepted;Reason="Exact authenticated original acquired through $queryMode from Microsoft catalog"}
        }
        return [pscustomobject]@{Paths=@();Reason='No catalog package accepted'}
    }catch{return [pscustomobject]@{Paths=@();Reason=('Catalog acquisition failed: '+$_.Exception.HResult)}}
}
function Get-InstallerSources($Owner,$Context){
    $paths=@();$urls=@();$pkg=$Owner.PackageName
    if($Context.Options.MsiSourceDirectory -and (Test-TevaNormalPath $Context.Options.MsiSourceDirectory)){$paths+=@(Get-ChildItem -LiteralPath $Context.Options.MsiSourceDirectory -File -Filter '*.msi'|Select-Object -First 40 -ExpandProperty FullName)}
    $named=($pkg -match '^[A-Za-z0-9_. -]{1,180}\.msi$' -and $pkg -eq [IO.Path]::GetFileName($pkg))
    foreach($source in @($Owner.Sources)){
        if(-not $source -or -not $named){continue}
        if($source -match '^[A-Za-z]:\\'){
            $paths+=Join-Path $source $pkg;continue
        }
        try{$fileUri=[uri]$source;if($fileUri.IsAbsoluteUri -and $fileUri.IsFile -and -not $fileUri.IsUnc -and $fileUri.LocalPath -match '^[A-Za-z]:\\'){$paths+=Join-Path $fileUri.LocalPath $pkg;continue}}catch{}
        if($Context.Options.Offline -or -not $Owner.Microsoft){continue}
        try{$u=[uri]($source.TrimEnd('/')+'/');if(Test-OfficialMsiUri $u){$url=[uri]::new($u,[uri]::EscapeDataString($pkg));if(Test-OfficialMsiUri $url){$urls+=$url.AbsoluteUri}}}catch{}
    }
    if($Context.PSObject.Properties['InvestigatedModules'] -and ('Installer' -in @($Context.InvestigatedModules) -or 'Tasks' -in @($Context.InvestigatedModules))){
        # Another local acquisition route: a registered Store/System package may carry
        # the exact original MSI as a bundled payload. Never infer ownership from its app name.
        # No recursion, no app launch or package change. Every candidate still passes Test-OriginalMsi.
        if($named -and (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue)){
            try{
                $protectedRoots=@((Join-Path $env:ProgramFiles 'WindowsApps'),(Join-Path $env:SystemRoot 'SystemApps'))
                $bundles=@(Get-AppxPackage -PackageTypeFilter Main,Framework -ErrorAction Stop|Where-Object { $_.InstallLocation -and [string]$_.Status -eq 'Ok' -and [string]$_.SignatureKind -in @('Store','System') }|Sort-Object PackageFullName|Select-Object -First 128)
                foreach($bundle in $bundles){
                    $base=[string]$bundle.InstallLocation
                    if(-not @($protectedRoots|Where-Object {$base.StartsWith($_.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)}).Count){continue}
                    if(-not (Test-TevaTrustedDirectory $base)){continue}
                    foreach($sub in @('','Installers','Packages','Redist','MSI')){
                        $dir=if($sub){Join-Path $base $sub}else{$base}
                        $candidate=Join-Path $dir $pkg
                        if((Test-Path -LiteralPath $candidate -PathType Leaf) -and (Test-TevaTrustedDirectory $dir) -and (Test-TevaTrustedDirectory $candidate)){$paths+=$candidate}
                    }
                }
            }catch{} # AppX unavailable must not block ordinary MSI discovery.
        }
        $cacheRoots=@((Join-Path $env:ProgramData 'Package Cache'))
        if($Owner.ServiceDirectory){$cacheRoots+=@($Owner.ServiceDirectory,[IO.Path]::GetDirectoryName($Owner.ServiceDirectory))}
        $count=0
        foreach($root in $cacheRoots){
            try{
                if(-not (Test-TevaTrustedDirectory $root)){continue}
                $dirs=@($root)+@(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop|Select-Object -First 128 -ExpandProperty FullName)
                foreach($dir in $dirs){
                    if(-not (Test-TevaTrustedDirectory $dir)){continue}
                    if($named){$paths+=Join-Path $dir $pkg;continue}
                    # If source basename is unavailable, exact signed package identity still decides; bound enumeration.
                    if($count -ge 64){break}
                    $files=@(Get-ChildItem -LiteralPath $dir -File -Filter '*.msi' -ErrorAction Stop|Select-Object -First (64-$count) -ExpandProperty FullName)
                    $paths+=$files;$count+=$files.Count
                }
            }catch{}
        }
    }
    [pscustomobject]@{Paths=@($paths|Sort-Object -Unique);Urls=@($urls|Sort-Object -Unique)}
}
function Test-TevaMsiIdentityMatch($v,$id,[string]$leaf=''){
    return ($v.Product -ieq $id.Product -and $v.Package -ieq $id.Package -and $v.Version -eq $id.Version -and $v.Upgrade -ieq $id.Upgrade -and $v.Template -eq $id.Template -and $v.Manufacturer -eq $id.Manufacturer -and ($v.HasService -or ($leaf -and @($v.Components).Count -gt 0)) -and $v.EmbeddedMedia -and (@($v.Components|Sort-Object) -join '|') -eq (@($id.Components|Sort-Object) -join '|'))
}
function Test-OriginalMsi($Installer,$Owner,[string]$Path,[string]$Name){
    if(-not (Test-TevaNormalPath $Path)){return $false}
    $signature=Get-AuthenticodeSignature -LiteralPath $Path
    if($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate){return $false}
    if($Owner.Microsoft){if(-not (Test-TevaMicrosoftFile $Path)){return $false}}
    elseif($signature.SignerCertificate.Thumbprint -ne $Owner.Thumbprint){return $false}
    $leaf='';if($Owner.PSObject.Properties['TargetFile'] -and $Owner.TargetFile){$leaf=[IO.Path]::GetFileName($Owner.TargetFile)}
    $v=Get-MsiIdentity $Installer $Path $Name $leaf;$id=$Owner.Id
    return (Test-TevaMsiIdentityMatch $v $id $leaf)
}
function Test-TevaProgramFileTarget([string]$Path){
    try{
        if($Path -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetFullPath($Path) -ine $Path -or $Path.Substring(2).Contains(':') -or [IO.Path]::GetExtension($Path) -ine '.exe'){return $false}
        $roots=@($env:ProgramFiles,${env:ProgramFiles(x86)})|Where-Object {$_}|Sort-Object -Unique
        foreach($root in $roots){
            if(-not $Path.StartsWith($root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){continue}
            $parent=[IO.Path]::GetDirectoryName($Path)
            while($parent -and $parent.Length -ge $root.Length){
                if(-not (Test-TevaTrustedDirectory $parent)){return $false}
                if($parent -ieq $root){return $true};$parent=[IO.Path]::GetDirectoryName($parent)
            }
        }
    }catch{}
    return $false
}
function Get-InstallerCandidate($Context,[string]$Name,[string]$TargetFile=''){
    $leaf='';$s=$null;$c=$null;$exe='';$missing=$false;$sig=$null;$ms=$false
    if($TargetFile){
        if(-not (Test-TevaProgramFileTarget $TargetFile)){return $null}
        try{$null=Get-Item -LiteralPath $TargetFile -Force -ErrorAction Stop;return $null}catch{if($_.CategoryInfo.Category -ne 'ObjectNotFound'){return $null}}
        $exe=$TargetFile;$leaf=[IO.Path]::GetFileName($exe);$missing=$true
    }else{
    $s=Get-TevaService $Name
    if(-not $s -or $s.Status -ne 'Stopped' -or $s.Start -ne 2 -or $s.Trigger -or $s.Dependencies.Count){return $null}
    $c=Get-TevaScmStatus $Name
    if(-not $c.ExitCode -or $c.State -ne 1 -or $s.Dll -or ($c.Type -band 0x30) -ne 0x10){return $null}
    $exe=$s.Exe
    if(-not $exe -or $exe -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetFullPath($exe) -ine $exe -or $exe.Substring(2).Contains(':') -or -not (Test-TevaTrustedDirectory ([IO.Path]::GetDirectoryName($exe)))){return $null}
    # Reject ambiguous unquoted paths with spaces and paths with service DLLs; match actual MSI component key path.
    if($exe -match '\s' -and -not $s.Image.StartsWith('"')){return $null}
    try{$null=Get-Item -LiteralPath $exe -ErrorAction Stop}catch{if($_.CategoryInfo.Category -eq 'ObjectNotFound' -and $c.ExitCode -in @(2,3)){$missing=$true}else{return $null}}
    if(-not $missing){
        if(-not (Test-TevaNormalPath $exe)){return $null}
        $sig=Get-AuthenticodeSignature -LiteralPath $exe
        if($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate){return $null}
        $ms=Test-TevaMicrosoftFile $exe
    }
    } # service candidate branch
    if(-not ('Teva.MsiNative' -as [type])){Add-Type -Path "$PSScriptRoot/MsiNative.cs"}
    $installer=New-Object -ComObject WindowsInstaller.Installer
    try{
        $owners=@();$products=@()
        foreach($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){
            foreach($key in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)){
                if($key.PSChildName -notmatch '^\{[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}$'){continue}
                $p=Get-ItemProperty -LiteralPath $key.PSPath
                if($p.PSObject.Properties['WindowsInstaller'] -and $p.WindowsInstaller -eq 1){$products+=$key.PSChildName}
            }
        }
        foreach($product in @($products|Sort-Object -Unique)){
            try{
                $cached=[Teva.MsiNative]::Info($product,'LocalPackage')
                $cacheRoot=Join-Path $env:SystemRoot 'Installer'
                if(-not $cached.StartsWith($cacheRoot+'\',[StringComparison]::OrdinalIgnoreCase) -or -not (Test-TevaNormalPath $cached) -or -not (Test-TevaTrustedDirectory $cached)){continue}
                if(-not (Test-MsiOwnershipHint $installer $cached $Name $leaf)){continue}
                $id=Get-MsiIdentity $installer $cached $Name $leaf
                if(((-not $leaf -and -not $id.HasService) -or ($leaf -and -not @($id.Components).Count)) -or $id.Product -ine $product -or -not $id.Manufacturer -or $id.Package -notmatch '^\{[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}$' -or -not $id.Version -or -not $id.Template){continue}
                $ownerMs=$ms;$ownerThumb=''
                if($missing){
                    # Without an executable signer, require either Microsoft identity backed by a protected installed MSI
                    # database and a subsequently authenticated exact Microsoft original, or a valid signed cached MSI.
                    if($id.Manufacturer -eq 'Microsoft Corporation'){$ownerMs=$true}
                    else{$cachedSig=Get-AuthenticodeSignature -LiteralPath $cached;if($cachedSig.Status -ne 'Valid' -or -not $cachedSig.SignerCertificate){continue};$ownerThumb=$cachedSig.SignerCertificate.Thumbprint}
                }else{$ownerThumb=$sig.SignerCertificate.Thumbprint}
                if($ownerMs -and $id.Manufacturer -ne 'Microsoft Corporation'){continue}
                $match=$false
                foreach($comp in $id.Components){if($comp -and ([Teva.MsiNative]::Component($product,$comp) -ieq $exe)){$match=$true}}
                if(-not $match){continue}
                $source='';$package='';$transforms='';$reason=''
                try{$source=[Teva.MsiNative]::Info($product,'InstallSource')}catch{}
                try{$package=[Teva.MsiNative]::SourceInfo($product,'PackageName')}catch{try{$package=[Teva.MsiNative]::Info($product,'PackageName')}catch{}}
                try{$transforms=[Teva.MsiNative]::Info($product,'Transforms')}catch{$reason='Installed transform state unavailable'}
                try{if([Teva.MsiNative]::Info($product,'PackageCode') -ine $id.Package){$reason='Registered package code differs from cached package identity'}}catch{$reason='Registered package code unavailable'}
                try{if([Teva.MsiNative]::Info($product,'VersionString') -ne $id.Version){$reason='Installed version differs from original cached database; patched product source unresolved'}}catch{$reason='Installed product version unavailable'}
                $sources=@($source);foreach($type in @(1,2)){try{$sources+=@([Teva.MsiNative]::Sources($product,[uint32]$type))}catch{}}
                if($transforms){$reason='Installed transforms require exact vendor-specific source'}
                $owners += [pscustomobject]@{Id=$id;Sources=$sources;PackageName=$package;Microsoft=$ownerMs;Thumbprint=$ownerThumb;ServiceDirectory=[IO.Path]::GetDirectoryName($exe);ServiceExe=$exe;TargetFile=$TargetFile;Block=$reason}
            }catch{} # Absent table and inaccessible product are not corruption.
        }
        if($owners.Count -ne 1){return $null}
        $owner=$owners[0];$id=$owner.Id
        $fp=if($TargetFile){"MissingFile|$(Get-TevaHash $TargetFile.ToLowerInvariant())|$($id.Package)"}else{"$($s.Identity)|$($c.ExitCode)|$($c.Specific)|$($id.Package)"}
        $valid=@()
        if($owner.Block){return [pscustomobject]@{Owner=$owner;Path='';Hash='';Urls=@();Reason=$owner.Block;Fingerprint=$fp}}
        $sources=Get-InstallerSources $owner $Context
        $catalogReason=''
        if($Context.PSObject.Properties['InvestigatedModules'] -and (('Installer' -in @($Context.InvestigatedModules) -and -not $TargetFile) -or ('Tasks' -in @($Context.InvestigatedModules) -and $TargetFile))){
            # Protected run state only. A receipt is not trust: every file is revalidated below.
            $receipt=Join-Path $Context.RunDirectory ('catalog-'+(Get-TevaHash "$Name|$TargetFile|$($id.Package)")+'.json')
            if(Test-Path -LiteralPath $receipt){$catalog=Read-TevaJson $receipt}
            else{
                $catalog=[pscustomobject]@{Paths=@();Reason='Independent acquisition not needed: local source available'}
                $localFound=$false;foreach($candidatePath in $sources.Paths){try{if(Test-OriginalMsi $installer $owner $candidatePath $Name){$localFound=$true;break}}catch{}}
                if(-not $localFound){
                    $registered=$null
                    if(-not $Context.Options.ReadOnly -and -not $Context.Options.Offline -and (Test-TevaOperationPolicy $Context.Host 'Installer')){
                        foreach($url in @($sources.Urls|Select-Object -First 1)){
                            $download=Join-Path $Context.RunDirectory ('registered-'+[guid]::NewGuid().ToString('N')+'.msi')
                            try{Save-OfficialMsi ([uri]$url) $download 60;if(Test-OriginalMsi $installer $owner $download $Name){$registered=[pscustomobject]@{Paths=@($download);Reason='Registered official source authenticated'};break}}catch{}
                        }
                    }
                    if($registered){$catalog=$registered}else{$catalog=Find-TevaCatalogMsi $installer $owner $Name $Context;if($sources.Urls.Count){$catalog.Reason='Registered source not accepted; '+$catalog.Reason}}
                }
                Write-TevaJson $receipt $catalog
            }
            $catalogReason=$catalog.Reason
            $sources.Urls=@() # Acquisition exhausted for this run; don't blindly retry the same URL as a mutation.
            $sources.Paths=@($sources.Paths)+@($catalog.Paths|Where-Object {$_ -and $_.StartsWith($Context.RunDirectory+'\',[StringComparison]::OrdinalIgnoreCase)})
        }
        foreach($path in $sources.Paths){try{if(Test-OriginalMsi $installer $owner $path $Name){$valid+=[pscustomobject]@{Path=$path;Hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash}}}catch{}}
        if($valid.Count -and @($valid.Hash|Sort-Object -Unique).Count -ne 1){return [pscustomobject]@{Owner=$owner;Path='';Hash='';Urls=@();Reason='Conflicting authenticated original payloads';Fingerprint=$fp}}
        if($valid.Count){return [pscustomobject]@{Owner=$owner;Path=$valid[0].Path;Hash=$valid[0].Hash;Urls=@();Reason='Exact signed original source validated';Fingerprint="$fp|$($valid[0].Hash)";Condition=(Get-TevaHash $fp)}}
        if($sources.Urls.Count){return [pscustomobject]@{Owner=$owner;Path='';Hash='';Urls=@();Reason='Registered official HTTPS source available; authenticated acquisition investigation pending';Fingerprint="$fp|$(Get-TevaHash ($sources.Urls -join '|'))";Condition=(Get-TevaHash $fp)}}
        [pscustomobject]@{Owner=$owner;Path='';Hash='';Urls=@();Reason=('Exact owner found; no matching signed local or registered official source. '+$catalogReason);Fingerprint=$fp;Condition=(Get-TevaHash $fp)}
    }finally{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($installer)}
}
function Save-OfficialMsi([uri]$Uri,[string]$Destination,[int]$WallSeconds=180){
    # No redirects, no credentials, no cookies. Limit bytes and wall time; never execute downloaded data here.
    if(-not (Test-OfficialMsiUri $Uri)){throw 'Source host not allowed'}
    $req=[Net.HttpWebRequest]::Create($Uri);$req.AllowAutoRedirect=$false;$req.UseDefaultCredentials=$false;$req.Timeout=15000;$req.ReadWriteTimeout=15000
    $response=$null;$stream=$null;$file=$null;$sw=[Diagnostics.Stopwatch]::StartNew();$bytes=0L
    try{
        $response=$req.GetResponse();if([int]$response.StatusCode -ne 200 -or -not (Test-OfficialMsiUri $response.ResponseUri) -or $response.ContentLength -gt 536870912){throw 'HTTP response rejected'}
        $stream=$response.GetResponseStream();$file=[IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$buffer=New-Object byte[] 65536
        while(($n=$stream.Read($buffer,0,$buffer.Length)) -gt 0){$bytes+=$n;if($bytes -gt 536870912 -or $sw.Elapsed.TotalSeconds -gt $WallSeconds){throw 'Download limit exceeded'};$file.Write($buffer,0,$n)}
        if($bytes -lt 512){throw 'Empty or truncated source'};$file.Flush($true)
    }finally{if($file){$file.Dispose()};if($stream){$stream.Dispose()};if($response){$response.Dispose()}}
}
function Get-TevaObservation($Context){
    $names=@(Get-Service|Where-Object {$_.Status -eq 'Stopped' -and $_.StartType -eq 'Automatic' -and $_.Name -match '^[A-Za-z0-9_.-]{1,100}$'}|ForEach-Object Name)
    if($Context.PSObject.Properties['VerifyServices']){$names+=@($Context.VerifyServices)}
    New-TevaObservation 'installer.inventory' 'Healthy' 'Automatic-service candidate enumeration completed; not a verification of every installed product'
    foreach($name in @($names|Sort-Object -Unique)){
        $id="installer.$name"
        try{
            $native=Get-TevaScmStatus $name
            if((Test-TevaPerUserType $native.Type) -or ($native.Type -band 0x30) -ne 0x10){continue}
            $s=Get-TevaService $name
            if(-not $s){New-TevaObservation $id 'Absent' 'Service absent';continue}
            if($s.Dll){continue} # Shared-host OS services are not MSI-owned standalone executables.
            if($s.Status -eq 'Running'){New-TevaObservation $id 'Healthy' 'Service running; application function not yet established' '' @() 'Runtime' @{ServiceIdentity=$s.Identity};continue}
            if($s.Start -ne 2 -or $s.Trigger){continue}
            if($native.ExitCode -eq 0){continue}
            $v=Get-InstallerCandidate $Context $name
            if(-not $v){if($native.ExitCode -eq 0){continue};New-TevaObservation $id 'Unknown' 'Failed standalone service; exact per-machine MSI ownership not established; vendor-specific recovery may be required';continue}
            $data=[pscustomobject]@{Product=$v.Owner.Id.Product;Package=$v.Owner.Id.Package;Version=$v.Owner.Id.Version;Hash=$v.Hash;Condition=$(if($v.PSObject.Properties['Condition']){$v.Condition}else{''});ServiceIdentity=$s.Identity}
            if((-not (Test-TevaOperationPolicy $Context.Host 'Installer'))){New-TevaObservation $id 'Blocked' "MSI recovery policy not cleared: management $($Context.Host.Managed), Installer scope $($Context.Host.PolicyScopes.Installer); $($v.Reason)" $v.Fingerprint @() 'Runtime' $data;continue}
            if(-not $v.Path -and -not @($v.Urls).Count){New-TevaObservation $id 'Blocked' $v.Reason $v.Fingerprint @() 'Runtime' $data;continue}
            # A resident installer service process does not prove an active transaction. MSI serializes executions.
            $method='msi.online-source';if($v.Path){$method='msi.exact-source'}
            New-TevaObservation $id 'Fault' $v.Reason $v.Fingerprint @($method) 'Runtime' $data
        }catch{New-TevaObservation $id 'Unknown' ('Installer ownership/source probe error '+$_.Exception.HResult)}
    }
}
function Get-TevaMsiLogMarkers([IO.TextReader]$Reader){
    # Fixed grammar only. A custom action name is hashed; never persist log text.
    $actions=[Collections.Generic.List[object]]::new();$codes=@{};$markers=0
    $known=@('InstallInitialize','InstallValidate','InstallFiles','InstallServices','StartServices','StopServices','RegisterProduct','RegisterUser','RegisterClassInfo','RegisterTypeLibraries','WriteRegistryValues','RemoveExistingProducts','InstallFinalize','InstallExecute','InstallExecuteAgain','CostFinalize','FindRelatedProducts','ResolveSource','LaunchConditions','PublishProduct')
    while($null -ne ($line=$Reader.ReadLine())){
        if($line -match '^Action ended [0-9:.]+: ([A-Za-z0-9_.-]{1,128})\. Return value 3\.$'){
            $name=$Matches[1];$markers++
            if($actions.Count -lt 32){$actions.Add([pscustomobject]@{StandardAction=$(if($name -cin $known){$name}else{'CustomOrUnmapped'});ActionHash=(Get-TevaHash $name)})}
        }
        if($line -match '(?i)\bError (1303|1304|1310|1402|1406|1603|1612|1618|1721|1722|1723|1904|1920|1921|1923|1935)\b'){$codes[$Matches[1]]=$true}
    }
    [pscustomobject]@{Status='Parsed';Actions=$actions.ToArray();ErrorCandidates=@($codes.Keys|Sort-Object);FatalMarkers=$markers}
}
function Read-TevaMsiFailureSummary([string]$Path){
    $reader=$null
    try{
        if(-not (Test-Path -LiteralPath $Path -PathType Leaf) -or -not (Test-TevaTrustedDirectory $Path)){throw 'Missing or unsafe log'}
        if((Get-Item -LiteralPath $Path -Force).Length -gt 67108864){return [pscustomobject]@{Status='SizeLimit';Actions=@();ErrorCandidates=@();FatalMarkers=0}}
        $reader=[IO.StreamReader]::new($Path,[Text.Encoding]::Default,$true)
        return (Get-TevaMsiLogMarkers $reader)
    }catch{return [pscustomobject]@{Status='Unavailable';Actions=@();ErrorCandidates=@();FatalMarkers=0}}finally{if($reader){$reader.Dispose()}}
}
function Invoke-TevaLoggedMsi($Context,[string]$Stage){
    # Raw verbose logs can contain credentials. Protect the log in a private directory,
    # retain only structural metadata by default; opt-in keeps the raw log locally.
    $dir=Join-Path $Context.RunDirectory ('msi-log-'+[guid]::NewGuid().ToString('N'));New-TevaRuntimeDirectory $dir
    $log=Join-Path $dir 'private.log'
    # Precreate the log with an explicit protected descriptor, not the account's default owner.
    $acl=[Security.AccessControl.FileSecurity]::new();$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    if($PSVersionTable.PSEdition -eq 'Core'){$handle=[IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($log),[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)}
    else{$handle=[IO.FileStream]::new($log,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)}
    $handle.Dispose()
    if(-not (Test-TevaTrustedDirectory $log)){throw 'Private installer log preflight failed; installer not dispatched'}
    $r=Invoke-TevaProcess (Join-Path $env:SystemRoot 'System32\msiexec.exe') @('/i',$Stage,'REINSTALL=ALL','REINSTALLMODE=avmus','/qn','/norestart','/L*v',$log) -Mutation
    $summary=Read-TevaMsiFailureSummary $log
    $keep=($Context.Options.PSObject.Properties['KeepPrivateMsiLog'] -and $Context.Options.KeepPrivateMsiLog)
    $retention=if(Test-Path -LiteralPath $log -PathType Leaf){'RetainedPrivate'}else{'NotCreated'}
    $code=Get-TevaCodeInfo $r.Code 'MSI'
    $diagnostic='Unavailable'
    try{
        $summaryPath=Join-Path $dir 'summary.json'
        $record=@{Schema=1;PackageHash=(Get-FileHash -LiteralPath $Stage -Algorithm SHA256).Hash;Exit=$r.Code;Category=$code.Category;Log=$summary;RawRetention=$retention;Meaning='Action and error markers are candidates, not root-cause proof; no raw text exported'}
        Write-TevaJson $summaryPath $record -PrivateFile
        $diagnostic=([IO.Path]::GetFileName($dir)+'/summary.json')
        # Remove only our own log, after a durable summary exists and a completed
        # process returned a usable result. Keep unparsed or interrupted logs private.
        if(-not $keep -and $r.Code -ge 0 -and $summary.Status -eq 'Parsed' -and ($r.Code -eq 0 -or $summary.FatalMarkers -gt 0) -and $retention -eq 'RetainedPrivate' -and (Test-TevaTrustedDirectory $log)){
            Remove-Item -LiteralPath $log -Force -ErrorAction Stop
            $record.RawRetention='RemovedAfterSummary';Write-TevaJson $summaryPath $record -PrivateFile
        }
    }catch{} # Do not obscure an executed mutation if diagnostic output fails.
    $r|Add-Member NoteProperty Diagnostic $diagnostic -Force
    return $r
}
function Invoke-TevaAction($Context,$Observation,[string]$Method){
    if($Method -notin @('msi.exact-source','msi.online-source') -or (-not (Test-TevaOperationPolicy $Context.Host 'Installer'))){throw 'Unauthorized MSI method'}
    $name=$Observation.Id.Substring(10);if($name -notmatch '^[A-Za-z0-9_.-]{1,100}$'){throw 'Invalid service identity'}
    $v=Get-InstallerCandidate $Context $name
    if(-not $v -or (Get-TevaHash "$($Observation.Id)|$($v.Fingerprint)") -ne $Observation.Fingerprint){return New-TevaActionResult 'Skipped' 'Source or component changed'}
    $stage=Join-Path $Context.RunDirectory ('msi-'+[guid]::NewGuid().ToString('N')+'.msi')
    $installer=New-Object -ComObject WindowsInstaller.Installer
    try{
        if($Method -eq 'msi.exact-source'){
            if(-not $v.Path){return New-TevaActionResult 'Skipped' 'Local source unavailable'}
            Copy-Item -LiteralPath $v.Path -Destination $stage -ErrorAction Stop
            if((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $v.Hash){throw 'Staged source hash mismatch'}
            if(-not (Test-OriginalMsi $installer $v.Owner $stage $name)){throw 'Staged MSI failed package/publisher identity validation'}
        }else{
            if($Context.Options.Offline -or -not @($v.Urls).Count){return New-TevaActionResult 'Skipped' 'Online source unavailable'}
            $verified=$false
            foreach($url in @($v.Urls|Select-Object -First 4)){
                try{Save-OfficialMsi ([uri]$url) $stage;if(Test-OriginalMsi $installer $v.Owner $stage $name){$verified=$true;break}}catch{}
                if(Test-Path -LiteralPath $stage){Remove-Item -LiteralPath $stage -Force}
            }
            if(-not $verified){return New-TevaActionResult 'Skipped' 'No registered HTTPS source passed download and exact signature/package validation; no installation'}
        }
        $digest=(Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash
        Write-TevaJson "$stage.identity.json" @{Product=$v.Owner.Id.Product;Package=$v.Owner.Id.Package;Hash=$digest;SourceMethod=$Method;PublisherVerified=$true}
        # Windows Installer enforces its own transaction lock; handle 1618 explicitly.
        # Same exact original package, not cached /fomus; does not uninstall the product.
        $r=Invoke-TevaLoggedMsi $Context $stage
        if($r.Code -eq 1618){return New-TevaActionResult 'Skipped' 'Another MSI transaction is in progress (1618); no repair executed'}
        if($r.Code -in @(3010,1641)){return New-TevaActionResult 'Executed' "MSI exit $($r.Code)" $true}
        if($r.Code -ne 0){return New-TevaActionResult 'Failed' "MSI exit $($r.Code); diagnostic: $($r.Diagnostic)"}
        try{
            $restored=Get-TevaService $name
            if(-not $restored -or $restored.Exe -ine $v.Owner.ServiceExe -or -not (Test-TevaNormalPath $restored.Exe) -or -not (Test-TevaTrustedDirectory $v.Owner.ServiceDirectory)){return New-TevaActionResult 'Failed' 'MSI returned zero but expected service image remains unavailable'}
            $restoredSig=Get-AuthenticodeSignature -LiteralPath $restored.Exe
            if($restoredSig.Status -ne 'Valid' -or -not $restoredSig.SignerCertificate -or ($v.Owner.Microsoft -and -not (Test-TevaMicrosoftFile $restored.Exe)) -or (-not $v.Owner.Microsoft -and $restoredSig.SignerCertificate.Thumbprint -ne $v.Owner.Thumbprint)){return New-TevaActionResult 'Failed' 'Restored service signer not verified; no extra start attempted'}
            if($restored.Status -ne 'Running'){
                if($restored.Start -ne 2 -or $restored.Trigger -or $restored.Dependencies.Count -or $restored.Status -ne 'Stopped'){return New-TevaActionResult 'Failed' 'MSI exit 0; service configuration or prerequisites changed; no extra start'}
                Start-Service -Name $name -ErrorAction Stop;$s=Get-Service -Name $name;$s.WaitForStatus('Running',[TimeSpan]::FromSeconds(25));Start-Sleep -Seconds 5
            }
        }catch{return New-TevaActionResult 'Failed' 'MSI exit 0; service start failed'}
        New-TevaActionResult 'Executed' 'Original MSI repaired; independent SCM runtime probe required'
    }finally{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($installer)}
}
function Get-TevaMissingMsiCandidate($Context,[string]$TargetFile){Get-InstallerCandidate $Context '' $TargetFile}
function Invoke-TevaMissingMsiRestore($Context,$Candidate,[string]$TargetFile){
    if(-not (Test-TevaOperationPolicy $Context.Host 'Installer') -or -not $Candidate -or -not $Candidate.Path -or -not (Test-TevaProgramFileTarget $TargetFile)){return New-TevaActionResult 'Skipped' 'Exact trusted local MSI owner/source unavailable'}
    $stage=Join-Path $Context.RunDirectory ('task-msi-'+[guid]::NewGuid().ToString('N')+'.msi');$installer=New-Object -ComObject WindowsInstaller.Installer
    try{
        Copy-Item -LiteralPath $Candidate.Path -Destination $stage -ErrorAction Stop
        if((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $Candidate.Hash -or -not (Test-OriginalMsi $installer $Candidate.Owner $stage '')){return New-TevaActionResult 'Skipped' 'Staged source identity or hash verification failed'}
        Write-TevaJson "$stage.identity.json" @{Product=$Candidate.Owner.Id.Product;Package=$Candidate.Owner.Id.Package;Hash=$Candidate.Hash;SourceMethod='task.msi-restore';PublisherVerified=$true}
        $r=Invoke-TevaLoggedMsi $Context $stage
        if($r.Code -eq 1618){return New-TevaActionResult 'Skipped' 'Another MSI transaction in progress'}
        if($r.Code -in @(3010,1641)){return New-TevaActionResult 'Executed' "MSI exit $($r.Code); reboot pending" $true}
        if($r.Code -ne 0){return New-TevaActionResult 'Failed' "MSI exit $($r.Code); diagnostic: $($r.Diagnostic)"}
        return New-TevaActionResult 'Executed' 'Exact original product repair completed; independent task target identity/signature check required; task not launched'
    }finally{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($installer)}
}
function Get-TevaInvestigation($Context){Get-TevaObservation $Context}
Export-ModuleMember -Function Get-TevaObservation,Get-TevaInvestigation,Invoke-TevaAction,Test-OfficialMsiUri,Test-TevaWingetSource,Get-TevaMissingMsiCandidate,Invoke-TevaMissingMsiRestore,Test-TevaProgramFileTarget,Test-TevaMsiIdentityMatch,Read-TevaMsiFailureSummary,Get-TevaMsiLogMarkers
