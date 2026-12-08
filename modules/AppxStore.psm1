$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
function Test-InteractiveUser {
    $current=[Security.Principal.WindowsIdentity]::GetCurrent()
    $console=(Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 8).UserName
    return ($console -and $console -ieq $current.Name -and [Diagnostics.Process]::GetCurrentProcess().SessionId -ne 0)
}
function Get-TevaObservation($Context) {
    if(-not (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue)){New-TevaObservation 'appx.inventory' 'Absent' 'Inbox AppX module unavailable';return}
    $packages=@(Get-AppxPackage -PackageTypeFilter Main,Framework -ErrorAction Stop)
    New-TevaObservation 'appx.inventory' 'Healthy' 'Current-user package enumeration succeeded; not an app launch test' '' @() 'Observation'
    $target=[string]$Context.Options.AppxPackageName
    foreach($p in @($packages|Where-Object {[string]$_.Status -ne 'Ok' -or $_.Name -eq $target -or ('appx.'+$_.PackageFamilyName) -in @($Context.VerifyAppx)})){
        if($p.Name -notmatch '^[A-Za-z0-9.-]{1,100}$' -or $p.PackageFamilyName -notmatch '^[A-Za-z0-9.-]+_[a-z0-9]+$'){continue}
        $id="appx.$($p.PackageFamilyName)";$status=[string]$p.Status
        $fp="$($p.PackageFullName)|$status|$($Context.Host.User)"
        try{
        if($status -eq 'Ok'){New-TevaObservation $id 'Healthy' 'Registration status Ok; launch not tested' $fp @() 'Configuration' @{FullName=$p.PackageFullName;Family=$p.PackageFamilyName};continue}
        if($p.IsResourcePackage){New-TevaObservation $id 'Unknown' "Resource package status $status; no independent resource failure established" $fp;continue}
        if($p.IsFramework){
            $dependents=@($packages|Where-Object {-not $_.IsFramework -and [string]$_.Status -match 'DependencyIssue|NeedsRemediation' -and @($_.Dependencies|Where-Object PackageFullName -ceq $p.PackageFullName).Count})
            if(-not $dependents.Count -or $status -notmatch 'NeedsRemediation|DependencyIssue'){New-TevaObservation $id 'Unknown' "Framework status $status; qualifying dependent registration fault not established" $fp;continue}
        }
        if((-not (Test-TevaOperationPolicy $Context.Host 'AppxStore'))){New-TevaObservation $id 'Blocked' 'App package management not cleared' $fp;continue}
        if($p.Name -ine $target -and $status -notmatch 'NeedsRemediation|DependencyIssue'){New-TevaObservation $id 'Blocked' "Status $status alone does not establish a repairable registration fault" $fp;continue}
        if([string]$p.SignatureKind -notin @('Store','System')){New-TevaObservation $id 'Blocked' 'Store/System package identity not established' $fp;continue}
        if($status -match 'Tampered|Modified|License|Offline|Disabled|Servicing|DeploymentInProgress' -or -not (Test-InteractiveUser)){New-TevaObservation $id 'Blocked' 'Package integrity/license/operation or interactive-user context prevents registration' $fp;continue}
        if(-not $p.InstallLocation){New-TevaObservation $id 'Blocked' 'Registered payload location absent';continue}
        $manifest=Join-Path $p.InstallLocation 'AppxManifest.xml'
        $roots=@((Join-Path $env:ProgramFiles 'WindowsApps'),(Join-Path $env:SystemRoot 'SystemApps'))
        try{$roots+=@(Get-AppxVolume -ErrorAction Stop|Where-Object PackageStorePath|ForEach-Object PackageStorePath)}catch{}
        $protected=@($roots|Where-Object {$p.InstallLocation.StartsWith($_.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)})
        if(-not $protected.Count -or -not (Test-TevaNormalPath $manifest) -or -not (Test-TevaTrustedDirectory $p.InstallLocation) -or -not (Test-TevaTrustedDirectory $manifest)){New-TevaObservation $id 'Blocked' 'Existing protected package manifest not accessible';continue}
        $m=Get-AppxPackageManifest -Package $p.PackageFullName
        if($m.Package.Identity.Name -ne $p.Name -or $m.Package.Identity.Version -ne [string]$p.Version -or $m.Package.Identity.Publisher -ne $p.Publisher){New-TevaObservation $id 'Blocked' 'Manifest and registered package identity differ';continue}
        $bad=@($p.Dependencies|Where-Object {[string]$_.Status -ne 'Ok'});if($bad.Count){New-TevaObservation $id 'Blocked' 'Registered package dependency not healthy';continue}
        $methods=@('appx.register')
        if(-not $p.IsFramework -and (Get-Command Add-AppxPackage).Parameters.ContainsKey('RegisterByFamilyName')){$methods+='appx.family'}
        New-TevaObservation $id 'Fault' 'Registered Store/System app has qualified abnormal registration; existing identity and dependencies checked' $fp $methods 'Configuration' ([pscustomobject]@{FullName=$p.PackageFullName;Family=$p.PackageFamilyName})
        }catch{New-TevaObservation $id 'Unknown' ('Package-specific registration probe failed: '+$_.Exception.HResult) $fp}
    }
    if($target -and -not @($packages|Where-Object Name -ieq $target).Count){New-TevaObservation 'appx.target' 'Blocked' 'Target not registered to current user; staged/official package identity not established'}
}
function Invoke-TevaAction($Context,$Observation,[string]$Method){
    if(-not (Test-InteractiveUser)){throw 'Interactive user changed'}
    $p=@(Get-AppxPackage -PackageTypeFilter Main,Framework|Where-Object PackageFullName -ceq $Observation.Data.FullName)
    if($p.Count -ne 1){return New-TevaActionResult 'Skipped' 'Exact package no longer uniquely registered'}
    try {if($Method -eq 'appx.register'){Add-AppxPackage -Path (Join-Path $p[0].InstallLocation 'AppxManifest.xml') -Register -DisableDevelopmentMode -ErrorAction Stop | Out-Null}
    elseif($Method -eq 'appx.family'){Add-AppxPackage -RegisterByFamilyName -MainPackage $p[0].PackageFamilyName -ErrorAction Stop|Out-Null}
    else {throw 'Unknown method'}}catch{return New-TevaActionResult 'Failed' ('Registration API error '+$_.Exception.HResult)}
    New-TevaActionResult 'Executed' 'Registration API returned; independent status readback required'
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction
