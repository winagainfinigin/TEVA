$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
function Get-PresentDevices {
    @(Get-CimInstance Win32_PnPEntity -OperationTimeoutSec 25 | Where-Object {$_.Present -eq $true -and $_.PNPDeviceID})
}
function Test-DriverOffer($Update,$Device,$All){
    $hardware=[string]$Update.DriverHardwareID
    $allowed=@('HIDClass','Image','Camera','Bluetooth','Ports','USBDevice','Sensor','MEDIA')
    if(-not $hardware -or $hardware -notin @($Device.HardwareID) -or $Update.DriverClass -notin $allowed -or $Update.IsInstalled -or $Update.IsHidden -or $Update.IsBeta -or -not $Update.EulaAccepted -or $Update.InstallationBehavior.CanRequestUserInput){return $false}
    if(@($All|Where-Object {$_.PNPDeviceID -ne $Device.PNPDeviceID -and $hardware -in @($_.HardwareID)}).Count){return $false}
    return $true
}
function Get-DriverSearch($Session,[bool]$Online){
    $search=$Session.CreateUpdateSearcher();$search.Online=$Online;$search.CanAutomaticallyUpgradeService=$false
    $r=$search.Search("IsInstalled=0 and IsHidden=0 and Type='Driver'")
    if($r.ResultCode -ne 2){throw 'Driver catalog search incomplete'}
    return $r
}
function Get-DriverCandidates($Context,$All){
    $missing=@($All|Where-Object {$_.ConfigManagerErrorCode -eq 28 -and @($_.HardwareID).Count})
    if(-not $missing.Count){return}
    $session=New-Object -ComObject Microsoft.Update.Session
    $cached=$null;$online=$null;$onlineAttempted=$false
    try{$cached=Get-DriverSearch $session $false}catch{}
    foreach($d in $missing){
        $id='driver.'+(Get-TevaHash ([string]$d.PNPDeviceID)).Substring(0,24)
        $found=@();$method='driver.cached'
        if($cached){$found=@(foreach($u in $cached.Updates){if($u.IsDownloaded -and (Test-DriverOffer $u $d $All)){$u}})}
        if(-not $found.Count -and -not $Context.Options.Offline){
            if(-not $onlineAttempted){$onlineAttempted=$true;try{$online=Get-DriverSearch $session $true}catch{}}
            if($online){$found=@(foreach($u in $online.Updates){if(Test-DriverOffer $u $d $All){$u}});$method='driver.online'}
        }
        if($found.Count -ne 1){New-TevaObservation $id 'Blocked' "Code 28; unique exact hardware-ID driver offer not established (eligible offers $($found.Count)); cached/online catalog may be unavailable";continue}
        $u=$found[0];$data=[pscustomobject]@{UpdateId=[string]$u.Identity.UpdateID;Revision=[int]$u.Identity.RevisionNumber;HardwareHash=(Get-TevaHash ([string]$u.DriverHardwareID));Class=[string]$u.DriverClass;DeviceIdentity=(Get-TevaHash ([string]$d.PNPDeviceID))}
        if($data.UpdateId -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or $data.Revision -lt 1){New-TevaObservation $id 'Blocked' 'Invalid driver update identity';continue}
        New-TevaObservation $id 'Fault' 'Present code-28 peripheral has one exact hardware-ID driver offer; no other present device matches; WUA applicability and trust apply' "$($data.UpdateId)|$($data.Revision)|$($data.HardwareHash)|$($data.Class)" @($method) 'Configuration' $data
    }
}
function Get-TevaObservation($Context){
    $all=@(Get-PresentDevices)
    $missing=@($all|Where-Object ConfigManagerErrorCode -eq 28)
    if(-not $missing.Count){New-TevaObservation 'driver.missing' 'Healthy' 'No present code-28 device found; not a test of all driver functionality' '' @() 'Configuration'}
    foreach($d in @($all|Where-Object ConfigManagerErrorCode -eq 0)){
        $id='driver.'+(Get-TevaHash ([string]$d.PNPDeviceID)).Substring(0,24)
        if($Context.PSObject.Properties['VerifyDrivers'] -and $id -in @($Context.VerifyDrivers)){New-TevaObservation $id 'Healthy' 'Same present device has PnP problem code zero; functional use not tested' '' @() 'Configuration' @{DeviceIdentity=(Get-TevaHash ([string]$d.PNPDeviceID))}}
    }
    if((-not (Test-TevaOperationPolicy $Context.Host 'Drivers'))){
        foreach($d in $missing){New-TevaObservation ('driver.'+(Get-TevaHash ([string]$d.PNPDeviceID)).Substring(0,24)) 'Blocked' 'Code 28; device-install management not cleared'};return
    }
    foreach($d in @($missing|Where-Object {-not @($_.HardwareID).Count})){New-TevaObservation ('driver.'+(Get-TevaHash ([string]$d.PNPDeviceID)).Substring(0,24)) 'Blocked' 'Code 28; hardware ID unavailable'}
    if($missing.Count){Get-DriverCandidates $Context $all}
}
function Invoke-TevaAction($Context,$Observation,[string]$Method){
    if($Method -notin @('driver.cached','driver.online') -or (-not (Test-TevaOperationPolicy $Context.Host 'Drivers')) -or ($Method -eq 'driver.online' -and $Context.Options.Offline)){throw 'Driver method not authorized'}
    $all=@(Get-PresentDevices);$dev=@($all|Where-Object {$_.ConfigManagerErrorCode -eq 28 -and ('driver.'+(Get-TevaHash ([string]$_.PNPDeviceID)).Substring(0,24)) -eq $Observation.Id})
    if($dev.Count -ne 1){return New-TevaActionResult 'Skipped' 'Device changed or no longer has code 28'}
    $data=$Observation.Data;$session=New-Object -ComObject Microsoft.Update.Session;$search=$session.CreateUpdateSearcher();$search.Online=($Method -eq 'driver.online');$search.CanAutomaticallyUpgradeService=$false
    if($data.UpdateId -notmatch '^[0-9a-fA-F-]{36}$' -or $data.Revision -lt 1){throw 'Invalid driver update identity'}
    $r=$search.Search("IsInstalled=0 and IsHidden=0 and Type='Driver' and UpdateID='$($data.UpdateId)' and RevisionNumber=$([int]$data.Revision)")
    if($r.ResultCode -ne 2 -or $r.Updates.Count -ne 1){return New-TevaActionResult 'Skipped' 'Exact driver offer no longer uniquely applicable'}
    $u=$r.Updates.Item(0)
    if(-not (Test-DriverOffer $u $dev[0] $all) -or (Get-TevaHash ([string]$u.DriverHardwareID)) -ne $data.HardwareHash -or $u.DriverClass -ne $data.Class){return New-TevaActionResult 'Skipped' 'Driver applicability changed'}
    $sys=New-Object -ComObject Microsoft.Update.SystemInfo;$inst=$session.CreateUpdateInstaller()
    if($inst.IsBusy -or $inst.RebootRequiredBeforeInstallation -or $sys.RebootRequired){return New-TevaActionResult 'Skipped' 'Servicing busy or reboot pending'}
    $coll=New-Object -ComObject Microsoft.Update.UpdateColl;[void]$coll.Add($u)
    if(-not $u.IsDownloaded){
        if($Method -eq 'driver.cached'){return New-TevaActionResult 'Skipped' 'Cached payload unavailable'}
        $dl=$session.CreateUpdateDownloader();$dl.Updates=$coll;$d=$dl.Download();if($d.ResultCode -ne 2 -or $d.GetUpdateResult(0).ResultCode -ne 2 -or -not $u.IsDownloaded){return New-TevaActionResult 'Failed' 'Driver download failed'}
    }
    $all=@(Get-PresentDevices);$dev=@($all|Where-Object {$_.ConfigManagerErrorCode -eq 28 -and ('driver.'+(Get-TevaHash ([string]$_.PNPDeviceID)).Substring(0,24)) -eq $Observation.Id})
    if($dev.Count -ne 1 -or -not (Test-DriverOffer $u $dev[0] $all) -or $inst.IsBusy -or $inst.RebootRequiredBeforeInstallation -or $sys.RebootRequired){return New-TevaActionResult 'Skipped' 'Device or installer state changed during acquisition'}
    $inst.Updates=$coll;$inst.AllowSourcePrompts=$false;$inst.ForceQuiet=$true;$ir=$inst.Install();$ur=$ir.GetUpdateResult(0)
    if($ir.ResultCode -ne 2 -or $ur.ResultCode -ne 2){return New-TevaActionResult 'Failed' "Driver install result $($ir.ResultCode)/$($ur.ResultCode), HRESULT $($ur.HResult)" ([bool]($ir.RebootRequired -or $ur.RebootRequired))}
    New-TevaActionResult 'Executed' 'WUA installed exact driver; independent same-device PnP status follows' ([bool]($ir.RebootRequired -or $ur.RebootRequired))
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction,Test-DriverOffer
