$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
function Get-TevaObservation($Context){
    foreach($v in @(Get-Volume|Where-Object {$_.DriveType -eq 'Fixed' -and $_.DriveLetter})){
        $id="storage.volume.$($v.DriveLetter)";if($v.HealthStatus -ne 'Healthy'){New-TevaObservation $id 'Blocked' 'Volume health nonhealthy; assess physical disk and backup before repair';continue}
        if($v.FileSystem -ne 'NTFS'){New-TevaObservation $id 'Preserved' 'Not NTFS; no NTFS repair';continue}
        try{$d=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($v.DriveLetter):'" -OperationTimeoutSec 8;$x=Get-CimInstance Win32_Volume -Filter "DriveLetter='$($v.DriveLetter):'" -OperationTimeoutSec 8
            if($x.DirtyBitSet -eq $true){
                $part=@(Get-Partition -DriveLetter $v.DriveLetter);$disk=@($part|Get-Disk)
                if($part.Count -ne 1 -or $disk.Count -ne 1 -or -not $v.UniqueId -or -not $disk[0].UniqueId -or $disk[0].HealthStatus -ne 'Healthy' -or $disk[0].IsOffline -or $disk[0].IsReadOnly -or $disk[0].BusType -notin @('SATA','NVMe','SAS','ATA')){New-TevaObservation $id 'Blocked' 'Dirty bit set; disk identity/health not qualified for online scan';continue}
                $fp="$($v.UniqueId)|$($disk[0].UniqueId)|$($part[0].PartitionNumber)"
                New-TevaObservation $id 'Fault' 'NTFS dirty bit set on online healthy basic disk; authorized online scan may repair or identify offline work' $fp @('storage.online-scan') 'Configuration' @{VolumeIdentity=(Get-TevaHash $fp)}
            }elseif($x.DirtyBitSet -eq $false){New-TevaObservation $id 'Healthy' 'Volume healthy and dirty bit clear; not a filesystem integrity scan'  '' @() 'Configuration' $(
                $part=@(Get-Partition -DriveLetter $v.DriveLetter);$disk=@($part|Get-Disk)
                if($part.Count -eq 1 -and $disk.Count -eq 1 -and $v.UniqueId -and $disk[0].UniqueId){@{VolumeIdentity=(Get-TevaHash "$($v.UniqueId)|$($disk[0].UniqueId)|$($part[0].PartitionNumber)");LegacyFaultFingerprint=(Get-TevaHash "$id|$($v.UniqueId)|$($disk[0].UniqueId)|$($part[0].PartitionNumber)")}}
            )}else{New-TevaObservation $id 'Unknown' 'Dirty bit unavailable'}}catch{New-TevaObservation $id 'Unknown' 'NTFS dirty bit unavailable'}
    }
    foreach($d in @(Get-Disk)){if($d.HealthStatus -ne 'Healthy' -or $d.IsOffline){New-TevaObservation "storage.disk.$($d.Number)" 'Preserved' 'Nonhealthy or offline disk; no automatic enable/reset'}}
}
function Invoke-TevaAction($Context,$Observation,[string]$Method){
    if($Method -ne 'storage.online-scan' -or $Observation.Id -notmatch '^storage\.volume\.([A-Z])$'){throw 'Invalid volume scan request'}
    $letter=$Matches[1]
    # NTFS online scan only; no surface scan, force dismount, or scheduling of offline work.
    $r=Invoke-TevaProcess (Join-Path $env:SystemRoot 'System32\chkdsk.exe') @("${letter}:",'/scan') -Mutation
    if($r.Code -notin @(0,1)){return New-TevaActionResult 'Failed' "Online scan exit $($r.Code); dirty bit and offline requirements must be assessed"}
    New-TevaActionResult 'Executed' "Online scan exit $($r.Code); independent volume state readback required"
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction
