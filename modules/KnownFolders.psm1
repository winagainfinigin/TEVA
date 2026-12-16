$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
$catalog=@{
    Desktop=@('Desktop','Desktop');Documents=@('Documents','Personal');Favorites=@('Favorites','Favorites');Downloads=@('Downloads','{374DE290-123F-4565-9164-39C4925E467B}');Music=@('Music','My Music');Pictures=@('Pictures','My Pictures');Videos=@('Videos','My Video');INetCache=@('AppData\Local\Microsoft\Windows\INetCache','Cache')
}
function Expand-SystemFolder([string]$Value,[string]$Base){
    $v=$Value
    $v=[regex]::Replace($v,'(?i)%USERPROFILE%',{param($m) $Base})
    $v=[regex]::Replace($v,'(?i)%LOCALAPPDATA%',{param($m) (Join-Path $Base 'AppData\Local')})
    $v=[regex]::Replace($v,'(?i)%APPDATA%',{param($m) (Join-Path $Base 'AppData\Roaming')})
    $v=[regex]::Replace($v,'(?i)%SYSTEMROOT%|%WINDIR%',{param($m) $env:SystemRoot})
    $v=[regex]::Replace($v,'(?i)%SYSTEMDRIVE%',{param($m) [IO.Path]::GetPathRoot($Base).TrimEnd('\')})
    if($v -notmatch '%' -and $v -match '^[A-Za-z]:\\'){try{return [IO.Path]::GetFullPath($v).TrimEnd('\')}catch{}}
    return $v.TrimEnd('\')
}
function Test-SystemDirectoryAcl([string]$Path,[bool]$ForChildren){
    $acl=Get-Acl -LiteralPath $Path
    $allow=$false
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        $sid=$rule.IdentityReference.Value
        if($ForChildren -and -not ($rule.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ContainerInherit)){continue}
        if(-not $ForChildren -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)){continue}
        if($rule.AccessControlType -eq 'Deny' -and $sid -in @('S-1-5-18','S-1-1-0','S-1-5-11','S-1-5-32-544')){return $false}
        if($rule.AccessControlType -eq 'Allow' -and $sid -eq 'S-1-5-18' -and ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify) -eq [Security.AccessControl.FileSystemRights]::Modify){$allow=$true}
    }
    return $allow
}
function Test-TevaDirectoryRead([string]$Path){
    $enumerator=$null
    try{$enumerator=[IO.Directory]::EnumerateFileSystemEntries($Path).GetEnumerator();$null=$enumerator.MoveNext();return $true}catch{return $false}finally{if($enumerator -is [IDisposable]){$enumerator.Dispose()}}
}
function Get-TevaObservation($Context) {
    $base=Join-Path $env:SystemRoot 'System32\config\systemprofile'
    $reg=Get-TevaRawRegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-18' 'ProfileImagePath'
    if ([Environment]::ExpandEnvironmentVariables([string]$reg).TrimEnd('\') -ine $base -or -not (Test-TevaTrustedDirectory $base)) {New-TevaObservation 'folder.systemprofile' 'Blocked' 'SYSTEM profile path or restrictive parent ACL not verified';return}
    $shellPath='Registry::HKEY_USERS\S-1-5-18\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $shell=Test-Path -LiteralPath $shellPath
    foreach ($leaf in @($catalog.Keys|Sort-Object)) {
        $id="folder.SYSTEM.$leaf";$path=Join-Path $base $catalog[$leaf][0];$parent=[IO.Path]::GetDirectoryName($path)
        try{
            $mapped=$false;$regName=$catalog[$leaf][1]
            if($shell){
                $raw=Get-TevaRawRegistryValue $shellPath $regName
                if($null -ne $raw){
                    $resolved=Expand-SystemFolder ([string]$raw) $base
                    if($resolved -match '%' -or $resolved -notmatch '^[A-Za-z]:\\'){New-TevaObservation $id 'Unknown' 'SYSTEM mapping contains unsupported expansion or nonlocal path';continue}
                    if($resolved -ine $path){New-TevaObservation $id 'Preserved' 'Raw SYSTEM mapping resolves to a different path; preserve redirection';continue}
                    $mapped=$true
                }
            }
            if(-not (Test-TevaTrustedDirectory $parent)){New-TevaObservation $id 'Blocked' 'Parent missing, redirected, or trust/ACL not verified; no recursive creation';continue}
            $aclHash=Get-TevaHash (Get-Acl -LiteralPath $parent).Sddl
            $existing=@(Get-ChildItem -LiteralPath $parent -Force -ErrorAction Stop|Where-Object Name -ieq ([IO.Path]::GetFileName($path)))
            if($existing.Count){
                if($existing[0].PSIsContainer -and (Test-TevaNormalPath $path) -and (Test-SystemDirectoryAcl $path $false)){New-TevaObservation $id 'Healthy' ('Directory and SYSTEM modify ACE checked; current administrator directory enumeration '+$(if(Test-TevaDirectoryRead $path){'succeeded'}else{'unavailable'})+'; SYSTEM traversal/effective token access not proven') $aclHash @() 'Configuration' @{FolderIdentity=(Get-TevaHash $path.ToLowerInvariant())}}else{New-TevaObservation $id 'Blocked' 'Existing object type or SYSTEM ACL not verified; preserve existing object'}
                continue
            }
            if(-not (Test-SystemDirectoryAcl $parent $true)){New-TevaObservation $id 'Blocked' 'Parent inheritable SYSTEM modify ACE not confirmed';continue}
            $hint=$leaf -in @($Context.Events.FolderHints)
            if(-not $mapped -and -not $hint){New-TevaObservation $id 'Unknown' 'Missing optional directory; no matching SYSTEM mapping or recent missing-folder event';continue}
            New-TevaObservation $id 'Fault' 'Confirmed absent standard SYSTEM directory with matching mapping or event' "$aclHash|$mapped|$hint" @('folder.create') 'Configuration' @{FolderIdentity=(Get-TevaHash $path.ToLowerInvariant())}
        }catch{New-TevaObservation $id 'Unknown' ('Folder access or descriptor error '+$_.Exception.HResult)}
    }
}
function Invoke-TevaAction($Context,$Observation,[string]$Method) {
    if ($Method -ne 'folder.create') {throw 'Unknown method'}
    $leaf=$Observation.Id.Substring('folder.SYSTEM.'.Length)
    if (-not $catalog.ContainsKey($leaf)) {throw 'Unknown folder'}
    $base=Join-Path $env:SystemRoot 'System32\config\systemprofile';$path=Join-Path $base $catalog[$leaf][0];$parent=[IO.Path]::GetDirectoryName($path)
    if (-not (Test-TevaTrustedDirectory $parent) -or -not (Test-SystemDirectoryAcl $parent $true)) {throw 'Parent security changed'}
    # New-Item without Force cannot replace any existing object.
    New-Item -ItemType Directory -Path $path -ErrorAction Stop | Out-Null
    New-TevaActionResult 'Executed' 'Created standard folder with inherited security; no deletion or ACL edits'
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction,Expand-SystemFolder
