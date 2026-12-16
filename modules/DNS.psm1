$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
Import-Module "$PSScriptRoot/../core/DiagnosticDepth.psm1" -ErrorAction Stop
function Get-HostsCacheObservation {
    $id='dns.hosts-cache'
    try{
        $db=[Environment]::ExpandEnvironmentVariables([string](Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name DataBasePath))
        $path=Join-Path $db 'hosts'
        if(-not (Test-TevaNormalPath $path)){return (New-TevaObservation $id 'Unknown' 'Configured hosts file missing, inaccessible or redirected; no contents replaced')}
        if((Get-Item -LiteralPath $path).Length -gt 1048576){return (New-TevaObservation $id 'Preserved' 'Hosts file exceeds bounded parsing budget')}
        if(@(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop).Count){return (New-TevaObservation $id 'Preserved' 'Effective NRPT policy present; avoid interpreting split-DNS cache as a hosts failure')}
        $before=Get-FileHash -LiteralPath $path -Algorithm SHA256
        $names=@{}
        foreach($line in [IO.File]::ReadAllLines($path)){
            $fields=@(($line -split '#',2)[0].Trim() -split '\s+'|Where-Object {$_})
            if($fields.Count -lt 2){continue}
            $ip=$null;if(-not [Net.IPAddress]::TryParse($fields[0],[ref]$ip)){continue}
            foreach($name in @($fields|Select-Object -Skip 1)){
                if($name -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' -or $name -notmatch '\.' -or $name -match '(?i)(^|\.)localhost\.?$'){continue}
                $name=$name.TrimEnd('.')
                if(-not $names.ContainsKey($name)){$names[$name]=@()}
                $names[$name]=@($names[$name])+@($ip.ToString())
            }
        }
        $tested=0;$unknown=0;$mismatch=@()
        foreach($name in @($names.Keys|Sort-Object|Select-Object -First 16)){
            $expected=@($names[$name]|Sort-Object -Unique)
            if($expected.Count -ne 1 -or $expected[0] -notmatch '^\d+\.\d+\.\d+\.\d+$'){continue}
            $tested++
            try{$answers=@(Resolve-DnsName -Name ($name.TrimEnd('.')+'.') -Type A -CacheOnly -DnsOnly -ErrorAction Stop|Where-Object IPAddress|ForEach-Object IPAddress|Sort-Object -Unique)}catch{$answers=@()}
            if(-not $answers.Count){$unknown++;continue}
            if($answers.Count -ne 1 -or $answers[0] -ne $expected[0]){$mismatch+=Get-TevaHash "$name|$($expected[0])|$($answers -join ',')"}
        }
        if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $before.Hash){return (New-TevaObservation $id 'Unknown' 'Hosts content changed during check; no cache repair')}
        if($mismatch.Count){return (New-TevaObservation $id 'Fault' 'Cache-only DNS answers conflict with explicit unambiguous IPv4 hosts mapping; refresh cache without changing file' ($before.Hash+'|'+($mismatch -join '|')) @('dns.hosts-refresh') 'Functional' @{ResolverIdentity=$before.Hash})}
        if($tested -gt 0 -and $unknown -eq 0){return (New-TevaObservation $id 'Healthy' "Cache-only answers matched $tested explicit IPv4 hosts mappings; service file reread not established" '' @() 'Functional' @{ResolverIdentity=$before.Hash})}
        if($tested -eq 0){return (New-TevaObservation $id 'Preserved' 'No unambiguous non-localhost IPv4 hosts mapping to test')}
        return (New-TevaObservation $id 'Unknown' 'Cache-only query did not return all configured entries; actual service read not established')
    }catch{return (New-TevaObservation $id 'Unknown' ('Hosts-cache functional probe failed: '+$_.Exception.HResult))}
}
function Get-TevaObservation($Context) {
    try{
        $db=[Environment]::ExpandEnvironmentVariables([string](Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name DataBasePath));$path=Join-Path $db 'hosts'
        if(-not (Test-TevaNormalPath $path)){throw 'Hosts path unverified'}
        $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        try{if($stream.Length -gt 1048576){throw 'Hosts budget'};$buffer=New-Object byte[] ([int]$stream.Length);$read=0;while($read -lt $buffer.Length){$n=$stream.Read($buffer,$read,$buffer.Length-$read);if($n -le 0){throw 'Short read'};$read+=$n};if($stream.Length -ne $buffer.Length){throw 'Hosts changed'}}finally{$stream.Dispose()}
        $structure=Get-TevaHostsStructure $buffer
        $state=if($structure.Outcome -eq 'Parsed' -and -not $structure.Malformed){'Healthy'}else{'Unknown'}
        New-TevaObservation 'dns.hosts-structure' $state "Encoding $($structure.Encoding); $($structure.Outcome); entries $($structure.Entries); syntax candidates $($structure.Malformed); repeated names $($structure.RepeatedNames); no file contents exported; resolver compatibility not inferred" '' @() 'Observation'
    }catch{New-TevaObservation 'dns.hosts-structure' 'Unknown' 'Bounded hosts structure query unavailable; preserve configured file'}
    Get-HostsCacheObservation
    try {$udp=[Net.Sockets.UdpClient]::new(0);try {New-TevaObservation 'dns.udp-bind' 'Healthy' 'IPv4 ephemeral UDP socket allocation succeeded' '' @() 'Functional'}finally{$udp.Dispose()}} catch {New-TevaObservation 'dns.udp-bind' 'Unknown' 'UDP bind failed; identify owner/pressure before changing port policy'}
    try {$null=Get-DnsClientNrptPolicy -Effective;New-TevaObservation 'dns.nrpt' 'Healthy' 'Effective policy enumeration succeeded; namespace behavior not verified' '' @() 'Observation'}catch{New-TevaObservation 'dns.nrpt' 'Unknown' 'Effective policy query failed; preserve VPN and policy rules'}
    if ($Context.Options.Offline -or -not $Context.Options.DnsTestName) {New-TevaObservation 'dns.resolution' 'Unknown' 'No authorized DNS test name or offline mode';return}
    $name=[string]$Context.Options.DnsTestName
    $servers=@(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.ServerAddresses.Count -gt 0 -and (Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue).Status -eq 'Up'} | ForEach-Object ServerAddresses | Sort-Object -Unique)
    $resolverIdentity=Get-TevaHash ($name+'|'+($servers -join '|'))
    try {$answer=@(Resolve-DnsName -Name $name -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object IPAddress);if($answer.Count){New-TevaObservation 'dns.resolution' 'Healthy' 'Configured DNS resolution returned an address' '' @() 'Functional' @{ResolverIdentity=$resolverIdentity};return}}catch{}
    # Do not bypass split-DNS or test arbitrary public resolvers. A cached failure alone is insufficient.
    if ($servers.Count -ne 1 -or @(Get-DnsClientNrptPolicy -Effective).Count) {New-TevaObservation 'dns.resolution' 'Unknown' 'Default query failed; multiple resolvers or NRPT prevents isolated cache attribution';return}
    try {$direct=@(Resolve-DnsName -Name $name -Server $servers[0] -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop|Where-Object IPAddress)}catch{$direct=@()}
    if ($direct.Count) {New-TevaObservation 'dns.resolution' 'Fault' 'Default query failed while configured resolver answered; one cache refresh justified' "$name|$($servers[0])" @('dns.flush') 'Functional' @{ResolverIdentity=$resolverIdentity};return}
    New-TevaObservation 'dns.resolution' 'Unknown' 'Both configured DNS paths failed; no cache reset'
}
function Invoke-TevaAction($Context,$Observation,[string]$Method) {
    if ($Method -notin @('dns.flush','dns.hosts-refresh')) {throw 'Unknown method'}
    Clear-DnsClientCache -ErrorAction Stop
    New-TevaActionResult 'Executed' 'DNS cache flushed; independent query required'
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction
