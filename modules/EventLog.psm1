$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
function Get-TevaObservation($Context) {
    # Does not depend on the optional historical collection.
    $svc=Get-TevaService 'EventLog'
    if (-not $svc -or $svc.Status -ne 'Running') {New-TevaObservation 'eventlog.api' 'Blocked' 'EventLog runtime unavailable; see SCM observation';return}
    try {
        $session=[Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
        foreach ($n in @('System','Application')) {
            $cfg=[Diagnostics.Eventing.Reader.EventLogConfiguration]::new($n)
            try {if (-not $cfg.IsEnabled) {New-TevaObservation "eventlog.$n" 'Preserved' 'Channel disabled; preserve policy';continue}} finally {$cfg.Dispose()}
            $info=$session.GetLogInformation($n,[Diagnostics.Eventing.Reader.PathType]::LogName)
            $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($n,[Diagnostics.Eventing.Reader.PathType]::LogName)
            try {$record=$reader.ReadEvent([TimeSpan]::FromSeconds(3));if($record){$record.Dispose()}} finally {$reader.Dispose()}
            New-TevaObservation "eventlog.$n" 'Healthy' 'Native channel metadata and bounded record read succeeded (empty valid)' '' @() 'Functional'
        }
    } catch {New-TevaObservation 'eventlog.api' 'Unknown' ('Native channel query error '+$_.Exception.HResult)}
}
Export-ModuleMember -Function Get-TevaObservation
