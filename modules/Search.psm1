$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../core/Common.psm1"
function Test-SearchQuery {
    $conn=[System.Data.OleDb.OleDbConnection]::new('Provider=Search.CollatorDSO;Extended Properties="Application=Windows";')
    try{
        $conn.Open();$cmd=$conn.CreateCommand();$cmd.CommandText='SELECT TOP 1 System.ItemUrl FROM SYSTEMINDEX';$cmd.CommandTimeout=10
        try{$reader=$cmd.ExecuteReader();try{$null=$reader.Read()}finally{$reader.Dispose()}}finally{$cmd.Dispose()}
        return [pscustomobject]@{Ok=$true;Code=0;Corrupt=$false}
    }catch{
        $e=$_.Exception;$corrupt=$false;$hr=$e.HResult
        while($e){if($e.HResult -eq -1073473535){$corrupt=$true};$hr=$e.HResult;$e=$e.InnerException}
        return [pscustomobject]@{Ok=$false;Code=$hr;Corrupt=$corrupt}
    }finally{$conn.Dispose()}
}
function Get-TevaObservation($Context){
    $s=Get-TevaService WSearch
    if(-not $s -or $s.Status -ne 'Running'){New-TevaObservation 'search.query' 'Preserved' 'Search not running or unavailable; see service state';return}
    $q=Test-SearchQuery
    if($q.Ok){New-TevaObservation 'search.query' 'Healthy' 'SystemIndex query passed; index completeness not proven' '' @() 'Functional';return}
    Start-Sleep -Seconds 2;$q2=Test-SearchQuery
    if($q2.Ok){New-TevaObservation 'search.query' 'Healthy' 'Repeated SystemIndex query passed; first failure transient' '' @() 'Functional';return}
    $recent=$false
    if($Context.Events -and $Context.Events.PSObject.Properties['SearchCorrupt']){$recent=[bool]$Context.Events.SearchCorrupt}
    if(-not ($q.Corrupt -and $q2.Corrupt)){New-TevaObservation 'search.query' 'Unknown' "Repeated query failure $($q2.Code); exact current catalog corruption not established (recent event hint: $recent)";return}
    if(-not $Context.Options.AllowSearchCatalogReset){New-TevaObservation 'search.query' 'Blocked' 'Catalog corruption evidence; full reindex requires explicit AllowSearchCatalogReset until native qualification';return}
    if((-not (Test-TevaOperationPolicy $Context.Host 'Search'))){New-TevaObservation 'search.query' 'Blocked' 'Index reset blocked by management/unknown intent';return}
    try{
        if(-not ('TevaSearch.Search' -as [type])){Add-Type -Path "$PSScriptRoot/SearchCatalog.cs"}
        $status=[TevaSearch.Search]::Run($false)
        if($status -notmatch '^TEVA_SEARCH_STATUS:0:'){New-TevaObservation 'search.query' 'Blocked' 'Catalog is not idle or status unavailable; preserve ongoing index work';return}
        $vol=@(Get-Volume|Where-Object DriveType -eq Fixed)
        if(-not $vol.Count -or @($vol|Where-Object HealthStatus -ne Healthy).Count){New-TevaObservation 'search.query' 'Blocked' 'Fixed volume health not established; no index reset';return}
        New-TevaObservation 'search.query' 'Fault' 'Two failed index queries with exact current catalog-corruption signal; catalog idle; reset rebuilds index' "$($q2.Code)|$status" @('search.reset') 'Functional'
    }catch{New-TevaObservation 'search.query' 'Unknown' ('Catalog API/storage precondition error '+$_.Exception.HResult)}
}
function Invoke-TevaAction($Context,$Observation,[string]$Method){
    if($Method -ne 'search.reset'){throw 'Unknown method'}
    if(-not ('TevaSearch.Search' -as [type])){Add-Type -Path "$PSScriptRoot/SearchCatalog.cs"}
    $r=[TevaSearch.Search]::Run($true)
    if($r -ne 'TEVA_SEARCH_RESET_ACCEPTED'){return New-TevaActionResult 'Skipped' 'Catalog not idle or reset not accepted'}
    New-TevaActionResult 'Executed' 'Catalog reset accepted; query will be verified separately; full indexing completion not implied'
}
Export-ModuleMember -Function Get-TevaObservation,Invoke-TevaAction
