$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/Common.psm1" -ErrorAction Stop
# Advisory only. No commands, URLs or event text are executed. Do not feed these rows to the planner.
function New-TevaSuggestion([string]$Issue,[string]$Priority,[string]$NextStep,[string]$Research,[string]$Reference='',[string]$Avoid=''){
    [pscustomobject]@{Issue=$Issue;Priority=$Priority;NextStep=$NextStep;Research=$Research;Reference=$Reference;Avoid=$Avoid}
}
function Get-TevaRecommendations($Report,$Ledger,[int]$Build){
    foreach($incident in @($Report.Incidents)){
        if(-not $incident){continue}
        $id=[string]$incident.Id;$kind=[string]$incident.Classification
        $ids=@($incident.Observations|ForEach-Object Id)
        $rows=@($Report.Final|Where-Object Id -in $ids)
        $plans=@($Report.RemainingPlan|Where-Object {$_.Issue -in $ids -and $_.Method})
        $failed=@($Ledger.Values|Where-Object {$_.Issue -in $ids -and $_.State -eq 'Failed'})
        if(@($Report.Pending|Where-Object Issue -in $ids).Count){
            New-TevaSuggestion $id 'ReconcileFirst' 'Review the pending method/state and actual current state before any retry. For supported rollback conflicts see the explicit keyed conflict review in docs/RECOVERY.md; no automatic replay.' 'See docs/RECOVERY.md and the pending attempt in report.json.' '' 'Do not erase the ledger or dispatch the same mutation again.';continue
        }
        if($id -eq 'platform.tpm-restart'){
            $next=switch($kind){
                'PendingPhysicalPresenceOperation'{'Review the exact firmware operation, its owner and accessible recovery information before restarting. Do not approve a firmware prompt or assume a previous response describes the pending request.'}
                'PhysicalPresencePrerequisite'{'Review detailed provisioning flags and exact pending operation before any restart; preserve current keys and recovery information.'}
                'ConfirmedRestartRequirement'{'Confirm the pending physical-presence request is known and absent, and review detailed flags and accessible recovery information before considering the indicated authorized reboot or shutdown. Recheck diagnostics and the original symptom afterward.'}
                'InconclusiveStatusDiscrepancy'{'No actionable TPM defect established. Preserve configuration; recheck the marker at a future independently appropriate restart, and investigate the original symptom only if it persists.'}
                'ConfirmedScopedReadinessFailure'{'Investigate exact provisioning state, policy and affected feature; no automatic TPM repair is authorized.'}
                'AttestationReadinessLimitation'{'Determine whether attestation is required and supported in the intended context; investigate the actual attestation symptom if present.'}
                default{'Collect missing read-only TPM evidence; do not restart solely on the basis of an unverified marker, particularly if pending firmware operations are unknown.'}
            }
            New-TevaSuggestion $id 'EvidenceNeeded' $next 'Get-Tpm, Win32_Tpm readiness, physical-presence request/response and attestation readiness; same-machine boot comparison.' 'https://learn.microsoft.com/en-us/windows/win32/secprov/win32-tpm-isreadyinformation' 'Do not clear TPM, update firmware, delete credentials, change protectors, or submit/approve/cancel physical-presence requests based on this finding.';continue
        }
        if($id -like 'service-transition.*'){
            New-TevaSuggestion $id 'InvestigateIfAffected' 'Check the intended dependent feature and repeat bounded SCM checkpoint observation. If a restart is appropriate and authorized, compare the original service transition and feature after reboot.' 'QueryServiceStatusEx checkpoint, wait hint, SCM status and service-specific logs.' 'https://learn.microsoft.com/windows/win32/api/winsvc/ns-winsvc-service_status_process' 'Do not terminate shared service host processes or force-enable optional services.';continue
        }
        if($kind -eq 'DiagnosticLimitation'){
            if($id -eq 'dns.hosts-access'){
                New-TevaSuggestion $id 'NoFaultEstablished' 'If DNS works, leave permissions alone. If a hosts mapping actually fails, compare the configured hosts path and intended mapping with the resolver result, then correlate the specific denied operation.' 'DNS Client 1012, configured DataBasePath, actual service-context access versus administrator access.' 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/troubleshoot-dns-client-resolution-issues' 'Do not reset hosts ACLs or weaken process protection because token access was denied.'
            }else{
                New-TevaSuggestion $id 'NoFaultEstablished' 'If firewall behavior is normal, leave it unchanged. For a reproducible rule or connection failure, inspect the applicable profile, effective rule and exact denied operation.' 'Firewall policy store, group policy ownership, relevant firewall event and operation-specific access.' '' 'Do not reset rules, change service ACLs or bypass protected tokens.'
            };continue
        }
        if($kind -eq 'RetirementCandidate'){
            New-TevaSuggestion $id 'Low_IfUnused' 'Check whether any application still requires offline maps. If unused, no functional recovery is established as necessary; if required, confirm support on this Windows build before choosing an approved mitigation.' 'Windows Maps platform lifecycle and the exact MapsBroker service on this build.' 'https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features' 'Deprecation is not proof of the service failure cause; do not disable or delete it automatically.';continue
        }
        if($id -like 'service.*' -and @($failed|Where-Object {$_.Method -in @('msi.exact-source','msi.online-source','task.msi-restore') -and $_.Reason -match '^MSI exit 1603(?:;|$)'}).Count){
            $version=@($rows|Where-Object {$_.Module -eq 'Installer' -and $_.Data -and $_.Data.Version -match '^[0-9]+(?:\.[0-9]+){1,3}$'}|ForEach-Object {$_.Data.Version}|Select-Object -First 1)
            $research="Exact service $id; MSI error 1603; service-specific error shown above; vendor release/support notes, dependency and interface registration."
            if($version.Count){$research+=' Installed package version: '+$version[0]+'.'}
            $next='Check actual dependent application or device functionality. Inspect existing private MSI failure evidence if available and Application/MsiInstaller events near the failed attempt; the historical attempt may have no verbose log. Identify the failing standard or custom action and prerequisite before selecting a distinct vendor-supported recovery.'
            if($id -eq 'service.XboxService'){$next='Test controller and Xbox-related input functionality first. '+$next+' Keep XboxService distinct from GameInput; verify exact ownership before replacing anything.'}
            New-TevaSuggestion $id 'InvestigateIfAffected' $next $research 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/application-management/msi-installation-error-1603' '1603 is generic. Do not rerun the equivalent MSI solely to collect a log, uninstall unrelated input software or guess at COM registration.';continue
        }
        if($id -eq 'tasks.inventory'){
            New-TevaSuggestion $id 'EvidenceNeeded' 'The bounded task inventory is incomplete. Inspect relevant tasks individually in Task Scheduler if a feature fails; no task defect follows from reaching the enumeration cap.' 'Task Scheduler inventory coverage and exact affected task.' '' 'Do not disable or delete tasks to reduce the inventory count.';continue
        }
        if($kind -eq 'ConfirmedConfigurationDefect' -and @($rows|Where-Object Module -eq 'Tasks').Count){
            $windowsTarget=@($rows|Where-Object {$_.Reason -match 'Windows-directory target'}).Count -gt 0
            if($windowsTarget){
                $next='Inspect the task action, principal, target path and actual dependent feature behavior; establish exact installed Windows component ownership and whether the task is still supported on this build.'
                if(@($rows|Where-Object {$_.Reason -match 'resource protection Protected;'}).Count){$next+=' Resource-protection membership was reported: review targeted System File Checker verification and Microsoft-managed protected-file recovery in docs/RC10-REVIEW.md; no automatic replacement authorized.'}
                if($id -eq 'task.USO_UxBroker'){$next+=' Check Settings > Windows Update for actual update and notification failures.'}
                if($Build -ge 22621){$next+=' If the feature is broken and Windows Update repair reinstall is offered in Settings > System > Recovery, review that supported option with a backup and explicit authorization; it requires a restart.'}
                else{$next+=' If the feature is broken, review supported compatible repair-install options with a backup and explicit authorization.'}
                New-TevaSuggestion $id 'InvestigateIfAffected' $next 'Exact scheduled-task action and last result; installed component identity and build-compatible recovery.' 'https://support.microsoft.com/en-us/windows/deployment/install-upgrade/fix-issues-by-reinstalling-the-current-version-of-windows' 'Do not copy a similarly named executable from another build, run arbitrary tasks, or delete the task to hide its failure.'
            }else{New-TevaSuggestion $id 'InvestigateIfAffected' 'Verify the exact task action and owning product; use its supported repair procedure if the feature is needed.' 'Task Scheduler action, executable target, installed product ownership and current task error.' '' 'Do not reconstruct a task from guessed XML or force-run it.'};continue
        }
        if($id -like 'appx.*' -and $kind -in @('EvidenceIncomplete','BlockedAssessment')){
            New-TevaSuggestion $id 'NoFaultEstablished' 'Test the affected application in the intended user session. If it fails, identify the exact dependent package and deployment HRESULT; use the publisher-supported update or app Repair option if applicable.' 'Package identity, framework dependency and deployment activity; not just package status.' 'https://learn.microsoft.com/en-us/windows/win32/appxpkg/troubleshooting' 'Do not remove an unavailable framework or reset all packages based on status alone.';continue
        }
        $module=@($incident.Observations|ForEach-Object Module|Select-Object -First 1)
        $next=switch([string]($module -join '')){
            'Services' {'Check the owning service, actual feature failure, documented startup behavior, dependency and specific SCM error.'}
            'Installer' {'Review exact installed product, signature, compatible source and previous installation failure evidence.'}
            'Drivers' {'Identify the affected device and hardware ID; confirm current problem code and vendor-supported compatible driver.'}
            'Storage' {'Check current volume/device health and back up important data before considering any intensive repair.'}
            'KnownFolders' {'Verify the actual account context, intended folder path, redirection and access before changing anything.'}
            'WindowsUpdate' {'Check current update history and applicable update identity; distinguish pending restart, policy and actual install failure.'}
            'WMI' {'Identify failing provider or client query; do not infer repository corruption from event history.'}
            'Counters' {'Check the specific failing native counter and its owning provider; distinguish missing localization, registration and sampling errors before reconstruction.'}
            'EventLog' {'Check the Event Log service and specific channel/provider availability. A disabled or absent optional channel is not corruption; avoid clearing or enabling logs just for TEVA.'}
            'Defender' {'Check current security product, Defender mode, signature age and update result. Passive mode or organization policy may be intentional.'}
            'Tasks' {'Inspect the exact task action, owner and last result; confirm current feature impact before any supported task repair.'}
            'AppxStore' {'Identify the exact package, intended user, dependent application and actual deployment result; do not reset unrelated apps.'}
            'Search' {'Reproduce the search/indexing failure and check catalog status before considering a rebuild.'}
            'DNS' {'Reproduce the specific name-resolution failure and identify the resolver, namespace and policy.'}
            'Firewall' {'Reproduce the specific firewall operation and verify the effective rule, profile and policy.'}
            'Platform' {'Verify the exact Windows feature, its support on this build and the failed operation; preserve boot and encryption settings.'}
            default {'Reproduce the affected feature or read-only probe and identify the exact component, current failure and supported recovery.'}
        }
        $priority=if($kind -like 'Confirmed*'){'InvestigateIfAffected'}else{'EvidenceNeeded'}
        $dispositions=@($plans|ForEach-Object {$_.Disposition;if($_.PSObject.Properties['Blockers']){$_.Blockers}}|Sort-Object -Unique)
        if($dispositions -contains 'OperationPolicyNotCleared'){$next+=' Review the actual operation-specific policy with its administrator; do not override it.'}
        if(@($dispositions|Where-Object {$_ -like 'PreviouslyAttempted*'}).Count){$next+=' A prior attempt is recorded; obtain materially different cause evidence or a compatible alternative.'}
        New-TevaSuggestion $id $priority $next 'Exact incident identity and error above; use official Windows or product-owner documentation for the installed version.' '' 'Do not mutate a component merely because evidence is incomplete.'
    }
    # Pending issues may no longer have an unresolved observation. Still surface their operator path.
    foreach($p in @($Report.Pending|Group-Object Issue|ForEach-Object {$_.Group|Select-Object -First 1})){
        if($p -and $p.Issue -notin @($Report.Incidents|ForEach-Object {$_.Observations|ForEach-Object Id})){
            New-TevaSuggestion $p.Issue 'ReconcileFirst' 'Review the pending method/state before retrying. See the explicit keyed conflict review in docs/RECOVERY.md for supported rollback conflicts.' 'See docs/RECOVERY.md and report.json.' '' 'Do not delete the journal.'
        }
    }
}
function Get-TevaWorkerEventMatch($Row,$Lifetimes){
    if(-not $Row -or $Row.Provider -notin @('Microsoft-Windows-PowerShell','PowerShellCore') -or $Row.Id -notin @(4100,4104) -or -not $Row.PSObject.Properties['Execution'] -or -not $Row.Execution){return}
    $utc=Get-TevaUtc $Row.NewestUtc
    if(-not $utc -or $Row.Execution.ProcessHash -notmatch '^[a-f0-9]{64}$'){return}
    $lifetimeMatches=@(foreach($life in @($Lifetimes)){
        if(-not $life -or $life.ProcessHash -ne $Row.Execution.ProcessHash){continue}
        $begin=Get-TevaUtc $life.StartUtc;$end=Get-TevaUtc $life.EndUtc
        if($begin -and $end -and $begin -le $utc -and $utc -le $end){$life}
    })
    if($lifetimeMatches.Count -eq 1){[pscustomobject]@{State='WorkerLifetimeMatch';Operation=$lifetimeMatches[0].Operation;Module=$lifetimeMatches[0].Module;Meaning='Newest sampled record matches worker process identity and lifetime; not proof of underlying cause or fault.'}}
}
function Get-TevaEventAdvice($Comparison,$After,$Lifetimes){
    if(-not $Comparison){return}
    # Only surface actual advancing grouped samples. Newly sampled groups can be coverage changes.
    $candidates=@($Comparison.Rows|Where-Object State -eq 'NewerSampleCandidate'|Sort-Object NewestUtc -Descending)
    foreach($r in @($candidates|Select-Object -First 12)){
        if($r.Provider -notmatch '^[A-Za-z0-9_. -]{1,160}$' -or $r.Channel -notmatch '^[A-Za-z0-9_. /-]{1,200}$'){continue}
        $match=Get-TevaWorkerEventMatch $r $Lifetimes
        $note='Newer sampled record, not proof of recurrence or cause. Confirm the exact component, current impact and provider-specific meaning.';$reference=''
        if($r.Provider -in @('Microsoft-Windows-PowerShell','PowerShellCore') -and $r.Id -in @(4100,4104)){
            $note=if($match){"Newest sample matches TEVA $($match.Operation) $($match.Module) worker lifetime; logging is not itself a Windows fault. Investigate actual worker failure only if supported by other evidence."}else{'Worker attribution unverified. Correlate process lifetime and operation; inspect locally only if needed. Logging is not itself a Windows fault.'}
            $reference=if($r.Provider -eq 'PowerShellCore'){'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows'}else{'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1'}
        }else{
            $group=@($After.Counts|Where-Object {$_.Provider -eq $r.Provider -and $_.Channel -eq $r.Channel -and $_.Id -eq $r.Id -and $_.Version -eq $r.Version -and $_.Level -eq $r.Level}|Select-Object -First 1)
            if($group.Count -and $group[0].Reference -match '^https://learn\.microsoft\.com/[A-Za-z0-9_./?=&%()-]+$'){$reference=$group[0].Reference}
        }
        [pscustomobject]@{Provider=$r.Provider;Channel=$r.Channel;EventId=$r.Id;Level=$r.Level;NewestRecord=$r.NewestRecord;NewestUtc=$r.NewestUtc;Attribution=$(if($match){$match.State}else{'Unverified'});NextStep=$note;Reference=$reference}
    }
}
Export-ModuleMember -Function Get-TevaRecommendations,Get-TevaWorkerEventMatch,Get-TevaEventAdvice
