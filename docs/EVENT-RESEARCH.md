# Event evidence and research — 1.4.0-dev

Consulted 2026-12-07. Event identifiers belong to providers; provider, ID and version identify manifest event structure, not a universal error code. Windows and independent vendors can add new event providers at any time. The catalog is extensible, not exhaustive. The runtime scans numeric critical (1), error (2), and warning (3) levels; records grouped by channel/provider/ID/version/level. Unknown providers remain visible. No classification by ID alone authorizes a repair.

The historical CSV accounts for all 174 provider/ID headings in the v8 sanitized index. An exact-ID entry is conditional on context; family references are only research starting points, not verified meanings for every event ID. Unresearched exact signatures are explicitly marked. Documentation for server cases is a starting point, not evidence of Windows client applicability.

The engine does not download documentation or execute instructions from logs. Only existing narrow KnownFolders and Search hints enter repair qualification; all other routes enrich evidence reports. All existing live subsystem probes remain independent of log collection. Security audit, analytic/debug and nonstandard levels are excluded; cap 1,500/channel, 24,000 total, 400 channels, 65-second cooperative budget and 90-second isolated worker timeout. Timeout may discard partial results from that worker but not other modules. Empty, unavailable, disabled, capped and skipped results are distinguished. No raw messages, XML, script bodies, account tokens or recovery secrets are persisted.

## Official references

- events: https://learn.microsoft.com/en-us/windows/win32/wes/defining-events
- schema: https://learn.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor
- levels: https://learn.microsoft.com/en-us/windows/win32/wes/defining-severity-levels
- query: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1
- folder: https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid
- wmi: https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/wmi-activity-event-5858-logged-with-resultcode-0x80041032
- dcom: https://learn.microsoft.com/en-us/troubleshoot/windows-client/application-management/event-10016-logged-when-accessing-dcom
- dns: https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/troubleshoot-dns-client-resolution-issues
- network: https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/tcp-ip-connectivity-issues-troubleshooting
- storage: https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors
- whea: https://learn.microsoft.com/en-us/windows-hardware/drivers/whea/whea-hardware-error-events
- shutdown: https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart
- app: https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-application-service-crashing-behavior
- msix: https://learn.microsoft.com/en-us/windows/win32/appxpkg/troubleshooting
- store: https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/modern-inbox-store-apps-troubleshooting-guidance
- task: https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/troubleshoot-scheduled-tasks-not-running
- taskservice: https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-scheduler-service-not-start
- drivers: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/device-manager-error-messages
- setupapi: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries
- bitlocker: https://learn.microsoft.com/en-us/troubleshoot/windows-client/windows-security/bitlocker-issues-troubleshooting
- search: https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/fix-problems-in-windows-search
- hyperv: https://learn.microsoft.com/en-us/troubleshoot/windows-server/virtualization/virtual-machine-settings-troubleshooting-guidance
- update: https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-logs
- defender: https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus
- asr: https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-windows-events
- smb: https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/troubleshooting-smb
- vss: https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/no-vss-writers-listed-run-vssadmin-list
- powershell: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1
- powershell7: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows?view=powershell-7.3
- service: https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/troubleshoot-netlogon-service-startup-failures
- retired: https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features-resources
- evtapi: https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery
- access: https://learn.microsoft.com/en-us/dotnet/api/system.io.directory.createdirectory?view=netframework-4.8
- accesscore: https://learn.microsoft.com/en-us/dotnet/api/system.io.filesystemaclextensions.createdirectory
- fileacl: https://learn.microsoft.com/en-us/dotnet/api/system.io.filestream.-ctor?view=netframework-4.8
- fileaclcore: https://learn.microsoft.com/en-us/dotnet/api/system.io.filesystemaclextensions
- rights: https://learn.microsoft.com/en-us/windows/win32/secauthz/standard-access-rights

## TEVA 1.5.0-rc1 additions (consulted 2026-12-07)

33 exact candidate rules and 26 provider-family categories. Five added candidate routes cover TaskScheduler 101/203, Install-Agent 2007/2008 and Store 8002. Official guidance supports subsystem investigation, not universal event-ID-specific recovery. Only recognized named numeric/result fields and hashed package/task identities are retained from newest matching samples, when present. Prior-run/during-run comparison is report-only and cannot establish missing records, causation or permanent recovery.

- https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/troubleshoot-scheduled-tasks-not-running
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/modern-inbox-store-apps-troubleshooting-guidance
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/troubleshooting-microsoft-store-apps-download-failure
- https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.eventloginformation?view=netframework-4.8

## RC2

The enabled-channel read budget excludes disabled and analytic/debug metadata; Security is never queried. Rotation advances the supplemental channel offset using a prior accepted event sample, with fixed priority channels first. Record/time limits still apply; a busy priority set can consume the budget. Up to 24 hashed structured subjects and numeric codes per group are retained for TaskScheduler, Store and Install-Agent. Counts remain grouped by channel/provider/ID/version/severity, and subject coverage is separately marked limited. No signature alone authorizes mutation.

## Applying event research to your own computer

Upload the reviewed/redacted Desktop `TEVA-Report-*.txt` to your favorite AI assistant and describe the symptoms. Ask it to distinguish historical or inconclusive events from confirmed current faults and provide a step-by-step plan for resolving the latter, using authoritative references. See [the README prompt](../README.md#reports-and-optional-ai-assisted-troubleshooting). Never infer a fix solely from an event ID or share raw event messages containing private data.
