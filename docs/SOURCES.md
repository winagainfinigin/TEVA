# Research and provenance

Consulted December 6, 2026 Pacific time; official API pages are the primary contract. Documentation applicability does not qualify this build. Historical source and handoff provide the actual previous outcomes; raw reports were intentionally not included. LatticeVale main was read at `0d6d2f894143e225c15033871c42c80720a0888f` (14.7.0 Hotfix). No repository writes.

| Source | Contract / implementation use |
|---|---|
| https://github.com/winagainfinigin/Lattice-Vale/blob/main/docs/ARCHITECTURE.md | Canonical state and preservation-first architecture; inspiration only |
| https://github.com/winagainfinigin/Lattice-Vale/blob/main/docs/REPAIR.md | Local-first evidence, ownership and bounded reconciliation |
| https://github.com/winagainfinigin/Lattice-Vale/blob/main/docs/TESTING.md | Separate fixture and native integration evidence |
| https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid | Standard KnownFolder identities; only a small allowlist used, not all folders appropriate to SYSTEM |
| https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-accesscheck | AccessCheck result vs native failure, mapped access mask and impersonation token; Firewall/TokenAccess |
| https://learn.microsoft.com/en-us/windows/win32/msi/reinstallmode | `a` all files, `v` recache, `m/u/s` registration; exact original MSI adapter, not repeating v8 cached repair |
| https://learn.microsoft.com/en-us/windows/win32/msi/serviceinstall-table | ServiceInstall ownership joined to registered component key path |
| https://learn.microsoft.com/en-us/windows/win32/wua_sdk/searching--downloading--and-installing-updates | WUA configured service, applicability/download/install; exact software update retry |
| https://learn.microsoft.com/en-us/windows/win32/wua_sdk/iupdateinstallationresult-properties | Per-update result, HRESULT and reboot flags |
| https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nn-wuapi-iupdate | Exact candidate metadata, classification, installed status |
| https://learn.microsoft.com/powershell/module/defender/update-mpsignature | Configured signature fallback; explicit fallback only when configured |
| https://learn.microsoft.com/powershell/module/dnsclient/resolve-dnsname | Configured resolver comparison; no alternate public resolver override |
| https://learn.microsoft.com/windows-server/administration/windows-commands/lodctr | `/s` saved configuration and `/R` rebuild; deep and backed up |
| https://learn.microsoft.com/en-us/windows/win32/wmisdk/winmgmt | `/resyncperf` registration with service PID |
| https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/manually-rebuild-performance-counters | Counter repair background; Windows Server documentation does not alone prove modern client correctness |
| https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/wmi-activity-event-5858-logged-with-resultcode-0x80041032 | Specific caller cancellation, not repository corruption |
| https://learn.microsoft.com/en-us/troubleshoot/windows-client/application-management/event-10016-logged-when-accessing-dcom | Documented expected specific DCOM patterns; no blanket ACL change |
| https://learn.microsoft.com/en-us/powershell/module/appx/add-appxpackage?view=windows-11 | Existing manifest Register/DisableDevelopmentMode and family registration adapter |
| https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/troubleshooting-microsoft-store-apps-download-failure | Supported Microsoft Store family registration; no blanket re-registration |
| https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.packagestatus | NotAvailable/NeedsRemediation flags are not proof of specific root cause |
| https://learn.microsoft.com/en-us/windows/win32/services/service-trigger-events | Trigger-controlled service may legitimately stop; preserve intent |
| https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features | Maps platform retirement; not proof of service cause |
| https://learn.microsoft.com/windows-server/administration/windows-commands/chkdsk | NTFS online scan and exit codes; no offline or destructive scan |
| https://learn.microsoft.com/en-us/windows/win32/api/searchapi/nf-searchapi-isearchcatalogmanager-reset | Reset rebuilds catalog and full indexing; not ported pending ABI/native qualification |
| https://learn.microsoft.com/en-us/windows/win32/api/searchapi/ne-searchapi-catalogstatus | Catalog state semantics; no catalog reset from a stale event |
| https://github.com/tailscale/tailscale/issues/21874 | Similar transient NRPT race; no local version/cause confirmation or automatic update mapping |
| https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-command-syntax | Signed ranked driver add/install is a possible next owner-specific path; not implemented here |
| https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files | Catalog covers INF/package files; signature of a lone file is insufficient for arbitrary driver install |

## Non-authoritative clues, not implemented fixes

The exact version Xbox Service 4.0.305.0 is described in a November 2026 community report of MSI 1722/1603 for `CA_InstallXboxSyntheticDeviceExtAmd64`: https://learn.microsoft.com/de-de/answers/questions/6068029/gel-st-windows-11-wiederkehrender-msi-fehler-1722 . This is Microsoft Q&A (user report, not product-team guidance), a different failure from the user's E_NOINTERFACE. The source path clue is used only for a narrow presence observation. A similar Synthetic Gamepad driver report is https://learn.microsoft.com/en-in/answers/questions/6072599/strange-non-exising-synthetic-gamepad-driver-on-wi . No vendor-supported exact downloadable XboxService 4.0.305.0 payload or proven E_NOINTERFACE correction was located. Do not extrapolate the reported driver's uninstall procedure. No guessed package URL or third-party download is used.

Source registry `policy/sources.json` describes implemented trusted source classes; it is documentation, not an executable remote rule system. `event-signatures.json` is a curated reference, not an automatic provider-ID repair map. The live known-folder signature is explicitly implemented in Evidence.psm1. No maintained universal defect/source database yet.

## 1.1.0-dev additions (December 7, 2026)
- https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex — native SCM status and process ID.
- https://learn.microsoft.com/windows/win32/api/msi/nf-msi-msisourcelistenumsourcesw — machine-context source enumeration.
- https://learn.microsoft.com/windows/win32/api/msi/nf-msi-msigetproductinfoexw — installed identity and source metadata.
- https://learn.microsoft.com/windows/win32/api/msi/nf-msi-msigetcomponentpathexw — exact machine-context component key path.
- https://learn.microsoft.com/dotnet/api/microsoft.win32.registrykey.opensubkey — explicit ReadPermissions when reading registry DACL; access may still be denied.
- https://learn.microsoft.com/windows/win32/wua_sdk/iwindowsdriverupdate-properties — exact WUA driver hardware ID and class.
- https://learn.microsoft.com/windows-hardware/drivers/install/cm-prob-failed-install — code 28 missing driver.
- https://learn.microsoft.com/windows/win32/wmisdk/winmgmt — backup, verification and salvage; no reset.
- https://learn.microsoft.com/windows/win32/api/searchapi/nf-searchapi-isearchmanager-getcatalog — catalog handle for exact SystemIndex; new opt-in reset path, not native tested.
- https://learn.microsoft.com/windows/win32/api/lmjoin/nf-lmjoin-netgetjoininformation — native join status without WMI.
- https://learn.microsoft.com/windows/win32/api/lmjoin/nf-lmjoin-netgetaadjoininformation — Entra join information, no identifiers retained.
- https://support.microsoft.com/windows/fix-issues-by-reinstalling-the-current-version-of-windows-497ac6da-7cac-4641-82a5-f50398d879a0 — supported repair reinstall option on eligible Windows 11; not automatically launched. No excluded integrity-tool command path is invoked.

These additions supersede earlier entries describing the prior release's lack of MSI online acquisition, Search reset, and driver install. No exact vendor Xbox source was established; public forum symptoms are not proof of cause.

- https://learn.microsoft.com/windows/win32/api/msi/nf-msi-msisourcelistgetinfow — original source package name, machine context.

## 1.2.0-dev research (December 7, 2026)

- https://learn.microsoft.com/en-us/windows/application-management/per-user-services-in-windows — SCM per-user type 0x40 and instance lifecycle; Services.
- https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex — native SCM status and access; Common.
- https://learn.microsoft.com/en-us/windows/win32/api/mdmregistration/nf-mdmregistration-isdeviceregisteredwithmanagement — MDM registration Boolean; HostManagement.
- https://learn.microsoft.com/en-us/windows/win32/api/lmjoin/ne-lmjoin-dsreg_join_type — distinguish device join and workplace registration.
- https://learn.microsoft.com/en-us/windows/win32/msi/disablemsi — explicit Installer policy values; Common.
- https://learn.microsoft.com/en-us/windows/win32/msi/reinstallmode — existing exact original MSI repair and source recache.
- https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname — CacheOnly and DnsOnly; DNS.
- https://learn.microsoft.com/en-us/windows-server/networking/dns/queries-lookups — hosts mappings in resolver cache.
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/modern-inbox-store-apps-troubleshooting-guidance — exact current-user registration, AppxStore.
- https://learn.microsoft.com/en-us/windows/win32/appxpkg/troubleshooting — repository corruption recovery is not a generic database deletion; no automatic StateRepository repair added.
- https://support.microsoft.com/en-gb/windows/deployment/install-upgrade/fix-issues-by-reinstalling-the-current-version-of-windows — supported Windows 11 repair installation, not a proven automation interface; not executed by TEVA.
- https://learn.microsoft.com/en-us/windows/win32/api/authz/nf-authz-authzinitializecontextfromsid — a synthesized SID context is not the actual service token. No new token privilege escalation was added.

No authoritative exact XboxService 4.0.305.0 original package download was established. Search results about Xbox Gaming Services do not prove it owns Xbox Input Service; no guessed package mapping or unrelated reinstall was added.

- https://learn.microsoft.com/en-us/windows/win32/api/msi/nf-msi-msigetcomponentpathw — component path and broken-state distinctions; MSI missing-image qualification.

## 1.3.0-dev research (December 7, 2026)

| Source | Use |
|---|---|
| https://learn.microsoft.com/en-us/dotnet/api/microsoft.win32.registrykey.getvalue | DoNotExpandEnvironmentNames to resolve SYSTEM mapping in correct context |
| https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd | Device join fields, fallback only; no raw output persisted |
| https://learn.microsoft.com/en-us/windows/package-manager/winget/source | Default source JSON identity and trust flags |
| https://learn.microsoft.com/en-us/windows/package-manager/winget/download | Exact name/version/installer type download; acquisition only, not execution |
| https://learn.microsoft.com/en-us/windows/win32/msi/package-codes | Exact package identity separate from product identity |
| https://learn.microsoft.com/en-us/windows/win32/msi/component-table | Component key path ownership |
| https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocesstoken | Cross-account token query requirements |
| https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges | Enable already-held privilege and restore previous state |
| https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference | Structural datastore error whitelist; distinguish transient/access/lock errors |
| https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors | Documented datastore rename recovery technique; narrower dual-evidence guard implemented, not vendor certification |
| https://support.microsoft.com/en-us/windows/fix-issues-by-reinstalling-the-current-version-of-windows-497ac6da-7cac-4641-82a5-f50398d879a0 | Supported Windows 11 repair installation option; manual only and availability varies |

The reference documents establish API and recovery contracts, not proof of the specific host's cause or a qualified repair. No exact official XboxService payload was established. Historical observations remain evidence for tests, not hardcoded vendor fixes.

## 1.4.0-dev research (December 7, 2026)

See EVENT-RESEARCH.md for official event definition/severity/identity/query contracts, ACL creation APIs, and subsystem troubleshooting documentation consulted for this patch. The runtime research policy is report-only. Historical audit marks exact IDs whose semantics are not independently established.

## 1.4.1-dev journal fix (December 7, 2026)

- https://learn.microsoft.com/en-us/dotnet/api/system.io.file.replace?view=netframework-4.8 — File.Replace accepts a true null backup path; invalid paths can raise ArgumentException.
- https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.language.nullstring?view=powershellsdk-7.6.0 — PowerShell NullString sentinel, available in Windows PowerShell 5.1 as well. Pass the singleton directly to the .NET string argument to avoid empty-string binding. The patched writer retains atomic same-directory replacement and does not ignore metadata merge failures.

## TEVA 1.5.0-rc1 additional research (2026-12-07)

- https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md - domain-specific exit classification, including 0x8A150014. No exact package inferred.
- https://learn.microsoft.com/en-us/windows/package-manager/winget/download - second search uses documented substring query, exact installed version and MSI filter. Download is not installation.
- https://learn.microsoft.com/en-us/windows/win32/seccrypto/common-hresult-values - 0x80004002 is E_NOINTERFACE, not an identified missing registration.
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/18d8fbe8-a967-4f1c-ae50-99ca8e491d2d - error domains are explicit, unmapped codes remain unknown.
- https://learn.microsoft.com/en-us/windows/uwp/api/windows.services.maps.offlinemaps - Windows Maps API deprecation, not proof of exact service failure.
- https://support.microsoft.com/en-gb/windows/deployment/install-upgrade/fix-issues-by-reinstalling-the-current-version-of-windows - supported eligible Windows 11 repair reinstall; operator decision and restart required, not implemented as an unattended repair.

## TEVA 1.5.0-rc2 additional research (consulted 2026-12-07)

- https://learn.microsoft.com/en-us/windows/win32/msi/command-line-options - per-operation /L*v logging; used by Installer.psm1.
- https://learn.microsoft.com/en-us/windows/win32/msi/logging-of-action-return-values - action return value 3 is a fatal marker, not a root cause.
- https://learn.microsoft.com/en-us/windows/win32/msi/preventing-confidential-information-from-being-written-into-the-log-file - confidential data can appear in verbose logs; protected transient log and bounded structural summary.
- https://learn.microsoft.com/en-us/troubleshoot/windows-server/application-management/msi-installation-error-1603 - generic fatal installation error; do not infer ACL or custom action cause.
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-desktopappinstaller - explicit disabled App Installer/CLI/default-source restrictions; no generic policy override.
- https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings - configured update source is not proof of a forbidden local repair; retain Review.
- https://learn.microsoft.com/en-us/windows/uwp/maps-and-location/display-maps - Maps deprecation context, not service-specific proof.
- https://support.microsoft.com/en-us/windows/deployment/install-upgrade/fix-issues-by-reinstalling-the-current-version-of-windows - supported recovery option on eligible Windows 11 installations; separate authorization and restart.

## TEVA 1.5.0-rc3 (consulted 2026-12-07)

- https://learn.microsoft.com/en-us/troubleshoot/windows-server/application-management/msi-installation-error-1603 - generic fatal installer result, not a cause diagnosis.
- https://learn.microsoft.com/en-us/windows/win32/msi/logging-of-action-return-values - distinguish action return values from package exit status.
- https://support.microsoft.com/en-us/windows/deployment/install-upgrade/fix-issues-by-reinstalling-the-current-version-of-windows - Windows Update recovery reinstall on eligible Windows 11 systems; user approval, backup and restart required; not invoked by TEVA.
- https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features - Maps platform deprecation, not proof of specific service retirement.
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1 - event 4104 and script logging privacy.
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows - PowerShellCore operational logging.
- https://learn.microsoft.com/en-us/windows/win32/appxpkg/troubleshooting - package-specific deployment evidence.
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/troubleshoot-dns-client-resolution-issues - reproduce scoped resolution failures.
- https://docs.github.com/en/actions/reference/security/secure-use - pin actions, minimize token permissions, avoid untrusted privileged workflows.
- https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository - no license is not an open-source license.
- https://github.com/winagainfinigin/Lattice-Vale/tree/0d6d2f894143e225c15033871c42c80720a0888f - README, architecture, testing, release and validate/release workflows inspected read-only; structure only, no product logic copied.

The exact-source method also accepts an authenticated original acquired through the approved Microsoft WinGet catalog or registered official HTTPS route when the existing discovery gates authorize it. Acquisition route does not relax exact package, signature, embedded media or ownership validation.
