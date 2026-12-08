# Repair coverage — 1.4.0-dev

Source implementations, not native qualification. 16 modules, 22 registered method definitions (including legacy registered HTTPS dispatch and one mitigation; definitions are not a count of independent repairs). Different acquisition routes do not imply different repairs. Verification labels reflect the observation, not end-to-end function.

| Subsystem | Implemented actions | Limits and verification |
|---|---|---|
| Services, EventLog | service.start, service.dependency-start | Native SCM, per-user type handling, qualified direct dependency start after error 1068, and generic automatic inventory; start narrowly supported signed inbox services, no disabled/trigger-start changes; runtime status and separate log access |
| Installer | msi.exact-source, msi.online-source | Generic per-machine service ownership; registered sources, bounded protected-cache/service-directory investigation and exact-name/version WinGet catalog acquisition, including missing executable with exact MSI ownership; authenticated self-contained exact original MSI and package metadata; Microsoft registered HTTPS or approved Microsoft WinGet catalog; exact original and signer validation required; service runtime not controller/app function; no guaranteed Xbox source |
| Drivers | driver.cached, driver.online | Code 28 present peripheral with unique exact hardware ID, approved class, WUA applicability and trust, accepted EULA; same PnP ID problem code zero only; no force removal/enable, boot-critical driver or firmware |
| Known folders | folder.create | Eight standard SYSTEM folder mappings; raw unexpanded registry read and SYSTEM-context expansion; exact mapping or missing-folder evidence; existing normal secure parent; no recursive arbitrary folder creation; existing denied access unresolved |
| Maps | maps.manual | Windows 11 build >=26100, error 50, explicit authorization; mitigation not functional repair; narrow CAS rollback |
| AppX | appx.register, appx.family | Existing protected Store/System main-package abnormal registration or explicit target; dependencies must be healthy; current-user registration readback; qualified existing framework registration only for specific dependent registration failure; no framework source acquisition, account repair or StateRepository reset |
| Defender | defender.update, defender.fallback | Stale signature age on active antivirus; configured sources; age readback |
| DNS | dns.flush, dns.hosts-refresh | Narrow configured resolver comparison and cache-only explicit hosts mapping comparison (no NRPT); no hosts ACL or NRPT/VPN rewrite; default resolver post-test |
| Counters | counters.rebuild | Exact repeated native counter failures, saved configuration; native PDH check; no universal rollback |
| WMI | wmi.resync, wmi.salvage | Native PID, raw class checks; exact repository verify code 1358 and successful backed-up repository before salvage; consistency plus CIM query; no reset or mass MOF rebuild |
| Windows Update | wu.retry, wu.datastore-rebuild | Exact still-applicable failed critical/security update; structural search AND history failure for guarded datastore rename/rebuild; original preserved, UI history may reset; configured online search/history and independent cache check; no broad update |
| Search | search.reset | Repeated query failure and exact corruption signal, idle catalog and healthy fixed volumes; explicit opt-in pending native qualification; separate query, not indexing completion |
| Storage | storage.online-scan | Qualifying dirty NTFS volume and health checks; native online scan, no offline repair or hardware diagnosis guarantee |
| Firewall / hosts | probe only | Explicit READ_CONTROL, SCM PID, native AccessCheck stages, independent COM policy query, scoped already-held diagnostic privilege retry and direct SID ACE fallback; no ACL correction without authoritative baseline and actual required operation |
| Tasks / COM | task.msi-restore; COM probe only | Unique per-machine MSI file-component owner, missing literal trusted Program Files executable, authenticated original product repair and target signer readback; no task invocation/definition rewrite or OS protected-component replacement |
| Platform | probe only | TPM, WinRE, PnP and virtualization service observations; no boot/encryption/HNS repair or application-crash recovery |

## Known blockers and portability

Exact XboxService E_NOINTERFACE recovery remains unproven. New acquisition uses the existing official Microsoft catalog or registered sources, not arbitrary web scraping or guessed packages. No confirmed exact Xbox payload was located during development. A source match is not equivalent to a new vendor-supported interface-registration repair. MSI reinstall may still fail. Missing protected Windows files require authorized compatible repair installation/update, not copying an arbitrary same-name file. No automatic protected OS repair install, generic COM reconstruction, StateRepository database repair, existing ACL reconstruction, WSL/HNS/SMB or boot/encryption repair, or general crash recovery. Unsupported Windows builds, optional APIs, nonlocal profiles, servicing locks, noninteractive users, unverified product ownership or relevant policy can block particular methods. No claimed universal coverage. No native qualification on this release.

The latest 1.2.0-dev run returned zero methods. On that host the management veto no longer follows from Unknown alone; an authenticated exact source is still required. Other new actions may not qualify because WUA was healthy and its missing task target was OS-owned. Native effective permission simulation is scoped and can still fail. No artificial mutations to raise attempt counts. Reported no-fault, unavailable evidence and unimplemented recovery remain separate.

## 1.4.0-dev scoped changes

State bootstrap now recovers the observed insecure empty-ledger directory without executing its contents. Event inventory is dynamically discovered, bounded, optional, and enriched with research references. No new Windows subsystem mutation handler was added; all previous repair-method and unsupported-component caveats remain. See PATCH-QC.md and EVENT-RESEARCH.md.

## TEVA 1.5.0-rc1

The 16 subsystem modules and 22 method definitions are retained. New acquisition, reporting and migration mechanisms are not counted as new Windows mutation handlers. Five new candidate event rules are report-only. Native qualification outstanding; the predecessor's one-host success does not validate TEVA. See FINALIZATION and the current 60-step PLAN-STATUS.

## TEVA 1.5.0-rc2

All 22 existing method definitions and 16 modules are retained byte-for-byte at the policy level. New log instrumentation, incident grouping, read-only Windows component manifest hints and event coverage are not new repair handlers. Passing check grades distinguish query/inventory, configuration, runtime, simulation and scoped function. Unknown permission evidence is not a defect.

## TEVA 1.5.0-rc3

Report-only recommendations supplement the existing 22 method definitions. No new repair handler or expanded eligibility. Exact remaining XboxService cause, protected task ownership, effective ACL defects and functional AppX dependency failure remain unverified or unsupported for automatic repair.

## RC4

All existing method definitions are unchanged. Default Diagnostics authorizes no component repair; active standard modes exclude deep methods unless explicitly authorized. Task enumeration that reaches its cap reports incomplete coverage (Unknown), not a new component fault.

## Help with issues outside automatic repair coverage

After a completed run, review/redact the Desktop `TEVA-Report-*.txt`, upload it to your favorite AI assistant and ask for step-by-step fixes for the remaining confirmed issues, including those outside TEVA automatic repair coverage. Ask for read-only checks where the evidence is incomplete. See [the README prompt](../README.md#reports-and-optional-ai-assisted-troubleshooting). Verify the advice before acting; do not treat a missing implementation, historical event or inconclusive check as proof of a defect.
