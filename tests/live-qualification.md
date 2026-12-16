# Disposable Windows qualification (not executed)

Do not deliberately damage a production machine. Use VM snapshots with independent backups, an isolated network, Windows 10/11 x64 client, normal Windows PowerShell 5.1 and installed supported PowerShell 7. Test a non-English UI separately. For each scenario record the actual precondition, method ID, independent postcondition, elapsed time, journal and second-run result. Restore snapshot after each destructive test. Merely passing syntax or exit code is not repair validation.

| Scenario | Expected acceptance evidence |
|---|---|
| Clean VM, default Diagnostics and explicit Repair/DeepRepair | No component repair by default; explicit modes honor deep authorization; healthy methods not invoked; repeat has no unnecessary repair |
| Empty/cleared or inaccessible EventLog, `-SkipEventHistory` with explicit Repair | Host snapshot, independent probes and qualifying folder/service repairs proceed; no log clear/enable solely for evidence |
| Isolated stopped signed automatic EventLog or WMI service with valid deps | Actual supported start, independent SCM plus relevant functional query; disabled/trigger service preserved |
| Missing SYSTEM Downloads with registered mapping | Directory created, inheritance and SYSTEM rights present; second run no duplicate; wrong mapping, reparse, deny preserved |
| WMI missing performance class while PDH works | Resync only; actual class instances returned; WMI unavailable does not cause unrelated broad reset |
| PDH localized environment; missing counter vs policy-disabled | Native English counters; deep rebuild only for reproduced broad loss, valid backup hash and independent result |
| Stale Defender definitions with/without allowed fallback, offline | Configured source respected, independent signature age; network failure classified; no security disabling |
| Controlled DNS resolver failure and NRPT policy | Cache refresh only under narrow proven comparison; policy and hosts unchanged; independent resolution |
| Isolated signed test MSI service; wrong product/package/template, missing table, unavailable source | Exact ownership and signature gates; exit-zero-but-service-fails is Failed; no cached repeat or guessed package; real supported controller behavior for Xbox-specific acceptance |
| Microsoft app in correct vs different elevated user context; dependency fault | Exact target registration only, alternate family path if supported, actual app launch and data retained; no framework deletion |
| Failed exact WUA update, superseded revision, managed policy, network outage | Only allowed exact update installed; reboot distinct, installed state verified, no new broad update batch |
| Dirty disposable NTFS volume and nonhealthy/offline device | Deep online scan only on qualifying volume; verify dirty flag and independent filesystem health; no dismount, device enable or automatic reboot |
| Token OpenProcess/OpenProcessToken/AccessCheck failure; actual deny | Stage and Win32 code explicit; failure is Unknown; no ACL mutation. PID creation identity tested |
| Optional Maps mitigation and concurrent config change | Manual startup readback, no functional-success claim; rollback only matching state and identity; conflict preserved |
| Parent termination during worker start/action, reboot pending, corrupt journal | Durable intent before action; worker lock and stale lease rejection; no blind replay; verification/recovery state explicit |
| Manifest modification, invalid relative path, junction, bad ACL | Refuse unsafe release/state; no arbitrary code from unmanifested file |
| Re-run after verified action, same failure, source change | No unchanged failed/healthy replay; new relevant fingerprint only; measure matched equivalent recurrence window manually |

Native qualification is necessary; CI development remains paused. Record actual Windows build/UBR, shell version, signed source identities and reproducible fixture outcomes before marking a method qualified. Current source has no automated fault-injection environment or recurrence detector.

## Review qualification additions (all not executed)

| ID | Scenario | Acceptance |
|---|---|---|
| L01 | Native x86/x64/ARM64, both shells, WoW64, non-English Windows | Native paths, ACL overloads, parser, embedded C# 5 and APIs verified; emulated/unsupported hosts refused |
| L02 | ISO timestamp and JSON 0/1/many values, deep/large data | Stable round trips and UTC comparison across shells; no silent truncation |
| L03 | AV lock, crash at journal create/replace/commit/reconcile, disk full | Pending intent preserved, no further mutation after persistence failure; fixture leftovers and corrupt records handled explicitly |
| L04 | ACL null/empty, inheritance, owner, parent rename, junction, mapped/SUBST/ADS/8.3 paths, concurrent launcher | Refuse untrusted objects; no silent ledger reset; no race-induced mutation |
| L05 | Native compiler temp files, catalog and signed MSI staging, changed signer/chain | No untrusted code/temp artifact accepted; signature and identity checked at use |
| L06 | Process arguments and pipe flooding, probe child/grandchild, mutation wait | Correct argv, bounded probes; no mutation termination; lock and lease preserved |
| L07 | Local policies, MDM, domain/Entra, over-the-shoulder elevation | Correct account/scope and conservative decisions, localized fallback not overclaimed |
| L08 | Trigger/delayed/manual/group dependencies, service image variants | No start-intent overwrite; accurate scoped classifications |
| L09 | WUA structural datastore, idle/race/rollback and failed journal writes | Original retained; uncertain operation blocked; verify configured online search and independent state |
| L10 | Task MSI target and Windows-owned missing target, COM tasks | Exact signed product only; OS target blocked; no arbitrary task execution |
| L11 | Search catalog and AppX family registration, optional packages | Actual function tested with exact impact and authorization; no unrelated app data changes |
| L12 | Stop reason, all pending/rollback states, same-key and equivalent payload, budget limits | Report uncertainty; no unapproved replay; compare equivalent observations |
| L13 | Event disabled/empty/cleared/denied/corrupt/huge, stale hints | Independent module flow without logging enable/clear; no raw event data in workers |
| L14 | Long service/package identifiers, duplicate observations, missing fields, no PnP/CIM rows | No false Healthy, no identity collision, isolate invalid worker data |
| L15 | Sensitive state and report export | No secrets in worker error transport; verify access and review report metadata before sharing |
| L16 | Physical storage, boot/TPM/WinRE, VPN/virtualization | Preserve boot/encryption, device and topology intent; scope observations accurately |

## 1.4.3-dev approved hardening (not executed)

| ID | Scenario | Acceptance |
|---|---|---|
| L17 | Worker temp ACL/environment in 5.1 and 7, actual Add-Type, MSI/WUA/WinGet descendants, timeout and disk pressure | Private per-worker folder, parent unchanged, no unexpected compiler or vendor temp failure; retain active descendants' files |
| L18 | Shared trust helper with null/absent vs empty and restrictive DACL | Reject null/absent, preserve existing owner/ACE checks; no real ACL weakening |
| L19 | Hidden/system valid, malformed and inaccessible journal entries | Include valid record in dedupe, refuse corrupt/inaccessible entry; no ledger mutation |
| L20 | Healthy or unknown observations with each unresolved ledger state and all event statuses | PendingReconciliation rather than reassuring label; no added mutation or replay |
| L21 | Maps rollback with matching vs changed machine/build/UBR/user/Services policy | Fresh gate accepts only matching authorized host; no undo when rejected, preserve RollbackPending; qualify actual rollback with VM snapshot |

## TEVA 1.5.0-rc1 additions (not executed)

| ID | Scenario | Acceptance |
|---|---|---|
| L22 | Native migration in both shells, legacy mutex contention, old worker lock, interrupted rename/guard, invalid ACL, missing/ambiguous/pending ledger | Exact journal bytes, no replay, no merge or lost record, guard blocks old launch, old pending history retained |
| L23 | Real event log clearing, rotation, reset/reuse, skipped/disabled/denied/corrupt and capped logs | Bounded comparative reporting; no event-based mutation; unaffected local repair continues |
| L24 | Exact and substring catalog misses, wrong MSI, ambiguous search, timeout, refresh, changed tool hash/owner/version, cached negative TTL | No unauthenticated install, no cache-driven authorization, current local sources still checked |
| L25 | Bundled exact original MSI vs wrong/unsigned payload, AppX unavailable | Accept only exact signed owned package; no AppX mutation from discovery |
| L26 | Store/TaskScheduler named fields and localized/native schema variants | Hash exact identities, preserve numeric result, never persist raw event text or execute task |
| L27 | Existing protected services, per-worker denial reuse and UTC normalization | No privilege assignment or positive-access cache; no false verified/reboot outcome |

## TEVA 1.5.0-rc2 (not executed)

| ID | Required test | Acceptance |
|---|---|---|
| RC2-01 | Run RC2 fixture tests in both shells | Reporting, parsing, budget, correlation, retry guards pass |
| RC2-02 | Disposable signed MSI repair with success and known 1603 | Log descriptor, durable summary, privacy, no repeat, raw retention modes verified |
| RC2-03 | Protected token denial and service PID change | Unknown stays unknown, no positive caching, refresh on change |
| RC2-04 | Many enabled, disabled, analytic channels; corrupt/unavailable logs | Budget and rotation advance without gating repairs |
| RC2-05 | Multiple task/package subjects under same signature | Separate hashed correlations; coverage cap explicit |
| RC2-06 | Same/previous boot empty and nonempty temp fixtures, hidden files, junctions | Only opted-in eligible empty directories removed |
| RC2-07 | Missing Windows target, manifest absence/corrupt manifest | Read-only hints, no arbitrary file repair |
| RC2-08 | Native policy combinations and managed/over-the-shoulder user | No new policy bypass; restrictions reported accurately |
| RC2-09 | Mutation-free last pass and action budget boundary | No redundant full audit, fresh audit after final mutation, same ledger semantics |
| RC2-10 | Compare MSI prefilter with full owner discovery across MSI products | Same ownership candidates, less unnecessary work |

## TEVA 1.5.0-rc3 (pending)

| ID | Required test | Acceptance |
|---|---|---|
| RC3-01 | Run advisory fixtures in Windows PowerShell 5.1 and 7 | Incident-specific advice, pending journal precedence, no mutation or source authorization, no raw script text |
| RC3-02 | Native worker lifetime, PID reuse, clock shift, timeout and missing metadata | Match only unique same-run lifetime; unmatched samples remain unverified; no attribution of cause |
| RC3-03 | Empty, cleared, disabled, corrupt, denied, unavailable, skipped and capped logs | Independent component guidance and existing repair behavior; no channel enabling or log clearing |
| RC3-04 | Actual Xbox/controller and Windows Update functionality on affected disposable systems | Establish real impact before distinct supported recovery; retain prior failed-payload guard |
| RC3-05 | Windows 10/11 client x86, AMD64, ARM64, locales, account and policy variants | Native architecture guard, same source and advisory boundaries, no unrelated mutations |
| RC3-06 | Fresh Git checkout with autocrlf on/off, hosted Windows shell matrix and tag packaging | Manifest exact; fixture runs pass; deterministic package and provenance; no live-repair claim |

## TEVA 1.5.0-rc4 (pending)

| Scenario | Acceptance evidence |
|---|---|
| RC4-01: Default and all mode combinations on Windows PowerShell 5.1 and 7 | Diagnostics does not dispatch repairs or reconcile journal records; Repair/TargetedRepair/Resume standard only; DeepRepair or explicit opt-in enables deep; conflicts fail before state initialization; Recovery requires exact rollback key |
| RC4-02: Task inventory below and at 2,000 cap, plus enumeration failure | Under cap, inventory evidence only; at cap, Unknown and Capped with count/limit, no invented task fault; unavailable inventory shown explicitly |
| RC4-03: Stable release gate | Record exact source commit/manifest, native fixture outputs, Windows client builds/architectures/languages, all 22 methods with independent scoped and functional postchecks, interruption/rollback, repeat-run idempotence and restorable snapshots; maintainer reviews evidence before lifting candidate-only packaging block |

## TEVA 1.5.0-rc5 (pending)

| Case | Required evidence |
|---|---|
| RC5-01 | Fresh ProgramData state under ordinary and hardened ACLs; fixed local NTFS, reparse and unsafe ancestor refusal; no Program Files state creation. |
| RC5-02 | Previous trusted terminal journal copied byte-for-byte; history/source untouched; active locks, unresolved journal, reparse, interrupted staging and changed source refused safely. Test both native shells, same and different local volumes. |
| RC5-03 | One readable Desktop text export after completion, unique name, no raw payloads, bounded samples and skipped/unavailable history; unavailable or redirected Desktop and opt-out preserve private report. Test standard UAC and alternate administrator accounts. |
| RC5-04 | Existing retry suppression and successful repair tracking after migration, and native qualification of all existing mutation paths before stable publication. |

## RC6 (pending)

Test conflict review for both supported outcomes, wrong key/build/user, changed record bytes, absent or unsafe backup, ambiguous transaction, busy servicing and existing annotation; original journal must remain byte-identical. Test dependency changes between planning and worker dispatch; service identity drift before every datastore step; report redaction and opt-out; user/volume changes and stale history; retention rotation across caps. Native and live qualification are pending.

## RC7 additional native qualification (pending)

Use a disposable Windows VM and both PowerShell editions. Run RC7 fixtures and Diagnostics. Verify XML parsing against real events without retaining raw secrets; test missing channels, protected tokens, locale variants, worker timeouts, reused PIDs, optional feature absence, current-user AppX inventory, WinSxS manifest access, and default report redaction. Confirm WSL, Docker, firewall policy, credentials, task registration, backup allocations and existing service settings are unchanged by advisory collection. Exercise each provider separately with its intended workload; inventory success is not end-to-end qualification. No automatic repair method was added.
