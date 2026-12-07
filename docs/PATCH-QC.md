# TEVA 1.5.0-rc5 QC

See RC5-REVIEW.md and Run-RC5-QC.ps1. Storage migration and desktop report are new source-level changes, not native qualification.

# TEVA 1.5.0-rc4 QC

See RC4-REVIEW.md and tests/Run-RC4-QC.ps1. Safe-default mode, explicit deep authorization, capped task inventory and MIT-licensed repository consistency. Native fixtures and hosted CI not executed here.

# TEVA 1.5.0-rc3 QC (historical)

See RC3-REVIEW.md and tests/Run-RC3-QC.ps1. Report-only recommendations, event process-lifetime correlation, and repository packaging; no new repair method. Native tests and hosted CI not executed.

# TEVA 1.5.0-rc2 QC (historical)

See RC2-REVIEW.md and tests/Run-RC2-QC.ps1. RC2 source changes were scoped to reporting, event collection/correlation, MSI logging and ownership prefilter, denied-token deferral, policy classification, target hints, and retention. Native Windows parsing and execution remain unqualified. Historical RC1 QC follows.

# TEVA 1.5.0-rc1 QC

See `FINALIZATION.md` for this release's actual changes, evidence, residual risks and qualification limits. Historical patch notes below apply to their named releases, not the current launcher.


## Root cause and decision
The user's 1.3.0 launch failed before the repair engine. Program Files itself passed the previous check. The TEVA-owned state root had an explicit extra account FullControl ACE; its three child directories inherited that access. The check was doing its job: elevated runtime staging and journals must not be writable by the ordinary account. The defect was failure to recover safe cases, plus poor diagnostics. The prior uploaded state archive contained no ledger entries. This release rechecks the *live* ledger and locks, not the archived report's claim. It does not grant the running account trust or weaken Program Files.

## Security and recovery review
- New state, lock, lease, runtime and staged code creation explicitly use restricted ACLs; supports documented .NET Framework and .NET Core Windows ACL APIs. Existing trusted state is retained; existing untrusted state is quarantined only when ledger is empty (or whole root empty) and locks are not active. Nonempty/missing ledger, inaccessible locks, reparse points and unsafe parent fail closed. No untrusted state is imported. Fresh ledger is not equivalent to trusting old data. Old state may already have been tampered with; absence of ledger entries is not forensic proof of no earlier action.
- No recursive ACL rewrite or change to Program Files itself. Archive is untrusted historical material. Old release still refuses insecure root; new release serializes bootstrap. Check/rename is not a universal defense against malicious administrator races.
- Existing repair method definitions and all 16 Windows subsystem modules remain byte-for-byte identical to 1.3.0; no claim of additional Windows repair handlers. Actual recovery still depends on documented owner-specific methods, policy, live fault evidence, source availability and verification.

## Event history review
- Discovery is dynamic; provider, channel, ID, version and numeric severity distinguish records. Unknown providers remain visible with an explicit research gap. No provider/ID match alone is a repair authorization. Research is family and conditional exact-ID coverage, not exhaustive semantics for all vendors and Windows builds.
- Event transport failure yields a normalized unavailable evidence record with empty safe hints. Skip bypasses event worker. Every live module is invoked regardless of optional history status. EventLog itself is probed separately. No event collection changes channel configuration, clears logs or enables disabled channels. Missing logs, a cleared/empty history and capped records cannot establish health or recurrence. The full inventory stays in the local report; only known-folder and search hints are transported to repair modules.
- Bounded history can omit channels and matching historical events (65-second cooperative budget, 90-second worker deadline, 400 channels, 1,500/channel and 24,000 total). An inaccessible/corrupt provider can cause the optional worker to time out; engine still continues. If optional metadata is missing, independently supported repairs can still qualify, whereas a historical-only symptom cannot qualify without equivalent live evidence.

## Portability review
No executing-account name, personal machine hostname, test PC hardware, fixed system drive or specific Windows build introduced. Existing native client architecture check, known Windows paths, privilege and operation-specific policy validation retained. Windows 10 clients require inbox Windows PowerShell 5.1; native Windows 11 and 10 x86/x64/ARM64 are intended targets where the OS supports them. Redirected/emulated hosts, unsupported Windows builds, non-admin accounts without elevation, inaccessible protected paths, mandatory signing policy and missing APIs are real limitations. It cannot be certified on every PC without runtime qualification. The native test runner uses temporary fixture folders, not the real framework directory.

## Test evidence
Run `tests/Run-StateAndEvent-QC.ps1 -NativeAcl` and `tests/Run-Tests.ps1 -NativeSmoke` on a disposable elevated Windows system. Both are included, not represented as run. Linux build environment lacks a PowerShell executable, Windows APIs, and a Windows VM. A direct download attempt for a PowerShell binary could not resolve its host. Offline validation and artifact hash results accompany the ZIP separately. GitHub/CI work remains suspended.

## 1.4.1-dev follow-up

The user runtime log confirms that 1.4.0 automatically recovered the insecure empty-ledger state, identified four eligible methods and dispatched the SYSTEM Downloads creation. The exception occurred after the repair worker and the following KnownFolders probe, at the first durable outcome replacement. The sole runtime three-argument File.Replace call is in Common.psm1. The earlier successful initial journal creation and subsequent failure align with its null-string backup argument. This is an TEVA persistence failure; the actual folder state is not known until a new probe. The replacement patch does not alter repair policy, method versions, event routing or ledger schema. The remaining three candidates were not dispatched in the reported run.

Validation: original archive CRC and all 56 entry hashes checked; review all runtime File.Replace calls; build and verify the new manifest and ZIP; native PowerShell execution unavailable. Included new regression tests are not represented as passed. Universal support and live disabled/corrupt EventLog qualification remain unverified. No new Windows repair mechanisms in this hotfix.

## 1.4.2-dev review

No Windows mutation handler, eligibility condition, retry identity or trust gate was changed. Development build/validator tests and documentation were strengthened. Review findings and class C patches are supplied separately and are not part of the executable release. Native parsing, C# compilation, PowerShell fixtures and Windows live tests remain outstanding because the necessary tools were unavailable. This is not an exhaustive qualification or a claim that all issues have been corrected.

## 1.4.3-dev approved runtime hardening

All five exact proposals from the 1.4.2 review are applied. The rollback comparison is factored into a small shared predicate for deterministic tests; the same fresh host and Services policy conditions are enforced before Undo-TevaMapsMitigation. No other runtime behavior changes or Windows repair methods are introduced. Worker temp files remain in unique protected run subdirectories, including after probe timeout, because descendant processes may still exist. Native parsing, Windows execution and real package/compiler/rollback behavior remain unverified. Event routing and optional collection are unchanged; regression fixtures cover all five event statuses, not actual damaged logs. See tests/Run-Approved-QC.ps1 and live-qualification rows L17-L21.
