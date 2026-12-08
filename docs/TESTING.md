# Validation and qualification

Run from the extracted root on a disposable, elevated native Windows host:

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1 -NativeSmoke
```

The suite includes native parser for all PowerShell files, actual planner and convergence transport fixtures, journal and idempotence assertions, unknown/blocked classification, scoped token-access outcomes, native SCM/management, C# compilation, read-only Search/PDH and exact driver/source validation fixtures. It is not a complete native fault injection suite. Run again under native PowerShell 7 to check launcher/runtime compatibility. The actual repair worker still uses inbox 5.1.

Local offline structural/hash validation is executable with Python 3 using only its standard library; target PCs do not need Python. It checks lexical delimiters, forbidden runtime tokens, module graph/method registration, manifest hashes and ZIP membership, not actual PowerShell syntax, C# compilation or behavior. See separately delivered validation report for actual execution. GitHub validation and release-artifact workflows are included as of RC3. The online RC5 audit on 2026-12-07 found failed hosted runs with no returned job records; no hosted success or exact failure cause is established.

No native tests could be executed in the current Linux environment. Prior 1.0.0-dev, 1.1.0-dev and 1.2.0-dev completed on one x64 Windows 11 machine, not this release. Native Windows 10/11 versions, languages, x86/ARM64 and management/account contexts remain qualification targets. The user observed 1.4.0 bootstrap recovery and four eligible methods on one Windows 11 AMD64 host. Its first folder action was followed by an outcome-commit exception; the folder repair was not independently established as durable. The 1.4.3 run supplied on December 7 completed on the user's AMD64 Windows 11 PC with the journal self-test passing and no pending reconciliation; this is not qualification of TEVA. The state archive contains three verified folder creations and one reconciled healthy folder observation. Do not deliberately corrupt a production system. For actual mutation testing use a disposable host and a restorable snapshot, test each eligible method separately, and verify component function and relevant event recurrence after recovery.

New assertions cover management scope separation, genuine MDM/domain policy, native per-user type flags, investigation-to-repair promotion through the real planner and convergence engine, investigation timeout, and healthy second-run idempotence. These PowerShell assertions are shipped but were not run here. Offline checks are lexical/structural and integrity checks, not a PowerShell parser.

New fixture assertions use the actual policy helper, dsreg label classifier, SYSTEM context expansion, catalog source validation, exact MSI identity predicate, structural WUA error classifier, and interrupted datastore journal reconciliation. They have not been executed. No native fault injection, actual datastore rename, package install, or task repair has been run in this environment. No native PowerShell parser/compiler available; lexical checks are not a substitute.

## 1.4.2-dev review fixtures

Run `python tests/test_build_tools.py` for standard-library development packaging tests. Run `python tests/static_validate.py <release.zip>` for lexical, schema, cross-reference and archive checks. If `pwsh` is present the validator also parses the PowerShell files. Run `tests/Run-Review-QC.ps1` in a disposable native PowerShell host to characterize array, retry, event, and argument behavior. See the 1.4.2 audit for proposals (five applied in 1.4.3); no PowerShell tests were executed in the review environment.

## 1.4.0-dev regression runner

`tests/Run-StateAndEvent-QC.ps1 -NativeAcl` tests real bootstrap functions on unique disposable ProgramData fixtures and injectable collection/transport/convergence functions. Test both Windows PowerShell 5.1 and native PowerShell 7. Use an elevated disposable Windows client; do not deliberately alter the production state ACL or Windows event service. Fixtures test the exact extra-account ACE, active lock, nonempty ledger, archive preservation, repeat bootstrap, state file creation, junction refusal, empty/disabled/corrupt/unavailable/capped history, provider/version/severity separation and simulated independent repair. These tests have not run here.

## 1.4.1-dev journal regression

The existing test runners now include actual JSON replacement and readback, the startup self-test, failure on a locked destination with preservation of the original file, and simulated restart from a Pending record after a completed repair under each of Skipped, Empty, Unavailable, Partial and Sampled event history. The startup self-test uses the actual production writer and real ledger directory; it runs before repair dispatch. Native Windows tests are included but were not executable in the release generation environment.

## 1.4.3-dev approved proposals

Run `tests/Run-Approved-QC.ps1` elevated on a disposable Windows client in both 5.1 and native PowerShell 7. It exercises child-only temp overrides, actual worker private directory creation, null-vs-empty DACL fixtures without changing real object permissions, hidden journal inclusion/rejection, actual convergence stop labels with mock probes, and the same fresh rollback identity/policy predicate used in the worker. No Windows repairs are invoked by this runner. These tests are shipped, not executed in the Linux build environment. See L17-L21 in the live qualification matrix for real compiler/installer/rollback checks.

## TEVA 1.5.0-rc1

Run `tests/Run-TEVA-QC.ps1 -NativeMigration` on a disposable elevated Windows client in both shells. The fixture exercises actual migration functions, lock contention, pending ledger refusal, byte preservation, guard creation/recovery and conflicting roots. Pure event comparison, structured metadata and code-domain cases are included. Native tests have not been executed here.

## TEVA 1.5.0-rc2

Run tests/Run-RC2-QC.ps1 under native Windows PowerShell 5.1 and PowerShell 7. The fixtures exercise shipped reporting, ownership-independent MSI marker parsing, rotation/budget, multi-subject correlation, retention eligibility and prior-attempt refusal. None ran in this Linux build environment because no PowerShell runtime was obtainable. Existing convergence/event independence and migration fixtures remain shipped.

## TEVA 1.5.0-rc3

Run `tests/Run-RC3-QC.ps1` in both Windows PowerShell 5.1 and PowerShell 7; fixtures use shipped report helpers without Windows component mutations. See the live-qualification matrix for optional native qualification. Hosted workflows run static validation and fixture tests, not active repair. RC3 fixture tests are not claimed executed locally.

## TEVA 1.5.0-rc4

Run `tests/Run-RC4-QC.ps1` in both native Windows PowerShell 5.1 and PowerShell 7. The fixture uses shipped authorization, planner, task observation and report/advice functions; no real Windows component is modified. Hosted CI includes this suite. Stable artifact generation is blocked by the candidate-only gate until the maintainer reviews evidence from the complete live qualification matrix, tied to the exact source commit and manifest. RC4 native tests are not represented as executed.

## TEVA 1.5.0-rc5

Run `tests/Run-RC5-QC.ps1` in both shells for report selection, bounded export and privacy fixture checks. On a disposable elevated Windows host also run `tests/Run-TEVA-QC.ps1 -NativeMigration` for actual old/new state migration and `tests/Run-RC5-QC.ps1 -NativeExport` for a unique text-file export fixture. No successful hosted run or native RC5 run is claimed.
