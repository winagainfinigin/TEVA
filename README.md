# TEVA - Total Event Viewer Analyzer | 1.5.0-rc10 (PARTIAL development snapshot)

**Partial RC10 continuation overlay: expanded evidence correlation and scheduling; incomplete repair and native qualification. See docs/RC10-REVIEW.md.**

TEVA is an experimental Windows 10 and Windows 11 diagnostic, event analysis and automated repair utility. It is designed to identify genuine system problems, distinguish them from historical errors and inconclusive diagnostics, and perform targeted repairs when sufficient evidence supports doing so.

Unlike tools that rely exclusively on Event Viewer, TEVA independently examines Windows services, drivers, storage, networking, scheduled tasks, installed packages and other operating system components. Most component checks and qualifying repair methods can operate even when Event Viewer is empty or unavailable.

**Experimental software:** TEVA is an independently developed project intended for personal use, exploration and troubleshooting, not a production-grade repair solution. It is unsigned; compatibility and repair effectiveness vary. Use it at your discretion, keep a recoverable backup and understand the consequences before authorizing repairs. Diagnostics is the default. This release candidate is not qualified for general Windows deployment.

**Recommended next step after every completed run:** Find the `TEVA-Report-*.txt` file on your Windows Desktop, review it for sensitive information, and upload it to your favorite AI assistant. Ask it to explain the findings and give you step-by-step instructions for fixing any remaining confirmed issues. See [how to use your report with AI](#reports-and-optional-ai-assisted-troubleshooting). This is optional; TEVA itself does not use or contact AI services.

## What TEVA does

- **Analyze events:** Sample critical, error and warning records across available channels, identify provider-specific patterns, compare previous samples and correlate relevant component evidence. Collection is bounded; absence from a sample is not proof that an event stopped occurring.
- **Investigate Windows independently:** Run isolated component probes, classify confirmed faults, historical findings, expected/retired functionality and diagnostic limitations. Passing inventory or configuration checks do not establish full functional health.
- **Perform evidence-supported repairs:** In an explicitly selected active mode, plan applicable methods, enforce authorization and policy gates, search for authenticated recovery sources where supported, and independently re-observe scoped outcomes.
- **Preserve repair history:** Record durable intent before dispatch, reconcile supported interrupted attempts, remember unsuccessful attempts and suppress unchanged equivalent retries. No journal reset to manufacture another attempt.
- **Explain remaining problems:** Show findings, coverage gaps, recommended next steps, research terms and relevant documentation in the terminal and in one desktop troubleshooting report.

## Supported components

TEVA contains 16 subsystem modules and 22 registered method definitions, including alternate acquisition routes and a mitigation. Not every module has a repair method, and registration does not imply eligibility or successful recovery.

| Area | Examples of checks and qualifying actions |
|---|---|
| Services and Event Log | SCM configuration and runtime, narrow signed-service and dependency start, log access |
| Installer and drivers | Exact signed original MSI recovery, missing peripheral driver discovery/installation |
| Known folders | Standard SYSTEM folder mappings and narrowly qualified missing-folder creation |
| Defender, DNS | Signature freshness, configured-source update, scoped DNS/cache refresh |
| WMI and counters | Consistency and native queries; narrowly gated recovery with backups where applicable |
| Windows Update | Exact applicable failed update, explicitly authorized structural datastore recovery |
| AppX and Store | Existing package/dependency health and narrowly scoped registration |
| Search and storage | Index queries, explicit catalog reset opt-in, volume health and qualifying online scan |
| Firewall, tasks and platform | Policy/access diagnostics, exact MSI-owned missing task target, TPM/WinRE/virtualization observations |

See [repair coverage and limitations](docs/COVERAGE.md) for the actual method gates, and [architecture](docs/ARCHITECTURE.md) for the repair lifecycle. Firewall ACL reconstruction, arbitrary protected Windows file replacement and generic COM or application repair are not implemented. MapsBroker mitigation requires separate authorization and is not a functional repair.

## What TEVA deliberately does not do

TEVA does not execute DISM or SFC repair commands (RC10 uses read-only servicing package inventory and resource-protection membership), clear or enable event logs, force-enable devices, apply blanket registry/ACL/configuration resets, rewrite power or security policy, disable encryption, reset application data or automatically reboot. It does not install a permanent agent or schedule background repairs. It does not claim a universal rollback, comprehensive event coverage or permanent repair.

## Requirements

- Native Windows 10/11 client; inbox Windows PowerShell 5.1 for workers. PowerShell 7 may launch TEVA.
- Administrative access; native OS architecture (no WoW64 launcher). AMD64, ARM64 and x86 are intended targets, not all qualified.
- Local fixed NTFS ProgramData storage with suitable security permissions. Internet access is optional for supported online recovery routes.
- No Python or other external runtime required on the target computer. Windows Server, WinPE and unsupported/emulated hosts are outside the intended scope.

## Download, verify and run

1. Download the ZIP for a release candidate from [GitHub Releases](https://github.com/winagainfinigin/TEVA/releases). Prefer a package with a separately published SHA-256 checksum and commit provenance. GitHub's automatically generated source-code archives are not independently qualified release artifacts.
2. Verify the ZIP against the matching published SHA-256. For example, in PowerShell, replace the path with the actual downloaded file:

   ```powershell
   Get-FileHash -LiteralPath 'C:\Downloads\TEVA-1.5.0-rc9.zip' -Algorithm SHA256
   ```

   Compare the entire hash with the published checksum. A match proves consistency with the supplied digest, not publisher identity, Authenticode signing or runtime safety. If the hash or source verification fails, stop; do not regenerate the manifest just to make a downloaded package pass.
3. Extract to a fresh local directory, not the private state directory. Keep all extracted files and subdirectories together. Open native Windows PowerShell as Administrator and navigate to the extracted directory (adjust the example path):

   ```powershell
   Set-Location -LiteralPath 'C:\Tools\TEVA'
   ```

4. Check the source manifest before assessing the computer. The verification mode does not initialize private state or require elevation, but must be run on Windows:

   ```powershell
   powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode VerifyRelease
   ```

   The process-scoped execution-policy option does not change machine-wide policy. Respect organizational signing and execution restrictions. If PowerShell 7 is installed, replace `powershell.exe` with `pwsh.exe` for the launcher; component workers still use native Windows PowerShell 5.1.
5. Start with diagnostics:

   ```powershell
   powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1
   ```

   This is the same as explicitly selecting `-Mode Diagnostics`. It authorizes no component repair, but writes framework state and reports and performs ordinary subsystem probes. Review the terminal output and Desktop report. Back up and qualify the relevant repair path on a disposable, restorable Windows system before allowing mutations.
6. **Upload the Desktop TXT report to your favorite AI assistant.** Open the exact `TEVA-Report-*.txt` path printed in the terminal, review/redact the file, attach it in your AI chat, describe your symptoms and ask what you need to do to fix any remaining confirmed problems. Use the [copy-ready prompt below](#reports-and-optional-ai-assisted-troubleshooting). Repeat this step with the new report after an authorized repair run to understand what changed. Verify the AI advice before taking action.

## All execution modes

| Mode | Purpose and authorization |
|---|---|
| `Diagnostics` (default) | Assess and recommend; no ordinary repair or journal reconciliation. |
| `Repair` | Standard automatic repairs only, unless deep authorization is added explicitly. |
| `DeepRepair` | Standard and deep methods, subject to evidence, dependency, policy and retry gates. Separate opt-ins remain separate. |
| `TargetedRepair -Target <module>` | Restrict repair planning and targeted investigations to named subsystems. General component probes still run. |
| `Verify` | Re-observe and reconcile supported journal states without ordinary repairs. |
| `Resume` | Explicit standard repair continuation and reconciliation. Deep methods require separate authorization. |
| `Recovery` | Reconciliation; narrow Maps rollback only when an explicit valid attempt key is supplied. |
| `VerifyRelease` | Source integrity check before state initialization. |

Run one command at a time, from the extracted directory. Active repair modes can modify Windows; a command example is not a recommendation to repair an otherwise healthy computer. After any completed assessment or repair, upload the reviewed Desktop TXT report to your favorite AI assistant for a tailored repair plan; `VerifyRelease` does not create a troubleshooting report.

**Diagnostics explicitly:**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Diagnostics
```

**Standard automatic repair:**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Repair
```

**Advanced automatic repair (deep methods enabled):**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode DeepRepair
```

### Maximum supported repair coverage (all optional repair permissions)

For an explicitly authorized, comprehensive repair run, use the following single-line command from an elevated PowerShell prompt in the extracted TEVA directory. Review the diagnostic report first and maintain a recoverable backup. This is the broadest supported authorization, not the default or a recommendation for every computer.

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode DeepRepair -AuthorizeDeepRepairs -AllowSearchCatalogReset -AllowRetiredMapsMitigation -RefreshPackageDiscovery -KeepPrivateMsiLog -PruneInactiveWorkerTemps -MaxPasses 5 -MaxActions 30
```

- `-Mode DeepRepair` authorizes standard and deep methods across all subsystems; `-AuthorizeDeepRepairs` is redundant here but makes the authorization explicit.
- `-AllowSearchCatalogReset` and `-AllowRetiredMapsMitigation` separately authorize eligible search catalog reconstruction and retired MapsBroker mitigation. Search indexing may need to rebuild; Maps mitigation is not a functional repair.
- `-RefreshPackageDiscovery` refreshes negative discovery caching, not the repair journal or failed-attempt protections.
- `-KeepPrivateMsiLog` retains eligible installer logs privately (review before sharing); `-PruneInactiveWorkerTemps` permits only narrowly eligible worker-directory cleanup.
- `-MaxPasses 5` and `-MaxActions 30` select the hard maximum budgets, which are also the defaults. **There is no unlimited mode.** TEVA may stop earlier when no eligible repair remains or another stop condition applies.

Event sampling, framework online recovery where supported, independent verification and Desktop report export remain enabled. No subsystem is targeted exclusively. Optional package-specific inputs such as `-MsiSourceDirectory` or `-AppxPackageName` should be added only when the corresponding source or package is known. All evidence, dependency, policy, signature, retry and verification gates remain in force; no automatic reboot is performed.

Copy the command as a single line. If a multiline command ends in a PowerShell backtick, the `>>` prompt means PowerShell is waiting for more input, not that TEVA is running. Press Ctrl+C to cancel the unfinished command and paste the single-line version.

**Repair a selected subsystem:**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode TargetedRepair -Target Services
```

For several targets, use `-Command` to pass a real PowerShell array to the script rather than relying on Windows PowerShell's `-File` array argument handling:

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "& '.\Invoke-TEVA.ps1' -Mode TargetedRepair -Target @('Services','Installer')"
```

Valid targets: `Services`, `EventLog`, `KnownFolders`, `Installer`, `Defender`, `DNS`, `Counters`, `WMI`, `AppxStore`, `WindowsUpdate`, `Firewall`, `Search`, `Tasks`, `Storage`, `Platform`, `Drivers`. A target does not guarantee that a repair exists or qualifies. Selecting Firewall or Platform does not authorize an invented repair method.

**Verify previous attempts without ordinary repairs:**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Verify
```

**Resume active standard repair after reviewing previous outcomes:**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Resume
```

**Recovery assessment and journal reconciliation:**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Recovery
```

Verify and Recovery can update framework journal state; they are not a general undo mechanism. See [recovery](docs/RECOVERY.md) before using Resume or rollback. Do not clear history to force a retry or terminate a running mutation worker.

## Optional parameters and examples

All launcher parameters are listed below. Switches are off by default unless implied by the selected mode; limits and the DNS test name have explicit defaults.

| Parameter | Meaning |
|---|---|
| `-Mode` | Execution mode (default `Diagnostics`). |
| `-Target` | One or more of the 16 supported subsystem names; required for TargetedRepair. |
| `-AuthorizeDeepRepairs` | Explicit deep authorization in an active mode; equivalent in scope to the deep portion of DeepRepair. |
| `-Conservative` | Prohibit deep methods. Conflicts with DeepRepair and AuthorizeDeepRepairs. |
| `-AllowSearchCatalogReset` | Separate permission for a qualifying search catalog reset; indexing may need to rebuild. |
| `-AllowRetiredMapsMitigation` | Separate permission for qualifying retired-Maps startup mitigation, not a functional repair. |
| `-UndoMapsAttempt` | In Recovery mode only, specify the real 64-hex key of a recorded Maps mitigation for guarded rollback. |
| `-Offline` | Restrict framework-initiated online recovery. Not an OS-level network block. |
| `-SkipEventHistory` | Skip optional event sampling; independent component checks still run. |
| `-ResolveConflictAttempt` | Explicit Recovery-only review of an exact pending rollback conflict; no replay or Windows mutation; see [recovery](docs/RECOVERY.md). |
| `-PreserveIssue` | Exact observation IDs to prevent from ordinary repairs for this run; faults remain reported. |
| `-SavePreserveIntent` | Diagnostics only: replace the persistent machine-bound preservation list with `-PreserveIssue` (empty list clears declarations). Does not change Windows settings or journal records. |
| `-NoReportRedaction` | Disable default best-effort Desktop report redaction; private report is unchanged; review before sharing. |
| `-NoDesktopReport` | Do not export the shareable Desktop text report. Private reports remain. |
| `-MsiSourceDirectory` | Supply a local directory containing candidate original MSI files; normal identity and trust gates still apply. |
| `-AppxPackageName` | Supply a specific package name (not a wildcard or arbitrary package path). |
| `-DnsTestName` | DNS probe name; defaults to `www.microsoft.com`. |
| `-MaxPasses` | Convergence pass limit, 1-5 (default 5). |
| `-MaxActions` | Attempt budget, 1-30 (default 30). Does not guarantee that many actions. |
| `-RefreshPackageDiscovery` | Recheck a negative catalog-discovery cache where online discovery is otherwise authorized; does not override failed-attempt tracking. |
| `-KeepPrivateMsiLog` | Retain the private verbose MSI log for an eligible executed installer action; may contain sensitive data. Does not force another installation. |
| `-PruneInactiveWorkerTemps` | Optional restricted removal of eligible prior-boot empty worker directories in an active run with no pending journal work. Not general cleanup. |
| `-ExpectedManifestHash` | Independently obtained SHA-256 of SOURCE-SHA256SUMS.txt, checked in addition to file hashes. |

**Diagnostics without optional Event Viewer collection, online recovery or Desktop export:**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Diagnostics -Offline -SkipEventHistory -NoDesktopReport
```

**Explicitly conservative repair with a smaller budget:**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Repair -Conservative -MaxPasses 1 -MaxActions 1
```

**Targeted deep authorization (does not grant unrelated opt-ins):**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode TargetedRepair -Target WMI -AuthorizeDeepRepairs
```

**Local original MSI source discovery without framework online acquisition:**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Diagnostics -Offline -MsiSourceDirectory 'C:\Recovery\MSI'
```

For an independently qualified installer problem, change Diagnostics to `TargetedRepair -Target Installer` to authorize standard installer actions; use `-AuthorizeDeepRepairs` only if the applicable deep method is explicitly intended. Do not download arbitrary MSI files or override signature or product-identity checks.

**Refresh online installer discovery and retain any new private MSI action log (active, not diagnostics):**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode TargetedRepair -Target Installer -AuthorizeDeepRepairs -RefreshPackageDiscovery -KeepPrivateMsiLog
```

A failed equivalent installer payload remains suppressed. Error 1603 alone is not a cause diagnosis. This command is not a recommendation to retry a previously failed installation.

**Specific AppX or DNS diagnostic inputs:**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Diagnostics -AppxPackageName Microsoft.WindowsStore
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Diagnostics -DnsTestName www.microsoft.com
```

**Explicit search or retired Maps permissions (active; use only after confirming need):**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode TargetedRepair -Target Search -AuthorizeDeepRepairs -AllowSearchCatalogReset
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode TargetedRepair -Target Services -AuthorizeDeepRepairs -AllowRetiredMapsMitigation
```

**Guarded Maps rollback, using the actual Mitigated attempt key from the private report:**

```powershell
$key = Read-Host 'Enter the recorded 64-hex Maps mitigation attempt key'
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Recovery -UndoMapsAttempt $key
```

**Optional restricted worker-temp pruning (active mode also authorizes standard repairs):**

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Repair -PruneInactiveWorkerTemps
```

**Verify against an independently obtained manifest hash:**

```powershell
$manifestHash = Read-Host 'Enter the independently supplied SHA-256 of SOURCE-SHA256SUMS.txt'
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode VerifyRelease -ExpectedManifestHash $manifestHash
```

## Reports and optional AI-assisted troubleshooting

RC9 adds read-only TPM provisioning, physical-presence and attestation readiness evidence, distinguishes unexplained restart markers from corroborated restart requirements, and preserves keys and credentials without new repair methods. See the [RC9 review](docs/RC9-REVIEW.md).

RC8 adds native service-transition sampling, a separate TPM restart observation, hosts-file structure checks, provider-aware event interpretation and bounded pre-plan supplemental evidence. The declared preservation list only blocks ordinary repairs; it never suppresses a fault or grants permission. To persist it, run `powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Diagnostics -SavePreserveIntent -PreserveIssue service.MapsBroker` from the TEVA directory. To clear the declarations, run Diagnostics with `-SavePreserveIntent` and omit `-PreserveIssue`. Each run prints the effective list. Existing journal, lock and repair authorization rules still apply. A shared event activity or worker lifetime is a correlation candidate, not proof of a fault. The incident section identifies scoped evidence, missing ownership, exact repair blockers and next verification steps. See the [RC8 review](docs/RC8-REVIEW.md) for limits.

RC6 applies deterministic best-effort redaction to the Desktop TXT report by default. Use `-NoReportRedaction` only for a local unredacted export. Review and redact remaining private context before uploading to your favorite AI assistant; no automated redaction can guarantee that all secrets are removed. Private journal, private reports and terminal output are unchanged.

After a completed diagnostic or repair run, TEVA creates **one plain-text report** on the Desktop of the account running PowerShell: `TEVA-Report-<run-id>-<suffix>.txt`. It contains the terminal summary, recommendations, final observation reasons and bounded event group/comparison metadata. The terminal prints its exact location. No separate files or ZIP are needed for this shareable report. The export omits raw event messages, raw installer logs, internal journal data and full host snapshots. Default deterministic best-effort redaction masks known local identifiers, paths, email, user SIDs, common address and credential patterns. It is not a guarantee against all private information; review and redact before sharing. `-NoReportRedaction` explicitly disables this pass for the Desktop export only. If the Desktop is unavailable, unsafe or redirected through a reparse point, use the terminal summary or private `SUMMARY.txt`. Use `-NoDesktopReport` to opt out. An alternate administrator account has its own Desktop.

### How to use the Desktop report to fix remaining problems

**Uploading the TXT file is the recommended follow-up to a TEVA run.** TEVA automatically handles only eligible, implemented repairs; an AI assistant can help interpret the remaining findings and research manual troubleshooting steps specific to your Windows computer.

1. Find `TEVA-Report-<run-id>-<suffix>.txt` on your Desktop, using the exact path printed at the end of the run. Use the report from the run you want reviewed, not an older report.
2. Open the TXT file and review it for names, paths, identifiers, or other sensitive details. Redact a copy if necessary. Never upload the private TEVA-State directory, raw logs, recovery keys, or credentials.
3. Open your favorite AI assistant (such as ChatGPT, Claude, Gemini, Copilot, or another assistant that accepts text files) and attach the reviewed TXT file. If attachments are unavailable, paste the reviewed text into the chat. If the Desktop export failed or was disabled, use the reviewed terminal summary or private `SUMMARY.txt` instead.
4. Explain what is actually wrong with your computer, when it happens, and what you have already tried. Paste the following prompt to request a concrete repair plan:

   > Analyze this TEVA report and my actual symptoms. Tell me which problems are confirmed, which are historical or inconclusive, which have already been repaired, and which still need attention. Give me a prioritized, step-by-step plan for fixing the remaining confirmed problems on my Windows version. Start with read-only checks where evidence is missing. Explain each proposed command, its risks and prerequisites, how to verify the result, and how to recover if it fails. Do not recommend repeating a failed repair without new evidence, bypassing TEVA safeguards, or making changes to healthy components. Say when no repair is needed.

5. Review the suggested steps against authoritative documentation, confirm they apply to your actual Windows build and symptoms, and perform only the steps you understand and authorize. Ask for additional read-only diagnostics when the report does not establish a cause. AI recommendations can be wrong; a warning or historical event does not necessarily require a fix.
6. After making an appropriate change, run TEVA again (start with Diagnostics or use the documented Verify/Recovery modes for pending journal work). Upload the new reviewed TXT file to the same AI conversation, ask it to compare the results, and independently test the original symptom. Do not repeatedly run failed repairs or delete the repair history.

This workflow is voluntary and provider-independent. TEVA never uploads the report automatically, executes AI-generated instructions, or requires an AI account. Review the chosen provider's privacy/data-handling settings and any organizational policy before sharing. If the report contains insufficient evidence, the AI should recommend further investigation rather than invent a fix.

Private state, full reports, logs, verified runtime stages and durable repair history are stored under `%ProgramData%\TEVA-State` (normally `C:\ProgramData\TEVA-State`). They are not written to Program Files by TEVA's state/report system. An explicitly authorized application repair may still change the application's own installation files. Do not share the private state tree or delete its ledger. For upgrades from older versions, RC5 copies validated journal records and selected historical reports to the new root while retaining the original state unchanged. Do not run older versions afterward or delete either history; see [migration and recovery](docs/RECOVERY.md).

## Interpreting results and troubleshooting

| Result | Meaning / next step |
|---|---|
| `Healthy` | A scoped check passed. Read its evidence grade (inventory, configuration, runtime, scoped function), not a whole-system health guarantee. |
| `Preserved` / `Absent` / `Historical` | Deliberately unchanged, not present, or historical evidence. These are not automatically faults. |
| `Fault` | A specific scoped fault was established; a supported and authorized repair may still be unavailable. |
| `Blocked` / `Unknown` | An eligibility gate or missing/inconclusive evidence prevents a stronger conclusion. Do not treat these as proven corruption. |
| `Verified` / `ObservedHealthy` | An attempted action was independently verified at its scoped postcondition, or later evidence shows the scoped observation healthy. These do not establish permanent recovery. |
| `Failed` / `PreviouslyAttemptedEquivalentPayload` | An attempt failed or an equivalent prior payload is suppressed. Investigate its underlying cause rather than resetting the ledger. |
| `PendingReconciliation` | Prior work remains unresolved. Preserve state and use the documented Verify/Recovery path. |
| `DiagnosticsComplete` | The diagnostic assessment ended, not a guarantee that everything passed. |
| `Unresolved_NoEligibleImplementedMethod` | There are remaining issues or limitations, but no implemented qualifying repair was dispatched. Review the recommendations. |
| `Partial` event history | Collection was bounded or incomplete. Missing events do not prove the problem stopped. |

If release verification fails, obtain an intact copy of the correct release. For remaining issues, upload the reviewed Desktop TXT report to your favorite AI assistant and request a prioritized, evidence-supported fix plan as described above. If the Desktop report cannot be created, paste the reviewed terminal output or selected private SUMMARY.txt text into the AI chat instead. If state access, migration, a previous worker or an unresolved journal prevents launch, preserve both old and new state and follow [recovery](docs/RECOVERY.md). Never upload the entire state directory to a public issue or AI service. Do not lower Windows protections just to make an inconclusive diagnostic succeed.

## Development, testing and license

- [Changelog](CHANGELOG.md), [current review](docs/RC9-REVIEW.md) and [historical plan status](docs/PLAN-STATUS.md)
- [Architecture](docs/ARCHITECTURE.md), [event research](docs/EVENT-RESEARCH.md), [security](SECURITY.md), [support](SUPPORT.md)
- [Testing](docs/TESTING.md), [native qualification matrix](tests/live-qualification.md), [contributing](CONTRIBUTING.md), [GitHub and release contract](docs/GITHUB-REPOSITORY.md)

Offline structural and packaging checks do not qualify Windows repairs. RC9 native parser, fixtures and live client qualification are pending. Stable release packaging remains blocked pending native qualification. Hosted validation of commit `8178a7e60c20d5b5e25830f6b27763a6e3a5dbc4` passed the Linux structural/packaging job and both Windows PowerShell fixture jobs ([run 47954595970](https://github.com/winagainfinigin/TEVA/actions/runs/47954595970)). That result applies to the tested commit, not automatically to later changes or live client repair qualification.

Distributed under the [MIT License](LICENSE). See [third-party/source notice](LICENSE-NOTICE.md).
