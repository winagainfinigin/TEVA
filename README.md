# TEVA - Total Event Viewer Analyzer | 1.5.0-rc5

TEVA is an experimental Windows 10 and Windows 11 diagnostic, event analysis and automated repair utility. It is designed to identify genuine system problems, distinguish them from historical errors and inconclusive diagnostics, and perform targeted repairs when sufficient evidence supports doing so.

Unlike tools that rely exclusively on Event Viewer, TEVA independently examines Windows services, drivers, storage, networking, scheduled tasks, installed packages and other operating system components. Most component checks and qualifying repair methods can operate even when Event Viewer is empty or unavailable.

**Experimental software:** TEVA is an independently developed project intended for personal use, exploration and troubleshooting, not a production-grade repair solution. It is unsigned; compatibility and repair effectiveness vary. Use it at your discretion, keep a recoverable backup and understand the consequences before authorizing repairs. Diagnostics is the default. This release candidate is not qualified for general Windows deployment.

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

TEVA does not run DISM or SFC, clear or enable event logs, force-enable devices, apply blanket registry/ACL/configuration resets, rewrite power or security policy, disable encryption, reset application data or automatically reboot. It does not install a permanent agent or schedule background repairs. It does not claim a universal rollback, comprehensive event coverage or permanent repair.

## Requirements

- Native Windows 10/11 client; inbox Windows PowerShell 5.1 for workers. PowerShell 7 may launch TEVA.
- Administrative access; native OS architecture (no WoW64 launcher). AMD64, ARM64 and x86 are intended targets, not all qualified.
- Local fixed NTFS ProgramData storage with suitable security permissions. Internet access is optional for supported online recovery routes.
- No Python or other external runtime required on the target computer. Windows Server, WinPE and unsupported/emulated hosts are outside the intended scope.

## Quick start

Download the release ZIP, verify its separately supplied SHA-256 and extract to a fresh local directory. A matching hash establishes integrity against the supplied digest, not publisher identity. Respect organizational execution/signing policy. Open native PowerShell as Administrator in that directory:

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode VerifyRelease
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1
```

The second command runs diagnostics, without authorizing component repair. It still creates private state, reports and ordinary probe side effects. Review the report and qualify relevant methods on a disposable, restorable Windows system before explicitly authorizing changes:

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode Repair
```

## Modes and controls

| Mode | Purpose |
|---|---|
| `Diagnostics` (default) | Assess and recommend; no ordinary repair or journal reconciliation |
| `Repair` | Authorize standard automatic repair methods |
| `DeepRepair` | Explicitly authorize standard and deep methods |
| `TargetedRepair -Target <module>` | Restrict repairs to selected subsystems; prerequisites still assessed |
| `Verify` | Re-observe and reconcile supported journal states without ordinary repair |
| `Resume` | Explicit standard repair continuation |
| `Recovery` | Reconcile; only an explicit valid `-UndoMapsAttempt <key>` authorizes narrow Maps rollback |
| `VerifyRelease` | Verify release integrity before state initialization |

`-AuthorizeDeepRepairs` opts into deep methods in active modes; `-Conservative` prohibits deep methods and conflicts with deep authorization. `-AllowSearchCatalogReset` and `-AllowRetiredMapsMitigation` are separate permissions. `-Offline` restricts framework-initiated online recovery (Windows services may still use their configured network resources). `-SkipEventHistory` disables optional event collection. `-MsiSourceDirectory`, `-AppxPackageName` and `-DnsTestName` supply specific diagnostic/recovery inputs. Limits are five passes and 30 actions by default; a lower `-MaxPasses` or `-MaxActions` is supported. Other optional controls: `-RefreshPackageDiscovery`, `-KeepPrivateMsiLog`, `-PruneInactiveWorkerTemps`, `-NoDesktopReport`. See [recovery](docs/RECOVERY.md) before using active or rollback modes.

## Reports and optional AI-assisted troubleshooting

After a completed diagnostic or repair run, TEVA creates **one plain-text report** on the Desktop of the account running PowerShell: `TEVA-Report-<run-id>-<suffix>.txt`. It contains the terminal summary, recommendations, final observation reasons and bounded event group/comparison metadata. The terminal prints its exact location. No separate files or ZIP are needed for this shareable report. The export omits raw event messages, raw installer logs, internal journal data and full host snapshots. Reason text and software names may still contain private context; review and redact before sharing. If the Desktop is unavailable, unsafe or redirected through a reparse point, use the terminal summary or private `SUMMARY.txt`. Use `-NoDesktopReport` to opt out. An alternate administrator account has its own Desktop.

You can upload this report to an AI assistant of your choice, or paste the terminal output, to get help understanding findings, separating real faults from evidence gaps and researching appropriate fixes. Include the symptoms you are actually experiencing. AI suggestions may be incorrect; verify them against authoritative documentation and do not run commands blindly. TEVA does not send reports to any AI provider.

Private state, full reports, logs, verified runtime stages and durable repair history are stored under `%ProgramData%\TEVA-State` (normally `C:\ProgramData\TEVA-State`). They are not written to Program Files by TEVA's state/report system. An explicitly authorized application repair may still change the application's own installation files. Do not share the private state tree or delete its ledger. For upgrades from older versions, RC5 copies validated journal records and selected historical reports to the new root while retaining the original state unchanged. Do not run older versions afterward or delete either history; see [migration and recovery](docs/RECOVERY.md).

## Development, testing and license

- [Changelog](CHANGELOG.md), [current review](docs/RC5-REVIEW.md) and [historical plan status](docs/PLAN-STATUS.md)
- [Architecture](docs/ARCHITECTURE.md), [event research](docs/EVENT-RESEARCH.md), [security](SECURITY.md), [support](SUPPORT.md)
- [Testing](docs/TESTING.md), [native qualification matrix](tests/live-qualification.md), [contributing](CONTRIBUTING.md), [GitHub and release contract](docs/GITHUB-REPOSITORY.md)

Offline structural and packaging checks do not qualify Windows repairs. Earlier releases were observed on one Windows 11 AMD64 PC; RC5's new storage migration and desktop export have not been executed on Windows. Stable release packaging remains blocked pending native qualification. No hosted CI success is claimed for this release.

Distributed under the [MIT License](LICENSE). See [third-party/source notice](LICENSE-NOTICE.md).
