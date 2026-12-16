# Architecture

The design uses canonical state, preservation-first reconciliation, isolated stages, explicit ownership and verified release identity.

## Runtime flow

1. Launcher checks local path, native Windows client, source SHA-256 and optional independently supplied manifest hash. Administrator-only root in ProgramData; exclusive engine lock, separate mutation lease/lock. Only manifested core/modules/policy files staged and hash checked. The original launcher is the trust bootstrap, so users must independently verify the ZIP before executing it.
2. One canonical host snapshot (hashed machine/user identity, build, UBR, client/architecture, UI language, boot estimate and optional CIM boot time, management markers, tools). Optional event evidence provider is isolated and timed. Modules do not require Event Viewer to read SCM, CIM, WUA, package, storage and other state. The KnownFolders event-driven branch additionally requires an exact hint; registry mapping permits an event-free path.
3. `policy/modules.json` defines topological stage ordering. Component-level method requirements are in `repair-definitions.json`; service start uses actual SCM dependencies. No blanket dependency cascade from a failed probe. The graph is intentionally partial: it does not model every Windows service, package, driver or COM relationship.
4. Worker module exports `Get-TevaObservation(Context)`; active modules export `Invoke-TevaAction(Context, Observation, Method)`. Observation contract: stable Id, classified State, bounded Reason, SHA-256 Fingerprint, ordered Methods, Verification Level, structured non-secret Data. Host state is held fixed during a run, with identity/build/management checked again before higher-impact actions; per-pass component observations are immutable JSON snapshots. Ownership and source applicability are discovered by module, not inferred from event text. No raw event text is executable.
5. Planner checks issue state, stable method version, relevant dependency fingerprint, deep/online/target/read-only flags, persistent journal and per-run attempted method set. Faults without an implementation remain Blocked or Unknown, never magically repaired. Different applicable methods run on subsequent passes, not repeatedly in one pass. New worker rechecks the exact fault/fingerprint before acting. Pending record is atomically flushed before dispatch. A fresh probe worker verifies the result; final audit re-observes modules after mutations. The audit does not use mutation-success flags. It reuses probe implementation, so independence is process/state-based rather than an entirely separate verifier codebase.
6. Method outcome and verification level are distinct. A successful action plus Healthy scoped post-observation is Verified; external/unknown action plus Healthy is ObservedHealthy. No response plus still-faulted is VerificationUnknown, not proof of no side effect. RebootPending is not Verified. Only exact Maps startup change readback is Mitigated; not a functional recovery. Journal does not assert long-term recurrence prevention. `report.json` contains final observations and remaining dispositions.

## Failure isolation and concurrency

Probe subprocesses use inbox PowerShell; timeout kills only the read-only worker, not necessarily service-side work or a read-only native grandchild. Native mutating operations run synchronously without forced termination. A worker acquires a separate private mutation lock and matches the run lease; a later run cannot rotate the lease while a mutation worker holds that lock. If an interrupted operation has already been dispatched, its durable Pending entry is reconciled before replay; uncertain states block the issue. If all relevant methods are known-failed under the same fingerprints, no further method is attempted. The current implementation is deliberately at-most-once for a given fingerprint, except Skipped outcomes that did not qualify for mutation. A relevant fingerprint change or new method version may permit another attempt. Equivalent source acquisition routes are suppressed for unchanged payload conditions. Resource-specific transient retry TTL and generalized interrupted transaction reconciliation are not implemented.

## Schema and compatibility

Schema 1 JSON uses `ConvertTo-Json` depth 30 and atomic flush/replace. Definition version is included in attempt key; OS build/UBR and machine identity are included. There is no automatic migration of untrusted legacy v8 ledgers. Management detection is conservative but marker absence is not a proof of no MDM/GPO/Entra control. The actual operating system is not owned by the framework. The framework does not infer vendor package or Windows protected-component baselines from a same-name file. See compatibility and coverage documents.

TEVA 1.5.0-rc1 imports a report-only history comparator; sampled event metadata does not alter method qualification. The migration preserves schema-1 attempt keys and method definitions, with legacy mutex identity retained.

## RC5 state and export

The launcher uses the Windows CommonApplicationData known folder and validates ancestor security and local fixed NTFS storage before creating an explicitly protected root. Previous Program Files state is read only; selected history and the exact terminal ledger are copied to a private staging root and published only after verification. Old source is retained; old release use is prohibited and detected on subsequent launch by its journal/lease stamp where possible. See RECOVERY.md for fail-closed limits. Completed runs write one Desktop text export (unless disabled or unavailable); the export is report-only and never consumed as runtime input. The recommended user follow-up is to review/redact the Desktop TXT file, upload it to a favorite AI assistant and request a prioritized plan for fixing remaining confirmed faults. This is optional, external to the runtime and does not authorize or dispatch repairs. See [README](../README.md#reports-and-optional-ai-assisted-troubleshooting) for the complete workflow.

## Reporting and retention

Reporting.psm1 builds incident and passing-check views after convergence. These views never control eligibility or modify journal identities. The last mutation-free full pass is the final audit; a full snapshot still follows a final pass that dispatched a mutation. Retention.psm1 is bounded and opt-in for empty old worker directories only.

## Authorization and coverage

The launcher resolves the explicit mode before state initialization. Default Diagnostics forbids ordinary repair; standard active modes do not authorize deep methods unless explicitly requested. The existing planner and independent worker enforce the derived flags. Recovery rollback requires an explicit matching journal key. Task enumeration reaching its existing bound reports Unknown with coverage metadata rather than a passing inventory; it does not authorize repair.

RC6: the planner records every applicable blocker and chooses a fixed precedence. Worker dependencies are rechecked under the existing mutation lock. A keyed conflict review in Recovery mode appends an immutable annotation only after historical and current identity checks. See RECOVERY.md.

## RC7 supplemental evidence boundary

The structured event parser and advisory investigation providers add report-only context. They do not produce planner observations or method authorization. The engine dispatches fixed read-only advisory workers after convergence, records bounded results, then gathers the second event sample. Shared activity and lifetime matches are correlation candidates, never proof of a causal chain. Historical assessments do not modify journal records. See [RC7 review](RC7-REVIEW.md) for unsupported operations and qualification boundaries.
