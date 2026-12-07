# TEVA 1.5.0-rc1 - finalization and residual risks

## Actual predecessor evidence

The provided 1.4.3-dev state archive has 512 ZIP entries; CRC validation passed. Its active ledger contains four terminal records: SYSTEM Downloads ObservedHealthy (interrupted action reconciled), Music, Pictures and Videos Verified (scoped configuration). No nonterminal record in that archive. The last supplied run completed and the journal persistence test passed. This evidence applies to the predecessor on one AMD64 Windows 11 installation, not this RC or other Windows versions.

The latest sampled before/after pair contains 73 after-patterns; 69 have the same newest record ID and timestamp. Four have a changed newest sample (Install-Agent 2007, Store 8002, TaskScheduler 101/203). 834 channels unexamined. The archive stores grouped metadata, not the latest raw payload or task/installer operation identity. No assertion of causation, permanent repair or complete event coverage.

Persistent blocked conditions: XboxService (SCM 1066 / 0x80004002); MapsBroker (Win32 50); missing task target USO_UxBroker. The fourth blocked row is the installer source for the same Xbox service, not a fourth independent underlying defect. AppX framework status and seven access checks are evidence limitations, not established independent faults. Official WinGet code 0x8A150014 means no packages matched that query, not no official payload exists. Microsoft's Maps platform deprecation does not establish this particular service's cause. A missing protected target does not establish its owning component or justify arbitrary replacement.

## Changes

- Rename launcher, commands, native namespaces, documentation and report branding. The legacy state directory name and mutex remain intentionally for compatibility. Keep original baseline files and 22 method definitions unchanged (including versions and dependency order). Attempt hash formula unchanged.
- Move a trusted, idle legacy state with terminal journal records; install protected legacy guard file. Never merge two histories or erase a nonempty/unknown ledger. Current archive meets the *journal state* criterion, but ZIP metadata is not proof of live ACLs or absence of active workers. Pending and invalid legacy journals must be reconciled before migration. See RECOVERY. No guarantee of atomic rename+guard or pre-1.4 legacy concurrency safety.
- Prior-run and within-run event comparison (sampled groups only). Newest sample identity, UTC normalization, channel oldest record/count and creation metadata where available. Possible reset/rotation/record reuse labels are not definitive. No disappearance/recurrence proof from missing groups. Previous same-machine completed samples limited to 12 recent directories and bounded file sizes; comparisons fail independently of repair eligibility.
- Five new contextual research rules and hashed, allowlisted numeric/identity extraction from latest event samples. Only report-level correlation, no raw event XML persisted or transported to repair worker. No inferred target from historical event alone.
- Generic additional MSI discovery: exact registered filename under bounded known subdirectories of protected current-user Store/System payloads; second catalog substring query after exact-name no-match. Authentication, MSI identity and ownership remain mandatory. Cache negative result for both no-match queries for 24 hours, with explicit refresh switch. Do not cache transport failures as no package. No new Windows mutation handler; no verified Xbox payload.
- Consolidate per-service token-open denial within each worker; each object descriptor still inspected, no cached positive access check. Protected processes remain protected. Report-only consolidation, prior repair accounting, pending priority when no ready method, signed/unsigned code normalization, timezone-neutral boot comparison.

## Deliberate limitations

No new unattended protected OS component, COM, StateRepository, virtual-network, boot/encryption or generalized ACL recovery mechanism. No authenticated exact Xbox source obtained; supported repair-reinstall still operator decision. No generic cleanup deleting old staged releases or worker temp directories: safe descendant lifetime and historical reference tracking is incomplete. No new security weakening, arbitrary service activation, event suppression, excluded integrity utility execution, power changes or automatic restart. No mutation on unknown state alone.

Source review is focused, not exhaustive. Old open review issues remain: native PowerShell and C# execution unavailable; timeout descendants; unbounded process output; directory-entry durability; local/subst and path race handling; policy account context/localization; native signature behavior; general ownership recovery. No guarantee all Windows machines or any fault can be repaired. See live-qualification.md for prior and added tests. No GitHub/CI work performed.

## RC2

RC1 completed on the supplied host. Its exact signed MSI repair exited 1603; no verified repair or pending journal remained. RC2 does not retry solely for logging, and the four previous folder outcomes remain preserved. See RC2-REVIEW.md for current findings and scope. The preceding sections describe RC1 historically.
