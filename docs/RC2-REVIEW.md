# TEVA 1.5.0-rc2 - targeted revision review

## Actual evidence and boundaries

Source baseline: distributed RC1 archive. The supplied latest state archive records 131 observations: Healthy 108, Preserved 11, Blocked 3, Unknown 8, Fault 1. Exactly one MSI attempt failed (1603), four earlier folder repairs still passed their scoped checks, and no pending journal entries remained. The 73 unchanged newest sampled patterns do not prove zero new events. Of 400 processed channels in the before sample, 224 were deliberately excluded, 29 disabled, 2 unavailable, 128 empty, 16 read, and 1 capped. RC1 completed on a single AMD64 Windows 11 host. This is not evidence that RC2 or other Windows builds are qualified.

The existing MSI log was not captured; generic exit 1603 does not establish a cause. No speculative ACL edits, product uninstall, forced driver install, repeated same-package install or protected-file copy was added. No new Windows mutation handler. The journal schema, planner, dependency policy and all 22 method definitions/versions are byte-preserved; instrumentation does not change attempt identity. Existing state stays at TEVA-State. Retained historical release references are intentional.

## The requested 17 changes

| # | Status | Actual implementation / limitation |
|---:|---|---|
| 1 | Implemented source | Reporting.psm1 groups exact service/installer identity and the scoped firewall-access family; raw rows remain available. |
| 2 | Implemented source | Presentation classifications separate confirmed scoped faults, configuration defects, retirement candidates, blocked assessments and evidence limitations. |
| 3 | Implemented source | Passing checks categorized query/inventory, configuration, runtime, simulation, scoped function, observation; no change to planner predicates. |
| 4 | Partial | Build 26100+ and error 50 flag a Maps retirement candidate. No claim exact service is unsupported; explicit mitigation gate unchanged. |
| 5 | Implemented source | Protected log preflight, per-operation /L*v, bounded fatal action/error marker extraction and hashed custom actions. Durable summary before possible own-log removal; raw retention opt-in or failure. |
| 6 | Blocked by missing cause evidence | RC1 did not log failure. Prior failure remains ineligible; future summaries can identify a distinct recovery prerequisite. No invented alternate mutation. |
| 7 | Partial | Correct Windows-directory wording; bounded trusted component manifest hints; operator-controlled supported Windows repair-install guidance. No authoritative generic component restore. |
| 8 | Implemented source | Same-run inconclusive scoped-token denials deferred only with matching SCM PID; fresh policy enumeration continues, related mutations invalidate. No positive result reused. |
| 9 | Implemented source | Unknown membership displayed as Unknown when access simulation unavailable. |
| 10 | Implemented source | Avoid final redundant full pass after a later mutation-free full assessment. Exact MSI table prefilter before full metadata; fresh action/postcondition gates retained. Runtime improvement unmeasured. |
| 11 | Implemented source | Disabled/excluded metadata does not consume enabled-channel read attempts; time and record limits remain. |
| 12 | Implemented source | Prior accepted supplemental channel cursor, same offset before/after current run. Priority logs always first. Partial coverage remains possible. |
| 13 | Implemented source | Bounded hashed per-subject/code evidence in original grouped signature; old-format fallback supported. |
| 14 | Partial | Scan all scoped keys; distinguish directly disabled package-discovery settings, report policy scope on blocked method. Unknown policy stays Review; no broad authorization widening. |
| 15 | Partial | Bounded retention report and opt-in nonrecursive deletion of empty trusted worker directories from completed earlier-boot runs. No staged release deletion: authoritative historical stage/run reference mapping unavailable. |
| 16 | Implemented source | Preserve ledger, journal/rollback, protected staging, explicit authorization, no automatic reboot, event-independent flow, all five prior approved patches. |
| 17 | Partial | Added shipped RC2 fixtures, ran structural/hash and Python packaging checks, reviewed changes. Native parsing/execution, C# compilation and real Windows functional recovery remain untested. |

## Known remaining risks

The release candidate is not universal or production-qualified. Native 5.1 and PS7 tests, Windows 10/11 x86/ARM64/x64, real MSI logging/ACL behavior, localized log markers, protected-token PID reuse, managed policy, WinSxS manifest formats, event service failures and previous-boot cleanup require live testing. A PID alone is not a token identity; reused denial stays Unknown. Logs may remain after a crash or a refused cleanup; keep state private. Event sampling remains bounded, and grouped newest-record comparisons are not per-subject disappearance proof. Earlier open security and compatibility review findings are not all resolved. No new automatic protected Windows component, COM, StateRepository, or virtual-network reconstruction. No claim of verified XboxService recovery or root cause for 1603.

See tests/live-qualification.md and the release validation report for execution boundaries.
