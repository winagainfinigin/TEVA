# TEVA 1.5.0-rc3 targeted review

Baseline: distributed RC2, manifest verified. The supplied RC2 runtime archive shows six incident/evidence-gap groups, four previous scoped repairs still passing, no new mutation, no pending reconciliation and the previous MSI 1603 equivalent-payload block. Two newer sampled PowerShell warning groups (4100 and 4104) are not established Windows faults. 89 channels were unexamined. One-host observations do not certify portability.

| Follow-up | RC3 scope |
|---|---|
| Terminal suggestions | Implemented as report-only incident advice, research keywords, official references and actions to avoid; separate recommendations.json; no raw script messages or automatic execution |
| PowerShell attribution | Unique same-run hashed PID and process lifetime can match newest sampled record; actual worker failure and cause remain independent; not all events or descendant processes |
| Event coverage | PowerShell operational channels prioritized within existing rotating budget; 4100 provider rules; no new event-based repair authorization |
| XboxService | Test real controller functionality; identify exact failed action using existing private evidence if available; no repeat of equivalent failed payload, no unsupported package guessing |
| USO_UxBroker | Task owner and update functionality checks; eligible Windows 11 recovery reinstall described only; missing target alone does not establish installed ownership or protected status |
| MapsBroker | Documented platform deprecation, not asserted service-specific cause; investigate only if feature needed |
| AppX runtime | No dependent application failure established; test intended user context first |
| DNS/firewall | No ACL defect established; leave unchanged if functioning; investigate specific failed operation only |
| Portability and Event Viewer independence | Existing optional evidence and isolation preserved, fixtures expanded, native client matrix still unexecuted |
| GitHub readiness | Repository metadata, exact-byte Git checkout rules, pinned fixture and artifact workflows, issue templates and security/privacy guidance; no remote writes or hosted execution |

No new mutation handler, repair definition, method-version change, journal reset, new policy bypass or automated reboot. All 16 subsystem modules remain byte-identical to RC2. Process lifecycle collection is best-effort; report-only failure cannot change a repair outcome. Prior raw MSI log was not reconstructed. Remaining review risks include unbounded mutating operations, probe descendants, effective ACL uncertainty, native policy/context differences, general protected-component recovery, and incomplete native qualification.

The source is intentionally release-candidate quality. The supplied source snapshot now includes the MIT License (Copyright (c) 2026 TEVA contributors); this supersedes the earlier provisional licensing status. Review rights and provenance before publication; README prominently explains experimental use, backup and discretion. See docs/GITHUB-REPOSITORY.md and tests/live-qualification.md.
