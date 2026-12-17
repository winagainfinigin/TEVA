# TEVA 1.5.0-rc9 - TPM diagnostic review

## Scope and safety

RC9 is a focused read-only TPM diagnostic improvement, based on the supplied RC8 release and the reviewed main-branch commit `b8085fef9e2488080363b14082af46d2b5083128`. The release archive's complete source manifest was verified and six directly relevant GitHub blob hashes were matched to the supplied files. Full remote-tree byte equivalence was not established. No remote repository mutation was performed.

The TPM adapter samples basic status and separately collects CIM readiness, detailed readiness flags, pending physical-presence request, previous response, applicable transition, and bounded `tpmtool getdeviceinformation` attestation readiness. These are also sampled when the marker is false so that pending firmware operations cannot be missed solely because the marker cleared, and subsequent boots can be compared. The overall existing Platform worker time budget remains unchanged. Individual CIM calls request a five-second operation timeout; the native utility is bounded to eight seconds. A whole-worker timeout remains a diagnostic limitation. CIM/provider availability, local admin access, platform support and the operating-system language can limit coverage.

Only numeric codes, recognized boolean fields, known flag/operation labels and bounded diagnostic outcomes are retained. No raw native output, owner authorization, keys, identifiers or certificate data are exported by these new probes. English attestation labels must match uniquely; unknown or localized output is not interpreted as passing. Attestation readiness is not an actual remote attestation or authentication test. Neither successful API invocation nor a previous successful operation response proves a currently pending request executed.

## Decision table

| Current evidence | Classification | Observation state |
|---|---|---|
| TPM absent | NotApplicable | Preserved |
| Pending request nonzero, including unknown codes | PendingPhysicalPresenceOperation | Blocked |
| Clear or physical-presence readiness prerequisite | PhysicalPresencePrerequisite | Blocked |
| Independent shutdown or reboot bit | ConfirmedRestartRequirement | Blocked |
| All three basic/detailed readiness queries report not ready | ConfirmedScopedReadinessFailure | Fault (no repair method) |
| Restart marker false without higher-priority finding | NoRestartRequirementReported | Healthy (marker only) |
| Marker true, basic readiness true, not locked, both CIM readiness checks pass, zero detailed mask, explicit zero request, response query succeeds, attestation capability/readiness true | InconclusiveStatusDiscrepancy | Unknown |
| Otherwise equivalent evidence but attestation capability/readiness false | AttestationReadinessLimitation | Unknown |
| Missing, contradictory or unrecognized evidence | InsufficientDiagnosticEvidence | Unknown |

The discrepancy does not justify resetting a TPM, firmware updates, deleting credentials or changing protectors. All pending operations (including codes 5, 14, 21 and 22 involving clear) require explicit review before a restart or firmware prompt. A clear-related information flag is a prerequisite, not permission to clear. No new methods, journal schema, state migration, repair authorization, or automated physical-presence requests are introduced. A confirmed reboot/shutdown requirement is not categorized as a confirmed functional defect. General issue totals are still scoped observations, not counts of proven broken components.

## Boot comparison

Retain machine/build/UBR/boot identity gates. Compare marker and observed pending request independently of the old Blocked state. A matching newly observed successful response after a pending operation disappears is only a completion candidate, not proof of causality or functional recovery. Compare readiness changes and persistent discrepancies; do not promote persistent markers to faults. RC8 history without detailed evidence remains usable for marker-only comparison.

## References

- https://learn.microsoft.com/powershell/module/trustedplatformmodule/get-tpm
- https://learn.microsoft.com/windows/win32/secprov/win32-tpm-isready
- https://learn.microsoft.com/windows/win32/secprov/win32-tpm-isreadyinformation
- https://learn.microsoft.com/windows/win32/secprov/getphysicalpresencerequest-win32-tpm
- https://learn.microsoft.com/windows/win32/secprov/getphysicalpresenceresponse-win32-tpm
- https://learn.microsoft.com/windows/win32/secprov/getphysicalpresencetransition-win32-tpm
- https://learn.microsoft.com/windows-server/administration/windows-commands/tpmtool

## Qualification

`Run-RC9-QC.ps1` contains synthetic read-only fixture cases for classification, API return codes, absent values, localization, timeout, firmware safety, cross-boot transitions, reporting, recommendations and repair-planner refusal. RC8 fixture expectations are updated only for the new insufficient-evidence classification. Both Windows fixture jobs include the new suite. These tests do not use a physical TPM or authorize mutations. Native Windows PowerShell 5.1/7 fixture execution and live TPM 1.2/2.0, localized, managed, unsupported and non-admin client qualification remain pending. The build does not claim actual Windows repair, deployment, or functional verification.
