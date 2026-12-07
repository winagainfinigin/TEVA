# TEVA 1.5.0-rc4 review

Sole baseline: the supplied TEVA.zip (RC3 snapshot). No older archive or source tree was used. Its 84 manifest entries match the actual file bytes, but the manifest ordering was noncanonical for the Python validator. It already contains LICENSE, the builder allows LICENSE, and the README, CONTRIBUTING, GITHUB-REPOSITORY and LICENSE-NOTICE reflect MIT. The historical event CSVs are sanitized provider/ID/count data with matching research records. Retain their exact bytes and the supplied copyright line; do not infer ownership or certify third-party rights. The earlier review's no-license statement was stale. Regenerate the manifest using the shipped builder instead of editing hashes.

| Finding | Resolution |
|---|---|
| Unqualified active/deep default | Diagnostics default; explicit mode and deep authorization; conflict rejection and visible scope; worker rejects unauthorized mode. |
| Licensing mismatch | Preserve exact supplied MIT LICENSE; align current and historical review language; add packaging fixture and required manifest coverage. |
| Task cap | Unknown/Capped when limit reached, including exactly 2,000; report count/limit, no mutation authorization or false passing check. |
| Stable qualification | Candidate-only release gate, both Windows shell fixture suites, explicit disposable-client qualification requirements; no claim of execution here. |
| Baseline manifest ordering | All input hashes matched; original validator failed on ordering, canonical builder reconstruction passes. |

No repair definitions, method versions, module graph, attempt-key schema, state migration, previously failed attempts, or historical CSVs were changed. No new mutation handler. The authorization change intentionally makes unattended no-argument invocations diagnostic only; existing users can request the former comprehensive scope with -Mode DeepRepair. Default Diagnostics still writes private state and executes probes; it is not a forensic read-only acquisition. The task cap is conservative: even if exactly 2,000 tasks exist, completeness is not established by the capped iterator. A native probe failure reports unavailable coverage. No prior MSI 1603 root cause, USO_UxBroker owner or broader Windows qualification established. The existing repository is not changed remotely. See tests/live-qualification.md for remaining gates.
