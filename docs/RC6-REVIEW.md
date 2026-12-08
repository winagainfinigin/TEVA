# TEVA 1.5.0-rc6 review

Baseline: RC5 commit `8178a7e60c20d5b5e25830f6b27763a6e3a5dbc4`. The method definitions, module graph, schema-1 attempt-key formula, active mode authorization and mutation lock/lease remain intact. No new Windows repair handlers.

- F01: explicit keyed conflict review appends a hash-bound annotation; only proven supported terminal states qualify. Uncertain, missing or ambiguous evidence remains blocked. F02-F03: fixed blocker precedence and issue-local invalid-method refusal.
- F04: fixed failure-stage tags without exception text. F05-F06: target identity and historical machine/build/user checks. F07: declared dependency health/fingerprint rechecks before dispatch. F08: datastore service identity checks at mutation boundaries. F09: repeated live corruption required; historical event remains advisory.
- F10-F12: default best-effort Desktop redaction, pending method/state/reason and target-aware history. F13: rotating bounded retention with partial coverage. F14: task correlation fields for qualified MSI repair targets.
- F15-F19: current coverage/architecture/testing/source policy descriptions and non-atomic rollback wording. No live behavior claimed from source inspection.

Native PowerShell and live client behavior are unexecuted in the build environment. See TESTING.md for the validation block and RECOVERY.md for explicit conflict review and limitations. Do not use the release on a production host without a recoverable backup and independent qualification.
