# Contributing

TEVA is experimental. Discuss the observed fault, scope, and supported recovery before proposing a mutation. New event signatures are never sufficient authorization. Use synthetic, sanitized fixtures; do not commit personal state, raw logs, recovery data, or installer payloads.

1. Work on a branch. Keep method identities and journal semantics stable unless an explicitly reviewed migration is required.
2. Run the offline validator and packaging tests. Regenerate the manifest using `python tools/build_release.py <path-outside-tree>.zip` and commit it along with source changes. Do not hand-edit hashes.
3. Run Windows PowerShell 5.1 and PowerShell 7 fixtures; label native smoke and disposable-host tests separately. Do not run live component mutations on hosted CI.
4. Document evidence, source provenance, affected policies, side effects, tests actually run, and any unverified behavior. See docs/TESTING.md and tests/live-qualification.md.

For ordinary user troubleshooting, point users to [the Desktop TXT upload workflow](README.md#reports-and-optional-ai-assisted-troubleshooting): review/redact the report, upload it to their favorite AI assistant and request actionable steps for unresolved confirmed issues. Do not request private state or raw logs, and do not present AI suggestions as verified fixes.

The project is distributed under the MIT License in LICENSE. Contributions are submitted under the same license.
