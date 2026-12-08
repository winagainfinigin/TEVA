# Repository and release contract

TEVA 1.5.0-rc6 is prepared for GitHub distribution; the supplied local source does not establish remote publication status. LatticeVale's main commit `0d6d2f894143e225c15033871c42c80720a0888f` (14.7.0 Hotfix) was inspected as a structural reference: canonical state, separate modules and tests, manifest-built archives, source provenance, pinned validation workflows and explicit qualification boundaries. TEVA retains its own runtime and does not copy LatticeVale application logic.

## Layout

- Root launcher, VERSION.txt, README, change history, manifest, contribution/support/security files, LICENSE, and license notice.
- core/, modules/, policy/: runtime sources staged and verified by the existing launcher.
- docs/, tests/, tools/: recovery, compatibility, verification and packaging.
- baseline/: historical hashes and sanitized inventories, not executable historical scripts.
- .github/: issue and pull request templates, read-only validation and release-artifact workflows.

## Initial import

Create a new empty private repository first. Extract this archive to a new directory (not the live TEVA-State directory). Git settings preserve all exact manifest bytes, including legacy CSV files. Review the source and verify the manifest before committing. `git init -b main`, staging only verified manifest-listed files plus the manifest, `git status --short`, and `git commit -m "TEVA 1.5.0-rc6"` establish a local history. Do not use `git add --all` in a development or diagnostic directory. Add your own repository URL as remote and push after reviewing the staged files. Do not commit state archives, private reports, downloaded packages or credentials. `.gitignore` is a defense in depth, not a sanitizer.

The project is distributed under the MIT License in LICENSE. Confirm the supplied copyright holder (TEVA contributors), provenance and third-party license obligations before making the repository public or accepting contributions.

## CI and packaging

Validation runs on branch pushes and pull requests (read-only token, no repository secrets). Linux checks structural integrity, package tests and identical builds; Windows runs isolated fixture suites and the native parser in Windows PowerShell 5.1 and PowerShell 7. No live Windows repair, migration fixture or native smoke is automatically executed. GitHub-hosted Windows Server runners are not a Windows 10/11 client qualification.

After validating the actual commit, tag `v1.5.0-rc6`. The release workflow invokes validation again, requires the exact tag to match VERSION.txt, verifies committed manifest, builds twice and generates archive SHA-256 plus commit provenance. It uploads workflow artifacts only. Review results, license and qualification status before manually publishing a GitHub prerelease. No automated release publication or repository write token is granted. Workflow dispatch must select the matching tag.

Use `python tools/build_release.py <outside-source-path>/TEVA-1.5.0-rc6.zip` to regenerate the manifest from a clean tree. Do not edit the manifest manually. The archive root is flat so that Invoke-TEVA.ps1 is directly accessible after extraction. Only explicitly allowed repository metadata is included; none is staged as elevated runtime.

User-facing release notes should direct users to review/redact the Desktop `TEVA-Report-*.txt` after a completed run, upload the reviewed file to their favorite AI assistant and ask for step-by-step fixes for remaining confirmed issues. Link to [the README prompt](../README.md#reports-and-optional-ai-assisted-troubleshooting). This is an optional, manual workflow; no AI provider is integrated into TEVA.

Suggested repository description: Experimental Windows 10/11 event analysis and evidence-supported repair utility with preservation-first journals and advisory next steps.

Repository audit, 2026-12-07: published RC5 source at commit `58e4402f69d8b8535b8fdb4d4e812e59e776f359` contained three LF-normalized historical CSV files with stale manifest checksums. The distribution correction restores their original bytes; do not normalize historical CSV files or edit their checksums to accept unintended changes. The initial workflow was rejected for a matrix expression in the shell declaration; the corrected workflow exposed a missing fixture brace. RC5 commit `8178a7e60c20d5b5e25830f6b27763a6e3a5dbc4` passed all three hosted validation jobs (run 47954595970). RC6 requires its own validation; do not claim native repair qualification from hosted fixtures. Native client qualification remains opt-in on disposable Windows systems, never on an unmarked production or self-hosted runner.

## Stable release gate

RC4 deliberately rejects non-release-candidate versions in the tagged artifact workflow. Before enabling stable packaging or publishing a stable GitHub release manually, complete both native PowerShell suites, the disposable Windows 10/11 client qualification matrix for every enabled mutation, the architecture/language and interruption/rollback cases, and attach reviewable results tied to the exact source commit and manifest. The maintainer must explicitly review and update the candidate-only gate in a later release. GitHub-hosted fixtures do not satisfy this gate. Do not simply remove the `-rc` suffix.

## Correcting a published release

A source overwrite and commit cannot alter existing remote tags, release metadata, or uploaded assets. The audited RC5 release used the unprefixed `1.5.0-rc5` tag on an older commit, while the release workflow requires the `v1.5.0-rc5` tag on the exact source being packaged. Mark candidates as prereleases, verify the corrected source and hosted validation, then publish only a validated ZIP, matching SHA-256 and commit provenance. Prefer new version tags for future releases. If deliberately correcting a previously created RC5 tag, preserve its original identity and release assets first, require explicit maintainer approval for changing tags, and retire the obsolete release only after verifying the replacement. Never force-push the main branch or claim live repair qualification based on hosted fixtures.
