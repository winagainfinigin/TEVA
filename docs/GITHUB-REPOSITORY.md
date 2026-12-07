# Repository and release contract

TEVA 1.5.0-rc5 is prepared for GitHub distribution; the supplied local source does not establish remote publication status. LatticeVale's main commit `0d6d2f894143e225c15033871c42c80720a0888f` (14.7.0 Hotfix) was inspected as a structural reference: canonical state, separate modules and tests, manifest-built archives, source provenance, pinned validation workflows and explicit qualification boundaries. TEVA retains its own runtime and does not copy LatticeVale application logic.

## Layout

- Root launcher, VERSION.txt, README, change history, manifest, contribution/support/security files, LICENSE, and license notice.
- core/, modules/, policy/: runtime sources staged and verified by the existing launcher.
- docs/, tests/, tools/: recovery, compatibility, verification and packaging.
- baseline/: historical hashes and sanitized inventories, not executable historical scripts.
- .github/: issue and pull request templates, read-only validation and release-artifact workflows.

## Initial import

Create a new empty private repository first. Extract this archive to a new directory (not the live TEVA-State directory). Git settings preserve all exact manifest bytes, including legacy CSV files. Review the source and verify the manifest before committing. `git init -b main`, `git add --all`, `git status --short`, and `git commit -m "TEVA 1.5.0-rc5"` establish a local history. Add your own repository URL as remote and push after reviewing the staged files. Do not commit state archives, private reports, downloaded packages or credentials. `.gitignore` is a defense in depth, not a sanitizer.

The project is distributed under the MIT License in LICENSE. Confirm the supplied copyright holder (TEVA contributors), provenance and third-party license obligations before making the repository public or accepting contributions.

## CI and packaging

Validation runs on branch pushes and pull requests (read-only token, no repository secrets). Linux checks structural integrity, package tests and identical builds; Windows runs isolated fixture suites and the native parser in Windows PowerShell 5.1 and PowerShell 7. No live Windows repair, migration fixture or native smoke is automatically executed. GitHub-hosted Windows Server runners are not a Windows 10/11 client qualification.

After validating the actual commit, tag `v1.5.0-rc5`. The release workflow invokes validation again, requires the exact tag to match VERSION.txt, verifies committed manifest, builds twice and generates archive SHA-256 plus commit provenance. It uploads workflow artifacts only. Review results, license and qualification status before manually publishing a GitHub prerelease. No automated release publication or repository write token is granted. Workflow dispatch must select the matching tag.

Use `python tools/build_release.py <outside-source-path>/TEVA-1.5.0-rc5.zip` to regenerate the manifest from a clean tree. Do not edit the manifest manually. The archive root is flat so that Invoke-TEVA.ps1 is directly accessible after extraction. Only explicitly allowed repository metadata is included; none is staged as elevated runtime.

Suggested repository description: Experimental Windows 10/11 event analysis and evidence-supported repair utility with preservation-first journals and advisory next steps.

Current workflows are provided as source and have not run on GitHub. Do not add passing badges until actual checks succeed. Native client qualification remains opt-in on disposable Windows systems, never on an unmarked production or self-hosted runner.

## Stable release gate

RC4 deliberately rejects non-release-candidate versions in the tagged artifact workflow. Before enabling stable packaging or publishing a stable GitHub release manually, complete both native PowerShell suites, the disposable Windows 10/11 client qualification matrix for every enabled mutation, the architecture/language and interruption/rollback cases, and attach reviewable results tied to the exact source commit and manifest. The maintainer must explicitly review and update the candidate-only gate in a later release. GitHub-hosted fixtures do not satisfy this gate. Do not simply remove the `-rc` suffix.
