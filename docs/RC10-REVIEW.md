# RC10 partial development snapshot

This overlay is based on the supplied full RC9 ZIP. It is not a complete or
Windows-qualified RC10 release. The launcher verifies manifest-covered files
and compares version metadata before running. The report labels the executing
snapshot PARTIAL, stores exact source/stage paths in private JSON, and includes
stage ID and manifest verification in its shareable summary. A matching manifest
is integrity consistency, not publisher authentication.

Implemented source changes:

- Tasks: exact manifest destination candidates now include bounded component
  identity and matching component-store payload/signature evidence. No claim of
  active installed package ownership or automated Windows file replacement.
- Crypto: NCrypt NTE_BAD_KEYSET and NTE_DEVICE_NOT_READY have scoped event notes;
  DPAPI, LiveId, WebAuthN and TPM records explicitly require independent current
  functional evidence. No new repair eligibility or credential/TPM mutations.
- Provenance: local WMI 5858 client PID hash can match a unique in-run worker
  lifetime; attribution is a candidate, not a causal conclusion. The unrelated
  WMI class query and active WinRM loopback probe are omitted. Their prior
  functional coverage is not claimed. Existing raw event samples remain visible.
- Scheduling: one rotation reservation per run, then current mapped observation
  priority (Fault > Blocked > Unknown > event-only), with rotation tie-breaks.
  Existing eight-start/120-second start-threshold and 30-second provider limits
  remain. Backup follow-ups are distinct and keep their existing queue semantics.
- VSS: explicit invocation exception/category, timeout, native exit code and
  unparseable output outcomes; one state per writer block and explicit last-error
  availability. Fixed a concrete CRLF parser defect: RC9 state regex excludes CR
  but anchors before LF, rejecting native-style CRLF lines. Added a separately
  budgeted read-only Diskshadow status fallback when the primary fails, with
  numeric output and declared-count validation. No backup settings changed.
  Actual original host output and native fallback behavior remain unverified.
- Runtime: version and staged-engine identity check, private path metadata,
  partial status, and a release-workflow guard against tagging this as complete.

Outstanding: active servicing/package ownership and supported new repair route;
full provider-schema and functional crypto correlation; broader probe provenance
and live side-effect comparison; dynamic severity/gap/repair-potential scheduling
and live budget testing; localized VSS enumeration and native fallback qualification;
confirmation that CRLF rejection caused the original host VSS exception; native PowerShell parser and fixture runs,
Windows client functional and end-to-end qualification. No native repair tests
have been executed. Existing RC9 TPM, repair definitions, journal and persistent
state implementation are unchanged.

Microsoft references:
- https://learn.microsoft.com/en-us/windows/win32/com/com-error-codes-4
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-list-writers
- https://learn.microsoft.com/en-us/windows/win32/api/vss/ne-vss-vss_writer_state
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/list-writers

The overlay is intended for development/testing over a clean RC9 copy, not as a
qualified replacement for a working installation. VerifyRelease first, then run
fixtures, then Diagnostics only on an appropriate test system.

## Continuation after the initial partial overlay

Additional source changes: exact five-field component identity matching against
bounded servicing package component declarations; targeted installed package
state via Get-WindowsPackage; read-only SfcIsFileProtected API membership;
run-scoped hashes of structured cryptographic identifiers; current TPM and
KSP context attached to structured crypto leads without asserting original
operation success; WebAuthN/DPAPI/LiveId interpretation boundaries; explicit
PowerShell logging attribution candidates and service-gated Hyper-V/HNS
queries; target-aware rotation and worker timeouts capped by nominal remaining
advisory time. Worker termination/stream overhead can exceed the nominal limit.
No task repair gate or existing repair definition was broadened.

### Operator-only protected-file recovery

A reported protected target is not authorization to replace it. Confirm the
registered action, exact local target and actual affected feature. An operator
can use `sfc /verifyfile=<full target path>` for a protected file; only after
confirming an applicable protected-file defect, taking a recoverable backup
and explicitly deciding to repair, review `sfc /scanfile=<full target path>`.
Use the supported Microsoft servicing recovery route if the local store cannot
repair the file. Recheck target presence, integrity and dependent functionality.
TEVA does not run these commands. An installed package reference is not proof
of the active winning component version, exact file protection, or source
applicability. Bounded searches may miss cumulative, parent or differently
named packages. Absence is not proof that a component is optional or absent.

References:
- https://learn.microsoft.com/en-us/powershell/module/dism/get-windowspackage
- https://learn.microsoft.com/en-us/windows/win32/api/sfc/nf-sfc-sfcisfileprotected
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sfc
- https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthngeterrorname
- https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenkey

Still outstanding: exact active component/source eligibility and a new safe
automated repair where justified; same-user/same-application crypto functional
verification; indirect process provenance and measured side-effect comparison;
full adaptive investigation evidence-gap scoring and timing qualification;
localized VSS output and reproduction of original VSS failure; native parsing,
fixtures and Windows client testing. This remains a partial development overlay.

Scheduler continuation also breaks equal current severity by explicit blocked/no-method
or unknown evidence gaps; these are scheduling hints, not repair eligibility.
