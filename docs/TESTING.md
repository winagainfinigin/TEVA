# Validation and qualification

Use an elevated disposable native Windows 10/11 client with a restorable snapshot. Run both Windows PowerShell 5.1 and PowerShell 7. Never deliberately damage production Windows or its journal. The actual worker uses inbox Windows PowerShell 5.1.

Offline checks: `python3 tests/static_validate.py <release.zip>` and `python3 tests/test_build_tools.py` validate structure, policy cross-references, exact bytes and packaging, not native behavior. If pwsh is available the static validator additionally invokes its native parser. Hosted fixtures for RC5 commit `8178a7e60c20d5b5e25830f6b27763a6e3a5dbc4` passed [run 47954595970](https://github.com/winagainfinigin/TEVA/actions/runs/47954595970); this does not establish RC6 success or live repair qualification.

Run the following in each elevated shell from the extracted source root:

```powershell
$root=(Get-Location).Path
$exe=(Get-Process -Id $PID).Path
$bad=0
Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object Extension -in '.ps1','.psm1' | ForEach-Object {
    $tokens=$null;$errors=$null
    $null=[System.Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$tokens,[ref]$errors)
    if($errors.Count){$bad+=$errors.Count;$errors|Out-Host}else{Write-Host "PASS parse $($_.FullName)"}
}
if($bad){throw "Parser errors: $bad"}
& $exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1 -Mode VerifyRelease
if($LASTEXITCODE){throw 'VerifyRelease failed'}
& $exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1 -NativeSmoke
if($LASTEXITCODE){throw 'NativeSmoke failed'}
foreach($name in @('Run-StateAndEvent-QC','Run-Review-QC','Run-Approved-QC','Run-TEVA-QC','Run-RC2-QC','Run-RC3-QC','Run-RC4-QC','Run-RC5-QC','Run-RC6-QC','Run-RC7-QC','Run-RC8-QC','Run-RC9-QC')){
    & $exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File (Join-Path 'tests' ($name+'.ps1'))
    if($LASTEXITCODE){throw "Fixture failed: $name"}
}
& $exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\Invoke-TEVA.ps1
if($LASTEXITCODE){throw 'Default Diagnostics failed'}
```

The last command defaults to Diagnostics, with no ordinary repair or journal reconciliation. It creates private state/reports and performs ordinary probes. Review the Desktop TXT report, redact remaining sensitive content, and optionally upload it to your favorite AI assistant to request prioritized step-by-step fixes for confirmed issues. Never upload private state. The validation block prints results directly.

Additional native fixtures: `Run-StateAndEvent-QC.ps1 -NativeAcl`, `Run-TEVA-QC.ps1 -NativeMigration`, `Run-RC5-QC.ps1 -NativeExport`. Run in both shells. `Run-RC6-QC.ps1` covers pure/helper and source-contract assertions; it does not execute a real conflict recovery or Windows mutation. For native fault injection and full live qualification see [live qualification](../tests/live-qualification.md). Stable artifacts remain gated until reviewed evidence covers the exact commit and manifest.

RC7 adds `Run-RC7-QC.ps1` for synthetic structured XML, bounded advisory routing, PID lifetime, incident decisions and historical classification. Native execution remains pending. The optional `python3 tests/test_report_replay.py <original-rc6-report.txt>` checks the supplied text regression case; raw event XML and private reports are not distributed. It does not establish native provider results or repair effectiveness.

RC8 adds `Run-RC8-QC.ps1` for native-SCM decision fixtures, TPM restart/boot comparison, bounded hosts parsing, provider-specific event fields, preservation blocking and adaptive read-only follow-ups. It must pass in both Windows shells before use. `python3 tests/test_rc8_replay.py <RC7-report> <targeted-diagnostic-report>` checks externally supplied regression inputs only; they are not shipped. Live service, VSS, resolver and TPM verification still require a disposable native client VM.

RC9 adds `Run-RC9-QC.ps1` for read-only TPM evidence/classification, firmware-operation safety, localization/failed probes, cross-boot reconciliation and planner refusal. Both native Windows fixture shells must pass; synthetic results cannot establish hardware or authentication function. See RC9-REVIEW.md.
