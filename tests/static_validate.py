#!/usr/bin/env python3
"""Offline checks of actual shipped code/policy/manifest, not a PowerShell parser."""
from pathlib import Path
import csv, hashlib, json, re, sys, zipfile, shutil, subprocess
from collections import Counter
ROOT=Path(__file__).resolve().parents[1]
checks=0
def check(ok,msg):
    global checks
    if not ok: raise AssertionError(msg)
    checks+=1

def lexical(text,path):
    # Delimiter/quoted-string sanity only; PowerShell interpolation is not parsed.
    stack=[]; quote=None; i=0
    while i<len(text):
        c=text[i]
        if quote:
            if quote=='"' and c=='`': i+=2;continue
            if c==quote:
                if i+1<len(text) and text[i+1]==quote: i+=2;continue
                quote=None
            i+=1;continue
        if c=='#':
            i=text.find('\n',i)
            if i<0:break
            continue
        if c in "'\"":quote=c
        elif c in '([{':stack.append(c)
        elif c in ')]}':
            check(bool(stack) and stack.pop()=='([{'[')]}'.index(c)],f'delimiter mismatch {path} byte {i}')
        i+=1
    check(not stack and quote is None,f'unclosed delimiter/string {path}')

# The builder and validator use the same packaging rules. Import without executing CLI.
sys.path.insert(0, str(ROOT/'tools'))
from build_release import members, safe_path, REPO_FILES
for p in members():
    if p.suffix in ('.ps1','.psm1','.psd1','.cs','.json','.py','.yml'):
        b=p.read_bytes()
        check(b.isascii() and b'\r' not in b and b'\x00' not in b, f'ASCII, BOM-less, LF source: {p.name}')
        check(b.endswith(b'\n'), f'terminal LF: {p.name}')

def unique_object(pairs):
    result={}
    for k,v in pairs:
        if k in result: raise ValueError(f'Duplicate JSON key: {k}')
        result[k]=v
    return result

def load_policy(name):
    return json.loads((ROOT/'policy'/name).read_text(encoding='ascii'),object_pairs_hook=unique_object)

runtime=[ROOT/'Invoke-TEVA.ps1',*sorted((ROOT/'core').glob('*.ps*')),*sorted((ROOT/'modules').glob('*.ps*')),*sorted((ROOT/'modules').glob('*.cs'))]
for p in runtime:
    s=p.read_text(encoding='utf-8')
    if p.name == 'ResourceProtection.cs':
        s = s.replace('[DllImport("sfc.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]', '')
    if p.name == 'Tasks.psm1':
        s = s.replace("'System32\\WindowsPowerShell\\v1.0\\Modules\\Dism\\Dism.psd1'", '')
    check(not re.search(r'(?i)\b(?:dism(?:\.exe)?|sfc(?:\.exe)?|Invoke-Expression|Win32_Product|Clear-EventLog|Remove-AppxPackage|Disable-BitLocker|Clear-Tpm)\b',s),f'excluded token in {p.name}')
    if p.suffix in ('.ps1','.psm1','.psd1'):lexical(s,p.name)
mods=load_policy('modules.json'); repair=load_policy('repair-definitions.json'); defs=repair['Methods']
check(repair['Schema']==1,'repair schema version')
names={m['Name'] for m in mods};check(len(names)==len(mods),'module names unique')
check({p.stem for p in (ROOT/'modules').glob('*.psm1')}==names,'all modules registered')
launcher=(ROOT/'Invoke-TEVA.ps1').read_text()
target=re.search(r"\[ValidateSet\(([^\n]+?)\)\]\[string\[\]\]\$Target",launcher)
check(bool(target) and set(re.findall(r"'([^']+)'",target.group(1)))==names,'launcher target set matches modules')
for m in mods:
    check(re.fullmatch('[A-Za-z]+',m['Name']) is not None,'valid module name')
    check(type(m['Timeout']) is int and 1<=m['Timeout']<=600,'bounded module timeout')
    check(isinstance(m['Depends'],list) and len(set(m['Depends']))==len(m['Depends']),'unique dependency names')
    check(type(m.get('Investigate',False)) is bool,'investigate flag type')
    if m.get('Investigate'):
        check('Get-TevaInvestigation' in (ROOT/'modules'/f"{m['Name']}.psm1").read_text(),'investigation adapter named')
seen=set()
while len(seen)<len(names):
    new={m['Name'] for m in mods if set(m['Depends'])<=seen}-seen
    check(bool(new),'dependency graph acyclic and complete');seen|=new
check(len({d['Id'] for d in defs})==len(defs),'method IDs unique')
for d in defs:
    check(d['Module'] in names and d['Version']>=1,'method owner/version valid')
    s=(ROOT/'modules'/f"{d['Module']}.psm1").read_text()
    check(d['Id'] in s and 'Invoke-TevaAction' in s,f"method dispatch exists: {d['Id']}")
    check(isinstance(d['Online'],bool) and isinstance(d['Deep'],bool),'explicit authorization contract')
    check(re.fullmatch(r'[A-Za-z0-9_.-]{1,180}',d['Id']) is not None,'method id syntax')
    check(type(d['Version']) is int,'method version integer')
    check(d['Risk'] in {'nontransactional','registration','runtime','signature-update','cache','additive','online-filesystem-repair','explicit-mitigation'},'risk vocabulary')
    check(isinstance(d['Requires'],list) and len(set(d['Requires']))==len(d['Requires']),'unique required observations')
    for req in d['Requires']:
        check(bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,180}',req)),'required observation syntax')
        # Literal observations or service IDs constructed from the service-name list.
        check(any(req in p.read_text() for p in runtime if p.suffix in ('.ps1','.psm1')) or (req.startswith('service.') and repr(req[8:]) in (ROOT/'modules/Services.psm1').read_text()),f'required observation source {req}')
for p in sorted((ROOT/'policy').glob('*.json')):load_policy(p.name);check(True,f'JSON {p.name}')
compat=load_policy('compatibility.json')
check(compat['Schema']==1 and set(compat['Host']['Architecture'])=={'AMD64','ARM64','x86'},'compatibility architecture contract')
release=compat['Release']
check(re.fullmatch(r'\d+\.\d+\.\d+-rc\d+',release) is not None,'release candidate version contract')
check((ROOT/'VERSION.txt').read_text().strip()==release,'VERSION.txt consistent with compatibility')
check(release in (ROOT/'core/Engine.psm1').read_text(),'engine release display consistent')
for rel in (*sorted(REPO_FILES),'.gitignore','.gitattributes','CONTRIBUTING.md','SUPPORT.md','SECURITY.md','tools/release_provenance.py','docs/GITHUB-REPOSITORY.md','docs/RC3-REVIEW.md','docs/RC4-REVIEW.md','LICENSE','core/Guidance.psm1'):
    check((ROOT/rel).is_file(),f'Repository or advisory source present: {rel}')
check('* -text' in (ROOT/'.gitattributes').read_text(),'Git byte preservation')
for rel in ('.github/workflows/validate.yml','.github/workflows/release.yml'):
    workflow=(ROOT/rel).read_text()
    check('contents: read' in workflow and 'contents: write' not in workflow and 'pull_request_target' not in workflow,'read-only workflow trust boundary')
    for action in re.findall(r'uses:\s*(actions/[^\s]+)',workflow):
        check(re.fullmatch(r'actions/[A-Za-z0-9_-]+@[0-9a-f]{40}',action) is not None,'action pinned to full SHA')
check('MIT License' in (ROOT/'LICENSE').read_text(),'supplied MIT license present')
check(f'| {release}' in (ROOT/'README.md').read_text().splitlines()[0],'README current heading')
check(f'## {release}' in (ROOT/'CHANGELOG.md').read_text().splitlines()[2],'latest changelog release')
check(f'placeholder: {release}' in (ROOT/'.github/ISSUE_TEMPLATE/bug_report.yml').read_text(),'issue template version')
check("[string]$Mode='Diagnostics'" in launcher,'safe default launch mode (source check)')
check('Run-RC4-QC' in (ROOT/'.github/workflows/validate.yml').read_text(),'RC4 suite included in both Windows shells')
check('CommonApplicationData' in launcher and "$root=Join-Path $programData 'TEVA-State'" in launcher,'ProgramData state root')
check('Run-RC5-QC' in (ROOT/'.github/workflows/validate.yml').read_text(),'RC5 suite included in both Windows shells')
check('Run-RC6-QC' in (ROOT/'.github/workflows/validate.yml').read_text(),'RC6 suite included in both Windows shells')
check('Run-RC7-QC' in (ROOT/'.github/workflows/validate.yml').read_text(),'RC7 suite included in both Windows shells')
for rel in ('core/IncidentEvidence.psm1','core/Investigation.psm1'):
    check((ROOT/rel).is_file() and rel in launcher,'RC7 manifested advisory helper: '+rel)
for rel in ('tests/Run-RC7-QC.ps1','tests/test_report_replay.py','docs/RC7-REVIEW.md','modules/CryptoNative.cs'):
    check((ROOT/rel).is_file(),'RC7 source member: '+rel)
lexical((ROOT/'tests/Run-RC7-QC.ps1').read_text(),'Run-RC7-QC.ps1')
check('Run-RC8-QC' in (ROOT/'.github/workflows/validate.yml').read_text(),'RC8 suite wired to both Windows shells')
check('Run-RC9-QC' in (ROOT/'.github/workflows/validate.yml').read_text(),'RC9 suite wired to both Windows shells')
lexical((ROOT/'tests/Run-RC9-QC.ps1').read_text(),'Run-RC9-QC.ps1')
check((ROOT/'docs/RC9-REVIEW.md').is_file(),'RC9 review shipped')
check(not any(d['Module']=='Platform' for d in defs),'TPM diagnostic module has no registered repair method')
check('core/DiagnosticDepth.psm1' in launcher and (ROOT/'core/DiagnosticDepth.psm1').is_file(),'RC8 helper manifested')
lexical((ROOT/'tests/Run-RC8-QC.ps1').read_text(),'Run-RC8-QC.ps1')
check((ROOT/'docs/RC8-REVIEW.md').is_file() and (ROOT/'tests/test_rc8_replay.py').is_file(),'RC8 qualification and replay files')
check('ConfigurationPreserved' in (ROOT/'core/Planner.psm1').read_text() and 'Declared configuration preservation blocks ordinary repair' in (ROOT/'core/Worker.ps1').read_text(),'preservation at planner and worker')
check('Write-TevaDesktopReport' in (ROOT/'core/Engine.psm1').read_text() and 'FileMode]::CreateNew' in (ROOT/'core/Reporting.psm1').read_text(),'single no-overwrite Desktop report source')
check('Stable release blocked:' in (ROOT/'.github/workflows/release.yml').read_text(),'explicit candidate-only release guard')
check('core/Guidance.psm1' in launcher,'advisory module mandatory in manifest')
for rel in ('README.md','CHANGELOG.md','docs/PATCH-QC.md','docs/PLAN-STATUS.md'):
    check(release in (ROOT/rel).read_text(),f'current release documented: {rel}')
sources=load_policy('sources.json')['Sources']
check(len({s['Id'].casefold() for s in sources})==len(sources),'source IDs unique')
for source in sources:
    check(source['Method'] in {d['Id'] for d in defs},'source method resolves')
    check(type(source['Executable']) is bool,'source executable flag')
events=load_policy('event-signatures.json')
check(events['Schema']==2,'event schema version')
rule_keys=[(r['Provider'].casefold(),r['EventId']) for r in events['Rules']]
check(len(set(rule_keys))==len(rule_keys),'event exact signatures unique')
for r in events['Rules']:
    check(type(r['EventId']) is int and 0<=r['EventId']<=65535 and bool(r['Provider']),'provider-specific event ID')
    check(all(r.get(k) for k in ('Category','Reference','Required','Action')),'event rule fields')
providers=[p.casefold() for f in events['Families'] for p in f['Providers']]
check(len(set(providers))==len(providers),'provider families non-overlapping')
with (ROOT/'baseline/v8_event_pattern_index.csv').open(encoding='utf-8-sig',newline='') as f:
    historical=Counter((r['Provider'],r['EventID'],r['SampledCount']) for r in csv.DictReader(f))
with (ROOT/'docs/HISTORICAL-EVENT-RESEARCH.csv').open(encoding='utf-8-sig',newline='') as f:
    researched=Counter((r['Provider'],r['EventID'],r['SampledCount']) for r in csv.DictReader(f))
check(historical==researched,'historical event pattern coverage exact')
for rel in ('tests/Run-Tests.ps1','tests/Run-StateAndEvent-QC.ps1','tests/Run-Review-QC.ps1','tests/Run-Approved-QC.ps1','tests/Run-TEVA-QC.ps1','tests/Run-RC2-QC.ps1','tests/Run-RC3-QC.ps1','tests/Run-RC4-QC.ps1','tests/Run-RC5-QC.ps1','tests/Run-RC6-QC.ps1','tests/live-qualification.md'):
    check((ROOT/rel).is_file(),f'test file present: {rel}')
check((ROOT/'core/History.psm1').is_file(),'report-only event history helper shipped')
check((ROOT/'core/Reporting.psm1').is_file(),'report-only incident helper shipped')
check((ROOT/'core/Retention.psm1').is_file(),'bounded retention helper shipped')
check((ROOT/'core/Recovery.psm1').is_file() and 'core/Recovery.psm1' in launcher,'RC6 recovery helper is a required manifested runtime member')
lexical((ROOT/'tests/Run-RC6-QC.ps1').read_text(),'Run-RC6-QC.ps1')
coverage=(ROOT/'docs/COVERAGE.md').read_text();architecture=(ROOT/'docs/ARCHITECTURE.md').read_text();testing=(ROOT/'docs/TESTING.md').read_text()
check(release in coverage.splitlines()[0] and 'latest 1.2.0-dev run' not in coverage,'F15 current coverage source')
check('non-atomic rollback' in coverage and 'narrow CAS rollback' not in coverage,'F16 non-atomic rollback documentation')
check('LatticeVale' not in architecture and 'GitHub connector' not in architecture,'F17 no unrelated process artifact')
check('does not establish RC6 success' in testing and "user's AMD64" not in testing,'F18 hosted scope distinguished from live qualification')
msi_source=next(s for s in sources if s['Id']=='exact-original-msi')
check('official HTTPS' in msi_source['Discovery'] and 'catalog' in msi_source['Discovery'],'F19 source registry includes online discovery')

check('Initialize-TevaMigration' in launcher and 'Global\\EventViewerFixerFramework-StateBootstrap' in launcher,'legacy migration interlock retained')
check(hashlib.sha256((ROOT/'policy/repair-definitions.json').read_bytes()).hexdigest()=='45ab1fe5c5a06f8ff1a9417b3476864cafad6c856eaf6c9833a8a6172817cd1c','predecessor method definitions byte-preserved')
check(hashlib.sha256((ROOT/'policy/modules.json').read_bytes()).hexdigest()=='5c7e027a4e6a8260d68e4c81240e9ef3b886896e78be4b3faf523380bd462d41','predecessor module graph byte-preserved')
# Verify all packaged hashes, exact membership, safe paths.
manifest=ROOT/'SOURCE-SHA256SUMS.txt'
check(manifest.is_file(),'manifest exists')
if manifest.exists():
    entries={}; casefold=set(); previous=''
    for line in manifest.read_text().splitlines():
        h,rel=line.split('  ',1)
        check(safe_path(rel) and rel.casefold() not in casefold and rel>previous,'safe sorted unique manifest path')
        casefold.add(rel.casefold()); previous=rel
        check(re.fullmatch('[a-f0-9]{64}',h) is not None,'canonical manifest digest')
        entries[rel]=h;check(hashlib.sha256((ROOT/rel).read_bytes()).hexdigest()==h,f'manifest {rel}')
    expected={p.relative_to(ROOT).as_posix() for p in members()}
    check(set(entries)==expected,'manifest exact membership')
    if len(sys.argv)>1:
        with zipfile.ZipFile(sys.argv[1]) as z:
            check(z.testzip() is None,'ZIP CRC')
            check(set(z.namelist())==expected|{manifest.name} and len(z.namelist())==len(set(z.namelist())),'ZIP exact membership')
            for name,h in entries.items():check(hashlib.sha256(z.read(name)).hexdigest()==h,f'ZIP {name}')
            check(z.read(manifest.name)==manifest.read_bytes(),'ZIP manifest exact')
print(f'PASS: {checks} offline structural/hash assertions; not a behavioral test')
pwsh=shutil.which('pwsh')
if pwsh:
    # Parse, never import or execute the runtime. Pass root via an environment variable.
    import os
    env=dict(os.environ,TEVA_PARSE_ROOT=str(ROOT))
    script="""$bad=0
Get-ChildItem -LiteralPath $env:TEVA_PARSE_ROOT -Recurse -File | Where-Object Extension -in '.ps1','.psm1','.psd1' | ForEach-Object {
    $path=$_.FullName
    $t=$null;$e=$null
    $null=[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$t,[ref]$e)
    foreach($err in $e){
        $bad++
        Write-Host ('{0}:{1}:{2} [{3}] {4}' -f $path,$err.Extent.StartLineNumber,$err.Extent.StartColumnNumber,$err.ErrorId,$err.Message)
    }
}
if($bad){exit 1}
exit 0"""
    subprocess.run([pwsh,'-NoProfile','-NonInteractive','-Command',script],env=env,check=True,timeout=120)
    print('PASS: native PowerShell parser; no Windows behavior verified')
else:
    print('SKIP: native PowerShell parser (pwsh not found); no Windows behavior verified')
