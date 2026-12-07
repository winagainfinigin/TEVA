#!/usr/bin/env python3
"""Record release artifact provenance; no signing or live qualification claim."""
import hashlib
import json
import re
import sys
from pathlib import Path
import zipfile

root = Path(__file__).resolve().parents[1]
if len(sys.argv) != 3 or not re.fullmatch(r'[0-9a-f]{40}', sys.argv[2]):
    raise SystemExit('usage: release_provenance.py <archive> <commit-sha>')
archive = Path(sys.argv[1]).resolve()
version = (root / 'VERSION.txt').read_text(encoding='ascii').strip()
if archive.name != f'TEVA-{version}.zip' or root in archive.parents:
    raise SystemExit('unexpected archive identity or output path')
manifest = (root / 'SOURCE-SHA256SUMS.txt').read_bytes()
with zipfile.ZipFile(archive) as z:
    if z.testzip() or z.read('SOURCE-SHA256SUMS.txt') != manifest:
        raise SystemExit('archive CRC or manifest mismatch')
    entries = dict((name, digest) for digest, name in (line.split('  ', 1) for line in manifest.decode('ascii').splitlines()))
    if len(z.namelist()) != len(entries) + 1 or set(z.namelist()) != set(entries) | {'SOURCE-SHA256SUMS.txt'}:
        raise SystemExit('archive membership mismatch')
    for name, digest in entries.items():
        if hashlib.sha256(z.read(name)).hexdigest() != digest:
            raise SystemExit('archive content hash mismatch')
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
archive.with_suffix('.zip.sha256').write_text(f'{digest}  {archive.name}\n', encoding='ascii')
archive.with_suffix('.provenance.json').write_text(json.dumps({'Version':version,'SourceCommit':sys.argv[2],'Archive':archive.name,'ArchiveSha256':digest,'ManifestSha256':hashlib.sha256(manifest).hexdigest(),'Qualification':'Source packaging only; not a signature or live Windows repair qualification'}, indent=2)+'\n', encoding='ascii')
