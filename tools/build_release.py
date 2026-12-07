#!/usr/bin/env python3
"""Deterministic portable build. No third-party dependencies."""
from pathlib import Path
import hashlib
import re
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'SOURCE-SHA256SUMS.txt'
ROOT_FILES = {'README.md', 'CHANGELOG.md', 'LICENSE', 'LICENSE-NOTICE.md', 'Invoke-TEVA.ps1', 'VERSION.txt', 'CONTRIBUTING.md', 'SECURITY.md', 'SUPPORT.md', '.gitignore', '.gitattributes'}
REPO_FILES = {'.github/workflows/validate.yml', '.github/workflows/release.yml', '.github/ISSUE_TEMPLATE/bug_report.yml', '.github/ISSUE_TEMPLATE/config.yml', '.github/PULL_REQUEST_TEMPLATE.md'}
REPO_DIRS = {'.github', '.github/workflows', '.github/ISSUE_TEMPLATE'}
DIRECTORIES = {
    'core': {'.ps1', '.psm1', '.psd1'}, 'modules': {'.ps1', '.psm1', '.cs'},
    'policy': {'.json'}, 'baseline': {'.md', '.txt', '.csv'},
    'docs': {'.md', '.csv'}, 'tests': {'.py', '.ps1', '.md'}, 'tools': {'.py'},
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def safe_path(rel):
    """Portable Windows extraction names, including case-insensitive uniqueness separately."""
    if not re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', rel):
        return False
    for part in rel.split('/'):
        if part in ('.', '..') or part.endswith('.'):
            return False
        if re.fullmatch(r'(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])', part.split('.')[0], re.I):
            return False
    return True


def members(root=ROOT):
    files = []
    seen = set()
    for p in root.rglob('*'):
        rel = p.relative_to(root)
        if any(part in {'.git', '__pycache__'} for part in rel.parts):
            continue
        if p.is_symlink():
            raise ValueError(f'Symlink refused: {rel}')
        if p.is_dir():
            if rel.as_posix() not in REPO_DIRS and (len(rel.parts) != 1 or rel.name not in DIRECTORIES):
                raise ValueError(f'Unexpected source directory: {rel}')
            continue
        if not p.is_file():
            raise ValueError(f'Unexpected source object: {rel}')
        if rel.as_posix() == MANIFEST:
            continue
        allowed = rel.as_posix() in REPO_FILES or (len(rel.parts) == 1 and rel.name in ROOT_FILES) or (
            len(rel.parts) == 2 and p.suffix in DIRECTORIES.get(rel.parts[0], set()))
        key = rel.as_posix().casefold()
        if not allowed or not safe_path(rel.as_posix()) or key in seen or (p.name.startswith('.') and rel.as_posix() not in ROOT_FILES) or p.stem.endswith(('~', '.bak', '.orig', '.rej')):
            raise ValueError(f'Unexpected or unsafe release path: {rel}')
        seen.add(key)
        files.append(p)
    return sorted(files, key=lambda p: p.relative_to(root).as_posix())


def make_manifest(payload):
    out = ''.join(f'{sha(data)}  {name}\n' for name, data in sorted(payload.items()))
    (ROOT / MANIFEST).write_bytes(out.encode('ascii'))
    return out.encode('ascii')


def make_zip(dest):
    dest = Path(dest).resolve()
    if dest == ROOT or ROOT in dest.parents:
        raise ValueError('output must be outside source tree')
    # Snapshot each file once, so the manifest and archive cannot disagree if a source
    # changes between two reads. This is not an atomic snapshot of a concurrent editor.
    payload = {p.relative_to(ROOT).as_posix(): p.read_bytes() for p in members()}
    payload[MANIFEST] = make_manifest(payload)
    with zipfile.ZipFile(dest, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in sorted(payload.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 6, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    print(f'ZIP SHA256 {sha(dest.read_bytes())}  {dest}')
    print(f'MANIFEST SHA256 {sha(payload[MANIFEST])}')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: python tools/build_release.py <output.zip outside source tree>')
    make_zip(sys.argv[1])
