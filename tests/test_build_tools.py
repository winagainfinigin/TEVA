#!/usr/bin/env python3
"""Executed offline tests of the shipped builder's actual path/member functions."""
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_release as build


class BuildTests(unittest.TestCase):
    def test_names(self):
        for name in ('core/Engine.psm1', 'README.md', 'docs/X-y_1.md'):
            self.assertTrue(build.safe_path(name), name)
        for name in ('../x', '/root', 'x:ads', 'docs/CON.md', 'docs/aux.txt', 'docs/x.', 'docs/x y', 'docs/./x', 'docs/..', 'docs\\x'):
            self.assertFalse(build.safe_path(name), name)

    def test_members(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / 'core').mkdir()
            (root / 'core/Worker.ps1').write_text('test\n')
            (root / 'README.md').write_text('test\n')
            self.assertEqual([p.relative_to(root).as_posix() for p in build.members(root)], ['README.md','core/Worker.ps1'])
            for name in ('core/Worker.ps1.bak', 'core/worker.ps1', 'unknown.txt', 'core/CON.ps1'):
                p = root / name
                p.write_text('test\n')
                try:
                    with self.assertRaises(ValueError):
                        build.members(root)
                finally:
                    p.unlink()
            (root / 'core/linked.ps1').symlink_to(root / 'README.md')
            with self.assertRaises(ValueError):
                build.members(root)

    def test_repo_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / '.github/workflows').mkdir(parents=True)
            (root / '.github/workflows/validate.yml').write_text('name: fixture\n')
            (root / '.gitattributes').write_text('* -text\n')
            self.assertEqual([p.relative_to(root).as_posix() for p in build.members(root)], ['.gitattributes', '.github/workflows/validate.yml'])
            for rel in ('.github/workflows/unreviewed.yml', '.env', 'TEVA-State/report.json', '.github/ISSUE_TEMPLATE/unreviewed.yml'):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('private fixture\n')
                try:
                    with self.assertRaises(ValueError):
                        build.members(root)
                finally:
                    p.unlink()
                    while p.parent != root and not any(p.parent.iterdir()):
                        parent = p.parent
                        parent.rmdir()
                        p = parent
            self.assertTrue((root / '.github/workflows/validate.yml').is_file())

    def test_license_member(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            supplied = (build.ROOT / 'LICENSE').read_bytes()
            (root / 'LICENSE').write_bytes(supplied)
            self.assertEqual([p.name for p in build.members(root)], ['LICENSE'])
            self.assertEqual(build.members(root)[0].read_bytes(), supplied)
            self.assertIn(b'MIT License', supplied)

    def test_output_in_tree(self):
        with self.assertRaises(ValueError):
            build.make_zip(build.ROOT / 'unexpected.zip')
        self.assertFalse((build.ROOT / 'unexpected.zip').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
