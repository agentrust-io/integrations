"""Keep upstream path diagnostics stable for absolute CLI paths."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class PathDiagnosticTests(unittest.TestCase):
    def test_absolute_missing_path_reports_repository_relative_name(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'tools').mkdir()
            shutil.copy2(ROOT / 'tools/check_lock_delta.py', root / 'tools/check_lock_delta.py')
            for optimized in (False, True):
                with self.subTest(optimized=optimized):
                    result = subprocess.run(
                        [sys.executable, *(['-O'] if optimized else []),
                         str(root / 'tools/check_lock_delta.py'),
                         str(root / 'requirements/missing.txt')],
                        capture_output=True, text=True, cwd=root, timeout=10,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('lock must be a regular file: requirements/missing.txt', result.stderr)
                    self.assertNotIn(str(root), result.stderr)
