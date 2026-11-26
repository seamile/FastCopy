import io
import sys
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from fastcopy import __version__
from fastcopy.client import main as fcp_main
from fastcopy.server import main as fcpd_main


class VersionTests(unittest.TestCase):
    def test_version_matches_project_metadata(self):
        project_root = Path(__file__).resolve().parents[1]
        metadata = tomllib.loads((project_root / 'pyproject.toml').read_text(encoding='utf-8'))

        self.assertEqual(__version__, metadata['project']['version'])

    def test_cli_version_flags(self):
        cases = [
            (fcp_main, 'fcp', '-V'),
            (fcp_main, 'fcp', '--version'),
            (fcpd_main, 'fcpd', '-V'),
            (fcpd_main, 'fcpd', '--version'),
        ]

        for main, prog, flag in cases:
            with self.subTest(prog=prog, flag=flag):
                output = io.StringIO()
                with patch.object(sys, 'argv', [prog, flag]), redirect_stdout(output):
                    with self.assertRaises(SystemExit) as raised:
                        main()

                self.assertEqual(raised.exception.code, 0)
                self.assertEqual(output.getvalue().strip(), f'{prog} {__version__}')


if __name__ == '__main__':
    unittest.main()
