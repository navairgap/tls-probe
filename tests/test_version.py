"""Keep the runtime version and the packaging metadata in sync."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

import tls_probe

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


class VersionTests(unittest.TestCase):
    def test_package_version_matches_pyproject(self):
        text = PYPROJECT.read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
        self.assertIsNotNone(match, "pyproject.toml must declare a version")
        self.assertEqual(match.group(1), tls_probe.__version__)


if __name__ == "__main__":
    unittest.main()
