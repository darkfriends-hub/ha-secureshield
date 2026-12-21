import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import release  # noqa: E402

CONFIG = 'name: X\nversion: "0.9.0"\nslug: x\n'
LOG = "# Changelog\n\n## Unreleased\n- New.\n\n## 0.9.0\n- Old.\n"


class Release(unittest.TestCase):
    def test_sets_version_and_changelog_heading(self):
        config, log = release.prepare("0.10.0", CONFIG, LOG)
        self.assertEqual(config, CONFIG.replace("0.9.0", "0.10.0"))
        self.assertEqual(log, LOG.replace("Unreleased", "0.10.0"))

    def test_refuses_bad_or_older_versions(self):
        for version in ("0.9.0", "0.8.9", "1.0", "v1.0.0", "1.0.0-rc1", "01.0.0", "1.0.0\n", ""):
            with self.assertRaises(ValueError, msg=version):
                release.prepare(version, CONFIG, LOG)

    def test_refuses_a_release_without_notes(self):
        for log in (LOG.replace("- New.\n", ""), LOG.replace("## Unreleased\n- New.\n\n", "")):
            with self.assertRaises(ValueError):
                release.prepare("1.0.0", CONFIG, log)


if __name__ == "__main__":
    unittest.main()
