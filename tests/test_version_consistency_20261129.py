"""Current-version consistency: package metadata vs documentation.

Historical documents keep their original version numbers.  Only the *current*
markers are pinned to the package version, so release docs cannot silently drift.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from awa_ddd import __version__
from awa_ddd.contracts import ALL_CONTRACTS, CONTRACTS, GROUPS, V2_GROUPS


ROOT = Path(__file__).resolve().parents[1]


class VersionConsistencyTests(unittest.TestCase):
    def test_all_package_manifests_share_one_version(self):
        package = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        lock = json.loads((ROOT / "package-lock.json").read_text(encoding="utf-8"))
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertEqual(__version__, package["version"])
        self.assertEqual(__version__, lock["version"])
        self.assertEqual(__version__, lock["packages"][""]["version"])
        match = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(__version__, match.group(1))

    def test_current_documentation_matches_package_version(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("本工作区的 " + __version__ + " **候选版本**", readme)
        self.assertIn("独立安装 awa-ddd " + __version__, readme)
        architecture = (ROOT / "docs" / "V2-ARCHITECTURE.md").read_text(encoding="utf-8")
        self.assertIn("当前实现：" + __version__, architecture)
        migration = (ROOT / "docs" / "V2-MIGRATION.md").read_text(encoding="utf-8")
        self.assertIn("当前 " + __version__ + " 工作树", migration)
        upgrade = (ROOT / "docs" / "UPGRADE-20261129-TECHNIQUE-PROVIDER.md").read_text(encoding="utf-8")
        self.assertIn("**" + __version__ + "**", upgrade)

    def test_action_counts_match_documented_current_surface(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        v1_total = len({action for names in GROUPS.values() for action in names})
        v2_total = len({action for names in V2_GROUPS.values() for action in names})
        self.assertIn(str(v1_total) + " 个动作", readme)
        self.assertIn(str(v1_total) + " 个 V1 动作", readme)
        self.assertEqual(set(ALL_CONTRACTS), set(GROUPS) and {a for names in GROUPS.values() for a in names} | {a for names in V2_GROUPS.values() for a in names})
        self.assertEqual(len(CONTRACTS), v1_total)


if __name__ == "__main__":
    unittest.main()
