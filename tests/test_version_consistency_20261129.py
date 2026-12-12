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
from awa_ddd.contracts import ALL_CONTRACTS, CONTRACTS, GROUPS, V2_GROUPS, action_help


ROOT = Path(__file__).resolve().parents[1]


class VersionConsistencyTests(unittest.TestCase):
    def test_named_help_matches_the_visible_group_in_each_catalog(self):
        for catalog, groups in (("v1", GROUPS), ("v2", V2_GROUPS)):
            for group, names in groups.items():
                for name in names:
                    help_data = action_help({"catalog": catalog, "name": name})
                    self.assertEqual(group, help_data["group"], (catalog, name))
                    self.assertEqual(1 if catalog == "v1" else 2, help_data["contract_version"])
                    self.assertTrue(help_data["available_in_catalog"])
        self.assertFalse(action_help({"catalog": "v1", "name": "report.matrix"})["available_in_catalog"])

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
        catalog_actions = {action for groups in (GROUPS, V2_GROUPS) for names in groups.values() for action in names}
        self.assertEqual(set(ALL_CONTRACTS), catalog_actions)
        self.assertEqual(len(CONTRACTS), v1_total)

    def test_v2_surface_matches_the_node_action_catalog(self):
        """The Node bridge and the Python contracts must describe one surface.

        The previous suite only pinned the V1 count, so the V2 groups drifted from
        the documentation without any failure.
        """
        source = (ROOT / "src" / "actions.mjs").read_text(encoding="utf-8")
        start = source.index("export const V2_ACTION_GROUPS")
        block = source[start:source.index("Object.freeze(", start)]
        node_groups = {}
        for group, body in re.findall(r"(\w+):\s*\[([^\]]*)\]", source[start:source.index("));", start)]):
            node_groups[group] = re.findall(r"'([^']+)'", body)
        self.assertTrue(node_groups, block[:200])
        python_groups = {name: list(actions) for name, actions in V2_GROUPS.items()}
        self.assertEqual(set(node_groups), set(python_groups))
        for group, actions in python_groups.items():
            self.assertEqual(sorted(node_groups[group]), sorted(actions), group)
        self.assertEqual(len({action for names in V2_GROUPS.values() for action in names}),
                         len({action for names in node_groups.values() for action in names}))

    def test_v2_documentation_counts_match_runtime(self):
        v2_total = len({action for names in V2_GROUPS.values() for action in names})
        v1_total = len({action for names in GROUPS.values() for action in names})
        union_total = len(set(ALL_CONTRACTS))
        architecture = (ROOT / "docs" / "V2-ARCHITECTURE.md").read_text(encoding="utf-8")
        self.assertIn(f"v2 为六组 {v2_total} 个动作", architecture)
        self.assertIn(f"并集 {union_total} 个", architecture)
        self.assertIn(f"10 组 {v1_total} 个动作", architecture)


if __name__ == "__main__":
    unittest.main()
