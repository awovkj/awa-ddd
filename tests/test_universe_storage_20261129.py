"""Universe manifest+children persistence: lossless, budget-safe and tamper-evident."""
from __future__ import annotations

import json
import tempfile
import unittest

from awa_ddd import engine
from awa_ddd.domain.repository import Repository
from awa_ddd.domain.universe import (
    MAX_RECORD_BYTES,
    UNIVERSE_SERIALIZATION,
    new_universe,
    serialize_universe,
)
from awa_ddd.store import EngineError, Project


def small_universe():
    return new_universe(
        scope_epoch="epoch-1",
        origins=["https://fixture.invalid"],
        routes=[{"route_id": f"R-{index}", "path_template": f"/r/{index}"} for index in range(4)],
        pages=[{"page_id": f"P-{index}", "url": f"https://fixture.invalid/p/{index}"} for index in range(3)],
        functions=[], operations=[], inputs=[], consumers=[], sources=[],
        unknown_counts={}, completeness_level="declared_only",
        target_build="unknown", target_build_provenance={"status": "unknown", "source": "none"},
    )


class UniverseStorageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="awa-universe-store-")
        self.addCleanup(self.temporary.cleanup)
        engine.create_project(self.temporary.name, {"project_id": "store", "target": "https://fixture.invalid"})
        self.project = Project(self.temporary.name, "store")
        self.addCleanup(self.project.close)
        self.repository = Repository(self.project)

    def test_small_universe_keeps_the_single_record_layout(self):
        universe = small_universe()
        stored = self.repository.add("universe", universe, immutable=True)
        self.assertNotIn("serialization", stored)
        self.assertEqual(universe, stored)
        self.assertEqual(universe, self.repository.get("universe", universe["id"]))
        self.assertEqual([], self.project.list("v2_universe_page"))

    def test_oversized_universe_is_split_losslessly_and_rebuilt_on_read(self):
        universe = new_universe(
            scope_epoch="epoch-1",
            origins=["https://fixture.invalid"],
            routes=[{"route_id": f"R-{index}", "path_template": "/" + "x" * 900}
                    for index in range(6000)],
            pages=[], functions=[], operations=[], inputs=[], consumers=[], sources=[],
            unknown_counts={}, completeness_level="declared_only",
            target_build="unknown", target_build_provenance={"status": "unknown", "source": "none"},
            defer_storage_budget=True,
        )
        self.assertGreater(len(json.dumps(universe)), MAX_RECORD_BYTES)
        stored = self.repository.add("universe", universe, immutable=True)
        self.assertEqual(UNIVERSE_SERIALIZATION, stored["serialization"])
        self.assertEqual([], stored["routes"], "the manifest never duplicates child content")
        self.assertEqual(6000, stored["collections"]["routes"]["total"])
        pages = self.project.list("v2_universe_page")
        self.assertGreater(len(pages), 1)
        self.assertTrue(all(page["universe_id"] == universe["id"] for page in pages))

        rebuilt = self.repository.get("universe", universe["id"])
        self.assertEqual(universe["snapshot_hash"], rebuilt["snapshot_hash"])
        self.assertEqual(universe["routes"], rebuilt["routes"])
        self.assertEqual(universe["id"], rebuilt["id"])

    def test_tampered_child_page_is_rejected_instead_of_silently_rebuilt(self):
        universe = new_universe(
            scope_epoch="epoch-1",
            origins=["https://fixture.invalid"],
            routes=[{"route_id": f"R-{index}", "path_template": "/" + "y" * 900}
                    for index in range(6000)],
            pages=[], functions=[], operations=[], inputs=[], consumers=[], sources=[],
            unknown_counts={}, completeness_level="declared_only",
            target_build="unknown", target_build_provenance={"status": "unknown", "source": "none"},
            defer_storage_budget=True,
        )
        self.repository.add("universe", universe, immutable=True)
        page = self.project.list("v2_universe_page")[0]
        page["items"] = list(page["items"])
        page["items"].append({"route_id": "R-injected", "path_template": "/injected"})
        with self.project.transaction():
            self.project.connection.execute(
                "UPDATE entities SET document=? WHERE kind='v2_universe_page' AND id=?",
                (json.dumps(page), page["id"]))
        with self.assertRaises(EngineError) as caught:
            self.repository.get("universe", universe["id"])
        self.assertEqual("pagination", caught.exception.code)

    def test_missing_child_page_is_reported_not_ignored(self):
        universe = new_universe(
            scope_epoch="epoch-1",
            origins=["https://fixture.invalid"],
            routes=[{"route_id": f"R-{index}", "path_template": "/" + "z" * 900}
                    for index in range(6000)],
            pages=[], functions=[], operations=[], inputs=[], consumers=[], sources=[],
            unknown_counts={}, completeness_level="declared_only",
            target_build="unknown", target_build_provenance={"status": "unknown", "source": "none"},
            defer_storage_budget=True,
        )
        self.repository.add("universe", universe, immutable=True)
        victim = self.project.list("v2_universe_page")[-1]
        with self.project.transaction():
            self.project.connection.execute(
                "DELETE FROM entities WHERE kind='v2_universe_page' AND id=?", (victim["id"],))
        with self.assertRaises(EngineError) as caught:
            self.repository.get("universe", universe["id"])
        self.assertEqual("pagination", caught.exception.code)

    def test_serialized_envelope_matches_repository_round_trip(self):
        universe = new_universe(
            scope_epoch="epoch-1",
            origins=["https://fixture.invalid"],
            routes=[{"route_id": f"R-{index}", "path_template": "/" + "w" * 900}
                    for index in range(6000)],
            pages=[], functions=[], operations=[], inputs=[], consumers=[], sources=[],
            unknown_counts={}, completeness_level="declared_only",
            target_build="unknown", target_build_provenance={"status": "unknown", "source": "none"},
            defer_storage_budget=True,
        )
        self.repository.add("universe", universe, immutable=True)
        envelope = serialize_universe(universe)
        stored = self.project.get("v2_universe", universe["id"])
        self.assertEqual(envelope["manifest"]["collections"], stored["collections"])
        self.assertEqual(envelope["manifest"]["id"], stored["id"])


if __name__ == "__main__":
    unittest.main()
