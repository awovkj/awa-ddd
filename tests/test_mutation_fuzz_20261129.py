"""Mutation and deterministic-fuzz gates for the 2.5.0 correctness invariants.

Plan section 7.3 requires that removing a key decision makes the suite fail, and
that importers/projections survive deterministic fuzzing.  Each mutation test
asserts the *specific* wrong outcome the removed guard would have allowed, so a
guard that silently stops running cannot leave the suite green.
"""
from __future__ import annotations

import copy
import unittest
from unittest.mock import patch

from awa_ddd import discovery_manifest, engagement
from awa_ddd.domain import universe as universe_module
from awa_ddd.domain.universe import MAX_RECORD_BYTES, deserialize_universe, serialize_universe
from awa_ddd.execution import oracle_profiles, test_runner
from awa_ddd.reporting import claim_lint
from awa_ddd.store import EngineError
from awa_ddd.techniques import loader


def directive(**changes):
    values = {"project_id": "fixture", "scope": ["https://fixture.invalid"],
              "exclude": ["https://excluded.invalid"], "objective": "full_assessment"}
    values.update(changes)
    return engagement.new_directive(**values)


def manifest(**changes):
    return discovery_manifest.new_manifest(project_id="fixture", directive=directive(**changes))


class SeverityCapMutationTests(unittest.TestCase):
    def test_removing_the_cap_check_lets_an_over_cap_finding_through(self):
        # command_injection defaults to critical; bounded_side_effect caps at high.
        self.assertEqual("high", test_runner._severity("command_injection", "bounded_side_effect"))

        # Mutation: cap_severity becomes an identity function, so the uncapped
        # family default (critical) reaches the Finding.  The assertion below is
        # what a deleted guard would silently satisfy.
        with patch.object(oracle_profiles, "cap_severity", side_effect=lambda value, cap: value):
            mutated = test_runner._severity("command_injection", "bounded_side_effect")
        self.assertEqual("critical", mutated)
        self.assertNotEqual("high", mutated)

    def test_removing_the_technique_tightening_allows_a_wider_cap(self):
        spec = {"severity_cap": "medium"}
        self.assertEqual("medium", test_runner._severity("command_injection", "bounded_side_effect", spec))
        with patch.object(oracle_profiles, "severity_cap", return_value="critical"):
            mutated = test_runner._severity("command_injection", "bounded_side_effect", spec)
        self.assertEqual("critical", mutated)


class DirectiveExclusionMutationTests(unittest.TestCase):
    def test_removing_the_exclusion_projection_makes_excluded_work_executable(self):
        row = directive(excluded_families=["file_upload"])
        baseline = engagement.classify_work(row, family="file_upload")
        self.assertFalse(baseline["executable"])
        self.assertEqual(engagement.EXCLUDED_BY_DIRECTIVE, baseline["status"])

        # Mutation: a revision without the exclusion.  The same work becomes
        # executable, which is exactly the regression the projection prevents.
        mutated_row = engagement.revise_directive(row, excluded_families=[],
                                                  change_reason="fixture_reenable")
        mutated = engagement.classify_work(mutated_row, family="file_upload")
        self.assertTrue(mutated["executable"])
        self.assertNotEqual(engagement.EXCLUDED_BY_DIRECTIVE, mutated["status"])

    def test_editing_an_exclusion_in_place_breaks_the_directive_digest(self):
        # A caller cannot strip exclusions by mutating the stored object.
        row = directive(excluded_families=["file_upload"])
        row["excluded_families"] = []
        with self.assertRaises(EngineError) as caught:
            engagement.classify_work(row, family="file_upload")
        self.assertEqual("revision_conflict", caught.exception.code)

    def test_recon_only_objective_never_becomes_executable(self):
        row = directive(objective="recon_only")
        self.assertFalse(engagement.classify_work(row, family="xss")["executable"])


class ReconGateMutationTests(unittest.TestCase):
    def test_removing_the_gate_lets_an_incomplete_manifest_authorize_testing(self):
        row = manifest()
        self.assertFalse(discovery_manifest.ReconCompletenessGate(row).evaluate()["ready_for_testing"])
        with self.assertRaises(EngineError):
            discovery_manifest.authorize_testing(row)
        self.assertFalse(discovery_manifest.authorization_current(row))

        # Mutation: the gate reports ready without facet evidence.  authorize_testing
        # then issues an active epoch token, which the real gate must prevent.
        forced = {"ready_for_testing": True, "collection_terminal": False,
                  "waiting_facets": [], "failed_facets": [], "objective": "full_assessment"}
        with patch.object(discovery_manifest, "_gate", return_value=forced):
            issued = discovery_manifest.authorize_testing(row)
        self.assertEqual("active", issued["authorization"]["status"])
        self.assertEqual(row["id"], issued["manifest"]["id"])


class ClaimLintMutationTests(unittest.TestCase):
    def test_removing_the_absolute_claim_check_lets_an_unsupported_outage_claim_pass(self):
        text = "目标站点已下线，全站无漏洞。"
        baseline = claim_lint.lint_text(text)
        self.assertFalse(baseline["ok"])
        self.assertGreater(baseline["error_count"], 0)

        with patch.object(claim_lint, "_ABSOLUTE_PATTERNS", ()):
            mutated = claim_lint.lint_text(text)
        self.assertTrue(mutated["ok"])
        self.assertNotEqual(baseline["error_count"], mutated["error_count"])


def universe(routes, pages, inputs):
    return universe_module.new_universe(
        scope_epoch="epoch-fuzz", origins=["https://fixture.invalid"],
        routes=routes, pages=pages, functions=[], operations=[], inputs=inputs,
        consumers=[], sources=[], unknown_counts={}, completeness_level="declared_only",
        target_build="unknown",
        target_build_provenance={"status": "unknown", "source": "none"},
        defer_storage_budget=True)


class UniversePagingFuzzTests(unittest.TestCase):
    """Deterministic corpus: fixed shapes, no run-time randomness."""

    def test_page_round_trip_is_lossless_across_page_sizes(self):
        value = universe(
            [{"route_id": f"R-{index}", "path_template": f"/r/{index}"} for index in range(37)],
            [{"page_id": f"P-{index}", "url": f"https://fixture.invalid/p/{index}"} for index in range(11)],
            [{"input_key": f"IN-{index}", "name": f"q{index}"} for index in range(5)])
        for size in (1, 2, 3, 5, 7, 11, 37, 1000):
            with self.subTest(max_items_per_page=size):
                envelope = serialize_universe(value, max_items_per_page=size)
                self.assertEqual(value, deserialize_universe(envelope["manifest"], envelope["children"]))
                for collection, descriptor in envelope["manifest"]["collections"].items():
                    offsets = [page["offset"] for page in descriptor["pages"]]
                    self.assertEqual(sorted(offsets), offsets, "pages must stay ordered")
                    self.assertEqual(len(set(offsets)), len(offsets), "pages must not overlap")
                    self.assertEqual(len(value[collection]), descriptor["total"])

    def test_truncation_duplication_reordering_and_extra_pages_are_all_rejected(self):
        value = universe(
            [{"route_id": f"R-{index}", "path_template": "/" + "f" * 900} for index in range(6000)],
            [], [])
        envelope = serialize_universe(value)
        children = envelope["children"]
        self.assertGreater(len(children), 1)
        mutations = {
            "missing_page": children[:-1],
            "duplicate_page": children + [children[0]],
            "extra_page": children + [dict(children[0], id="UP-injected")],
            "tampered_items": [dict(children[0],
                                    items=list(children[0]["items"]) + [{"route_id": "R-x"}])]
            + children[1:],
        }
        for name, candidate in mutations.items():
            with self.subTest(mutation=name):
                with self.assertRaises(EngineError):
                    deserialize_universe(envelope["manifest"], candidate)

        # Child order in the envelope is irrelevant (pages are addressed by id),
        # but reordering the manifest's own page descriptors is a real tamper.
        reordered = copy.deepcopy(envelope["manifest"])
        for descriptor in reordered["collections"].values():
            descriptor["pages"] = list(reversed(descriptor["pages"]))
        with self.assertRaises(EngineError):
            deserialize_universe(reordered, children)

        # A shuffled envelope still rebuilds, because ids carry the ordering.
        self.assertEqual(value, deserialize_universe(
            envelope["manifest"], [children[1], children[0], *children[2:]]))

    def test_one_oversized_item_is_reported_not_dropped(self):
        value = universe([{"route_id": "R-huge",
                           "path_template": "/" + "h" * (MAX_RECORD_BYTES + 1)}], [], [])
        with self.assertRaises(EngineError) as caught:
            serialize_universe(value)
        self.assertEqual("record_budget", caught.exception.code)
        self.assertTrue(caught.exception.details["recoverable"])
        self.assertEqual("universe.normalize_child", caught.exception.details["next_action"])


class PackLoaderFuzzTests(unittest.TestCase):
    def test_duplicate_keys_non_finite_numbers_and_deep_nesting_are_rejected(self):
        cases = {
            "duplicate_key": b'{"pack_id":"a","pack_id":"b"}',
            "non_finite": b'{"schema":1,"pack_id":"a","version":"1.0.0","n":NaN}',
            "deep_nesting": (b'{"a":' + b"[" * 64 + b"]" * 64 + b"}"),
            "invalid_utf8": b'{"pack_id":"\xff"}',
        }
        for name, payload in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(EngineError):
                    loader.parse_pack(payload)

    def test_oversized_resource_is_rejected_before_parsing(self):
        with self.assertRaises(EngineError):
            loader.parse_pack(b"{" + b" " * (loader.MAX_PACK_BYTES + 1) + b"}")


class ManifestFuzzTests(unittest.TestCase):
    def test_manifest_identity_is_stable_and_waves_stay_ordered(self):
        first, second = manifest(), manifest()
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(len(discovery_manifest.FACET_KINDS), len(first["facets"]))
        dag = discovery_manifest.discovery_wave_dag()
        self.assertEqual([wave["id"] for wave in discovery_manifest.DISCOVERY_WAVES],
                         [wave["id"] for wave in dag["waves"]],
                         "waves must be emitted in declaration order")
        for wave in dag["waves"]:
            for dependency in wave["depends_on"]:
                self.assertIn(dependency, [item["id"] for item in dag["waves"]],
                              "every declared dependency must resolve")


if __name__ == "__main__":
    unittest.main()
