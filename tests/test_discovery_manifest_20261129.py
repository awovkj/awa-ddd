"""Offline regressions for the 2026-11-29 directive/discovery core."""
from __future__ import annotations

import copy
import unittest

from awa_ddd.discovery_manifest import (
    DISCOVERY_WAVES,
    FACET_KINDS,
    ReconCompletenessGate,
    authorization_current,
    authorize_testing,
    capture_reuse_summary,
    discovery_wave_dag,
    new_manifest,
    no_input_hypothesis,
    record_capture,
    record_facet,
    request_signature,
    supersede_with_sources,
)
from awa_ddd.domain.universe import (
    MAX_RECORD_BYTES,
    deserialize_universe,
    new_universe,
    serialize_universe,
)
from awa_ddd.engagement import (
    EXCLUDED_BY_DIRECTIVE,
    classify_work,
    completion_denominators,
    new_directive,
    project_work,
    revise_directive,
    validate_directive,
)
from awa_ddd.store import EngineError


def directive(objective="full_assessment", **changes):
    values = {"project_id": "fixture", "scope": ["https://fixture.invalid"],
              "exclude": ["https://excluded.invalid"], "objective": objective}
    values.update(changes)
    return new_directive(**values)


def manifest(objective="full_assessment", **changes):
    selected = changes.pop("directive", None) or directive(objective)
    return new_manifest(project_id="fixture", directive=selected, **changes)


def settle_all(row, status="complete"):
    for kind in FACET_KINDS:
        if next(facet for facet in row["facets"] if facet["kind"] == kind)["required"]:
            row = record_facet(row, kind, status, f"offline fixture {kind} {status}")
    return row


def source(source_id, snapshot_id, facet, *item_ids):
    return {"source_id": source_id, "snapshot_id": snapshot_id, "facet": facet,
            "sha256": snapshot_id + "-digest",
            "items": [{"id": item_id, "sha256": "hash-" + item_id} for item_id in item_ids]}


def universe(routes=None, pages=None):
    return new_universe(
        scope_epoch="scope-1", origins=["https://fixture.invalid"],
        routes=routes or [], pages=pages or [], functions=[], operations=[], inputs=[],
        consumers=[], sources=[], unknown_counts={"unknown_routes": 0},
        completeness_level="source_inventory",
    )


class EngagementDirectiveTests(unittest.TestCase):
    def test_directive_is_versioned_digest_bound_and_cas_revised(self):
        first = directive(excluded_families=["file_upload"])
        validate_directive(first)
        self.assertEqual(1, first["revision"])
        self.assertEqual(64, len(first["digest"]))
        self.assertEqual("read_only", first["write_boundary"]["effect"])
        second = revise_directive(first, expected_revision=1,
                                  excluded_operations=["O-upload"], change_reason="user narrowed scope")
        self.assertEqual(2, second["revision"])
        self.assertEqual(first["digest"], second["previous_digest"])
        self.assertNotEqual(first["id"], second["id"])
        validate_directive(second)
        with self.assertRaises(EngineError) as caught:
            revise_directive(first, expected_revision=0, excluded_families=[])
        self.assertEqual("expected_revision", caught.exception.code)
        tampered = dict(first, excluded_families=[])
        with self.assertRaises(EngineError):
            validate_directive(tampered)

    def test_recon_only_cannot_enable_mutation(self):
        with self.assertRaises(EngineError):
            directive("recon_only", write_boundary={
                "allow_mutation": True, "effect": "test_resource_write", "state_scope": "test_resource",
            })

    def test_user_exclusions_never_become_blocked_or_not_applicable(self):
        row = directive(excluded_families=["file_upload"], excluded_operations=["O-admin"])
        upload = classify_work(row, family="file_upload", operation_id="O-upload")
        admin = classify_work(row, family="xss", operation_id="O-admin")
        for result in (upload, admin):
            self.assertEqual(EXCLUDED_BY_DIRECTIVE, result["status"])
            self.assertEqual(EXCLUDED_BY_DIRECTIVE, result["report_status"])
            self.assertFalse(result["executable"])
            self.assertFalse(result["continuation_required"])
            self.assertFalse(result["generate_tasks"])
            self.assertNotIn(result["status"], {"blocked", "not_applicable"})

    def test_strict_full_and_targeted_completion_denominators_stay_separate(self):
        row = directive(excluded_families=["file_upload"])
        work = [
            {"id": "H-upload", "family": "file_upload", "operation_id": "O-upload", "status": "pending"},
            {"id": "H-sql", "family": "sql_injection", "operation_id": "O-search", "status": "supported"},
        ]
        projected = project_work(row, work)
        self.assertEqual(EXCLUDED_BY_DIRECTIVE, projected[0]["status"])
        self.assertEqual("pending", projected[0]["work_status"])
        result = completion_denominators(row, work)
        self.assertEqual(2, result["strict_full_assessment"]["denominator"])
        self.assertEqual(1, result["strict_full_assessment"]["completed"])
        self.assertEqual(1, result["strict_full_assessment"]["remaining"])
        self.assertFalse(result["strict_full_assessment"]["can_complete"])
        self.assertEqual(1, result["targeted_delivery"]["denominator"])
        self.assertEqual(0, result["targeted_delivery"]["remaining"])
        self.assertTrue(result["targeted_delivery"]["can_complete"])
        self.assertEqual(1, result["excluded_by_directive"]["total"])
        self.assertTrue(result["denominators_independent"])


class DiscoveryManifestTests(unittest.TestCase):
    def test_nine_facets_and_exact_seven_wave_dag(self):
        row = manifest()
        self.assertEqual(tuple(FACET_KINDS), tuple(row["required_facets"]))
        self.assertEqual(9, len(row["facets"]))
        self.assertEqual(7, len(DISCOVERY_WAVES))
        dag = discovery_wave_dag(row)
        self.assertEqual(list(range(1, 8)), [wave["sequence"] for wave in dag["waves"]])
        self.assertEqual(6, len(dag["edges"]))
        seen = set()
        for wave in dag["waves"]:
            self.assertTrue(set(wave["depends_on"]) <= seen)
            seen.add(wave["id"])
        self.assertEqual("recon_completeness_gate", dag["waves"][-1]["id"])
        with self.assertRaises(EngineError):
            manifest("full_assessment", required_facets=["web_entry"])

    def test_targeted_waits_only_for_its_required_facets(self):
        row = manifest("targeted", required_facets=["environment_route", "web_entry"])
        nonrequired = [facet for facet in row["facets"] if not facet["required"]]
        self.assertEqual(7, len(nonrequired))
        self.assertTrue(all(facet["status"] == "not_applicable" for facet in nonrequired))
        self.assertTrue(all(facet["completeness_reason"] == "not_required_by_objective"
                            for facet in nonrequired))
        row = record_facet(row, "environment_route", "complete", "route inventory fixed")
        gate = ReconCompletenessGate(row).evaluate()
        self.assertEqual(["web_entry"], gate["waiting_facets"])
        row = record_facet(row, "web_entry", "partial", "one entry failed; bounded observations retained")
        gate = ReconCompletenessGate(row).evaluate()
        self.assertTrue(gate["collection_terminal"])
        self.assertTrue(gate["targeted_ready"])
        self.assertTrue(gate["ready_for_testing"])
        self.assertEqual([], gate["waiting_facets"])

    def test_full_partial_is_terminal_but_not_full_testing_authority(self):
        row = manifest()
        for kind in FACET_KINDS[:-1]:
            row = record_facet(row, kind, "complete", f"{kind} collected")
        row = record_facet(row, "identity_business", "partial", "admin actor preparation missing")
        gate = ReconCompletenessGate(row).evaluate()
        self.assertTrue(gate["collection_terminal"])
        self.assertFalse(gate["full_ready"])
        self.assertIn("partial_recon_is_not_full_assessment", gate["reason_codes"])
        self.assertEqual("partial", row["state"])
        with self.assertRaises(EngineError):
            authorize_testing(row)

    def test_failed_required_facet_blocks_targeted_execution_with_structured_gap(self):
        row = manifest("targeted", required_facets=["environment_route", "web_entry"])
        row = record_facet(row, "environment_route", "failed", "all declared routes failed")
        row = record_facet(row, "web_entry", "complete", "cached entry source reviewed")
        gate = ReconCompletenessGate(row).evaluate()
        self.assertFalse(gate["ready_for_testing"])
        self.assertEqual(["environment_route"], gate["failed_facets"])
        facet = next(facet for facet in row["facets"] if facet["kind"] == "environment_route")
        self.assertEqual("capability", facet["gaps"][0]["kind"])

    def test_terminal_facets_require_reason_and_allow_justified_na(self):
        row = manifest("targeted", required_facets=["environment_route", "web_entry"])
        with self.assertRaises(EngineError):
            record_facet(row, "web_entry", "not_applicable", "")
        row = record_facet(row, "environment_route", "not_applicable", "offline source-only fixture has no route")
        row = record_facet(row, "web_entry", "complete", "source entry reviewed")
        self.assertTrue(ReconCompletenessGate(row).evaluate()["ready_for_testing"])

    def test_full_gate_authorization_is_bound_to_epoch_and_digest(self):
        row = settle_all(manifest())
        result = authorize_testing(row)
        authorized = result["manifest"]
        token = result["authorization"]
        self.assertTrue(authorization_current(authorized, token))
        self.assertEqual(1, token["discovery_epoch"])
        changed = record_facet(authorized, "web_entry", "partial", "late evidence requires review")
        self.assertFalse(authorization_current(changed, token))
        self.assertEqual("invalidated", changed["completion_authorization"]["status"])

    def test_late_source_supersedes_epoch_and_imports_only_delta(self):
        initial_sources = [
            source("frontend", "DSS-front-1", "frontend_runtime", "main", "lazy-a"),
            source("api", "DSS-api-1", "api_schema", "search"),
        ]
        row = settle_all(manifest(source_snapshots=initial_sources))
        authorized = authorize_testing(row)["manifest"]
        token = authorized["completion_authorization"]
        incoming = [
            source("frontend", "DSS-front-2", "frontend_runtime", "main", "lazy-a", "lazy-b"),
            source("api", "DSS-api-1", "api_schema", "search"),
        ]
        result = supersede_with_sources(authorized, incoming)
        self.assertTrue(result["changed"])
        self.assertEqual("superseded", result["previous_manifest"]["state"])
        self.assertEqual("invalidated", result["invalidated_authorization"]["status"])
        self.assertFalse(authorization_current(result["previous_manifest"], token))
        self.assertFalse(authorization_current(result["manifest"], token))
        self.assertEqual(2, result["manifest"]["discovery_epoch"])
        self.assertEqual(["lazy-b"], [item["id"] for item in result["delta"]["items"]])
        self.assertEqual(["api"], result["delta"]["unchanged_source_ids"])
        self.assertNotIn("main", [item["id"] for item in result["delta"]["items"]])
        self.assertEqual(["frontend_runtime"], ReconCompletenessGate(result["manifest"]).evaluate()["waiting_facets"])
        resumed = record_facet(result["manifest"], "frontend_runtime", "complete", "only lazy-b delta imported")
        reauthorized = authorize_testing(resumed)
        self.assertEqual(2, reauthorized["authorization"]["discovery_epoch"])

    def test_unchanged_sources_do_not_increment_epoch_or_invalidate_authority(self):
        initial = [source("api", "DSS-api-1", "api_schema", "search")]
        row = settle_all(manifest(source_snapshots=initial))
        authorized = authorize_testing(row)["manifest"]
        result = supersede_with_sources(authorized, initial)
        self.assertFalse(result["changed"])
        self.assertIs(authorized, result["manifest"])
        self.assertEqual(1, result["manifest"]["discovery_epoch"])
        self.assertTrue(authorization_current(result["manifest"]))

    def test_changed_item_with_same_id_is_delta_and_removed_item_is_explicit(self):
        initial = [source("api", "S1", "api_schema", "same", "gone")]
        row = manifest(source_snapshots=initial)
        changed = source("api", "S2", "api_schema", "same", "new")
        changed["items"][0]["sha256"] = "different"
        result = supersede_with_sources(row, [changed])
        self.assertEqual({"new", "same"}, {item["id"] for item in result["delta"]["items"]})
        self.assertEqual([{"source_id": "api", "item_id": "gone"}], result["delta"]["removed_items"])


class CaptureOnceTests(unittest.TestCase):
    def test_fingerprint_surface_and_baseline_reuse_one_immutable_capture(self):
        row = manifest("targeted", required_facets=["web_entry"])
        request = {"url": "https://fixture.invalid/search?q=private-value", "method": "get",
                   "identity": "A-anonymous", "inputs": [{"location": "query", "selector": "q"}],
                   "route": {"connect_to": "192.0.2.10:443", "sni": "fixture.invalid"}}
        preflight = record_capture(row, **request, consumer="fingerprint", provider="http")
        self.assertTrue(preflight["capture_required"])
        self.assertIsNone(preflight["entry"])
        self.assertIs(row, preflight["manifest"])
        first = record_capture(row, **request, artifact_id="EV-capture", consumer="fingerprint", provider="http")
        self.assertFalse(first["reused"])
        reuse_preflight = record_capture(first["manifest"], **request, consumer="surface", provider="surface-import")
        self.assertFalse(reuse_preflight["capture_required"])
        self.assertEqual("EV-capture", reuse_preflight["artifact_id"])
        second = record_capture(first["manifest"], **request, artifact_id="EV-capture",
                                consumer="surface", provider="surface-import")
        third = record_capture(second["manifest"], **request, artifact_id="EV-capture",
                               consumer="baseline", provider="http")
        self.assertTrue(second["reused"])
        self.assertTrue(third["reused"])
        self.assertFalse(third["capture_required"])
        summary = capture_reuse_summary(third["manifest"])
        self.assertEqual(1, summary["signature_total"])
        self.assertEqual(1, summary["capture_total"])
        self.assertEqual(2, summary["reuse_total"])
        self.assertEqual(0, summary["duplicate_capture_total"])
        entry = third["entry"]
        self.assertEqual("https://fixture.invalid/search", entry["url"])
        self.assertNotIn("private-value", str(entry))
        self.assertTrue(all(use["reuse_reason"] for use in entry["uses"]))

    def test_conflicting_second_artifact_is_rejected_and_epoch_separates_signature(self):
        row = manifest("targeted", required_facets=["web_entry"])
        fields = {"url": "https://fixture.invalid/", "method": "GET", "identity": "A-1",
                  "inputs": [], "route": "R-direct"}
        first = record_capture(row, **fields, artifact_id="EV-1", consumer="fingerprint")
        with self.assertRaises(EngineError) as caught:
            record_capture(first["manifest"], **fields, artifact_id="EV-2", consumer="surface")
        self.assertEqual("capture_dispatch_context", caught.exception.code)
        self.assertFalse(caught.exception.details["capture_required"])
        one = request_signature(**fields, discovery_epoch=1)
        two = request_signature(**fields, discovery_epoch=2)
        changed_input = request_signature(**dict(fields, inputs=["guess"]), discovery_epoch=1)
        self.assertNotEqual(one, two)
        self.assertNotEqual(one, changed_input)


class NoInputAndUniverseTests(unittest.TestCase):
    def test_no_input_operation_stays_structured_planning_and_capability_gap(self):
        operation = {"id": "O-home", "url": "https://fixture.invalid/", "method": "GET",
                     "auth": "public", "ownership": False, "allowed_roles": [],
                     "state_scope": None, "inputs": [], "sources": [{"path": "fixture.har"}]}
        before = copy.deepcopy(operation)
        result = no_input_hypothesis(operation)
        self.assertEqual(before, operation)
        self.assertEqual("no_input_hypothesis", result["kind"])
        self.assertEqual("planning", result["status"])
        self.assertEqual([], result["inputs"])
        self.assertEqual(["GET"], [row["method"] for row in result["method_matrix"]["methods"]])
        self.assertFalse(result["executable"])
        self.assertIn("planning", {gap["detail"]["gap_type"] for gap in result["gaps"]})
        self.assertIn("capability", {gap["detail"]["gap_type"] for gap in result["gaps"]})
        self.assertTrue(all("Host" not in gap["reason"] and "query=" not in gap["reason"]
                            for gap in result["gaps"]))
        supported = no_input_hypothesis(operation, supported_reviews=(
            "access_policy", "method_matrix", "exposure_review"))
        self.assertEqual(1, len(supported["gaps"]))
        self.assertTrue(all(supported[kind]["status"] == "ready_for_review"
                            for kind in ("access_policy", "method_matrix", "exposure_review")))

    def test_real_inputs_are_not_reclassified_as_no_input(self):
        with self.assertRaises(EngineError):
            no_input_hypothesis({"id": "O-search", "method": "GET",
                                 "inputs": [{"name": "q", "location": "query"}]})

    def test_oversized_universe_fails_early_with_recoverable_serialization_action(self):
        huge = [{"path_template": "/" + "x" * (MAX_RECORD_BYTES + 1)}]
        with self.assertRaises(EngineError) as caught:
            universe(routes=huge)
        self.assertEqual("record_budget", caught.exception.code)
        self.assertTrue(caught.exception.details["recoverable"])
        self.assertEqual("universe.serialize_pages", caught.exception.details["next_action"])

    def test_manifest_children_round_trip_is_complete_and_detects_missing_page(self):
        original = universe(
            routes=[{"route_id": f"R-{index}", "path_template": f"/r/{index}"} for index in range(5)],
            pages=[{"page_id": f"P-{index}", "url": f"https://fixture.invalid/p/{index}"}
                   for index in range(3)],
        )
        envelope = serialize_universe(original, max_items_per_page=2)
        self.assertEqual(6, envelope["summary"]["child_page_total"])
        self.assertEqual(8, envelope["summary"]["collection_total"])
        rebuilt = deserialize_universe(envelope["manifest"], envelope["children"])
        self.assertEqual(original, rebuilt)
        route_pages = [child for child in envelope["children"] if child["collection"] == "routes"]
        self.assertEqual([0, 2, 4], [child["offset"] for child in route_pages])
        with self.assertRaises(EngineError) as caught:
            deserialize_universe(envelope["manifest"], envelope["children"][:-1])
        self.assertEqual("pagination", caught.exception.code)


if __name__ == "__main__":
    unittest.main()
