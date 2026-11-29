"""TechniquePack, router, legacy compatibility and Evidence Card regressions."""
from __future__ import annotations

import copy
import json
from importlib import resources
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from awa_ddd.domain import new_hypothesis, new_known_case, new_recipe, new_feature_observation
from awa_ddd.domain.feature_observation import validate_feature_observation
from awa_ddd.domain.known_case import public_view as known_case_view
from awa_ddd.domain.technique import (
    evidence_card,
    legacy_family_projections,
    pack_digest,
    seal_pack,
    validate_pack,
)
from awa_ddd.store import EngineError
from awa_ddd.techniques import (
    PACK_RESOURCES,
    ROUTE_STATUSES,
    TechniqueCatalog,
    load_catalog,
    load_pack,
    load_packs,
    route_feature_observation,
)
from awa_ddd.planning.hypotheses import generate_hypotheses


def resource(name):
    return resources.files("awa_ddd.resources.techniques").joinpath(name).read_text("utf-8")


def pack_by_id(catalog, pack_id):
    return next(row for row in catalog.packs if row["pack_id"] == pack_id)


def observation(**changes):
    base = dict(
        campaign_id="CAMP-T", universe_id="UNI-T", operation_id="O-T",
        input_key="IN-T", feature_kind="search_filter", protocol="http",
        source_snapshot_id="SNAP-T", observation_evidence_ids=["EV-T"],
        status="observed", created_at="2026-11-29T10:00:00+00:00",
    )
    base.update(changes)
    return new_feature_observation(**base)


def legacy_hypothesis():
    return new_hypothesis(
        family="sql_injection", security_property="sql_injection_property",
        operation_id="O-1", input_key="IN-1", scope_epoch="scope",
        target_build="build", source_kind="declared_family", statement="first wording")


def legacy_recipe(hypothesis=None):
    h = hypothesis or legacy_hypothesis()
    controls = [{"id": role, "role": role,
                 "request": {"url": "http://fixture.invalid/?q=1", "method": "GET"}}
                for role in ("normal", "attack", "negative")]
    return new_recipe(
        hypothesis=h,
        provider={"name": "http", "profile": "native_http_read", "version": "1"},
        bindings={"scope_epoch": "scope", "target_build": "build", "operation_id": "O-1",
                  "operation_signature": "S-1"},
        control_groups=[{"id": "primary", "identity_role": "anonymous", "controls": controls}],
        oracle={"id": "OR-1", "type": "sql_metadata", "version": "1",
                "proof_scope": "sql_metadata_observation"},
        steps=["normal", "attack", "negative"],
        limits={"step_total": 3, "time_ms": 10000, "max_writes": 0, "effect": "read_only"},
    )


def technique_recipe(pack, spec):
    hypothesis = new_hypothesis(
        family=spec["family"], security_property=spec["security_property"],
        technique_id=spec["technique_id"], pack_id=pack["pack_id"],
        pack_version=pack["version"], pack_digest=pack["digest"],
        operation_id="O-TECH", input_key="IN-TECH", scope_epoch="scope",
        target_build="build", source_kind="field_semantics",
        statement="Reviewed technique compilation fixture.",
    )
    controls = [{"id": role, "role": role,
                 "request": {"url": "http://fixture.invalid/count?q=1", "method": "GET"}}
                for role in ("normal", "attack", "negative")]
    recipe = new_recipe(
        hypothesis=hypothesis, technique_pack=pack,
        provider={"name": "http", "profile": spec["provider_profiles"][0], "version": "1"},
        bindings={"scope_epoch": "scope", "target_build": "build",
                  "operation_id": "O-TECH", "operation_signature": "S-TECH"},
        control_groups=[{"id": "primary", "identity_role": "anonymous", "controls": controls}],
        oracle={"id": "OR-TECH", "type": spec["oracle"]["type"],
                "version": spec["oracle"]["version"], "proof_scope": spec["proof_scope"]},
        steps=["normal", "attack", "negative"],
        limits={"step_total": 3, "time_ms": 10000, "max_writes": 0, "effect": "read_only"},
    )
    return hypothesis, recipe


class TechniqueInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = load_catalog()

    def test_only_allowlisted_reviewed_or_active_packs_load(self):
        packs = load_packs()
        self.assertEqual(set(PACK_RESOURCES), {path.name for path in
                         resources.files("awa_ddd.resources.techniques").iterdir()
                         if path.name in PACK_RESOURCES})
        self.assertEqual({p["pack_id"] for p in packs},
                         {"web-core", "client-core", "protocol-gaps", "recon-core"})
        self.assertTrue(all(p["lifecycle"] in {"reviewed", "active"} for p in packs))
        self.assertEqual(33, sum(len(p["techniques"]) for p in packs))

    def test_first_batch_covers_all_documented_mechanisms(self):
        expected = {
            "injection.sql.boolean_count", "authz.object.cross_tenant",
            "authn.token.lifecycle", "logic.state.invariant", "client.xss.runtime",
            "upload.path.escape", "upload.content.execution", "api.ssrf.controlled_fetch",
            "api.host.cross_principal", "api.cache.cross_principal", "client.origin.read",
            "client.request.origin", "client.navigation", "websocket.message.authorization",
            "http.parameter.pollution", "http2.request.framing", "authn.saml.assertion",
            "parser.xslt.execution", "recon.port", "recon.fingerprint", "recon.directory",
            "recon.javascript", "injection.path.controlled_read",
        }
        self.assertTrue(expected <= set(self.catalog.technique_ids))

    def test_summary_is_deterministic_and_has_twelve_legacy_families(self):
        first, second = self.catalog.summary(), self.catalog.summary()
        self.assertEqual(first, second)
        self.assertEqual(33, first["technique_total"])
        self.assertEqual(12, first["legacy_family_total"])
        self.assertEqual(12, len(legacy_family_projections()))
        self.assertNotIn(None, first["by_family"])
        self.assertTrue(first["read_only"])
        self.assertEqual(0, first["network_requests"])
        recon = pack_by_id(self.catalog, "recon-core")
        self.assertTrue(all(row["family"] is None for row in recon["techniques"]))


class TechniqueSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.web = load_pack("web-core.json")

    def test_digest_tamper_is_rejected(self):
        tampered = copy.deepcopy(self.web)
        tampered["techniques"][0]["not_proof"].append("new unsupported claim")
        with self.assertRaises(EngineError) as caught:
            validate_pack(tampered)
        self.assertEqual("source_snapshot_conflict", caught.exception.code)

    def test_unknown_fields_and_duplicate_json_keys_fail_closed(self):
        tampered = copy.deepcopy(self.web)
        tampered["unexpected"] = True
        with self.assertRaises(EngineError):
            validate_pack(tampered)
        with self.assertRaises(EngineError) as caught:
            from awa_ddd.techniques.loader import parse_pack
            parse_pack('{"schema":"x","schema":"y"}')
        self.assertEqual("source_snapshot_conflict", caught.exception.code)
        with self.assertRaises(EngineError):
            from awa_ddd.techniques.loader import parse_pack
            parse_pack('{"schema": NaN}')

    def test_duplicate_technique_id_inside_one_pack_is_rejected(self):
        duplicated = copy.deepcopy(self.web)
        duplicated["techniques"].append(copy.deepcopy(duplicated["techniques"][0]))
        duplicated["digest"] = pack_digest(duplicated)
        with self.assertRaises(EngineError):
            validate_pack(duplicated)

    def test_identical_pack_bytes_are_reused_but_changed_bytes_conflict(self):
        reused = TechniqueCatalog([self.web, copy.deepcopy(self.web)])
        self.assertEqual(1, reused.summary()["pack_total"])
        changed = copy.deepcopy(self.web)
        changed["description"] = "different reviewed bytes"
        changed = seal_pack(changed)
        with self.assertRaises(EngineError) as caught:
            TechniqueCatalog([self.web, changed])
        self.assertEqual("source_snapshot_conflict", caught.exception.code)

    def test_duplicate_technique_across_packs_is_rejected(self):
        other = load_pack("client-core.json")
        duplicate = copy.deepcopy(self.web["techniques"][0])
        other = copy.deepcopy(other)
        other["pack_id"] = "other-core"
        other["techniques"].append(duplicate)
        other = seal_pack(other)
        with self.assertRaises(EngineError) as caught:
            TechniqueCatalog([self.web, other])
        self.assertEqual("source_snapshot_conflict", caught.exception.code)

    def test_untrusted_filesystem_paths_and_draft_packs_are_not_loaded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fake.json"
            path.write_text(resource("web-core.json"), encoding="utf-8")
            with self.assertRaises(EngineError) as caught:
                load_pack(str(path))
            self.assertEqual("path_escape", caught.exception.code)
        draft = copy.deepcopy(self.web)
        draft["lifecycle"] = "draft"
        draft = seal_pack(draft)
        from awa_ddd.techniques import load_pack_document
        with self.assertRaises(EngineError):
            load_pack_document(draft, loadable=True)
        self.assertEqual("draft", validate_pack(draft)["lifecycle"])


class TechniqueRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = load_catalog()
        cls.golden = json.loads(resource("golden_routes.json"))

    def test_golden_routes_and_digests_match(self):
        self.assertEqual({"planned", "preparation_required", "capability_gap"}, ROUTE_STATUSES)
        resource_to_pack = {"web-core.json": "web-core", "client-core.json": "client-core",
                            "protocol-gaps.json": "protocol-gaps", "recon.json": "recon-core"}
        for name, digest in self.golden["catalog_digests"].items():
            pack = next(row for row in self.catalog.packs
                        if row["pack_id"] == resource_to_pack[name])
            self.assertEqual(digest, pack["digest"])
        for case in self.golden["cases"]:
            result = route_feature_observation(
                case["observation"], context=case["context"], catalog=self.catalog)
            expected = case["expected"]
            self.assertIn(result["status"], ROUTE_STATUSES, case["name"])
            self.assertEqual(expected["status"], result["status"], case["name"])
            self.assertEqual(expected["technique_id"], result["technique_id"], case["name"])
            if "missing_context" in expected:
                self.assertEqual(expected["missing_context"], result["missing_context"], case["name"])
            if "plan_kind" in expected:
                self.assertEqual(expected["plan_kind"], result["plan_kind"], case["name"])

    def test_capability_gap_is_structured_and_stable(self):
        case = next(row for row in self.golden["cases"]
                    if row["name"] == "websocket-capability-gap")
        first = route_feature_observation(case["observation"], context={}, catalog=self.catalog)
        second = route_feature_observation(case["observation"], context={}, catalog=self.catalog)
        self.assertEqual(first["gap_id"], second["gap_id"])
        detail = first["gap"]["detail"]
        self.assertEqual({"technique_id", "required_provider_profile", "missing_contracts",
                          "unblock_action", "source_refs"}, set(detail))
        self.assertEqual("capability", first["gap"]["kind"])
        self.assertEqual("recon.capabilities", first["gap"]["next_action"])

    def test_unknown_feature_creates_gap_without_inventing_a_technique(self):
        row = observation(feature_kind="unmapped_widget")
        result = route_feature_observation(row, context={}, catalog=self.catalog)
        self.assertEqual("capability_gap", result["status"])
        self.assertEqual("unmapped.unmapped_widget", result["technique_id"])
        self.assertNotIn("hypothesis_seed", result)

    def test_known_hint_with_wrong_protocol_remains_a_gap(self):
        row = observation(feature_kind="upload_content_parser", protocol="websocket",
                          technique_hint="upload.content.execution")
        result = route_feature_observation(row, context={}, catalog=self.catalog)
        self.assertEqual("capability_gap", result["status"])
        self.assertIn("protocol_support:websocket", result["missing_contracts"])

    def test_preparation_does_not_plan_or_execute(self):
        case = next(row for row in self.golden["cases"]
                    if row["name"] == "cross-tenant-preparation")
        result = route_feature_observation(case["observation"],
                                           context=case["context"], catalog=self.catalog)
        self.assertEqual("preparation_required", result["status"])
        self.assertIn("preparation_tasks", result)
        self.assertNotIn("hypothesis_seed", result)
        self.assertFalse(result.get("dispatched", False))


class FeatureObservationTests(unittest.TestCase):
    def test_observation_digest_and_stable_id_are_checked(self):
        row = observation()
        self.assertEqual(row, validate_feature_observation(row))
        tampered = copy.deepcopy(row)
        tampered["status"] = "unknown"
        with self.assertRaises(EngineError) as caught:
            validate_feature_observation(tampered)
        self.assertEqual("source_snapshot_conflict", caught.exception.code)

    def test_observed_requires_evidence_but_unknown_can_stay_open(self):
        with self.assertRaises(EngineError):
            observation(observation_evidence_ids=[])
        unknown = observation(status="unknown", observation_evidence_ids=[])
        self.assertEqual("unknown", unknown["status"])
        inferred = observation(status="inferred", observation_evidence_ids=[])
        self.assertEqual("inferred", inferred["status"])


class EvidenceCardTests(unittest.TestCase):
    def test_card_is_detached_read_only_and_non_executable(self):
        catalog = load_catalog()
        pack = next(row for row in catalog.packs if row["pack_id"] == "web-core")
        card = evidence_card(pack, "authz.object.cross_tenant")
        self.assertFalse(card["executable"])
        self.assertTrue(card["read_only"])
        self.assertFalse(card["proof_eligible"])
        self.assertTrue({"recognition", "preconditions", "controls", "success_observation",
                         "false_positive_rules", "proof_scope", "not_proof",
                         "stop_and_cleanup", "references"} <= set(card))
        original_scope = card["proof_scope"]
        card["proof_scope"] = "tampered"
        again = evidence_card(pack, "authz.object.cross_tenant")
        self.assertEqual(original_scope, again["proof_scope"])
        json.dumps(card)

    def test_card_does_not_contain_executable_recipe_requests(self):
        card = load_catalog().evidence_card("injection.sql.boolean_count")
        serialized = json.dumps(card)
        self.assertNotIn("private_capsule", serialized)
        self.assertNotIn("AWA-", serialized)
        self.assertNotIn("dispatched", serialized)


class LegacyCompatibilityTests(unittest.TestCase):
    def test_old_hypothesis_and_recipe_hashes_are_byte_compatible(self):
        h = legacy_hypothesis()
        r = legacy_recipe(h)
        self.assertEqual("HYP-40d11f9d7c1e73d7e0416a21", h["id"])
        self.assertEqual("legacy.sql_injection_property", h["technique_id"])
        self.assertEqual("REC-346f55df2cc5f6ca6ac825d3", r["id"])
        self.assertEqual("0bf222bb568be9e51c219bd40bb7f366b1e9b1dd284194f860d1859d5bd5f3e4",
                         r["spec_hash"])
        self.assertEqual(2, r["schema"])
        self.assertEqual("2.0", r["rule_version"])

    def test_explicit_technique_changes_mechanism_but_statement_does_not(self):
        base = dict(family="sql_injection", security_property="bounded_boolean_query_effect",
                    operation_id="O-1", input_key="IN-1", scope_epoch="scope",
                    target_build="build", source_kind="field_semantics")
        one = new_hypothesis(statement="one wording", technique_id="injection.sql.boolean_count", **base)
        two = new_hypothesis(statement="second wording", technique_id="injection.sql.boolean_count", **base)
        legacy = new_hypothesis(statement="one wording", **base)
        self.assertEqual(one["id"], two["id"])
        self.assertNotEqual(one["id"], legacy["id"])

    def test_new_recipe_binds_pack_provider_oracle_and_method_card(self):
        catalog = load_catalog()
        pack = next(row for row in catalog.packs if row["pack_id"] == "web-core")
        spec = next(row for row in pack["techniques"]
                    if row["technique_id"] == "injection.sql.boolean_count")
        hypothesis, first = technique_recipe(pack, spec)
        self.assertEqual(3, first["schema"])
        self.assertEqual("3.0", first["rule_version"])
        self.assertEqual(pack["digest"], first["pack_digest"])
        self.assertTrue(first["technique_digest"])

        changed = copy.deepcopy(pack)
        changed["techniques"][0]["success_observation"] += " New reviewed wording."
        changed = seal_pack(changed)
        changed_spec = changed["techniques"][0]
        _, second = technique_recipe(changed, changed_spec)
        self.assertEqual(hypothesis["id"], new_hypothesis(
            family=spec["family"], security_property=spec["security_property"],
            technique_id=spec["technique_id"], operation_id="O-TECH", input_key="IN-TECH",
            scope_epoch="scope", target_build="build", source_kind="field_semantics",
            statement="different wording")["id"])
        self.assertNotEqual(first["spec_hash"], second["spec_hash"])

    def test_twelve_legacy_family_projections_preserve_family(self):
        rows = legacy_family_projections()
        self.assertEqual(12, len(rows))
        self.assertEqual(12, len({row["family"] for row in rows}))
        self.assertTrue(all(row["legacy"] and not row["proof_eligible"] for row in rows))


class PlanningWrapperTests(unittest.TestCase):
    def universe(self):
        return {
            "id": "UNI-PLAN", "scope_epoch": "scope", "target_build": "build",
            "operations": [{
                "operation_id": "O-PLAN", "method": "GET", "url_template": "/search",
                "protocol": "http", "inputs": [{
                    "input_key": "IN-PLAN", "name": "q", "consumer": "search",
                    "test_families": ["sql_injection"],
                }],
            }],
        }

    def test_catalog_wraps_rules_without_erasing_legacy_obligations(self):
        legacy_rows, _ = generate_hypotheses(self.universe())
        routed_rows, _ = generate_hypotheses(self.universe(), technique_catalog=load_catalog())
        legacy = next(row for row in legacy_rows if row["family"] == "sql_injection")
        routed = next(row for row in routed_rows if row["family"] == "sql_injection")
        self.assertEqual("sql_injection_property", legacy["security_property"])
        self.assertTrue(legacy["technique_id"].startswith("legacy."))
        self.assertEqual("injection.sql.boolean_count", routed["technique_id"])
        self.assertEqual("bounded_boolean_query_effect", routed["security_property"])
        self.assertNotEqual(legacy["id"], routed["id"])


class KnownCaseMetadataTests(unittest.TestCase):
    def test_product_version_advisory_metadata_is_selection_only(self):
        case = new_known_case(
            source_group="vendor", source_ref="advisory-1", url="http://x/item",
            method="GET", family="sql_injection", mechanism="boolean_count",
            product="Acme Gateway", version="1.2.3",
            advisory={"id": "ADV-2026-1", "url": "https://vendor.invalid/adv/1"},
            expected_outcome="vulnerable", track="hint_assisted")
        self.assertEqual("Acme Gateway", case["product"])
        self.assertEqual("1.2.3", case["version"])
        self.assertEqual("exact", case["match_confidence"])
        self.assertEqual("ADV-2026-1", case["advisory_id"])
        self.assertFalse(case["proof_eligible"])
        self.assertEqual("unverified", case["confirmation"])
        view = known_case_view(case)
        self.assertFalse(view["proof_eligible"])
        self.assertEqual("requires_independent_current_typed_proof", view["finding_confirmation"])
        self.assertNotIn("finding_id", view)

    def test_blind_case_withholds_advisory_answer_metadata(self):
        case = new_known_case(
            source_group="vendor", source_ref="blind-1", url="http://x/item",
            method="GET", family="sql_injection", mechanism="boolean_count",
            product="Acme Gateway", version="1.2.3", advisory_id="ADV-2026-1",
            expected_outcome="vulnerable", track="blind")
        view = known_case_view(case)
        self.assertEqual("withheld", view["expected_outcome"])
        self.assertEqual("withheld", view["advisory_id"])
        self.assertEqual("withheld", view["advisory"])
        self.assertFalse(view["proof_eligible"])


if __name__ == "__main__":
    unittest.main()
