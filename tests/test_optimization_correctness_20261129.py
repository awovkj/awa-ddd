"""P0 correctness regressions for the 2026-11-29 optimization plan."""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import json
import threading
import unittest
from unittest.mock import patch

import v2_fixtures as fx
from awa_ddd import engine, integration
from awa_ddd.domain import new_campaign
from awa_ddd.domain.repository import Repository
from awa_ddd.execution import external_provider, oracle_profiles, test_runner
from awa_ddd.planning import campaign as campaign_planning
from awa_ddd.planning import coverage
from awa_ddd.store import EngineError, Project, canonical


class SeverityCapTests(unittest.TestCase):
    def test_finding_severity_is_capped_by_the_current_oracle(self):
        cases = (
            ("sql_injection", "sql_metadata", "medium"),
            ("template_injection", "unexpected_expression_evaluation", "medium"),
            ("command_injection", "bounded_side_effect", "high"),
        )
        for family, oracle_type, expected in cases:
            with self.subTest(oracle_type=oracle_type):
                self.assertEqual(
                    expected,
                    oracle_profiles.profile(oracle_type)["severity_cap"],
                )
                self.assertEqual(
                    expected,
                    test_runner._severity(family, oracle_type=oracle_type),
                )

    def test_future_technique_cap_can_only_tighten_the_oracle_cap(self):
        self.assertEqual(
            "medium",
            test_runner._severity(
                "command_injection",
                oracle_type="bounded_side_effect",
                technique_spec={"severity_cap": "medium"},
            ),
        )
        self.assertEqual(
            "medium",
            test_runner._severity(
                "template_injection",
                oracle_type="unexpected_expression_evaluation",
                technique_spec={"severity_cap": "critical"},
            ),
        )


class InconclusiveCoverageTests(unittest.TestCase):
    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.addCleanup(self.temporary.cleanup)
        project = fx.project(self.root)
        fx.register(project, "http://fixture.invalid/search", "GET", "public", [{
            "name": "q", "location": "query", "selector": "q",
            "consumer": "business_input", "test_families": ["generic"],
        }])
        project.close()
        self.campaign_id = fx.start(self.root)["campaign"]["id"]
        recipe_id = fx.dispatch(self.root, "campaign.next", {
            "project_id": "v2", "campaign_id": self.campaign_id, "limit": 1,
        })["recipes"][0]["recipe"]["id"]
        transport = fx.Sequence([
            {"count": "plain"}, {"count": "attack"}, {"count": "negative"},
        ])
        with patch("awa_ddd.engine.request", side_effect=transport):
            self.result = fx.dispatch(self.root, "test.run", {
                "project_id": "v2", "campaign_id": self.campaign_id,
                "recipe_id": recipe_id, "idempotency_key": "inconclusive-coverage",
            })
        self.assertEqual("inconclusive", self.result["outcome"])
        self.project = fx.project(self.root)
        self.addCleanup(self.project.close)

    def test_run_delta_does_not_count_inconclusive_as_tested(self):
        delta = self.result["coverage_delta"]
        self.assertEqual(0, delta["tested"])
        self.assertEqual(1, delta["inconclusive"])
        self.assertEqual(1, delta["remaining"])

    def test_coverage_preserves_inconclusive_remaining_and_blocks_completion(self):
        matrix = coverage.compute(self.project, self.campaign_id)
        claim = matrix["dimensions"]["hypothesis"]
        self.assertEqual(0, claim["numerator"])
        self.assertEqual(0.0, claim["ratio"])
        self.assertEqual(1, claim["inconclusive"])
        self.assertEqual(1, claim["remaining"])
        self.assertEqual(1, claim["dependency"]["outcomes"]["inconclusive"])
        self.assertIn(
            {"kind": "inconclusive", "count": 1},
            matrix["delivery"]["remaining"],
        )
        self.assertFalse(matrix["delivery"]["exhausted_authority"])


class ExternalProviderScopeTests(unittest.TestCase):
    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.addCleanup(self.temporary.cleanup)
        self.campaign_a = fx.start(self.root)["campaign"]["id"]
        project = fx.project(self.root)
        fx.register(project, "http://fixture.invalid/second", "GET", "public", [{
            "name": "q", "location": "query", "selector": "q",
            "consumer": "business_input", "test_families": ["generic"],
        }])
        project.close()
        self.campaign_b = fx.start(self.root, new_campaign=True)["campaign"]["id"]
        self.project = fx.project(self.root)
        self.addCleanup(self.project.close)
        self.repository = Repository(self.project)
        self.universe_a = self.repository.get("campaign", self.campaign_a)["universe_id"]
        self.universe_b = self.repository.get("campaign", self.campaign_b)["universe_id"]
        self.assertNotEqual(self.universe_a, self.universe_b)
        self.hypothesis_b = self.repository.list_campaign(
            "hypothesis", self.campaign_b, limit=1)[0][0]
        self.receipt = self.root / "external-receipt.json"
        self.receipt.write_text('{"status":"completed","observation":"fixture"}', encoding="utf-8")

    def _args(self, campaign_id, hypothesis_id):
        return {
            "campaign_id": campaign_id,
            "hypothesis_id": hypothesis_id,
            "path": str(self.receipt),
            "provider": "local-fixture",
        }

    def _assert_no_external_commit(self):
        self.assertEqual([], self.project.list("v2_run"))
        evidence = self.project.base / "evidence"
        self.assertEqual([], list(evidence.glob("EXT-*.json")) if evidence.exists() else [])

    def test_cross_campaign_hypothesis_is_rejected_without_run_or_artifact(self):
        with self.assertRaises(EngineError) as caught:
            external_provider.record(
                self.project, self._args(self.campaign_a, self.hypothesis_b["id"]))
        self.assertEqual("v2_campaign_scope", caught.exception.code)
        self._assert_no_external_commit()

    def test_cross_universe_hypothesis_is_rejected_without_run_or_artifact(self):
        wrong = deepcopy(self.hypothesis_b)
        wrong["campaign_id"] = self.campaign_a
        self.project.put("v2_hypothesis", wrong)
        with self.assertRaises(EngineError) as caught:
            external_provider.record(
                self.project, self._args(self.campaign_a, wrong["id"]))
        self.assertEqual("v2_campaign_scope", caught.exception.code)
        self._assert_no_external_commit()

    def test_matching_scope_commits_one_unverified_run_and_artifact(self):
        result = external_provider.record(
            self.project, self._args(self.campaign_b, self.hypothesis_b["id"]))
        self.assertFalse(result["usable_for_confirmation"])
        self.assertEqual(self.campaign_b, result["run"]["campaign_id"])
        self.assertEqual(self.hypothesis_b["id"], result["run"]["hypothesis_id"])
        self.assertEqual(self.universe_b, self.repository.get(
            "campaign", result["run"]["campaign_id"])["universe_id"])
        self.assertEqual(1, len(self.project.list("v2_run")))
        artifact = self.project.base / result["run"]["external_receipt"]["artifact_path"]
        self.assertTrue(artifact.is_file())

    def test_run_failure_removes_the_new_external_artifact(self):
        with patch.object(
                Repository, "add",
                side_effect=EngineError("injected_run_failure", "synthetic commit failure")):
            with self.assertRaises(EngineError) as caught:
                external_provider.record(
                    self.project, self._args(self.campaign_b, self.hypothesis_b["id"]))
        self.assertEqual("injected_run_failure", caught.exception.code)
        self._assert_no_external_commit()

    def test_parallel_reimports_and_formatting_changes_preserve_one_unverified_run(self):
        args = {**self._args(self.campaign_b, self.hypothesis_b["id"]), "project_id": self.project.project_id}
        original = self.receipt.read_bytes()
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda _: fx.dispatch(self.root, "test.record_external", args), range(3)))
        self.assertEqual(1, sum(not row["reused"] for row in results))
        self.assertEqual({hashlib.sha256(original).hexdigest()}, {row["source_sha256"] for row in results})
        self.assertNotIn(str(self.receipt), json.dumps(results))
        self.receipt.write_bytes(b'\xef\xbb\xbf' + original + b'\r\n')
        repeated = fx.dispatch(self.root, "test.record_external", args)
        self.assertTrue(repeated["reused"])
        self.assertEqual(results[0]["run"]["id"], repeated["run"]["id"])
        self.assertNotEqual(results[0]["source_sha256"], repeated["source_sha256"])
        self.assertEqual(2, len(self.project.list("external_result_source")))
        self.assertFalse(repeated["usable_for_confirmation"])
        other = fx.dispatch(self.root, "test.record_external", {**args, "provider": "other-local-source"})
        self.assertNotEqual(repeated["run"]["id"], other["run"]["id"])
        self.assertEqual(1, len(list((self.project.base / "evidence").glob("EXT-*.json"))))

    def test_previous_content_keyed_run_is_reused_only_with_its_original_association(self):
        args = self._args(self.campaign_b, self.hypothesis_b["id"])
        first = external_provider.record(self.project, args)["run"]
        legacy = {**first, "id": "RUN2-EXT-" + first["external_receipt"]["sha256"][:24]}
        with self.project.transaction():
            self.project.connection.execute("DELETE FROM entities WHERE kind='v2_run' AND id=?", (first["id"],))
            self.repository.add("run", legacy, create_only=True)
        self.assertEqual(legacy["id"], external_provider.record(self.project, args)["run"]["id"])
        other = external_provider.record(self.project, {**args, "provider": "another"})
        self.assertNotEqual(legacy["id"], other["run"]["id"])
        material = self.project.base / legacy["external_receipt"]["artifact_path"]
        material.write_bytes(b"{}")
        with self.assertRaises(EngineError) as invalid:
            external_provider.record(self.project, args)
        self.assertEqual("evidence_changed", invalid.exception.code)

    def test_retry_after_unpublished_receipt_recovers_the_verified_artifact(self):
        args = {**self._args(self.campaign_b, self.hypothesis_b["id"]), "project_id": self.project.project_id}
        with patch("awa_ddd.publication.publish", side_effect=ValueError("fixture")), self.assertRaises(EngineError):
            fx.dispatch(self.root, "test.record_external", args)
        self.assertFalse(self.project.list("v2_run"))
        self.assertFalse(self.project.list("external_result_source"))
        self.assertFalse(fx.dispatch(self.root, "test.record_external", args)["reused"])
        self.assertEqual(1, len(self.project.list("v2_run")))


class ManagedExchangeProofTests(unittest.TestCase):
    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.addCleanup(self.temporary.cleanup)
        project = fx.project(self.root)
        self.operation = fx.register(
            project, "http://fixture.invalid/render", "GET", "public", [{
                "name": "label", "location": "query", "selector": "label",
                "consumer": "template_engine", "test_families": ["template_injection"],
            }])
        project.close()
        self.campaign_id = fx.start(self.root)["campaign"]["id"]
        self.recipe_id = fx.dispatch(self.root, "campaign.next", {
            "project_id": "v2", "campaign_id": self.campaign_id, "limit": 1,
        })["recipes"][0]["recipe"]["id"]
        with patch("awa_ddd.engine.request", side_effect=fx.Sequence([
                {"value": "AWA-NORMAL"}, {"value": "49"},
                {"value": "AWA-NORMAL-2"}])):
            self.managed = fx.dispatch(self.root, "test.run", {
                "project_id": "v2", "campaign_id": self.campaign_id,
                "recipe_id": self.recipe_id, "idempotency_key": "exchange-proof",
            })
        exchange = {
            "schema": integration.SCHEMA,
            "engagement": {"id": "optimization-regression"},
            "candidates": [{
                "external_id": "candidate-1", "url": self.operation["url"],
                "method": "GET", "category": "template_injection",
            }],
            "http_evidence": [],
        }
        imported = fx.dispatch(self.root, "integration.import", {
            "project_id": "v2", "exchange": exchange,
        })
        self.import_id = imported["import_id"]
        candidate_id = imported["candidate_ids"][0]
        fx.dispatch(self.root, "candidate.link", {
            "project_id": "v2", "candidate_id": candidate_id,
            "operation_id": self.operation["id"],
            "input_location": "query", "input_selector": "label",
        })
        self.project = fx.project(self.root)
        self.addCleanup(self.project.close)
        self.run_id = self.managed["run"]["id"]
        self.finding = self.managed["finding"]
        self.assertTrue(self._export()["usable_for_confirmation"])

    def _export(self):
        return integration.export_exchange(self.project, {
            "import_id": self.import_id, "offset": 0, "limit": 10,
        })["candidates"][0]

    def _put(self, kind, record):
        self.project.put(kind, record)

    def _replace_document(self, kind, record):
        # Deliberate tampering fixture: immutable public APIs must reject this in production.
        with self.project.transaction():
            self.project.connection.execute(
                "UPDATE entities SET document=? WHERE kind=? AND id=?",
                (canonical(record), kind, record["id"]),
            )

    def _assert_main_and_exchange_reject(self):
        before = {row["id"] for row in self.project.list("v2_run")}
        with self.assertRaises(EngineError):
            test_runner.run(self.project, {
                "campaign_id": self.campaign_id, "recipe_id": self.recipe_id,
                "run_id": self.run_id, "mode": "verify",
                "idempotency_key": "tamper-must-not-commit",
            })
        self.assertEqual(before, {row["id"] for row in self.project.list("v2_run")})
        exported = self._export()
        self.assertFalse(exported["usable_for_confirmation"])
        self.assertTrue(all(
            not proof["usable_for_confirmation"] for proof in exported["decisions"]))

    def test_shared_verifier_is_strict_and_read_only(self):
        from awa_ddd.execution import proof_verifier
        snapshot = Project(self.root, "v2", read_only=True)
        self.addCleanup(snapshot.close)
        with patch("awa_ddd.engine.request") as request:
            proof = proof_verifier.verify_finding(snapshot, self.finding)
        self.assertTrue(proof["usable_for_confirmation"])
        self.assertTrue(proof["validated"])
        request.assert_not_called()

    def test_tampered_run_status_is_rejected(self):
        run = self.project.get("v2_run", self.run_id)
        run["status"] = "failed"
        self._put("v2_run", run)
        self._assert_main_and_exchange_reject()

    def test_tampered_step_is_rejected(self):
        run = self.project.get("v2_run", self.run_id)
        run["steps"][0]["request_digest"] = "0" * 64
        self._put("v2_run", run)
        self._assert_main_and_exchange_reject()

    def test_tampered_dispatch_receipt_is_rejected(self):
        run = self.project.get("v2_run", self.run_id)
        receipt_id = run["dispatch_receipt_ids"][0]
        receipt = self.project.get("execution_dispatch", receipt_id)
        receipt["request_hash"] = "0" * 64
        self._replace_document("execution_dispatch", receipt)
        self._assert_main_and_exchange_reject()

    def test_tampered_control_is_rejected(self):
        recipe = self.project.get("v2_recipe", self.recipe_id)
        recipe["private_capsule"]["control_groups"][0]["controls"][0]["request"].setdefault(
            "headers", {})["x-fixture-control"] = "tampered"
        self._put("v2_recipe", recipe)
        self._assert_main_and_exchange_reject()

    def test_tampered_identity_is_rejected(self):
        evidence_id = self.managed["run"]["evidence_ids"][0]
        evidence = self.project.get("evidence", evidence_id)
        evidence["actor_id"] = "unexpected-actor"
        self._replace_document("evidence", evidence)
        self._assert_main_and_exchange_reject()

    def test_tampered_resource_is_rejected(self):
        evidence_id = self.managed["run"]["evidence_ids"][0]
        evidence = self.project.get("evidence", evidence_id)
        evidence["resource_id"] = "unexpected-resource"
        self._replace_document("evidence", evidence)
        self._assert_main_and_exchange_reject()

    def test_tampered_fixture_binding_is_rejected(self):
        run = self.project.get("v2_run", self.run_id)
        run["fixture_id"] = "FX-unbound-fixture"
        self._put("v2_run", run)
        self._assert_main_and_exchange_reject()

    def test_tampered_evidence_bytes_are_rejected(self):
        evidence_id = self.managed["run"]["evidence_ids"][0]
        evidence = self.project.get("evidence", evidence_id)
        artifact = self.project.read_artifact(evidence)
        artifact["response"]["body_base64"] = base64.b64encode(
            b'{"value":"tampered"}').decode("ascii")
        (self.project.base / evidence["artifact_path"]).write_text(
            json.dumps(artifact), encoding="utf-8")
        self._assert_main_and_exchange_reject()


class CampaignBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.addCleanup(self.temporary.cleanup)

    def test_active_campaign_beyond_the_first_100_is_not_missed(self):
        project = fx.project(self.root)
        repository = Repository(project)
        for index in range(101):
            historical = new_campaign(
                "v2", target="http://fixture.invalid",
                objective=f"historical {index}", scope_snapshot=["http://fixture.invalid"])
            historical["id"] = f"CAM-HIST-{index:03d}"
            historical["state"] = "abandoned"
            repository.add("campaign", historical, immutable=False)
        project.close()
        active_id = fx.start(self.root)["campaign"]["id"]
        with self.assertRaises(EngineError) as caught:
            fx.start(self.root)
        self.assertEqual("v2_campaign_exists", caught.exception.code)
        project = fx.project(self.root)
        self.addCleanup(project.close)
        active = [row for row in project.list("v2_campaign") if row.get("state") == "active"]
        self.assertEqual([active_id], [row["id"] for row in active])

    def test_two_workers_cannot_silently_overwrite_the_next_cursor(self):
        project = fx.project(self.root)
        fx.register(project, "http://fixture.invalid/render", "GET", "public", [{
            "name": "label", "location": "query", "selector": "label",
            "consumer": "template_engine", "test_families": ["template_injection"],
        }])
        project.close()
        campaign_id = fx.start(self.root)["campaign"]["id"]
        project = fx.project(self.root)
        self.addCleanup(project.close)
        before_revision = project.get_revision("v2_campaign", campaign_id)
        barrier = threading.Barrier(2)
        real_next = campaign_planning.scheduler.next_hypotheses

        def synchronized_next(*args, **kwargs):
            selected = real_next(*args, **kwargs)
            barrier.wait(timeout=10)
            return selected

        def worker(index):
            try:
                return campaign_planning.next_recipes(project, {
                    "campaign_id": campaign_id, "limit": 1, "worker_id": f"worker-{index}",
                })
            except EngineError as exc:
                return exc

        with patch.object(
                campaign_planning.scheduler, "next_hypotheses",
                side_effect=synchronized_next):
            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(worker, (1, 2)))
        conflicts = [row for row in outcomes if isinstance(row, EngineError)]
        successes = [row for row in outcomes if not isinstance(row, EngineError)]
        self.assertEqual(1, len(successes))
        self.assertEqual(1, len(conflicts))
        self.assertEqual("revision_conflict", conflicts[0].code)
        self.assertEqual(
            before_revision + 1,
            project.get_revision("v2_campaign", campaign_id),
        )
        self.assertEqual(1, len(project.list("v2_recipe")))


if __name__ == "__main__":
    unittest.main()
