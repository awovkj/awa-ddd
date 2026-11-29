"""Central 2.5.0 regressions: explicit project updates, replay safety and 3-way authz."""
from __future__ import annotations

import unittest
from unittest import mock

from awa_ddd import continuation, engine
from awa_ddd.execution import oracle_profiles, recipe_builder, test_runner
from awa_ddd.store import EngineError
import test_continuation_20261030 as continuation_fixtures
import test_workflow_20261029 as workflow_fixtures


class ProjectUpdateTests(unittest.TestCase):
    def setUp(self):
        self.fixture = workflow_fixtures.WorkflowTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.project = self.fixture.project

    def test_unknown_scope_is_rejected_instead_of_a_successful_noop(self):
        before = self.project.config
        with self.assertRaises(EngineError) as caught:
            engine.update_project(self.project, {"scope": ["http://fixture.invalid/other"]})
        self.assertEqual("unsupported_fields", caught.exception.code)
        self.assertEqual(["scope"], caught.exception.details["unsupported_fields"])
        self.assertTrue(caught.exception.details["scope_changed"])
        self.assertEqual(before, self.project.config)
        self.assertFalse(any(event for event in self.project.list("event")
                             if event.get("type") == "project.config_changed"))

    def test_disposition_exact_replay_writes_no_second_event(self):
        self.fixture.operation(inputs=[{"name": "q", "location": "query", "consumer": "business_filter",
                                        "test_families": ["generic"]}])
        engine.build_plan(self.project)
        item = next(row for row in self.project.list("obligation") if row["kind"] == "input_test")
        args = {"obligation_id": item["id"], "status": "blocked", "reason": "awaiting the actual fixture"}
        first = engine.disposition(self.project, args)
        events = len([row for row in self.project.connection.execute(
            "SELECT 1 FROM events WHERE type='plan.disposition'").fetchall()])
        second = engine.disposition(self.project, args)
        after = len([row for row in self.project.connection.execute(
            "SELECT 1 FROM events WHERE type='plan.disposition'").fetchall()])
        self.assertEqual(first, second)
        self.assertEqual(events, after)


class ReviewBatchTests(unittest.TestCase):
    def setUp(self):
        self.fixture = continuation_fixtures.ContinuationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.project = self.fixture.project

    def test_batch_preserves_per_item_failure_and_idempotent_replay(self):
        evidence = self.fixture.capture(url=self.fixture.operation["url"] + "?q=unused")
        row = self.fixture.checklist("unassessed_observation", evidence["id"])
        item = {"checklist_id": row["id"], "status": "reviewed", "reviewer": "fixture-reviewer",
                "reason": "Reviewed the original immutable fixture record."}
        result = continuation.review_batch(self.project, {"items": [item, {"checklist_id": "missing"}]})
        self.assertEqual((result["succeeded"], result["failed"]), (1, 1))
        self.assertFalse(result["items"][0]["idempotent"])
        replay = continuation.review_batch(self.project, {"items": [item]})
        self.assertEqual(1, replay["succeeded"])
        self.assertTrue(replay["items"][0]["idempotent"])
        self.assertEqual(1, len(self.project.list("closure_review")))


class ThreePrincipalAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = workflow_fixtures.WorkflowTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.project = self.fixture.project
        self.base = self.fixture.base

    def _verified_session(self, subject, roles):
        engine.add_actor(self.project, {"actor_id": subject, "subject": subject, "roles": roles})
        session = engine.add_session(self.project, {
            "actor_id": subject, "headers": {"Cookie": "subject=" + subject}})
        identity = self.fixture.operation("/whoami-" + subject, auth="public")
        with mock.patch.object(
                engine, "request",
                side_effect=lambda *args: workflow_fixtures.observed(
                    *args, response={"subject": subject, "roles": roles})):
            engine.verify_identity(self.project, {
                "operation_id": identity["id"], "session_id": session["id"],
                "subject_selector": "/subject", "roles_selector": "/roles"})
        return self.project.get("session", session["id"])

    def test_recipe_binds_allowed_forbidden_and_anonymous_to_one_resource(self):
        alice = self._verified_session("alice", ["admin"])
        self._verified_session("bob", ["user"])
        operation = self.fixture.operation(
            "/objects/{id}", auth="restricted", allowed_roles=["admin"],
            inputs=[{"name": "id", "location": "path", "consumer": "object_loader",
                     "test_families": ["access_control"]}])
        resource = engine.add_resource(self.project, {
            "owner_actor_id": "alice", "operation_id": operation["id"],
            "external_id": "object-42", "request_binding": {"location": "path", "selector": "id"}})
        hypothesis = {"id": "HYP-authz-fixture", "family": "access_control",
                      "security_property": "object_boundary", "operation_id": operation["id"],
                      "input_key": None, "campaign_id": "CAM-fixture",
                      "universe_id": "UNI-fixture"}
        built = recipe_builder.build(
            self.project, {"id": "CAM-fixture", "scope_epoch": "E1"},
            {"id": "UNI-fixture", "target_build": "B1", "scope_epoch": "E1"}, hypothesis)
        self.assertEqual("ready", built["status"])
        recipe = built["recipe"]
        self.assertEqual(3, len(recipe["controls"]))
        self.assertEqual({"allowed", "forbidden", "anonymous"},
                         {control["identity"]["role"] for control in recipe["controls"]})
        self.assertEqual(resource["id"], recipe["bindings"]["resource"]["resource_id"])
        self.assertEqual(alice["id"], recipe["bindings"]["identities"]["normal"]["session_id"])
        self.assertTrue(recipe["bindings"]["identities"]["negative"]["anonymous"])
        self.assertEqual(3, recipe["oracle"]["identity_count"])

    def test_empty_forbidden_shell_is_not_authorization_proof(self):
        recipe = {"family": "access_control",
                  "bindings": {"session": {"session_id": "S1"}, "resource": {"resource_id": "R1"},
                               "identities": {"normal": {"session_id": "S1", "actor_id": "A1"},
                                              "attack": {"session_id": "S2", "actor_id": "A2"},
                                              "negative": {"anonymous": True}}},
                  "oracle": {"type": "authorization", "same_operation": True, "same_resource": True}}
        results = [
            ({"role": "normal", "expected": {"value": "object-42"}},
             {"actual": "object-42", "matched": True}),
            ({"role": "attack", "expected": {"value": "object-42"}},
             {"actual": "{}", "matched": False}),
            ({"role": "negative", "expected": {"value": "object-42"}},
             {"actual": 403, "matched": False}),
        ]
        evaluation = test_runner._eval_from_results(recipe, results)
        self.assertEqual("inconclusive", evaluation["outcome"])
        self.assertFalse(evaluation["finding_allowed"])
        self.assertFalse(evaluation["observations"]["protected_data_equal"])


if __name__ == "__main__":
    unittest.main()
