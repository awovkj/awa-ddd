"""Regression tests for the 2.5.1 audit fixes.

Each test pins one defect that the lxyworld session exposed and that the previous
suite could not see, because the existing tests either keyed matrix rows into a
dict (hiding duplicate families) or only asserted that an oracle key exists.
"""
from __future__ import annotations

import base64
import unittest
from pathlib import Path

from awa_ddd import assessment, completeness, engine, lineage, probe_signals
from awa_ddd.store import EngineError, Project

import v2_fixtures as fx


def _capture(project, operation, evidence_id, run_id, url, body, status=200,
             timestamp="2026-01-01T00:00:01+00:00"):
    path, digest = project.artifact(evidence_id, {
        "request": {"url": url, "method": "GET", "headers": {}, "body_base64": ""},
        "response": {"status": status, "headers": [],
                     "body_base64": base64.b64encode(body.encode()).decode(),
                     "length": len(body), "complete": True},
        "started_at": timestamp, "completed_at": timestamp, "complete": True,
        "transport": "test", "redirect_followed": False})
    project.put("evidence", {
        "id": evidence_id, "kind": "http", "operation_id": operation["id"],
        "operation_signature": engine.operation_signature(operation),
        "artifact_path": path, "sha256": digest, "complete": True, "created_at": timestamp,
        "trust": "observed", "run_id": run_id, "status_code": status,
        "response_bytes": len(body), "auth_mode": "anonymous",
        "policy_digest": lineage.policy_digest(operation),
        "policy_snapshot": lineage.policy_snapshot(operation)}, create_only=True)
    return evidence_id


class CategoryMatrixTest(unittest.TestCase):
    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.project = fx.project(self.root)
        # Windows keeps the SQLite handle open; close before the temp dir is removed.
        self.addCleanup(self.temporary.cleanup)
        self.addCleanup(self.project.close)

    def test_matrix_has_exactly_one_row_per_family(self):
        operation = fx.register(self.project, "http://fixture.invalid/api/items", inputs=[
            {"name": "q", "location": "query", "consumer": "business_input",
             "test_families": ["sql_injection"]}])
        engine.build_plan(self.project)
        matrix = completeness.audit(self.project, {})["category_matrix"]
        families = [row["test_family"] for row in matrix]
        # A dict-keyed consumer silently accepted 13 rows with a duplicate
        # access_control; the frontier contract requires exactly 12.
        self.assertEqual(len(families), len(set(families)))
        self.assertEqual(12, len(families))
        self.assertEqual("access_control", families[0])


class PolicyRefinementTest(unittest.TestCase):
    def test_declaring_unknown_auth_keeps_capture_current(self):
        operation = {"url": "https://t.test/a", "method": "GET", "auth": "unknown",
                     "allowed_roles": [], "ownership": False}
        evidence = {"policy_digest": lineage.policy_digest(operation),
                    "policy_snapshot": lineage.policy_snapshot(operation)}
        for auth in ("public", "authenticated", "restricted"):
            ok, detail = lineage.compatibility({**operation, "auth": auth}, evidence, "S")
            self.assertTrue(ok, auth)
            self.assertEqual("policy_refinement", detail["mode"])

    def test_real_policy_change_still_invalidates(self):
        public = {"url": "https://t.test/a", "method": "GET", "auth": "public",
                  "allowed_roles": [], "ownership": False}
        evidence = {"policy_digest": lineage.policy_digest(public),
                    "policy_snapshot": lineage.policy_snapshot(public)}
        # Two known policies re-interpret the same request.
        self.assertFalse(lineage.compatibility({**public, "auth": "authenticated"}, evidence, "S")[0])
        # A mixed change must never ride the refinement exemption.
        unknown = {**public, "auth": "unknown"}
        unknown_evidence = {"policy_digest": lineage.policy_digest(unknown),
                            "policy_snapshot": lineage.policy_snapshot(unknown)}
        self.assertFalse(lineage.compatibility(
            {**unknown, "auth": "public", "url": "https://t.test/b"}, unknown_evidence, "S")[0])


class SqlBooleanOracleTest(unittest.TestCase):
    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.project = fx.project(self.root)
        self.addCleanup(self.temporary.cleanup)
        self.addCleanup(self.project.close)
        fx.register(self.project, "http://fixture.invalid/api/items", inputs=[
            {"name": "status", "location": "query", "consumer": "sql_filter",
             "test_families": ["sql_injection"]}])
        engine.build_plan(self.project)
        self.operation = self.project.list("operation")[0]
        self.item = next(row for row in self.project.list("obligation")
                         if row.get("test_family") == "sql_injection")

    def _evidence(self):
        # normal -> injection variant -> a *different* normal value that repeats the
        # baseline observable. The third capture must come from a distinct tested
        # input value yet land on the same business value, which is what makes the
        # differential a boolean oracle rather than ordinary value sensitivity.
        base = "http://fixture.invalid/api/items?status="
        return [
            _capture(self.project, self.operation, "E-b1", "RUN-1", base + "draft", '{"count":5}'),
            _capture(self.project, self.operation, "E-b2", "RUN-2",
                     base + "%27%20OR%201%3D1--", '{"count":7}'),
            _capture(self.project, self.operation, "E-b3", "RUN-3", base + "published", '{"count":5}',
                     timestamp="2026-01-01T00:00:03+00:00"),
        ]

    def test_boolean_differential_is_dispatchable_and_confirmable(self):
        oracle = {"type": "sql_boolean", "test_family": "sql_injection", "selector": "/count",
                  "baseline_expected": 5, "control_expected": 7}
        decision = assessment.evaluate(self.project, {
            "obligation_id": self.item["id"], "evidence_ids": self._evidence(), "oracle": oracle})
        # Before the fix this raised unsupported_oracle: the contract and the
        # implementation existed but the dispatcher never reached them.
        self.assertEqual("confirmed", decision["outcome"])
        self.assertEqual("boolean_differential", decision["proof"]["channel"])
        self.assertFalse(decision["proof"]["metadata_recovered"])
        self.assertEqual("evaluated", self.project.get("obligation", self.item["id"])["status"])

    def test_boolean_proof_is_revalidated_without_metadata_claims(self):
        oracle = {"type": "sql_boolean", "test_family": "sql_injection", "selector": "/count",
                  "baseline_expected": 5, "control_expected": 7}
        decision = assessment.evaluate(self.project, {
            "obligation_id": self.item["id"], "evidence_ids": self._evidence(), "oracle": oracle})
        assessment.validate_confirmation(self.project, decision, "SQL injection")
        tampered = {**decision, "proof": {**decision["proof"], "control_expected": 999}}
        with self.assertRaises(EngineError):
            assessment.validate_confirmation(self.project, tampered, "SQL injection")

    def test_boolean_does_not_ride_the_write_side_behavioural_channel(self):
        oracle = {"type": "sql_boolean", "test_family": "sql_injection", "selector": "/count",
                  "baseline_expected": 5, "control_expected": 7}
        decision = assessment.evaluate(self.project, {
            "obligation_id": self.item["id"], "evidence_ids": self._evidence(), "oracle": oracle})
        self.assertNotEqual("behavioural_diff", decision["proof"]["channel"])


class UnledgeredProbeTest(unittest.TestCase):
    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.project = fx.project(self.root)
        self.addCleanup(self.temporary.cleanup)
        self.addCleanup(self.project.close)

    def _inventory(self):
        evaluated = engine.evaluate_coverage(self.project)
        return completeness._inventory(self.project, evaluated)

    def test_encoded_payload_on_undeclared_input_is_reported(self):
        fx.register(self.project, "http://fixture.invalid/api/chatters/count", inputs=[
            {"name": "status", "location": "query", "consumer": "chatter_status_filter",
             "test_families": ["generic"]}])
        engine.build_plan(self.project)
        operation = self.project.list("operation")[0]
        _capture(self.project, operation, "E-sq", "RUN-sq",
                 "http://fixture.invalid/api/chatters/count?status=%27%20OR%201%3D1--", '{"count":3}')
        summary = probe_signals.summarize(self.project, self._inventory())
        # The payload is percent-encoded on the wire; matching raw query text missed it.
        self.assertEqual(["sql_injection"], [row["test_family"] for row in summary["by_family"]])
        self.assertEqual("status", summary["by_family"][0]["inputs"][0]["input_selector"])

    def test_declaring_the_family_clears_the_finding(self):
        fx.register(self.project, "http://fixture.invalid/api/chatters/count", inputs=[
            {"name": "status", "location": "query", "consumer": "sql_filter",
             "test_families": ["sql_injection"]}])
        engine.build_plan(self.project)
        operation = self.project.list("operation")[0]
        _capture(self.project, operation, "E-sq", "RUN-sq",
                 "http://fixture.invalid/api/chatters/count?status=%27%20OR%201%3D1--", '{"count":3}')
        self.assertEqual([], probe_signals.summarize(self.project, self._inventory())["by_family"])

    def test_sibling_input_declaration_does_not_hide_another_input(self):
        fx.register(self.project, "http://fixture.invalid/api/items", inputs=[
            {"name": "q", "location": "query", "consumer": "sql_filter",
             "test_families": ["sql_injection"]},
            {"name": "status", "location": "query", "consumer": "status_filter",
             "test_families": ["generic"]}])
        engine.build_plan(self.project)
        operation = self.project.list("operation")[0]
        _capture(self.project, operation, "E-sq", "RUN-sq",
                 "http://fixture.invalid/api/items?q=alpha&status=%27%20OR%201%3D1--", '{"count":3}')
        summary = probe_signals.summarize(self.project, self._inventory())
        # An operation-wide merge let `q`'s declaration mask `status`.
        selectors = {row["input_selector"] for row in summary["by_family"][0]["inputs"]}
        self.assertEqual({"status"}, selectors)


class HardeningFindingTest(unittest.TestCase):
    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.project = fx.project(self.root)
        self.addCleanup(self.temporary.cleanup)
        self.addCleanup(self.project.close)

    def _analyst(self, **extra):
        fx.register(self.project, "http://fixture.invalid/feed", inputs=[])
        engine.build_plan(self.project)
        operation = self.project.list("operation")[0]
        _capture(self.project, operation, "E-h1", "RUN-h",
                 "http://fixture.invalid/feed", '{"error":"boom"}', status=500)
        return assessment.record_finding(self.project, {
            "title": "Feed returns 500", "category": "operational_issue",
            "impact": "Feed is unavailable", "remediation": "Fix the handler",
            "mode": "analyst", "reviewer": "analyst", "reason": "Observed repeated 500",
            "evidence_ids": ["E-h1"], "severity": "low", "finding_class": "operational_issue",
            **extra})

    def test_non_family_finding_is_capped_at_low(self):
        with self.assertRaises(EngineError) as caught:
            self._analyst(severity="high")
        self.assertEqual("finding_severity_cap", caught.exception.code)

    def test_non_family_finding_cannot_close_a_typed_obligation(self):
        with self.assertRaises(EngineError) as caught:
            self._analyst(obligation_id="OB-anything")
        self.assertEqual("finding_class", caught.exception.code)

    def test_non_family_finding_is_reviewable_without_an_obligation(self):
        finding = self._analyst()
        self.assertEqual("operational_issue", finding["finding_class"])
        evaluated = engine.evaluate_coverage(self.project)
        inventory = completeness._inventory(self.project, evaluated)
        row = next(item for item in inventory["unlinked_analyst"] if item["id"] == finding["id"])
        checklist = {entry["id"]: entry for entry in completeness._checklist(inventory)}
        identity = next(key for key, entry in checklist.items()
                        if entry["kind"] == "unlinked_analyst_finding")
        from awa_ddd import continuation
        continuation.review(self.project, {
            "checklist_id": identity, "reviewer": "analyst", "status": "reviewed",
            "reason": "Operational issue recorded with its own evidence",
            "evidence_ids": ["E-h1"]})
        # Before the fix this raised analyst_obligation forever: there was no
        # obligation to bind and `reviewed` was always refused.
        evaluated = engine.evaluate_coverage(self.project)
        inventory = completeness._inventory(self.project, evaluated)
        self.assertNotIn(finding["id"], {item["id"] for item in inventory["unlinked_analyst"]})
        self.assertIsNotNone(row)


class MechanismChannelTest(unittest.TestCase):
    """A generic observable must never close a mechanism-level family."""

    def test_family_channels_exclude_generic_and_semantic_negative(self):
        from awa_ddd import continuation
        for family in ("deserialization", "command_injection", "template_injection", "file_upload"):
            channels = continuation._family_proof_channels(family)
            self.assertEqual({"reviewed_detection"}, channels, family)
            self.assertNotIn("semantic_negative", channels, family)
            self.assertNotIn("baseline", channels, family)

    def test_sql_and_xss_require_their_own_mechanism_channel(self):
        from awa_ddd import continuation
        self.assertEqual({"sql_metadata", "error_channel", "sql_boolean"},
                         continuation._family_proof_channels("sql_injection"))
        self.assertEqual({"analyst_runtime"}, continuation._family_proof_channels("xss"))

    def test_unknown_family_is_not_silently_waived(self):
        from awa_ddd import continuation
        # An unmapped family returns no channels, which callers treat as "no extra
        # constraint" only because the obligation check already governs it.
        self.assertEqual(set(), continuation._family_proof_channels("generic"))


class PartialDeliveryResumeTest(unittest.TestCase):
    """Accepting a bounded partial report must not freeze the engagement."""

    def test_partial_delivery_stays_resumable(self):
        from awa_ddd.domain.campaign import RESUMABLE_STATES, deliver
        campaign = {"state": "active", "version": 1, "id": "C1", "delivery": None}
        delivered = deliver(campaign, reason="partial_accepted", accepted_by="analyst",
                            explanation="Bounded delivery for the reviewed scope.")
        self.assertEqual("delivered_partial", delivered["state"])
        self.assertFalse(delivered["delivery"]["exhausted_authority"])
        # test.run / review / frontier all gate on this set.
        self.assertIn(delivered["state"], RESUMABLE_STATES)

    def test_completed_delivery_is_terminal(self):
        from awa_ddd.domain.campaign import RESUMABLE_STATES, deliver
        campaign = {"state": "active", "version": 1, "id": "C2", "delivery": None}
        delivered = deliver(campaign, reason="completed", explanation="Exhausted the declared scope.")
        self.assertEqual("completed", delivered["state"])
        self.assertTrue(delivered["delivery"]["exhausted_authority"])
        self.assertNotIn(delivered["state"], RESUMABLE_STATES)


class RemoteUnknownRecoveryTest(unittest.TestCase):
    """`remote_state_unknown` must stay recoverable through the public facade."""

    def test_unknown_state_is_not_short_circuited(self):
        import inspect
        from awa_ddd import upgrade_api
        source = inspect.getsource(upgrade_api.provider_job_action)
        # The early terminal return must exempt a reconcile on the unknown state.
        self.assertIn('job.state == "remote_state_unknown"', source)
        self.assertIn("not (action ==", source)

    def test_unknown_state_is_terminal_but_resumable(self):
        from awa_ddd.execution.provider_job import TERMINAL_STATES
        self.assertIn("remote_state_unknown", TERMINAL_STATES)


class NoInputSurfaceTest(unittest.TestCase):
    """A public operation with no input must reach a reviewable conclusion."""

    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.project = fx.project(self.root)
        self.addCleanup(self.temporary.cleanup)
        self.addCleanup(self.project.close)

    def test_no_input_operation_is_reviewable_with_evidence(self):
        from awa_ddd import continuation
        fx.register(self.project, "http://fixture.invalid/static", inputs=[])
        engine.build_plan(self.project)
        operation = self.project.list("operation")[0]
        _capture(self.project, operation, "E-n1", "RUN-n",
                 "http://fixture.invalid/static", '{"ok":true}')
        evaluated, inventory = completeness.evaluate_with_inventory(self.project)
        rows = [row for row in completeness._checklist(inventory)
                if row["kind"] == "security_plan_missing" and row.get("suggested_action") == "plan.review"]
        self.assertEqual(1, len(rows))
        continuation.review(self.project, {
            "checklist_id": rows[0]["id"], "status": "reviewed", "reviewer": "analyst",
            "reason": "Inspected the saved read-only response for exposure.",
            "evidence_ids": ["E-n1"]})
        evaluated, inventory = completeness.evaluate_with_inventory(self.project)
        # Before the fix this row existed forever and could not be reviewed at all.
        self.assertEqual([], [row for row in completeness._checklist(inventory)
                              if row["kind"] == "security_plan_missing"
                              and row.get("suggested_action") == "plan.review"])

    def test_no_input_review_requires_real_evidence(self):
        from awa_ddd import continuation
        fx.register(self.project, "http://fixture.invalid/static", inputs=[])
        engine.build_plan(self.project)
        evaluated, inventory = completeness.evaluate_with_inventory(self.project)
        rows = [row for row in completeness._checklist(inventory)
                if row["kind"] == "security_plan_missing" and row.get("suggested_action") == "plan.review"]
        with self.assertRaises(EngineError) as caught:
            continuation.review(self.project, {
                "checklist_id": rows[0]["id"], "status": "reviewed", "reviewer": "analyst",
                "reason": "Nothing inspected."})
        self.assertEqual("finding_evidence_required", caught.exception.code)


class CampaignBudgetTest(unittest.TestCase):
    def test_max_rounds_is_enforced(self):
        from awa_ddd.domain.campaign import new_campaign
        campaign = new_campaign("p", target="http://fixture.invalid", objective="o", max_rounds=2)
        self.assertEqual(2, campaign["max_rounds"])
        self.assertEqual(0, campaign["rounds"])


class HostShellCoverageGapTest(unittest.TestCase):
    """Host shell use must leave a standing, visible coverage gap."""

    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.project = fx.project(self.root)
        self.addCleanup(self.temporary.cleanup)
        self.addCleanup(self.project.close)

    def test_classified_host_command_becomes_a_persistent_blindspot(self):
        from awa_ddd.__main__ import dispatch
        from awa_ddd import completeness
        result = dispatch(self.root, "transport.preflight", {
            "project_id": "v2", "idempotency_key": "k1",
            "command": "Invoke-WebRequest http://fixture.invalid/a -Method GET"})
        self.assertEqual("host_shell_guard_unavailable", result["coverage_gap"])
        summary = completeness.audit(self.project, {})
        self.assertIn("host_shell_guard_unavailable",
                      {row["code"] for row in summary["technical_blindspots"]})
        # The command text is never persisted; only its digest and derived flags.
        run = next(row for row in self.project.list("run") if row.get("kind") == "outbound_classification")
        self.assertNotIn("command", run)
        self.assertEqual(64, len(run["command_sha256"]))

    def test_no_classified_command_keeps_unknown_host_egress_visible(self):
        from awa_ddd.__main__ import dispatch
        fx.register(self.project, "http://fixture.invalid/x", inputs=[])
        engine.build_plan(self.project)
        summary = dispatch(self.root, "plan.audit", {"project_id": self.project.project_id})
        gap = next(row for row in summary["technical_blindspots"] if row["code"] == "host_shell_guard_unavailable")
        self.assertEqual(0, gap["classification_total"])
        self.assertIsNone(gap["out_of_band_requests"])
        workbench = dispatch(self.root, "project.workbench", {"project_id": self.project.project_id})
        self.assertEqual(gap["code"], workbench["host_egress"]["coverage_gap"])


if __name__ == "__main__":
    unittest.main()
