from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from awa_ddd import derivation
from awa_ddd.lifecycle import LIFECYCLE_KEY, bootstrap, phase_status
from awa_ddd.publication import publish
from awa_ddd.store import EngineError, Project


class DerivationRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="awa-derivation-recovery-")
        self.addCleanup(self.temporary.cleanup)
        self.workspace = Path(self.temporary.name)
        self.target = "http://fixture.invalid"
        self.parent_id = "parent"
        bootstrap(self.workspace, {
            "project_id": self.parent_id,
            "target": self.target,
            "scope": [self.target, self.target + "/allowed"],
            "exclude": [self.target + "/allowed/private"],
            "host_session_id": "host-session-recovery",
        })
        with self.parent() as parent:
            self.revision = parent.get_metadata(LIFECYCLE_KEY)["revision"]

    def parent(self):
        project = Project(self.workspace, self.parent_id)
        self.addCleanup(project.close)
        return project

    def args(self, **changes):
        values = {
            "child_project_id": "child",
            "target": self.target + "/allowed/item",
            "scope": [self.target + "/allowed/item"],
            "reason": "narrow recovery child",
            "expected_parent_revision": self.revision,
        }
        values.update(changes)
        return values

    def derive(self, **changes):
        with self.parent() as parent:
            return derivation.derive_project(
                self.workspace,
                parent,
                self.args(**changes),
            )

    def derivation_state(self):
        with self.parent() as parent:
            receipts = parent.get_metadata(derivation.DERIVATION_KEY, [])
            pending = parent.get_metadata(derivation.DERIVATION_PENDING_KEY, {})
            events = parent.connection.execute(
                "SELECT document FROM events WHERE type='project.derived'"
            ).fetchall()
            return receipts, pending, [json.loads(row[0]) for row in events]

    def test_published_child_is_recovered_when_receipt_commit_fails(self):
        original_event = Project.event

        def fail_parent_receipt(project, event_type, payload):
            if event_type == "project.derived":
                raise RuntimeError("simulated parent receipt failure")
            return original_event(project, event_type, payload)

        with patch.object(Project, "event", new=fail_parent_receipt):
            with self.assertRaisesRegex(RuntimeError, "simulated parent receipt failure"):
                self.derive()

        receipts, pending, events = self.derivation_state()
        self.assertEqual(receipts, [])
        self.assertIn("child", pending)
        self.assertEqual(events, [])
        self.assertTrue((self.workspace / "projects" / "child").is_dir())

        result = self.derive()
        receipts, pending, events = self.derivation_state()
        self.assertEqual(result["child_project_id"], "child")
        self.assertEqual(len(receipts), 1)
        self.assertNotIn("child", pending)
        self.assertEqual(len(events), 1)

    def test_committed_receipt_is_replayed_when_result_construction_fails(self):
        original_build_result = derivation._build_result

        with patch.object(
            derivation,
            "_build_result",
            side_effect=RuntimeError("simulated response failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "simulated response failure"):
                self.derive()

        receipts, pending, events = self.derivation_state()
        self.assertEqual(len(receipts), 1)
        self.assertNotIn("child", pending)
        self.assertEqual(len(events), 1)

        result = self.derive()
        self.assertEqual(result["child_project_id"], "child")
        self.assertNotIn("reason", result)
        self.assertEqual(derivation._build_result(receipts[0]), result)
        self.assertIs(derivation._build_result, original_build_result)

        receipts_after, pending_after, events_after = self.derivation_state()
        self.assertEqual(receipts_after, receipts)
        self.assertEqual(pending_after, pending)
        self.assertEqual(events_after, events)

    def test_receipt_replay_rejects_a_consistent_child_config_replacement(self):
        self.derive()

        with Project(self.workspace, "child") as child:
            replacement = {
                **child.config,
                "exclude": [
                    *child.config["exclude"],
                    self.target + "/allowed/replaced-after-commit",
                ],
            }
            child.set_config(replacement)
            metadata = child.get_metadata("assessment_derivation")
            metadata["config_sha256"] = derivation._digest(child.config)
            child.set_metadata("assessment_derivation", metadata)

        with self.assertRaises(EngineError) as rejected:
            self.derive()
        self.assertEqual(rejected.exception.code, "project_exists")

        receipts, pending, events = self.derivation_state()
        self.assertEqual(len(receipts), 1)
        self.assertEqual(pending, {})
        self.assertEqual(len(events), 1)

    def test_concurrent_identical_requests_publish_one_child_receipt_and_event(self):
        barrier = threading.Barrier(4)

        def worker():
            with Project(self.workspace, self.parent_id) as parent:
                barrier.wait(timeout=10)
                return derivation.derive_project(
                    self.workspace,
                    parent,
                    self.args(),
                )

        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(worker) for _ in range(4)]
            results = [future.result(timeout=30) for future in futures]

        self.assertEqual({result["child_project_id"] for result in results}, {"child"})
        self.assertEqual({result["config_sha256"] for result in results}, {
            results[0]["config_sha256"],
        })
        receipts, pending, events = self.derivation_state()
        self.assertEqual(len(receipts), 1)
        self.assertNotIn("child", pending)
        self.assertEqual(len(events), 1)
        child_events = 0
        with Project(self.workspace, "child") as child:
            child_events = child.connection.execute(
                "SELECT COUNT(*) FROM events WHERE type='project.derived_from'"
            ).fetchone()[0]
        self.assertEqual(child_events, 1)

    def test_different_requests_cannot_reuse_a_committed_child_id(self):
        first = self.derive()
        receipts_before, _, events_before = self.derivation_state()

        variants = (
            {"target": self.target + "/allowed/other", "scope": [self.target + "/allowed"]},
            {"target": self.target, "scope": [self.target]},
            {"reason": "different reason"},
        )
        for changes in variants:
            with self.subTest(changes=changes):
                with self.assertRaises(EngineError) as rejected:
                    self.derive(**changes)
                self.assertEqual(rejected.exception.code, "project_exists")

        receipts_after, _, events_after = self.derivation_state()
        self.assertEqual(receipts_after, receipts_before)
        self.assertEqual(events_after, events_before)
        with Project(self.workspace, "child") as child:
            self.assertEqual(child.config["target"], self.target + "/allowed/item")
            self.assertEqual(
                child.get_metadata("assessment_derivation")["request_sha256"],
                receipts_before[0]["request_sha256"],
            )
            self.assertEqual(
                child.get_metadata("assessment_derivation")["config_sha256"],
                first["config_sha256"],
            )

    def test_receipt_history_remains_replayable_after_256_children(self):
        first = self.derive()
        with self.parent() as parent:
            receipts = parent.get_metadata(derivation.DERIVATION_KEY)
            synthetic = [
                {
                    "child_project_id": f"synthetic-{index}",
                    "parent_project_id": self.parent_id,
                    "request_sha256": f"{index:064x}",
                }
                for index in range(256)
            ]
            parent.set_metadata(derivation.DERIVATION_KEY, [*receipts, *synthetic])

        second = self.derive(
            child_project_id="child-two",
            target=self.target + "/allowed/other",
            scope=[self.target + "/allowed/other"],
            reason="second child after long receipt history",
        )
        self.assertNotIn("reason", first)
        self.assertNotIn("reason", second)

        receipts, pending, events = self.derivation_state()
        self.assertEqual(len(receipts), 258)
        self.assertEqual(receipts[0]["child_project_id"], "child")
        self.assertEqual(receipts[-1]["child_project_id"], "child-two")
        self.assertNotIn("child", pending)
        self.assertEqual(len(events), 2)

        replay = self.derive()
        self.assertEqual(replay, first)
        receipts_after, pending_after, events_after = self.derivation_state()
        self.assertEqual(receipts_after, receipts)
        self.assertEqual(pending_after, pending)
        self.assertEqual(events_after, events)

    def test_commit_failure_keeps_child_and_retry_completes_publication(self):
        original_event = Project.event

        def fail_parent_receipt(project, event_type, payload):
            if event_type == "project.derived":
                raise RuntimeError("simulated transaction failure")
            return original_event(project, event_type, payload)

        with patch.object(Project, "event", new=fail_parent_receipt):
            with self.assertRaises(RuntimeError):
                self.derive()

        child_path = self.workspace / "projects" / "child"
        self.assertTrue((child_path / "assessment.sqlite3").is_file())
        self.assertTrue(child_path.is_dir())

        result = self.derive()
        self.assertEqual(result["child_project_id"], "child")
        receipts, pending, events = self.derivation_state()
        self.assertEqual(len(receipts), 1)
        self.assertNotIn("child", pending)
        self.assertEqual(len(events), 1)

    def test_child_inherits_parent_exclusions_and_cannot_enable_mutation(self):
        child_exclude = self.target + "/allowed/temporary"
        result = self.derive(exclude=[child_exclude])

        with Project(self.workspace, "child") as child:
            self.assertEqual(
                child.config["exclude"],
                [
                    self.target + "/allowed/private",
                    child_exclude,
                ],
            )
            self.assertEqual(child.config["exclude_status"], "supplied")
            self.assertIs(child.config["allow_mutation"], False)
            self.assertEqual(child.list("operation"), [])
            self.assertEqual(child.list("evidence"), [])
        self.assertFalse(result["execution_armed"])

    def test_child_cannot_override_inherited_policy_fields(self):
        for field, value in (
            ("assessment_mode", "src"),
            ("coverage_policy", "legacy"),
        ):
            with self.subTest(field=field):
                with self.assertRaises(EngineError) as rejected:
                    self.derive(**{field: value})
                self.assertEqual(rejected.exception.code, "unsupported_fields")
                self.assertEqual(rejected.exception.details["unsupported_fields"], [field])

        receipts, pending, events = self.derivation_state()
        self.assertEqual(receipts, [])
        self.assertEqual(pending, {})
        self.assertEqual(events, [])
        self.assertFalse((self.workspace / "projects" / "child").exists())

    def test_private_reason_is_persisted_and_removed_from_publication(self):
        result = self.derive()
        self.assertNotIn("reason", result)

        with self.parent() as parent:
            public = publish(parent, "project.derive", dict(result))
        self.assertNotIn("reason", public)
        self.assertEqual(public["child_project_id"], "child")

        receipts, _, events = self.derivation_state()
        self.assertEqual(receipts[0]["reason"], "narrow recovery child")
        self.assertEqual(events[0]["reason"], "narrow recovery child")
        with Project(self.workspace, "child") as child:
            metadata = child.get_metadata("assessment_derivation")
            child_event = child.connection.execute(
                "SELECT document FROM events WHERE type='project.derived_from'"
            ).fetchone()
        self.assertEqual(metadata["reason"], "narrow recovery child")
        self.assertEqual(json.loads(child_event[0])["reason"], "narrow recovery child")

    def test_stale_revision_is_rejected_without_reservation_or_publication(self):
        with self.parent() as parent:
            before_events = parent.connection.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0]

        with self.assertRaises(EngineError) as rejected:
            self.derive(expected_parent_revision=self.revision + 1)
        self.assertEqual(rejected.exception.code, "revision_conflict")

        receipts, pending, events = self.derivation_state()
        self.assertEqual(receipts, [])
        self.assertEqual(pending, {})
        self.assertEqual(events, [])
        self.assertFalse((self.workspace / "projects" / "child").exists())
        with self.parent() as parent:
            self.assertEqual(
                parent.connection.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                before_events,
            )

    def test_parent_configuration_change_blocks_stale_pending_commit(self):
        original_event = Project.event

        def fail_parent_receipt(project, event_type, payload):
            if event_type == "project.derived":
                raise RuntimeError("simulated parent receipt failure")
            return original_event(project, event_type, payload)

        with patch.object(Project, "event", new=fail_parent_receipt):
            with self.assertRaises(RuntimeError):
                self.derive()

        with self.parent() as parent:
            config = parent.config
            parent.set_config({
                **config,
                "exclude": [
                    *config["exclude"],
                    self.target + "/allowed/blocked-after-reservation",
                ],
            })

        with self.assertRaises(EngineError) as rejected:
            self.derive()
        self.assertEqual(rejected.exception.code, "revision_conflict")

        receipts, pending, events = self.derivation_state()
        self.assertEqual(receipts, [])
        self.assertIn("child", pending)
        self.assertEqual(events, [])
        self.assertTrue((self.workspace / "projects" / "child").is_dir())

    def test_parent_revision_change_blocks_stale_pending_commit(self):
        original_event = Project.event

        def fail_parent_receipt(project, event_type, payload):
            if event_type == "project.derived":
                raise RuntimeError("simulated parent receipt failure")
            return original_event(project, event_type, payload)

        with patch.object(Project, "event", new=fail_parent_receipt):
            with self.assertRaises(RuntimeError):
                self.derive()

        with self.parent() as parent:
            phase_status(parent, {
                "mode": "transition",
                "expected_revision": self.revision,
                "to_phase": "P1",
                "reason": "parent moved after reservation",
                "operator": "recovery-test",
                "gate_status": "ready",
                "blockers": [],
            })

        with self.assertRaises(EngineError) as rejected:
            self.derive()
        self.assertEqual(rejected.exception.code, "revision_conflict")

        receipts, pending, events = self.derivation_state()
        self.assertEqual(receipts, [])
        self.assertIn("child", pending)
        self.assertEqual(events, [])
        self.assertTrue((self.workspace / "projects" / "child").is_dir())


if __name__ == "__main__":
    unittest.main()
