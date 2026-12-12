from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import patch

from awa_ddd import engine
from awa_ddd.contracts import ALL_CONTRACTS, CONTRACTS, V2_CONTRACTS, validate_action_args
from awa_ddd.derivation import DERIVATION_KEY
from awa_ddd.lifecycle import LIFECYCLE_KEY, bootstrap, phase_status
from awa_ddd.publication import publish
from awa_ddd.store import EngineError, Project, canonical


class SessionToolAdoptionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="awa-session-tool-adoption-")
        self.addCleanup(self.temporary.cleanup)
        self.workspace = Path(self.temporary.name)
        self.target = "http://fixture.invalid"
        self.base_args = {
            "project_id": "assessment",
            "target": self.target,
            "scope": [self.target, self.target + "/allowed"],
            "exclude": [self.target + "/allowed/private"],
            "host_session_id": "host-session-alpha",
        }

    def bootstrap(self, **changes):
        return bootstrap(self.workspace, {**self.base_args, **changes})

    def project(self, identity="assessment"):
        project = Project(self.workspace, identity)
        self.addCleanup(project.close)
        return project

    def event_count(self, project):
        return project.connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def test_bootstrap_creates_and_replays_without_duplicate_events(self):
        first = self.bootstrap()
        self.assertEqual(first["phase"], "P0")
        self.assertEqual(first["revision"], 1)
        self.assertFalse(first["idempotent"])
        self.assertFalse(first["execution_armed"])
        with self.project() as project:
            initial_events = self.event_count(project)
            lifecycle = project.get_metadata(LIFECYCLE_KEY)
        second = bootstrap(self.workspace, {
            "project_id": "assessment",
            "host_session_id": "host-session-alpha",
            "assessment_mode": "assessment",
        })
        self.assertTrue(second["idempotent"])
        self.assertEqual(second["revision"], lifecycle["revision"])
        with self.project() as project:
            self.assertEqual(self.event_count(project), initial_events)

    def test_bootstrap_resumes_unbound_legacy_project_without_replacing_config(self):
        engine.create_project(self.workspace, {
            "project_id": "legacy",
            "target": self.target,
            "scope": [self.target],
        })
        with self.project("legacy") as project:
            before = project.config
            before_events = self.event_count(project)
        result = bootstrap(self.workspace, {
            "project_id": "legacy",
            "host_session_id": "host-session-beta",
        })
        self.assertEqual(result["phase"], "P0")
        with self.project("legacy") as project:
            self.assertEqual(project.config, before)
            self.assertIsInstance(project.get_metadata(LIFECYCLE_KEY), dict)
            self.assertEqual(self.event_count(project), before_events + 1)

    def test_bootstrap_rejects_session_override_and_mode_mismatch(self):
        self.bootstrap()
        with self.assertRaises(EngineError) as changed:
            bootstrap(self.workspace, {
                "project_id": "assessment",
                "host_session_id": "host-session-other",
            })
        self.assertEqual(changed.exception.code, "session_changed")
        with self.assertRaises(EngineError) as mismatch:
            bootstrap(self.workspace, {
                "project_id": "assessment",
                "host_session_id": "host-session-alpha",
                "required_assessment_mode": "src",
            })
        self.assertEqual(mismatch.exception.code, "assessment_mode_mismatch")

    def test_phase_status_is_read_only_and_does_not_arm_execution(self):
        self.bootstrap()
        with self.project() as project:
            before_events = self.event_count(project)
            before = project.get_metadata(LIFECYCLE_KEY)
            result = phase_status(project, {})
            after = project.get_metadata(LIFECYCLE_KEY)
            self.assertEqual(self.event_count(project), before_events)
            self.assertEqual(after, before)
            self.assertFalse(result["execution_armed"])

    def test_phase_transition_is_strict_and_failure_is_private(self):
        self.bootstrap()
        with self.project() as project:
            with self.assertRaises(EngineError) as skipped:
                phase_status(project, {
                    "mode": "transition",
                    "expected_revision": 1,
                    "to_phase": "P2",
                    "reason": "skip",
                    "operator": "analyst",
                    "gate_status": "ready",
                    "blockers": [],
                })
            self.assertEqual(skipped.exception.code, "invalid_input")
            row = project.connection.execute(
                "SELECT document FROM events WHERE type='assessment.phase_transition_failed' "
                "ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(json.loads(row[0])["reason"], "skip")
            self.assertNotIn("reason", skipped.exception.details)
            self.assertNotIn("operator", skipped.exception.details)
            self.assertFalse(skipped.exception.details["execution_armed"])

    def test_phase_transition_advances_one_step(self):
        self.bootstrap()
        with self.project() as project:
            result = phase_status(project, {
                "mode": "transition",
                "expected_revision": 1,
                "to_phase": "P1",
                "reason": "scope confirmed",
                "operator": "analyst",
                "gate_status": "ready",
                "blockers": [],
            })
            self.assertTrue(result["transitioned"])
            self.assertEqual(result["phase"], "P1")
            self.assertEqual(result["revision"], 2)
            self.assertFalse(result["execution_armed"])
            self.assertEqual(result["next_phase"], "P2")

    def test_two_operators_cannot_commit_the_same_phase_revision(self):
        self.bootstrap()
        def transition(operator):
            with Project(self.workspace, "assessment") as project:
                try:
                    return phase_status(project, {
                        "mode": "transition", "to_phase": "P1", "expected_revision": 1,
                        "reason": "scope reviewed", "operator": operator, "gate_status": "ready", "blockers": [],
                    })["phase"]
                except EngineError as exc:
                    return exc.code
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(transition, ["reader-a", "reader-b"]), ["P1", "revision_conflict"])
        with self.project() as project:
            self.assertEqual(phase_status(project, {})["revision"], 2)
            events = [r[0] for r in project.connection.execute("SELECT type FROM events WHERE type LIKE 'assessment.phase_%'")]
            self.assertCountEqual(events, ["assessment.phase_transitioned", "assessment.phase_transition_failed"])

    def test_child_binding_requires_committed_parent_receipt_and_deriving_session(self):
        from awa_ddd.__main__ import dispatch
        self.bootstrap()
        request = {"project_id": "assessment", "host_session_id": "host-session-alpha", "child_project_id": "derived",
                   "target": self.target, "scope": [self.target], "expected_parent_revision": 1, "reason": "local review"}
        child = {"project_id": "derived", "host_session_id": "host-session-alpha"}
        with patch("awa_ddd.derivation._commit_receipt", side_effect=EngineError("config", "interrupted")):
            with self.assertRaises(EngineError):
                dispatch(self.workspace, "project.derive", request)
        with self.assertRaises(EngineError) as pending:
            dispatch(self.workspace, "assessment.bootstrap", child)
        self.assertEqual(pending.exception.code, "authorization_proof")
        with self.assertRaises(EngineError) as unbound:
            dispatch(self.workspace, "project.status", child)
        self.assertEqual(unbound.exception.code, "assessment_not_started")
        receipt = dispatch(self.workspace, "project.derive", request)
        self.assertNotIn("reason", receipt)
        with self.assertRaises(EngineError) as wrong_session:
            dispatch(self.workspace, "assessment.bootstrap", {**child, "host_session_id": "different"})
        self.assertEqual(wrong_session.exception.code, "session_changed")
        self.assertEqual(dispatch(self.workspace, "assessment.bootstrap", child)["phase"], "P0")
        self.assertFalse(dispatch(self.workspace, "project.status", child)["config"]["allow_mutation"])

    def test_derivation_requires_a_subset_and_does_not_inherit_facts(self):
        self.bootstrap()
        with self.project() as project:
            engine.register_operation(project, {
                "url": self.target + "/allowed/item",
                "method": "GET",
                "auth": "public",
            })
            expected_revision = project.get_metadata(LIFECYCLE_KEY)["revision"]
        from awa_ddd.derivation import derive_project
        with self.project() as project:
            result = derive_project(project.workspace, project, {
                "child_project_id": "narrow",
                "target": self.target + "/allowed/item",
                "scope": [self.target + "/allowed/item"],
                "exclude": [self.target + "/allowed/private"],
                "reason": "narrow to one resource",
                "expected_parent_revision": expected_revision,
            })
            self.assertNotIn("reason", result)
            self.assertNotIn("approval_receipt_sha256", result)
        with self.project("narrow") as child:
            self.assertFalse(child.config["allow_mutation"])
            self.assertEqual(child.list("operation"), [])
            derivation = child.get_metadata("assessment_derivation")
            self.assertEqual(derivation["parent_project_id"], "assessment")
            self.assertEqual(derivation["reason"], "narrow to one resource")
            self.assertEqual(child.config["exclude_status"], "supplied")
            child_event = child.connection.execute(
                "SELECT document FROM events WHERE type='project.derived_from'"
            ).fetchone()
            self.assertEqual(json.loads(child_event[0])["reason"], "narrow to one resource")
        with self.project() as parent:
            derivations = parent.get_metadata(DERIVATION_KEY)
            self.assertEqual(len(derivations), 1)
            self.assertEqual(derivations[0]["reason"], "narrow to one resource")
            event = parent.connection.execute(
                "SELECT document FROM events WHERE type='project.derived'"
            ).fetchone()
            self.assertEqual(json.loads(event[0])["reason"], "narrow to one resource")

    def test_derivation_rejects_caller_authorized_expansion_and_compensates_cas_failure(self):
        self.bootstrap()
        with self.project() as project:
            expected_revision = project.get_metadata(LIFECYCLE_KEY)["revision"]
            with self.assertRaises(EngineError) as expanded:
                from awa_ddd.derivation import derive_project
                derive_project(project.workspace, project, {
                    "child_project_id": "expanded",
                    "target": self.target,
                    "scope": [self.target + "/outside"],
                    "reason": "expand",
                    "approval_receipt": "caller says approved",
                    "expected_parent_revision": expected_revision,
                })
            self.assertEqual(expanded.exception.code, "invalid_input")
            self.assertFalse((self.workspace / "projects" / "expanded").exists())

            with self.assertRaises(EngineError) as conflict:
                derive_project(project.workspace, project, {
                    "child_project_id": "conflicted",
                    "target": self.target,
                    "scope": [self.target + "/allowed/item"],
                    "exclude": [self.target + "/allowed/private"],
                    "reason": "stale revision",
                    "expected_parent_revision": expected_revision + 1,
                })
            self.assertEqual(conflict.exception.code, "revision_conflict")
            self.assertFalse((self.workspace / "projects" / "conflicted").exists())

            with self.assertRaises(EngineError) as rejected:
                derive_project(project.workspace, project, {
                    "child_project_id": "control-character",
                    "target": self.target,
                    "scope": [self.target + "/allowed/item"],
                    "reason": "narrow\x7f",
                    "expected_parent_revision": expected_revision,
                })
            self.assertEqual("invalid_input", rejected.exception.code)
            self.assertEqual("reason", rejected.exception.details["field"])
            self.assertFalse((self.workspace / "projects" / "control-character").exists())

    def test_derivation_supports_root_and_narrow_targets_and_inherits_exclusions(self):
        self.bootstrap()
        with self.project() as project:
            expected_revision = project.get_metadata(LIFECYCLE_KEY)["revision"]
        from awa_ddd.derivation import derive_project

        with self.project() as project:
            root = derive_project(project.workspace, project, {
                "child_project_id": "root-child",
                "target": self.target,
                "scope": [self.target],
                "reason": "root-scoped child",
                "expected_parent_revision": expected_revision,
            })
            narrow = derive_project(project.workspace, project, {
                "child_project_id": "narrow-child",
                "target": self.target + "/allowed/item",
                "scope": [self.target + "/allowed/item"],
                "reason": "single-resource child",
                "expected_parent_revision": expected_revision,
            })
            self.assertNotIn("reason", root)
            self.assertNotIn("reason", narrow)

        with self.project("root-child") as child:
            self.assertEqual(child.config["exclude"], [self.target + "/allowed/private"])
            self.assertEqual(child.config["exclude_status"], "supplied")
            expected_digest = hashlib.sha256(canonical(child.config).encode("utf-8")).hexdigest()
            self.assertEqual(root["config_sha256"], expected_digest)
            self.assertEqual(
                child.get_metadata("assessment_derivation")["config_sha256"],
                expected_digest,
            )
        with self.project("narrow-child") as child:
            self.assertEqual(child.config["target"], self.target + "/allowed/item")
            self.assertEqual(child.config["exclude"], [self.target + "/allowed/private"])
            expected_digest = hashlib.sha256(canonical(child.config).encode("utf-8")).hexdigest()
            self.assertEqual(narrow["config_sha256"], expected_digest)

        with self.project() as project:
            derivations = {
                row["child_project_id"]: row
                for row in project.get_metadata(DERIVATION_KEY)
            }
            self.assertEqual(
                derivations["root-child"]["config_sha256"],
                root["config_sha256"],
            )
            self.assertEqual(
                derivations["narrow-child"]["config_sha256"],
                narrow["config_sha256"],
            )
            with self.assertRaises(EngineError) as excluded:
                derive_project(project.workspace, project, {
                    "child_project_id": "excluded-child",
                    "target": self.target + "/allowed/private/item",
                    "scope": [self.target + "/allowed/private"],
                    "reason": "must remain excluded",
                    "expected_parent_revision": expected_revision,
                })
            self.assertEqual(excluded.exception.code, "authorization_proof")
            self.assertFalse((self.workspace / "projects" / "excluded-child").exists())

    def test_publication_is_closed_and_host_status_reports_gap(self):
        self.bootstrap()
        with self.project() as project:
            lifecycle = phase_status(project, {})
            public = publish(project, "assessment.phase_status", lifecycle)
            self.assertEqual(public["session_binding_status"], "bound")
            self.assertFalse(public["execution_armed"])
            host = publish(project, "host.status", {
                "project_id": project.project_id,
                "host_guard": "not_installed",
                "coverage_gap": "host_shell_guard_unavailable",
                "out_of_band_requests": None,
                "catalog_verified": False,
            })
            self.assertEqual(host["coverage_gap"], "host_shell_guard_unavailable")
            self.assertFalse(host["catalog_verified"])
            filtered = publish(project, "host.status", {
                **host,
                "raw_request": "private",
            })
            self.assertNotIn("raw_request", filtered)

    def test_bootstrap_rejects_creation_fields_on_existing_project(self):
        self.bootstrap()
        for field, value in (
            ("target", self.target),
            ("scope", [self.target]),
            ("exclude", []),
            ("allow_mutation", False),
            ("coverage_policy", "subject"),
            ("assessment_model", "v2"),
        ):
            with self.subTest(field=field):
                with self.assertRaises(EngineError) as rejected:
                    bootstrap(self.workspace, {
                        "project_id": "assessment",
                        "host_session_id": "host-session-alpha",
                        field: value,
                    })
                self.assertEqual("invalid_input", rejected.exception.code)
                self.assertEqual(field, rejected.exception.details["field"])

    def test_concurrent_first_binding_has_one_winner(self):
        engine.create_project(self.workspace, {
            "project_id": "legacy-race",
            "target": self.target,
            "scope": [self.target],
        })

        def bind(session):
            try:
                result = bootstrap(self.workspace, {
                    "project_id": "legacy-race",
                    "host_session_id": session,
                })
                return session, result
            except EngineError as exc:
                return session, exc

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(bind, ("host-session-alpha", "host-session-beta")))
        winners = [session for session, result in outcomes if isinstance(result, dict)]
        self.assertEqual(len(winners), 1)
        loser = next(result for _, result in outcomes if isinstance(result, EngineError))
        self.assertEqual("session_changed", loser.code)
        with self.project("legacy-race") as project:
            lifecycle = project.get_metadata(LIFECYCLE_KEY)
            rows = project.connection.execute(
                "SELECT COUNT(*) FROM events WHERE type='assessment.bound'"
            ).fetchone()[0]
        self.assertEqual(rows, 1)
        from awa_ddd.lifecycle import _session_digest
        self.assertEqual(lifecycle["session_id_sha256"], _session_digest(winners[0]))

    def test_bound_project_dispatch_requires_matching_host_session(self):
        from awa_ddd.__main__ import dispatch
        self.bootstrap()
        for action in ("project.status", "project.workbench", "surface.list"):
            with self.subTest(action=action):
                with self.assertRaises(EngineError) as missing:
                    dispatch(self.workspace, action, {
                        "project_id": "assessment",
                    })
                self.assertEqual("host_session_required", missing.exception.code)
                self.assertEqual("bound", missing.exception.details["session_binding_status"])
        with self.assertRaises(EngineError) as changed:
            dispatch(self.workspace, "project.status", {
                "project_id": "assessment",
                "host_session_id": "host-session-other",
            })
        self.assertEqual("session_changed", changed.exception.code)
        status = dispatch(self.workspace, "project.status", {
            "project_id": "assessment",
            "host_session_id": "host-session-alpha",
        })
        self.assertEqual("assessment", status["project_id"])

    def test_host_session_rejects_del_control_character(self):
        from awa_ddd.lifecycle import _session_digest
        with self.assertRaises(EngineError) as rejected:
            _session_digest("host-session\x7f")
        self.assertEqual("invalid_input", rejected.exception.code)
        self.assertEqual("host_session_id", rejected.exception.details["field"])

    def test_lifecycle_text_fields_reject_del_control_character(self):
        self.bootstrap()
        with self.project() as project:
            for field in ("reason", "operator"):
                with self.subTest(field=field):
                    args = {
                        "mode": "transition",
                        "expected_revision": 1,
                        "to_phase": "P1",
                        "reason": "scope confirmed",
                        "operator": "analyst",
                        "gate_status": "ready",
                        "blockers": [],
                    }
                    args[field] += "\x7f"
                    with self.assertRaises(EngineError) as rejected:
                        phase_status(project, args)
                    self.assertEqual("invalid_input", rejected.exception.code)
                    self.assertEqual(field, rejected.exception.details["field"])

    def test_bootstrap_rejects_malformed_lifecycle_without_raw_json_error(self):
        engine.create_project(self.workspace, {
            "project_id": "malformed-lifecycle",
            "target": self.target,
            "scope": [self.target],
        })
        with self.project("malformed-lifecycle") as project:
            with project.transaction():
                project.connection.execute(
                    "INSERT INTO metadata(key,value) VALUES(?,?)",
                    (LIFECYCLE_KEY, "{malformed"),
                )
        with self.assertRaises(EngineError) as rejected:
            bootstrap(self.workspace, {
                "project_id": "malformed-lifecycle",
                "host_session_id": "host-session-alpha",
            })
        self.assertIn(rejected.exception.code, {"config", "assessment_not_started"})
        from awa_ddd.__main__ import dispatch
        with self.assertRaises(EngineError) as unauthorized:
            dispatch(self.workspace, "project.status", {"project_id": "malformed-lifecycle"})
        self.assertEqual(unauthorized.exception.code, "config")

    def test_phase_transition_rejects_malformed_lifecycle_without_raw_json_error(self):
        self.bootstrap()
        with self.project() as project:
            with project.transaction():
                project.connection.execute(
                    "UPDATE metadata SET value=? WHERE key=?",
                    ("{malformed", LIFECYCLE_KEY),
                )
        with self.project() as project:
            with self.assertRaises(EngineError) as rejected:
                phase_status(project, {
                    "mode": "transition",
                    "expected_revision": 1,
                    "to_phase": "P1",
                    "reason": "scope confirmed",
                    "operator": "analyst",
                    "gate_status": "ready",
                    "blockers": [],
                })
        self.assertEqual("config", rejected.exception.code)
        self.assertNotIn("JSONDecodeError", str(rejected.exception))

    def test_unbound_legacy_project_remains_compatible(self):
        from awa_ddd.__main__ import dispatch
        engine.create_project(self.workspace, {
            "project_id": "legacy-compatible",
            "target": self.target,
            "scope": [self.target],
        })
        status = dispatch(self.workspace, "project.status", {
            "project_id": "legacy-compatible",
        })
        self.assertEqual("legacy-compatible", status["project_id"])

    def test_contract_catalogs_and_no_project_bootstrap_are_consistent(self):
        self.assertEqual(len(CONTRACTS), 98)
        self.assertEqual(len(V2_CONTRACTS), 76)
        self.assertEqual(len(ALL_CONTRACTS), 129)
        for action in ("assessment.bootstrap", "assessment.phase_status",
                       "project.derive", "host.status"):
            self.assertIn(action, ALL_CONTRACTS)
        validate_action_args("assessment.bootstrap", {
            "project_id": "assessment",
            "host_session_id": "host-session-alpha",
        })


if __name__ == "__main__":
    unittest.main()
