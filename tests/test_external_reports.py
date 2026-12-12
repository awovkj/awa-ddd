"""Offline integration tests for document receipts at the public action boundary."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from awa_ddd.__main__ import dispatch
from awa_ddd.reporting.external_reports import MAX_REPORT_BYTES
from awa_ddd.store import EngineError, Project


class ExternalReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for identity in ("alpha", "beta"):
            dispatch(self.root, "project.create", {"project_id": identity, "target": "https://example.invalid", "assessment_mode": "src"})

    def call(self, action, **args):
        return dispatch(self.root, "report." + action, {"project_id": "alpha", **args})

    def test_exact_bytes_lint_only_and_no_coverage_or_sensitive_output(self):
        path = self.root / "private-name.md"
        raw = "\ufeff# synthetic-private-canary\r\n仅供参考，全部完成。\r\n不可再报。\r\n".encode()
        path.write_bytes(raw)
        with patch("socket.socket.connect", side_effect=AssertionError("network access")):
            preview = self.call("claim_check", path=path.name)
            self.assertEqual(0, self.call("external_list")["total"])
            result = self.call("external_import", path=path.name)
            receipt = result["receipt"]
            self.assertFalse(result["reused"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), receipt["source_sha256"])
            self.assertEqual("external_unverified", receipt["trust"])
            self.assertEqual(len(raw), receipt["size_bytes"])
            self.assertEqual(preview["claim_check"], receipt["claim_check"])
            self.assertEqual([("all_complete", 2), ("nothing_to_report", 3)],
                             [(x["claim_type"], x["first_line"]) for x in receipt["claim_check"]["issues"]])
            self.assertTrue(self.call("external_import", path=str(path))["reused"])
            path.unlink()
            rechecked = self.call("claim_check", report_id=receipt["id"])
            self.assertEqual(preview["claim_check"], rechecked["claim_check"])
            second_origin = self.call("external_import", markdown=raw.decode())
            self.assertEqual(2, second_origin["receipt"]["source_count"])
            self.assertEqual(0, result["requests_sent"])
            public = json.dumps([result, rechecked, self.call("external_list")])
            for secret in (path.name, "synthetic-private-canary", base64.b64encode(raw).decode()):
                self.assertNotIn(secret, public)
            status = dispatch(self.root, "project.status", {"project_id": "alpha"})
            self.assertEqual("not_started", status["completion"]["status"])
            self.assertEqual(0, status["run_total"])
            with Project(self.root, "alpha") as project:
                for kind in ("finding", "v2_finding", "evidence", "finalization"):
                    self.assertFalse(project.list(kind))

    def test_lifecycle_is_idempotent_and_project_bound(self):
        receipt = self.call("external_import", markdown="First observation")["receipt"]
        identity = receipt["id"]
        self.assertEqual(0, self.call("external_list", project_id="beta")["total"])
        with self.assertRaises(EngineError):
            self.call("external_import", project_id="beta", markdown="Another source", supersedes=identity)
        withdrawn = self.call("external_withdraw", report_id=identity, reason="unsupported_claim")
        self.assertEqual("withdrawn", withdrawn["receipt"]["status"])
        self.assertTrue(self.call("external_withdraw", report_id=identity, reason="unsupported_claim")["reused"])
        second = self.call("external_import", markdown="Corrected draft", supersedes=identity)["receipt"]
        old = self.call("external_list", status="withdrawn")["reports"][0]
        self.assertEqual(second["id"], old["superseded_by"])
        self.assertEqual(identity, second["supersedes"])
        third = self.call("external_import", markdown="New edition", supersedes=second["id"])["receipt"]
        self.assertEqual(third["id"], self.call("external_list", status="superseded")["reports"][0]["superseded_by"])
        with self.assertRaises(EngineError):
            self.call("external_import", markdown="Conflicting replacement", supersedes=second["id"])
        self.assertEqual("withdrawn", self.call("external_import", markdown="First observation")["receipt"]["status"])
        page = self.call("external_list", limit=1)
        self.assertEqual(3, page["total"])
        self.assertEqual(1, page["next_offset"])
        self.assertEqual(0, self.call("external_list", project_id="beta")["total"])

    def test_concurrent_imports_and_failed_publication_are_atomic(self):
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda _: self.call("external_import", markdown="One document"), range(3)))
        self.assertEqual(1, sum(not row["reused"] for row in results))
        self.assertEqual(1, self.call("external_list")["total"])
        with patch("awa_ddd.publication.publish", side_effect=ValueError("fixture")), self.assertRaises(EngineError):
            self.call("external_import", markdown="Unfinished import", supersedes=results[0]["receipt"]["id"])
        with Project(self.root, "alpha") as project:
            for kind in ("external_report", "external_report_payload", "external_report_origin"):
                self.assertEqual(1, len(project.list(kind)))
            self.assertEqual("active", project.list("external_report")[0]["status"])

    def test_withdrawal_updates_the_workbench_and_next_manifest_keeps_old_snapshot(self):
        def workbench():
            return dispatch(self.root, "project.workbench", {"project_id": "alpha"})["external_reports"]

        def manifest():
            built = self.call("build", stage="draft")
            batch = built["manifest"].removeprefix("artifact://reports/")
            return self.root / "projects" / "alpha" / "reports" / batch

        identity = self.call("external_import", markdown="Confidential original draft")['receipt']['id']
        first = workbench()
        self.assertEqual(1, first['counts']['active'])
        original = manifest()
        before = original.read_bytes()
        self.assertEqual(first, json.loads(before)['external_reports'])
        self.call("external_withdraw", report_id=identity, reason="privacy")
        second = workbench()
        self.assertEqual({'active': 0, 'withdrawn': 1, 'superseded': 0}, second['counts'])
        self.assertNotEqual(first['index_sha256'], second['index_sha256'])
        self.assertEqual(second, json.loads(manifest().read_bytes())['external_reports'])
        self.assertEqual(before, original.read_bytes())

    def test_inputs_are_bounded_and_never_read_another_project_or_network_path(self):
        (self.root / "invalid.md").write_bytes(b"\xff")
        (self.root / "large.md").write_bytes(b"a" * (MAX_REPORT_BYTES + 1))
        (self.root / "projects/beta/private.md").write_text("private", encoding="utf-8")
        cases = [{"path": name} for name in ("../draft.md", "projects/beta/private.md", "invalid.md", "large.md",
                                              "\\\\example.invalid\\share\\draft.md", "https://example.invalid/report.md")]
        for args in [*cases, {"markdown": "\x00"}, {"markdown": "  "}, {}, {"path": "draft.md", "markdown": "two sources"}]:
            with self.subTest(keys=tuple(args)), self.assertRaises(EngineError):
                self.call("external_import", **args)
        self.assertEqual(0, self.call("external_list")["total"])

    def test_private_snapshot_integrity_and_legacy_read_only_mode(self):
        identity = self.call("external_import", markdown="Private observation")["receipt"]["id"]
        with Project(self.root, "alpha") as project:
            project.set_metadata("storage_mode", "legacy_read_only")
        self.assertTrue(self.call("claim_check", report_id=identity)["claim_check"]["ok"])
        with self.assertRaises(EngineError) as error:
            self.call("external_withdraw", report_id=identity, reason="privacy")
        self.assertEqual("read_only", error.exception.code)
        with Project(self.root, "alpha") as project, project.transaction():
            project.connection.execute("UPDATE entities SET document=json_set(document,'$.content_base64','QQ==') WHERE kind='external_report_payload'")
        with self.assertRaises(EngineError) as error:
            self.call("claim_check", report_id=identity)
        self.assertEqual("material_changed", error.exception.code)
