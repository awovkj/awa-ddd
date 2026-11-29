"""Regression fixtures for the 2026-11-29 browser/navigation workflow upgrade."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
for entry in (str(ROOT), str(TESTS)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from awa_ddd import browser, browser_policy, completeness, engine, workflow
from awa_ddd.store import EngineError, Project
import test_analyst_binding_20261030 as runtime_fixtures


_TLS_PLAYWRIGHT = r"""
class FakePage {
  constructor() { this.current = 'about:blank'; }
  url() { return this.current; }
  async goto() { throw new Error('TLS handshake failure: certificate fixture'); }
  async waitForTimeout() {}
}
class FakeContext {
  async route(pattern, handler) { this.routeHandler = handler; }
  async routeWebSocket(pattern, handler) { this.websocketHandler = handler; }
  async newPage() {
    if (!this.routeHandler || !this.websocketHandler) throw new Error('guard_was_not_installed');
    this.page = new FakePage();
    return this.page;
  }
  on() {}
  async close() {}
}
exports.chromium = {
  launch: async () => ({
    newContext: async () => new FakeContext(),
    close: async () => {},
  }),
};
"""


class BrowserUpgradeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="awa-browser-upgrade-20261129-")
        self.addCleanup(self.tmp.cleanup)
        self.base = "http://fixture.invalid"
        engine.create_project(self.tmp.name, {"project_id": "upgrade", "target": self.base})
        self.project = Project(self.tmp.name, "upgrade")
        self.addCleanup(self.project.close)

    def raw(self, path="/ui", **changes):
        url = self.base + path
        value = {
            "url": url, "finalUrl": url, "status": 200,
            "signals": {"hasApp": True, "forms": 1},
            "network": [{"url": url, "method": "GET", "type": "document", "status": 200}],
            "actions": [], "blocked_requests": [],
            "started_at": "2026-11-29T00:00:00+00:00",
            "completed_at": "2026-11-29T00:00:01+00:00",
        }
        value.update(changes)
        return value

    def save(self, raw=None, identity=None, source="imported_mcp"):
        return browser._record_observation(
            self.project, deepcopy(raw or self.raw()), identity or self.project.id("PV"), source,
        )

    def assert_diagnostic(self, identity, expected, *, url=None):
        with self.assertRaises(EngineError) as caught:
            browser._verified_visit(self.project, identity, url or self.base + "/ui")
        self.assertEqual(expected, caught.exception.details.get("diagnostic_code"))
        self.assertEqual(identity, caught.exception.details.get("page_visit_id"))
        return caught.exception

    def test_wait_until_preflight_has_one_exact_enum_and_commit_never_probes(self):
        for value in ("commit", "commit ", "COMMIT", "network-idle", "", None, 1):
            with self.subTest(value=value), patch.object(browser, "probe") as probe:
                with self.assertRaises(EngineError) as caught:
                    browser.visit(self.project, {"url": self.base + "/ui", "wait_until": value})
                self.assertEqual("browser_arguments", caught.exception.code)
                self.assertEqual(["load", "domcontentloaded", "networkidle"],
                                 caught.exception.details["allowed_values"])
                self.assertIn("load, domcontentloaded, networkidle", str(caught.exception))
                if value == "commit":
                    self.assertIn("commit is not supported", str(caught.exception))
                probe.assert_not_called()
        for value in ("load", "domcontentloaded", "networkidle"):
            with self.subTest(value=value), patch.object(
                    browser, "probe", return_value={"available": False, "reason": "fixture"}):
                with self.assertRaises(EngineError) as caught:
                    browser.visit(self.project, {"url": self.base + "/ui", "wait_until": value})
                self.assertEqual("browser_unavailable", caught.exception.code)

    def test_partial_document_policy_block_and_visited_are_distinct(self):
        partial_raw = self.raw()
        partial_raw["network"].append({
            "url": "http://third-party.invalid/beacon", "method": "GET", "type": "image",
            "blocked": True, "reason": "out_of_scope",
        })
        partial_raw["blocked_requests"] = [{
            "url": "http://third-party.invalid/beacon", "method": "GET", "type": "image",
            "reason": "out_of_scope",
        }]
        partial = self.save(partial_raw)
        self.assertEqual("document_observed_partial", partial["navigation_outcome"])
        self.assertEqual("BLOCKED", partial["observation_status"])
        self.assertFalse(partial["complete"])
        self.assertFalse(partial["page_coverage_eligible"])
        self.assertTrue(partial["page_diagnostics"]["main_document_observed"])
        self.assertEqual(200, partial["page_diagnostics"]["main_document_status"])
        self.assertEqual(1, partial["page_diagnostics"]["blocked_subresource_requests"])
        self.assertEqual(0, partial["page_diagnostics"]["blocked_document_requests"])
        with self.assertRaises(EngineError) as caught:
            browser.adopt_visit(self.project, {"page_visit_id": partial["id"]})
        self.assertEqual("page_visit_incomplete", caught.exception.code)
        self.assertEqual("document_observed_partial", caught.exception.details["navigation_outcome"])
        page = browser.register_page(self.project, {"url": self.base + "/ui"})
        with self.assertRaises(EngineError):
            browser.mark(self.project, {"page_id": page["id"], "target": "page", "status": "visited",
                                       "page_visit_id": partial["id"]})
        self.assertEqual(0, browser.coverage(self.project)["pages_visited"])

        policy_raw = self.raw(status=None, signals={}, error="navigation_blocked")
        policy_raw["network"] = [{"url": self.base + "/ui", "method": "GET", "type": "document",
                                  "blocked": True, "reason": "redirect_not_followed"}]
        policy_raw["blocked_requests"] = [{"url": self.base + "/ui", "method": "GET", "type": "document",
                                           "reason": "redirect_not_followed"}]
        policy = self.save(policy_raw)
        self.assertEqual("blocked_by_policy", policy["navigation_outcome"])
        self.assertEqual("browser_policy", policy["failure_category"])
        self.assertEqual(1, policy["page_diagnostics"]["blocked_document_requests"])
        self.assertFalse(policy["page_diagnostics"]["main_document_observed"])

        visited = self.save()
        self.assertEqual("visited", visited["navigation_outcome"])
        self.assertEqual("visited", visited["observation_status"])
        self.assertTrue(visited["page_coverage_eligible"])

    def test_failure_signatures_are_repeatable_page_specific_and_do_not_leak_error_text(self):
        first = self.save(self.raw("/one", status=None, finalUrl=None, signals={}, network=[], error="TLS one"))
        second = self.save(self.raw("/one", status=None, finalUrl=None, signals=[], network=[], error="TLS two"))
        other = self.save(self.raw("/two", status=None, finalUrl=None, signals={}, network=[], error="TLS two"))
        self.assertEqual("navigation_failed", first["navigation_outcome"])
        self.assertEqual(first["failure_signature"], second["failure_signature"])
        self.assertNotEqual(first["failure_signature"], other["failure_signature"])
        self.assertTrue(second["duplicate_failure"])
        self.assertEqual(first["id"], second["previous_failure_visit_id"])
        self.assertNotIn("TLS one", first["failure_signature"])
        self.assertEqual(self.base + "/one", first["page_diagnostics"]["page_url"])
        private = []
        for value in ("a", "b"):
            raw = self.raw("/private", status=None, finalUrl=None, signals={}, network=[], error="TLS private")
            raw["actions"] = [{"index": 0, "action": "fill", "selector": "#secret", "value": value,
                               "ok": False, "blocked_request_count": 0}]
            private.append(self.save(raw))
        self.assertEqual(private[0]["failure_signature"], private[1]["failure_signature"],
                         "private fill values must not become a low-entropy digest oracle")
        self.assertNotIn("value_sha256", json.dumps(private[0]["actions"]))

    def test_source_digest_metadata_trail_and_timing_failures_have_stable_subcodes(self):
        cases = ("metadata", "timing", "trail", "digest", "source", "trail_missing")
        for case in cases:
            with self.subTest(case=case):
                raw = self.raw("/ui-" + case)
                if case == "trail_missing":
                    raw.update(navigation_attempted=True, main_document_observed=True, main_document_url=raw["url"])
                saved = self.save(raw)
                identity = saved["id"]
                record = self.project.get("page_visit", identity)
                if case == "metadata":
                    record["status"] = 201
                    self.project.put("page_visit", record)
                    expected = "page_evidence_metadata_mismatch"
                elif case == "timing":
                    record["completed_at"] = "2099-01-01T00:00:00+00:00"
                    self.project.put("page_visit", record)
                    expected = "page_evidence_timing_mismatch"
                elif case == "trail":
                    record["navigation_trail"] = []
                    self.project.put("page_visit", record)
                    expected = "page_evidence_navigation_trail_mismatch"
                elif case == "trail_missing":
                    record.pop("navigation_trail")
                    self.project.put("page_visit", record)
                    expected = "page_evidence_navigation_trail_missing"
                elif case == "digest":
                    (self.project.base / record["artifact_path"]).write_text("{}", encoding="utf-8")
                    expected = "page_evidence_digest_mismatch"
                else:
                    with self.project.transaction():
                        self.project.connection.execute(
                            "DELETE FROM events WHERE type='browser.imported_mcp' AND json_extract(document,'$.visit_id')=?",
                            (identity,),
                        )
                    expected = "page_evidence_source_missing"
                error = self.assert_diagnostic(identity, expected, url=raw["url"])
                self.assertEqual("page_evidence_invalid", error.code)
                self.assertIn(expected, str(error))

    def test_one_pages_success_never_balances_another_pages_failed_navigation(self):
        failed_page = browser.register_page(self.project, {"url": self.base + "/spa"})
        robot_page = browser.register_page(self.project, {"url": self.base + "/robots.txt"})
        failed = self.save(self.raw("/spa", status=None, finalUrl=None, signals={}, network=[],
                                    error="TLS handshake failure"))
        robots = self.save(self.raw("/robots.txt"))
        adopted = browser.adopt_visit(self.project, {"page_visit_id": robots["id"]})
        self.assertEqual([robot_page["id"]], adopted["page_ids"])
        report = browser.coverage(self.project)
        self.assertEqual(1, report["pages_visited"])
        self.assertFalse(report["complete"])
        gap = next(item for item in report["unvisited"] if item["page_id"] == failed_page["id"])
        self.assertEqual("page_not_visited", gap["reason"])
        self.assertEqual("navigation_failed", failed["navigation_outcome"])
        self.assertEqual(self.base + "/spa", failed["page_diagnostics"]["page_url"])

    def test_repeated_identical_navigation_failure_is_not_recommended_again(self):
        page = browser.register_page(self.project, {"url": self.base + "/spa"})
        first = self.save(self.raw("/spa", status=None, finalUrl=None, signals={}, network=[],
                                   error="TLS handshake failure"))
        second = self.save(self.raw("/spa", status=None, finalUrl=None, signals={}, network=[],
                                    error="TLS handshake failure"))
        self.assertEqual(first["failure_signature"], second["failure_signature"])

        evaluated, inventory = completeness.evaluate_with_inventory(self.project)
        history = inventory["browser_failure_history"]
        self.assertEqual(1, len(history), "the same page/identity keeps one latest failure entry")
        stored = browser_policy.failure_state(history, self.base + "/spa")
        self.assertEqual(first["failure_signature"], stored["failure_signature"])
        self.assertEqual(2, stored["repeat_count"])

        checklist = completeness._checklist(inventory)
        row = next(item for item in checklist
                   if item["kind"] == "unvisited_page" and item.get("page_id") == page["id"])
        self.assertEqual("repeat_failure_suppressed", row["browser_testing"]["stage"])
        self.assertEqual("plan.review", row["suggested_action"])
        self.assertNotEqual("browser.visit", row.get("suggested_action"))
        self.assertEqual("blocked", row["status"])
        self.assertFalse(row["browser_testing"]["call_needed"])
        self.assertEqual(2, row["repeat_failure"]["repeat_count"])
        self.assertNotIn("url", row["browser_testing"]["native_visit_input"])
        self.assertFalse(browser.coverage(self.project)["pages_visited"])

        # A different page never inherits another page's failure.
        other = browser.register_page(self.project, {"url": self.base + "/other"})
        _, refreshed = completeness.evaluate_with_inventory(self.project)
        other_row = next(item for item in completeness._checklist(refreshed)
                         if item["kind"] == "unvisited_page" and item.get("page_id") == other["id"])
        self.assertEqual("observe_page", other_row["browser_testing"]["stage"])

    def test_partial_xss_dialog_is_not_an_existing_runtime_proof(self):
        fixture = runtime_fixtures.AnalystBindingTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        operation = fixture.operation()
        engine.build_plan(fixture.project)
        captures = [fixture.capture(operation, value) for value in ("normal", fixture.payload)]
        obligation = next(item for item in fixture.project.list("obligation")
                          if item.get("kind") == "input_test" and item.get("test_family") == "xss")
        url = fixture.project.read_artifact(captures[1])["request"]["url"]
        visit = fixture.visit(url, blocked_requests=[{
            "url": "http://third-party.invalid/beacon", "method": "GET", "type": "image",
            "reason": "out_of_scope",
        }])
        self.assertEqual("document_observed_partial", visit["navigation_outcome"])
        context = browser_policy.Context(fixture.project)
        self.assertIsNone(context.xss_review_candidate(operation, obligation, captures))
        result = workflow.next_work(fixture.project, {"include_blocked": True, "limit": 25})
        row = next(item for item in result["work_items"] if item.get("obligation_id") == obligation["id"])
        self.assertNotEqual("review_existing", row["browser_testing"]["stage"])
        self.assertFalse(fixture.project.list("decision"))
        self.assertFalse(fixture.project.list("finding"))


class NativeTLSBlankPageTests(unittest.TestCase):
    def test_about_blank_tls_failure_preserves_navigation_diagnostic_and_deduplicates(self):
        node = shutil.which("node") or shutil.which("node.exe")
        if not node:
            self.skipTest("Node is required to execute the native Playwright fixture")
        with tempfile.TemporaryDirectory(prefix="awa-native-tls-blank-") as tmp:
            base = "http://tls-fixture.invalid"
            engine.create_project(tmp, {"project_id": "native", "target": base})
            module = Path(tmp) / "runtime" / "node_modules" / "playwright-core"
            module.mkdir(parents=True)
            (module / "index.js").write_text(_TLS_PLAYWRIGHT, encoding="utf-8")
            state = {"available": True, "node": node, "module_root": str(module.parents[1])}
            with Project(tmp, "native") as project, patch.object(browser, "probe", return_value=state):
                first = browser.visit(project, {"url": base + "/ui", "action_settle_ms": 0})
                self.assertNotIn("scope_error", first)
                self.assertIsNone(first["finalUrl"])
                self.assertEqual("navigation_failed", first["navigation_outcome"])
                self.assertEqual("tls_navigation", first["failure_category"])
                self.assertEqual("BLOCKED", first["observation_status"])
                self.assertEqual("run.inspect", first["next_action"])
                raw = project.read_artifact(first)
                self.assertIn("TLS handshake failure", raw["error"])
                self.assertNotIn("scope_error", raw)
                self.assertTrue(raw["navigation_attempted"])
                self.assertFalse(raw["main_document_observed"])
                self.assertEqual([], browser._navigation_trail(raw))
                self.assertFalse(project.list("page"))
                with self.assertRaises(EngineError) as caught:
                    browser.adopt_visit(project, {"page_visit_id": first["id"]})
                self.assertEqual("page_visit_incomplete", caught.exception.code)
                self.assertEqual("navigation_failed", caught.exception.details["navigation_outcome"])

                second = browser.visit(project, {"url": base + "/ui", "action_settle_ms": 0})
                self.assertEqual(first["failure_signature"], second["failure_signature"])
                self.assertTrue(second["duplicate_failure"])
                self.assertEqual(first["id"], second["previous_failure_visit_id"])
                self.assertFalse(project.list("page"))


if __name__ == "__main__":
    unittest.main()
