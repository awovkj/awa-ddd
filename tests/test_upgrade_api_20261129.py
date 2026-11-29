"""Public action integration for the 2.5.0 offline upgrade contracts."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from awa_ddd.__main__ import dispatch
from awa_ddd.contracts import ALL_CONTRACTS
from awa_ddd.store import Project
import test_provider_environment_20261129 as provider_fixtures
import test_workflow_20261029 as workflow_fixtures


class UpgradeApiTests(unittest.TestCase):
    def setUp(self):
        self.fixture = workflow_fixtures.WorkflowTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.project = self.fixture.project
        self.root = self.fixture.tmp.name
        self.base = self.fixture.base + "/"
        self.profile = provider_fixtures.make_profile().to_dict()
        self.preflight = {"url": self.base, "method": "GET", "arguments": {"url": self.base},
                          "live_schema": provider_fixtures.SCHEMA, "request_count": 1,
                          "wordlist_entries": 0}

    def call(self, action, **args):
        return dispatch(self.root, action, {"project_id": "workflow", **args})

    def test_directive_manifest_and_workbench_are_public_and_offline(self):
        directive = self.call("engagement.directive", mode="update", objective="targeted",
                              excluded_families=["file_upload"], change_reason="user scoped upload out")
        self.assertEqual(["file_upload"], directive["directive"]["excluded_families"])
        self.assertEqual(2, directive["directive"]["revision"])
        manifest = self.call("recon.manifest", mode="prepare")
        self.assertEqual(9, len(manifest["manifest"]["facets"]))
        self.assertFalse(manifest["gate"]["ready_for_testing"])
        catalog = self.call("recon.techniques")
        self.assertEqual(33, catalog["catalog"]["technique_total"])
        workbench = self.call("project.workbench")
        self.assertTrue(workbench["read_only"])
        self.assertEqual("targeted", workbench["objective"])
        self.assertEqual(0, workbench["requests_sent"])

    def test_provider_job_mock_run_and_inspect_are_durable(self):
        args = {"profile": self.profile, "request": {"url": self.base, "method": "GET"},
                "idempotency_key": "job-api-1", "preflight": self.preflight,
                "adapter": "mock"}
        result = self.call("provider.job_run", **args)
        self.assertEqual("complete", result["job"]["state"])
        self.assertTrue(result["synthetic"])
        self.assertEqual(0, result["target_requests_sent"])
        inspected = self.call("provider.job_inspect", job_id=result["job"]["id"])
        self.assertEqual(result["job"]["receipt_sha256"], inspected["job"]["receipt_sha256"])
        replay = self.call("provider.job_run", **args)
        self.assertTrue(replay["idempotent_reuse"])
        self.assertEqual(0, replay["requests_replayed"])

    def test_managed_transport_mock_capture_is_redacted_and_reused(self):
        route = {"url_host": "fixture.invalid", "connect_to": "127.0.0.1",
                 "host_header": "fixture.invalid", "scheme": "http", "port": 80,
                 "proxy_path": "direct", "resolver_path": "explicit_connect_to"}
        job = self.call("provider.job_run", profile=self.profile,
                        request={"url": self.base, "method": "GET"},
                        idempotency_key="transport-lineage-job", preflight=self.preflight,
                        adapter="mock")["job"]
        self.project.put("run", {"id": "RUN-transport-fixture", "status": "succeeded",
                                 "kind": "transport", "started_at": datetime.now(timezone.utc).isoformat()})
        args = {"profile": self.profile, "url": self.base, "route": route,
                "idempotency_key": "transport-api-1", "preflight": self.preflight,
                "lineage": {"job_id": job["id"], "run_id": "RUN-transport-fixture"},
                "adapter": "mock", "mock_response": {"status": 200, "body": "fixture", "headers": {}}}
        result = self.call("transport.capture", **args)
        self.assertEqual("captured", result["status"])
        self.assertTrue(result["synthetic"])
        self.assertEqual(0, result["system_mutations"])
        replay = self.call("transport.capture", **args)
        self.assertTrue(replay["idempotent_reuse"])

    def test_environment_four_layer_synthetic_lifecycle(self):
        created = self.call("environment_probe", create=True, scope_epoch=1,
                            executable={"path": "C:\\fixture\\openvpn.exe", "sha256": "a" * 64,
                                        "trusted": True},
                            profile_handle="PH-fixture", profile_id_ref="fixture-profile",
                            profile_sha256="b" * 64, required_routes=["10.0.0.0/8"])
        session_id = created["environment"]["id"]
        self.assertEqual("disconnected", created["environment"]["state"])
        now = datetime.now(timezone.utc)
        later = (now + timedelta(minutes=5)).isoformat()
        observations = [
            {"kind": "process", "observed": True, "ref": "EV-process", "observed_at": now.isoformat(),
             "expires_at": later, "details": {"running": True, "resident": True, "executable_sha256": "a" * 64}},
            {"kind": "tun", "observed": True, "ref": "EV-tun", "observed_at": now.isoformat(),
             "expires_at": later, "details": {"present": True, "address": "10.8.0.2"}},
            {"kind": "route", "observed": True, "ref": "EV-route", "observed_at": now.isoformat(),
             "expires_at": later, "details": {"present": True, "target_networks": ["10.0.0.0/8"], "scope_unchanged": True}},
            {"kind": "protocol", "observed": True, "ref": "EV-protocol", "observed_at": now.isoformat(),
             "expires_at": later, "details": {"observed": True, "authorized": True, "scope_epoch": 1}},
        ]
        connected = self.call("environment_connect", session_id=session_id,
                              synthetic=True, observations=observations)
        self.assertEqual("ready", connected["environment"]["state"])
        verified = self.call("environment_verify", session_id=session_id)
        self.assertEqual("ready", verified["environment"]["state"])
        disconnected = self.call("environment_disconnect", session_id=session_id,
                                 process_exit_verified=True)
        self.assertTrue(disconnected["confirmed"])
        self.assertEqual("disconnected", disconnected["environment"]["state"])

    def test_all_new_actions_have_help_contracts(self):
        for action in ("engagement.directive", "project.workbench", "recon.manifest", "recon.techniques",
                       "provider.job_prepare", "provider.job_run", "provider.job_inspect", "provider.job_reconcile",
                       "transport.preflight", "transport.capture", "environment_probe", "environment_connect",
                       "environment_verify", "environment_disconnect"):
            self.assertIn(action, ALL_CONTRACTS)
            self.assertTrue(ALL_CONTRACTS[action]["notes"])


if __name__ == "__main__":
    unittest.main()
