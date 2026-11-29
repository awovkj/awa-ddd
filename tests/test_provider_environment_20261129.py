"""Offline conformance tests for the 2026-11-29 provider/environment contract."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import tempfile
import unittest

from awa_ddd import engine
from awa_ddd.execution.environment import (
    EnvironmentSession, ExecutableBinding, InMemoryEnvironmentStore,
    ObservationEvidence, OpenVPNEnvironmentAdapter, PrivateProfileVault,
)
from awa_ddd.execution.managed_transport import (
    ManagedTransport, RouteBinding, TransportRequest, apply_directory_discovery,
    forbid_system_mutation, normalize_tool_execution, plan_directory_discovery,
    request_signature, utf8_error_metadata,
)
from awa_ddd.execution.provider_job import (
    BatchSemantics, InMemoryReceiptStore, JobIdentity, ProjectReceiptStore, ProviderJob, ProviderProfile,
    RedirectPolicy, RequestBudget, ResultIntegrityPolicy, StatusCancel, schema_digest,
)
from awa_ddd.execution.reachability import (
    ReachabilityObservation, ReachabilityState, ReachabilityTracker, assess_reachability,
)
from awa_ddd.store import EngineError, Project, canonical


BASE = "http://fixture.invalid/"
SECURE_BASE = "https://fixture.invalid/"
NAMESPACE = "fixture-provider"
INSTANCE = "instance-1"
SCHEMA = {
    "type": "object",
    "properties": {
        "url": {"type": "string"},
        "method": {"type": "string", "enum": ["GET", "HEAD"]},
        "entries": {"type": "array"},
        "methods": {"type": "array"},
        "catch_all_path": {"type": "string"},
        "follow_redirects": {"type": "boolean", "const": False},
    },
    "required": ["url"],
}


def make_profile(*, profile_id="generic", max_requests=20, max_wordlist=20,
                 redirect=None, evidence_level="managed_evidence", max_bytes=65536):
    return ProviderProfile(
        provider="fixture", profile_id=profile_id,
        job_identity=JobIdentity(namespace=NAMESPACE, instance=INSTANCE),
        result_integrity=ResultIntegrityPolicy(
            schema_digest=schema_digest(SCHEMA),
            allowed_result_fields=("url", "status"),
        ),
        request_budget=RequestBudget(
            max_requests=max_requests, max_bytes=max_bytes, max_concurrency=3,
            max_duration_seconds=30, max_wordlist_entries=max_wordlist,
        ),
        batch_semantics=BatchSemantics(max_batch_size=4),
        redirect_policy=redirect or RedirectPolicy(),
        status_cancel=StatusCancel(status_query=True, reliable_cancel=True),
        evidence_level=evidence_level,
        proof_eligible=False,
    )


def preflight_args(**changes):
    values = {
        "url": BASE, "scope": [BASE], "live_schema": SCHEMA,
        "namespace": NAMESPACE, "instance": INSTANCE,
        "idempotency_key": "job-1", "arguments": {"url": BASE},
        "request_count": 1, "wordlist_entries": 0,
    }
    values.update(changes)
    return values


def terminal_result(**changes):
    result = {
        "terminal": True, "status": "complete", "ok": True,
        "remote_task_id": "remote-1", "rows": [], "reported_count": 0,
        "returned_count": 0, "unretrieved_count": 0,
        "cursor_complete": True, "truncated": False, "schema": SCHEMA,
    }
    result.update(changes)
    return result


class ProviderProfilePreflightTests(unittest.TestCase):
    def setUp(self):
        self.profile = make_profile()

    def assert_code(self, code, call):
        with self.assertRaises(EngineError) as caught:
            call()
        self.assertEqual(code, caught.exception.code)
        return caught.exception

    def test_readiness_scope_and_explicit_namespace_are_enforced_before_call(self):
        context = self.profile.preflight(**preflight_args())
        self.assertTrue(context["preflight_passed"])
        self.assertFalse(context["follow_redirects"])
        self.assertRegex(context["request_signature"], r"^[0-9a-f]{64}$")
        self.assert_code("out_of_scope", lambda: self.profile.preflight(
            **preflight_args(url="https://outside.invalid/", arguments={"url": "https://outside.invalid/"})
        ))
        self.assertRaises(EngineError, lambda: self.profile.preflight(
            **preflight_args(namespace="default")
        ))
        self.assert_code("provider_namespace", lambda: self.profile.preflight(
            **preflight_args(namespace="other-provider")
        ))
        not_ready = make_profile()
        object.__setattr__(not_ready, "catalog_verified", False)
        self.assert_code("provider_not_ready", lambda: not_ready.preflight(**preflight_args()))

    def test_redirects_are_denied_or_revalidated_and_never_auto_followed(self):
        self.assert_code("provider_redirect", lambda: self.profile.preflight(
            **preflight_args(redirect_url=BASE + "next")
        ))
        self.assert_code("provider_redirect", lambda: self.profile.preflight(
            **preflight_args(follow_redirects=True)
        ))
        revalidate = make_profile(redirect=RedirectPolicy(mode="revalidate", max_hops=2))
        context = revalidate.preflight(**preflight_args(redirect_url=BASE + "next", redirect_hops=1))
        self.assertEqual(BASE + "next", context["redirect_url"])
        self.assert_code("out_of_scope", lambda: revalidate.preflight(
            **preflight_args(redirect_url="https://outside.invalid/", redirect_hops=1)
        ))

    def test_budget_batch_and_wordlist_overflow_fail_closed(self):
        for changes in (
            {"request_count": 21}, {"wordlist_entries": 21}, {"concurrency": 4},
            {"duration_seconds": 31}, {"byte_count": 65537}, {"batch_size": 5},
            {"rate_per_second": 11},
        ):
            with self.subTest(changes=changes):
                self.assert_code("provider_budget", lambda: self.profile.preflight(
                    **preflight_args(**changes)
                ))

    def test_schema_drift_unknown_fields_and_fixed_control_mutation_fail(self):
        drifted = deepcopy(SCHEMA)
        drifted["properties"]["url"]["pattern"] = ".*"
        self.assert_code("provider_schema_drift", lambda: self.profile.preflight(
            **preflight_args(live_schema=drifted)
        ))
        self.assert_code("provider_schema_fields", lambda: self.profile.preflight(
            **preflight_args(arguments={"url": BASE, "unreviewed": "value"})
        ))
        self.assert_code("provider_schema_const", lambda: self.profile.preflight(
            **preflight_args(arguments={"url": BASE, "follow_redirects": True})
        ))
        self.assert_code("provider_schema_required", lambda: self.profile.preflight(
            **preflight_args(live_schema=None)
        ))

    def test_composite_tscan_profile_stays_disabled(self):
        with self.assertRaises(EngineError) as caught:
            make_profile(profile_id="tscan_scan")
        self.assertEqual("provider_profile_disabled", caught.exception.code)


class ProviderJobTests(unittest.TestCase):
    def setUp(self):
        self.store = InMemoryReceiptStore()
        self.profile = make_profile()
        self.request = {"url": BASE, "method": "GET"}

    def new_job(self, key="job-1", request=None):
        return ProviderJob.create(
            self.profile, request or self.request,
            store=self.store, idempotency_key=key,
        ).prepare(**{key: value for key, value in preflight_args(idempotency_key=key).items()
                     if key not in {"idempotency_key"}})

    def assert_code(self, code, call):
        with self.assertRaises(EngineError) as caught:
            call()
        self.assertEqual(code, caught.exception.code)
        return caught.exception

    def test_dispatch_receipt_is_durable_before_adapter_and_terminal_receipt_is_complete(self):
        job = self.new_job()
        calls = []

        def adapter(request, context):
            persisted = self.store.load(job.id)
            self.assertEqual("dispatch_attempted", persisted["state"])
            self.assertEqual(context["request_signature"], persisted["dispatch_receipt"]["request_hash"])
            calls.append((request, context))
            return terminal_result()

        returned = job.dispatch(adapter)
        self.assertIs(returned, job)
        self.assertEqual("complete", job.state)
        self.assertTrue(job.terminal)
        self.assertFalse(job.remote_may_continue)
        self.assertTrue(job.result_receipt["results_complete"])
        self.assertEqual(1, len(calls))
        self.assertEqual(0, job.requests_replayed)
        self.assert_code("provider_job_replay_blocked", lambda: job.dispatch(adapter))
        self.assertEqual(1, len(calls))

    def test_preflight_cannot_bind_a_different_url_than_the_adapter_request(self):
        job = ProviderJob.create(
            self.profile, {"url": BASE + "actual", "method": "GET"},
            store=self.store, idempotency_key="binding-check",
        )
        self.assert_code("provider_job_binding", lambda: job.prepare(**{
            key: value for key, value in preflight_args(idempotency_key="binding-check").items()
            if key != "idempotency_key"
        }))
        self.assertEqual("draft", self.store.load(job.id)["state"])
        self.assertIsNone(self.store.load(job.id)["dispatch_receipt"])

    def test_idempotency_reuses_same_creation_and_conflicts_on_another_request(self):
        first = self.new_job("stable-key")
        second = ProviderJob.create(
            self.profile, self.request, store=self.store, idempotency_key="stable-key"
        )
        self.assertTrue(second.idempotent_reuse)
        self.assertEqual(first.id, second.id)
        self.assert_code("provider_idempotency_conflict", lambda: ProviderJob.create(
            self.profile, {"url": BASE + "other", "method": "GET"},
            store=self.store, idempotency_key="stable-key",
        ))

    def test_timeout_persists_remote_unknown_and_reconciles_without_replay(self):
        job = self.new_job()
        calls = []

        def timeout_adapter(request, context):
            calls.append((request, context))
            raise TimeoutError("local wait expired")

        job.dispatch(timeout_adapter)
        self.assertEqual("remote_state_unknown", job.state)
        self.assertTrue(job.remote_state_unknown)
        self.assertTrue(job.remote_may_continue)
        self.assertTrue(job.terminal)
        self.assertEqual(0, job.requests_replayed)
        persisted = self.store.load(job.id)
        self.assertEqual("remote_state_unknown", persisted["state"])
        self.assertEqual("status_query", persisted["next_action"])
        self.assert_code("provider_job_replay_blocked", lambda: job.dispatch(timeout_adapter))
        self.assertEqual(1, len(calls))

        queries = []

        def status_query(receipt):
            queries.append(receipt)
            return terminal_result()

        job.reconcile(status_query)
        self.assertEqual("complete", job.state)
        self.assertEqual(1, len(queries))
        self.assertEqual(1, len(calls))
        self.assertEqual(0, job.requests_replayed)

    def test_pending_cancel_requires_authoritative_remote_terminal(self):
        job = self.new_job()
        job.dispatch(lambda request, context: {"pending": True, "remote_task_id": "remote-1"})
        self.assertEqual("results_pending", job.state)
        job.cancel(lambda receipt: {"confirmed": False, "terminal": False})
        self.assertEqual("remote_state_unknown", job.state)
        self.assertTrue(job.remote_may_continue)
        self.assertFalse(job.cancel_receipt["remote_stopped_verified"])
        job.cancel(lambda receipt: {"confirmed": True, "terminal": True})
        self.assertEqual("cancelled", job.state)
        self.assertFalse(job.remote_may_continue)
        self.assertTrue(job.cancel_receipt["remote_stopped_verified"])

    def test_truncated_results_are_incomplete_and_schema_drift_fails(self):
        truncated = self.new_job("truncated")
        truncated.dispatch(lambda request, context: terminal_result(
            rows=[{"url": BASE + "one", "status": 200}], reported_count=2,
            returned_count=1, unretrieved_count=1, cursor_complete=False, truncated=True,
        ))
        self.assertEqual("incomplete", truncated.state)
        self.assertFalse(truncated.result_receipt["results_complete"])
        self.assertEqual(1, truncated.result_receipt["unretrieved_count"])

        drifted = self.new_job("drifted")
        self.assert_code("provider_schema_drift", lambda: drifted.dispatch(
            lambda request, context: terminal_result(schema={"type": "object", "properties": {}})
        ))
        self.assertEqual("failed", drifted.state)

    def test_persistent_receipt_redacts_credentials_and_restores_query_only(self):
        secret = "fixture-authorization-secret"
        job = ProviderJob.create(
            self.profile, {"url": BASE, "method": "GET", "headers": {"Authorization": secret}},
            store=self.store, idempotency_key="private-job",
        )
        job.prepare(**{key: value for key, value in preflight_args(idempotency_key="private-job").items()
                       if key != "idempotency_key"})
        job.dispatch(lambda request, context: (_ for _ in ()).throw(TimeoutError("offline timeout")))
        material = canonical(job.to_receipt())
        self.assertNotIn(secret, material)
        restored = ProviderJob.from_receipt(self.store.load(job.id), store=self.store)
        self.assertEqual("remote_state_unknown", restored.state)
        self.assert_code("provider_job_replay_blocked", lambda: restored.dispatch(
            lambda request, context: terminal_result()
        ))
        tampered = self.store.load(job.id)
        tampered["state"] = "complete"
        self.assert_code("provider_job_receipt_integrity", lambda: ProviderJob.from_receipt(tampered))
    def test_project_store_reopens_unknown_job_for_query_only_reconciliation(self):
        temporary = tempfile.TemporaryDirectory(prefix="awa-provider-job-store-")
        self.addCleanup(temporary.cleanup)
        engine.create_project(temporary.name, {
            "project_id": "provider-env", "target": BASE, "assessment_mode": "src",
        })
        project = Project(temporary.name, "provider-env")
        try:
            store = ProjectReceiptStore(project)
            job = ProviderJob.create(
                self.profile, self.request, store=store, idempotency_key="sqlite-recovery"
            )
            job.prepare(**{key: value for key, value in preflight_args(idempotency_key="sqlite-recovery").items()
                           if key != "idempotency_key"})
            job.dispatch(lambda request, context: (_ for _ in ()).throw(TimeoutError("offline timeout")))
            self.assertEqual("remote_state_unknown", store.load(job.id)["state"])
            job_id = job.id
        finally:
            project.close()

        reopened = Project(temporary.name, "provider-env")
        self.addCleanup(reopened.close)
        store = ProjectReceiptStore(reopened)
        restored = ProviderJob.from_receipt(store.load(job_id), store=store)
        self.assertEqual("remote_state_unknown", restored.state)
        restored.reconcile(lambda receipt: terminal_result())
        self.assertEqual("complete", restored.state)
        self.assertEqual(0, restored.requests_replayed)
        self.assertEqual("complete", store.load(job_id)["state"])


class ManagedTransportTests(unittest.TestCase):
    def setUp(self):
        self.profile = make_profile(profile_id="managed_transport")
        self.route = RouteBinding.for_url(
            SECURE_BASE, connect_to="192.0.2.10", host_header="fixture.invalid"
        )
        self.request = TransportRequest(
            url=SECURE_BASE, route=self.route, method="GET",
            headers={"Authorization": "fixture-transport-secret", "X-Test": "yes"},
            identity_id="actor-fixture", scope_epoch=3,
        )
        self.transport = ManagedTransport(self.profile)

    def prepare(self, **changes):
        values = {
            "scope": [SECURE_BASE], "live_schema": SCHEMA,
            "namespace": NAMESPACE, "instance": INSTANCE,
            "idempotency_key": "transport-1", "lineage": {"job_id": "PJ-fixture", "run_id": "RUN-fixture"},
        }
        values.update(changes)
        return self.transport.prepare(self.request, **values)

    def test_explicit_route_signature_capture_redaction_and_capture_once(self):
        prepared = self.prepare()
        self.assertEqual("192.0.2.10", prepared.request.route.connect_to)
        self.assertEqual("fixture.invalid", prepared.request.route.sni)
        self.assertEqual("fixture.invalid", prepared.request.route.host_header)
        self.assertEqual(prepared.signature, request_signature(
            self.request, prepared.provider_context["request_signature"]
        ))
        calls = []

        def sender(request, context):
            calls.append(request)
            self.assertEqual("fixture-transport-secret", request.headers["authorization"])
            return {"status": 200, "headers": {"Content-Type": "text/plain"}, "body": b"fixture"}

        first = self.transport.capture(prepared, sender)
        second = self.transport.capture(prepared, sender)
        self.assertEqual(1, len(calls))
        self.assertEqual("captured", first["status"])
        self.assertTrue(second["idempotent_reuse"])
        self.assertEqual(0, second["requests_replayed"])
        self.assertEqual(0, first["system_mutations"])
        self.assertNotIn("fixture-transport-secret", canonical(first))
        self.assertEqual("[private field omitted]", first["request"]["headers"]["authorization"])

    def test_capture_requires_job_run_lineage_before_sender(self):
        prepared = self.prepare(lineage={})
        calls = []
        with self.assertRaises(EngineError) as caught:
            self.transport.capture(prepared, lambda request, context: calls.append(request))
        self.assertEqual("transport_lineage", caught.exception.code)
        self.assertEqual([], calls)

    def test_system_mutation_and_implicit_dns_routes_are_rejected(self):
        with self.assertRaises(EngineError) as caught:
            self.prepare(system_mutations=["hosts"])
        self.assertEqual("transport_system_mutation", caught.exception.code)
        self.assertRaises(EngineError, lambda: RouteBinding.for_url(
            SECURE_BASE, connect_to="resolver.fixture.invalid", host_header="fixture.invalid"
        ))
        self.assertRaises(EngineError, lambda: forbid_system_mutation("proxy"))

    def test_transport_response_byte_overflow_is_partial(self):
        prepared = self.prepare(byte_count=3)
        receipt = self.transport.capture(prepared, lambda request, context: {
            "status": 200, "body": b"four",
        })
        self.assertEqual("partial", receipt["status"])
        self.assertTrue(receipt["response"]["body_budget_exceeded"])
        self.assertEqual(3, receipt["response"]["byte_budget"])

    def test_query_and_redirect_values_cannot_bypass_transport_redaction(self):
        secret = "fixture-query-secret"
        request = TransportRequest(
            url=SECURE_BASE + "?token=" + secret, route=self.route,
            headers={"Authorization": secret},
        )
        transport = ManagedTransport(self.profile)
        prepared = transport.prepare(
            request, scope=[SECURE_BASE], live_schema=SCHEMA,
            namespace=NAMESPACE, instance=INSTANCE, idempotency_key="query-private",
            lineage={"job_id": "PJ-query", "run_id": "RUN-query"},
        )
        receipt = transport.capture(prepared, lambda current, context: {
            "status": 302, "body": b"", "redirect_url": SECURE_BASE + "next?token=" + secret,
        })
        self.assertNotIn(secret, canonical(receipt))
        self.assertNotIn(secret, canonical(prepared.public_dict()))

    def test_out_of_scope_redirect_is_an_observed_policy_block_not_transport_unknown(self):
        profile = make_profile(
            profile_id="managed_transport", redirect=RedirectPolicy(mode="revalidate", max_hops=1)
        )
        transport = ManagedTransport(profile)
        prepared = transport.prepare(
            self.request, scope=[SECURE_BASE], live_schema=SCHEMA,
            namespace=NAMESPACE, instance=INSTANCE, idempotency_key="redirect-block",
            lineage={"job_id": "PJ-redirect", "run_id": "RUN-redirect"},
        )
        receipt = transport.capture(prepared, lambda request, context: {
            "status": 302, "body": b"redirect observed",
            "redirect_url": "https://outside.invalid/private",
        })
        self.assertEqual("captured", receipt["status"])
        self.assertTrue(receipt["response"]["redirect_blocked"])
        self.assertEqual("out_of_scope", receipt["response"]["redirect_error"]["code"])
        self.assertNotEqual("remote_state_unknown", receipt["status"])

    def test_sender_failure_is_unknown_and_not_automatically_retried(self):
        prepared = self.prepare()
        calls = []

        def fail(request, context):
            calls.append(request)
            raise ConnectionError("offline fixture disconnect")

        first = self.transport.capture(prepared, fail)
        second = self.transport.capture(prepared, fail)
        self.assertEqual("remote_state_unknown", first["status"])
        self.assertTrue(first["remote_may_continue"])
        self.assertEqual(0, first["requests_replayed"])
        self.assertEqual(1, len(calls))
        self.assertEqual("remote_state_unknown", second["status"])


class DirectoryDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.profile = make_profile(profile_id="directory_discovery")
        self.plan = plan_directory_discovery(
            BASE, ["home", "login", "api"], profile=self.profile, scope=[BASE],
            namespace=NAMESPACE, instance=INSTANCE, idempotency_key="directory-1",
            live_schema=SCHEMA, catch_all_path="/__missing_fixture__",
        )

    def responses(self):
        html = "<html><head><title>Fixture SPA</title></head><body><div id='app'></div></body></html>"
        return {
            "GET /__missing_fixture__": {"status": 200, "body": html,
                                           "headers": {"content-type": "text/html; charset=utf-8"}},
            "GET /home": {"status": 200, "body": html,
                          "headers": {"content-type": "text/html"}},
            "GET /login": {"status": 200, "body": html.replace("Fixture SPA", "Fixture  SPA"),
                           "headers": {"content-type": "text/html"}},
            "GET /api": {"status": 200, "body": '{"ok":true}',
                         "headers": {"content-type": "application/json"}},
        }

    def test_preview_is_bounded_side_effect_free_and_apply_clusters_spa_fallback(self):
        preview = self.plan.preview()
        self.assertEqual("preview", preview["mode"])
        self.assertFalse(preview["executed"])
        self.assertEqual(0, preview["target_requests_sent"])
        self.assertEqual(4, preview["request_count"])
        self.assertEqual({"requests": 4, "bytes": 65536, "rate_per_second": 10,
                          "concurrency": 1, "duration_seconds": 1}, preview["budget"])
        self.assertEqual("catch_all", preview["requests"][0]["purpose"])
        result = self.plan.apply(self.responses(), {"exit_code": 0, "output": {"present": True, "complete": True}})
        self.assertEqual("complete", result["status"])
        self.assertTrue(result["results_complete"])
        self.assertEqual(["GET /api"], [row["source"]["request_key"] for row in result["candidates"]])
        self.assertTrue(all(row["status"] == "unverified" for row in result["candidates"]))
        fallback = next(row for row in result["clusters"] if row["classification"] == "spa_fallback")
        self.assertEqual({"GET /home", "GET /login"}, set(fallback["keys"]))
        self.assertFalse(result["absence_claim_allowed"])
        self.assertEqual(0, result["target_requests_sent"])

    def test_missing_catch_all_and_failed_items_keep_partial_denominator(self):
        responses = self.responses()
        del responses["GET /__missing_fixture__"]
        responses["GET /api"] = {"error": TimeoutError("offline")}
        result = apply_directory_discovery(self.plan, responses, {"exit_code": 0})
        self.assertEqual("partial", result["status"])
        self.assertFalse(result["results_complete"])
        self.assertEqual({"response_missing", "response_error"},
                         {row["code"] for row in result["failures"]})
        self.assertTrue(any(row["classification"] == "unclassified_missing_catch_all"
                            for row in result["records"] if row["request"]["path"] == "/home"))

    def test_nonzero_exit_with_json_and_unicode_error_is_partial_with_utf8_metadata(self):
        error = UnicodeEncodeError("gbk", "目录输出", 0, 1, "fixture codec failure")
        result = self.plan.apply(self.responses(), {
            "exit_code": 1, "failed_stage": "render", "error": error,
            "stderr": b"\xff", "output": {
                "present": True, "complete": True, "path": "recovery/results.json",
                "data": b'{"fixture":true}', "sha256": __import__("hashlib").sha256(b'{"fixture":true}').hexdigest(),
            },
        })
        self.assertEqual("partial", result["status"])
        self.assertEqual(1, result["exit_code"])
        self.assertFalse(result["results_complete"])
        self.assertEqual("render", result["execution"]["failed_stage"])
        self.assertEqual("recovery/results.json", result["execution"]["recoverable_output_path"])
        self.assertEqual("UnicodeEncodeError", result["execution"]["stderr"]["error_type"])
        self.assertEqual("gbk", result["execution"]["stderr"]["encoding"])
        self.assertFalse(result["execution"]["stderr"]["valid_utf8"])
        self.assertEqual("utf-8", result["metadata_encoding"])
        self.assertIn("provider_nonzero_exit", {row["code"] for row in result["failures"]})
        self.assertNotIn("目录输出", canonical(result))

    def test_discovery_response_bytes_cannot_exceed_frozen_budget(self):
        profile = make_profile(profile_id="directory_discovery", max_bytes=8)
        plan = plan_directory_discovery(
            BASE, ["home"], profile=profile, scope=[BASE], namespace=NAMESPACE,
            instance=INSTANCE, idempotency_key="byte-plan", live_schema=SCHEMA,
            catch_all_path="/missing",
        )
        result = plan.apply({
            "GET /missing": {"status": 404, "body": b"12345"},
            "GET /home": {"status": 200, "body": b"67890"},
        }, {"exit_code": 0})
        self.assertEqual("partial", result["status"])
        self.assertEqual(10, result["observed_bytes"])
        self.assertEqual(8, result["byte_budget"])
        self.assertIn("response_byte_budget_exceeded", {row["code"] for row in result["failures"]})

    def test_methods_scope_and_budget_are_checked_during_planning(self):
        self.assertRaises(EngineError, lambda: plan_directory_discovery(
            BASE, ["home"], profile=self.profile, scope=[BASE], methods=("POST",),
            namespace=NAMESPACE, instance=INSTANCE, idempotency_key="bad-method", live_schema=SCHEMA,
        ))
        small = make_profile(profile_id="directory_discovery", max_requests=1, max_wordlist=0)
        with self.assertRaises(EngineError) as caught:
            plan_directory_discovery(
                BASE, ["home"], profile=small, scope=[BASE], namespace=NAMESPACE,
                instance=INSTANCE, idempotency_key="small-budget", live_schema=SCHEMA,
            )
        self.assertEqual("provider_budget", caught.exception.code)
        with self.assertRaises(EngineError) as binding:
            plan_directory_discovery(
                BASE, ["home"], profile=self.profile, scope=[BASE], namespace=NAMESPACE,
                instance=INSTANCE, idempotency_key="binding-plan", live_schema=SCHEMA,
                arguments={"url": BASE + "different"},
            )
        self.assertEqual("discovery_plan_binding", binding.exception.code)

    def test_invalid_utf8_metadata_does_not_emit_original_bytes(self):
        metadata = utf8_error_metadata(data=b"\xff\xfe")
        self.assertFalse(metadata["valid_utf8"])
        self.assertEqual("UnicodeDecodeError", metadata["error_type"])
        normalized = normalize_tool_execution({"exit_code": 0, "stdout": b"\xff"})
        self.assertTrue(normalized["partial"])


class FakeClock:
    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value

    def sleep(self, seconds):
        self.value += seconds


class EnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.at = datetime.now(timezone.utc).replace(microsecond=0)
        self.secret = "fixture-openvpn-private-key"
        self.vault = PrivateProfileVault()
        self.profile = self.vault.import_profile(
            "client\n<key>" + self.secret + "</key>", profile_id_ref="fixture-profile"
        )
        self.binding = ExecutableBinding(
            path=r"C:\Program Files\OpenVPN\bin\openvpn-gui.exe",
            sha256="a" * 64, trusted=True, signer="fixture signer",
        )
        self.store = InMemoryEnvironmentStore()

    def evidence(self, kind, *, observed=True, expires=60, details=None):
        layer_details = {
            "process": {"running": True, "resident": True, "executable_sha256": "a" * 64},
            "tun": {"present": True, "address": "10.8.0.2"},
            "route": {"present": True, "target_networks": ["10.8.0.0/24"], "scope_unchanged": True},
            "protocol": {"observed": True, "authorized": True, "scope_epoch": 2,
                         "protocol": "https-fixture"},
        }[kind]
        if details is not None:
            layer_details.update(details)
        return ObservationEvidence(
            kind=kind, observed=observed, ref="EV-" + kind + "-fixture",
            observed_at=self.at.isoformat(),
            expires_at=(self.at + timedelta(seconds=expires)).isoformat(),
            details=layer_details,
        )

    def adapter(self, missing=()):
        observers = {
            kind: (lambda session, kind=kind: self.evidence(kind))
            for kind in ("process", "tun", "route", "protocol") if kind not in missing
        }
        return OpenVPNEnvironmentAdapter(self.vault, self.binding, observers, store=self.store)

    def ready_session(self):
        adapter = self.adapter()
        session = adapter.open_session(
            project_id="fixture", scope_epoch=2, profile_handle=self.profile["profile_handle"],
            required_routes=("10.8.0.0/24",), ttl_seconds=30,
        )
        adapter.connect(session, deadline_seconds=1, clock=FakeClock(), sleeper=lambda seconds: None)
        self.assertEqual("ready", session.state)
        return adapter, session

    def test_profile_import_is_idempotent_and_public_projection_hides_handle_and_content(self):
        adapter, session = self.ready_session()
        repeated = self.vault.import_profile(
            "client\n<key>" + self.secret + "</key>", profile_id_ref="fixture-profile"
        )
        self.assertTrue(repeated["reused"])
        self.assertEqual("ready", session.state)
        public = canonical(session.public_dict())
        self.assertNotIn(self.secret, public)
        self.assertNotIn(self.profile["profile_handle"], public)
        self.assertNotIn(self.binding.path, public)
        self.assertFalse(session.public_dict()["profile_handle_exposed"])
        restored = EnvironmentSession.from_document(self.store.load(session.id))
        self.assertEqual(session.id, restored.id)
        self.assertEqual("ready", restored.state)

    def test_each_missing_layer_prevents_ready_and_port_is_not_evidence(self):
        for missing in ("process", "tun", "route", "protocol"):
            with self.subTest(missing=missing):
                adapter = self.adapter(missing={missing})
                session = adapter.open_session(
                    project_id="fixture", scope_epoch=2,
                    profile_handle=self.profile["profile_handle"],
                    required_routes=("10.8.0.0/24",),
                )
                clock = FakeClock()
                adapter.connect(session, deadline_seconds=1, clock=clock, sleeper=clock.sleep)
                self.assertNotEqual("ready", session.state)
                self.assertIn(missing + "_evidence_missing_or_stale", session.verify(at=self.at)["unready_reasons"])
        with self.assertRaises(EngineError):
            OpenVPNEnvironmentAdapter(self.vault, self.binding, {"port": lambda session: {}})

    def test_process_route_and_protocol_semantics_are_checked_not_just_refs(self):
        for kind, details in (
            ("process", {"running": False}),
            ("tun", {"address": ""}),
            ("route", {"target_networks": []}),
            ("protocol", {"authorized": False}),
        ):
            with self.subTest(kind=kind):
                session = EnvironmentSession(
                    project_id="fixture", scope_epoch=2, executable_binding=self.binding,
                    profile_handle=self.profile["profile_handle"], profile_id_ref="fixture-profile",
                    profile_sha256=self.profile["profile_sha256"], state="connecting",
                )
                for layer in ("process", "tun", "route", "protocol"):
                    if layer == kind and kind == "protocol" and details.get("authorized") is False:
                        with self.assertRaises(EngineError):
                            session._record(self.evidence(layer, details=details))
                        continue
                    session._record(self.evidence(layer, details=details if layer == kind else None))
                self.assertNotEqual("ready", session.verify(at=self.at)["state"])

    def test_expiry_process_route_and_disconnect_invalidate_recipe_dependencies(self):
        adapter, session = self.ready_session()
        dependency = session.bind_recipe("RECIPE-fixture", at=self.at)
        self.assertEqual("ready", dependency["status"])
        session.verify(at=self.at + timedelta(seconds=31))
        self.assertEqual("degraded", session.state)
        expired = session.dependency_status("RECIPE-fixture", at=self.at + timedelta(seconds=31))
        self.assertEqual("preparation_required", expired["status"])
        generation = session.generation
        adapter.process_exited(session)
        self.assertGreater(session.generation, generation)
        self.assertEqual("preparation_required", session.dependency_status("RECIPE-fixture")["status"])
        adapter.route_disappeared(session)
        self.assertEqual("degraded", session.state)
        receipt = adapter.disconnect(session, lambda current: {"confirmed": True, "process_exited": True})
        self.assertTrue(receipt["confirmed"])
        self.assertFalse(receipt["profile_deleted"])
        self.assertEqual("disconnected", session.state)
        self.assertEqual("preparation_required", session.dependency_status("RECIPE-fixture")["status"])
        deleted = adapter.delete_profile(session)
        self.assertTrue(deleted["deleted"])
        self.assertNotIn(self.profile["profile_handle"], canonical(deleted))

    def test_unconfirmed_disconnect_does_not_authorize_profile_deletion(self):
        adapter, session = self.ready_session()
        session.bind_recipe("RECIPE-fixture", at=self.at)
        receipt = adapter.disconnect(session, lambda current: {"confirmed": False, "process_exited": False})
        self.assertFalse(receipt["confirmed"])
        self.assertEqual("unknown", session.state)
        self.assertEqual("preparation_required", session.dependency_status("RECIPE-fixture")["status"])
        with self.assertRaises(EngineError):
            adapter.delete_profile(session)


class ReachabilityTests(unittest.TestCase):
    def observation(self, path, outcome, status=None, ref=None):
        return ReachabilityObservation(
            path_id=path, outcome=outcome, status=status,
            evidence_ref=ref or "EV-" + path + "-" + outcome,
            observed_at="2026-11-29T00:00:00+00:00", route_ref="route-" + path,
        )

    def test_two_path_tls_failure_then_success_preserves_history_and_forbids_outage_claim(self):
        tracker = ReachabilityTracker(SECURE_BASE)
        self.assertEqual("unknown", tracker.state.value)
        first = tracker.record(self.observation("resolver-a-edge-a", "tls_failed"))
        self.assertEqual("partial_path_failed", first["state"])
        self.assertFalse(first["site_offline_supported"])
        tracker.assert_claim("resolver-a-edge-a TLS handshake failed")
        with self.assertRaises(EngineError) as caught:
            tracker.assert_claim("站点已下线")
        self.assertEqual("reachability_overclaim", caught.exception.code)

        second = tracker.record(self.observation("resolver-b-edge-b", "http_observed", 200))
        self.assertEqual("reachable_on_alternate_path", second["state"])
        self.assertTrue(second["alternate_path_observed"])
        third = tracker.record(self.observation("resolver-b-edge-b", "application_observed", 200))
        self.assertEqual("application_observed", third["state"])
        self.assertEqual(3, third["observation_count"])
        path_a = next(row for row in third["paths"] if row["path_id"] == "resolver-a-edge-a")
        self.assertEqual("tls_failed", path_a["latest_outcome"])
        self.assertTrue(third["historical_failures_preserved"])
        tracker.record(self.observation("resolver-c-edge-c", "browser_failed"))
        self.assertEqual(ReachabilityState.APPLICATION_OBSERVED, tracker.state)
        self.assertFalse(tracker.summary()["no_application_supported"])

    def test_functional_assessment_and_duplicate_observation_are_deterministic(self):
        item = self.observation("single-path", "dns_failed")
        result = assess_reachability([item, item], target=SECURE_BASE)
        self.assertEqual("partial_path_failed", result["state"])
        self.assertEqual(1, result["observation_count"])
        self.assertFalse(result["site_offline"])
        self.assertEqual(["single-path"], result["failed_paths"])


if __name__ == "__main__":
    unittest.main()
