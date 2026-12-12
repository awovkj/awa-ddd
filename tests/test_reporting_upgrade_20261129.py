"""Regression fixtures for the 2026-11-29 reporting-quality upgrade."""
from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import v2_fixtures as fx
from awa_ddd.domain import finding_chain
from awa_ddd.domain.repository import Repository
matrix_module = importlib.import_module("awa_ddd.reporting.matrix")
from awa_ddd.reporting.claim_lint import (
    classify_finding,
    lint_claims,
    lint_findings,
    lint_report,
)
from awa_ddd.store import EngineError


def _proof(identity, finding, accepted, *, mode="reviewed"):
    evidence_id = "E-" + identity
    return {
        "id": identity,
        "kind": "proof",
        "campaign_id": finding["campaign_id"],
        "hypothesis_id": finding["hypothesis_id"],
        "run_id": "RUN-" + identity,
        "review_id": "REV-" + identity if mode == "reviewed" else None,
        "mode": mode,
        "decision": "accepted",
        "proof_scope": {"accepted": list(accepted), "not_proven": ["untested impact"]},
        "material": {
            "evidence_ids": [evidence_id],
            "digests": {evidence_id: "a" * 64},
        },
        "receipt_hash": "b" * 64,
    }


def _finding(identity, title, accepted, *, mode="reviewed", severity="low",
             category="Business", current=True, classification=None):
    row = {
        "id": "FND-" + identity,
        "campaign_id": "CAM-REPORT",
        "hypothesis_id": "HYP-" + identity,
        "proof_receipt_id": "PRC-" + identity,
        "proof_scope": accepted[0],
        "mode": mode,
        "status": "machine_confirmed" if mode == "machine" else "reviewed_confirmed",
        "current": current,
        "title": title,
        "category": category,
        "severity": severity,
        "impact": "Only the recorded synthetic impact.",
        "remediation": "Keep the bounded control.",
        "evidence_ids": ["E-PRC-" + identity],
        "limitations": ["Only the tested fixture and values are covered."],
        "unexecuted_preconditions": [],
    }
    if classification:
        row["finding_class"] = classification
    return row


class ClaimLintTests(unittest.TestCase):
    def test_absolute_claims_need_exact_current_material_and_scope(self):
        absolute = [
            "站点已下线", "目标完全安全", "扫描后无漏洞", "全站均受影响",
            "已证明不存在该风险", "第三方 CNAME 可被接管", "dangling CNAME",
        ]
        for claim in absolute:
            with self.subTest(claim=claim):
                result = lint_claims([claim])
                self.assertFalse(result["ok"])
                self.assertEqual(
                    "unsupported_absolute_claim", result["errors"][0]["code"])
        finding = _finding(
            "takeover", "第三方 CNAME 子域接管", ["subdomain_takeover"],
            severity="high", category="Subdomain Takeover")
        proof = _proof("PRC-takeover", finding, ["subdomain_takeover"])
        self.assertTrue(lint_claims(
            [finding["title"]], proof=proof,
            evidence_complete=True)["ok"])
        self.assertTrue(lint_findings([finding], [proof])["ok"])
        live_cname = _finding(
            "cname", "第三方 CNAME 子域接管", ["third_party_cname"],
            category="Subdomain Takeover")
        live_proof = _proof("PRC-cname", live_cname, ["third_party_cname"])
        self.assertFalse(lint_findings([live_cname], [live_proof])["ok"])

    def test_guarded_methodology_and_dual_path_facts_are_not_absolute_claims(self):
        text = (
            "路径 A TLS handshake failure；路径 B 返回 200。"
            "不能外推为全站结论；未证明接管；扫描未识别只保留观察。"
        )
        self.assertTrue(lint_claims([text])["ok"], text)
        self.assertFalse(lint_claims(["双路径失败后站点已下线"])["ok"])
        dual_path = classify_finding({
            "kind": "reachability", "state": "reachable_on_alternate_path",
            "paths": [
                {"path_id": "a", "failed": True},
                {"path_id": "b", "reachable": True, "latest_status": 200},
            ],
        })
        self.assertEqual("observation", dual_path["finding_class"])
        self.assertEqual("info", dual_path["severity_cap"])
        failed_paths = classify_finding({
            "kind": "reachability", "state": "partial_path_failed",
            "paths": [{"path_id": "a", "failed": True}],
        })
        self.assertEqual("operational_issue", failed_paths["finding_class"])

    def test_special_signals_are_layered_and_severity_capped(self):
        cases = [
            (_finding("cname-live", "第三方 CNAME 正常解析", ["third_party_cname"]),
             ["third_party_cname"], "observation", "info"),
            (_finding("public", "公开模式 userRequired:false 可取得会话", ["public_session"]),
             ["public_session"], "observation", "info"),
            (_finding("acao", "ACAO:* 跨源响应", ["acao_wildcard"]),
             ["acao_wildcard"], "observation", "info"),
            (_finding("headers", "缺少 CSP/HSTS/XFO 安全响应头", ["missing_security_headers"]),
             ["missing_security_headers"], "hardening", "low"),
            (_finding("spa", "目录扫描 SPA fallback，扫描未识别", ["scanner_no_result"]),
             ["scanner_no_result"], "observation", "info"),
        ]
        for finding, accepted, expected_class, expected_cap in cases:
            with self.subTest(expected_class=expected_class, title=finding["title"]):
                proof = _proof(finding["proof_receipt_id"], finding, accepted)
                classified = classify_finding(finding, proof)
                self.assertEqual(expected_class, classified["finding_class"])
                self.assertEqual(expected_cap, classified["severity_cap"])
                self.assertFalse(classified["proof_scope_expanded"])
        upload = _finding(
            "upload", "公开模式实际上传影响", ["file_upload_impact"],
            severity="high", category="File Upload")
        upload_proof = _proof("PRC-upload", upload, ["file_upload_impact"])
        self.assertEqual("vulnerability", classify_finding(upload, upload_proof)["finding_class"])
        cors = _finding(
            "cors-private", "ACAO 私有数据跨源读取", ["cross_origin_private_data_read"],
            category="CORS")
        cors_proof = _proof("PRC-cors-private", cors, ["cross_origin_private_data_read"])
        self.assertEqual("vulnerability", classify_finding(cors, cors_proof)["finding_class"])

        excessive = _finding(
            "acao-high", "ACAO:*", ["acao_wildcard"], severity="high", category="CORS")
        excessive_proof = _proof("PRC-acao-high", excessive, ["acao_wildcard"])
        result = lint_findings([excessive], [excessive_proof])
        self.assertIn(
            "severity_cap_exceeded",
            {error["code"] for error in result["errors"]},
        )
        declared = _finding(
            "declared-cap", "有界输入提取", ["bounded_input_extraction"],
            severity="critical")
        declared["severity_cap"] = "medium"
        declared_proof = _proof(
            "PRC-declared-cap", declared, ["bounded_input_extraction"])
        result = lint_findings([declared], [declared_proof])
        self.assertIn(
            "severity_cap_exceeded",
            {error["code"] for error in result["errors"]},
        )

    def test_weak_proof_scopes_cannot_become_vulnerabilities(self):
        for scope in ("semantic_refutation", "parser_identification", "other"):
            with self.subTest(scope=scope):
                finding = _finding(
                    scope, "Weak proof remains an observation", [scope],
                    severity="info")
                proof = _proof(finding["proof_receipt_id"], finding, [scope])
                public = matrix_module._finding_public(finding, proof)
                self.assertEqual("observation", public["finding_class"])
                self.assertEqual("info", public["effective_severity_cap"])
                self.assertEqual(
                    ["impact_specific_evidence"], public["required_proof"])

        observations = ["fingerprint", "parser_identification"]
        combined = _finding("combined", "Recorded signals", observations, severity="high")
        proof = _proof(combined["proof_receipt_id"], combined, observations)
        public = matrix_module._finding_public(combined, proof)
        self.assertEqual("observation", public["finding_class"])
        self.assertEqual("info", public["effective_severity_cap"])
        self.assertIn("severity_cap_exceeded", {
            error["code"] for error in lint_findings([combined], [proof])["errors"]
        })

        mixed = _finding(
            "mixed", "Authorization impact with semantic context",
            ["semantic_refutation", "authorization_boundary"])
        mixed_proof = _proof(
            mixed["proof_receipt_id"], mixed,
            ["semantic_refutation", "authorization_boundary"])
        self.assertEqual(
            "vulnerability", classify_finding(mixed, mixed_proof)["finding_class"])

        excessive = _finding(
            "weak-high", "Weak parser observation", ["parser_identification"],
            severity="high")
        excessive_proof = _proof(
            excessive["proof_receipt_id"], excessive, ["parser_identification"])
        self.assertIn(
            "severity_cap_exceeded",
            {error["code"] for error in lint_findings(
                [excessive], [excessive_proof])["errors"]},
        )


class FindingChainTests(unittest.TestCase):
    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.addCleanup(self.temporary.cleanup)
        self.project = fx.project(self.root)
        self.addCleanup(self.project.close)
        self.repository = Repository(self.project)
        self.campaign_id = "CAM-REPORT"
        self.findings = []
        self.proofs = []
        for index in (1, 2):
            identity = "chain-" + str(index)
            finding = _finding(
                identity, "有界业务证明 " + str(index),
                ["bounded_business_impact_" + str(index)], mode="machine")
            proof = _proof(
                finding["proof_receipt_id"], finding,
                ["bounded_business_impact_" + str(index)], mode="machine")
            self.repository.add("finding", finding, immutable=False)
            self.repository.add("proof_receipt", proof)
            self.findings.append(finding)
            self.proofs.append(proof)

    def _chain(self):
        with patch.object(
                finding_chain, "evaluate_receipt",
                return_value={"current": True, "reason": "fixture current"}):
            return finding_chain.new_finding_chain(
                self.project,
                campaign_id=self.campaign_id,
                status="machine_confirmed",
                nodes=[{
                    "finding_id": finding["id"],
                    "proof_receipt_id": finding["proof_receipt_id"],
                } for finding in self.findings],
                edges=[{
                    "from": self.findings[0]["id"], "to": self.findings[1]["id"],
                    "relation": "enables",
                    "evidence_ids": [self.findings[0]["evidence_ids"][0]],
                }],
                created_at="2026-11-29T00:00:00+00:00",
            )

    def test_only_current_nodes_confirm_and_any_failure_invalidates_chain(self):
        chain = self._chain()
        self.assertEqual("machine_confirmed", chain["status"])
        self.assertFalse(finding_chain.public_view(chain)["proof_scope_expanded"])
        withdrawn = dict(self.findings[0])
        withdrawn["current"] = False
        withdrawn["status"] = "withdrawn"
        self.repository.save("finding", withdrawn)
        evaluated = finding_chain.evaluate_finding_chain(self.project, chain)
        self.assertFalse(evaluated["current"])
        self.assertEqual("invalidated", evaluated["status"])
        self.assertFalse(evaluated["nodes"][0]["current"])
        self.assertTrue(evaluated["independent_reproduction_required"])

    def test_expired_proof_tampered_source_and_borrowed_assurance_do_not_confirm(self):
        chain = self._chain()
        with patch.object(
                finding_chain, "evaluate_receipt",
                return_value={"current": False, "reason": "expired"}):
            evaluated = finding_chain.evaluate_finding_chain(self.project, chain)
        self.assertFalse(evaluated["current"])
        self.assertEqual("expired", evaluated["nodes"][0]["reason"].split(": ")[-1])
        tampered = dict(chain)
        tampered["nodes"] = [dict(row) for row in chain["nodes"]]
        tampered["nodes"][0]["proof_receipt_id"] = "PRC-OTHER"
        self.assertFalse(finding_chain.evaluate_finding_chain(
            self.project, tampered)["current"])
        with self.assertRaises(EngineError):
            finding_chain.new_finding_chain(
                campaign_id=self.campaign_id, status="machine_confirmed",
                nodes=[{
                    "finding_id": self.findings[0]["id"],
                    "proof_receipt_id": self.findings[0]["proof_receipt_id"],
                }],
                edges=[], findings=[{**self.findings[0], "mode": "reviewed"}],
                proof_receipts=[{**self.proofs[0], "mode": "reviewed", "current": True}],
            )

    def test_chain_exposes_only_per_node_scopes(self):
        chain = self._chain()
        evaluated = finding_chain.evaluate_finding_chain(self.project, chain)
        # Real receipts still require real dependency verification; patch only
        # this final projection read to isolate the no-scope-union invariant.
        with patch.object(
                finding_chain, "evaluate_receipt",
                return_value={"current": True, "reason": "fixture current"}):
            evaluated = finding_chain.evaluate_finding_chain(self.project, chain)
        self.assertTrue(evaluated["current"])
        self.assertFalse(evaluated["proof_scope_expanded"])
        self.assertNotIn("proof_scope", evaluated)
        self.assertEqual(
            [["bounded_business_impact_1"], ["bounded_business_impact_2"]],
            [row["proof_scope"] for row in evaluated["nodes"]],
        )


class MatrixUpgradeTests(unittest.TestCase):
    def setUp(self):
        self.temporary, self.root = fx.workspace()
        self.addCleanup(self.temporary.cleanup)
        project = fx.project(self.root)
        fx.register(
            project, "http://fixture.invalid/render", "GET", "public",
            [{
                "name": "label", "location": "query", "selector": "label",
                "consumer": "template_engine", "test_families": ["template_injection"],
            }],
        )
        project.close()
        self.campaign_id = fx.start(self.root)["campaign"]["id"]

    def _build(self, profile="full", stage="draft"):
        project = fx.project(self.root)
        try:
            return matrix_module.build_v2_report(
                project, self.root / ("out-" + profile + "-" + stage),
                stage=stage, campaign_id=self.campaign_id, profile=profile)
        finally:
            project.close()

    def test_full_executive_both_and_repro_contract_is_exact(self):
        expected = {
            "full": {"report.md", "matrix.json", "manifest.json"},
            "technical": {"report.md", "matrix.json", "manifest.json"},
            "executive": {"report.md", "matrix.json", "manifest.json"},
            "both": {"report.md", "executive.md", "matrix.json", "manifest.json"},
        }
        for profile, file_set in expected.items():
            with self.subTest(profile=profile):
                result = self._build(profile)
                folder = Path(result["report"]).parent
                actual = {
                    path.name for path in folder.iterdir() if path.is_file()
                }
                self.assertEqual(file_set, actual)
                self.assertEqual(sorted(file_set), result["file_set"])
                manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(profile, manifest["profile"])
                self.assertEqual(sorted(file_set), manifest["file_set"])
                self.assertEqual(result["snapshot_digest"], manifest["snapshot_digest"])
                self.assertTrue(result["claim_lint"]["ok"])
                self.assertEqual("passed", result["claim_lint"]["status"])
                if profile == "executive":
                    self.assertIn("执行摘要", Path(result["report"]).read_text(encoding="utf-8"))
                    self.assertIsNone(result["executive"])
                if profile == "both":
                    self.assertIn("执行摘要", Path(result["executive"]).read_text(encoding="utf-8"))
                    self.assertIn("多维覆盖矩阵", Path(result["report"]).read_text(encoding="utf-8"))
        with self.assertRaises(EngineError) as caught:
            self._build("repro")
        self.assertEqual("v2_report_stage", caught.exception.code)
        self.assertEqual("repro", caught.exception.details["unsupported_profile"])
        self.assertFalse(caught.exception.details["artifacts_written"])
        self.assertFalse((self.root / "out-repro-draft").exists())

    def test_draft_and_final_rendered_absolute_claims_fail_before_publication(self):
        for stage in ("draft", "final"):
            with self.subTest(stage=stage):
                project = fx.project(self.root)
                output = self.root / ("claim-" + stage)
                try:
                    original = matrix_module._snapshot(project, self.campaign_id)
                    campaign, result, continuation, bounded_ids, findings = original
                    if stage == "final":
                        decision = dict(continuation["completion_decision"])
                        decision.update(
                            can_finalize=True, can_claim_complete=True,
                            finalized=True, checkpoint_current=True)
                        continuation = dict(continuation)
                        continuation["completion_decision"] = decision
                        campaign = dict(campaign)
                        campaign["state"] = "completed"
                        campaign["delivery"] = {
                            "exhausted_authority": True,
                            "completion_decision_id": decision["id"],
                            "checkpoint_id": continuation.get("checkpoint_id"),
                        }
                    with patch.object(
                            matrix_module, "_snapshot",
                            return_value=(campaign, result, continuation, bounded_ids, findings)), \
                            patch.object(
                                matrix_module, "_require_completed_campaign_delivery"), \
                            patch.object(matrix_module, "_render", return_value="站点已下线"):
                        with self.assertRaises(EngineError) as caught:
                            matrix_module.build_v2_report(
                                project, output, stage=stage,
                                campaign_id=self.campaign_id, profile="full")
                    self.assertEqual("v2_report_claim", caught.exception.code)
                    self.assertFalse(output.exists())
                finally:
                    project.close()

    def test_provider_partial_artifacts_exclusions_and_acknowledged_blocker_are_visible(self):
        project = fx.project(self.root)
        try:
            repository = Repository(project)
            campaign = repository.get("campaign", self.campaign_id)
            campaign["engagement_directive"] = {
                "id": "DIR-UPLOAD", "excluded_families": ["file_upload"],
            }
            repository.save("campaign", campaign)
            repository.add("gap", {
                "id": "GAP-ACK", "campaign_id": self.campaign_id,
                "kind": "capability", "scope": "directory_scan",
                "status": "blocked_acknowledged", "reason": "Provider prerequisite acknowledged",
                "detail": {"source_digest": "c" * 64},
            }, immutable=False)
            artifact = project.base / "provider" / "directory.json"
            artifact.parent.mkdir(parents=True, exist_ok=True)
            artifact.write_text('{"partial": true}', encoding="utf-8")
            project.put("run", {
                "id": "RUN-PARTIAL", "kind": "external_tool",
                "adapter": "directory_scan", "campaign_id": self.campaign_id,
                "status": "failed", "exit_code": 1, "error_code": "UnicodeEncodeError",
                "stderr": "final print failed", "failed_stage": "final_print",
                "artifact_path": artifact.relative_to(project.base).as_posix(),
                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                "results_complete": False,
            }, create_only=True)
            data = matrix_module.matrix(project, {"campaign_id": self.campaign_id})
            self.assertEqual(1, data["excluded_by_directive_count"])
            self.assertEqual("file_upload", data["excluded_by_directive"][0]["scope"])
            self.assertEqual(1, data["engagement"]["blocked_acknowledged"])
            self.assertFalse(data["engagement"]["completion_gate_changed"])
            provider = data["provider_terminal"]
            self.assertEqual(1, provider["partial"])
            self.assertEqual(1, provider["nonzero_exit"])
            self.assertEqual(1, provider["stderr_present"])
            run = provider["runs"][0]
            self.assertEqual("final_print", run["failed_stage"])
            self.assertEqual("incomplete", run["artifact_integrity"]["status"])
            self.assertTrue(run["recoverable_output_available"])
            self.assertFalse(run["usable_as_negative_proof"])
            rendered = matrix_module._render(
                project, campaign, {
                    **data, "unplanned_family_count": 0,
                    "unregistered_route_count": 0,
                })
            self.assertIn("excluded_by_directive=1", rendered)
            self.assertIn("partial=1", rendered)
            self.assertIn("analyst_review=0", rendered)
            self.assertIn("runtime_verified=0", rendered)
            self.assertTrue(lint_report(rendered, stage="draft")["ok"])
            # A digest mismatch is partial even when the provider said succeeded.
            artifact.write_text("changed", encoding="utf-8")
            changed = matrix_module.matrix(project, {"campaign_id": self.campaign_id})
            self.assertIn(
                "evidence_changed",
                changed["provider_terminal"]["runs"][0]["artifact_integrity"]["issues"],
            )
        finally:
            project.close()

    def test_real_provider_job_receipt_projects_partial_and_receipt_integrity(self):
        from awa_ddd.execution.provider_job import ProviderJob, ProjectReceiptStore
        from test_provider_environment_20261129 import (
            BASE, make_profile, preflight_args, terminal_result,
        )

        project = fx.project(self.root)
        try:
            store = ProjectReceiptStore(project)
            request = {
                "url": BASE, "method": "GET", "campaign_id": self.campaign_id,
            }
            job = ProviderJob.create(
                make_profile(), request, store=store,
                idempotency_key="reporting-partial-job",
            )
            job.prepare(**{
                key: value for key, value in preflight_args(
                    idempotency_key="reporting-partial-job").items()
                if key != "idempotency_key"
            })
            job.dispatch(lambda current, context: terminal_result(
                rows=[{"url": BASE + "one", "status": 200}],
                reported_count=2, returned_count=1, unretrieved_count=1,
                cursor_complete=False, truncated=True,
            ))
            self.assertEqual("incomplete", job.state)
            data = matrix_module.matrix(project, {"campaign_id": self.campaign_id})
            provider = data["provider_terminal"]
            self.assertEqual(1, provider["partial"])
            run = provider["runs"][0]
            self.assertEqual("fixture", run["adapter"])
            self.assertEqual("partial", run["report_status"])
            self.assertEqual(0, run["requests_replayed"])
            self.assertTrue(run["artifact_integrity"]["receipt_digest_verified"])
            self.assertIn(
                "provider_result_receipt_incomplete",
                run["artifact_integrity"]["issues"],
            )
        finally:
            project.close()

    def test_only_latest_valid_directive_revision_controls_exclusions(self):
        from awa_ddd.engagement import new_directive, revise_directive

        project = fx.project(self.root)
        try:
            first = new_directive(
                project_id=project.project_id, scope=["fixture.invalid"],
                excluded_families=["file_upload"], revision=1)
            second = revise_directive(
                first, expected_revision=1, excluded_families=[],
                change_reason="User re-enabled the bounded upload fixture")
            project.put("engagement_directive", first, create_only=True)
            project.put("engagement_directive", second, create_only=True)
            data = matrix_module.matrix(project, {"campaign_id": self.campaign_id})
            self.assertEqual(0, data["excluded_by_directive_count"])
            self.assertEqual(2, data["engagement"]["directive"]["revision"])
            self.assertEqual(second["digest"], data["engagement"]["directive"]["digest"])
            tampered = dict(second)
            tampered["excluded_families"] = ["file_upload"]
            project.put("engagement_directive", tampered)
            with self.assertRaises(EngineError) as caught:
                matrix_module.matrix(project, {"campaign_id": self.campaign_id})
            self.assertEqual("revision_conflict", caught.exception.code)
        finally:
            project.close()

    def test_assurance_counts_and_claim_snapshot_share_the_same_projection(self):
        project = fx.project(self.root)
        try:
            campaign, result, continuation, bounded_ids, _ = matrix_module._snapshot(
                project, self.campaign_id)
            findings = []
            proofs = {}
            for index in range(5):
                finding = _finding(
                    "summary-" + str(index), "人工复核业务影响 " + str(index),
                    ["reviewed_business_impact"], mode="reviewed")
                proof = _proof(
                    finding["proof_receipt_id"], finding,
                    ["reviewed_business_impact"], mode="reviewed")
                findings.append(finding)
                proofs[proof["id"]] = proof
            result["_current_findings"] = findings
            result["_current_proof_receipts"] = proofs
            public_findings = [
                matrix_module._finding_public(row, proofs[row["proof_receipt_id"]])
                for row in findings
            ]
            data = matrix_module._matrix_payload(
                campaign, result, continuation, bounded_ids, public_findings)
            self.assertEqual(5, data["finding_summary"]["current_total"])
            self.assertEqual(5, data["finding_summary"]["analyst_review"])
            self.assertEqual(0, data["finding_summary"]["runtime_verified"])
            self.assertEqual(data["snapshot_digest"], data["claim_lint"]["snapshot_digest"])
            text = matrix_module._render_executive(project, campaign, data)
            self.assertIn("analyst_review=5", text)
            self.assertIn("runtime_verified=0", text)
            self.assertTrue(lint_report(
                text, findings=findings, proofs=proofs, stage="draft")["ok"])
        finally:
            project.close()


if __name__ == "__main__":
    unittest.main()
