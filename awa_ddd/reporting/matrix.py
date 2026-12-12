"""2.0 multi-dimensional report and matrix export (Chinese, evidence-backed)."""
from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from pathlib import Path

from ..domain.common import digest, stable_id
from ..domain.finding_chain import (
    evaluate_finding_chain,
    public_view as finding_chain_public_view,
)
from ..domain.receipt import current_receipts
from ..domain.repository import Repository
from ..planning import coverage
from ..planning import campaign as campaign_planning
from ..outbound_policy import host_egress_status
from ..report_privacy import PRIVACY_RULE_VERSION
from ..store import EngineError, canonical, contained
from .claim_lint import (
    classify_finding,
    lint_findings,
    lint_report,
    require_claim_lint,
)
from ..reporting_legacy import (
    _report_redaction_selftest,
    publish_report_batch,
    safe_metadata,
    safe_text,
)


def _campaign(project, campaign_id=None):
    repository = Repository(project)
    if campaign_id:
        return repository.get("campaign", campaign_id)
    rows = [row for row in repository.list("campaign", limit=None)[0] if row.get("state") == "active"]
    if not rows:
        raise EngineError("v2_campaign_missing", "No active campaign; start a campaign first")
    return rows[-1]


def _finding_public(row, proof=None):
    public = {
        key: row.get(key)
        for key in (
            "id", "campaign_id", "hypothesis_id", "run_id", "review_id",
            "proof_receipt_id", "review_proof_receipt_id", "title", "mode",
            "severity", "category", "status", "current", "confirmed_scope",
            "proof_scope", "reviewer_assurance", "machine_proof", "impact",
            "remediation", "evidence_ids", "limitations", "design_intent",
            "actual_impact", "unexecuted_preconditions", "severity_cap",
        )
        if key in row
    }
    classification = classify_finding(row, proof)
    public.update({
        "finding_class": classification["finding_class"],
        "classification": classification["finding_class"],
        "effective_severity_cap": classification["severity_cap"],
        "classification_rationale": classification["rationale"],
        "required_proof": classification["required_proof"],
        "not_proven": list(((proof or {}).get("proof_scope") or {}).get("not_proven") or []),
        "proof_scope_expanded": False,
        "assurance": (
            "runtime_verified" if row.get("mode") == "machine"
            else "analyst_review"
        ),
    })
    material = (proof or {}).get("material") or {}
    digests = material.get("digests") or {}
    evidence_ids = row.get("evidence_ids") or []
    public["proof_material_complete"] = bool(
        proof and proof.get("decision") == "accepted"
        and evidence_ids
        and set(evidence_ids).issubset(set(material.get("evidence_ids") or []))
        and all(
            isinstance(digests.get(identity), str)
            and len(digests[identity]) == 64
            for identity in evidence_ids
        )
    )
    return public


def _artifact_summary(project, row):
    """Verify declared local Provider artifacts without exporting their bytes."""
    artifacts = []
    if row.get("artifact_path") and row.get("sha256"):
        artifacts.append(row)
    for item in row.get("artifacts") or []:
        if isinstance(item, dict) and item.get("artifact_path") and item.get("sha256"):
            artifacts.append(item)
    checked = 0
    issues = []
    for item in artifacts[:100]:
        try:
            path = contained(
                project.base / item["artifact_path"], project.base)
            if not path.is_file() or path.stat().st_size > 12 * 1024 * 1024:
                raise EngineError(
                    "evidence_missing", "Provider artifact is missing or too large")
            if hashlib.sha256(path.read_bytes()).hexdigest() != item["sha256"]:
                raise EngineError(
                    "evidence_changed", "Provider artifact digest does not match")
            checked += 1
        except (EngineError, OSError) as exc:
            issues.append(getattr(exc, "code", "artifact_unreadable"))
    explicit = row.get("artifact_integrity")
    if isinstance(explicit, dict):
        for issue in explicit.get("issues") or []:
            if isinstance(issue, str):
                issues.append(issue)
        if explicit.get("complete") is False or explicit.get("status") in {
                "partial", "incomplete", "invalid", "missing", "changed"}:
            issues.append("provider_declared_artifact_incomplete")
    if row.get("artifact_complete") is False \
            or row.get("artifacts_complete") is False \
            or row.get("results_complete") is False:
        issues.append("provider_declared_output_incomplete")
    return {
        "status": "complete" if not issues else "incomplete",
        "declared": len(artifacts),
        "verified": checked,
        "issues": sorted(set(issues)),
        "bytes_exported": False,
    }


def _provider_terminal_summary(project, campaign_id, operation_ids):
    rows = []
    for row in project.list("run"):
        if row.get("kind") != "external_tool" and not row.get("adapter"):
            continue
        owned = row.get("campaign_id") == campaign_id
        unbound_but_linked = not row.get("campaign_id") \
            and row.get("operation_id") in operation_ids
        if owned or unbound_but_linked:
            rows.append(row)
    # Future ProviderJob records use the same summary even before an adapter is
    # connected to the V2 repository facade.
    for row in project.list("provider_job"):
        request = row.get("request") if isinstance(row.get("request"), dict) else {}
        owned = row.get("campaign_id") == campaign_id \
            or request.get("campaign_id") == campaign_id
        operation_id = row.get("operation_id") or request.get("operation_id")
        unbound_but_linked = not row.get("campaign_id") \
            and not request.get("campaign_id") and operation_id in operation_ids
        if owned or unbound_but_linked:
            rows.append(row)
    summaries = []
    counts = Counter()
    for row in rows[-200:]:
        artifacts = _artifact_summary(project, row)
        result_receipt = row.get("result_receipt") \
            if isinstance(row.get("result_receipt"), dict) else {}
        if result_receipt.get("results_complete") is False:
            artifacts["status"] = "incomplete"
            artifacts["issues"] = sorted(set(
                artifacts["issues"] + ["provider_result_receipt_incomplete"]))
        if row.get("schema") == "awa-provider-job/v1":
            from ..execution.provider_job import ProviderJob

            try:
                ProviderJob.from_receipt(row)
                artifacts["receipt_digest_verified"] = True
            except EngineError as exc:
                artifacts["status"] = "incomplete"
                artifacts["receipt_digest_verified"] = False
                artifacts["issues"] = sorted(set(
                    artifacts["issues"] + [exc.code]))
        exit_code = row.get("exit_code")
        diagnostic = row.get("diagnostic") if isinstance(row.get("diagnostic"), dict) else {}
        error = row.get("error") if isinstance(row.get("error"), dict) else {}
        stderr = row.get("stderr_excerpt") or row.get("stderr") \
            or diagnostic.get("stderr")
        stderr_present = bool(stderr or row.get("stderr_path"))
        status = row.get("status") or row.get("state") or "unknown"
        if (type(exit_code) is int and exit_code != 0) \
                or status in {"partial", "failed", "interrupted", "cancelled", "incomplete"} \
                or artifacts["status"] != "complete":
            report_status = "partial"
        elif status in {"running", "pending", "dispatched", "unknown"}:
            report_status = "incomplete"
        elif status in {"succeeded", "completed", "complete"} and exit_code in {None, 0}:
            report_status = "succeeded"
        else:
            report_status = "incomplete"
        counts[report_status] += 1
        summaries.append({
            "id": row.get("id"),
            "adapter": row.get("adapter") or row.get("provider")
            or (row.get("profile") or {}).get("provider"),
            "status": status,
            "report_status": report_status,
            "exit_code": exit_code,
            "error_code": row.get("error_code") or error.get("type"),
            "failed_stage": row.get("failed_stage") or diagnostic.get("failed_stage")
            or error.get("stage"),
            "remote_state_unknown": row.get("remote_state_unknown", False),
            "requests_replayed": row.get("requests_replayed", 0),
            "stderr_present": stderr_present,
            "stderr_excerpt": safe_text(str(stderr), 1200) if stderr else None,
            "artifact_integrity": artifacts,
            "recoverable_output_available": bool(
                row.get("artifact_path") or row.get("recoverable_output_path")
                or result_receipt.get("artifact_ref") or artifacts["declared"]
            ),
            "usable_as_negative_proof": False,
        })
    return {
        "total": len(rows),
        "shown": len(summaries),
        "succeeded": counts["succeeded"],
        "partial": counts["partial"],
        "incomplete": counts["incomplete"],
        "nonzero_exit": sum(
            type(row.get("exit_code")) is int and row.get("exit_code") != 0
            for row in rows
        ),
        "stderr_present": sum(
            bool(row.get("stderr") or row.get("stderr_excerpt")
                 or row.get("stderr_path")
                 or (isinstance(row.get("diagnostic"), dict)
                     and row["diagnostic"].get("stderr")))
            for row in rows
        ),
        "runs": summaries,
        "note": "Provider output remains bounded by its terminal state, wordlist/criteria and artifact integrity; partial output is not a negative result.",
    }


def _directive_entries(value, directive_id=None):
    entries = []
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list):
        return entries
    for item in value:
        if isinstance(item, str):
            entries.append({
                "kind": "unspecified", "scope": item,
                "status": "excluded_by_directive",
                "directive_id": directive_id, "reason": None,
            })
        elif isinstance(item, dict):
            selected = item.get("family") or item.get("operation_id") \
                or item.get("operation") or item.get("value") or item.get("scope")
            if not isinstance(selected, str) or not selected:
                continue
            kind = "family" if item.get("family") is not None \
                else "operation" if item.get("operation_id") is not None \
                or item.get("operation") is not None else item.get("kind", "unspecified")
            entries.append({
                "kind": kind, "scope": selected,
                "status": "excluded_by_directive",
                "directive_id": item.get("directive_id") or directive_id,
                "reason": item.get("reason"),
            })
    return entries


def _engagement_summary(project, campaign, gaps, hypotheses):
    campaign_id = campaign["id"]
    directives = []
    for source in (
            project.config.get("engagement_directive"),
            campaign.get("engagement_directive")):
        if isinstance(source, dict):
            directives.append(source)
    for kind in ("engagement_directive", "v2_engagement_directive", "directive"):
        rows = [
            row for row in project.list(kind)
            if row.get("campaign_id") in {None, campaign_id}
            and row.get("current", True) is not False
        ]
        if kind == "engagement_directive" and rows:
            # Directive versions are immutable history; only the newest valid
            # revision defines the current user intent.
            rows = [max(rows, key=lambda row: (
                row.get("revision", 0), row.get("created_at", ""), row.get("id", "")))]
        for row in rows:
            if row.get("schema") == "awa-engagement-directive/v1":
                from ..engagement import validate_directive

                validate_directive(row)
            directives.append(row)
    exclusions = []
    seen = set()
    for directive in directives:
        body = directive.get("directive") if isinstance(directive.get("directive"), dict) else directive
        directive_id = directive.get("id")
        entries = []
        entries.extend(_directive_entries(body.get("exclusions"), directive_id))
        for key, kind in (("excluded_families", "family"),
                          ("excluded_operations", "operation")):
            typed = _directive_entries(body.get(key), directive_id)
            for entry in typed:
                entry["kind"] = kind
            entries.extend(typed)
        for entry in entries:
            key = digest(entry)
            if key not in seen:
                exclusions.append(entry)
                seen.add(key)
    for gap in gaps:
        if gap.get("status") == "excluded_by_directive" \
                or (gap.get("detail") or {}).get("excluded_by_directive") is True:
            entry = {
                "kind": gap.get("kind", "gap"),
                "scope": gap.get("scope"),
                "status": "excluded_by_directive",
                "directive_id": (gap.get("detail") or {}).get("directive_id"),
                "reason": gap.get("reason"), "gap_id": gap.get("id"),
            }
            key = digest(entry)
            if key not in seen:
                exclusions.append(entry)
                seen.add(key)
    for hypothesis in hypotheses:
        if hypothesis.get("status") == "excluded_by_directive":
            entry = {
                "kind": "family", "scope": hypothesis.get("family"),
                "status": "excluded_by_directive",
                "directive_id": hypothesis.get("directive_id"),
                "reason": hypothesis.get("state_reason"),
                "hypothesis_id": hypothesis.get("id"),
            }
            key = digest(entry)
            if key not in seen:
                exclusions.append(entry)
                seen.add(key)
    blockers = []
    for gap in gaps:
        detail = gap.get("detail") or {}
        if gap.get("status") in {"blocked_acknowledged", "deferred"} \
                or gap.get("acknowledged") is True or detail.get("acknowledged") is True:
            blockers.append({
                "id": gap.get("id"), "kind": gap.get("kind"),
                "status": gap.get("status"),
                "scope": gap.get("scope"), "reason": gap.get("reason"),
                "source_digest": gap.get("source_digest") or detail.get("source_digest"),
                "acknowledged": True,
            })
    for item in campaign.get("acknowledged_blockers") or []:
        if isinstance(item, dict):
            blockers.append(safe_metadata(item))
    primary = directives[-1] if directives else {}
    return {
        "directive": {
            key: primary.get(key) for key in (
                "id", "revision", "digest", "objective", "previous_digest")
            if primary.get(key) is not None
        },
        "objective": primary.get("objective", "full_assessment"),
        "exclusions": exclusions,
        "excluded_by_directive": len(exclusions),
        "excluded_by_kind": dict(Counter(row["kind"] for row in exclusions)),
        "acknowledged_blockers": blockers,
        "blocked_acknowledged": sum(
            row.get("status") == "blocked_acknowledged" for row in blockers),
        "deferred": sum(row.get("status") == "deferred" for row in blockers),
        "completion_gate_changed": False,
        "note": "Directive exclusions and acknowledged blockers remain visible and never become tested, not-applicable or completed proof by report projection.",
    }


def _finding_chain_summary(project, campaign_id):
    chains = []
    for chain in project.list("v2_finding_chain"):
        if chain.get("campaign_id") != campaign_id:
            continue
        evaluation = evaluate_finding_chain(project, chain)
        chains.append(finding_chain_public_view(chain, evaluation))
    return {
        "total": len(chains),
        "current": sum(row["current"] for row in chains),
        "invalidated": sum(not row["current"] for row in chains),
        "chains": chains,
        "proof_scope_expanded": False,
    }


def _snapshot_digest(campaign, result, continuation, findings, proofs):
    return digest({
        "campaign_id": campaign["id"],
        "campaign_revision_facts": {
            "state": campaign.get("state"),
            "delivery": campaign.get("delivery"),
        },
        "universe_snapshot_hash": (result.get("universe") or {}).get("snapshot_hash"),
        "checkpoint_id": continuation.get("checkpoint_id"),
        "completion_decision_id": (continuation.get("completion_decision") or {}).get("id"),
        "findings": [
            {
                "id": row.get("id"), "updated_at": row.get("updated_at"),
                "status": row.get("status"), "current": row.get("current"),
                "proof_receipt_id": row.get("proof_receipt_id"),
                "proof_receipt_hash": (proofs.get(row.get("proof_receipt_id")) or {}).get("receipt_hash"),
            }
            for row in findings
        ],
    })


def _snapshot(project, campaign_id=None):
    """Freeze every report fact, including lint inputs, in one transaction."""
    with project.transaction():
        campaign = _campaign(project, campaign_id)
        result = coverage.compute(project, campaign["id"])
        continuation, bounded_ids = campaign_planning._continuation(
            project, campaign, result)
        repository = Repository(project, read_only=True)
        raw_findings = [
            row for row in result.get("_current_findings", [])
            if row.get("campaign_id") == campaign["id"]
        ]
        proofs = {
            row.get("proof_receipt_id"): repository.get(
                "proof_receipt", row.get("proof_receipt_id"), required=False)
            for row in raw_findings
            if row.get("proof_receipt_id")
        }
        findings = [
            _finding_public(row, proofs.get(row.get("proof_receipt_id")))
            for row in raw_findings
        ]
        universe = repository.get("universe", campaign.get("universe_id"))
        operation_ids = {
            row.get("id") for row in universe.get("operations") or []
            if isinstance(row, dict) and row.get("id")
        }
        gaps = repository.list_campaign(
            "gap", campaign["id"], limit=None)[0]
        hypotheses = repository.list_campaign(
            "hypothesis", campaign["id"], limit=None)[0]
        result["_current_proof_receipts"] = proofs
        result["_provider_terminal"] = _provider_terminal_summary(
            project, campaign["id"], operation_ids)
        result["_engagement"] = _engagement_summary(
            project, campaign, gaps, hypotheses)
        result["_finding_chains"] = _finding_chain_summary(
            project, campaign["id"])
        result["_snapshot_digest"] = _snapshot_digest(
            campaign, result, continuation, raw_findings, proofs)
    return campaign, result, continuation, bounded_ids, findings


def _matrix_payload(campaign, result, continuation, bounded_ids, findings):
    proofs = result.get("_current_proof_receipts") or {}
    raw_findings = result.get("_current_findings") or []
    claim_lint = lint_findings(raw_findings, proofs)
    claim_lint["snapshot_digest"] = result.get("_snapshot_digest")
    claim_lint["snapshot_bound"] = True
    finding_summary = dict(result["finding_summary"])
    runtime_verified = sum(row.get("mode") == "machine" for row in findings)
    analyst_review = sum(row.get("mode") == "reviewed" for row in findings)
    finding_summary.update({
        "current_total": len(findings),
        "machine": runtime_verified,
        "reviewed": analyst_review,
        "runtime_verified": runtime_verified,
        "analyst_review": analyst_review,
        "by_class": dict(Counter(
            row.get("finding_class", "observation") for row in findings)),
        "severity_cap_violations": sum(
            error.get("code") == "severity_cap_exceeded"
            for error in claim_lint["errors"]
        ),
        "assurance_note": "analyst_review and runtime_verified are separate assurance counts; neither expands proof scope.",
    })
    engagement = safe_metadata(result.get("_engagement") or {})
    provider_terminal = safe_metadata(result.get("_provider_terminal") or {})
    chains = safe_metadata(result.get("_finding_chains") or {})
    public = {
        "campaign_id": campaign["id"],
        "snapshot_digest": result.get("_snapshot_digest"),
        "universe": safe_metadata(result["universe"]),
        "dimensions": safe_metadata(result["dimensions"]),
        "family_matrix": safe_metadata(result["family_matrix"]),
        "route_matrix": safe_metadata(result["route_matrix"]),
        "consumer_matrix": safe_metadata(result["consumer_matrix"]),
        "known_case_matrix": safe_metadata(result["known_case_matrix"]),
        "known_case_summary": safe_metadata(result["known_case_summary"]),
        "tool_yield": safe_metadata(result["tool_yield"]),
        "provider_terminal": provider_terminal,
        "finding_summary": safe_metadata(finding_summary),
        "findings": safe_metadata(findings),
        "finding_chains": chains,
        "engagement": engagement,
        "excluded_by_directive": engagement.get("exclusions") or [],
        "excluded_by_directive_count": engagement.get("excluded_by_directive", 0),
        "acknowledged_blockers": engagement.get("acknowledged_blockers") or [],
        "claim_lint": safe_metadata(claim_lint),
        "delivery": safe_metadata(result["delivery"]),
        "completion_decision": continuation["completion_decision"],
        "continuation": continuation,
        "checkpoint_id": continuation.get("checkpoint_id"),
        "bounded_ids": bounded_ids,
        "denominators": {
            "discovery": (
                "source-backed known routes only; site-wide percentage is null "
                "unless a complete source inventory exists"
            ),
            "consumer": "all registered/imported inputs in this campaign",
            "hypothesis": "all current campaign hypotheses excluding not_applicable",
            "known_case": "per track; tracks never merge",
            "machine_proof": "current findings with a current proof receipt",
        },
        "computed_by": "engine",
    }
    return public


def matrix(project, args=None):
    args = args or {}
    campaign, result, continuation, bounded_ids, findings = _snapshot(
        project, args.get("campaign_id"))
    return _matrix_payload(
        campaign, result, continuation, bounded_ids, findings)


def _completion_decision_is_content_addressed(decision):
    if not isinstance(decision, dict):
        return False
    identity = decision.get("id")
    facts = {
        key: value
        for key, value in decision.items()
        if key not in {"id", "created_at"}
    }
    return (
        isinstance(identity, str)
        and identity.startswith("CD-")
        and identity == "CD-" + digest(facts)
    )


def _completion_acceptance_is_content_addressed(acceptance):
    if not isinstance(acceptance, dict):
        return False
    identity = acceptance.get("id")
    body = {
        key: value
        for key, value in acceptance.items()
        if key != "id"
    }
    return (
        isinstance(identity, str)
        and identity.startswith("CDA-")
        and identity == stable_id("CDA", body)
    )


def _require_completed_campaign_delivery(
        project, campaign, continuation):
    """Validate the immutable CDA and every current fact it freezes."""
    repository = Repository(project)
    delivery = campaign.get("delivery") or {}
    decision = continuation.get("completion_decision") or {}
    acceptance_id = delivery.get("acceptance_id")
    acceptance = (
        repository.get(
            "completion_acceptance", acceptance_id, required=False)
        if isinstance(acceptance_id, str) and acceptance_id
        else None
    )
    frozen = (acceptance or {}).get("completion_decision") or {}
    checkpoint_rows = repository.list_campaign(
        "checkpoint", campaign["id"], limit=None)[0]
    checkpoint = checkpoint_rows[-1] if checkpoint_rows else {}
    current_frontiers = current_receipts(
        project, "frontier", campaign["id"])
    frontier_rounds = {
        (receipt.get("material") or {}).get("round_sha256")
        for receipt, evaluation in current_frontiers
        if evaluation.get("current") is True
        and isinstance(
            (receipt.get("material") or {}).get("round_sha256"), str)
    }
    frontier_ids = sorted({
        receipt["id"]
        for receipt, evaluation in current_frontiers
        if evaluation.get("current") is True
    })
    partial_receipts = [
        row
        for row in repository.list_campaign(
            "completion_acceptance", campaign["id"], limit=None)[0]
        if row.get("state") == "delivered_partial"
        or row.get("reason") == "partial_accepted"
    ]
    mandatory_decision = {
        "schema": "awa-completion/v1",
        "model": "v2",
        "subject_id": campaign["id"],
        "state": "complete_for_declared_scope",
        "can_finalize": True,
        "can_claim_complete": True,
        "finalized": True,
        "checkpoint_current": True,
        "frontier_current": True,
        "material_current": True,
        "source_complete": True,
        "continue_required": False,
    }
    valid = (
        campaign.get("state") == "completed"
        and delivery.get("reason") == "completed"
        and delivery.get("exhausted_authority") is True
        and delivery.get("checkpoint_id") == continuation.get(
            "checkpoint_id")
        and delivery.get("completion_decision_id") == decision.get("id")
        and _completion_decision_is_content_addressed(decision)
        and _completion_decision_is_content_addressed(frozen)
        and frozen == decision
        and all(decision.get(key) == value
                for key, value in mandatory_decision.items())
        and _completion_acceptance_is_content_addressed(acceptance)
        and acceptance.get("campaign_id") == campaign["id"]
        and acceptance.get("state") == "completed"
        and acceptance.get("reason") == "completed"
        and acceptance.get("checkpoint_id")
        == continuation.get("checkpoint_id")
        and acceptance.get("completion_decision_id") == decision.get("id")
        and acceptance.get("exhausted_authority") is True
        and acceptance.get("automatic_stop_allowed") is True
        and not partial_receipts
        and bool(checkpoint)
        and checkpoint.get("id") == continuation.get("checkpoint_id")
        and checkpoint.get("frontier_receipt_ids") == frontier_ids
        and continuation.get("frontier_receipt_ids") == frontier_ids
        and continuation.get("frontier_review_required") is False
        and type(continuation.get("frontier_rounds")) is int
        and continuation["frontier_rounds"] >= 2
        and len(frontier_rounds) >= 2
    )
    if not valid:
        raise EngineError(
            "v2_report_final",
            "Final report requires an immutable completion acceptance whose "
            "content-addressed decision, current checkpoint, two current "
            "frontier receipts and campaign delivery all match",
            {"completion_decision": decision},
        )
    return acceptance


def _ratio(row):
    if row.get("ratio") is None:
        return "N/A"
    return f"{row['numerator']}/{row['denominator']} ({row['ratio'] * 100:.1f}%)"


def _table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |")
    return "\n".join(lines)


def _render(project, campaign, data):
    dims = data["dimensions"]
    completion = data["completion_decision"]
    discovery = dims["discovery"]
    consumer = dims["consumer"]
    hypothesis = dims["hypothesis"]
    machine = dims["machine_proof"]
    summary = data["finding_summary"]
    engagement = data.get("engagement") or {}
    provider = data.get("provider_terminal") or {}
    chains = data.get("finding_chains") or {}
    egress = data.get("egress_status") or host_egress_status()
    lines = []
    lines.append("# AWA-DDD 2.0 评估报告（多维度）")
    lines.append("")
    lines.append("## 1. 执行摘要")
    lines.append("")
    lines.append(f"- 项目：`{project.config.get('project_id')}`；目标：`{safe_text(str(project.config.get('target')), 2048)}`")
    lines.append(f"- Campaign：`{campaign['id']}`；状态：`{campaign['state']}`；交付：`{data['delivery']['delivery_status']}`；快照：`{data.get('snapshot_digest')}`")
    lines.append(f"- Findings：当前 {summary['current_total']} 条（machine {summary['machine']} / reviewed {summary['reviewed']}）")
    lines.append(f"- 验证口径：**analyst_review={summary['analyst_review']}**；**runtime_verified={summary['runtime_verified']}**")
    lines.append(f"- Finding 分层：{summary.get('by_class', {})}；严重度上限违规：{summary.get('severity_cap_violations', 0)}")
    lines.append(f"- 用户排除：**excluded_by_directive={data.get('excluded_by_directive_count', 0)}**；已确认阻塞：{engagement.get('blocked_acknowledged', 0)}；deferred：{engagement.get('deferred', 0)}")
    lines.append(f"- Provider：succeeded={provider.get('succeeded', 0)}；**partial={provider.get('partial', 0)}**；incomplete={provider.get('incomplete', 0)}；nonzero_exit={provider.get('nonzero_exit', 0)}")
    lines.append(f"- 假设：{hypothesis['numerator']}/{hypothesis['denominator']} 已测试；处置率 {hypothesis.get('disposition_rate')}")
    lines.append(f"- 未规划族：{data.get('unplanned_family_count', 0)}；未登记路由：{data.get('unregistered_route_count', 0)}")
    lines.append(
        f"- CompletionDecision：`{completion['id']}`；状态 `{completion['state']}`；"
        f"可最终交付 `{completion['can_finalize']}`；已终结 `{completion['finalized']}`")
    lines.append(
        f"- 阻塞原因：`{', '.join(completion.get('reason_codes') or []) or '无'}`；"
        f"checkpoint：`{data.get('checkpoint_id')}`")
    lines.append(
        f"- 耗尽权限：`{data['delivery']['exhausted_authority']}`"
        "（partial_accepted 不获得耗尽权限）")
    lines.append(
        f"- 宿主出口控制：`{egress.get('host_guard')}`；覆盖缺口："
        f"`{egress.get('coverage_gap')}`；带外请求数：不可观测"
        "（`out_of_band_requests=null`）")
    lines.append("")
    lines.append("## 2. 攻击面宇宙")
    lines.append("")
    universe = data["universe"]
    lines.append(f"- Universe `{universe.get('id')}`，快照 `{universe.get('snapshot_hash', '')[:16]}`，来源完整性：`{universe.get('completeness_level')}`")
    lines.append(f"- 计数：{universe.get('unknown_counts')}")
    lines.append("- 说明：Universe 只代表有来源的已知范围；来源不完整时站点级发现百分比保持未定义。")
    lines.append("")
    lines.append("## 3. 多维覆盖矩阵")
    lines.append("")
    lines.append(_table(["维度", "分子/分母", "状态", "未知范围"], [
        ["Discovery", _ratio(discovery), discovery["status"], discovery["unknown_extent"]],
        ["Consumer", _ratio(consumer), consumer["status"], consumer["unknown_extent"]],
        ["Hypothesis", _ratio(hypothesis), hypothesis["status"], hypothesis["unknown_extent"]],
        ["Machine proof", _ratio(machine), machine["status"], machine["unknown_extent"]],
        ["Known case（按轨道）", ", ".join(_ratio(row) for row in dims["known_case"]), "分轨", "不得合并分母"],
    ]))
    lines.append("")
    lines.append(_table(["族", "状态", "总数", "分布"], [
        [row["test_family"], row["status"], row["total"], row.get("counts", {})] for row in data["family_matrix"]
    ]))
    lines.append("")
    lines.append("## 4. Known Case 对照")
    lines.append("")
    lines.append(_table(["轨道", "总数", "已验证", "报告", "受阻", "未规划"], [
        [track, bucket["total"], bucket["verified"], bucket["reported"], bucket["blocked"], bucket["unplanned"]]
        for track, bucket in data["known_case_summary"]["by_track"].items()
    ]))
    lines.append("")
    lines.append("## 5. Findings")
    lines.append("")
    finding_table = _table(
        ["ID", "标题", "验证", "分类", "严重度/上限", "Proof scope", "证据"], [
            [row.get("id"), safe_text(row.get("title", ""), 200), row.get("assurance"),
             row.get("finding_class"),
             f"{row.get('severity')}/{row.get('effective_severity_cap')}",
             row.get("proof_scope"), ", ".join(row.get("evidence_ids", [])[:3])]
            for row in data.get("findings", [])
        ])
    lines.append(finding_table if data.get("findings") else "当前快照没有符合条件的 Finding；hint/candidate 仍保留在各自台账。")
    for row in data.get("findings", []):
        lines.append(
            f"- `{row.get('id')}` 限制：`{safe_text(str(row.get('limitations') or []), 800)}`；"
            f"未执行前提：`{safe_text(str(row.get('unexecuted_preconditions') or []), 800)}`；"
            f"设计意图：`{safe_text(str(row.get('design_intent') or 'unknown'), 300)}`；"
            f"实际影响：`{safe_text(str(row.get('actual_impact') or row.get('impact') or ''), 600)}`")
    lines.append("")
    lines.append("### FindingChain（派生）")
    lines.append("")
    lines.append(f"- current={chains.get('current', 0)}；invalidated={chains.get('invalidated', 0)}；proof_scope_expanded=false")
    if chains.get("chains"):
        lines.append(_table(["ID", "声明状态", "有效状态", "节点"], [
            [row.get("id"), row.get("status"), row.get("effective_status"),
             len(row.get("nodes") or [])]
            for row in chains["chains"]
        ]))
    lines.append("")
    lines.append("## 6. 未测/受阻清单")
    lines.append("")
    lines.append(_table(["类型", "数量"], [[gap["kind"], gap["count"]] for gap in data["delivery"]["remaining"]]) if data["delivery"]["remaining"] else "当前登记范围内剩余计数为 0；未知范围仍按 Universe 边界表达。")
    lines.append("")
    lines.append("### 用户排除与已确认阻塞")
    lines.append("")
    if engagement.get("exclusions"):
        lines.append(_table(["类型", "对象", "状态", "Directive"], [
            [row.get("kind"), row.get("scope"), row.get("status"), row.get("directive_id")]
            for row in engagement["exclusions"]
        ]))
    else:
        lines.append("- excluded_by_directive=0")
    for blocker in engagement.get("acknowledged_blockers") or []:
        lines.append(f"- acknowledged blocker `{blocker.get('id')}`：`{blocker.get('status')}`；该记录不改变完成门禁。")
    lines.append("")
    lines.append("## 7. 工具能力与终态")
    lines.append("")
    lines.append(f"- Tool yield：{data.get('tool_yield')}")
    if provider.get("runs"):
        lines.append(_table(
            ["Run", "Adapter", "状态", "报告状态", "Exit", "stderr", "产物完整性"], [
                [row.get("id"), row.get("adapter"), row.get("status"),
                 row.get("report_status"), row.get("exit_code"),
                 row.get("stderr_present"),
                 (row.get("artifact_integrity") or {}).get("status")]
                for row in provider["runs"]
            ]))
    lines.append("- 非零退出、stderr、失败阶段和产物完整性在 matrix.json 的 provider_terminal 中保留；partial 不作为否定证明。")
    lines.append("")
    lines.append("## 8. 方法与边界")
    lines.append("")
    lines.append("- 报告由引擎从当前实体快照计算；Caller 不能自填分子/分母。")
    lines.append("- 所有百分比携带分母；machine proof 与 reviewed detection 分栏；hint 不是 finding。")
    lines.append("- Findings 仅包含本 Campaign 中 proof receipt 仍为 current 的记录；reviewed 不是 machine proof。")
    lines.append("- observation / hardening / operational_issue / vulnerability 使用各自证明边界和严重度上限。")
    lines.append("- 草稿与最终文件均执行同一快照的 claim lint；FindingChain 节点失效时只保留失效派生状态。")
    lines.append("- 完成、交付和最终报告共用同一个 CompletionDecision、checkpoint 与当前证据。")
    lines.append("- scope/exclude、身份/资源、写授权与 fixture 边界保持原样；本报告不发送目标请求。")
    lines.append(
        "- 宿主 shell、WSL 和直接 MCP 出口尚未受控；报告无法观测其带外请求数，"
        "相关材料不能据此获得受管执行证明。")
    return "\n".join(lines)


def _render_executive(project, campaign, data):
    summary = data["finding_summary"]
    completion = data["completion_decision"]
    provider = data.get("provider_terminal") or {}
    egress = data.get("egress_status") or host_egress_status()
    remaining = {row["kind"]: row["count"] for row in data["delivery"]["remaining"]}
    return "\n".join([
        "# AWA-DDD 2.0 执行摘要", "",
        f"- 项目：`{project.config.get('project_id')}`；目标：`{safe_text(str(project.config.get('target')), 1024)}`；Campaign：`{campaign['id']}`；快照：`{data.get('snapshot_digest')}`",
        f"- 状态：`{campaign['state']}`；交付：`{data['delivery']['delivery_status']}`；可最终交付：`{completion.get('can_finalize')}`",
        f"- 当前 Finding：**{summary['current_total']}**；**analyst_review={summary['analyst_review']}**；**runtime_verified={summary['runtime_verified']}**",
        f"- 分层：`{summary.get('by_class', {})}`；严重度上限违规：**{summary.get('severity_cap_violations', 0)}**",
        f"- 剩余工作：`{remaining}`；excluded_by_directive=**{data.get('excluded_by_directive_count', 0)}**",
        f"- acknowledged blocker：{len(data.get('acknowledged_blockers') or [])}；Provider partial：**{provider.get('partial', 0)}**；nonzero_exit：{provider.get('nonzero_exit', 0)}",
        f"- CompletionDecision：`{completion.get('id')}`；checkpoint：`{data.get('checkpoint_id')}`",
        f"- 宿主出口控制：`{egress.get('host_guard')}`；覆盖缺口："
        f"`{egress.get('coverage_gap')}`；带外请求数不可观测",
        "- 本摘要只投影当前登记范围、当前证明与明确限制；技术矩阵和 Finding 独立复现材料不由此摘要替代。",
    ])


def build_v2_report(project, output_dir=None, *, stage="draft", campaign_id=None, profile="full"):
    # V2 currently has no bound HTTP packet exporter.  Keep that capability
    # closed instead of accepting profile=repro and silently publishing full.
    if profile == "repro":
        raise EngineError(
            "v2_report_stage",
            "profile=repro is not supported by the V2 matrix exporter because "
            "it has no proof-bound HTTP reproduction pack; use the legacy "
            "reproduction exporter or select full, executive or both",
            {
                "unsupported_profile": "repro",
                "supported_profiles": ["full", "technical", "executive", "both"],
                "artifacts_written": False,
            },
        )
    if profile not in {"full", "technical", "executive", "both"}:
        raise EngineError(
            "v2_report_stage",
            "profile must be full, technical, executive or both; repro is "
            "explicitly unavailable in this exporter",
        )
    if stage not in {"draft", "final"}:
        raise EngineError(
            "v2_report_stage", "stage must be draft or final")

    campaign, result, continuation, bounded_ids, findings = _snapshot(
        project, campaign_id)
    data = _matrix_payload(
        campaign, result, continuation, bounded_ids, findings)
    data.update({
        key: value
        for key, value in {
            "unplanned_family_count": result.get("unplanned_family_count"),
            "unregistered_route_count": result.get("unregistered_route_count"),
        }.items()
    })
    if stage == "final":
        delivery = campaign.get("delivery") or {}
        decision = data["completion_decision"]
        if campaign.get("state") != "completed" \
                or delivery.get("exhausted_authority") is not True:
            raise EngineError(
                "v2_report_final",
                "Final report requires a completed campaign with exhaustion "
                "authority",
            )
        if decision.get("can_finalize") is not True \
                or decision.get("can_claim_complete") is not True \
                or decision.get("finalized") is not True \
                or decision.get("checkpoint_current") is not True:
            raise EngineError(
                "v2_report_final",
                "Final report requires the shared current CompletionDecision",
                {"completion_decision": decision},
            )
        if delivery.get("completion_decision_id") != decision.get("id") \
                or delivery.get("checkpoint_id") != data.get("checkpoint_id"):
            raise EngineError(
                "v2_report_final",
                "Final report is not bound to the delivered checkpoint and "
                "CompletionDecision",
                {"completion_decision": decision},
            )
        _require_completed_campaign_delivery(
            project, campaign, continuation)

    # The finding ledger and both prose projections are linted for draft and
    # final alike.  A successful finalization never bypasses claim quality.
    require_claim_lint(data["claim_lint"])
    text = _render_executive(project, campaign, data) \
        if profile == "executive" else _render(project, campaign, data)
    executive_text = _render_executive(project, campaign, data) \
        if profile == "both" else None
    rendered_lints = [lint_report(
        text, findings=result.get("_current_findings") or [],
        proofs=result.get("_current_proof_receipts") or {}, stage=stage)]
    if executive_text is not None:
        rendered_lints.append(lint_report(
            executive_text, findings=result.get("_current_findings") or [],
            proofs=result.get("_current_proof_receipts") or {}, stage=stage))
    lint_errors = [
        error for lint in rendered_lints for error in lint.get("errors") or []
    ]
    data["claim_lint"] = {
        "ok": not lint_errors,
        "status": "passed" if not lint_errors else "failed",
        "stage": stage,
        "checked_claims": sum(row.get("checked_claims", 0) for row in rendered_lints),
        "checked_findings": len(findings),
        "errors": lint_errors,
        "error_count": len(lint_errors),
        "snapshot_digest": data.get("snapshot_digest"),
        "snapshot_bound": True,
        "draft_and_final_enforced": True,
    }
    require_claim_lint(data["claim_lint"])
    _report_redaction_selftest(project, text)
    if executive_text is not None:
        _report_redaction_selftest(project, executive_text, check_routes=False)
    report_bytes = text.encode("utf-8")
    data["egress_status"] = host_egress_status()
    data["privacy_check"] = {
        "ok": True,
        "status": "passed",
        "privacy_rule_version": PRIVACY_RULE_VERSION,
    }
    matrix_text = json.dumps(
        safe_metadata(data),
        ensure_ascii=False,
        sort_keys=True,
        indent=2,
        allow_nan=False,
    )
    matrix_bytes = matrix_text.encode("utf-8")
    material = {
        "report.md": report_bytes,
        "matrix.json": matrix_bytes,
    }
    if executive_text is not None:
        material["executive.md"] = executive_text.encode("utf-8")
    expected_payload = {
        "full": {"report.md", "matrix.json"},
        "technical": {"report.md", "matrix.json"},
        "executive": {"report.md", "matrix.json"},
        "both": {"report.md", "executive.md", "matrix.json"},
    }[profile]
    if set(material) != expected_payload:
        raise EngineError(
            "v2_report_stage", "Report profile and material file set diverged",
            {"profile": profile, "files": sorted(material)},
        )
    published = publish_report_batch(
        project,
        Path(output_dir).expanduser().resolve() if output_dir else None,
        files=material,
        manifest={
            "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
            "matrix_sha256": hashlib.sha256(matrix_bytes).hexdigest(),
            "executive_sha256": (
                hashlib.sha256(material["executive.md"]).hexdigest()
                if "executive.md" in material else None
            ),
            "campaign_id": campaign["id"],
            "snapshot_digest": data["snapshot_digest"],
            "stage": stage,
            "profile": profile,
            "profile_files": sorted(material),
            "file_set": sorted([*material, "manifest.json"]),
            "checkpoint_id": data.get("checkpoint_id"),
            "completion_decision": data["completion_decision"],
            "delivery": safe_metadata(data["delivery"]),
            "dimensions": safe_metadata(data["dimensions"]),
            "finding_summary": safe_metadata(data["finding_summary"]),
            "claim_lint": safe_metadata(data["claim_lint"]),
            "privacy_check": data["privacy_check"],
            "egress_status": data["egress_status"],
            "engagement": safe_metadata(data["engagement"]),
            "provider_terminal": safe_metadata(data["provider_terminal"]),
        },
    )
    files = published["files"]
    return {
        "report": str(files["report.md"]),
        "matrix": str(files["matrix.json"]),
        "manifest": str(published["manifest"]),
        "report_sha256": published["sha256"]["report.md"],
        "matrix_sha256": published["sha256"]["matrix.json"],
        "executive": str(files["executive.md"]) if "executive.md" in files else None,
        "executive_sha256": published["sha256"].get("executive.md"),
        "manifest_sha256": published["manifest_sha256"],
        "stage": stage,
        "profile": profile,
        "profile_files": sorted(material),
        "file_set": sorted([*material, "manifest.json"]),
        "files": {name: str(path) for name, path in files.items()},
        "snapshot_digest": data["snapshot_digest"],
        "claim_lint": data["claim_lint"],
        "finding_summary": data["finding_summary"],
        "engagement": data["engagement"],
        "provider_terminal": data["provider_terminal"],
        "checkpoint_id": data.get("checkpoint_id"),
        "completion_decision": data["completion_decision"],
        "delivery": data["delivery"],
        "dimensions": data["dimensions"],
        "bounded_ids": bounded_ids,
        "generated_at": published["generated_at"],
        "notice": (
            "Draft output does not grant exhaustion authority; claim lint is enforced."
            if stage == "draft"
            else "Final delivery is bound to the shared current "
                 "CompletionDecision, delivered checkpoint and passing claim lint."
        ),
    }


def compare(project, args):
    repository = Repository(project)
    campaign_ids = args.get("campaign_ids") or []
    if not campaign_ids:
        rows = repository.list("campaign", limit=2)[0]
        campaign_ids = [row["id"] for row in rows]
    if not isinstance(campaign_ids, list) \
            or not all(isinstance(value, str) and value
                       for value in campaign_ids):
        raise EngineError(
            "v2_report_compare",
            "campaign_ids must be an array of concrete campaign IDs",
        )
    if not campaign_ids or len(set(campaign_ids)) != len(campaign_ids):
        raise EngineError(
            "v2_report_compare",
            "Compare requires one or two distinct campaigns",
        )
    if len(campaign_ids) < 1:
        raise EngineError("v2_report_compare", "Compare requires at least one campaign")
    result = []
    for campaign_id in campaign_ids[:2]:
        campaign, coverage_result, continuation, bounded_ids, findings = (
            _snapshot(project, campaign_id)
        )
        result.append({
            "campaign_id": campaign["id"],
            "dimensions": {
                name: safe_metadata(coverage_result["dimensions"][name])
                for name in (
                    "discovery", "consumer", "hypothesis", "machine_proof")
            },
            "known_case": safe_metadata(
                coverage_result["known_case_summary"]),
            "unplanned_family_count": coverage_result[
                "unplanned_family_count"],
            "finding_summary": safe_metadata(
                coverage_result["finding_summary"]),
            "current_finding_ids": [row["id"] for row in findings],
            "completion_decision": continuation["completion_decision"],
            "checkpoint_id": continuation.get("checkpoint_id"),
        })
    return {"campaigns": result,
            "notice": "Rates use different denominators; compare only within the same track and unit. Hint-assisted and blind tracks are not merged."}
