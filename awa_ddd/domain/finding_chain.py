"""Derived FindingChain objects with per-node proof validity.

A chain never merges or widens proof scopes.  Its status describes the weakest
assurance of its current nodes, and any missing, withdrawn, superseded or
expired node invalidates the derived chain instead of silently removing it.
"""
from __future__ import annotations

import re

from .common import digest, fail, stable_id, utc_now
from .receipt import evaluate_receipt


STATUSES = {"reviewed", "machine_confirmed"}
RELATIONS = {"enables", "amplifies"}
_ACTIVE_FINDING_STATUSES = {
    "active", "confirmed", "machine_confirmed", "reviewed_confirmed",
}


def _index(rows):
    return {
        row.get("id"): row
        for row in rows or []
        if isinstance(row, dict) and isinstance(row.get("id"), str)
    }


def _load(project, campaign_id, findings, proof_receipts):
    if project is None:
        return _index(findings), _index(proof_receipts)
    from .repository import Repository

    repository = Repository(project, read_only=True)
    finding_rows = repository.list_campaign(
        "finding", campaign_id, limit=None)[0]
    proof_rows = repository.list_campaign(
        "proof_receipt", campaign_id, limit=None)[0]
    return _index(finding_rows), _index(proof_rows)


def _source_digest(campaign_id, nodes, edges, findings=None, proofs=None):
    sources = []
    for node in nodes:
        finding = (findings or {}).get(node.get("finding_id")) or {}
        proof = (proofs or {}).get(node.get("proof_receipt_id")) or {}
        sources.append({
            "finding_id": node.get("finding_id"),
            "proof_receipt_id": node.get("proof_receipt_id"),
            "finding_proof_scope": finding.get("proof_scope"),
            "proof_receipt_hash": proof.get("receipt_hash"),
        })
    return digest({
        "campaign_id": campaign_id, "nodes": nodes, "edges": edges,
        "sources": sources,
    })


def _node_issue(project, campaign_id, node, finding, proof):
    if not isinstance(node, dict):
        return "node is not an object"
    finding_id = node.get("finding_id")
    proof_id = node.get("proof_receipt_id")
    if not isinstance(finding_id, str) or not finding_id \
            or not isinstance(proof_id, str) or not proof_id:
        return "node requires finding_id and proof_receipt_id"
    if not isinstance(finding, dict):
        return "finding is missing"
    if finding.get("campaign_id") != campaign_id:
        return "finding belongs to another campaign"
    if finding.get("current") is not True \
            or finding.get("status") not in _ACTIVE_FINDING_STATUSES:
        return "finding is withdrawn, superseded or otherwise inactive"
    if finding.get("proof_receipt_id") != proof_id:
        return "node proof does not match the finding binding"
    if not isinstance(proof, dict) or proof.get("kind", "proof") != "proof":
        return "proof receipt is missing or has the wrong kind"
    if proof.get("campaign_id") != campaign_id \
            or proof.get("hypothesis_id") != finding.get("hypothesis_id"):
        return "proof campaign or hypothesis binding does not match"
    if proof.get("decision") != "accepted" or proof.get("current") is False:
        return "proof receipt is not accepted and current"
    if project is None and proof.get("current") is not True \
            and (proof.get("evaluation") or {}).get("current") is not True:
        return "offline proof requires an explicit current evaluation"
    accepted = (proof.get("proof_scope") or {}).get("accepted") or []
    if finding.get("proof_scope") not in accepted:
        return "finding proof scope is outside the receipt"
    material = proof.get("material") or {}
    evidence_ids = material.get("evidence_ids") or []
    digests = material.get("digests") or {}
    if not set(finding.get("evidence_ids") or []).issubset(set(evidence_ids)):
        return "finding cites evidence outside the proof receipt"
    if not evidence_ids or any(
            not isinstance(digests.get(identity), str)
            or re.fullmatch(r"[0-9a-fA-F]{64}", digests[identity]) is None
            for identity in evidence_ids):
        return "proof material is incomplete"
    if project is not None:
        evaluation = evaluate_receipt(project, proof)
        if not evaluation.get("current"):
            return "proof receipt is expired or invalid: " + str(
                evaluation.get("reason") or "dependency_invalidated")
    return None


def _normalize_edges(edges, node_ids):
    if not isinstance(edges, list):
        fail("v2_finding_proof", "FindingChain edges must be an array")
    result = []
    seen = set()
    for edge in edges:
        if not isinstance(edge, dict):
            fail("v2_finding_proof", "FindingChain edge must be an object")
        source, target = edge.get("from"), edge.get("to")
        relation = edge.get("relation")
        evidence_ids = edge.get("evidence_ids")
        if source not in node_ids or target not in node_ids or source == target:
            fail("v2_finding_proof", "FindingChain edge endpoints must be distinct nodes")
        if relation not in RELATIONS:
            fail("v2_finding_proof", "FindingChain relation must be enables or amplifies")
        if not isinstance(evidence_ids, list) \
                or any(not isinstance(value, str) or not value for value in evidence_ids) \
                or len(set(evidence_ids)) != len(evidence_ids):
            fail("v2_finding_proof", "FindingChain edge evidence_ids must be unique strings")
        normalized = {
            "from": source, "to": target, "relation": relation,
            "evidence_ids": list(evidence_ids),
        }
        key = digest(normalized)
        if key not in seen:
            result.append(normalized)
            seen.add(key)
    return result


def new_finding_chain(project=None, *, campaign_id, status, nodes, edges,
                      findings=None, proof_receipts=None, created_at=None):
    """Create a confirmed chain only from currently valid Finding/Proof pairs.

    ``project`` enables full receipt dependency verification.  Offline callers
    may provide exact finding and receipt rows; structural and material checks
    still apply, but no offline row is relabelled as newly runtime-verified.
    """
    if status not in STATUSES:
        fail("v2_finding_proof", "FindingChain status must be reviewed or machine_confirmed")
    if not isinstance(campaign_id, str) or not campaign_id:
        fail("v2_finding_proof", "FindingChain requires a campaign_id")
    if not isinstance(nodes, list) or not nodes:
        fail("v2_finding_proof", "FindingChain requires at least one node")
    finding_rows, proof_rows = _load(
        project, campaign_id, findings, proof_receipts)
    normalized_nodes = []
    seen = set()
    for node in nodes:
        finding = finding_rows.get(node.get("finding_id")) if isinstance(node, dict) else None
        proof = proof_rows.get(node.get("proof_receipt_id")) if isinstance(node, dict) else None
        issue = _node_issue(project, campaign_id, node, finding, proof)
        if issue:
            fail("v2_finding_proof", "FindingChain node is not current: " + issue)
        if status == "machine_confirmed" and (
                finding.get("mode") != "machine" or proof.get("mode") != "machine"):
            fail(
                "v2_finding_proof",
                "A machine_confirmed chain cannot borrow reviewed assurance",
            )
        pair = {"finding_id": finding["id"], "proof_receipt_id": proof["id"]}
        if finding["id"] in seen:
            fail("v2_finding_proof", "FindingChain nodes must be distinct Findings")
        seen.add(finding["id"])
        normalized_nodes.append(pair)
    normalized_edges = _normalize_edges(edges, seen)
    source_digest = _source_digest(
        campaign_id, normalized_nodes, normalized_edges,
        finding_rows, proof_rows)
    body = {
        "id": stable_id("FCH", {
            "campaign_id": campaign_id,
            "status": status,
            "source_digest": source_digest,
        }),
        "schema": 1,
        "campaign_id": campaign_id,
        "status": status,
        "nodes": normalized_nodes,
        "edges": normalized_edges,
        "source_digest": source_digest,
        "created_at": created_at or utc_now(),
    }
    return body


def evaluate_finding_chain(project, chain):
    """Re-evaluate every node; an invalid node invalidates the whole chain."""
    if not isinstance(chain, dict) or chain.get("status") not in STATUSES:
        return {
            "current": False, "status": "invalid",
            "reason": "Unknown or malformed FindingChain", "nodes": [],
        }
    campaign_id = chain.get("campaign_id")
    nodes = chain.get("nodes") or []
    edges = chain.get("edges") or []
    findings, proofs = _load(project, campaign_id, None, None)
    node_results = []
    for node in nodes:
        finding = findings.get(node.get("finding_id")) if isinstance(node, dict) else None
        proof = proofs.get(node.get("proof_receipt_id")) if isinstance(node, dict) else None
        issue = _node_issue(project, campaign_id, node, finding, proof)
        if issue is None and chain["status"] == "machine_confirmed" and (
                finding.get("mode") != "machine" or proof.get("mode") != "machine"):
            issue = "machine chain contains reviewed assurance"
        node_results.append({
            "finding_id": node.get("finding_id") if isinstance(node, dict) else None,
            "proof_receipt_id": node.get("proof_receipt_id") if isinstance(node, dict) else None,
            "current": issue is None,
            "reason": issue or "current",
            # Deliberately per node: no union, intersection or synthetic scope.
            "proof_scope": list((proof or {}).get("proof_scope", {}).get("accepted") or []),
            "not_proven": list((proof or {}).get("proof_scope", {}).get("not_proven") or []),
        })
    try:
        normalized_edges = _normalize_edges(edges, {
            node.get("finding_id") for node in nodes if isinstance(node, dict)
        })
        structure_valid = bool(nodes) and normalized_edges == edges \
            and chain.get("source_digest") == _source_digest(
                campaign_id, nodes, edges, findings, proofs)
    except Exception:
        structure_valid = False
    current = structure_valid and all(row["current"] for row in node_results)
    return {
        "current": current,
        "status": chain["status"] if current else "invalidated",
        "reason": "current" if current else "node_or_source_invalidated",
        "source_digest_current": bool(structure_valid),
        "nodes": node_results,
        "proof_scope_expanded": False,
        "independent_reproduction_required": True,
    }


def public_view(chain, evaluation=None):
    result = {
        key: chain.get(key)
        for key in (
            "id", "campaign_id", "status", "nodes", "edges",
            "source_digest", "created_at",
        )
        if key in chain
    }
    result["proof_scope_expanded"] = False
    result["independent_reproduction_required"] = True
    if evaluation is not None:
        result["current"] = evaluation.get("current") is True
        result["effective_status"] = evaluation.get("status")
        result["evaluation"] = evaluation
    return result


# Short domain-style aliases used by integrations.
create = new_finding_chain
evaluate = evaluate_finding_chain


__all__ = [
    "RELATIONS", "STATUSES", "create", "evaluate", "evaluate_finding_chain",
    "new_finding_chain", "public_view",
]
