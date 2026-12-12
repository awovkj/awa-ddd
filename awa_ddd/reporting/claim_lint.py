"""Proof-aware claim lint and finding classification for report projections.

This module is deliberately offline.  It does not decide whether a receipt is
current; callers must supply the same accepted proof receipt that made a Finding
current.  It only prevents the report from saying more than that receipt proves.
"""
from __future__ import annotations

import re

from ..domain.review import WEAK_PROOF_SCOPES
from ..store import EngineError


FINDING_CLASSES = {
    "observation", "hardening", "operational_issue", "vulnerability",
}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_OBSERVATION_ONLY_SCOPES = WEAK_PROOF_SCOPES | {
    "scanner_signal", "fingerprint", "route_observation", "static_sink",
    "identical_response", "same_response", "http_403", "request_rejected",
    "third_party_cname", "acao_wildcard", "public_session",
}

# Guarded methodological prose (for example, "不能外推为全站结论") is not an
# assertion.  The guard is deliberately short so a distant qualifier cannot
# launder an otherwise absolute statement.
_ABSOLUTE_PATTERNS = (
    ("offline", re.compile(r"已(?:经)?下线|站点下线|网站下线|\b(?:site|service|host)\s+(?:is\s+)?offline\b", re.I)),
    ("completely_safe", re.compile(r"完全安全|绝对安全|彻底安全|\bcompletely\s+safe\b", re.I)),
    ("no_vulnerabilities", re.compile(r"无(?:任何)?漏洞|没有漏洞|不存在漏洞|\bno\s+vulnerabilit(?:y|ies)\b", re.I)),
    ("all_complete", re.compile(r"全部(?:已经|已)?完成|\ball\s+(?:tests|checks)\s+(?:(?:are|were|have\s+been)\s+)?complete(?:d)?\b", re.I)),
    ("nothing_to_report", re.compile(r"不可再报|\bnothing\s+(?:else|more)\s+to\s+report\b", re.I)),
    ("site_wide", re.compile(r"全站|整站|全站点|\bsite[- ]wide\b|\bentire\s+site\b", re.I)),
    ("proven_absence", re.compile(r"证明无|已证明不存在|证明不存在|\bproven\s+(?:absence|not\s+present)\b", re.I)),
    ("dangling", re.compile(r"\bdangling(?:\s+(?:cname|subdomain|dns))?\b", re.I)),
    ("takeover", re.compile(r"接管|\bsubdomain\s+takeover\b|\btakeover\b|\btaken\s+over\b", re.I)),
)
_GUARD_RE = re.compile(
    r"(?:不能|不得|避免|并非|不是|不代表|不等于|不证明|未证明|无证据表明|"
    r"cannot\s+(?:claim|conclude)|not\s+(?:proof\s+of|a|an)|no\s+proof\s+of|without\s+proof\s+of)"
    r"(?:(?:外推|推导|断言|声称|认为|认定|视为|写成|证明|目标|称|得出|为|是|的|到|至)|\s){0,6}[‘“\"']?$",
    re.I,
)


def _accepted(proof):
    if isinstance(proof, str):
        return {proof}
    if not isinstance(proof, dict):
        return set()
    if "decision" in proof and proof.get("decision") != "accepted":
        return set()
    if proof.get("current") is False:
        return set()
    scope = proof.get("proof_scope", proof)
    if isinstance(scope, str):
        return {scope}
    if not isinstance(scope, dict):
        return set()
    accepted = scope.get("accepted") or []
    if not isinstance(accepted, list):
        return set()
    return {item for item in accepted if isinstance(item, str)}


def _normalized(values):
    return {
        re.sub(r"[^a-z0-9]+", "_", value.casefold()).strip("_")
        for value in values
        if isinstance(value, str)
    }


def _material_complete(proof, evidence_ids=None):
    if not isinstance(proof, dict) or proof.get("decision", "accepted") != "accepted":
        return False
    if proof.get("current") is False:
        return False
    material = proof.get("material") or {}
    receipt_evidence = material.get("evidence_ids") or []
    digests = material.get("digests") or {}
    if not isinstance(receipt_evidence, list) or not isinstance(digests, dict):
        return False
    if evidence_ids is not None and not isinstance(evidence_ids, (list, tuple)):
        return False
    selected = list(evidence_ids or receipt_evidence)
    if not selected or not set(selected).issubset(set(receipt_evidence)):
        return False
    return all(
        isinstance(digests.get(identity), str)
        and re.fullmatch(r"[0-9a-fA-F]{64}", digests[identity]) is not None
        for identity in selected
    )


def _proof_has(proof, *names):
    accepted = _normalized(_accepted(proof))
    return bool(accepted.intersection(names))


def _declared_cap(finding, proof):
    candidates = []
    for source in (finding, proof):
        if not isinstance(source, dict):
            continue
        for key in ("severity_cap", "proof_severity_cap"):
            value = source.get(key)
            if value in SEVERITY_ORDER:
                candidates.append(value)
        scope = source.get("proof_scope") or {}
        if isinstance(scope, dict) and scope.get("severity_cap") in SEVERITY_ORDER:
            candidates.append(scope["severity_cap"])
    if not candidates:
        return None
    return min(candidates, key=SEVERITY_ORDER.__getitem__)


def _cap_for(base, declared):
    default = {
        "observation": "info",
        "hardening": "low",
        "operational_issue": "medium",
        "vulnerability": "critical",
    }[base]
    if declared is None:
        return default
    return min((default, declared), key=SEVERITY_ORDER.__getitem__)


def _signal_text(finding):
    values = [
        finding.get("title"), finding.get("category"), finding.get("proof_scope"),
        finding.get("kind"), finding.get("signal"), finding.get("observation"),
        finding.get("type"), finding.get("state"),
    ]
    values.extend(_accepted(finding))
    return " ".join(value for value in values if isinstance(value, str)).casefold()


def classify_finding(finding, proof=None):
    """Return the strongest classification supported by the accepted scope.

    Submitted labels may lower a classification, but cannot upgrade a weak
    signal.  Only an accepted, impact-specific proof scope upgrades the special
    CNAME/public-mode/CORS/header cases to ``vulnerability``.
    """
    if isinstance(finding, str):
        finding = {"title": finding, "category": finding}
    finding = finding if isinstance(finding, dict) else {}
    proof = proof if isinstance(proof, dict) else None
    combined = dict(finding)
    if proof:
        combined["proof_scope"] = proof.get("proof_scope") or finding.get("proof_scope")
    text = _signal_text(combined)
    accepted = _normalized(_accepted(proof))
    declared = _declared_cap(finding, proof)
    required = []
    rationale = "Accepted proof is limited to the finding's declared scope."

    if any(token in text for token in ("cname", "dangling", "takeover", "接管", "第三方解析")):
        takeover_proven = bool(
            "subdomain_takeover" in accepted
            or {"service_reclaim", "original_hostname_content"}.issubset(accepted)
        )
        if takeover_proven:
            base = "vulnerability"
            rationale = "Independent reclaim and original-hostname impact are inside the accepted proof."
        elif _proof_has(proof, "availability_impact", "site_availability_impact"):
            base = "operational_issue"
            rationale = "Only availability impact is proven; a live third-party CNAME is not takeover."
        else:
            base = "observation"
            rationale = "Third-party CNAME resolution is an observation until reclaim and impact are proven."
        required = ["independent_service_reclaim", "original_hostname_content"]
    elif any(token in text for token in (
            "userrequired", "public mode", "公开模式", "公开上传", "公开会话")):
        if accepted.intersection({
                "arbitrary_file_upload", "file_upload_impact", "authorization_bypass",
                "unauthorized_upload", "stored_file_execution"}):
            base = "vulnerability"
            rationale = "The accepted proof includes an actual upload or authorization impact."
        else:
            base = "observation"
            rationale = "Public mode or session issuance alone does not prove upload or auth-bypass impact."
        required = ["configuration_intent", "actual_upload_or_authorization_impact"]
    elif any(token in text for token in (
            "acao", "access-control-allow-origin", "cross-origin", "cross origin", "cors", "跨源", "跨域")):
        if accepted.intersection({
                "cross_origin_private_data_read", "credentialed_cross_origin_read",
                "sensitive_cross_origin_operation"}):
            base = "vulnerability"
            rationale = "Private-data or sensitive-operation cross-origin impact is explicitly accepted."
        else:
            base = "observation"
            rationale = "ACAO:* without private-data or credentialed impact is an observation."
        required = ["private_data_or_sensitive_operation", "credential_mode_and_real_reader"]
    elif any(token in text for token in (
            "content-security-policy", "strict-transport-security", "x-frame-options",
            "missing csp", "missing hsts", "missing xfo", "csp missing", "hsts missing",
            "xfo missing", "缺少csp", "缺少hsts", "缺少xfo", "缺 csp", "缺 hsts",
            "缺 xfo", "csp 缺失", "hsts 缺失", "xfo 缺失", "未配置 csp",
            "未配置 hsts", "未配置 xfo", "缺安全头", "安全响应头", "clickjacking", "点击劫持")):
        if accepted.intersection({"clickjacking_impact", "sensitive_framing_impact"}):
            base = "vulnerability"
            rationale = "A real sensitive framing impact is inside the accepted proof."
        else:
            base = "hardening"
            rationale = "Missing CSP/HSTS/XFO is hardening until a concrete impact is demonstrated."
        required = ["sensitive_action", "real_framing_or_transport_impact"]
    elif any(token in text for token in (
            "spa fallback", "spa 回退", "catch-all", "目录扫描", "扫描未识别",
            "content discovery", "scanner no result", "scanner_no_result")):
        base = "observation"
        rationale = "Dictionary, response-classification and SPA-fallback observations do not prove absence."
        required = ["wordlist_and_status_criteria", "catch_all_control", "method_and_auth_denominator"]
    elif any(token in text for token in (
            "已下线", "offline", "reachability", "可达性", "handshake failure",
            "tls failure", "dns failure", "connection failure", "双路径")):
        paths = finding.get("path_observations") or finding.get("paths") \
            or (proof or {}).get("path_observations") or (proof or {}).get("paths") or []
        successful = any(
            isinstance(row, dict) and (
                row.get("ok") is True or row.get("application_observed") is True
                or row.get("reachable") is True
                or (type(row.get("status") or row.get("latest_status")) is int
                    and 200 <= (row.get("status") or row.get("latest_status")) < 400)
            )
            for row in paths
        )
        failed = any(
            isinstance(row, dict) and (
                row.get("ok") is False or row.get("failed") is True
                or row.get("error") or row.get("failure")
            )
            for row in paths
        )
        if successful:
            base = "observation"
            rationale = "An alternate successful path limits the claim to path-specific reachability facts."
        elif failed or _proof_has(proof, "site_offline", "availability_impact"):
            base = "operational_issue"
            rationale = "Failures can support a bounded availability issue, not an unqualified offline claim."
        else:
            base = "observation"
            rationale = "Reachability evidence remains path-specific."
        required = ["all_relevant_paths", "resolver_route_tls_application_observations"]
    elif accepted and accepted.issubset(WEAK_PROOF_SCOPES):
        base = "observation"
        rationale = "Weak semantic or parser scope does not establish vulnerability impact."
        required = ["impact_specific_evidence"]
    elif accepted and accepted.issubset(_OBSERVATION_ONLY_SCOPES):
        base = "observation"
        rationale = "Scanner, fingerprint, rejection or equivalent-response signals need a separate impact proof."
        required = ["positive_behavioral_control", "negative_control", "actual_impact"]
    elif accepted:
        base = "vulnerability"
    else:
        # A scanner/fingerprint/note without accepted proof is never promoted by
        # this projection.  Current-Finding eligibility is checked separately.
        base = "observation"
        rationale = "No accepted proof scope is available; retain an observation only."

    submitted = finding.get("finding_class") or finding.get("classification")
    if submitted in {"observation", "hardening", "operational_issue"} \
            and base == "vulnerability" and not accepted:
        base = submitted
    return {
        "finding_class": base,
        "classification": base,
        "severity_cap": _cap_for(base, declared),
        "declared_severity_cap": declared,
        "rationale": rationale,
        "required_proof": required,
        "proof_scope": sorted(_accepted(proof)),
        "proof_scope_expanded": False,
    }


# Descriptive alias for callers that classify an observation before it becomes a
# Finding.  The proof-aware rules are identical.
classify_observation = classify_finding


def _guarded(text, match):
    prefix = text[max(0, match.start() - 24):match.start()]
    return _GUARD_RE.search(prefix.strip()) is not None


CLAIM_RULESET = "awa-report-claims/v2"
CLAIM_TYPES = tuple(code for code, _ in _ABSOLUTE_PATTERNS)


def _assertions(text):
    for code, pattern in _ABSOLUTE_PATTERNS:
        for match in pattern.finditer(text):
            if code == "all_complete" and text[max(0, match.start() - 2):match.start()].endswith(("没有", "未")):
                continue
            if not _guarded(text, match):
                yield code, match


def unverified_claim_summary(text):
    """Bound diagnostics independently of input size. No source excerpts leave the importer."""
    by_type = {}
    count = 0
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        for code, _ in _assertions(line):
            item = by_type.setdefault(code, {"claim_type": code, "first_line": number, "count": 0})
            item["count"] += 1
            count += 1
    return {"rules_version": CLAIM_RULESET, "ok": count == 0, "error_count": count,
            "issues": list(by_type.values())}


def _scope_allows(code, proof):
    if code == "takeover":
        accepted = _normalized(_accepted(proof))
        return bool(
            "subdomain_takeover" in accepted
            or {"service_reclaim", "original_hostname_content"}.issubset(accepted)
        )
    if code == "dangling":
        return _proof_has(proof, "dangling_cname", "dangling_subdomain")
    if code == "offline":
        return _proof_has(proof, "site_offline", "site_wide_offline")
    if code == "site_wide":
        return any(
            value == "site_wide" or value.startswith("site_wide_")
            for value in _normalized(_accepted(proof))
        )
    # Positive vulnerability proofs cannot establish universal safety or a
    # universal negative.  Use a bounded "not observed in these cases" claim.
    return False


def lint_claims(claims, *, proof=None, proof_scope=None, evidence_complete=None, source="claim"):
    """Lint text claims without changing their wording or proof scope."""
    if isinstance(claims, (str, dict)):
        claims = [claims]
    errors = []
    checked = 0
    for index, item in enumerate(claims or []):
        if isinstance(item, str):
            claim = {"text": item}
        elif isinstance(item, dict):
            claim = item
        else:
            errors.append({
                "code": "invalid_claim", "source": source, "index": index,
                "reason": "A claim must be text or an object containing text.",
            })
            continue
        text = claim.get("text", claim.get("title", ""))
        if not isinstance(text, str) or not text:
            continue
        checked += 1
        receipt = claim.get("proof") if isinstance(claim.get("proof"), dict) else proof
        selected_scope = claim.get("proof_scope", proof_scope)
        if receipt is None and selected_scope is not None:
            if isinstance(selected_scope, str):
                selected_scope = {"accepted": [selected_scope]}
            elif isinstance(selected_scope, list):
                selected_scope = {"accepted": selected_scope}
            if isinstance(selected_scope, dict):
                receipt = {"decision": "accepted", "proof_scope": selected_scope}
        complete = evidence_complete
        if complete is None:
            complete = _material_complete(receipt, claim.get("evidence_ids"))
        location = {
            "source": claim.get("source", source),
            "field": claim.get("field"),
            "finding_id": claim.get("finding_id"),
        }
        for code, match in _assertions(text):
            reason = None
            if not complete:
                reason = "Absolute claim lacks complete current proof material."
            elif not _scope_allows(code, receipt):
                reason = "Absolute claim is outside the accepted proof scope."
            if reason:
                errors.append({
                    **location,
                    "code": "unsupported_absolute_claim",
                    "claim_type": code,
                    "excerpt": match.group(0),
                    "reason": reason,
                    "proof_scope": sorted(_accepted(receipt)),
                    "evidence_complete": bool(complete),
                })
    return {
        "ok": not errors,
        "status": "passed" if not errors else "failed",
        "checked_claims": checked,
        "errors": errors,
        "error_count": len(errors),
    }


def lint_text(text, **kwargs):
    return lint_claims([text], **kwargs)


def _merge(name, results):
    errors = []
    for result in results:
        errors.extend(result.get("errors") or [])
    return {
        "ok": not errors,
        "status": "passed" if not errors else "failed",
        "checked_claims": sum(row.get("checked_claims", 0) for row in results),
        "checked_findings": sum(row.get("checked_findings", 0) for row in results),
        "errors": errors,
        "error_count": len(errors),
        "rules_version": CLAIM_RULESET,
        "stage": name,
    }


def lint_findings(findings, proofs=None):
    """Check claim scope, classification and severity for current projections."""
    proof_rows = proofs or {}
    if isinstance(proof_rows, (list, tuple)):
        proof_rows = {row.get("id"): row for row in proof_rows if isinstance(row, dict)}
    results = []
    errors = []
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        proof = proof_rows.get(finding.get("proof_receipt_id"))
        claims = []
        for field in ("title", "impact", "remediation", "design_intent", "actual_impact"):
            if isinstance(finding.get(field), str):
                claims.append({
                    "text": finding[field], "field": field,
                    "finding_id": finding.get("id"), "source": "finding",
                })
        for field in ("limitations", "unexecuted_preconditions"):
            for value in finding.get(field) or []:
                if isinstance(value, str):
                    claims.append({
                        "text": value, "field": field,
                        "finding_id": finding.get("id"), "source": "finding",
                    })
        complete = _material_complete(proof, finding.get("evidence_ids"))
        result = lint_claims(
            claims, proof=proof, evidence_complete=complete, source="finding")
        results.append(result)
        classification = classify_finding(finding, proof)
        severity = finding.get("severity")
        cap = classification["severity_cap"]
        if severity in SEVERITY_ORDER and SEVERITY_ORDER[severity] > SEVERITY_ORDER[cap]:
            errors.append({
                "code": "severity_cap_exceeded",
                "source": "finding", "finding_id": finding.get("id"),
                "severity": severity, "severity_cap": cap,
                "finding_class": classification["finding_class"],
                "reason": "Finding severity exceeds the proof-aware or declared cap.",
            })
        submitted = finding.get("finding_class") or finding.get("classification")
        if submitted == "vulnerability" and classification["finding_class"] != "vulnerability":
            errors.append({
                "code": "classification_overstated",
                "source": "finding", "finding_id": finding.get("id"),
                "submitted": submitted,
                "supported": classification["finding_class"],
                "reason": classification["rationale"],
            })
        if finding.get("current") is True and not complete:
            errors.append({
                "code": "proof_material_incomplete",
                "source": "finding", "finding_id": finding.get("id"),
                "reason": "A current Finding requires accepted, complete receipt material.",
            })
    result = _merge("finding", results)
    result["errors"].extend(errors)
    result["error_count"] = len(result["errors"])
    result["ok"] = not result["errors"]
    result["status"] = "passed" if result["ok"] else "failed"
    result["checked_findings"] = len(findings or [])
    return result


def lint_report(text, *, findings=(), proofs=None, stage="draft"):
    """Lint final rendered prose, resolving a Finding title to its own receipt.

    A valid scoped claim in a Finding row therefore remains valid, while the
    same absolute claim in an unattributed executive sentence still fails.
    """
    proof_rows = proofs or {}
    if isinstance(proof_rows, (list, tuple)):
        proof_rows = {row.get("id"): row for row in proof_rows if isinstance(row, dict)}
    results = [lint_findings(findings, proof_rows)]
    for line in (text or "").splitlines():
        selected = None
        for finding in findings or []:
            title = finding.get("title") if isinstance(finding, dict) else None
            if isinstance(title, str) and title and title in line:
                selected = finding
                break
        receipt = proof_rows.get(selected.get("proof_receipt_id")) if selected else None
        complete = _material_complete(
            receipt, selected.get("evidence_ids")) if selected else False
        results.append(lint_claims([{
            "text": line, "source": "rendered_report", "field": stage,
            "finding_id": selected.get("id") if selected else None,
        }], proof=receipt, evidence_complete=complete, source="rendered_report"))
    return _merge(stage, results)


def require_claim_lint(result):
    if not isinstance(result, dict) or not result.get("ok"):
        errors = (result or {}).get("errors") if isinstance(result, dict) else None
        raise EngineError(
            "v2_report_claim",
            "Report claim lint failed; narrow the claim to current proof material",
            {"errors": (errors or [])[:50]},
        )
    return result


__all__ = [
    "FINDING_CLASSES", "SEVERITY_ORDER", "classify_finding",
    "classify_observation", "lint_claims", "lint_findings", "lint_report",
    "lint_text", "require_claim_lint",
]
