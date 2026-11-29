"""Attempt-aware, fair hypothesis scheduling with persistent claims and cursors."""
from __future__ import annotations

from datetime import datetime, timezone

from ..domain.hypothesis import requires_preparation
from ..domain.repository import Repository
from ..domain.common import fail, integer, stable_id, text, utc_now

FAMILY_COST = {
    "sql_injection": 1.0, "xss": 1.4, "ssrf": 1.2, "xxe": 1.1,
    "path_traversal": 1.0, "command_injection": 1.3, "template_injection": 1.2,
    "deserialization": 1.3, "file_upload": 1.4, "business_logic": 1.5,
    "access_control": 1.1, "generic": 0.8,
}
EXPLOITABILITY = {
    "sql_injection": 1.6, "command_injection": 1.5, "template_injection": 1.5,
    "deserialization": 1.4, "xss": 1.35, "ssrf": 1.3, "xxe": 1.2,
    "file_upload": 1.2, "path_traversal": 1.25, "access_control": 1.2,
    "business_logic": 1.1, "generic": 0.75,
}
_PREP_ACTIONS = {
    "actual_input_consumer": (
        "surface.declare_consumer",
        "Identify and declare the input's actual consumer.",
    ),
    "verified_principal_and_roles": (
        "identity.verify",
        "Verify the principal and its server-side role binding.",
    ),
    "verified_tenant_membership": (
        "identity.verify",
        "Verify the principal's server-side tenant membership.",
    ),
    "owned_test_fixture": (
        "identity.resource",
        "Create and bind a disposable test resource.",
    ),
    "state_readback": (
        "scenario.preflight",
        "Prepare same-identity, same-resource readbacks around the state change.",
    ),
    "exact_authorized_url": (
        "recon.snapshot",
        "Bind the exact authorized URL and request method.",
    ),
    "current_http_observation": (
        "recon.snapshot",
        "Collect a current normal-business HTTP observation.",
    ),
}


def _now():
    return datetime.now(timezone.utc)


def _age_days(value):
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            return 0.0
        return max(0.0, (_now() - parsed).total_seconds() / 86400)
    except (TypeError, ValueError):
        return 0.0


def _cooldown_active(hypothesis):
    attempt = hypothesis.get("attempt") or {}
    if attempt.get("consecutive_failures", 0) < 2:
        return False
    until = attempt.get("cooldown_until")
    if not until:
        return False
    try:
        return datetime.fromisoformat(until) > _now()
    except (TypeError, ValueError):
        return False


def score(hypothesis, *, family_totals, family_tested, operation_importance=1.0, provider_cost=1.0):
    family = hypothesis.get("family", "generic")
    total = max(1, family_totals.get(family, 1))
    tested = min(total, family_tested.get(family, 0))
    gap_weight = 1.0 + (1.0 - tested / total)
    readiness = 0.2 if requires_preparation(hypothesis) else 1.0
    aging = min(1.5, 1.0 + _age_days(hypothesis.get("created_at")) * 0.05)
    cost = max(0.2, FAMILY_COST.get(family, 1.0) * provider_cost)
    value = (gap_weight * EXPLOITABILITY.get(family, 0.8) * operation_importance
             * readiness * aging / cost)
    return {
        "score": round(value, 6),
        "family_gap_weight": round(gap_weight, 6),
        "exploitability": EXPLOITABILITY.get(family, 0.8),
        "operation_importance": operation_importance,
        "readiness": readiness,
        "aging": round(aging, 6),
        "cost": round(cost, 6),
    }


def _operation_importance(universe, hypothesis):
    operation = next((row for row in universe.get("operations", [])
                      if row.get("operation_id") == hypothesis.get("operation_id")), None)
    if not operation:
        return 1.2 if str(hypothesis.get("operation_id", "")).startswith("PAGE:") else 1.0
    value = 1.0
    if operation.get("method") not in {"GET", "HEAD", "OPTIONS"}:
        value += 0.4
    if operation.get("auth") in {"authenticated", "restricted"}:
        value += 0.2
    if operation.get("ownership"):
        value += 0.2
    return value


def candidates(project, campaign, universe):
    """Return (ready, preparation) lists; never mutates attempt history."""
    repository = Repository(project)
    if campaign.get("universe_id") != universe.get("id"):
        fail("v2_campaign_scope", "Scheduler universe does not belong to the campaign")
    from ..engagement import classify_work
    from ..upgrade_api import current_directive
    directive = current_directive(project)
    hypotheses = [
        row for row in repository.list_campaign(
            "hypothesis", campaign["id"], limit=None)[0]
        if not row.get("superseded")
        and row.get("universe_id") == universe.get("id")
        and classify_work(directive, family=row.get("family"),
                          operation_id=row.get("operation_id"))["generate_tasks"]
    ]
    family_totals, family_tested = {}, {}
    for row in hypotheses:
        family_totals[row["family"]] = family_totals.get(row["family"], 0) + 1
        if row.get("status") in {"supported", "refuted"}:
            family_tested[row["family"]] = family_tested.get(row["family"], 0) + 1
    by_family = {}
    preparation = []
    for hypothesis in hypotheses:
        from ..assessment_mode import mode as project_mode, stop_receipt
        operation = project.get("operation", hypothesis.get("operation_id"), required=False)
        stopped = stop_receipt(project, operation) if operation is not None else None
        if project_mode(project) == "src" and operation is not None \
                and (stopped or operation["method"] not in {"GET", "HEAD", "OPTIONS"}):
            preparation.append({
                "hypothesis_id": hypothesis["id"],
                "family": hypothesis["family"],
                "operation_id": operation["id"],
                "reason": "stopped_at_evidence" if stopped else "src_write_denied",
                "next_action": "review.evidence" if stopped else "recon.snapshot",
                "automatic_execution_allowed": False,
                "detail": (
                    "SRC mode preserves direct evidence and untested scope; "
                    "it does not execute denied writes to pad coverage."
                ),
            })
            continue
        if hypothesis.get("status") not in {"ready", "unplanned"}:
            if requires_preparation(hypothesis):
                preparation.append(_preparation_entry(hypothesis))
            continue
        lease = hypothesis.get("lease")
        if lease and lease.get("expires_at"):
            try:
                if datetime.fromisoformat(lease["expires_at"]) > _now():
                    continue
            except (TypeError, ValueError):
                pass
        if _cooldown_active(hypothesis):
            preparation.append({
                "hypothesis_id": hypothesis["id"], "family": hypothesis["family"],
                "reason": "attempt_cooldown",
                "next_action": "campaign.next",
                "detail": (
                    "Two consecutive attempts made no progress. Change the "
                    "family, operation or prerequisite before retrying."
                ),
            })
            continue
        score_row = score(hypothesis, family_totals=family_totals, family_tested=family_tested,
                          operation_importance=_operation_importance(universe, hypothesis))
        by_family.setdefault(hypothesis["family"], []).append((score_row, hypothesis))
    for family_rows in by_family.values():
        family_rows.sort(key=lambda item: (-item[0]["score"], item[1]["id"]))
    return by_family, preparation

def _preparation_entry(hypothesis):
    missing = hypothesis.get("missing_context") or []
    actions = []
    for item in missing:
        action, reason = _PREP_ACTIONS.get(
            item,
            (
                "action.help",
                "Inspect the exact inputs, existing evidence and collection path.",
            ),
        )
        actions.append({
            "missing_context": item,
            "action": action,
            "reason": reason,
            "help_input": {"name": action},
            "automatic_execution_allowed": False,
        })
    return {
        "hypothesis_id": hypothesis["id"],
        "family": hypothesis["family"],
        "operation_id": hypothesis.get("operation_id"),
        "missing_context": missing,
        "status": hypothesis.get("status"),
        "next_action": actions[0]["action"] if actions else "action.help",
        "preparation_actions": actions,
        "automatic_execution_allowed": False,
    }

def next_hypotheses(project, campaign, universe, *, limit=3):
    """Return complete scheduling rows in fair family order.

    If only one family is ready the result contains one family; diversity is
    never fabricated.  ``next`` does not increment attempt counts.
    """
    integer(limit, "limit", minimum=1, maximum=25)
    by_family, preparation = candidates(project, campaign, universe)
    families = sorted(by_family)
    if not families:
        return [], preparation, {"families_ready": 0, "diversity": 0, "score_model": "family_gap_v1"}
    cursor = (campaign.get("cursor") or {}).get("family_index", 0)
    # Start round-robin at the persisted cursor so long histories do not starve later families.
    ordered = families[cursor % len(families):] + families[:cursor % len(families)]
    selected = []
    depth = 0
    while len(selected) < limit:
        # One hypothesis per family is the default breadth guarantee. Only
        # take a second hypothesis from a family when there are enough
        # families to preserve the requested diversity; never pad a short
        # ready set with same-family duplicates.
        if depth > 0 and len(families) < limit:
            break
        progressed = False
        for family in ordered:
            rows = by_family.get(family, [])
            if depth < len(rows):
                selected.append(rows[depth])
                progressed = True
                if len(selected) >= limit:
                    break
        if not progressed:
            break
        depth += 1
    families_selected = []
    for _, hypothesis in selected:
        if hypothesis["family"] not in families_selected:
            families_selected.append(hypothesis["family"])
    campaign["cursor"] = {"family_index": (cursor + len(families_selected)) % len(families),
                          "operation_index": 0, "offset": 0}
    return selected, preparation[:max(20, limit * 2)], {
        "families_ready": len(families),
        "diversity": len(families_selected),
        "score_model": "family_gap_v1",
    }


def claim(project, hypothesis_id, *, worker_id, ttl_seconds=300,
          campaign_id=None, expected_revision=None):
    repository = Repository(project)
    hypothesis = repository.get("hypothesis", hypothesis_id)
    campaign = repository.get("campaign", campaign_id or hypothesis.get("campaign_id"))
    if hypothesis.get("campaign_id") != campaign.get("id"):
        fail("v2_campaign_scope", "Hypothesis does not belong to the requested campaign")
    if campaign.get("state") != "active":
        fail("v2_campaign_state", "Only an active campaign can claim hypotheses")
    if hypothesis.get("universe_id") != campaign.get("universe_id"):
        fail("v2_campaign_scope", "Hypothesis universe does not belong to the campaign")
    if hypothesis.get("superseded") or hypothesis.get("status") in {
            "supported", "refuted", "inconclusive", "not_applicable"}:
        fail("v2_scheduler_claim", "Only non-terminal hypotheses can be claimed")
    live_revision = repository.get_revision("hypothesis", hypothesis["id"])
    if expected_revision is not None and live_revision != expected_revision:
        fail("revision_conflict", "Hypothesis changed after it was read",
             expected_revision=expected_revision, current_revision=live_revision)
    lease = hypothesis.get("lease")
    if lease and lease.get("expires_at"):
        try:
            expires_at = datetime.fromisoformat(lease["expires_at"])
        except (TypeError, ValueError):
            expires_at = None
        if expires_at is not None and expires_at > _now() and lease.get("worker_id") != worker_id:
            fail("v2_scheduler_lease", "Hypothesis is already claimed by another worker")
    from datetime import timedelta
    worker_id = text(worker_id, "worker_id", maximum=128)
    claimed_at = utc_now()
    ttl_seconds = integer(ttl_seconds, "ttl_seconds", minimum=1, maximum=86400)
    hypothesis["lease"] = {
        "worker_id": worker_id,
        "campaign_id": campaign["id"],
        "fence": stable_id("HLS", {
            "hypothesis_id": hypothesis["id"],
            "campaign_id": campaign["id"],
            "worker_id": worker_id,
            "expected_revision": live_revision,
            "claimed_at": claimed_at,
        }),
        "claimed_at": claimed_at,
        "expires_at": (_now() + timedelta(seconds=ttl_seconds)).isoformat(),
    }
    repository.save("hypothesis", hypothesis, expected_revision=live_revision)
    return hypothesis["lease"]


def release(project, hypothesis_id, *, worker_id, campaign_id=None, fence=None):
    repository = Repository(project)
    hypothesis = repository.get("hypothesis", hypothesis_id)
    campaign = repository.get("campaign", campaign_id or hypothesis.get("campaign_id"))
    if hypothesis.get("campaign_id") != campaign.get("id"):
        fail("v2_campaign_scope", "Hypothesis does not belong to the requested campaign")
    lease = hypothesis.get("lease") or {}
    if lease.get("worker_id") != worker_id:
        fail("v2_scheduler_lease", "Only the claiming worker can release this hypothesis")
    if fence is not None and lease.get("fence") != fence:
        fail("v2_scheduler_fence", "Hypothesis lease fence does not match")
    revision = repository.get_revision("hypothesis", hypothesis["id"])
    hypothesis["lease"] = None
    repository.save("hypothesis", hypothesis, expected_revision=revision)
    return {"hypothesis_id": hypothesis_id, "released": True,
            "campaign_id": campaign["id"]}
