"""Explicit gaps: missing surface, semantics, family coverage or provider readiness."""
from __future__ import annotations

from .common import enum, optional_text, sequence, stable_id, text
from .technique import PROFILE_RE, validate_technique_id
from ..store import EngineError

KINDS = {"route", "page", "function", "operation", "input", "consumer", "family", "capability",
         "prerequisite", "unknown_extent"}
NEXT_ACTIONS = {"recon.snapshot", "recon.import", "recon.routes", "recon.capabilities",
                "review.disposition", "test.run", "campaign.next", "preparation"}


def capability_detail(*, technique_id, required_provider_profile, missing_contracts,
                      unblock_action, source_refs=None):
    """Closed, machine-readable detail shared by router, planner and report."""
    validate_technique_id(technique_id)
    if not isinstance(required_provider_profile, str) \
            or not PROFILE_RE.fullmatch(required_provider_profile):
        raise EngineError("invalid_input", "required_provider_profile must be a stable profile ID")
    if not isinstance(missing_contracts, list) or not missing_contracts \
            or any(not isinstance(item, str) or not item.strip() for item in missing_contracts) \
            or len(set(missing_contracts)) != len(missing_contracts):
        raise EngineError("invalid_input", "missing_contracts must be a nonempty unique string array")
    if not isinstance(unblock_action, str) or not unblock_action.strip():
        raise EngineError("invalid_input", "unblock_action must be a nonempty string")
    refs = list(source_refs or [])
    if any(not isinstance(item, str) or not item.strip() for item in refs) \
            or len(set(refs)) != len(refs):
        raise EngineError("invalid_input", "source_refs must be a unique string array")
    return {
        "technique_id": technique_id,
        "required_provider_profile": required_provider_profile,
        "missing_contracts": list(missing_contracts),
        "unblock_action": unblock_action,
        "source_refs": refs,
    }


def new_capability_gap(*, scope, technique_id, required_provider_profile,
                       missing_contracts, unblock_action, source_refs=None,
                       reason=None, campaign_id=None, universe_id=None,
                       hypothesis_id=None):
    detail = capability_detail(
        technique_id=technique_id,
        required_provider_profile=required_provider_profile,
        missing_contracts=missing_contracts,
        unblock_action=unblock_action,
        source_refs=source_refs,
    )
    return new_gap(
        kind="capability", scope=scope,
        reason=reason or "Technique capability is unavailable: " + technique_id,
        next_action="recon.capabilities", detail=detail,
        campaign_id=campaign_id, universe_id=universe_id,
        hypothesis_id=hypothesis_id,
    )


def new_gap(*, kind, scope, reason, next_action, detail=None, hypothesis_id=None,
            campaign_id=None, universe_id=None):
    enum(kind, "gap_kind", KINDS)
    text(scope, "gap_scope", maximum=512)
    text(reason, "gap_reason", maximum=1024)
    enum(next_action, "gap_next_action", NEXT_ACTIONS)
    identity = {
        "campaign_id": campaign_id,
        "universe_id": universe_id,
        "kind": kind,
        "scope": scope,
        "reason": reason,
        "hypothesis": hypothesis_id,
    }
    return {
        "id": stable_id("GAP", identity),
        "schema": 2,
        "campaign_id": optional_text(campaign_id, "campaign_id", maximum=128),
        "universe_id": optional_text(universe_id, "universe_id", maximum=128),
        "kind": kind,
        "scope": scope,
        "reason": reason,
        "next_action": next_action,
        "detail": detail if isinstance(detail, dict) else {},
        "hypothesis_id": optional_text(hypothesis_id, "hypothesis_id", maximum=128),
        "status": "open",
        "created_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
    }


def summary(gaps):
    counts = {}
    for gap in gaps:
        if gap.get("status", "open") == "open":
            counts[gap["kind"]] = counts.get(gap["kind"], 0) + 1
    return {"open_total": sum(counts.values()), "by_kind": counts}
