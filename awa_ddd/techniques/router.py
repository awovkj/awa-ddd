"""FeatureObservation → TechniqueSpec routing with explicit preparation/gaps."""
from __future__ import annotations

import copy

from ..domain.feature_observation import validate_feature_observation
from ..domain.gap import new_capability_gap
from ..domain.technique import _fail, technique_binding
from .loader import TechniqueCatalog, default_catalog

ROUTE_STATUSES = {"planned", "preparation_required", "capability_gap"}
READY_STATES = {"ready", "active", "available", "verified"}


def _scope(observation):
    return observation["operation_id"] + (
        "#" + observation["input_key"] if observation.get("input_key") else "")


def _source_refs(observation):
    return ["snapshot:" + observation["source_snapshot_id"]] + [
        "evidence:" + item for item in observation["observation_evidence_ids"]]


def _gap(observation, *, technique_id, provider_profile, missing_contracts,
         unblock_action, reason):
    gap = new_capability_gap(
        campaign_id=observation.get("campaign_id"),
        universe_id=observation["universe_id"],
        scope=_scope(observation), technique_id=technique_id,
        required_provider_profile=provider_profile,
        missing_contracts=missing_contracts, unblock_action=unblock_action,
        source_refs=_source_refs(observation), reason=reason,
    )
    return {
        "status": "capability_gap",
        "observation_id": observation["id"],
        "technique_id": technique_id,
        "gap_id": gap["id"],
        "gap": gap,
        "missing_contracts": list(missing_contracts),
        "unblock_action": unblock_action,
    }


def _ready_items(value):
    """Normalize an explicit caller assertion about current local capabilities."""
    if value is None:
        return set(), {}
    if isinstance(value, (list, tuple, set)):
        return set(value), {item: True for item in value}
    if not isinstance(value, dict):
        _fail("route context capabilities must be arrays or objects", path="context")
    ready = set()
    details = {}
    for key, item in value.items():
        details[key] = item
        if item is True:
            ready.add(key)
        elif isinstance(item, str) and item in READY_STATES:
            ready.add(key)
        elif isinstance(item, dict) and item.get("ready") is True \
                and item.get("proof_eligible") is True:
            ready.add(key)
    return ready, details


def _provider_gap(observation, entry, provider_details):
    spec = entry["technique"]
    profiles = spec["provider_profiles"]
    required = profiles[0] if profiles else "provider." + spec["technique_id"]
    contracts = []
    if not profiles:
        contracts.append("reviewed_provider_profile")
        contracts.append("typed_oracle_implementation:" + spec["oracle"]["type"])
    ready, details = _ready_items(provider_details)
    for profile in profiles:
        if profile not in ready:
            contracts.extend([profile + ".ready", profile + ".proof_eligible"])
    if not contracts:
        return None
    return _gap(
        observation, technique_id=spec["technique_id"], provider_profile=required,
        missing_contracts=contracts,
        unblock_action="Register and verify the required ProviderProfile and typed oracle; "
                       "then route a fresh FeatureObservation.",
        reason="Provider/oracle capability is not ready for " + spec["technique_id"],
    )


def route_feature_observation(observation, *, context=None, catalog=None):
    """Return exactly one of planned/preparation_required/capability_gap.

    Routing only compiles a plan seed.  It does not create a Finding, dispatch a
    request, mark an obligation tested, or interpret references as instructions.
    """
    observation = validate_feature_observation(observation)
    context = context or {}
    if not isinstance(context, dict):
        _fail("Route context must be an object", path="context")
    catalog = catalog or default_catalog()
    if not isinstance(catalog, TechniqueCatalog):
        _fail("catalog must be a TechniqueCatalog", path="catalog")
    feature_text = " ".join(str(observation.get(key) or "") for key in (
        "feature_kind", "input_key", "operation_id"))
    matches = catalog.match(
        feature_kind=observation["feature_kind"], protocol=observation["protocol"],
        text=feature_text, technique_hint=observation.get("technique_hint"))
    if not matches:
        hint = observation.get("technique_hint")
        if hint:
            hinted = catalog.entry(hint)
            if hinted is not None:
                spec = hinted["technique"]
                profiles = spec["provider_profiles"]
                return _gap(
                    observation, technique_id=hint,
                    provider_profile=profiles[0] if profiles else "provider." + hint,
                    missing_contracts=["protocol_support:" + observation["protocol"],
                                       "trigger_protocol_mismatch"],
                    unblock_action="Add a reviewed protocol adapter and matching trigger for "
                                   + observation["protocol"] + "; retain the original obligation.",
                    reason="Technique hint is incompatible with the observed protocol",
                )
        technique_id = hint or "unmapped." + observation["feature_kind"]
        missing = ["reviewed_technique_definition:" + technique_id]
        if hint:
            missing.append("active_or_reviewed_pack_binding")
        else:
            missing.append("dedicated_technique_or_explicit_mapping")
        return _gap(
            observation, technique_id=technique_id,
            provider_profile="technique.router", missing_contracts=missing,
            unblock_action="Add a conflict-free reviewed TechniquePack or bind the feature "
                           "to an existing reviewed technique; retain the original obligation.",
            reason="No reviewed TechniqueSpec matches feature " + observation["feature_kind"],
        )
    if len(matches) > 1:
        candidates = sorted(row["technique"]["technique_id"] for row in matches)
        return _gap(
            observation, technique_id="router." + observation["feature_kind"],
            provider_profile="technique.router",
            missing_contracts=["unique_technique_route", "ambiguous_candidates:" + ",".join(candidates)],
            unblock_action="Disambiguate technique_hint or tighten trigger rules and bump the pack version.",
            reason="Multiple TechniqueSpecs match the same feature without an exact hint",
        )
    entry = matches[0]
    spec = entry["technique"]
    provider_gap = _provider_gap(observation, entry, context.get("provider_profiles"))
    if provider_gap is not None:
        return provider_gap

    available_observations, _ = _ready_items(context.get("observations"))
    available_preconditions, _ = _ready_items(
        context.get("preconditions", context.get("missing_context")))
    missing = []
    if observation["status"] == "unknown":
        missing.append("current_observation")
    elif observation["status"] == "inferred":
        missing.append("independent_observation_confirmation")
    missing.extend(item for item in spec["required_observations"]
                   if item not in available_observations)
    missing.extend(item for item in spec["missing_context"]
                   if item not in available_preconditions)
    missing = list(dict.fromkeys(missing))
    if missing:
        tasks = [{
            "kind": "prepare_context",
            "technique_id": spec["technique_id"],
            "missing_context": missing,
            "unblock_action": "Supply the named current, source-bound context and route again; "
                              "do not mark the obligation tested.",
            "source_refs": _source_refs(observation),
        }]
        return {
            "status": "preparation_required",
            "observation_id": observation["id"],
            "technique_id": spec["technique_id"],
            "pack_id": entry["pack"]["pack_id"],
            "pack_version": entry["pack"]["version"],
            "missing_context": missing,
            "preparation_tasks": tasks,
        }

    binding = technique_binding(entry["pack"], spec)
    result = {
        "status": "planned",
        "observation_id": observation["id"],
        **binding,
        "family": spec["family"],
        "security_property": spec["security_property"],
        "provider_profiles": copy.deepcopy(spec["provider_profiles"]),
        "oracle": copy.deepcopy(spec["oracle"]),
        "controls": copy.deepcopy(spec["controls"]),
        "evidence_card": catalog.evidence_card(spec["technique_id"]),
        "dispatched": False,
    }
    if spec["family"] is None:
        result.update({
            "plan_kind": "source_candidate",
            "candidate_seed": {
                "operation_id": observation["operation_id"],
                "input_key": observation.get("input_key"),
                "feature_kind": observation["feature_kind"],
                "source_refs": _source_refs(observation),
                "confirmation": "unverified",
            },
            "hypothesis_seed": None,
        })
    else:
        result.update({
            "plan_kind": "hypothesis",
            "hypothesis_seed": {
                "family": spec["family"],
                "security_property": spec["security_property"],
                "operation_id": observation["operation_id"],
                "input_key": observation.get("input_key"),
                "protocol": observation["protocol"],
                "technique_id": spec["technique_id"],
                "pack_id": entry["pack"]["pack_id"],
                "pack_version": entry["pack"]["version"],
                "pack_digest": entry["pack"]["digest"],
            },
        })
    return result


route = route_feature_observation


class TechniqueRouter:
    def __init__(self, catalog=None):
        self.catalog = catalog or default_catalog()

    def route(self, observation, *, context=None):
        return route_feature_observation(observation, context=context, catalog=self.catalog)

    def route_many(self, observations, *, contexts=None):
        contexts = contexts or {}
        rows = [self.route(observation, context=contexts.get(observation.get("id"), {}))
                for observation in observations]
        counts = {status: 0 for status in sorted(ROUTE_STATUSES)}
        for row in rows:
            counts[row["status"]] += 1
        return {"routes": rows, "counts": counts, "total": len(rows)}


def hypothesis_kwargs(route_result):
    """Extract only constructor fields; reject preparation/gap outcomes."""
    if route_result.get("status") != "planned" or route_result.get("plan_kind") != "hypothesis":
        _fail("Only a planned Finding-family route can compile a Hypothesis", path="route")
    return copy.deepcopy(route_result["hypothesis_seed"])
