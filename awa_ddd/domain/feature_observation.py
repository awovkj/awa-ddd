"""Immutable feature-level observations used by the TechniqueRouter."""
from __future__ import annotations

import copy
from datetime import datetime

from .common import digest, stable_id, utc_now
from .technique import (
    CONTEXT_RE,
    PROTOCOLS,
    _fail,
    _object,
    _strings,
    _text,
    validate_technique_id,
)

SCHEMA = "awa-feature-observation/v1"
STATUSES = {"observed", "inferred", "unknown"}
FIELDS = {
    "id", "schema", "campaign_id", "universe_id", "operation_id", "input_key",
    "feature_kind", "technique_hint", "protocol", "source_snapshot_id",
    "observation_evidence_ids", "status", "digest", "created_at",
}


def _optional_text(value, path, maximum=128):
    if value is None:
        return None
    return _text(value, path, maximum=maximum)


def _content(row):
    return {key: copy.deepcopy(row.get(key)) for key in (
        "schema", "campaign_id", "universe_id", "operation_id", "input_key",
        "feature_kind", "technique_hint", "protocol", "source_snapshot_id",
        "observation_evidence_ids", "status",
    )}


def new_feature_observation(*, campaign_id=None, universe_id, operation_id, input_key=None,
                            feature_kind, technique_hint=None, protocol="http",
                            source_snapshot_id, observation_evidence_ids=None,
                            status="observed", created_at=None):
    """Create a self-digesting observation; this performs no target I/O."""
    row = {
        "schema": SCHEMA,
        "campaign_id": campaign_id,
        "universe_id": universe_id,
        "operation_id": operation_id,
        "input_key": input_key,
        "feature_kind": feature_kind,
        "technique_hint": technique_hint,
        "protocol": protocol,
        "source_snapshot_id": source_snapshot_id,
        "observation_evidence_ids": list(observation_evidence_ids or []),
        "status": status,
    }
    content = _content(row)
    row = {
        "id": stable_id("FOBS", content),
        **content,
        "digest": digest(content),
        "created_at": created_at or utc_now(),
    }
    return validate_feature_observation(row)


def validate_feature_observation(row):
    _object(row, "feature_observation")
    if set(row) != FIELDS:
        missing = sorted(FIELDS - set(row))
        unknown = sorted(set(row) - FIELDS)
        _fail("FeatureObservation fields differ from the closed schema; missing=%r unknown=%r"
              % (missing, unknown), path="feature_observation")
    result = copy.deepcopy(row)
    if result["schema"] != SCHEMA:
        _fail("Unsupported FeatureObservation schema", path="feature_observation/schema")
    _text(result["id"], "feature_observation/id", maximum=128)
    _optional_text(result["campaign_id"], "feature_observation/campaign_id")
    _text(result["universe_id"], "feature_observation/universe_id", maximum=128)
    _text(result["operation_id"], "feature_observation/operation_id", maximum=128)
    _optional_text(result["input_key"], "feature_observation/input_key")
    _text(result["feature_kind"], "feature_observation/feature_kind", maximum=128)
    if not CONTEXT_RE.fullmatch(result["feature_kind"]):
        _fail("feature_kind must be a stable lowercase identifier",
              path="feature_observation/feature_kind")
    if result["technique_hint"] is not None:
        validate_technique_id(result["technique_hint"], path="feature_observation/technique_hint")
    if result["protocol"] not in PROTOCOLS:
        _fail("Unsupported FeatureObservation protocol", path="feature_observation/protocol")
    _text(result["source_snapshot_id"], "feature_observation/source_snapshot_id", maximum=128)
    _strings(result["observation_evidence_ids"], "feature_observation/observation_evidence_ids",
             maximum=256)
    if result["status"] not in STATUSES:
        _fail("Unknown FeatureObservation status", path="feature_observation/status")
    if result["status"] == "observed" and not result["observation_evidence_ids"]:
        _fail("observed FeatureObservation requires source evidence",
              path="feature_observation/observation_evidence_ids")
    _text(result["digest"], "feature_observation/digest", maximum=64)
    actual = digest(_content(result))
    if result["digest"] != actual:
        _fail("FeatureObservation digest mismatch", path="feature_observation/digest",
              code="source_snapshot_conflict")
    expected_id = stable_id("FOBS", _content(result))
    if result["id"] != expected_id:
        _fail("FeatureObservation ID does not match its stable content identity",
              path="feature_observation/id", code="source_snapshot_conflict")
    try:
        parsed = datetime.fromisoformat(result["created_at"])
        if parsed.tzinfo is None:
            raise ValueError()
    except (TypeError, ValueError):
        _fail("created_at must be timezone-aware ISO-8601", path="feature_observation/created_at")
    return result


def public_view(observation):
    """Detached read model; evidence IDs remain references, not embedded content."""
    return copy.deepcopy(validate_feature_observation(observation))
