"""Versioned, reviewed TechniquePack documents and read-only projections.

The pack format is deliberately JSON-only and validated here without a schema
library.  References are provenance, never executable instructions.  A pack's
``digest`` is SHA-256 over canonical JSON with the digest field removed; resource
paths and formatting therefore do not become part of a technique's identity.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re

from ..store import EngineError, canonical
from .taxonomy import FAMILIES, FAMILY_ORACLE, canonical_family

SCHEMA = "awa-technique-pack/v1"
LIFECYCLES = {"draft", "reviewed", "active", "deprecated"}
LOADABLE_LIFECYCLES = {"reviewed", "active"}
STOP_SCOPES = {"technique", "operation", "campaign"}
ON_UNSUPPORTED = {"capability_gap"}
SEVERITIES = {"critical", "high", "medium", "low", "info"}
PROTOCOLS = {"http", "graphql", "websocket", "page", "field", "network", "http2", "saml", "xml"}
CONTROL_ROLES = {
    "normal", "attack", "negative", "recovery", "sensitivity",
    "anonymous", "allowed", "forbidden", "readback", "cleanup",
}
TECHNIQUE_ID_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
PACK_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CONTEXT_RE = re.compile(r"^[a-z][a-z0-9_]{0,127}$")
PROFILE_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")

PACK_REQUIRED = {
    "schema", "pack_id", "version", "digest", "source_skill", "source_digest",
    "reviewer", "lifecycle", "techniques",
}
PACK_OPTIONAL = {"description", "reviewed_at", "source_refs"}
TECHNIQUE_REQUIRED = {
    "technique_id", "family", "security_property", "protocols", "trigger",
    "required_observations", "preconditions", "missing_context", "provider_profiles",
    "controls", "oracle", "proof_scope", "not_proof", "severity_cap", "stop_scope",
    "on_unsupported", "references",
}
TECHNIQUE_OPTIONAL = {
    "recognition", "success_observation", "false_positive_rules", "stop_and_cleanup",
}
TRIGGER_REQUIRED = {"feature_kinds"}
TRIGGER_OPTIONAL = {"keywords", "input_patterns"}
ORACLE_REQUIRED = {"type", "version"}
ORACLE_OPTIONAL = {"profile", "expected_observation"}
REFERENCE_REQUIRED = {"source_skill", "locator", "digest"}
REFERENCE_OPTIONAL = {"note"}


def _fail(message, *, path=None, code="invalid_input"):
    details = {"path": path} if path else None
    raise EngineError(code, message, details)


def _object(value, path):
    if not isinstance(value, dict):
        _fail(path + " must be an object", path=path)
    return value


def _keys(value, required, optional, path):
    _object(value, path)
    if any(not isinstance(key, str) for key in value):
        _fail(path + " object keys must be strings", path=path)
    missing = sorted(required - set(value))
    unknown = sorted(set(value) - required - optional)
    if missing:
        _fail(path + " is missing fields: " + ", ".join(missing), path=path)
    if unknown:
        _fail(path + " has unknown fields: " + ", ".join(unknown), path=path)


def _text(value, path, *, maximum=4000, allow_empty=False):
    if not isinstance(value, str):
        _fail(path + " must be a string", path=path)
    if value != value.strip():
        _fail(path + " must not have surrounding whitespace", path=path)
    if not allow_empty and not value:
        _fail(path + " must be nonempty", path=path)
    if len(value) > maximum:
        _fail(path + " exceeds its byte-independent character budget", path=path)
    return value


def _boolean(value, path):
    if type(value) is not bool:
        _fail(path + " must be a boolean", path=path)
    return value


def _list(value, path, *, maximum=256, allow_empty=True):
    if not isinstance(value, list) or len(value) > maximum:
        _fail(path + f" must be an array of at most {maximum} entries", path=path)
    if not allow_empty and not value:
        _fail(path + " must not be empty", path=path)
    return value


def _strings(value, path, *, maximum=256, allow_empty=True, pattern=None, unique=True):
    rows = _list(value, path, maximum=maximum, allow_empty=allow_empty)
    result = []
    for index, item in enumerate(rows):
        item_path = f"{path}/{index}"
        _text(item, item_path, maximum=256)
        if pattern is not None and not pattern.fullmatch(item):
            _fail(item_path + " has an invalid machine identifier", path=item_path)
        if unique and item in result:
            _fail(item_path + " is duplicated", path=item_path)
        result.append(item)
    return result


def _digest_text(value, path):
    _text(value, path, maximum=64)
    if not SHA256_RE.fullmatch(value):
        _fail(path + " must be a lowercase SHA-256 digest", path=path)
    return value


def _enum(value, choices, path, *, allow_none=False):
    if allow_none and value is None:
        return None
    if not isinstance(value, str) or value not in choices:
        _fail(path + " is outside the allowed enum", path=path)
    return value


def validate_technique_id(value, *, path="technique_id"):
    _text(value, path, maximum=128)
    if not TECHNIQUE_ID_RE.fullmatch(value):
        _fail(path + " must be a stable dotted lowercase identifier", path=path)
    return value


def validate_pack_version(value, *, path="version"):
    _text(value, path, maximum=32)
    if not VERSION_RE.fullmatch(value):
        _fail(path + " must be an exact MAJOR.MINOR.PATCH version", path=path)
    return value


def pack_digest(document):
    """Return the canonical content digest without trusting a declared digest."""
    _object(document, "pack")
    content = {key: value for key, value in document.items() if key != "digest"}
    try:
        encoded = canonical(content)
    except (TypeError, ValueError) as exc:
        _fail("TechniquePack is not canonical JSON: " + str(exc), path="pack")
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


compute_pack_digest = pack_digest


def seal_pack(document):
    """Return a deep-copied pack with a freshly computed digest, then validate it."""
    row = copy.deepcopy(_object(document, "pack"))
    row["digest"] = pack_digest(row)
    return validate_pack(row)


def _validate_reference(reference, path):
    _keys(reference, REFERENCE_REQUIRED, REFERENCE_OPTIONAL, path)
    _text(reference["source_skill"], path + "/source_skill", maximum=256)
    _text(reference["locator"], path + "/locator", maximum=2048)
    _digest_text(reference["digest"], path + "/digest")
    if "note" in reference:
        _text(reference["note"], path + "/note", maximum=1024)


def _validate_trigger(trigger, path):
    _keys(trigger, TRIGGER_REQUIRED, TRIGGER_OPTIONAL, path)
    _strings(trigger["feature_kinds"], path + "/feature_kinds", maximum=64,
             allow_empty=False, pattern=CONTEXT_RE)
    if "keywords" in trigger:
        _strings(trigger["keywords"], path + "/keywords", maximum=64)
    if "input_patterns" in trigger:
        patterns = _strings(trigger["input_patterns"], path + "/input_patterns", maximum=32)
        for index, pattern in enumerate(patterns):
            try:
                re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                _fail(f"{path}/input_patterns/{index} is not a valid regex: {exc}",
                      path=f"{path}/input_patterns/{index}")


def _validate_oracle(oracle, path):
    _keys(oracle, ORACLE_REQUIRED, ORACLE_OPTIONAL, path)
    _text(oracle["type"], path + "/type", maximum=128)
    _text(oracle["version"], path + "/version", maximum=64)
    if "profile" in oracle:
        _text(oracle["profile"], path + "/profile", maximum=128)
    if "expected_observation" in oracle:
        _text(oracle["expected_observation"], path + "/expected_observation", maximum=1024)


def validate_technique(technique, *, path="technique"):
    """Validate one TechniqueSpec and return a defensive deep copy."""
    _keys(technique, TECHNIQUE_REQUIRED, TECHNIQUE_OPTIONAL, path)
    row = copy.deepcopy(technique)
    technique_id = validate_technique_id(row["technique_id"], path=path + "/technique_id")
    family = row["family"]
    if family is not None:
        _text(family, path + "/family", maximum=64)
        if canonical_family(family, allow_v1=False) is None:
            _fail(path + "/family must be one of the 12 canonical families", path=path + "/family")
    if technique_id.startswith("recon."):
        if family is not None:
            _fail("recon techniques must use family:null and cannot enter the Finding matrix",
                  path=path + "/family")
    elif family is None:
        _fail("only recon techniques may omit a Finding family", path=path + "/family")
    _text(row["security_property"], path + "/security_property", maximum=128)
    _strings(row["protocols"], path + "/protocols", maximum=16, allow_empty=False)
    for protocol in row["protocols"]:
        _enum(protocol, PROTOCOLS, path + "/protocols")
    _validate_trigger(row["trigger"], path + "/trigger")
    _strings(row["required_observations"], path + "/required_observations",
             maximum=64, allow_empty=False, pattern=CONTEXT_RE)
    _strings(row["preconditions"], path + "/preconditions", maximum=64, pattern=CONTEXT_RE)
    _strings(row["missing_context"], path + "/missing_context", maximum=64, pattern=CONTEXT_RE)
    _strings(row["provider_profiles"], path + "/provider_profiles", maximum=32,
             pattern=PROFILE_RE)
    _strings(row["controls"], path + "/controls", maximum=16, allow_empty=False)
    for control in row["controls"]:
        _enum(control, CONTROL_ROLES, path + "/controls")
    _validate_oracle(row["oracle"], path + "/oracle")
    _text(row["proof_scope"], path + "/proof_scope", maximum=128)
    _strings(row["not_proof"], path + "/not_proof", maximum=64, allow_empty=False)
    _enum(row["severity_cap"], SEVERITIES, path + "/severity_cap", allow_none=family is None)
    if family is not None and row["severity_cap"] is None:
        _fail("Finding-capable techniques need an explicit severity cap", path=path + "/severity_cap")
    _enum(row["stop_scope"], STOP_SCOPES, path + "/stop_scope")
    _enum(row["on_unsupported"], ON_UNSUPPORTED, path + "/on_unsupported")
    references = _list(row["references"], path + "/references", maximum=64, allow_empty=False)
    for index, reference in enumerate(references):
        _validate_reference(reference, f"{path}/references/{index}")
    if "recognition" in row:
        _strings(row["recognition"], path + "/recognition", maximum=64)
    if "success_observation" in row:
        _text(row["success_observation"], path + "/success_observation", maximum=1024)
    if "false_positive_rules" in row:
        _strings(row["false_positive_rules"], path + "/false_positive_rules", maximum=64)
    if "stop_and_cleanup" in row:
        _strings(row["stop_and_cleanup"], path + "/stop_and_cleanup", maximum=64)
    return row


def validate_pack(document, *, verify_digest=True, loadable=False):
    """Validate the complete closed schema, content digest and lifecycle.

    No key is ignored or normalized away: unknown keys, duplicate list entries,
    invalid identifiers and digest drift are all rejected before compilation.
    """
    _keys(document, PACK_REQUIRED, PACK_OPTIONAL, "pack")
    row = copy.deepcopy(document)
    if row["schema"] != SCHEMA:
        _fail("pack/schema must be " + SCHEMA, path="pack/schema")
    _text(row["pack_id"], "pack/pack_id", maximum=64)
    if not PACK_ID_RE.fullmatch(row["pack_id"]):
        _fail("pack/pack_id is not a stable package identifier", path="pack/pack_id")
    validate_pack_version(row["version"], path="pack/version")
    _digest_text(row["digest"], "pack/digest")
    _text(row["source_skill"], "pack/source_skill", maximum=256)
    _digest_text(row["source_digest"], "pack/source_digest")
    _text(row["reviewer"], "pack/reviewer", maximum=256)
    _enum(row["lifecycle"], LIFECYCLES, "pack/lifecycle")
    if loadable:
        _enum(row["lifecycle"], LOADABLE_LIFECYCLES, "pack/lifecycle")
    if "description" in row:
        _text(row["description"], "pack/description", maximum=2048)
    if "reviewed_at" in row:
        _text(row["reviewed_at"], "pack/reviewed_at", maximum=64)
    if "source_refs" in row:
        _strings(row["source_refs"], "pack/source_refs", maximum=64)
    techniques = _list(row["techniques"], "pack/techniques", maximum=512, allow_empty=False)
    validated = []
    seen = set()
    for index, technique in enumerate(techniques):
        spec = validate_technique(technique, path=f"pack/techniques/{index}")
        technique_id = spec["technique_id"]
        if technique_id in seen:
            _fail("duplicate technique_id in pack: " + technique_id,
                  path=f"pack/techniques/{index}/technique_id")
        seen.add(technique_id)
        validated.append(spec)
    row["techniques"] = validated
    actual_digest = pack_digest(row)
    if verify_digest and row["digest"] != actual_digest:
        _fail("TechniquePack digest does not match its canonical content", path="pack/digest",
              code="source_snapshot_conflict")
    return row


def pack_metadata(pack):
    row = validate_pack(pack)
    return {key: copy.deepcopy(row[key]) for key in (
        "schema", "pack_id", "version", "digest", "source_skill", "source_digest",
        "reviewer", "lifecycle", "reviewed_at") if key in row}


def technique_binding(pack, technique):
    """Bind immutable source metadata without embedding executable pack content."""
    pack = validate_pack(pack)
    technique_id = technique if isinstance(technique, str) else technique.get("technique_id")
    spec = next((row for row in pack["techniques"] if row["technique_id"] == technique_id), None)
    if spec is None:
        _fail("Technique is not present in the supplied pack", path="technique_id")
    return {
        "technique_id": spec["technique_id"],
        "pack_id": pack["pack_id"],
        "pack_version": pack["version"],
        "pack_digest": pack["digest"],
        "technique_digest": hashlib.sha256(canonical(spec).encode("utf-8")).hexdigest(),
        "source_skill": pack["source_skill"],
        "source_digest": pack["source_digest"],
        "reviewer": pack["reviewer"],
        "lifecycle": pack["lifecycle"],
        "severity_cap": spec["severity_cap"],
    }


def evidence_card(pack, technique_id=None):
    """Return a detached, explicitly non-executable Evidence Card projection."""
    if isinstance(pack, dict) and "techniques" in pack:
        pack_row = validate_pack(pack)
        if technique_id is None:
            if len(pack_row["techniques"]) != 1:
                _fail("technique_id is required for a multi-technique pack", path="technique_id")
            spec = pack_row["techniques"][0]
        else:
            spec = next((row for row in pack_row["techniques"]
                         if row["technique_id"] == technique_id), None)
            if spec is None:
                _fail("Unknown technique_id: " + str(technique_id), path="technique_id")
        binding = technique_binding(pack_row, spec)
    else:
        spec = validate_technique(_object(pack, "technique"))
        binding = {"technique_id": spec["technique_id"], "pack_id": None,
                   "pack_version": None, "pack_digest": None}
    recognition = spec.get("recognition") or [
        "feature kinds: " + ", ".join(spec["trigger"]["feature_kinds"]),
        "protocols: " + ", ".join(spec["protocols"]),
    ]
    return {
        "schema": "awa-evidence-card/v1",
        **binding,
        "family": spec["family"],
        "security_property": spec["security_property"],
        "recognition": copy.deepcopy(recognition),
        "preconditions": copy.deepcopy(spec["preconditions"]),
        "required_observations": copy.deepcopy(spec["required_observations"]),
        "controls": copy.deepcopy(spec["controls"]),
        "success_observation": spec.get("success_observation")
                               or spec["oracle"].get("expected_observation")
                               or "Evaluate the declared oracle against all required observations.",
        "false_positive_rules": copy.deepcopy(spec.get("false_positive_rules") or spec["not_proof"]),
        "proof_scope": spec["proof_scope"],
        "not_proof": copy.deepcopy(spec["not_proof"]),
        "severity_cap": spec["severity_cap"],
        "stop_and_cleanup": copy.deepcopy(spec.get("stop_and_cleanup") or [
            "Stop at " + spec["stop_scope"] + " scope when the oracle is complete or a control fails.",
            "Clean up only declared test fixtures and preserve their receipts.",
        ]),
        "references": copy.deepcopy(spec["references"]),
        "read_only": True,
        "executable": False,
        "proof_eligible": False,
        "notice": "Reference projection only; it is not evidence and never dispatches a provider or tool.",
    }


def legacy_technique_id(security_property):
    _text(security_property, "security_property", maximum=128)
    if not CONTEXT_RE.fullmatch(security_property):
        _fail("security_property must be a stable lowercase identifier for legacy projection",
              path="security_property")
    return "legacy." + security_property


def legacy_projection(family, security_property=None):
    """Project old family/property obligations without rewriting their identity."""
    canonical = canonical_family(family, allow_v1=False)
    if canonical is None:
        _fail("Unknown canonical family: " + repr(family), path="family")
    prop = security_property or canonical + "_property"
    return {
        "technique_id": legacy_technique_id(prop),
        "pack_id": None,
        "pack_version": None,
        "pack_digest": None,
        "family": canonical,
        "security_property": prop,
        "oracle": {"type": FAMILY_ORACLE[canonical], "version": "legacy"},
        "lifecycle": "legacy",
        "legacy": True,
        "proof_eligible": False,
        "notice": "Compatibility projection only; historical IDs and decisions remain unchanged.",
    }


def legacy_family_projections():
    """Return all twelve stable family projections in canonical taxonomy order."""
    return [legacy_projection(family) for family in FAMILIES]
