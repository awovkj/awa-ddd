"""KnownCase: a source-labelled reference case.  It is a selection aid, never proof.

Three benchmark tracks are kept separate and never share a denominator:

``import``
    completeness of importing the user's material.
``hint_assisted``
    cases whose answer key was visible to the operator (verification only).
``blind``
    cases whose labels were withheld (discovery measurement).
"""
from __future__ import annotations

from .common import digest, enum, mapping, optional_text, sequence, stable_id, string_list, text, utc_now
from ..store import EngineError

TRACKS = {"import", "hint_assisted", "blind"}
EXPECTED = {"vulnerable", "secure", "unknown"}
STATUSES = {"unplanned", "planned", "verified", "reported", "blocked", "not_applicable", "duplicate"}
MATCH_CONFIDENCE = {"exact", "version_range", "product_only", "unknown"}


def _metadata_text(value, name, maximum=2048):
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum:
        raise EngineError("invalid_input", name + " must be bounded nonempty metadata text")
    return value.strip()


def new_known_case(*, source_group, source_ref, url, method, family, mechanism,
                   params=None, expected_outcome="unknown", label_source=None,
                   build=None, preconditions=None, track="hint_assisted",
                   case_id=None, status="unplanned", product=None, version=None,
                   product_version=None, version_range=None, advisory=None,
                   advisory_id=None, advisory_url=None, match_confidence=None):
    text(source_group, "source_group", maximum=64)
    text(source_ref, "source_ref", maximum=2048)
    url = text(url, "url", maximum=8192)
    method = text(method, "method", maximum=16).upper()
    family = text(family, "family", maximum=64)
    mechanism = text(mechanism, "mechanism", maximum=256)
    enum(expected_outcome, "expected_outcome", EXPECTED)
    enum(track, "known_case_track", TRACKS)
    enum(status, "known_case_status", STATUSES)
    rows = sequence(params or [], "params", maximum=256)
    product = _metadata_text(product, "product", 256)
    version = _metadata_text(version if version is not None else product_version,
                             "version", 256)
    if product_version is not None and _metadata_text(product_version, "product_version", 256) != version:
        raise EngineError("invalid_input", "version and product_version metadata disagree")
    version_range = _metadata_text(version_range, "version_range", 256)
    advisory_row = None
    if isinstance(advisory, dict):
        if set(advisory) - {"id", "url", "source", "digest"}:
            raise EngineError("invalid_input", "Unknown advisory metadata fields")
        advisory_row = {key: _metadata_text(advisory.get(key), "advisory_" + key, 2048)
                        for key in ("id", "url", "source", "digest") if advisory.get(key) is not None}
        if advisory_id is not None and advisory_row.get("id") != _metadata_text(advisory_id, "advisory_id", 256):
            raise EngineError("invalid_input", "advisory and advisory_id metadata disagree")
        if advisory_url is not None and advisory_row.get("url") != _metadata_text(advisory_url, "advisory_url", 2048):
            raise EngineError("invalid_input", "advisory and advisory_url metadata disagree")
    elif advisory is not None:
        advisory_row = {"id": _metadata_text(advisory, "advisory", 256)}
    advisory_id = _metadata_text(advisory_id, "advisory_id", 256) \
                  or (advisory_row or {}).get("id")
    advisory_url = _metadata_text(advisory_url, "advisory_url", 2048) \
                   or (advisory_row or {}).get("url")
    if advisory_row is not None:
        advisory_row.update({key: value for key, value in (
            ("id", advisory_id), ("url", advisory_url)) if value is not None})
    if match_confidence is None:
        match_confidence = ("exact" if product and version else
                            "version_range" if product and version_range else
                            "product_only" if product else "unknown")
    if match_confidence not in MATCH_CONFIDENCE:
        raise EngineError("invalid_input", "Unknown KnownCase match confidence")
    metadata = {
        "product": product, "version": version, "version_range": version_range,
        "advisory_id": advisory_id, "advisory_url": advisory_url,
        "match_confidence": match_confidence,
    }
    identity = {
        "source_group": source_group, "url": url, "method": method, "family": family,
        "mechanism": mechanism, "params": rows, "build": build,
    }
    if any(metadata.get(key) is not None for key in
           ("product", "version", "version_range", "advisory_id", "advisory_url")):
        # Old records without product metadata retain their exact dedupe key.
        identity["advisory_metadata"] = metadata
    return {
        "id": case_id or stable_id("KC", identity),
        "source_group": source_group,
        "source_ref": source_ref,
        "url": url,
        "method": method,
        "family": family,
        "mechanism": mechanism,
        "params": rows,
        "expected_outcome": expected_outcome,
        "label_source": optional_text(label_source, "label_source", maximum=1024),
        "build": optional_text(build, "build", maximum=256),
        **metadata,
        "product_version": version,
        "advisory": advisory_row,
        "selection_only": True,
        "proof_eligible": False,
        "confirmation": "unverified",
        "finding_confirmation": "requires_independent_current_typed_proof",
        "preconditions": sequence(preconditions or [], "preconditions", maximum=128),
        "track": track,
        "status": status,
        "duplicate_of": None,
        "dedupe_key": digest(identity),
        "created_at": utc_now(),
        "label_hidden": track == "blind",
    }


def public_view(case):
    """Blind cases never expose their expected outcome before evaluation."""
    row = {key: case.get(key) for key in (
        "id", "source_group", "source_ref", "url", "method", "family", "mechanism", "params",
        "build", "preconditions", "track", "status", "duplicate_of", "dedupe_key",
        "product", "version", "version_range", "advisory_id", "advisory_url",
        "match_confidence", "selection_only", "proof_eligible", "confirmation",
        "finding_confirmation")}
    if not case.get("label_hidden"):
        row["expected_outcome"] = case.get("expected_outcome")
        row["label_source"] = case.get("label_source")
        row["advisory"] = dict(case.get("advisory") or {})
    else:
        row["expected_outcome"] = "withheld"
        row["advisory_id"] = "withheld"
        row["advisory_url"] = "withheld"
        row["advisory"] = "withheld"
    return row


def dedupe(cases):
    """Group duplicates inside the same source group; never merge cross-group denominators."""
    seen = {}
    output = []
    for case in cases:
        key = (case["source_group"], case["dedupe_key"])
        if key in seen:
            output.append({**case, "status": "duplicate", "duplicate_of": seen[key]})
            continue
        seen[key] = case["id"]
        output.append(case)
    return output


def summary(cases):
    by_track = {}
    for track in TRACKS:
        rows = [case for case in cases if case.get("track") == track and case.get("status") != "duplicate"]
        by_track[track] = {
            "total": len(rows),
            "verified": sum(case.get("status") == "verified" for case in rows),
            "reported": sum(case.get("status") == "reported" for case in rows),
            "blocked": sum(case.get("status") == "blocked" for case in rows),
            "unplanned": sum(case.get("status") == "unplanned" for case in rows),
        }
    return {"by_track": by_track, "total": sum(row["total"] for row in by_track.values())}
