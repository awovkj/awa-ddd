"""Offline DiscoveryManifest, recon gate, source deltas and capture-once core.

The objects here coordinate evidence and planning only.  They do not invoke a
provider, import a path, infer an HTTP input, or authorize a target request.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from .domain.common import clone, digest, stable_id, utc_now
from .domain.gap import new_gap
from .engagement import OBJECTIVES, validate_directive
from .store import EngineError

SCHEMA = "awa-discovery-manifest/v1"
FACET_KINDS = (
    "environment_route", "dns_identity", "passive_exposure", "web_entry",
    "frontend_runtime", "api_schema", "implementation", "content_discovery",
    "identity_business",
)
TERMINAL_FACET_STATUSES = frozenset({"complete", "partial", "failed", "not_applicable"})
FACET_STATUSES = frozenset({"pending", "collecting", *TERMINAL_FACET_STATUSES})
MANIFEST_STATES = frozenset({"planning", "collecting", "partial", "ready_for_testing", "superseded"})
DISCOVERY_WAVES = (
    {"id": "intake", "sequence": 1, "depends_on": (), "facets": ()},
    {"id": "route_passive", "sequence": 2, "depends_on": ("intake",),
     "facets": ("environment_route", "dns_identity", "passive_exposure")},
    {"id": "entry_fingerprint", "sequence": 3, "depends_on": ("route_passive",),
     "facets": ("web_entry",)},
    {"id": "implementation_inventory", "sequence": 4, "depends_on": ("entry_fingerprint",),
     "facets": ("frontend_runtime", "api_schema", "implementation")},
    {"id": "active_bounded_discovery", "sequence": 5, "depends_on": ("implementation_inventory",),
     "facets": ("content_discovery",)},
    {"id": "identity_business_map", "sequence": 6, "depends_on": ("active_bounded_discovery",),
     "facets": ("identity_business",)},
    {"id": "recon_completeness_gate", "sequence": 7, "depends_on": ("identity_business_map",), "facets": ()},
)
_FACET_WAVE = {facet: wave["id"] for wave in DISCOVERY_WAVES for facet in wave["facets"]}
_COUNTERS = ("expected", "observed", "accepted", "rejected", "error")
_REVIEW_KINDS = ("access_policy", "method_matrix", "exposure_review")


def _text(value, name, *, maximum=1024):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise EngineError("invalid_input", f"{name} must be a nonempty bounded string")
    return value.strip()


def _strings(value, name, *, maximum=50000):
    if not isinstance(value, list) or len(value) > maximum:
        raise EngineError("invalid_input", f"{name} must be a bounded array")
    result = []
    for item in value:
        item = _text(item, name, maximum=2048)
        if item not in result:
            result.append(item)
    return result


def _json_mapping(value, name):
    if not isinstance(value, dict):
        raise EngineError("invalid_input", f"{name} must be an object")
    try:
        return clone(value)
    except (TypeError, ValueError, RecursionError) as exc:
        raise EngineError("invalid_input", f"{name} must be finite JSON") from exc


def _facets(value, objective):
    if objective in {"full_assessment", "recon_only"}:
        if value is not None and set(_strings(value, "required_facets", maximum=len(FACET_KINDS))) != set(FACET_KINDS):
            raise EngineError("invalid_input", "full_assessment and recon_only retain all nine facets; use justified terminal not_applicable states")
        return list(FACET_KINDS)
    if value is None:
        return ["environment_route", "web_entry"]
    rows = _strings(value, "required_facets", maximum=len(FACET_KINDS))
    unknown = set(rows) - set(FACET_KINDS)
    if unknown:
        raise EngineError("invalid_input", "Unknown discovery facets: " + ", ".join(sorted(unknown)))
    if objective == "targeted" and not rows:
        raise EngineError("invalid_input", "A targeted manifest requires its exact needed facets")
    return [facet for facet in FACET_KINDS if facet in rows]


def _manifest_material(row):
    # Capture reuse and authorization receipts have their own ledgers.  They do
    # not rewrite source/facet authority and therefore stay outside this digest.
    excluded = {"digest", "completion_authorization", "capture_ledger"}
    return {key: value for key, value in row.items() if key not in excluded}


def manifest_digest(row):
    return digest(_manifest_material(row))


def _seal(row, *, advance=True):
    if advance:
        row["revision"] += 1
    row["digest"] = manifest_digest(row)
    return row


def validate_manifest(row):
    try:
        valid = row["schema"] == SCHEMA and row["state"] in MANIFEST_STATES \
            and row["discovery_epoch"] >= 1 and row["digest"] == manifest_digest(row) \
            and {facet["kind"] for facet in row["facets"]} == set(FACET_KINDS)
    except (KeyError, TypeError, ValueError):
        valid = False
    if not valid:
        raise EngineError("source_snapshot_conflict", "DiscoveryManifest identity or digest is invalid")
    return True


def _new_facet(manifest_id, kind, required):
    status = "pending" if required else "not_applicable"
    reason = "collection_pending" if required else "not_required_by_objective"
    return {
        "id": stable_id("DF", {"manifest": manifest_id, "kind": kind}),
        "manifest_id": manifest_id,
        "kind": kind,
        "required": required,
        "wave": _FACET_WAVE[kind],
        "status": status,
        "provider_attempts": [],
        "counts": {key: 0 for key in _COUNTERS},
        "source_snapshot_ids": [],
        "evidence_ids": [],
        "gaps": [],
        "completeness_reason": reason,
        "terminal": status in TERMINAL_FACET_STATUSES,
        "updated_at": None,
    }


def new_manifest(*, project_id, directive, required_facets=None, provider_profiles=None,
                 route_policy=None, budgets=None, source_snapshots=None):
    """Freeze the nine-facet inventory and seven-wave plan in one offline record."""
    validate_directive(directive)
    project_id = _text(project_id, "project_id", maximum=128)
    if directive["project_id"] != project_id:
        raise EngineError("project_id", "Directive and manifest project_id differ")
    objective = directive["objective"]
    if objective not in OBJECTIVES:
        raise EngineError("invalid_input", "Unsupported discovery objective")
    required = _facets(required_facets, objective)
    identity = stable_id("DM", {"project": project_id, "directive": directive["id"]})
    route = {
        "requires_explicit_route": True,
        "revalidate_redirects": True,
        "implicit_global_environment_changes": False,
    }
    if route_policy is not None:
        route.update(_json_mapping(route_policy, "route_policy"))
    if route["requires_explicit_route"] is not True or route["implicit_global_environment_changes"] is not False:
        raise EngineError("invalid_input", "Discovery routes cannot mutate global environment state")
    budget = {"max_requests": 0, "max_bytes": 0, "max_concurrency": 1, "max_duration_seconds": 0}
    if budgets is not None:
        supplied = _json_mapping(budgets, "budgets")
        if set(supplied) - set(budget):
            raise EngineError("budget", "Unsupported discovery budget field")
        budget.update(supplied)
    for key, value in budget.items():
        if type(value) is not int or value < 0 or (key == "max_concurrency" and not 1 <= value <= 64):
            raise EngineError("budget", f"Invalid discovery budget: {key}")
    snapshots = [_source_snapshot(row, default_facet=None) for row in (source_snapshots or [])]
    if len({snapshot["source_id"] for snapshot in snapshots}) != len(snapshots):
        raise EngineError("source_snapshot_conflict", "Initial source_id values must be unique")
    row = {
        "schema": SCHEMA,
        "id": identity,
        "project_id": project_id,
        "discovery_epoch": 1,
        "revision": 1,
        "objective": objective,
        "scope": clone(directive["scope"]),
        "exclude": clone(directive["exclude"]),
        "directive": {"id": directive["id"], "revision": directive["revision"],
                      "digest": directive["digest"]},
        "required_facets": required,
        "facets": [_new_facet(identity, kind, kind in required) for kind in FACET_KINDS],
        "provider_profiles": _strings(provider_profiles or [], "provider_profiles", maximum=256),
        "route_policy": route,
        "budgets": budget,
        "source_snapshots": snapshots,
        "source_snapshot_ids": sorted({snapshot["snapshot_id"] for snapshot in snapshots}),
        "source_delta": None,
        "supersedes": None,
        "capture_ledger": {"schema": "awa-capture-ledger/v1", "discovery_epoch": 1, "entries": {}},
        "completion_authorization": None,
        "created_at": utc_now(),
        "completed_at": None,
        "state": "planning",
    }
    return _seal(row, advance=False)


def discovery_wave_dag(row=None):
    """Return a serializable DAG; non-required facets never hold a wave open."""
    required = set(row["required_facets"]) if row is not None else set(FACET_KINDS)
    waves = []
    for wave in DISCOVERY_WAVES:
        item = clone(wave)
        item["depends_on"] = list(item["depends_on"])
        item["facets"] = list(item["facets"])
        item["required_facets"] = [facet for facet in item["facets"] if facet in required]
        item["not_applicable"] = bool(item["facets"]) and not item["required_facets"]
        waves.append(item)
    return {"waves": waves, "edges": [{"from": dependency, "to": wave["id"]}
                                      for wave in waves for dependency in wave["depends_on"]]}


def _facet(row, kind):
    return next((facet for facet in row["facets"] if facet["kind"] == kind), None)


def _gate(row):
    required = [facet for facet in row["facets"] if facet["required"]]
    waiting = [facet["kind"] for facet in required if facet["status"] not in TERMINAL_FACET_STATUSES]
    failed = [facet["kind"] for facet in required if facet["status"] == "failed"]
    partial = [facet["kind"] for facet in required if facet["status"] == "partial"]
    reasonless = [facet["kind"] for facet in required
                  if facet["status"] in TERMINAL_FACET_STATUSES and not facet.get("completeness_reason")]
    terminal = not waiting
    targeted_ready = terminal and not failed and not reasonless
    full_ready = targeted_ready and not partial
    ready = full_ready if row["objective"] == "full_assessment" else targeted_ready
    if row["objective"] == "recon_only" or row["state"] == "superseded":
        ready = False
    reasons = []
    if waiting:
        reasons.append("required_facets_pending")
    if failed:
        reasons.append("required_facets_failed")
    if partial and row["objective"] == "full_assessment":
        reasons.append("partial_recon_is_not_full_assessment")
    if reasonless:
        reasons.append("terminal_reason_missing")
    if row["state"] == "superseded":
        reasons.append("manifest_superseded")
    if row["objective"] == "recon_only":
        reasons.append("recon_only_has_no_testing_authority")
    return {
        "objective": row["objective"],
        "discovery_epoch": row["discovery_epoch"],
        "manifest_digest": row["digest"],
        "required_facets": [facet["kind"] for facet in required],
        "waiting_facets": waiting,
        "partial_facets": partial,
        "failed_facets": failed,
        "collection_terminal": terminal,
        "collection_complete": terminal and not partial and not failed and not reasonless,
        "targeted_ready": targeted_ready and row["objective"] == "targeted",
        "full_ready": full_ready and row["objective"] == "full_assessment",
        "ready_for_testing": ready,
        "reason_codes": reasons,
        "facet_statuses": {facet["kind"]: {"status": facet["status"],
                                            "reason": facet.get("completeness_reason")}
                           for facet in required},
        "targeted_only_waits_for_required_facets": True,
    }


class ReconCompletenessGate:
    """Read-only gate facade bound to one exact manifest snapshot."""

    def __init__(self, manifest):
        self.manifest = manifest

    def evaluate(self):
        validate_manifest(self.manifest)
        return _gate(self.manifest)

    def authorize(self):
        return authorize_testing(self.manifest)


def _invalidate(row, reason):
    authorization = row.get("completion_authorization")
    if authorization and authorization.get("status") == "active":
        authorization["status"] = "invalidated"
        authorization["invalidated_at"] = utc_now()
        authorization["invalidation_reason"] = reason
    return authorization


def _refresh_state(row):
    gate = _gate(row)
    if gate["collection_terminal"]:
        row["completed_at"] = row.get("completed_at") or utc_now()
    else:
        row["completed_at"] = None
    if gate["ready_for_testing"]:
        row["state"] = "ready_for_testing"
    elif gate["collection_terminal"]:
        row["state"] = "partial"
    else:
        row["state"] = "collecting"
    return row


def record_facet(manifest, kind, status, reason, *, expected=None, observed=None,
                 accepted=None, rejected=None, error=None, source_snapshot_ids=None,
                 evidence_ids=None, gaps=None, provider_attempt=None):
    """Record a facet attempt/terminal state with counts and explicit reasons."""
    validate_manifest(manifest)
    if manifest["state"] == "superseded":
        raise EngineError("superseded", "A superseded manifest is read-only")
    if kind not in FACET_KINDS or status not in FACET_STATUSES:
        raise EngineError("invalid_input", "Unknown facet kind or status")
    reason = _text(reason, "completeness_reason", maximum=2048)
    row = clone(manifest)
    facet = _facet(row, kind)
    values = {"expected": expected, "observed": observed, "accepted": accepted,
              "rejected": rejected, "error": error}
    for key, supplied in values.items():
        value = facet["counts"][key] if supplied is None else supplied
        if type(value) is not int or value < 0:
            raise EngineError("invalid_input", f"Facet count {key} must be a nonnegative integer")
        facet["counts"][key] = value
    if facet["counts"]["accepted"] + facet["counts"]["rejected"] > facet["counts"]["observed"]:
        raise EngineError("invalid_input", "accepted + rejected cannot exceed observed")
    if source_snapshot_ids is not None:
        facet["source_snapshot_ids"] = _strings(source_snapshot_ids, "source_snapshot_ids")
    if evidence_ids is not None:
        facet["evidence_ids"] = _strings(evidence_ids, "evidence_ids")
    if gaps is not None:
        if not isinstance(gaps, list) or any(not isinstance(gap, dict) for gap in gaps):
            raise EngineError("invalid_input", "Facet gaps must be structured objects")
        facet["gaps"] = clone(gaps)
    if status in {"partial", "failed"} and not facet["gaps"]:
        facet["gaps"] = [new_gap(kind="capability" if status == "failed" else "prerequisite",
                                 scope=f"{row['id']}:{kind}", reason=reason,
                                 next_action="recon.snapshot",
                                 detail={"facet_kind": kind, "discovery_epoch": row["discovery_epoch"]})]
    if provider_attempt is not None:
        facet["provider_attempts"].append(_json_mapping(provider_attempt, "provider_attempt"))
    facet.update(status=status, completeness_reason=reason,
                 terminal=status in TERMINAL_FACET_STATUSES, updated_at=utc_now())
    _invalidate(row, "facet_or_source_material_changed")
    _refresh_state(row)
    return _seal(row)


def authorize_testing(manifest):
    """Issue epoch/digest-bound authority only after the objective's gate passes."""
    validate_manifest(manifest)
    gate = _gate(manifest)
    if not gate["ready_for_testing"]:
        raise EngineError("invalid_operation", "Recon completeness gate has not authorized testing", gate)
    row = clone(manifest)
    row["state"] = "ready_for_testing"
    _seal(row)
    authorization = {
        "id": stable_id("RCA", {"manifest": row["id"], "epoch": row["discovery_epoch"],
                                "digest": row["digest"]}),
        "manifest_id": row["id"], "discovery_epoch": row["discovery_epoch"],
        "manifest_digest": row["digest"], "objective": row["objective"],
        "status": "active", "created_at": utc_now(),
    }
    row["completion_authorization"] = authorization
    return {"manifest": row, "authorization": clone(authorization), "gate": gate}


def authorization_current(manifest, authorization=None):
    token = authorization or manifest.get("completion_authorization")
    return bool(token and token.get("status") == "active" and manifest.get("state") == "ready_for_testing"
                and token.get("manifest_id") == manifest.get("id")
                and token.get("discovery_epoch") == manifest.get("discovery_epoch")
                and token.get("manifest_digest") == manifest.get("digest")
                and _gate(manifest)["ready_for_testing"])


def _source_items(row):
    raw = row.get("items", [])
    if "item_ids" in row:
        if raw:
            raise EngineError("invalid_input", "Use items or item_ids, not both")
        raw = row["item_ids"]
    if not isinstance(raw, list) or len(raw) > 50000:
        raise EngineError("invalid_input", "Source items must be a bounded array")
    result = []
    seen = set()
    for item in raw:
        if isinstance(item, str):
            item = {"id": _text(item, "item_id", maximum=2048), "sha256": None}
        elif isinstance(item, dict) and set(item) <= {"id", "sha256"}:
            item = {"id": _text(item.get("id"), "item_id", maximum=2048),
                    "sha256": item.get("sha256")}
        else:
            raise EngineError("invalid_input", "Source items require stable id and optional sha256")
        if item["sha256"] is not None:
            item["sha256"] = _text(item["sha256"], "item_sha256", maximum=128)
        if item["id"] in seen:
            raise EngineError("invalid_input", "Duplicate source item id")
        seen.add(item["id"])
        result.append(item)
    return sorted(result, key=lambda item: item["id"])


def _source_snapshot(value, default_facet=None):
    if isinstance(value, str):
        value = {"source_id": value, "snapshot_id": value}
    if not isinstance(value, dict) or set(value) - {"source_id", "snapshot_id", "sha256", "facet", "items", "item_ids"}:
        raise EngineError("invalid_input", "Invalid source snapshot descriptor")
    source_id = _text(value.get("source_id"), "source_id", maximum=256)
    snapshot_id = _text(value.get("snapshot_id"), "snapshot_id", maximum=256)
    facet = value.get("facet", default_facet)
    if facet is not None and facet not in FACET_KINDS:
        raise EngineError("invalid_input", "Source snapshot facet is unknown")
    sha256 = value.get("sha256")
    if sha256 is not None:
        sha256 = _text(sha256, "source_sha256", maximum=128)
    return {"source_id": source_id, "snapshot_id": snapshot_id, "sha256": sha256,
            "facet": facet, "items": _source_items(value)}


def source_delta(previous_snapshots, incoming_snapshots, *, default_facet=None):
    """Compute only new/changed sources and items; unchanged sources are reused."""
    before_rows = [_source_snapshot(row, default_facet=default_facet) for row in previous_snapshots]
    if len({row["source_id"] for row in before_rows}) != len(before_rows):
        raise EngineError("source_snapshot_conflict", "Previous source_id values must be unique")
    before = {row["source_id"]: row for row in before_rows}
    incoming = [_source_snapshot(row, default_facet=default_facet) for row in incoming_snapshots]
    if len({row["source_id"] for row in incoming}) != len(incoming):
        raise EngineError("source_snapshot_conflict", "Incoming source_id values must be unique")
    delta = {"added_sources": [], "changed_sources": [], "unchanged_source_ids": [],
             "items": [], "removed_items": [], "affected_facets": []}
    for row in incoming:
        old = before.get(row["source_id"])
        if old == row:
            delta["unchanged_source_ids"].append(row["source_id"])
            continue
        delta["added_sources" if old is None else "changed_sources"].append(row)
        old_items = {item["id"]: item for item in (old or {}).get("items", [])}
        new_items = {item["id"]: item for item in row["items"]}
        for item_id, item in sorted(new_items.items()):
            if old_items.get(item_id) != item:
                delta["items"].append({"source_id": row["source_id"], "snapshot_id": row["snapshot_id"],
                                       "facet": row["facet"], **clone(item)})
        for item_id in sorted(set(old_items) - set(new_items)):
            delta["removed_items"].append({"source_id": row["source_id"], "item_id": item_id})
        if row["facet"] and row["facet"] not in delta["affected_facets"]:
            delta["affected_facets"].append(row["facet"])
        if old and old.get("facet") and old["facet"] not in delta["affected_facets"]:
            delta["affected_facets"].append(old["facet"])
    delta["source_total"] = len(delta["added_sources"]) + len(delta["changed_sources"])
    delta["item_total"] = len(delta["items"])
    delta["changed"] = delta["source_total"] > 0
    return delta


def supersede_with_sources(manifest, incoming_snapshots, *, default_facet=None):
    """Invalidate old authority, advance epoch, and retain only the source delta."""
    validate_manifest(manifest)
    delta = source_delta(manifest["source_snapshots"], incoming_snapshots, default_facet=default_facet)
    if not delta["changed"]:
        return {"changed": False, "previous_manifest": manifest, "manifest": manifest,
                "delta": delta, "invalidated_authorization": None}
    previous = clone(manifest)
    prior_authorization = _invalidate(previous, "late_source_superseded_epoch")
    previous["state"] = "superseded"
    _seal(previous)
    row = clone(manifest)
    row["discovery_epoch"] += 1
    row["supersedes"] = {"manifest_id": previous["id"], "discovery_epoch": previous["discovery_epoch"],
                         "digest": previous["digest"]}
    row["source_delta"] = clone(delta)
    known = {source["source_id"]: source for source in row["source_snapshots"]}
    for source in incoming_snapshots:
        normalized = _source_snapshot(source, default_facet=default_facet)
        known[normalized["source_id"]] = normalized
    row["source_snapshots"] = [known[key] for key in sorted(known)]
    row["source_snapshot_ids"] = sorted({source["snapshot_id"] for source in row["source_snapshots"]})
    affected = set(delta["affected_facets"])
    unbound = [source for source in delta["added_sources"] + delta["changed_sources"] if not source["facet"]]
    if unbound:
        affected.update(row["required_facets"])
    changed_sources = delta["added_sources"] + delta["changed_sources"]
    for facet in row["facets"]:
        if facet["kind"] not in affected:
            continue
        required = facet["required"]
        facet_snapshots = [source["snapshot_id"] for source in changed_sources
                           if source["facet"] == facet["kind"] or (not source["facet"] and required)]
        facet.update(status="pending" if required else "not_applicable",
                     completeness_reason="late_source_delta_pending" if required else "not_required_by_objective",
                     terminal=not required, provider_attempts=[], counts={key: 0 for key in _COUNTERS},
                     source_snapshot_ids=facet_snapshots if required else [], evidence_ids=[], gaps=[], updated_at=utc_now())
    row["completion_authorization"] = None
    row["capture_ledger"] = {"schema": "awa-capture-ledger/v1",
                             "discovery_epoch": row["discovery_epoch"], "entries": {}}
    row["created_at"] = utc_now()
    row["completed_at"] = None
    row["state"] = "collecting"
    row["revision"] = previous["revision"]
    _seal(row)
    return {"changed": True, "previous_manifest": previous, "manifest": row, "delta": delta,
            "invalidated_authorization": clone(prior_authorization) if prior_authorization else None}


def request_signature(*, url, method, identity=None, inputs=None, route=None, discovery_epoch):
    """Hash the full request shape; credentials and input values need not be stored."""
    if not isinstance(url, str) or len(url) > 8192:
        raise EngineError("url", "Capture URL must be bounded")
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username is not None \
            or parsed.password is not None:
        raise EngineError("url", "Capture URL requires an absolute HTTP(S) origin without credentials")
    if not isinstance(method, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", method):
        raise EngineError("method", "Capture method must be an HTTP token")
    if type(discovery_epoch) is not int or discovery_epoch < 1:
        raise EngineError("invalid_input", "Capture epoch must be positive")
    material = {"url": url, "method": method.upper(), "identity": identity,
                "inputs": [] if inputs is None else inputs, "route": route,
                "discovery_epoch": discovery_epoch}
    try:
        return digest(material)
    except (TypeError, ValueError, RecursionError) as exc:
        raise EngineError("invalid_input", "Capture signature fields must be finite JSON") from exc


def record_capture(manifest, *, url, method, identity=None, inputs=None, route=None,
                   artifact_id=None, consumer, provider=None, reuse_reason=None):
    """Preflight a signature, then commit/reuse its immutable capture artifact.

    With no existing entry and ``artifact_id=None`` this is a side-effect-free
    preflight returning ``capture_required=True``.  After the provider captures,
    call again with its artifact ID.  Existing entries return that artifact for
    reuse before any second request is dispatched.
    """
    validate_manifest(manifest)
    if manifest["state"] == "superseded":
        raise EngineError("superseded", "A superseded capture ledger is read-only")
    if artifact_id is not None:
        artifact_id = _text(artifact_id, "artifact_id", maximum=256)
    consumer = _text(consumer, "consumer", maximum=128)
    provider = _text(provider, "provider", maximum=128) if provider else "unspecified"
    signature = request_signature(url=url, method=method, identity=identity, inputs=inputs, route=route,
                                  discovery_epoch=manifest["discovery_epoch"])
    row = clone(manifest)
    entries = row["capture_ledger"]["entries"]
    existing = entries.get(signature)
    if existing is None and artifact_id is None:
        return {"manifest": manifest, "entry": None, "signature": signature,
                "artifact_id": None, "reused": False, "capture_required": True}
    reused = existing is not None
    parsed = urlsplit(url)
    public_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
    if existing is None:
        existing = {
            "signature": signature, "artifact_id": artifact_id,
            "discovery_epoch": manifest["discovery_epoch"], "method": method.upper(), "url": public_url,
            "url_digest": digest(url), "identity_digest": digest(identity),
            "inputs_digest": digest([] if inputs is None else inputs), "route_digest": digest(route),
            "capture_count": 1, "reuse_count": 0, "uses": [], "created_at": utc_now(),
        }
        entries[signature] = existing
    elif artifact_id is not None and existing["artifact_id"] != artifact_id:
        raise EngineError("capture_dispatch_context", "A request signature already has an immutable capture; reuse its artifact",
                          {"signature": signature, "existing_artifact_id": existing["artifact_id"],
                           "capture_required": False})
    use_id = stable_id("CU", {"consumer": consumer, "provider": provider})
    if not any(use["id"] == use_id for use in existing["uses"]):
        if reused:
            existing["reuse_count"] += 1
        reason = reuse_reason or ("initial_capture" if not reused else
                                  "cross_provider_same_request_signature" if any(
                                      use["provider"] != provider for use in existing["uses"]
                                  ) else "same_request_signature")
        existing["uses"].append({"id": use_id, "consumer": consumer, "provider": provider,
                                 "artifact_id": existing["artifact_id"], "reuse_reason": reason,
                                 "used_at": utc_now()})
    return {"manifest": row, "entry": clone(existing), "signature": signature,
            "artifact_id": existing["artifact_id"], "reused": reused, "capture_required": not reused}


def capture_reuse_summary(manifest):
    entries = list(manifest.get("capture_ledger", {}).get("entries", {}).values())
    return {
        "discovery_epoch": manifest.get("discovery_epoch"),
        "signature_total": len(entries),
        "capture_total": sum(entry["capture_count"] for entry in entries),
        "reuse_total": sum(entry["reuse_count"] for entry in entries),
        "duplicate_capture_total": sum(max(0, entry["capture_count"] - 1) for entry in entries),
        "uses": sum(len(entry["uses"]) for entry in entries),
    }


def no_input_hypothesis(operation, *, supported_reviews=()):
    """Plan real operation-level reviews without inventing Host/query/body inputs."""
    if not isinstance(operation, dict):
        raise EngineError("invalid_input", "operation must be an object")
    operation_id = _text(operation.get("id", operation.get("operation_id")), "operation_id", maximum=128)
    inputs = operation.get("inputs", [])
    if not isinstance(inputs, list):
        raise EngineError("invalid_input", "operation.inputs must be an array")
    if inputs:
        raise EngineError("invalid_input", "no_input_hypothesis only accepts operations with zero real inputs")
    supported = set(_strings(list(supported_reviews), "supported_reviews", maximum=len(_REVIEW_KINDS)))
    if supported - set(_REVIEW_KINDS):
        raise EngineError("invalid_input", "Unknown operation-level review capability")
    methods = operation.get("methods", [operation.get("method")])
    if not isinstance(methods, list):
        raise EngineError("method", "Declared methods must be an array")
    methods = [_text(method, "method", maximum=32).upper() for method in methods if method is not None]
    if not methods:
        raise EngineError("method", "Operation-level review needs its actual declared method")
    access = {key: clone(operation.get(key)) for key in ("auth", "ownership", "allowed_roles", "state_scope")}
    source_refs = clone(operation.get("sources", []))
    if not isinstance(source_refs, list):
        raise EngineError("invalid_input", "operation.sources must be an array")
    reviews = {
        "access_policy": {"kind": "access_policy", "operation_id": operation_id,
                          "status": "ready_for_review" if "access_policy" in supported else "capability_gap",
                          "declared": access, "assumptions": []},
        "method_matrix": {"kind": "method_matrix", "operation_id": operation_id,
                          "status": "ready_for_review" if "method_matrix" in supported else "capability_gap",
                          "methods": [{"method": method, "source": "actual_operation_declaration",
                                       "review_required": True} for method in dict.fromkeys(methods)]},
        "exposure_review": {"kind": "exposure_review", "operation_id": operation_id,
                            "status": "ready_for_review" if "exposure_review" in supported else "capability_gap",
                            "source_refs": source_refs, "unreviewed_source_count": len(source_refs)},
    }
    gaps = [new_gap(kind="prerequisite", scope=operation_id,
                    reason="No real inputs registered; keep operation-level planning without synthesizing parameters",
                    next_action="preparation", detail={
                        "gap_type": "planning", "no_input_hypothesis": True,
                        "operation_level_reviews": list(_REVIEW_KINDS),
                        "unblock_action": "bind_real_review_sources_or_observed_inputs",
                        "fabricated_inputs_forbidden": True,
                    })]
    for kind in _REVIEW_KINDS:
        if kind in supported:
            continue
        gaps.append(new_gap(kind="capability", scope=operation_id,
                            reason=f"No provider contract for operation-level {kind}",
                            next_action="recon.capabilities", detail={
                                "gap_type": "capability", "review_kind": kind,
                                "required_provider_profile": f"operation_review.{kind}",
                                "unblock_action": "register_review_provider_contract",
                                "no_input_hypothesis": True,
                            }))
    return {
        "kind": "no_input_hypothesis", "operation_id": operation_id, "status": "planning",
        "inputs": [], "input_policy": "no_fabricated_host_query_path_header_cookie_or_body",
        "access_policy": reviews["access_policy"], "method_matrix": reviews["method_matrix"],
        "exposure_review": reviews["exposure_review"], "gaps": gaps,
        "executable": False, "automatic_execution_allowed": False,
    }
