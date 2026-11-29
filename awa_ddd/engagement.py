"""Versioned engagement objectives and user-owned exclusion boundaries.

This module is deliberately offline and storage agnostic.  A directive is a JSON
record; schedulers and reporters project it independently so an excluded item
never turns into a blocked/not-applicable security result.
"""
from __future__ import annotations

from .domain.common import clone, digest, stable_id, utc_now
from .domain.taxonomy import canonical_family
from .store import EngineError

SCHEMA = "awa-engagement-directive/v1"
OBJECTIVES = ("recon_only", "targeted", "full_assessment")
EXCLUDED_BY_DIRECTIVE = "excluded_by_directive"
_COMPLETED = {"complete", "completed", "supported", "refuted", "not_applicable"}


def _text(value, name, *, maximum=512, allow_empty=False):
    if not isinstance(value, str) or (not allow_empty and not value.strip()) or len(value) > maximum:
        raise EngineError("invalid_input", f"{name} must be a nonempty bounded string")
    return value.strip()


def _strings(value, name, *, allow_empty=True, maximum=4096):
    if not isinstance(value, list) or len(value) > maximum:
        raise EngineError("invalid_input", f"{name} must be a bounded array")
    result = []
    for item in value:
        item = _text(item, name, maximum=2048)
        if item not in result:
            result.append(item)
    if not allow_empty and not result:
        raise EngineError("invalid_input", f"{name} must not be empty")
    return result


def _objective(value):
    if value not in OBJECTIVES:
        raise EngineError("invalid_input", "objective must be recon_only, targeted or full_assessment")
    return value


def _families(value):
    value = [] if value is None else value
    rows = _strings(value, "excluded_families", maximum=12)
    result = []
    for value in rows:
        family = canonical_family(value, allow_v1=False)
        if family is None:
            raise EngineError("v2_family", "Unknown excluded security family: " + repr(value))
        if family not in result:
            result.append(family)
    return sorted(result)


def _write_boundary(value, objective):
    boundary = {
        "allow_mutation": False,
        "effect": "read_only",
        "state_scope": "none",
        "test_resources_only": True,
        "unknown_effect_replay": False,
        "system_environment_mutation": False,
    }
    if value is not None:
        if not isinstance(value, dict) or set(value) - set(boundary):
            raise EngineError("invalid_input", "write_boundary has unsupported fields")
        boundary.update(clone(value))
    if type(boundary["allow_mutation"]) is not bool or boundary["effect"] not in {"read_only", "test_resource_write"}:
        raise EngineError("invalid_input", "write_boundary has an invalid mutation/effect value")
    if boundary["state_scope"] not in {"none", "test_resource", "actor_self"}:
        raise EngineError("state_scope", "Unsupported write-boundary state_scope")
    for key in ("test_resources_only", "unknown_effect_replay", "system_environment_mutation"):
        if type(boundary[key]) is not bool:
            raise EngineError("invalid_input", f"write_boundary.{key} must be boolean")
    if boundary["allow_mutation"] != (boundary["effect"] == "test_resource_write"):
        raise EngineError("invalid_input", "allow_mutation and effect must describe the same write boundary")
    if boundary["allow_mutation"] and (boundary["state_scope"] == "none" or not boundary["test_resources_only"]):
        raise EngineError("v2_write_authorization", "Mutation is limited to explicit test resources")
    if not boundary["allow_mutation"] and boundary["state_scope"] != "none":
        raise EngineError("v2_write_authorization", "Read-only directives cannot declare a writable state scope")
    if objective == "recon_only" and boundary["allow_mutation"]:
        raise EngineError("v2_write_authorization", "recon_only is always read-only")
    # These are invariant, not caller-controlled promises.
    if boundary["unknown_effect_replay"] or boundary["system_environment_mutation"]:
        raise EngineError("v2_write_authorization", "Unknown writes and global environment mutation stay disabled")
    return boundary


def _material(row):
    return {key: row.get(key) for key in (
        "schema", "project_id", "revision", "objective", "scope", "exclude",
        "excluded_families", "excluded_operations", "write_boundary",
        "previous_digest", "change_reason",
    )}


def validate_directive(row):
    """Authenticate a directive's immutable version before applying it."""
    try:
        valid = row["schema"] == SCHEMA and type(row["revision"]) is int and row["revision"] >= 1 \
            and row["id"] == stable_id("DIR", {"project": row["project_id"], "revision": row["revision"],
                                               "digest": row["digest"]}) \
            and row["digest"] == digest(_material(row))
    except (KeyError, TypeError, ValueError):
        valid = False
    if not valid:
        raise EngineError("revision_conflict", "EngagementDirective identity or digest is invalid")
    return True


def new_directive(*, project_id, scope, objective="full_assessment", exclude=None,
                  excluded_families=None, excluded_operations=None, write_boundary=None,
                  revision=1, previous_digest=None, change_reason="initial_directive"):
    """Create one immutable directive version; no target or network access occurs."""
    objective = _objective(objective)
    project_id = _text(project_id, "project_id", maximum=128)
    if type(revision) is not int or revision < 1:
        raise EngineError("expected_revision", "Directive revision must be a positive integer")
    row = {
        "schema": SCHEMA,
        "project_id": project_id,
        "revision": revision,
        "objective": objective,
        "scope": _strings(scope, "scope", allow_empty=False),
        "exclude": _strings(exclude or [], "exclude"),
        "excluded_families": _families(excluded_families),
        "excluded_operations": _strings(excluded_operations or [], "excluded_operations"),
        "write_boundary": _write_boundary(write_boundary, objective),
        "previous_digest": previous_digest,
        "change_reason": _text(change_reason, "change_reason", maximum=1024),
        "created_at": utc_now(),
    }
    row["digest"] = digest(_material(row))
    row["id"] = stable_id("DIR", {"project": project_id, "revision": revision, "digest": row["digest"]})
    return row


def revise_directive(previous, *, expected_revision=None, **changes):
    """Append a revision with optimistic-concurrency checking and digest lineage."""
    validate_directive(previous)
    if expected_revision is not None and expected_revision != previous["revision"]:
        raise EngineError("expected_revision", "Directive revision does not match expected_revision")
    immutable = {"project_id", "revision", "previous_digest", "schema", "id", "digest", "created_at"}
    if immutable & set(changes):
        raise EngineError("revision_conflict", "Directive identity fields must be changed through revision lineage")
    values = {key: clone(previous[key]) for key in (
        "project_id", "objective", "scope", "exclude", "excluded_families",
        "excluded_operations", "write_boundary",
    )}
    unknown = set(changes) - set(values) - {"change_reason"}
    if unknown:
        raise EngineError("invalid_input", "Unsupported directive revision fields: " + ", ".join(sorted(unknown)))
    values.update({key: value for key, value in changes.items() if key != "change_reason"})
    return new_directive(**values, revision=previous["revision"] + 1,
                         previous_digest=previous["digest"],
                         change_reason=changes.get("change_reason", "directive_revision"))


def classify_work(directive, *, family=None, operation_id=None):
    """Return scheduling/reporting semantics without mutating the work item."""
    validate_directive(directive)
    if family is not None:
        family = canonical_family(family, allow_v1=False)
        if family is None:
            raise EngineError("v2_family", "Unknown work family")
    if operation_id is not None:
        operation_id = _text(operation_id, "operation_id", maximum=128)
    reasons = []
    if operation_id in directive["excluded_operations"]:
        reasons.append("operation_excluded_by_user")
    if family in directive["excluded_families"]:
        reasons.append("family_excluded_by_user")
    if reasons:
        return {
            "status": EXCLUDED_BY_DIRECTIVE,
            "queue_status": EXCLUDED_BY_DIRECTIVE,
            "report_status": EXCLUDED_BY_DIRECTIVE,
            "reason_code": "+".join(reasons),
            "executable": False,
            "continuation_required": False,
            "generate_tasks": False,
            "directive_id": directive["id"],
            "directive_digest": directive["digest"],
        }
    if directive["objective"] == "recon_only":
        return {
            "status": "out_of_objective", "queue_status": "out_of_objective",
            "report_status": None, "reason_code": "recon_only",
            "executable": False, "continuation_required": False, "generate_tasks": False,
            "directive_id": directive["id"], "directive_digest": directive["digest"],
        }
    return {
        "status": "eligible", "queue_status": "eligible", "report_status": None,
        "reason_code": None, "executable": True, "continuation_required": True,
        "generate_tasks": True, "directive_id": directive["id"],
        "directive_digest": directive["digest"],
    }


def project_work(directive, work_items):
    """Project work for a scheduler; excluded rows remain visible for reporting."""
    if not isinstance(work_items, list):
        raise EngineError("invalid_input", "work_items must be an array")
    result = []
    for original in work_items:
        if not isinstance(original, dict):
            raise EngineError("invalid_input", "Each work item must be an object")
        row = clone(original)
        row["work_status"] = row.get("status")
        disposition = classify_work(directive, family=row.get("family", row.get("test_family")),
                                    operation_id=row.get("operation_id"))
        if disposition["status"] == EXCLUDED_BY_DIRECTIVE:
            row["original_status"] = row.get("status")
        row.update(disposition)
        if row["work_status"] in _COMPLETED:
            row.update(executable=False, continuation_required=False, generate_tasks=False)
        result.append(row)
    return result


def completion_denominators(directive, work_items):
    """Keep strict-full and targeted delivery denominators explicitly separate.

    Strict full retains user-excluded work in its denominator and therefore never
    silently becomes a complete full assessment.  Targeted delivery removes those
    rows from its *task* denominator while reporting them separately.  Existing
    completed evidence still counts historically in the strict view.
    """
    projected = project_work(directive, work_items)
    excluded = [row for row in projected if row["status"] == EXCLUDED_BY_DIRECTIVE]

    def measure(rows, *, strict=False):
        completed = sum(row.get("work_status") in _COMPLETED for row in rows)
        denominator = len(rows)
        return {
            "denominator": denominator,
            "completed": completed,
            "remaining": denominator - completed,
            "ratio": 1.0 if denominator == 0 else completed / denominator,
            "can_complete": denominator - completed == 0,
        }

    targeted_rows = [row for row in projected if row["status"] == "eligible"
                     and row.get("targeted", True)]
    strict_result = measure(projected, strict=True)
    strict_result["excluded_by_directive"] = len(excluded)
    strict_result["can_complete"] = strict_result["can_complete"] and not any(
        row.get("work_status") not in _COMPLETED for row in excluded)
    targeted_result = measure(targeted_rows)
    targeted_result["excluded_by_directive"] = len(excluded)
    return {
        "strict_full_assessment": strict_result,
        "targeted_delivery": targeted_result,
        "excluded_by_directive": {
            "total": len(excluded),
            "operation_ids": sorted({row.get("operation_id") for row in excluded if row.get("operation_id")}),
            "families": sorted({row.get("family", row.get("test_family")) for row in excluded
                                if row.get("family", row.get("test_family"))}),
        },
        "denominators_independent": True,
    }
