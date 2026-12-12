"""Offline assessment lifecycle primitives.

This module owns the first durable session-to-project binding and the explicit
P0..P8 phase projection. It never dispatches target traffic.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
from uuid import uuid4

from .assessment_mode import normalize_mode, require_action
from .engine import _coverage_policy
from .scope import validate_config
from .store import EngineError, Project, canonical, contained, now


LIFECYCLE_KEY = "assessment_lifecycle"
PHASES = tuple(f"P{number}" for number in range(9))
SCOPE_POLICY = "P0_scope_policy"
PROJECT_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def _session_digest(host_session_id):
    if not isinstance(host_session_id, str) or not host_session_id.strip() \
            or len(host_session_id) > 512 or any(ord(character) < 32 or ord(character) == 127
                                                   for character in host_session_id):
        raise EngineError(
            "invalid_input",
            "host_session_id must be a nonempty bounded host session identity",
            {"field": "host_session_id"},
        )
    return hashlib.sha256(host_session_id.encode("utf-8")).hexdigest()


def _project_id(value):
    if not isinstance(value, str) or PROJECT_ID_PATTERN.fullmatch(value) is None:
        raise EngineError(
            "project_id",
            "project_id must match [a-z0-9][a-z0-9_-]{0,63}",
            {
                "field": "project_id",
                "next_action": "action.help",
                "help_action": "action.help",
                "help_input": {"name": "assessment.bootstrap"},
            },
        )
    return value


def _binding_record(project, key):
    # Only an absent row qualifies for legacy access; malformed or null JSON must fail closed.
    row = project.connection.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
    if row is None:
        return None
    try:
        record = json.loads(row[0])
    except (TypeError, ValueError):
        record = None
    if not isinstance(record, dict):
        raise EngineError("config", "Restore the unreadable project binding metadata", {"requests_sent": 0})
    return record


def _lifecycle(project, *, optional=False):
    lifecycle = _binding_record(project, LIFECYCLE_KEY)
    if lifecycle is None:
        if optional:
            return None
        raise EngineError(
            "assessment_not_started",
            "assessment.bootstrap has not bound this project to a host session",
            {
                "next_action": "assessment.bootstrap",
                "requests_sent": 0,
                "requests_replayed": 0,
            },
        )
    if lifecycle.get("project_id") != project.project_id \
            or not isinstance(lifecycle.get("session_id_sha256"), str) \
            or not re.fullmatch(r"[0-9a-f]{64}", lifecycle["session_id_sha256"]) \
            or lifecycle.get("phase") not in PHASES or type(lifecycle.get("revision")) is not int \
            or lifecycle["revision"] < 1 or not isinstance(lifecycle.get("created_at"), str) \
            or not isinstance(lifecycle.get("updated_at"), str) or not isinstance(lifecycle.get("blockers"), list):
        raise EngineError(
            "config",
            "The persisted assessment binding is invalid; restore the project metadata",
            {
                "requests_sent": 0,
                "requests_replayed": 0,
            },
        )
    return lifecycle


def _public(lifecycle, *, idempotent=False, transitioned=False,
            next_phase=None, next_action="assessment.phase_status"):
    result = {
        "project_id": lifecycle["project_id"],
        "session_id_sha256": lifecycle["session_id_sha256"],
        "session_binding_status": "bound",
        "phase": lifecycle["phase"],
        "revision": lifecycle["revision"],
        "gate_status": lifecycle.get("gate_status", "pending"),
        "blockers": list(lifecycle.get("blockers", [])),
        "scope_policy": lifecycle.get("scope_policy", SCOPE_POLICY),
        "created_at": lifecycle["created_at"],
        "updated_at": lifecycle["updated_at"],
        "idempotent": bool(idempotent),
        "transitioned": bool(transitioned),
        "requests_sent": 0,
        "requests_replayed": 0,
        "execution_armed": False,
        "next_action": next_action,
    }
    if next_phase is not None:
        result["next_phase"] = next_phase
    return result


def _bootstrap_config(args, selected_mode):
    supplied_exclude = "exclude" in args
    config = {
        "project_id": args["project_id"],
        "target": args["target"],
        "scope": args.get("scope"),
        "exclude": args.get("exclude", []),
        "exclude_status": "supplied" if supplied_exclude else "unspecified",
        "allow_mutation": False,
        "assessment_mode": selected_mode,
        "coverage_policy": _coverage_policy(args.get("coverage_policy")),
        "created_at": now(),
        "schema_version": 1,
    }
    if "assessment_model" in args:
        config["assessment_model"] = args["assessment_model"]
    return validate_config(config)


def _bootstrap_lifecycle(project_id, session_digest, config, stamp):
    return {
        "schema": "awa-assessment-lifecycle/v1",
        "project_id": project_id,
        "session_id_sha256": session_digest,
        "session_binding_status": "bound",
        "target": config["target"],
        "scope": list(config["scope"]),
        "exclude": list(config["exclude"]),
        "exclude_status": config["exclude_status"],
        "scope_policy": SCOPE_POLICY,
        "assessment_mode": config["assessment_mode"],
        "coverage_policy": config["coverage_policy"],
        "phase": "P0",
        "revision": 1,
        "gate_status": "pending",
        "blockers": ["P0_scope_confirmation_required"],
        "created_at": stamp,
        "updated_at": stamp,
        "requests_sent": 0,
        "requests_replayed": 0,
        "execution_armed": False,
    }


def _check_derivation(project, session_digest):
    from .derivation import _receipt_for

    origin = _binding_record(project, "assessment_derivation")
    if origin is None:
        return
    with Project(project.workspace, origin.get("parent_project_id"), read_only=True) as parent:
        if _lifecycle(parent)["session_id_sha256"] != session_digest:
            raise EngineError("session_changed", "The deriving host session must bind this child", {"requests_sent": 0})
        receipt = _receipt_for(parent, project.project_id)
    keys = ("parent_project_id", "parent_revision", "config_sha256", "request_sha256", "created_at")
    actual_digest = hashlib.sha256(canonical(project.config).encode("utf-8")).hexdigest()
    if not receipt or any(receipt.get(key) != origin.get(key) for key in keys) or actual_digest != origin.get("config_sha256"):
        raise EngineError("authorization_proof", "The child needs its committed parent derivation receipt",
                          {"next_action": "project.derive", "requests_sent": 0})


def _bind_existing_project(project, session_digest, args):
    """Bind an existing project without replacing its durable business facts."""

    with project.transaction():
        current = _lifecycle(project, optional=True)
        if current is not None:
            if current["session_id_sha256"] != session_digest:
                raise EngineError(
                    "session_changed",
                    "The project is bound to a different host session",
                    {"next_action": "assessment.bootstrap", "requests_sent": 0},
                )
            return _public(current, idempotent=True)
        require_action(project, "assessment.bootstrap", args)
        _check_derivation(project, session_digest)
        config = _existing_bootstrap_config(project)
        lifecycle = _bootstrap_lifecycle(
            project.project_id,
            session_digest,
            config,
            now(),
        )
        project.connection.execute(
            "INSERT INTO metadata(key,value) VALUES(?,?)",
            (LIFECYCLE_KEY, canonical(lifecycle)),
        )
        project.event("assessment.bound", {
            "project_id": project.project_id,
            "session_id_sha256": session_digest,
            "phase": "P0",
            "revision": 1,
        })
    return _public(lifecycle, idempotent=False)


def require_bound_session(project, host_session_id):
    """Require the trusted session for a bound project; legacy projects remain compatible."""

    lifecycle = _lifecycle(project, optional=True)
    if lifecycle is None:
        if _binding_record(project, "assessment_derivation") is not None:
            raise EngineError("assessment_not_started", "Bind the derived project before using its ledger",
                              {"next_action": "assessment.bootstrap", "requests_sent": 0})
        return False
    if host_session_id is None:
        raise EngineError(
            "host_session_required",
            "The bound project requires the trusted host session identity",
            {
                "session_binding_status": "bound",
                "next_action": "assessment.bootstrap",
                "requests_sent": 0,
                "requests_replayed": 0,
            },
        )
    if _session_digest(host_session_id) != lifecycle["session_id_sha256"]:
        raise EngineError(
            "session_changed",
            "The project is bound to a different host session",
            {
                "session_binding_status": "bound",
                "next_action": "assessment.bootstrap",
                "requests_sent": 0,
                "requests_replayed": 0,
            },
        )
    return True


def strip_project_session(args):
    """Remove transport-only identity before a project handler can observe it."""

    if "host_session_id" not in args:
        return args
    return {key: value for key, value in args.items() if key != "host_session_id"}


def _existing_bootstrap_config(project):
    persisted = project.config
    if not persisted:
        raise EngineError(
            "config",
            "The existing project has no valid configuration and cannot be rebound",
            {"next_action": "project.status", "requests_sent": 0},
        )
    try:
        return validate_config({
            **persisted,
            "project_id": project.project_id,
            "assessment_mode": persisted.get("assessment_mode", "assessment"),
            "coverage_policy": _coverage_policy(persisted.get("coverage_policy")),
            "allow_mutation": persisted.get("allow_mutation") is True,
        })
    except EngineError as exc:
        raise EngineError(
            "config",
            "The existing project configuration is incomplete or inconsistent",
            {"field": exc.details.get("field", "config"),
             "next_action": "project.status", "requests_sent": 0},
        ) from exc


def _publish_staging(staging, destination):
    """Move a fully initialized staging project into the visible project root."""
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if destination.exists() or destination.is_symlink():
        raise EngineError(
            "project_exists",
            "A project appeared while bootstrap was preparing; resume it without reinitializing",
            {"next_action": "assessment.bootstrap"},
        )
    try:
        os.rename(staging, destination)
    except OSError as exc:
        raise EngineError(
            "engine_error",
            "The initialized project could not be atomically published",
        ) from exc


def _cleanup_staging_root(staging):
    """Remove the private staging root once its last project is published."""
    try:
        (staging / "projects").rmdir()
        staging.rmdir()
    except OSError:
        pass


def bootstrap(workspace, args):
    """Bind a host session to an existing project or atomically create one."""
    workspace = Path(workspace).expanduser().resolve()
    project_id = _project_id(args.get("project_id"))
    destination = contained(workspace / "projects" / project_id, workspace)
    if (destination / "assessment.sqlite3").is_file():
        creation_only_fields = (
            "target",
            "scope",
            "exclude",
            "allow_mutation",
            "coverage_policy",
            "assessment_model",
        )
        supplied = next(
            (field for field in creation_only_fields if field in args),
            None,
        )
        if supplied is not None:
            raise EngineError(
                "invalid_input",
                f"{supplied} is only valid when assessment.bootstrap creates a project",
                {
                    "field": supplied,
                    "next_action": "assessment.bootstrap",
                    "requests_sent": 0,
                },
            )
        session_digest = _session_digest(args.get("host_session_id"))
        with Project(workspace, project_id) as project:
            persisted_mode = project.config.get("assessment_mode", "assessment")
            requested_mode = args.get("assessment_mode")
            if requested_mode is not None and normalize_mode(requested_mode) != persisted_mode:
                raise EngineError(
                    "assessment_mode_mismatch",
                    "Bootstrap assessment mode does not match the existing project",
                    {"next_action": "assessment.bootstrap", "requests_sent": 0},
                )
            if args.get("required_assessment_mode") is not None \
                    and normalize_mode(args["required_assessment_mode"]) != persisted_mode:
                raise EngineError(
                    "assessment_mode_mismatch",
                    "The bound host session mode does not match the existing project",
                    {"next_action": "assessment.bootstrap", "requests_sent": 0},
                )
            return _bind_existing_project(project, session_digest, args)

    selected_mode = normalize_mode(args.get("assessment_mode", args.get("required_assessment_mode")))
    if args.get("required_assessment_mode") is not None \
            and normalize_mode(args["required_assessment_mode"]) != selected_mode:
        raise EngineError(
            "assessment_mode_mismatch",
            "Session and bootstrap assessment modes must match",
            {"next_action": "assessment.bootstrap"},
        )
    if selected_mode == "src" and args.get("allow_mutation") is True:
        raise EngineError("src_write_denied", "SRC projects cannot enable mutation")
    if args.get("allow_mutation", False) is not False:
        raise EngineError("invalid_input", "Offline bootstrap requires allow_mutation:false",
                          {"field": "allow_mutation", "requests_sent": 0})

    if args.get("target") is None:
        raise EngineError(
            "invalid_input",
            "target is required when assessment.bootstrap creates a project",
            {"field": "target", "next_action": "assessment.bootstrap"},
        )
    session_digest = _session_digest(args.get("host_session_id"))
    config = _bootstrap_config(args, selected_mode)
    staging_root = workspace / ".staging"
    staging_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    staging = contained(staging_root / (project_id + "-" + uuid4().hex), workspace)
    try:
        staging.mkdir(mode=0o700)
        with Project(staging, project_id, create=True) as project:
            stamp = now()
            lifecycle = _bootstrap_lifecycle(project_id, session_digest, config, stamp)
            with project.transaction():
                project.connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('config',?)",
                    (canonical(config),),
                )
                project.connection.execute(
                    "INSERT INTO metadata(key,value) VALUES(?,?)",
                    (LIFECYCLE_KEY, canonical(lifecycle)),
                )
                project.connection.execute(
                    "INSERT INTO events(type,document,created_at) VALUES(?,?,?)",
                    (
                        "project.created",
                        canonical(
                            {
                                "project_id": project_id,
                                "assessment_lifecycle_revision": 1,
                                "phase": "P0",
                            }
                        ),
                        stamp,
                    ),
                )
                project.connection.execute(
                    "INSERT INTO events(type,document,created_at) VALUES(?,?,?)",
                    (
                        "assessment.bootstrapped",
                        canonical(
                            {
                                "project_id": project_id,
                                "session_id_sha256": session_digest,
                                "phase": "P0",
                                "revision": 1,
                            }
                        ),
                        stamp,
                    ),
                )
        _publish_staging(staging / "projects" / project_id, destination)
        _cleanup_staging_root(staging)
        return _public(lifecycle, idempotent=False)
    except BaseException:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        _cleanup_staging_root(staging)
        raise


def _text(value, field):
    if not isinstance(value, str) or not value.strip() or len(value) > 2000 \
            or any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise EngineError(
            "invalid_input",
            f"{field} must be a nonempty bounded text value",
            {"field": field},
        )
    return value.strip()


def _blockers(value):
    if not isinstance(value, list) or len(value) > 64:
        raise EngineError(
            "invalid_input",
            "blockers must be an array of at most 64 short stable codes",
            {"field": "blockers"},
        )
    normalized = []
    for blocker in value:
        if not isinstance(blocker, str) or not blocker \
                or len(blocker) > 160 \
                or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for character in blocker):
            raise EngineError(
                "invalid_input",
                "blockers entries must be short stable codes",
                {"field": "blockers"},
            )
        normalized.append(blocker)
    return normalized


def phase_status(project, args):
    """Read the phase projection or append one strictly ordered transition."""
    mode = args.get("mode", "status")
    if mode not in ("status", "transition"):
        raise EngineError(
            "invalid_input",
            "mode must be status or transition",
            {"field": "mode", "next_action": "assessment.phase_status"},
        )
    if mode == "status":
        return _public(_lifecycle(project))

    expected_revision = args.get("expected_revision")
    if type(expected_revision) is not int or expected_revision < 1:
        raise EngineError(
            "invalid_input",
            "expected_revision must be a positive integer",
            {"field": "expected_revision", "next_action": "assessment.phase_status"},
        )
    to_phase = args.get("to_phase")
    if to_phase not in PHASES:
        raise EngineError(
            "invalid_input",
            "to_phase must be one of P0 through P8",
            {"field": "to_phase", "next_action": "assessment.phase_status"},
        )
    reason = _text(args.get("reason"), "reason")
    operator = _text(args.get("operator"), "operator")
    gate_status = args.get("gate_status")
    if gate_status not in ("pending", "ready", "blocked"):
        raise EngineError(
            "invalid_input",
            "gate_status must be pending, ready or blocked",
            {"field": "gate_status", "next_action": "assessment.phase_status"},
        )
    blockers = _blockers(args.get("blockers"))

    # Read and compare the revision inside the same writer transaction that
    # records the decision. A failed decision commits its event before raising.
    error = None
    with project.transaction():
        require_action(project, "assessment.phase_status", args)
        current = _lifecycle(project)
        phase_index = PHASES.index(current["phase"])
        event = {
            "project_id": project.project_id, "from_phase": current["phase"], "to_phase": to_phase,
            "from_revision": current["revision"], "expected_revision": expected_revision,
            "reason": reason, "operator": operator, "gate_status": gate_status, "blockers": blockers,
            "requests_sent": 0, "requests_replayed": 0,
        }
        details = {
            "project_id": project.project_id, "phase": current["phase"],
            "current_revision": current["revision"], "expected_revision": expected_revision,
            "blockers": current["blockers"], "transitioned": False, "execution_armed": False,
            "requests_sent": 0, "requests_replayed": 0, "next_action": "assessment.phase_status",
        }
        if current["revision"] != expected_revision:
            error = EngineError("revision_conflict", "Reload the current phase revision before retrying", details)
        elif PHASES.index(to_phase) != phase_index + 1:
            error = EngineError("invalid_input", "Phases advance one step at a time", details)
        elif gate_status != "ready" or blockers:
            error = EngineError("invalid_input", "The declared phase gate must be ready with no blockers", details)
        if error is not None:
            error.details["code"] = error.code
            project.event("assessment.phase_transition_failed", {
                **event, "revision": current["revision"], "error_code": error.code,
            })
        else:
            updated = {
                **current, "phase": to_phase, "revision": current["revision"] + 1,
                "gate_status": "pending", "blockers": [f"{to_phase}_gate_pending"], "updated_at": now(),
            }
            project.set_metadata(LIFECYCLE_KEY, updated)
            project.event("assessment.phase_transitioned", {**event, "revision": updated["revision"]})
    if error is not None:
        raise error
    following = phase_index + 2
    return _public(updated, transitioned=True, next_phase=PHASES[following] if following < len(PHASES) else None)


def handler(project, action, args):
    """Project-scoped dispatch for phase status. Bootstrap dispatches separately."""
    if action == "assessment.phase_status":
        return phase_status(project, args)
    raise EngineError("action", "Unknown assessment lifecycle action")


__all__ = [
    "LIFECYCLE_KEY",
    "PHASES",
    "bootstrap",
    "handler",
    "phase_status",
    "require_bound_session",
    "strip_project_session",
]
