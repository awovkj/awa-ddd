"""Offline derived-project publication within a parent's authorized surface."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import shutil
from uuid import uuid4

from .engine import create_project
from .scope import _matches, normalize_url
from .store import EngineError, Project, canonical, contained, now


DERIVATION_KEY = "assessment_derivations"
DERIVATION_PENDING_KEY = "assessment_derivation_pending"
DERIVATION_PENDING_SCHEMA = "awa-project-derivation-pending/v1"


def _digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def _text(args, name, *, maximum=2048):
    value = args.get(name)
    if not isinstance(value, str) or not value.strip() or len(value) > maximum \
            or any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise EngineError("invalid_input", f"{name} must be a nonempty bounded string",
                          {"field": name, "next_action": "action.help",
                           "help_action": "action.help",
                           "help_input": {"name": "project.derive"}})
    return value.strip()


def _rules(value, name):
    if not isinstance(value, list) or (name == "scope" and not value):
        raise EngineError("scope", f"{name} requires a URL-prefix array; scope must be nonempty",
                          {"field": name})
    normalized = []
    for index, rule in enumerate(value):
        try:
            normalized.append(normalize_url(rule))
        except EngineError as exc:
            raise EngineError(exc.code, f"Invalid URL prefix in {name}[{index}]",
                              {"field": f"{name}[{index}]"}) from exc
    return normalized


def _scope_relations(parent, child_scope, child_exclude, target):
    """Return whether the child stays within the parent's authorized surface."""

    parent_scope = parent.get("scope") or [parent["target"]]
    parent_exclude = parent.get("exclude") or []
    outside = [
        rule for rule in child_scope
        if not any(_matches(parent_rule, rule) for parent_rule in parent_scope)
    ]
    inherited_exclude = list(dict.fromkeys([
        *parent_exclude,
        *child_exclude,
    ]))
    target_outside = not any(_matches(rule, target) for rule in parent_scope)
    target_excluded = any(_matches(rule, target) for rule in inherited_exclude)
    return outside, inherited_exclude, target_outside, target_excluded


def _revision_conflict(parent_id, expected, current, message):
    raise EngineError(
        "revision_conflict",
        message,
        {
            "entity_id": parent_id,
            "expected_revision": expected,
            "current_revision": current,
            "next_action": "assessment.phase_status",
            "requests_sent": 0,
        },
    )


def _project_exists(child_id, message="The derived project ID already exists"):
    raise EngineError(
        "project_exists",
        message,
        {"entity_id": child_id, "next_action": "project.status"},
    )


def _receipts(project):
    value = project.get_metadata(DERIVATION_KEY, [])
    return value if isinstance(value, list) else []


def _pending(project):
    value = project.get_metadata(DERIVATION_PENDING_KEY, {})
    return value if isinstance(value, dict) else {}


def _receipt_for(project, child_id):
    for receipt in reversed(_receipts(project)):
        if isinstance(receipt, dict) and receipt.get("child_project_id") == child_id:
            return receipt
    return None


def _same_request(record, request_sha256):
    return isinstance(record, dict) and record.get("request_sha256") == request_sha256


def _build_result(receipt):
    """Build the public handler result without the private derivation reason."""

    return {
        "schema": "awa-project-derive/v1",
        "project_id": receipt["parent_project_id"],
        "child_project_id": receipt["child_project_id"],
        "parent_project_id": receipt["parent_project_id"],
        "parent_revision": receipt["parent_revision"],
        "config_sha256": receipt["config_sha256"],
        "created_at": receipt["created_at"],
        "requests_sent": 0,
        "requests_replayed": 0,
        "execution_armed": False,
        "next_action": "assessment.bootstrap",
    }


def _build_child_config(parent_config, child_id, target, scope, exclude):
    child_config = {
        "project_id": child_id,
        "target": target,
        "scope": scope,
        "exclude": exclude,
        # A derived child always inherits the parent's complete exclusion set.
        # This remains true even when the caller supplies no child exclusions.
        "exclude_status": "supplied",
        "allow_mutation": False,
        "assessment_mode": parent_config.get("assessment_mode", "assessment"),
        "coverage_policy": parent_config.get("coverage_policy", "subject"),
    }
    if parent_config.get("assessment_model") in {"v1", "v2"}:
        child_config["assessment_model"] = parent_config["assessment_model"]
    return child_config


def _request_sha256(parent_id, child_id, parent_revision, target, scope, exclude, reason):
    return _digest({
        "parent_project_id": parent_id,
        "child_project_id": child_id,
        "parent_revision": parent_revision,
        "target": target,
        "scope": scope,
        "exclude": exclude,
        "reason": reason,
    })


def _reserve(workspace, parent_id, child_path, initial_config, initial_lifecycle,
             expected, child_id, target, scope, exclude, reason, request_sha256):
    """Atomically reserve a child ID before any child directory is published."""

    initial_config_sha256 = _digest(initial_config)
    with Project(workspace, parent_id) as locked_parent:
        with locked_parent.transaction():
            receipt = _receipt_for(locked_parent, child_id)
            if receipt is not None:
                if not _same_request(receipt, request_sha256):
                    _project_exists(child_id)
                return "replay", receipt

            pending = _pending(locked_parent)
            reservation = pending.get(child_id)
            if reservation is not None:
                if not _same_request(reservation, request_sha256):
                    _project_exists(child_id)
                if _parent_changed(locked_parent, reservation):
                    _revision_conflict(
                        parent_id,
                        expected,
                        _current_revision(locked_parent),
                        "The parent project changed after derivation was reserved",
                    )
                return "resume", reservation

            if child_path.exists() or child_path.is_symlink():
                _project_exists(child_id)

            current_config = locked_parent.config
            current_lifecycle = locked_parent.get_metadata("assessment_lifecycle")
            current_revision = current_lifecycle.get("revision") \
                if isinstance(current_lifecycle, dict) else None
            if _digest(current_config) != initial_config_sha256 \
                    or current_lifecycle != initial_lifecycle:
                _revision_conflict(
                    parent_id,
                    expected,
                    current_revision,
                    "The parent project changed while derivation was being validated",
                )
            if expected != current_revision:
                _revision_conflict(
                    parent_id,
                    expected,
                    current_revision,
                    "The parent assessment lifecycle changed; retry against its current revision",
                )

            reservation = {
                "schema": DERIVATION_PENDING_SCHEMA,
                "parent_project_id": parent_id,
                "child_project_id": child_id,
                "parent_revision": expected,
                "parent_config_sha256": initial_config_sha256,
                "request_sha256": request_sha256,
                "child_config": _build_child_config(
                    current_config, child_id, target, scope, exclude),
                "reason": reason,
                "created_at": now(),
            }
            pending[child_id] = reservation
            locked_parent.set_metadata(DERIVATION_PENDING_KEY, pending)
            return "new", reservation


def _config_matches(actual, expected):
    return all(actual.get(key) == value for key, value in expected.items() \
               if key != "project_id")


def _parent_changed(project, reservation):
    lifecycle = project.get_metadata("assessment_lifecycle")
    return (
        not isinstance(lifecycle, dict)
        or lifecycle.get("revision") != reservation.get("parent_revision")
        or _digest(project.config) != reservation.get("parent_config_sha256")
    )


def _current_revision(project):
    lifecycle = project.get_metadata("assessment_lifecycle")
    return lifecycle.get("revision") if isinstance(lifecycle, dict) else None


def _verify_child(workspace, reservation, *, receipt=False):
    """Verify that a published child is exactly the reserved derivation."""

    child_id = reservation["child_project_id"]
    child_path = contained(Path(workspace) / "projects" / child_id, workspace)
    if not child_path.is_dir() or child_path.is_symlink():
        if receipt:
            raise EngineError(
                "project_missing",
                "The committed derivation receipt points to a missing child project",
                {"entity_id": child_id, "next_action": "project.status"},
            )
        _project_exists(child_id, "The reserved derived project is missing or unsafe")

    try:
        with Project(workspace, child_id) as child:
            config = child.config
            metadata = child.get_metadata("assessment_derivation")
    except EngineError as exc:
        if receipt and exc.code == "project_missing":
            raise
        _project_exists(child_id, "The reserved derived project is incomplete or unsafe")

    config_sha256 = _digest(config)
    metadata_config_sha256 = metadata.get("config_sha256") \
        if isinstance(metadata, dict) else None
    expected_metadata = {
        "schema": "awa-project-derivation/v1",
        "parent_project_id": reservation["parent_project_id"],
        "parent_revision": reservation["parent_revision"],
        "request_sha256": reservation["request_sha256"],
        "reason": reservation["reason"],
    }
    metadata_matches = isinstance(metadata, dict) \
        and all(metadata.get(key) == value for key, value in expected_metadata.items()) \
        and metadata_config_sha256 == config_sha256
    if receipt:
        # A committed receipt intentionally stores only the request digest. Its
        # replay path can still verify the immutable child metadata against both
        # the child and parent receipt without depending on a pending
        # reservation that has been removed.
        config_matches = metadata_config_sha256 == config_sha256 \
            and reservation.get("config_sha256") == config_sha256 \
            and config.get("project_id") == child_id \
            and config.get("allow_mutation") is False
    else:
        expected_config = dict(reservation["child_config"])
        expected_config["target"] = normalize_url(expected_config["target"])
        config_matches = metadata_config_sha256 == config_sha256 \
            and config.get("project_id") == child_id \
            and _config_matches(config, expected_config)
    if not metadata_matches or not config_matches:
        _project_exists(child_id, "The reserved child ID belongs to a different derivation")
    return config, metadata, config_sha256


def _publish_child(workspace, reservation):
    """Publish a fully staged child, reusing a valid concurrent publication."""

    child_id = reservation["child_project_id"]
    child_path = contained(Path(workspace) / "projects" / child_id, workspace)
    if child_path.exists() or child_path.is_symlink():
        return _verify_child(workspace, reservation)

    staging = contained(
        Path(workspace) / ".staging" / ("derive-" + uuid4().hex),
        workspace,
    )
    try:
        staging.mkdir(parents=True, mode=0o700)
        created = create_project(staging, reservation["child_config"])
        config_sha256 = _digest(created["config"])
        child_metadata = {
            "schema": "awa-project-derivation/v1",
            "parent_project_id": reservation["parent_project_id"],
            "parent_revision": reservation["parent_revision"],
            "request_sha256": reservation["request_sha256"],
            "config_sha256": config_sha256,
            "reason": reservation["reason"],
            "created_at": reservation["created_at"],
        }
        with Project(staging, child_id) as staged_child:
            with staged_child.transaction():
                staged_child.set_metadata("assessment_derivation", child_metadata)
                staged_child.event("project.derived_from", child_metadata)

        projects = contained(Path(workspace) / "projects", workspace)
        projects.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            (staging / "projects" / child_id).rename(child_path)
        except OSError as exc:
            # A concurrent identical request may have published the same child
            # first. Reuse it only after verifying the complete reservation.
            if child_path.exists() and not child_path.is_symlink():
                return _verify_child(workspace, reservation)
            raise EngineError(
                "engine_error",
                "The staged derived project could not be atomically published",
                {"next_action": "project.status", "requests_sent": 0},
            ) from exc
        return _verify_child(workspace, reservation)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def _commit_receipt(workspace, reservation):
    """Convert a durable reservation into the parent receipt and event."""

    parent_id = reservation["parent_project_id"]
    child_id = reservation["child_project_id"]
    _, _, config_sha256 = _verify_child(workspace, reservation)
    receipt = {
        "child_project_id": child_id,
        "parent_project_id": parent_id,
        "parent_revision": reservation["parent_revision"],
        "request_sha256": reservation["request_sha256"],
        "config_sha256": config_sha256,
        "reason": reservation["reason"],
        "created_at": reservation["created_at"],
    }

    with Project(workspace, parent_id) as locked_parent:
        with locked_parent.transaction():
            # Project.update can change exclusions without advancing the lifecycle.
            # Recheck the complete parent configuration before making the child visible
            # as a committed derivation.
            if _parent_changed(locked_parent, reservation):
                _revision_conflict(
                    parent_id,
                    reservation["parent_revision"],
                    _current_revision(locked_parent),
                    "The parent project changed before derivation committed",
                )

            existing_receipt = _receipt_for(locked_parent, child_id)
            if existing_receipt is not None:
                if not _same_request(existing_receipt, reservation["request_sha256"]):
                    _project_exists(child_id)
                return existing_receipt

            pending = _pending(locked_parent)
            current_reservation = pending.get(child_id)
            if current_reservation is None:
                _project_exists(child_id, "The derived project reservation is no longer pending")
            if not _same_request(current_reservation, reservation["request_sha256"]):
                _project_exists(child_id)

            receipts = [*_receipts(locked_parent), receipt]
            locked_parent.set_metadata(DERIVATION_KEY, receipts)
            locked_parent.event("project.derived", {
                "parent_project_id": parent_id,
                "parent_revision": reservation["parent_revision"],
                "child_project_id": child_id,
                "request_sha256": reservation["request_sha256"],
                "config_sha256": config_sha256,
                "reason": reservation["reason"],
            })
            pending.pop(child_id, None)
            locked_parent.set_metadata(DERIVATION_PENDING_KEY, pending)
            return receipt


def derive_project(workspace, parent, args):
    """Create a policy-derived child with a recoverable parent receipt.

    The child database and parent database cannot share one transaction. A
    durable parent reservation records the requested outcome before publication.
    A same-request retry can therefore adopt the published child and finish the
    receipt, while a different request cannot reuse the child ID.
    """

    child_id = args.get("child_project_id")
    if not isinstance(child_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", child_id):
        raise EngineError("project_id", "child_project_id must be a valid project ID")
    if child_id == parent.project_id:
        raise EngineError(
            "invalid_input",
            "child_project_id must identify a new project",
            {"field": "child_project_id", "next_action": "project.derive"},
        )
    parent_lifecycle = parent.get_metadata("assessment_lifecycle")
    if not isinstance(parent_lifecycle, dict):
        raise EngineError("assessment_not_started",
                          "The parent project has no assessment lifecycle; bootstrap it first",
                          {"next_action": "assessment.bootstrap", "requests_sent": 0})
    parent_revision = parent_lifecycle.get("revision")
    expected = args.get("expected_parent_revision")
    if type(expected) is not int or expected < 1:
        raise EngineError("expected_revision",
                          "expected_parent_revision must be a positive integer",
                          {"field": "expected_parent_revision"})
    if parent_lifecycle.get("phase") not in {f"P{number}" for number in range(9)} \
            or type(parent_revision) is not int or parent_revision < 1:
        raise EngineError("assessment_not_started",
                          "The parent assessment lifecycle is incomplete; bootstrap it first",
                          {"next_action": "assessment.bootstrap", "requests_sent": 0})
    if expected != parent_revision:
        _revision_conflict(
            parent.project_id,
            expected,
            parent_revision,
            "The parent assessment lifecycle changed; retry against its current revision",
        )

    target = normalize_url(args.get("target"))
    scope = _rules(args.get("scope"), "scope")
    child_exclude = _rules(args.get("exclude", []), "exclude")
    reason = _text(args, "reason")
    inherited_fields = sorted(
        field for field in ("assessment_mode", "assessment_model", "allow_mutation", "coverage_policy") if field in args
    )
    if inherited_fields:
        raise EngineError(
            "unsupported_fields",
            "Derived project policy is set from the parent with mutation disabled",
            {
                "unsupported_fields": inherited_fields,
                "next_action": "project.derive",
                "requests_sent": 0,
            },
        )
    if "approval_receipt" in args:
        raise EngineError(
            "invalid_input",
            "project.derive cannot use caller-supplied receipts to expand target authorization",
            {
                "field": "approval_receipt",
                "next_action": "project.derive",
                "requests_sent": 0,
            },
        )

    parent_config = parent.config
    outside, exclude, target_outside, target_excluded = _scope_relations(
        parent_config,
        scope,
        child_exclude,
        target,
    )
    target_not_in_child_scope = not any(_matches(rule, target) for rule in scope)
    if outside or target_outside or target_excluded or target_not_in_child_scope:
        raise EngineError(
            "authorization_proof",
            "Derived target and scope must stay within the parent scope and complete exclusion set",
            {
                "scope_changed": True,
                "next_action": "action.help",
                "help_action": "action.help",
                "help_input": {"name": "project.derive"},
                "requests_sent": 0,
            },
        )
    for child_rule in scope:
        if any(_matches(excluded, child_rule) for excluded in exclude):
            raise EngineError(
                "scope",
                "A derived scope rule cannot be entirely excluded",
                {
                    "field": "scope",
                    "next_action": "action.help",
                    "help_action": "action.help",
                    "help_input": {"name": "project.derive"},
                },
            )

    child_path = contained(Path(workspace) / "projects" / child_id, workspace)
    request_sha256 = _request_sha256(
        parent.project_id,
        child_id,
        parent_revision,
        target,
        scope,
        child_exclude,
        reason,
    )
    state, record = _reserve(
        workspace,
        parent.project_id,
        child_path,
        parent_config,
        parent_lifecycle,
        expected,
        child_id,
        target,
        scope,
        exclude,
        reason,
        request_sha256,
    )
    if state == "replay":
        _verify_child(workspace, record, receipt=True)
        return _build_result(record)

    reservation = record
    _publish_child(workspace, reservation)
    receipt = _commit_receipt(workspace, reservation)
    return _build_result(receipt)
