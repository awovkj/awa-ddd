"""Private, project-scoped registration of external Markdown and its disposition."""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
import stat

from ..domain.common import stable_id
from ..store import EngineError, contained, now
from .claim_lint import unverified_claim_summary


MAX_REPORT_BYTES = 1024 * 1024
SOURCE_VERSION = "awa-external-markdown/v1"
STATUSES = ("active", "withdrawn", "superseded")
WITHDRAWAL_REASONS = ("unsupported_claim", "privacy", "incorrect_attribution", "author_withdrawn")


def _file_source(project, value):
    if not isinstance(value, str) or not value or len(value) > 4096 or any(ord(c) < 32 for c in value):
        raise EngineError("report_material", "path must name a local Markdown file in the workspace")
    path = Path(value)
    if value.replace("\\", "/").startswith("//") or ".." in path.parts or path.suffix.lower() not in {".md", ".markdown"}:
        raise EngineError("report_material", "Use an explicit .md or .markdown workspace file")
    if (path.anchor and not path.is_absolute()) or any(
        ":" in part or (os.name == "nt" and (Path(part).is_reserved() or part.endswith((".", " "))))
        for part in path.parts if part != path.anchor
    ):
        raise EngineError("report_material", "The source must be a plain file on the workspace filesystem")
    # An absolute path may arrive through another name for the same directory
    # (Windows 8.3 short names, symlinked homes), so containment is resolved
    # before the path is made relative to the workspace.
    path = contained(project.workspace / path, project.workspace)
    relative = path.relative_to(project.workspace)
    if not relative.parts:
        raise EngineError("report_material", "The source must name a file below the workspace")
    if relative.parts[0].casefold() == "projects" and not path.is_relative_to(project.base):
        raise EngineError("path_escape", "The Markdown source belongs to a different project")
    try:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise EngineError("report_material", "The Markdown source must be a regular file")
            if info.st_size > MAX_REPORT_BYTES:
                raise EngineError("input_budget", "External Markdown exceeds 1 MiB")
            raw = stream.read(MAX_REPORT_BYTES + 1)
    except OSError:
        raise EngineError("report_material", "The local Markdown file could not be read") from None
    return raw, relative.as_posix()


def _source(project, args):
    if ("path" in args) == ("markdown" in args):
        raise EngineError("report_material", "Provide exactly one of path or markdown")
    if "path" in args:
        raw, origin = _file_source(project, args["path"])
    else:
        value = args["markdown"]
        if not isinstance(value, str):
            raise EngineError("report_material", "markdown must be UTF-8 text")
        raw, origin = value.encode("utf-8"), None
    return raw, origin


def _check(raw):
    if len(raw) > MAX_REPORT_BYTES:
        raise EngineError("input_budget", "External Markdown exceeds 1 MiB")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        raise EngineError("report_material", "The external report must be UTF-8 Markdown") from None
    if not text.strip() or "\x00" in text:
        raise EngineError("report_material", "The external report requires nonempty Markdown text")
    return {"source_sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw),
            "claim_check": unverified_claim_summary(text), "trust": "external_unverified"}


def _report(project, identity):
    if not isinstance(identity, str) or len(identity) != 36 or not identity.startswith("XRP-"):
        raise EngineError("report_material", "A project external report ID is required")
    return project.get("external_report", identity)


def check_claims(project, args):
    if "report_id" not in args:
        raw, _ = _source(project, args)
        return {**_check(raw), "requests_sent": 0}
    if "path" in args or "markdown" in args:
        raise EngineError("report_material", "Select a recorded report or submit one Markdown source")
    receipt = _report(project, args["report_id"])
    payload = project.get("external_report_payload", receipt["id"])
    try:
        raw = base64.b64decode(payload["content_base64"], validate=True)
    except (ValueError, TypeError, KeyError):
        raise EngineError("material_changed", "The stored external report payload is invalid") from None
    if len(raw) != receipt["size_bytes"] or hashlib.sha256(raw).hexdigest() != receipt["source_sha256"]:
        raise EngineError("material_changed", "External report bytes no longer match the receipt")
    return {**_check(raw), "report_id": receipt["id"], "status": receipt["status"], "requests_sent": 0}


def import_report(project, args):
    raw, origin = _source(project, args)
    checked = _check(raw)
    identity = stable_id("XRP", [project.project_id, checked["source_sha256"]], length=32)
    predecessor = args.get("supersedes")
    with project.transaction():
        receipt = project.get("external_report", identity, required=False)
        reused = receipt is not None
        encoded = base64.b64encode(raw).decode("ascii")
        if reused:
            if predecessor is not None and receipt.get("supersedes") != predecessor:
                raise EngineError("idempotency_conflict", "The recorded report has a different revision history")
            if project.get("external_report_payload", identity).get("content_base64") != encoded:
                raise EngineError("material_changed", "External report bytes no longer match the receipt")
        if not reused:
            stamp = now()
            if predecessor is not None:
                prior = _report(project, predecessor)
                if prior.get("superseded_by"):
                    raise EngineError("idempotency_conflict", "This report already has a replacement")
                prior.update(superseded_by=identity, superseded_at=stamp)
                if prior["status"] == "active":
                    prior["status"] = "superseded"
                project.put("external_report", prior)
            receipt = {"id": identity, "project_id": project.project_id, **checked,
                       "parser_version": SOURCE_VERSION, "status": "active", "imported_at": stamp,
                       "source_count": 0, "supersedes": predecessor}
            project.put("external_report_payload", {"id": identity, "content_base64": encoded})
            project.event("report.external_imported", {"report_id": identity, "supersedes": predecessor})
        origin_id = stable_id("XRS", [identity, origin], length=32)
        if project.get("external_report_origin", origin_id, required=False) is None:
            project.put("external_report_origin", {"id": origin_id, "report_id": identity,
                        "source_kind": "inline" if origin is None else "workspace_file", "relative_path": origin,
                        "registered_at": now()})
            receipt["source_count"] += 1
            project.put("external_report", receipt)
    return {"receipt": receipt, "reused": reused, "requests_sent": 0}


def withdraw_report(project, args):
    reason = args["reason"]
    if reason not in WITHDRAWAL_REASONS:
        raise EngineError("report_material", "Select a supported external report withdrawal reason")
    with project.transaction():
        receipt = _report(project, args["report_id"])
        if receipt.get("withdrawal_reason") == reason:
            return {"receipt": receipt, "reused": True, "requests_sent": 0}
        if receipt["status"] != "active":
            raise EngineError("idempotency_conflict", "Only an active external report can be withdrawn")
        receipt.update(status="withdrawn", withdrawal_reason=reason, withdrawn_at=now())
        project.put("external_report", receipt)
        project.event("report.external_withdrawn", {"report_id": receipt["id"], "reason": reason})
    return {"receipt": receipt, "reused": False, "requests_sent": 0}


def list_reports(project, args):
    status = args.get("status")
    if status is not None and status not in STATUSES:
        raise EngineError("report_material", "Select active, withdrawn or superseded external reports")
    page = project.list_page("external_report", filters={"status": status} if status is not None else {},
                             offset=args.get("offset", 0), limit=args.get("limit", 25), order_desc=True)
    return {"reports": page["items"], "total": page["total"], "offset": page["offset"], "limit": page["limit"],
            "next_offset": page["next_offset"], "requests_sent": 0}


def index_summary(project):
    """Hash canonical receipt metadata in ID order using one SQLite read snapshot."""
    counts = dict.fromkeys(STATUSES, 0)
    digest = hashlib.sha256()
    with project._lock:
        rows = project.connection.execute(
            "SELECT json_extract(document, '$.status'), document FROM entities WHERE kind='external_report' ORDER BY id")
        for status, document in rows:
            if status not in counts:
                raise EngineError("report_material", "The external report index contains an unknown status")
            counts[status] += 1
            digest.update(document.encode("utf-8"))
            digest.update(b"\n")
    return {"trust": "external_unverified", "counts": counts, "index_sha256": digest.hexdigest()}
