"""External provider adapter: import receipts without laundering them into proof."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ..domain.common import fail, stable_id, text, utc_now
from ..domain.repository import Repository
from ..store import EngineError, canonical, contained


MAX_RECEIPT = 1024 * 1024


def _read_receipt(value):
    if not isinstance(value, str) or not value or value.replace("\\", "/").startswith("//"):
        fail("v2_external_receipt", "A local receipt file is required")
    path = Path(value).expanduser().resolve()
    if not path.is_file():
        fail("v2_external_receipt", "A regular local receipt file is required")
    with path.open("rb") as stream:
        raw = stream.read(MAX_RECEIPT + 1)
    if len(raw) > MAX_RECEIPT:
        fail("v2_external_receipt", "External receipts are limited to 1 MiB")
    try:
        document = json.loads(raw.decode("utf-8-sig"))
        normalized = canonical(document).encode("utf-8")
    except (ValueError, RecursionError):
        fail("v2_external_receipt", "External receipts require valid UTF-8 JSON")
    if not isinstance(document, dict):
        fail("v2_external_receipt", "External receipt must be an object")
    return path, document, hashlib.sha256(normalized).hexdigest(), hashlib.sha256(raw).hexdigest(), len(raw)


def record(project, args):
    """Store a local external result as unverified provenance, never a finding."""
    campaign_id = text(args["campaign_id"], "campaign_id", maximum=128)
    hypothesis_id = text(args["hypothesis_id"], "hypothesis_id", maximum=128)
    repository = Repository(project)
    campaign = repository.get("campaign", campaign_id)
    hypothesis = repository.require_campaign("hypothesis", hypothesis_id, campaign_id)
    universe = repository.get("universe", campaign.get("universe_id"))
    if hypothesis.get("universe_id") != universe.get("id"):
        fail("v2_campaign_scope", "Hypothesis universe does not belong to the campaign",
             entity_id=hypothesis_id, expected_universe_id=universe.get("id"),
             actual_universe_id=hypothesis.get("universe_id"))
    provider = text(args.get("provider", "local_script"), "provider", maximum=64)
    path, document, digest, raw_digest, size = _read_receipt(args["path"])
    association = [campaign_id, hypothesis_id, provider, digest]
    identity = stable_id("RUN2-EXT", association)
    artifact_id = "EXT-" + digest[:24]
    artifact_path = "evidence/" + artifact_id + ".json"
    artifact = contained(project.base / artifact_path, project.base)
    material = {"artifact_path": artifact_path, "sha256": digest}
    with project.transaction():
        run_row = repository.get("run", identity, required=False)
        if run_row is None:
            legacy = repository.get("run", "RUN2-EXT-" + digest[:24], required=False)
            if legacy and [legacy.get(k) for k in ("campaign_id", "hypothesis_id", "provider")] == association[:3]:
                run_row = legacy
        reused = run_row is not None
        if reused:
            receipt = run_row.get("external_receipt") or {}
            if (run_row.get("verification_level") != "unverified_external" or
                    any(receipt.get(k) != v for k, v in material.items())):
                raise EngineError("material_changed", "The saved external receipt no longer matches its material")
        created = False
        try:
            if reused or artifact.exists():
                project.read_artifact(material)
            else:
                project.artifact(artifact_id, document)
                created = True
            if not reused:
                stamp = utc_now()
                run_row = {
                    "id": identity, "schema": 2, "campaign_id": campaign_id, "hypothesis_id": hypothesis_id,
                    "recipe_id": None, "mode": "observe", "status": "evaluated", "provider": provider,
                    "verification_level": "unverified_external", "evidence_ids": [],
                    "external_receipt": {**material, "source_path": str(path)},
                    "evaluation": {"outcome": "unverified", "finding_allowed": False,
                                   "limitations": ["Local script output is provenance, not managed execution or proof."]},
                    "effect": {"kind": "unknown", "unknown": True, "reconciled": False},
                    "created_at": stamp, "updated_at": stamp,
                }
                repository.add("run", run_row, create_only=True)
            source_id = stable_id("ERS", [run_row["id"], raw_digest])
            if project.get("external_result_source", source_id, required=False) is None:
                project.put("external_result_source", {"id": source_id, "run_id": run_row["id"],
                            "source_sha256": raw_digest, "size_bytes": size}, create_only=True)
        except BaseException:
            # Compensate while the database writer lock still excludes another importer.
            if created:
                artifact.unlink(missing_ok=True)
            raise
    return {"run": run_row, "reused": reused, "source_sha256": raw_digest, "usable_for_confirmation": False,
            "notice": "Preserved as an unverified external receipt. Reconcile actual effects before any new write; this never becomes a managed finding."}


def run_external(project, args):
    """Run a narrow existing read-only adapter and store its tool run as provenance."""
    adapter = args.get("adapter")
    if adapter not in {"sqlmap", "yakit"}:
        fail("v2_external", "run_external supports sqlmap or yakit read-only profiles")
    from .. import external
    handler = external.sqlmap_run if adapter == "sqlmap" else external.yakit_replay
    result = handler(project, args)
    run_id = result.get("run_id") or (result.get("run") or {}).get("id")
    return {"adapter": adapter, "tool_run_id": run_id, "result": result,
            "usable_for_confirmation": False,
            "notice": "External adapter output remains unverified candidate material; use review.evidence only after independent evidence."}
