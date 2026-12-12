"""Offline 2.5.0 integration for directives, discovery manifests and techniques.

All functions in this module operate on the project's existing SQLite ledger.
They do not invoke a provider or send a target request.  Live execution remains
behind the existing capture/run gates and the separate provider actions.
"""
from __future__ import annotations

from .domain.common import clone
from .store import EngineError, now


def current_directive(project):
    rows = project.list("engagement_directive")
    if not rows:
        from .engagement import new_directive
        return new_directive(project_id=project.project_id, scope=list(project.config.get("scope") or []),
                             exclude=list(project.config.get("exclude") or []),
                             objective=project.config.get("objective", "full_assessment"))
    return max(rows, key=lambda row: (row.get("revision", 0), row.get("created_at", "")))


def _latest_manifest(project):
    rows = project.list("discovery_manifest")
    if not rows:
        return None
    return max(rows, key=lambda row: (row.get("discovery_epoch", 0), row.get("revision", 0)))


def _save_directive(project, row):
    existing = project.get("engagement_directive", row["id"], required=False)
    if existing is not None:
        if existing != row:
            raise EngineError("immutable_record", "Directive identity cannot be rebound")
        return existing
    project.put("engagement_directive", row, create_only=True)
    return row


def engagement_directive(project, args):
    """Read or append one versioned user-owned directive; zero requests."""
    from .engagement import new_directive, revise_directive, validate_directive
    mode = args.get("mode", "status")
    if mode not in {"status", "update"}:
        raise EngineError("invalid_input", "mode must be status or update")
    current = current_directive(project)
    if mode == "status":
        return {"directive": current, "requests_sent": 0}
    fields = {key: args[key] for key in (
        "objective", "scope", "exclude", "excluded_families", "excluded_operations",
        "write_boundary", "change_reason") if key in args}
    if "scope" in fields and fields["scope"] != project.config.get("scope"):
        raise EngineError("scope", "A directive cannot silently widen project scope; create a derived project")
    if "exclude" in fields:
        normalized = list(project.config.get("exclude") or [])
        for rule in fields["exclude"]:
            if rule not in normalized:
                raise EngineError("scope", "A directive cannot remove project exclusions; use project.update for an auditable policy change")
    if current.get("id") and project.get("engagement_directive", current["id"], required=False) is None:
        # Legacy projects receive an explicit v1 record before the first revision.
        _save_directive(project, current)
    expected = args.get("expected_revision")
    if expected is not None and expected != current["revision"]:
        raise EngineError("expected_revision", "Directive revision is stale")
    row = revise_directive(current, expected_revision=expected, **fields)
    _save_directive(project, row)
    project.event("engagement.directive", {"directive_id": row["id"], "revision": row["revision"],
                                           "objective": row["objective"],
                                           "excluded_families": row["excluded_families"],
                                           "excluded_operations": row["excluded_operations"]})
    return {"directive": row, "requests_sent": 0}


def _save_manifest(project, row, *, prior=None):
    if prior is not None:
        revision_id = "DMR-" + str(prior.get("discovery_epoch")) + "-" + str(prior.get("revision")) + "-" + prior["id"]
        if project.get("discovery_manifest_revision", revision_id, required=False) is None:
            project.put("discovery_manifest_revision", {"id": revision_id, "manifest": prior}, create_only=True)
    current = project.get("discovery_manifest", row["id"], required=False)
    if current is not None and current.get("digest") == row.get("digest"):
        return current
    project.put("discovery_manifest", row)
    return row


def discovery_manifest_action(project, args):
    """Persist the nine-facet plan, terminal states, epochs and capture reuse."""
    from . import discovery_manifest as dm
    mode = args.get("mode", "status")
    allowed = {"status", "prepare", "facet", "supersede", "capture", "authorize"}
    if mode not in allowed:
        raise EngineError("invalid_input", "mode must be " + ", ".join(sorted(allowed)))
    current = _latest_manifest(project)
    if mode == "status":
        return {"manifest": current, "gate": dm.ReconCompletenessGate(current).evaluate() if current else None,
                "requests_sent": 0}
    if current is None:
        if mode != "prepare":
            raise EngineError("argument_missing", "No discovery manifest exists; call recon.manifest mode:prepare")
        current = dm.new_manifest(project_id=project.project_id, directive=current_directive(project),
                                  required_facets=args.get("required_facets"),
                                  provider_profiles=args.get("provider_profiles"),
                                  route_policy=args.get("route_policy"), budgets=args.get("budgets"),
                                  source_snapshots=args.get("source_snapshots"))
        _save_manifest(project, current)
        project.event("discovery.manifest_prepared", {"manifest_id": current["id"],
                                                      "discovery_epoch": current["discovery_epoch"]})
        return {"manifest": current, "gate": dm.ReconCompletenessGate(current).evaluate(),
                "wave_dag": dm.discovery_wave_dag(current), "requests_sent": 0}
    if mode == "prepare":
        return {"manifest": current, "gate": dm.ReconCompletenessGate(current).evaluate(),
                "wave_dag": dm.discovery_wave_dag(current), "reused": True, "requests_sent": 0}
    if mode == "facet":
        updated = dm.record_facet(current, args["kind"], args["status"], args["reason"],
                                  expected=args.get("expected"), observed=args.get("observed"),
                                  accepted=args.get("accepted"), rejected=args.get("rejected"),
                                  error=args.get("error"), source_snapshot_ids=args.get("source_snapshot_ids"),
                                  evidence_ids=args.get("evidence_ids"), gaps=args.get("gaps"),
                                  provider_attempt=args.get("provider_attempt"))
        _save_manifest(project, updated, prior=current)
    elif mode == "supersede":
        result = dm.supersede_with_sources(current, args["source_snapshots"],
                                           default_facet=args.get("facet"))
        updated = result["manifest"]
        if result["changed"]:
            _save_manifest(project, result["previous_manifest"], prior=current)
            _save_manifest(project, updated, prior=result["previous_manifest"])
        return {**result, "gate": dm.ReconCompletenessGate(updated).evaluate(), "requests_sent": 0}
    elif mode == "capture":
        result = dm.record_capture(current, url=args["url"], method=args["method"],
                                   identity=args.get("identity"), inputs=args.get("inputs"),
                                   route=args.get("route"), artifact_id=args["artifact_id"],
                                   consumer=args["consumer"], provider=args.get("provider"),
                                   reuse_reason=args.get("reuse_reason"))
        _save_manifest(project, result["manifest"], prior=current)
        return {**result, "requests_sent": 0,
                "note": "This records/reuses an immutable capture; it never dispatches one."}
    elif mode == "authorize":
        result = dm.authorize_testing(current)
        _save_manifest(project, result["manifest"], prior=current)
        project.event("discovery.authorized", {"manifest_id": current["id"],
                                               "discovery_epoch": current["discovery_epoch"]})
        return {**result, "requests_sent": 0}
    project.event("discovery.facet_updated", {"manifest_id": current["id"],
                                              "discovery_epoch": current["discovery_epoch"],
                                              "kind": args.get("kind"), "status": args.get("status")})
    return {"manifest": updated, "gate": dm.ReconCompletenessGate(updated).evaluate(), "requests_sent": 0}


def techniques(project, args):
    """Read-only reviewed technique catalog, evidence card or feature route."""
    from .techniques import default_catalog, route_feature_observation
    mode = args.get("mode", "catalog")
    if mode not in {"catalog", "evidence_card", "route"}:
        raise EngineError("invalid_input", "mode must be catalog, evidence_card or route")
    catalog = default_catalog()
    if mode == "catalog":
        return {"catalog": catalog.summary(), "technique_ids": list(catalog.technique_ids),
                "requests_sent": 0, "instructions_executed": False}
    if mode == "evidence_card":
        return {"evidence_card": catalog.evidence_card(args["technique_id"]),
                "requests_sent": 0, "instructions_executed": False}
    result = route_feature_observation(args["observation"], context=args.get("context"), catalog=catalog)
    return {"route": result, "requests_sent": 0, "instructions_executed": False,
            "note": "A route is planning data only; it creates no proof and sends no request."}


def workbench(project, args):
    """One read-only server projection for objective/discovery/technique/job state."""
    from . import engine
    from .engagement import completion_denominators
    from .outbound_policy import host_egress_status
    from .reporting.external_reports import index_summary
    evaluated = engine.evaluate_coverage(project)
    directive = current_directive(project)
    manifest = _latest_manifest(project)
    from . import discovery_manifest as dm
    work_items = [row for row in evaluated.get("gaps", [])]
    return {
        "project_id": project.project_id,
        "host_egress": host_egress_status(),
        "external_reports": index_summary(project),
        "objective": directive.get("objective"),
        "directive": directive,
        "discovery": {"manifest_id": manifest.get("id") if manifest else None,
                      "epoch": manifest.get("discovery_epoch") if manifest else None,
                      "state": manifest.get("state") if manifest else None,
                      "gate": dm.ReconCompletenessGate(manifest).evaluate() if manifest else None,
                      "capture_reuse": dm.capture_reuse_summary(manifest) if manifest else None},
        "coverage": {"completion": evaluated.get("completion"),
                     "continuation": evaluated.get("continuation"),
                     "security_coverage": evaluated.get("security_coverage"),
                     "surface_coverage": evaluated.get("surface_coverage"),
                     "excluded_by_directive": completion_denominators(directive, work_items).get("excluded_by_directive")},
        "counts": {"operations": len(project.list("operation")),
                   "technique_routes": len(project.list("technique_route")),
                   "provider_jobs": len(project.list("provider_job")),
                   "environments": len(project.list("environment_session")),
                   "gaps": len(project.list("gap")),
                   "findings": len(project.list("finding"))},
        "requests_sent": 0,
        "read_only": True,
    }


def _provider_profile(args):
    from .execution.provider_job import ProviderProfile
    profile = args.get("profile")
    if not isinstance(profile, dict):
        raise EngineError("provider_profile", "profile must be a reviewed ProviderProfile object")
    return ProviderProfile.from_dict(profile)


def provider_job_action(project, args, action):
    """Durable ProviderJob integration; only an explicit synthetic adapter runs."""
    from .execution.provider_job import ProjectReceiptStore, ProviderJob
    store = ProjectReceiptStore(project)
    if action == "provider.job_inspect":
        receipt = store.load(args["job_id"])
        if receipt is None:
            raise EngineError("provider_job_receipt", "Unknown ProviderJob")
        ProviderJob.from_receipt(receipt, store=store)
        return {"job": receipt, "requests_sent": 0}
    profile = _provider_profile(args)
    request = args.get("request")
    if not isinstance(request, dict):
        raise EngineError("provider_contract", "request must be an object")
    key = args["idempotency_key"]
    job = ProviderJob.create(profile, request, store=store, idempotency_key=key)
    if action == "provider.job_prepare":
        if job.state == "draft" and args.get("prepare", True):
            preflight = dict(args.get("preflight") or {})
            preflight.setdefault("url", request.get("url"))
            preflight.setdefault("method", request.get("method", "GET"))
            preflight.setdefault("scope", project.config)
            preflight.setdefault("namespace", profile.job_identity.namespace)
            preflight.setdefault("instance", profile.job_identity.instance)
            job.prepare(**preflight)
        return {"job": job.to_receipt(), "requests_sent": 0,
                "idempotent_reuse": job.idempotent_reuse}
    if job.terminal and not (action == "provider.job_reconcile"
                             and job.state == "remote_state_unknown"):
        # `remote_state_unknown` is listed as terminal for settlement purposes but the
        # state machine explicitly allows it to return to results_pending. Returning
        # early here made that recovery path unreachable through the public facade,
        # so a timed-out job could never be queried or safely re-dispatched.
        return {"job": job.to_receipt(), "requests_sent": 0, "requests_replayed": 0,
                "idempotent_reuse": True}
    if action == "provider.job_run":
        if job.state == "draft":
            preflight = dict(args.get("preflight") or {})
            preflight.setdefault("url", request.get("url"))
            preflight.setdefault("method", request.get("method", "GET"))
            preflight.setdefault("scope", project.config)
            preflight.setdefault("namespace", profile.job_identity.namespace)
            preflight.setdefault("instance", profile.job_identity.instance)
            job.prepare(**preflight)
        if args.get("adapter") != "mock":
            raise EngineError("provider_not_ready", "Only the explicit offline mock adapter is enabled; live provider profiles remain unavailable")
        response = args.get("mock_response")
        if response is None:
            response = {"terminal": True, "schema_digest": profile.result_integrity.schema_digest,
                        "rows": [], "reported_count": 0, "returned_count": 0,
                        "unretrieved_count": 0, "cursor_complete": True, "truncated": False}
        if not isinstance(response, dict):
            raise EngineError("provider_result", "mock_response must be an object")
        job.dispatch(lambda _request, _prepared: response)
        return {"job": job.to_receipt(), "requests_sent": 0, "requests_replayed": 0,
                "synthetic": True, "target_requests_sent": 0}
    if action == "provider.job_reconcile":
        if not args.get("mock_status"):
            return {"job": job.to_receipt(), "requests_sent": 0, "requests_replayed": 0,
                    "next_action": "status_query", "remote_replayed": False,
                    "note": "No live status adapter is enabled; remote state remains pending/unknown."}
        status = args["mock_status"]
        if not isinstance(status, dict):
            raise EngineError("provider_result", "mock_status must be an object")
        job.reconcile(lambda _dispatch: status)
        return {"job": job.to_receipt(), "requests_sent": 0, "requests_replayed": 0,
                "synthetic": True, "target_requests_sent": 0}
    raise EngineError("action", "Unknown ProviderJob action")


def _transport_request(args):
    import base64
    from .execution.managed_transport import RouteBinding, TransportRequest
    route = args.get("route")
    if not isinstance(route, dict):
        raise EngineError("transport_route", "route must be an explicit RouteBinding object")
    body = args.get("body_base64", "")
    if not isinstance(body, str):
        raise EngineError("transport_body", "body_base64 must be a string")
    try:
        raw = base64.b64decode(body, validate=True)
    except (ValueError, TypeError):
        raise EngineError("transport_body", "body_base64 is invalid") from None
    return TransportRequest(url=args["url"], route=RouteBinding(**route),
                            method=args.get("method", "GET"), headers=args.get("headers") or {},
                            body=raw, identity_id=args.get("identity_id"),
                            scope_epoch=args.get("scope_epoch", 0))


def managed_transport_action(project, args, action):
    """Explicit route preflight plus synthetic capture, never global mutation."""
    from . import outbound_policy
    if "command" in args:
        if action != "transport.preflight":
            raise EngineError("transport_capture", "Shell/PTC commands support preflight only")
        verdict = outbound_policy.evaluate_command(
            args["command"], scope=project.config.get("scope") or [],
            exclude=project.config.get("exclude") or [],
            allow_mutation=bool(project.config.get("allow_mutation"))).public()
        # Persist the classification so the engagement can never later claim host
        # execution coverage it does not have. The command text itself is not stored;
        # only a digest and the derived flags are, so secrets never enter the ledger.
        import hashlib
        from .store import now as _now
        raw = args["command"] if isinstance(args["command"], str) else repr(args["command"])
        project.put("run", {
            "id": project.id("RUN"), "kind": "outbound_classification", "adapter": "host_shell",
            "action": "probe", "status": "complete", "target_traffic_sent": False,
            "requests_sent": 0, "command_sha256": hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest(),
            "decision": verdict["decision"], "write_intent": verdict["write_intent"],
            "network_intent": verdict["network_intent"], "host_guard": verdict["host_guard"],
            "coverage_gap": verdict["coverage_gap"], "reasons": verdict["reasons"],
            "started_at": _now(), "finished_at": _now()}, create_only=True)
        return verdict
    from .execution.managed_transport import ManagedTransport
    profile = _provider_profile(args)
    request = _transport_request(args)
    transport = ManagedTransport(profile)
    values = dict(args.get("preflight") or {})
    values.setdefault("scope", project.config)
    values.setdefault("namespace", profile.job_identity.namespace)
    values.setdefault("instance", profile.job_identity.instance)
    values.setdefault("idempotency_key", args["idempotency_key"])
    values.pop("url", None)
    values.pop("method", None)
    lineage = args.get("lineage")
    if not isinstance(lineage, dict) or any(not isinstance(lineage.get(key), str) or not lineage[key]
                                            for key in ("job_id", "run_id")):
        raise EngineError("transport_lineage", "Managed transport requires explicit job_id and run_id lineage")
    job = project.get("provider_job", lineage["job_id"], required=False)
    if job is None:
        raise EngineError("transport_lineage", "Lineage job_id must reference a durable ProviderJob")
    if project.get("run", lineage["run_id"], required=False) is None:
        raise EngineError("transport_lineage", "Lineage run_id must reference a durable run")
    values["lineage"] = dict(lineage)
    prepared = transport.prepare(request, **values)
    identity = "MTR-" + prepared.signature[:24]
    if action == "transport.preflight":
        result = {"id": identity, **prepared.public_dict(), "requests_sent": 0}
        project.put("transport_preflight", result)
        return result
    if action != "transport.capture":
        raise EngineError("action", "Unknown managed transport action")
    existing = project.get("managed_transport_receipt", identity, required=False)
    if existing is not None:
        return {**existing, "idempotent_reuse": True, "requests_replayed": 0}
    if args.get("adapter") != "mock":
        raise EngineError("provider_not_ready", "Only an explicit offline mock sender is enabled; live managed transport needs a reviewed sender adapter")
    response = args.get("mock_response")
    if not isinstance(response, dict):
        raise EngineError("transport_capture", "mock_response must be an object")
    transport.receipt_sink = lambda receipt: project.put(
        "managed_transport_receipt", {"id": identity, **dict(receipt), "synthetic": True})
    result = transport.capture(prepared, lambda _request, _context: response)
    result.update(synthetic=True, target_requests_sent=0, requests_sent=0)
    project.put("managed_transport_receipt", {"id": identity, **result})
    return result


def _environment(project, session_id):
    from .execution.environment import EnvironmentSession, ProjectEnvironmentStore
    store = ProjectEnvironmentStore(project)
    document = store.load(session_id)
    if document is None:
        raise EngineError("environment_session", "Unknown EnvironmentSession")
    return EnvironmentSession.from_document(document), store


def environment_action(project, args, action):
    """Offline environment evidence/state actions; no process is started here."""
    from .execution.environment import EnvironmentSession, ExecutableBinding, ObservationEvidence, ProjectEnvironmentStore
    if action == "environment_probe":
        if args.get("session_id"):
            session, _store = _environment(project, args["session_id"])
            return {"environment": session.public_dict(), "requests_sent": 0}
        if not args.get("create"):
            return {"kind": "openvpn", "ready": False,
                    "required_layers": ["trusted_executable", "private_profile", "process", "tun", "route", "protocol"],
                    "host_adapter": "not_installed", "requests_sent": 0}
        executable = args.get("executable")
        if not isinstance(executable, dict):
            raise EngineError("environment_executable", "executable must be a fixed trusted binding")
        session = EnvironmentSession(project_id=project.project_id,
            scope_epoch=args.get("scope_epoch", 0), executable_binding=ExecutableBinding(**executable),
            profile_handle=args["profile_handle"], profile_id_ref=args["profile_id_ref"],
            profile_sha256=args["profile_sha256"], required_routes=tuple(args.get("required_routes") or ()),
            ttl_seconds=args.get("ttl_seconds", 900))
        ProjectEnvironmentStore(project).save(session)
        return {"environment": session.public_dict(), "requests_sent": 0, "synthetic": True}
    session, store = _environment(project, args["session_id"])
    if action == "environment_connect":
        if args.get("synthetic") is not True:
            raise EngineError("environment_adapter", "Only explicit synthetic observations are accepted; no real OpenVPN process is started")
        session.state = "connecting"
        for item in args.get("observations") or []:
            if not isinstance(item, dict):
                raise EngineError("environment_observation", "observations must be objects")
            session._record(ObservationEvidence.from_value(
                item.get("kind"), {key: value for key, value in item.items() if key != "kind"}))
        session.verify()
        store.save(session)
        return {"environment": session.public_dict(), "requests_sent": 0, "synthetic": True}
    if action == "environment_verify":
        result = session.verify(at=args.get("at"))
        store.save(session)
        return {"environment": session.public_dict(), "layer_evidence": result.get("layer_evidence"),
                "unready_reasons": result.get("unready_reasons"), "requests_sent": 0}
    if action == "environment_disconnect":
        if args.get("process_exit_verified") is not True:
            session.invalidate("environment_disconnect_unconfirmed")
            session.state = "unknown"
            store.save(session)
            return {"environment": session.public_dict(), "confirmed": False,
                    "requests_sent": 0, "profile_deleted": False}
        receipt = session.disconnect()
        store.save(session)
        return {"environment": session.public_dict(), "receipt": receipt,
                "confirmed": True, "requests_sent": 0, "synthetic": True}
    raise EngineError("action", "Unknown environment action")
