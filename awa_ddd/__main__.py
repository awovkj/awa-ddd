"""One bounded JSON request per process; stdout is reserved for the protocol."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
from .store import Project, EngineError, canonical
from . import engine
from .contracts import validate_action_args, validate_action_shape


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EngineError("invalid_input", "Protocol JSON objects cannot contain duplicate keys")
        result[key] = value
    return result


def _dispatch(workspace,action,args):
    from .contracts import CONTRACTS, ALL_CONTRACTS, NO_PROJECT
    if action == "assessment.bootstrap":
        validate_action_args(action, args)
        from .lifecycle import bootstrap
        return bootstrap(workspace, args)
    if isinstance(action, str) and action in ALL_CONTRACTS and action not in NO_PROJECT and isinstance(args, dict) and args.get("project_id") is not None:
        from .publication import invoke
        from .lifecycle import require_bound_session, strip_project_session
        # The host bridge adds this only after reading the trusted execution
        # context. It is removed before any project handler sees caller input.
        host_session_id = args.get("host_session_id")
        args = strip_project_session(args)
        # A migration dry-run must not create WAL files, tables or indexes in the
        # caller's database. Open the read-only snapshot view up front instead of
        # constructing a writable Project and downgrading afterwards.
        preview = action == "project.migrate" and (args.get("mode") or "dry_run") == "dry_run"
        with Project(workspace, args["project_id"], read_only=preview) as project:
            require_bound_session(project, host_session_id)
            return invoke(project, action, args, _project_dispatch)
    validate_action_args(action, args)
    if action=="action.help":
        from .contracts import action_help
        return action_help(args)
    if action=="runtime.probe":
        from .runtime import probe
        return probe(args)
    if action=="project.create":
        return engine.create_project(workspace,args)
    if action=="project.list":
        from .workflow import page
        directory=Path(workspace).expanduser().resolve()/"projects"
        rows=[p.name for p in sorted(directory.iterdir()) if p.is_dir() and not p.is_symlink() and (p/"assessment.sqlite3").is_file()] if directory.exists() else []
        window=page(rows,args)
        return {"projects":window.pop("items"),"project_total":window.pop("total"),**window}
    raise EngineError("action", "Unknown awa-ddd action")


def _project_dispatch(project, action, args):
    from .assessment_mode import require_action
    require_action(project, action, args)
    args = {key: value for key, value in args.items() if key != "required_assessment_mode"}
    if action == "assessment.phase_status":
        from .lifecycle import handler
        return handler(project, action, args)
    if action == "project.derive":
        from .derivation import derive_project
        return derive_project(project.workspace, project, args)
    if action == "host.status":
        from .outbound_policy import host_egress_status
        return {"project_id": project.project_id, **host_egress_status()}
    if action in {"integration.import", "integration.export"}:
        from . import integration
        return {"integration.import": integration.import_exchange,
                "integration.export": integration.export_exchange}[action](project, args)
    if action.startswith("campaign."):
        from . import v2api
        handler = {
            "campaign.start": v2api.campaign_start, "campaign.status": v2api.campaign_status,
            "campaign.next": v2api.campaign_next, "campaign.checkpoint": v2api.campaign_checkpoint,
            "campaign.review_frontier": v2api.campaign_review_frontier,
            "campaign.finish": v2api.campaign_finish, "campaign.migrate": v2api.campaign_migrate,
            "campaign.rollback": v2api.campaign_rollback,
        }.get(action)
        if handler:
            return handler(project, args)
    if action.startswith("recon."):
        from . import upgrade_api, v2api
        handler = {
            "recon.snapshot": v2api.recon_snapshot, "recon.import": v2api.recon_import,
            "recon.routes": v2api.recon_routes, "recon.hypotheses": v2api.recon_hypotheses,
            "recon.capabilities": v2api.capabilities_view,
            "recon.manifest": upgrade_api.discovery_manifest_action,
            "recon.techniques": upgrade_api.techniques,
        }.get(action)
        if handler:
            return handler(project, args)
    if action.startswith("test."):
        from . import v2api
        handler = {
            "test.run": v2api.test_run, "test.run_browser": v2api.test_run_browser,
            "test.run_scenario": v2api.test_run_scenario, "test.run_external": v2api.test_run_external,
            "test.record_external": v2api.test_record_external, "test.inspect": v2api.test_inspect,
            "test.fixture_create": v2api.test_fixture_create, "test.fixture_verify": v2api.test_fixture_verify,
            "test.fixture_lease": v2api.test_fixture_lease, "test.fixture_inspect": v2api.test_fixture_inspect,
            "test.fixture_readback": v2api.test_fixture_readback, "test.fixture_cleanup": v2api.test_fixture_cleanup,
        }.get(action)
        if handler:
            return handler(project, args)
    if action.startswith("review."):
        from . import v2api
        handler = {
            "review.finding": v2api.review_finding, "review.bind": v2api.review_bind,
            "review.disposition": v2api.review_disposition, "review.evidence": v2api.review_evidence,
        }.get(action)
        if handler:
            return handler(project, args)
    if action == "report.matrix":
        from . import v2api
        return v2api.report_matrix_view(project, args)
    if action == "report.compare":
        from . import v2api
        return v2api.report_compare(project, args)
    if action == "report.artifact":
        from .report_artifacts import read_report_artifact
        return read_report_artifact(project, args)
    if action in {"report.claim_check", "report.external_import", "report.external_list", "report.external_withdraw"}:
        from .reporting import external_reports
        return {"report.claim_check": external_reports.check_claims,
                "report.external_import": external_reports.import_report,
                "report.external_list": external_reports.list_reports,
                "report.external_withdraw": external_reports.withdraw_report}[action](project, args)
    if action=="project.update":
        return engine.update_project(project,args)
    if action=="project.workbench":
        from .upgrade_api import workbench
        return workbench(project, args)
    if action=="engagement.directive":
        from .upgrade_api import engagement_directive
        return engagement_directive(project, args)
    if action in {"project.migrate", "project.rollback"}:
        from . import migration
        return {"project.migrate": migration.migrate,
                "project.rollback": migration.rollback}[action](project, args)
    if action == "project.projection":
        from .read_model import maintain
        return maintain(project, args)
    if action=="project.status":
        from .workflow import project_status
        return project_status(project,args)
    if action in {"surface.list", "surface.inspect", "surface.batch"}:
        from . import workflow
        return {"surface.list":workflow.list_surfaces,"surface.inspect":workflow.inspect_surface,
                "surface.batch":workflow.register_batch}[action](project,args)
    if action == "surface.recon":
        from .reconnaissance import profile
        return profile(project, args)
    if action == "surface.sources":
        from .source_inventory import list_sources
        from . import provider_discovery
        return provider_discovery.public_sources_view(list_sources(project, args))
    if action=="surface.register":
        operation=engine.register_operation(project,args.get("operation",args))
        engine.build_plan(project)
        return operation
    if action=="surface.declare_consumer":
        return engine.declare_consumer(project,args)
    if action=="browser.probe":
        from . import browser
        return browser.probe()
    if action=="browser.visit":
        from . import browser
        return browser.visit(project,args)
    if action=="browser.import_mcp":
        from . import browser
        return browser.import_observation(project,args)
    if action in {"tool.probe", "tool.sqlmap", "tool.yakit_replay", "tool.inspect", "tool.artifact"}:
        from . import external
        handler = {"tool.probe": external.probe, "tool.sqlmap": external.sqlmap_run,
                   "tool.yakit_replay": external.yakit_replay, "tool.inspect": external.inspect,
                   "tool.artifact": external.read_artifact}[action]
        return handler(project,args)
    if action in {"tool.tscanplus_request", "tool.tscanplus_results", "tool.tscanplus_summary", "tool.tscanplus_routes"}:
        from . import tscanplus
        return {"tool.tscanplus_request": tscanplus.request_run,
                "tool.tscanplus_results": tscanplus.query_results,
                "tool.tscanplus_summary": tscanplus.project_summary,
                "tool.tscanplus_routes": tscanplus.route_candidates}[action](project, args)
    if action == "tool.tscanplus_ingest":
        from . import provider_discovery
        return provider_discovery.ingest(project, args)
    if action=="page.register":
        from . import browser
        return browser.public_metadata(project,browser.register_page(project,args))
    if action=="page.adopt":
        from . import browser
        return browser.public_metadata(project,browser.adopt_visit(project,args))
    if action=="page.function":
        from . import browser
        return browser.public_metadata(project,browser.register_function(project,args))
    if action=="page.mark":
        from . import browser
        return browser.public_metadata(project,browser.mark(project,args))
    if action=="page.coverage":
        from . import browser
        return browser.public_metadata(project,browser.coverage(project))
    if action=="surface.import":
        from .source_inventory import import_source
        return import_source(project, args)
    if action=="identity.actor":
        result=engine.add_actor(project,args)
        engine.build_plan(project)
        return result
    if action=="identity.session":
        return engine.add_session(project,args)
    if action=="identity.verify":
        return engine.verify_identity(project,args)
    if action=="identity.resource":
        result=engine.add_resource(project,args)
        engine.build_plan(project)
        return result
    if action=="plan.build":
        from .workflow import plan_page
        return plan_page(project,engine.build_plan(project),args)
    if action=="plan.next":
        from .workflow import next_work
        return next_work(project,args)
    if action=="plan.why":
        from .workflow import explain_obligation
        return explain_obligation(project,args)
    if action=="plan.audit":
        from .completeness import audit
        return audit(project,args)
    if action in {"provider.job_prepare", "provider.job_run", "provider.job_inspect", "provider.job_reconcile"}:
        from .upgrade_api import provider_job_action
        return provider_job_action(project, args, action)
    if action in {"transport.preflight", "transport.capture"}:
        from .upgrade_api import managed_transport_action
        return managed_transport_action(project, args, action)
    if action in {"environment_probe", "environment_connect", "environment_verify", "environment_disconnect"}:
        from .upgrade_api import environment_action
        return environment_action(project, args, action)
    if action in {"plan.checkpoint", "plan.review", "plan.review_batch",
                  "plan.accept_partial", "plan.finalize"}:
        from . import continuation
        return {"plan.checkpoint": continuation.checkpoint, "plan.review": continuation.review,
                "plan.review_batch": continuation.review_batch,
                "plan.accept_partial": continuation.accept_partial,
                "plan.finalize": continuation.finalize}[action](project, args)
    if action=="candidate.list":
        from .candidates import list_candidates
        return list_candidates(project,args)
    if action=="candidate.inspect":
        from .candidates import inspect_candidate
        return inspect_candidate(project,args)
    if action=="candidate.link":
        from .candidates import link_candidate
        result=link_candidate(project,args)
        engine.build_plan(project)
        return result
    if action=="candidate.dismiss":
        from .candidates import dismiss_candidate
        return dismiss_candidate(project,args)
    if action=="candidate.reopen":
        from .candidates import reopen_candidate
        return reopen_candidate(project,args)
    if action in {"plan.list","report.coverage"}:
        from .workflow import coverage_view
        return coverage_view(engine.evaluate_coverage(project),args)
    if action=="plan.disposition":
        return engine.disposition(project,args)
    if action=="http.capture":
        return engine.capture(project,args)
    if action=="http.preflight":
        from .workflow import capture_preflight
        return capture_preflight(project,args)
    if action=="scenario.preflight":
        from .scenario import preflight
        return preflight(project,args)
    if action=="scenario.run":
        from .scenario import run_scenario
        return run_scenario(project,args)
    if action=="run.recover":
        return engine.recover_runs(project,args)
    if action=="execution.reconcile":
        from .execution_coordinator import reconcile
        return reconcile(project,args)
    if action=="run.inspect":
        run=project.get("run",args["run_id"])
        if run.get("kind")=="browser":
            from . import browser
            return browser.public_metadata(project,run)
        return run
    if action=="assessment.prepare":
        from .assessment_preparation import prepare
        return prepare(project,args)
    if action=="assessment.batch":
        from .batch import assessment_batch
        return assessment_batch(project,args)
    if action=="assessment.evaluate":
        from .assessment import evaluate
        from .oracle_contracts import recover
        try:
            return evaluate(project,args)
        except EngineError as exc:
            raise recover(project, args, exc) from None
    if action=="finding.record":
        from .assessment import record_finding
        from .oracle_contracts import recover
        try:
            return record_finding(project,args)
        except EngineError as exc:
            raise recover(project, args, exc, action=action) from None
    if action=="finding.bind":
        from .finding_binding import bind_finding
        from .oracle_contracts import recover
        try:
            return bind_finding(project,args)
        except EngineError as exc:
            raise recover(project, args, exc, action=action) from None
    if action=="finding.list":
        from .workflow import findings_page
        return findings_page(project,args)
    if action=="finding.update":
        from .workflow import update_finding
        return update_finding(project,args)
    if action=="evidence.inspect":
        evidence=project.get("evidence",args["evidence_id"])
        try:
            project.read_artifact(evidence)
        except (EngineError,OSError,ValueError) as exc:
            return {**evidence,"integrity":"invalid","lineage":"invalid","usable":False,
                    "usable_for_new_requests":False,"session_status":"unchecked" if evidence.get("session_id") else "none",
                    "reason":getattr(exc,"code","artifact_unreadable")}
        # Artifact integrity is not enough: an operation re-registered with a
        # different access policy or method makes the capture unusable for
        # evaluation even though the bytes are intact. Report both separately so a
        # stale-but-readable capture is never mistaken for usable evidence.
        from .lineage import compatibility
        from .engine import operation_signature
        operation=project.get("operation",evidence["operation_id"],required=False)
        if operation is None:
            return {**evidence,"integrity":"valid","lineage":"operation_missing",
                    "usable":False,"usable_for_new_requests":False,
                    "session_status":"unchecked" if evidence.get("session_id") else "none","reason":"operation_removed"}
        ok,detail=compatibility(operation,evidence,operation_signature(operation))
        result={**evidence,"integrity":"valid","lineage":"current" if ok else "stale","usable":ok}
        if not ok:
            result["reason"]="operation_changed"
            result["policy_changes"]=detail.get("changes") or []
        try:
            engine.verify_current_evidence(project,evidence["id"])
        except (EngineError,OSError,ValueError,KeyError) as exc:
            result["usable"]=False
            result["lineage"]="stale"
            result["reason"]=getattr(exc,"code","evidence_invalid")
        # Evidence freshness and identity liveness are different questions.
        # A capture made through an expired session is still a valid historical
        # observation; it just cannot be used to send a new request.
        if evidence.get("session_id"):
            from .engine import session_valid
            session = project.get("session", evidence["session_id"], required=False)
            if session is None:
                result["session_status"] = "missing"
                result["usable_for_new_requests"] = False
            elif session.get("generation") != evidence.get("session_generation") or session.get("actor_id") != evidence.get("actor_id"):
                result["session_status"] = "rotated_or_other_actor"
                result["usable_for_new_requests"] = False
            else:
                try:
                    session_valid(project, session)
                    result["session_status"] = "live"
                    result["usable_for_new_requests"] = True
                except EngineError as exc:
                    result["session_status"] = "expired" if exc.code == "session_expired" else exc.code
                    result["usable_for_new_requests"] = False
                    result["session_hint"] = str(exc)
        else:
            result["session_status"] = "none"
            result["usable_for_new_requests"] = True
        result["usable_for_new_requests"] = result["usable"] and result["usable_for_new_requests"]
        return result
    if action=="report.build":
        if project.config.get("assessment_model") == "v2":
            from .reporting import build_v2_report
            return build_v2_report(project,args.get("output_dir"),stage=args.get("stage", "draft"),
                                   campaign_id=args.get("campaign_id"), profile=args.get("profile", "full"))
        from .reporting import build_report
        return build_report(project,args.get("output_dir"), stage=args.get("stage", "draft"),
                            finalization_id=args.get("finalization_id"), profile=args.get("profile", "full"))
    if action=="project.import_pentest":
        from .importers import import_pentest
        result=import_pentest(project,args["source_path"])
        engine.build_plan(project)
        return result
    raise EngineError("action", "Unknown awa-ddd action")

def dispatch(workspace,action,args):
    result = _dispatch(workspace,action,args)
    if action == "action.help":
        return result
    from .reporting import public_integrity_metadata
    return public_integrity_metadata(result)


def main():
    # Own the protocol encoding even when invoked without Python's -X utf8 flag.
    sys.stdout.reconfigure(encoding="utf-8", errors="strict", newline="\n")
    sys.stderr.reconfigure(encoding="utf-8", errors="strict", newline="\n")
    from .ipc import emit, accepted
    emit("startup")
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace",required=True)
    options=parser.parse_args()
    action=None
    try:
        raw=sys.stdin.buffer.read(2*1024*1024+1)
        if len(raw)>2*1024*1024:
            raise EngineError("input_budget", "Tool request exceeds 2 MiB")
        request=json.loads(raw.decode("utf-8-sig",errors="strict"),object_pairs_hook=_unique_json_object,
                           parse_constant=lambda x: (_ for _ in ()).throw(ValueError("Nonfinite number")))
        if not isinstance(request,dict) or not isinstance(request.get("action"),str):
            raise EngineError("request", "Request requires action and args")
        action=request["action"]
        args=request.get("args", {})
        # Acceptance proves a known action with a valid JSON object shape. Full
        # field validation remains inside dispatch: project publication must
        # enforce the persisted SRC policy before a missing field can mask a
        # policy denial, while non-project actions still validate completely.
        validate_action_shape(action, args)
        accepted(raw, action)
        data=dispatch(options.workspace,action,args)
        print(canonical({"ok":True,"data":data}))
        return 0
    except EngineError as exc:
        error={"code":exc.code,"message":str(exc)}
        if exc.details:
            from .reporting import safe_metadata
            error["details"]=safe_metadata(exc.details)
    except KeyError as exc:
        missing = str(exc).strip("'")
        error={"code":"argument_missing",
               "message":str(action or "request")+" requires argument/record field " + repr(missing)
                         + "; inspect action.help for this action.",
               "details":{"action":action,"field":missing,"help_action":"action.help","help_input":{"name":action}}}
    except TypeError as exc:
        error={"code":"invalid_input","message":"Wrong argument shape for " + str(action or "request") + "; inspect action.help rather than guessing fields"}
    except (ValueError,OSError) as exc:
        error={"code":"invalid_input","message":type(exc).__name__+": invalid input or unavailable local resource"}
    except Exception as exc:
        # Never print raw request data, credentials, or a traceback through the tool.
        error={"code":"engine_error","message":type(exc).__name__+": operation failed; inspect project checkpoints"}
    print(canonical({"ok":False,"error":error}))
    return 2


if __name__=="__main__":
    raise SystemExit(main())
