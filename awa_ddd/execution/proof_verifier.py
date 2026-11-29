"""Shared strict, zero-request verification for managed V2 proof material.

The execution runner and offline exchange boundary deliberately use this same
binding chain.  This module never dispatches requests or persists entities; all
facts are loaded through read-only repository queries at the exchange boundary.
"""
from __future__ import annotations

import base64
import json

from .. import engine
from ..domain.repository import Repository
from ..domain.test_recipe import assert_current, render
from ..store import EngineError, canonical
from ..domain.common import digest, fail
from . import oracle_profiles


READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS"}


def _operation(project, recipe):
    operation = project.get("operation", recipe["bindings"]["operation_id"], required=False)
    if operation is None:
        fail("v2_recipe_stale", "Recipe operation no longer exists")
    return operation


def _session_context(project, recipe):
    session = recipe.get("bindings", {}).get("session")
    if not session:
        return None
    current = project.get("session", session["session_id"], required=False)
    if current is None:
        fail("v2_recipe_stale", "Recipe session no longer exists")
    return {"session_id": current["id"], "generation": current.get("generation", 1),
            "actor_id": current.get("actor_id")}


def _resource_context(project, recipe):
    resource = recipe.get("bindings", {}).get("resource")
    if not resource:
        return None
    current = project.get("resource", resource["resource_id"], required=False)
    if current is None:
        fail("v2_recipe_stale", "Recipe resource no longer exists")
    return {"resource_id": current["id"], "revision": current.get("revision", 1)}


def _fixture_context(project, recipe):
    binding = recipe.get("bindings", {}).get("fixture")
    if not binding:
        return None
    row = Repository(project, read_only=True).get(
        "fixture", binding["fixture_id"], required=False)
    if row is None:
        fail("v2_recipe_stale", "Recipe fixture no longer exists")
    return {"fixture_id": row["id"], "revision": row.get("revision", 1), "state": row.get("state")}


def context(project, campaign, recipe):
    operation = _operation(project, recipe)
    universe = Repository(project, read_only=True).get(
        "universe", campaign.get("universe_id"), required=False)
    if universe is None or universe.get("id") != campaign.get("universe_id"):
        fail("v2_campaign_scope", "Campaign universe is missing or does not match")
    return {
        "scope_epoch": campaign.get("scope_epoch"),
        "target_build": universe.get("target_build"),
        "operation_signature": engine.operation_signature(operation),
        "session": _session_context(project, recipe),
        "resource": _resource_context(project, recipe),
        "fixture": _fixture_context(project, recipe),
    }


def _control_effect(control, operation):
    """Classify a control conservatively from its declaration and operation."""
    declared = control.get("effect")
    method = str((control.get("request") or {}).get("method") or operation.get("method") or "")
    if declared not in {None, "read_only", "test_resource_write"}:
        fail("v2_recipe_effect", "Control effect must be read_only or test_resource_write")
    if declared == "test_resource_write" or operation.get("method") not in READ_ONLY_METHODS \
            or method.upper() not in READ_ONLY_METHODS:
        return "test_resource_write"
    return "read_only"


def _planned_controls(recipe, args, mode):
    executable = render(recipe, args.get("variables"))
    groups = executable.get("control_groups") or recipe.get("control_groups", [])
    if not groups:
        fail("v2_recipe_controls", "Executable recipe has no control group")
    group = groups[0]
    planned = list(group.get("controls") or [])
    if group.get("execution_strategy") == "single_write_attack_only":
        planned = [control for control in planned if control.get("dispatch", True)]
    elif any(not control.get("dispatch", True) for control in planned):
        fail("v2_recipe_controls", "Skipped controls require an explicit execution strategy")
    if mode == "observe":
        planned = [control for control in planned if control.get("role") == "normal"][:1]
        if not planned:
            fail("v2_observe_controls", "Observe mode requires a dispatchable normal control")
    return executable, planned


def _control_identity(recipe, control):
    """Return the frozen identity for this control, never a caller-supplied one."""
    identity = control.get("identity")
    if identity is None:
        session = (recipe.get("bindings") or {}).get("session")
        return ({"session_id": session.get("session_id"), "generation": session.get("generation"),
                 "actor_id": session.get("actor_id"), "anonymous": False}
                if session else {"session_id": None, "generation": None,
                                 "actor_id": None, "anonymous": True})
    if not isinstance(identity, dict):
        fail("v2_recipe_identity", "Control identity must be a frozen object")
    identities = (recipe.get("bindings") or {}).get("identities") or {}
    role = control.get("role")
    if role in identities and identity != identities[role]:
        fail("v2_recipe_identity", "Control identity differs from the frozen principal binding")
    return identity


def _evidence_value(project, evidence_id, selector):
    evidence = project.get("evidence", evidence_id)
    artifact = project.read_artifact(evidence)
    response = artifact.get("response", {})
    try:
        body = base64.b64decode(response.get("body_base64", ""), validate=True)
    except (ValueError, TypeError):
        body = b""
    content_type = ""
    for pair in response.get("headers", []):
        if isinstance(pair, (list, tuple)) and len(pair) == 2 and str(pair[0]).lower() == "content-type":
            content_type = str(pair[1]).lower()
    text_body = body.decode("utf-8", errors="replace")
    parsed = None
    if "json" in content_type or text_body.lstrip()[:1] in "[{":
        try:
            parsed = json.loads(text_body)
        except json.JSONDecodeError:
            parsed = None
    if selector == "status":
        return response.get("status")
    if selector == "body":
        return text_body
    if selector.startswith("header:"):
        name = selector.split(":", 1)[1].lower()
        for pair in response.get("headers", []):
            if len(pair) == 2 and str(pair[0]).lower() == name:
                return pair[1]
        return None
    if selector.startswith("text:"):
        return selector.split(":", 1)[1] in text_body
    pointer_path = selector[5:] if selector.startswith("json:") else selector
    if parsed is not None and isinstance(pointer_path, str) and pointer_path.startswith("/"):
        from ..transport import pointer as resolve_pointer
        try:
            return resolve_pointer(parsed, pointer_path)
        except (KeyError, IndexError, TypeError):
            return None
    return text_body


def _observation_map(recipe, control_results):
    observations = {}
    for control, result in control_results:
        role = control["role"]
        actual = result.get("actual")
        if control.get("observe_as"):
            observations[control["observe_as"]] = actual
        observations[role + "_actual"] = actual
        observations[role + "_matched"] = result.get("matched")
        observations[role + "_expected"] = control.get("expected", {}).get("value")
    family = recipe.get("family")
    oracle = recipe.get("oracle", {})
    if family == "access_control":
        observations.setdefault("allowed_role_result", observations.get("normal_actual"))
        observations.setdefault("forbidden_role_result", observations.get("attack_actual"))
        observations.setdefault("anonymous_result", observations.get("negative_actual"))
        identities = (recipe.get("bindings") or {}).get("identities") or {}
        verified_principals = {
            identity.get("actor_id") for identity in identities.values()
            if isinstance(identity, dict) and identity.get("session_id") and identity.get("actor_id")
        }
        observations["server_role_evidence"] = bool((recipe.get("bindings") or {}).get("session")) \
            and len(verified_principals) >= 2
        observations["distinct_verified_principals"] = len(verified_principals)
        normal_actual = observations.get("normal_actual")
        attack_actual = observations.get("attack_actual")
        if observations.get("normal_matched") is not None or observations.get("attack_matched") is not None:
            observations["protected_data_equal"] = observations.get("normal_matched") is True \
                and observations.get("attack_matched") is True
        else:
            observations["protected_data_equal"] = normal_actual is not None \
                and str(normal_actual).strip() == str(attack_actual).strip()
        observations["same_operation_resource"] = bool(
            (recipe.get("bindings") or {}).get("resource")) \
            and (recipe.get("oracle") or {}).get("same_operation") is True \
            and (recipe.get("oracle") or {}).get("same_resource") is True
    if family == "template_injection":
        attack_payload = observations.get("attack_expected")
        observations.setdefault("declared_formula_field", oracle.get("type") == "unexpected_expression_evaluation")
        if "normal_actual" in observations:
            observations.setdefault("normal_plain_value", observations.get("normal_actual"))
        observations.setdefault("attack_arithmetic_value", observations.get("attack_actual"))
        if "negative_actual" in observations:
            observations.setdefault("negative_literal_value", observations.get("negative_actual"))
        observations.setdefault("expected_arithmetic_result", oracle.get("expected_value"))
        observations.setdefault("normal_expected", observations.get("normal_actual"))
        observations.setdefault("negative_expected", observations.get("negative_actual"))
        observations.setdefault("reflection_exclusion", observations.get("attack_actual") != attack_payload)
    if family == "deserialization":
        observations.setdefault("attack_type_marker", observations.get("attack_actual"))
        observations.setdefault("bounded_canary_effect", observations.get("canary_effect"))
        observations.setdefault("negative_unknown_type", observations.get("negative_actual"))
    if family == "file_upload":
        observations.setdefault("stored_path", observations.get("attack_actual"))
        observations.setdefault("allowed_root", oracle.get("allowed_root"))
    return observations


def _eval_from_results(recipe, control_results):
    observations = _observation_map(recipe, control_results)
    oracle_type = recipe.get("oracle", {}).get("type")
    result = oracle_profiles.evaluate(oracle_type, observations)
    result["oracle_type"] = oracle_type
    result["proof_scope"] = recipe.get("oracle", {}).get("proof_scope") if result.get("outcome") == "supported" else None
    result["observations"] = observations
    return result


def verify_reject(message, *, legacy=False, **details):
    fail("v2_run_verify", message,
         binding_status="legacy_unverified" if legacy else "unverified",
         legacy=bool(legacy), requests_sent=0, finding_created=False,
         **details)


def _verify_request_control(project, operation, control, artifact):
    """Bind captured bytes back to one exact frozen recipe control."""
    request = control.get("request") or {}
    captured = artifact.get("request") or {}
    try:
        expected_url = engine.require_scope(project.config, request.get("url"))
    except EngineError as exc:
        verify_reject("Control request URL is no longer valid for the recipe",
                      control_id=control.get("id"), cause=exc.code)
    if captured.get("url") != expected_url:
        verify_reject("Evidence URL does not match its persisted run control",
                      control_id=control.get("id"),
                      expected_url=expected_url, actual_url=captured.get("url"))
    expected_method = str(request.get("method") or "").upper()
    if expected_method != operation.get("method") \
            or captured.get("method") != operation.get("method"):
        verify_reject("Evidence HTTP method does not match its control and operation",
                      control_id=control.get("id"))
    actual_headers = {
        str(key).lower(): value
        for key, value in (captured.get("headers") or {}).items()
    }
    for key, value in (request.get("headers") or {}).items():
        if actual_headers.get(str(key).lower()) != value:
            verify_reject("Evidence request headers do not match the control",
                          control_id=control.get("id"), header=str(key).lower())
    try:
        raw_body = base64.b64decode(captured.get("body_base64", ""), validate=True)
    except (TypeError, ValueError):
        verify_reject("Evidence request body is not canonical base64",
                      control_id=control.get("id"), legacy=True)
    if "body" in request:
        expected = request["body"]
        try:
            if isinstance(expected, (dict, list)):
                actual = json.loads(raw_body.decode("utf-8"))
            elif isinstance(expected, str):
                actual = raw_body.decode("utf-8")
            else:
                actual = None
        except (UnicodeError, ValueError):
            verify_reject("Evidence request body cannot be compared to the control",
                          control_id=control.get("id"))
        if actual is None or digest(actual) != digest(expected):
            verify_reject("Evidence request body does not match the control",
                          control_id=control.get("id"))
    elif "body_base64" in request:
        try:
            expected_body = base64.b64decode(request["body_base64"], validate=True)
        except (TypeError, ValueError):
            verify_reject("Control request body is invalid base64",
                          control_id=control.get("id"))
        if raw_body != expected_body:
            verify_reject("Evidence raw body does not match the control",
                          control_id=control.get("id"))
    elif raw_body:
        verify_reject("Evidence contains a body absent from the control",
                      control_id=control.get("id"))


def _verify_fixture_control(project, recipe, prior, control, step, evidence, actual):
    """Validate fixture lineage created by the real write, including later cleanup."""
    binding = (recipe.get("bindings") or {}).get("fixture")
    if not binding:
        if prior.get("fixture_id") is not None:
            verify_reject("Run names a fixture absent from its recipe",
                          control_id=control.get("id"))
        return False
    fixture = project.get("v2_fixture", binding.get("fixture_id"), required=False)
    if fixture is None or prior.get("fixture_id") != binding.get("fixture_id"):
        verify_reject("Run and recipe do not share the same persisted fixture",
                      control_id=control.get("id"))
    resource_binding = (recipe.get("bindings") or {}).get("resource") or {}
    if fixture.get("operation_id") != (recipe.get("bindings") or {}).get("operation_id") \
            or fixture.get("resource_id") != resource_binding.get("resource_id"):
        verify_reject("Fixture operation/resource differs from the frozen recipe",
                      control_id=control.get("id"), fixture_id=fixture.get("id"))
    is_write = control.get("effect") == "test_resource_write" \
        or str((control.get("request") or {}).get("method", "")).upper() \
        not in READ_ONLY_METHODS
    if not is_write:
        return False
    required = ("fixture_revision", "fixture_fence", "dispatch_receipt_id", "request_digest")
    if any(step.get(key) in {None, ""} for key in required) \
            or type(step.get("fixture_revision")) is not int \
            or type(step.get("fixture_fence")) is not int:
        verify_reject("Legacy write step lacks its fixture mutation binding",
                      control_id=control.get("id"), legacy=True)
    mutations = []
    for mutation in fixture.get("mutations") or []:
        effect = mutation.get("intended_effect") or {}
        if effect.get("evidence_id") == evidence.get("id"):
            mutations.append((mutation, effect))
    if len(mutations) != 1:
        verify_reject("Write evidence has no unique persisted fixture mutation",
                      control_id=control.get("id"), evidence_id=evidence.get("id"))
    mutation, effect = mutations[0]
    if effect.get("kind") != "observed_http_control" \
            or effect.get("control_id") != control.get("id") \
            or effect.get("dispatch_receipt_id") != step.get("dispatch_receipt_id") \
            or effect.get("request_digest") != step.get("request_digest") \
            or digest(effect.get("actual")) != digest(actual) \
            or mutation.get("fence") != step.get("fixture_fence") \
            or fixture.get("fence") != step.get("fixture_fence") \
            or not binding.get("revision", 0) < step["fixture_revision"] <= fixture.get("revision", 0):
        verify_reject("Fixture mutation/fence does not match the write control",
                      control_id=control.get("id"), evidence_id=evidence.get("id"))
    return True


def bind_verify_run(project, args, campaign, hypothesis, recipe, prior, operation):
    """Return observations only from a complete persisted per-control chain."""
    if prior.get("mode") != "test":
        verify_reject("verify requires a persisted test run, not an observe/verify or legacy run",
                      run_id=prior.get("id"), legacy=prior.get("mode") is None)
    if prior.get("status") not in {"response_saved", "evaluation_pending", "evaluated", "published"}:
        verify_reject("Persisted run is incomplete or has an unresolved effect",
                      run_id=prior.get("id"), run_status=prior.get("status"))
    if prior.get("recipe_id") != recipe.get("id") \
            or prior.get("recipe_spec_hash") != recipe.get("spec_hash") \
            or prior.get("hypothesis_id") != hypothesis.get("id") \
            or prior.get("campaign_id") != campaign.get("id"):
        verify_reject("Run, recipe, hypothesis and campaign do not match",
                      run_id=prior.get("id"))
    _executable, planned = _planned_controls(recipe, args, "test")
    steps = prior.get("steps")
    if not isinstance(steps, list) or len(steps) != len(planned) or not planned:
        verify_reject("Legacy run lacks one durable step for every planned control",
                      run_id=prior.get("id"), legacy=True)
    step_evidence = [step.get("evidence_id") for step in steps]
    step_receipts = [step.get("dispatch_receipt_id") for step in steps]
    if any(not isinstance(value, str) or not value for value in step_evidence + step_receipts):
        verify_reject("Legacy run steps lack evidence or dispatch receipt IDs",
                      run_id=prior.get("id"), legacy=True)
    if len(set(step_evidence)) != len(step_evidence) \
            or len(set(step_receipts)) != len(step_receipts):
        verify_reject("Run evidence and dispatch receipts must be distinct per control",
                      run_id=prior.get("id"))
    evidence_ids = list(prior.get("evidence_ids") or [])
    supplied = list(args.get("evidence_ids") or [])
    if supplied and supplied != evidence_ids:
        verify_reject("Explicit evidence must exactly match the persisted run evidence",
                      run_id=prior.get("id"))
    if evidence_ids != step_evidence \
            or list(prior.get("dispatch_receipt_ids") or []) != step_receipts:
        verify_reject("Run-level evidence/dispatch lists do not match its control steps",
                      run_id=prior.get("id"),
                      legacy=not prior.get("evidence_ids") or not prior.get("dispatch_receipt_ids"))
    results = []
    control_bindings = []
    fixture_history = False
    bindings = recipe.get("bindings") or {}
    expected_resource = bindings.get("resource") or {}
    for control, step, evidence_id, receipt_id in zip(planned, steps, evidence_ids, step_receipts):
        if step.get("step_id") != control.get("id") \
                or step.get("status") != "completed" \
                or step.get("action") != "http.capture":
            verify_reject("Run step does not match its exact frozen control",
                          run_id=prior.get("id"), control_id=control.get("id"),
                          legacy=not step.get("step_id"))
        receipt = project.get("execution_dispatch", receipt_id, required=False)
        if receipt is None:
            verify_reject("Run step has no persisted dispatch receipt",
                          control_id=control.get("id"), legacy=True)
        try:
            evidence, artifact = engine.verify_current_evidence(project, evidence_id)
        except EngineError as exc:
            verify_reject("Run evidence is not current and complete",
                          control_id=control.get("id"), evidence_id=evidence_id,
                          cause=exc.code)
        native = project.get("run", evidence.get("run_id"), required=False)
        if native is None:
            verify_reject("Legacy evidence lacks its native capture run",
                          control_id=control.get("id"), evidence_id=evidence_id,
                          legacy=True)
        if evidence.get("operation_id") != operation.get("id") \
                or native.get("operation_id") != operation.get("id") \
                or evidence.get("operation_signature") != bindings.get("operation_signature") \
                or native.get("operation_signature") != bindings.get("operation_signature"):
            verify_reject("Evidence operation differs from the frozen recipe",
                          control_id=control.get("id"), evidence_id=evidence_id)
        control_identity = _control_identity(recipe, control)
        expected_identity = {
            "session_id": control_identity.get("session_id"),
            "session_generation": control_identity.get("generation"),
            "actor_id": control_identity.get("actor_id"),
        }
        if any(evidence.get(key) != value or native.get(key) != value
               for key, value in expected_identity.items()):
            verify_reject("Evidence identity/session differs from the frozen recipe and run",
                          control_id=control.get("id"), evidence_id=evidence_id)
        if control.get("role") == "normal" and expected_identity["actor_id"] \
                and prior.get("actor_id") != expected_identity["actor_id"]:
            verify_reject("Run actor differs from its frozen allowed principal",
                          control_id=control.get("id"), evidence_id=evidence_id)
        expected_resource_id = expected_resource.get("resource_id")
        if evidence.get("resource_id") != expected_resource_id \
                or native.get("resource_id") != expected_resource_id \
                or evidence.get("resource_signature") != native.get("resource_signature"):
            verify_reject("Evidence resource differs from the frozen recipe and native capture",
                          control_id=control.get("id"), evidence_id=evidence_id)
        if native.get("dispatch_id") != receipt_id \
                or native.get("dispatch_run_id") != prior.get("id") \
                or native.get("dispatch_attempted") is not True \
                or native.get("evidence_id") != evidence_id \
                or native.get("status") != "succeeded" \
                or native.get("lease_fence") != receipt.get("fence") \
                or receipt.get("run_id") != prior.get("id") \
                or receipt.get("action") != "http.capture" \
                or receipt.get("requests") != 1 \
                or receipt.get("budget_unit", "request") != "request" \
                or receipt.get("dispatch_attempted") is not True:
            verify_reject("Evidence is not the result of this run's durable dispatch",
                          control_id=control.get("id"), evidence_id=evidence_id)
        expected_hash = digest([
            native.get("request_signature"), native.get("operation_signature"),
            native.get("session_generation"), native.get("resource_signature")])
        if step.get("request_digest") != expected_hash \
                or receipt.get("request_hash") != expected_hash \
                or step.get("response_digest") != evidence.get("sha256"):
            verify_reject("Request/response digest does not bind evidence to its control",
                          control_id=control.get("id"), evidence_id=evidence_id,
                          legacy=not step.get("request_digest") or not step.get("response_digest"))
        effect = _control_effect(control, operation)
        if receipt.get("effect") != effect \
                or receipt.get("writes") != (1 if effect == "test_resource_write" else 0) \
                or native.get("effect") != effect:
            verify_reject("Dispatch effect/write accounting differs from its control",
                          control_id=control.get("id"), evidence_id=evidence_id)
        _verify_request_control(project, operation, control, artifact)
        actual = _evidence_value(
            project, evidence_id, control.get("expected", {}).get("selector", "body"))
        expected = control.get("expected", {}).get("value")
        fixture_history = _verify_fixture_control(
            project, recipe, prior, control, step, evidence, actual) or fixture_history
        results.append((control, {
            "evidence_id": evidence_id,
            "actual": actual,
            "matched": str(actual).strip() == str(expected).strip() if expected is not None else None,
        }))
        control_bindings.append({
            "control_id": control["id"], "step_id": step["step_id"],
            "evidence_id": evidence_id, "dispatch_receipt_id": receipt_id,
            "native_run_id": native["id"], "request_digest": expected_hash,
        })
    current_context = context(project, campaign, recipe)
    if fixture_history:
        # The exact mutation/fence chain authorizes later fixture revisions;
        # assert_current still checks every other frozen binding.
        current_context["fixture"] = dict(bindings.get("fixture") or {})
    assert_current(recipe, current_context)
    return evidence_ids, results, control_bindings


def verify_finding(project, finding):
    """Strictly re-evaluate one machine Finding without any writes or requests."""
    repository = Repository(project, read_only=True)
    run = repository.get("run", finding.get("run_id"))
    recipe = repository.get("recipe", run.get("recipe_id"))
    campaign = repository.get("campaign", run.get("campaign_id"))
    hypothesis = repository.require_campaign(
        "hypothesis", run.get("hypothesis_id"), campaign["id"])
    if run.get("status") not in {"evaluated", "published"} \
            or run.get("hypothesis_id") != finding.get("hypothesis_id") \
            or run.get("campaign_id") != finding.get("campaign_id") \
            or run.get("recipe_spec_hash") != recipe.get("spec_hash") \
            or finding.get("decision_id") != run.get("id"):
        raise EngineError(
            "finding_proof_current",
            "V2 finding does not bind a current managed run and frozen recipe")
    if recipe.get("campaign_id") != campaign.get("id") \
            or recipe.get("universe_id") != campaign.get("universe_id") \
            or hypothesis.get("universe_id") != campaign.get("universe_id") \
            or recipe.get("hypothesis_id") != hypothesis.get("id"):
        verify_reject("Recipe, hypothesis, campaign and Universe do not match",
                      run_id=run.get("id"))
    operation = project.get(
        "operation", (recipe.get("bindings") or {}).get("operation_id"), required=False)
    if operation is None:
        verify_reject("Recipe operation no longer exists", run_id=run.get("id"))
    input_binding = (recipe.get("bindings", {}).get("consumer_context") or {}).get("input")
    if isinstance(input_binding, dict):
        bound_input = next((entry for entry in operation.get("inputs", [])
                            if entry.get("location") == input_binding.get("location")
                            and entry.get("selector", entry.get("name")) == input_binding.get("selector", input_binding.get("name"))
                            and entry.get("schema_branch") == input_binding.get("schema_branch")), None)
        if bound_input is None or canonical(bound_input) != canonical(input_binding):
            raise EngineError("input_binding", "V2 frozen input or consumer contract has changed")
    evidence_ids, results, _control_bindings = bind_verify_run(
        project, {}, campaign, hypothesis, recipe, run, operation)
    if not set(finding.get("evidence_ids") or []).issubset(set(evidence_ids)):
        raise EngineError("evidence_binding", "V2 finding cites evidence outside its managed run")
    evaluation = _eval_from_results(recipe, results)
    if evaluation.get("outcome") != "supported" or not evaluation.get("finding_allowed") \
            or canonical(evaluation) != canonical(run.get("evaluation")):
        raise EngineError("finding_proof", "V2 oracle re-evaluation did not reproduce the stored positive proof")
    evidence_hashes = []
    for identity in evidence_ids:
        metadata, _artifact = engine.verify_current_evidence(project, identity)
        evidence_hashes.append({
            "evidence_id": metadata["id"], "sha256": metadata["sha256"],
            "kind": metadata.get("kind"), "trust": metadata.get("trust"),
            "complete": metadata.get("complete") is True,
        })
    return {
        "decision_id": run["id"], "outcome": "confirmed", "mode": "machine",
        "proof_mode": "machine", "oracle_type": recipe.get("oracle", {}).get("type"),
        "category": finding.get("category"), "evidence_ids": evidence_ids,
        "evidence_hashes": evidence_hashes, "current": True, "validated": True,
        "usable_for_confirmation": True,
    }
