"""Detect probes that were actually sent but never became a typed obligation.

Observed failure (session-8a61bfbc, lxyworld): real SQL payloads were sent to
`/api/chatters/count?status=%27` and `...?status=%27%20OR%201%3D1--`, the responses
were captured, and `sql_injection` still reported `not_planned / total: 0` in
`category_matrix`. The probe existed in the evidence ledger and was invisible in the
security ledger, so a whole family looked untouched while live payloads had already
been sent. Those captures were then archived by `evidence.inspect` + `plan.review`,
which clears the observation queue without producing any security conclusion.

Two implementation rules follow from that session and from review:

* **Decode before matching.** The payloads above are percent-encoded on the wire.
  Matching raw query text would miss them entirely, so values are obtained through
  `inputs.input_view`, which returns the decoded, bound value of one exact input.
* **Key by exact input, never by operation.** One input declaring `sql_injection`, or
  one decision on the same operation, must not hide an unledgered probe against a
  *different* input. The identity is operation + location + selector + branch + family.

This module never decides that a vulnerability exists. It answers one factual
question: *was this exact input probed with syntax belonging to a family that has no
current obligation?* That is a ledger-consistency fact, and it is closed by declaring
the real consumer/family and evaluating the saved evidence — never by prose.
"""
from __future__ import annotations

import re
from urllib.parse import unquote

MAX_EVIDENCE = 4000
MAX_VALUE = 4096
MAX_ROWS = 200

# Each detector matches syntax that a normal business value would not contain.
# Precision matters more than recall: a false row here blocks completion, so the
# patterns require deliberate injection punctuation rather than a bare quote.
_DETECTORS = (
    ("sql_injection", re.compile(
        r"(?:'\s*(?:or|and)\s+['\d]|'\s*--|\"\s*--|/\*!|\bunion\s+(?:all\s+)?select\b"
        r"|\b(?:sleep|benchmark|pg_sleep)\s*\(|;\s*(?:drop|select|insert|update)\b"
        r"|\bor\s+1\s*=\s*1\b|\band\s+1\s*=\s*2\b|'\s*\)\s*--)", re.I)),
    ("template_injection", re.compile(r"\{\{.{0,80}?\}\}|\$\{.{0,80}?\}|#\{.{0,80}?\}|<%.{0,80}?%>", re.S)),
    ("path_traversal", re.compile(r"\.\./|\.\.\\|/etc/passwd|win\.ini", re.I)),
    ("xss", re.compile(r"<script\b|onerror\s*=|onload\s*=|javascript:|<svg[^>]*onload", re.I)),
    ("command_injection", re.compile(r"(?:^|[;&|`]|\$\(\s*)(?:id|whoami|uname|cat|curl|wget|ping)\b", re.I)),
    ("xxe", re.compile(r"<!doctype[^>]*\[|<!entity\b", re.I)),
    ("deserialization", re.compile(r"rO0AB|aced0005|(?:^|[;|])\s*O:\d+:\"|__type\s*:", re.I)),
    ("ssrf", re.compile(r"https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254|\[::1\])", re.I)),
)

_IGNORED = {"generic"}


def detect(value):
    """Return the families whose injection syntax this decoded input value carries."""
    if isinstance(value, (bytes, bytearray)):
        try:
            value = value[:MAX_VALUE].decode("utf-8", "replace")
        except Exception:  # noqa: BLE001 - a binary upload is not syntax evidence
            return set()
    if not isinstance(value, str) or not value:
        return set()
    text = value[:MAX_VALUE]
    found = {family for family, pattern in _DETECTORS if pattern.search(text)}
    if found:
        return found
    # Defence in depth: `input_view` normally returns the decoded value, but a
    # form/body adapter may still hand back percent-encoded text. One bounded
    # decode pass catches `%27%20OR%201%3D1--` without double-decoding benign
    # values such as `O'Brien` or an ISO date.
    try:
        decoded = unquote(text, errors="replace")
    except (TypeError, ValueError):
        return set()
    if decoded == text:
        return set()
    return {family for family, pattern in _DETECTORS if pattern.search(decoded)}


def _inputs(operation):
    for entry in operation.get("inputs", []) or []:
        selector = entry.get("selector", entry.get("name"))
        if isinstance(entry.get("location"), str) and isinstance(selector, str) and selector:
            yield entry


def scan(project, inventory):
    """Return bounded rows for exact inputs whose probe family has no obligation."""
    from . import engine
    from .completeness import obligation_family
    from .inputs import input_view

    operations = inventory.get("operations", {})
    # Artifacts already verified while building the inventory; re-reading them here
    # would double every evidence verification (and its cost budget) for no gain.
    artifacts = inventory.get("observation_artifacts") or {}
    # An accepted decision covers only its own exact obligation, not the operation.
    decided = {item.get("decision_id") for item in inventory.get("obligations", [])
               if item.get("decision_id")}
    known = {}
    for item in inventory.get("obligations", []):
        if item.get("kind") != "input_test":
            continue
        key = (item.get("operation_id"), item.get("input_location"),
               item.get("input_selector"), item.get("schema_branch"))
        families = known.setdefault(key, set())
        families.add(obligation_family(item, operations.get(item.get("operation_id"), {})))
        for entry in _inputs(operations.get(item.get("operation_id"), {})):
            if entry.get("location") == item.get("input_location") \
                    and entry.get("selector", entry.get("name")) == item.get("input_selector"):
                families.update(entry.get("test_families", []) or [])
    rows = []
    for evidence in inventory.get("observations", [])[:MAX_EVIDENCE]:
        operation_id = evidence.get("operation_id")
        operation = operations.get(operation_id)
        if not operation:
            continue
        try:
            artifact = artifacts.get(evidence["id"])
            if artifact is None:
                _, artifact = engine.verify_current_evidence(project, evidence["id"])
            request = artifact["request"]
        except Exception:  # noqa: BLE001 - a stale artifact is a different reported gap
            continue
        for entry in _inputs(operation):
            item = {"input_location": entry["location"], "input_selector": entry.get("selector", entry.get("name")),
                    "schema_branch": entry.get("schema_branch")}
            try:
                value, _ = input_view(request, item, operation)
            except Exception:  # noqa: BLE001 - this request simply did not carry that input
                continue
            detected = detect(value)
            if not detected:
                continue
            key = (operation_id, item["input_location"], item["input_selector"], item["schema_branch"])
            declared = set(entry.get("test_families", []) or [])
            missing = sorted(detected - declared - known.get(key, set()) - _IGNORED)
            if not missing:
                continue
            rows.append({
                "evidence_id": evidence["id"],
                "operation_id": operation_id,
                "input_location": item["input_location"],
                "input_selector": item["input_selector"],
                "schema_branch": item["schema_branch"],
                "detected_families": sorted(detected),
                "unledgered_families": missing,
                "declared_families": sorted(declared),
                "has_decision": bool(decided & {o.get("decision_id") for o in inventory.get("obligations", [])
                                                if o.get("operation_id") == operation_id}),
                "status_code": evidence.get("status_code"),
            })
            if len(rows) >= MAX_ROWS:
                return rows
    return rows


def summarize(project, inventory):
    """Aggregate rows into the shape the audit/blindspot consumers expect."""
    rows = scan(project, inventory)
    by_family = {}
    for row in rows:
        for family in row["unledgered_families"]:
            key = (family, row["operation_id"], row["input_location"], row["input_selector"], row["schema_branch"])
            bucket = by_family.setdefault(key, {"test_family": family, "probe_total": 0,
                                                "operation_id": row["operation_id"],
                                                "input_location": row["input_location"],
                                                "input_selector": row["input_selector"],
                                                "schema_branch": row["schema_branch"],
                                                "evidence_ids": []})
            bucket["probe_total"] += 1
            if row["evidence_id"] not in bucket["evidence_ids"]:
                bucket["evidence_ids"].append(row["evidence_id"])
    grouped = {}
    for bucket in by_family.values():
        target = grouped.setdefault(bucket["test_family"], {
            "test_family": bucket["test_family"], "probe_total": 0, "operations": [], "inputs": []})
        target["probe_total"] += bucket["probe_total"]
        if bucket["operation_id"] not in target["operations"]:
            target["operations"].append(bucket["operation_id"])
        target["inputs"].append({name: bucket[name] for name in
                                 ("operation_id", "input_location", "input_selector", "schema_branch", "probe_total", "evidence_ids")})
    return {"rows": rows, "by_family": [grouped[key] for key in sorted(grouped)],
            "total": len(rows), "scan_truncated": len(rows) >= MAX_ROWS}
