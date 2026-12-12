#!/usr/bin/env python3
"""Recompute bounded DSH v4 tool statistics from local JSONL logs.

This script is deliberately read-only. It validates the session header and
tool event shapes documented by @deepseek-ai/dsh-session before counting, and
never prints arguments or tool result content.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, NamedTuple


FORMAT = "dsh-session-v4-stats/v1"
HISTORICAL_SHA256 = frozenset(
    (
        "ccb13027f6cded088af51b661499f7850053ee8544417e614ce228c8ede5e635",
        "9d036540ca9b2d37f1bb3d04c03abd8cdcc6c22440bbfeb1de4b671f3e3a0720",
        "d8a8d718fe30384341b9e33378ded7eb1d43b3d98245dd464bbe8ce156b994a3",
        "94cab29f184cceec520327648c1444112541ee027037de060f1752a911729b8e",
        "192c432e39e5218fc12f10137bbe4ac1670978beb710573f67fad485b69bfb6c",
    )
)


class StatsError(ValueError):
    """A source does not conform to the supported DSH v4 event shape."""


def _require_object(value: Any, subject: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise StatsError(subject + " must be an object")
    return value


def _require_string(value: Any, subject: str, *, nonempty: bool = True) -> str:
    if not isinstance(value, str) or (nonempty and not value):
        raise StatsError(subject + " must be a nonempty string")
    return value


def _parse_event(line: str, path: Path, number: int) -> dict[str, Any]:
    try:
        value = json.loads(line)
    except json.JSONDecodeError as error:
        raise StatsError(f"{path}:{number}: invalid JSON: {error.msg}") from error
    return _require_object(value, f"{path}:{number}")


def _validate_header(value: Any, path: Path) -> dict[str, Any]:
    header = _require_object(value, f"{path}:1")
    if header.get("type") != "session":
        raise StatsError(f"{path}:1: first record must have type=session")
    if header.get("version") != 4:
        raise StatsError(f"{path}:1: session.version must equal 4")
    _require_string(header.get("id"), f"{path}:1 session.id")
    return header


def _validate_event(
    event: dict[str, Any], path: Path, number: int
) -> tuple[str, str | None]:
    event_type = event.get("type")
    if not isinstance(event_type, str) or not event_type:
        raise StatsError(f"{path}:{number}: event.type must be a nonempty string")
    if event_type not in {"tool/call", "tool/result"}:
        return event_type, None
    data = _require_object(event.get("data"), f"{path}:{number} data")
    if event_type == "tool/call":
        call_id = _require_string(data.get("callId"), f"{path}:{number} data.callId")
        _require_string(data.get("name"), f"{path}:{number} data.name")
        _require_string(
            data.get("arguments"), f"{path}:{number} data.arguments", nonempty=False
        )
        return event_type, call_id
    message = _require_object(data.get("message"), f"{path}:{number} data.message")
    source = _require_object(message.get("source"), f"{path}:{number} data.message.source")
    call_id = _require_string(
        message.get("toolCallId"), f"{path}:{number} data.message.toolCallId"
    )
    source_call_id = _require_string(
        source.get("callId"), f"{path}:{number} data.message.source.callId"
    )
    if source.get("kind") != "tool":
        raise StatsError(f"{path}:{number}: data.message.source.kind must equal tool")
    if source_call_id != call_id:
        raise StatsError(
            f"{path}:{number}: data.message.source.callId must equal data.message.toolCallId"
        )
    return event_type, call_id


class CallSignature(NamedTuple):
    name: str
    arguments_hash: bytes
    explicit_kali: bool


def _scan_source(
    path: Path,
) -> tuple[dict[str, Any], dict[tuple[str, str], CallSignature], set[tuple[str, str]]]:
    path = path.expanduser().resolve()
    digest = hashlib.sha256()
    size = 0
    calls: dict[tuple[str, str], CallSignature] = {}
    result_keys: set[tuple[str, str]] = set()
    result_events = 0
    session_id = ""
    with path.open("rb") as stream:
        for number, raw_line in enumerate(stream, 1):
            size += len(raw_line)
            digest.update(raw_line)
            try:
                line = raw_line.decode("utf-8")
            except UnicodeDecodeError as error:
                raise StatsError(
                    f"{path}:{number}: invalid UTF-8: {error.reason}"
                ) from error
            if number == 1:
                if not line:
                    raise StatsError(str(path) + ": empty JSONL file")
                header = _validate_header(_parse_event(line, path, number), path)
                session_id = header["id"]
                continue
            if not line.strip():
                raise StatsError(f"{path}:{number}: blank JSONL record")
            event = _parse_event(line, path, number)
            event_type, call_id = _validate_event(event, path, number)
            if event_type == "tool/call":
                key = (session_id, call_id)
                name, arguments = event["data"]["name"], event["data"]["arguments"]
                call = CallSignature(name, hashlib.sha256(arguments.encode("utf-8", "surrogatepass")).digest(),
                                     name == "pwsh" and "kali-linux" in arguments)
                previous = calls.get(key)
                if previous is not None and previous != call:
                    raise StatsError(
                        f"{path}:{number}: duplicate callId has conflicting call data"
                    )
                calls[key] = call
            elif event_type == "tool/result":
                result_events += 1
                key = (session_id, call_id)
                result_keys.add(key)
        if size == 0:
            raise StatsError(str(path) + ": empty JSONL file")
    call_values = calls.values()
    unique_results = len(result_keys)
    summary = {
        "bytes": size,
        "sha256": digest.hexdigest(),
        "session_id": session_id,
        "calls": len(calls),
        "result_events": result_events,
        "unique_results": unique_results,
        "result_reprojections": result_events - unique_results,
        "orphan_results": len(result_keys - calls.keys()),
        "unresulted_calls": len(calls.keys() - result_keys),
        "awa_calls": sum(call.name.startswith("awa_") for call in call_values),
        "explicit_kali_calls": sum(call.explicit_kali for call in call_values),
    }
    return summary, calls, result_keys


def inspect_source(path: Path) -> dict[str, Any]:
    """Validate and summarize one DSH v4 JSONL file without modifying it."""
    return _scan_source(path)[0]


def _source_set_digest(sources: list[dict[str, Any]]) -> str:
    rows = sorted(
        (
            {
                "bytes": source["bytes"],
                "sha256": source["sha256"],
                "session_id": source["session_id"],
            }
            for source in sources
        ),
        key=lambda row: (row["sha256"], row["session_id"]),
    )
    payload = json.dumps(rows, ensure_ascii=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(payload).hexdigest()


def _is_historical_recompute(sources: list[dict[str, Any]]) -> bool:
    return {source["sha256"] for source in sources} == HISTORICAL_SHA256


def compute(paths: list[Path]) -> dict[str, Any]:
    sources = []
    sources_by_sha256: dict[str, dict[str, Any]] = {}
    calls: dict[tuple[str, str], CallSignature] = {}
    result_keys: set[tuple[str, str]] = set()
    result_events = 0
    for path in paths:
        source, source_calls, source_results = _scan_source(path)
        digest = source["sha256"]
        if digest in sources_by_sha256:
            continue
        sources_by_sha256[digest] = source
        sources.append(source)
        for key, call in source_calls.items():
            previous = calls.get(key)
            if previous is not None and previous != call:
                raise StatsError(
                    "duplicate session/callId across sources has conflicting call data"
                )
            calls[key] = call
        result_keys.update(source_results)
        result_events += source["result_events"]
    call_values = calls.values()
    totals = {
        "calls": len(calls),
        "result_events": result_events,
        "unique_results": len(result_keys),
        "result_reprojections": result_events - len(result_keys),
        "orphan_results": len(result_keys - calls.keys()),
        "unresulted_calls": len(calls.keys() - result_keys),
        "awa_calls": sum(call.name.startswith("awa_") for call in call_values),
        "explicit_kali_calls": sum(call.explicit_kali for call in call_values),
    }
    return {
        "format": FORMAT,
        "mode": (
            "historical-recompute"
            if _is_historical_recompute(sources)
            else "supported-export"
        ),
        "sources": sources,
        "totals": totals,
        "source_set_sha256": _source_set_digest(sources),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        help="one or more explicit DSH v4 JSONL files",
    )
    args = parser.parse_args(argv)
    try:
        result = compute(args.paths)
    except (OSError, StatsError) as error:
        parser.exit(1, "session_v4_stats: " + str(error) + "\n")
    json.dump(result, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
