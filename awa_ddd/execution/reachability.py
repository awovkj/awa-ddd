"""Path-scoped reachability ledger; single-path failures are not site outages.

Observations are append-only.  A failed resolver/edge/TLS/browser path remains in
history when another path succeeds, and route changes never rewrite old evidence.
The aggregate states intentionally stop at ``application_observed``; this module
has no evidence model that can assert a global "site is offline" conclusion.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import re
from typing import Any, Iterable, Mapping

from ..scope import normalize_url
from ..store import EngineError, canonical, now


class ReachabilityState(str, Enum):
    UNKNOWN = "unknown"
    PARTIAL_PATH_FAILED = "partial_path_failed"
    REACHABLE_ON_ALTERNATE_PATH = "reachable_on_alternate_path"
    APPLICATION_OBSERVED = "application_observed"


FAILURE_OUTCOMES = frozenset({
    "dns_failed", "tls_failed", "http_failed", "browser_failed", "timeout",
    "connection_failed", "route_failed",
})
REACHABLE_OUTCOMES = frozenset({"http_observed", "application_observed"})
OUTCOMES = FAILURE_OUTCOMES | REACHABLE_OUTCOMES | {"unknown"}
_ABSOLUTE_CLAIM = re.compile(
    r"(?i)(?:站点|网站|全站|目标)(?:已经|已|确认)?(?:下线|不可达|不存在)|"
    r"没有(?:任何)?(?:可渗透|可访问|可用)(?:的)?应用|"
    r"site\s+(?:is\s+)?(?:offline|down|unreachable)|"
    r"no\s+(?:reachable|accessible)\s+application"
)


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def _text(value: Any, name: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum \
            or any(ord(character) < 32 for character in value):
        raise EngineError("reachability_observation", f"{name} must be bounded nonempty text")
    return value.strip()


@dataclass(frozen=True)
class ReachabilityObservation:
    path_id: str
    outcome: str
    evidence_ref: str
    observed_at: str
    status: int | None = None
    route_ref: str | None = None
    resolver_ref: str | None = None
    detail: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _text(self.path_id, "path_id", 128)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", self.path_id):
            raise EngineError("reachability_observation", "path_id contains unsupported characters")
        if self.outcome not in OUTCOMES:
            raise EngineError("reachability_observation", "Unsupported path observation outcome")
        _text(self.evidence_ref, "evidence_ref", 200)
        # Validation is deliberately offline; observed_at is preserved verbatim.
        from datetime import datetime
        try:
            parsed = datetime.fromisoformat(self.observed_at)
            if parsed.tzinfo is None:
                raise ValueError()
        except (TypeError, ValueError):
            raise EngineError("reachability_observation", "observed_at must be timezone-aware ISO-8601") from None
        if self.status is not None and (type(self.status) is not int or not 100 <= self.status <= 599):
            raise EngineError("reachability_observation", "HTTP status must be in 100..599")
        if self.outcome in REACHABLE_OUTCOMES and self.status is None:
            raise EngineError("reachability_observation", "Reachable/application observations require an HTTP status")
        if self.outcome in FAILURE_OUTCOMES and self.status is not None:
            raise EngineError("reachability_observation", "Failure observations cannot be relabelled with an HTTP status")
        if self.route_ref is not None:
            _text(self.route_ref, "route_ref", 200)
        if self.resolver_ref is not None:
            _text(self.resolver_ref, "resolver_ref", 200)
        if not isinstance(self.detail, Mapping):
            raise EngineError("reachability_observation", "detail must be an object")

    @property
    def failed(self) -> bool:
        return self.outcome in FAILURE_OUTCOMES

    @property
    def reachable(self) -> bool:
        return self.outcome in REACHABLE_OUTCOMES

    @property
    def application(self) -> bool:
        return self.outcome == "application_observed"

    @property
    def id(self) -> str:
        return "RO-" + _digest(self.to_dict())[:24]

    def to_dict(self) -> dict[str, Any]:
        return {
            "path_id": self.path_id, "outcome": self.outcome, "evidence_ref": self.evidence_ref,
            "observed_at": self.observed_at, "status": self.status,
            "route_ref": self.route_ref, "resolver_ref": self.resolver_ref,
            "detail": deepcopy(dict(self.detail)),
        }

    @classmethod
    def from_value(cls, value: Any) -> "ReachabilityObservation":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise EngineError("reachability_observation", "Observation must be an object")
        return cls(**dict(value))


class ReachabilityTracker:
    """Monotonic aggregate over immutable, path-specific observations."""

    def __init__(self, target: str | None = None) -> None:
        self.target = normalize_url(target) if target is not None else None
        self.observations: list[ReachabilityObservation] = []
        self.state = ReachabilityState.UNKNOWN
        self.transitions: list[dict[str, Any]] = []
        self.created_at = now()

    def record(self, observation: ReachabilityObservation | Mapping[str, Any]) -> dict[str, Any]:
        item = ReachabilityObservation.from_value(observation)
        if item in self.observations:
            return self.summary(idempotent_reuse=True)
        previous = self.state
        self.observations.append(item)
        if item.application:
            candidate = ReachabilityState.APPLICATION_OBSERVED
        elif item.reachable:
            # There is no generic reachable state in the approved contract.  A
            # successful HTTP path is therefore represented by the alternate-path
            # state; summary distinguishes whether a different failed path exists.
            candidate = ReachabilityState.REACHABLE_ON_ALTERNATE_PATH
        elif item.failed:
            candidate = ReachabilityState.PARTIAL_PATH_FAILED
        else:
            candidate = previous
        if self._rank(candidate) > self._rank(previous):
            self.state = candidate
            self.transitions.append({
                "sequence": len(self.transitions) + 1, "from": previous.value,
                "to": candidate.value, "observation_id": item.id, "at": item.observed_at,
            })
        return self.summary(idempotent_reuse=False)

    observe = record
    record_path = record

    @staticmethod
    def _rank(state: ReachabilityState) -> int:
        return {
            ReachabilityState.UNKNOWN: 0,
            ReachabilityState.PARTIAL_PATH_FAILED: 1,
            ReachabilityState.REACHABLE_ON_ALTERNATE_PATH: 2,
            ReachabilityState.APPLICATION_OBSERVED: 3,
        }[state]

    @property
    def failed_paths(self) -> tuple[str, ...]:
        return tuple(sorted({item.path_id for item in self.observations if item.failed}))

    @property
    def reachable_paths(self) -> tuple[str, ...]:
        return tuple(sorted({item.path_id for item in self.observations if item.reachable}))

    @property
    def alternate_path_observed(self) -> bool:
        return any(
            item.reachable and any(failed.path_id != item.path_id for failed in self.observations if failed.failed)
            for item in self.observations
        )

    def assert_claim(self, claim: str) -> None:
        """Reject site-wide outage/application-absence claims from this ledger."""
        if not isinstance(claim, str):
            raise EngineError("reachability_claim", "Claim must be text")
        if _ABSOLUTE_CLAIM.search(claim):
            raise EngineError("reachability_overclaim", "Path observations cannot establish a site-wide outage or no-application claim", {
                "state": self.state.value, "site_offline_supported": False,
            })

    def summary(self, *, idempotent_reuse: bool = False) -> dict[str, Any]:
        paths = sorted({item.path_id for item in self.observations})
        by_path = []
        for path in paths:
            rows = [item for item in self.observations if item.path_id == path]
            by_path.append({
                "path_id": path,
                "latest_outcome": rows[-1].outcome,
                "latest_status": rows[-1].status,
                "observation_count": len(rows),
                "observation_ids": [item.id for item in rows],
                "failed": any(item.failed for item in rows),
                "reachable": any(item.reachable for item in rows),
                "application_observed": any(item.application for item in rows),
            })
        return {
            "schema": "awa-reachability/v1", "target": self.target,
            "state": self.state.value, "observation_count": len(self.observations),
            "observations": [item.to_dict() for item in self.observations],
            "paths": by_path, "failed_paths": list(self.failed_paths),
            "reachable_paths": list(self.reachable_paths),
            "alternate_path_observed": self.alternate_path_observed,
            "transitions": deepcopy(self.transitions),
            "site_offline": False, "site_offline_supported": False,
            "no_application_supported": False,
            "proof_scope": "path_scoped_reachability_only",
            "conclusion_limit": "A single resolver/IP/TLS/browser failure is not a site-wide outage.",
            "historical_failures_preserved": True,
            "idempotent_reuse": idempotent_reuse,
        }

    def to_dict(self) -> dict[str, Any]:
        return self.summary()


ReachabilityStateMachine = ReachabilityTracker
RouteObservation = ReachabilityObservation


def assess_reachability(observations: Iterable[ReachabilityObservation | Mapping[str, Any]],
                        *, target: str | None = None) -> dict[str, Any]:
    tracker = ReachabilityTracker(target)
    for observation in observations:
        tracker.record(observation)
    return tracker.summary()


__all__ = [
    "FAILURE_OUTCOMES", "REACHABLE_OUTCOMES", "ReachabilityObservation", "ReachabilityState",
    "ReachabilityStateMachine", "ReachabilityTracker", "RouteObservation", "assess_reachability",
]
