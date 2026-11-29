"""Offline EnvironmentSession/OpenVPN state machine with four-layer evidence.

The adapter accepts injected observers and stoppers.  It never starts OpenVPN,
inspects a real TUN device or sends a protocol probe itself.  Private profile
bytes live only in a vault handle; the public projection exposes a digest, never
the handle, contents, executable path or local profile path.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import re
from typing import Any, Callable, Mapping

from ..store import EngineError, canonical, now
from .provider_job import redact


ENVIRONMENT_SCHEMA = "awa-environment-session/v1"
ENVIRONMENT_STATES = frozenset({"disconnected", "connecting", "ready", "degraded", "unknown"})
EVIDENCE_KINDS = ("process", "tun", "route", "protocol")
MAX_PROFILE_BYTES = 1024 * 1024


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def _text(value: Any, name: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum \
            or any(ord(character) < 32 for character in value):
        raise EngineError("environment_contract", f"{name} must be bounded nonempty text")
    return value.strip()


def _timestamp(value: str | None, name: str) -> datetime | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            raise ValueError()
        return parsed
    except (TypeError, ValueError):
        raise EngineError("environment_timestamp", f"{name} must be timezone-aware ISO-8601") from None


def _utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


class PrivateProfileVault:
    """In-memory private handle store; contents are never included in repr/JSON."""

    def __init__(self) -> None:
        self._records: dict[str, dict[str, Any]] = {}
        self._handles_by_digest: dict[str, str] = {}

    def __repr__(self) -> str:
        return f"PrivateProfileVault(profiles={len(self._records)})"

    def import_profile(self, content: bytes | str, *, profile_id_ref: str,
                       media_type: str = "openvpn-profile") -> dict[str, Any]:
        raw = content.encode("utf-8", errors="strict") if isinstance(content, str) else content
        if not isinstance(raw, bytes) or not raw or len(raw) > MAX_PROFILE_BYTES:
            raise EngineError("environment_profile", "Private profile must be nonempty bytes under 1 MiB")
        profile_id_ref = _text(profile_id_ref, "profile_id_ref", 128)
        media_type = _text(media_type, "media_type", 64)
        sha256 = hashlib.sha256(raw).hexdigest()
        existing = self._handles_by_digest.get(sha256)
        if existing is not None:
            record = self._records[existing]
            if record["profile_id_ref"] != profile_id_ref:
                raise EngineError("environment_profile", "The same profile bytes cannot change profile identity")
            return {"profile_handle": existing, "profile_id_ref": profile_id_ref,
                    "profile_sha256": sha256, "bytes": len(raw), "imported": False, "reused": True}
        handle = "PH-" + sha256[:24]
        self._records[handle] = {
            "profile_handle": handle, "profile_id_ref": profile_id_ref,
            "profile_sha256": sha256, "bytes": len(raw), "media_type": media_type,
            "content": bytes(raw), "created_at": now(),
        }
        self._handles_by_digest[sha256] = handle
        return {"profile_handle": handle, "profile_id_ref": profile_id_ref,
                "profile_sha256": sha256, "bytes": len(raw), "imported": True, "reused": False}

    def reference(self, profile_handle: str) -> dict[str, Any]:
        record = self._record(profile_handle)
        return {key: record[key] for key in ("profile_id_ref", "profile_sha256", "bytes", "media_type", "created_at")}

    def public_reference(self, profile_handle: str) -> dict[str, Any]:
        reference = self.reference(profile_handle)
        return {key: reference[key] for key in ("profile_id_ref", "profile_sha256", "bytes", "media_type")}

    def private_bytes(self, profile_handle: str) -> bytes:
        """Only an explicitly private adapter path may read profile bytes."""
        return bytes(self._record(profile_handle)["content"])

    def delete(self, profile_handle: str) -> dict[str, Any]:
        if profile_handle not in self._records:
            return {"deleted": False, "profile_sha256": None, "deleted_at": now()}
        record = self._records.pop(profile_handle)
        self._handles_by_digest.pop(record["profile_sha256"], None)
        return {"deleted": True, "profile_sha256": record["profile_sha256"], "deleted_at": now()}

    def _record(self, profile_handle: str) -> dict[str, Any]:
        if not isinstance(profile_handle, str) or profile_handle not in self._records:
            raise EngineError("environment_profile_handle", "Private profile handle is unknown")
        return self._records[profile_handle]


@dataclass(frozen=True)
class ExecutableBinding:
    path: str
    sha256: str
    trusted: bool = True
    signer: str | None = None

    def __post_init__(self) -> None:
        path = _text(self.path, "executable path", 1024)
        if not Path(path).is_absolute():
            raise EngineError("environment_executable", "Trusted OpenVPN executable must use an absolute fixed path")
        if not isinstance(self.sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", self.sha256):
            raise EngineError("environment_executable", "Executable SHA-256 is required")
        if self.trusted is not True:
            raise EngineError("environment_executable", "Untrusted executable bindings cannot open a session")
        if self.signer is not None:
            _text(self.signer, "signer", 200)
        object.__setattr__(self, "path", path)

    @property
    def digest(self) -> str:
        return _digest({"path": self.path, "sha256": self.sha256, "trusted": self.trusted,
                        "signer": self.signer})

    def public_dict(self) -> dict[str, Any]:
        return {"executable_sha256": self.sha256, "binding_sha256": self.digest,
                "trusted": True, "signer": self.signer}


@dataclass(frozen=True)
class ObservationEvidence:
    kind: str
    observed: bool
    ref: str
    observed_at: str
    expires_at: str | None = None
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in EVIDENCE_KINDS:
            raise EngineError("environment_observation", "Unsupported environment evidence layer")
        if type(self.observed) is not bool:
            raise EngineError("environment_observation", "observed must be boolean")
        _text(self.ref, "observation reference", 200)
        _timestamp(self.observed_at, "observed_at")
        if self.expires_at is not None:
            expiry = _timestamp(self.expires_at, "expires_at")
            if expiry <= _timestamp(self.observed_at, "observed_at"):
                raise EngineError("environment_observation", "Evidence expiry must follow observation time")
        if not isinstance(self.details, Mapping):
            raise EngineError("environment_observation", "Observation details must be an object")

    def fresh(self, at: datetime | None = None) -> bool:
        at = at or datetime.now(timezone.utc)
        observed_at = _timestamp(self.observed_at, "observed_at")
        expiry = _timestamp(self.expires_at, "expires_at")
        return self.observed and observed_at <= at and (expiry is None or expiry > at)

    def public_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "observed": self.observed, "ref_sha256": _digest(self.ref),
                "observed_at": self.observed_at, "expires_at": self.expires_at,
                "details": redact(dict(self.details))}

    @classmethod
    def from_value(cls, kind: str, value: Any) -> "ObservationEvidence":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise EngineError("environment_observation", "Observer must return ObservationEvidence or an object")
        return cls(kind=kind, **dict(value))


class InMemoryEnvironmentStore:
    def __init__(self) -> None:
        self.documents: dict[str, dict[str, Any]] = {}

    def load(self, session_id: str) -> dict[str, Any] | None:
        value = self.documents.get(session_id)
        return deepcopy(value) if value else None

    def save(self, session: "EnvironmentSession") -> dict[str, Any]:
        document = session.to_document()
        self.documents[session.id] = deepcopy(document)
        return deepcopy(document)


class ProjectEnvironmentStore:
    def __init__(self, project: Any, kind: str = "environment_session") -> None:
        self.project, self.kind = project, kind

    def load(self, session_id: str) -> dict[str, Any] | None:
        return self.project.get(self.kind, session_id, required=False)

    def save(self, session: "EnvironmentSession") -> dict[str, Any]:
        document = session.to_document()
        self.project.put(self.kind, document)
        return deepcopy(document)


@dataclass(repr=False)
class EnvironmentSession:
    project_id: str
    scope_epoch: int
    executable_binding: ExecutableBinding
    profile_handle: str
    profile_id_ref: str
    profile_sha256: str
    id: str = ""
    kind: str = "openvpn"
    state: str = "disconnected"
    generation: int = 0
    ttl_seconds: int = 900
    ready_since: str | None = None
    required_routes: tuple[str, ...] = ()
    process_observation_ref: str | None = None
    tun_observation_ref: str | None = None
    route_observation_ref: str | None = None
    protocol_probe_evidence_id: str | None = None
    verified_at: str | None = None
    expires_at: str | None = None
    observations: list[ObservationEvidence] = field(default_factory=list)
    dependencies: dict[str, dict[str, Any]] = field(default_factory=dict)
    invalidation_events: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=now)
    updated_at: str = field(default_factory=now)

    def __post_init__(self) -> None:
        self.project_id = _text(self.project_id, "project_id", 64)
        if type(self.scope_epoch) is not int or self.scope_epoch < 0:
            raise EngineError("environment_scope", "scope_epoch must be a nonnegative integer")
        _text(self.profile_handle, "profile_handle", 64)
        _text(self.profile_id_ref, "profile_id_ref", 128)
        if not isinstance(self.profile_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", self.profile_sha256):
            raise EngineError("environment_profile", "Profile digest is required")
        if self.kind != "openvpn":
            raise EngineError("environment_kind", "OpenVPN is the only supported environment adapter")
        if self.state not in ENVIRONMENT_STATES:
            raise EngineError("environment_state", "Unknown EnvironmentSession state")
        if not isinstance(self.required_routes, tuple) or any(not isinstance(route, str) or not route
                                                             for route in self.required_routes):
            raise EngineError("environment_route", "required_routes must be a nonempty string tuple")
        if type(self.ttl_seconds) is not int or not 30 <= self.ttl_seconds <= 86400:
            raise EngineError("environment_expiry", "Session TTL must be 30..86400 seconds")
        if not self.id:
            self.id = "ENV-" + _digest({
                "project_id": self.project_id, "scope_epoch": self.scope_epoch,
                "profile_sha256": self.profile_sha256, "executable": self.executable_binding.digest,
            })[:24]

    def __repr__(self) -> str:
        return f"EnvironmentSession(id={self.id!r}, state={self.state!r}, kind={self.kind!r})"

    def _latest(self, kind: str) -> ObservationEvidence | None:
        return next((item for item in reversed(self.observations) if item.kind == kind), None)

    def _record(self, evidence: ObservationEvidence) -> None:
        if self.state not in {"connecting", "ready", "degraded"}:
            raise EngineError("environment_state", "Observations are only accepted while a session is active")
        if evidence.kind == "process" and evidence.observed:
            observed_sha = evidence.details.get("executable_sha256")
            if observed_sha != self.executable_binding.sha256:
                raise EngineError("environment_executable", "Observed process does not match the trusted executable")
        if evidence.kind == "route" and evidence.observed:
            if evidence.details.get("scope_unchanged") is not True:
                raise EngineError("environment_scope", "Route observation cannot change project scope")
        if evidence.kind == "protocol" and evidence.observed:
            if evidence.details.get("authorized") is not True \
                    or evidence.details.get("scope_epoch") != self.scope_epoch:
                raise EngineError("environment_protocol", "Protocol evidence must be authorized for this scope epoch")
        self.observations.append(evidence)
        self.updated_at = now()
        if evidence.kind == "process":
            self.process_observation_ref = evidence.ref
        elif evidence.kind == "tun":
            self.tun_observation_ref = evidence.ref
        elif evidence.kind == "route":
            self.route_observation_ref = evidence.ref
        else:
            self.protocol_probe_evidence_id = evidence.ref

    def _route_matches(self, evidence: ObservationEvidence) -> bool:
        networks = evidence.details.get("target_networks")
        if not isinstance(networks, list) or not networks or any(not isinstance(item, str) for item in networks):
            return False
        if not self.required_routes:
            return True
        for required in self.required_routes:
            if not any(required == network or required.startswith(network.rstrip("/") + "/")
                       for network in networks):
                return False
        return True

    def _ready_layers(self, at: datetime) -> tuple[bool, dict[str, bool], list[str]]:
        latest = {kind: self._latest(kind) for kind in EVIDENCE_KINDS}
        flags = {kind: bool(item and item.fresh(at)) for kind, item in latest.items()}
        reasons: list[str] = []
        process = latest["process"]
        if process and flags["process"]:
            flags["process"] = process.details.get("running") is True \
                and process.details.get("resident") is True \
                and process.details.get("executable_sha256") == self.executable_binding.sha256
        tun = latest["tun"]
        if tun and flags["tun"]:
            flags["tun"] = tun.details.get("present") is True and isinstance(tun.details.get("address"), str) \
                and bool(tun.details["address"].strip())
        route = latest["route"]
        if route and flags["route"]:
            flags["route"] = route.details.get("present") is True and self._route_matches(route)
        protocol = latest["protocol"]
        if protocol and flags["protocol"]:
            flags["protocol"] = protocol.details.get("observed") is True \
                and protocol.details.get("authorized") is True \
                and protocol.details.get("scope_epoch") == self.scope_epoch
        for kind in EVIDENCE_KINDS:
            if not flags[kind]:
                reasons.append(f"{kind}_evidence_missing_or_stale")
        return all(flags.values()), flags, reasons

    def verify(self, *, at: str | datetime | None = None) -> dict[str, Any]:
        at_dt = _timestamp(at, "verify time") if isinstance(at, str) else at or datetime.now(timezone.utc)
        if self.state == "disconnected":
            return self.public_dict()
        if self.state == "ready" and self.expires_at and _timestamp(self.expires_at, "expires_at") <= at_dt:
            self.invalidate("environment_evidence_expired", at=at_dt)
            return self.public_dict()
        ready, flags, reasons = self._ready_layers(at_dt)
        if ready:
            expiries = [_timestamp(item.expires_at, "expires_at") for item in self.observations
                        if item.fresh(at_dt) and item.expires_at]
            if self.state != "ready" or self.ready_since is None:
                self.ready_since = _utc(at_dt)
            ttl_expiry = _timestamp(self.ready_since, "ready_since") + timedelta(seconds=self.ttl_seconds)
            expiries.append(ttl_expiry)
            self.state = "ready"
            self.verified_at = _utc(at_dt)
            self.expires_at = _utc(min(expiries))
        elif self.state == "ready":
            self.invalidate("environment_ready_evidence_no_longer_valid", at=at_dt)
        elif self.state == "connecting":
            self.state = "degraded" if any(flags.values()) else self.state
        self.updated_at = _utc(at_dt)
        result = self.public_dict()
        result["layer_evidence"] = flags
        result["unready_reasons"] = reasons
        return result

    def _invalidate_dependencies(self, reason: str, at: datetime) -> None:
        self.generation += 1
        for recipe_id, dependency in self.dependencies.items():
            dependency.update(status="preparation_required", invalidated_at=_utc(at), reason=reason,
                              session_generation=self.generation)
        self.invalidation_events.append({
            "sequence": len(self.invalidation_events) + 1, "reason": reason,
            "at": _utc(at), "generation": self.generation,
            "dependent_recipe_count": len(self.dependencies),
        })
        self.invalidation_events = self.invalidation_events[-1000:]

    def invalidate(self, reason: str, *, at: str | datetime | None = None) -> dict[str, Any]:
        at_dt = _timestamp(at, "invalidate time") if isinstance(at, str) else at or datetime.now(timezone.utc)
        _text(reason, "invalidation reason", 200)
        if self.state != "disconnected":
            self.state = "degraded"
        self.verified_at = None
        self.expires_at = None
        self.ready_since = None
        self._invalidate_dependencies(reason, at_dt)
        self.updated_at = _utc(at_dt)
        return self.public_dict()

    def bind_recipe(self, recipe_id: str, *, at: str | datetime | None = None) -> dict[str, Any]:
        recipe_id = _text(recipe_id, "recipe_id", 128)
        at_dt = _timestamp(at, "bind time") if isinstance(at, str) else at or datetime.now(timezone.utc)
        if self.state == "ready":
            self.verify(at=at_dt)
        ready = self.state == "ready"
        dependency = {
            "recipe_id": recipe_id, "session_id": self.id, "session_generation": self.generation,
            "status": "ready" if ready else "preparation_required",
            "bound_at": _utc(at_dt), "reason": None if ready else "environment_not_ready",
        }
        self.dependencies[recipe_id] = dependency
        self.updated_at = _utc(at_dt)
        return deepcopy(dependency)

    def dependency_status(self, recipe_id: str, *, at: str | datetime | None = None) -> dict[str, Any]:
        recipe_id = _text(recipe_id, "recipe_id", 128)
        at_dt = _timestamp(at, "dependency check time") if isinstance(at, str) else at or datetime.now(timezone.utc)
        if self.state == "ready":
            self.verify(at=at_dt)
        dependency = self.dependencies.get(recipe_id)
        if dependency is None:
            raise EngineError("environment_dependency", "Recipe is not bound to this environment session")
        if self.state != "ready" or dependency["session_generation"] != self.generation:
            dependency["status"] = "preparation_required"
        return deepcopy(dependency)

    def disconnect(self, *, reason: str = "explicit_disconnect",
                   at: str | datetime | None = None) -> dict[str, Any]:
        at_dt = _timestamp(at, "disconnect time") if isinstance(at, str) else at or datetime.now(timezone.utc)
        _text(reason, "disconnect reason", 200)
        previous = self.state
        self.state = "disconnected"
        self.verified_at = None
        self.expires_at = None
        self.ready_since = None
        self._invalidate_dependencies("environment_disconnected", at_dt)
        self.updated_at = _utc(at_dt)
        return {
            "session_id": self.id, "action": "disconnect", "previous_state": previous,
            "state": self.state, "confirmed": True, "profile_deleted": False,
            "dependent_recipes": sorted(self.dependencies), "disconnected_at": _utc(at_dt),
        }

    def public_dict(self) -> dict[str, Any]:
        latest = {kind: self._latest(kind) for kind in EVIDENCE_KINDS}
        layer_refs = {kind: (_digest(item.ref) if item else None) for kind, item in latest.items()}
        return {
            "schema": ENVIRONMENT_SCHEMA, "id": self.id, "kind": self.kind,
            "project_id": self.project_id, "scope_epoch": self.scope_epoch,
            "state": self.state, "generation": self.generation,
            "ttl_seconds": self.ttl_seconds, "ready_since": self.ready_since,
            "profile_id_ref": self.profile_id_ref, "profile_sha256": self.profile_sha256,
            "executable_binding": self.executable_binding.public_dict(),
            "layer_observation_sha256": layer_refs,
            "verified_at": self.verified_at, "expires_at": self.expires_at,
            "dependent_recipes": sorted(self.dependencies),
            "invalidation_events": deepcopy(self.invalidation_events[-20:]),
            "created_at": self.created_at, "updated_at": self.updated_at,
            "profile_handle_exposed": False, "scope_modified_by_environment": False,
        }

    def to_document(self) -> dict[str, Any]:
        """Private persistence form; never pass this directly to a public view."""
        return {
            "schema": ENVIRONMENT_SCHEMA, "id": self.id, "kind": self.kind,
            "project_id": self.project_id, "scope_epoch": self.scope_epoch,
            "state": self.state, "generation": self.generation,
            "ttl_seconds": self.ttl_seconds, "ready_since": self.ready_since,
            "executable_binding": {"path": self.executable_binding.path,
                                   "sha256": self.executable_binding.sha256,
                                   "trusted": self.executable_binding.trusted,
                                   "signer": self.executable_binding.signer},
            "profile_handle": self.profile_handle, "profile_id_ref": self.profile_id_ref,
            "profile_sha256": self.profile_sha256, "required_routes": list(self.required_routes),
            "process_observation_ref": self.process_observation_ref,
            "tun_observation_ref": self.tun_observation_ref,
            "route_observation_ref": self.route_observation_ref,
            "protocol_probe_evidence_id": self.protocol_probe_evidence_id,
            "verified_at": self.verified_at, "expires_at": self.expires_at,
            "observations": [{"kind": item.kind, "observed": item.observed, "ref": item.ref,
                              "observed_at": item.observed_at, "expires_at": item.expires_at,
                              "details": dict(item.details)} for item in self.observations],
            "dependencies": deepcopy(self.dependencies),
            "invalidation_events": deepcopy(self.invalidation_events),
            "created_at": self.created_at, "updated_at": self.updated_at,
        }

    @classmethod
    def from_document(cls, document: Mapping[str, Any]) -> "EnvironmentSession":
        if document.get("schema") != ENVIRONMENT_SCHEMA:
            raise EngineError("environment_schema", "Unsupported EnvironmentSession document")
        binding = document["executable_binding"]
        session = cls(
            project_id=document["project_id"], scope_epoch=document["scope_epoch"],
            executable_binding=ExecutableBinding(**dict(binding)),
            profile_handle=document["profile_handle"], profile_id_ref=document["profile_id_ref"],
            profile_sha256=document["profile_sha256"], id=document["id"], kind=document["kind"],
            state=document["state"], generation=document["generation"],
            ttl_seconds=document.get("ttl_seconds", 900), ready_since=document.get("ready_since"),
            required_routes=tuple(document.get("required_routes", ())),
            process_observation_ref=document.get("process_observation_ref"),
            tun_observation_ref=document.get("tun_observation_ref"),
            route_observation_ref=document.get("route_observation_ref"),
            protocol_probe_evidence_id=document.get("protocol_probe_evidence_id"),
            verified_at=document.get("verified_at"), expires_at=document.get("expires_at"),
            observations=[ObservationEvidence(**dict(item)) for item in document.get("observations", [])],
            dependencies=deepcopy(document.get("dependencies", {})),
            invalidation_events=deepcopy(document.get("invalidation_events", [])),
            created_at=document["created_at"], updated_at=document["updated_at"],
        )
        return session


class OpenVPNEnvironmentAdapter:
    """Condition-polling offline adapter; all effects come from injected callables."""

    def __init__(self, vault: PrivateProfileVault, executable_binding: ExecutableBinding,
                 observers: Mapping[str, Callable[[EnvironmentSession], Any]] | None = None,
                 *, store: InMemoryEnvironmentStore | ProjectEnvironmentStore | None = None) -> None:
        self.vault = vault
        self.executable_binding = executable_binding
        self.observers = dict(observers or {})
        if any(kind not in EVIDENCE_KINDS or not callable(observer) for kind, observer in self.observers.items()):
            raise EngineError("environment_adapter", "Observers must be callable process/tun/route/protocol probes")
        self.store = store or InMemoryEnvironmentStore()

    def open_session(self, *, project_id: str, scope_epoch: int, profile_handle: str,
                     required_routes: tuple[str, ...] = (), ttl_seconds: int = 900) -> EnvironmentSession:
        reference = self.vault.reference(profile_handle)
        if type(ttl_seconds) is not int or not 30 <= ttl_seconds <= 86400:
            raise EngineError("environment_expiry", "Session TTL must be 30..86400 seconds")
        session = EnvironmentSession(
            project_id=project_id, scope_epoch=scope_epoch,
            executable_binding=self.executable_binding, profile_handle=profile_handle,
            profile_id_ref=reference["profile_id_ref"], profile_sha256=reference["profile_sha256"],
            required_routes=tuple(required_routes), ttl_seconds=ttl_seconds,
        )
        self.store.save(session)
        return session

    def connect(self, session: EnvironmentSession, *, deadline_seconds: int = 30,
                clock: Callable[[], float] | None = None,
                sleeper: Callable[[float], None] | None = None,
                poll_interval: float = 0.1) -> EnvironmentSession:
        if not isinstance(session, EnvironmentSession):
            raise EngineError("environment_session", "A validated EnvironmentSession is required")
        if type(deadline_seconds) is not int or not 1 <= deadline_seconds <= 300:
            raise EngineError("environment_deadline", "Connect deadline must be 1..300 seconds")
        if not 0 < poll_interval <= 2:
            raise EngineError("environment_poll", "poll_interval must be greater than zero and at most 2 seconds")
        if session.state not in {"disconnected", "connecting", "degraded", "unknown"}:
            raise EngineError("environment_state", "An existing ready session is not reconnected implicitly")
        clock = clock or __import__("time").monotonic
        sleeper = sleeper or __import__("time").sleep
        started, session.state = clock(), "connecting"
        deadline = started + deadline_seconds
        errors = 0
        while True:
            for kind in EVIDENCE_KINDS:
                observer = self.observers.get(kind)
                if observer is None:
                    continue
                try:
                    evidence = ObservationEvidence.from_value(kind, observer(session))
                    session._record(evidence)
                except Exception as exc:
                    errors += 1
                    session.invalidation_events.append({
                        "sequence": len(session.invalidation_events) + 1,
                        "reason": "observer_error", "layer": kind,
                        "error_type": type(exc).__name__, "at": now(),
                        "generation": session.generation,
                    })
                    session.invalidation_events = session.invalidation_events[-1000:]
            result = session.verify()
            if result["state"] == "ready":
                self.store.save(session)
                return session
            remaining = deadline - clock()
            if remaining <= 0:
                session.state = "degraded" if any(result.get("layer_evidence", {}).values()) else "unknown"
                session.updated_at = now()
                self.store.save(session)
                return session
            sleeper(min(poll_interval, remaining))

    def disconnect(self, session: EnvironmentSession,
                   stopper: Callable[[EnvironmentSession], Mapping[str, Any]] | None = None) -> dict[str, Any]:
        if stopper is None or not callable(stopper):
            raise EngineError("environment_adapter", "A callable process stopper is required for a disconnect receipt")
        try:
            response = stopper(session)
            if not isinstance(response, Mapping):
                raise TypeError("Stopper response must be an object")
        except Exception as exc:
            session.invalidate("environment_disconnect_unconfirmed")
            session.state = "unknown"
            session.updated_at = now()
            receipt = {"session_id": session.id, "action": "disconnect", "confirmed": False,
                       "state": session.state, "profile_deleted": False,
                       "error": {"type": type(exc).__name__, "stage": "process_stop"}}
            self.store.save(session)
            return receipt
        confirmed = response.get("confirmed") is True and response.get("process_exited") is True
        if not confirmed:
            session.invalidate("environment_disconnect_unconfirmed")
            session.state = "unknown"
            session.updated_at = now()
            receipt = {"session_id": session.id, "action": "disconnect", "confirmed": False,
                       "state": session.state, "profile_deleted": False}
            self.store.save(session)
            return receipt
        receipt = session.disconnect(reason="explicit_disconnect")
        receipt["process_exit_verified"] = True
        self.store.save(session)
        return receipt

    def delete_profile(self, session: EnvironmentSession) -> dict[str, Any]:
        if session.state != "disconnected":
            raise EngineError("environment_disconnect_required", "Delete profile only after an explicit disconnect")
        receipt = self.vault.delete(session.profile_handle)
        receipt.update({"session_id": session.id, "action": "delete_profile",
                        "profile_handle_exposed": False})
        session.invalidation_events.append({
            "sequence": len(session.invalidation_events) + 1, "reason": "profile_deleted",
            "at": now(), "generation": session.generation,
            "dependent_recipe_count": len(session.dependencies),
        })
        session.updated_at = now()
        self.store.save(session)
        return receipt

    def process_exited(self, session: EnvironmentSession) -> dict[str, Any]:
        return session.invalidate("environment_process_exited")

    def route_disappeared(self, session: EnvironmentSession) -> dict[str, Any]:
        return session.invalidate("environment_route_disappeared")

    def protocol_evidence_expired(self, session: EnvironmentSession) -> dict[str, Any]:
        return session.invalidate("environment_protocol_evidence_expired")


OpenVPNAdapter = OpenVPNEnvironmentAdapter


__all__ = [
    "ENVIRONMENT_SCHEMA", "ENVIRONMENT_STATES", "EVIDENCE_KINDS", "EnvironmentSession",
    "ExecutableBinding", "InMemoryEnvironmentStore", "ObservationEvidence",
    "OpenVPNAdapter", "OpenVPNEnvironmentAdapter", "PrivateProfileVault",
    "ProjectEnvironmentStore",
]
