"""Independent provider profiles and durable, replay-safe ProviderJob receipts.

The module deliberately has no provider SDK or network dependency.  Callers inject
an adapter only after :meth:`ProviderProfile.preflight` has frozen the scope,
redirect, budget, namespace and schema decision.  A dispatch receipt is saved
*before* that adapter is called, so a local timeout can never be mistaken for a
remote terminal state or used as a reason to replay a request.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import re
from typing import Any, Callable, Mapping, Protocol
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..scope import require_scope
from ..store import EngineError, canonical, now


JOB_SCHEMA = "awa-provider-job/v1"
PROFILE_SCHEMA = "awa-provider-profile/v1"
JOB_STATES = frozenset({
    "draft", "prepared", "dispatch_attempted", "results_pending", "ingesting",
    "complete", "incomplete", "failed", "cancelled", "remote_state_unknown",
})
TERMINAL_STATES = frozenset({"complete", "incomplete", "failed", "cancelled", "remote_state_unknown"})
_ACTIVE_PROFILES = frozenset({"url_scan", "js_scan", "directory_discovery", "managed_transport", "generic"})
_DEFAULT_NAMESPACES = frozenset({"", "default", "mcp", "mcp-default", "scanner", "default-project"})
_SECRET_KEYS = frozenset({
    "authorization", "proxyauthorization", "cookie", "setcookie", "token", "secret",
    "password", "passwd", "credential", "credentials", "privatekey", "apikey", "session",
})
_HEX_256 = re.compile(r"^[0-9a-f]{64}$")


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def _integer(value: Any, name: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise EngineError("provider_budget", f"{name} must be an integer in {minimum}..{maximum}")
    return value


def _text(value: Any, name: str, maximum: int = 128) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum \
            or any(ord(character) < 32 for character in value):
        raise EngineError("provider_contract", f"{name} must be a bounded nonempty string")
    return value.strip()


def _private_key(key: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
    return normalized in _SECRET_KEYS or normalized.endswith(("token", "secret", "password", "credential", "apikey"))


def _public_text(value: str) -> str:
    value = re.sub(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", r"\1 [private value omitted]", value)
    value = re.sub(
        r"(?i)\b(authorization|cookie|token|secret|password|api[_-]?key)(\s*[:=]\s*)([^\s;,]+)",
        r"\1\2[private value omitted]", value,
    )
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() in {"http", "https"} and parsed.query:
            query = urlencode([(key, "[redacted]") for key, _ in parse_qsl(parsed.query, keep_blank_values=True)])
            return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, ""))
    except ValueError:
        pass
    return value


def redact(value: Any) -> Any:
    """Return a JSON-safe receipt view without credentials or raw private bodies."""
    if isinstance(value, Mapping):
        return {
            str(key): "[private field omitted]" if _private_key(key) or str(key).lower() in {"body", "raw", "raw_request"}
            else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    if isinstance(value, bytes):
        return {"bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()}
    if isinstance(value, str):
        return _public_text(value)
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return str(value)


def validate_namespace(value: Any) -> str:
    namespace = _text(value, "namespace", 64)
    if namespace.lower() in _DEFAULT_NAMESPACES \
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,63}", namespace):
        raise EngineError("provider_namespace", "An explicit, nondefault provider namespace is required")
    return namespace


def _idempotency(value: Any) -> str:
    key = _text(value, "idempotency_key", 200)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}", key):
        raise EngineError("provider_idempotency", "idempotency_key contains unsupported characters")
    return key


@dataclass(frozen=True)
class RequestBudget:
    max_requests: int = 100
    max_bytes: int = 1024 * 1024
    max_concurrency: int = 3
    max_rate_per_second: int = 10
    max_duration_seconds: int = 60
    max_wordlist_entries: int = 1000

    def __post_init__(self) -> None:
        _integer(self.max_requests, "max_requests", 1, 100000)
        _integer(self.max_bytes, "max_bytes", 1, 64 * 1024 * 1024)
        _integer(self.max_concurrency, "max_concurrency", 1, 100)
        _integer(self.max_rate_per_second, "max_rate_per_second", 1, 10000)
        _integer(self.max_duration_seconds, "max_duration_seconds", 1, 3600)
        _integer(self.max_wordlist_entries, "max_wordlist_entries", 0, 100000)

    def check(self, *, requests: int, bytes_: int, concurrency: int, duration_seconds: int,
              wordlist_entries: int, rate_per_second: int = 1) -> None:
        values = (
            ("requests", requests, self.max_requests),
            ("bytes", bytes_, self.max_bytes),
            ("concurrency", concurrency, self.max_concurrency),
            ("rate_per_second", rate_per_second, self.max_rate_per_second),
            ("duration_seconds", duration_seconds, self.max_duration_seconds),
            ("wordlist_entries", wordlist_entries, self.max_wordlist_entries),
        )
        for name, value, limit in values:
            _integer(value, name, 0, limit)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RequestBudget":
        return cls(**dict(value))


@dataclass(frozen=True)
class RedirectPolicy:
    mode: str = "deny"
    max_hops: int = 0

    def __post_init__(self) -> None:
        if self.mode not in {"deny", "revalidate"}:
            raise EngineError("provider_redirect", "redirect policy must be deny or revalidate")
        _integer(self.max_hops, "max_hops", 0, 10)
        if self.mode == "deny" and self.max_hops != 0:
            raise EngineError("provider_redirect", "deny redirects cannot have a hop allowance")
        if self.mode == "revalidate" and self.max_hops < 1:
            raise EngineError("provider_redirect", "revalidate redirects require a bounded hop allowance")


@dataclass(frozen=True)
class BatchSemantics:
    max_batch_size: int = 1
    same_profile_only: bool = True

    def __post_init__(self) -> None:
        _integer(self.max_batch_size, "max_batch_size", 1, 1000)
        if type(self.same_profile_only) is not bool:
            raise EngineError("provider_batch", "same_profile_only must be boolean")


@dataclass(frozen=True)
class JobIdentity:
    namespace: str
    instance: str
    remote_task_id: str | None = None
    idempotency_key: str | None = None

    def __post_init__(self) -> None:
        validate_namespace(self.namespace)
        _text(self.instance, "instance", 100)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}", self.instance):
            raise EngineError("provider_namespace", "instance contains unsupported characters")
        if self.remote_task_id is not None:
            _text(self.remote_task_id, "remote_task_id", 200)
        if self.idempotency_key is not None:
            _idempotency(self.idempotency_key)


@dataclass(frozen=True)
class StatusCancel:
    status_query: bool = True
    reliable_cancel: bool = True
    cancel_timeout_seconds: int = 30

    def __post_init__(self) -> None:
        if type(self.status_query) is not bool or type(self.reliable_cancel) is not bool:
            raise EngineError("provider_status_cancel", "status_query and reliable_cancel must be boolean")
        _integer(self.cancel_timeout_seconds, "cancel_timeout_seconds", 1, 300)


@dataclass(frozen=True)
class ResultIntegrityPolicy:
    schema_digest: str
    allowed_result_fields: tuple[str, ...] = ()
    require_cursor_complete: bool = True
    allow_unretrieved: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.schema_digest, str) or not _HEX_256.fullmatch(self.schema_digest):
            raise EngineError("provider_schema", "A reviewed schema SHA-256 digest is required")
        if not isinstance(self.allowed_result_fields, tuple) \
                or any(not isinstance(item, str) or not item for item in self.allowed_result_fields):
            raise EngineError("provider_schema", "allowed_result_fields must be a string tuple")
        if type(self.require_cursor_complete) is not bool or type(self.allow_unretrieved) is not bool:
            raise EngineError("provider_result", "result integrity flags must be boolean")

    @classmethod
    def for_schema(cls, schema: Any, **kwargs: Any) -> "ResultIntegrityPolicy":
        return cls(schema_digest=_digest(schema), **kwargs)


def schema_digest(schema: Any) -> str:
    """Stable digest helper used by probe/catalog adapters."""
    return _digest(schema)


def _scope_config(scope: Any, exclude: Any = ()) -> dict[str, Any]:
    if isinstance(scope, Mapping):
        config = dict(scope)
        if exclude:
            raise EngineError("provider_scope", "Pass exclude either in scope config or as a separate argument, not both")
    else:
        config = {"scope": scope, "exclude": list(exclude or ())}
    if not isinstance(config.get("scope"), list) or not config["scope"] \
            or not isinstance(config.get("exclude", []), list):
        raise EngineError("provider_scope", "Explicit nonempty scope and an exclude array are required")
    config.setdefault("exclude", [])
    return config


def _schema_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, Mapping)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return type(value) is bool
    if expected == "integer":
        return type(value) is int
    if expected == "number":
        return type(value) in {int, float}
    if expected == "null":
        return value is None
    return False


def _schema_gate(schema: Any, arguments: Mapping[str, Any], expected_digest: str) -> str:
    if not isinstance(schema, Mapping) or _digest(schema) != expected_digest:
        raise EngineError("provider_schema_drift", "Live provider schema differs from the reviewed schema")
    if schema.get("type") != "object" or not isinstance(schema.get("properties"), Mapping):
        raise EngineError("provider_schema", "Only a reviewed object input schema is supported")
    properties = schema["properties"]
    required = schema.get("required", [])
    if not isinstance(required, list) or any(not isinstance(key, str) for key in required):
        raise EngineError("provider_schema", "Schema required fields are invalid")
    unknown = set(arguments) - set(properties)
    missing = set(required) - set(arguments)
    if unknown or missing:
        raise EngineError("provider_schema_fields", "Provider arguments contain unreviewed or missing fields", {
            "unknown": sorted(unknown), "missing": sorted(missing),
        })
    for key, value in arguments.items():
        rule = properties[key]
        if not isinstance(rule, Mapping) or any(marker in rule for marker in ("$ref", "oneOf", "anyOf", "allOf")):
            raise EngineError("provider_schema", "Indirect or polymorphic provider controls require explicit review")
        expected = rule.get("type")
        if not isinstance(expected, str) or not _schema_type(value, expected):
            raise EngineError("provider_schema_type", f"Provider argument {key} does not match its reviewed type")
        if "enum" in rule and (not isinstance(rule["enum"], list)
                or not any(canonical(value) == canonical(option) for option in rule["enum"])):
            raise EngineError("provider_schema_enum", f"Provider argument {key} is outside its reviewed enum")
        if "const" in rule and canonical(value) != canonical(rule["const"]):
            raise EngineError("provider_schema_const", f"Provider argument {key} changed a fixed control")
        if expected in {"integer", "number"}:
            if "minimum" in rule and value < rule["minimum"] or "maximum" in rule and value > rule["maximum"]:
                raise EngineError("provider_schema_bound", f"Provider argument {key} exceeds its reviewed bound")
    return expected_digest


@dataclass(frozen=True)
class ProviderProfile:
    provider: str
    profile_id: str
    job_identity: JobIdentity
    result_integrity: ResultIntegrityPolicy
    installed: bool = True
    configured: bool = True
    catalog_verified: bool = True
    profile_supported: bool = True
    authorized: bool = True
    ready: bool = True
    scope_enforcement: str = "pre_dispatch"
    redirect_policy: RedirectPolicy = field(default_factory=RedirectPolicy)
    request_budget: RequestBudget = field(default_factory=RequestBudget)
    batch_semantics: BatchSemantics = field(default_factory=BatchSemantics)
    status_cancel: StatusCancel = field(default_factory=StatusCancel)
    evidence_level: str = "observation"
    proof_eligible: bool = False
    proof_families: tuple[str, ...] = ()
    allowed_methods: tuple[str, ...] = ("GET", "HEAD")
    schema_required: bool = True

    def __post_init__(self) -> None:
        _text(self.provider, "provider", 64)
        _text(self.profile_id, "profile_id", 100)
        if self.profile_id == "tscan_scan" or self.profile_id not in _ACTIVE_PROFILES:
            raise EngineError("provider_profile_disabled", "Composite tscan_scan and unnamed provider profiles stay disabled")
        if self.scope_enforcement != "pre_dispatch":
            raise EngineError("provider_scope_enforcement", "Scope must be enforced before provider dispatch")
        if self.evidence_level not in {"observation", "external_receipt", "managed_evidence"}:
            raise EngineError("provider_evidence", "Unsupported provider evidence level")
        if type(self.proof_eligible) is not bool or type(self.schema_required) is not bool:
            raise EngineError("provider_contract", "proof_eligible and schema_required must be boolean")
        if self.proof_eligible and self.evidence_level != "managed_evidence":
            raise EngineError("provider_proof", "Typed proof requires managed evidence")
        if self.proof_eligible and not self.proof_families:
            raise EngineError("provider_proof", "proof_eligible requires explicit typed proof families")
        if len(set(self.proof_families)) != len(self.proof_families):
            raise EngineError("provider_proof", "Typed proof families must be unique")
        if not self.allowed_methods or any(method not in {"GET", "HEAD"} for method in self.allowed_methods):
            raise EngineError("provider_method", "Independent provider profiles are body-free GET/HEAD only")

    @property
    def digest(self) -> str:
        return _digest(self.to_dict())

    @property
    def is_ready(self) -> bool:
        return all((self.installed, self.configured, self.catalog_verified,
                    self.profile_supported, self.authorized, self.ready))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": PROFILE_SCHEMA,
            "provider": self.provider,
            "profile_id": self.profile_id,
            "installed": self.installed,
            "configured": self.configured,
            "catalog_verified": self.catalog_verified,
            "profile_supported": self.profile_supported,
            "authorized": self.authorized,
            "ready": self.ready,
            "scope_enforcement": self.scope_enforcement,
            "redirect_policy": {"mode": self.redirect_policy.mode, "max_hops": self.redirect_policy.max_hops},
            "request_budget": dict(self.request_budget.__dict__),
            "batch_semantics": dict(self.batch_semantics.__dict__),
            "job_identity": dict(self.job_identity.__dict__),
            "status_cancel": dict(self.status_cancel.__dict__),
            "result_integrity": {
                "schema_digest": self.result_integrity.schema_digest,
                "allowed_result_fields": list(self.result_integrity.allowed_result_fields),
                "require_cursor_complete": self.result_integrity.require_cursor_complete,
                "allow_unretrieved": self.result_integrity.allow_unretrieved,
            },
            "evidence_level": self.evidence_level,
            "proof_eligible": self.proof_eligible,
            "proof_families": list(self.proof_families),
            "allowed_methods": list(self.allowed_methods),
            "schema_required": self.schema_required,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ProviderProfile":
        data = dict(value)
        if data.get("schema") != PROFILE_SCHEMA:
            raise EngineError("provider_schema", "Unsupported provider profile schema")
        data.pop("schema")
        for name, kind in (("redirect_policy", RedirectPolicy), ("request_budget", RequestBudget),
                           ("batch_semantics", BatchSemantics), ("job_identity", JobIdentity),
                           ("status_cancel", StatusCancel)):
            data[name] = kind(**dict(data[name]))
        integrity = dict(data["result_integrity"])
        integrity["allowed_result_fields"] = tuple(integrity.get("allowed_result_fields", ()))
        data["result_integrity"] = ResultIntegrityPolicy(**integrity)
        data["proof_families"] = tuple(data.get("proof_families", ()))
        data["allowed_methods"] = tuple(data.get("allowed_methods", ("GET", "HEAD")))
        return cls(**data)

    def preflight(
        self,
        *,
        url: str,
        scope: Any,
        exclude: Any = (),
        method: str = "GET",
        arguments: Mapping[str, Any] | None = None,
        live_schema: Mapping[str, Any] | None = None,
        namespace: str | None = None,
        instance: str | None = None,
        idempotency_key: str | None = None,
        request_count: int = 1,
        byte_count: int = 0,
        concurrency: int = 1,
        rate_per_second: int = 1,
        duration_seconds: int = 1,
        wordlist_entries: int = 0,
        batch_size: int = 1,
        follow_redirects: bool = False,
        redirect_url: str | None = None,
        redirect_hops: int = 0,
    ) -> dict[str, Any]:
        """Fail closed before ``tools/call`` and return the frozen dispatch context."""
        if not self.is_ready:
            raise EngineError("provider_not_ready", "Installed/configured/catalog/profile/authorization readiness is incomplete")
        if not self.status_cancel.status_query or not self.status_cancel.reliable_cancel:
            raise EngineError("provider_status_cancel", "A complete remote status and reliable cancel contract is required")
        if not isinstance(method, str) or method.upper() not in self.allowed_methods:
            raise EngineError("provider_method", "Method is outside the independent provider profile")
        method = method.upper()
        config = _scope_config(scope, exclude)
        normalized = require_scope(config, url)
        if follow_redirects:
            raise EngineError("provider_redirect", "Automatic redirect following is disabled; preflight each hop explicitly")
        if redirect_url is not None:
            if self.redirect_policy.mode == "deny":
                raise EngineError("provider_redirect", "The provider profile forbids redirects")
            _integer(redirect_hops, "redirect_hops", 1, self.redirect_policy.max_hops)
            require_scope(config, redirect_url)
        self.request_budget.check(
            requests=request_count, bytes_=byte_count, concurrency=concurrency,
            duration_seconds=duration_seconds, wordlist_entries=wordlist_entries,
            rate_per_second=rate_per_second,
        )
        _integer(batch_size, "batch_size", 1, self.batch_semantics.max_batch_size)
        if validate_namespace(namespace) != self.job_identity.namespace:
            raise EngineError("provider_namespace", "The call cannot switch or truncate the reviewed namespace")
        if instance != self.job_identity.instance:
            raise EngineError("provider_namespace", "The call cannot switch the reviewed provider instance")
        key = _idempotency(idempotency_key)
        if self.job_identity.idempotency_key is not None and key != self.job_identity.idempotency_key:
            raise EngineError("provider_idempotency", "The call idempotency key differs from the frozen profile")
        tool_arguments = dict(arguments) if arguments is not None else {"url": normalized}
        if self.schema_required:
            if live_schema is None:
                raise EngineError("provider_schema_required", "A live schema must be compared before provider dispatch")
            _schema_gate(live_schema, tool_arguments, self.result_integrity.schema_digest)
        elif live_schema is not None:
            _schema_gate(live_schema, tool_arguments, self.result_integrity.schema_digest)
        signature = _digest({
            "profile_sha256": self.digest, "url": normalized, "method": method,
            "arguments": tool_arguments, "namespace": namespace, "instance": instance,
            "idempotency_key": key, "request_count": request_count, "byte_count": byte_count,
            "rate_per_second": rate_per_second, "concurrency": concurrency,
            "duration_seconds": duration_seconds,
            "scope": config, "redirect_policy": self.redirect_policy.mode,
        })
        return {
            "url": normalized,
            "method": method,
            "arguments": deepcopy(tool_arguments),
            "scope": config,
            "namespace": namespace,
            "instance": instance,
            "idempotency_key": key,
            "request_signature": signature,
            "profile_sha256": self.digest,
            "schema_sha256": self.result_integrity.schema_digest,
            "request_count": request_count,
            "byte_count": byte_count, "rate_per_second": rate_per_second,
            "concurrency": concurrency, "duration_seconds": duration_seconds,
            "follow_redirects": False,
            "redirect_url": require_scope(config, redirect_url) if redirect_url is not None else None,
            "preflight_passed": True,
        }


class ReceiptStore(Protocol):
    def load(self, job_id: str) -> dict[str, Any] | None: ...
    def save(self, receipt: Mapping[str, Any]) -> dict[str, Any]: ...


class InMemoryReceiptStore:
    """Deterministic store for offline conformance tests and embedded callers."""

    def __init__(self) -> None:
        self.documents: dict[str, dict[str, Any]] = {}

    def load(self, job_id: str) -> dict[str, Any] | None:
        value = self.documents.get(job_id)
        return deepcopy(value) if value is not None else None

    def save(self, receipt: Mapping[str, Any]) -> dict[str, Any]:
        document = deepcopy(dict(receipt))
        self.documents[document["id"]] = document
        return deepcopy(document)


class ProjectReceiptStore:
    """Small integration adapter; no engine or facade changes are required."""

    def __init__(self, project: Any, kind: str = "provider_job") -> None:
        self.project, self.kind = project, kind

    def load(self, job_id: str) -> dict[str, Any] | None:
        return self.project.get(self.kind, job_id, required=False)

    def save(self, receipt: Mapping[str, Any]) -> dict[str, Any]:
        return self.project.put(self.kind, dict(receipt))


_ALLOWED_TRANSITIONS = {
    "draft": {"prepared", "failed", "cancelled"},
    "prepared": {"dispatch_attempted", "failed", "cancelled"},
    "dispatch_attempted": {"results_pending", "failed", "cancelled", "remote_state_unknown"},
    "results_pending": {"ingesting", "failed", "cancelled", "remote_state_unknown"},
    "ingesting": {"complete", "incomplete", "failed", "remote_state_unknown"},
    # remote_state_unknown is terminal for local waiting, not for remote queries.
    "remote_state_unknown": {"results_pending", "failed", "cancelled"},
    "complete": set(), "incomplete": set(), "failed": set(), "cancelled": set(),
}


class ProviderJob:
    """Persistent ProviderJob state machine with no automatic request replay."""

    def __init__(self, profile: ProviderProfile, request: Mapping[str, Any], *,
                 store: ReceiptStore | None = None, idempotency_key: str) -> None:
        self.profile = profile
        self.request = deepcopy(dict(request))
        self.store = store or InMemoryReceiptStore()
        self.idempotency_key = _idempotency(idempotency_key)
        self.creation_signature = _digest({
            "profile_sha256": profile.digest, "request": self.request,
            "idempotency_key": self.idempotency_key,
        })
        self.id = "PJ-" + _digest({
            "provider": profile.provider, "namespace": profile.job_identity.namespace,
            "instance": profile.job_identity.instance, "idempotency_key": self.idempotency_key,
        })[:24]
        self.state = "draft"
        self.created_at = self.updated_at = now()
        self.revision = 1
        self.history: list[dict[str, Any]] = []
        self.dispatch_receipt: dict[str, Any] | None = None
        self.result_receipt: dict[str, Any] | None = None
        self.cancel_receipt: dict[str, Any] | None = None
        self.error: dict[str, Any] | None = None
        self.remote_task_id: str | None = None
        self.remote_may_continue = False
        self.requests_replayed = 0
        self.idempotent_reuse = False
        self._prepared: dict[str, Any] | None = None

    @classmethod
    def create(cls, profile: ProviderProfile, request: Mapping[str, Any], *,
               store: ReceiptStore | None = None, idempotency_key: str) -> "ProviderJob":
        candidate = cls(profile, request, store=store, idempotency_key=idempotency_key)
        previous = candidate.store.load(candidate.id)
        if previous is None:
            candidate._save()
            return candidate
        if previous.get("creation_signature") != candidate.creation_signature \
                or previous.get("idempotency_key") != candidate.idempotency_key:
            raise EngineError("provider_idempotency_conflict", "The idempotency identity belongs to another request")
        restored = cls.from_receipt(previous, store=candidate.store)
        restored.idempotent_reuse = True
        return restored

    @property
    def terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    @property
    def remote_state_unknown(self) -> bool:
        return self.state == "remote_state_unknown"

    def _save(self) -> dict[str, Any]:
        self.updated_at = now()
        return self.store.save(self.to_receipt())

    def _transition(self, target: str, reason: str, **details: Any) -> None:
        if target not in JOB_STATES or target not in _ALLOWED_TRANSITIONS[self.state]:
            raise EngineError("provider_job_transition", f"Invalid ProviderJob transition {self.state} -> {target}")
        previous = self.state
        self.state = target
        self.revision += 1
        self.history.append({
            "sequence": len(self.history) + 1, "from": previous, "to": target,
            "reason": reason, "at": now(), "details": redact(details),
        })
        self._save()

    def prepare(self, **preflight: Any) -> "ProviderJob":
        if self.state != "draft":
            raise EngineError("provider_job_transition", "Only a draft job can be prepared")
        values = dict(preflight)
        if not isinstance(self.request.get("url"), str):
            raise EngineError("provider_job_binding", "ProviderJob request must contain the exact target URL")
        for key in ("url", "method", "arguments"):
            if key not in self.request:
                continue
            expected = self.request[key]
            if key in values and canonical(values[key]) != canonical(expected):
                raise EngineError("provider_job_binding", f"Preflight {key} differs from the request passed to the adapter")
            values[key] = expected
        values["url"] = self.request["url"]
        values.setdefault("method", self.request.get("method", "GET"))
        values.setdefault("arguments", self.request.get("arguments"))
        values["idempotency_key"] = self.idempotency_key
        self._prepared = self.profile.preflight(**values)
        self._transition("prepared", "scope_redirect_budget_namespace_schema_preflight_passed")
        return self

    def mark_dispatch_attempted(self) -> dict[str, Any]:
        if self.state != "prepared" or self._prepared is None:
            raise EngineError("provider_job_replay_blocked", "A prepared in-memory context is required; restored jobs are never blindly replayed")
        if self.dispatch_receipt is not None:
            raise EngineError("provider_job_replay_blocked", "This job already has a durable dispatch receipt")
        self.dispatch_receipt = {
            "id": "PD-" + _digest([self.id, self._prepared["request_signature"]])[:24],
            "job_id": self.id,
            "request_hash": self._prepared["request_signature"],
            "profile_sha256": self._prepared["profile_sha256"],
            "namespace": self._prepared["namespace"],
            "instance": self._prepared["instance"],
            "attempted_at": now(),
            "remote_may_continue": True,
        }
        self.remote_may_continue = True
        # _transition persists the receipt before the adapter can be invoked.
        self._transition("dispatch_attempted", "durable_dispatch_receipt_committed")
        return deepcopy(self.dispatch_receipt)

    def dispatch(self, adapter: Callable[[Mapping[str, Any], Mapping[str, Any]], Mapping[str, Any]]) -> "ProviderJob":
        if self.state != "prepared" or self.dispatch_receipt is not None:
            raise EngineError("provider_job_replay_blocked", "Unknown, terminal or previously dispatched jobs are never automatically replayed")
        if not callable(adapter):
            raise EngineError("provider_adapter", "A callable provider adapter is required")
        receipt = self.mark_dispatch_attempted()
        try:
            response = adapter(deepcopy(self.request), deepcopy(self._prepared or {}))
            if not isinstance(response, Mapping):
                raise TypeError("Provider adapter response must be an object")
        except Exception as exc:  # the remote effect is unknowable after dispatch
            self.error = {"type": type(exc).__name__, "stage": "dispatch_or_wait"}
            self._transition("remote_state_unknown", "local_wait_ended_without_authoritative_remote_terminal_state")
            return self
        self.remote_task_id = response.get("remote_task_id", self.remote_task_id)
        if response.get("terminal") is True:
            self.remote_may_continue = False
            self._transition("results_pending", "authoritative_remote_terminal_receipt")
            if response.get("status") == "failed" or response.get("ok") is False:
                self.error = {"type": "ProviderTerminalFailure", "stage": "remote"}
                self._transition("failed", "provider_reported_terminal_failure")
                return self
            return self.ingest_result(response)
        if response.get("pending") is True:
            self._transition("results_pending", "remote_task_pending")
            return self
        self.error = {"type": "ProviderStateUnknown", "stage": "dispatch_response"}
        self._transition("remote_state_unknown", "provider_response_lacked_authoritative_terminal_or_pending_state")
        return self

    def _integrity_failure(self, code: str, message: str) -> None:
        self.error = {"type": code, "stage": "result_integrity"}
        self._transition("failed", code)
        raise EngineError(code, message, {"job_id": self.id})

    def ingest_result(self, result: Mapping[str, Any]) -> "ProviderJob":
        if self.state != "results_pending":
            raise EngineError("provider_job_transition", "Results require an authoritative results_pending state")
        self._transition("ingesting", "result_ingestion_started")
        try:
            rows = result.get("rows", [])
            reported = result.get("reported_count")
            returned = result.get("returned_count", len(rows) if isinstance(rows, list) else None)
            unretrieved = result.get("unretrieved_count")
            cursor_complete = result.get("cursor_complete")
            truncated = result.get("truncated", False)
            if not isinstance(rows, list) or any(not isinstance(row, Mapping) for row in rows):
                self._integrity_failure("provider_result_rows", "Provider rows must be an object array")
            if any(type(value) is not int or value < 0 for value in (reported, returned, unretrieved)) \
                    or returned != len(rows) or reported != returned + unretrieved:
                self._integrity_failure("provider_result_counts", "reported/returned/unretrieved counts are inconsistent")
            if type(cursor_complete) is not bool or type(truncated) is not bool:
                self._integrity_failure("provider_result_cursor", "Cursor and truncation flags must be explicit booleans")
            actual_schema = result.get("schema_digest")
            if actual_schema is None and "schema" in result:
                actual_schema = _digest(result["schema"])
            if actual_schema != self.profile.result_integrity.schema_digest:
                self._integrity_failure("provider_schema_drift", "Result schema differs from the reviewed digest")
            allowed = set(self.profile.result_integrity.allowed_result_fields)
            if allowed and any(set(row) - allowed for row in rows):
                self._integrity_failure("provider_result_fields", "Provider returned unreviewed row fields")
            complete = cursor_complete and not truncated and unretrieved == 0 and reported == returned
            if unretrieved and self.profile.result_integrity.allow_unretrieved:
                complete = False
            if self.profile.result_integrity.require_cursor_complete and not cursor_complete:
                complete = False
            self.result_receipt = {
                "id": "PR-" + _digest([self.id, self.dispatch_receipt, result])[:24],
                "schema_sha256": actual_schema,
                "reported_count": reported,
                "returned_count": returned,
                "unretrieved_count": unretrieved,
                "cursor_complete": cursor_complete,
                "truncated": truncated,
                "results_complete": complete,
                "rows_sha256": _digest(rows),
                "artifact_ref": result.get("artifact_ref"),
                "ingested_at": now(),
            }
            self.remote_may_continue = False
            self._transition("complete" if complete else "incomplete", "result_integrity_evaluated")
            return self
        except EngineError:
            raise
        except Exception as exc:
            self.error = {"type": type(exc).__name__, "stage": "result_integrity"}
            self._transition("failed", "result_parser_failed")
            raise EngineError("provider_result_integrity", "Provider result integrity could not be evaluated", {"job_id": self.id}) from None

    def reconcile(self, status_query: Callable[[Mapping[str, Any]], Mapping[str, Any]]) -> "ProviderJob":
        """Query the original remote task only; this method never dispatches work."""
        if self.state not in {"results_pending", "remote_state_unknown"} or self.dispatch_receipt is None:
            raise EngineError("provider_job_reconcile", "Only a dispatched pending/unknown job can be reconciled")
        if not callable(status_query):
            raise EngineError("provider_adapter", "A callable status query adapter is required")
        try:
            response = status_query(deepcopy(self.dispatch_receipt))
            if not isinstance(response, Mapping):
                raise TypeError("Status query response must be an object")
        except Exception as exc:
            if self.state != "remote_state_unknown":
                self.error = {"type": type(exc).__name__, "stage": "status_query"}
                self._transition("remote_state_unknown", "status_query_failed")
            return self
        if response.get("terminal") is not True:
            if response.get("pending") is True and self.state == "remote_state_unknown":
                self.remote_may_continue = True
                self._transition("results_pending", "authoritative_remote_pending_observation")
            return self
        self.remote_task_id = response.get("remote_task_id", self.remote_task_id)
        self.remote_may_continue = False
        if self.state == "remote_state_unknown":
            self._transition("results_pending", "authoritative_remote_terminal_observation")
        if response.get("status") == "failed" or response.get("ok") is False:
            self._transition("failed", "provider_reported_terminal_failure")
            return self
        return self.ingest_result(response)

    def cancel(self, canceller: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None) -> "ProviderJob":
        if self.state in {"draft", "prepared"}:
            self.remote_may_continue = False
            self.cancel_receipt = {"confirmed": True, "remote_required": False, "cancelled_at": now()}
            self._transition("cancelled", "cancelled_before_dispatch")
            return self
        if self.state not in {"dispatch_attempted", "results_pending", "remote_state_unknown"}:
            raise EngineError("provider_job_cancel", "This terminal job has no cancellable remote work")
        if not callable(canceller):
            raise EngineError("provider_adapter", "A callable cancellation adapter is required")
        try:
            response = canceller(deepcopy(self.dispatch_receipt or {}))
            if not isinstance(response, Mapping):
                raise TypeError("Cancellation response must be an object")
        except Exception as exc:
            self.error = {"type": type(exc).__name__, "stage": "cancel"}
            if self.state != "remote_state_unknown":
                self._transition("remote_state_unknown", "cancel_effect_unknown")
            else:
                self._save()
            return self
        confirmed = response.get("confirmed") is True and response.get("terminal") is True
        self.cancel_receipt = {
            "confirmed": confirmed,
            "remote_required": True,
            "remote_stopped_verified": confirmed,
            "cancelled_at": now(),
        }
        if confirmed:
            self.remote_may_continue = False
            self._transition("cancelled", "authoritative_remote_cancellation")
        else:
            self.remote_may_continue = True
            if self.state != "remote_state_unknown":
                self._transition("remote_state_unknown", "remote_may_continue_after_unconfirmed_cancel")
            else:
                self._save()
        return self

    def to_receipt(self) -> dict[str, Any]:
        receipt = {
            "schema": JOB_SCHEMA,
            "id": self.id,
            "state": self.state,
            "terminal": self.terminal,
            "remote_state_unknown": self.remote_state_unknown,
            "remote_may_continue": self.remote_may_continue,
            "requests_replayed": self.requests_replayed,
            "profile": self.profile.to_dict(),
            "profile_sha256": self.profile.digest,
            "creation_signature": self.creation_signature,
            "idempotency_key": self.idempotency_key,
            "request": redact(self.request),
            "request_signature": self._prepared.get("request_signature") if self._prepared else None,
            "remote_task_id": self.remote_task_id,
            "dispatch_receipt": deepcopy(self.dispatch_receipt),
            "result_receipt": deepcopy(self.result_receipt),
            "cancel_receipt": deepcopy(self.cancel_receipt),
            "error": deepcopy(self.error),
            "history": deepcopy(self.history),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "revision": self.revision,
            "next_action": "status_query" if self.state in {"results_pending", "remote_state_unknown"} else None,
        }
        receipt["receipt_sha256"] = _digest(receipt)
        return receipt

    @classmethod
    def from_receipt(cls, receipt: Mapping[str, Any], *, store: ReceiptStore | None = None) -> "ProviderJob":
        if receipt.get("schema") != JOB_SCHEMA:
            raise EngineError("provider_job_receipt", "Unsupported ProviderJob receipt schema")
        material = deepcopy(dict(receipt))
        expected_receipt_sha256 = material.pop("receipt_sha256", None)
        if not isinstance(expected_receipt_sha256, str) or _digest(material) != expected_receipt_sha256:
            raise EngineError("provider_job_receipt_integrity", "ProviderJob receipt digest does not match its persistent material")
        profile = ProviderProfile.from_dict(receipt["profile"])
        job = cls.__new__(cls)
        job.profile = profile
        job.request = deepcopy(dict(receipt.get("request", {})))
        job.store = store or InMemoryReceiptStore()
        job.idempotency_key = receipt["idempotency_key"]
        job.creation_signature = receipt["creation_signature"]
        job.id = receipt["id"]
        job.state = receipt["state"]
        job.created_at = receipt["created_at"]
        job.updated_at = receipt["updated_at"]
        job.revision = receipt["revision"]
        job.history = deepcopy(receipt.get("history", []))
        job.dispatch_receipt = deepcopy(receipt.get("dispatch_receipt"))
        job.result_receipt = deepcopy(receipt.get("result_receipt"))
        job.cancel_receipt = deepcopy(receipt.get("cancel_receipt"))
        job.error = deepcopy(receipt.get("error"))
        job.remote_task_id = receipt.get("remote_task_id")
        job.remote_may_continue = bool(receipt.get("remote_may_continue"))
        job.requests_replayed = receipt.get("requests_replayed", 0)
        job.idempotent_reuse = False
        # Raw request credentials and unredacted arguments are intentionally not
        # reconstructed from a public/persistent receipt.  Recovery is query-only.
        job._prepared = None
        if job.requests_replayed != 0 or job.state not in JOB_STATES:
            raise EngineError("provider_job_receipt", "Receipt replay/state invariants are invalid")
        return job


__all__ = [
    "BatchSemantics", "InMemoryReceiptStore", "JOB_SCHEMA", "JOB_STATES", "JobIdentity",
    "PROFILE_SCHEMA", "ProjectReceiptStore", "ProviderJob", "ProviderProfile", "ReceiptStore",
    "RedirectPolicy", "RequestBudget", "ResultIntegrityPolicy", "StatusCancel", "TERMINAL_STATES",
    "redact", "schema_digest", "validate_namespace",
]
