"""Managed request routing and offline content-discovery planning.

No socket, DNS, proxy, subprocess or hosts-file API is used here.  A transport
sender is injectable and receives an already signed request.  Route binding is
per request; changing operating-system hosts/DNS/proxy state is explicitly not a
supported alternative.  Directory discovery ``apply`` consumes saved/mock
responses and therefore remains fully offline and deterministic in tests.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from difflib import SequenceMatcher
import hashlib
import ipaddress
import re
from secrets import token_hex
from typing import Any, Callable, Mapping
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from ..scope import normalize_url, require_scope
from ..store import EngineError, canonical, now
from .provider_job import ProviderProfile, redact


TRANSPORT_SCHEMA = "awa-managed-transport/v1"
DISCOVERY_SCHEMA = "awa-directory-discovery/v1"
FORBIDDEN_SYSTEM_MUTATIONS = frozenset({"hosts", "dns", "proxy", "system_proxy", "resolver", "routes"})
_SENSITIVE_HEADER = re.compile(r"(?i)(authorization|cookie|token|secret|credential|api[-_]?key|session)")


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def _bounded_text(value: Any, name: str, maximum: int = 4000) -> str:
    if not isinstance(value, str) or len(value) > maximum or any(ord(character) < 32 for character in value):
        raise EngineError("transport_contract", f"{name} must be bounded text without controls")
    return value


def _host(value: Any, name: str) -> str:
    text = _bounded_text(value, name, 255).strip()
    if not text or any(character in text for character in "/\\@?#"):
        raise EngineError("transport_route", f"{name} must be a host without path, userinfo or controls")
    try:
        parsed = urlsplit("//" + text)
        if not parsed.hostname or parsed.path or parsed.username is not None:
            raise ValueError()
        # Accessing port also validates numeric range and syntax.
        parsed.port
        return parsed.hostname.encode("idna").decode("ascii").lower() + (
            ":" + str(parsed.port) if parsed.port is not None else ""
        )
    except (ValueError, UnicodeError):
        raise EngineError("transport_route", f"{name} is invalid") from None


def _header_map(headers: Mapping[str, Any] | None) -> dict[str, str]:
    if headers is None:
        return {}
    if not isinstance(headers, Mapping):
        raise EngineError("transport_headers", "headers must be an object")
    result: dict[str, str] = {}
    for name, value in headers.items():
        name = _bounded_text(name, "header name", 100)
        value = _bounded_text(value, "header value", 8192)
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name) or "\n" in value or "\r" in value:
            raise EngineError("transport_headers", "Invalid HTTP header name/value")
        if name.lower() == "host":
            raise EngineError("transport_route", "Host belongs only in the explicit RouteBinding")
        if name.lower() in result:
            raise EngineError("transport_headers", "Duplicate headers are not accepted")
        result[name.lower()] = value
    return result


def _public_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {key: "[private field omitted]" if _SENSITIVE_HEADER.search(key) else redact(value)
            for key, value in headers.items()}


def _transport_secrets(headers: Mapping[str, str]) -> tuple[str, ...]:
    return tuple(sorted((value for key, value in headers.items()
                         if _SENSITIVE_HEADER.search(key) and value), key=len, reverse=True))


def _public_url(url: str, secrets: tuple[str, ...] = ()) -> str:
    parsed = urlsplit(url)
    path = parsed.path
    for secret in secrets:
        path = path.replace(secret, "[private value omitted]").replace(
            quote(secret, safe=""), "[private value omitted]"
        )
    query = urlencode([(key, "[redacted]") for key, _ in parse_qsl(parsed.query, keep_blank_values=True)])
    return urlunsplit((parsed.scheme, parsed.netloc, path, query, ""))


def _public_value(value: Any, secrets: tuple[str, ...]) -> Any:
    if isinstance(value, Mapping):
        return {str(key): "[private field omitted]" if _SENSITIVE_HEADER.search(str(key))
                else _public_value(item, secrets) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_public_value(item, secrets) for item in value]
    if isinstance(value, str):
        text = redact(value)
        for secret in secrets:
            text = text.replace(secret, "[private value omitted]").replace(
                quote(secret, safe=""), "[private value omitted]"
            )
        try:
            if urlsplit(text).scheme.lower() in {"http", "https"}:
                text = _public_url(text, secrets)
        except ValueError:
            pass
        return text
    return redact(value)


def forbid_system_mutation(kind: str) -> None:
    """There is intentionally no implementation that mutates global networking."""
    raise EngineError("transport_system_mutation", "Managed transport never changes system hosts, DNS, proxy or routes", {
        "requested_mutation": str(kind)[:80], "system_mutations": 0,
    })


@dataclass(frozen=True)
class RouteBinding:
    url_host: str
    connect_to: str
    host_header: str
    sni: str | None = None
    port: int | None = None
    scheme: str = "https"
    proxy_path: str = "direct"
    resolver_path: str = "explicit_connect_to"

    def __post_init__(self) -> None:
        if self.scheme not in {"http", "https"}:
            raise EngineError("transport_route", "Only HTTP(S) routes are supported")
        object.__setattr__(self, "url_host", _host(self.url_host, "url_host").split(":")[0])
        try:
            address = ipaddress.ip_address(self.connect_to)
        except ValueError:
            raise EngineError("transport_route", "connect_to must be an explicit IP literal; no implicit DNS is used") from None
        object.__setattr__(self, "connect_to", address.compressed)
        object.__setattr__(self, "host_header", _host(self.host_header, "host_header"))
        expected_port = 443 if self.scheme == "https" else 80
        port = expected_port if self.port is None else self.port
        if type(port) is not int or not 1 <= port <= 65535:
            raise EngineError("transport_route", "Route port must be in 1..65535")
        object.__setattr__(self, "port", port)
        if self.scheme == "https":
            if self.sni is None:
                raise EngineError("transport_route", "HTTPS requires an explicit SNI value")
            sni = _host(self.sni, "sni")
            if ":" in sni and not sni.startswith("["):
                raise EngineError("transport_route", "SNI must not include a port")
            if sni != self.url_host:
                raise EngineError("transport_route", "SNI must remain bound to the URL hostname")
            object.__setattr__(self, "sni", sni)
        elif self.sni is not None:
            raise EngineError("transport_route", "SNI is only valid for HTTPS")
        if self.resolver_path != "explicit_connect_to":
            raise EngineError("transport_route", "System/implicit resolver paths are not managed transport routes")
        if self.proxy_path != "direct" and (not isinstance(self.proxy_path, str)
                or not re.fullmatch(r"explicit:[A-Za-z0-9_.:-]{1,100}", self.proxy_path)):
            raise EngineError("transport_proxy", "Only direct or a named pre-existing explicit proxy route is recorded")
        if self.proxy_path.startswith("system"):
            forbid_system_mutation("proxy")

    @classmethod
    def for_url(cls, url: str, *, connect_to: str, host_header: str,
                sni: str | None = None, proxy_path: str = "direct") -> "RouteBinding":
        parsed = urlsplit(normalize_url(url))
        return cls(
            url_host=parsed.hostname or "", connect_to=connect_to, host_header=host_header,
            sni=parsed.hostname if parsed.scheme == "https" and sni is None else sni,
            port=parsed.port, scheme=parsed.scheme, proxy_path=proxy_path,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "url_host": self.url_host, "connect_to": self.connect_to, "port": self.port,
            "scheme": self.scheme, "sni": self.sni, "host_header": self.host_header,
            "proxy_path": self.proxy_path, "resolver_path": self.resolver_path,
            "system_hosts_changes": 0, "system_dns_changes": 0, "system_proxy_changes": 0,
        }


@dataclass(frozen=True)
class TransportRequest:
    url: str
    route: RouteBinding
    method: str = "GET"
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""
    identity_id: str | None = None
    scope_epoch: int = 0

    def __post_init__(self) -> None:
        normalized = normalize_url(self.url)
        parsed = urlsplit(normalized)
        object.__setattr__(self, "url", normalized)
        if parsed.scheme != self.route.scheme or parsed.hostname != self.route.url_host \
                or (parsed.port or (443 if parsed.scheme == "https" else 80)) != self.route.port:
            raise EngineError("transport_route", "URL origin and explicit route binding disagree")
        if not isinstance(self.method, str) or self.method.upper() not in {"GET", "HEAD", "POST"}:
            raise EngineError("transport_method", "Unsupported managed transport method")
        object.__setattr__(self, "method", self.method.upper())
        object.__setattr__(self, "headers", _header_map(self.headers))
        if not isinstance(self.body, bytes):
            raise EngineError("transport_body", "Request body must be exact bytes")
        if self.method in {"GET", "HEAD"} and self.body:
            raise EngineError("transport_body", "Read-only GET/HEAD requests must be body-free")
        if self.identity_id is not None:
            _bounded_text(self.identity_id, "identity_id", 128)
        if type(self.scope_epoch) is not int or self.scope_epoch < 0:
            raise EngineError("transport_scope", "scope_epoch must be a nonnegative integer")

    @property
    def body_sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    def signing_dict(self) -> dict[str, Any]:
        # Secret values participate in the one-way signature but are not emitted
        # in the receipt.  The receiver still gets the original object in memory.
        return {
            "url": self.url, "method": self.method, "route": self.route.to_dict(),
            "headers": dict(self.headers), "body_sha256": self.body_sha256,
            "identity_id": self.identity_id, "scope_epoch": self.scope_epoch,
        }

    def public_dict(self) -> dict[str, Any]:
        return {
            "url": _public_url(self.url, _transport_secrets(self.headers)), "method": self.method, "route": self.route.to_dict(),
            "headers": _public_headers(self.headers), "body_sha256": self.body_sha256,
            "body_bytes": len(self.body), "identity_id": self.identity_id,
            "scope_epoch": self.scope_epoch,
        }


@dataclass
class PreparedTransportRequest:
    request: TransportRequest
    signature: str
    provider_context: dict[str, Any]
    lineage: dict[str, Any]
    prepared_at: str

    def public_dict(self) -> dict[str, Any]:
        secrets = _transport_secrets(self.request.headers)
        return {
            "schema": TRANSPORT_SCHEMA, "request_signature": self.signature,
            "request": self.request.public_dict(), "provider_context": _public_value(self.provider_context, secrets),
            "lineage": _public_value(self.lineage, secrets), "prepared_at": self.prepared_at,
            "system_mutations": 0,
        }


class ManagedTransport:
    """Sign, dispatch and summarize requests through a caller-supplied sender."""

    def __init__(self, profile: ProviderProfile, *, receipt_sink: Callable[[Mapping[str, Any]], None] | None = None) -> None:
        self.profile = profile
        self.receipt_sink = receipt_sink
        self._captures: dict[str, dict[str, Any]] = {}

    def prepare(self, request: TransportRequest, *, scope: Any, exclude: Any = (),
                live_schema: Mapping[str, Any] | None = None,
                arguments: Mapping[str, Any] | None = None,
                namespace: str, instance: str, idempotency_key: str,
                lineage: Mapping[str, Any] | None = None,
                system_mutations: Any = (), **budget: Any) -> PreparedTransportRequest:
        mutations = tuple(system_mutations or ())
        if mutations:
            forbid_system_mutation(str(mutations[0]))
        if not isinstance(request, TransportRequest):
            raise EngineError("transport_request", "A validated TransportRequest is required")
        budget.setdefault("byte_count", self.profile.request_budget.max_bytes)
        tool_arguments = dict(arguments) if arguments is not None else {"url": request.url}
        if "url" in tool_arguments:
            try:
                bound = normalize_url(tool_arguments["url"])
            except EngineError:
                raise EngineError("transport_binding", "Provider argument URL is invalid") from None
            if bound != request.url:
                raise EngineError("transport_binding", "Provider argument URL differs from the managed transport request")
            tool_arguments["url"] = request.url
        if "method" in tool_arguments and tool_arguments["method"] != request.method:
            raise EngineError("transport_binding", "Provider argument method differs from the managed transport request")
        context = self.profile.preflight(
            url=request.url, scope=scope, exclude=exclude, method=request.method,
            arguments=tool_arguments,
            live_schema=live_schema, namespace=namespace, instance=instance,
            idempotency_key=idempotency_key, **budget,
        )
        signature = _digest({
            "provider_request_signature": context["request_signature"],
            "transport_request": request.signing_dict(),
        })
        return PreparedTransportRequest(request, signature, context, dict(lineage or {}), now())

    def capture(self, prepared: PreparedTransportRequest,
                sender: Callable[[TransportRequest, Mapping[str, Any]], Mapping[str, Any]]) -> dict[str, Any]:
        if not isinstance(prepared, PreparedTransportRequest) or not callable(sender):
            raise EngineError("transport_capture", "A prepared request and callable sender are required")
        lineage = prepared.lineage
        if any(not isinstance(lineage.get(key), str) or not lineage[key] for key in ("job_id", "run_id")):
            raise EngineError("transport_lineage", "Managed capture requires explicit ProviderJob and Run lineage before sender invocation")
        expected = _digest({
            "provider_request_signature": prepared.provider_context["request_signature"],
            "transport_request": prepared.request.signing_dict(),
        })
        if expected != prepared.signature or prepared.provider_context.get("preflight_passed") is not True:
            raise EngineError("transport_signature", "Prepared transport signature/context was changed")
        previous = self._captures.get(prepared.signature)
        if previous is not None:
            return {**deepcopy(previous), "idempotent_reuse": True, "requests_replayed": 0}
        dispatch = {
            **prepared.public_dict(), "status": "dispatch_attempted", "captured_at": now(),
            "requests_replayed": 0, "idempotent_reuse": False,
        }
        self._captures[prepared.signature] = dispatch
        if self.receipt_sink:
            self.receipt_sink(deepcopy(dispatch))
        try:
            response = sender(prepared.request, deepcopy(prepared.provider_context))
            if not isinstance(response, Mapping):
                raise TypeError("Transport sender response must be an object")
            status = response.get("status")
            headers = _header_map(response.get("headers", {}))
            body = response.get("body", b"")
            if isinstance(body, str):
                body = body.encode("utf-8", errors="strict")
            if type(status) is not int or not 100 <= status <= 599 or not isinstance(body, bytes):
                raise ValueError("Invalid transport response")
            truncated = response.get("truncated", False)
            if type(truncated) is not bool:
                raise ValueError("truncated must be boolean")
            body_budget_exceeded = len(body) > prepared.provider_context["byte_count"]
            redirect_url = response.get("redirect_url")
            redirect_error = None
            if redirect_url is not None:
                try:
                    redirect_url = normalize_url(redirect_url)
                    # Never follow.  A subsequent capture needs a new route and a new
                    # signed preflight, even when this URL is within scope.
                    if self.profile.redirect_policy.mode == "deny":
                        redirect_scope = "denied_by_profile"
                    else:
                        require_scope(prepared.provider_context["scope"], redirect_url)
                        redirect_scope = "scope_validated_new_route_required"
                except EngineError as exc:
                    # The HTTP response was observed; only the proposed next hop is
                    # blocked.  This is not remote transport uncertainty.
                    redirect_url = None
                    redirect_scope = "blocked_invalid_or_out_of_scope"
                    redirect_error = {"code": exc.code, "stage": "redirect_preflight"}
            else:
                redirect_scope = None
            receipt = {
                **prepared.public_dict(), "status": "partial" if truncated or body_budget_exceeded else "captured",
                "request_disposition": "sent_by_injected_sender", "requests_replayed": 0,
                "response": {
                    "status": status, "headers": _public_headers(headers),
                    "body_bytes": len(body), "body_sha256": hashlib.sha256(body).hexdigest(),
                    "truncated": truncated, "body_budget_exceeded": body_budget_exceeded,
                    "byte_budget": prepared.provider_context["byte_count"],
                    "redirect_url": _public_url(redirect_url, _transport_secrets(prepared.request.headers))
                    if redirect_url is not None else None,
                    "redirect_policy": redirect_scope, "redirect_error": redirect_error,
                    "redirect_blocked": redirect_error is not None or redirect_scope == "denied_by_profile",
                    "utf8_valid": _utf8_valid(body),
                },
                "captured_at": now(), "idempotent_reuse": False,
            }
        except Exception as exc:
            # The sender may have emitted bytes.  Preserve uncertainty and require
            # an explicit new business decision rather than retrying automatically.
            receipt = {
                **prepared.public_dict(), "status": "remote_state_unknown",
                "remote_may_continue": True, "requests_replayed": 0,
                "error": {"type": type(exc).__name__, "stage": "sender"},
                "captured_at": now(), "idempotent_reuse": False,
            }
        self._captures[prepared.signature] = receipt
        if self.receipt_sink:
            self.receipt_sink(deepcopy(receipt))
        return deepcopy(receipt)


def request_signature(request: TransportRequest, provider_request_signature: str) -> str:
    """Public helper for fingerprint/surface/baseline capture-once reuse."""
    if not isinstance(request, TransportRequest) or not isinstance(provider_request_signature, str):
        raise EngineError("transport_signature", "A validated request and provider signature are required")
    return _digest({"provider_request_signature": provider_request_signature,
                    "transport_request": request.signing_dict()})


def _utf8_valid(value: bytes) -> bool:
    try:
        value.decode("utf-8", errors="strict")
        return True
    except UnicodeDecodeError:
        return False


def utf8_error_metadata(error: BaseException | None = None, data: bytes | str | None = None) -> dict[str, Any]:
    """Structured UTF-8/codec diagnostics without leaking the offending text."""
    result: dict[str, Any] = {"metadata_encoding": "utf-8", "valid_utf8": True}
    if data is not None:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        if not isinstance(raw, bytes):
            raise EngineError("transport_encoding", "UTF-8 metadata accepts bytes or text")
        result.update(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        try:
            raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            result.update(valid_utf8=False, error_type=type(exc).__name__, encoding=exc.encoding,
                          reason=exc.reason, start=exc.start, end=exc.end)
    if error is not None:
        result["error_type"] = type(error).__name__
        if isinstance(error, UnicodeError):
            result.update(encoding=getattr(error, "encoding", "utf-8"), reason=str(error.reason),
                          start=getattr(error, "start", None), end=getattr(error, "end", None))
            try:
                source = error.object.encode("utf-8") if isinstance(error.object, str) else bytes(error.object)
                result["object_sha256"] = hashlib.sha256(source).hexdigest()
            except Exception:
                result["object_sha256"] = None
        else:
            result["message"] = redact(str(error))[:500]
    return result


def normalize_tool_execution(execution: Mapping[str, Any] | None) -> dict[str, Any]:
    """Normalize a provider/tool terminal receipt; nonzero always means partial."""
    value = dict(execution or {})
    exit_code = value.get("exit_code", 0)
    if type(exit_code) is not int or not 0 <= exit_code <= 255:
        raise EngineError("discovery_exit", "Tool exit_code must be an integer in 0..255")
    error = value.get("error")
    stderr = value.get("stderr", b"")
    stdout = value.get("stdout", b"")
    stderr_meta = utf8_error_metadata(data=stderr) if isinstance(stderr, (bytes, str)) else {"valid_utf8": False}
    stdout_meta = utf8_error_metadata(data=stdout) if isinstance(stdout, (bytes, str)) else {"valid_utf8": False}
    if error is not None:
        error_metadata = utf8_error_metadata(error)
        error_metadata.pop("valid_utf8", None)
        stderr_meta.update(error_metadata)
    output = value.get("output") or {}
    if not isinstance(output, Mapping):
        raise EngineError("discovery_output", "Tool output metadata must be an object")
    output_view = {
        "present": output.get("present") is True,
        "complete": output.get("complete") is True,
        "path": output.get("path"),
        "sha256": output.get("sha256"),
    }
    if "data" in output:
        data = output["data"]
        if not isinstance(data, bytes):
            raise EngineError("discovery_output", "Inline output data must be bytes; no filesystem scan is performed")
        actual = hashlib.sha256(data).hexdigest()
        output_view.update(bytes=len(data), actual_sha256=actual,
                           integrity_valid=output.get("sha256") == actual if output.get("sha256") else None)
        output_view.pop("data", None)
    failed_stage = value.get("failed_stage")
    return {
        "exit_code": exit_code, "terminal": True,
        "partial": exit_code != 0 or failed_stage is not None or not stderr_meta["valid_utf8"]
            or not stdout_meta["valid_utf8"] or output_view.get("integrity_valid") is False
            or output_view["present"] and not output_view["complete"],
        "failed_stage": failed_stage,
        "stdout": stdout_meta, "stderr": stderr_meta,
        "output": output_view,
        "recoverable_output_path": output.get("path") if output.get("present") else None,
        "metadata_encoding": "utf-8",
    }


def _entry(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 1024 or any(ord(c) < 33 for c in value):
        raise EngineError("discovery_wordlist", "Directory entries must be bounded relative URL paths")
    entry = value if value.startswith("/") else "/" + value
    decoded = entry
    for _ in range(3):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    if any(character in decoded for character in ("\\", "?", "#")) \
            or any(part in {".", "..", ""} for part in decoded.split("/")[1:]):
        raise EngineError("discovery_wordlist", "Ambiguous, absolute-query or traversal directory entries are rejected")
    return entry


@dataclass(frozen=True)
class DiscoveryRequest:
    method: str
    path: str
    url: str
    purpose: str

    @property
    def key(self) -> str:
        return self.method + " " + self.path

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "method": self.method, "path": self.path,
                "url": self.url, "purpose": self.purpose}


@dataclass(frozen=True)
class DirectoryDiscoveryPlan:
    base_url: str
    entries: tuple[str, ...]
    methods: tuple[str, ...]
    catch_all_path: str
    requests: tuple[DiscoveryRequest, ...]
    provider_context: Mapping[str, Any]
    wordlist_sha256: str
    plan_id: str
    created_at: str

    def preview(self) -> dict[str, Any]:
        return {
            "schema": DISCOVERY_SCHEMA, "mode": "preview", "plan_id": self.plan_id,
            "base_url": self.base_url, "entries": list(self.entries), "methods": list(self.methods),
            "catch_all_path": self.catch_all_path, "wordlist_sha256": self.wordlist_sha256,
            "request_count": len(self.requests), "requests": [item.to_dict() for item in self.requests],
            "budget": {
                "requests": self.provider_context["request_count"],
                "bytes": self.provider_context["byte_count"],
                "rate_per_second": self.provider_context["rate_per_second"],
                "concurrency": self.provider_context["concurrency"],
                "duration_seconds": self.provider_context["duration_seconds"],
            },
            "provider_context": redact(self.provider_context), "created_at": self.created_at,
            "executed": False, "target_requests_sent": 0, "automatic_execution_allowed": False,
        }

    def apply(self, responses: Mapping[Any, Any], execution: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return apply_directory_discovery(self, responses, execution)


def plan_directory_discovery(
    base_url: str, entries: list[str] | tuple[str, ...], *, profile: ProviderProfile,
    scope: Any, exclude: Any = (), methods: tuple[str, ...] = ("GET",),
    namespace: str, instance: str, idempotency_key: str,
    live_schema: Mapping[str, Any] | None = None,
    arguments: Mapping[str, Any] | None = None,
    catch_all_path: str | None = None,
    rate_per_second: int = 10,
    concurrency: int = 1,
) -> DirectoryDiscoveryPlan:
    """Freeze a bounded GET/HEAD plan; no provider or target call is made."""
    if not isinstance(entries, (list, tuple)):
        raise EngineError("discovery_wordlist", "Directory entries must be an array")
    normalized_entries = tuple(dict.fromkeys(_entry(item) for item in entries))
    if len(normalized_entries) != len(entries):
        raise EngineError("discovery_wordlist", "Duplicate normalized wordlist entries are rejected")
    if not isinstance(methods, tuple) or not methods \
            or any(method not in {"GET", "HEAD"} for method in methods) or len(set(methods)) != len(methods):
        raise EngineError("discovery_method", "Directory discovery permits distinct GET/HEAD methods only")
    scope_config = dict(scope) if isinstance(scope, Mapping) else {
        "scope": scope, "exclude": list(exclude or ()),
    }
    if isinstance(scope, Mapping) and exclude:
        raise EngineError("provider_scope", "Pass exclude either in scope config or separately, not both")
    normalized_base = require_scope(scope_config, base_url)
    if urlsplit(normalized_base).query:
        raise EngineError("discovery_base", "Directory discovery base URL must not contain a query")
    wordlist_sha = _digest(list(normalized_entries))
    catch_all = _entry(catch_all_path or "/__awa_catch_all_" + token_hex(16) + "__")
    if catch_all in normalized_entries:
        raise EngineError("discovery_catch_all", "Catch-all control must not be a dictionary entry")
    base = normalized_base.rstrip("/")
    requests = tuple(
        DiscoveryRequest(method, path, require_scope(scope_config, base + path),
                         "catch_all" if path == catch_all else "wordlist")
        for path in (catch_all, *normalized_entries) for method in methods
    )
    expected_count = (len(normalized_entries) + 1) * len(methods)
    default_arguments = {
        "url": normalized_base, "entries": list(normalized_entries), "methods": list(methods),
        "catch_all_path": catch_all, "follow_redirects": False,
    }
    tool_arguments = dict(arguments) if arguments is not None else deepcopy(default_arguments)
    for key, expected in default_arguments.items():
        if key in tool_arguments and canonical(tool_arguments[key]) != canonical(expected):
            raise EngineError("discovery_plan_binding", f"Provider argument {key} differs from the frozen discovery plan")
        tool_arguments[key] = deepcopy(expected)
    context = profile.preflight(
        url=normalized_base, scope=scope_config, method=methods[0],
        arguments=tool_arguments,
        live_schema=live_schema, namespace=namespace, instance=instance,
        idempotency_key=idempotency_key, request_count=expected_count,
        byte_count=profile.request_budget.max_bytes,
        wordlist_entries=len(normalized_entries), concurrency=concurrency,
        rate_per_second=rate_per_second,
        duration_seconds=max(1, (expected_count + rate_per_second - 1) // rate_per_second)
        if type(rate_per_second) is int and rate_per_second > 0 else 1,
    )
    material = {
        "base_url": normalized_base, "entries": list(normalized_entries), "methods": list(methods),
        "catch_all_path": catch_all, "request_signature": context["request_signature"],
        "wordlist_sha256": wordlist_sha,
    }
    return DirectoryDiscoveryPlan(
        normalized_base, normalized_entries, methods, catch_all, requests, context,
        wordlist_sha, "DP-" + _digest(material)[:24], now(),
    )


def _response(responses: Mapping[Any, Any], request: DiscoveryRequest) -> Mapping[str, Any] | None:
    value = responses.get(request.key)
    if value is None:
        value = responses.get((request.method, request.path))
    if value is None:
        value = responses.get(request.url)
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise EngineError("discovery_response", "Each saved/mock response must be an object")
    return value


def _body_text(body: bytes) -> tuple[str | None, dict[str, Any] | None]:
    try:
        return body.decode("utf-8", errors="strict"), None
    except UnicodeDecodeError:
        return None, utf8_error_metadata(data=body)


def _normalized_body(text: str | None) -> str | None:
    if text is None:
        return None
    # Remove rendering-only whitespace and bounded nonce/csp token variations;
    # retain markup and visible words so arbitrary dissimilar pages do not merge.
    value = re.sub(r"(?i)(nonce=[\"'])[a-zA-Z0-9+/=_-]+([\"'])", r"\1<nonce>\2", text)
    value = re.sub(r"\s+", " ", value).strip()
    return value[:65536]


def _similarity(baseline: str | None, candidate: str | None) -> float | None:
    if baseline is None or candidate is None:
        return None
    if baseline == candidate:
        return 1.0
    return round(SequenceMatcher(None, baseline, candidate, autojunk=False).ratio(), 6)


def apply_directory_discovery(plan: DirectoryDiscoveryPlan, responses: Mapping[Any, Any],
                              execution: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Classify saved responses into source candidates, fallback clusters and failures."""
    if not isinstance(plan, DirectoryDiscoveryPlan) or not isinstance(responses, Mapping):
        raise EngineError("discovery_apply", "A frozen plan and saved response mapping are required")
    tool = normalize_tool_execution(execution)
    records: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    baselines: dict[str, dict[str, Any]] = {}
    for request in plan.requests:
        response = _response(responses, request)
        if response is None:
            failure = {"code": "response_missing", "stage": "collect", "key": request.key,
                       "path": request.path, "method": request.method}
            failures.append(failure)
            records.append({"request": request.to_dict(), "classification": "failed", "failure": failure})
            continue
        error = response.get("error")
        if error is not None:
            failure = {"code": "response_error", "stage": "collect", "key": request.key,
                       "path": request.path, "method": request.method,
                       "error_type": type(error).__name__ if isinstance(error, BaseException) else str(error)[:100]}
            failures.append(failure)
            records.append({"request": request.to_dict(), "classification": "failed", "failure": failure})
            continue
        status = response.get("status")
        body = response.get("body", b"")
        if isinstance(body, str):
            body = body.encode("utf-8", errors="strict")
        if type(status) is not int or not 100 <= status <= 599 or not isinstance(body, bytes):
            failure = {"code": "response_invalid", "stage": "parse", "key": request.key,
                       "path": request.path, "method": request.method}
            failures.append(failure)
            records.append({"request": request.to_dict(), "classification": "failed", "failure": failure})
            continue
        headers = response.get("headers", {})
        content_type = headers.get("content-type", headers.get("Content-Type", "")) if isinstance(headers, Mapping) else ""
        text, encoding_error = _body_text(body)
        normalized = _normalized_body(text)
        record = {
            "request": request.to_dict(), "status": status,
            "body_bytes": len(body), "body_sha256": hashlib.sha256(body).hexdigest(),
            "normalized_sha256": hashlib.sha256(normalized.encode("utf-8")).hexdigest() if normalized is not None else None,
            "content_type": str(content_type)[:200], "text": normalized,
            "encoding_error": encoding_error, "response": response,
        }
        records.append(record)
        if request.purpose == "catch_all":
            baselines[request.method] = record
    candidates: list[dict[str, Any]] = []
    clusters: dict[tuple[Any, ...], dict[str, Any]] = {}
    observed_bytes = sum(int(record.get("body_bytes", 0)) for record in records)
    if observed_bytes > plan.provider_context["byte_count"]:
        failures.append({
            "code": "response_byte_budget_exceeded", "stage": "integrity",
            "observed_bytes": observed_bytes, "byte_budget": plan.provider_context["byte_count"],
        })
    for record in records:
        request = record["request"]
        if record.get("classification") == "failed":
            continue
        if request["purpose"] == "catch_all":
            classification = "catch_all_control"
            similarity = 1.0
        else:
            baseline = baselines.get(request["method"])
            if baseline is None:
                classification, similarity = "unclassified_missing_catch_all", None
            else:
                similarity = _similarity(baseline.get("text"), record.get("text"))
                same_status = baseline["status"] == record["status"]
                same_body = baseline.get("normalized_sha256") is not None \
                    and baseline.get("normalized_sha256") == record.get("normalized_sha256")
                html = "html" in baseline.get("content_type", "").lower() and "html" in record["content_type"].lower()
                if same_status and same_body:
                    classification = "spa_fallback" if html else "catch_all"
                elif same_status and html and similarity is not None and similarity >= 0.92:
                    classification = "spa_fallback"
                elif record["status"] == 404:
                    classification = "not_found_observed"
                elif record["status"] in {401, 403}:
                    classification = "access_controlled"
                elif 300 <= record["status"] <= 399:
                    classification = "redirect_not_followed"
                elif 200 <= record["status"] <= 299:
                    classification = "candidate"
                else:
                    classification = "other_response"
        record["classification"] = classification
        record["similarity_to_catch_all"] = similarity
        cluster_key = (classification, record.get("status"), record.get("normalized_sha256")
                       if classification not in {"spa_fallback", "catch_all"} else "catch-all-cluster")
        cluster = clusters.setdefault(cluster_key, {
            "cluster_id": "DC-" + _digest(cluster_key)[:16], "classification": classification,
            "status": record.get("status"), "count": 0, "keys": [],
        })
        cluster["count"] += 1
        cluster["keys"].append(request["key"])
        if classification in {"candidate", "access_controlled", "redirect_not_followed", "unclassified_missing_catch_all"}:
            candidates.append({
                "kind": "directory_source_candidate", "url": request["url"], "method": request["method"],
                "path": request["path"], "classification": classification, "http_status": record.get("status"),
                "body_sha256": record.get("body_sha256"), "similarity_to_catch_all": similarity,
                "status": "unverified", "verification_level": "discovery_observation",
                "requestable": False, "execution_supported": False, "usable_for_confirmation": False,
                "independent_evidence_required": True,
                "source": {"plan_id": plan.plan_id, "request_key": request["key"],
                           "request_signature": plan.provider_context["request_signature"]},
            })
        if record.get("encoding_error"):
            failures.append({"code": "response_utf8_decode_failed", "stage": "parse", "key": request["key"],
                             "path": request["path"], "method": request["method"],
                             "metadata": record["encoding_error"]})
    if tool["exit_code"] != 0:
        failures.append({"code": "provider_nonzero_exit", "stage": tool.get("failed_stage") or "terminal",
                         "exit_code": tool["exit_code"], "stderr": tool["stderr"],
                         "recoverable_output_path": tool.get("recoverable_output_path")})
    complete = tool["exit_code"] == 0 and not tool["partial"] and not failures \
        and len(records) == len(plan.requests) and all("failure" not in row for row in records)
    return {
        "schema": DISCOVERY_SCHEMA, "mode": "apply", "plan_id": plan.plan_id,
        "status": "complete" if complete else "partial", "results_complete": complete,
        "wordlist_sha256": plan.wordlist_sha256, "expected_count": len(plan.requests),
        "observed_count": len(records) - sum(1 for row in records if row.get("classification") == "failed"),
        "failure_count": len(failures), "failures": failures,
        "observed_bytes": observed_bytes, "byte_budget": plan.provider_context["byte_count"],
        "rate_per_second": plan.provider_context["rate_per_second"],
        "concurrency": plan.provider_context["concurrency"],
        "catch_all_controls": [key for key in baselines], "clusters": list(clusters.values()),
        "candidates": candidates, "records": [{key: value for key, value in row.items() if key not in {"text", "response"}}
                                               for row in records],
        "execution": tool, "exit_code": tool["exit_code"],
        "target_requests_sent": 0, "executed_by_this_module": False,
        "trust": "saved_or_mock_provider_observations", "usable_for_confirmation": False,
        "absence_claim_allowed": False, "automatic_execution_allowed": False,
        "metadata_encoding": "utf-8",
    }


# Concise aliases for integrations that call this capability content discovery.
ContentDiscoveryPlan = DirectoryDiscoveryPlan
plan_content_discovery = plan_directory_discovery
apply_content_discovery = apply_directory_discovery


__all__ = [
    "ContentDiscoveryPlan", "DirectoryDiscoveryPlan", "DiscoveryRequest", "DISCOVERY_SCHEMA",
    "FORBIDDEN_SYSTEM_MUTATIONS", "ManagedTransport", "PreparedTransportRequest", "RouteBinding",
    "TRANSPORT_SCHEMA", "TransportRequest", "apply_content_discovery", "apply_directory_discovery",
    "forbid_system_mutation", "normalize_tool_execution", "plan_content_discovery",
    "plan_directory_discovery", "request_signature", "utf8_error_metadata",
]
