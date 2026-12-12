"""Explicit URL scope and request identity; redirects are never followed."""
from urllib.parse import urlsplit, urlunsplit, unquote
import re
from .store import EngineError


def normalize_url(value):
    if not isinstance(value, str) or not value or any(ord(c) < 33 for c in value) or "\\" in value:
        raise EngineError("url", "URL must be an absolute HTTP(S) URL without controls")
    try:
        u = urlsplit(value)
        if u.scheme.lower() not in {"http", "https"} or not u.hostname or u.username is not None or u.password is not None or u.fragment:
            raise ValueError()
        host = u.hostname.encode("idna").decode("ascii").lower()
        port = u.port or (443 if u.scheme.lower() == "https" else 80)
        authority = ("[" + host + "]" if ":" in host else host) + (":" + str(port) if port != (443 if u.scheme.lower() == "https" else 80) else "")
        path = u.path or "/"
        # Refuse alternate path encodings that make scope comparison ambiguous.
        decoded = path
        for _ in range(3):
            new = unquote(decoded)
            if new == decoded:
                break
            decoded = new
        if "\\" in decoded or any(p in {".", ".."} for p in decoded.split("/")) or "//" in decoded:
            raise ValueError()
        if any(ord(c) < 32 for c in decoded):
            raise ValueError()
        return urlunsplit((u.scheme.lower(), authority, path, u.query, ""))
    except (ValueError, UnicodeError) as exc:
        raise EngineError("url", "Invalid or ambiguous HTTP(S) URL") from exc


def origin(url):
    p = urlsplit(normalize_url(url))
    return p.scheme + "://" + p.netloc


def _matches(rule, url):
    r, u = urlsplit(normalize_url(rule)), urlsplit(normalize_url(url))
    if (r.scheme, r.netloc) != (u.scheme, u.netloc):
        return False
    root = unquote(r.path).rstrip("/")
    path = unquote(u.path)
    if root and path != root and not path.startswith(root + "/"):
        return False
    return not r.query or r.query == u.query


def validate_config(config):
    try:
        target = normalize_url(config["target"])
    except EngineError as exc:
        raise EngineError(exc.code, "Invalid project target URL", {"field": "target"}) from exc
    scope = [target] if config.get("scope") is None else config["scope"]
    exclude = config.get("exclude", [])
    for field, rules in (("scope", scope), ("exclude", exclude)):
        if not isinstance(rules, list) or (field == "scope" and not rules):
            raise EngineError("scope", f"{field} requires an array of URL prefixes; scope must be nonempty", {"field": field})
        for index, rule in enumerate(rules):
            try:
                normalize_url(rule)
            except EngineError as exc:
                position = f"{field}[{index}]"
                raise EngineError(exc.code, f"Invalid HTTP(S) URL prefix in {position}", {"field": position}) from exc
    if not any(_matches(rule, target) for rule in scope) or any(_matches(rule, target) for rule in exclude):
        raise EngineError("scope", "Target is outside configured scope")
    if "assessment_model" in config and config["assessment_model"] not in {"v1", "v2"}:
        raise EngineError("assessment_model", "assessment_model must be v1 or v2",
                          {"field": "assessment_model"})
    return {**config, "target": target, "scope": scope, "exclude": exclude}


def require_scope(config, url):
    url = normalize_url(url)
    if not any(_matches(rule, url) for rule in config.get("scope", [])) or any(_matches(rule, url) for rule in config.get("exclude", [])):
        raise EngineError("out_of_scope", "Request URL is outside the configured project scope")
    return url


def bind_operation(operation, url, method):
    normalized = normalize_url(url)
    a, b = urlsplit(operation["url"]), urlsplit(normalized)
    if (a.scheme, a.netloc, operation["method"]) != (b.scheme, b.netloc, method.upper()):
        raise EngineError("operation_binding", "Request does not match operation origin/method")
    names = re.findall(r"\{([A-Za-z_][\w-]*)\}", a.path)
    if len(set(names)) != len(names):
        raise EngineError("operation_binding", "Path resource placeholders must have unique names")
    expression = re.escape(a.path)
    for name in names:
        expression = expression.replace(re.escape("{" + name + "}"), r"([^/]+)", 1)
    match = re.fullmatch(expression, b.path)
    if not match:
        raise EngineError("operation_binding", "Request path does not match the operation")
    return dict(zip(names, [unquote(x) for x in match.groups()]))
