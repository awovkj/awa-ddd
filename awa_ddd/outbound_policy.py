"""Conservative outbound policy for host shell/PTC preflight.

The DSH host does not expose a stable process-execution interception hook in this
workspace.  This module is therefore a reusable, side-effect-free classifier:
callers may run it before spawning a shell, and reports must show the coverage
gap when no host hook is installed.  It never executes a command, resolves DNS,
or mutates hosts/proxy settings.

The classifier intentionally fails closed on encoded/indirect execution it
cannot statically prove.  Local file inspection remains allowed.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .scope import normalize_url


NETWORK_COMMANDS = {
    "curl", "curl.exe", "wget", "wget.exe", "invoke-webrequest", "invoke-restmethod",
    "iwr", "irm", "http", "https", "nc", "ncat", "netcat", "telnet", "ssh", "scp",
    "sftp", "ftp", "socat", "nmap", "masscan", "sqlmap", "nikto", "ffuf", "gobuster",
    "dirb", "feroxbuster", "subfinder", "httpx", "whatweb", "gau", "amass", "dig",
    "nslookup", "host", "openssl", "tscanplus",
}
PYTHON_NETWORK_MODULES = {
    "requests", "httpx", "aiohttp", "urllib", "urllib3", "http.client", "socket",
    "ftplib", "smtplib", "telnetlib", "paramiko", "websocket", "websockets",
}
NODE_NETWORK_MODULES = {"http", "https", "net", "tls", "dns", "undici", "axios", "node-fetch"}
SHELLS = {"powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe", "bash",
          "sh", "zsh", "wsl", "wsl.exe"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
URL_RE = re.compile(r"https?://[^\s'\"<>`]+", re.IGNORECASE)
METHOD_RE = re.compile(r"(?:(?:--request|-X)\s+(?:POST|PUT|PATCH|DELETE)|(?:-Method\s+(?:POST|PUT|PATCH|DELETE)))\b", re.IGNORECASE)
POWERSHELL_METHOD_RE = re.compile(r"-Method\s+(?:POST|PUT|PATCH|DELETE)\b", re.IGNORECASE)
PYTHON_HTTP_RE = re.compile(r"\b(requests|httpx|urllib|aiohttp)\b[^\n]{0,400}?\b(post|put|patch|delete)\s*\(", re.IGNORECASE)
NODE_HTTP_RE = re.compile(r"\b(?:fetch|axios\.(?:post|put|patch|delete))\s*\(", re.IGNORECASE)
HOSTS_MUTATION_RE = re.compile(
    r"(?:/etc/hosts|system32\\drivers\\etc\\hosts|Set-Content[^\n]{0,120}hosts|"
    r"Add-Content[^\n]{0,120}hosts|Out-File[^\n]{0,120}hosts|netsh\s+winhttp|"
    r"route\s+(?:add|delete)|ip\s+route\s+(?:add|del)|netsh\s+interface)",
    re.IGNORECASE)
PROXY_MUTATION_RE = re.compile(
    r"(?:netsh\s+winhttp\s+set\s+proxy|setx?\s+(?:HTTP|HTTPS|ALL)_PROXY|"
    r"export\s+(?:HTTP|HTTPS|ALL)_PROXY|Set-ItemProperty[^\n]{0,120}ProxyServer)",
    re.IGNORECASE)
ENCODED_RE = re.compile(r"(?:-|/)(?:e|enc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
BASE64_BLOB_RE = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")


@dataclass
class Decision:
    decision: str
    reasons: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    normalized: list[str] = field(default_factory=list)
    write_intent: bool = False
    network_intent: bool = False
    host_guard: str = "not_installed"
    requests_sent: int = 0

    def public(self):
        return {
            "decision": self.decision,
            "reasons": list(self.reasons),
            "urls": list(self.urls),
            "normalized": list(self.normalized),
            "write_intent": self.write_intent,
            "network_intent": self.network_intent,
            "host_guard": self.host_guard,
            "requests_sent": self.requests_sent,
            "coverage_gap": ("host_shell_guard_unavailable" if self.host_guard != "installed" else None),
        }


def _words(command):
    if isinstance(command, str):
        try:
            return shlex.split(command, posix=False)
        except ValueError:
            return command.split()
    if isinstance(command, (list, tuple)) and all(isinstance(item, str) for item in command):
        return list(command)
    raise ValueError("command must be a string or an array of strings")


def _decode_encoded(words):
    decoded = []
    for index, word in enumerate(words[:-1]):
        if word.lower() in {"-encodedcommand", "-enc", "-e", "/encodedcommand"}:
            try:
                raw = base64.b64decode(words[index + 1], validate=True)
                text = raw.decode("utf-16-le", errors="strict")
            except (binascii.Error, UnicodeError, ValueError):
                continue
            decoded.append(text)
    return decoded


def _urls(text):
    urls = []
    for match in URL_RE.findall(text):
        value = match.rstrip(".,;)]}")
        if value not in urls:
            urls.append(value)
    return urls


def _in_scope(url, scope, exclude):
    normalized = normalize_url(url)
    if any(normalized == rule or normalized.startswith(rule.rstrip("/") + "/") for rule in exclude or []):
        return False
    return any(normalized == rule or normalized.startswith(rule.rstrip("/") + "/") for rule in scope or [])


def _looks_like_python(words):
    return any(re.search(r"(?:^|[\\/])python(?:\d+(?:\.\d+)*)?(?:\.exe)?$", word, re.IGNORECASE)
               for word in words[:2])


def _looks_like_node(words):
    return any(re.search(r"(?:^|[\\/])node(?:\.exe)?$", word, re.IGNORECASE) for word in words[:2])


def evaluate_command(command, *, scope, exclude=(), allow_mutation=False, host_guard="not_installed"):
    """Classify one shell/PTC command before dispatch.

    ``decision`` is ``allow``, ``block`` or ``review``.  A review decision means
    the caller must use a managed provider; it is never permission to send.
    """
    words = _words(command)
    text = command if isinstance(command, str) else " ".join(words)
    reasons = []
    write_intent = bool(METHOD_RE.search(text) or POWERSHELL_METHOD_RE.search(text)
                        or PYTHON_HTTP_RE.search(text) or NODE_HTTP_RE.search(text))
    if not allow_mutation and write_intent:
        reasons.append("write_method_denied")
    if HOSTS_MUTATION_RE.search(text):
        reasons.append("system_hosts_or_route_mutation_denied")
    if PROXY_MUTATION_RE.search(text):
        reasons.append("global_proxy_mutation_denied")
    decoded = _decode_encoded(words)
    if decoded:
        reasons.append("encoded_command_requires_managed_provider")
        for value in decoded:
            write_intent = write_intent or bool(METHOD_RE.search(value) or POWERSHELL_METHOD_RE.search(value)
                                                or PYTHON_HTTP_RE.search(value))
            if not allow_mutation and write_intent:
                reasons.append("encoded_write_denied")
    lower_words = [word.lower() for word in words]
    first = lower_words[0].rsplit("\\", 1)[-1] if lower_words else ""
    network = first in NETWORK_COMMANDS or first in SHELLS and any(
        word.lower().rsplit("\\", 1)[-1] in NETWORK_COMMANDS for word in words[1:3])
    if _looks_like_python(words):
        network = network or any(module in text for module in PYTHON_NETWORK_MODULES)
    if _looks_like_node(words):
        network = network or any(re.search(r"\b" + re.escape(module) + r"\b", text)
                                 for module in NODE_NETWORK_MODULES)
    if first in SHELLS and not network:
        network = bool(_urls(text))
    urls = _urls(text)
    for value in urls:
        try:
            if not _in_scope(value, scope, exclude):
                reasons.append("url_out_of_scope")
        except (ValueError, TypeError):
            reasons.append("url_unparseable")
    if first in {"nc", "ncat", "netcat", "telnet", "socat", "ssh", "scp", "sftp", "ftp"}:
        reasons.append("unmanaged_network_transport")
    if network and not urls:
        reasons.append("network_destination_not_statically_provable")
    if BASE64_BLOB_RE.search(text) and not decoded:
        reasons.append("opaque_encoded_payload_requires_review")
    if reasons:
        decision = "block" if any(reason.endswith("_denied") or reason in {
            "url_out_of_scope", "url_unparseable", "system_hosts_or_route_mutation_denied",
            "global_proxy_mutation_denied", "unmanaged_network_transport"} for reason in reasons) else "review"
    else:
        decision = "allow"
    return Decision(decision=decision, reasons=sorted(set(reasons)), urls=urls,
                    normalized=words, write_intent=write_intent, network_intent=network,
                    host_guard=host_guard, requests_sent=0)


def evaluate_url(url, *, scope, exclude=(), method="GET", host_guard="not_installed"):
    """Classify a single request target without sending it."""
    reasons = []
    try:
        if not _in_scope(url, scope, exclude):
            reasons.append("url_out_of_scope")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            reasons.append("url_unparseable")
        if parsed.username or parsed.password:
            reasons.append("credentials_in_url_denied")
    except (ValueError, TypeError):
        reasons.append("url_unparseable")
    write_intent = str(method).upper() in WRITE_METHODS
    return Decision(decision="block" if reasons else "allow", reasons=reasons,
                    urls=[url], normalized=[str(method).upper(), url],
                    write_intent=write_intent, network_intent=True,
                    host_guard=host_guard, requests_sent=0)


def host_egress_status():
    """Describe the installed host boundary independently of command history."""
    return {"host_guard": "not_installed", "coverage_gap": "host_shell_guard_unavailable",
            "out_of_band_requests": None, "catalog_verified": False}


def policy_document():
    """Stable public description for help and report coverage."""
    return {
        "schema": "awa-outbound-policy/v1",
        "network_commands": sorted(NETWORK_COMMANDS),
        "local_file_reads_allowed": True,
        "global_hosts_dns_proxy_mutation": "denied",
        "encoded_or_indirect_execution": "review_or_block",
        "host_hook": host_egress_status()["host_guard"],
        "coverage_note": "This classifier does not intercept an arbitrary host shell. Without a real host hook, reports must retain host_shell_guard_unavailable and cannot claim that every script-originated request was controlled.",
        "requests_sent": 0,
    }


def dumps(decision):
    return json.dumps(decision.public(), ensure_ascii=False, sort_keys=True)
