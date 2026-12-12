"""Check exact public report bytes for credential and personal-data canaries."""
from __future__ import annotations

import json
import re
from xml.etree import ElementTree

from .store import EngineError


PRIVACY_RULE_VERSION = "awa-report-privacy/v2"
_LABELS = (
    "authorization", "proxy authorization", "cookie", "set cookie", "password", "passwd", "pwd",
    "secret", "client secret", "token", "access token", "refresh token", "id token", "session token",
    "auth token", "api key", "x api key", "private key", "credential", "credentials",
    "full name", "real name", "first name", "last name", "phone", "mobile", "mobile phone", "telephone", "phone number", "email", "e mail",
    "id card", "employee id", "employee number", "student id", "student number",
    "姓名", "真实姓名", "联系人", "手机号", "手机号码", "电话号码", "电话", "邮箱", "电子邮箱",
    "身份证号", "身份证号码", "证件号", "工号", "学号", "银行卡号", "密码", "令牌",
)


def _key(text):
    return re.sub(r"[\s_-]+", "", text.casefold())


_PRIVATE_FIELDS = frozenset(map(_key, _LABELS))
_LABEL_PATTERN = "|".join(re.escape(label).replace(r"\ ", r"[ _-]?") for label in sorted(_LABELS, key=len, reverse=True))
_AWA_SLOT = r"<AWA_[A-Z0-9_]{1,40}_(?:REPLACE|[0-9]{1,7})>"
_VALUE_BOUNDARY = r"(?=(?:['\"])?(?=$|[ \t]|[,，;；、。!?;\]\)}]|[.](?=[ \t]|$)))"
_ASSIGNMENT = re.compile(
    r'''(?<![a-z0-9_])["']?(?P<key>''' + _LABEL_PATTERN + r''')["']?[ \t]*(?:[:=：]|为|\bis\b)[ \t]*'''
    r'''(?P<value>''' + _AWA_SLOT + _VALUE_BOUNDARY
    + r'''|"[^"\r\n]*"''' + _VALUE_BOUNDARY
    + r'''|'[^'\r\n]*'(?=[ \t]|$|\Z)'''
    + r'''|[^\r\n,，;；、。!?]+)''', re.I)
_COOKIE_LINE = re.compile(r"(?im)^[ \t]*(?:set-cookie|cookie)[ \t]*:[ \t]*(?P<value>[^\r\n]+)")
_TOKEN = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9.-])"
    r"|(?<![A-Za-z0-9])(?:1[3-9][0-9]{9}|[0-9]{17}[0-9Xx])(?![A-Za-z0-9])"
    r"|\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"
    r"|(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})(?![A-Za-z0-9_-])"
    r"|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")
_MASK = re.compile(
    _AWA_SLOT + r"|\[(?:(?:cookie|credential assignment|token) )?redacted\]"
    r"|\[已脱敏\]|\[content omitted: (?:nested encoding limit|binary content)\]|\[metadata depth limit\]"
    r"|[xX*•]+|[0-9]{0,3}\*{3,}[0-9]{0,4}|[\u3400-\u9fff]\*{1,3}")
_MARKDOWN_ESCAPE = re.compile(r"\\([<>_`*\[\]])")
_JSON_SLOT = re.compile(r'"' + _AWA_SLOT + r'"')
_ESCAPED_JSON = re.compile(
    r'(?P<quote>["\'])\\?(?P<slot>' + _AWA_SLOT + r')\\?(?P=quote)')
_STATUS_VALUES = frozenset({
    "absent", "available", "invalid", "missing", "present", "required", "unchanged", "valid",
})
_STATUS_SENTENCE = re.compile(
    r"(?<![a-z0-9_])credential[ \t]+is[ \t]+"
    r"(?P<value>" + "|".join(sorted(_STATUS_VALUES)) + r")(?=[.!?;](?:\s|$)|\s*$)[.!?;]?", re.I)


def _masked(value, key):
    if value is None or isinstance(value, bool):
        return True
    if not isinstance(value, str):
        return False
    text = _MARKDOWN_ESCAPE.sub(r"\1", value).strip().strip("`\"'").strip().rstrip(".,;。；")
    text = re.sub(r"\\+(?=[<>{}])", "", text).replace("\\_", "_")
    text = text.strip("`\"'\\").rstrip(".,;。；")
    text = text.removesuffix("}").strip("`\"'\\")
    text = _JSON_SLOT.sub(lambda match: match[0][1:-1], text)
    text = text.replace("\\_", "_")
    if key in {"authorization", "proxyauthorization"}:
        text = re.sub(r"^(?:basic|bearer)[ \t]+", "", text, flags=re.I)
    if not text or text.casefold() in {"redacted", "null", "none", "unknown", "unavailable", "not provided", "未提供", "不可观测"}:
        return True
    if _MASK.fullmatch(text):
        return True
    if key in {"cookie", "setcookie"}:
        parts = [part.strip().partition("=") for part in text.split(";")]
        return all(sep and _MASK.fullmatch(item) for _, sep, item in parts)
    return False


def _normalized_value(value):
    text = _MARKDOWN_ESCAPE.sub(r"\1", value)
    text = _ESCAPED_JSON.sub(lambda match: match["slot"], text)
    return text.strip().strip("`\"'\\").strip().rstrip(".,;:{}[]。；")


def _field_matches(text, *, allow_status_sentences=False):
    status_spans = ([(match.start(), match.end()) for match in _STATUS_SENTENCE.finditer(text)]
                    if allow_status_sentences else [])
    matches = 0
    for match in _ASSIGNMENT.finditer(text):
        if any(start == match.start() and match.end() <= end for start, end in status_spans):
            continue
        matches += not _masked(_normalized_value(match["value"]), _key(match["key"]))
    return matches


def _text_matches(text, *, allow_status_sentences=False):
    return (sum(1 for _ in _TOKEN.finditer(text))
            + _field_matches(text, allow_status_sentences=allow_status_sentences)
            + sum(not _masked(m["value"], "cookie") for m in _COOKIE_LINE.finditer(text)))


def _table_matches(text):
    previous = []
    private_columns = {}
    matches = 0
    for line in text.splitlines():
        if "|" not in line:
            previous, private_columns = [], {}
            continue
        cells = [cell.strip().strip("`") for cell in line.strip().strip("|").split("|")]
        if previous and len(cells) == len(previous) and all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            private_columns = {i: _key(cell) for i, cell in enumerate(previous) if _key(cell) in _PRIVATE_FIELDS}
        else:
            for pos, key in private_columns.items():
                if pos < len(cells) and not _masked(cells[pos], key):
                    matches += 1
            if len(cells) >= 2 and _key(cells[0]) in _PRIVATE_FIELDS and _key(cells[1]) not in _PRIVATE_FIELDS:
                # A vertical table can also use the first column as the field label.
                if previous and not _masked(cells[1], _key(cells[0])):
                    matches += 1
        previous = cells
    return matches


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise EngineError("report_material", "Report JSON contains duplicate keys")
    return result


def _json_matches(value, depth=0):
    if depth > 48:
        raise EngineError("report_material", "Report JSON exceeds the privacy inspection depth")
    if isinstance(value, dict):
        count = 0
        for key, item in value.items():
            field = _key(key)
            if field in _PRIVATE_FIELDS and not _masked(item, field):
                count += 1
            count += _text_matches(key) + _json_matches(item, depth + 1)
        return count
    if isinstance(value, list):
        return sum(_json_matches(item, depth + 1) for item in value)
    if isinstance(value, str):
        text = value.strip()
        if text.startswith(("{", "[")):
            try:
                nested = json.loads(text, object_pairs_hook=_unique_object)
            except json.JSONDecodeError:
                pass
            else:
                return _json_matches(nested, depth + 1)
        return _text_matches(value, allow_status_sentences=True)
    if type(value) is int:
        return int(_TOKEN.fullmatch(str(value)) is not None)
    return 0


def _structured_body(text, *, xml=False):
    body = text.lstrip()
    if body.startswith(("{", "[")):
        try:
            data = json.loads(body, object_pairs_hook=_unique_object)
        except json.JSONDecodeError:
            return 0
        return _json_matches(data)
    if not xml:
        return 0
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", body, re.I):
        raise EngineError("report_material", "Public XML attachments cannot contain document type declarations")
    try:
        root = ElementTree.fromstring(body)
    except ElementTree.ParseError:
        # Redacted HTTP templates can contain literal <AWA_...> slots in text
        # or attributes. Escape only those exact placeholders for inspection.
        template = re.sub(_AWA_SLOT, lambda match: "&lt;" + match[0][1:-1] + "&gt;", body)
        try:
            root = ElementTree.fromstring(template)
        except ElementTree.ParseError:
            raise EngineError("report_material", "Public XML could not be inspected") from None
    matches = 0
    for node in root.iter():
        key = _key(node.tag.rsplit("}", 1)[-1])
        if key in _PRIVATE_FIELDS and (len(node) or not _masked(node.text, key)):
            matches += 1
        matches += _text_matches(node.text or "") + _text_matches(node.tail or "")
        for name, item in node.attrib.items():
            field = _key(name.rsplit("}", 1)[-1])
            matches += int(field in _PRIVATE_FIELDS and not _masked(item, field)) + _text_matches(item)
    return matches


def scan_report_material(files, manifest_bytes=None):
    """Scan each complete member and optional manifest before staging or paging."""
    if not isinstance(files, dict):
        raise EngineError("report_material", "Report privacy inspection requires a file map")
    material = files.items() if manifest_bytes is None else (*files.items(), ("manifest.json", manifest_bytes))
    matches = 0
    for relative, data in material:
        if not isinstance(relative, str) or not isinstance(data, bytes):
            raise EngineError("report_material", "Report material requires a name and exact bytes")
        try:
            text = data.decode("utf-8-sig")
            name = relative.casefold()
            if name.endswith(".json"):
                matches += _json_matches(json.loads(text, object_pairs_hook=_unique_object))
            else:
                allow_status_sentences = name.endswith((".md", ".markdown"))
                matches += _text_matches(text, allow_status_sentences=allow_status_sentences)
                if name.endswith((".md", ".markdown")):
                    matches += _table_matches(text)
                elif name.endswith(".http"):
                    parts = re.split(r"\r?\n\r?\n", text, maxsplit=1)
                    if len(parts) == 2 and parts[1].strip():
                        is_xml = re.search(r"(?im)^content-type\s*:[^\r\n]*(?:/|\+)xml\b", parts[0])
                        matches += _structured_body(parts[1], xml=bool(is_xml))
                elif name.endswith((".body", ".xml")):
                    matches += _structured_body(text, xml=name.endswith(".xml"))
        except UnicodeError:
            raise EngineError("artifact_unreadable", "Public report files require UTF-8 text") from None
        except (ValueError, RecursionError) as exc:
            if isinstance(exc, EngineError):
                raise
            raise EngineError("report_material", "Report JSON could not be inspected") from None
    if matches:
        raise EngineError("report_privacy", "Public report material contains personal data or credentials",
                          {"blocked": True, "matches": matches, "requests_sent": 0, "requests_replayed": 0})
    return {"ok": True, "status": "passed", "privacy_rule_version": PRIVACY_RULE_VERSION,
            "files_scanned": len(files) + int(manifest_bytes is not None), "matches": 0, "requests_sent": 0}
