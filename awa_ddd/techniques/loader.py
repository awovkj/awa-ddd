"""Trusted bundled TechniquePack loader and conflict-detecting catalog."""
from __future__ import annotations

import copy
import json
import re
from importlib import resources

from ..domain.technique import (
    LOADABLE_LIFECYCLES,
    _fail,
    evidence_card,
    legacy_family_projections,
    legacy_projection,
    pack_metadata,
    validate_pack,
)

# This is an allowlist, not a directory scan.  Golden fixtures, arbitrary user
# paths, symlinks and accidentally dropped JSON files never become runtime code.
PACK_RESOURCES = (
    "web-core.json",
    "client-core.json",
    "protocol-gaps.json",
    "recon.json",
)
MAX_PACK_BYTES = 2 * 1024 * 1024
MAX_JSON_DEPTH = 32
RESOURCE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*\.json$")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail("Duplicate JSON object key: " + str(key), path=key,
                  code="source_snapshot_conflict")
        result[key] = value
    return result


def _constant(value):
    _fail("Non-finite JSON numbers are not valid TechniquePack data: " + value)


def _depth(node, current=0):
    if current > MAX_JSON_DEPTH:
        _fail("TechniquePack JSON exceeds its nesting budget")
    if isinstance(node, dict):
        for key, value in node.items():
            _depth(key, current + 1)
            _depth(value, current + 1)
    elif isinstance(node, list):
        for value in node:
            _depth(value, current + 1)


def parse_pack(data, *, loadable=True):
    """Parse UTF-8 JSON strictly, rejecting duplicate keys and digest drift."""
    if isinstance(data, bytes):
        if len(data) > MAX_PACK_BYTES:
            _fail("TechniquePack exceeds the 2 MiB resource budget")
        try:
            data = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            _fail("TechniquePack must be UTF-8: " + str(exc))
    if not isinstance(data, str):
        _fail("TechniquePack input must be UTF-8 bytes or a JSON string")
    try:
        encoded_size = len(data.encode("utf-8"))
    except UnicodeEncodeError as exc:
        _fail("TechniquePack must contain valid Unicode: " + str(exc))
    if encoded_size > MAX_PACK_BYTES:
        _fail("TechniquePack exceeds the 2 MiB resource budget")
    try:
        document = json.loads(data, object_pairs_hook=_pairs, parse_constant=_constant)
    except json.JSONDecodeError as exc:
        _fail("Invalid TechniquePack JSON: " + str(exc))
    _depth(document)
    return validate_pack(document, loadable=loadable)


loads_pack = parse_pack


def load_pack_document(document, *, loadable=True):
    """Validate an already parsed object without accepting a filesystem path."""
    return validate_pack(document, loadable=loadable)


def load_pack(source):
    """Load one allowlisted package resource or validate an in-memory document.

    Strings are resource names only.  Absolute paths, ``..``, slashes and
    external directories are rejected rather than resolved by the host OS.
    """
    if isinstance(source, dict):
        return load_pack_document(source)
    if isinstance(source, bytes):
        return parse_pack(source)
    if not isinstance(source, str) or not RESOURCE_NAME_RE.fullmatch(source) \
            or source not in PACK_RESOURCES:
        _fail("TechniquePack source is not an allowlisted bundled resource",
              path="resource", code="path_escape")
    resource = resources.files("awa_ddd.resources.techniques").joinpath(source)
    # Name/allowlist checks above happen before any resource read.  importlib
    # traversables work for both source checkouts and zipped wheel resources.
    return parse_pack(resource.read_bytes())


def load_packs(names=None):
    """Load reviewed/active bundled packs in a deterministic order."""
    if isinstance(names, str):
        _fail("TechniquePack resource names must be an array, not a single path",
              path="resources", code="path_escape")
    selected = PACK_RESOURCES if names is None else tuple(names)
    if len(set(selected)) != len(selected):
        _fail("Duplicate TechniquePack resource name", path="resources",
              code="source_snapshot_conflict")
    packs = [load_pack(name) for name in selected]
    # The catalog applies cross-pack identity and technique conflict checks.
    return TechniqueCatalog(packs, _load_default=False).packs


class TechniqueCatalog:
    """Immutable-by-convention catalog with defensive public projections."""

    def __init__(self, packs=None, *, _load_default=True):
        source = load_packs() if packs is None and _load_default else list(packs or [])
        self._packs = []
        self._by_pack = {}
        self._entries = {}
        for pack in source:
            pack = validate_pack(pack, loadable=True)
            pack_key = pack["pack_id"]
            version_key = (pack["pack_id"], pack["version"])
            existing = self._by_pack.get(version_key)
            if existing is not None:
                if existing["digest"] == pack["digest"]:
                    # Same canonical bytes imported through two logical names are
                    # reused, never counted as two packs or two techniques.
                    continue
                _fail("Conflicting content for TechniquePack " + pack["pack_id"]
                      + " version " + pack["version"], code="source_snapshot_conflict")
            if pack_key in {row["pack_id"]: row for row in self._packs}:
                _fail("A catalog cannot silently select between two versions of "
                      + pack_key, code="source_snapshot_conflict")
            for spec in pack["techniques"]:
                if spec["technique_id"] in self._entries:
                    _fail("Duplicate technique_id across packs: " + spec["technique_id"],
                          path=spec["technique_id"], code="source_snapshot_conflict")
            self._by_pack[version_key] = pack
            self._packs.append(pack)
            for spec in pack["techniques"]:
                self._entries[spec["technique_id"]] = {"pack": pack, "technique": spec}

    @property
    def packs(self):
        return copy.deepcopy(self._packs)

    @property
    def technique_ids(self):
        return tuple(sorted(self._entries))

    def __len__(self):
        return len(self._entries)

    def get(self, technique_id):
        entry = self._entries.get(technique_id)
        if entry is None:
            _fail("Unknown reviewed technique: " + str(technique_id), path="technique_hint")
        return copy.deepcopy(entry["technique"])

    def binding(self, technique_id):
        from ..domain.technique import technique_binding
        entry = self._entries.get(technique_id)
        if entry is None:
            _fail("Unknown reviewed technique: " + str(technique_id), path="technique_hint")
        return technique_binding(entry["pack"], entry["technique"])

    def entry(self, technique_id):
        entry = self._entries.get(technique_id)
        return copy.deepcopy(entry) if entry is not None else None

    def candidates(self, *, family, protocol=None, security_property=None):
        """Return reviewed family candidates for gradual planner migration."""
        rows = []
        for technique_id in sorted(self._entries):
            entry = self._entries[technique_id]
            spec = entry["technique"]
            if family is not None and spec["family"] != family:
                continue
            if protocol is not None and protocol not in spec["protocols"]:
                continue
            if security_property is not None and spec["security_property"] != security_property:
                continue
            rows.append(copy.deepcopy(entry))
        return rows

    def match(self, *, feature_kind=None, protocol=None, text="", family=None,
              security_property=None, technique_hint=None):
        """Return deterministic trigger matches without guessing unknown names."""
        if technique_hint is not None:
            entry = self._entries.get(technique_hint)
            if entry is None:
                return []
            if protocol is not None and protocol not in entry["technique"]["protocols"]:
                return []
            return [copy.deepcopy(entry)]
        matches = []
        keyword_matches = []
        lowered = str(text or "").lower()
        for technique_id in sorted(self._entries):
            entry = self._entries[technique_id]
            spec = entry["technique"]
            if family is not None and spec["family"] != family:
                continue
            if security_property is not None and spec["security_property"] != security_property:
                continue
            if protocol is not None and protocol not in spec["protocols"]:
                continue
            trigger = spec["trigger"]
            if feature_kind is not None and feature_kind in trigger["feature_kinds"]:
                matches.append(copy.deepcopy(entry))
                continue
            matched = False
            if lowered:
                matched = any(keyword.lower() in lowered for keyword in trigger.get("keywords", []))
            if not matched and lowered:
                matched = any(re.search(pattern, lowered, re.IGNORECASE)
                              for pattern in trigger.get("input_patterns", []))
            if matched:
                keyword_matches.append(copy.deepcopy(entry))
        # An exact feature-kind route outranks broad keyword matches.  Otherwise
        # words such as "upload" would make one observation ambiguously select
        # both path-escape and content-execution techniques.
        return matches or keyword_matches

    def evidence_card(self, technique_id):
        entry = self._entries.get(technique_id)
        if entry is None:
            _fail("Unknown reviewed technique: " + str(technique_id), path="technique_id")
        return evidence_card(entry["pack"], technique_id)

    def legacy(self, family, security_property=None):
        return legacy_projection(family, security_property)

    def legacy_families(self):
        return legacy_family_projections()

    def summary(self):
        by_family = {}
        by_lifecycle = {}
        providers = set()
        for entry in self._entries.values():
            spec = entry["technique"]
            family = spec["family"] or "recon_only"
            by_family[family] = by_family.get(family, 0) + 1
            lifecycle = entry["pack"]["lifecycle"]
            by_lifecycle[lifecycle] = by_lifecycle.get(lifecycle, 0) + 1
            providers.update(spec["provider_profiles"])
        return {
            "schema": "awa-technique-catalog-summary/v1",
            "pack_total": len(self._packs),
            "technique_total": len(self._entries),
            "by_family": dict(sorted(by_family.items())),
            "by_lifecycle": dict(sorted(by_lifecycle.items())),
            "provider_profiles": sorted(providers),
            "legacy_family_total": len(self.legacy_families()),
            "packs": [pack_metadata(row) for row in self._packs],
            "read_only": True,
            "network_requests": 0,
        }


_default_catalog = None


def default_catalog(*, refresh=False):
    """Process-local immutable data cache; refresh is explicit and offline."""
    global _default_catalog
    if _default_catalog is None or refresh:
        _default_catalog = TechniqueCatalog()
    return _default_catalog


def load_catalog():
    return default_catalog(refresh=True)
