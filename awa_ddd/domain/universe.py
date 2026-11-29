"""Universe: the versioned, source-bound inventory of the authorized surface.

A Universe never claims to know the true unknown attack surface.  It records
what was observed, where it came from, and how complete that source was; any
percentage is scoped to that known denominator and site-wide discovery is
disabled unless a trusted, complete source inventory was imported.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from .common import digest, enum, integer, mapping, optional_text, sequence, stable_id, text, utc_now
from ..store import EngineError, canonical

MAX_RECORD_BYTES = 4 * 1024 * 1024
UNIVERSE_COLLECTIONS = ("origins", "routes", "pages", "functions", "operations", "inputs", "consumers", "sources")
UNIVERSE_SERIALIZATION = "awa-universe-manifest/v1"

SOURCE_KINDS = {"scope_declaration", "registered_operation", "page_ledger", "imported_route",
                "imported_operation", "runtime_observation", "manual_declaration"}
COMPLETENESS_LEVELS = {"declared_only", "source_inventory", "complete_snapshot"}
CONSUMER_STATUSES = {"declared", "inferred", "unknown"}


def _route_template(url):
    path = urlsplit(url).path or "/"
    # Concrete IDs/numbers become dynamic segments for template grouping; the
    # unmodified URL remains on the page/operation record.
    parts = []
    dynamic = []
    for segment in path.split("/"):
        if not segment:
            continue
        if segment.isdigit() or (len(segment) >= 16 and all(c in "0123456789abcdefABCDEF-" for c in segment)):
            dynamic.append(segment)
            parts.append("{id}")
        elif segment.startswith(":") or (segment.startswith("{") and segment.endswith("}")):
            dynamic.append(segment)
            parts.append(segment if segment.startswith("{") else "{" + segment[1:] + "}")
        else:
            parts.append(segment)
    return "/" + "/".join(parts), dynamic


def new_universe(*, scope_epoch, origins, routes, pages, functions, operations, inputs,
                 consumers, sources, unknown_counts, completeness_level="declared_only",
                 target_build=None, target_build_provenance=None,
                 site_wide_discovery_allowed=False, defer_storage_budget=False):
    enum(completeness_level, "completeness_level", COMPLETENESS_LEVELS)
    target_build = (optional_text(target_build, "target_build", maximum=256)
                    or "unknown")
    provenance = mapping(target_build_provenance or {
        "status": "unknown",
        "source": "none",
        "observed_at": None,
    }, "target_build_provenance")
    document = {
        "schema": 2,
        "version": 1,
        "scope_epoch": text(scope_epoch, "scope_epoch", maximum=256),
        "origins": sequence(origins, "origins", maximum=256),
        "routes": sequence(routes, "routes", maximum=200000),
        "pages": sequence(pages, "pages", maximum=200000),
        "functions": sequence(functions, "functions", maximum=200000),
        "operations": sequence(operations, "operations", maximum=200000),
        "inputs": sequence(inputs, "inputs", maximum=500000),
        "consumers": sequence(consumers, "consumers", maximum=500000),
        "sources": sequence(sources, "sources", maximum=1024),
        "unknown_counts": mapping(unknown_counts, "unknown_counts"),
        "completeness_level": completeness_level,
        # A single complete source snapshot is still only a source-bound
        # inventory.  Site-wide authority needs a separate, explicit input;
        # build_universe deliberately leaves this disabled.
        "site_wide_discovery_allowed": bool(site_wide_discovery_allowed),
        "target_build": target_build,
        "target_build_provenance": provenance,
        "created_at": utc_now(),
        "limitations": [],
    }
    document["snapshot_hash"] = digest({key: document[key] for key in (
        "scope_epoch", "origins", "routes", "pages", "functions", "operations", "inputs",
        "consumers", "sources", "unknown_counts", "completeness_level",
        "site_wide_discovery_allowed", "target_build", "target_build_provenance")})
    document["id"] = stable_id("UNI", document["snapshot_hash"])
    if not defer_storage_budget:
        require_storage_budget(document)
    # With defer_storage_budget the caller persists through Repository, which
    # splits an oversized Universe into one bounded manifest plus immutable child
    # pages.  Nothing is truncated: the same document is rebuilt on read, and the
    # manifest's own `serialization` field is the only paged-mode marker.
    return document


def storage_size(document):
    """Return the exact canonical UTF-8 record size used by the document store."""
    return len(canonical(document).encode("utf-8"))


def require_storage_budget(document, *, max_record_bytes=MAX_RECORD_BYTES):
    """Fail before persistence with a recoverable manifest+children alternative."""
    actual = storage_size(document)
    if type(max_record_bytes) is not int or not 1024 <= max_record_bytes <= MAX_RECORD_BYTES:
        raise EngineError("record_budget", "Universe record budget must be in 1024..4194304 bytes")
    if actual > max_record_bytes:
        raise EngineError("record_budget", "Universe exceeds the single-record budget; serialize manifest and child pages", {
            "actual_bytes": actual, "max_bytes": max_record_bytes, "recoverable": True,
            "next_action": "universe.serialize_pages", "serialization": UNIVERSE_SERIALIZATION,
        })
    return actual


def _universe_child(universe, collection, page_index, offset, items):
    row = {
        "schema": 1,
        "serialization": UNIVERSE_SERIALIZATION,
        "universe_id": universe["id"],
        "universe_snapshot_hash": universe["snapshot_hash"],
        "collection": collection,
        "page_index": page_index,
        "offset": offset,
        "items": items,
        "items_sha256": digest(items),
    }
    row["id"] = stable_id("UP", {key: row[key] for key in (
        "universe_id", "universe_snapshot_hash", "collection", "page_index", "offset", "items_sha256")})
    return row


def serialize_universe(universe, *, max_record_bytes=MAX_RECORD_BYTES, max_items_per_page=1000):
    """Losslessly split a Universe into one bounded manifest and child pages.

    Storage integration can persist the returned records independently.  No
    truncated status payload is used as a substitute for these complete pages.
    Sizing is incremental: every item is serialized once, so a 200k-route
    Universe stays linear instead of re-encoding a growing page per item.
    """
    if not isinstance(universe, dict) or not universe.get("id") or not universe.get("snapshot_hash"):
        raise EngineError("invalid_input", "A Universe with stable id and snapshot_hash is required")
    if type(max_items_per_page) is not int or not 1 <= max_items_per_page <= 10000:
        raise EngineError("pagination", "max_items_per_page must be in 1..10000")
    if type(max_record_bytes) is not int or not 1024 <= max_record_bytes <= MAX_RECORD_BYTES:
        raise EngineError("record_budget", "Universe record budget must be in 1024..4194304 bytes")
    children, descriptors = [], {}
    for collection in UNIVERSE_COLLECTIONS:
        values = universe.get(collection, [])
        if not isinstance(values, list):
            raise EngineError("invalid_input", f"Universe collection {collection} must be an array")
        pages, pending, pending_bytes, offset = [], [], 0, 0
        digits = max(len(str(len(values))), 1)
        # Conservative envelope: empty-page metadata with the widest page index and
        # offset this collection can produce, so the estimate never under-counts.
        overhead = storage_size(_universe_child(universe, collection, 10 ** digits, 10 ** digits, []))

        def emit(items, start):
            child = _universe_child(universe, collection, len(pages), start, items)
            if storage_size(child) > max_record_bytes:
                if len(items) == 1:
                    raise EngineError("record_budget", "One Universe child item exceeds the recoverable page budget", {
                        "collection": collection, "offset": start,
                        "actual_bytes": storage_size(child), "max_bytes": max_record_bytes,
                        "recoverable": True, "next_action": "universe.normalize_child",
                    })
                middle = len(items) // 2
                emit(items[:middle], start)
                emit(items[middle:], start + middle)
                return
            children.append(child)
            pages.append({"id": child["id"], "page_index": child["page_index"],
                          "offset": child["offset"], "count": len(child["items"]),
                          "items_sha256": child["items_sha256"]})

        def flush():
            nonlocal pending, pending_bytes, offset
            if not pending:
                return
            emit(pending, offset)
            offset += len(pending)
            pending, pending_bytes = [], 0

        for item in values:
            item_bytes = storage_size(item) + 1
            if pending and (len(pending) >= max_items_per_page
                            or overhead + pending_bytes + item_bytes > max_record_bytes):
                flush()
            pending.append(item)
            pending_bytes += item_bytes
            if len(pending) >= max_items_per_page:
                flush()
        if pending:
            flush()
        if offset != len(values):
            raise EngineError("pagination", "Universe page offsets do not cover the source collection")
        descriptors[collection] = {"total": len(values), "pages": pages}
    manifest = {key: value for key, value in universe.items() if key not in UNIVERSE_COLLECTIONS}
    manifest.update({key: [] for key in UNIVERSE_COLLECTIONS})
    manifest["serialization"] = UNIVERSE_SERIALIZATION
    manifest["collections"] = descriptors
    require_storage_budget(manifest, max_record_bytes=max_record_bytes)
    return {"manifest": manifest, "children": children,
            "summary": {"collection_total": len(UNIVERSE_COLLECTIONS), "child_page_total": len(children),
                        "item_total": sum(item["total"] for item in descriptors.values()),
                        "max_record_bytes": max_record_bytes}}


def deserialize_universe(manifest, children):
    """Authenticate and rebuild all pages, rejecting gaps, overlap and extras."""
    if not isinstance(manifest, dict) or manifest.get("serialization") != UNIVERSE_SERIALIZATION \
            or not isinstance(manifest.get("collections"), dict) or not isinstance(children, list):
        raise EngineError("invalid_input", "Invalid Universe manifest+children envelope")
    by_id = {}
    for child in children:
        if not isinstance(child, dict) or child.get("id") in by_id:
            raise EngineError("pagination", "Duplicate or invalid Universe child page")
        expected = _universe_child({"id": child.get("universe_id"),
                                    "snapshot_hash": child.get("universe_snapshot_hash")},
                                   child.get("collection"), child.get("page_index"),
                                   child.get("offset"), child.get("items", []))
        if child.get("id") != expected["id"] or child.get("items_sha256") != expected["items_sha256"]:
            raise EngineError("pagination", "Universe child page identity or digest is invalid")
        by_id[child["id"]] = child
    result = {key: value for key, value in manifest.items()
              if key not in set(UNIVERSE_COLLECTIONS) | {"serialization", "collections"}}
    used = set()
    for collection in UNIVERSE_COLLECTIONS:
        descriptor = manifest["collections"].get(collection)
        if not isinstance(descriptor, dict) or type(descriptor.get("total")) is not int \
                or not isinstance(descriptor.get("pages"), list):
            raise EngineError("pagination", "Universe manifest is missing a collection descriptor")
        values, offset = [], 0
        for index, page in enumerate(descriptor["pages"]):
            child = by_id.get(page.get("id"))
            if child is None or child["collection"] != collection or child["page_index"] != index \
                    or child["offset"] != offset or len(child["items"]) != page.get("count") \
                    or child["items_sha256"] != page.get("items_sha256") \
                    or child["universe_id"] != manifest.get("id") \
                    or child["universe_snapshot_hash"] != manifest.get("snapshot_hash"):
                raise EngineError("pagination", "Universe child pages are incomplete or out of order")
            values.extend(child["items"])
            offset += len(child["items"])
            used.add(child["id"])
        if offset != descriptor["total"]:
            raise EngineError("pagination", "Universe collection total does not match its pages")
        result[collection] = values
    if used != set(by_id):
        raise EngineError("pagination", "Universe envelope contains unreferenced child pages")
    snapshot_hash = digest({key: result[key] for key in (
        "scope_epoch", "origins", "routes", "pages", "functions", "operations", "inputs",
        "consumers", "sources", "unknown_counts", "completeness_level",
        "site_wide_discovery_allowed", "target_build", "target_build_provenance")})
    if snapshot_hash != manifest.get("snapshot_hash") or result.get("id") != stable_id("UNI", snapshot_hash):
        raise EngineError("pagination", "Rebuilt Universe snapshot hash does not match its manifest")
    return result


def route_record(*, path_template, source_kind, source_ref, dynamic_params=None,
                 page_ids=None, operation_ids=None, limitations=None, aliases=None,
                 redirect=None, catch_all=False, lazy=False, unresolved=False):
    enum(source_kind, "route_source_kind", SOURCE_KINDS)
    path_template = text(path_template, "path_template", maximum=2048)
    record = {
        "route_id": stable_id("R", {"path": path_template, "source": source_kind, "ref": source_ref}),
        "path_template": path_template,
        "dynamic_params": sequence(dynamic_params or [], "dynamic_params", maximum=64),
        "source_kind": source_kind,
        "source_ref": source_ref,
        "page_ids": sequence(page_ids or [], "page_ids", maximum=1024),
        "operation_ids": sequence(operation_ids or [], "operation_ids", maximum=4096),
        "aliases": sequence(aliases or [], "aliases", maximum=64),
        "redirect": optional_text(redirect, "redirect", maximum=2048),
        "catch_all": bool(catch_all),
        "lazy": bool(lazy),
        "unresolved": bool(unresolved),
        "limitations": sequence(limitations or [], "limitations", maximum=64),
    }
    return record


def operation_record(operation, consumers=None):
    consumers = consumers if consumers is not None else []
    inputs = []
    for entry in operation.get("inputs", []) if isinstance(operation.get("inputs"), list) else []:
        if not isinstance(entry, dict):
            continue
        consumer = str(entry.get("consumer") or "").strip()
        status = "unknown" if consumer.lower() in {"", "unknown", "other", "untraced", "unspecified"} else "declared"
        key = stable_id("IN", {"operation": operation["id"], "location": entry.get("location"),
                               "selector": entry.get("selector", entry.get("name")),
                               "branch": entry.get("schema_branch")})
        inputs.append({
            "input_key": key,
            "operation_id": operation["id"],
            "name": entry.get("name"),
            "location": entry.get("location"),
            "selector": entry.get("selector", entry.get("name")),
            "schema_branch": entry.get("schema_branch"),
            "consumer": consumer or None,
            "consumer_status": status,
            "test_families": list(entry.get("test_families") or []),
            "source_kind": "registered_operation",
        })
        consumers.append({
            "input_key": key,
            "consumer": consumer or None,
            "status": status,
            "source": "registered_operation",
        })
    template, dynamic = _route_template(operation["url"])
    return {
        "operation_id": operation["id"],
        "method": operation.get("method"),
        "url_template": template,
        "protocol": operation.get("protocol", "http"),
        "auth": operation.get("auth"),
        "ownership": operation.get("ownership"),
        "allowed_roles": sequence(operation.get("allowed_roles") or [],
                                  "allowed_roles", maximum=128),
        "state_scope": operation.get("state_scope"),
        "security_context": {
            "ownership": operation.get("ownership"),
            "allowed_roles": sequence(operation.get("allowed_roles") or [],
                                      "allowed_roles", maximum=128),
            "state_scope": operation.get("state_scope"),
        },
        "operation_signature": None,
        "dynamic_segments": dynamic,
        "inputs": inputs,
        "source_kind": "registered_operation",
    }


def page_record(page):
    template, dynamic = _route_template(page.get("url", ""))
    functions = []
    for function in page.get("functions", []) if isinstance(page.get("functions"), list) else []:
        if isinstance(function, dict) and function.get("id"):
            functions.append({
                "function_id": function["id"],
                "page_id": page["id"],
                "name": function.get("name"),
                "trigger": function.get("trigger"),
                "source_kind": "page_ledger",
            })
    return {
        "page_id": page["id"],
        "url": page.get("url"),
        "name": page.get("name"),
        "route_template": template,
        "dynamic_segments": dynamic,
        "functions": functions,
        "source_kind": "page_ledger",
    }


def summary(universe):
    return {
        "id": universe.get("id"),
        "version": universe.get("version"),
        "snapshot_hash": universe.get("snapshot_hash"),
        "completeness_level": universe.get("completeness_level"),
        "target_build": universe.get("target_build"),
        "target_build_provenance": universe.get("target_build_provenance"),
        "site_wide_discovery_allowed": bool(universe.get("site_wide_discovery_allowed")),
        "origin_total": len(universe.get("origins", [])),
        "route_total": len(universe.get("routes", [])),
        "page_total": len(universe.get("pages", [])),
        "function_total": len(universe.get("functions", [])),
        "operation_total": len(universe.get("operations", [])),
        "input_total": len(universe.get("inputs", [])),
        "consumer_total": len(universe.get("consumers", [])),
        "unknown_counts": dict(universe.get("unknown_counts", {})),
    }


def validate_operation_context(universe):
    """Ensure scheduler-facing security policy survived the Universe boundary."""
    for operation in universe.get("operations", []):
        context = operation.get("security_context")
        if not isinstance(context, dict):
            from .common import fail
            fail("v2_universe_context", "Operation is missing its authorization context")
        for key in ("ownership", "allowed_roles", "state_scope"):
            if operation.get(key) != context.get(key):
                from .common import fail
                fail("v2_universe_context",
                     f"Operation security context mismatch for {key}",
                     operation_id=operation.get("operation_id"))
    build = universe.get("target_build")
    provenance = universe.get("target_build_provenance")
    if not isinstance(build, str) or not build:
        from .common import fail
        fail("v2_universe_build", "Universe requires an explicit target_build or unknown")
    if not isinstance(provenance, dict) or provenance.get("status") not in {
            "unknown", "declared", "observed", "verified"}:
        from .common import fail
        fail("v2_universe_build", "Universe requires target-build provenance")
    if build == "unknown" and provenance.get("status") != "unknown":
        from .common import fail
        fail("v2_universe_build", "Unknown target build cannot claim a proved provenance")
    return True
