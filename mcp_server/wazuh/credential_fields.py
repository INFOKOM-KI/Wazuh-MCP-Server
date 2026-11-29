#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Credential-field protection for the generic DSL tool.

`blueteam_wazuh_alert_dsl_query` takes field names from the caller. A reference
to a credential field turns the tool into an extraction primitive: a `terms`
aggregation on the field returns its values as bucket keys, and any query on it
returns a hit count that confirms a guess. Response-side redaction cannot close
this, because an aggregation bucket key carries no provenance - the path is
`aggregations.<name>.buckets.key`, where the caller chose `<name>`.

So the check happens on the request. `_is_credential_path` from the redaction
module is the classification source; this module adds no second list of secrets.

Fail-closed: a reference that cannot be resolved to a non-credential field is
rejected rather than forwarded with a warning. A warning does not stop the
Indexer from counting the matches.
"""
from __future__ import annotations

import fnmatch
from typing import Any

from mcp_server.core.redact import _CREDENTIAL_PATHS, _is_credential_path
from mcp_server.wazuh.indexer import _flatten_props
from mcp_server.wazuh.nested import (_BOOL_CLAUSES, _CLAUSE_OPTIONS, _FIELD_AGGS,
                                     _FIELD_CLAUSES, _FIELD_LIST_CLAUSES,
                                     _WRAPPER_KEYS, _lucene_field_refs)

# Query-string clauses that fall back to index.query.default_field.
_DEFAULT_FIELD_CLAUSES = frozenset({"query_string", "simple_query_string"})
# A text-mapped credential field exposes `<path>.keyword` as a second, distinct
# aggregation target. Classifying only the base name leaves that door open.
_KEYWORD_SUFFIX = ".keyword"


class CredentialFieldError(ValueError):
    """A query or aggregation references a field classified as credential-bearing."""


def protected_paths(mapping: Any) -> tuple:
    """Credential paths this request could reach, and whether the mapping was read.

    Returns ``(names, known)``. ``known`` is False when the mapping could not be
    read, in which case only the explicitly classified paths are known and any
    wildcard reference has to be refused.
    """
    known_names = set(_CREDENTIAL_PATHS)
    if not isinstance(mapping, dict) or "error" in mapping or not mapping:
        return frozenset(known_names), False
    flat: dict = {}
    for body in mapping.values():
        props = ((body or {}).get("mappings") or {}).get("properties") or {}
        per_index: dict = {}
        _flatten_props("", props, per_index)
        flat.update(per_index)
    if not flat:
        return frozenset(known_names), False
    known_names |= {name for name in flat if _is_credential_path(name)}
    return frozenset(known_names), True


def _message(name: str) -> str:
    return (
        f"field '{name}' is classified as credential-bearing and cannot be used as "
        "a query or aggregation field in this tool. Aggregation bucket keys and hit "
        "counts expose the referenced field's values or presence, and response "
        "redaction does not cover aggregation output. Inspect these fields through "
        "another tool, or query a non-credential field instead."
    )


class _Scan:
    """Accumulates rejected field references for one request body."""

    def __init__(self, protected: frozenset, mapping_known: bool) -> None:
        self.protected = protected | frozenset(
            f"{path}{_KEYWORD_SUFFIX}" for path in protected)
        self.mapping_known = mapping_known
        self.problems: list[str] = []
        self.denied: list[str] = []

    def name(self, candidate: Any) -> None:
        """Check one field reference."""
        if not isinstance(candidate, str):
            return
        name = candidate.split("^", 1)[0].strip()
        if not name:
            return
        if "*" in name or "?" in name:
            if any(fnmatch.fnmatchcase(path, name) for path in self.protected):
                self._deny(name, wildcard=True)
            elif not self.mapping_known:
                self.problems.append(
                    f"wildcard field pattern '{name}' cannot be resolved against the "
                    "index mapping, so it cannot be shown to exclude credential "
                    "fields; refusing to forward the request."
                )
                self.denied.append(name)
            return
        base = name[:-len(_KEYWORD_SUFFIX)] if name.endswith(_KEYWORD_SUFFIX) else name
        if (name in self.protected or base in self.protected
                or _is_credential_path(name) or _is_credential_path(base)):
            self._deny(name)

    def _deny(self, name: str, *, wildcard: bool = False) -> None:
        suffix = " (wildcard matches a credential field)" if wildcard else ""
        self.problems.append(_message(name) + suffix)
        self.denied.append(name)

    def clause(self, clause: str, body: Any) -> None:
        """One leaf or field-list clause."""
        if not isinstance(body, dict):
            return
        if clause in ("exists", "intervals"):
            self.name(body.get("field"))
        elif clause in _FIELD_LIST_CLAUSES:
            self.list_refs(body.get("fields"))
            self.name(body.get("default_field"))
            if clause in _DEFAULT_FIELD_CLAUSES:
                self._query_string(clause, body)
        else:
            for key in body:
                if key not in _CLAUSE_OPTIONS:
                    self.name(key)

    def list_refs(self, names: Any) -> None:
        """A `fields` list, which may arrive as a bare string."""
        if isinstance(names, str):
            names = [names]
        for raw in (names if isinstance(names, list) else []):
            self.name(raw)

    def _query_string(self, clause: str, body: dict) -> None:
        declared = body.get("fields")
        has_fields = bool(declared) if isinstance(declared, (list, str)) else False
        has_default = isinstance(body.get("default_field"), str)
        embedded, problem = _lucene_field_refs(body.get("query"))
        if problem is not None:
            self.problems.append(
                f"'{clause}' query text could not be inspected ({problem}), so it "
                "cannot be shown to avoid credential fields; refusing to forward "
                "the request."
            )
            return
        for name in embedded:
            self.name(name)
        if not has_fields and not has_default:
            # index.query.default_field is not readable here and may name
            # credential fields, in which case a bare term tests their values.
            self.problems.append(
                f"'{clause}' supplies neither 'fields' nor 'default_field', so it "
                "searches index.query.default_field, which may include credential "
                "fields. Name the fields explicitly."
            )


def _walk_query(node: Any, scan: _Scan) -> None:
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        if key == "nested" and isinstance(value, dict):
            _walk_query(value.get("query"), scan)
        elif key == "bool" and isinstance(value, dict):
            for clause in _BOOL_CLAUSES:
                children = value.get(clause)
                if children is None:
                    continue
                for child in (children if isinstance(children, list) else [children]):
                    _walk_query(child, scan)
        elif key in _FIELD_CLAUSES:
            scan.clause(key, value)
            if key == "intervals" and isinstance(value, dict):
                for rule in value.get("intervals") or []:
                    if isinstance(rule, dict):
                        _walk_query(rule.get("filter"), scan)
        elif key in _FIELD_LIST_CLAUSES:
            scan.clause(key, value)
        elif key in _WRAPPER_KEYS and isinstance(value, dict):
            for sub_key in _WRAPPER_KEYS[key]:
                sub = value.get(sub_key)
                if sub is None:
                    continue
                for child in (sub if isinstance(sub, list) else [sub]):
                    _walk_query(child, scan)
            for fn in value.get("functions") or []:
                if isinstance(fn, dict):
                    _walk_query(fn.get("filter"), scan)
        elif key == "more_like_this" and isinstance(value, dict):
            scan.list_refs(value.get("fields"))
            for entry_key in ("like", "unlike"):
                entries = value.get(entry_key)
                for entry in (entries if isinstance(entries, list) else [entries]):
                    if isinstance(entry, dict):
                        scan.list_refs(entry.get("fields"))
        elif key == "percolate":
            scan.problems.append(
                "'percolate' cannot be inspected, so it cannot be shown to avoid "
                "credential fields; refusing to forward the request."
            )
        else:
            # Unmodelled clause: every key and string could be a field reference,
            # so fail closed rather than claim it avoids the protected set.
            _scan_every_name(value, scan)


def _scan_every_name(node: Any, scan: _Scan) -> None:
    """Treat every key and string under an unknown clause as a candidate field name."""
    if isinstance(node, dict):
        for key, value in node.items():
            scan.name(key)
            _scan_every_name(value, scan)
    elif isinstance(node, list):
        for item in node:
            _scan_every_name(item, scan)
    elif isinstance(node, str):
        scan.name(node)


def _walk_aggs(node: Any, scan: _Scan) -> None:
    if not isinstance(node, dict):
        return
    for spec in node.values():
        if not isinstance(spec, dict):
            continue
        for agg in _FIELD_AGGS:
            body = spec.get(agg)
            if not isinstance(body, dict):
                continue
            scan.name(body.get("field"))
            if agg == "multi_terms":
                for term in body.get("terms") or []:
                    if isinstance(term, dict):
                        scan.name(term.get("field"))
        sub = spec.get("aggs") or spec.get("aggregations")
        if sub:
            _walk_aggs(sub, scan)


def _walk_sort(node: Any, scan: _Scan) -> None:
    """Sort entries take three shapes: "field", {"field": {...}}, {"field": "x", ...}."""
    if isinstance(node, str):
        scan.name(node)
    elif isinstance(node, dict):
        field = node.get("field")
        if isinstance(field, str):
            scan.name(field)          # {"field": "x", "order": "asc"}
        else:
            for key in node:
                scan.name(key)        # {"x": "asc"} / {"x": {"order": "asc"}}
    elif isinstance(node, list):
        for item in node:
            _walk_sort(item, scan)


def _scan_body(body: Any, mapping: Any) -> _Scan:
    """Walk every field position once; both public entry points read the result."""
    protected, known = protected_paths(mapping)
    scan = _Scan(protected, known)
    if not isinstance(body, dict):
        return scan
    _walk_query(body.get("query"), scan)
    aggs = body.get("aggs") or body.get("aggregations")
    if aggs:
        _walk_aggs(aggs, scan)
    if "sort" in body:
        _walk_sort(body["sort"], scan)
    return scan


def validate(body: Any, mapping: Any) -> list:
    """Rejected references for one request body. Empty list means it may proceed."""
    return _scan_body(body, mapping).problems


def validate_or_raise(body: Any, mapping: Any) -> None:
    """Raise when the body references a credential field. Never returns a warning."""
    problems = validate(body, mapping)
    if problems:
        raise CredentialFieldError(
            "Credential-field policy rejected the request: " + " | ".join(problems)
        )


def denied_fields(body: Any, mapping: Any) -> list:
    """Field names behind a rejection, for the audit record. Never values."""
    return sorted(set(_scan_body(body, mapping).denied))
