#!/usr/bin/env python3
"""
© NAuliajati - TangerangKota-CSIRT
Nested-field ancestry for the Wazuh alert template, and the guards that stop a
query or aggregation from silently matching nothing.

A `nested` container is indexed as separate hidden documents. A query or `terms`
aggregation that names one of its leaves without wrapping every ancestor
container returns zero documents and zero buckets, with no error. The caller then
reports "no matching events" for a structurally invalid query.

`data.ms-graph` carries seven nested containers in the stock template, one of them
at depth 2, covering 57 of the 761 template leaves.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field as dc_field
from typing import Any, Optional

from mcp_server.wazuh.indexer import _flatten_props

# Field-naming clauses. `ids` is excluded: it addresses `_id` via `values`, and treating
# `values` as a field name would degrade every such query.
_FIELD_CLAUSES = frozenset({
    "term", "terms", "match", "match_phrase", "match_phrase_prefix",
    "match_bool_prefix", "range", "exists", "wildcard", "prefix", "regexp",
    "fuzzy", "intervals",
})
# Keys inside a single-field clause that are options, not field names.
_CLAUSE_OPTIONS = frozenset({"value", "boost", "_name", "case_insensitive",
                             "rewrite", "flags", "max_expansions", "fuzziness",
                             "prefix_length", "transpositions", "analyzer",
                             "operator", "minimum_should_match"})
# Clauses that name fields in a list rather than as a key.
_FIELD_LIST_CLAUSES = frozenset({"multi_match", "query_string", "simple_query_string"})
# Clauses that wrap sub-queries without changing the nested scope.
_WRAPPER_KEYS = {
    "constant_score": ("filter",),
    "function_score": ("query",),
    "dis_max": ("queries",),
    "boosting": ("positive", "negative"),
    "pinned": ("organic",),
}
# Aggregations that read a field name under `field`.
_FIELD_AGGS = frozenset({"terms", "date_histogram", "range", "stats", "cardinality",
                         "histogram", "significant_terms", "percentiles", "avg",
                         "sum", "min", "max", "extended_stats", "auto_date_histogram",
                         "date_range", "rare_terms", "multi_terms"})
_BOOL_CLAUSES = ("must", "filter", "should", "must_not")


class NestedValidationError(ValueError):
    """A query or aggregation leaves a nested field unwrapped, or wraps it wrongly."""


@dataclass(frozen=True)
class Check:
    """Result of one validation pass. `problems` is empty when `ok`."""

    ok: bool = True
    degraded: bool = False
    reason: Optional[str] = None
    status: str = "enforced"
    problems: tuple = ()

    def as_payload(self) -> dict:
        """Machine-readable block for the tool response."""
        return {
            "status": self.status,
            "reason": self.reason,
            "evidence_reliability": "validated" if not self.degraded else "unverified",
            "problems": list(self.problems),
        }


@dataclass
class NestedMap:
    """Nested ancestry for one index pattern, resolved across every matched index."""

    status: str = "unknown"            # consistent | mixed | unknown
    reason: Optional[str] = None       # mapping_error | mapping_empty
    _ancestry: dict = dc_field(default_factory=dict)   # field -> tuple
    _variants: dict = dc_field(default_factory=dict)   # field -> frozenset of tuples
    divergence: frozenset = frozenset()

    @classmethod
    def from_mapping_response(cls, raw: Any) -> "NestedMap":
        """Build from the `_mapping` response, keyed by index name."""
        if not isinstance(raw, dict):
            return cls(status="unknown", reason="mapping_error")
        if "error" in raw:
            return cls(status="unknown", reason="mapping_error")
        if not raw:
            # No index matched the pattern. "Nothing is nested" is a different claim.
            return cls(status="unknown", reason="mapping_empty")

        variants: dict = {}
        for body in raw.values():
            props = ((body or {}).get("mappings") or {}).get("properties") or {}
            flat: dict = {}
            ancestry: dict = {}
            _flatten_props("", props, flat, (), ancestry)
            for path, parents in ancestry.items():
                variants.setdefault(path, set()).add(tuple(parents))
        if not variants:
            return cls(status="unknown", reason="mapping_empty")

        resolved = {path: next(iter(v)) for path, v in variants.items() if len(v) == 1}
        mixed = {path for path, v in variants.items() if len(v) > 1}
        if mixed:
            moved: set = set()
            for path in mixed:
                group = list(variants[path])
                for one in group[1:]:
                    moved |= set(group[0]) ^ set(one)
            return cls(status="mixed", _ancestry=resolved, _variants=variants,
                       divergence=frozenset(moved))
        return cls(status="consistent", _ancestry=resolved, _variants=variants)

    @property
    def containers(self) -> frozenset:
        """Every nested container path any leaf sits under."""
        out: set = set()
        for parents in self._variants.values():
            for one in parents:
                out |= set(one)
        return frozenset(out)

    def ancestry(self, field_name: str) -> Optional[tuple]:
        """Ordered container paths, outermost first. Empty tuple when not nested.
        None when the mapping cannot say."""
        if field_name.startswith("_"):
            # _id, _index, _score, _routing are document metadata, never nested.
            return ()
        return self._ancestry.get(field_name)


def _unknown_check(nested: NestedMap) -> Optional[Check]:
    """Fail-open result when ancestry cannot be trusted."""
    if nested.status == "unknown":
        return Check(degraded=True, reason=nested.reason or "mapping_error",
                     status="skipped")
    if nested.status == "mixed":
        return Check(degraded=True, reason="mixed_mapping", status="warned")
    return None


def _hierarchy(ancestry: tuple) -> str:
    chain = " > ".join(f"nested({path})" for path in ancestry)
    return f"query > {chain}" if chain else "query"


def _missing(field_name: str, ancestry: tuple) -> str:
    return (
        f"field '{field_name}' sits under nested container(s) "
        f"{list(ancestry)}; required hierarchy: {_hierarchy(ancestry)}. "
        "A query or aggregation on a nested leaf without every ancestor nested "
        "wrapper returns zero documents and zero buckets, with no error."
    )


def _field_names(clause: str, body: dict) -> list:
    """Field names addressed by one leaf clause."""
    if clause in ("exists", "intervals"):
        name = body.get("field")
        return [name] if isinstance(name, str) else []
    return [key for key in body if key not in _CLAUSE_OPTIONS]


def _mark_field(degradations: set, name: str) -> None:
    degradations.add(f"field:{name}")


def _mark_unsupported(degradations: set, clause: str) -> None:
    degradations.add(f"clause:{clause}")


def _mark_implicit_default(degradations: set, clause: str) -> None:
    degradations.add(f"implicit:{clause}")


def _degraded_reason(degradations: set) -> Optional[str]:
    if not degradations:
        return None
    if any(tag.startswith("clause:") for tag in degradations):
        # An uninspectable structure is the more specific reason: it means the
        # walk could not finish, so nothing downstream can be trusted either.
        return "unsupported_clause"
    if any(tag.startswith("implicit:") for tag in degradations):
        # The query leans on index-level default fields that may include nested
        # leaves, which this guard does not read.
        return "implicit_default_field"
    return "unknown_field"


def _lucene_field_refs(query: str) -> tuple:
    """Field names referenced as ``name:`` inside a Lucene query string.

    Returns ``(refs, problem)``. A non-None ``problem`` means the string could not
    be scanned reliably, and the caller must degrade rather than report success.
    Quoted phrases, escaped punctuation, ranges and grouping are handled; the goal
    is to find field prefixes, not to evaluate the query.
    """
    if not isinstance(query, str):
        return [], "non_string_query"

    masked: list[str] = []
    in_quote = False
    escaped = False
    for char in query:
        if escaped:
            masked.append(" ")
            escaped = False
            continue
        if char == "\\":
            masked.append(" ")
            escaped = True
            continue
        if char == '"':
            in_quote = not in_quote
            masked.append(" ")
            continue
        masked.append(" " if in_quote else char)
    if in_quote or escaped:
        return [], "unterminated_string"

    text = "".join(masked)
    for opener, closer in (("(", ")"), ("[", "]"), ("{", "}")):
        if text.count(opener) != text.count(closer):
            return [], "unbalanced_group"

    refs: list[str] = []
    for match in re.finditer(r"(?<![A-Za-z0-9_@.\-])([A-Za-z_][A-Za-z0-9_@.\-]*)\s*:", text):
        name = match.group(1).rstrip(".")
        if not name:
            continue
        if text[match.end():match.end() + 2] == "//":
            continue
        if name.lower() in ("http", "https", "ftp", "file"):
            continue
        refs.append(name)
    return refs, None


def _compare(name: str, ancestry: tuple, scope: tuple, problems: list) -> None:
    """Shared verdict for one field reference against the current nested scope."""
    if ancestry == scope:
        return
    if any(path not in scope for path in ancestry):
        problems.append(_missing(name, ancestry))
    elif not ancestry:
        problems.append(
            f"field '{name}' is not nested but is queried inside "
            f"nested({scope[-1]}); it does not exist on the nested document, "
            "so the clause matches nothing."
        )
    else:
        problems.append(
            f"field '{name}' requires hierarchy {_hierarchy(ancestry)} but the "
            f"enclosing scope is {_hierarchy(scope)}; the nested path is wrong."
        )


def _check_ref(name: str, scope: tuple, nested: NestedMap, problems: list,
               unknown: set) -> None:
    """Validate one field reference. Unprovable references degrade, never pass silent."""
    if not name:
        return
    if "*" in name or "?" in name:
        _mark_field(unknown, name)
        return
    ancestry = nested.ancestry(name)
    if ancestry is None:
        _mark_field(unknown, name)
        return
    _compare(name, ancestry, scope, problems)


def _check_leaf(clause: str, body: Any, scope: tuple, nested: NestedMap,
                problems: list, unknown: set) -> None:
    if not isinstance(body, dict):
        return
    for name in _field_names(clause, body):
        _check_ref(name, scope, nested, problems, unknown)


def _check_field_refs(clause: str, body: Any, scope: tuple, nested: NestedMap,
                      problems: list, unknown: set) -> None:
    """Field references from multi_match / query_string / simple_query_string.

    Three declared sources: the ``fields`` list, ``default_field``, and field
    prefixes written into the query text itself. The last one is the bypass this
    closes: ``data.ms-graph.evidence._comment:phish`` names a nested leaf without
    appearing in ``fields``.

    A fourth, undeclared source is the index-level ``index.query.default_field``,
    used when neither ``fields`` nor ``default_field`` is set. This guard does not
    read index settings, so when the pattern carries nested containers the
    effective field set cannot be ruled free of nested leaves. That case is marked
    unverified rather than reported as validated. When the pattern has no nested
    container, no default field can be nested, and the check stays enforced.

    A wildcard reference, or a query string that cannot be scanned, also degrades
    the check instead of passing silently.
    """
    if not isinstance(body, dict):
        return
    declared = body.get("fields")
    if isinstance(declared, str):
        declared = [declared]
    refs = list(declared) if isinstance(declared, list) else []
    if isinstance(body.get("default_field"), str):
        refs.append(body["default_field"])
    for raw_ref in refs:
        if isinstance(raw_ref, str):
            _check_ref(raw_ref.split("^", 1)[0].strip(), scope, nested, problems, unknown)

    if clause in ("query_string", "simple_query_string"):
        embedded, problem = _lucene_field_refs(body.get("query"))
        if problem is not None:
            _mark_unsupported(unknown, f"{clause}:{problem}")
        else:
            for name in embedded:
                _check_ref(name, scope, nested, problems, unknown)
        if not refs and nested.containers:
            # Falls back to index.query.default_field, which this guard does not
            # read; with nested containers present the result is unverified.
            _mark_implicit_default(unknown, clause)


def _check_more_like_this(body: Any, scope: tuple, nested: NestedMap,
                          problems: list, unknown: set) -> None:
    """`fields`, plus `like`/`unlike` entries that declare their own fields.

    A `{"doc": {...}}` entry names its fields as document keys, which cannot be
    resolved against a mapping, so it degrades the check.
    """
    if not isinstance(body, dict):
        _mark_unsupported(unknown, "more_like_this")
        return
    declared = body.get("fields")
    if isinstance(declared, str):
        declared = [declared]
    for raw_ref in (declared if isinstance(declared, list) else []):
        if isinstance(raw_ref, str):
            _check_ref(raw_ref.split("^", 1)[0].strip(), scope, nested, problems, unknown)
    for key in ("like", "unlike"):
        entries = body.get(key)
        for entry in (entries if isinstance(entries, list) else [entries]):
            if not isinstance(entry, dict):
                continue
            if "doc" in entry:
                _mark_unsupported(unknown, "more_like_this:doc")
            sub = entry.get("fields")
            if isinstance(sub, str):
                sub = [sub]
            for raw_ref in (sub if isinstance(sub, list) else []):
                if isinstance(raw_ref, str):
                    _check_ref(raw_ref.split("^", 1)[0].strip(), scope, nested,
                               problems, unknown)


def _walk_query(node: Any, scope: tuple, nested: NestedMap, problems: list,
                unknown: set) -> None:
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        if key == "nested":
            if not isinstance(value, dict):
                continue
            path = value.get("path")
            _walk_nested(value, path, scope, nested, problems, unknown,
                         inner_key="query")
        elif key == "bool":
            if not isinstance(value, dict):
                continue
            for clause in _BOOL_CLAUSES:
                children = value.get(clause)
                if children is None:
                    continue
                for child in (children if isinstance(children, list) else [children]):
                    _walk_query(child, scope, nested, problems, unknown)
        elif key in _FIELD_CLAUSES:
            _check_leaf(key, value, scope, nested, problems, unknown)
            if key == "intervals" and isinstance(value, dict):
                for rule in value.get("intervals") or []:
                    if isinstance(rule, dict):
                        _walk_query(rule.get("filter"), scope, nested, problems, unknown)
        elif key in _FIELD_LIST_CLAUSES:
            _check_field_refs(key, value, scope, nested, problems, unknown)
        elif key == "more_like_this":
            _check_more_like_this(value, scope, nested, problems, unknown)
        elif key == "percolate":
            # The `document` payload names fields as document keys, and the percolator
            # field is a registered query, not a mapped leaf. Nothing to resolve.
            _mark_unsupported(unknown, "percolate")
        elif key in _WRAPPER_KEYS:
            if not isinstance(value, dict):
                continue
            for sub_key in _WRAPPER_KEYS[key]:
                sub = value.get(sub_key)
                if sub is None:
                    continue
                for child in (sub if isinstance(sub, list) else [sub]):
                    _walk_query(child, scope, nested, problems, unknown)
            for fn in value.get("functions") or []:
                if isinstance(fn, dict):
                    _walk_query(fn.get("filter"), scope, nested, problems, unknown)


def _walk_nested(body: dict, path: Any, scope: tuple, nested: NestedMap,
                 problems: list, unknown: set, *, inner_key: str) -> None:
    """Descend into one nested wrapper, validating the container it targets."""
    if not isinstance(path, str):
        problems.append("nested wrapper without a 'path' string.")
        return
    if path not in nested.containers:
        problems.append(
            f"nested path '{path}' is not a nested container in the current mapping."
        )
        return
    if scope and not path.startswith(scope[-1] + "."):
        problems.append(
            f"nested path '{path}' is not a descendant of the enclosing "
            f"nested('{scope[-1]}')."
        )
        return
    inner = scope + (path,)
    if inner_key == "query":
        _walk_query(body.get("query"), inner, nested, problems, unknown)
    else:
        sub = body.get("aggs") or body.get("aggregations")
        if sub:
            _walk_aggs(sub, inner, nested, problems, unknown)


def _check_agg_field(agg: str, body: Any, scope: tuple, nested: NestedMap,
                     problems: list, unknown: set) -> None:
    if not isinstance(body, dict):
        return
    name = body.get("field")
    if agg == "multi_terms":
        names = [term.get("field") for term in body.get("terms") or []
                 if isinstance(term, dict)]
    else:
        names = [name] if isinstance(name, str) else []
    for one in names:
        if not isinstance(one, str):
            continue
        ancestry = nested.ancestry(one)
        if ancestry is None:
            _mark_field(unknown, one)
            continue
        if ancestry == scope:
            continue
        if any(path not in scope for path in ancestry):
            problems.append(_missing(one, ancestry))
        elif not ancestry:
            problems.append(
                f"aggregation field '{one}' is not nested but is evaluated inside "
                f"nested('{scope[-1]}'); it returns zero buckets."
            )
        else:
            problems.append(
                f"aggregation field '{one}' requires hierarchy {_hierarchy(ancestry)} "
                f"but the enclosing scope is {_hierarchy(scope)}."
            )


def _walk_aggs(aggs: Any, scope: tuple, nested: NestedMap, problems: list,
               unknown: set) -> None:
    if not isinstance(aggs, dict):
        return
    for spec in aggs.values():
        if not isinstance(spec, dict):
            continue
        inner = scope
        if isinstance(spec.get("nested"), dict):
            _walk_nested(spec, spec["nested"].get("path"), scope, nested, problems,
                         unknown, inner_key="aggs")
            path = spec["nested"].get("path")
            if isinstance(path, str) and path in nested.containers:
                inner = scope + (path,)
        if "reverse_nested" in spec:
            inner = _reverse_nested(spec.get("reverse_nested"), scope, nested, problems)
        for agg in _FIELD_AGGS:
            if isinstance(spec.get(agg), dict):
                _check_agg_field(agg, spec[agg], inner, nested, problems, unknown)
        sub = spec.get("aggs") or spec.get("aggregations")
        if sub:
            _walk_aggs(sub, inner, nested, problems, unknown)


def _reverse_nested(body: Any, scope: tuple, nested: NestedMap,
                    problems: list) -> tuple:
    """Resolve reverse_nested against the mapping, not by popping the scope stack."""
    if not scope:
        problems.append(
            "'reverse_nested' at the root aggregation level has no nested document "
            "to leave."
        )
        return scope
    target = (body or {}).get("path") if isinstance(body, dict) else None
    if target is None:
        return ()
    if not isinstance(target, str) or target not in scope:
        problems.append(
            f"'reverse_nested' target '{target}' is not an ancestor of the current "
            f"nested scope {list(scope)}."
        )
        return scope
    if target == scope[-1]:
        problems.append(
            f"'reverse_nested' target '{target}' is the current scope, not an "
            "ancestor of it."
        )
        return scope
    return scope[:scope.index(target) + 1]


def validate_query(query: Any, nested: NestedMap) -> Check:
    """Validate nested wrappers in a query DSL tree. Never raises."""
    early = _unknown_check(nested)
    if early is not None:
        return early
    problems: list = []
    unknown: set = set()
    _walk_query(query, (), nested, problems, unknown)
    if problems:
        return Check(ok=False, reason="nested_violation", status="rejected",
                     degraded=bool(unknown), problems=tuple(problems))
    return Check(degraded=bool(unknown),
                 reason=_degraded_reason(unknown),
                 status="warned" if unknown else "enforced")


def validate_aggs(aggs: Any, nested: NestedMap) -> Check:
    """Validate nested scope in an aggregation tree. Never raises."""
    early = _unknown_check(nested)
    if early is not None:
        return early
    problems: list = []
    unknown: set = set()
    _walk_aggs(aggs, (), nested, problems, unknown)
    if problems:
        return Check(ok=False, reason="nested_violation", status="rejected",
                     degraded=bool(unknown), problems=tuple(problems))
    return Check(degraded=bool(unknown),
                 reason=_degraded_reason(unknown),
                 status="warned" if unknown else "enforced")


def validate(body: Any, nested: NestedMap) -> Check:
    """Validate both halves of a request body in one pass."""
    early = _unknown_check(nested)
    if early is not None:
        return early
    query_check = Check()
    agg_check = Check()
    if isinstance(body, dict):
        if "query" in body:
            query_check = validate_query(body["query"], nested)
        aggs = body.get("aggs") or body.get("aggregations")
        if aggs:
            agg_check = validate_aggs(aggs, nested)
    problems = query_check.problems + agg_check.problems
    return Check(
        ok=query_check.ok and agg_check.ok,
        degraded=query_check.degraded or agg_check.degraded,
        reason=query_check.reason or agg_check.reason,
        status="warned" if (query_check.degraded or agg_check.degraded) else "enforced",
        problems=problems,
    )


def validate_or_raise(check: Check) -> None:
    """Raise when the check failed. Degraded checks pass through."""
    if check.ok:
        return
    raise NestedValidationError(
        "Nested validation rejected the query: " + " | ".join(check.problems)
    )


def validate_query_or_raise(query: Any, nested: NestedMap) -> None:
    """Query-only entry point for callers that need the exception."""
    validate_or_raise(validate_query(query, nested))
