"""Judging responses by what they contain.

A finding rests on one observation: MCP returned a value to an identity that REST returned
only to somebody else. The server's own wording ("ok", "denied") never proves a finding.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Verdict(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    ERROR = "error"


@dataclass
class Reply:
    verdict: Verdict
    body: Any = None
    status: int | None = None
    note: str = ""


Leaf = tuple[str, str]
_DENIED = re.compile(
    r"not (?:be )?found|forbidden|denied|unauthori[sz]ed|not authori[sz]ed|not allowed|permission"
    r"|no access|not (?:visible|accessible|available|permitted)|does(?: not|n.t) exist|no such"
    r"|cannot access|must be (?:an? )?(?:admin|owner)|\b40[134]\b",
    re.I,
)
_INVALID = re.compile(r"validation error|invalid (?:arg|param|input)|unknown tool|required", re.I)
_TRIVIAL = {"", "none", "null", "true", "false"}
SENSITIVE = re.compile(
    r"passw|secret|token|api_?key|private_?key|credential|hash|salt|ssn|salary|iban|card_?number"
    r"|date_of_birth|\bdob\b|internal",
    re.I,
)


def leaves(body: Any, key: str = "") -> Iterable[Leaf]:
    """Yield (field name, value) for each scalar. Position is ignored: envelopes differ."""
    if isinstance(body, dict):
        for k, v in body.items():
            yield from leaves(v, str(k))
    elif isinstance(body, list):
        for v in body:
            yield from leaves(v, key)
    elif body is not None:
        yield key, body if isinstance(body, str) else json.dumps(body)


def _norm(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def values(body: Any) -> set[Leaf]:
    return {(_norm(k), v) for k, v in leaves(body) if v.strip().lower() not in _TRIVIAL}


def raw_text(body: Any) -> str:
    return body if isinstance(body, str) else "\n".join(v for _, v in leaves(body))


def contains(body: Any, wanted: set[Leaf]) -> set[Leaf]:
    """The wanted values that body carries, as fields or, if long enough, inside its text."""
    have = values(body)
    text = raw_text(body)
    found = set()
    for leaf in wanted:
        if leaf in have:
            found.add(leaf)
        elif len(leaf[1]) >= 6 and re.search(
            r"(?<![A-Za-z0-9])" + re.escape(leaf[1]) + r"(?![A-Za-z0-9])", text
        ):
            found.add(leaf)
    return found


def strong(found: set[Leaf]) -> bool:
    """Whether the overlap is too specific to be chance."""
    return any(len(v) >= 6 for _, v in found) or len(found) >= 2


def without_inputs(found: set[Leaf], inputs: Iterable[Any]) -> set[Leaf]:
    """Drop values the caller supplied: a refusal that echoes the id leaks nothing."""
    sent = {str(i) for i in inputs}
    return {(k, v) for k, v in found if v not in sent}


def judge_rest(status: int, body: Any) -> Reply:
    if 200 <= status < 300:
        return Reply(Verdict.ALLOW, body, status)
    if status in (401, 403, 404, 410):
        return Reply(Verdict.DENY, body, status)
    return Reply(Verdict.ERROR, body, status, f"HTTP {status}")


def judge_mcp(is_error: bool, structured: Any, text: str) -> Reply:
    body: Any = structured
    if body is None:
        try:
            body = json.loads(text)
        except ValueError:
            body = text
    if isinstance(body, dict) and set(body) == {"result"}:
        body = body["result"]
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except ValueError:
                pass
    message = text or raw_text(body)
    refused = bool(_DENIED.search(message))
    if is_error:
        if _INVALID.search(message) and not refused:
            return Reply(Verdict.ERROR, body, note=message[:200])
        return Reply(Verdict.DENY if refused else Verdict.ERROR, body, note=message[:200])
    if body in (None, "", {}):
        return Reply(Verdict.DENY, body, note="empty result")
    failed = isinstance(body, dict) and (
        bool(body.get("error"))
        or body.get("ok") is False
        or body.get("success") is False
    )
    if failed:
        return Reply(Verdict.DENY if refused else Verdict.ERROR, body, note=message[:200])
    if isinstance(body, str) and len(body) < 300 and refused:
        return Reply(Verdict.DENY, body, note=body)
    return Reply(Verdict.ALLOW, body)


def records(body: Any, depth: int = 0) -> list[dict[str, Any]]:
    """The objects in a list response, looking through envelopes such as {"data": [...]}."""
    if isinstance(body, list):
        return [i for i in body if isinstance(i, dict)]
    if isinstance(body, dict) and depth < 3:
        for value in body.values():
            found = records(value, depth + 1)
            if found:
                return found
    return []


def identifier(record: dict[str, Any], param: str) -> Any:
    """The value in a list item that fills the path parameter."""
    want = _norm(param)
    tail = re.split(r"[_\-]|(?<=[a-z])(?=[A-Z])", param)[-1].lower()
    by_name = {_norm(k): v for k, v in record.items()}
    for key in (want, tail, "id", "uuid", "slug", "key"):
        value = by_name.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and value != "":
            return value
    return None
