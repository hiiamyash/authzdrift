"""REST operations, MCP tools, and the pairing of one with the other."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .config import ConfigError, ToolMapping

_READ = {"get", "read", "fetch", "show", "view", "retrieve", "lookup", "describe", "find", "load"}
_LIST = {"list", "all", "enumerate", "index", "browse", "search", "query"}
_WRITE = {
    "add", "apply", "approve", "archive", "assign", "ban", "cancel", "clear", "close", "create",
    "delete", "disable", "drop", "edit", "enable", "execute", "grant", "import", "insert",
    "invite", "merge", "modify", "move", "patch", "pay", "post", "publish", "purge", "put",
    "refund", "register", "remove", "rename", "replace", "reset", "restore", "revoke", "rotate",
    "run", "save", "send", "set", "start", "stop", "submit", "sync", "transfer", "trigger",
    "update", "upload", "upsert", "write",
}  # fmt: skip
_NOISE = {"api", "rest", "by", "id", "the", "a", "of", "for", "my", "mcp", "tool", "v"}
_PARAM = re.compile(r"\{([^{}]+)\}")
THRESHOLD = 0.6


def words(text: str) -> list[str]:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    text = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", text)
    return [singular(w) for w in re.split(r"[^a-z0-9]+", text.lower()) if w]


def singular(word: str) -> str:
    if len(word) > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 4 and word.endswith(("sses", "xes", "ches", "shes")):
        return word[:-2]
    if len(word) > 3 and word.endswith("s") and not word.endswith(("ss", "us", "is")):
        return word[:-1]
    return word


@dataclass(frozen=True)
class Operation:
    path: str
    operation_id: str = ""
    required_query: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        return f"GET {self.path}"

    @property
    def params(self) -> list[str]:
        return _PARAM.findall(self.path)

    @property
    def is_item(self) -> bool:
        return self.path.rstrip("/").endswith("}")

    @property
    def shape(self) -> str:
        return template_shape(self.path)

    @property
    def nouns(self) -> list[str]:
        static = [s for s in self.path.split("/") if s and "{" not in s]
        return [
            w for s in static for w in words(s) if w not in _NOISE and not re.fullmatch(r"v\d+", w)
        ]


def template_shape(path: str) -> str:
    return _PARAM.sub("{}", path.rstrip("/")) or "/"


@dataclass
class Tool:
    name: str
    schema: dict[str, Any] = field(default_factory=dict)
    read_only: bool | None = None
    destructive: bool | None = None

    @property
    def args(self) -> dict[str, Any]:
        found = self.schema.get("properties")
        return found if isinstance(found, dict) else {}

    @property
    def required(self) -> list[str]:
        found = self.schema.get("required")
        return [str(r) for r in found] if isinstance(found, list) else []

    def why_unsafe(self) -> str | None:
        """Reason this tool may change state, or None. Server annotations can only add doubt."""
        name = words(self.name)
        verbs = [w for w in name if w in _WRITE]
        if verbs and name[0] not in _READ | _LIST:
            return f"name suggests a write ({verbs[0]})"
        if self.read_only is False:
            return "annotated readOnlyHint=false"
        if self.destructive and self.read_only is not True:
            return "annotated destructiveHint=true"
        return None


@dataclass
class Pair:
    tool: Tool
    operation: Operation
    args: dict[str, str]  # tool argument -> path parameter
    fixed: dict[str, Any] = field(default_factory=dict)
    score: float = 1.0
    manual: bool = False
    verified: bool = False

    def arguments(self, binding: dict[str, Any]) -> dict[str, Any]:
        out = dict(self.fixed)
        for arg, param in self.args.items():
            out[arg] = _coerce(binding[param], self.tool.args.get(arg))
        return out


def _coerce(value: Any, schema: Any) -> Any:
    kind = schema.get("type") if isinstance(schema, dict) else None
    if kind == "string":
        return str(value)
    if kind == "integer" and isinstance(value, str) and re.fullmatch(r"-?\d+", value):
        return int(value)
    return value


def parse_openapi(doc: Any) -> list[Operation]:
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        raise ConfigError("the OpenAPI document has no paths")
    prefix = str(doc.get("basePath") or "").rstrip("/") if "swagger" in doc else ""
    out = []
    for path, item in doc["paths"].items():
        if not isinstance(item, dict) or not isinstance(item.get("get"), dict):
            continue
        get = item["get"]
        declared = [*(item.get("parameters") or []), *(get.get("parameters") or [])]
        needed = tuple(
            str(p.get("name"))
            for p in (_deref(doc, p) for p in declared)
            if p.get("in") == "query" and p.get("required")
        )
        out.append(Operation(prefix + str(path), str(get.get("operationId") or ""), needed))
    return out


def _deref(doc: dict[str, Any], node: Any) -> dict[str, Any]:
    """Resolve a document-local $ref. Remote references are never fetched."""
    if isinstance(node, dict) and str(node.get("$ref", "")).startswith("#/"):
        parts = str(node["$ref"])[2:].split("/")
        node = doc
        for part in parts:
            node = node.get(part.replace("~1", "/").replace("~0", "~"), {})
            if not isinstance(node, dict):
                return {}
    return node if isinstance(node, dict) else {}


def parse_operation(text: str) -> Operation:
    method, _, path = text.strip().partition(" ")
    path = path.strip()
    if method.upper() != "GET" or not path.startswith("/"):
        raise ConfigError(f"operation {text!r}: only 'GET /path' is supported")
    return Operation(path)


def match_args(tool: Tool, op: Operation) -> dict[str, str] | None:
    """Assign every path parameter to a tool argument, or None if that is impossible."""
    out: dict[str, str] = {}
    free = list(tool.args)
    ids = (["id"], ["uuid"], ["slug"])

    def fits(arg: str, rank: int, want: list[str], full: list[str]) -> bool:
        """Whether arg can hold this parameter, from the surest reading to the loosest."""
        name = words(arg)
        if rank == 0:
            return name in (want, full)
        if rank == 1:
            return name[-1:] == ["id"] and name[-2:] == full[-2:]
        if rank == 2:
            return name == noun
        if rank == 3:
            return last and name in ids
        only = last and tool.required == [arg] and len(op.params) == 1
        return only and (name[-1:] in ids or name[-1:] == ["key"])

    for index, param in enumerate(op.params):
        last = index == len(op.params) - 1
        want = words(param)
        static = op.path.split("{" + param + "}")[0].rstrip("/").rsplit("/", 1)[-1]
        noun = words(static)
        # {id}, {uuid} and abbreviations such as {pid} take their noun from the path.
        bare = len(want) == 1 and re.fullmatch(r"[a-z]{0,2}id|uuid|slug", want[0])
        full = noun + ["id" if want[0].endswith("id") and want != ["uuid"] else want[0]] \
            if bare else want
        found = next((a for rank in range(5) for a in free if fits(a, rank, want, full)), None)
        if found is None:
            return None
        out[found] = param
        free.remove(found)
    return out if all(r in out for r in tool.required) else None


def score(tool: Tool, op: Operation) -> float:
    name = words(tool.name)
    verbs = set(name)
    nouns = {w for w in name if w not in _READ | _LIST | _NOISE}
    target = set(op.nouns)
    if not nouns or not target:
        return 0.0
    dice = 2 * len(nouns & target) / (len(nouns) + len(target))
    # The last path segment is the resource; its parents are only context.
    if op.nouns[-1] in nouns:
        dice = max(dice, 0.7 + 0.3 * dice)
    by_id = {w for w in words(op.operation_id) if w not in _READ | _LIST | _NOISE}
    if by_id:
        dice = max(dice, 2 * len(nouns & by_id) / (len(nouns) + len(by_id)))
    if verbs & _LIST:
        verb = 0.0 if op.is_item else 1.0
    elif verbs & _READ:
        verb = 1.0 if op.is_item or not op.params else 0.5
    else:
        verb = 0.5
    return 0.7 * dice + 0.3 * verb


def pair_up(
    tools: list[Tool], ops: list[Operation], manual: list[ToolMapping]
) -> tuple[list[Pair], dict[str, str]]:
    """Return the pairs to test, and the reason for every tool left out."""
    pairs: list[Pair] = []
    skipped: dict[str, str] = {}
    by_shape = {o.shape: o for o in ops}
    names = {t.name for t in tools}
    for wanted in manual:
        if wanted.tool not in names:
            raise ConfigError(f"mappings: the MCP server offers no tool named {wanted.tool!r}")
    overrides = {m.tool: m for m in manual}

    for tool in tools:
        entry = overrides.get(tool.name)
        if entry:
            if entry.operation is None:
                skipped[tool.name] = "excluded by the configuration"
                continue
            op = parse_operation(entry.operation)
            op = by_shape.get(op.shape, op) if not entry.args else op
            args = entry.args or match_args(
                Tool(tool.name, {**tool.schema, "required": [
                    r for r in tool.required if r not in entry.fixed
                ]}), op
            )
            if args is None or set(args.values()) != set(op.params):
                raise ConfigError(f"mappings: {tool.name}: args must cover {op.params}")
            pairs.append(Pair(tool, op, args, entry.fixed, manual=True))
            continue
        unsafe = tool.why_unsafe()
        if unsafe:
            skipped[tool.name] = f"not called: {unsafe}"
            continue
        ranked = []
        for op in ops:
            if op.required_query:
                continue
            args = match_args(tool, op)
            if args is not None:
                ranked.append((score(tool, op), op, args))
        ranked.sort(key=lambda r: -r[0])
        if not ranked or ranked[0][0] < THRESHOLD:
            skipped[tool.name] = "no REST operation matches"
        elif len(ranked) > 1 and ranked[0][0] - ranked[1][0] < 0.02:
            skipped[tool.name] = f"ambiguous: {ranked[0][1].key} or {ranked[1][1].key}"
        else:
            best = ranked[0]
            pairs.append(Pair(tool, best[1], best[2], score=round(best[0], 2)))
    return pairs, skipped
