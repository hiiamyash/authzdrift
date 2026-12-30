"""The scan: harvest objects, ask both interfaces the same question, compare the answers."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .clients import Session, fill
from .compare import (
    SENSITIVE,
    Leaf,
    Reply,
    Verdict,
    contains,
    identifier,
    records,
    strong,
    values,
    without_inputs,
)
from .config import Config, ConfigError, Identity
from .mapping import Operation, Pair, pair_up, parse_operation, template_shape

KINDS = {
    "object-bypass": ("high", "CWE-639", "MCP returns an object that REST refuses"),
    "function-bypass": ("high", "CWE-862", "MCP runs a function that REST refuses"),
    "list-overexposure": ("high", "CWE-639", "MCP lists objects that REST hides"),
    "field-overexposure": ("medium", "CWE-213", "MCP returns fields that REST hides"),
}

Binding = dict[str, Any]


@dataclass
class Instance:
    """One reproducible observation. Holds field names, never the leaked values."""

    identity: str
    witness: str | None
    path: str
    witness_path: str
    arguments: dict[str, Any]
    fields: list[str]
    rest_status: int | None


@dataclass
class Finding:
    id: str
    kind: str
    severity: str
    confidence: str
    cwe: str
    title: str
    tool: str
    operation: str
    instances: list[Instance] = field(default_factory=list)


@dataclass
class PairReport:
    tool: str
    operation: str
    score: float
    manual: bool
    verified: bool
    objects: int
    comparisons: int
    stricter: int
    inconclusive: int


@dataclass
class Report:
    findings: list[Finding]
    pairs: list[PairReport]
    skipped: dict[str, str]
    warnings: list[str]
    identities: list[str]
    requests: int
    base_url: str
    mcp: str
    source: str

    @property
    def proved(self) -> bool:
        return any(p.verified for p in self.pairs)

    def to_dict(self) -> dict[str, Any]:
        return {"schema": 1, **asdict(self)}


def finding_id(kind: str, tool: str, operation: str) -> str:
    return hashlib.sha256(f"{kind}|{tool}|{operation}".encode()).hexdigest()[:12]


def public_url(url: str) -> str:
    """Drop userinfo and query, where credentials hide."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"


def freeze(binding: Binding) -> tuple[tuple[str, str], ...]:
    return tuple((k, str(v)) for k, v in binding.items())


class Scanner:
    def __init__(
        self, config: Config, session: Session, log: Callable[[str], None] = lambda _: None
    ) -> None:
        self.config = config
        self.session = session
        self.log = log
        self.identities: list[Identity] = []
        self.warnings: list[str] = []
        self.ops: list[Operation] = []
        self.rest: dict[tuple[str, str], Reply] = {}
        self.seen: dict[str, set[Leaf]] = {}
        self.found: dict[str, Finding] = {}

    # Requests

    async def ask_rest(self, who: Identity, path: str) -> Reply:
        key = (who.name, path)
        if key not in self.rest:
            reply = await self.session.get(who, path)
            self.rest[key] = reply
            if reply.verdict is Verdict.ALLOW:
                self.seen.setdefault(who.name, set()).update(values(reply.body))
        return self.rest[key]

    # Setup

    async def prepare(self) -> tuple[list[Pair], dict[str, str]]:
        self.ops = await self.session.operations()
        if not self.ops:
            raise ConfigError("no GET operations to compare against")
        tools: dict[str, Any] = {}
        for who in self.config.identities:
            await self.session.connect(who)
            if who.name in self.session.failed:
                self.warnings.append(
                    f"{who.name}: MCP connection failed, identity not tested over MCP"
                    f" ({self.session.failed[who.name]})"
                )
                continue
            try:
                for tool in await self.session.tools(who):
                    tools.setdefault(tool.name, tool)
            except Exception as exc:
                self.warnings.append(f"{who.name}: tools/list failed ({type(exc).__name__})")
                continue
            self.identities.append(who)
        if not self.identities:
            return [], {}
        pairs, skipped = pair_up(list(tools.values()), self.ops, self.config.mappings)
        self.log(f"{len(tools)} tools, {len(self.ops)} GET operations, {len(pairs)} pairs")
        return pairs, skipped

    # Object discovery

    def seeds(self, op: Operation) -> list[Binding]:
        out = []
        for name, bindings in self.config.seeds.items():
            seeded = parse_operation(name)
            if seeded.shape != op.shape:
                continue
            for raw in bindings:
                if set(raw) != set(seeded.params):
                    raise ConfigError(f"seeds: {name}: each entry must give {seeded.params}")
                out.append(
                    {p: raw[q] for p, q in zip(op.params, seeded.params, strict=True)}
                )
        return out

    async def objects(self, op: Operation, depth: int = 0) -> list[Binding]:
        """Parameter values for op, collected from the lists each identity may read."""
        if not op.params:
            return [{}]
        found = {freeze(b): b for b in self.seeds(op)}
        param = op.params[-1]
        parent_path = op.path.rsplit("{" + param + "}", 1)[0].rstrip("/")
        parent = next((o for o in self.ops if o.shape == template_shape(parent_path)), None)
        if depth < 4:
            if parent and not parent.required_query:
                for outer in await self.objects(parent, depth + 1):
                    # The collection may name its parameters differently; align by position.
                    outer = dict(zip(op.params[:-1], outer.values(), strict=True))
                    for who in self.config.identities:
                        reply = await self.ask_rest(who, fill(parent_path, outer))
                        if reply.verdict is not Verdict.ALLOW:
                            continue
                        for record in records(reply.body)[: self.config.max_objects]:
                            value = identifier(record, param)
                            if value is not None:
                                binding = {**outer, param: value}
                                found.setdefault(freeze(binding), binding)
        return list(found.values())

    def crossed(self, op: Operation, bindings: list[Binding]) -> list[tuple[Binding, Binding]]:
        """Nested objects requested through somebody else's parent: (request, real object)."""
        if len(op.params) < 2 or not op.is_item:
            return []
        last = op.params[-1]
        parents = {freeze({k: v for k, v in b.items() if k != last}): b for b in bindings}
        real = {freeze(b) for b in bindings}
        out = []
        for b in bindings:
            for other in parents.values():
                mixed = {**other, last: b[last]}
                if freeze(mixed) not in real:
                    out.append((mixed, b))
        return out[: self.config.max_objects * 4]

    # Comparison

    async def run(self) -> Report:
        pairs, skipped = await self.prepare()
        plan = []
        for pair in pairs:
            bindings = await self.objects(pair.operation)
            cases = [(b, b) for b in bindings] + self.crossed(pair.operation, bindings)
            # Collect every REST answer first: `seen` must be complete before judging.
            for asked, _ in cases:
                for who in self.config.identities:
                    await self.ask_rest(who, fill(pair.operation.path, asked))
            plan.append((pair, bindings, cases))
        self.check_credentials()

        reports = []
        for pair, bindings, cases in plan:
            self.log(f"comparing {pair.tool.name} with {pair.operation.key}")
            stats = PairReport(
                pair.tool.name, pair.operation.key, pair.score, pair.manual, False,
                len(bindings) if pair.operation.params else 0, 0, 0, 0,
            )
            for asked, real in cases:
                for who in self.identities:
                    await self.compare(pair, asked, real, who, stats)
            stats.verified = pair.verified
            reports.append(stats)
        order = {"high": 0, "medium": 1, "low": 2}
        return Report(
            findings=sorted(
                self.found.values(), key=lambda f: (order[f.severity], f.kind, f.tool)
            ),
            pairs=reports,
            skipped=dict(sorted(skipped.items())),
            warnings=self.warnings,
            identities=[i.name for i in self.config.identities],
            requests=self.session.pace.sent,
            base_url=public_url(self.config.base_url),
            mcp=public_url(self.config.mcp_url) if self.config.mcp_url
            else f"stdio:{self.config.mcp_command}",
            source=self.config.source,
        )

    def check_credentials(self) -> None:
        for who in self.config.identities:
            replies = [r for (name, _), r in self.rest.items() if name == who.name]
            if replies and all(r.status == 401 for r in replies):
                self.warnings.append(f"{who.name}: REST answered 401 to every request")

    def witnesses(self, path: str, who: Identity) -> list[tuple[Identity, Reply]]:
        out = []
        for other in self.config.identities:
            reply = self.rest.get((other.name, path))
            if other.name != who.name and reply and reply.verdict is Verdict.ALLOW:
                out.append((other, reply))
        return out

    async def compare(
        self, pair: Pair, asked: Binding, real: Binding, who: Identity, stats: PairReport
    ) -> None:
        op = pair.operation
        path, real_path = fill(op.path, asked), fill(op.path, real)
        arguments = pair.arguments(asked)
        rest = await self.ask_rest(who, path)
        mcp = await self.session.call(who, pair.tool.name, arguments)
        stats.comparisons += 1
        if rest.verdict is Verdict.ERROR or mcp.verdict is Verdict.ERROR:
            stats.inconclusive += 1
            if rest.verdict is Verdict.ERROR:
                return

        inputs = [*asked.values(), *real.values()]
        if rest.verdict is Verdict.ALLOW:
            shared = contains(mcp.body, without_inputs(values(rest.body), inputs))
            if strong(shared):
                pair.verified = True
            if mcp.verdict is Verdict.DENY:
                stats.stricter += 1

        for witness, reply in self.witnesses(real_path, who):
            hidden = without_inputs(values(reply.body), inputs) - self.seen.get(who.name, set())
            leaked = contains(mcp.body, hidden)
            if not self.telling(leaked, who):
                continue
            pair.verified = True
            confidence = "confirmed"
            leaked = await self.confirm(pair, who, witness, path, real_path, arguments, leaked)
            if not self.telling(leaked, who):
                continue
            if op.is_item or rest.verdict is Verdict.DENY:
                denied = rest.verdict is Verdict.DENY
                kind = (
                    ("object-bypass" if op.params else "function-bypass")
                    if denied
                    else "field-overexposure"
                )
            else:
                judged = await self.list_kind(op, asked, who, mcp, reply)
                if judged is None:
                    continue
                kind, confidence = judged
            self.add(kind, confidence, pair, who, witness, path, real_path, arguments, leaked, rest)
            return

        if rest.verdict is Verdict.ALLOW and mcp.verdict is Verdict.ALLOW and pair.verified:
            # Nobody's REST view shows these, so only a telling field name makes them notable.
            known = {k for name in self.seen for k, _ in self.seen[name]}
            odd = {
                (k, v)
                for k, v in values(mcp.body)
                if SENSITIVE.search(k) and k not in known and v not in map(str, inputs)
            }
            if odd:
                self.add("field-overexposure", "suspected", pair, who, None, path, real_path,
                         arguments, odd, rest)
        elif (
            rest.status in (401, 403)
            and mcp.verdict is Verdict.ALLOW
            and mcp.body != []
            and not self.witnesses(real_path, who)
        ):
            kind = "object-bypass" if op.params else "function-bypass"
            self.add(kind, "suspected", pair, who, None, path, real_path, arguments,
                     values(mcp.body), rest)

    def telling(self, leaked: set[Leaf], who: Identity) -> bool:
        """Too specific to be chance, or a field REST has never shown this identity."""
        shown = {k for k, _ in self.seen.get(who.name, set())}
        return strong(leaked) or any(k and k not in shown for k, _ in leaked)

    def detail_of(self, op: Operation) -> Operation | None:
        """The operation that reads one row of this list: /a/{}/b/{}, or else a flat /b/{}."""
        items = [o for o in self.ops if o.is_item]
        for o in items:
            if template_shape(o.path.rstrip("/").rsplit("/", 1)[0]) == op.shape:
                return o
        name = op.path.rstrip("/").rsplit("/", 1)[-1]
        flat = [o for o in items if len(o.params) == 1 and o.path.split("/")[-2] == name]
        return flat[0] if len(flat) == 1 else None

    async def list_kind(
        self, op: Operation, binding: Binding, who: Identity, mcp: Reply, reply: Reply
    ) -> tuple[str, str] | None:
        """Tell a real overexposed list from one that is merely paged or filtered differently."""
        detail = self.detail_of(op)
        param = detail.params[-1] if detail else "id"
        own = await self.ask_rest(who, fill(op.path, binding))
        mine = {str(identifier(r, param)) for r in records(own.body)}
        theirs = {str(identifier(r, param)) for r in records(reply.body)}
        got = {str(identifier(r, param)) for r in records(mcp.body)} - {"None"}
        foreign = (got & theirs) - mine
        if not foreign:
            return "field-overexposure", "confirmed"
        if detail:
            for value in sorted(foreign)[:3]:
                # A flat detail endpoint has no outer parameters to fill.
                outer = dict(zip(detail.params[:-1], binding.values(), strict=False))
                path = fill(detail.path, {**outer, param: value})
                if (await self.ask_rest(who, path)).verdict is Verdict.DENY:
                    return "list-overexposure", "confirmed"
            return None
        # With no detail endpoint to ask, paging cannot be ruled out.
        return "list-overexposure", "suspected"

    async def confirm(
        self, pair: Pair, who: Identity, witness: Identity, path: str, real_path: str,
        arguments: dict[str, Any], leaked: set[Leaf],
    ) -> set[Leaf]:
        """Repeat all three requests, so a value that changed mid-scan is not a finding."""
        reference = await self.session.get(witness, real_path)
        own = await self.session.get(who, path)
        again = await self.session.call(who, pair.tool.name, arguments)
        if reference.verdict is not Verdict.ALLOW or own.verdict is Verdict.ERROR:
            return set()
        hidden = leaked & values(reference.body)
        if own.verdict is Verdict.ALLOW:
            hidden -= values(own.body)
        return contains(again.body, hidden)

    def add(
        self, kind: str, confidence: str, pair: Pair, who: Identity, witness: Identity | None,
        path: str, real_path: str, arguments: dict[str, Any], leaked: set[Leaf], rest: Reply,
    ) -> None:
        severity, cwe, title = KINDS[kind]
        if confidence == "suspected":
            severity = "low" if severity == "medium" else "medium"
        key = finding_id(kind, pair.tool.name, pair.operation.key)
        finding = self.found.get(key)
        if finding is None or (finding.confidence, confidence) == ("suspected", "confirmed"):
            finding = self.found[key] = Finding(
                key, kind, severity, confidence, cwe, title, pair.tool.name, pair.operation.key
            )
        elif finding.confidence != confidence:
            return
        finding.instances.append(
            Instance(
                who.name, witness.name if witness else None, path, real_path, arguments,
                sorted({k or "(text)" for k, _ in leaked}), rest.status,
            )
        )


async def scan(config: Config, log: Callable[[str], None] = lambda _: None) -> Report:
    async with Session(config) as session:
        return await Scanner(config, session, log).run()


@dataclass
class Replayed:
    id: str
    title: str
    tool: str
    state: str  # reproduced, fixed or inconclusive


async def replay(config: Config, report: dict[str, Any], only: str | None = None) -> list[Replayed]:
    """Repeat the recorded requests of each finding and say whether it still holds."""
    people = {i.name: i for i in config.identities}
    out = []
    async with Session(config) as session:
        for finding in report["findings"]:
            if only and not finding["id"].startswith(only):
                continue
            states = []
            for item in finding["instances"]:
                who = people.get(item["identity"])
                witness = people.get(item["witness"]) if item["witness"] else None
                if who is None or (item["witness"] and witness is None):
                    states.append("inconclusive")
                    continue
                if who.name not in session.mcp and who.name not in session.failed:
                    await session.connect(who)
                if who.name in session.failed:
                    states.append("inconclusive")
                    continue
                states.append(await _again(session, finding, item, who, witness))
            state = next((s for s in ("reproduced", "inconclusive") if s in states), "fixed")
            out.append(Replayed(finding["id"], finding["title"], finding["tool"], state))
    return out


async def _again(
    session: Session, finding: dict[str, Any], item: dict[str, Any],
    who: Identity, witness: Identity | None,
) -> str:
    own = await session.get(who, item["path"])
    mcp = await session.call(who, finding["tool"], item["arguments"])
    if own.verdict is Verdict.ERROR or mcp.verdict is Verdict.ERROR:
        return "inconclusive"
    mine = values(own.body) if own.verdict is Verdict.ALLOW else set()
    if witness is None:
        hidden = values(mcp.body) - mine
        wanted = {f for f in item["fields"]}
        return "reproduced" if any((k or "(text)") in wanted for k, _ in hidden) else "fixed"
    reference = await session.get(witness, item["witness_path"])
    if reference.verdict is not Verdict.ALLOW:
        return "inconclusive"  # the object is gone, so silence proves nothing
    inputs = item["arguments"].values()
    wanted = set(item["fields"])
    hidden = {
        (k, v)
        for k, v in without_inputs(values(reference.body), inputs) - mine
        if (k or "(text)") in wanted
    }
    if not hidden:
        return "inconclusive"
    return "reproduced" if contains(mcp.body, hidden) else "fixed"
