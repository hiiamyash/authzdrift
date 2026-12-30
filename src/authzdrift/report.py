"""Rendering a report as terminal text, Markdown, JSON or SARIF."""

from __future__ import annotations

import json
import re
from typing import Any

from . import __version__
from .engine import KINDS, Finding, Report


def clean(text: Any) -> str:
    """Strip control characters: names and ids come from the server under test."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "?", str(text))


def cell(text: Any) -> str:
    return re.sub(r"([|`<>\[\]*_\\])", r"\\\1", clean(text))


def explain(f: Finding) -> str:
    first = f.instances[0]
    got = f"MCP returned {', '.join(first.fields[:6])}"
    rest = f"REST answered {first.identity} with {first.rest_status}"
    if f.confidence == "confirmed":
        return f"{rest}. {got}, which REST showed only to {first.witness}."
    if first.witness:
        return (
            f"{rest}. {got}, which REST showed only to {first.witness}. "
            "Paging or filtering could explain it: review it."
        )
    return f"{rest}. {got}. No REST response proves who may see this: review it."


def summary(r: Report) -> str:
    sure = sum(f.confidence == "confirmed" for f in r.findings)
    good = sum(p.verified for p in r.pairs)
    return (
        f"{sure} confirmed, {len(r.findings) - sure} suspected; "
        f"{good}/{len(r.pairs)} pairs verified, {len(r.skipped)} tools not tested, "
        f"{r.requests} requests"
    )


def terminal(r: Report) -> str:
    out = []
    for f in r.findings:
        first = f.instances[0]
        out += [
            f"[{f.severity.upper()}] {f.title}  ({f.confidence}, {f.cwe}, id {f.id})",
            f"  tool       {clean(f.tool)}({clean(json.dumps(first.arguments))})",
            f"  REST       GET {clean(first.path)}",
            f"  evidence   {clean(explain(f))}",
            f"  affected   {', '.join(sorted({i.identity for i in f.instances}))}"
            f" ({len(f.instances)} case(s))",
            "",
        ]
    out.append("Pairs")
    for p in r.pairs:
        state = "verified" if p.verified else "UNVERIFIED"
        extra = f", {p.inconclusive} inconclusive" if p.inconclusive else ""
        extra += f", {p.stricter} stricter over MCP" if p.stricter else ""
        out.append(
            f"  {clean(p.tool)} = {clean(p.operation)}  "
            f"[{state}, {p.comparisons} comparisons{extra}]"
        )
    if r.skipped:
        out += ["", "Not tested"]
        out += [f"  {clean(k)}: {clean(v)}" for k, v in r.skipped.items()]
    if r.warnings:
        out += ["", "Warnings"] + [f"  {clean(w)}" for w in r.warnings]
    if not r.proved:
        out += ["", "Nothing was proved: no tool returned data matching its REST operation."]
    return "\n".join([*out, "", summary(r)])


def markdown(r: Report) -> str:
    out = ["# authzdrift report", "", cell(summary(r)), "", "## Findings", ""]
    if not r.findings:
        out += ["None.", ""]
    for f in r.findings:
        first = f.instances[0]
        out += [
            f"### {f.title}: {cell(f.tool)}",
            "",
            f"- Severity: {f.severity} ({f.confidence}), {f.cwe}, id {f.id}",
            f"- REST operation: {cell(f.operation)}",
            f"- Request: GET {cell(first.path)}",
            f"- Tool arguments: {cell(json.dumps(first.arguments))}",
            f"- Evidence: {cell(explain(f))}",
            f"- Affected identities: {cell(', '.join(sorted({i.identity for i in f.instances})))}",
            "",
        ]
    out += ["## Coverage", "", "| Tool | REST operation | Verified | Comparisons |",
            "| --- | --- | --- | --- |"]
    out += [
        f"| {cell(p.tool)} | {cell(p.operation)} | {'yes' if p.verified else 'no'} "
        f"| {p.comparisons} |"
        for p in r.pairs
    ]
    if r.skipped:
        out += ["", "Not tested:", ""]
        out += [f"- {cell(k)}: {cell(v)}" for k, v in r.skipped.items()]
    if r.warnings:
        out += ["", "Warnings:", ""] + [f"- {cell(w)}" for w in r.warnings]
    return "\n".join(out) + "\n"


def sarif(r: Report) -> str:
    level = {"high": "error", "medium": "warning", "low": "note"}
    score = {"high": "8.0", "medium": "5.5", "low": "3.0"}
    rules = [
        {
            "id": kind,
            "shortDescription": {"text": title},
            "properties": {
                "tags": ["security", f"external/cwe/{cwe.lower()}"],
                "security-severity": score[severity],
            },
        }
        for kind, (severity, cwe, title) in KINDS.items()
    ]
    results = [
        {
            "ruleId": f.kind,
            "level": level[f.severity],
            "message": {"text": f"{clean(f.tool)}: {clean(explain(f))}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": r.source.replace("\\", "/")},
                        "region": {"startLine": 1},
                    },
                    "logicalLocations": [{"name": clean(f.tool), "kind": "function"}],
                }
            ],
            "partialFingerprints": {"authzdrift/v1": f.id},
            "properties": {"confidence": f.confidence, "operation": f.operation},
        }
        for f in r.findings
    ]
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {"name": "authzdrift", "version": __version__, "rules": rules}
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"


def as_json(r: Report) -> str:
    return json.dumps(r.to_dict(), indent=2, default=str) + "\n"


FORMATS = {"terminal": terminal, "markdown": markdown, "json": as_json, "sarif": sarif}
