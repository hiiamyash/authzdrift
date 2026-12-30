"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from functools import partial
from pathlib import Path

import anyio

from . import __version__
from .clients import Session
from .config import Config, ConfigError, load, parse
from .engine import Report, Scanner, replay, scan
from .report import FORMATS, clean

CLEAN, FINDINGS, BAD_INPUT, NOTHING_PROVED = 0, 1, 2, 3


def _parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(
        prog="authzdrift",
        description="Find data that MCP tools hand to users whom the REST API refuses.",
        epilog="Exit codes: 0 clean, 1 findings, 2 bad input, 3 nothing was proved. "
        "Only scan systems you own or are authorised to test.",
    )
    top.add_argument("--version", action="version", version=f"authzdrift {__version__}")
    sub = top.add_subparsers(dest="command", required=True)

    def outputs(p: argparse.ArgumentParser) -> None:
        p.add_argument("-f", "--format", choices=FORMATS, default="terminal")
        p.add_argument("-o", "--output", type=Path, help="write here instead of stdout")
        p.add_argument("--json", type=Path, metavar="FILE", help="also save JSON, for replay")
        p.add_argument("--confirmed-only", action="store_true",
                       help="exit 1 only for confirmed findings")
        p.add_argument("-q", "--quiet", action="store_true", help="no progress on stderr")

    p = sub.add_parser("scan", help="compare the two interfaces")
    p.add_argument("config", type=Path)
    outputs(p)
    p = sub.add_parser("plan", help="show the tool-to-REST pairs without calling any tool")
    p.add_argument("config", type=Path)
    p = sub.add_parser("replay", help="repeat the findings of a saved JSON report")
    p.add_argument("config", type=Path)
    p.add_argument("report", type=Path)
    p.add_argument("--id", help="only the finding whose id starts with this")
    p = sub.add_parser("demo", help="scan the bundled vulnerable app on localhost")
    p.add_argument("--secure", action="store_true", help="scan the fixed version instead")
    outputs(p)
    p = sub.add_parser("lab", help="serve the bundled app on localhost until interrupted")
    p.add_argument("--secure", action="store_true")
    p.add_argument("--port", type=int, default=8765)
    return top


def _emit(args: argparse.Namespace, report: Report) -> int:
    text = FORMATS[args.format](report)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text)
    if args.json:
        args.json.write_text(FORMATS["json"](report), encoding="utf-8")
    counted = [f for f in report.findings if f.confidence == "confirmed" or not args.confirmed_only]
    if counted:
        return FINDINGS
    return CLEAN if report.proved else NOTHING_PROVED


def _scan(args: argparse.Namespace, config: Config) -> int:
    def log(message: str) -> None:
        if not args.quiet:
            print(clean(message), file=sys.stderr)

    return _emit(args, anyio.run(scan, config, log))


async def _plan(config: Config) -> int:
    async with Session(config) as session:
        scanner = Scanner(config, session)
        pairs, skipped = await scanner.prepare()
    for pair in pairs:
        how = "configured" if pair.manual else f"score {pair.score:.2f}"
        print(f"{clean(pair.tool.name)} = {clean(pair.operation.key)}  [{how}]")
    for name, reason in skipped.items():
        print(f"{clean(name)}: {clean(reason)}")
    for warning in scanner.warnings:
        print(f"warning: {clean(warning)}", file=sys.stderr)
    return CLEAN if pairs else NOTHING_PROVED


def _replay(args: argparse.Namespace, config: Config) -> int:
    try:
        saved = json.loads(args.report.read_text(encoding="utf-8"))
        if saved["schema"] != 1:
            raise ValueError("unsupported schema")
        results = anyio.run(partial(replay, config, saved, args.id))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ConfigError(f"{args.report} is not an authzdrift JSON report: {exc}") from exc
    if not results:
        print("no matching findings in the report")
        return BAD_INPUT if args.id else CLEAN
    for r in results:
        print(f"{r.state:<12} {r.id}  {clean(r.tool)}: {clean(r.title)}")
    states = {r.state for r in results}
    if "reproduced" in states:
        return FINDINGS
    return NOTHING_PROVED if "inconclusive" in states else CLEAN


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "lab":
            from .lab import config_for, serve

            print(json.dumps(config_for(f"http://127.0.0.1:{args.port}"), indent=2))
            serve(args.secure, args.port)
            return CLEAN
        if args.command == "demo":
            from .lab import config_for, running

            with running(secure=args.secure) as url:
                return _scan(args, parse(config_for(url), source="demo"))
        config = load(args.config)
        if args.command == "plan":
            return anyio.run(_plan, config)
        if args.command == "replay":
            return _replay(args, config)
        return _scan(args, config)
    except ConfigError as exc:
        print(f"authzdrift: {exc}", file=sys.stderr)
        return BAD_INPUT
    except OSError as exc:
        print(f"authzdrift: {exc}", file=sys.stderr)
        return BAD_INPUT
    except KeyboardInterrupt:
        return 130
