"""Awkward servers: what must not become a finding, and what must not be hidden."""

from __future__ import annotations

import itertools
import json
import sys
import textwrap

import anyio
import pytest
from mcp.server.mcpserver import Context, MCPServer
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Mount, Route

from authzdrift.cli import main
from authzdrift.config import parse
from authzdrift.engine import scan
from authzdrift.lab import config_for, running


def serve(rest, tools):
    """rest: {path: handler(user, params) -> (status, body)}; tools: {name: fn(user, id)}."""

    def route(path, handler):
        async def endpoint(request: Request):
            user = request.headers.get("authorization", "").removeprefix("Bearer ")[:-6]
            result = handler(user, request.path_params)
            return result if hasattr(result, "status_code") else JSONResponse(result[1], result[0])

        return Route(path, endpoint)

    server = MCPServer("edge", log_level="CRITICAL")

    def register(name, fn):
        def who(ctx):
            return (ctx.headers or {}).get("authorization", "").removeprefix("Bearer ")[:-6]

        if name.startswith("get_"):
            def item(id: str, ctx: Context) -> str:
                return json.dumps(fn(who(ctx), id))
            server.add_tool(item, name=name)
        else:
            def listing(ctx: Context) -> str:
                return json.dumps(fn(who(ctx), None))
            server.add_tool(listing, name=name)

    for name, fn in tools.items():
        register(name, fn)
    mcp = server.streamable_http_app()
    routes = [route(p, h) for p, h in rest.items()]
    return running(app=Starlette(
        routes=[*routes, Mount("/", app=mcp)], lifespan=mcp.router.lifespan_context))


def check(rest, tools, **extra):
    with serve(rest, tools) as url:
        config = config_for(url)
        config["rest"] = {"base_url": url, "operations": [f"GET {p}" for p in rest]}
        return anyio.run(scan, parse({**config, **extra}))


THINGS = {"1": {"id": "1", "owner": "alice", "label": "Alice's thing"},
          "2": {"id": "2", "owner": "bob", "label": "Bob's other thing"}}


def own(user):
    return [t for t in THINGS.values() if t["owner"] == user]


def item(user, params):
    row = THINGS.get(params["id"])
    return (200, row) if row and row["owner"] == user else (403, {})


def kinds(report):
    return {(f.kind, f.confidence) for f in report.findings}


def test_changing_value_is_not_a_leak():
    ticks = itertools.count(100000)
    report = check(
        {"/things": lambda u, p: (200, own(u)),
         "/things/{id}": lambda u, p: (200, {"id": p["id"], "view": next(ticks)})},
        {"get_thing": lambda u, i: {"id": i, "view": next(ticks)}},
    )
    assert report.findings == []


def test_list_without_detail_endpoint_is_only_suspected():
    report = check({"/things": lambda u, p: (200, own(u))},
                   {"list_things": lambda u, i: list(THINGS.values())})
    assert kinds(report) == {("list-overexposure", "suspected")}


def test_object_nobody_can_read_over_rest_is_suspected():
    report = check(
        {"/things/{id}": lambda u, p: (403, {})},
        {"get_thing": lambda u, i: THINGS.get(i)},
        seeds={"GET /things/{id}": [{"id": "1"}]},
    )
    assert kinds(report) == {("object-bypass", "suspected")}


def test_missing_object_is_not_suspected():
    report = check(
        {"/things/{id}": lambda u, p: (404, {})},
        {"get_thing": lambda u, i: {"message": "nothing here"}},
        seeds={"GET /things/{id}": [{"id": "9"}]},
    )
    assert report.findings == []


def test_secret_field_absent_from_rest_is_suspected():
    report = check(
        {"/things": lambda u, p: (200, own(u)), "/things/{id}": item},
        {"get_thing": lambda u, i: {**THINGS[i], "api_key": "k-918273"}
         if THINGS[i]["owner"] == u else {"error": "forbidden"}},
    )
    assert kinds(report) == {("field-overexposure", "suspected")}
    assert report.findings[0].severity == "low"


def test_leak_inside_an_error_message_is_found():
    report = check(
        {"/things": lambda u, p: (200, own(u)), "/things/{id}": item},
        {"get_thing": lambda u, i: THINGS[i] if THINGS[i]["owner"] == u
         else {"error": f"forbidden: {THINGS[i]['label']} is private"}},
    )
    assert kinds(report) == {("object-bypass", "confirmed")}


def test_same_bug_on_both_sides_is_invisible():
    """The documented blind spot: REST is the oracle, so a shared flaw shows no drift."""
    report = check(
        {"/things": lambda u, p: (200, own(u)),
         "/things/{id}": lambda u, p: (200, THINGS[p["id"]])},
        {"get_thing": lambda u, i: THINGS[i]},
    )
    assert report.findings == []


def test_redirects_are_not_followed():
    hits = []

    def elsewhere(user, params):
        hits.append(user)
        return 200, {}

    with serve({"/other": elsewhere}, {}) as other:
        report = check({"/things": lambda u, p: RedirectResponse(f"{other}/other")},
                       {"list_things": lambda u, i: []})
    assert hits == []
    assert report.pairs[0].inconclusive == 3


def test_rejected_credentials_are_reported():
    report = check(
        {"/things": lambda u, p: (200, own(u)) if u != "bob" else (401, {})},
        {"list_things": lambda u, i: own(u)},
    )
    assert any(w.startswith("bob: REST answered 401") for w in report.warnings)


def test_stdio_server(tmp_path):
    script = tmp_path / "server.py"
    script.write_text(textwrap.dedent("""
        import json, os
        from mcp.server.mcpserver import MCPServer
        s = MCPServer("s", log_level="CRITICAL")
        rows = {"1": "Alice's thing", "2": "Bob's other thing"}
        @s.tool()
        def get_thing(id: str) -> str:
            assert os.environ["WHO"]
            return json.dumps({"id": id, "label": rows[id]})
        s.run("stdio")
    """))
    rest = {"/things": lambda u, p: (200, own(u)), "/things/{id}": item}
    with serve(rest, {}) as url:
        config = config_for(url)
        config["rest"] = {"base_url": url, "operations": [f"GET {p}" for p in rest]}
        config["mcp"] = {"command": sys.executable, "args": [str(script)]}
        for one in config["identities"]:
            one["env"] = {"WHO": one["name"]}
        report = anyio.run(scan, parse(config))
    assert kinds(report) == {("object-bypass", "confirmed")}


# Command line


@pytest.fixture
def config_file(tmp_path):
    def write(config):
        path = tmp_path / "c.yaml"
        path.write_text(json.dumps(config))
        return str(path)

    return write


def test_cli_scan_then_replay(config_file, tmp_path, capsys):
    out, saved = tmp_path / "r.sarif", tmp_path / "r.json"
    with running() as url:
        path = config_file(config_for(url))
        assert main(["plan", path]) == 0
        assert "get_document = GET /api/documents/{id}" in capsys.readouterr().out
        assert main(["scan", path, "-q", "-f", "sarif", "-o", str(out), "--json", str(saved)]) == 1
        one = json.loads(saved.read_text())["findings"][0]["id"]
        assert main(["replay", path, str(saved), "--id", one]) == 1
        assert main(["replay", path, str(saved), "--id", "zzz"]) == 2
    assert json.loads(out.read_text())["version"] == "2.1.0"


def test_cli_unreachable_mcp_proves_nothing(config_file, capsys):
    with running() as url:
        config = config_for(url)
        config["mcp"]["url"] = "http://127.0.0.1:1/mcp"
        assert main(["scan", config_file(config), "-q"]) == 3
    assert "MCP connection failed" in capsys.readouterr().out


@pytest.mark.parametrize("text", ["", "a: [", "rest: 1"])
def test_cli_bad_config(tmp_path, text, capsys):
    path = tmp_path / "bad.yaml"
    path.write_text(text)
    assert main(["scan", str(path)]) == 2
    assert main(["scan", str(tmp_path / "none.yaml")]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_cli_bad_report(config_file, tmp_path):
    report = tmp_path / "r.json"
    report.write_text("[]")
    with running() as url:
        assert main(["replay", config_file(config_for(url)), str(report)]) == 2


def test_mcp_401_for_one_identity_does_not_stop_the_others():
    from authzdrift.lab import build

    app = build()

    async def guarded(scope, receive, send):
        headers = dict(scope.get("headers") or [])
        if scope.get("path") == "/mcp" and headers.get(b"authorization") == b"Bearer bob-token":
            await JSONResponse({"error": "expired"}, 401)(scope, receive, send)
        else:
            await app(scope, receive, send)

    with running(app=guarded) as url:
        report = anyio.run(scan, parse(config_for(url)))
    assert [w for w in report.warnings if w.startswith("bob: MCP connection failed")]
    assert {i.identity for f in report.findings for i in f.instances} == {"alice"}


def test_flat_detail_endpoint_confirms_a_nested_list():
    report = check(
        {"/shelves/{sid}/things": lambda u, p: (200, own(u)), "/things/{id}": item},
        {"list_shelf_things": lambda u, i: list(THINGS.values())},
        mappings=[{"tool": "list_shelf_things", "operation": "GET /shelves/{sid}/things",
                   "args": {"shelf": "sid"}}],
        seeds={"GET /shelves/{sid}/things": [{"sid": "s"}]},
    )
    assert kinds(report) == {("list-overexposure", "confirmed")}
