import pytest

from authzdrift.clients import fill
from authzdrift.compare import (
    Verdict,
    contains,
    identifier,
    judge_mcp,
    judge_rest,
    records,
    strong,
    values,
    without_inputs,
)
from authzdrift.config import Config, ConfigError, ToolMapping, parse
from authzdrift.engine import public_url
from authzdrift.mapping import (
    Operation,
    Tool,
    match_args,
    pair_up,
    parse_openapi,
    parse_operation,
    singular,
    words,
)
from authzdrift.report import cell, clean


def tool(name, *required, **types):
    props = {a: {"type": types.get(a, "string")} for a in (*required, *types)}
    return Tool(name, {"properties": props, "required": list(required)})


def raw(**changes):
    base = {
        "rest": {"base_url": "http://x.test", "operations": ["GET /a"]},
        "mcp": {"url": "http://x.test/mcp"},
        "identities": [
            {"name": "a", "headers": {"Authorization": "1"}},
            {"name": "b", "headers": {"Authorization": "2"}},
        ],
    }
    return {**base, **changes}


# Configuration


def test_config_defaults():
    config = parse(raw())
    assert isinstance(config, Config)
    assert (config.rate, config.max_objects) == (20, 10)


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"identities": [{"name": "a"}]}, "two identities"),
        ({"identities": [{"name": "a"}, {"name": "a", "headers": {"x": "1"}}]}, "unique"),
        ({"identities": [{"name": "a"}, {"name": "b"}]}, "identical REST"),
        ({"mcp": {}}, "exactly one"),
        ({"mcp": {"url": "file:///etc/passwd"}}, "http"),
        ({"rest": {"base_url": "http://x"}}, "openapi"),
        ({"typo": 1}, "unknown key"),
        ({"limits": {"rate": 0}}, "limits.rate"),
        ({"limits": {"rate": "fast"}}, "limits.rate"),
        ({"seeds": {"GET /a/{id}": "x"}}, "seeds"),
        ({"identities": [
            {"name": "a", "headers": {"A": "1"}, "mcp_headers": {"A": "x"}},
            {"name": "b", "headers": {"A": "2"}, "mcp_headers": {"A": "x"}},
        ]}, "identical MCP"),
    ],
)
def test_config_rejects(changes, message):
    with pytest.raises(ConfigError, match=message):
        parse(raw(**changes))


def test_config_expands_environment(monkeypatch):
    monkeypatch.setenv("TOK", "s3cret")
    ids = [
        {"name": "a", "headers": {"Authorization": "Bearer ${TOK}"}},
        {"name": "b", "headers": {"Authorization": "${NOPE:-fallback}"}},
    ]
    config = parse(raw(identities=ids))
    assert config.identities[0].rest_headers["Authorization"] == "Bearer s3cret"
    assert config.identities[1].mcp_headers["Authorization"] == "fallback"
    with pytest.raises(ConfigError, match="MISSING_ONE"):
        parse(raw(identities=[{"name": "a", "headers": {"A": "${MISSING_ONE}"}}, ids[1]]))


# Pairing


@pytest.mark.parametrize("text, out", [
    ("getUserProfile", ["get", "user", "profile"]), ("list_invoices", ["list", "invoice"]),
    ("HTTPServer-ID", ["http", "server", "id"]), ("companies", ["company"]),
])
def test_words(text, out):
    assert words(text) == out


def test_singular_leaves_non_plurals():
    assert [singular(w) for w in ("status", "address", "boxes")] == ["status", "address", "box"]


@pytest.mark.parametrize("name, required, path, expected", [
    ("get_document", ["document_id"], "/documents/{id}", {"document_id": "id"}),
    ("get_document", ["id"], "/documents/{documentId}", {"id": "documentId"}),
    ("get_task", ["project_id", "task_id"], "/projects/{pid}/tasks/{tid}",
     {"project_id": "pid", "task_id": "tid"}),
    ("read_page", ["slug"], "/pages/{slug}", {"slug": "slug"}),
    ("get_document", [], "/documents/{id}", None),
    ("get_document", ["id", "reason"], "/documents/{id}", None),
])
def test_match_args(name, required, path, expected):
    assert match_args(tool(name, *required), Operation(path)) == expected


def pairs(tools, *paths, manual=()):
    found, skipped = pair_up(tools, [Operation(p) for p in paths], list(manual))
    return {p.tool.name: p.operation.path for p in found}, skipped


def test_pairing_picks_the_right_operation():
    paths = ("/v1/orders", "/v1/orders/{id}", "/v1/orders/{id}/items", "/v1/customers/{id}")
    found, skipped = pairs(
        [tool("list_orders"), tool("get_order", "order_id"), tool("list_order_items", "order_id"),
         tool("get_weather", "city")], *paths)
    assert found == {
        "list_orders": paths[0], "get_order": paths[1], "list_order_items": paths[2]
    }
    assert skipped == {"get_weather": "no REST operation matches"}


def test_pairing_refuses_to_guess():
    found, skipped = pairs([tool("list_users")], "/admin/users", "/team/users")
    assert found == {}
    assert skipped["list_users"].startswith("ambiguous")


@pytest.mark.parametrize("one", [
    tool("delete_order", "id"), tool("orderCancel", "id"),
    Tool("get_order", {"properties": {"id": {}}}, read_only=False),
    Tool("order", {"properties": {"id": {}}}, destructive=True),
    Tool("update_order", {"properties": {"id": {}}}, read_only=True),
])
def test_unsafe_tools_are_skipped(one):
    found, skipped = pairs([one], "/orders/{id}")
    assert found == {} and "not called" in skipped[one.name]


def test_manual_mapping():
    entry = ToolMapping("fetch", "GET /docs/{id}", {"key": "id"}, {"mode": "full"})
    found, _ = pair_up([tool("fetch", "key", "mode")], [], [entry])
    assert found[0].arguments({"id": 7}) == {"mode": "full", "key": "7"}
    with pytest.raises(ConfigError, match="no tool named"):
        pair_up([], [], [entry])
    assert pairs([tool("list_x")], "/x", manual=[ToolMapping("list_x", None)])[0] == {}


def test_openapi():
    doc = {
        "swagger": "2.0", "basePath": "/v2",
        "parameters": {"q": {"name": "q", "in": "query", "required": True}},
        "paths": {
            "/a": {"get": {"operationId": "listA"}, "post": {}},
            "/b": {"post": {}},
            "/c": {"get": {"parameters": [{"$ref": "#/parameters/q"}]}},
            "/d": {"get": {"parameters": [{"$ref": "http://evil.test/x"}]}},
        },
    }
    ops = parse_openapi(doc)
    assert [(o.path, o.required_query) for o in ops] == [
        ("/v2/a", ()), ("/v2/c", ("q",)), ("/v2/d", ())
    ]
    with pytest.raises(ConfigError):
        parse_openapi({"openapi": "3.1.0"})
    with pytest.raises(ConfigError):
        parse_operation("DELETE /a")


# Judging


@pytest.mark.parametrize("status, verdict", [
    (200, "allow"), (204, "allow"), (401, "deny"), (403, "deny"), (404, "deny"),
    (302, "error"), (429, "error"), (500, "error"),
])
def test_judge_rest(status, verdict):
    assert judge_rest(status, None).verdict is Verdict(verdict)


@pytest.mark.parametrize("args, verdict", [
    ((False, None, '{"id": 1, "title": "x"}'), "allow"),
    ((False, {"result": '{"id": 1}'}, ""), "allow"),
    ((False, {"result": []}, ""), "allow"),
    ((False, None, "null"), "deny"),
    ((False, None, ""), "deny"),
    ((False, {"ok": False, "error": "Document 9 not found."}, ""), "deny"),
    ((False, None, '{"error": "database is locked"}'), "error"),
    ((False, None, "You are not allowed to read this."), "deny"),
    ((True, None, "permission denied"), "deny"),
    ((True, None, "1 validation error for get_doc"), "error"),
    ((True, None, "Error executing tool get_doc"), "error"),
])
def test_judge_mcp(args, verdict):
    assert judge_mcp(*args).verdict is Verdict(verdict)


def test_contains_matches_fields_and_long_text():
    want = values({"ownerName": "Alice Moreau", "n": 5})
    assert contains({"x": {"owner_name": "Alice Moreau"}}, want) == {("ownername", "Alice Moreau")}
    assert contains("written by Alice Moreau.", want) == {("ownername", "Alice Moreau")}
    assert contains("xAlice Moreaux", want) == set()
    assert contains("room 5", want) == set()


def test_echoed_input_is_not_a_leak():
    assert without_inputs(values({"id": "doc-12345"}), ["doc-12345"]) == set()


def test_strong_needs_specific_values():
    assert not strong({("status", "open")})
    assert strong({("title", "Merger plan")})
    assert strong({("a", "1"), ("b", "2")})


def test_records_and_identifier():
    assert records({"meta": {"n": 1}, "data": {"items": [{"id": 1}]}}) == [{"id": 1}]
    assert identifier({"documentId": "d", "id": 1}, "document_id") == "d"
    assert identifier({"slug": "s", "id": 1}, "page_slug") == "s"
    assert identifier({"id": True}, "id") is None


# Untrusted text


def test_paths_are_quoted():
    assert fill("/a/{id}", {"id": "../admin?x=1"}) == "/a/..%2Fadmin%3Fx%3D1"


def test_output_is_neutralised():
    assert clean("a\x1b[31m\nb") == "a?[31m?b"
    assert cell("<img>|`x`") == r"\<img\>\|\`x\`"
    assert public_url("http://u:p@h.test/mcp?token=1") == "http://h.test/mcp"
