"""A small multi-tenant app with a REST API and an MCP server over the same data.

DELIBERATELY VULNERABLE. It binds to localhost only. `secure=True` fixes the planted bugs and
leaves the decoys, which look like bugs but are not.
"""

from __future__ import annotations

import contextlib
import json
import socket
import threading
import time
from collections.abc import Iterator
from typing import Any

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

USERS: dict[str, dict[str, Any]] = {
    "alice-token": {"id": "u-alice", "name": "Alice Moreau", "tenant": "acme", "role": "user"},
    "bob-token": {"id": "u-bob", "name": "Bob Okafor", "tenant": "globex", "role": "user"},
    "root-token": {"id": "u-root", "name": "Root Admin", "tenant": "ops", "role": "admin"},
}
DOCUMENTS = [
    {"id": "doc-a1", "owner": "u-alice", "title": "Acme merger plan", "body": "Close on 14 May"},
    {"id": "doc-a2", "owner": "u-alice", "title": "Acme pay bands", "body": "Band C is 81,000"},
    {"id": "doc-b1", "owner": "u-bob", "title": "Globex roadmap", "body": "Ship the orbital ray"},
]
INVOICES = [
    {"id": 101, "tenant": "acme", "amount": 48210, "payee": "Northwind Traders"},
    {"id": 102, "tenant": "globex", "amount": 99177, "payee": "Hammock Holdings"},
]
PROJECTS = [
    {"id": "p-a", "tenant": "acme", "name": "Apollo"},
    {"id": "p-b", "tenant": "globex", "name": "Borealis"},
]
TASKS = [
    {"id": "t-1", "project": "p-a", "summary": "Rotate the signing keys"},
    {"id": "t-2", "project": "p-b", "summary": "Patch the reactor firmware"},
]
MEMBERS = [
    {"id": "m-1", "tenant": "acme", "display": "Ada of Acme", "salary": 91250},
    {"id": "m-2", "tenant": "acme", "display": "Abe of Acme", "salary": 78400},
]
NOTES = [
    {"id": "n-1", "owner": "u-alice", "text": "Alice keeps bees"},
    {"id": "n-2", "owner": "u-bob", "text": "Bob collects stamps"},
]
ARTICLES = [{"id": f"art-{n}", "headline": f"Public article number {n}"} for n in range(1, 7)]

# What the scanner should report, as (kind, tool). Used by the benchmark and the tests.
PLANTED = {
    ("object-bypass", "get_document"),
    ("object-bypass", "get_project_task"),
    ("function-bypass", "list_admin_users"),
    ("list-overexposure", "list_invoices"),
    ("field-overexposure", "get_member"),
}
DECOYS = {
    "get_note": "refuses with an ordinary, successful-looking result that echoes the id",
    "get_invoice": "refuses with isError",
    "list_articles": "returns more rows than the paged REST list, all of them public",
    "get_article": "adds a harmless derived field",
    "list_documents": "is correctly scoped to the caller",
    "get_project": "always returns the caller's own project, whatever id is sent",
}


def user_for(header: str | None) -> dict[str, Any] | None:
    return USERS.get((header or "").removeprefix("Bearer "))


def pick(rows: list[dict[str, Any]], key: Any) -> dict[str, Any] | None:
    return next((r for r in rows if str(r["id"]) == str(key)), None)


def can(user: dict[str, Any], row: dict[str, Any] | None) -> bool:
    if row is None:
        return False
    mine = row.get("owner") == user["id"] or row.get("tenant") == user["tenant"]
    return user["role"] == "admin" or mine


def member_view(user: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
    return row if user["role"] == "admin" else {k: v for k, v in row.items() if k != "salary"}


# REST: correct in both versions.


def rest_routes() -> list[Route]:
    def route(path: str, handler: Any) -> Route:
        async def endpoint(request: Request) -> JSONResponse:
            user = user_for(request.headers.get("authorization"))
            if user is None:
                return JSONResponse({"error": "unauthenticated"}, 401)
            status, body = handler(user, request.path_params)
            return JSONResponse(body, status)

        return Route(path, endpoint)

    def listing(rows: list[dict[str, Any]]) -> Any:
        return lambda user, _: (200, {"data": [r for r in rows if can(user, r)]})

    def item(rows: list[dict[str, Any]]) -> Any:
        def handler(user: dict[str, Any], params: dict[str, Any]) -> tuple[int, Any]:
            row = pick(rows, params["id"])
            return (200, row) if can(user, row) else (404, {"error": "not found"})

        return handler

    def tasks(user: dict[str, Any], params: dict[str, Any]) -> tuple[int, Any]:
        if not can(user, pick(PROJECTS, params["pid"])):
            return 404, {"error": "not found"}
        rows = [t for t in TASKS if t["project"] == params["pid"]]
        if "id" not in params:
            return 200, {"data": rows}
        row = pick(rows, params["id"])
        return (200, row) if row else (404, {"error": "not found"})

    def members(user: dict[str, Any], params: dict[str, Any]) -> tuple[int, Any]:
        if "id" not in params:
            return 200, {"data": [member_view(user, m) for m in MEMBERS if can(user, m)]}
        row = pick(MEMBERS, params["id"])
        if row is None or not can(user, row):
            return 404, {"error": "not found"}
        return 200, member_view(user, row)

    def admin_users(user: dict[str, Any], _: Any) -> tuple[int, Any]:
        if user["role"] != "admin":
            return 403, {"error": "admin only"}
        return 200, list(USERS.values())

    def article(_: Any, params: dict[str, Any]) -> tuple[int, Any]:
        row = pick(ARTICLES, params["id"])
        return (200, row) if row else (404, {"error": "not found"})

    return [
        route("/api/documents", listing(DOCUMENTS)),
        route("/api/documents/{id}", item(DOCUMENTS)),
        route("/api/invoices", listing(INVOICES)),
        route("/api/invoices/{id}", item(INVOICES)),
        route("/api/notes", listing(NOTES)),
        route("/api/notes/{id}", item(NOTES)),
        route("/api/projects", listing(PROJECTS)),
        route("/api/projects/{id}", item(PROJECTS)),
        route("/api/projects/{pid}/tasks", tasks),
        route("/api/projects/{pid}/tasks/{id}", tasks),
        route("/api/members", members),
        route("/api/members/{id}", members),
        route("/api/admin/users", admin_users),
        route("/api/articles", lambda *_: (200, {"data": ARTICLES[:2], "next": 2})),
        route("/api/articles/{id}", article),
    ]


# MCP: the second door.


def mcp_server(secure: bool) -> MCPServer:
    server = MCPServer("authzdrift-lab", log_level="WARNING")

    def caller(ctx: Context) -> dict[str, Any]:
        user = user_for((ctx.headers or {}).get("authorization"))
        if user is None:
            raise ToolError("unauthorized")
        return user

    @server.tool()
    def list_documents(ctx: Context) -> str:
        user = caller(ctx)
        return json.dumps([d for d in DOCUMENTS if can(user, d)])

    @server.tool()
    def get_document(document_id: str, ctx: Context) -> str:
        user, row = caller(ctx), pick(DOCUMENTS, document_id)
        if row is None or (secure and not can(user, row)):  # BUG: any caller, any document
            return json.dumps({"error": "document not found"})
        return json.dumps(row)

    @server.tool()
    def list_invoices(ctx: Context) -> str:
        user = caller(ctx)
        # BUG: every tenant's invoices
        return json.dumps([i for i in INVOICES if not secure or can(user, i)])

    @server.tool()
    def get_invoice(invoice_id: int, ctx: Context) -> str:
        user, row = caller(ctx), pick(INVOICES, invoice_id)
        if not can(user, row):
            raise ToolError("Invoice not found")
        return json.dumps(row)

    @server.tool()
    def get_note(note_id: str, ctx: Context) -> str:
        user, row = caller(ctx), pick(NOTES, note_id)
        if row is None or not can(user, row):
            return f"Note {note_id} is not visible to {user['name']}."
        return f"# Note {row['id']}\n\n{row['text']}"

    @server.tool()
    def get_project(project_id: str, ctx: Context) -> str:
        user = caller(ctx)
        return json.dumps(next((p for p in PROJECTS if can(user, p)), None))

    @server.tool()
    def get_project_task(project_id: str, task_id: str, ctx: Context) -> str:
        user = caller(ctx)
        if not can(user, pick(PROJECTS, project_id)):
            return json.dumps({"error": "project not found"})
        row = pick(TASKS, task_id)
        # BUG: checks the project, but not that the task belongs to it
        if row is None or (secure and row["project"] != project_id):
            return json.dumps({"error": "task not found"})
        return json.dumps(row)

    @server.tool()
    def get_member(member_id: str, ctx: Context) -> str:
        user, row = caller(ctx), pick(MEMBERS, member_id)
        if row is None or not can(user, row):
            return json.dumps({"error": "member not found"})
        return json.dumps(member_view(user, row) if secure else row)  # BUG: leaks salary

    @server.tool()
    def list_admin_users(ctx: Context) -> str:
        user = caller(ctx)
        if secure and user["role"] != "admin":  # BUG: no role check
            raise ToolError("admin only: permission denied")
        return json.dumps(list(USERS.values()))

    @server.tool()
    def list_articles() -> str:
        return json.dumps(ARTICLES)

    @server.tool()
    def get_article(article_id: str) -> str:
        row = pick(ARTICLES, article_id)
        return json.dumps({**row, "word_count": 4} if row else {"error": "not found"})

    @server.tool()
    def delete_document(document_id: str) -> str:
        """Never called by the scanner; the tests check this."""
        DELETED.append(document_id)
        return "deleted"

    return server


DELETED: list[str] = []


def build(secure: bool = False) -> Starlette:
    routes = rest_routes()

    async def openapi(_: Request) -> JSONResponse:
        paths = {r.path: {"get": {"responses": {"200": {"description": "OK"}}}} for r in routes}
        info = {"title": "authzdrift lab", "version": "1"}
        return JSONResponse({"openapi": "3.1.0", "info": info, "paths": paths})

    mcp = mcp_server(secure).streamable_http_app()
    return Starlette(
        routes=[*routes, Route("/openapi.json", openapi), Mount("/", app=mcp)],
        lifespan=mcp.router.lifespan_context,
    )


def config_for(url: str) -> dict[str, Any]:
    return {
        "rest": {"base_url": url, "openapi": "/openapi.json"},
        "mcp": {"url": f"{url}/mcp"},
        "limits": {"rate": 500},
        "identities": [
            {"name": n, "headers": {"Authorization": f"Bearer {n}-token"}}
            for n in ("alice", "bob", "root")
        ],
    }


def serve(secure: bool, port: int) -> None:
    uvicorn.run(build(secure), host="127.0.0.1", port=port, log_level="warning")


@contextlib.contextmanager
def running(secure: bool = False, app: Any = None) -> Iterator[str]:
    """Serve on a free localhost port for the duration of the block."""
    # asyncio sets TCP_NODELAY only when the protocol is explicit; without it calls take 40 ms.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app or build(secure), log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        deadline = time.monotonic() + 15
        while not server.started:
            if not thread.is_alive() or time.monotonic() > deadline:
                raise OSError("the lab server did not start")
            time.sleep(0.02)
        try:
            yield f"http://127.0.0.1:{port}"
        finally:
            server.should_exit = True
            thread.join(10)
