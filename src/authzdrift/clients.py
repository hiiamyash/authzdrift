"""Network access: a REST client and one MCP session per identity."""

from __future__ import annotations

import json
import time
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import anyio
import httpx2
import yaml
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

from . import __version__
from .compare import Reply, Verdict, judge_mcp, judge_rest
from .config import Config, ConfigError, Identity
from .mapping import Operation, Tool, parse_openapi, parse_operation

MAX_BODY = 5_000_000


class Pace:
    """Spaces requests evenly across every identity and both interfaces."""

    def __init__(self, rate: float) -> None:
        self.gap = 1 / rate
        self.next = 0.0
        self.sent = 0

    async def wait(self) -> None:
        now = time.monotonic()
        at = max(now, self.next)
        self.next = at + self.gap
        self.sent += 1
        if at > now:
            await anyio.sleep(at - now)


class Session:
    """Every connection the scan holds open. Use as an async context manager."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.pace = Pace(config.rate)
        self.stack = AsyncExitStack()
        self.mcp: dict[str, Client] = {}
        self.failed: dict[str, str] = {}
        self.http: httpx2.AsyncClient

    async def __aenter__(self) -> Session:
        await self.stack.__aenter__()
        # Redirects are never followed: they could carry credentials to another host.
        self.http = await self.stack.enter_async_context(
            httpx2.AsyncClient(
                timeout=self.config.timeout,
                follow_redirects=False,
                headers={"User-Agent": f"authzdrift/{__version__}", "Accept": "application/json"},
            )
        )
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.stack.__aexit__(*exc)

    async def connect(self, identity: Identity) -> None:
        """Open this identity's MCP session, recording a failure instead of raising."""
        config = self.config
        local = AsyncExitStack()
        await local.__aenter__()
        try:
            target: Any
            if config.mcp_url:
                http = await local.enter_async_context(
                    httpx2.AsyncClient(headers=identity.mcp_headers, timeout=config.timeout)
                )
                target = streamable_http_client(config.mcp_url, http_client=http)
            else:
                target = StdioServerParameters(
                    command=str(config.mcp_command),
                    args=config.mcp_args,
                    env=identity.env,
                    cwd=config.mcp_cwd,
                )
            client = Client(
                target,
                read_timeout_seconds=config.timeout,
                validate_tool_results=False,
                cache=None,
            )
            self.mcp[identity.name] = await local.enter_async_context(client)
        except Exception as exc:
            self.failed[identity.name] = describe(exc)
            await local.aclose()
            return
        self.stack.push_async_exit(local.__aexit__)

    async def tools(self, identity: Identity) -> list[Tool]:
        client = self.mcp[identity.name]
        out: list[Tool] = []
        cursor: str | None = None
        for _ in range(50):
            await self.pace.wait()
            page = await client.list_tools(cursor=cursor)
            for t in page.tools:
                hints = t.annotations
                out.append(
                    Tool(
                        t.name,
                        dict(t.input_schema or {}),
                        hints.read_only_hint if hints else None,
                        hints.destructive_hint if hints else None,
                    )
                )
            cursor = page.next_cursor
            if not cursor:
                break
        return out

    async def call(self, identity: Identity, tool: str, arguments: dict[str, Any]) -> Reply:
        await self.pace.wait()
        try:
            result: Any = await self.mcp[identity.name].call_tool(tool, arguments)
        except Exception as exc:
            note = describe(exc)
            reply = judge_mcp(True, None, note)
            return Reply(reply.verdict, None, note=note)
        text = "\n".join(getattr(c, "text", "") or "" for c in result.content or [])
        return judge_mcp(bool(result.is_error), result.structured_content, text)

    async def get(self, identity: Identity, path: str) -> Reply:
        await self.pace.wait()
        try:
            response = await self.http.get(
                self.config.base_url + path, headers=identity.rest_headers
            )
        except httpx2.HTTPError as exc:
            return Reply(Verdict.ERROR, note=describe(exc))
        if len(response.content) > MAX_BODY:
            return Reply(Verdict.ERROR, status=response.status_code, note="response too large")
        try:
            body = response.json()
        except ValueError:
            body = response.text
        return judge_rest(response.status_code, body)

    async def operations(self) -> list[Operation]:
        extra = [parse_operation(o) for o in self.config.operations]
        if not self.config.openapi:
            return extra
        source = self.config.openapi
        try:
            if "://" in source:
                same = urlsplit(source)[:2] == urlsplit(self.config.base_url)[:2]
                headers = self.config.identities[0].rest_headers if same else {}
                await self.pace.wait()
                response = await self.http.get(source, headers=headers)
                if response.status_code != 200:
                    raise ConfigError(f"{source} answered HTTP {response.status_code}")
                text = response.text
            else:
                text = Path(source).read_text(encoding="utf-8")
            try:
                document = json.loads(text)
            except ValueError:
                document = yaml.safe_load(text)
        except (httpx2.HTTPError, OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            raise ConfigError(f"cannot load OpenAPI from {source}: {describe(exc)}") from exc
        known = {o.shape for o in extra}
        return extra + [o for o in parse_openapi(document) if o.shape not in known]


def fill(path: str, binding: dict[str, Any]) -> str:
    for key, value in binding.items():
        path = path.replace("{" + key + "}", quote(str(value), safe=""))
    return path


def describe(exc: BaseException) -> str:
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return f"{type(exc).__name__}: {exc}".strip(": ").split("\n")[0][:300]

