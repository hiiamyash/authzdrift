"""Configuration loading. Every request the scanner sends goes to a host named here."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml


class ConfigError(Exception):
    """The configuration cannot be used."""


@dataclass
class Identity:
    name: str
    rest_headers: dict[str, str] = field(default_factory=dict)
    mcp_headers: dict[str, str] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)


@dataclass
class ToolMapping:
    tool: str
    operation: str | None  # "GET /path/{id}", or None to exclude the tool
    args: dict[str, str] = field(default_factory=dict)  # tool argument -> path parameter
    fixed: dict[str, Any] = field(default_factory=dict)  # tool argument -> constant


@dataclass
class Config:
    base_url: str
    identities: list[Identity]
    openapi: str | None = None
    operations: list[str] = field(default_factory=list)
    mcp_url: str | None = None
    mcp_command: str | None = None
    mcp_args: list[str] = field(default_factory=list)
    mcp_cwd: str | None = None
    mappings: list[ToolMapping] = field(default_factory=list)
    seeds: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    rate: float = 20.0
    timeout: float = 20.0
    max_objects: int = 10
    source: str = "authzdrift.yaml"


_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_TOP = {"rest", "mcp", "identities", "mappings", "seeds", "limits"}


def _expand(value: Any) -> Any:
    if isinstance(value, str):

        def sub(m: re.Match[str]) -> str:
            found = os.environ.get(m.group(1), m.group(2))
            if found is None:
                raise ConfigError(f"environment variable {m.group(1)} is not set")
            return found

        return _VAR.sub(sub, value)
    if isinstance(value, dict):
        return {k: _expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand(v) for v in value]
    return value


def _known(section: str, data: Any, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ConfigError(f"{section}: expected a mapping")
    extra = set(data) - allowed
    if extra:
        raise ConfigError(f"{section}: unknown key(s): {', '.join(sorted(map(str, extra)))}")
    return data


def _http_url(name: str, value: Any) -> str:
    parts = urlsplit(str(value))
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ConfigError(f"{name} must be an http(s) URL, got {value!r}")
    return str(value)


def _headers(name: str, value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{name}: expected a mapping of header names to values")
    return {str(k): str(v) for k, v in value.items()}


def _number(name: str, value: Any, low: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < low:
        raise ConfigError(f"limits.{name} must be a number of at least {low:g}")
    return float(value)


def load(path: str | Path) -> Config:
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path} is not valid YAML: {exc}") from exc
    return parse(raw, source=str(path), base=path.parent)


def parse(raw: Any, source: str = "authzdrift.yaml", base: Path | None = None) -> Config:
    data = _expand(_known("config", raw, _TOP))
    rest = _known("rest", data.get("rest"), {"base_url", "openapi", "operations"})
    mcp = _known("mcp", data.get("mcp"), {"url", "command", "args", "cwd"})
    limits = _known("limits", data.get("limits") or {}, {"rate", "timeout", "max_objects"})

    if not rest.get("base_url"):
        raise ConfigError("rest.base_url is required")
    if not rest.get("openapi") and not rest.get("operations"):
        raise ConfigError("rest needs openapi (a path or URL) or a list of operations")
    if bool(mcp.get("url")) == bool(mcp.get("command")):
        raise ConfigError("mcp needs exactly one of url or command")

    base_url = _http_url("rest.base_url", rest["base_url"]).rstrip("/")
    openapi = rest.get("openapi")
    if openapi:
        openapi = str(openapi)
        if "://" in openapi:
            _http_url("rest.openapi", openapi)
        elif not openapi.startswith("/") or Path(openapi).is_file():
            openapi = str((base or Path.cwd()) / openapi)
        else:
            openapi = base_url + openapi

    identities = []
    for i, item in enumerate(data.get("identities") or []):
        entry = _known(
            f"identities[{i}]", item, {"name", "headers", "rest_headers", "mcp_headers", "env"}
        )
        if not entry.get("name"):
            raise ConfigError(f"identities[{i}]: name is required")
        shared = _headers("headers", entry.get("headers"))
        identities.append(
            Identity(
                name=str(entry["name"]),
                rest_headers={**shared, **_headers("rest_headers", entry.get("rest_headers"))},
                mcp_headers={**shared, **_headers("mcp_headers", entry.get("mcp_headers"))},
                env=_headers("env", entry.get("env")),
            )
        )
    if len(identities) < 2:
        raise ConfigError("at least two identities are required")
    names = [i.name for i in identities]
    if len(set(names)) != len(names):
        raise ConfigError("identity names must be unique")
    for n, one in enumerate(identities):
        for two in identities[n + 1 :]:
            if one.rest_headers == two.rest_headers:
                raise ConfigError(f"{one.name} and {two.name} send identical REST credentials")
            same = (
                one.mcp_headers == two.mcp_headers if mcp.get("url") else one.env == two.env
            )
            if same:
                raise ConfigError(f"{one.name} and {two.name} send identical MCP credentials")

    mappings = []
    for i, item in enumerate(data.get("mappings") or []):
        entry = _known(f"mappings[{i}]", item, {"tool", "operation", "args", "fixed"})
        if not entry.get("tool") or "operation" not in entry:
            raise ConfigError(f"mappings[{i}]: tool and operation are required")
        mappings.append(
            ToolMapping(
                tool=str(entry["tool"]),
                operation=entry["operation"],
                args={str(k): str(v) for k, v in (entry.get("args") or {}).items()},
                fixed=dict(entry.get("fixed") or {}),
            )
        )

    seeds = data.get("seeds") or {}
    if not isinstance(seeds, dict) or not all(
        isinstance(v, list) and all(isinstance(b, dict) for b in v) for v in seeds.values()
    ):
        raise ConfigError("seeds must map an operation to a list of {parameter: value} mappings")

    return Config(
        base_url=base_url,
        openapi=openapi,
        operations=[str(o) for o in rest.get("operations") or []],
        mcp_url=_http_url("mcp.url", mcp["url"]) if mcp.get("url") else None,
        mcp_command=mcp.get("command"),
        mcp_args=[str(a) for a in mcp.get("args") or []],
        mcp_cwd=mcp.get("cwd"),
        identities=identities,
        mappings=mappings,
        seeds=seeds,
        rate=_number("rate", limits.get("rate", 20), 0.1),
        timeout=_number("timeout", limits.get("timeout", 20), 0.1),
        max_objects=int(_number("max_objects", limits.get("max_objects", 10), 1)),
        source=source,
    )
