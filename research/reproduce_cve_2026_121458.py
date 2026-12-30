"""Reproduce CVE-2026-121458 (Instatic < 0.0.21) in throwaway local containers.

Starts the vulnerable 0.0.20 and the fixed 0.0.21 official images on 127.0.0.1, gives two
authors one private draft each, and runs authzdrift against both. Needs Docker.

    python research/reproduce_cve_2026_121458.py
"""

from __future__ import annotations

import base64
import os
import secrets
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import anyio
import httpx2

from authzdrift.config import Config, parse
from authzdrift.engine import Report, scan
from authzdrift.report import terminal

IMAGE = "ghcr.io/corebunch/instatic"
AUTHOR = ["content.create", "content.edit.own", "ai.chat", "ai.providers.manage",
          "data.custom.tables.read", "data.system.tables.read"]
EDITOR = [*AUTHOR, "content.edit.any", "content.manage"]
CMS = "/admin/api/cms"


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout


def client(base: str) -> httpx2.Client:
    return httpx2.Client(base_url=base, headers={"Origin": base}, timeout=20)


def post(http: httpx2.Client, path: str, body: dict) -> dict:
    response = http.post(path, json=body)
    if response.status_code >= 300:
        raise RuntimeError(f"POST {path}: {response.status_code} {response.text[:300]}")
    return response.json()


def sign_in(base: str, email: str, password: str) -> httpx2.Client:
    http = client(base)
    post(http, f"{CMS}/login", {"email": email, "password": password})
    post(http, f"{CMS}/auth/step-up", {"password": password})
    return http


def provision(base: str) -> Config:
    password = secrets.token_urlsafe(16)
    with client(base) as http:
        post(http, f"{CMS}/setup", {"siteName": "Lab", "email": "owner@lab.test",
                                    "password": password})
    owner = sign_in(base, "owner@lab.test", password)
    identities, rows = [], []
    for name, caps in (("alice", AUTHOR), ("bob", AUTHOR), ("editor", EDITOR)):
        role = post(owner, f"{CMS}/roles", {"name": f"Lab {name}", "capabilities": caps})["role"]
        email = f"{name}@lab.test"
        post(owner, f"{CMS}/users", {"email": email, "displayName": name, "password": password,
                                     "roleId": role["id"]})
        user = sign_in(base, email, password)
        draft = {"title": f"Unpublished draft by {name}", "slug": f"draft-{name}",
                 "body": f"Private text {secrets.token_hex(8)}"}
        rows.append(post(user, f"{CMS}/data/tables/posts/rows", {"cells": draft}))
        token = post(user, "/admin/api/ai/mcp/access-tokens",
                     {"label": "lab", "capabilities": caps})["accessToken"]
        cookie = "; ".join(f"{k}={v}" for k, v in user.cookies.items())
        identities.append({"name": name, "rest_headers": {"Cookie": cookie},
                           "mcp_headers": {"Authorization": f"Bearer {token}"}})
    return parse({
        "rest": {"base_url": base, "operations": [
            f"GET {CMS}/data/tables",
            f"GET {CMS}/data/tables/{{tableId}}/rows",
            f"GET {CMS}/data/rows/{{rowId}}",
        ]},
        "mcp": {"url": f"{base}/_instatic/mcp"},
        "identities": identities,
        "mappings": [
            {"tool": "content_get_document", "operation": f"GET {CMS}/data/rows/{{rowId}}",
             "args": {"documentId": "rowId"}},
            {"tool": "content_list_documents",
             "operation": f"GET {CMS}/data/tables/{{tableId}}/rows",
             "args": {"tableId": "tableId"}},
        ],
        "seeds": {
            f"GET {CMS}/data/tables/{{tableId}}/rows": [{"tableId": "posts"}],
            f"GET {CMS}/data/rows/{{rowId}}": [{"rowId": r["row"]["id"]} for r in rows],
        },
        "limits": {"rate": 50},
    }, source="instatic")


def run(version: str) -> Report:
    name = f"authzdrift-instatic-{version.replace('.', '-')}-{secrets.token_hex(3)}"
    key = base64.b64encode(os.urandom(32)).decode()
    port = 20000 + secrets.randbelow(20000)
    base = f"http://127.0.0.1:{port}"
    docker("run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:3001",
           "--memory", "1g", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "-e", "DATABASE_URL=sqlite:/app/data/cms.db", "-e", f"INSTATIC_SECRET_KEY={key}",
           "-e", f"PUBLIC_ORIGIN={base}", f"{IMAGE}:{version}")
    try:
        deadline = time.monotonic() + 60
        while True:
            try:
                if httpx2.get(f"{base}{CMS}/setup/status").status_code == 200:
                    break
            except httpx2.HTTPError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError(f"{version} did not start:\n{docker('logs', name)[-1500:]}")
            time.sleep(0.5)
        return anyio.run(scan, provision(base))
    finally:
        docker("rm", "-f", name)


def main() -> int:
    versions = ("0.0.20", "0.0.21")
    with ThreadPoolExecutor() as pool:
        reports = dict(zip(versions, pool.map(run, versions), strict=True))
    for version, report in reports.items():
        print(f"=== Instatic {version}\n{terminal(report)}\n")
    found = {f.tool for f in reports["0.0.20"].findings if f.confidence == "confirmed"}
    ok = (
        found == {"content_get_document", "content_list_documents"}
        and not reports["0.0.21"].findings
        and all(p.verified for r in reports.values() for p in r.pairs)
    )
    print("REPRODUCED: vulnerable flagged, fixed clean" if ok else "NOT REPRODUCED as expected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
