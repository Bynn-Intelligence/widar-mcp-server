"""Who may reach the HTTP transport: the Host and Origin a request names.

A server bound to a loopback address answers only a request whose Host is
that address or `localhost` at its port, so a web page cannot reach it
through a name it rebinds to 127.0.0.1. A browser's request carries an
Origin; one outside `MCP_ALLOWED_ORIGINS` is refused, so a page the user
opens cannot drive the tools. An agent's client sends no Origin. Both
refusals are 403 before the request reaches a tool.
"""

from __future__ import annotations

import json
import os
from typing import Any, Awaitable, Callable

LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict]]
Send = Callable[[dict], Awaitable[None]]


def listed(name: str) -> set[str]:
    return {v.strip().lower().rstrip("/") for v in (os.environ.get(name) or "").split(",") if v.strip()}


def allowed_hosts(host: str, port: int) -> set[str] | None:
    """The Host values a request may name: `MCP_ALLOWED_HOSTS` when set,
    the loopback names at the port when bound to loopback, else any."""
    hosts = listed("MCP_ALLOWED_HOSTS")
    if hosts:
        return hosts
    if host.lower() in LOOPBACK:
        return {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
    return None


def allowed_origins(host: str, port: int) -> set[str]:
    origins = listed("MCP_ALLOWED_ORIGINS")
    if host.lower() in LOOPBACK:
        origins |= {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
    return origins


class Guard:
    def __init__(self, app: Callable, host: str, port: int) -> None:
        self.app = app
        self.hosts = allowed_hosts(host, port)
        self.origins = allowed_origins(host, port)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        host = headers.get("host", "").strip().lower()
        origin = headers.get("origin", "").strip().lower().rstrip("/")
        if self.hosts is not None and host not in self.hosts:
            await refuse(send, "host_not_allowed", "This server does not answer for that host.")
            return
        if origin and origin not in self.origins:
            await refuse(send, "origin_not_allowed", "This server does not answer a web page from that origin.")
            return
        await self.app(scope, receive, send)


async def refuse(send: Send, code: str, message: str) -> None:
    body = json.dumps({"error": {"status": 403, "code": code, "message": message}}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": 403,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})
