"""OAuth on the HTTP transport: a member's sign-in, and an AI agent's
connect link.

A hosted assistant cannot hold a key, so it signs in by OAuth and calls
with the access token it is given, which the API admits as the member (or
the agent) within their role. This middleware gives the server what an
OAuth client looks for:

- `GET /.well-known/oauth-protected-resource[/connect[/<code>]]` answers the
  protected resource metadata (RFC 9728): the resource, widar's site as its
  authorization server, the `mcp` scope, and bearer tokens in the header
  only;
- `/connect` is a member's address: a call with no `Authorization` is
  answered 401 with `WWW-Authenticate: Bearer resource_metadata=...`, so
  the assistant finds the metadata, the member signs in, chooses the
  workspace and says yes; with its bearer token the call is served by the
  MCP endpoint itself (`MCP_PATH`);
- `/connect/<code>` is an AI agent's one-time link
  (`workspace_members_connect_link`): the same, with the link as the
  sign-in's `resource` (RFC 8707);
- the MCP endpoint itself stays open with no key, for the public checks,
  signing up and the docs; a call there to a tool that needs a key, sent
  with no `Authorization`, is answered 401 with the same challenge, so a
  client that signs in by OAuth does it then (the MCP authorization spec's
  401).

When the server is mounted under a path (`MCP_PATH=/mcp`, as at
widar.com/mcp) and the proxy passes the path on, the same addresses are
also served under it (`/mcp/connect`, `/mcp/.well-known/...`), and the
RFC 9728 form `/.well-known/oauth-protected-resource/mcp[/connect...]`.

Whether a code is live, and whose agent it names, is decided by widar's
authorization server, never here: this server keeps no state.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Awaitable, Callable, Iterable, Optional

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict]]
Send = Callable[[dict], Awaitable[None]]

WELL_KNOWN = "/.well-known/oauth-protected-resource"
# A connect code is URL-safe; whether it is live is the authorization
# server's to say.
CONNECT = re.compile(r"^/connect/([A-Za-z0-9_-]{16,128})/?$")
MEMBER = re.compile(r"^/connect/?$")

# A tool call's body is read for its tool's name up to this size; a larger
# one is passed on as it is.
MOST_BODY = 1 << 20


def public_url() -> str:
    """This server's own address, as the links name it."""
    return (os.environ.get("MCP_PUBLIC_URL") or "https://widar.com/mcp").rstrip("/")


def site_url() -> str:
    """widar's site, which runs the OAuth server (as docs_tools reads it)."""
    return (os.environ.get("WIDAR_SITE_URL") or "https://widar.com").rstrip("/")


def metadata(resource: str) -> dict:
    """The protected resource metadata (RFC 9728 section 2) of one resource."""
    return {
        "resource": resource,
        "authorization_servers": [site_url()],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
    }


def challenge(suffix: str = "") -> bytes:
    """The 401's `WWW-Authenticate`, naming the resource's metadata."""
    return f'Bearer resource_metadata="{public_url()}{WELL_KNOWN}{suffix}", scope="mcp"'.encode("latin-1")


class Connect:
    def __init__(self, app: Callable, mcp_path: str = "/", keyed: Optional[Iterable[str]] = None) -> None:
        self.app = app
        self.mcp_path = mcp_path or "/"
        # the mount, when the server is served under a path ("/mcp")
        self.prefix = self.mcp_path.rstrip("/")
        # the tools whose calls need a key (keys.needs_key): a call to one
        # with no bearer is the place to ask for a sign-in
        self.keyed = frozenset(keyed or ())

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope.get("path") or "/"
        rest = self.well_known_rest(path)
        if rest is not None:
            await self.well_known(scope, send, rest)
            return
        rel = self.relative(path)
        if rel == "/connect" or rel.startswith("/connect/"):
            member = MEMBER.match(rel)
            m = CONNECT.match(rel)
            if not (member or m):
                await answer(send, 404, {"error": {"status": 404, "code": "not_found", "message": f"This is not a connect address. Connect at {public_url()}/connect, or make an AI agent's connect link in widar, under Members."}})
                return
            if not has_bearer(scope):
                suffix = "/connect" if member else f"/connect/{m.group(1)}"
                words = "Connect with OAuth: sign in as a member of a widar workspace." if member else "Connect with OAuth: this link signs in as an AI agent of a widar workspace."
                await answer(send, 401, {"error": {"status": 401, "code": "unauthorized", "message": words}}, [(b"www-authenticate", challenge(suffix))])
                return
            # served by the MCP endpoint, with the caller's own bearer token
            scope = dict(scope, path=self.mcp_path, raw_path=self.mcp_path.encode("latin-1"))
            await self.app(scope, receive, send)
            return
        if self.keyed and scope.get("method") == "POST" and path.rstrip("/") == self.prefix and not has_bearer(scope):
            body, receive = await buffered(receive)
            if body is not None and calls_keyed(body, self.keyed):
                await answer(send, 401, {"error": {"status": 401, "code": "unauthorized", "message": "This tool needs a widar key or a member's sign-in: send it as Authorization: Bearer, or sign in by OAuth."}}, [(b"www-authenticate", challenge())])
                return
        await self.app(scope, receive, send)

    def relative(self, path: str) -> str:
        """The path within the mount: `/mcp/connect` is `/connect`."""
        if self.prefix and (path == self.prefix or path.startswith(self.prefix + "/")):
            return path[len(self.prefix) :] or "/"
        return path

    def well_known_rest(self, path: str) -> Optional[str]:
        """What follows the metadata address, in any of its forms, or None
        when the path is not one."""
        for p in (path, self.relative(path)):
            if p == WELL_KNOWN or p.startswith(WELL_KNOWN + "/"):
                rest = p[len(WELL_KNOWN) :]
                # RFC 9728 puts the resource's own path after the well-known
                if self.prefix and (rest == self.prefix or rest.startswith(self.prefix + "/")):
                    rest = rest[len(self.prefix) :]
                return rest
        return None

    async def well_known(self, scope: Scope, send: Send, rest: str) -> None:
        if scope.get("method") not in ("GET", "HEAD"):
            await answer(send, 405, {"error": {"status": 405, "code": "method_not_allowed", "message": "Read this address with GET."}}, [(b"allow", b"GET, HEAD")])
            return
        if rest in ("", "/"):
            await answer(send, 200, metadata(public_url()), cache=True)
            return
        if MEMBER.match(rest):
            await answer(send, 200, metadata(f"{public_url()}/connect"), cache=True)
            return
        m = CONNECT.match(rest)
        if not m:
            await answer(send, 404, {"error": {"status": 404, "code": "not_found", "message": "No resource at this address."}})
            return
        await answer(send, 200, metadata(f"{public_url()}/connect/{m.group(1)}"), cache=True)


def has_bearer(scope: Scope) -> bool:
    for k, v in scope.get("headers") or []:
        if k.decode("latin-1").lower() == "authorization":
            value = v.decode("latin-1").strip()
            return value.lower().startswith("bearer ") and bool(value[7:].strip())
    return False


async def buffered(receive: Receive) -> tuple[Optional[bytes], Receive]:
    """The request's body, read up to `MOST_BODY`, and a receive that
    hands the same messages on. A larger body is not kept (None)."""
    messages: list[dict] = []
    size = 0
    more = True
    while more:
        message = await receive()
        messages.append(message)
        if message["type"] != "http.request":
            break
        size += len(message.get("body", b""))
        more = message.get("more_body", False)
        if size > MOST_BODY:
            break
    body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.request") if size <= MOST_BODY and not more else None

    async def replay() -> dict:
        if messages:
            return messages.pop(0)
        return await receive()

    return body, replay


def calls_keyed(body: bytes, keyed: frozenset[str]) -> bool:
    """Whether a JSON-RPC message (or a batch) calls a tool that needs a key."""
    try:
        doc = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return False
    for msg in doc if isinstance(doc, list) else [doc]:
        if isinstance(msg, dict) and msg.get("method") == "tools/call":
            name = (msg.get("params") or {}).get("name")
            if isinstance(name, str) and name in keyed:
                return True
    return False


async def answer(send: Send, status: int, body: dict, extra: list[tuple[bytes, bytes]] | None = None, cache: bool = False) -> None:
    data = json.dumps(body).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(data)).encode())]
    headers.append((b"cache-control", b"public, max-age=300" if cache else b"no-store"))
    await send({"type": "http.response.start", "status": status, "headers": headers + (extra or [])})
    await send({"type": "http.response.body", "body": data})
