"""An AI agent's connect link on the HTTP transport, and the agent's token on stdio."""

from __future__ import annotations

import httpx
import pytest
from starlette.middleware import Middleware

from widar_mcp.connect import Connect
from widar_mcp.guard import Guard
from widar_mcp.main import build

CODE = "AbC1-_x9" * 5 + "Zq7"  # a URL-safe one-time code
assert len(CODE) == 43

BASE = "http://127.0.0.1:8000"


def app():
    return build("http").http_app(
        middleware=[Middleware(Guard, host="127.0.0.1", port=8000), Middleware(Connect, mcp_path="/")],
        stateless_http=True,
        path="/",
    )


@pytest.fixture
def client():
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app()), base_url=BASE)


async def test_the_server_says_who_protects_it(client, monkeypatch):
    monkeypatch.delenv("MCP_PUBLIC_URL", raising=False)
    monkeypatch.delenv("WIDAR_SITE_URL", raising=False)
    async with client as h:
        r = await h.get("/.well-known/oauth-protected-resource")
    assert r.status_code == 200
    assert r.json() == {
        "resource": "https://widar.com/mcp",
        "authorization_servers": ["https://widar.com"],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
    }


async def test_a_connect_link_is_its_own_resource(client, monkeypatch):
    monkeypatch.setenv("MCP_PUBLIC_URL", "https://mcp.example.test/")
    monkeypatch.setenv("WIDAR_SITE_URL", "https://site.example.test")
    async with client as h:
        r = await h.get(f"/.well-known/oauth-protected-resource/connect/{CODE}")
        bad = await h.get("/.well-known/oauth-protected-resource/connect/short")
        post = await h.post("/.well-known/oauth-protected-resource")
    assert r.status_code == 200
    body = r.json()
    assert body["resource"] == f"https://mcp.example.test/connect/{CODE}"
    assert body["authorization_servers"] == ["https://site.example.test"]
    assert body["scopes_supported"] == ["mcp"] and body["bearer_methods_supported"] == ["header"]
    assert bad.status_code == 404
    assert post.status_code == 405


async def test_a_link_without_a_token_asks_for_oauth(client, monkeypatch):
    monkeypatch.delenv("MCP_PUBLIC_URL", raising=False)
    async with client as h:
        r = await h.post(f"/connect/{CODE}", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        empty = await h.post(f"/connect/{CODE}", headers={"authorization": "Bearer "}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith(f'Bearer resource_metadata="https://widar.com/mcp/.well-known/oauth-protected-resource/connect/{CODE}"')
    assert r.headers["cache-control"] == "no-store"
    assert empty.status_code == 401


async def test_a_malformed_link_is_not_found(client):
    async with client as h:
        short = await h.get("/connect/abc")
        other = await h.get(f"/connect/a.b{'a' * 43}")
        deeper = await h.get(f"/connect/{CODE}/more")
        bare = await h.get("/connect")
    assert short.status_code == other.status_code == deeper.status_code == 404
    # /connect with no code is a member's OAuth address: it asks for a sign-in
    assert bare.status_code == 401


async def test_a_link_with_its_token_reaches_the_mcp_endpoint():
    headers = {"authorization": "Bearer eyJ.fake.token", "accept": "application/json, text/event-stream", "content-type": "application/json"}
    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
    }
    served = app()
    # the MCP endpoint's session manager runs inside the app's lifespan, as under uvicorn
    async with served.router.lifespan_context(served):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=served), base_url=BASE) as h:
            r = await h.post(f"/connect/{CODE}", headers=headers, json=init)
    assert r.status_code == 200, r.text
    assert '"name":"widar"' in r.text.replace(" ", "")


async def test_the_guard_still_runs_first(client):
    async with client as h:
        r = await h.post(f"/connect/{CODE}", headers={"host": "evil.example"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "host_not_allowed"


def test_on_stdio_an_agent_token_is_the_key_when_no_api_key_is_set(monkeypatch):
    from widar_mcp import keys

    monkeypatch.setenv("WIDAR_MCP_TRANSPORT", "stdio")
    monkeypatch.delenv("WIDAR_API_KEY", raising=False)
    monkeypatch.setenv("WIDAR_TOKEN", "wd_agent_" + "a" * 64)
    assert keys.caller_key() == "wd_agent_" + "a" * 64
    monkeypatch.setenv("WIDAR_API_KEY", "wd_test_" + "b" * 64)
    assert keys.caller_key() == "wd_test_" + "b" * 64
    monkeypatch.delenv("WIDAR_API_KEY")
    monkeypatch.delenv("WIDAR_TOKEN")
    assert keys.caller_key() is None
    assert "WIDAR_API_KEY" in keys.needs_key({"mcp": {"name": "systems_list"}}) and "WIDAR_TOKEN" in keys.needs_key({"mcp": {"name": "systems_list"}})


def test_over_http_an_agent_token_in_the_environment_is_dropped(monkeypatch):
    import os
    import sys

    from fastmcp import FastMCP

    from widar_mcp import main as entry

    monkeypatch.setenv("WIDAR_TOKEN", "wd_agent_" + "c" * 64)
    monkeypatch.setattr(FastMCP, "run", lambda self, **kw: None)
    monkeypatch.setattr(sys, "argv", ["widar-mcp", "--transport", "http"])
    entry.main()
    assert "WIDAR_TOKEN" not in os.environ
