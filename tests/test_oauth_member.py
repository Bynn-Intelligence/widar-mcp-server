"""A member's OAuth sign-in on the hosted server: the member's own address,
`/connect`, and the 401 a keyed tool's call with no credential gets on the
open endpoint, so an OAuth client signs in then; and the same addresses
under the hosted mount, `/mcp`."""

from __future__ import annotations

import httpx
import pytest
from starlette.middleware import Middleware

from widar_mcp.api_tools import keyed_tools, load_registry
from widar_mcp.connect import Connect
from widar_mcp.guard import Guard
from widar_mcp.keys import KEYLESS
from widar_mcp.main import build

BASE = "http://127.0.0.1:8000"
ACCEPT = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
}


def call(name: str, arguments: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": arguments or {}}}


def app():
    return build("http").http_app(
        middleware=[Middleware(Guard, host="127.0.0.1", port=8000), Middleware(Connect, mcp_path="/", keyed=keyed_tools())],
        stateless_http=True,
        path="/",
    )


async def served(requests):
    a = app()
    async with a.router.lifespan_context(a):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=a), base_url=BASE) as h:
            return [await r(h) for r in requests]


def test_the_keyed_tools_are_the_registry_entries_that_need_a_credential():
    keyed = set(keyed_tools())
    entries = load_registry()
    assert "billing_get" in keyed and "markings_create" in keyed and "certificates_create" in keyed
    public = {"sign_up", "check_file", "check_url", "check_verify_page", "get_signed_result", "credit_buy"}
    assert not public & keyed
    # a trust page's access request by its slug takes no key, so it is never challenged
    assert "access_requests_create" not in keyed
    assert keyed == {e["mcp"]["name"] for e in entries if e["mcp"]["name"] and e["caller"] not in KEYLESS} - {"access_requests_create"}


async def test_the_member_address_is_its_own_resource(monkeypatch):
    monkeypatch.setenv("MCP_PUBLIC_URL", "https://mcp.example.test")
    monkeypatch.setenv("WIDAR_SITE_URL", "https://site.example.test")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app()), base_url=BASE) as h:
        meta = await h.get("/.well-known/oauth-protected-resource/connect")
        r = await h.post("/connect", headers=ACCEPT, json=INIT)
    assert meta.status_code == 200
    assert meta.json() == {
        "resource": "https://mcp.example.test/connect",
        "authorization_servers": ["https://site.example.test"],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
    }
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == 'Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/connect", scope="mcp"'
    assert "member" in r.json()["error"]["message"]


async def test_the_member_address_with_a_token_is_the_mcp_endpoint():
    (r,) = await served([lambda h: h.post("/connect", headers={**ACCEPT, "authorization": "Bearer eyJ.member.token"}, json=INIT)])
    assert r.status_code == 200, r.text
    assert '"name":"widar"' in r.text.replace(" ", "")


async def test_the_open_endpoint_asks_for_a_sign_in_at_a_keyed_tool(monkeypatch):
    monkeypatch.delenv("MCP_PUBLIC_URL", raising=False)
    monkeypatch.setenv("WIDAR_BASE_URL", "http://127.0.0.1:9")
    init, listed, keyed, with_key = await served(
        [
            lambda h: h.post("/", headers=ACCEPT, json=INIT),
            lambda h: h.post("/", headers=ACCEPT, json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            lambda h: h.post("/", headers=ACCEPT, json=call("billing_get")),
            lambda h: h.post("/", headers={**ACCEPT, "authorization": "Bearer wd_test_" + "0" * 64}, json=call("billing_get")),
        ]
    )
    # connecting and listing stay open with no key: the public checks, signing up and the docs need none
    assert init.status_code == 200 and listed.status_code == 200
    assert keyed.status_code == 401
    assert keyed.headers["www-authenticate"] == 'Bearer resource_metadata="https://widar.com/mcp/.well-known/oauth-protected-resource", scope="mcp"'
    # with a credential the call is the tool's own (here the API is unreachable: an error result, not a 401)
    assert with_key.status_code == 200


async def test_a_keyless_tool_with_no_key_is_not_challenged(monkeypatch):
    monkeypatch.setenv("WIDAR_BASE_URL", "http://127.0.0.1:9")
    calls = [
        call("signups_verify", {"signup_id": "sgn_x", "code": "123456"}),
        call("check_url", {"url": "https://news.example.com/photo.jpg"}),
        call("check_file", {"content_base64": "aGVsbG8=", "file_name": "a.txt"}),
        call("check_verify_page", {"slug": "acme-image", "text": "Some words."}),
        call("get_signed_result", {"verification_id": "pvf_1", "token": "t"}),
        call("access_requests_create", {"slug": "acme", "email": "a@example.com", "nda_accepted": True}),
    ]
    answered = await served([lambda h, m=m: h.post("/", headers=ACCEPT, json=m) for m in calls])
    assert [r.status_code for r in answered] == [200] * len(calls)


# ---- the hosted mount: https://widar.com/mcp, the proxy passing /mcp on ----


def mounted():
    return build("http").http_app(
        middleware=[Middleware(Guard, host="127.0.0.1", port=8000), Middleware(Connect, mcp_path="/mcp", keyed=keyed_tools())],
        stateless_http=True,
        path="/mcp",
    )


async def test_under_the_mount_every_address_is_served(monkeypatch):
    monkeypatch.delenv("MCP_PUBLIC_URL", raising=False)
    monkeypatch.delenv("WIDAR_SITE_URL", raising=False)
    monkeypatch.setenv("WIDAR_BASE_URL", "http://127.0.0.1:9")
    a = mounted()
    async with a.router.lifespan_context(a):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=a), base_url=BASE) as h:
            meta = await h.get("/mcp/.well-known/oauth-protected-resource")
            meta_member = await h.get("/mcp/.well-known/oauth-protected-resource/connect")
            rfc = await h.get("/.well-known/oauth-protected-resource/mcp/connect")
            rfc_root = await h.get("/.well-known/oauth-protected-resource/mcp")
            member = await h.post("/mcp/connect", headers=ACCEPT, json=INIT)
            signed_in = await h.post("/mcp/connect", headers={**ACCEPT, "authorization": "Bearer eyJ.member.token"}, json=INIT)
            open_init = await h.post("/mcp", headers=ACCEPT, json=INIT)
            keyed = await h.post("/mcp", headers=ACCEPT, json=call("systems_list"))
            public = await h.post("/mcp", headers=ACCEPT, json=call("check_url", {"url": "https://news.example.com/a.jpg"}))
    assert meta.status_code == 200 and meta.json()["resource"] == "https://widar.com/mcp"
    assert meta_member.json()["resource"] == rfc.json()["resource"] == "https://widar.com/mcp/connect"
    assert rfc_root.json()["resource"] == "https://widar.com/mcp"
    assert member.status_code == 401
    assert member.headers["www-authenticate"] == 'Bearer resource_metadata="https://widar.com/mcp/.well-known/oauth-protected-resource/connect", scope="mcp"'
    assert signed_in.status_code == 200 and open_init.status_code == 200
    assert keyed.status_code == 401
    assert public.status_code == 200
