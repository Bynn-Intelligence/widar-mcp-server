"""The MCP server against a small fake API and a fake docs site, in process."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastmcp import Client

from widar_mcp.api_tools import load_registry
from widar_mcp.main import build
from widar_mcp.toolsets import Selection

ALL = Selection(everything=True)

KEY = "wd_test_" + "0123456789abcdef" * 4
SEEN: list = []
# the headers of each public check the fake API received
CHECKS: list = []


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _answer(self, status: int, body: bytes, ctype: str = "application/json", extra: dict | None = None):
        self.send_response(status)
        self.send_header("content-type", ctype)
        self.send_header("x-request-id", "req_fake")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        SEEN.append((self.command, self.path, self.headers.get("authorization")))
        if self.path == "/llms.txt":
            return self._answer(200, b"# widar\n\n- [Quickstart](http://x/docs/quickstart.md): Mark your first image.\n- [Webhooks](http://x/docs/webhooks.md): Receive events.\n", "text/plain")
        if self.path == "/llms-full.txt":
            return self._answer(200, b"# Quickstart\n\nMark an image with a test key.\n\n---\n\n# Webhooks\n\nSigned events.\n", "text/plain")
        if self.path == "/docs/quickstart.md":
            return self._answer(200, b"# Quickstart\n\nMark an image.", "text/markdown; charset=utf-8")
        if self.path.startswith("/v1/systems/sys_missing"):
            return self._answer(404, json.dumps({"error": {"code": "not_found", "message": "No such system.", "doc_url": "https://widar.com/docs/errors#not_found"}}).encode())
        if self.path.startswith("/v1/evidence_packs/evp_1/download"):
            return self._answer(200, b"%PDF-1.7", "application/pdf", {"content-disposition": 'attachment; filename="evidence-pack-3.pdf"'})
        if self.path.startswith("/v1/systems"):
            return self._answer(200, json.dumps({"object": "list", "items": [{"id": "sys_1", "detection_rate": 0.9812475}], "has_more": False}).encode())
        return self._answer(404, b'{"error":{"code":"not_found","message":"","doc_url":"x"}}')

    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        self.rfile.read(length)
        if self.path.startswith("/v1/public/verifications"):
            CHECKS.append({k.lower(): v for k, v in self.headers.items()})
            return self._answer(200, json.dumps({"object": "public_verification", "id": "pvf_1", "findings": []}).encode())
        return self._answer(404, b'{"error":{"code":"not_found","message":"","doc_url":"x"}}')

    def do_PATCH(self):
        length = int(self.headers.get("content-length") or 0)
        SEEN.append((self.command, self.path, self.rfile.read(length).decode()))
        return self._answer(403, json.dumps({"error": {"code": "key_scope_denied", "message": "A member changes this.", "doc_url": "x"}}).encode())


@pytest.fixture(scope="module")
def fake(monkeypatch_module=None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture(autouse=True)
def env(fake, monkeypatch):
    monkeypatch.setenv("WIDAR_API_KEY", KEY)
    monkeypatch.setenv("WIDAR_BASE_URL", fake)
    monkeypatch.setenv("WIDAR_SITE_URL", fake)
    monkeypatch.setenv("WIDAR_MCP_TRANSPORT", "stdio")
    SEEN.clear()


async def test_every_registry_entry_is_a_tool():
    async with Client(build("stdio", selection=ALL)) as c:
        names = {t.name for t in await c.list_tools()}
    named = {e["mcp"]["name"] for e in load_registry() if e["mcp"]["name"]}
    extra = {"search_docs", "read_doc", "upload_local_file", "search_actions", "describe_action", "call_read_action", "call_action"}
    assert names == named | extra


async def test_the_hosted_server_has_no_local_file_tool():
    async with Client(build("http")) as c:
        names = {t.name for t in await c.list_tools()}
    assert "upload_local_file" not in names


async def test_a_tool_answers_the_apis_json_under_the_key():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("systems_list", {"state": "active", "limit": 2})
    assert json.loads(r.content[0].text)["items"][0]["detection_rate"] == 0.9812475
    method, path, auth = SEEN[-1]
    assert path.startswith("/v1/systems?") and "state=active" in path and auth == f"Bearer {KEY}"


async def test_a_refusal_is_the_apis_error():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("systems_get", {"system_id": "sys_missing"}, raise_on_error=False)
    assert r.is_error
    err = json.loads(r.content[0].text)["error"]
    assert (err["status"], err["code"], err["request_id"]) == (404, "not_found", "req_fake")


async def test_a_members_only_entry_is_called_by_its_path():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("settings_data_update", {"retention_verifications": 30}, raise_on_error=False)
    assert r.is_error and json.loads(r.content[0].text)["error"]["code"] == "key_scope_denied"
    assert SEEN[-1][:2] == ("PATCH", "/v1/settings/data") and json.loads(SEEN[-1][2]) == {"retention_verifications": 30}


async def test_the_docs_need_no_key(monkeypatch):
    monkeypatch.delenv("WIDAR_API_KEY")
    async with Client(build("stdio")) as c:
        hits = json.loads((await c.call_tool("search_docs", {"query": "mark an image"})).content[0].text)["results"]
        page = (await c.call_tool("read_doc", {"path": "quickstart"})).content[0].text
    assert hits[0]["path"] == "/docs/quickstart"
    assert page.startswith("# Quickstart")
    assert all(a is None for (_, p, a) in SEEN if p.startswith(("/llms", "/docs")))


def test_the_instructions_promise_only_what_a_key_may_take():
    from widar_mcp.main import INSTRUCTIONS

    text = " ".join(INSTRUCTIONS.split())
    assert "every action and read a key may take" in text.lower()
    assert "member's sign-in" in text
    assert "every action and read of the console is a tool" not in text.lower()
    assert "uvx" not in text


async def test_a_path_parameter_is_an_id_never_a_dot_segment():
    async with Client(build("stdio")) as c:
        for bad in ("..", ".", "a/b", "%2e%2e"):
            r = await c.call_tool("systems_get", {"system_id": bad}, raise_on_error=False)
            assert r.is_error and "is not an id" in r.content[0].text, bad
    assert not SEEN


async def test_a_file_answers_its_metadata_and_where_it_is_never_its_bytes():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("evidence_packs_download", {"evidence_pack_id": "evp_1"})
    value = json.loads(r.content[0].text)
    assert "content_base64" not in value and "%PDF" not in r.content[0].text
    assert value["file_name"] == "evidence-pack-3.pdf" and value["content_type"] == "application/pdf" and value["byte_size"] == 8
    assert value["file"]["download"] == {"method": "GET", "path": "/v1/evidence_packs/evp_1/download", "accept": "application/pdf"}
    assert value["file"]["cli"] == "widar evidence-packs download evp_1 --output <file>"


async def test_a_key_keeps_one_client_across_calls():
    from widar_mcp.api_tools import CLIENTS

    async with Client(build("stdio")) as c:
        await c.call_tool("systems_list", {"limit": 1})
        first = CLIENTS.get(KEY)
        await c.call_tool("systems_list", {"limit": 1})
    assert CLIENTS.get(KEY) is first


async def test_the_docs_index_is_read_off_the_loop_and_kept_when_a_refresh_fails(monkeypatch):
    import threading as t

    from widar_mcp import docs_tools

    index = docs_tools.Index()
    loop_thread = t.get_ident()
    seen = []
    real = index.load

    def load():
        seen.append(t.get_ident())
        return real()

    monkeypatch.setattr(index, "load", load)
    pages = await index.get()
    assert pages and seen and seen[0] != loop_thread
    index.at = 0.0
    monkeypatch.setenv("WIDAR_SITE_URL", "http://127.0.0.1:9")
    assert await index.get() == pages


def test_a_page_named_by_the_query_comes_first_and_small_words_do_not_count():
    from widar_mcp.docs_tools import Page, search

    pages = [
        Page("Marks", "u1", "/docs/marks", "Every mark a file gets, and the markers.", "mark " * 30),
        Page("Marker settings", "u2", "/docs/marker-settings", "Settings of a marker.", "marker " * 30),
        Page("Mark an image", "u3", "/docs/guides/mark-an-image", "Send an image and read its ids.", "image"),
        Page("Images", "u4", "/docs/images", "Mark an image on its own or in a batch.", "image " * 10),
    ]
    hits = search(pages, "mark an image", 4)
    assert [h["path"] for h in hits][:2] == ["/docs/guides/mark-an-image", "/docs/images"]
    # "mark" is the start of a word ("marks", "marker"), never its middle
    assert {h["path"] for h in search(pages, "arker", 4)} == set()


def test_the_readme_promises_only_what_a_key_may_take():
    from pathlib import Path

    text = " ".join((Path(__file__).parent.parent / "README.md").read_text().split()).lower()
    assert "every action and read a key may take" in text
    assert "member's sign-in" in text
    assert "every action and read of the console" not in text


async def test_over_http_a_keyed_tool_without_a_key_is_refused_before_any_call(monkeypatch):
    # The environment holds a key, as a developer's shell does; the HTTP
    # transport never lends it to a caller that sent none.
    monkeypatch.setenv("WIDAR_MCP_TRANSPORT", "http")
    async with Client(build("http")) as c:
        r = await c.call_tool("systems_list", {"limit": 1}, raise_on_error=False)
        hits = json.loads((await c.call_tool("search_docs", {"query": "mark an image"})).content[0].text)["results"]
    assert r.is_error and "Authorization: Bearer" in r.content[0].text
    assert not [s for s in SEEN if s[1].startswith("/v1/")]
    assert hits


def test_over_http_the_server_drops_its_own_key_and_guards_the_transport(monkeypatch):
    import sys

    from fastmcp import FastMCP

    from widar_mcp import main as entry

    seen = {}
    monkeypatch.setattr(FastMCP, "run", lambda self, **kw: seen.update(kw))
    monkeypatch.setattr(sys, "argv", ["widar-mcp", "--transport", "http"])
    entry.main()
    import os

    assert "WIDAR_API_KEY" not in os.environ
    assert [m.cls.__name__ for m in seen["middleware"]] == ["Guard", "Connect"]


async def test_a_foreign_host_or_origin_is_refused():
    import httpx
    from starlette.middleware import Middleware

    from widar_mcp.guard import Guard

    app = build("http").http_app(middleware=[Middleware(Guard, host="127.0.0.1", port=8000)])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as h:
        ok = await h.get("/health")
        rebound = await h.get("/health", headers={"host": "evil.example"})
        page = await h.post("/", headers={"origin": "http://evil.example"}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        own = await h.get("/health", headers={"origin": "http://localhost:8000"})
    assert ok.status_code == 200 and own.status_code == 200
    assert rebound.status_code == 403 and rebound.json()["error"]["code"] == "host_not_allowed"
    assert page.status_code == 403 and page.json()["error"]["code"] == "origin_not_allowed"


def test_a_search_is_lookups_on_the_index_made_at_load():
    import time as clock

    from widar_mcp.docs_tools import Found, Page, search

    words = [f"word{i}" for i in range(4000)]
    pages = [Page(f"Page {n}", f"u{n}", f"/docs/p{n}", "A page.", " ".join(words[(n * 37) % 3000 :][:900]) + " monitoring turn on") for n in range(250)]
    found = Found(pages)
    start = clock.perf_counter()
    for _ in range(20):
        hits = search(found, "turn on monitoring", 8)
    each = (clock.perf_counter() - start) / 20
    assert len(hits) == 8 and each < 0.02, each
    # A term still matches only a word that starts with it, counted as before.
    assert {h["path"] for h in search(found, "ord1", 8)} == set()
    assert search(found, "word3999", 8) == []


def test_a_client_in_use_is_never_closed_to_make_room(monkeypatch):
    from widar_mcp.api_tools import Clients

    closed = []
    clients = Clients()
    monkeypatch.setattr(Clients, "MOST", 2)
    with clients.lease("wd_test_a") as held:
        monkeypatch.setattr(held, "close", lambda: closed.append("a"))
        for k in ("wd_test_b", "wd_test_c", "wd_test_d"):
            clients.get(k)
        assert "a" not in closed and clients.slot("wd_test_a") in clients.kept
    clients.get("wd_test_e")
    assert closed == ["a"] and len(clients.kept) <= 2


def test_no_query_holds_the_search():
    """A long query is refused, a repeated or one-letter term walks
    nothing, and every query is a bounded number of lookups."""
    import time as clock

    from widar_mcp.docs_tools import QUERY_MOST, Found, Page, search

    words = [f"s{i}" for i in range(6000)] + [f"sword{i}" for i in range(3000)]
    pages = [Page(f"Page {n}", f"u{n}", f"/docs/p{n}", "A page.", " ".join(words[(n * 37) % 8000 :][:900]) + " s monitoring") for n in range(250)]
    found = Found(pages)
    for query in (" ".join(["s"] * 100)[:QUERY_MOST], " ".join(["sw"] * 100)[:QUERY_MOST], " ".join(f"s{i}" for i in range(40))[:QUERY_MOST], "a b c d e f g h i j k l m n o p q r s t u v w x y z"):
        start = clock.perf_counter()
        search(found, query, 8)
        took = clock.perf_counter() - start
        assert took < 0.02, (query[:20], took)
    # a one-letter term is that word only, never every word it starts
    assert {h["path"] for h in search(found, "s", 250)} == {p.path for p in pages}
    assert found.reach("s") == ["s"] and len(found.reach("sw")) == 64


async def test_a_query_past_its_bound_is_refused_at_once(monkeypatch):
    import time as clock

    from fastmcp.exceptions import ToolError

    from widar_mcp import docs_tools

    async def never():
        raise AssertionError("the index is not read for a refused query")

    monkeypatch.setattr(docs_tools.INDEX, "get", never)
    tool = next(t for t in docs_tools.docs_tools() if t.name == "search_docs")
    start = clock.perf_counter()
    with pytest.raises(ToolError, match="200 characters"):
        await tool.run({"query": "s " * 500})
    assert clock.perf_counter() - start < 0.02
    with pytest.raises(ToolError, match="whole number"):
        await tool.run({"query": "monitoring", "limit": "many"})


def test_each_client_address_has_its_own_keyless_limit():
    from widar_mcp.keyless import Limit

    limit = Limit(rate=5, most=3)
    at = 100.0
    assert all(limit.wait("198.51.100.1", at) == 0 for _ in range(5))
    assert limit.wait("198.51.100.1", at) > 0
    assert limit.wait("203.0.113.9", at) == 0
    assert limit.wait("198.51.100.1", at + 0.2) == 0
    for other in ("192.0.2.1", "192.0.2.2", "192.0.2.3"):
        limit.wait(other, at)
    assert len(limit.buckets) == 3


def test_an_ipv6_client_is_limited_by_its_64():
    """Rotating the low 64 bits gets no fresh bucket; another /64 has its
    own; the full vouched address is still what goes to the API."""
    from widar_mcp import keyless

    assert keyless.limit_key("2001:db8::1") == keyless.limit_key("2001:db8::2") == "2001:db8::/64"
    assert keyless.limit_key("2001:db8:0:1::1") == "2001:db8:0:1::/64"
    assert keyless.limit_key("198.51.100.1") == "198.51.100.1"
    limit = keyless.Limit(rate=2, most=3)
    at = 100.0
    assert limit.wait(keyless.limit_key("2001:db8::1"), at) == 0
    assert limit.wait(keyless.limit_key("2001:db8::2"), at) == 0
    assert limit.wait(keyless.limit_key("2001:db8::3"), at) > 0
    assert limit.wait(keyless.limit_key("2001:db8:0:1::1"), at) == 0
    for i in range(50):
        limit.wait(keyless.limit_key(f"2001:db8::{i + 10:x}"), at)
    assert len(limit.buckets) == 2


async def test_an_ipv6_client_rotating_its_address_is_refused_and_sent_as_itself(monkeypatch):
    from widar_mcp import keyless

    monkeypatch.setattr(keyless, "LIMIT", keyless.Limit(rate=2))
    n = {"i": 0}

    def rotating():
        n["i"] += 1
        return keyless.Caller(f"2001:db8::{n['i']:x}", True)

    monkeypatch.setattr(keyless, "caller", rotating)
    monkeypatch.setenv("WIDAR_CALLER_SECRET", "a-secret-for-tests")
    CHECKS.clear()
    code = {"url": "https://news.example.com/photo.jpg"}
    async with Client(build("stdio")) as c:
        got = [await c.call_tool("check_url", code, raise_on_error=False) for _ in range(3)]
    codes = [outcome(r) for r in got]
    assert codes == ["checked", "checked", "rate_limited"], codes
    assert [h.get("x-widar-client-addr") for h in CHECKS] == ["2001:db8::1", "2001:db8::2"]


async def test_one_client_past_its_keyless_limit_never_holds_out_another(monkeypatch):
    """Two clients from different addresses; one past its limit is refused
    with the API's 429 envelope, the other's check goes, and each reaches
    the API as itself (the caller secret and its address)."""
    from widar_mcp import keyless

    monkeypatch.setattr(keyless, "LIMIT", keyless.Limit(rate=2))
    who = {"address": "198.51.100.1"}
    monkeypatch.setattr(keyless, "caller", lambda: keyless.Caller(who["address"], True))
    monkeypatch.setenv("WIDAR_CALLER_SECRET", "a-secret-for-tests")
    CHECKS.clear()
    code = {"url": "https://news.example.com/photo.jpg"}
    async with Client(build("stdio")) as c:
        first = [await c.call_tool("check_url", code, raise_on_error=False) for _ in range(3)]
        who["address"] = "203.0.113.9"
        other = await c.call_tool("check_url", code, raise_on_error=False)
    codes = [outcome(r) for r in first]
    assert codes == ["checked", "checked", "rate_limited"], codes
    limited = json.loads(first[2].content[0].text)["error"]
    assert limited["status"] == 429 and limited["details"]["reason"] == "client_rate"
    assert outcome(other) == "checked"
    assert len(CHECKS) == 3
    assert [h.get("x-widar-client-addr") for h in CHECKS] == ["198.51.100.1", "198.51.100.1", "203.0.113.9"]
    assert all(h.get("x-widar-caller") == "a-secret-for-tests" for h in CHECKS)
    # a test key's check says test mode
    assert all(h.get("widar-mode") == "test" for h in CHECKS)


def outcome(r) -> str:
    """A public check's answer: checked, or its refusal's code."""
    body = json.loads(r.content[0].text)
    return body["error"]["code"] if r.is_error else ("checked" if body["object"] == "public_verification" else body["object"])


async def test_without_the_secret_a_keyless_call_names_no_address(monkeypatch):
    from widar_mcp import keyless

    monkeypatch.delenv("WIDAR_CALLER_SECRET", raising=False)
    monkeypatch.setattr(keyless, "caller", lambda: keyless.Caller("198.51.100.7", True))
    CHECKS.clear()
    async with Client(build("stdio")) as c:
        await c.call_tool("check_url", {"url": "https://news.example.com/photo.jpg"}, raise_on_error=False)
    assert "x-widar-caller" not in CHECKS[-1] and "x-widar-client-addr" not in CHECKS[-1]


def test_an_address_the_client_wrote_is_never_vouched_for():
    """An X-Forwarded-For from a peer that is no trusted proxy is the
    client's word: the limit keys on the peer, and no address goes to the
    API, however the header rotates."""
    from widar_mcp.keyless import Caller, caller_of, trusted_headers

    seen = {caller_of("203.0.113.50", f"198.51.{i}.{i + 1}", "") for i in range(30)}
    assert seen == {Caller("203.0.113.50", False)}
    seen = {caller_of("203.0.113.50", f"198.51.{i}.{i + 1}", "10.0.0.0/8") for i in range(30)}
    assert seen == {Caller("203.0.113.50", False)}
    assert trusted_headers(Caller("203.0.113.50", False)) == {}


def test_a_trusted_proxy_vouches_for_the_first_address_outside_it(monkeypatch):
    from widar_mcp.keyless import Caller, caller_of, trusted_headers

    trusted = "10.0.0.0/8, fd00::/8"
    # the client's own hops on the left are ignored: the rightmost untrusted hop counts
    assert caller_of("10.1.2.3", "6.6.6.6, 198.51.100.4, 10.9.9.9", trusted) == Caller("198.51.100.4", True)
    assert caller_of("::ffff:10.1.2.3", "198.51.100.4", trusted) == Caller("198.51.100.4", True)
    # a hop that is no address stops the walk: nothing past it is vouched for
    assert caller_of("10.1.2.3", "198.51.100.4, evil", trusted) == Caller("10.1.2.3", False)
    # only proxies, or no header: the peer, unvouched
    assert caller_of("10.1.2.3", "10.2.2.2", trusted) == Caller("10.1.2.3", False)
    assert caller_of("10.1.2.3", None, trusted) == Caller("10.1.2.3", False)
    # an entry that is no network is never trusted
    assert caller_of("10.1.2.3", "198.51.100.4", "not-a-network") == Caller("10.1.2.3", False)
    assert caller_of(None, "198.51.100.4", trusted) is None
    monkeypatch.setenv("WIDAR_CALLER_SECRET", "a-secret-for-tests")
    assert trusted_headers(Caller("198.51.100.4", True)) == {"x-widar-caller": "a-secret-for-tests", "x-widar-client-addr": "198.51.100.4"}


def test_the_servers_clients_never_sleep_through_a_retry():
    """A 429 goes back to the agent at once with its wait; a worker thread
    is never parked on Retry-After."""
    from widar_mcp.api_tools import client

    c = client(KEY)
    try:
        assert c.max_retries == 0
    finally:
        c.close()
