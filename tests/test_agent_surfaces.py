"""An agent's start with no person, against a small fake API, in process.

sign_up takes idempotency_key, which its registry entry sends as the
Idempotency-Key header: the tool sends it there and never in the body,
where the API refuses an unknown field.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastmcp import Client

from widar_mcp.api_tools import load_registry
from widar_mcp.main import build

SEEN: list = []


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length).decode() if length else ""
        SEEN.append((self.path, self.headers.get("idempotency-key"), body))
        raw = json.dumps({"object": "signup", "id": "sgn_1", "key": {"secret": "wd_test_x", "mode": "test"}}).encode()
        self.send_response(201)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture(scope="module")
def fake():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture(autouse=True)
def env(fake, monkeypatch):
    monkeypatch.delenv("WIDAR_API_KEY", raising=False)
    monkeypatch.delenv("WIDAR_TOKEN", raising=False)
    monkeypatch.setenv("WIDAR_BASE_URL", fake)
    monkeypatch.setenv("WIDAR_SITE_URL", fake)
    monkeypatch.setenv("WIDAR_MCP_TRANSPORT", "stdio")
    SEEN.clear()


def test_the_registry_names_sign_ups_header():
    entry = {e["id"]: e for e in load_registry()}["signups.create"]
    assert entry["api"]["headers"] == {"idempotency_key": "Idempotency-Key"}


async def test_sign_up_sends_its_idempotency_key_as_the_header():
    args = {"email": "agent@agents.example.com", "workspace_name": "Agent run", "country": "GB", "idempotency_key": "signup-once"}
    async with Client(build("stdio")) as c:
        r = await c.call_tool("sign_up", args)
    assert json.loads(r.content[0].text)["id"] == "sgn_1"
    path, header, body = SEEN[-1]
    assert (path, header) == ("/v1/signups", "signup-once")
    assert json.loads(body) == {"email": "agent@agents.example.com", "workspace_name": "Agent run", "country": "GB"}


# ---- toolsets and discovery -------------------------------------------------

async def test_the_default_list_is_a_small_core_under_60_kb():
    async with Client(build("stdio")) as c:
        listed = await c.list_tools_mcp()
    raw = json.dumps(listed.model_dump(by_alias=True, exclude_none=True, mode="json"), separators=(",", ":"))
    names = {t.name for t in listed.tools}
    assert len(raw) < 60_000, len(raw)
    assert len(names) <= 46, len(names)
    assert {"sign_up", "systems_create", "markings_create", "verifications_create", "certificates_create", "domains_validate", "search_actions", "describe_action", "call_action", "search_docs"} <= names
    assert {"check_file", "check_url", "check_verify_page", "get_signed_result"} <= names
    assert "routes_list" not in names and "webhooks_list" not in names
    assert all("$schema" not in json.dumps(t.inputSchema) for t in listed.tools)


async def test_a_toolset_names_what_is_listed_and_every_tool_still_runs(monkeypatch):
    monkeypatch.setenv("WIDAR_MCP_TOOLSETS", "routes,badge")
    async with Client(build("stdio")) as c:
        names = {t.name for t in await c.list_tools()}
        r = await c.call_tool("sign_up", {"email": "a@agents.example.com", "workspace_name": "A", "country": "GB"})
    assert "routes_list" in names and "badge_get" in names and "systems_create" not in names
    assert {"search_actions", "call_action", "check_file", "check_url", "check_verify_page", "get_signed_result", "sign_up"} <= names
    assert json.loads(r.content[0].text)["id"] == "sgn_1"


async def test_the_hosted_url_chooses_its_toolsets_per_client(monkeypatch):
    from widar_mcp import main as entry

    class Asked:
        query_params = {"toolsets": "evidence"}

    monkeypatch.setattr(entry, "get_http_request", lambda: Asked())
    async with Client(build("http")) as c:
        names = {t.name for t in await c.list_tools()}
    assert "evidence_packs_generate" in names and "systems_create" not in names and "call_action" in names
    assert {"check_file", "check_url", "check_verify_page", "get_signed_result"} <= names


def test_an_unknown_toolset_stops_the_start_and_names_the_toolsets(monkeypatch):
    import sys

    from widar_mcp import main as entry

    monkeypatch.setattr(sys, "argv", ["widar-mcp", "--toolsets", "markng"])
    with pytest.raises(SystemExit) as stop:
        entry.main()
    assert "no toolset markng" in str(stop.value) and "marking" in str(stop.value)


async def test_search_describe_and_call_reach_an_entry_that_is_not_listed():
    async with Client(build("stdio")) as c:
        found = json.loads((await c.call_tool("search_actions", {"query": "generate an evidence pack"})).content[0].text)
        described = json.loads((await c.call_tool("describe_action", {"action": "signups.create"})).content[0].text)
        r = await c.call_tool(
            "call_action",
            {"action": "sign_up", "arguments": {"email": "b@agents.example.com", "workspace_name": "B", "country": "GB", "idempotency_key": "once"}},
        )
    assert found["items"][0]["action"] == "evidence_packs.generate" and found["items"][0]["tool"] == "evidence_packs_generate"
    assert described["method"] == "POST" and described["path"] == "/v1/signups" and "email" in described["params"]["properties"]
    assert json.loads(r.content[0].text)["id"] == "sgn_1"
    path, header, body = SEEN[-1]
    assert (path, header) == ("/v1/signups", "once") and "idempotency_key" not in json.loads(body)


async def test_an_unknown_action_says_how_to_find_one():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("call_action", {"action": "systems.nope"}, raise_on_error=False)
    assert r.is_error and "search_actions" in r.content[0].text


async def test_an_answer_is_the_apis_json_once_and_compact():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("sign_up", {"email": "c@agents.example.com", "workspace_name": "C", "country": "GB"})
    api = {"object": "signup", "id": "sgn_1", "key": {"secret": "wd_test_x", "mode": "test"}}
    assert r.content[0].text == json.dumps(api, separators=(",", ":"))
    assert r.structured_content is None


async def test_a_full_server_refuses_a_call_at_once_with_the_apis_rate_limit(monkeypatch):
    import anyio

    from widar_mcp import api_tools

    gate = anyio.CapacityLimiter(1)
    monkeypatch.setattr(api_tools, "GATE", gate)
    gate.acquire_nowait()
    try:
        async with Client(build("stdio")) as c:
            r = await c.call_tool("sign_up", {"email": "d@agents.example.com", "workspace_name": "D", "country": "GB"}, raise_on_error=False)
    finally:
        gate.release()
    err = json.loads(r.content[0].text)["error"]
    assert r.is_error and (err["status"], err["code"], err["retry_after_ms"]) == (429, "rate_limited", 1000)
    assert not SEEN


async def test_a_parameter_beside_action_is_refused_never_dropped():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("call_action", {"action": "overview.get", "params": {"days": 7}}, raise_on_error=False)
        listed = {t.name: t for t in await c.list_tools()}
    assert r.is_error and "params is not a parameter of call_action" in r.content[0].text
    assert "arguments" in r.content[0].text
    assert listed["call_action"].inputSchema["additionalProperties"] is False


async def test_a_read_action_runs_only_reads():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("call_read_action", {"action": "sign_up", "arguments": {}}, raise_on_error=False)
        listed = {t.name: t for t in await c.list_tools()}
    assert r.is_error and "changes data" in r.content[0].text and "call_action" in r.content[0].text
    assert listed["call_read_action"].annotations.readOnlyHint is True
    assert listed["call_action"].annotations.readOnlyHint is False
    assert "allows every action" in listed["call_action"].description


def test_a_search_reads_the_registrys_words_once():
    from widar_mcp import api_tools

    api_tools.action_words.cache_clear()
    api_tools.find_actions("generate an evidence pack", 5)
    api_tools.find_actions("list systems", 5)
    assert api_tools.action_words.cache_info().misses == 1
