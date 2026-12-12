"""widar's own tools against a small fake API, in process: the public
checks, marking, files in and out, the other route of an entry, and the
tools that never carry key material."""

from __future__ import annotations

import base64
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastmcp import Client

from widar_mcp import toolsets
from widar_mcp.api_tools import entries_by_id, keyed_tools, load_registry
from widar_mcp.main import build
from widar_mcp.toolsets import Selection

ALL = Selection(everything=True)
KEY = "wd_test_" + "0123456789abcdef" * 4
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24
MARKED = b"\x89PNG\r\n\x1a\n" + b"\x01" * 24
SEEN: list[dict] = []
# The address uploads.create answers, when a test sets one.
STORAGE: dict[str, str] = {}

PUBLIC = {
    "check_file": "public_verifications.create",
    "check_url": "public_verifications.check_url",
    "check_verify_page": "verify_pages.check",
    "get_signed_result": "public_verifications.result",
}


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status: int, body: bytes, ctype: str = "application/json", extra: dict | None = None):
        self.send_response(status)
        self.send_header("content-type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def seen(self) -> dict:
        length = int(self.headers.get("content-length") or 0)
        url = urlsplit(self.path)
        got = {
            "method": self.command,
            "path": url.path,
            "query": {k: v[0] for k, v in parse_qs(url.query).items()},
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": self.rfile.read(length) if length else b"",
        }
        SEEN.append(got)
        return got

    def do_GET(self):
        got = self.seen()
        if got["path"].startswith("/v1/marking_batches/"):
            return self.reply(200, b"PK\x03\x04batch", "application/zip", {"content-disposition": 'attachment; filename="batch.zip"'})
        return self.reply(200, json.dumps({"object": "public_verification_result", "signed": True}).encode())

    def do_PUT(self):
        self.seen()
        return self.reply(200, b"")

    def do_PATCH(self):
        self.seen()
        return self.reply(200, json.dumps({"object": "settings_security"}).encode())

    def do_POST(self):
        got = self.seen()
        if got["path"] == "/v1/uploads" and STORAGE.get("url"):
            upload = {"upload_id": "upl_1", "url": STORAGE["url"], "headers": {"content-type": "image/png"}}
            return self.reply(201, json.dumps({"object": "list", "uploads": [upload]}).encode())
        if got["path"] == "/v1/markings":
            return self.reply(
                201,
                MARKED,
                "image/png",
                {
                    "content-disposition": 'attachment; filename="photo.png"',
                    "widar-mark-id": "mrk_1",
                    "widar-manifest-id": "man_1",
                    "widar-timestamp-id": "tst_1",
                },
            )
        return self.reply(200, json.dumps({"object": "ok", "path": got["path"]}).encode())


@pytest.fixture(scope="module")
def fake():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture(autouse=True)
def env(fake, monkeypatch, tmp_path):
    monkeypatch.setenv("WIDAR_API_KEY", KEY)
    monkeypatch.setenv("WIDAR_MCP_INPUT_DIR", str(tmp_path))
    monkeypatch.setenv("WIDAR_MCP_OUTPUT_DIR", str(tmp_path))
    monkeypatch.delenv("WIDAR_TOKEN", raising=False)
    monkeypatch.delenv("WIDAR_CALLER_SECRET", raising=False)
    monkeypatch.setenv("WIDAR_BASE_URL", fake)
    monkeypatch.setenv("WIDAR_SITE_URL", fake)
    monkeypatch.setenv("WIDAR_MCP_TRANSPORT", "stdio")
    SEEN.clear()


def text(r) -> dict:
    return json.loads(r.content[0].text)


# ---- every entry a tool, named as the registry names it ---------------------


async def test_every_named_entry_is_one_tool_with_exactly_its_name():
    named = [e["mcp"]["name"] for e in load_registry() if e["mcp"]["name"]]
    assert len(named) == len(set(named))
    async with Client(build("stdio", selection=ALL)) as c:
        tools = {t.name: t for t in await c.list_tools()}
    for e in load_registry():
        if e["mcp"]["name"]:
            assert e["mcp"]["name"] in tools, e["id"]
    unnamed = {e["id"].replace(".", "_") for e in load_registry() if not e["mcp"]["name"]}
    assert not unnamed & set(tools)


def test_the_public_tools_are_registry_entries():
    by_id = entries_by_id()
    for name, entry_id in PUBLIC.items():
        assert by_id[entry_id]["mcp"]["name"] == name
        assert by_id[entry_id]["caller"] == "public"
    assert set(PUBLIC.values()) <= toolsets.ALWAYS


async def test_the_public_tools_are_always_listed_over_http_with_no_key(monkeypatch):
    monkeypatch.delenv("WIDAR_API_KEY")
    monkeypatch.setenv("WIDAR_MCP_TRANSPORT", "http")
    for sel in (toolsets.DEFAULT, toolsets.parse("routes", {"routes"})[0]):
        async with Client(build("http", selection=sel)) as c:
            names = {t.name for t in await c.list_tools()}
        assert set(PUBLIC) | {"sign_up"} <= names
    assert not set(PUBLIC) & set(keyed_tools())


async def test_the_core_list_stays_under_46_tools():
    async with Client(build("stdio")) as c:
        assert len(await c.list_tools()) <= 46
    async with Client(build("http")) as c:
        assert len(await c.list_tools()) <= 45


# ---- the public checks, with no key -------------------------------------


async def test_check_file_sends_the_bytes_as_the_body_and_wait_in_the_query(monkeypatch):
    monkeypatch.delenv("WIDAR_API_KEY")
    async with Client(build("stdio")) as c:
        r = await c.call_tool("check_file", {"content_base64": base64.b64encode(PNG).decode(), "file_name": "photo.png", "wait": 10})
    got = SEEN[-1]
    assert (got["method"], got["path"], got["query"]) == ("POST", "/v1/public/verifications", {"wait": "10"})
    assert got["body"] == PNG and got["headers"]["content-type"] == "image/png"
    assert "authorization" not in got["headers"] and got["headers"]["x-widar-client"] == "widar-mcp"
    assert text(r)["object"] == "ok"


async def test_check_url_sends_the_url_as_json():
    async with Client(build("stdio")) as c:
        await c.call_tool("check_url", {"url": "https://news.example.com/photo.jpg", "wait": 5})
    got = SEEN[-1]
    assert (got["path"], got["query"]) == ("/v1/public/verifications", {"wait": "5"})
    assert got["headers"]["content-type"] == "application/json"
    assert json.loads(got["body"]) == {"url": "https://news.example.com/photo.jpg"}
    # a test key's public check says test mode
    assert got["headers"]["widar-mode"] == "test"


async def test_check_verify_page_takes_a_file_a_text_or_a_url_never_two():
    async with Client(build("stdio")) as c:
        await c.call_tool("check_verify_page", {"slug": "acme-image", "text": "Some words."})
        by_text = SEEN[-1]
        await c.call_tool("check_verify_page", {"slug": "acme-image", "content_base64": base64.b64encode(PNG).decode(), "content_type": "image/png"})
        by_file = SEEN[-1]
        both = await c.call_tool("check_verify_page", {"slug": "acme-image", "text": "x", "content_base64": "aGk="}, raise_on_error=False)
        none = await c.call_tool("check_verify_page", {"slug": "acme-image"}, raise_on_error=False)
    assert by_text["path"] == "/v1/public/verify_pages/acme-image/verifications" and json.loads(by_text["body"]) == {"text": "Some words."}
    assert by_file["body"] == PNG and by_file["headers"]["content-type"] == "image/png"
    assert both.is_error and "not both" in both.content[0].text
    assert none.is_error and "content_base64" in none.content[0].text
    assert len(SEEN) == 2


async def test_get_signed_result_reads_with_its_token():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("get_signed_result", {"verification_id": "pvf_1", "token": "tok_once"})
    got = SEEN[-1]
    assert (got["method"], got["path"], got["query"]) == ("GET", "/v1/public/verifications/pvf_1/result", {"token": "tok_once"})
    assert text(r)["signed"] is True


# ---- marking ------------------------------------------------------------


async def test_markings_create_answers_the_ids_and_the_marked_file():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("markings_create", {"system": "sys_1", "label": "campaign", "content_base64": base64.b64encode(PNG).decode(), "file_name": "photo.png"})
    got = SEEN[-1]
    assert (got["method"], got["path"]) == ("POST", "/v1/markings")
    assert got["query"] == {"system": "sys_1", "label": "campaign"}
    assert got["body"] == PNG and got["headers"]["content-type"] == "image/png"
    assert got["headers"]["authorization"] == f"Bearer {KEY}"
    out = text(r)
    assert out["object"] == "marked_file"
    assert (out["mark_id"], out["manifest_id"], out["timestamp_id"]) == ("mrk_1", "man_1", "tst_1")
    assert (out["file_name"], out["content_type"], out["byte_size"]) == ("photo.png", "image/png", len(MARKED))
    assert base64.b64decode(out["content_base64"]) == MARKED


async def test_markings_create_reads_a_path_and_saves_to_output_path_on_stdio(tmp_path):
    src = tmp_path / "in.png"
    src.write_bytes(PNG)
    dest = tmp_path / "out.png"
    async with Client(build("stdio")) as c:
        r = await c.call_tool("markings_create", {"system": "sys_1", "path": str(src), "output_path": str(dest)})
        again = await c.call_tool("markings_create", {"system": "sys_1", "path": str(src), "output_path": str(dest)}, raise_on_error=False)
    out = text(r)
    assert SEEN[0]["body"] == PNG and SEEN[0]["headers"]["content-type"] == "image/png"
    assert dest.read_bytes() == MARKED and out["saved"] == str(dest) and "content_base64" not in out
    assert out["mark_id"] == "mrk_1"
    # a file already there is never replaced
    assert again.is_error and "already there" in again.content[0].text and dest.read_bytes() == MARKED


async def test_the_hosted_server_takes_no_path_and_saves_nothing(monkeypatch, tmp_path):
    monkeypatch.setenv("WIDAR_MCP_TRANSPORT", "http")
    src = tmp_path / "in.png"
    src.write_bytes(PNG)
    async with Client(build("http")) as c:
        listed = {t.name: t for t in await c.list_tools()}
        by_path = await c.call_tool("markings_create", {"system": "sys_1", "path": str(src)}, raise_on_error=False)
    props = listed["markings_create"].inputSchema["properties"]
    assert {"content_base64", "file_name", "content_type"} <= set(props)
    assert "path" not in props and "output_path" not in props
    assert by_path.is_error and not SEEN


async def test_a_marking_with_no_file_is_refused_before_any_call():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("markings_create", {"system": "sys_1"}, raise_on_error=False)
        bad = await c.call_tool("markings_create", {"system": "sys_1", "content_base64": "not base64!"}, raise_on_error=False)
    assert r.is_error and "content_base64" in r.content[0].text
    assert bad.is_error and "not base64" in bad.content[0].text
    assert not SEEN


# ---- files out ----------------------------------------------------------


async def test_a_one_time_download_is_never_fetched_without_output_path(tmp_path):
    async with Client(build("stdio")) as c:
        r = await c.call_tool("marking_batches_download", {"marking_batch_id": "mbt_1"})
        assert not SEEN
        out = text(r)
        assert out["works_once"] is True and out["file"]["cli"] == "widar marking-batches download mbt_1 --output <file>"
        dest = tmp_path / "batch.zip"
        saved = text(await c.call_tool("marking_batches_download", {"marking_batch_id": "mbt_1", "output_path": str(dest)}))
    assert dest.read_bytes() == b"PK\x03\x04batch" and saved["saved"] == str(dest)
    assert SEEN[-1]["headers"]["accept"] == "application/zip"


async def test_call_read_action_never_writes_a_file(tmp_path):
    dest = tmp_path / "batch.zip"
    async with Client(build("stdio")) as c:
        listed = {t.name: t for t in await c.list_tools()}
        r = await c.call_tool(
            "call_read_action",
            {"action": "marking_batches.download", "arguments": {"marking_batch_id": "mbt_1", "output_path": str(dest)}},
            raise_on_error=False,
        )
    assert r.is_error and "never touches a file on this machine" in r.content[0].text and "output_path" in r.content[0].text
    assert not dest.exists() and not SEEN
    assert listed["call_read_action"].annotations.readOnlyHint is True


async def test_only_a_tool_that_is_not_read_only_saves_a_file(monkeypatch, tmp_path):
    async with Client(build("stdio", selection=ALL)) as c:
        local = {t.name: t for t in await c.list_tools()}
        r = await c.call_tool("systems_list", {"output_path": str(tmp_path / "systems.json")}, raise_on_error=False)
    # a download saves a file on this machine, so it is not read-only here
    assert local["marking_batches_download"].annotations.readOnlyHint is False
    assert "output_path" in local["marking_batches_download"].inputSchema["properties"]
    assert local["systems_list"].annotations.readOnlyHint is True
    assert r.is_error and "answers no file" in r.content[0].text and not SEEN
    assert not (tmp_path / "systems.json").exists()
    monkeypatch.setenv("WIDAR_MCP_TRANSPORT", "http")
    async with Client(build("http", selection=ALL)) as c:
        hosted = {t.name: t for t in await c.list_tools()}
    assert hosted["marking_batches_download"].annotations.readOnlyHint is True


async def test_a_path_outside_the_output_folder_is_refused(monkeypatch, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    monkeypatch.setenv("WIDAR_MCP_OUTPUT_DIR", str(out))
    src = tmp_path / "in.png"
    src.write_bytes(PNG)
    async with Client(build("stdio")) as c:
        refused = [
            await c.call_tool("markings_create", {"system": "sys_1", "path": str(src), "output_path": target}, raise_on_error=False)
            for target in (str(tmp_path / "escape.png"), "../escape.png", str(out / ".." / "escape.png"), str(out))
        ]
        inside = text(await c.call_tool("markings_create", {"system": "sys_1", "path": str(src), "output_path": "marked.png"}))
    for r in refused:
        assert r.is_error and "outside the folder" in r.content[0].text
    assert not (tmp_path / "escape.png").exists()
    # nothing was marked for a path that is refused
    assert len(SEEN) == 1
    assert (out / "marked.png").read_bytes() == MARKED and inside["saved"] == str(out.resolve() / "marked.png")


async def test_a_symbolic_link_is_refused(monkeypatch, tmp_path):
    out = tmp_path / "out"
    elsewhere = tmp_path / "elsewhere"
    out.mkdir()
    elsewhere.mkdir()
    (out / "linked").symlink_to(elsewhere, target_is_directory=True)
    (out / "file.zip").symlink_to(elsewhere / "file.zip")
    monkeypatch.setenv("WIDAR_MCP_OUTPUT_DIR", str(out))
    async with Client(build("stdio")) as c:
        through = await c.call_tool("marking_batches_download", {"marking_batch_id": "mbt_1", "output_path": str(out / "linked" / "batch.zip")}, raise_on_error=False)
        onto = await c.call_tool("marking_batches_download", {"marking_batch_id": "mbt_1", "output_path": str(out / "file.zip")}, raise_on_error=False)
    assert through.is_error and "symbolic link" in through.content[0].text
    assert onto.is_error and "symbolic link" in onto.content[0].text
    assert not any(elsewhere.iterdir()) and not SEEN


async def test_a_file_outside_the_input_folder_is_never_read(monkeypatch, tmp_path):
    inside = tmp_path / "in"
    inside.mkdir()
    (tmp_path / "secret.txt").write_bytes(b"not for upload")
    monkeypatch.setenv("WIDAR_MCP_INPUT_DIR", str(inside))
    async with Client(build("stdio")) as c:
        refused = [
            await c.call_tool("markings_create", {"system": "sys_1", "path": target}, raise_on_error=False)
            for target in (str(tmp_path / "secret.txt"), "../secret.txt", str(inside / ".." / "secret.txt"))
        ]
        uploaded = await c.call_tool("upload_local_file", {"path": str(tmp_path / "secret.txt")}, raise_on_error=False)
    for r in refused + [uploaded]:
        assert r.is_error and "outside the folder" in r.content[0].text
    assert not SEEN


async def test_a_hidden_file_or_folder_is_never_read(monkeypatch, tmp_path):
    (tmp_path / ".env").write_bytes(b"WIDAR_API_KEY=wd_live_x")
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "id_ed25519").write_bytes(b"key")
    async with Client(build("stdio")) as c:
        dotfile = await c.call_tool("markings_create", {"system": "sys_1", "path": str(tmp_path / ".env")}, raise_on_error=False)
        dotdir = await c.call_tool("upload_local_file", {"path": ".ssh/id_ed25519"}, raise_on_error=False)
        saved = await c.call_tool("marking_batches_download", {"marking_batch_id": "mbt_1", "output_path": ".batch.zip"}, raise_on_error=False)
    for r in (dotfile, dotdir, saved):
        assert r.is_error and "hidden file or folder" in r.content[0].text
    assert not SEEN and not (tmp_path / ".batch.zip").exists()


async def test_a_symbolic_link_is_never_read(monkeypatch, tmp_path):
    inside = tmp_path / "in"
    elsewhere = tmp_path / "elsewhere"
    inside.mkdir()
    elsewhere.mkdir()
    (elsewhere / "photo.png").write_bytes(PNG)
    (inside / "photo.png").symlink_to(elsewhere / "photo.png")
    (inside / "linked").symlink_to(elsewhere, target_is_directory=True)
    monkeypatch.setenv("WIDAR_MCP_INPUT_DIR", str(inside))
    async with Client(build("stdio")) as c:
        onto = await c.call_tool("markings_create", {"system": "sys_1", "path": "photo.png"}, raise_on_error=False)
        through = await c.call_tool("upload_local_file", {"path": str(inside / "linked" / "photo.png")}, raise_on_error=False)
    assert onto.is_error and "symbolic link" in onto.content[0].text
    assert through.is_error and "symbolic link" in through.content[0].text
    assert not SEEN


async def test_a_file_inside_the_input_folder_is_sent_as_it_is(monkeypatch, tmp_path, fake):
    inside = tmp_path / "in"
    (inside / "shots").mkdir(parents=True)
    (inside / "shots" / "photo.png").write_bytes(PNG)
    monkeypatch.setenv("WIDAR_MCP_INPUT_DIR", str(inside))
    monkeypatch.setitem(STORAGE, "url", f"{fake}/_storage/upl_1")
    async with Client(build("stdio")) as c:
        marked = text(await c.call_tool("markings_create", {"system": "sys_1", "path": "shots/photo.png"}))
        uploaded = text(await c.call_tool("upload_local_file", {"path": str(inside / "shots" / "photo.png")}))
    assert SEEN[0]["path"] == "/v1/markings" and SEEN[0]["body"] == PNG and marked["mark_id"] == "mrk_1"
    assert SEEN[-1]["method"] == "PUT" and SEEN[-1]["path"] == "/_storage/upl_1" and SEEN[-1]["body"] == PNG
    assert uploaded["upload_id"] == "upl_1"


# ---- an entry's other route ---------------------------------------------


async def test_an_access_request_by_slug_runs_with_no_key(monkeypatch):
    monkeypatch.delenv("WIDAR_API_KEY")
    async with Client(build("stdio", selection=ALL)) as c:
        listed = {t.name: t for t in await c.list_tools()}
        r = await c.call_tool("access_requests_create", {"slug": "acme", "email": "a@buyer.example.com", "nda_accepted": True, "expires_at": "2027-01-01"})
        keyed = await c.call_tool("access_requests_create", {"email": "a@buyer.example.com"}, raise_on_error=False)
    got = SEEN[-1]
    assert (got["method"], got["path"]) == ("POST", "/v1/public/trust_pages/acme/access_requests")
    # only the public route's own parameters go
    assert json.loads(got["body"]) == {"email": "a@buyer.example.com", "nda_accepted": True}
    assert "authorization" not in got["headers"] and text(r)["object"] == "ok"
    assert keyed.is_error and "needs a widar key" in keyed.content[0].text and len(SEEN) == 1
    assert "slug" not in (listed["access_requests_create"].inputSchema.get("required") or [])


async def test_a_registered_key_is_imported_by_its_id():
    async with Client(build("stdio")) as c:
        await c.call_tool("watermark_keys_import", {"watermark_key_id": "wmk_1", "system": "sys_1"})
        by_id = SEEN[-1]
        await c.call_tool("watermark_keys_import", {"system": "sys_1", "scheme": "trustmark", "content_type": "image"})
        fresh = SEEN[-1]
    assert by_id["path"] == "/v1/watermark_keys/wmk_1/import" and json.loads(by_id["body"] or b"{}") == {}
    assert fresh["path"] == "/v1/watermark_keys/import" and json.loads(fresh["body"])["scheme"] == "trustmark"


# ---- no key material ----------------------------------------------------

MATERIAL = ("private_key", "secret_key", "key_file", "key_material", "wrapped_key", "pem", "pkcs8", "jwk")


async def test_no_tool_carries_key_material():
    async with Client(build("stdio", selection=ALL)) as c:
        tools = await c.list_tools()
    for t in tools:
        props = set((t.inputSchema or {}).get("properties", {}))
        assert not {p for p in props if p.lower() in MATERIAL}, t.name
    names = {t.name: t for t in tools}
    assert "watermark_keys_send_material" not in names
    for name in ("watermark_keys_register", "watermark_keys_import"):
        assert "never carries key material" in names[name].description and "--key-file" in names[name].description
    assert "never makes or holds a private key" in names["certificates_create"].description


async def test_the_material_route_is_out_of_reach_of_call_action():
    async with Client(build("stdio")) as c:
        r = await c.call_tool("call_action", {"action": "watermark_keys.send_material", "arguments": {"watermark_key_id": "wmk_1", "wrapped_key": "eA=="}}, raise_on_error=False)
    assert r.is_error and not SEEN


# ---- no identity provider secret ------------------------------------------


async def test_an_omitted_parameter_is_in_no_tool_and_never_sent():
    omits = {e["mcp"]["name"]: set(e["mcp"]["omit"]) for e in load_registry() if e["mcp"].get("omit")}
    assert omits == {"settings_security_update": {"oidc_client_secret"}}
    async with Client(build("stdio", selection=ALL)) as c:
        tools = {t.name: t for t in await c.list_tools()}
        for t in tools.values():
            assert not {p for p in (t.inputSchema or {}).get("properties", {}) if "client_secret" in p}, t.name
        update = tools["settings_security_update"]
        assert "oidc_client_id" in update.inputSchema["properties"]
        assert "never set through this server" in update.description and "console" in update.description
        described = text(await c.call_tool("describe_action", {"action": "settings_security.update"}))
        assert "oidc_client_secret" not in described["params"]["properties"]
        sent = {"protocol": "oidc", "oidc_client_id": "client-1", "oidc_client_secret": "s3cr3t"}
        r = await c.call_tool("settings_security_update", sent, raise_on_error=False)
        assert r.is_error
        r = await c.call_tool("call_action", {"action": "settings_security.update", "arguments": sent}, raise_on_error=False)
        assert r.is_error and "console" in r.content[0].text
        assert not SEEN
        await c.call_tool("settings_security_update", {"protocol": "oidc", "oidc_client_id": "client-1"})
    got = SEEN[-1]
    assert got["method"] == "PATCH" and got["path"] == "/v1/settings/security"
    assert json.loads(got["body"]) == {"protocol": "oidc", "oidc_client_id": "client-1"}


async def test_certificates_create_sends_a_request_never_a_key():
    csr = "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n"
    async with Client(build("stdio")) as c:
        await c.call_tool("certificates_create", {"system": "sys_1", "domain": "acme.example.com", "csr": csr})
    got = SEEN[-1]
    assert got["path"] == "/v1/certificates" and json.loads(got["body"]) == {"system": "sys_1", "domain": "acme.example.com", "csr": csr}
    assert b"PRIVATE KEY" not in got["body"]


def test_every_job_names_known_resources_and_every_resource_has_a_job():
    from widar_mcp.main import resources_of

    known = resources_of()
    for job, resources in toolsets.JOBS.items():
        assert resources <= known, (job, sorted(resources - known))
    assert known <= set().union(*toolsets.JOBS.values())
    assert toolsets.CORE <= set(entries_by_id())


async def test_upload_local_file_keeps_the_signed_address_out_of_a_transport_error(tmp_path, monkeypatch):
    """A storage the file cannot reach is the tool's own error, with the
    address cut to its scheme, host and path: the signed address's query,
    fragment and user never reach it, even from a transport whose error
    names the address."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    monkeypatch.setitem(STORAGE, "url", f"http://agent-user:pw-SECRET@127.0.0.1:{port}/_storage/upl_1?X-Amz-Signature=SIG-SECRET#frag-SECRET")
    put = httpx.Client.put

    def naming_put(self, url, **kw):
        try:
            return put(self, url, **kw)
        except httpx.ConnectError as e:
            raise httpx.ConnectError(f"{e} ({url})") from e

    monkeypatch.setattr(httpx.Client, "put", naming_put)
    src = tmp_path / "in.png"
    src.write_bytes(PNG)
    async with Client(build("stdio")) as c:
        r = await c.call_tool("upload_local_file", {"path": str(src)}, raise_on_error=False)
    message = r.content[0].text
    assert r.is_error and message.startswith("Could not reach the storage: ")
    assert "SECRET" not in message and "agent-user" not in message
    assert f"http://127.0.0.1:{port}/_storage/upl_1" in message
