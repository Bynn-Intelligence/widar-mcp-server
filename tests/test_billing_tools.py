"""credit_buy and receipts_download against a small fake API, in process.

credit_buy's first call answers the 402's challenges from its headers;
the same call with a credential sends it as Payment-Authorization (MPP)
or PAYMENT-SIGNATURE (x402) and answers the credit with the receipt
header. receipts_download asks for the receipt as text and returns its
words and where the PDF is, never the PDF.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from widar_mcp.main import build

SEEN: list = []


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status: int, body: bytes, headers: list[tuple[str, str]]):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length).decode() if length else ""
        SEEN.append({
            "path": self.path,
            "authorization": self.headers.get("authorization"),
            "credential": self.headers.get("payment-authorization"),
            "signature": self.headers.get("payment-signature"),
            "body": body,
        })
        credential = self.headers.get("payment-authorization")
        if credential is None and self.headers.get("payment-signature") is None:
            problem = json.dumps({"status": 402, "error_type": "payment_required"}).encode()
            self.reply(402, problem, [
                ("content-type", "application/problem+json"),
                ("www-authenticate", 'Payment id="a", method="stripe"'),
                ("www-authenticate", 'Payment id="b", method="tempo"'),
                ("payment-required", "eyJ4NDAyVmVyc2lvbiI6Mn0"),
            ])
        elif credential == "Payment bad":
            problem = json.dumps({"status": 402, "error_type": "malformed_credential"}).encode()
            self.reply(402, problem, [("content-type", "application/problem+json"), ("www-authenticate", 'Payment id="c", method="stripe"')])
        else:
            paid = json.dumps({"workspace_id": "ws_1", "credit": {"added_micros": 20000000}, "receipt": {"id": "rcp_1"}}).encode()
            self.reply(200, paid, [("content-type", "application/json"), ("payment-receipt", "eyJzdGF0dXMiOiJzdWNjZXNzIn0")])

    def do_GET(self):
        SEEN.append({"path": self.path, "accept": self.headers.get("accept")})
        if self.headers.get("accept") == "text/plain":
            self.reply(200, b"widar receipt WD-100007\nPrepaid credit\n", [
                ("content-type", "text/plain; charset=utf-8"),
                ("content-disposition", 'inline; filename="WD-100007.txt"'),
            ])
        else:
            self.reply(200, b"%PDF-1.7", [("content-type", "application/pdf"), ("content-disposition", 'attachment; filename="WD-100007.pdf"')])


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


async def call(name: str, args: dict):
    async with Client(build("stdio")) as c:
        return await c.call_tool("call_action", {"action": name, "arguments": args})


async def test_credit_buy_answers_the_challenges_then_settles_with_the_credential():
    r = await call("credit.buy", {"amount": "20.00"})
    offer = json.loads(r.content[0].text)
    assert offer["status"] == 402
    assert offer["challenges"] == ['Payment id="a", method="stripe"', 'Payment id="b", method="tempo"']
    assert offer["payment_required"] == "eyJ4NDAyVmVyc2lvbiI6Mn0"
    assert SEEN[-1]["path"] == "/v1/credit" and json.loads(SEEN[-1]["body"]) == {"amount": "20.00"}
    assert SEEN[-1]["authorization"] is None, "no key: a keyless payment"

    r = await call("credit.buy", {"amount": "20.00", "credential": "ok"})
    paid = json.loads(r.content[0].text)
    assert paid["status"] == 200 and paid["payment_receipt"] == "eyJzdGF0dXMiOiJzdWNjZXNzIn0"
    assert paid["body"]["receipt"]["id"] == "rcp_1"
    assert SEEN[-1]["credential"] == "Payment ok", "the credential goes as Payment-Authorization, with its scheme"
    assert json.loads(SEEN[-1]["body"]) == {"amount": "20.00"}, "never in the body"

    r = await call("credit.buy", {"payment_signature": "eyJzaWduZWQiOnRydWV9"})
    assert json.loads(r.content[0].text)["status"] == 200
    assert SEEN[-1]["signature"] == "eyJzaWduZWQiOnRydWV9" and SEEN[-1]["body"] == ""


async def test_a_refused_credential_is_the_tools_error_with_fresh_challenges():
    with pytest.raises(ToolError) as refused:
        await call("credit.buy", {"credential": "Payment bad"})
    text = str(refused.value)
    assert "malformed_credential" in text and 'Payment id=\\"c\\"' in text
    with pytest.raises(ToolError, match="not both"):
        await call("credit.buy", {"credential": "x", "payment_signature": "y"})
    assert all(s.get("credential") != "x" for s in SEEN), "nothing sent"


async def test_a_key_is_sent_when_the_caller_has_one(monkeypatch):
    monkeypatch.setenv("WIDAR_API_KEY", "wd_live_" + "0" * 64)
    await call("credit.buy", {})
    assert SEEN[-1]["authorization"] == "Bearer wd_live_" + "0" * 64


async def test_receipts_download_reads_the_words_and_names_the_pdf(monkeypatch):
    monkeypatch.setenv("WIDAR_API_KEY", "wd_live_" + "0" * 64)
    r = await call("receipts.download", {"receipt_id": "rcp_0193a1b7"})
    out = json.loads(r.content[0].text)
    assert SEEN[-1] == {"path": "/v1/receipts/rcp_0193a1b7/file", "accept": "text/plain"}
    assert out["body"].startswith("widar receipt WD-100007")
    assert out["file_name"] == "WD-100007.pdf"
    assert out["file"]["download"] == {"method": "GET", "path": "/v1/receipts/rcp_0193a1b7/file", "accept": "application/pdf"}
    assert "%PDF" not in r.content[0].text
