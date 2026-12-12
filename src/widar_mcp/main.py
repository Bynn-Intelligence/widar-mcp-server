"""widar's MCP server.

    widar-mcp                         stdio: the key is WIDAR_API_KEY
    widar-mcp --transport http        Streamable HTTP at MCP_PATH (widar.com/mcp):
                                      each client sends its own key, or an
                                      OAuth access token, as
                                      Authorization: Bearer on its connection;
                                      <MCP_PATH>/connect asks for a member's
                                      OAuth sign-in at once (connect.py)
    widar-mcp --docs-only             the documentation tools alone
    widar-mcp --toolsets marking,verify
                                      which tools tools/list shows (toolsets.py;
                                      WIDAR_MCP_TOOLSETS, and ?toolsets= on the
                                      hosted URL); every action stays callable
                                      through search_actions and call_action

Environment: WIDAR_BASE_URL (the API, default https://api.widar.com),
WIDAR_SITE_URL (the docs, default https://widar.com), WIDAR_MCP_INPUT_DIR
and WIDAR_MCP_OUTPUT_DIR (stdio: the one folder a path is read from and the
one folder output_path saves in, each by default the folder the server
started in), MCP_HOST (127.0.0.1),
MCP_PORT (8000) and MCP_PATH (/) for HTTP, MCP_ALLOWED_HOSTS and
MCP_ALLOWED_ORIGINS (guard.py), WIDAR_CALLER_SECRET (keyless.py: the API
then limits each client's keyless calls on their own). Over
HTTP the server never uses a key of its own: WIDAR_API_KEY is dropped at
start, and a call that needs a key and sends none is refused.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Optional

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_request
from fastmcp.server.middleware import Middleware as ToolMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from . import __version__, toolsets
from .api_tools import ApiTool, api_tools, keyed_tools, load_registry, local_tools
from .docs_tools import docs_tools

INSTRUCTIONS = """\
widar: mark, sign and timestamp AI-generated content and the documents a
company issues, get free C2PA certificates for validated domains, and
verify content. A verification answers findings (what was found, who, and
when), never a verdict: nothing found says no mark found.

With no key and no account: check_file and check_url check a file or a URL
as the public detector does (10 lookups a day per visitor without an
account, shared by the two); check_verify_page checks a file, a text or a
URL against one system's verify page, free and never counted;
get_signed_result reads the signed result of a public check. sign_up gives
a test key at once; search_docs and read_doc read the documentation.

With a key, every action and read a key may take is a tool here, made with
the caller's credential: on this hosted server a widar key or the access
token of a member's sign-in by OAuth, as the Authorization: Bearer header
of your connection (connect at /mcp/connect to sign in by OAuth first); on
the local server WIDAR_API_KEY, or WIDAR_TOKEN. With a member's sign-in
every tool acts with the member's role, and the few members-only actions
work too; with a key, those answer 403. A test key (wd_test_) works in test
mode, where nothing is billed and nothing is trusted.

This server lists the tools of a few jobs; search_actions finds any other
action of the API, describe_action gives its parameters and call_action
runs it. A coding agent starts at https://widar.com/agent-setup.md.

To mark a file: systems_create, then markings_create with the file as
content_base64 (or path on the local server); the answer holds the marked
file and its ids, since widar keeps no copy. Send each file exactly as it
is. Quote findings as widar words them.
"""


def resources_of() -> set[str]:
    return {e["id"].split(".", 1)[0] for e in load_registry()}


class Toolsets(ToolMiddleware):
    """tools/list shows the selected toolsets' entries, the public checks,
    the docs and the discovery tools; a call to any tool by its name still
    runs."""

    def __init__(self, default: toolsets.Selection) -> None:
        self.default = default
        self.known = resources_of()

    def selection(self) -> toolsets.Selection:
        try:
            raw = get_http_request().query_params.get("toolsets")
        except RuntimeError:
            return self.default
        return toolsets.parse(raw, self.known)[0] if raw else self.default

    async def on_list_tools(self, context, call_next):
        tools = await call_next(context)
        sel = self.selection()
        return [t for t in tools if not isinstance(t, ApiTool) or sel.shows(t.entry["id"])]


def build(transport: str, docs_only: bool = False, selection: Optional[toolsets.Selection] = None) -> FastMCP:
    mcp = FastMCP("widar", instructions=INSTRUCTIONS, version=__version__)
    tools = docs_tools()
    if not docs_only:
        local = transport == "stdio"
        tools += api_tools(local)
        if local:
            tools += local_tools()
        mcp.add_middleware(Toolsets(selection or selected(os.environ.get("WIDAR_MCP_TOOLSETS") or os.environ.get("WIDAR_MCP_TOOLS"))))
    for tool in tools:
        mcp.add_tool(tool)

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "version": __version__})

    return mcp


def selected(raw: Optional[str]) -> toolsets.Selection:
    """The server's own selection; a name it does not know stops the start
    and lists the names it takes."""
    sel, unknown = toolsets.parse(raw, resources_of())
    if unknown:
        sys.exit(f"widar-mcp: no toolset {', '.join(unknown)}. Toolsets: {', '.join(toolsets.names(resources_of()))}.")
    return sel


def main() -> None:
    ap = argparse.ArgumentParser(prog="widar-mcp", description="widar's MCP server")
    ap.add_argument("--transport", choices=["stdio", "http"], default=os.environ.get("WIDAR_MCP_TRANSPORT", "stdio"))
    ap.add_argument("--docs-only", action="store_true", help="serve the documentation tools alone")
    ap.add_argument(
        "--toolsets",
        "--tools",
        default=os.environ.get("WIDAR_MCP_TOOLSETS") or os.environ.get("WIDAR_MCP_TOOLS"),
        help="the tools tools/list shows, comma-separated: core (the default), all, a job (account, marking, signing, documents, certificates, verify, evidence, directory, routes, billing, settings, notifications) or a resource",
    )
    args = ap.parse_args()
    os.environ["WIDAR_MCP_TRANSPORT"] = args.transport
    if args.transport == "http":
        # Each caller sends its own key; the server's environment never
        # lends one to a caller that sent none.
        os.environ.pop("WIDAR_API_KEY", None)
        os.environ.pop("WIDAR_TOKEN", None)
    mcp = build(args.transport, args.docs_only, selected(args.toolsets))
    if args.transport == "http":
        # The HTTP layer loads only for the hosted server.
        from starlette.middleware import Middleware

        from .connect import Connect
        from .guard import Guard

        host = os.environ.get("MCP_HOST", "127.0.0.1")
        port = int(os.environ.get("MCP_PORT", "8000"))
        path = os.environ.get("MCP_PATH", "/")
        mcp.run(
            transport="http",
            host=host,
            port=port,
            path=path,
            stateless_http=True,
            show_banner=False,
            middleware=[Middleware(Guard, host=host, port=port), Middleware(Connect, mcp_path=path, keyed=keyed_tools())],
        )
    else:
        mcp.run(transport="stdio", show_banner=False)


if __name__ == "__main__":
    main()
