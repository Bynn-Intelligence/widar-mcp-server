"""Whose key a call is made with.

Hosted (Streamable HTTP), each call uses the key the client sent on its own
connection, `Authorization: Bearer wd_...`: the server keeps none and never
reads one from its environment. Local (stdio), the key is WIDAR_API_KEY in
the server's own environment, else an AI agent's token in WIDAR_TOKEN. A tool that
needs no key (signing up, the public checks and reads, the docs) works without; one that needs a key and has none is
refused before any call (`needs_key`).
"""

from __future__ import annotations

import os
from typing import Optional

from fastmcp.server.dependencies import get_http_headers


# The registry's callers whose calls take no key.
KEYLESS = frozenset({"public", "unserved", "portal"})


def stdio() -> bool:
    return os.environ.get("WIDAR_MCP_TRANSPORT", "stdio") == "stdio"


def needs_key(entry: dict) -> str:
    """Why a keyed call without a key is refused, in the caller's terms."""
    if stdio():
        return f"{entry['mcp']['name']} needs a widar key: set WIDAR_API_KEY (or an AI agent's WIDAR_TOKEN) for this server. sign_up gives a test key with none."
    return f"{entry['mcp']['name']} needs a widar key: send it as Authorization: Bearer on your connection. sign_up gives a test key with none."


def caller_key() -> Optional[str]:
    try:
        headers = get_http_headers(include_all=True) or {}
    except RuntimeError:
        headers = {}
    auth = headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token:
            return token
    if stdio():
        return os.environ.get("WIDAR_API_KEY") or os.environ.get("WIDAR_TOKEN") or None
    return None
