"""The API server: one tool per entry of the action registry.

Each tool's name, description and input schema are the registry's, so an
agent reads the same words the console, the CLI and the docs use. A call
runs the entry's operation through the Python SDK under the caller's key
(keys.py) and answers the API's own JSON; an error answers the API's own
error envelope, marked as an error.

A few entries send a file as the call's body (the registry's `content`): a
marking, a verification of a file, a manifest, a recovery. Their tools take
the file as `content_base64` (with `file_name` and `content_type`), or on
the local server as a `path` on this machine, and send its bytes exactly as
they are, the call's other parameters in the query. A marking answers the
marked file, which widar never keeps, so the tool hands it back.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import mimetypes
import os
import re
import stat
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any, Iterator, Optional
from urllib.parse import urlsplit

import anyio
import httpx
from fastmcp.exceptions import ToolError
from fastmcp.tools.tool import Tool, ToolResult
from mcp.types import ToolAnnotations
from widar import OPERATIONS, Download, Widar, WidarError

from . import keyless
from .keys import KEYLESS, caller_key, needs_key

DOCS = "https://widar.com/docs"
DEFAULT_BASE_URL = "https://api.widar.com"

# The ids a marked file comes back with, as headers of the answer.
MARK_HEADERS = (("mark_id", "widar-mark-id"), ("manifest_id", "widar-manifest-id"), ("timestamp_id", "widar-timestamp-id"))

# A download that works once: fetched only to be saved, never to be lost.
ONE_TIME = frozenset({"marking_batches.download"})

# The most a file sent through a tool may weigh, base64 or from a path.
FILE_MOST = 64 * 1024 * 1024

# The folder the server was started in: where it reads and saves files on
# this machine unless WIDAR_MCP_INPUT_DIR or WIDAR_MCP_OUTPUT_DIR names another.
START_DIR = os.getcwd()
INPUT_DIR = "WIDAR_MCP_INPUT_DIR"
OUTPUT_DIR = "WIDAR_MCP_OUTPUT_DIR"

# Types the tools name when the file's own name says nothing more.
EXTRA_TYPES = {".c2pa": "application/c2pa", ".md": "text/plain", ".txt": "text/plain"}


@lru_cache(maxsize=1)
def load_registry() -> list[dict]:
    """The registry's entries, read once a process (never changed in place)."""
    raw = resources.files("widar_mcp").joinpath("registry.json").read_text()
    return json.loads(raw)["entries"]


@lru_cache(maxsize=1)
def entries_by_id() -> dict[str, dict]:
    return {e["id"]: e for e in load_registry()}


def alternate_of(entry: dict) -> Optional[dict]:
    return (entry.get("api") or {}).get("alternate")


def keyed_tools() -> list[str]:
    """The tools whose calls need a key or a member's sign-in: on the hosted
    server a call to one with no bearer is answered 401 with the OAuth
    challenge (connect.py). A tool whose other route takes no key (a trust
    page request by its slug) is not among them: it answers itself."""
    out = []
    for e in load_registry():
        if not e["mcp"]["name"] or e["caller"] in KEYLESS:
            continue
        alt = alternate_of(e)
        if alt and alt.get("caller") in KEYLESS:
            continue
        out.append(e["mcp"]["name"])
    return out


def base_url() -> str:
    return (os.environ.get("WIDAR_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")


def client(key: Optional[str]) -> Widar:
    options: dict[str, Any] = {}
    base = os.environ.get("WIDAR_BASE_URL")
    if base:
        options["base_url"] = base
    # The key is the caller's (keys.py), never read again from this
    # process's environment by the SDK. No retries: a 429 or a failure goes
    # back to the agent at once with its wait, never slept through on a
    # shared worker thread; the agent retries on its own.
    return Widar(key or None, from_env=False, max_retries=0, headers={"X-Widar-Client": "widar-mcp"}, **options)


class Clients:
    """One client per key and API address, kept while it is used, so a
    tool call reuses its connections (and their TLS) instead of opening a
    pool each time. A client is closed once idle for `IDLE` seconds, or
    when more than `MOST` are kept and it is the least recently used, but
    never while a call holds it (`lease`): the map may run over `MOST` for
    as long as every client in it is in use."""

    MOST = 64
    IDLE = 300.0

    def __init__(self) -> None:
        # slot -> [client, last used, calls holding it]
        self.kept: OrderedDict[tuple[str, str], list] = OrderedDict()
        self.lock = threading.Lock()

    @staticmethod
    def slot(key: Optional[str]) -> tuple[str, str]:
        return (hashlib.sha256((key or "").encode()).hexdigest(), os.environ.get("WIDAR_BASE_URL") or "")

    def take(self, key: Optional[str]) -> tuple[tuple[str, str], Widar]:
        slot = self.slot(key)
        with self.lock:
            kept = self.kept.pop(slot, None) or [client(key), 0.0, 0]
            kept[1], kept[2] = time.monotonic(), kept[2] + 1
            self.kept[slot] = kept
            return slot, kept[0]

    def give(self, slot: tuple[str, str]) -> None:
        now = time.monotonic()
        closing: list[Widar] = []
        with self.lock:
            kept = self.kept.get(slot)
            if kept is not None:
                kept[1], kept[2] = now, max(0, kept[2] - 1)
            free = [k for k, (_, _, held) in self.kept.items() if held == 0]
            for k in [k for k in free if now - self.kept[k][1] > self.IDLE]:
                closing.append(self.kept.pop(k)[0])
            for k in free:
                if len(self.kept) <= self.MOST:
                    break
                if k in self.kept:
                    closing.append(self.kept.pop(k)[0])
        for old in closing:
            try:
                old.close()
            except Exception:  # noqa: BLE001 - a client already gone is gone
                pass

    @contextmanager
    def lease(self, key: Optional[str]) -> Iterator[Widar]:
        slot, c = self.take(key)
        try:
            yield c
        finally:
            self.give(slot)

    def get(self, key: Optional[str]) -> Widar:
        with self.lease(key) as c:
            return c


CLIENTS = Clients()


def path_value(name: str, value: Any) -> str:
    """A path parameter as sent: never empty, a dot segment or a slash,
    which would reach another route under the same key."""
    text = str(value)
    if text in ("", ".", "..") or "/" in text or "\\" in text or "%2f" in text.lower() or "%2e" in text.lower():
        raise ToolError(f"{name} is not an id: give the id as the API wrote it.")
    return text


def compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def answer(value: Any) -> ToolResult:
    """The API's JSON once, as compact as the API wrote it: the tools
    declare no output schema, so no structured copy rides beside it."""
    if isinstance(value, Download):
        value = {"file_name": value.file_name, "content_type": value.content_type, "byte_size": len(value.data)}
    return ToolResult(content=compact(value))


# What stands in for an address that cannot be read, so cannot be cut.
WITHHELD = "[address withheld]"
# An address's scheme, authority and path, at its start.
_ADDRESS = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)")
# A character no address holds: a space or a control character, a quote, a
# backslash (an escape in quoted text), and the others RFC 3986 leaves out.
_UNREADABLE = re.compile(r'[\x00-\x20\x7f"<>\\^`{|}]')
_USERINFO = re.compile(r"[A-Za-z0-9._~%!$&'()*+,;=:-]*")
_HOST = re.compile(r"(?:\[[A-Za-z0-9:._~%-]*\]|[A-Za-z0-9._~%!$&'()*+,;=-]*)(?::[0-9]*)?")
_PATH = re.compile(r"[A-Za-z0-9._~%!$&'()*+,;=:@/-]*")
# An address in an error's text: one already withheld; one in double quotes,
# read whole, escapes and all; one with a user, read to its last @ before its
# path, spaces and all; or one written as it is, up to a space, a quote or an
# angle bracket.
_URL_IN_TEXT = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]*://\[address withheld\]"
    r'|"[A-Za-z][A-Za-z0-9+.-]*://(?:[^"\\]|\\.)*"'
    r"""|[A-Za-z][A-Za-z0-9+.-]*://[^/?#"'<>\r\n]*@[^\s"'<>]*"""
    r"""|[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]*"""
)


def redact_url(raw: str) -> str:
    """One address cut to its scheme, host and path: never its user, query
    or fragment. An address that does not read as one (a space, a control
    character or a second @ in it, a host or path no address has) is withheld
    but for its scheme, since what in it is a user or a query cannot be told."""
    m = _ADDRESS.match(raw)
    if not m:
        return WITHHELD
    scheme, authority, path = m.groups()
    cut = f"{scheme}://{WITHHELD}"
    if _UNREADABLE.search(raw):
        return cut
    if "@" in authority:
        userinfo, _, authority = authority.rpartition("@")
        if not _USERINFO.fullmatch(userinfo):
            return cut
    if not _HOST.fullmatch(authority) or not _PATH.fullmatch(path):
        return cut
    return f"{scheme}://{authority}{path}"


def redact_urls(text: str) -> str:
    """`text` with every address in it cut as `redact_url` cuts it: a signed
    address's query (its signature), fragment and user never reach an error."""

    def one(m: re.Match) -> str:
        found = m.group(0)
        return f'"{redact_url(found[1:-1])}"' if found.startswith('"') else redact_url(found)

    return _URL_IN_TEXT.sub(one, text)


def refusal(e: WidarError) -> ToolError:
    body = {
        "error": {
            "type": type(e).__name__,
            "status": e.status,
            "code": e.code,
            "message": e.message,
            "request_id": e.request_id,
            "doc_url": e.doc_url,
            "issues": e.issues,
            "details": e.details,
        }
    }
    return ToolError(compact(body))


# A call holds one of these threads while the API answers (the SDK is
# synchronous). The gate admits at most IN_FLIGHT calls a process and
# answers the next one at once with the API's own `rate_limited` envelope,
# never a silent queue behind other callers; TOOL_TIMEOUT bounds each call
# (a long job is read again, never waited on). A call that sends a file
# may take longer.
IN_FLIGHT = max(1, int(os.environ.get("WIDAR_MCP_IN_FLIGHT", "32")))
TOOL_TIMEOUT = 20.0
CONTENT_TIMEOUT = 120.0
GATE = anyio.CapacityLimiter(IN_FLIGHT)
THREADS = anyio.CapacityLimiter(IN_FLIGHT)


def busy() -> ToolError:
    return ToolError(
        compact(
            {
                "error": {
                    "type": "RateLimitError",
                    "status": 429,
                    "code": "rate_limited",
                    "message": "This server is answering as many calls as it takes at once. Call again after retry_after_ms.",
                    "retry_after_ms": 1000,
                    "doc_url": f"{DOCS}/errors#rate_limited",
                }
            }
        )
    )


async def off_loop(call: Any) -> Any:
    """Runs a blocking SDK call on this server's own threads, or refuses
    at once when they are all taken."""
    try:
        GATE.acquire_nowait()
    except anyio.WouldBlock:
        raise busy() from None
    try:
        return await anyio.to_thread.run_sync(call, limiter=THREADS)
    finally:
        GATE.release()


# ---- the tool's shape -------------------------------------------------------


def content_of(entry: dict) -> Optional[dict]:
    """How the entry sends a file: its own `content`, or its operation's
    (check_url runs the public check's route, which takes a URL as JSON)."""
    if entry.get("content"):
        return entry["content"]
    op = entry.get("operation")
    if op and op != entry["id"]:
        return (entries_by_id().get(op) or {}).get("content")
    return None


def answers_file(entry: dict) -> bool:
    """Whether the call may answer a file rather than JSON."""
    cli = entry.get("cli") or {}
    return bool(cli.get("accept")) or "output" in (cli.get("local_flags") or [])


def omitted(entry: dict) -> frozenset[str]:
    """The parameters this server never offers nor passes on (an identity
    provider's client secret): the API, the CLI and the SDKs take them."""
    return frozenset((entry.get("mcp") or {}).get("omit") or ())


def schema_of(entry: dict, local: bool = False) -> dict:
    s = json.loads(json.dumps(entry.get("params") or {"type": "object", "properties": {}}))
    s.pop("$schema", None)
    s.setdefault("type", "object")
    s.setdefault("properties", {})
    props = s["properties"]
    for name in omitted(entry):
        props.pop(name, None)
    s["required"] = [r for r in s.get("required", []) if r not in omitted(entry)]
    content = entry.get("content")
    if content:
        props["content_base64"] = {"type": "string", "description": "the file's bytes, base64, exactly as they are"}
        props["file_name"] = {"type": "string", "maxLength": 255, "description": "the file's name, which gives its type when content_type is not given"}
        props["content_type"] = {"type": "string", "maxLength": 255, "description": f"its media type: {', '.join(content.get('types') or [])}"}
        if local:
            props["path"] = {"type": "string", "description": "a file in the folder this server reads from (WIDAR_MCP_INPUT_DIR), instead of content_base64"}
    alt = alternate_of(entry)
    if alt and alt.get("param") in props:
        # the other route's parameter is never required by the first
        s["required"] = [r for r in s.get("required", []) if r != alt["param"]]
    if local and answers_file(entry):
        props["output_path"] = {"type": "string", "description": "where to save the file, in the folder this server saves in (WIDAR_MCP_OUTPUT_DIR); a file already there is never replaced"}
    if not s.get("required"):
        s.pop("required", None)
    return s


def writes_files(entry: dict, local: bool) -> bool:
    """Whether the entry's tool may write a file on this machine: on the
    local server, a call that answers a file saves it to output_path."""
    return local and answers_file(entry)


def annotations_of(entry: dict, local: bool = False) -> ToolAnnotations:
    method = entry["api"]["method"]
    # a tool that may save a file on this machine is never read-only
    read = (method == "GET" or entry["kind"] == "read") and not writes_files(entry, local)
    return ToolAnnotations(
        title=entry["title"],
        readOnlyHint=read,
        destructiveHint=method == "DELETE" or entry["id"].endswith((".delete", ".revoke", ".remove", ".retire", ".withdraw")),
        idempotentHint=method in ("GET", "PUT", "DELETE"),
        openWorldHint=False,
    )


# What a tool adds to its registry words, where the server itself does
# something the API call alone does not say.
NOTES = {
    "watermark_keys.register": "This tool never carries key material: it starts the registration only. Send the key itself with the widar CLI (widar watermark-keys register --key-file) or an SDK, which wrap it on your machine.",
    "watermark_keys.import": "This tool never carries key material: it starts the import only. Send the key itself with the widar CLI (widar watermark-keys import --key-file) or an SDK, which wrap it on your machine.",
    "certificates.create": "This server never makes or holds a private key.",
    "markings.create": "The answer holds the marked file's ids and the marked file itself (content_base64), since widar keeps no copy; on the local server output_path saves it instead.",
    "marking_batches.download": "The download works once: on the local server pass output_path; otherwise fetch it with the widar CLI.",
}


def description_of(entry: dict) -> str:
    text = entry["mcp"]["description"]
    if entry.get("members_only"):
        text += " Only a signed-in member may do this: a key gets 403."
    if entry.get("content") and "content_base64" not in text:
        text += " Give the file as content_base64 with its file_name, or on the local server its path."
    if entry["id"] in NOTES:
        text += " " + NOTES[entry["id"]]
    return f"{text}\n\nDocs: {DOCS}/{entry['docs']['page']}#{entry['docs']['anchor']}"


# ---- the file in and out ----------------------------------------------------


def type_of(name: Optional[str]) -> str:
    if not name:
        return "application/octet-stream"
    suffix = Path(name).suffix.lower()
    return EXTRA_TYPES.get(suffix) or mimetypes.guess_type(name)[0] or "application/octet-stream"


def file_in(args: dict[str, Any], local: bool) -> Optional[tuple[bytes, str, Optional[str]]]:
    """The file a call sends, taken out of its arguments: its bytes, media
    type and name, or None when none was given."""
    encoded = args.pop("content_base64", None)
    path = args.pop("path", None)
    name = args.pop("file_name", None)
    kind = args.pop("content_type", None)
    if encoded is not None and path is not None:
        raise ToolError("Give content_base64 or path, not both.")
    if path is not None:
        if not local:
            raise ToolError("path reads a file on the local server only; send content_base64 instead.")
        data, file_name = read_local(str(path))
        name = name or file_name
    elif encoded is not None:
        try:
            data = base64.b64decode(str(encoded), validate=True)
        except (binascii.Error, ValueError):
            raise ToolError("content_base64 is not base64.") from None
        if len(data) > FILE_MOST:
            raise ToolError(f"The file is larger than {FILE_MOST // (1024 * 1024)} MB.")
    else:
        return None
    return data, str(kind or type_of(name)), name


def folder_of(env: str) -> tuple[Path, Path]:
    """One of the two folders the local server touches files in: the one
    the variable names, else the folder it was started in. Its path as
    written, and its real path."""
    raw = os.path.expanduser(os.environ.get(env) or START_DIR)
    return Path(os.path.abspath(raw)), Path(os.path.realpath(raw))


def confined(target: str, env: str) -> tuple[Path, str]:
    """A path on this machine for a read or a save, kept to one folder: a
    relative path is taken from the folder's real path, and a path outside
    the folder, through a symbolic link or to a hidden file or folder (a
    name starting with a dot) is refused. Its real path, and the path to
    answer."""
    written, real = folder_of(env)
    p = Path(os.path.expanduser(str(target)))
    if not p.is_absolute():
        p = real / p
    p = Path(os.path.normpath(p))
    for base in (real, written):
        try:
            rel = p.relative_to(base)
        except ValueError:
            continue
        if rel.parts:
            break
    else:
        raise ToolError(f"{target} is outside the folder this server uses for it ({real}); {env} sets that folder.")
    if any(part.startswith(".") for part in rel.parts):
        raise ToolError(f"{target} is a hidden file or folder; a name starting with a dot is never read or written.")
    cur = real
    for part in rel.parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise ToolError(f"{target} goes through a symbolic link; use a path in the folder itself.")
        if not cur.is_dir():
            raise ToolError(f"Cannot use {target}: no such folder.")
    final = cur / rel.parts[-1]
    if final.is_symlink():
        raise ToolError(f"{target} is a symbolic link; a file is never read or written through one.")
    return final, str(base / rel)


def read_local(target: str) -> tuple[bytes, str]:
    """A file on this machine that a tool sends: inside the input folder
    only. Its bytes and its name."""
    final, _ = confined(target, INPUT_DIR)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(final, flags)
    except OSError as e:
        raise ToolError(f"Cannot read {target}: {e.strerror}.") from None
    try:
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise ToolError(f"{target} is not a file.")
            data = f.read(FILE_MOST + 1)
    except OSError as e:
        raise ToolError(f"Cannot read {target}: {e.strerror}.") from None
    if len(data) > FILE_MOST:
        raise ToolError(f"{final.name} is larger than {FILE_MOST // (1024 * 1024)} MB.")
    return data, final.name


def save_target(target: str) -> tuple[Path, str]:
    """Where output_path writes, checked before anything is fetched: a new
    file inside the output folder. Its real path, and the path to answer."""
    final, shown = confined(target, OUTPUT_DIR)
    if final.exists():
        raise ToolError(f"{target} is already there; choose another output_path.")
    return final, shown


def save(target: str, data: bytes) -> str:
    """Writes a file the API answered inside the output folder, never over
    one already there and never through a symbolic link."""
    final, shown = save_target(target)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(final, flags, 0o666)
    except FileExistsError:
        raise ToolError(f"{target} is already there; choose another output_path.") from None
    except OSError as e:
        raise ToolError(f"Cannot write {target}: {e.strerror}.") from None
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    except OSError as e:
        raise ToolError(f"Cannot write {target}: {e.strerror}.") from None
    return shown


def marked(value: Any, output_path: Optional[str]) -> Any:
    """A marking's answer: the marked file's ids, and the file itself, saved
    or handed back, since widar keeps no copy."""
    if not isinstance(value, Download):
        return value
    headers = {k.lower(): v for k, v in (value.headers or {}).items()}
    out: dict[str, Any] = {"object": "marked_file"}
    for name, header in MARK_HEADERS:
        out[name] = headers.get(header)
    out.update({"file_name": value.file_name, "content_type": value.content_type, "byte_size": len(value.data)})
    if output_path:
        out["saved"] = save(output_path, value.data)
    else:
        out["content_base64"] = base64.b64encode(value.data).decode()
    return out


def where(entry: dict, path: list[str], content_type: Optional[str] = None) -> dict:
    template = entry["api"]["path"]
    for p in path:
        template = re.sub(r"\{\w+\}", p, template, count=1)
    accept = (entry.get("cli") or {}).get("accept") or content_type
    cli = f"{entry['cli']['command']} {' '.join(path)} --output <file>".strip() if entry["cli"]["command"] else None
    return {"download": {"method": entry["api"]["method"], "path": template, "accept": accept}, "cli": cli}


def file_answer(value: Any, entry: dict, path: list[str], output_path: Optional[str]) -> Any:
    """A call that answers a file answers here its metadata and where it is,
    never its bytes in the model's context; on the local server output_path
    saves it."""
    if not isinstance(value, Download):
        if output_path:
            data = value if isinstance(value, (bytes, bytearray)) else json.dumps(value, indent=1, ensure_ascii=False).encode()
            return {"saved": save(output_path, bytes(data)), "content_type": "application/json", "byte_size": len(data)}
        return value
    out: dict[str, Any] = {"file_name": value.file_name, "content_type": value.content_type, "byte_size": len(value.data)}
    if output_path:
        out["saved"] = save(output_path, value.data)
        return out
    out["file"] = where(entry, path, value.content_type)
    return out


# ---- one call ---------------------------------------------------------------


def is_local() -> bool:
    return os.environ.get("WIDAR_MCP_TRANSPORT", "stdio") == "stdio"


async def run_entry(entry: dict, arguments: Optional[dict[str, Any]]) -> ToolResult:
    """One registry entry's call under the caller's key: its tool's, and
    `call_action`'s."""
    args = {k: v for k, v in (arguments or {}).items() if v is not None}
    refused = sorted(set(arguments or {}) & omitted(entry))
    if refused:
        raise ToolError(
            f"{', '.join(refused)} is never set through this server: set it in the console, "
            "or through the API with an owner's key (the widar CLI or an SDK)."
        )
    local = is_local()
    output_path = args.pop("output_path", None)
    if output_path is not None and not local:
        raise ToolError("output_path saves a file on the local server only.")
    if output_path is not None and not writes_files(entry, local):
        raise ToolError(f"{entry['mcp']['name'] or entry['id']} answers no file: output_path is refused.")
    if output_path is not None:
        # refused before anything is fetched or marked
        save_target(str(output_path))

    # The other route of an entry, when its parameter is given: a trust
    # page request by its slug (no key), a registered key moved to
    # attribution by its id.
    method, template, op_id, caller = entry["api"]["method"], entry["api"]["path"], entry.get("operation") or entry["id"], entry["caller"]
    alt = alternate_of(entry)
    if alt and args.get(alt["param"]) not in (None, ""):
        method, template, op_id = alt["method"], alt["path"], alt["operation"]
        caller = alt.get("caller") or caller
        other = entries_by_id().get(op_id)
        if other is not None:
            allowed = set((other.get("params") or {}).get("properties", {}))
            args = {k: v for k, v in args.items() if k in allowed}

    content = content_of(entry)
    sent = file_in(args, local) if content else None

    path = []
    for name in re.findall(r"\{(\w+)\}", template):
        value = args.pop(name, None)
        if value in (None, ""):
            raise ToolError(f"{name} is required.")
        path.append(path_value(name, value))

    headers: dict[str, str] = {}
    # A parameter the entry sends as a header (sign_up's idempotency_key)
    # goes as that header, never in the body, where the API refuses an
    # unknown field.
    idempotency_key = None
    for name, header in sorted((entry["api"].get("headers") or {}).items()):
        value = args.pop(name, None)
        if value is None:
            continue
        if header.lower() == "idempotency-key":
            idempotency_key = str(value)
        else:
            headers[header] = str(value)
    if entry["id"] == RECEIPT_FILE and not output_path:
        # the receipt's words alone, no PDF drawn for an answer that never carries it
        headers["Accept"] = "text/plain"
    elif (entry.get("cli") or {}).get("accept") and output_path:
        headers["Accept"] = entry["cli"]["accept"]
    if entry["id"] == "events.stream":
        headers["Accept"] = "application/json"
    key = caller_key()

    if entry["id"] == BUY:
        return await buy_credit(entry, args, headers, key)
    if key is None and caller not in KEYLESS:
        raise ToolError(needs_key(entry))
    if entry["id"] in ONE_TIME and not output_path:
        return answer({"object": "download", "works_once": True, "file": where(entry, path), "message": "This download works once and is not fetched here: pass output_path on the local server, or run the CLI command named."})
    # A test key's calls say test mode, so a call that takes no key answers
    # in the key's mode too.
    if key is not None and key.startswith("wd_test_"):
        headers["Widar-Mode"] = "test"
    if caller in KEYLESS:
        # each client its own limit, and counted by the API as itself
        who = keyless.caller()
        keyless.admit(who)
        headers.update(keyless.trusted_headers(who))

    body: Optional[bytes] = None
    body_type: Optional[str] = None
    if content is not None:
        json_names = content.get("json") or []
        if sent is not None:
            given = [n for n in json_names if n in args]
            if given:
                raise ToolError(f"Give the file or {given[0]}, not both.")
            body, body_type = sent[0], sent[1]
        else:
            json_part = {n: args.pop(n) for n in json_names if n in args}
            if json_part:
                body, body_type = json.dumps(json_part).encode(), "application/json"
            else:
                need = "content_base64 (or path on the local server)"
                if json_names:
                    need += " or " + " or ".join(json_names)
                raise ToolError(f"{entry['mcp']['name'] or entry['id']} needs {need}.")
    timeout = CONTENT_TIMEOUT if body is not None else TOOL_TIMEOUT

    def call() -> Any:
        with CLIENTS.lease(key) as c:
            extra: dict[str, Any] = {}
            if body is not None:
                extra = {"content": body, "content_type": body_type}
            if op_id in OPERATIONS:
                return c.request(op_id, tuple(path), args or None, idempotency_key=idempotency_key, headers=headers or None, timeout=timeout, **extra)
            # A route only a member's sign-in may call: called by its
            # path, and the API answers the key's refusal.
            return c.request_path(method, template, tuple(path), args or None, idempotency_key=idempotency_key, headers=headers or None, timeout=timeout, **extra)

    try:
        value = await off_loop(call)
    except WidarError as e:
        raise refusal(e) from None
    except ValueError as e:
        raise ToolError(str(e)) from None
    if entry["id"] == RECEIPT_FILE and isinstance(value, Download) and not output_path:
        return answer(receipt_text(value, entry, path))
    if entry["id"] == "markings.create":
        return answer(marked(value, output_path))
    if answers_file(entry):
        return answer(file_answer(value, entry, path, output_path))
    return answer(value)


# `receipts_download` asks for the words alone, and says where the PDF is.
RECEIPT_FILE = "receipts.download"


def receipt_text(value: Download, entry: dict, path: list[str]) -> dict:
    """A receipt read as `text/plain`: its words in `body`, and where to
    fetch the PDF itself, never its bytes."""
    template = entry["api"]["path"]
    for p in path:
        template = re.sub(r"\{\w+\}", p, template, count=1)
    pdf_name = re.sub(r"\.txt$", ".pdf", value.file_name or "") or None
    return {
        "object": "receipt_file",
        "file_name": pdf_name,
        "body": value.data.decode("utf-8", errors="replace"),
        "file": {
            "content_type": "application/pdf",
            "download": {"method": "GET", "path": template, "accept": "application/pdf"},
            "cli": f"{entry['cli']['command']} {' '.join(path)} --output <file>".strip(),
        },
    }


# `credit_buy` (credit.buy, POST /v1/credit), a machine payment in two
# calls. The 402's challenges are in its headers, which the SDK's error
# does not keep, so the call is sent here and its headers read.
BUY = "credit.buy"
_BUY_HTTP: Optional[httpx.Client] = None
_BUY_LOCK = threading.Lock()


def buy_http() -> httpx.Client:
    global _BUY_HTTP
    with _BUY_LOCK:
        if _BUY_HTTP is None:
            _BUY_HTTP = httpx.Client(follow_redirects=False, timeout=TOOL_TIMEOUT)
        return _BUY_HTTP


def bought(response: httpx.Response, paying: bool) -> Any:
    """The answer of `POST /v1/credit`: the challenges of a first 402, the
    credit of a 200; a refusal as the tool's error, with fresh challenges."""
    try:
        body = response.json()
    except ValueError:
        body = None
    out: dict[str, Any] = {"status": response.status_code}
    challenges = response.headers.get_list("www-authenticate")
    if challenges:
        out["challenges"] = challenges
    for name, header in (("payment_required", "payment-required"), ("link", "link")):
        if response.headers.get(header):
            out[name] = response.headers[header]
    receipt = response.headers.get("payment-receipt") or response.headers.get("payment-response")
    if receipt:
        out["payment_receipt"] = receipt
    out["body"] = body
    if 200 <= response.status_code < 300 or (response.status_code == 402 and not paying):
        return out
    raise ToolError(compact(out))


async def buy_credit(entry: dict, args: dict[str, Any], given: dict[str, str], key: Optional[str]) -> ToolResult:
    """`given`: the credential the entry's `api.headers` moved out of the
    arguments (`credential` as Payment-Authorization, `payment_signature`
    as PAYMENT-SIGNATURE)."""
    sent = {h: v for h, v in given.items() if h in ("Payment-Authorization", "PAYMENT-SIGNATURE")}
    if len(sent) > 1:
        raise ToolError("Send credential or payment_signature, not both.")
    credential = sent.get("Payment-Authorization")
    if credential is not None and not credential.startswith("Payment "):
        sent["Payment-Authorization"] = "Payment " + credential
    headers = {"User-Agent": "widar-mcp", "X-Widar-Client": "widar-mcp", **sent}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    else:
        # keyless: the payment makes an agent workspace; each client its
        # own limit, counted by the API as itself
        who = keyless.caller()
        keyless.admit(who)
        headers.update(keyless.trusted_headers(who))
    body = {k: v for k, v in args.items() if k == "amount"}
    if body:
        headers["Content-Type"] = "application/json"
    base = base_url()

    def call() -> httpx.Response:
        return buy_http().post(base + entry["api"]["path"], headers=headers, content=json.dumps(body).encode() if body else None)

    try:
        response = await off_loop(call)
    except httpx.HTTPError as e:
        raise ToolError(f"Could not reach the API: {redact_urls(str(e))}") from None
    return answer(bought(response, bool(sent)))


class ApiTool(Tool):
    """One registry entry as a tool."""

    entry: dict

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        return await run_entry(self.entry, arguments)


def api_tools(local: bool = False) -> list[Tool]:
    tools: list[Tool] = []
    for entry in load_registry():
        if not entry.get("mcp", {}).get("name"):
            continue
        tools.append(
            ApiTool(
                name=entry["mcp"]["name"],
                title=entry["title"],
                description=description_of(entry),
                parameters=schema_of(entry, local),
                annotations=annotations_of(entry, local),
                tags={entry["id"].split(".")[0]},
                entry=entry,
            )
        )
    return tools + discovery_tools(local)


# ---- discovery: every entry reachable without listing it -----------------

WORD = re.compile(r"[a-z0-9]+")


@lru_cache(maxsize=1)
def entries_by_name() -> dict[str, dict]:
    """Each entry by its id (`domains.validate`) and by its tool's name
    (`domains_validate`)."""
    out: dict[str, dict] = {}
    for e in load_registry():
        if e.get("mcp", {}).get("name"):
            out[e["id"]] = e
            out[e["mcp"]["name"]] = e
    return out


def summary_of(entry: dict) -> dict:
    return {
        "action": entry["id"],
        "tool": entry["mcp"]["name"],
        "title": entry["title"],
        "method": entry["api"]["method"],
        "path": entry["api"]["path"],
        "members_only": bool(entry.get("members_only")),
    }


@lru_cache(maxsize=1)
def action_words() -> list[tuple[frozenset[str], frozenset[str], dict]]:
    """Each listed entry's words, read once a process: a search is then set
    lookups only."""
    out = []
    for e in load_registry():
        if not e.get("mcp", {}).get("name"):
            continue
        head = frozenset(WORD.findall(f"{e['id']} {e['mcp']['name']} {e['title']}".lower()))
        body = frozenset(WORD.findall(f"{e.get('description', '')} {e['mcp']['description']}".lower()))
        out.append((head, body, e))
    return out


def find_actions(query: str, limit: int) -> list[dict]:
    """The entries whose id, tool, title or description hold the query's
    words, best first: a word in the id, tool or title counts three, one
    in the description one."""
    words = set(WORD.findall(query.lower()))
    if not words:
        return []
    scored = []
    for head, body, e in action_words():
        score = sum(3 if w in head else 1 if w in body else 0 for w in words)
        if score:
            scored.append((-score, e["id"], e))
    scored.sort(key=lambda s: (s[0], s[1]))
    return [summary_of(e) for _, _, e in scored[:limit]]


def action_of(name: Any) -> dict:
    entry = entries_by_name().get(str(name or "").strip())
    if entry is None:
        raise ToolError(f"No action {name!r}: search_actions finds an action by its words and answers its id.")
    return entry


class SearchActions(Tool):
    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        query = str(arguments.get("query") or "").strip()
        if not query:
            raise ToolError("query is required: say what you want to do, in a few words.")
        limit = arguments.get("limit") or 10
        if not isinstance(limit, int) or not 1 <= limit <= 25:
            raise ToolError("limit is a number from 1 to 25.")
        items = find_actions(query, limit)
        return answer({"object": "list", "items": items, "has_more": False, "next_cursor": None})


class DescribeAction(Tool):
    local: bool = False

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        e = action_of(arguments.get("action"))
        out = summary_of(e)
        out.update(
            {
                "object": "action",
                "description": e["mcp"]["description"],
                "permission": e.get("permission"),
                "params": schema_of(e, self.local),
                "result": e.get("result"),
                "cli": (e.get("cli") or {}).get("usage"),
                "docs_url": f"{DOCS}/{e['docs']['page']}#{e['docs']['anchor']}",
            }
        )
        return answer(out)


CALL_KEYS = frozenset({"action", "arguments"})


class CallAction(Tool):
    """`call_action` runs any action; `call_read_action` only those that
    read (GET), so a client's consent to it is never consent to a write."""

    reads_only: bool = False

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        # a parameter beside `action` is never dropped: it belongs in
        # `arguments`
        extra = sorted(set(arguments) - CALL_KEYS)
        if extra:
            raise ToolError(
                f"{', '.join(extra)} is not a parameter of {self.name}: put the action's parameters in arguments, "
                f'as {{"action": "domains.list", "arguments": {{"limit": 20}}}}.'
            )
        e = action_of(arguments.get("action"))
        if self.reads_only and e["api"]["method"] != "GET":
            raise ToolError(f"{e['id']} changes data: run it with call_action, or with its own tool {e['mcp']['name']}.")
        params = arguments.get("arguments") or {}
        if not isinstance(params, dict):
            raise ToolError("arguments is an object of the action's parameters, as describe_action gives them.")
        if self.reads_only:
            # `path` reads a file only for an entry that sends one; elsewhere
            # it is an API filter (api_logs.list, marking.export)
            local_files = sorted(n for n in ("output_path", "path") if params.get(n) is not None and (n == "output_path" or content_of(e)))
            if local_files:
                raise ToolError(
                    f"{self.name} never touches a file on this machine: {', '.join(local_files)} is refused. "
                    f"Save the file with the action's own tool {e['mcp']['name']}, or with call_action."
                )
        return await run_entry(e, params)


def discovery_tools(local: bool = False) -> list[Tool]:
    action = {"type": "string", "description": "The action's id (domains.validate) or its tool's name (domains_validate), as search_actions answers it."}
    return [
        SearchActions(
            name="search_actions",
            title="Find an action",
            description=(
                "Find any action of widar's API by what it does, including those this server does not list. "
                "Answers each action's id, tool name, title, method and path, best first. "
                "describe_action gives its parameters; call_action runs it."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "What you want to do, in a few words: renew a certificate, list mark records."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 25, "default": 10},
                },
                "required": ["query"],
            },
            annotations=ToolAnnotations(title="Find an action", readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
        ),
        DescribeAction(
            name="describe_action",
            title="Describe an action",
            description="An action's parameters (as a JSON schema), permission, method and path, what it answers, and its docs. Then run it with call_action, or by its tool when it is listed.",
            parameters={"type": "object", "properties": {"action": action}, "required": ["action"]},
            annotations=ToolAnnotations(title="Describe an action", readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
            local=local,
        ),
        CallAction(
            name="call_read_action",
            title="Run a read",
            description=(
                "Run any action of widar's API that only reads (GET), listed here or not, under your key, with its parameters "
                "as describe_action gives them (path ids among them). Answers the API's JSON, or its error. It never changes data."
            ),
            parameters=call_schema(action),
            annotations=ToolAnnotations(title="Run a read", readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
            reads_only=True,
        ),
        CallAction(
            name="call_action",
            title="Run an action",
            description=(
                "Run any action of widar's API under your key, listed here or not, with its parameters as describe_action gives them "
                "(path ids among them). Answers the API's JSON, or its error. It may change data, deletes and revocations among them: "
                "allowing this tool allows every action, so prefer the action's own tool when it is listed, and call_read_action to read."
            ),
            parameters=call_schema(action),
            annotations=ToolAnnotations(title="Run an action", readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
        ),
    ]


def call_schema(action: dict) -> dict:
    return {
        "type": "object",
        "properties": {
            "action": action,
            "arguments": {"type": "object", "description": "The action's parameters.", "additionalProperties": True},
        },
        "required": ["action"],
        "additionalProperties": False,
    }


# ---- the local server's own tool --------------------------------------------

LOOPBACK = ("127.0.0.1", "localhost", "::1")


class UploadLocalFile(Tool):
    """Local transport only: send a file on this machine as an upload, for
    a marking batch, a member listing's logo or a message to staff."""

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        path = arguments.get("path")
        purpose = arguments.get("purpose") or "marking_batch"
        key = caller_key()
        if key is None:
            raise ToolError(needs_key({"mcp": {"name": "upload_local_file"}}))
        if not path:
            raise ToolError("path is required: a file in the folder this server reads from.")
        data, file_name = read_local(str(path))
        item = {
            "file_name": file_name,
            "content_type": type_of(file_name),
            "byte_size": len(data),
            "checksum": base64.b64encode(hashlib.md5(data).digest()).decode(),
            "sha256": base64.b64encode(hashlib.sha256(data).digest()).decode(),
        }

        def call() -> Any:
            with CLIENTS.lease(key) as c:
                made = c.request("uploads.create", (), {"purpose": purpose, "files": [item]}, timeout=TOOL_TIMEOUT)
            upload = (made.get("uploads") or [None])[0] if isinstance(made, dict) else None
            if not upload or not upload.get("url"):
                raise ToolError("The upload answer named no address to send the file to.")
            parts = urlsplit(upload["url"])
            if not (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK)):
                raise ToolError("The upload address is not https; nothing was sent.")
            try:
                with httpx.Client(follow_redirects=False, timeout=CONTENT_TIMEOUT) as h:
                    r = h.put(upload["url"], headers=dict(upload.get("headers") or {}), content=data)
            except httpx.HTTPError as e:
                # the signed address's signature never reaches the message
                raise ToolError(f"Could not reach the storage: {redact_urls(str(e))}") from None
            if not 200 <= r.status_code < 300:
                raise ToolError(f"The storage refused the file ({r.status_code}).")
            return {k: v for k, v in upload.items() if k not in ("url", "headers")}

        try:
            return answer(await off_loop(call))
        except WidarError as e:
            raise refusal(e) from None
        except ValueError as e:
            raise ToolError(str(e)) from None


def local_tools() -> list[Tool]:
    return [
        UploadLocalFile(
            name="upload_local_file",
            title="Upload a file from this machine",
            description=(
                "Send a file from the folder this server reads from (the local server only; WIDAR_MCP_INPUT_DIR) as an upload, and get its upload_id: "
                "for marking_batches_create (purpose marking_batch), a member listing's logo (logo) or a document staff asked for "
                "(legal_entity_document). The file is sent exactly as it is. On the hosted server, use uploads_create and PUT the bytes "
                "to the address it gives."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "The file's path, in the folder this server reads from."},
                    "purpose": {"type": "string", "enum": ["marking_batch", "logo", "legal_entity_document"], "default": "marking_batch"},
                },
                "required": ["path"],
            },
            annotations=ToolAnnotations(title="Upload a file from this machine", readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False),
        )
    ]
