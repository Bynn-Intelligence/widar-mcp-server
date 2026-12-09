"""The docs server: search and read the site's documentation, with no key.

It reads what the site publishes for agents: `llms.txt` (every page, one
line each, with its address) and `llms-full.txt` (every page in full), and
a page's own Markdown at `<page>.md`. Both files are kept for ten minutes,
fetched off the event loop (`Index`), and the search's word index is made
from them once per refresh on the same worker thread (`Found`), so a search
is a few lookups and never scans the pages.
"""

from __future__ import annotations

import os
import re
import time
from array import array
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit

import anyio
import httpx
from fastmcp.exceptions import ToolError
from fastmcp.tools.tool import Tool, ToolResult
from mcp.types import ToolAnnotations

from .api_tools import redact_urls

KEEP = 600.0
READ_ONLY = ToolAnnotations(readOnlyHint=True, idempotentHint=True, destructiveHint=False, openWorldHint=False)
ENTRY = re.compile(r"^- \[(?P<title>[^\]]+)\]\((?P<url>[^)]+)\)(?::\s*(?P<text>.*))?$")
WORD = re.compile(r"[a-z0-9]+")


def site() -> str:
    return (os.environ.get("WIDAR_SITE_URL") or "https://widar.com").rstrip("/")


@dataclass
class Page:
    title: str
    url: str
    path: str
    summary: str
    body: str


# A posting packs where a word is and how often: the page's index, then its
# count in the title, in the summary (each up to 255) and in the body (up
# to 20, the most a search counts there).
BODY_MOST = 20

# The bounds of one search, so no query holds the server: the
# query's length (the schema's `maxLength`, enforced here, since a tool's
# raw parameters are not validated), its distinct terms, and the words one
# term may reach. A term under two letters matches only that word; a longer
# one the most-used words that start with it.
QUERY_MOST = 200
TERMS_MOST = 8
PREFIX_MOST = 64


@dataclass
class Found:
    """The pages and their word index, made once per refresh: every
    distinct word, sorted, so a term's words ("check" finds "checks") are
    one `bisect` range, and per word the pages it is on with its counts."""

    pages: list[Page]
    words: list[str] = field(default_factory=list)
    postings: dict[str, array] = field(default_factory=dict)
    named: list[str] = field(default_factory=list)
    told: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        seen: dict[str, array] = {}
        for i, p in enumerate(self.pages):
            title = Counter(WORD.findall(p.title.lower()))
            summary = Counter(WORD.findall(p.summary.lower()))
            body = Counter(WORD.findall(p.body.lower()))
            for w in title.keys() | summary.keys() | body.keys():
                code = (i << 24) | (min(title[w], 255) << 16) | (min(summary[w], 255) << 8) | min(body[w], BODY_MOST)
                seen.setdefault(w, array("Q")).append(code)
            self.named.append(" ".join(WORD.findall(p.title.lower())))
            self.told.append(" ".join(WORD.findall(p.summary.lower())))
        self.words = sorted(seen)
        self.postings = seen

    def __bool__(self) -> bool:
        return bool(self.pages)

    def reach(self, term: str) -> list[str]:
        """The words a term matches: itself alone under two letters, else
        the words that start with it, at most `PREFIX_MOST`, the ones on
        the most pages first."""
        if len(term) < 2:
            return [term] if term in self.postings else []
        # words are [a-z0-9], and "{" sorts after them all
        at = bisect_left(self.words, term)
        end = bisect_left(self.words, term + "{", at)
        if end - at <= PREFIX_MOST:
            return self.words[at:end]
        ranked = sorted(self.words[at:end], key=lambda w: -len(self.postings[w]))
        return ranked[:PREFIX_MOST]

    def counts(self, term: str) -> dict[int, list[int]]:
        """Per page, the term's count in the title, the summary and the
        body, over the words it reaches (`reach`)."""
        out: dict[int, list[int]] = {}
        for word in self.reach(term):
            for code in self.postings[word]:
                c = out.get(code >> 24)
                if c is None:
                    out[code >> 24] = [(code >> 16) & 255, (code >> 8) & 255, code & 255]
                else:
                    c[0] += (code >> 16) & 255
                    c[1] += (code >> 8) & 255
                    c[2] += code & 255
        return out


class Index:
    """The two files, kept ten minutes. They are fetched on a worker
    thread, never on the event loop, one refresh at a time; while one runs
    every other search reads the index it replaces, and a refresh that
    fails keeps the old one. A file the site says is unchanged (its ETag,
    `304`) is not downloaded again."""

    def __init__(self) -> None:
        self.pages: Found = Found([])
        self.at = 0.0
        self.tags: dict[str, str] = {}
        self.texts: dict[str, str] = {}
        self.lock: Optional[anyio.Lock] = None

    def fresh(self) -> bool:
        return bool(self.pages) and time.time() - self.at < KEEP

    async def get(self) -> Found:
        if self.fresh():
            return self.pages
        if self.lock is None:
            self.lock = anyio.Lock()
        if self.pages and self.lock.locked():
            return self.pages
        async with self.lock:
            if self.fresh():
                return self.pages
            try:
                return await anyio.to_thread.run_sync(self.load)
            except httpx.HTTPError:
                if self.pages:
                    return self.pages
                raise

    def text(self, h: httpx.Client, url: str) -> str:
        headers = {"If-None-Match": self.tags[url]} if url in self.tags and url in self.texts else {}
        r = h.get(url, headers=headers)
        if r.status_code == 304 and url in self.texts:
            return self.texts[url]
        r.raise_for_status()
        if r.headers.get("etag"):
            self.tags[url] = r.headers["etag"]
        self.texts[url] = r.text
        return r.text

    def load(self) -> Found:
        base = site()
        with httpx.Client(timeout=20.0, follow_redirects=False) as h:
            llms = self.text(h, f"{base}/llms.txt")
            full = self.text(h, f"{base}/llms-full.txt")
        bodies: dict[str, str] = {}
        for block in full.split("\n\n---\n\n"):
            first = block.lstrip().split("\n", 1)[0]
            if first.startswith("# "):
                bodies.setdefault(first[2:].strip().lower(), block)
        pages = []
        for line in llms.splitlines():
            m = ENTRY.match(line.strip())
            if not m:
                continue
            url = m["url"]
            path = urlsplit(url).path
            path = path[:-3] if path.endswith(".md") else path
            title = m["title"]
            pages.append(Page(title, url, path or "/", m["text"] or "", bodies.get(title.lower(), "")))
        found = Found(pages)
        self.pages, self.at = found, time.time()
        return found


INDEX = Index()


def snippet(text: str, terms: list[str], width: int = 220) -> str:
    low = text.lower()
    at = min((low.find(t) for t in terms if low.find(t) >= 0), default=0)
    start = max(0, at - width // 3)
    return re.sub(r"\s+", " ", text[start : start + width]).strip()


# Words that say nothing about which page answers: left out of a query
# unless it holds nothing else.
STOP = frozenset(
    "a an and are as at be by can do does for from how i in is it me my of on or the to what when where which with you your".split()
)


def phrase(text: str) -> str:
    return " ".join(WORD.findall(text.lower()))


def search(found: Found | list[Page], query: str, limit: int) -> list[dict]:
    """The best pages for a query, from the word index alone: a term matches
    a word that starts with it ("check" finds "checks"), never the middle of
    one, and every term must be on a hit."""
    if not isinstance(found, Found):
        found = Found(list(found))
    words = WORD.findall(query[:QUERY_MOST].lower())
    terms = [w for w in words if w not in STOP] or words
    # each term once, the first few: a repeated word adds nothing
    terms = list(dict.fromkeys(terms))[:TERMS_MOST]
    if not terms:
        return []
    per_term = [found.counts(t) for t in terms]
    on_all = set(min(per_term, key=len))
    for c in per_term:
        on_all &= c.keys()
    asked = " ".join(words)
    hits = []
    for i in on_all:
        p = found.pages[i]
        score = 0
        for c in per_term:
            t, s, b = c[i]
            score += 8 * t + 3 * s + min(b, BODY_MOST)
        named = found.named[i]
        if named == asked:
            score += 300
        elif asked in named:
            score += 200
        elif asked in found.told[i]:
            score += 60
        if p.path.startswith("/docs"):
            score = score * 2 + 10
        hits.append((score, i))
    hits.sort(key=lambda h: (-h[0], h[1]))
    return [
        {"title": p.title, "url": p.url, "path": p.path, "snippet": snippet(p.summary + " " + p.body, terms)}
        for p in (found.pages[i] for _, i in hits[:limit])
    ]


def page_address(path: str) -> Optional[str]:
    raw = path.strip().split("#", 1)[0]
    base = site()
    if raw.startswith(("http://", "https://")):
        u = urlsplit(raw)
        if f"{u.scheme}://{u.netloc}" != base and u.netloc not in ("widar.com", "www.widar.com"):
            return None
        raw = u.path
    raw = raw.replace("/docs/md/", "/docs/").replace("/docs/md", "/docs")
    if raw.endswith(".md"):
        raw = raw[:-3]
    if not raw.startswith("/"):
        raw = "/docs/" + raw
    raw = raw.rstrip("/") or "/docs"
    return f"{base}{raw}.md"


class SearchDocs(Tool):
    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        query = str(arguments.get("query") or "").strip()
        if not query:
            raise ToolError("Give a few words to look for.")
        if len(query) > QUERY_MOST:
            raise ToolError(f"Keep the query to {QUERY_MOST} characters or fewer: a few words.")
        try:
            limit = int(arguments.get("limit") or 8)
        except (TypeError, ValueError):
            raise ToolError("limit is a whole number from 1 to 20.") from None
        try:
            found = await INDEX.get()
            # bounded above, and off the event loop all the same, so other
            # callers' tools are never held by one search
            results = await anyio.to_thread.run_sync(search, found, query, max(1, min(limit, 20)))
        except httpx.HTTPError as e:
            raise ToolError(f"The documentation could not be read: {redact_urls(str(e))}") from None
        structured = {"query": query, "results": results}
        import json

        return ToolResult(content=json.dumps(structured, indent=2), structured_content=structured)


class ReadDoc(Tool):
    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        path = str(arguments.get("path") or "")
        address = page_address(path)
        if address is None:
            raise ToolError(f'"{path}" is not a page of the widar docs. Pass a path such as /docs/quickstart, or search with search_docs.')
        async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as h:
            r = await h.get(address)
        if r.status_code != 200 or "markdown" not in r.headers.get("content-type", ""):
            raise ToolError(f'No docs page at "{path}". Search with search_docs for the right path.')
        return ToolResult(content=r.text)


def docs_tools() -> list[Tool]:
    return [
        SearchDocs(
            name="search_docs",
            title="Search the widar docs",
            description="Search the widar documentation, with no key. Returns the best-matching pages, each with its URL, a snippet and the path to pass to read_doc. Every word of the query must appear in a hit, small words such as a, the and to aside; a page named by the query comes first.",
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "minLength": 1, "maxLength": 200, "description": 'What to look for, in a few words: "mark an image", "sign up as an agent".'},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 8},
                },
                "required": ["query"],
            },
            annotations=READ_ONLY,
        ),
        ReadDoc(
            name="read_doc",
            title="Read a widar docs page",
            description='Read one page of the widar documentation as Markdown, with no key: a path from search_docs ("/docs/quickstart"), a slug ("quickstart") or its address on widar.com.',
            parameters={
                "type": "object",
                "properties": {"path": {"type": "string", "minLength": 1, "maxLength": 500}},
                "required": ["path"],
            },
            annotations=READ_ONLY,
        ),
    ]
