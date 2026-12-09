"""Calls that take no key, made fair between this server's clients.

Served over HTTP, every client's keyless calls (the public checks, signing
up, a verify page's check) leave from this server's own address. Two guards
keep one client from holding the others out:

- Each client address (an IPv6 client by its /64) gets its own limit here,
  `PER_SECOND` calls a second, before any call to the API; past it the tool
  answers the API's own `429` envelope with the wait.
- With `WIDAR_CALLER_SECRET` set, a keyless call also names the client's
  address, so the API limits each client on its own.

A client's address is vouched for only when the connection comes from a
proxy listed in `MCP_TRUSTED_PROXIES` (addresses or networks, comma
separated): then it is the first hop of `X-Forwarded-For`, read from the
right, that is a valid address outside those proxies. Anything
else, an `X-Forwarded-For` sent by the client itself included, is the
client's word: the local limit is then keyed on the connection's peer, and
no address is sent to the API. Local (stdio) there is one client and no
address.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from typing import Optional, Union

from fastmcp.exceptions import ToolError

PER_SECOND = 5
# addresses remembered at once; the least recently seen goes first
MOST = 10_000


Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


@dataclass(frozen=True)
class Caller:
    """Where a keyless call came from: the address its limit is keyed on,
    and whether a trusted proxy vouched for it (only then is it sent to the
    API)."""

    address: str
    vouched: bool


def _address(text: Optional[str]) -> Optional[Address]:
    try:
        ip = ipaddress.ip_address((text or "").strip())
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped or ip


@lru_cache(maxsize=4)
def trusted_proxies(raw: str) -> tuple:
    """The networks of `MCP_TRUSTED_PROXIES`; an entry that is not an
    address or a network is left out, never trusted."""
    nets = []
    for part in raw.split(","):
        try:
            nets.append(ipaddress.ip_network(part.strip(), strict=False))
        except ValueError:
            continue
    return tuple(nets)


def caller_of(peer: Optional[str], forwarded: Optional[str], trusted: str) -> Optional[Caller]:
    """The caller of a request from `peer` carrying `forwarded` (its
    `X-Forwarded-For`), with `trusted` the proxies allowed to vouch."""
    ip = _address(peer)
    if ip is None:
        return None
    nets = trusted_proxies(trusted)
    if not any(ip in n for n in nets):
        return Caller(str(ip), False)
    for hop in reversed((forwarded or "").split(",")):
        hop_ip = _address(hop)
        if hop_ip is None:
            break
        if any(hop_ip in n for n in nets):
            continue
        return Caller(str(hop_ip), True)
    return Caller(str(ip), False)


def limit_key(address: str) -> str:
    """The key of an address's local limit: an IPv6 address counts by its
    /64, so rotating the low 64 bits gets no fresh bucket and cannot push
    other clients out of the table; IPv4 as it is. The full
    address is still what a vouched call sends to the API."""
    ip = _address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return address


def caller() -> Optional[Caller]:
    """The caller of this call, over HTTP; None on stdio."""
    try:
        from fastmcp.server.dependencies import get_http_request

        request = get_http_request()
    except (RuntimeError, ImportError):
        return None
    peer = request.client.host if request.client else None
    return caller_of(peer, request.headers.get("x-forwarded-for"), os.environ.get("MCP_TRUSTED_PROXIES", ""))


class Limit:
    """A token bucket a client address: `rate` calls a second, as many at
    once, kept for the `MOST` addresses seen last."""

    def __init__(self, rate: int = PER_SECOND, most: int = MOST) -> None:
        self.rate = rate
        self.most = most
        self.buckets: OrderedDict[str, list[float]] = OrderedDict()
        self.lock = threading.Lock()

    def wait(self, address: str, now: Optional[float] = None) -> float:
        """0 when a call from `address` may go now, else the seconds to
        wait; a call that may go is counted."""
        now = time.monotonic() if now is None else now
        with self.lock:
            tokens, at = self.buckets.pop(address, [float(self.rate), now])
            tokens = min(float(self.rate), tokens + (now - at) * self.rate)
            if tokens >= 1.0:
                self.buckets[address] = [tokens - 1.0, now]
                waited = 0.0
            else:
                self.buckets[address] = [tokens, now]
                waited = (1.0 - tokens) / self.rate
            while len(self.buckets) > self.most:
                self.buckets.popitem(last=False)
            return waited


LIMIT = Limit()


def admit(who: Optional[Caller]) -> None:
    """Refuses a keyless call past its client's limit, as the API would."""
    if who is None:
        return
    waited = LIMIT.wait(limit_key(who.address))
    if waited <= 0:
        return
    seconds = max(1, math.ceil(waited))
    body = {
        "error": {
            "type": "RateLimitError",
            "status": 429,
            "code": "rate_limited",
            "message": "Too many calls with no key from this client just now. Try again in a second.",
            "request_id": None,
            "doc_url": "https://widar.com/docs/errors#rate_limited",
            "issues": [],
            "details": {"reason": "client_rate", "retry_after_seconds": seconds},
        }
    }
    raise ToolError(json.dumps(body, indent=2))


def trusted_headers(who: Optional[Caller]) -> dict[str, str]:
    """The headers that name this client's address to the API: only over
    HTTP, only for an address a trusted proxy vouched for, and only when
    WIDAR_CALLER_SECRET is set."""
    secret = os.environ.get("WIDAR_CALLER_SECRET")
    if not secret or who is None or not who.vouched:
        return {}
    return {"x-widar-caller": secret, "x-widar-client-addr": who.address}
