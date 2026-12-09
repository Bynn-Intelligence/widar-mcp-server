"""An address in an error keeps its scheme, host and path: never its user,
query or fragment. One that does not read as an address is withheld but for
its scheme."""

import pytest

from widar_mcp.api_tools import WITHHELD as W
from widar_mcp.api_tools import redact_url, redact_urls


@pytest.mark.parametrize("text, want", [
    ('Put "http://127.0.0.1:9/_storage/upl_1?X-Signature=sig#sig": dial tcp', 'Put "http://127.0.0.1:9/_storage/upl_1": dial tcp'),
    ("https://user:pw@s3.example.com/b/k?X-Amz-Signature=sig and ftp://a/b#c", "https://s3.example.com/b/k and ftp://a/b"),
    ("no address here", "no address here"),
    ('parse "http://u:p@127.0.0.1:9/v1/x?c=a\\x7fsig": invalid', f'parse "http://{W}": invalid'),
    ("credentials: http://agent sig:pw-sig@127.0.0.1:9/x?X-Signature=sig", f"credentials: http://{W}"),
    ("error sending request for url (http://agent-sig:pw@sig@127.0.0.1:9/x?sig)", f"error sending request for url (http://{W}"),
    ('base URL is not an address: "https://u:pw-sig@[::1/v1?k=sig"', f'base URL is not an address: "https://{W}"'),
    (f'refused: http://{W} and "https://{W}"', f'refused: http://{W} and "https://{W}"'),
])
def test_an_address_in_a_text_keeps_no_secret(text, want):
    assert redact_urls(text) == want


@pytest.mark.parametrize("raw, want", [
    ("https://u:p@api.example.com/v1/x?token=sig#sig", "https://api.example.com/v1/x"),
    ("http://[::1]:9/_storage/upl_1?X-Signature=sig", "http://[::1]:9/_storage/upl_1"),
    ("https://user:p ss@host/x?token=sig", f"https://{W}"),
    ("https://agent-sig:pw@sig@host/x?token=sig", f"https://{W}"),
    ("http://u:p@127.0.0.1:9/v1/x?c=a\x7fsig", f"http://{W}"),
    ("user:pw-sig@host/x?token=sig", W),
])
def test_an_address_that_does_not_read_as_one_is_withheld(raw, want):
    assert redact_url(raw) == want
