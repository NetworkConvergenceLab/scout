"""Anonymisation of individual CTI field values.

A keyed hash (HMAC-SHA256) replaces the value. The same value always gives
the same token for a given key, so receivers can still correlate findings,
but the token cannot be reversed by hashing guessed values (CVE IDs, package
versions and dates are easy to guess, which made the old plain SHA-256
reversible). The key comes from the ANONYMISATION_KEY secret.

Anonymised values only ever appear inside the custom
`x_vulnerability_details` property, so the STIX object stays valid.
"""
import hashlib
import hmac

PREFIX = "anon:"
TOKEN_HEX_CHARS = 32  # 128 bits


def anonymize_value(value, key: bytes) -> str:
    if not key:
        raise ValueError("Anonymisation key must not be empty")
    digest = hmac.new(key, str(value).encode("utf-8"), hashlib.sha256).hexdigest()
    return PREFIX + digest[:TOKEN_HEX_CHARS]
