"""Bearer-token authentication for the REST API.

Only a SHA-256 hash of the expected token is held in memory, and comparison
is constant-time. The server refuses to start without a token so the demo
can never accidentally run unauthenticated.
"""

from __future__ import annotations

import hashlib
import hmac


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


class TokenAuth:
    def __init__(self, token: str) -> None:
        if not token or not token.strip():
            raise ValueError("an API token is required")
        self._expected = _digest(token.strip())

    def verify(self, authorization_header: str | None) -> bool:
        """Check an ``Authorization: Bearer <token>`` header value."""
        if not authorization_header:
            return False
        scheme, _, presented = authorization_header.partition(" ")
        if scheme.lower() != "bearer" or not presented.strip():
            return False
        return hmac.compare_digest(_digest(presented.strip()), self._expected)
