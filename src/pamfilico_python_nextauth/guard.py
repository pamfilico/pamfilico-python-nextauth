"""The adapter routes are server-to-server: only the Next.js server calls them, with a shared secret."""

from __future__ import annotations

import hmac

DEFAULT_HEADER = "X-Internal-Secret"
MIN_SECRET_LENGTH = 24


def check_secret(secret: str | None) -> str:
    """Refuse to mount without a real secret: a public adapter lets anyone list accounts and use tokens."""
    if not secret or len(secret) < MIN_SECRET_LENGTH:
        raise ValueError(f"the NextAuth adapter needs a secret of at least {MIN_SECRET_LENGTH} characters "
                         "(NEXTAUTH_ADAPTER_SECRET); refusing to mount it unprotected")
    return secret


def allowed(sent: str | None, secret: str) -> bool:
    return bool(sent) and hmac.compare_digest(sent.encode(), secret.encode())


UNAUTHORIZED = (401, {"error": "unauthorized"})
