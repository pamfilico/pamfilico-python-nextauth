"""NextAuth v4 session tokens (JWT strategy): JWE ``dir`` + ``A256GCM``, key = HKDF-SHA256(NEXTAUTH_SECRET,
salt "", info "NextAuth.js Generated Encryption Key", 32 bytes). Decoding returns the CLAIMS and nothing else:
what they mean (role, staff, membership) is the app's resolver's business (``principal.py``).
"""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"NextAuth.js Generated Encryption Key"


class InvalidSession(Exception):
    """Not a NextAuth session token for this secret, malformed, or expired."""


@dataclass(frozen=True)
class Claims:
    sub: str | None
    email: str | None
    name: str | None
    exp: int | None
    raw: dict = field(default_factory=dict, repr=False)

    def get(self, key: str, default: Any = None) -> Any:
        return self.raw.get(key, default)


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def encryption_key(secret: str) -> bytes:
    if not secret:
        raise ValueError("NEXTAUTH_SECRET is required")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"", info=INFO).derive(secret.encode())


def decode_session(token: str, secret: str, *, leeway: int = 0, now: float | None = None) -> Claims:
    """Decrypt a NextAuth session token. Raises ``InvalidSession`` for anything but a valid, unexpired one."""
    try:
        header_b64, enc_key_b64, iv_b64, ct_b64, tag_b64 = token.split(".")
        header = json.loads(_b64d(header_b64))
        if header.get("alg") != "dir" or header.get("enc") != "A256GCM" or enc_key_b64:
            raise InvalidSession("not a NextAuth dir/A256GCM token")
        plaintext = AESGCM(encryption_key(secret)).decrypt(
            _b64d(iv_b64), _b64d(ct_b64) + _b64d(tag_b64), header_b64.encode("ascii"))
        payload = json.loads(plaintext)
    except InvalidSession:
        raise
    except Exception as exc:  # wrong secret, tampered, malformed: all the same to the caller
        raise InvalidSession("cannot decrypt the session token") from exc
    exp = payload.get("exp")
    if exp is not None and (now if now is not None else time.time()) > float(exp) + leeway:
        raise InvalidSession("the session has expired")
    return Claims(sub=payload.get("sub") or payload.get("id"), email=payload.get("email"),
                  name=payload.get("name"), exp=exp, raw=payload)


def encode_session(payload: dict, secret: str, *, max_age: int = 30 * 86400, now: float | None = None) -> str:
    """Make a token NextAuth itself would accept (tests, server-minted sessions)."""
    t = int(now if now is not None else time.time())
    body = {"iat": t, "exp": t + max_age, **payload}
    header_b64 = _b64e(json.dumps({"alg": "dir", "enc": "A256GCM"}, separators=(",", ":")).encode())
    iv = os.urandom(12)
    sealed = AESGCM(encryption_key(secret)).encrypt(iv, json.dumps(body).encode(), header_b64.encode("ascii"))
    return ".".join([header_b64, "", _b64e(iv), _b64e(sealed[:-16]), _b64e(sealed[-16:])])


__all__ = ["Claims", "InvalidSession", "decode_session", "encode_session", "encryption_key"]
