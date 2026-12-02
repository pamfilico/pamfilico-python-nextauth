"""Who is calling: a session token OR an API key (the "API key bypass"), resolved by the APP into its principal.

The package decodes and orchestrates; the app decides what a token or key MEANS. One ``Authenticator`` serves
a user realm (NextAuth sessions + personal/integration keys) or an admin realm (the app's admin token + admin
keys) — same rules for both:

1. A session (or admin) token present → decode → ``resolve(claims)``. Invalid → 401. **No fall-through to a
   key**: a broken session must not be rescued by whatever key also rides along.
2. Otherwise an API key present (``X-API-Key``, or ``Authorization: Bearer <prefix>…``) →
   ``api_key.resolve(key)`` → principal. Unknown / revoked / expired (the app's resolver decides) → 401.
3. Neither → 401.

Every principal gets ``via`` (``"session"`` | ``"api_key"``) and ``scopes``. A session holds ``["*"]``; a key
holds what its resolver returns and **nothing if it returns none** (never "all"). ``.require("scope")``
checks scopes in the decorator (403), so routes don't each re-implement it.

Optional tenant selection (membership, permissions aside): ``tenants(principal) -> iterable of tenant ids`` the
principal may act on. ``X-Tenant-Id`` picks one of them (403 otherwise); without it the principal acts on its
own account (``principal["tenant_id"]`` from the resolver, else ``user_id``).

Flask::

    authenticate = make_authenticate(nextauth_secret=..., header="SAAS-TOKEN", resolve=resolve,
                                     api_key=ApiKeyAuth(resolve=key_resolve, bearer_prefixes=("ops_",)))

    @app.get("/things")
    @authenticate                       # session or any valid key
    def things(auth): ...

    @app.post("/things")
    @authenticate.require("things:write")
    def create(auth): ...

FastAPI: ``Depends(authenticate.dependency)`` or ``Depends(authenticate.dependency_for("things:write"))``.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

from .session import Claims, InvalidSession, decode_session

Resolve = Callable[[Claims], Optional[dict]]


class Unauthorized(Exception):
    """401: no credentials, or credentials that do not resolve to a principal."""


class Forbidden(Exception):
    """403: a valid principal without the scope, or a tenant it holds no membership in."""


@dataclass
class ApiKeyAuth:
    """How keys are read and resolved. ``resolve(key)`` returns the principal (include ``scopes``) or None.

    The app owns storage: hash the key, check ``is_active`` / ``revoked_at`` / ``expires_at`` there.
    """

    resolve: Callable[[str], Optional[dict]]
    headers: tuple[str, ...] = ("X-API-Key",)
    bearer_prefixes: tuple[str, ...] = ()   # e.g. ("ops_",): `Authorization: Bearer ops_…` is a key, not a session


def has_scope(granted: Iterable[str], required: str) -> bool:
    """``*`` grants everything; ``a:b:*`` grants ``a:b:<anything>``; otherwise an exact match."""
    for g in granted or ():
        if g == "*" or g == required:
            return True
        if g.endswith(":*") and required.startswith(g[:-1]):
            return True
    return False


class Authenticator:
    def __init__(self, *, resolve: Resolve, nextauth_secret: str | None = None,
                 decode: Callable[[str], Claims] | None = None, header: str = "SAAS-TOKEN",
                 cookies: tuple[str, ...] = (), bearer: bool = True, leeway: int = 0, inject_as: str = "auth",
                 api_key: ApiKeyAuth | None = None, tenants: Callable[[dict], Iterable[Any]] | None = None,
                 tenant_header: str = "X-Tenant-Id"):
        if decode is None and not nextauth_secret:
            raise ValueError("nextauth_secret (or a decode function) is required")
        self.secret, self.resolve, self.header = nextauth_secret, resolve, header
        self.decode = decode or (lambda token: decode_session(token, self.secret, leeway=leeway))
        self.cookies, self.bearer, self.leeway, self.inject_as = cookies, bearer, leeway, inject_as
        self.api_key, self.tenants, self.tenant_header = api_key, tenants, tenant_header

    # ── reading credentials ─────────────────────────────────────────────────────────────────────
    def _bearer(self, headers) -> str | None:
        value = headers.get("Authorization") or ""
        return value[7:].strip() if value.lower().startswith("bearer ") else None

    def _is_key(self, value: str) -> bool:
        return bool(self.api_key) and any(value.startswith(p) for p in self.api_key.bearer_prefixes)

    def token_from(self, headers, cookies=None) -> str | None:
        """The session/admin token: the header, then a non-key Bearer, then listed cookies."""
        token = headers.get(self.header)
        if not token and self.bearer:
            b = self._bearer(headers)
            if b and not self._is_key(b):
                token = b
        if not token and cookies:
            for name in self.cookies:
                if cookies.get(name):
                    return cookies.get(name)
        return token or None

    def key_from(self, headers) -> str | None:
        if not self.api_key:
            return None
        for h in self.api_key.headers:
            if headers.get(h):
                return headers.get(h)
        b = self._bearer(headers)
        return b if b and self._is_key(b) else None

    # ── resolving ───────────────────────────────────────────────────────────────────────────────
    def principal(self, token: str | None) -> dict:
        """Session/admin token → principal (``via="session"``, ``scopes=["*"]`` unless the resolver says)."""
        if not token:
            raise Unauthorized("missing session token")
        try:
            claims = self.decode(token)
        except InvalidSession as exc:
            raise Unauthorized(str(exc)) from exc
        principal = self.resolve(claims)
        if principal is None:
            raise Unauthorized("no such user")
        principal = dict(principal)
        principal.setdefault("via", "session")
        principal.setdefault("scopes", ["*"])
        return principal

    def principal_from_key(self, key: str) -> dict:
        principal = self.api_key.resolve(key) if self.api_key else None
        if principal is None:
            raise Unauthorized("invalid API key")
        principal = dict(principal)
        principal["via"] = "api_key"
        principal["scopes"] = list(principal.get("scopes") or [])      # none means none, never "all"
        return principal

    def authenticate(self, headers, cookies=None, required: tuple[str, ...] = ()) -> dict:
        """Token if present (no fall-through), else key, else 401; then scopes (403) and tenant (403)."""
        token = self.token_from(headers, cookies)
        if token:
            principal = self.principal(token)
        else:
            key = self.key_from(headers)
            if not key:
                raise Unauthorized("missing credentials")
            principal = self.principal_from_key(key)
        for scope in required:
            if not has_scope(principal["scopes"], scope):
                raise Forbidden(f"missing scope {scope}")
        if self.tenants is not None:
            own = principal.get("tenant_id", principal.get("user_id"))
            wanted = headers.get(self.tenant_header)
            if wanted:
                allowed = {str(t) for t in self.tenants(principal)} | ({str(own)} if own is not None else set())
                if str(wanted) not in allowed:
                    raise Forbidden("no membership in that account")
                principal["tenant_id"] = wanted
            else:
                principal["tenant_id"] = own
        return principal

    # ── Flask ───────────────────────────────────────────────────────────────────────────────────
    def _flask(self, view, required: tuple[str, ...]):
        from flask import jsonify, request  # noqa: PLC0415 — keeps flask optional

        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            try:
                kwargs[self.inject_as] = self.authenticate(request.headers, request.cookies, required)
            except Unauthorized as exc:
                return jsonify({"error": True, "ui_message": "Please sign in again.", "message": str(exc)}), 401
            except Forbidden as exc:
                return jsonify({"error": True, "ui_message": "You do not have access to this.", "message": str(exc)}), 403
            return view(*args, **kwargs)

        return wrapper

    def __call__(self, view):
        return self._flask(view, ())

    def require(self, *scopes: str):
        """``@authenticate.require("clients:write")``: authenticated AND holding every scope."""
        return lambda view: self._flask(view, scopes)

    # ── FastAPI ─────────────────────────────────────────────────────────────────────────────────
    def _fastapi(self, request, required: tuple[str, ...]) -> dict:
        from fastapi import HTTPException  # noqa: PLC0415 — keeps fastapi optional

        try:
            return self.authenticate(request.headers, request.cookies, required)
        except Unauthorized as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except Forbidden as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    def dependency(self, request) -> dict:  # replaced with a typed function in make_authenticate
        return self._fastapi(request, ())

    def dependency_for(self, *scopes: str):
        """``Depends(authenticate.dependency_for("clients:write"))``."""
        def dependency(request) -> dict:
            return self._fastapi(request, scopes)
        return _typed(dependency)


def _typed(fn):
    try:
        from fastapi import Request  # noqa: PLC0415
    except ImportError:
        return fn
    fn.__annotations__ = {"request": Request, "return": dict}   # real objects: FastAPI must see `Request`
    return fn


def make_authenticate(**kwargs) -> Authenticator:
    auth = Authenticator(**kwargs)
    auth.dependency = _typed(lambda request: Authenticator.dependency(auth, request))  # type: ignore[method-assign]
    return auth


__all__ = ["make_authenticate", "Authenticator", "ApiKeyAuth", "Unauthorized", "Forbidden", "has_scope", "Resolve"]
