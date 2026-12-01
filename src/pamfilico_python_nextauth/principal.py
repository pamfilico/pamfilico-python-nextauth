"""Turn a request's session token into the APP's principal.

The package decodes (``session.decode_session``); the app's ``resolve(claims)`` decides who that is and what
they may do — role, staff row, organisation membership — and returns any dict, or ``None`` for 401. The
package never sees a role name.

Flask::

    authenticate = make_authenticate(nextauth_secret=..., header="SAAS-TOKEN", resolve=resolve)

    @app.get("/things")
    @authenticate
    def things(auth): ...

FastAPI::

    @app.get("/things")
    def things(auth: dict = Depends(authenticate.dependency)): ...
"""

from __future__ import annotations

import functools
from typing import Callable

from .session import Claims, InvalidSession, decode_session

Resolve = Callable[[Claims], "dict | None"]


class Unauthorized(Exception):
    pass


class Authenticator:
    def __init__(self, *, nextauth_secret: str, resolve: Resolve, header: str = "SAAS-TOKEN",
                 cookies: tuple[str, ...] = (), bearer: bool = True, leeway: int = 0, inject_as: str = "auth"):
        if not nextauth_secret:
            raise ValueError("nextauth_secret is required")
        self.secret, self.resolve, self.header = nextauth_secret, resolve, header
        self.cookies, self.bearer, self.leeway, self.inject_as = cookies, bearer, leeway, inject_as

    def token_from(self, headers, cookies=None) -> str | None:
        token = headers.get(self.header)
        if not token and self.bearer:
            value = headers.get("Authorization") or ""
            if value.lower().startswith("bearer "):
                token = value[7:].strip()
        if not token and cookies:
            for name in self.cookies:
                if cookies.get(name):
                    return cookies.get(name)
        return token or None

    def principal(self, token: str | None) -> dict:
        if not token:
            raise Unauthorized("missing session token")
        try:
            claims = decode_session(token, self.secret, leeway=self.leeway)
        except InvalidSession as exc:
            raise Unauthorized(str(exc)) from exc
        principal = self.resolve(claims)
        if principal is None:
            raise Unauthorized("no such user")
        return principal

    # Flask
    def __call__(self, view):
        from flask import jsonify, request  # noqa: PLC0415 — keeps flask optional

        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            try:
                kwargs[self.inject_as] = self.principal(self.token_from(request.headers, request.cookies))
            except Unauthorized as exc:
                return jsonify({"error": True, "ui_message": "Please sign in again.", "message": str(exc)}), 401
            return view(*args, **kwargs)

        return wrapper

    # FastAPI
    def dependency(self, request) -> dict:  # annotated below when fastapi is importable
        from fastapi import HTTPException  # noqa: PLC0415 — keeps fastapi optional

        try:
            return self.principal(self.token_from(request.headers, request.cookies))
        except Unauthorized as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc


def make_authenticate(**kwargs) -> Authenticator:
    auth = Authenticator(**kwargs)
    try:
        from fastapi import Request  # noqa: PLC0415

        def dependency(request) -> dict:
            return Authenticator.dependency(auth, request)

        # Real objects, not strings: with postponed annotations FastAPI could not resolve a local import.
        dependency.__annotations__ = {"request": Request, "return": dict}
        auth.dependency = dependency  # type: ignore[method-assign]
    except ImportError:
        pass
    return auth


__all__ = ["make_authenticate", "Authenticator", "Unauthorized", "Resolve"]
