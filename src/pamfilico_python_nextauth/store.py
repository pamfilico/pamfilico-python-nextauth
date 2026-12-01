"""Where NextAuth's four records live. ``NextAuthStore`` is the protocol; ``SqlAlchemyStore`` maps it onto
the app's own mapped classes. Everything crosses this boundary as plain dicts in NextAuth's field names
(``id, email, emailVerified, name, image`` / ``userId, providerAccountId`` / ``sessionToken`` …), with
datetimes as ``datetime`` objects. The adapter turns them into JSON.

The package never asks what kind of person a user is: no roles, no staff, no members.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

USER_FIELDS = ("id", "email", "emailVerified", "name", "image")
ACCOUNT_FIELDS = ("id", "userId", "type", "provider", "providerAccountId", "refresh_token", "access_token",
                  "expires_at", "id_token", "scope", "session_state", "token_type")
SESSION_FIELDS = ("id", "userId", "expires", "sessionToken")
TOKEN_FIELDS = ("identifier", "token", "expires")


class NextAuthStore(Protocol):
    def create_user(self, data: dict) -> dict: ...
    def get_user(self, user_id: str) -> dict | None: ...
    def get_user_by_email(self, email: str) -> dict | None: ...
    def get_user_by_account(self, provider: str, provider_account_id: str) -> dict | None: ...
    def update_user(self, user_id: str, data: dict) -> dict | None: ...
    def delete_user(self, user_id: str) -> bool: ...
    def link_account(self, data: dict) -> dict: ...
    def unlink_account(self, provider: str, provider_account_id: str) -> bool: ...
    def create_session(self, data: dict) -> dict: ...
    def get_session_and_user(self, session_token: str) -> tuple[dict, dict] | None: ...
    def update_session(self, session_token: str, data: dict) -> tuple[dict, dict] | None: ...
    def delete_session(self, session_token: str) -> bool: ...
    def create_verification_token(self, data: dict) -> dict: ...
    def use_verification_token(self, identifier: str, token: str) -> dict | None: ...


@dataclass
class FieldMap:
    """NextAuth field name → the app's column attribute. Defaults are the mixins' names (common NextAuth column names)."""

    user: dict[str, str] = field(default_factory=lambda: {f: f for f in USER_FIELDS})
    account: dict[str, str] = field(default_factory=lambda: {
        **{f: f for f in ACCOUNT_FIELDS}, "userId": "user_id", "providerAccountId": "provider_account_id"})
    session: dict[str, str] = field(default_factory=lambda: {
        **{f: f for f in SESSION_FIELDS}, "userId": "user_id"})
    token: dict[str, str] = field(default_factory=lambda: {f: f for f in TOKEN_FIELDS})


def _plain(value: Any) -> Any:
    return str(value) if isinstance(value, uuid.UUID) else value


class SqlAlchemyStore:
    """``session_factory()`` returns a SQLAlchemy session; models are the app's mapped classes."""

    def __init__(self, session_factory, *, user, account=None, session=None, token=None,
                 fields: FieldMap | None = None, case_insensitive_email: bool = True):
        self._sf = session_factory
        self.User, self.Account, self.Session, self.Token = user, account, session, token
        self.f = fields or FieldMap()
        self._ci = case_insensitive_email

    # ── helpers ─────────────────────────────────────────────────────────────────────────────────
    def _out(self, obj, mapping: dict[str, str]) -> dict:
        return {k: _plain(getattr(obj, col, None)) for k, col in mapping.items()}

    def _col(self, model, mapping, name):
        return getattr(model, mapping[name])

    def _run(self, fn):
        s = self._sf()
        try:
            result = fn(s)
            s.commit()
            return result
        except Exception:
            s.rollback()
            raise
        finally:
            s.close()

    def _user_q(self, s):
        return s.query(self.User)

    def _by_email(self, s, email: str):
        col = self._col(self.User, self.f.user, "email")
        if self._ci:
            from sqlalchemy import func  # noqa: PLC0415 — keeps sqlalchemy optional at import time
            return self._user_q(s).filter(func.lower(col) == (email or "").lower()).first()
        return self._user_q(s).filter(col == email).first()

    def _by_id(self, s, user_id: str):
        return self._user_q(s).filter(self._col(self.User, self.f.user, "id") == user_id).first()

    def _set(self, obj, mapping, data: dict, keys):
        for k in keys:
            if k in data and k in mapping and k != "id":
                setattr(obj, mapping[k], data[k])

    # ── users ───────────────────────────────────────────────────────────────────────────────────
    def create_user(self, data: dict) -> dict:
        def go(s):
            obj = self.User()
            self._set(obj, self.f.user, data, USER_FIELDS)
            s.add(obj)
            s.flush()
            return self._out(obj, self.f.user)
        return self._run(go)

    def get_user(self, user_id: str) -> dict | None:
        return self._run(lambda s: (lambda o: self._out(o, self.f.user) if o else None)(self._by_id(s, user_id)))

    def get_user_by_email(self, email: str) -> dict | None:
        return self._run(lambda s: (lambda o: self._out(o, self.f.user) if o else None)(self._by_email(s, email)))

    def get_user_by_account(self, provider: str, provider_account_id: str) -> dict | None:
        if self.Account is None:
            return None

        def go(s):
            a = s.query(self.Account).filter(
                self._col(self.Account, self.f.account, "provider") == provider,
                self._col(self.Account, self.f.account, "providerAccountId") == provider_account_id).first()
            if a is None:
                return None
            u = self._by_id(s, getattr(a, self.f.account["userId"]))
            return self._out(u, self.f.user) if u else None
        return self._run(go)

    def update_user(self, user_id: str, data: dict) -> dict | None:
        def go(s):
            u = self._by_id(s, user_id)
            if u is None:
                return None
            self._set(u, self.f.user, data, USER_FIELDS)
            return self._out(u, self.f.user)
        return self._run(go)

    def delete_user(self, user_id: str) -> bool:
        def go(s):
            u = self._by_id(s, user_id)
            if u is None:
                return False
            for model, mapping in ((self.Account, self.f.account), (self.Session, self.f.session)):
                if model is not None:
                    s.query(model).filter(self._col(model, mapping, "userId") == user_id).delete(
                        synchronize_session=False)
            s.delete(u)
            return True
        return self._run(go)

    # ── accounts ────────────────────────────────────────────────────────────────────────────────
    def link_account(self, data: dict) -> dict:
        def go(s):
            obj = self.Account()
            self._set(obj, self.f.account, data, ACCOUNT_FIELDS)
            s.add(obj)
            s.flush()
            return self._out(obj, self.f.account)
        return self._run(go)

    def unlink_account(self, provider: str, provider_account_id: str) -> bool:
        def go(s):
            n = s.query(self.Account).filter(
                self._col(self.Account, self.f.account, "provider") == provider,
                self._col(self.Account, self.f.account, "providerAccountId") == provider_account_id,
            ).delete(synchronize_session=False)
            return n > 0
        return self._run(go)

    # ── sessions (database strategy only; JWT apps never call these) ────────────────────────────
    def _session_obj(self, s, token):
        return s.query(self.Session).filter(self._col(self.Session, self.f.session, "sessionToken") == token).first()

    def create_session(self, data: dict) -> dict:
        def go(s):
            obj = self.Session()
            self._set(obj, self.f.session, data, SESSION_FIELDS)
            s.add(obj)
            s.flush()
            return self._out(obj, self.f.session)
        return self._run(go)

    def _with_user(self, s, obj):
        u = self._by_id(s, getattr(obj, self.f.session["userId"]))
        return (self._out(obj, self.f.session), self._out(u, self.f.user)) if u else None

    def get_session_and_user(self, session_token: str):
        def go(s):
            obj = self._session_obj(s, session_token)
            return self._with_user(s, obj) if obj else None
        return self._run(go)

    def update_session(self, session_token: str, data: dict):
        def go(s):
            obj = self._session_obj(s, session_token)
            if obj is None:
                return None
            self._set(obj, self.f.session, data, ("expires",))
            return self._with_user(s, obj)
        return self._run(go)

    def delete_session(self, session_token: str) -> bool:
        def go(s):
            obj = self._session_obj(s, session_token)
            if obj is None:
                return False
            s.delete(obj)
            return True
        return self._run(go)

    # ── verification tokens ─────────────────────────────────────────────────────────────────────
    def create_verification_token(self, data: dict) -> dict:
        def go(s):
            ident = self._col(self.Token, self.f.token, "identifier")
            s.query(self.Token).filter(ident == data["identifier"]).delete(synchronize_session=False)
            obj = self.Token()
            self._set(obj, self.f.token, data, TOKEN_FIELDS)
            s.add(obj)
            s.flush()
            return self._out(obj, self.f.token)
        return self._run(go)

    def use_verification_token(self, identifier: str, token: str) -> dict | None:
        """Single use: the row is deleted as it is returned."""
        def go(s):
            obj = s.query(self.Token).filter(
                self._col(self.Token, self.f.token, "identifier") == identifier,
                self._col(self.Token, self.f.token, "token") == token).first()
            if obj is None:
                return None
            out = self._out(obj, self.f.token)
            s.delete(obj)
            return out
        return self._run(go)


__all__ = ["NextAuthStore", "SqlAlchemyStore", "FieldMap", "USER_FIELDS", "ACCOUNT_FIELDS", "SESSION_FIELDS",
           "TOKEN_FIELDS"]
