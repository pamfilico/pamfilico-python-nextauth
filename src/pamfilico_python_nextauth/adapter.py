"""The adapter routes NextAuth v4's REST adapter calls, framework-free.

Each route is ``(method, path, handler)``; a handler takes a ``Call`` and returns ``(status, json_body)``.
``flask.py`` and ``fastapi.py`` only translate requests into ``Call`` and answers back. The paths are the
contract (``CONTRACT``, also shipped as ``contract.json``): an app's ``apiAdapter.tsx`` is tested against it.

Response shapes are the ones REST adapters for NextAuth commonly expect: user/session/account objects with
dates as ``YYYY-MM-DDTHH:MM:SS.mmmZ``, ``{}`` with 404 when a user or session is not found, and ``null`` from
``useVerificationToken`` when the token is unknown OR EXPIRED (expiry is enforced here, not left to the
caller: a string ``expires`` defeats NextAuth's own ``expires.valueOf() < Date.now()`` check).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from .store import NextAuthStore


class Refused(Exception):
    """Raised by an ``on_create_user`` policy: the adapter answers ``status`` with ``message``."""

    def __init__(self, message: str, status: int = 403):
        super().__init__(message)
        self.message, self.status = message, status


@dataclass
class Call:
    params: dict = field(default_factory=dict)   # path parameters
    query: dict = field(default_factory=dict)
    body: Any = None


CreateUser = Callable[[NextAuthStore, dict], dict]


def default_create_user(store: NextAuthStore, data: dict) -> dict:
    return store.create_user(data)


def existing_accounts_only(message: str = "No account found for that email address.") -> CreateUser:
    """No sign-up through NextAuth: ``createUser`` only completes an EXISTING account (name, image, and
    ``emailVerified`` on first sign-in); an unknown address is refused with 403 ``message``."""

    def create(store: NextAuthStore, data: dict) -> dict:
        existing = store.get_user_by_email(data.get("email") or "")
        if existing is None:
            raise Refused(message, 403)
        changes = {k: data.get(k) for k in ("name", "image") if data.get(k) is not None}
        if not existing.get("emailVerified"):
            changes["emailVerified"] = _now()
        return store.update_user(existing["id"], changes) if changes else existing

    return create


# ── serialisation ────────────────────────────────────────────────────────────────────────────────

def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(value: Any) -> Any:
    """``datetime`` → ``2026-12-01T12:00:00.000Z`` (naive values are UTC); anything else unchanged."""
    if not isinstance(value, datetime):
        return value
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def parse_dt(value: Any) -> datetime | None:
    """ISO 8601 (``Z`` or offset) → naive UTC ``datetime``."""
    if value is None or isinstance(value, datetime):
        return value if value is None or value.tzinfo is None else value.astimezone(timezone.utc).replace(tzinfo=None)
    text = str(value).strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(text)
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def _json(obj: dict | None) -> dict | None:
    return None if obj is None else {k: iso(v) for k, v in obj.items()}


class BadRequest(Exception):
    pass


def _body(call: Call) -> dict:
    if not isinstance(call.body, dict):
        raise BadRequest("a JSON object body is required")
    return call.body


def _dates(data: dict, *keys: str) -> dict:
    out = dict(data)
    for k in keys:
        if k in out and out[k] is not None:
            try:
                out[k] = parse_dt(out[k])
            except ValueError as exc:
                raise BadRequest(f"{k}: not an ISO 8601 date") from exc
    return out


NOT_FOUND = (404, {})


# ── the routes ───────────────────────────────────────────────────────────────────────────────────

def build_routes(store: NextAuthStore, *, create_user: CreateUser = default_create_user):
    def found(obj):
        return (200, _json(obj)) if obj is not None else NOT_FOUND

    def session_payload(pair):
        if pair is None:
            return NOT_FOUND
        sess, user = pair
        return 200, {**_json(sess), "user": _json(user)}

    def create_user_h(c):
        try:
            return 200, _json(create_user(store, _dates(_body(c), "emailVerified")))
        except Refused as r:
            return r.status, {"error": r.message, "ui_message": r.message}

    def update_session_h(c):
        data = _dates(_body(c), "expires")
        token = c.params.get("session_token") or data.get("sessionToken")
        return session_payload(store.update_session(token, data))

    def use_token_h(c):
        tok = store.use_verification_token(c.query.get("identifier") or "", c.query.get("token") or "")
        if tok is None or (tok.get("expires") is not None and parse_dt(tok["expires"]) < _now()):
            return 200, None          # unknown or expired → NextAuth shows its "Verification" error
        return 200, _json(tok)

    return [
        ("POST", "/users", create_user_h),
        ("GET", "/users/account", lambda c: found(store.get_user_by_account(
            c.query.get("provider") or "", c.query.get("providerAccountId") or ""))),
        ("GET", "/users/email/<email>", lambda c: found(store.get_user_by_email(c.params["email"]))),
        ("GET", "/users/<user_id>", lambda c: found(store.get_user(c.params["user_id"]))),
        ("PUT", "/users/<user_id>", lambda c: found(store.update_user(
            c.params["user_id"], _dates(_body(c), "emailVerified")))),
        ("DELETE", "/users/<user_id>", lambda c: (200, {"success": True}) if store.delete_user(
            c.params["user_id"]) else NOT_FOUND),
        ("POST", "/accounts", lambda c: (200, _json(store.link_account(_body(c))))),
        ("DELETE", "/accounts", lambda c: (200, {"success": store.unlink_account(
            _body(c).get("provider") or "", _body(c).get("providerAccountId") or "")})),
        ("POST", "/sessions", lambda c: (200, _json(store.create_session(_dates(_body(c), "expires"))))),
        ("PUT", "/sessions", update_session_h),
        ("GET", "/sessions/<session_token>", lambda c: session_payload(
            store.get_session_and_user(c.params["session_token"]))),
        ("PUT", "/sessions/<session_token>", update_session_h),
        ("DELETE", "/sessions/<session_token>", lambda c: (200, {"success": True}) if store.delete_session(
            c.params["session_token"]) else NOT_FOUND),
        ("POST", "/verification_tokens", lambda c: (200, _json(store.create_verification_token(
            _dates(_body(c), "expires"))))),
        ("GET", "/verification_tokens/use", use_token_h),
    ]


def dispatch(handler, call: Call):
    """Run one handler; a malformed body is a 400, never a 500."""
    try:
        return handler(call)
    except BadRequest as exc:
        return 400, {"error": str(exc)}


#: The route list every frontend adapter is tested against (also ``contract.json``).
CONTRACT = [(m, p) for m, p, _ in build_routes(store=None)]  # type: ignore[arg-type]

__all__ = ["build_routes", "dispatch", "Call", "Refused", "BadRequest", "existing_accounts_only",
           "default_create_user", "CONTRACT", "iso", "parse_dt"]
