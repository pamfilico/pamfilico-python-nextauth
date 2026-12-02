"""Session OR API key in one decorator; scopes in the decorator; tenant selection; an admin realm on the same rules."""

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from flask import Flask

from pamfilico_python_nextauth import ApiKeyAuth, InvalidSession, encode_session, has_scope, make_authenticate
from pamfilico_python_nextauth.session import Claims

SECRET = "nextauth-secret-for-key-tests"
USERS = {"u1": {"user_id": "u1", "email": "u1@x.test"}, "u2": {"user_id": "u2", "email": "u2@x.test"}}
KEYS = {"ops_full": {"user_id": "u1", "scopes": ["*"]},
        "ops_read": {"user_id": "u1", "scopes": ["things:read"]},
        "ops_none": {"user_id": "u1"},                                   # no scopes → none, never "all"
        "ops_wild": {"user_id": "u1", "scopes": ["things:*"]}}
MEMBERSHIPS = {"u2": ["u1"]}                                          # u2 is a member on u1's account

auth = make_authenticate(nextauth_secret=SECRET, resolve=lambda c: USERS.get(c.sub),
                         api_key=ApiKeyAuth(resolve=KEYS.get, bearer_prefixes=("ops_",)),
                         tenants=lambda p: MEMBERSHIPS.get(p["user_id"], []))


def session(sub):
    return {"SAAS-TOKEN": encode_session({"sub": sub}, SECRET)}


@pytest.fixture
def client():
    app = Flask(__name__)

    @app.get("/any")
    @auth
    def any_(auth):
        return {k: auth[k] for k in ("via", "scopes", "tenant_id", "user_id")}

    @app.post("/write")
    @auth.require("things:write")
    def write(auth):
        return {"ok": True}

    return app.test_client()


def test_session_and_keys_reach_the_same_route(client):
    assert client.get("/any", headers=session("u1")).get_json()["via"] == "session"
    assert client.get("/any", headers={"X-API-Key": "ops_read"}).get_json()["via"] == "api_key"
    assert client.get("/any", headers={"Authorization": "Bearer ops_read"}).get_json()["via"] == "api_key"
    assert client.get("/any", headers={"X-API-Key": "ops_unknown"}).status_code == 401
    assert client.get("/any").status_code == 401


def test_a_bad_session_never_falls_through_to_a_key(client):
    rv = client.get("/any", headers={"SAAS-TOKEN": "garbage", "X-API-Key": "ops_full"})
    assert rv.status_code == 401


def test_scopes_are_checked_in_the_decorator(client):
    assert client.post("/write", headers=session("u1")).status_code == 200          # session = "*"
    assert client.post("/write", headers={"X-API-Key": "ops_full"}).status_code == 200
    assert client.post("/write", headers={"X-API-Key": "ops_wild"}).status_code == 200
    assert client.post("/write", headers={"X-API-Key": "ops_read"}).status_code == 403
    assert client.post("/write", headers={"X-API-Key": "ops_none"}).status_code == 403  # none ≠ all
    assert client.get("/any", headers={"X-API-Key": "ops_none"}).get_json()["scopes"] == []


def test_tenant_defaults_to_own_and_switches_only_into_held_memberships(client):
    assert client.get("/any", headers=session("u2")).get_json()["tenant_id"] == "u2"
    assert client.get("/any", headers={**session("u2"), "X-Tenant-Id": "u1"}).get_json()["tenant_id"] == "u1"
    assert client.get("/any", headers={**session("u1"), "X-Tenant-Id": "u2"}).status_code == 403
    # a key acts as its user, membership rules included
    assert client.get("/any", headers={"X-API-Key": "ops_read", "X-Tenant-Id": "u2"}).status_code == 403


def test_has_scope():
    assert has_scope(["*"], "a:b") and has_scope(["a:*"], "a:b:c") and has_scope(["a:b"], "a:b")
    assert not has_scope(["a:b"], "a:c") and not has_scope([], "a") and not has_scope(None, "a")


def test_admin_realm_uses_the_same_rules():
    """The app's admin token (its own decoder) or an admin key (an admin JWT or a scoped admin key)."""
    def decode_admin(token):
        if token != "admin-jwt-ok":
            raise InvalidSession("bad admin token")
        return Claims(sub="admin", email="admin@x.test", name=None, exp=None, raw={"sub": "admin"})

    admin = make_authenticate(decode=decode_admin, header="ADMIN-TOKEN", bearer=False,
                              resolve=lambda c: {"admin": c.sub},
                              api_key=ApiKeyAuth(resolve={"adm_ok": {"admin": "key", "scopes": ["admin:read"]}}.get,
                                                 headers=("X-Admin-Api-Key",)))
    app = Flask(__name__)

    @app.get("/admin")
    @admin.require("admin:read")
    def view(auth):
        return {"via": auth["via"]}

    c = app.test_client()
    assert c.get("/admin", headers={"ADMIN-TOKEN": "admin-jwt-ok"}).get_json()["via"] == "session"
    assert c.get("/admin", headers={"X-Admin-Api-Key": "adm_ok"}).get_json()["via"] == "api_key"
    assert c.get("/admin", headers={"ADMIN-TOKEN": "nope"}).status_code == 401
    assert c.get("/admin", headers={"X-API-Key": "adm_ok"}).status_code == 401       # user-realm header: not here


def test_fastapi_dependencies():
    app = FastAPI()

    @app.get("/w")
    def w(p: dict = Depends(auth.dependency_for("things:write"))):
        return {"via": p["via"]}

    @app.get("/a")
    def a(p: dict = Depends(auth.dependency)):
        return {"via": p["via"]}

    c = TestClient(app)
    assert c.get("/w", headers={"X-API-Key": "ops_full"}).json()["via"] == "api_key"
    assert c.get("/w", headers={"X-API-Key": "ops_read"}).status_code == 403
    assert c.get("/a", headers=session("u1")).json()["via"] == "session"
    assert c.get("/a").status_code == 401
