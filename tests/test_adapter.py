"""The adapter routes over HTTP: Flask and FastAPI answer identically, behind the secret."""

import json
from datetime import datetime, timedelta
from importlib import resources

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from flask import Flask

from conftest import SECRET
from pamfilico_python_nextauth import CONTRACT, existing_accounts_only
from pamfilico_python_nextauth.fastapi import include_nextauth_adapter
from pamfilico_python_nextauth.flask import init_nextauth_adapter

PREFIX = "/api/v1/auth/next"
H = {"X-Internal-Secret": SECRET}


def flask_client(store, **kw):
    app = Flask(__name__)
    init_nextauth_adapter(app, store, url_prefix=PREFIX, secret=SECRET, **kw)
    c = app.test_client()

    def call(method, path, json_body=None, query=None, headers=H):
        r = c.open(PREFIX + path, method=method, json=json_body, query_string=query or {}, headers=headers)
        return r.status_code, r.get_json()
    return call


def fastapi_client(store, **kw):
    app = FastAPI()
    include_nextauth_adapter(app, store, prefix=PREFIX, secret=SECRET, **kw)
    c = TestClient(app)

    def call(method, path, json_body=None, query=None, headers=H):
        r = c.request(method, PREFIX + path, json=json_body, params=query or {}, headers=headers)
        return r.status_code, r.json()
    return call


CLIENTS = [pytest.param(flask_client, id="flask"), pytest.param(fastapi_client, id="fastapi")]


@pytest.mark.parametrize("client", CLIENTS)
@pytest.mark.parametrize("headers", [{}, {"X-Internal-Secret": "wrong-secret-of-sufficient-length"}])
def test_every_route_needs_the_secret(client, store, headers):
    call = client(store)
    for method, path in CONTRACT:
        p = path.replace("<email>", "a@x.test").replace("<user_id>", "1").replace("<session_token>", "t")
        status, body = call(method, p, json_body={}, headers=headers)
        assert status == 401 and body == {"error": "unauthorized"}, (method, p)


def test_mounting_without_a_real_secret_is_refused(store):
    with pytest.raises(ValueError, match="secret"):
        init_nextauth_adapter(Flask(__name__), store, url_prefix=PREFIX, secret="short")


@pytest.mark.parametrize("client", CLIENTS)
def test_user_routes_and_shapes(client, store):
    call = client(store)
    status, u = call("POST", "/users", {"email": "m@x.test", "name": "M", "emailVerified": "2026-12-01T10:00:00.000Z"})
    assert status == 200 and u["emailVerified"] == "2026-12-01T10:00:00.000Z" and set(u) == {
        "id", "email", "emailVerified", "name", "image"}
    assert call("GET", f"/users/{u['id']}")[1]["email"] == "m@x.test"
    assert call("GET", "/users/email/M@x.test")[1]["id"] == u["id"]
    assert call("GET", "/users/email/none@x.test") == (404, {})
    assert call("PUT", f"/users/{u['id']}", {"name": "N"})[1]["name"] == "N"
    call("POST", "/accounts", {"userId": u["id"], "type": "oauth", "provider": "google", "providerAccountId": "g1"})
    assert call("GET", "/users/account", query={"provider": "google", "providerAccountId": "g1"})[1]["id"] == u["id"]
    assert call("DELETE", "/accounts", {"provider": "google", "providerAccountId": "g1"}) == (200, {"success": True})
    assert call("DELETE", f"/users/{u['id']}") == (200, {"success": True})
    assert call("GET", f"/users/{u['id']}") == (404, {})


@pytest.mark.parametrize("client", CLIENTS)
def test_existing_accounts_only(client, store):
    call = client(store, create_user=existing_accounts_only("No account found for that email address."))
    assert call("POST", "/users", {"email": "new@x.test"}) == (403, {
        "error": "No account found for that email address.", "ui_message": "No account found for that email address."})
    store.create_user({"email": "old@x.test"})
    status, u = call("POST", "/users", {"email": "old@x.test", "name": "Old"})
    assert status == 200 and u["name"] == "Old" and u["emailVerified"]          # verified on first sign-in


@pytest.mark.parametrize("client", CLIENTS)
def test_sessions_including_put_by_token(client, store):
    call = client(store)
    u = store.create_user({"email": "s@x.test"})
    status, s = call("POST", "/sessions", {"userId": u["id"], "sessionToken": "st", "expires": "2030-01-01T00:00:00.000Z"})
    assert status == 200 and s["expires"] == "2030-01-01T00:00:00.000Z"
    status, got = call("GET", "/sessions/st")
    assert got["user"]["email"] == "s@x.test"
    assert call("PUT", "/sessions/st", {"sessionToken": "st", "expires": "2031-01-01T00:00:00Z"})[1]["expires"] == "2031-01-01T00:00:00.000Z"
    assert call("PUT", "/sessions", {"sessionToken": "st", "expires": "2032-01-01T00:00:00Z"})[1]["expires"] == "2032-01-01T00:00:00.000Z"
    assert call("DELETE", "/sessions/st") == (200, {"success": True})
    assert call("GET", "/sessions/st") == (404, {})


@pytest.mark.parametrize("client", CLIENTS)
def test_verification_tokens_single_use_and_expiry_enforced(client, store):
    call = client(store)
    future = (datetime.utcnow() + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    past = (datetime.utcnow() - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    assert call("POST", "/verification_tokens", {"identifier": "a@x.test", "token": "h", "expires": future})[0] == 200
    status, used = call("GET", "/verification_tokens/use", query={"identifier": "a@x.test", "token": "h"})
    assert status == 200 and used["token"] == "h" and used["expires"].endswith("Z")
    assert call("GET", "/verification_tokens/use", query={"identifier": "a@x.test", "token": "h"}) == (200, None)
    call("POST", "/verification_tokens", {"identifier": "b@x.test", "token": "old", "expires": past})
    assert call("GET", "/verification_tokens/use", query={"identifier": "b@x.test", "token": "old"}) == (200, None)


@pytest.mark.parametrize("client", CLIENTS)
def test_bad_input_is_400_not_500(client, store):
    call = client(store)
    assert call("POST", "/sessions", {"userId": "1", "sessionToken": "t", "expires": "not-a-date"})[0] == 400
    assert call("POST", "/verification_tokens", None)[0] == 400


def test_contract_json_matches_the_routes():
    shipped = json.loads(resources.files("pamfilico_python_nextauth").joinpath("contract.json").read_text())
    assert [(r["method"], r["path"]) for r in shipped] == CONTRACT
