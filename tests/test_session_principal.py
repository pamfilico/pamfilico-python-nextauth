"""Session tokens made by next-auth itself decode here; the app's resolver decides the principal."""

import json
from pathlib import Path

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from flask import Flask

from pamfilico_python_nextauth import InvalidSession, decode_session, encode_session, make_authenticate

GOLDEN = json.loads((Path(__file__).parent / "golden_session.json").read_text())


def test_decodes_a_token_made_by_nextauth():
    claims = decode_session(GOLDEN["token"], GOLDEN["secret"])
    for k, v in GOLDEN["token_claims"].items():
        assert claims.get(k) == v
    assert claims.sub == GOLDEN["token_claims"]["sub"] and claims.email == "member@example.com"


def test_expired_wrong_secret_and_tampered_are_invalid():
    with pytest.raises(InvalidSession, match="expired"):
        decode_session(GOLDEN["expired_token"], GOLDEN["secret"])
    with pytest.raises(InvalidSession):
        decode_session(GOLDEN["token"], "another-secret")
    parts = GOLDEN["token"].split(".")
    parts[3] = parts[3][:-2] + ("AA" if parts[3][-2:] != "AA" else "BB")
    with pytest.raises(InvalidSession):
        decode_session(".".join(parts), GOLDEN["secret"])
    with pytest.raises(InvalidSession):
        decode_session("not.a.token", GOLDEN["secret"])


def test_encode_round_trip():
    tok = encode_session({"sub": "u1", "email": "e@x.test"}, "s3cret")
    assert decode_session(tok, "s3cret").email == "e@x.test"


SECRET = "nextauth-secret-for-principal-tests"
USERS = {"u1": {"user_id": "u1", "email": "u1@x.test", "role": "staff", "staff_id": "s9"}}


def resolve(claims):
    return USERS.get(claims.sub)          # the APP's code: the package never sees "staff"


auth = make_authenticate(nextauth_secret=SECRET, resolve=resolve, header="SAAS-TOKEN")


def test_flask_decorator():
    app = Flask(__name__)

    @app.get("/me")
    @auth
    def me(auth):
        return auth

    c = app.test_client()
    good = encode_session({"sub": "u1"}, SECRET)
    assert c.get("/me", headers={"SAAS-TOKEN": good}).get_json()["staff_id"] == "s9"
    assert c.get("/me", headers={"Authorization": f"Bearer {good}"}).status_code == 200
    assert c.get("/me").status_code == 401
    assert c.get("/me", headers={"SAAS-TOKEN": encode_session({"sub": "ghost"}, SECRET)}).status_code == 401
    assert c.get("/me", headers={"SAAS-TOKEN": encode_session({"sub": "u1"}, "other")}).status_code == 401


def test_fastapi_dependency():
    app = FastAPI()

    @app.get("/me")
    def me(principal: dict = Depends(auth.dependency)):
        return principal

    c = TestClient(app)
    assert c.get("/me", headers={"SAAS-TOKEN": encode_session({"sub": "u1"}, SECRET)}).json()["role"] == "staff"
    assert c.get("/me").status_code == 401
