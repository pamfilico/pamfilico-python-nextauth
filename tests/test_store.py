from datetime import datetime, timedelta

from conftest import Account, Session


def test_user_lifecycle(store):
    u = store.create_user({"email": "A@Example.com", "name": "A", "emailVerified": None})
    assert u["id"] and u["email"] == "A@Example.com"
    assert store.get_user(u["id"])["name"] == "A"
    assert store.get_user_by_email("a@example.com")["id"] == u["id"]        # case-insensitive
    assert store.update_user(u["id"], {"name": "B", "id": "ignored"})["name"] == "B"
    assert store.get_user("nope") is None and store.update_user("nope", {}) is None


def test_accounts_and_cascade_delete(store, db):
    u = store.create_user({"email": "o@example.com"})
    store.link_account({"userId": u["id"], "type": "oauth", "provider": "gitlab", "providerAccountId": "42"})
    assert store.get_user_by_account("gitlab", "42")["id"] == u["id"]
    assert store.get_user_by_account("gitlab", "43") is None
    store.create_session({"userId": u["id"], "sessionToken": "s1", "expires": datetime(2030, 1, 1)})
    assert store.delete_user(u["id"]) is True
    s = db()
    assert s.query(Account).count() == 0 and s.query(Session).count() == 0
    assert store.unlink_account("gitlab", "42") is False


def test_sessions(store):
    u = store.create_user({"email": "s@example.com"})
    store.create_session({"userId": u["id"], "sessionToken": "tok", "expires": datetime(2030, 1, 1)})
    sess, user = store.get_session_and_user("tok")
    assert sess["sessionToken"] == "tok" and user["email"] == "s@example.com"
    sess, _ = store.update_session("tok", {"expires": datetime(2031, 1, 1)})
    assert sess["expires"] == datetime(2031, 1, 1)
    assert store.delete_session("tok") is True and store.get_session_and_user("tok") is None


def test_verification_token_replaces_and_is_single_use(store):
    exp = datetime.utcnow() + timedelta(minutes=30)
    store.create_verification_token({"identifier": "a@x.test", "token": "h1", "expires": exp})
    store.create_verification_token({"identifier": "a@x.test", "token": "h2", "expires": exp})
    assert store.use_verification_token("a@x.test", "h1") is None          # replaced
    assert store.use_verification_token("a@x.test", "h2")["token"] == "h2"
    assert store.use_verification_token("a@x.test", "h2") is None          # used
