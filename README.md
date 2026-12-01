# pamfilico-python-nextauth

The **NextAuth v4 backend protocol** for Python backends (Flask and FastAPI), and nothing more:

- **Adapter routes.** These are the routes a NextAuth REST adapter calls (users, accounts, sessions,
  verification tokens). They are mounted at **any prefix you choose** and sit **behind a shared secret**,
  because only your Next.js server should ever call them.
- **The four NextAuth tables**, as SQLAlchemy mixins, plus a store that maps onto your own models.
- **Session decoding.** NextAuth's JWE session token is decoded into plain claims.

**Who your users are stays in your app.** The package has no role names and no staff, member or customer
models. You pass a `resolve(claims)` function that turns a signed-in session into your principal: role, staff
row, organisation membership, whatever your app has. If an app has several kinds of account that sign in
separately (say drivers and customers), mount the package once per kind, each with its own prefix, tables and
secret. Never share one User table across them.

## Install

```bash
pip install "pamfilico-python-nextauth[flask,sqlalchemy] @ git+https://github.com/pamfilico/pamfilico-python-nextauth.git@v0.1.0"
```

Extras: `flask` (Flask 2.2 and 3.x), `fastapi`, `sqlalchemy`. The only hard dependency is `cryptography`.

## 1. Tables

```python
from sqlalchemy import Column, ForeignKey, String
from pamfilico_python_nextauth.models import NextAuthUser, NextAuthAccount, NextAuthSession, NextAuthVerificationToken

class User(Base, NextAuthUser):                           __tablename__ = "user"
class Account(Base, NextAuthAccount):
    __tablename__ = "user_accounts"
    user_id = Column(String(36), ForeignKey("user.id"), nullable=False)
class Session(Base, NextAuthSession):                     __tablename__ = "user_sessions"
class VerificationToken(Base, NextAuthVerificationToken): __tablename__ = "user_verification_token"
```

Already have NextAuth tables with other column names? Pass your models and a `FieldMap` (NextAuth field →
your attribute), or implement the `NextAuthStore` protocol yourself.

## 2. Adapter routes

```python
from pamfilico_python_nextauth import SqlAlchemyStore, existing_accounts_only
from pamfilico_python_nextauth.flask import init_nextauth_adapter          # FastAPI: .fastapi.include_nextauth_adapter

store = SqlAlchemyStore(DBsession, user=User, account=Account, session=Session, token=VerificationToken)

init_nextauth_adapter(app, store,
                      url_prefix="/api/v1/auth/next",
                      secret=settings.NEXTAUTH_ADAPTER_SECRET,          # ≥ 24 chars; mounting without one is refused
                      create_user=existing_accounts_only())             # optional: no sign-up through NextAuth
```

Every request must send `X-Internal-Secret: <secret>`; anything else gets 401. Block the prefix at your edge
too. To serve a second prefix (for example a domain twin), call it again with another `name=`.

The routes (`contract.json`, the same list as `pamfilico_python_nextauth.CONTRACT`):

| | |
|---|---|
| `POST /users` | `GET /users/<id>` · `PUT /users/<id>` · `DELETE /users/<id>` |
| `GET /users/email/<email>` | `GET /users/account?provider=&providerAccountId=` |
| `POST /accounts` · `DELETE /accounts` | `POST /sessions` · `GET/PUT/DELETE /sessions/<token>` · `PUT /sessions` |
| `POST /verification_tokens` | `GET /verification_tokens/use?identifier=&token=` |

Not found → `404 {}`. Dates are `YYYY-MM-DDTHH:MM:SS.mmmZ`. `verification_tokens/use` returns `null` for
an unknown **or expired** token. Expiry is enforced here, because a NextAuth adapter that passes `expires`
through as a string silently defeats NextAuth's own expiry check. Tokens are single-use.

### Your frontend adapter

Your NextAuth REST adapter (`lib/apiAdapter.ts`) calls these paths and adds the header on every call:

```ts
const headers = { "X-Internal-Secret": process.env.NEXTAUTH_ADAPTER_SECRET! };   // server-only, never NEXT_PUBLIC_
// useVerificationToken: return data ? { ...data, expires: new Date(data.expires) } : null
```

Test it against `contract.json`, so a call to a route that doesn't exist fails in CI rather than in production.

## 3. Who is signed in

```python
from pamfilico_python_nextauth import make_authenticate

def resolve(claims):                         # YOUR code: the package never sees a role
    user = users.by_id(claims.sub)
    if user is None:
        return None                          # → 401
    staff = staff_repo.for_user(user.id)
    return {"user_id": user.id, "email": user.email, "role": "staff" if staff else "user"}

authenticate = make_authenticate(nextauth_secret=settings.NEXTAUTH_SECRET, header="SAAS-TOKEN", resolve=resolve)

@app.get("/things")                          # Flask
@authenticate
def things(auth): ...

@app.get("/things")                          # FastAPI
def things(auth: dict = Depends(authenticate.dependency)): ...
```

The token is read from the header, then `Authorization: Bearer`, then any `cookies=(...)` you list.
`decode_session(token, secret)` returns `Claims(sub, email, name, exp, raw)`; `encode_session(...)` makes one
(for tests).

## Develop

```bash
uv venv -p 3.12 .venv && uv pip install -p .venv -e ".[test]" && .venv/bin/python -m pytest
```

`tests/golden_session.json` holds tokens made by next-auth 4.24.15's own `encode`, so decoding is pinned to
the real thing.

## License

MIT
