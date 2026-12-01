# Changelog

## 0.1.0 — 2026-12-01

First release (replaces `flask-nextauth` v1, which bundled roles and staff into the auth layer).

- Adapter routes for NextAuth v4's REST adapter, behind a required shared secret, at any prefix; Flask
  (2.2/3.x) and FastAPI give identical answers. `contract.json` lists them.
- `SqlAlchemyStore` + `FieldMap` over the app's own models; mixins for the four NextAuth tables.
- `existing_accounts_only()`: no sign-up through NextAuth.
- `verification_tokens/use` enforces expiry and is single-use.
- `decode_session` / `encode_session` (JWE dir + A256GCM, HKDF key), pinned to tokens made by next-auth.
- `make_authenticate(resolve=...)`: Flask decorator and FastAPI dependency; the app's resolver owns roles.
