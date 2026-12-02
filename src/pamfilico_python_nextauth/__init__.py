"""The NextAuth v4 backend protocol, and only that.

- adapter routes the frontend's REST adapter calls, behind a shared secret, at a prefix you choose
  (``pamfilico_python_nextauth.flask.init_nextauth_adapter`` / ``.fastapi.include_nextauth_adapter``);
- the four NextAuth tables (``models`` mixins, ``SqlAlchemyStore``);
- session-token decoding into claims (``decode_session``), and ``make_authenticate(resolve=...)`` where the
  APP turns claims into its principal (roles, staff, members live there, never here).
"""

from .adapter import CONTRACT, Refused, default_create_user, existing_accounts_only
from .principal import ApiKeyAuth, Authenticator, Forbidden, Unauthorized, has_scope, make_authenticate
from .session import Claims, InvalidSession, decode_session, encode_session
from .store import FieldMap, NextAuthStore, SqlAlchemyStore

__version__ = "0.2.0"

__all__ = ["CONTRACT", "Refused", "default_create_user", "existing_accounts_only",
           "ApiKeyAuth", "Authenticator", "Forbidden", "Unauthorized", "has_scope", "make_authenticate",
           "Claims", "InvalidSession", "decode_session", "encode_session",
           "FieldMap", "NextAuthStore", "SqlAlchemyStore", "__version__"]
