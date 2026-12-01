"""NextAuth's four tables as SQLAlchemy mixins, for apps that don't have their own yet.

Column names match ``FieldMap``'s defaults (the usual NextAuth column names),
so ``SqlAlchemyStore`` needs no mapping for them. Ids are UUID strings (portable across Postgres and SQLite).
These are the ONLY models the package expects. Staff, members, customers, roles: the app's own tables,
pointing at ``user.id``.

    class User(Base, NextAuthUser):                     __tablename__ = "user"
    class Account(Base, NextAuthAccount):               __tablename__ = "user_accounts"
        user_id = Column(String(36), ForeignKey("user.id"), nullable=False)
    class Session(Base, NextAuthSession):               __tablename__ = "user_sessions"
    class VerificationToken(Base, NextAuthVerificationToken):  __tablename__ = "user_verification_token"
"""

from __future__ import annotations

import uuid

from sqlalchemy import BigInteger, Column, DateTime, String, Text


def _uuid() -> str:
    return str(uuid.uuid4())


class NextAuthUser:
    id = Column(String(36), primary_key=True, default=_uuid)
    email = Column(String(255), unique=True, nullable=True)
    emailVerified = Column(DateTime, nullable=True)
    name = Column(String(255), nullable=True)
    image = Column(Text, nullable=True)


class NextAuthAccount:
    id = Column(String(36), primary_key=True, default=_uuid)
    type = Column(String(255), nullable=False)
    provider = Column(String(255), nullable=False)
    provider_account_id = Column(String(255), nullable=False)
    refresh_token = Column(Text)
    access_token = Column(Text)
    expires_at = Column(BigInteger)
    id_token = Column(Text)
    scope = Column(Text)
    session_state = Column(Text)
    token_type = Column(Text)


class NextAuthSession:
    id = Column(String(36), primary_key=True, default=_uuid)
    user_id = Column(String(36), nullable=False)
    expires = Column(DateTime, nullable=False)
    sessionToken = Column(String(255), nullable=False, unique=True)


class NextAuthVerificationToken:
    identifier = Column(Text, primary_key=True)
    token = Column(Text, primary_key=True)
    expires = Column(DateTime, nullable=False)


__all__ = ["NextAuthUser", "NextAuthAccount", "NextAuthSession", "NextAuthVerificationToken"]
