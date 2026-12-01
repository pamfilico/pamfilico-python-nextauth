from __future__ import annotations

import pytest
from sqlalchemy import Column, ForeignKey, String, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.pool import StaticPool

from pamfilico_python_nextauth import SqlAlchemyStore
from pamfilico_python_nextauth.models import (NextAuthAccount, NextAuthSession, NextAuthUser,
                                              NextAuthVerificationToken)

SECRET = "adapter-secret-for-tests-0123456789"

Base = declarative_base()


class User(Base, NextAuthUser):
    __tablename__ = "user"


class Account(Base, NextAuthAccount):
    __tablename__ = "user_accounts"
    user_id = Column(String(36), ForeignKey("user.id"), nullable=False)


class Session(Base, NextAuthSession):
    __tablename__ = "user_sessions"


class VerificationToken(Base, NextAuthVerificationToken):
    __tablename__ = "user_verification_token"


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


@pytest.fixture
def store(db):
    return SqlAlchemyStore(db, user=User, account=Account, session=Session, token=VerificationToken)
