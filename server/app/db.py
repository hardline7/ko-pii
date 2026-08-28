"""DB 세션 관리. 소규모는 SQLite, 규모가 커지면 접속 문자열만 교체한다."""
from __future__ import annotations

import os
from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.models import Base

DEFAULT_URL = "sqlite:///./ko-pii-scan.sqlite"


def make_engine(url: str | None = None) -> Engine:
    url = url or os.environ.get("KPII_DB_URL", DEFAULT_URL)
    kwargs: dict[str, object] = {"future": True}
    if url.startswith("sqlite"):
        # FastAPI 는 요청을 여러 스레드에서 처리한다.
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_engine(url, **kwargs)
    Base.metadata.create_all(engine)
    return engine


_engine = None
_SessionLocal: sessionmaker[Session] | None = None


def init(url: str | None = None) -> None:
    global _engine, _SessionLocal
    _engine = make_engine(url)
    _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)


def get_session() -> Iterator[Session]:
    if _SessionLocal is None:
        init()
    assert _SessionLocal is not None
    session = _SessionLocal()
    try:
        yield session
    finally:
        session.close()
