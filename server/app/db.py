"""DB 세션 관리. 소규모는 SQLite, 규모가 커지면 접속 문자열만 교체한다."""
from __future__ import annotations

import os
from collections.abc import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.models import Base

DEFAULT_URL = "sqlite:///./ko-pii-scan.sqlite"


#: SQLite 쓰기 잠금 대기 시간(초). 반기 점검은 짧은 기간에 제출이 몰려
#: 동시 쓰기가 겹친다. 기본값 5초로는 "database is locked" 가 그대로 터진다.
SQLITE_BUSY_TIMEOUT_S = 30


def make_engine(url: str | None = None) -> Engine:
    url = url or os.environ.get("KPII_DB_URL", DEFAULT_URL)
    kwargs: dict[str, object] = {"future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {
            # FastAPI 는 요청을 여러 스레드에서 처리한다.
            "check_same_thread": False,
            # 잠금이 풀릴 때까지 기다린다. 즉시 실패하면 제출이 유실된다.
            "timeout": SQLITE_BUSY_TIMEOUT_S,
        }
    engine = create_engine(url, **kwargs)

    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_connection, _record):  # type: ignore[no-untyped-def]
            cursor = dbapi_connection.cursor()
            # WAL — 읽기가 쓰기를 막지 않는다. 대시보드를 보는 동안에도
            # 에이전트 제출이 들어올 수 있어야 한다.
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute(f"PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_S * 1000}")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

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
