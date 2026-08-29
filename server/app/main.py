"""FastAPI 앱 조립.

기동 시 필수 설정을 확인하고, 없으면 **거절한다**. 마스터 키 없이 뜨면
등록키를 안전하게 보관할 수 없는데, 그 상태로 조용히 도는 것이 가장 나쁘다.
"""
from __future__ import annotations

from fastapi import FastAPI

from app import db
from app.api import dashboard, exports, ingest, query
from app.settings import ConfigError, server_settings


def create_app(db_url: str | None = None) -> FastAPI:
    server_settings()  # 필수 설정 확인 — 없으면 ConfigError 로 기동 중단
    db.init(db_url)

    app = FastAPI(
        title="ko-pii 점검 결과 수집 서버",
        description=(
            "직원 PC 개인정보 보유현황 점검 결과를 수집한다. "
            "수집 대상은 파일 경로·검출 건수·마스킹 샘플이며 원문은 저장하지 않는다."
        ),
        version="1.0.0",
    )
    app.include_router(ingest.router)
    app.include_router(query.router)
    app.include_router(exports.router)
    app.include_router(dashboard.router)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


__all__ = ["create_app", "ConfigError"]
