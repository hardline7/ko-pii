"""보관기간 경과 자동 파기.

결과를 무기한 쌓아두면 점검 시스템 자체가 개인정보 집적소가 된다. 보관기간을
정하고 지나면 지우며, **파기했다는 사실도 기록** 한다 — 그것도 증적이다.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import RetentionRun, Scan
from app.settings import server_settings


def purge_expired(session: Session, now: datetime | None = None) -> RetentionRun:
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=server_settings().retention_days)

    expired = list(
        session.scalars(select(Scan.id).where(Scan.received_at < cutoff))
    )
    if expired:
        # findings/samples/unreadable 은 cascade 로 함께 지워진다.
        for scan_id in expired:
            scan = session.get(Scan, scan_id)
            if scan is not None:
                session.delete(scan)

    run = RetentionRun(cutoff=cutoff, executed_at=now, deleted_scans=len(expired))
    session.add(run)
    session.commit()
    return run
