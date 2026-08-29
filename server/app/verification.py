"""조치 이행 확인 — 이행대장을 증적으로 만드는 단계.

"삭제했습니다"라는 기록만으로는 증적이 되지 않는다. 자기 신고이기 때문이다.
다음 회차 스캔에서 그 파일이 **실제로 사라졌는지** 확인해야 비로소
"조치 이행 확인"이 성립한다. 그 연결이 ``Action.verified_scan_id`` 다.

오검증을 막는 두 가지 조건
--------------------------
1. **스캔이 실제로 돌았어야 한다.** 권한 부족이나 중단으로 0건 스캔이 올라오면
   모든 파일이 "사라진 것"처럼 보인다. 그대로 확인 처리하면 아무 조치도 안 한
   자산이 전부 이행 완료로 둔갑한다.
2. **열람 실패는 사라진 것이 아니다.** 이번 회차에 암호가 걸려 못 읽었을 뿐인
   파일을 "없어졌다"고 볼 수 없다.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Action, Finding, Scan, Unreadable


def verify_actions(session: Session, scan: Scan) -> int:
    """새 스캔을 기준으로 같은 자산의 미확인 조치를 검증. 확인된 건수를 반환."""
    # 조건 1 — 아무것도 못 읽은 스캔으로는 아무것도 확인할 수 없다.
    if scan.files_scanned <= 0:
        return 0

    still_present = set(
        session.scalars(select(Finding.path).where(Finding.scan_id == scan.id))
    )
    # 조건 2 — 이번에 못 읽은 파일은 "사라졌다"고 볼 수 없다.
    unreadable_now = set(
        session.scalars(select(Unreadable.path).where(Unreadable.scan_id == scan.id))
    )

    pending = session.scalars(
        select(Action)
        .join(Finding, Action.finding_id == Finding.id)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Action.verified_scan_id.is_(None))
        .where(Scan.asset_id == scan.asset_id)
        .where(Scan.id != scan.id)  # 이번 스캔에서 새로 기록된 조치는 대상 아님
    )

    verified = 0
    for action in pending:
        path = action.finding.path
        if path in still_present or path in unreadable_now:
            continue
        action.verified_scan_id = scan.id
        verified += 1

    if verified:
        session.commit()
    return verified
